//! A core's client ingress. Producers reserve space before the MPSC handoff;
//! the core alone owns the runnable FIFOs, including compaction-held writes.

use super::machine::{Item, MOp, Step, Submit};
use super::{ApiError, CoreIn, Frame, NodeId, OwnedSemaphorePermit, obj};
use crate::authn::{Registry, Throughput};
use std::cell::OnceCell;
use std::collections::{HashMap, VecDeque, hash_map::Entry};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

const FULL: &str = "the storage core's client work budget is full";
const READ: usize = 0;
const SCAN: usize = 1;
const WRITE: usize = 2;
const CLEANUP: usize = 3;
// Independent pools. Minimum charges bound message counts as well as payloads.
const LIMIT: [usize; 4] = [64 << 20, 32 << 20, 256 << 20, 64 << 20];
const MIN: [usize; 4] = [8 << 10, 32 << 10, 32 << 10, 16 << 10];
// Allow a short burst while a peer reader can't take the accounting lock.
// Still charged to READ and below even the smallest tenant cap (1%).
const DEFERRED: usize = 64 * MIN[READ];
// See through an entire hot lane before dispatching, even if it spans
// several drains. Keep the old separate limit on handling control frames.
const LOOKAHEAD: usize = 8 * super::DRAIN;

/// Parse only the scoped segment. Index values, object names and the binary
/// tails of shard/revision keys are not part of the scope.
fn key_uid(k: &[u8]) -> &str {
    let Some(row) = k.get(4..) else { return "" };
    let Some((&tag, key)) = row.strip_prefix(b"x").unwrap_or(row).split_first() else { return "" };
    let mut parts = key.split(|&b| b == b'/');
    let scope = match tag {
        b'g' => parts.next(),
        b'd' | b'r' | b's' | b'Q' | b'D' | b'A' | b'B' | b'I' | b'P' | b'F' | b'R' => parts.nth(1),
        _ => None,
    };
    let Some(s) = scope.and_then(|p| std::str::from_utf8(p).ok()) else { return "" };
    match s.split_once('!') {
        Some((_, "")) => obj::ALL_TENANTS,
        Some((_, uid)) => uid,
        None => "",
    }
}

fn read_uid(keys: &[Vec<u8>]) -> &str {
    if !keys.is_empty() && keys.iter().all(|k| k.starts_with(&crate::node::FLEET_READ)) {
        return obj::ALL_TENANTS;
    }
    keys.iter().map(|k| key_uid(k)).find(|u| !u.is_empty()).unwrap_or("")
}

fn scan_uid<'a>(from: &'a [u8], to: &[u8]) -> &'a str {
    // For a data range ending at prefix_end(prefix), every cursor still starts
    // with prefix. A tenant row inside a metadata or fleet scan isn't its scope.
    if to.get(4) == Some(&b'd')
        && let Some((&end, base)) = to.split_last()
        && let Some([last, ..]) = from.strip_prefix(base)
        && last.checked_add(1) == Some(end)
    {
        return key_uid(&from[..to.len()]);
    }
    key_uid(from)
}

fn value_bytes(v: &serde_json::Value) -> usize {
    use serde_json::Value::*;
    match v {
        String(s) => s.len(),
        Array(a) => size_of_val(a.as_slice()) + a.iter().map(value_bytes).sum::<usize>(),
        Object(m) => m.iter().map(|(k, v)| 64 + k.len() + value_bytes(v)).sum(),
        _ => 0,
    }
}

fn submit_bytes(s: &Submit) -> usize {
    use obj::Op::*;
    let k = s.op.key();
    let id = &s.ctx.ident;
    let bytes = match &s.op {
        Create { object, .. } | Update { object, .. } => value_bytes(object),
        Register { object, uid, .. } => value_bytes(object) + uid.len(),
        PatchJson { patch, .. } | PatchMerge { patch, .. } => value_bytes(patch),
        Delete { uid, rv, .. } => uid.iter().chain(rv).map(String::len).sum(),
    };
    bytes
        + size_of::<Submit>()
        + k.tenant.len()
        + k.group.len()
        + k.plural.len()
        + k.ns.len()
        + k.name.len()
        + id.user.len()
        + id.groups.iter().map(|g| 24 + g.len()).sum::<usize>()
        + s.exp.iter().map(|c| 32 + c.0.len()).sum::<usize>()
}

/// A prepare containing only index changes or conditions inherits the primary's
/// scope. One-group transactions can start with a condition.
fn cost(m: &CoreIn) -> Option<(usize, &str, usize)> {
    Some(match m {
        CoreIn::Read(_, keys, _) | CoreIn::PeerRead(_, _, _, keys, _) => {
            (READ, read_uid(keys), keys.iter().map(|k| 256 + k.len()).sum())
        }
        CoreIn::Scan(_, _, from, to, _, _) => (SCAN, scan_uid(from, to), from.len() + to.len()),
        CoreIn::Op(_, MOp::Op(s), _) => (WRITE, &*s.op.key().tenant, submit_bytes(s)),
        CoreIn::Op(_, MOp::Records(w, _), _) => (WRITE, &w.key.tenant, w.bytes()),
        CoreIn::Op(_, MOp::Txn { step, items }, _) => {
            let (mut uid, extra) = match step {
                Step::One => ("", 0),
                Step::Prepare { primary, .. } => (key_uid(primary), primary.len()),
                Step::Decide { primary, parts, .. } => (
                    key_uid(primary),
                    primary.len() + parts.iter().map(|k| 24 + k.len()).sum::<usize>(),
                ),
                Step::Finish { keys, .. } => ("", keys.iter().map(|k| 24 + k.len()).sum()),
                Step::Forget { primary, .. } => ("", primary.len()),
            };
            if items.is_empty()
                && matches!(
                    step,
                    Step::Decide { commit: false, .. } | Step::Finish { .. } | Step::Forget { .. }
                )
            {
                return Some((CLEANUP, "", extra));
            }
            // A present primary with an empty UID is platform work, even
            // when a fleetUnique index change has a scoped key of its own.
            let inherit = matches!(step, Step::Prepare { primary, .. } if !primary.is_empty());
            let mut bytes = extra + 512 * items.len();
            for i in items {
                let k: &[u8] = match i {
                    Item::Write(s) => {
                        uid = &s.op.key().tenant;
                        bytes += submit_bytes(s);
                        continue;
                    }
                    Item::Cond(k, _) => k,
                    Item::Change((k, ..)) => k,
                };
                if !inherit && uid.is_empty() {
                    uid = key_uid(k);
                }
                bytes += k.len();
            }
            (WRITE, uid, bytes)
        }
        // Includes replication, topology, seals and internal maintenance.
        _ => return None,
    })
}

fn storage_policy(t: Throughput) -> (u8, u8) {
    (t.weight, t.storage_percent)
}

struct Tenant {
    uid: Arc<str>,
    used: [AtomicUsize; 4],
}

struct Account {
    // Keep only policy until the first admission on this core. OnceCell lets
    // us share the map key with the counters in the same lookup.
    tenant: OnceCell<Arc<Tenant>>,
    weight: u8,
    percent: u8,
}

impl Default for Account {
    fn default() -> Self {
        let (weight, percent) = storage_policy(Throughput::default());
        Self { tenant: OnceCell::new(), weight, percent }
    }
}

impl Account {
    fn used(&self, class: usize) -> usize {
        self.tenant.get().map_or(0, |t| t.used[class].load(Relaxed))
    }

    fn activate(&self, uid: impl FnOnce() -> Arc<str>) -> (&Arc<Tenant>, u8) {
        let t =
            self.tenant.get_or_init(|| Arc::new(Tenant { uid: uid(), used: Default::default() }));
        (t, self.weight)
    }

    fn idle(&self) -> bool {
        (self.weight, self.percent) == storage_policy(Throughput::default())
            && self.tenant.get().is_none_or(|t| t.used.iter().all(|n| n.load(Relaxed) == 0))
    }
}

#[derive(Default)]
pub(super) struct Gate {
    used: [AtomicUsize; 4],
    deferred: AtomicUsize,
    // One lookup and lock for both limits and counters. Only overrides survive idle.
    tenants: Mutex<HashMap<Arc<str>, Account>>,
}

/// The platform cache publishes just the storage settings to each physical
/// core. Neither network readers nor storage cores need a registry borrow.
#[derive(Default)]
pub(crate) struct StorageGates(pub(super) Vec<Arc<Gate>>);

impl StorageGates {
    pub(crate) fn configure(&self, uid: &str, before: Throughput, now: Throughput) {
        if storage_policy(now) == storage_policy(before) || uid == obj::ALL_TENANTS {
            return;
        }
        let uid: Arc<str> = uid.into();
        for gate in &self.0 {
            let mut tenants = gate.tenants.lock().unwrap();
            let t = tenants.entry(uid.clone()).or_default();
            (t.weight, t.percent) = storage_policy(now);
            if t.idle() {
                tenants.remove(&uid);
            }
        }
    }

    // Even after a stream gap, never hold a gate lock for a whole registry scan.
    pub(crate) fn reset(&self, old: &Registry, new: &Registry) {
        let default = Throughput::default();
        for (uid, t) in &new.tenants {
            let before = old.tenants.get(uid).map_or(default, |t| t.throughput);
            self.configure(uid, before, t.throughput);
        }
        for (uid, t) in &old.tenants {
            if storage_policy(t.throughput) != storage_policy(default)
                && !new.tenants.contains_key(uid)
            {
                self.configure(uid, t.throughput, default);
            }
        }
    }
}

fn charge(used: &AtomicUsize, bytes: usize, limit: usize) -> Result<(), &'static str> {
    used.fetch_update(Relaxed, Relaxed, |n| (bytes <= limit - n).then_some(n + bytes))
        .map(|_| ())
        .map_err(|_| "core")
}

enum Charge {
    Shared,
    Deferred,
    Tenant(Arc<Tenant>, u8), // weight at admission
}

pub(super) struct Ticket {
    gate: Arc<Gate>,
    class: usize,
    bytes: usize,
    charge: Charge,
}

impl Ticket {
    fn reserve(&mut self, uid: &str, reader: bool) -> Result<(), &'static str> {
        if uid.is_empty() {
            return Ok(());
        }
        let mut tenants = if reader {
            let Ok(t) = self.gate.tenants.try_lock() else {
                charge(&self.gate.deferred, self.bytes, DEFERRED).map_err(|_| "deferred")?;
                self.charge = Charge::Deferred;
                return Ok(());
            };
            t
        } else {
            self.gate.tenants.lock().unwrap()
        };
        let i = self.class;
        // A decrease can leave more outstanding than the new cap. Let it drain.
        let fits = |percent: u8, used| {
            let cap = (LIMIT[i] as u64 * u64::from(percent) / 100) as usize;
            self.bytes <= cap.saturating_sub(used)
        };
        let (tenant, weight) = match tenants.get_key_value(uid) {
            Some((key, t)) if fits(t.percent, t.used(i)) => t.activate(|| key.clone()),
            None if fits(Throughput::default().storage_percent, 0) => {
                let uid: Arc<str> = uid.into();
                tenants.entry(uid.clone()).or_default().activate(|| uid)
            }
            _ => return Err("per-tenant"),
        };
        // The table lock serializes admissions. Only releases can race the add.
        tenant.used[i].fetch_add(self.bytes, Relaxed);
        if matches!(self.charge, Charge::Deferred) {
            self.gate.deferred.fetch_sub(self.bytes, Relaxed);
        }
        self.charge = Charge::Tenant(tenant.clone(), weight);
        Ok(())
    }

    fn uid(&self) -> Option<&Arc<str>> {
        match &self.charge {
            Charge::Tenant(t, _) => Some(&t.uid),
            Charge::Shared => None,
            Charge::Deferred => unreachable!(),
        }
    }

    fn weight(&self) -> u8 {
        if let Charge::Tenant(_, weight) = self.charge { weight } else { 1 }
    }

    pub(super) fn cleanup(&self) -> bool {
        self.class == CLEANUP
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.used[self.class].fetch_sub(self.bytes, Relaxed);
        match &self.charge {
            Charge::Shared => (),
            Charge::Deferred => {
                self.gate.deferred.fetch_sub(self.bytes, Relaxed);
            }
            Charge::Tenant(t, _) => {
                if t.used[self.class].fetch_sub(self.bytes, Relaxed) == self.bytes {
                    // Another admission may have reused or replaced this account.
                    let mut tenants = self.gate.tenants.lock().unwrap();
                    if tenants.get(&t.uid).is_some_and(Account::idle) {
                        tenants.remove(&t.uid);
                    }
                }
            }
        }
    }
}

pub(super) enum Input {
    Control(CoreIn),
    Work(CoreIn, Ticket),
    // Do not retain the keys. Keep the peer task permit until sending the 429.
    Refused(NodeId, u64, OwnedSemaphorePermit, ApiError),
}

impl Input {
    pub(super) fn message(self) -> CoreIn {
        match self {
            Self::Control(m) | Self::Work(m, _) => m,
            Self::Refused(from, id, p, _) => CoreIn::PeerRead(from, id, 0, vec![], p),
        }
    }
}

fn refuse(m: CoreIn, class: usize, scope: &str) -> Option<Input> {
    let kind = ["read", "scan", "write", "cleanup"][class];
    let err = ApiError::too_many(&format!("{FULL} ({scope} {kind})"));
    match m {
        CoreIn::Op(_, _, tx) => drop(tx.send(Err(err))),
        CoreIn::Read(_, _, tx) => drop(tx.send(Err(err))),
        CoreIn::Scan(.., tx) => drop(tx.send(Err(err))),
        CoreIn::PeerRead(from, id, _, _, p) => return Some(Input::Refused(from, id, p, err)),
        _ => unreachable!(),
    }
    None
}

impl Gate {
    pub(super) fn admit(self: &Arc<Self>, m: CoreIn) -> Option<Input> {
        let Some((class, uid, bytes)) = cost(&m) else { return Some(Input::Control(m)) };
        let bytes = bytes.max(MIN[class]);
        if let Err(scope) = charge(&self.used[class], bytes, LIMIT[class]) {
            return refuse(m, class, scope);
        }
        let mut ticket = Ticket { gate: self.clone(), class, bytes, charge: Charge::Shared };
        if let Err(scope) = ticket.reserve(uid, matches!(m, CoreIn::PeerRead(..))) {
            return refuse(m, class, scope);
        }
        Some(Input::Work(m, ticket))
    }
}

type Work = (CoreIn, Ticket);

#[derive(Default)]
struct Ring {
    platform: VecDeque<Work>,
    // A ring drains one gate, which interns each UID while charged. Queued
    // tickets pin that allocation, so its address names the lane until empty.
    lanes: HashMap<usize, VecDeque<Work>>,
    // UID address and packets already pulled in this visit, retained across drains.
    active: VecDeque<(Option<usize>, u8)>,
}

impl Ring {
    fn push(&mut self, m: CoreIn, t: Ticket) {
        let uid = t.uid().map(|s| Arc::as_ptr(s).addr());
        let q = match uid {
            None => &mut self.platform,
            // A wide drain often has only one packet per UID.
            Some(uid) => self.lanes.entry(uid).or_insert_with(|| VecDeque::with_capacity(1)),
        };
        if q.is_empty() {
            self.active.push_back((uid, 0));
        }
        q.push_back((m, t));
    }

    fn visit(&mut self, f: impl FnOnce(&mut VecDeque<Work>) -> Option<Work>) -> Option<Work> {
        let (uid, spent) = self.active.pop_front()?;
        let mut lane = uid.map(|k| match self.lanes.entry(k) {
            Entry::Occupied(e) => e,
            Entry::Vacant(_) => unreachable!(),
        });
        let q = lane.as_mut().map_or(&mut self.platform, |e| e.get_mut());
        let work = f(q);
        if !q.is_empty() {
            match &work {
                Some((_, t)) if spent + 1 < t.weight() => self.active.push_front((uid, spent + 1)),
                Some(_) => self.active.push_back((uid, 0)),
                None => self.active.push_back((uid, spent)), // reap doesn't spend a turn
            }
        } else if let Some(e) = lane {
            e.remove();
        }
        work
    }
}

#[derive(Default)]
pub(super) struct Scheduler {
    rings: [Ring; 4],
    next: usize,
}

impl Scheduler {
    pub(super) fn ready(&self, busy: bool) -> bool {
        self.rings.iter().enumerate().any(|(i, r)| !(r.active.is_empty() || busy && i == WRITE))
    }

    /// Stage one drain, preserving control FIFO. Peer rejection is emitted
    /// here, before allocating a read index or releasing the peer permit.
    fn stage(&mut self, input: Input, mut send: impl FnMut(NodeId, Frame)) {
        let refused = match input {
            Input::Control(_) => unreachable!(),
            Input::Work(m, mut t) => {
                if matches!(t.charge, Charge::Deferred)
                    && let CoreIn::PeerRead(_, _, _, keys, _) = &m
                    && let Err(scope) = t.reserve(read_uid(keys), false)
                {
                    refuse(m, t.class, scope).unwrap()
                } else {
                    self.rings[t.class].push(m, t);
                    return;
                }
            }
            x => x,
        };
        if let Input::Refused(from, id, _p, err) = refused {
            send(from, Frame::Rows { id, result: Err(err), horizon: 0 });
        }
    }

    fn pop(&mut self, busy: bool) -> Option<Work> {
        for _ in 0..self.rings.len() {
            let i = self.next;
            self.next = (i + 1) % self.rings.len();
            if !(busy && i == WRITE)
                && let Some(w) = self.rings[i].visit(VecDeque::pop_front)
            {
                return Some(w);
            }
        }
        None
    }

    /// A stalled LSM may have no write dispatches for many ticks. Still free
    /// cancelled requests and reject disk-pressure writes without reordering
    /// the survivors. Visit only lanes with queued writes, once each.
    pub(super) fn reap(&mut self, reject: impl Fn(u32, &MOp) -> Option<ApiError>) {
        let writes = &mut self.rings[WRITE];
        for _ in 0..writes.active.len() {
            writes.visit(|q| {
                for _ in 0..q.len() {
                    let (m, ticket) = q.pop_front().unwrap();
                    let CoreIn::Op(g, op, tx) = m else { unreachable!() };
                    if !tx.is_closed() {
                        if let Some(e) = reject(g, &op) {
                            let _ = tx.send(Err(e));
                        } else {
                            q.push_back((CoreIn::Op(g, op, tx), ticket));
                        }
                    }
                }
                None
            });
        }
    }

    /// Read ahead across bursts before spending a client turn. Interleave
    /// control in FIFO order, even with no client turns left. Never peek past a
    /// control message (a snapshot may end the drain immediately after it).
    pub(super) fn turn<'a>(
        &'a mut self,
        batch: impl Iterator<Item = Input> + 'a,
        busy: bool,
        mut turns: usize,
        mut send: impl FnMut(NodeId, Frame) + 'a,
    ) -> impl Iterator<Item = (CoreIn, Option<Ticket>)> + 'a {
        let mut controls = super::DRAIN;
        let mut batch = batch.take(LOOKAHEAD).fuse().peekable();
        std::iter::from_fn(move || {
            let mut staged = false;
            while controls > 0
                && let Some(input) = batch.next_if(|m| !matches!(m, Input::Control(_)))
            {
                self.stage(input, &mut send);
                staged = true;
            }
            if staged || controls == 0 || batch.peek().is_none() {
                while turns > 0
                    && let Some((m, ticket)) = self.pop(busy)
                {
                    turns -= 1;
                    let cancelled = match &m {
                        CoreIn::Op(_, _, tx) => !ticket.cleanup() && tx.is_closed(),
                        CoreIn::Read(_, _, tx) => tx.is_closed(),
                        CoreIn::Scan(.., tx) => tx.is_closed(),
                        _ => false,
                    };
                    if !cancelled {
                        return Some((m, Some(ticket)));
                    }
                }
            }
            controls = controls.checked_sub(1)?;
            batch.next().map(|input| (input.message(), None))
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/node_fair.rs"]
mod tests;
