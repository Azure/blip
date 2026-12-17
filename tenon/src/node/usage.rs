//! Cell-local tenant usage. A live object of any type (including TRDs and RBAC) costs one
//! object and the length of its full, stamped JSON, even when stored as a patch. Indexes,
//! locks and tombstones cost nothing. Every tenant is counted, with or without limits.
//!
//! A group records its **signed contribution**, not the size of the ranges it owns. After a
//! split the new group starts at zero and can go negative, e.g. by deleting an object created
//! by its parent. Even a group left with no ranges still contributes. The sum needs no transfer
//! at a split. Absolute counter rows travel in the object's replicated batch and use the same
//! speculative overlay, reset and snapshot rules as the other non-object rows.
//!
//! Group zero's assigned leader collects for the cell (even if it owns no ranges). Once a
//! second it polls every group leader through read-index. The first poll arms a dirty map,
//! then a paged prefix scan plus one more poll gives a baseline including changes during
//! the scan. Subsequently only touched UIDs travel, as absolute counters (zero on removal).
//! A leader rotates a random cursor when handing off changes. A lost reply, machine reset,
//! snapshot install, new ballot or dirty-map overflow forces a new baseline for that group.
//! A new topology epoch, sequencer epoch or collector rebuilds all groups. Writes never wait
//! for this protocol; quota checks read only the last locally published report.
//!
//! Only a successful round publishes, atomically. Other nodes pull changed totals once per
//! second, with a paged baseline on a missed cursor. Both layers bound outstanding requests
//! and change history; neither retains a log of writes. Peers are trusted, the same assumption
//! as forwarding. Freshness uses monotonic time from the start of the round; a remote pull
//! adds the sender's report age to its own elapsed time, without synchronized clocks.
//!
//! Limits are soft: each leader checks net growth in its part of a request against its last
//! complete report. Pages are read at different times; concurrent writes, different groups
//! and commits since the report can overshoot. A missing or five-second-old report blocks
//! growth of limited dimensions. `storageMB` uses decimal MB. Prepare checks at the longest
//! possible resourceVersion but reserves nothing; Finish must apply the decision and charges
//! the actual stamped size. Graceful deletion and finalizer cleanup can always proceed.

use super::machine::Submit;
use super::{CoreIn, Frame, READ_TIMEOUT, Store, core, core_of};
use crate::error::ApiError;
use crate::obj::{self, Op, Record};
use crate::repl::coord::ClusterState;
use crate::repl::{self, NodeId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinSet;

const FRESH: Duration = Duration::from_secs(5);
const PAGE: usize = 256;
const IN_FLIGHT: usize = 16;
/// Distinct changed UIDs per group or retained by the collector. With 36-byte UIDs even
/// a full patch fits comfortably in a single frame. On overflow, use paged scans instead.
const MAX_DIRTY: usize = 8192;
const HISTORY: usize = 5;
const MB: u64 = 1_000_000;

/// `home u logical-group(BE) uid`. Siblings share a home, never a counter or scan range.
pub(super) const TAG: u8 = b'u';

fn key(g: u32, uid: &str) -> Vec<u8> {
    [&[0, 0, 0, 0, TAG][..], &g.to_be_bytes(), uid.as_bytes()].concat()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub objects: i64,
    pub bytes: i64,
}

impl std::ops::AddAssign for Usage {
    fn add_assign(&mut self, other: Self) {
        self.objects += other.objects;
        self.bytes += other.bytes;
    }
}

impl Usage {
    fn decode(v: &[u8]) -> Result<Self, ApiError> {
        crate::repl::decode(v).ok_or_else(|| ApiError::internal("invalid tenant usage counter"))
    }
}

/// Keep unlimited contexts small and clones of a transaction's context cheap.
#[derive(Clone, Default, Debug)]
pub struct Quota(Option<Arc<Limits>>);

/// Limits and the report sampled when building this write's context on the leader.
#[derive(Debug)]
struct Limits {
    objects: Option<u64>,
    bytes: Option<u64>,
    sample: Option<(Instant, Usage)>,
}

fn stale() -> ApiError {
    ApiError::new(503, "ServiceUnavailable", "tenant usage report unavailable or stale")
}

impl Limits {
    fn limited(&self, d: Usage) -> bool {
        (d.objects > 0 && self.objects.is_some()) || (d.bytes > 0 && self.bytes.is_some())
    }

    fn check(&self, d: Usage) -> Result<(), ApiError> {
        if !self.limited(d) {
            return Ok(());
        }
        // A write can wait in a queue or retry after its context was built.
        let (_, used) = self.sample.filter(|(at, _)| at.elapsed() < FRESH).ok_or_else(stale)?;
        let over = |n: i64, growth: i64, limit: Option<u64>| {
            growth > 0 && limit.is_some_and(|l| n as u64 + growth as u64 > l)
        };
        if over(used.objects, d.objects, self.objects) {
            return Err(ApiError::forbidden("tenant quota exceeded: objects"));
        }
        if over(used.bytes, d.bytes, self.bytes) {
            return Err(ApiError::forbidden("tenant quota exceeded: storageMB"));
        }
        Ok(())
    }
}

/// Per-tenant deltas of a single group batch. Check after all writes, so neither splitting
/// growth over several writes nor the order of a delete and a create changes admission.
#[derive(Default)]
pub(super) struct Charges<'a> {
    deltas: BTreeMap<String, Usage>,
    checks: Vec<(usize, &'a str, &'a Limits)>,
}

impl<'a> Charges<'a> {
    pub(super) fn records(&mut self, uid: &str, bytes: i64, quota: &Quota) -> Result<(), ApiError> {
        if !uid.is_empty() && bytes != 0 {
            let d = Usage { objects: 0, bytes };
            if let Some(limits) = &quota.0 {
                limits.check(d)?;
            }
            self.deltas.insert(uid.into(), d);
        }
        Ok(())
    }

    pub(super) fn add(&mut self, uid: &str, old: Option<&Record>, new: &Record) -> Usage {
        if uid.is_empty() {
            return Usage::default(); // platform object
        }
        let (a, b) = (old.and_then(Record::raw), new.raw());
        let d = Usage {
            objects: i64::from(b.is_some()) - i64::from(a.is_some()),
            bytes: b.map_or(0, |o| o.raw().len() as i64) - a.map_or(0, |o| o.raw().len() as i64),
        };
        if d != Usage::default() {
            *self.deltas.entry(uid.into()).or_default() += d;
        }
        d
    }

    pub(super) fn plan(&mut self, w: usize, s: &'a Submit, old: Option<&Record>, new: &Record) {
        let uid = &s.op.key().tenant;
        let d = self.add(uid, old, new);
        if let Some(limits) = s.ctx.quota.0.as_deref()
            && limits.limited(d)
            && !matches!(s.op, Op::Delete { .. })
            && !finalizing(old, new, d)
        {
            self.checks.push((w, uid, limits));
        }
    }

    pub(super) fn check(&self) -> Result<(), (usize, ApiError)> {
        for &(w, uid, limits) in &self.checks {
            limits.check(self.deltas[uid]).map_err(|e| (w, e))?;
        }
        Ok(())
    }

    /// Read through the machine's overlay and log one absolute row per changed UID. Zero
    /// is absence; never discard negative contributions.
    pub(super) fn rows(
        self,
        g: u32,
        read: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, ApiError>,
        muts: &mut Vec<(u8, ByteBuf, ByteBuf)>,
    ) -> Result<(), ApiError> {
        for (uid, mut d) in self.deltas {
            if d == Usage::default() {
                continue;
            }
            let k = key(g, &uid);
            if let Some(v) = read(&k)? {
                d += Usage::decode(&v)?;
            }
            if d == Usage::default() {
                muts.push((1, k.into(), ByteBuf::new()));
            } else {
                muts.push((0, k.into(), crate::repl::encode(&d).to_vec().into()));
            }
        }
        Ok(())
    }
}

/// Removing the last finalizer already deletes the object. Removing an earlier one can
/// still increase the stamped size if the revision gets longer (especially at Prepare).
/// Exempt that overhead, not arbitrary growth of a terminating object's payload.
fn finalizing(old: Option<&Record>, new: &Record, d: Usage) -> bool {
    let (Some(a), Some(b)) = (old.and_then(Record::object), new.object()) else { return false };
    let (a, b) = (&a["metadata"], &b["metadata"]);
    let len = |m: &serde_json::Value| m["finalizers"].as_array().map_or(0, Vec::len);
    let rv = |m: &serde_json::Value| m["resourceVersion"].as_str().map_or(0, str::len) as i64;
    a.get("deletionTimestamp").is_some() && len(b) < len(a) && d.bytes <= rv(b) - rv(a)
}

/// A cursor names an exact set of cumulative values. Zero always requests a baseline.
fn cursor() -> u64 {
    obj::rand64().max(1)
}

#[derive(Default, Serialize, Deserialize)]
pub struct Update {
    token: u64,
    full: bool,
    more: bool,
    /// Combined reports name the topology they cover, even on the first page when the
    /// client has no cursor. A peer can see a new epoch before the collector does.
    source: Option<Source>,
    age: Duration,
    rows: Vec<(String, Usage)>,
}

/// Per machine. `rows` is armed by a collector. Keep the speculative suffix separately:
/// a later speculative write to a UID can hide its last committed value in the overlay.
/// Advance only through the LSM's applied revision, even during an apply pause. A reset
/// drops both; replay will stage the new suffix. Overflow discards the cursor and, if a
/// speculative value was lost, delays the new baseline until it is visible in the LSM.
#[derive(Default)]
pub(crate) struct Dirty {
    token: u64,
    rows: HashMap<String, Usage>,
    staged: VecDeque<(u64, String, Usage)>,
    lost: u64,
}

impl Dirty {
    pub(crate) fn stage(&mut self, rev: u64, k: &[u8], value: Option<&[u8]>) {
        let uid = k.get(9..).and_then(|s| std::str::from_utf8(s).ok());
        let u = value.map(Usage::decode).transpose();
        if let (Some(uid), Ok(u)) = (uid, u)
            && self.staged.len() < MAX_DIRTY
        {
            self.staged.push_back((rev, uid.into(), u.unwrap_or_default()));
        } else {
            *self = Self { lost: rev, ..Default::default() };
        }
    }

    pub(crate) fn committed(&mut self, done: u64) {
        if self.lost <= done {
            self.lost = 0;
        }
        while self.staged.front().is_some_and(|r| r.0 <= done) {
            let (_, uid, u) = self.staged.pop_front().unwrap();
            if self.token != 0 {
                self.rows.insert(uid, u);
                if self.rows.len() > MAX_DIRTY {
                    self.token = 0;
                    self.rows.clear();
                }
            }
        }
    }

    pub(crate) fn take(&mut self, since: u64) -> Result<Update, ApiError> {
        if self.lost != 0 {
            return Err(stale());
        }
        let full = since == 0 || self.token != since;
        if full || !self.rows.is_empty() {
            self.token = cursor();
        }
        let rows = std::mem::take(&mut self.rows);
        let rows = if full { vec![] } else { rows.into_iter().collect() };
        Ok(Update { token: self.token, full, rows, ..Default::default() })
    }
}

/// Membership/ballot changes in other groups only require refreshing those groups.
/// Reservation-only cluster state changes do not matter.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Source {
    node: NodeId,
    ballot: u64,
    epoch: u64,
    sequencer: u64,
    groups: usize,
}

fn source(st: &ClusterState) -> Result<Source, ApiError> {
    let g = st.groups.first().ok_or_else(stale)?;
    Ok(Source {
        node: g.leader,
        ballot: g.bal,
        epoch: st.topo.last().map_or(0, |e| e.e),
        sequencer: st.seq.ep,
        groups: st.groups.len(),
    })
}

pub(super) struct Report {
    source: Source,
    started: Instant,
    token: u64,
    totals: BTreeMap<String, Usage>,
    /// Sum of the published tenant samples, updated with the same replacements.
    total: Usage,
    /// Previous cursor and UIDs changed since then. Only the collector needs this.
    history: VecDeque<(u64, Vec<String>)>,
}

impl Report {
    /// Tell a peer which totals to replace. Deletions are explicit zeroes, including a UID
    /// deleted and recreated while that peer missed several rounds.
    fn page(&self, since: u64, after: &str) -> Update {
        let mut u = Update {
            source: Some(self.source),
            token: self.token,
            age: self.started.elapsed(),
            ..Default::default()
        };
        if since == self.token {
            return u;
        }
        if let Some(i) = self.history.iter().position(|h| h.0 == since) {
            let keys = self.history.iter().skip(i).flat_map(|h| &h.1);
            let mut seen = std::collections::HashSet::new();
            u.rows = keys
                .filter(|&k| i + 1 == self.history.len() || seen.insert(k))
                .map(|k| (k.clone(), self.totals.get(k).copied().unwrap_or_default()))
                .collect();
        } else {
            u.full = true;
            let rows = self.totals.range::<str, _>((Excluded(after), Unbounded));
            u.rows = rows.take(PAGE).map(|(k, &v)| (k.clone(), v)).collect();
            u.more = u.rows.len() == PAGE;
        }
        u
    }

    fn replace(&mut self, u: Update, started: Instant, collector: bool) {
        if u.rows.len() > MAX_DIRTY {
            self.history.clear();
        } else if collector && !u.rows.is_empty() {
            self.history.push_back((self.token, u.rows.iter().map(|r| r.0.clone()).collect()));
            while self.history.len() > HISTORY
                || self.history.iter().map(|h| h.1.len()).sum::<usize>() > MAX_DIRTY
            {
                self.history.pop_front();
            }
        }
        for (uid, value) in u.rows {
            let old = if value == Usage::default() {
                self.totals.remove(&uid)
            } else {
                self.totals.insert(uid, value)
            }
            .unwrap_or_default();
            // Clamp per UID as in sample(), including a transient negative after a split.
            self.total.objects += value.objects.max(0) - old.objects.max(0);
            self.total.bytes += value.bytes.max(0) - old.bytes.max(0);
        }
        self.started = started;
        self.token = u.token;
    }
}

#[derive(Default)]
struct Part {
    leader: NodeId,
    ballot: u64,
    token: u64,
    rows: HashMap<String, Usage>,
}

struct Collector {
    source: Source,
    parts: Vec<Part>,
    /// Net differences from the published report. Keep successful polls across a failed
    /// round without publishing a partial sum or making healthy leaders re-scan.
    pending: HashMap<String, Usage>,
}

impl Collector {
    fn merge(&mut self, g: usize, update: Update) {
        let part = &mut self.parts[g];
        part.token = update.token;
        let mut change = |uid: String, old: Usage, new: Usage| {
            let d = self.pending.entry(uid.clone()).or_default();
            d.objects += new.objects - old.objects;
            d.bytes += new.bytes - old.bytes;
            if *d == Usage::default() {
                self.pending.remove(&uid);
            }
        };
        if update.full {
            for (uid, old) in part.rows.drain() {
                change(uid, old, Usage::default());
            }
        }
        for (uid, new) in update.rows {
            let old = if new == Usage::default() {
                part.rows.remove(&uid)
            } else {
                part.rows.insert(uid.clone(), new)
            };
            change(uid, old.unwrap_or_default(), new);
        }
    }

    async fn gather(&mut self, store: &Store, st: &ClusterState) -> Result<(), ApiError> {
        let mut groups = st.groups.iter().enumerate(); // not owners: include empty-range groups
        let mut polls = JoinSet::new();
        let epoch = self.source.epoch;
        let mut result = Ok(());
        loop {
            for (g, gr) in groups.by_ref().take(IN_FLIGHT - polls.len()) {
                let part = &mut self.parts[g];
                let leader = gr.leader;
                if (part.leader, part.ballot) != (leader, gr.bal) {
                    (part.leader, part.ballot, part.token) = (leader, gr.bal, 0);
                }
                let (st, since) = (store.weak(), part.token);
                polls.spawn(
                    async move { (g, st.contribution(leader, g as u32, epoch, since).await) },
                );
            }
            let Some(r) = polls.join_next().await else { break };
            match r {
                Ok((g, Ok(update))) => self.merge(g, update),
                _ => result = Err(stale()),
            }
        }
        result
    }
}

impl Store {
    /// Start one sampler per cell. The handle lets the router stop with the last user.
    pub fn start_usage(&self) {
        let (tx, rx) = watch::channel(None);
        if self.0.usage.set(rx).is_err() {
            return;
        }
        let st = self.weak();
        tokio::spawn(async move {
            let mut collector = None;
            let mut ticks = tokio::time::interval(Duration::from_secs(1));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticks.tick().await;
                if st.0.state.has_changed().is_err() {
                    break;
                }
                let _ = tokio::time::timeout(FRESH, st.refresh_usage(&tx, &mut collector)).await;
            }
        });
    }

    async fn refresh_usage(
        &self,
        tx: &watch::Sender<Option<Report>>,
        collector: &mut Option<Collector>,
    ) -> Result<(), ApiError> {
        let st = self.st().await?;
        let src = source(&st)?;
        let local = src.node == self.id();
        let since = tx.borrow().as_ref().filter(|r| r.source == src).map_or(0, |r| r.token);
        let start = Instant::now();
        let (u, started) = if local {
            if collector.as_ref().is_none_or(|c| c.source != src) {
                *collector = Some(Collector {
                    source: src,
                    parts: st.groups.iter().map(|_| Part::default()).collect(),
                    pending: HashMap::new(),
                });
            }
            let c = collector.as_mut().unwrap();
            c.gather(self, &st).await?;
            let now = self.st().await?;
            let moved = now
                .groups
                .iter()
                .zip(&c.parts)
                .any(|(g, p)| (g.leader, g.bal) != (p.leader, p.ballot));
            if source(&now)? != src || moved || start.elapsed() >= FRESH {
                return Err(stale());
            }
            let prev = tx.borrow();
            let token = if since == 0 || !c.pending.is_empty() { cursor() } else { since };
            let rows = std::mem::take(&mut c.pending)
                .into_iter()
                .map(|(uid, mut d)| {
                    if since != 0
                        && let Some(v) = prev.as_ref().and_then(|p| p.totals.get(&uid))
                    {
                        d += *v;
                    }
                    (uid, d)
                })
                .collect();
            (Update { token, full: since == 0, rows, ..Default::default() }, start)
        } else {
            *collector = None;
            let u = self.pull_totals(src.node, since).await?;
            let started = start.checked_sub(u.age).ok_or_else(stale)?;
            if u.source != Some(src)
                || source(&*self.st().await?)? != src
                || started.elapsed() >= FRESH
            {
                return Err(stale());
            }
            (u, started)
        };
        if u.full {
            let mut report = Report {
                source: src,
                started,
                token: u.token,
                totals: BTreeMap::new(),
                total: Usage::default(),
                history: VecDeque::new(),
            };
            report.replace(u, started, false);
            tx.send_replace(Some(report));
        } else {
            tx.send_modify(|r| r.as_mut().unwrap().replace(u, started, local));
        }
        Ok(())
    }

    /// A reset arms tracking *before* the scan. Replay absolute replacements afterward:
    /// a change concurrent with a page can be in either or both, including deletion.
    async fn contribution(
        &self,
        leader: NodeId,
        g: u32,
        e: u64,
        since: u64,
    ) -> Result<Update, ApiError> {
        let mut u = self.poll_usage(leader, Some(g), since, "").await?;
        if !u.full {
            return Ok(u);
        }
        let (prefix, to) = (key(g, ""), key(g + 1, ""));
        let mut from = prefix.clone();
        loop {
            let rows = self.page_of(g, e, &from, &to, PAGE).await?;
            let more = core::more(&rows, PAGE);
            if more {
                from = rows.last().unwrap().0.clone();
                from.push(0);
            }
            for (k, v) in rows {
                let uid = k.strip_prefix(&prefix[..]).ok_or_else(stale)?;
                let uid = std::str::from_utf8(uid).map_err(|_| stale())?;
                u.rows.push((uid.into(), Usage::decode(&v)?));
            }
            if !more {
                break;
            }
        }
        let changes = self.poll_usage(leader, Some(g), u.token, "").await?;
        if changes.full {
            return Err(stale());
        }
        u.rows.extend(changes.rows);
        u.token = changes.token;
        Ok(u)
    }

    async fn pull_totals(&self, leader: NodeId, since: u64) -> Result<Update, ApiError> {
        let mut u = self.poll_usage(leader, None, since, "").await?;
        if u.more {
            while u.more {
                let after = &u.rows.last().ok_or_else(stale)?.0;
                let next = self.poll_usage(leader, None, 0, after).await?;
                u.rows.extend(next.rows);
                u.more = next.more;
            }
            // A collector may have published mid-scan. Reconcile from the first page's
            // cursor, or discard this baseline if even that cursor has fallen out.
            let changes = self.poll_usage(leader, None, u.token, "").await?;
            if changes.full {
                return Err(stale());
            }
            u.rows.extend(changes.rows);
            u.token = changes.token;
        }
        Ok(u)
    }

    /// A poll is addressed to a particular node and bound to its reply slot. If it moves
    /// or times out the next tick uses the new topology; never retry a draining cursor.
    async fn poll_usage(
        &self,
        to: NodeId,
        group: Option<u32>,
        since: u64,
        after: &str,
    ) -> Result<Update, ApiError> {
        if to == self.id() {
            return self.usage_local(to, group, since, after).await;
        }
        let (slot, rx) = self.0.register(READ_TIMEOUT, Some(to), None);
        let f = Frame::Usage { id: slot.id, group, since, after: after.into() };
        if self.send(to, &f)
            && let Ok(Frame::Reply { result, .. }) = rx.await
        {
            return repl::decode(&result?).ok_or_else(stale);
        }
        Err(stale())
    }

    pub(super) async fn usage_local(
        &self,
        from: NodeId,
        group: Option<u32>,
        since: u64,
        after: &str,
    ) -> Result<Update, ApiError> {
        let st = self.state().ok_or_else(stale)?;
        let src = source(&st)?;
        if let Some(g) = group {
            if src.node != from || st.groups.get(g as usize).is_none_or(|x| x.leader != self.id()) {
                return Err(stale());
            }
            let k = core_of(&Some(st), g, self.0.cores.len());
            return self.ask(k, |tx| CoreIn::Usage(g, since, tx), READ_TIMEOUT).await;
        }
        let r = self.0.usage.get().ok_or_else(stale)?.borrow();
        let r = r
            .as_ref()
            .filter(|r| src.node == self.id() && src == r.source && r.started.elapsed() < FRESH);
        Ok(r.ok_or_else(stale)?.page(since, after))
    }

    /// Placement must neither wait for a poll nor scan every tenant on each registration.
    pub(crate) fn cell_usage(&self) -> Option<Usage> {
        let r = self.0.usage.get()?.borrow();
        r.as_ref().filter(|r| r.started.elapsed() < FRESH).map(|r| r.total)
    }

    fn sample(&self, uid: &str) -> Option<(Instant, Usage)> {
        let r = self.0.usage.get()?.borrow();
        let r = r.as_ref().filter(|r| r.started.elapsed() < FRESH)?;
        let u = r.totals.get(uid).copied().unwrap_or_default();
        // Different sample times can briefly show a delete before the corresponding create.
        Some((r.started, Usage { objects: u.objects.max(0), bytes: u.bytes.max(0) }))
    }

    /// A missing UID means zero only in a complete, fresh report.
    pub fn usage(&self, uid: &str) -> Result<Usage, ApiError> {
        self.sample(uid).map(|(_, u)| u).ok_or_else(stale)
    }

    /// Snapshot for one request. Staleness is enforced only once the write's growth is known.
    pub fn quota(&self, uid: &str, objects: Option<u64>, storage_mb: Option<u64>) -> Quota {
        if objects.is_none() && storage_mb.is_none() {
            return Quota::default();
        }
        let bytes = storage_mb.map(|n| n.saturating_mul(MB));
        Quota(Some(Arc::new(Limits { objects, bytes, sample: self.sample(uid) })))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/node_usage.rs"]
mod tests;
