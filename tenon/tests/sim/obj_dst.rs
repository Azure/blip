//! cluster_dst's harness (real coordinators, Hosts, sim net/disk/clock, crash / power-failure /
//! partition / membership nemesis) running the production `ObjMachine` + `apply_fn` with real
//! object ops (create, update with resourceVersion, merge/JSON patch, delete, finalizers) on two
//! types x two namespaces, routed by `node::route`, transactions of one group, and cross-group
//! ones driven step by step with the resolver's runs (`Txd`). Checks: per-key sequential history
//! (each effect read the previous committed record), create_rev, OCC of acked updates,
//! durability and real-time order of acked ops, replicas' `d g` == replay of the committed
//! effects, type index rows consistent with object rows, and cross-group transactions atomic,
//! applied once, isolated, and finished (`txn_check`).

use super::check::{Rec, World};
use super::cluster_dst::{ERRS, Harness, Lsmc, OWN, P, PAct, Wl, check_mutants, run_with, vacuity};
use super::for_seeds;
use crate::api::Identity;
use crate::error::ApiError;
use crate::node::core::{self, Moves, Topo};
use crate::node::machine::{
    self, Batch, Hold, Item, MOp, ObjMachine, Step, Submit, apply_fn, slim,
};
use crate::obj::{self, Ctx, Key, Op, Outcome, Record};
use crate::repl::coord::ClusterState;
use crate::repl::group::{Entry, Error};
use crate::repl::host::{Frame, Host};
use crate::repl::{NodeId, Rng};
use crate::store::Options;
use serde_bytes::ByteBuf;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use watch_dst::Watch;

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// A served type-index scan: group, its applied index, `[from, to)`, rows, returned horizon,
/// page limit.
type Scan = (u32, usize, Vec<u8>, Vec<u8>, Rows, u64, usize);
thread_local!(static SCANS: RefCell<Vec<Scan>> = const { RefCell::new(vec![]) });
/// A paged type list: type, topology epoch (as its continue token carries), `Store::scan_page`
/// cursor, pages, ended: Some(true) done, Some(false) 410.
type List = (&'static str, u64, Vec<u8>, Vec<Page>, Option<bool>);
/// Group, rows, epochs in the serving core's topology, the serving node's applied index per
/// group (None: not a local replica of g's home, or mid-snapshot).
type Page = (u32, Rows, usize, Vec<Option<usize>>);
thread_local!(static LISTS: RefCell<[Vec<List>; 2]> = const { RefCell::new([vec![], vec![]]) });
// Lists done, 410s, done with a page during a move, done across a prune, stable keys checked.
thread_local!(static LISTED: RefCell<[u64; 5]> = const { RefCell::new([0; 5]) });
// Client retries (set by the obj_dst* sweeps only: they move trajectories, so mutant runners and
// `regress` replays keep them off).
thread_local!(static RETRY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
// Object keys ops pick from (the exhaustive scopes' few).
thread_local!(pub(super) static KEYS: std::cell::Cell<usize> = const { std::cell::Cell::new(24) });

/// Horizon state (watch_dst off): the horizon, (time, applied rev) samples, and a queued scan
/// (type, cursor R, horizon when queued).
#[derive(Default)]
pub(super) struct Hz(u64, VecDeque<(u64, u64)>, Option<(&'static str, u64, u64)>);

/// As `Core::run`: serve the scan queued last step with the horizon read after it, raise
/// the horizon to the newest rev applied `RET` ago, queue a scan from near the horizon.
fn horizon(h: &Host<ObjMachine>, z: &mut Hz, t: &core::TopoV, now: u64) {
    const RET: u64 = 30 * crate::repl::group::PERIOD;
    let (l, gs) = (&h.lsm, h.state.as_ref().map_or(0, |s| s.groups.len() as u32));
    let a = |g| crate::repl::host::stored_applied(&l.borrow(), g).unwrap();
    let g = (now / 4 % gs.max(1) as u64) as u32;
    let s = crate::repl::host::key(b's', g, &[]);
    let local = h.group(g).is_some_and(|x| x.is_leader()) && l.borrow().get(&s).unwrap().is_none();
    let mut reads = vec![];
    let e = t.0.last().map_or(0, |e| e.e);
    // Pages of 3 on odd steps (a page is the prefix of the full scan).
    let n = [1000, 3][now as usize / 4 % 2];
    let mut rx = None;
    let mut scan = None;
    if let Some((typ, r, h0)) = z.2.take().filter(|_| local) {
        let (tx, r2) = tokio::sync::oneshot::channel();
        let (from, to) = (obj::type_index_key(typ, r), obj::prefix_end(&obj::type_prefix(typ)));
        reads.push((true, (core::Held::Scan(g, e, from.clone(), to.clone(), n, tx), h0)));
        (rx, scan) = (Some(r2), Some((from, to)));
    }
    core::serve_reads(&l.borrow(), &mut z.0, t, h, reads, &mut |_, _| {});
    if let (Some(mut rx), Some((from, to))) = (rx, scan)
        && let (Ok(Ok((rows, hz))), Some(ai)) = (rx.try_recv(), a(g))
    {
        // A snapshot can advance the horizon while the read is queued. Even a page
        // with no affected tombstones must tell the client its cursor is too old.
        assert!(hz >= l.borrow().horizon(), "g{g} scan returned a stale horizon");
        SCANS.with(|x| x.borrow_mut().push((g, ai.0, from, to, rows, hz, n)));
    }
    let rev = (0..gs).filter_map(|g| a(g).map(|a| a.1)).max().unwrap_or(0);
    z.1.push_back((now, rev));
    if let Some(new) = core::advance(&mut z.1, now.checked_sub(RET), z.0) {
        core::raise(&AtomicU64::new(0), &mut l.borrow_mut(), &mut z.0, new);
    }
    if now % 4 == 3 {
        let typ = ["demo/widgets", "apps/things"][now as usize / 4 % 2];
        z.2 = Some((typ, (z.0 + now % 64).saturating_sub(32), z.0));
    }
}

/// Two clients request pages of 2 on a quarter of the steps. As in `Store::scan_page`, the
/// cursor selects an owner whose leader must serve the list's epoch. A short page ends its
/// group (`core::more`, as in `Store::pages`). A newer epoch makes the token stale and the
/// list ends with 410 (`api::list`).
fn lists(h: &Host<ObjMachine>, t: &core::TopoV) {
    let Some(st) = &h.state else { return };
    let (l, ep) = (&h.lsm, st.topo.last().map_or(0, |t| t.e));
    let page = |ls: &mut Vec<List>| {
        if ls.last().is_none_or(|x| x.4.is_some()) {
            let typ = ["demo/widgets", "apps/things"][ls.len() % 2];
            ls.push((typ, ep, obj::type_prefix(typ), vec![], None));
        }
        let (typ, e, cur, pages, end) = ls.last_mut().unwrap();
        let (lo, mut c) = (obj::type_prefix(typ), cur.clone());
        let snap = |g| l.borrow().get(&crate::repl::host::key(b's', g, &[])).unwrap();
        let Some(g) = crate::node::page_group(&st.owners(), &lo, &mut c) else {
            *end = (ep >= *e).then_some(ep == *e);
            return;
        };
        if !h.group(g).is_some_and(|x| x.is_leader()) || snap(g).is_some() {
            return;
        }
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let sealed = |g| h.group(g).map_or(0, |x| x.machine.sealed);
        let s = core::Held::Scan(g, *e, c.clone(), obj::prefix_end(&lo), 2, tx);
        core::serve(&l.borrow(), (0, 0), t, sealed, true, s, &mut |_, _| {});
        match rx.try_recv() {
            Ok(Ok((rows, _))) => {
                // Keys stay in their home: only its groups wrote the rows of g's keys.
                let a = |x| {
                    let local = h.group(x).is_some() && core::home(t, x) == core::home(t, g);
                    let a = local.then(|| crate::repl::host::stored_applied(&l.borrow(), x));
                    a?.unwrap().filter(|_| snap(x).is_none()).map(|a| a.0)
                };
                let ap = (0..st.groups.len() as u32).map(a).collect();
                crate::node::page_past(&lo, g, &mut c, &rows);
                if !core::more(&rows, 2) {
                    c = crate::node::in_group(&lo, g + 1);
                }
                *cur = c;
                pages.push((g, rows, t.0.len(), ap));
            }
            Ok(Err(x)) if x.code == 1 && ep > *e => *end = Some(false),
            _ => {}
        }
    };
    LISTS.with_borrow_mut(|[regular, slow]| {
        page(regular);
        // Start one extra list per move. Hold its first continuation until the old routing
        // table is pruned. If another move wins the race, exercise the usual stale-token path.
        let moving = t.0.len() > 1;
        let ready = match slow.last() {
            Some((_, e, _, pages, None)) => ep > *e || (ep == *e && (pages.is_empty() || !moving)),
            last => moving && last.is_none_or(|l| l.1 < ep),
        };
        if ready {
            page(slow);
        }
    });
}

fn okey(i: usize) -> Key {
    let (group, plural) = [("demo", "widgets"), ("apps", "things")][i % 2];
    Key {
        tenant: String::new(),
        group: group.into(),
        plural: plural.into(),
        ns: ["a", "b"][i / 2 % 2].into(),
        name: format!("o{}", i / 4),
    }
}

/// Things' declared indexes (transactions on: their changes are mostly in other groups):
/// `c` by label `c`, and the unique `u` by label `d`.
fn ixs(key: &Key) -> Arc<[obj::Index]> {
    let ix = |name: &str, label: &str, unique| obj::Index {
        name: name.into(),
        fields: vec![["metadata", "labels", label].map(Into::into).into()],
        unique,
        fleet_unique: false,
    };
    match key.group == "apps" && TXNS.get() {
        true => Arc::new([ix("c", "c", false), ix("u", "d", true)]),
        false => Arc::new([]),
    }
}

fn ctx(key: &Key) -> Ctx {
    let ident = Identity { user: "admin".into(), groups: vec!["system:masters".into()] };
    Ctx { ident, indexes: ixs(key), ..Ctx::default() }
}

/// An op's writes (a transaction's of one group, in order), whose outcomes it replies; none for
/// a cross-group transaction's step (`Txd`).
fn writes(op: &MOp) -> Vec<&Submit> {
    match op {
        MOp::Op(s) => vec![s],
        MOp::Txn { step: Step::One, items } => (items.iter())
            .filter_map(|i| match i {
                Item::Write(s) => Some(&**s),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

type Res = Result<Vec<Outcome>, ApiError>;

/// The client's last seen resourceVersion of key i.
fn known(w: &World<MOp, Res>, i: usize) -> Option<u64> {
    let key = okey(i);
    w.ops.values().rev().find_map(|o| match &o.res {
        Some(Ok(Ok(outs))) => (writes(&o.op).into_iter().zip(outs))
            .find(|(s, _)| *s.op.key() == key)
            .map(|(_, out)| out.record.rev),
        _ => None,
    })
}

fn key_of(op: &MOp) -> &Key {
    writes(op)[0].op.key()
}

/// The compared content of a record (a folded merge chain differs from the evaluated record only
/// in `chain`).
fn sem(r: Option<&Record>) -> Option<(u64, u64, &[String], Option<&Value>)> {
    r.map(|r| (r.rev, r.create_rev, &r.pairs[..], r.object()))
}

// Check the generated workload's semantics independently of obj::plan. Replicas can
// agree on the same wrong value, including after replays and changes of ownership.
fn check_transition(old: Option<&Value>, new: &Record) {
    let Some(o) = new.object() else {
        assert!(old.is_some(), "deleted absent object at {}", new.rev);
        return;
    };
    let m = &o["metadata"];
    assert_eq!(m["resourceVersion"], new.rev.to_string());
    let Some(old) = old else {
        assert_eq!(m["generation"], 1);
        assert!(m["uid"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(m["deletionTimestamp"].is_null());
        return;
    };
    let prev = &old["metadata"];
    for field in ["uid", "namespace", "name", "creationTimestamp"] {
        assert_eq!(m[field], prev[field], "{field} changed at {}", new.rev);
    }
    if !prev["deletionTimestamp"].is_null() {
        assert_eq!(m["deletionTimestamp"], prev["deletionTimestamp"]);
    }
    let changed = old["spec"] != o["spec"] || m["deletionTimestamp"] != prev["deletionTimestamp"];
    assert_eq!(m["generation"], prev["generation"].as_u64().unwrap() + u64::from(changed));
}

/// Locks and commit records older than this (ms) are resolved (`node::TXN_TIMEOUT`).
const STUCK: u64 = 2_000;

/// A cross-group transaction the harness drives as `Store::txn2` does, a step at a time: a step
/// goes to its key's group as that group's next op (`txn_step`). Or a resolver's run, for one
/// found stuck (`machine::stuck`; no items). Some are abandoned at a step (the resolver must
/// end them), some delay their Decide past `STUCK` (and their deadline: the resolver aborts
/// them first, or their commit fails), some
/// repeat their Prepares and Finish after their commit (locking above it: never applied).
#[derive(Default)]
struct Txd {
    tx: u64,
    primary: Vec<u8>,
    /// The primary's items; each other group's.
    mine: Vec<Item>,
    preps: Vec<Vec<Item>>,
    /// The keys to finish (the other groups', or the stuck ones); the commit record's parts.
    keys: Vec<Vec<u8>>,
    parts: Vec<ByteBuf>,
    /// 0 Prepare, 1 Decide, 2 an abort's (its outcome), 3 Finish, 4 Prepare again, 5 Finish
    /// again, 6 Forget, 7 done.
    phase: u8,
    at: u64,
    /// Committed or not, as the driver learned it (None: unknown).
    seen: Option<bool>,
    /// Steps due (to the group of their key), and in flight (op ids).
    todo: Vec<(Vec<u8>, Step, Vec<Item>)>,
    wait: Vec<u64>,
    /// No Decide before (a slow driver); no commit after (`Step::Decide`).
    hold: u64,
    until: u64,
}

thread_local! {
    static TXS: RefCell<Vec<Txd>> = const { RefCell::new(vec![]) };
    /// When the resolver last looked; draining (no new transactions).
    static SCAN: Cell<(u64, bool)> = const { Cell::new((0, false)) };
    /// Transactions on (not in the exhaustive scopes).
    pub(super) static TXNS: Cell<bool> = const { Cell::new(true) };
    /// Ops that needed a transaction (`NeedsTxn`) and got one.
    static NEEDED: RefCell<BTreeSet<u64>> = const { RefCell::new(BTreeSet::new()) };
    /// Summed over runs: transactions, committed, aborted (as their drivers saw them),
    /// resolver runs, resolver commits, Prepares repeated after a commit, ops planned again
    /// as transactions for their index changes, index member rows at the end.
    static TXSTAT: Cell<[u64; 8]> = const { Cell::new([0; 8]) };
}

fn stat(i: usize) {
    let mut s = TXSTAT.get();
    s[i] += 1;
    TXSTAT.set(s);
}

impl Txd {
    fn prepare(&mut self) {
        let primary: ByteBuf = self.primary.clone().into();
        for is in self.preps.clone() {
            let (tx, primary) = (self.tx, primary.clone());
            self.todo.push((is[0].key(), Step::Prepare { tx, primary }, is));
        }
    }

    fn decide(&mut self, commit: bool) {
        let parts = if commit { self.parts.clone() } else { vec![] };
        let (tx, primary) = (self.tx, self.primary.clone().into());
        let until = self.until;
        let step = Step::Decide { tx, primary, commit, parts, until };
        let items = if commit { self.mine.clone() } else { vec![] };
        self.todo.push((self.primary.clone(), step, items));
        self.phase = 2 - commit as u8;
    }

    fn finish(&mut self, at: u64, phase: u8) {
        (self.at, self.phase) = (at, phase);
        for k in &self.keys {
            let keys = vec![k.clone().into()];
            self.todo.push((k.clone(), Step::Finish { tx: self.tx, at, keys }, vec![]));
        }
    }

    /// `op` again (not applied, or repeatable).
    fn again(&mut self, op: &MOp) {
        let MOp::Txn { step, items } = op else { return };
        match step {
            Step::Finish { tx, at, keys } => {
                for k in keys {
                    let (tx, at, keys) = (*tx, *at, vec![k.clone()]);
                    self.todo.push((k.to_vec(), Step::Finish { tx, at, keys }, vec![]));
                }
            }
            Step::Prepare { .. } => self.todo.push((items[0].key(), step.clone(), items.clone())),
            _ => self.todo.push((self.primary.clone(), step.clone(), items.clone())),
        }
    }

    /// Moves on once its steps in flight are answered.
    fn advance(&mut self, ops: &BTreeMap<u64, Rec<MOp, Res>>, r: &mut Rng, now: u64, drain: bool) {
        let busy = |i: &u64| ops[i].res.is_none();
        if self.phase == 7 || !self.todo.is_empty() || now < self.hold || self.wait.iter().any(busy)
        {
            return;
        }
        let phase = self.phase;
        let (mut outs, mut fail, mut unknown) = (vec![], false, false);
        for i in std::mem::take(&mut self.wait) {
            let o = &ops[&i];
            match &o.res {
                Some(Ok(Ok(v))) => outs.push(v),
                // Not applied: NotLeader; Stale, unless its items need a new plan (an abort).
                Some(Err(Error::NotLeader)) => self.again(&o.op),
                Some(Ok(Err(e)))
                    if e.code == 0 || (e.code == 1 && matches!(phase, 2 | 3 | 5 | 6)) =>
                {
                    self.again(&o.op)
                }
                Some(Ok(Err(e))) if e.code != 500 && e.code != 504 => fail = true,
                _ if phase < 2 => unknown = true,
                // Repeatable.
                _ => self.again(&o.op),
            }
        }
        match phase {
            0 if fail || unknown => {
                self.todo.clear();
                self.seen = Some(false);
                self.finish(0, 3);
            }
            _ if !self.todo.is_empty() => return,
            0 if self.hold == 0 && !drain && r.below(8) == 0 => {
                self.hold = now + STUCK + 1_000;
                return;
            }
            0 => self.decide(true),
            1 if unknown => self.decide(false),
            1 => {
                let at = outs.first().and_then(|v| v.last()).map_or(0, |o| o.record.rev);
                self.seen = Some(at > 0);
                stat(1 + (at == 0) as usize);
                self.finish(at, 3);
            }
            2 => {
                let at = outs.first().and_then(|v| v.last()).map_or(0, |o| o.record.rev);
                if at > 0 {
                    self.seen.get_or_insert(true);
                    if self.mine.is_empty() {
                        stat(4);
                    }
                }
                self.finish(at, 3);
            }
            3 if self.at > 0 && !self.preps.is_empty() && r.below(4) == 0 => {
                stat(5);
                self.prepare();
                self.phase = 4;
            }
            4 => self.finish(self.at, 5),
            3 | 5 if self.at > 0 && !self.parts.is_empty() => {
                let (tx, primary) = (self.tx, self.primary.clone().into());
                let forget = Step::Forget { tx, primary };
                self.todo.push((self.primary.clone(), forget, vec![]));
                self.phase = 6;
            }
            _ => self.phase = 7,
        }
        // Abandoned (a driver that died): the resolver ends it.
        if self.phase != phase && self.phase < 7 && r.below(12) == 0 {
            self.todo.clear();
            self.phase = 7;
        }
    }
}

/// Transactions to resolve (`machine::stuck`) in the groups led by their view's leaders.
fn stuck(h: &mut Harness<ObjMachine>, v: &ClusterState, old: u64) -> Vec<machine::Stuck> {
    let mut out = vec![];
    for (g, gr) in v.groups.iter().enumerate() {
        if let Some(P::Host(x, (t, ..))) = h.sim.node(gr.leader)
            && x.group(g as u32).is_some_and(|y| y.is_leader())
        {
            out.extend(machine::stuck(&x.lsm.borrow(), &t.borrow(), g as u32, old));
        }
    }
    out
}

/// Every transaction moved on, and the resolver's runs started (every 500 ms).
fn txn_advance(h: &mut Harness<ObjMachine>, v: &ClusterState) {
    let (now, (scan, drain)) = (h.sim.now, SCAN.get());
    if now >= scan + 500 {
        SCAN.set((now, drain));
        let found = stuck(h, v, now.saturating_sub(STUCK));
        TXS.with_borrow_mut(|txs| {
            for (tx, primary, keys, d) in found {
                if txs.iter().any(|t| t.tx == tx && t.phase < 7 && t.mine.is_empty()) {
                    continue;
                }
                stat(3);
                let mut t = Txd { tx, primary, keys, ..Default::default() };
                match d {
                    Some(d) => {
                        t.parts = t.keys.iter().map(|k| k.clone().into()).collect();
                        t.finish(d, 3);
                    }
                    None => t.decide(false),
                }
                txs.push(t);
            }
        });
    }
    let rng = &mut h.sim.rng;
    TXS.with_borrow_mut(|txs| {
        for t in txs.iter_mut() {
            t.advance(&h.w.ops, rng, now, drain);
        }
    });
}

/// The next transaction step due in group g (every transaction moved on first), or, for one op
/// id in 5, a new transaction's Prepare there.
fn txn_step(h: &mut Harness<ObjMachine>, id: u64, g: usize) -> Option<MOp> {
    let v = h.view()?;
    txn_advance(h, &v);
    let pop = |txs: &mut Vec<Txd>| {
        let here = |k: &[u8]| crate::node::route(&v, k) as usize == g;
        let t = txs.iter_mut().find(|t| t.todo.iter().any(|x| here(&x.0)))?;
        let i = t.todo.iter().position(|x| here(&x.0))?;
        let (_, mut step, items) = t.todo.remove(i);
        // Every key of g in one Finish.
        if let Step::Finish { keys, .. } = &mut step {
            let fin = |x: &(Vec<u8>, Step, _)| here(&x.0) && matches!(x.1, Step::Finish { .. });
            while let Some(j) = t.todo.iter().position(fin) {
                keys.push(t.todo.remove(j).0.into());
            }
        }
        t.wait.push(id);
        Some(MOp::Txn { step, items })
    };
    if let Some(op) = TXS.with_borrow_mut(pop) {
        return Some(op);
    }
    let live = TXS.with_borrow(|txs| txs.iter().filter(|t| t.phase < 7).count());
    if !TXNS.get() || SCAN.get().1 || live >= 6 {
        return None;
    }
    // A client write whose index changes are in other groups, again as a transaction
    // (`Store::replan`). (Not a client transaction: one of its writes may be a delete of a
    // terminating object, which writes nothing, and `txn_check` wants all or none.)
    let need = |(i, o): (&u64, &Rec<MOp, Res>)| match (&o.op, &o.res) {
        (MOp::Op(s), Some(Ok(Err(e)))) if e.code == 3 && !NEEDED.with_borrow(|n| n.contains(i)) => {
            Some((*i, s.clone(), e.clone()))
        }
        _ => None,
    };
    let t = match h.w.ops.iter().rev().take(32).find_map(need) {
        Some((i, s, e)) => {
            NEEDED.with_borrow_mut(|n| n.insert(i));
            let items = vec![Item::Write(s)];
            let cs = machine::needed(&e).into_iter();
            let cs = cs.map(|(k, c)| (k.into_vec(), c)).collect();
            let items = machine::planned(&items, &cs, |k| crate::node::route(&v, k));
            stat(6);
            txd(&v, id + 1, items, h.sim.now + STUCK)
        }
        None if id % 5 == 3 && live < 4 => new_txn(h, &v, id, g)?,
        None => return None,
    };
    TXS.with_borrow_mut(|txs| {
        txs.push(t);
        pop(txs)
    })
}

/// A transaction of `items` as `Store::txn2` plans it in view v: the first write's group
/// commits it (`mine`), every other one Prepares its items.
fn txd(v: &ClusterState, tx: u64, items: Vec<Item>, until: u64) -> Txd {
    let at = |k: &[u8]| crate::node::route(v, k) as usize;
    let p = items.iter().find(|i| matches!(i, Item::Write(_))).map(Item::key);
    let primary = p.unwrap_or_default();
    let mut by: BTreeMap<usize, Vec<Item>> = BTreeMap::new();
    for i in items {
        by.entry(at(&i.key())).or_default().push(i);
    }
    let mine = by.remove(&at(&primary)).unwrap_or_default();
    let w = |is: &Vec<Item>| is.iter().any(|i| !matches!(i, Item::Cond(..)));
    let ks = |is: &Vec<Item>| is.iter().map(Item::key).collect::<Vec<_>>();
    let mut t = Txd {
        tx,
        primary,
        mine,
        keys: by.values().flat_map(ks).collect(),
        parts: (by.values().filter(|is| w(is)).flat_map(ks)).map(Into::into).collect(),
        preps: by.into_values().collect(),
        until,
        ..Default::default()
    };
    stat(0);
    t.prepare();
    t
}

/// A transaction with a Prepare due in g: a condition on a third key (maybe), on the things
/// with a label `c` (maybe, at its version as the value's group leader applied it), a write of
/// a key of another group (the primary), and a write or condition of a key of g. Its writes set
/// `spec.t` to its tx (`txn_check`); its creates' index changes are planned.
fn new_txn(h: &mut Harness<ObjMachine>, v: &ClusterState, id: u64, g: usize) -> Option<Txd> {
    let n = KEYS.get();
    let at = |i: &usize| crate::node::route(v, &okey(*i).data()) as usize;
    let here: Vec<usize> = (0..n).filter(|i| at(i) == g).collect();
    let there: Vec<usize> = (0..n).filter(|i| at(i) != g).collect();
    if here.is_empty() || there.is_empty() {
        return None;
    }
    let x = ["t", "0", "1", "2"][id as usize / 5 % 4];
    let vk = obj::value_key("apps", "c", &[x.into()]).unwrap();
    let vg = crate::node::route(v, &vk) as usize;
    let vrev = match h.sim.node(v.groups[vg].leader) {
        Some(P::Host(x, _)) => {
            let home = v.groups[vg].home;
            let r = x.lsm.borrow().get(&crate::node::in_group(&vk, home));
            r.ok().flatten().map_or(0, |b| obj::value_of(&b).0)
        }
        _ => 0,
    };
    let r = &mut h.sim.rng;
    let (a, b) =
        (here[r.below(here.len() as u64) as usize], there[r.below(there.len() as u64) as usize]);
    let (c, wa, wc) = (r.below(n as u64) as usize, r.below(2) == 0, r.below(2) == 0);
    let tx = id + 1;
    let write = |i| {
        let key = okey(i);
        let ctx = ctx(&key);
        let op = match known(&h.w, i) {
            Some(_) => Op::PatchMerge { key, patch: json!({"spec": {"t": tx}}) },
            None => Op::Create {
                key,
                // Half of them with the unique index's one value.
                object: match tx % 2 {
                    0 => json!({"metadata": {"labels": {"c": "t", "d": "t"}}, "spec": {"t": tx}}),
                    _ => json!({"metadata": {"labels": {"c": "t"}}, "spec": {"t": tx}}),
                },
            },
        };
        Item::Write(Arc::new(Submit { op, ctx, exp: vec![] }))
    };
    let cond = |i| Item::Cond(okey(i).data(), known(&h.w, i).unwrap_or(0));
    let mut items = vec![];
    if h.sim.rng.below(2) == 0 {
        items.push(Item::Cond(vk, vrev));
    }
    if c != a && c != b && wc {
        items.push(cond(c));
    }
    if !wa {
        items.push(cond(a));
    }
    items.push(write(b));
    if wa {
        items.push(write(a));
    }
    let mut cs = std::collections::HashMap::new();
    for i in &items {
        if let Item::Write(s) = i
            && let Op::Create { key, object } = &s.op
        {
            let p = obj::Plan::Put(object.clone(), None, obj::TenantAccess::Local);
            cs.insert(key.data(), obj::changes(&s.ctx, key, None, &p).unwrap());
        }
    }
    let items = machine::planned(&items, &cs, |k| crate::node::route(v, k));
    Some(txd(v, tx, items, h.sim.now + STUCK))
}

/// One fresh, unindexed widget per group. Stop on the event releasing the commit
/// reply: only the resolver (not this client) can finish the prepared writes.
pub(super) fn commit_all_groups(h: &mut Harness<ObjMachine>) {
    let v = h.view().unwrap();
    let tx = h.w.ops.len() as u64 + 1;
    let items = (0..v.groups.len()).map(|g| {
        let key = (0..65536)
            .step_by(2)
            .map(okey)
            .find(|k| crate::node::route(&v, &k.data()) as usize == g)
            .unwrap();
        let ctx = ctx(&key);
        let op = Op::Create { key, object: json!({"spec": {"t": tx}}) };
        Item::Write(Arc::new(Submit { op, ctx, exp: vec![] }))
    });
    let mut t = txd(&v, tx, items.collect(), h.sim.now + STUCK);
    let mut send = |t: &mut Txd| {
        for (key, step, items) in t.todo.drain(..) {
            let g = crate::node::route(&v, &key) as usize;
            let id = h.w.ops.len() as u64;
            h.submit_op(g, id, MOp::Txn { step, items });
            t.wait.push(id);
        }
        while h.w.busy() > 0 {
            assert!(h.sim.step() && h.sim.now < t.until, "transaction stalled: {:?}", t.wait);
            h.collect();
        }
        for id in t.wait.drain(..) {
            let res = &h.w.ops[&id].res;
            assert!(matches!(res, Some(Ok(Ok(_)))), "step {id}: {res:?}");
        }
    };
    send(&mut t);
    t.decide(true);
    send(&mut t);
    t.seen = Some(true);
    t.phase = 7;
    TXS.with_borrow_mut(|txs| txs.push(t));
}

/// The lock and commit record rows the committed logs leave.
fn left(w: &World<MOp, Res>) -> Vec<Vec<u8>> {
    let mut ents: Vec<&Entry> = w.log.iter().flat_map(|l| l.values()).collect();
    ents.sort_by_key(|e| e.rev);
    let mut rows = BTreeSet::new();
    for e in ents {
        let d = e.data.as_deref().filter(|d| core::seal_of(d).is_none());
        for (t, k, v) in d.and_then(crate::repl::decode::<Batch>).map_or(vec![], |b| b.muts) {
            match t != 1 && (k[4] == b'x' || (k[4] == b't' && v[0] == b'C')) {
                true => rows.insert(k.into_vec()),
                false => rows.remove(&k[..]),
            };
        }
    }
    rows.into_iter().collect()
}

/// Cross-group transactions (`TXS`), from the committed logs in rev order (`ents`) and every
/// key's records (`hist`). A transaction's writes applied all or none (none or all as its
/// driver learned), each once: those a Finish applied (it releases the transaction's locks)
/// and those of the primary (whose records set `spec.t` to it). At its commit point (its
/// primary's writes) its conditions held; a key it wrote in another group was not written
/// between its Prepare and its Finish. No lock or commit record is left.
fn txn_check(ents: &[(usize, &Entry)], hist: &BTreeMap<Vec<u8>, BTreeMap<u64, Record>>) {
    let mut locks: BTreeMap<Vec<u8>, BTreeSet<u64>> = BTreeMap::new();
    let (mut recs, mut prep, mut done) = (BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
    // Index values: their value row's rev from each entry on (None: deleted), its count, its
    // member rows.
    let mut vals: BTreeMap<Vec<u8>, BTreeMap<u64, Option<u64>>> = BTreeMap::new();
    let (mut counts, mut members) = (BTreeMap::new(), BTreeMap::<_, BTreeSet<_>>::new());
    let s = |k: &[u8]| String::from_utf8_lossy(k).into_owned();
    let t_of = |r: &Record| r.object().and_then(|o| o["spec"]["t"].as_u64());
    for (_, e) in ents {
        let d = e.data.as_deref().filter(|d| core::seal_of(d).is_none());
        let Some(b) = d.and_then(crate::repl::decode::<Batch>) else {
            continue;
        };
        let mut fin = None;
        // A commit record: the primary's writes are its transaction's.
        let dec = (b.muts.iter())
            .find(|(t, k, v)| k[4] == b't' && *t != 1 && v.first() == Some(&b'C'))
            .and_then(|m| obj::index_rev(&m.1));
        let mut vks = BTreeSet::new();
        for (t, k, v) in &b.muts {
            match k[4] {
                b'g' => {
                    let vk = obj::value_of_member(k).to_vec();
                    let r = (*t != 1).then(|| obj::value_of(v));
                    let ms = members.entry(vk.clone()).or_default();
                    match vk.len() == k.len() {
                        true => {
                            vals.entry(vk.clone()).or_default().insert(e.rev, r.map(|r| r.0));
                            counts.insert(vk.clone(), r.map_or(0, |r| r.1));
                        }
                        false if *t == 1 => drop(ms.remove(&k[..])),
                        false => drop(ms.insert(k.to_vec())),
                    }
                    vks.insert(vk);
                }
                b'x' => {
                    let hs: Vec<Hold> = match t {
                        1 => vec![],
                        _ => ciborium::de::from_reader(&v[..]).unwrap(),
                    };
                    let new: BTreeSet<u64> = hs.iter().map(|x| x.0).collect();
                    let old = locks.remove(&k[..]).unwrap_or_default();
                    let dk = [&[0; 4][..], &k[5..]].concat();
                    for tx in new.difference(&old) {
                        prep.entry((*tx, dk.clone())).or_insert(e.rev);
                    }
                    fin = fin.or(old.difference(&new).next().copied());
                    if !new.is_empty() {
                        locks.insert(k.to_vec(), new);
                    }
                }
                b't' if *t == 1 => drop(recs.remove(&k[..])),
                b't' if v[0] == b'C' => drop(recs.insert(k.to_vec())),
                _ => {}
            }
        }
        // Each entry changing an index value keeps its count (a unique index's at most 1).
        for vk in vks {
            let (n, m) = (counts.get(&vk).copied().unwrap_or(0), members[&vk].len());
            assert_eq!(n, m as u64, "rev {}: {} counts {n}, has {m}", e.rev, s(&vk));
            let ix = s(&vk[5..]).split('/').nth(1).map(String::from);
            assert!(n <= 1 || ix.as_deref() != Some("u"), "rev {}: {} has {n}", e.rev, s(&vk));
        }
        for x in &b.fx {
            let h = &hist[&x.key];
            let old = h.range(..x.rev).next_back().and_then(|p| t_of(p.1));
            let tx = fin.or(dec).or(t_of(&h[&x.rev]).filter(|t| old != Some(*t)));
            if let Some(tx) = tx {
                let w: &mut Vec<(Vec<u8>, u64)> = done.entry(tx).or_default();
                w.push((x.key.clone(), x.rev));
            }
        }
    }
    assert!(locks.is_empty(), "locks left: {locks:?}");
    assert!(recs.is_empty(), "commit records left: {recs:?}");
    TXS.with_borrow(|txs| {
        for t in txs.iter().filter(|t| !t.mine.is_empty()) {
            let ws = |is: &[Item]| -> BTreeSet<Vec<u8>> {
                let w = is.iter().filter(|i| matches!(i, Item::Write(_)));
                w.map(Item::key).collect()
            };
            let pw = ws(&t.mine);
            let all: BTreeSet<_> =
                (t.preps.iter().flat_map(|is| ws(is))).chain(pw.clone()).collect();
            let (tx, mut got) = (t.tx, done.get(&t.tx).cloned().unwrap_or_default());
            // One of a single group (a client write planned again, its index changes found in
            // its group after all) writes no commit record, nor its `spec.t`: at its Decide.
            if got.is_empty() && t.preps.is_empty() && t.at > 0 {
                let at = |k: &&Vec<u8>| hist.get(*k).is_some_and(|h| h.contains_key(&t.at));
                got = pw.iter().filter(at).map(|k| (k.clone(), t.at)).collect();
            }
            let keys: BTreeSet<_> = got.iter().map(|x| x.0.clone()).collect();
            assert_eq!(keys.len(), got.len(), "tx {tx}: a write applied twice: {got:?}");
            assert!(keys.is_empty() || keys == all, "tx {tx}: applied {got:?} of {all:?}");
            if let Some(c) = t.seen {
                assert_eq!(!keys.is_empty(), c, "tx {tx}: committed {c}, applied {got:?}");
            }
            let Some(d) = got.iter().filter(|x| pw.contains(&x.0)).map(|x| x.1).min() else {
                continue;
            };
            for i in t.mine.iter().chain(t.preps.iter().flatten()) {
                let Item::Cond(k, rv) = i else { continue };
                if k[4] == b'g' {
                    // An index condition: the value's members unchanged since rv (0: none).
                    let r = vals.get(k).and_then(|h| h.range(..d).next_back());
                    let cur = r.and_then(|x| *x.1);
                    assert!(
                        cur.map_or(*rv == 0, |c| c <= *rv),
                        "tx {tx}: index condition on {} at {rv} broken at {d}: {cur:?}",
                        s(k)
                    );
                    continue;
                }
                let r = hist.get(k).and_then(|h| h.range(..d).next_back());
                let cur = r.filter(|r| r.1.object().is_some()).map_or(0, |r| *r.0);
                assert_eq!(cur, *rv, "tx {tx}: condition on {} broken at {d}", s(k));
            }
            for (k, f) in got.iter().filter(|x| !pw.contains(&x.0)) {
                let p = prep.get(&(tx, k.clone())).copied().unwrap_or(u64::MAX);
                let w = hist[k].range(..f).next_back().map_or(0, |x| *x.0);
                assert!(
                    w < p,
                    "tx {tx}: {} written at {w} between Prepare {p} and Finish {f}",
                    s(k)
                );
            }
        }
    });
}

/// Declared indexes (`ixs`) after the drain, in the replayed rows: the member rows are exactly
/// the values of the live objects, each value row counts its members (it has one at least), and
/// a unique index's value has one.
fn index_check(rows: &Rows) {
    let full = |k: &[u8]| [&[0u8; 4][..], k].concat();
    let (mut want, mut vals) = (BTreeSet::new(), BTreeMap::new());
    for (k, v) in rows.iter().filter(|(k, _)| k[0] == b'd') {
        let key = obj::parse_data_key(&full(k)).unwrap();
        let Some(o) = obj::decode_record(v).and_then(|r| r.object().cloned()) else {
            continue;
        };
        let p = obj::Plan::Put(o, None, obj::TenantAccess::Local);
        for (m, _, u) in obj::changes(&ctx(&key), &key, None, &p).unwrap() {
            let n = vals.entry(obj::value_of_member(&m).to_vec()).or_insert((0, u));
            n.0 += 1;
            want.insert(m.into_vec());
        }
    }
    let g = rows.iter().filter(|(k, _)| k[0] == b'g');
    let (vs, ms): (Vec<_>, Vec<_>) = g.partition(|(k, _)| k.last() == Some(&1));
    let got: BTreeSet<Vec<u8>> = ms.iter().map(|(k, _)| full(k)).collect();
    let s = |k: &[u8]| String::from_utf8_lossy(k).into_owned();
    let diff: Vec<String> = got.symmetric_difference(&want).map(|k| s(k)).collect();
    assert!(diff.is_empty(), "index member rows differ from the objects': {diff:?}");
    let got: BTreeMap<Vec<u8>, u64> =
        (vs.iter()).map(|(k, v)| (full(k), obj::value_of(v).1)).collect();
    let counts: BTreeMap<Vec<u8>, u64> = vals.iter().map(|(k, v)| (k.clone(), v.0)).collect();
    assert_eq!(got, counts, "index value rows' counts");
    for (k, (n, u)) in &vals {
        assert!(!u || *n == 1, "unique index value {} has {n} members", s(k));
    }
    let mut st = TXSTAT.get();
    st[7] += want.len() as u64;
    TXSTAT.set(st);
}

impl Wl for ObjMachine {
    const SCALE: usize = 30;
    fn opts() -> Options {
        Options::new(obj::merge, obj::filter)
    }
    /// The core's topology copy, Seal proposer, its next op id, the accepted state version, the
    /// watch pipeline (watch_dst only).
    type X = (Topo, Moves, u64, u64, Option<Box<Watch>>, Hz);
    fn host(id: NodeId, lsm: Lsmc) -> (Host<Self>, Self::X) {
        let hz = core::load_horizon(&lsm.borrow());
        lsm.borrow_mut().set_horizon(hz);
        let (l2, topo) = (lsm.clone(), Topo::default());
        let t2 = topo.clone();
        let mk = move |g| ObjMachine::new(l2.clone(), g, t2.clone());
        let mut h = Host::new(id, super::cluster_dst::coords(), lsm, apply_fn, mk).unwrap();
        h.hmeta = Some(obj::meta_mutation);
        (h, (topo, Moves::default(), OWN, 0, Watch::new(id), Hz(hz, VecDeque::new(), None)))
    }
    /// As `Core::run`: topology from host-accepted states only, then `Moves::step`.
    fn post(h: &mut Host<Self>, x: &mut Self::X, now: u64, st: Option<&ClusterState>) {
        let set =
            |s: &ClusterState| core::TopoV::new(s.topo.clone(), s.groups.iter().map(|g| g.home));
        if crate::repl::bug(28) {
            // Injected bug 28: topology from any State frame, unchecked.
            if let Some(s) = st {
                *x.0.borrow_mut() = set(s);
            }
        } else if let Some(s) = h.state.as_ref().filter(|s| s.version != x.3) {
            // Once the old routing table disappears, reads no longer check the
            // losing group's Seal. Every remaining base holder must have it.
            if let [old, moving] = &x.0.borrow().0[..]
                && let [done] = &s.topo[..]
                && moving.e == done.e
                && s.nodes.get(&h.id).is_some_and(|n| !n.dead)
            {
                for (from, _) in crate::repl::coord::changed(&old.ranges, &moving.ranges) {
                    let g = &s.groups[from as usize];
                    if g.members.contains(&h.id)
                        && !g.new.contains(&h.id)
                        && !h.snaps().contains(&from)
                    {
                        assert!(
                            core::sealed(&h.lsm.borrow(), from).0 >= done.e,
                            "node {}: pruned epoch {} before g{from} Seal",
                            h.id,
                            done.e
                        );
                    }
                }
            }
            (*x.0.borrow_mut(), x.3) = (set(s), s.version);
            // Probe the actual point-read path as soon as routing changes. Even a
            // completed read-index round cannot replace the old owner's local Seal.
            if let [old, new] = &s.topo[..] {
                let l = h.lsm.borrow();
                for i in 0..KEYS.get() {
                    let key = okey(i).data();
                    let from = core::owner(&old.ranges, &key);
                    let to = core::owner(&new.ranges, &key);
                    if from != to && h.group(to).is_some() && core::sealed(&l, from).0 < new.e {
                        let (tx, mut rx) = tokio::sync::oneshot::channel();
                        let read = core::Held::Read(to, vec![key], tx);
                        let seal = |g| h.group(g).map_or(0, |x| x.machine.sealed);
                        core::serve(&l, (0, 0), &x.0.borrow(), seal, true, read, &mut |_, _| {});
                        assert!(
                            rx.try_recv().unwrap().is_err(),
                            "served g{to} before g{from} Seal"
                        );
                    }
                }
            }
        }
        let t = x.0.borrow().0.clone();
        x.1.step(h, &t, now, &mut x.2).unwrap();
        if x.4.is_none() {
            horizon(h, &mut x.5, &x.0.borrow(), now);
            if now.is_multiple_of(4) {
                lists(h, &x.0.borrow());
            }
        }
    }
    fn stream(
        h: &Host<Self>,
        x: &mut Self::X,
        now: u64,
        inp: Option<(NodeId, Frame)>,
        acts: &[PAct<Self>],
        flushed: bool,
    ) -> Vec<(NodeId, Frame)> {
        let Some(w) = x.4.as_mut() else { return vec![] };
        w.step(h, &x.0.borrow(), now, inp, acts, flushed)
    }
    fn own(x: &mut Self::X, id: u64) {
        x.1.sealing.retain(|_, i| *i != id);
    }
    fn keep(st: &ClusterState, gs: &[u32], k: &[u8], v: &[u8]) -> bool {
        let r = &st.topo.last().unwrap().ranges;
        core::row_owner(r, k, v).is_none_or(|o| gs.contains(&o))
    }
    fn probe(h: &mut Harness<Self>, id: u64, g: usize) -> MOp {
        // Use a fresh, unindexed key so no legitimate conflict or request to
        // replan across groups can masquerade as post-crash progress.
        let view = h.view().unwrap();
        let mut key = okey(0);
        for i in 0..1 << 16 {
            key.name = format!("probe-{id}-{i}");
            if crate::node::route(&view, &key.data()) as usize == g {
                let ctx = ctx(&key);
                let op = Op::Create { key, object: json!({"spec":{"x":id}}) };
                return MOp::Op(Arc::new(Submit { op, ctx, exp: vec![] }));
            }
        }
        panic!("no probe key for g{g}");
    }
    fn success(reply: &Res) -> bool {
        matches!(reply, Ok(out) if out.len() == 1 && out[0].record.rev != 0)
    }
    /// A cross-group transaction's step due in g (`txn_step`), else: one op in 8 (with a view
    /// of two keys of g) is a transaction: a condition on the first key at the client's last
    /// seen resourceVersion, then writes of both.
    fn op(h: &mut Harness<Self>, id: u64, g: usize) -> MOp {
        if let Some(op) = txn_step(h, id, g) {
            return op;
        }
        let v = h.view();
        let r = &mut h.sim.rng;
        let n = KEYS.get();
        let mut is = vec![r.below(n as u64) as usize];
        if let Some(v) = &v {
            let mine = |i: &usize| crate::node::route(v, &okey(*i).data()) as usize == g;
            let ks: Vec<usize> = (0..n).filter(mine).collect();
            is[0] = match ks.len() {
                0 => (n..1 << 16).find(mine).unwrap_or(is[0]),
                n => ks[r.below(n as u64) as usize],
            };
            // (By the op id: the draws of other ops stay as they were.)
            let j = ks.get((id / 8) as usize % ks.len().max(1)).filter(|_| id % 8 == 7);
            is.extend(j.filter(|&&j| j != is[0]));
        }
        // A client retrying the newest op whose outcome is indeterminate (group error, or
        // NotLeader/Stale/Timeout) as-is, if its key still routes to g.
        let undecided = |o: &&Rec<MOp, Res>| match &o.res {
            _ if writes(&o.op).is_empty() => false,
            Some(Err(_)) => true,
            Some(Ok(Err(e))) => e.code <= 1 || e.code == 504,
            _ => false,
        };
        let last = h.w.ops.values().rev().take(16).find(undecided);
        if let (Some(o), Some(v), true) = (last, &v, RETRY.get())
            && h.sim.rng.below(3) == 0
            && crate::node::route(v, &key_of(&o.op).data()) as usize == g
        {
            return o.op.clone();
        }
        let known: Vec<Option<u64>> = is.iter().map(|&i| known(&h.w, i)).collect();
        let r = &mut h.sim.rng;
        let mut one = |i: usize, known: Option<u64>| {
            let key = okey(i);
            let ctx = ctx(&key);
            let rv = (r.below(4) > 0).then(|| known.unwrap_or(r.below(id + 1)).to_string());
            let c = (id % 3).to_string();
            let fill = "p".repeat(300);
            let odd = id % 2 == 1;
            let label = if odd { Value::Null } else { json!(c) };
            let fins = if odd { Value::Null } else { json!(["f"]) };
            let op = match r.below(8) {
                // Things with the unique index's values too.
                0 | 7 => Op::Create {
                    object: match i % 2 {
                        0 => {
                            json!({"metadata": {"labels": {"c": c}}, "spec": {"x": id, "p": fill}})
                        }
                        _ => json!({"metadata": {"labels": {"c": c, "d": c}},
                            "spec": {"x": id, "p": fill}}),
                    },
                    key,
                },
                1 => Op::Update {
                    object: json!({"metadata": {"name": key.name, "labels": {"c": c}},
                        "spec": {"x": id, "p": fill}}),
                    key,
                    rv,
                },
                2 => Op::PatchMerge {
                    key,
                    patch: json!({"spec": {"x": id},
                        "metadata": {"labels": {"c": label}}}),
                },
                3 => Op::PatchMerge { key, patch: json!({"metadata": {"finalizers": fins}}) },
                4 => Op::PatchJson {
                    key,
                    patch: json!([{"op": "test", "path": "/metadata/resourceVersion", "value": rv},
                        {"op": "replace", "path": "/spec/x", "value": id},
                        {"op": "add", "path": "/metadata/labels/d", "value": c}]),
                },
                5 => Op::Delete { key, uid: None, rv },
                _ => Op::Delete { key, uid: None, rv: None },
            };
            Arc::new(Submit { op, ctx, exp: vec![] })
        };
        let ws: Vec<_> = is.iter().zip(&known).map(|(&i, &k)| one(i, k)).collect();
        match &ws[..] {
            [s] => MOp::Op(s.clone()),
            _ => {
                let cond = Item::Cond(okey(is[0]).data(), known[0].unwrap_or(0));
                let items = [cond].into_iter().chain(ws.into_iter().map(Item::Write));
                MOp::Txn { step: Step::One, items: items.collect() }
            }
        }
    }

    /// Independent replay of the effects' mutations (not via `apply_fn`).
    fn rows(log: &[&Entry]) -> Rows {
        let mut m: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for e in log.iter().filter_map(|e| e.data.as_deref()) {
            if core::seal_of(e).is_some() {
                continue;
            }
            let b = crate::repl::decode::<Batch>(e).expect("entry is not a Batch");
            let none = vec![];
            let fx = b.fx.iter().flat_map(|f| f.muts.iter().map(move |m| (m, &f.new)));
            for ((t, k, v), new) in fx.chain(b.muts.iter().map(|m| (m, &none))) {
                let k = k[4..].to_vec();
                match t {
                    0 => drop(m.insert(k, v.to_vec())),
                    3 => drop(m.insert(k, new.clone())),
                    1 => drop(m.remove(&k)),
                    _ => {
                        let n = obj::merge(&k, m.get(&k).map(|b| &b[..]), &[v]);
                        m.insert(k, n);
                    }
                }
            }
        }
        m.into_iter().collect()
    }

    /// Every type and shard index row names the object's current record; every object has its
    /// rows (shard rows: of defined types).
    fn check_rows(rows: &[(Vec<u8>, Vec<u8>)]) {
        let m: BTreeMap<&[u8], &[u8]> = rows.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        let full = |k: &[u8]| [&[0u8; 4][..], k].concat();
        let rec = |dk: &[u8]| m.get(&dk[4..]).and_then(|v| obj::decode_record(v));
        for (k, v) in &m {
            match k[0] {
                b'd' => {
                    let r = obj::decode_record(v).unwrap();
                    let dk = full(k);
                    let key = obj::parse_data_key(&dk).unwrap();
                    let entry = obj::index_entry(&r, &dk);
                    let mut tks = vec![obj::type_index_key(&key.typ(), r.rev)];
                    if key.group != obj::BUILTIN_GROUP {
                        let sp = obj::shard_prefix(&key.typ(), obj::index_value(&entry).1);
                        tks.push(obj::with_rev(sp, r.rev));
                    }
                    for tk in tks {
                        assert_eq!(
                            m.get(&tk[4..]),
                            Some(&&entry[..]),
                            "no index row {:?} for {r:?}",
                            String::from_utf8_lossy(&tk)
                        );
                    }
                }
                b'r' | b's' => {
                    let (tomb, shard, dk) = obj::index_value(v);
                    let (r, rev) = (rec(dk), obj::index_rev(k).unwrap());
                    // A shard row keeps a deletion when the object is created in another shard.
                    let left = |r: &Record| tomb && r.rev > rev && obj::record_shard(r) != shard;
                    let ok = r.as_ref().is_some_and(|r| {
                        (r.rev == rev && obj::index_entry(r, dk) == **v)
                            || (k[0] == b's' && left(r))
                    }) && (k[0] == b'r' || k[k.len() - 9] == shard);
                    assert!(ok, "dangling index row {:?} -> {r:?}", String::from_utf8_lossy(k));
                }
                _ => {}
            }
        }
    }

    fn begin() {
        SCANS.take();
        LISTS.take();
        TXS.take();
        SCAN.take();
        NEEDED.take();
    }

    /// Transactions driven (and stuck ones resolved) to their end, no new ones: no lock or
    /// commit record is left (`txn_check`).
    fn drain(h: &mut Harness<Self>) {
        SCAN.set((SCAN.get().0, true));
        if TXS.with_borrow(Vec::is_empty) {
            return;
        }
        let end = h.sim.now + 60_000;
        loop {
            h.sim.run_until(h.sim.now + 100);
            h.collect();
            let Some(v) = h.view() else { continue };
            txn_advance(h, &v);
            let due: BTreeSet<usize> = TXS.with_borrow(|txs| {
                let ks = txs.iter().flat_map(|t| &t.todo);
                ks.map(|x| crate::node::route(&v, &x.0) as usize).collect()
            });
            for g in due {
                h.submit(g);
            }
            let idle = TXS.with_borrow(|txs| txs.iter().all(|t| t.phase == 7));
            let left = left(&h.w);
            if idle && h.w.busy() == 0 && left.is_empty() {
                return;
            }
            assert!(h.sim.now < end, "transactions unresolved: {left:?}");
        }
    }

    fn check(h: &Harness<Self>, strict_rt: bool) {
        let w = &h.w;
        // rev -> (key, read record's rev, new record)
        let mut byrev = BTreeMap::new();
        // Per key in rev order across groups (a moved key's history spans its owners).
        let mut ents = vec![];
        for g in 0..w.log.len() {
            ents.extend(w.glog(g).into_iter().map(|e| (g, e)));
        }
        ents.sort_by_key(|x| x.1.rev);
        let mut hist: BTreeMap<Vec<u8>, BTreeMap<u64, Record>> = BTreeMap::new();
        // rev -> the topology epoch its effect was evaluated in
        let mut eps = BTreeMap::new();
        for &(g, e) in &ents {
            let Some(d) = e.data.as_deref().filter(|d| core::seal_of(d).is_none()) else {
                continue;
            };
            let b = crate::repl::decode::<Batch>(d).expect("entry is not a Batch");
            let s = w.revs[&e.rev].1;
            for x in b.fx {
                // Effects are at the entry's revisions: its own, then its empty slots'.
                let at = s + x.rev.saturating_sub(e.rev) as usize;
                assert!(
                    w.revs.get(&x.rev) == Some(&(g, at))
                        && (at == s || w.log[g][&at].data.is_none()),
                    "rev {}: g{g} effect at {} outside its revisions",
                    e.rev,
                    x.rev
                );
                // The evaluating group owned the key in the entry's epoch (one owner per epoch).
                if let Some(r) = h.epochs.get(&b.e) {
                    let o = core::owner(r, &x.key);
                    assert_eq!(
                        o as usize, g,
                        "rev {}: g{g} wrote a key of g{o} in epoch {}",
                        x.rev, b.e
                    );
                }
                let old = x.old.as_deref().map(|b| obj::decode_record(b).unwrap());
                let new = obj::decode_record(&x.new).unwrap();
                let versions = hist.entry(x.key.clone()).or_default();
                let prior = versions.values().next_back();
                check_transition(prior.and_then(Record::object), &new);
                let cur = prior.map(|c| slim(c, &new));
                // A tombstone below the reader's horizon reads as absent.
                let gone = old.is_none() && cur.as_ref().is_some_and(Record::is_tombstone);
                assert!(
                    gone || sem(old.as_ref()) == sem(cur.as_ref()),
                    "rev {} g{g}: read {old:?} not latest {cur:?}",
                    x.rev
                );
                assert_eq!(new.rev, x.rev, "record rev");
                let live = old.as_ref().and_then(Record::object).is_some();
                let cr = if live { old.as_ref().unwrap().create_rev } else { x.rev };
                assert_eq!(new.create_rev, cr, "create_rev at rev {}", x.rev);
                byrev.insert(x.rev, (x.key.clone(), old.map(|r| r.rev), new.clone()));
                eps.insert(x.rev, b.e);
                assert!(versions.insert(x.rev, new).is_none());
            }
        }
        let mut acked = vec![];
        for (id, o) in &w.ops {
            let (Some(Ok(Ok(outs))), ws) = (&o.res, writes(&o.op)) else {
                continue;
            };
            if ws.is_empty() {
                continue;
            }
            assert_eq!(ws.len(), outs.len(), "op {id}: outcomes");
            for (s, out) in ws.into_iter().zip(outs) {
                let (k, r) = (s.op.key(), out.record.rev);
                let Some((key, old, new)) = byrev.get(&r) else {
                    panic!("Durability: acked op {id} (rev {r}) lost")
                };
                assert!(
                    *key == k.data() && sem(Some(new)) == sem(Some(&out.record)),
                    "op {id}: acked {:?} != committed {new:?}",
                    out.record
                );
                // A repeated delete of a terminating object acks its current record (no write).
                if matches!(s.op, Op::Delete { .. }) && !new.is_tombstone() {
                    assert!(new.object().unwrap()["metadata"]["deletionTimestamp"].is_string());
                    continue;
                }
                let expected = match &s.op {
                    Op::Update { rv, .. } | Op::Delete { rv, .. } => rv.as_deref(),
                    Op::PatchJson { patch, .. } => patch[0]["value"].as_str(),
                    _ => None,
                };
                if let Some(rv) = expected {
                    assert_eq!(old.map(|o| o.to_string()).as_deref(), Some(rv), "OCC: op {id}");
                }
                if let Some(o) = new.object() {
                    assert_eq!(o["metadata"]["name"], k.name);
                    assert_eq!(o["metadata"]["namespace"], k.ns);
                    match &s.op {
                        Op::Create { object, .. } | Op::Update { object, .. } => {
                            assert_eq!(o["spec"], object["spec"])
                        }
                        Op::PatchMerge { patch, .. } if patch.get("spec").is_some() => {
                            assert_eq!(o["spec"]["x"], patch["spec"]["x"])
                        }
                        Op::PatchMerge { patch, .. } => {
                            assert_eq!(o["metadata"]["finalizers"], patch["metadata"]["finalizers"])
                        }
                        Op::PatchJson { patch, .. } => {
                            assert_eq!(o["spec"]["x"], patch[1]["value"]);
                            assert_eq!(o["metadata"]["labels"]["d"], patch[2]["value"]);
                        }
                        Op::Delete { .. } | Op::Register { .. } => unreachable!(),
                    }
                }
                acked.push((r, o.start, o.end.unwrap(), o.g));
            }
        }
        World::<MOp, Res>::rt(&acked, strict_rt);
        txn_check(&ents, &hist);
        index_check(&Self::rows(&ents.iter().map(|x| x.1).collect::<Vec<_>>()));
        // Error exactness: a 404/409 was evaluated at the rev of a no-effect entry of its group
        // between the group's acks before its start and after its end; at one such rev the key's
        // committed state must justify it (own earlier attempts of a retried op included).
        for (id, o) in &w.ops {
            let Some(Ok(Err(e))) = &o.res else { continue };
            let MOp::Op(s) = &o.op else { continue };
            // (A unique index's value taken: another key's state.)
            if e.message.contains("unique index") {
                continue;
            }
            let rv = match &s.op {
                Op::Update { rv, .. } | Op::Delete { rv, .. } => rv.as_ref(),
                _ => None,
            };
            let ok = |r: Option<&Record>| match (&*e.reason, r.and_then(Record::object)) {
                ("AlreadyExists", l) => l.is_some(),
                ("NotFound", l) => l.is_none(),
                ("Conflict", Some(_)) => rv.is_some_and(|v| *v != r.unwrap().rev.to_string()),
                ("Conflict", None) => false,
                _ => true,
            };
            let (end, g) = (o.end.unwrap(), o.g);
            let lo = acked.iter().filter(|a| a.3 == g && a.2 < o.start).map(|a| a.0);
            let hi = acked.iter().filter(|a| a.3 == g && a.1 > end).map(|a| a.0);
            let (lo, hi) = (lo.max().unwrap_or(0), hi.min().unwrap_or(u64::MAX));
            let h = hist.get(&key_of(&o.op).data());
            let at = |r: u64| h.and_then(|h| h.range(..r).next_back()).map(|x| x.1);
            let mut cands = w.log.get(g).into_iter().flat_map(|l| l.values());
            // (Not an empty slot of a transaction: an effect's revision.)
            let none = |x: &Entry| x.data.is_none() && !byrev.contains_key(&x.rev);
            assert!(
                cands.any(|x| none(x) && x.rev > lo && x.rev < hi && ok(at(x.rev))),
                "op {id} on {:?}: {e} unjustified in revs ({lo}, {hi})",
                key_of(&o.op)
            );
        }
        // A scan from R >= its returned horizon holds exactly the replayed rows in range.
        for (g, ai, from, to, got, hz, n) in SCANS.take() {
            let r = obj::index_rev(&from).unwrap();
            if r < hz || h.epochs.len() > 1 {
                continue;
            }
            let ents = w.log.get(g as usize).into_iter().flat_map(|x| x.values());
            let all = Self::rows(&ents.take(ai).collect::<Vec<_>>());
            let full = |k: &[u8]| [&[0u8; 4][..], k].concat();
            let want: Rows = all
                .into_iter()
                .filter(|(k, _)| (&from[..]..&to[..]).contains(&&full(k)[..]))
                .collect();
            let got: Rows = got.into_iter().map(|(k, v)| (full(&k[4..]), v)).collect();
            let mut want: Rows = want.into_iter().map(|(k, v)| (full(&k), v)).collect();
            want.truncate(n);
            assert_eq!(got, want, "g{g} scan from {r} (horizon {hz}, applied {ai})");
        }
        // A done list paged every owner of its epoch; each live row it got is a committed live
        // record of a key its page's group owns, no row twice. A key whose newest record applied
        // was the same at every page of its owner (none newer applied, none unknown) is listed
        // exactly once if that record is live, else not at all.
        let mut n = [0; 5];
        for (typ, e, _, pages, end) in LISTS.take().into_iter().flatten() {
            n[1] += (end == Some(false)) as u64;
            let Some(r) = h.epochs.get(&e).filter(|_| end == Some(true)) else {
                continue;
            };
            let mut os: Vec<u32> = r.iter().map(|x| x.1).collect();
            os.sort();
            os.dedup();
            let mut gs: Vec<u32> = pages.iter().map(|p| p.0).collect();
            gs.dedup();
            assert_eq!(gs, os, "list of {typ} in epoch {e}: groups paged");
            let mut seen: BTreeMap<&[u8], Vec<u64>> = BTreeMap::new();
            for (g, rows, ..) in &pages {
                for (k, v) in rows.iter().filter(|(_, v)| !obj::index_value(v).0) {
                    let (d, rev) = (obj::index_value(v).2, obj::index_rev(k).unwrap());
                    let rec = hist.get(d).and_then(|x| x.get(&rev));
                    assert!(
                        rec.and_then(Record::object).is_some() && core::owner(r, d) == *g,
                        "list of {typ} in epoch {e}: g{g} listed {} rev {rev}",
                        String::from_utf8_lossy(d)
                    );
                    seen.entry(d).or_default().push(rev);
                }
            }
            let twice = seen.values().any(|v| v.windows(2).any(|w| w[0] >= w[1]));
            assert!(!twice, "list of {typ} in epoch {e}: a row listed twice");
            let typed = |d: &&Vec<u8>| obj::parse_data_key(d).unwrap().typ() == typ;
            for (d, x) in hist.iter().filter(|(d, _)| typed(d)) {
                // The rev of d's newest record applied (0: none), None if unknown there. A
                // replica's applied index bounds the shared home rows from above only for writes
                // of the list's epoch: an older epoch's writes outlive their writer's replica here
                // (dropped, then re-added by a snapshot below them), so one not applied is unknown.
                let view = |ap: &[Option<usize>]| {
                    let applied = |rv: &u64| {
                        let (g, s) = w.revs[rv];
                        let a = ap.get(g).copied().flatten()?;
                        (s < a || eps[rv] >= e).then_some(s < a)
                    };
                    match x.keys().rev().find(|rv| applied(rv) != Some(false)) {
                        Some(rv) => applied(rv).map(|_| *rv),
                        None => Some(0),
                    }
                };
                let o = core::owner(r, d);
                let mut vs = pages.iter().filter(|p| p.0 == o).map(|p| view(&p.3));
                let Some(v) = vs.next().flatten().filter(|v| vs.all(|x| x == Some(*v))) else {
                    continue;
                };
                n[4] += 1;
                let live = x.get(&v).and_then(Record::object).map(|_| v);
                assert_eq!(
                    seen.get(&d[..]).cloned().unwrap_or_default(),
                    Vec::from_iter(live),
                    "list of {typ} in epoch {e}: {}",
                    String::from_utf8_lossy(d)
                );
            }
            let moving: Vec<bool> = pages.iter().map(|p| p.2 > 1).collect();
            n[0] += 1;
            n[2] += moving.contains(&true) as u64;
            n[3] += (moving.contains(&true) && moving.contains(&false)) as u64;
        }
        LISTED.with_borrow_mut(|s| s.iter_mut().zip(n).for_each(|(s, x)| *s += x));
        if watch_dst::ON.get() {
            watch_dst::check(h);
        }
    }
}

pub(super) fn run(seed: u64, strict_rt: bool) {
    run_with::<ObjMachine>(seed, strict_rt, false, false);
}

#[test]
fn obj_dst() {
    RETRY.set(true);
    ERRS.set(true);
    let runs = for_seeds(200, |seed| run(seed, seed % 2 == 0));
    // Measured: 80, 5, 142, 35, 4100 per 100 runs; wipes 4.8
    // per 100 at 2000 seeds but 1.5 in 0..200 with the rare-path bias.
    vacuity([35, 1, 70, 15, 2000]);
    // Measured: 877, 143, 235, 513, 13, 42, 365, 181 per 100 runs.
    txn_vacuity(runs, [400, 75, 140, 200, 3, 12, 150, 100]);
}

/// Cross-group transactions (`TXSTAT`) over these `runs`: each count reached `min` per 100.
fn txn_vacuity(runs: u64, min: [u64; 8]) {
    let s = TXSTAT.take();
    eprintln!("TXSTAT {s:?}");
    for (i, m) in min.iter().enumerate() {
        assert!(runs < 50 || s[i] * 100 >= m * runs, "vacuous: {i} {s:?}");
    }
}

/// A deposed leader (cut from its successor) installs a snapshot past its own log end
/// (`group::reset`).
#[test]
fn obj_dst_deposed_leader_snapshot() {
    RETRY.set(true);
    ERRS.set(true);
    run(2515063, false);
}

/// The same seed twice in one process must produce the same trace (no leaked wall clock / UID
/// counter).
#[test]
fn obj_deterministic() {
    let check = |seed, repart| {
        let trace = || run_with::<ObjMachine>(seed, false, false, repart);
        assert_eq!(trace(), trace(), "seed {seed}");
    };
    for seed in [0, 5, 17] {
        check(seed, false);
    }
    // Also replay a sweep trajectory: retries, disk errors, cuts, pauses and reordered messages.
    RETRY.set(true);
    ERRS.set(true);
    check(43, true);
}

#[test]
fn obj_dst_turnover() {
    RETRY.set(true);
    ERRS.set(true);
    for_seeds(30, |seed| {
        run_with::<ObjMachine>(seed, true, true, false);
    });
}

/// random splits / merge-backs under crashes, partitions and power failure
/// (`TENON_SIM_MEMBERSHIP=1`: plus membership changes; see `obj_dst_repartition_turnover`).
#[test]
fn obj_dst_repartition() {
    RETRY.set(true);
    ERRS.set(true);
    for_seeds(200, |seed| {
        run_with::<ObjMachine>(seed, seed % 2 == 0, false, true);
    });
    // Both stale continuations and completed lists spanning a prune must be exercised.
    let s = LISTED.take();
    eprintln!("LISTED {s:?}");
    assert!(s[0] < 2000 || s[1].min(s[3]) * 200 >= s[0], "vacuous lists {s:?}");
}

/// Repartitioning with full membership turnover (dead / stuck members of a moving pair are replaced by a
/// joiner that snapshots after prune).
#[test]
fn obj_dst_repartition_turnover() {
    RETRY.set(true);
    ERRS.set(true);
    for_seeds(30, |seed| {
        run_with::<ObjMachine>(seed, true, true, true);
    });
}

/// Seed 600: a merge-back `Ranges` gives g2's ranges to g6 and g7 (other
/// members); Colocation moved g2 toward each in turn forever (bug 132; after main's rare-2 schedule
/// change no seed in 0..2000 reaches it: `apart_one_to_many_converges` catches it).
#[test]
fn obj_repart_membership_600() {
    RETRY.set(true);
    ERRS.set(true);
    super::cluster_dst::MEMBERSHIP.set(true);
    run_with::<ObjMachine>(600, true, false, true);
}

/// Seed 139188: node 7, added to g7 and g8 and replaced while away, first heard a state listing
/// it only in their `prev`; its installed sibling g6 (same home) does not hold their rows, yet
/// it served an empty g8 snapshot to the joiner that then led g8 and answered 404 for a live
/// object (bug 135: any local sibling counts as holding the rows).
#[test]
fn obj_repart_turnover_139188() {
    RETRY.set(true);
    ERRS.set(true);
    run_with::<ObjMachine>(139188, true, true, true);
    // Bug 135 is a DST known miss after the F8/F9 schedule shift: no seed in 138000..146000
    // catches it. `memloss_dst::prev_only_beside_installed_sibling_snapshots` still covers it.
}

/// Injected bugs: 20 snapshot rows keep their group prefix, 21 `apply_fn` skips index rows on
/// update, 22 followers apply merge operands twice, 23 leader skips the resourceVersion check.
/// `cargo test --release obj_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn obj_bugs() {
    ERRS.set(true);
    // Replaying an object patch at the same revision is idempotent. Exercise the
    // same follower apply path with the KV workload's non-idempotent counter.
    let objects = [20, 21, 23];
    let only = super::selected_bug(&[&objects, &[22]]);
    if only == 0 || objects.contains(&only) {
        check_mutants(&objects, &[], 200, |s| run(s, false));
    }
    if only == 0 || only == 22 {
        check_mutants(&[22], &[], 200, |s| super::cluster_dst::run(s, false));
    }
}

/// Injected transaction bugs: 140 a Finish applies a write prepared above the commit (by a
/// Prepare repeated after it), 141 a commit ignores an abort and its deadline, 142 a Prepare
/// ignores other transactions' locks, 143 lock and decision rows are read from the LSM only
/// (not from entries not applied yet). `cargo test --release obj_txn_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn obj_txn_bugs() {
    ERRS.set(true);
    check_mutants(&[140, 141, 142, 143], &[], 200, |s| run(s, false));
}

/// Injected index bugs: 144 changes of an index value share its lock with its reads, 145 no
/// uniqueness check, 146 a Finish of index changes leaves the value's count. `cargo test --release obj_index_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn obj_index_bugs() {
    ERRS.set(true);
    check_mutants(&[144, 145, 146], &[], 200, |s| run(s, false));
}

/// Rare-path mutants, on the seeds with the rare-path bias:
/// 114 a State not recording our nonce makes a new voting replica (first caught at seed 184);
/// 126 a snapshotting sibling counts as holding the home rows (repartition turnover, slow
/// snapshot chunks: caught at seeds 559 / 1329 until the sibling rule required g's old owner in
/// the move in progress, bug 135; now 0 in 2000). 126 and 129 are known misses (unit tests
/// only: `memloss_dst::prev_only_replica_snapshots`).
/// `cargo test --release obj_rare_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn obj_rare_bugs() {
    ERRS.set(true);
    let ordinary = [114, 129];
    let turnover = [126];
    let only = super::selected_bug(&[&ordinary, &turnover]);
    if only == 0 || ordinary.contains(&only) {
        check_mutants(&ordinary, &[129], 500, |s| run(s, s % 2 == 0));
    }
    if only == 0 || turnover.contains(&only) {
        check_mutants(&turnover, &[126], 2000, |s| run_with::<ObjMachine>(s, true, true, true));
    }
}

/// Bug 28: the core's topology comes from host-accepted States only; a stale State frame
/// (older version, delivered late) must not roll it back.
#[test]
fn topo_from_accepted_states_only() {
    use crate::repl::coord::{Epoch, Msg as C};
    let st = |version, e| {
        let mut s = super::check::state(version, vec![3, 3], 1);
        (s.nodes, s.groups[0].members) = ([(3, Default::default())].into(), vec![3]);
        s.topo = vec![Epoch { e, ranges: vec![(0, 0)] }];
        s
    };
    let run = |b| {
        crate::repl::BUG.with(|x| x.set(b));
        let lsm = std::rc::Rc::new(std::cell::RefCell::new(
            crate::store::Lsm::open(Box::new(crate::store::SimDisk::new(1)), ObjMachine::opts())
                .unwrap(),
        ));
        let (mut h, mut x) = ObjMachine::host(3, lsm);
        h.nonce = 0;
        let (new, old) = (st(2, 5), st(1, 4));
        h.handle(0, 0, Frame::Coord(C::State(new))).unwrap();
        ObjMachine::post(&mut h, &mut x, 0, None);
        h.handle(1, 0, Frame::Coord(C::State(old.clone()))).unwrap();
        ObjMachine::post(&mut h, &mut x, 1, Some(&old));
        crate::repl::BUG.with(|x| x.set(0));
        let t = x.0.borrow().0.clone();
        t.last().map(|t| t.e)
    };
    assert_eq!(run(0), Some(5));
    assert_eq!(run(28), Some(4), "bug 28 not caught");
}

/// Injected repartition bugs: 104 (core) no apply gate;
/// 24 no wait for the local Seal (local serving fence), 25 prune once any member sealed (all-member seal fence), 26 no
/// snapshot owner filter (snapshot ownership filter), 27 log GC / snapshots during a move (move freeze), 28 topology
/// from unchecked States; 41 overlay drops gated entries, 42 no
/// join snapshot, 43 Seal applied before its epoch is known, 44 snapshot chunk of another
/// epoch. `cargo test --release obj_repart_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn obj_repart_bugs() {
    // Keep the original no-ERRS schedule for these repartition mutants.
    let bugs = [104, 24, 25, 26, 27, 28, 41, 42, 43, 44];
    // Unit tests only: 28, 43, 44 (not caught in 1200 seeds with the out-of-order bias).
    // 41 is not caught in 0..3000. `regress::seed_mutants` also checks bug 27.
    let known = [28, 41, 43, 44];
    check_mutants(&bugs, &known, 400, |s| run_with::<ObjMachine>(s, false, false, true));
}

/// Former bug 27 pins, kept as ordinary unmutated schedules with their exact original run args.
/// The live mutation check runs in `regress::seed_mutants` with the same settings.
#[test]
fn obj_repart_seed_28() {
    for seed in [28, 33, 34, 40, 163, 328, 307, 93, 9, 6] {
        run_with::<ObjMachine>(seed, false, false, true);
    }
}

/// Horizon mutants: 102 scan horizon read before the scan, 103 not loaded at restart (seed 0);
/// 101, use before sync, is unreachable under fail-stop crashes; see core.rs unit tests.
/// The budget is independent of `TENON_SIM_SEEDS`.
/// `cargo test --release obj_horizon_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn obj_horizon_bugs() {
    ERRS.set(true);
    check_mutants(&[102, 103], &[], 1500, |s| run(s, false));
}

/// The durable horizon row lies outside every group's rows: a g0 snapshot install or replica
/// drop must not delete it (bug 1).
#[test]
fn horizon_meta_outside_group_rows() {
    use crate::repl::host::data_key;
    let g0 = data_key(0, &[])..data_key(1, &[]);
    assert!(!g0.contains(&obj::meta_key()), "horizon row is a g0 data row");
}

pub(super) mod watch_dst {
    //! Watch pipeline DST: obj_dst's harness (real `Host<ObjMachine>`,
    //! `Moves`, splits / merges, crashes, partitions, membership) plus, on every storage node, the
    //! core's stream source (`core::Src`, fed the host's Committed events, Sub/Unsub answered and
    //! ticked after each sync as in `Core::run`) and, on two watching nodes, a `stream::Merger`
    //! driven like the router's (`source`, resub / replace / regroup on state change, Gone). Frames
    //! cross the faulty sim network (local ones are delivered in-process, losslessly).
    //! Check, per merger incarnation and segment (restart at `Lagged`, as watchers rescan from their
    //! cursor): every publish carries exactly the committed events of the watched types in
    //! (max(S, previous W), W], in rev order, with the committed payload; S is fixed per segment.

    use crate::node::core::{Src, TopoV};
    use crate::node::machine::ObjMachine;
    use crate::node::stream::{Merger, Out, PERIOD, wants};
    use crate::node::{source, typ_of};
    use crate::repl::coord::Msg as CMsg;
    use crate::repl::host::{Event, Frame, Host};
    use crate::repl::{Action, NodeId};
    use crate::sim::cluster_dst::{C, Harness, NOCUTPAUSE, PAct, run_with};
    use crate::sim::{for_seeds, mutant_seeds, mutants};
    use bytes::Bytes as ByteBuf;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, HashMap};
    use std::ops::Bound::{Excluded, Included};

    /// Watched scopes: a whole type and one namespace of another; `chaos` retypes to the other.
    const TYP: [&str; 2] = ["demo/widgets,apps/things/a", "apps/things"];

    type Pubs = Vec<(u64, ByteBuf)>;
    /// (watching node, merger incarnation, scope (`TYP` index), Publish (events, W, S) or None =
    /// Lagged). A new scope starts a segment.
    type Log = Vec<(NodeId, u64, usize, Option<(Pubs, u64, u64)>)>;
    type Clear = (usize, NodeId, u64, u64, Vec<(u32, u64, u64)>);

    thread_local! {
        pub(in crate::sim) static ON: Cell<bool> = const { Cell::new(false) };
        /// Mergers ask the coordinator to fence the groups holding them back (`Merger::stuck`).
        static FENCE: Cell<bool> = const { Cell::new(false) };
        static INC: Cell<u64> = const { Cell::new(0) };
        /// (version, listed nodes) of the newest state any host accepted.
        static LISTED: RefCell<(u64, Vec<NodeId>)> = const { RefCell::new((0, vec![])) };
        static LOG: RefCell<Log> = const { RefCell::new(vec![]) };
        /// (LOG length, node, time, highest skip cleared, (group, lo, skip) of every skip cleared so
        /// far) at each clear: the node's earlier publishes below it may lack those groups' events in
        /// (lo, skip] (lo 0 if not known: its watches rescan), its later ones none.
        static CLEARS: RefCell<Vec<Clear>> = const { RefCell::new(vec![]) };
        /// When each event first committed anywhere (sim time).
        static COMMITTED: RefCell<BTreeMap<u64, u64>> = const { RefCell::new(BTreeMap::new()) };
        /// Per watching node, its merger's source of each group (`cluster_dst::topo_lag`).
        static SRCS: RefCell<HashMap<NodeId, Vec<NodeId>>> = RefCell::new(HashMap::new());
    }

    /// Where node n's merger reads group g.
    pub(in crate::sim) fn read_at(n: NodeId, g: u32) -> Option<NodeId> {
        SRCS.with_borrow(|s| s.get(&n)?.get(g as usize).copied())
    }

    struct Mg {
        m: Merger<ByteBuf>,
        inc: u64,
        ver: u64,
        at: u64,
        srcs: Vec<NodeId>,
        sids: HashMap<u64, NodeId>,
        /// Scope (`TYP` index) and the rev its stream is complete above (`Merger::retype`).
        ty: usize,
        lo: u64,
    }

    #[derive(Default)]
    pub(in crate::sim) struct Watch {
        src: Src,
        /// Sub/Unsub received, answered after the next sync (`Core::run`).
        q: Vec<(NodeId, Frame)>,
        watcher: bool,
        m: Option<Mg>,
        /// End (slot) of the last batch per group.
        end: HashMap<u32, usize>,
        /// The highest skip cleared (`coord::Group::skip`).
        cleared: u64,
    }

    impl Watch {
        pub(in crate::sim) fn new(id: NodeId) -> Option<Box<Watch>> {
            let watcher = (id as usize) >= C;
            ON.get().then(|| Box::new(Watch { watcher, ..Watch::default() }))
        }

        pub(in crate::sim) fn step(
            &mut self,
            h: &Host<ObjMachine>,
            t: &TopoV,
            now: u64,
            inp: Option<(NodeId, Frame)>,
            acts: &[PAct<ObjMachine>],
            flushed: bool,
        ) -> Vec<(NodeId, Frame)> {
            let me = h.id;
            let mut buf = vec![];
            let mut send = |to, f| buf.push((to, f));
            let mut gaps = vec![];
            for a in acts {
                if let Action::Done {
                    result: (_, Event::Committed { group, ents, wm, from }),
                    ..
                } = a
                {
                    if self.end.insert(*group, from + ents.len()).is_some_and(|e| e != *from) {
                        gaps.push(*group);
                    }
                    let l = &h.lsm.borrow();
                    self.src.committed(now, *group, (*from, ents), *wm, (l, t), &mut send);
                    let evs = ents.iter().filter_map(|e| e.data.as_deref());
                    let revs = evs.flat_map(|d| crate::node::events(d)).map(|e| e.0);
                    let at = crate::obj::now_ms();
                    COMMITTED.with_borrow_mut(|c| revs.for_each(|r| _ = c.entry(r).or_insert(at)));
                }
            }
            if flushed {
                for (from, f) in std::mem::take(&mut self.q) {
                    self.src.frame(h, t, now, from, f, &mut send);
                }
                if let Some(st) = h.state.as_ref() {
                    LISTED.with_borrow_mut(|l| {
                        if st.version > l.0 {
                            *l = (st.version, st.listed());
                        }
                    });
                }
                self.src.tick(h, t, now, &mut send);
                self.merger(h, now, &mut buf);
            }
            // Bias (mutant 94): a batch not continuing the last one
            // (step-down, install) of a group the local merger reads here retypes it at once: subs
            // of the other scope, answered before the skipped slots return.
            if let Some(mg) = self.m.as_ref().filter(|_| !NOCUTPAUSE.get())
                && gaps.iter().any(|g| mg.srcs.get(*g as usize) == Some(&me))
            {
                self.retype(h, now, &mut buf, true);
            }
            let (mut inbox, mut out) = (Vec::from_iter(inp), vec![]);
            loop {
                for (to, f) in buf.drain(..) {
                    match to == me {
                        true => inbox.push((me, f)),
                        false => out.push((to, f)),
                    }
                }
                let Some((from, f)) = (!inbox.is_empty()).then(|| inbox.remove(0)) else {
                    return out;
                };
                let Some(mg) = self.m.as_mut() else {
                    if matches!(f, Frame::Sub(_) | Frame::Unsub(_)) {
                        self.q.push((from, f));
                    }
                    continue;
                };
                let outs = match f {
                    Frame::Events(e) => mg.m.on_events(now, e),
                    Frame::Gone(g) => {
                        let (gi, outs) = (g.g as usize, mg.m.on_gone(now, g));
                        if let Some(&to) = mg.m.sid(gi as u32).and_then(|s| mg.sids.get(&s)) {
                            mg.srcs[gi] = to;
                        }
                        outs
                    }
                    Frame::Coord(CMsg::Fence { group, v, rev, groups }) => {
                        mg.m.fence(group, v, rev, groups, now)
                    }
                    Frame::Coord(CMsg::Fences { rev, v }) => mg.m.fences(&v, rev, now),
                    f => {
                        self.q.push((from, f));
                        continue;
                    }
                };
                perform(mg, h, outs, &mut buf);
            }
        }

        /// The router's `on_state` (on a new state version) and its PERIOD tick.
        fn merger(&mut self, h: &Host<ObjMachine>, now: u64, buf: &mut Vec<(NodeId, Frame)>) {
            let (Some(st), true) = (h.state.as_ref(), self.watcher) else {
                return;
            };
            let (me, n) = (h.id, st.groups.len() as u32);
            let outs = match &mut self.m {
                None => {
                    let inc = INC.get() + 1;
                    INC.set(inc);
                    let (m, outs) = Merger::new(TYP[0], n, (me as u64) << 40 | inc << 24, now);
                    self.m = Some(Mg {
                        m,
                        inc,
                        ver: st.version,
                        at: now,
                        srcs: vec![0; n as usize],
                        sids: HashMap::new(),
                        ty: 0,
                        lo: 0,
                    });
                    outs
                }
                Some(mg) if mg.ver == st.version => vec![],
                Some(mg) if mg.srcs.len() != n as usize => {
                    (mg.ver, _) = (st.version, mg.srcs.resize(n as usize, 0));
                    mg.m.regroup(n, now)
                }
                Some(mg) => {
                    mg.ver = st.version;
                    let gone =
                        |g: &u32| !st.groups[*g as usize].members.contains(&mg.srcs[*g as usize]);
                    let gs: Vec<u32> = (0..n).filter(gone).collect();
                    gs.into_iter().flat_map(|g| mg.m.replace(g, true, now)).collect()
                }
            };
            let mg = self.m.as_mut().unwrap();
            perform(mg, h, outs, buf);
            // The router's rescan at a clear, then skips.
            let cleared = st.groups.iter().map(|g| g.skip.1).max().unwrap_or(0);
            if cleared > self.cleared {
                self.cleared = cleared;
                let gs = (0u32..).zip(&st.groups).filter(|x| x.1.skip.1 > 0);
                let lo = |gr: &crate::repl::coord::Group| if gr.skip.0 == 0 { gr.lo } else { 0 };
                let late = gs.map(|(g, gr)| (g, lo(gr), gr.skip.1 - 1)).collect();
                let (i, at) = (LOG.with_borrow(Vec::len), crate::obj::now_ms());
                CLEARS.with_borrow_mut(|f| f.push((i, me, at, cleared, late)));
            }
            if mg.m.wms().count() == n as usize {
                let gs = st.groups.iter().map(|g| (g.skip.0, g.lo));
                let outs = (0..n).zip(gs).flat_map(|(g, (s, lo))| mg.m.skip(g, s, lo));
                let outs = outs.collect();
                perform(mg, h, outs, buf);
            }
            if now < mg.at + PERIOD {
                return;
            }
            mg.at = now;
            let same = |g: u32, leader: bool| {
                let Some(gr) = st.groups.get(g as usize) else {
                    return false;
                };
                let to = source(gr, me, leader);
                (leader || to == me) && mg.srcs.get(g as usize) == Some(&to)
            };
            let outs = mg.m.tick(now, same);
            perform(mg, h, outs, buf);
            // The router's ask for a fence of a group holding the stream back.
            let owner =
                Some(st.seq.owner).filter(|&o| FENCE.get() && o != crate::repl::coord::NO_OWNER);
            if let Some(to) = owner {
                for (group, wm) in mg.m.stuck(now) {
                    buf.push((to, Frame::Coord(CMsg::Stuck { group, wm })));
                }
            }
            SRCS.with_borrow_mut(|s| s.insert(me, mg.srcs.clone()));
            self.retype(h, now, buf, false);
        }

        /// Not the router's: on ~1/64 of the ticks (or if `force`) switch the scope
        /// (`Merger::retype`), so frames of the old sids and scope are still in flight.
        fn retype(
            &mut self,
            h: &Host<ObjMachine>,
            now: u64,
            buf: &mut Vec<(NodeId, Frame)>,
            force: bool,
        ) {
            let mg = self.m.as_mut().unwrap();
            if !force && (now ^ (h.id as u64) << 20).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58 != 0
            {
                return;
            }
            mg.ty ^= 1;
            let (lo, outs) = mg.m.retype(TYP[mg.ty].into(), now);
            mg.lo = lo;
            // Ready: S is fixed until the next Lagged, and W carries over to the new scope.
            if mg.m.ready {
                let p = (vec![], mg.m.w, mg.m.s.max(lo));
                LOG.with_borrow_mut(|l| l.push((h.id, mg.inc, mg.ty, Some(p))));
            }
            perform(mg, h, outs, buf);
        }
    }

    /// The router's `stream`: routes Sub/Unsub, records publishes and lags.
    fn perform(
        mg: &mut Mg,
        h: &Host<ObjMachine>,
        outs: Vec<Out<ByteBuf>>,
        buf: &mut Vec<(NodeId, Frame)>,
    ) {
        let (inc, ty) = (mg.inc, mg.ty);
        let log = |r| LOG.with_borrow_mut(|l| l.push((h.id, inc, ty, r)));
        for o in outs {
            match o {
                Out::Sub { leader, sub } => {
                    let st = h.state.as_ref().and_then(|s| s.groups.get(sub.g as usize));
                    let (Some(gr), Some(s)) = (st, mg.srcs.get_mut(sub.g as usize)) else {
                        continue;
                    };
                    *s = source(gr, h.id, leader);
                    mg.sids.insert(sub.sid, *s);
                    buf.push((*s, Frame::Sub(sub)));
                }
                Out::Unsub(u) => {
                    if let Some(to) = mg.sids.remove(&u.sid) {
                        buf.push((to, Frame::Unsub(u)));
                    }
                }
                Out::Lagged => {
                    mg.lo = 0;
                    log(None)
                }
                Out::Publish { events, wm } => log(Some((events, wm, mg.m.s.max(mg.lo)))),
            }
        }
    }

    /// Completeness and order of every merger's published stream against the committed history.
    pub(in crate::sim) fn check(h: &Harness<ObjMachine>) {
        let (mut want, mut group) = ([BTreeMap::new(), BTreeMap::new()], BTreeMap::new());
        for g in 0..h.w.log.len() {
            for e in h.w.glog(g) {
                let Some(d) = e.data.as_deref() else { continue };
                // Events ship per effect, without the mutations.
                for (rev, head) in crate::node::events(d) {
                    group.insert(rev, g as u32);
                    for (w, typ) in want.iter_mut().zip(TYP) {
                        if wants(typ, &typ_of(head).unwrap_or_default()) {
                            w.insert(rev, head);
                        }
                    }
                }
            }
        }
        // Per (node, incarnation): the segment's S and W.
        let mut seg: BTreeMap<(NodeId, u64), (usize, Option<_>)> = BTreeMap::new();
        let clears = CLEARS.take();
        // A skip is cleared once its group commits nothing more at or below it.
        let committed = COMMITTED.take();
        for (_, node, at, _, late) in &clears {
            for &(g, _, k) in late {
                let mut revs = group.range(..=k).filter(|x| *x.1 == g).map(|x| x.0);
                let after = revs.find(|r| committed.get(r).is_some_and(|t| t > at));
                assert_eq!(
                    after, None,
                    "n{node}: g{g} committed at or below its skip {k} after it cleared"
                );
            }
        }
        for (i, (node, inc, ty, r)) in LOG.take().into_iter().enumerate() {
            let w = r.as_ref().map_or(0, |r| r.1);
            // Publishes before a later clear (theirs below it) may lack skipped events.
            let late: Vec<(u32, u64, u64)> = (clears.iter())
                .filter(|f| f.0 > i && f.1 == node && w < f.3)
                .flat_map(|f| f.4.iter().copied())
                .collect();
            let (t, c) = seg.entry((node, inc)).or_default();
            let Some((evs, w, s)) = r else {
                *c = None;
                continue;
            };
            if *t != ty {
                (*t, *c) = (ty, None);
            }
            let want = &want[ty];
            let (s0, w0) = *c.get_or_insert((s, s));
            assert_eq!(s, s0, "n{node}#{inc}: S moved in a segment");
            let lo = w0.max(s);
            let r = (Excluded(lo.min(w)), Included(w));
            // A skipped group's events past where it was skipped from, until the node's clear.
            let skipped = |r: &u64| {
                (late.iter()).any(|&(g, a, k)| group.get(r) == Some(&g) && a < *r && *r <= k)
            };
            let exp: Vec<u64> = want.range(r).map(|e| *e.0).collect();
            // Retyped: events up to S may be of the old scope.
            let got: Vec<u64> = evs.iter().map(|e| e.0).filter(|&r| r > s).collect();
            let exp: Vec<u64> =
                exp.into_iter().filter(|r| got.contains(r) || !skipped(r)).collect();
            assert_eq!(got, exp, "n{node}#{inc}: publish (S={s}, {w0}..={w}] != committed");
            for (rev, d) in evs.iter().filter(|e| e.0 > s) {
                assert_eq!(want.get(rev).copied(), Some(&d[..]), "payload of rev {rev}");
            }
            *c = Some((s, w.max(w0)));
        }
        let listed = LISTED.take().1;
        // Liveness after heal: each up node's current merger covers every committed event.
        let cur: BTreeMap<NodeId, _> = seg.iter().map(|(k, c)| (k.0, *c)).collect();
        for (node, (ty, c)) in cur.into_iter().filter(|c| h.sim.up(c.0) && listed.contains(&c.0)) {
            let last = want[ty].keys().last().copied().unwrap_or(0);
            let w = c.map_or(0, |c| c.1);
            assert!(w >= last, "n{node}: merged stream stuck at {w} < {last} ({c:?})");
        }
    }

    pub(in crate::sim) fn run(seed: u64) {
        ON.set(true);
        drop((LOG.take(), LISTED.take(), SRCS.take(), CLEARS.take(), COMMITTED.take()));
        INC.set(0);
        let r = std::panic::catch_unwind(|| run_with::<ObjMachine>(seed, false, false, true));
        ON.set(false);
        if let Err(e) = r {
            std::panic::resume_unwind(e);
        }
    }
    #[test]
    fn watch_dst() {
        for_seeds(200, run);
    }

    /// The same with fences, leaders giving up within the partitions (`group::STUCK`; the
    /// coordinator voids what they never reported, and the fences pass it) and groups skipped
    /// (`coord::Group::skip`: publishes may lack their events past `lo` before a later clear).
    #[test]
    fn watch_dst_fenced() {
        FENCE.set(true);
        crate::repl::group::SHORT.set(Some(40 * crate::repl::group::PERIOD));
        crate::repl::coord::SKIP.set(Some(1500));
        for_seeds(200, run);
    }

    /// The same watch run with the candidate Position consolidation at the core->router egress:
    /// the router's `Positions` gate per node, plus a dropped first PUSH
    /// reply per node. The coordinator's heartbeat-driven grant fanout is disabled in this mode so
    /// the per-node polls (not an unsolicited push) are what advances positions; the watch source
    /// cache is unaffected. Run both with and without membership faults.
    #[test]
    fn sampled_positions() {
        for membership in [false, true] {
            sampled_position(membership);
        }
    }

    #[test]
    fn sampled_positions_overlapping_drains() {
        let old = crate::sim::cluster_dst::MEMBERSHIP.replace(true);
        let _mode = crate::sim::cluster_dst::PositionMode::new();
        run(2_300_622); // Drains on 3 and 6 overlap the permanent loss of 5.
        crate::sim::cluster_dst::MEMBERSHIP.set(old);
    }

    fn sampled_position(membership: bool) {
        let old = crate::sim::cluster_dst::MEMBERSHIP.replace(membership);
        let _mode = crate::sim::cluster_dst::PositionMode::new();
        for_seeds(64, run);
        let [seen, sent, suppressed, dropped] = crate::sim::cluster_dst::position_stats();
        eprintln!(
            "sampled_position membership={membership}: {seen} polls, {sent} PUSH, \
         {suppressed} suppressed, {dropped} dropped"
        );
        assert!(seen > 0, "no Position poll was sampled");
        assert!(sent > 0, "no Position poll was rewritten to PUSH");
        assert!(suppressed > 0, "the period never suppressed a poll");
        assert!(dropped > 0, "no first PUSH reply was dropped");
        assert_eq!(seen, sent + suppressed, "every sampled poll was either sent or suppressed");
        crate::sim::cluster_dst::MEMBERSHIP.set(old);
    }

    /// Mutants `watch_bugs` does not catch in its default seed budget.
    /// 204 (no probe of a source stuck at the stream minimum): no seed below 5000 catches it;
    /// `stream_dst_injected_bugs` does (seed 0). Its old catch here, seed 407, was a `wm_live`
    /// false positive: a joiner replacing a member killed for good, checked mid-move.
    /// 94 (no subscription reset on a batch gap): the seed that catches it shifts with schedule
    /// changes (none below 500 once leader balance skipped nodes catching up);
    /// `regress::seed_mutants` pins it.
    /// 87 (an emitted Seal not yet applied is forgotten): the merger's other groups' sources,
    /// whose topology knows the split, hold its wm too (`core::held`), masking it here;
    /// `core::tests::stream_wm_capped_at_emitted_seal_while_apply_paused` catches it.
    const KNOWN: [u8; 12] = [87, 93, 94, 96, 101, 102, 103, 105, 201, 202, 204, 205];

    /// Injected bugs (`repl::bug`): 87 Seal hold, 101-105 core, 201-205 stream. Fails unless each
    /// bug outside `KNOWN` fails a seed that passes unmutated. Odd seeds run with the membership
    /// nemesis.
    /// `cargo test --release watch_bugs -- --ignored --nocapture` (`BUG=n`).
    #[test]
    #[ignore]
    fn watch_bugs() {
        let bugs = [87, 93, 94, 95, 96, 101, 102, 103, 104, 105, 201, 202, 203, 204, 205];
        let only = crate::sim::selected_bug(&[&bugs]);
        let run = |s: u64| {
            crate::sim::cluster_dst::MEMBERSHIP.set(s % 2 == 1);
            run(s)
        };
        let ok: Vec<u64> =
            mutant_seeds(500).filter(|&s| std::panic::catch_unwind(|| run(s)).is_ok()).collect();
        let missed = mutants(&bugs, ok.into_iter(), run);
        crate::sim::cluster_dst::MEMBERSHIP.set(std::env::var("TENON_SIM_MEMBERSHIP").is_ok());
        let stale: Vec<_> =
            KNOWN.iter().filter(|&&b| (only == 0 || b == only) && !missed.contains(&b)).collect();
        assert!(stale.is_empty(), "known-miss bugs caught: {stale:?}; remove them from `KNOWN`");
        let missed: Vec<_> = missed.into_iter().filter(|b| !KNOWN.contains(b)).collect();
        assert!(missed.is_empty(), "bugs not caught: {missed:?}");
    }

    /// Mutant 96 (POS): seed 1545 has a leader with a position-installed log; without the `kept`
    /// rule in `Group::since` a restarted merger never gets ready.
    #[test]
    fn position_installed_leader_serves_subs() {
        // The seed's trajectory is that of the default (no membership nemesis) run.
        crate::sim::cluster_dst::MEMBERSHIP.set(false);
        // The quorum-pong guard changed this seed's trajectory. Mutant 96 is now caught by
        // `group::tests::since_keeps_position_installed_log`.
        run(1545);
    }
}

pub(super) mod stream_dst {
    //! Watch stream DST: synthetic per-group committed histories with the replication layer's
    //! guarantees, `Subs` on every replica, one `Merger` per type plus one that retypes between "a"
    //! and "a,b" (`Merger::retype`), lossy reordering network; `stream_explore` explores small scopes
    //! exhaustively.

    use crate::node::stream::{Events, Gone, Merger, Out, PERIOD, Sub, Subs, Unsub, wants};
    use crate::repl::Rng;
    use crate::sim::cluster_dst::check_mutants;
    use crate::sim::{explore, fingerprint, for_seeds};
    use std::collections::BTreeMap;

    const G: usize = 3;
    const R: usize = 3;
    const TYPES: [&str; 2] = ["a", "b"];

    #[derive(Clone, Debug)]
    enum M {
        Sub(Sub),
        Unsub(Unsub),
        Ev(Events<u64>),
        Gone(Gone),
    }

    #[derive(Debug, Default)]
    struct Rep {
        c: usize,   // committed prefix length
        w: usize,   // index into snaps (snaps[w].0 <= c)
        floor: u64, // log retained only above this rev
        up: bool,
        stuck: bool,
        subs: Subs<usize>,
    }

    #[derive(Debug)]
    struct Grp {
        log: Vec<(String, u64)>,
        snaps: Vec<(usize, u64)>, // (log len, safe wm)
        leader: usize,
        reps: Vec<Rep>,
    }

    #[derive(Default)]
    struct Chk {
        got: Vec<u64>,
        s: Option<u64>,
        w: u64,
        lagged: u64,
        /// Retyping merger: "b" is complete above this while carried.
        since: Option<u64>,
    }

    struct H {
        rng: Rng,
        now: u64,
        rev: u64,
        gs: Vec<Grp>,
        ms: Vec<Merger<u64>>,
        sid_node: BTreeMap<u64, usize>,
        net: BTreeMap<(u64, u64), (usize, M)>,
        seq: u64,
        drop: u64,
        faults: bool,
        /// Exhaustive scope: Some(extra delay of every message); a non-leader Sub goes to the
        /// replica after the leader, an Unsub lands at once, and the heal does not retype.
        scope: Option<u64>,
        chk: Vec<Chk>,
        max_wm: Vec<u64>,
    }

    const MERGER: usize = 1000; // node ids >= MERGER are mergers (MERGER + type index)

    impl H {
        /// `ng` groups of `nr` replicas (all up, leader 0) and a merger per type of `typs`; the
        /// last one retypes.
        fn new(rng: Rng, drop: u64, scope: Option<u64>, ng: usize, nr: usize, typs: &[&str]) -> H {
            let rep = || Rep { up: true, ..Rep::default() };
            let gs = (0..ng)
                .map(|_| Grp {
                    log: vec![],
                    snaps: vec![(0, 0)],
                    leader: 0,
                    reps: (0..nr).map(|_| rep()).collect(),
                })
                .collect();
            let mut h = H {
                rng,
                now: 0,
                rev: 0,
                gs,
                ms: vec![],
                sid_node: BTreeMap::new(),
                net: BTreeMap::new(),
                seq: 0,
                drop,
                faults: scope.is_none(),
                scope,
                chk: typs.iter().map(|_| Chk::default()).collect(),
                max_wm: vec![0; ng],
            };
            for (t, typ) in typs.iter().enumerate() {
                let (m, o) = Merger::new(typ, ng as u32, (t as u64) << 40, 0);
                h.ms.push(m);
                h.merger_out(t, o);
            }
            h
        }

        fn send(&mut self, to: usize, m: M) {
            if self.scope.is_some() && matches!(m, M::Unsub(_)) {
                return self.deliver(to, m);
            }
            if self.faults && self.rng.chance(self.drop) {
                return;
            }
            let dup = self.faults && self.rng.chance(30);
            let d = 1 + self.rng.below(if self.faults { 60 } else { 10 });
            let d = d + self.scope.unwrap_or(0);
            self.seq += 1;
            if dup {
                let m2 = match &m {
                    M::Ev(e) => Some(M::Ev(e.clone())),
                    M::Sub(s) => Some(M::Sub(s.clone())),
                    _ => None,
                };
                if let Some(m2) = m2 {
                    self.net.insert((self.now + d + self.rng.below(40), self.seq), (to, m2));
                    self.seq += 1;
                }
            }
            self.net.insert((self.now + d, self.seq), (to, m));
        }

        fn merger_out(&mut self, t: usize, outs: Vec<Out<u64>>) {
            for o in outs {
                match o {
                    Out::Sub { leader, sub } => {
                        let g = sub.g as usize;
                        let l = self.gs[g].leader;
                        let r = match (leader, self.scope) {
                            (true, _) => l,
                            (false, Some(_)) => (l + 1) % self.gs[g].reps.len(),
                            (false, None) => self.rng.below(R as u64) as usize,
                        };
                        let node = g * R + r;
                        self.sid_node.insert(sub.sid, node);
                        self.send(node, M::Sub(sub));
                    }
                    Out::Unsub(u) => {
                        if let Some(&n) = self.sid_node.get(&u.sid) {
                            self.send(n, M::Unsub(u));
                        }
                    }
                    Out::Publish { events, wm } => {
                        let c = &mut self.chk[t];
                        let s = *c.s.get_or_insert(self.ms[t].s);
                        assert!(wm >= c.w, "W went back");
                        let min_safe = *self.max_wm.iter().min().unwrap();
                        assert!(wm <= min_safe, "W {wm} above reported wm {min_safe}");
                        for (rev, p) in events {
                            assert_eq!(p, rev * 7, "payload");
                            assert!(
                                rev > s && c.got.last().is_none_or(|l| rev > *l),
                                "order/dup {rev}"
                            );
                            c.got.push(rev);
                        }
                        c.w = wm;
                    }
                    Out::Lagged => {
                        self.check(t);
                        let c = &mut self.chk[t];
                        (c.got, c.s, c.w) = (vec![], None, 0);
                        c.lagged += 1;
                    }
                }
            }
        }

        /// Every committed event of the type with rev in (S, W] was published.
        fn check(&self, t: usize) {
            let c = &self.chk[t];
            let Some(s) = c.s else { return };
            let b_from = c.since.unwrap_or(u64::MAX);
            let ok = |typ: &str, rev: u64| match t + 1 == self.ms.len() {
                true => typ == "a" || (typ == "b" && rev > b_from),
                false => typ == TYPES[t],
            };
            let typ_of = |rev: u64| {
                let mut e = self.gs.iter().flat_map(|g| &g.log).filter(|e| e.1 == rev);
                e.next().map_or("", |e| e.0.as_str())
            };
            let got: Vec<u64> = c.got.iter().copied().filter(|r| ok(typ_of(*r), *r)).collect();
            let mut want: Vec<u64> = self
                .gs
                .iter()
                .flat_map(|g| {
                    g.log.iter().filter(|e| ok(&e.0, e.1) && e.1 > s && e.1 <= c.w).map(|e| e.1)
                })
                .collect();
            want.sort();
            let d = got
                .iter()
                .zip(&want)
                .position(|(a, b)| a != b)
                .unwrap_or(got.len().min(want.len()));
            assert!(
                got == want,
                "gap/dup in (S={s}, W={}] at {:?} vs {:?}",
                c.w,
                got.get(d),
                want.get(d)
            );
        }

        fn deliver(&mut self, to: usize, m: M) {
            if to >= MERGER {
                let t = to - MERGER;
                let now = self.now;
                let o = match m {
                    M::Ev(e) => self.ms[t].on_events(now, e),
                    M::Gone(g) => self.ms[t].on_gone(now, g),
                    _ => unreachable!(),
                };
                return self.merger_out(t, o);
            }
            let (g, r) = (to / R, to % R);
            let grp = &mut self.gs[g];
            let rep = &mut grp.reps[r];
            if !rep.up {
                return;
            }
            match m {
                M::Sub(s) => {
                    let dest = MERGER + (s.sid >> 40) as usize;
                    let (log, c, floor, typ) = (&grp.log, rep.c, rep.floor, s.typ.clone());
                    let replay = |from: u64| {
                        (from >= floor).then(|| {
                            log[..c]
                                .iter()
                                .filter(|e| wants(&typ, &e.0) && e.1 > from)
                                .map(|e| (e.1, e.1 * 7))
                                .collect()
                        })
                    };
                    match rep.subs.sub(self.now, dest, s, grp.snaps[rep.w].1, replay) {
                        Ok(e) => self.send(dest, M::Ev(e)),
                        Err(e) => self.send(dest, M::Gone(e)),
                    }
                }
                M::Unsub(u) => {
                    (0..self.ms.len()).for_each(|t| rep.subs.unsub(&(MERGER + t), u.sid))
                }
                _ => unreachable!(),
            }
        }

        /// Replica (g, r) advances to prefix c and snapshot w and emits.
        fn advance(&mut self, g: usize, r: usize, c: usize, w: usize) {
            let grp = &mut self.gs[g];
            let rep = &mut grp.reps[r];
            let (c, w) = (c.max(rep.c), w.max(rep.w));
            let ents: Vec<_> =
                grp.log[rep.c..c].iter().map(|e| (e.0.clone(), e.1, e.1 * 7)).collect();
            (rep.c, rep.w) = (c, w);
            let wm = grp.snaps[w].1;
            self.max_wm[g] = self.max_wm[g].max(wm);
            if !rep.up {
                return;
            }
            let out = rep.subs.on_committed(self.now, g as u32, &ents, |_| wm);
            for (d, e) in out {
                self.send(d, M::Ev(e));
            }
        }

        fn step(&mut self) {
            self.now += 5;
            let (rng, ng) = (&mut self.rng, self.gs.len());
            // commits: atomic rev assignment, so every group's safe wm is the global rev counter
            for _ in 0..rng.below(3) {
                let g = rng.below(ng as u64) as usize;
                self.rev += 1 + rng.below(2);
                let t = TYPES[rng.below(2) as usize].to_string();
                self.gs[g].log.push((t, self.rev));
            }
            for g in 0..ng {
                let len = self.gs[g].log.len();
                self.gs[g].snaps.push((len, self.rev));
                let l = self.gs[g].leader;
                let n = self.gs[g].snaps.len() - 1;
                self.advance(g, l, len, n);
                for r in 0..self.gs[g].reps.len() {
                    let rep = &self.gs[g].reps[r];
                    if r == l || rep.stuck || !self.rng.chance(300) {
                        continue;
                    }
                    let c = rep.c + self.rng.below((len - rep.c) as u64 + 1) as usize;
                    let snaps = &self.gs[g].snaps;
                    let mut w = rep.w;
                    while w + 1 < snaps.len() && snaps[w + 1].0 <= c && !self.rng.chance(200) {
                        w += 1;
                    }
                    self.advance(g, r, c, w);
                }
                if self.faults {
                    let rng = &mut self.rng;
                    if rng.chance(3) {
                        let nl = rng.below(R as u64) as usize;
                        self.gs[g].leader = nl;
                        self.gs[g].reps[nl].stuck = false;
                        self.gs[g].reps[nl].up = true;
                    }
                    let r = rng.below(R as u64) as usize;
                    let leader = self.gs[g].leader;
                    let rep = &mut self.gs[g].reps[r];
                    if rng.chance(4) && r != leader {
                        (rep.up, rep.subs) = (false, Subs::default());
                    } else if !rep.up && rng.chance(50) {
                        rep.up = true;
                    }
                    if rng.chance(2) && r != leader {
                        rep.stuck = true;
                    }
                    if rng.below(4000) == 0 {
                        let grp = &mut self.gs[g];
                        let wm = grp.snaps[grp.reps[r].w].1;
                        grp.reps[r].floor = grp.reps[r].floor.max(rng.below(wm + 1)); // GC only below wm
                    }
                }
            }
            if self.now.is_multiple_of(PERIOD) {
                self.tick();
                if self.scope.is_none() && self.rng.chance(20) {
                    self.retype(self.ms.len() - 1);
                }
            }
            while let Some(e) = self.net.first_entry() {
                if e.key().0 > self.now {
                    break;
                }
                let (to, m) = e.remove();
                self.deliver(to, m);
            }
        }

        /// The replicas' and mergers' PERIOD ticks.
        fn tick(&mut self) {
            for g in 0..self.gs.len() {
                for r in 0..self.gs[g].reps.len() {
                    let grp = &mut self.gs[g];
                    let wm = grp.snaps[grp.reps[r].w].1;
                    if grp.reps[r].up {
                        let out: Vec<(usize, Events<u64>)> =
                            grp.reps[r].subs.tick(self.now, 2 * PERIOD, |_, _| wm);
                        out.into_iter().for_each(|(d, e)| self.send(d, M::Ev(e)));
                    }
                }
            }
            for t in 0..self.ms.len() {
                let o = self.ms[t].tick(self.now, |_, _| false);
                self.merger_out(t, o);
            }
        }

        /// Merger t switches between "a" and "a,b".
        fn retype(&mut self, t: usize) {
            let b = self.chk[t].since.is_none();
            let (since, o) = self.ms[t].retype(if b { "a,b" } else { "a" }.into(), self.now);
            self.chk[t].since = b.then_some(since);
            self.merger_out(t, o);
        }

        /// Heals (no faults, every replica up) for `n` steps; then every merger's stream is
        /// complete and caught up with the history committed before.
        fn heal(&mut self, n: usize) {
            self.faults = false;
            for g in &mut self.gs {
                g.reps.iter_mut().for_each(|r| r.up = true);
            }
            let healed = self.rev;
            for _ in 0..n {
                self.step();
            }
            for t in 0..self.ms.len() {
                self.check(t);
                let c = &self.chk[t];
                assert!(
                    self.ms[t].ready && c.w >= healed,
                    "liveness: W {} < {healed} lagged {} now {} {}",
                    c.w,
                    c.lagged,
                    self.now,
                    self.ms[t].debug()
                );
            }
        }
    }

    pub(in crate::sim) fn run(seed: u64) {
        let mut rng = Rng(seed);
        let drop = [0, 20, 100][rng.below(3) as usize];
        // One merger per type, then the retyping one.
        let mut h = H::new(rng, drop, None, G, R, &["a", "b", "a"]);
        for _ in 0..1500 {
            h.step();
        }
        h.heal(1000);
    }

    #[test]
    fn stream_dst() {
        for_seeds(2000, run);
    }

    #[test]
    fn stream_dst_injected_bugs() {
        // 201 (resume from wm_g) is masked by the seen_g filter + `prev` check. First catches: 202
        // seed 1, 203 seed 2, 204 seed 0.
        check_mutants(&[201, 202, 203, 204], &[201], 300, run);
    }

    #[derive(Clone, Copy, Debug)]
    enum A {
        Deliver((u64, u64)),
        Dup((u64, u64)),
        /// (group, `TYPES` index)
        Commit(usize, usize),
        /// A follower (group, replica) learns the next commit, or the next wm.
        Learn(usize, usize),
        Confirm(usize, usize),
        Lead(usize, usize),
        Down(usize, usize),
        Up(usize, usize),
        Stuck(usize, usize),
        /// GC of a replica's log up to its wm.
        Gc(usize, usize),
        /// The merger re-subscribes a group (silence, probe, membership change).
        Replace(u32, bool),
        Retype,
        /// The merger's node restarts: a new merger of the other types, reusing the sids.
        Restart,
        Tick,
    }

    impl A {
        /// Its budget in a scope's `left`.
        fn cost(self) -> Option<usize> {
            Some(match self {
                A::Commit(..) => 0,
                A::Tick => 1,
                A::Lead(..) => 2,
                A::Down(..) => 3,
                A::Stuck(..) => 4,
                A::Gc(..) => 5,
                A::Replace(..) => 6,
                A::Retype => 7,
                A::Restart => 8,
                A::Dup(_) => 9,
                _ => return None,
            })
        }
    }

    type Scope = (usize, usize, u64, [u64; 10]);

    /// Exhaustive scope (`explore`): `ng` groups of `nr` replicas and the retyping merger; up to
    /// `left` = [commits, ticks, leader changes, crashes, stuck followers, GCs, resubs, retypes,
    /// merger restarts, duplicates], followers learning commits and wms, any delivery order and
    /// losses. Every reached world then loses its messages in flight, heals with messages taking
    /// `lag` ms more, and checks.
    fn scope((ng, nr, lag, left): Scope) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
        move |path| scope_at(ng, nr, lag, left, path)
    }

    fn scope_at(ng: usize, nr: usize, lag: u64, mut left: [u64; 10], path: &[u8]) -> (u64, usize) {
        let mut h = H::new(Rng(0), 0, Some(lag), ng, nr, &["a"]);
        let acts = |h: &H, left: [u64; 10]| {
            let mut a = vec![A::Tick, A::Retype, A::Restart];
            a.extend(h.net.keys().flat_map(|&k| [A::Deliver(k), A::Dup(k)]));
            for (g, gr) in h.gs.iter().enumerate() {
                let x = g as u32;
                a.extend([
                    A::Commit(g, 0),
                    A::Commit(g, 1),
                    A::Replace(x, false),
                    A::Replace(x, true),
                ]);
                for (r, p) in gr.reps.iter().enumerate() {
                    let (f, wm) = (r != gr.leader, gr.snaps[p.w].1);
                    let conf = gr.snaps.get(p.w + 1).is_some_and(|s| s.0 <= p.c);
                    let x = [
                        (f && !p.stuck && p.c < gr.log.len(), A::Learn(g, r)),
                        (f && !p.stuck && conf, A::Confirm(g, r)),
                        (f, A::Lead(g, r)),
                        (f && p.up, A::Down(g, r)),
                        (!p.up, A::Up(g, r)),
                        (f && !p.stuck, A::Stuck(g, r)),
                        (wm > p.floor, A::Gc(g, r)),
                    ];
                    a.extend(x.into_iter().filter_map(|(b, x)| b.then_some(x)));
                }
            }
            a.retain(|x| x.cost().is_none_or(|i| left[i] > 0));
            a
        };
        for &c in path {
            let a = acts(&h, left)[c as usize];
            if let Some(i) = a.cost() {
                left[i] -= 1;
            }
            match a {
                A::Deliver(k) => {
                    let (to, m) = h.net.remove(&k).unwrap();
                    h.deliver(to, m);
                }
                A::Dup(k) => {
                    let (to, m) = h.net[&k].clone();
                    h.deliver(to, m);
                }
                A::Commit(g, t) => {
                    h.rev += 1;
                    h.gs[g].log.push((TYPES[t].into(), h.rev));
                    for g in 0..ng {
                        let (len, l) = (h.gs[g].log.len(), h.gs[g].leader);
                        h.gs[g].snaps.push((len, h.rev));
                        h.advance(g, l, len, h.gs[g].snaps.len() - 1);
                    }
                }
                A::Learn(g, r) => {
                    let p = &h.gs[g].reps[r];
                    h.advance(g, r, p.c + 1, p.w);
                }
                A::Confirm(g, r) => {
                    let p = &h.gs[g].reps[r];
                    h.advance(g, r, p.c, p.w + 1);
                }
                A::Lead(g, r) => {
                    let gr = &mut h.gs[g];
                    (gr.leader, gr.reps[r].stuck, gr.reps[r].up) = (r, false, true);
                    let (len, n) = (gr.log.len(), gr.snaps.len() - 1);
                    h.advance(g, r, len, n);
                }
                A::Down(g, r) => {
                    let p = &mut h.gs[g].reps[r];
                    (p.up, p.subs) = (false, Subs::default());
                }
                A::Up(g, r) => h.gs[g].reps[r].up = true,
                A::Stuck(g, r) => h.gs[g].reps[r].stuck = true,
                A::Gc(g, r) => {
                    let gr = &mut h.gs[g];
                    gr.reps[r].floor = gr.snaps[gr.reps[r].w].1;
                }
                A::Replace(g, l) => {
                    let o = h.ms[0].replace(g, l, h.now);
                    h.merger_out(0, o);
                }
                A::Retype => h.retype(0),
                A::Restart => {
                    h.check(0);
                    let b = h.chk[0].since.is_none();
                    let (m, o) = Merger::new(if b { "a,b" } else { "a" }, ng as u32, 0, h.now);
                    h.ms[0] = m;
                    h.chk[0] = Chk { since: b.then_some(0), ..Chk::default() };
                    h.merger_out(0, o);
                }
                A::Tick => {
                    h.now += PERIOD;
                    h.tick();
                }
            }
        }
        let mut net: Vec<_> = h.net.values().map(|m| format!("{m:?}")).collect();
        net.sort();
        let chk: Vec<_> = h.chk.iter().map(|c| (&c.got, c.s, c.w, c.since)).collect();
        let w = (h.now, h.rev, &h.gs, &h.ms, &h.sid_node, &h.max_wm);
        let fp = fingerprint(&(w, net, chk, left));
        let n = acts(&h, left).len();
        (h.net, h.rng) = (BTreeMap::new(), Rng(0));
        h.heal(1000);
        (fp, n)
    }

    /// (groups, replicas, heal lag, budgets); `TENON_MC_FULL`: also the larger scopes.
    fn scopes() -> Vec<Scope> {
        let mut s = vec![
            (1, 2, 0, [2, 1, 1, 0, 0, 0, 0, 0, 0, 0]),
            (1, 2, 0, [2, 0, 0, 1, 1, 1, 0, 0, 0, 0]),
            (1, 2, 0, [2, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
            (1, 2, 0, [2, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
            (1, 2, 0, [2, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
            (1, 2, 0, [2, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            // A slow network: messages take 3 PERIODs, past the merger's first silence limit.
            (1, 2, 3 * PERIOD, [1, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
            (2, 2, 0, [1, 0, 0, 0, 2, 2, 0, 0, 0, 0]),
        ];
        if crate::sim::full() {
            s.extend([
                (1, 2, 0, [2, 1, 1, 0, 0, 0, 1, 0, 0, 0]),
                (1, 2, 0, [2, 1, 0, 0, 0, 0, 0, 1, 0, 0]),
                (1, 2, 0, [2, 1, 0, 0, 0, 0, 0, 0, 1, 0]),
                (1, 1, 0, [2, 1, 0, 0, 0, 0, 0, 1, 1, 0]),
                (1, 2, 0, [2, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
                (2, 2, 0, [2, 0, 0, 0, 2, 2, 0, 0, 0, 0]),
            ]);
        }
        s
    }

    #[test]
    fn stream_explore() {
        for s in scopes() {
            assert_eq!(explore(scope(s)), None, "scope {s:?}");
        }
    }

    /// Injected bugs, each caught by some exploration scope (201, resuming from wm_g, only costs a
    /// needless Gone restart: `stream::tests::resub_resumes_from_seen`).
    #[test]
    #[ignore]
    fn stream_explore_bugs() {
        let missed = crate::sim::mutants(&[202, 203, 204, 205, 89, 117], 0..1, |_| {
            for s in scopes() {
                assert_eq!(explore(scope(s)), None, "scope {s:?}");
            }
        });
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }
}
