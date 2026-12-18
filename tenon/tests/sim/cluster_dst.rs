//! Integrated DST: 3 real coordinators + 5 storage nodes running `Host<Kv>` over SimDisk-backed
//! LSMs (6 groups x 3 replicas), KV clients routed by key hash to the group leader of the latest
//! cluster state. Faults: drop/dup/delay, partitions, crash+restart of nodes (unsynced disk data
//! lost / torn) and coordinators. Checks: Agreement, RevUnique, RevOrder, WatermarkSafety,
//! per-key linearizability + durability of acked ops, LSM data == committed replay after a final
//! crash of every node, liveness after heal, determinism.

use super::check::{K, Kv, Op, World};
use super::{Faults, Process, Sim, explore, for_seeds, mutant_seeds, mutants};
use crate::repl::coord::{Admin, ClusterState, Config, Coordinator, Msg as CMsg};
use crate::repl::group::{Entry, Machine, PERIOD};
use crate::repl::host::{Apply, Event, Frame, Host, SNAP_IDLE, data_key, key};
use crate::repl::register::Acceptor;
use crate::repl::{Action, NodeId, Rng};
use crate::store::{Lsm, Mutation, Options, SimDisk};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const C: usize = 3;
const N: usize = 5;
/// Spare nodes, not listed initially: admin add / rejoin targets.
const S: usize = 5;
const ALL: usize = C + N + S;
pub(super) const G: usize = 6;
const COORDS: [NodeId; C] = [0, 1, 2];

pub(super) type Lsmc = std::rc::Rc<std::cell::RefCell<Lsm>>;

/// The replicated machine a cluster DST runs: the toy `Kv` or production `ObjMachine` (obj_dst).
pub(super) trait Wl: Apply<Op: Clone, Reply: std::fmt::Debug> + Sized + 'static {
    /// Entry/row size relative to Kv's, scaling the GC / snapshot-chunk bounds.
    const SCALE: usize = 1;
    /// Per-node state beside the host (obj_dst: the core's topology copy and Seal proposer).
    type X;
    fn opts() -> Options;
    fn host(id: NodeId, lsm: Lsmc) -> (Host<Self>, Self::X);
    /// After each host input (`st`: the State frame it carried, unchecked): the core's work.
    fn post(_h: &mut Host<Self>, _x: &mut Self::X, _now: u64, _st: Option<&ClusterState>) {}
    /// Reply to an op the node itself proposed (id >= `OWN`).
    fn own(_x: &mut Self::X, _id: u64) {}
    /// Whether a row of a home is visible to a node replicating groups `gs` (owner filter).
    fn keep(_st: &ClusterState, _gs: &[u32], _k: &[u8], _v: &[u8]) -> bool {
        true
    }
    /// A new client op routed to group g.
    fn op(h: &mut Harness<Self>, id: u64, g: usize) -> Self::Op;
    /// A valid request after recovery. Replication can deliver an application
    /// error even when the group can't execute a single successful write.
    fn probe(h: &mut Harness<Self>, id: u64, g: usize) -> Self::Op {
        Self::op(h, id, g)
    }
    fn success(_: &Self::Reply) -> bool {
        true
    }
    /// Expected `d g` rows (group prefix stripped) after applying the committed prefix `log`.
    fn rows(log: &[&Entry]) -> Vec<(Vec<u8>, Vec<u8>)>;
    /// Invariants over a replica's `d g` rows after quiescence.
    fn check_rows(_rows: &[(Vec<u8>, Vec<u8>)]) {}
    /// Watch pipeline (watch_dst): a received stream frame (`inp`) or one host step's actions
    /// (`flushed`: after a sync); returns the frames to send.
    fn stream(
        _h: &Host<Self>,
        _x: &mut Self::X,
        _now: u64,
        _inp: Option<(NodeId, Frame)>,
        _acts: &[PAct<Self>],
        _flushed: bool,
    ) -> Vec<(NodeId, Frame)> {
        vec![]
    }
    fn check(h: &Harness<Self>, strict_rt: bool);
    /// Called once at the start of a run (`Harness::new`).
    fn begin() {}
    /// After heal and settle: the workload's own work left done (obj_dst: transactions).
    fn drain(_h: &mut Harness<Self>) {}
}

impl Wl for Kv {
    fn opts() -> Options {
        Options::new(
            |k, b, ops| match k.last() {
                Some(&CNT) => {
                    (b.map_or(0, u) + ops.iter().map(|o| u(o)).sum::<u64>()).to_be_bytes().to_vec()
                }
                _ => ops.last().map_or(b.unwrap_or(&[]), |v| v).to_vec(),
            },
            |_, _, _| true,
        )
    }
    type X = ();
    fn host(id: NodeId, lsm: Lsmc) -> (Host<Self>, ()) {
        let l2 = lsm.clone();
        let mk = move |g| kv_load(&l2.borrow(), g);
        (Host::new(id, coords(), lsm, mk).unwrap(), ())
    }
    fn op(h: &mut Harness<Kv>, id: u64, g: usize) -> Op {
        let k = (g + SHAPE.get().2 * h.sim.rng.below(2) as usize) as u8;
        let k = match h.sim.rng.below(3) {
            0 => K::Put(k, id * h.sim.rng.below(4).min(1)),
            1 => K::Cas(k, h.sim.rng.below(id + 1), id),
            _ => K::Get(k),
        };
        Op { id, k }
    }
    fn rows(log: &[&Entry]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut kv = Kv::default();
        for e in log {
            if let Some(d) = &e.data {
                kv.apply(e.rev, d);
            }
        }
        kv.committed(u64::MAX);
        let mut want: Vec<_> =
            kv.0.iter().map(|(&k, v)| (vec![k], v.to_be_bytes().to_vec())).collect();
        if !log.is_empty() {
            want.push((vec![CNT], (log.len() as u64).to_be_bytes().to_vec()));
        }
        want
    }
    fn check(h: &Harness<Kv>, strict_rt: bool) {
        h.w.check(strict_rt)
    }
}

/// Ids of ops a node proposes itself (Seals).
pub(super) const OWN: u64 = 1 << 40;

pub(super) enum P<M: Wl> {
    Coord(Box<Coordinator>),
    Host(Box<Host<M>>, M::X),
    /// Fail-stopped on a disk error (as `node/core.rs` `or_die`); the harness crashes it.
    Dead,
}

pub(super) type Ev<M> = (u64, Event<<M as Machine>::Reply>);
pub(super) type PAct<M> = Action<Frame, Acceptor, Ev<M>>;

fn kv_apply(g: u32, e: &Entry, b: &mut Vec<Mutation>) {
    if let Some(d) = &e.data
        && d.len() == 17
    {
        b.push(match u(&d[9..]) {
            0 => Mutation::Delete(data_key(g, &d[8..9])),
            _ => Mutation::Put(data_key(g, &d[8..9]), d[9..].to_vec()),
        });
    }
    // Applied-entry counter (a non-idempotent Merge): double or skipped applies show up.
    b.push(Mutation::Merge(data_key(g, &[CNT]), 1u64.to_be_bytes().to_vec()));
}

const CNT: u8 = 0xff;

/// Committed Kv state of group g from its LSM data (what a restarted/installed replica runs on).
fn kv_load(l: &Lsm, g: u32) -> Kv {
    let mut kv = Kv::with_rows(kv_apply);
    for (k, v) in l.scan(&data_key(g, &[]), &data_key(g, &[CNT]), usize::MAX).unwrap() {
        kv.0.insert(k[4], u64::from_be_bytes(v.try_into().unwrap()));
    }
    kv
}

fn u(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().unwrap())
}

/// With `ERRS`: disk errors on 1 seed in 4 (0.2 % of write/sync/rename calls, fsyncgate on half
/// of them).
fn fail(d: SimDisk, seed: u64) -> SimDisk {
    if ERRS.get() && seed % 4 == 3 {
        d.fail(2, seed % 8 == 7);
    }
    d
}

fn open(disk: &SimDisk, mut o: Options) -> Lsmc {
    (o.memtable_bytes, o.sst_bytes, o.block_bytes) = (8 << 10, 8 << 10, 1 << 10);
    std::rc::Rc::new(std::cell::RefCell::new(Lsm::open(Box::new(disk.clone()), o).unwrap()))
}

thread_local! {
    /// Summed over runs (`vacuity`): runs, fail-stops, wipes, power failures, runs crashing a
    /// snapshot receiver, ballots. Topology epochs are not counted: the tests that call
    /// `vacuity` never split, so `h.epochs` is empty (see `vacuity`).
    static STATS: std::cell::RefCell<[u64; 6]> = const { std::cell::RefCell::new([0; 6]) };
    /// Disk errors on (`fail`); set by the DSTs and mutant runners, not by regression seeds.
    pub(super) static ERRS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SLOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// `TENON_SIM_MEMBERSHIP` (set per thread by `regress::historic_seeds`).
    pub(super) static MEMBERSHIP: std::cell::Cell<bool> =
        std::cell::Cell::new(std::env::var("TENON_SIM_MEMBERSHIP").is_ok());
    /// `TENON_SIM_NOCUTPAUSE`: no directed cuts / pauses (`regress` pins the older schedules).
    pub(super) static NOCUTPAUSE: std::cell::Cell<bool> =
        std::cell::Cell::new(std::env::var("TENON_SIM_NOCUTPAUSE").is_ok());
    /// (coordinators, storage nodes, groups, spares) in use; the other ids stay down (the
    /// exhaustive scopes' small clusters).
    pub(super) static SHAPE: std::cell::Cell<(usize, usize, usize, usize)> =
        const { std::cell::Cell::new((C, N, G, S)) };
}

/// The coordinators in use.
pub(super) fn coords() -> Vec<NodeId> {
    COORDS[..SHAPE.get().0].to_vec()
}

thread_local! {
    /// Opt-in Position egress consolidation for the `sampled_position*` tests only.
    static POSITION_MODE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Per storage node: its router's Position gate (`node::Positions`).
    static POS_LAST: std::cell::RefCell<BTreeMap<NodeId, crate::node::Positions>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
    /// Storage nodes whose first delivered `Pos { req: PUSH }` reply was dropped this run.
    static POS_DROPPED: std::cell::RefCell<BTreeSet<NodeId>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
    /// [Position polls seen, sent (rewritten to PUSH), suppressed by the period, PUSH replies
    /// dropped].
    static POS_STATS: std::cell::Cell<[u64; 4]> = const { std::cell::Cell::new([0; 4]) };
}

/// Enables the opt-in transform for one test; clearing the per-run maps avoids leaking state
/// into later runs (and keeps every existing test's pinned schedule).
pub(super) struct PositionMode;

impl PositionMode {
    pub(super) fn new() -> Self {
        assert!(!POSITION_MODE.replace(true), "PositionMode is not reentrant");
        POS_LAST.with_borrow_mut(|m| m.clear());
        POS_DROPPED.with_borrow_mut(|s| s.clear());
        POS_STATS.set([0; 4]);
        Self
    }
}

impl Drop for PositionMode {
    fn drop(&mut self) {
        POSITION_MODE.set(false);
        POS_LAST.with_borrow_mut(|m| m.clear());
        POS_DROPPED.with_borrow_mut(|s| s.clear());
    }
}

/// Counts for the assertions of the `sampled_position*` tests.
pub(super) fn position_stats() -> [u64; 4] {
    POS_STATS.get()
}

/// Per run, keep the period/drop state thread-local but bounded: a restarted node starts fresh.
fn position_reset_run() {
    if POSITION_MODE.get() {
        POS_LAST.with_borrow_mut(|m| m.clear());
        POS_DROPPED.with_borrow_mut(|s| s.clear());
    }
}

/// The router's Position consolidation (`node::Positions`, `node::coalesce`), at the
/// core->router egress seam, on the router's millisecond clock: a Position poll is sent (as
/// `coord::PUSH`, applied by `Host::on_push` to every group) when its coordinator's gate is due.
/// Next/Epoch frames pass unchanged.
fn position_egress<M: Wl>(id: NodeId, now: u64, acts: Vec<PAct<M>>) -> Vec<PAct<M>> {
    if !POSITION_MODE.get() {
        return acts;
    }
    acts.into_iter()
        .filter_map(|a| match a {
            Action::Send { to, msg: Frame::Coord(m @ CMsg::Position { .. }) } => {
                let mut stats = POS_STATS.get();
                stats[0] += 1;
                // Host time unit = 200µs.
                let send = POS_LAST.with_borrow_mut(|p| p.entry(id).or_default().due(to, now / 5));
                stats[2] += !send as u64;
                stats[1] += send as u64;
                POS_STATS.set(stats);
                send.then(|| Action::Send { to, msg: Frame::Coord(crate::node::coalesce(m)) })
            }
            a => Some(a),
        })
        .collect()
}

/// Directed loss: the first delivered `Pos { req: PUSH }` reply to each storage node per run is
/// dropped; a later poll must repair the skipped position.
fn position_drop_reply(id: NodeId, f: &Frame) -> bool {
    if !POSITION_MODE.get() {
        return false;
    }
    let Frame::Coord(CMsg::Pos { req: crate::repl::coord::PUSH, .. }) = f else {
        return false;
    };
    if !POS_DROPPED.with_borrow_mut(|d| d.insert(id)) {
        return false;
    }
    let mut stats = POS_STATS.get();
    stats[3] += 1;
    POS_STATS.set(stats);
    true
}

/// A live storage node's host.
fn host<M: Wl>(sim: &mut Sim<P<M>>, n: NodeId) -> Option<&mut Host<M>> {
    match sim.node(n)? {
        P::Host(h, _) => Some(h),
        _ => None,
    }
}

/// Runs `f`; an injected disk error (`SimDisk::fail`) surfacing as a panic gives `None`.
fn eio<R>(f: impl FnOnce() -> R) -> Option<R> {
    let e = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => return Some(r),
        Err(e) => e,
    };
    let m = e.downcast_ref::<String>().map_or("", |s| s.as_str());
    if !m.contains("injected EIO") {
        std::panic::resume_unwind(e);
    }
    None
}

impl<M: Wl> P<M> {
    /// Feeds one input; only ticks flush (one sync per tick).
    fn host(
        &mut self,
        now: u64,
        flush: bool,
        st: Option<ClusterState>,
        f: impl FnOnce(&mut Host<M>, u64),
    ) -> Vec<PAct<M>> {
        let P::Host(h, x) = self else { return vec![] };
        let Some(acts) = eio(|| Self::step(h, x, now, flush, st, f)) else {
            // Committed slots it emitted but never released: the failing `flush` may already
            // have made their apply durable (barrier), so no restart re-emits them, and the
            // oracle's log would have a gap (seeds 126507, 78127, 609147, 249475). Entries only:
            // the watermark stays as released.
            let lost = h.take_committed().into_iter().filter_map(|e| match e {
                Event::Committed { group, from, ents, .. } => Some(Action::Done {
                    id: 0,
                    result: (0, Event::Committed { group, from, ents, wm: 0 }),
                }),
                _ => None,
            });
            let lost = lost.collect();
            *self = P::Dead;
            return lost;
        };
        acts
    }

    fn step(
        h: &mut Host<M>,
        x: &mut M::X,
        now: u64,
        flush: bool,
        st: Option<ClusterState>,
        f: impl FnOnce(&mut Host<M>, u64),
    ) -> Vec<PAct<M>> {
        // The opt-in Position mode tests the per-node poll path, not the coordinator's grant
        // fanout (which only runs while a heartbeat reported open client watches): the watch
        // source cache is independent of this flag.
        if POSITION_MODE.get() {
            h.watch = false;
        }
        // A joiner that had no replica before this configuration cannot start
        // empty: the group's log can omit keys inherited from a sibling.
        // Skip the first configuration after restart (a stored replica may exist).
        let joining = st.as_ref().filter(|s| h.state.is_some() && !h.stale(s)).map(|s| {
            s.groups
                .iter()
                .enumerate()
                .filter_map(|(g, gr)| {
                    (gr.new.contains(&h.id) && h.group(g as u32).is_none()).then_some(g as u32)
                })
                .collect::<Vec<_>>()
        });
        f(h, now);
        if let Some(gs) = joining.filter(|gs| !gs.is_empty()) {
            let snaps = h.snaps();
            for g in gs {
                assert!(
                    h.group(g).is_none() || snaps.contains(&g),
                    "{}: g{g} joined without a snapshot",
                    h.id
                );
            }
        }
        M::post(h, x, now, st.as_ref());
        if st.is_some()
            && let Some(s) = &h.state
        {
            check_nonce(h.id, h.nonce, s);
        }
        // Slow disk (odd seeds): no sync during one third of the time, widening the window
        // between a node's early sends and its sync.
        let flush = flush && !(SLOW.get() && (now / 40).is_multiple_of(3));
        // Non-tick inputs release only the pre-sync actions (leader Accept/Commit, replies): a
        // crash before the next tick loses their unsynced writes after they were sent.
        let acts = if flush { h.flush().unwrap() } else { h.early() };
        let mut acts: Vec<PAct<M>> = acts
            .into_iter()
            .filter_map(|a| match a {
                Action::Send { to, msg } => Some(Action::Send { to, msg }),
                Action::Persist(()) => unreachable!(),
                Action::Done { id, .. } if id >= OWN => {
                    M::own(x, id);
                    None
                }
                // Capture the visible LSM prefix at release, before later inputs or a crash.
                Action::Done { result: r @ Event::ReadReady { group, ok: true, .. }, .. } => {
                    let a = crate::repl::host::stored_applied(&h.lsm.borrow(), group).unwrap();
                    Some(Action::Done { id: 0, result: (a.map_or(0, |x| x.0 as u64), r) })
                }
                Action::Done { id, result } => Some(Action::Done { id, result: (id, result) }),
            })
            .collect();
        // At the router seam, before the watch pipeline sees the host's actions.
        acts = position_egress::<M>(h.id, now, acts);
        let out = M::stream(h, x, now, None, &acts, flush);
        acts.extend(out.into_iter().map(|(to, msg)| Action::Send { to, msg }));
        acts
    }
}

impl<M: Wl> Process for P<M> {
    type Msg = Frame;
    type Durable = Acceptor;
    type Out = Ev<M>;
    fn handle(&mut self, now: u64, from: NodeId, msg: Frame) -> Vec<PAct<M>> {
        if let P::Host(h, _) = &*self
            && position_drop_reply(h.id, &msg)
        {
            return vec![];
        }
        match (self, msg) {
            (P::Coord(c), Frame::Coord(m)) => coord_acts::<M>(c.handle(now, from, m)),
            (P::Coord(_), _) => vec![],
            (
                P::Host(h, x),
                f @ (Frame::Sub(_)
                | Frame::Unsub(_)
                | Frame::Events(_)
                | Frame::Gone(_)
                | Frame::Coord(CMsg::Fence { .. } | CMsg::Fences { .. })),
            ) => {
                let out = M::stream(h, x, now, Some((from, f)), &[], false);
                out.into_iter().map(|(to, msg)| Action::Send { to, msg }).collect()
            }
            // Released (it was leaving): it exits, a supervisor restarts it.
            (p @ P::Host(..), Frame::Coord(CMsg::Released)) => {
                *p = P::Dead;
                vec![]
            }
            (p, msg) => {
                let st = match &msg {
                    Frame::Coord(CMsg::State(s)) => Some(s.clone()),
                    _ => None,
                };
                p.host(now, false, st, |h, now| h.handle(now, from, msg).unwrap())
            }
        }
    }
    fn tick(&mut self, now: u64) -> Vec<PAct<M>> {
        match self {
            P::Coord(c) => coord_acts::<M>(c.tick(now)),
            p => p.host(now, true, None, |h, now| h.tick(now).unwrap()),
        }
    }
}

fn coord_acts<M: Wl>(acts: Vec<crate::repl::coord::Act>) -> Vec<PAct<M>> {
    for a in &acts {
        if let Action::Send { to, msg: CMsg::State(s) } = a {
            check_sent(*to, s);
        }
    }
    acts.into_iter()
        .filter_map(|a| match a {
            Action::Send { to, msg } => Some(Action::Send { to, msg: Frame::Coord(msg) }),
            Action::Persist(d) => Some(Action::Persist(d)),
            Action::Done { .. } => None,
        })
        .collect()
}

/// `fixed`: no node is ever declared dead (no membership change).
const DEAD: u64 = 3000;

fn cfg(fixed: bool) -> Config {
    let (_, n, g, _) = SHAPE.get();
    Config {
        coords: coords(),
        nodes: (C as NodeId..(C + n) as NodeId).collect(),
        addrs: vec![],
        groups: g as u32,
        chunk: 64,
        seq_lease: 1000,
        dead_timeout: if fixed { u64::MAX / 4 } else { DEAD },
        split: 0,
    }
}

impl<M: Wl> Harness<M> {
    /// Per home: the node's rows equal the rev-ordered replay of the applied prefixes of its
    /// local groups of that home (owner-filtered: siblings share the home's rows).
    fn check_lsm(log: &[BTreeMap<usize, Entry>], h: &Host<M>, v: &ClusterState) {
        let l = h.lsm.borrow();
        let has = |t: u8, g: u32| l.get(&key(t, g, &[])).unwrap();
        // A removed node serves nothing. Once it learned its removal (its heartbeat is answered
        // with the state) and flushed, it holds no replica.
        if v.nodes.get(&h.id).is_none_or(|i| i.dead) {
            let st = h.state.as_ref().and_then(|s| s.nodes.get(&h.id));
            if st.is_some_and(|i| i.dead) && !h.dropping() {
                let left: Vec<u32> = (0..v.groups.len() as u32)
                    .filter(|&g| has(b'm', g).is_some() || !rows(&l, g as usize).is_empty())
                    .collect();
                assert!(left.is_empty(), "removed node {} keeps {left:?}", h.id);
            }
            return;
        }
        for hm in homes(v) {
            let gs: Vec<u32> = (0..v.groups.len() as u32)
                .filter(|&g| v.groups[g as usize].home == hm && has(b'm', g).is_some())
                .collect();
            let all = v.groups.iter().filter(|g| g.home == hm).count();
            // Mid-snapshot (`s g`): data is partially overwritten until the install. A sibling
            // not local here wrote rows of keys now owned by local ones: only checked quiesced.
            if gs.len() < all || gs.iter().any(|&g| has(b's', g).is_some()) {
                continue;
            }
            let mut ents = vec![];
            for &g in &gs {
                let applied = crate::repl::host::stored_applied(&l, g).unwrap().map_or(0, |a| a.0);
                let lg = log.get(g as usize).map_or(0, |x| x.len());
                assert!(applied <= lg, "node {} g{g} applied {applied} > committed", h.id);
                // By slot: a gap must not shift later entries into the applied prefix.
                let pre = log.get(g as usize).into_iter().flat_map(|x| x.range(..applied));
                let pre: Vec<&Entry> = pre.map(|x| x.1).collect();
                assert!(
                    pre.len() == applied,
                    "node {} g{g}: gap in committed log below applied {applied}",
                    h.id
                );
                ents.extend(pre);
            }
            let want = Self::visible(v, &gs, l.horizon(), M::rows(&Self::by_rev(ents)));
            let got = Self::visible(v, &gs, 0, rows(&l, hm as usize));
            assert_eq!(got, want, "node {} home {hm} {gs:?}: LSM data != committed replay", h.id);
        }
    }

    fn by_rev(mut ents: Vec<&Entry>) -> Vec<&Entry> {
        ents.sort_by_key(|e| e.rev);
        ents
    }

    /// Rows of `gs` not filtered at horizon `hz`.
    fn visible(v: &ClusterState, gs: &[u32], hz: u64, rows: Rows) -> Rows {
        let (full, f) = (|k: &[u8]| [&[0u8; 4][..], k].concat(), M::opts().filter);
        rows.into_iter()
            .filter(|(k, x)| M::keep(v, gs, &full(k), x) && f(&full(k), x, hz))
            .collect()
    }
}

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// Whether node n is in some group (`members` or `prev`).
fn used(v: &ClusterState, n: NodeId) -> bool {
    (v.groups.iter()).any(|g| g.members.contains(&n) || g.prev.contains(&n))
}

/// Whether `id` holds a replica of some group (`new` is always also in `members`).
fn placed(st: &ClusterState, id: NodeId) -> bool {
    (st.groups.iter()).any(|g| g.members.contains(&id) || g.prev.contains(&id))
}

/// A host that adopts a state of a multi-node cluster as a replica (`members` or `prev`) has
/// its own data nonce recorded in that state's `nodes` ( Fix A).
fn check_nonce(id: NodeId, nonce: u64, st: &ClusterState) {
    if st.nodes.len() > 1 && placed(st, id) {
        let got = st.nodes.get(&id).map_or(0, |i| i.nonce);
        assert!(got == nonce && nonce != 0, "v{}: node {id} nonce {got} != {nonce}", st.version);
    }
}

/// No state is sent to a live node of a multi-node cluster placed in a group before its nonce
/// is recorded (`state_to`'s skip; Fix A).
fn check_sent(to: NodeId, st: &ClusterState) {
    let zero = st.nodes.get(&to).is_none_or(|i| i.nonce == 0 && !i.dead);
    if st.nodes.len() > 1 && zero && placed(st, to) {
        panic!("v{}: state sent to {to} without its nonce", st.version);
    }
}

fn homes(v: &ClusterState) -> Vec<u32> {
    let mut homes: Vec<u32> = v.groups.iter().map(|g| g.home).collect();
    homes.sort();
    homes.dedup();
    homes
}

/// `d g` rows, group prefix stripped.
fn rows(l: &Lsm, g: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (from, to) = (data_key(g as u32, &[]), data_key(g as u32 + 1, &[]));
    let got = l.scan(&from, &to, usize::MAX).unwrap();
    got.into_iter().map(|(k, v)| (k[4..].to_vec(), v)).collect()
}

pub(super) struct Harness<M: Wl> {
    pub(super) sim: Sim<P<M>>,
    disks: std::rc::Rc<std::cell::RefCell<Vec<SimDisk>>>,
    pub(super) w: World<M::Op, M::Reply>,
    /// Nodes the nemesis keeps down until this time (u64::MAX: retired for good).
    hold: Vec<u64>,
    /// When each node last restarted / crashed.
    up_at: Vec<u64>,
    down_at: Vec<u64>,
    /// View version when it restarted after a down time >= `DEAD` (seed 47295).
    up_ver: Vec<Option<u64>>,
    /// Admin ops issued (re-sent after heal until the state reflects them), next spare id.
    admin: Vec<Admin>,
    spare: NodeId,
    /// Nodes wiped in place (never tombstoned if they stay down).
    inplace: Vec<NodeId>,
    /// Repartition nemesis on; ranges before each split (merge-back targets); every epoch seen.
    repart: bool,
    hist: Vec<Vec<(u64, u32)>>,
    pub(super) epochs: BTreeMap<u64, Vec<(u64, u32)>>,
    seed: u64,
    /// Fail-stops on disk errors, wipes, power failures, runs with a snapshot in flight.
    stat: [u64; 4],
    /// Per node: each group's `dapplied` when it last crashed (checked at its restart).
    da: Vec<Vec<(u32, usize)>>,
    /// Per node: when some live coordinator last found it silent past LEADER_TIMEOUT, and the
    /// state version then.
    unheard: Vec<u64>,
    unheard_ver: Vec<u64>,
}

impl<M: Wl> Harness<M> {
    fn new(seed: u64, repart: bool, fixed: bool) -> Self {
        Self::cell(seed, repart, fixed, 0, 1)
    }

    fn cell(seed: u64, repart: bool, fixed: bool, cell: u32, cells: u32) -> Self {
        M::begin();
        let disks: Vec<SimDisk> =
            (0..ALL).map(|i| fail(SimDisk::new(seed * 31 + i as u64), seed)).collect();
        let disks = std::rc::Rc::new(std::cell::RefCell::new(disks));
        let d2 = disks.clone();
        let mut sim = Sim::new(
            seed,
            ALL,
            Box::new(move |id, d, rng| {
                if (id as usize) < C {
                    // Enlisted from the start (coord_dst covers the join): pinned seeds replay.
                    let a = Acceptor { voters: cfg(fixed).coords, ..Acceptor::voter() };
                    let mut config = cfg(fixed);
                    config.groups *= cells;
                    let mut c = Coordinator::new_cell(
                        id,
                        config,
                        Some(d.unwrap_or(&a)),
                        Rng(rng.next_u64()),
                        cell,
                        cells,
                    );
                    // Each simulated storage process runs one Host on one core.
                    c.placement.cores = 1;
                    P::Coord(Box::new(c))
                } else {
                    // A disk error while recovering: the process restarts again.
                    let d = d2.borrow()[id as usize].clone();
                    let (mut h, x) =
                        std::iter::repeat_with(|| eio(|| M::host(id, open(&d, M::opts()))))
                            .find_map(|r| r)
                            .unwrap();
                    // Tiny bounds: GC and multi-chunk snapshots in every run.
                    (h.max_lag, h.chunk) = (200 * M::SCALE, 30 * M::SCALE);
                    P::Host(Box::new(h), x)
                }
            }),
        );
        // Clock rates within +-4% (the bound `coord::Config::seq_lease` is safe for).
        sim.rate = (0..ALL).map(|_| 960 + sim.rng.below(81)).collect();
        let (c, n, _, s) = SHAPE.get();
        let mut hold = vec![0; ALL];
        for i in (c..C).chain(C + n + s..ALL) {
            sim.crash(i as NodeId);
            hold[i] = u64::MAX;
        }
        Harness {
            sim,
            disks,
            w: World::new(SHAPE.get().2),
            hold,
            up_at: vec![0; ALL],
            down_at: vec![0; ALL],
            up_ver: vec![None; ALL],
            admin: vec![],
            spare: (C + n) as NodeId,
            inplace: vec![],
            repart,
            hist: vec![],
            epochs: BTreeMap::new(),
            seed,
            stat: [0; 4],
            da: vec![vec![]; ALL],
            unheard: vec![0; ALL],
            unheard_ver: vec![0; ALL],
        }
    }

    /// Repartition nemesis: split a group (up to 10 groups) or merge the last split back.
    fn repartition(&mut self) {
        let Some(v) = self.view().filter(|v| v.topo.len() == 1) else {
            return;
        };
        let r = v.topo[0].ranges.clone();
        if v.groups.len() < 10 && (self.hist.is_empty() || self.sim.rng.below(2) == 0) {
            let gs = self.owned();
            let g = gs[self.sim.rng.below(gs.len() as u64) as usize];
            self.hist.push(r);
            self.admin(Admin::Split(g as u32));
        } else if let Some(old) = self.hist.pop() {
            self.admin(Admin::Ranges(old));
        }
    }

    /// Groups owning a range in the newest epoch (all initial groups before any state).
    fn owned(&mut self) -> Vec<usize> {
        let Some(v) = self.view() else {
            return (0..SHAPE.get().2).collect();
        };
        let mut gs: Vec<usize> =
            v.topo.last().unwrap().ranges.iter().map(|r| r.1 as usize).collect();
        gs.sort();
        gs.dedup();
        gs
    }

    /// Admin op, as forwarded by a node to every coordinator (the primary applies it).
    fn admin(&mut self, op: Admin) {
        self.admin.push(op.clone());
        let Some(v) = self.view() else { return };
        let e = v.topo.last().map_or(0, |t| t.e);
        let Some(from) = v.listed().into_iter().find(|&n| self.sim.up(n)) else {
            return;
        };
        for c in COORDS {
            self.sim.with(c, |p, now| match p {
                P::Coord(x) => coord_acts::<M>(x.handle(now, from, CMsg::Admin(op.clone(), e))),
                _ => vec![],
            });
        }
    }

    /// Usable listed nodes as the nemesis sees them (removed/retired ones excluded).
    fn usable(&self) -> Vec<NodeId> {
        let removed = |n: NodeId| self.admin.contains(&Admin::Remove(n));
        (C as NodeId..self.spare)
            .filter(|&n| self.hold[n as usize] != u64::MAX && !removed(n))
            .collect()
    }

    /// A permanent loss (killed for good or removed) is still in some group: one at a time.
    fn lost(&mut self) -> bool {
        // No coordinator holds the state (all down or restarting): it may be (seed 153290).
        let Some(v) = self.view() else { return true };
        let gone = |n: &NodeId| {
            self.hold[*n as usize] == u64::MAX || self.admin.contains(&Admin::Remove(*n))
        };
        let mut gs = v.groups.iter();
        gs.any(|g| g.members.iter().chain(&g.prev).any(gone))
    }

    /// Some replica other than `x` is down or unheard by a live coordinator (partitioned,
    /// paused, just restarted): it may be replaced by a joiner meanwhile, which does not count
    /// under rule (a), so a permanent loss of `x` now could be a second loss in its groups.
    fn unsettled(&mut self, v: &ClusterState, x: NodeId) -> bool {
        let used = |n: &NodeId| used(v, *n);
        // ...nor just restarted: a replacement decided while it was down may still be in flight
        // (seed 4219).
        let t = crate::repl::coord::LEADER_TIMEOUT;
        // (`heard` is in the coordinator's own, drifting clock: seed 29821.)
        let mut cut = false;
        for c in COORDS {
            let local = self.sim.now * self.sim.rate[c as usize] / 1000;
            if let Some(P::Coord(c)) = self.sim.node(c) {
                cut |= (v.listed().iter())
                    .filter(|&&n| n != x && used(&n))
                    .any(|&n| local > c.heard(n).saturating_add(t));
            }
        }
        cut || (v.listed().iter()).any(|&n| {
            let i = n as usize;
            n != x
                && used(&n)
                // ...nor until the state changed since it came back from a long down time:
                // a CAS replacing it may be in flight for longer (seed 47295).
                && (!self.sim.up(n)
                    || self.sim.now < self.up_at[i] + t
                    // ...nor just heard again by a coordinator (partition, pause): it may
                    // have decided a replacement while the node was silent (seed 45045).
                    || self.sim.now < self.unheard[i] + t
                    // ...nor until a state newer than the one it was silent in committed: the
                    // CAS replacing it may stay in flight longer, e.g. while a coordinator is down
                    // (seed 6851942). (A CAS on an older version fails once a newer one commits.)
                    || v.version <= self.unheard_ver[i]
                    || self.up_ver[i] == Some(v.version))
        })
    }

    /// A node's disk is wiped and it rejoins under a NEW id (`bug(9)`: the same id, unfenced);
    /// `inplace`: whether it also restarts in place (None: at random).
    fn rejoin(&mut self, x: NodeId, inplace: Option<bool>) -> bool {
        let reuse = crate::repl::bug(9);
        if !self.rejoinable(x, reuse) {
            return false;
        }
        let v = self.view().unwrap();
        self.crash(x);
        self.da[x as usize].clear();
        self.disks.borrow_mut()[x as usize] =
            fail(SimDisk::new(self.sim.rng.next_u64()), self.seed);
        // Half the time it also restarts in place under its old id, with no admin removal:
        // the data-dir nonce must fence it (`bug(46)`: not fenced).
        // (Only once the coordinator recorded its nonce: before, nothing can fence it.)
        let known = v.nodes.get(&x).is_some_and(|i| i.nonce != 0);
        if !reuse && known && inplace.unwrap_or_else(|| self.sim.rng.below(2) == 0) {
            self.restart(x);
            self.inplace.push(x);
        } else {
            self.admin(Admin::Remove(x));
        }
        let id = if reuse {
            self.admin.retain(|a| a != &Admin::Remove(x));
            self.restart(x);
            x
        } else {
            self.hold[x as usize] = u64::MAX;
            self.spare += 1;
            self.spare - 1
        };
        self.admin(Admin::Add(id, format!("127.0.0.1:{}", 10_000 + id)));
        true
    }

    /// Whether x may be wiped now (`reuse`: under its own id).
    fn rejoinable(&mut self, x: NodeId, reuse: bool) -> bool {
        // One permanent loss at a time: a second one before the first is replaced everywhere
        // could take a quorum of some group's data.
        let Some(v) = self.view() else { return false };
        // (A node wiped in place that stays down is never tombstoned: count group membership.)
        let used = |n: &NodeId| used(&v, *n);
        // One not yet tombstoned may still be added to a group (unless wiped in place and down).
        let zombie =
            |n: &NodeId| !v.nodes[n].dead && (self.sim.up(*n) || !self.inplace.contains(n));
        let busy = (v.listed().iter())
            .any(|n| self.hold[*n as usize] == u64::MAX && (used(n) || zombie(n)));
        // ...and its replacements hold the data (a joiner is in `members` before its snapshot).
        let snapping: usize =
            (v.listed().into_iter()).filter_map(|n| Some(host(&mut self.sim, n)?.snapping())).sum();
        // Avoid a second loss while a joiner waits (seed 208): with
        // rule (a) the group must then stall ("turnover stuck"), never lose acked data.
        let joining = v.groups.iter().any(|g| !g.new.is_empty());
        let down = self.unsettled(&v, x);
        // ...nor while an admin-removed node is still in a group (seed 1453).
        let lost = self.lost();
        let spare = self.hold.get(self.spare as usize) == Some(&0);
        !(busy || lost || down || snapping > 0 || joining || (!reuse && !spare))
    }

    /// After heal: re-sends admin ops until the state reflects them, then waits for every group
    /// to have 3 members, no `prev`, and no removed node listed.
    fn membership(&mut self) {
        let deadline = self.sim.now + 60_000;
        loop {
            self.sim.run_until(self.sim.now + 200);
            self.collect();
            let v = self.view().unwrap();
            let stable = v
                .groups
                .iter()
                .all(|g| g.members.len() == 3 && g.prev.is_empty())
                // (A tombstoned member, e.g. wiped in place, is replaced too.)
                && (v.groups.iter()).all(|g| g.members.iter().all(|m| !v.nodes[m].dead))
                // (A member killed for good, never tombstoned, is replaced too.)
                && !self.lost();
            // Liveness of the move: the old epoch is pruned.
            if !self.resend() && stable && v.topo.len() == 1 {
                return;
            }
            if self.sim.now >= deadline {
                self.dump();
                panic!("membership not settled: {v:?} admin {:?}", self.admin);
            }
        }
    }

    /// Re-sends admin ops the state does not reflect yet (an operator retrying); true if any.
    fn resend(&mut self) -> bool {
        let Some(v) = self.view() else { return false };
        let ok = |a: &Admin| match a {
            Admin::Add(id, _) => v.nodes.contains_key(id),
            Admin::Remove(id) => !v.listed().contains(id),
            Admin::Split(_) | Admin::Ranges(_) => true,
        };
        let todo: Vec<Admin> = self.admin.iter().filter(|a| !ok(a)).cloned().collect();
        for a in &todo {
            self.admin(a.clone());
            self.admin.pop();
        }
        !todo.is_empty()
    }

    fn crash(&mut self, i: NodeId) {
        if self.sim.up(i) {
            self.down_at[i as usize] = self.sim.now;
        }
        if let Some(h) = host(&mut self.sim, i) {
            let n = h.state.as_ref().map_or(0, |s| s.groups.len() as u32);
            let da = (0..n).filter_map(|g| Some((g, h.group(g)?.dapplied)));
            self.da[i as usize] = da.collect();
        }
        self.sim.crash(i);
        if i as usize >= C {
            self.disks.borrow()[i as usize].crash();
            // Replies already released by Sim::exec precede the connection loss. Otherwise
            // fail marks them Unknown and World::reply silently ignores the ack at collect.
            self.collect_events();
            self.w.fail(i);
        }
    }

    fn restart(&mut self, i: NodeId) {
        self.up_at[i as usize] = self.sim.now;
        let long = self.sim.now >= self.down_at[i as usize] + DEAD;
        self.up_ver[i as usize] = self.view().filter(|_| long).map(|v| v.version);
        self.sim.restart(i);
        // `dapplied` (log GC, Accepted reports) counts only rows a crash keeps (bug 76).
        let da = std::mem::take(&mut self.da[i as usize]);
        if let Some(h) = host(&mut self.sim, i) {
            for (g, d) in da {
                let a = crate::repl::host::stored_applied(&h.lsm.borrow(), g).unwrap();
                assert!(a.map_or(0, |a| a.0) >= d, "node {i} g{g}: dapplied {d} lost");
            }
        }
    }

    /// After quiescence: every member's `d g` is byte-identical to the committed replay, and its
    /// in-memory log is bounded (GC ran).
    fn quiesced(&mut self) {
        // Checked over a window with no config/topology change: a coordinator keeps the admin
        // ops queued in an earlier tenure and applies them when it leads again (seed 23348558:
        // a Split queued during the faults applied here, then a rebalance moved a replica of
        // g0, whose old member still held its rows as a `prev` replica). Long enough for a
        // snapshot under way to ask again for a lost chunk.
        let cfg = |v: &ClusterState| (v.groups.clone(), v.topo.clone());
        for i in 0.. {
            let before = self.view().map(|v| cfg(&v));
            self.sim.run_until(self.sim.now + 40 * PERIOD + SNAP_IDLE);
            self.collect();
            if before == self.view().map(|v| cfg(&v)) {
                break;
            }
            assert!(i < 4, "no quiet window after heal");
            self.membership();
            self.settle();
        }
        let v = self.view().unwrap();
        // A listed node keeps no keys of a group it is not a replica of. (Every live node
        // restarted after the last fault, so `Host::new` finished any drop a fail-stop cut.)
        for n in v.listed() {
            let Some(h) = host(&mut self.sim, n) else {
                continue;
            };
            // Sequencer lease renewals bump `version`/`seq.res` every ~L/3 forever; a node
            // may be one such bump behind. It must hold the latest config otherwise.
            let cfg = |s: &ClusterState| (s.nodes.clone(), s.groups.clone(), s.seq.owner);
            assert_eq!(h.state.as_ref().map(cfg), Some(cfg(&v)), "node {n} stale");
            for (g, gr) in v.groups.iter().enumerate() {
                if gr.members.contains(&n) {
                    continue;
                }
                let (from, to) = (key(0, g as u32, &[]), key(0xff, g as u32, &[]));
                let keys = h.lsm.borrow().scan(&from, &to, usize::MAX).unwrap();
                let left: Vec<_> =
                    (keys.iter()).filter(|(k, _)| k[1..5] == (g as u32).to_be_bytes()).collect();
                assert!(left.is_empty(), "node {n} g{g}: keys left after removal {gr:?}: {left:?}");
            }
        }
        // A removed node still up (not wiped in place) learns its removal and drops its rows.
        for &n in v.nodes.keys() {
            if v.listed().contains(&n) || self.inplace.contains(&n) {
                continue;
            }
            if let Some(h) = host(&mut self.sim, n) {
                let me = h.state.as_ref().and_then(|s| s.nodes.get(&n));
                assert!(me.is_some_and(|i| i.dead), "removed node {n} never learned it");
                Harness::<M>::check_lsm(&self.w.log, h, &v);
            }
        }
        for (g, gr) in v.groups.iter().enumerate() {
            assert!(gr.members.len() == 3 && gr.prev.is_empty(), "g{g} unsettled {gr:?}");
            // GC reaches every member's durable applied index, reported with its next Accepted
            // (logwal): bounded by two memtables (see `open`) of entries.
            for &m in &gr.members {
                let Some(h) = host(&mut self.sim, m) else {
                    continue;
                };
                let a = &h.group(g as u32).unwrap().acc;
                let n: usize = a.log.v.iter().map(|e| crate::repl::encode(e).len()).sum();
                assert!(
                    a.log.v.len() <= 8 || n <= 2 * (8 << 10),
                    "node {m} g{g}: {} log entries ({n} bytes) in RAM",
                    a.log.v.len(),
                );
            }
        }
        for n in v.listed() {
            for hm in homes(&v) {
                let gs: Vec<u32> = (0..v.groups.len() as u32)
                    .filter(|&g| {
                        let gr = &v.groups[g as usize];
                        gr.home == hm && gr.members.contains(&n)
                    })
                    .collect();
                let Some(h) = host(&mut self.sim, n).filter(|_| !gs.is_empty()) else {
                    continue;
                };
                // Every sibling's log: rows of a moved key may come from its old owner.
                let ents = (0..v.groups.len())
                    .filter(|&g| v.groups[g].home == hm)
                    .flat_map(|g| self.w.log.get(g).into_iter().flat_map(|x| x.values()));
                let want = Self::visible(
                    &v,
                    &gs,
                    h.lsm.borrow().horizon(),
                    M::rows(&Self::by_rev(ents.collect())),
                );
                let got = Self::visible(&v, &gs, 0, rows(&h.lsm.borrow(), hm as usize));
                M::check_rows(&got);
                assert_eq!(got, want, "node {n} home {hm} {gs:?}: data differs after quiescence");
            }
        }
    }

    pub(super) fn view(&mut self) -> Option<ClusterState> {
        let mut best: Option<ClusterState> = None;
        for c in COORDS {
            if let Some(P::Coord(c)) = self.sim.node(c)
                && let Some(s) = &c.state
                && best.as_ref().is_none_or(|b| b.version < s.version)
            {
                best = Some(s.clone());
            }
        }
        for e in best.iter().flat_map(|b| &b.topo) {
            self.epochs.insert(e.e, e.ranges.clone());
        }
        best
    }

    pub(super) fn submit(&mut self, g: usize) {
        let id = self.w.ops.len() as u64;
        let op = M::op(self, id, g);
        self.submit_op(g, id, op);
    }

    pub(super) fn submit_op(&mut self, g: usize, id: u64, op: M::Op) {
        let node = self.view().map_or(C as NodeId, |s| s.groups[g].leader);
        self.w.start(g, node, id, op.clone(), self.sim.now);
        if !self.sim.with(node, |p, now| {
            p.host(now, false, None, |h, now| h.submit(now, g as u32, id, op).unwrap())
        }) {
            self.w.reject(id, self.sim.now);
        }
    }

    fn read(&mut self, g: usize, node: NodeId) -> u64 {
        let id = self.w.reads.len() as u64;
        self.w.reads.insert(id, (g, self.sim.now, None));
        self.sim.with(node, |p, now| {
            p.host(now, false, None, |h, now| h.read(now, g as u32, id).unwrap())
        });
        id
    }

    pub(super) fn dump(&mut self) {
        let v = self.view();
        eprintln!("t {} view {v:?}", self.sim.now);
        for i in C..ALL {
            if let Some(x) = host(&mut self.sim, i as NodeId) {
                let g = |g| x.group(g).map(|g| (g.is_leader(), g.acc.prom, g.acc.commit));
                let gs: Vec<_> = (0..12u32).map(g).collect();
                eprintln!("host {i} v{:?} {gs:?}", x.state.as_ref().map(|s| s.version));
            }
        }
        let pending = self.w.ops.iter().filter(|o| o.1.res.is_none());
        for (id, o) in self.w.ops.iter().rev().take(8).chain(pending) {
            eprintln!("op {id} g{} n{} {:?} {:?}", o.g, o.node, o.start, o.res);
        }
    }

    pub(super) fn collect(&mut self) {
        if let Some(v) = self.view() {
            let t = crate::repl::coord::LEADER_TIMEOUT;
            for c in COORDS {
                let (r, now) = (self.sim.rate[c as usize], self.sim.now);
                if let Some(P::Coord(c)) = self.sim.node(c) {
                    for n in v.listed() {
                        if now * r / 1000 > c.heard(n).saturating_add(t) {
                            self.unheard[n as usize] = now;
                            self.unheard_ver[n as usize] = v.version;
                        }
                    }
                }
            }
        }
        // Fail-stopped nodes: crash (unsynced data lost), restarted as by systemd.
        for i in C as NodeId..ALL as NodeId {
            if matches!(self.sim.node(i), Some(P::Dead)) {
                self.crash(i);
                self.stat[0] += 1;
                if self.hold[i as usize] <= self.sim.now {
                    self.restart(i);
                }
            }
        }
        self.collect_events();
    }

    fn collect_events(&mut self) {
        for (t, n, (id, ev)) in self.sim.out.drain(..) {
            match ev {
                Event::Reply(r) => self.w.reply(id, t, r),
                Event::ReadReady { group, ids, ok } => {
                    for i in &ids {
                        assert_eq!(self.w.reads[i].0, group as usize);
                    }
                    self.w.read_ready(ids, ok, id as usize, t);
                }
                Event::Committed { group, from, ents, wm } => {
                    self.w.committed(n, group as usize, from, ents, wm)
                }
            }
        }
    }

    /// Base state durable: every group keeps two replicas in `members`
    /// or `prev` that are not joiners waiting for a snapshot (`new`).
    fn durable(&mut self) {
        let Some(v) = self.view() else { return };
        for (g, gr) in v.groups.iter().enumerate() {
            // A prev-only holder can leave when ConfigDone clears prev. The
            // incoming membership must retain two base-state holders on its own.
            assert!(gr.new.len() <= 1, "g{g}: multiple pending joiners: {gr:?}");
            let old = gr.prev.iter().filter(|m| !gr.members.contains(m));
            let n = (gr.members.iter().chain(old)).filter(|m| !gr.new.contains(m)).count();
            assert!(n >= 2, "g{g}: one base-state holder: {gr:?}");
        }
    }

    /// Runs in steps of `step` until the view satisfies `f` (within 60 s).
    fn wait(&mut self, step: u64, what: &str, f: impl Fn(&ClusterState) -> bool) {
        let t = self.sim.now + 60_000;
        while !self.view().as_ref().is_some_and(&f) {
            self.sim.run_until(self.sim.now + step);
            assert!(self.sim.now < t, "{what}");
        }
    }

    /// Cuts node `c` off from every node but `x`, both ways.
    fn isolate(&mut self, c: NodeId, x: Option<NodeId>) {
        let keep = x.map_or(0, |x| 1u64 << x);
        let f = |i: usize| match i == c as usize {
            true => !keep,
            false if Some(i as NodeId) == x => 0,
            false => 1 << c,
        };
        self.sim.cut = (0..ALL).map(f).collect();
    }

    /// Watch bias (mutant 87): from the first admin Split (of g; no
    /// earlier Seal then caps a stale merger's other groups) until 1..2.5 s after it shows in the
    /// view, a follower of g hears no coordinator while the new group takes writes. It commits
    /// g's Seal while its topology (and its merger's group count) lags the Seal epoch. `lag`:
    /// admin ops seen, (follower, group count before, until, shown).
    fn topo_lag(&mut self, lag: &mut (usize, Option<(NodeId, usize, u64, bool)>)) {
        let new = self.admin.len() > lag.0;
        lag.0 = self.admin.len();
        if !new && lag.1.is_none() {
            return;
        }
        let Some(v) = self.view() else { return };
        match lag.1 {
            None => {
                let (Some(&Admin::Split(g)), [t]) = (self.admin.last(), &v.topo[..]) else {
                    return;
                };
                // Leading no group (it would get no sequencer grants), its merger reading g here.
                let leads = |m: &NodeId| v.groups.iter().any(|gr| gr.leader == *m);
                let local = |m: &NodeId| super::watch_dst::read_at(*m, g) == Some(*m);
                let ok = |m: &&NodeId| t.e == 0 && !leads(m) && local(m) && self.sim.up(**m);
                if let Some(&x) = v.groups[g as usize].members.iter().find(ok) {
                    for c in COORDS {
                        self.sim.cut[c as usize] |= 1 << x;
                    }
                    lag.1 = Some((x, v.groups.len(), self.sim.now + 6_000, false));
                }
            }
            Some((x, _, until, _)) if self.sim.now >= until => {
                for c in COORDS {
                    self.sim.cut[c as usize] &= !(1 << x);
                }
                lag.1 = None;
            }
            Some((x, n, _, false)) if v.groups.len() > n => {
                let until = self.sim.now + 1_000 + self.sim.rng.below(1_500);
                lag.1 = Some((x, n, until, true));
            }
            Some((_, n, _, true)) if self.w.busy() < 16 && self.owned().contains(&n) => {
                self.submit(n)
            }
            _ => {}
        }
    }

    fn heal(&mut self) {
        self.sim.faults = Faults::default();
        self.sim.side = vec![0; ALL];
        self.sim.cut = vec![0; ALL];
        for i in 0..ALL as NodeId {
            if !self.sim.up(i) && self.hold[i as usize] != u64::MAX {
                self.restart(i);
            }
        }
    }

    /// Watermark liveness: every replica (followers too) emits a watermark covering its group's
    /// last committed rev soon after heal. Checked over a quiet window: a topology op postponed
    /// during the faults may still apply now (a coordinator keeps its queued admin ops, also
    /// once deposed, and applies them when it leads again), then Seals commit and joiners
    /// snapshot. A window with a config/topology change or a new commit settles again first.
    fn wm_live(&mut self) {
        let cfg = |v: &ClusterState| (v.groups.clone(), v.topo.clone());
        for _ in 0..4 {
            let (before, revs) = (self.view().map(|v| cfg(&v)), self.w.revs.len());
            self.sim.run_until(self.sim.now + 20 * PERIOD);
            self.collect();
            let v = self.view().unwrap();
            let Some((g, m, w, last)) = self.wm_lag(&v) else {
                return;
            };
            let quiet = before == Some(cfg(&v)) && self.w.revs.len() == revs && v.topo.len() == 1;
            assert!(!quiet, "WatermarkLiveness g{g} node {m}: wm {w} < last rev {last}");
            self.membership();
            self.settle();
        }
        panic!("WatermarkLiveness: no quiet window after heal");
    }

    /// A member whose emitted watermark is below its group's last committed rev:
    /// (group, member, its wm, last rev).
    fn wm_lag(&self, v: &ClusterState) -> Option<(usize, NodeId, u64, u64)> {
        for (g, gr) in v.groups.iter().enumerate() {
            // (A group a late Split just created may have reported no commit yet.)
            let log = self.w.log.get(g).into_iter().flat_map(|l| l.values());
            let last = log.map(|e| e.rev).max().unwrap_or(0);
            for &m in &gr.members {
                let w = self.w.nwm.get(&(m, g)).copied().unwrap_or(0);
                if w < last {
                    return Some((g, m, w, last));
                }
            }
        }
        None
    }

    /// Waits for pending ops, then gets one acked op per group.
    fn settle(&mut self) {
        self.settle_with(false);
    }

    fn settle_with(&mut self, probe: bool) {
        let deadline = self.sim.now + 40_000;
        for g in self.owned() {
            let start = self.w.ops.len() as u64;
            loop {
                while self.w.busy() > 0 {
                    // A removed node never learns newer states: its clients give up (Unknown).
                    // (Rule (a): its stale leader cannot commit on a waiting ex-member either.)
                    if let Some(v) = self.view() {
                        for n in (v.nodes.keys()).filter(|n| !v.listed().contains(n)) {
                            self.w.fail(*n);
                        }
                    }
                    self.sim.run_until(self.sim.now + 50);
                    self.collect();
                    if self.sim.now >= deadline {
                        self.dump();
                    }
                    assert!(
                        self.sim.now < deadline,
                        "no progress after heal: {} pending",
                        self.w.busy()
                    );
                }
                // A merge-back may have taken g's ranges meanwhile.
                if !self.owned().contains(&g)
                    || self
                        .w
                        .ops
                        .last_key_value()
                        .is_some_and(|(&id, o)| {
                            o.g == g && matches!(&o.res, Some(Ok(r)) if !probe || (id >= start && M::success(r)))
                        })
                {
                    break;
                }
                self.sim.run_until(self.sim.now + 100);
                // A refused submit (the view's leader is down for good) leaves no op pending:
                // bound this loop too, else a stalled group hangs the run (seed 31699628).
                if self.sim.now >= deadline {
                    self.dump();
                }
                assert!(self.sim.now < deadline, "no progress after heal: g{g} acks no op");
                if probe {
                    let id = self.w.ops.len() as u64;
                    let op = M::probe(self, id, g);
                    self.submit_op(g, id, op);
                } else {
                    self.submit(g);
                }
            }
        }
    }
    /// After the faults: heal, liveness (settle, membership; `turnover`: every original node
    /// replaced), a crash of every storage node with its recovered LSM checked, watermark
    /// liveness, quiescence, `M::check`.
    fn finish(&mut self, turnover: bool, strict_rt: bool) {
        SLOW.set(false);
        // Disk errors only during the fault phase: the liveness checks below need a stable cluster.
        self.disks.borrow().iter().for_each(|d| d.fail(0, false));
        self.heal();
        self.settle();
        // Concurrent drains plus a permanent loss can leave fewer than three
        // placement targets. After verifying progress, restore just enough
        // capacity for replacement by restarting drainers on their own disks.
        if self.lost() {
            let survivors = self.usable();
            let draining: Vec<_> = survivors
                .iter()
                .copied()
                .filter(|&n| host(&mut self.sim, n).is_some_and(|h| h.leaving))
                .collect();
            let needed = 3usize.saturating_sub(survivors.len() - draining.len());
            for n in draining.into_iter().take(needed) {
                self.crash(n);
                self.restart(n);
            }
        }
        self.membership();
        // A node wiped in place that went down before the primary heard its new nonce is only
        // replaced once silent for `dead_timeout` (seed 318): wait for that too.
        let deadline = self.sim.now + 10_000;
        loop {
            let v = self.view().unwrap();
            // (A node wiped in place and down since stays listed, in no group.)
            let old = |n: &NodeId| *n < (C + N) as NodeId && used(&v, *n);
            if !turnover || !v.listed().iter().any(old) {
                break;
            }
            assert!(self.sim.now < deadline, "no full turnover {v:?}");
            self.sim.run_until(self.sim.now + 200);
            self.collect();
        }
        self.settle();
        M::drain(self);
        // Right after the last ack, crash every storage node (unsynced data lost), recover, check
        // the recovered LSM state, settle again.
        let live: Vec<NodeId> = (C as NodeId..ALL as NodeId).filter(|&i| self.sim.up(i)).collect();
        for &i in &live {
            self.crash(i);
        }
        for &i in &live {
            self.restart(i);
            let v = self.view().unwrap();
            Self::check_lsm(&self.w.log, host(&mut self.sim, i).unwrap(), &v);
        }
        self.settle_with(true);
        self.wm_live();
        self.quiesced();
        M::check(self, strict_rt);
    }
}

pub(super) fn run(seed: u64, strict_rt: bool) -> u64 {
    run_with::<Kv>(seed, strict_rt, false, false)
}

/// `turnover`: every original node is wiped and rejoins under a new id during the fault phase.
/// `repart`: random splits and merge-backs during the fault phase.
pub(super) fn run_with<M: Wl>(seed: u64, strict_rt: bool, turnover: bool, repart: bool) -> u64 {
    SLOW.set(seed % 2 == 1);
    // A sampled run starts with no last-poll or dropped-reply state from the previous seed.
    position_reset_run();
    // TENON_SIM_MEMBERSHIP: membership nemesis with repartition too.
    let fixed = repart && !turnover && !MEMBERSHIP.get();
    let mut h = Harness::<M>::new(seed, repart, fixed);
    h.sim.faults = Faults {
        drop: [0, 50, 150][seed as usize % 3],
        dup: 30,
        max_delay: [20, 60][seed as usize / 3 % 2],
    };
    let n = ALL as u64;
    let fault_end = if turnover { 16_000 } else { 8_000 + h.sim.rng.below(8_000) };
    let mut next = 0;
    // Directed cuts / pauses only on these seeds: the others keep their schedule.
    let on = !NOCUTPAUSE.get();
    let (netx, pausex) = (on && (seed / 6 % 4) & 1 == 1, on && seed / 6 % 4 >= 2);
    let mut stats = [0u64; 3];
    // Rare-path bias on these seeds: a coordinator cut off from the
    // start that later hears only a node wiped in place (bug 114), crashes of a lagging
    // replica's leaders (129) or of an unsynced snapshot receiver, extra splits, a power
    // failure soon after a wipe in place (126).
    let bias = on && seed / 24 % 2 == 1;
    let mut lagc = (bias && seed / 48 % 2 == 1).then_some((seed % C as u64) as NodeId);
    let mut lag_until = 2_000 + seed % 4_000;
    if let Some(c) = lagc {
        h.isolate(c, None);
    }
    // Out-of-order bias: States held per destination (one replica
    // learns an epoch up to 1.5 s after its leader, a newer State overtakes older ones), late
    // copies of States, snapshot chunks and Seal-reporting heartbeats.
    if on && repart && seed % 4 == 3 {
        h.sim.order = Some(|to, m| match m {
            Frame::Coord(CMsg::State(s)) => {
                let x = to as u64 + s.version;
                ([0, 100, 400, 1_500][x as usize % 4], 20 + (x * 7 % 5) * 40)
            }
            Frame::Coord(CMsg::Heartbeat { seal, .. }) if !seal.is_empty() => (0, 1_500),
            Frame::Group(_, crate::repl::group::Msg::SnapChunk { idx, .. }) => {
                (0, 800 + *idx as u64 % 5 * 200)
            }
            _ => (0, 0),
        });
    }
    // Slow snapshot chunks (100..190 ms; 250 ms for the first chunk of an odd-index snapshot,
    // past the receiver's 200 ms progress timeout): it rotates to the next member or `prev`
    // source (bug 126: a rowless prev-only replica must not serve).
    if bias && seed.is_multiple_of(3) {
        h.sim.slow = Some(|m| match m {
            Frame::Group(_, crate::repl::group::Msg::SnapChunk { idx, after, .. }) => {
                if after.is_empty() && idx % 2 == 1 {
                    250
                } else {
                    100 + (*idx as u64 * 7 + after.len() as u64 * 13) % 90
                }
            }
            _ => 0,
        });
    }
    let (mut wiped, mut pf_at) = (0, u64::MAX);
    // Watch bias (watch_dst only): topology lag at the first split (`topo_lag`).
    let (wbias, mut tlag) = (on && super::watch_dst::ON.get(), (0, None));
    while h.sim.now < fault_end || next < turnover as u64 * N as u64 {
        let t = h.sim.now + 1 + h.sim.rng.below(20);
        h.sim.run_until(t);
        h.collect();
        h.durable();
        if wbias {
            h.topo_lag(&mut tlag);
        }
        if bias && h.inplace.len() > wiped {
            wiped = h.inplace.len();
            let x = h.inplace[wiped - 1];
            if let Some(c) = lagc {
                h.isolate(c, Some(x));
                lag_until = h.sim.now + 500 + h.sim.rng.below(1_500);
            } else if h.sim.now < fault_end {
                pf_at = h.sim.now + 200 + h.sim.rng.below(1_500);
            }
        }
        if lagc.is_some() && h.sim.now >= lag_until {
            (lagc, h.sim.cut) = (None, vec![0; ALL]);
        }
        // A leader receiving a snapshot of its group: writes now are evaluated past its
        // emitted slots (bug 129).
        if bias {
            for x in h.usable() {
                let gs = host(&mut h.sim, x).map(|hx| {
                    (hx.snaps().into_iter())
                        .filter(|&g| hx.group(g).unwrap().is_leader())
                        .collect::<Vec<_>>()
                });
                for g in gs.unwrap_or_default() {
                    if h.w.busy() < 16 && h.owned().contains(&(g as usize)) {
                        h.submit(g as usize);
                    }
                }
            }
        }
        if h.sim.now >= pf_at {
            pf_at = u64::MAX;
            h.stat[2] += 1;
            (C as NodeId..n as NodeId).for_each(|i| h.crash(i))
        }
        let c = h.sim.rng.below(C as u64) as NodeId;
        let usable = h.usable();
        let node = usable[h.sim.rng.below(usable.len() as u64) as usize];
        let down =
            |s: &Sim<P<M>>, r: std::ops::Range<u64>| r.filter(|&i| !s.up(i as NodeId)).count();
        let ndown = usable.iter().filter(|&&i| !h.sim.up(i)).count();
        let spare = (h.spare as usize) < ALL;
        if turnover && h.sim.now >= 1_000 + 2_500 * next && next < N as u64 {
            if h.sim.now > 60_000 {
                h.dump();
                panic!("turnover stuck at {next}");
            }
            if h.rejoin(C as NodeId + next as NodeId, None) {
                h.stat[1] += 1;
                next += 1;
                continue;
            }
        }
        if h.sim.rng.below(50) == 0 {
            h.resend();
        }
        if h.sim.now >= fault_end {
            (h.sim.slow, h.sim.order) = (None, None);
            h.heal();
            continue;
        }
        match h.sim.rng.below(800) {
            0..2 if down(&h.sim, 0..C as u64) < 1 => h.crash(c),
            2..12 if !h.sim.up(c) => h.restart(c),
            12..16 if ndown < 2 => h.crash(node),
            16..28 if !h.sim.up(node) && h.hold[node as usize] <= h.sim.now => h.restart(node),
            28..32 => h.sim.side = (0..n).map(|_| h.sim.rng.below(2) as u8).collect(),
            32..44 => h.sim.side = vec![0; n as usize],
            // Power failure of every storage node at once.
            44 => {
                h.stat[2] += 1;
                (C as NodeId..n as NodeId).for_each(|i| h.crash(i))
            }
            // Crash a replica in the middle of receiving a snapshot.
            46..56 if host(&mut h.sim, node).is_some_and(|x| x.snapping() > 0) => {
                h.stat[3] = 1;
                h.crash(node)
            }
            // Long partition of one storage node: it falls beyond MAX_LAG.
            56..58 => h.sim.side = (0..n).map(|i| (i == node as u64) as u8).collect(),
            // Membership: admin add of a spare, admin remove, force-dead (down > dead_timeout),
            // wipe + rejoin under a new id.
            // (`fixed`: off by default with repartition.)
            58 if spare && !turnover && !fixed => {
                h.spare += 1;
                h.admin(Admin::Add(h.spare - 1, "127.0.0.1:0".into()));
            }
            59 if usable.len() > 4 && !turnover && !fixed && !h.lost() => {
                h.admin(Admin::Remove(node))
            }
            60 if ndown < 2 && usable.len() > 3 && !fixed => {
                h.crash(node);
                h.hold[node as usize] = h.sim.now + 4_000;
            }
            61 if ndown == 0 && usable.len() > 3 && !turnover && !fixed => {
                h.stat[1] += h.rejoin(node, None) as u64
            }
            // Crash a node holding unsynced writes whose early sends (Accept/Commit/replies)
            // may already be out: the fast-commit window.
            62..72 if ndown < 2 && host(&mut h.sim, node).is_some_and(|x| x.unsynced()) => {
                h.crash(node)
            }
            // One-way (side `m` unheard by the rest) or bridge (`node` hears and is heard by
            // both sides) partition.
            600..603 if netx => {
                let m: u64 = (0..n).map(|i| h.sim.rng.below(2) << i).sum();
                let bridge = h.sim.rng.below(2) == 1;
                h.sim.cut = (0..n)
                    .map(|i| if (m >> i) & 1 == 0 { m } else { bridge as u64 * !m })
                    .collect();
                if bridge {
                    h.sim.cut[node as usize] = 0;
                    h.sim.cut.iter_mut().for_each(|c| *c &= !(1 << node));
                }
                stats[bridge as usize] += 1;
            }
            603..612 if netx => h.sim.cut = vec![0; ALL],
            // Process pause (GC, SIGSTOP) beyond the sequencer lease and LEADER_TIMEOUT.
            612..616 if pausex && h.sim.paused.iter().all(|&u| u <= h.sim.now) => {
                // Half of them hit the sequencer (owner) to stress its lease.
                let x = if h.sim.rng.below(2) == 0 {
                    let o = h.view().map_or(0, |v| v.seq.owner);
                    if (o as usize) < C { o } else { 0 }
                } else {
                    node
                };
                h.sim.paused[x as usize] = h.sim.now + 1_000 + h.sim.rng.below(2_000);
                stats[2] += 1;
            }
            72..76 if h.repart => h.repartition(),
            616..620 if lagc.is_some() && ndown == 0 && usable.len() > 3 && !turnover && !fixed => {
                h.stat[1] += h.rejoin(node, None) as u64
            }
            640..650
                if bias
                    && ndown < 2
                    && host(&mut h.sim, node).is_some_and(|x| x.snapping() > 0 && x.unsynced()) =>
            {
                h.crash(node)
            }
            650..656 if bias && h.repart => h.repartition(),
            // Graceful restart (SIGTERM): it drains, exits once released, restarts.
            656..658 if on && ndown == 0 => {
                if let Some(x) = host(&mut h.sim, node) {
                    x.leaving = true;
                }
            }
            // A joiner dies for good right after being added.
            76..80 if ndown == 0 && usable.len() > 3 && !turnover && !fixed && !h.lost() => {
                let v = h.view();
                let gs = || v.iter().flat_map(|v| &v.groups);
                // ...nor a member of a group where another joiner waits: a second loss there
                // (seeds 37105, 39542).
                let solo = |j: NodeId| {
                    gs().all(|g| !g.members.contains(&j) || g.new.iter().all(|&x| x == j))
                };
                let j = gs().flat_map(|g| g.new.clone()).filter(|&j| h.sim.up(j) && solo(j)).min();
                // ...not while another node just restarted: unheard yet, a coordinator may be
                // replacing it, a second loss (seed 1818).
                let t = crate::repl::coord::LEADER_TIMEOUT;
                let fresh = (h.up_at.iter()).any(|&u| u > 0 && h.sim.now < u + t);
                // ...nor while another replica is unheard by a live coordinator (partition,
                // pause): it may be replaced by a joiner meanwhile (seeds 3009441, 3029946).
                let j = j.filter(|&j| !fresh && !v.as_ref().is_some_and(|v| h.unsettled(v, j)));
                if let Some(j) = j {
                    h.crash(j);
                    h.hold[j as usize] = u64::MAX;
                }
            }
            44..600 if h.w.busy() < 8 => {
                let gs = h.owned();
                let g = gs[h.sim.rng.below(gs.len() as u64) as usize];
                h.submit(g);
            }
            _ => {}
        }
    }
    h.finish(turnover, strict_rt);
    let v = h.view().unwrap();
    let bal: u64 = v.groups.iter().map(|g| g.bal).sum();
    let [a, b, c, d] = h.stat;
    let st = [1, a, b, c, d, bal];
    eprintln!("STAT seed {seed} {st:?}");
    STATS.with_borrow_mut(|s| s.iter_mut().zip(st).for_each(|(s, x)| *s += x));
    h.sim.trace
}

/// A step of the exhaustive scopes (`scope`).
#[derive(Clone, Copy, Debug)]
enum A {
    /// `STEP` ms pass, delivering everything due (a perfect network).
    Step,
    /// Crash, restarted at once (unsynced writes lost), or (false) down until `Up` or heal.
    Crash(NodeId, bool),
    Up(NodeId),
    /// Wiped and restarted in place (a new nonce), or (false) removed for good; a spare added.
    Wipe(NodeId, bool),
    Add,
    Remove(NodeId),
    /// Split a group, or merge the last split back.
    Split(u32),
    Merge,
    Submit(usize),
}

const STEP: u64 = 100;

/// An exhaustive scope: (coordinators, [crashes, wipes, admin Add/Remove, splits/merges, ops],
/// ms of steps).
type Scope = (usize, [u64; 5], u64);

impl<M: Wl> Harness<M> {
    /// The scope's choices with `l` left.
    fn acts(&mut self, until: u64, l: [u64; 5]) -> Vec<A> {
        let mut a: Vec<A> = (self.sim.now < until).then_some(A::Step).into_iter().collect();
        let us = self.usable();
        let spare = self.hold.get(self.spare as usize) == Some(&0);
        let lost = self.lost();
        for &i in &us {
            match self.sim.up(i) {
                true if l[0] > 0 => a.extend([A::Crash(i, true), A::Crash(i, false)]),
                false => a.push(A::Up(i)),
                _ => {}
            }
            if l[1] > 0 && self.rejoinable(i, false) {
                a.extend([A::Wipe(i, true), A::Wipe(i, false)]);
            }
            a.extend((l[2] > 0 && us.len() > 3 && !lost).then_some(A::Remove(i)));
        }
        a.extend((l[2] > 0 && spare).then_some(A::Add));
        if l[3] > 0 && self.view().is_some_and(|v| v.topo.len() == 1) {
            match self.hist.is_empty() {
                true => a.extend(self.owned().into_iter().map(|g| A::Split(g as u32))),
                false => a.push(A::Merge),
            }
        }
        if l[4] > 0 {
            a.extend(self.owned().into_iter().map(A::Submit));
        }
        a
    }
}

/// Exhaustive scope (`explore`) over a small cluster (1 or 3 coordinators, 4 storage nodes,
/// 2 groups, a spare), booted and settled with 4 ops: up to `left` = [crashes, wipes, admin
/// Add/Remove, splits/merges, ops], each at any step of `STEP` ms within `ms`. Every reached
/// world then loses its messages in flight, heals and is checked (`finish`). Splits run
/// `ObjMachine` (its core proposes the Seals), the others Kv.
fn scope((c, left, ms): Scope) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
    move |path| match left[3] {
        0 => scope_at::<Kv>(c, left, ms, path),
        _ => scope_at::<crate::node::machine::ObjMachine>(c, left, ms, path),
    }
}

fn scope_at<M: Wl>(c: usize, mut left: [u64; 5], ms: u64, path: &[u8]) -> (u64, usize) {
    SHAPE.set((c, 4, 2, 1));
    super::obj_dst::KEYS.set(4);
    super::obj_dst::TXNS.set(false);
    let mut h = Harness::<M>::new(0, true, false);
    h.sim.tracing = false;
    h.sim.run_until(1_000);
    for g in 0..4 {
        h.submit(g % 2);
        h.sim.run_until(h.sim.now + 10);
    }
    h.settle();
    let until = h.sim.now + ms;
    for &x in path {
        match h.acts(until, left)[x as usize] {
            A::Step => h.sim.run_until(h.sim.now + STEP),
            A::Crash(i, up) => {
                h.crash(i);
                if up {
                    h.restart(i);
                }
                left[0] -= 1;
            }
            A::Up(i) => h.restart(i),
            A::Wipe(i, inplace) => {
                assert!(h.rejoin(i, Some(inplace)));
                left[1] -= 1;
            }
            A::Add => {
                h.spare += 1;
                h.admin(Admin::Add(h.spare - 1, "127.0.0.1:0".into()));
                left[2] -= 1;
            }
            A::Remove(i) => {
                h.admin(Admin::Remove(i));
                left[2] -= 1;
            }
            A::Split(g) => {
                let r = h.view().unwrap().topo[0].ranges.clone();
                h.hist.push(r);
                h.admin(Admin::Split(g));
                left[3] -= 1;
            }
            A::Merge => {
                let r = h.hist.pop().unwrap();
                h.admin(Admin::Ranges(r));
                left[3] -= 1;
            }
            A::Submit(g) => {
                h.submit(g);
                left[4] -= 1;
            }
        }
        h.collect();
        h.durable();
    }
    let n = h.acts(until, left).len();
    h.sim.lose();
    h.finish(false, false);
    // A tree search: equal worlds rarely recur (every choice moves the clock or the RNG).
    (super::fingerprint(&path), n)
}

/// 474, 744, 648 and 762 states; `TENON_MC_FULL`: the larger scopes (each holding a smaller
/// one; 44733, 40104, 23144, 26571 and 5736 states).
fn scopes() -> Vec<Scope> {
    let mut s = vec![
        (1, [0, 0, 1, 0, 1], 300),
        (3, [0, 1, 0, 0, 1], 300),
        (1, [0, 1, 0, 1, 0], 300),
        (1, [0, 0, 0, 2, 1], 300),
    ];
    if super::full() {
        s = vec![
            (1, [1, 0, 1, 0, 1], 300),
            (3, [1, 1, 0, 0, 1], 300),
            (1, [1, 0, 0, 1, 1], 300),
            (1, [0, 1, 0, 2, 1], 300),
            (1, [0, 0, 1, 1, 1], 300),
        ];
    }
    s
}

// Pause each follower across a split. A majority can commit the Seal, but
// cannot retire the old routing table on behalf of the paused base holder.
fn split_pause(path: &[u8]) -> (u64, usize) {
    let [i] = *path else { return (0, 4) };
    SHAPE.set((1, 4, 2, 0));
    super::obj_dst::KEYS.set(4);
    super::obj_dst::TXNS.set(false);
    let mut h = Harness::<crate::node::machine::ObjMachine>::new(0, true, true);
    h.sim.run_until(1_000);
    h.settle();
    let g = (i / 2) as usize;
    let state = h.view().unwrap();
    let gr = &state.groups[g];
    let lagging = gr.members.iter().filter(|&&n| n != gr.leader).nth((i % 2) as usize).unwrap();
    h.sim.paused[*lagging as usize] = h.sim.now + 600;
    h.admin(Admin::Split(g as u32));
    h.sim.run_until(h.sim.now + 550);
    let v = h.view().unwrap();
    assert_eq!(v.groups.len(), 3, "split failed to start");
    assert_eq!(v.topo.len(), 2, "pruned while {lagging} had not applied g{g} Seal");
    h.finish(false, false);
    (super::fingerprint(&path), 0)
}

#[test]
fn cluster_explore() {
    assert_eq!(explore(split_pause), None);
    for s in scopes() {
        assert_eq!(explore(scope(s)), None, "scope {s:?}");
    }
}

/// Injected bugs, each caught by some exploration scope.
/// The scopes miss 66 and 69: `obj_dst_repartition` catches them (seeds 25,
/// 67).
#[test]
#[ignore]
fn cluster_explore_bugs() {
    let missed = mutants(&[9, 12, 13, 24, 25, 26, 27, 42, 46, 68, 71], 0..1, |_| {
        cluster_explore();
    });
    assert!(missed.is_empty(), "not caught: {missed:?}");
}

#[test]
fn cluster_dst() {
    ERRS.set(true);
    for_seeds(400, |seed| {
        run(seed, false);
    });
    // Measured per 100 runs at 2000 seeds: 46 fail-stops, 5.7 wipes, 144 power failures, 35,
    // 4100 ballots.
    vacuity([20, 2, 70, 15, 2000]);
}

/// Crash one physical voter in both ordering domains. Run the real hosts through
/// colliding revisions, takeover, then a power failure and watch watermark check.
#[test]
fn cell_voter_crash() {
    for seed in 1..=4 {
        let [mut a, mut b] = [0, 1].map(|cell| {
            let mut h = Harness::<Kv>::cell(seed, false, true, cell, 2);
            h.sim.run_until(3_000);
            h.settle();
            assert_eq!(h.view().unwrap().seq.owner, cell as NodeId);
            h
        });
        assert!(a.w.revs.keys().any(|rev| b.w.revs.contains_key(rev)));
        let before = a.view().unwrap().seq;
        let healthy = b.view().unwrap().seq;
        for h in [&mut a, &mut b] {
            h.crash(before.owner);
            h.submit(0);
            h.sim.run_until(h.sim.now + 300);
            h.collect();
        }
        assert_eq!(a.w.busy(), 1);
        assert_eq!(b.w.busy(), 0);
        for h in [&mut a, &mut b] {
            h.settle();
            h.finish(false, true);
        }
        assert!(a.view().unwrap().seq.ep > before.ep);
        assert!(a.w.log[0].values().any(|e| e.rev > before.res));
        assert_eq!(b.view().unwrap().seq.ep, healthy.ep);
    }
}

/// Stop on the exact event releasing a Put ack, before the next disk flush.
fn put_ack(h: &mut Harness<Kv>) -> u64 {
    let id = h.w.ops.len() as u64;
    // The background workload only touches keys 0 and 1.
    h.submit_op(0, id, Op { id, k: K::Put(42, 99) });
    let deadline = h.sim.now + 2_000;
    while !h.sim.out.iter().any(|(_, _, (i, e))| *i == id && matches!(e, Event::Reply(Ok(_)))) {
        assert!(h.sim.step() && h.sim.now < deadline, "no initial Put ack");
    }
    id
}

/// Inspect the serving node at read release, before another apply or restart.
fn read_put(h: &mut Harness<Kv>, node: NodeId) -> bool {
    let read = h.read(0, node);
    let until = h.sim.now + 101;
    h.collect_events();
    while h.w.reads[&read].2.is_none() && h.sim.now < until {
        assert!(h.sim.step());
        h.collect_events();
    }
    if h.w.reads[&read].2.is_none() {
        return false;
    }
    let lsm = &host(&mut h.sim, node).unwrap().lsm;
    assert_eq!(kv_load(&lsm.borrow(), 0).0.get(&42), Some(&99));
    true
}

/// A stale replica and a fresh joiner are two live members but not a quorum of the
/// old configuration. Only one disk from the acknowledging pair will come back.
#[test]
fn cluster_dst_lost_quorum() {
    SHAPE.set((C, 4, 1, 0));
    lost_quorum(12, false);
}

/// Three disjoint triples. The only returning disk from the acknowledging pair is
/// the outgoing replica, still needed for Phase 1 even after its replacement joins.
#[test]
fn cluster_dst_outgoing_quorum() {
    SHAPE.set((C, 9, 18, 0));
    lost_quorum(4, true);
}

fn lost_quorum(seeds: u64, outgoing: bool) {
    for_seeds(seeds, |seed| {
        let mut h = Harness::<Kv>::new(seed, false, false);
        h.sim.run_until(3_000);
        h.settle();
        let old = &h.view().unwrap().groups[0];
        let stale = *old.members.iter().find(|&&n| n != old.leader).unwrap();
        h.crash(stale);
        for _ in 0..12 {
            for _ in 0..8 {
                h.submit(0);
            }
            h.sim.run_until(h.sim.now + 50);
            h.collect();
        }
        let put = put_ack(&mut h);
        for &n in &old.members {
            if n != stale {
                h.crash(n);
            }
        }
        assert!(matches!(h.w.ops[&put].res, Some(Ok(_))));
        h.restart(stale);
        // `new` can clear before the next poll (seed 50); `prev` must remain.
        h.wait(50, "no replacement", |v| !v.groups[0].prev.is_empty());
        let gr = &h.view().unwrap().groups[0];
        assert_eq!(gr.prev, old.members);
        assert_eq!(gr.leader, stale);
        assert_eq!(gr.members.iter().filter(|&&n| h.sim.up(n)).count(), 2);
        let disk = if outgoing {
            *gr.prev.iter().find(|n| !gr.members.contains(n)).unwrap()
        } else {
            *gr.members.iter().find(|&&n| !h.sim.up(n)).unwrap()
        };
        for _ in 0..20 {
            h.read(0, stale);
            h.submit(0);
            if outgoing {
                h.submit(6);
                h.submit(12);
            }
            h.sim.run_until(h.sim.now + 100);
            h.collect();
            h.durable();
        }
        assert!(h.w.reads.values().all(|r| r.2.is_none()), "read without old quorum");
        let ack =
            |g| h.w.ops.range(put + 1..).any(|(_, o)| o.g == g && matches!(o.res, Some(Ok(_))));
        assert!(!ack(0));
        if outgoing {
            assert!(ack(6) && ack(12), "lost quorum blocked healthy triples");
        }

        h.restart(disk);
        h.sim.faults = Faults { drop: 50, dup: 30, max_delay: 40 };
        let start = h.sim.now;
        let mut reads = 0;
        while reads < 2 {
            assert!(h.sim.now < start + 15_000, "no reads after quorum recovery");
            if h.sim.now >= start + 2_000 {
                h.sim.faults = Faults::default();
            }
            let leader = h.view().unwrap().groups[0].leader;
            reads += read_put(&mut h, leader) as usize;
            h.submit(0);
            h.sim.run_until(h.sim.now + 50);
            h.collect();
        }
        h.sim.faults = Faults::default();
        h.membership();
        h.finish(false, true);
    });
}

/// Crash on the exact event releasing a Put ack. First make the survivors serve without
/// that leader, then force its recovered disk (or its replacement) into the only quorum.
#[test]
fn cluster_dst_ack_recovery() {
    SHAPE.set((C, 3, 1, 1));
    for_seeds(12, |seed| {
        let mut h = Harness::<Kv>::new(seed, false, false);
        h.sim.run_until(3_000);
        h.settle();
        let old = h.view().unwrap().groups[0].leader;
        let id = put_ack(&mut h);
        let recovered = if seed.is_multiple_of(2) {
            h.crash(old);
            h.restart(old);
            old
        } else {
            assert!(h.rejoin(old, Some(true)));
            assert!(h.inplace.contains(&old));
            h.spare - 1
        };
        assert!(matches!(h.w.ops[&id].res, Some(Ok(_))), "crash hid the ack");
        let mut isolated = old;
        for phase in 0..2 {
            h.isolate(isolated, None);
            h.sim.faults = Faults { drop: 50, dup: 30, max_delay: 40 };
            let start = h.sim.now;
            loop {
                let elapsed = h.sim.now - start;
                assert!(elapsed < 15_000, "phase {phase}: stuck without {isolated}");
                if elapsed >= 2_000 {
                    h.sim.faults = Faults::default();
                }
                let id = h.w.ops.len() as u64;
                h.submit_op(0, id, Op { id, k: K::Put(0, id) });
                h.sim.run_until(h.sim.now + 101);
                h.collect();
                let o = &h.w.ops[&id];
                if o.node == isolated || !matches!(o.res, Some(Ok(_))) || o.end == Some(h.sim.now) {
                    continue;
                }
                let node = o.node;
                if read_put(&mut h, node) {
                    break;
                }
            }
            h.heal();
            // Keep writing as the restarted node catches up or the spare snapshots.
            for _ in 0..10 {
                h.submit(0);
                h.sim.run_until(h.sim.now + 50);
                h.collect();
            }
            h.membership();
            let v = h.view().unwrap();
            assert!(v.groups[0].members.contains(&recovered));
            isolated = v.groups[0].leader;
            if isolated == recovered {
                isolated = *v.groups[0].members.iter().find(|&&n| n != recovered).unwrap();
            }
        }
        h.finish(false, true);
    });
}

/// Saturate the shared sequencer and WAL with concurrent groups. Every group must
/// complete a fresh op and a subsequent read while both quorums are down one member.
#[test]
fn cluster_dst_many_groups() {
    const GROUPS: usize = 64;
    SHAPE.set((C, N, GROUPS, 0));
    for_seeds(3, |seed| {
        let mut h = Harness::<Kv>::new(seed, false, true);
        h.sim.run_until(2_000);
        for _ in 0..4 {
            for g in 0..GROUPS {
                h.submit(g);
            }
            h.sim.run_until(h.sim.now + 100);
            h.collect();
        }
        let v = h.view().unwrap();
        h.crash(v.seq.owner);
        h.crash(v.groups[seed as usize % GROUPS].leader);
        h.sim.faults = Faults { drop: 50, dup: 30, max_delay: 40 };
        let start = h.sim.now;
        let mut pending: BTreeSet<_> = (0..GROUPS).collect();
        let mut acked = [false; GROUPS];
        while !pending.is_empty() {
            let v = h.view().unwrap();
            // Bound liveness only once the surviving quorum has reliable links.
            if h.sim.now >= start + 4_000 {
                h.sim.faults = Faults::default();
            }
            assert!(h.sim.now < start + 20_000, "no quorum progress: {pending:?}");
            for &g in &pending {
                if !acked[g] {
                    h.submit(g);
                } else {
                    h.read(g, v.groups[g].leader);
                }
            }
            h.sim.run_until(h.sim.now + 201);
            h.collect();
            for o in h.w.ops.values() {
                if o.start >= start && matches!(o.res, Some(Ok(_))) {
                    acked[o.g] = true;
                }
            }
            for &(g, _, prefix) in h.w.reads.values() {
                if prefix.is_some() {
                    pending.remove(&g);
                }
            }
        }
        h.finish(false, true);
    });
}

/// Lose a leader in each disjoint triple. Commit through the surviving pairs, then
/// recover each group with just one of those disks and its stale third replica.
#[test]
fn obj_dst_disjoint_triples() {
    use crate::node::machine::ObjMachine;

    const GROUPS: usize = 9;
    SHAPE.set((C, GROUPS, GROUPS, 0));
    for_seeds(4, |seed| {
        let mut h = Harness::<ObjMachine>::new(seed, false, true);
        h.sim.run_until(3_000);
        let initial = h.view().unwrap();
        let lost = [0, 3, 6].map(|g| g + seed as usize % 3);
        for g in lost {
            let node = initial.groups[g].leader;
            assert!(host(&mut h.sim, node).unwrap().group(g as u32).unwrap().is_leader());
            h.sim.side[node as usize] = 1;
        }
        for gr in &initial.groups {
            assert_eq!(gr.members.iter().filter(|&&n| h.sim.side[n as usize] == 1).count(), 1);
        }
        h.wait(50, "isolated leader not replaced", |v| {
            v.groups.iter().all(|gr| !lost.iter().any(|&g| initial.groups[g].leader == gr.leader))
        });
        // A new view alone doesn't mean the new leaders can serve.
        let ready = |h: &mut Harness<ObjMachine>| {
            let deadline = h.sim.now + 10_000;
            let mut pending: BTreeSet<_> = (0..GROUPS).collect();
            while !pending.is_empty() {
                assert!(h.sim.now < deadline, "no quorum read: {pending:?}");
                let v = h.view().unwrap();
                let reads: Vec<_> =
                    pending.iter().map(|&g| h.read(g, v.groups[g].leader)).collect();
                h.sim.run_until(h.sim.now + 200);
                h.collect();
                for id in reads {
                    let (g, _, ok) = h.w.reads[&id];
                    if ok.is_some() {
                        pending.remove(&g);
                    }
                }
            }
        };
        ready(&mut h);
        super::obj_dst::commit_all_groups(&mut h);
        // Power loss at Decide ack, before any participant receives Finish.
        let v = h.view().unwrap();
        for n in v.listed() {
            if h.sim.side[n as usize] == 0 {
                h.crash(n);
            }
        }
        let stale = lost.map(|g| h.read(g, initial.groups[g].leader));
        h.sim.run_until(h.sim.now + 500);
        h.collect();
        assert!(stale.iter().all(|id| h.w.reads[id].2.is_none()), "stale leader served");
        h.sim.side.fill(0);
        for g in lost {
            // Leave the replacement leader down. No quorum can avoid the stale node.
            let gr = &v.groups[g];
            let disk = gr.members.iter().find(|&&n| n != gr.leader && !h.sim.up(n)).unwrap();
            h.restart(*disk);
        }
        ready(&mut h);
        ObjMachine::drain(&mut h);
        // Check both replicas against replay before the other disks can help.
        h.quiesced();
        h.finish(false, true);
    });
}

/// Cross-group real-time order; needs the sequencer lease. Without it,
/// seed 150 failed: a deposed ep-1 sequencer granted rev 24 after rev 72 (ep 2) was acked.
#[test]
fn cluster_dst_cross_group_rt() {
    ERRS.set(true);
    for_seeds(400, |seed| {
        run(seed, true);
    });
}

/// Full turnover: every original node is wiped and replaced by a new id under faults.
#[test]
fn cluster_dst_turnover() {
    ERRS.set(true);
    for_seeds(100, |seed| {
        run_with::<Kv>(seed, true, true, false);
    });
    // Measured: 88, 500, 186, 52, 8100 per 100 runs.
    vacuity([40, 250, 90, 25, 4000]);
}

/// NOCUTPAUSE seed 1313539: a restarted g0 leader (stale lbal-1 log of 11 slots, `synced` 11)
/// overwrote its suffix at ballot 3 and counted that unsynced vote with one follower's: slot 7
/// (rev 114) committed, the leader died before its sync, and ballot 5 chose rev 130 there
/// (Agreement; bug 134 restores it). Needs `ERRS`: the leader dies on an injected EIO.
#[test]
fn own_vote_rewrite_1313539() {
    ERRS.set(true);
    NOCUTPAUSE.set(true);
    let ok = std::panic::catch_unwind(|| run(1313539, false));
    NOCUTPAUSE.set(std::env::var("TENON_SIM_NOCUTPAUSE").is_ok());
    ok.unwrap();
    // Bug 134 is a DST known miss after the F8/F9 schedule shift: no NOCUTPAUSE seed in
    // 131000..139000 catches it. `group::tests::own_vote_waits_for_sync_of_rewritten_slots`
    // still covers it.
}

#[test]
fn cluster_deterministic() {
    assert_eq!(run(5, false), run(5, false));
}

/// Injected log-GC/snapshot bugs (`repl::bug`): each must fail some
/// seed. `cargo test --release loggc_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn loggc_bugs() {
    ERRS.set(true);
    // Bug 4 (copy own uncommitted prefix instead of a snapshot) is rare: first caught at seed
    // 1645 since the chunked Promise, so the budget is 1700 (891 with
    // `ERRS`).
    check_mutants(&[1, 2, 3, 4, 5, 6, 7, 8], &[], 1700, |s| run(s, false));
}

/// Disk errors: 130 `Wal::sync` ignores a failed fsync.
/// `cargo test --release disk_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn disk_bugs() {
    ERRS.set(true);
    check_mutants(&[130], &[], 200, |s| run(s, false));
}

/// Non-vacuity: over >= 50 runs of this thread, each of `STATS[1..]` (fail-stops, wipes,
/// power failures, snapshot-receiver crashes, ballots) reached `min` per 100 runs. There is no
/// epoch counter: the tests that call this never split or merge, so no topology epoch exists
/// (measured 0 over 400 `cluster_dst`, 100 `cluster_dst_turnover` and 200 `obj_dst` runs).
pub(super) fn vacuity(min: [u64; 5]) {
    let s = STATS.take();
    for (i, m) in min.iter().enumerate() {
        assert!(s[0] < 50 || s[i + 1] * 100 >= m * s[0], "vacuous: {i} {s:?}");
    }
}

/// `mutants` over the runner's own `mutant_seeds(n)`, failing if a bug not in `known` (known
/// misses: caught only by unit tests or at more seeds) is not caught.
/// A `known` entry that this runner catches fails too: the list must not go stale.
pub(super) fn check_mutants<R>(bugs: &[u8], known: &[u8], n: u64, f: impl Fn(u64) -> R) {
    let only = super::bug();
    let missed = mutants(bugs, mutant_seeds(n), f);
    let stale: Vec<_> =
        known.iter().filter(|&&b| (only == 0 || b == only) && !missed.contains(&b)).collect();
    assert!(stale.is_empty(), "known-miss bugs caught: {stale:?}; remove them from `known`");
    let missed: Vec<_> = missed.into_iter().filter(|b| !known.contains(b)).collect();
    assert!(missed.is_empty(), "bugs not caught: {missed:?}");
}

/// Membership + logwal runs: turnover on even seeds.
pub(super) fn run_mixed(seed: u64) {
    run_with::<Kv>(seed, false, seed.is_multiple_of(2), false);
}

/// Injected membership bugs: 9 id reuse after wipe, 10 P1 counting only `members`, 11 ConfigDone
/// before established, 12 host not updating members, 13 removed slot keeps its keys, 46 no
/// data-dir nonce fence (wiped in place), 71 no state reply to a tombstoned node,
/// 73 reconfig while a joiner is pending.
/// `cargo test --release membership_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn membership_bugs() {
    ERRS.set(true);
    let bugs = [73, 71, 9, 10, 11, 12, 13, 46];
    check_mutants(&bugs, &[], 200, run_mixed);
}

/// Injected fast-commit bugs: 14 leader
/// counts its own vote before its sync, 15 follower Accepted before its sync, 16 log GC above the
/// durable applied index. `cargo test --release fastcommit_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn fastcommit_bugs() {
    // Include the unsynced-vote schedule pinned by regress::seed_mutants.
    check_mutants(&[14, 15, 16], &[], 16_500, |s| run(s, false));
}

/// Injected logwal bugs: 54 restart applied from `m g` instead of
/// `a g`, 49 WALs deleted while a group needs their entries, 50 `dapplied` advanced at the sync
/// instead of the flush install, 51 old WALs replay rows (not only log puts), 52 no barrier before
/// scan-derived deletes (group drop, snapshot install), 76 snapshot install counted in `dapplied`
/// before its sync (the restart check in `Harness::restart`; first caught at seed 15). Each must
/// fail some seed.
/// `cargo test --release logwal_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn logwal_bugs() {
    ERRS.set(true);
    check_mutants(&[49, 50, 51, 52, 54, 76], &[], 200, run_mixed);
}

/// A split of g0 with a member of g0 down (not dead) holds g0's log GC
/// until the move prunes. Clients submitting as fast as acks come back (gated by
/// `Host::full`, as the core is) must not grow the leader's in-RAM log past its cap.
#[test]
fn log_ram_bounded() {
    let mut h = Harness::<Kv>::new(3, true, true);
    h.sim.run_until(2_000);
    h.settle();
    h.admin(Admin::Split(0));
    h.wait(10, "no move", |v| !v.moving().is_empty());
    let v = h.view().unwrap();
    let down = *(v.groups[0].members.iter()).find(|&&m| m != v.groups[0].leader).unwrap();
    h.crash(down);
    let (mut max, mut moving) = (0, 0);
    for _ in 0..6_000 {
        h.sim.run_until(h.sim.now + 2);
        h.collect();
        let v = h.view().unwrap();
        let ld = v.groups[0].leader;
        moving += !v.moving().is_empty() as usize;
        let (mut full, mut n) = (false, 0);
        if let Some(x) = host(&mut h.sim, ld) {
            n = x.group(0).map_or(0, |s| {
                (s.acc.log.v.iter()).map(|e| 16 + e.data.as_ref().map_or(0, |d| d.len())).sum()
            });
            full = x.full(0);
        }
        max = max.max(n);
        if !full && h.w.busy() < 8 {
            h.submit(0);
        }
    }
    eprintln!("log_ram_bounded: max {max} B, moving {moving}/6000");
    assert!(moving > 5_000, "move not live");
    assert!(max <= 2 * (4 * 200 + 2 * (8 << 10)), "log grew to {max} B");
}

#[derive(Debug, PartialEq)]
enum PruneResult {
    FencedOrEqual,
    StaleWrite,
    OtherDivergence,
}

/// A merge-back prunes without the Seal of a tombstoned member that is
/// down (no spare to replace it, so it stays a member of both groups). Restarted, it applies
/// nothing (bug 85: it applies the loser's pre-Seal writes over the gainer's newer rows) and
/// serves no snapshot.
fn dead_member_prune(seed: u64) -> PruneResult {
    use crate::api::Identity;
    use crate::node::machine::{MOp, ObjMachine, Submit};
    use crate::obj::{Ctx, Key, Op, decode_record};
    use serde_json::json;

    fn write(h: &mut Harness<ObjMachine>, g: usize, op: Op) -> u64 {
        assert_eq!(crate::node::route(&h.view().unwrap(), &op.key().data()), g as u32);
        let ident = Identity { user: "admin".into(), groups: vec!["system:masters".into()] };
        let ctx = Ctx { ident, ..Ctx::default() };
        let id = h.w.ops.len() as u64;
        h.submit_op(g, id, MOp::Op(Submit { op, ctx, exp: vec![] }.into()));
        let deadline = h.sim.now + 500;
        while h.w.ops[&id].res.is_none() {
            assert!(h.sim.now < deadline, "no reply to g{g} write");
            h.sim.run_until(h.sim.now + 10);
            h.collect();
        }
        match &h.w.ops[&id].res {
            Some(Ok(Ok(out))) => out[0].record.rev,
            res => panic!("seed {}: g{g} write failed: {res:?}", h.seed),
        }
    }
    let mut h = Harness::<ObjMachine>::new(seed, true, false);
    h.sim.run_until(2_000);
    h.settle();
    let r0 = h.view().unwrap().topo[0].ranges.clone();
    h.admin(Admin::Split(0));
    h.wait(10, "no split", |v| v.groups.len() > G && v.topo.len() == 1);
    h.settle();
    let v = h.view().unwrap();
    // Rebalancing after the split can leave the pair apart. Keep just three nodes
    // up, with a quorum of each group: the union could leave a spare to replace x.
    let mut keep = v.groups[0].members.clone();
    let other = &v.groups[G].members;
    if keep.iter().filter(|m| other.contains(m)).count() < 2 {
        *keep.iter_mut().find(|m| !other.contains(m)).unwrap() =
            *other.iter().find(|m| !keep.contains(m)).unwrap();
    }
    for n in C as NodeId..(C + N) as NodeId {
        if !keep.contains(&n) {
            h.crash(n);
            h.hold[n as usize] = u64::MAX;
        }
    }
    h.sim.run_until(h.sim.now + 5_000);
    h.wait(10, "pair not colocated", |v| {
        [0, G].iter().all(|&g| {
            let gr = &v.groups[g];
            gr.prev.is_empty() && gr.new.is_empty() && gr.members.iter().all(|m| keep.contains(m))
        })
    });
    let v = h.view().unwrap();
    let (a, b) = (&v.groups[0], &v.groups[G]);
    let x = *a.members.iter().find(|&&m| m != a.leader && m != b.leader).unwrap();
    // Distinct from the random workload's keys. Both acknowledged revisions must
    // be of this same object, first on the loser and then on the gainer.
    let key = (0..65536)
        .map(|i| Key {
            tenant: String::new(),
            group: "demo".into(),
            plural: "widgets".into(),
            ns: "a".into(),
            name: format!("prune-{i}"),
        })
        .find(|k| crate::node::route(&v, &k.data()) == G as u32)
        .unwrap();
    // x misses the loser's last writes and its Seal, but is still live when the move starts.
    h.crash(x);
    let before = write(
        &mut h,
        G,
        Op::Create { key: key.clone(), object: json!({"metadata": {}, "spec": {"x": 1}}) },
    );
    for _ in 0..8 {
        h.submit(G);
        h.sim.run_until(h.sim.now + 40);
        h.collect();
    }
    h.admin(Admin::Ranges(r0));
    h.wait(10, "no merge", |v| v.topo.len() > 1);
    h.admin(Admin::Remove(x));
    let mut n = 0;
    while h.view().unwrap().topo.len() > 1 || n < 30 {
        h.submit(0);
        h.sim.run_until(h.sim.now + 50);
        h.collect();
        n += 1;
        assert!(n < 2_000, "no prune");
    }
    let v = h.view().unwrap();
    assert!(
        v.groups[0].members.contains(&x) && v.groups[G].members.contains(&x) && v.nodes[&x].dead
    );
    let after =
        write(&mut h, 0, Op::PatchMerge { key: key.clone(), patch: json!({"spec": {"x": 2}}) });
    assert!(after > before);
    h.restart(x);
    h.sim.run_until(h.sim.now + 40 * PERIOD);
    h.collect();
    // x's rows of keys g0 owns equal the leader's at the same applied index (or x is halted
    // behind it: it applies nothing more and serves no snapshot).
    let v = h.view().unwrap();
    let [member, leader] = [x, v.groups[0].leader].map(|n| {
        let hn = host(&mut h.sim, n).unwrap();
        let l = hn.lsm.borrow();
        let a = crate::repl::host::stored_applied(&l, 0).unwrap().map_or(0, |a| a.0);
        (a, Harness::<ObjMachine>::visible(&v, &[0], 0, rows(&l, 0)))
    });
    assert!(member.0 <= leader.0, "seed {seed}: tombstoned member ahead of leader");
    let data = key.data();
    let probe = |rows: &Rows| {
        let (_, value) = rows.iter().find(|(k, _)| k == &data[4..])?;
        let record = decode_record(value).unwrap();
        Some((record.rev, record.object()?["spec"]["x"].as_u64()?))
    };
    assert_eq!(probe(&leader.1), Some((after, 2)));
    if member.0 < leader.0 || member.1 == leader.1 {
        PruneResult::FencedOrEqual
    } else if probe(&member.1) == Some((before, 1)) {
        PruneResult::StaleWrite
    } else {
        PruneResult::OtherDivergence
    }
}

#[test]
fn pruned_dead_member_stays_fenced() {
    for_seeds(5, |seed| {
        assert_eq!(dead_member_prune(seed), PruneResult::FencedOrEqual, "seed {seed}");
    });
}

#[test]
fn dead_member_prune_bug_caught() {
    crate::repl::BUG.with(|b| b.set(85));
    // Any of a few seeds: which one reaches the divergence shifts with replication timing.
    let caught = (0..16).any(|s| dead_member_prune(s) == PruneResult::StaleWrite);
    crate::repl::BUG.with(|b| b.set(0));
    assert!(caught, "bug 85 not caught");
}

/// Every original member is admin-removed (still running) while a joiner
/// waits for its snapshot. The tombstoned members must keep serving it (bug 91: they refuse,
/// and the group stalls with the data-less joiner as its only usable member; bug 92: a group
/// whose members are all removed is never reconfigured).
fn drain(seed: u64) {
    let mut h = Harness::<Kv>::new(seed, false, true);
    h.sim.run_until(2_000);
    for _ in 0..300 {
        let g = h.sim.rng.below(G as u64) as usize;
        h.submit(g);
        h.sim.run_until(h.sim.now + 5);
        h.collect();
    }
    h.settle();
    let new: Vec<NodeId> = ((C + N) as NodeId..(C + N + 3) as NodeId).collect();
    for &id in &new {
        h.admin(Admin::Add(id, format!("127.0.0.1:{}", 10_000 + id)));
    }
    h.spare += 3;
    h.wait(2, "no join", |v| v.groups.iter().any(|g| !g.new.is_empty()));
    for n in C as NodeId..(C + N) as NodeId {
        h.admin(Admin::Remove(n));
    }
    let t = h.sim.now + 120_000;
    loop {
        h.sim.run_until(h.sim.now + 100);
        h.collect();
        let v = h.view().unwrap();
        let done = |g: &crate::repl::coord::Group| {
            g.new.is_empty() && g.prev.is_empty() && g.members.iter().all(|m| new.contains(m))
        };
        if v.groups.iter().all(done) {
            break;
        }
        assert!(h.sim.now < t, "seed {seed}: drain stuck: {:?} {:?}", v.groups, v.nodes);
    }
    h.settle();
}

/// Loop back one voter and report completed elections, snapshots and seals immediately.
/// This exercises real placement decisions beyond the simulator's 64-bit partition mask.
#[test]
fn large_cluster_placement() {
    for racks in [0, 3] {
        exercise_placement(racks);
    }
}

fn exercise_placement(racks: u32) {
    SHAPE.set((1, 96, 767, 0));
    let mut c = Coordinator::new(0, cfg(false), Some(&Acceptor::voter()), Rng(1));
    c.placement.racks = racks;
    let mut now = 0;
    let mut settle = |ops: Vec<Admin>, nodes, groups| {
        for op in ops {
            let epoch = c.state.as_ref().unwrap().topo[0].e;
            c.handle(now, C as NodeId, CMsg::Admin(op, epoch));
        }
        for _ in 0..2000 {
            now += 10;
            let before = c.state.clone();
            if let Some(s) = &before {
                for m in s.listed() {
                    let mut done = vec![];
                    let mut seal = vec![];
                    for (i, g) in (0..).zip(&s.groups) {
                        if g.leader == m {
                            done.push((i, g.bal));
                            seal.push((i, u64::MAX - 1));
                        }
                        if s.topo.len() == 2 && i == 0 && g.members.contains(&m) {
                            seal.push((i, s.topo[1].e));
                        }
                    }
                    c.handle(
                        now,
                        m,
                        CMsg::Heartbeat {
                            version: s.version,
                            lost: vec![],
                            done,
                            seal,
                            nonce: 1,
                            watch: false,
                            leaving: false,
                        },
                    );
                }
            }
            let mut actions = c.tick(now);
            while let Some(a) = actions.pop() {
                if let Action::Send { to: 0, msg: CMsg::Reg(r) } = a {
                    actions.extend(c.handle(now, 0, CMsg::Reg(r)));
                }
            }
            let Some(s) = &c.state else { continue };
            let live = s.listed();
            if c.state != before
                || live.len() != nodes
                || s.groups.len() != groups
                || s.topo.len() != 1
            {
                continue;
            }
            for g in &s.groups {
                assert!(g.prev.is_empty() && g.new.is_empty());
                assert!(g.members.contains(&g.leader));
                assert_eq!(g.members.iter().collect::<BTreeSet<_>>().len(), 3);
                assert!(g.members.iter().all(|m| live.contains(m)));
            }
            return s.clone();
        }
        panic!("placement did not settle: {nodes} nodes, {groups} groups");
    };
    // Node counts alone hide concentration on a single home % cores after scale-out.
    let check = |stage: &str, s: &ClusterState, core_spread: usize| {
        let live = s.listed();
        if racks > 0 {
            for g in &s.groups {
                let distinct = g.members.iter().map(|m| m % racks).collect::<BTreeSet<_>>();
                assert_eq!(distinct.len(), 3, "{stage}: rack collision in {:?}", g.members);
            }
        }
        for cores in [1, 8] {
            let mut replicas = vec![0; live.len() * cores];
            let mut leaders = replicas.clone();
            for (i, m) in live.iter().enumerate() {
                for g in &s.groups {
                    let k = i * cores + g.home as usize % cores;
                    replicas[k] += g.members.contains(m) as usize;
                    leaders[k] += (g.leader == *m) as usize;
                }
            }
            for (role, counts) in [("replicas", replicas), ("leaders", leaders)] {
                let lo = counts.iter().min().unwrap();
                let hi = counts.iter().max().unwrap();
                let limit = if cores == 1 { 1 } else { core_spread };
                assert!(
                    hi - lo <= limit,
                    "{stage}: {racks} racks, {cores} cores, {role} {lo}..{hi}"
                );
            }
        }
    };
    let seed = settle(vec![], 96, 767);
    assert_eq!(seed.groups, cfg(false).initial().groups);
    check("seed", &seed, 1);
    let split = settle(vec![Admin::Split(0)], 96, 768);
    assert_eq!(split.groups[767].home, split.groups[0].home);
    check("split", &split, 2);
    let extra = C as NodeId + 96..C as NodeId + 99;
    let add = extra.clone().map(|m| Admin::Add(m, format!("node-{m}:7000")));
    check("grow", &settle(add.collect(), 99, 768), 1);
    check("shrink", &settle(extra.map(Admin::Remove).collect(), 96, 768), 2);
    // Only one rack grows. The globally busiest donor may be in another rack.
    let m = C as NodeId + 99;
    check("single join", &settle(vec![Admin::Add(m, format!("node-{m}:7000"))], 97, 768), 2);
}

// A planned handoff may reject a request before dispatch, but must keep every
// group making progress and must not strand a caller with an unknown outcome.
fn during_handoff(start: u64) -> impl FnMut(&mut Harness<Kv>) {
    let mut last = [start; G];
    move |h| {
        for g in 0..G {
            let i = h.w.ops.len() as u64;
            h.submit_op(g, i, Op { id: i, k: K::Put(g as u8, i) });
        }
        h.sim.run_until(h.sim.now + 10);
        for &(t, _, (i, ref event)) in &h.sim.out {
            if let Event::Reply(r) = event {
                assert!(!matches!(r, Err(crate::repl::group::Error::Unknown)), "op {i} at {t}");
                if r.is_ok() {
                    last[h.w.ops[&i].g] = t;
                }
            }
        }
        h.collect();
        assert!(last.iter().all(|&t| h.sim.now - t < 1_000), "{last:?}");
    }
}

#[test]
fn slow_disk_hands_off_without_moving_replicas() {
    SHAPE.set((C, 3, G, 0));
    for seed in 1..=4 {
        let mut h = Harness::<Kv>::new(seed, false, true);
        h.sim.run_until(2_000);
        let mut write = during_handoff(h.sim.now);
        let before = h.view().unwrap();
        let id = before.groups[seed as usize % G].leader;
        let nonce = host(&mut h.sim, id).unwrap().nonce;
        let mut pressure = crate::node::DiskPressure::default();
        for window in 0..50 {
            // First a spike, then steady pressure. Continue writing after the
            // hint expires so normal balancing can give the node work again.
            let bad = window == 0 || (3..10).contains(&window);
            let yielding = if seed % 2 == 0 {
                pressure.sample(0, 0, bad) // frozen or idle
            } else {
                pressure.sample(10, if bad { 30 } else { 1 }, true)
            };
            assert_eq!(yielding, (4..29).contains(&window));
            if yielding {
                h.sim.with(id, |_, _| {
                    COORDS
                        .into_iter()
                        .map(|to| Action::Send { to, msg: Frame::Coord(CMsg::Yield { nonce }) })
                        .collect()
                });
            }
            for _ in 0..20 {
                write(&mut h);
            }
            let view = h.view().unwrap();
            for (g, initial) in view.groups.iter().zip(&before.groups) {
                assert_eq!(g.members, initial.members);
                if (10..29).contains(&window) {
                    assert_ne!(g.leader, id);
                }
            }
        }
        h.settle();
        h.quiesced();
        assert!(h.view().unwrap().groups.iter().any(|g| g.leader == id));
    }
}

#[test]
fn simultaneous_slow_disks_keep_serving() {
    SHAPE.set((C, 3, G, 0));
    let mut h = Harness::<Kv>::new(31, false, true);
    h.sim.run_until(2_000);
    let mut write = during_handoff(h.sim.now);
    let before = h.view().unwrap();
    // A shared volume stall can cause every replica to offer to step down.
    // No one should be required to step down without a willing successor.
    for _ in 0..10 {
        for &id in before.nodes.keys() {
            let nonce = host(&mut h.sim, id).unwrap().nonce;
            h.sim.with(id, |_, _| {
                COORDS
                    .into_iter()
                    .map(|to| Action::Send { to, msg: Frame::Coord(CMsg::Yield { nonce }) })
                    .collect()
            });
        }
        for _ in 0..50 {
            write(&mut h);
        }
        assert_eq!(h.view().unwrap().groups, before.groups);
    }
    h.settle();
    h.quiesced();
}

#[test]
fn planned_restart_under_load() {
    SHAPE.set((C, 3, G, 0));
    let mut h = Harness::<Kv>::new(1, false, true);
    h.sim.run_until(2_000);
    let mut write = during_handoff(h.sim.now);
    let before = h.view().unwrap();
    for id in before.listed() {
        let nonce = host(&mut h.sim, id).unwrap().nonce;
        assert!(h.view().unwrap().groups.iter().any(|g| g.leader == id));
        for round in 0..150 {
            if round % 20 == 10 {
                h.sim.with(id, |_, _| {
                    COORDS
                        .into_iter()
                        .map(|to| Action::Send { to, msg: Frame::Coord(CMsg::Yield { nonce }) })
                        .collect()
                });
            }
            write(&mut h);
        }
        assert!(h.view().unwrap().groups.iter().all(|g| g.leader != id));
        h.crash(id);
        for _ in 0..50 {
            write(&mut h);
        }
        h.restart(id);
        for _ in 0..300 {
            write(&mut h);
        }
    }
    h.settle();
    h.quiesced();
    let after = h.view().unwrap();
    assert_eq!(before.nodes, after.nodes);
    for (g, old) in after.groups.iter().zip(before.groups) {
        assert_eq!(g.members, old.members);
    }
}

#[test]
fn scale_out_under_load() {
    SHAPE.set((C, 3, G, 3));
    let mut h = Harness::<Kv>::new(1, false, true);
    h.sim.run_until(2_000);
    let mut write = during_handoff(h.sim.now);
    for round in 0..300 {
        if round == 10 {
            for id in h.spare..h.spare + 3 {
                h.admin(Admin::Add(id, format!("node-{id}:7000")));
            }
            h.spare += 3;
        }
        write(&mut h);
    }
    let s = h.view().unwrap();
    assert_eq!(s.nodes.len(), 6);
    for m in s.nodes.keys() {
        assert_eq!(s.groups.iter().filter(|g| g.members.contains(m)).count(), 3);
        assert_eq!(s.groups.iter().filter(|g| g.leader == *m).count(), 1);
    }
    // Keep writes in flight across each removal, including on groups losing a follower.
    for id in (h.spare - 3..h.spare).rev() {
        if id == h.spare - 1 {
            // A terminating process advertises leaving before its ID is tombstoned.
            h.hold[id as usize] = u64::MAX;
            host(&mut h.sim, id).unwrap().leaving = true;
            for _ in 0..50 {
                write(&mut h);
            }
            assert!(host(&mut h.sim, id).is_none());
        }
        h.admin(Admin::Remove(id));
        for _ in 0..100 {
            write(&mut h);
        }
        assert!(!h.view().unwrap().lists(&id));
    }
    h.settle();
    h.quiesced();
}

#[test]
fn rolling_restart_under_load() {
    SHAPE.set((C, 3, G, 0));
    let mut h = Harness::<Kv>::new(1, false, true);
    h.sim.run_until(2_000);
    let owner = h.view().unwrap().seq.owner;
    let mut last = [h.sim.now; G];
    let mut worst = [0; G];
    // Start with the sequencer, then roll every storage replica. Demand successful
    // writes to *each* group while the failed process is still down, not just after heal.
    for id in (owner..C as u32).chain(0..owner).chain(C as u32..C as u32 + 3) {
        h.crash(id);
        for down in [true, false] {
            if !down {
                h.restart(id);
            }
            let start = h.sim.now;
            while h.sim.now < start + 4_000 {
                for g in 0..G {
                    let i = h.w.ops.len() as u64;
                    h.submit_op(g, i, Op { id: i, k: K::Put(g as u8, i) });
                }
                h.sim.run_until(h.sim.now + 20);
                for &(t, _, (i, ref event)) in &h.sim.out {
                    if matches!(event, Event::Reply(Ok(_))) {
                        let g = h.w.ops[&i].g;
                        worst[g] = worst[g].max(t - last[g]);
                        last[g] = t;
                    }
                }
                h.collect();
                for g in 0..G {
                    worst[g] = worst[g].max(h.sim.now - last[g]);
                    assert!(worst[g] < 3_000, "id {id} down={down}: gaps {worst:?}");
                }
            }
        }
    }
    eprintln!("largest per-group write gaps (ms): {worst:?}");
    h.settle();
    h.quiesced();
}

#[test]
fn restarted_leader_keeps_latest_address() {
    let mut h = Harness::<Kv>::new(1, false, true);
    h.sim.run_until(2_000);
    let id = h.view().unwrap().groups[0].leader;
    h.submit(0);
    h.crash(id);
    h.restart(id);
    // An old advertisement and its replacement arrive before the same decision. Once
    // the node sees its new address it pauses retries; the old one must not resurface.
    h.admin(Admin::Add(id, "old:7000".into()));
    h.admin(Admin::Add(id, "new:7000".into()));
    h.wait(2, "address not updated", |s| s.nodes[&id].addr == "new:7000");
    for _ in 0..50 {
        h.submit(0);
        h.sim.run_until(h.sim.now + 10);
        h.collect();
        assert_eq!(h.view().unwrap().nodes[&id].addr, "new:7000");
    }
    // A later delayed Add can still redirect State. The simulator routes by id, so
    // use the last state delivered to the correct address until the node repairs it.
    let cached = h.view().unwrap();
    let mut last = None;
    let mut due = || crate::node::advertise_due(Some(&cached), id, "new:7000", &mut last);
    assert!(!due());
    h.admin(Admin::Add(id, "old:7000".into()));
    h.wait(2, "late Add not applied", |s| s.nodes[&id].addr == "old:7000");
    if due() {
        h.admin(Admin::Add(id, "new:7000".into()));
    }
    h.wait(2, "address not repaired", |s| s.nodes[&id].addr == "new:7000");
    h.settle();
    h.quiesced();
}

#[test]
fn drain_removed_members() {
    for_seeds(5, drain);
}

#[test]
fn drain_bug_caught() {
    for bug in [91, 92] {
        crate::repl::BUG.with(|b| b.set(bug));
        let r = std::panic::catch_unwind(|| drain(0));
        crate::repl::BUG.with(|b| b.set(0));
        assert!(r.is_err(), "bug {bug} not caught");
    }
}
