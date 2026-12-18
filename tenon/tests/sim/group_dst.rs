//! DST for replication groups: 3 replicas hosting 2 groups, two sequencer coordinators sharing
//! one register (epoch takeover; a deposed owner keeps issuing from its chunk), an oracle
//! coordinator reassigning (leader, ballot), KV clients, crashes, partitions, drop/dup/reorder.
//! Checks Agreement, RevOrder, RevUnique, WatermarkSafety, Durability, linearizability of acked
//! ops against a sequential replay of the committed log, and liveness after heal.

use super::check::{K, Kv, Op, World};
use super::{Faults, Process, Sim};
use super::{Move, check::Reply, cluster_dst::check_mutants, explore, fingerprint, for_seeds};
use crate::repl::group::{Acceptor, Act, Entry, Group, Machine, Msg, Out, SeqReq};
use crate::repl::group::{PERIOD, SHORT};
use crate::repl::{Action, NodeId};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::rc::Rc;

const G: usize = 2;
const REPS: [NodeId; 3] = [0, 1, 2];
const SEQS: [NodeId; 2] = [3, 4];
const CHUNK: u64 = 20;

#[derive(Clone, Debug)]
enum W {
    G(usize, Msg),
    Seq(usize, SeqReq),
    Grant(usize, u64, u64, u64, u64, u64),
    Pos(usize, u64, u64, u64, u64),
    /// Pushed position (coord.rs `PUSH`): (group, ep, rev).
    Push(usize, u64, u64),
    Ep(usize, u64, u64, u64),
}

type Held = (Option<NodeId>, Vec<(NodeId, Msg)>);
/// Durable lbal per (replica, group), committed slots per group (all Committed events), and per
/// (replica, group) core's watch source (`node::core` `Src`): its stream end and wm.
type Seen = ([[u64; G]; 3], [BTreeMap<usize, Entry>; G], [[(usize, u64); G]; 3]);

thread_local! {
    /// `deposed`: Pongs of g0 to this node are held back (a slow link) until released.
    static HOLD: RefCell<Held> = const { RefCell::new((None, vec![])) };
    static SEEN: RefCell<Seen> = RefCell::new(Default::default());
    /// `explore`: the sequencer owner, the only one sent requests (as `Host::primary`); its
    /// pushes go to the requester only (none: to both, to all replicas).
    static OWNER: Cell<Option<NodeId>> = const { Cell::new(None) };
}

/// Invariants over every replica's state after each step of node `id`, group `g`:
/// QuorumAtBal: a leader established (ConfigDone) or reporting a wm at `bal` has a member
/// majority at lbal >= bal (a later Phase 1 meets it; bugs 97, 127). HeldChosen: the acceptor
/// prefix read by host/watch (`held`) holds only committed entries (bug 78). GcLeCommit,
/// CommitLeLen: gc <= commit <= log length. LogsIncreasing: log revs increase. WatchComplete: a watch from 0 replays
/// (`since`) every committed rev up to the wm its source claims, which resets on a batch not
/// continuing the last (bugs 86, 93, 106). SpanWhole, WatchInSpan: see below.
fn check_seen<M: Gm>(id: NodeId, g: usize, x: &Group<M>, acts: &[Act<M::Reply>]) {
    SEEN.with_borrow_mut(|(lbal, log, src)| {
        lbal[id as usize][g] = x.acc.lbal;
        let (end, cur) = &mut src[id as usize][g];
        for a in acts {
            if let Action::Done { result: Out::Committed { from, ents, wm }, .. } = a {
                log[g].extend(ents.iter().cloned().enumerate().map(|(i, e)| (from + i, e)));
                if *from != *end {
                    *cur = 0;
                }
                *end = from + ents.len();
                *cur = (*cur).max(*wm).max(ents.last().map_or(0, |e| e.rev));
            }
        }
        if let Some(b) = x.established_at() {
            let n = lbal.iter().filter(|l| l[g] >= b).count();
            assert!(n >= 2, "QuorumAtBal g{g}: n{id} established at {b}, lbals {lbal:?}");
        }
        for s in x.acc.log.gc..x.held() {
            if let (Some(e), Some(c)) = (x.acc.log.get(s), log[g].get(&s)) {
                assert_eq!(e, c, "HeldChosen g{g} n{id} slot {s}");
            }
        }
        let a = &x.acc;
        assert!(
            a.log.gc <= a.commit && a.commit <= a.log.len(),
            "GcLeCommit/CommitLeLen g{g} n{id}: {a:?}"
        );
        assert!(
            (a.log.v.iter().zip(a.log.v.iter().skip(1))).all(|(p, q)| p.rev < q.rev),
            "LogsIncreasing g{g} n{id}: {a:?}"
        );
        if let Some(v) = x.since(0) {
            let n = log[g].values().take_while(|e| e.rev <= *cur).count();
            assert!(
                v.len() >= n && v.iter().zip(log[g].values()).all(|(a, b)| a == b),
                "WatchComplete g{g} n{id}: since(0) {v:?}, wm {cur}"
            );
        }
        // SpanWhole: no log start or commit splits an entry from the empty slots of its further
        // revisions; WatchInSpan: a watch from within them replays the entry (`since`).
        let span = |k: usize| {
            let (s, e) = log[g].range(..k).rev().find(|x| x.1.data.is_some())?;
            let w = M::width_of(e.data.as_deref()?) as usize;
            Some((*s, e)).filter(|_| s + w > k)
        };
        for k in [a.log.gc, a.commit, x.emitted()] {
            let s = span(k).filter(|_| log[g].contains_key(&k));
            assert!(s.is_none(), "SpanWhole g{g} n{id}: {k} splits {s:?}");
        }
        let w = |e: &Entry| e.data.as_deref().map_or(1, M::width_of);
        let last = log[g].iter().rev().find(|x| w(x.1) > 1);
        if let Some((&s, e)) = last.filter(|l| l.0 + w(l.1) as usize <= x.emitted()) {
            for from in [e.rev, e.rev + w(e) - 2] {
                if let Some(v) = x.since(from) {
                    assert!(v.contains(e), "WatchInSpan g{g} n{id}: slot {s} since({from}) {v:?}");
                }
            }
        }
    });
}

/// The replicated machine and its workload: the toy `Kv` or the production `ObjMachine`.
pub(super) trait Gm: Machine<Op: Clone> + Sized {
    fn mk(g: usize) -> Self;
    fn op(h: &mut Harness<Self>, id: u64) -> Self::Op;
    /// Revisions of a committed entry's data (`Machine::width` of its op).
    fn width_of(_d: &[u8]) -> u64 {
        1
    }
    /// The host's apply of newly committed entries (after the group emitted them).
    fn applied(_x: &mut Group<Self>, _g: usize, _acts: &[Act<Self::Reply>]) {}
    fn check(h: &mut Harness<Self>);
}

impl Gm for Kv {
    fn mk(_: usize) -> Self {
        Kv::default()
    }
    fn op(h: &mut Harness<Self>, id: u64) -> Op {
        let key = h.sim.rng.below(3) as u8;
        let k = match h.sim.rng.below(3) {
            0 => K::Put(key, id),
            1 => K::Cas(key, h.sim.rng.below(id + 1), id),
            _ => K::Get(key),
        };
        Op { id, k }
    }
    fn width_of(d: &[u8]) -> u64 {
        let id = u64::from_be_bytes(d[..8].try_into().unwrap());
        super::check::width(&Op { id, k: K::Get(0) })
    }
    fn check(h: &mut Harness<Self>) {
        h.w.check(false);
    }
}

/// The sequencer register; the groups in use (`G` but in `explore` scopes) and their `max_lag`.
#[derive(Debug, Default)]
struct Reg {
    ep: u64,
    res: u64,
    groups: usize,
    max_lag: Option<usize>,
}

enum Node<M: Machine> {
    Rep(Vec<Group<M>>, Vec<Acceptor>),
    Seq { reg: Rc<RefCell<Reg>>, on: bool, ep: u64, next: u64, lim: u64 },
}

/// (`explore` fingerprints: the shadow acceptors are the durable state.)
impl<M: Machine + Debug> Debug for Node<M>
where
    M::Op: Debug,
    M::Reply: Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Node::Rep(gs, _) => gs.fmt(f),
            Node::Seq { reg, on, ep, next, lim } => (reg, on, ep, next, lim).fmt(f),
        }
    }
}

type SOut<R> = (usize, u64, Out<R>);
type SAct<R> = Action<W, Vec<Acceptor>, SOut<R>>;

impl<M: Gm> Node<M> {
    fn group(
        &mut self,
        g: usize,
        f: impl FnOnce(&mut Group<M>) -> Vec<Act<M::Reply>>,
    ) -> Vec<SAct<M::Reply>> {
        let Node::Rep(gs, shadow) = self else {
            return vec![];
        };
        let mut out = vec![];
        // Persists are durable at once here: sync, then the leader may count its own vote.
        let mut acts = f(&mut gs[g]);
        let x = &mut gs[g];
        (x.synced, x.dcommit) = (x.acc.log.len(), x.acc.commit);
        x.dapplied = x.emitted().min(x.pin);
        acts.extend(x.on_synced(0));
        check_seen(x.id, g, x, &acts);
        M::applied(x, g, &acts);
        for a in acts {
            match a {
                Action::Send { to, msg } => out.push(Action::Send { to, msg: W::G(g, msg) }),
                Action::Persist(p) => {
                    shadow[g].apply(&p);
                    out.push(Action::Persist(shadow.clone()));
                }
                Action::Done { result: Out::Seq(r), .. } => {
                    let to = SEQS.into_iter().filter(|&s| OWNER.get().is_none_or(|o| o == s));
                    out.extend(to.map(|to| Action::Send { to, msg: W::Seq(g, r.clone()) }))
                }
                // A read's state = the committed prefix emitted so far.
                Action::Done { result: r @ Out::ReadReady { .. }, .. } => {
                    out.push(Action::Done { id: 0, result: (g, gs[g].emitted() as u64, r) })
                }
                Action::Done { id, result } => {
                    out.push(Action::Done { id, result: (g, id, result) })
                }
            }
        }
        out
    }
}

impl<M: Gm> Process for Node<M> {
    type Msg = W;
    type Durable = Vec<Acceptor>;
    type Out = SOut<M::Reply>;
    fn handle(&mut self, now: u64, from: NodeId, msg: W) -> Vec<SAct<M::Reply>> {
        if let Node::Seq { reg, on, ep, next, lim } = self {
            let W::Seq(g, r) = msg else { return vec![] };
            let reply = match r {
                SeqReq::Epoch { bal, req } => W::Ep(g, bal, req, reg.borrow().ep),
                _ if !*on => return vec![],
                SeqReq::Position { bal, req } => W::Pos(g, bal, req, *ep, *next - 1),
                SeqReq::Next { bal, req, n } => {
                    if *next + n - 1 > *lim {
                        let mut r = reg.borrow_mut();
                        if r.ep != *ep {
                            *on = false;
                            return vec![];
                        }
                        r.res += CHUNK.max(n);
                        *lim = r.res;
                    }
                    *next += n;
                    let (ep, rev) = (*ep, *next - 1);
                    let mut out = vec![Action::Send {
                        to: from,
                        msg: W::Grant(g, bal, req, ep, *next - n, n),
                    }];
                    for to in REPS.into_iter().filter(|&t| OWNER.get().is_none() || t == from) {
                        out.extend(
                            (0..reg.borrow().groups)
                                .map(|g| Action::Send { to, msg: W::Push(g, ep, rev) }),
                        );
                    }
                    return out;
                }
            };
            return vec![Action::Send { to: from, msg: reply }];
        }
        if let (Node::Rep(gs, _), W::G(0, m @ Msg::Pong { .. })) = (&*self, &msg)
            && HOLD.with_borrow(|h| h.0 == Some(gs[0].id))
        {
            HOLD.with_borrow_mut(|h| h.1.push((from, m.clone())));
            return vec![];
        }
        match msg {
            W::G(g, m) if g < G => self.group(g, |x| x.handle(now, from, m)),
            W::Grant(g, b, r, e, f, n) => self.group(g, |x| x.on_grant(now, b, r, e, f, n)),
            W::Pos(g, b, r, e, v) => self.group(g, |x| x.on_position(now, b, r, e, v)),
            W::Ep(g, b, r, e) => self.group(g, |x| x.on_epoch(now, b, r, e)),
            W::Push(g, e, v) => self.group(g, |x| x.on_push(now, e, v)),
            _ => vec![],
        }
    }
    fn tick(&mut self, now: u64) -> Vec<SAct<M::Reply>> {
        (0..G).flat_map(|g| self.group(g, |x| x.tick(now))).collect()
    }
}

pub(super) struct Harness<M: Gm> {
    sim: Sim<Node<M>>,
    reg: Rc<RefCell<Reg>>,
    cfg: [(NodeId, u64); G],
    w: World<M::Op, M::Reply>,
    /// Snapshot requests (`Out::Snap`) per (replica, group): the source asked.
    snaps: BTreeMap<(NodeId, usize), NodeId>,
    /// Leaderships given up (`Out::Abandon`): (replica, group, bal, v).
    gave: Vec<(NodeId, usize, u64, u64)>,
}

impl<M: Gm> Harness<M> {
    /// Boots `groups` (<= G) groups, each led by a random replica at ballot 1.
    fn new(seed: u64, groups: usize, max_lag: Option<usize>) -> Self {
        HOLD.set((None, vec![]));
        SEEN.set(Default::default());
        OWNER.set(None);
        let reg = Rc::new(RefCell::new(Reg { ep: 1, res: 0, groups, max_lag }));
        let r2 = reg.clone();
        let sim = Sim::new(
            seed,
            5,
            Box::new(move |id, d: Option<&Vec<Acceptor>>, _| {
                if id < 3 {
                    // A restarted core's watch sources start empty.
                    SEEN.with_borrow_mut(|s| s.2[id as usize] = Default::default());
                    let accs = d.cloned().unwrap_or_else(|| vec![Acceptor::default(); G]);
                    let gs = (accs.iter().enumerate())
                        .map(|(g, a)| {
                            // Applied rows are durable through the log start at least (D1).
                            let n = a.log.gc;
                            let mut x = Group::new(id, REPS.to_vec(), a.clone(), replay(g, n), n);
                            x.max_lag = r2.borrow().max_lag;
                            x
                        })
                        .collect();
                    Node::Rep(gs, accs)
                } else {
                    Node::Seq { reg: r2.clone(), on: false, ep: 0, next: 1, lim: 0 }
                }
            }),
        );
        let mut h = Harness {
            sim,
            reg,
            cfg: [(0, 0); G],
            w: World::new(G),
            snaps: BTreeMap::new(),
            gave: vec![],
        };
        h.takeover(3);
        for g in 0..groups {
            h.reassign(g, true);
        }
        h
    }

    fn takeover(&mut self, c: NodeId) {
        let reg = self.reg.clone();
        self.sim.with(c, |p, _| {
            if let Node::Seq { on, ep, next, lim, .. } = p {
                let mut r = reg.borrow_mut();
                r.ep += 1;
                (*on, *ep, *next, *lim) = (true, r.ep, r.res + 1, r.res);
            }
            vec![]
        });
        if OWNER.get().is_some() {
            OWNER.set(Some(c));
        }
    }

    fn reassign(&mut self, g: usize, all: bool) {
        let up: Vec<NodeId> = REPS.into_iter().filter(|&i| self.sim.up(i)).collect();
        let l = up[self.sim.rng.below(up.len() as u64) as usize];
        self.cfg[g] = (l, self.cfg[g].1 + 1);
        // Cluster-state propagation is lossy during faults: a deposed leader may not hear of it.
        for i in up {
            if i == l || all || self.sim.rng.chance(300) {
                self.push_cfg(i, g);
            }
        }
    }

    fn push_cfg(&mut self, i: NodeId, g: usize) {
        let (l, b) = self.cfg[g];
        self.sim.with(i, |p, now| p.group(g, |x| x.on_config(now, l, b)));
    }

    fn submit(&mut self, g: usize) {
        let id = self.w.ops.len() as u64;
        let op = M::op(self, id);
        self.w.start(g, self.cfg[g].0, id, op.clone(), self.sim.now);
        if !self.sim.with(self.cfg[g].0, |p, now| p.group(g, |x| x.submit(now, id, op))) {
            self.w.reject(id, self.sim.now);
        }
    }

    fn read(&mut self, g: usize, n: NodeId) -> u64 {
        let id = self.w.reads.len() as u64;
        self.w.reads.insert(id, (g, self.sim.now, None));
        self.sim.with(n, |p, now| p.group(g, |x| x.read(now, id)));
        id
    }

    /// Runs until no op nor snapshot is pending (before `deadline`).
    fn drain(&mut self, deadline: u64) {
        while self.w.busy() > 0 || !self.snaps.is_empty() {
            self.sim.run_until(self.sim.now + 50);
            self.collect();
            for (i, g) in self.snaps.keys().copied().collect::<Vec<_>>() {
                self.snap(i, g, false);
            }
            let n = self.w.busy();
            assert!(self.sim.now < deadline, "no progress after heal: {n} pending");
        }
    }

    fn collect(&mut self) {
        for (t, n, (g, id, out)) in self.sim.out.drain(..) {
            match out {
                Out::Reply(r) => self.w.reply(id, t, r),
                Out::Committed { from, ents, wm } => self.w.committed(n, g, from, ents, wm),
                Out::ReadReady { ids, ok } => self.w.read_ready(ids, ok, id as usize, t),
                Out::Snap(src) => _ = self.snaps.entry((n, g)).or_insert(src),
                Out::Abandon { bal, v } => self.gave.push((n, g, bal, v)),
                Out::Seq(_) => unreachable!(),
            }
        }
    }

    /// The host's snapshot transfer of a request (`dry`: whether it can): the source's state at
    /// its applied index (the committed log through it) installs, unless the source cannot serve
    /// it (itself, waiting) or it is below our log start.
    fn snap(&mut self, i: NodeId, g: usize, dry: bool) -> bool {
        let src = self.snaps[&(i, g)];
        let mut at = |n| match self.sim.node(n) {
            Some(Node::Rep(gs, _)) => (gs[g].emitted().min(gs[g].pin), gs[g].acc.log.gc),
            _ => (0, usize::MAX),
        };
        let ((idx, sgc), (_, gc)) = (at(src), at(i));
        let ok = src != i && idx >= sgc.max(gc);
        if !ok || dry {
            return ok;
        }
        self.snaps.remove(&(i, g));
        let rev = SEEN.with_borrow(|s| s.1[g].get(&idx.wrapping_sub(1)).map_or(0, |e| e.rev));
        self.sim.with(i, |p, now| {
            p.group(g, |x| x.install(now, idx, rev, idx.max(x.emitted().min(x.pin))))
        });
        self.sim.with(i, |p, _| {
            p.group(g, |x| {
                x.pin = usize::MAX;
                x.set_machine(replay(g, x.emitted()));
                vec![]
            })
        });
        self.collect();
        true
    }
}

/// Group `g`'s machine holding the committed log (all Committed events) through slot `n`.
fn replay<M: Gm>(g: usize, n: usize) -> M {
    let mut m = M::mk(g);
    SEEN.with_borrow(|s| {
        for e in s.1[g].range(..n).map(|x| x.1) {
            if let Some(d) = &e.data {
                m.apply(e.rev, d);
            }
        }
        if let Some((_, e)) = s.1[g].range(..n).next_back() {
            m.committed(e.rev);
        }
    });
    m
}

/// Directed cuts / pauses only on these seeds: the others keep their schedule.
fn asym(seed: u64) -> bool {
    if super::cluster_dst::NOCUTPAUSE.get() {
        return false;
    }
    seed / 6 % 2 == 1
}

/// Pauses `n` past RTO (a GC pause or SIGSTOP of a leader).
fn pause<M: Gm>(h: &mut Harness<M>, n: NodeId) {
    h.sim.paused[n as usize] = h.sim.now + RTO_SIM + h.sim.rng.below(2 * RTO_SIM);
    STATS.with(|s| s.borrow_mut()[2] += 1);
}

const RTO_SIM: u64 = 1_000;

thread_local! {
    /// [one-way, bridge, leader pauses, cut drops] over the seeds run in this thread.
    static STATS: RefCell<[u64; 4]> = const { RefCell::new([0; 4]) };
}

fn stats<M: Gm>(h: &Harness<M>) {
    STATS.with(|s| s.borrow_mut()[3] += h.sim.cut_drops);
}

// Short replays may not even include a seed with asymmetry enabled (e.g. 0..6).
const COVERAGE_RUNS: u64 = 50;

fn report(runs: u64) {
    let s = STATS.take();
    eprintln!("oneway/bridge/pauses/drops {s:?}");
    let on = !super::cluster_dst::NOCUTPAUSE.get();
    if runs >= COVERAGE_RUNS {
        assert!(!on || [0, 2, 3].iter().all(|&i| s[i] > 0), "cuts/pauses never exercised");
    }
}

pub(super) fn run(seed: u64) -> u64 {
    run_m::<Kv>(seed)
}

fn run_m<M: Gm>(seed: u64) -> u64 {
    let mut h = Harness::<M>::new(seed, G, None);
    let asym = asym(seed);
    h.sim.faults = Faults {
        drop: [0, 50, 150][seed as usize % 3],
        dup: 50,
        max_delay: [20, 100][seed as usize / 3 % 2],
    };
    let fault_end = 2_000 + h.sim.rng.below(3_000);
    while h.sim.now < fault_end {
        let t = h.sim.now + 1 + h.sim.rng.below(20);
        h.sim.run_until(t);
        h.collect();
        let node = h.sim.rng.below(3) as NodeId;
        let g = h.sim.rng.below(G as u64) as usize;
        let s = SEQS[h.sim.rng.below(2) as usize];
        match h.sim.rng.below(300) {
            0..4 if REPS.iter().all(|&i| h.sim.up(i)) => {
                h.sim.crash(node);
                h.w.fail(node);
                for g in 0..G {
                    if h.cfg[g].0 == node && h.sim.rng.chance(800) {
                        h.reassign(g, false);
                    }
                }
            }
            4..8 if !h.sim.up(node) => {
                h.sim.restart(node);
                for g in 0..G {
                    h.push_cfg(node, g);
                }
            }
            8..10 => h.sim.side = (0..5).map(|_| h.sim.rng.below(2) as u8).collect(),
            10..13 => h.sim.side = vec![0; 5],
            13..16 => h.reassign(g, false),
            22..26 if h.sim.up(node) => h.push_cfg(node, g),
            16..18 => h.takeover(s),
            18 => h.sim.crash(s),
            19..22 if !h.sim.up(s) => h.sim.restart(s),
            26..120 if h.w.busy() < 6 => h.submit(g),
            200..300 => {
                let n = if h.sim.rng.chance(700) { h.cfg[g].0 } else { node };
                h.read(g, n);
            }
            120..123 if asym => {
                let b = h.sim.asym_cut(node) as usize;
                STATS.with(|s| s.borrow_mut()[b] += 1);
            }
            123..130 if asym => h.sim.cut = vec![0; 5],
            130..132 if asym && h.sim.paused.iter().all(|&u| u <= h.sim.now) => {
                let l = h.cfg[g].0;
                pause(&mut h, l)
            }
            _ => {}
        }
    }
    heal(&mut h);
    h.sim.trace
}

/// Heal: all up, perfect network, live sequencer, fresh ballots; everything must complete,
/// then an op and a read per group; checks.
fn heal<M: Gm>(h: &mut Harness<M>) {
    h.sim.faults = Faults::default();
    h.sim.side = vec![0; 5];
    h.sim.cut = vec![0; 5];
    h.sim.paused = vec![0; 5];
    stats(h);
    for i in 0..5 {
        if !h.sim.up(i) {
            h.sim.restart(i);
        }
    }
    let c = SEQS[h.sim.rng.below(2) as usize];
    h.takeover(c);
    let groups = h.reg.borrow().groups;
    for g in 0..groups {
        h.reassign(g, true);
    }
    let deadline = h.sim.now + 20_000;
    h.drain(deadline);
    for g in 0..groups {
        h.submit(g);
    }
    h.drain(deadline);
    let rs: Vec<u64> = (0..groups).map(|g| h.read(g, h.cfg[g].0)).collect();
    h.sim.run_until(h.sim.now + 500);
    h.collect();
    for r in rs {
        assert!(h.w.reads[&r].2.is_some(), "read {r} after heal not ok");
    }
    M::check(h);
    for g in 0..groups {
        assert!(h.w.ops.values().rfind(|o| o.g == g).unwrap().res.as_ref().unwrap().is_ok());
    }
}

/// A deposed leader with watermark rounds in flight: g0's leader l1 (maybe partitioned off with
/// sequencer 4, after its Pings/Pongs are sent) misses the reassignment to l2, which is elected and
/// reads epoch e0; then sequencer 4 takes over (e1). l1 learns a position from e1 above the e0
/// chunk that the deposed sequencer 3 keeps granting to l2. A watermark l1 publishes without a
/// fresh quorum covers revisions l2 then commits (WatermarkSafety in `World::committed`).
fn deposed<M: Gm>(seed: u64) -> u64 {
    let mut h = Harness::<M>::new(seed, G, None);
    h.sim.faults = Faults { drop: 0, dup: 50, max_delay: [20, 200, 1_000][seed as usize % 3] };
    let g = 0;
    let (l1, b) = h.cfg[g];
    let l2 = REPS[(l1 as usize + 1 + h.sim.rng.below(2) as usize) % 3];
    fn leader<M: Gm>(h: &mut Harness<M>, n: NodeId) -> bool {
        matches!(h.sim.node(n), Some(Node::Rep(gs, _)) if gs[0].is_leader())
    }
    fn steps<M: Gm>(h: &mut Harness<M>, until: impl Fn(&mut Harness<M>) -> bool) {
        let end = h.sim.now + 3_000;
        while h.sim.now < end && !until(h) {
            let t = h.sim.now + 1 + h.sim.rng.below(10);
            h.sim.run_until(t);
            h.collect();
            if h.sim.rng.chance(150) && h.w.busy() < 4 {
                h.submit(0);
            }
        }
    }
    let t = 300 + h.sim.rng.below(500);
    let hold = h.sim.rng.below(t);
    steps(&mut h, |h| h.sim.now > hold);
    HOLD.set((Some(l1), vec![]));
    steps(&mut h, |h| h.sim.now > t);
    if h.sim.rng.chance(500) {
        h.sim.side = vec![0; 5];
        (h.sim.side[l1 as usize], h.sim.side[SEQS[1] as usize]) = (1, 1);
    } else if asym(seed) {
        // One-way: l1 unheard by the others, or l1 deaf to them; and/or a pause of l1.
        let mask = 0b11111 & !(1 << l1);
        match h.sim.rng.below(3) {
            0 => h.sim.cut[l1 as usize] = mask,
            1 => (0..5).filter(|&i| i != l1).for_each(|i| h.sim.cut[i as usize] = 1 << l1),
            _ => {}
        }
        STATS.with(|s| s.borrow_mut()[0] += 1);
        if h.sim.rng.chance(700) {
            pause(&mut h, l1);
        }
    }
    h.cfg[g] = (l2, b + 1);
    for i in REPS.into_iter().filter(|&i| i != l1) {
        h.push_cfg(i, g);
    }
    steps(&mut h, |h| leader(h, l2));
    h.takeover(SEQS[1]);
    let t = h.sim.now + 300 + h.sim.rng.below(1_000);
    steps(&mut h, |h| h.sim.now > t);
    let held = HOLD.replace((None, vec![])).1;
    h.sim.with(l1, |p, now| {
        p.group(g, |x| held.into_iter().flat_map(|(f, m)| x.handle(now, f, m)).collect())
    });
    let t = h.sim.now + h.sim.rng.below(500);
    steps(&mut h, |h| h.sim.now > t);
    // Heal; everything must complete.
    h.sim.side = vec![0; 5];
    h.sim.cut = vec![0; 5];
    h.sim.paused = vec![0; 5];
    stats(&h);
    h.takeover(SEQS[1]);
    for g in 0..G {
        h.reassign(g, true);
    }
    h.drain(h.sim.now + 20_000);
    M::check(&mut h);
    h.sim.trace
}

/// A leader without a quorum gives up (`group::STUCK`): g0's followers go deaf to its leader
/// (maybe after some ops; they still take its Accepts, so entries may be chosen unknown to it)
/// while ops keep coming. Once it abandons at `v`, the oracle (the coordinator) voids
/// `(v, reservation]` on every replica and elects a leader at the next ballot (itself or a
/// follower, which recovers without it). Healed: no acked op is lost, and what committed in the
/// void carries no data.
fn abandoned<M: Gm>(seed: u64) -> u64 {
    const STUCK: u64 = 40 * PERIOD;
    SHORT.set(Some(STUCK));
    let mut h = Harness::<M>::new(seed, G, None);
    h.sim.faults = Faults { drop: 0, dup: 50, max_delay: [20, 200][seed as usize % 2] };
    let l = h.cfg[0].0;
    let (cut, mut end) = (h.sim.now + h.sim.rng.below(1_000), h.sim.now + 20 * STUCK);
    let mut voids = vec![];
    while h.sim.now < end {
        let t = h.sim.now + 1 + h.sim.rng.below(10);
        h.sim.run_until(t);
        h.collect();
        if h.sim.rng.chance(150) && h.w.busy() < 6 {
            let g = h.sim.rng.below(G as u64) as usize;
            h.submit(g);
        }
        if h.sim.now >= cut {
            for f in REPS.into_iter().filter(|&f| f != l) {
                h.sim.cut[f as usize] = 1 << l;
            }
        }
        for (n, g, bal, v) in std::mem::take(&mut h.gave) {
            // As the coordinator: the current leader's, voided up to the last rev issued.
            if (n, bal) != h.cfg[g] {
                continue;
            }
            let mut f = 0;
            for s in SEQS {
                h.sim.with(s, |p, _| {
                    if let Node::Seq { next, .. } = p {
                        f = f.max(*next - 1);
                    }
                    vec![]
                });
            }
            for i in REPS {
                h.sim.with(i, |p, _| {
                    p.group(g, |x| {
                        x.void = (v, f);
                        vec![]
                    })
                });
            }
            h.cfg[g] = (REPS[h.sim.rng.below(3) as usize], bal + 1);
            for i in REPS {
                h.push_cfg(i, g);
            }
            voids.push((g, v, f));
            end = end.min(h.sim.now + h.sim.rng.below(2 * STUCK));
        }
    }
    assert!(!voids.is_empty(), "no leader gave up");
    heal(&mut h);
    SEEN.with_borrow(|s| {
        for &(g, v, f) in &voids {
            let mut void = s.1[g].values().filter(|e| v < e.rev && e.rev <= f);
            assert!(void.all(|e| e.data.is_none()), "g{g}: data in ({v}, {f}]");
        }
    });
    SHORT.set(None);
    h.sim.trace
}

#[derive(Clone, Copy, Debug)]
enum A {
    Sim(Move),
    Submit,
    Read,
    Crash(NodeId),
    Elect(NodeId),
    Tell(NodeId),
    Takeover,
    Snap(NodeId),
}

/// Exhaustive scope (`explore`): group 0 on 3 replicas, booted with a leader at ballot 1;
/// `boot` 1: then two ops committed while a follower was partitioned off; 2: the same with log GC
/// (the follower needs a snapshot); 3: then, the leader partitioned off and untold, a new one at
/// ballot 2 with a promise but no ack from the third replica, and an op of its own. Up to `left`
/// = [ops, reads, crashes, elections, takeovers, duplicates]: ops and reads at the configured
/// leader, a crashed replica restarts at once, an election gives a replica the next ballot (the
/// others learn it only when told; telling a deposed leader is free), a takeover moves the
/// sequencer, a requested snapshot installs; any delivery order and losses, and ticks for `ms`.
/// Every reached world then loses its messages in flight, heals and checks.
fn scope((boot, left, ms): (u8, [u64; 6], u64)) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
    move |path| scope_at(boot, left, ms, path)
}

fn scope_at(boot: u8, mut left: [u64; 6], ms: u64, path: &[u8]) -> (u64, usize) {
    let mut h = Harness::<Kv>::new(0, 1, (boot == 2).then_some(0));
    h.sim.tracing = false;
    OWNER.set(Some(SEQS[0]));
    h.sim.tick_every = 50;
    h.sim.run_until(1_000);
    let (d, n, x) = (h.cfg[0].0, (h.cfg[0].0 + 1) % 3, (h.cfg[0].0 + 2) % 3);
    if boot == 1 || boot == 2 {
        h.sim.side[n as usize] = 1;
        h.submit(0);
        h.submit(0);
        h.sim.run_until(1_000 * boot as u64 + 2_000);
    } else if boot == 3 {
        h.sim.side[d as usize] = 1;
        h.cfg[0] = (n, 2);
        h.push_cfg(n, 0);
        while matches!(h.sim.node(x), Some(Node::Rep(gs, _)) if gs[0].acc.prom < 2) {
            h.sim.run_until(h.sim.now + 1);
        }
        h.sim.cut[n as usize] = 1 << x;
        h.sim.run_until(h.sim.now + 100);
        h.submit(0);
        h.sim.run_until(h.sim.now + 100);
    }
    (h.sim.side, h.sim.cut) = (vec![0; 5], vec![0; 5]);
    h.collect();
    h.sim.lose();
    let until = h.sim.now + ms;
    let acts = |h: &mut Harness<Kv>, l: [u64; 6]| {
        let mut a: Vec<_> = h.sim.moves(until, l[5] > 0).into_iter().map(A::Sim).collect();
        a.extend((l[0] > 0).then_some(A::Submit));
        a.extend((l[1] > 0).then_some(A::Read));
        for i in REPS {
            a.extend((l[2] > 0).then_some(A::Crash(i)));
            a.extend((l[3] > 0).then_some(A::Elect(i)));
            let leads = matches!(h.sim.node(i), Some(Node::Rep(gs, _)) if gs[0].leading());
            a.extend((leads && i != h.cfg[0].0).then_some(A::Tell(i)));
            let snap = h.snaps.contains_key(&(i, 0)) && h.snap(i, 0, true);
            a.extend(snap.then_some(A::Snap(i)));
        }
        a.extend((l[4] > 0).then_some(A::Takeover));
        a
    };
    for &c in path {
        let a = acts(&mut h, left)[c as usize];
        // Deliveries take no time (interleavings merge); a client step is after all before it.
        let t = h.sim.now;
        if !matches!(a, A::Sim(_)) {
            h.sim.now += 2;
        }
        match a {
            A::Sim(m) => {
                h.sim.play(m, until);
                left[5] -= matches!(m, Move::Dup(_)) as u64;
                if !matches!(m, Move::Tick) {
                    h.sim.now = t;
                }
            }
            A::Submit => {
                h.submit(0);
                left[0] -= 1;
            }
            A::Read => {
                h.read(0, h.cfg[0].0);
                left[1] -= 1;
            }
            A::Crash(i) => {
                h.sim.crash(i);
                h.w.fail(i);
                h.snaps.remove(&(i, 0));
                h.sim.restart(i);
                left[2] -= 1;
            }
            A::Elect(i) => {
                h.cfg[0] = (i, h.cfg[0].1 + 1);
                h.push_cfg(i, 0);
                left[3] -= 1;
            }
            A::Tell(i) => h.push_cfg(i, 0),
            A::Takeover => {
                let ep = h.reg.borrow().ep;
                h.takeover(SEQS[(ep - 1) as usize % 2]);
                left[4] -= 1;
            }
            A::Snap(i) => _ = h.snap(i, 0, false),
        }
        h.collect();
    }
    let fp = fingerprint(&(h.sim.fp(), &h.w, &h.snaps, left));
    let n = acts(&mut h, left).len();
    h.sim.lose();
    heal(&mut h);
    (fp, n)
}

/// (boot, [ops, reads, crashes, elections, takeovers, duplicates], ms of ticks); `TENON_MC_FULL`:
/// also the larger scopes.
fn scopes() -> Vec<(u8, [u64; 6], u64)> {
    let mut s = vec![
        (0, [1, 0, 0, 0, 0, 0], 0),
        (0, [0, 0, 0, 1, 0, 0], 0),
        (0, [1, 0, 1, 0, 0, 0], 0),
        (0, [1, 0, 0, 0, 1, 0], 0),
        (0, [0, 0, 0, 0, 0, 0], 300),
        (1, [1, 0, 0, 0, 0, 0], 0),
        (1, [0, 0, 0, 1, 0, 0], 0),
        (1, [0, 0, 0, 0, 0, 0], 300),
        (2, [1, 0, 0, 0, 0, 0], 0),
        (2, [0, 0, 0, 1, 0, 0], 0),
        (3, [1, 0, 0, 0, 0, 0], 0),
        (3, [0, 0, 0, 1, 0, 0], 0),
        (3, [0, 0, 0, 0, 0, 0], 100),
    ];
    if super::full() {
        s.extend([
            (0, [1, 1, 0, 0, 0, 0], 0),
            (0, [1, 0, 0, 0, 0, 1], 0),
            (1, [0, 0, 1, 1, 0, 0], 0),
            (2, [0, 0, 0, 0, 0, 0], 300),
            (3, [1, 0, 0, 0, 0, 0], 60),
        ]);
    }
    s
}

#[test]
fn group_explore() {
    for s in scopes() {
        assert_eq!(explore(scope(s)), None, "scope {s:?}");
    }
}

/// Injected bugs, each caught by some exploration scope.
/// `cargo test --release group_explore_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn group_explore_bugs() {
    let missed = super::mutants(&[1, 2, 3, 8, 10, 11, 17, 18, 55, 57], 0..1, |_| {
        for s in scopes() {
            assert_eq!(explore(scope(s)), None, "scope {s:?}");
        }
    });
    assert!(missed.is_empty(), "not caught: {missed:?}");
}

#[test]
fn group_deposed_dst() {
    let runs = for_seeds(2000, |seed| {
        deposed::<Kv>(seed);
    });
    report(runs);
}

#[test]
fn group_abandoned_dst() {
    for_seeds(1000, |seed| {
        abandoned::<Kv>(seed);
    });
}

/// Injected bug 220 (a recovered log keeps data where it was voided).
#[test]
#[ignore]
fn group_abandoned_bugs() {
    let missed = super::mutants(&[220], 0..1000, abandoned::<Kv>);
    assert!(missed.is_empty(), "not caught: {missed:?}");
}

#[test]
fn group_dst() {
    let runs = for_seeds(6000, |seed| {
        run(seed);
    });
    report(runs);
}

#[test]
fn group_deterministic() {
    assert_eq!(run(11), run(11));
}

/// A grant is only applied to ops queued before its Next was sent (needed for RealTimeOrder).
#[test]
fn grant_only_covers_ops_queued_before_next() {
    let mut g = Group::new(0, vec![0], Acceptor::default(), Kv::default(), 0);
    let mut acts = g.on_config(0, 0, 1);
    let (mut seq, mut accepts) = (None, vec![]);
    let mut split = |acts: Vec<Act<Reply>>, msgs: &mut Vec<Msg>| {
        for a in acts {
            match a {
                Action::Done { result: Out::Seq(r), .. } => seq = Some(r),
                Action::Send { msg, .. } => msgs.push(msg),
                _ => {}
            }
        }
        seq.take()
    };
    let mut now = 0;
    while !g.is_leader() {
        now += 50;
        assert!(now < 1000);
        acts.extend(g.tick(now));
        let mut msgs = vec![];
        let s = split(std::mem::take(&mut acts), &mut msgs);
        for m in msgs {
            acts.extend(g.handle(now, 0, m));
        }
        if let Some(SeqReq::Epoch { bal, req }) = s {
            acts.extend(g.on_epoch(now, bal, req, 1));
        }
    }
    let op = |id| Op { id, k: K::Put(1, id) };
    let Some(SeqReq::Next { bal, req, n: 1 }) = split(g.submit(now, 1, op(1)), &mut accepts) else {
        panic!("no Next")
    };
    split(g.submit(now, 2, op(2)), &mut accepts);
    accepts.clear();
    // An over-sized grant (it would cover op 2, queued after the Next) is rejected.
    split(g.on_grant(now, bal, req, 1, 10, 2), &mut accepts);
    assert!(g.acc.log.is_empty());
    let Some(SeqReq::Next { bal, req, n: 2 }) = split(g.tick(now + 50), &mut accepts) else {
        panic!("no retry Next")
    };
    split(g.on_grant(now + 50, bal, req, 1, 10, 2), &mut accepts);
    assert_eq!(g.acc.log.len(), 2);
}

/// Injected bug 17: a follower drops the last new entry of an Accept but acks it (skips persisting
/// an entry it believes it holds). `cargo test --release dedupe_bug -- --ignored --nocapture`.
#[test]
#[ignore]
fn dedupe_bug() {
    check_mutants(&[17], &[], 2000, run);
}

/// Injected watermark-round bugs 55-57 must be caught by `deposed`;
/// 78 (held cap), 97 (Pong at lbal != bal), 127 (ConfigDone without a wm round) by `run`
/// `cargo test --release wm_round_bugs -- --ignored --nocapture`.
#[test]
#[ignore]
fn wm_round_bugs() {
    let rounds = [55, 56, 57];
    let ordinary = [78, 97, 127];
    let only = super::selected_bug(&[&rounds, &ordinary]);
    if only == 0 || rounds.contains(&only) {
        check_mutants(&rounds, &[], 2000, deposed::<Kv>);
    }
    if only == 0 || ordinary.contains(&only) {
        check_mutants(&ordinary, &[], 2000, run);
    }
}

mod obj_m {
    use super::*;
    use crate::node::machine::{Batch, Item, MOp, ObjMachine, Step, Submit};
    use crate::obj::{self, Ctx, Key};
    use crate::repl::host::{Apply, key};
    use crate::repl::{decode, encode};
    use crate::store::{Lsm, Mutation, SimDisk};
    use serde_json::json;
    use std::sync::Arc;

    fn lsm() -> Rc<RefCell<Lsm>> {
        let o = crate::store::Options::new(obj::merge, obj::filter);
        Rc::new(RefCell::new(Lsm::open(Box::new(SimDisk::new(1)), o).unwrap()))
    }

    /// All rows but the applied marker.
    fn rows(l: &Lsm, g: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut r = l.scan(b"", &[0xff; 8], usize::MAX).unwrap();
        r.retain(|(k, _)| *k != key(b'a', g as u32, &[]));
        r
    }

    /// Slots applied to the LSM (its applied marker).
    fn applied_idx(l: &Lsm, g: usize) -> usize {
        crate::repl::host::stored_applied(l, g as u32).unwrap().map_or(0, |a| a.0)
    }

    thread_local! {
        static OBJ: RefCell<[u64; 4]> = const { RefCell::new([0; 4]) };
    }

    impl Gm for ObjMachine {
        fn mk(g: usize) -> Self {
            ObjMachine::new(lsm(), g as u32, Default::default())
        }
        /// Ops on 6 keys; one in 8 a transaction: a condition, then writes of two other keys.
        fn op(h: &mut Harness<Self>, id: u64) -> MOp {
            let r = &mut h.sim.rng;
            let key = |i: u64| Key {
                tenant: String::new(),
                group: "demo".into(),
                plural: "widgets".into(),
                ns: ["a", "b"][i as usize % 2].into(),
                name: format!("o{}", i / 2),
            };
            let one = |r: &mut crate::repl::Rng, key: Key| {
                let rv = (r.below(3) > 0).then(|| r.below(id + 1).to_string());
                let object = json!({"metadata": {"name": key.name, "labels": {"c": (id % 3).to_string()}},
                    "spec": {"x": id}});
                let op = match r.below(7) {
                    0 => obj::Op::Update { key, object, rv },
                    1 => obj::Op::Update { key, object, rv: None },
                    2 => obj::Op::PatchMerge { key, patch: json!({"spec": {"y": id}}) },
                    3 => obj::Op::Delete { key, uid: None, rv },
                    _ => obj::Op::Create { key, object },
                };
                let ident = crate::api::Identity {
                    user: "admin".into(),
                    groups: vec!["system:masters".into()],
                };
                let ctx = Ctx { ident, ..Ctx::default() };
                Arc::new(Submit { op, ctx, exp: vec![] })
            };
            let i = r.below(6);
            if r.below(8) > 0 {
                return MOp::Op(one(r, key(i)));
            }
            let rv = [0, r.below(id + 1)][r.below(2) as usize];
            let items = vec![
                Item::Cond(key(i).data(), rv),
                Item::Write(one(r, key((i + 1) % 6))),
                Item::Write(one(r, key((i + 2) % 6))),
            ];
            MOp::Txn { step: Step::One, items }
        }
        fn width_of(d: &[u8]) -> u64 {
            decode::<Batch>(d).map_or(1, |b| b.fx.len().max(1) as u64)
        }
        /// As `Host`: try_apply into the LSM with the applied marker, then `committed`. The
        /// applied index never goes back: slots re-emitted after a step-down lowered `emitted`
        /// are in the LSM already (`Host::run_with`/`Slot::apply`).
        fn applied(x: &mut Group<Self>, g: usize, acts: &[Act<Self::Reply>]) {
            let (mut b, mut rev) = (vec![], None);
            let mut ap = applied_idx(&x.machine.lsm.borrow(), g);
            for a in acts {
                if let Action::Done { result: Out::Committed { from, ents, .. }, .. } = a
                    && *from <= ap
                {
                    for (i, e) in ents.iter().enumerate().skip(ap - from) {
                        assert!(x.machine.try_apply(g as u32, e, &mut b));
                        (ap, rev) = (from + i + 1, Some(e.rev));
                    }
                }
            }
            if let Some(rev) = rev {
                let v = encode(&(ap, rev)).to_vec();
                b.push(Mutation::Put(key(b'a', g as u32, &[]), v));
                x.machine.lsm.borrow_mut().write(b).unwrap();
                x.machine.committed(rev);
            }
        }
        /// Each committed effect was evaluated on the committed state (its `old` is the key's
        /// latest committed record), acked writes are durable, and every live replica's
        /// LSM equals a replay of the chosen log prefix it applied (>= emitted).
        fn check(h: &mut Harness<Self>) {
            let mut new = BTreeMap::new();
            for g in 0..G {
                let log = h.w.glog(g);
                let mut cur: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
                for e in &log {
                    let Some(b) = e.data.as_deref().and_then(decode::<Batch>) else {
                        continue;
                    };
                    OBJ.with_borrow_mut(|c| c[3] += (b.fx.len() > 1) as u64);
                    for x in b.fx {
                        let r = obj::decode_record(&x.new).unwrap();
                        assert_eq!(r.rev, x.rev, "g{g}: record rev != effect rev");
                        // An entry's effects are at its revisions (at most two writes).
                        assert!((e.rev..e.rev + 2).contains(&x.rev), "g{g}: rev {}", e.rev);
                        let old = x.old.as_ref().and_then(|o| obj::decode_record(o));
                        assert_eq!(
                            old.map(|o| o.rev),
                            cur.get(&x.key).copied(),
                            "g{g} rev {}: effect not evaluated on the committed state",
                            x.rev
                        );
                        match x.muts.iter().any(|m| m.0 == 1 && m.1[..] == x.key[..]) {
                            true => cur.remove(&x.key),
                            false => cur.insert(x.key.clone(), r.rev),
                        };
                        new.insert(x.rev, x.key);
                        OBJ.with_borrow_mut(|c| c[0] += 1);
                    }
                }
                for i in REPS {
                    let Some(Node::Rep(gs, _)) = h.sim.node(i) else {
                        continue;
                    };
                    let (mut b, l) = (vec![], lsm());
                    // The host's applied index: a step-down may leave `emitted` below it.
                    let n = applied_idx(&gs[g].machine.lsm.borrow(), g);
                    let e = gs[g].emitted();
                    assert!(n >= e, "n{i} g{g}: applied {n} < emitted {e}");
                    for e in &log[..n] {
                        assert!(gs[g].machine.try_apply(g as u32, e, &mut b));
                    }
                    l.borrow_mut().write(b).unwrap();
                    let got = rows(&gs[g].machine.lsm.borrow(), g);
                    assert!(got == rows(&l.borrow(), g), "n{i} g{g}: LSM != replay");
                    OBJ.with_borrow_mut(|c| c[1] += got.len() as u64);
                }
            }
            for (id, o) in &h.w.ops {
                let Some(Ok(Ok(outs))) = &o.res else { continue };
                let ws = match &o.op {
                    MOp::Op(s) => vec![s],
                    MOp::Txn { items, .. } => (items.iter())
                        .filter_map(|i| match i {
                            Item::Write(s) => Some(s),
                            _ => None,
                        })
                        .collect(),
                    MOp::Seal(_) | MOp::Records(..) => vec![],
                };
                assert_eq!(ws.len(), outs.len(), "op {id}: outcomes");
                for (s, out) in ws.into_iter().zip(outs) {
                    let k = s.op.key().data();
                    let rev = out.record.rev;
                    assert!(new.get(&rev) == Some(&k), "Durability: op {id} rev {rev}");
                    OBJ.with_borrow_mut(|c| c[2] += 1);
                }
            }
        }
    }

    #[test]
    fn group_obj_dst() {
        let runs = for_seeds(1000, |seed| {
            run_m::<ObjMachine>(seed);
            deposed::<ObjMachine>(seed);
        });
        let c = OBJ.take();
        eprintln!("effects/compared rows/acked writes/transactions {c:?}");
        if runs >= super::COVERAGE_RUNS {
            assert!(c.iter().all(|&n| n > 0), "vacuous");
        }
    }

    /// Mutants the ObjMachine variant catches.
    /// `cargo test --release group_obj_bugs -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn group_obj_bugs() {
        check_mutants(&[4, 10, 11, 17, 18, 55, 56, 57, 78, 97, 127], &[], 2000, |s| {
            run_m::<ObjMachine>(s);
            deposed::<ObjMachine>(s)
        });
    }
}

mod memloss_dst {
    //! A restarted node must not apply a cluster state older than one it already acted on.
    //! A lagging coordinator answers a restarted node's version-0 heartbeat
    //! with its stale state; one that does not list the node in a group it holds again made the host
    //! delete that replica's data and acceptor (then recreate it empty on the next newer state).
    //! Exhaustive crash-consistency scopes (`lsm_explore`, `memloss_explore`): a power failure at
    //! every disk call, with every outcome, or an EIO at any.

    use crate::repl::BUG;
    use crate::repl::coord::{ClusterState, Epoch, Msg as CMsg};
    use crate::repl::group::Entry;
    use crate::repl::host::{Frame, Host, Meta, data_key, key};
    use crate::repl::{Action, NodeId};
    use crate::sim::check::{K, Kv, Op, state};
    use crate::sim::{explore, fingerprint};
    use crate::store::disk::{DiskOp, Hook, Hooked};
    use crate::store::{Disk, Lsm, Mutation, Options, SimDisk};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};

    fn host(disk: &SimDisk) -> Host<Kv> {
        open(disk).unwrap()
    }

    fn open(disk: &SimDisk) -> std::io::Result<Host<Kv>> {
        open_on(Box::new(disk.clone()), 5, None)
    }

    /// A host whose apply writes nothing, over last-write-wins rows (`mem`: memtable bytes).
    fn open_on(d: Box<dyn Disk>, id: NodeId, mem: Option<usize>) -> std::io::Result<Host<Kv>> {
        let mut o = Options::new(
            |_, b, ops| ops.last().map_or(b.unwrap_or(&[]), |v| v).to_vec(),
            |_, _, _| true,
        );
        o.memtable_bytes = mem.unwrap_or(o.memtable_bytes);
        let lsm = Rc::new(RefCell::new(Lsm::open(d, o).unwrap()));
        // The fixtures' states record nonce 0 (bug 114 rule: only a recorded nonce makes a new replica).
        let mut h = Host::new(id, vec![0], lsm, |_| Kv::default())?;
        h.nonce = 0;
        Ok(h)
    }

    fn cfg(h: &mut Host<Kv>, st: ClusterState) {
        h.handle(0, 0, Frame::Coord(CMsg::State(st))).unwrap();
    }

    /// Node 5 replicates group 0 at v3 (members 5, 6, 7); `rows` written and flushed.
    fn seeded(h: &mut Host<Kv>, rows: Vec<(Vec<u8>, Vec<u8>)>) {
        cfg(h, state(3, vec![5, 6, 7], 3));
        let rows = rows.into_iter().map(|(k, v)| Mutation::Put(k, v)).collect();
        h.lsm.borrow_mut().write(rows).unwrap();
        h.flush().unwrap();
    }

    /// A fake coordinator's reply (epoch 1, contiguous grants from `rev`).
    fn fake_coord(m: CMsg, rev: &mut u64) -> Option<CMsg> {
        Some(match m {
            CMsg::Epoch { req } => CMsg::Ep { req, ep: 1 },
            CMsg::Position { req } => CMsg::Pos { req, ep: 1, rev: *rev },
            CMsg::Next { group, bal, req, n } => {
                *rev += n as u64;
                let (ep, first) = (1, *rev - n as u64 + 1);
                CMsg::Grant { group, bal, req, ep, first, n, cut: [0; 2] }
            }
            _ => None?,
        })
    }

    /// One round on hosts `hs` (node ids 5..): tick and flush each, then deliver messages until
    /// none is left, answering coordinator requests as a fake coordinator (epoch 1, contiguous
    /// grants from `rev`). Group frames go to hosts in `hs` if `pass(sender index, to)`.
    fn pump(
        hs: &mut [Host<Kv>],
        now: u64,
        rev: &mut u64,
        pass: impl Fn(usize, NodeId) -> bool,
    ) -> io::Result<()> {
        let mut acts = vec![];
        for (n, h) in hs.iter_mut().enumerate() {
            h.tick(now)?;
            acts.extend(h.early().into_iter().map(|a| (n, a)));
            acts.extend(h.flush()?.into_iter().map(|a| (n, a)));
        }
        while let Some((n, a)) = acts.pop() {
            let Action::Send { to, msg } = a else {
                continue;
            };
            let (dst, from, m) = match msg {
                Frame::Group(..) if (5..5 + hs.len() as NodeId).contains(&to) && pass(n, to) => {
                    (to as usize - 5, 5 + n as NodeId, msg)
                }
                Frame::Coord(c) => match fake_coord(c, rev) {
                    Some(m) => (n, 0, Frame::Coord(m)),
                    None => continue,
                },
                _ => continue,
            };
            hs[dst].handle(now, from, m)?;
            acts.extend(hs[dst].early().into_iter().map(|a| (dst, a)));
            acts.extend(hs[dst].flush()?.into_iter().map(|a| (dst, a)));
        }
        Ok(())
    }

    /// a short acceptor meta or a log entry with a bad flag byte fails
    /// recovery instead of decoding as an empty acceptor or a blank entry.
    #[test]
    fn corrupt_meta_or_entry_fails_stop() {
        let meta = crate::repl::encode(&Meta { len: 1, ..Meta::default() }).to_vec();
        let bad_entry = [1, 2].to_vec(); // rev 1, invalid data tag
        for kvs in [
            vec![(key(b'm', 0, &[]), meta[..meta.len() - 1].to_vec())],
            vec![(key(b'm', 0, &[]), meta.clone()), (key(b'l', 0, &0u64.to_be_bytes()), bad_entry)],
        ] {
            let disk = SimDisk::new(1);
            let h = host(&disk);
            let (log, ms): (Vec<_>, Vec<_>) = kvs.into_iter().partition(|(k, _)| k[0] == b'l');
            let ms = ms.into_iter().map(|(k, v)| Mutation::Put(k, v)).collect();
            h.lsm.borrow_mut().write_split(ms, &log, vec![]).unwrap();
            h.lsm.borrow_mut().sync().unwrap();
            drop(h);
            assert!(open(&disk).is_err());
        }
    }

    /// Node 5 holds group 0 at v3 (re-added after v2 moved it away), crashes, and first hears v2.
    fn run() -> bool {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        let k = data_key(0, b"x");
        // The replica's data and (empty) acceptor meta, as a snapshot install leaves them.
        let m = crate::repl::encode(&Meta::default()).to_vec();
        seeded(&mut h, vec![(key(b'm', 0, &[]), m), (k.clone(), b"1".to_vec())]);
        h.lsm.borrow_mut().sync().unwrap();
        drop(h);
        disk.crash();
        let mut h = host(&disk);
        cfg(&mut h, state(2, vec![8, 6, 7], 2));
        h.flush().unwrap(); // removed replicas' keys are deleted at the flush
        cfg(&mut h, state(3, vec![5, 6, 7], 3));
        h.flush().unwrap();
        h.lsm.borrow().get(&k).unwrap().is_some()
    }

    #[test]
    fn stale_state_after_restart_keeps_replica() {
        assert!(run(), "replica data deleted by a stale state");
        BUG.set(30);
        let caught = !run();
        BUG.set(0);
        assert!(caught, "bug 30 (no durable state-version floor) not caught");
    }

    /// Reservation-only versions after a durable re-add do not write floors or lower the recovered
    /// fence: a lagging pre-re-add State is still rejected, and rows/acceptors survive. This extends
    /// the mutant-30 scenario with idle churn instead of replacing its pinned catch above.
    #[test]
    fn reservation_churn_after_restart_keeps_fence() {
        let disk = SimDisk::new(37);
        let mut h = host(&disk);
        let k = data_key(0, b"x");
        let meta = crate::repl::encode(&Meta { prom: 9, lbal: 3, ..Meta::default() }).to_vec();
        seeded(&mut h, vec![(key(b'm', 0, &[]), meta), (k.clone(), b"1".to_vec())]);
        let synced = h.lsm.borrow().wal_bytes;
        for v in 4..=12 {
            let mut st = state(v, vec![5, 6, 7], 3);
            st.seq.res = v * 100;
            cfg(&mut h, st);
        }
        assert_eq!(h.state.as_ref().unwrap().version, 12);
        assert_eq!(h.lsm.borrow().wal_bytes, synced, "idle churn wrote a floor");

        drop(h);
        disk.crash();
        let mut h = host(&disk);
        cfg(&mut h, state(2, vec![8, 6, 7], 2));
        h.flush().unwrap();
        assert!(h.state.is_none(), "stale state accepted after idle churn");
        assert!(h.group(0).is_none(), "stale state processed replicas");
        assert_eq!(h.lsm.borrow().get(&k).unwrap(), Some(b"1".to_vec()));

        cfg(&mut h, state(3, vec![5, 6, 7], 3));
        h.flush().unwrap();
        assert_eq!(h.state.as_ref().unwrap().version, 3);
        assert_eq!(h.group(0).unwrap().acc.prom, 9, "promise lost");
        assert_eq!(h.lsm.borrow().get(&k).unwrap(), Some(b"1".to_vec()));
    }

    /// group 0 removed from node 5 and re-added (joining)
    /// within one loop iteration (no flush between). The deferred drop must not leave the old
    /// replica's applied index, Seal row or snapshot progress behind: after a crash before the join
    /// snapshot installs, the replica must not claim the old applied index.
    #[test]
    fn readd_before_flush_drops_old_state() {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        let (a, e) = (key(b'a', 0, &[]), key(b'e', 0, &[]));
        let applied = crate::repl::encode(&(500usize, 9u64)).to_vec();
        seeded(&mut h, vec![(a, applied), (e.clone(), b"sealed".to_vec())]);
        h.lsm.borrow_mut().sync().unwrap();
        cfg(&mut h, state(4, vec![8, 6, 7], 4));
        let mut back = state(5, vec![5, 6, 7], 5);
        back.groups[0].new = vec![5];
        cfg(&mut h, back);
        h.flush().unwrap();
        h.lsm.borrow_mut().sync().unwrap();
        drop(h);
        disk.crash();
        let h = host(&disk);
        let l = h.lsm.borrow();
        assert_eq!(
            crate::repl::host::stored_applied(&l, 0).unwrap(),
            None,
            "old applied index kept"
        );
        assert_eq!(l.get(&e).unwrap(), None, "old Seal row kept");
    }

    /// gap B: removed, then re-added before the deferred drop ran. The fresh
    /// replica (applied 0) must not keep the old one's data rows: it starts from a snapshot (whose
    /// chunks delete owned rows not in them). The coordinator lists a re-add in `new` until the
    /// node applied a State listing it, so the first State with the re-add lists it: a host
    /// rule for an unlisted re-add (old mutant 72, `back`) was redundant.
    #[test]
    fn readd_snapshots() {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        seeded(&mut h, vec![(data_key(0, b"stale"), b"x".to_vec())]);
        cfg(&mut h, state(4, vec![8, 6, 7], 4));
        let mut back = state(5, vec![5, 6, 7], 5);
        back.groups[0].new = vec![5];
        cfg(&mut h, back);
        h.flush().unwrap();
        let l = h.lsm.borrow();
        assert!(l.get(&key(b's', 0, &[])).unwrap().is_some(), "fresh re-add without a snapshot");
    }

    /// a one-member group's leader bounds log GC only by its own durable applied index
    /// (`dapplied`, set when a flush installs). Its applies are unlogged: GC above them (injected
    /// bug 16) leaves a restart with applied < gc and nobody to send a snapshot.
    fn single_member_gc(bug: bool) -> bool {
        let disk = SimDisk::new(3);
        let mut h = [host(&disk)];
        let mut st = state(3, vec![5, 6, 7], 3);
        (st.groups[0].members, st.groups[0].leader) = (vec![5], 5);
        cfg(&mut h[0], st);
        BUG.set(if bug { 16 } else { 0 });
        let mut rev = 0;
        for id in 1..=400 {
            let now = id * crate::repl::group::PERIOD / 2;
            h[0].submit(now, 0, id, put(1, id)).unwrap();
            pump(&mut h, now, &mut rev, |_, _| true).unwrap();
        }
        let [h] = h;
        BUG.set(0);
        let gc = stored_meta(&h.lsm.borrow(), 0).unwrap().gc;
        assert!(gc > 0 || !bug, "no log GC happened");
        drop(h);
        disk.crash();
        let h = host(&disk);
        let applied =
            crate::repl::host::stored_applied(&h.lsm.borrow(), 0).unwrap().map_or(0, |a| a.0);
        let gc = stored_meta(&h.lsm.borrow(), 0).unwrap().gc;
        applied >= gc
    }

    #[test]
    fn single_member_gc_bounded_by_durable_applied() {
        assert!(single_member_gc(false));
        assert!(!single_member_gc(true), "bug 16 not caught");
    }

    fn put(k: u8, id: u64) -> Op {
        Op { id, k: K::Put(k, id) }
    }

    /// Group g's stored `Meta` (None if absent or corrupt).
    fn stored_meta(l: &Lsm, g: u32) -> Option<Meta> {
        crate::repl::decode(&l.get(&key(b'm', g, &[])).ok()??)
    }

    /// Fails every sync after the next `left` ones: a crash then keeps a random prefix of the
    /// unsynced writes.
    fn cut_disk(sim: SimDisk, left: Arc<AtomicUsize>) -> Hooked<impl Hook> {
        Hooked::new(sim, move |op, _| {
            if op != DiskOp::Sync {
                return Ok(());
            }
            match left.load(Relaxed) {
                0 => Err(io::Error::other("cut")),
                l => {
                    left.store(l - 1, Relaxed);
                    Ok(())
                }
            }
        })
    }

    /// A crash interrupts the paged drop of removed group 0 (rows
    /// partly deleted, its `m` key still there), then node 5 is re-added. The reloaded slot must
    /// not claim its old applied index: it waits for a snapshot (bug 74: it does not).
    /// Returns whether some cut point leaves rows missing without a pending snapshot.
    fn interrupted_drop(bug: bool) -> bool {
        (0..64u64).any(|cut| {
            let disk = SimDisk::new(cut.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let left = std::sync::Arc::new(AtomicUsize::new(usize::MAX));
            let mut h = open_on(Box::new(cut_disk(disk.clone(), left.clone())), 5, None).unwrap();
            let mut b: Vec<_> =
                (0..5000u32).map(|i| (data_key(0, &i.to_be_bytes()), b"x".to_vec())).collect();
            b.push((key(b'a', 0, &[]), crate::repl::encode(&(500usize, 9u64)).to_vec()));
            seeded(&mut h, b);
            cfg(&mut h, state(4, vec![8, 6, 7], 4));
            // The drop deletes a page per sync: a crash after the first few syncs.
            left.store((cut % 8) as usize, Relaxed);
            BUG.set(if bug { 74 } else { 0 });
            let r = (0..3).try_for_each(|_| h.flush().map(drop));
            BUG.set(0);
            drop(h);
            disk.crash();
            let mut h = host(&disk);
            let mut back = state(5, vec![5, 6, 7], 5);
            back.groups[0].new = vec![5];
            cfg(&mut h, back);
            h.flush().unwrap();
            let l = h.lsm.borrow();
            let rows =
                (0..5000u32).filter(|i| l.get(&data_key(0, &i.to_be_bytes())).unwrap().is_some());
            let snap = l.get(&key(b's', 0, &[])).unwrap().is_some();
            let n = rows.count();
            r.is_err() && n < 5000 && !snap
        })
    }

    #[test]
    fn interrupted_drop_snapshots() {
        assert!(!interrupted_drop(false), "re-add after an interrupted drop without a snapshot");
        assert!(interrupted_drop(true), "bug 74 not caught");
    }

    /// (seed 1743): node 5 was added to group 0 and removed again while
    /// down; it first hears a state listing it only in `prev`. Its new (empty) replica must wait for
    /// a snapshot, not serve its empty rows as a snapshot source (bug 75). With `split`, group 1 is
    /// split off group 0 (a move in progress) and listed the same way: the sibling slot created just
    /// before it is a joiner without rows, so it must snapshot too (bug 126).
    fn prev_only(bug: u8, split: bool) -> bool {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        let mut st = state(5, vec![6, 7, 8], 5);
        st.groups[0].prev = vec![5, 6, 7];
        if split {
            st.groups.push(st.groups[0].clone());
            st.topo = split_topo(true);
        }
        BUG.set(bug);
        cfg(&mut h, st);
        BUG.set(0);
        h.flush().unwrap();
        let l = h.lsm.borrow();
        (0..1 + split as u32).all(|g| l.get(&key(b's', g, &[])).unwrap().is_some())
    }

    /// Group 1 owns the upper half of the hash space; `moving`: split off group 0 (epochs 0, 1).
    fn split_topo(moving: bool) -> Vec<Epoch> {
        let (old, new) = (vec![(0, 0)], vec![(0, 0), (1 << 63, 1)]);
        let mut t = vec![Epoch { e: 0, ranges: old }, Epoch { e: 1, ranges: new }];
        if !moving {
            t.remove(0);
        }
        t
    }

    #[test]
    fn prev_only_replica_snapshots() {
        assert!(prev_only(0, false), "prev-only fresh replica without a snapshot");
        assert!(!prev_only(75, false), "bug 75 not caught");
        assert!(prev_only(0, true), "prev-only split sibling without a snapshot");
        assert!(!prev_only(126, true), "bug 126 not caught");
    }

    /// (obj_dst_repartition_turnover seed 139188): node 5 replicates group 0 (rows installed); it was
    /// added to group 1 (same home, its own range) and replaced while away, and first hears a state
    /// listing it only in group 1's `prev`. Group 0's rows are not group 1's (a snapshot copies only
    /// the source group's rows): unless group 0 is group 1's old owner in the move in progress, the
    /// new replica must snapshot, not serve an empty snapshot that drops group 1's objects (bug 135).
    fn prev_only_beside(bug: u8, moving: bool) -> bool {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        seeded(&mut h, vec![]);
        let mut st = state(5, vec![5, 6, 7], 5);
        let mut g1 = st.groups[0].clone();
        (g1.members, g1.prev) = (vec![6, 7, 8], vec![5, 6, 7]);
        st.groups.push(g1);
        st.topo = split_topo(moving);
        BUG.set(bug);
        cfg(&mut h, st);
        BUG.set(0);
        h.flush().unwrap();
        let l = h.lsm.borrow();
        assert!(l.get(&key(b's', 0, &[])).unwrap().is_none(), "g0 snapshots");
        l.get(&key(b's', 1, &[])).unwrap().is_some()
    }

    #[test]
    fn prev_only_beside_installed_sibling_snapshots() {
        assert!(
            prev_only_beside(0, false),
            "prev-only replica beside an unrelated sibling without a snapshot"
        );
        assert!(!prev_only_beside(135, false), "bug 135 not caught");
        // Split off a local replica (move in progress): its rows are the new group's.
        assert!(!prev_only_beside(0, true), "split child of a local replica snapshots");
    }

    /// A partially copied WAL still belongs to the held group: node 5's first state lists it
    /// as a joiner (`new`) and already as leader, `prev` empty: `src` is itself, so `join` is false
    /// and the empty replica leads (and serves snapshots) with no snapshot pending.
    fn joiner_leader(bug: bool) -> bool {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        let mut st = state(5, vec![6, 5, 7], 5);
        st.groups[0].new = vec![5];
        assert_eq!(st.groups[0].leader, 5);
        BUG.set(if bug { 80 } else { 0 });
        cfg(&mut h, st);
        BUG.set(0);
        h.flush().unwrap();
        h.lsm.borrow().get(&key(b's', 0, &[])).unwrap().is_some()
    }

    #[test]
    fn joiner_leader_snapshots() {
        assert!(joiner_leader(false), "joiner made leader holds no data and waits for no snapshot");
        assert!(!joiner_leader(true), "bug 80 not caught");
    }

    /// Rule 7 (bug 27): while group 0 is one of a live move's `(old, new)` pairs, it serves no
    /// snapshot (the receiver's rows are mixed until prune). Without the rule it sends a chunk.
    fn snap_while_moving(bug: bool) -> bool {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        let mut st = state(3, vec![5, 6, 7], 3);
        st.topo = vec![
            Epoch { e: 0, ranges: vec![(0, 0)] },
            Epoch { e: 1, ranges: vec![(0, 0), (1 << 63, 2)] },
        ];
        // The moving groups are computed when the state is applied.
        BUG.set(if bug { 27 } else { 0 });
        cfg(&mut h, st);
        let m = crate::repl::group::Msg::SnapReq { idx: 0, after: vec![] };
        h.handle(0, 6, Frame::Group(0, m)).unwrap();
        let acts = h.flush().unwrap();
        BUG.set(0);
        acts.iter().any(|a| {
            matches!(
                a,
                Action::Send {
                    msg: Frame::Group(0, crate::repl::group::Msg::SnapChunk { .. }),
                    ..
                }
            )
        })
    }

    #[test]
    fn no_snapshot_while_group_moving() {
        assert!(!snap_while_moving(false), "snapshot served during a move");
        assert!(snap_while_moving(true), "bug 27 not caught");
    }

    /// Rule 4 (bug 42): a fresh replica listed in `new` pulls a snapshot from the leader instead
    /// of starting empty (`s g` records the pending snapshot).
    fn joiner_snapshots(bug: bool) -> bool {
        let disk = SimDisk::new(1);
        let mut h = host(&disk);
        let mut st = state(3, vec![5, 6, 7], 3);
        st.groups[0].new = vec![5];
        BUG.set(if bug { 42 } else { 0 });
        cfg(&mut h, st);
        BUG.set(0);
        h.flush().unwrap();
        h.lsm.borrow().get(&key(b's', 0, &[])).unwrap().is_some()
    }

    #[test]
    fn joiner_requests_snapshot() {
        assert!(joiner_snapshots(false), "fresh joiner started empty");
        assert!(!joiner_snapshots(true), "bug 42 not caught");
    }

    /// log GC of a group stops at `dapplied`, which only a
    /// memtable freeze (or a barrier) advances. Entries whose apply writes few memtable bytes (a
    /// delete carries the whole old object in its Effect, writes only keys) grow the log past
    /// `Host::full`'s cap with the memtable far from full: no freeze, no GC, and the group refuses
    /// client ops (429) for good on an otherwise idle node. Here: apply writes nothing (only `a g`
    /// once per apply batch), batches of 200 ops.
    #[test]
    fn full_log_recovers_without_memtable_freeze() {
        let mut h = [open_on(Box::new(SimDisk::new(3)), 5, Some(64 << 10)).unwrap()];
        let h0 = &mut h[0];
        h0.max_lag = 1 << 10;
        let mut st = state(3, vec![5, 6, 7], 3);
        (st.groups[0].members, st.groups[0].leader) = (vec![5], 5);
        cfg(h0, st);
        let (mut rev, mut id, mut was_full) = (0, 0, false);
        for i in 0..400 {
            let now = (i + 1) * crate::repl::group::PERIOD;
            // 40 batches of 200 ops (~260 KiB of log, cap ~132 KiB), then idle.
            for _ in 0..if i < 40 { 200 } else { 0 } {
                id += 1;
                h[0].submit(now, 0, id, put(1, id)).unwrap();
            }
            pump(&mut h, now, &mut rev, |_, _| true).unwrap();
            was_full |= h[0].full(0);
        }
        let [h] = h;
        let g = h.group(0).unwrap();
        let (gc, len) = (g.acc.log.gc, g.acc.log.len());
        assert!(!h.full(0), "idle group still refuses ops: log gc {gc} len {len} full {was_full}");
    }

    /// A snapshot install is durable only at the next sync,
    /// so `dapplied` (log GC, early Accept gc) must not count it before. Bug 76: at once.
    fn install_da(bug: bool, seed: u64) -> bool {
        let disk = SimDisk::new(seed);
        let mut h = host(&disk);
        let mut st = state(3, vec![6, 7, 5], 3);
        st.groups[0].new = vec![5];
        cfg(&mut h, st);
        h.flush().unwrap();
        let rec = h.lsm.borrow().get(&key(b's', 0, &[])).unwrap().unwrap();
        let (src, ..): (NodeId, usize, serde_bytes::ByteBuf, u64) =
            crate::repl::decode(&rec).unwrap();
        let kv = |x: &[u8]| serde_bytes::ByteBuf::from(x.to_vec());
        let m = crate::repl::group::Msg::SnapChunk {
            idx: 9,
            rev: 9,
            after: vec![],
            kvs: vec![(kv(b"k"), kv(b"v"))],
            last: true,
            hz: 0,
            e: 0,
            end: vec![],
        };
        BUG.set(if bug { 76 } else { 0 });
        h.handle(1, src, Frame::Group(0, m)).unwrap();
        BUG.set(0);
        let installed = crate::repl::host::stored_applied(&h.lsm.borrow(), 0).unwrap();
        assert_eq!(installed, Some((9, 9)), "not installed");
        let da = h.dapplied(0);
        drop(h);
        disk.crash();
        let h = host(&disk);
        da <= crate::repl::host::stored_applied(&h.lsm.borrow(), 0).unwrap().map_or(0, |a| a.0)
    }

    #[test]
    fn install_dapplied_durable() {
        assert!((0..20).all(|s| install_da(false, s)));
        assert!((0..20).any(|s| !install_da(true, s)), "bug 76 not caught");
    }

    #[derive(Debug, Default)]
    struct WalCost {
        files: usize,
        retained: u64,
        written: u64,
        freezes: u64,
    }

    /// Group 1 loses both peers and writes for `g1` rounds without advancing GC,
    /// while single-member group 0 keeps writing. Optionally crash node 5 after round `crash`
    /// and check every synced slot of both groups survives. Crash on the last round for
    /// replay alone, or before the midpoint to measure the second half after recovery.
    fn held_run(bug: bool, rounds: usize, g1: usize, crash: Option<usize>) -> WalCost {
        // 32 KiB: log puts freeze at half a memtable, so this keeps ~16 KiB WALs.
        let mk = |d: &SimDisk, id| open_on(Box::new(d.clone()), id, Some(32 << 10)).unwrap();
        let disk = SimDisk::new(5);
        let mut hs = vec![mk(&disk, 5), mk(&SimDisk::new(6), 6), mk(&SimDisk::new(7), 7)];
        let mut st = state(3, vec![5, 6, 7], 3);
        st.groups.push(st.groups[0].clone());
        (st.groups[0].members, st.groups[0].leader) = (vec![5], 5);
        st.groups[1].leader = 5;
        for h in &mut hs {
            cfg(h, st.clone());
        }
        BUG.set(if bug { 111 } else { 0 });
        let (mut rev, mut id, mut cost) = (0, 0, WalCost::default());
        let (mut wb, mut fz) = (0, 0);
        for i in 0..rounds {
            if i == rounds / 2 {
                let l = hs[0].lsm.borrow();
                (wb, fz) = (l.wal_bytes, l.freezes);
            }
            let now = (i as u64 + 1) * crate::repl::group::PERIOD;
            for (g, n) in [(0, 100), (1, if i < g1 { 20 } else { 0 })] {
                for _ in 0..n {
                    id += 1;
                    hs[0].submit(now, g, id, put(g as u8, id)).unwrap();
                }
            }
            // After round 10, group 1's peers are unreachable.
            pump(&mut hs, now, &mut rev, |n, to| i < 10 || (n == 0 && to == 5)).unwrap();
            if i >= rounds / 2 && crash.is_none_or(|c| c < i) {
                let names = disk.list().unwrap();
                let wals = names.iter().filter(|n| n.starts_with("wal."));
                cost.files = cost.files.max(wals.clone().count());
                cost.retained = cost.retained.max(wals.map(|n| disk.size(n).unwrap()).sum());
            }
            if crash == Some(i) {
                let logs = |h: &Host<Kv>| {
                    [0, 1].map(|g| {
                        let a = &h.group(g).unwrap().acc;
                        let hi = h.group(g).unwrap().synced.min(a.log.len());
                        (a.log.gc..hi).map(|s| (s, a.log[s].clone())).collect::<Vec<_>>()
                    })
                };
                let before = logs(&hs[0]);
                BUG.set(0);
                let h = hs.remove(0);
                drop(h);
                disk.crash();
                let mut h = mk(&disk, 5);
                if i + 1 < rounds {
                    assert!(i < rounds / 2);
                    // Restart the writer at a fresh ballot; group 1 stays isolated.
                    st.version += 1;
                    st.groups[0].bal += 1;
                }
                cfg(&mut h, st.clone());
                for (g, b) in before.iter().enumerate() {
                    let a = &h.group(g as u32).unwrap().acc.log;
                    for (s, e) in b {
                        let got = (*s >= a.gc && *s < a.len()).then(|| &a[*s]);
                        assert_eq!(
                            got,
                            Some(e),
                            "group {g} slot {s} lost (gc {} len {})",
                            a.gc,
                            a.len()
                        );
                    }
                }
                if i + 1 == rounds {
                    return cost;
                }
                hs.insert(0, h);
            }
        }
        BUG.set(0);
        let g = hs[0].group(1).unwrap();
        let held = g.acc.log.len() - g.acc.log.gc;
        assert!(held > 300, "group 1 not held: {held}");
        assert!(hs[0].lsm.borrow().freezes > 50, "too few freezes");
        let l = hs[0].lsm.borrow();
        cost.written = l.wal_bytes - wb;
        cost.freezes = l.freezes - fz;
        cost
    }

    /// crash node 5 at many points while group 1 is held and partially copied.
    #[test]
    fn held_group_crash_keeps_log() {
        for c in (150..400).step_by(7) {
            held_run(false, c + 1, 400, Some(c));
        }
    }

    /// Count every synced byte, including copies drained by a freeze and the seals.
    /// Moving existing slots must not force unrelated memtable flushes.
    #[test]
    fn held_group_copy_cost() {
        for g1 in [400, 100] {
            let fixed = held_run(false, 400, g1, None);
            let old = held_run(true, 400, g1, None);
            eprintln!("g1 {g1}: fixed {fixed:?} old {old:?}");
            assert!(fixed.written <= 2 * old.written);
            assert_eq!(fixed.freezes, old.freezes);
        }
    }

    #[test]
    fn held_group_bounds_wals() {
        let fixed = held_run(false, 400, 400, None);
        let bug = held_run(true, 400, 400, None);
        assert!(fixed.files <= 32 && bug.files > 2 * fixed.files, "fixed {fixed:?} bug {bug:?}");
        let paused = held_run(false, 1200, 400, None);
        let recovered = held_run(false, 1200, 400, Some(399));
        eprintln!("growing {fixed:?}, paused {paused:?}, recovered {recovered:?}");
        // 32 files at three half-memtables each, allowing for framing and
        // the copied slots in addition to the fresh log that triggers rotation.
        for run in [fixed, paused, recovered] {
            assert!((1..=32).contains(&run.files) && run.retained <= 32 * (48 << 10), "{run:?}");
        }
    }

    /// Exhaustive exploration state shared by a scope and its disk (`Faulty`): the choice path, the
    /// fingerprint of the choices since the last power failure, the first choice past the path's
    /// end (the reached world's), faults left ([crashes, EIOs]), the fault since the last power
    /// failure (`Some(true)`: a crash, every later call fails; `Some(false)`: an EIO), and the reads.
    #[derive(Default)]
    struct Ch {
        path: Vec<u8>,
        at: usize,
        fp: u64,
        stop: Option<(u64, usize)>,
        left: [u64; 2],
        fault: Option<bool>,
        reads: usize,
    }

    impl Ch {
        /// The next choice in 0..n: the path's next byte, or past its end 0 (once the world there
        /// and its n choices are recorded).
        fn pick(&mut self, n: usize) -> usize {
            if n < 2 {
                return 0;
            }
            // A torn write can have more cut points than fit in one path
            // byte. Branch on the block first, then its exact byte offset.
            if n > 256 {
                let base = self.pick(n.div_ceil(256)) * 256;
                return base + self.pick((n - base).min(256));
            }
            let c = self.path.get(self.at).map_or(0, |&c| c as usize);
            if self.at >= self.path.len() {
                self.stop.get_or_insert((self.fp, n));
            }
            (self.at, self.fp) = (self.at + 1, fingerprint(&(self.fp, c)));
            c
        }
    }

    /// A SimDisk whose every mutating call, while faults are left, is a choice: go on, crash (it and
    /// every later call fail), or fail with EIO (fsyncgate: a failed sync drops unsynced data).
    struct Faulty(SimDisk, Arc<Mutex<Ch>>);

    impl Faulty {
        fn at<R>(&self, f: impl FnOnce(&SimDisk) -> io::Result<R>) -> io::Result<R> {
            let mut c = self.1.lock().unwrap();
            if c.fault == Some(true) {
                return Err(io::Error::other("crashed"));
            }
            let n = 1 + c.left.iter().filter(|&&l| l > 0).count();
            match c.pick(n) {
                0 => f(&self.0),
                1 if c.left[0] > 0 => {
                    (c.left[0], c.fault) = (c.left[0] - 1, Some(true));
                    Err(io::Error::other("crash"))
                }
                _ => {
                    (c.left[1], c.fault) = (c.left[1] - 1, Some(false));
                    self.0.fail(1000, true);
                    let r = f(&self.0);
                    self.0.fail(0, false);
                    r
                }
            }
        }
    }

    impl Disk for Faulty {
        fn create(&self, n: &str) -> io::Result<()> {
            self.at(|d| d.create(n))
        }
        fn read_at(&self, n: &str, off: u64, len: usize) -> io::Result<Vec<u8>> {
            self.1.lock().unwrap().reads += 1;
            self.0.read_at(n, off, len)
        }
        fn size(&self, n: &str) -> io::Result<u64> {
            self.0.size(n)
        }
        fn write_at(&self, n: &str, off: u64, data: &[u8]) -> io::Result<()> {
            self.at(|d| d.write_at(n, off, data))
        }
        fn truncate(&self, n: &str, len: u64) -> io::Result<()> {
            self.at(|d| d.truncate(n, len))
        }
        fn sync(&self, n: &str) -> io::Result<()> {
            self.at(|d| d.sync(n))
        }
        fn rename(&self, a: &str, b: &str) -> io::Result<()> {
            self.at(|d| d.rename(a, b))
        }
        fn remove(&self, n: &str) -> io::Result<()> {
            self.at(|d| d.remove(n))
        }
        fn list(&self) -> io::Result<Vec<String>> {
            self.0.list()
        }
        fn sync_dir(&self) -> io::Result<()> {
            self.at(|d| d.sync_dir())
        }
    }

    /// Whether `r` failed: only after a fault (then the process fail-stops).
    fn failed<T>(ch: &Mutex<Ch>, r: &io::Result<T>) -> bool {
        let e = r.as_ref().err();
        let fault = ch.lock().unwrap().fault;
        assert!(e.is_none() || fault.is_some(), "an error without a fault: {e:?}");
        e.is_some()
    }

    /// A power failure, every outcome a choice; the world after it is the disk and `w`.
    fn power(sim: &SimDisk, ch: &Mutex<Ch>, w: impl std::fmt::Debug) {
        let mut c = ch.lock().unwrap();
        sim.crash_with(&mut |n| Some(c.pick(n)));
        (c.fault, c.fp) = (None, fingerprint(&(sim, w, c.left)));
    }

    type Map = BTreeMap<Vec<u8>, Vec<u8>>;

    /// Tiny memtable and SSTs (flushes, L0 merges, WAL rotation within a few writes); operands
    /// concatenate.
    fn lsm_opts() -> Options {
        let mut o =
            Options::new(|_, b, ops| [b.unwrap_or(&[]), &ops.concat()].concat(), |_, _, _| true);
        (o.memtable_bytes, o.sst_bytes, o.block_bytes, o.l0_files, o.cache_bytes) =
            (64, 128, 64, 2, 256);
        o
    }

    fn all(l: &Lsm) -> Map {
        l.scan(b"", b"\xff", usize::MAX).unwrap().into_iter().collect()
    }

    /// Power failure and recovery, again while a crash hits it. The store holds a version from the
    /// last acked one (`vs[durable]`) on, and its first `maintain` rotates a recovered WAL of half a
    /// memtable (bug 128: a node killed before every freeze never rotates it).
    fn reopen(
        sim: &SimDisk,
        ch: &Arc<Mutex<Ch>>,
        vs: &mut Vec<Map>,
        durable: &mut usize,
        i: usize,
    ) -> Lsm {
        loop {
            power(sim, ch, (&vs[*durable..], i));
            let r = Lsm::open(Box::new(Faulty(sim.clone(), ch.clone())), lsm_opts());
            if failed(ch, &r) {
                continue;
            }
            let mut l = r.unwrap();
            let got = all(&l);
            assert!(vs[*durable..].contains(&got), "lost an acked write: {got:?}");
            let wal = sim.size(&format!("wal.{}", l.cur_wal())).unwrap();
            if failed(ch, &l.maintain()) {
                continue;
            }
            let ok = wal < 32 || l.freezes > 0 || l.level_files()[0] >= 4;
            assert!(ok, "a recovered WAL of {wal} B not rotated");
            (*vs, *durable) = (vec![got], 0);
            return l;
        }
    }

    /// Exhaustive storage scope: writes 0..n (a put, merge operand or delete of one of 3 keys) with
    /// a sync after every other one and `maintain` after each, up to `left` = [crashes, EIOs] at any
    /// disk call (recovery's included), every power failure outcome. A failed call fail-stops (power
    /// failure). Then faults stop: the store keeps working, `maintain` goes idle (bug 99: a stale
    /// check repeats forever), and a restart keeps every acked write (bug 130: a failed WAL fsync
    /// acked).
    fn lsm_scope((left, n): ([u64; 2], usize)) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
        move |path| {
            let sim = SimDisk::new(1);
            let ch = Arc::new(Mutex::new(Ch { path: path.to_vec(), left, ..Ch::default() }));
            let (mut vs, mut durable) = (vec![Map::new()], 0);
            let mut l = reopen(&sim, &ch, &mut vs, &mut durable, 0);
            for i in 0..n {
                let k = vec![b'a' + (i % 3) as u8];
                let m = match i % 4 {
                    1 => Mutation::Merge(k, vec![i as u8]),
                    3 => Mutation::Delete(k),
                    _ => Mutation::Put(k, vec![i as u8]),
                };
                let mut v = vs.last().unwrap().clone();
                match m.clone() {
                    Mutation::Put(k, x) => _ = v.insert(k, x),
                    Mutation::Merge(k, x) => v.entry(k).or_default().extend(x),
                    Mutation::Delete(k) => _ = v.remove(&k),
                }
                l.write(vec![m]).unwrap();
                vs.push(v);
                let r = match i % 2 {
                    1 => l.sync().map(|_| durable = vs.len() - 1),
                    _ => Ok(()),
                };
                if failed(&ch, &r.and_then(|_| l.maintain())) {
                    drop(l);
                    l = reopen(&sim, &ch, &mut vs, &mut durable, i + 1);
                }
            }
            // A world with choices left is checked by the runs below it (choosing 0 from here on).
            if let Some(s) = ch.lock().unwrap().stop {
                return s;
            }
            // Faults stop. The store keeps working: a run of 6 keys, then flushes of one key (small
            // runs merge, the big one ages until a stale check), each time until idle.
            ch.lock().unwrap().left = [0, 0];
            let mut v = vs.pop().unwrap();
            assert_eq!(all(&l), v);
            for t in 0..16 {
                let b: Vec<_> = (0..6).map(|j| (vec![b'z', j * (t == 0) as u8], vec![t])).collect();
                v.extend(b.clone());
                l.write(b.into_iter().map(|(k, x)| Mutation::Put(k, x)).collect()).unwrap();
                let idle = (0..100).any(|_| {
                    let r = ch.lock().unwrap().reads;
                    l.maintain().unwrap();
                    !l.working() && ch.lock().unwrap().reads == r
                });
                assert!(idle, "maintain never idles");
            }
            l.sync().unwrap();
            drop(l);
            sim.crash();
            let l = Lsm::open(Box::new(sim.clone()), lsm_opts()).unwrap();
            assert_eq!(all(&l), v, "acked writes lost");
            (ch.lock().unwrap().fp, 0)
        }
    }

    /// ([crashes, EIOs], writes); `TENON_MC_FULL`: the larger scopes.
    fn lsm_scopes() -> Vec<([u64; 2], usize)> {
        match crate::sim::full() {
            false => vec![([1, 1], 12)],
            true => vec![([2, 0], 16), ([1, 1], 24)],
        }
    }

    #[test]
    fn lsm_explore() {
        for s in lsm_scopes() {
            assert_eq!(explore(lsm_scope(s)), None, "scope {s:?}");
        }
    }

    /// Injected storage bugs, each caught by some scope: 128 the replayed WAL not counted as log,
    /// 130 a failed WAL fsync ignored, 99 a stale check never recorded, 51 old WALs replay rows (a
    /// merge operand twice).
    #[test]
    #[ignore]
    fn lsm_explore_bugs() {
        let missed = crate::sim::mutants(&[128, 130, 99, 51], 0..1, |_| {
            for s in lsm_scopes() {
                assert_eq!(explore(lsm_scope(s)), None, "scope {s:?}");
            }
        });
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }

    /// Node 5 alone in group 0 over `d` (memtable 256 B: freezes, installs, log GC and WAL
    /// retention within a few ops); apply appends each entry's rev to row `x`. A lagging
    /// coordinator's state not listing it comes first (bug 30), then one at ballot `bal`.
    fn node5(d: Box<dyn Disk>, bal: u64, now: u64) -> io::Result<Host<Kv>> {
        crate::repl::host::NONCE.with(|x| x.set(1));
        let mut o = lsm_opts();
        o.memtable_bytes = 256;
        let lsm = Rc::new(RefCell::new(Lsm::open(d, o)?));
        let apply = |h, e: &Entry, b: &mut Vec<Mutation>| {
            b.push(Mutation::Merge(data_key(h, b"x"), e.rev.to_be_bytes().to_vec()))
        };
        let mut h = Host::new(5, vec![0], lsm, move |_| Kv::with_rows(apply))?;
        h.nonce = 0;
        let mut st = state(bal, vec![5, 6, 7], bal);
        (st.groups[0].members, st.groups[0].leader) = (vec![5], 5);
        for st in [state(2, vec![8, 6, 7], 2), st] {
            h.handle(now, 0, Frame::Coord(CMsg::State(st)))?;
        }
        Ok(h)
    }

    /// Row `x` holds the revs of exactly the applied entries, in order (bug 54: applied taken from
    /// `m g`, whose rows above the last install a crash lost).
    fn applied_rows(h: &Host<Kv>) {
        let l = h.lsm.borrow();
        let (a, arev) = crate::repl::host::stored_applied(&l, 0).unwrap().unwrap_or((0, 0));
        let x = l.get(&data_key(0, b"x")).unwrap().unwrap_or_default();
        let revs: Vec<u64> =
            x.chunks(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
        let ok = revs.len() == a && revs.last().is_none_or(|&r| r == arev) && revs.is_sorted();
        assert!(ok, "applied {a} (rev {arev}), rows {revs:?}");
    }

    /// What group 0 holds durable: its synced log and applied index.
    type Claim = (Vec<(usize, Entry)>, usize);

    fn claim(h: &Host<Kv>) -> Claim {
        let g = h.group(0).unwrap();
        let log = (g.acc.log.gc..g.synced.min(g.acc.log.len())).map(|s| (s, g.acc.log[s].clone()));
        (log.collect(), g.dapplied)
    }

    /// Recovery (again while a crash hits it) at the next ballot: it keeps `c` (bug 49: a WAL with
    /// live log entries deleted, a log hole), its applied index covers the log start (bugs 16, 50:
    /// GC above the durable applied index), and the apply rows match it.
    fn restart(sim: &SimDisk, ch: &Arc<Mutex<Ch>>, c: &Claim, bal: &mut u64, now: u64) -> Host<Kv> {
        loop {
            *bal += 1;
            let r = node5(Box::new(Faulty(sim.clone(), ch.clone())), *bal, now);
            if failed(ch, &r) {
                power(sim, ch, (c, *bal, now));
                continue;
            }
            let h = r.unwrap();
            let g = h.group(0).unwrap();
            for (s, e) in c.0.iter().filter(|x| x.0 >= g.acc.log.gc) {
                assert_eq!(g.acc.log.get(*s), Some(e), "slot {s} lost");
            }
            let a = crate::repl::host::stored_applied(&h.lsm.borrow(), 0).unwrap();
            let a = a.map_or(0, |a| a.0);
            assert!(
                a >= c.1 && a >= g.acc.log.gc,
                "applied {a}: dapplied {} gc {}",
                c.1,
                g.acc.log.gc
            );
            applied_rows(&h);
            return h;
        }
    }

    /// Exhaustive host scope: node 5 alone in group 0 takes ops 1..=n, one per round of `pump`
    /// (sync, then `maintain`), with up to `left` = [crashes, EIOs] at any disk call (recovery's
    /// included), every power failure outcome. Then faults stop: 8 more ops, a power failure.
    fn memloss_scope((left, n): ([u64; 2], u64)) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
        move |path| {
            let sim = SimDisk::new(1);
            let ch = Arc::new(Mutex::new(Ch { path: path.to_vec(), left, ..Ch::default() }));
            let (mut rev, mut bal) = (0, 2);
            let mut h = restart(&sim, &ch, &(vec![], 0), &mut bal, 0);
            for id in 1..=n + 8 {
                if id == n + 1 {
                    // A world with choices left is checked by the runs below it.
                    if let Some(s) = ch.lock().unwrap().stop {
                        return s;
                    }
                    ch.lock().unwrap().left = [0, 0];
                }
                let now = id * crate::repl::group::PERIOD / 2;
                let r = h.submit(now, 0, id, put(1, id));
                let r =
                    r.and_then(|_| pump(std::slice::from_mut(&mut h), now, &mut rev, |_, _| true));
                if !failed(&ch, &r) {
                    applied_rows(&h);
                    continue;
                }
                let c = claim(&h);
                drop(h);
                power(&sim, &ch, (&c, bal, id, rev));
                h = restart(&sim, &ch, &c, &mut bal, now);
            }
            let c = claim(&h);
            drop(h);
            sim.crash();
            restart(&sim, &ch, &c, &mut bal, (n + 9) * crate::repl::group::PERIOD / 2);
            (ch.lock().unwrap().fp, 0)
        }
    }

    /// ([crashes, EIOs], ops); `TENON_MC_FULL`: the larger scopes.
    fn memloss_scopes() -> Vec<([u64; 2], u64)> {
        match crate::sim::full() {
            false => vec![([1, 0], 12)],
            true => vec![([2, 0], 8), ([1, 1], 12)],
        }
    }

    #[test]
    fn memloss_explore() {
        for s in memloss_scopes() {
            assert_eq!(explore(memloss_scope(s)), None, "scope {s:?}");
        }
    }

    /// Injected logwal bugs, each caught by some scope: 49 WALs deleted while a group needs their
    /// entries, 50 `dapplied` advanced at the sync, 16 log GC above `dapplied`, 54 the applied
    /// index from `m g`, 30 no durable state-version floor. (51, 52, 74, 76, 111 need snapshots,
    /// membership changes or held GC: cluster_dst.)
    #[test]
    #[ignore]
    fn memloss_explore_bugs() {
        let missed = crate::sim::mutants(&[49, 50, 16, 54, 30], 0..1, |_| {
            for s in memloss_scopes() {
                assert_eq!(explore(memloss_scope(s)), None, "scope {s:?}");
            }
        });
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }
}
