//! Deterministic simulation: one thread, virtual clock, seeded RNG, faulty network, crashes.
//! Seed replays hash every delivered message. Exhaustive searches instead compare world states.
//! Replay a sweep failure (N) with the same flags and `TENON_SIM_FROM=N TENON_SIM_SEEDS=N+1`.
//! `regress` pins historic schedules that differ from the current sweeps.

use crate::repl::{Action, NodeId, Rng};
use std::collections::BTreeMap;
use std::fmt::Debug;

mod cluster_dst;
pub mod group_dst;
mod obj_dst;
use obj_dst::stream_dst;
use obj_dst::watch_dst;

/// A sans-IO state machine the simulator can drive.
pub trait Process {
    type Msg: Clone + Debug;
    type Durable: Clone;
    type Out;
    fn handle(
        &mut self,
        now: u64,
        from: NodeId,
        msg: Self::Msg,
    ) -> Vec<Action<Self::Msg, Self::Durable, Self::Out>>;
    fn tick(&mut self, now: u64) -> Vec<Action<Self::Msg, Self::Durable, Self::Out>>;
}

/// Network fault knobs; probabilities are per mille. `Faults::default` is a perfect network.
#[derive(Clone, Debug, Default)]
pub struct Faults {
    pub drop: u64,
    pub dup: u64,
    pub max_delay: u64,
}

#[derive(Clone, Debug)]
enum Ev<M> {
    Msg { from: NodeId, to: NodeId, msg: M },
    Tick(NodeId),
}

/// A step of exhaustive exploration (`explore`), each at least 1 ms after the last: time passes
/// to the next tick that acts, or a pending message (by event key) is delivered, or delivered
/// keeping a copy in flight (a duplicate). A message never delivered is lost (`Sim::lose`).
#[derive(Clone, Copy, Debug)]
pub enum Move {
    Tick,
    Deliver((u64, u64)),
    Dup((u64, u64)),
}

/// (extra delay, replay delay) of a message to a node (`Sim::order`).
type Order<M> = fn(NodeId, &M) -> (u64, u64);

type Restart<P> = Box<dyn Fn(NodeId, Option<&<P as Process>::Durable>, &mut Rng) -> P>;

pub struct Sim<P: Process> {
    pub now: u64,
    pub rng: Rng,
    pub faults: Faults,
    /// Partition label per node; messages between different labels are dropped.
    pub side: Vec<u8>,
    /// Directed cuts: bit `to` of `cut[from]` drops `from -> to` (one-way and bridge partitions).
    pub cut: Vec<u64>,
    /// A paused node (GC pause, SIGSTOP) takes no steps before `paused[id]`: its ticks and
    /// deliveries wait, while its clock keeps advancing (it sees the elapsed time on resume).
    pub paused: Vec<u64>,
    /// Messages dropped by `cut`; events deferred by `paused`.
    pub cut_drops: u64,
    pub deferred: u64,
    pub tick_every: u64,
    /// Extra delay per message (per-kind slowness, e.g. snapshot chunks); no RNG draw.
    pub slow: Option<fn(&P::Msg) -> u64>,
    /// Out-of-order bias per (destination, message): (extra delay, r); r > 0 also redelivers a
    /// copy r ms later (past newer ones of its kind). No RNG draw; `replays` counts the copies.
    pub order: Option<Order<P::Msg>>,
    pub replays: u64,
    /// Per-node clock rate in per mille: a node sees `now * rate / 1000` (bounded rate drift).
    pub rate: Vec<u64>,
    /// Outputs (`Action::Done`) as (time, node, out).
    pub out: Vec<(u64, NodeId, P::Out)>,
    pub trace: u64,
    tracing: bool,
    nodes: Vec<Option<P>>,
    durable: Vec<Option<P::Durable>>,
    restart: Restart<P>,
    events: BTreeMap<(u64, u64), Ev<P::Msg>>,
    seq: u64,
}

impl<P: Process> Sim<P> {
    /// Starts `n` nodes via `restart(id, None, rng)`.
    pub fn new(seed: u64, n: usize, restart: Restart<P>) -> Self {
        crate::repl::host::NONCE.with(|x| x.set(1));
        crate::obj::sim_start(seed);
        let mut s = Sim {
            now: 0,
            rng: Rng(seed),
            faults: Faults::default(),
            side: vec![0; n],
            cut: vec![0; n],
            paused: vec![0; n],
            cut_drops: 0,
            deferred: 0,
            tick_every: 10,
            slow: None,
            order: None,
            replays: 0,
            rate: vec![1000; n],
            out: vec![],
            trace: seed,
            tracing: true,
            nodes: (0..n).map(|_| None).collect(),
            durable: vec![None; n],
            restart,
            events: BTreeMap::new(),
            seq: 0,
        };
        for i in 0..n as NodeId {
            s.restart(i);
        }
        s
    }

    pub fn up(&self, id: NodeId) -> bool {
        self.nodes[id as usize].is_some()
    }

    /// A live node, for inspection.
    pub fn node(&mut self, id: NodeId) -> Option<&mut P> {
        self.nodes[id as usize].as_mut()
    }

    /// Drops volatile state; durable state survives.
    pub fn crash(&mut self, id: NodeId) {
        self.nodes[id as usize] = None;
    }

    /// Crashes and loses durable state (a replaced disk).
    pub fn wipe(&mut self, id: NodeId) {
        self.crash(id);
        self.durable[id as usize] = None;
    }

    pub fn restart(&mut self, id: NodeId) {
        let p = (self.restart)(id, self.durable[id as usize].as_ref(), &mut self.rng);
        self.nodes[id as usize] = Some(p);
        self.paused[id as usize] = 0;
        let at = self.now + 1 + self.rng.below(self.tick_every);
        self.push(at, Ev::Tick(id));
    }

    /// Calls `f` on a live node (e.g. to submit a client request) and executes its actions.
    pub fn with(
        &mut self,
        id: NodeId,
        f: impl FnOnce(&mut P, u64) -> Vec<Action<P::Msg, P::Durable, P::Out>>,
    ) -> bool {
        let Some(p) = self.nodes[id as usize].as_mut() else {
            return false;
        };
        if self.paused[id as usize] > self.now {
            return false;
        }
        crate::obj::sim_time(self.now);
        let acts = f(p, self.now * self.rate[id as usize] / 1000);
        self.exec(id, acts);
        true
    }

    /// Delivers the next event; returns false when none are left.
    pub fn step(&mut self) -> bool {
        let Some(((at, _), ev)) = self.events.pop_first() else {
            return false;
        };
        self.fire(at, ev);
        true
    }

    /// Delivers `ev` at `at`; returns whether the node acted.
    fn fire(&mut self, at: u64, ev: Ev<P::Msg>) -> bool {
        self.now = at;
        let (Ev::Tick(to) | Ev::Msg { to, .. }) = &ev;
        let until = self.paused[*to as usize];
        if until > at {
            self.deferred += 1;
            self.seq += 1;
            self.events.insert((until, self.seq), ev);
            return false;
        }
        crate::obj::sim_time(at);
        let (id, acts) = match ev {
            Ev::Tick(id) => {
                let Some(p) = self.nodes[id as usize].as_mut() else {
                    return false;
                };
                let acts = p.tick(at * self.rate[id as usize] / 1000);
                self.push(at + self.tick_every, Ev::Tick(id));
                (id, acts)
            }
            Ev::Msg { from, to, msg } => {
                if self.tracing {
                    self.mix(&format!("{at} {from}->{to} {msg:?}"));
                }
                let Some(p) = self.nodes[to as usize].as_mut() else {
                    return false;
                };
                (to, p.handle(at * self.rate[to as usize] / 1000, from, msg))
            }
        };
        let acted = !acts.is_empty();
        self.exec(id, acts);
        acted
    }

    pub fn run_until(&mut self, t: u64) {
        while self.events.first_key_value().is_some_and(|(k, _)| k.0 <= t) {
            self.step();
        }
        self.now = self.now.max(t);
    }

    fn exec(&mut self, id: NodeId, acts: Vec<Action<P::Msg, P::Durable, P::Out>>) {
        for a in acts {
            match a {
                Action::Persist(d) => self.durable[id as usize] = Some(d),
                Action::Done { result, .. } => self.out.push((self.now, id, result)),
                Action::Send { to, msg } => {
                    let copies = if self.rng.chance(self.faults.dup) { 2 } else { 1 };
                    let (hold, re) = self.order.map_or((0, 0), |f| f(to, &msg));
                    for _ in 0..copies {
                        if self.rng.chance(self.faults.drop) {
                            continue;
                        }
                        let at = self.now + 1 + self.rng.below(self.faults.max_delay);
                        let at = at + hold + self.slow.map_or(0, |f| f(&msg));
                        self.push(at, Ev::Msg { from: id, to, msg: msg.clone() });
                    }
                    if re > 0 {
                        self.replays += 1;
                        let ev = Ev::Msg { from: id, to, msg };
                        self.push(self.now + re, ev);
                    }
                }
            }
        }
    }

    fn push(&mut self, at: u64, ev: Ev<P::Msg>) {
        // Partitions drop messages at send time.
        if let Ev::Msg { from, to, .. } = &ev
            && self.side[*from as usize] != self.side[*to as usize]
        {
            return;
        }
        if let Ev::Msg { from, to, .. } = &ev
            && (self.cut[*from as usize] >> to) & 1 == 1
        {
            self.cut_drops += 1;
            return;
        }
        self.seq += 1;
        self.events.insert((at, self.seq), ev);
    }

    /// A random one-way (a random side `m` is unheard by the rest) or bridge (`via` hears and
    /// is heard by both sides) partition; returns whether it is a bridge.
    pub fn asym_cut(&mut self, via: NodeId) -> bool {
        let n = self.cut.len();
        let m: u64 = (0..n).map(|i| self.rng.below(2) << i).sum();
        let bridge = self.rng.below(2) == 1;
        self.cut = (0..n).map(|i| if (m >> i) & 1 == 0 { m } else { bridge as u64 * !m }).collect();
        if bridge {
            self.cut[via as usize] = 0;
            self.cut.iter_mut().for_each(|c| *c &= !(1 << via));
        }
        bridge
    }

    /// Exploration moves: time passing (if a tick is due before `until`), and delivering each
    /// message in flight, or also (`dup`) duplicating it.
    pub fn moves(&self, until: u64, dup: bool) -> Vec<Move> {
        let mut m: Vec<_> = self.due(until).map(|_| Move::Tick).into_iter().collect();
        for (&k, e) in &self.events {
            if let Ev::Msg { .. } = e {
                m.push(Move::Deliver(k));
                m.extend(dup.then_some(Move::Dup(k)));
            }
        }
        m
    }

    /// Plays a move of `moves(until, ..)`. Ticks that do nothing are merged into the next one
    /// that acts, so time only advances to timers that matter.
    pub fn play(&mut self, m: Move, until: u64) {
        match m {
            Move::Tick => {
                while let Some(k) = self.due(until) {
                    let ev = self.events.remove(&k).unwrap();
                    if self.fire(k.0.max(self.now + 1), ev) {
                        break;
                    }
                }
            }
            Move::Deliver(k) => {
                let ev = self.events.remove(&k).unwrap();
                self.fire(self.now + 1, ev);
            }
            Move::Dup(k) => _ = self.fire(self.now + 1, self.events[&k].clone()),
        }
    }

    fn due(&self, until: u64) -> Option<(u64, u64)> {
        let t = self.events.iter().find(|(_, e)| matches!(e, Ev::Tick(_)));
        t.map(|(&k, _)| k).filter(|k| k.0 < until)
    }

    /// Loses every message in flight.
    pub fn lose(&mut self) {
        self.events.retain(|_, e| matches!(e, Ev::Tick(_)));
    }

    /// The world's fingerprint for `explore`: time, nodes, durable state, partitions, pending
    /// ticks and the multiset of messages in flight (delivered in any order).
    pub fn fp(&self) -> u64
    where
        P: Debug,
        P::Durable: Debug,
    {
        let (mut ticks, mut msgs) = (vec![], vec![]);
        for ((at, _), e) in &self.events {
            match e {
                Ev::Tick(id) => ticks.push((at, id)),
                _ => msgs.push(format!("{e:?}")),
            }
        }
        msgs.sort();
        let w = (self.now, self.rng.0, &self.nodes, &self.durable, &self.side, &self.cut);
        fingerprint(&(w, ticks, msgs))
    }

    fn mix(&mut self, s: &str) {
        self.trace = xxhash_rust::xxh3::xxh3_64_with_seed(s.as_bytes(), self.trace);
    }
}

/// Env var `k` as a number, defaulting to `d` only when unset.
pub fn env(k: &str, d: u64) -> u64 {
    match std::env::var(k) {
        Ok(s) => s.parse().unwrap_or_else(|_| panic!("invalid {k}={s:?}")),
        Err(std::env::VarError::NotPresent) => d,
        Err(e) => panic!("invalid {k}: {e}"),
    }
}

fn seed_range(start: &str, end: &str, n: u64) -> std::ops::Range<u64> {
    let range = env(start, 0)..env(end, n);
    assert!(!range.is_empty(), "empty seed range {start}..{end}: {range:?}");
    range
}

/// Seeds `TENON_SIM_FROM..TENON_SIM_SEEDS` (default `0..n`).
pub fn seeds(n: u64) -> std::ops::Range<u64> {
    seed_range("TENON_SIM_FROM", "TENON_SIM_SEEDS", n)
}

/// Mutation checks keep their own range even when replaying a single DST seed.
pub fn mutant_seeds(n: u64) -> std::ops::Range<u64> {
    seed_range("TENON_MUT_FROM", "TENON_MUT_SEEDS", n)
}

fn bug() -> u8 {
    u8::try_from(env("BUG", 0)).expect("BUG must fit in a u8")
}

/// Validate against the whole test before skipping unrelated mutant tables.
fn selected_bug(tables: &[&[u8]]) -> u8 {
    let only = bug();
    assert!(
        only == 0 || tables.iter().any(|t| t.contains(&only)),
        "unsupported BUG={only} for {tables:?}"
    );
    only
}

/// Runs `f(seed)` for `seeds(default_n)` with injected bug `BUG`, returning the run count
/// for aggregate coverage checks and printing any failing seed.
pub fn for_seeds(default_n: u64, f: impl Fn(u64)) -> u64 {
    let range = seeds(default_n);
    let runs = range.end - range.start;
    crate::repl::BUG.set(bug());
    // TENON_SIM_ALL: run every seed, then report all failing ones.
    let all = std::env::var("TENON_SIM_ALL").is_ok();
    let mut failed = vec![];
    for seed in range {
        if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(seed))) {
            eprintln!(
                "simulation failed with seed {seed}: TENON_SIM_FROM={seed} TENON_SIM_SEEDS={}",
                seed + 1
            );
            if !all {
                std::panic::resume_unwind(e);
            }
            failed.push(seed);
        }
    }
    assert!(failed.is_empty(), "failed seeds: {failed:?}");
    runs
}

/// Mutant runner: per injected bug (`repl::bug`, `BUG=b`: only b), the first of `seeds` whose
/// run `f` panics. Prints and returns the bugs no seed caught.
pub fn mutants<R>(
    bugs: &[u8],
    seeds: impl Iterator<Item = u64> + Clone,
    f: impl Fn(u64) -> R,
) -> Vec<u8> {
    let only = selected_bug(&[bugs]);
    assert!(seeds.clone().next().is_some(), "no eligible mutant seeds for {bugs:?}");
    let mut missed = vec![];
    for &b in bugs.iter().filter(|&&b| only == 0 || b == only) {
        crate::repl::BUG.set(b);
        let caught = seeds.clone().find_map(|s| {
            let e = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                f(s);
            }))
            .err()?;
            Some((s, panic_msg(&*e).chars().take(70).collect::<String>()))
        });
        crate::repl::BUG.set(0);
        eprintln!("bug {b}: caught at seed {caught:?}");
        if caught.is_none() {
            missed.push(b);
        }
    }
    missed
}

/// `TENON_MC_FULL`: run the larger (nightly) exploration scopes.
pub fn full() -> bool {
    std::env::var("TENON_MC_FULL").is_ok()
}

/// A hash of `x`'s debug form (`explore`).
pub fn fingerprint(x: &impl Debug) -> u64 {
    xxhash_rust::xxh3::xxh3_64(format!("{x:?}").as_bytes())
}

fn panic_msg(e: &(dyn std::any::Any + Send)) -> String {
    let m = e.downcast_ref::<String>().map(|s| s.as_str());
    m.or(e.downcast_ref::<&str>().copied()).unwrap_or("?").into()
}

/// Exhaustive exploration of a harness: `run(path)` replays a run whose every choice takes the
/// next byte of `path`, and returns the reached world's fingerprint (`Sim::fp`) and its number
/// of choices (0 at the scope's bounds). stateright visits every reachable world breadth-first
/// on all cores, merging equal fingerprints; a panic (with injected bug `BUG`) is a failure.
/// Returns the shortest failing path and its panic.
pub fn explore(
    run: impl Fn(&[u8]) -> (u64, usize) + Send + Sync + 'static,
) -> Option<(Vec<u8>, String)> {
    use stateright::{Checker, HasDiscoveries, Model, Property};
    use std::hash::{Hash, Hasher};
    struct M<F>(F, u8);
    #[derive(Clone, Debug)]
    struct S(Vec<u8>, u64, usize, Option<String>);
    impl Hash for S {
        fn hash<H: Hasher>(&self, h: &mut H) {
            (self.1, &self.3).hash(h)
        }
    }
    impl PartialEq for S {
        fn eq(&self, o: &S) -> bool {
            (self.1, &self.3) == (o.1, &o.3)
        }
    }
    impl<F: Fn(&[u8]) -> (u64, usize)> M<F> {
        fn at(&self, path: Vec<u8>) -> S {
            crate::repl::BUG.set(self.1);
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)(&path))) {
                Ok((fp, n)) if n <= 256 => S(path, fp, n, None),
                Ok(_) => S(path, 0, 0, Some("over 256 choices".into())),
                Err(e) => S(path, 0, 0, Some(panic_msg(&*e))),
            }
        }
    }
    impl<F: Fn(&[u8]) -> (u64, usize) + Send + Sync + 'static> Model for M<F> {
        type State = S;
        type Action = u8;
        fn init_states(&self) -> Vec<S> {
            vec![self.at(vec![])]
        }
        fn actions(&self, s: &S, a: &mut Vec<u8>) {
            a.extend((0..s.2).map(|i| i as u8))
        }
        fn next_state(&self, s: &S, a: u8) -> Option<S> {
            Some(self.at([&s.0[..], &[a]].concat()))
        }
        fn properties(&self) -> Vec<Property<Self>> {
            vec![Property::always("safe", |_, s: &S| s.3.is_none())]
        }
    }
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let c = M(run, crate::repl::BUG.get())
        .checker()
        .threads(threads)
        .finish_when(HasDiscoveries::AnyFailures)
        .spawn_bfs()
        .join();
    let (n, u, d) = (c.state_count(), c.unique_state_count(), c.max_depth());
    eprintln!("explored {n} states, {u} unique, depth {d}");
    let s = c.discovery("safe")?.last_state().clone();
    Some((s.0, s.3.unwrap()))
}

mod check {
    //! Shared DST history and checker: one committed-log oracle for group_dst and cluster_dst.
    //! Records client ops, checks Agreement, RevUnique, RevOrder, WatermarkSafety, replays each
    //! group's committed log for sequential effects / acked replies, then Durability, real-time
    //! order and read-index linearizability. Also the tiny KV machine they share.

    use crate::repl::NodeId;
    use crate::repl::coord::{ClusterState, Group, NodeInfo, Seq};
    use crate::repl::group::{Entry, Error, Machine};
    use crate::repl::host::Apply;
    use crate::store::Mutation;
    use std::collections::BTreeMap;

    /// The DST workload: one small KV machine shared by group_dst and cluster_dst.
    #[derive(Clone, Debug, PartialEq)]
    pub(super) enum K {
        Put(u8, u64),
        Cas(u8, u64, u64),
        Get(u8),
    }

    #[derive(Clone, Debug)]
    pub(super) struct Op {
        pub(super) id: u64,
        pub(super) k: K,
    }

    /// (rev, value): Put -> 0, Cas -> 1 on success else 0, Get -> value.
    pub(super) type Reply = (u64, u64);

    /// Each host simulation uses different persisted rows (none, KV with an
    /// apply counter, or an append-only revision history for crash checking).
    type Rows = fn(u32, &Entry, &mut Vec<Mutation>);

    /// Committed state and speculative (rev, key, value) writes on top.
    #[derive(Debug, Default)]
    pub(super) struct Kv(pub(super) BTreeMap<u8, u64>, Vec<(u64, u8, u64)>, Option<Rows>);

    impl Kv {
        pub(super) fn with_rows(rows: Rows) -> Self {
            Self(Default::default(), vec![], Some(rows))
        }
    }

    impl Apply for Kv {
        fn try_apply(&self, home: u32, e: &Entry, batch: &mut Vec<Mutation>) -> bool {
            if let Some(rows) = self.2 {
                rows(home, e, batch);
            }
            true
        }
    }

    /// Revisions of `op`: every fourth op takes three (a multi-revision entry, `Machine::width`).
    pub(super) fn width(op: &Op) -> u64 {
        1 + 2 * (op.id % 4 == 3) as u64
    }

    impl Machine for Kv {
        type Op = Op;
        type Reply = Reply;
        fn width(&self, op: &Op) -> u64 {
            width(op)
        }
        fn eval(&self, op: &Op, rev: u64) -> (Option<Vec<u8>>, Reply) {
            let spec = |k| self.1.iter().rev().find(|x| x.1 == k).map(|x| x.2);
            let get = |k| spec(k).or(self.0.get(&k).copied()).unwrap_or(0);
            let (key, write, r) = match op.k {
                K::Put(k, v) => (k, Some(v), 0),
                K::Cas(k, e, v) if get(k) == e => (k, Some(v), 1),
                K::Cas(k, _, _) => (k, None, 0),
                K::Get(k) => (k, None, get(k)),
            };
            let mut d = op.id.to_be_bytes().to_vec();
            d.push(key);
            if let Some(v) = write {
                d.extend(v.to_be_bytes());
            }
            (Some(d), (rev, r))
        }
        fn apply(&mut self, rev: u64, d: &[u8]) {
            if let (Some(&k), Some(v)) = (d.get(8), d.get(9..17)) {
                self.1.push((rev, k, u64::from_be_bytes(v.try_into().unwrap())));
            }
        }
        fn committed(&mut self, upto: u64) {
            let n = self.1.partition_point(|x| x.0 <= upto);
            for (_, k, v) in self.1.drain(..n) {
                // 0 = absent (a delete).
                match v {
                    0 => self.0.remove(&k),
                    _ => self.0.insert(k, v),
                };
            }
        }
        fn reset(&mut self) {
            self.1.clear();
        }
    }

    #[derive(Debug)]
    pub(super) struct Rec<O = Op, R = Reply> {
        pub(super) g: usize,
        pub(super) node: NodeId,
        pub(super) op: O,
        pub(super) start: u64,
        pub(super) end: Option<u64>,
        pub(super) res: Option<Result<R, Error>>,
    }

    /// (group, start, Some((end, emitted prefix length)) once successful)
    type ReadRec = (usize, u64, Option<(u64, usize)>);

    #[derive(Debug)]
    pub(super) struct World<O = Op, R = Reply> {
        pub(super) ops: BTreeMap<u64, Rec<O, R>>,
        /// per group: slot -> entry (union of all Committed events)
        pub(super) log: Vec<BTreeMap<usize, Entry>>,
        pub(super) wm: Vec<u64>,
        pub(super) revs: BTreeMap<u64, (usize, usize)>,
        /// Watermark emitted per (node, group).
        pub(super) nwm: BTreeMap<(NodeId, usize), u64>,
        pub(super) reads: BTreeMap<u64, ReadRec>,
    }

    impl<O, R> World<O, R> {
        pub(super) fn new(groups: usize) -> Self {
            World {
                ops: BTreeMap::new(),
                log: vec![BTreeMap::new(); groups],
                wm: vec![0; groups],
                revs: BTreeMap::new(),
                nwm: BTreeMap::new(),
                reads: BTreeMap::new(),
            }
        }

        pub(super) fn start(&mut self, g: usize, node: NodeId, id: u64, op: O, now: u64) {
            let rec = Rec { g, node, op, start: now, end: None, res: None };
            self.ops.insert(id, rec);
        }

        pub(super) fn reply(&mut self, id: u64, t: u64, r: Result<R, Error>) {
            let o = self.ops.get_mut(&id).unwrap();
            if o.res.is_none() {
                (o.end, o.res) = (Some(t), Some(r));
            }
        }

        pub(super) fn committed(
            &mut self,
            n: NodeId,
            g: usize,
            from: usize,
            ents: Vec<Entry>,
            wm: u64,
        ) {
            if g >= self.log.len() {
                self.log.resize(g + 1, BTreeMap::new());
                self.wm.resize(g + 1, 0);
            }
            for (i, e) in ents.into_iter().enumerate() {
                let s = from + i;
                if let Some(old) = self.log[g].get(&s) {
                    assert_eq!(old, &e, "Agreement g{g} slot {s}");
                    continue;
                }
                assert!(
                    e.rev > self.wm[g],
                    "WatermarkSafety g{g}: rev {} <= wm {}",
                    e.rev,
                    self.wm[g]
                );
                assert!(self.revs.insert(e.rev, (g, s)).is_none(), "RevUnique {}", e.rev);
                self.log[g].insert(s, e);
            }
            self.wm[g] = self.wm[g].max(wm);
            let w = self.nwm.entry((n, g)).or_default();
            *w = (*w).max(wm);
        }

        pub(super) fn read_ready(&mut self, ids: Vec<u64>, ok: bool, prefix: usize, t: u64) {
            for i in ids {
                let r = self.reads.get_mut(&i).unwrap();
                assert!(r.2.is_none(), "read {i} answered twice");
                if ok {
                    r.2 = Some((t, prefix));
                }
            }
        }

        pub(super) fn busy(&self) -> usize {
            self.ops.values().filter(|o| o.res.is_none()).count()
        }

        /// Marks unresolved ops submitted to `node` as Unknown (its client connection died with it).
        pub(super) fn fail(&mut self, node: NodeId) {
            for o in self.ops.values_mut().filter(|o| o.node == node && o.res.is_none()) {
                o.res = Some(Err(Error::Unknown));
            }
        }

        /// Records a refusal (not the leader); the client retries elsewhere.
        pub(super) fn reject(&mut self, id: u64, now: u64) {
            let o = self.ops.get_mut(&id).unwrap();
            (o.end, o.res) = (Some(now), Some(Err(Error::NotLeader)));
        }

        /// Group g's committed log after checking it has no gap and increasing revs.
        pub(super) fn glog(&self, g: usize) -> Vec<&Entry> {
            let log: Vec<&Entry> = self.log[g].values().collect();
            assert!(self.log[g].keys().copied().eq(0..log.len()), "gap in committed log g{g}");
            assert!(log.windows(2).all(|w| w[0].rev < w[1].rev), "RevOrder g{g}");
            log
        }

        /// Real-time order of acked ops `(rev, start, end, g)` (`strict_rt`: also across groups).
        pub(super) fn rt(acked: &[(u64, u64, u64, usize)], strict_rt: bool) {
            for a in acked {
                for b in acked {
                    if a.2 < b.1 && (strict_rt || a.3 == b.3) {
                        assert!(
                            a.0 < b.0,
                            "real-time order: rev {} acked before rev {} submitted",
                            a.0,
                            b.0
                        );
                    }
                }
            }
        }
    }

    impl World {
        /// Replays every group's committed log: gap, RevOrder, sequential effect, acked reply,
        /// SpanWhole (an entry of w revisions is followed by its w - 1 empty slots), Durability, then
        /// real-time order (`strict_rt`: also across groups).
        pub(super) fn check(&self, strict_rt: bool) {
            let mut revs = BTreeMap::new();
            let mut acked = vec![];
            for g in 0..self.log.len() {
                let log = self.glog(g);
                let mut kv = Kv::default();
                let mut latest_start = 0;
                for (s, e) in log.iter().enumerate() {
                    let Some(d) = e.data.as_ref() else { continue };
                    let id = u64::from_be_bytes(d[..8].try_into().unwrap());
                    assert!(revs.insert(id, e.rev).is_none(), "op {id} committed twice");
                    let o = &self.ops[&id];
                    assert_eq!(o.g, g);
                    // Even an Unknown that committed cannot precede an op that finished
                    // before it was invoked. Equal virtual timestamps may overlap.
                    latest_start = latest_start.max(o.start);
                    if matches!(o.res, Some(Ok(_))) {
                        assert!(latest_start <= o.end.unwrap(), "op {id} follows a future op");
                    }
                    for k in 1..width(&o.op) {
                        let x = log.get(s + k as usize);
                        assert!(
                            x.is_some_and(|x| x.data.is_none() && x.rev == e.rev + k),
                            "SpanWhole g{g}: slot {s} rev {} then {x:?}",
                            e.rev
                        );
                    }
                    let (data, reply) = kv.eval(&o.op, e.rev);
                    assert_eq!(
                        data.as_deref(),
                        Some(&d[..]),
                        "entry of op {id} not a sequential effect"
                    );
                    match o.res {
                        Some(Ok(r)) => assert_eq!(
                            r, reply,
                            "op {id} g{g} n{} acked {r:?}, replay {reply:?}",
                            o.node
                        ),
                        Some(Err(Error::NotLeader)) => panic!("op {id} rejected but committed"),
                        _ => {}
                    }
                    kv.apply(e.rev, d);
                }
            }
            for (id, o) in &self.ops {
                if let Some(Ok((rev, _))) = o.res {
                    assert_eq!(revs.get(id), Some(&rev), "Durability: acked op {id} lost");
                    acked.push((rev, o.start, o.end.unwrap(), o.g));
                }
            }
            Self::rt(&acked, strict_rt);
            self.read_check();
        }

        /// Place each successful read at its emitted prefix in the committed history.
        fn read_check(&self) {
            for (rid, &(g, start, res)) in &self.reads {
                let Some((end, e)) = res else { continue };
                assert!(e <= self.log[g].len(), "read {rid} saw uncommitted slots");
                for entry in self.log[g].values().take(e) {
                    if let Some(d) = &entry.data {
                        let id = u64::from_be_bytes(d[..8].try_into().unwrap());
                        assert!(self.ops[&id].start <= end, "read {rid} saw future op {id}");
                    }
                }
                for (prev, &(group, _, result)) in &self.reads {
                    if group == g
                        && let Some((t, prefix)) = result
                        && t < start
                    {
                        assert!(
                            prefix <= e,
                            "read {rid} regressed from read {prev}: {prefix} > {e}"
                        );
                    }
                }
                for (id, o) in self
                    .ops
                    .iter()
                    .filter(|(_, o)| o.g == g && o.end.is_some_and(|end| end < start))
                {
                    if let Some(Ok((rev, _))) = o.res {
                        assert!(
                            self.revs[&rev].1 < e,
                            "read {rid} (prefix {e}) misses op {id} acked earlier"
                        );
                    }
                }
            }
        }
    }

    /// One group of `members` (leader `members[1]`) at ballot `bal`; nodes 5..9.
    pub(super) fn state(version: u64, members: Vec<NodeId>, bal: u64) -> ClusterState {
        ClusterState {
            version,
            nodes: (5..9).map(|n| (n, NodeInfo::default())).collect(),
            groups: vec![Group {
                leader: members[1],
                members,
                prev: vec![],
                new: vec![],
                bal,
                home: 0,
                void: (0, 0),
                skip: (0, 0),
                lo: 0,
            }],
            seq: Seq { ep: 1, owner: 0, res: 0 },
            cut: [0; 2],
            topo: vec![],
        }
    }
}

mod coord_dst {
    //! DST for the coordinator tier: 3 coordinators + 4 fake storage nodes under drop/dup/reorder,
    //! partitions, coordinator crashes (some wiping its disk) and node crashes; then heal and check
    //! liveness. Every Grant/Pos/State a coordinator sends is recorded (in send order) and checked
    //! for sequencer and ballot safety.

    use super::{Faults, Move, Process, Sim, explore, fingerprint, for_seeds};
    use crate::repl::coord::{Act, Admin, ClusterState, Config, Coordinator, Msg, SEQ_LEASE};
    use crate::repl::register::Acceptor;
    use crate::repl::{Action, NodeId, Rng};
    use std::collections::BTreeMap;

    const C: usize = 3;
    const N: usize = 4;

    #[derive(Debug, Default)]
    struct Fake {
        /// Installed leader ballots. Fake leaders have no writes, so they can
        /// answer drains immediately, but only after learning the ballot.
        leads: Vec<(u32, u64)>,
        /// Groups it leads mid-change: reported as established (ConfigDone) on every heartbeat.
        done: Vec<(u32, u64)>,
        id: NodeId,
        version: u64,
        /// Exact group-zero ballot and request issued during recovery.
        waiting: Option<(u64, u64)>,
        /// Sends no heartbeats (`scope`: idle ticks stay silent).
        quiet: bool,
    }

    #[derive(Debug)]
    enum P {
        Coord(Box<Coordinator>),
        Node(Fake),
    }

    type Out = (NodeId, Msg);

    /// Coordinator sends are mirrored as outputs, in send order.
    fn obs(acts: Vec<Act>) -> Vec<Action<Msg, Acceptor, Out>> {
        let mut out = vec![];
        for a in acts {
            match a {
                Action::Send { to, msg } => {
                    out.push(Action::Done { id: 0, result: (to, msg.clone()) });
                    out.push(Action::Send { to, msg });
                }
                Action::Persist(d) => out.push(Action::Persist(d)),
                Action::Done { .. } => {}
            }
        }
        out
    }

    impl Process for P {
        type Msg = Msg;
        type Durable = Acceptor;
        type Out = Out;
        fn handle(&mut self, now: u64, from: NodeId, msg: Msg) -> Vec<Action<Msg, Acceptor, Out>> {
            match self {
                P::Coord(c) => obs(c.handle(now, from, msg)),
                P::Node(f) => {
                    match msg {
                        Msg::State(s) if s.version > f.version => {
                            f.version = s.version;
                            f.leads.clear();
                            f.done.clear();
                            for (i, g) in
                                s.groups.iter().enumerate().filter(|(_, g)| g.leader == f.id)
                            {
                                f.leads.push((i as u32, g.bal));
                                if !g.prev.is_empty() {
                                    f.done.push((i as u32, g.bal));
                                }
                            }
                        }
                        Msg::Drain { group, bal, rev } if f.leads.contains(&(group, bal)) => {
                            return vec![Action::Send {
                                to: from,
                                msg: Msg::Drained { group, bal, rev },
                            }];
                        }
                        Msg::Grant { group: 0, bal, req, .. } if f.waiting == Some((bal, req)) => {
                            f.waiting = None;
                        }
                        _ => {}
                    }
                    vec![]
                }
            }
        }
        fn tick(&mut self, now: u64) -> Vec<Action<Msg, Acceptor, Out>> {
            match self {
                P::Coord(c) => obs(c.tick(now)),
                P::Node(f) if f.quiet => vec![],
                P::Node(f) => (0..C as NodeId)
                    .map(|to| Action::Send {
                        to,
                        msg: Msg::Heartbeat {
                            version: f.version,
                            lost: vec![],
                            done: f.done.clone(),
                            seal: vec![],
                            // Each fake keeps its data directory on restart. A zero nonce
                            // never receives a usable configuration or becomes a spare.
                            nonce: u64::from(f.id) + 1,
                            watch: true,
                            leaving: false,
                        },
                    })
                    .collect(),
            }
        }
    }

    /// Coordinators `0..C`, then `nodes` fakes, `groups` groups.
    fn new_sim(seed: u64, nodes: usize, groups: u32, quiet: bool) -> Sim<P> {
        let restart = move |id: NodeId, d: Option<&Acceptor>, rng: &mut Rng| {
            if (id as usize) < C {
                let rng = Rng(rng.next_u64());
                P::Coord(Box::new(Coordinator::new(id, cfg(nodes, groups), d, rng)))
            } else {
                P::Node(Fake { id, quiet, ..Fake::default() })
            }
        };
        Sim::new(seed, C + nodes, Box::new(restart))
    }

    fn cfg(nodes: usize, groups: u32) -> Config {
        Config {
            coords: (0..C as NodeId).collect(),
            nodes: (C as NodeId..(C + nodes) as NodeId).collect(),
            addrs: vec![],
            groups,
            chunk: 8,
            seq_lease: SEQ_LEASE,
            dead_timeout: 3000,
            split: 0,
        }
    }

    #[derive(Debug, Default)]
    struct Check {
        /// (first, end, ep) of every grant.
        grants: Vec<(u64, u64, u64)>,
        /// Highest Pos rev sent so far, per epoch.
        pos: BTreeMap<u64, u64>,
        states: BTreeMap<u64, ClusterState>,
        leaders: BTreeMap<(usize, u64), NodeId>,
        /// Highest epoch a Grant/Pos was sent in (send order is real-time order).
        served: u64,
    }

    impl Check {
        fn see(&mut self, sim: &mut Sim<P>) {
            for (_, _, (to, m)) in sim.out.drain(..) {
                match m {
                    Msg::Grant { ep, .. } | Msg::Pos { ep, .. } if ep < self.served => {
                        // Lease safety: an old owner stops serving before a new one starts.
                        panic!("epoch {ep} served after epoch {}", self.served)
                    }
                    Msg::Grant { ep, first, n, .. } => {
                        self.served = ep;
                        // Position safety: a leader drops tokens of epochs below one it has seen,
                        // so only Pos replies of epochs <= ep constrain this grant.
                        for (&pe, &p) in self.pos.range(..=ep) {
                            assert!(first > p, "grant {first} (ep {ep}) after Pos {p} (ep {pe})");
                        }
                        self.grants.push((first, first + n as u64, ep));
                    }
                    Msg::Pos { ep, rev, .. } => {
                        self.served = ep;
                        let e = self.pos.entry(ep).or_default();
                        *e = (*e).max(rev);
                    }
                    Msg::State(s) => {
                        if let Some(o) = self.states.get(&s.version) {
                            assert_eq!(o, &s, "two states with version {}", s.version);
                        }
                        // A live node of a multi-node cluster adopts no state recording nonce 0 for
                        // it (a wiped node's new data dir must not vote before it is recorded).
                        let i = s.nodes.get(&to).filter(|i| i.nonce == 0 && !i.dead);
                        assert!(s.nodes.len() < 2 || i.is_none(), "state to {to}, nonce 0");
                        for (g, gr) in s.groups.iter().enumerate() {
                            assert!(gr.members.contains(&gr.leader), "leader not a member");
                            let l = *self.leaders.entry((g, gr.bal)).or_insert(gr.leader);
                            assert_eq!(l, gr.leader, "two leaders for group {g} bal {}", gr.bal);
                        }
                        self.states.insert(s.version, s);
                    }
                    _ => {}
                }
            }
        }

        fn finish(&self) {
            let mut g = self.grants.clone();
            g.sort();
            for w in g.windows(2) {
                assert!(w[0].1 <= w[1].0, "revision granted twice: {w:?}");
            }
            // Epoch order: max rev of epochs <= e is below min rev of epoch e+1.
            let mut by_ep: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
            for &(f, e, ep) in &g {
                let x = by_ep.entry(ep).or_insert((f, e));
                *x = (x.0.min(f), x.1.max(e));
            }
            let mut hi = 0;
            for (ep, (lo, end)) in by_ep {
                assert!(lo >= hi, "epoch {ep} granted {lo} below earlier epochs' {hi}");
                hi = hi.max(end);
            }
            let mut prev: Option<&ClusterState> = None;
            for s in self.states.values() {
                if let Some(p) = prev {
                    for (g, (a, b)) in p.groups.iter().zip(&s.groups).enumerate() {
                        assert!(b.bal >= a.bal, "ballot decreased");
                        assert!(b.members.contains(&b.leader), "group {g} leader not a member");
                        if b.members != a.members && s.version == p.version + 1 {
                            // One change at a time, prev = old members, fenced by a ballot bump.
                            assert!(
                                a.prev.is_empty() && b.prev == a.members && b.bal > a.bal,
                                "g{g} {a:?} -> {b:?}"
                            );
                        }
                        if b.leader != a.leader {
                            assert!(
                                b.bal > a.bal,
                                "group {g} leader changed without a ballot bump"
                            );
                        }
                    }
                    assert!(s.seq.ep >= p.seq.ep && s.seq.res >= p.seq.res, "seq regressed");
                }
                prev = Some(s);
            }
        }
    }

    pub(super) fn run(seed: u64) -> (u64, u64, u64, [u64; 6]) {
        let n = C + N;
        let mut sim = new_sim(seed, N, 6, false);
        sim.faults = Faults { drop: 50, dup: 30, max_delay: [20, 150][seed as usize % 2] };
        let mut ck = Check::default();
        let mut req = 0;
        let mut removed = None;
        let fault_end = 5_000 + sim.rng.below(10_000);
        // Directed cuts / pauses only on these seeds: the others keep their schedule.
        let asym = !super::cluster_dst::NOCUTPAUSE.get() && seed / 2 % 2 == 1;
        // [one-way, bridge, primary paused past its lease, of which deposed meanwhile, cut drops,
        // step-downs]
        let mut stats = [0u64; 6];
        let mut paused = None;
        // A stepping-down coordinator: it exits once deposed or at the deadline (`coordinator::run`).
        // Only on every 4th seed: frequent primary changes hide lease bugs (131) on the others.
        let mut quit: Option<(NodeId, u64)> = None;
        let sigterm = seed % 4 == 3;
        while sim.now < fault_end {
            let t = sim.now + 1 + sim.rng.below(20);
            sim.run_until(t);
            // Coordinators that sent a register message (a lease renewal may be in flight).
            let reg: u64 = (sim.out.iter())
                .filter(|o| matches!(o.2.1, Msg::Reg(_)))
                .map(|o| 1 << o.1)
                .fold(0, |a, b| a | b);
            ck.see(&mut sim);
            let ep = ck.states.values().last().map_or(0, |s| s.seq.ep);
            if let Some((until, e)) = paused
                && sim.now >= until
            {
                stats[3] += (ep > e) as u64;
                paused = None;
            }
            if let Some((q, until)) = quit
                && (sim.now >= until || !matches!(sim.node(q), Some(P::Coord(x)) if x.on))
            {
                sim.crash(q);
                quit = None;
            }
            let c = sim.rng.below(C as u64) as NodeId;
            let node = (C as u64 + sim.rng.below(N as u64)) as NodeId;
            let down =
                |s: &Sim<P>, r: std::ops::Range<usize>| r.filter(|&i| !s.up(i as NodeId)).count();
            match sim.rng.below(100) {
                // A wipe while all others vote (else a second failure could block recovery).
                0..2 if (0..C as NodeId)
                    .all(|i| i == c || matches!(sim.node(i), Some(P::Coord(x)) if x.voting()))
                    && sim.rng.chance(300) =>
                {
                    sim.wipe(c)
                }
                0..2 if down(&sim, 0..C) < 1 => sim.crash(c),
                2..5 if !sim.up(c) => sim.restart(c),
                5..6 if down(&sim, C..n) < 2 => sim.crash(node),
                6..8 if !sim.up(node) => sim.restart(node),
                8..9 => sim.side = (0..n).map(|_| sim.rng.below(2) as u8).collect(),
                9..11 => sim.side = vec![0; n],
                11 if removed.is_none() => {
                    removed = Some(node);
                    let from = C as NodeId + (node + 1) % N as NodeId;
                    for to in 0..C as NodeId {
                        let msg = Msg::Admin(Admin::Remove(node), 0);
                        sim.with(from, |_, _| vec![Action::Send { to, msg }]);
                    }
                }
                11..80 if sim.up(node) => {
                    req += 1;
                    let m = if sim.rng.chance(700) {
                        Msg::Next {
                            group: sim.rng.below(6) as u32,
                            bal: 1,
                            req,
                            n: 1 + sim.rng.below(4) as u32,
                        }
                    } else {
                        Msg::Position { req }
                    };
                    sim.with(node, |_, _| vec![Action::Send { to: c, msg: m }]);
                }
                // One-way / bridge partitions among coordinators and nodes.
                80..82 if asym => stats[sim.asym_cut(c) as usize] += 1,
                82..86 if asym => sim.cut = vec![0; n],
                // The primary pauses past its sequencer lease (GC, SIGSTOP) while the rest go on;
                // (87..89) right after a register send, e.g. mid lease renewal (bug 131).
                k @ 86..89 if asym && paused.is_none() => {
                    let mut on = |i| matches!(sim.node(i), Some(P::Coord(c)) if c.on);
                    let p = (0..C as NodeId).find(|&i| on(i));
                    if let Some(p) = p.filter(|&p| k == 86 || (reg >> p) & 1 == 1) {
                        let until = sim.now + SEQ_LEASE + 1 + sim.rng.below(2 * SEQ_LEASE);
                        sim.paused[p as usize] = until;
                        paused = Some((until, ep));
                        stats[2] += 1;
                    }
                }
                // SIGTERM to the primary (a rolling restart).
                89 if sigterm
                    && quit.is_none()
                    && matches!(sim.node(c), Some(P::Coord(x)) if x.on) =>
                {
                    let stepped_down = sim.with(c, |p, _| {
                        let P::Coord(x) = p else { unreachable!() };
                        x.step_down();
                        vec![]
                    });
                    if stepped_down {
                        quit = Some((c, sim.now + 2_000));
                        stats[5] += 1;
                    }
                }
                _ => {}
            }
        }
        stats[4] = sim.cut_drops;
        let last = heal(&mut sim, &mut ck, quit.map(|q| q.0), removed, req, 6_000);
        let moved = ck.leaders.keys().filter(|k| k.1 > 1).count() as u64;
        (sim.trace, moved, last.seq.ep, stats)
    }

    /// Heals for `t` ms (the stepping-down coordinator `quit` exits, perfect network, all
    /// coordinators up; crashed nodes stay down) and checks liveness: one primary, every group led by
    /// an up node, no stuck changes, a grant to every live node not `removed` within `t / 3`;
    /// then the history (`Check::finish`). Returns the last state.
    fn heal(
        sim: &mut Sim<P>,
        ck: &mut Check,
        quit: Option<NodeId>,
        removed: Option<NodeId>,
        mut req: u64,
        t: u64,
    ) -> ClusterState {
        let n = sim.side.len();
        if let Some(q) = quit {
            sim.crash(q);
        }
        sim.faults = Faults::default();
        sim.side = vec![0; n];
        sim.cut = vec![0; n];
        for i in 0..C as NodeId {
            if !sim.up(i) {
                sim.restart(i);
            }
        }
        // A dead member's 3s timeout starts at takeover, not at network heal.
        // It can trigger a fresh replacement in the very last tick (seed 474).
        // Distinguish that from a stuck change and bound its completion below.
        let deadline = sim.now + t;
        let settle = 10 * sim.tick_every;
        sim.run_until(deadline - settle);
        ck.see(sim);
        // Track each joint configuration itself: a new replacement may
        // immediately follow a completed one, even within the same sample.
        let mut joint = BTreeMap::new();
        let mut check_changes = |sim: &Sim<P>, ck: &Check| {
            let Some(state) = ck.states.values().next_back() else { return };
            for (i, gr) in state.groups.iter().enumerate() {
                if gr.prev.is_empty() {
                    joint.remove(&i);
                    continue;
                }
                let cfg = (&gr.prev, &gr.members);
                let (old, current, since) = joint
                    .entry(i)
                    .or_insert_with(|| (gr.prev.clone(), gr.members.clone(), sim.now));
                if (&*old, &*current) != cfg {
                    *old = gr.prev.clone();
                    *current = gr.members.clone();
                    *since = sim.now;
                }
                assert!(sim.now < *since + settle, "group {i} change not finished: {gr:?}");
            }
        };
        check_changes(sim, ck);
        while sim.now < deadline {
            sim.run_until(deadline.min(sim.now + sim.tick_every));
            ck.see(sim);
            check_changes(sim, ck);
        }
        let prim: Vec<NodeId> = (0..C as NodeId)
            .filter(|&i| matches!(sim.node(i), Some(P::Coord(c)) if c.on))
            .collect();
        assert_eq!(prim.len(), 1, "primaries after heal: {prim:?}");
        let last = ck.states.values().last().expect("no state").clone();
        assert_eq!(last.seq.owner, prim[0]);
        for (g, gr) in last.groups.iter().enumerate() {
            // Unless every up member is removed (two crashes + a removal): no eligible leader.
            let ok = |m: &NodeId| sim.up(*m) && removed != Some(*m);
            if gr.members.iter().any(ok) {
                assert!(sim.up(gr.leader), "group {g} leader {} is down", gr.leader);
            }
        }
        // A removed node is dropped from `nodes`: its requests are no longer served.
        let live: Vec<NodeId> =
            (C as NodeId..n as NodeId).filter(|&i| sim.up(i) && removed != Some(i)).collect();
        // An expired owner can still be `on` while its renewal is in flight.
        // A takeover drops its queue, a canceled drain can silently drop
        // one request. As in Group::tick, keep the request ID for retries
        // on the same ballot, so slow answers still count.
        let until = sim.now + t / 3;
        let mut sent = None;
        let mut retry = 0;
        while sim.now < until {
            let state = ck.states.values().next_back().unwrap();
            let (to, bal) = (state.seq.owner, state.groups[0].bal);
            if (sent != Some((state.seq.ep, bal)) || sim.now >= retry) && to < C as NodeId {
                for &i in &live {
                    assert!(sim.with(i, |node, _| {
                        let P::Node(f) = node else { unreachable!() };
                        if sent.is_some() && f.waiting.is_none() {
                            return vec![];
                        }
                        let req = match f.waiting {
                            Some((b, r)) if b == bal => r,
                            _ => {
                                req += 1;
                                f.waiting = Some((bal, req));
                                req
                            }
                        };
                        let msg = Msg::Next { group: 0, bal, req, n: 64 };
                        vec![Action::Send { to, msg }]
                    }));
                }
                sent = Some((state.seq.ep, bal));
                retry = sim.now + 4 * crate::repl::group::PERIOD;
            }
            sim.run_until(until.min(sim.now + sim.tick_every));
            ck.see(sim);
            check_changes(sim, ck);
        }
        for &i in &live {
            let Some(P::Node(f)) = sim.node(i) else { unreachable!() };
            assert!(sent.is_some() && f.waiting.is_none(), "node {i} got no grant after heal");
        }
        // Do not extend the grant deadline to accommodate a new change.
        while ck.states.values().next_back().unwrap().groups.iter().any(|g| !g.prev.is_empty()) {
            assert!(sim.now < until + settle, "membership did not settle");
            sim.run_until(sim.now + sim.tick_every);
            ck.see(sim);
            check_changes(sim, ck);
        }
        ck.finish();
        ck.states.values().next_back().unwrap().clone()
    }

    #[derive(Clone, Copy, Debug)]
    enum A {
        /// The next step in order: the earliest message in flight is delivered, else time passes.
        Sim(Move),
        /// Any other (budgeted): a message out of order or duplicated, time passing over messages.
        Late(Move),
        /// The fake node asks coordinator `c` for a revision (true) or the epoch.
        Ask(NodeId, bool),
        /// `c` is cut off from the other coordinators (nodes still reach it) until the heal.
        Cut(NodeId),
        /// `c` pauses (GC, SIGSTOP) for `PAUSE`.
        Pause(NodeId),
        /// `c` crashes and restarts.
        Crash(NodeId),
        /// SIGTERM: `c` steps down (it exits at the heal).
        Quit(NodeId),
    }

    const PAUSE: u64 = 2_500;

    /// Exhaustive scope (`explore`) of the sequencer lease: 3 coordinators, the primary's clock
    /// 4% slow and the others' 4% fast, over one group of two quiet fake nodes. From `at` ms on,
    /// messages are delivered in order and time passes for `ms`, with up to `left` = [requests,
    /// cuts or pauses, crashes, step-downs, reorders] (requests of either kind to any coordinator)
    /// at any step. After every step each coordinator is asked for a position. Every reached world
    /// then loses its messages in flight, heals and checks.
    fn scope((left, at, ms): ([u64; 5], u64, u64)) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
        move |path| scope_at(left, at, ms, path)
    }

    fn scope_at(mut left: [u64; 5], at: u64, ms: u64, path: &[u8]) -> (u64, usize) {
        let mut sim = new_sim(0, 2, 1, true);
        sim.tracing = false;
        sim.tick_every = 200;
        // Coordinator 2 boots as the primary.
        sim.rate[..C].copy_from_slice(&[1040, 1040, 960]);
        sim.run_until(at);
        // The backups restart and hear the primary before their first tick: no boot read left
        // contending with the primary's renewals (it never wins: the primary's ballots tie higher).
        let s = (sim.node(2).and_then(|p| match p {
            P::Coord(c) => c.state.clone(),
            _ => None,
        }))
        .unwrap();
        for b in 0..2 {
            sim.crash(b);
            sim.restart(b);
            sim.with(b, |p, now| p.handle(now, 2, Msg::State(s.clone())));
        }
        // Requests arrive at once; replies are dropped (their send is what is checked).
        sim.cut[..C].iter_mut().for_each(|c| *c |= 1 << C);
        let (until, mut quit, mut req) = (at + ms, None, 0);
        let mut ck = Check::default();
        let probe = |sim: &mut Sim<P>, ck: &mut Check| {
            for c in 0..C as NodeId {
                sim.with(c, |p, now| p.handle(now, C as NodeId, Msg::Position { req: 0 }));
            }
            ck.see(sim);
        };
        probe(&mut sim, &mut ck);
        let acts = |sim: &Sim<P>, l: [u64; 5]| {
            let m = sim.moves(until, l[4] > 0);
            // Messages due now (not deferred by a pause) before time passes.
            let due = |m: &Move| matches!(m, Move::Deliver((t, _)) if *t <= sim.now + 1);
            let i = (m.iter().position(due)).or(matches!(m.first(), Some(Move::Tick)).then_some(0));
            let mut a: Vec<_> = (m.into_iter().enumerate())
                .map(|(j, m)| if Some(j) == i { A::Sim(m) } else { A::Late(m) })
                .filter(|a| l[4] > 0 || matches!(a, A::Sim(_)))
                .collect();
            for c in 0..C as NodeId {
                let ask = l[0] > 0 && sim.up(c) && sim.paused[c as usize] <= sim.now;
                a.extend(ask.then_some([A::Ask(c, true), A::Ask(c, false)]).into_iter().flatten());
                a.extend((l[1] > 0).then_some([A::Cut(c), A::Pause(c)]).into_iter().flatten());
                a.extend((l[2] > 0).then_some(A::Crash(c)));
                a.extend((l[3] > 0).then_some(A::Quit(c)));
            }
            a
        };
        for &x in path {
            match acts(&sim, left)[x as usize] {
                A::Sim(m) => sim.play(m, until),
                A::Late(m) => {
                    sim.play(m, until);
                    left[4] -= 1;
                }
                A::Ask(c, next) => {
                    req += 1;
                    let msg = match next {
                        true => Msg::Next { group: 0, bal: 1, req, n: 1 },
                        false => Msg::Epoch { req },
                    };
                    sim.with(c, |p, now| p.handle(now, C as NodeId, msg));
                    left[0] -= 1;
                }
                A::Cut(c) => {
                    for o in (0..C).filter(|&o| o != c as usize) {
                        sim.cut[o] |= 1 << c;
                        sim.cut[c as usize] |= 1 << o;
                    }
                    left[1] -= 1;
                }
                A::Pause(c) => {
                    sim.paused[c as usize] = sim.now + PAUSE;
                    left[1] -= 1;
                }
                A::Crash(c) => {
                    sim.crash(c);
                    sim.restart(c);
                    quit = quit.filter(|&q| q != c);
                    left[2] -= 1;
                }
                A::Quit(c) => {
                    // A paused process cannot execute a graceful step-down.
                    // It is still terminated by the supervisor at the heal.
                    sim.with(c, |node, _| {
                        let P::Coord(x) = node else { unreachable!() };
                        x.step_down();
                        vec![]
                    });
                    quit = Some(c);
                    left[3] -= 1;
                }
            }
            probe(&mut sim, &mut ck);
        }
        // With a limited reorder budget, equal message multisets can have
        // different futures. Include delivery order, deadlines and pauses.
        let schedule: Vec<_> = sim.events.iter().map(|((at, _), e)| (at, e)).collect();
        let fp = fingerprint(&(
            sim.now,
            sim.rng.0,
            &sim.nodes,
            &sim.durable,
            &sim.cut,
            &sim.paused,
            schedule,
            &ck,
            left,
            quit,
            req,
        ));
        let n = acts(&sim, left).len();
        sim.lose();
        heal(&mut sim, &mut ck, quit, None, req, 3_000);
        (fp, n)
    }

    /// ([requests, cuts or pauses, crashes, step-downs, reorders], start, ms of ticks);
    /// `TENON_MC_FULL`: the larger scopes.
    fn scopes() -> Vec<([u64; 5], u64, u64)> {
        let mut s = vec![([0, 1, 0, 0, 0], 1_406, 3_000), ([0, 0, 1, 0, 0], 1_406, 1_900)];
        if super::full() {
            s.extend([
                ([1, 1, 0, 0, 0], 1_406, 3_000),
                ([1, 1, 0, 1, 0], 1_406, 1_500),
                ([0, 1, 1, 0, 1], 1_406, 1_900),
            ]);
        }
        s
    }

    #[test]
    fn coord_grants_after_recovery() {
        // A step-down and a long pause close to the sequencer lease boundary.
        let mut path = [0; 98];
        path[0] = 12;
        path[3] = 9;
        path[89] = 4;
        scope_at([1, 1, 0, 1, 0], 1_406, 1_500, &path);

        // Backup reads during takeover can preempt a renewal, even when
        // the network is healthy again. Outstanding grants must still finish.
        let mut path = [0; 71];
        path[0] = 11;
        path[41] = 9;
        path[43] = 2;
        scope_at([1, 1, 0, 1, 0], 1_406, 1_500, &path);
        let mut path = [0; 79];
        path[1] = 15;
        path[34] = 4;
        path[68] = 2;
        scope_at([1, 1, 0, 1, 0], 1_406, 1_500, &path);
    }

    #[test]
    fn coord_explore() {
        for s in scopes() {
            assert_eq!(explore(scope(s)), None, "scope {s:?}");
        }
    }

    /// Injected bugs, each caught by some exploration scope.
    #[test]
    #[ignore]
    fn coord_explore_bugs() {
        let bugs = [36, 37, 39, 124, 131, 208];
        let missed = super::mutants(&bugs, 0..1, |_| {
            for s in scopes() {
                assert_eq!(explore(scope(s)), None, "scope {s:?}");
            }
        });
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }

    #[test]
    fn fresh_spare_finishes_a_reconfiguration() {
        let mut sim = new_sim(0, 4, 1, false);
        let mut ck = Check::default();
        sim.run_until(3_000);
        ck.see(&mut sim);
        let s = ck.states.values().next_back().unwrap();
        let owner = s.seq.owner;
        let group = &s.groups[0];
        let old = group.members.clone();
        let removed = *old.iter().find(|&&n| n != group.leader).unwrap();
        let spare = *s.nodes.keys().find(|n| !old.contains(n)).unwrap();
        assert!(matches!(sim.node(spare), Some(P::Node(f)) if f.version > 0));
        sim.with(spare, |_, _| {
            vec![Action::Send { to: owner, msg: Msg::Admin(Admin::Remove(removed), 0) }]
        });
        let last = heal(&mut sim, &mut ck, None, Some(removed), 0, 6_000);
        assert!(ck.states.values().any(|s| s.groups[0].prev == old));
        assert!(last.nodes[&removed].dead);
        assert!(last.groups[0].members.contains(&spare));
        assert!(!last.groups[0].members.contains(&removed));
    }

    #[test]
    fn coord_safe_and_live() {
        let stats = std::cell::Cell::new((0, 0));
        let asym = std::cell::Cell::new([0; 6]);
        let runs = for_seeds(2000, |seed| {
            let (_, moved, ep, a) = run(seed);
            let (m, e) = stats.get();
            stats.set((m + moved, e + ep));
            asym.set(std::array::from_fn(|i| asym.get()[i] + a[i]));
        });
        let (m, e) = stats.get();
        let a = asym.get();
        eprintln!(
            "leader changes {m}, epochs {e}, oneway/bridge/paused/deposed/drops/step-downs {a:?}"
        );
        if runs == 1 {
            return;
        }
        assert!(m > 0 && e > 0, "faults never exercised takeover or leader change");
        let on = !super::cluster_dst::NOCUTPAUSE.get();
        assert!(!on || a.iter().all(|&x| x > 0), "cuts/pauses never exercised");
    }

    #[test]
    fn coord_deterministic() {
        assert_eq!(run(3), run(3));
    }
}

mod register_dst {
    //! DST for the CASPaxos register: concurrent increments / conditional increments / reads under
    //! network faults, minority crashes, disk wipes and partitions; then heal and check
    //! linearizability.

    use super::{Faults, Move, Process, Sim, explore, fingerprint, for_seeds};
    use crate::repl::register::{
        Acceptor, Act, Change, Join, Msg, Node, Outcome, TIMEOUT, UNKNOWN,
    };
    use crate::repl::{Action, NodeId};
    use std::collections::BTreeMap;

    const EARLY_VOTE: &str = "non-voter promised or accepted a ballot";

    impl Process for Node {
        type Msg = Msg;
        type Durable = Acceptor;
        type Out = (u64, Outcome);
        fn handle(
            &mut self,
            now: u64,
            from: NodeId,
            msg: Msg,
        ) -> Vec<Action<Msg, Acceptor, Self::Out>> {
            // Even a promise ignored by the proposer is an illegal vote. In
            // particular a wiped node must never promise its own recovery.
            let voting = self.acceptor.join == Join::Vote && self.witnessed();
            let actions = Node::handle(self, now, from, msg);
            if !voting {
                assert!(
                    !actions.iter().any(|a| matches!(
                        a,
                        Action::Send { msg: Msg::Promise(..) | Msg::Accepted(..), .. }
                    )),
                    "{EARLY_VOTE}"
                );
            }
            wrap(actions)
        }
        fn tick(&mut self, now: u64) -> Vec<Action<Msg, Acceptor, Self::Out>> {
            wrap(Node::tick(self, now))
        }
    }

    fn wrap(acts: Vec<Act>) -> Vec<Action<Msg, Acceptor, (u64, Outcome)>> {
        acts.into_iter()
            .map(|a| match a {
                Action::Send { to, msg } => Action::Send { to, msg },
                Action::Persist(d) => Action::Persist(d),
                Action::Done { id, result } => Action::Done { id, result: (id, result) },
            })
            .collect()
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Kind {
        Inc,
        IncIfEven,
        Read,
    }

    fn dec(v: &[u8]) -> u64 {
        v.try_into().map_or(0, u64::from_be_bytes)
    }

    fn change(kind: Kind) -> Change {
        Box::new(move |v| {
            let x = dec(v);
            match kind {
                Kind::Read => Ok(v.to_vec()),
                Kind::IncIfEven if x % 2 == 1 => Err(x.to_string()),
                _ => Ok((x + 1).to_be_bytes().to_vec()),
            }
        })
    }

    #[derive(Debug)]
    struct Op {
        kind: Kind,
        start: u64,
        end: Option<u64>,
        /// Value written (successful increments) or observed (reads, failed conditionals).
        val: u64,
        write: bool,
    }

    fn new_sim(seed: u64, n: usize) -> Sim<Node> {
        let peers: Vec<NodeId> = (0..n as NodeId).collect();
        Sim::new(
            seed,
            n,
            Box::new(move |id, d, rng| {
                let rng = crate::repl::Rng(rng.next_u64());
                Node::new(id, peers.clone(), d.cloned().unwrap_or_default(), rng)
            }),
        )
    }

    fn submit(
        sim: &mut Sim<Node>,
        ops: &mut BTreeMap<u64, Op>,
        busy: &mut [Option<u64>],
        node: NodeId,
        kind: Kind,
    ) {
        let id = ops.len() as u64;
        if sim.with(node, |p, now| wrap(p.proposer.propose(now, id, change(kind)))) {
            ops.insert(id, Op { kind, start: sim.now, end: None, val: 0, write: false });
            busy[node as usize] = Some(id);
        }
    }

    fn collect(sim: &mut Sim<Node>, ops: &mut BTreeMap<u64, Op>, busy: &mut [Option<u64>]) {
        for (t, node, (id, r)) in sim.out.drain(..) {
            let op = ops.get_mut(&id).unwrap();
            op.end = Some(t);
            match r {
                Ok(v) => (op.val, op.write) = (dec(&v), op.kind != Kind::Read),
                Err(e) if e == UNKNOWN => op.end = None,
                Err(e) => op.val = e.parse().unwrap(),
            }
            busy[node as usize] = None;
        }
    }

    /// Returns (trace, final value, [one-way, bridge, pauses, cut drops, wipes]).
    fn run(seed: u64) -> (u64, u64, [u64; 5]) {
        let n = [3, 5][seed as usize % 2];
        let mut sim = new_sim(seed, n);
        let max_delay = [40, 300][seed as usize / 2 % 2];
        sim.faults = Faults { drop: 100, dup: 50, max_delay };
        let mut ops = BTreeMap::new();
        let mut busy = vec![None; n];
        let fault_end = 5_000 + sim.rng.below(10_000);
        // Directed cuts / pauses only on these seeds: the others keep their schedule.
        let asym = !super::cluster_dst::NOCUTPAUSE.get() && seed / 4 % 2 == 1;
        let (mut stats, mut wiped) = ([0u64; 5], vec![false; n]);
        while sim.now < fault_end {
            let t = sim.now + 1 + sim.rng.below(30);
            sim.run_until(t);
            collect(&mut sim, &mut ops, &mut busy);
            let node = sim.rng.below(n as u64) as NodeId;
            match sim.rng.below(100) {
                0..6 if (0..n as NodeId).filter(|&i| !sim.up(i)).count() < n / 2 => {
                    sim.crash(node);
                    busy[node as usize] = None;
                }
                6..10 if !sim.up(node) => sim.restart(node),
                // A wipe while all others are up and none is recovering from a wipe (a second
                // failure could block recovery); maybe before they voted (genesis).
                67 if (0..n as NodeId).all(|i| {
                    let vote = |p: &Node| p.acceptor.join == Join::Vote;
                    i == node || sim.node(i).is_some_and(|p| !wiped[i as usize] || vote(p))
                }) =>
                {
                    wiped[node as usize] = true;
                    sim.wipe(node);
                    busy[node as usize] = None;
                    stats[4] += 1;
                }
                10..12 => sim.side = (0..n).map(|_| sim.rng.below(2) as u8).collect(),
                12..14 => sim.side = vec![0; n],
                14..60 if busy[node as usize].is_none() && sim.up(node) => {
                    let kind = [Kind::Inc, Kind::IncIfEven, Kind::Read][sim.rng.below(3) as usize];
                    submit(&mut sim, &mut ops, &mut busy, node, kind);
                }
                60..62 if asym => stats[sim.asym_cut(node) as usize] += 1,
                62..66 if asym => sim.cut = vec![0; n],
                66 if asym && sim.paused.iter().all(|&u| u <= sim.now) => {
                    sim.paused[node as usize] = sim.now + 500 + sim.rng.below(2_000);
                    stats[2] += 1;
                }
                _ => {}
            }
        }
        stats[3] = sim.cut_drops;
        let fin = heal(&mut sim, &mut ops, &mut busy);
        (sim.trace, fin, stats)
    }

    /// Heals (everything up, perfect network), completes all pending ops and a final read, and
    /// checks linearizability; returns the final value.
    fn heal(sim: &mut Sim<Node>, ops: &mut BTreeMap<u64, Op>, busy: &mut [Option<u64>]) -> u64 {
        let n = busy.len();
        sim.faults = Faults::default();
        sim.side = vec![0; n];
        sim.cut = vec![0; n];
        sim.paused = vec![0; n];
        for i in 0..n as NodeId {
            if !sim.up(i) {
                sim.restart(i);
            }
        }
        let deadline = sim.now + 50_000;
        while busy.iter().any(|b| b.is_some()) {
            sim.run_until(sim.now + 100);
            collect(sim, ops, busy);
            assert!(sim.now < deadline, "no progress after heal");
        }
        // The final read can still end UNKNOWN (its accept preempted by a stale in-flight prepare
        // from before the heal); a read is idempotent, so retry until it has a value.
        let deadline = sim.now + 50_000;
        let last = loop {
            submit(sim, ops, busy, 0, Kind::Read);
            let last = ops.len() as u64 - 1;
            while busy[0].is_some() {
                sim.run_until(sim.now + 100);
                collect(sim, ops, busy);
                assert!(sim.now < deadline, "no progress after heal");
            }
            if ops[&last].end.is_some() {
                break last;
            }
        };
        let fin = ops[&last].val;
        check(ops, fin);
        // A recovered majority can serve that read with a permanently
        // stranded acceptor. Verify all voters, not just the proposer.
        while (0..n as NodeId).any(|i| sim.node(i).unwrap().acceptor.join != Join::Vote) {
            assert!(sim.now < deadline, "acceptor failed to rejoin after heal");
            sim.run_until(sim.now + 100);
        }
        fin
    }

    fn check(ops: &BTreeMap<u64, Op>, fin: u64) {
        let done: Vec<&Op> = ops.values().filter(|o| o.end.is_some()).collect();
        let writes: Vec<u64> = done.iter().filter(|o| o.write).map(|o| o.val).collect();
        let mut uniq = writes.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), writes.len(), "two writes produced the same value");
        let unknown =
            ops.values().filter(|o| o.end.is_none() && o.kind != Kind::Read).count() as u64;
        assert!(
            fin >= writes.len() as u64 && fin - writes.len() as u64 <= unknown,
            "final {fin} vs acked {}",
            writes.len()
        );
        for o in &done {
            assert!(o.val <= fin, "value {} beyond final {fin}", o.val);
            match (o.kind, o.write) {
                (Kind::IncIfEven, true) => assert!(o.val % 2 == 1, "conditional inc from odd"),
                (Kind::IncIfEven, false) => assert!(o.val % 2 == 1, "conditional failed on even"),
                _ => {}
            }
            // Real time: anything that finished before `o` started is ordered before it.
            for p in &done {
                if p.end.unwrap() <= o.start {
                    if o.write {
                        assert!(o.val > p.val, "write {} after {} in real time", o.val, p.val);
                    } else {
                        assert!(o.val >= p.val, "stale read {} after {}", o.val, p.val);
                    }
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum A {
        Sim(Move),
        Crash(NodeId),
        Wipe(NodeId),
        Submit(NodeId, Kind),
        Heal,
    }

    /// A scope's next event (`None`: at any node): an op (of any kind; at a given node, an
    /// increment), a crash or a wipe (the node restarts at once), a duplicate delivery, or a heal
    /// (all in flight is lost; the wiped node restarts, ticks and rejoins).
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Submit(Option<NodeId>),
        Crash,
        Wipe(Option<NodeId>),
        Dup,
        Heal,
    }
    use Step::*;

    fn heal_wiped(
        sim: &mut Sim<Node>,
        ops: &mut BTreeMap<u64, Op>,
        busy: &mut [Option<u64>],
        wiped: Option<NodeId>,
    ) {
        sim.lose();
        let Some(i) = wiped else { return };
        sim.restart(i);
        sim.with(i, |p, now| wrap(Node::tick(p, now)));
        let end = sim.now + 10_000;
        while sim.node(i).unwrap().acceptor.join != Join::Vote {
            sim.run_until(sim.now + 10);
            collect(sim, ops, busy);
            assert!(sim.now < end, "no rejoin");
        }
    }

    /// Exhaustive scope (`explore`): 3 voters booted for `boot` ms, then the `steps` in order, any
    /// delivery order and losses, and ticks for `ms`. Ops start only while all vote;
    /// deliveries take no time (time passes with ticks and op ends), so their orders merge. Every
    /// reached world then heals the wiped node, heals all and checks.
    fn scope(
        (boot, ms, steps): (u64, u64, &'static [Step]),
    ) -> impl Fn(&[u8]) -> (u64, usize) + Send + Sync {
        move |path| scope_at(boot, ms, steps, path)
    }

    const WRONG_INCARNATION: &str = "completed without a quorum of same-incarnation accepts";

    fn scope_at(boot: u64, ms: u64, steps: &[Step], path: &[u8]) -> (u64, usize) {
        const N: usize = 3;
        let mut sim = new_sim(0, N);
        sim.tracing = false;
        sim.tick_every = 50;
        sim.run_until(boot);
        let until = sim.now + ms;
        let (mut ops, mut busy) = (BTreeMap::new(), vec![None; N]);
        let (mut k, mut wiped) = (0, None);
        // One proposal, no retries or recovery ballots. A crash preserves the promise on
        // disk, so linearizability alone can't tell if the proposer counted the new process's
        // reply (211). Check the delivered replies independently of the proposer's state.
        let audit = ms == 0 && matches!(steps, [Submit(_), Crash]);
        let mut promises = [None; N];
        let mut accepts = [false; N];
        let acts = |sim: &mut Sim<Node>, busy: &[Option<u64>], k: usize| {
            let next = steps.get(k).copied();
            let dup = matches!(next, Some(Dup));
            let mut a: Vec<_> = sim.moves(until, dup).into_iter().map(A::Sim).collect();
            let vote = (0..N as NodeId).all(|i| sim.node(i).unwrap().acceptor.join == Join::Vote);
            for i in 0..N as NodeId {
                let at = |n: Option<NodeId>| n.is_none_or(|n| n == i);
                match next {
                    Some(Submit(n)) if at(n) && vote && busy[i as usize].is_none() => {
                        let kinds = [Kind::Inc, Kind::IncIfEven, Kind::Read];
                        let kinds = &kinds[..if n.is_some() { 1 } else { 3 }];
                        a.extend(kinds.iter().map(|&k| A::Submit(i, k)));
                    }
                    Some(Crash) => a.push(A::Crash(i)),
                    Some(Wipe(n)) if at(n) => a.push(A::Wipe(i)),
                    _ => {}
                }
            }
            a.extend(matches!(next, Some(Heal)).then_some(A::Heal));
            a
        };
        for &c in path {
            let a = acts(&mut sim, &busy, k)[c as usize];
            k += !matches!(a, A::Sim(Move::Tick | Move::Deliver(_))) as usize;
            match a {
                A::Sim(m) => {
                    let t = sim.now;
                    if audit
                        && let Move::Deliver(key) = m
                        && let super::Ev::Msg { from, msg, .. } = &sim.events[&key]
                    {
                        let i = *from as usize;
                        match msg {
                            Msg::Promise(b, inc, ..)
                                if promises.iter().flatten().count() <= N / 2 =>
                            {
                                promises[i] = Some((*b, *inc));
                            }
                            Msg::Accepted(b, inc) if promises[i] == Some((*b, *inc)) => {
                                accepts[i] = true;
                            }
                            _ => {}
                        }
                    }
                    sim.play(m, until);
                    if audit && !sim.out.is_empty() {
                        assert!(
                            accepts.iter().filter(|&&a| a).count() > N / 2,
                            "{WRONG_INCARNATION}"
                        );
                    }
                    if !matches!(m, Move::Tick) && sim.out.is_empty() {
                        sim.now = t;
                    }
                }
                A::Crash(i) => {
                    sim.crash(i);
                    sim.restart(i);
                    busy[i as usize] = None;
                }
                A::Wipe(i) => {
                    sim.wipe(i);
                    sim.restart(i);
                    (busy[i as usize], wiped) = (None, Some(i));
                }
                A::Submit(i, kind) => submit(&mut sim, &mut ops, &mut busy, i, kind),
                A::Heal => heal_wiped(&mut sim, &mut ops, &mut busy, wiped.take()),
            }
            collect(&mut sim, &mut ops, &mut busy);
        }
        let fp =
            fingerprint(&(sim.fp(), &ops, &busy, k, wiped, audit.then_some((promises, accepts))));
        let n = acts(&mut sim, &busy, k).len();
        heal_wiped(&mut sim, &mut ops, &mut busy, wiped);
        heal(&mut sim, &mut ops, &mut busy);
        (fp, n)
    }

    /// (boot ms, ms of ticks, steps); `TENON_MC_FULL`: also the larger scopes.
    fn scopes() -> Vec<(u64, u64, &'static [Step])> {
        let s: [(u64, u64, &[Step]); 9] = [
            (1000, 300, &[Submit(None)]),
            (1000, 0, &[Submit(None), Crash]),
            (1000, 0, &[Submit(None), Wipe(None)]),
            (1000, 0, &[Submit(None), Dup]),
            (1000, 100, &[Submit(None), Crash]),
            (1000, 300, &[Submit(None), Wipe(None)]),
            (1000, 0, &[Submit(None), Crash, Wipe(None), Dup]),
            // A wipe with a promise in flight. The recovery grace period now exceeds this
            // tick budget; the crash scope above checks incarnation matching directly.
            (1000, 100, &[Submit(Some(2)), Wipe(Some(0)), Submit(Some(1))]),
            // Genesis enlists in flight (seed 0: of nodes 0 and 2, at 51 ms): the nodes listing
            // node 0 are wiped before they enlist, rejoin, then node 0 is (bug 209).
            (51, 0, &[Wipe(Some(1)), Heal, Wipe(Some(2)), Heal, Submit(Some(0)), Wipe(Some(0))]),
        ];
        s[..if super::full() { 9 } else { 4 }].to_vec()
    }

    #[test]
    fn register_explore() {
        for s in scopes() {
            assert_eq!(explore(scope(s)), None, "scope {s:?}");
        }
    }

    /// Injected bugs, each caught by some exploration scope (nightly, with `TENON_MC_FULL`).
    #[test]
    #[ignore]
    fn register_explore_bugs() {
        let bugs = [206, 207, 209, 210, 211];
        let only = super::selected_bug(&[&bugs]);
        let mut missed = vec![];
        for b in bugs {
            if only != 0 && only != b {
                continue;
            }
            let expected = match b {
                206 | 210 => EARLY_VOTE,
                211 => WRONG_INCARNATION,
                _ => "final 0 vs acked 1",
            };
            let mut caught = false;
            // Try the relevant fault first, before exploring unrelated
            // combinations. The clean exploration still covers every scope.
            let mut cases = scopes();
            cases.sort_by_key(|&(_, _, steps)| {
                !matches!(
                    (b, steps),
                    (206 | 207 | 210, [Submit(_), Wipe(_)])
                        | (209, [Wipe(_), Heal, Wipe(_), Heal, ..])
                        | (211, [Submit(_), Crash])
                )
            });
            for s in cases {
                crate::repl::BUG.set(b);
                let failure = explore(scope(s));
                crate::repl::BUG.set(0);
                if let Some((path, msg)) = failure {
                    assert_eq!(msg, expected, "bug {b}, scope {s:?}, path {path:?}");
                    // A mutation can change the available deliveries (209), so the same
                    // choice indices need not be valid in the clean model. Check its scope.
                    assert_eq!(explore(scope(s)), None, "unmutated scope {s:?}");
                    eprintln!("bug {b}: {msg}, scope {s:?}, path {path:?}");
                    caught = true;
                    break;
                }
            }
            if !caught {
                missed.push(b);
            }
        }
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }

    #[test]
    fn register_linearizable() {
        let st = std::cell::Cell::new([0; 5]);
        let runs = for_seeds(200, |seed| {
            let a = run(seed).2;
            st.set(std::array::from_fn(|i| st.get()[i] + a[i]));
        });
        let s = st.get();
        eprintln!("oneway/bridge/pauses/drops/wipes {s:?}");
        let on = !super::cluster_dst::NOCUTPAUSE.get();
        if runs > 1 {
            assert!(
                s[4] > 0 && (!on || s.iter().all(|&x| x > 0)),
                "cuts/pauses/wipes never exercised"
            );
        }
    }

    /// A stalled fsync delays every vote past the initial timeout. Require an actual decision
    /// before removing the delay, then lose the proposer on the event that released its ack.
    #[test]
    fn slow_acceptors_do_not_livelock() {
        for_seeds(8, |seed| {
            let mut sim = new_sim(seed, 3);
            sim.run_until(1_000);
            sim.slow = Some(|m| match m {
                Msg::Promise(..) | Msg::Accepted(..) => TIMEOUT * 3 / 2,
                _ => 0,
            });
            let (mut ops, mut busy) = (BTreeMap::new(), [None; 3]);
            submit(&mut sim, &mut ops, &mut busy, 0, Kind::Inc);
            let deadline = sim.now + 20_000;
            while sim.out.is_empty() {
                assert!(sim.step() && sim.now < deadline, "no decision with slow votes");
            }
            collect(&mut sim, &mut ops, &mut busy);
            assert_eq!(ops[&0].end, Some(sim.now), "uncertain decision");
            sim.wipe(0);
            sim.lose();
            sim.slow = None;
            assert_eq!(heal(&mut sim, &mut ops, &mut busy), 1);
        });
    }

    /// Injected join bugs: 206 a non-voting acceptor votes, 207 a joiner listed by another enlists
    /// instead of recovering (209, relisting, 210, a joiner voting in its recovery, and 211, an
    /// accept from a restarted promiser, are checked by `register_explore_bugs`).
    #[test]
    fn register_wipe_bugs() {
        // Include the duplicate-write schedule at 1556 under 207.
        let missed = super::mutants(&[206, 207], super::mutant_seeds(2_200), run);
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }

    #[test]
    fn wiped_voter_recovers_before_enlisting() {
        for seed in [108, 872, 1556, 1688, 2128, 18016] {
            run(seed);
        }
        crate::repl::BUG.set(207);
        let failure = std::panic::catch_unwind(|| run(18016));
        crate::repl::BUG.set(0);
        assert_eq!(super::panic_msg(&*failure.unwrap_err()), "write 3 after 6 in real time");
    }

    #[test]
    fn register_deterministic() {
        assert_eq!(run(7), run(7));
    }

    /// The final read ended UNKNOWN (accept preempted by a pre-heal in-flight prepare) and was
    /// checked as value 0.
    #[test]
    fn register_final_read_unknown() {
        for seed in [11569706, 17170014] {
            run(seed);
        }
    }
}

mod regress {
    //! Historic failing seeds (each failed on some commit and was fixed), replayed exactly: test,
    //! seed, membership mode (`TENON_SIM_MEMBERSHIP`).

    use super::check::Kv;
    use super::cluster_dst::{MEMBERSHIP, NOCUTPAUSE, run_with};
    use super::{coord_dst, group_dst, obj_dst, stream_dst, watch_dst};
    use crate::node::machine::ObjMachine;

    const OBJ: &str = "obj_dst";
    const OBJ_T: &str = "obj_dst_turnover";
    const OBJ_R: &str = "obj_dst_repartition";
    const OBJ_RT: &str = "obj_dst_repartition_turnover";
    const OBJ_MOVE: &str = "obj_dst_move+b";
    const CL: &str = "cluster_dst";
    const CL_RT: &str = "cluster_dst_cross_group_rt";
    const CL_T: &str = "cluster_dst_turnover";
    const WATCH: &str = "watch_dst";
    const STREAM: &str = "stream_dst";
    const COORD: &str = "coord_safe_and_live";
    const GROUP: &str = "group_dst";

    /// Historic schedules keep client retries and disk errors off, unlike current object sweeps.
    /// Only `+b` schedules use directed cuts / pauses and rare-path bias.
    fn replay(test: &str, s: u64, membership: bool) {
        let base = test.trim_end_matches("+b");
        let old_membership = MEMBERSHIP.replace(membership);
        let old_nocutpause = NOCUTPAUSE.replace(base == test);
        let r = std::panic::catch_unwind(|| match base {
            OBJ => obj_dst::run(s, s.is_multiple_of(2)),
            OBJ_T => drop(run_with::<ObjMachine>(s, true, true, false)),
            OBJ_R => drop(run_with::<ObjMachine>(s, s.is_multiple_of(2), false, true)),
            "obj_dst_move" => drop(run_with::<ObjMachine>(s, false, false, true)),
            OBJ_RT => drop(run_with::<ObjMachine>(s, true, true, true)),
            CL => drop(super::cluster_dst::run(s, false)),
            "cluster_dst_mixed" => super::cluster_dst::run_mixed(s),
            CL_RT => drop(super::cluster_dst::run(s, true)),
            CL_T => drop(run_with::<Kv>(s, true, true, false)),
            WATCH => watch_dst::run(s),
            STREAM => stream_dst::run(s),
            COORD => drop(coord_dst::run(s)),
            GROUP => drop(group_dst::run(s)),
            _ => unreachable!("{test}"),
        });
        MEMBERSHIP.set(old_membership);
        NOCUTPAUSE.set(old_nocutpause);
        if let Err(e) = r {
            eprintln!("historic seed failed: {test} seed {s} membership {membership}");
            std::panic::resume_unwind(e);
        }
    }

    const SEEDS: &[(&str, u64, bool)] = &[
        (OBJ_RT, 2219, false),
        (OBJ_RT, 36368, false),
        (OBJ_RT, 36368, true),
        (OBJ_RT, 47295, false),
        (OBJ_RT, 47677, false),
        (OBJ_RT, 619, false),
        (OBJ_RT, 1590, false),
        (OBJ_RT, 4219, false),
        (OBJ_RT, 1117, false),
        (OBJ_RT, 1117, true),
        (OBJ_RT, 2415, false),
        (OBJ_RT, 4488, false),
        (OBJ_RT, 4706, false),
        (OBJ_RT, 208, false),
        (OBJ_RT, 1258, false),
        (OBJ_RT, 1335, false),
        (OBJ_T, 1335, false),
        (OBJ_R, 51822, true),
        (OBJ_R, 37105, true),
        (OBJ_R, 39542, true),
        (OBJ_R, 40701, true),
        (OBJ_R, 41839, true),
        (OBJ_R, 43740, true),
        (OBJ_R, 883, true),
        (OBJ_R, 2784, true),
        (OBJ_R, 1818, true),
        (OBJ, 49934, false),
        (OBJ, 49934, true),
        (OBJ, 327, true),
        (CL_RT, 150, false),
        ("cluster_dst+b", 74140, false),
        (WATCH, 5646, false),
        (WATCH, 16487, true),
        (WATCH, 1453, true),
        ("watch_dst+b", 253860, false),
        ("watch_dst+b", 273610, false),
        ("watch_dst+b", 8181636, false),
        ("watch_dst+b", 20291268, false),
        (STREAM, 8408, false),
        (COORD, 6091, false),
        (COORD, 6837, false),
        (GROUP, 113, false),
        // `log hole` on reload: a paged replica drop let its WALs go while its `m` still stood.
        ("obj_dst_repartition_turnover+b", 6, false),
        // `no progress after heal`: a 2nd admin removal while no coordinator held the state;
        // a Phase 1 snapshot from a tombstoned member; tombstoned + restarted replicas (same epoch)
        // that served no snapshot.
        ("cluster_dst+b", 153290, false),
        (CL, 94928, false),
        ("cluster_dst+b", 3382864, false),
        // Former mutant witnesses retained after changes to scheduling and state layout.
        (CL_RT, 720, false),
        (CL_RT, 423, false),
        ("watch_dst+b", 132, true),
        ("watch_dst+b", 15, true),
        ("watch_dst+b", 34, true),
        (CL_RT, 30, false),
        ("watch_dst+b", 122, true),
        (CL_RT, 151, false),
        ("watch_dst+b", 135, true),
        ("watch_dst+b", 684, true),
        ("watch_dst+b", 1, true),
        ("watch_dst+b", 202, true),
        ("watch_dst+b", 165, true),
        ("obj_dst+b", 35, false),
        ("watch_dst+b", 111, false),
        ("obj_dst+b", 104, false),
        ("watch_dst+b", 97, true),
        ("obj_dst+b", 191, false),
        ("watch_dst+b", 90, true),
        (OBJ, 2, false),
        ("watch_dst+b", 735, true),
        (OBJ, 1860, false),
        (OBJ, 3900, false),
        (CL_RT, 2880, false),
        (OBJ, 8, false),
        (CL_RT, 2904, false),
        (CL_RT, 84, false),
        ("watch_dst+b", 3092, true),
        (OBJ, 1, false),
        (OBJ, 11485, false),
        // Before draining grants for elective moves and combining handoff with replacement.
        (CL_RT, 744, false),
        ("obj_dst+b", 371, false),
        ("watch_dst+b", 2101, true),
        (OBJ, 17, false),
        (OBJ, 0, false),
        (OBJ, 6, false),
        (OBJ, 99, false),
        (OBJ, 30, false),
        ("watch_dst+b", 1492, true),
        (OBJ, 3, false),
        // Before explicit outgoing-leader drain acknowledgments.
        (CL_RT, 8052, false),
        (OBJ, 4, false),
        (OBJ, 28, false),
        ("watch_dst+b", 3674, true),
        ("watch_dst+b", 2354, true),
        // Before preferring an existing follower as the snapshot source.
        ("cluster_dst+b", 1813, false),
        ("cluster_dst_mixed+b", 6, false),
        (CL_RT, 43, false),
        ("watch_dst+b", 3498, true),
        (OBJ, 18, false),
    ];

    #[test]
    fn historic_seeds() {
        for &(test, seed, membership) in SEEDS {
            replay(test, seed, membership);
        }
    }

    /// Pinned seeds that pass normally and detect the corresponding injected bug.
    /// Rare-path bias and slow snapshot chunks are needed for some of these scenarios.
    const SEED_MUTANTS: &[(u8, &str, u64, bool)] = &[
        (14, "cluster_dst+b", 16351, false), // counting an unsynced vote breaks agreement
        (22, "cluster_dst+b", 0, false),     // follower applied the same merge twice
        (24, OBJ_MOVE, 0, false),            // point read before old-owner Seal
        (25, OBJ_MOVE, 25, false),           // prune before every source member seals
        (27, OBJ_MOVE, 78, false),           // log GC / snapshots during repartition
        (42, OBJ_MOVE, 6, false),            // joiner booted from an empty base
        (73, "cluster_dst_mixed+b", 24, false), // two joiners waiting for snapshots
        (124, CL_RT, 16062, false),          // later write receives a lower revision
        // (127: since the coordinator's leader balancing no OBJ_RT / OBJ_R seed in 0..300000
        // reaches it; `wm_round_bugs` catches it.)
        (114, "obj_dst+b", 455, false),
        // (129 at obj_dst+b 8426 needed a leader asking a snapshot of itself, now never (bug 136,
        // seed 10884174); no obj_dst+b seed in 0..20000, obj_dst_repartition+b (membership) or
        // cluster_dst+b in 0..4000 reaches it: the group unit test covers it.)
        // (131 at coord_safe_and_live+b 194 until pushed fences; no seed in 0..4000 reaches it
        // since: `coord::tests::lease_starts_at_write_start` covers it.)
        // A merger subscribed locally keeps a sub across a batch gap.
        (94, "watch_dst+b", 16071, true),
        // Cross-group transactions (`obj_dst::obj_txn_bugs`).
        // A repeated Prepare after commit lets Finish count an index member twice.
        (140, OBJ, 3, false),
        (141, OBJ, 3, false),
        (142, OBJ, 16044, false),
        (143, OBJ, 1, false),
        // A snapshot raises the horizon during a queued scan.
        (102, OBJ, 6, false),
        // Declared indexes (`obj_dst::obj_index_bugs`).
        (144, OBJ, 48, false),
        (145, OBJ, 12, false),
        (146, OBJ, 3, false),
    ];

    fn catches<R>(b: u8, run: impl FnOnce() -> R) -> bool {
        crate::repl::BUG.set(b);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        crate::repl::BUG.set(0);
        let Err(e) = r else { return false };
        let msg = super::panic_msg(&*e);
        match b {
            14 => msg.contains("Agreement g"),
            22 => msg.contains("LSM data != committed replay"),
            24 => msg.contains("served g") && msg.contains("before g"),
            25 => msg.contains("pruned epoch") && msg.contains("before g"),
            27 => msg.contains("membership not settled:"),
            42 => msg.contains("joined without a snapshot"),
            73 => msg.contains("multiple pending joiners:"),
            94 => msg.contains("publish (S=") && msg.contains("!= committed"),
            102 => msg.contains("scan returned a stale horizon"),
            114 => msg.contains(" nonce ") && msg.contains(" != "),
            124 => msg.contains("real-time order:"),
            140 | 146 => msg.contains(" counts ") && msg.contains(", has "),
            141 => msg.starts_with("tx ") && msg.contains(": applied ") && msg.contains(" of "),
            142 | 143 => msg.contains("uid changed"),
            144 => msg.contains(": index condition on ") && msg.contains(" broken at "),
            145 => msg.starts_with("rev ") && msg.contains(" has "),
            _ => panic!("no expected invariant for pinned bug {b}"),
        }
    }

    /// Search `TENON_MUT_FROM..TENON_MUT_SEEDS` with the pinned membership and bias settings.
    /// `BUG=94 cargo test -j6 --profile ci --lib find_witness -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn find_witness() {
        let bug = super::env("BUG", 0);
        let &(b, test, _, membership) = SEED_MUTANTS
            .iter()
            .find(|&&(b, ..)| u64::from(b) == bug)
            .expect("set BUG to a pinned mutant");
        let seed = super::mutant_seeds(5000)
            .find(|&s| catches(b, || replay(test, s, membership)))
            .unwrap_or_else(|| panic!("not caught: {b}"));
        replay(test, seed, membership);
        eprintln!("witness: {b} {test} seed {seed} membership {membership}");
    }

    #[test]
    fn seed_mutants() {
        let mut missed = vec![];
        for &(b, test, seed, membership) in SEED_MUTANTS {
            replay(test, seed, membership);
            if !catches(b, || replay(test, seed, membership)) {
                missed.push((b, test, seed, membership));
            }
        }
        assert!(missed.is_empty(), "not caught: {missed:?}");
    }
}
