use super::super::{Config, Store};
use super::{Core, CoreIn, CoreRx, MOp, fair, in_group};
use crate::obj::{self, Ctx, Op};
use crate::repl::coord::Epoch;
use crate::store::SimDisk;
use crate::store::disk::{DiskOp, Hook, Hooked};
use crate::store::{Lsm, Mutation, Options};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

impl Core {
    fn run(self, lsm: Lsm, rx: CoreRx) {
        Self::run_cells(lsm, vec![(self, rx)]);
    }
}

impl CoreRx {
    // Unlike a driver turn, the test needs a full timeout even if the park wakes early.
    fn recv_timeout(&self, wait: Duration) -> Result<CoreIn, RecvTimeoutError> {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.recv(left) {
                Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
                r => return r.map(fair::Input::message),
            }
        }
    }
}

#[test]
fn shared_state_allocates_memberships_only_on_home_core() {
    use super::{C, ClusterState, CoreIn, Frame, coord, normalized};
    let st = std::sync::Arc::new(ClusterState {
        version: 7,
        nodes: (0..96).map(|n| (n, Default::default())).collect(),
        groups: (0..384)
            .map(|g| coord::Group {
                home: g / 2,
                members: vec![1, 2, 3],
                prev: vec![1, 2, 4],
                new: vec![3],
                ..Default::default()
            })
            .collect(),
        seq: coord::Seq { ep: 2, owner: 9, res: 100 },
        cut: [0; 2],
        topo: vec![coord::Epoch { e: 1, ranges: vec![(0, 0)] }],
    });
    let mut allocated = 0;
    for idx in 0..8 {
        let input = CoreIn::State(9, st.clone());
        let CoreIn::Frame(9, Frame::Coord(C::State(got))) = normalized(input, idx, 8) else {
            panic!("expected state frame");
        };
        let mut expected = (*st).clone();
        for gr in &mut expected.groups {
            if gr.home as usize % 8 != idx {
                gr.members.clear();
                gr.prev.clear();
            }
        }
        assert_eq!(got, expected);
        for gr in got.groups {
            allocated +=
                usize::from(gr.members.capacity() > 0) + usize::from(gr.prev.capacity() > 0);
        }
    }
    assert_eq!(allocated, 2 * 384);
}

/// A replay past the frame budget goes out as consecutive frames that each fit, chain by
/// `prev`, and carry the start first and the wm last.
#[test]
fn replay_split_under_budget() {
    let big = super::Ev::from(vec![0; super::FRAME_BYTES / 3]);
    let e = super::super::stream::Events {
        sid: 1,
        g: 0,
        typ: "t".into(),
        start: Some(4),
        prev: 4,
        events: (5..12).map(|r| (r, big.clone())).collect(),
        wm: 20,
    };
    let fs = super::split(e);
    assert!(fs.len() > 1);
    let (mut prev, mut revs) = (4, vec![]);
    for (i, f) in fs.iter().enumerate() {
        let n: usize = f.events.iter().map(|e| e.1.len()).sum();
        assert!(n <= super::FRAME_BYTES && !f.events.is_empty());
        assert_eq!(f.start, (i == 0).then_some(4));
        assert_eq!(f.wm, if i + 1 == fs.len() { 20 } else { 0 });
        assert_eq!(f.prev, prev);
        prev = f.events.last().unwrap().0;
        revs.extend(f.events.iter().map(|e| e.0));
    }
    assert_eq!(revs, (5..12).collect::<Vec<_>>());
}

/// Commit samples stay ~100 ms apart and never claim a rev committed earlier than it was.
#[test]
fn samples_are_bounded_and_conservative() {
    let (t0, mut s) = (std::time::Instant::now(), std::collections::VecDeque::new());
    for i in 0..10_000u64 {
        super::sample(&mut s, t0 + Duration::from_millis(i), i);
    }
    assert!((90..=110).contains(&s.len()), "{}", s.len());
    for (t, rev) in &s {
        assert!(*t >= t0 + Duration::from_millis(*rev));
    }
    let h = super::advance(&mut s, Some(t0 + Duration::from_secs(5)), 0);
    assert!(h.is_some_and(|h| h <= 5000), "{h:?}");
}

/// A send wakes a core parked on its empty inbox at once (not at the end of its wait); an
/// empty inbox times out; dropped senders disconnect it.
#[test]
fn inbox_send_wakes_a_parked_core() {
    let (tx, rx) = super::inbox();
    let (ready, start) = std::sync::mpsc::channel();
    let core = std::thread::spawn(move || {
        // A send racing the pre-park recheck can leave a token for the next wait.
        std::thread::current().unpark();
        let wait = Duration::from_millis(20);
        let t = std::time::Instant::now();
        assert!(matches!(rx.recv_timeout(wait), Err(RecvTimeoutError::Timeout)));
        assert!(t.elapsed() >= wait, "{:?}", t.elapsed());
        ready.send(()).unwrap();
        for _ in 0..200 {
            let t = std::time::Instant::now();
            let m = rx.recv_timeout(Duration::from_secs(60));
            assert!(matches!(m, Ok(CoreIn::Horizon(..))));
            assert!(t.elapsed() < Duration::from_secs(30), "lost wake-up");
        }
        // A disconnect is seen within the wait.
        loop {
            match rx.recv_timeout(Duration::from_millis(10)) {
                Err(RecvTimeoutError::Timeout) => {}
                r => return r,
            }
        }
    });
    start.recv().unwrap();
    for i in 0..200 {
        // Some sends find the core parked, some running.
        if i % 2 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        tx.send(advance(i)).unwrap();
    }
    drop(tx);
    let end = core.join().unwrap();
    assert!(matches!(end, Err(RecvTimeoutError::Disconnected)));
}

fn advance(h: u64) -> CoreIn {
    CoreIn::Horizon(h, tokio::sync::oneshot::channel().0)
}

/// Fails every sync once `fail` is set: a raised horizon must never be used before it is durable.
fn fail_sync(sim: SimDisk, fail: Arc<AtomicBool>) -> Hooked<impl Hook> {
    Hooked::new(sim, move |op, _| {
        if op == DiskOp::Sync && fail.load(Ordering::Relaxed) {
            return Err(io::Error::other("sync failed"));
        }
        Ok(())
    })
}

fn create(name: &str) -> Op {
    let key = obj::Key {
        tenant: String::new(),
        group: obj::BUILTIN_GROUP.into(),
        plural: "tenonnamespaces".into(),
        ns: String::new(),
        name: name.into(),
    };
    Op::Create { key, object: serde_json::json!({"metadata": {"name": name}}) }
}

/// Runs one core synchronously over `disk` on pre-queued inputs: it becomes leader of group 0
/// (State + Ep from coordinator 9), handles `ins` in the same drain batch, then shuts down.
fn run_core(disk: SimDisk, ins: Vec<CoreIn>) -> u64 {
    run_core_pressure(disk, ins, false)
}

fn test_core(out: tokio::sync::mpsc::UnboundedSender<super::CoreOut>) -> super::Core {
    super::Core {
        pressure: Default::default(),
        idx: 0,
        cores: 1,
        id: 1,
        coords: vec![9],
        retention: Duration::from_secs(3600),
        start: std::time::Instant::now(),
        out,
        horizon: Default::default(),
        nonce: 0,
        net: None,
    }
}

fn run_core_pressure(disk: SimDisk, ins: Vec<CoreIn>, pressure: bool) -> u64 {
    use crate::repl::coord::{ClusterState, Group, Msg as C, Seq};
    use crate::repl::host::Frame;
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let core = test_core(out);
    core.pressure.store(pressure, Ordering::Relaxed);
    let horizon = core.horizon.clone();
    let lsm = Lsm::open(Box::new(disk), Options::new(obj::merge, obj::filter)).unwrap();
    let (tx, rx) = super::inbox();
    let groups = vec![Group {
        members: vec![1],
        prev: vec![],
        new: vec![],
        leader: 1,
        bal: 1,
        home: 0,
        void: (0, 0),
        skip: (0, 0),
        lo: 0,
    }];
    let seq = Seq { ep: 1, owner: 9, res: 0 };
    let st = ClusterState {
        version: 1,
        nodes: [(1, Default::default())].into(),
        groups,
        seq,
        cut: [0; 2],
        topo: vec![],
    };
    tx.send(CoreIn::Frame(9, Frame::Coord(C::State(st)))).unwrap();
    tx.send(CoreIn::Frame(9, Frame::Coord(C::Ep { req: 1, ep: 1 }))).unwrap();
    ins.into_iter().for_each(|m| tx.send(m).unwrap());
    let (stop, _r) = tokio::sync::oneshot::channel();
    tx.send(CoreIn::Shutdown(stop)).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| core.run(lsm, rx)));
    horizon.load(Ordering::Relaxed)
}

/// A leader's vote and the other cells' Accepted/Pong share a sync, even though
/// completing the leader appends a lazy commit. An EIO must stop the entire core.
#[test]
fn shared_sync_gates_all_cells() -> io::Result<()> {
    use super::machine::Submit;
    use crate::repl::coord::{ClusterState, Group, Msg as C, Seq};
    use crate::repl::group::{Entry, Msg as G};
    use crate::repl::host::{Frame, data_nonce};
    use crate::store::Disk;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::oneshot;

    const CELLS: u32 = 16;
    let revs: Vec<u64> = (1..=CELLS).map(|c| 10 * u64::from(c)).collect();
    for (fail, reserved) in [(false, false), (true, false), (true, true)] {
        let sim = SimDisk::new(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let armed = Arc::new(AtomicBool::new(false));
        let running = armed.clone();
        let disk = Hooked::new(sim.clone(), move |op, _| {
            if op == DiskOp::Sync && running.load(Ordering::Relaxed) {
                count.fetch_add(1, Ordering::Relaxed);
                if fail {
                    return Err(io::Error::other("shared sync EIO"));
                }
            }
            Ok(())
        });
        let mut l = Lsm::open(Box::new(disk), Options::new(obj::merge, obj::filter))?;
        l.cells(CELLS);
        let bell = Arc::default();
        let (out, mut frames) = tokio::sync::mpsc::unbounded_channel();
        let mut replies = None;
        let mut inputs = vec![];
        let mut stops = vec![];
        for cell in 0..CELLS {
            l.select(cell);
            data_nonce(&mut l)?;
            let (tx, rx) = super::inbox_on(Arc::clone(&bell));
            let leader = if cell == 0 { 1 } else { 2 };
            let members = if cell == 0 { vec![1] } else { vec![1, 2, 3] };
            let state = ClusterState {
                version: 1,
                nodes: members.iter().map(|&m| (m, Default::default())).collect(),
                groups: vec![Group { members, leader, bal: 1, ..Default::default() }],
                seq: Seq { ep: 1, owner: 9, res: 0 },
                cut: [0; 2],
                topo: vec![],
            };
            let coord = |m| tx.send(CoreIn::Frame(9, Frame::Coord(m))).unwrap();
            coord(C::State(state));
            if cell == 0 {
                coord(C::Ep { req: 1, ep: 1 });
                let (write, reply) = oneshot::channel();
                let (read, rows) = oneshot::channel();
                replies = Some((reply, rows));
                let mut ctx = Ctx::default();
                ctx.ident.groups.push("system:masters".into());
                let op = create("shared");
                let key = op.key().data();
                let submit = MOp::Op(Arc::new(Submit { op, ctx, exp: vec![] }));
                tx.send(CoreIn::Op(0, submit, write)).unwrap();
                coord(C::Grant { group: 0, bal: 1, req: 2, ep: 1, first: 10, n: 1, cut: [0; 2] });
                tx.send(CoreIn::Read(0, vec![key], read)).unwrap();
            } else {
                let ents = vec![Entry { rev: revs[cell as usize], data: None }];
                let accept = G::Accept { bal: 1, from: 0, ents, commit: 0, gc: 0 };
                for m in [accept, G::Ping { bal: 1, id: 42 }] {
                    tx.send(CoreIn::Frame(2, Frame::Group(0, m))).unwrap();
                }
            }
            let (stop, ack) = oneshot::channel();
            tx.send(CoreIn::Shutdown(stop)).unwrap();
            stops.push(ack);
            inputs.push((test_core(out.clone()), rx));
        }
        let (mut reply, mut rows) = replies.unwrap();
        let base = sim.size("wal.0")?;
        if reserved {
            sim.write_at("wal.0", base, &vec![0; 128 << 10])?;
            sim.sync("wal.0")?;
        }
        armed.store(true, Ordering::Relaxed);
        let run = || super::Core::drive(l, inputs, Duration::MAX);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(result.is_err(), fail);
        let mut votes = vec![];
        while let Ok((_, _, frame)) = frames.try_recv() {
            if let Frame::Group(0, msg) = frame {
                votes.push(msg);
            }
        }
        for mut ack in stops {
            assert_eq!(ack.try_recv().is_ok(), !fail);
        }
        if fail {
            assert!(votes.is_empty());
            assert!(reply.try_recv().is_err() && rows.try_recv().is_err());
            let panic = result.unwrap_err();
            assert!(
                panic
                    .downcast_ref::<String>()
                    .unwrap()
                    .contains("WAL sync failed: shared sync EIO")
            );
        } else {
            assert_eq!(votes.len(), (CELLS as usize - 1) * 2);
            for pair in votes.chunks(2) {
                assert!(matches!(pair, [G::Accepted { len: 1, .. }, G::Pong { id: 42, .. }]));
            }
            assert_eq!(reply.try_recv().unwrap().unwrap()[0].record.rev, 10);
            assert!(rows.try_recv().unwrap().unwrap()[0].is_some());
        }
        // Every tear of the failed write must leave a prefix; after success all
        // cells' votes survive. Logical group and slot numbers collide on purpose.
        let mut len = 0;
        if fail {
            sim.clone_state().crash_with(&mut |n| {
                len = n - 1;
                Some(0)
            });
            assert!(len > 0 && len < 128 << 10);
        }
        let mut seen = vec![false; revs.len() + 1];
        for cut in 0..=len {
            let image = sim.clone_state();
            image.crash_with(&mut |n| Some(if n == len + 1 { cut } else { 0 }));
            let mut l = Lsm::open(Box::new(image), Options::new(obj::merge, obj::filter))?;
            l.cells(CELLS);
            let mut recovered = vec![];
            for cell in 0..CELLS {
                l.select(cell);
                for (_, puts) in l.take_log(|_| true)? {
                    for (_, v) in puts {
                        let entry = crate::repl::decode::<Entry>(&v).unwrap();
                        assert_eq!(entry.rev, revs[cell as usize]);
                        recovered.push(entry.rev);
                    }
                }
            }
            assert!(revs.starts_with(&recovered));
            seen[recovered.len()] = true;
        }
        assert!(seen[revs.len()]);
        assert!(seen[..revs.len()].iter().all(|&v| v == fail));
    }
    Ok(())
}

#[test]
fn disk_pressure_reserve_and_recovery() {
    let flag = super::disk_pressure(&[]).unwrap();
    assert!(!flag.load(Ordering::Relaxed));
    let mut last = [None];
    for (total, limit) in [(1 << 30, 1 << 28), (6 << 30, 1 << 30), (100 << 30, 10 << 30)] {
        for free in [0, limit, limit + 1] {
            super::update_pressure(&flag, &mut last, [Some((total, free))]);
            assert_eq!(flag.load(Ordering::Relaxed), free <= limit);
        }
    }
}

#[test]
fn disk_pressure_tracks_each_root_across_sample_errors() {
    let flag = AtomicBool::new(false);
    let mut last = [None; 2];
    let small = Some((6 << 30, 2 << 30));
    let large = Some((100 << 30, 11 << 30));
    // More free bytes than the small disk, but below its own 10 GiB reserve.
    let low = Some((100 << 30, 9 << 30));
    for (samples, expected) in [
        ([small, low], true),
        ([small, None], true),
        ([None, large], false),
        ([Some((6 << 30, 0)), large], true),
        ([None, large], true),
        ([small, large], false),
    ] {
        super::update_pressure(&flag, &mut last, samples);
        assert_eq!(flag.load(Ordering::Relaxed), expected, "{samples:?}");
    }
}

#[test]
fn disk_pressure_leader_refuses_but_control_advances() {
    use super::machine::Submit;
    let op = MOp::Op(Arc::new(Submit { op: create("a"), ctx: Ctx::default(), exp: vec![] }));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let ins = vec![CoreIn::Op(0, op, tx), advance(10)];
    assert_eq!(run_core_pressure(SimDisk::new(1), ins, true), 10);
    let err = rx.blocking_recv().unwrap().unwrap_err();
    assert_eq!(err.code, 429);
    assert!(err.message.contains(super::DISK_FULL));
}

#[test]
fn disk_pressure_preserves_deletes_and_repair() {
    use super::machine::{Item, Step, Submit};
    use super::needs_space;
    let submit = |op| Arc::new(Submit { op, ctx: Ctx::default(), exp: vec![] });
    let key = create("a").key().clone();
    let del = submit(Op::Delete { key: key.clone(), uid: None, rv: None });
    assert!(!needs_space(&MOp::Op(del.clone())));
    assert!(!needs_space(&MOp::Seal(1)));
    let mut update = submit(Op::Update { key, object: serde_json::Value::Null, rv: None });
    assert!(needs_space(&MOp::Op(update.clone())));
    Arc::get_mut(&mut update).unwrap().ctx.ident.user = "system:tenon-namespace-controller".into();
    assert!(!needs_space(&MOp::Op(update)));
    let decide =
        |commit| Step::Decide { tx: 1, primary: vec![0].into(), commit, parts: vec![], until: 10 };
    let txn = |step, items| needs_space(&MOp::Txn { step, items });
    let write = Item::Write(submit(create("b")));
    let change = |join| Item::Change((vec![1].into(), join, false));
    for step in [Step::One, Step::Prepare { tx: 1, primary: vec![0].into() }, decide(true)] {
        let mut items = vec![Item::Cond(vec![0], 1), Item::Write(del.clone()), change(false)];
        assert!(!txn(step.clone(), items.clone()));
        assert!(txn(step.clone(), vec![change(true)]));
        items.push(write.clone());
        assert!(txn(step, items));
    }
    for step in [
        decide(false),
        Step::Finish { tx: 1, at: 2, keys: vec![] },
        Step::Forget { tx: 1, primary: vec![0].into() },
    ] {
        assert!(!txn(step, vec![write.clone()]));
    }
}

fn with_bug<T>(b: u8, f: impl FnOnce() -> T) -> T {
    crate::repl::BUG.with(|x| x.set(b));
    let r = f();
    crate::repl::BUG.with(|x| x.set(0));
    r
}

/// A raised horizon is durable before it is used and survives a crash; with a
/// failing sync it is never used. Injected bugs 101 (use before sync) and 103 (not loaded
/// at restart) are caught.
#[test]
fn horizon_durable_before_use_and_monotone_across_restart() {
    let check = |b: u8| {
        with_bug(b, || {
            let disk = SimDisk::new(1);
            run_core(disk.clone(), vec![advance(10)]);
            disk.crash();
            let h = run_core(disk, vec![]);
            let fail = Arc::new(AtomicBool::new(false));
            let d2 = SimDisk::new(2);
            run_core(d2.clone(), vec![]);
            let hf = {
                let f = fail_sync(d2, fail.clone());
                let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
                let horizon = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let core = super::Core {
                    pressure: Default::default(),
                    idx: 0,
                    cores: 1,
                    id: 1,
                    coords: vec![9],
                    retention: Duration::from_secs(3600),
                    start: std::time::Instant::now(),
                    out,
                    horizon: horizon.clone(),
                    nonce: 0,
                    net: None,
                };
                let lsm = Lsm::open(Box::new(f), Options::new(obj::merge, obj::filter));
                // (`Lsm::open` syncs what it recovers: fail only the later syncs.)
                fail.store(true, Ordering::Relaxed);
                let (tx, rx) = super::inbox();
                tx.send(advance(10)).unwrap();
                let run = || core.run(lsm.unwrap(), rx);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
                horizon.load(Ordering::Relaxed)
            };
            (h, hf)
        })
    };
    assert_eq!(check(0), (10, 0));
    assert_ne!(check(101), (10, 0), "bug 101 (use before sync) not caught");
    assert_ne!(check(103), (10, 0), "bug 103 (not loaded at restart) not caught");
}

/// A scan's reply carries the horizon read after the scan, so a tombstone hidden by a
/// raise between the scan's arrival and its execution is covered (`R < horizon` -> 410).
#[test]
fn scan_horizon_read_after_scan() {
    let run = |b: u8| {
        with_bug(b, || {
            let disk = SimDisk::new(1);
            let mut lsm =
                Lsm::open(Box::new(disk.clone()), Options::new(obj::merge, obj::filter)).unwrap();
            let k = obj::type_index_key("t", 5);
            lsm.write(vec![Mutation::Put(k, vec![obj::DELETED, 0, 0, 0, 0, 0])]).unwrap();
            lsm.sync().unwrap();
            drop(lsm);
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            let end = obj::prefix_end(&obj::type_prefix("t"));
            let scan = CoreIn::Scan(0, 0, obj::type_prefix("t"), end, 10, tx);
            run_core(disk, vec![scan, advance(6)]);
            let (rows, h) = rx.try_recv().unwrap().unwrap();
            // A resume from R = 4 needs the D-marker at rev 5: either it is there or R < h.
            rows.len() == 1 || 4 < h
        })
    };
    assert!(run(0), "L3 violated");
    assert!(!run(102), "bug 102 (horizon read before the scan) not caught");
}

#[tokio::test]
async fn failed_sync_never_replies_or_advances_latest() {
    let fail = Arc::new(AtomicBool::new(false));
    let cfg = Config {
        id: 1,
        data: vec![],
        retention: Duration::from_secs(3600),
        cores: 1,
        coords: vec![],
        disks: vec![Box::new(fail_sync(SimDisk::new(1), fail.clone()))],
    };
    let store = Store::start(cfg, None).unwrap();
    store.op(create("a"), masters()).await.unwrap();
    store.fresh(0).await.unwrap();
    let latest = store.latest();
    fail.store(true, Ordering::Relaxed);
    assert!(store.op(create("b"), masters()).await.is_err(), "failed sync acknowledged");
    store.shutdown().await;
    assert_eq!(store.latest(), latest, "failed sync must not become visible");
}

/// RP-3 (apply gate): on a follower, split sibling 1 commits k@20 (epoch 1) before the
/// local replica of old owner 0 applied its older k@5 and its Seal. The shared row must end
/// at rev 20; with the gate off (bug 104) the lagging old owner overwrites it.
#[test]
fn apply_gate_keeps_newer_row() {
    use crate::node::machine::{Batch, Fx};
    use crate::repl::coord::Epoch;
    use crate::repl::group::{Entry, Msg as G};
    use crate::repl::host::Frame;
    let t = vec![
        Epoch { e: 0, ranges: vec![(0, 0)] },
        Epoch { e: 1, ranges: vec![(0, 0), (1 << 63, 1)] },
    ];
    let ctx = masters();
    let name = (0..)
        .map(|i| format!("n{i}"))
        .find(|n| super::owner(&t[1].ranges, &create(n).key().data()) == 1)
        .unwrap();
    let ent = |rev: u64, e: u64| {
        let op = create(&name);
        let r = obj::evaluate(&op, &ctx, None, rev, "t").unwrap();
        let new = obj::encode_record(&r.record);
        let key = op.key().data();
        let muts = vec![(0, key.clone().into(), new.clone().into())];
        let fx = vec![Fx { rev, key, old: None, new, muts }];
        let data = crate::repl::encode(&Batch { e, fx, muts: vec![] });
        Entry { rev, data: Some(data) }
    };
    let run = |b: u8| {
        with_bug(b, || {
            let (mut host, lsm) = host2(t.clone());
            let acc = |g, ents, commit| {
                let m = G::Accept { bal: 1, from: 0, ents, commit, gc: 0 };
                Frame::Group(g, m)
            };
            // Old owner 0: k@5 and Seal(1) accepted, not yet committed here.
            let seal = Entry { rev: 6, data: Some(super::seal_data(0, 1).into()) };
            host.handle(1, 2, acc(0, vec![ent(5, 0), seal], 0)).unwrap();
            host.flush().unwrap();
            // New owner 1 commits k@20 (written after the Seal on its leader).
            host.handle(2, 2, acc(1, vec![ent(20, 1)], 1)).unwrap();
            host.flush().unwrap();
            let c = G::Commit { bal: 1, commit: 2, wm: 6, gc: 0 };
            host.handle(3, 2, Frame::Group(0, c)).unwrap();
            host.flush().unwrap();
            host.tick(4).unwrap();
            host.flush().unwrap();
            let k = in_group(&create(&name).key().data(), 0);
            let v = lsm.borrow().get(&k).unwrap();
            v.and_then(|v| obj::decode_record(&v)).map(|r| r.rev)
        })
    };
    assert_eq!(run(0), Some(20));
    assert_eq!(run(104), Some(5), "bug 104 (no apply gate) not caught");
}

/// RP-6 (bug 26): a snapshot of split sibling 1 sends only the shared home's rows 1 owns.
#[test]
fn snapshot_skips_sibling_rows() {
    use crate::repl::coord::{ClusterState, Epoch, Group, Msg as C, Seq};
    use crate::repl::group::Msg as G;
    use crate::repl::host::{Frame, Host};
    let r = vec![(0, 0), (1 << 63, 1)];
    let key = |n: &str| create(n).key().data();
    let sent = |b| {
        let lsm = std::rc::Rc::new(std::cell::RefCell::new(open(&SimDisk::new(1))));
        let puts = (0..20).map(|i| Mutation::Put(in_group(&key(&format!("n{i}")), 0), vec![1]));
        lsm.borrow_mut().write(puts.collect()).unwrap();
        let (l2, t2) = (lsm.clone(), super::Topo::default());
        let mk = move |g| super::ObjMachine::new(l2.clone(), g, t2.clone());
        let mut host = Host::new(1, vec![9], lsm, mk).unwrap();
        host.nonce = 0;
        let gr = Group {
            members: vec![1, 2],
            prev: vec![],
            new: vec![],
            leader: 1,
            bal: 1,
            home: 0,
            void: (0, 0),
            skip: (0, 0),
            lo: 0,
        };
        let st = ClusterState {
            version: 1,
            nodes: [(1, Default::default()), (2, Default::default())].into(),
            groups: vec![gr.clone(), gr],
            seq: Seq { ep: 1, owner: 9, res: 0 },
            cut: [0; 2],
            topo: vec![Epoch { e: 1, ranges: r.clone() }],
        };
        host.handle(0, 9, Frame::Coord(C::State(st))).unwrap();
        crate::repl::BUG.set(b);
        let req = G::SnapReq { idx: 0, after: vec![] };
        host.handle(1, 2, Frame::Group(1, req)).unwrap();
        let acts = host.flush().unwrap();
        crate::repl::BUG.set(0);
        let chunk = acts.into_iter().find_map(|a| match a {
            crate::repl::Action::Send {
                msg: Frame::Group(1, G::SnapChunk { kvs, .. }), ..
            } => Some(kvs),
            _ => None,
        });
        let kvs = chunk.expect("no snapshot chunk");
        kvs.iter().all(|(k, _)| super::owner(&r, &[&[0; 4], &k[..]].concat()) == 1)
            && !kvs.is_empty()
    };
    assert!(sent(0), "snapshot sent sibling rows");
    assert!(!sent(26), "bug 26 not caught");
}

fn masters() -> Ctx {
    let ident = crate::api::Identity { user: "a".into(), groups: vec!["system:masters".into()] };
    Ctx { ident, ..Ctx::default() }
}

/// One-node-view host `1` of groups 0 and 1 (home 0, leader 2) in topology `t`.
fn host2(
    t: Vec<crate::repl::coord::Epoch>,
) -> (crate::repl::host::Host<super::ObjMachine>, std::rc::Rc<std::cell::RefCell<Lsm>>) {
    use crate::repl::coord::{ClusterState, Group, Msg as C, Seq};
    use crate::repl::host::{Frame, Host};
    let lsm = std::rc::Rc::new(std::cell::RefCell::new(open(&SimDisk::new(1))));
    let topo = super::Topo::default();
    *topo.borrow_mut() = super::TopoV::new(t.clone(), [0, 0]);
    let l2 = lsm.clone();
    let mk = move |g| super::ObjMachine::new(l2.clone(), g, topo.clone());
    let mut host = Host::new(1, vec![9], lsm.clone(), mk).unwrap();
    // These states predate any nonce record (0): as the core's own (`Core::nonce` 0).
    host.nonce = 0;
    let gr = Group {
        members: vec![1, 2],
        prev: vec![],
        new: vec![],
        leader: 2,
        bal: 1,
        home: 0,
        void: (0, 0),
        skip: (0, 0),
        lo: 0,
    };
    let groups = match t.last().map_or(1, |l| l.ranges.len()) {
        1 => vec![gr],
        _ => vec![gr.clone(), gr],
    };
    let st = ClusterState {
        version: 1,
        nodes: [(1, Default::default()), (2, Default::default())].into(),
        groups,
        seq: Seq { ep: 1, owner: 9, res: 0 },
        cut: [0; 2],
        topo: t,
    };
    host.handle(0, 9, Frame::Coord(C::State(st))).unwrap();
    (host, lsm)
}

/// Bug 41: an entry the leader emitted as committed
/// but the apply gate holds out of the LSM stays in its overlay; else a second create of
/// the same object succeeds (lost update).
#[test]
fn gated_entry_stays_in_overlay() {
    use crate::node::machine::Submit;
    use crate::repl::coord::Epoch;
    use crate::repl::group::Machine;
    let run = |b| {
        with_bug(b, || {
            let lsm = std::rc::Rc::new(std::cell::RefCell::new(open(&SimDisk::new(1))));
            let topo = super::Topo::default();
            let ranges = vec![(0, 0)];
            *topo.borrow_mut() = super::TopoV::new(vec![Epoch { e: 1, ranges }], [0]);
            let mut m = super::ObjMachine::new(lsm, 0, topo);
            let ctx = masters();
            let s = MOp::Op(Arc::new(Submit { op: create("a"), ctx, exp: vec![] }));
            let d = m.eval(&s, 20).0.unwrap();
            m.apply(20, &d);
            m.committed(20); // emitted, but gated: not in the LSM
            m.eval(&s, 30).1.is_ok()
        })
    };
    assert!(!run(0));
    assert!(run(41), "bug 41 not caught");
}

/// Bug 43: a Seal of an epoch the host does not know yet waits in the apply gate (a replica
/// past a Seal knows the move, so RP-7 holds back snapshots of the pair).
#[test]
fn seal_waits_for_its_epoch() {
    use crate::repl::coord::Epoch;
    use crate::repl::group::{Entry, Msg as G};
    use crate::repl::host::Frame;
    let run = |b| {
        with_bug(b, || {
            let (mut host, lsm) = host2(vec![Epoch { e: 0, ranges: vec![(0, 0)] }]);
            let seal = Entry { rev: 6, data: Some(super::seal_data(0, 1).into()) };
            let m = G::Accept { bal: 1, from: 0, ents: vec![seal], commit: 1, gc: 0 };
            host.handle(1, 2, Frame::Group(0, m)).unwrap();
            host.flush().unwrap();
            host.tick(2).unwrap();
            host.flush().unwrap();
            super::sealed(&lsm.borrow(), 0).0
        })
    };
    assert_eq!(run(0), 0);
    assert_eq!(run(43), 1, "bug 43 not caught");
}

/// Bug 44: a receiver still in epoch 0 (group 0 owns all) ignores a snapshot chunk
/// from a source in epoch 1, which filtered out the rows group 1 now owns; installing it
/// would delete those rows here.
#[test]
fn snapshot_chunk_of_another_epoch_ignored() {
    use crate::repl::coord::Epoch;
    use crate::repl::group::Msg as G;
    use crate::repl::host::Frame;
    let r1 = vec![(0, 0), (1 << 63, 1)];
    let name = (0..)
        .map(|i| format!("n{i}"))
        .find(|n| super::owner(&r1, &create(n).key().data()) == 1)
        .unwrap();
    let k = in_group(&create(&name).key().data(), 0);
    let run = |b| {
        with_bug(b, || {
            let (mut host, lsm) = host2(vec![Epoch { e: 0, ranges: vec![(0, 0)] }]);
            lsm.borrow_mut().write(vec![Mutation::Put(k.clone(), vec![1])]).unwrap();
            // The leader's log starts at 5: a snapshot from 2 is needed.
            let m = G::Accept { bal: 1, from: 5, ents: vec![], commit: 5, gc: 5 };
            host.handle(1, 2, Frame::Group(0, m)).unwrap();
            host.flush().unwrap();
            let c = G::SnapChunk {
                idx: 5,
                rev: 50,
                after: vec![],
                kvs: vec![],
                last: true,
                hz: 0,
                e: 1,
                end: vec![],
            };
            host.handle(2, 2, Frame::Group(0, c)).unwrap();
            host.flush().unwrap();
            lsm.borrow().get(&k).unwrap().is_some()
        })
    };
    assert!(run(0));
    assert!(!run(44), "bug 44 not caught");
}

/// Bug 24 (RP-2): the new owner of a moved key answers NotLeader until the local
/// replica of the old owner applied its Seal.
#[test]
fn check_waits_for_old_owner_seal() {
    use crate::repl::coord::Epoch;
    let mut l = open(&SimDisk::new(1));
    let t = vec![
        Epoch { e: 1, ranges: vec![(0, 0)] },
        Epoch { e: 2, ranges: vec![(0, 0), (1 << 63, 1)] },
    ];
    let k = (0..)
        .map(|i| create(&format!("n{i}")).key().data())
        .find(|k| super::owner(&t[1].ranges, k) == 1)
        .unwrap();
    let ok = |l: &Lsm, b| with_bug(b, || super::check(l, &t, 1, 0, &k).is_ok());
    assert!(!ok(&l, 0));
    assert!(ok(&l, 24), "bug 24 not caught");
    let v = crate::repl::encode(&(2u64, 40u64)).into();
    l.write(vec![Mutation::Put(super::seal_key(0), v)]).unwrap();
    assert!(ok(&l, 0));
}

#[test]
fn pre_split_revision_must_follow_every_other_sibling_seal() {
    let t = super::TopoV::new(vec![], [0, 1, 2, 1, 0, 1]);
    for sealed in 0..6 {
        let mut l = open(&SimDisk::new(1));
        let v = crate::repl::encode(&(3u64, 40u64)).into();
        l.write(vec![Mutation::Put(super::seal_key(sealed), v)]).unwrap();
        for g in 0..6 {
            let sibling = g != sealed && super::home(&t, g) == super::home(&t, sealed);
            assert_eq!(super::after_seals(&l, &t, g, 40).is_err(), sibling);
            assert!(super::after_seals(&l, &t, g, 41).is_ok());
        }
    }
}

#[test]
fn scans_share_accepted_moves_but_recheck_local_seals() -> io::Result<()> {
    use crate::repl::coord::Msg as C;
    use crate::repl::host::Frame;
    let (mut host, lsm) = host2(vec![
        Epoch { e: 1, ranges: vec![(0, 0), (1 << 63, 1)] },
        Epoch { e: 2, ranges: vec![(0, 1), (1 << 63, 0)] },
    ]);
    let mut t = super::TopoV::default();
    t.update(&host);
    let pairs = t.2.clone();
    assert_eq!(&*pairs, &[(0, 1), (1, 0)]);
    let mut st = host.state.clone().unwrap();
    st.version += 1;
    st.seq.res += 100;
    host.handle(1, 9, Frame::Coord(C::State(st.clone())))?;
    t.update(&host);
    assert!(std::rc::Rc::ptr_eq(&pairs, &t.2));
    let scan =
        |t: &super::TopoV, g| super::scan(&lsm.borrow(), t, g, &[0; 4], &[0, 0, 0, 0, 0xff], 1);
    assert!(scan(&t, 1).is_err());
    let v = crate::repl::encode(&(2u64, 40u64)).into();
    lsm.borrow_mut().write(vec![Mutation::Put(super::seal_key(0), v)])?;
    assert!(scan(&t, 1).is_ok());
    assert!(scan(&t, 0).is_err());
    lsm.borrow_mut().write(vec![Mutation::Delete(super::seal_key(0))])?;
    assert!(scan(&t, 1).is_err());

    st.topo.remove(0);
    host.handle(2, 9, Frame::Coord(C::State(st.clone())))?; // stale prune
    t.update(&host);
    assert!(scan(&t, 1).is_err());
    st.version += 1;
    host.handle(3, 9, Frame::Coord(C::State(st)))?;
    t.update(&host);
    assert!(t.2.is_empty());
    assert!(scan(&t, 0).is_ok() && scan(&t, 1).is_ok());
    assert!(host.group(0).unwrap().max_lag.is_some());
    Ok(())
}

/// Bug 105 (RP-5): an applied Seal is reported in heartbeats only once durable.
#[test]
fn seal_reported_once_durable() {
    use crate::repl::coord::Epoch;
    let run = |b| {
        with_bug(b, || {
            let t = vec![
                Epoch { e: 1, ranges: vec![(0, 0)] },
                Epoch { e: 2, ranges: vec![(0, 0), (1 << 63, 1)] },
            ];
            let (mut host, lsm) = host2(t);
            let mut t = super::TopoV::default();
            t.update(&host);
            let v = crate::repl::encode(&(2u64, 40u64)).into();
            lsm.borrow_mut().write(vec![Mutation::Put(super::seal_key(0), v)]).unwrap();
            let mut mv = super::Moves::default();
            mv.step(&mut host, &t, 1, &mut 0).unwrap();
            let before = host.seals.clone();
            host.flush().unwrap();
            mv.step(&mut host, &t, 2, &mut 0).unwrap();
            (before, host.seals.clone())
        })
    };
    assert_eq!(run(0), (vec![], vec![(0, 2)]));
    assert_eq!(run(105).0, vec![(0, 2)], "bug 105 not caught");
}

fn open(d: &SimDisk) -> Lsm {
    Lsm::open(Box::new(d.clone()), Options::new(obj::merge, obj::filter)).unwrap()
}

#[test]
fn source_replays_only_matching_effects_after_a_mid_batch_cursor() {
    use super::Src;
    use crate::node::machine::{Batch, Fx};
    use crate::node::stream::Sub;
    use crate::obj::TenantAccess::{Local, Managed};
    use crate::repl::group::{Entry, Msg};
    use crate::repl::host::Frame;

    let t = super::TopoV::new(vec![Epoch { e: 0, ranges: vec![(0, 0)] }], [0, 0]);
    let (mut host, lsm) = host2(t.0.clone());
    let mut src = Src::default();
    let sub = |sid| {
        Frame::Sub(Sub {
            sid,
            g: 0,
            typ: "x.io/items!/ns,x.io/items!b".into(),
            from: Some(10),
            n: 2,
        })
    };
    src.frame(&host, &t, 0, 7, sub(1), |_, _| {});
    let effect = |rev, typ, ns, access| {
        let name = format!("k{rev}");
        let mut r = obj::evaluate(&create(&name), &masters(), None, rev, "t").unwrap().record;
        r.access = access;
        let key = obj::data_key(typ, ns, &name);
        let muts = vec![(3, key.clone().into(), vec![].into())];
        Fx { rev, key, old: None, new: obj::encode_record(&r), muts }
    };
    let fx = vec![
        effect(10, "x.io/items!b", "ns", Local), // before the cursor
        effect(11, "x.io/items!a", "ns", Local), // private
        effect(12, "x.io/items!a", "ns", Managed),
        effect(13, "x.io/items!a", "other", Managed),
        effect(14, "x.io/items!b", "other", Local),
    ];
    let data = crate::repl::encode(&Batch { e: 0, fx, muts: vec![] });
    let mut ents = vec![Entry { rev: 10, data: Some(data) }];
    ents.extend((11..=14).map(|rev| Entry { rev, data: None }));
    let msg = Msg::Accept { bal: 1, from: 0, ents: ents.clone(), commit: ents.len(), gc: 0 };
    host.handle(1, 2, Frame::Group(0, msg)).unwrap();
    host.flush().unwrap();
    let mut frames = vec![];
    let mut send = |_, f| {
        let Frame::Events(e) = f else { panic!("unexpected {f:?}") };
        frames.push(e);
    };
    src.committed(1, 0, (0, &ents), 14, (&lsm.borrow(), &t), &mut send);
    src.frame(&host, &t, 2, 8, sub(2), &mut send);
    let [live, replay] = &frames[..] else { panic!("{frames:?}") };
    assert_eq!(replay.start, Some(10));
    assert_eq!(live.events, replay.events);
    assert_eq!(replay.events.iter().map(|e| e.0).collect::<Vec<_>>(), [12, 14]);
}

#[test]
fn watermark_uses_the_maximum_of_emitted_and_stored_seal_epochs() {
    use super::{Src, held, seal_data, seal_key};
    use crate::repl::group::Entry;
    let mut l = open(&SimDisk::new(1));
    let topo = |e| super::TopoV::new(vec![Epoch { e, ranges: vec![(0, 0)] }], [0]);
    let mut src = Src::default();
    // With no subscriptions, emit a long history, then re-emit an older prefix.
    for (i, e) in (1..=1024).chain([1]).enumerate() {
        let ents = [Entry { rev: e * 2, data: Some(seal_data(0, e).into()) }];
        src.committed(1, 0, (i, &ents), 0, (&l, &topo(1)), |_, _| unreachable!());
    }
    assert_eq!(src.seal.len(), 1);
    let highest = src.seal[&0];
    assert!(held(&l, &topo(1023), 0, 1, highest));
    assert!(!held(&l, &topo(1024), 0, 1, highest));
    let stored = crate::repl::encode(&(1025u64, 3000u64)).into();
    l.write(vec![Mutation::Put(seal_key(0), stored)]).unwrap();
    assert!(held(&l, &topo(1024), 0, 1, highest));
    assert!(held(&l, &topo(1024), 0, 1, 0)); // restart
    assert!(!held(&l, &topo(1025), 0, 1, highest));
    assert!(held(&l, &topo(1025), 0, 0, highest)); // merger still missing a group
}

/// g0 splits off new group 1 (epoch 1). A follower whose host has not yet
/// accepted the State with epoch 1 emits g0's Seal at rev 10 but `try_apply` holds its
/// apply (`e <= le`), so the LSM has no `e 0` row. The Seal batch's frame is capped at 10, but
/// the next batch (or a tick) falls back to `sealed(lsm)` = (0, 0) -> not `held`: a merger of
/// 1 group (its node lags on State too) passes the Seal and publishes W >= group 1's first
/// commits it never subscribed to; the regroup rescan starts above them (watch gap).
#[test]
fn stream_wm_capped_at_emitted_seal_while_apply_paused() {
    use super::{Src, seal_data};
    use crate::node::stream::Sub;
    use crate::repl::coord::Epoch;
    use crate::repl::group::Entry;
    use crate::repl::host::Frame;
    let lsm = open(&SimDisk::new(1)); // Seal held by the gate: no Seal row
    let t = super::TopoV::new(vec![Epoch { e: 0, ranges: vec![(0, 0)] }], [0]);
    for b in [0, 87] {
        crate::repl::BUG.with(|x| x.set(b));
        let mut src = Src::default();
        let sub = Sub { sid: 1, g: 0, typ: String::new(), from: Some(0), n: 1 };
        let _ = src.subs.sub(0, 7, sub, 0, |_, _| Some(Vec::<(u64, super::Ev)>::new()));
        let mut wms = vec![];
        let op = create("event");
        let key = op.key().data();
        let r = obj::evaluate(&op, &masters(), None, 12, "t").unwrap();
        let batches = [
            vec![Entry { rev: 10, data: Some(seal_data(0, 1).into()) }],
            // An event: a wm-only advance would wait for `tick`.
            vec![Entry {
                rev: 12,
                data: Some(crate::repl::encode(&crate::node::machine::Batch {
                    e: 0,
                    fx: vec![crate::node::machine::Fx {
                        rev: 12,
                        key: key.clone(),
                        old: None,
                        new: obj::encode_record(&r.record),
                        muts: vec![(3, key.into(), vec![].into())],
                    }],
                    muts: vec![],
                })),
            }],
        ];
        for (i, ents) in batches.into_iter().enumerate() {
            let rev = ents[0].rev;
            src.committed(1, 0, (i, &ents), rev, (&lsm, &t), |_, f| {
                if let Frame::Events(e) = f {
                    wms.push(e.wm);
                }
            });
        }
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(wms.iter().all(|w| *w <= 10), b == 0, "bug {b}: {wms:?}");
    }
}

/// a `Committed` batch of g that does not start where the last one ended
/// (step-down re-emit, snapshot install) sends `Gone` to g's subs and drops core's wm of g.
#[test]
fn committed_gap_resets_subs() {
    use super::Src;
    use crate::node::stream::Sub;
    use crate::repl::coord::Epoch;
    use crate::repl::group::Entry;
    use crate::repl::host::Frame;
    let lsm = open(&SimDisk::new(1));
    let t = super::TopoV::new(vec![Epoch { e: 0, ranges: vec![(0, 0)] }], [0]);
    for b in [0, 94] {
        crate::repl::BUG.with(|x| x.set(b));
        let mut src = Src::default();
        let sub = Sub { sid: 1, g: 0, typ: String::new(), from: Some(0), n: 1 };
        let _ = src.subs.sub(0, 7, sub, 0, |_, _| Some(Vec::<(u64, super::Ev)>::new()));
        let mut gone = vec![];
        for (from, rev) in [(0, 1), (5, 6)] {
            let ents = [Entry { rev, data: None }];
            src.committed(1, 0, (from, &ents), rev, (&lsm, &t), |to, f| {
                if let Frame::Gone(x) = f {
                    gone.push((to, x.sid));
                }
            });
        }
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(gone == [(7, 1)], b == 0, "bug {b}: {gone:?}");
        assert_eq!(src.wm.get(&0), Some(&6));
        assert_eq!(src.subs.has(0), b != 0);
    }
}

#[tokio::test]
async fn peer_read_holds_permit_through_reply_enqueue() {
    let (net, mut queued) = crate::net::Net::backlogged(1, 2);
    let (out, routed) = tokio::sync::mpsc::unbounded_channel();
    let mut core = test_core(out);
    let net = net.cell(3, 4);
    assert!(!net.send(2, bytes::Bytes::from_static(b"ordinary frame")));
    core.net = Some(Arc::new(net));
    let lsm = open(&SimDisk::new(1));
    let sem = Arc::new(tokio::sync::Semaphore::new(1));
    for ok in [true, false] {
        let permit = sem.clone().try_acquire_owned().unwrap();
        let keys = vec![obj::data_key("g/widgets", "", "x")];
        let read = super::Held::PeerRead(2, 7, 0, keys, permit);
        let mut emit = |to, f| {
            assert_eq!(sem.available_permits(), 0);
            core.send(&Default::default(), to, f);
        };
        super::serve(&lsm, (0, 0), &Default::default(), |_| 0, ok, read, &mut emit);
        let (tag, frames, _) = queued.try_recv().expect("direct reply uses reserved bytes");
        assert_eq!(tag, Some([0xff, 1, 3, 3]));
        let Some(super::Frame::Rows { id: 7, result, .. }) = crate::repl::decode(&frames[0]) else {
            panic!("expected peer read result")
        };
        assert_eq!(result.is_ok(), ok);
        assert!(routed.is_empty());
        assert_eq!(sem.available_permits(), 1);
    }
}

#[tokio::test]
async fn fleet_watch_reads_use_the_fleet_budget_locally_and_on_peers() {
    use crate::node::FLEET_READ;
    use tokio::sync::{Semaphore, oneshot};

    let store = Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.unwrap();
    let key = |uid| obj::data_key(&obj::scoped("g/widgets", uid), "", "x");
    let mut held = vec![];
    for c in &store.0.cores {
        let super::Channel::Inbox(_, bell) = &c.0 else { unreachable!() };
        // Exhaust only the fleet lane, using ordinary fleet-scoped keys.
        let read = || CoreIn::Read(0, vec![key(obj::ALL_TENANTS)], oneshot::channel().0);
        while let Some(work) = bell.gate.admit(read()) {
            held.push(work);
        }
    }
    let keys = vec![key("a"), key("b")];
    assert_eq!(store.read_batch(keys.clone(), true).await.unwrap_err().code, 429);
    let mut single = keys[1].clone();
    single[..4].copy_from_slice(&FLEET_READ);
    // The ordinary read path cannot opt into the fleet lane via a key prefix.
    assert_eq!(store.get_rows(vec![single.clone()]).await.unwrap(), [None]);

    let super::Channel::Inbox(_, bell) = &store.0.cores[0].0 else { unreachable!() };
    let p = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let peer = CoreIn::PeerRead(2, 7, 0, vec![single], p);
    let mut scheduler = super::fair::Scheduler::default();
    let mut replies = vec![];
    let send = |_, f| replies.push(f);
    let batch = bell.gate.admit(peer).into_iter();
    assert_eq!(scheduler.turn(batch, false, 1, send).count(), 0);
    let [super::Frame::Rows { id: 7, result: Err(e), .. }] = &replies[..] else { panic!() };
    assert_eq!(e.code, 429);
}

#[test]
fn held_bursts_share_the_write_budget_but_do_not_block_reads_or_control() {
    use super::machine::Step;
    let mut replies = vec![];
    let mut op = |g| {
        let (tx, rx) = tokio::sync::oneshot::channel();
        replies.push(rx);
        CoreIn::Op(g, MOp::Txn { step: Step::One, items: vec![] }, tx)
    };
    let mut reads = vec![];
    let mut read = || {
        let (tx, rx) = tokio::sync::oneshot::channel();
        reads.push(rx);
        CoreIn::Read(0, vec![], tx)
    };
    let gate = Arc::new(super::fair::Gate::default());
    let mut schedule = super::fair::Scheduler::default();
    let mut turn = |n: usize, batch: Vec<CoreIn>| {
        let batch = batch.into_iter().filter_map(|m| gate.admit(m));
        let mut seen = vec![];
        for (m, _) in schedule.turn(batch, n == 0, n.max(1), |_, _| unreachable!()) {
            match m {
                CoreIn::Op(g, ..) => seen.push(g),
                CoreIn::Read(..) => seen.push(100),
                CoreIn::Horizon(..) => seen.push(101),
                _ => unreachable!(),
            }
        }
        seen
    };
    assert_eq!(turn(0, vec![op(1), op(2), read()]), [100]);
    assert_eq!(turn(0, vec![op(3), advance(1)]), [101]);
    let seen = turn(3, vec![op(4), read(), advance(2)]);
    assert!(seen.contains(&100) && seen.contains(&101));
    assert_eq!(seen.into_iter().filter(|&g| g < 100).collect::<Vec<_>>(), [1, 2]);
    assert!(turn(0, vec![op(5)]).is_empty());
    assert_eq!(turn(2, vec![]), [3, 4]);
    assert_eq!(turn(2, vec![op(6), op(7)]), [5, 6]);
    assert_eq!(turn(2, vec![]), [7]);
}

fn busy_lsm() -> Lsm {
    let mut opts = Options::new(obj::merge, obj::filter);
    opts.memtable_bytes = 64;
    let mut lsm = Lsm::open(Box::new(SimDisk::new(3)), opts).unwrap();
    lsm.write(vec![Mutation::Put(vec![0; 4], vec![1; 200])]).unwrap();
    assert!(lsm.busy(), "setup: the LSM must start busy");
    lsm
}

#[test]
fn reassignment_releases_only_moved_writes_during_compaction() {
    use super::{ClusterState, coord, machine::Step};
    use tokio::sync::oneshot;

    let (tx, rx) = super::inbox();
    let group = coord::Group { members: vec![1, 2], leader: 1, bal: 1, ..Default::default() };
    let mut st = ClusterState {
        version: 1,
        nodes: [(1, Default::default()), (2, Default::default())].into(),
        groups: vec![group; 128],
        seq: coord::Seq { ep: 1, owner: 9, res: 0 },
        cut: [0; 2],
        topo: vec![],
    };
    tx.send(CoreIn::State(9, Arc::new(st.clone()))).unwrap();
    let mut replies = vec![];
    for (g, gr) in (0..).zip(&mut st.groups) {
        let (out, reply) = oneshot::channel();
        let op = MOp::Txn { step: Step::One, items: vec![] };
        tx.send(CoreIn::Op(g, op, out)).unwrap();
        replies.push(reply);
        if g % 2 == 0 {
            (gr.leader, gr.bal) = (2, 2);
        }
    }
    st.version += 1;
    tx.send(CoreIn::State(9, Arc::new(st))).unwrap();
    let core = test_core(tokio::sync::mpsc::unbounded_channel().0);
    let mut step = core.driver(std::rc::Rc::new(std::cell::RefCell::new(busy_lsm())), rx, true);
    step(false); // Process the reassignment and reap without running compaction.
    for (g, mut reply) in replies.into_iter().enumerate() {
        if g % 2 == 0 {
            assert_eq!(reply.try_recv().unwrap().unwrap_err().code, 0);
        } else {
            assert!(matches!(reply.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        }
    }
}

/// A client op that arrives while the LSM is behind on compaction is held (not
/// admitted) and is released, not dropped, once `maintain` catches up.
#[test]
fn busy_lsm_holds_then_releases_ops() {
    use crate::repl::coord::{ClusterState, Group, Msg as C, Seq};
    use crate::repl::host::Frame;
    let (out, mut orx) = tokio::sync::mpsc::unbounded_channel();
    let horizon = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let core = super::Core {
        pressure: Default::default(),
        idx: 0,
        cores: 1,
        id: 1,
        coords: vec![9],
        retention: Duration::from_secs(3600),
        start: std::time::Instant::now(),
        out,
        horizon,
        nonce: 0,
        net: None,
    };
    let lsm = busy_lsm();
    let st = ClusterState {
        version: 1,
        nodes: [(1, Default::default())].into(),
        groups: vec![Group {
            members: vec![1],
            prev: vec![],
            new: vec![],
            leader: 1,
            bal: 1,
            home: 0,
            void: (0, 0),
            skip: (0, 0),
            lo: 0,
        }],
        seq: Seq { ep: 1, owner: 9, res: 0 },
        cut: [0; 2],
        topo: vec![],
    };
    let (tx, rx) = super::inbox();
    for f in [Frame::Coord(C::State(st)), Frame::Coord(C::Ep { req: 1, ep: 1 })] {
        tx.send(CoreIn::Frame(9, f)).unwrap();
    }
    let submit =
        || Arc::new(crate::node::machine::Submit { op: create("a"), ctx: masters(), exp: vec![] });
    let (tx1, mut r1) = tokio::sync::oneshot::channel();
    tx.send(CoreIn::Op(0, MOp::Op(submit()), tx1)).unwrap();
    let t = std::thread::spawn(move || core.run(lsm, rx));
    // The op is only submitted after the hold is released; grant its Next when it asks.
    let (mut got, mut granted) = (None, false);
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < end && got.is_none() {
        while let Ok((_, _, f)) = orx.try_recv() {
            if let Frame::Coord(C::Next { bal, req, .. }) = f
                && !granted
            {
                granted = true;
                let gr = C::Grant { group: 0, bal, req, ep: 1, first: 10, n: 1, cut: [0; 2] };
                tx.send(CoreIn::Frame(9, Frame::Coord(gr))).unwrap();
            }
        }
        got = r1.try_recv().ok();
        std::thread::sleep(Duration::from_millis(1));
    }
    let (stop, _r) = tokio::sync::oneshot::channel();
    tx.send(CoreIn::Shutdown(stop)).unwrap();
    t.join().unwrap();
    assert!(granted, "the held op was never submitted");
    assert!(got.is_some_and(|r| r.is_ok()), "the held op was dropped instead of released");
}

/// A client page counts only owned rows. A snapshot also limits bytes examined, so even
/// a chunk containing just a sibling's row must advance its cursor and keep the fence.
#[test]
fn scan_and_snapshot_pass_a_large_sibling_row() {
    use crate::repl::Action;
    use crate::repl::group::Msg as G;
    use crate::repl::host::Frame;
    let topo = vec![Epoch { e: 1, ranges: vec![(0, 0), (1 << 63, 1)] }];
    let (mut host, lsm) = host2(topo.clone());
    let t = super::TopoV::new(topo, [0, 0]);
    let usage = |g| vec![0, 0, 0, 0, crate::node::usage::TAG, 0, 0, 0, g, b'x'];
    lsm.borrow_mut()
        .write(vec![
            Mutation::Put(usage(0), vec![7; 4 * host.chunk]),
            Mutation::Put(usage(1), vec![8]),
        ])
        .unwrap();
    let page = |n| super::scan(&lsm.borrow(), &t, 1, &[0; 4], &[0, 0, 0, 0, 0xff], n).unwrap();
    assert!(!super::more(&page(0), 0));
    assert_eq!(page(1), [(usage(1), vec![8])]);

    let mut ask = |after| {
        host.handle(1, 2, Frame::Group(1, G::SnapReq { idx: 0, after })).unwrap();
        host.flush()
            .unwrap()
            .into_iter()
            .find_map(|a| match a {
                Action::Send {
                    msg: Frame::Group(1, G::SnapChunk { end, kvs, last, .. }), ..
                } => Some((end, kvs, last)),
                _ => None,
            })
            .unwrap()
    };
    let (end, kvs, last) = ask(vec![]);
    assert_eq!(end, usage(0)[4..]);
    assert!(kvs.is_empty() && !last);
    let (_, kvs, last) = ask(end);
    assert!(last);
    assert_eq!(kvs.len(), 1);
    assert_eq!(kvs[0].0[..], usage(1)[4..]);
}

/// A page ends early at `SCAN_BYTES` (fewer rows than asked): `more` says rows may follow,
/// and the next page resumes after it without dropping a row.
#[test]
fn scan_ends_large_pages_early() {
    let mut l = open(&SimDisk::new(1));
    let t = super::TopoV::new(vec![Epoch { e: 1, ranges: vec![(0, 0)] }], [0]);
    let ks: Vec<Vec<u8>> =
        ["n1", "n2", "n3", "n4"].map(|n| in_group(&create(n).key().data(), 0)).to_vec();
    let big = vec![7; super::SCAN_BYTES / 3 + 1];
    l.write(ks.iter().map(|k| Mutation::Put(k.clone(), big.clone())).collect()).unwrap();
    let to = [0, 0, 0, 0, 0xff];
    let p1 = super::scan(&l, &t, 0, &[0, 0, 0, 0], &to, 10).unwrap();
    assert_eq!(p1.len(), 3, "ends once the page reaches SCAN_BYTES");
    assert!(super::more(&p1, 10), "an early end is not the end of the range");
    let from = [&p1[2].0[..], &[0]].concat();
    let p2 = super::scan(&l, &t, 0, &from, &to, 10).unwrap();
    assert_eq!(p2.len(), 1);
    assert!(!super::more(&p2, 10));
}
