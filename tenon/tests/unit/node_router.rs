use super::*;

/// An `Inner` with test defaults.
fn test_inner(
    cores: Vec<CoreTx>,
    state: watch::Receiver<State>,
    coords: Vec<NodeId>,
    latest: watch::Receiver<u64>,
) -> Arc<Inner> {
    let tasks = peer_tasks(cores.len());
    let mut inner = Inner::new(1, cores, state, None, tasks, coords, latest).unwrap();
    inner.ids = Default::default();
    inner.hub = broadcast::channel(1).0;
    Arc::new(inner)
}

/// Every frame fake cores received, in per-core order: (core, peer, frame).
fn drain(rxs: &mut [std::sync::mpsc::Receiver<CoreIn>]) -> Vec<(usize, NodeId, Frame)> {
    let mut out = vec![];
    for (k, rx) in rxs.iter_mut().enumerate() {
        while let Ok(CoreIn::Frame(from, f)) = rx.try_recv() {
            out.push((k, from, f));
        }
    }
    out
}

fn test_store(
    n: usize,
) -> (Store, watch::Sender<State>, watch::Receiver<State>, Vec<std::sync::mpsc::Receiver<CoreIn>>) {
    let (mut cores, mut rxs) = (vec![], vec![]);
    for _ in 0..n {
        let (tx, rx) = std::sync::mpsc::channel();
        cores.push(tx.into());
        rxs.push(rx);
    }
    let (state_tx, state) = watch::channel(None);
    let (_latest_tx, latest) = watch::channel(0);
    let store = Store(test_inner(cores, state.clone(), vec![DEV_COORD], latest), None);
    (store, state_tx, state, rxs)
}

fn test_router(store: Store, state: watch::Sender<State>) -> Router {
    let (latest, _l) = watch::channel(0);
    Router::new(store, std::time::Instant::now(), state, vec![], latest, None)
}

#[test]
fn retype_keeps_scope_since_and_coalesces_namespace_changes() {
    let (store, tx, _, _rxs) = test_store(1);
    let mut r = test_router(store.clone(), tx);
    let (mut m, _) = Merger::new("", 2, 0, 0);
    m.gs[1].seen = 11;
    r.merger = Some(m);
    let (a, b, ns) = ("x.io/items!a", "x.io/items!b", "x.io/items!a/ns");
    assert_eq!(store.watch_type(a, 1), None);
    assert!(!r.retype(100).is_empty());
    assert_eq!(store.watch_type(ns, 1), Some(11));
    assert!(r.retype(200).is_empty());
    r.merger.as_mut().unwrap().gs[0].seen = 23;
    store.watch_type(a, -1);
    assert_eq!(store.watch_type(b, 1), None);
    assert!(!r.retype(300).is_empty());
    assert_eq!(store.watch_type(ns, 0), Some(11));
    assert_eq!(store.watch_type(b, 0), Some(23));
    assert_eq!(store.watch_type(a, 1), None, "namespace cannot cover a whole type");
    r.retype(400);
    assert_eq!(store.watch_type(a, 0), Some(23));
    for typ in crate::api::CACHE_TYPES {
        assert_eq!(store.watch_type(typ, 0), Some(11));
    }
    r.latest.send_replace(50);
    store.watch_type("x.io/items!c", 1);
    r.retype(500);
    assert_eq!(store.watch_type("x.io/items!c", 0), Some(50));
    assert_eq!(store.watch_type(b, 0), Some(23));
}

#[test]
fn split_resets_once_then_waits_for_the_new_minimum() {
    let (store, tx, _, _rxs) = test_store(1);
    let mut hub = store.subscribe();
    let mut r = test_router(store.clone(), tx);
    let frame = |r: &Router, g, start: Option<u64>, wm| {
        let m = r.merger.as_ref().unwrap();
        Frame::Events(stream::Events {
            sid: m.sid(g).unwrap(),
            g,
            typ: m.typ.as_str().into(),
            start,
            prev: start.unwrap_or(m.gs[g as usize].seen),
            events: vec![],
            wm,
        })
    };
    r.deliver(DEV_COORD, C::State(state(1, 1)));
    for g in 0..2 {
        r.on_stream(frame(&r, g, Some(10), 10));
    }
    assert_eq!(hub.try_recv().unwrap().watermark, 10);
    let stale = frame(&r, 0, Some(10), 10);
    let mut split = state(2, 2);
    split.groups.push(split.groups[0].clone());
    r.deliver(DEV_COORD, C::State(split));
    r.on_stream(stale);
    r.on_stream(frame(&r, 1, Some(5), 5));

    // A watch joining mid-restart cannot use the old hub history.
    let typ = "x.io/items!a";
    assert_eq!(store.watch_type(typ, 1), None);
    let outs = r.retype(1);
    r.stream(outs);
    assert_eq!(store.watch_type(typ, 0), Some(10));
    for g in 0..3 {
        assert!(hub.try_recv().is_err());
        r.on_stream(frame(&r, g, Some(5), 5));
    }
    let c = hub.try_recv().unwrap();
    assert!(c.reset && c.watermark == 10);
    for g in 0..3 {
        assert!(hub.try_recv().is_err());
        r.on_stream(frame(&r, g, None, 15));
    }
    let c = hub.try_recv().unwrap();
    assert!(!c.reset && c.watermark == 15);
}

fn state(version: u64, e: u64) -> ClusterState {
    ClusterState {
        version,
        nodes: [(1, Default::default()), (2, Default::default())].into(),
        groups: vec![
            coord::Group {
                members: vec![1, 2],
                prev: vec![2],
                new: vec![],
                leader: 1,
                bal: 3,
                home: 0,
                void: (0, 0),
                skip: (0, 0),
                lo: 0,
            },
            coord::Group {
                members: vec![1],
                prev: vec![],
                new: vec![1],
                leader: 2,
                bal: 5,
                home: 3,
                void: (0, 0),
                skip: (0, 0),
                lo: 0,
            },
        ],
        seq: coord::Seq { ep: 1, owner: 9, res: 7 },
        cut: [0; 2],
        topo: vec![coord::Epoch { e, ranges: vec![(0, 0), (1 << 63, 1)] }],
    }
}

#[test]
fn peer_events_borrows_scope_and_keeps_payloads() {
    let typ = crate::api::CACHE_TYPES.join(",");
    for events in [vec![], vec![(301, Bytes::from_static(b"event"))]] {
        let b = repl::encode(&Frame::Events(stream::Events {
            sid: u64::MAX,
            g: 3,
            typ: typ.as_str().into(),
            start: Some(300),
            prev: 300,
            events: events.clone(),
            wm: 302,
        }));
        let e = peer_events(&b).unwrap();
        assert!(b.as_ptr_range().contains(&e.typ.as_ptr()));
        assert_eq!(e.typ, typ);
        assert_eq!((e.sid, e.g, e.start, e.prev, e.wm), (u64::MAX, 3, Some(300), 300, 302));
        assert_eq!(e.events, events);
        let old = repl::decode::<(u32, stream::Events<Ev, String>)>(&b).unwrap();
        assert_eq!(b, repl::encode(&old));
        assert!(peer_events(&b[..b.len() - 1]).is_none());
    }
}

/// Coordinator fences can overtake the events they depend on. Drive the wire decoder and
/// ingress queue with faulty deliveries, then let gap repairs read the complete source log.
#[test]
fn stream_ingress_dst() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    crate::sim::for_seeds(64, |seed| rt.block_on(stream_ingress(seed)));
}

async fn stream_ingress(seed: u64) {
    const LAST: u64 = 96;
    const COORDS: [NodeId; 2] = [9, 10];
    let event = |rev: u64| (rev, Bytes::copy_from_slice(&rev.to_le_bytes()));
    let mut rng = Rng(seed);
    let mut source = stream::Subs::default();
    let (mut merger, start) = Merger::<Bytes>::new("items", 3, 0, 0);
    for out in start {
        let Out::Sub { sub, .. } = out else { panic!() };
        let e = source.sub(0, 1, sub, 0, |_, _| Some(vec![])).unwrap();
        merger.on_events(0, e);
    }
    assert!(merger.ready);

    let mut log = [vec![], vec![], vec![]];
    let mut last = [0; 3];
    let mut wire = vec![];
    let fault_at = 1 + rng.below(LAST);
    for rev in 1..=LAST {
        let g = rng.below(3) as usize;
        let item = event(rev);
        log[g].push(item.clone());
        let wm = if rng.chance(500) { last[g] } else { rev };
        last[g] = rev;
        let batch = [("items", rev, item.1)];
        let (_, e) = source.on_committed(rev, g as u32, &batch, |_| wm).pop().unwrap();
        if rev < fault_at || !rng.chance(80) {
            let b = repl::encode(&Frame::Events(e));
            let from = g as u32 + 1;
            if rng.chance(200) {
                wire.push((rev + rng.below(32), from, b.clone()));
            }
            let delay = if rev < fault_at { 0 } else { rng.below(4) };
            wire.push((rev + delay, from, b));
        }
        if rng.chance(400) {
            let from = COORDS[rng.below(2) as usize];
            wire.push((rev, from, repl::encode(&C::Fences { rev, v: last.to_vec() })));
        }
    }
    // A final reliable keepalive exposes even a lost tail via `prev`.
    let mut now = 2 * LAST;
    for (_, e) in source.tick(now, stream::PERIOD, |_, _| LAST) {
        wire.push((now, e.g + 1, repl::encode(&Frame::Events(e))));
    }
    wire.sort_by_key(|f| f.0);
    let (tx, mut net) = mpsc::channel(wire.len());
    let mut lanes = [VecDeque::new(), VecDeque::new()];
    for (_, from, b) in wire {
        lanes[usize::from(COORDS.contains(&from))].push_back((from, b.clone()));
        tx.try_send((from, b)).unwrap();
    }
    drop(tx);

    let mut ingress = Ingress::default();
    let mut published = 0;
    let mut repaired = [false; 3];
    while let Some((from, b)) = ingress.recv(&mut net, &COORDS).await {
        now += 1;
        let control = COORDS.contains(&from);
        assert_eq!(lanes[usize::from(control)].pop_front(), Some((from, b.clone())));
        let outs = if control {
            let Some(C::Fences { rev, v }) = repl::decode(&b) else { panic!() };
            merger.fences(&v, rev, now)
        } else {
            merger.merge_events(now, peer_events(&b).unwrap())
        };
        let mut todo = VecDeque::from(outs);
        while let Some(out) = todo.pop_front() {
            match out {
                Out::Sub { sub, .. } => {
                    let done = &mut repaired[sub.g as usize];
                    assert!(!*done, "replay through LAST should close the gap");
                    *done = true;
                    let rows = &log[sub.g as usize];
                    assert!(sub.from.is_some(), "a gap must resume, not start at a new cut");
                    let e = source
                        .sub(now, 1, sub, LAST, |from, _| {
                            Some(rows.iter().filter(|e| e.0 > from).cloned().collect())
                        })
                        .unwrap();
                    todo.extend(merger.on_events(now, e));
                }
                Out::Unsub(u) => source.unsub(&1, u.sid),
                Out::Lagged => panic!("source retained every revision"),
                Out::Publish { events, wm } => {
                    assert!(wm > published && wm <= LAST);
                    assert_eq!(events, (published + 1..=wm).map(event).collect::<Vec<_>>());
                    published = wm;
                }
            }
        }
    }
    assert!(lanes.iter().all(VecDeque::is_empty));
    assert_eq!(published, LAST);
}

#[tokio::test]
async fn coordinator_bypasses_watermarks_as_one_ordered_lane() {
    let (tx, mut net) = mpsc::channel(16);
    let mut ingress = Ingress::default();
    let mut data = vec![];
    let mut control = vec![];
    for (i, msg) in [
        C::State(state(1, 1)),
        C::Drain { group: 0, bal: 3, rev: 7 },
        C::Grant { group: 0, bal: 3, req: 1, ep: 1, first: 8, n: 1, cut: [0; 2] },
    ]
    .into_iter()
    .enumerate()
    {
        let wm = Frame::Events(stream::Events {
            sid: 1,
            g: 0,
            typ: crate::api::CACHE_TYPES.join(",").into(),
            start: None,
            prev: i as u64,
            events: vec![],
            wm: i as u64 + 1,
        });
        data.push((2, repl::encode(&wm)));
        control.push((9, repl::encode(&msg)));
        tx.try_send(data[i].clone()).unwrap();
        tx.try_send(control[i].clone()).unwrap();
    }
    drop(tx);
    for expected in control.into_iter().chain(data) {
        assert_eq!(ingress.recv(&mut net, &[9]).await, Some(expected));
    }
    assert_eq!(ingress.recv(&mut net, &[9]).await, None);
}

#[tokio::test]
async fn large_frame_stops_lookahead_until_dispatched() {
    let (tx, mut net) = mpsc::channel(3);
    let mut ingress = Ingress::default();
    tx.try_send((2, Bytes::from(vec![0; LOOKAHEAD_BYTES]))).unwrap();
    tx.try_send((2, Bytes::new())).unwrap();
    tx.try_send((9, Bytes::new())).unwrap();
    for peer in [2, 9, 2] {
        assert_eq!(ingress.recv(&mut net, &[9]).await.unwrap().0, peer);
    }
}

#[tokio::test]
async fn ingress_bounds_lookahead_and_services_both_backlogs() {
    let (tx, mut net) = mpsc::channel(LOOKAHEAD + COORD_BURST + 1);
    let mut ingress = Ingress::default();
    for i in 0..LOOKAHEAD {
        tx.try_send((2, Bytes::from(vec![i as u8]))).unwrap();
    }
    for i in 0..=COORD_BURST {
        tx.try_send((9, Bytes::from(vec![i as u8]))).unwrap();
    }
    let mut next = async || ingress.recv(&mut net, &[9]).await.unwrap();
    assert_eq!(next().await.0, 2);
    for _ in 0..COORD_BURST {
        assert_eq!(next().await.0, 9);
    }
    assert_eq!(next().await, (2, Bytes::from_static(&[1])));
    assert_eq!(next().await.0, 9);
}

#[test]
fn maintenance_stalled_core_loses_recovery_report() {
    let (store, tx, _, _rxs) = test_store(2);
    let mut r = test_router(store, tx);
    r.hbs = vec![Default::default(); 2];
    let report = |r: &mut Router, k| {
        r.last_hb.insert(7, Instant::now() - Duration::from_secs(1));
        let hb = C::Heartbeat {
            version: 40,
            lost: vec![2],
            done: vec![(k as u32, 3)],
            seal: vec![(2, 0)],
            nonce: 42,
            watch: false,
            leaving: false,
        };
        r.send(k, 7, Frame::Coord(hb));
    };
    report(&mut r, 0);
    r.start -= Duration::from_millis(RECOVERY_MS + 1);
    report(&mut r, 1);
    assert!(r.hbs[0].done.is_empty());
    assert_eq!(r.hbs[0].seal, [(2, 0)]);
    assert_eq!(r.hbs[0].lost, [2]);
    assert_eq!(r.hbs[1].done, [(1, 3)]);
    report(&mut r, 0);
    assert_eq!(r.hbs[0].done, [(0, 3)]);
}

#[test]
fn maintenance_rejects_stale_owner_reply() {
    let (store, tx, _, _rxs) = test_store(2);
    let mut r = test_router(store.clone(), tx);
    let reply = state(40, 3);
    let mut next = reply.clone();
    next.version += 1;
    next.seq.res += 8;
    r.deliver(9, C::State(next.clone()));
    assert!(store.current_report(&reply), "reservation only");
    next.version += 1;
    next.groups[0].bal += 1;
    r.deliver(9, C::State(next.clone()));
    assert!(!store.current_report(&reply));
    let reply = next.clone();
    next.version += 1;
    next.seq.owner = 8;
    next.seq.ep += 1;
    r.deliver(8, C::State(next.clone()));
    assert!(!store.current_report(&reply));
    next.version += 1;
    next.seq.owner = 9;
    next.seq.ep += 1;
    r.deliver(9, C::State(next));
    assert!(!store.current_report(&reply), "same owner, new tenure");
}

#[test]
fn readiness_requires_fresh_address_and_matching_disk() {
    let (mut store, tx, _, _rxs) = test_store(2);
    Arc::get_mut(&mut store.0).unwrap().nonce = 42;
    let mut r = test_router(store.clone(), tx);
    r.hbs = vec![Default::default(); 2];
    let report = |r: &mut Router, k, version| {
        r.last_hb.insert(7, Instant::now() - Duration::from_secs(1));
        let hb = C::Heartbeat {
            version,
            lost: vec![],
            done: vec![],
            seal: vec![],
            nonce: 42,
            watch: false,
            leaving: false,
        };
        r.send(k, 7, Frame::Coord(hb));
    };
    let mut st = state(40, 3);
    let node = st.nodes.get_mut(&1).unwrap();
    node.addr = "new:7000".into();
    node.nonce = 42;
    let ready = || store.serving_at(Some("new:7000"));
    r.deliver(7, C::State(st.clone()));
    report(&mut r, 0, 40);
    assert!(!ready(), "core 1 has not passed its startup fence");
    report(&mut r, 1, 40);
    assert!(ready());
    st.version += 1;
    st.nodes.get_mut(&1).unwrap().nonce = 41;
    r.deliver(7, C::State(st.clone()));
    assert!(!ready(), "other disk's address was accepted");
    st.version += 1;
    st.nodes.get_mut(&1).unwrap().nonce = 42;
    r.deliver(7, C::State(st.clone()));
    assert!(ready());
    store.0.applied.lock().unwrap().1 -= Duration::from_secs(10);
    report(&mut r, 0, 40);
    assert!(!ready(), "duplicate state extended readiness");
    assert!(store.serving());
    report(&mut r, 0, 42);
    report(&mut r, 1, 42);
    assert!(ready());
}

#[tokio::test]
async fn stopping_core_only_retries_safe_requests() {
    let (store, _tx, _, mut rxs) = test_store(1);
    let rx = rxs.pop().unwrap();
    let request = |tx| CoreIn::Read(0, vec![], tx);
    // The timeout selects the same retry policy as for a lost network reply.
    for (timeout, code) in [(READ_TIMEOUT, 0), (WRITE_TIMEOUT, 504)] {
        let pending = store.ask(0, request, timeout);
        let (reply, ()) = tokio::join!(biased; pending, async { drop(rx.try_recv().unwrap()) });
        assert_eq!(reply.unwrap_err().code, code);
    }
    drop(rx);
    assert_eq!(store.ask(0, request, WRITE_TIMEOUT).await.unwrap_err().code, 0);
}

#[test]
fn forwarded_read_routes_by_home_only_on_a_live_node() {
    let (store, state_tx, _, rxs) = test_store(4);
    let mut st = state(1, 1);
    st.groups[1].leader = 1;
    let key = (0..)
        .map(|i| obj::data_key("example.org/widgets!tenant", "ns", &i.to_string()))
        .find(|k| route(&st, k) == 1)
        .unwrap();
    let keys = vec![key];
    assert!(store.0.peer_route(&keys).is_none());
    state_tx.send_replace(Some(Arc::new(st.clone())));
    let read = Frame::Read { id: 7, keys: keys.clone() };
    store.0.peer_held(2, read, Bytes::new()).unwrap();
    // Group 1 lives at home 3. The physical prefix is still for the
    // serving core to set, after admission has consumed the scope.
    let CoreIn::PeerRead(2, 7, 1, got, _permit) = rxs[3].try_recv().unwrap() else {
        panic!("forwarded to wrong group");
    };
    assert_eq!(got, keys);
    assert!(store.0.peer_route(&[keys[0].clone(), vec![0; 3]]).is_none());
    st.nodes.get_mut(&1).unwrap().dead = true;
    state_tx.send_replace(Some(Arc::new(st)));
    assert!(store.0.peer_route(&keys).is_none());
}

#[test]
fn shutdown_does_not_extend_a_moved_writes_deadline() {
    use oneshot::error::TryRecvError::{Closed, Empty};
    let (store, _state_tx, _, _rxs) = test_store(2);
    let slots = &store.0.pending;
    let (write, mut w) = store.0.register(WRITE_TIMEOUT, Some(2), Some(0));
    let (_read, mut r) = store.0.register(READ_TIMEOUT, Some(2), Some(0));
    slots.redirect(Some(&state(1, 1)));
    let deadline = slots.shard(write.id)[&write.id].due;
    slots.redirect(None);
    assert!(matches!(r.try_recv(), Err(Closed)));
    assert!(matches!(w.try_recv(), Err(Empty)));
    slots.expire(deadline);
    assert!(matches!(w.try_recv(), Err(Closed)));
}

#[test]
fn leader_move_retries_only_reads_still_waiting_on_the_old_leader() {
    use oneshot::error::TryRecvError::{Closed, Empty};
    let (store, state_tx, _, _rxs) = test_store(2);
    let mut router = test_router(store.clone(), state_tx);
    let mut initial = state(1, 1);
    initial.groups[0].leader = 2;
    router.deliver(7, C::State(initial.clone()));
    let register = |group| store.0.register(READ_TIMEOUT, Some(2), group);
    let (moved, mut a) = register(Some(0));
    let (stable, mut b) = register(Some(1));
    let write = |group| store.0.register(WRITE_TIMEOUT, Some(2), group);
    let (old, mut c) = write(Some(0));
    let (_lost, mut late) = write(Some(0));
    let (_untouched, mut same) = write(Some(1));
    let (canceled, mut d) = register(Some(1));
    let id = canceled.id;
    drop(canceled);
    assert!(matches!(d.try_recv(), Err(Closed)));
    assert!(store.0.pending.reply(id, 2).is_none());
    router.deliver(7, C::State(state(1, 1))); // duplicate version
    initial.version += 1;
    router.deliver(7, C::State(initial));
    assert!(matches!(a.try_recv(), Err(Empty)));
    let before = Instant::now();
    router.deliver(7, C::State(state(3, 1)));
    assert!(matches!(a.try_recv(), Err(Closed)));
    assert!(store.0.pending.reply(moved.id, 2).is_none());
    assert!(matches!(b.try_recv(), Err(Empty)));
    assert!(matches!(c.try_recv(), Err(Empty)));
    assert!(store.0.pending.reply(stable.id, 1).is_none());
    assert!(store.0.pending.reply(stable.id, 2).is_some());
    // The old leader can still acknowledge a write. A missing reply
    // is ambiguous after the grace period, not an immediate retry.
    store.0.pending.expire(before + Duration::from_millis(999));
    assert!(store.0.pending.reply(old.id, 1).is_none());
    assert!(store.0.pending.reply(old.id, 2).is_some());
    assert!(matches!(late.try_recv(), Err(Empty)));
    store.0.pending.expire(Instant::now() + Duration::from_secs(1));
    assert!(matches!(late.try_recv(), Err(Closed)));
    assert_eq!(lost(WRITE_TIMEOUT).code, 504);
    assert!(matches!(same.try_recv(), Err(Empty)));
}

/// The router sends one immutable state object to every core FIFO and publishes the same
/// object to the watch only after every enqueue. The original is not mutated by cores.
#[test]
fn shared_state_is_one_arc_for_all_cores_watch_and_queues() {
    let (store, state_tx, state_rx, mut rxs) = test_store(64);
    let mut r = test_router(store, state_tx);
    let st = state(40, 3);
    r.deliver(7, C::State(st.clone()));
    let published = state_rx.borrow().clone().expect("newer state published");
    let mut ptrs = vec![];
    for (k, rx) in rxs.iter_mut().enumerate() {
        let mut msgs = vec![];
        while let Ok(m) = rx.try_recv() {
            msgs.push(m);
        }
        assert!(
            matches!(msgs.first(), Some(CoreIn::State(from, _)) if *from == 7),
            "core {k}: state not queued before its subscriptions"
        );
        let states: Vec<_> = msgs
            .into_iter()
            .filter_map(|m| match m {
                CoreIn::State(from, st) => Some((from, st)),
                _ => None,
            })
            .collect();
        assert_eq!(states.len(), 1, "core {k}: state not queued exactly once");
        assert_eq!(states[0].0, 7, "core {k}: sender identity changed");
        assert_eq!(*states[0].1, st, "core {k}: state payload changed");
        ptrs.push(Arc::as_ptr(&states[0].1));
    }
    assert!(ptrs.windows(2).all(|w| w[0] == w[1]), "cores got different state objects");
    assert_eq!(ptrs[0], Arc::as_ptr(&published), "watch did not publish the queued object");
    assert_eq!(*published, st);
}

/// Older and duplicate states are still queued to every core, in order and with their
/// original sender; only a strictly newer state may publish. A dropped core receiver keeps
/// the ignored-send behavior (deliver must not panic).
#[test]
fn old_duplicate_and_dropped_core_keep_router_ingress() {
    let (store, state_tx, state_rx, mut rxs) = test_store(64);
    drop(rxs.pop().expect("64 receivers"));
    let mut r = test_router(store, state_tx);
    let (a, b, c) = (state(3, 3), state(1, 1), state(3, 9));
    r.deliver(7, C::State(a.clone()));
    let first = state_rx.borrow().clone().expect("newer state published");
    r.deliver(8, C::State(b.clone()));
    r.deliver(9, C::State(c.clone()));
    let published = state_rx.borrow().clone().expect("watch state");
    assert!(Arc::ptr_eq(&published, &first), "old/duplicate state published");
    assert_eq!(*published, a, "duplicate changed the published state");
    let mut ptrs = vec![];
    for (k, rx) in rxs.iter_mut().enumerate() {
        let states: Vec<_> = rx
            .try_iter()
            .filter_map(|m| match m {
                CoreIn::State(from, st) => Some((from, st)),
                _ => None,
            })
            .collect();
        assert_eq!(states.len(), 3, "core {k}: state dropped");
        assert_eq!(
            states.iter().map(|s| s.0).collect::<Vec<_>>(),
            vec![7, 8, 9],
            "core {k}: sender order changed"
        );
        assert_eq!(
            states.iter().map(|s| s.1.version).collect::<Vec<_>>(),
            vec![3, 1, 3],
            "core {k}: version order changed"
        );
        assert_eq!(*states[0].1, a);
        assert_eq!(*states[1].1, b);
        assert_eq!(*states[2].1, c);
        ptrs.push(states.iter().map(|s| Arc::as_ptr(&s.1)).collect::<Vec<_>>());
    }
    assert!(ptrs.windows(2).all(|w| w[0] == w[1]), "cores did not share one object per delivery");
    assert_ne!(ptrs[0][0], ptrs[0][1], "old state reused the newer object");
    assert_ne!(ptrs[0][1], ptrs[0][2], "duplicate reused the old object");
    assert_ne!(ptrs[0][0], ptrs[0][2], "duplicate reused the newer object");
}

/// A pushed position reaches every core leading a group here (core 0: group 0 of `state`;
/// group 1 is led elsewhere) unless it is older than the last one. An unchanged one answers
/// a poll: a group that was not an idle leader at the last push (e.g. still electing after a
/// restart) has no other way to learn the position of an idle sequencer.
/// A newer one within `PUSH_GAP` of the last waits for it (only the newest).
#[test]
fn unchanged_position_push_reaches_the_cores_again() {
    let before = POS.load(Ordering::Relaxed);
    let (store, state_tx, _state, mut rxs) = test_store(2);
    let mut r = test_router(store, state_tx);
    r.deliver(DEV_COORD, C::State(state(1, 1)));
    drain(&mut rxs);
    // None: the held-back push's gap is over.
    let mut push = |r: &mut Router, p: Option<(u64, u64)>| {
        match p {
            Some((ep, rev)) => {
                r.inbound(DEV_COORD, repl::encode(&C::Pos { req: coord::PUSH, ep, rev }))
            }
            None => r.release(),
        }
        let got = drain(&mut rxs).into_iter().filter_map(|(k, _, f)| match f {
            Frame::Coord(C::Pos { ep, rev, .. }) => Some((k, ep, rev)),
            _ => None,
        });
        got.collect::<Vec<_>>()
    };
    assert_eq!(push(&mut r, Some((1, 24))), [(0, 1, 24)]);
    let got = push(&mut r, Some((1, 24)));
    assert_eq!(got, [(0, 1, 24)], "unchanged push dropped");
    assert_eq!(push(&mut r, Some((1, 20))), [], "older push forwarded");
    r.positions.3 = u64::MAX;
    assert_eq!(push(&mut r, Some((2, 2))), [], "within the gap");
    assert_eq!(push(&mut r, Some((2, 3))), [], "within the gap");
    assert_eq!(push(&mut r, Some((1, 30))), [], "older epoch's push");
    assert_eq!(push(&mut r, None), [(0, 2, 3)]);
    r.positions.3 = 0;
    assert_eq!(push(&mut r, Some((2, 4))), [(0, 2, 4)]);
    // Include stale and coalesced frames. Other tests may share the process.
    assert!(router_stats()["pos"].as_u64().unwrap() >= before + 7);
}

/// A merger probing a leader that answers `Gone` (its log no longer reaches the
/// merger's cursor) reverts to the source it kept consuming, instead of the failed leader.
#[test]
fn gone_probe_reverts_to_kept_source() {
    use super::stream::{Events, Gone};
    let (store, tx, _, _rxs) = test_store(1);
    let mut r = test_router(store, tx);
    let mut st = state(1, 1);
    st.groups.truncate(1);
    st.topo[0].ranges.truncate(1);
    st.groups[0].leader = 2;
    r.deliver(DEV_COORD, C::State(st));
    // Local core 1 answers; a probe then subscribes at the leader (2).
    let (sid0, typ) = {
        let m = r.merger.as_mut().unwrap();
        let (sid0, typ) = (m.sid(0).unwrap(), m.typ.clone());
        m.on_events(
            1000,
            Events {
                sid: sid0,
                g: 0,
                typ: typ.as_str().into(),
                start: Some(0),
                prev: 0,
                events: vec![],
                wm: 0,
            },
        );
        (sid0, typ)
    };
    // The stuck source is at the stream minimum: tick probes the leader.
    let outs = r.merger.as_mut().unwrap().tick(1001, |_, _| false);
    r.stream(outs);
    assert_eq!(r.srcs[0], 2, "probe must subscribe at the leader");
    let sid1 = r.merger.as_ref().unwrap().sid(0).unwrap();
    // The leader's log no longer reaches the cursor: it answers Gone.
    r.on_stream(Frame::Gone(Gone { sid: sid1, g: 0, typ }));
    assert_eq!(r.srcs[0], 1, "Gone must revert to the kept source (sid {sid0})");
    assert_eq!(r.merger.as_ref().unwrap().sid(0), Some(sid0));
}
