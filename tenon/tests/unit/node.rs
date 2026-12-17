use super::*;
use std::collections::BTreeSet;

impl Store {
    /// Wait for each core, not just the first one to raise the shared horizon.
    pub(crate) async fn set_horizon(&self, h: u64) {
        for core in &self.0.cores {
            let (done, applied) = oneshot::channel();
            core.send(CoreIn::Horizon(h, done)).unwrap();
            applied.await.unwrap();
        }
    }
}

fn batch() -> Frame {
    Frame::Txn {
        id: 2,
        g: 1,
        step: Box::new(Step::One),
        conds: vec![(vec![0; 256].into(), 1); 1000],
        changes: vec![],
        writes: vec![],
        user: String::new(),
        groups: vec![],
        auth_rev: 0,
    }
}

#[test]
fn peer_read_limit_and_refusal_scale_with_storage_cores() {
    let f = Frame::Read { id: 1, keys: vec![] };
    for (cores, limit) in [(1, 4096), (8, 8192), (16, 16384), (64, 16384)] {
        let t = peer_tasks(cores);
        let _held = t[0].try_acquire_many(limit - 1).unwrap();
        let last = permit(&t, &f, cores, 0).unwrap();
        assert!(permit(&t, &f, cores, 0).is_none());
        let err = rows(refused(f.clone(), cores).unwrap()).unwrap_err();
        assert_eq!(err.code, 429);
        let why = format!("the group leader has {limit} forwarded reads in progress");
        assert!(err.message.contains(&why), "{}", err.message);
        drop(last);
        assert!(permit(&t, &f, cores, 0).is_some());
    }
}

#[tokio::test]
async fn cells_share_one_peer_read_limit() {
    let cfg = Config {
        id: 1,
        data: vec![],
        retention: Duration::from_secs(3600),
        cores: 8,
        coords: vec![],
        disks: vec![],
    };
    let stores = Store::start_cells(cfg, None, 2, Some(2)).unwrap();
    let _held = stores[0].0.peer_tasks[0].try_acquire_many(8192).unwrap();
    assert_eq!(stores[1].0.peer_tasks[0].available_permits(), 0);
    for s in &stores {
        s.shutdown().await;
    }
}

#[test]
fn forwarded_batch_charges_conditions_and_per_write_identity() {
    let t = budgets([1, 1, WRITE_QUANTUM]);
    let admits = |f: &Frame| permit(&t, f, 16, repl::encode(f).len()).is_some();
    let mut f = batch();
    assert!(!admits(&f));
    if let Frame::Txn { conds, writes, .. } = &mut f {
        conds.clear();
        *writes = vec![(vec![0; 128].into(), String::new(), vec![]); 50];
    }
    assert!(admits(&f));
    if let Frame::Txn { groups, .. } = &mut f {
        groups.push("g".repeat(2048));
    }
    assert!(repl::encode(&f).len() < 64 << 10);
    assert!(!admits(&f));
}

#[tokio::test(start_paused = true)]
async fn stalled_peer_write_keeps_charge_past_caller_deadline() {
    let (tx, rx) = std::sync::mpsc::channel();
    let inner = Inner::new(
        1,
        vec![tx.into()],
        watch::channel(None).1,
        None,
        peer_tasks(1),
        vec![],
        watch::channel(0).1,
    )
    .unwrap();
    let store = Store(Arc::new(inner), None);
    store.set_ctx(Arc::new(|_, _, _, _, _| Box::pin(async { Ok(master()) })));
    let mut finish = batch();
    if let Frame::Txn { step, conds, .. } = &mut finish {
        **step = Step::Finish { tx: 1, at: 0, keys: vec![] };
        conds.clear();
    }
    for (f, i, limit) in [(batch(), 2, PEER_WRITES), (finish, 3, PEER_CLEANUP)] {
        let raw = repl::encode(&f);
        assert!(store.0.peer_held(2, f, raw).is_ok());
        tokio::task::yield_now().await;
        let queued = rx.try_recv().unwrap();
        let pool = &store.0.peer_tasks[i];
        // The submitted write still owns its permit. Later local and
        // forwarded writes can safely move without entering the queue.
        store.0.frozen.store(true, Ordering::Relaxed);
        let op = || {
            let op = Op::Create { key: widget("later"), object: serde_json::json!({}) };
            MOp::Op(Arc::new(Submit { op, ctx: master(), exp: vec![] }))
        };
        let local = store.ask(0, |tx| CoreIn::Op(1, op(), tx), WRITE_TIMEOUT);
        let remote = store.peer_write(0, 1, op());
        let attempts = async { [local.await, remote.await] };
        for result in tokio::time::timeout(Duration::from_secs(1), attempts).await.unwrap() {
            assert_eq!(result.unwrap_err().code, not_leader().code);
        }
        assert!(rx.try_recv().is_err());
        store.0.pending.expire(Instant::now() + WRITE_TIMEOUT);
        tokio::task::yield_now().await;
        assert!(pool.available_permits() < limit);
        drop(queued);
        tokio::task::yield_now().await;
        assert_eq!(pool.available_permits(), limit);
        store.0.frozen.store(false, Ordering::Relaxed);
    }
}

#[test]
fn stalled_forwards_share_a_bounded_pool() {
    let t = budgets([1, 1, PEER_WRITES]);
    let f = Frame::Forward {
        id: 1,
        op: vec![],
        user: String::new(),
        groups: vec![],
        version: String::new(),
        auth_rev: 0,
    };
    let txn = |step| Frame::Txn {
        id: 2,
        g: 1,
        step: Box::new(step),
        conds: vec![],
        changes: vec![],
        writes: vec![],
        user: String::new(),
        groups: vec![],
        auth_rev: 0,
    };
    for (cores, bytes, limit) in [(1, 512, 4096), (8, 512, 32768), (64, 16 << 20, 15)] {
        let held: Vec<_> = (0..limit).map(|_| permit(&t, &f, cores, bytes).unwrap()).collect();
        assert!(permit(&t, &f, cores, bytes).is_none());
        if bytes == 512 {
            assert!(permit(&t, &txn(Step::One), cores, 100).is_none());
            let finish = txn(Step::Finish { tx: 1, at: 0, keys: vec![] });
            let cleanup = permit(&t, &finish, cores, crate::net::MAX_FRAME).unwrap();
            assert!(permit(&t, &finish, cores, 100).is_none());
            drop(cleanup);
            assert!(permit(&t, &finish, cores, 100).is_some());
            assert!(permit(&t, &Frame::Read { id: 3, keys: vec![] }, cores, 100).is_some());
        }
        drop(held);
        assert_eq!(t[2].available_permits(), PEER_WRITES);
    }
}

/// before the merger's first publish `latest` = 0 says nothing: a list or a watch from
/// 0 must wait (or 504), not scan up to 0 and miss every row. Bug 88: no wait.
#[tokio::test(start_paused = true)]
async fn fresh_waits_first_publish() {
    for b in [0, 88] {
        crate::repl::BUG.with(|x| x.set(b));
        let (tx, rx) = tokio::sync::watch::channel(0);
        let t = Duration::from_millis(50);
        let early = tokio::time::timeout(t, super::published(rx.clone(), 0)).await;
        tx.send_replace(0);
        let after = tokio::time::timeout(t, super::published(rx, 0)).await;
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(early.is_err(), b == 0, "bug {b}");
        assert!(after.is_ok_and(|r| r.is_ok()));
    }
}

/// A late group can put a registration below the merger's first cut. The first
/// batch then carries only the watermark: the cache must find the tenant by scan.
#[tokio::test]
async fn registration_before_first_publish_is_in_the_boot_registry() {
    let storage = Store::spawn(None, Duration::from_secs(60));
    storage.ready().await.unwrap();
    // Share the actual leaders, but give the joining API its own unpublished stream.
    let (cut, latest) = watch::channel(0);
    let inner = Inner::new(
        storage.id(),
        storage.0.cores.clone(),
        storage.0.state.clone(),
        None,
        peer_tasks(storage.0.cores.len()),
        vec![],
        latest,
    )
    .unwrap();
    let joining = Store(Arc::new(inner), None);
    let boot = tokio::spawn(crate::api::Api::new(joining.clone(), Duration::from_secs(1)));
    // Let startup reach the first-cut wait (or finish the empty scan on a buggy node).
    tokio::time::timeout(Duration::from_secs(5), async {
        while cut.receiver_count() == 1 && !boot.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let key = obj::parse_data_key(&obj::data_key(obj::TENANT_TYPE, "", "tenant")).unwrap();
    let object = serde_json::json!({"spec":{"cell":0}});
    let ctx = Ctx { cells: 1, version: "v1".into(), ..master() };
    let tenant = storage.op(Op::Create { key, object }, ctx).await.unwrap();
    let uid = tenant.object()["metadata"]["uid"].as_str().unwrap();
    let watermark = tenant.record.rev;
    cut.send_replace(watermark);
    let batch = Committed { events: vec![], watermark, reset: false, skipped: false };
    assert!(joining.0.hub.send(Arc::new(batch)).is_ok());
    let api = tokio::time::timeout(Duration::from_secs(5), boot).await.unwrap().unwrap();
    assert!(api.registry().borrow().tenants.contains_key(uid));
    storage.shutdown().await;
}

fn widget(n: &str) -> obj::Key {
    obj::Key {
        tenant: String::new(),
        group: "demo.tenon.io".into(),
        plural: "widgets".into(),
        ns: "demo".into(),
        name: n.into(),
    }
}

fn master() -> obj::Ctx {
    obj::Ctx {
        ident: Identity { user: "t".into(), groups: vec!["system:masters".into()] },
        ..Default::default()
    }
}

#[tokio::test]
async fn forwarded_schema_validation_keeps_strict_mode() {
    let context: CtxFn = Arc::new(|_, _, _, _, _| {
        Box::pin(async {
            let schema =
                obj::schema::Schema::compile(&serde_json::json!({"type":"object"})).unwrap();
            Ok(Ctx { schema: Some(Arc::new(schema)), ..master() })
        })
    });
    for strict_fields in [false, true] {
        let op = Op::Create { key: widget("w"), object: serde_json::json!({"typo":1}) };
        let ctx = Ctx { strict_fields, ..master() };
        let wire = forward_write(&Submit { op, ctx, exp: vec![] });
        let s = Store::forwarded(&context, &wire, Identity::default(), "v1".into(), 0, vec![])
            .await
            .unwrap();
        let plan = obj::plan(&s.op, &s.ctx, None, "now");
        if strict_fields {
            assert_eq!(plan.unwrap_err().code, 400);
        } else {
            assert!(plan.is_ok());
        }
    }
}

/// New writers continually replace the old ones on a non-unique value. No
/// reader needs a quiescent index, but none can pass the last old writer.
#[test]
fn overlapping_index_prepares() {
    for last in 0..8 {
        let mut through = None;
        let mut revisions = [1, 2, 3, 4, 5, 6, 7, 8];
        for step in 0..=8 {
            let mut row = vec![];
            let holds = revisions.map(|r| -> machine::Hold {
                (
                    r,
                    obj::data_key("test.io/objects", "", "a").into(),
                    r,
                    0,
                    Some(obj::Plan::Index(vec![], false)),
                )
            });
            ciborium::ser::into_writer(&holds, &mut row).unwrap();
            assert_eq!(machine::index_pending(&row, &mut through).unwrap(), step < 8);
            revisions[(last + step + 1) % 8] += 8;
        }
    }
}

/// Intercept the real Store driver's requests without stopping the serving core.
fn intercept(
    store: &Store,
    g: u32,
    mut step: impl FnMut(CoreIn) -> Option<CoreIn> + Send + 'static,
) -> Store {
    let mut cores = store.0.cores.clone();
    let k = core_of(&store.state(), g, cores.len());
    let (tx, rx) = std::sync::mpsc::channel();
    let core = std::mem::replace(&mut cores[k], tx.into());
    // A blocking Tokio task would prevent the paused clock from advancing
    // while a reader waits for a lock held at the cut.
    std::thread::spawn(move || {
        for msg in rx {
            if let Some(msg) = step(msg) {
                core.send(msg).unwrap();
            }
        }
    });
    let inner = Inner::new(
        1,
        cores,
        store.0.state.clone(),
        None,
        peer_tasks(2),
        vec![],
        watch::channel(0).1,
    )
    .unwrap();
    Store(Arc::new(inner), None)
}

type HeldFinish = (MOp, Tx<Vec<Outcome>>);

/// Request delivery, application and reply are separate events.
fn interrupt_finish(store: &Store, g: u32) -> (Store, oneshot::Receiver<HeldFinish>) {
    let (cut, request) = oneshot::channel();
    let mut cut = Some(cut);
    let store = intercept(store, g, move |msg| match msg {
        CoreIn::Op(group, op @ MOp::Txn { step: Step::Finish { .. }, .. }, reply)
            if group == g && cut.is_some() =>
        {
            let _ = cut.take().unwrap().send((op, reply));
            None
        }
        other => Some(other),
    });
    (store, request)
}

fn pause_once(
    store: &Store,
    g: u32,
    mut at: impl FnMut(&CoreIn) -> bool + Send + 'static,
) -> (Store, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (cut, paused) = oneshot::channel();
    let (resume, go) = oneshot::channel();
    let mut gate = Some((cut, go));
    let store = intercept(store, g, move |msg| {
        if at(&msg)
            && let Some((cut, go)) = gate.take()
        {
            let _ = cut.send(());
            let _ = go.blocking_recv();
        }
        Some(msg)
    });
    (store, paused, resume)
}

impl Store {
    pub(crate) fn pause_index_scan(
        &self,
        value: &[u8],
    ) -> (Self, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let g = route(&self.state().unwrap(), value);
        pause_once(
            self,
            g,
            move |msg| matches!(msg, CoreIn::Scan(group, _, from, ..) if *group == g && from[4] == b'g'),
        )
    }
}

fn indexed() -> Ctx {
    let index = obj::Index {
        name: "slot".into(),
        fields: vec![vec!["spec".into(), "slot".into()]],
        unique: false,
        fleet_unique: false,
    };
    Ctx { indexes: Arc::new([index]), ..master() }
}

fn slots(key: &Key) -> impl Iterator<Item = (String, Vec<u8>)> {
    (0..).map(|i| {
        let slot = format!("{}-{i}", key.name);
        let v = obj::value_key(&key.group, "slot", std::slice::from_ref(&slot)).unwrap();
        (slot, v)
    })
}

/// An index-only participant returns no object outcome. A full set of
/// object outcomes alone isn't evidence that Finish succeeded.
#[tokio::test]
async fn lost_index_finish_is_not_a_successful_write() {
    #[derive(Debug)]
    enum Fault {
        Refuse,
        DropRequest,
        DropReply,
        Deadline,
    }
    let store = Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.unwrap();
    let state = store.st().await.unwrap();
    tokio::time::pause();
    for (i, fault) in [Fault::Refuse, Fault::DropRequest, Fault::DropReply, Fault::Deadline]
        .into_iter()
        .enumerate()
    {
        let key = widget(&format!("w{i}"));
        let (slot, value) =
            slots(&key).find(|(_, v)| route(&state, v) != route(&state, &key.data())).unwrap();
        let (g, e) = store.owner(&value).await.unwrap();
        let (driver, cut) = interrupt_finish(&store, g);
        let object = serde_json::json!({"metadata":{"name":key.name},"spec":{"slot":slot}});
        let s = driver.weak();
        let op = Op::Create { key: key.clone(), object };
        let write = tokio::spawn(async move { s.op(op, indexed()).await });
        let (finish, mut reply) = cut.await.unwrap();
        let MOp::Txn { step: Step::Finish { tx, at, .. }, .. } = &finish else { unreachable!() };
        let decision = machine::record_key(&key.data(), *tx);
        let seen = store.get(&key.data()).await.unwrap().unwrap();
        assert_eq!(seen.rev, *at);
        assert!(!write.is_finished());
        match fault {
            Fault::Refuse => reply.send(Err(ApiError::internal("cannot finish"))).unwrap(),
            Fault::DropRequest => drop(reply),
            Fault::DropReply => {
                let k = core_of(&store.state(), g, store.0.cores.len());
                store.peer_write(k, g, finish).await.unwrap();
                drop(reply);
            }
            Fault::Deadline => {
                tokio::time::advance(WRITE_TIMEOUT).await;
                driver.0.pending.expire(Instant::now() + WRITE_TIMEOUT);
                reply.closed().await;
            }
        }
        let result = write.await.unwrap();
        let prefix = obj::member_prefix(&value, &key.plural, &key.ns);
        let end = obj::prefix_end(&prefix);
        if matches!(fault, Fault::Refuse | Fault::Deadline) {
            assert_eq!(result.unwrap_err().code, 504, "{fault:?}");
            assert!(store.get_row(decision.clone()).await.unwrap().is_some());
            // A primary GET has observed the commit. Neither an empty
            // selector LIST nor an old transaction page is a valid answer.
            let (header, list, page) = tokio::join!(
                store.get_row(value.clone()),
                store.page_of(g, e, &prefix, &end, 2),
                store.page_of(g, e, &value, &end, 3)
            );
            assert_eq!(header.unwrap_err().code, 429);
            assert_eq!(list.unwrap_err().code, 429);
            assert_eq!(page.unwrap_err().code, 429);
            let mut sweeps = [None, None];
            store.resolve(&mut sweeps, u64::MAX);
            for task in sweeps.into_iter().flatten() {
                task.await.unwrap();
            }
            assert!(store.get_row(decision).await.unwrap().is_none());
        } else {
            assert_eq!(result.unwrap().record.rev, seen.rev);
        }
        let page = store.page_of(g, e, &value, &end, 3).await.unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(obj::value_of(&page[0].1).1, 1);
        assert_eq!(obj::member_data(&page[1].0).unwrap(), key.data());
        assert!(store.get_row(machine::lock_key(&value)).await.unwrap().is_none());
    }
    store.shutdown().await;
}

/// A selector read must wait for the first writer, but not the writer that
/// joined the same non-unique index after the read had established its fence.
#[tokio::test]
async fn shared_index_reader_does_not_wait_for_a_quiet_period() {
    let store = Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.unwrap();
    let state = store.st().await.unwrap();
    let (slot, value) = slots(&widget("shared")).next().unwrap();
    let (g, e) = store.owner(&value).await.unwrap();
    let mut writers = (0..)
        .map(|i| widget(&format!("w{i}")))
        .filter(|k| route(&state, &k.data()) != g)
        .map(|key| {
            let (driver, cut) = interrupt_finish(&store, g);
            let object = serde_json::json!({"metadata":{"name":key.name},"spec":{"slot":slot}});
            let op = Op::Create { key: key.clone(), object };
            let write = tokio::spawn(async move { driver.op(op, indexed()).await });
            (key, write, cut)
        });
    tokio::time::pause();
    let (first, write, cut) = writers.next().unwrap();
    let (finish, reply) = cut.await.unwrap();

    // Pause the second lock lookup, after the reader has seen the first prepare.
    let lock = machine::lock_key(&value);
    let mut reads = 0;
    let (reader, paused, resume) = pause_once(&store, g, move |msg| {
        if matches!(msg, CoreIn::Read(_, keys, _) if keys.first() == Some(&lock)) {
            reads += 1;
        }
        reads == 2
    });
    let prefix = obj::member_prefix(&value, &first.plural, &first.ns);
    let read =
        tokio::spawn(
            async move { reader.page_of(g, e, &prefix, &obj::prefix_end(&prefix), 3).await },
        );
    paused.await.unwrap();
    let (_, later, cut) = writers.next().unwrap();
    let (next, ack) = cut.await.unwrap();
    let k = core_of(&store.state(), g, store.0.cores.len());
    reply.send(store.peer_write(k, g, finish).await).unwrap();
    write.await.unwrap().unwrap();
    resume.send(()).unwrap();
    let page = read.await.unwrap().unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(obj::member_data(&page[0].0).unwrap(), first.data());
    assert!(!later.is_finished());
    ack.send(store.peer_write(k, g, next).await).unwrap();
    later.await.unwrap().unwrap();
    store.shutdown().await;
}

#[tokio::test]
async fn stalled_sweep_does_not_block_another_cores_next_recovery() {
    let store = Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.unwrap();
    let state = store.st().await.unwrap();
    assert_eq!(store.0.cores.len(), 2);
    let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let resolver = intercept(&store, 0, move |m| match m {
        CoreIn::Stuck(_, reply) => {
            tx.send(reply).unwrap();
            None
        }
        other => Some(other),
    });
    let mut sweeps = [None, None];
    resolver.resolve(&mut sweeps, u64::MAX);
    let blocked = requests.recv().await.unwrap();
    sweeps[1].take().unwrap().await.unwrap();

    // A new orphan on core 1 needs another sweep while core 0 still waits.
    let key = (0..)
        .map(|i| widget(&format!("orphan-{i}")))
        .find(|k| route(&state, &k.data()) == 1)
        .unwrap();
    let object = serde_json::json!({"metadata":{"name":key.name}});
    let op = Op::Create { key: key.clone(), object };
    let prep = Step::Prepare { tx: 42, primary: widget("orphan-primary").data().into() };
    let item = Item::Write(Arc::new(Submit { op, ctx: master(), exp: vec![] }));
    store.txn_at(1, prep, &[item]).await.unwrap();
    let lock = machine::lock_key(&key.data());
    assert!(store.get_row(lock.clone()).await.unwrap().is_some());
    resolver.resolve(&mut sweeps, u64::MAX);
    sweeps[1].take().unwrap().await.unwrap();
    assert!(store.get_row(lock).await.unwrap().is_none());
    assert!(store.get(&key.data()).await.unwrap().is_none());
    blocked.send(Ok(vec![])).unwrap();
    sweeps[0].take().unwrap().await.unwrap();
    assert!(requests.try_recv().is_err());
    store.shutdown().await;
}

/// A CAS moves a live object between two values on the same participant
/// that holds a second object. Stop between Decide and Finish: the final
/// state alone cannot tell us if either stale read escaped in that window.
#[tokio::test]
async fn interrupted_membership_move() {
    use serde_json::json;
    let store = Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.unwrap();
    let state = store.st().await.unwrap();
    let key = widget("primary");
    let (old_slot, old) =
        slots(&key).find(|(_, v)| route(&state, v) != route(&state, &key.data())).unwrap();
    let (g, e) = store.owner(&old).await.unwrap();
    let (new_slot, new) = slots(&key).find(|(_, v)| *v != old && route(&state, v) == g).unwrap();
    let child = (0..)
        .map(|i| widget(&format!("child-{i}")))
        .find(|k| route(&state, &k.data()) == g)
        .unwrap();
    let create = Op::Create {
        key: key.clone(),
        object: json!({"metadata":{"name":key.name},"spec":{"slot":old_slot}}),
    };
    let old_version = store.op(create, indexed()).await.unwrap();
    let uid = &old_version.object()["metadata"]["uid"];
    let cas = Op::PatchMerge {
        key: key.clone(),
        patch: json!({"metadata":{"resourceVersion":old_version.record.rev.to_string()},"spec":{"slot":new_slot}}),
    };
    let add = Op::Create { key: child.clone(), object: json!({"metadata":{"name":child.name}}) };
    let (driver, cut) = interrupt_finish(&store, g);
    tokio::time::pause();
    let write =
        tokio::spawn(
            async move { driver.txn(vec![], vec![(cas, indexed()), (add, master())]).await },
        );
    let (finish, reply) = cut.await.unwrap();
    let observed = store.get(&key.data()).await.unwrap().unwrap();
    let object = observed.object().unwrap();
    assert_eq!(object["metadata"]["uid"], *uid);
    assert_eq!(object["spec"]["slot"], new_slot);
    assert!(observed.rev > old_version.record.rev);
    let keys = vec![key.data(), child.data()];
    let scan = |v: Vec<u8>| {
        let store = &store;
        async move { store.page_of(g, e, &v, &obj::prefix_end(&v), 3).await }
    };
    let (batch, before, after) =
        tokio::join!(store.get_many(keys.clone()), scan(old.clone()), scan(new.clone()));
    for err in [batch.unwrap_err(), before.unwrap_err(), after.unwrap_err()] {
        assert_eq!(err.code, 429);
    }
    let k = core_of(&store.state(), g, store.0.cores.len());
    let applied = store.peer_write(k, g, finish).await.unwrap();
    reply.send(Ok(applied)).unwrap();
    let outcomes = write.await.unwrap().unwrap();
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].record.rev, observed.rev);
    for (row, out) in store.get_many(keys.clone()).await.unwrap().into_iter().zip(&outcomes) {
        let row = row.unwrap();
        assert_eq!(row.rev, out.record.rev);
        assert_eq!(row.object().unwrap(), out.object());
    }
    assert!(scan(old).await.unwrap().is_empty());
    let page = scan(new.clone()).await.unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(obj::value_of(&page[0].1).1, 1);
    assert_eq!(obj::member_data(&page[1].0).unwrap(), key.data());

    // The same prepared deletes must roll back on a stale CAS and disappear
    // together on a fresh one. Stop before delivering each decision.
    for (rv, commit) in [(old_version.record.rev, false), (observed.rev, true)] {
        let (driver, cut) = interrupt_finish(&store, g);
        let cond = (key.data(), rv);
        let del = |k: &Key| Op::Delete { key: k.clone(), uid: None, rv: None };
        let writes = vec![(del(&key), indexed()), (del(&child), master())];
        let write = tokio::spawn(async move { driver.txn(vec![cond], writes).await });
        let (finish, reply) = cut.await.unwrap();
        let MOp::Txn { step: Step::Finish { at, .. }, .. } = &finish else { unreachable!() };
        assert_eq!(*at != 0, commit);
        assert_eq!(store.get(&keys[0]).await.unwrap().unwrap().is_tombstone(), commit);
        let (secondary, index) = tokio::join!(store.get(&keys[1]), scan(new.clone()));
        assert_eq!(secondary.unwrap_err().code, 429);
        assert_eq!(index.unwrap_err().code, 429);
        reply.send(store.peer_write(k, g, finish).await).unwrap();
        let result = write.await.unwrap();
        let rows = store.get_many(keys.clone()).await.unwrap();
        if commit {
            assert_eq!(result.unwrap().len(), 2);
            assert!(rows.into_iter().all(|r| r.unwrap().is_tombstone()));
            assert!(scan(new.clone()).await.unwrap().is_empty());
        } else {
            assert_eq!(result.unwrap_err().code, 409);
            for (row, out) in rows.into_iter().zip(&outcomes) {
                assert_eq!(row.unwrap().rev, out.record.rev);
            }
            assert_eq!(scan(new.clone()).await.unwrap(), page);
        }
    }
    store.shutdown().await;
}

/// A cascade's final scan must see either a prepared create or its object. The
/// grant fence rejects late preparations without blocking Finish of an old one.
#[tokio::test]
async fn prepared_create_across_cleanup_fence() {
    use super::machine::{self, Item, Step, Submit};
    let store = super::Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.unwrap();
    let st = store.st().await.unwrap();
    let make = |key: &obj::Key, ctx| {
        let object = serde_json::json!({"metadata":{"name":key.name}});
        let op = obj::Op::Create { key: key.clone(), object };
        Item::Write(Arc::new(Submit { op, ctx, exp: vec![] }))
    };
    let b = widget("child");
    let g = super::route(&st, &b.data());
    let a = (0..)
        .map(|i| widget(&format!("p{i}")))
        .find(|k| super::route(&st, &k.data()) != g)
        .unwrap();
    let primary = serde_bytes::ByteBuf::from(a.data());
    let tx = 17;
    let prep = Step::Prepare { tx, primary: primary.clone() };
    store.txn_at(g, prep.clone(), &[make(&b, master())]).await.unwrap();
    let lock = machine::lock_key(&b.data());
    let hold = store.get_rows(vec![lock.clone()]).await.unwrap().pop().unwrap().unwrap();
    assert!(machine::creating(&hold));
    // A point lookup cannot report the child missing while its primary can
    // commit on a different group. Public reads retry this internal result.
    let read = store.read_group(g, std::iter::once(&b.data())).await;
    assert_eq!(read.unwrap_err().code, machine::locked().code);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !store.creates_fenced(false, 1) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Redelivery of an existing Prepare is idempotent, but a new one is stale.
    store.txn_at(g, prep, &[make(&b, master())]).await.unwrap();
    let late = Step::Prepare { tx: tx + 1, primary: primary.clone() };
    let c = (0..)
        .map(|i| widget(&format!("late{i}")))
        .find(|k| super::route(&st, &k.data()) == g)
        .unwrap();
    let r = store.txn_at(g, late, &[make(&c, master())]).await;
    assert!(matches!(r, Err(e) if e.code == 409 && e.message.contains("metadata changed")));
    let decide =
        Step::Decide { tx, primary, commit: true, parts: vec![b.data().into()], until: u64::MAX };
    let fresh = obj::Ctx { seen: [1, 0], ..master() };
    let pg = super::route(&st, &a.data());
    let at = store.txn_at(pg, decide, &[make(&a, fresh)]).await.unwrap().pop().unwrap().record.rev;
    store.finish(tx, at, &[b.data()], 1).await.unwrap();
    assert!(store.get_rows(vec![lock]).await.unwrap()[0].is_none());
    assert!(store.get(&b.data()).await.unwrap().is_some());
    store.shutdown().await;
}

/// A key locked by a transaction whose driver is gone: a write to it waits until the
/// resolver aborts the transaction (after `TXN_TIMEOUT`, within `RETRY`); the prepared
/// write is not applied and the abort is recorded at the primary.
#[tokio::test]
async fn abandoned_lock_is_resolved() {
    use super::machine::{Item, Step, Submit};
    let store = super::Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.expect("first publish");
    let (key, ctx) = (widget, master());
    let create = || obj::Op::Create {
        key: key("b"),
        object: serde_json::json!({"metadata": {"name": "b"}}),
    };
    let (a, b) = (key("a").data(), key("b").data());
    let g = super::route(&store.st().await.unwrap(), &b);
    let s = Arc::new(Submit { op: create(), ctx: ctx.clone(), exp: vec![] });
    let prep = Step::Prepare { tx: 7, primary: a.clone().into() };
    store.txn_at(g, prep, &[Item::Write(s)]).await.unwrap();
    let t = std::time::Instant::now();
    store.op(create(), ctx.clone()).await.unwrap();
    assert!(t.elapsed() >= super::TXN_TIMEOUT - Duration::from_millis(500));
    assert!(t.elapsed() < super::RETRY);
    assert_eq!(store.decide(7, &a).await.unwrap(), 0, "not aborted");
    store.shutdown().await;
}

/// A transaction across groups whose request is dropped mid-way (its Prepares sent) still
/// finishes: its keys are writable at once, not after `TXN_TIMEOUT`, all or none written.
#[tokio::test]
async fn dropped_transaction_finishes() {
    let store = super::Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.expect("first publish");
    let st = store.st().await.unwrap();
    let mut keys: Vec<obj::Key> = vec![];
    for i in 0.. {
        let k = widget(&format!("w{i}"));
        let g = |k: &obj::Key| super::route(&st, &k.data());
        if keys.iter().all(|x| g(x) != g(&k)) {
            keys.push(k);
        }
        if keys.len() == 3 {
            break;
        }
    }
    let create = |k: &obj::Key| obj::Op::Create {
        key: k.clone(),
        object: serde_json::json!({"metadata": {"name": k.name}}),
    };
    let writes = keys.iter().map(|k| (create(k), master())).collect();
    let cut = tokio::time::timeout(Duration::ZERO, store.txn(vec![], writes)).await;
    assert!(cut.is_err(), "done in one poll");
    let t = std::time::Instant::now();
    let mut made = vec![];
    for k in &keys {
        made.push(store.op(create(k), master()).await.is_ok());
    }
    assert!(t.elapsed() < super::TXN_TIMEOUT / 2, "{:?}", t.elapsed());
    assert!(made.iter().all(|&m| m == made[0]), "{made:?}");
    store.shutdown().await;
}

/// A dev store (16 groups) with widgets `w0..` in namespace "demo", and their data range.
async fn widgets(n: usize) -> (super::Store, Vec<u8>, Vec<u8>) {
    let store = super::Store::spawn(None, Duration::from_secs(3600));
    store.ready().await.expect("first publish");
    let ctx = master();
    for i in 0..n {
        let name = format!("w{i}");
        let key = widget(&name);
        let object = serde_json::json!({"metadata": {"name": name}});
        store.op(obj::Op::Create { key, object }, ctx.clone()).await.unwrap();
    }
    let lo = obj::data_key("demo.tenon.io/widgets", "demo", "");
    let to = obj::prefix_end(&lo);
    (store, lo, to)
}

/// Every row of `p` as (group, key), asking for `need` rows each time. A page marked last
/// ends its group (a full one cannot know it is the last).
async fn take_all(p: &mut super::Pages, need: usize) -> Vec<(u32, Vec<u8>)> {
    let mut out = vec![];
    let mut ended = BTreeSet::new();
    while let Some((g, rows, last)) = p.next(need).await.unwrap() {
        if p.throttled {
            assert!(p.js.len() <= 1, "one scan in flight");
        }
        assert!(!rows.is_empty(), "no empty pages");
        assert!(!ended.contains(&g), "a page after group {g}'s last");
        if last {
            ended.insert(g);
        }
        out.extend(rows.into_iter().map(|(k, _)| (g, k)));
    }
    let groups: BTreeSet<u32> = out.iter().map(|r| r.0).collect();
    assert!(ended.is_subset(&groups));
    if p.page > 100 {
        assert_eq!(groups, ended, "every group's short last page says so");
    }
    out
}

/// `Pages` returns exactly `scan_page`'s rows (groups in order, keys in order within one),
/// whatever the page size and need, from the start or from any cursor.
#[tokio::test]
async fn pages_match_sequential_scan() {
    let (store, lo, to) = widgets(150).await;
    let (mut cur, mut want) = (lo.clone(), vec![]);
    loop {
        let rows = store.scan_page(&mut cur, &lo, &to, 1000).await.unwrap();
        if rows.is_empty() {
            break;
        }
        let g = u32::from_be_bytes(cur[..4].try_into().unwrap());
        want.extend(rows.into_iter().map(|(k, _)| (g, k)));
    }
    assert_eq!(want.len(), 150);
    let groups: BTreeSet<u32> = want.iter().map(|w| w.0).collect();
    assert!(groups.len() > 8, "rows spread over the groups: {groups:?}");
    let topo = store.topo().await.unwrap();
    for page in [1, 2, 5, 32, 1024] {
        for need in [1, 7, 100, usize::MAX] {
            for throttled in [false, true] {
                let mut p = store.pages(&lo, &lo, &to, page, topo.clone());
                p.throttled = throttled;
                let got = take_all(&mut p, need).await;
                assert!(got == want, "page {page} need {need} throttled {throttled}");
            }
        }
    }
    // Resume after any row, as a continue token does.
    for i in [0, 1, 17, 75, 148, 149] {
        let (g, k) = &want[i];
        let cursor = [&g.to_be_bytes()[..], &k[4..], &[0]].concat();
        let mut p = store.pages(&cursor, &lo, &to, 3, topo.clone());
        assert!(take_all(&mut p, 2).await == want[i + 1..], "after row {i}");
    }
    let from = obj::data_key("demo.tenon.io/widgets", "nobody", "");
    let end = obj::prefix_end(&from);
    let mut p = store.pages(&from, &from, &end, 32, topo.clone());
    assert!(p.next(usize::MAX).await.unwrap().is_none(), "empty range");
    let (gs, e) = topo;
    let mut stale = store.pages(&lo, &lo, &to, 32, (gs, e + 1));
    assert_eq!(stale.next(usize::MAX).await.err().unwrap().code, 1);
    store.shutdown().await;
}

/// Scans ahead follow the need: none while the first group covers it, then about as many
/// groups as the average group size says are needed; all of them for `usize::MAX`.
#[tokio::test]
async fn pages_scan_ahead_by_need() {
    let (store, lo, to) = widgets(150).await;
    let topo = store.topo().await.unwrap();
    let n = topo.0.len();
    let mut p = store.pages(&lo, &lo, &to, 1024, topo.clone());
    let (_, first, _) = p.next(1).await.unwrap().unwrap();
    assert!(p.js.is_empty(), "no scan ahead: the first group covered the need");
    assert!(p.slots.len() <= 1);
    let need = 4 * first.len();
    p.next(need).await.unwrap().unwrap();
    // About need / (average group size) groups opened (sizes vary).
    let ahead = p.slots.len();
    assert!((2..=6).contains(&ahead), "{ahead} groups for {need} rows");
    let mut p = store.pages(&lo, &lo, &to, 1024, topo.clone());
    p.next(usize::MAX).await.unwrap().unwrap();
    assert!(n <= super::AHEAD && p.next == n, "all groups at once");
    store.shutdown().await;
}

/// A group's next page is requested before the caller asks past the previous one.
#[tokio::test]
async fn pages_scan_a_group_ahead_of_the_caller() {
    let (store, lo, to) = widgets(60).await;
    let topo = store.topo().await.unwrap();
    let mut p = store.pages(&lo, &lo, &to, 1, topo.clone());
    let (g, rows, last) = p.next(usize::MAX).await.unwrap().unwrap();
    assert_eq!((rows.len(), last), (1, false));
    let s = &p.slots[&g];
    assert!(!s.done && (s.busy.is_some() || !s.pages.is_empty()));
    store.shutdown().await;
}

/// The `cores` file pins the data format: an old file or a different --cores refuses to start;
/// without --cores a node takes the dir's.
#[tokio::test]
async fn data_format_pins_dir() {
    let dir = std::env::temp_dir().join(format!("tenon-fmt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = |cores| super::Config {
        id: 1,
        data: vec![dir.clone()],
        retention: std::time::Duration::from_secs(3600),
        cores,
        coords: vec![],
        disks: vec![],
    };
    // A fresh dir starts; a restart with the same cores works.
    for _ in 0..2 {
        super::Store::start(cfg(2), None).expect("start").shutdown().await;
    }
    let mut other = cfg(2);
    other.id = 2;
    let e = super::Store::start(other, None).err().expect("started").to_string();
    assert!(e.contains("expected 2"), "{e}");
    // Without --cores, a node takes the dir's, else a default by CPU count.
    let d = dir.to_str();
    assert_eq!(super::cores(None, d, 64), 2);
    assert_eq!(super::cores(Some(3), d, 64), 3);
    let none = dir.join("none");
    let none = none.to_str();
    let defaults = [1, 2, 4, 16, 32, 48, 63, 64, 128].map(|n| super::cores(None, none, n));
    assert_eq!(defaults, [1, 1, 2, 8, 8, 8, 8, 16, 16]);
    assert_eq!(super::cores(Some(0), None, 64), 1);
    // A different --cores is refused.
    let e = super::Store::start(cfg(3), None).err().expect("started").to_string();
    assert!(e.contains("cores=2") && e.contains("cores=3"), "{e}");
    // A pre-format dir (just a number) is refused with the format message.
    std::fs::write(dir.join("cores"), "2").unwrap();
    assert_eq!(super::cores(None, dir.to_str(), 64), 16);
    let e = super::Store::start(cfg(2), None).err().expect("started").to_string();
    assert!(e.contains(super::FORMAT) && e.contains("wipe"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The intercept routes by variant index: data variants must stay before `Frame::Sub`.
#[test]
fn frame_variant_indices_keep_stream_frames_last() {
    let index = |f: &Frame| repl::decode_prefix::<u32>(&repl::encode(f)).unwrap().0;
    assert_eq!(index(&Frame::Coord(C::GetState)), 0);
    assert_eq!(
        index(&Frame::Rows { id: 0, result: Ok(vec![]), horizon: 0 }),
        FIRST_STREAM_FRAME - 1
    );
    let sub = stream::Sub { sid: 1, g: 0, typ: "t".into(), from: None, n: 4 };
    assert_eq!(index(&Frame::Sub(sub)), FIRST_STREAM_FRAME);
}

/// A State wakeup restarts the backoff, a timeout grows it. Bug 125: a wakeup grows it too.
#[tokio::test(start_paused = true)]
async fn state_change_restarts_backoff() {
    let (tx, mut rx) = watch::channel(None);
    let at = Deadline::now() + Duration::from_secs(5);
    for (b, want) in [(0, 0), (125, 5)] {
        crate::repl::BUG.with(|x| x.set(b));
        tx.send_replace(None);
        let n = super::pause(&mut rx, 4, at).await.unwrap();
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(n, want, "bug {b}");
    }
    let t = Deadline::now();
    assert_eq!(super::pause(&mut rx, 0, at).await.unwrap(), 1);
    assert!(!t.elapsed().is_zero() && t.elapsed() <= Duration::from_secs(1));
    let past = Deadline::now() - Duration::from_secs(1);
    assert!(super::pause(&mut rx, 0, past).await.is_err());
    // Shutdown (sender dropped): an error at once, not a spin until `at`.
    drop(tx);
    assert!(super::pause(&mut rx, 0, at).await.is_err());
}

/// A type with exactly `MAX_NS_SCOPES` namespaces is carried per-scope; one more collapses to
/// the whole type (mutant: `>` -> `>=` collapses at the cap).
#[test]
fn type_collapses_only_over_the_scope_cap() {
    let ns: Vec<String> = (0..super::MAX_NS_SCOPES).map(|i| format!("g/w/n{i}")).collect();
    let mut at: Vec<&str> = ns.iter().map(String::as_str).collect();
    super::cap_scopes(&mut at);
    assert_eq!(at.len(), super::MAX_NS_SCOPES, "collapsed at the cap");
    let ns: Vec<String> = (0..=super::MAX_NS_SCOPES).map(|i| format!("g/w/n{i}")).collect();
    let mut over: Vec<&str> = ns.iter().map(String::as_str).collect();
    super::cap_scopes(&mut over);
    assert_eq!(over, ["g/w"], "over the cap must collapse to the type");
}

#[test]
fn wiping_one_core_changes_node_nonce() {
    use crate::store::{Lsm, Options, RealDisk};
    let dir = std::env::temp_dir().join(format!("tenon-nonce-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Mirrors node start: open every core, fold every core's nonce.
    let node_nonce = |dir: &std::path::Path| {
        let mut n = 0;
        for k in 0..2 {
            let disk = Box::new(RealDisk::new(dir.join(format!("core-{k}"))).unwrap());
            let mut l =
                Lsm::open(disk, Options::new(crate::obj::merge, crate::obj::filter)).unwrap();
            let x = crate::repl::host::data_nonce(&mut l).unwrap();
            n = super::node_nonce(n, k, x);
        }
        n
    };
    let before = node_nonce(&dir);
    std::fs::remove_dir_all(dir.join("core-1")).unwrap();
    let after = node_nonce(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(before, after, "wiping a core must change the node's incarnation fence");
}
