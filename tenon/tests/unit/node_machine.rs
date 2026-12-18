use super::*;
use crate::store::{Options, SimDisk};
use serde_json::json;

fn machine(limit: usize) -> ObjMachine {
    let opts = Options::new(obj::merge, obj::filter);
    let l = Lsm::open(Box::new(SimDisk::new(1)), opts).unwrap();
    let mut m = ObjMachine::new(Rc::new(l.into()), 0, Topo::default());
    m.limit = limit;
    m
}

fn key(name: &str) -> obj::Key {
    obj::parse_data_key(&obj::data_key("test.io/things!t", "", name)).unwrap()
}

fn write(op: Op) -> Item {
    let mut ctx = Ctx::default();
    ctx.ident.groups.push("system:masters".into());
    Item::Write(Arc::new(Submit { op, ctx, exp: vec![] }))
}

fn create(name: &str, n: usize) -> Item {
    let object = json!({"spec":{"text":"a".repeat(n)}});
    write(Op::Create { key: key(name), object })
}

fn delete(name: &str) -> Item {
    write(Op::Delete { key: key(name), uid: None, rv: None })
}

fn prepare() -> Step {
    Step::Prepare { tx: 7, primary: key("primary").data().into() }
}

fn decide(parts: Vec<ByteBuf>) -> Step {
    Step::Decide {
        tx: 7,
        primary: key("primary").data().into(),
        commit: true,
        parts,
        until: u64::MAX,
    }
}

fn stage(m: &mut ObjMachine, rev: u64, step: Step, items: Vec<Item>) -> Vec<u8> {
    let (d, r) = m.eval(&MOp::Txn { step, items }, rev);
    r.unwrap();
    let d = d.unwrap();
    assert!(!d.is_empty() && d.len() <= m.limit);
    assert!(repl::decode::<Batch>(&d).is_some());
    m.apply(rev, &d);
    d
}

fn refused(m: &ObjMachine, rev: u64, op: MOp) {
    let (d, r) = m.eval(&op, rev);
    assert_eq!(r.unwrap_err().code, 413);
    assert!(d.is_none() && m.last.borrow().is_none());
}

#[test]
fn unreadable_decision_cannot_be_overwritten_by_an_abort() {
    let mut m = machine(MAX_EFFECT_BYTES);
    let primary = key("primary").data();
    let k = record_key(&primary, 7);
    let step =
        Step::Decide { tx: 7, primary: primary.into(), commit: false, parts: vec![], until: 0 };
    let op = MOp::Txn { step, items: vec![] };
    let committed = record(b'C', 3, &[key("other").data().into()]);
    let mut flipped = committed.clone();
    flipped[0] = b'A';
    let cuts = (0..committed.len()).map(|cut| committed[..cut].to_vec());
    for value in cuts.chain([flipped, record(b'C', 3, &[])]) {
        m.rows.insert(k.clone(), (3, Some(value)));
        let (data, reply) = m.eval(&op, 4);
        assert!(data.is_none());
        assert_eq!(reply.unwrap_err().code, 500);
    }
    m.rows.insert(k, (3, Some(committed)));
    assert_eq!(m.eval(&op, 4).1.unwrap()[0].record.rev, 3);
}

#[test]
fn malformed_lock_is_not_an_unlocked_key() {
    let mut m = machine(MAX_EFFECT_BYTES);
    let k = lock_key(&key("a").data());
    let op = MOp::Txn { step: Step::One, items: vec![create("a", 0)] };
    stage(&mut m, 1, prepare(), vec![create("a", 0)]);
    let valid = m.rows[&k].1.clone().unwrap();
    let cuts = (0..valid.len()).map(|cut| valid[..cut].to_vec());
    for value in cuts.chain([vec![0x80], [&[0x80], valid.as_slice()].concat()]) {
        assert_eq!(index_pending(&value, &mut None).unwrap_err().code, 500);
        m.rows.insert(k.clone(), (1, Some(value)));
        let (data, reply) = m.eval(&op, 2);
        assert!(data.is_none());
        assert_eq!(reply.unwrap_err().code, 500);
    }
}

#[test]
fn damaged_transaction_does_not_prevent_unrelated_recovery() {
    use crate::store::Mutation::Put;
    let m = machine(MAX_EFFECT_BYTES);
    let primary = key("primary").data();
    let secondary = key("other").data();
    let good = record(b'C', 3, &[secondary.clone().into()]);
    let mut l = m.lsm.borrow_mut();
    l.write(vec![
        Put(lock_key(&secondary), vec![0x80]),
        Put(record_key(&primary, 1), vec![b'C']),
        Put(record_key(&primary, 2), good.clone()),
        Put(vec![0, 0, 0, 0, b't', 1], good),
    ])
    .unwrap();
    assert_eq!(readable(&l, &secondary).unwrap_err().code, 500);
    assert_eq!(
        stuck(&l, &m.topo.borrow(), [0], u64::MAX),
        vec![(2, primary, vec![secondary], Some(3))]
    );
}

#[test]
fn recovery_scans_a_shared_home_once_and_routes_only_to_led_siblings() {
    use crate::repl::coord::Epoch;
    use crate::store::Mutation::Put;
    use std::cell::Cell;
    thread_local! { static VISITS: Cell<[usize; 2]> = const { Cell::new([0, 0]) }; }
    let opts = Options::new(obj::merge, |k, _, _| {
        let mut counts = VISITS.get();
        counts[match k[4] {
            b'x' => 0,
            b't' => 1,
            _ => panic!("scanned unrelated prefix"),
        }] += 1;
        VISITS.set(counts);
        true
    });
    let mut l = Lsm::open(Box::new(SimDisk::new(1)), opts).unwrap();
    let before = Epoch { e: 1, ranges: vec![(0, 0), (1 << 62, 1)] };
    let ranges = vec![(0, 0), (1 << 62, 1), (2 << 62, 2), (3 << 62, 3)];
    let after = Epoch { e: 2, ranges: ranges.clone() };
    let t = core::TopoV::new(vec![before, after], [0, 1, 1, 1]);
    let data = |g| {
        (0..).map(|i| key(&format!("k{i}")).data()).find(|k| core::owner(&ranges, k) == g).unwrap()
    };
    let (other, sibling, primary, part) = (data(0), data(1), data(2), data(3));
    let index = (0..)
        .map(|i| obj::value_key("test.io", "by_name", &[format!("v{i}")]).unwrap())
        .find(|k| core::owner(&ranges, k) == 3)
        .unwrap();
    let commit = record(b'C', 11, &[part.clone().into(), index.clone().into()]);
    let old = decision(&commit).unwrap().2 + 1;
    let lock = |k: &[u8], home| {
        let hs = [
            (7, primary.clone().into(), 4, old - 1, None),
            (8, primary.clone().into(), 5, old, None),
        ];
        let (_, k, v) = lock_row(k, &hs);
        Put(in_group(&k, home), v.into_vec())
    };
    l.write(vec![
        lock(&sibling, 1), // unled root shares the scanned home
        lock(&primary, 1),
        lock(&part, 1),
        lock(&index, 1),
        lock(&other, 0), // no leaders in this home
        Put(in_group(&record_key(&sibling, 4), 1), commit.clone()),
        Put(in_group(&record_key(&primary, 5), 1), vec![b'C']),
        Put(in_group(&record_key(&primary, 6), 1), record(b'A', 10, &[])),
        Put(in_group(&record_key(&primary, 7), 1), commit),
        Put(vec![0, 0, 0, 1, b'x'], vec![]),
        Put(vec![0, 0, 0, 1, b't', b'd'], vec![]),
        Put(vec![0, 0, 0, 1, b'd'], vec![]), // unrelated prefix
    ])
    .unwrap();
    VISITS.set([0, 0]);
    let found = stuck(&l, &t, [3, 2], old);
    assert_eq!(VISITS.get(), [5, 5], "each visible row once, including skipped rows");
    assert_eq!(
        found,
        [
            (7, primary.clone(), vec![primary.clone()], None),
            (7, primary.clone(), vec![part.clone(), index.clone()], Some(11)),
            (7, primary, vec![part, index], None),
        ]
    );
}

#[test]
fn deletes_budget_old_objects_before_preparing_or_deciding() {
    let mut m = machine(6000);
    stage(&mut m, 1, Step::One, vec![create("a", 4000)]);
    stage(&mut m, 2, Step::One, vec![create("b", 4000)]);
    let parts = vec![key("remote").data().into()];
    for step in [Step::One, prepare(), decide(parts)] {
        let items = vec![delete("a"), delete("b")];
        refused(&m, 3, MOp::Txn { step, items });
    }
    // One delete fits, but adding the participant list would overflow the entry.
    let step = decide((0..100).map(|i| key(&format!("remote{i}")).data().into()).collect());
    refused(&m, 4, MOp::Txn { step, items: vec![delete("a")] });
    assert!(!m.rows.keys().any(|k| matches!(k[4], b't' | b'x')));
    assert!(m.overlay.values().all(|r| !r.is_tombstone()));
    let lock = stage(&mut m, 5, prepare(), vec![delete("a")]);
    assert!(events(&lock).len() == 0 && lock.len() < 500);
    let keys = vec![key("a").data().into()];
    stage(&mut m, 6, decide(keys.clone()), vec![create("primary", 0)]);
    let step = Step::Finish { tx: 7, at: 6, keys };
    let d = stage(&mut m, u64::MAX - 1, step.clone(), vec![]);
    let b: Batch = repl::decode(&d).unwrap();
    let old = obj::decode_record(b.fx[0].old.as_ref().unwrap()).unwrap();
    assert_eq!(old.object().unwrap()["spec"]["text"].as_str().unwrap().len(), 4000);
    assert!(m.overlay[&key("a").data()].is_tombstone());
    let (d, r) = m.eval(&MOp::Txn { step, items: vec![] }, u64::MAX);
    assert!(d.is_none() && r.unwrap().is_empty(), "idempotent Finish");
}

#[test]
fn admission_counts_the_whole_encoded_batch_but_replay_has_no_admission_limit() {
    let mut m = machine(MAX_EFFECT_BYTES);
    let Item::Write(s) = create("a", 2000) else { unreachable!() };
    let op = MOp::Op(s);
    let (data, r) = m.eval(&op, 1);
    r.unwrap();
    let d = data.unwrap();
    let batch: Batch = repl::decode(&d).unwrap();
    assert!(!batch.muts.is_empty(), "tenant usage");
    assert_eq!(batch.encode(d.len(), false).unwrap(), d);
    m.reset();
    m.limit = d.len() - 1;
    refused(&m, 1, op);
    m.apply(1, &d);
    assert_eq!(m.overlay[&key("a").data()].rev, 1);
    let e = Entry { rev: 1, data: Some(d.into()) };
    let mut rows = vec![];
    assert!(m.try_apply(0, &e, &mut rows));
    m.lsm.borrow_mut().write(rows).unwrap();
    m.reset();
    assert!(m.lsm.borrow().get(&key("a").data()).unwrap().is_some());
}

#[test]
fn repeated_delete_keeps_its_reply_slot_while_finalizing_logs_a_tombstone() {
    let mut m = machine(MAX_EFFECT_BYTES);
    let held = |name| {
        let object = json!({"metadata":{"finalizers":["hold"]}});
        write(Op::Create { key: key(name), object })
    };
    stage(&mut m, 1, Step::One, vec![held("a"), held("b")]);
    stage(&mut m, 3, Step::One, vec![delete("a"), delete("b")]);
    let patch = json!({"metadata":{"finalizers":[]}});
    let release = write(Op::PatchMerge { key: key("b"), patch });
    let items = vec![delete("a"), release];
    let (data, outs) = m.eval(&MOp::Txn { step: Step::One, items }, 5);
    let data = data.unwrap();
    let (_, fx, _) = view(&data);
    assert_eq!(fx.len(), 1);
    assert_eq!(fx[0].rev, 6);
    let old = obj::decode_record(fx[0].old.unwrap()).unwrap();
    assert_eq!(old.object().unwrap()["metadata"]["finalizers"], json!(["hold"]));
    m.apply(5, &data);
    assert_eq!(m.overlay[&key("a").data()].rev, 3);
    assert!(m.overlay[&key("b").data()].is_tombstone());

    let result = outs.map(crate::node::reply);
    let reply = crate::repl::host::Frame::Reply { id: 1, result };
    let outs = crate::node::outcomes(reply).unwrap();
    assert_eq!(outs.len(), 2);
    assert_eq!(outs[0].object(), m.overlay[&key("a").data()].object().unwrap());
    assert!(outs[1].record.is_tombstone());
    let meta = &outs[1].object()["metadata"];
    assert_eq!(meta["resourceVersion"], "6");
    assert!(meta.get("finalizers").is_none());
}

#[test]
fn finish_can_store_the_full_record_when_a_merge_would_exceed_the_bound() {
    let mut m = machine(24_000);
    stage(&mut m, 1, Step::One, vec![create("a", 20_000)]);
    let patch = json!({"spec":{"more":"x".repeat(2500)}});
    let update = write(Op::PatchMerge { key: key("a"), patch });
    stage(&mut m, 2, prepare(), vec![update]);
    let k = key("a").data();
    let keys = vec![ByteBuf::from(k.clone())];
    let (b, _, _) = m.finish(7, 3, &keys, 4).unwrap();
    assert!(size(&b).unwrap() > m.limit && b.fx[0].muts.iter().any(|x| x.0 == 2));
    let d = stage(&mut m, 4, Step::Finish { tx: 7, at: 3, keys }, vec![]);
    let mut rows = vec![];
    assert!(m.try_apply(0, &Entry { rev: 4, data: Some(d.into()) }, &mut rows));
    let expected = obj::encode_record(&m.overlay[&k]);
    assert!(rows.iter().any(|r| matches!(r, Mutation::Put(key, v) if *key == k && *v == expected)));
    assert!(!rows.iter().any(|r| matches!(r, Mutation::Merge(..))));
}

#[test]
fn a_growing_shared_index_lock_always_leaves_room_to_finish_one_key() {
    let mut m = machine(1000);
    let value = obj::value_key("test.io", "by_name", &["example".into()]).unwrap();
    let prefix = obj::member_prefix(&value, "things", "ns");
    let mut tx = 1;
    loop {
        let member = [&prefix[..], format!("thing{tx}/").as_bytes()].concat();
        let items = vec![Item::Change((member.into(), true, false))];
        let step = Step::Prepare { tx, primary: key("primary").data().into() };
        let (d, r) = m.eval(&MOp::Txn { step, items }, tx);
        let Some(d) = d else {
            assert_eq!(r.unwrap_err().code, 413);
            break;
        };
        r.unwrap();
        m.apply(tx, &d);
        tx += 1;
        assert!(tx < 100);
    }
    assert!(tx > 2, "distinct members can share the lock");
    for i in 1..tx {
        let keys = vec![value.clone().into()];
        let step = Step::Finish { tx: i, at: tx, keys };
        stage(&mut m, tx + i, step, vec![]);
    }
    assert!(m.rows[&lock_key(&value)].1.is_none());
    assert_eq!(obj::value_of(m.rows[&value].1.as_ref().unwrap()).1, tx - 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regrouped_finish_splits_at_the_same_decision_and_keeps_reply_order() {
    use crate::node::{CoreIn, Inner, Store, peer_tasks};
    use crate::repl::coord::{Group, Seq};
    use tokio::sync::watch;

    // Two participants prepared separately; both keys are now on one leader.
    let mut m = machine(6000);
    for (i, name) in ["a", "b"].into_iter().enumerate() {
        stage(&mut m, 1 + 2 * i as u64, Step::One, vec![create(name, 4000)]);
        stage(&mut m, 2 + 2 * i as u64, prepare(), vec![delete(name)]);
    }
    let st = ClusterState {
        version: 1,
        nodes: [(1, Default::default())].into(),
        groups: vec![Group { leader: 1, ..Default::default() }],
        seq: Seq { ep: 1, owner: 1, res: 10 },
        cut: [0; 2],
        topo: vec![],
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let inner = Inner::new(
        1,
        vec![tx.into()],
        watch::channel(Some(Arc::new(st))).1,
        None,
        peer_tasks(1),
        vec![],
        watch::channel(0).1,
    )
    .unwrap();
    let store = Store(Arc::new(inner), None);
    let keys = ["b", "a", "b"].map(|n| key(n).data()); // also read b
    let done = tokio::spawn(async move { store.finish(7, 5, &keys, 2).await });
    for rev in [6, 9, 10] {
        let req = rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        let CoreIn::Op(0, op, reply) = req else { panic!("expected Finish") };
        assert!(matches!(&op, MOp::Txn { step: Step::Finish { tx: 7, at: 5, .. }, .. }));
        let (d, r) = m.eval(&op, rev);
        if rev == 6 {
            assert!(d.is_none() && r.as_ref().unwrap_err().code == 413);
        } else {
            m.apply(rev, &d.unwrap());
        }
        reply.send(r).unwrap();
    }
    let outs = done.await.unwrap().unwrap();
    for (i, n) in ["b", "a"].into_iter().enumerate() {
        assert_eq!(outs[i].as_ref().unwrap().object()["metadata"]["name"], n);
        assert!(m.rows[&lock_key(&key(n).data())].1.is_none());
    }
}

#[test]
fn last_row_gates_the_whole_commit_without_losing_speculation() {
    use crate::repl::coord::Epoch;
    use crate::repl::host;
    let mut m = machine(MAX_EFFECT_BYTES);
    let old = Epoch { e: 1, ranges: vec![(0, 0), (1 << 63, 1)] };
    let new = Epoch { e: 2, ranges: vec![(0, 0)] };
    let name = |g| {
        (0..)
            .map(|i| format!("k{i}"))
            .find(|n| core::owner(&old.ranges, &key(n).data()) == g)
            .unwrap()
    };
    let (local, moved) = (name(0), name(1));
    let d = stage(&mut m, 5, Step::One, vec![create(&local, 0)]);
    let mut b: Batch = repl::decode(&d).unwrap();
    let lock = lock_key(&key(&moved).data());
    b.e = new.e;
    b.muts.push((1, lock.clone().into(), ByteBuf::new()));
    let e = Entry { rev: 5, data: Some(repl::encode(&b)) };
    m.reset();
    m.apply(5, e.data.as_deref().unwrap()); // replay on a new leader
    let mut rows = vec![Mutation::Delete(vec![42])];
    assert!(!m.try_apply(0, &e, &mut rows)); // topology still behind
    *m.topo.borrow_mut() = core::TopoV::new(vec![old, new], [0, 0]);
    m.lsm.borrow_mut().write(vec![Mutation::Put(host::key(b'm', 1, &[]), vec![1])]).unwrap();
    assert!(!m.try_apply(0, &e, &mut rows)); // last lock row still waiting for sibling
    assert_eq!(rows.len(), 1);
    m.committed(5);
    assert_eq!(m.overlay[&key(&local).data()].rev, 5);
    assert_eq!(m.rows[&lock], (5, None));
    let seal = repl::encode(&(2u64, 4u64)).into();
    m.lsm.borrow_mut().write(vec![Mutation::Put(core::seal_key(1), seal)]).unwrap();
    assert!(m.try_apply(0, &e, &mut rows));
    assert_eq!(rows.len(), 1 + b.fx[0].muts.len() + b.muts.len());
    assert!(matches!(rows.last(), Some(Mutation::Delete(k)) if *k == lock));
    rows.push(Mutation::Put(host::key(b'a', 0, &[]), repl::encode(&(1usize, 5u64)).into()));
    m.lsm.borrow_mut().write(rows).unwrap();
    m.committed(5);
    assert!(m.overlay.is_empty() && m.rows.is_empty());
}

#[test]
fn committed_decode_never_skips_a_bad_entry_or_publishes_its_prefix() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut m = machine(MAX_EFFECT_BYTES);
    let mut rows = vec![];
    let none = Entry { rev: 1, data: None };
    assert!(m.try_apply(0, &none, &mut rows));
    let empty = repl::encode(&Batch { e: 0, fx: vec![], muts: vec![] });
    m.apply(1, &empty);
    assert_eq!(events(&empty).len(), 0);
    assert!(m.try_apply(0, &Entry { rev: 1, data: Some(empty) }, &mut rows));
    assert!(rows.is_empty());
    let seal = core::seal_data(0, 2);
    assert_eq!(events(&seal).len(), 0);
    m.apply(2, &seal);
    assert_eq!(m.sealed, 2);
    let entry = Entry { rev: 2, data: Some(seal.clone().into()) };
    assert!(!m.try_apply(0, &entry, &mut rows));
    assert!(rows.is_empty());
    m.topo.borrow_mut().0.push(crate::repl::coord::Epoch { e: 2, ranges: vec![(0, 0)] });
    assert!(m.try_apply(0, &entry, &mut rows));
    assert_eq!(rows.len(), 1);
    m.reset();
    let d = stage(&mut m, 3, Step::One, vec![create("a", 0), create("b", 0)]);
    assert_eq!(events(&d).map(|e| e.0).collect::<Vec<_>>(), [3, 4]);
    m.reset();
    let mut bad = repl::decode::<Batch>(&d).unwrap();
    bad.fx[1].new.truncate(10);
    let mut old = repl::decode::<Batch>(&d).unwrap();
    old.fx[1].old = Some(ByteBuf::new());
    let mut tag = repl::decode::<Batch>(&d).unwrap();
    tag.muts[0].0 = 9;
    for bytes in [
        vec![],
        d[..d.len() - 1].to_vec(), // both effect heads readable; missing a final row
        [d, vec![0]].concat(),
        repl::encode(&(0u64, u64::MAX)).into(),
        repl::encode(&bad).into(),
        repl::encode(&old).into(),
        repl::encode(&tag).into(),
        [seal, vec![0]].concat(),
    ] {
        let entry = Entry { rev: 3, data: Some(bytes.into()) };
        let data = entry.data.as_deref().unwrap();
        assert!(catch_unwind(AssertUnwindSafe(|| m.try_apply(0, &entry, &mut rows))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| m.apply(3, data))).is_err());
        m.done = 3;
        assert!(catch_unwind(AssertUnwindSafe(|| m.apply(3, data))).is_err());
        m.done = 0;
        assert!(catch_unwind(|| events(data)).is_err());
        assert!(m.overlay.is_empty() && m.rows.is_empty());
        assert_eq!(rows.len(), 1);
    }
}
