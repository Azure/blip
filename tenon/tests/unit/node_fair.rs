use super::*;
use tokio::sync::{Semaphore, oneshot};

fn key(uid: &str) -> Vec<u8> {
    obj::data_key(&obj::scoped("g/objects", uid), "ns", "name!other")
}

fn registry(weight: u8, percent: u8) -> Registry {
    let obj = serde_json::json!({"metadata": {"uid": "a"},
        "spec": {"throughput": {"weight": weight, "storagePercent": percent}}});
    Registry::build([&obj].into_iter(), &Registry::default())
}

#[test]
fn uid_comes_from_scope_not_values_binary_tails_or_cursor() {
    for uid in ["", "abc", obj::ALL_TENANTS] {
        let typ = obj::scoped("g/objects", uid);
        let value = obj::value_key(&obj::scoped("g", uid), "ix", &["v!x".into()]).unwrap();
        let member = obj::member_prefix(&value, "objects", "ns");
        for mut k in [
            key(uid),
            obj::type_index_key(&typ, u64::MAX),
            obj::shard_prefix(&typ, 255),
            super::super::machine::lock_key(&value),
            value,
            member,
        ] {
            k[..4].copy_from_slice(&42u32.to_be_bytes());
            assert_eq!(key_uid(&k), uid);
        }
        // Adjacent revision bounds can end in the same bytes as a fleet range.
        for prefix in [obj::type_prefix(&typ), obj::shard_prefix(&typ, 7)] {
            let from = obj::with_rev(prefix.clone(), 0x21);
            let to = obj::with_rev(prefix, 0x22);
            assert_eq!(scan_uid(&from, &to), uid);
        }
    }
    let fleet = obj::type_data_prefix("g/objects!");
    assert_eq!(scan_uid(&key("abc"), &obj::prefix_end(&fleet)), obj::ALL_TENANTS);
    let step = Step::Prepare { tx: 1, primary: key("owner").into() };
    let items = vec![Item::Cond(key(""), 1)];
    let m = CoreIn::Op(3, MOp::Txn { step, items }, oneshot::channel().0);
    assert_eq!(cost(&m).unwrap().1, "owner");
}

#[test]
fn prepare_charges_the_primary_even_for_a_fleet_unique_index() {
    let gate = Arc::new(Gate::default());
    let group = obj::scoped("g", obj::ALL_TENANTS);
    let value = obj::value_key(&group, "ix", &["v".into()]).unwrap();
    let mut member = obj::member_prefix(&value, "objects", "ns");
    member.extend_from_slice(b"name/");
    let prepare = |primary: Vec<u8>| Step::Prepare { tx: 1, primary: primary.into() };
    for item in [Item::Change((member.into(), true, true)), Item::Cond(value, 1)] {
        for (step, uid) in [
            (prepare(key("")), None),
            (prepare(key("owner")), Some("owner")),
            (prepare(vec![]), Some(obj::ALL_TENANTS)),
            (Step::One, Some(obj::ALL_TENANTS)),
        ] {
            let op = MOp::Txn { step, items: vec![item.clone()] };
            let m = CoreIn::Op(3, op, oneshot::channel().0);
            let Some(Input::Work(_, ticket)) = gate.admit(m) else { panic!() };
            assert_eq!(ticket.class, WRITE);
            assert_eq!(ticket.uid().map(AsRef::as_ref), uid);
        }
    }
}

#[test]
fn metadata_scan_keeps_the_platform_lane_after_tenant_rows() {
    let typ = obj::scoped(obj::ROLE_TYPE, "abc");
    let mut cursor = obj::data_key(&typ, "", "role");
    cursor.push(0);
    // The same continuation key can occur in a cache scan or a tenant list.
    for (range, uid) in [(obj::BUILTIN_GROUP, ""), (typ.as_str(), "abc")] {
        let lo = obj::type_data_prefix(range);
        let end = obj::prefix_end(&lo);
        assert_eq!(scan_uid(&lo, &end), uid);
        assert_eq!(scan_uid(&cursor, &end), uid);
    }
}

#[test]
fn forwarded_and_local_reads_share_turns_across_drains() {
    let (tx, rx) = super::super::inbox();
    let mut replies = vec![];
    let mut read = |uid, g| {
        let (out, reply) = oneshot::channel();
        replies.push(reply);
        tx.send(CoreIn::Read(g, vec![key(uid)], out)).unwrap();
    };
    let burst = LIMIT[READ] / 4 / MIN[READ];
    for g in 1..=burst {
        read("a", g as u32);
    }
    let sem = Arc::new(Semaphore::new(2));
    for id in [9000, 9001] {
        let p = sem.clone().try_acquire_owned().unwrap();
        tx.send(CoreIn::PeerRead(9, id, 0, vec![key("b")], p)).unwrap();
    }
    let mut s = Scheduler::default();
    let mut seen = vec![];
    while seen.len() < burst + 2 {
        let turn = s.turn(rx.0.try_iter(), false, 2, |_, _| unreachable!());
        let n = seen.len();
        for (m, _) in turn {
            seen.push(match m {
                CoreIn::Read(g, ..) => g as u64,
                CoreIn::PeerRead(_, id, ..) => id,
                _ => unreachable!(),
            });
        }
        assert!(seen.len() > n);
    }
    assert_eq!(&seen[..5], &[1, 9000, 2, 9001, 3]);
    assert!(seen[4..].iter().copied().eq(3..=burst as u64));
    assert_eq!(sem.available_permits(), 2);
    assert!(s.rings[READ].lanes.is_empty());
    assert!(!s.ready(false));
}

#[test]
fn weighted_uid_turns_span_drains_but_never_delay_another_class() {
    let (tx, rx) = super::super::inbox();
    let (other, _) = super::super::inbox_on(rx.1.clone());
    let mut gates = StorageGates::default();
    let policy = registry(3, 25);
    gates.attach(&[other], &policy);
    let mut s = Scheduler::default();
    let mut replies = vec![];
    let mut read = |uid, g| {
        let (out, reply) = oneshot::channel();
        replies.push(reply);
        tx.send(CoreIn::Read(g, vec![key(uid)], out)).unwrap();
    };
    // Emptying a lane discards any unspent turns.
    read("a", 0);
    assert_eq!(s.turn(rx.0.try_iter(), false, 1, |_, _| panic!()).count(), 1);
    let sem = Arc::new(Semaphore::new(1));
    read("a", 1);
    let p = sem.try_acquire_owned().unwrap();
    tx.send(CoreIn::PeerRead(9, 42, 2, vec![key("a")], p)).unwrap();
    for g in 3..=6 {
        read("a", g);
    }
    read("b", 7);
    read("b", 8);
    let mut scans = vec![];
    for g in 11..=18 {
        let (out, reply) = oneshot::channel();
        scans.push(reply);
        let uid = if g <= 12 { "b" } else { "a" };
        tx.send(CoreIn::Scan(g, 0, key(uid), vec![], 1, out)).unwrap();
    }
    // Work already in the inbox keeps the weight it was admitted with.
    gates.reset(&policy, &Registry::default());
    let mut seen = vec![];
    while s.ready(false) || seen.is_empty() {
        for (m, _) in s.turn(rx.0.try_iter(), false, 3, |_, _| panic!()) {
            seen.push(match m {
                CoreIn::Read(g, ..) | CoreIn::PeerRead(_, _, g, ..) | CoreIn::Scan(g, ..) => g,
                _ => unreachable!(),
            });
        }
    }
    assert_eq!(seen, [11, 1, 13, 2, 14, 3, 15, 7, 12, 4, 16, 5, 17, 6, 18, 8]);
}

#[test]
fn oversized_first_scan_leaves_no_account_or_shared_charge() {
    let gate = Arc::new(Gate::default());
    let (tx, rx) = oneshot::channel();
    let end = vec![0; LIMIT[SCAN] / 4];
    assert!(gate.admit(CoreIn::Scan(0, 0, key("new"), end, 1, tx)).is_none());
    assert!(rx.blocking_recv().unwrap().unwrap_err().message.contains("(per-tenant scan)"));
    assert!(gate.tenants.lock().unwrap().is_empty());
    assert_eq!(gate.used[SCAN].load(Relaxed), 0);
}

#[test]
fn overrides_allocate_counters_only_on_cores_that_admit_work() {
    let gates = StorageGates(vec![Arc::default(), Arc::default()]);
    let policy = registry(3, 1);
    gates.reset(&Registry::default(), &policy);
    let gate = &gates.0[0];
    let scan = |n| gate.admit(CoreIn::Scan(0, 0, key("a"), vec![0; n], 1, oneshot::channel().0));
    assert!(scan(LIMIT[SCAN] / 100).is_none());
    assert!(gate.tenants.lock().unwrap()["a"].tenant.get().is_none());

    let Some(Input::Work(_, ticket)) = scan(0) else { panic!() };
    assert_eq!(ticket.weight(), 3);
    {
        let other = gates.0[1].tenants.lock().unwrap();
        let (uid, account) = other.get_key_value("a").unwrap();
        assert!(account.tenant.get().is_none());
        assert!(Arc::ptr_eq(ticket.uid().unwrap(), uid));
    }
    drop(ticket);
    assert!(gate.tenants.lock().unwrap()["a"].tenant.get().is_some());
    gates.reset(&policy, &Registry::default());
    assert!(gates.0.iter().all(|g| g.tenants.lock().unwrap().is_empty()));
}

#[test]
fn storage_percent_can_fill_but_not_exceed_shared_and_decreases_drain() {
    for class in [READ, SCAN, WRITE] {
        let gate = Arc::new(Gate::default());
        let gates = StorageGates(vec![gate.clone()]);
        let (old, new) = (registry(1, 100), registry(1, 1));
        gates.reset(&Registry::default(), &old);
        let admit = |uid| {
            gate.admit(match class {
                READ => CoreIn::Read(0, vec![key(uid)], oneshot::channel().0),
                SCAN => CoreIn::Scan(0, 0, key(uid), vec![], 1, oneshot::channel().0),
                _ => {
                    let items = vec![Item::Cond(key(uid), 0)];
                    CoreIn::Op(0, MOp::Txn { step: Step::One, items }, oneshot::channel().0)
                }
            })
        };
        let slots = LIMIT[class] / MIN[class];
        let mut held: Vec<_> = (0..slots).map(|_| admit("a").unwrap()).collect();
        assert!(admit("b").is_none());
        gates.reset(&old, &new);
        held.pop();
        assert!(admit("b").is_some());
        // Draining a different class must not forget the UID's outstanding debt.
        let other = if class == SCAN {
            CoreIn::Read(0, vec![key("a")], oneshot::channel().0)
        } else {
            CoreIn::Scan(0, 0, key("a"), vec![], 1, oneshot::channel().0)
        };
        drop(gate.admit(other).unwrap());
        assert!(admit("a").is_none());
        assert_eq!(gate.used[class].load(Relaxed), (slots - 1) * MIN[class]);
        held.truncate(slots / 100);
        assert!(admit("a").is_none());
        held.pop();
        assert!(admit("a").is_some());
        gates.reset(&new, &Registry::default());
        drop(held);
        assert!(gate.tenants.lock().unwrap().is_empty());
        assert_eq!(gate.used[class].load(Relaxed), 0);
    }
}

#[test]
fn stalled_peer_reads_share_the_uid_cap_across_cells_not_physical_cores() {
    let (tx, rx) = super::super::inbox();
    let (cell, cell_rx) = super::super::inbox_on(rx.1.clone());
    let (other, other_rx) = super::super::inbox();
    let mut gates = StorageGates::default();
    let cold = registry(3, 1);
    gates.attach(std::slice::from_ref(&tx), &cold);
    gates.attach(&[cell.clone(), other.clone()], &cold);
    let slots = LIMIT[READ] / 100 / MIN[READ];
    let sem = Arc::new(Semaphore::new(slots + 2));
    let peer = |uid: &str| {
        let p = sem.clone().try_acquire_owned().unwrap();
        CoreIn::PeerRead(9, 42, 0, vec![key(uid)], p)
    };
    // Don't drain anything. Excess reads must hold neither keys, shared
    // bytes nor peer permits behind the stalled driver.
    for i in 0..LIMIT[READ] / MIN[READ] {
        let core = if i % 2 == 0 { &tx } else { &cell };
        let refused = |e: ApiError| {
            assert!(i >= slots && e.code == 429 && e.message.contains("per-tenant read"));
        };
        core.send_with(peer("a"), Some(&refused)).unwrap();
    }
    assert_eq!(sem.available_permits(), 2);
    assert_eq!(rx.1.gate.used[READ].load(Relaxed), slots * MIN[READ]);
    tx.send(peer("b")).unwrap();
    other.send(peer("a")).unwrap();
    assert_eq!(other_rx.1.gate.used[READ].load(Relaxed), MIN[READ]);
    // A cache reset can remove an override while the original work is live.
    gates.reset(&cold, &Registry::default());
    let queued = rx.0.try_iter().chain(cell_rx.0.try_iter()).chain(other_rx.0.try_iter());
    assert_eq!(queued.filter(|m| matches!(m, Input::Work(..))).count(), slots + 2);
    assert_eq!(sem.available_permits(), slots + 2);
    assert!(gates.0.iter().all(|g| g.tenants.lock().unwrap().is_empty()));
}

#[test]
fn contended_peer_reads_bound_unchecked_bytes_and_charge_at_staging() {
    let gate = Arc::new(Gate::default());
    let sem = Arc::new(Semaphore::new(3));
    let peer = |bytes: usize| {
        let p = sem.clone().try_acquire_owned().unwrap();
        let mut k = key("a");
        k.resize(bytes - 256, 0);
        gate.admit(CoreIn::PeerRead(9, 1, 0, vec![k], p)).unwrap()
    };
    let lock = gate.tenants.lock().unwrap();
    let held = peer(DEFERRED - MIN[READ]);
    assert!(
        matches!(peer(MIN[READ] + 1), Input::Refused(_, _, _, e) if e.message.contains("(deferred read)"))
    );
    drop(peer(MIN[READ])); // cancelled while still in the inbox
    let last = peer(MIN[READ]);
    assert_eq!(gate.used[READ].load(Relaxed), DEFERRED);
    assert!(matches!(peer(MIN[READ]), Input::Refused(..)));
    drop(lock);
    StorageGates(vec![gate.clone()]).reset(&Registry::default(), &registry(4, 1));
    let mut s = Scheduler::default();
    let work = s.turn([held, last].into_iter(), false, 2, |_, _| panic!()).collect::<Vec<_>>();
    assert_eq!(work.len(), 2);
    assert!(work.iter().all(|(_, t)| t.as_ref().unwrap().weight() == 4));
    assert_eq!(gate.deferred.load(Relaxed), 0);
    assert_eq!(gate.tenants.lock().unwrap()["a"].used(READ), DEFERRED);
    drop(work);
    assert_eq!(sem.available_permits(), 3);
    assert_eq!(gate.used[READ].load(Relaxed), 0);
}

#[test]
fn overload_replies_before_read_index_even_on_contended_peer_path() {
    let gate = Arc::new(Gate::default());
    let read = |uid| CoreIn::Read(0, vec![key(uid)], oneshot::channel().0);
    let mut full = vec![];
    for _ in 0..LIMIT[READ] / 4 / MIN[READ] {
        full.push(gate.admit(read("hot")).unwrap());
    }
    let (tx, rx) = oneshot::channel();
    assert!(gate.admit(CoreIn::Read(0, vec![key("hot")], tx)).is_none());
    let err = rx.blocking_recv().unwrap().unwrap_err();
    assert_eq!(err.code, 429);
    assert!(err.message.contains("(per-tenant read)"));
    assert!(gate.admit(read("other")).is_some());
    let sem = Arc::new(Semaphore::new(2));
    let peer = |id| {
        let p = sem.clone().try_acquire_owned().unwrap();
        gate.admit(CoreIn::PeerRead(9, id, 0, vec![key("hot")], p)).unwrap()
    };
    let immediate = peer(1);
    assert!(matches!(immediate, Input::Refused(..)));
    let lock = gate.tenants.lock().unwrap();
    let deferred = peer(2);
    assert!(matches!(deferred, Input::Work(..)));
    drop(lock);
    let mut s = Scheduler::default();
    let mut replies = vec![];
    let send = |to, frame| {
        let Frame::Rows { id, result: Err(e), .. } = frame else { panic!() };
        assert_eq!(e.message, err.message);
        replies.push((to, id, e.code));
    };
    assert_eq!(s.turn([immediate, deferred].into_iter(), false, 10, send).count(), 0);
    assert_eq!(replies, [(9, 1, 429), (9, 2, 429)]);
    assert_eq!(sem.available_permits(), 2);
    // Cancelled work releases its reservations without touching the host.
    assert_eq!(s.turn(full.into_iter(), false, usize::MAX, |_, _| panic!()).count(), 0);
    assert!(gate.tenants.lock().unwrap().is_empty());
    assert_eq!(gate.used[READ].load(Relaxed), 0);
    assert_eq!(gate.deferred.load(Relaxed), 0);
}

#[test]
fn core_write_overload_names_the_shared_budget() {
    let gate = Arc::new(Gate::default());
    gate.used[WRITE].store(LIMIT[WRITE], Relaxed);
    let (tx, rx) = oneshot::channel();
    let op = MOp::Txn { step: Step::One, items: vec![Item::Cond(key("other"), 0)] };
    assert!(gate.admit(CoreIn::Op(0, op, tx)).is_none());
    let err = rx.blocking_recv().unwrap().unwrap_err();
    assert_eq!(err.code, 429);
    assert!(err.message.contains("(core write)"));
}

#[test]
fn held_writes_rejoin_fairly_without_blocking_lock_cleanup() {
    let gate = Arc::new(Gate::default());
    let gates = StorageGates(vec![gate.clone()]);
    let policy = registry(2, 25);
    gates.reset(&Registry::default(), &policy);
    let mut replies = vec![];
    let mut write = |uid, g| {
        let (tx, rx) = oneshot::channel();
        replies.push(rx);
        let op = MOp::Txn { step: Step::One, items: vec![Item::Cond(key(uid), 0)] };
        gate.admit(CoreIn::Op(g, op, tx)).unwrap()
    };
    let mut s = Scheduler::default();
    let cleanup = MOp::Txn { step: Step::Finish { tx: 1, at: 0, keys: vec![] }, items: vec![] };
    let cleanup = gate.admit(CoreIn::Op(9, cleanup, oneshot::channel().0)).unwrap();
    let (tx, cancel) = oneshot::channel();
    let op = MOp::Txn { step: Step::One, items: vec![Item::Cond(key("gone"), 0)] };
    let cancelled = gate.admit(CoreIn::Op(8, op, tx)).unwrap();
    let held = [write("a", 1), cancelled, write("a", 2), cleanup, write("a", 3), write("a", 4)];
    let ids = |(m, _)| if let CoreIn::Op(g, ..) = m { g } else { panic!() };
    let turn = s.turn(held.into_iter(), true, 3, |_, _| panic!());
    assert_eq!(turn.map(ids).collect::<Vec<_>>(), [9]);
    drop(cancel);
    s.reap(|_, _| None);
    assert!(!gate.tenants.lock().unwrap().contains_key("gone"));
    assert!(s.ready(false) && !s.ready(true));
    let turn = s.turn([write("b", 5)].into_iter(), false, 1, |_, _| panic!());
    assert_eq!(turn.map(ids).collect::<Vec<_>>(), [1]);
    // A second hold and a pressure rejection mustn't restart the quantum.
    s.reap(|g, _| (g == 2).then(|| ApiError::too_many("pressure")));
    let turn = s.turn(std::iter::empty(), false, 3, |_, _| panic!());
    assert_eq!(turn.map(ids).collect::<Vec<_>>(), [3, 5, 4]);
    gates.reset(&policy, &Registry::default());
    assert!(gate.tenants.lock().unwrap().is_empty());
}
