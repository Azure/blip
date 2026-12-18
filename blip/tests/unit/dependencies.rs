use super::*;
use serde_json::json;

fn key(name: &str) -> Key {
    ("ns".into(), name.into())
}

fn guest(volume: &str, iface: &str) -> Vm {
    serde_json::from_value(json!({"spec": {
        "disks": [{"volume": volume}, {"volume": volume}],
        "networks": [{"interface": iface}]
    }}))
    .unwrap()
}

#[test]
fn guest_burst_only_wakes_local_users_and_forgets_retargeted_edges() {
    let mut guests = Guests::default();
    let vm = guest("root", "eth0");
    // Identical local names in unrelated namespaces must not enlarge the fanout.
    for i in 0..4096 {
        guests.update(&(format!("tenant-{i}"), "vm".into()), Some(&vm));
    }
    let (a, b) = (key("a"), key("b"));
    guests.update(&a, Some(&vm));
    guests.update(&b, Some(&vm));
    let (root, tap) = (key("root"), key("eth0"));
    assert!(guests.disks.users.get(&root).eq([&a, &b]));
    assert!(guests.taps.users.get(&tap).eq([&a, &b]));
    assert_eq!(guests.taps.users.get(&root).count(), 0);
    guests.update(&a, Some(&guest("data", "eth1")));
    guests.update(&b, None);
    assert_eq!(guests.disks.users.get(&root).count(), 0);
    assert_eq!(guests.taps.users.get(&tap).count(), 0);
    assert!(guests.disks.users.get(&key("data")).eq([&a]));
    assert!(guests.taps.users.get(&key("eth1")).eq([&a]));
    guests.update(&a, None);
    assert_eq!(guests.disks.users.0.len(), 4096);
    assert_eq!(guests.taps.users.0.len(), 4096);
}

fn snapshot(uid: &str) -> Snapshot {
    let mut s = Snapshot::default();
    s.metadata.uid = uid.into();
    s
}

#[test]
fn retarget_removal_and_publication_wake_both_sides() {
    let mut index = Storage::default();
    let mut v = Volume::default();
    v.spec.snapshot = "old".into();
    let mut s = snapshot("uid");
    s.spec.volume = "disk".into();
    let (disk, save) = (key("disk"), key("save"));
    let (mut snaps, mut vols) = (vec![], vec![]);
    index.volume(&disk, Some(&v), |k| snaps.push(k.clone()));
    index.snapshot(
        &save,
        Some(&s),
        |k| vols.push(k.clone()),
        |_| unreachable!(),
    );
    v.spec.snapshot = "new".into();
    index.volume(&disk, Some(&v), |k| snaps.push(k.clone()));
    assert_eq!(snaps, [key("old"), key("old"), key("new"), save.clone()]);
    index.snapshot(&key("old"), None, |_| unreachable!(), |_| unreachable!());
    index.snapshot(
        &key("new"),
        None,
        |k| vols.push(k.clone()),
        |_| unreachable!(),
    );
    s.status = json!({"origin":"node", "ancestors":["parent", "base", "base"]});
    index.snapshot(
        &save,
        Some(&s),
        |k| vols.push(k.clone()),
        |_| unreachable!(),
    );
    assert_eq!(vols, [disk.clone(), disk.clone(), disk.clone()]);
    snaps.clear();
    index.volume(&disk, None, |k| snaps.push(k.clone()));
    assert_eq!(snaps, [key("new")]);
    index.snapshot(&key("new"), None, |_| unreachable!(), |_| unreachable!());
    index.snapshot(
        &key("base"),
        None,
        |_| unreachable!(),
        |k| snaps.push(k.clone()),
    );
    assert_eq!(snaps, [key("new"), save.clone()]);
    s.status = json!({"ancestors":["other"]});
    s.metadata
        .labels
        .insert(crate::stripe::REPLICA.into(), "source".into());
    index.snapshot(&save, Some(&s), |_| unreachable!(), |_| unreachable!());
    index.snapshot(&key("base"), None, |_| unreachable!(), |_| unreachable!());
    index.volume(&disk, None, |_| unreachable!());
    index.snapshot(&save, None, |_| unreachable!(), |_| unreachable!());
    assert!(index.descendants.users.0.is_empty());
    assert!(index.captures.users.0.is_empty());
    assert!(index.readers.users.0.is_empty());
    assert!(index.keys.is_empty() && index.uids.is_empty());
}

#[tokio::test]
async fn completion_burst_targets_only_live_jobs_readers_and_shared_descendants() {
    let mut index = Storage::default();
    let jobs = Completions::default();
    let mut v = Volume::default();
    for i in 0..4096 {
        let name = format!("snap-{i}");
        let uid = format!("uid-{i}");
        index.snapshot(&key(&name), Some(&snapshot(&uid)), |_| {}, |_| {});
        v.spec.snapshot = name;
        index.volume(&key(&format!("reader-{i}")), Some(&v), |_| {});
    }
    let mut child = snapshot("child");
    child.status = json!({"ancestors":["snap-2", "snap-3"]});
    index.snapshot(&key("child"), Some(&child), |_| {}, |_| {});
    for _ in 0..100 {
        for i in 0..32 {
            jobs.finish(&format!("uid-{i}"), false);
        }
    }
    // Deletion and name reuse before the burst is drained.
    index.snapshot(&key("snap-0"), None, |_| {}, |_| {});
    index.snapshot(
        &key("snap-1"),
        Some(&snapshot("replacement")),
        |_| {},
        |_| {},
    );
    let (mut vols, mut snaps) = (vec![], vec![]);
    index.completed(
        jobs.notified().await,
        |k| vols.push(k.clone()),
        |k| snaps.push(k.clone()),
    );
    assert_eq!(vols.len(), 30);
    assert_eq!(snaps.len(), 31);
    assert!(snaps.contains(&key("child")));
    for i in 2..32 {
        assert!(snaps.contains(&key(&format!("snap-{i}"))));
        assert!(vols.contains(&key(&format!("reader-{i}"))));
    }
}

#[tokio::test]
async fn only_releasing_a_pull_permit_retries_queued_imports() {
    let jobs = Completions::default();
    let slots = Arc::new(Semaphore::new(1));
    let permit = jobs.try_pull(&slots, "pull").unwrap();
    for uid in ["next", "last", "next"] {
        assert!(jobs.try_pull(&slots, uid).is_err());
    }
    jobs.finish("copy", false);
    assert!(jobs.notified().await.retry.is_empty());
    drop(permit);
    jobs.finish("pull", true);
    jobs.finish("stripe", false);
    let batch = jobs.notified().await;
    assert_eq!(batch.done, HashSet::from(["pull".into(), "stripe".into()]));
    assert_eq!(batch.retry, HashSet::from(["next".into(), "last".into()]));
    let next = jobs.try_pull(&slots, "next").unwrap();
    assert!(jobs.try_pull(&slots, "last").is_err());
    drop(next);
    jobs.finish("next", true);
    assert_eq!(jobs.notified().await.retry, HashSet::from(["last".into()]));
}
