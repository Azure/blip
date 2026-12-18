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
        guests.update(&(format!("tenant-{i}"), "vm".into()), None, Some(&vm));
    }
    let (a, b) = (key("a"), key("b"));
    guests.update(&a, None, Some(&vm));
    guests.update(&b, None, Some(&vm));
    let (root, tap) = (key("root"), key("eth0"));
    assert!(guests.disks.get(&root).eq([&a, &b]));
    assert!(guests.taps.get(&tap).eq([&a, &b]));
    assert_eq!(guests.taps.get(&root).count(), 0);
    let next = guest("data", "eth1");
    guests.update(&a, Some(&vm), Some(&next));
    guests.update(&b, Some(&vm), None);
    assert_eq!(guests.disks.get(&root).count(), 0);
    assert_eq!(guests.taps.get(&tap).count(), 0);
    assert!(guests.disks.get(&key("data")).eq([&a]));
    assert!(guests.taps.get(&key("eth1")).eq([&a]));
    guests.update(&a, Some(&next), None);
    assert_eq!(guests.disks.0.len(), 4096);
    assert_eq!(guests.taps.0.len(), 4096);
}

fn snapshot(uid: &str) -> Snapshot {
    let mut s = Snapshot::default();
    s.metadata.uid = uid.into();
    s
}

#[test]
fn storage_indexes_agree_with_scans_across_retarget_capture_projection_and_removal() {
    let mut index = Snapshots::default();
    let mut readers = Users::default();
    let mut live = std::collections::BTreeMap::new();
    for round in 0..5 {
        for n in 0..30 {
            let k = (format!("ns-{}", n % 2), format!("obj-{n}"));
            let old: Option<(Snapshot, Volume)> = live.remove(&k);
            let mut s = snapshot(&format!("uid-{n}"));
            s.metadata.namespace = k.0.clone();
            s.spec.volume = "disk".into();
            let mut v = Volume::default();
            v.spec.snapshot = if round == 0 { "base" } else { "other" }.into();
            match round {
                1 => s.status = json!({"origin":"node", "ancestors":["parent", "base", "base"]}),
                2 => {
                    s.status = json!({"ancestors":["other"]});
                    s.metadata
                        .labels
                        .insert(crate::stripe::REPLICA.into(), "source".into());
                }
                3 => s.metadata.uid = format!("replacement-{n}"),
                _ => (),
            }
            let next = (round != 4).then_some((s, v));
            index.update(&k, old.as_ref().map(|p| &p.0), next.as_ref().map(|p| &p.0));
            readers.update(&k, old.as_ref().map(|p| &p.1), next.as_ref().map(|p| &p.1));
            if let Some(objects) = next {
                live.insert(k.clone(), objects);
            }
            let disk = (k.0.clone(), "disk".to_string());
            assert!(
                index.captures.get(&disk).eq(live
                    .iter()
                    .filter(|(key, (s, _))| key.0 == k.0 && crate::capture(s) == "disk")
                    .map(|(key, _)| key))
            );
            for name in ["parent", "base", "other"] {
                let base = (k.0.clone(), name.to_string());
                assert!(
                    index.descendants.get(&base).eq(live
                        .iter()
                        .filter(|(_, (s, _))| crate::uses_base(s, &base))
                        .map(|(key, _)| key))
                );
                assert!(
                    readers.get(&base).eq(live
                        .iter()
                        .filter(|(key, (_, v))| key.0 == k.0 && v.uses(name))
                        .map(|(key, _)| key))
                );
            }
        }
    }
    assert!(index.descendants.0.is_empty());
    assert!(index.captures.0.is_empty());
    assert!(readers.0.is_empty());
    assert!(index.uids.0.is_empty());
}

#[tokio::test]
async fn completion_burst_targets_only_live_jobs_readers_and_shared_descendants() {
    let mut index = Snapshots::default();
    let mut readers = Users::default();
    let jobs = Completions::new(1, 1, 1);
    let mut v = Volume::default();
    for i in 0..4096 {
        let name = format!("snap-{i}");
        let uid = format!("uid-{i}");
        index.update(&key(&name), None, Some(&snapshot(&uid)));
        v.spec.snapshot = name;
        readers.update(&key(&format!("reader-{i}")), None, Some(&v));
    }
    let mut child = snapshot("child");
    child.status = json!({"ancestors":["snap-2", "snap-3"]});
    index.update(&key("child"), None, Some(&child));
    for _ in 0..100 {
        for i in 0..32 {
            let uid = format!("uid-{i}");
            jobs.try_start(Class::Stripe, &uid).unwrap();
            jobs.finish(Class::Stripe, &uid);
        }
    }
    // Deletion and name reuse before the burst is drained.
    index.update(&key("snap-0"), Some(&snapshot("uid-0")), None);
    index.update(
        &key("snap-1"),
        Some(&snapshot("uid-1")),
        Some(&snapshot("replacement")),
    );
    let (mut vols, mut snaps) = (vec![], vec![]);
    for key in index.completed(jobs.notified().await, |k| snaps.push(k.clone())) {
        vols.extend(readers.get(&key).cloned());
    }
    assert_eq!(vols.len(), 30);
    assert_eq!(snaps.len(), 31);
    assert!(snaps.contains(&key("child")));
    for i in 2..32 {
        assert!(snaps.contains(&key(&format!("snap-{i}"))));
        assert!(vols.contains(&key(&format!("reader-{i}"))));
    }
}

#[tokio::test]
async fn only_releasing_the_requested_capacity_retries_waiters() {
    use Class::*;
    let jobs = Completions::new(1, 1, 1);
    jobs.try_start(Pull, "pull").unwrap();
    jobs.try_start(Stripe, "stripe").unwrap();
    jobs.try_start(Replica, "copy").unwrap();
    for uid in ["next", "last", "next"] {
        assert!(jobs.try_start(Pull, uid).is_err());
    }
    assert!(jobs.try_start(Stripe, "repair").is_err());
    assert!(jobs.try_start(Replica, "mirror").is_err());
    jobs.finish(Replica, "copy");
    assert_eq!(
        jobs.notified().await.retry,
        HashSet::from(["mirror".into()])
    );
    jobs.finish(Pull, "pull");
    jobs.finish(Stripe, "stripe");
    let batch = jobs.notified().await;
    assert_eq!(batch.done, HashSet::from(["pull".into(), "stripe".into()]));
    assert_eq!(
        batch.retry,
        HashSet::from(["next".into(), "last".into(), "repair".into()])
    );
    jobs.try_start(Pull, "next").unwrap();
    assert!(jobs.try_start(Pull, "last").is_err());
    jobs.finish(Pull, "next");
    assert_eq!(jobs.notified().await.retry, HashSet::from(["last".into()]));
}
