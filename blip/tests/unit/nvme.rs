use super::*;

#[test]
fn stripe_readiness_retries_only_missing_nodes() {
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    let mut attempts = [Err(NotFound.into()), Ok(42)].into_iter();
    assert_eq!(open_ready(true, || attempts.next().unwrap()).unwrap(), 42);
    for (stripe, error) in [(false, NotFound), (true, PermissionDenied)] {
        let mut attempts = [Err(error.into()), Ok(42)].into_iter();
        assert_eq!(
            open_ready(stripe, || attempts.next().unwrap())
                .unwrap_err()
                .kind(),
            error
        );
    }
    let mut calls = 0;
    let result = open_ready(true, || {
        calls += 1;
        Err::<(), _>(NotFound.into())
    });
    assert_eq!(result.unwrap_err().kind(), NotFound);
    assert_eq!(calls, 21);
}

#[test]
fn stripe_identity_tracks_routes_and_keys_and_failed_rdma_demotes_once() {
    use crate::host::{Host, Underlay, endpoint};
    let host = |addr: &str| {
        let mut h = Host::default();
        h.spec.underlays.push(Underlay {
            name: "rail".into(),
            storage_address: addr.into(),
            ..Default::default()
        });
        h.status = serde_json::json!({"storage":{"rdmaUnderlay":"rail"}});
        h
    };
    let paths = |addr| endpoint(&host("10.0.0.1"), &host(addr), "rail").unwrap();
    let first = paths("10.0.0.2");
    let moved = paths("10.0.0.3");
    let mut state = Connection::default();
    let id = stripe_hostid("reader", &first, "key");
    assert_eq!(stripe_hostid("reader", &first, "key"), id);
    assert_ne!(stripe_hostid("reader", &moved, "key"), id);
    assert_ne!(stripe_hostid("reader", &first, "new"), id);
    state.rdma = true;
    state.failed();
    assert!(matches!(first[0], StoragePath::Rdma { .. }));
    assert_eq!(state.candidates(&first), [first[1], first[0]]);
    assert_eq!(state.candidates(&first), first);
}

#[test]
fn failed_namespace_open_rolls_back_before_tcp() {
    let active = std::cell::Cell::new(false);
    let result = try_paths(
        ["unreachable", "rdma", "tcp"].into_iter().map(String::from),
        |addr| {
            if addr == "unreachable" {
                return Err("connect failed".into());
            }
            assert!(!active.replace(true));
            Ok(())
        },
        |addr| match addr {
            "rdma" => Err("namespace 2 changed across open".into()),
            "tcp" => Ok(42),
            _ => unreachable!(),
        },
        || {
            assert!(active.replace(false));
            Ok(())
        },
    );
    assert_eq!(result, Ok(42));
    assert!(active.get());
}

#[test]
fn unrelated_snapshot_connections_do_not_serialize() {
    let name = nqn("snapshot", "a");
    let first = connection(&name);
    let _held = first.state.lock().unwrap();
    assert!(connection(&name).state.try_lock().is_err());
    assert!(connection(&nqn("snapshot", "b")).state.try_lock().is_ok());
}

#[test]
fn obsolete_scan_after_owner_check_hands_off_before_reuse() {
    let reg = Registration::default();
    let deleted = std::cell::Cell::new(false);
    let cleanup = || {
        assert!(reg.state.try_lock().is_err());
        assert!(!deleted.replace(true));
    };
    reg.with(
        |_| {
            // Discovery has checked its owner, but has not unlocked yet.
            reg.obsolete(cleanup);
            assert!(!deleted.get());
        },
        cleanup,
    );
    reg.with(|_| assert!(deleted.get()), || panic!("stale cleanup"));
    deleted.set(false);
    reg.obsolete(cleanup);
    assert!(deleted.get());
}

#[test]
fn rollback_cannot_delete_a_recycled_controller_number() {
    let sys = tempfile::tempdir().unwrap();
    let ctrl = sys.path().join("nvme1");
    let old = sys.path().join("expired");
    let create = |name| {
        fs::create_dir(&ctrl).unwrap();
        fs::write(ctrl.join("subsysnqn"), name).unwrap();
        fs::write(ctrl.join("delete_controller"), "0").unwrap();
    };
    create("old\n");
    let pinned = File::open(&ctrl).unwrap();
    fs::rename(&ctrl, &old).unwrap();
    create("mirror\n");
    // Reuse both before and after opening the candidate directory.
    delete_controller(&File::open(&ctrl).unwrap(), "old").unwrap();
    delete_controller(&pinned, "old").unwrap();
    assert_eq!(attr(old.join("delete_controller")), "1");
    assert_eq!(attr(ctrl.join("delete_controller")), "0");
}

#[test]
fn revocation_prunes_only_unlinked_blip_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let hosts = dir.path().join("hosts");
    let allowed = dir.path().join("allowed_hosts");
    fs::create_dir(&hosts).unwrap();
    fs::create_dir(&allowed).unwrap();
    let keep = host_nqn("stripe-a", "reader");
    let old = host_nqn("stripe-a", "old");
    let unrelated = host_nqn("stripe-b", "reader");
    fs::create_dir(hosts.join(&unrelated)).unwrap();
    for name in [keep.as_str(), old.as_str(), "foreign"] {
        fs::create_dir(hosts.join(name)).unwrap();
        std::os::unix::fs::symlink(hosts.join(name), allowed.join(name)).unwrap();
    }
    revoke_except(dir.path(), Some(&keep), &hosts).unwrap();
    assert!(allowed.join(&keep).exists());
    assert!(!allowed.join(&old).is_symlink());
    assert!(!hosts.join(&old).exists());
    assert!(!allowed.join("foreign").is_symlink());
    assert!(hosts.join("foreign").exists());
    revoke_except(dir.path(), None, &hosts).unwrap();
    assert!(!hosts.join(&keep).exists());
    assert!(hosts.join(&unrelated).exists());
}

#[test]
fn discovery_requires_both_namespace_heads_on_the_same_subsystem() {
    let blocks = tempfile::tempdir().unwrap();
    let add = |name: &str, nqn: &str, id: &str| {
        let p = blocks.path().join(name);
        fs::create_dir_all(p.join("device")).unwrap();
        fs::write(p.join("device/subsysnqn"), nqn).unwrap();
        fs::write(p.join("nsid"), id).unwrap();
    };
    add("nvme1n2", "peer", "2");
    add("nvme2n1", "other", "1");
    add("nvme1c1n1", "peer", "1");
    assert_eq!(namespaces(blocks.path(), "peer"), None);
    assert_eq!(namespaces(blocks.path(), "other"), None);
    add("nvme1n1", "peer", "1");
    assert_eq!(
        namespaces(blocks.path(), "peer"),
        Some(("nvme1n1".into(), "nvme1n2".into()))
    );
}

#[test]
fn namespace_open_rejects_reuse_and_swapped_map() {
    let dir = tempfile::tempdir().unwrap();
    let sys = dir.path();
    fs::create_dir(sys.join("device")).unwrap();
    fs::write(sys.join("device/subsysnqn"), "stripe-a\n").unwrap();
    fs::write(sys.join("dev"), "259:3\n").unwrap();
    fs::write(sys.join("nsid"), "2\n").unwrap();
    fs::write(sys.join("diskseq"), "42\n").unwrap();
    assert!(matches_namespace(sys, "42", "259:3", "stripe-a", "2"));
    assert!(!matches_namespace(sys, "42", "259:3", "stripe-a", "1"));
    assert!(!matches_namespace(sys, "42", "259:3", "stripe-b", "2"));
    assert!(!matches_namespace(sys, "42", "259:4", "stripe-a", "2"));
    assert!(!matches_namespace(sys, "41", "259:3", "stripe-a", "2"));
    fs::remove_file(sys.join("diskseq")).unwrap();
    assert!(!matches_namespace(sys, "", "259:3", "stripe-a", "2"));
    assert!(number(&tempfile::tempfile().unwrap()).is_err());
}

#[test]
fn expired_controller_reopens_path_selection_during_discovery() {
    let ctrl = tempfile::tempdir().unwrap();
    fs::write(ctrl.path().join("transport"), "rdma").unwrap();
    fs::write(ctrl.path().join("state"), "connecting").unwrap();
    let mut scans = [vec![ctrl.path().to_owned()], vec![]].into_iter();
    let result = discover("stripe-test", true, false, || scans.next().unwrap());
    assert_eq!(result, Ok(None));
    assert_eq!(scans.len(), 0);

    // After a successful fabrics write, initial sysfs lag isn't a loss.
    let mut scans = [vec![], vec![ctrl.path().to_owned()], vec![]].into_iter();
    let result = discover("stripe-test", true, true, || scans.next().unwrap());
    assert_eq!(result, Ok(None));
    assert_eq!(scans.len(), 0);
}

#[test]
fn delayed_stripe_failure_cannot_delete_a_reused_connection() {
    let job = Arc::new(());
    let old = StripeReader::new("stripe-s-a", "reader", &job);
    let mut connected = false;
    old.while_current(|_| connected = true).unwrap();
    drop(job);

    let replacement = Arc::new(());
    let current = StripeReader::new("stripe-s-a", "reader", &replacement);
    current.while_current(|_| assert!(connected)).unwrap();
    old.while_current(|_| connected = false);
    assert!(connected);
    assert!(old.while_current(|_| ()).is_none()); // queued retry
    current.while_current(|_| connected = false).unwrap();
    assert!(!connected);
}

#[test]
fn stripe_discovery_rollback_excludes_only_the_same_subsystem() {
    let job = Arc::new(());
    let old = StripeReader::new("stripe-t-a", "reader", &job);
    old.while_current(|_| {
        drop(job);
        let next = Arc::new(());
        let same = StripeReader::new("stripe-t-a", "reader", &next);
        let mirror = StripeReader::new("stripe-t-b", "reader", &next);
        let other = StripeReader::new("stripe-t-a", "other", &next);
        assert!(same.connection.state.try_lock().is_err());
        assert!(mirror.connection.state.try_lock().is_ok());
        assert!(other.connection.state.try_lock().is_ok());
    })
    .unwrap();
}

#[test]
fn host_ids_are_uuids() {
    let id = hostid("n1");
    assert_eq!(id.len(), 36);
    assert_eq!(
        id.split('-').map(str::len).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12]
    );
    assert_ne!(id, hostid("n2"));
    assert_eq!(id, hostid("n1"));
    assert_eq!(id, "08b37b07-b558-d4c0-21ce-fd1925f1d21d");
}
