use super::*;
use std::fs;

// Empty cell lists never open a connection. An absent source is deliberate:
// only fresh disks and live clones should still depend on it.
fn controller(dir: &Path) -> Volumes {
    use tenon_client::{Api, Client, Config, Informer, Resource};
    fn empty<T: Resource, I: tenon_client::Index<T> + Default>(
        client: &Client,
    ) -> Arc<Informer<T, I>> {
        let (tx, _) = tokio::sync::mpsc::unbounded_channel();
        Informer::indexed_cells(
            Api::new(client, "v1", "unused"),
            [],
            "",
            "",
            tx,
            I::default(),
        )
    }
    let client = Client::new(&Config {
        servers: vec!["localhost:1".into()],
        ca: "/etc/ssl/certs/ca-certificates.crt".into(),
        ..Config::default()
    })
    .unwrap();
    Volumes {
        node: "host".into(),
        complete_only: false,
        thin: Arc::new(Thin::open(dir.into()).unwrap()),
        pools: empty(&client),
        snapshots: empty(&client),
    }
}

#[tokio::test]
async fn durable_volume_state_precedes_origin_and_placement() {
    let dir = tempfile::tempdir().unwrap();
    let host = controller(dir.path());
    let mut v: Volume = serde_json::from_value(json!({
        "metadata": {"name":"disk", "uid":"v"}, "spec":{"snapshot":"base"}
    }))
    .unwrap();
    assert_eq!(
        host.reconcile(&v).await.unwrap(),
        json!({
            "phase":"Pending", "message":"waiting for snapshot base on this host"
        })
    );
    v.metadata
        .annotations
        .insert(snapshot::SNAPSHOT_UID.into(), "original".into());
    assert_eq!(
        host.reconcile(&v).await.unwrap_err(),
        "pinned Snapshot base is gone"
    );
    v.status = json!({"phase":"Pending", "sizeGiB":2});
    assert_eq!(
        host.reconcile(&v).await.unwrap_err(),
        "missing device volume-v"
    );

    let d = Dev {
        pool: "old".into(),
        gib: 2,
        key: "-".into(),
        info: "stripe:original".into(),
        ..Dev::default()
    };
    let path = dir.path().join("volume-v");
    fs::write(&path, d.record()).unwrap();
    assert!(
        host.reconcile(&v)
            .await
            .unwrap_err()
            .contains("inconsistent volume state")
    );
    fs::write(path, state::local_record("volume-v", &d)).unwrap();
    // Even a positive probe requires a live watch entry.
    host.thin
        .capacity
        .lock()
        .unwrap()
        .insert("old".into(), Some(2));
    assert_eq!(
        host.reconcile(&v).await.unwrap(),
        json!({"phase":"Pending", "message":"waiting for the disk pool"})
    );
    fs::write(dir.path().join("volume-v.clone"), "old 1").unwrap();
    assert!(
        host.reconcile(&v)
            .await
            .unwrap_err()
            .contains("invalid device volume-v.clone")
    );
}

#[test]
fn interrupted_clone_create_already_has_its_seal_but_no_publication() {
    if !thin::tests::fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    thin.lock().unwrap();
    fs::write("state/snapshot-base", "p 1 1 - - ").unwrap();
    let mut d = thin.checked("snapshot-base").unwrap().unwrap();
    let c = metadata(&d, "stripe-base".into());
    // The helper dies after committing create_thin for destination ID 2.
    assert!(start_clone(&thin, "volume-v", "blip-v", &d, &c, None).is_err());
    assert!(Path::new("created").exists());
    d.id = 2;
    assert_eq!(
        fs::read_to_string("state/volume-v.new").unwrap(),
        state::preparing("volume-v", &c)(&d)
    );
    assert_eq!(state::load(&thin, "volume-v").unwrap(), State::Fresh);

    // A retry can choose another pool; only the actual bitmap ID is valid.
    d.pool = "busy".into();
    fs::write("release", "").unwrap();
    let mut c = metadata(&d, "stripe-base".into());
    start_clone(&thin, "volume-v", "blip-v", &d, &c, None).unwrap();
    d.id = 0;
    c.id = 1;
    assert_eq!(
        state::load(&thin, "volume-v").unwrap(),
        State::Copying(d, c)
    );
}

#[test]
fn live_stripe_requires_the_original_uid_and_allowed_reader_mode() {
    let dir = tempfile::tempdir().unwrap();
    let host = controller(dir.path());
    let mut disk = Disk {
        thin: &host.thin,
        pools: &host.pools,
        snapshots: &host.snapshots,
        node: &host.node,
        complete_only: false,
        name: "volume-v".into(),
        top: "blip-v".into(),
        format: Format::default(),
    };
    let mut v = Volume::default();
    v.spec.snapshot = "base".into();
    let mut s: Snapshot = serde_json::from_value(json!({
        "metadata": {"name":"base", "uid":"replacement"},
        "spec":{"striping":{"cachePolicy":"OnDemand"}}
    }))
    .unwrap();
    let d = Dev::default();
    let c = metadata(&d, "stripe-original".into());
    let copying = Some((&d, &c));
    assert_eq!(
        disk.provision(&v, copying).unwrap_err(),
        "striped Snapshot is gone"
    );
    assert_eq!(
        disk.striped(&v, &s, copying).unwrap_err(),
        "striped Snapshot cannot change"
    );
    s.metadata.uid = "original".into();
    assert_eq!(disk.striped(&v, &s, copying).unwrap()["phase"], "Pending");
    disk.complete_only = true;
    assert!(
        disk.striped(&v, &s, copying)
            .unwrap_err()
            .contains("OnDemand")
    );
}

#[test]
fn matching_format_fork_records_the_uid_and_only_nearest_ancestors() {
    let mut s = Snapshot::default();
    s.metadata.uid = "original".into();
    s.metadata.name = "base".into();
    s.status = json!({"ancestors": (1..=20).map(|n| format!("s{n}")).collect::<Vec<_>>()});
    let info = fork_info(&s);
    let (parent, names) = snapshot::lineage(&info);
    assert_eq!(parent, Some("original"));
    assert_eq!(names.len(), ANCESTORS);
    assert_eq!(&names[..2], ["base", "s1"]);
    assert_eq!(names.last(), Some(&"s15"));
}

#[test]
fn ready_merge_patch_clears_demand_but_keeps_stripe_identity() {
    let d = Dev {
        gib: 2,
        info: "stripe:original".into(),
        ..Dev::default()
    };
    let ready = status(&d, "Ready", 100, "");
    assert_eq!(ready["snapshotUID"], "original");
    let mut prior = ready.clone();
    prior["demand"] = true.into();
    assert!(!crate::controller::applied(&ready, &prior));
    prior.as_object_mut().unwrap().remove("demand");
    assert!(crate::controller::applied(&ready, &prior));
}

#[test]
fn replacement_pool_does_not_validate_a_stale_stripe_view() {
    let ready = |uid: &str| uid == "new";
    for phase in ["Hydrating", "Ready"] {
        let mut host = json!({"phase":phase});
        assert_eq!(stripe_pool(&host, false, ready), None);
        host["shardPool"] = "old".into();
        assert_eq!(stripe_pool(&host, false, ready), None);
        assert_eq!(stripe_pool(&host, true, ready), None);
        host["shardPool"] = "new".into();
        assert_eq!(stripe_pool(&host, false, ready), Some("new"));
        assert_eq!(
            stripe_pool(&host, true, ready),
            (phase == "Ready").then_some("new")
        );
    }
}

#[test]
fn blank_disks_resume_zeroing_only_for_the_original_source_and_size() {
    let plain = Format::default();
    assert!(!needs_zeroing(&plain, 2, None).unwrap());
    for token in ["E", "J", "ED"] {
        let format = Format::parse(token);
        let d = Dev {
            gib: 2,
            format: format.clone(),
            ..Dev::default()
        };
        let c = Dev {
            gib: 1,
            info: "zeros".into(),
            ..Dev::default()
        };
        let copying = Some((&d, &c));
        for state in [None, copying] {
            assert!(needs_zeroing(&format, 2, state).unwrap());
        }
        assert!(needs_zeroing(&format, 3, copying).is_err());
        let other = Dev {
            info: "snapshot-a".into(),
            ..c
        };
        assert!(needs_zeroing(&format, 2, Some((&d, &other))).is_err());
    }
}

#[test]
fn writable_rechecks_both_pools_until_local() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let ready = |source| writable_ready(&thin, "dst", source);
    for pool in ["src", "dst"] {
        thin.capacity.lock().unwrap().insert(pool.into(), None);
    }
    assert!(ready(Some("src")));
    thin.capacity.lock().unwrap().remove("src");
    assert!(!ready(Some("src")));
    assert!(ready(None));
    thin.capacity.lock().unwrap().insert("src".into(), Some(1));
    assert!(ready(Some("src")));
    thin.capacity.lock().unwrap().remove("dst");
    assert!(!ready(Some("src")));
    assert!(!ready(None));
}

#[test]
fn only_marked_chunks_can_be_discarded_even_across_batches() {
    // The packed linear view restarts at sector zero each batch; the
    // underlying offsets must stay absolute, including beyond 4 GiB.
    let (table, sectors) = seed_table("253:1", 2048, &[0, 1, 1, 0, 1, 0]);
    assert_eq!(
        table,
        "0 16384 linear 253:1 16785408\n16384 8192 linear 253:1 16809984"
    );
    assert_eq!(sectors, 24576);
    assert_eq!(seed_table("253:1", 0, &[0; 2048]), (String::new(), 0));
    let status = "0 49152 clone 8 1/100 128 192/384 0 2 no_hydration no_discard_passdown 0 rw";
    assert!(seed_status(status, 49152, sectors / 128));
    assert!(!seed_status(status, 49152, 0));
    for bad in [
        status.replace("2 no_hydration no_discard_passdown", "1 no_hydration"),
        status.replace("192/384 0", "192/384 1"),
        status.replace("rw", "ro"),
    ] {
        assert!(!seed_status(&bad, 49152, 192));
    }
}

#[test]
fn surviving_clone_must_match_all_three_devices() {
    let table = "0 256 clone 253:2 253:3 259:1 128 1 no_hydration 0";
    let devices = ["253:2", "253:3", "259:1"];
    assert!(clone_matches(table, 256, devices));
    for dev in devices {
        assert!(!clone_matches(&table.replace(dev, "253:9"), 256, devices));
    }
    assert!(!clone_matches(&table.replace("259:1 ", ""), 256, devices));
    assert!(!clone_matches(&format!("{table}\n{table}"), 256, devices));
}

#[test]
fn completion_requires_all_expected_regions_and_healthy_clone() {
    let status = "0 256 clone 8 1/100 128 2/2 0 0 0 rw";
    assert_eq!(progress(status, 256), Some(100));
    assert_eq!(progress(&status.replace("2/2", "1/2"), 256), Some(50));
    assert_eq!(progress(&status.replace("2/2 0", "2/2 1"), 256), Some(99));
    for bad in ["0/0", "3/2", "1/1", "2/", "x/2"] {
        assert_eq!(progress(&status.replace("2/2", bad), 256), None);
    }
    assert_eq!(progress(status, 512), None);
    assert_eq!(progress("0 256 thin 128 255", 256), None);
    assert_eq!(progress("0 256 clone Fail", 256), None);
    assert_eq!(progress(&status.replace("rw", "ro"), 256), None);
    assert_eq!(progress(&format!("{status}\n{status}"), 256), None);
}
