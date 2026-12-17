use super::*;

#[test]
fn replacement_pool_does_not_validate_a_stale_stripe_view() {
    let pools = ["new".into()];
    for phase in ["Hydrating", "Ready"] {
        let mut host = json!({"phase":phase});
        assert_eq!(stripe_pool(&host, &pools, false), None);
        host["shardPool"] = "old".into();
        assert_eq!(stripe_pool(&host, &pools, false), None);
        assert_eq!(stripe_pool(&host, &pools, true), None);
        host["shardPool"] = "new".into();
        assert_eq!(stripe_pool(&host, &pools, false), Some(&pools[0]));
        assert_eq!(
            stripe_pool(&host, &pools, true),
            (phase == "Ready").then_some(&pools[0])
        );
    }
}

#[test]
fn blank_disks_resume_zeroing_only_for_the_original_source_and_size() {
    let plain = Format::default();
    assert!(!needs_zeroing(&plain, 2, &State::Fresh).unwrap());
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
        let copying = State::Copying(d.clone(), c.clone());
        for state in [&State::Fresh, &copying] {
            assert!(needs_zeroing(&format, 2, state).unwrap());
        }
        assert!(needs_zeroing(&format, 3, &copying).is_err());
        let other = Dev {
            info: "snapshot-a".into(),
            ..c
        };
        assert!(needs_zeroing(&format, 2, &State::Copying(d, other)).is_err());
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
