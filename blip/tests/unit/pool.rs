use super::*;
use std::io::Read;

fn controller(thin: &Arc<Thin>) -> Pools {
    Pools {
        thin: thin.clone(),
        budget: Duration::from_secs(5),
        slots: Arc::new(tokio::sync::Semaphore::new(2)),
        dependents: vec![],
    }
}

#[tokio::test]
async fn unchanged_probe_wakes_placement_that_missed_capacity() {
    let tmp = tempfile::tempdir().unwrap();
    let thin = Arc::new(Thin::open(tmp.path().into()).unwrap());
    let mut host = controller(&thin);
    let kick = Arc::new(Notify::new());
    host.dependents.push(kick.clone());
    let woke = async || {
        tokio::time::timeout(Duration::ZERO, kick.notified())
            .await
            .is_ok()
    };
    let ready = || Ok(json!({"phase":"Ready", "freeMiB":100}));
    // On restart the watch may already show Ready before this first probe.
    host.refresh("pool", move |_| ready()).await.unwrap();
    assert!(woke().await);

    // The Ready watch event can start both a repeat probe and placement.
    // If the probe wins, its unchanged result won't cause another event.
    host.refresh("pool", move |thin| {
        assert!(thin.verified("pool"));
        assert_eq!(thin.pick(&["pool".into()]), None);
        assert_eq!(thin.pick_with_space(&["pool".into()], 101), None);
        ready()
    })
    .await
    .unwrap();
    assert!(woke().await, "placement missed the end of the probe");
    assert_eq!(thin.pick(&["pool".into()]).as_deref(), Some("pool"));

    // Don't requeue everything on idle scans or for insufficient space.
    host.refresh("pool", move |_| ready()).await.unwrap();
    assert!(!woke().await);
    host.refresh("pool", move |thin| {
        assert_eq!(thin.pick_with_space(&["pool".into()], 101), None);
        ready()
    })
    .await
    .unwrap();
    assert!(!woke().await);
}

#[tokio::test]
async fn stalled_then_unreadable_pool_does_not_block_placement() {
    let tmp = tempfile::tempdir().unwrap();
    let thin = Arc::new(Thin::open(tmp.path().into()).unwrap());
    let host = Arc::new(controller(&thin));
    let pools = ["large".into(), "small".into()];
    let disk = tmp.path().join("large");
    let dev = disk.to_str().unwrap();
    std::fs::write(dev, [0; 4096]).unwrap();
    let ready = |free: u64| Ok(json!({"freeMiB":free}));
    assert_eq!(thin.pick(&pools), None); // stale Ready on restart
    assert_eq!(thin.probe_state("large"), Probe::Pending);
    host.refresh("large", move |thin| {
        assert!(!thin.verified("large"));
        assert_eq!(thin.probe_state("large"), Probe::Pending);
        ready(100)
    })
    .await
    .unwrap();
    host.refresh("small", move |_| ready(10)).await.unwrap();
    assert_eq!(thin.pick(&pools).as_deref(), Some("large"));
    {
        let (started, wait) = tokio::sync::oneshot::channel();
        let (resume, stalled) = std::sync::mpsc::channel();
        let slow = host.clone();
        let path = disk.clone();
        let probe = tokio::spawn(async move {
            slow.refresh("large", move |_| {
                let lock = thin::dm_lock("large");
                let _dm = lock.lock().unwrap();
                started.send(()).unwrap();
                stalled
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                read(path.to_str().unwrap())?;
                ready(100)
            })
            .await
        });
        wait.await.unwrap();
        File::create(dev).unwrap(); // next direct read is short
        host.refresh("small", move |_| ready(9)).await.unwrap();
        assert_eq!(thin.pick(&pools).as_deref(), Some("small"));
        assert_eq!(thin.pick_with_space(&pools, 10), None);
        resume.send(()).unwrap();
        assert!(probe.await.unwrap().is_err());
    }
    assert!(!thin.verified("large"));
    assert_eq!(thin.probe_state("large"), Probe::Failed);
    assert_eq!(thin.pick(&pools).as_deref(), Some("small"));
    host.refresh("large", move |thin| {
        assert_eq!(thin.probe_state("large"), Probe::Failed);
        ready(100)
    })
    .await
    .unwrap();
    assert_eq!(thin.pick_with_space(&pools, 100).as_deref(), Some("large"));
    assert_eq!(thin.pick_with_space(&pools, 101), None);
}

#[tokio::test]
async fn timed_out_probe_stays_single_flight_until_fresh_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let thin = Arc::new(Thin::open(tmp.path().into()).unwrap());
    let pools = ["slow".into(), "other".into()];
    let mut host = controller(&thin);
    let budget = host.budget;
    thin.capacity
        .lock()
        .unwrap()
        .insert("slow".into(), Some(100));
    for _ in 0..2 {
        let (release, wait) = std::sync::mpsc::channel();
        host.budget = Duration::from_millis(10);
        let result = host
            .refresh("slow", move |_| {
                wait.recv_timeout(budget).unwrap();
                Ok(json!({"freeMiB":100}))
            })
            .await;
        assert_eq!(result.unwrap_err(), TIMEOUT);
        host.budget = budget;
        for _ in 0..3 {
            assert_eq!(
                host.refresh("slow", |_| panic!("duplicate probe"))
                    .await
                    .unwrap_err(),
                TIMEOUT
            );
            assert_eq!(thin.probe_state("slow"), Probe::Failed);
            assert_eq!(host.slots.available_permits(), 1);
            host.refresh("other", |_| Ok(json!({"freeMiB":5})))
                .await
                .unwrap();
            assert_eq!(thin.pick(&pools), Some("other".into()));
        }
        let mut pool = DiskPool::default();
        pool.metadata.uid = "slow".into();
        assert_eq!(host.finalize(&pool).await.unwrap_err(), TIMEOUT);
        release.send(()).unwrap();
        tokio::time::timeout(budget, async {
            while !thin.capacity.lock().unwrap().stalled["slow"].is_finished() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(!thin.verified("slow"));
        assert_eq!(host.slots.available_permits(), 2);
        host.refresh("slow", |_| Ok(json!({"freeMiB":20})))
            .await
            .unwrap();
        assert_eq!(thin.pick(&pools), Some("slow".into()));
    }
}

#[test]
fn replacement_before_or_after_exclusive_open() -> Result<(), String> {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("by-id");
    let dev = path.to_str().unwrap();
    let old = tmp.path().join("old");
    let new = tmp.path().join("new");
    let point = |target: &Path| {
        let _ = std::fs::remove_file(dev);
        std::os::unix::fs::symlink(target, dev).unwrap();
    };
    for file in [&old, &new] {
        std::fs::write(file, [0; 4096]).unwrap();
    }
    point(&old);
    let observed = open(dev, false)?;
    point(&new);
    assert!(claim(dev, &observed, "").is_err()); // equally blank replacement
    let other = "blip diskpool other ours Linear 0/1 8192";
    write(&open(dev, true)?, 0, other)?;
    assert!(!belongs(&read(dev)?, "ours")); // name is not the UID
    point(&old);
    let ours = "blip diskpool ours original Linear 0/1 8192";
    write(&claim(dev, &observed, "")?, 0, ours)?;
    assert!(claim(dev, &observed, "").is_err()); // lost initialization race
    let wipe = claim(dev, &observed, ours)?;
    point(&new);
    write(&wipe, 0, "")?;
    assert_eq!(read(dev)?, other);
    assert_eq!(probe(&observed, dev)?, "");
    Ok(())
}

#[test]
fn blank_replacement_must_not_inherit_pool_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let thin = Thin::open(tmp.path().into()).unwrap();
    let mut p = DiskPool::default();
    p.metadata.uid = "old-pool".into();
    // A failed first attempt can retry. A failed established pool cannot,
    // even if it was smaller than a GiB and the host was reimaged.
    p.status = json!({"phase":"Failed"});
    check_new(&p, &thin, "  blip-old-pool-2-all").unwrap();
    for suffix in ["", "-all", "-meta", "-data"] {
        let live = format!("other\n  blip-old-pool{suffix}\n");
        assert!(check_new(&p, &thin, &live).is_err());
    }
    p.status["sizeGiB"] = 0.into();
    assert!(check_new(&p, &thin, "").is_err());
    p.status = json!({"phase":"Failed", "freeMiB":0});
    assert!(check_new(&p, &thin, "").is_err());
    p.status = Value::Null;
    std::fs::write(tmp.path().join("snapshot-s-shard"), "old-pool 0 1 - - ").unwrap();
    assert!(check_new(&p, &thin, "").is_err());
    std::fs::create_dir(tmp.path().join("retired-old-pool")).unwrap();
    std::fs::rename(
        tmp.path().join("snapshot-s-shard"),
        tmp.path().join("retired-old-pool/snapshot-s-shard"),
    )
    .unwrap();
    assert!(check_new(&p, &thin, "").is_err());
    p.metadata.uid = "new-pool".into();
    check_new(&p, &thin, "").unwrap();
}

#[test]
fn surviving_tables_must_reference_the_verified_stack() {
    let aggregate = "0 4096 linear 8:1 2048\n4096 4096 linear 8:2 2048";
    assert!(same_mapping(aggregate, aggregate));
    assert!(!same_mapping(aggregate, &aggregate.replace("8:2", "8:3")));
    let data = "0 4096 linear 253:1 4096";
    assert!(!same_mapping(data, "0 4096 linear 253:2 4096"));
    assert!(!same_mapping(data, "0 4096 linear 253:1 0"));
    let pool = "0 4096 thin-pool 253:2 253:3 128 0 1 error_if_no_space";
    assert!(same_mapping(pool, &format!("  {pool}\n")));
    for (field, stale) in [("253:2", "253:4"), ("253:3", "253:5"), ("128", "64")] {
        assert!(!same_mapping(pool, &pool.replace(field, stale)));
    }
    assert!(!same_mapping(pool, &format!("{pool}\n4096 4096 error")));
}

#[test]
fn unreadable_member_is_not_an_unowned_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("disk");
    File::create(&dev).unwrap();
    assert!(owner(dev.to_str().unwrap()).is_err());
}

#[test]
fn failed_thin_pool_can_still_have_free_space() {
    let status = "0 128 thin-pool 2 1/10 2/20 - rw discard_passdown error_if_no_space - 1";
    assert_eq!(free_blocks(status), Some(18));
    assert_eq!(free_blocks("0 128 thin-pool Fail"), None);
    assert_eq!(free_blocks(&status.replace("rw", "ro")), None);
    assert_eq!(free_blocks(&status.replace("- 1", "needs_check 1")), None);
}

#[test]
#[ignore = "root in a disposable Linux VM with loop, dm-thin and udev"]
fn member_io_error_and_blank_replacement() -> Result<(), String> {
    let tmp = tempfile::tempdir().unwrap();
    let thin = Thin::open(tmp.path().join("state"))?;
    let tag = tmp.path().file_name().unwrap().to_str().unwrap();
    let member = format!("blip-member-{tag}");
    let path = thin::path(&member);
    // Two equal-sized regions of one private loop device. Never take a
    // device path from the environment or reload a pre-existing mapping.
    let file = tmp.path().join("disks");
    File::create(&file)
        .and_then(|f| f.set_len(2 << 30))
        .unwrap();
    let dev = run("losetup", &["--find", "--show", file.to_str().unwrap()])?;
    let first = format!("0 2097152 linear {dev} 0");
    let second = format!("0 2097152 linear {dev} 2097152");
    let created = run("dmsetup", &["create", &member, "--table", &first]);
    if let Err(e) = created {
        run("losetup", &["-d", &dev])?;
        return Err(e);
    }
    let switch = |table: &str| -> Result<(), String> {
        run("dmsetup", &["reload", &member, "--table", table])?;
        run("dmsetup", &["resume", &member])?;
        Ok(())
    };
    let mut p = DiskPool::default();
    p.metadata.name = member.clone();
    p.metadata.uid = format!("old-{tag}");
    p.spec.devices.push(Device {
        path: path.clone(),
        size_gib: 0,
    });
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
            p.status = assemble(&p, &thin)?;
            // Warm the page cache with the header while the pool holds it open.
            File::open(&path)
                .unwrap()
                .read_exact(&mut [0; 4096])
                .unwrap();
            switch("0 2097152 error")?;
            assert!(Path::new(&device(&p.metadata.uid)).exists());
            assert!(owner(&path).is_err());
            assert!(assemble(&p, &thin).is_err());
            // Simulate cold replacement: drop the old stack before swapping.
            switch(&first)?;
            teardown(&p, &thin.dir)?;
            switch(&second)?;
            p.status["phase"] = "Failed".into();
            assert!(
                assemble(&p, &thin)
                    .unwrap_err()
                    .contains("new DiskPool UID")
            );
            assert_eq!(owner(&path)?, None);
            p.metadata.uid = format!("new-{tag}");
            p.status = Value::Null;
            assert_eq!(assemble(&p, &thin)?["phase"], "Ready");
            Ok(())
        }));
    teardown(&p, &thin.dir)?;
    thin::deactivate(&member)?;
    run("losetup", &["-d", &dev])?;
    result.unwrap_or_else(|e| std::panic::resume_unwind(e))
}
