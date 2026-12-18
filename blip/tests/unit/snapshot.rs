use super::*;

#[test]
fn local_rootfs_verifies_and_extracts_the_same_file_without_crane() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("guest"), b"contents").unwrap();
    let tar = Command::new("tar")
        .current_dir(root)
        .args(["-cf", "-", "guest"])
        .output()
        .unwrap();
    assert!(tar.status.success());
    let sha = crate::hex(ring::digest::digest(&ring::digest::SHA256, &tar.stdout).as_ref());
    let job = Job::default();
    let local = |r: &str| resolve(r, root, "missing-crane", "linux/amd64", &job);
    let path = root.join(&sha);
    for name in ["mortise", "base"] {
        let reference = format!("local/{name}@sha256:{sha}");
        fs::write(&path, &tar.stdout).unwrap();
        let (digest, file) = local(&reference).unwrap();
        assert_eq!(digest, format!("sha256:{sha}"));
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"corrupt").unwrap();
        assert!(local(&reference).unwrap_err().contains("mismatch"));
        let dest = tempfile::tempdir().unwrap();
        extract(file.unwrap().into(), dest.path(), &job).unwrap();
        assert_eq!(fs::read(dest.path().join("guest")).unwrap(), b"contents");
    }
    fs::remove_file(&path).unwrap();
    fs::write(root.join("other"), tar.stdout).unwrap();
    std::os::unix::fs::symlink("other", &path).unwrap();
    assert!(local(&format!("local/base@sha256:{sha}")).is_err());
    for bad in [
        "local/base:tag".into(),
        "local/base@sha256:../guest".into(),
        format!("local/other@sha256:{sha}"),
        format!("local/base@sha256:{}", sha.to_uppercase()),
    ] {
        assert_eq!(local(&bad).unwrap_err(), "invalid local rootfs reference");
    }
    let (digest, file) = resolve("r.io/a:v1", root, "echo", "linux/amd64", &job).unwrap();
    assert_eq!(digest, "digest --platform linux/amd64 r.io/a:v1");
    assert!(file.is_none());
}

fn image() -> Snapshot {
    let host = format!("{}a", crate::HOSTS);
    serde_json::from_value(json!({
        "metadata":{"namespace":"ns","name":"root","uid":"u",
            "labels":{(&host):"true"}, "finalizers":[host]},
        "spec":{"image":"repo:tag","sizeGiB":1}, "status":{"origin":"a"}
    }))
    .unwrap()
}

#[test]
fn import_requires_the_same_live_unpublished_claim() {
    let mut s = image();
    let spec = s.spec.clone();
    let ours = |s: &Snapshot| s.owns_import("a", "u", &spec);
    s.metadata.resource_version = "42".into();
    s.status["hosts"]["b"] = json!({"phase":"Pending"});
    assert!(ours(&s));
    for change in [
        |s: &mut Snapshot| s.metadata.uid = "replacement".into(),
        |s: &mut Snapshot| s.metadata.deletion_timestamp = "now".into(),
        |s: &mut Snapshot| s.metadata.finalizers.clear(),
        |s: &mut Snapshot| s.metadata.labels.clear(),
        |s: &mut Snapshot| s.spec.image = "repo:other".into(),
        |s: &mut Snapshot| s.spec.format.encrypted = true,
        |s: &mut Snapshot| s.status["origin"] = "b".into(),
        |s: &mut Snapshot| s.status["sizeGiB"] = 1.into(),
    ] {
        let mut changed = s.clone();
        change(&mut changed);
        assert!(!ours(&changed));
    }
}

// Empty cell lists make local informers without starting API connections.
fn controller(dir: &Path) -> Snapshots {
    use tenon_client::{Client, Config};
    fn empty<T: tenon_client::Resource, I: tenon_client::Index<T> + Default>(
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
    Snapshots {
        node: "a".into(),
        complete_only: false,
        thin: Arc::new(Thin::open(dir.into()).unwrap()),
        crane: String::new(),
        api: Api::new(&client, "v1", "snapshots"),
        kick: Arc::new(Completions::new(1, 1, 1)),
        pools: empty(&client),
        volumes: empty(&client),
        snapshots: empty(&client),
        hosts: empty(&client),
        jobs: Default::default(),
    }
}

#[tokio::test]
async fn saturated_pulls_leave_reconcile_and_finalization_available() {
    use std::time::Duration;
    use tokio::time::timeout;
    let dir = tempfile::tempdir().unwrap();
    let cx = controller(dir.path());
    let mut s = image();
    let (running, started) = tokio::sync::oneshot::channel();
    let (release, cleanup) = std::sync::mpsc::channel();
    let (exited, stopped) = tokio::sync::oneshot::channel();
    let limit = Duration::from_secs(3);
    let import = |s: &Snapshot| Kind::Import(Arc::new(s.spec.clone()));
    cx.start(&s.metadata.uid, import(&s), move |_, job| {
        let mut child = job.spawn(Command::new("sleep").arg("30"))?;
        running.send(()).unwrap();
        exited.send(child.wait().unwrap()).unwrap();
        cleanup.recv_timeout(limit).unwrap();
        Err("cancelled".into())
    })
    .unwrap();
    timeout(limit, started).await.unwrap().unwrap();
    let status = cx.reconcile(&s).await.unwrap();
    assert_eq!(status["hosts"]["a"]["phase"], "Pending");
    assert_eq!(status["hosts"]["a"]["message"], "pulling repo:tag");
    let mut other = image();
    other.metadata.uid = "other".into();
    assert_eq!(
        cx.start(&other.metadata.uid, import(&other), |_, _| panic!()),
        Err("waiting for pull slot")
    );
    assert_eq!(cx.jobs.lock().unwrap().len(), 1);
    // A save with no local source can still run to its normal wait point.
    let save: Snapshot = serde_json::from_value(json!({
        "metadata":{"uid":"save"}, "spec":{"volume":"disk"}
    }))
    .unwrap();
    assert_eq!(
        cx.reconcile(&save).await.unwrap()["hosts"]["a"]["message"],
        "waiting for a host to make it"
    );
    s.metadata.deletion_timestamp = "now".into();
    assert_eq!(
        cx.finalize(&s).await.unwrap_err(),
        "stopping snapshot worker"
    );
    assert!(!timeout(limit, stopped).await.unwrap().unwrap().success());
    assert_eq!(
        cx.start(&other.metadata.uid, import(&other), |_, _| panic!()),
        Err("waiting for pull slot")
    );
    assert!(!cx.jobs.lock().unwrap()["u"].finished());
    release.send(()).unwrap();
    timeout(limit, cx.kick.notified()).await.unwrap();
    assert!(cx.jobs.lock().unwrap()["u"].finished());

    // A new incarnation can run right away. Its own failure is reported
    // once and doesn't consume the old UID's finalization record.
    cx.start(&other.metadata.uid, import(&other), |_, _| {
        Err("registry unavailable".into())
    })
    .unwrap();
    timeout(limit, cx.kick.notified()).await.unwrap();
    assert_eq!(
        cx.reconcile(&other).await.unwrap_err(),
        "registry unavailable"
    );
    assert_eq!(
        cx.reconcile(&other).await.unwrap()["hosts"]["a"]["message"],
        "waiting for a disk pool"
    );
    assert!(cx.jobs.lock().unwrap().contains_key("u"));
    cx.start("next", import(&other), |_, _| Ok(())).unwrap();
    timeout(limit, cx.kick.notified()).await.unwrap();
}

#[tokio::test]
async fn stalled_replica_cannot_starve_repair_or_pulls_and_panic_releases_capacity() {
    use std::time::Duration;
    use tokio::time::timeout;
    let dir = tempfile::tempdir().unwrap();
    let cx = controller(dir.path());
    let limit = Duration::from_secs(3);
    let (release, wait) = std::sync::mpsc::channel();
    cx.start("copy", Kind::Replica, move |_, _| {
        wait.recv_timeout(limit).unwrap();
        panic!("failed writer");
    })
    .unwrap();
    for kind in [Kind::Compare, Kind::Fork, Kind::Import(Default::default())] {
        assert_eq!(
            cx.start("waiting", Kind::Replica, |_, _| panic!()),
            Err("waiting for replica worker")
        );
        cx.start("independent", kind, |_, _| Ok(())).unwrap();
        timeout(limit, cx.kick.notified()).await.unwrap();
        assert!(
            cx.jobs
                .lock()
                .unwrap()
                .remove("independent")
                .unwrap()
                .finished()
        );
    }
    assert!(!cx.jobs.lock().unwrap().contains_key("waiting"));
    release.send(()).unwrap();
    timeout(limit, cx.kick.notified()).await.unwrap();
    let mut failed = image();
    failed.metadata.uid = "copy".into();
    assert_eq!(
        cx.reconcile(&failed).await.unwrap_err(),
        "snapshot worker panicked"
    );
    cx.start("waiting", Kind::Replica, |_, _| Ok(())).unwrap();
    timeout(limit, cx.kick.notified()).await.unwrap();
}

#[test]
fn withdrawn_request_does_not_reuse_an_old_export_ack() {
    let mut hosts = json!({
        "reader":{"phase":"Failed","from":"origin","base":""},
        "origin":{"exports":[{"host":"reader","base":""}]}
    });
    assert!(!acknowledged(&hosts, "reader"));
    hosts["reader"]["phase"] = "Pending".into();
    assert!(acknowledged(&hosts, "reader"));
}

#[test]
fn pending_replica_prefers_live_storage_over_stale_origin_and_base() {
    let source = json!({"phase":"Ready", "exports":[
        {"host":"peer", "base":"old"}, {"host":"other", "base":"parent"}
    ]});
    let acknowledged = exported_to(&source, "peer", &json!("parent"));
    assert!(!acknowledged);
    let priority = |ready| source_priority(ready, acknowledged);
    assert!(priority(Some(true)) < priority(None));
    assert!(priority(None) < priority(Some(false)));
    assert!(exported_to(&source, "peer", &json!("old")));
    assert_eq!(
        source_priority(Some(false), true),
        source_priority(Some(true), true)
    );
}

#[test]
fn replacement_origin_cannot_resolve_published_inputs_again() {
    let mut s = Snapshot::default();
    assert!(s.initial_import("a"));
    s.status = json!({"origin":"a"});
    assert!(s.initial_import("a"));
    assert!(!s.initial_import("b"));
    s.status["sizeGiB"] = 1.into();
    for phase in ["Hydrating", "Ready", "Pending"] {
        s.status["hosts"]["a"] = json!({"phase":phase});
        assert!(!s.initial_import("a"));
    }
    s.status["hosts"] = Value::Null;
    assert!(!s.initial_import("a"));
}

#[test]
fn rewrite_and_parent_deletion_cannot_both_win() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let parent = state("parent");
    let source = Dev {
        pool: "pool".into(),
        gib: 1,
        key: "-".into(),
        ..Dev::default()
    };
    let path = dir.path().join(&parent);
    fs::write(&path, source.record()).unwrap();
    // Deletion won after Volume placement but before clone publication.
    fs::remove_file(&path).unwrap();
    assert!(start_rewrite(&thin, &parent, source.clone(), |_| panic!("orphan clone")).is_err());

    // If publication wins, the pin survives restart until clone cleanup.
    fs::write(path, source.record()).unwrap();
    let meta = dir.path().join("volume-v.clone");
    let lock = rewrite_lock(&parent);
    start_rewrite(&thin, &parent, source, |mut clone| {
        assert!(lock.try_lock().is_err());
        clone.info = parent.clone();
        fs::write(&meta, clone.record()).unwrap();
        Ok(())
    })
    .unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    check_clones(&thin, &state("other")).unwrap();
    assert!(check_clones(&thin, &state("parent")).is_err());
    fs::remove_file(meta).unwrap();
    check_clones(&thin, &state("parent")).unwrap();
}

#[test]
fn pinned_volume_rejects_same_name_replacement_before_attachment() {
    let mut s = Snapshot::default();
    s.metadata.name = "data".into();
    s.metadata.uid = "original".into();
    let mut v = Volume::default();
    v.spec.snapshot = "data".into();
    v.metadata
        .annotations
        .insert(SNAPSHOT_UID.into(), "original".into());
    assert!(s.matches_volume(&v));
    s.metadata.uid = "replacement".into();
    assert!(!s.matches_volume(&v));
    v.metadata.annotations.clear();
    assert!(s.matches_volume(&v));
}

#[test]
fn restart_never_recaptures_an_unreadable_frozen_save() {
    let dir = tempfile::tempdir().unwrap();
    let reopen = || Thin::open(dir.path().into()).unwrap();
    for (striping, name) in [
        (Value::Null, "snapshot-s"),
        (json!({"width":3}), "snapshot-s-seed"),
    ] {
        let s: Snapshot = serde_json::from_value(json!({
            "metadata":{"uid":"s"}, "spec":{"volume":"root", "striping":striping}
        }))
        .unwrap();
        let path = dir.path().join(name);
        assert!(s.needs_capture(&reopen()).unwrap());
        let d = Dev {
            pool: "pool".into(),
            id: 7,
            gib: 1,
            key: "-".into(),
            info: "stripe:parent".into(),
            ..Dev::default()
        };
        fs::write(&path, d.record()).unwrap();
        assert!(!s.needs_capture(&reopen()).unwrap());
        for damaged in ["pool 7", "pool 7 1 plain -"] {
            fs::write(&path, damaged).unwrap();
            assert!(s.needs_capture(&reopen()).is_err());
        }
    }
}

#[test]
fn save_binds_volume_before_capture_and_rejects_name_reuse() {
    for striped in [false, true] {
        let mut s: Snapshot = serde_json::from_value(json!({
            "metadata":{"resourceVersion":"42", "annotations":{(VOLUME_UID):"old"}},
            "spec":{"volume":"root"}
        }))
        .unwrap();
        let mut v: Volume = serde_json::from_value(json!({
            "metadata":{"uid":"old","name":"root","labels":{(crate::NODE):"a"}}
        }))
        .unwrap();
        if striped {
            s.spec.striping = Some(serde_json::from_value(json!({})).unwrap());
            assert_eq!(s.source("a", Some(&v)).unwrap(), Source::Replica);
            s.status = json!({"striping":{"source":"a"}});
        }
        v.metadata.uid = "replacement".into();
        assert!(s.source("a", Some(&v)).is_err());
        v.metadata.uid = "old".into();
        let Source::Pin(patch) = s.source("a", Some(&v)).unwrap() else {
            panic!()
        };
        assert_eq!(patch["metadata"]["resourceVersion"], "42");
        s.status["volumeSource"] = patch["status"]["volumeSource"].clone();
        // Restart after the conditional write, before the thin snapshot.
        let mut s: Snapshot = serde_json::from_value(serde_json::to_value(s).unwrap()).unwrap();
        assert_eq!(
            s.source("a", Some(&v)).unwrap(),
            Source::Capture("old".into())
        );
        s.metadata.annotations.clear();
        v.metadata.uid = "replacement".into();
        assert!(s.source("a", Some(&v)).is_err());
        v.metadata.labels.insert(crate::NODE.into(), "b".into());
        assert_eq!(s.source("b", Some(&v)).unwrap(), Source::Replica);
        assert_eq!(s.source("a", Some(&v)).unwrap(), Source::Replica);
    }
}

#[test]
fn direct_save_pins_uid_and_published_snapshots_only_replicate() {
    let mut s: Snapshot = serde_json::from_value(json!({"spec":{"volume":"root"}})).unwrap();
    let mut v: Volume = serde_json::from_value(json!({
        "metadata":{"uid":"old","name":"root","labels":{(crate::NODE):"a"}}
    }))
    .unwrap();
    let Source::Pin(patch) = s.source("a", Some(&v)).unwrap() else {
        panic!()
    };
    assert_eq!(patch["metadata"]["annotations"][VOLUME_UID], "old");
    // Includes legacy snapshots without the new pin, and loss of the
    // original host's local copy while the original Volume still exists.
    s.status = json!({"origin":"a","sizeGiB":1});
    assert_eq!(s.source("a", Some(&v)).unwrap(), Source::Replica);
    v.metadata.uid = "replacement".into();
    for host in ["a", "b"] {
        v.metadata.labels.insert(crate::NODE.into(), host.into());
        assert_eq!(s.source(host, Some(&v)).unwrap(), Source::Replica);
        assert_eq!(s.source(host, None).unwrap(), Source::Replica);
    }
}

#[test]
fn incremental_map_rejects_replaced_ancestor_even_with_cached_delta() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let export = dir.path().join("export");
    fs::create_dir(&export).unwrap();
    let full = export.join("child-reader-full.v2.map");
    let delta = export.join("child-reader-parent.v2.map");
    fs::write(&full, []).unwrap();
    fs::write(&delta, []).unwrap();
    let mut d = Dev {
        pool: "p".into(),
        id: 2,
        gib: 1,
        ..Dev::default()
    };
    d.format.encrypted = true;
    d.key = crypt::key(&d.format);
    let base = ("parent".into(), state("parent"));
    let select = |b: &Dev| {
        fs::write(dir.path().join(&base.1), b.record()).unwrap();
        map(&thin, "child", &d, "reader", Some(&base)).unwrap()
    };
    let mut b = Dev { id: 1, ..d.clone() };
    assert_eq!(select(&b), delta);
    fs::rename(dir.path().join(&base.1), dir.path().join(state("other"))).unwrap();
    assert_eq!(
        map(&thin, "child", &d, "reader", Some(&base)).unwrap(),
        full
    );
    b.key = crypt::key(&d.format);
    assert_eq!(select(&b), full);
    b.key = d.key.clone();
    b.gib = 2;
    assert_eq!(select(&b), full);
    b.gib = 1;
    b.format.integrity = "Direct".into();
    assert_eq!(select(&b), full);
}

#[test]
fn splits_chunks() {
    let runs = [('c', 0, 8), ('z', 8, 3), ('c', 17, 10), ('c', 27, 0)];
    assert!(chunks(&runs, 4).eq([(0, 4), (4, 4), (17, 4), (21, 4), (25, 2)]));
    assert!(chunks(&[('c', 7, 10)], 4).eq([(7, 4), (11, 4), (15, 2)]));
    assert_eq!(chunks(&[('c', 3, 0)], 4).next(), None);
}

#[test]
fn copy_map_preserves_gaps_and_discards() {
    let b = 65536;
    let parse = |body: &str| {
        copy_map(
            format!("blip-map 1\nblock 128\nbase prior\n{body}end\n\0").as_bytes(),
            6 * 128,
            Some("prior"),
        )
        .ok()
        .map(|(_, runs)| runs)
    };
    assert_eq!(parse(""), Some(vec![]));
    assert_eq!(
        parse("c 0 1\nc 1 1\nz 2 1\nc 4 1\nc 5 1\n"),
        Some(vec![('c', 0, 2 * b), ('z', 2 * b, b), ('c', 4 * b, 2 * b)])
    );
    for invalid in [
        "c 1\n",
        "x 1 2\n",
        "c 1 2\nz 2 1\n",
        "c 5 2\n",
        "z 0 18446744073709551615\n",
    ] {
        assert!(parse(invalid).is_none());
    }
}

#[test]
fn replica_maps_require_a_complete_stream_and_the_requested_base() {
    let delta = b"blip-map 1\nblock 128\nbase prior\nc 0 1\nz 1 1\nend\n";
    for cut in 0..delta.len() {
        assert!(
            copy_map(&delta[..cut], 256, Some("prior")).is_err(),
            "{cut}"
        );
    }
    assert!(copy_map(&delta[..], 256, None).is_err());
    assert!(copy_map(&delta[..], 256, Some("reused-name")).is_err());
    assert_eq!(
        copy_map(&delta[..], 256, Some("prior")).unwrap().0,
        Some("prior")
    );
    // A peer may fall back to a full map, but it cannot discard from a new disk.
    let full: &[u8] = b"blip-map 1\nblock 128\nbase full\nc 0 1\nend\n";
    assert_eq!(copy_map(full, 256, Some("prior")).unwrap().0, None);
    assert!(
        copy_map(
            &b"blip-map 1\nblock 128\nbase full\nz 0 1\nend\n"[..],
            256,
            None
        )
        .is_err()
    );
    for extra in [&[0, 0, 1][..], &[0; 4096]] {
        assert!(copy_map(full.chain(extra), 256, None).is_err());
    }
    // An I/O error after the terminator must not look like EOF.
    let dir = tempfile::tempdir().unwrap();
    assert!(copy_map(full.chain(File::open(dir.path()).unwrap()), 256, None).is_err());
}

#[test]
fn replica_retry_copies_every_mapped_byte_without_touching_gaps() {
    let src = tempfile::tempfile().unwrap();
    let dst = tempfile::NamedTempFile::new().unwrap();
    let path = dst.path().to_str().unwrap();
    // A run crossing the worker chunk boundary, then more runs than workers.
    let mut map = String::from("blip-map 1\nblock 128\nbase prior\nc 1 65\n");
    for i in (67..88).step_by(2) {
        map.push_str(&format!("c {i} 1\n"));
    }
    map.push_str("end\n");
    let (_, runs) = copy_map(map.as_bytes(), 88 * 128, Some("prior")).unwrap();
    let bytes = (88 * BLOCK) as usize;
    let mut expected = vec![0xff; bytes];
    dst.as_file().write_all_at(&expected, 0).unwrap();
    for (i, block) in expected.chunks_exact_mut(BLOCK as usize).enumerate() {
        if (1..66).contains(&i) || i >= 67 && i % 2 == 1 {
            block.fill(i as u8);
            src.write_all_at(block, i as u64 * BLOCK).unwrap();
        }
    }
    src.set_len(bytes as u64 - 1).unwrap();
    // The late EOF can race successful siblings. Reopen and replay the whole plan.
    let job = Job::default();
    assert!(copy_mapped(&src, path, &runs, &job).is_err());
    assert!(job.percent.load(Ordering::Relaxed) < 100);
    src.write_all_at(&expected[bytes - 1..], bytes as u64 - 1)
        .unwrap();
    let job = Job::default();
    copy_mapped(&src, path, &runs, &job).unwrap();
    assert_eq!(job.percent.load(Ordering::Relaxed), 100);
    assert!(fs::read(path).unwrap() == expected);
    assert!(copy_mapped(&src, "/dev/null", &[], &Job::default()).is_err());
}

#[test]
fn partial_discard_cannot_publish_parent_data() {
    let d = Dev {
        id: 7,
        gib: 1,
        ..Dev::default()
    };
    let map = b"blip-map 1\nblock 128\nbase parent\nz 1 3\nc 4 1\nz 5 1\nend\n";
    let (_, delta) = copy_map(&map[..], 6 * 128, Some("parent")).unwrap();
    let check = |extra: &str, count| {
        let xml = format!(
            r#"<superblock data_block_size="128"><device dev_id="7" mapped_blocks="{count}">
                <single_mapping origin_block="0"/>
                {extra}
                <single_mapping origin_block="4"/>
            </device></superblock>"#
        );
        check_discards(&xml, &d, &delta)
    };
    assert!(check("", 2).is_ok());
    assert!(check("", 3).is_err());
    for block in 1..=3 {
        assert!(check(&format!(r#"<single_mapping origin_block="{block}"/>"#), 3).is_err());
    }
    let xml = r#"<superblock data_block_size="128"><device dev_id="7" mapped_blocks="2">
            <range_mapping origin_begin="4" length="2"/>
        </device></superblock>"#;
    assert!(check_discards(xml, &d, &delta).is_err());
}

#[test]
fn copy_only_mapped_bytes_including_zeros() {
    let src = tempfile::tempfile().unwrap();
    let mut dst = tempfile::tempfile().unwrap();
    let job = Job::default();
    let n = CHUNK as usize;
    let mut expected = vec![9; n + 8192];
    src.set_len(expected.len() as u64).unwrap();
    src.write_all_at(&[5; 4096], CHUNK).unwrap();
    expected[4096..n].fill(0);
    expected[n..n + 4096].fill(5);
    // Exercise both kernel and buffered paths over a nonzero base.
    for mut buf in [vec![], vec![0]] {
        let kernel = cfg!(target_os = "linux") && buf.is_empty();
        let mut actual = vec![9; expected.len()];
        dst.write_all_at(&actual, 0).unwrap();
        copy_chunk(&src, &mut dst, 4096, n, &mut buf, &job).unwrap();
        assert_eq!(buf.is_empty(), kernel);
        dst.read_exact_at(&mut actual, 0).unwrap();
        assert!(actual == expected);
    }
}

#[test]
fn copy_stops_on_short_source_or_cancellation() {
    let src = tempfile::tempfile().unwrap();
    let mut dst = tempfile::tempfile().unwrap();
    let job = Job::default();
    src.set_len(4096).unwrap();
    let err = copy_chunk(&src, &mut dst, 0, 8192, &mut vec![], &job).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    job.cancel();
    dst.set_len(0).unwrap();
    assert!(copy_chunk(&src, &mut dst, 0, 4096, &mut vec![], &job).is_err());
    assert_eq!(dst.metadata().unwrap().len(), 0);
}

#[test]
fn maps_what_differs() {
    let delta = r#"<superblock uuid="" time="2" transaction="0" data_block_size="128" nr_data_blocks="0">
  <diff left="2" right="3">
    <same begin="0" length="3"/>
    <different begin="3" length="1"/>
    <same begin="4" length="1"/>
    <left_only begin="5" length="1"/>
    <same begin="6" length="4"/>
    <right_only begin="20" length="2"/>
  </diff>
</superblock>"#;
    let parse = |xml: &str, base| {
        let mut result = vec![];
        ranges(xml, 3, base, 22, |op, at, len| {
            result.push((op, at, len));
            Ok(())
        })
        .map(|()| result)
    };
    assert_eq!(
        parse(delta, Some(2)).unwrap(),
        [('c', 3, 1), ('z', 5, 1), ('c', 20, 2)]
    );
    assert!(parse(delta, Some(1)).is_err());
    assert!(parse(&delta.replace("right_only", "unknown"), Some(2)).is_err());
    assert!(parse(&delta.replace("</diff>", ""), Some(2)).is_err());
    let dump = r#"<superblock data_block_size="128">
  <device dev_id="3" mapped_blocks="4" transaction="0" creation_time="2" snap_time="2">
    <range_mapping origin_begin="0" data_begin="0" length="3" time="0"/>
    <single_mapping origin_block="3" data_block="10" time="1"/>
  </device></superblock>"#;
    assert_eq!(parse(dump, None).unwrap(), [('c', 0, 3), ('c', 3, 1)]);
    for (from, to) in [
        ("128", "64"),
        ("origin_block", "missing"),
        ("origin_block=\"3\"", "origin_block=\"2\""),
        ("origin_block=\"3\"", "origin_block=\"22\""),
        ("</device>", "<unknown/></device>"),
        (
            "</device>",
            "</device><device dev_id=\"3\" mapped_blocks=\"0\"/>",
        ),
        ("</superblock>", ""),
        ("</superblock>", "</superblock>error"),
        ("length=\"3\"", "length=\"3\" length=\"4\""),
    ] {
        assert!(
            parse(&dump.replace(from, to), None).is_err(),
            "{from} -> {to}"
        );
    }
    let empty =
        r#"<superblock data_block_size="128"><device dev_id="3" mapped_blocks="0"/></superblock>"#;
    assert!(parse(empty, None).unwrap().is_empty());
}

#[test]
fn lineage_uses_only_captured_identity() {
    assert_eq!(lineage("stripe:uid"), (Some("uid"), vec![]));
    assert_eq!(lineage("parent:uid"), (Some("uid"), vec![]));
    assert_eq!(
        lineage("parent:uid old base"),
        (Some("uid"), vec!["old", "base"])
    );
    assert_eq!(lineage("old base"), (None, vec!["old", "base"]));
    assert_eq!(lineage("old stripe:uid"), (None, vec!["old"]));
}
