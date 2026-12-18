use super::*;

#[test]
fn shard_mask_requires_all_mappings_of_the_expected_disk() {
    let xml = r#"<superblock data_block_size="128"><device dev_id="7" mapped_blocks="2">
        <range_mapping origin_begin="63" length="2"/>
    </device></superblock>"#;
    assert_eq!(shard_mask(xml, 7, 2).unwrap(), [1 << 63, 1]);
    assert!(shard_mask(xml, 8, 2).is_err());
    assert!(shard_mask(&xml.replace("length", "missing"), 7, 2).is_err());
    assert!(shard_mask("", 7, 2).is_err());
}

#[test]
fn origin_shard_forks_a_local_volume_after_seed_gc() {
    if !thin::tests::fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    thin.lock().unwrap();
    thin.capacity.lock().unwrap().insert("p".into(), Some(1));
    fs::write("attr", "L--w").unwrap();
    fs::write("state/snapshot-save-seed", "p 0 4 EJ 00 stripe:base").unwrap();
    fs::write("state/snapshot-base-shard", "p 1 4 EJ 00 ").unwrap();
    let seed = thin.published("snapshot-save-seed").unwrap().unwrap();
    let name = "snapshot-save-shard";
    let mut target = Dev {
        pool: "other".into(),
        id: 42,
        info: String::new(),
        ..seed.clone()
    };
    let fork = |uid, target: &Dev| fork_seed(&thin, uid, "host", &seed, target.clone());
    assert!(fork("other-uid", &target).is_err());
    target.format = Format::parse("ED"); // same raw size, different integrity mode
    assert!(fork("save", &target).is_err());
    target.format = seed.format.clone();
    target.key = "ff".into();
    assert!(fork("save", &target).is_err());
    target.key = seed.key.clone();
    assert!(!Path::new("snap").exists());

    // create_snap committed but the exported seed failed to resume. Only a
    // tracked .new exists; retry must delete it before publishing any marks.
    fs::write("fail-resume", "").unwrap();
    assert!(fork("save", &target).unwrap_err().contains("resume failed"));
    assert!(thin.checked(name).unwrap().is_none());
    assert!(!Path::new("state/snapshot-save-shard.ready").exists());
    assert_eq!(
        thin.checked("snapshot-save-shard.new").unwrap().unwrap().id,
        2
    );
    fs::remove_file("fail-resume").unwrap();
    fork("save", &target).unwrap();
    assert_eq!(thin.checked("snapshot-save-seed").unwrap(), Some(seed));
    thin.delete("snapshot-save-seed").unwrap();
    let dev = thin.published(name).unwrap().unwrap();
    let have = Parent::marks(&thin, name, &dev).unwrap();
    assert_eq!(have.len(), 5 * 256); // 4 GiB plus the integrity journal
    let parent = Parent {
        dev,
        name: name.into(),
        dm: raw(&export_id("save", "host", "shard")),
        disk: tempfile::tempfile().unwrap(),
        have,
        partial: BTreeMap::new(),
    };
    assert!(parent.full());
    parent
        .fork(&thin, "volume-v", "stripe:save".into())
        .unwrap();
    let v = crate::volume::state::capture(&thin, "volume-v")
        .unwrap()
        .unwrap();
    assert_eq!(v.info, "stripe:save");
    assert_eq!(v.pool, "p");
    assert_eq!(thin.devices("p").unwrap().len(), 3); // base, shard, Volume
    let calls = fs::read_to_string("calls").unwrap();
    let dm = raw(&export_id("save", "host", "seed"));
    assert!(
        calls
            .lines()
            .any(|line| line.starts_with(&format!("suspend {dm} ")))
    );
    assert!(
        calls
            .lines()
            .any(|line| line.starts_with(&format!("resume {dm} ")))
    );
    assert!(calls.contains("create_snap 3 0\n"));
    assert!(calls.contains("create_snap 4 3\n"));
}

#[test]
fn only_complete_chunks_in_a_valid_parent_seed_delta_skip_comparison() {
    let xml = r#"<superblock data_block_size="128"><diff left="7" right="9">
        <same begin="1" length="128"/>
        <left_only begin="129" length="1"/>
    </diff></superblock>"#;
    let shared = |xml: &str| shared_chunks(xml, 7, 9, 3, || None);
    assert_eq!(shared(xml), [false, true, false]);
    assert_eq!(shared(&xml.replacen("128", "64", 1)), [false; 3]);
    assert_eq!(shared_chunks(xml, 9, 7, 3, || None), [false; 3]);
    assert_eq!(shared(&xml.replace("129", "128")), [false; 3]);
    assert_eq!(shared(&xml.replace("</diff>", "")), [false; 3]);
}

#[test]
fn deleting_snapshot_requires_readable_clone_evidence_before_drain() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let mut s = Snapshot::default();
    s.metadata.name = "base".into();
    s.metadata.uid = "save".into();
    s.metadata.deletion_timestamp = "now".into();
    let mut v = crate::volume::Volume::default();
    v.metadata.uid = "disk".into();
    v.spec.snapshot = "base".into();
    v.status = json!({"phase":"Copying"});
    let clone = dir.path().join("volume-disk.clone");
    assert!(!s.consumed_by(&thin, &v).unwrap());
    fs::write(&clone, "p 4 1 - - stripe-save").unwrap();
    assert!(s.consumed_by(&thin, &v).unwrap());
    fs::write(&clone, "p 4 1 - - stripe-other").unwrap();
    assert!(!s.consumed_by(&thin, &v).unwrap());
    fs::write(&clone, "p 4 1").unwrap();
    assert!(
        s.consumed_by(&thin, &v)
            .unwrap_err()
            .contains("volume-disk.clone")
    );
    fs::remove_file(&clone).unwrap();
    std::os::unix::fs::symlink("missing", &clone).unwrap();
    assert!(s.consumed_by(&thin, &v).is_err());
    v.status["snapshotUID"] = "save".into();
    assert!(s.consumed_by(&thin, &v).unwrap());
}

#[test]
fn duplicate_slot_cannot_authorize_retirement_even_with_matching_acknowledgements() {
    let mut s = Snapshot::default();
    s.spec.striping = Some(Striping::default());
    s.status = json!({"striping":{"phase":"Degraded","slots":[
        {"node":"a","generation":1,"offline":true},
        {"node":"b","generation":1},
        {"node":"c","generation":1}
    ]},"hosts":{
        "b":{"phase":"Stored","shardPool":"b","shard":1},
        "c":{"phase":"Stored","shardPool":"c","shard":1}
    }});
    assert!(covered_elsewhere(&s, "a"));
    s.status["striping"]["slots"][2]["node"] = "b".into();
    assert!(!covered_elsewhere(&s, "a"));
}

#[test]
fn ready_clone_retains_its_exact_parent_only_until_deletion() {
    let mut parent = Snapshot::default();
    parent.metadata.name = "base".into();
    parent.metadata.uid = "u".into();
    let mut v = crate::volume::Volume::default();
    v.spec.snapshot = "base".into();
    v.status = json!({"phase":"Ready", "snapshotUID":"u"});
    assert!(parent.keep_parent(&v));
    parent.metadata.uid = "replacement".into();
    assert!(!parent.keep_parent(&v));
    parent.metadata.uid = "u".into();
    v.metadata.deletion_timestamp = "now".into();
    assert!(!parent.keep_parent(&v));
    v.metadata.deletion_timestamp.clear();
    parent.metadata.deletion_timestamp = "now".into();
    assert!(!parent.keep_parent(&v));
}

#[test]
fn reuse_cache_rejects_stale_or_damaged_comparisons() {
    let mut d = Dev {
        info: "stripe:old".into(),
        id: 42,
        ..Dev::default()
    };
    let runs = br#"{"full":"01"}"#;
    let mut bytes = [reuse_digest("child", &d, runs).as_ref(), runs].concat();
    let decoded = cached_runs(&bytes, "child", &d).unwrap();
    assert_eq!(decoded.full, "01");
    assert!(cached_runs(runs, "child", &d).is_none());
    assert!(cached_runs(&bytes, "other", &d).is_none());
    d.id += 1;
    assert!(cached_runs(&bytes, "child", &d).is_none());
    d.id -= 1;
    let end = bytes.len() - 3;
    bytes[end] = b'3'; // Still valid JSON, but would now reuse a changed chunk.
    assert!(cached_runs(&bytes, "child", &d).is_none());
}

#[test]
fn published_reuse_requires_the_captured_parent() {
    let mut s = Snapshot::default();
    s.spec.volume = "disk".into();
    s.metadata.uid = "child".into();
    s.status = json!({"parentUID":"base", "striping":{"reuse":{
        "uid":"base", "full":"01", "partial":"01000000feffffffffffffff"
    }}});
    assert_eq!(Reuse::published(&s).unwrap().0, "base");
    s.status["parentUID"] = "replacement".into();
    assert!(Reuse::published(&s).is_none());
    s.status["parentUID"] = Value::Null;
    assert!(Reuse::published(&s).is_none());
}

#[test]
fn fragmented_reuse_keeps_the_tail_and_intersects_local_marks() {
    let disk = tempfile::tempfile().unwrap();
    let parent = |have| Parent {
        disk: disk.try_clone().unwrap(),
        have,
        partial: BTreeMap::new(),
        dev: Dev::default(),
        name: String::new(),
        dm: String::new(),
    };
    let marks: Vec<_> = (0..65536).map(|i| (i % 2) as u8).collect();
    let proof = parent(marks.clone()).compare(&disk, vec![true; marks.len()], &Job::default());
    let bytes = serde_json::to_vec(&proof).unwrap();
    assert!(bytes.len() < 64 << 10);
    let mut local = parent(vec![1; marks.len()]);
    local.have[65533] = 0;
    serde_json::from_slice::<Reuse>(&bytes)
        .unwrap()
        .apply(&mut local)
        .unwrap();
    assert_eq!(local.have[65532..], [0, 0, 0, 1]);
    assert_eq!(local.have[..65532], marks[..65532]);
    // A late, truncated digest must invalidate the entire candidate, even
    // after decoding a usable prefix of the partial records.
    let damaged = Reuse {
        full: "01".into(),
        partial: "01000000feffffffffffffff".into(),
        hashes: "020000000100000000000000ab".into(),
    };
    assert!(parent(vec![1; 3]).reusable(damaged).is_none());
}

#[test]
fn non_owner_save_reads_only_changed_blocks_on_both_mirrors() {
    use std::os::unix::fs::MetadataExt;
    // The origin is a fourth host with a hydrated parent. Its first chunk
    // is sparse and shared, the second trimmed, the third overwritten.
    let old = tempfile::tempfile().unwrap();
    let seed = tempfile::tempfile().unwrap();
    for f in [&old, &seed] {
        f.set_len(6 * CHUNK).unwrap();
        f.write_all_at(&[7], 0).unwrap();
    }
    let dense = vec![8; CHUNK as usize];
    for f in [&old, &seed] {
        f.write_all_at(&dense, CHUNK).unwrap();
        f.write_all_at(&dense, 2 * CHUNK).unwrap();
    }
    seed.write_all_at(&vec![0; BLOCK_BYTES], CHUNK).unwrap();
    seed.write_all_at(&[10], 3 * CHUNK - 1).unwrap();
    let parent = |have| Parent {
        partial: BTreeMap::new(),
        disk: old.try_clone().unwrap(),
        have,
        dev: Dev::default(),
        name: String::new(),
        dm: String::new(),
    };
    let xml = r#"<superblock data_block_size="128"><diff left="1" right="2">
        <same begin="0" length="1"/><left_only begin="64" length="1"/>
        <same begin="65" length="126"/><different begin="191" length="1"/></diff></superblock>"#;
    let a = vec![1, u64::MAX, u64::MAX, 0, 0, 0];
    let b = vec![1, !1, u64::MAX, 0, 0, 0];
    let shared = shared_chunks(xml, 1, 2, 6, || Some((a.clone(), b.clone())));
    assert_eq!(shared, [true, false, false, true, true, true]);
    let runs = parent(vec![1; 6]).compare(&seed, shared, &Job::default());
    assert_eq!(runs.full, "39");
    let mut requests = [0; 6];
    let mut payload = 0;
    for slot in 0..3 {
        let mut local = parent(
            (0..6)
                .map(|i| u8::from(owners(i, 3).contains(&slot)))
                .collect(),
        );
        runs.apply(&mut local).unwrap();
        let (tx, rx) = Readers::new().channel();
        let raw = tempfile::tempfile().unwrap();
        raw.set_len(6 * CHUNK).unwrap();
        let dst = Cache {
            raw: raw.try_clone().unwrap(),
            marks: tempfile::tempfile().unwrap(),
            have: vec![0; 6],
            transfer: None,
        };
        let copy = Copy {
            slot: Some(slot),
            width: 3,
            source: CopySource::Seed {
                peer: tx,
                parent: Some(Box::new((local, a.clone()))),
            },
        };
        thread::scope(|scope| {
            scope.spawn(|| copy.run(dst, &Job::default()).unwrap());
            for (i, reply) in rx {
                requests[i] += 1;
                let data = stage_chunk(&seed, &b, i, Some(&reply)).unwrap();
                // Count pages actually spliced into the remote staging memfd,
                // rather than inferring wire bytes from the requested mask.
                let bytes = data.file.metadata().unwrap().blocks() as usize * 512;
                assert_eq!(bytes, if i == 2 { BLOCK_BYTES } else { 0 });
                payload += bytes;
                reply.send(Ok(data)).unwrap();
            }
        });
        let mut actual = vec![0; CHUNK as usize];
        let mut expected = vec![0; CHUNK as usize];
        for i in 0..6 {
            if owners(i, 3).contains(&slot) {
                raw.read_exact_at(&mut actual, i as u64 * CHUNK).unwrap();
                seed.read_exact_at(&mut expected, i as u64 * CHUNK).unwrap();
                assert!(actual == expected, "slot {slot} chunk {i}");
            }
        }
    }
    assert_eq!(requests, [0, 2, 2, 0, 0, 0]);
    assert_eq!(payload, 2 * BLOCK_BYTES);
}

#[test]
fn replacement_pool_cannot_validate_inherited_marks() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let dev = Dev {
        pool: "original".into(),
        gib: 1,
        format: Format::parse("EJ"),
        ..Dev::default()
    };
    let marks = vec![1; (dev.format.raw(dev.gib) / (CHUNK / 512)) as usize];
    fs::write(dir.path().join("parent.ready"), &marks).unwrap();
    let inherited = || Parent::marks(&thin, "parent", &dev);
    thin.capacity.lock().unwrap().insert(dev.pool.clone(), None);
    assert_eq!(inherited(), Some(marks));
    {
        let mut pools = thin.capacity.lock().unwrap();
        pools.remove(&dev.pool);
        pools.insert("replacement".into(), Some(100));
    }
    assert_eq!(inherited(), None);
}

#[test]
fn recapture_invalidates_the_seed_map_and_comparison_together() {
    let tmp = tempfile::tempdir().unwrap();
    let thin = Thin::open(tmp.path().into()).unwrap();
    let d = Dev {
        pool: "p".into(),
        id: 1,
        gib: 1,
        key: "-".into(),
        info: "stripe:base".into(),
        ..Dev::default()
    };
    fs::write(
        thin.dir.join("volume-v"),
        crate::volume::state::local_record("volume-v", &d),
    )
    .unwrap();
    let dir = thin.dir.join("export");
    fs::create_dir(&dir).unwrap();
    let id = export_id("child", "node", "seed");
    let map = dir.join(format!("{id}-stripe-full.v2.map"));
    let proof = dir.join(format!("{id}-reuse"));
    let unrelated = dir.join("v-stripe-full.v2.map");
    fs::write(&map, "blip-map 1\nblock 128\nbase full\nend\n").unwrap();
    fs::write(&proof, "old").unwrap();
    fs::write(&unrelated, "keep").unwrap();

    // The new capture can have writes where the old map reported holes.
    seed_origin(&thin, "v", &id).unwrap().unwrap();
    assert!(!map.exists());
    assert!(!proof.exists());
    assert!(unrelated.exists());

    // A failed unlink must block recapture. Restart with only the map left,
    // then replay once more after both files have already disappeared.
    fs::create_dir(&map).unwrap();
    assert!(seed_origin(&thin, "v", &id).is_err());
    fs::remove_dir(&map).unwrap();
    fs::write(&map, "stale").unwrap();
    let reopened = Thin::open(tmp.path().into()).unwrap();
    for _ in 0..2 {
        seed_origin(&reopened, "v", &id).unwrap().unwrap();
        assert!(!map.exists());
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
    }
}

#[test]
fn returning_peer_cannot_revive_a_cancelled_reader() {
    let inputs = |generation| Backfill {
        generation,
        slot: None,
        width: 3,
        routes: Routes::Ring(vec![None; 3]),
    };
    let job = Job::new(Kind::Backfill(Arc::new(inputs(2))));
    let mut entry = json!({"shard":1, "phase":"Pending", "reading":false});
    assert!(cancel_worker(&job, Some(&inputs(3)), false, &mut entry));
    assert!(entry.get("reading").is_none());
    entry["phase"] = "Pending".into();
    assert!(cancel_worker(&job, Some(&inputs(2)), false, &mut entry));
    assert_eq!(entry["phase"], "Stored");
}

#[test]
fn direct_reader_prevents_repair_when_completion_evidence_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let disk = dir.path().join("raw");
    fs::write(&disk, [7]).unwrap();
    let marks = dir.path().join("shard.ready");
    let open = |live, direct| reopen_cache(&thin, "shard", disk.to_str().unwrap(), 2, live, direct);
    assert!(open(false, true).is_err());
    assert!(!marks.exists());
    fs::write(&marks, [1, 0]).unwrap();
    assert!(open(false, true).is_err());
    assert!(open(true, true).is_err()); // also exporting a stored slot
    assert_eq!(open(true, false).unwrap().have, [1, 0]); // remote reads use the owners
    fs::write(&marks, [1, 1]).unwrap();
    assert!(open(false, true).is_ok());
}

#[test]
fn stripe_restart_waits_only_for_the_original_ready_pool() {
    use pool::Probe::*;
    let mut host = json!({"phase":"Hydrating", "shardPool":"old", "shard":1,
        "exports":[{"host":"peer"}], "reading":true});
    let keep = || panic!("unexpected shard withdrawal");
    assert!(!stripe_pool_ready(&mut host, true, Pending, || true, keep));
    assert_eq!(host["phase"], "Pending");
    assert_eq!(host["shardPool"], "old");
    assert!(host["shard"].is_null() && host["exports"].is_null());
    assert_eq!(host["reading"], true);
    for (ready, probe, mapped) in [
        (false, Pending, true),
        (true, Failed, true),
        (true, Verified(None), false),
    ] {
        let busy = || Err("busy".into());
        assert!(!stripe_pool_ready(&mut host, ready, probe, || mapped, busy));
        assert!(host["message"].as_str().unwrap().contains("busy"));
        assert_eq!(host["phase"], "Failed");
        assert_eq!(host["reading"], false);
    }
    let mut live = true;
    let retry = || {
        live = false;
        Ok(())
    };
    assert!(!stripe_pool_ready(&mut host, true, Failed, || true, retry));
    assert!(!live);
    assert!(stripe_pool_ready(
        &mut host,
        true,
        Verified(None),
        || true,
        keep
    ));
}
