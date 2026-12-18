use super::*;

impl Thin {
    fn reserve(&self, name: &str, d: &Dev) -> Result<u32, String> {
        self.reserve_with(name, d, Dev::record)
    }
}

pub(crate) fn fake_dm() -> bool {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    // Isolate PATH and the fake kernel state from parallel tests.
    if std::env::var_os("BLIP_FAKE_DM").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let dm = dir.path().join("dmsetup");
        fs::write(
            &dm,
            r#"#!/bin/sh
echo "$*" >> calls
case "$*" in
    status*) echo "0 128 thin-pool 0 1/10 2/20 $(/bin/cat root) rw";;
    *release_metadata_snap) [ "$(/bin/cat root)" != - ] || exit 1; echo - > root;;
    *reserve_metadata_snap) [ "$(/bin/cat root)" = - ] || exit 1; echo 42 > root;;
    info*) for dm in "$@"; do :; done; if [ -e "$dm.attr" ]; then /bin/cat "$dm.attr"; else /bin/cat attr; fi;;
    create\ blip-recovered-*) /bin/cat >> calls;;
    create\ blip-stripe-*-seed-raw\ --table\ *) :;;
    create\ packed\ --table\ *)
        [ /proc/self/fd/0 -ef state ] && [ ! -e packed ] || exit 1
        echo "$4" > packed;;
    table\ packed) if [ -e wrong ]; then echo stale; else /bin/cat packed; fi;;
    remove\ --retry\ packed) [ /proc/self/fd/0 -ef state ] || exit 1; /bin/rm packed;;
    message\ blip-p\ 0\ delete\ 0) :;;
    message\ blip-p\ 0\ delete\ 2) :;;
    message\ blip-p\ 0\ create_thin\ 2) echo created > created; kill -KILL $$;;
    message\ blip-busy\ 0\ create_thin\ 0)
        [ /proc/self/fd/0 -ef state ] || exit 1
        echo stalled > stalled
        i=0
        while [ ! -e release ]; do
            [ "$i" -lt 500 ] || exit 1
            /bin/sleep 0.01
            i=$((i+1))
        done;;
    message\ blip-busy\ 0\ create_thin\ 1) :;;
    create\ blip-independent\ --table*) [ /proc/self/fd/0 -ef state ] || exit 1;;
    suspend*) [ /proc/self/fd/0 -ef state ] || exit 1; [ "$(/bin/cat attr)" = L--w ] || exit 1
        [ "$3" = -v ] || exit 1
        echo L-sw > attr; if [ -e reported ]; then /bin/cat reported; else echo L-sw; fi;;
    *create_snap*) [ "$(/bin/cat attr)" = L-sw ] || exit 1; echo created > snap;;
    resume*) [ ! -f snap ] || [ ! -f fail-resume ] || { echo 'resume failed' >&2; exit 1; };
        [ "$3" = -v ] || exit 1
        if [ -e "$2.attr" ]; then echo L--w > "$2.attr"; else echo L--w > attr; fi; echo L--w;;
    *) exit 1;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&dm, fs::Permissions::from_mode(0o755)).unwrap();
        let current = std::thread::current();
        let test = current.name().expect("libtest thread");
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .current_dir(dir.path())
            .env("PATH", dir.path())
            .env("BLIP_FAKE_DM", "1")
            .status()
            .unwrap();
        assert!(status.success());
        // --exact also succeeds when a filter matches zero tests.
        assert!(dir.path().join("entered").exists(), "did not run {test}");
        return false;
    }
    fs::write("entered", []).unwrap();
    true
}

#[test]
fn staging_discards_pack_only_selected_extents_and_clean_up_under_lock() {
    use std::os::unix::fs::PermissionsExt;
    if !fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    thin.lock().unwrap();
    fs::write(
        "blkdiscard",
        r#"#!/bin/sh
[ /proc/self/fd/0 -ef state ] || exit 1
echo "$*" >> discarded
if [ "$1" = /dev/mapper/packed ]; then
    /bin/cat packed >> batches
    echo end >> batches
fi
[ ! -e fail-discard ]
"#,
    )
    .unwrap();
    fs::set_permissions("blkdiscard", fs::Permissions::from_mode(0o755)).unwrap();
    thin.discard_ranges("disk", std::iter::empty(), || false)
        .unwrap();
    let single = || std::iter::once((1 << 33, 65536));
    assert!(thin.discard_ranges("disk", single(), || true).is_err());
    thin.discard_ranges("disk", single(), || false).unwrap();
    assert!(!Path::new("calls").exists());
    assert_eq!(
        fs::read_to_string("discarded").unwrap(),
        "-o 8589934592 -l 65536 /dev/mapper/disk\n"
    );

    let runs = || crate::stripe::chunk_ranges(2051, |i| i % 2 == 0);
    let packed = || thin.discard_many("packed", "253:1", runs(), || false);
    fs::write("wrong", "").unwrap();
    assert!(packed().unwrap_err().contains("unexpected staging table"));
    assert!(!Path::new("packed").exists() && !Path::new("batches").exists());
    fs::remove_file("wrong").unwrap();
    fs::write("fail-discard", "").unwrap();
    assert!(packed().unwrap_err().contains("blkdiscard"));
    assert!(!Path::new("packed").exists());
    fs::remove_file("fail-discard").unwrap();
    fs::remove_file("batches").unwrap();
    // Stop between batches. A retry starts again at the first absolute offset.
    assert_eq!(
        thin.discard_many("packed", "253:1", runs(), || Path::new("batches").exists())
            .unwrap_err(),
        "stopped"
    );
    assert!(!Path::new("packed").exists());
    packed().unwrap();
    let batches = fs::read_to_string("batches").unwrap();
    let tables: Vec<_> = batches.split_terminator("end\n").map(str::trim).collect();
    assert_eq!(tables.len(), 3);
    assert_eq!(tables[0], tables[1]);
    assert_eq!(tables[1].lines().count(), 1024);
    assert_eq!(
        tables[2],
        "0 8192 linear 253:1 16777216\n8192 8192 linear 253:1 16793600"
    );
    assert!(!Path::new("packed").exists());
}

#[test]
fn pool_churn_preserves_live_locks() {
    let live = dm_lock("live-pool");
    let retired = dm_lock("retired-pool");
    drop(retired);
    let _new = dm_lock("new-pool");
    assert!(!DM.lock().unwrap().contains_key("retired-pool"));
    assert!(Arc::ptr_eq(&live, &dm_lock("live-pool")));
}

#[test]
fn stalled_create_pins_only_its_record() {
    if !fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    thin.lock().unwrap();
    let d = Dev::parse("busy 0 1 - - ").unwrap();
    std::thread::scope(|s| {
        let stalled = s.spawn(|| thin.create("volume-a.new", &d, None));
        let start = std::time::Instant::now();
        while !Path::new("stalled").exists() {
            assert!(start.elapsed().as_secs() < 5);
            std::thread::yield_now();
        }
        // Teardown sees the reservation; the record stays locked until
        // create_thin completes, even while another disk becomes usable.
        let pool = dm_lock("busy");
        let guard = pool.try_lock().unwrap();
        assert_eq!(thin.devices("busy").unwrap(), ["volume-a.new"]);
        assert!(record_lock("volume-a.new").try_lock().is_err());
        drop(guard);
        thin.create("volume-b.clone", &d, None).unwrap();
        thin.activate("blip-independent", "volume-b.clone").unwrap();
        assert!(!stalled.is_finished());
        fs::write("release", "").unwrap();
        stalled.join().unwrap().unwrap();
    });
}

#[test]
fn recycled_origin() {
    if !fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    fs::write("state/origin", "p 1 1 - - origin").unwrap();
    let d = thin.checked("origin").unwrap().unwrap();
    let lock = record_lock("origin");
    std::thread::scope(|s| {
        let guard = lock.lock().unwrap();
        let refs = Arc::strong_count(&lock);
        let snap = s.spawn(|| thin.create("volume-v.new", &d, Some("origin")));
        let delete = s.spawn(|| thin.delete("origin"));
        let activate = s.spawn(|| thin.activate("raw", "origin"));
        // All three read the old record before waiting for the origin.
        let start = std::time::Instant::now();
        while Arc::strong_count(&lock) < refs + 3 {
            assert!(start.elapsed().as_secs() < 5);
            std::thread::yield_now();
        }
        // The child is reserved and pinned even while its origin is busy.
        assert!(thin.checked("volume-v.new").unwrap().is_some());
        assert!(record_lock("volume-v.new").try_lock().is_err());
        fs::rename("state/origin", "state/other").unwrap();
        fs::write("state/origin", "p 2 1 - - replacement").unwrap();
        drop(guard);
        assert!(snap.join().unwrap().unwrap_err().contains("changed"));
        assert!(delete.join().unwrap().unwrap_err().contains("changed"));
        assert!(activate.join().unwrap().unwrap_err().contains("changed"));
    });
    assert_eq!(thin.checked("origin").unwrap().unwrap().id, 2);
    assert!(thin.checked("volume-v.new").unwrap().is_none());
    fs::write("state/broken", "p 1 1 - -").unwrap();
    assert!(thin.delete("broken").is_err());
    assert!(thin.create("new", &d, Some("broken")).is_err());
    assert!(!Path::new("calls").exists());
}

#[test]
fn restart_before_teardown() {
    if !fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    thin.lock().unwrap();
    let d = Dev::parse("p 1 1 EJ 00 ").unwrap();
    fs::write(
        "state/volume-v",
        crate::volume::state::local_record("volume-v", &d),
    )
    .unwrap();
    fs::write("state/snapshot-s-shard", "p 2 1 - - ").unwrap();
    fs::write("state/snapshot-old", "p 3 1 - - ").unwrap();
    fs::write("state/snapshot-pending", "p 4 1 - - ").unwrap();
    fs::write("state/snapshot-s-seed", "p 5 1 - - ").unwrap();
    let seed = format!("blip-{}-raw", crate::stripe::export_id("s", "node", "seed"));
    let shard = format!(
        "blip-{}-raw",
        crate::stripe::export_id("s", "node", "shard")
    );
    let listing = format!(
        "blip-v L-sw\nblip-v-int L-sw\nblip-v-raw L--w\n{shard} L-sw\n{seed} L-sw\nblip-old L-sw\nblip-pending LIsw\nblip-other L-sw"
    );
    for line in listing.lines() {
        let (dm, attr) = line.split_once(' ').unwrap();
        fs::write(format!("{dm}.attr"), attr).unwrap();
    }
    thin.recover_list("node", &listing, |d, dm| {
        match d.id {
            1 => assert_eq!(dm, "blip-v-raw"),
            2 => assert_eq!(dm, shard),
            3 => return Err("recycled mapping".into()),
            5 => assert_eq!(dm, seed),
            _ => panic!("unexpected device {dm}"),
        }
        Ok(())
    })
    .unwrap();
    let calls = fs::read_to_string("calls").unwrap();
    let resumed: Vec<_> = calls
        .lines()
        .filter_map(|l| l.strip_prefix("resume ")?.split_whitespace().next())
        .collect();
    assert_eq!(resumed.len(), 4);
    assert!(resumed.contains(&shard.as_str()));
    assert!(resumed.contains(&seed.as_str()));
    assert!(
        resumed
            .windows(2)
            .any(|pair| pair == ["blip-v-int", "blip-v"])
    );
}

#[test]
fn sparse_export_requires_complete_dump() {
    use std::os::unix::fs::PermissionsExt;
    if !fake_dm() {
        return;
    }
    let thin = Thin::open("state".into()).unwrap();
    let d = Dev {
        pool: "p".into(),
        id: 7,
        gib: 1,
        ..Dev::default()
    };
    fs::write("root", "-").unwrap();
    fs::create_dir("state/export").unwrap();
    fs::write(
        "state/export/s-stripe-full.map",
        "blip-map 1\nblock 128\nbase full\nend\n",
    )
    .unwrap();
    let export = || crate::snapshot::map(&thin, "s", &d, "stripe", None);
    let xml = r#"<superblock data_block_size="128"><device dev_id="7" mapped_blocks="2">
            <range_mapping origin_begin="63" length="2"/></device></superblock>"#;
    fs::write("thin_dump", "#!/bin/sh\n/bin/cat dump\nexit 1\n").unwrap();
    fs::set_permissions("thin_dump", fs::Permissions::from_mode(0o755)).unwrap();
    fs::write("dump", xml).unwrap();
    assert!(export().is_err());
    fs::write("thin_dump", "#!/bin/sh\n/bin/cat dump\n").unwrap();
    // Force the translated prefix out of the write buffer before losing EOF.
    let mut truncated = String::from(
        r#"<superblock data_block_size="128"><device dev_id="7" mapped_blocks="8192">"#,
    );
    for at in (0..16384).step_by(2) {
        truncated.push_str(&format!(r#"<single_mapping origin_block="{at}"/>"#));
    }
    truncated.push_str("</device>");
    for invalid in [
        xml.replace("length=\"2\"", "length=\"1\""),
        xml.replace("</superblock>", ""),
        xml.replace("dev_id=\"7\"", "dev_id=\"8\""),
        truncated,
    ] {
        fs::write("dump", invalid).unwrap();
        assert!(export().is_err());
        assert_eq!(fs::read_dir("state/export").unwrap().count(), 1);
        assert_eq!(fs::read_to_string("root").unwrap().trim(), "-");
    }
    fs::write("dump", xml).unwrap();
    let bytes = fs::read(export().unwrap()).unwrap();
    assert_eq!(bytes.len(), 4096);
    let expected = b"blip-map 1\nblock 128\nbase full\nc 63 2\nend\n";
    assert!(bytes.starts_with(expected));
    assert!(bytes[expected.len()..].iter().all(|&b| b == 0));
}

#[test]
fn snapshot_recovery() {
    if !fake_dm() {
        return;
    }

    let thin = Thin::open("state".into()).unwrap();
    fs::write("state/origin", "p 1 1 - - origin").unwrap();
    let d = thin.checked("origin").unwrap().unwrap();
    // A prior reservation must be released before reserving, and a missing
    // thin_dump must still release the new reservation.
    fs::write("root", "17").unwrap();
    let err = crate::snapshot::metadata_xml(&d, None).unwrap_err();
    assert!(err.contains("thin_dump"), "{err}");
    assert_eq!(fs::read_to_string("root").unwrap().trim(), "-");
    assert_eq!(crate::pool::reconcile_metadata("blip-p").unwrap(), 18);

    fs::write("attr", "LIsw").unwrap();
    assert!(resume(&thin.directory, "raw").is_err());
    assert_eq!(fs::read_to_string("attr").unwrap(), "LIsw");
    // Even a successful suspend helper must report a suspended, live-only
    // table. On an ambiguous result, recheck and unwind without snapshotting.
    fs::write("attr", "L--w").unwrap();
    fs::write("reported", "LIsw").unwrap();
    assert!(
        thin.create_from("new", &d, Some("origin"), Some("raw"))
            .is_err()
    );
    assert!(!Path::new("snap").exists());
    assert!(thin.checked("new").unwrap().is_none());
    assert_eq!(fs::read_to_string("attr").unwrap().trim(), "L--w");
    fs::remove_file("reported").unwrap();
    fs::write("attr", "L-sw").unwrap();
    fs::write("fail-resume", "").unwrap();
    let err = thin
        .create_from("new", &d, Some("origin"), Some("raw"))
        .unwrap_err();
    assert!(err.contains("resume failed"), "{err}");
    assert!(thin.checked("new").unwrap().is_some());
}

#[test]
fn surviving_raw_mapping_must_match_marked_device() {
    let d = Dev::parse("p 7 1 - - ").unwrap();
    let check = |table| d.check_table("raw", table, "253:2");
    check("0 2097152 thin 253:2 7").unwrap();
    for table in [
        "0 2097152 thin 253:3 7",
        "0 2097152 thin 253:2 8",
        "0 4194304 thin 253:2 7",
        "0 2097152 thin 253:2 7 253:4",
        "0 2097152 thin 253:2 7\n2097152 128 zero",
    ] {
        assert!(check(table).is_err());
    }
}

#[test]
fn verbose_table_requires_matching_identity_and_unambiguous_state() {
    let d = Dev::parse("p 7 1 - - ").unwrap();
    let check = |report| d.check_report("raw", report, "253:2");
    assert!(!check("0 2097152 thin 253:2 7\nL--w").unwrap());
    assert!(check("0 2097152 thin 253:2 7\nL-sr").unwrap());
    for report in [
        "0 2097152 thin 253:2 7",
        "0 2097152 thin 253:2 7\nLIsw",
        "0 2097152 thin 253:2 7\nL--w\nL--w",
        "0 2097152 thin 253:2 8\nL-sw",
        "0 2097152 thin 253:2 7\n2097152 128 zero\nL--w",
    ] {
        assert!(check(report).is_err());
    }
}

#[test]
fn reads_state() {
    let dir = std::env::temp_dir().join(format!("blip-thin-{}", std::process::id()));
    let thin = Thin::open(dir.clone()).unwrap();
    fs::write(dir.join("image-a"), "p 3 2 EJ 00ff sha256:x docker.io/b:1").unwrap();
    fs::write(dir.join("image-b"), "q 0 1 - - sha256:y docker.io/c:1").unwrap();
    let d = Dev {
        pool: "p".into(),
        id: 3,
        gib: 2,
        format: Format {
            encrypted: true,
            integrity: "Journal".into(),
        },
        key: "00ff".into(),
        info: "sha256:x docker.io/b:1".into(),
    };
    assert_eq!(thin.checked("image-a").unwrap(), Some(d.clone()));
    assert_eq!(
        thin.checked("image-b").unwrap().unwrap().format,
        Format::default()
    );
    assert_eq!(thin.checked("volume-b").unwrap(), None);
    assert_eq!(thin.devices("p").unwrap(), ["image-a"]);
    let stack: Vec<String> = d
        .stack("blip-v", "blip-v")
        .into_iter()
        .map(|s| s.0)
        .collect();
    assert_eq!(stack, ["blip-v-raw", "blip-v-int", "blip-v"]);
    assert_eq!(d.table(), "0 6291456 thin /dev/mapper/blip-p 3");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_missing_records_are_absent_and_publication_never_replaces() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let file = dir.path().join("staged");
    for invalid in ["p 3 1 - -", "p 3 1 EE key ", "p 3 0 - - ", "p 03 1 - - "] {
        fs::write(&file, invalid).unwrap();
        assert!(thin.checked("staged").is_err());
        assert!(thin.published("staged").is_err());
    }
    fs::write(file, "p 3 1 - - ").unwrap();
    let dst = dir.path().join("volume-old");
    std::os::unix::fs::symlink("missing", &dst).unwrap();
    assert!(thin.checked("volume-old").is_err());
    assert!(thin.rename("staged", "volume-old").is_err());
    assert!(dst.is_symlink());
    fs::remove_file(dst).unwrap();
    assert_eq!(thin.checked("volume-old").unwrap(), None);
    thin.rename("staged", "volume-old").unwrap();
    assert_eq!(thin.published("volume-old").unwrap().unwrap().id, 3);
}

#[test]
fn damaged_state_blocks_reuse_and_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    fs::write(dir.path().join("snapshot-a-shard.ready"), [0xff]).unwrap();
    fs::write(dir.path().join("volume-old.clone"), "p 0").unwrap();
    assert!(thin.devices("p").is_err());
    let d = Dev {
        pool: "p".into(),
        gib: 1,
        key: "-".into(),
        ..Dev::default()
    };
    assert!(thin.reserve("volume-new", &d).is_err());
    fs::write(dir.path().join("volume-old.clone"), "p 0 1 - - origin").unwrap();
    assert_eq!(thin.reserve("volume-new", &d).unwrap(), 1);
    assert!(thin.rename("volume-new", "volume-old.clone").is_err());
    assert_eq!(thin.checked("volume-old.clone").unwrap().unwrap().id, 0);
    assert_eq!(thin.checked("volume-new").unwrap().unwrap().id, 1);
}

#[test]
fn locked_reservations_survive_publication_and_restart() {
    // Another test's fork can hold a copy of the flock until exec. Test
    // the close/reopen boundary in a process with no concurrent forks.
    if !fake_dm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        let thin = Thin::open(dir.path().into()).unwrap();
        thin.lock().unwrap();
        thin
    };
    let thin = open();
    let d = Dev::parse("p 0 1 - - ").unwrap();
    assert_eq!(thin.reserve("volume-a.new", &d).unwrap(), 0);
    thin.rename("volume-a.new", "volume-a").unwrap();
    assert_eq!(thin.reserve("volume-b.new", &d).unwrap(), 1);
    // Failed creation removes its record, but doesn't rewind the allocator.
    fs::remove_file(dir.path().join("volume-b.new")).unwrap();
    assert_eq!(thin.reserve("volume-c.clone", &d).unwrap(), 2);
    drop(thin);

    let thin = open();
    let pending = dir.path().join("volume-d.new");
    fs::write(&pending, "p 3").unwrap();
    assert!(thin.reserve("volume-e.new", &d).is_err());
    fs::write(&pending, "p 3 1 - - ").unwrap();
    assert_eq!(thin.reserve("volume-e.new", &d).unwrap(), 4);
    drop(thin);

    // At the dm-thin limit, reuse a hole only after a complete scan.
    fs::write(dir.path().join("snapshot-last"), "p 16777215 1 - - ").unwrap();
    let thin = open();
    assert_eq!(thin.reserve("volume-f.new", &d).unwrap(), 1);
    assert_eq!(thin.reserve("volume-g.new", &d).unwrap(), 5);
}

#[test]
fn interrupted_create_and_unavailable_delete_pin_id() {
    if !fake_dm() {
        return;
    }
    let open = || {
        let thin = Thin::open("state".into()).unwrap();
        thin.lock().unwrap();
        thin
    };
    let thin = open();
    fs::write("state/image-old", "p 1 1 - - old").unwrap();
    let d = Dev::parse("p 0 1 - - ").unwrap();
    assert!(crate::volume::state::create_local(&thin, "volume-a", &d, None, None).is_err());
    assert!(Path::new("created").exists());
    assert!(thin.delete("image-old").is_err());
    drop(thin);
    let thin = open();
    assert_eq!(thin.checked("image-old").unwrap().unwrap().id, 1);
    assert_eq!(
        crate::volume::state::capture(&thin, "volume-a").unwrap(),
        None
    );
    assert_eq!(thin.checked("volume-a.new").unwrap().unwrap().id, 2);
    assert_eq!(thin.reserve("volume-b.new", &d).unwrap(), 3);
    thin.delete("volume-a.new").unwrap();
    assert!(thin.checked("volume-a.new").unwrap().is_none());
}

#[test]
fn failed_directory_sync_never_reaches_create() {
    if !fake_dm() {
        return;
    }
    let mut thin = Thin::open("state".into()).unwrap();
    thin.lock().unwrap();
    let directory = std::mem::replace(&mut thin.directory, File::open("/dev/null").unwrap());
    let d = Dev::parse("p 0 1 - - ").unwrap();
    assert!(thin.create("volume-a.new", &d, None).is_err());
    assert!(!Path::new("calls").exists());
    assert!(thin.checked("volume-a.new").unwrap().is_none());
    thin.directory = directory;
    assert_eq!(thin.reserve("volume-a.new", &d).unwrap(), 1);
}

#[test]
fn wrapped_cursor_skips_old_devices_until_next_pass() {
    // Keep the lock close/reopen isolated from other tests' fork/exec.
    if !fake_dm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    thin.lock().unwrap();
    let d = Dev::parse("p 0 1 - - ").unwrap();
    fs::write(dir.path().join("image-base"), "p 1 1 - - base").unwrap();
    fs::write(dir.path().join("snapshot-last"), "p 16777214 1 - - ").unwrap();
    assert_eq!(thin.reserve("volume-live", &d).unwrap(), LIMIT - 1);
    assert_eq!(thin.reserve("volume-temp.new", &d).unwrap(), 0);
    fs::remove_file(dir.path().join("volume-temp.new")).unwrap();
    // A scan on every allocation would keep returning zero.
    assert_eq!(thin.reserve("volume-temp.new", &d).unwrap(), 2);
    thin.rename("volume-temp.new", "volume-temp").unwrap();
    assert_eq!(thin.reserve("volume-next.new", &d).unwrap(), 3);
    drop(thin);
    let thin = Thin::open(dir.path().into()).unwrap();
    thin.lock().unwrap();
    assert_eq!(thin.reserve("volume-restart.new", &d).unwrap(), 0);
    assert_eq!(thin.reserve("volume-another.new", &d).unwrap(), 4);
}

#[test]
fn concurrent_reservations_are_distinct() {
    use std::collections::HashSet;
    use std::thread;
    let dir = std::env::temp_dir().join(format!("blip-thin-reserve-{}", std::process::id()));
    let thin = Arc::new(Thin::open(dir.clone()).unwrap());
    thin.lock().unwrap();
    let d = Dev {
        pool: "p".into(),
        gib: 1,
        key: "-".into(),
        ..Dev::default()
    };
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let (thin, d) = (thin.clone(), d.clone());
            thread::spawn(move || thin.reserve(&format!("volume-{i}"), &d).unwrap())
        })
        .collect();
    let ids: HashSet<u32> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(ids.len(), 8);
    assert_eq!(thin.devices("p").unwrap().len(), 8);
    fs::remove_dir_all(dir).unwrap();
}
