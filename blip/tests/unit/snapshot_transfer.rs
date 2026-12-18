use super::*;
use std::os::unix::fs::PermissionsExt;

// Run in fake_dm's private process and directory. Count actual tool invocations,
// including those across a restart, rather than just comparing cache keys.
fn fixture() -> (Thin, Dev) {
    let thin = Thin::open("state".into()).unwrap();
    fs::write("root", "-").unwrap();
    for (tool, body) in [
        (
            "thin_dump",
            r#"<device dev_id="$3" mapped_blocks="2"><range_mapping origin_begin="1" length="2"/></device>"#,
        ),
        (
            "thin_delta",
            r#"<diff left="$3" right="$5"><same begin="0" length="1"/><different begin="1" length="1"/><left_only begin="3" length="1"/></diff>"#,
        ),
    ] {
        fs::write(
            tool,
            format!(
                r#"#!/bin/sh
echo {tool} >> built
if [ -f broken ]; then exec /bin/cat broken; fi
/bin/cat <<EOF
<superblock data_block_size="128">{body}</superblock>
EOF
"#
            ),
        )
        .unwrap();
        fs::set_permissions(tool, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let format = Format {
        encrypted: true,
        ..Format::default()
    };
    let d = Dev {
        pool: "p".into(),
        id: 7,
        gib: 1,
        key: crypt::key(&format),
        format,
        ..Dev::default()
    };
    for (uid, id) in [("child", 7), ("parent", 3), ("older", 2)] {
        let dev = Dev { id, ..d.clone() };
        fs::write(thin.dir.join(state(uid)), dev.record()).unwrap();
    }
    (thin, d)
}

fn reader(host: &str, name: &str, base: Option<&str>) -> ReplicaReader {
    ReplicaReader {
        host: host.into(),
        public: format!("public-{host}"),
        name: name.into(),
        base: base.map(str::to_owned),
    }
}

#[test]
fn fanout_shares_only_maps_and_last_reader_releases_them() {
    if !thin::tests::fake_dm() {
        return;
    }
    let (thin, d) = fixture();
    let dir = thin.dir.join("export");
    fs::create_dir(&dir).unwrap();
    let old = dir.join("child-a-parent.v2.map");
    let other = dir.join("other-a-parent.v2.map");
    fs::write(&old, "stale").unwrap();
    fs::write(&other, "keep").unwrap();
    let mut readers = [
        reader("a", "base", Some("parent")),
        reader("b", "alias", Some("parent")),
        reader("c", "before", Some("older")),
        reader("d", "", None),
        reader("e", "vanished", Some("gone")),
        reader("f", "unknown", None),
    ];
    let mut paths = BTreeMap::new();
    let exports = export_replicas(
        &thin,
        "child",
        &d,
        "local",
        &readers,
        |r, path| {
            assert_eq!(r.public, format!("public-{}", r.host));
            assert!(paths.insert(r.host.clone(), path.to_owned()).is_none());
            assert!(!path.to_string_lossy().contains(&d.key));
            Ok(())
        },
        |keep| {
            assert_eq!(keep, ["local", "a", "b", "c", "d", "e", "f"]);
            assert!(old.exists());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(paths.len(), readers.len());
    assert_eq!(paths["a"], paths["b"]);
    assert_ne!(paths["a"], paths["c"]);
    assert_ne!(paths["a"], paths["d"]);
    assert_eq!(paths["d"], paths["e"]);
    assert_eq!(paths["d"], paths["f"]);
    assert!(!old.exists());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
    let source = json!({"exports": exports});
    for r in &readers {
        assert!(exported_to(&source, &r.host, &json!(r.name)));
    }
    assert!(!exported_to(&source, "b", &json!("base")));
    let parse = |h: &str, base| copy_map(File::open(&paths[h]).unwrap(), 4 * 128, base);
    assert_eq!(
        parse("a", Some("parent")).unwrap(),
        (
            Some("parent"),
            vec![('c', BLOCK, BLOCK), ('z', BLOCK * 3, BLOCK)]
        )
    );
    assert!(parse("c", Some("parent")).is_err());
    assert_eq!(
        parse("e", Some("gone")).unwrap(),
        (None, vec![('c', BLOCK, BLOCK * 2)])
    );

    // A key rotation needs new authorization, not a new description. A failed
    // unexport may leave an old reader on any of the three files.
    let thin = Thin::open(thin.dir.clone()).unwrap();
    readers[1].public = "rotated".into();
    let pass = |release| {
        export_replicas(
            &thin,
            "child",
            &d,
            "local",
            &readers[1..2],
            |r, file| {
                assert_eq!(r.public, "rotated");
                assert_eq!(file, paths["a"]);
                Ok(())
            },
            |keep| {
                assert_eq!(keep, ["local", "b"]);
                release
            },
        )
    };
    assert!(pass(Err("busy".into())).is_err());
    assert!(paths.values().all(|p| p.exists()));
    assert_eq!(pass(Ok(())).unwrap(), json!([{"host":"b", "base":"alias"}]));
    assert!(paths["a"].exists());
    assert!(!paths["c"].exists() && !paths["d"].exists());
    assert_eq!(
        fs::read_to_string("built").unwrap(),
        "thin_delta\nthin_delta\nthin_dump\n"
    );
    assert!(
        export_replicas(
            &thin,
            "child",
            &d,
            "local",
            &[],
            |_, _| unreachable!(),
            |keep| {
                assert_eq!(keep, ["local"]);
                Ok(())
            }
        )
        .unwrap()
        .is_null()
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert!(other.exists());
}

#[test]
fn revalidate_before_cache_lookup_even_when_thin_ids_are_recycled() {
    if !thin::tests::fake_dm() {
        return;
    }
    let (thin, d) = fixture();
    let file = |base| transfer_map(&thin, "child", &d, base, MapScope::Replica).unwrap();
    let parent = thin.dir.join(state("parent"));
    let b = thin.checked(&state("parent")).unwrap().unwrap();
    let original = file(Some("parent"));
    let full = file(None);
    // A stranded prefix or oversized namespace cannot satisfy a cache hit.
    for len in [17, MAX_REPLICA_MAP + 4096] {
        File::options()
            .write(true)
            .open(&full)
            .unwrap()
            .set_len(len)
            .unwrap();
        assert_eq!(fs::metadata(file(None)).unwrap().len(), 4096);
    }
    fs::rename(&parent, thin.dir.join(state("replacement"))).unwrap();
    assert_eq!(file(Some("parent")), full);
    let replacement = file(Some("replacement"));
    assert_ne!(replacement, original);
    assert!(copy_map(File::open(replacement).unwrap(), 4 * 128, Some("parent")).is_err());
    for changed in [
        Dev {
            pool: "elsewhere".into(),
            ..b.clone()
        },
        Dev {
            id: d.id,
            ..b.clone()
        },
        Dev {
            gib: 2,
            ..b.clone()
        },
        Dev {
            key: crypt::key(&d.format),
            ..b.clone()
        },
        Dev {
            format: Format::default(),
            ..b.clone()
        },
    ] {
        fs::write(&parent, changed.record()).unwrap();
        assert_eq!(file(Some("parent")), full);
    }
    fs::write(&parent, "p 3 1 -").unwrap();
    assert_eq!(file(Some("parent")), full);
    fs::write(parent, b.record()).unwrap();
    let refreshed = file(Some("parent"));
    assert_ne!(refreshed, original);
    assert_ne!(refreshed, full);
    let child = thin.dir.join(state("child"));
    fs::rename(&child, thin.dir.join("previous")).unwrap();
    fs::write(child, d.record()).unwrap();
    assert_ne!(file(Some("parent")), refreshed);
    assert_ne!(file(None), full);
    assert_eq!(fs::read_to_string("built").unwrap().lines().count(), 8);
}

#[test]
fn failed_translation_never_replaces_or_acknowledges_a_live_map() {
    if !thin::tests::fake_dm() {
        return;
    }
    let (thin, d) = fixture();
    let live = transfer_map(&thin, "child", &d, None, MapScope::Replica).unwrap();
    let readers = [reader("peer", "base", Some("parent"))];
    let prefix = br#"<superblock data_block_size="128"><diff left="3" right="7"><left_only begin="0" length="1"/></diff>"#;
    for tail in [b"".as_slice(), b"</superblock>junk", b"</superblock>\xff"] {
        fs::write("broken", [prefix.as_slice(), tail].concat()).unwrap();
        let result = export_replicas(
            &thin,
            "child",
            &d,
            "local",
            &readers,
            |_, _| panic!("invalid map exported"),
            |_| panic!("live namespace removed"),
        );
        assert!(result.is_err());
        assert_eq!(fs::read_to_string("root").unwrap().trim(), "-");
        assert!(live.exists());
        assert_eq!(fs::read_dir(thin.dir.join("export")).unwrap().count(), 1);
    }
    fs::remove_file("broken").unwrap();
    assert!(
        export_replicas(
            &thin,
            "child",
            &d,
            "local",
            &readers,
            |_, _| Err("authorization".into()),
            |_| unreachable!()
        )
        .is_err()
    );
    assert!(live.exists());
    let ack = export_replicas(
        &thin,
        "child",
        &d,
        "local",
        &readers,
        |_, _| Ok(()),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(ack, json!([{"host":"peer","base":"base"}]));
    assert!(!live.exists());
}
