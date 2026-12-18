use super::*;

#[test]
fn source_changes_wake_only_current_and_released_sources() {
    let mut previous = HashMap::new();
    let mut events = vec![];
    let mut change = |ns: &str, source| {
        wake_sources(&mut previous, &(ns.into(), "disk".into()), source, |key| {
            events.push(key.clone())
        });
    };
    change("a", "first");
    change("b", "other");
    change("a", "first");
    change("a", "second");
    change("a", "");
    change("a", "");
    change("b", "");
    assert!(previous.is_empty());
    assert_eq!(
        events,
        [
            ("a", "first"),
            ("b", "other"),
            ("a", "first"),
            ("a", "first"),
            ("a", "second"),
            ("a", "second"),
            ("b", "other")
        ]
        .map(|(ns, name)| (ns.into(), name.into()))
    );
}

#[test]
fn published_snapshot_tracks_bases_in_its_namespace_instead_of_volume() {
    let mut s = snapshot::Snapshot::default();
    s.metadata.namespace = "a".into();
    s.spec.volume = "disk".into();
    assert_eq!(capture(&s), "disk");
    s.status = serde_json::json!({"origin":"host", "ancestors":["parent","base"]});
    assert_eq!(capture(&s), "");
    assert!(uses_base(&s, &("a".into(), "base".into())));
    assert!(!uses_base(&s, &("b".into(), "base".into())));
    assert!(!uses_base(&s, &("a".into(), "other".into())));
}

#[test]
fn hashes_are_stable() {
    assert_eq!(fnv1a(*b"123456789"), 0x06d5_5739_23c6_cdfc);
    assert_eq!(hex(&[0, 15, 171, 255]), "000fabff");
}

#[test]
fn decodes_canonical_base64() {
    for b in [
        b"".to_vec(),
        b"f".to_vec(),
        b"fo".to_vec(),
        b"foobar".to_vec(),
    ] {
        assert_eq!(unbase64(&base64(&b)).as_deref(), Some(b.as_slice()));
    }
    assert_eq!(base64(&[251, 255]), "+/8=");
    for bad in [
        "Zg", "Zg===", "Zg==\n", "Zg==Zg==", "====", "A===", "Zh==", "Zm9=", "-_8=",
    ] {
        assert!(unbase64(bad).is_none(), "{bad:?}");
    }
}
