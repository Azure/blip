use super::*;

#[test]
fn layers_by_format() {
    let f = |e, i: &str| Format {
        encrypted: e,
        integrity: i.into(),
    };
    let key = "a".repeat(128) + &"b".repeat(64);
    let tables = |f: &Format| -> Vec<String> {
        let l = layers(f, &key, 1, "/dev/r", "i", "t");
        l.into_iter().map(|(n, t)| format!("{n}: {t}")).collect()
    };
    assert!(tables(&f(false, "")).is_empty());
    let a = "a".repeat(128);
    assert_eq!(
        tables(&f(true, "")),
        [format!(
            "t: 0 2097152 crypt aes-xts-plain64 {a} 0 /dev/r 0 1 sector_size:4096"
        )]
    );
    let b = "b".repeat(64);
    assert_eq!(
        tables(&f(false, "Journal")),
        [
            format!(
                "i: 0 2097152 integrity /dev/r 0 32 J 2 block_size:4096 internal_hash:hmac(sha256):{b}"
            ),
            "t: 0 2097152 linear /dev/mapper/i 0".into(),
        ]
    );
    assert_eq!(
        tables(&f(true, "Direct")),
        [
            "i: 0 2097152 integrity /dev/r 0 48 D 1 block_size:4096".into(),
            format!(
                "t: 0 2097152 crypt capi:authenc(hmac(sha256),xts(aes))-random {key} 0 /dev/mapper/i 0 2 integrity:48:aead sector_size:4096"
            ),
        ]
    );
    for g in [
        f(false, ""),
        f(true, ""),
        f(false, "Direct"),
        f(true, "Journal"),
    ] {
        assert_eq!(Format::parse(&g.token()), g);
    }
    assert_eq!(f(true, "Journal").raw(32), 34 << 21);
    let limit = i64::MAX as u64 >> 30;
    assert!(f(false, "").check_size(limit).is_ok());
    assert!(f(true, "Journal").check_size(limit).is_err());
    assert!(f(true, "Journal").check_size(u64::MAX).is_err());
    assert!(f(false, "").check_size((1 << 43) + 1).is_err());
    assert!(f(false, "Sometimes").check().is_err());
}

#[test]
fn seals_keys_to_hosts() {
    let dir = std::env::temp_dir().join(format!("blip-crypt-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let public = storage(&dir).unwrap();
    assert_eq!(storage(&dir).unwrap(), public);
    let k = key(&Format {
        encrypted: true,
        ..Format::default()
    });
    let hosts = [("a".to_string(), public)];
    let sealed = keys(&k, &hosts, &Value::Null);
    assert_eq!(unseal(&dir, "a", &sealed).unwrap(), Some(k.clone()));
    assert_eq!(unseal(&dir, "b", &sealed).unwrap(), None);
    // Sealed once: the status does not change on every pass.
    assert_eq!(keys(&k, &hosts, &sealed), sealed);
    assert_eq!(keys("-", &hosts, &sealed), Value::Null);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn key_index_preserves_request_order_and_only_reuses_exact_pairs() {
    let dir = tempfile::tempdir().unwrap();
    let public = storage(dir.path()).unwrap();
    let k = key(&Format::parse("E"));
    let have = json!([
        {"host":"gone", "publicKey":public, "key":"removed"},
        {"host":"a", "publicKey":public, "key":"first"},
        {"host":"a", "publicKey":public, "key":"duplicate"},
        {"host":"b", "publicKey":"old", "key":"rotated"}
    ]);
    let hosts = [
        ("b".into(), public.clone()),
        ("bad".into(), "invalid".into()),
        ("a".into(), public.clone()),
        ("b".into(), public),
    ];
    let sealed = keys(&k, &hosts, &have);
    assert_eq!(sealed.as_array().unwrap().len(), 3);
    assert_eq!(sealed[0]["host"], "b");
    assert_eq!(sealed[1], have[1]);
    assert_eq!(sealed[2], sealed[0]);
    assert_eq!(keys(&k, &hosts, &sealed), sealed);
    assert_eq!(unseal(dir.path(), "b", &sealed).unwrap(), Some(k));
}

#[test]
fn pairs_derive_the_same_secrets() {
    let dir = |h| std::env::temp_dir().join(format!("blip-pair-{h}-{}", std::process::id()));
    let (a, b) = (dir("a"), dir("b"));
    for d in [&a, &b] {
        fs::create_dir_all(d).unwrap();
    }
    let (host, ctrl) = pair(&a, &storage(&b).unwrap()).unwrap();
    assert_eq!(
        pair(&b, &storage(&a).unwrap()).unwrap(),
        (host.clone(), ctrl.clone())
    );
    assert_ne!(host, ctrl);
    assert!(host.starts_with("DHHC-1:00:") && host.ends_with(':') && host.len() == 59);
    assert!(pair(&a, "00").is_err());
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(
        (base64(b"foobar"), base64(b"fo")),
        ("Zm9vYmFy".into(), "Zm8=".into())
    );
    for d in [a, b] {
        fs::remove_dir_all(d).unwrap();
    }
}
