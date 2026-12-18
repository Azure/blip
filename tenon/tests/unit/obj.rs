use super::*;
use std::cell::Cell;

thread_local! {
    // None until a simulation takes over the clock and UID sequence on this thread.
    pub(super) static SIM_NOW: Cell<Option<u64>> = const { Cell::new(None) };
    static SIM_UID: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Starts a deterministic clock / UID sequence for a simulation on this thread.
pub fn sim_start(seed: u64) {
    sim_time(0);
    SIM_UID.set(Some(seed));
}

/// Sets the simulation clock (Unix milliseconds).
pub fn sim_time(ms: u64) {
    SIM_NOW.set(Some(ms));
}

pub(super) fn next_uid_seed() -> Option<u64> {
    let seed = SIM_UID.get()?;
    SIM_UID.set(Some(seed.wrapping_add(1)));
    Some(seed)
}

fn su() -> Ctx {
    Ctx {
        ident: Identity { user: "admin".into(), groups: vec!["system:masters".into()] },
        ..Ctx::default()
    }
}

fn key() -> Key {
    Key {
        tenant: String::new(),
        group: "demo".into(),
        plural: "widgets".into(),
        ns: "ns".into(),
        name: "w".into(),
    }
}

fn create(rev: u64) -> Outcome {
    let op = Op::Create {
        key: key(),
        object: json!({"apiVersion":"demo/v1","kind":"Widget","metadata":{"name":"w","labels":{"app":"web"}},"spec":{"n":1}}),
    };
    evaluate(&op, &su(), None, rev, "2026-01-01T00:00:00Z").unwrap()
}

#[test]
fn status_writes_advance_resource_version_but_not_generation() {
    let mut current = create(1);
    for (rev, patch, generation) in [
        (2, json!({"status":{"ready":false}}), 1),
        (3, json!({"status":{"ready":true},"metadata":{"labels":{"x":"y"}}}), 1),
        (4, json!({"status":null}), 1),
        (5, json!({"spec":{"n":2},"status":{"ready":false}}), 2),
        (6, json!({"spec":null}), 3),
    ] {
        let op = Op::PatchMerge { key: key(), patch };
        current = evaluate(&op, &su(), Some(&current.record), rev, "t").unwrap();
        assert_eq!(current.object()["metadata"]["resourceVersion"], rev.to_string());
        assert_eq!(current.object()["metadata"]["generation"], generation);
    }
}

#[test]
fn patch_restores_omitted_server_fields_but_rejects_changed_identity() {
    let old = create(1);
    let patch =
        |p| evaluate(&Op::PatchJson { key: key(), patch: p }, &su(), Some(&old.record), 2, "t");
    let meta = &old.object()["metadata"];
    let out = patch(json!([
        {"op":"test","path":"/metadata/uid","value":meta["uid"]},
        {"op":"replace","path":"/spec/n","value":2},
        {"op":"remove","path":"/metadata/namespace"},
        {"op":"remove","path":"/metadata/uid"},
        {"op":"remove","path":"/metadata/creationTimestamp"},
        {"op":"remove","path":"/metadata/labels/tenon.io~1shard"},
        {"op":"add","path":"/metadata/deletionTimestamp","value":"t"}
    ]))
    .unwrap();
    let mut expected = meta.clone();
    expected["generation"] = json!(2);
    expected["resourceVersion"] = json!("2");
    assert_eq!(out.object()["metadata"], expected);
    for field in ["uid", "creationTimestamp"] {
        let p = json!([{"op":"replace","path":format!("/metadata/{field}"),"value":"other"}]);
        assert_eq!(patch(p).unwrap_err().code, 422);
    }
}

#[test]
fn field_selectors_read_the_object_only_for_indexed_paths() {
    use crate::api::selector::Filter;

    let record = decode_record(&encode_record(&create(1).record)).unwrap();
    let parsed = || record.raw().unwrap().0.1.get().is_some();
    let paths = [parse_path("spec.n").unwrap(), parse_path("spec.missing").unwrap()];
    let filter = |fields: &str| {
        let query = [("fieldSelector".into(), fields.into())].into();
        Filter::parse("", None, &query, &paths, &paths[..1]).unwrap()
    };
    let key = filter("metadata.name=w,metadata.namespace=ns");
    assert!(key.matches_record("ns", "w", &record));
    assert!(!key.in_scope("ns", "other"));
    assert_eq!(key.matches_pairs("", "w", &record.pairs), Some(false));
    assert!(!parsed());

    let indexed = filter("spec['n']=1e0,spec.missing!=");
    assert_eq!(indexed.eq(&paths[0]), Some("1"));
    assert_eq!(indexed.matches_pairs("ns", "w", &record.pairs), None);
    assert!(indexed.matches_record("ns", "w", &record));
    assert!(parsed());
    assert!(!filter("spec.missing=").matches_record("ns", "w", &record));
}

#[test]
fn watch_effect_keeps_the_previous_wire_image() {
    use crate::node::machine::slim;
    let mut old = create(1).record;
    let live = create(2).record;
    let deleted = tombstone(&old, 3);
    for (metadata, expected) in [
        (
            json!({"name":"a", "namespace":"ns", "labels":{"z":"1","a/b":"2"}, "uid":"u"}),
            r#"{"metadata":{"labels":{"a/b":"2","z":"1"},"name":"a","namespace":"ns"}}"#,
        ),
        (json!({"name":"b"}), r#"{"metadata":{"labels":null,"name":"b","namespace":null}}"#),
    ] {
        let o = json!({"metadata":metadata,"spec":{"text":"a\nb", "n":1.5}});
        old.pairs = label_pairs(&o);
        let full = o.to_string();
        old.data = Data::Full(Obj::new(o));
        for (new, text) in [(&live, expected), (&deleted, full.as_str())] {
            let bytes = encode_record(&slim(&old, new));
            let prior = decode_record(&bytes).unwrap();
            assert_eq!(prior.raw().unwrap().raw(), text);
            assert_eq!(prior.pairs, old.pairs);
            assert_eq!(prior.since, 0);
        }
    }
}

#[test]
fn orphan_cleanup_preserves_private_fleet_tombstone() {
    let key = Key { tenant: "tenant".into(), ..key() };
    let ctx = Ctx { access: TenantAccess::PlatformOnly, delegated: true, ..su() };
    let create = Op::Create { key: key.clone(), object: json!({}) };
    let live = evaluate(&create, &ctx, None, 1, "t").unwrap().record;
    // Without the definition, the sweeper only has the stored record's policy.
    let mut gc = su();
    gc.ident.user = "system:tenon-tenant-controller".into();
    let delete = Op::Delete { key: key.clone(), uid: None, rv: None };
    let mut out = evaluate(&delete, &gc, Some(&live), 2, "t").unwrap();
    assert_eq!(out.object(), live.object().unwrap());
    // Both local and fleet index rows must point to the tenant's own data row.
    let dk = key.data();
    let rows = effect_rows(&key, &dk, Some(&live), &mut out.record);
    let entry = ByteBuf::from(index_entry(&out.record, &dk));
    for typ in [key.storage_type(), scoped(&key.typ(), ALL_TENANTS)] {
        let row = type_index_key(&typ, 2);
        assert!(rows.contains(&(0, row.into(), entry.clone())));
    }
    assert!(rows.contains(&(3, dk.into(), ByteBuf::new())));
    assert!(out.record.is_tombstone());
    assert_eq!(out.record.access, TenantAccess::PlatformOnly);
}

#[test]
#[should_panic(expected = "corrupt object store")]
fn merge_panics_instead_of_keeping_stale_value() {
    let o = create(1);
    let bad = Record {
        access: Default::default(),
        rev: 2,
        create_rev: 1,
        pairs: Vec::new(),
        data: Data::Patch {
            base_rev: 1,
            ops: serde_json::from_value(json!([
                {"op": "test", "path": "/spec/n", "value": 999}
            ]))
            .unwrap(),
        },
        chain: 0,
        since: 0,
    };
    let _ = merge(&key().data(), Some(&encode_record(&o.record)), &[&encode_record(&bad)]);
}

fn patch_record(rev: u64, base_rev: u64) -> Record {
    Record {
        access: Default::default(),
        rev,
        create_rev: 1,
        pairs: Vec::new(),
        data: Data::Patch {
            base_rev,
            ops: serde_json::from_value(json!([
                {"op": "replace", "path": "/spec/n", "value": 2}
            ]))
            .unwrap(),
        },
        chain: 1,
        since: 0,
    }
}

/// A patch must match its base revision even if the operations happen to apply.
#[test]
#[should_panic(expected = "corrupt object store")]
fn merge_rejects_patch_with_mismatched_base_rev() {
    let o = create(1);
    let orphan = patch_record(3, 2);
    let _ = merge(&key().data(), Some(&encode_record(&o.record)), &[&encode_record(&orphan)]);
}

/// A patch older than a delete must leave the tombstone intact.
#[test]
fn merge_keeps_base_when_patch_operand_is_stale() {
    let o = create(1);
    let base = encode_record(&tombstone(&o.record, 5));
    let stale = patch_record(4, 1);
    let out = merge(&key().data(), Some(&base), &[&encode_record(&stale)]);
    let r = decode_record(&out).unwrap();
    assert!(r.is_tombstone(), "stale operand must not resurrect the object");
    assert_eq!(r.rev, 5, "stale operand must not regress the base's rev");
}

/// A patch newer than the tombstone signals a missing base object.
#[test]
#[should_panic(expected = "merge patch has no full base object")]
fn merge_newer_patch_onto_objectless_base_panics() {
    let o = create(1);
    let t = tombstone(&o.record, 5);
    let newer = patch_record(6, 1);
    merge(&key().data(), Some(&encode_record(&t)), &[&encode_record(&newer)]);
}

#[test]
fn index_paths_and_declarations() {
    let p = |s: &str| parse_path(s);
    let v = |x: &[&str]| Some(x.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(p("spec.address"), v(&["spec", "address"]));
    assert_eq!(
        p("metadata.labels['example.io/owner']"),
        v(&["metadata", "labels", "example.io/owner"])
    );
    assert_eq!(p("['a.b'].c['d']"), v(&["a.b", "c", "d"]));
    for bad in ["", "a..b", ".a", "a.", "a[b]", "a.['b']", "a['']", "a['b", "a]", "a['b'c']"] {
        assert_eq!(p(bad), None, "{bad}");
    }
    let spec = |ixs: Value| json!({"indexes": ixs});
    let ix = |name: &str, fields: Value| json!({"name": name, "fields": fields});
    let ok = indexes(&spec(json!([
        ix("owner", json!(["metadata.labels['example.io/owner']", "metadata.namespace"])),
        {"name": "address", "fields": ["spec.ip"], "unique": true},
        ix("all", json!([])),
    ])))
    .unwrap();
    assert_eq!(ok.len(), 3);
    assert_eq!((ok[1].unique, ok[0].unique), (true, false));
    assert_eq!(indexes(&json!({})).unwrap(), vec![]);
    let fields = |n: usize| json!((0..n).map(|i| format!("spec.f{i}")).collect::<Vec<_>>());
    for bad in [
        json!("x"),
        json!([ix("A", json!([]))]),
        json!([ix("-a", json!([]))]),
        json!([ix(&"a".repeat(64), json!([]))]),
        json!([ix("a", json!([])), ix("a", json!([]))]),
        json!([ix("a", json!(["spec..x"]))]),
        json!([ix("a", json!(["metadata.uid"]))]),
        json!([ix("a", json!(["metadata.labels"]))]),
        json!([ix("a", fields(9))]),
        json!([{"name": "a", "fields": [], "unique": "yes"}]),
        json!((0..17).map(|i| ix(&format!("i{i}"), json!([]))).collect::<Vec<_>>()),
    ] {
        assert_eq!(indexes(&spec(bad.clone())).unwrap_err().code, 422, "{bad}");
    }
    assert!(indexes(&spec(json!([ix("a.b-9", fields(8))]))).is_ok());
}

#[test]
fn patch_work_is_bounded() {
    let o = create(1);
    let patch = |p: Value| {
        evaluate(&Op::PatchJson { key: key(), patch: p }, &su(), Some(&o.record), 2, "t")
    };
    let big = "x".repeat(MAX_OBJECT_SIZE + 1);
    let p = json!([{"op":"add","path":"/spec/big","value":big}]);
    assert_eq!(patch(p).unwrap_err().code, 413, "oversized add");
    let big = "x".repeat(MAX_OBJECT_SIZE + 1);
    let p = json!([{"op":"replace","path":"/spec","value":big}]);
    assert_eq!(patch(p).unwrap_err().code, 413, "oversized replace");
    let ops: Vec<Value> =
        (0..=MAX_PATCH_OPS).map(|i| json!({"op":"test","path":"/spec/n","value":i})).collect();
    assert_eq!(patch(json!(ops)).unwrap_err().code, 413, "too many ops");
    // Exactly the maximum number of operations is allowed.
    let ops: Vec<Value> =
        (0..MAX_PATCH_OPS).map(|_| json!({"op":"test","path":"/spec/n","value":1})).collect();
    assert!(patch(json!(ops)).is_ok());
    // Repeated copies double the object; the running size check must stop them.
    let mut padded = o.object().clone();
    padded["spec"]["pad"] = json!("y".repeat(1024));
    let stored = evaluate(
        &Op::Update { key: key(), object: padded, rv: None },
        &su(),
        Some(&o.record),
        2,
        "t",
    )
    .unwrap();
    let mut copies = vec![json!({"op":"copy","from":"/spec/pad","path":"/spec/c"})];
    for i in 0..16 {
        copies.push(json!({"op":"copy","from":"/spec","path":format!("/spec/c{i}")}));
    }
    let e = evaluate(
        &Op::PatchJson { key: key(), patch: json!(copies) },
        &su(),
        Some(&stored.record),
        3,
        "t",
    )
    .unwrap_err();
    assert_eq!(e.code, 413, "copy amplification is bounded");
}

#[test]
fn array_patch_work_is_bounded() {
    let o = create(1);
    let mut obj = o.object().clone();
    obj["spec"]["arr"] = json!(vec![0; 4096]);
    let stored =
        evaluate(&Op::Update { key: key(), object: obj, rv: None }, &su(), Some(&o.record), 2, "t")
            .unwrap();
    let patch = |p: Value| {
        evaluate(&Op::PatchJson { key: key(), patch: p }, &su(), Some(&stored.record), 3, "t")
    };
    // Front inserts, front removes, moves to the end, and copies into the front
    // each shift the whole array.
    let ops: Vec<Value> =
        (0..1024).map(|i| json!({"op":"add","path":"/spec/arr/0","value":i})).collect();
    assert_eq!(patch(json!(ops)).unwrap_err().code, 413);
    let ops: Vec<Value> = (0..1024).map(|_| json!({"op":"remove","path":"/spec/arr/0"})).collect();
    assert_eq!(patch(json!(ops)).unwrap_err().code, 413);
    let ops: Vec<Value> =
        (0..1024).map(|_| json!({"op":"move","from":"/spec/arr/0","path":"/spec/arr/-"})).collect();
    assert_eq!(patch(json!(ops)).unwrap_err().code, 413);
    let ops: Vec<Value> =
        (0..1024).map(|_| json!({"op":"copy","from":"/spec/n","path":"/spec/arr/0"})).collect();
    assert_eq!(patch(json!(ops)).unwrap_err().code, 413);
    // Appends and replacements shift nothing.
    let ops: Vec<Value> =
        (0..1024).map(|i| json!({"op":"add","path":"/spec/arr/-","value":i})).collect();
    assert!(patch(json!(ops)).is_ok());
    let ops: Vec<Value> =
        (0..1024).map(|i| json!({"op":"replace","path":"/spec/arr/0","value":i})).collect();
    assert!(patch(json!(ops)).is_ok());
}

#[test]
fn full_record_decode_matches_serde() {
    let mut r = create(1).record;
    for (rev, len) in [(23, 0), (24, 1), (256, 24), (65536, 255), (u64::MAX, 256)] {
        r.rev = rev;
        r.pairs = (0..len).map(|i| format!("key{i}=value")).collect();
        r.data = Data::Full(Obj::new(json!({"spec":{"data":"雪".repeat(len * 100)}})));
        let b = encode_record(&r);
        let expected: Record = ciborium::de::from_reader(&b[9..]).unwrap();
        let decoded = decode_record(&b).unwrap();
        assert_eq!(encode_record(&decoded), encode_record(&expected));
        let (rv, o) = decode_get(&b, TenantAccess::Local, false).unwrap();
        assert_eq!((rv, o.as_ref()), (expected.rev, expected.raw().unwrap().raw()));
        assert!(decode_get(&b, TenantAccess::PlatformOnly, false).is_none());
    }
    for access in [
        TenantAccess::Local,
        TenantAccess::Managed,
        TenantAccess::CreateOnly,
        TenantAccess::PlatformOnly,
    ] {
        r.access = access;
        for (chain, since) in [(0, 0), (1, 0), (0, 1), (1, 1), (u32::MAX, 1)] {
            r.chain = chain;
            r.since = since;
            let b = encode_record(&r);
            let full = decode_full(&b, true).unwrap();
            assert_eq!((full.access, full.chain, full.since), (access, chain, since));
            assert_eq!(b, encode_record(&decode_record(&b).unwrap()));
            assert!(decode_get(&b, access, false).is_some());
            assert_eq!(decode_get(&b, access, true).is_some(), access.managed());
            assert_eq!(decode_get(&b, TenantAccess::Local, false).is_some(), !access.restricted());
        }
    }
}

#[test]
fn merge_keeps_create_rev() {
    let o = create(1);
    let mut op = o.record.clone();
    op.rev = 2;
    op.create_rev = 99;
    let folded = merge(&key().data(), Some(&encode_record(&o.record)), &[&encode_record(&op)]);
    assert_eq!(decode_record(&folded).unwrap().create_rev, 1);
}

#[test]
fn pending_updates_bound_merge_chains_like_replay() {
    let mut obj = create(1).object().clone();
    obj["spec"]["s"] = json!("x".repeat(MIN_PATCH_SIZE));
    let key = Key { tenant: "tenant".into(), ..key() };
    let dk = key.data();
    let access = TenantAccess::PlatformOnly;
    let mut pending = finish(&key, None, 1, 1, obj, access).unwrap();
    let mut stored = encode_record(&pending);
    for i in 1..=MAX_CHAIN + 2 {
        let mut obj = pending.object().unwrap().clone();
        obj["spec"]["n"] = json!(i);
        let mut new = finish(&key, Some(&pending), 1 + u64::from(i), 1, obj, access).unwrap();
        let rows = effect_rows(&key, &dk, Some(&pending), &mut new);
        assert_eq!(new.chain, i % (MAX_CHAIN + 1));
        stored = match rows.last().unwrap() {
            (2, k, op) if i != MAX_CHAIN + 1 => merge(k, Some(&stored), &[op]),
            (3, _, v) if i == MAX_CHAIN + 1 && v.is_empty() => encode_record(&new),
            _ => panic!("unexpected data mutation at update {i}"),
        };
        pending = new;
        assert!(stored == encode_record(&pending), "replay diverged at update {i}");
    }
}

#[test]
fn unparseable_stored_object_reads_as_null() {
    let nested = (0..200).fold(serde_json::json!([]), |v, _| serde_json::json!([v]));
    let o = Obj::new(nested);
    let o: Obj = serde_json::from_str(&serde_json::to_string(&o).unwrap()).unwrap();
    assert!(o.get().is_null());
}
