use super::*;
use crate::authn::Registry;
use crate::obj::{Data, TenantAccess};

// Noncanonical whitespace and key order distinguish splicing the stored JSON from re-encoding it.
const RAW: &str = r#"{"spec":{"n":1}, "metadata":{"uid":"item","name":"a","labels":{"team":"red"},"resourceVersion":"8"}}"#;

fn fleet() -> (Spec, Event) {
    let mut res = obj::builtin_resources().remove(0);
    res.tenant = obj::ALL_TENANTS.into();
    res.access = TenantAccess::Managed;
    let mut key = res.key("", "a");
    key.tenant = "origin".into();
    let tenant = json!({"metadata":{"uid":key.tenant},"spec":{"cell":1}});
    let registry = Registry::build([&tenant].into_iter(), &Registry::default());
    let spec = Spec {
        aggregate: Some((1, tokio::sync::watch::channel(Arc::new(registry)).1)),
        partition: None,
        budget: Arc::default(),
        full: AtomicBool::new(false),
        res,
        filter: Filter::parse("", None, &HashMap::new(), &[], &[]).unwrap(),
        rule: vec![],
        cbor: false,
        view: View::Object,
        list: false,
        lag: AtomicBool::new(false),
        check: AtomicBool::new(false),
        wake: Notify::new(),
    };
    let new = Record {
        access: TenantAccess::Managed,
        rev: 8,
        create_rev: 8,
        pairs: vec!["team=red".into()],
        data: Data::Full(serde_json::from_value(json!(RAW)).unwrap()),
        chain: 0,
        since: 8,
    };
    (spec, Event { rev: 8, key, old: None, new })
}

fn scan(w: &Spec, ev: &Event, cursor: u64) -> Result<Option<Bytes>, ()> {
    let row = obj::index_entry(&ev.new, &ev.key.data());
    Ok(w.event(ev.rev, &row, Some(&ev.new), cursor, None, u64::MAX)?.map(|c| c.encode(w)))
}

fn decode(w: &Spec, bytes: &Bytes) -> Value {
    if w.cbor {
        assert!(bytes.starts_with(&[0xd9, 0xd9, 0xf7]));
        cbor::decode(bytes).unwrap()
    } else {
        assert!(bytes.ends_with(b"\n"));
        serde_json::from_slice(bytes).unwrap()
    }
}

#[test]
fn fleet_initial_resume_replay_and_live_share_the_same_projection() {
    let (mut w, ev) = fleet();
    let mut cache = Frames::new();
    for cbor in [false, true] {
        w.cbor = cbor;
        for view in [View::Object, View::Metadata] {
            w.view = view;
            let live = frame(Some(&mut cache), &ev, &w).unwrap();
            let other = frame(Some(&mut cache), &ev, &w).unwrap();
            assert_eq!(live.as_ptr(), other.as_ptr());
            assert_eq!(frame(None, &ev, &w).unwrap(), live);
            assert_eq!(scan(&w, &ev, 0).unwrap().unwrap(), live);
            assert_eq!(scan(&w, &ev, 7).unwrap().unwrap(), live);
            let mut object: Value = serde_json::from_str(RAW).unwrap();
            if w.view == View::Metadata {
                object = json!({"apiVersion":"meta.k8s.io/v1", "kind":"PartialObjectMetadata",
                                "metadata":object["metadata"]});
            } else if !cbor {
                assert!(std::str::from_utf8(&live).unwrap().contains(RAW));
            }
            assert_eq!(
                decode(&w, &live),
                json!({"type":"ADDED","tenantUID":"origin","object":object})
            );
        }
    }
    // Even a populated cache cannot bypass the receiving watch's cell check.
    w.aggregate.as_mut().unwrap().0 = 2;
    assert!(frame(Some(&mut cache), &ev, &w).is_none());
    assert_eq!(scan(&w, &ev, 0), Ok(None));
}

#[test]
fn committed_delete_stamps_the_last_image_but_index_resume_only_has_a_stub() {
    let (mut w, mut ev) = fleet();
    ev.old = Some(ev.new.clone());
    ev.rev = 9;
    ev.new.rev = 9;
    ev.new.data = Data::Tombstone;
    for (cbor, view) in [(false, View::Object), (true, View::Metadata)] {
        w.cbor = cbor;
        w.view = view;
        let live = frame(Some(&mut Frames::new()), &ev, &w).unwrap();
        assert_eq!(frame(None, &ev, &w).unwrap(), live);
        let last = decode(&w, &live);
        let stub = decode(&w, &scan(&w, &ev, 8).unwrap().unwrap());
        for event in [&last, &stub] {
            assert_eq!(event["type"], "DELETED");
            assert_eq!(event["tenantUID"], "origin");
            assert_eq!(event["object"]["metadata"]["resourceVersion"], "9");
            assert_eq!(event["object"]["metadata"]["labels"]["team"], "red");
            if w.view == View::Metadata {
                assert_eq!(event["object"]["kind"], "PartialObjectMetadata");
                assert!(event["object"].get("spec").is_none());
            }
        }
        assert_eq!(last["object"]["metadata"]["uid"], "item");
        if w.view == View::Object {
            assert_eq!(last["object"]["spec"]["n"], 1);
        }
        assert!(stub["object"]["metadata"].get("uid").is_none());
        assert!(stub["object"].get("spec").is_none());
    }
    assert_eq!(ev.old.unwrap().object().unwrap()["metadata"]["resourceVersion"], "8");
}

#[test]
fn a_cached_selector_exit_cannot_replace_a_restricted_stub() {
    let (mut w, mut ev) = fleet();
    ev.old = Some(ev.new.clone());
    ev.rev = 9;
    ev.new.rev = 9;
    ev.new.since = 9;
    ev.new.pairs = vec!["team=blue".into()];
    ev.new.data = Data::Full(obj::Obj::new(json!({"spec":{"n":2},
        "metadata":{"name":"a","resourceVersion":"9","labels":{"team":"blue"}}})));
    let mut cache = Frames::new();
    let update = frame(Some(&mut cache), &ev, &w).unwrap();
    assert_eq!(decode(&w, &update)["type"], "MODIFIED");
    assert_eq!(scan(&w, &ev, 8).unwrap().unwrap(), update);
    let q = HashMap::from([("labelSelector".into(), "team=red".into())]);
    w.filter = Filter::parse("", None, &q, &[], &[]).unwrap();
    let public = frame(Some(&mut cache), &ev, &w).unwrap();
    let exit = decode(&w, &public);
    assert_eq!(exit["type"], "DELETED");
    assert_eq!(exit["object"], *ev.new.object().unwrap());
    w.rule.push(("team".into(), "red".into()));
    let private = frame(Some(&mut cache), &ev, &w).unwrap();
    assert_eq!(frame(None, &ev, &w).unwrap(), private);
    let stub = decode(&w, &private);
    assert_eq!(stub["tenantUID"], "origin");
    assert_eq!(stub["type"], "DELETED");
    assert_eq!(
        stub["object"]["metadata"],
        json!({"name":"a","resourceVersion":"9","labels":{"team":"red"}})
    );
    assert!(stub["object"].get("spec").is_none());
    assert_eq!(scan(&w, &ev, 8), Err(())); // A scan cannot attest the old labels: relist.
}
