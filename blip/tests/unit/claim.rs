use super::*;

// SHA-256 of origin/sandbox/7, truncated as in the placement controller.
const NAME: &str = "sb-68c0abdba31d36a15416e46343f578ae562d9bcd8082e3d8";

fn records() -> (Value, Value) {
    let disks = json!([{"name":"root", "snapshot":"previous", "save":"next"},
        {"name":"work", "snapshot":"work-tree", "save":"edits"},
        {"name":"data", "snapshot":"base", "readOnly":true}, {"name":"empty", "sizeGiB":2}]);
    let attempt = json!({"metadata":{"finalizers":["compute.tenon.io/sandbox"]},
        "spec":{"phase":"Offered", "claimUID":"claim-uid", "offer":{
            "origin":"origin", "sandbox":"sandbox", "attempt":7, "name":"one",
            "destination":"host", "pool":"pool", "image":"gold", "class":"small",
            "disks":disks}}});
    let claim = json!({"metadata":{"uid":"claim-uid", "annotations":{
            "compute.tenon.io/sandbox-attempt":NAME, "compute.tenon.io/claim-vm":"vm",
            "compute.tenon.io/claim-vm-uid":"runner", "compute.tenon.io/claim-interface-uid":"nic"}},
        "spec":{"pool":"pool", "disks":disks},
        "status":{"phase":"Ready", "node":"node", "address":"10.0.0.2"}});
    (attempt, claim)
}

#[test]
fn route_pins_the_fresh_vm_interface_host_and_session() {
    let (attempt, claim) = records();
    let host = Host {
        name: "node".into(),
        uid: "host".into(),
        address: [10, 0, 0, 1].into(),
    };
    let guest = Guest {
        claim: NAME.into(),
        path: Default::default(),
        workspace: true,
        init: false,
        iface: Arc::new(
            serde_json::from_value(json!({"metadata":{"uid":"nic"},
            "spec":{"ip":"10.0.0.2"}}))
            .unwrap(),
        ),
    };
    let vm = json!({"metadata":{"uid":"runner", "labels":{(CLAIM):NAME},
        "annotations":{"compute.tenon.io/claim-uid":"claim-uid"}},
        "status":{"phase":"Running", "session":"first"}});
    let refresh = |claim: &Value, vm, session| {
        let rows = vec![Some(attempt.clone()), Some(claim.clone()), vm];
        check_route(&host, &guest, "vm", "runner", session, rows)
    };
    let session = json!("first");
    let binding = refresh(&claim, Some(vm.clone()), session.clone()).unwrap();
    assert_eq!(binding.path, "/guest/origin/one/sandbox");
    assert_eq!(binding.attempt, 7);
    assert_eq!(binding.session, session);
    // A cached lookup key must never stand in for a fresh VM or its label.
    assert!(refresh(&claim, None, session.clone()).is_err());
    for path in [
        "/metadata/uid",
        "/metadata/labels/compute.tenon.io~1claim",
        "/metadata/annotations/compute.tenon.io~1claim-uid",
        "/status/session",
        "/status/phase",
    ] {
        let mut changed = vm.clone();
        *changed.pointer_mut(path).unwrap() = json!("replacement");
        assert!(
            refresh(&claim, Some(changed), session.clone()).is_err(),
            "{path}"
        );
    }
    for path in [
        "/metadata/annotations/compute.tenon.io~1claim-vm",
        "/metadata/annotations/compute.tenon.io~1claim-vm-uid",
        "/metadata/annotations/compute.tenon.io~1claim-interface-uid",
        "/status/node",
        "/status/address",
    ] {
        let mut changed = claim.clone();
        *changed.pointer_mut(path).unwrap() = json!("replacement");
        assert!(
            refresh(&changed, Some(vm.clone()), session.clone()).is_err(),
            "{path}"
        );
    }
    let mut deleting = vm.clone();
    deleting["metadata"]["deletionTimestamp"] = json!("now");
    assert!(refresh(&claim, Some(deleting), session).is_err());
    let mut changed = vm;
    changed["status"]["session"] = Value::Null;
    assert!(refresh(&claim, Some(changed), Value::Null).is_err());
}

#[test]
fn route_only_a_live_pinned_attempt_with_the_offered_disks() {
    let (attempt, claim) = records();
    let mut setup = attempt.clone();
    setup["spec"]["offer"]["init"] = json!("make install");
    assert!(validate("host", NAME, &setup, &claim).is_err());
    let mut configured = claim.clone();
    configured["spec"]["init"] = json!("make install");
    assert!(validate("host", NAME, &setup, &configured).is_ok());
    configured["spec"]["init"] = Value::Null;
    assert!(validate("host", NAME, &attempt, &configured).is_err());
    setup["spec"]["offer"]["init"] = Value::Null;
    assert!(validate("host", NAME, &setup, &claim).is_err());
    assert!(validate("other", NAME, &attempt, &claim).is_err());
    for (path, value) in [
        ("/spec/phase", json!("Closing")),
        ("/spec/claimUID", Value::Null),
        ("/spec/offer/attempt", json!(8)),
        ("/spec/offer/origin", json!("other")),
        ("/spec/offer/sandbox", json!("replacement")),
        ("/spec/offer/name", json!("one/other")),
        ("/metadata/finalizers", json!([])),
    ] {
        let mut changed = attempt.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(validate("host", NAME, &changed, &claim).is_err(), "{path}");
    }
    for (path, value) in [
        ("/metadata/uid", json!("replacement")),
        (
            "/metadata/annotations/compute.tenon.io~1sandbox-attempt",
            json!("other"),
        ),
        ("/status/phase", json!("Releasing")),
        ("/spec/disks/0/snapshot", json!("gold")),
        ("/spec/disks/1/snapshot", json!("other")),
        ("/spec/disks/1/save", json!("other")),
        ("/spec/disks/2/readOnly", json!(false)),
        ("/spec/disks/3/sizeGiB", json!(3)),
    ] {
        let mut changed = claim.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(
            validate("host", NAME, &attempt, &changed).is_err(),
            "{path}"
        );
    }
    let mut deleting = attempt.clone();
    deleting["metadata"]["deletionTimestamp"] = json!("now");
    assert!(validate("host", NAME, &deleting, &claim).is_err());
    let mut deleting = claim;
    deleting["metadata"]["deletionTimestamp"] = json!("now");
    assert!(validate("host", NAME, &attempt, &deleting).is_err());
}
