use super::*;

#[test]
fn route_only_a_live_pinned_attempt_with_the_offered_disks() {
    // SHA-256 of origin/sandbox/7, truncated as in the placement controller.
    let name = "sb-68c0abdba31d36a15416e46343f578ae562d9bcd8082e3d8";
    let disks = json!([{"name":"root", "snapshot":"previous", "save":"next"},
        {"name":"work", "snapshot":"work-tree", "save":"edits"},
        {"name":"data", "snapshot":"base", "readOnly":true}, {"name":"empty", "sizeGiB":2}]);
    let attempt = json!({"metadata":{"finalizers":["compute.tenon.io/sandbox"]},
        "spec":{"phase":"Offered", "claimUID":"claim-uid", "offer":{
            "origin":"origin", "sandbox":"sandbox", "attempt":7, "name":"one",
            "destination":"host", "pool":"pool", "image":"gold", "class":"small",
            "disks":disks}}});
    let claim = json!({"metadata":{"uid":"claim-uid", "annotations":{
            "compute.tenon.io/sandbox-attempt":name}},
        "spec":{"pool":"pool", "disks":disks}, "status":{"phase":"Ready"}});
    let vm = json!({"metadata":{"labels":{(CLAIM):name}}, "status":{"session":"first"}});
    let refresh = |vm| {
        let rows = vec![Some(attempt.clone()), Some(claim.clone()), vm];
        check_route("host", name, rows)
    };
    let (_, binding) = refresh(Some(vm.clone())).unwrap();
    assert_eq!(binding.path, "/guest/origin/one/sandbox");
    assert_eq!(binding.attempt, 7);
    // A cached lookup key must never stand in for a fresh VM or its label.
    let mut changed = vm;
    changed["status"]["session"] = json!("second");
    let (v, _) = refresh(Some(changed.clone())).unwrap();
    assert_eq!(v.rest["status"]["session"], "second");
    changed["metadata"]["labels"][CLAIM] = json!("replacement");
    assert!(refresh(Some(changed)).is_err());
    assert!(refresh(None).is_err());
    let mut setup = attempt.clone();
    setup["spec"]["offer"]["init"] = json!("make install");
    assert!(validate("host", name, &setup, claim.clone()).is_err());
    let mut configured = claim.clone();
    configured["spec"]["init"] = json!("make install");
    assert!(validate("host", name, &setup, configured).is_ok());
    assert!(validate("other", name, &attempt, claim.clone()).is_err());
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
        assert!(
            validate("host", name, &changed, claim.clone()).is_err(),
            "{path}"
        );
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
        assert!(validate("host", name, &attempt, changed).is_err(), "{path}");
    }
    let mut deleting = attempt.clone();
    deleting["metadata"]["deletionTimestamp"] = json!("now");
    assert!(validate("host", name, &deleting, claim.clone()).is_err());
    let mut deleting = claim;
    deleting["metadata"]["deletionTimestamp"] = json!("now");
    assert!(validate("host", name, &attempt, deleting).is_err());
}
