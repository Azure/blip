use super::*;
use crate::{authn, tls};
use serde_json::json;
use std::time::Duration;

#[test]
fn registration_without_credentials_and_validation() {
    let empty = json!({"metadata":{"uid":"empty"}});
    let limited = json!({"metadata":{"uid":"limited"},
        "spec":{"cell":7,"limits":{"storageMB":100,"objects":0}}});
    let deleting = json!({"metadata":{"uid":"gone","deletionTimestamp":"now"}});
    assert!(Proxy::anchors(&limited).unwrap().is_empty());
    let r = Registry::build([&empty, &limited, &deleting].into_iter(), &Registry::default());
    assert_eq!(r.tenants.len(), 2);
    let t = &r.tenants["empty"];
    assert_eq!((t.cell, t.storage_mb, t.objects), (0, None, None));
    assert_eq!(t.throughput, Throughput::default());
    assert!(t.bucket.is_none() && t.allow_request());
    let t = &r.tenants["limited"];
    assert_eq!((t.cell, t.storage_mb, t.objects), (7, Some(100), Some(0)));
    for spec in [
        json!({"cell":-1}),
        json!({"cell":4294967296u64}),
        json!({"limits":[]}),
        json!({"limits":{"storageMB":"1MB"}}),
        json!({"limits":{"objects":1.5}}),
        json!({"limits":{"objects":-1}}),
        json!({"clientCA":{}}),
        json!({"clientCA":"not PEM"}),
        json!({"frontProxy":{}}),
    ] {
        assert!(Proxy::anchors(&json!({"spec":spec})).is_err(), "{spec}");
    }
}

#[test]
fn delegated_service_names_are_disjoint_from_admins_and_tenants() {
    let group = ["mortise".into()];
    assert!(service_identity("azurevm:executor", &[]));
    assert!(service_identity("mortise:mortise-1002", &group));
    assert!(service_identity("blip:blip-999", &[]));
    for name in ["entra:admin", "mortise:mortise-01", "mortise:mortise-1003", "blip:blip-1000"] {
        assert!(!service_identity(name, &[]));
        assert!(!service_identity(name, &group));
    }
    assert!(!service_identity("azurevm:executor", &group));
    assert!(!service_identity("mortise:mortise-1", &["mortise".into(), "system:masters".into()]));
}

#[test]
fn platform_only_tenants_cannot_enroll_external_identities() {
    let issuer = json!({"issuerURL":"https://id.example", "clientID":"kubectl"});
    for label in ["blip.tenon.io/infrastructure", "mortise.tenon.io/execution"] {
        let mut obj = json!({"metadata":{"uid":"host", "labels":{label:"true"}}, "spec":{}});
        assert!(Tenant::validate(&obj, &Reserved::default()).is_ok());
        obj["spec"]["oidc"] = json!([issuer]);
        assert!(Tenant::validate(&obj, &Reserved::default()).is_err());
    }
}

#[test]
fn registration_checks_issuers_and_peer_audience() {
    let a = json!({"issuerURL":"https://id.example", "clientID":"kubectl"});
    let mut b = json!({"issuerURL":"https://other.example", "clientID":"kubectl", "prefix":"b"});
    let obj = |oidc: Value| json!({"metadata":{"uid":"t"},"spec":{"oidc":oidc}});
    let valid = |oidc| {
        let t = obj(oidc);
        let valid = Tenant::validate(&t, &Reserved::default()).is_ok();
        let published = Registry::build([&t].into_iter(), &Registry::default());
        assert_eq!(valid, published.tenants.contains_key("t"), "{t}");
        valid
    };
    assert!(valid(json!([a])));
    assert!(valid(json!([])));
    assert!(valid(json!([{"issuerURL":"https://id.example", "clientID":"app",
        "discoveryURL":"https://discover.example/oidc?tenant=t", "groupsClaim":"roles",
        "usernameClaim":"login", "prefix":"abc.X_1-"}])));
    assert!(!valid(json!(a)));
    assert!(!valid(json!([null])));
    assert!(!valid(json!([{"issuerURL":"https://id.example"}])));
    assert!(!valid(json!([{"clientID":"app"}])));
    assert!(!valid(json!([a, b]))); // Missing prefix in a multi-issuer tenant.
    for (field, bad) in [
        ("issuerURL", "http://id.example"),
        ("issuerURL", "https://id.example?query"),
        ("discoveryURL", "http://id.example"),
        ("clientID", " "),
        ("prefix", "one:two"),
        ("caBundle", "not PEM"),
        ("usernameClaim", ""),
        ("groupsClaim", " "),
        ("groupsPrefix", "unrecognized"),
    ] {
        let mut entry = a.clone();
        entry[field] = json!(bad);
        assert!(!valid(json!([entry])), "{field}");
    }
    let reserved = Reserved {
        peer_oidc: Some(("https://id.example".into(), "kubectl".into())),
        ..Default::default()
    };
    let t = obj(json!([a]));
    assert!(Tenant::validate(&t, &reserved).is_err());
    let registry = Registry::build([&t].into_iter(), &Registry::default());
    assert!(registry.check_reserved(&reserved).is_err());
    assert!(Tenant::validate(&obj(json!([b])), &reserved).is_ok());
    let mut a = a;
    a["prefix"] = json!("a");
    assert!(valid(json!([a, b])));
    b["prefix"] = json!("a");
    assert!(!valid(json!([a, b])));
    b["prefix"] = json!("b");
    b["issuerURL"] = a["issuerURL"].clone();
    assert!(!valid(json!([a, b])));
    let mut issuers = (0..9).map(|i| json!({
        "issuerURL":format!("https://id{i}.example"), "clientID":"app", "prefix":i.to_string()
    })).collect::<Vec<_>>();
    assert!(!valid(json!(issuers)));
    issuers.pop();
    assert!(valid(json!(issuers)));
}

#[test]
fn tenant_writes_check_reserved_trust_and_index_only_live_ca_keys() {
    use crate::obj::{self, Ctx, Op};

    let dir = tls::dir("tenant-index");
    let [first, next, platform] = ["first", "next", "platform"].map(|name| {
        tls::ca(&dir, name);
        std::fs::read_to_string(dir.join(format!("{name}.crt"))).unwrap()
    });
    std::fs::remove_dir_all(dir).unwrap();
    let ids = |pem: &str| anchor_ids(&certificates(pem).unwrap()).unwrap();
    let member = |pem: &str, join| -> obj::Chg {
        let mut k =
            obj::value_key(obj::BUILTIN_GROUP, "frontProxyCA", &[ids(pem).pop_first().unwrap()])
                .unwrap();
        k.extend_from_slice(b"tenontenants//one/");
        (k.into(), join, true)
    };
    let ctx = Ctx {
        ident: Identity {
            user: "system:tenon-tenant-controller".into(),
            groups: vec!["system:masters".into()],
        },
        reserved: Arc::new(Reserved {
            anchors: ids(&platform),
            peer_oidc: Some(("https://id.example".into(), "peer".into())),
        }),
        ..Default::default()
    };
    let key = obj::parse_data_key(&obj::data_key(obj::TENANT_TYPE, "", "one")).unwrap();
    let write = |op, cur: Option<&obj::Record>, rev| {
        let plan = obj::plan(&op, &ctx, cur, "now")?;
        let changes = obj::changes(&ctx, &key, cur, &plan)?;
        let out = obj::stamp(&key, cur, rev, plan)?;
        Ok::<_, crate::error::ApiError>((changes, out.record))
    };
    let issuer = json!({"issuerURL":"https://id.example", "clientID":"app", "caBundle":platform});
    let create = Op::Register {
        key: key.clone(),
        uid: "uid".into(),
        cell: 0,
        object: json!({"spec":{"clientCA":first,"oidc":[issuer]}}),
    };
    let (changes, original) = write(create, None, 1).unwrap();
    assert_eq!(changes, [member(&first, true)]);

    let patch = |patch| Op::PatchMerge { key: key.clone(), patch };
    for invalid in [
        json!({"spec":{"clientCA":platform}}),
        json!({"spec":{"oidc":[{"issuerURL":"https://id.example", "clientID":"peer"}]}}),
        json!({"metadata":{"labels":{"mortise.tenon.io/execution":"true"}}}),
        json!({"spec":{"throughput":{"burst":1}}}),
    ] {
        assert_eq!(
            obj::evaluate(&patch(invalid), &ctx, Some(&original), 2, "now").unwrap_err().code,
            422
        );
    }
    let rotate = patch(json!({"spec":{"clientCA":next}}));
    let (changes, rotated) = write(rotate, Some(&original), 2).unwrap();
    assert_eq!(changes, [member(&first, false), member(&next, true)]);
    let delete = Op::Delete { key: key.clone(), uid: None, rv: None };
    let (changes, deleting) = write(delete, Some(&rotated), 3).unwrap();
    assert!(changes.is_empty());
    let finalize = |pem| patch(json!({"metadata":{"finalizers":[]}, "spec":{"clientCA":pem}}));
    assert_eq!(write(finalize(&platform), Some(&deleting), 4).unwrap_err().code, 422);
    let (changes, gone) = write(finalize(&first), Some(&deleting), 4).unwrap();
    assert!(gone.is_tombstone());
    assert_eq!(changes, [member(&next, false)]);
}

#[test]
fn registry_invalidates_only_changed_issuers() {
    // Identical issuer settings in different tenants must never confer trust
    // across UIDs. Replay edits against each tenant while its peers stay live.
    let uids = ["a", "b", "c"].map(String::from);
    let mut objects = uids.each_ref().map(|uid| {
        json!({"metadata":{"uid":uid}, "spec":{
            "cell": if uid == "c" { 2 } else { 1 },
            "oidc":[
                {"issuerURL":"https://one.example", "clientID":"kubectl", "prefix":"one"},
                {"issuerURL":"https://two.example", "clientID":"kubectl", "prefix":"two"}
            ]
        }})
    });
    let mut registry = Registry::build(objects.iter(), &Registry::default());
    let mut membership = [0, 0, 0];
    for (i, (uid, obj)) in uids.iter().zip(&mut objects).enumerate() {
        let rev = 3 * i as u64 + 1;
        let original = registry.tenants[uid].oidc.clone();
        let update = |r: &mut Registry, obj: &Value, rev| {
            let delta = Registry::build([obj].into_iter(), r);
            r.update([uid].into_iter(), delta, rev)
        };
        obj["spec"]["limits"] = json!({"objects":42});
        obj["spec"]["oidc"].as_array_mut().unwrap().reverse();
        assert!(!update(&mut registry, obj, rev));
        obj["spec"]["oidc"][0]["usernameClaim"] = json!("login");
        assert!(update(&mut registry, obj, rev + 1));
        assert_eq!([0, 1, 2].map(|cell| registry.membership(cell)), membership);
        for (other, tenant) in &registry.tenants {
            assert_eq!(tenant.trusts(&original[0]), other == uid);
            assert!(!tenant.trusts(&original[1]));
        }
        obj["metadata"]["deletionTimestamp"] = json!("now");
        membership[registry.tenants[uid].cell as usize] = rev + 2;
        assert!(update(&mut registry, obj, rev + 2));
        assert_eq!([0, 1, 2].map(|cell| registry.membership(cell)), membership);
        assert!(!registry.tenants.contains_key(uid));
    }
    assert!(registry.tenants.is_empty());
}

#[test]
fn oidc_verifier_reuse_tracks_the_ca_set() {
    let dir = tls::dir("issuer-roots");
    let [a, b] = ["a", "b"].map(|name| {
        tls::ca(&dir, name);
        std::fs::read_to_string(dir.join(format!("{name}.crt"))).unwrap()
    });
    std::fs::remove_dir_all(dir).unwrap();
    let build = |pem: &str, old: &Registry| {
        let obj = json!({"metadata":{"uid":"t"}, "spec":{"oidc":[{
            "issuerURL":"https://id.example", "clientID":"app", "caBundle":pem
        }]}});
        Registry::build(std::iter::once(&obj), old)
    };
    let r = build(&format!("{a}{b}"), &Registry::default());
    let original = &r.tenants["t"].oidc[0];
    let reordered = build(&format!("{b}{a}{b}"), &r);
    assert!(reordered.tenants["t"].trusts(original));
    assert!(!build(&b, &reordered).tenants["t"].trusts(original));
}

#[test]
fn throughput_fields_and_validation() {
    let obj = |config: Value| json!({"spec":{"throughput":config}});
    let empty = obj(json!({}));
    let t = Registration::parse(&empty).unwrap();
    let defaults = Throughput {
        weight: 1,
        max_reads_in_flight: None,
        max_writes_in_flight: None,
        max_queued: 64,
        max_watches: 4096,
        storage_percent: 25,
    };
    assert_eq!(t.throughput, defaults);
    let configured = obj(json!({
        "weight":64, "maxReadsInFlight":u32::MAX, "maxWritesInFlight":1, "storagePercent":100
    }));
    let t = Registration::parse(&configured).unwrap();
    assert_eq!(t.throughput.weight, 64);
    assert_eq!(t.throughput.max_reads_in_flight, Some(u32::MAX as usize));
    assert_eq!(t.throughput.max_writes_in_flight, Some(1));
    assert_eq!(t.throughput.storage_percent, 100);
    assert!(t.limit.is_none());
    for bad in [json!(null), json!([]), json!(1), json!({"unknown":1}), json!({"burst":1})] {
        assert!(Proxy::anchors(&obj(bad.clone())).is_err(), "{bad}");
    }
    for (name, max) in [
        ("weight", 64),
        ("maxReadsInFlight", u32::MAX as u64),
        ("maxWritesInFlight", u32::MAX as u64),
        ("maxQueued", 1024),
        ("maxWatches", 4096),
        ("storagePercent", 100),
        ("requestsPerSecond", 1_000_000_000),
        ("burst", 1_000_000_000),
    ] {
        let check = |v: Value| {
            let mut fields = json!({"requestsPerSecond":1});
            fields[name] = v;
            Proxy::anchors(&obj(fields))
        };
        check(json!(1)).unwrap();
        check(json!(max)).unwrap();
        for bad in json!([0, -1, max + 1, 1.5, "1", null, true]).as_array().unwrap() {
            assert!(check(bad.clone()).is_err(), "{name}: {bad}");
        }
    }
}

#[test]
fn request_bucket_refills_continuously_and_caps_idle_credit() {
    let start = Instant::now();
    let at = |ns| start + Duration::from_nanos(ns);
    let mut b = Bucket::new(3, 2, start);
    assert!(b.take(start) && b.take(start) && !b.take(start));
    // Neither failed nor successful takes discard fractional tokens.
    for ns in [333_333_334, 666_666_667, 1_000_000_000] {
        assert!(!b.take(at(ns - 1)));
        assert!(b.take(at(ns)));
    }
    let mut b = Bucket::new(600_000_000, 2, start);
    assert!(b.take(start) && b.take(start));
    for ns in 1..=5 {
        assert_eq!(b.take(at(ns)), matches!(ns, 2 | 4 | 5));
    }
    let mut b = Bucket::new(1_000_000_000, 1, start);
    assert!(b.take(start) && !b.take(start) && b.take(at(1)));
    let later = start + Duration::from_secs(86_400);
    assert!(b.take(later) && !b.take(later));
}

#[test]
fn controller_limits_share_replica_credit_and_leave_tenant_headroom() {
    let mut a =
        json!({"metadata":{"uid":"a"}, "spec":{"throughput":{"requestsPerSecond":8,"burst":8}}});
    let mut b = a.clone();
    b["metadata"]["uid"] = json!("b");
    let r = Registry::build([&a, &b].into_iter(), &Registry::default());
    assert!(r.tenants["a"].allow_controller("c"));
    a["spec"]["throughput"]["weight"] = json!(2);
    let r = Registry::build([&a, &b].into_iter(), &r);
    let tenant = &r.tenants["a"];
    let mut c = tenant.controllers.get().unwrap().lock().unwrap();
    let now = c.all.last;
    assert!(c.take("c", now) && !c.take("c", now));
    assert!(r.tenants["b"].allow_controller("c"));
    assert!(c.take("d", now) && c.take("d", now));
    assert!(!c.take("e", now));
    assert!(c.take("e", now + Duration::from_millis(251)));
    assert!(c.take("c", now + Duration::from_secs(31)));
    assert_eq!(c.scripts.len(), 1);

    let mut c = Controllers::new(None, now);
    for uid in ["a", "b"] {
        assert!((0..100).all(|_| c.take(uid, now)));
        assert!(!c.take(uid, now));
    }
    assert!(!c.take("c", now));
    a["spec"]["throughput"] = json!({"requestsPerSecond": 40_000});
    let r = Registry::build([&a].into_iter(), &r);
    let mut c = Controllers::new(r.tenants["a"].bucket.as_ref(), now);
    assert!((0..1000).all(|_| c.take("a", now)));
    assert!(!c.take("a", now));
    assert!(c.take("b", now));
}

#[test]
fn request_bucket_follows_uid_and_effective_rate_and_burst() {
    let mut a = json!({"metadata":{"uid":"a"},"spec":{"throughput":{"requestsPerSecond":11}}});
    let mut b = a.clone();
    b["metadata"]["uid"] = json!("b");
    let r = Registry::build([&a, &b].into_iter(), &Registry::default());
    let now = Instant::now();
    let take = |r: &Registry| r.tenants["a"].bucket.as_ref().unwrap().lock().unwrap().take(now);
    assert!(r.tenants["a"].allow_request());
    assert!(take(&r) && !take(&r)); // One left from the default burst of ceil(11/10).
    assert!(r.tenants["b"].allow_request());
    let rebuild = |a: &Value, old: &Registry| Registry::build(std::iter::once(a), old);
    a["spec"]["throughput"] = json!({"weight":2,"requestsPerSecond":11,"burst":2});
    let r = rebuild(&a, &r);
    assert_eq!(r.tenants["a"].throughput.weight, 2);
    assert!(!take(&r));
    a["spec"]["throughput"]["burst"] = json!(1);
    let r = rebuild(&a, &r);
    assert!(take(&r) && !take(&r));
    a["spec"]["throughput"]["requestsPerSecond"] = json!(1);
    let r = rebuild(&a, &r);
    assert!(take(&r) && !take(&r));
    a["spec"] = json!({});
    let r = rebuild(&a, &r);
    assert!(r.tenants["a"].bucket.is_none());
}

#[test]
fn shared_subject_policy_edit_with_rotation_and_removal() {
    let dir = tls::dir("tenant-policy");
    let ca = || {
        tls::ca(&dir, "cluster");
        std::fs::read_to_string(dir.join("cluster.crt")).unwrap()
    };
    let mut a = json!({"metadata":{"uid":"a"},"spec":{"clientCA":ca()}});
    let mut b = json!({"metadata":{"uid":"b"},"spec":{
        "frontProxy":{"caBundle":ca(),"allowedNames":["proxy"]},"clientCA":ca()}});
    let c = json!({"metadata":{"uid":"c"},"spec":{"clientCA":ca(),"cell":1}});
    let mut r = Registry::build([&a, &b, &c].into_iter(), &Registry::default());
    let policy = r.tenants["a"].credentials[0].clone();
    let proxy = r.tenants["b"].credentials[0].clone();
    let direct = r.tenants["b"].credentials[1].clone();
    let removed = r.tenants["c"].credentials[0].clone();

    a["spec"]["throughput"] = json!({"weight":4});
    b["spec"]["frontProxy"]["caBundle"] = json!(ca());
    let delta = Registry::build([&b, &a].into_iter(), &r);
    assert!(r.update(["a", "b", "c"].map(String::from).iter(), delta, 2));
    assert_eq!(r.current_tenant(&policy).unwrap().throughput.weight, 4);
    assert_eq!((r.membership(0), r.membership(1)), (0, 2));
    assert!(!r.current(&proxy) && !r.current(&removed));
    // Only the new credential is appended, even when both methods share a subject.
    assert_eq!(r.subjects.len(), 1);
    let ps = r.subjects.values().next().unwrap();
    assert_eq!(ps.len(), 3);
    assert!(Arc::ptr_eq(&ps[0], &policy) && Arc::ptr_eq(&ps[1], &direct));
    assert!(r.current(&ps[2]) && ps[2].allows("proxy"));
    assert_eq!(r.keys.len(), 3);
    assert!(r.keys.values().all(|ps| ps.len() == 1 && r.current(&ps[0])));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn independent_tenant_credentials_and_revocation() {
    let dir = tls::dir("tenant-auth");
    tls::ca(&dir, "front");
    tls::ca(&dir, "client");
    tls::cert(&dir, "front", "proxy", "aggregator");
    tls::cert_with(
        &dir,
        "client",
        "user",
        "/CN=alice/O=system:masters/O=ops",
        "extendedKeyUsage=clientAuth",
    );
    let pem = |name: &str| std::fs::read_to_string(dir.join(format!("{name}.crt"))).unwrap();
    let mut obj = json!({"metadata":{"uid":"t","resourceVersion":"1"},"spec":{
        "throughput":{"requestsPerSecond":1},
        "frontProxy":{"caBundle":pem("front"),"allowedNames":["aggregator"]},
        "clientCA":pem("client")}});
    let anchors = Proxy::anchors(&obj).unwrap();
    assert_eq!(anchors.len(), 2);
    let build = |o: &Value, old: &Registry| Registry::build(std::iter::once(o), old);
    let r = build(&obj, &Registry::default());
    let bucket = r.tenants["t"].bucket.clone().unwrap();
    assert!(r.check_reserved(&Reserved { anchors, ..Default::default() }).is_err());
    let leaf = |name| CertificateDer::from_pem_slice(pem(name).as_bytes()).unwrap();
    let user = leaf("user");
    let now = UnixTime::now();
    let direct = r.resolve(&user, &[], now).unwrap().unwrap();
    let proxy = r.resolve(&leaf("proxy"), &[], now).unwrap().unwrap();
    assert!(direct.is_direct() && proxy.allows("aggregator"));
    let mut headers = HeaderMap::new();
    headers.insert("x-remote-user", "admin".parse().unwrap());
    assert!(direct.identity(&headers).is_none());
    let cert = authn::identity(&user);
    let id = authn::authenticate(&mut headers, Some(&direct), Some(&cert)).unwrap();
    assert_eq!(id.user, "mtls:alice");
    assert_eq!(id.groups, ["mtls:system:masters", "mtls:ops"]);
    assert!(headers.is_empty());
    assert!(authn::authenticate(&mut headers, Some(&direct), Some(&Identity::default())).is_none());

    obj["metadata"]["resourceVersion"] = json!("2");
    obj["spec"]["limits"] = json!({"objects":42});
    obj["spec"]["throughput"]["maxQueued"] = json!(1024);
    let mut r = r;
    let uid = String::from("t");
    r.update(std::iter::once(&uid), build(&obj, &r), 2);
    assert_eq!(r.tenants["t"].objects, Some(42));
    assert_eq!(r.current_tenant(&direct).unwrap().throughput.max_queued, 1024);
    assert_eq!(r.membership(0), 0);
    assert!(r.current(&direct) && r.current(&proxy));
    obj["metadata"]["resourceVersion"] = json!("3");
    obj["spec"]["frontProxy"]["allowedNames"] = json!(["replacement"]);
    r.update(std::iter::once(&uid), build(&obj, &r), 3);
    assert!(r.current(&direct) && !r.current(&proxy));
    assert!(r.resolve(&leaf("proxy"), &[], now).unwrap().unwrap().allows("replacement"));
    obj["metadata"]["deletionTimestamp"] = json!("now");
    assert!(!build(&obj, &r).current(&direct));
    obj["metadata"] = json!({"uid":"t","resourceVersion":"4"});
    obj["spec"].as_object_mut().unwrap().remove("clientCA");
    r.update(std::iter::once(&uid), build(&obj, &r), 4);
    assert!(Arc::ptr_eq(&bucket, r.tenants["t"].bucket.as_ref().unwrap()));
    assert!(!r.current(&direct) && r.resolve(&user, &[], now).unwrap().is_none());
    r.update(std::iter::once(&uid), Registry::default(), 5);
    assert_eq!((r.membership(0), r.membership(1)), (5, 0));
    assert!(r.resolve(&leaf("proxy"), &[], now).unwrap().is_none());
    assert!(r.subjects.is_empty() && r.keys.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reissued_ca_keys_and_ambiguous_chains_are_rejected() {
    let dir = tls::dir("tenant-chains");
    tls::ca(&dir, "root");
    tls::ca(&dir, "client");
    tls::cert(&dir, "client", "user", "alice");
    // A second certificate for the client CA key, this time signed by the proxy CA.
    tls::sh(
        &dir,
        "openssl req -new -key client.key -subj /CN=client -out client.csr
        printf 'basicConstraints=critical,CA:TRUE\\n' > cross.ext
        openssl x509 -req -in client.csr -CA root.crt -CAkey root.key -CAcreateserial \
        -days 1 -extfile cross.ext -out cross.crt 2>/dev/null",
    );
    let pem = |name: &str| std::fs::read_to_string(dir.join(format!("{name}.crt"))).unwrap();
    let mut obj = json!({"metadata":{"uid":"t"},"spec":{
        "frontProxy":{"caBundle":pem("cross"),"allowedNames":["alice"]},
        "clientCA":pem("client")}});
    assert!(Proxy::anchors(&obj).is_err());
    obj["spec"]["frontProxy"]["caBundle"] = json!(pem("root"));
    let r = Registry::build(std::iter::once(&obj), &Registry::default());
    let leaf = CertificateDer::from_pem_slice(pem("user").as_bytes()).unwrap();
    let cross = certificates(&pem("cross")).unwrap();
    assert!(r.resolve(&leaf, &cross, UnixTime::now()).is_err());
    let other = json!({"metadata":{"uid":"other"},"spec":{"clientCA":pem("client")}});
    let duplicates = Registry::build([&obj, &other].into_iter(), &r);
    assert!(duplicates.check_reserved(&Reserved::default()).is_err());
    assert!(duplicates.resolve(&leaf, &[], UnixTime::now()).is_err());

    let tenant = Registry::build(std::iter::once(&other), &r);
    let mut cv = ClientAuth {
        registry: watch::channel(Arc::new(tenant)).1,
        direct: Some(authn::verifier(&certificates(&pem("root")).unwrap()).unwrap()),
        services: None,
        peer: None,
    };
    assert!(cv.classify(&leaf, &[], UnixTime::now()).unwrap().is_some());
    assert!(cv.classify(&leaf, &cross, UnixTime::now()).is_err());
    cv.peer = cv.direct.take();
    assert!(cv.classify(&leaf, &cross, UnixTime::now()).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
