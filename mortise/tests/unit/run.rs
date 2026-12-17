use super::*;
use tenon_client::WatchPartition;

fn fleet_plan(raw: &Value) -> fleet::Plan {
    let Mode::Fleet(plan) = parse(raw).unwrap().mode else {
        panic!("not fleet")
    };
    plan
}

#[test]
fn process_fleet_enables_tenants_but_does_not_choose_the_script_api() {
    let mut raw =
        json!({"watches":[{"name":"jobs","apiVersion":"v1","resource":"jobs","scope":"all"}]});
    let mode = |raw: &Value, enabled, serving| {
        parse(raw)?
            .for_process("jobs", enabled, serving)
            .map(|s| s.mode)
    };
    assert!(matches!(mode(&raw, true, true), Ok(Mode::Platform)));
    raw["perTenant"] = json!(true);
    raw["tenantSelector"] = json!({"team":"a"});
    for replay in [false, true] {
        raw["cellReplay"] = json!(replay);
        assert!(matches!(mode(&raw, false, false), Ok(Mode::Platform)));
        assert!(matches!(mode(&raw, true, false), Ok(Mode::PerTenant(_))));
    }
    let mut raw = json!({"fleet":true,"watches":raw["watches"]});
    assert!(
        mode(&raw, false, false)
            .unwrap_err()
            .contains("fleet = true")
    );
    assert_eq!(fleet_plan(&raw).placement, fleet::Placement::Elected);
    raw["serve"] = json!(true);
    assert!(matches!(mode(&raw, true, false), Ok(Mode::Inactive)));
    assert!(
        mode(&raw, false, true)
            .unwrap_err()
            .contains("fleet = true")
    );
    assert!(
        matches!(mode(&raw, true, true), Ok(Mode::Fleet(plan)) if plan.placement == fleet::Placement::Serving)
    );
}

#[test]
fn conflicting_or_unused_fields_fail_before_selecting_instances() {
    let watches = json!([
        {"name":"jobs", "apiVersion":"v1", "resource":"jobs", "scope":"all"},
        {"name":"hosts", "apiVersion":"v1", "resource":"hosts"}
    ]);
    for (mut spec, field) in [
        (json!({"serve":true}), "serve"),
        (json!({"tenantSelector":{"team":"a"}}), "tenantSelector"),
        (
            json!({"fleet":true,"tenantSelector":{"team":"a"}}),
            "tenantSelector",
        ),
        (json!({"fleet":true,"perTenant":true}), "perTenant"),
        (json!({"fleet":true,"cellReplay":true}), "cellReplay"),
        (
            json!({"fleet":true,"serve":true,"homeShard":2}),
            "homeShard",
        ),
        (json!({"homeShard":64}), "homeShard"),
    ] {
        spec["watches"] = watches.clone();
        assert!(parse(&spec).unwrap_err().contains(field), "{spec}");
    }
    let mut spec = json!({"fleet":true,"watches":watches});
    spec["watches"][1]["platform"] = json!(true);
    assert!(parse(&spec).unwrap_err().contains("platform"));
    spec["watches"][1]["platform"] = json!(false);
    spec["watches"][1]["passive"] = json!(true);
    for (field, value) in [
        ("selector", json!("team=a")),
        ("namespace", json!("team")),
        ("metadataOnly", json!(true)),
    ] {
        let mut invalid = spec.clone();
        invalid["watches"][1][field] = value;
        assert!(parse(&invalid).unwrap_err().contains(field), "{invalid}");
    }
    spec["watches"][0]["scope"] = json!("shard");
    assert!(parse(&spec).unwrap_err().contains("scope: all"));
    spec["fleet"] = json!(false);
    spec["homeShard"] = json!(0);
    assert!(parse(&spec).unwrap_err().contains("homeShard"));
}

#[test]
fn tenant_instances_require_opt_in_and_local_inventory() {
    let mut spec = json!({"perTenant":true,"watches":[
        {"name":"jobs", "apiVersion":"v1", "resource":"jobs"},
        {"name":"hosts", "apiVersion":"v1", "resource":"hosts", "platform":true}
    ]});
    assert!(parse(&spec).unwrap().tenants().is_none());
    spec["tenantSelector"] = json!({});
    assert!(parse(&spec).unwrap().tenants().is_none());
    spec["tenantSelector"] = json!({"fleet":"build", "enabled":"true"});
    let select = |spec: &Value, tenant: &Obj| {
        parse(spec)
            .unwrap()
            .tenants()
            .unwrap()
            .select(&Tenant::live(tenant.clone())?)
    };
    let mut tenant: Obj = serde_json::from_value(json!({
        "metadata":{"uid":"a","labels":{"fleet":"build"}}, "spec":{"cell":0}
    }))
    .unwrap();
    assert_eq!(select(&spec, &tenant), None);
    tenant
        .metadata
        .labels
        .insert("enabled".into(), "true".into());
    assert_eq!(select(&spec, &tenant), Some(("a".into(), None)));
    tenant.rest["spec"] = json!({});
    assert_eq!(select(&spec, &tenant), None);
    tenant.rest["spec"]["cell"] = json!(1);
    assert_eq!(select(&spec, &tenant), None);
    spec["watches"][1]["platform"] = json!(false);
    assert_eq!(select(&spec, &tenant), Some(("a".into(), None)));
    tenant.metadata.deletion_timestamp = "now".into();
    assert_eq!(select(&spec, &tenant), None);
    spec["perTenant"] = json!(false);
    assert!(parse(&spec).is_err());
}

#[test]
fn passive_dependencies_keep_their_read_indices_and_need_an_active_primary() {
    let mut spec = json!({"watches":[
        {"name":"jobs", "apiVersion":"v1", "resource":"jobs"},
        {"name":"volumes", "apiVersion":"v1", "resource":"volumes", "passive":true},
        {"name":"hosts", "apiVersion":"v1", "resource":"hosts", "scope":"all"}
    ]});
    let parsed = parse(&spec).unwrap();
    assert!(parsed.watches[1].passive);
    assert_eq!(parsed.watches[2].name, "hosts");
    spec["watches"][0]["passive"] = json!(true);
    assert!(parse(&spec).unwrap_err().contains("primary"));
    // Cross-cell Lua chooses its own keys and has no automatic primary.
    spec["watches"][0]["scope"] = json!("all");
    spec["fleet"] = json!(true);
    let feeds = fleet_plan(&spec).feeds;
    assert_eq!(feeds.len(), 1);
    assert_eq!(feeds[0].index, 2);
}

#[test]
fn fleet_partition_is_per_active_watch() {
    let mut raw = json!({
        "fleet": true,
        "watches": [
            {"name":"jobs", "apiVersion":"v1", "resource":"jobs", "scope":"all", "partition":"uid"},
            {"name":"logs", "apiVersion":"v1", "resource":"logs", "passive":true},
            {"name":"tasks", "apiVersion":"v1", "resource":"tasks", "metadataOnly":true,
             "partition":"example.org/owner-hash"},
            {"name":"hosts", "apiVersion":"v1", "resource":"hosts"}
        ]
    });
    let uid = |shard, count| Some(WatchPartition::new(shard, count, None).unwrap());
    assert_eq!(fleet_plan(&raw).feeds[0].partition, uid(0, 1));
    raw["settings"] = json!({"count": 3});
    assert_eq!(fleet_plan(&raw).feeds[0].partition, uid(0, 3));
    raw["settings"]["shard"] = json!(2);
    let feeds = fleet_plan(&raw).feeds;
    assert_eq!(feeds.len(), 3);
    assert_eq!(feeds[0].partition, uid(2, 3));
    assert_eq!(feeds[1].index, 2);
    assert!(feeds[1].metadata_only);
    assert_eq!(
        feeds[1].partition,
        Some(WatchPartition::new(2, 3, Some("example.org/owner-hash")).unwrap())
    );
    assert_eq!(feeds[2].partition, None);
    raw["watches"][1]["partition"] = json!("uid");
    assert!(parse(&raw).unwrap_err().contains("passive"));
}

#[test]
fn only_partitioned_fleet_watches_require_shard_settings() {
    let mut raw = json!({
        "watches": [{"name":"jobs", "apiVersion":"v1", "resource":"jobs", "scope":"all"}],
        "settings": {"shard": "custom", "count": 0}
    });
    assert!(parse(&raw).unwrap_err().contains("spec.settings"));
    raw["fleet"] = json!(true);
    assert!(fleet_plan(&raw).feeds[0].partition.is_none());
    raw["watches"][0]["partition"] = json!("uid");
    for invalid in [
        json!({"count": 0}),
        json!({"shard": 1}),
        json!({"shard": 2, "count": 2}),
        json!({"shard": -1}),
        json!({"count": -1}),
        json!({"shard": "0"}),
        json!({"count": null}),
        json!({"count": 1.5}),
        json!({"count": 1u64 << 32}),
        json!({"shard": 1u64 << 32, "count": 2}),
    ] {
        raw["settings"] = invalid;
        assert!(parse(&raw).unwrap_err().contains("partition"), "{raw}");
    }
    raw["settings"] = json!({"shard": u32::MAX - 1, "count": u32::MAX});
    assert!(parse(&raw).is_ok());
    raw["fleet"] = json!(false);
    assert!(parse(&raw).unwrap_err().contains("spec.fleet"));
    raw["fleet"] = json!(true);
    for key in [
        json!(""),
        json!("hash"),
        json!("a/b/c"),
        json!(true),
        Value::Null,
    ] {
        raw["watches"][0]["partition"] = key;
        assert!(parse(&raw).unwrap_err().contains("partition"), "{raw}");
    }
}

#[test]
fn cell_replay_requires_a_tenant_local_singleton() {
    let spec = json!({
        "perTenant": true, "tenantSelector": {"fleet":"build"}, "cellReplay": true,
        "watches": [
            {"name":"jobs", "apiVersion":"v1", "resource":"jobs", "scope":"all"},
            {"name":"hosts", "apiVersion":"v1", "resource":"hosts"}
        ]
    });
    assert!(parse(&spec).is_ok());
    for (path, value) in [
        ("/perTenant", json!(false)),
        ("/tenantSelector", json!({})),
        ("/tenantSelector", Value::Null),
        ("/watches/0/scope", json!("shard")),
    ] {
        let mut invalid = spec.clone();
        *invalid.pointer_mut(path).unwrap() = value;
        assert!(parse(&invalid).unwrap_err().contains("cellReplay"));
    }
    let mut invalid = spec;
    invalid["watches"][1]["platform"] = json!(true);
    assert!(parse(&invalid).unwrap_err().contains("cellReplay"));
    invalid["cellReplay"] = json!(false);
    assert!(parse(&invalid).is_ok());
}

#[test]
fn cell_replay_pins_the_matching_live_uid_and_cell() {
    let spec = json!({
        "perTenant": true, "tenantSelector": {"fleet":"build"}, "cellReplay": true,
        "watches": [{"name":"jobs", "apiVersion":"v1", "resource":"jobs", "scope":"all"}]
    });
    let spec = parse(&spec).unwrap();
    let select = |t: &Obj| spec.tenants().unwrap().select(&Tenant::live(t.clone())?);
    let mut t: Obj = serde_json::from_value(json!({
        "metadata":{"name":"worker", "uid":"a", "labels":{"fleet":"build"}}, "spec":{}
    }))
    .unwrap();
    assert_eq!(select(&t), None);
    t.rest["spec"]["cell"] = json!(1u64 << 32);
    assert_eq!(select(&t), None);
    t.rest["spec"]["cell"] = json!(0);
    assert_eq!(select(&t), Some(("a".into(), Some(0))));
    t.metadata.uid.clear();
    assert_eq!(select(&t), None);
    t.metadata.uid = "b".into();
    t.rest["spec"]["cell"] = json!(3);
    assert_eq!(select(&t), Some(("b".into(), Some(3))));
    t.metadata.deletion_timestamp = "now".into();
    assert_eq!(select(&t), None);
    t.metadata.deletion_timestamp.clear();
    t.metadata.labels.clear();
    assert_eq!(select(&t), None);
}

#[test]
fn timings_only_report_busy_or_delayed_intervals_and_conflicts() {
    let mut t = Timings::default();
    let tick = |n| Duration::from_secs(n);
    let now = Instant::now();
    assert!(t.summary(now).is_none());
    for _ in 0..6 {
        t.callback(Duration::from_millis(100));
    }
    let busy = t.summary(now + tick(1)).unwrap();
    assert!(busy.contains("callback_total_ms=600 callback_max_ms=100"));
    assert!(t.summary(now + tick(2)).is_none());
    assert!(
        t.summary(now + tick(5))
            .unwrap()
            .contains("tick_gap_ms=3000")
    );
    t.conflicts = 2;
    assert!(t.summary(now + tick(6)).unwrap().contains("read_409=2"));
    assert!(t.summary(now + tick(7)).is_none());
}

#[test]
fn inventory_waits_for_other_lists() {
    use tenon_client::runtime::Part;
    let lists = (0..2)
        .map(|at| Part {
            at,
            req: Req::List(at, json!({}), Vec::new()),
            cond: false,
        })
        .collect();
    let mut req = Req::Reads(lists, vec![None, None]);
    let host = json!({"metadata":{"name":"h"}});
    let mut rows = [
        json!({"items":[],"continue":"more"}),
        json!({"items":[host]}),
    ];
    assert!(inventory(&mut req, &mut rows).is_none());
    rows[0]["continue"] = Value::Null;
    assert_eq!(inventory(&mut req, &mut rows), Some((1, 1, vec![host])));
    assert_eq!(rows[1]["items"], json!([]));
}

#[test]
fn paged_inventory_preserves_reads_and_originals() {
    let host = Host::new(vec!["pools".into(), "vms".into()], vec![false; 2], false);
    let s = Script::new(
        "pool",
        r#"
        function reconcile(k)
          local p, vms = reads({"get", "pools", k}, {"peek", "list", "vms", "pool", k})
          assert(p.ready and #vms == 2 and key(vms[1]) == "ns/a" and key(vms[2]) == "b")
          vms[1].metadata.resourceVersion = "99"
          patch("vms", "ns/a", {spec = {n = 1}})
          delete("vms", "b")
        end"#,
        host,
        1 << 20,
        Duration::from_secs(1),
    )
    .unwrap();
    let t = s.start().unwrap();
    s.host().reconciling = true;
    assert!(
        !s.resume_read(&t, vec![Some("p".into())], false, None, None)
            .unwrap()
    );
    let Some(Req::Reads(mut parts, mut vals)) = s.host().req.take() else {
        panic!()
    };
    // The get is done. Only the list needs another page.
    parts.remove(0);
    vals[0] = Some(json!({"ready":true}));
    let first =
        json!({"metadata":{"namespace":"ns","name":"a","resourceVersion":"7"},"spec":{"n":1}});
    let last = json!({"metadata":{"name":"b","resourceVersion":"9","deletionTimestamp":"now"}});
    let Req::List(_, _, items) = &mut parts[0].req else {
        panic!()
    };
    items.push(first.clone());
    let mut req = Req::Reads(parts, vals);
    let mut rows = [json!({"items":[last],"continue":"next"})];
    assert!(inventory(&mut req, &mut rows).is_none());
    rows[0]["continue"] = Value::Null;
    let inv = inventory(&mut req, &mut rows);
    assert_eq!(rows[0]["items"], json!([]));
    let Req::Reads(_, mut vals) = req else {
        panic!()
    };
    vals[1] = Some(json!([]));
    assert!(s.resume_read(&t, vals, false, inv, None).unwrap());
    let h = s.host();
    assert_eq!(h.tx.seen[&(1, "ns/a".into())], Some(first));
    assert_eq!(h.tx.seen[&(1, "b".into())], Some(last));
    assert!(h.tx.writes.is_empty());
}

#[test]
fn parses_specs() {
    let spec = |v: Value| parse(&v).map(|s| s.watches.len());
    let w = |name: &str, scope: &str| json!({"name": name, "apiVersion": "v1", "resource": "things", "scope": scope});
    assert_eq!(
        spec(json!({"watches": [w("a", "shard"), w("b", "all")]})),
        Ok(2)
    );
    assert_eq!(spec(json!({"watches": [w("a", "")]})), Ok(1));
    let e = spec(json!({"watches": []})).unwrap_err();
    assert_eq!(e, "spec.watches is empty");
    let e = spec(json!({"watches": [w("a", "shard"), w("a", "all")]})).unwrap_err();
    assert!(e.contains("two watches are named \"a\""), "{e}");
    let e = spec(json!({"watches": [w("a", "some")]})).unwrap_err();
    assert!(e.contains("scope must be shard or all"), "{e}");
    let e = spec(json!({"watches": [{"name": "a"}]})).unwrap_err();
    assert!(e.contains("apiVersion"), "{e}");
    let mut primary = w("a", "all");
    primary["platform"] = true.into();
    let e = spec(json!({"watches": [primary]})).unwrap_err();
    assert!(e.contains("primary"), "{e}");
}
