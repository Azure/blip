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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn reporter_throttles_changes_but_not_clears_or_new_ownership() {
    let (client, _, _) = crate::peer::peer().await;
    let (tx, rx) = watch::channel(Status::new(
        "10".into(),
        json!({"2":"old", "3":"another worker", "t/2":"another instance"}),
    ));
    let mut reporter = Reporter::new(
        &Handle::current(),
        1,
        ("jobs".into(), String::new(), false),
        &client,
        rx,
    );
    let held = (1 << 1) | (1 << 2);
    let mut failing = HashMap::from([
        ("z".into(), (1, "last".into())),
        ("a".into(), (1, "first".into())),
        ("b".into(), (3, "unheld".into())),
    ]);
    assert_eq!(
        reporter.patch(held, &failing),
        Some((
            held,
            json!({
                "metadata":{"resourceVersion":"10"},
                "status":{"errors":{"1":"a: first (and 1 more)","2":null}}
            })
        ))
    );
    tx.send_replace(Status::new(
        "11".into(),
        json!({"1":"a: first (and 1 more)"}),
    ));
    failing.remove("z");
    assert!(reporter.patch(held, &failing).is_none());
    tokio::time::advance(RESEND).await;
    let (_, body) = reporter.patch(held, &failing).unwrap();
    assert_eq!(body["status"]["errors"], json!({"1":"a: first"}));
    let (_, body) = reporter.patch(held, &HashMap::new()).unwrap();
    assert_eq!(body["status"]["errors"], json!({"1":null}));
    assert!(reporter.patch(held, &HashMap::new()).is_none());
    assert!(reporter.patch(0, &HashMap::new()).is_none());
    assert!(reporter.patch(held, &HashMap::new()).is_some());
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn home_reporter_retries_conflicted_tenant_slots_from_latest_rv() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Response;

    let (client, _, mut calls) = crate::peer::peer().await;
    let snapshot = |rv: &str| {
        Status::new(
            rv.into(),
            json!({
                "t/63":"old shard", "other/63":"untouched", "7":"platform",
                "t/64":"out of range", "t/03":"noncanonical", "t/4":false, "tt/1":"other tenant"
            }),
        )
    };
    let (tx, rx) = watch::channel(snapshot("41"));
    let mut reporter = Reporter::new(
        &Handle::current(),
        7,
        ("jobs".into(), "t".into(), true),
        &client.tenant("t"),
        rx,
    );
    reporter.fatal = Some("bad script".into());
    let failing = HashMap::new();
    assert!(reporter.patch(1 << 63, &failing).is_none());
    let test = async {
        reporter.status(1 << 7, &failing);
        let (req, reply) = calls.recv().await.unwrap();
        assert_eq!(req.method(), "PATCH");
        assert_eq!(
            req.uri().path(),
            "/apis/mortise.tenon.io/v1alpha1/controllers/jobs"
        );
        assert_eq!(req.headers()["tenon-scope"], "platform");
        assert_eq!(req.headers()["content-type"], MERGE_PATCH);
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            json!({
                "metadata":{"resourceVersion":"41"},
                "status":{"errors":{"t/7":"bad script", "t/63":null}}
            })
        );
        tx.send_replace(snapshot("42"));
        assert!(reporter.patch(1 << 7, &failing).is_none());
        reply
            .send(
                Response::builder()
                    .status(409)
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .unwrap(),
            )
            .unwrap();
        loop {
            tokio::task::yield_now().await;
            if let Some((_, retry)) = reporter.patch(1 << 7, &failing) {
                assert_eq!(retry["metadata"]["resourceVersion"], "42");
                assert_eq!(retry["status"], body["status"]);
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), test)
        .await
        .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod transactions {
    use super::*;

    fn job(script: &Script, tx: Transaction) -> Job {
        let host = script.host();
        Job {
            thread: script.start().unwrap(),
            key: "p".into(),
            transaction: Some(Box::new(tx)),
            req: None,
            budget: host.budget.map(|_| 0),
            yielded: None,
            io: (!host.streams.is_empty()).then(|| {
                Box::new(JobIo {
                    waker: Waker::noop().clone(),
                    lease: None,
                    read: None,
                    pending: None,
                })
            }),
        }
    }

    fn step(script: &Script, job: &mut Job, rows: Option<&mut [Value]>) -> Step {
        match Interpreter::step(script, job, rows.map(Ok), &mut Effects::default()) {
            Ok(step) => step,
            Err(Failure::Other(m)) => panic!("{m}"),
            Err(Failure::Request(e)) => panic!("{e}"),
        }
    }

    #[tokio::test]
    async fn interleaved_guest_jobs_keep_their_own_quota_and_restore_the_transaction_on_error() {
        let (_, client, _) = crate::peer::peer().await;
        let mut host = Host::new(vec!["jobs".into()]);
        host.budget = Some(0);
        let s = Script::new(
            "jobs",
            r#"
            function reconcile(k)
              if k == 'full' then
                for i = 1,127 do expect('jobs', 'j'..i, i) end
              end
              get('jobs', k)
              patch('jobs', k, {ready=true})
              delete('jobs', 'other')
            end"#,
            host,
            1 << 20,
            Duration::from_secs(1),
        )
        .unwrap();
        let start = |key: &str| {
            let mut tx = client.begin();
            let api = Api::<Obj>::new(&client, "v1", "jobs");
            tx.expect(&api, &(String::new(), "j1".into()), "1").unwrap();
            let mut j = job(&s, tx);
            j.key = key.into();
            assert!(matches!(step(&s, &mut j, None), Step::Read(_)));
            assert!(s.host().active.is_none());
            j
        };
        let mut full = start("full");
        let mut fresh = start("fresh");
        assert!(full.budget.unwrap() > fresh.budget.unwrap());
        let reply = || json!({"object":{"ready":false},"resourceVersion":"2"});
        let result = Interpreter::step(
            &s,
            &mut full,
            Some(Ok(&mut [reply()])),
            &mut Effects::default(),
        );
        assert!(
            matches!(result, Err(Failure::Other(e)) if e.contains("too many writes or expectations"))
        );
        assert_eq!(full.transaction.unwrap().intent_count(), 128);
        assert!(s.host().active.is_none());
        assert!(s.host().request.is_none());
        let Step::Commit(tx) = step(&s, &mut fresh, Some(&mut [reply()])) else {
            panic!()
        };
        assert_eq!(tx.intent_count(), 3);
        assert!(s.host().active.is_none());
    }

    #[tokio::test]
    async fn large_final_inventory_moves_originals_before_nested_calls() {
        let (_, client, _) = crate::peer::peer().await;
        let mut tx = client.begin();
        // Seed the interpreter's two watch indices with previously cached versions.
        let api = |name| Api::<Obj>::new(&client, "v1", name);
        tx.expect(&api("pools"), &("".into(), "p".into()), "5")
            .unwrap();
        tx.expect(&api("vms"), &("ns".into(), "vm1".into()), "7")
            .unwrap();
        let s = Script::new(
            "pool",
            r#"
            function reconcile(k)
              local p, vms = reads({"get", "pools", k}, {"peek", "list", "vms", "pool", k})
              assert(p.ready and #vms == 5001 and key(vms[1]) == "ns/vm1" and key(vms[5001]) == "last")
              for i = 1, 5000 do assert(vms[i].spec.n == i) end
              vms[1].metadata.resourceVersion = "99"
              vms[1].spec.n = 42
              patch("vms", "ns/vm1", {spec = {n = 1}})
              vms[5001].metadata.deletionTimestamp = nil
              delete("vms", "last")
              local empty = list("vms", "pool", get("pools", "other").name)
              assert(type(empty) == "table" and #empty == 0)
              assert(p.ready and vms[1].spec.n == 42)
            end"#,
            Host::new(vec!["pools".into(), "vms".into()]),
            32 << 20,
            Duration::from_secs(2),
        ).unwrap();
        let mut job = job(&s, tx);
        let Step::Read(items) = step(&s, &mut job, None) else {
            panic!()
        };
        assert_eq!(items[0]["name"], "p");
        assert_eq!(items[1]["index"], "pool");
        let mut originals = Vec::new();
        for page in 0..10 {
            let mut rows = Vec::new();
            if page == 0 {
                rows.push(json!({"object":{"ready":true},"resourceVersion":"5"}));
            }
            let mut row = json!({"resourceVersion":"9","continue":format!("c{page}")});
            row["items"] = Value::Array((1..=500).map(|i| {
                let n = page * 500 + i;
                json!({"metadata":{"namespace":"ns","name":format!("vm{n}"),"resourceVersion":"7"},"spec":{"n":n}})
            }).collect());
            originals.push(
                row["items"][0]["metadata"]["name"]
                    .as_str()
                    .unwrap()
                    .as_ptr(),
            );
            rows.push(row);
            let Step::Read(items) = step(&s, &mut job, Some(&mut rows)) else {
                panic!()
            };
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["continue"], format!("c{page}"));
            assert_eq!(items[0]["resourceVersion"], "9");
        }
        let mut rows = [
            json!({"items":[{"metadata":{"name":"last","resourceVersion":"9","deletionTimestamp":"now"}}]}),
        ];
        let Step::Read(items) = step(&s, &mut job, Some(&mut rows)) else {
            panic!()
        };
        assert_eq!(items[0]["name"], "other");
        let buf = job.transaction.as_mut().unwrap().buffer();
        assert_eq!(buf.seen.len(), 5002);
        assert!(
            buf.writes.is_empty(),
            "both mutations were no-ops against the originals"
        );
        assert_eq!(
            buf.seen[&(1, "ns/vm1".into())].as_ref().unwrap()["metadata"]["resourceVersion"],
            "7"
        );
        for (page, ptr) in originals.into_iter().enumerate() {
            let key = format!("ns/vm{}", page * 500 + 1);
            let original = buf.seen[&(1, key)].as_ref().unwrap();
            assert_eq!(
                original["metadata"]["name"].as_str().unwrap().as_ptr(),
                ptr,
                "copied page {page}"
            );
        }
        let mut rows = [json!({"object":{"name":"other-pool"},"resourceVersion":"6"})];
        let Step::Read(items) = step(&s, &mut job, Some(&mut rows)) else {
            panic!()
        };
        assert_eq!(items[0]["values"], json!(["other-pool"]));
        assert!(matches!(
            step(&s, &mut job, Some(&mut [json!({"items":[]})])),
            Step::Commit(_)
        ));
    }

    #[tokio::test]
    async fn mixed_stream_uses_its_own_parent_while_overlapping_lists_finish() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::Response;
        let (_, client, mut calls) = crate::peer::peer().await;
        let watches = serde_json::from_value::<Vec<tenon_client::runtime::WatchSpec>>(json!([
            {"name":"jobs","apiVersion":"v1","resource":"jobs"},
            {"name":"logs","apiVersion":"tenon.io/v1","resource":"tenonstreams","passive":true}
        ]))
        .unwrap();
        let mut host = Host::new(vec!["jobs".into(), "logs".into()]);
        host.bind_subresources(&watches, &client);
        let mut tx = client.begin();
        let api =
            |i: usize| Api::<Obj>::new(&client, &watches[i].api_version, &watches[i].resource);
        tx.expect(&api(0), &("".into(), "p".into()), "7").unwrap();
        tx.expect(&api(1), &("ns".into(), "log".into()), "5")
            .unwrap();
        let s = Script::new(
            "jobs",
            r#"
            function reconcile(k)
              local a, page, log, b, missing = reads(
                {"peek", "list", "jobs", "a"},
                {"stream", "logs", "ns/log", {uid="new"}},
                {"peek", "get", "logs", "ns/log"},
                {"list", "jobs", "b"},
                {"get", "jobs", "absent"})
              assert(#a == 1 and a[1].n == 1 and #b == 1 and b[1].n == 2)
              assert(page.code == 410 and log.metadata.uid == "new" and missing == nil)
              a[1].metadata.resourceVersion = "99"
              patch("jobs", k, {n=2})
            end"#,
            host,
            1 << 20,
            Duration::from_secs(1),
        )
        .unwrap();
        let mut job = job(&s, tx);
        let Step::Read(items) = step(&s, &mut job, None) else {
            panic!()
        };
        assert_eq!(items.len(), 5);
        let mut rows = [
            json!({"resourceVersion":"11","continue":"more","items":[{"metadata":{"name":"p","resourceVersion":"7"},"n":1}]}),
            json!({"resourceVersion":"5","object":{"metadata":{"uid":"old"}}}),
            json!({"resourceVersion":"6","object":{"metadata":{"uid":"new"}}}),
            json!({"resourceVersion":"12","items":[{"metadata":{"name":"p","resourceVersion":"8"},"n":2}]}),
            json!({"resourceVersion":"0"}),
        ];
        let Step::Read(items) = step(&s, &mut job, Some(&mut rows)) else {
            panic!()
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["index"], "a");
        assert!(matches!(step(&s, &mut job, None), Step::Reading));
        let Step::Commit(tx) = step(&s, &mut job, Some(&mut [json!({"items":[]})])) else {
            panic!()
        };
        let api = async {
            let (req, reply) = calls.recv().await.unwrap();
            assert!(req.uri().path().ends_with("/transactions"));
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let txn: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                txn["reads"],
                json!([
                    {"apiVersion":"tenon.io/v1","resource":"tenonstreams","namespace":"ns","name":"log","resourceVersion":"5"},
                    {"apiVersion":"v1","resource":"jobs","index":"b","values":[],"resourceVersion":"12"},
                    {"apiVersion":"v1","resource":"jobs","name":"absent","resourceVersion":"0"},
                    {"apiVersion":"v1","resource":"jobs","name":"p","resourceVersion":"7"}
                ])
            );
            assert_eq!(txn["writes"][0]["patch"], json!({"n":2}));
            reply
                .send(Response::new(Full::new(Bytes::from_static(b"{}"))))
                .unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(tx.commit(), api).0.unwrap();
        })
        .await
        .unwrap();
    }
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
