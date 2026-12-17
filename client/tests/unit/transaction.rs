use super::*;

#[test]
fn merges() {
    let mut doc = json!({"a": {"b": 1, "c": 2}, "d": [1], "e": 3});
    let mut p = json!({"a": {"b": null}, "d": [2]});
    fold(&mut p, &json!({"a": {"x": {"y": 1}}, "e": null}));
    assert_eq!(
        p,
        json!({"a": {"b": null, "x": {"y": 1}}, "d": [2], "e": null})
    );
    merge(&mut doc, &p);
    assert_eq!(doc, json!({"a": {"c": 2, "x": {"y": 1}}, "d": [2]}));
    for p in [
        json!({"a": {"c": 2, "z": null}, "d": [2]}),
        json!({"a": {"c": 3}}),
        json!({"a": {"c": {}}}),
        json!({"a": {"c": null}}),
        json!({"b": {"z": null}}),
        json!({"d": []}),
        json!({"a": 1}),
        json!({}),
    ] {
        let mut d = doc.clone();
        merge(&mut d, &p);
        assert_eq!(alters(&doc, &p), d != doc, "{p}");
    }
}

#[test]
fn keys() {
    assert_eq!(key_of("", "n"), "n");
    assert_eq!(key_of("ns", "n"), "ns/n");
    assert_eq!(split("ns/n"), ("ns".into(), "n".into()));
    assert_eq!(split("n"), ("".into(), "n".into()));
}

fn watch(name: &str) -> WatchSpec {
    WatchSpec {
        platform: false,
        passive: false,
        delegated: false,
        name: name.into(),
        api_version: "v1".into(),
        resource: name.into(),
        namespace: String::new(),
        selector: String::new(),
        scope: String::new(),
        scoped: false,
        shards: u64::MAX,
    }
}

#[test]
fn passive_reads_condition_other_writes_but_are_read_only() {
    let mut volume = watch("volumes");
    volume.passive = true;
    let watches = [watch("snapshots"), volume];
    let get = Req::Get(vec![(1, "ns/v".into())]);
    assert_eq!(read_items(&watches, &get)[0]["resource"], "volumes");
    let mut reads = vec![];
    let mut named = HashMap::new();
    let mut seen = HashMap::new();
    let mut result = vec![None];
    gather_reads(
        &watches,
        &mut reads,
        &mut named,
        &mut seen,
        vec![Part {
            at: 0,
            req: get,
            cond: true,
        }],
        &mut [json!({"resourceVersion":"8","object":{"spec":{"size":7}}})],
        &mut result,
    )
    .unwrap();
    assert_eq!(result[0].as_ref().unwrap()["spec"]["size"], 7);
    let mut commit = |w, op| {
        commit_items(
            &watches,
            &mut reads,
            &mut named,
            &seen,
            vec![],
            BTreeMap::from([((w, "ns/s".into()), op)]),
            "ns/s",
        )
    };
    let (writes, _) = commit(0, Op::Patch(json!({"status":{"size":7}}))).unwrap();
    assert_eq!(writes[0]["resource"], "snapshots");
    for op in [Op::Delete, Op::Create(json!({})), Op::Patch(json!({}))] {
        assert!(commit(1, op).unwrap_err().contains("read-only"));
    }
    assert_eq!(
        reads,
        vec![
            json!({"apiVersion":"v1","resource":"volumes","namespace":"ns","name":"v","resourceVersion":"8"})
        ]
    );
}

#[test]
fn platform_inventory_conditions_reads_but_cannot_be_written() {
    let mut hosts = watch("hosts");
    hosts.platform = true;
    assert!(item(&hosts, "h").get("platform").is_none());
    hosts.delegated = true;
    let watches = [watch("guests"), hosts];
    let delete = |w| {
        let mut reads = Vec::new();
        let (writes, _) = commit_items(
            &watches,
            &mut reads,
            &mut HashMap::new(),
            &HashMap::new(),
            vec![((1, "h".into()), "5".into())],
            BTreeMap::from([((w, "other".into()), Op::Delete)]),
            "",
        )?;
        Ok::<_, String>((reads, writes))
    };
    let (reads, writes) = delete(0).unwrap();
    assert_eq!(reads[0]["platform"], true);
    assert_eq!(reads[0]["resourceVersion"], "5");
    assert!(writes[0].get("platform").is_none());
    assert!(delete(1).unwrap_err().contains("read-only"));
}

#[test]
fn gathers_batched_reads() {
    let watches = [watch("a"), watch("b")];
    let (mut conds, mut named, mut seen) = (Vec::new(), HashMap::new(), HashMap::new());
    let subs = vec![
        Part {
            at: 0,
            req: Req::Get(vec![(0, "p".into())]),
            cond: true,
        },
        Part {
            at: 1,
            req: Req::List(1, json!({"index": "by-owner", "values": ["k"]}), Vec::new()),
            cond: true,
        },
    ];
    let mut vals = vec![None, None];
    let mut reads = [
        json!({"resourceVersion": "5", "object": {"metadata": {"name": "p"}}}),
        json!({"resourceVersion": "9", "items": [
            {"metadata": {"namespace": "ns", "name": "one"}}]}),
    ];
    let next = gather_reads(
        &watches, &mut conds, &mut named, &mut seen, subs, &mut reads, &mut vals,
    )
    .unwrap();
    assert!(next.is_empty());
    assert_eq!(vals[0], Some(json!({"metadata": {"name": "p"}})));
    assert_eq!(
        vals[1],
        Some(json!([{"metadata": {"namespace": "ns", "name": "one"}}]))
    );
    assert_eq!(conds.len(), 2, "a get and a list are conditions");
    assert_eq!(conds[0]["resourceVersion"], "5");
    assert_eq!(conds[1]["resourceVersion"], "9");
    assert_eq!(
        seen[&(0, "p".to_string())].as_ref().unwrap()["metadata"]["name"],
        "p"
    );
    assert!(seen.contains_key(&(1, "ns/one".to_string())));

    // A list with another page is read again, then one value.
    let (mut conds, mut vals) = (Vec::new(), vec![None]);
    let subs = vec![Part {
        at: 0,
        req: Req::List(1, json!({"index": "by-owner", "values": ["k"]}), Vec::new()),
        cond: true,
    }];
    let mut reads = [json!({"resourceVersion": "9", "continue": "c", "items": [
        {"metadata": {"name": "one"}}]})];
    let next = gather_reads(
        &watches,
        &mut conds,
        &mut HashMap::new(),
        &mut HashMap::new(),
        subs,
        &mut reads,
        &mut vals,
    )
    .unwrap();
    assert_eq!(next.len(), 1);
    assert!(vals[0].is_none());
    let mut reads = [json!({"resourceVersion": "9", "items": [
        {"metadata": {"name": "two"}}]})];
    let next = gather_reads(
        &watches,
        &mut conds,
        &mut HashMap::new(),
        &mut HashMap::new(),
        next,
        &mut reads,
        &mut vals,
    )
    .unwrap();
    assert!(next.is_empty());
    let v = vals[0].as_ref().unwrap().as_array().unwrap();
    assert_eq!(v.len(), 2, "both pages");
    assert_eq!(conds.len(), 1);

    // A short reply is an error.
    let e = gather_reads(
        &watches,
        &mut Vec::new(),
        &mut HashMap::new(),
        &mut HashMap::new(),
        vec![Part {
            at: 0,
            req: Req::Get(vec![(0, "p".into())]),
            cond: true,
        }],
        &mut Vec::new(),
        &mut vec![None],
    );
    assert!(e.err().unwrap().contains("short reply"));
}

#[test]
fn peeks_without_conditioning() {
    let watches = [watch("a"), watch("b")];
    let (mut conds, mut named, mut seen) = (Vec::new(), HashMap::new(), HashMap::new());
    let subs = vec![Part {
        at: 0,
        req: Req::List(1, json!({"index": "pool", "values": ["p"]}), Vec::new()),
        cond: false,
    }];
    let mut vals = vec![None];
    let mut reads = [json!({"resourceVersion": "9", "items": [
        {"metadata": {"namespace": "ns", "name": "one"}}]})];
    let next = gather_reads(
        &watches, &mut conds, &mut named, &mut seen, subs, &mut reads, &mut vals,
    )
    .unwrap();
    assert!(next.is_empty());
    assert!(conds.is_empty(), "a peek's members are not a condition");
    assert_eq!(vals[0].as_ref().unwrap().as_array().unwrap().len(), 1);
    // A peeked object written is still conditioned on its version.
    assert!(seen.contains_key(&(1, "ns/one".to_string())));
}

#[test]
fn merges_expected_conditions() {
    let watches = [watch("a")];
    let read = |rv: &str| {
        let mut c = super::item(&watches[0], "ns/p");
        c["resourceVersion"] = rv.into();
        c
    };
    let patch = || BTreeMap::from([((0, "ns/p".to_string()), Op::Patch(json!({"a": 1})))]);

    // An expectation for a key a conditioned get already names adds nothing: one condition.
    let (mut reads, mut named) = (vec![read("5")], HashMap::from([((0, "ns/p".into()), 0)]));
    let (w, own) = commit_items(
        &watches,
        &mut reads,
        &mut named,
        &HashMap::new(),
        vec![((0, "ns/p".into()), "5".into())],
        BTreeMap::new(),
        "other",
    )
    .unwrap();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0]["resourceVersion"], "5");
    assert!(w.is_empty() && own.is_none());

    // An expectation with no read but a peek adds the condition.
    let mut reads = Vec::new();
    let (w, _) = commit_items(
        &watches,
        &mut reads,
        &mut HashMap::new(),
        &HashMap::new(),
        vec![((0, "ns/p".into()), "6".into())],
        BTreeMap::new(),
        "other",
    )
    .unwrap();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0]["resourceVersion"], "6");
    assert!(w.is_empty());

    // An expectation and a write of an object seen only in a list make one condition.
    let seen = HashMap::from([(
        (0, "ns/p".to_string()),
        Some(json!({"metadata": {"name": "p", "resourceVersion": "7"}})),
    )]);
    let mut reads = Vec::new();
    let (w, _) = commit_items(
        &watches,
        &mut reads,
        &mut HashMap::new(),
        &seen,
        vec![((0, "ns/p".into()), "7".into())],
        patch(),
        "other",
    )
    .unwrap();
    assert_eq!(reads.len(), 1, "expected and listed-member agree");
    assert_eq!(reads[0]["resourceVersion"], "7");
    assert_eq!(w.len(), 1);
    assert_eq!(w[0]["verb"], "patch");

    // Writing the listed version cannot be authorized by another version.
    let e = commit_items(
        &watches,
        &mut Vec::new(),
        &mut HashMap::new(),
        &seen,
        vec![((0, "ns/p".into()), "8".into())],
        patch(),
        "other",
    )
    .unwrap_err();
    assert!(e.contains("expect ns/p"), "{e}");

    // Two versions for one key cannot both hold: an error.
    let e = commit_items(
        &watches,
        &mut Vec::new(),
        &mut HashMap::new(),
        &HashMap::new(),
        vec![
            ((0, "ns/p".into()), "7".into()),
            ((0, "ns/p".into()), "8".into()),
        ],
        BTreeMap::new(),
        "other",
    )
    .unwrap_err();
    assert!(e.contains("expect ns/p"), "{e}");
}
