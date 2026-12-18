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

fn txn(watches: Vec<WatchSpec>) -> Transaction {
    let client = Client::new(&crate::Config {
        servers: vec!["localhost:1".into()],
        ca: crate::tests::test_ca(),
        ..Default::default()
    })
    .unwrap();
    Transaction::new(&client, Arc::new(watches), None)
}

fn done(tx: &mut Transaction, batch: ReadBatch, rows: &mut [Value]) -> ReadResults {
    let ReadReply::Done(results) = tx.gather(batch, rows).unwrap() else {
        panic!("unexpected continuation")
    };
    results
}

#[test]
fn indexed_creates_use_the_transactions_shard_and_watch_scope() {
    let mut local = watch("a");
    local.scoped = true;
    let mut tx = txn(vec![local, watch("b")]);
    tx.shard = Some(3);
    let other = json!({"metadata":{"name":"other","labels":{SHARD:"9"}}});
    let err = tx.create_at(0, other.clone()).unwrap_err();
    assert!(err.contains("a shard watch only creates"), "{err}");
    tx.create_at(1, other).unwrap();
    for w in 0..2 {
        tx.create_at(w, json!({"metadata":{"name":"child"}}))
            .unwrap();
    }
    let (commit, _) = tx.prepare("").unwrap().unwrap();
    let writes = &commit["writes"];
    assert_eq!(writes[0]["object"]["metadata"]["labels"][SHARD], "3");
    assert_eq!(writes[1]["object"]["metadata"]["labels"][SHARD], "3");
    assert_eq!(writes[2]["object"]["metadata"]["labels"][SHARD], "9");
}

#[test]
fn passive_reads_condition_other_writes_but_are_read_only() {
    let mut volume = watch("volumes");
    volume.passive = true;
    let mut tx = txn(vec![watch("snapshots"), volume]);
    let mut batch = ReadBatch::with_capacity(1);
    batch.get(1, "ns/v".into(), true);
    assert_eq!(tx.items(&batch)[0]["resource"], "volumes");
    let results = done(
        &mut tx,
        batch,
        &mut [json!({"resourceVersion":"8","object":{"spec":{"size":7}}})],
    );
    tx.finish(results, |slots| {
        assert_eq!(slots[0].as_ref().unwrap()["spec"]["size"], 7)
    });
    let mut commit = |w, op| {
        commit_items(
            &tx.watches,
            &mut tx.conds,
            &mut tx.named,
            &tx.tx.seen,
            IndexMap::new(),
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
        tx.conds,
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
            IndexMap::from([((1, "h".into()), "5".into())]),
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
fn interleaved_pages_keep_slots_and_first_membership_versions() {
    let mut tx = txn(vec![watch("a"), watch("b")]);
    let mut batch = ReadBatch::with_capacity(5);
    batch.list(1, "owner".into(), vec!["k".into(), 2.into()], true);
    batch.get(0, "p".into(), true);
    batch.list(1, "pool".into(), vec![], false);
    batch.get(0, "gone".into(), true);
    batch.list(0, "empty".into(), vec![], true);
    let one = json!({"metadata":{"namespace":"ns","name":"one"}});
    let two = json!({"metadata":{"name":"two"}});
    let p = json!({"metadata":{"name":"p","resourceVersion":"5"}});
    let mut rows = [
        json!({"resourceVersion":"9","continue":"first","items":[one]}),
        json!({"resourceVersion":"5","object":p}),
        json!({"resourceVersion":"8","continue":"other","items":[]}),
        json!({}),
        json!({"resourceVersion":"7","items":[]}),
    ];
    let ReadReply::More(batch) = tx.gather(batch, &mut rows).unwrap() else {
        panic!()
    };
    assert_eq!(batch.listing(), None);
    assert_eq!(
        tx.items(&batch),
        [
            json!({"apiVersion":"v1","resource":"b","index":"owner","values":["k",2],
            "resourceVersion":"9","continue":"first","limit":PAGE}),
            json!({"apiVersion":"v1","resource":"b","index":"pool","values":[],
            "resourceVersion":"8","continue":"other","limit":PAGE}),
        ]
    );
    let mut rows = [json!({"continue":"last","items":[]}), json!({"items":[p]})];
    let ReadReply::More(batch) = tx.gather(batch, &mut rows).unwrap() else {
        panic!()
    };
    assert_eq!(batch.listing(), Some((1, "owner", 1)));
    assert_eq!(tx.items(&batch)[0]["resourceVersion"], "9");
    assert_eq!(tx.items(&batch)[0]["continue"], "last");
    let results = done(&mut tx, batch, &mut [json!({"items":[two],"continue":""})]);
    tx.finish(results, |slots| {
        assert_eq!(
            slots,
            [
                Some(json!([one, two])),
                Some(p.clone()),
                Some(json!([p])),
                None,
                Some(json!([]))
            ]
        );
    });
    assert_eq!(tx.tx.seen[&(0, "gone".into())], None);
    assert_eq!(tx.tx.seen[&(1, "ns/one".into())], Some(one));
    assert_eq!(tx.tx.seen[&(1, "two".into())], Some(two));
    assert_eq!(tx.tx.seen[&(0, "p".into())], Some(p.clone()));
    assert_eq!(tx.tx.seen[&(1, "p".into())], Some(p));
    assert_eq!(
        tx.conds,
        [
            json!({"apiVersion":"v1","resource":"a","name":"p","resourceVersion":"5"}),
            json!({"apiVersion":"v1","resource":"a","name":"gone","resourceVersion":"0"}),
            json!({"apiVersion":"v1","resource":"a","index":"empty","values":[],"resourceVersion":"7"}),
            json!({"apiVersion":"v1","resource":"b","index":"owner","values":["k",2],"resourceVersion":"9"}),
        ]
    );
}

#[test]
fn overlaps_use_completion_order_for_writes_not_result_order() {
    let get = json!({"metadata":{"name":"p","resourceVersion":"5"},"n":1});
    let listed = json!({"metadata":{"name":"p","resourceVersion":"7"},"n":2});
    for paged in [false, true] {
        let mut tx = txn(vec![watch("a")]);
        let mut batch = ReadBatch::with_capacity(2);
        batch.list(0, "pool".into(), vec![], false);
        batch.get(0, "p".into(), false);
        let mut rows = [
            json!({"items":[listed],"resourceVersion":"9"}),
            json!({"object":get,"resourceVersion":"5"}),
        ];
        let results = if paged {
            rows[0]["continue"] = "next".into();
            let ReadReply::More(batch) = tx.gather(batch, &mut rows).unwrap() else {
                panic!()
            };
            done(&mut tx, batch, &mut [json!({"items":[]})])
        } else {
            done(&mut tx, batch, &mut rows)
        };
        let mut returned = tx.finish(results, <[_]>::to_vec);
        assert_eq!(returned, [Some(json!([listed])), Some(get.clone())]);
        returned[0].as_mut().unwrap()[0]["n"] = 3.into();
        returned[1].as_mut().unwrap()["n"] = 3.into();
        assert!(tx.conds.is_empty());
        let original = if paged { &listed } else { &get };
        tx.tx
            .patch(0, "a", "p".into(), json!({"n":original["n"]}))
            .unwrap();
        assert!(tx.tx.writes.is_empty());
        tx.tx.delete(0, "p".into());
        let (commit, _) = tx.prepare("p").unwrap().unwrap();
        assert_eq!(
            commit["reads"],
            json!([{"apiVersion":"v1","resource":"a","name":"p",
            "resourceVersion":original["metadata"]["resourceVersion"]}])
        );
    }
}

#[test]
fn duplicate_conditions_and_absence_survive_another_batch() {
    let mut tx = txn(vec![watch("a")]);
    let mut batch = ReadBatch::with_capacity(4);
    for _ in 0..2 {
        batch.get(0, "gone".into(), true);
        batch.list(0, "pool".into(), vec![], true);
    }
    let mut rows = [
        json!({}),
        json!({"resourceVersion":"8"}),
        json!({}),
        json!({"resourceVersion":"8"}),
    ];
    let results = done(&mut tx, batch, &mut rows);
    tx.finish(results, |slots| {
        assert_eq!(slots, [None, Some(json!([])), None, Some(json!([]))])
    });
    assert_eq!(tx.conds.len(), 2);
    tx.tx.delete(0, "gone".into());
    assert!(tx.tx.writes.is_empty());
    assert!(tx.tx.patch(0, "a", "gone".into(), json!({"n":3})).is_err());
    let mut batch = ReadBatch::with_capacity(1);
    batch.get(0, "gone".into(), true);
    let results = done(
        &mut tx,
        batch,
        &mut [json!({"resourceVersion":"10","object":{"n":2}})],
    );
    tx.finish(results, |_| ());
    assert_eq!(tx.tx.seen[&(0, "gone".into())], Some(json!({"n":2})));
    assert_eq!(tx.conds.len(), 2);
    assert_eq!(
        tx.conds[0]["resourceVersion"], "0",
        "first conditioned get wins"
    );
    tx.tx.expect(0, "gone".into(), "10".into()).unwrap();
    tx.tx.delete(0, "other".into());
    assert!(tx.prepare("").unwrap_err().contains("expect gone"));
}

#[test]
fn mismatched_reply_is_rejected_before_consuming_any_rows() {
    for n in [1, 3] {
        let mut tx = txn(vec![watch("a")]);
        let mut batch = ReadBatch::with_capacity(2);
        batch.get(0, "p".into(), true);
        batch.list(0, "pool".into(), vec![], true);
        let mut rows = vec![json!({"object":{"n":1}}); n];
        assert!(
            tx.gather(batch, &mut rows)
                .err()
                .unwrap()
                .contains("short reply")
        );
        assert!(tx.conds.is_empty());
        assert_eq!(rows[0]["object"]["n"], 1);
    }
}

#[tokio::test]
async fn native_read_validation_needs_no_server() {
    let mut tx = txn(vec![]);
    let api = Api::<crate::Object>::new(&tx.client, "v1", "a");
    let key = (String::new(), "p".to_owned());
    assert!(tx.reads([]).await.unwrap().is_empty());
    let reads = (0..=MAX_TXN).map(|_| Read::get(&api, &key));
    assert!(
        tx.reads(reads)
            .await
            .unwrap_err()
            .message
            .contains("at most")
    );
    let other = Api::<crate::Object>::new(&tx.client.tenant("other"), "v1", "a");
    let err = tx
        .reads([
            Read::get(&api, &key),
            Read::list(&other, "pool", ["p"]).peek(),
        ])
        .await
        .unwrap_err();
    assert!(err.message.contains("same client and scope"));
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
        IndexMap::from([((0, "ns/p".into()), "5".into())]),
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
        IndexMap::from([((0, "ns/p".into()), "6".into())]),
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
        IndexMap::from([((0, "ns/p".into()), "7".into())]),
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
        IndexMap::from([((0, "ns/p".into()), "8".into())]),
        patch(),
        "other",
    )
    .unwrap_err();
    assert!(e.contains("expect ns/p"), "{e}");
}

#[test]
fn expectations_reject_conflicts_immediately_and_commit_in_first_seen_order() {
    let mut tx = txn(vec![watch("a"), watch("b")]);
    for (w, key, rv) in [(1, "z", "7"), (0, "a", "8"), (1, "z", "7"), (0, "z", "9")] {
        tx.tx.expect(w, key.into(), rv.into()).unwrap();
    }
    let err = tx.tx.expect(1, "z".into(), "8".into()).unwrap_err();
    assert_eq!(err, "expect z: already expects version 7, not 8");
    tx.tx.delete(0, "other".into());
    let (commit, _) = tx.prepare("").unwrap().unwrap();
    assert_eq!(
        commit["reads"],
        json!([
            {"apiVersion":"v1","resource":"b","name":"z","resourceVersion":"7"},
            {"apiVersion":"v1","resource":"a","name":"a","resourceVersion":"8"},
            {"apiVersion":"v1","resource":"a","name":"z","resourceVersion":"9"},
        ])
    );
}
