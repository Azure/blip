use super::*;
use serde_json::json;

const UNRELATED: &str = "demo.tenon.io/widgets";

fn controller() -> Ctx {
    Ctx {
        cell: 0,
        cells: 2,
        delegated: true,
        version: "v1".into(),
        ident: Identity { user: "test".into(), groups: vec!["system:masters".into()] },
        ..Ctx::default()
    }
}

fn key(typ: &str, uid: &str, name: &str) -> Key {
    obj::parse_data_key(&obj::data_key(&obj::scoped(typ, uid), "", name)).unwrap()
}

async fn create(store: &Store, key: Key, object: Value) -> Record {
    store.op(Op::Create { key, object }, controller()).await.unwrap().record
}

async fn synced(rx: &mut watch::Receiver<u64>, rev: u64) {
    let wait = rx.wait_for(|r| *r >= rev);
    tokio::time::timeout(Duration::from_secs(10), wait).await.unwrap().unwrap();
}

fn definition(plural: &str) -> Value {
    json!({"spec": {
        "group": "demo.tenon.io", "scope": "Cluster", "managed": true,
        "names": {"plural": plural, "kind": "Widget"},
        "indexes": [{"name": "address", "fields": ["spec.address"], "unique": true}],
        "versions": [{"name": "v1", "served": true,
            "schema": {"openAPIV3Schema": {"type": "object"}}}]
    }})
}

/// The two streams have independent revisions. Metadata can arrive before the
/// registration, and a gap can hide the last deletion in an otherwise empty space.
#[tokio::test]
async fn early_metadata_is_adopted_and_a_reset_clears_stale_work() {
    let (root, queue) = (Shared::default(), Queue::default());
    let mut ev = event_one(obj::NAMESPACE_TYPE, 5, 0);
    ev.key = key(obj::NAMESPACE_TYPE, "uid", "n");
    ev.new.data = obj::Data::Full(obj::Obj::new(json!({"metadata": {
        "name":"n", "uid":"ns", "resourceVersion":"5", "deletionTimestamp":"now",
        "finalizers":[obj::NAMESPACE_FINALIZER]
    }})));
    let (mut cache, mut changes) = (Cache::default(), Changes::new());
    cache.apply(&batch(5, vec![ev]), 0, &mut changes);
    publish(&cache, &root, &queue, 5, Some(&changes));
    assert!(!root.read().unwrap().tenants.contains_key("uid"));
    let space = child(&root, "uid");
    assert_eq!(space.read().unwrap().namespaces.get("n"), Some(&true));
    let job = tokio::time::timeout(Duration::from_secs(1), queue.next()).await.unwrap();
    publish(&Cache::default(), &root, &queue, 10, None);
    queue.complete(job, Some(Duration::ZERO));
    assert!(space.read().unwrap().namespaces.is_empty());
    assert!(queue.pending.lock().unwrap().jobs.is_empty());
    assert!(Arc::ptr_eq(&space, &child(&root, "uid")));
}

#[tokio::test]
async fn storage_policy_is_installed_on_boot_and_removed_on_revocation() {
    let store = Store::spawn(None, Duration::from_secs(60));
    let registration = key(obj::TENANT_TYPE, "", "tenant");
    let obj = json!({"spec":{"throughput":{"storagePercent":1}}});
    let r = create(&store, registration.clone(), obj).await;
    let uid = r.object().unwrap()["metadata"]["uid"].as_str().unwrap();
    let mut tasks = JoinSet::new();
    let (_root, mut rx) = start(&mut tasks, &store, 0, None, None).await;
    // A single group read costing more than 1% but less than the default 25%.
    let keys = vec![key(UNRELATED, uid, "absent").data(); 3000];
    let err = store.get_rows(keys.clone()).await.unwrap_err();
    assert_eq!(err.code, 429);
    assert!(err.message.contains("per-tenant read"));
    let op = Op::Delete { key: registration, uid: None, rv: None };
    synced(&mut rx, store.op(op, controller()).await.unwrap().record.rev).await;
    assert!(store.get_rows(keys).await.is_ok());
}

#[tokio::test]
async fn fleet_list_skips_unregistered_rows_before_charging_response_bytes() {
    use crate::api::{LIST_BUDGET, requests, route};
    use http_body_util::{BodyExt, Empty};
    let api = requests::api().await;
    let trd = key(obj::TRD_TYPE, "", "widgets.demo.tenon.io");
    let r = create(&api.store, trd, definition("widgets")).await;
    assert!(api.synced(r.rev).await);
    // A tenant can disappear from the registry before its data is swept.
    let key = key(UNRELATED, "gone", "orphan");
    let object = json!({"spec":{"blob":"x".repeat(1024)}});
    let ctx = Ctx { access: obj::TenantAccess::Managed, ..controller() };
    api.store.op(Op::Create { key, object }, ctx).await.unwrap();
    let mut held = api.server.budgets.lists.charge(obj::ALL_TENANTS);
    held.add(LIST_BUDGET / 2 - 512).unwrap();
    let req = hyper::Request::get("/apis/demo.tenon.io/v1/widgets")
        .header("tenon-scope", "cell/0")
        .body(Empty::new())
        .unwrap();
    let resp = route(&api, requests::ident(), req).await;
    assert_eq!(resp.status(), 200);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap()["items"], json!([]));
}

#[tokio::test]
async fn usage_checks_delegation_and_limits_without_creating_a_snapshot() {
    use crate::api::requests::{self, ident};
    let api = requests::api().await;
    let obj = json!({"spec":{"cell":0,"throughput":{"requestsPerSecond":1}}});
    let r = create(&api.store, key(obj::TENANT_TYPE, "", "idle"), obj).await;
    let uid = r.object().unwrap()["metadata"]["uid"].as_str().unwrap();
    assert!(api.synced(r.rev).await);
    tokio::time::timeout(Duration::from_secs(10), async {
        while api.store.usage(uid).is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let path = format!("/tenants/{uid}/tenon/usage");
    let get = |who| requests::call_as(&api, who, hyper::Method::GET, &path, "", b"", "");
    let user = Identity { user: "user".into(), ..Default::default() };
    assert_eq!(get(Some(user)).await.0, 403);
    let (status, _, bytes) = get(ident()).await;
    assert_eq!(status, 200, "{bytes:?}");
    let usage: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(usage, json!({"objects":0,"bytes":0}));
    assert_eq!(get(ident()).await.0, 429);
    let root = api.cache().read().unwrap();
    assert!(root.tenants.is_empty() && root.early.is_empty());
}

#[tokio::test]
async fn empty_registration_and_incremental_definitions() {
    let store = Store::spawn(None, Duration::from_secs(60));
    let mut tasks = JoinSet::new();
    let (root, mut rx) = start(&mut tasks, &store, 0, None, None).await;
    let key0 = key(obj::TENANT_TYPE, "", "tenant");
    let r = create(&store, key0, json!({"spec":{"cell":0}})).await;
    let uid = r.object().unwrap()["metadata"]["uid"].as_str().unwrap();
    let early = child(&root, uid);
    synced(&mut rx, r.rev).await;
    let space = root.read().unwrap().tenants[uid].clone();
    assert!(Arc::ptr_eq(&space, &early));
    let tx = root.read().unwrap().registry.clone().unwrap();
    let old = tx.borrow().clone();
    assert_eq!(old.tenants[uid].cell, 0);
    let local = Shared::default();
    attach(&root, 1, &local);
    let second = key(obj::TENANT_TYPE, "", "second");
    let r = create(&store, second, json!({"spec":{"cell":1}})).await;
    synced(&mut rx, r.rev).await;
    let other = r.object().unwrap()["metadata"]["uid"].as_str().unwrap();
    assert_eq!(tx.borrow().tenants[other].cell, 1);
    assert!(!old.tenants.contains_key(other));
    // Registration alone needs no per-node resources, schemas or RBAC cache.
    assert!(local.read().unwrap().tenants.is_empty());
    assert!(local.read().unwrap().early.is_empty());
    assert!(!root.read().unwrap().tenants.contains_key(other));
    let builtins = space.read().unwrap().resources.clone();
    assert!(builtins.iter().all(|r| r.tenant == uid && r.plural != "tenontenants"));
    let trd = |p| key(obj::TRD_TYPE, uid, &format!("{p}.demo.tenon.io"));
    let a = create(&store, trd("widgets"), definition("widgets")).await;
    synced(&mut rx, a.rev).await;
    let schema = || {
        let s = space.read().unwrap();
        s.resources.iter().find(|r| r.plural == "widgets").unwrap().schema.clone().unwrap()
    };
    let old = schema();
    let b = create(&store, trd("gadgets"), definition("gadgets")).await;
    synced(&mut rx, b.rev).await;
    assert!(Arc::ptr_eq(&old, &schema()));
    let op = Op::Delete { key: trd("gadgets"), uid: None, rv: None };
    synced(&mut rx, store.op(op, controller()).await.unwrap().record.rev).await;
    let gone = rx.wait_for(|_| space.read().unwrap().resources.len() == builtins.len() + 1);
    tokio::time::timeout(Duration::from_secs(10), gone).await.unwrap().unwrap();
    assert!(Arc::ptr_eq(&old, &schema()));
}

/// Deleting a definition must not release its name or lose its index declarations
/// while a child is still finalizing. Exercise admission through both API write paths.
#[tokio::test]
async fn tenant_definition_drains_before_recreation() {
    use crate::api::requests::{self, TRD, ident};
    use http_body_util::BodyExt;
    use hyper::{HeaderMap, Method};
    let api = requests::api().await;
    let (s, t) = requests::call_json(
        &api,
        Method::POST,
        "/apis/tenon.io/v1/tenontenants",
        json!({"metadata":{"name":"tenant"}}),
    )
    .await;
    assert_eq!(s, 201, "{t}");
    let uid = t["metadata"]["uid"].as_str().unwrap();
    let call = async |verb: Method, path: &str, body: Value, expected: u16| {
        let mut h = HeaderMap::new();
        h.insert("tenon-scope", format!("tenant/{uid}").parse().unwrap());
        let ct =
            if verb == Method::PATCH { "application/merge-patch+json" } else { "application/json" };
        h.insert("content-type", ct.parse().unwrap());
        let uri = format!("http://localhost{path}").parse().unwrap();
        let res = requests::handle(&api, ident(), verb, uri, &h, body.to_string().into()).await;
        let status = res.status();
        let b = res.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(status, expected, "{path}: {v}");
        v
    };
    let path = format!("{TRD}/widgets.demo.tenon.io");
    let widgets = "/apis/demo.tenon.io/v1/widgets";
    let item = format!("{widgets}/held");
    let mut def = definition("widgets");
    def["metadata"] = json!({"name":"widgets.demo.tenon.io"});
    def["spec"]["platformOnly"] = json!(true);
    def["spec"]["versions"] = json!([{"name":"v1", "served":true}]);
    def["spec"]["indexes"][0]["fleetUnique"] = json!(true);
    call(Method::POST, TRD, def.clone(), 201).await;
    let scoped = api.scoped(&ident().unwrap(), uid, true).unwrap();
    let res = scoped.lookup("demo.tenon.io", "v1", "widgets").unwrap();
    let stale = scoped.ctx(ident().unwrap(), &res, "v1");
    let held = json!({"metadata":{"name":"held", "finalizers":["example.com/hold"]},
        "spec":{"address":"a"}});
    call(Method::POST, widgets, held, 201).await;
    let vk = |scope| res.indexes[0].key(&res.group, scope, res.access, &["a".into()]).unwrap();
    let members = async || {
        let rows = api.store.get_rows(vec![vk(uid), vk(obj::ALL_TENANTS)]).await.unwrap();
        rows.into_iter().map(|r| r.map_or(0, |v| obj::value_of(&v).1)).collect::<Vec<_>>()
    };
    assert_eq!(members().await, [1, 1]);
    let mut changes = scoped.store.subscribe();
    let deleting = call(Method::DELETE, &path, json!({}), 200).await;
    assert_eq!(deleting["metadata"]["finalizers"], json!([obj::TRD_FINALIZER]));
    let release = json!({"metadata":{"finalizers":[]}});
    call(Method::PATCH, &path, release.clone(), 403).await;
    call(Method::POST, TRD, def.clone(), 409).await;
    let new = json!({"metadata":{"name":"new"}});
    call(Method::POST, widgets, new.clone(), 403).await;
    let txn = json!({"writes":[{"apiVersion":"demo.tenon.io/v1", "resource":"widgets",
        "verb":"create", "object":new}]});
    call(Method::POST, "/apis/tenon.io/v1/transactions", txn, 403).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let o = call(Method::GET, &item, Value::Null, 200).await;
            if o["metadata"]["deletionTimestamp"].is_string() {
                break;
            }
            changes.recv().await.unwrap();
        }
    })
    .await
    .unwrap();
    call(Method::DELETE, &item, json!({}), 200).await;
    assert_eq!(members().await, [1, 1]);
    call(Method::PATCH, &item, release, 200).await;
    let mut rx = scoped.cache_rev.clone();
    let gone = rx.wait_for(|_| scoped.lookup("demo.tenon.io", "v1", "widgets").is_none());
    tokio::time::timeout(Duration::from_secs(10), gone).await.unwrap().unwrap();
    assert_eq!(members().await, [0, 0]);
    def["spec"]["indexes"][0]["fleetUnique"] = json!(false);
    call(Method::POST, TRD, def, 201).await;
    // Even a request admitted before deletion cannot write with the old definition.
    let op = Op::Create { key: res.key("", "new"), object: new };
    assert_eq!(scoped.apply(op, &stale, false).await.unwrap_err().code, 409);
    let replacement = json!({"metadata":{"name":"held"}, "spec":{"address":"a"}});
    call(Method::POST, widgets, replacement, 201).await;
    // Same management mode, but the old fleet index no longer exists.
    let op = Op::Delete { key: res.key("", "held"), uid: None, rv: None };
    assert_eq!(scoped.apply(op, &stale, false).await.unwrap_err().code, 409);
    assert_eq!(members().await, [1, 0]);
}

#[tokio::test]
async fn platform_definition_delete_is_still_immediate() {
    let store = Store::spawn(None, Duration::from_secs(60));
    let key = key(obj::TRD_TYPE, "", "widgets.demo.tenon.io");
    create(&store, key.clone(), definition("widgets")).await;
    let op = Op::Delete { key, uid: None, rv: None };
    assert!(store.op(op, controller()).await.unwrap().record.is_tombstone());
}

/// Resume a terminating namespaced definition on startup. One group's data spans
/// multiple pages, and the same type in a different tenant must survive the sweep.
#[tokio::test]
async fn definition_cleanup_resumes_across_namespaces() {
    let cfg = node::Config {
        id: 1,
        data: vec![],
        retention: Duration::from_secs(60),
        cores: 1,
        coords: vec![],
        disks: vec![],
    };
    let store = Store::start_cells(cfg, None, 1, Some(1)).unwrap().remove(0);
    let registration = key(obj::TENANT_TYPE, "", "tenant");
    let r = create(&store, registration, json!({"spec":{"cell":0}})).await;
    let uid = r.object().unwrap()["metadata"]["uid"].as_str().unwrap();
    let trd = key(obj::TRD_TYPE, uid, "widgets.demo.tenon.io");
    let mut def = definition("widgets");
    def["spec"]["scope"] = json!("Namespaced");
    def["spec"]["indexes"][0]["fleetUnique"] = json!(true);
    create(&store, trd.clone(), def.clone()).await;
    let mut ctx = controller();
    ctx.access = obj::TenantAccess::Managed;
    ctx.indexes = obj::indexes(&def["spec"]).unwrap().into();
    let mut data = vec![];
    let mut fleet = vec![];
    let mut writes = vec![];
    for i in 0..=CLEANUP_PAGE {
        let mut k = key(UNRELATED, uid, &format!("w{i}"));
        k.ns = if i == CLEANUP_PAGE { "b" } else { "a" }.into();
        data.push(k.data());
        let group = obj::scoped(&k.group, obj::ALL_TENANTS);
        fleet.push(obj::value_key(&group, "address", std::slice::from_ref(&k.name)).unwrap());
        let object = json!({"spec":{"address":k.name}});
        writes.push((Op::Create { key: k, object }, ctx.clone()));
    }
    store.txn(vec![], writes).await.unwrap();
    let other = key(UNRELATED, "other", "w0");
    create(&store, other.clone(), json!({})).await;
    let op = Op::Delete { key: trd.clone(), uid: None, rv: None };
    let out = store.op(op, controller()).await.unwrap();
    assert!(!out.record.is_tombstone());
    let mut tasks = JoinSet::new();
    let (root, mut rx) = start(&mut tasks, &store, 0, None, None).await;
    let space = child(&root, uid);
    let gone =
        rx.wait_for(|_| space.read().unwrap().resources.iter().all(|r| r.plural != "widgets"));
    tokio::time::timeout(Duration::from_secs(10), gone).await.unwrap().unwrap();
    assert!(store.get(&trd.data()).await.unwrap().unwrap().is_tombstone());
    for row in store.get_many(data).await.unwrap() {
        let r = row.unwrap();
        assert!(r.is_tombstone() && r.access.managed());
    }
    for row in store.get_rows(fleet).await.unwrap().into_iter().flatten() {
        assert_eq!(obj::value_of(&row).1, 0);
    }
    assert!(!store.get(&other.data()).await.unwrap().unwrap().is_tombstone());
}

/// The platform can restart after accepting the delete but before scheduling any
/// work. Discover orphan data among other tenants and release indexed values first.
#[tokio::test]
async fn tenant_cleanup_resumes_in_its_cell() {
    let cfg = node::Config {
        id: 1,
        data: vec![],
        retention: Duration::from_secs(60),
        cores: 2,
        coords: vec![],
        disks: vec![],
    };
    // One group per cell makes the unrelated run longer than a page.
    let stores = Store::start_cells(cfg, None, 2, Some(2)).unwrap();
    let [platform, store]: [Store; 2] = stores.try_into().ok().unwrap();
    let registration = key(obj::TENANT_TYPE, "", "tenant");
    let r = create(&platform, registration.clone(), json!({"spec":{"cell":1}})).await;
    let uid = r.object().unwrap()["metadata"]["uid"].as_str().unwrap();
    let trd = key(obj::TRD_TYPE, uid, "widgets.demo.tenon.io");
    let ns = key(obj::NAMESPACE_TYPE, uid, "demo");
    let held = json!({"metadata":{"finalizers":["example.com/hold"]}});
    create(&store, ns.clone(), held.clone()).await;
    let def = definition("widgets");
    create(&store, trd.clone(), def.clone()).await;
    let mut ctx = controller();
    ctx.cell = 1;
    ctx.access = obj::TenantAccess::Managed;
    ctx.indexes = obj::indexes(&def["spec"]).unwrap().into();
    let widget = key(UNRELATED, uid, "held");
    let mut object = held.clone();
    object["spec"] = json!({"address":"a"});
    store.op(Op::Create { key: widget.clone(), object }, ctx).await.unwrap();
    let vk = obj::value_key(&obj::scoped("demo.tenon.io", uid), "address", &["a".into()]).unwrap();
    let members = async || {
        let v = store.get_rows(vec![vk.clone()]).await.unwrap().pop().unwrap();
        v.map_or(0, |v| obj::value_of(&v).1)
    };
    assert_eq!(members().await, 1);
    let orphan = key("other.io/orphans", uid, "last");
    create(&store, orphan.clone(), held.clone()).await;
    let other = key("other.io/orphans", "other", "last");
    create(&store, other.clone(), held).await;
    let writes = (0..2 * CLEANUP_PAGE).map(|i| {
        let key = key("other.io/orphans", "000", &format!("other{i}"));
        (Op::Create { key, object: json!({}) }, controller())
    });
    store.txn(vec![], writes.collect()).await.unwrap();
    let op = Op::Delete { key: registration.clone(), uid: None, rv: None };
    platform.op(op, controller()).await.unwrap();
    let mut tasks = JoinSet::new();
    let (root, mut rx) = start(&mut tasks, &platform, 0, None, None).await;
    let (local, _) = start(&mut tasks, &store, 1, Some(root.clone()), None).await;
    assert_eq!(root.read().unwrap().terminating.get(uid), Some(&1));
    assert!(!root.read().unwrap().tenants.contains_key(uid));
    assert!(local.read().unwrap().tenants.contains_key(uid));
    spawn_tenant_controller(
        &mut tasks,
        Arc::from([(platform.clone(), root.clone()), (store.clone(), local.clone())]),
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while root.read().unwrap().terminating.contains_key(uid) {
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(!local.read().unwrap().tenants.contains_key(uid));
    for k in [ns, widget, orphan, trd] {
        assert!(store.get(&k.data()).await.unwrap().unwrap().is_tombstone(), "{k:?}");
    }
    assert_eq!(members().await, 0);
    assert!(!store.get(&other.data()).await.unwrap().unwrap().is_tombstone());
}

fn event_one(typ: &str, rev: u64, blob: usize) -> Event {
    let object = json!({
        "metadata": {"name": format!("n{rev}")},
        "spec": {"blob": "x".repeat(blob)},
    });
    let record = Record {
        access: Default::default(),
        rev,
        create_rev: rev,
        pairs: vec!["app=demo".into()],
        data: obj::Data::Full(obj::Obj::new(object)),
        chain: 0,
        since: 0,
    };
    let (group, plural) = typ.split_once('/').expect("type");
    let key = obj::Key {
        tenant: String::new(),
        group: group.into(),
        plural: plural.into(),
        ns: "demo".into(),
        name: format!("n{rev}"),
    };
    Event { rev, key, old: None, new: record }
}

fn batch(watermark: u64, events: Vec<Event>) -> Arc<Committed> {
    Arc::new(Committed { events, watermark, reset: false, skipped: false })
}

fn event(rev: u64, watermark: u64, blob: usize) -> Arc<Committed> {
    batch(watermark, vec![event_one(obj::NAMESPACE_TYPE, rev, blob)])
}

fn unrelated(rev: u64, watermark: u64, blob: usize) -> Arc<Committed> {
    batch(watermark, vec![event_one(UNRELATED, rev, blob)])
}

fn mark(watermark: u64) -> Arc<Committed> {
    Arc::new(Committed { events: Vec::new(), watermark, reset: false, skipped: false })
}

/// Feed the same history to replay buffers on both sides of each bound.
/// Only retained events consume space. Empty advances coalesce even at capacity.
#[test]
fn replay_history() {
    let first = event(1, 1, 100);
    let mixed = batch(
        5,
        vec![
            event_one(UNRELATED, 3, 100),
            event_one(obj::ROLE_TYPE, 4, 40),
            event_one(obj::NAMESPACE_TYPE, 5, 20),
        ],
    );
    let n = replay_bytes(&first);
    let kept =
        batch(5, vec![event_one(obj::ROLE_TYPE, 4, 40), event_one(obj::NAMESPACE_TYPE, 5, 20)]);
    let total = n + replay_bytes(&kept);
    assert!(n > 100);
    for limit in [1, 2] {
        for bytes in [n - 1, n, total - 1, total] {
            let mut r = Replay::with_limits(limit, bytes);
            assert_eq!(r.push(first.clone()), bytes >= n);
            if bytes < n {
                assert!(r.batches.is_empty());
                continue;
            }
            assert!(Arc::ptr_eq(&r.batches[0], &first));
            let fits = limit == 2 && bytes == total;
            assert_eq!(r.push(mixed.clone()), fits);
            assert_eq!(Arc::strong_count(&mixed), 1);
            assert_eq!(r.bytes, if fits { total } else { n });
            let revs = r
                .into_batches()
                .into_iter()
                .flat_map(|b| b.events.iter().map(|e| e.rev).collect::<Vec<_>>())
                .collect::<Vec<_>>();
            assert_eq!(revs, if fits { vec![1, 4, 5] } else { vec![1] });
        }
    }
    let mut r = Replay::with_limits(2, n);
    assert!(r.push(first));
    let huge = unrelated(2, 2, 1 << 20);
    assert!(r.push(huge.clone()));
    assert_eq!(Arc::strong_count(&huge), 1);
    let many = (3..=10_000).map(|rev| event_one(UNRELATED, rev, 0)).collect();
    assert!(r.push(batch(10_000, many)));
    for rev in 10_001..=20_000 {
        assert!(r.push(unrelated(rev, rev, 0)));
    }
    assert!(r.push(mark(20_001)));
    assert!(!r.push(event(20_002, 20_002, 0)));
    assert_eq!(r.bytes, n);
    assert_eq!(r.batches.len(), 2);
    assert!(r.batches[1].events.is_empty());
    assert_eq!(r.batches[1].watermark, 20_001);
}

/// Reset and lag restart the scan; close stops it. The scan future is dropped by the caller
/// (whose pending remote call is then cleaned by `Store`'s drop guard).
#[tokio::test]
async fn follow_restarts_on_reset_lag_and_overflow_and_stops_on_close() {
    let (tx, mut rx) = broadcast::channel(1);
    assert!(
        tx.send(Arc::new(Committed {
            events: Vec::new(),
            watermark: 1,
            reset: true,
            skipped: false,
        }))
        .is_ok()
    );
    assert!(matches!(follow(0, &mut rx, std::future::pending()).await, Follow::Restart));
    drop(tx);

    let (tx, mut rx) = broadcast::channel(1);
    assert!(tx.send(mark(1)).is_ok());
    assert!(tx.send(mark(2)).is_ok());
    assert!(matches!(follow(0, &mut rx, std::future::pending()).await, Follow::Restart));
    drop(tx);

    let (tx, mut rx) = broadcast::channel(REPLAY_BATCHES + 1);
    let b = event(1, 1, 0);
    for _ in 0..=REPLAY_BATCHES {
        assert!(tx.send(b.clone()).is_ok());
    }
    assert!(matches!(follow(0, &mut rx, std::future::pending()).await, Follow::Restart));
    drop(tx);

    let (tx, mut rx) = broadcast::channel(1);
    drop(tx);
    assert!(matches!(follow(0, &mut rx, std::future::pending()).await, Follow::Closed));
}
