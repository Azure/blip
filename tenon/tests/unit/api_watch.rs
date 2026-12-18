use super::*;
use crate::api::requests::{
    NS, WIDGETS, api, call_json, ident as master, next_event as next, rv, setup, through_bookmark,
    watch_as, widget,
};
use crate::api::route;
use http_body_util::BodyExt;
use hyper::{Method, Request};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;

impl Hub {
    fn slot(&self, uid: &str, user: &str) -> Result<Slot, ApiError> {
        self.admit(uid, user, UID_WATCHES)
    }

    /// A hub without replay: a watch from below its shard's position scans.
    fn without_replay(store: Store) -> Self {
        Self::with_shards(store, 1, FILL, 0)
    }

    /// Waits until every shard has handled the batches through `rev`.
    async fn settled(&self, rev: u64) {
        let behind = |s: &Shard| s.mark.load(Ordering::SeqCst) < rev;
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.shards.iter().any(behind) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("watch shards did not reach the requested revision");
    }
}

type ScanPause = (mpsc::UnboundedSender<u64>, Arc<Notify>);
type ReadPause = mpsc::UnboundedSender<(usize, oneshot::Sender<()>)>;
thread_local! {
    // Insert writes above `latest`, before the scan reads its first page.
    static SCAN_PAUSE: RefCell<Option<ScanPause>> = const { RefCell::new(None) };
    // Pause each fleet point-read reply before the scan can consume the window.
    pub(super) static READ_PAUSE: RefCell<Option<ReadPause>> = const { RefCell::new(None) };
    static SCAN_FAIL: Cell<bool> = const { Cell::new(false) };
    pub(super) static SCAN_MISSING: Cell<bool> = const { Cell::new(false) };
    // Inject one group scan error (429: peer budget, 1: stale topology), 0 = none.
    pub(super) static SCAN_ERR: Cell<u16> = const { Cell::new(0) };
}

pub(super) async fn before_scan(latest: u64) -> Result<(), ApiError> {
    if SCAN_FAIL.get() {
        return Err(ApiError::new(504, "Timeout", "injected"));
    }
    if let Some((tx, go)) = SCAN_PAUSE.with_borrow(Clone::clone) {
        let _ = tx.send(latest);
        go.notified().await;
    }
    Ok(())
}

/// A hub without fan-out tasks: only the per-user accounting.
fn users_only() -> super::Hub {
    super::Hub { shards: Vec::new().into(), fill: 0, limits: Default::default() }
}

#[test]
fn controller_watch_limits_leave_headroom_and_release_on_drop() {
    let hub = users_only();
    let open = |user| hub.admit("one", user, 4);
    let a = open("controller:a").unwrap();
    assert_eq!(open("controller:a").err().unwrap().code, 429);
    let _b = open("controller:b").unwrap();
    assert_eq!(open("controller:c").err().unwrap().code, 429);
    let _other = hub.admit("two", "controller:a", 4).unwrap();
    let _runtime = open("mortise:a:vm:name").unwrap();
    let _user = open("alice").unwrap();
    drop(a);
    assert!(open("controller:c").is_ok());
}

#[test]
fn watches_per_user_are_capped_and_released() {
    let hub = users_only();
    let max = super::MAX_WATCHES_PER_USER;
    let mut held: Vec<_> = (0..max).map(|_| hub.slot("one", "a").unwrap()).collect();
    let e = hub.slot("one", "a").err().unwrap();
    assert_eq!(e.code, 429);
    assert!(e.message.contains("watches open"), "{}", e.message);
    assert_eq!(hub.slot("one", "b").err().unwrap().code, 429);
    assert!(hub.slot("two", "a").is_ok());
    held.pop();
    assert!(hub.slot("one", "a").is_ok());
}

#[tokio::test]
async fn stalled_uid_cannot_exhaust_other_uids_scans_catchups_or_bytes() {
    let hub = users_only();
    let a = hub.slot("a", "one").unwrap();
    let b = hub.slot("b", "one").unwrap();
    let scans = a.tenant.scans.try_acquire_many(UID_SCANS as u32).unwrap();
    let catching = a.tenant.catchups.try_acquire_many(UID_CATCHUPS as u32).unwrap();
    let hold = a.tenant.budget.charge(UID_BYTES - 65).unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let frame = a.tenant.budget.buffer(Bytes::from_static(b"a")).unwrap();
    send_frame(&tx, frame, SEND_TIMEOUT).await.unwrap();
    let other = hub.slot("a", "two").unwrap();
    assert!(other.tenant.scans.try_acquire().is_err());
    assert!(other.tenant.catchups.try_acquire().is_err());
    assert_eq!(other.tenant.budget.charge(1).err().unwrap().code, 429);
    assert!(b.tenant.scans.try_acquire().is_ok());
    assert!(b.tenant.catchups.try_acquire().is_ok());
    assert!(b.tenant.budget.charge(UID_BYTES).is_ok());
    drop((scans, catching, hold, tx));
    let frame = rx.recv().await.unwrap();
    drop((a, other));
    // Sweeping idle users must not reset a live body allocation.
    for n in 0..20 {
        drop(hub.slot("c", &n.to_string()).unwrap());
    }
    let a = hub.slot("a", "three").unwrap();
    assert!(a.tenant.budget.charge(UID_BYTES).is_err());
    drop(frame);
    assert!(a.tenant.budget.charge(UID_BYTES).is_ok());
    assert_eq!(hub.limits.bytes.load(Ordering::Relaxed), 0);
}

/// With N-1 users holding watches, one idle entry used to keep the map at a power of two,
/// so every new user's first watch paid an O(N) sweep. Sweeps must stay logarithmic.
#[test]
fn idle_user_sweep_is_amortised() {
    let hub = users_only();
    let held: Vec<_> = (0..127).map(|i| hub.slot("", &format!("a{i}")).unwrap()).collect();
    for i in 0..1000 {
        drop(hub.slot("", &format!("n{i}")).unwrap());
    }
    // The old sweep kept the size at exactly 128; doubling amortisation lets it grow to <256.
    let len = hub.limits.accounts.lock().unwrap().users.len();
    assert!(len > 200 && len <= 256, "sweeps are not amortised: {len}");
    assert_eq!(held.len(), 127);
}

/// A registration that closes after installation must be swept by the next matching
/// batch, even if no new watch ever registers.
#[tokio::test]
async fn rwaudit_hub_drops_closed_watcher_on_batch() {
    let (btx, brx) = broadcast::channel(16);
    let (rtx, rrx) = mpsc::unbounded_channel();
    let mark = Arc::<AtomicU64>::default();
    let mut hub = std::pin::pin!(run(brx, rrx, mark.clone(), RECENT));
    let mut drive = || {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(hub.as_mut().poll(&mut cx).is_pending());
    };
    let res = obj::builtin_resources().remove(0);
    let filter = Filter::parse("", None, &Default::default(), &[], &[]).unwrap();
    let spec = Arc::new(Spec {
        aggregate: None,
        partition: None,
        budget: Arc::default(),
        full: AtomicBool::new(false),
        res: res.clone(),
        filter,
        rule: vec![],
        cbor: false,
        view: View::Object,
        list: false,
        lag: AtomicBool::new(false),
        check: AtomicBool::new(false),
        wake: Notify::new(),
    });
    let (tx, rx) = mpsc::channel(64);
    let reg = Reg { spec: spec.clone(), tx, stalled: false, seq: 0, pending: vec![] };
    let (joined, mut ack) = oneshot::channel();
    let join = Join { key: res.type_(), reg, from: None, joined };
    assert!(rtx.send(join).is_ok());
    drive();
    ack.try_recv().expect("watch should be installed");
    drop(rx); // the client went away
    let events = vec![event(1, None, &[], false)];
    let b = Committed { events, watermark: 1, reset: false, skipped: false };
    assert!(btx.send(Arc::new(b)).is_ok());
    drive();
    assert_eq!(mark.load(Ordering::SeqCst), 1);
    assert_eq!(Arc::strong_count(&spec), 1, "hub still holds the closed watcher");
}

/// A queued single-frame batch is one small channel slot, without a heap allocation.
#[test]
fn queued_batch_is_one_slot() {
    assert!(size_of::<super::Msg>() <= 40);
}

/// A client that stops reading its body must not hold the watch task forever: the frame
/// send is bounded, so the task ends and releases its registration and buffers.
#[tokio::test(start_paused = true)]
async fn stalled_client_send_times_out() {
    let (tx, _rx) = mpsc::channel(1);
    let within = Duration::from_millis(20);
    send_frame(&tx, Bytes::from_static(b"a"), within).await.unwrap();
    let t0 = Instant::now();
    let e = send_frame(&tx, Bytes::from_static(b"b"), within).await.unwrap_err();
    assert_eq!(e.code, 504, "{e}");
    assert_eq!(t0.elapsed(), within);
}

#[tokio::test]
async fn fleet_peer_scans_share_one_cap_across_cells() {
    let (a, b) = (users_only(), users_only());
    let fleet = [a.slot(obj::ALL_TENANTS, "a").unwrap(), b.slot(obj::ALL_TENANTS, "b").unwrap()];
    let other = a.slot("other", "a").unwrap();
    let at = Instant::now() + Duration::from_secs(1);
    let mut held = Vec::new();
    for i in 0..64 {
        held.push(scan_permit(&SCANS, &fleet[i % 2], at).await.unwrap());
    }
    let mut next = std::pin::pin!(scan_permit(&SCANS, &fleet[0], at));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(next.as_mut().poll(&mut cx).is_pending());
    let _other = scan_permit(&SCANS, &other, at).await.unwrap();
    held.pop(); // Release in cell B for the waiter in cell A.
    drop(next.await.unwrap());
}

/// one user holds at most `USER_SCANS` of `SCANS`, other users still get theirs,
/// and waiting for a permit ends with 429 at the deadline instead of queueing forever.
#[tokio::test(start_paused = true)]
async fn scans_enforce_per_user_share_and_global_deadline() {
    let hub = users_only();
    let scans = super::super::fair::Class::new(256);
    let (a, b) = (hub.slot("", "a").unwrap(), hub.slot("", "b").unwrap());
    let at = || tokio::time::Instant::now() + std::time::Duration::from_millis(200);
    let mut held = vec![];
    for _ in 0..super::USER_SCANS {
        held.push(super::scan_permit(&scans, &a, at()).await.unwrap());
    }
    let e = super::scan_permit(&scans, &a, at()).await.err().unwrap();
    assert_eq!(e.code, 429, "user a exceeded its share");
    held.push(super::scan_permit(&scans, &b, at()).await.unwrap());
    let mut rest = vec![];
    while let Some(p) = scans.try_acquire() {
        rest.push(p);
    }
    let e = super::scan_permit(&scans, &b, at()).await.err().unwrap();
    assert_eq!(e.code, 429, "a full SCANS must time out");
}

/// Dev store with one core (8 groups): small enough for paged-scan tests.
fn dev() -> Store {
    Store::start(
        crate::node::Config {
            id: 1,
            data: vec![],
            retention: Duration::from_secs(3600),
            cores: 1,
            coords: vec![],
            disks: vec![],
        },
        None,
    )
    .unwrap()
}

/// Creates namespace `name`; its resourceVersion.
async fn ns(api: &Api, name: &str) -> u64 {
    ns_with_blob(api, name, "").await
}

async fn ns_with_blob(api: &Api, name: &str, blob: &str) -> u64 {
    let body = format!(
        r#"{{"apiVersion":"tenon.io/v1","kind":"TenonNamespace","metadata":{{"name":"{name}"}},"blob":"{blob}"}}"#
    );
    let req = Request::builder()
        .method("POST")
        .uri("http://x/apis/tenon.io/v1/tenonnamespaces")
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(Bytes::from(body)))
        .unwrap();
    let r = route(api, master(), req).await;
    assert!(r.status().is_success(), "create {name}: {}", r.status());
    let body = r.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let rv = v["metadata"]["resourceVersion"].as_str();
    rv.unwrap().parse().unwrap()
}

async fn watch(api: &Api, q: &str) -> RespBody {
    let (status, body) = watch_as(api, master(), NS, q).await;
    assert_eq!(status, 200);
    body
}

#[test]
fn partitions_require_a_cell_and_a_valid_route() {
    let mut q = HashMap::new();
    for invalid in ["", "2", "1/0", "2/2", "1/2/3", "-1/3"] {
        q.insert("partition".into(), invalid.into());
        assert!(Partition::parse(&q, true).is_err());
    }
    q.insert("partition".into(), "1/3".into());
    assert!(Partition::parse(&q, false).is_err());
    q.insert("partitionLabel".into(), "demo.io/route".into());
    let p = Partition::parse(&q, true).unwrap().unwrap();
    for route in
        ["", "bad", "+000000000000000", "0000000000000001", "fffffffffffffffd", "0000000000000000"]
    {
        let ev = event(1, None, &[&format!("demo.io/route={route}")], false);
        assert_eq!(p.includes("origin", &ev.new), route != "0000000000000000", "{route}");
    }
    q.remove("partition");
    assert!(Partition::parse(&q, true).is_err());
}

#[tokio::test]
async fn watch_list_times_out_before_enumerating_below_minimum() {
    let api = Api::new(dev(), Duration::from_secs(60)).await;
    ns(&api, "old").await;
    let initial = "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
    let mut body = watch(&api, &format!("{initial}&resourceVersion={}", u64::MAX)).await;
    let first = next(&mut body).await.unwrap();
    assert_eq!(first["type"], "ERROR", "{first}");
    assert_eq!(first["object"]["code"], 504);
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn managed_cell_initial_live_replay_scan_and_revocation() {
    let cfg = crate::node::Config {
        id: 1,
        data: vec![],
        retention: Duration::from_secs(3600),
        cores: 1,
        coords: vec![],
        disks: vec![],
    };
    let stores = Store::start_cells(cfg, None, 2, None).unwrap();
    let api = Api::with_cells(&stores, Duration::from_secs(60), 400, 200, 64 << 20).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !api.server.cells[1].root.read().unwrap().ready {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let write = async |method: &str, path: &str, scope: &str, obj: Value| {
        let req = Request::builder()
            .method(method)
            .uri(format!("http://x/apis/{path}"))
            .header(
                "content-type",
                if method == "PATCH" { "application/merge-patch+json" } else { "application/json" },
            )
            .header("tenon-scope", scope)
            .body(http_body_util::Full::new(Bytes::from(obj.to_string())))
            .unwrap();
        let resp = route(&api, master(), req).await;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(status.is_success(), "{method} {path} {scope}: {value}");
        value
    };
    let define = async |scope: &str, managed: bool| {
        write(
            "POST",
            "tenon.io/v1/tenonresourcedefinitions",
            scope,
            json!({
                "apiVersion":"tenon.io/v1", "kind":"TenonResourceDefinition",
                "metadata":{"name":"widgets.demo.io"},
                "spec":{"managed":managed, "scope":"Cluster", "group":"demo.io",
                    "names":{"plural":"widgets", "kind":"Widget"},
                    "versions":[{"name":"v1", "served":true, "storage":true}]}
            }),
        )
        .await;
    };
    let tenant = async |name: &str, cell: u32, managed: bool| {
        let t = write(
            "POST",
            "tenon.io/v1/tenontenants",
            "platform",
            json!({
                "apiVersion":"tenon.io/v1", "kind":"TenonTenant", "metadata":{"name":name},
                "spec":{"cell":cell}
            }),
        )
        .await;
        let scope = format!("tenant/{}", t["metadata"]["uid"].as_str().unwrap());
        define(&scope, managed).await;
        scope
    };
    let put = async |scope: &str, name: &str| {
        write(
            "POST",
            "demo.io/v1/widgets",
            scope,
            json!({
                "apiVersion":"demo.io/v1", "kind":"Widget", "metadata":{"name":name}
            }),
        )
        .await
    };
    define("platform", true).await;
    let public = tenant("public", 1, true).await;
    let private = tenant("private", 1, false).await;
    let other = tenant("other", 0, true).await;
    let uid = public.strip_prefix("tenant/").unwrap();
    put(&private, "private").await;
    put(&other, "other").await;
    let first = put(&public, "first").await;
    let rv = first["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
    api.server.cells[1].watches.settled(rv).await;
    let open = async |scope: &str, q: &str| {
        let req = Request::builder()
            .uri(format!("http://x/apis/demo.io/v1/widgets?watch=1&{q}"))
            .header("tenon-scope", scope)
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let resp = route(&api, master(), req).await;
        assert_eq!(resp.status(), 200);
        resp
    };
    let initial = "sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
    let mut cell = open("cell/1", initial).await.into_body();
    let mut scoped = open(&private, initial).await.into_body();
    let first = next(&mut cell).await.unwrap();
    assert_eq!(first["tenantUID"], uid, "{first}");
    assert_eq!(first["object"]["metadata"]["name"], "first");
    let end = next(&mut cell).await.unwrap();
    assert_eq!(end["type"], "BOOKMARK", "{end}");
    let from = end["object"]["metadata"]["resourceVersion"].as_str().unwrap();
    assert_eq!(next(&mut scoped).await.unwrap()["object"]["metadata"]["name"], "private");
    assert_eq!(next(&mut scoped).await.unwrap()["type"], "BOOKMARK");
    // Fleet streams have no dependency on other cells' membership or tenant limits.
    write(
        "PATCH",
        "tenon.io/v1/tenontenants/public",
        "platform",
        json!({"metadata":{"labels":{"updated":"yes"}}}),
    )
    .await;
    tenant("another", 0, false).await;
    // The scoped watch forces this unmanaged event into the shared stream.
    put(&private, "secret").await;
    put(&public, "second").await;
    write("DELETE", "demo.io/v1/widgets/first", &public, json!({})).await;
    assert_eq!(next(&mut scoped).await.unwrap()["object"]["metadata"]["name"], "secret");
    let check = async |body: &mut RespBody| {
        for (kind, name) in [("ADDED", "second"), ("DELETED", "first")] {
            let e = next(body).await.unwrap();
            assert_eq!(e["tenantUID"], uid, "{e}");
            assert_eq!(e["type"], kind, "{e}");
            assert_eq!(e["object"]["metadata"]["name"], name);
        }
    };
    check(&mut cell).await;
    SCAN_FAIL.set(true);
    let mut replay = open("cell/1", &format!("resourceVersion={from}")).await.into_body();
    check(&mut replay).await;
    SCAN_FAIL.set(false);
    let mut cold = api.scoped(&master().unwrap(), obj::ALL_TENANTS, true).unwrap();
    cold.select_ready(1).unwrap();
    cold.test_cell().watches = Hub::without_replay(cold.store.clone());
    let res = cold.lookup("demo.io", "v1", "widgets").unwrap();
    let q = HashMap::from([("resourceVersion".into(), from.into())]);
    let filter = Filter::parse("", None, &q, &[], &[]).unwrap();
    let mut scan =
        start(&cold, "admin", vec![], &res, filter, &q, false, View::Object).unwrap().into_body();
    check(&mut scan).await;
    write("DELETE", "tenon.io/v1/tenontenants/private", "platform", json!({})).await;
    for mut body in [cell, scoped, replay, scan] {
        let e = next(&mut body).await.unwrap();
        assert_eq!(e["type"], "ERROR", "{e}");
        assert_eq!(e["object"]["code"], 410, "{e}");
    }

    // An object without a routing hint reaches both workers. Assigning the
    // label must evict it from the old partition on the live feed
    // and from the index scan used by a lagging consumer.
    let part = "partition=0/2&partitionLabel=demo.io/route";
    let mut zero = open("cell/1", &format!("{initial}&{part}")).await.into_body();
    assert_eq!(next(&mut zero).await.unwrap()["type"], "ADDED");
    let end = next(&mut zero).await.unwrap();
    let cursor = end["object"]["metadata"]["resourceVersion"].as_str().unwrap();
    let patch = json!({"metadata":{"labels":{"demo.io/route":"0000000000000001"}}});
    write("PATCH", "demo.io/v1/widgets/second", &public, patch).await;
    let exit = async |body: &mut RespBody| {
        let frame = next(body).await.unwrap();
        assert_eq!(frame["type"], "DELETED", "{frame}");
        assert_eq!(frame["object"]["metadata"]["name"], "second");
        assert!(frame["object"]["metadata"]["labels"]["demo.io/route"].is_null());
    };
    exit(&mut zero).await;
    let mut q = HashMap::from([("resourceVersion".into(), cursor.into())]);
    q.insert("partition".into(), "0/2".into());
    q.insert("partitionLabel".into(), "demo.io/route".into());
    let filter = Filter::parse("", None, &q, &[], &[]).unwrap();
    let mut gap =
        start(&cold, "admin", vec![], &res, filter, &q, false, View::Object).unwrap().into_body();
    exit(&mut gap).await;
    let mut replay = open("cell/1", &format!("{initial}&{part}")).await.into_body();
    assert_eq!(next(&mut replay).await.unwrap()["type"], "BOOKMARK");
    // A real deletion belongs only to the old owner. Name reuse without
    // a routing hint, on the other hand, must be seen by all consumers.
    write("DELETE", "demo.io/v1/widgets/second", &public, json!({})).await;
    put(&public, "second").await;
    assert_eq!(next(&mut zero).await.unwrap()["type"], "ADDED");

    // A disconnected fleet watch may miss a platform definition replacement
    // even when its own cell has no new events. The response token must change.
    let before = open("cell/1", initial).await;
    let token = before.headers()["tenon-membership"].clone();
    let mut body = before.into_body();
    assert_eq!(next(&mut body).await.unwrap()["type"], "ADDED");
    let bookmark = next(&mut body).await.unwrap();
    let rv = bookmark["object"]["metadata"]["resourceVersion"].as_str().unwrap();
    write("DELETE", "tenon.io/v1/tenonresourcedefinitions/widgets.demo.io", "platform", json!({}))
        .await;
    define("platform", true).await;
    let resumed = open("cell/1", &format!("resourceVersion={rv}")).await;
    assert_ne!(resumed.headers()["tenon-membership"], token);
    assert_eq!(next(&mut body).await.unwrap()["object"]["code"], 410);
}

#[tokio::test]
async fn fleet_initial_reads_overlap_in_order_and_recover_after_a_partial_scan() {
    use crate::api::requests::{TRD, call_json};
    use hyper::Method;

    let api = Api::new(dev(), Duration::from_secs(60)).await;
    let trd = json!({
        "apiVersion":"tenon.io/v1", "kind":"TenonResourceDefinition",
        "metadata":{"name":"widgets.demo.io"},
        "spec":{"managed":true, "scope":"Cluster", "group":"demo.io",
                "names":{"plural":"widgets", "kind":"Widget"},
                "versions":[{"name":"v1", "served":true, "storage":true}]}
    });
    assert_eq!(call_json(&api, Method::POST, TRD, trd).await.0, 201);
    let mut uids = vec![];
    for name in ["a", "b"] {
        let tenant = json!({"apiVersion":"tenon.io/v1", "kind":"TenonTenant",
            "metadata":{"name":name}, "spec":{"cell":0}});
        let path = "/apis/tenon.io/v1/tenontenants";
        let (code, t) = call_json(&api, Method::POST, path, tenant).await;
        assert_eq!(code, 201, "{t}");
        uids.push(t["metadata"]["uid"].as_str().unwrap().to_owned());
    }
    let ctx = obj::Ctx {
        cells: 1,
        delegated: true,
        version: "v1".into(),
        ident: master().unwrap(),
        access: obj::TenantAccess::Managed,
        ..Default::default()
    };
    let last = FLEET_BATCHES * READ_BATCH + READ_BATCH;
    let mut expected = vec![];
    for i in 0..=last {
        let uid = if i == 1 { "gone" } else { &uids[i % 2] };
        let name = format!("widget-{}", i / 2);
        let dk = obj::scoped_data_key("demo.io", "widgets", uid, "", &name);
        let key = obj::parse_data_key(&dk).unwrap();
        let mut object = json!({"metadata":{"name":name,"labels":{
            "keep": if i == 5 { "no" } else { "yes" },
            "route": if i == 9 { "0000000000000001" } else { "0000000000000000" }
        }}});
        if i == last {
            object["blob"] = json!("x".repeat(PREFETCH_BYTES));
        }
        let op = obj::Op::Create { key, object };
        let rev = api.store.op(op, ctx.clone()).await.unwrap().record.rev;
        if !matches!(i, 1 | 5 | 9) {
            expected.push((uid, name, rev));
        }
    }
    let open = async || {
        let req = Request::get(concat!(
            "/apis/demo.io/v1/widgets?watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan",
            "&labelSelector=keep%3Dyes&partition=0/2&partitionLabel=route"
        ))
        .header("tenon-scope", "cell/0")
        .header("accept", "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1")
        .body(http_body_util::Empty::new()).unwrap();
        let r = route(&api, master(), req).await;
        assert_eq!(r.status(), 200);
        r.into_body()
    };
    let slot = api.watches.slot(obj::ALL_TENANTS, "test").unwrap();
    // Leave room for the first window, but not the last, large record.
    let hold = slot.tenant.budget.charge(UID_BYTES - (64 << 10)).unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    READ_PAUSE.set(Some(tx));
    let mut body = open().await;
    let mut waits = vec![];
    for _ in 0..FLEET_BATCHES {
        waits.push(tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap());
    }
    assert_eq!(slot.tenant.catchups.available_permits(), UID_CATCHUPS - FLEET_BATCHES);
    READ_PAUSE.set(None);
    // Let later batches finish first. Neither tenant nor revision may be reassigned.
    waits.sort_unstable_by_key(|w| w.0);
    for (_, go) in waits.into_iter().rev() {
        go.send(()).unwrap();
        tokio::task::yield_now().await;
    }
    let check = async |body: &mut RespBody, n: usize| {
        for (uid, name, rev) in &expected[..n] {
            let ev = next(body).await.unwrap();
            assert_eq!(ev["type"], "ADDED", "{ev}");
            assert_eq!(ev["tenantUID"], *uid);
            assert_eq!(ev["object"]["kind"], "PartialObjectMetadata");
            assert_eq!(ev["object"]["metadata"]["name"], *name);
            assert_eq!(ev["object"]["metadata"]["resourceVersion"], rev.to_string());
        }
    };
    check(&mut body, expected.len() - 1).await;
    let err = next(&mut body).await.unwrap();
    assert_eq!(err["type"], "ERROR", "{err}");
    assert_eq!(err["object"]["code"], 429);
    assert!(next(&mut body).await.is_none());
    drop(hold);
    assert_eq!(slot.tenant.budget.used.load(Ordering::Relaxed), 0);
    assert_eq!(slot.tenant.catchups.available_permits(), UID_CATCHUPS);
    let mut retry = open().await;
    check(&mut retry, expected.len()).await;
    let end = next(&mut retry).await.unwrap();
    assert_eq!(end["type"], "BOOKMARK", "{end}");
    let md = &end["object"]["metadata"];
    assert_eq!(md["annotations"]["k8s.io/initial-events-end"], "true");
    assert!(
        md["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap()
            >= expected.last().unwrap().2
    );
}

#[tokio::test]
async fn byte_refusal_preserves_cursor_for_live_replay_and_scan() {
    let mut api = Api::new(dev(), Duration::from_secs(5)).await;
    let from = ns(&api, "a").await;
    api.watches.settled(from).await;
    let q = format!("watch=1&resourceVersion={from}");
    let mut live = watch(&api, &q).await;
    let slot = api.watches.slot("", "test").unwrap();
    let hold = slot.tenant.budget.charge(UID_BYTES).unwrap();
    let b = ns(&api, "b").await;
    let c = ns(&api, "c").await;
    api.watches.settled(c).await;
    let mut replay = watch(&api, &q).await;
    for body in [&mut live, &mut replay] {
        let ev = next(body).await.unwrap();
        assert_eq!(ev["type"], "ERROR", "{ev}");
        assert_eq!(ev["object"]["code"], 429, "{ev}");
        assert!(next(body).await.is_none());
    }
    drop(hold);
    for scan in [false, true] {
        if scan {
            api.test_cell().watches = Hub::without_replay(api.store.clone());
            let slot = api.watches.slot("", "test").unwrap();
            let _hold = slot.tenant.budget.charge(UID_BYTES).unwrap();
            let mut body = watch(&api, &q).await;
            let ev = next(&mut body).await.unwrap();
            assert_eq!(ev["object"]["code"], 429, "{ev}");
        }
        let mut body = watch(&api, &q).await;
        for rv in [b, c] {
            let ev = next(&mut body).await.unwrap();
            assert_eq!(ev["type"], "ADDED", "{ev}");
            assert_eq!(ev["object"]["metadata"]["resourceVersion"], rv.to_string());
        }
    }
    api.store.set_horizon(c).await;
    let req = Request::builder()
        .uri(format!("http://x/apis/tenon.io/v1/tenonnamespaces?{q}"))
        .body(http_body_util::Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(route(&api, master(), req).await.status(), 410);
}

/// A group scan answered 429 (a busy leader's peer budget) is retried after a backoff
/// instead of ending the watch. A real 429 needs >1024 in-flight peer scans, so it is
/// injected at the scan boundary.
#[tokio::test]
async fn watch_scan_429_backs_off_and_retries() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    ns(&api, "a").await;
    SCAN_ERR.set(429);
    let mut body = watch(&api, "watch=1&resourceVersion=0").await;
    let ev = next(&mut body).await.expect("no event after the 429");
    assert_eq!(ev["type"], "ADDED", "{ev}");
    assert_eq!(ev["object"]["metadata"]["name"], "a");
    assert_eq!(SCAN_ERR.get(), 0, "the injected 429 was not consumed");
}

/// A scan routed by an old topology epoch (a split during the
/// watch) makes the watcher re-read the topology and restart the round; it still delivers
/// every object once (injected at the scan boundary, like the 429 above).
#[tokio::test]
async fn watch_scan_stale_retries_with_new_topology() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    ns(&api, "a").await;
    ns(&api, "b").await;
    SCAN_ERR.set(1);
    let mut body = watch(&api, "watch=1&resourceVersion=0").await;
    let mut names = HashSet::new();
    while names.len() < 2 {
        let ev = next(&mut body).await.expect("missing objects after the retry");
        assert_ne!(ev["type"], "ERROR", "{ev}");
        if ev["type"] == "ADDED" {
            names.insert(ev["object"]["metadata"]["name"].as_str().unwrap_or_default().to_string());
        }
    }
    assert_eq!(SCAN_ERR.get(), 0, "the injected stale was not consumed");
}

async fn write_ns(api: &Api, name: &str, label: &str) -> u64 {
    let body = json!({"apiVersion": "tenon.io/v1", "kind": "TenonNamespace",
        "metadata": {"name": name, "labels": {"l": label}}});
    let (status, v) = match label {
        "a" => call_json(api, Method::POST, NS, body).await,
        _ => call_json(api, Method::PATCH, &format!("{NS}/{name}"), body).await,
    };
    assert!(matches!(status, 200 | 201), "{v}");
    v["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap()
}

/// Inject one change between the scan's revision cut and its first read, then
/// require progress to a bookmark or terminal error without repeating the scan.
async fn paused_watch(api: &Api, path: &str, q: &str, inject: impl AsyncFnOnce(u64)) -> Vec<Value> {
    let (tx, mut paused) = mpsc::unbounded_channel();
    let go = Arc::new(Notify::new());
    SCAN_PAUSE.set(Some((tx, go.clone())));
    api.store.fresh(0).await.unwrap();
    api.watches.settled(api.store.latest()).await;
    let (status, mut body) = watch_as(api, master(), path, q).await;
    assert_eq!(status, 200);
    let cut = tokio::time::timeout(Duration::from_secs(5), paused.recv()).await.unwrap().unwrap();
    inject(cut).await;
    go.notify_one();
    let mut out = vec![];
    loop {
        let ev = tokio::select! {
            Some(_) = paused.recv() => panic!("the scan was repeated"),
            ev = next(&mut body) => ev.expect("watch closed early"),
        };
        let done = matches!(ev["type"].as_str(), Some("BOOKMARK" | "ERROR"));
        out.push(ev);
        if done {
            break;
        }
    }
    SCAN_PAUSE.set(None);
    out
}

/// k rewritten at r2 above a rescan's `latest` = r1 (its r1 index entry is gone) must
/// still be delivered (by the hub), not skipped.
#[tokio::test]
async fn rescan_sees_key_rewritten_above_latest() {
    let mut api = api().await;
    api.test_cell().watches = Hub::without_replay(api.store.clone());
    let r1 = write_ns(&api, "k", "a").await;
    let mut r2 = 0;
    let q = format!("watch=1&resourceVersion={}&allowWatchBookmarks=true", r1 - 1);
    let out = paused_watch(&api, NS, &q, async |_| r2 = write_ns(&api, "k", "b").await).await;
    assert!(r2 > r1);
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!(rv(&out[0]), r2);
    assert_eq!(out[1]["type"], "BOOKMARK");
    assert!(rv(&out[1]) >= r2);
}

/// A watch whose task fails ends with an ERROR event carrying the Status, not silently.
#[tokio::test]
async fn failed_watch_sends_error_event() {
    let api = api().await;
    SCAN_FAIL.set(true);
    let mut body = watch(&api, "watch=1").await;
    let error = next(&mut body).await.unwrap();
    SCAN_FAIL.set(false);
    assert_eq!(error["type"], "ERROR");
    assert_eq!(error["object"]["code"], 504);
    assert!(next(&mut body).await.is_none());
}

/// The initial scan does not chase a writer that keeps rewriting the watched set above its
/// `latest`, and its initial-events-end bookmark (like keepalives) is held until every
/// skipped key's newer state is delivered (a bookmark must not claim a state the
/// stream never had).
#[tokio::test]
async fn watch_list_scan_does_not_chase_writer() {
    let api = api().await;
    for k in ["k0", "k1", "k2"] {
        write_ns(&api, k, "a").await;
    }
    let mut last = 0;
    let q =
        "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true";
    let out = paused_watch(&api, NS, q, async |_| {
        for k in ["k0", "k1", "k2"] {
            last = write_ns(&api, k, "b").await;
        }
    })
    .await;
    let (bm, evs) = out.split_last().expect("no frames");
    assert_eq!(bm["type"], "BOOKMARK", "{out:?}");
    assert!(rv(bm) >= last, "{out:?}");
    let mut names: Vec<_> = evs.iter().map(|v| &v["object"]["metadata"]["name"]).collect();
    names.sort_by_key(|v| v.to_string());
    assert_eq!(names, ["k0", "k1", "k2"], "{out:?}");
}

#[tokio::test]
async fn watch_midstream_expiry_sends_error_event() {
    let mut api = api().await;
    // A fully replayable watch need not scan compacted history and can keep
    // delivering bookmarks forever. Require a scan from behind the hub.
    api.test_cell().watches = Hub::without_replay(api.store.clone());
    setup(&api).await;
    // The reply can precede publication on the local watch hub. Use the
    // acknowledged revision, not an arbitrarily old local watermark.
    let w = widget(&api, "w1", 1).await;
    let rv = w["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap();
    ns(&api, "other").await;
    let q = format!("watch=1&resourceVersion={rv}&allowWatchBookmarks=true");
    let out = paused_watch(&api, WIDGETS, &q, async |_| api.store.set_horizon(rv + 1).await).await;
    assert_eq!(out.len(), 1, "{out:?}");
    let ev = &out[0];
    assert_eq!(ev["type"], "ERROR", "{ev}");
    assert_eq!(ev["object"]["kind"], "Status");
    assert_eq!(ev["object"]["reason"], "Expired");
    assert_eq!(ev["object"]["code"], 410);
}

/// History compacted above the cursor while the scan runs (a replica's
/// horizon read after it) reseeds the watcher: it ends with a 410 ERROR (the client relists).
#[tokio::test]
async fn watch_reseeds_when_horizon_passes_cursor_mid_scan() {
    let mut api = Api::new(dev(), Duration::from_millis(40)).await;
    api.test_cell().watches = Hub::without_replay(api.store.clone());
    let rv = ns(&api, "a").await;
    // The hub is past `rv`: the watch scans.
    ns(&api, "b").await;
    let q = format!("watch=1&resourceVersion={rv}");
    let out = paused_watch(&api, NS, &q, async |_| api.store.set_horizon(rv + 1).await).await;
    let ev = out.last().unwrap();
    assert_eq!(ev["type"], "ERROR", "{ev}");
    assert_eq!(ev["object"]["code"], 410, "{ev}");
}

/// Lose the record between the index page and the point read. A resume cannot
/// invent a deletion at the revision of a live write, even before the next bookmark.
#[tokio::test]
async fn missing_live_record_requires_relist() {
    let mut api = Api::new(dev(), Duration::from_millis(40)).await;
    api.test_cell().watches = Hub::without_replay(api.store.clone());
    let rv = ns(&api, "a").await;
    let last = ns(&api, "b").await;
    api.watches.settled(last).await;
    SCAN_MISSING.set(true);
    let mut body = watch(&api, &format!("watch=1&resourceVersion={rv}")).await;
    let ev = next(&mut body).await.unwrap();
    assert!(!SCAN_MISSING.get());
    assert_eq!(ev["type"], "ERROR", "{ev}");
    assert_eq!(ev["object"]["code"], 410);
}

/// A second write outside the selector can move its exit past the scan's cut. The hub
/// won't send that second write, so accepting its bookmark would leave a stale object.
#[tokio::test]
async fn cold_resume_cannot_skip_selector_exit() {
    let mut api = Api::new(dev(), Duration::from_millis(25)).await;
    api.test_cell().watches = Hub::without_replay(api.store.clone());
    let from = ns(&api, "a").await;
    let patch = async |label: &str| {
        let data = json!({"metadata":{"labels":{"keep":label}}});
        let (status, v) = call_json(&api, Method::PATCH, &format!("{NS}/a"), data).await;
        assert_eq!(status, 200, "{v}");
        v["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap()
    };
    let exit = patch("no").await;
    let q =
        format!("watch=1&resourceVersion={from}&labelSelector=%21keep&allowWatchBookmarks=true");
    let out = paused_watch(&api, NS, &q, async |cut| {
        assert!(cut >= exit);
        let changed = patch("still-no").await;
        assert!(changed > cut);
        api.watches.settled(changed).await;
    })
    .await;
    assert_eq!(out.len(), 1, "{out:?}");
    let ev = &out[0];
    assert_eq!(ev["type"], "ERROR", "{ev}");
    assert_eq!(ev["object"]["code"], 410);

    // A fresh scan can now deliver the exit, even though namespaces have no shard.
    let mut body = watch(&api, &q).await;
    let ev = next(&mut body).await.unwrap();
    assert_eq!(ev["type"], "DELETED", "{ev}");
    assert_eq!(ev["object"]["metadata"]["name"], "a");
}

/// Metadata-only watches still page over full records. Two large records end
/// the page at the byte limit before the third key in the same group.
#[tokio::test]
async fn initial_metadata_refills_byte_limited_page() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    let res =
        obj::builtin_resources().into_iter().find(|r| r.type_() == obj::NAMESPACE_TYPE).unwrap();
    let mut names = vec![];
    for i in 0..1000 {
        let name = format!("p{i:05}");
        if api.store.owner(&res.key("", &name).data()).await.unwrap().0 == 0 {
            names.push(name);
            if names.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(names.len(), 3);
    let blob = "x".repeat(crate::node::core::SCAN_BYTES / 2);
    ns_with_blob(&api, &names[0], &blob).await;
    ns_with_blob(&api, &names[1], &blob).await;
    let last = ns(&api, &names[2]).await;
    api.watches.settled(last).await;
    let req = Request::builder()
        .uri("http://x/apis/tenon.io/v1/tenonnamespaces?watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan")
        .header("accept", "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1")
        .body(http_body_util::Full::new(Bytes::new())).unwrap();
    let mut body = route(&api, master(), req).await.into_body();
    for name in names {
        let ev = next(&mut body).await.unwrap();
        assert_eq!(ev["type"], "ADDED", "{ev}");
        assert_eq!(ev["object"]["metadata"]["name"], name);
    }
    assert_eq!(next(&mut body).await.unwrap()["type"], "BOOKMARK");
}

/// A group that returns a full PAGE makes the catch-up scan refill from the
/// next page; a watch from 0 over 4000 objects (500 per group) must deliver all of them.
#[tokio::test]
async fn watch_scan_refills_full_pages() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    let mut js = tokio::task::JoinSet::new();
    for t in 0..32 {
        let api = api.clone();
        js.spawn(async move {
            for i in (t..4000).step_by(32) {
                ns(&api, &format!("p{i}")).await;
            }
        });
    }
    while let Some(r) = js.join_next().await {
        r.unwrap();
    }
    let (gs, e) = api.store.topo().await.unwrap();
    let typ = obj::type_prefix(obj::NAMESPACE_TYPE);
    let (lo, hi) = (obj::with_rev(typ.clone(), 0), obj::with_rev(typ, u64::MAX));
    let mut full = false;
    for &g in gs.iter() {
        let rows = api.store.scan_group(g, e, &lo, &hi, PAGE).await.unwrap().0;
        full |= rows.len() == PAGE;
    }
    assert!(full, "no group holds a full PAGE: the refill cannot run");
    let mut body = watch(&api, "watch=1&resourceVersion=0").await;
    let mut names = HashSet::new();
    let end = Instant::now() + Duration::from_secs(60);
    while names.len() < 4000 {
        assert!(Instant::now() < end, "watch delivered {} of 4000", names.len());
        let ev = next(&mut body).await.expect("watch ended early");
        assert_ne!(ev["type"], "ERROR", "{ev}");
        if ev["type"] == "ADDED" {
            names.insert(ev["object"]["metadata"]["name"].as_str().unwrap_or_default().to_string());
        }
    }
}

/// A client that leaves mid-scan ends its catch-up scan at once (it holds scan permits and
/// store time): abandoned scans ran on until they had an event to send.
#[tokio::test]
async fn scan_stops_when_client_leaves() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    ns(&api, "a").await;
    let (tx, mut paused) = mpsc::unbounded_channel();
    SCAN_PAUSE.set(Some((tx, Arc::new(Notify::new()))));
    let body = watch(&api, "watch=1&resourceVersion=0").await;
    paused.recv().await.expect("the scan never paused");
    let open = |api: &Api| {
        let load = |s: &Shard| s.load.load(Ordering::Relaxed);
        api.watches.shards.iter().map(load).sum::<usize>()
    };
    assert_eq!(open(&api), 1);
    // The paused scan is never resumed: only the client leaving can end it.
    drop(body);
    let end = Instant::now() + Duration::from_secs(2);
    while open(&api) > 0 {
        assert!(Instant::now() < end, "the scan outlived its client");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    SCAN_PAUSE.set(None);
}

/// With one re-armed timer per watch, a stream of events must not starve the keepalive
/// bookmarks or `timeoutSeconds`: both fire on time while batches keep arriving.
#[tokio::test]
async fn busy_watch_still_bookmarks_and_times_out() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    ns(&api, "a").await;
    let rv = api.store.latest();
    let q = format!("watch=1&resourceVersion={rv}&allowWatchBookmarks=true&timeoutSeconds=1");
    let t0 = Instant::now();
    let mut body = watch(&api, &q).await;
    let writer = {
        let api = api.clone();
        tokio::spawn(async move {
            for i in 0.. {
                ns(&api, &format!("w{i}")).await;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    };
    let (mut added, mut bookmarks) = (0, 0);
    while let Some(ev) = next(&mut body).await {
        match ev["type"].as_str() {
            Some("ADDED") => added += 1,
            Some("BOOKMARK") => bookmarks += 1,
            _ => panic!("{ev}"),
        }
    }
    let took = t0.elapsed();
    writer.abort();
    assert!(added > 20, "only {added} events");
    assert!(bookmarks >= 5, "only {bookmarks} bookmarks in {took:?}");
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_secs(3),
        "timeoutSeconds=1 ended after {took:?}"
    );
}

/// The exact suffix since a watch's cursor, including the last commit before the bookmark.
async fn check_history(body: &mut RespBody, expected: &[(u64, String)]) {
    let target = expected.last().unwrap().0;
    let events = through_bookmark(body, target).await;
    assert_eq!(events.len(), expected.len(), "through {target}");
    for (ev, (rev, name)) in events.iter().zip(expected) {
        assert_eq!(ev["type"], "ADDED", "{ev}");
        assert_eq!(rv(ev), *rev, "{ev}");
        assert_eq!(ev["object"]["metadata"]["name"], *name);
    }
}

/// Watchers spread over several hub shards each get every event once and in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sharded_hub_delivers_in_order_and_bookmarks_behind() {
    let mut api = Api::new(dev(), Duration::from_millis(20)).await;
    api.test_cell().watches = Hub::with_shards(api.store.clone(), 4, 1, RECENT);
    ns(&api, "a").await;
    let rv = api.store.latest();
    let q = format!("watch=1&resourceVersion={rv}&allowWatchBookmarks=true");
    let mut bodies = vec![];
    for _ in 0..8 {
        bodies.push(watch(&api, &q).await);
    }
    let loads = |api: &Api| {
        let load = |s: &Shard| s.load.load(Ordering::Relaxed);
        api.watches.shards.iter().map(load).collect::<Vec<_>>()
    };
    assert_eq!(loads(&api), [2, 2, 2, 2], "watchers not spread over shards");
    // Require a bookmark on every shard between bursts, even on a fast writer.
    for start in [0, 150] {
        let mut writes = vec![];
        for i in start..start + 150 {
            let name = format!("w{i}");
            writes.push((ns(&api, &name).await, name));
        }
        for body in &mut bodies {
            check_history(body, &writes).await;
        }
    }
    // Closed watches leave their shard.
    drop(bodies);
    let end = Instant::now() + Duration::from_secs(5);
    while loads(&api) != [0, 0, 0, 0] {
        assert!(Instant::now() < end, "loads after close: {:?}", loads(&api));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A watch from the rev its shard has handled (an informer's list rv) opens without a
/// catch-up scan (every scan fails here), and still gets the next events.
#[tokio::test]
async fn watch_at_current_rv_does_not_scan() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    ns(&api, "a").await;
    let rv = api.store.latest();
    api.watches.settled(rv).await;
    SCAN_FAIL.set(true);
    let mut body = watch(&api, &format!("watch=1&resourceVersion={rv}")).await;
    let b = ns(&api, "b").await;
    let ev = next(&mut body).await.expect("no event");
    SCAN_FAIL.set(false);
    assert_eq!(ev["type"], "ADDED", "{ev}");
    assert_eq!(ev["object"]["metadata"]["resourceVersion"], b.to_string());
}

/// A watch from below its shard's position gets the events it missed from the shard's recent
/// batches, or scans when they are no longer kept: events in (from, handled] were fanned out
/// before it joined.
#[tokio::test]
async fn watch_behind_hub_replays_or_scans() {
    let mut api = Api::new(dev(), Duration::from_millis(40)).await;
    api.test_cell().watches = Hub::with_shards(api.store.clone(), 1, FILL, 1);
    let mut revs = vec![];
    for name in ["a", "b", "c"] {
        // One batch each.
        revs.push(ns(&api, name).await);
        api.watches.settled(api.store.latest()).await;
    }
    let [a, b, _] = revs[..] else { unreachable!() };
    let first = async |rv: u64| {
        let mut body = watch(&api, &format!("watch=1&resourceVersion={rv}")).await;
        next(&mut body).await.expect("no event")
    };
    // Only c's batch is kept: a watch from b replays it, one from a must scan.
    SCAN_FAIL.set(true);
    let (from_b, from_a) = (first(b).await, first(a).await);
    SCAN_FAIL.set(false);
    assert_eq!(from_b["type"], "ADDED", "{from_b}");
    assert_eq!(from_b["object"]["metadata"]["name"], "c", "{from_b}");
    assert_eq!(from_a["type"], "ERROR", "the watch did not scan: {from_a}");
    let ev = first(a).await;
    assert_eq!(ev["object"]["metadata"]["name"], "b", "{ev}");
}

/// Watches opened at a recent rev while a writer runs (like an informer after its list:
/// some join their shard at or above its position and skip the scan, some below it and
/// scan) each get every later event exactly once, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watches_opened_during_writes_miss_nothing() {
    // Without replay, a few recent events, all of them.
    for keep in [0, 2, RECENT] {
        opened_during_writes(keep).await;
    }
}

async fn opened_during_writes(keep: usize) {
    let mut api = Api::new(dev(), Duration::from_millis(20)).await;
    api.test_cell().watches = Hub::with_shards(api.store.clone(), 3, 4, keep);
    let mut from = ns(&api, "a").await;
    let mut writes = vec![];
    let mut watchers = vec![];
    // Vary the commits between list and registration across the replay boundary.
    // Every watcher also joins while there are still writes to come.
    for gap in [0, 1, 2, 3, 9].into_iter().cycle().take(30) {
        let start = writes.len();
        let q = format!("watch=1&resourceVersion={from}&allowWatchBookmarks=true");
        for step in 0..10 {
            if step == gap {
                api.watches.settled(from).await;
                watchers.push((start, watch(&api, &q).await));
            }
            let name = format!("w{}", writes.len());
            from = ns(&api, &name).await;
            writes.push((from, name));
        }
    }
    for (start, mut body) in watchers {
        check_history(&mut body, &writes[start..]).await;
    }
}

fn event(rev: u64, old: Option<&[&str]>, new: &[&str], tombstone: bool) -> Event {
    let rec = |pairs: &[&str], tombstone: bool| obj::Record {
        access: Default::default(),
        rev,
        create_rev: 1,
        pairs: pairs.iter().map(|p| p.to_string()).collect(),
        data: match tombstone {
            true => obj::Data::Tombstone,
            false => obj::Data::Full(obj::Obj::new(json!({"metadata": {"name": "a"}}))),
        },
        chain: 0,
        since: 0,
    };
    let key = obj::builtin_resources().remove(0).key("", "a");
    let (old, new) = (old.map(|p| rec(p, false)), rec(new, tombstone));
    Event { rev, key, old, new }
}

/// A replay goes to the watchers the fan-out would have sent the event to: its type's, its
/// namespace's, and those indexed under a pair of its new or (left) old state.
#[test]
fn replay_routes_like_the_fan_out() {
    let typ = obj::builtin_resources().remove(0).type_();
    let key = |p: &str| format!("{typ}\0{p}");
    let mut ev = event(2, Some(&["app=a"]), &["app=b"], false);
    ev.key.ns = "x".into();
    for k in [typ.clone(), key("app=a"), key("app=b"), key("@x")] {
        assert!(routes(&ev, &k), "{k:?}");
    }
    let other = [key("app=c"), key("@y"), key("@"), format!("{typ}x"), "x/y".into()];
    for k in other.into_iter().chain([typ[1..].into()]) {
        assert!(!routes(&ev, &k), "{k:?}");
    }
    // A deletion is routed by its last state only.
    let ev = event(3, Some(&["app=a"]), &["app=a"], true);
    assert!(routes(&ev, &key("app=a")));
    let ev = event(3, None, &["app=a"], true);
    assert!(!routes(&ev, &key("app=a")) && routes(&ev, &typ));
}

/// The kept batches stay contiguous: batches without events are not kept, the oldest go
/// first past `keep` events, and a gap (or the first batch) leaves nothing to replay from.
#[test]
fn recent_batches_cover_everything_above_floor() {
    let batch = |revs: &[u64], watermark| {
        let events = revs.iter().map(|&r| event(r, None, &[], false)).collect();
        let reset = false;
        Arc::new(Committed { events, watermark, reset, skipped: false })
    };
    let after = |r: &Recent, from| r.after("", from).map(|e| e.rev).collect::<Vec<_>>();
    let mut r = Recent::new(3);
    assert_eq!(r.floor(""), None);
    r.push(&batch(&[1], 1));
    // The first batch only starts the range.
    assert_eq!((r.floor(""), r.windows.len()), (Some(1), 0));
    r.push(&batch(&[2], 2));
    r.push(&batch(&[], 3));
    r.push(&batch(&[4, 5], 5));
    assert_eq!((r.floor(""), after(&r, 1)), (Some(1), vec![2, 4, 5]));
    r.push(&batch(&[6], 6));
    assert_eq!((r.floor(""), r.events), (Some(3), 3));
    assert_eq!((after(&r, 3), after(&r, 4)), (vec![4, 5, 6], vec![5, 6]));
    assert!(after(&r, 6).is_empty());
    r.gap();
    assert_eq!(r.floor(""), None);
    r.push(&batch(&[7], 7));
    assert_eq!((r.floor(""), after(&r, 6)), (Some(7), vec![]));
}

#[test]
fn quiet_replay_survives_a_hot_uid_and_mixed_batches() {
    let batch = |items: &[(u64, &str)]| {
        let events = items
            .iter()
            .map(|&(rev, uid)| {
                let mut e = event(rev, None, &[], false);
                e.key.tenant = uid.to_string();
                e
            })
            .collect();
        Arc::new(Committed {
            events,
            watermark: items.last().unwrap().0,
            reset: false,
            skipped: false,
        })
    };
    let mut recent = Recent::new(4);
    recent.push(&batch(&[(1, "hot")]));
    recent.push(&batch(&[(2, "quiet"), (3, "hot")]));
    for rev in 4..20 {
        recent.push(&batch(&[(rev, "hot")]));
    }
    assert_eq!(recent.floor("quiet"), Some(1));
    assert_eq!(recent.after("quiet", 1).map(|e| e.rev).collect::<Vec<_>>(), [2]);
    assert!(recent.floor("hot").unwrap() >= 16);
    let from = recent.floor(obj::ALL_TENANTS).unwrap();
    assert!(from >= 16);
    let got = recent.after(obj::ALL_TENANTS, from).map(|e| e.rev).collect::<Vec<_>>();
    assert_eq!(got, (from + 1..20).collect::<Vec<_>>());
    recent.gap();
    assert_eq!(recent.floor("quiet"), None);
}

/// A catch-up event carries the stored JSON as stored, framed like the hub's live events.
#[tokio::test]
async fn scan_frames_carry_the_stored_json() {
    let api = Api::new(dev(), Duration::from_millis(40)).await;
    ns(&api, "a").await;
    let mut body = watch(&api, "watch=1&resourceVersion=0").await;
    let f = tokio::time::timeout(Duration::from_secs(10), body.frame()).await;
    let f = f.unwrap().unwrap().unwrap().into_data().unwrap();
    let key = obj::data_key(obj::NAMESPACE_TYPE, "", "a");
    let rec = api.store.get(&key).await.unwrap().expect("stored");
    let raw = rec.raw().unwrap().raw();
    assert_eq!(f, wrap("ADDED", raw.as_bytes()), "{f:?}");
}
