use super::*;
use hyper::Uri;
use hyper::body::Frame;
use std::pin::Pin;
use std::task::{Context, Poll};

pub(super) const NS: &str = "/apis/tenon.io/v1/tenonnamespaces";
pub(super) const TRD: &str = "/apis/tenon.io/v1/tenonresourcedefinitions";
pub(super) const WIDGETS: &str = "/apis/demo.tenon.io/v1/namespaces/demo/widgets";
pub(super) const ROLES: &str = "/apis/tenon.io/v1/tenonroles";
pub(super) const BINDINGS: &str = "/apis/tenon.io/v1/tenonrolebindings";

pub(super) fn ident() -> Option<Identity> {
    Some(Identity { user: "tester".into(), groups: vec!["system:masters".into()] })
}

pub(super) async fn api() -> Api {
    Api::new(Store::spawn(None, Duration::from_secs(3600)), Duration::from_millis(40)).await
}

async fn configured(config: Config) -> Api {
    let store = Store::spawn(None, Duration::from_secs(3600));
    Api::start(&[store], config).await.unwrap()
}

impl Api {
    // Give just this reader a cold hub or an intercepted store. Other readers
    // and the actual forwarding callbacks keep using the live cell.
    pub(super) fn test_cell(&mut self) -> &mut Cell {
        self.test_cell = Some(Arc::new(Cell {
            store: self.store.clone(),
            root: self.root.clone(),
            cache_rev: self.cache_rev.clone(),
            watches: self.watches.clone(),
            requests: Default::default(),
            membership: Default::default(),
        }));
        Arc::get_mut(self.test_cell.as_mut().unwrap()).unwrap()
    }
}

pub(super) async fn call(
    api: &Api,
    method: Method,
    path: &str,
    ctype: &str,
    body: &[u8],
    accept: &str,
) -> (u16, String, Bytes) {
    call_as(api, ident(), method, path, ctype, body, accept).await
}

pub(super) async fn handle(
    api: &Api,
    who: Option<Identity>,
    method: Method,
    uri: Uri,
    headers: &HeaderMap,
    body: Bytes,
) -> hyper::Response<RespBody> {
    let mut req = hyper::Request::new(http_body_util::Full::new(body));
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    *req.headers_mut() = headers.clone();
    route(api, who, req).await
}

pub(super) async fn call_as(
    api: &Api,
    who: Option<Identity>,
    method: Method,
    path: &str,
    ctype: &str,
    body: &[u8],
    accept: &str,
) -> (u16, String, Bytes) {
    let uri: Uri = format!("http://localhost{path}").parse().unwrap();
    let mut headers = HeaderMap::new();
    if !ctype.is_empty() {
        headers.insert(CONTENT_TYPE, ctype.parse().unwrap());
    }
    if !accept.is_empty() {
        headers.insert(ACCEPT, accept.parse().unwrap());
    }
    let resp = handle(api, who, method, uri, &headers, Bytes::from(body.to_vec())).await;
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, ct, body)
}

pub(super) async fn call_json(api: &Api, method: Method, path: &str, body: Value) -> (u16, Value) {
    call_json_as(api, ident(), method, path, body).await
}

pub(super) async fn call_json_as(
    api: &Api,
    who: Option<Identity>,
    method: Method,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let ct =
        if method == Method::PATCH { "application/merge-patch+json" } else { "application/json" };
    let bytes = serde_json::to_vec(&body).unwrap();
    let (s, _, b) = call_as(api, who, method, path, ct, &bytes, "").await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

pub(super) async fn ns(api: &Api, name: &str) -> u16 {
    let (s, _) = call_json(
        api,
        Method::POST,
        NS,
        json!({"apiVersion":"tenon.io/v1","kind":"TenonNamespace","metadata":{"name":name}}),
    )
    .await;
    s
}

pub(super) async fn trd(api: &Api) -> u16 {
    let (s, _) = call_json(api, Method::POST, TRD, json!({
    "apiVersion": "tenon.io/v1", "kind": "TenonResourceDefinition",
    "metadata": {"name": "widgets.demo.tenon.io"},
    "spec": {
        "group": "demo.tenon.io", "scope": "Namespaced",
        "names": {"plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
        "versions": [{"name": "v1", "served": true, "storage": true}]
    }
})).await;
    s
}

pub(super) async fn widget(api: &Api, name: &str, n: u64) -> Value {
    let (s, v) = call_json(
        api,
        Method::POST,
        WIDGETS,
        json!({
            "apiVersion": "demo.tenon.io/v1", "kind": "Widget",
            "metadata": {"name": name, "labels": {"app": "web"}},
            "spec": {"n": n}
        }),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    v
}

pub(super) async fn setup(api: &Api) {
    assert_eq!(ns(api, "demo").await, 201);
    assert_eq!(trd(api).await, 201);
}

pub(super) fn alice() -> Option<Identity> {
    Some(Identity { user: "alice".into(), groups: vec!["dev".into()] })
}

pub(super) async fn as_alice(api: &Api, method: Method, path: &str, body: Value) -> (u16, Value) {
    call_json_as(api, alice(), method, path, body).await
}

/// Bind `rules` (and optional labelRules) to alice under role `name`.
pub(super) async fn grant(api: &Api, name: &str, rules: Value, label_rules: Value) {
    grant_to(api, name, rules, label_rules, json!({"kind":"Group","name":"dev"})).await;
}

pub(super) async fn grant_to(
    api: &Api,
    name: &str,
    rules: Value,
    label_rules: Value,
    subject: Value,
) {
    let (s, v) = call_json(
        api,
        Method::POST,
        ROLES,
        json!({"metadata": {"name": name}, "rules": rules, "labelRules": label_rules}),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    let (s, v) = call_json(
        api,
        Method::POST,
        BINDINGS,
        json!({"metadata": {"name": name},
        "roleRef": {"name": name}, "subjects": [subject]}),
    )
    .await;
    assert_eq!(s, 201, "{v}");
}

pub(super) async fn watch_as(
    api: &Api,
    who: Option<Identity>,
    path: &str,
    query: &str,
) -> (u16, RespBody) {
    let uri: Uri = format!("http://localhost{path}?{query}").parse().unwrap();
    let resp = handle(api, who, Method::GET, uri, &HeaderMap::new(), Bytes::new()).await;
    (resp.status().as_u16(), resp.into_body())
}

pub(super) fn rv(v: &Value) -> u64 {
    let rv = v["object"]["metadata"]["resourceVersion"].as_str().unwrap();
    rv.parse().unwrap()
}

/// Only a clean end of stream is `None`. A timeout or malformed frame fails the test.
pub(super) async fn next_event(body: &mut RespBody) -> Option<Value> {
    let frame = tokio::time::timeout(Duration::from_secs(10), body.frame())
        .await
        .expect("watch stalled")?
        .unwrap();
    Some(serde_json::from_slice(&frame.into_data().unwrap()).unwrap())
}

/// Read a revision-ordered history through a known commit. A bookmark promises
/// that no later event can be at or below that revision.
pub(super) async fn through_bookmark(body: &mut RespBody, target: u64) -> Vec<Value> {
    let mut events = vec![];
    let mut last = 0;
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ev = tokio::time::timeout_at(end, next_event(body))
            .await
            .unwrap_or_else(|_| panic!("watch at {last}, expected bookmark through {target}"))
            .expect("watch closed before bookmark");
        assert_ne!(ev["type"], "ERROR", "{ev}");
        let rev = rv(&ev);
        if ev["type"] == "BOOKMARK" {
            assert!(rev >= last, "bookmark {rev} after {last}");
            if rev >= target {
                return events;
            }
        } else {
            assert!(rev > last, "event {rev} after {last}: {ev}");
            events.push(ev);
        }
        last = rev;
    }
}

pub(super) async fn open_watch(api: &Api, accept: &str) -> RespBody {
    let uri: Uri = format!("http://localhost{WIDGETS}?watch=1&resourceVersion=0").parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, accept.parse().unwrap());
    handle(api, ident(), Method::GET, uri, &headers, Bytes::new()).await.into_body()
}

pub(super) async fn next_data(body: &mut RespBody) -> Bytes {
    tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap()
}

#[test]
fn only_rejections_allow_fast_rerouting() {
    for cbor in [false, true] {
        let err = ApiError::new(503, "ServiceUnavailable", "node restarting");
        let r = draining(cbor, &err);
        assert_eq!(r.headers()[RETRY_AFTER], "0");
        assert_eq!(r.headers()["tenon-draining"], "true");
        let unknown = ApiError::new(504, "Timeout", "outcome unknown");
        assert!(!error_response(cbor, &unknown).headers().contains_key(RETRY_AFTER));
    }
}

#[test]
fn deletecollection_retry_requires_rejection_of_all_writes() {
    for e in [ApiError::too_many("busy"), ApiError::new(503, "ServiceUnavailable", "no leader")] {
        let result = |out, errors, dry| {
            let err = delete_collection_result(out, errors, dry).unwrap_err();
            error_response(false, &err)
        };
        let partial = result(vec![json!({})], vec![e.clone()], false);
        assert_eq!(partial.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(!partial.headers().contains_key(RETRY_AFTER));

        // Even without confirmed successes, another parallel delete could have committed.
        let unknown = ApiError::new(504, "Timeout", "outcome unknown");
        let mixed = result(vec![], vec![e.clone(), unknown], false);
        assert_eq!(mixed.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(!mixed.headers().contains_key(RETRY_AFTER));
        assert!(result(vec![], vec![e.clone()], false).headers().contains_key(RETRY_AFTER));
        assert!(result(vec![json!({})], vec![e], true).headers().contains_key(RETRY_AFTER));
    }
}

#[tokio::test]
async fn decode_budget_rejects_large_writes_but_allows_small_writes_in_remaining_bytes() {
    let api = api().await;
    let request = |name: &str, large: bool| {
        let mut body = serde_json::to_vec(
            &json!({"apiVersion":"tenon.io/v1", "kind":"TenonNamespace", "metadata":{"name":name}}),
        )
        .unwrap();
        if large {
            body.resize(1 << 16, b' ');
        }
        Request::builder()
            .method("POST")
            .uri("http://x/apis/tenon.io/v1/tenonnamespaces")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    };
    let mut held = api.server.budgets.bodies.charge("");
    held.add(DECODE_BUDGET - 1024).unwrap();
    let resp = route(&api, ident(), request("large", true)).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers()[RETRY_AFTER], "1");
    assert_eq!(resp.headers()[hyper::header::CONNECTION], "close");
    let mut h2 = request("large", true);
    *h2.version_mut() = hyper::Version::HTTP_2;
    let refused = route(&api, ident(), h2).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!refused.headers().contains_key(hyper::header::CONNECTION));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(v["message"].as_str().unwrap().contains("decoded"), "{v}");
    assert_eq!(route(&api, ident(), request("small", false)).await.status(), StatusCode::CREATED);
    drop(held);
    assert_eq!(route(&api, ident(), request("large", true)).await.status(), StatusCode::CREATED);
    api.server.budgets.bodies.charge("").add(DECODE_BUDGET).unwrap();
}

struct Boom;

impl Body for Boom {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        panic!("body polled before authentication");
    }
}

/// One byte, then a client that never sends the rest.
pub(super) struct Trickle(pub(super) bool);

impl Body for Trickle {
    type Data = Bytes;
    type Error = ApiError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ApiError>>> {
        match std::mem::take(&mut self.0) {
            true => Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"{"))))),
            false => Poll::Pending,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn body_reads_have_a_total_deadline() {
    let body = UnsyncBoxBody::new(Trickle(true));
    let t = tokio::time::Instant::now();
    let within = Duration::from_millis(20);
    let e = collect_body(body, obj::MAX_OBJECT_SIZE, within, |_| Ok(())).await.unwrap_err();
    assert_eq!((e.code, e.reason.as_ref()), (408, "RequestTimeout"));
    assert_eq!(t.elapsed(), within);
}

#[tokio::test]
async fn authenticates_before_body_and_never_buffers_over_limit() {
    let api = api().await;
    let req = Request::builder().uri("http://x/apis").body(Boom).unwrap();
    let resp = route(&api, None, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let big = Bytes::from(vec![0u8; obj::MAX_OBJECT_SIZE + 1]);
    let req = Request::builder()
        .method("POST")
        .uri("http://x/apis/tenon.io/v1/tenonnamespaces")
        .body(Full::new(big))
        .unwrap();
    let resp = route(&api, ident(), req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Writes the handler refuses anyway never read the body (admin, core v1, unknown paths).
#[tokio::test]
async fn refused_writes_never_read_the_body() {
    let api = api().await;
    for (path, code) in [
        ("/tenon/admin/nodes", 403),
        ("/tenon/admin/maintenance", 403),
        ("/tenon/admin/stats", 403),
        ("/api/v1/namespaces", 405),
        ("/api/v1/pods", 404),
        ("/apis/x.io/v1/foos", 404),
        ("/nope", 404),
    ] {
        let req =
            Request::builder().method("POST").uri(format!("http://x{path}")).body(Boom).unwrap();
        assert_eq!(route(&api, plain(), req).await.status().as_u16(), code, "{path}");
    }
}

fn plain() -> Option<Identity> {
    Some(Identity { user: "u".into(), groups: Vec::new() })
}

#[tokio::test]
async fn mortise_credentials_never_fall_back_to_another_identity() {
    let api = api().await;
    let get = |path| Request::get(path).header(AUTHORIZATION, "bEaReR  mr1.invalid");
    for req in [
        get("/healthz"),
        get("/tenants/t/healthz"),
        get("/healthz").header("tenon-scope", "platform"),
        Request::get("/healthz").header(AUTHORIZATION, "Bearer other, Bearer mr1.bad"),
        Request::get("/healthz")
            .header(AUTHORIZATION, "Bearer other")
            .header(AUTHORIZATION, "Bearer mr1.bad"),
    ] {
        assert_eq!(route(&api, ident(), req.body(Boom).unwrap()).await.status(), 401);
    }
    let mut req = get("/tenants/t/healthz").header("x-remote-user", "someone").body(Boom).unwrap();
    let id = crate::authn::authenticate(req.headers_mut(), None, None);
    let resp = route(&api, id, req).await;
    assert_eq!(resp.status(), 401);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains("invalid Mortise credentials or scope"));
    for (user, expected) in
        [("controller:c", 401), ("mortise:c:vm:script", 401), ("mortise:m1", 200)]
    {
        let id = Identity { user: user.into(), groups: vec!["mortise".into()] };
        let req = Request::get("/healthz").body(Boom).unwrap();
        assert_eq!(route(&api, Some(id), req).await.status(), expected);
    }
}

// Enter just after bearer verification, with the real tenant, store, RBAC
// and watch hub. No test tokens or verifier bypass in the public router.
async fn guest(api: &Api, user: &str, exp: u64, method: Method, url: &str, data: Value) -> Resp {
    let ident = Identity { user: user.into(), groups: vec![] };
    let mut api = api.clone();
    api.mortise = ident.guest().then(|| (ident.clone(), exp, Arc::default()));
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let segs: Vec<_> = path.trim_start_matches('/').split('/').collect();
    let q = query_map(query);
    let mut r = Req {
        ident,
        method,
        watch: q.contains_key("watch"),
        q,
        query: None,
        headers: HeaderMap::new(),
        budget: None,
        body: UnsyncBoxBody::new(
            Full::new(Bytes::from(data.to_string())).map_err(|never| match never {}),
        ),
    };
    r.headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/merge-patch+json"));
    let _permit = api.admit(&r, r.method != Method::GET, url.ends_with("/transactions")).await?;
    dispatch(&api, &mut r, &segs, false).await
}

async fn tenant_post(root: &Api, uid: &str, path: &str, o: Value) -> Value {
    let url = format!("/tenants/{uid}{path}");
    let (status, v) = call_json(root, Method::POST, &url, o).await;
    assert_eq!(status, 201, "{url}: {v}");
    v
}

async fn guest_tenant(api: &Api) -> Api {
    let t = json!({"metadata":{"name":"guest"}});
    let (s, t) = call_json(api, Method::POST, "/apis/tenon.io/v1/tenontenants", t).await;
    assert_eq!(s, 201, "{t}");
    api.scoped_direct(t["metadata"]["uid"].as_str().unwrap(), |_| true).unwrap()
}

#[tokio::test]
async fn only_confirmed_registration_absence_reports_tenant_gone() {
    let api = api().await;
    let tenant = guest_tenant(&api).await;
    let uid = &tenant.uid;
    let registry = api.root.read().unwrap().registry.clone().unwrap();
    let request = |uid: &str| Request::post(NS).header("tenon-scope", format!("tenant/{uid}"));
    let check = async |uid: &str, who: Option<Identity>, code: u16, reason: &str| {
        let response = route(&api, who, request(uid).body(Boom).unwrap()).await;
        assert_eq!(response.status(), code);
        if code == 503 {
            assert_eq!(response.headers()[RETRY_AFTER], "0");
        } else {
            assert!(!response.headers().contains_key(RETRY_AFTER));
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["reason"], reason, "{status}");
    };
    check("missing", plain(), 403, "Forbidden").await;
    check("missing", ident(), 403, "TenantGone").await;

    // Simulate a replica with a live UID but no store for its assigned cell.
    let moved = json!({"metadata":{"name":"guest","uid":uid},"spec":{"cell":9}});
    registry.send_modify(|r| {
        *r = Arc::new(crate::authn::Registry::build([&moved].into_iter(), r));
    });
    assert_eq!(registry.borrow().tenants[uid].cell, 9);
    check(uid, ident(), 503, "ServiceUnavailable").await;
    // An older replica has not seen the registration at all. A leader read
    // must still find it, even without the name in the request.
    registry.send_modify(|r| {
        Arc::make_mut(r).tenants.remove(uid);
    });
    check(uid, ident(), 503, "ServiceUnavailable").await;
    let _busy = api.server.confirming.lock().await;
    check("missing", ident(), 503, "ServiceUnavailable").await;
}

#[tokio::test]
async fn forwarded_context_and_scopes_share_one_server_and_stop_with_it() {
    let store = Store::spawn(None, Duration::from_secs(3600));
    let mut reserved = crate::authn::Reserved::default();
    reserved.anchors.insert("test-anchor".into());
    let config = Config { reserved, ..Default::default() };
    let api = Api::start(std::slice::from_ref(&store), config).await.unwrap();
    let server = Arc::downgrade(&api.server);
    let cache = Arc::downgrade(&api.root);
    let mut changes = api.cache_rev.clone();
    let mut state = store.state_changes();
    let direct = guest_tenant(&api).await;
    let id = ident().unwrap();
    let delegated = api.scoped(&id, &direct.uid, true).unwrap();
    assert!(Arc::ptr_eq(direct.cache(), delegated.cache()));
    assert!(std::ptr::eq(&direct.store, &api.store));
    assert!(std::ptr::eq(&direct.watches, &delegated.watches));
    let key = direct.lookup("tenon.io", "v1", "tenonnamespaces").unwrap().key("", "demo");
    let forward = Api::forwarder(&api.server, 0);
    let ctx = forward(id.clone(), &key, "v1".into(), (0, delegated.seen[1]), true).await.unwrap();
    assert!(ctx.delegated && ctx.binding_roles.is_some());
    assert!(ctx.reserved.get().unwrap().anchors.contains("test-anchor"));
    drop((api, direct));
    assert!(server.upgrade().is_some());
    drop(delegated);
    // Even a live store, an outstanding Ctx and a retained forwarding hook
    // must not own the server, its workers or the platform metadata.
    assert!(server.upgrade().is_none());
    let err = forward(id, &key, "v1".into(), (0, 0), true).await.err().unwrap();
    assert_eq!(err.code, 503);
    tokio::time::timeout(Duration::from_secs(5), async {
        while changes.changed().await.is_ok() {}
        while cache.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
        drop(store);
        while state.changed().await.is_ok() {}
    })
    .await
    .expect("API or store workers survived teardown");
}

#[tokio::test]
async fn idle_watch_bodies_do_not_keep_the_listener_or_stores_alive() {
    let api = api().await;
    let server = Arc::downgrade(&api.server);
    let mut state = api.store.state_changes();
    let tenant = guest_tenant(&api).await;
    let scoped = format!("/tenants/{}{NS}", tenant.uid);
    drop(tenant);
    let mut streams = vec![];
    for path in [NS, &scoped] {
        let (status, mut stream) = watch_as(
            &api,
            ident(),
            path,
            "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(event(&mut stream).await["type"], "BOOKMARK");
        streams.push(stream);
    }
    drop(api);
    tokio::time::timeout(Duration::from_secs(5), async {
        for stream in &mut streams {
            assert!(stream.frame().await.is_none());
        }
        while state.changed().await.is_ok() {}
    })
    .await
    .expect("a detached watch kept the node running");
    assert!(server.upgrade().is_none());
}

async fn event(body: &mut RespBody) -> Value {
    next_event(body).await.expect("stream closed")
}

#[test]
fn delayed_usage_reports_do_not_herd_tenants() {
    // A burst of 300 creates between samples, with one cell unavailable.
    // A newly recovered cell should catch up without taking the next burst.
    for seed in 0..32 {
        let mut tenants = [0; 16];
        for tick in 0..20 {
            let reported = tenants;
            let down = if tick < 5 { 7 } else { 0 };
            let mut arrivals = [0; 16];
            for i in 0..300 {
                let uid = format!("{seed}-{tick}-{i}");
                let cell = choose_cell(&uid, 16, |i| (i != down).then_some(reported[i as usize]));
                assert!(cell > 0 && cell != down);
                arrivals[cell as usize] += 1;
                tenants[cell as usize] += 1;
            }
            assert!(arrivals.iter().all(|n| *n < 75), "seed {seed}, tick {tick}: {arrivals:?}");
        }
        assert!(tenants[1..].iter().all(|n| (340..460).contains(n)), "seed {seed}: {tenants:?}");
    }
}

#[tokio::test]
async fn tenant_cell_placement_and_failure_isolation() {
    use self::call_json as call;
    const TENANTS: &str = "/apis/tenon.io/v1/tenontenants";
    const STATS: &str = "/tenon/admin/stats";
    let cfg = crate::node::Config {
        id: 1,
        data: vec![],
        retention: Duration::from_secs(3600),
        cores: 1,
        coords: vec![],
        disks: vec![],
    };
    let stores = Store::start_cells(cfg, None, 3, None).unwrap();
    let api = Api::with_cells(&stores, Duration::from_secs(60), 400, 200, LIST_BUDGET).await;
    let wait = async |objects| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !api.server.cells.iter().all(Cell::ready)
                || stores[1].cell_usage().is_none_or(|u| u.objects != objects)
                || stores[2].cell_usage().is_none()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    };
    wait(0).await;
    let create = async |name: &str, spec: Value| {
        let o = json!({"metadata":{"name":name, "uid":"client"}, "spec":spec});
        let (s, t) = call(&api, Method::POST, TENANTS, o).await;
        assert_eq!(s, 201, "{t}");
        let uid = t["metadata"]["uid"].as_str().unwrap();
        assert_ne!(uid, "client");
        (uid.to_string(), t["spec"]["cell"].as_u64().unwrap())
    };
    let (cold, cell) = create("cold", json!({})).await;
    assert_eq!(cell, 1 + xxhash_rust::xxh3::xxh3_64(cold.as_bytes()) % 2);
    assert_eq!(create("platform", json!({"cell":0})).await.1, 0);
    let bad = json!({"metadata":{"name":"bad"},"spec":{"cell":3}});
    assert_eq!(call(&api, Method::POST, TENANTS, bad).await.0, 422);
    let (a, cell) = create("a", json!({"cell":1})).await;
    assert_eq!(cell, 1);
    let ns = json!({"metadata":{"name":"same"}});
    let first = tenant_post(&api, &a, NS, ns.clone()).await;
    wait(1).await;
    let scoped = api.scoped(&ident().unwrap(), &a, true).unwrap();
    let cell = &api.server.cells[1];
    assert!(std::ptr::eq(&scoped.store, &cell.store));
    assert!(std::ptr::eq(&scoped.watches, &cell.watches));
    assert!(std::ptr::eq(&scoped.cache_rev, &cell.cache_rev));
    let res = scoped.lookup("tenon.io", "v1", "tenonnamespaces").unwrap();
    let key = res.key("", "same");
    let ctx = scoped.ctx(ident().unwrap(), &res, "v1");
    let clocks = (ctx.auth_rev, ctx.platform_rev);
    let forwarded =
        Api::forwarder(&api.server, 1)(ident().unwrap(), &key, "v1".into(), clocks, true)
            .await
            .unwrap();
    assert_eq!((forwarded.cell, forwarded.auth_rev), (1, ctx.auth_rev));
    assert!(forwarded.platform_rev >= ctx.platform_rev);
    assert!(forwarded.delegated && forwarded.binding_roles.is_some());
    let wrong = Api::forwarder(&api.server, 0)(ident().unwrap(), &key, "v1".into(), (0, 0), true)
        .await
        .err()
        .unwrap();
    assert_eq!(wrong.code, 403);
    for uid in ["one", "two", "three", "four"] {
        assert_eq!(api.server.place(uid), 2);
    }
    let (b, cell) = create("b", json!({})).await;
    assert_eq!(cell, 2);
    let patch = json!({"spec":{"cell":1}});
    assert_eq!(call(&api, Method::PATCH, &format!("{TENANTS}/b"), patch).await.0, 422);

    // Capture a transaction item before load and availability change. A retry on a
    // different leader must use the same UID and placement as the original plan.
    let item = json!({"verb":"create", "apiVersion":"tenon.io/v1", "resource":"tenontenants",
        "object":{"metadata":{"name":"retry"}}});
    let (op, ctx) = write_item(&api, &ident().unwrap(), item).unwrap();
    let plan = api.apply(op.clone(), &ctx, true).await.unwrap();
    assert_eq!(plan.object()["spec"]["cell"], 2);
    let retry = serde_json::from_slice(&serde_json::to_vec(&op).unwrap()).unwrap();

    let path = format!("/tenants/{a}{NS}");
    let uri = format!("{path}?watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan");
    let req = Request::get(uri).body(Full::new(Bytes::new())).unwrap();
    let mut stream = route(&api, ident(), req).await.into_body();
    assert_eq!(event(&mut stream).await["object"], first);
    assert_eq!(event(&mut stream).await["type"], "BOOKMARK");
    let other = tenant_post(&api, &b, NS, ns).await;
    assert_ne!(first["metadata"]["uid"], other["metadata"]["uid"]);
    let (_, stats) = call(&api, Method::GET, STATS, Value::Null).await;
    let cells = &stats["cells"];
    assert_eq!(cells[0]["tenants"], 1);
    assert_eq!(cells[1]["objects"], 1);
    assert_eq!(cells[1]["storage_bytes"], first.to_string().len());
    assert_eq!(cells[1]["watches"], 1);
    assert!(cells[1]["watch_lag_revisions"].is_u64());
    assert_eq!(cells[2]["watches"], 0);
    assert!(cells[2]["watch_lag_revisions"].is_null());
    assert_eq!(cells[2]["requests"], 1);
    assert_eq!(call(&api, Method::GET, &format!("/tenants/{a}{STATS}"), Value::Null).await.0, 403);

    // Stop one router and its driver on the shared WAL/core. Its tenant cannot
    // fall through to the other cell; the healthy watch keeps advancing.
    stores[2].shutdown().await;
    let failed = format!("/tenants/{b}{NS}/same");
    assert_eq!(call(&api, Method::GET, &failed, Value::Null).await.0, 503);
    assert_eq!(call(&api, Method::GET, &format!("{path}/same"), Value::Null).await.1, first);
    let live = tenant_post(&api, &a, NS, json!({"metadata":{"name":"live"}})).await;
    assert_eq!(event(&mut stream).await["object"], live);
    assert_eq!(create("healthy", json!({})).await.1, 1);
    let committed = api.apply(retry, &ctx, false).await.unwrap();
    assert_eq!(committed.object()["metadata"]["uid"], plan.object()["metadata"]["uid"]);
    assert_eq!(committed.object()["spec"]["cell"], 2);
    assert_eq!(api.stats()["cells"][2]["ready"], false);
}

#[tokio::test]
async fn mortise_runtime_and_script_write_boundaries() {
    let root = api().await;
    let api = guest_tenant(&root).await;
    let post = async |path: &str, o| tenant_post(&root, &api.uid, path, o).await;
    for (group, plural, kind) in [
        ("coordination.tenon.io", "keepalives", "Keepalive"),
        ("mortise.tenon.io", "controllers", "Controller"),
    ] {
        post(
            TRD,
            json!({"metadata":{"name":format!("{plural}.{group}")},"spec":{
            "group":group,"scope":"Cluster","managed":true,"names":{"plural":plural,"kind":kind},
            "versions":[{"name":"v1alpha1","served":true,"storage":true}]}}),
        )
        .await;
    }
    let cs = "/apis/mortise.tenon.io/v1alpha1/controllers";
    let ks = "/apis/coordination.tenon.io/v1alpha1/keepalives";
    let tx = "/apis/tenon.io/v1/transactions";
    let c = post(cs, json!({"metadata":{"name":"script"}})).await;
    let uid = c["metadata"]["uid"].as_str().unwrap();
    let runtime = format!("mortise:{uid}:vm:script");
    let script = format!("controller:{uid}");
    let call = async |user: &str, method, path: &str, data| {
        let res = guest(&api, user, 4_000_000_000, method, path, data).await;
        match res {
            Ok(resp) => resp.status().as_u16(),
            Err(e) => e.code,
        }
    };
    // A wildcard tenant grant cannot widen the runtime's fixed rights.
    let all = json!({"metadata":{"name":"all"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]});
    post(ROLES, all).await;
    post(BINDINGS, json!({"metadata":{"name":"all"},"roleRef":{"name":"all"},"subjects":[
        {"kind":"User","name":runtime},{"kind":"User","name":"mtls:alice"},{"kind":"User","name":"controller:other"}]})).await;
    assert_eq!(call(&script, Method::GET, NS, Value::Null).await, 403);
    let get = async |path: &str| call(&runtime, Method::GET, path, Value::Null).await;
    assert_eq!(get(&format!("{cs}/script")).await, 200);
    for path in [
        NS,
        cs,
        ks,
        "/healthz",
        &format!("{cs}/other"),
        &format!("{cs}/script?watch=1"),
        &format!("{ks}?watch=1&labelSelector=mr-x.tenon.io/keepalive=member"),
    ] {
        assert_eq!(get(path).await, 403, "{path}");
    }
    assert_eq!(call(&runtime, Method::POST, tx, json!({})).await, 403);
    let group = format!("mr-{uid}");
    let role = format!("{group}.tenon.io/keepalive");
    let lease = |suffix: &str, kind: &str| {
        json!({"metadata":{"name":format!("{group}.{suffix}"),
        "labels":{&role:kind,"mortise.tenon.io/controller":uid,"mortise.tenon.io/guest":"true"}},"spec":{"holder":"vm"}})
    };
    let own = format!("{ks}/{group}.vm");
    let shard = format!("{ks}/{group}.shard.63");
    for (name, kind, status) in [
        ("vm", "member", 201),
        ("peer", "member", 403),
        ("vm", "shard", 403),
        ("shard.63", "shard", 201),
        ("shard.64", "shard", 403),
        ("shard.01", "shard", 403),
    ] {
        assert_eq!(call(&runtime, Method::POST, ks, lease(name, kind)).await, status, "{name}");
    }
    for path in [&own, &shard] {
        assert_eq!(get(path).await, 200);
        assert_eq!(
            call(&runtime, Method::PATCH, path, json!({"spec":{"state":{"n":1}}})).await,
            200
        );
        for labels in [
            json!({&role:null}),
            json!({"mortise.tenon.io/controller":"other"}),
            json!({"mortise.tenon.io/guest":null}),
            json!({"mr-other.tenon.io/keepalive":"member"}),
        ] {
            assert_eq!(
                call(&runtime, Method::PATCH, path, json!({"metadata":{"labels":labels}})).await,
                403
            );
        }
        for user in ["mtls:alice", "controller:other"] {
            assert_eq!(call(user, Method::PATCH, path, json!({})).await, 403);
            assert_eq!(call(user, Method::DELETE, path, Value::Null).await, 403);
        }
    }
    assert_eq!(call(&runtime, Method::DELETE, &shard, Value::Null).await, 403);
    let member = format!("{group}.vm");
    let delete = json!({"writes":[{"verb":"delete","apiVersion":"coordination.tenon.io/v1alpha1","resource":"keepalives","name":member}]});
    assert_eq!(call("controller:other", Method::POST, tx, delete).await, 403);
    for metadata in [
        json!({"name":"mr-x.vm"}),
        json!({"name":"fake","labels":{&role:"member"}}),
        json!({"name":"fake","labels":{"mortise.tenon.io/controller":uid}}),
    ] {
        assert_eq!(call("mtls:alice", Method::POST, ks, json!({"metadata":metadata})).await, 403);
    }
    assert_eq!(
        call("mtls:alice", Method::POST, ks, json!({"metadata":{"name":"ordinary"}})).await,
        201
    );
    // Platform-created lookalikes must not appear on group reads or streams.
    let mut fake = lease("fake", "member");
    fake["metadata"]["labels"]["mortise.tenon.io/controller"] = json!("other");
    post(ks, fake).await;
    let mut fake = lease("wrong", "member");
    fake["metadata"]["name"] = json!("wrong");
    post(ks, fake).await;
    let list = format!("{ks}?labelSelector={role}=member");
    let read = async |url: &str| {
        guest(&api, &runtime, 4_000_000_000, Method::GET, url, Value::Null)
            .await
            .unwrap()
            .into_body()
    };
    let l = event(&mut read(&list).await).await;
    assert_eq!(l["items"].as_array().unwrap().len(), 1, "{l}");
    let mut w =
        read(&format!("{list}&watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan"))
            .await;
    assert_eq!(event(&mut w).await["object"]["metadata"]["name"], member);
    assert_eq!(event(&mut w).await["type"], "BOOKMARK");
    let mut peer = lease("peer", "member");
    peer["spec"]["holder"] = json!("peer");
    post(ks, peer).await;
    assert_eq!(event(&mut w).await["type"], "ADDED");
    let other = format!("{ks}/{group}.peer");
    assert_eq!(get(&other).await, 200);
    assert_eq!(call(&runtime, Method::PATCH, &other, json!({})).await, 403);
    assert_eq!(call(&runtime, Method::DELETE, &other, Value::Null).await, 403);
    assert_eq!(call(&runtime, Method::DELETE, &own, Value::Null).await, 200);
    assert_eq!(event(&mut w).await["type"], "DELETED");
    // No backing VM assignment: the periodic check must close even a
    // quiet stream without waiting for another change to this type.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    let revoked = event(&mut w).await;
    tokio::time::resume();
    assert_eq!(revoked["object"]["code"], 401, "{revoked}");
    assert!(w.frame().await.is_none());

    let id = Identity { user: runtime.clone(), groups: vec![] };
    let res = api.lookup("coordination.tenon.io", "v1alpha1", "keepalives").unwrap();
    let key = res.key("", &member);
    let forwarded = async |key: &Key, delegated| {
        root.ctx_for(id.clone(), key, "v1alpha1".into(), (0, 0), delegated).await
    };
    assert!(forwarded(&key, true).await.is_err());
    let ctx = forwarded(&key, false).await.unwrap();
    let create =
        |ctx: &Ctx, key, object| obj::evaluate(&Op::Create { key, object }, ctx, None, 1, "t");
    assert!(create(&ctx, key.clone(), lease("vm", "member")).is_ok());
    assert_eq!(create(&ctx, res.key("", "ordinary"), json!({})).unwrap_err().code, 403);
    let local = Ctx { access: TenantAccess::Local, ..ctx };
    assert_eq!(create(&local, key, lease("vm", "member")).unwrap_err().code, 403);
}

#[tokio::test]
async fn mortise_script_throttles_before_spending_tenant_credit() {
    let root = api().await;
    let t = json!({"metadata":{"name":"limits"}, "spec":{"throughput":{"requestsPerSecond":1,"burst":4}}});
    let (s, t) = call_json(&root, Method::POST, "/apis/tenon.io/v1/tenontenants", t).await;
    assert_eq!(s, 201, "{t}");
    let uid = t["metadata"]["uid"].as_str().unwrap();
    let read = async |user: &str| {
        let api = root.scoped_direct(uid, |_| true).unwrap();
        guest(&api, user, 4_000_000_000, Method::GET, "/healthz", Value::Null).await
    };
    assert!(read("controller:a").await.is_ok());
    assert_eq!(read("controller:a").await.err().unwrap().code, 429);
    assert!(read("controller:b").await.is_ok());
    assert_eq!(read("controller:c").await.err().unwrap().code, 429);
    assert!(read("mtls:alice").await.is_ok());
    assert!(read("mtls:alice").await.is_ok());
    assert_eq!(read("mtls:alice").await.err().unwrap().code, 429);
}

#[tokio::test]
async fn mortise_script_rbac_watch_revocation_and_expiry() {
    let root = api().await;
    let api = guest_tenant(&root).await;
    let user = "controller:c";
    let post = async |path: &str, o| tenant_post(&root, &api.uid, path, o).await;
    post(ROLES, json!({"metadata":{"name":"watcher"},"rules":[
        {"apiGroups":["tenon.io"],"resources":["tenonnamespaces"],"verbs":["watch"],"labelSelector":{"matchLabels":{"team":"a"}}},
        {"apiGroups":["tenon.io"],"resources":["tenonroles"],"verbs":["create"]}]})).await;
    post(BINDINGS, json!({"metadata":{"name":"watcher"},"roleRef":{"name":"watcher"},"subjects":[{"kind":"User","name":user}]})).await;
    let all = json!({"metadata":{"name":"escalated"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]});
    let err = guest(&api, user, 4_000_000_000, Method::POST, ROLES, all).await.err().unwrap();
    assert_eq!(err.code, 403);
    let open = async |exp| {
        let path = format!("{NS}?watch=1&labelSelector=team=a");
        guest(&api, user, exp, Method::GET, &path, Value::Null).await.unwrap().into_body()
    };
    let expired = event(&mut open(0).await).await;
    assert_eq!(expired["object"]["code"], 401, "{expired}");
    let mut w = open(4_000_000_000).await;
    post(NS, json!({"metadata":{"name":"one","labels":{"team":"a"}}})).await;
    assert_eq!(event(&mut w).await["type"], "ADDED");
    let path = format!("/tenants/{}{BINDINGS}/watcher", api.uid);
    assert_eq!(call_json(&root, Method::DELETE, &path, Value::Null).await.0, 200);
    let revoked = event(&mut w).await;
    assert_eq!(revoked["object"]["code"], 403, "{revoked}");
    assert!(w.frame().await.is_none());
    post(BINDINGS, json!({"metadata":{"name":"restored"},"roleRef":{"name":"watcher"},"subjects":[{"kind":"User","name":user}]})).await;
    let mut w = open(4_000_000_000).await;
    assert_eq!(event(&mut w).await["type"], "ADDED");
    let path = "/apis/tenon.io/v1/tenontenants/guest";
    assert_eq!(call_json(&root, Method::DELETE, path, Value::Null).await.0, 200);
    let revoked = event(&mut w).await;
    assert_eq!(revoked["object"]["code"], 410, "{revoked}");
    assert!(w.frame().await.is_none());
}

#[tokio::test]
async fn tenant_requests_recheck_the_connection_credential() {
    use crate::{authn, tls};
    let dir = tls::dir("route-credential");
    tls::ca(&dir, "ca");
    tls::cert(&dir, "ca", "user", "u");
    let ca = std::fs::read_to_string(dir.join("ca.crt")).unwrap();
    let leaf = authn::load_certs(dir.join("user.crt").to_str().unwrap()).unwrap();
    let api = configured(Config {
        issuer: Some(
            crate::issuer::Issuer::load(
                "https://tenon.example".into(),
                dir.join("user.key").to_str().unwrap(),
                &[],
            )
            .unwrap(),
        ),
        ..Default::default()
    })
    .await;
    std::fs::remove_dir_all(dir).unwrap();
    let update = async |method, path: &str, obj| {
        let (s, t) = call_json(&api, method, path, obj).await;
        assert!(matches!(s, 200 | 201), "{t}");
        let rev = t["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
        assert!(api.synced(rev).await);
    };
    let tenants = "/apis/tenon.io/v1/tenontenants";
    let obj = json!({"metadata":{"name":"t"},"spec":{"clientCA":ca}});
    update(Method::POST, tenants, obj).await;
    let auth =
        authn::ClientAuth { registry: api.registry(), direct: None, services: None, peer: None };
    let p = auth.classify(&leaf[0], &[], rustls::pki_types::UnixTime::now()).unwrap().unwrap();
    let req = |path: &str| Request::get(format!("/tenants/{}{path}", p.uid)).body(Boom).unwrap();
    let get = |path| route_authenticated(&api, plain(), Some(p.clone()), req(path));
    assert_eq!(route(&api, plain(), req("/healthz")).await.status(), 403);
    assert_eq!(get("/healthz").await.status(), 200);
    assert_eq!(get("/tenon/usage").await.status(), 403);
    let path = format!("{tenants}/t");
    let scoped = api.scoped_proxy(&p).unwrap();
    let invalidations = api.registry();
    update(
        Method::PATCH,
        &path,
        json!({"spec":{"limits":{"objects":42},"throughput":{"maxWritesInFlight":1}}}),
    )
    .await;
    assert_eq!(get("/healthz").await.status(), 200);
    assert_eq!(api.scoped_proxy(&p).unwrap().tenant.unwrap().objects, Some(42));
    // The previously scoped handle must obey the published limit. Removing
    // the limit wakes queued writes without another request or release.
    let _held = scoped.permit(true, true).await.unwrap().unwrap();
    let mut next = std::pin::pin!(scoped.permit(true, true));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(next.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    update(Method::PATCH, &path, json!({"spec":{"throughput":null}})).await;
    assert!(next.await.unwrap().is_some());
    update(Method::PATCH, &path, json!({"spec":{"throughput":{"requestsPerSecond":1,"burst":1}}}))
        .await;
    assert_eq!(get("/.well-known/openid-configuration").await.status(), 200);
    assert_eq!(get("/openid/v1/jwks").await.status(), 429);
    assert_eq!(
        route(&api, None, Request::get("/openid/v1/jwks").body(Boom).unwrap()).await.status(),
        200
    );
    assert!(!invalidations.has_changed().unwrap());
    update(Method::PATCH, &path, json!({"spec":{"clientCA":null}})).await;
    assert!(invalidations.has_changed().unwrap());
    assert_eq!(get("/healthz").await.status(), 401);
    assert_eq!(get("/openid/v1/jwks").await.status(), 401);
}

#[tokio::test]
async fn inflight_limits_count_watch_setup_but_exempt_unscoped_masters() {
    let api = Api::with_limits(
        Store::spawn(None, Duration::from_secs(3600)),
        Duration::from_millis(40),
        4,
        1,
    )
    .await;
    let _write = api.server.inflight[1].0.try_acquire().unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("http://x/apis")
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    let resp = route(&api, plain(), req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers()[RETRY_AFTER], "1");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["reason"], "TooManyRequests");
    assert_eq!(
        v["message"],
        "Too many requests: this server's limit of concurrent writes \
         (--max-mutating-requests-inflight) is reached, please try again later."
    );
    // Reads have their own budget. An unscoped master can still register a tenant.
    let req = Request::builder().uri("http://x/apis").body(Full::new(Bytes::new())).unwrap();
    assert_eq!(route(&api, plain(), req).await.status(), StatusCode::OK);
    let tenants = "/apis/tenon.io/v1/tenontenants";
    let obj = json!({"metadata":{"name":"t"},"spec":{"throughput":{"maxReadsInFlight":1}}});
    let (status, t) = call_json(&api, Method::POST, tenants, obj).await;
    assert_eq!(status, 201, "{t}");
    let rev = t["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
    assert!(api.synced(rev).await);
    let uid = t["metadata"]["uid"].as_str().unwrap();
    let get = |path: &str| {
        let req = Request::get(path)
            .header("tenon-scope", format!("tenant/{uid}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        route(&api, ident(), req)
    };
    // A delegated watch needs the tenant's read slot only until the response opens.
    let watch = format!("{}?watch=1", NS);
    let read = api.server.inflight[0].0.acquire(uid, false).await.unwrap();
    let refused = get(&watch).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers()[RETRY_AFTER], "1");
    let bytes = refused.into_body().collect().await.unwrap().to_bytes();
    let status: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(status["message"].as_str().unwrap().contains("maxReadsInFlight"), "{status}");
    drop(read);
    let stream = get(&watch).await;
    assert_eq!(stream.status(), StatusCode::OK);
    assert_eq!(get(NS).await.status(), StatusCode::OK);
    drop(stream);
}

/// A transaction's items need the body to authorize, so an unauthenticated or entirely
/// unprivileged caller is refused before the body is read at all.
#[tokio::test]
async fn transactions_refuse_unprivileged_callers_before_the_body() {
    let api = api().await;
    let req = || {
        Request::builder()
            .method("POST")
            .uri("http://x/apis/tenon.io/v1/transactions")
            .body(Boom)
            .unwrap()
    };
    let resp = route(&api, None, req()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = route(&api, plain(), req()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn transaction_returns_the_object_authorized_by_label() {
    let api = api().await;
    setup(&api).await;
    let obj = widget(&api, "w", 7).await;
    let role = json!({"metadata":{"name":"web"},"rules":[{
        "apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["get"],
        "labelSelector":{"matchLabels":{"app":"web"}}}]});
    let binding = json!({"metadata":{"name":"web-u"},"roleRef":{"name":"web"},
        "subjects":[{"kind":"User","name":"u"}]});
    for (path, body) in [(ROLES, role), (BINDINGS, binding)] {
        assert_eq!(call_json(&api, Method::POST, path, body).await.0, 201);
    }
    let key = |name: &str| {
        json!({"apiVersion":"demo.tenon.io/v1","resource":"widgets",
            "namespace":"demo","name":name})
    };
    let path = "/apis/tenon.io/v1/transactions";
    let txn = |body| call_json_as(&api, plain(), Method::POST, path, body);
    let (s, v) = txn(json!({"reads":[key("w")]})).await;
    assert_eq!(s, 200, "{v}");
    let rv = &obj["metadata"]["resourceVersion"];
    assert_eq!(v["reads"], json!([{"resourceVersion":rv,"object":obj}]));
    let (s, v) = txn(json!({"reads":[key("w"),key("missing")]})).await;
    assert_eq!(s, 403, "{v}");
    assert!(v["message"].as_str().unwrap().starts_with("reads[1]: "), "{v}");
}

/// A transaction takes a read's slot, and a write's once it has writes: reads-only ones pass
/// while the writes' are taken.
#[tokio::test]
async fn transactions_take_a_write_slot_only_with_writes() {
    let api = Api::with_limits(
        Store::spawn(None, Duration::from_secs(3600)),
        Duration::from_millis(40),
        1,
        1,
    )
    .await;
    // The pre-body gate needs an identity with some permission; this test is about the
    // inflight slots.
    let role = json!({"metadata":{"name":"any"},"rules":[
        {"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]});
    let binding = json!({"metadata":{"name":"any-u"},"roleRef":{"name":"any"},
        "subjects":[{"kind":"User","name":"u"}]});
    api.cache().write().unwrap().rbac = Arc::new(crate::authz::Rbac::new(&[role], &[binding]));
    let txn = |body: Value| {
        let req = Request::builder()
            .method("POST")
            .uri("http://x/apis/tenon.io/v1/transactions")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        route(&api, plain(), req)
    };
    let read = json!({"reads": [{"apiVersion": "tenon.io/v1", "resource": "tenonnamespaces",
        "name": "x"}]});
    let write = json!({"writes": [{"verb": "delete", "apiVersion": "tenon.io/v1",
        "resource": "tenonnamespaces", "name": "x"}]});
    let held = api.server.inflight[1].0.try_acquire().unwrap();
    let resp = txn(read.clone()).await;
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let resp = txn(write).await;
    // We read the whole request before waiting for the write slot.
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!resp.headers().contains_key(hyper::header::CONNECTION));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let msg = v["message"].as_str().unwrap();
    assert!(msg.contains("concurrent writes"), "{v}");
    drop(held);
    let _held = api.server.inflight[0].0.try_acquire().unwrap();
    let resp = txn(read).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers()[hyper::header::CONNECTION], "close");
}

/// `?watch=1` does not move a write into the watch setup (read) class.
#[tokio::test]
async fn watch_param_does_not_exempt_writes() {
    let api = Api::with_limits(
        Store::spawn(None, Duration::from_secs(3600)),
        Duration::from_millis(40),
        10,
        1,
    )
    .await;
    let _held = api.server.inflight[1].0.try_acquire().unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("http://x/apis/tenon.io/v1/tenonnamespaces?watch=1")
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    let resp = route(&api, plain(), req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn stale_auth_rev_fails_closed() {
    let api = api().await;
    let key = Key {
        tenant: String::new(),
        group: "tenon.io".into(),
        plural: "tenonnamespaces".into(),
        ns: String::new(),
        name: "x".into(),
    };
    tokio::time::pause();
    for clocks in [(u64::MAX, 0), (0, u64::MAX)] {
        let t = tokio::time::Instant::now();
        match api.ctx_for(Identity::default(), &key, "v1".into(), clocks, false).await {
            Ok(_) => panic!("stale RBAC must not build a Ctx"),
            Err(e) => assert_eq!(e.code, 503, "{e}"),
        }
        assert!((Duration::from_secs(5)..Duration::from_secs(6)).contains(&t.elapsed()));
    }
}

#[tokio::test]
async fn zero_inflight_limits_mean_unlimited() {
    let api = Api::with_limits(
        Store::spawn(None, Duration::from_secs(3600)),
        Duration::from_millis(40),
        0,
        0,
    )
    .await;
    let req = Request::builder()
        .method("POST")
        .uri("http://x/apis")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(route(&api, plain(), req).await.status(), StatusCode::OK);
}

mod cbor_tests {
    use crate::api::cbor::{decode, encode};
    use ciborium::value::Value as C;
    use serde_json::{Value, json};

    #[test]
    fn duplicate_map_keys_are_rejected() {
        let v = C::Map(vec![
            (C::Text("a".into()), C::Bool(true)),
            (C::Bytes(b"a".to_vec()), C::Bool(false)),
        ]);
        assert!(decode(&encode(&v)).is_err());
    }

    #[test]
    fn deep_nesting_is_rejected_not_a_stack_overflow() {
        let mut b = vec![0x81; 1 << 20];
        b.push(0x00);
        assert!(decode(&b).is_err());
        assert!(serde_json::from_slice::<Value>(&[b'['; 1 << 20]).is_err());
    }

    #[test]
    fn every_scalar_tag_and_integer_width_roundtrips() {
        for (v, want) in [
            (C::Bool(true), json!(true)),
            (C::Null, json!(null)),
            (C::Float(1.5), json!(1.5)),
            (C::Tag(1, Box::new(C::Integer(7.into()))), json!(7)),
            (C::Integer(i64::MAX.into()), json!(i64::MAX)),
            (C::Integer(i64::MIN.into()), json!(i64::MIN)),
            (C::Integer(u64::MAX.into()), json!(u64::MAX)),
        ] {
            assert_eq!(decode(&encode(&v)).unwrap(), want, "{v:?}");
        }
        // Non-string map keys are rejected instead of being dropped.
        let m = C::Map(vec![(C::Integer(1.into()), C::Null)]);
        assert!(decode(&encode(&m)).is_err());
    }
}

fn filter(labels: &str, fields: &str) -> Result<Filter, ApiError> {
    let q = HashMap::from([
        ("labelSelector".to_string(), labels.to_string()),
        ("fieldSelector".to_string(), fields.to_string()),
    ]);
    Filter::parse("", None, &q, &[], &[])
}

/// rev9: `machine::slim` (the non-delete `Effect.old` stub) selects exactly like the full
/// record under every selector form, so selector-leave routing is unchanged; and a record
/// selects exactly like its parsed object.
#[test]
fn slim_old_matches_like_full() {
    let objs = [
        json!({"metadata":{"name":"x","namespace":"n","labels":{"a":"b","c":"1"},
        "annotations":{"a":"b"}},"spec":{"a":"b"}}),
        json!({"metadata":{"name":"y","namespace":"m"},"spec":{}}),
        json!({"metadata":{"name":"z","labels":{"a":"q","ab":"b"}}}),
    ];
    let sels = [
        ("", ""),
        ("a=b", ""),
        ("a!=b", ""),
        ("a in (b,q)", ""),
        ("a notin (b)", ""),
        ("a", ""),
        ("!a", ""),
        ("c=1,a=b", ""),
        ("", "metadata.name=x"),
        ("", "metadata.name!=x"),
        ("", "metadata.namespace=n"),
        ("", "metadata.namespace!=n"),
        ("", "metadata.namespace="),
        ("a", "metadata.namespace="),
    ];
    let live = obj::Record {
        access: Default::default(),
        rev: 2,
        create_rev: 1,
        pairs: vec![],
        data: obj::Data::Full(obj::Obj::new(json!({}))),
        chain: 0,
        since: 0,
    };
    for o in objs {
        let md = &o["metadata"];
        let (ns, name) = (md["namespace"].as_str().unwrap_or(""), md["name"].as_str().unwrap());
        let r = obj::Record {
            pairs: obj::label_pairs(&o),
            data: obj::Data::Full(obj::Obj::new(o.clone())),
            ..live.clone()
        };
        let s = crate::node::machine::slim(&r, &live);
        for (l, fs) in sels {
            let f = filter(l, fs).unwrap();
            let m = f.matches_record(ns, name, &r);
            assert_eq!(m, f.matches_record(ns, name, &s), "{l:?} {r:?}");
            assert_eq!(m, f.matches(&o), "{l:?} {fs:?} {o}");
        }
    }
}

#[tokio::test]
async fn platform_controller_access_is_immutable() {
    let a = api().await;
    let mut definition = json!({"apiVersion":"tenon.io/v1", "kind":"TenonResourceDefinition",
        "metadata":{"name":"controllers.mortise.tenon.io"},
        "spec":{"group":"mortise.tenon.io", "scope":"Cluster",
            "names":{"plural":"controllers","kind":"Controller"},
            "versions":[{"name":"v1alpha1", "served":true, "storage":true}]}});
    assert_eq!(call_json(&a, Method::POST, TRD, definition.clone()).await.0, 201);
    let path = "/apis/mortise.tenon.io/v1alpha1/controllers";
    let controller = json!({"metadata":{"name":"one"}});
    assert_eq!(call_json(&a, Method::POST, path, controller).await.0, 201);
    let trd = format!("{TRD}/controllers.mortise.tenon.io");
    definition["spec"]["managed"] = json!(true);
    definition["spec"]["createOnly"] = json!(true);
    assert_eq!(call_json(&a, Method::PATCH, &trd, definition.clone()).await.0, 422);

    // A replacement definition cannot claim the previous definition's objects either.
    assert_eq!(call_json(&a, Method::DELETE, &trd, Value::Null).await.0, 200);
    assert_eq!(call_json(&a, Method::POST, TRD, definition).await.0, 201);
    let patch = json!({"status":{"phase":"Ready"}});
    assert_eq!(call_json(&a, Method::PATCH, &format!("{path}/one"), patch).await.0, 409);
}

#[tokio::test]
async fn api_readiness_waits_for_advertised_address() {
    assert_eq!(call(&api().await, Method::GET, "/readyz", "", b"", "").await.0, 200);
    let api =
        configured(Config { peer_advertise: Some("new:7000".into()), ..Default::default() }).await;
    assert_eq!(call(&api, Method::GET, "/readyz", "", b"", "").await.0, 503);
    assert_eq!(call(&api, Method::GET, "/livez", "", b"", "").await.0, 200);
}

#[tokio::test]
async fn core_namespace_views_preserve_metadata_tables_pagination_and_normal_json() {
    let api = api().await;
    for name in ["a", "b"] {
        assert_eq!(ns(&api, name).await, 201);
    }
    let get = async |path: &str, accept: &str| {
        let (status, content, body) = call(&api, Method::GET, path, "", &[], accept).await;
        assert_eq!(status, 200, "{path}");
        assert_eq!(content, "application/json");
        serde_json::from_slice::<Value>(&body).unwrap()
    };
    let path = "/api/v1/namespaces";
    let a = get(&format!("{path}/a"), "application/cbor, application/json").await;
    let normal = get(&format!("{NS}/a"), "").await;
    assert_eq!(normal["kind"], "TenonNamespace");
    assert_eq!(normal["apiVersion"], "tenon.io/v1");
    assert_eq!(a, namespace(normal));
    let meta = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
    assert_eq!(get(&format!("{path}/a"), meta).await, partial(&a));
    let list = get(path, meta).await;
    assert_eq!(list["kind"], "PartialObjectMetadataList");
    assert_eq!(list["apiVersion"], META_GV);
    assert!(list["items"].as_array().unwrap().contains(&partial(&a)));
    let table = "application/json;as=Table;g=meta.k8s.io;v=v1";
    for target in [path, "/api/v1/namespaces/a"] {
        for include in ["Metadata", "Object", "None"] {
            let v = get(&format!("{target}?includeObject={include}"), table).await;
            assert_eq!(v["kind"], "Table");
            assert_eq!(v["apiVersion"], META_GV);
            let rows = v["rows"].as_array().unwrap();
            assert_eq!(rows.len(), if target == path { 2 } else { 1 });
            let row = rows.iter().find(|r| r["cells"][0] == "a").unwrap();
            match include {
                "Object" => assert_eq!(row["object"], a),
                "Metadata" => assert_eq!(row["object"], partial(&a)),
                _ => assert!(row.get("object").is_none()),
            }
        }
    }
    let first = get(&format!("{path}?limit=1"), "").await;
    let cursor = first["metadata"]["continue"].as_str().unwrap();
    let last = get(&format!("{path}?limit=1&continue={cursor}"), "").await;
    assert_eq!(first["metadata"]["resourceVersion"], last["metadata"]["resourceVersion"]);
    assert_ne!(first["items"], last["items"]);
    for page in [first, last] {
        assert_eq!(page["kind"], "NamespaceList");
        assert_eq!(page["items"][0]["kind"], "Namespace");
        assert_eq!(page["items"][0]["apiVersion"], "v1");
    }
}

#[tokio::test]
async fn workload_tokens_require_live_placement_and_verify_with_public_jwks() {
    use crate::authn::{b64, enc, parse_jwt};
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, UnparsedPublicKey,
    };
    // Forking here can briefly pin storage locks owned by parallel tests.
    let key = std::env::temp_dir().join(format!("tenon-issuer-{}.pem", obj::rand64()));
    let der = EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let body = enc(der.as_ref()).replace('-', "+").replace('_', "/");
    let width = body.len().next_multiple_of(4);
    std::fs::write(
        &key,
        format!("-----BEGIN PRIVATE KEY-----\n{body:=<width$}\n-----END PRIVATE KEY-----\n"),
    )
    .unwrap();
    let issuer = "https://tenon.example";
    let api = configured(Config {
        issuer: Some(
            crate::issuer::Issuer::load(issuer.into(), key.to_str().unwrap(), &[]).unwrap(),
        ),
        ..Default::default()
    })
    .await;
    std::fs::remove_file(key).unwrap();
    let public = |path| call_json_as(&api, None, Method::GET, path, Value::Null);
    let (_, discovery) = public("/.well-known/openid-configuration").await;
    assert_eq!(discovery["issuer"], issuer);
    let (_, jwks) =
        public(discovery["jwks_uri"].as_str().unwrap().strip_prefix(issuer).unwrap()).await;
    let jwk = &jwks["keys"][0];
    let mut point = vec![4];
    for field in ["x", "y"] {
        point.extend(b64(jwk[field].as_str().unwrap()).unwrap());
    }
    assert_eq!(ns(&api, "demo").await, 201);
    for (path, body) in [
        (
            TRD,
            json!({"kind":"TenonResourceDefinition","metadata":{"name":"virtualmachines.compute.tenon.io"},
            "spec":{"group":"compute.tenon.io","scope":"Namespaced",
            "names":{"plural":"virtualmachines","singular":"virtualmachine","kind":"VirtualMachine","listKind":"VirtualMachineList"},
            "versions":[{"name":"v1alpha1","served":true,"storage":true}]}}),
        ),
        (
            ROLES,
            json!({"kind":"TenonRole","metadata":{"name":"issue"},"rules":[{"verbs":["create"],
            "apiGroups":["compute.tenon.io"],"resources":["virtualmachines/token"],
            "labelSelector":{"matchLabels":{"compute.tenon.io/node":"n1"}}}]}),
        ),
        (
            BINDINGS,
            json!({"kind":"TenonRoleBinding","metadata":{"name":"issue"},
            "roleRef":{"name":"issue"},"subjects":[{"kind":"User","name":"host"}]}),
        ),
    ] {
        let mut body = body;
        body["apiVersion"] = json!("tenon.io/v1");
        let (s, v) = call_json(&api, Method::POST, path, body).await;
        assert_eq!(s, 201, "{v}");
    }
    let path = "/apis/compute.tenon.io/v1alpha1/namespaces/demo/virtualmachines";
    let (s, obj) = call_json(
        &api,
        Method::POST,
        path,
        json!({"apiVersion":"compute.tenon.io/v1alpha1","kind":"VirtualMachine",
        "metadata":{"name":"app","labels":{"compute.tenon.io/node":"n1"}},"spec":{"running":true}}),
    )
    .await;
    assert_eq!(s, 201, "{obj}");
    let uid = obj["metadata"]["uid"].as_str().unwrap();
    let endpoint = format!("{path}/app/token");
    let issue = |uid: &str| {
        call_json_as(
            &api,
            Some(Identity { user: "host".into(), groups: vec![] }),
            Method::POST,
            &endpoint,
            json!({"uid":uid,"audience":"payments","tenantUID":"untrusted"}),
        )
    };
    let (s, v) = issue(uid).await;
    assert_eq!(s, 200, "{v}");
    let token = v["token"].as_str().unwrap();
    let (header, claims, sig) = parse_jwt(token).unwrap();
    assert_eq!(header["kid"], jwk["kid"]);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(token.rsplit_once('.').unwrap().0.as_bytes(), &sig)
        .unwrap();
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["sub"], format!("platform/virtualmachines/{uid}"));
    assert_eq!(claims["aud"], "payments");
    assert_eq!(
        claims["tenon"],
        json!({"tenantUID":"","uid":uid,"namespace":"demo","name":"app","node":"n1"})
    );
    assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 900);
    assert_eq!(v["expirationTimestamp"], crate::obj::rfc3339(claims["exp"].as_u64().unwrap()));
    // Even identical VMs in different tenants have distinct subjects.
    for tenant in ["alpha", "beta"] {
        let vm =
            crate::issuer::Workload { tenant, uid, namespace: "demo", name: "app", node: "n1" };
        let v = api.server.issuer.as_ref().unwrap().sign(vm, "payments").unwrap();
        let (_, claims, _) = parse_jwt(v["token"].as_str().unwrap()).unwrap();
        assert_eq!(claims["sub"], format!("tenant/{tenant}/virtualmachines/{uid}"));
        assert_eq!(claims["tenon"]["tenantUID"], tenant);
    }
    assert_eq!(issue("old-uid").await.0, 409);
    for (patch, expected) in [
        (json!({"spec":{"running":false}}), 409),
        (
            json!({"spec":{"running":true},"metadata":{"labels":{"compute.tenon.io/node":"n2"}}}),
            403,
        ),
    ] {
        let (s, v) = call_json(&api, Method::PATCH, &format!("{path}/app"), patch).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(issue(uid).await.0, expected);
    }
}

mod decode {
    use super::*;

    fn deep(n: usize) -> Value {
        (0..n).fold(json!([]), |v, _| json!([v]))
    }

    /// The depth cap leaves room below serde_json's 127 containers for list/transaction envelopes:
    /// 126-127 used to pass `finish` and then fail to decode once wrapped.
    #[tokio::test]
    async fn depth_limit_leaves_room_for_envelopes() {
        let api = api().await;
        setup(&api).await;
        // top object + spec object + n+1 arrays.
        let w = |name: &str, n| {
            json!({"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
    "metadata": {"name": name, "labels": {"app": "web"}}, "spec": {"x": deep(n)}})
        };
        let post = |o: Value, ct: &'static str| {
            let b = if ct == "application/cbor" {
                cbor::encode(&o)
            } else {
                serde_json::to_vec(&o).unwrap()
            };
            let api = api.clone();
            async move { call(&api, Method::POST, WIDGETS, ct, &b, "").await.0 }
        };
        assert_eq!(post(w("ok", 117), "application/cbor").await, 201);
        assert_eq!(post(w("deep", 118), "application/cbor").await, 422);
        assert_eq!(post(w("deep", 118), "application/json").await, 422);
        assert_eq!(post(w("ok2", 117), "application/json").await, 201);
        let get = format!("{WIDGETS}?labelSelector=app%3Dweb");
        let (s, _, b) = call(&api, Method::GET, &get, "", b"", "").await;
        assert_eq!(s, 200);
        assert!(
            serde_json::from_slice::<Value>(&b).is_ok(),
            "120 deep items fit a list's envelope"
        );
        let (s, _) =
            call_json(&api, Method::PATCH, &format!("{WIDGETS}/ok"), json!({"spec": {"y": 1}}))
                .await;
        assert_eq!(s, 200);
        let add = json!([{"op": "add", "path": "/spec/z", "value": deep(117)}, {"op": "copy", "from": "/spec/z", "path": "/spec/z/0"}]);
        let (s, _, _) = call(
            &api,
            Method::PATCH,
            &format!("{WIDGETS}/ok"),
            "application/json-patch+json",
            &serde_json::to_vec(&add).unwrap(),
            "",
        )
        .await;
        assert_eq!(s, 422);
        let add = json!([{"op": "add", "path": "/spec/z", "value": deep(117)}]);
        let (s, _, _) = call(
            &api,
            Method::PATCH,
            &format!("{WIDGETS}/ok"),
            "application/json-patch+json",
            &serde_json::to_vec(&add).unwrap(),
            "",
        )
        .await;
        assert_eq!(s, 200);
        for i in 0..20 {
            widget(&api, &format!("w{i}"), i).await;
        }
        assert_eq!(call(&api, Method::DELETE, &format!("{WIDGETS}/ok"), "", b"", "").await.0, 200);
    }

    /// JSON-patch `copy` doubles the object per op: 22 ops would materialize ~16 MiB from a ~1 KB
    /// patch. The per-op accounting rejects it before the whole value is built; the stored object
    /// must be left untouched. Runs inside the commit core.
    #[tokio::test]
    async fn json_patch_copy_amplification() {
        let api = api().await;
        setup(&api).await;
        widget(&api, "w", 1).await;
        let (s, _) =
            call_json(&api, Method::PATCH, &format!("{WIDGETS}/w"), json!({"spec": {"a": [0]}}))
                .await;
        assert_eq!(s, 200);
        let ops: Vec<Value> = (0..22)
            .map(|_| json!({"op": "copy", "from": "/spec/a", "path": "/spec/a/-"}))
            .collect();
        let body = serde_json::to_vec(&ops).unwrap();
        let (s, _, _) = call(
            &api,
            Method::PATCH,
            &format!("{WIDGETS}/w"),
            "application/json-patch+json",
            &body,
            "",
        )
        .await;
        assert_eq!(s, 413);
        let (s, _, b) = call(&api, Method::GET, &format!("{WIDGETS}/w"), "", b"", "").await;
        assert_eq!(s, 200);
        let stored: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(stored.pointer("/spec/a"), Some(&json!([0])), "rejected patch was applied");
        let ops: Vec<Value> =
            (0..10_001).map(|_| json!({"op": "test", "path": "/spec/n", "value": 1})).collect();
        let body = serde_json::to_vec(&ops).unwrap();
        let ct = "application/json-patch+json";
        let (s, _, _) = call(&api, Method::PATCH, &format!("{WIDGETS}/w"), ct, &body, "").await;
        assert_eq!(s, 413, "op count cap");
    }
}

mod pagination {
    //! Continue-token validation and watch timeout clamping.
    //! The `?continue` token is `hex(epoch8 + group4 + scope32 + floor8 + cursor)`:
    //! - too short / bad prefix / beyond end -> 400
    //! - epoch mismatch -> 410 (Gone)
    //! - a valid token from a prior page -> 200 (resumes after the last item)
    //! - odd-length token (trailing lone nibble) -> 400 (k8s tokens are even-length hex)
    //! - limit=0 / limit=abc -> 200, unlimited (all items, no continue)
    //!
    //! A huge `?timeoutSeconds` is clamped to a 30-minute cap and must not panic the watch task.

    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    async fn first_page_token(api: &Api) -> (u16, String, String) {
        let (s, _, b) = call(api, Method::GET, &format!("{WIDGETS}?limit=1"), "", b"", "").await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        let name = v["items"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|o| o["metadata"]["name"].as_str())
            .unwrap_or("")
            .to_string();
        (s, v["metadata"]["continue"].as_str().unwrap_or("").to_string(), name)
    }

    /// crafted bad tokens (too short, bad prefix, beyond end) must 400; a wrong-epoch token 410.
    #[tokio::test]
    async fn crafted_continue_tokens_rejected() {
        let api = api().await;
        setup(&api).await;
        for i in 0..3 {
            widget(&api, &format!("w{i}"), i).await;
        }
        let (_, token, _) = first_page_token(&api).await;
        // Pull the epoch (8 bytes) and group (4 bytes) from the server-issued token.
        let epoch = &token[..16]; // 8 bytes
        let group = &token[16..24]; // 4 bytes
        let key_hex = &token[24..];

        async fn list_status(api: &Api, q: &str) -> u16 {
            call(api, Method::GET, &format!("{WIDGETS}?{q}"), "", b"", "").await.0
        }

        // Too short: 8 bytes (16 hex chars).
        assert_eq!(
            list_status(&api, "limit=1&continue=0000000000000000").await,
            400,
            "8-byte token"
        );
        // Empty continue.
        assert_eq!(list_status(&api, "limit=1&continue=").await, 400, "empty continue");
        // Odd length: append one hex char (trailing lone nibble). k8s tokens are even-length.
        assert_eq!(
            list_status(&api, &format!("limit=1&continue={token}f")).await,
            400,
            "odd-length token"
        );
        // Corrupt the scope digest; also reject an intact token with different selectors.
        let bad_key =
            format!("{:02x}{}", u8::from_str_radix(&key_hex[..2], 16).unwrap() ^ 1, &key_hex[2..]);
        assert_eq!(
            list_status(&api, &format!("limit=1&continue={epoch}{group}{bad_key}")).await,
            400,
            "bad scope"
        );
        assert_eq!(list_status(&api, &format!("labelSelector=x%3Dy&continue={token}")).await, 400);
        // Beyond end: key = prefix_end[4..] (last byte '/' -> '0', 4-byte group prefix stripped).
        let end =
            crate::obj::prefix_end(&crate::obj::data_key("demo.tenon.io/widgets", "demo", ""));
        assert_eq!(
            list_status(&api, &format!("limit=1&continue={epoch}{group}{}", hex(&end[4..]))).await,
            400,
            "beyond end"
        );
        // Epoch mismatch: epoch 0 -> 1 -> 410 Gone (client relists).
        let bad_epoch = "0000000000000001";
        assert_eq!(
            list_status(&api, &format!("limit=1&continue={bad_epoch}{group}{key_hex}")).await,
            410,
            "wrong epoch"
        );
    }

    #[tokio::test]
    async fn last_page_keeps_first_pages_watch_floor() {
        let api = api().await;
        setup(&api).await;
        widget(&api, "a", 1).await;
        widget(&api, "b", 2).await;
        let page = async |q: String| {
            let (code, _, body) =
                call(&api, Method::GET, &format!("{WIDGETS}?{q}"), "", b"", "").await;
            assert_eq!(code, 200);
            serde_json::from_slice::<Value>(&body).unwrap()
        };
        let first = page("limit=1".into()).await;
        let token = first["metadata"]["continue"].as_str().unwrap();
        let floor = &first["metadata"]["resourceVersion"];
        let mut commits = api.store.subscribe();
        let created = widget(&api, "c", 3).await;
        let rev: u64 = created["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while api.store.latest() < rev {
                commits.recv().await.unwrap();
            }
        })
        .await
        .unwrap();
        let last = page(format!("continue={token}")).await;
        assert_eq!(&last["metadata"]["resourceVersion"], floor);
    }

    /// limit=0 and limit=abc are treated as unlimited (all items in one page, no continue).
    #[tokio::test]
    async fn limit_zero_or_garbage_is_unlimited() {
        let api = api().await;
        setup(&api).await;
        for i in 0..3 {
            widget(&api, &format!("w{i}"), i).await;
        }
        for lim in ["0", "abc"] {
            let (s, _, b) =
                call(&api, Method::GET, &format!("{WIDGETS}?limit={lim}"), "", b"", "").await;
            let v: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(s, 200, "{lim}");
            assert_eq!(v["items"].as_array().unwrap().len(), 3, "{lim}: all items in one page");
            assert!(v["metadata"].get("continue").is_none(), "{lim}: no continue for unlimited");
        }
    }

    /// A list without `limit` is one in-memory response: its bytes are charged against the
    /// shared list budget, so a large one fails fast with 429, while `limit` pages fit.
    #[tokio::test]
    async fn list_memory_budget_rejects_large_unbounded_lists() {
        let api = Api::with_list_budget(
            Store::spawn(None, Duration::from_secs(3600)),
            Duration::from_millis(40),
            400,
            200,
            1 << 16, // 64 KiB plus the shared partial block
        )
        .await;
        setup(&api).await;
        for i in 0..3 {
            let body = json!({
                "apiVersion": "demo.tenon.io/v1", "kind": "Widget",
                "metadata": {"name": format!("big{i}"),
                    "annotations": {"pad": "x".repeat(70 << 10)}},
                "spec": {"n": i}
            });
            let (s, v) = call_json(&api, Method::POST, WIDGETS, body).await;
            assert_eq!(s, 201, "{v}");
        }
        let (s, _, b) = call(&api, Method::GET, WIDGETS, "", b"", "").await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(s, 429, "{v}");
        assert!(v["message"].as_str().unwrap().contains("memory budget"), "{v}");
        // One page fits with the tail; dropping its body frees the next page.
        for _ in 0..3 {
            let (s, _, b) =
                call(&api, Method::GET, &format!("{WIDGETS}?limit=1"), "", b"", "").await;
            let v: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(s, 200, "{v}");
            assert_eq!(v["items"].as_array().unwrap().len(), 1);
        }
    }

    /// a huge `?timeoutSeconds` (u64::MAX or 1000000) is clamped (to a 30-min cap) and the
    /// watch task must not panic; the stream still delivers events.
    #[tokio::test]
    async fn huge_watch_timeout_is_clamped_and_streams() {
        let api = api().await;
        setup(&api).await;
        widget(&api, "w", 1).await;
        for ts in ["1000000", "18446744073709551615"] {
            let uri: Uri =
                format!("http://localhost{WIDGETS}?watch=1&timeoutSeconds={ts}").parse().unwrap();
            let resp =
                handle(&api, ident(), Method::GET, uri, &HeaderMap::new(), Bytes::new()).await;
            assert_eq!(resp.status().as_u16(), 200, "{ts}");
            let mut body = resp.into_body();
            let frame = match tokio::time::timeout(Duration::from_secs(5), body.frame()).await {
                Ok(Some(Ok(f))) => Some(f),
                _ => None,
            }
            .expect("watch stream delivered nothing within 5 s");
            let ev: Value = serde_json::from_slice(&frame.into_data().unwrap()).unwrap();
            assert_eq!(ev["type"], "ADDED", "{ts}");
            assert_eq!(ev["object"]["metadata"]["name"], "w");
        }
    }

    /// A widget `name` labeled `app=<app>`.
    async fn labeled(api: &Api, name: &str, app: &str) {
        let body = json!({
            "apiVersion": "demo.tenon.io/v1", "kind": "Widget",
            "metadata": {"name": name, "labels": {"app": app}},
            "spec": {"n": 0}
        });
        let (s, v) = call_json(api, Method::POST, WIDGETS, body).await;
        assert_eq!(s, 201, "{v}");
    }

    /// (status, item names, continue token) of a list of widgets with query `q`.
    async fn names(api: &Api, q: &str) -> (u16, Vec<String>, String) {
        let (s, _, b) = call(api, Method::GET, &format!("{WIDGETS}?{q}"), "", b"", "").await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        let items = v["items"].as_array().cloned().unwrap_or_default();
        let names = (items.iter()).map(|o| o["metadata"]["name"].as_str().unwrap().to_string());
        let token = v["metadata"]["continue"].as_str().unwrap_or("").to_string();
        (s, names.collect(), token)
    }

    /// Every page of the list `q` at `limit`: each page but the last is full and its token names
    /// its last item (data rows: the key ends with the name); returns the names and the page count.
    async fn paginate(api: &Api, q: &str, limit: usize) -> (Vec<String>, usize) {
        let (mut all, mut token, mut pages) = (vec![], String::new(), 0);
        loop {
            let cont = match token.is_empty() {
                true => String::new(),
                false => format!("&continue={token}"),
            };
            let (s, page, next) = names(api, &format!("limit={limit}{q}{cont}")).await;
            assert_eq!(s, 200, "limit {limit}{q}");
            pages += 1;
            assert!(page.len() <= limit);
            if !next.is_empty() {
                assert_eq!(page.len(), limit, "a page with a token is full: {q}");
                let last = page.last().unwrap();
                assert!(
                    q.contains("app%3D") || next.ends_with(&hex(last.as_bytes())),
                    "the token names the last item {last}: {next}"
                );
            }
            all.extend(page);
            token = next;
            if token.is_empty() {
                return (all, pages);
            }
        }
    }

    #[tokio::test]
    async fn indexed_pages_keep_member_order_across_groups_and_large_rows() {
        let api = api().await;
        let send = async |method: Method, path: &str, body: Value| {
            let (code, result) = call_json(&api, method, path, body).await;
            assert!((200..300).contains(&code), "{code}: {result}");
            result
        };
        let trd = json!({"metadata":{"name":"widgets.example.io"},"spec":{
            "group":"example.io", "scope":"Namespaced", "names":{"plural":"widgets","kind":"Widget"},
            "versions":[{"name":"v1","served":true,"storage":true}],
            "indexes":[{"name":"zone","fields":["spec.location.zone"]}]}});
        send(Method::POST, TRD, trd).await;
        for ns in ["a", "b"] {
            send(Method::POST, NS, json!({"metadata":{"name":ns}})).await;
        }
        // Earlier members of the same index value must not leak into either
        // a page or its cursor, even if they fill the first storage scan.
        for n in 0..4 {
            let widget = json!({"metadata":{"name":format!("a{n}")},
                "spec":{"location":{"zone":"east"},"n":1000+n}});
            send(Method::POST, "/apis/example.io/v1/namespaces/a/widgets", widget).await;
        }
        let path = "/apis/example.io/v1/namespaces/b/widgets";
        for n in 0..160 {
            let payload = if n == 142 { "x".repeat(1 << 20) } else { String::new() };
            let widget = json!({"metadata":{"name":format!("w{n:03}")},
                "spec":{"location":{"zone":"east"},"n":n,"data":payload}});
            send(Method::POST, path, widget).await;
        }
        send(Method::PATCH, &format!("{path}/w142"), json!({"spec":{"n":999}})).await;
        send(Method::PATCH, &format!("{path}/w144"), json!({"spec":{"location":null}})).await;
        let expected: Vec<_> =
            (0..160).filter(|n| *n != 144).map(|n| if n == 142 { 999 } else { n }).collect();
        let numbers = |v: &Value| {
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["spec"]["n"].as_u64().unwrap())
                .collect::<Vec<_>>()
        };
        let query = format!("{path}?fieldSelector=spec.location.zone%3Deast&limit=130");
        let first = send(Method::GET, &query, Value::Null).await;
        assert_eq!(numbers(&first), expected[..130]);
        let token = first["metadata"]["continue"].as_str().unwrap();
        let last = send(Method::GET, &format!("{query}&continue={token}"), Value::Null).await;
        assert_eq!(numbers(&last), expected[130..]);
        assert!(last["metadata"].get("continue").is_none());
        let mut read = json!({"apiVersion":"example.io/v1","resource":"widgets","namespace":"b",
            "index":"zone","values":["east"]});
        let tx = "/apis/tenon.io/v1/transactions";
        let txn = send(Method::POST, tx, json!({"reads":[read]})).await;
        assert_eq!(numbers(&txn["reads"][0]), expected);
        read["limit"] = json!(1);
        let first = send(Method::POST, tx, json!({"reads":[read]})).await;
        let first = &first["reads"][0];
        assert_eq!(numbers(first), [0]);
        assert_ne!(first["resourceVersion"], "0");
        read["resourceVersion"] = first["resourceVersion"].clone();
        read["continue"] = first["continue"].clone();
        let next = send(Method::POST, tx, json!({"reads":[read]})).await;
        assert_eq!(numbers(&next["reads"][0]), [1]);
        // Insert between the cursor and the next member while the continuation
        // is on its way to the leader, after any pre-scan version check.
        let value = obj::value_key("example.io", "zone", &["east".into()]).unwrap();
        let (store, paused, resume) = api.store.pause_index_scan(&value);
        let mut reader = api.clone();
        reader.test_cell().store = store;
        let continuation = call_json(&reader, Method::POST, tx, json!({"reads":[read]}));
        let insert = async {
            paused.await.unwrap();
            let widget = json!({"metadata":{"name":"w000a"},"spec":{"location":{"zone":"east"}}});
            send(Method::POST, path, widget).await;
            resume.send(()).unwrap();
        };
        let ((status, _), ()) = tokio::join!(continuation, insert);
        assert_eq!(status, 409);
        send(Method::PATCH, &format!("{path}/w001"), json!({"spec":{"location":null}})).await;
        assert_eq!(call_json(&api, Method::POST, tx, json!({"reads":[read]})).await.0, 409);
        api.store.shutdown().await;
    }

    #[tokio::test]
    async fn pages_across_groups_concatenate_to_the_list() {
        for n in [0, 1, 3, 70] {
            let api = api().await;
            setup(&api).await;
            let mut web = vec![];
            for i in 0..n {
                let name = format!("w{i}");
                labeled(&api, &name, if i % 3 == 0 { "db" } else { "web" }).await;
                if i % 3 != 0 {
                    web.push(name);
                }
            }
            let all: Vec<String> = (0..n).map(|i| format!("w{i}")).collect();
            let five: Vec<String> = all.iter().filter(|w| *w != "w5").cloned().collect();
            for (q, want) in [
                ("", &all),
                ("&labelSelector=app%3Dweb", &web),
                ("&labelSelector=app%21%3Ddb", &web),
                ("&fieldSelector=metadata.name%21%3Dw5", &five),
            ] {
                let (s, full, token) = names(&api, q.trim_start_matches('&')).await;
                assert_eq!(s, 200);
                assert!(token.is_empty());
                let mut sorted = full.clone();
                sorted.sort();
                let mut w = want.clone();
                w.sort();
                assert_eq!(sorted, w, "{n} objects{q}");
                let len = full.len();
                for limit in [1, 2, 3, 7, 16, len.max(2) - 1, len.max(1), len + 1, 500] {
                    let (got, pages) = paginate(&api, q, limit).await;
                    assert_eq!(got, full, "{n} objects, limit {limit}{q}");
                    assert_eq!(pages, len.div_ceil(limit).max(1), "{n} objects, limit {limit}{q}");
                }
            }
            api.store.shutdown().await;
        }
    }

    /// Lists and pages racing creates, deletes and updates: every object that exists throughout is
    /// listed (exactly once by data rows, and in key order; at least once by index rows, whose
    /// updated entries move behind the scan), and no page repeats an earlier page's object.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lists_racing_writes_keep_every_stable_object() {
        let api = api().await;
        setup(&api).await;
        let stable: Vec<String> = (0..80).map(|i| format!("s{i:02}")).collect();
        for s in &stable {
            widget(&api, s, 0).await;
        }
        let (_, order, _) = names(&api, "").await;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (api, stop, stable) = (api.clone(), stop.clone(), stable.clone());
            tokio::spawn(async move {
                let mut i = 0usize;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    widget(&api, &format!("x{i}"), 0).await;
                    if i >= 3 {
                        let path = format!("{WIDGETS}/x{}", i - 3);
                        assert_eq!(call(&api, Method::DELETE, &path, "", b"", "").await.0, 200);
                    }
                    let path = format!("{WIDGETS}/{}", stable[i * 7 % stable.len()]);
                    let body = format!(r#"{{"spec":{{"n":{i}}}}}"#);
                    let patch = "application/merge-patch+json";
                    let s = call(&api, Method::PATCH, &path, patch, body.as_bytes(), "").await.0;
                    assert_eq!(s, 200);
                    i += 1;
                }
                i
            })
        };
        let only = |names: &[String]| -> Vec<String> {
            names.iter().filter(|n| n.starts_with('s')).cloned().collect()
        };
        for round in 0..20 {
            let (s, full, _) = names(&api, "").await;
            assert_eq!(s, 200);
            assert_eq!(only(&full), order, "round {round}: data rows");
            let mut seen = std::collections::HashSet::new();
            assert!(full.iter().all(|n| seen.insert(n)), "round {round}: a repeat");
            let (got, _) = paginate(&api, "", 1 + round % 9).await;
            assert_eq!(only(&got), order, "round {round}: pages");
            let mut seen = std::collections::HashSet::new();
            assert!(got.iter().all(|n| seen.insert(n)), "round {round}: a repeat");
            let (s, idx, _) = names(&api, "labelSelector=app%3Dweb").await;
            assert_eq!(s, 200);
            let idx: std::collections::HashSet<_> = idx.into_iter().collect();
            let lost: Vec<_> = stable.iter().filter(|n| !idx.contains(*n)).collect();
            assert!(lost.is_empty(), "round {round}: index rows lost {lost:?}");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(writer.await.unwrap() > 0);
        api.store.shutdown().await;
    }
}

mod admin {
    use super::*;

    /// `/tenon/admin/nodes` endpoint validation. Pins the confirmed behaviors:
    /// - GET as a non-master -> 403 (system:masters only).
    /// - POST `Add` with a reserved id (0) or an unparseable address -> 400.
    /// - POST `Remove` of a non-existent node id -> 404.
    /// - POST `Split` of a missing group -> 400.
    /// - POST `Ranges` whose changed owners are not colocated -> 400.
    /// A standalone store has no peer mesh, so a valid `Add`/`Split`/`Ranges` is answered 400
    /// ("not a cluster node"); the 409 repartition-in-progress window is unreachable in dev mode.
    #[tokio::test]
    async fn admin_nodes_validation() {
        let api = api().await;

        // GET as master -> 200, exactly one topology epoch (no repartition in progress).
        let (s, _, b) = call(&api, Method::GET, "/tenon/admin/nodes", "", &[], "").await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["topo"].as_array().map(Vec::len), Some(1), "one epoch");

        // GET as a non-master -> 403 (membership is system:masters only).
        let plain = Some(Identity { user: "u".into(), groups: vec![] });
        let (s, _, _) = call_as(&api, plain, Method::GET, "/tenon/admin/nodes", "", &[], "").await;
        assert_eq!(s, 403, "non-master GET must be forbidden");

        // POST Add with reserved id 0 -> 400.
        let (s, _, _) = call(
            &api,
            Method::POST,
            "/tenon/admin/nodes",
            "application/json",
            r#"{"Add":[0,"127.0.0.1:6000"]"#.as_bytes(),
            "",
        )
        .await;
        assert_eq!(s, 400, "Add id 0 is reserved");

        // POST Add with an unparseable address -> 400.
        let (s, _, _) = call(
            &api,
            Method::POST,
            "/tenon/admin/nodes",
            "application/json",
            r#"{"Add":[2,"not-an-address"]"#.as_bytes(),
            "",
        )
        .await;
        assert_eq!(s, 400, "Add address must be HOST:PORT");

        // POST Remove of a non-existent node id -> 404.
        let (s, _, _) = call(
            &api,
            Method::POST,
            "/tenon/admin/nodes",
            "application/json",
            r#"{"Remove":999}"#.as_bytes(),
            "",
        )
        .await;
        assert_eq!(s, 404, "removing a node id that is not in the cluster state");

        // POST Split of a missing group -> 400 (no splittable range).
        let (s, _, _) = call(
            &api,
            Method::POST,
            "/tenon/admin/nodes",
            "application/json",
            r#"{"Split":99}"#.as_bytes(),
            "",
        )
        .await;
        assert_eq!(s, 400, "Split of a non-existent group");

        // POST Ranges that moves a range to a group with a different home -> 400 (colocation).
        let (s, _, b) = call(
            &api,
            Method::POST,
            "/tenon/admin/nodes",
            "application/json",
            r#"{"Ranges":[[0,0],[1,1]]}"#.as_bytes(),
            "",
        )
        .await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(s, 400, "{v}");
        assert!(
            v["message"].as_str().is_some_and(|m| m.contains("different homes")),
            "colocation violation: {v}"
        );
    }
}
