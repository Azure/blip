//! In-process API histories using the production store and router.
use super::requests::*;
use crate::api::{Api, Identity, RespBody, cbor};
use crate::node::Store;
use crate::obj;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::ACCEPT;
use hyper::{HeaderMap, Method, Uri};
use serde_json::{Value, json};
use std::time::Duration;

#[tokio::test]
async fn core_namespace_read_view() {
    let api = api().await;
    setup(&api).await;
    let (s, _, b) = call(&api, Method::GET, "/api", "", &[], "").await;
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&b).contains("\"v1\""));
    let (s, d) = call_json(&api, Method::GET, "/api/v1", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(d["groupVersion"], "v1");
    let r = &d["resources"][0];
    assert_eq!(r["name"], "namespaces");
    assert_eq!(r["kind"], "Namespace");
    assert_eq!(r["namespaced"], false);
    assert_eq!(r["shortNames"][0], "ns");
    let (s, d) = call_json(&api, Method::GET, "/api/v1/namespaces/demo", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(d["apiVersion"], "v1");
    assert_eq!(d["kind"], "Namespace");
    assert_eq!(d["metadata"]["name"], "demo");
    assert!(d.get("items").is_none());
    // Same object/metadata as the TenonNamespace it aliases.
    let (_, t) = call_json(&api, Method::GET, &format!("{NS}/demo"), Value::Null).await;
    assert_eq!(d["metadata"]["resourceVersion"], t["metadata"]["resourceVersion"]);
    let (s, d) = call_json(&api, Method::GET, "/api/v1/namespaces/nope", Value::Null).await;
    assert_eq!(s, 404);
    assert_eq!(d["message"], "namespaces \"nope\" not found");
    assert_eq!(d["details"], json!({"name": "nope", "kind": "namespaces"}));
    let (s, l) = call_json(&api, Method::GET, "/api/v1/namespaces", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(l["apiVersion"], "v1");
    assert_eq!(l["kind"], "NamespaceList");
    assert_eq!(l["items"][0]["kind"], "Namespace");
    // Selectors and paging reuse the tenonnamespaces list path.
    let (s, _) = call_json(
        &api,
        Method::POST,
        NS,
        json!({"metadata": {"name": "team-a", "labels": {"team": "a"}}}),
    )
    .await;
    assert_eq!(s, 201);
    let (s, l) =
        call_json(&api, Method::GET, "/api/v1/namespaces?labelSelector=team%3Da", Value::Null)
            .await;
    assert_eq!(s, 200);
    let names: Vec<_> = (l["items"].as_array().unwrap().iter())
        .map(|o| o["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["team-a"]);
    // Read-only: namespaces are created as TenonNamespace objects.
    let (s, d) =
        call_json(&api, Method::POST, "/api/v1/namespaces", json!({"metadata": {"name": "x"}}))
            .await;
    assert_eq!(s, 405);
    assert_eq!(d["reason"], "MethodNotAllowed");
    // Authorization is exactly tenonnamespaces get/list.
    let (s, _) = as_alice(&api, Method::GET, "/api/v1/namespaces/demo", Value::Null).await;
    assert_eq!(s, 403);
    assert_eq!(as_alice(&api, Method::GET, "/api/v1/namespaces", Value::Null).await.0, 403);
    grant(
        &api,
        "ns-reader",
        json!([{"apiGroups": ["tenon.io"], "resources": ["tenonnamespaces"], "verbs": ["get", "list"]}]),
        Value::Null,
    )
    .await;
    let (s, d) = as_alice(&api, Method::GET, "/api/v1/namespaces/demo", Value::Null).await;
    assert_eq!(s, 200, "{d}");
    assert_eq!(as_alice(&api, Method::GET, "/api/v1/namespaces", Value::Null).await.0, 200);
}

#[tokio::test]
async fn shard_label_selects_a_slice() {
    let api = api().await;
    setup(&api).await;
    let w = widget(&api, "w1", 1).await;
    let shard = w["metadata"]["labels"]["tenon.io/shard"].as_str().unwrap();
    let mut child =
        json!({"metadata":{"name":"w2","labels":{"tenon.io/shard": shard}},"spec":{"n":2}});
    let (s, _) = call_json(&api, Method::POST, WIDGETS, child.clone()).await;
    assert_eq!(s, 201);
    let path = format!("{WIDGETS}?labelSelector=tenon.io/shard%3D{shard}");
    let (s, l) = call_json(&api, Method::GET, &path, Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(l["items"].as_array().unwrap().len(), 2, "{l}");
    // Dropping or changing the label on update keeps the stored shard.
    let (s, _, b) = call(
        &api,
        Method::PATCH,
        &format!("{WIDGETS}/w1"),
        "application/merge-patch+json",
        br#"{"metadata":{"labels":{"tenon.io/shard":null}}}"#,
        "",
    )
    .await;
    let w: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(s, 200, "{w}");
    assert_eq!(w["metadata"]["labels"]["tenon.io/shard"], shard);
    child["metadata"]["name"] = json!("w3");
    child["metadata"]["labels"]["tenon.io/shard"] = json!("64");
    let (s, _) = call_json(&api, Method::POST, WIDGETS, child).await;
    assert_eq!(s, 422);
}

async fn start_watch(api: &Api, query: &str) -> (u16, RespBody) {
    watch_as(api, ident(), WIDGETS, query).await
}

// The local watermark can lag the last acknowledged write.
async fn committed(api: &Api) -> u64 {
    api.store.fresh(0).await.unwrap();
    api.store.latest()
}

/// A watch-list reads current state from its own namespace's data rows: objects in other
/// namespaces of the same type are not part of its initial events.
#[tokio::test]
async fn watch_list_is_namespace_scoped() {
    let api = api().await;
    setup(&api).await;
    assert_eq!(ns(&api, "other").await, 201);
    let other = "/apis/demo.tenon.io/v1/namespaces/other/widgets";
    let body = widget_body("other", json!({}));
    assert_eq!(call_json(&api, Method::POST, other, body).await.0, 201);
    widget(&api, "w1", 1).await;
    let q =
        "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true";
    let (s, mut body) = start_watch(&api, q).await;
    assert_eq!(s, 200);
    let mut names = vec![];
    loop {
        let ev = next_event(&mut body).await.unwrap();
        match ev["type"].as_str().unwrap() {
            "ADDED" => names.push(ev["object"]["metadata"]["name"].as_str().unwrap().to_string()),
            "BOOKMARK" => break,
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(names, ["w1"]);
}

#[tokio::test]
async fn quiet_selective_watch_bookmark_advances() {
    // The hub sends nothing to a watcher no event matches; its bookmarks still follow commits.
    let api =
        Api::new(Store::spawn(None, Duration::from_secs(3600)), Duration::from_millis(2)).await;
    setup(&api).await;
    let q = "watch=1&resourceVersion=0&allowWatchBookmarks=true&labelSelector=none%3Dx";
    let (s, mut body) = start_watch(&api, q).await;
    assert_eq!(s, 200);
    let w = widget(&api, "w1", 1).await;
    let rv: u64 = w["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
    assert!(through_bookmark(&mut body, rv).await.is_empty());
}

#[tokio::test]
async fn bookmark_watermark_covers_delivered_events() {
    let api =
        Api::new(Store::spawn(None, Duration::from_secs(3600)), Duration::from_millis(2)).await;
    setup(&api).await;
    let mut w = widget(&api, "w1", 1).await;
    let first: u64 = w["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
    let (s, mut body) =
        start_watch(&api, "watch=1&resourceVersion=0&allowWatchBookmarks=true").await;
    assert_eq!(s, 200);

    // Finish the initial scan, then withhold reads past the 64-frame body capacity.
    // A bookmark sampled ahead of the queued updates would truncate a burst.
    let initial = through_bookmark(&mut body, first).await;
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0]["object"], w);
    let path = format!("{WIDGETS}/w1");
    for start in [2, 102, 202, 302] {
        let mut expected = vec![];
        for n in start..start + 100 {
            w["spec"]["n"] = json!(n);
            let (status, updated) = call_json(&api, Method::PUT, &path, w).await;
            assert_eq!(status, 200, "{updated}");
            w = updated;
            expected.push(w["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap());
        }
        let events = through_bookmark(&mut body, *expected.last().unwrap()).await;
        assert_eq!(events.iter().map(rv).collect::<Vec<_>>(), expected);
        assert!(events.iter().all(|ev| ev["type"] == "MODIFIED"));
    }
}

/// A selector-restricted watcher must not learn the state of an object that left the rule.
#[tokio::test]
async fn restricted_selector_leave_is_stub() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"],
        "labelSelector": {"matchLabels": {"team": "a"}}}]);
    grant(&api, "r", rules, Value::Null).await;
    let (s, v) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        widget_body("mine", json!({"app": "web", "team": "a"})),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    let w = v;
    let (s, mut body) =
        watch_as(&api, alice(), WIDGETS, "watch=1&resourceVersion=0&labelSelector=team%3Da").await;
    assert_eq!(s, 200);
    assert_eq!(next_event(&mut body).await.unwrap()["type"], "ADDED");
    let mut obj = w.clone();
    obj["metadata"]["labels"] = json!({"app": "web", "team": "b"});
    let (s, _) = call_json(&api, Method::PUT, &format!("{WIDGETS}/mine"), obj).await;
    assert_eq!(s, 200);
    let ev = next_non_bookmark(&mut body).await.unwrap();
    assert_eq!(ev["type"], "DELETED");
    assert_eq!(ev["object"]["metadata"]["name"], "mine");
    assert_eq!(ev["object"]["metadata"]["namespace"], "demo", "{ev}");
    // The stub carries the labels the watcher saw, not the new ones.
    assert_eq!(ev["object"]["metadata"]["labels"]["team"], "a", "{ev}");
}

/// client-go's CBOR serializer encodes every Go string (map keys included) as a CBOR byte string;
/// Tenon must accept those request bodies and still decode a normal JSON object.
#[tokio::test]
async fn client_go_byte_string_cbor_request_decodes() {
    use ciborium::value::Value as C;
    let api = api().await;
    setup(&api).await;
    let b = |s: &str| C::Bytes(s.as_bytes().to_vec());
    let body = C::Map(vec![
        (b("apiVersion"), b("demo.tenon.io/v1")),
        (b("kind"), b("Widget")),
        (b("metadata"), C::Map(vec![(b("name"), b("go-cbor"))])),
        (b("spec"), C::Map(vec![(b("n"), C::Integer(9.into()))])),
    ]);
    let mut bytes = vec![0xd9, 0xd9, 0xf7];
    ciborium::ser::into_writer(&body, &mut bytes).unwrap();
    let (s, ct, out) =
        call(&api, Method::POST, WIDGETS, "application/cbor", &bytes, "application/cbor").await;
    assert_eq!(s, 201, "{}", String::from_utf8_lossy(&out));
    assert_eq!(ct, "application/cbor");
    assert_eq!(cbor::decode(&out).unwrap()["spec"]["n"], 9);
    let (s, got) = call_json(&api, Method::GET, &format!("{WIDGETS}/go-cbor"), Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(got["metadata"]["name"], "go-cbor");
}

#[tokio::test]
async fn namespace_cleanup_history() {
    let api = api().await;
    let namespace = &format!("{NS}/demo");
    let path = &format!("{WIDGETS}/held");
    let user = json!(["example.com/hold"]);
    let (s, v) =
        call_json(&api, Method::POST, NS, json!({"metadata":{"name":"demo","finalizers":user}}))
            .await;
    assert_eq!(s, 201, "{v}");
    let query =
        format!("watch=1&resourceVersion={}", v["metadata"]["resourceVersion"].as_str().unwrap());
    let (s, mut namespaces) = watch_as(&api, ident(), NS, &query).await;
    assert_eq!(s, 200);
    assert_eq!(trd(&api).await, 201);
    let (s, v) = call_json(
        &api,
        Method::POST,
        TRD,
        json!({
            "metadata": {"name": "gadgets.demo.tenon.io"},
            "spec": {"group": "demo.tenon.io", "scope": "Namespaced",
                "names": {"plural": "gadgets", "kind": "Gadget"},
                "versions": [{"name": "v1", "served": true}]}
        }),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    widget(&api, "w1", 1).await;
    let gadgets = "/apis/demo.tenon.io/v1/namespaces/demo/gadgets";
    let (s, v) = call_json(&api, Method::POST, gadgets, json!({"metadata":{"name":"g1"}})).await;
    assert_eq!(s, 201, "{v}");
    let (s, mut original) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"held","finalizers":["hold"]}}),
    )
    .await;
    assert_eq!(s, 201, "{original}");
    let query = format!(
        "watch=1&fieldSelector=metadata.name%3Dheld&resourceVersion={}",
        original["metadata"]["resourceVersion"].as_str().unwrap()
    );
    let (s, mut objects) = watch_as(&api, ident(), WIDGETS, &query).await;
    assert_eq!(s, 200);
    let (s, _) = call_json(&api, Method::DELETE, namespace, Value::Null).await;
    assert_eq!(s, 200);
    let terminating = next_non_bookmark(&mut namespaces).await.unwrap();
    assert_eq!(terminating["type"], "MODIFIED");
    let mut held = next_non_bookmark(&mut objects).await.unwrap()["object"].take();
    assert!(held["metadata"]["deletionTimestamp"].is_string(), "{held}");
    // The namespace is still terminating, so new content is forbidden.
    let (s, e) = call_json(&api, Method::POST, WIDGETS, json!({"metadata":{"name":"x"}})).await;
    assert_eq!(s, 403, "{e}");
    assert!(e["message"].as_str().unwrap().contains("being terminated"), "{e}");
    let (s, ns) = call_json(&api, Method::GET, namespace, Value::Null).await;
    assert_eq!(s, 200, "namespace must stay until the object is gone");
    assert_eq!(ns, terminating["object"]);
    assert_eq!(ns["status"]["phase"], "Terminating");
    assert_ne!(ns["metadata"]["finalizers"], user, "controller released too early");
    let mut premature = ns;
    premature["metadata"]["finalizers"] = user.clone();
    assert_eq!(call_json(&api, Method::PUT, namespace, premature).await.0, 403);
    original["metadata"]["finalizers"] = json!([]);
    assert_eq!(call_json(&api, Method::PUT, path, original).await.0, 409, "stale before delete");
    held["metadata"]["finalizers"] = json!([]);
    let (s, _) = call_json(&api, Method::PUT, path, held).await;
    assert_eq!(s, 200);
    // The controller may release its finalizer only after every child is gone.
    let released = next_non_bookmark(&mut namespaces).await.unwrap();
    assert_eq!(released["type"], "MODIFIED");
    assert_eq!(released["object"]["metadata"]["finalizers"], user);
    for child in [path, &format!("{WIDGETS}/w1"), &format!("{gadgets}/g1")] {
        assert_eq!(call_json(&api, Method::GET, child, Value::Null).await.0, 404, "{child}");
    }
    let (s, mut v) = call_json(&api, Method::GET, namespace, Value::Null).await;
    assert_eq!(s, 200, "namespace vanished with a user finalizer: {v}");
    assert_eq!(v["status"]["phase"], "Terminating");
    assert_eq!(v, released["object"]);
    // Removing the user finalizer completes the delete.
    v["metadata"]["finalizers"] = json!([]);
    let (s, _) = call_json(&api, Method::PUT, namespace, v).await;
    assert_eq!(s, 200);
    let last = next_non_bookmark(&mut namespaces).await.unwrap();
    assert_eq!(last["type"], "DELETED", "unexpected namespace rewrite: {last}");
    assert_eq!(call_json(&api, Method::GET, namespace, Value::Null).await.0, 404);
}

async fn next_non_bookmark(body: &mut RespBody) -> Option<Value> {
    loop {
        let ev = next_event(body).await?;
        if ev["type"] != "BOOKMARK" {
            return Some(ev);
        }
    }
}

#[tokio::test]
async fn annotation_size_and_key_validation() {
    let api = api().await;
    setup(&api).await;
    // k8s TotalAnnotationSizeLimitB counts key and value bytes; the limit is inclusive.
    let at = "a".repeat((256 << 10) - 1);
    let (s, e) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"at","annotations":{"x":at}}}),
    )
    .await;
    assert_eq!(s, 201, "{e}");
    let over = "a".repeat(256 << 10);
    let (s, e) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"over","annotations":{"x":over}}}),
    )
    .await;
    assert_eq!(s, 422, "{e}");
    assert_eq!(e["details"]["causes"][0]["field"], "metadata.annotations");
    assert_eq!(e["details"]["causes"][0]["reason"], "FieldValueTooLong");
    // Annotation keys are qualified names, lowercased first as in apimachinery.
    let (s, e) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"up","annotations":{"ACME.io/foo":"1"}}}),
    )
    .await;
    assert_eq!(s, 201, "{e}");
    let (s, e) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"bad","annotations":{"a=b":"1"}}}),
    )
    .await;
    assert_eq!(s, 422, "{e}");
    assert_eq!(e["details"]["causes"][0]["field"], "metadata.annotations");
}

#[tokio::test]
async fn objects_revisions_and_rbac_survive_restart() {
    let dir = std::env::temp_dir().join(format!("tenon-api-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let store = Store::spawn(Some(dir.to_str().unwrap()), Duration::from_secs(3600));
        Api::new(store, Duration::from_millis(40))
    };
    let first = {
        let api = open().await;
        setup(&api).await;
        grant(
            &api,
            "r",
            json!([{"apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["list"]}]),
            Value::Null,
        )
        .await;
        let w = widget(&api, "w1", 1).await;
        api.store.shutdown().await;
        w
    };
    {
        let api = open().await;
        let (s, v) = call_json(&api, Method::GET, &format!("{WIDGETS}/w1"), Value::Null).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v, first); // Includes UID and resourceVersion.
        let (s, list) = as_alice(&api, Method::GET, WIDGETS, Value::Null).await;
        assert_eq!(s, 200, "{list}");
        assert_eq!(list["items"], json!([first]));
        let (s, denied) = as_alice(&api, Method::POST, WIDGETS, widget_body("a", json!({}))).await;
        assert_eq!(s, 403, "{denied}");

        let first_rv =
            first["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap();
        let w2 = widget(&api, "w2", 2).await;
        let rv = w2["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap();
        assert!(rv > first_rv, "restart must not reuse resourceVersions");
        let (s, mut body) =
            start_watch(&api, "watch=1&resourceVersion=0&allowWatchBookmarks=true").await;
        assert_eq!(s, 200);
        let events = through_bookmark(&mut body, rv).await;
        assert_eq!(events.len(), 2, "watch from 0 must replay after restart");
        assert!(events.iter().all(|ev| ev["type"] == "ADDED"));
        assert_eq!(events[0]["object"], first);
        assert_eq!(events[1]["object"], w2);
        drop(body);
        api.store.shutdown().await;
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn tiny_retention_advances_horizon_and_drops_old_indexes() {
    let api =
        Api::new(Store::spawn(None, Duration::from_millis(20)), Duration::from_millis(20)).await;
    setup(&api).await;
    widget(&api, "old", 1).await;
    let (s, _) = call_json(&api, Method::DELETE, &format!("{WIDGETS}/old"), Value::Null).await;
    assert_eq!(s, 200);
    let tombstone_rev = api.store.latest();
    widget(&api, "new", 1).await;
    let typ = obj::type_prefix("demo.tenon.io/widgets");
    let end = obj::prefix_end(&typ);
    // Each core raises its own horizon (paced): the shared one is their max, so wait for the
    // tombstone's core too.
    let mut rows = vec![];
    for _ in 0..200 {
        rows = (api.store).scan_page(&mut typ.clone(), &typ, &end, 100).await.unwrap();
        let gone = (rows.iter()).all(|(_, v)| !obj::index_value(v).0);
        if api.store.horizon() > tombstone_rev && gone {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(api.store.horizon() > tombstone_rev, "tiny retention must advance the horizon");
    assert!(
        rows.iter().all(|(_, v)| !obj::index_value(v).0),
        "tombstone index entries below the horizon must be gone"
    );
    let (s, _) = start_watch(&api, &format!("watch=1&resourceVersion={tombstone_rev}")).await;
    assert_eq!(s, 410);
    // A watch from 0 has no state, so it needs no tombstones: current objects, then live events.
    let (s, mut body) = start_watch(&api, "watch=1&resourceVersion=0").await;
    assert_eq!(s, 200);
    let ev = next_event(&mut body).await.unwrap();
    assert_eq!(
        (ev["type"].as_str(), ev["object"]["metadata"]["name"].as_str()),
        (Some("ADDED"), Some("new"))
    );
    widget(&api, "later", 1).await;
    let ev = next_event(&mut body).await.unwrap();
    assert_eq!(ev["object"]["metadata"]["name"], "later");
}

#[tokio::test]
async fn watch_list_initial_events_and_end_bookmark() {
    let api = api().await;
    setup(&api).await;
    widget(&api, "w1", 1).await;
    widget(&api, "w2", 2).await;
    let (s, mut body) = start_watch(
        &api,
        "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true&resourceVersion=0",
    )
    .await;
    assert_eq!(s, 200);
    let mut names = Vec::new();
    let rv;
    loop {
        let ev = next_event(&mut body).await.unwrap();
        match ev["type"].as_str().unwrap() {
            "ADDED" => names.push(ev["object"]["metadata"]["name"].as_str().unwrap().to_string()),
            "BOOKMARK" => {
                assert_eq!(
                    ev["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"],
                    "true"
                );
                rv = ev["object"]["metadata"]["resourceVersion"].clone();
                break;
            }
            other => panic!("unexpected initial event {other}: {ev}"),
        }
    }
    names.sort();
    assert_eq!(names, ["w1", "w2"]);
    assert!(!rv.as_str().unwrap().is_empty());
    widget(&api, "w3", 3).await;
    loop {
        let ev = next_event(&mut body).await.unwrap();
        if ev["type"] == "ADDED" && ev["object"]["metadata"]["name"] == "w3" {
            break;
        }
    }
}

#[tokio::test]
async fn watch_list_minimum_is_not_a_resume_cursor() {
    let api = api().await;
    setup(&api).await;
    let w = widget(&api, "old", 1).await;
    let shard = w["metadata"]["labels"]["tenon.io/shard"].as_str().unwrap();
    let version =
        |o: &Value| o["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap();
    let rv = version(&widget(&api, "later", 2).await);
    // A shard selector forces the index scan, which must enumerate from zero.
    let initial = "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
    let q = format!(
        "{initial}&resourceVersion={rv}&labelSelector=tenon.io/shard%3D{shard}&fieldSelector=metadata.name%3Dold"
    );
    let (s, mut body) = start_watch(&api, &q).await;
    assert_eq!(s, 200);
    let added = next_event(&mut body).await.unwrap();
    assert_eq!(added["type"], "ADDED", "{added}");
    assert_eq!(added["object"], w);
    let end = next_event(&mut body).await.unwrap();
    assert_eq!(end["type"], "BOOKMARK", "{end}");
    assert!(version(&end["object"]) >= rv);
}

#[tokio::test]
async fn watch_list_invalid_combinations() {
    let api = api().await;
    setup(&api).await;
    for query in [
        "watch=1&sendInitialEvents=true",
        "watch=1&sendInitialEvents=false",
        "watch=1&resourceVersionMatch=NotOlderThan",
        "watch=1&sendInitialEvents=true&resourceVersionMatch=Exact",
        "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&resourceVersion=bad",
    ] {
        let (s, body) = start_watch(&api, query).await;
        assert_eq!(s, 400, "{query}");
        let text = body.collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&text).contains("Invalid"), "{query}");
    }
}

#[tokio::test]
async fn openapi_documents_are_served() {
    let api = api().await;
    for path in ["/openapi/v3", "/openapi/v2"] {
        let (s, _, b) = call(&api, Method::GET, path, "", &[], "").await;
        assert_eq!(s, 200, "{path}");
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v.get("paths").is_some(), "{path}");
    }
    // kubectl offers protobuf on /openapi/v2 even when it accepts JSON: answer with a valid
    // gnostic Document of the type the Swagger client expects.
    let (s, ct, b) = call(
        &api,
        Method::GET,
        "/openapi/v2",
        "",
        &[],
        "application/com.github.proto-openapi.spec.v2.v1.0+protobuf",
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(ct, "application/com.github.proto-openapi.spec.v2.v1.0+protobuf");
    let schema = b"io.tenon.v1.TenonNamespace";
    assert!(b.windows(schema.len()).any(|w| w == schema));
}

#[tokio::test]
async fn namespace_delete_create_race_is_serialized() {
    let api = api().await;
    assert_eq!(ns(&api, "base").await, 201);
    assert_eq!(trd(&api).await, 201);
    for i in 0..10 {
        let name = format!("race{i}");
        assert_eq!(ns(&api, &name).await, 201);
        let path = format!("/apis/demo.tenon.io/v1/namespaces/{name}/widgets");
        let nspath = format!("{NS}/{name}");
        let del = call_json(&api, Method::DELETE, &nspath, Value::Null);
        let create =
            call_json(&api, Method::POST, &path, json!({"metadata":{"name":"w"},"spec":{"n":1}}));
        let ((ds, _), (cs, _)) = tokio::join!(del, create);
        assert_eq!(ds, 200, "namespace delete is always accepted");
        // A create may win the race (and the controller cleans it) or observe termination.
        assert!(matches!(cs, 201 | 403 | 404), "unexpected create status {cs} after delete");
    }
}

// ---------------------------------------------------------------------------
// RBAC, schemas, deletecollection

fn widget_body(name: &str, labels: Value) -> Value {
    json!({"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
        "metadata": {"name": name, "labels": labels}, "spec": {"n": 1}})
}

mod managed {
    use super::*;

    const TXN: &str = "/apis/tenon.io/v1/transactions";
    const DEF: &str = "/apis/tenon.io/v1/tenonresourcedefinitions/widgets.demo.tenon.io";
    const ITEM: &str = "/apis/demo.tenon.io/v1/namespaces/demo/widgets/w";

    fn definition() -> Value {
        json!({"metadata":{"name":"widgets.demo.tenon.io"},"spec":{
            "group":"demo.tenon.io","scope":"Namespaced","managed":true,
            "names":{"plural":"widgets","kind":"Widget"},
            "indexes":[{"name":"slot","fields":["spec.n"]}],
            "versions":[{"name":"v1","served":true},{"name":"v2","served":true}]}})
    }

    fn item() -> Value {
        json!({"apiVersion":"demo.tenon.io/v1","resource":"widgets","namespace":"demo","name":"w"})
    }

    #[test]
    fn access_flags_require_one_managed_policy() {
        for flags in [
            json!({"managed":false,"createOnly":true}),
            json!({"managed":false,"platformOnly":true}),
            json!({"createOnly":true,"platformOnly":true}),
            json!({"platformOnly":"true"}),
            json!({"createOnly":null}),
        ] {
            let mut def = definition();
            def["spec"].as_object_mut().unwrap().extend(flags.as_object().unwrap().clone());
            assert!(obj::resources_from_trd(&def).is_err(), "{flags}");
        }
    }

    // Same tenant and storage, different authority. Give the tenant every local permission.
    async fn tenant() -> (Api, Api, Api) {
        let root = api().await;
        let (s, t) = call_json(
            &root,
            Method::POST,
            "/apis/tenon.io/v1/tenontenants",
            json!({"metadata":{"name":"acme"}}),
        )
        .await;
        assert_eq!(s, 201, "{t}");
        let uid = t["metadata"]["uid"].as_str().unwrap();
        let platform = root.scoped(&ident().unwrap(), uid, true).unwrap();
        let local = root.scoped(&alice().unwrap(), uid, false).unwrap();
        assert_eq!(ns(&platform, "demo").await, 201);
        let all = json!([{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]);
        grant(&platform, "all", all, Value::Null).await;
        (root, platform, local)
    }

    #[tokio::test]
    async fn openapi_uses_visible_served_versions_and_current_schema() {
        let (root, platform, local) = tenant().await;
        let mut def = definition();
        def["spec"]["createOnly"] = json!(true);
        def["spec"]["versions"][0]["schema"] = json!({"openAPIV3Schema":{
            "type":"object", "properties":{"spec":{"type":"object","required":["n"],
            "properties":{"n":{"type":"integer","description":"Number of widgets"}}}}}});
        def["spec"]["versions"][1]["served"] = json!(false);
        assert_eq!(call_json(&platform, Method::POST, TRD, def.clone()).await.0, 201);
        let get = |api, path| call_json(api, Method::GET, path, Value::Null);
        let key = "apis/demo.tenon.io/v1";
        let (_, index) = get(&local, "/openapi/v3").await;
        let url = index["paths"][key]["serverRelativeURL"].as_str().unwrap();
        assert!(url.starts_with("/openapi/v3/apis/demo.tenon.io/v1?"));
        assert!(index["paths"].get("apis/demo.tenon.io/v2").is_none());
        assert_eq!(get(&root, url).await.0, 404);
        assert_eq!(get(&local, "/openapi/v3/apis/demo.tenon.io/v2").await.0, 404);
        let collection = "/apis/demo.tenon.io/v1/namespaces/{namespace}/widgets";
        let item = format!("{collection}/{{name}}");
        for path in [url, "/openapi/v2"] {
            let (s, doc) = get(&local, path).await;
            assert_eq!(s, 200);
            let schemas =
                if path == url { &doc["components"]["schemas"] } else { &doc["definitions"] };
            let schema = &schemas["io.tenon.demo.v1.Widget"];
            assert!(schemas.get("io.tenon.v1.TenonTenant").is_none());
            let spec = &schema["properties"]["spec"];
            assert_eq!(spec["required"], json!(["n"]));
            assert_eq!(spec["properties"]["n"]["description"], "Number of widgets");
            for (p, method) in [(collection, "post"), (&item, "put"), (&item, "patch")] {
                let op = &doc["paths"][p][method];
                assert_eq!(
                    op["x-kubernetes-group-version-kind"],
                    schema["x-kubernetes-group-version-kind"][0]
                );
                let param = &op["parameters"][0];
                assert_eq!(param["in"], "query");
                assert_eq!(param["name"], "fieldValidation");
            }
        }
        def["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["description"] = json!("Changed");
        assert_eq!(call_json(&platform, Method::PATCH, DEF, def).await.0, 200);
        let (_, new) = get(&local, "/openapi/v3").await;
        let updated = new["paths"][key]["serverRelativeURL"].as_str().unwrap();
        assert_ne!(updated, url);
        let (_, doc) = get(&local, updated).await;
        assert_eq!(
            doc["components"]["schemas"]["io.tenon.demo.v1.Widget"]["description"],
            "Changed"
        );
    }

    #[tokio::test]
    async fn delegated_definition_must_match_platform_policy() {
        let (root, platform, _) = tenant().await;
        let mut public = definition();
        public["spec"]["createOnly"] = json!(true);
        assert_eq!(call_json(&root, Method::POST, TRD, public.clone()).await.0, 201);
        let mut private = definition();
        private["spec"]["platformOnly"] = json!(true);
        assert_eq!(call_json(&platform, Method::POST, TRD, private.clone()).await.0, 403);
        assert_eq!(call_json(&platform, Method::POST, TRD, definition()).await.0, 403);
        let mut tx = json!({"writes":[
            {"apiVersion":"tenon.io/v1","resource":"tenonnamespaces","verb":"create",
             "object":{"metadata":{"name":"other"}}},
            {"apiVersion":"tenon.io/v1","resource":"tenonresourcedefinitions","verb":"create",
             "object":private}
        ]});
        let (s, v) = call_json(&platform, Method::POST, TXN, tx.clone()).await;
        assert_eq!(s, 403, "{v}");
        assert!(v["message"].as_str().unwrap().starts_with("writes[1]:"));
        // Retrying both creates with matching policy must succeed atomically.
        tx["writes"][1]["object"] = public;
        assert_eq!(call_json(&platform, Method::POST, TXN, tx).await.0, 200);
        for path in ["/apis/demo.tenon.io/v1", WIDGETS] {
            assert_eq!(call_json(&platform, Method::GET, path, Value::Null).await.0, 200);
        }
    }

    #[tokio::test]
    async fn platform_only_covers_every_version_and_transaction_item() {
        let (root, platform, local) = tenant().await;
        let mut def = definition();
        def["spec"]["platformOnly"] = json!(true);
        assert_eq!(call_json(&root, Method::POST, TRD, def.clone()).await.0, 201);
        let mut fake = definition();
        fake["spec"]["managed"] = json!(false);
        assert_eq!(as_alice(&local, Method::POST, TRD, fake).await.0, 403);
        assert_eq!(call_json(&platform, Method::POST, TRD, def).await.0, 201);
        let doc = "/openapi/v3/apis/demo.tenon.io/v1";
        assert_eq!(call_json(&platform, Method::GET, doc, Value::Null).await.0, 200);
        assert_eq!(as_alice(&local, Method::GET, doc, Value::Null).await.0, 404);
        for path in ["/openapi/v3", "/openapi/v2"] {
            let (_, doc) = as_alice(&local, Method::GET, path, Value::Null).await;
            assert!(!doc.to_string().contains("demo.tenon.io"));
        }
        assert_eq!(
            as_alice(&local, Method::GET, "/apis/demo.tenon.io/v1", Value::Null).await.0,
            404
        );
        let remove = json!({"spec":{"platformOnly":false}});
        assert_eq!(as_alice(&local, Method::PATCH, DEF, remove.clone()).await.0, 403);
        assert_eq!(call_json(&platform, Method::PATCH, DEF, remove).await.0, 422);
        let w = widget(&platform, "w", 1).await;
        for (method, path, body) in [
            (Method::GET, ITEM, Value::Null),
            (Method::GET, WIDGETS, Value::Null),
            (Method::POST, WIDGETS, widget_body("other", json!({}))),
            (Method::PATCH, ITEM, json!({"spec":{"n":2}})),
            (Method::PUT, ITEM, w.clone()),
            (Method::DELETE, ITEM, json!({})),
            (Method::DELETE, WIDGETS, json!({})),
            (Method::DELETE, DEF, json!({})),
        ] {
            assert_eq!(
                as_alice(&local, method.clone(), path, body).await.0,
                403,
                "{method} {path}"
            );
        }
        assert_eq!(
            watch_as(&local, alice(), &WIDGETS.replace("/v1/", "/v2/"), "watch=1").await.0,
            403
        );
        let mut index = item();
        index["index"] = json!("slot");
        index["values"] = json!([1]);
        let mut delete = item();
        delete["verb"] = json!("delete");
        let write = json!({"apiVersion":"tenon.io/v1","resource":"tenonnamespaces",
            "verb":"create","object":{"metadata":{"name":"other"}}});
        for body in [
            json!({"reads":[item()]}),
            json!({"reads":[index]}),
            json!({"reads":[item()],"writes":[write]}),
            json!({"writes":[delete]}),
        ] {
            assert_eq!(as_alice(&local, Method::POST, TXN, body).await.0, 403);
        }
        let reads = json!({"reads":[item(),index]});
        let (s, v) = call_json(&platform, Method::POST, TXN, reads).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["reads"][0]["object"], w);
        assert_eq!(v["reads"][1]["items"][0], w);
        let fleet = root.scoped(&ident().unwrap(), obj::ALL_TENANTS, true).unwrap();
        let (s, v) = call_json(&fleet, Method::GET, WIDGETS, Value::Null).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["items"][0]["object"], w);

        // A local type sharing the index name must not reveal private value revisions.
        let mut other = definition();
        other["spec"]["managed"] = json!(false);
        other["metadata"]["name"] = json!("others.demo.tenon.io");
        other["spec"]["names"]["plural"] = json!("others");
        assert_eq!(as_alice(&local, Method::POST, TRD, other).await.0, 201);
        index["resource"] = json!("others");
        let (s, v) = as_alice(&local, Method::POST, TXN, json!({"reads":[index]})).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["reads"][0]["resourceVersion"], "0");
    }

    #[tokio::test]
    async fn create_only_rejects_supplied_fields_and_preserves_controller_finalizers() {
        let (_root, platform, local) = tenant().await;
        let mut def = definition();
        def["spec"]["createOnly"] = json!(true);
        assert_eq!(call_json(&platform, Method::POST, TRD, def).await.0, 201);
        let mut create = item();
        create["verb"] = json!("create");
        for mut obj in [
            json!({"status":{"ready":true}}),
            json!({"status":null}),
            json!({"metadata":{"finalizers":["hold"]}}),
            json!({"metadata":{"finalizers":[]}}),
            json!({"metadata":{"ownerReferences":[{"apiVersion":"g/v1","kind":"A","name":"a","uid":"id"}]}}),
        ] {
            obj["metadata"]["name"] = json!("w");
            assert_eq!(as_alice(&local, Method::POST, WIDGETS, obj.clone()).await.0, 403);
            create["object"] = obj;
            assert_eq!(
                as_alice(&local, Method::POST, TXN, json!({"writes":[create]})).await.0,
                403
            );
        }
        let (s, w) = as_alice(&local, Method::POST, WIDGETS, widget_body("w", json!({}))).await;
        assert_eq!(s, 201, "{w}");
        assert_eq!(as_alice(&local, Method::DELETE, WIDGETS, json!({})).await.0, 403);
        assert_eq!(as_alice(&local, Method::GET, WIDGETS, Value::Null).await.1["items"][0], w);
        let (s, mut events) = watch_as(&local, alice(), WIDGETS, "watch=1").await;
        assert_eq!(s, 200);
        assert_eq!(next_event(&mut events).await.unwrap()["object"], w);
        let hold = json!({"metadata":{"finalizers":["hold"]},"status":{"ready":true}});
        let mut patch = item();
        patch["verb"] = json!("patch");
        patch["patch"] = hold;
        let tx = json!({"writes":[patch]});
        assert_eq!(as_alice(&local, Method::PUT, ITEM, w).await.0, 403);
        let body = br#"[{"op":"add","path":"/status","value":{"ready":true}}]"#;
        let ct = "application/json-patch+json";
        assert_eq!(call_as(&local, alice(), Method::PATCH, ITEM, ct, body, "").await.0, 403);
        assert_eq!(as_alice(&local, Method::POST, TXN, tx.clone()).await.0, 403);
        assert_eq!(call_json(&platform, Method::POST, TXN, tx).await.0, 200);
        assert_eq!(next_event(&mut events).await.unwrap()["object"]["status"]["ready"], true);
        let (s, deleting) = as_alice(&local, Method::DELETE, ITEM, json!({})).await;
        assert_eq!(s, 200, "{deleting}");
        assert!(deleting["metadata"]["deletionTimestamp"].is_string());
        let release = json!({"metadata":{"finalizers":[]}});
        assert_eq!(as_alice(&local, Method::PATCH, ITEM, release.clone()).await.0, 403);
        assert_eq!(as_alice(&local, Method::GET, ITEM, Value::Null).await.1, deleting);
        assert_eq!(call_json(&platform, Method::PATCH, ITEM, release).await.0, 200);
        assert_eq!(as_alice(&local, Method::GET, ITEM, Value::Null).await.0, 404);
    }

    #[tokio::test]
    async fn namespace_cleanup_waits_for_private_children_and_public_finalizers() {
        let (_root, platform, local) = tenant().await;
        let mut private = definition();
        private["metadata"]["name"] = json!("placements.demo.tenon.io");
        private["spec"]["names"]["plural"] = json!("placements");
        private["spec"]["platformOnly"] = json!(true);
        let mut public = definition();
        public["spec"]["createOnly"] = json!(true);
        for def in [private, public] {
            assert_eq!(call_json(&platform, Method::POST, TRD, def).await.0, 201);
        }
        let placements = WIDGETS.replace("widgets", "placements");
        let child = json!({"metadata":{"name":"w"}});
        assert_eq!(call_json(&platform, Method::POST, &placements, child).await.0, 201);
        let held = json!({"metadata":{"name":"w","finalizers":["hold"]}});
        assert_eq!(call_json(&platform, Method::POST, WIDGETS, held).await.0, 201);
        let (_, mut events) = watch_as(&local, alice(), WIDGETS, "watch=1").await;
        assert_eq!(next_event(&mut events).await.unwrap()["type"], "ADDED");
        let ns = format!("{NS}/demo");
        assert_eq!(as_alice(&local, Method::DELETE, &ns, json!({})).await.0, 200);
        let deleting = next_event(&mut events).await.unwrap();
        assert_eq!(deleting["type"], "MODIFIED");
        assert!(deleting["object"]["metadata"]["deletionTimestamp"].is_string());
        assert_eq!(deleting["object"]["metadata"]["finalizers"], json!(["hold"]));
        let placement = format!("{placements}/w");
        let (s, w) = call_json(&platform, Method::GET, &placement, Value::Null).await;
        assert_eq!(s, 200, "{w}");
        assert!(w["metadata"].get("deletionTimestamp").is_none());
        assert_eq!(call_json(&platform, Method::DELETE, &placement, json!({})).await.0, 200);
        let release = json!({"metadata":{"finalizers":[]}});
        assert_eq!(call_json(&platform, Method::PATCH, ITEM, release).await.0, 200);
        let mut rev = local.cache_rev.clone();
        let gone = rev.wait_for(|_| !local.cache().read().unwrap().namespaces.contains_key("demo"));
        tokio::time::timeout(Duration::from_secs(5), gone).await.unwrap().unwrap();
    }

    async fn remove_definition(platform: &Api) {
        assert_eq!(call_json(platform, Method::DELETE, DEF, json!({})).await.0, 200);
        let mut rev = platform.cache_rev.clone();
        let gone = rev.wait_for(|_| platform.lookup("demo.tenon.io", "v1", "widgets").is_none());
        tokio::time::timeout(Duration::from_secs(5), gone).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn replacing_a_definition_expires_only_its_watches_and_cursors() {
        let (root, platform, local) = tenant().await;
        assert_eq!(call_json(&platform, Method::POST, TRD, definition()).await.0, 201);
        let old = widget(&platform, "old", 1).await;
        let from = old["metadata"]["resourceVersion"].as_str().unwrap();
        let resume = format!("watch=1&resourceVersion={from}");
        let initial = "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
        let live_query = format!("{initial}&allowWatchBookmarks=true");
        let (_, mut live) = watch_as(&local, alice(), WIDGETS, &live_query).await;
        assert_eq!(next_event(&mut live).await.unwrap()["object"], old);
        assert_eq!(next_event(&mut live).await.unwrap()["type"], "BOOKMARK");

        // Neither a metadata edit nor another type's registration replaces widgets.
        let patch = json!({"metadata":{"labels":{"owner":"test"}}});
        assert_eq!(call_json(&platform, Method::PATCH, DEF, patch).await.0, 200);
        let mut other = definition();
        other["metadata"]["name"] = json!("others.demo.tenon.io");
        other["spec"]["names"]["plural"] = json!("others");
        assert_eq!(call_json(&platform, Method::POST, TRD, other).await.0, 201);
        let others = WIDGETS.replace("widgets", "others");
        let (_, mut unaffected) = watch_as(&local, alice(), &others, initial).await;
        let bookmark = next_event(&mut unaffected).await.unwrap();
        let other_rv = bookmark["object"]["metadata"]["resourceVersion"].as_str().unwrap();
        assert_eq!(watch_as(&local, alice(), WIDGETS, &resume).await.0, 200);
        remove_definition(&platform).await;
        let mut replacement = definition();
        replacement["spec"]["createOnly"] = json!(true);
        assert_eq!(call_json(&root, Method::POST, TRD, replacement.clone()).await.0, 201);
        assert_eq!(call_json(&platform, Method::POST, TRD, replacement).await.0, 201);
        let new = widget(&platform, "new", 2).await;
        // The old watch must not certify a revision that includes unseen additions.
        let rv =
            |o: &Value| o["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ev = next_event(&mut live).await.unwrap();
                match ev["type"].as_str() {
                    Some("BOOKMARK") => assert!(rv(&ev["object"]) < rv(&new)),
                    Some("DELETED") => assert_eq!(ev["object"]["metadata"]["name"], "old"),
                    Some("ERROR") if ev["object"]["code"] == 410 => break,
                    _ => panic!("{ev}"),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(watch_as(&local, alice(), WIDGETS, &resume).await.0, 410);
        let (_, mut fresh) = watch_as(&local, alice(), WIDGETS, initial).await;
        assert_eq!(next_event(&mut fresh).await.unwrap()["object"], new);
        assert_eq!(next_event(&mut fresh).await.unwrap()["type"], "BOOKMARK");

        let q = format!("watch=1&resourceVersion={other_rv}");
        let (status, mut replay) = watch_as(&local, alice(), &others, &q).await;
        assert_eq!(status, 200);
        let (status, o) =
            call_json(&platform, Method::POST, &others, widget_body("other", json!({}))).await;
        assert_eq!(status, 201, "{o}");
        for stream in [&mut unaffected, &mut replay] {
            assert_eq!(next_event(stream).await.unwrap()["object"], o);
        }
    }

    #[tokio::test]
    async fn tenant_watch_cannot_follow_or_replay_a_private_incarnation() {
        let (root, platform, local) = tenant().await;
        let mut def = definition();
        def["spec"]["managed"] = json!(false);
        let mut private = definition();
        private["spec"]["platformOnly"] = json!(true);
        assert_eq!(as_alice(&local, Method::POST, TRD, def.clone()).await.0, 201);
        let q = "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
        let (_, mut live) = watch_as(&local, alice(), WIDGETS, q).await;
        let first = next_event(&mut live).await.unwrap();
        assert_eq!(first["type"], "BOOKMARK");
        let from = first["object"]["metadata"]["resourceVersion"].as_str().unwrap();
        assert_eq!(call_json(&root, Method::POST, TRD, private.clone()).await.0, 201);
        // Delegation cannot turn a pre-existing untrusted schema into a placement API.
        assert_eq!(call_json(&platform, Method::GET, WIDGETS, Value::Null).await.0, 403);
        for path in ["/apis/demo.tenon.io", "/apis/demo.tenon.io/v2"] {
            assert_eq!(call_json(&platform, Method::GET, path, Value::Null).await.0, 404);
        }
        remove_definition(&platform).await;
        assert_eq!(call_json(&platform, Method::POST, TRD, private).await.0, 201);
        widget(&platform, "secret", 1).await;
        remove_definition(&platform).await;
        assert_eq!(as_alice(&local, Method::POST, TRD, def.clone()).await.0, 403);
        assert_eq!(call_json(&root, Method::DELETE, DEF, json!({})).await.0, 200);
        assert_eq!(as_alice(&local, Method::POST, TRD, def).await.0, 201);
        let resume = format!("watch=1&resourceVersion={from}");
        assert_eq!(watch_as(&local, alice(), WIDGETS, &resume).await.0, 410);
        let expired = next_event(&mut live).await.unwrap();
        assert_eq!(expired["object"]["code"], 410, "{expired}");
        widget(&platform, "visible", 2).await;
        let (_, mut fresh) = watch_as(&local, alice(), WIDGETS, q).await;
        let event = next_event(&mut fresh).await.unwrap();
        assert_eq!(event["object"]["metadata"]["name"], "visible", "{event}");
        assert_eq!(next_event(&mut fresh).await.unwrap()["type"], "BOOKMARK");
    }
}

#[tokio::test]
async fn named_get_checks_current_labels_and_grants_in_the_requested_tenant() {
    let api = api().await;
    let mut paths = Vec::new();
    for name in ["a", "b"] {
        let (s, t) = call_json(
            &api,
            Method::POST,
            "/apis/tenon.io/v1/tenontenants",
            json!({"metadata":{"name":name}}),
        )
        .await;
        assert_eq!(s, 201, "{t}");
        let uid = t["metadata"]["uid"].as_str().unwrap();
        let tenant = api.scoped(&ident().unwrap(), uid, true).unwrap();
        setup(&tenant).await;
        let body = widget_body("same", json!({"team":name}));
        let (s, obj) = call_json(&tenant, Method::POST, WIDGETS, body).await;
        assert_eq!(s, 201, "{obj}");
        paths.push(format!("/tenants/{uid}{WIDGETS}/same"));
    }
    let scopes = json!([{"apiGroups":["tenon.io"],"resources":["tenontenants"],"verbs":["use"]}]);
    grant(&api, "scopes", scopes, Value::Null).await;
    let rules = json!([
        {"apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["get"],
         "namespaces":["demo"],"resourceNames":["same"],"labelSelector":{"matchLabels":{"team":"a"}}}
    ]);
    grant(&api, "reader", rules, Value::Null).await;
    let get = async |i: usize| as_alice(&api, Method::GET, &paths[i], Value::Null).await.0;
    assert_eq!((get(0).await, get(1).await), (200, 403));
    let label = json!({"metadata":{"labels":{"team":"a"}}});
    assert_eq!(call_json(&api, Method::PATCH, &paths[1], label).await.0, 200);
    assert_eq!(get(1).await, 200);
    let binding = format!("{BINDINGS}/reader");
    assert_eq!(call_json(&api, Method::DELETE, &binding, Value::Null).await.0, 200);
    assert_eq!((get(0).await, get(1).await), (403, 403));
}

#[tokio::test]
async fn label_selector_rules() {
    let api = api().await;
    setup(&api).await;
    grant(&api, "r", json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"],
        "verbs": ["get", "list", "watch", "update", "patch"], "labelSelector": {"matchLabels": {"team": "a"}}}]),
        Value::Null).await;
    let (s, _) =
        call_json(&api, Method::POST, WIDGETS, widget_body("mine", json!({"team": "a"}))).await;
    assert_eq!(s, 201);
    let (s, _) =
        call_json(&api, Method::POST, WIDGETS, widget_body("theirs", json!({"team": "b"}))).await;
    assert_eq!(s, 201);
    assert_eq!(as_alice(&api, Method::GET, &format!("{WIDGETS}/mine"), Value::Null).await.0, 200);
    assert_eq!(as_alice(&api, Method::GET, &format!("{WIDGETS}/theirs"), Value::Null).await.0, 403);
    assert_eq!(as_alice(&api, Method::GET, &format!("{WIDGETS}/none"), Value::Null).await.0, 403);
    // Moving an object out of the selector is denied; staying inside is allowed.
    let mine = format!("{WIDGETS}/mine");
    let (s, v) =
        as_alice(&api, Method::PATCH, &mine, json!({"metadata": {"labels": {"team": "b"}}})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(as_alice(&api, Method::PATCH, &mine, json!({"spec": {"n": 5}})).await.0, 200);
    // Lists and watches must carry a selector implying the rule's.
    assert_eq!(as_alice(&api, Method::GET, WIDGETS, Value::Null).await.0, 403);
    let (s, l) =
        as_alice(&api, Method::GET, &format!("{WIDGETS}?labelSelector=team%3Da"), Value::Null)
            .await;
    assert_eq!(s, 200);
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    assert_eq!(watch_as(&api, alice(), WIDGETS, "watch=1").await.0, 403);
    assert_eq!(watch_as(&api, alice(), WIDGETS, "watch=1&labelSelector=team%3Da").await.0, 200);
}

#[tokio::test]
async fn protected_labels_need_label_rule() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"]}]);
    grant(&api, "r", rules.clone(), Value::Null).await;
    // Another role makes the key protected without granting it to alice.
    let (s, _) = call_json(
        &api,
        Method::POST,
        ROLES,
        json!({"metadata": {"name": "p"}, "rules": [],
        "labelRules": [{"labelKeys": ["tenon.io/*"], "verbs": ["set"]}]}),
    )
    .await;
    assert_eq!(s, 201);
    // The server's default shard label is not a protected label the creator set.
    let (s, v) = as_alice(&api, Method::POST, WIDGETS, widget_body("plain", json!({}))).await;
    assert_eq!(s, 201, "{v}");
    let body = widget_body("a", json!({"tenon.io/owner": "x"}));
    let (s, v) = as_alice(&api, Method::POST, WIDGETS, body.clone()).await;
    assert_eq!(s, 403, "{v}");
    grant(&api, "r2", rules, json!([{"labelKeys": ["tenon.io/owner"], "verbs": ["set"]}])).await;
    assert_eq!(as_alice(&api, Method::POST, WIDGETS, body).await.0, 201);
}

async fn schema_trd(api: &Api, schema: Value) -> (u16, Value) {
    call_json(
        api,
        Method::POST,
        TRD,
        json!({
            "metadata": {"name": "gadgets.demo.tenon.io"},
            "spec": {"group": "demo.tenon.io", "scope": "Namespaced",
                "names": {"plural": "gadgets", "kind": "Gadget"},
                "versions": [{"name": "v1", "served": true, "schema": {"openAPIV3Schema": schema}}]}
        }),
    )
    .await
}

#[tokio::test]
async fn trd_schema_one_of_applies_on_dry_run_and_stored_writes() {
    let api = api().await;
    assert_eq!(ns(&api, "demo").await, 201);
    let schema = json!({"required":["spec"], "properties":{"spec":{
        "required":["class"], "oneOf":[{"required":["image"]},{"required":["snapshot"]}],
        "properties":{"class":{"type":"string"}, "image":{"type":"string","minLength":1},
            "snapshot":{"type":"string","minLength":1}, "save":{"type":"string"}}
    }}});
    let (s, v) = schema_trd(&api, schema).await;
    assert_eq!(s, 201, "{v}");
    let gadgets = "/apis/demo.tenon.io/v1/namespaces/demo/gadgets";
    let create = |spec| json!({"metadata":{"name":"g"}, "spec":spec});
    for spec in [json!({"class":"x"}), json!({"class":"x","image":"a","snapshot":"b"})] {
        for query in ["", "?dryRun=All&fieldValidation=Strict"] {
            let (s, e) =
                call_json(&api, Method::POST, &format!("{gadgets}{query}"), create(spec.clone()))
                    .await;
            assert_eq!(s, 422, "{e}");
            assert_eq!(e["details"]["causes"][0]["field"], "spec");
            assert!(e["message"].as_str().unwrap().contains("exactly one of image, snapshot"));
        }
    }
    let fresh = create(json!({"class":"x", "image":"a", "save":"new"}));
    let (s, saved) = call_json(&api, Method::POST, gadgets, fresh).await;
    assert_eq!(s, 201, "{saved}");
    let path = &format!("{gadgets}/g");
    for patch in [json!({"image":null}), json!({"snapshot":"b"}), json!({"image":""})] {
        let (s, e) = call_json(&api, Method::PATCH, path, json!({"spec":patch})).await;
        assert_eq!(s, 422, "{e}");
    }
    assert_eq!(call_json(&api, Method::GET, path, Value::Null).await.1, saved);
    let switch = json!({"spec":{"image":null,"snapshot":"b"}});
    let (s, v) = call_json(&api, Method::PATCH, path, switch).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["spec"], json!({"class":"x","snapshot":"b","save":"new"}));
}

#[tokio::test]
async fn trd_schema_strict_writes_reject_unknown_fields_before_pruning() {
    let api = api().await;
    assert_eq!(ns(&api, "demo").await, 201);
    let schema = json!({"properties":{"spec":{"properties":{
        "save":{"type":"string"}, "selector":{"additionalProperties":{"type":"string"}},
        "options":{"type":"object","x-kubernetes-preserve-unknown-fields":true}
    }}}});
    let (s, v) = schema_trd(&api, schema).await;
    assert_eq!(s, 201, "{v}");
    let gadgets = "/apis/demo.tenon.io/v1/namespaces/demo/gadgets";
    let path = &format!("{gadgets}/g");
    let body = json!({"metadata":{"name":"g", "labels":{"app":"test"}},
        "spec":{"save":"new", "selector":{"example.io/key":"v"}, "options":{"free":true}}});
    let mut typo = body.clone();
    typo["spec"]["saev"] = json!("lost");
    let rejected = |(s, e): (u16, Value)| {
        assert_eq!(s, 400, "{e}");
        assert_eq!(e["reason"], "BadRequest");
        assert_eq!(e["message"], r#"strict decoding error: unknown field "spec.saev""#);
        assert_eq!(e["details"]["causes"][0]["field"], "spec.saev");
    };
    for dry in ["&dryRun=All", ""] {
        let url = &format!("{gadgets}?fieldManager=kubectl-create&fieldValidation=Strict{dry}");
        rejected(call_json(&api, Method::POST, url, typo.clone()).await);
    }
    let url = &format!("{gadgets}?fieldValidation=Strcit");
    let (s, e) = call_json(&api, Method::POST, url, body.clone()).await;
    assert_eq!(s, 400, "{e}");
    assert!(e["message"].as_str().unwrap().contains("fieldValidation"));
    assert_eq!(call_json(&api, Method::GET, path, Value::Null).await.0, 404);
    for mode in ["", "&fieldValidation=Ignore", "&fieldValidation=Warn"] {
        let url = &format!("{gadgets}?dryRun=All{mode}");
        let (s, v) = call_json(&api, Method::POST, url, typo.clone()).await;
        assert_eq!(s, 201, "{v}");
        assert_eq!(v["spec"], body["spec"]);
    }
    let url = &format!("{gadgets}?fieldValidation=Strict");
    let (s, saved) = call_json(&api, Method::POST, url, body.clone()).await;
    assert_eq!(s, 201, "{saved}");
    assert_eq!(saved["spec"], body["spec"]);
    let url = &format!("{path}?fieldValidation=Strict");
    typo["metadata"] = saved["metadata"].clone();
    rejected(call_json(&api, Method::PUT, url, typo).await);
    rejected(call_json(&api, Method::PATCH, url, json!({"spec":{"saev":"lost"}})).await);
    let (s, _, b) = call(
        &api,
        Method::PATCH,
        url,
        "application/json-patch+json",
        br#"[{"op":"add","path":"/spec/saev","value":"lost"}]"#,
        "",
    )
    .await;
    rejected((s, serde_json::from_slice(&b).unwrap()));
    assert_eq!(call_json(&api, Method::GET, path, Value::Null).await.1, saved);
}

#[tokio::test]
async fn trd_schema_validates_prunes_defaults() {
    let api = api().await;
    assert_eq!(ns(&api, "demo").await, 201);
    let (s, v) =
        schema_trd(&api, json!({"type": "object", "properties": {"spec": {"type": "bogus"}}}))
            .await;
    assert_eq!(s, 422, "{v}");
    let spec = json!({"type":"object", "required":["n"], "properties":{
        "n":{"type":"integer", "format":"int32", "minimum":0},
        "mode":{"type":"string", "enum":["fast", "slow"], "default":"fast"},
        "ports":{"type":"array", "x-kubernetes-list-type":"map", "x-kubernetes-list-map-keys":["name"],
            "items":{"type":"object", "required":["name"], "properties":{
                "name":{"type":"string", "pattern":"^[a-z]+$"},
                "target":{"x-kubernetes-int-or-string":true, "default":80},
                "note":{"type":"string", "nullable":true, "default":"public"}
            }}}
    }});
    let (s, v) = schema_trd(&api, json!({"type":"object", "properties":{"spec":spec}})).await;
    assert_eq!(s, 201, "{v}");
    let gadgets = "/apis/demo.tenon.io/v1/namespaces/demo/gadgets";
    let (s, v) = call_json(
        &api,
        Method::POST,
        gadgets,
        json!({"metadata": {"name": "bad"}, "spec": {"n": "x"}}),
    )
    .await;
    assert_eq!(s, 422, "{v}");
    assert_eq!(v["details"]["causes"][0]["field"], "spec.n");
    assert_eq!(v["details"]["causes"][0]["reason"], "FieldValueTypeInvalid");
    let (s, v) = call_json(
        &api,
        Method::POST,
        gadgets,
        json!({"metadata": {"name": "g"}, "spec": {"n": 1, "junk": true}, "extra": 1}),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    assert_eq!(v["spec"], json!({"n": 1, "mode": "fast"}));
    assert!(v.get("extra").is_none());
    let path = &format!("{gadgets}/g");
    let ports =
        json!([{"name":"web", "unknown":true}, {"name":"admin", "target":"http", "note":null}]);
    let (s, saved) = call_json(&api, Method::PATCH, path, json!({"spec":{"ports":ports}})).await;
    assert_eq!(s, 200, "{saved}");
    assert_eq!(
        saved["spec"]["ports"],
        json!([
            {"name":"web", "target":80, "note":"public"},
            {"name":"admin", "target":"http", "note":null}
        ])
    );
    // A rejected patch must leave both the normalized object and its version intact.
    for (patch, field) in [
        (json!({"n":null}), "spec.n"),
        (json!({"n":-1}), "spec.n"),
        (json!({"n":2147483648_i64}), "spec.n"),
        (json!({"mode":"other"}), "spec.mode"),
        (json!({"ports":[{"name":"A"}]}), "spec.ports[0].name"),
        (json!({"ports":[{"name":"web","target":true}]}), "spec.ports[0].target"),
        (json!({"ports":[{"name":"web"},{"name":"web"}]}), "spec.ports[1]"),
    ] {
        let (s, e) = call_json(&api, Method::PATCH, path, json!({"spec":patch})).await;
        assert_eq!(s, 422, "{patch}: {e}");
        let cause = &e["details"]["causes"][0];
        assert_eq!(cause["field"], field, "{e}");
        if patch.get("n") == Some(&Value::Null) {
            assert_eq!(cause["message"], "Required value");
        }
        assert_eq!(call_json(&api, Method::GET, path, Value::Null).await.1, saved);
    }
}

/// A selector-restricted watch whose first equality term is not the rule's must not name objects
/// outside the rule's selector (they used to arrive as DELETED stubs).
#[tokio::test]
async fn restricted_watch_does_not_leak_names_outside_selector() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"],
        "labelSelector": {"matchLabels": {"team": "a"}}}]);
    grant(&api, "r", rules, Value::Null).await;
    let (s, mut w) =
        watch_as(&api, alice(), WIDGETS, "watch=1&resourceVersion=0&labelSelector=x%3Dy,team%3Da")
            .await;
    assert_eq!(s, 200);
    let (s, _) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        widget_body("secret", json!({"x": "y", "team": "b"})),
    )
    .await;
    assert_eq!(s, 201);
    let (s, _) =
        call_json(&api, Method::POST, WIDGETS, widget_body("mine", json!({"x": "y", "team": "a"})))
            .await;
    assert_eq!(s, 201);
    let ev = next_non_bookmark(&mut w).await.unwrap();
    assert_eq!(ev["object"]["metadata"]["name"], "mine", "{ev}");
}

/// A restricted catch-up only names objects inside the rule: an object that left the watch's
/// selector but not the rule gets a DELETED stub with its labels; once an object that may have
/// been seen now lies outside the rule (or was never in it: indistinguishable), the resume ends
/// with 410 (the client relists) without naming it. A watch from 0 sends only current matches.
#[tokio::test]
async fn restricted_catch_up_does_not_leak_names() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"],
        "labelSelector": {"matchLabels": {"a": "1", "b": "2"}}}]);
    grant(&api, "r", rules, Value::Null).await;
    let mut objs = vec![];
    for (name, b) in [("mine", "2"), ("gone", "2"), ("secret", "9")] {
        let body = widget_body(name, json!({"a": "1", "b": b, "c": "3"}));
        let (s, v) = call_json(&api, Method::POST, WIDGETS, body).await;
        assert_eq!(s, 201, "{v}");
        objs.push(v);
    }
    let rv = objs[2]["metadata"]["resourceVersion"].clone();
    let rv = rv.as_str().unwrap();
    let path = |n: &str| format!("{WIDGETS}/{n}");
    let (mut mine, mut secret) = (objs[0].clone(), objs[2].clone());
    mine["metadata"]["labels"]["c"] = json!("4");
    let (s, _) = call_json(&api, Method::PUT, &path("mine"), mine).await;
    assert_eq!(s, 200);
    let (s, _) = call_json(&api, Method::DELETE, &path("gone"), Value::Null).await;
    assert_eq!(s, 200);
    // Outside the rule now: it may have been inside at the cursor.
    secret["metadata"]["labels"]["a"] = json!("2");
    let (s, _) = call_json(&api, Method::PUT, &path("secret"), secret).await;
    assert_eq!(s, 200);
    let q = format!("watch=1&resourceVersion={rv}&labelSelector=a%3D1,b%3D2,c%3D3");
    let (s, mut w) = watch_as(&api, alice(), WIDGETS, &q).await;
    assert_eq!(s, 200);
    let mut got = vec![];
    let ev = loop {
        let ev = next_non_bookmark(&mut w).await.unwrap();
        if ev["type"] != "DELETED" {
            break ev;
        }
        let md = &ev["object"]["metadata"];
        got.push((md["name"].clone(), md["labels"]["c"].clone()));
    };
    let want = [("mine", "4"), ("gone", "3")];
    assert_eq!(got, want.map(|(n, c)| (json!(n), json!(c))));
    assert_eq!((&ev["type"], &ev["object"]["code"]), (&json!("ERROR"), &json!(410)));
    let q = "watch=1&resourceVersion=0&labelSelector=a%3D1,b%3D2,c%3D3&allowWatchBookmarks=true";
    let (s, mut w) = watch_as(&api, alice(), WIDGETS, q).await;
    assert_eq!(s, 200);
    assert!(through_bookmark(&mut w, committed(&api).await).await.is_empty());
}

/// A single-pair rule's scan pair is the rule's selector: every stub names an object that was
/// inside the rule, so a restricted resume still works.
#[tokio::test]
async fn restricted_single_pair_resume() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"],
        "labelSelector": {"matchLabels": {"a": "1"}}}]);
    grant(&api, "r", rules, Value::Null).await;
    let body = widget_body("x", json!({"a": "1", "b": "2"}));
    let (s, mut o) = call_json(&api, Method::POST, WIDGETS, body).await;
    assert_eq!(s, 201, "{o}");
    let rv = o["metadata"]["resourceVersion"].as_str().unwrap().to_string();
    let body = widget_body("hidden", json!({"a": "2", "b": "2"}));
    assert_eq!(call_json(&api, Method::POST, WIDGETS, body).await.0, 201);
    o["metadata"]["labels"] = json!({"a": "1", "b": "9"});
    let path = format!("{WIDGETS}/x");
    assert_eq!(call_json(&api, Method::PUT, &path, o).await.0, 200);
    let q =
        format!("watch=1&resourceVersion={rv}&labelSelector=a%3D1,b%3D2&allowWatchBookmarks=true");
    let (s, mut w) = watch_as(&api, alice(), WIDGETS, &q).await;
    assert_eq!(s, 200);
    let events = through_bookmark(&mut w, committed(&api).await).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let ev = &events[0];
    assert_eq!((&ev["type"], &ev["object"]["metadata"]["name"]), (&json!("DELETED"), &json!("x")));
}

/// Resume after X left {a=1,b=2} via `b`, then a further write: the client must still learn X is
/// gone. `prev` is one version deep, so it cannot decide this. A restricted watcher (X is now
/// outside its rule) gets 410 instead and relists.
async fn leave_via_b_then(restricted: bool, then_delete: bool) {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"],
        "labelSelector": {"matchLabels": {"a": "1", "b": "2"}}}]);
    grant(&api, "r", rules, Value::Null).await;
    let body = widget_body("x", json!({"a": "1", "b": "2"}));
    let (s, mut o) = call_json(&api, Method::POST, WIDGETS, body).await;
    assert_eq!(s, 201, "{o}");
    let rv = o["metadata"]["resourceVersion"].as_str().unwrap().to_string();
    let path = format!("{WIDGETS}/x");
    o["metadata"]["labels"] = json!({"a": "1", "b": "9"});
    let (s, mut o) = call_json(&api, Method::PUT, &path, o).await;
    assert_eq!(s, 200, "{o}");
    if then_delete {
        assert_eq!(call_json(&api, Method::DELETE, &path, Value::Null).await.0, 200);
    } else {
        o["metadata"]["annotations"] = json!({"n": "2"});
        assert_eq!(call_json(&api, Method::PUT, &path, o).await.0, 200);
    }
    let q = format!("watch=1&resourceVersion={rv}&labelSelector=a%3D1,b%3D2");
    let who = if restricted { alice() } else { ident() };
    let (s, mut w) = watch_as(&api, who, WIDGETS, &q).await;
    assert_eq!(s, 200);
    let ev = next_non_bookmark(&mut w).await.expect("missed DELETED for x");
    if restricted {
        assert_eq!((&ev["type"], &ev["object"]["code"]), (&json!("ERROR"), &json!(410)));
        return;
    }
    assert_eq!(ev["type"], "DELETED", "{ev}");
    assert_eq!(ev["object"]["metadata"]["name"], "x", "{ev}");
    assert_eq!(ev["object"]["metadata"]["labels"]["b"], "9", "{ev}");
}

/// Resume after X was deleted and created again outside the rule of a restricted watcher that
/// saw it: it must not miss the deletion, and a stub would name an object it may not see, so
/// it gets 410 and relists.
#[tokio::test]
async fn resume_recreated_outside_rule() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"],
        "labelSelector": {"matchLabels": {"a": "1"}}}]);
    grant(&api, "r", rules, Value::Null).await;
    let body = |a: &str| widget_body("x", json!({"a": a}));
    let (s, o) = call_json(&api, Method::POST, WIDGETS, body("1")).await;
    assert_eq!(s, 201, "{o}");
    let rv = o["metadata"]["resourceVersion"].as_str().unwrap();
    let path = format!("{WIDGETS}/x");
    let (s, _) = call_json(&api, Method::DELETE, &path, Value::Null).await;
    assert_eq!(s, 200);
    let (s, o) = call_json(&api, Method::POST, WIDGETS, body("2")).await;
    assert_eq!(s, 201, "{o}");
    let q = format!("watch=1&resourceVersion={rv}&labelSelector=a%3D1");
    let (s, mut w) = watch_as(&api, alice(), WIDGETS, &q).await;
    assert_eq!(s, 200);
    let ev = next_non_bookmark(&mut w).await;
    let ev = ev.expect("missed the deletion");
    assert_eq!((&ev["type"], &ev["object"]["code"]), (&json!("ERROR"), &json!(410)));
}

/// The events of a resume as "TYPE name a b" (labels), through the current revision.
async fn resumed(api: &Api, q: &str) -> Vec<String> {
    let (s, mut w) = start_watch(api, &format!("{q}&allowWatchBookmarks=true")).await;
    assert_eq!(s, 200);
    let mut got = vec![];
    for ev in through_bookmark(&mut w, committed(api).await).await {
        let (md, s) =
            (&ev["object"]["metadata"], |v: &Value| v.as_str().unwrap_or("-").to_string());
        let l = &md["labels"];
        got.push([s(&ev["type"]), s(&md["name"]), s(&l["a"]), s(&l["b"])].join(" "));
    }
    got
}

/// A resume under a multi-equality selector replays the type's rows after the cursor: the
/// latest state of what matches (ADDED if created since), a DELETED stub with the last labels
/// for what left the selector or was deleted, nothing for objects not matching since.
#[tokio::test]
async fn resume_with_multi_equality_selector() {
    let api = api().await;
    setup(&api).await;
    let mut objs = vec![];
    for name in ["stay", "left-a", "left-b", "gone", "quiet"] {
        let body = widget_body(name, json!({"a": "1", "b": "2"}));
        let (s, v) = call_json(&api, Method::POST, WIDGETS, body).await;
        assert_eq!(s, 201, "{v}");
        objs.push(v);
    }
    let rv = objs[4]["metadata"]["resourceVersion"].clone();
    let rv = rv.as_str().unwrap();
    let path = |n: &str| format!("{WIDGETS}/{n}");
    let labels = [
        json!({"a": "1", "b": "2", "c": "3"}),
        json!({"a": "2", "b": "2"}),
        json!({"a": "1", "b": "9"}),
    ];
    for (mut o, labels) in objs.into_iter().zip(labels) {
        let name = o["metadata"]["name"].as_str().unwrap().to_string();
        o["metadata"]["labels"] = labels;
        assert_eq!(call_json(&api, Method::PUT, &path(&name), o).await.0, 200);
    }
    let (s, _) = call_json(&api, Method::DELETE, &path("gone"), Value::Null).await;
    assert_eq!(s, 200);
    for (name, b) in [("new", "2"), ("other", "9")] {
        let body = widget_body(name, json!({"a": "1", "b": b}));
        assert_eq!(call_json(&api, Method::POST, WIDGETS, body).await.0, 201);
    }
    let q = format!("watch=1&resourceVersion={rv}&labelSelector=a%3D1,b%3D2");
    // `other`, created since, never matched.
    let want = [
        "MODIFIED stay 1 2",
        "DELETED left-a 2 2",
        "DELETED left-b 1 9",
        "DELETED gone 1 2",
        "ADDED new 1 2",
    ];
    assert_eq!(resumed(&api, &q).await, want);
}

/// A single history seen through different shard selectors. A name recreated in a
/// different shard must disappear from the old view and appear in the new one.
#[tokio::test]
async fn resume_across_shards() {
    let api = api().await;
    setup(&api).await;
    let body = |name: &str, shard: &str| widget_body(name, json!({"tenon.io/shard":shard,"a":"1"}));
    let mut objects = vec![];
    for (name, shard) in
        [("stay", "1"), ("out", "2"), ("left", "1"), ("gone", "1"), ("away", "2"), ("moved", "1")]
    {
        let (s, v) = call_json(&api, Method::POST, WIDGETS, body(name, shard)).await;
        assert_eq!(s, 201, "{v}");
        objects.push(v);
    }
    let rv = objects.last().unwrap()["metadata"]["resourceVersion"].as_str().unwrap().to_owned();
    for (mut o, a) in objects.into_iter().zip(["1", "2", "2"]) {
        let path = format!("{WIDGETS}/{}", o["metadata"]["name"].as_str().unwrap());
        o["metadata"]["labels"]["a"] = json!(a);
        o["spec"]["n"] = json!(2);
        assert_eq!(call_json(&api, Method::PUT, &path, o).await.0, 200);
    }
    for name in ["gone", "away", "moved"] {
        assert_eq!(
            call_json(&api, Method::DELETE, &format!("{WIDGETS}/{name}"), Value::Null).await.0,
            200
        );
    }
    assert_eq!(call_json(&api, Method::POST, WIDGETS, body("moved", "2")).await.0, 201);
    let q = |sel: &str| format!("watch=1&resourceVersion={rv}&labelSelector={sel}");
    let first = ["MODIFIED stay 1 -", "DELETED left 2 -", "DELETED gone 1 -", "DELETED moved 1 -"];
    let some = "tenon.io/shard%20in%20%281%2C3%29";
    for sel in ["tenon.io/shard%3D1", some, "tenon.io/shard%21%3D2"] {
        assert_eq!(resumed(&api, &q(&format!("{sel},a%3D1"))).await, first);
    }
    assert_eq!(
        resumed(&api, &q("tenon.io/shard%3D2")).await,
        ["MODIFIED out 2 -", "DELETED away 1 -", "ADDED moved 1 -"]
    );
    assert!(resumed(&api, &q(&format!("tenon.io/shard%3D2,{some}"))).await.is_empty());
    assert!(resumed(&api, &q("%21tenon.io/shard")).await.is_empty());
    let initial = "watch=1&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&labelSelector=tenon.io/shard%3D1";
    assert_eq!(resumed(&api, initial).await, ["ADDED stay 1 -", "ADDED left 2 -"]);
}

/// A resume hears nothing of objects that matched neither at the cursor nor now: their labels
/// then are known while unchanged since, as is that an object did not exist then. One whose
/// labels changed since may have matched (`moved` did not), and one deleted and created again
/// since may have been seen: those are DELETED.
#[tokio::test]
async fn resume_skips_objects_that_never_matched() {
    let api = api().await;
    setup(&api).await;
    let body = |n: &str, a: &str| widget_body(n, json!({"a": a}));
    let post = |n: &'static str, a: &'static str| {
        let api = &api;
        async move {
            let (s, v) = call_json(api, Method::POST, WIDGETS, body(n, a)).await;
            assert_eq!(s, 201, "{v}");
            v
        }
    };
    let delete = |n: &'static str| {
        let api = &api;
        async move {
            let path = format!("{WIDGETS}/{n}");
            let (s, _) = call_json(api, Method::DELETE, &path, Value::Null).await;
            assert_eq!(s, 200);
        }
    };
    post("prior", "1").await;
    delete("prior").await;
    let mut objs = vec![];
    for (name, a) in [("out", "2"), ("moved", "2"), ("left", "1"), ("gone", "2")] {
        objs.push(post(name, a).await);
    }
    let rv = post("back", "1").await["metadata"]["resourceVersion"].clone();
    let rv = rv.as_str().unwrap();
    for (mut o, a) in objs.into_iter().zip(["2", "3", "2"]) {
        let name = o["metadata"]["name"].as_str().unwrap().to_string();
        o["metadata"]["labels"]["a"] = json!(a);
        o["spec"]["n"] = json!(2);
        let (s, v) = call_json(&api, Method::PUT, &format!("{WIDGETS}/{name}"), o).await;
        assert_eq!(s, 200, "{v}");
    }
    delete("gone").await;
    delete("back").await;
    for name in ["back", "prior", "new"] {
        post(name, "2").await;
    }
    let q = format!("watch=1&resourceVersion={rv}&labelSelector=a%3D1");
    let want = ["DELETED moved 3 -", "DELETED left 2 -", "DELETED back 2 -"];
    assert_eq!(resumed(&api, &q).await, want);
}

/// `Accept: ...;as=PartialObjectMetadata[List];g=meta.k8s.io;v=v1` (client-go's metadata client)
/// gets metadata only from GET, LIST and WATCH (catch-up, live, deletion and bookmark events).
#[tokio::test]
async fn partial_object_metadata() {
    let api = api().await;
    setup(&api).await;
    let w = widget(&api, "w1", 1).await;
    let meta = |o: &Value| json!({"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": o["metadata"]});
    let one = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json";
    let path = format!("{WIDGETS}/w1");
    let (s, _, b) = call(&api, Method::GET, &path, "", b"", one).await;
    assert_eq!(s, 200);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap(), meta(&w));
    let cb = "application/cbor;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
    let (s, ct, b) = call(&api, Method::GET, &path, "", b"", cb).await;
    assert_eq!((s, ct.as_str()), (200, "application/cbor"));
    assert_eq!(cbor::decode(&b).unwrap(), meta(&w));
    let list = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json";
    let (s, _, b) = call(&api, Method::GET, WIDGETS, "", b"", list).await;
    let l: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(s, 200, "{l}");
    assert_eq!(
        (&l["kind"], &l["apiVersion"]),
        (&json!("PartialObjectMetadataList"), &json!("meta.k8s.io/v1"))
    );
    assert_eq!(l["items"], json!([meta(&w)]));
    assert!(l["metadata"]["resourceVersion"].is_string(), "{l}");
    let uri: Uri =
        format!("http://localhost{WIDGETS}?watch=1&resourceVersion=0&allowWatchBookmarks=true")
            .parse()
            .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, one.parse().unwrap());
    let resp = handle(&api, ident(), Method::GET, uri, &headers, Bytes::new()).await;
    let mut body = resp.into_body();
    let ev = next_non_bookmark(&mut body).await.unwrap();
    assert_eq!((&ev["type"], &ev["object"]), (&json!("ADDED"), &meta(&w)));
    let mut w2 = w.clone();
    w2["spec"]["n"] = json!(2);
    let (s, w2) = call_json(&api, Method::PUT, &path, w2).await;
    assert_eq!(s, 200);
    let ev = next_non_bookmark(&mut body).await.unwrap();
    assert_eq!((&ev["type"], &ev["object"]), (&json!("MODIFIED"), &meta(&w2)));
    let (s, _) = call_json(&api, Method::DELETE, &path, Value::Null).await;
    assert_eq!(s, 200);
    let ev = next_non_bookmark(&mut body).await.unwrap();
    let rv = |o: &Value| o["metadata"]["resourceVersion"].as_str().unwrap().parse::<u64>();
    assert!(rv(&ev["object"]).unwrap() > rv(&w2).unwrap(), "{ev}");
    let mut gone = meta(&w2);
    gone["metadata"]["resourceVersion"] = ev["object"]["metadata"]["resourceVersion"].clone();
    assert_eq!((&ev["type"], &ev["object"]), (&json!("DELETED"), &gone));
    let bookmark = loop {
        let ev = next_event(&mut body).await.unwrap();
        if ev["type"] == "BOOKMARK" {
            break ev;
        }
    };
    assert_eq!(bookmark["object"]["kind"], "PartialObjectMetadata", "{bookmark}");
}

/// Stacked JSON patches must not build an object deeper than the store can decode.
#[tokio::test]
async fn stacked_patches_cannot_exceed_nesting_limit() {
    let api = api().await;
    setup(&api).await;
    widget(&api, "w", 1).await;
    let path = format!("{WIDGETS}/w");
    let mut ptr = "/spec/x".to_string();
    let mut last = 0;
    for _ in 0..4 {
        let mut v = json!(1);
        for _ in 0..100 {
            v = json!([v]);
        }
        let patch = json!([{"op": "add", "path": ptr, "value": v}]);
        let (s, _, _) = call(
            &api,
            Method::PATCH,
            &path,
            "application/json-patch+json",
            &serde_json::to_vec(&patch).unwrap(),
            "",
        )
        .await;
        last = s;
        if s != 200 {
            break;
        }
        ptr += &"/0".repeat(100);
    }
    assert_eq!(last, 422);
    let (s, _) = call_json(&api, Method::GET, &path, Value::Null).await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn deletecollection_pins_listed_objects() {
    let api = api().await;
    setup(&api).await;
    let mut old = widget(&api, "replaced", 1).await;
    widget(&api, "changed", 1).await;
    widget(&api, "unchanged", 1).await;
    // Pause the collection delete between selection and the per-object writes.
    let res = api.resolve("demo.tenon.io", "v1", "widgets").unwrap();
    let ctx = api.ctx(ident().unwrap(), &res, "v1");
    let q = super::query_map("labelSelector=app%3Dweb");
    let filter = super::Filter::parse("demo", None, &q, &[], &[]).unwrap();
    let (_, items) = super::list(&api, &res, &filter, &q, &mut Default::default()).await.unwrap();
    assert_eq!(items.len(), 3);
    let path = |name: &str| format!("{WIDGETS}/{name}");
    assert_eq!(call_json(&api, Method::DELETE, &path("replaced"), Value::Null).await.0, 200);
    let replacement = widget(&api, "replaced", 2).await;
    let patch = json!({"metadata":{"labels":{"app":"other"}}});
    let (s, changed) = call_json(&api, Method::PATCH, &path("changed"), patch).await;
    assert_eq!(s, 200, "{changed}");

    // Revisions can repeat after a restore. The old UID alone must fail even in a dry run.
    old["metadata"]["resourceVersion"] = replacement["metadata"]["resourceVersion"].clone();
    let stale = vec![obj::Obj::new(old)];
    let err = super::delete_collection(&api, &res, &ctx, stale, true).await.unwrap_err();
    assert_eq!(err.code, 409, "{err}");

    let err = super::delete_collection(&api, &res, &ctx, items, false).await.unwrap_err();
    assert_eq!(err.code, 409, "{err}");
    for (name, expected) in [("replaced", replacement), ("changed", changed)] {
        assert_eq!(call_json(&api, Method::GET, &path(name), Value::Null).await.1, expected);
    }
    // A conflict does not roll back successful deletes in the same batch.
    assert_eq!(call_json(&api, Method::GET, &path("unchanged"), Value::Null).await.0, 404);
}

/// Revoking bindings via deletecollection must take effect immediately.
#[tokio::test]
async fn deletecollection_of_bindings_revokes_access() {
    let api = api().await;
    setup(&api).await;
    let rules =
        json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["list"]}]);
    grant(&api, "r", rules, Value::Null).await;
    assert_eq!(as_alice(&api, Method::GET, WIDGETS, Value::Null).await.0, 200);
    let (s, _) = call_json(&api, Method::DELETE, BINDINGS, Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(as_alice(&api, Method::GET, WIDGETS, Value::Null).await.0, 403);
}

async fn check_additions(body: &mut RespBody, target: u64, n: usize) {
    let events = through_bookmark(body, target).await;
    assert_eq!(events.len(), n);
    for (i, ev) in events.iter().enumerate() {
        assert_eq!(ev["type"], "ADDED", "{ev}");
        assert_eq!(ev["object"]["metadata"]["name"], format!("w{i}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_watchers_catch_up_to_live_handoff() {
    let api = api().await;
    setup(&api).await;
    const N: usize = 300;
    // Vary the scan/live split by commit count, independent of writer speed.
    let mut watchers = Vec::new();
    for round in 0..40 {
        let q = "watch=1&resourceVersion=0&allowWatchBookmarks=true";
        let (s, body) = start_watch(&api, q).await;
        assert_eq!(s, 200);
        watchers.push(body);
        for i in round * N / 40..(round + 1) * N / 40 {
            widget(&api, &format!("w{i}"), i as u64).await;
        }
    }
    let target = committed(&api).await;
    for mut body in watchers {
        check_additions(&mut body, target, N).await;
    }
}

#[tokio::test]
async fn slow_watcher_overflowing_the_hub_rescans() {
    let api = api().await;
    setup(&api).await;
    let (status, mut body) = start_watch(&api, "watch=1&allowWatchBookmarks=true").await;
    assert_eq!(status, 200);
    assert!(through_bookmark(&mut body, committed(&api).await).await.is_empty());
    // Far more committed batches than the hub buffers, while the client reads nothing.
    const N: usize = 2500;
    for i in 0..N {
        widget(&api, &format!("w{i}"), i as u64).await;
    }
    check_additions(&mut body, committed(&api).await, N).await;
}

#[tokio::test]
async fn kube_parity_edges() {
    let api = api().await;
    setup(&api).await;
    // set-based label selectors
    widget(&api, "sel1", 1).await; // app=web
    let (s, v) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"sel2","labels":{"app":"api"}},"spec":{"n":1}}),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    let (s, l) = call_json(
        &api,
        Method::GET,
        &format!("{WIDGETS}?labelSelector=app%20in%20%28web%2Capi%29"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{l}");
    assert_eq!(l["items"].as_array().unwrap().len(), 2);
    let (s, l) = call_json(
        &api,
        Method::GET,
        &format!("{WIDGETS}?labelSelector=app%20notin%20%28web%29"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{l}");
    assert_eq!(l["items"].as_array().unwrap().len(), 1);

    // unsupported request media type
    let (s, _, _) = call(
        &api,
        Method::POST,
        WIDGETS,
        "text/plain",
        br#"{"metadata":{"name":"ct"},"spec":{"n":1}}"#,
        "",
    )
    .await;
    assert_eq!(s, 415);

    // body type must match the URL's resource
    let (s, v) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"apiVersion":"demo.tenon.io/v1","kind":"Gadget","metadata":{"name":"wk"}}),
    )
    .await;
    assert_eq!(s, 422);
    assert_eq!(v["details"]["causes"][0]["field"], "kind");
    let (s, _) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"apiVersion":"demo.tenon.io/v2","kind":"Widget","metadata":{"name":"wv"}}),
    )
    .await;
    assert_eq!(s, 400);

    // update requires resourceVersion; body name must match the URL (400 before OCC)
    let (s, v) = call_json(
        &api,
        Method::PUT,
        &format!("{WIDGETS}/sel1"),
        json!({"metadata":{"name":"sel1"},"spec":{"n":2}}),
    )
    .await;
    assert_eq!(s, 422);
    assert_eq!(v["details"]["causes"][0]["field"], "metadata.resourceVersion");
    let (s, _) = call_json(
        &api,
        Method::PUT,
        &format!("{WIDGETS}/sel1"),
        json!({"metadata":{"name":"other","resourceVersion":"1"},"spec":{"n":2}}),
    )
    .await;
    assert_eq!(s, 400);

    // dryRun evaluates but does not persist
    let (s, v) = call_json(
        &api,
        Method::POST,
        &format!("{WIDGETS}?dryRun=All"),
        json!({"metadata":{"name":"dry"},"spec":{"n":1}}),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    assert!(v["metadata"]["resourceVersion"].is_null());
    let (s, _, _) = call(&api, Method::GET, &format!("{WIDGETS}/dry"), "", &[], "").await;
    assert_eq!(s, 404);

    // plain delete returns a Status Success, not the object
    widget(&api, "del", 1).await;
    let (s, v) = call_json(&api, Method::DELETE, &format!("{WIDGETS}/del"), Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(v["kind"], "Status");
    assert_eq!(v["status"], "Success");

    // finalizer removal returns the written object (no finalizers, grace 0)
    let (s, v) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"fin","finalizers":["hold"]},"spec":{"n":1}}),
    )
    .await;
    assert_eq!(s, 201, "{v}");
    let (s, d) = call_json(&api, Method::DELETE, &format!("{WIDGETS}/fin"), Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(d["metadata"]["deletionGracePeriodSeconds"], 0);
    let (s, v) = call_json(
        &api,
        Method::PUT,
        &format!("{WIDGETS}/fin"),
        json!({
            "metadata":{"name":"fin","resourceVersion":d["metadata"]["resourceVersion"],
                        "finalizers":[]},
            "spec":{"n":1}
        }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["metadata"]["finalizers"].is_null(), "{v}");
    assert_eq!(v["metadata"]["deletionGracePeriodSeconds"], 0);

    // Selector syntax errors are 400 BadRequest (kube parity), not 422.
    for q in ["labelSelector=app%20in%20web", "fieldSelector=spec.size%3D1"] {
        let (s, v) = call_json(&api, Method::GET, &format!("{WIDGETS}?{q}"), Value::Null).await;
        assert_eq!(s, 400, "{q}: {v}");
    }
    // An empty field-selector value is valid and matches nothing.
    let (s, l) = call_json(
        &api,
        Method::GET,
        &format!("{WIDGETS}?fieldSelector=metadata.name%3D"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(l["items"].as_array().unwrap().len(), 0);

    // PATCH requires a patch media type.
    let (s, _, _) = call(
        &api,
        Method::PATCH,
        &format!("{WIDGETS}/sel1"),
        "application/json",
        br#"{"spec":{"n":3}}"#,
        "",
    )
    .await;
    assert_eq!(s, 415);

    // 404 Status details identify group/kind/name, as kube emits them.
    let (s, v) = call_json(&api, Method::GET, &format!("{WIDGETS}/nosuch"), Value::Null).await;
    assert_eq!(s, 404);
    assert_eq!(
        v["details"],
        json!({"name": "nosuch", "group": "demo.tenon.io", "kind": "widgets"})
    );

    // dryRun delete returns Status Success and keeps the object.
    widget(&api, "drydel", 1).await;
    let (s, v) =
        call_json(&api, Method::DELETE, &format!("{WIDGETS}/drydel?dryRun=All"), Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(v["kind"], "Status");
    assert_eq!(v["status"], "Success");
    let (s, _, _) = call(&api, Method::GET, &format!("{WIDGETS}/drydel"), "", &[], "").await;
    assert_eq!(s, 200, "dryRun delete must not persist");

    // dryRun deletecollection evaluates but does not remove anything.
    let (s, _) = call_json(
        &api,
        Method::POST,
        WIDGETS,
        json!({"metadata":{"name":"dcdry","labels":{"app":"dcdry"}},"spec":{"n":1}}),
    )
    .await;
    assert_eq!(s, 201);
    let (s, v) = call_json(
        &api,
        Method::DELETE,
        &format!("{WIDGETS}?labelSelector=app%3Ddcdry&dryRun=All"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let (s, l) =
        call_json(&api, Method::GET, &format!("{WIDGETS}?labelSelector=app%3Ddcdry"), Value::Null)
            .await;
    assert_eq!(s, 200);
    assert_eq!(l["items"].as_array().unwrap().len(), 1, "dryRun collection delete");
}

#[tokio::test]
async fn dry_run_rejects_values_other_than_all() {
    let api = api().await;
    setup(&api).await;
    let object = json!({"metadata":{"name":"dry"},"spec":{"n":1}});
    for q in ["dryRun=all", "dryRun=true", "dryRun=", "dryRun=All&dryRun=all"] {
        let (s, v) = call_json(&api, Method::POST, &format!("{WIDGETS}?{q}"), object.clone()).await;
        assert_eq!(s, 400, "{q}: {v}");
        assert_eq!(v["message"], "unsupported dry run value", "{q}");
    }
    let (s, _, _) = call(&api, Method::GET, &format!("{WIDGETS}/dry"), "", &[], "").await;
    assert_eq!(s, 404, "a rejected dryRun must not write");

    // The one supported value still evaluates the write without persisting it.
    let (s, v) = call_json(&api, Method::POST, &format!("{WIDGETS}?dryRun=All"), object).await;
    assert_eq!(s, 201, "{v}");
    let (s, _, _) = call(&api, Method::GET, &format!("{WIDGETS}/dry"), "", &[], "").await;
    assert_eq!(s, 404);
}

/// A watch from exactly the horizon is still servable; only older history is gone.
#[tokio::test]
async fn watch_from_the_horizon_is_served() {
    let api = api().await;
    setup(&api).await;
    widget(&api, "w1", 1).await;
    let rv = api.store.latest();
    api.store.set_horizon(rv).await;
    let (s, mut body) = start_watch(&api, &format!("watch=1&resourceVersion={rv}")).await;
    assert_eq!(s, 200, "rv == horizon");
    let ev = next_non_bookmark(&mut body).await.unwrap();
    assert_eq!(ev["type"], "ADDED", "{ev}");
}

/// JSON and CBOR watchers of the same batch each get their own encoding (the hub encodes once
/// per format; it must not hand a cached JSON frame to a CBOR watcher or vice versa).
#[tokio::test]
async fn json_and_cbor_watchers_do_not_mix_encodings() {
    let api = api().await;
    setup(&api).await;
    let (mut json, mut cbor) =
        (open_watch(&api, "application/json").await, open_watch(&api, "application/cbor").await);
    assert_eq!(widget(&api, "w2", 2).await["metadata"]["name"], "w2");
    let j = next_data(&mut json).await;
    let c = next_data(&mut cbor).await;
    assert_eq!(serde_json::from_slice::<Value>(&j).unwrap()["object"]["metadata"]["name"], "w2");
    assert_eq!(cbor::decode(&c).unwrap()["object"]["metadata"]["name"], "w2");
}

#[tokio::test]
async fn discovery_path_and_namespace_edges() {
    let api = api().await;
    setup(&api).await;
    // kubectl offers Accept: protobuf on /openapi/v2; serve a gnostic document.
    let proto = "application/com.github.proto-openapi.spec.v2.v1.0+protobuf";
    let (s, ct, b) = call(&api, Method::GET, "/openapi/v2", "", &[], proto).await;
    assert_eq!((s, ct.as_str()), (200, proto));
    assert!(b.starts_with(&[0x0a, 3, b'2', b'.', b'0']), "{b:?}");
    // A version the group does not serve is not found, not another version's resource list.
    assert_eq!(call(&api, Method::GET, "/apis/demo.tenon.io/v9", "", &[], "").await.0, 404);
    // An unknown group is not found (not another group's or version's resources).
    for path in ["/apis/nope.io", "/apis/nope.io/v1"] {
        assert_eq!(call(&api, Method::GET, path, "", &[], "").await.0, 404, "{path}");
    }
    // Core namespaces map only /api/v1/namespaces[/NAME].
    assert_eq!(ns(&api, "extra").await, 201);
    assert_eq!(call(&api, Method::GET, "/api/v1/namespaces/extra/x", "", &[], "").await.0, 404);
    // kube's path segment checks, and the namespace requirement for namespaced creates.
    for path in [&format!("{WIDGETS}/."), &format!("{WIDGETS}/a%25b")] {
        assert_eq!(call(&api, Method::GET, path, "", &[], "").await.0, 400, "{path}");
    }
    let (s, _) = call_json(
        &api,
        Method::POST,
        "/apis/demo.tenon.io/v1/widgets",
        json!({"metadata":{"name":"x"}}),
    )
    .await;
    assert_eq!(s, 400);
    // A create response (in either encoding) carries the stored resourceVersion.
    let body = json!({"apiVersion":"demo.tenon.io/v1","kind":"Widget",
        "metadata":{"name":"rv"},"spec":{"n":0}});
    let (s, _, b) = call(
        &api,
        Method::POST,
        WIDGETS,
        "application/json",
        &serde_json::to_vec(&body).unwrap(),
        "application/cbor",
    )
    .await;
    assert_eq!(s, 201);
    assert!(cbor::decode(&b).unwrap()["metadata"]["resourceVersion"].is_string(), "{b:?}");
}

#[tokio::test]
async fn resume_after_selector_exit() {
    for (restricted, deleted) in [(true, false), (true, true), (false, false)] {
        leave_via_b_then(restricted, deleted).await;
    }
}

mod transactions {
    use super::*;

    const TXN: &str = "/apis/tenon.io/v1/transactions";

    async fn txn(api: &Api, body: Value) -> (u16, Value) {
        call_json(api, Method::POST, TXN, body).await
    }

    /// `n` widget names whose keys live in one group, and one in another group.
    fn names(api: &Api, n: usize) -> (Vec<String>, String) {
        let st = api.store.state().unwrap();
        let g =
            |n: &str| crate::node::route(&st, &obj::data_key("demo.tenon.io/widgets", "demo", n));
        let all = || (0..).map(|i| format!("t{i}"));
        let group = g("t0");
        let same = all().filter(|n| g(n) == group).take(n).collect();
        (same, all().find(|n| g(n) != group).unwrap())
    }

    fn key(name: &str) -> Value {
        json!({"apiVersion": "demo.tenon.io/v1", "resource": "widgets", "namespace": "demo", "name": name})
    }

    fn read(name: &str, rv: &str) -> Value {
        let mut k = key(name);
        k["resourceVersion"] = json!(rv);
        k
    }

    fn create(name: &str, n: u64) -> Value {
        let mut k = key(name);
        k["verb"] = json!("create");
        k["object"] = json!({"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
        "metadata": {"name": name}, "spec": {"n": n}});
        k
    }

    fn patch(name: &str, n: u64) -> Value {
        let mut k = key(name);
        k["verb"] = json!("patch");
        k["patch"] = json!({"spec": {"n": n}});
        k
    }

    fn rv(v: &Value) -> &str {
        v["metadata"]["resourceVersion"].as_str().unwrap()
    }

    async fn get(api: &Api, name: &str) -> (u16, Value) {
        call_json(api, Method::GET, &format!("{WIDGETS}/{name}"), json!({})).await
    }

    #[tokio::test]
    async fn cancelled_transaction_holds_items_until_cleanup() {
        use std::task::{Context, Waker};

        let api = api().await;
        setup(&api).await;
        let (ns, other) = names(&api, 1);
        let mut occupied = api.server.budgets.items.charge("");
        occupied.add(8 * crate::api::MAX_TXN - 2).unwrap();
        let body = json!({"reads": [key(&other)], "writes": [create(&ns[0], 1)]});
        // On this current-thread runtime the first poll spawns the cross-group driver
        // but it cannot run until we yield. Disconnect in that window.
        let mut request = Box::pin(txn(&api, body));
        assert!(request.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        drop(request);
        assert_eq!(occupied.add(1).unwrap_err().code, 429);

        tokio::time::timeout(Duration::from_secs(5), async {
            while occupied.add(2).is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let lock =
            crate::node::machine::lock_key(&obj::data_key("demo.tenon.io/widgets", "demo", &other));
        assert!(api.store.get_rows(vec![lock]).await.unwrap()[0].is_none());
        assert_eq!(get(&api, &ns[0]).await.0, 200);
    }

    // The seed controls the requests, not the runtime. Keep the watch open across conflicting
    // writes, role changes and reincarnations of the same names. Only the server assigns RVs.
    #[test]
    fn api_history() {
        crate::sim::for_seeds(8, |seed| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(history(crate::repl::Rng(seed)));
        });
    }

    async fn history(mut rng: crate::repl::Rng) {
        use std::collections::BTreeMap;
        let api = api().await;
        setup(&api).await;
        let (mut keys, other) = names(&api, 3);
        keys.push(other);
        let mut live = BTreeMap::<&str, (u64, String)>::new();
        let mut identities = BTreeMap::new();
        let (_, list) = call_json(&api, Method::GET, WIDGETS, Value::Null).await;
        let mut cursor: u64 = rv(&list).parse().unwrap();
        let (s, mut watch) = start_watch(&api, &format!("watch=1&resourceVersion={cursor}")).await;
        assert_eq!(s, 200);
        for n in 1..=36 {
            if n == 1 || n == 25 {
                grant(
                    &api,
                    &format!("writer{n}"),
                    json!([{"apiGroups":["demo.tenon.io"],
                    "resources":["widgets"],"verbs":["*"],"namespaces":["demo"]}]),
                    Value::Null,
                )
                .await;
            } else if n == 17 {
                assert_eq!(
                    call_json(&api, Method::DELETE, &format!("{BINDINGS}/writer1"), Value::Null)
                        .await
                        .0,
                    200
                );
            }
            // Exercise both transaction paths even on a single-seed replay.
            let i = if n <= 2 { 0 } else { rng.below(4) as usize };
            let a = keys[i].as_str();
            let j = match n {
                1 => 1,
                2 => 3,
                _ => (i + 1 + rng.below(3) as usize) % 4,
            };
            let b = keys[j].as_str();
            let path = format!("{WIDGETS}/{a}");
            let mut events = vec![];
            let old = live.get(a);
            let stale = (3..36).contains(&n) && rng.chance(350);
            let version = old.map_or("0", |(_, v)| v.as_str());
            if n <= 2 || n == 36 || rng.chance(300) {
                let write = |k| if live.contains_key(k) { patch(k, n) } else { create(k, n) };
                let other_version = live.get(b).map_or("0", |(_, v)| v.as_str());
                let condition = if stale { "1" } else { other_version };
                let (s, mut v) = txn(&api, json!({"reads":[read(a,version),read(b,condition)], "writes":[write(a),write(b)]})).await;
                assert_eq!(s, if stale { 409 } else { 200 }, "step {n}: {v}");
                if s == 200 {
                    let rev = |idx: usize| rv(&v["writes"][idx]["object"]).parse::<u64>().unwrap();
                    if i != 3 && j != 3 {
                        assert_eq!(rev(1), rev(0) + 1);
                    }
                    for (j, k) in [a, b].into_iter().enumerate() {
                        events.push((k, Some(v["writes"][j]["object"].take())));
                    }
                    events.sort_by_key(|(_, o)| rv(o.as_ref().unwrap()).parse::<u64>().unwrap());
                } else {
                    assert_eq!(v["message"], "reads[1] changed");
                }
            } else {
                let mut obj = create(a, n)["object"].take();
                let (method, target, body, code) = match rng.below(5) {
                    0 => (Method::POST, WIDGETS, obj, if old.is_some() { 409 } else { 201 }),
                    _ if old.is_none() => (Method::POST, WIDGETS, obj, 201),
                    1 => (
                        Method::DELETE,
                        path.as_str(),
                        json!({"preconditions":{"resourceVersion":if stale {"1"} else {version}}}),
                        if stale { 409 } else { 200 },
                    ),
                    2 => (Method::PATCH, path.as_str(), patch(a, n)["patch"].take(), 200),
                    _ => {
                        obj["metadata"]["resourceVersion"] =
                            json!(if stale { "1" } else { version });
                        (Method::PUT, path.as_str(), obj, if stale { 409 } else { 200 })
                    }
                };
                let deleting = method == Method::DELETE;
                let (s, v) = as_alice(&api, method, target, body).await;
                assert_eq!(s, if (17..25).contains(&n) { 403 } else { code }, "step {n}: {v}");
                if s < 300 {
                    events.push((a, (!deleting).then_some(v)));
                }
            }
            for (k, result) in events {
                let e = next_non_bookmark(&mut watch).await.unwrap();
                let o = &e["object"];
                assert_eq!(o["metadata"]["name"], k);
                let rev = rv(o).parse().unwrap();
                assert!(rev > cursor);
                cursor = rev;
                if let Some(result) = result {
                    assert_eq!(result, *o);
                    assert_eq!(o["spec"]["n"], n);
                    let prior = live.insert(k, (n, rv(o).into()));
                    let uid = o["metadata"]["uid"].as_str().unwrap().to_owned();
                    if let Some(last) = identities.insert(k, uid.clone()) {
                        assert_eq!(last == uid, prior.is_some(), "UID lifecycle for {k}");
                    }
                    assert_eq!(e["type"], if prior.is_some() { "MODIFIED" } else { "ADDED" });
                } else {
                    assert_eq!(e["type"], "DELETED");
                    assert!(live.remove(k).is_some());
                }
            }
            let project = |o: &Value| (o["spec"]["n"].as_u64().unwrap(), rv(o).to_owned());
            let (s, v) = get(&api, a).await;
            assert_eq!(s, if live.contains_key(a) { 200 } else { 404 });
            assert_eq!((s == 200).then(|| project(&v)).as_ref(), live.get(a));
            if n % 4 == 0 || stale {
                let mut unseen = live.clone();
                let mut url = format!("{WIDGETS}?limit=1");
                loop {
                    let (s, page) = call_json(&api, Method::GET, &url, Value::Null).await;
                    assert_eq!(s, 200, "{page}");
                    let items = page["items"].as_array().unwrap();
                    assert_eq!(items.len(), usize::from(!unseen.is_empty()));
                    for o in items {
                        assert_eq!(
                            unseen.remove(o["metadata"]["name"].as_str().unwrap()),
                            Some(project(o))
                        );
                    }
                    let token = page["metadata"]["continue"].as_str().unwrap_or("");
                    assert_eq!(token.is_empty(), unseen.is_empty());
                    if token.is_empty() {
                        break;
                    }
                    url = format!("{WIDGETS}?limit=1&continue={token}");
                }
            }
        }
    }

    /// Reads alone: each object and its resourceVersion ("0" when absent), in one request.
    #[tokio::test]
    async fn reads_only_return_objects_and_versions() {
        let api = api().await;
        setup(&api).await;
        let (ns, other) = names(&api, 1);
        let a = widget(&api, &ns[0], 1).await;
        let reads = json!({"reads": [key(&ns[0]), key("missing"), key(&other)]});
        let (s, v) = txn(&api, reads).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["kind"], "TransactionResult");
        assert_eq!(v["reads"][0]["resourceVersion"], rv(&a));
        assert_eq!(v["reads"][0]["object"]["spec"]["n"], 1);
        assert_eq!(v["reads"][1], json!({"resourceVersion": "0"}));
        assert_eq!(v["reads"][2], json!({"resourceVersion": "0"}));
        let mut ix = key(&ns[0]);
        ix["index"] = json!("x");
        let (s, v) = txn(&api, json!({"reads": [key("a"), ix]})).await;
        assert_eq!((s, &v["message"]), (400, &json!("reads[1]: no index \"x\"")));
        let items: Vec<Value> = (0..1001).map(|_| key("a")).collect();
        assert_eq!(txn(&api, json!({"reads": items})).await.0, 413);
    }

    /// All or nothing: one failing write (here an existing object's create, a missing
    /// resourceVersion, a key written twice) fails the transaction, naming the write.
    #[tokio::test]
    async fn one_failing_write_writes_nothing() {
        let api = api().await;
        setup(&api).await;
        let (ns, _) = names(&api, 3);
        widget(&api, &ns[0], 1).await;
        let mut update = create(&ns[1], 2);
        update["verb"] = json!("update");
        for (writes, code, msg) in [
            (vec![create(&ns[1], 2), patch(&ns[2], 2), create(&ns[0], 2)], 404, "writes[1]: "),
            (vec![create(&ns[1], 2), create(&ns[0], 2)], 409, "writes[1]: "),
            (vec![update], 422, "writes[0]: metadata.resourceVersion"),
            (vec![create(&ns[1], 2), create(&ns[1], 3)], 400, "writes[1]: "),
        ] {
            let (s, v) = txn(&api, json!({ "writes": writes })).await;
            assert_eq!(s, code, "{v}");
            assert!(v["message"].as_str().unwrap().starts_with(msg), "{v}");
            assert_eq!(get(&api, &ns[1]).await.0, 404, "{v}");
        }
    }

    /// Each item is authorized as its own request: one denied write, or a read without `get`,
    /// fails the whole transaction.
    #[tokio::test]
    async fn denied_item_fails_the_transaction() {
        let api = api().await;
        setup(&api).await;
        let (ns, _) = names(&api, 2);
        widget(&api, &ns[0], 1).await;
        let rules = json!([{"apiGroups": ["demo.tenon.io"], "resources": ["widgets"],
        "verbs": ["create"], "namespaces": ["demo"]}]);
        let role = json!({"metadata": {"name": "c"}, "rules": rules});
        assert_eq!(call_json(&api, Method::POST, ROLES, role).await.0, 201);
        let b = json!({"metadata": {"name": "c"}, "roleRef": {"name": "c"},
        "subjects": [{"kind": "User", "name": "alice"}]});
        assert_eq!(call_json(&api, Method::POST, BINDINGS, b).await.0, 201);
        let alice = Some(Identity { user: "alice".into(), groups: vec![] });
        let mut delete = key(&ns[0]);
        delete["verb"] = json!("delete");
        let t = json!({"writes": [create(&ns[1], 1), delete]});
        let (s, v) = call_json_as(&api, alice.clone(), Method::POST, TXN, t).await;
        assert_eq!(s, 403, "{v}");
        assert!(v["message"].as_str().unwrap().starts_with("writes[1]: "), "{v}");
        let t = json!({"reads": [key(&ns[0])], "writes": [create(&ns[1], 1)]});
        let (s, v) = call_json_as(&api, alice.clone(), Method::POST, TXN, t).await;
        assert_eq!(s, 403, "{v}");
        assert!(v["message"].as_str().unwrap().starts_with("reads[0]: "), "{v}");
        assert_eq!(get(&api, &ns[1]).await.0, 404);
        let t = json!({"writes": [create(&ns[1], 1)]});
        let (s, v) = call_json_as(&api, alice, Method::POST, TXN, t).await;
        assert_eq!(s, 200, "{v}");
    }

    /// Items in several groups commit by two-phase commit: writes in two groups apply, each at its
    /// own revision; a condition in another group holds; a changed one, or a failing write in
    /// either group, writes nothing and leaves no lock behind.
    #[tokio::test]
    async fn cross_group_transactions() {
        let api = api().await;
        setup(&api).await;
        let (ns, other) = names(&api, 2);
        let t = json!({"reads": [key("x")], "writes": [create(&ns[0], 1), create(&other, 2)]});
        let (s, v) = txn(&api, t).await;
        assert_eq!(s, 200, "{v}");
        let (a, b) = (&v["writes"][0]["object"], &v["writes"][1]["object"]);
        assert_eq!((a["spec"]["n"].as_u64(), b["spec"]["n"].as_u64()), (Some(1), Some(2)));
        assert_ne!(rv(a), rv(b));
        assert_eq!(rv(&get(&api, &other).await.1), rv(b));
        // A condition in another group: holds, then changed.
        let t = json!({"reads": [read(&other, rv(b))], "writes": [patch(&ns[0], 3)]});
        let (s, v) = txn(&api, t.clone()).await;
        assert_eq!((s, &v["writes"][0]["object"]["spec"]["n"]), (200, &json!(3)), "{v}");
        let c = widget(&api, &ns[1], 1).await;
        let t2 = json!({"reads": [read(&ns[1], rv(&c)), read(&other, rv(b))], "writes": [patch(&ns[0], 4)]});
        assert_eq!(txn(&api, t2).await.0, 200);
        patch_now(&api, &other).await;
        let (s, v) = txn(&api, t).await;
        assert_eq!((s, v["message"].as_str()), (409, Some("reads[0] changed")), "{v}");
        // A failing write at the primary (the first write's group) or elsewhere.
        for (writes, msg) in [
            (vec![patch(&other, 5), create(&ns[0], 5)], "writes[1]: "),
            (vec![create(&ns[0], 5), patch(&other, 5)], "writes[0]: "),
            (vec![patch(&ns[0], 5), patch("missing", 5)], "writes[1]: "),
        ] {
            let (s, v) = txn(&api, json!({ "writes": writes })).await;
            assert!(s == 409 || s == 404, "{v}");
            assert!(v["message"].as_str().unwrap().starts_with(msg), "{v}");
        }
        assert_eq!(get(&api, &ns[0]).await.1["spec"]["n"], 4);
        assert_eq!(get(&api, &other).await.1["spec"]["n"], 9);
        // Nothing left locked: single writes apply at once.
        let t = std::time::Instant::now();
        patch_now(&api, &ns[0]).await;
        patch_now(&api, &other).await;
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    async fn patch_now(api: &Api, name: &str) {
        let uri = format!("{WIDGETS}/{name}");
        let (s, _, v) = call(
            api,
            Method::PATCH,
            &uri,
            "application/merge-patch+json",
            br#"{"spec":{"n":9}}"#,
            "",
        )
        .await;
        assert_eq!(s, 200, "{}", String::from_utf8_lossy(&v));
    }
}

mod indexes {
    use super::*;

    const HOSTS: &str = "/apis/idx.tenon.io/v1/namespaces/demo/hosts";
    const NICS: &str = "/apis/idx.tenon.io/v1/namespaces/demo/nics";
    const TXN: &str = "/apis/tenon.io/v1/transactions";
    const OWNER: &str = "idx.io/owner";

    fn trd(plural: &str, kind: &str, indexes: Value) -> Value {
        json!({
            "apiVersion": "tenon.io/v1", "kind": "TenonResourceDefinition",
            "metadata": {"name": format!("{plural}.idx.tenon.io")},
            "spec": {
                "group": "idx.tenon.io", "scope": "Namespaced",
                "names": {"plural": plural, "kind": kind},
                "versions": [{"name": "v1", "served": true, "storage": true}],
                "indexes": indexes,
            }
        })
    }

    /// Hosts (a unique `address`, a non-unique `owner` label, `zone` with the namespace) and Nics
    /// (a unique `address` too: the same index).
    async fn types(api: &Api) {
        assert_eq!(ns(api, "demo").await, 201);
        assert_eq!(ns(api, "other").await, 201);
        let mut hosts = trd(
            "hosts",
            "Host",
            json!([
                {"name": "address", "fields": ["spec.address"], "unique": true},
                {"name": "owner", "fields": [format!("metadata.labels['{OWNER}']")]},
                {"name": "zone", "fields": ["spec.zone", "metadata.namespace"]},
            ]),
        );
        hosts["spec"]["versions"][0]["schema"] = json!({"openAPIV3Schema": {
            "type": "object",
            "properties": {"spec": {"type": "object", "properties": {
                "address": {},
                "zone": {"type": "number"},
            }}}
        }});
        let nics =
            trd("nics", "Nic", json!([{"name": "address", "fields": ["spec.ip"], "unique": true}]));
        for t in [hosts, nics] {
            let (s, v) = call_json(api, Method::POST, TRD, t).await;
            assert_eq!(s, 201, "{v}");
        }
    }

    fn host_obj(name: &str, spec: Value, owner: &str) -> Value {
        json!({"apiVersion": "idx.tenon.io/v1", "kind": "Host",
        "metadata": {"name": name, "labels": {OWNER: owner}}, "spec": spec})
    }

    async fn host(api: &Api, ns: &str, name: &str, spec: Value, owner: &str) -> (u16, Value) {
        let path = format!("/apis/idx.tenon.io/v1/namespaces/{ns}/hosts");
        call_json(api, Method::POST, &path, host_obj(name, spec, owner)).await
    }

    async fn nic(api: &Api, name: &str, ip: &str) -> (u16, Value) {
        let o = json!({"apiVersion": "idx.tenon.io/v1", "kind": "Nic",
        "metadata": {"name": name}, "spec": {"ip": ip}});
        call_json(api, Method::POST, NICS, o).await
    }

    async fn merge(api: &Api, path: &str, patch: Value) -> (u16, Value) {
        call_json(api, Method::PATCH, path, patch).await
    }

    #[tokio::test]
    async fn immutable_fields_keep_the_address_reserved() {
        let api = api().await;
        types(&api).await;
        let trd = format!("{TRD}/nics.idx.tenon.io");
        let path = format!("{NICS}/a");
        let ip = "10.0.0.1";
        let node = "compute.tenon.io/node";
        let o = json!({"apiVersion":"idx.tenon.io/v1", "kind":"Nic",
            "metadata":{"name":"a", "labels":{(node):"n1"}},
            "spec":{"ip":ip, "prefixLength":24, "type":"tap"}});
        let (s, mut cur) = call_json(&api, Method::POST, NICS, o).await;
        assert_eq!(s, 201, "{cur}");
        // Roll out the policy to an existing type and object.
        for bad in [json!("spec.ip"), json!(["status.phase"]), json!(["metadata.labels"])] {
            assert_eq!(merge(&api, &trd, json!({"spec":{"immutableFields":bad}})).await.0, 422);
        }
        let policy = json!({"spec":{"immutableFields":["spec.ip", "spec.prefixLength",
            "spec.type", format!("metadata.labels['{node}']")]}});
        let (s, v) = merge(&api, &trd, policy).await;
        assert_eq!(s, 200, "{v}");
        cur["spec"]["ip"] = json!("10.0.0.2");
        let (s, v) = call_json(&api, Method::PUT, &path, cur).await;
        assert_eq!(s, 422, "{v}");
        assert_eq!(v["details"]["causes"][0]["field"], "spec.ip");
        for p in [
            json!({"spec":{"ip":"10.0.0.2"}, "status":{"phase":"Ready"}}),
            json!({"spec":{"prefixLength":23}}),
            json!({"spec":{"type":"veth"}}),
            json!({"spec":null}),
            json!({"metadata":{"labels":{(node):"n2"}}}),
            json!({"metadata":{"labels":{(node):null}}}),
        ] {
            let (s, v) = merge(&api, &path, p).await;
            assert_eq!(s, 422, "{v}");
        }
        let (s, _, _) = call(
            &api,
            Method::PATCH,
            &path,
            "application/json-patch+json",
            br#"[{"op":"remove","path":"/spec/ip"}]"#,
            "",
        )
        .await;
        assert_eq!(s, 422);
        let write = |p: Value| {
            json!({"verb":"patch", "apiVersion":"idx.tenon.io/v1",
            "resource":"nics", "namespace":"demo", "name":"a", "patch":p})
        };
        let txn = json!({"writes":[write(json!({"spec":{"ip":"10.0.0.2"}}))]});
        let (s, v) = call_json(&api, Method::POST, TXN, txn).await;
        assert_eq!(s, 422, "{v}");
        let status = json!({"status":{"phase":"Ready"}, "spec":{"ip":ip, "dns":["10.0.0.3"]}});
        let (s, v) = call_json(&api, Method::POST, TXN, json!({"writes":[write(status)]})).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["writes"][0]["object"]["status"]["phase"], "Ready");
        assert_eq!(nic(&api, "b", ip).await.0, 409);
        assert_eq!(nic(&api, "c", "10.0.0.2").await.0, 201);
        // Controller cleanup keeps the reservation until the last finalizer is removed.
        let hold = json!({"metadata":{"finalizers":["idx.tenon.io/cleanup"]}});
        assert_eq!(merge(&api, &path, hold).await.0, 200);
        assert_eq!(call_json(&api, Method::DELETE, &path, json!({})).await.0, 200);
        assert_eq!(nic(&api, "b", ip).await.0, 409);
        let release = json!({"metadata":{"finalizers":[]}});
        assert_eq!(merge(&api, &path, release).await.0, 200);
        assert_eq!(nic(&api, "b", ip).await.0, 201);
    }

    /// A unique index shared by two types: a value has one object of either type, and a write
    /// moving an object to a taken value fails 409 (whichever groups the values live in); a value
    /// is free again once its object leaves it. A value that cannot be indexed fails 422.
    #[tokio::test]
    async fn unique_index_across_types() {
        let api = api().await;
        types(&api).await;
        let ip = |i: usize| format!("10.0.0.{i}");
        for i in 0..20 {
            let (s, v) = host(&api, "demo", &format!("h{i}"), json!({"address": ip(i)}), "a").await;
            assert_eq!(s, 201, "{v}");
        }
        for i in 0..20 {
            let (s, v) = nic(&api, &format!("n{i}"), &ip(i)).await;
            assert_eq!(s, 409, "{v}");
            assert!(v["message"].as_str().unwrap().contains("unique index address"), "{v}");
        }
        let (s, v) = host(&api, "other", "h0", json!({"address": ip(0)}), "a").await;
        assert_eq!(s, 409, "{v}");
        assert_eq!(nic(&api, "n0", &ip(20)).await.0, 201);
        let (s, v) =
            merge(&api, &format!("{HOSTS}/h1"), json!({"spec": {"address": ip(20)}})).await;
        assert_eq!(s, 409, "{v}");
        let (s, v) =
            merge(&api, &format!("{HOSTS}/h1"), json!({"spec": {"address": ip(21)}})).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(nic(&api, "n1", &ip(1)).await.0, 201, "a value left is free");
        let (s, _) = call_json(&api, Method::DELETE, &format!("{NICS}/n0"), json!({})).await;
        assert_eq!(s, 200);
        assert_eq!(host(&api, "demo", "h20", json!({"address": ip(20)}), "a").await.0, 201);
        for bad in [json!({"address": {"v4": "x"}}), json!({"address": [1]})] {
            let (s, v) = host(&api, "demo", "bad", bad, "a").await;
            assert_eq!(s, 422, "{v}");
        }
        // No address: not indexed.
        for n in ["x1", "x2"] {
            assert_eq!(host(&api, "demo", n, json!({}), "a").await.0, 201);
        }
        // A transaction: one value for two objects, or a value taken.
        let create = |name: &str, addr: &str| {
            json!({"verb": "create", "apiVersion": "idx.tenon.io/v1", "resource": "hosts",
            "namespace": "demo", "object": host_obj(name, json!({"address": addr}), "b")})
        };
        let t = json!({"writes": [create("t1", "10.1.0.1"), create("t2", "10.1.0.1")]});
        let (s, v) = call_json(&api, Method::POST, TXN, t).await;
        assert_eq!(s, 409, "{v}");
        let t = json!({"writes": [create("t1", "10.1.0.1"), create("t2", &ip(2))]});
        assert_eq!(call_json(&api, Method::POST, TXN, t).await.0, 409);
        let t = json!({"writes": [create("t1", "10.1.0.1"), create("t2", "10.1.0.2")]});
        let (s, v) = call_json(&api, Method::POST, TXN, t).await;
        assert_eq!(s, 200, "{v}");
    }

    async fn list(api: &Api, path: &str, q: &str) -> (u16, Value) {
        call_json(api, Method::GET, &format!("{path}?{q}"), json!({})).await
    }

    fn names(v: &Value) -> Vec<String> {
        let items = v["items"].as_array().unwrap().iter();
        let mut n: Vec<String> =
            items.map(|o| o["metadata"]["name"].as_str().unwrap().to_string()).collect();
        n.sort();
        n
    }

    /// Re-creating an object whose new unique value another object already holds fails
    /// `AlreadyExists`, not the unique-index conflict a preplanned Prepare would name: the create's
    /// own evaluation decides before any value row is joined.
    #[tokio::test]
    async fn recreating_an_object_is_already_exists() {
        let api = api().await;
        types(&api).await;
        let (s, v) = host(&api, "demo", "h0", json!({"address": "10.2.0.0"}), "a").await;
        assert_eq!(s, 201, "{v}");
        // A value row in another group than h0's object, already held by h1.
        let st = api.store.state().expect("state");
        let g = crate::node::route(&st, &obj::data_key("idx.tenon.io/hosts", "demo", "h0"));
        let addr = (0..1000)
            .map(|i| format!("10.3.0.{i}"))
            .find(|a| {
                let vk =
                    obj::value_key("idx.tenon.io", "address", std::slice::from_ref(a)).unwrap();
                crate::node::route(&st, &vk) != g
            })
            .expect("a value row in another group");
        let (s, v) = host(&api, "demo", "h1", json!({"address": addr}), "a").await;
        assert_eq!(s, 201, "{v}");
        // h0 exists, and h1 holds the value: the create's own error wins.
        let (s, v) = host(&api, "demo", "h0", json!({"address": addr}), "a").await;
        assert_eq!(s, 409, "{v}");
        assert_eq!(v["reason"], "AlreadyExists", "{v}");
        assert!(v["message"].as_str().unwrap().contains("already exists"), "{v}");
    }

    /// Lists whose equality terms cover a declared index read its value's members (the continue
    /// token names a member row): by label, by declared fields (number or string), with the
    /// namespace; other terms still filter; pages hold `limit` objects; a membership change shows.
    #[tokio::test]
    async fn lists_through_an_index() {
        let api = api().await;
        types(&api).await;
        for i in 0..12 {
            let (owner, zone) = (["a", "b", "c"][i % 3], i % 2);
            let spec = json!({"zone": zone, "address": format!("10.0.0.{i}")});
            let ns = ["demo", "other"][i / 6];
            assert_eq!(host(&api, ns, &format!("h{i:02}"), spec, owner).await.0, 201);
        }
        let all = "/apis/idx.tenon.io/v1/hosts";
        let sel = |l: &str| format!("labelSelector={}", l.replace('/', "%2F").replace('=', "%3D"));
        let (s, v) = list(&api, all, &sel("idx.io/owner=a")).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(names(&v), ["h00", "h03", "h06", "h09"]);
        let (_, v) = list(&api, HOSTS, &sel("idx.io/owner=a")).await;
        assert_eq!(names(&v), ["h00", "h03"]);
        let (_, v) = list(&api, all, &format!("{}%2Cx%3Dy", sel("idx.io/owner=a"))).await;
        assert_eq!(names(&v), Vec::<String>::new(), "other terms filter");
        let (_, v) = list(&api, HOSTS, "fieldSelector=spec.zone%3D1").await;
        assert_eq!(names(&v), ["h01", "h03", "h05"]);
        let (_, v) = list(&api, all, "fieldSelector=spec.address%3D10.0.0.7").await;
        assert_eq!(names(&v), ["h07"]);
        let (s, _) = list(&api, all, "fieldSelector=spec.other%3D1").await;
        assert_eq!(s, 400, "not a declared field");
        // Pages of 2. A member cursor cannot be used with a different index value.
        let mut q = format!("{}&limit=2", sel("idx.io/owner=b"));
        let mut got = vec![];
        loop {
            let (s, v) = list(&api, all, &q).await;
            assert_eq!(s, 200, "{v}");
            got.extend(names(&v));
            let Some(t) = v["metadata"]["continue"].as_str() else {
                break;
            };
            assert_eq!(
                list(&api, all, &format!("{}&continue={t}", sel("idx.io/owner=c"))).await.0,
                400
            );
            q = format!("{}&limit=2&continue={t}", sel("idx.io/owner=b"));
        }
        assert_eq!(got, ["h01", "h04", "h07", "h10"]);
        let (s, v) =
            merge(&api, &format!("{HOSTS}/h01"), json!({"metadata": {"labels": {OWNER: "a"}}}))
                .await;
        assert_eq!(s, 200, "{v}");
        let (_, v) = list(&api, all, &sel("idx.io/owner=b")).await;
        assert_eq!(names(&v), ["h04", "h07", "h10"]);
        let (_, v) = list(&api, HOSTS, &sel("idx.io/owner=a")).await;
        assert_eq!(names(&v), ["h00", "h01", "h03"]);
        let (s, _) = call_json(&api, Method::DELETE, &format!("{HOSTS}/h00"), json!({})).await;
        assert_eq!(s, 200);
        let (_, v) = list(&api, HOSTS, &sel("idx.io/owner=a")).await;
        assert_eq!(names(&v), ["h01", "h03"]);
    }

    /// JSON numbers equal by value share an index value: a unique index rejects another spelling,
    /// and index lists and reads by any spelling find the same members.
    #[tokio::test]
    async fn numeric_index_values_are_canonical() {
        let api = api().await;
        types(&api).await;
        let (s, v) = host(&api, "demo", "h1", json!({"address": 1}), "a").await;
        assert_eq!(s, 201, "{v}");
        for a in [json!(1.0), json!(1e0)] {
            let (s, v) = host(&api, "demo", "h2", json!({"address": a}), "a").await;
            assert_eq!(s, 409, "{v}");
            assert!(v["message"].as_str().unwrap().contains("unique index address"), "{v}");
        }
        for (n, z) in [("z1", json!(1)), ("z2", json!(1.0)), ("z3", json!(1e0)), ("z4", json!(2))] {
            let spec = json!({"address": n, "zone": z});
            assert_eq!(host(&api, "demo", n, spec, "a").await.0, 201);
        }
        for q in ["1", "1.0", "1e0", "1.000"] {
            let (_, v) = list(&api, HOSTS, &format!("fieldSelector=spec.zone%3D{q}")).await;
            assert_eq!(names(&v), ["z1", "z2", "z3"], "{q}");
        }
        let read = |z: Value| {
            json!({"apiVersion": "idx.tenon.io/v1", "resource": "hosts",
            "namespace": "demo", "index": "zone", "values": [z, "demo"]})
        };
        for z in [json!(1), json!(1.0), json!(1e0)] {
            let (s, v) = call_json(&api, Method::POST, TXN, json!({"reads": [read(z)]})).await;
            assert_eq!(s, 200, "{v}");
            assert_eq!(names(&v["reads"][0]), ["z1", "z2", "z3"], "{v}");
        }
    }

    /// A string index field keeps a numeric-looking value exactly (a version "2.10"), while a
    /// schema-typed number field matches 1, 1.0 and 1e0, on the covering index path and when a
    /// data-row scan matches the objects.
    #[tokio::test]
    async fn selectors_follow_the_index_field_schema() {
        let api = api().await;
        assert_eq!(ns(&api, "demo").await, 201);
        let mut t = trd(
            "things",
            "Thing",
            json!([
                {"name": "version", "fields": ["spec.version"]},
                {"name": "n", "fields": ["spec.n"]},
            ]),
        );
        t["spec"]["versions"][0]["schema"] = json!({"openAPIV3Schema": {
            "type": "object",
            "properties": {"spec": {"type": "object", "properties": {
                "version": {"type": "string"},
                "n": {"type": "number"},
            }}}
        }});
        let (s, v) = call_json(&api, Method::POST, TRD, t).await;
        assert_eq!(s, 201, "{v}");
        let things = "/apis/idx.tenon.io/v1/namespaces/demo/things";
        let create = |name: &str, version: &str, n: Value| {
            let o = json!({"apiVersion": "idx.tenon.io/v1", "kind": "Thing",
            "metadata": {"name": name}, "spec": {"version": version, "n": n}});
            call_json(&api, Method::POST, things, o)
        };
        for (name, version, n) in [
            ("a", "2.10", json!(1)),
            ("b", "1.0", json!(1.0)),
            ("c", "2.10", json!(1e0)),
            ("d", "2.10", json!(2)),
        ] {
            assert_eq!(create(name, version, n).await.0, 201);
        }
        for (q, want) in [
            ("spec.version=2.10", vec!["a", "c", "d"]),
            ("spec.version=1.0", vec!["b"]),
            ("spec.version=2.1", vec![]),
            ("spec.n=1", vec!["a", "b", "c"]),
            ("spec.n=1.0", vec!["a", "b", "c"]),
            ("spec.n=1e0", vec!["a", "b", "c"]),
            ("spec.n=2", vec!["d"]),
        ] {
            let q = q.replace('=', "%3D");
            let (_, v) = list(&api, things, &format!("fieldSelector={q}")).await;
            assert_eq!(names(&v), want, "{q}");
        }
        // Non-equality terms scan data rows and match the objects directly.
        for (q, want) in [("spec.version!=2.10", vec!["b"]), ("spec.n!=1.0", vec!["d"])] {
            let q = q.replace('!', "%21").replace('=', "%3D");
            let (_, v) = list(&api, things, &format!("fieldSelector={q}")).await;
            assert_eq!(names(&v), want, "{q}");
        }
    }

    fn ix_read(values: Value) -> Value {
        json!({"apiVersion": "idx.tenon.io/v1", "resource": "hosts", "index": "owner",
        "values": values})
    }

    /// Transaction index reads: alone, the value's version and its members (paged; a later page
    /// fails 409 once the value changed); with writes, conditions: the value unchanged since its
    /// version (none: no members), also when the transaction changes it itself. Reading needs `list`.
    #[tokio::test]
    async fn transaction_index_reads() {
        let api = api().await;
        types(&api).await;
        for i in 0..5 {
            let spec = json!({"address": format!("10.0.0.{i}")});
            assert_eq!(host(&api, "demo", &format!("h{i}"), spec, "a").await.0, 201);
        }
        let txn = |b: Value| call_json(&api, Method::POST, TXN, b);
        let (s, v) = txn(json!({"reads": [ix_read(json!(["a"])), ix_read(json!(["z"]))]})).await;
        assert_eq!(s, 200, "{v}");
        let ver = v["reads"][0]["resourceVersion"].as_str().unwrap().to_string();
        assert_ne!(ver, "0");
        assert_eq!(names(&v["reads"][0]), ["h0", "h1", "h2", "h3", "h4"]);
        assert_eq!(v["reads"][1], json!({"resourceVersion": "0", "items": []}));
        // Pages.
        let mut r = ix_read(json!(["a"]));
        r["limit"] = json!(2);
        let (_, v) = txn(json!({"reads": [r]})).await;
        assert_eq!(names(&v["reads"][0]), ["h0", "h1"]);
        let t = v["reads"][0]["continue"].as_str().unwrap().to_string();
        (r["continue"], r["resourceVersion"]) = (json!(t), json!(ver));
        let (s, v) = txn(json!({"reads": [r]})).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(names(&v["reads"][0]), ["h2", "h3"]);
        assert_eq!(v["reads"][0]["resourceVersion"], json!(ver));
        // Conditions.
        let create = |name: &str, owner: &str| {
            json!({"verb": "create", "apiVersion": "idx.tenon.io/v1", "resource": "hosts",
            "namespace": "demo", "object": host_obj(name, json!({}), owner)})
        };
        let mut cond = ix_read(json!(["a"]));
        cond["resourceVersion"] = json!(ver);
        let t = json!({"reads": [cond], "writes": [create("c1", "x")]});
        let (s, v) = txn(t).await;
        assert_eq!(s, 200, "{v}");
        // Read and joined by one transaction.
        let t = json!({"reads": [cond], "writes": [create("c2", "a")]});
        let (s, v) = txn(t).await;
        assert_eq!(s, 200, "{v}");
        let t = json!({"reads": [cond], "writes": [create("c3", "x")]});
        let (s, v) = txn(t).await;
        assert_eq!((s, v["message"].as_str()), (409, Some("reads[0] changed")), "{v}");
        let (s, v) = txn(json!({"reads": [r]})).await;
        assert_eq!(s, 409, "a later page of a changed value: {v}");
        let none =
            |n: &str, o: &str| json!({"reads": [ix_read(json!([o]))], "writes": [create(n, o)]});
        assert_eq!(txn(none("y1", "y")).await.0, 200, "an empty value");
        let (s, v) = txn(none("y2", "y")).await;
        assert_eq!((s, v["message"].as_str()), (409, Some("reads[0] changed")), "{v}");
        let (s, v) = txn(json!({"reads": [ix_read(json!(["a", "b"]))]})).await;
        assert_eq!(s, 400, "{v}");
        let mut bad = ix_read(json!(["a"]));
        bad["index"] = json!("nope");
        assert_eq!(txn(json!({"reads": [bad]})).await.0, 400);
        // `get` alone does not read an index.
        let rules =
            json!([{"apiGroups": ["idx.tenon.io"], "resources": ["hosts"], "verbs": ["get"]}]);
        let role = json!({"metadata": {"name": "g"}, "rules": rules});
        assert_eq!(call_json(&api, Method::POST, ROLES, role).await.0, 201);
        let b = json!({"metadata": {"name": "g"}, "roleRef": {"name": "g"},
        "subjects": [{"kind": "User", "name": "alice"}]});
        assert_eq!(call_json(&api, Method::POST, BINDINGS, b).await.0, 201);
        let alice = Some(Identity { user: "alice".into(), groups: vec![] });
        let body = json!({"reads": [ix_read(json!(["a"]))]});
        let (s, v) = call_json_as(&api, alice, Method::POST, TXN, body).await;
        assert_eq!(s, 403, "{v}");
    }

    /// Index changes are planned before a write's first attempt: an indexed create, a patch moving
    /// its values, a standalone delete and a mixed cross-group transaction each commit without a
    /// replan, and the values and labels they leave are free again.
    #[tokio::test]
    async fn indexed_writes_need_no_replan() {
        let api = api().await;
        let before = api.store.replans();
        assert_eq!(before, 0, "a fresh store");
        types(&api).await;
        let (s, v) = host(&api, "demo", "gone", json!({"address": "10.9.0.1"}), "z").await;
        assert_eq!(s, 201, "{v}");
        assert_eq!(api.store.replans(), before, "the setup needs no replan");
        let sel = |l: &str| format!("labelSelector={}", l.replace('/', "%2F").replace('=', "%3D"));
        // A create: its new values need no record.
        let (s, v) = host(&api, "demo", "h0", json!({"address": "10.0.0.0"}), "a").await;
        assert_eq!(s, 201, "{v}");
        // A patch moving its unique address and its indexed owner label: it reads the old record.
        let p = json!({"spec": {"address": "10.0.0.1"}, "metadata": {"labels": {OWNER: "b"}}});
        let (s, v) = merge(&api, &format!("{HOSTS}/h0"), p).await;
        assert_eq!(s, 200, "{v}");
        // The unique value and the label it left are free again.
        let (s, v) = host(&api, "demo", "free0", json!({"address": "10.0.0.0"}), "a").await;
        assert_eq!(s, 201, "{v}");
        let (s, v) = list(&api, HOSTS, &sel("idx.io/owner=a")).await;
        assert_eq!((s, names(&v)), (200, vec!["free0".to_string()]), "{v}");
        // A standalone delete leaves its values free, with no replan.
        let (s, v) = host(&api, "demo", "solo", json!({"address": "10.0.0.9"}), "s").await;
        assert_eq!(s, 201, "{v}");
        let (s, v) = call_json(&api, Method::DELETE, &format!("{HOSTS}/solo"), json!({})).await;
        assert_eq!(s, 200, "{v}");
        let (s, v) = host(&api, "demo", "solo2", json!({"address": "10.0.0.9"}), "s").await;
        assert_eq!(s, 201, "{v}");
        // One transaction: creates in other groups, a patch and a delete of indexed objects.
        let item = |verb: &str, name: &str| {
            json!({"verb": verb, "apiVersion": "idx.tenon.io/v1", "resource": "hosts",
            "namespace": "demo", "name": name})
        };
        let mut c1 = item("create", "h1");
        c1["object"] = host_obj("h1", json!({"address": "10.0.0.2"}), "c");
        let mut c2 = item("create", "h2");
        c2["object"] = host_obj("h2", json!({"address": "10.0.0.3"}), "c");
        let mut patch = item("patch", "h0");
        patch["patch"] = json!({"spec": {"address": "10.0.0.4"}});
        let t = json!({"writes": [c1, c2, patch, item("delete", "gone")]});
        let (s, v) = call_json(&api, Method::POST, TXN, t).await;
        assert_eq!(s, 200, "{v}");
        // The indexes agree with the writes.
        let (s, v) = list(&api, HOSTS, &sel("idx.io/owner=b")).await;
        assert_eq!((s, names(&v)), (200, vec!["h0".to_string()]), "{v}");
        let (s, v) = list(&api, HOSTS, &sel("idx.io/owner=c")).await;
        assert_eq!((s, names(&v)), (200, vec!["h1".to_string(), "h2".to_string()]), "{v}");
        let (s, v) = list(&api, HOSTS, "fieldSelector=spec.address%3D10.0.0.4").await;
        assert_eq!((s, names(&v)), (200, vec!["h0".to_string()]), "{v}");
        let (s, v) = list(&api, HOSTS, &sel("idx.io/owner=z")).await;
        assert_eq!((s, names(&v)), (200, Vec::<String>::new()), "{v}");
        // The values the patch and the delete left are free again.
        let (s, v) = host(&api, "demo", "free1", json!({"address": "10.0.0.1"}), "f").await;
        assert_eq!(s, 201, "{v}");
        let (s, v) = host(&api, "demo", "free9", json!({"address": "10.9.0.1"}), "z").await;
        assert_eq!(s, 201, "{v}");
        assert_eq!(api.store.replans(), before);
    }

    /// Indexes are checked at a TRD's create and never change.
    #[tokio::test]
    async fn trd_indexes_are_immutable() {
        let api = api().await;
        types(&api).await;
        let path = format!("{TRD}/hosts.idx.tenon.io");
        let (_, cur) = call_json(&api, Method::GET, &path, json!({})).await;
        let mut t = cur.clone();
        t["spec"]["indexes"][0]["unique"] = json!(false);
        let (s, v) = call_json(&api, Method::PUT, &path, t).await;
        assert_eq!(s, 422, "{v}");
        let mut t = cur.clone();
        t["spec"]["names"]["singular"] = json!("host");
        let (s, v) = call_json(&api, Method::PUT, &path, t).await;
        assert_eq!(s, 200, "{v}");
        let bad = trd("bad", "Bad", json!([{"name": "Bad", "fields": ["spec.x"]}]));
        assert_eq!(call_json(&api, Method::POST, TRD, bad).await.0, 422);
    }
}

/// Follow the union of user and group grants through failed escalation and a conflicting create.
#[tokio::test]
async fn scoped_role_changes() {
    let api = api().await;
    setup(&api).await;
    let roles = json!([{"apiGroups":["tenon.io"],"resources":["tenonroles","tenonrolebindings"],"verbs":["create"]}]);
    grant_to(&api, "esc-perm", roles, Value::Null, json!({"kind":"User","name":"alice"})).await;
    let write = json!([{"apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["create","delete"],"namespaces":["demo"]}]);
    grant(&api, "dev-write", write, Value::Null).await;
    let escalation = json!({"metadata":{"name":"esc-test"},"rules":[{"apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["get","list","watch","create","delete"]}]});
    let (s, v) = as_alice(&api, Method::POST, ROLES, escalation).await;
    assert_eq!(s, 403, "{v}");
    assert!(v["message"].as_str().unwrap().contains("escalation"), "{v}");
    let missing = json!({"metadata":{"name":"esc-bind"},"roleRef":{"name":"ghost-role"},"subjects":[{"kind":"Group","name":"dev"}]});
    assert_eq!(as_alice(&api, Method::POST, BINDINGS, missing).await.0, 403);
    let read = json!([{"apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["get","list","watch"],"namespaces":["demo"],"labelSelector":{"matchLabels":{"team":"a","env":"p"}}}]);
    grant(&api, "sel-a", read, Value::Null).await;
    // A name outside the read selector is still taken when creating.
    let hidden = widget_body("a-w4", json!({"team":"a","env":"q"}));
    assert_eq!(call_json(&api, Method::POST, WIDGETS, hidden.clone()).await.0, 201);
    assert_eq!(as_alice(&api, Method::POST, WIDGETS, hidden).await.0, 409);
}

mod preconditions {
    use super::*;

    async fn watch_ns(api: &Api, ns: &str) -> u16 {
        let path = format!("/apis/demo.tenon.io/v1/namespaces/{ns}/widgets");
        let uri: Uri = format!("http://localhost{path}?watch=1").parse().unwrap();
        let resp = handle(api, ident(), Method::GET, uri, &HeaderMap::new(), Bytes::new()).await;
        resp.status().as_u16()
    }

    /// a watch namespace becomes a stream scope ("type/ns") that is joined with ',' into every
    /// merger Sub frame and matched per event (`stream::wants`). The path namespace is never
    /// validated, so one user (4096 watches) can make that list exceed `net::MAX_FRAME` (or cost
    /// O(MBs) per event per source). Expected: an invalid namespace (not a DNS label) is rejected.
    #[tokio::test]
    async fn watch_namespace_scope_is_bounded() {
        let api = api().await;
        setup(&api).await;
        let _ = widget(&api, "w", 1).await;
        let long = "a".repeat(60_000);
        assert_ne!(watch_ns(&api, &long).await, 200, "60 KB namespace accepted as a stream scope");
        // ',' is the scope-list separator: the scope injects extra scopes into the Sub.
        assert_ne!(
            watch_ns(&api, "x,tenon.io%2Ftenonroles").await,
            200,
            "namespace with ',' accepted as a stream scope"
        );
    }

    /// Guard (passes): selector-leave carries the new object only when the least restrictive rule
    /// that grants *this* request has no selector. Unrestricted rules in another namespace, or
    /// limited to other resourceNames, bound to the user and to a second group, must not count.
    #[tokio::test]
    async fn selector_leave_stub_with_multiple_bindings() {
        let api = api().await;
        setup(&api).await;
        let w = |extra: Value| {
            let mut r =
                json!({"apiGroups": ["demo.tenon.io"], "resources": ["widgets"], "verbs": ["*"]});
            r.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            r
        };
        let sel = json!({"labelSelector": {"matchLabels": {"team": "a"}}});
        grant_to(&api, "a", json!([w(sel)]), Value::Null, json!({"kind": "Group", "name": "dev"}))
            .await;
        grant_to(
            &api,
            "b",
            json!([w(json!({"namespaces": ["other"]}))]),
            Value::Null,
            json!({"kind": "User", "name": "alice"}),
        )
        .await;
        grant_to(
            &api,
            "c",
            json!([w(json!({"resourceNames": ["x"]}))]),
            Value::Null,
            json!({"kind": "Group", "name": "ops"}),
        )
        .await;
        let body = json!({"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
        "metadata": {"name": "mine", "labels": {"team": "a"}}, "spec": {"n": 1}});
        let (s, v) = call_json(&api, Method::POST, WIDGETS, body).await;
        assert_eq!(s, 201, "{v}");
        let alice =
            Some(Identity { user: "alice".into(), groups: vec!["dev".into(), "ops".into()] });
        let (s, mut rb) =
            watch_as(&api, alice, WIDGETS, "watch=1&resourceVersion=0&labelSelector=team%3Da")
                .await;
        assert_eq!(s, 200);
        assert_eq!(next_non_bookmark(&mut rb).await.unwrap()["type"], "ADDED");
        let mut o = v;
        o["metadata"]["labels"] = json!({"team": "b", "secret": "s"});
        o["spec"]["n"] = json!(42);
        let (s, _) = call_json(&api, Method::PUT, &format!("{WIDGETS}/mine"), o).await;
        assert_eq!(s, 200);
        let ev = next_non_bookmark(&mut rb).await.unwrap();
        assert_eq!(ev["type"], "DELETED");
        let labels = &ev["object"]["metadata"]["labels"];
        assert!(labels["team"] == "a" && labels.get("secret").is_none(), "{ev}");
        assert!(ev["object"].get("spec").is_none(), "{ev}");
    }

    /// a DELETE with a wrong uid or wrong resourceVersion precondition must 409 (Conflict),
    /// a merge-patch chain must fold without corruption, and a delete with the correct
    /// preconditions completes the deletion.
    #[tokio::test]
    async fn delete_preconditions_and_merge_patch_chain() {
        let store = Store::spawn(None, Duration::from_millis(10));
        let api = Api::new(store.clone(), Duration::from_millis(40)).await;
        setup(&api).await;
        let (s, v) = call_json(
            &api,
            Method::POST,
            WIDGETS,
            json!({"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
                "metadata": {"name": "g-t12"}, "spec": {"x": 1}}),
        )
        .await;
        assert_eq!(s, 201);
        let uid = v["metadata"]["uid"].as_str().unwrap();
        // Merge-patch chain: red, then blue.
        let (s, _) = call_json(
            &api,
            Method::PATCH,
            &format!("{WIDGETS}/g-t12"),
            json!({"spec": {"color": "red"}}),
        )
        .await;
        assert_eq!(s, 200);
        let (s, v3) = call_json(
            &api,
            Method::PATCH,
            &format!("{WIDGETS}/g-t12"),
            json!({"spec": {"color": "blue"}}),
        )
        .await;
        assert_eq!(s, 200);
        assert!(v3["metadata"]["resourceVersion"].is_string());
        let (s, v4) = call_json(&api, Method::GET, &format!("{WIDGETS}/g-t12"), json!({})).await;
        assert_eq!(s, 200);
        assert_eq!(v4["spec"]["color"], "blue");
        assert!(
            v4["metadata"]["generation"].as_u64().unwrap() >= 3,
            "merge-patches change spec: generation must be bumped"
        );
        // JSON-patch ops on the same object.
        let (s, _, _) = call(
            &api,
            Method::PATCH,
            &format!("{WIDGETS}/g-t12"),
            "application/json-patch+json",
            &serde_json::to_vec(&json!([
                {"op": "replace", "path": "/spec/color", "value": "green"}
            ]))
            .unwrap(),
            "",
        )
        .await;
        assert_eq!(s, 200);
        let (s, v5) = call_json(&api, Method::GET, &format!("{WIDGETS}/g-t12"), json!({})).await;
        assert_eq!(s, 200);
        assert_eq!(v5["spec"]["color"], "green");
        let rv = v5["metadata"]["resourceVersion"].as_str().unwrap().to_string();
        // DELETE preconditions: wrong uid / wrong resourceVersion -> 409 Conflict.
        let (s, e) = call_json(
            &api,
            Method::DELETE,
            &format!("{WIDGETS}/g-t12"),
            json!({"preconditions": {"uid": "00000000-0000-0000-0000-000000000000"}}),
        )
        .await;
        assert_eq!(s, 409, "wrong uid must 409");
        assert_eq!(e["reason"], "Conflict");
        let (s, e) = call_json(
            &api,
            Method::DELETE,
            &format!("{WIDGETS}/g-t12"),
            json!({"preconditions": {"resourceVersion": "999"}}),
        )
        .await;
        assert_eq!(s, 409, "wrong resourceVersion must 409");
        assert_eq!(e["reason"], "Conflict");
        // The valid delete (correct uid + resourceVersion) also cleans up g-t12.
        let (s, _) = call_json(
            &api,
            Method::DELETE,
            &format!("{WIDGETS}/g-t12"),
            json!({"preconditions": {"uid": uid, "resourceVersion": rv}}),
        )
        .await;
        assert_eq!(s, 200, "valid preconditions complete the delete");
        let (s, _) = call_json(&api, Method::GET, &format!("{WIDGETS}/g-t12"), json!({})).await;
        assert_eq!(s, 404, "deleted widget is gone");
        // After the horizon passes the entire patch chain, a GET must still be a clean 404.
        store.set_horizon(10_000).await;
        let (s, _) = call_json(&api, Method::GET, &format!("{WIDGETS}/g-t12"), json!({})).await;
        assert_eq!(s, 404, "read after advancing the horizon");
    }
}

#[tokio::test]
async fn watch_burst_is_per_user() {
    let api = api().await;
    setup(&api).await;
    let rules = json!([{"apiGroups":["demo.tenon.io"],"resources":["widgets"],"verbs":["get","list","watch"],"namespaces":["demo"]}]);
    grant(&api, "dev-read", rules, Value::Null).await;
    widget(&api, "w", 1).await;
    let mut held = vec![];
    for _ in 0..65 {
        let bob = Some(Identity { user: "bob".into(), groups: vec!["dev".into()] });
        let (s, w) = watch_as(&api, bob, WIDGETS, "watch=1").await;
        assert_eq!(s, 200);
        held.push(w);
    }
    assert_eq!(watch_as(&api, alice(), WIDGETS, "watch=1").await.0, 200);
}
