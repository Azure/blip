use super::*;
use crate::{Bytes, Client, Config, Connection, Meta, Object};
use serde_json::json;

fn client() -> Client {
    Client::new(&Config {
        fleet: true,
        servers: vec!["127.0.0.1:1".into()],
        connections: 1,
        ca: crate::tests::test_ca(),
        ..Default::default()
    })
    .unwrap()
}

fn subscribe(
    client: &Client,
    uid: &str,
    shard: u32,
    at: Option<Position>,
) -> (Subscription, mpsc::Receiver<Msg>) {
    let (tx, rx) = mpsc::channel(2);
    let sub = Subscriber {
        dest: (1, shard, 5),
        tx,
        uid: uid.into(),
    };
    let api = Api::new(client, "v1", "hosts");
    let handle = sub.follow(&Handle::current(), api, Default::default(), at, true, None);
    (handle, rx)
}

fn private(client: &Client, resync: Option<u64>) -> (Subscription, mpsc::Receiver<Msg>) {
    let (tx, rx) = mpsc::channel(2);
    let sub = Subscriber {
        dest: (1, 51, 5),
        tx,
        uid: Arc::default(),
    }
    .follow(
        &Handle::current(),
        Api::new(client, "v1", "hosts"),
        Default::default(),
        None,
        false,
        resync,
    );
    assert!(matches!(sub, Subscription::Private(_)));
    (sub, rx)
}

fn source(sub: &Subscription) -> Shared {
    let Subscription::Shared { routes, uid, id } = sub else {
        panic!("expected a shared subscription");
    };
    let state = routes.lock().unwrap();
    let (&id, stream) = state
        .streams
        .iter()
        .find(|(_, stream)| {
            stream
                .subscribers
                .get(uid)
                .is_some_and(|group| group.contains_key(id))
        })
        .unwrap();
    stream.task.abort(); // drive delivery directly without yielding to HTTP
    Shared {
        id,
        routes: routes.clone(),
    }
}

// Replace just the TLS byte stream. Watches and their reconnects share the
// normal HTTP/2 pool, and the test can keep multiple responses open.
async fn requests(
    client: &Client,
) -> mpsc::UnboundedReceiver<(hyper::http::request::Parts, h2::SendStream<Bytes>)> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    client.resolve().await.unwrap();
    let (authority, addr) = client.0.routes.read().unwrap().peers[0].clone();
    let (socket, peer) = tokio::io::duplex(8192);
    let (requests, incoming) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut conn = h2::server::handshake(peer).await.unwrap();
        while let Some(Ok((req, mut reply))) = conn.accept().await {
            let body = reply
                .send_response(hyper::Response::new(()), false)
                .unwrap();
            requests.send((req.into_parts().0, body)).unwrap();
        }
    });
    let (tx, task) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
            .await
            .unwrap();
    tokio::spawn(task);
    let slot = client.0.pool.slots.read().unwrap().all[0].clone();
    slot.conn.lock().await.1 = Some(Connection {
        authority,
        addr,
        tx,
        draining: Arc::default(),
    });

    incoming
}

fn frame(kind: &str, object: serde_json::Value) -> Bytes {
    Bytes::from(format!("{}\n", json!({"type":kind,"object":object})))
}

fn end(rv: &str) -> Bytes {
    frame(
        "BOOKMARK",
        json!({"metadata":{"resourceVersion":rv,
            "annotations":{"k8s.io/initial-events-end":"true"}}}),
    )
}

#[tokio::test(start_paused = true)]
async fn private_resync_delivers_unordered_rows_without_checkpoints_then_stops() {
    let client = client();
    let mut incoming = requests(&client).await;
    let (_sub, mut events) = private(&client, Some(22));
    tokio::time::timeout(Duration::from_secs(5), async {
        let (req, mut scan) = incoming.recv().await.unwrap();
        assert_eq!(req.headers["accept"], crate::META);
        for (kind, name, rv) in [
            ("ADDED", "a", "4"),
            ("BOOKMARK", "", "9"),
            ("ADDED", "b", "1"),
            ("MODIFIED", "b", "3"),
            ("DELETED", "a", "5"),
        ] {
            let row = frame(
                kind,
                json!({
                    "kind":"PartialObjectMetadata", "apiVersion":"meta.k8s.io/v1",
                    "metadata":{"name":name,"resourceVersion":rv,"labels":{"app":"test"}}
                }),
            );
            scan.send_data(row, false).unwrap();
        }
        scan.send_data(end("6"), false).unwrap();
        for (name, rv) in [("a", 4), ("b", 1), ("b", 3), ("a", 5)] {
            assert!(matches!(events.recv().await,
                Some(Msg::Event(1, 51, 5, Some((meta, None, Some(n))), None))
                    if meta.name == name && meta.labels["app"] == "test" && n == rv));
        }
        assert!(matches!(
            events.recv().await,
            Some(Msg::Event(_, _, _, None, None))
        ));
        assert!(matches!(events.recv().await, Some(Msg::Resynced(51, 22))));
        assert!(events.recv().await.is_none());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn discovery_replaces_the_projection_at_the_floor_after_a_bad_frame() {
    use crate::runtime::{Discovery, discover};
    let client = client().platform();
    let mut incoming = requests(&client).await;
    let api = Api::<Object>::new(&client, "v1", "members");
    let mut updates = discover(api, String::new(), |o| {
        (!o.metadata.uid.is_empty()).then_some(o.metadata.uid)
    });
    let change = |name, uid, rv| {
        frame(
            "MODIFIED",
            json!({"metadata":{
                "name":name, "uid":uid, "resourceVersion":rv
            }}),
        )
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_, mut stream) = incoming.recv().await.unwrap();
        stream.send_data(end("7"), false).unwrap();
        assert!(matches!(
            updates.recv().await,
            Some((7, Discovery::Replace(_)))
        ));
        stream.send_data(change("a", "x", "8"), false).unwrap();
        assert!(matches!(
            updates.recv().await,
            Some((8, Discovery::Change(_, Some(_))))
        ));
        stream.send_data(change("a", "x", "bad"), true).unwrap();
        let (req, mut stale) = incoming.recv().await.unwrap();
        assert!(req.uri.query().unwrap().contains("sendInitialEvents"));
        stale.send_data(end("7"), true).unwrap();
        let (req, mut scan) = incoming.recv().await.unwrap();
        assert!(req.uri.query().unwrap().contains("sendInitialEvents"));
        scan.send_data(change("a", "x", "5"), false).unwrap();
        scan.send_data(change("b", "y", "2"), false).unwrap();
        scan.send_data(change("a", "", "6"), false).unwrap();
        scan.send_data(end("8"), false).unwrap();
        assert!(matches!(updates.recv().await,
            Some((8, Discovery::Replace(m))) if m.len() == 1 && m["b"] == "y"));
        scan.send_data(change("b", "", "9"), false).unwrap();
        assert!(matches!(updates.recv().await,
            Some((9, Discovery::Change(name, None))) if name == "b"));
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn equal_bookmarks_converge_resumes_and_preserve_the_highest_relist_floor() {
    let client = client().platform();
    let mut incoming = requests(&client).await;
    let at = |rv| {
        Some(Position {
            rv,
            membership: None,
        })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_a, mut first) = subscribe(&client, "", 1, at(7));
        let (_, mut live) = incoming.recv().await.unwrap();
        let (_b, mut second) = subscribe(&client, "", 2, at(6));
        let (_, mut catchup) = incoming.recv().await.unwrap();
        let mark = |rv| frame("BOOKMARK", json!({"metadata":{"resourceVersion":rv}}));
        live.send_data(mark("7"), false).unwrap();
        assert!(matches!(first.recv().await, Some(Msg::Event(_, 1, _, None, p)) if p == at(7)));
        let delete = |rv| {
            frame(
                "DELETED",
                json!({"metadata":{"name":"a","resourceVersion":rv}}),
            )
        };
        catchup.send_data(delete("9"), false).unwrap();
        catchup.send_data(mark("9"), false).unwrap();
        assert!(matches!(second.recv().await, Some(Msg::Event(_, 2, _, Some(_), p)) if p == at(9)));
        assert!(matches!(second.recv().await, Some(Msg::Event(_, 2, _, None, p)) if p == at(9)));
        // The first worker still needs 8; the second deduplicates through 9.
        live.send_data(delete("8"), false).unwrap();
        for rx in [&mut first, &mut second] {
            assert!(matches!(rx.recv().await, Some(Msg::Event(_, _, _, Some(_), p)) if p == at(8)));
        }
        live.send_data(frame("ERROR", json!({"code":410})), true)
            .unwrap();
        for rv in ["8", "9"] {
            let (req, mut scan) = incoming.recv().await.unwrap();
            assert!(req.uri.query().unwrap().contains("sendInitialEvents"));
            for rx in [&mut first, &mut second] {
                assert!(matches!(rx.recv().await, Some(Msg::Relist(..))));
            }
            scan.send_data(end(rv), true).unwrap();
        }
        for mut rx in [first, second] {
            assert!(matches!(rx.recv().await, Some(Msg::Event(_, _, _, None, p)) if p == at(9)));
        }
    })
    .await
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn guest_rotation_resumes_discovery_and_shard_watches_without_a_failure() {
    use crate::runtime::{Discovery, discover};
    use std::time::SystemTime;

    let expiry = SystemTime::now() + Duration::from_secs(180);
    let (rotate, bearer) = tokio::sync::watch::channel((Arc::from("one"), expiry));
    let client = Client::via_vsock("peer.invalid", &crate::tests::test_ca(), 29798, bearer)
        .unwrap()
        .tenant("tenant");
    let mut incoming = requests(&client).await;
    let bookmark = end("7");
    let deleted = frame(
        "DELETED",
        json!({"metadata":{"name":"a","resourceVersion":"8"}}),
    );
    let revoked = frame(
        "ERROR",
        json!({"code":401,"reason":"Unauthorized","message":"Mortise assignment revoked"}),
    );
    tokio::time::timeout(Duration::from_secs(12), async {
        let (sub, mut events) = private(&client, None);
        let (req, mut scan) = incoming.recv().await.unwrap();
        assert_eq!(req.headers["authorization"], "Bearer one");
        assert!(req.uri.query().unwrap().contains("sendInitialEvents"));
        let api = Api::<Object>::new(&client, "v1", "keepalives");
        let mut changes = discover(api, "role=member".into(), |_| Some(()));
        let (req, mut members) = incoming.recv().await.unwrap();
        assert_eq!(req.headers["authorization"], "Bearer one");
        members.send_data(bookmark.clone(), false).unwrap();
        assert!(matches!(
            changes.recv().await,
            Some((7, Discovery::Replace(_)))
        ));

        rotate.send_replace((Arc::from("two"), expiry));
        let (req, mut resumed) = incoming.recv().await.unwrap();
        assert!(req.uri.path().ends_with("/keepalives"));
        assert!(req.uri.query().unwrap().ends_with("resourceVersion=7"));
        assert_eq!(req.headers["authorization"], "Bearer two");
        resumed.send_data(deleted.clone(), false).unwrap();
        assert!(matches!(
            changes.recv().await,
            Some((8, Discovery::Change(_, None)))
        ));

        // Don't interrupt an initial scan, even if the token rotated during it.
        scan.send_data(bookmark, false).unwrap();
        assert!(matches!(
            events.recv().await,
            Some(Msg::Event(_, 51, _, None, Some(Position { rv: 7, .. })))
        ));
        let (req, mut live) = incoming.recv().await.unwrap();
        assert!(req.uri.path().ends_with("/hosts"));
        assert!(req.uri.query().unwrap().ends_with("resourceVersion=7"));
        assert_eq!(req.headers["authorization"], "Bearer two");
        live.send_data(deleted, false).unwrap();
        assert!(matches!(
            events.recv().await,
            Some(Msg::Event(_, 51, _, Some((_, Some(false), _)), Some(p))) if p.rv == 8
        ));

        // A later renewal resumes from the delivered delete, not the bookmark.
        drop(changes);
        rotate.send_replace((Arc::from("three"), expiry));
        let (req, mut latest) = incoming.recv().await.unwrap();
        assert!(req.uri.path().ends_with("/hosts"));
        assert!(req.uri.query().unwrap().ends_with("resourceVersion=8"));
        assert_eq!(req.headers["authorization"], "Bearer three");
        latest.send_data(revoked, true).unwrap();
        assert!(matches!(events.recv().await,
            Some(Msg::Watch(_, 51, _, Some(e))) if e.contains("assignment revoked")));
        drop(sub);
        assert!(events.recv().await.is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn no_snapshot_or_partial_scan_can_replace_an_earlier_resume() {
    let client = client().platform();
    let (a, mut first) = subscribe(&client, "", 0, None);
    let out = source(&a);
    let (b, mut second) = subscribe(&client, "", 1, None);
    assert_eq!(out.id, source(&b).id);
    let meta = Arc::new(Meta::default());
    out.send(None, Some(Progress::Scanning), |(w, s, e)| {
        Msg::Event(w, s, e, Some((meta.clone(), Some(true), None)), None)
    })
    .await;
    assert!(matches!(
        first.try_recv(),
        Ok(Msg::Event(1, 0, 5, Some(_), None))
    ));
    assert!(matches!(
        second.try_recv(),
        Ok(Msg::Event(1, 1, 5, Some(_), None))
    ));
    assert_eq!(Arc::strong_count(&meta), 1);
    let (cold, _) = subscribe(&client, "", 2, None);
    assert_ne!(out.id, source(&cold).id);
    let at = Position {
        rv: 8,
        membership: None,
    };
    out.send(None, Some(Progress::Live(at)), |(w, s, e)| {
        Msg::Event(w, s, e, None, Some(at))
    })
    .await;
    let (current, current_rx) = subscribe(&client, "", 3, Some(at));
    assert_eq!(out.id, source(&current).id);
    let before = Position { rv: 6, ..at };
    let (late, mut events) = subscribe(&client, "", 4, Some(before));
    let catchup = source(&late);
    assert_ne!(out.id, catchup.id);
    catchup
        .send(None, Some(Progress::Live(at)), |(w, s, e)| {
            Msg::Event(w, s, e, Some((meta.clone(), Some(false), None)), Some(at))
        })
        .await;
    assert!(matches!(
        events.try_recv(),
        Ok(Msg::Event(1, 4, 5, Some((_, Some(false), _)), _))
    ));
    assert!(current_rx.is_empty());
    assert!(catchup.join(at));
    assert_eq!(out.id, source(&late).id);
    drop((a, b, cold, current, late));
    assert!(out.routes.lock().unwrap().streams.is_empty());
}

#[tokio::test]
async fn cell_routes_only_to_matching_uid_and_membership() {
    let client = client();
    let cell = client.cell(0);
    let at = Position {
        rv: 7,
        membership: Some(11),
    };
    let (a, mut events) = subscribe(&cell, "a", 0, Some(at));
    let out = source(&a);
    let (b, mut other) = subscribe(&cell, "b", 0, Some(at));
    assert_eq!(out.id, source(&b).id);
    let (old, _) = subscribe(
        &cell,
        "a",
        1,
        Some(Position {
            membership: Some(10),
            ..at
        }),
    );
    assert_ne!(out.id, source(&old).id);
    assert!(!out.join(at));
    for scope in [client.platform(), client.cell(1), client.tenant("a")] {
        let (different, _) = subscribe(&scope, "", 0, Some(at));
        assert!(!Arc::ptr_eq(&out.routes, &source(&different).routes));
    }
    out.send(Some("a"), None, |(w, s, e)| {
        Msg::Event(w, s, e, Some((Arc::default(), Some(false), None)), None)
    })
    .await;
    assert!(matches!(
        events.try_recv(),
        Ok(Msg::Event(_, _, _, Some(_), _))
    ));
    assert!(other.is_empty());
    out.send(None, Some(Progress::Scanning), |(w, s, e)| {
        Msg::Relist(w, s, e)
    })
    .await;
    assert!(matches!(events.try_recv(), Ok(Msg::Relist(..))));
    assert!(matches!(other.try_recv(), Ok(Msg::Relist(..))));
}
