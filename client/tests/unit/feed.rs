use super::*;
use crate::{Client, Config, Meta};

fn client() -> Client {
    Client::new(&Config {
        fleet: true,
        servers: vec!["localhost:1".into()],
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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn guest_rotation_resumes_discovery_and_shard_watches_without_a_failure() {
    use crate::runtime::{Discovery, discover};
    use crate::{Bytes, Connection};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use serde_json::json;
    use std::time::SystemTime;

    // Stand in for just the TLS byte stream through Blip. Keep both HTTP/2
    // responses open: neither EOF nor a server-side 401 should be needed.
    let expiry = SystemTime::now() + Duration::from_secs(180);
    let (rotate, bearer) = tokio::sync::watch::channel((Arc::from("one"), expiry));
    let client = Client::via_vsock("peer.invalid", &crate::tests::test_ca(), 29798, bearer)
        .unwrap()
        .tenant("tenant");
    client.resolve().await.unwrap();
    let (socket, peer) = tokio::io::duplex(8192);
    let (requests, mut incoming) = mpsc::unbounded_channel();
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
        authority: client.0.server_name.clone(),
        addr: ([0; 4], 0).into(),
        tx,
        draining: Arc::default(),
    });

    let frame = |kind, object| Bytes::from(format!("{}\n", json!({"type":kind,"object":object})));
    let bookmark = frame(
        "BOOKMARK",
        json!({"metadata":{"resourceVersion":"7",
            "annotations":{"k8s.io/initial-events-end":"true"}}}),
    );
    let deleted = frame(
        "DELETED",
        json!({"metadata":{"name":"a","resourceVersion":"8"}}),
    );
    let revoked = frame(
        "ERROR",
        json!({"code":401,"reason":"Unauthorized","message":"Mortise assignment revoked"}),
    );
    tokio::time::timeout(Duration::from_secs(12), async {
        let (tx, mut events) = mpsc::channel(2);
        let sub = Subscriber {
            dest: (1, 51, 5),
            tx,
            uid: Arc::default(),
        }
        .follow(
            &Handle::current(),
            Api::new(&client, "v1", "hosts"),
            Default::default(),
            None,
            false,
            None,
        );
        assert!(matches!(sub, Subscription::Private(_)));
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
