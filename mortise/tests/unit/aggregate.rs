use super::*;
use tenon_client::Meta;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn resume_validates_the_header_and_repairs_both_kinds_of_expiry() {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Response;

    let (client, _, mut calls) = crate::peer::peer().await;
    let (send, mut rx) = mpsc::channel(32);
    let feed = Feed {
        watch: serde_json::from_str(r#"{"name":"jobs","apiVersion":"test/v1","resource":"jobs"}"#)
            .unwrap(),
        cell: 4,
        metadata_only: true,
        partition: Some(WatchPartition::new(1, 2, None).unwrap()),
        cursor: Cursor {
            rv: 7,
            membership: Some(1),
        },
    };
    let task = tokio::spawn(feed.watch(client, 3, send));
    let end = r#"{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9","annotations":{"k8s.io/initial-events-end":"true"}}}}"#;
    let deleted = r#"{"type":"DELETED","tenantUID":"a","object":{"metadata":{"name":"gone","resourceVersion":"9"}}}"#;
    let expired = r#"{"type":"ERROR","object":{"code":410,"reason":"Expired","message":"gone"}}"#;
    let mark = r#"{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9"}}}"#;
    let test = async {
        for (rv, membership, status, frames) in [
            ("7", 1, 200, vec![deleted, mark]),
            ("9", 2, 200, vec![deleted, mark]), // never consumed
            ("", 2, 200, vec![end, expired]),
            ("", 2, 200, vec![end]),
            ("9", 2, 410, vec![]),
            ("", 3, 200, vec![end]),
        ] {
            let (req, reply) = calls.recv().await.unwrap();
            assert_eq!(req.headers()["tenon-scope"], "cell/4");
            let query = req.uri().query().unwrap();
            assert!(query.contains("partition=1/2"));
            assert_eq!(query.contains("sendInitialEvents=true"), rv.is_empty());
            if !rv.is_empty() {
                assert!(query.contains(&format!("resourceVersion={rv}")));
            }
            reply
                .send(
                    Response::builder()
                        .status(status)
                        .header("tenon-membership", membership)
                        .body(Full::new(Bytes::from(frames.join("\n") + "\n")))
                        .unwrap(),
                )
                .unwrap();
        }
        let mut phases = Vec::new();
        while let Some((index, cursor, event)) = rx.recv().await {
            assert_eq!(index, 3);
            match event {
                Event::Disconnected => continue,
                Event::Reset => {
                    assert!(!cursor.resumable(true));
                    phases.push("reset");
                }
                Event::Resume => phases.push("resume"),
                Event::Change(t, _, true) if t == "a" && cursor.rv == 9 => phases.push("delete"),
                Event::Ready => {
                    phases.push("ready");
                    if cursor.membership == Some(3) {
                        break;
                    }
                }
                _ => panic!("unexpected event"),
            }
        }
        assert_eq!(
            phases,
            [
                "resume", "delete", "ready", "reset", "ready", "reset", "ready", "reset", "ready"
            ]
        );
    };
    timeout(Duration::from_secs(6), test).await.unwrap();
    drop(rx);
    task.await.unwrap();
}

fn bookmark(rv: &str, end: bool) -> Frame<Object> {
    let mut m = Meta {
        resource_version: rv.into(),
        ..Meta::default()
    };
    if end {
        m.annotations
            .insert("k8s.io/initial-events-end".into(), "true".into());
    }
    Frame::Bookmark(m)
}

#[test]
fn a_scan_preserves_the_floor_but_only_its_end_can_be_resumed() {
    let mut p = Progress {
        cursor: Cursor {
            rv: 6,
            membership: None,
        },
        scanning: true,
        ready: false,
        membership: Some(7),
    };
    let mut obj = Object::default();
    obj.metadata.name = "key".into();
    obj.metadata.resource_version = "2".into();
    let row = || Frame::Added(obj.clone());
    assert!(matches!(
        p.accept(Some("a".into()), row()),
        Ok(Some(Event::Change(_, _, false)))
    ));
    assert!(p.accept(None, bookmark("8", false)).unwrap().is_none());
    assert!(p.accept(None, bookmark("5", true)).is_err());
    assert!(!p.cursor.resumable(true));
    assert!(matches!(
        p.accept(None, bookmark("6", true)),
        Ok(Some(Event::Ready))
    ));
    assert_eq!(p.cursor.membership, Some(7));
    assert!(p.cursor.resumable(true));
    assert!(p.accept(Some("b".into()), row()).unwrap().is_none());
    p.ready = false;
    obj.metadata.resource_version = "9".into();
    assert!(
        matches!(p.accept(Some("a".into()), Frame::Deleted(obj.metadata.clone())),
        Ok(Some(Event::Change(uid, stub, true))) if uid == "a" && stub.metadata == obj.metadata)
    );
    assert!(!p.ready);
    assert_eq!(p.cursor.rv, 9);
    assert!(matches!(
        p.accept(None, bookmark("9", false)),
        Ok(Some(Event::Ready))
    ));
    assert!(p.accept(None, bookmark("9", false)).unwrap().is_none());
    assert!(p.accept(None, bookmark("8", false)).is_err());
    assert_eq!(p.cursor.rv, 9);
    assert!(matches!(
        p.accept(None, bookmark("10", false)),
        Ok(Some(Event::Bookmark))
    ));
    assert_eq!(p.cursor.rv, 10);
}

#[test]
fn a_checkpoint_without_membership_or_a_positive_revision_requires_a_scan() {
    for (rv, membership) in [(0, Some(7)), (9, None)] {
        let saved = serde_json::json!({"rv":rv,"membership":membership});
        let cursor: Cursor = serde_json::from_value(saved.clone()).unwrap();
        assert!(!cursor.resumable(true));
        assert_eq!(serde_json::to_value(cursor).unwrap(), saved);
    }
}
