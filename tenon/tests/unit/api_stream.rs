use super::*;
use crate::api::requests::*;

#[test]
fn encoded_page_budget() {
    use tenon_client::stream::{Page, Record};

    let record = |position, byte| Record {
        position,
        timestamp: u64::MAX,
        headers: json!({"a":["\0", true, 1.5]}),
        payload: vec![byte; 400],
    };
    let mut page = Page {
        records: vec![record(u64::MAX - 1, 0), record(u64::MAX, 255)],
        next: u64::MAX,
        earliest: u64::MAX - 1,
        latest: u64::MAX,
        sealed: true,
    };
    for (cbor, limit) in [(true, 900), (false, 1280)] {
        let mut page = page.clone();
        let reserved = page_bytes(&mut page, cbor, limit).unwrap();
        assert_eq!((page.records.len(), page.next, page.latest), (1, u64::MAX - 1, u64::MAX));
        let response = json_response(StatusCode::OK, &page, cbor);
        assert!(response.body().size_hint().lower() <= reserved as u64 && reserved <= limit);
    }
    page.records.remove(0);
    let err = page_bytes(&mut page, false, 1280).unwrap_err();
    assert_eq!(err.code, 413);
    assert!(err.message.contains("application/cbor"));
    assert!(page_bytes(&mut page, true, 1280).is_ok());
}

#[tokio::test]
async fn stream_payload_retries_across_wire_encodings() {
    use tenon_client::stream::{Append, Record};
    let api = api().await;
    assert_eq!(ns(&api, "demo").await, 201);
    let logs = "/apis/tenon.io/v1/namespaces/demo/tenonstreams";
    let log = json!({"metadata":{"name":"log"},
        "spec":{"retention":{"maxBytes":4096,"whenFull":"Reject"}}});
    let (code, log) = call_json(&api, Method::POST, logs, log).await;
    assert_eq!(code, 201, "{log}");
    let path = format!("{logs}/log/records");
    let mut batch = Append {
        uid: log["metadata"]["uid"].as_str().unwrap().into(),
        producer: Some("writer".into()),
        sequence: Some(42),
        expected_tail: Some(0),
        records: [1, 23, 24, 255, 256]
            .map(|n| Record { payload: vec![255; n], ..Default::default() })
            .into(),
    };
    let mut wire = vec![];
    ciborium::into_writer(&batch, &mut wire).unwrap();
    // An extra map entry must not be silently dropped by the payload-only path.
    let mut malformed = wire.clone();
    malformed[0] += 1;
    malformed.extend_from_slice(b"\x63bad\x01");
    let cbor =
        async |bytes: &[u8]| call(&api, Method::POST, &path, "application/cbor", bytes, "").await;
    assert_eq!(cbor(&malformed).await.0, 400);
    let (code, _, body) = cbor(&wire).await;
    let receipt: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(code, 201);
    assert_eq!(receipt, json!({"first":1,"last":5}));
    let post = async |b: &Append| call_json(&api, Method::POST, &path, json!(b)).await;
    assert_eq!(post(&batch).await, (201, receipt));
    batch.expected_tail = Some(5);
    assert_eq!(post(&batch).await.0, 409);
    api.store.shutdown().await;
}

#[tokio::test]
async fn stream_metadata_and_read_limits() {
    let api = api().await;
    assert_eq!(ns(&api, "demo").await, 201);
    let path = "/apis/tenon.io/v1/namespaces/demo/tenonstreams";
    let mut stream =
        json!({"metadata":{"name":"log","finalizers":["hold"]},"spec":{"sealed":true}});
    for retention in [
        Value::Null,
        json!({"maxBytes":0,"whenFull":"Reject"}),
        json!({"maxBytes":1024}),
        json!({"maxBytes":1024,"whenFull":"Reject","maxAge":"18446744073709551615d"}),
    ] {
        stream["spec"]["retention"] = retention;
        assert_eq!(call_json(&api, Method::POST, path, stream.clone()).await.0, 422);
    }
    stream["spec"]["retention"] = json!({"maxBytes":1024,"whenFull":"ExpireOldest"});
    let (s, o) = call_json(&api, Method::POST, path, stream).await;
    assert_eq!(s, 201, "{o}");
    let uid = o["metadata"]["uid"].as_str().unwrap();
    let log = format!("{path}/log");
    for q in ["after=-1", "limit=0", "limit=65537", "maxBytes=33554433", "headersOnly=yes"] {
        let read = format!("{log}/records?uid={uid}&{q}");
        assert_eq!(call_json(&api, Method::GET, &read, Value::Null).await.0, 400, "{q}");
    }
    assert_eq!(call_json(&api, Method::DELETE, &log, Value::Null).await.0, 200);
    let patch = json!({"metadata":{"finalizers":[]},"spec":{"sealed":null}});
    assert_eq!(call_json(&api, Method::PATCH, &log, patch).await.0, 422);
    let patch = json!({"metadata":{"finalizers":[]}});
    assert_eq!(call_json(&api, Method::PATCH, &log, patch).await.0, 200);
    assert_eq!(call_json(&api, Method::GET, &log, Value::Null).await.0, 404);
}

#[tokio::test]
async fn stream_follow_is_fenced_by_the_granting_labels() {
    let api = api().await;
    assert_eq!(ns(&api, "demo").await, 201);
    let path = "/apis/tenon.io/v1/namespaces/demo/tenonstreams";
    let stream = json!({"metadata":{"name":"log","labels":{"team":"a"}},
        "spec":{"retention":{"maxBytes":8192,"maxAge":"24h","whenFull":"Reject"}}});
    let (s, o) = call_json(&api, Method::POST, path, stream).await;
    assert_eq!(s, 201, "{o}");
    let uid = o["metadata"]["uid"].as_str().unwrap();
    let log = format!("{path}/log");
    let records = format!("{log}/records");
    let read = format!("{records}?uid={uid}&follow=true");
    let rules = json!([{"apiGroups":["tenon.io"],"resources":["tenonstreams/records"],
        "verbs":["get","create"],"labelSelector":{"matchLabels":{"team":"a"}}}]);
    grant(&api, "reader", rules, Value::Null).await;
    assert_eq!(as_alice(&api, Method::GET, &log, Value::Null).await.0, 403);
    let pending = as_alice(&api, Method::GET, &read, Value::Null);
    tokio::pin!(pending);
    assert!(tokio::time::timeout(Duration::from_millis(150), &mut pending).await.is_err());
    let patch = json!({"metadata":{"labels":{"team":"b"}}});
    assert_eq!(call_json(&api, Method::PATCH, &log, patch).await.0, 200);
    let batch = json!({"uid":uid,"records":[{"payload":[0,255]}]});
    assert_eq!(as_alice(&api, Method::POST, &records, batch.clone()).await.0, 403);
    assert_eq!(call_json(&api, Method::POST, &records, batch).await.0, 201);
    assert!(matches!(pending.await.0, 403 | 409));
}
