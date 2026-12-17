use super::*;
use crate::api::requests::*;
use hyper::Method;

#[test]
fn age_across_calendar_boundaries() {
    // 2024-03-01 UTC; February has 29 days.
    let now = 1_709_251_200;
    assert_eq!(age(now, &json!("2024-02-29T23:59:58Z")), "2s");
    assert_eq!(age(now, &json!("2024-02-28T00:00:00Z")), "2d");
    assert_eq!(age(now, &json!("2023-12-31T00:00:00Z")), "61d");
    assert_eq!(age(now, &Value::Null), "<unknown>");
}

#[tokio::test]
async fn tables_follow_the_schema_and_preserve_metadata_and_watch_revisions() {
    const TABLE: &str = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json";
    let api = api().await;
    setup(&api).await;
    let schema = json!({"type":"object", "properties":{
        "spec":{"type":"object", "properties":{"n":{"type":"integer"}}},
        "status":{"type":"object", "properties":{
            "phase":{"type":"string"}, "address":{"type":"string"},
            "reason":{"type":"string"}, "message":{"type":"string"}}}}});
    let patch = json!({"spec":{"versions":[{"name":"v1","served":true,
        "schema":{"openAPIV3Schema":schema}}]}});
    let path = format!("{TRD}/widgets.demo.tenon.io");
    assert_eq!(call_json(&api, Method::PATCH, &path, patch).await.0, 200);
    let get = async |path: &str, accept: &str| {
        let (s, ct, b) = call(&api, Method::GET, path, "", b"", accept).await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((s, ct.as_str()), (200, "application/json"), "{v}");
        v
    };
    let empty = get(WIDGETS, TABLE).await;
    assert_eq!(empty["apiVersion"], "meta.k8s.io/v1");
    assert_eq!(empty["kind"], "Table");
    assert_eq!(empty["rows"], json!([]));
    let columns = &empty["columnDefinitions"];
    let names: Vec<_> =
        columns.as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Name", "Phase", "Address", "Reason", "Message", "Age"]);
    let w = widget(&api, "w", 1).await;
    let path = format!("{WIDGETS}/w");
    let t = get(&path, TABLE).await;
    assert_eq!(t["columnDefinitions"], *columns);
    assert_eq!(t["rows"][0]["object"]["kind"], "PartialObjectMetadata");
    assert_eq!(t["rows"][0]["object"]["metadata"], w["metadata"]);
    assert!(t["rows"][0]["object"].get("spec").is_none());
    assert_eq!(get(&format!("{path}?includeObject=Object"), TABLE).await["rows"][0]["object"], w);
    assert_eq!(
        get(&path, "application/json;as=Table;g=meta.k8s.io;v=v1;q=0,application/json").await,
        w
    );
    let mut plain = open_watch(&api, "application/json").await;
    let mut table = open_watch(&api, TABLE).await;
    assert_eq!(next_event(&mut plain).await.unwrap()["object"], w);
    let event = next_event(&mut table).await.unwrap();
    assert_eq!(event["type"], "ADDED");
    assert_eq!(event["object"]["columnDefinitions"], *columns);
    let patch = json!({"status":{"phase":"Ready", "address":"10.0.0.8", "reason":"Started", "message":"Running"}});
    let (s, updated) = call_json(&api, Method::PATCH, &path, patch).await;
    assert_eq!(s, 200);
    assert_eq!(next_event(&mut plain).await.unwrap()["object"], updated);
    let event = next_event(&mut table).await.unwrap();
    assert_eq!(event["type"], "MODIFIED");
    let row = &event["object"]["rows"][0];
    let cells = row["cells"].as_array().unwrap();
    assert_eq!(json!(&cells[..5]), json!(["w", "Ready", "10.0.0.8", "Started", "Running"]));
    assert!(cells[5].as_str().unwrap().ends_with('s'));
    assert_eq!(
        event["object"]["metadata"]["resourceVersion"],
        updated["metadata"]["resourceVersion"]
    );
    assert_eq!(call_json(&api, Method::DELETE, &path, Value::Null).await.0, 200);
    let event = next_event(&mut table).await.unwrap();
    assert_eq!(event["type"], "DELETED");
    let deleted = &event["object"];
    assert_eq!(deleted["rows"][0]["cells"][0], "w");
    assert_eq!(
        deleted["rows"][0]["object"]["metadata"]["resourceVersion"],
        deleted["metadata"]["resourceVersion"]
    );
    assert_ne!(deleted["metadata"]["resourceVersion"], updated["metadata"]["resourceVersion"]);

    widget(&api, "a", 2).await;
    widget(&api, "b", 3).await;
    let first = get(&format!("{WIDGETS}?limit=1&includeObject=None"), TABLE).await;
    assert!(first["rows"][0].get("object").is_none());
    let token = first["metadata"]["continue"].as_str().unwrap();
    let second = get(&format!("{WIDGETS}?continue={token}"), TABLE).await;
    assert_eq!(first["metadata"]["resourceVersion"], second["metadata"]["resourceVersion"]);
    assert_ne!(first["rows"][0]["cells"][0], second["rows"][0]["cells"][0]);
}
