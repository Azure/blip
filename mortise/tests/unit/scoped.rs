use super::*;
use crate::lua::Script;
use std::time::Duration;
use tenon_client::Config;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn only_client_read_failures_have_a_status() {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Response;

    let (_, client, mut calls) = crate::peer::peer().await;
    let watches = serde_json::from_str::<Vec<WatchSpec>>(
        r#"[{"name":"a","apiVersion":"test/v1","resource":"objects"}]"#,
    )
    .unwrap();
    let (lua, _) = Script::sandbox("test", 1 << 20, Duration::from_secs(2), |lua| {
        install(lua, client, &watches, false)
    })
    .unwrap();
    let script = lua.load(
        r#"
        local t = begin('t')
        local ok, err = pcall(t.get, t, 'a', 'ns/key')
        assert(not ok and request_status(tostring(err)) == nil)
        local code, reason = request_status(err)
        assert(code == 403 and reason == 'TenantGone')
    "#,
    );
    let api = async {
        let (_, reply) = calls.recv().await.unwrap();
        let body = br#"{"kind":"Status","status":"Failure","code":403,"reason":"TenantGone"}"#;
        reply
            .send(
                Response::builder()
                    .status(403)
                    .body(Full::new(Bytes::from_static(body)))
                    .unwrap(),
            )
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(script.exec_async(), api).0.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn caught_records_failure_preserves_the_batch_and_uses_its_own_parent() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Response;
    use serde_json::{Value, json};

    let (_, client, mut calls) = crate::peer::peer().await;
    let watches = serde_json::from_value::<Vec<WatchSpec>>(json!([
        {"name":"jobs", "apiVersion":"test/v1", "resource":"jobs"},
        {"name":"logs", "apiVersion":"tenon.io/v1", "resource":"tenonstreams", "passive":true}
    ]))
    .unwrap();
    let (lua, _) = Script::sandbox("test", 1 << 20, Duration::from_secs(2), |lua| {
        install(lua, client, &watches, false)
    })
    .unwrap();
    let script = lua.load(r#"
        local tx = begin('t')
        local ok = pcall(tx.reads, tx, {'jobs','a'}, {'stream','logs','ns/log',{uid='u'}}, {'logs','ns/log'})
        assert(not ok)
        tx:patch('jobs', 'a', {ready=true}) -- no-op against the original
        tx:delete('jobs', 'b')
        assert(tx:commit())
    "#);
    let api = async {
        let (_, reply) = calls.recv().await.unwrap();
        let rows = json!({"reads":[
            {"resourceVersion":"4","object":{"ready":true}},
            {"resourceVersion":"5","object":{"metadata":{"uid":"u"}}},
            {"resourceVersion":"6","object":{"metadata":{"uid":"replacement"}}}
        ]});
        reply
            .send(Response::new(Full::new(Bytes::from(rows.to_string()))))
            .unwrap();
        let (req, reply) = calls.recv().await.unwrap();
        assert!(req.uri().path().ends_with("/tenonstreams/log/records"));
        reply
            .send(
                Response::builder()
                    .status(403)
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .unwrap(),
            )
            .unwrap();
        let (req, reply) = calls.recv().await.unwrap();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let txn: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            txn["reads"],
            json!([
                {"apiVersion":"test/v1","resource":"jobs","name":"a","resourceVersion":"4"},
                {"apiVersion":"tenon.io/v1","resource":"tenonstreams","namespace":"ns","name":"log","resourceVersion":"5"},
            ])
        );
        assert_eq!(txn["writes"].as_array().unwrap().len(), 1);
        assert_eq!(txn["writes"][0]["name"], "b");
        reply
            .send(Response::new(Full::new(Bytes::from_static(b"{}"))))
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(script.exec_async(), api).0.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn stream_read_conditions_the_checkpoint_on_the_object_only() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Response;
    use serde_json::{Value, json};

    let (_, client, mut calls) = crate::peer::peer().await;
    let watches = serde_json::from_value::<Vec<WatchSpec>>(json!([
        {"name":"jobs", "apiVersion":"test/v1", "resource":"jobs"},
        {"name":"logs", "apiVersion":"tenon.io/v1", "resource":"tenonstreams", "passive":true}
    ]))
    .unwrap();
    let (lua, _) = Script::sandbox("test", 32 << 20, Duration::from_secs(5), |lua| {
        install(lua, client, &watches, true)
    })
    .unwrap();
    let script = lua.load(r#"
        local tx = begin('t')
        local job, page = tx:reads({'jobs','ns/job'}, {'stream','logs','ns/log',{uid='u',after=7,limit=1}})
        assert(job.status.cursor == 7 and page.next == 8 and page.earliest == 2 and page.latest == 9 and not page.sealed)
        local r = page.records[1]
        assert(r.position == 8 and r.timestamp == 42 and r.headers.n == 3)
        assert(#r.payload == 16*1024*1024 and r.payload:byte(1) == 255)
        tx:patch('jobs','ns/job',{status={cursor=page.next}})
        assert(tx:commit())
        local gone = begin('t'):reads({'stream','logs','ns/log',{uid='u',headersOnly=true}})
        assert(gone.code == 410 and not gone.next)
        local replaced = begin('t'):reads({'stream','logs','ns/log',{uid='old'}})
        assert(replaced.code == 410 and not replaced.records)
    "#);
    let api = async {
        let log = json!({"apiVersion":"tenon.io/v1","resource":"tenonstreams","namespace":"ns","name":"log"});
        let object = json!({"resourceVersion":"5","object":{"metadata":{"uid":"u"}}});
        for i in 0..6 {
            let (req, reply) = calls.recv().await.unwrap();
            let path = req
                .uri()
                .path()
                .strip_prefix("/tenants/t/apis/tenon.io/v1/")
                .unwrap();
            let mut status = 200;
            let data = if i == 1 || i == 4 {
                assert_eq!(path, "namespaces/ns/tenonstreams/log/records");
                let query = req.uri().query().unwrap();
                if i == 1 {
                    assert_eq!(query, "uid=u&after=7&limit=1&maxBytes=17825792");
                    // CBOR page with a 16 MiB byte string as the last field.
                    let mut page = b"\xa5dnext\x08hearliest\x02flatest\x09fsealed\xf4grecords\x81\xa4hposition\x08itimestamp\x18\x2agheaders\xa1an\x03gpayload\x5a\x01\x00\x00\x00".to_vec();
                    page.resize(page.len() + (16 << 20), 255);
                    page
                } else {
                    assert_eq!(query, "uid=u&limit=100&maxBytes=262144&headersOnly=true");
                    status = 410;
                    vec![]
                }
            } else {
                assert_eq!(path, "transactions");
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let txn: Value = serde_json::from_slice(&body).unwrap();
                let response = match i {
                    0 => {
                        assert_eq!(txn["reads"][1], log);
                        json!({"reads":[{"resourceVersion":"4","object":{"status":{"cursor":7}}},object]})
                    }
                    2 => {
                        let mut condition = log.clone();
                        condition["resourceVersion"] = "5".into();
                        assert_eq!(txn["reads"].as_array().unwrap().len(), 2);
                        assert_eq!(txn["reads"][1], condition);
                        assert_eq!(txn["writes"][0]["patch"]["status"]["cursor"], 8);
                        json!({"writes":[{}]})
                    }
                    _ => json!({"reads":[object]}),
                };
                serde_json::to_vec(&response).unwrap()
            };
            reply
                .send(
                    Response::builder()
                        .status(status)
                        .body(Full::new(Bytes::from(data)))
                        .unwrap(),
                )
                .unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(script.exec_async(), api).0.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sandbox_transactions_are_independent_and_single_use() {
    let ca = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj /CN=ca -days 1";
    let pem = std::process::Command::new("openssl")
        .args(ca.split_whitespace())
        .output()
        .unwrap();
    let client = Client::new(&Config {
        servers: vec!["localhost:1".into()],
        ca: String::from_utf8(pem.stdout).unwrap(),
        ..Default::default()
    })
    .unwrap();
    let watches = serde_json::from_str::<Vec<WatchSpec>>(
        r#"[{"name":"a","apiVersion":"test/v1","resource":"objects"}]"#,
    )
    .unwrap();
    let (lua, _) = Script::sandbox("test", 1 << 20, Duration::from_secs(2), |lua| {
        install(lua, client, &watches, false)
    })
    .unwrap();
    lua.load(
        r#"
        assert(coroutine == nil)
        local t, other = begin('tenant'), begin('')
        assert(select('#', t:reads()) == 0)
        assert(not pcall(function() t:reads({'unknown', 'ns/key'}) end))
        assert(not pcall(function() t:delete('a', 'other:ns/key') end))
        t:expect('a', 'ns/key', '0')
        other:expect('a', 'ns/key', '9')
        assert(not pcall(function() t:expect('a', 'ns/key', '9') end))
        t:create('a', {metadata = {name = 'key', namespace = 'ns'}})
        t:patch('a', 'ns/key', {spec = {n = 2}})
        t:delete('a', 'ns/key') -- cancels the create, so no network request
        assert(t:commit())
        assert(not pcall(function() t:commit() end))
        assert(other:commit())
    "#,
    )
    .exec_async()
    .await
    .unwrap();
}

#[test]
fn policies_only_read_bounded_pages_from_passive_streams() {
    let lua = Lua::new();
    let mut watch = WatchSpec::default();
    watch.api_version = "tenon.io/v1".into();
    watch.resource = "tenonstreams".into();
    let parse =
        |w: &WatchSpec, opts: &str| stream::options(&lua, w, lua.load(opts).eval().unwrap(), false);
    let valid = "{uid='u', after=2, limit=100, headersOnly=true}";
    assert!(parse(&watch, valid).is_err());
    watch.passive = true;
    let read = parse(&watch, valid).unwrap();
    assert!(read.headers_only && !read.follow && read.max_bytes == 256 << 10);
    for opts in [
        "{uid=''}",
        "{uid='u',after=-1}",
        "{uid='u',follow=true}",
        "{uid='u',limit=0}",
        "{uid='u',limit=101}",
        "{uid='u',maxBytes=0}",
        "{uid='u',limit=1,maxBytes=262145}",
    ] {
        assert!(parse(&watch, opts).is_err(), "{opts}");
    }
    watch.resource = "other".into();
    assert!(parse(&watch, valid).is_err());
}
