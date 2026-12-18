use super::*;
use crate::peer::peer;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Response;
use serde_json::json;
use tokio::sync::oneshot;

fn assigned() -> Value {
    json!({"tenant":"t", "controller":"c", "name":"test", "member":"vm", "sandbox":"sb"})
}

#[test]
fn credentials_pin_both_audiences_and_the_original_vm() {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 180;
    let token = |aud: &str, a: &Value, exp: u64| {
        let claims = json!({"aud":aud,"exp":exp,"mortise":a});
        format!(
            "mr1.e30.{}.c2ln",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    };
    let a = assigned();
    let rt = token(RUNTIME, &a, exp);
    let script = token(SCRIPT, &a, exp - 5);
    let c = Credentials::pair(rt.clone(), script.clone(), None).unwrap();
    assert_eq!(c.expiry, UNIX_EPOCH + Duration::from_secs(exp - 5));
    assert!(Credentials::pair(script.clone(), rt.clone(), None).is_err());
    assert!(Credentials::pair(rt[4..].into(), script.clone(), None).is_err());
    assert!(Credentials::pair(rt.clone(), token(SCRIPT, &a, 1), None).is_err());
    for field in ["tenant", "controller", "name", "member", "sandbox"] {
        let mut changed = a.clone();
        changed[field] = "replacement".into();
        let other = token(SCRIPT, &changed, exp);
        assert!(Credentials::pair(rt.clone(), other.clone(), None).is_err());
        assert!(
            Credentials::pair(token(RUNTIME, &changed, exp), other, Some(&c.assignment)).is_err()
        );
        changed[field] = "".into();
        assert!(claims(&token(RUNTIME, &changed, exp), RUNTIME).is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_closes_both_clients_even_before_the_next_refresh() {
    let creds = Credentials {
        assignment: serde_json::from_value(assigned()).unwrap(),
        expiry: SystemTime::now() + Duration::from_secs(30),
        runtime: "runtime".into(),
        script: "script".into(),
    };
    let (r, runtime) = watch::channel((creds.runtime.clone(), creds.expiry));
    let (s, script) = watch::channel((creds.script.clone(), creds.expiry));
    let renewal = creds.renew(r, s);
    tokio::pin!(renewal);
    // The 60-second refresh must not keep either client alive past expiry.
    assert!(
        timeout(Duration::from_secs(15), &mut renewal)
            .await
            .is_err()
    );
    assert!(runtime.has_changed().is_ok() && script.has_changed().is_ok());
    assert_eq!(renewal.await, Err("Mortise credentials expired"));
    assert!(runtime.has_changed().is_err() && script.has_changed().is_err());
}

fn spec() -> Value {
    json!({"homeShard":7,"watches":[
        {"name":"jobs","resource":"jobs","apiVersion":"example.io/v1","scope":"all"},
        {"name":"denied","resource":"denied","apiVersion":"example.io/v1"},
        {"name":"boxes","resource":"sandboxes","apiVersion":"compute.tenon.io/v1alpha1","passive":true},
        {"name":"logs","resource":"tenonstreams","apiVersion":"tenon.io/v1","passive":true}],
        "script":r#"function reconcile(k)
            if k ~= 'a' then get('jobs', k); return end
            local log = {'stream','logs','ns/log',{uid='u',after=7,headersOnly=true}}
            assert(not pcall(function() reads({'peek',table.unpack(log)}) end))
            assert(not pcall(function() reads(log, log) end))
            assert(not pcall(function() reads({'stream','logs','t:ns/log',{uid='u'}}) end))
            local job, page = reads({'get','jobs',k}, log)
            assert(job.metadata.name == k and page.next == 8 and page.records[1].payload == '')
            assert(page.records[1].headers.size == 3)
            local receipt = steer('boxes', 'default/agent', job.status.intent)
            assert(receipt.id == 'step' and receipt.revision == 4)
            local gone = reads({'stream','logs','ns/log',{uid='u',after=1}})
            assert(gone.code == 410 and gone.next == nil and gone.earliest == 6)
            -- The job's guest limits must still apply after yielding for I/O.
            local key = 'x'
            for i=1,9 do key = key .. key end
            assert(not pcall(queue, key .. 'x'))
            for i=1,32 do queue('z'..i) end
            queue(k, 600)
            patch('jobs', k, {status={seen=true, cursor=page.next, receipt=receipt}})
        end"#})
}

#[test]
fn only_private_watches_and_bounded_scripts() {
    assert!(load("test", &spec()).is_ok());
    for key in [
        "fleet",
        "serve",
        "perTenant",
        "cellReplay",
        "extensions",
        "tenantSelector",
    ] {
        let mut s = spec();
        s[key] = true.into();
        assert!(load("test", &s).is_err(), "{key}");
    }
    for key in ["platform", "partition", "metadataOnly"] {
        let mut s = spec();
        s["watches"][1][key] = true.into();
        assert!(load("test", &s).is_err(), "{key}");
    }
    let mut s = spec();
    s["script"] = "function invalid(".into();
    assert!(load("test", &s).is_err());
    s["script"] = "for i=1,10000 do queue('a'..i) end; function reconcile() end".into();
    assert!(load("test", &s).err().unwrap().contains("queue:"));
}

#[tokio::test]
async fn replacement_is_rejected_and_bad_lua_only_reports_a_member_error() {
    let (control, script, mut calls) = peer().await;
    let a: Assignment = serde_json::from_value(assigned()).unwrap();
    let (stop, stopped) = oneshot::channel();
    let guest = async {
        let start = || Replica::start(&a, control.clone(), script.clone(), Duration::from_secs(2));
        assert!(start().await.is_err());
        let replica = start().await.unwrap();
        stopped.await.unwrap();
        replica.shutdown().await;
    };
    let api = async {
        for uid in ["new", "c"] {
            let (req, reply) = calls.recv().await.unwrap();
            assert!(req.uri().path().ends_with("/controllers/test"));
            let mut definition = spec();
            definition["script"] = "function broken(".into();
            let body = json!({"metadata":{"name":"test","uid":uid},"spec":definition});
            reply
                .send(Response::new(Full::new(Bytes::from(body.to_string()))))
                .unwrap();
        }
        let mut stop = Some(stop);
        while let Some((req, reply)) = calls.recv().await {
            assert_eq!(req.headers()["authorization"], "Bearer mortise-runtime");
            assert!(req.uri().path().contains("/keepalives"));
            let done = req.method() == "DELETE";
            let data = match req.method().as_str() {
                "GET" => "",
                "PATCH" => {
                    assert!(req.uri().path().ends_with("/mr-c.vm"));
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let body: Value = serde_json::from_slice(&bytes).unwrap();
                    let sample = &body["spec"]["state"];
                    assert_eq!(sample["running"], false);
                    assert!(!sample["error"].as_str().unwrap().is_empty());
                    stop.take().unwrap().send(()).unwrap();
                    r#"{"metadata":{"resourceVersion":"2"}}"#
                }
                "DELETE" => "{}",
                _ => panic!("unexpected lease request"),
            };
            let _ = reply.send(Response::new(Full::new(Bytes::from_static(
                data.as_bytes(),
            ))));
            if done {
                return;
            }
        }
    };
    timeout(Duration::from_secs(4), async {
        tokio::join!(guest, api);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn singleton_runs_as_script_reports_pressure_and_hands_off() {
    let (control, script, mut calls) = peer().await;
    let (stop, stopped) = oneshot::channel::<()>();
    let guest = async {
        let a = serde_json::from_value(assigned()).unwrap();
        let replica = Replica::start(&a, control, script, Duration::from_secs(2))
            .await
            .unwrap();
        stopped.await.unwrap();
        replica.shutdown().await;
    };
    let api = async {
        let mut stop = Some(stop);
        let (mut created, mut written, mut released) = (false, false, false);
        let mut claim = Value::Null;
        let mut pending = Value::Null;
        let intent = json!({"uid":"box-id", "revision":3, "id":"step", "prompt":"test"});
        let bookmark = json!({"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"2","annotations":{"k8s.io/initial-events-end":"true"}}}});
        while let Some((req, reply)) = calls.recv().await {
            let (req, body) = req.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            let path = req.uri.path().strip_prefix("/tenants/t/apis/").unwrap();
            let q = req.uri.query().unwrap_or_default();
            assert!(!req.headers.contains_key("tenon-scope"));
            let aud = if path.starts_with("example.io/")
                || path.starts_with("tenon.io/v1/")
                || path.starts_with("compute.tenon.io/")
            {
                SCRIPT
            } else {
                RUNTIME
            };
            assert_eq!(req.headers["authorization"], format!("Bearer {aud}"));
            let mut status = 200;
            let data = match (req.method.as_str(), path) {
                ("GET", "mortise.tenon.io/v1alpha1/controllers/test") => {
                    json!({"metadata":{"uid":"c","name":"test"},"spec":spec()}).to_string()
                }
                ("GET", "coordination.tenon.io/v1alpha1/keepalives") => {
                    assert!(q.contains("watch=true"));
                    let mut events = format!("{bookmark}\n");
                    if q.contains("labelSelector=mr-c.tenon.io%2Fkeepalive%3Dshard&") {
                        if !claim.is_null() {
                            events += &format!("{}\n", json!({"type":"ADDED","object":claim}));
                        }
                    } else {
                        assert!(q.contains("labelSelector=mr-c.tenon.io%2Fkeepalive%3Dmember&"));
                    }
                    events
                }
                ("POST", "coordination.tenon.io/v1alpha1/keepalives") => {
                    let labels = &v["metadata"]["labels"];
                    assert_eq!(labels["mortise.tenon.io/controller"], "c");
                    assert_eq!(v["spec"]["holder"], "vm");
                    match v["metadata"]["name"].as_str().unwrap() {
                        "mr-c.vm" => {
                            assert_eq!(labels["mr-c.tenon.io/keepalive"], "member");
                            created = true;
                        }
                        "mr-c.shard.7" => {
                            assert_eq!(labels["mr-c.tenon.io/keepalive"], "shard");
                            claim = v.clone();
                            claim["metadata"]["resourceVersion"] = "3".into();
                        }
                        _ => panic!("unexpected lease {v}"),
                    }
                    json!({"metadata":{"resourceVersion":"2"}}).to_string()
                }
                ("PATCH", "coordination.tenon.io/v1alpha1/keepalives/mr-c.vm") => {
                    let sample = &v["spec"]["state"];
                    if !created {
                        status = 404;
                    }
                    if sample["running"] == true
                        && sample["ready"].as_u64().unwrap() > 0
                        && let Some(stop) = stop.take()
                    {
                        assert!(written);
                        assert_eq!(sample["busyShards"], 1);
                        assert!(sample["oldestReadyMs"].as_u64().unwrap() > 0);
                        assert!((0.0..=1.0).contains(&sample["utilization"].as_f64().unwrap()));
                        assert_eq!(sample["throttled"], true);
                        assert!(
                            sample["error"].as_str().unwrap().contains("403"),
                            "{sample}"
                        );
                        stop.send(()).unwrap();
                    }
                    json!({"metadata":{"resourceVersion":"4"}}).to_string()
                }
                ("GET", "example.io/v1/jobs") if q.contains("resourceVersion=2") => String::new(),
                ("GET", "example.io/v1/jobs") => {
                    assert!(q.contains("watch=true") && !q.contains("labelSelector"));
                    let obj = json!({"type":"ADDED","object":{"metadata":{"name":"a","resourceVersion":"1"}}});
                    format!("{obj}\n{bookmark}\n")
                }
                ("GET", "example.io/v1/denied") => {
                    status = 403;
                    "{}".into()
                }
                ("POST", "compute.tenon.io/v1alpha1/namespaces/default/sandboxes/agent/steer") => {
                    assert_eq!(req.headers["content-type"], "application/json");
                    assert!(q.is_empty());
                    assert_eq!(v, intent);
                    json!({"id":"step", "revision":4}).to_string()
                }
                ("GET", "tenon.io/v1/namespaces/ns/tenonstreams/log/records") => {
                    if q == "uid=u&after=1&limit=100&maxBytes=262144" {
                        status = 410;
                        json!({"details":{"earliest":6}}).to_string()
                    } else {
                        assert_eq!(
                            q,
                            "uid=u&after=7&limit=100&maxBytes=262144&headersOnly=true"
                        );
                        // CBOR page containing a header but no payload.
                        let page =
                            b"\xa2dnext\x08grecords\x81\xa2hposition\x08gheaders\xa1dsize\x03";
                        reply
                            .send(Response::new(Full::new(Bytes::from_static(page))))
                            .unwrap();
                        continue;
                    }
                }
                ("POST", "tenon.io/v1/transactions") if v["writes"].is_array() => {
                    let write = &v["writes"][0];
                    assert_eq!(write["resource"], "jobs");
                    assert_eq!(write["name"], "a");
                    assert!(write.get("platform").is_none());
                    assert_eq!(write["patch"]["status"]["cursor"], 8);
                    assert_eq!(
                        write["patch"]["status"]["receipt"],
                        json!({"id":"step", "revision":4})
                    );
                    assert_eq!(
                        v["reads"][1],
                        json!({"apiVersion":"tenon.io/v1","resource":"tenonstreams",
                        "namespace":"ns","name":"log","resourceVersion":"5"})
                    );
                    written = true;
                    json!({"writes":[{}]}).to_string()
                }
                ("POST", "tenon.io/v1/transactions") if v["reads"][0]["name"] == "a" => {
                    assert_eq!(v["reads"][1]["resource"], "tenonstreams");
                    json!({"reads":[{"resourceVersion":"1","object":{"metadata":{"name":"a"},"status":{"intent":intent}}},
                        {"resourceVersion":"5","object":{"metadata":{"uid":"u"}}}]})
                    .to_string()
                }
                ("POST", "tenon.io/v1/transactions") if v["reads"][0]["name"] == "log" => {
                    json!({"reads":[{"resourceVersion":"5","object":{"metadata":{"uid":"u"}}}]})
                        .to_string()
                }
                ("POST", "tenon.io/v1/transactions") => {
                    status = 429;
                    json!({"kind":"Status","status":"Failure","code":429,"reason":"TooManyRequests"}).to_string()
                }
                ("PATCH", "coordination.tenon.io/v1alpha1/keepalives/mr-c.shard.7") => {
                    // The election sends merge-patch deltas after its first save.
                    if let Some(p) = v
                        .pointer("/spec/state/test/pending")
                        .and_then(Value::as_object)
                    {
                        for (key, value) in p {
                            pending[key] = value.clone();
                        }
                    }
                    if v["spec"]["holder"] == "" {
                        released = true;
                    }
                    json!({"metadata":{"resourceVersion":"5"}}).to_string()
                }
                ("DELETE", "coordination.tenon.io/v1alpha1/keepalives/mr-c.vm") => {
                    assert!(
                        released && pending["a"].as_f64().unwrap() > 0.0 && pending["z1"] == 0,
                        "{pending}"
                    );
                    let _ = reply.send(Response::new(Full::new(Bytes::from_static(b"{}"))));
                    return;
                }
                _ => panic!("unexpected request {req:?}"),
            };
            let _ = reply.send(
                Response::builder()
                    .status(status)
                    .header("retry-after", "1")
                    .body(Full::new(Bytes::from(data)))
                    .unwrap(),
            );
        }
        panic!("no handoff");
    };
    timeout(Duration::from_secs(8), async {
        tokio::join!(guest, api);
    })
    .await
    .unwrap();
}
