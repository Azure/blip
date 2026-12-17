//! Against a real server: set TENON_BIN to a `tenon` binary (skipped otherwise).

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::*;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::{sleep, timeout};
use tokio_rustls::server::TlsStream;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Obj {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: Meta,
    #[serde(default)]
    spec: Value,
}

impl Resource for Obj {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

fn obj(api_version: &str, kind: &str, ns: &str, name: &str, spec: Value) -> Obj {
    let metadata = Meta {
        name: name.into(),
        namespace: ns.into(),
        ..Default::default()
    };
    Obj {
        api_version: api_version.into(),
        kind: kind.into(),
        metadata,
        spec,
    }
}

struct Server(Child, PathBuf);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn sh(dir: &Path, script: &str) {
    let ok = Command::new("sh")
        .arg("-ec")
        .arg(script)
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(ok.success(), "{script}");
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tenon-client-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A CA, a server certificate for `localhost`, and an admin client certificate.
fn certs(d: &Path) {
    sh(
        d,
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key \
         -out ca.crt -days 1 -subj /CN=ca -addext basicConstraints=critical,CA:TRUE 2>/dev/null
         for x in 'server /CN=localhost' 'admin /CN=admin/O=system:masters'; do
           set -- $x
           openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.key \
             -out $1.csr -subj $2 2>/dev/null
           printf 'subjectAltName=DNS:localhost\\nextendedKeyUsage=serverAuth,clientAuth\\n' > $1.ext
           openssl x509 -req -in $1.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $1.crt \
             -days 1 -extfile $1.ext 2>/dev/null
         done",
    );
}

fn acceptor(d: &Path) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(d.join("server.crt")).unwrap()],
            PrivateKeyDer::from_pem_file(d.join("server.key")).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(tls))
}

async fn local_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn local_client(
    tag: &str,
    connections: usize,
    listeners: &[&TcpListener],
) -> (Client, tokio_rustls::TlsAcceptor) {
    let d = temp_dir(tag);
    certs(&d);
    let client = Client::new(&Config {
        servers: listeners
            .iter()
            .map(|l| l.local_addr().unwrap().to_string())
            .collect(),
        server_name: "localhost".into(),
        ca: d.join("ca.crt").display().to_string(),
        connections,
        ..Default::default()
    })
    .unwrap();
    let acceptor = acceptor(&d);
    std::fs::remove_dir_all(d).unwrap();
    (client, acceptor)
}

async fn serve_live(mut conn: h2::server::Connection<TlsStream<TcpStream>, Bytes>) {
    let (req, mut reply) = conn.accept().await.unwrap().unwrap();
    assert_eq!(req.method(), Method::POST);
    assert_eq!(req.uri().path(), "/live");
    let mut body = reply
        .send_response(hyper::Response::new(()), false)
        .unwrap();
    body.send_data(Bytes::from_static(b"{}"), true).unwrap();
    conn.accept().await;
}

#[tokio::test]
async fn stream_records_use_cbor_and_do_not_replay_a_lost_receipt() {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use stream::{Append, Page, Read, Record};

    let listener = local_listener().await;
    let (client, acceptor) = local_client("records", 1, &[&listener]);
    let serve = async {
        let tls = acceptor
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let service =
            hyper::service::service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                assert_eq!(
                    req.uri().path(),
                    "/tenants/t/apis/tenon.io/v1/namespaces/ns/tenonstreams/log/records"
                );
                assert_eq!(req.headers()["accept"], "application/cbor");
                let mut body = Vec::new();
                if req.method() == Method::POST {
                    assert_eq!(req.headers()["content-type"], "application/cbor");
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let batch: Append = ciborium::from_reader(&bytes[..]).unwrap();
                    assert_eq!(batch.uid, "a&b");
                    assert_eq!(batch.records[0].payload, [0, 255]);
                    // Simulate a lost receipt on the next append with an empty success body.
                    if batch.expected_tail == Some(0) {
                        ciborium::into_writer(&json!({"first":1,"last":1}), &mut body).unwrap();
                    }
                } else {
                    assert_eq!(req.method(), Method::GET);
                    let mut page = Page {
                        next: 1,
                        ..Default::default()
                    };
                    match req.uri().query().unwrap() {
                        "uid=a%26b" => page.records.push(Record {
                            position: 1,
                            payload: vec![0, 255],
                            ..Default::default()
                        }),
                        "uid=a%26b&after=1&limit=5&maxBytes=128&headersOnly=true&follow=true" => {
                            page.sealed = true;
                        }
                        q => panic!("unexpected query {q}"),
                    }
                    ciborium::into_writer(&page, &mut body).unwrap();
                }
                hyper::Response::builder()
                    .header("content-type", "application/cbor")
                    .body(Full::new(Bytes::from(body)))
            });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
    };
    let calls = async {
        let api = Api::<Object>::new(&client.tenant("t"), "tenon.io/v1", "tenonstreams");
        let key = ("ns".into(), "log".into());
        let mut batch = Append {
            uid: "a&b".into(),
            expected_tail: Some(0),
            records: vec![Record {
                payload: vec![0, 255],
                ..Default::default()
            }],
            ..Default::default()
        };
        let receipt = api.append(&key, &batch).await.unwrap();
        assert_eq!((receipt.first, receipt.last), (1, 1));
        let read = Read {
            uid: batch.uid.clone(),
            ..Default::default()
        };
        let page = api.records(&key, &read).await.unwrap();
        assert_eq!(page.records[0].payload, [0, 255]);
        let read = Read {
            after: page.next,
            limit: 5,
            max_bytes: 128,
            headers_only: true,
            follow: true,
            ..read
        };
        let page = api.records(&key, &read).await.unwrap();
        assert!(page.records.is_empty() && page.sealed);
        batch.expected_tail = Some(receipt.last);
        let err = api.append(&key, &batch).await.unwrap_err();
        assert!(err.message.contains("may or may not have been applied"));
        assert_eq!(client.retry_stats().retries, 0);
    };
    tokio::select! {
        r = serve => panic!("unexpected disconnect: {r:?}"),
        r = timeout(Duration::from_secs(5), calls) => r.unwrap(),
    }
}

#[tokio::test]
async fn cancelled_writes_leave_only_the_handshake_running() {
    let listener = local_listener().await;
    let (client, acceptor) = local_client("resume", 1, &[&listener]);
    let post = |path| client.call::<Value>(Method::POST, path, "", Bytes::new());
    timeout(Duration::from_secs(5), async {
        // Cancel the initiating write after TCP connects, then withhold TLS
        // until another write has used up all its remaining time.
        let tcp = tokio::select! {
            r = listener.accept() => r.unwrap().0,
            r = post("/cancelled") => panic!("unexpected result: {r:?}"),
        };
        let expired = timeout(Duration::from_millis(5), post("/expired")).await;
        assert!(expired.is_err());
        let tls = acceptor.accept(tcp).await.unwrap();
        let conn = h2::server::handshake(tls).await.unwrap();
        tokio::select! {
            _ = listener.accept() => panic!("second connection"),
            _ = serve_live(conn) => panic!("unexpected stream or disconnect"),
            r = post("/live") => assert_eq!(r.unwrap(), json!({})),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_write_rotates_past_stalled_tls() {
    let (a, b) = (local_listener().await, local_listener().await);
    let (client, acceptor) = local_client("rotate", 1, &[&a, &b]);
    let post = |path| client.call::<Value>(Method::POST, path, "", Bytes::new());
    timeout(Duration::from_secs(2), async {
        // Addresses are shuffled. Keep the first socket open without answering TLS.
        let (_stalled, other) = tokio::select! {
            r = a.accept() => (r.unwrap().0, &b),
            r = b.accept() => (r.unwrap().0, &a),
            r = post("/cancelled") => panic!("unexpected result: {r:?}"),
        };
        let serve = async {
            let tcp = other.accept().await.unwrap().0;
            let tls = acceptor.accept(tcp).await.unwrap();
            serve_live(h2::server::handshake(tls).await.unwrap()).await
        };
        tokio::select! {
            biased;
            _ = serve => panic!("unexpected stream or disconnect"),
            r = post("/live") => assert_eq!(r.unwrap(), json!({})),
        }
    })
    .await
    .expect("live POST waited for the stalled TLS handshake");
}

#[tokio::test]
async fn warm_connections_waits_for_every_peer_and_reuses_the_pool() {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::sync::oneshot;

    let listener = local_listener().await;
    let (client, acceptor) = local_client("warm", 4, &[&listener]);
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for id in 0.. {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let tx = tx.clone();
            let service = hyper::service::service_fn(move |_| {
                let (reply, wait) = oneshot::channel();
                tx.send((id, reply)).unwrap();
                async move {
                    wait.await.unwrap();
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Empty::<Bytes>::new(),
                    ))
                }
            });
            tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service),
            );
        }
    });
    for c in [client.clone(), client] {
        let warm = tokio::spawn(async move { c.warm_connections().await });
        let mut ids = Vec::new();
        let mut replies = Vec::new();
        for _ in 0..4 {
            let (id, reply) = timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            ids.push(id);
            replies.push(reply);
        }
        assert!(!warm.is_finished());
        for reply in replies {
            reply.send(()).unwrap();
        }
        warm.await.unwrap().unwrap();
        ids.sort();
        assert_eq!(ids, [0, 1, 2, 3]);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start(bin: &str, d: &Path, args: &[&str]) -> Server {
    Server(spawn(bin, d, args), d.to_path_buf())
}

fn spawn(bin: &str, d: &Path, args: &[&str]) -> Child {
    let log = std::fs::File::create(d.join("tenon.log")).unwrap();
    Command::new(bin)
        .args(args)
        .current_dir(d)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap()
}

/// Starts a single-node server; returns it and a client acting as `system:masters`.
fn server(tag: &str) -> Option<(Server, Client)> {
    server_with_cells(tag, 1)
}

fn server_with_cells(tag: &str, cells: u32) -> Option<(Server, Client)> {
    let bin = std::env::var("TENON_BIN").ok()?;
    let d = temp_dir(tag);
    certs(&d);
    let addr = format!("127.0.0.1:{}", free_port());
    let srv = start(
        &bin,
        &d,
        &[
            "node",
            "--listen",
            &addr,
            "--cert",
            "server.crt",
            "--key",
            "server.key",
            "--client-ca",
            "ca.crt",
            "--data",
            "data",
            "--cells",
            &cells.to_string(),
        ],
    );
    let pem = |f: &str| std::fs::read_to_string(d.join(f)).unwrap();
    let toml = format!(
        "# Nothing listens on the first two: their connections move to the third.\n\
         servers = [\"127.0.0.1:9\", \"127.0.0.1:10\", \"{addr}\"]\n\
         server_name = \"localhost\"\n\
         ca = \"{}\"\ncert = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\n",
        d.join("ca.crt").display(),
        pem("admin.crt"),
        pem("admin.key"),
    );
    std::fs::write(d.join("client.toml"), toml).unwrap();
    let c = Config::load(&d.join("client.toml").to_string_lossy()).unwrap();
    assert_eq!(c.servers.len(), 3);
    Some((srv, Client::new(&c).unwrap()))
}

async fn ready(c: &Client) {
    for _ in 0..300 {
        match c
            .call::<Value>(Method::GET, "/readyz", "", Bytes::new())
            .await
        {
            Ok(_) => return,
            // `/readyz` answers 200 with text/plain "ok", so decoding it as JSON fails.
            Err(e) if e.reason == "Decode" => return,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    panic!("server not ready");
}

/// Creates namespace `ns` and the namespaced `widgets.demo.tenon.io/v1`.
async fn setup(c: &Client) -> Api<Obj> {
    setup_widgets(c, false).await
}

async fn setup_widgets(c: &Client, managed: bool) -> Api<Obj> {
    let ns: Api<Obj> = Api::new(c, "tenon.io/v1", "tenonnamespaces");
    ns.create(
        "",
        &obj("tenon.io/v1", "TenonNamespace", "", "ns", json!({})),
    )
    .await
    .unwrap();
    let trd: Api<Obj> = Api::new(c, "tenon.io/v1", "tenonresourcedefinitions");
    let spec = json!({"group": "demo.tenon.io", "scope": "Namespaced", "managed": managed,
        "names": {"plural": "widgets", "kind": "Widget"},
        "indexes": [{"name":"color", "fields":["metadata.labels['color']"], "unique":false}],
        "versions": [{"name": "v1", "served": true, "storage": true}]});
    let t = obj(
        "tenon.io/v1",
        "TenonResourceDefinition",
        "",
        "widgets.demo.tenon.io",
        spec,
    );
    trd.create("", &t).await.unwrap();
    let api = Api::new(c, "demo.tenon.io/v1", "widgets");
    // The new type takes a moment to be served.
    let path = "/apis/demo.tenon.io/v1/namespaces/ns/widgets";
    for _ in 0..100 {
        match c.call::<Value>(Method::GET, path, "", Bytes::new()).await {
            Err(e) if e.code == 404 => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r.map(|_| api).unwrap(),
        }
    }
    panic!("widgets not served")
}

fn widget(name: &str, color: &str) -> Obj {
    let mut w = obj("demo.tenon.io/v1", "Widget", "ns", name, json!({"size": 1}));
    w.metadata.labels.insert("color".into(), color.into());
    w
}

async fn cell_server(
    tag: &str,
) -> (
    Client,
    mpsc::UnboundedReceiver<(String, hyper::Uri, h2::SendStream<Bytes>)>,
) {
    let d = temp_dir(tag);
    certs(&d);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::new(&Config {
        fleet: true,
        servers: vec![listener.local_addr().unwrap().to_string()],
        server_name: "localhost".into(),
        ca: d.join("ca.crt").display().to_string(),
        connections: 1,
        ..Default::default()
    })
    .unwrap();
    let accept = acceptor(&d);
    std::fs::remove_dir_all(d).unwrap();
    let (requests, incoming) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let tls = accept
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let mut membership = 0u64;
        while let Some(Ok((req, mut reply))) = conn.accept().await {
            let scope = req.headers()["tenon-scope"].to_str().unwrap().to_owned();
            let mut response = hyper::Response::new(());
            if scope == "cell/0" {
                membership += 1;
                response
                    .headers_mut()
                    .insert("tenon-membership", membership.into());
            } else if scope == "cell/7" {
                response.headers_mut().insert("tenon-membership", 77.into());
            }
            let stream = reply.send_response(response, false).unwrap();
            requests.send((scope, req.uri().clone(), stream)).unwrap();
        }
    });
    (client, incoming)
}

fn end(rv: &str) -> String {
    let m = json!({"resourceVersion":rv,"annotations":{"k8s.io/initial-events-end":"true"}});
    format!("{}\n", json!({"type":"BOOKMARK","object":{"metadata":m}}))
}

#[tokio::test]
async fn discovery_resumes_after_the_last_complete_update() {
    use runtime::{Discovery, discover};
    let (client, mut incoming) = cell_server("discovery").await;
    let api = Api::<Object>::new(&client.platform(), "v1", "members");
    let mut changes = discover(api, "role=worker".into(), |o| Some(o.metadata.uid));
    let event = |kind, rv| {
        format!(
            "{}\n",
            json!({"type":kind,"object":{"metadata":{"name":"a","uid":"p","resourceVersion":rv}}})
        )
    };
    timeout(Duration::from_secs(5), async {
        let (_, _, mut interrupted) = incoming.recv().await.unwrap();
        interrupted.send_data(event("ADDED", "1").into(), true).unwrap();
        let (_, uri, mut fresh) = incoming.recv().await.unwrap();
        assert!(uri.query().unwrap().contains("sendInitialEvents"));
        assert!(changes.is_empty());
        fresh.send_data(end("0").into(), true).unwrap();
        assert!(matches!(changes.recv().await, Some((0, Discovery::Replace(m))) if m.is_empty()));
        let (_, uri, mut fresh) = incoming.recv().await.unwrap();
        assert!(uri.query().unwrap().contains("sendInitialEvents"));
        let scan = event("ADDED", "1") + &event("DELETED", "2") + &end("3") + &event("ADDED", "4");
        fresh.send_data(scan.into(), true).unwrap();
        assert!(matches!(changes.recv().await, Some((3, Discovery::Replace(m))) if m.is_empty()));
        assert!(matches!(changes.recv().await, Some((4, Discovery::Change(name, Some(uid)))) if name=="a" && uid=="p"));
        let (_, uri, mut resumed) = incoming.recv().await.unwrap();
        assert!(uri.query().unwrap().ends_with("resourceVersion=4"));
        resumed.send_data((event("ADDED","4") + &event("DELETED","5")).into(), false).unwrap();
        assert!(matches!(changes.recv().await, Some((5, Discovery::Change(name, None))) if name=="a"));
        resumed.send_data(Bytes::from_static(b"{\"type\":\"ERROR\",\"object\":{\"code\":410}}\n"), true).unwrap();
        let (_, uri, mut replacement) = incoming.recv().await.unwrap();
        assert!(uri.query().unwrap().contains("sendInitialEvents"));
        replacement.send_data((event("ADDED","6") + &end("6")).into(), false).unwrap();
        assert!(matches!(changes.recv().await, Some((6, Discovery::Replace(m))) if m["a"]=="p"));
    }).await.unwrap();
}

#[tokio::test]
async fn ordinary_reconnect_resumes_without_replaying_and_delivers_deletes() {
    let (client, mut incoming) = cell_server("ordinary-reconnect").await;
    let api = Api::<Object>::new(&client.platform(), "v1", "widgets");
    let (tx, mut keys) = mpsc::unbounded_channel();
    let controller = Controller::new(&api).all();
    let run = controller.run(async |key, _, _| {
        tx.send(key).unwrap();
        Ok(())
    });
    let event = |kind, rv| {
        format!(
            "{}\n",
            json!({"type":kind,"object":{"metadata":{"name":"widget","resourceVersion":rv}}})
        )
    };
    let check = async {
        let (_, _, mut scan) = incoming.recv().await.unwrap();
        scan.send_data((end("8") + &event("MODIFIED", "9")).into(), true)
            .unwrap();
        assert_eq!(keys.recv().await.unwrap().1, "widget");
        let (_, uri, mut live) = incoming.recv().await.unwrap();
        assert!(uri.query().unwrap().ends_with("resourceVersion=9"));
        live.send_data(event("DELETED", "10").into(), false)
            .unwrap();
        assert_eq!(keys.recv().await.unwrap().1, "widget");
        assert!(incoming.is_empty());
    };
    tokio::select! {
        result = run => panic!("unexpected controller exit: {result:?}"),
        result = timeout(Duration::from_secs(5), check) => result.unwrap(),
    }
}

#[tokio::test]
async fn explicit_cells_watch_only_distinct_selected_cells() {
    let (client, mut incoming) = cell_server("selected-cells").await;
    let api = Api::<Object>::new(&client, "demo.tenon.io/v1", "widgets");
    let (tx, mut events) = mpsc::unbounded_channel();
    let inf = Informer::start_cells(api, [7, 3, 7], "", "", tx);
    timeout(Duration::from_secs(5), async {
        let mut streams = std::collections::HashMap::new();
        for _ in 0..2 {
            let (scope, uri, stream) = incoming.recv().await.unwrap();
            assert_eq!(uri.path(), "/apis/demo.tenon.io/v1/widgets");
            streams.insert(scope, stream);
        }
        // A slow cell must not delay publication of the other cell's hosts.
        let meta = json!({"name":"host", "resourceVersion":"9"});
        let event = json!({"type":"ADDED", "tenantUID":"a", "object":{"metadata":meta}});
        streams
            .get_mut("cell/7")
            .unwrap()
            .send_data(format!("{event}\n{}", end("9")).into(), false)
            .unwrap();
        let key = events.recv().await.unwrap();
        assert_eq!(key, ("a:".into(), "host".into()));
        assert_eq!(inf.get(&key).unwrap().metadata.namespace, "a:");
        assert!(timeout(Duration::ZERO, inf.synced()).await.is_err());
        streams
            .get_mut("cell/3")
            .unwrap()
            .send_data(end("1").into(), false)
            .unwrap();
        inf.synced().await;
        assert_eq!(inf.revision(), 0);
        assert!(incoming.try_recv().is_err());
        // Cell 3 did not identify its membership. Matching absent headers
        // cannot attest that the same tenants are still in the stream.
        streams
            .get_mut("cell/3")
            .unwrap()
            .send_data(Bytes::new(), true)
            .unwrap();
        let (scope, uri, _) = incoming.recv().await.unwrap();
        assert_eq!(scope, "cell/3");
        assert!(uri.query().unwrap().contains("sendInitialEvents=true"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fleet_sync_resume_and_relist_are_per_stream() {
    let (client, mut incoming) = cell_server("cells").await;
    let api = Api::<Object>::new(&client.workloads(), "demo.tenon.io/v1", "widgets");
    assert!(
        Controller::new(&api)
            .run(async |_, _, _| Ok(()))
            .await
            .is_err()
    );
    let widgets = |uid| Api::<Object>::new(&client.tenant(uid), "demo.tenon.io/v1", "widgets");
    assert!(
        Controller::new(&widgets("a"))
            .watch(&widgets("b"), |_, _| {})
            .run(async |_, _, _| Ok(()))
            .await
            .is_err()
    );
    let (tx, mut events) = mpsc::unbounded_channel();
    let inf = Informer::start(api, "ns", "color=red", tx);
    let key = |uid: &str| (format!("{uid}:ns"), "same".to_string());
    timeout(Duration::from_secs(5), async {
        let (scope, uri, mut discovery) = incoming.recv().await.unwrap();
        assert_eq!(scope, "platform");
        assert_eq!(uri.path(), "/tenon/cells");
        discovery
            .send_data(Bytes::from_static(br#"{"cells":[0,7]}"#), true)
            .unwrap();
        let mut streams = std::collections::HashMap::new();
        for _ in 0..3 {
            let (scope, uri, stream) = incoming.recv().await.unwrap();
            assert_eq!(uri.path(), "/apis/demo.tenon.io/v1/namespaces/ns/widgets");
            assert!(uri.query().unwrap().contains("labelSelector=color%3Dred"));
            streams.insert(scope, stream);
        }
        for (scope, uid, rv) in [
            ("platform", "", "900"),
            ("cell/0", "a", "80"),
            ("cell/7", "b", "2"),
        ] {
            let meta = json!({"name":"same", "namespace":"ns", "resourceVersion":rv});
            let mut event = json!({"type":"ADDED", "object":{"metadata":meta}});
            if !uid.is_empty() {
                event["tenantUID"] = uid.into();
            }
            let stream = streams.get_mut(scope).unwrap();
            stream
                .send_data(format!("{event}\n").into(), false)
                .unwrap();
            if uid == "b" {
                assert!(timeout(Duration::ZERO, inf.synced()).await.is_err());
            }
            stream.send_data(end(rv).into(), uid == "b").unwrap();
            assert_eq!(events.recv().await.unwrap(), key(uid));
        }
        inf.synced().await;
        assert_eq!(inf.keys().len(), 3);
        assert_eq!(inf.revision(), 0);

        // Only cell 7 disconnected. Resume from its own bookmark, then expire it.
        let (scope, uri, mut stream) = incoming.recv().await.unwrap();
        assert_eq!(scope, "cell/7");
        assert!(uri.query().unwrap().ends_with("resourceVersion=2"));
        stream
            .send_data(
                Bytes::from_static(b"{\"type\":\"ERROR\",\"object\":{\"code\":410}}\n"),
                true,
            )
            .unwrap();
        let (scope, uri, mut stream) = incoming.recv().await.unwrap();
        assert_eq!(scope, "cell/7");
        assert!(uri.query().unwrap().contains("sendInitialEvents=true"));
        assert!(inf.get(&key("b")).is_some());
        stream.send_data(end("3").into(), false).unwrap();
        assert_eq!(events.recv().await.unwrap(), key("b"));
        assert!(inf.get(&key("b")).is_none());
        assert!(inf.get(&key("a")).is_some());
        // The disconnect lost cell 0's terminal 410. A changed membership token
        // must force a fresh snapshot before the resumed stream can be consumed.
        streams
            .get_mut("cell/0")
            .unwrap()
            .send_data(Bytes::new(), true)
            .unwrap();
        let (scope, uri, _resumed) = incoming.recv().await.unwrap();
        assert_eq!(scope, "cell/0");
        assert!(uri.query().unwrap().ends_with("resourceVersion=80"));
        let (scope, uri, mut fresh) = incoming.recv().await.unwrap();
        assert_eq!(scope, "cell/0");
        assert!(uri.query().unwrap().contains("sendInitialEvents=true"));
        fresh.send_data(end("80").into(), false).unwrap();
        assert_eq!(events.recv().await.unwrap(), key("a"));
        assert!(inf.get(&key("a")).is_none());
        assert!(inf.get(&key("")).is_some());
        assert!(events.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_tenant_mtls_shares_objects_with_delegated_requests() {
    let Some((srv, admin)) = server("direct") else {
        return;
    };
    let d = srv.1.join("customer");
    std::fs::create_dir(&d).unwrap();
    certs(&d);
    let spec = json!({"clientCA": std::fs::read_to_string(d.join("ca.crt")).unwrap()});
    ready(&admin).await;
    let tenants = Api::<Obj>::new(&admin, "tenon.io/v1", "tenontenants");
    let tenant = obj("tenon.io/v1", "TenonTenant", "", "customer", spec);
    let uid = tenants.create("", &tenant).await.unwrap().metadata.uid;
    let delegated = admin.tenant(&uid);
    let widgets = setup(&delegated).await;
    let rule =
        json!({"apiGroups":["demo.tenon.io"], "resources":["widgets"], "verbs":["get","watch"]});
    for (resource, grant) in [
        (
            "tenonroles",
            json!({"metadata":{"name":"reader"}, "rules":[rule]}),
        ),
        (
            "tenonrolebindings",
            json!({"metadata":{"name":"reader"}, "roleRef":{"name":"reader"},
                "subjects":[{"kind":"User", "name":"mtls:admin"}]}),
        ),
    ] {
        Api::<Object>::new(&delegated, "tenon.io/v1", resource)
            .create("", &serde_json::from_value(grant).unwrap())
            .await
            .unwrap();
    }
    let created = widgets.create("ns", &widget("one", "red")).await.unwrap();

    let mut cfg = Config::load(&srv.1.join("client.toml").to_string_lossy()).unwrap();
    cfg.cert = d.join("admin.crt").display().to_string();
    cfg.key = d.join("admin.key").display().to_string();
    let direct = Client::new(&cfg).unwrap().tenant(&uid);
    let api = Api::<Obj>::new(&direct, "demo.tenon.io/v1", "widgets");
    let mut watch = api.watch("ns", "color=red", "", false).await.unwrap();
    let Event::Added(o) = watch.next().await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.metadata.uid, created.metadata.uid);
    let key = ("ns".into(), "one".into());
    let read = direct.begin().get(&api, &key).await.unwrap().unwrap();
    assert_eq!(read.metadata.uid, created.metadata.uid);
    let wrong = direct.tenant("other");
    let err = wrong
        .call::<Value>(Method::GET, "/apis", "", Bytes::new())
        .await
        .unwrap_err();
    assert_eq!(err.code, 403);

    for bad in ["", "..", "*", "a/b", "a?x", "a#x", "%61"] {
        let err = admin
            .tenant(bad)
            .call::<Value>(Method::GET, "/apis", "", Bytes::new())
            .await
            .unwrap_err();
        assert_eq!((err.code, err.reason.as_str()), (0, "BadRequest"), "{bad}");
    }
}

#[tokio::test]
async fn fleet_informer_routes_duplicate_names_and_forgets_removed_tenants() {
    let Some((srv, admin)) = server_with_cells("fleet", 2) else {
        return;
    };
    ready(&admin).await;
    let mut cfg = Config::load(&srv.1.join("client.toml").to_string_lossy()).unwrap();
    cfg.fleet = true;
    let client = Client::new(&cfg).unwrap();
    let tenants = Api::<Obj>::new(&client, "tenon.io/v1", "tenontenants");
    let mut keys = Vec::new();
    for color in ["platform", "red", "blue", "private"] {
        let (uid, scoped) = if color == "platform" {
            (String::new(), client.platform())
        } else {
            let spec = json!({"cell":u32::from(color != "red")});
            let t = tenants
                .create("", &obj("tenon.io/v1", "TenonTenant", "", color, spec))
                .await
                .unwrap();
            let uid = t.metadata.uid;
            let scoped = client.tenant(&uid);
            (uid, scoped)
        };
        setup_widgets(&scoped, color != "private")
            .await
            .create("ns", &widget("same", color))
            .await
            .unwrap();
        keys.push((format!("{uid}:ns"), String::from("same")));
    }
    assert_eq!(client.cells().await.unwrap(), [0, 1]);
    let cell = client.cell(1);
    let path = "/apis/demo.tenon.io/v1/widgets";
    let list: Value = cell
        .call(Method::GET, path, "", Bytes::new())
        .await
        .unwrap();
    assert_eq!(list["kind"], "ScopedList");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        list["items"][0]["object"]["metadata"]["labels"]["color"],
        "blue"
    );
    let mut watch = Api::<Obj>::new(&cell, "demo.tenon.io/v1", "widgets")
        .watch("", "color=blue", "", false)
        .await
        .unwrap();
    assert!(watch.membership.is_some());
    assert!(watch.next().await.is_err());
    let (uid, Event::Added(o)) = watch.next_scoped().await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.metadata.namespace, "ns");
    assert_eq!(format!("{}:ns", uid.unwrap()), keys[2].0);
    drop(watch);
    let api = Api::<Obj>::new(&client.workloads(), "demo.tenon.io/v1", "widgets");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let inf = Informer::start(api.clone(), "", "", tx);
    timeout(Duration::from_secs(10), inf.synced())
        .await
        .unwrap();
    assert_eq!(inf.keys().len(), 3);
    assert!(inf.get(&keys[3]).is_none());
    for (key, color) in keys.iter().zip(["platform", "red", "blue"]) {
        assert_eq!(inf.get(key).unwrap().metadata.labels["color"], color);
    }
    let workload = client.workloads();
    let (red, ns) = workload.resolve_namespace(&keys[1].0).unwrap();
    let (blue, _) = workload.resolve_namespace(&keys[2].0).unwrap();
    let widgets = |c: &Client| Api::<Obj>::new(c, "demo.tenon.io/v1", "widgets");
    let mut txn = red.begin();
    let key = (ns.to_owned(), "same".to_owned());
    let own = txn.get(&widgets(&red), &key).await.unwrap().unwrap();
    assert_eq!(own.metadata.labels["color"], "red");
    assert!(txn.get(&widgets(&blue), &key).await.is_err());
    assert!(txn.delete(&widgets(&blue), &key).is_err());
    txn.commit().await.unwrap();
    api.patch(&keys[1].0, "same", MERGE_PATCH, &json!({"spec":{"size":2}}))
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while inf.get(&keys[1]).unwrap().spec["size"] != 2 {
            rx.recv().await.unwrap();
        }
        tenants.delete("", "red", "", "").await.unwrap();
        while inf.get(&keys[1]).is_some() {
            rx.recv().await.unwrap();
        }
    })
    .await
    .unwrap();
    for i in [0, 2] {
        assert_eq!(api.get(&keys[i].0, "same").await.unwrap().spec["size"], 1);
        assert!(inf.get(&keys[i]).is_some());
    }
}

#[tokio::test]
async fn slow_gets_share_hedges_but_can_still_retry_a_rejection() {
    let d = temp_dir("hedges");
    certs(&d);
    let accept = acceptor(&d);
    let mut servers = Vec::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    for id in 0..2 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        servers.push(listener.local_addr().unwrap().to_string());
        let (accept, tx) = (accept.clone(), tx.clone());
        tokio::spawn(async move {
            let tls = accept
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut conn = h2::server::handshake(tls).await.unwrap();
            while let Some(Ok((req, reply))) = conn.accept().await {
                assert!(!req.headers().contains_key("tenon-scope"));
                let path = req.uri().path_and_query().unwrap().to_string();
                tx.send((id, path, reply)).unwrap();
            }
        });
    }
    let c = Client::new(&Config {
        servers,
        connections: 2,
        server_name: "localhost".into(),
        ca: d.join("ca.crt").display().to_string(),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(d).unwrap();
    let get = |path: &'static str| {
        let c = c.tenant("test-uid");
        tokio::spawn(async move { c.call::<Value>(Method::GET, path, "", Bytes::new()).await })
    };
    let respond = |mut reply: h2::server::SendResponse<Bytes>, status, body: &'static [u8]| {
        let mut r = hyper::Response::builder().status(status);
        if status == 503 {
            r = r.header("retry-after", "0");
        }
        reply
            .send_response(r.body(()).unwrap(), false)
            .unwrap()
            .send_data(Bytes::from_static(body), true)
            .unwrap();
    };
    timeout(Duration::from_secs(5), async {
        // Two simultaneous GETs can still each race a different peer.
        let mut held = Vec::new();
        for path in ["/a", "/b"] {
            let call = get(path);
            let (a, _, first) = rx.recv().await.unwrap();
            let (b, _, second) = rx.recv().await.unwrap();
            assert_ne!(a, b);
            held.push((call, first, second));
        }
        let slow = get("/slow?key=a%2Fb");
        let (peer, original, _stalled) = rx.recv().await.unwrap();
        assert_eq!(original, "/tenants/test-uid/slow?key=a%2Fb");
        let rejected = get("/rejected");
        let (from, _, first) = rx.recv().await.unwrap();
        assert!(
            timeout(Duration::from_millis(250), rx.recv())
                .await
                .is_err()
        );

        // Neither waiter has sent a duplicate. An explicit rejection still
        // qualifies for a fast retry without waiting for a speculative slot.
        respond(
            first,
            503,
            br#"{"kind":"Status","status":"Failure","code":503,"reason":"ServiceUnavailable"}"#,
        );
        let (to, path, retry) = rx.recv().await.unwrap();
        assert_eq!(path, "/tenants/test-uid/rejected");
        assert_ne!(from, to);
        respond(retry, 200, b"{}");
        rejected.await.unwrap().unwrap();
        assert_eq!(c.retry_stats().wait_ms, 0);

        // Cancellation frees capacity for a GET whose original never replies.
        held[0].0.abort();
        let (other, path, hedge) = rx.recv().await.unwrap();
        assert_eq!(path, original);
        assert_ne!(peer, other);
        respond(hedge, 200, b"{}");
        slow.await.unwrap().unwrap();
        assert_eq!(c.retry_stats().retries, 1);
        assert_eq!(c.retry_stats().hedges, 3);
        let (call, first, _hedge) = held.pop().unwrap();
        respond(first, 200, b"{}");
        call.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_patch_reroutes_once_before_backoff_and_slow_get_hedges() {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let d = temp_dir("reroute");
    certs(&d);
    let accept = acceptor(&d);
    let mut servers = Vec::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let attempts = Arc::new(AtomicUsize::new(0));
    for id in 0..2 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        servers.push(listener.local_addr().unwrap().to_string());
        let (accept, tx, attempts) = (accept.clone(), tx.clone(), attempts.clone());
        tokio::spawn(async move {
            loop {
                let tls = accept
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let (tx, attempts) = (tx.clone(), attempts.clone());
                let service = hyper::service::service_fn(move |req: hyper::Request<_>| {
                    let mut r = hyper::Response::builder();
                    let mut body = "";
                    let mut stall = false;
                    if req.method() == Method::GET {
                        tx.send(id).unwrap();
                        stall = attempts.fetch_add(1, Ordering::Relaxed) == 0;
                        body = "{}";
                    } else if req.method() == Method::PATCH {
                        tx.send(id).unwrap();
                        if req.uri().path() == "/ambiguous" {
                            r = r.status(503).header("retry-after", "0");
                            body = r#"{"reason":"ServiceUnavailable"}"#;
                        } else if matches!(attempts.fetch_add(1, Ordering::Relaxed), 0 | 2 | 3) {
                            r = r.status(503).header("retry-after", "0");
                            body = r#"{"kind":"Status","status":"Failure","code":503,"reason":"ServiceUnavailable"}"#;
                        } else {
                            body = "{}";
                        }
                    }
                    async move {
                        if stall {
                            return std::future::pending().await;
                        }
                        r.body(http_body_util::Full::new(Bytes::from(body)))
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service),
                );
            }
        });
    }
    let c = Client::new(&Config {
        servers,
        connections: 4,
        server_name: "localhost".into(),
        ca: d.join("ca.crt").display().to_string(),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(d).unwrap();
    c.warm_connections().await.unwrap();
    for (retries, wait_ms) in [(1, 0), (3, 25)] {
        c.call::<Value>(
            Method::PATCH,
            "/object",
            MERGE_PATCH,
            Bytes::from_static(b"{}"),
        )
        .await
        .unwrap();
        assert_ne!(rx.try_recv().unwrap(), rx.try_recv().unwrap());
        assert_eq!(c.retry_stats().retries, retries);
        assert_eq!(c.retry_stats().wait_ms, wait_ms);
    }
    rx.try_recv().unwrap(); // Third attempt of the second PATCH.
    let err = c
        .call::<Value>(
            Method::PATCH,
            "/ambiguous",
            MERGE_PATCH,
            Bytes::from_static(b"{}"),
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("may or may not have been applied"));
    assert_eq!(c.retry_stats().retries, 3);
    rx.try_recv().unwrap();
    assert!(rx.try_recv().is_err());
    assert_eq!(c.retry_stats().hedges, 0);

    attempts.store(0, Ordering::Relaxed);
    let get = c.call::<Value>(Method::GET, "/object", "", Bytes::new());
    timeout(Duration::from_secs(3), get).await.unwrap().unwrap();
    assert_ne!(rx.try_recv().unwrap(), rx.try_recv().unwrap());
    assert_eq!(c.retry_stats().hedges, 1);
    assert_eq!(c.retry_stats().retries, 3);
}

/// Once a peer has read the mutation, neither a lost reply nor an intermediary's
/// generic 503 proves it didn't commit. Never issue another request in either case.
#[tokio::test]
async fn ambiguous_writes_are_not_replayed() {
    let d = temp_dir("ambiguous");
    certs(&d);
    let accept = acceptor(&d);
    for (status, body) in [
        (None, ""),
        (None, "reset"),
        (Some(503), ""),
        (Some(503), r#"{"reason":"ServiceUnavailable"}"#), // no Retry-After
        (
            Some(504),
            r#"{"reason":"Timeout","message":"request may or may not have been applied"}"#,
        ),
        (Some(200), ""),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = Client::new(&Config {
            servers: vec![listener.local_addr().unwrap().to_string()],
            server_name: "localhost".into(),
            ca: d.join("ca.crt").display().to_string(),
            ..Default::default()
        })
        .unwrap();
        let accept = accept.clone();
        let server = tokio::spawn(async move {
            let tls = accept
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut h2 = h2::server::handshake(tls).await.unwrap();
            let (mut req, mut reply) = h2.accept().await.unwrap().unwrap();
            let drive = tokio::spawn(async move {
                assert!(h2.accept().await.is_none());
            });
            assert_eq!(req.body_mut().data().await.unwrap().unwrap(), "{}");
            if let Some(code) = status {
                let r = hyper::Response::builder().status(code).body(()).unwrap();
                let mut stream = reply.send_response(r, body.is_empty()).unwrap();
                if !body.is_empty() {
                    stream
                        .send_data(Bytes::from_static(body.as_bytes()), true)
                        .unwrap();
                }
            } else if body == "reset" {
                reply.send_reset(h2::Reason::CANCEL);
            } else {
                drive.abort();
            }
            drive.abort_handle()
        });
        let write = c.call::<Value>(
            Method::PATCH,
            "/object",
            MERGE_PATCH,
            Bytes::from_static(b"{}"),
        );
        let e = timeout(Duration::from_secs(3), write)
            .await
            .unwrap()
            .unwrap_err();
        let drive = server.await.unwrap();
        drive.abort();
        if body == "reset" {
            assert_eq!((e.code, e.reason.as_str()), (0, "Unavailable"));
            assert!(e.message.contains("RST_STREAM CANCEL"), "{e}");
        }
        assert!(
            e.message.contains("may or may not have been applied"),
            "{e}"
        );
        assert_eq!(c.retry_stats().retries, 0);
    }
    std::fs::remove_dir_all(d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_under_writes() {
    let Ok(bin) = std::env::var("TENON_BIN") else {
        return;
    };
    let d = temp_dir("restart");
    certs(&d);
    let addr = format!("127.0.0.1:{}", free_port());
    let args = [
        "node",
        "--listen",
        &addr,
        "--cert",
        "server.crt",
        "--key",
        "server.key",
        "--client-ca",
        "ca.crt",
        "--data",
        "data",
        "--shutdown-mode",
        "restart",
        "--cores",
        "1",
    ];
    let mut srv = start(&bin, &d, &args);
    let cfg = Config {
        servers: vec![addr.clone()],
        server_name: "localhost".into(),
        ca: d.join("ca.crt").display().to_string(),
        cert: d.join("admin.crt").display().to_string(),
        key: d.join("admin.key").display().to_string(),
        ..Default::default()
    };
    let c = Client::new(&cfg).unwrap();
    ready(&c).await;
    let api = setup(&c).await;
    let (changes, _pending) = mpsc::unbounded_channel();
    let inf = Informer::start(api.clone(), "ns", "color=red", changes);
    timeout(Duration::from_secs(10), inf.synced())
        .await
        .unwrap();
    for round in 0..3 {
        let mut tasks = vec![];
        let (tx, mut rx) = mpsc::channel(16);
        for i in 0..16 {
            let api = api.clone();
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                let name = format!("w-{round}-{i}");
                api.create("ns", &widget(&name, "red")).await.unwrap();
                tx.send(()).await.unwrap();
                drop(tx);
                for size in 2..16 {
                    let old = api.get("ns", &name).await.unwrap();
                    assert_eq!(old.spec["size"], size - 1);
                    // A replay after commit would conflict on the stale version.
                    let patch = json!({"metadata":{"resourceVersion":old.metadata.resource_version},"spec":{"size":size}});
                    api.patch("ns", &name, MERGE_PATCH, &patch).await.unwrap();
                }
                assert_eq!(api.get("ns", &name).await.unwrap().spec["size"], 15);
            }));
        }
        drop(tx);
        while rx.recv().await.is_some() {}
        // Race new HTTP/2 handshakes and the already multiplexed PATCHes with SIGTERM.
        for i in 0..16 {
            let cold = Client::new(&cfg).unwrap();
            tasks.push(tokio::spawn(async move {
                let api = Api::new(&cold, "demo.tenon.io/v1", "widgets");
                api.create("ns", &widget(&format!("cold-{round}-{i}"), "red"))
                    .await
                    .unwrap();
            }));
        }
        sh(&d, &format!("kill -TERM {}", srv.0.id()));
        let exit = timeout(Duration::from_secs(15), async {
            loop {
                if let Some(exit) = srv.0.try_wait().unwrap() {
                    break exit;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(exit.success());
        srv.0 = spawn(&bin, &d, &args);
        for t in tasks {
            t.await.unwrap();
        }
        // Let notifications queue across the restart. A bookmark past the last
        // write must cover every object, even on a reconnected watch.
        let marker = api
            .create("ns", &widget(&format!("end-{round}"), "blue"))
            .await
            .unwrap();
        let target = marker.metadata.resource_version.parse::<u64>().unwrap();
        timeout(Duration::from_secs(15), async {
            while inf.revision() < target {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(inf.keys().len(), (round + 1) * 32);
        for i in 0..16 {
            let key = ("ns".into(), format!("w-{round}-{i}"));
            assert_eq!(inf.get(&key).unwrap().spec["size"], 15);
        }
    }
    assert!(c.retry_stats().http_503 > 0, "missed the restart window");
}

#[tokio::test]
async fn conditional_writes() {
    let Some((_srv, c)) = server("conditional") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    let key = ("ns".into(), "a".into());
    let mut tx = c.begin();
    assert!(tx.get(&api, &key).await.unwrap().is_none());
    tx.create(&api, &widget("a", "red")).unwrap();
    tx.patch(&api, &key, json!({"spec":{"size":2}})).unwrap();
    tx.commit().await.unwrap();

    let mut tx = c.begin();
    let red = tx.list(&api, "color", ["red"]).await.unwrap();
    assert_eq!(red[0].spec["size"], 2);
    tx.delete(&api, &key).unwrap();
    tx.create(&api, &widget("b", "blue")).unwrap();
    api.create("ns", &widget("other", "red")).await.unwrap();
    assert_eq!(tx.commit().await.unwrap_err().code, 409);

    // A peek ignores membership changes but still protects the candidate written.
    let mut tx = c.begin();
    let vals = tx
        .reads([
            Read::list(&api, "color", ["red"]).peek(),
            Read::get(&api, &("ns".into(), "b".into())),
        ])
        .await
        .unwrap();
    assert_eq!(vals[0].as_ref().unwrap().as_array().unwrap().len(), 2);
    assert!(vals[1].is_none());
    tx.delete(&api, &key).unwrap();
    api.patch("ns", "a", MERGE_PATCH, &json!({"spec":{"size":3}}))
        .await
        .unwrap();
    assert_eq!(tx.commit().await.unwrap_err().code, 409);
}

#[tokio::test(flavor = "multi_thread")]
async fn transactional_controller() {
    let Some((_srv, c)) = server("controller") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    api.create("ns", &widget("parent", "red")).await.unwrap();
    let (events, mut rx) = mpsc::unbounded_channel();
    let ctl = Controller::new(&api)
        .selector("color=red")
        .watch(&api, |m, q| q.push((m.namespace.clone(), "parent".into())))
        .selector("color=blue")
        .workers(2);
    let widgets = api.clone();
    let run = tokio::spawn(ctl.run(async move |key, tx, q| {
        assert_eq!(q.shard(), None);
        if key.1 == "timer" {
            // Cancel a read after it has joined a batch. Its late response must
            // neither fail the job nor become the result of the next get.
            let mut first = true;
            let cancel = std::future::poll_fn(|cx| {
                if std::mem::take(&mut first) {
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            });
            tokio::select! {
                biased;
                _ = cancel => {}
                _ = tx.list(&widgets, "bad-index", ["red"]) => panic!("cancelled read resumed"),
            }
        }
        let Some(o) = tx.get(&widgets, &key).await? else {
            events.send(key.1).unwrap();
            return Ok(());
        };
        assert_eq!(key.1, "parent");
        // Exercise both ordinary async wakeups and another round of batched reads.
        tokio::task::yield_now().await;
        let n = tx.list(&widgets, "color", ["blue"]).await?.len();
        if o.spec["size"] == 1 {
            // Change the object between read and commit. Even a side write must roll back.
            tx.create(&widgets, &widget("stale", "green"))?;
            widgets
                .patch("ns", "parent", MERGE_PATCH, &json!({"spec":{"size":2}}))
                .await?;
            q.after(("ns".into(), "timer".into()), Duration::from_millis(10));
        }
        tx.patch(&widgets, &key, json!({"spec":{"count":n}}))
    }));
    let count = async |want: usize| {
        while api.get("ns", "parent").await.unwrap().spec["count"] != want {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(10), async {
        count(0).await;
        assert_eq!(rx.recv().await.as_deref(), Some("timer"));
        assert_eq!(api.get("ns", "stale").await.unwrap_err().code, 404);
        api.create("ns", &widget("child", "blue")).await.unwrap();
        count(1).await;
        api.delete("ns", "child", "", "").await.unwrap();
        count(0).await;
        api.delete("ns", "parent", "", "").await.unwrap();
        assert_eq!(rx.recv().await.as_deref(), Some("parent"));
    })
    .await
    .unwrap();
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn batched_controller_reads() {
    let Some((_srv, c)) = server("batches") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    api.create("ns", &widget("seed", "red")).await.unwrap();
    let (done, mut rx) = mpsc::unbounded_channel();
    let run = tokio::spawn(Controller::new(&api).run(async move |key, tx, q| {
        let seed = ("ns".to_string(), "seed".to_string());
        if key == seed {
            // Start the jobs together. One bad index must not fail its neighbors;
            // the rest exceed the server limit together but fit in two requests.
            for k in ["bad", "first", "second"] {
                q.push(("ns".into(), k.into()));
            }
            return Ok(());
        }
        if key.1 == "bad" {
            let err = tx.list(&api, "bad-index", ["red"]).await.unwrap_err();
            assert!((400..500).contains(&err.code), "{err}");
            assert!(tx.get(&api, &seed).await?.is_some());
        } else {
            let reads = (0..501).map(|i| Read::get(&api, if i == 500 { &seed } else { &key }));
            let rows = tx.reads(reads).await?;
            assert!(rows[..500].iter().all(Option::is_none));
            assert_eq!(rows[500].as_ref().unwrap()["metadata"]["name"], "seed");
        }
        done.send(key.1).unwrap();
        Ok(())
    }));
    let mut finished = Vec::new();
    timeout(Duration::from_secs(10), async {
        while finished.len() < 3 {
            let Some(k) = rx.recv().await else { break };
            finished.push(k);
        }
    })
    .await
    .unwrap();
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
    finished.sort();
    assert_eq!(finished, ["bad", "first", "second"]);
}

#[tokio::test]
async fn distributed_controller() {
    let Some((_srv, c)) = server("distributed") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    let trd: Api<Obj> = Api::new(&c, "tenon.io/v1", "tenonresourcedefinitions");
    trd.create(
        "",
        &obj(
            "tenon.io/v1",
            "TenonResourceDefinition",
            "",
            "keepalives.coordination.tenon.io",
            json!({"group":"coordination.tenon.io", "scope":"Cluster",
            "names":{"plural":"keepalives", "kind":"Keepalive"},
            "versions":[{"name":"v1alpha1", "served":true,"storage":true}]}),
        ),
    )
    .await
    .unwrap();
    let claims: Api<Obj> = Api::new(&c, "coordination.tenon.io/v1alpha1", "keepalives");
    let a = api.create("ns", &widget("a", "red")).await.unwrap();
    let shard: u32 = a.metadata.labels[SHARD].parse().unwrap();
    let claim = format!("demo.shard.{shard}");
    let controller = |e: &Election| {
        Controller::new(&api)
            .selector(&format!("{SHARD}={shard},color=red"))
            .distributed(e, "widgets")
    };

    timeout(Duration::from_secs(30), async {
        let first = Election::start(&c, "demo", "one").unwrap();
        let run = tokio::spawn(controller(&first).run(async move |key, _, q| {
            assert_eq!(q.shard(), Some(shard));
            if key.1 == "a" {
                q.push((key.0, "pending".into()));
                return Ok(());
            }
            q.after(key, Duration::from_secs(300));
            std::future::pending().await
        }));
        // An in-flight key invisible to a replay must survive the handoff.
        loop {
            if let Ok(o) = claims.get("", &claim).await {
                let state = &o.spec["state"]["widgets"];
                if state["pending"]["ns/pending"] == 0 && state["cursors"]["widgets"].is_string() {
                    break;
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
        first.shutdown().await;
        run.await.unwrap().unwrap();
        let second = Election::start(&c, "demo", "two").unwrap();
        let widgets = api.clone();
        let run = tokio::spawn(controller(&second).run(async move |key, tx, q| {
            assert_eq!(key.1, "pending");
            assert_eq!(q.shard(), Some(shard));
            tx.create(&widgets, &widget("child", "blue"))
        }));
        loop {
            if let Ok(o) = api.get("ns", "child").await {
                assert_eq!(o.metadata.labels[SHARD], shard.to_string());
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        second.shutdown().await;
        run.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cached_controller() {
    let Some((_srv, c)) = server("cached-controller") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    api.create("ns", &widget("a", "red")).await.unwrap();
    let cache = Controller::cached(&api, "color=red");
    let (inf, kick) = (cache.inf.clone(), cache.kick.clone());
    let dependent = Arc::new(Notify::new());
    let (events, mut rx) = mpsc::unbounded_channel();
    let widgets = api.clone();
    let run = tokio::spawn(cache.run(
        2,
        Duration::from_secs(60),
        vec![dependent.clone()],
        move |o| {
            let (api, events) = (widgets.clone(), events.clone());
            async move {
                let name = "demo.tenon.io/controller";
                let phase = finalizer(&api, &*o, name).await.unwrap();
                if phase == Finalizer::Deleting {
                    remove_finalizer(&api, &*o, name).await.unwrap();
                }
                events.send(phase).unwrap();
            }
        },
    ));
    timeout(Duration::from_secs(10), async {
        assert_eq!(rx.recv().await, Some(Finalizer::Pending));
        assert_eq!(rx.recv().await, Some(Finalizer::Live));
        let key = ("ns".into(), "a".into());
        assert_eq!(
            inf.get(&key).unwrap().metadata.finalizers,
            ["demo.tenon.io/controller"]
        );
        kick.notify_one();
        assert_eq!(rx.recv().await, Some(Finalizer::Live));
        api.delete("ns", "a", "", "").await.unwrap();
        assert_eq!(rx.recv().await, Some(Finalizer::Deleting));
        while inf.get(&key).is_some() {
            dependent.notified().await;
        }
        assert_eq!(api.get("ns", "a").await.unwrap_err().code, 404);
    })
    .await
    .unwrap();
    run.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn crud_and_watch() {
    let Some((_srv, c)) = server("crud") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;

    let a = api.create("ns", &widget("a", "red")).await.unwrap();
    assert!(!a.metadata.uid.is_empty());
    let e = api.create("ns", &widget("a", "red")).await.unwrap_err();
    assert_eq!(e.code, 409, "{e}");
    let rv = a.metadata.resource_version;
    api.create("ns", &widget("b", "blue")).await.unwrap();
    api.create("ns", &widget("ready", "red")).await.unwrap();

    let mut w = api.watch("ns", "color=red", &rv, false).await.unwrap();
    let mut expect = async |want: &str| {
        let mut bookmark = None;
        let got = timeout(Duration::from_secs(10), async {
            loop {
                match w.next().await.unwrap().expect("watch ended") {
                    Event::Added(o) => break format!("added {}", o.metadata.name),
                    Event::Modified(o) => {
                        break format!("modified {} {}", o.metadata.name, o.spec["size"]);
                    }
                    Event::Deleted(m) => break format!("deleted {}", m.name),
                    Event::Bookmark(m) => bookmark = Some(m.resource_version),
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("watch from {rv} timed out waiting for {want}; last bookmark: {bookmark:?}")
        });
        assert_eq!(got, want);
    };
    // Headers can arrive before catch-up, which only sees the latest state per key.
    // Wait for the red marker before making consecutive changes to a.
    expect("added ready").await;
    let p = api
        .patch("ns", "a", MERGE_PATCH, &json!({"spec": {"size": 2}}))
        .await
        .unwrap();
    assert_eq!(p.spec["size"], 2);
    let r = api.get("ns", "a").await.unwrap();
    assert_eq!(r.spec["size"], 2);
    let r = api
        .patch("ns", "a", MERGE_PATCH, &json!({"spec": {"size": 3}}))
        .await
        .unwrap();
    assert_eq!(r.spec["size"], 3);
    let e = api
        .delete("ns", "a", "", &p.metadata.resource_version)
        .await
        .unwrap_err();
    assert_eq!(e.code, 409, "{e}");
    api.delete("ns", "a", &r.metadata.uid, "").await.unwrap();
    assert_eq!(api.get("ns", "a").await.unwrap_err().code, 404);

    expect("modified a 2").await;
    expect("modified a 3").await;
    expect("deleted a").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn informer_retries_incomplete_initial_state() {
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Serialize, Deserialize)]
    #[serde(try_from = "Obj")]
    struct Typed(Obj);
    impl TryFrom<Obj> for Typed {
        type Error = &'static str;
        fn try_from(obj: Obj) -> Result<Self, Self::Error> {
            static FIRST: AtomicBool = AtomicBool::new(true);
            if FIRST.swap(false, Ordering::Relaxed) {
                return Err("injected decode failure");
            }
            Ok(Self(obj))
        }
    }
    impl Resource for Typed {
        fn meta(&self) -> &Meta {
            self.0.meta()
        }
    }

    let Some((_srv, c)) = server("incomplete") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    api.create("ns", &widget("old", "red")).await.unwrap();
    api.create("ns", &widget("gone", "red")).await.unwrap();
    // Lose a worker mid-replay, before it can checkpoint the closing bookmark.
    let mut worker = api.watch("ns", "", "", false).await.unwrap();
    assert!(matches!(
        worker.next().await.unwrap(),
        Some(Event::Added(_))
    ));
    api.delete("ns", "gone", "", "").await.unwrap();
    api.delete("ns", "old", "", "").await.unwrap();
    let replacement = api.create("ns", &widget("old", "red")).await.unwrap();
    drop(worker);
    let typed = Api::<Typed>::new(&c, "demo.tenon.io/v1", "widgets");
    let (tx, _rx) = mpsc::unbounded_channel();
    let inf = Informer::start(typed, "ns", "", tx);
    timeout(Duration::from_secs(10), inf.synced())
        .await
        .unwrap();
    let key = ("ns".into(), "old".into());
    assert_eq!(inf.keys(), std::slice::from_ref(&key));
    assert_eq!(inf.get(&key).unwrap().meta().uid, replacement.metadata.uid);
}

#[tokio::test(flavor = "multi_thread")]
async fn informer() {
    let Some((_srv, c)) = server("informer") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    api.create("ns", &widget("old", "red")).await.unwrap();
    api.create("ns", &widget("other", "blue")).await.unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let inf = Informer::start(api.clone(), "", "color=red", tx);
    inf.synced().await;
    assert_eq!(inf.keys(), [("ns".to_string(), "old".to_string())]);
    assert_eq!(rx.recv().await.unwrap().1, "old");

    api.create("ns", &widget("new", "red")).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().1, "new");
    // Leaving the selector removes it from the cache.
    let unlabel = json!({"metadata": {"labels": {"color": "blue"}}});
    api.patch("ns", "old", MERGE_PATCH, &unlabel).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().1, "old");
    assert!(inf.get(&("ns".into(), "old".into())).is_none());
    api.delete("ns", "new", "", "").await.unwrap();
    assert_eq!(rx.recv().await.unwrap().1, "new");
    assert!(inf.keys().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_watch_and_transactions() {
    let Some((_srv, c)) = server("txn") else {
        return;
    };
    ready(&c).await;
    let api = setup(&c).await;
    let a = api.create("ns", &widget("a", "red")).await.unwrap();
    let rv = a.metadata.resource_version.clone();

    // A metadata-only watch-list: the object without its spec, then the end of the replay.
    let mut w = api.watch("ns", "", "", true).await.unwrap();
    let Event::Added(o) = w.next().await.unwrap().unwrap() else {
        panic!("no add")
    };
    assert_eq!(
        (o.kind.as_str(), o.metadata.name.as_str()),
        ("PartialObjectMetadata", "a")
    );
    assert_eq!(o.spec, Value::Null);
    while !w.next().await.unwrap().unwrap().initial_end() {}

    let key = |name: &str| json!({"apiVersion": "demo.tenon.io/v1", "resource": "widgets", "namespace": "ns", "name": name});
    let r = c.transaction(&json!({"reads": [key("a"), key("b")]})).await;
    let r = r.unwrap();
    assert_eq!(r["reads"][0]["resourceVersion"], json!(rv));
    assert_eq!(r["reads"][0]["object"]["spec"]["size"], 1);
    assert_eq!(r["reads"][1], json!({"resourceVersion": "0"}));
    // Writes on condition that a is unchanged and b absent: once, then 409.
    let mut cond = key("a");
    cond["resourceVersion"] = json!(rv);
    let mut create = key("b");
    create["verb"] = json!("create");
    create["object"] = serde_json::to_value(widget("b", "blue")).unwrap();
    let mut patch = key("a");
    patch["verb"] = json!("patch");
    patch["patch"] = json!({"spec": {"size": 2}});
    let t = json!({"reads": [cond, key("b")], "writes": [create, patch]});
    let r = c.transaction(&t).await.unwrap();
    assert_eq!(r["writes"][1]["object"]["spec"]["size"], 2);
    let e = c.transaction(&t).await.unwrap_err();
    assert_eq!(e.code, 409, "{e}");
    assert!(e.message.starts_with("reads["), "{e}");

    let mut seen = Vec::new();
    while seen.len() < 2 {
        match w.next().await.unwrap().unwrap() {
            Event::Added(o) | Event::Modified(o) => {
                assert_eq!(o.spec, Value::Null);
                seen.push(o.metadata.name);
            }
            _ => {}
        }
    }
    seen.sort();
    assert_eq!(seen, ["a", "b"]);
}
