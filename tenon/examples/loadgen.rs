//! HTTP/2 + mTLS load generator for `tenon node`.
//! cargo run --release --example loadgen -- --addr 127.0.0.1:6443 --ca ca.crt \
//! --cert client.crt --key client.key --mode create --concurrency 16 --total 10000 --size 1024
//! `--server A[:P],B[:P],...` (or `--addr` for one) spreads connections round-robin across nodes in
//! a cluster. `--connections` sets connections per address; `--server-name` overrides the TLS name.
//! `--cell N` runs in a temporary tenant in that cell, instead of on the platform.
//! `--tenant UID` uses an existing tenant. Each driver owns its namespace and type.
//! `--seconds N` offers work for a fixed duration instead of a fixed `--total`.
//! `--rate N` with `--seconds` schedules N operations/s, counting queue time in latency.
//! `--objects per-worker` patches a distinct key per worker and checks the final values.
//! `--server-pid p1,p2,...` reports per-process CPU and /proc/<pid>/io deltas for the
//! measured phase (utime+stime from /proc, USER_HZ=100).
//! Modes: create, get, update, patch, full-patch, indexed-patch, watch, list.
//! Each run makes its own TenonNamespace and namespaced Widget type.
//! Watch: W watchers start at resourceVersion=0; after all have response headers, one writer creates
//! `--total` objects. `spec.sent_ns` is the writer's monotonic clock just before the POST, so the
//! reported latency is create-send -> event-receipt. Every watcher counts distinct object indices,
//! so missed and duplicate events are checked explicitly.

mod common;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tenon::repl::Rng;
use tenon_client::{Meta, Object};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const JSON: &str = "application/json";
const NS: &str = "/apis/tenon.io/v1/tenonnamespaces";
const TRD: &str = "/apis/tenon.io/v1/tenonresourcedefinitions";
const TENANTS: &str = "/apis/tenon.io/v1/tenontenants";

static OPS: AtomicU64 = AtomicU64::new(0);
static FIRST_ERROR: std::sync::Once = std::sync::Once::new();

// A shared arrival clock, independent of completions. When every worker is
// busy the next arrival waits in the counter, not in an unbounded task queue.
struct Arrivals {
    rate: u64,
    total: u64,
    next: AtomicU64,
}

impl Arrivals {
    fn new(rate: u64, seconds: u64) -> Result<Self, String> {
        let total =
            rate.checked_mul(seconds).filter(|n| *n > 0).ok_or("invalid --rate or --seconds")?;
        Ok(Self { rate, total, next: AtomicU64::new(0) })
    }

    fn due(&self) -> Option<Duration> {
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        (i < self.total).then(|| {
            let ns = (i % self.rate) as u128 * 1_000_000_000 / self.rate as u128;
            Duration::new(i / self.rate, ns as u32)
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Create,
    Get,
    Update,
    Patch,
    FullPatch,
    IndexedPatch,
    Watch,
    List,
}

impl Mode {
    fn parse(s: &str) -> Result<Self, String> {
        Ok(match s {
            "create" => Self::Create,
            "get" => Self::Get,
            "update" => Self::Update,
            "patch" => Self::Patch,
            "full-patch" => Self::FullPatch,
            "indexed-patch" => Self::IndexedPatch,
            "watch" => Self::Watch,
            "list" => Self::List,
            _ => return Err(format!("unknown mode {s}")),
        })
    }
    fn name(self) -> &'static str {
        ["create", "get", "update", "patch", "full-patch", "indexed-patch", "watch", "list"]
            [self as usize]
    }
}

#[derive(Clone)]
struct Args {
    addrs: Vec<String>,
    server_name: Option<String>,
    connections: usize,
    cell: Option<u8>,
    ca: String,
    cert: String,
    key: String,
    mode: Mode,
    concurrency: usize,
    total: u64,
    seconds: Option<u64>,
    arrivals: Option<Arc<Arrivals>>,
    size: usize,
    objects: u64,
    per_worker: bool,
    namespace: String,
    group: String,
    scope: String,
    server_pid: Vec<u32>,
    origin: Instant,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut f = HashMap::<String, String>::new();
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            let (k, v) = match a.split_once('=') {
                Some((k, v)) => (k.into(), v.into()),
                None => (a.clone(), it.next().ok_or(format!("missing value for {a}"))?),
            };
            f.insert(k, v);
        }
        let tenant = f.remove("--tenant");
        if let Some(uid) = &tenant
            && (f.contains_key("--cell")
                || uid.is_empty()
                || !uid.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
        {
            return Err("--tenant requires a tenant UID and cannot be used with --cell".into());
        }
        let seconds = f
            .remove("--seconds")
            .map(|s| s.parse())
            .transpose()
            .map_err(|_| "invalid --seconds")?;
        if seconds.is_some() && (seconds == Some(0) || f.contains_key("--total")) {
            return Err("use either positive --seconds or --total".into());
        }
        let arrivals = match f.remove("--rate") {
            Some(v) => Some(Arc::new(Arrivals::new(
                v.parse().map_err(|_| "invalid --rate")?,
                seconds.ok_or("--rate requires --seconds")?,
            )?)),
            None => None,
        };
        let per_worker = f.get("--objects").is_some_and(|s| s == "per-worker");
        if per_worker {
            f.remove("--objects");
        }
        let mut num = |k: &str, d: u64| {
            f.remove(k).map_or(Ok(d), |s| s.parse().map_err(|_| format!("invalid {k}: {s}")))
        };
        let connections = num("--connections", 4)? as usize;
        let concurrency = num("--concurrency", 16)? as usize;
        let total = num("--total", 1000)?;
        let size = num("--size", 1024)? as usize;
        let objects = num("--objects", if per_worker { concurrency as u64 } else { 1000 })?;
        let addrs = f
            .remove("--server")
            .or_else(|| f.remove("--addr"))
            .ok_or("--addr or --server is required")?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| if s.contains(':') { s.to_string() } else { format!("{s}:6443") })
            .collect::<Vec<_>>();
        if addrs.is_empty() {
            return Err("--server list is empty".into());
        }
        let args = Self {
            addrs,
            server_name: f.remove("--server-name"),
            connections,
            cell: f
                .remove("--cell")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "invalid --cell")?,
            ca: f.remove("--ca").ok_or("--ca is required")?,
            cert: f.remove("--cert").ok_or("--cert is required")?,
            key: f.remove("--key").ok_or("--key is required")?,
            mode: Mode::parse(&f.remove("--mode").unwrap_or_else(|| "create".into()))?,
            concurrency,
            total,
            seconds,
            arrivals,
            size,
            objects,
            per_worker,
            namespace: String::new(),
            group: String::new(),
            scope: tenant.map(|uid| format!("/tenants/{uid}")).unwrap_or_default(),
            server_pid: f
                .remove("--server-pid")
                .map(|s| s.split(',').map(str::parse).collect::<Result<_, _>>())
                .transpose()
                .map_err(|_| "invalid --server-pid")?
                .unwrap_or_default(),
            origin: Instant::now(),
        };
        if let Some(k) = f.keys().next() {
            return Err(format!("unexpected argument {k}"));
        }
        Ok(args)
    }
    fn coll(&self) -> String {
        format!("{}/apis/{}/v1/namespaces/{}/widgets", self.scope, self.group, self.namespace)
    }

    async fn issue(&self, start: Instant) -> Option<Instant> {
        let Some(arrivals) = &self.arrivals else { return Some(Instant::now()) };
        let due = start + arrivals.due()?;
        if due > Instant::now() {
            tokio::time::sleep_until(due.into()).await;
        }
        Some(due)
    }
}

/// Sampled max RSS (VmRSS, kB) of the server pids while a measured phase runs.
struct RssTask {
    stop: Arc<AtomicBool>,
    h: tokio::task::JoinHandle<Vec<(u32, u64)>>,
}

fn rss_start(pids: &[u32]) -> RssTask {
    let (pids, stop) = (pids.to_vec(), Arc::new(AtomicBool::new(false)));
    let flag = stop.clone();
    let h = tokio::spawn(async move {
        let mut max: Vec<(u32, u64)> = pids.iter().map(|&p| (p, 0)).collect();
        while !pids.is_empty() && !flag.load(Ordering::Relaxed) {
            for (i, p) in pids.iter().enumerate() {
                if let Ok(s) = std::fs::read_to_string(format!("/proc/{p}/status")) {
                    for l in s.lines() {
                        if let Some(v) = l.strip_prefix("VmRSS:")
                            && let Some(k) =
                                v.split_whitespace().next().and_then(|x| x.parse().ok())
                        {
                            max[i].1 = max[i].1.max(k);
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        max
    });
    RssTask { stop, h }
}

async fn rss_finish(t: RssTask) -> Vec<(u32, u64)> {
    t.stop.store(true, Ordering::Relaxed);
    t.h.await.unwrap_or_default()
}

fn print_peak(peak: &[(u32, u64)]) {
    for (p, kb) in peak {
        println!("PEAK_RSS pid={p} mb={:.1}", *kb as f64 / 1024.0);
    }
}

#[derive(Clone)]
struct Ctx {
    conns: Vec<(String, http2::SendRequest<Full<Bytes>>)>,
}

impl Ctx {
    async fn connect(a: &Args) -> Result<Self, String> {
        rustls::crypto::ring::default_provider().install_default().ok();
        let mut roots = RootCertStore::empty();
        for c in certs(&a.ca)? {
            roots.add(c).map_err(|e| e.to_string())?;
        }
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs(&a.cert)?, key(&a.key)?)
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let cfg = Arc::new(cfg);
        let mut conns = Vec::new();
        // Workers take consecutive slots: spread even the first few over all addresses.
        for _ in 0..a.connections {
            for addr in &a.addrs {
                let host = addr.rsplit_once(':').map_or(addr.as_str(), |(h, _)| h);
                let name = a.server_name.as_deref().unwrap_or(host.trim_matches(['[', ']']));
                let name = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
                // A wedged node must fail the phase instead of hanging the connect forever.
                let t = Duration::from_secs(10);
                let tcp = tokio::time::timeout(t, TcpStream::connect(addr))
                    .await
                    .map_err(|_| format!("connect {addr}: timeout"))?
                    .map_err(|e| e.to_string())?;
                tcp.set_nodelay(true).map_err(|e| e.to_string())?;
                let tls = tokio::time::timeout(
                    t,
                    TlsConnector::from(cfg.clone()).connect(name.clone(), tcp),
                )
                .await
                .map_err(|_| format!("tls {addr}: timeout"))?
                .map_err(|e| e.to_string())?;
                let (tx, conn) = tokio::time::timeout(
                    t,
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls)),
                )
                .await
                .map_err(|_| format!("h2 {addr}: timeout"))?
                .map_err(|e| e.to_string())?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                conns.push((format!("https://{addr}"), tx));
            }
        }
        Ok(Self { conns })
    }
    async fn send(
        &self,
        conn: usize,
        method: &str,
        path: &str,
        ctype: &str,
        body: Vec<u8>,
    ) -> Result<Response<Incoming>, String> {
        let (base, tx) = &self.conns[conn % self.conns.len()];
        let uri = format!("{base}{path}");
        let mut b = Request::builder().method(method).uri(uri).header(hyper::header::ACCEPT, JSON);
        if !ctype.is_empty() {
            b = b.header(hyper::header::CONTENT_TYPE, ctype);
        }
        let req = b.body(Full::new(Bytes::from(body))).map_err(|e| e.to_string())?;
        tx.clone().send_request(req).await.map_err(|e| e.to_string())
    }
    async fn call(
        &self,
        conn: usize,
        m: &str,
        path: &str,
        ctype: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Bytes), String> {
        // Allow the server's 30 s write timeout to return a 504 first.
        tokio::time::timeout(Duration::from_secs(35), async {
            let resp = self.send(conn, m, path, ctype, body).await?;
            let status = resp.status().as_u16();
            let bytes = resp.into_body().collect().await.map_err(|e| e.to_string())?.to_bytes();
            Ok((status, bytes))
        })
        .await
        .map_err(|_| "request timeout")?
    }

    // Only retry parent-cache misses during setup. No retries of ambiguous creates.
    async fn fixture(&self, conn: usize, path: &str, body: Value) -> Result<Meta, String> {
        let body = serde_json::to_vec(&body).unwrap();
        let start = Instant::now();
        loop {
            let (status, b) = self.call(conn, "POST", path, JSON, body.clone()).await?;
            if status == 201 {
                let obj: Object = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
                if obj.metadata.uid.is_empty() || obj.metadata.name.is_empty() {
                    return Err(format!("missing fixture identity: {path}"));
                }
                return Ok(obj.metadata);
            }
            let unknown_tenant = status == 403
                && serde_json::from_slice::<Value>(&b)
                    .is_ok_and(|v| v["message"] == "unknown tenant");
            if (status != 404 && !unknown_tenant) || start.elapsed() >= Duration::from_secs(5) {
                return Err(format!(
                    "POST {path}: {status} {}",
                    String::from_utf8_lossy(&b[..b.len().min(300)])
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn cleanup(&self, path: &str, uid: &str) -> Result<(), String> {
        let body = json!({"preconditions": {"uid": uid}}).to_string();
        let (s, _) = self.call(0, "DELETE", path, JSON, body.into_bytes()).await?;
        if s != 200 && s != 404 {
            return Err(format!("DELETE status {s}"));
        }
        // The cascade is asynchronous. Don't charge it to the next benchmark phase.
        let start = Instant::now();
        loop {
            match self.call(0, "GET", path, "", vec![]).await? {
                (404, _) => return Ok(()),
                (200, b) if start.elapsed() < Duration::from_secs(120) => {
                    let obj: Object = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
                    if obj.metadata.uid != uid {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                (s, _) => return Err(format!("waiting for deletion: GET status {s}")),
            }
        }
    }
}

fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_file_iter(path)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

fn key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| e.to_string())
}

#[derive(Default)]
struct Stats {
    lat: Vec<u64>,
    status: BTreeMap<u16, u64>,
    transport: u64,
    conflicts: u64,
    items: u64,
}

impl Stats {
    fn successes(&self) -> u64 {
        self.lat.len() as u64
    }
    fn record(&mut self, start: Instant, r: Result<(u16, Bytes), String>) {
        match r {
            Ok((s, body)) => {
                if (200..300).contains(&s) {
                    self.lat.push(start.elapsed().as_micros() as u64);
                } else {
                    // Distinguish tenant limits from node or storage pressure
                    // without turning a burst of 429s into a logging benchmark.
                    FIRST_ERROR.call_once(|| {
                        let sample = String::from_utf8_lossy(&body[..body.len().min(512)]);
                        eprintln!("first failure: HTTP {s} {sample}");
                    });
                }
                *self.status.entry(s).or_default() += 1;
            }
            Err(e) => {
                FIRST_ERROR.call_once(|| eprintln!("first failure: transport: {e}"));
                self.transport += 1;
            }
        }
        OPS.fetch_add(1, Ordering::Relaxed);
    }
    fn add(&mut self, o: Stats) {
        self.lat.extend(o.lat);
        for (s, n) in o.status {
            *self.status.entry(s).or_default() += n;
        }
        self.transport += o.transport;
        self.conflicts += o.conflicts;
        self.items += o.items;
    }
    fn errors(&self) -> u64 {
        self.transport
            + self
                .status
                .iter()
                .filter(|(s, _)| !(200..300).contains(*s))
                .map(|(_, n)| n)
                .sum::<u64>()
    }
}

fn payload(size: usize, seq: u64) -> String {
    // Distinct, repeatable payloads. A run of 'x' mostly benchmarks compression.
    let mut rng = Rng(seq);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    (0..size).map(|_| alphabet[rng.below(64) as usize] as char).collect()
}

fn object(a: &Args, name: &str, seq: u64, sent: Option<u64>) -> Vec<u8> {
    let mut spec = json!({"seq": seq, "data": payload(a.size, seq)});
    if a.mode == Mode::IndexedPatch {
        spec["counter"] = json!(format!("initial-{seq}"));
    }
    if let Some(t) = sent {
        spec["sent_ns"] = json!(t);
    }
    let o = json!({
        "apiVersion": format!("{}/v1", a.group), "kind": "Widget",
        "metadata": {"name": name, "namespace": a.namespace, "labels": {"bench": "loadgen"}},
        "spec": spec,
    });
    serde_json::to_vec(&o).expect("json")
}

async fn setup(ctx: &Ctx, a: &mut Args, cleanup: &mut Vec<(String, String)>) -> Result<(), String> {
    if let Some(cell) = a.cell {
        let body = json!({"metadata":{"generateName":"loadgen-"}, "spec":{"cell":cell}});
        let t = ctx.fixture(0, TENANTS, body).await?;
        println!("TENANT name={} uid={} cell={cell}", t.name, t.uid);
        a.scope = format!("/tenants/{}", t.uid);
        cleanup.push((format!("{TENANTS}/{}", t.name), t.uid));
    }
    let ns = json!({"metadata":{"generateName":"loadgen-"}});
    let ns = ctx.fixture(0, &format!("{}{NS}", a.scope), ns).await?;
    a.namespace = ns.name;
    // Use a private definition so concurrent runs never share or delete one another's data.
    a.group = format!("{}.bench.tenon.io", a.namespace);
    if a.cell.is_none() {
        cleanup.push((format!("{}{NS}/{}", a.scope, a.namespace), ns.uid));
    }
    let mut trd = json!({
        "apiVersion": "tenon.io/v1", "kind": "TenonResourceDefinition",
        "metadata": {"name": format!("widgets.{}", a.group)},
        "spec": {"group": a.group, "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
            "versions": [{"name": "v1", "served": true, "storage": true}]}
    });
    if a.mode == Mode::IndexedPatch {
        trd["spec"]["indexes"] = json!([{"name":"counter", "fields":["spec.counter"]}]);
    }
    let trd = ctx.fixture(0, &format!("{}{TRD}", a.scope), trd).await?;
    if a.cell.is_none() {
        cleanup.push((format!("{}{TRD}/{}", a.scope, trd.name), trd.uid));
    }
    // An L4 balancer can put each connection on a different API node. Exercise admission
    // on each without adding a warmup item to measured lists or watches.
    let path = format!("{}?dryRun=All", a.coll());
    for conn in 0..ctx.conns.len() {
        ctx.fixture(conn, &path, json!({"metadata":{"name":"warmup"}})).await?;
    }
    Ok(())
}

async fn prefill(ctx: &Ctx, a: &Args, count: u64) -> Result<(), String> {
    let workers = (count as usize).clamp(1, 32);
    let mut set = JoinSet::new();
    for w in 0..workers {
        let (ctx, a) = (ctx.clone(), a.clone());
        set.spawn(async move {
            let coll = a.coll();
            for i in (w as u64..count).step_by(workers) {
                let r =
                    ctx.call(w, "POST", &coll, JSON, object(&a, &format!("o-{i}"), i, None)).await;
                match r {
                    Ok((201, _)) => {}
                    Ok((s, _)) => return Err(format!("prefill o-{i}: status {s}")),
                    Err(e) => return Err(format!("prefill o-{i}: {e}")),
                }
            }
            Ok(())
        });
    }
    while let Some(r) = set.join_next().await {
        r.map_err(|e| e.to_string())??;
    }
    Ok(())
}

fn ops_for(a: &Args, w: usize) -> u64 {
    a.total / a.concurrency as u64 + u64::from((w as u64) < a.total % a.concurrency as u64)
}

async fn worker(ctx: Ctx, a: Args, w: usize, start: Instant) -> Result<Stats, String> {
    let (conn, coll) = (w, a.coll());
    let count = ops_for(&a, w);
    let ops = (0..).take_while(|i| match a.seconds {
        Some(seconds) => start.elapsed().as_secs() < seconds,
        None => *i < count,
    });
    let mut rng = Rng(w as u64);
    let mut st = Stats::default();
    match a.mode {
        Mode::Create => {
            for i in ops {
                let seq = w as u64 + i * a.concurrency as u64;
                let body = object(&a, &format!("o-{seq}"), seq, None);
                let Some(t) = a.issue(start).await else { break };
                st.record(t, ctx.call(conn, "POST", &coll, JSON, body).await);
            }
        }
        Mode::Get => {
            for _ in ops {
                let path = format!("{coll}/o-{}", rng.below(a.objects));
                let Some(t) = a.issue(start).await else { break };
                st.record(t, ctx.call(conn, "GET", &path, "", Vec::new()).await);
            }
        }
        Mode::Update => {
            for _ in ops {
                let path = format!("{coll}/o-{}", rng.below(a.objects));
                let Some(t) = a.issue(start).await else { break };
                let mut retries = 0;
                let result = loop {
                    let body = match ctx.call(conn, "GET", &path, "", Vec::new()).await {
                        Ok((200, body)) => body,
                        other => break other,
                    };
                    let mut obj: Value =
                        serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                    obj["spec"]["counter"] =
                        json!(obj["spec"]["counter"].as_u64().unwrap_or(0) + 1);
                    let put =
                        ctx.call(conn, "PUT", &path, JSON, serde_json::to_vec(&obj).unwrap()).await;
                    if !matches!(put, Ok((409, _))) {
                        break put;
                    }
                    st.conflicts += 1;
                    if retries == 7 {
                        break put;
                    }
                    retries += 1;
                };
                st.record(t, result);
            }
        }
        Mode::Patch | Mode::FullPatch | Mode::IndexedPatch => {
            for i in ops {
                let key = if a.per_worker { w as u64 } else { rng.below(a.objects) };
                let path = format!("{coll}/o-{key}");
                // Distinct across workers, even if they all patch the same object.
                let counter = w as u64 + i * a.concurrency as u64;
                let spec = match a.mode {
                    Mode::FullPatch => {
                        json!({"counter": counter, "data": payload(a.size, a.objects + counter)})
                    }
                    Mode::IndexedPatch => json!({"counter": counter.to_string()}),
                    _ => json!({"counter": counter}),
                };
                let body = serde_json::to_vec(&json!({"spec": spec})).unwrap();
                let Some(t) = a.issue(start).await else { break };
                st.record(
                    t,
                    ctx.call(conn, "PATCH", &path, "application/merge-patch+json", body).await,
                );
            }
        }
        Mode::List => {
            let mut token: Option<String> = None;
            let mut count = 0;
            for _ in ops {
                let path = match &token {
                    Some(t) => format!("{coll}?limit=500&continue={t}"),
                    None => format!("{coll}?limit=500"),
                };
                let Some(t) = a.issue(start).await else { break };
                let r = ctx.call(conn, "GET", &path, "", Vec::new()).await;
                if let Ok((200, body)) = &r {
                    let v: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    let n = v["items"].as_array().ok_or("missing list items")?.len() as u64;
                    st.items += n;
                    count += n;
                    token = v["metadata"]["continue"].as_str().map(str::to_string);
                    if token.is_none() && count != a.objects {
                        return Err(format!("listed {count} objects, expected {}", a.objects));
                    }
                } else {
                    token = None;
                }
                if token.is_none() {
                    count = 0;
                }
                st.record(t, r);
            }
        }
        Mode::Watch => unreachable!(),
    }
    Ok(st)
}

/// (cpu ticks utime+stime, write_bytes, read_bytes) per pid; zeros if the pid is gone.
fn snap(pids: &[u32]) -> Vec<(u64, u64, u64)> {
    pids.iter()
        .map(|pid| {
            let cpu = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| {
                    s.rsplit_once(')').map(|(_, r)| {
                        r.split_whitespace()
                            .skip(11)
                            .take(2)
                            .filter_map(|x| x.parse::<u64>().ok())
                            .sum::<u64>()
                    })
                })
                .unwrap_or(0);
            let (mut w, mut r) = (0, 0);
            if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/io")) {
                for line in s.lines() {
                    if let Some(v) = line.strip_prefix("write_bytes: ") {
                        w = v.trim().parse().unwrap_or(0);
                    }
                    if let Some(v) = line.strip_prefix("read_bytes: ") {
                        r = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            (cpu, w, r)
        })
        .collect()
}

// Nearest rank, like streambench. Fast rejections are not latency samples.
fn pct(sorted: &[u64], per_mille: usize) -> f64 {
    if sorted.is_empty() {
        f64::NAN
    } else {
        sorted[(sorted.len() * per_mille).div_ceil(1000) - 1] as f64
    }
}

#[test]
fn rejected_calls_do_not_hide_a_slow_success() {
    let mut stats = Stats::default();
    stats.record(Instant::now(), Ok((429, Bytes::new())));
    stats.record(Instant::now(), Err("timeout".into()));
    assert!(pct(&stats.lat, 990).is_nan());
    stats.lat.extend(1..=99);
    assert_eq!(stats.errors(), 2);
    assert_eq!(pct(&stats.lat, 990), 99.0);
    stats.lat.push(100);
    assert_eq!(pct(&stats.lat, 990), 99.0);
    assert_eq!(pct(&stats.lat, 999), 100.0);
}

fn report(a: &Args, st: &mut Stats, wall: Duration) {
    st.lat.sort_unstable();
    let total = st.successes() + st.errors();
    println!(
        "RESULT mode={} concurrency={} size={} total={} wall_s={:.3} ops_s={:.0} ok_s={:.0} p50_us={} p99_us={} p999_us={} max_us={} errors={} conflicts={} items={} samples={}",
        a.mode.name(),
        a.concurrency,
        a.size,
        total,
        wall.as_secs_f64(),
        total as f64 / wall.as_secs_f64(),
        st.successes() as f64 / wall.as_secs_f64(),
        pct(&st.lat, 500),
        pct(&st.lat, 990),
        pct(&st.lat, 999),
        pct(&st.lat, 1000),
        st.errors(),
        st.conflicts,
        st.items,
        st.successes(),
    );
    if st.items > 0 {
        println!("ITEMS items={} items_s={:.0}", st.items, st.items as f64 / wall.as_secs_f64());
    }
    for (s, n) in &st.status {
        println!("STATUS code={s} count={n}");
    }
    if st.transport > 0 {
        println!("TRANSPORT errors={}", st.transport);
    }
}

fn report_server(pids: &[u32], before: &[(u64, u64, u64)], wall: Duration) {
    if pids.is_empty() {
        return;
    }
    let mut secs = 0.0;
    for ((pid, start), end) in pids.iter().zip(before).zip(snap(pids)) {
        let cpu = end.0.saturating_sub(start.0) as f64 / 100.0;
        secs += cpu;
        println!(
            "SERVER_NODE pid={pid} cores={:.2} write_bytes={} read_bytes={}",
            cpu / wall.as_secs_f64(),
            end.1.saturating_sub(start.1),
            end.2.saturating_sub(start.2)
        );
    }
    println!("SERVER_CPU seconds={secs:.3} cores={:.2}", secs / wall.as_secs_f64());
}

/// Print ops/s once a second; flag >=10 s of zero completions as STALL.
fn progress() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        let t0 = Instant::now();
        let (mut last, mut idle) = (0u64, 0u32);
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let n = OPS.load(Ordering::Relaxed);
            let rate = n - last;
            last = n;
            idle = if rate == 0 { idle + 1 } else { 0 };
            println!("PROGRESS t={} ops={n} rate={rate} idle_s={idle}", t0.elapsed().as_secs());
            if idle == 10 {
                println!("STALL t={} idle_s={idle}", t0.elapsed().as_secs());
            }
        }
    })
}

async fn run_workers(ctx: &Ctx, a: &Args, start: Instant) -> Result<(Stats, Vec<u64>), String> {
    let mut set = JoinSet::new();
    for w in 0..a.concurrency {
        let run = worker(ctx.clone(), a.clone(), w, start);
        set.spawn(async move { (w, run.await) });
    }
    let mut st = Stats::default();
    let mut completed = vec![0; a.concurrency];
    while let Some(r) = set.join_next().await {
        let (w, result) = r.map_err(|e| e.to_string())?;
        let result = result?;
        completed[w] = result.successes();
        st.add(result);
    }
    Ok((st, completed))
}

// Outside the measured phase, after all requests succeeded. With one writer
// per key we know exactly which update must be visible, even for timed runs.
async fn verify_workers(ctx: &Ctx, a: &Args, completed: &[u64]) -> Result<(), String> {
    let mut set = JoinSet::new();
    let coll = a.coll();
    let mut checked = 0;
    for (w, &count) in completed.iter().enumerate().filter(|(_, n)| **n > 0) {
        if set.len() == 32 {
            set.join_next().await.unwrap().map_err(|e| e.to_string())??;
        }
        let ctx = ctx.clone();
        let counter = w as u64 + (count - 1) * a.concurrency as u64;
        let indexed = a.mode == Mode::IndexedPatch;
        let seq = if a.mode == Mode::FullPatch { a.objects + counter } else { w as u64 };
        let data = payload(a.size, seq);
        let name = format!("o-{w}");
        let path = if indexed {
            format!("{coll}?fieldSelector=spec.counter%3D{counter}")
        } else {
            format!("{coll}/{name}")
        };
        set.spawn(async move {
            let (status, bytes) = ctx.call(w + 1, "GET", &path, "", Vec::new()).await?;
            let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            let (item, expected) = if indexed {
                if v["items"].as_array().map(Vec::len) != Some(1) {
                    return Err(format!("GET {path}: {status}, expected one matching widget"));
                }
                (&v["items"][0], json!(counter.to_string()))
            } else {
                (&v, json!(counter))
            };
            if status != 200
                || item["metadata"]["name"] != name
                || item["spec"]["counter"] != expected
                || item["spec"]["data"] != data
            {
                return Err(format!("GET {path}: {status}, last write not visible for {name}"));
            }
            Ok(())
        });
        checked += 1;
    }
    while let Some(r) = set.join_next().await {
        r.map_err(|e| e.to_string())??;
    }
    println!("VERIFIED objects={checked}");
    Ok(())
}

struct WatchOut {
    lat: Vec<u64>,
    status: u16,
    dups: u64,
    err: bool,
}

async fn watch_one(
    ctx: Ctx,
    a: Args,
    w: usize,
    barrier: Arc<Barrier>,
    done: Arc<AtomicBool>,
) -> WatchOut {
    let mut out = WatchOut { lat: Vec::new(), status: 0, dups: 0, err: false };
    let path = format!("{}?watch=1&resourceVersion=0&allowWatchBookmarks=true", a.coll());
    let resp = match ctx.send(w, "GET", &path, "", Vec::new()).await {
        Ok(r) => r,
        Err(_) => {
            out.err = true;
            barrier.wait().await;
            return out;
        }
    };
    out.status = resp.status().as_u16();
    barrier.wait().await;
    if out.status != 200 {
        eprintln!("WATCH_OPEN w={w} status={}", out.status);
        return out;
    }
    let mut body = resp.into_body();
    let (mut buf, mut seen) = (Vec::new(), vec![false; a.total as usize]);
    let mut deadline: Option<Instant> = None;
    loop {
        if done.load(Ordering::Relaxed) {
            let d = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(15));
            if out.lat.len() as u64 == a.total || Instant::now() >= d {
                break;
            }
        }
        let data = match tokio::time::timeout(Duration::from_millis(200), body.frame()).await {
            Err(_) => continue,
            Ok(None) => break,
            Ok(Some(Err(_))) => {
                out.err = true;
                break;
            }
            Ok(Some(Ok(f))) => match f.into_data() {
                Ok(d) => d,
                Err(_) => continue,
            },
        };
        let received = a.origin.elapsed().as_nanos() as u64;
        buf.extend_from_slice(&data);
        while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let Ok(ev) = serde_json::from_slice::<Value>(&buf.drain(..=pos).collect::<Vec<_>>())
            else {
                out.err = true;
                continue;
            };
            if ev["type"] == "ERROR" {
                out.err = true;
                eprintln!(
                    "WATCH_ERROR w={w} code={} msg={}",
                    ev["object"]["code"], ev["object"]["message"]
                );
                continue;
            }
            let Some(i) = ev["object"]["metadata"]["name"]
                .as_str()
                .and_then(|n| n.strip_prefix("w-"))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            let Some(sent) = ev["object"]["spec"]["sent_ns"].as_u64() else {
                out.err = true;
                continue;
            };
            if i >= a.total || ev["type"] != "ADDED" || sent > received {
                out.err = true;
                continue;
            }
            if seen[i as usize] {
                out.dups += 1;
            } else {
                seen[i as usize] = true;
                out.lat.push((received - sent) / 1000);
            }
        }
    }
    out
}

async fn watch_mode(ctx: &Ctx, a: &Args) -> Result<(), String> {
    let barrier = Arc::new(Barrier::new(a.concurrency + 1));
    let done = Arc::new(AtomicBool::new(false));
    let mut set = JoinSet::new();
    for w in 0..a.concurrency {
        set.spawn(watch_one(ctx.clone(), a.clone(), w, barrier.clone(), done.clone()));
    }
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_secs(30), barrier.wait())
        .await
        .map_err(|_| "timed out waiting for watchers")?;
    let watch_start = t0.elapsed().as_secs_f64();
    let start = common::start().await?;
    let snap0 = snap(&a.server_pid);
    let rss = rss_start(&a.server_pid);
    let mut creates = Stats::default();
    for i in 0..a.total {
        let t = Instant::now();
        let sent = a.origin.elapsed().as_nanos() as u64;
        let r =
            ctx.call(0, "POST", &a.coll(), JSON, object(a, &format!("w-{i}"), i, Some(sent))).await;
        creates.record(t, r);
    }
    let wall = start.elapsed();
    done.store(true, Ordering::Relaxed);
    let mut lat = Vec::new();
    let (mut missing_watchers, mut missing, mut dups, mut failed) = (0, 0, 0, 0);
    while let Some(r) = set.join_next().await {
        let o = r.map_err(|e| e.to_string())?;
        if o.status != 200 || o.err {
            failed += 1;
        }
        let m = a.total - o.lat.len() as u64;
        if m > 0 {
            missing_watchers += 1;
            missing += m;
        }
        dups += o.dups;
        lat.extend(o.lat);
    }
    let watch_wall = start.elapsed();
    report_server(&a.server_pid, &snap0, watch_wall);
    let peak = rss_finish(rss).await;
    lat.sort_unstable();
    creates.lat.sort_unstable();
    println!(
        "RESULT mode=watch concurrency={} size={} total={} wall_s={:.3} watch_start_s={:.3} ops_s={:.0} ok_s={:.0} p50_us={} p99_us={} p999_us={} max_us={} errors={}",
        a.concurrency,
        a.size,
        a.total,
        wall.as_secs_f64(),
        watch_start,
        a.total as f64 / wall.as_secs_f64(),
        creates.successes() as f64 / wall.as_secs_f64(),
        pct(&lat, 500),
        pct(&lat, 990),
        pct(&lat, 999),
        pct(&lat, 1000),
        creates.errors(),
    );
    println!(
        "WATCH watchers={} events={} dups={} missing_watchers={} missing={} failed_watchers={}",
        a.concurrency,
        lat.len(),
        dups,
        missing_watchers,
        missing,
        failed
    );
    println!(
        "WATCH_CREATE p50_us={} p99_us={} ops_s={:.0}",
        pct(&creates.lat, 500),
        pct(&creates.lat, 990),
        a.total as f64 / wall.as_secs_f64()
    );
    for (s, n) in &creates.status {
        println!("STATUS code={s} count={n}");
    }
    print_peak(&peak);
    if creates.errors() != 0 || failed != 0 || missing != 0 || dups != 0 {
        return Err("watch failed or delivered an incomplete or duplicate event set".into());
    }
    Ok(())
}

async fn measure(ctx: &Ctx, a: &Args, start: Instant) -> Result<(), String> {
    let mut setup_n = 0;
    if !matches!(a.mode, Mode::Watch | Mode::Create) {
        setup_n = a.objects;
        prefill(ctx, a, setup_n).await?;
    }
    println!(
        "SETUP namespace={} namespaces=1 objects={} wall_s={:.3} connections={}",
        a.namespace,
        setup_n,
        start.elapsed().as_secs_f64(),
        ctx.conns.len()
    );
    if a.mode == Mode::Watch {
        return watch_mode(ctx, a).await;
    }
    let measured = common::start().await?;
    let snap0 = snap(&a.server_pid);
    let rss = rss_start(&a.server_pid);
    let prog = progress();
    let result = run_workers(ctx, a, measured).await;
    if let (Some(_), Some(seconds)) = (&a.arrivals, a.seconds) {
        // At low rates the last request can finish well before the end of its slot.
        tokio::time::sleep_until((measured + Duration::from_secs(seconds)).into()).await;
    }
    let wall = measured.elapsed();
    prog.abort();
    report_server(&a.server_pid, &snap0, wall);
    print_peak(&rss_finish(rss).await);
    let (mut st, completed) = result?;
    report(a, &mut st, wall);
    if let Some(arrivals) = &a.arrivals {
        let missed = arrivals.total - st.successes() - st.errors();
        println!("ARRIVALS offered={} missed={missed}", arrivals.total);
        if missed != 0 {
            return Err(format!("{missed} operations not issued before the deadline"));
        }
    }
    if st.errors() != 0 {
        return Err(format!("{} failed operations", st.errors()));
    }
    if a.per_worker {
        verify_workers(ctx, a, &completed).await?;
    }
    Ok(())
}

async fn run() -> Result<(), String> {
    let mut a = Args::parse()?;
    if a.per_worker && !matches!(a.mode, Mode::Patch | Mode::FullPatch | Mode::IndexedPatch) {
        return Err("--objects per-worker requires a patch mode".into());
    }
    if a.mode == Mode::Watch && a.seconds.is_some() {
        return Err("watch requires an operation count; use --total".into());
    }
    if a.concurrency == 0 || a.connections == 0 || a.total == 0 {
        return Err("--concurrency, --connections and --total must be > 0".into());
    }
    if a.objects == 0 && !matches!(a.mode, Mode::Watch | Mode::Create) {
        return Err("--objects must be > 0 for this mode".into());
    }
    let start = Instant::now();
    let ctx = Ctx::connect(&a).await?;
    let mut cleanup = vec![];
    let mut result = async {
        setup(&ctx, &mut a, &mut cleanup).await?;
        measure(&ctx, &a, start).await
    }
    .await;
    for (path, uid) in cleanup {
        if let Err(e) = ctx.cleanup(&path, &uid).await {
            eprintln!("cleanup {path}: {e}");
            result = result.and(Err(e));
        }
    }
    result
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("loadgen: {e}");
        std::process::exit(1);
    }
}
