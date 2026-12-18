#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use std::collections::{HashMap, hash_map::Entry};
use std::convert::Infallible;
use std::error::Error;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};
use tenon::api::{self, Api};
use tenon::authn;
use tenon::coordinator::{PeerFlags, USAGE, flags, peer, pflag};
use tenon::net::{Net, Role, Tls};
use tenon::node::{self, Store};
use tenon::repl::coord::{self, Admin};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Grace for in-flight requests after a client cert expires, before the connection and its
/// watches are dropped.
const CERT_EXPIRY_GRACE: Duration = Duration::from_secs(1);
/// Open client connections; more are closed on accept.
const MAX_CONNECTIONS: usize = 16384;
/// Open API connections from one source IP; more are closed on accept. Loopback is capped the
/// same way: tests and `examples/loadgen.rs` use far fewer.
const MAX_CONNECTIONS_PER_IP: usize = 256;
/// Close a connection with no request in flight or open response stream after this long. HTTP/1
/// already gets `header_read_timeout`; h2 keep-alive pings only prove the peer is alive.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// HTTP/2 receive windows, per connection and per stream: a stream uploads 2 MiB per round
/// trip. Fixed, not adaptive (64 KiB until measured bandwidth grows them): h2 ends a connection,
/// and every watch on it, once the DATA frames under 256 bytes not read yet cost more than half
/// its window, at 256 bytes less their size each, and a busy node left that many small request
/// bodies of a client's 250 streams unread.
const WINDOWS: (u32, u32) = (4 << 20, 2 << 20);

/// h2 chooses its DATA buffering threshold when it builds the codec. Prefer 1 KiB
/// over 256 B so small replies share a TLS write. After the server preface starts,
/// let h2 write larger frames and their headers together with writev as usual.
struct ApiIo {
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    h2_preface: bool,
}

impl AsyncRead for ApiIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_read(cx, buf)
    }
}

impl AsyncWrite for ApiIo {
    fn is_write_vectored(&self) -> bool {
        !self.h2_preface && self.tls.is_write_vectored()
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.h2_preface = false;
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

/// Open API connections per source IP, so one host cannot take every slot.
#[derive(Clone, Default)]
struct PeerConns(Arc<Mutex<HashMap<IpAddr, usize>>>);

/// A source's slot, returned on drop.
struct PeerConn(IpAddr, PeerConns);

impl PeerConns {
    fn acquire(&self, ip: IpAddr) -> Option<PeerConn> {
        let mut counts = self.0.lock().unwrap();
        let n = counts.entry(ip).or_default();
        if *n >= MAX_CONNECTIONS_PER_IP {
            return None;
        }
        *n += 1;
        Some(PeerConn(ip, self.clone()))
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        let mut counts = self.1.0.lock().unwrap();
        if let Entry::Occupied(mut e) = counts.entry(self.0) {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
            }
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let rt = runtime(&args).unwrap_or_else(|e| {
        eprintln!("tenon: runtime: {e}");
        std::process::exit(1)
    });
    if let Err(e) = rt.block_on(run(&args)) {
        eprintln!("tenon: {e}");
        let s = e.to_string();
        let usage = s.contains("usage:") || s.starts_with("--");
        std::process::exit(if usage { 2 } else { 1 });
    }
}

/// Default cap on tokio workers. More workers add contention on tokio's shared run queue and
/// idle-worker wake-ups faster than they add throughput: GETs on 9 nodes of 64 CPUs did 2.57M/s
/// at 26 busy CPUs per node with 55 workers (all spare CPUs), 2.75M/s at 21 with 24, and 16
/// saturated at 2.54M/s. The cap leaves headroom above the measured optimum.
const MAX_WORKERS: usize = 32;

/// A node's storage cores and router each keep a CPU busy: tokio gets the rest (at least 2, at
/// most `MAX_WORKERS`), unless `TOKIO_WORKER_THREADS` says otherwise.
fn runtime(args: &[String]) -> io::Result<tokio::runtime::Runtime> {
    let mut b = tokio::runtime::Builder::new_multi_thread();
    b.enable_all();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none()
        && args.get(1).is_some_and(|a| a == "node")
    {
        let cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
        let flags = tenon::coordinator::flags(&args[2..]).unwrap_or_default();
        let given = flags.iter().rev().find(|x| x.0 == "--cores").and_then(|x| x.1.parse().ok());
        let data = flags.iter().find(|x| x.0 == "--data").map(|x| x.1.as_str());
        let cores = node::cores(given, data, cpus);
        b.worker_threads(cpus.saturating_sub(cores + 1).clamp(2, MAX_WORKERS));
    }
    b.build()
}

/// The soft open-file limit, from /proc (no libc: unsafe is forbidden).
fn open_files() -> Option<usize> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    line["Max open files".len()..].split_whitespace().next()?.parse().ok()
}

async fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let sub = args.get(1).map(String::as_str);
    let help = args.iter().skip(2).any(|a| a == "-h" || a == "--help");
    match sub.filter(|_| !help) {
        Some("coordinator") => tenon::coordinator::run(args).await,
        Some("admin") => admin(args).await,
        Some("node") => run_node(&args[2..]).await,
        _ => {
            let asked = help || matches!(sub, Some("-h" | "--help" | "help"));
            let usage = match sub {
                Some("admin") => USAGE.lines().find(|l| l.contains("tenon admin")),
                _ => None,
            }
            .unwrap_or(USAGE);
            if asked {
                println!("{usage}");
                if sub != Some("admin") && sub != Some("coordinator") {
                    println!(
                        "  node --data DIR: repeat to distribute cores across volumes; keep the same order on restart\n  node --shutdown-mode drain|restart: after the delay, drain replicas (default) or restart on the same data without draining"
                    );
                }
            } else {
                eprintln!("{usage}");
            }
            std::process::exit(if asked { 0 } else { 2 });
        }
    }
}

async fn run_node(args: &[String]) -> Result<(), Box<dyn Error>> {
    // First: as a container's PID 1, it would ignore a SIGTERM that has no handler yet.
    let mut term = signal(SignalKind::terminate())?;
    let mut listen = "127.0.0.1:6443".to_string();
    let mut bookmark = Duration::from_secs(3);
    let mut retention = Duration::from_secs(3600);
    let (mut max_read, mut max_write) = (400usize, 200usize);
    let (mut cert, mut key, mut client_ca, mut data) = (None, None, None, Vec::<PathBuf>::new());
    let mut service_ca = None;
    let (mut issuer, mut signing_key, mut extra_keys) = (None, None, vec![]);
    let mut extensions = None;
    let cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
    let (mut id, mut cores, mut coords, mut nodes) = (1u32, None, vec![], vec![]);
    let (mut cells, mut groups) = (1, None);
    let (mut peer_listen, mut peer_tls) = (None, Tls::default());
    let mut peers = PeerFlags::default();
    let (mut ordinal, mut advertise, mut probes) = (None, None, None);
    let mut shutdown_delay = Duration::from_secs(0);
    let mut restart = false;
    for (flag, value) in flags(args).map_err(|e| format!("{e}\n{USAGE}"))? {
        match flag.as_str() {
            "--listen" => listen = value,
            "--cert" => cert = Some(value),
            "--key" => key = Some(value),
            "--client-ca" => client_ca = Some(value),
            "--service-ca" => service_ca = Some(value),
            "--extensions" => extensions = Some(Arc::new(api::Extensions::load(&value)?)),
            "--workload-issuer" => issuer = Some(value),
            "--workload-signing-key" => signing_key = Some(value),
            "--workload-public-key" => extra_keys.push(value),
            "--data" => data.push(value.into()),
            "--bookmark-interval" => bookmark = pflag(&flag, &value, parse_duration(&value))?,
            "--tombstone-retention" => retention = pflag(&flag, &value, parse_duration(&value))?,
            "--max-requests-inflight" => max_read = pflag(&flag, &value, value.parse())?,
            "--max-mutating-requests-inflight" => max_write = pflag(&flag, &value, value.parse())?,
            "--id" => id = pflag(&flag, &value, value.parse())?,
            "--ordinal" => {
                let n = value.parse().ok().filter(|&n: &u32| n < 1000);
                ordinal = Some(pflag(&flag, &value, n.ok_or("expected 0 to 999"))?);
            }
            "--cores" => cores = Some(pflag(&flag, &value, value.parse::<usize>())?),
            "--cells" => cells = tenon::coordinator::parse_cells(&value)?,
            "--groups" => groups = Some(pflag(&flag, &value, value.parse())?),
            "--coordinator" => coords.push(pflag(&flag, &value, peer(&value))?),
            "--node" => nodes.push(pflag(&flag, &value, peer(&value))?),
            "--peer-listen" => peer_listen = Some(pflag(&flag, &value, value.parse())?),
            "--health-listen" => probes = Some(pflag(&flag, &value, value.parse())?),
            "--peer-cert" => peer_tls.cert = value,
            "--peer-key" => peer_tls.key = value,
            "--peer-ca" => peer_tls.ca = value,
            f if f.starts_with("--peer-") && f != "--peer-advertise" => peers.set(f, value)?,
            "--peer-advertise" => {
                let a = Some(value.clone()).filter(|a| coord::host_port(a));
                advertise = Some(pflag(&flag, &value, a.ok_or("expected HOST:PORT"))?);
            }
            "--shutdown-delay-duration" => {
                shutdown_delay = pflag(&flag, &value, parse_duration(&value))?;
            }
            "--shutdown-mode" => {
                restart = match value.as_str() {
                    "drain" => false,
                    "restart" => true,
                    _ => return Err("--shutdown-mode must be drain or restart".into()),
                };
            }
            other => return Err(format!("unknown flag {other}\n{USAGE}").into()),
        }
    }
    if restart && data.is_empty() {
        return Err("--shutdown-mode restart requires --data".into());
    }
    let cert = cert.ok_or("--cert is required")?;
    let key = key.ok_or("--key is required")?;
    let client_ca = client_ca.ok_or("--client-ca is required")?;
    let issuer = match (issuer, signing_key) {
        (None, None) if extra_keys.is_empty() => None,
        (Some(url), Some(path)) => {
            Some(Arc::new(tenon::issuer::Issuer::load(url, &path, &extra_keys)?))
        }
        _ => {
            return Err("--workload-issuer and --workload-signing-key are required together".into());
        }
    };
    let cores = node::cores(cores, data.first().and_then(|d| d.to_str()), cpus);
    // A client CA must never be able to issue a tenon:node:N peer identity. Compare
    // public keys so bundles, reformatting and reissued CA certificates cannot hide reuse.
    let peer_roots =
        (!peer_tls.ca.is_empty()).then(|| authn::load_roots(&peer_tls.ca)).transpose()?;
    let client_roots = authn::load_roots(&client_ca)?;
    let mut anchors = authn::anchor_ids(peer_roots.as_deref().unwrap_or_default())?;
    let keys = authn::anchor_ids(&client_roots)?;
    if !anchors.is_disjoint(&keys) {
        return Err("--peer-ca and --client-ca must be different CAs: use a dedicated \
                peer CA key that signs only node/coordinator certificates"
            .into());
    }
    anchors.extend(keys);
    let service_roots = service_ca.as_deref().map(authn::load_roots).transpose()?;
    if let Some(roots) = &service_roots {
        let keys = authn::anchor_ids(roots)?;
        if !anchors.is_disjoint(&keys) {
            return Err("--service-ca requires a dedicated signing key".into());
        }
        anchors.extend(keys);
    }
    let reserved = authn::Reserved { anchors, peer_oidc: peers.audience() };
    let generation = ordinal.map(|n| Generation::load(n, &mut data)).transpose()?;
    if let Some(g) = &generation {
        id = g.id;
    }
    let seeds_only = peers.seeds_only;
    let peers_auth = peers.auth(peer_tls, Role::Node, id)?;
    // Client certs must chain to exactly one platform or tenant CA domain.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client_verifier = authn::verifier(&client_roots)?;
    let peer_verifier = peer_roots.as_ref().map(|r| authn::verifier(r)).transpose()?;
    let listener = TcpListener::bind(&listen).await?;
    let mut net = None;
    if !coords.is_empty() {
        let addr = peer_listen.ok_or("--peer-listen is required with --coordinator")?;
        let role = |r: Role| move |(i, a): &(u32, String)| (*i, (r, a.clone()));
        let peers = (coords.iter().map(role(Role::Coordinator)))
            .chain(nodes.iter().map(role(Role::Node)))
            .filter(|p| p.0 != id)
            .collect();
        let (mut mesh, rx) = Net::start(id, addr, peers, peers_auth, false).await?;
        mesh.seeds_only = seeds_only;
        net = Some((mesh, rx));
    }
    let distributed = net.is_some();
    let cfg = node::Config { id, data, retention, cores, coords, disks: vec![] };
    let stores = Store::start_cells(cfg, net, cells, groups)?;
    // VM operators can sample the same counters as /tenon/admin/stats without
    // provisioning a system:masters certificate or adding a periodic reporter.
    let mut stats = signal(SignalKind::user_defined2())?;
    let stats_api = Arc::<std::sync::OnceLock<Arc<Api>>>::default();
    let sample = stats_api.clone();
    tokio::spawn(async move {
        while stats.recv().await.is_some() {
            let v = sample.get().map_or_else(tenon::stats::json, |api| api.stats());
            eprintln!("tenon: stats {v}");
        }
    });
    for s in &stores {
        if let Some(a) = advertise.clone() {
            let s = s.clone();
            tokio::spawn(async move { s.advertise(a).await });
        }
    }
    if let Some(g) = generation {
        g.monitor(&stores)?;
    }
    // /readyz waits for the current peer address and cache scan; the listener starts before that scan
    // so a blocked cache remains observable. Other health paths keep the old serving-only result.
    let api_ready = Arc::new(AtomicBool::new(false));
    let shutting_down = Arc::new(AtomicBool::new(false));
    let shutdown_signal = shutting_down.clone();
    if let Some(a) = probes {
        let s = stores[0].clone();
        let api_ready = api_ready.clone();
        let shutting_down = shutting_down.clone();
        let advertise = advertise.clone();
        tenon::coordinator::health_by(a, move |path| {
            // During --shutdown-delay-duration only /readyz fails (so the LB drains us).
            if path != "/readyz" {
                return s.serving();
            }
            !shutting_down.load(Ordering::Acquire)
                && api_ready.load(Ordering::Acquire)
                && s.serving_at(advertise.as_deref())
        })
        .await?;
    }
    // Keep the restart notice current through HTTP drain, while heartbeats still run.
    let mut yielding = tokio::task::JoinSet::new();
    if distributed {
        yielding.spawn(node::watch_disk(stores.clone()));
    }
    // Poll SIGTERM even during the initial cache scan: it may need peers already stopped.
    let shutdown = async {
        term.recv().await;
        shutdown_signal.store(true, Ordering::Release);
        if restart {
            let s = stores.clone();
            yielding.spawn(async move {
                loop {
                    for cell in &s {
                        cell.yield_leadership();
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
        }
        if !shutdown_delay.is_zero() {
            eprintln!("tenon: shutdown delay {shutdown_delay:?}");
            tokio::time::sleep(shutdown_delay).await;
        }
        if restart {
            eprintln!("tenon: stopping for restart");
        } else {
            eprintln!("tenon: draining before exit");
            let mut leaving = tokio::task::JoinSet::new();
            for s in stores.clone() {
                leaving.spawn(async move { s.leave().await });
            }
            leaving.join_all().await;
        }
    };
    tokio::pin!(shutdown);
    // One shared `Api`: cloning its fields per request is a dozen contended atomics.
    let mut api = tokio::select! {
        api = Api::with_cells(&stores, bookmark, max_read, max_write, api::LIST_BUDGET) => api,
        _ = &mut shutdown => {
            drop(listener);
            for s in &stores { s.shutdown().await; }
            return Ok(());
        }
    };
    let registry = api.registry();
    registry.borrow().check_reserved(&reserved)?;
    api.reserved.set(reserved).unwrap();
    let client_auth = Arc::new(authn::ClientAuth {
        registry,
        direct: Some(client_verifier),
        services: service_roots.as_deref().map(authn::verifier).transpose()?,
        peer: peer_verifier,
    });
    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_auth.clone())
        .with_single_cert(authn::load_certs(&cert)?, authn::load_key(&key)?)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(16384);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    api.issuer = issuer;
    api.extensions = extensions;
    api.shutting_down = shutting_down;
    api.peer_advertise = advertise;
    let api = Arc::new(api);
    let metrics = api.clone();
    tenon_client::metrics::serve(move |out| metrics.metrics(out))?;
    let _ = stats_api.set(api.clone());
    api_ready.store(true, Ordering::Release);
    eprintln!("tenon node listening on https://{listen}");
    // Every connection holds an fd, as does every SST: keep half the limit for storage.
    let max_conns = open_files().map_or(MAX_CONNECTIONS, |n| (n / 2).clamp(64, MAX_CONNECTIONS));
    if max_conns < MAX_CONNECTIONS {
        eprintln!(
            "tenon: the open-file limit allows {max_conns} client connections and fewer SSTs \
            than a large data dir needs; raise it (ulimit -n {})",
            2 * MAX_CONNECTIONS
        );
    }
    let conns = Arc::new(tokio::sync::Semaphore::new(max_conns));
    let peer_conns = PeerConns::default();
    // Per-connection shutdown: SIGTERM below, and each connection's own client-cert expiry.
    let (stop_tx, stop_rx) = watch::channel(false);
    loop {
        let r = tokio::select! {
            r = listener.accept() => r,
            _ = &mut shutdown => break,
        };
        // E.g. out of fds: keep serving the open connections and retry.
        let (stream, peer) = match r {
            Ok(s) => s,
            Err(e) => {
                eprintln!("tenon: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Over a cap: close at once.
        let Ok(permit) = conns.clone().try_acquire_owned() else {
            continue;
        };
        let Some(peer_conn) = peer_conns.acquire(peer.ip()) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let api = api.clone();
        let cv = client_auth.clone();
        let mut stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _peer_conn = peer_conn;
            let Ok(Ok(tls)) = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
                return;
            };
            let chain = tls.get_ref().1.peer_certificates().unwrap_or(&[]);
            let (proxy, cert) = match chain.split_first() {
                None => (None, None),
                Some((cert, rest)) => {
                    let leaf = authn::identity(cert);
                    match cv.classify(cert, rest, rustls::pki_types::UnixTime::now()) {
                        Ok(Some(p)) if p.is_direct() => (Some(p), Some(leaf)),
                        Ok(Some(p)) if p.allows(&leaf.user) => (Some(p), None),
                        Ok(None) => (None, Some(leaf)),
                        _ => return,
                    }
                }
            };
            let mut registry = cv.registry.clone();
            let registration = proxy.clone();
            let revoked = async move {
                if let Some(p) = registration {
                    let _ = registry.wait_for(|r| !r.current(&p)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            // A client cert authenticates the connection once; its identity must not outlive it.
            let cert_expiry = chain.first().and_then(|leaf| authn::not_after(leaf)).and_then(|t| {
                let now = UNIX_EPOCH.elapsed().unwrap_or_default();
                tokio::time::Instant::now().checked_add(Duration::from_secs(t).saturating_sub(now))
            });
            let busy = Arc::new(AtomicUsize::new(0));
            let service_busy = busy.clone();
            let service = hyper::service::service_fn(move |mut req: hyper::Request<_>| {
                let api = api.clone();
                service_busy.fetch_add(1, Ordering::Relaxed);
                let guard = service_busy.clone();
                let proxy = proxy.clone();
                let ident = authn::authenticate(req.headers_mut(), proxy.as_deref(), cert.as_ref());
                // Hyper moves the boxed future into the HTTP/2 stream task. Allocate first so
                // rustc can copy just the captures; Box::pin copied all 8 KiB per request.
                let slot = Box::new_uninit();
                let route = async move {
                    let t = std::time::Instant::now();
                    tenon::stats::INFLIGHT.fetch_add(1, Ordering::Relaxed);
                    let _inflight = tenon::stats::Request;
                    let resp = api::route_authenticated(&api, ident, proxy, req).await;
                    let class = usize::from(resp.status().as_u16() / 100).min(5);
                    tenon::stats::RESPONSES[class].fetch_add(1, Ordering::Relaxed);
                    tenon::stats::API.since(t);
                    // The Arc lives until the body is dropped: a watch's body outlives `route`.
                    let body = resp.map(|b| {
                        b.map_frame(move |f| {
                            let _ = &guard;
                            f
                        })
                        .boxed()
                    });
                    Ok::<_, Infallible>(body)
                };
                Box::into_pin(Box::write(slot, route))
            });
            let mut b = Builder::new(TokioExecutor::new());
            (b.http1().timer(TokioTimer::new())).header_read_timeout(HANDSHAKE_TIMEOUT);
            // Pings find dead connections that hold watches.
            b.http2()
                .timer(TokioTimer::new())
                .max_concurrent_streams(250)
                .initial_connection_window_size(WINDOWS.0)
                .initial_stream_window_size(WINDOWS.1)
                .keep_alive_interval(Duration::from_secs(30))
                .keep_alive_timeout(Duration::from_secs(20));
            let h2_preface = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            let io = TokioIo::new(ApiIo { tls, h2_preface });
            let conn = b.serve_connection(io, service);
            tokio::pin!(conn);
            let stop = async move {
                let expiry = async move {
                    match cert_expiry {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = stop_rx.changed() => false,
                    _ = expiry => true,
                }
            };
            tokio::pin!(stop);
            let idle = async move {
                loop {
                    tokio::time::sleep(IDLE_TIMEOUT).await;
                    // Non-body owners: this future and the service's `service_busy`.
                    if Arc::strong_count(&busy) == 2 && busy.swap(0, Ordering::Relaxed) == 0 {
                        break;
                    }
                }
            };
            tokio::pin!(idle);
            tokio::select! {
                _ = revoked => {}
                r = &mut conn => { let _ = r; }
                expired = &mut stop => {
                    conn.as_mut().graceful_shutdown();
                    let grace = if expired {
                        CERT_EXPIRY_GRACE
                    } else {
                        Duration::from_secs(5)
                    };
                    let _ = timeout(grace, conn.as_mut()).await;
                }
                _ = &mut idle => {
                    conn.as_mut().graceful_shutdown();
                    let _ = timeout(Duration::from_secs(5), conn.as_mut()).await;
                }
            }
        });
    }
    // Requests in flight finish; open watches are cut (clients resume elsewhere).
    drop(listener);
    if restart {
        // Give active pools an explicit refusal before GOAWAY, including sockets
        // still negotiating TLS/HTTP (graceful_shutdown cancels protocol detection).
        let mut draining = tokio::task::JoinSet::new();
        for s in stores.clone() {
            draining.spawn(async move { s.prepare_restart().await });
        }
        if timeout(Duration::from_secs(5), draining.join_all()).await.is_err() {
            eprintln!("tenon: timed out draining forwarded writes");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let _ = stop_tx.send(true);
    let _ = timeout(Duration::from_secs(5), async {
        let _ = conns.acquire_many(max_conns as u32).await;
    })
    .await;
    for s in &stores {
        s.shutdown().await;
    }
    Ok(())
}

/// An ordinal's original generation lives at the mount root. Later generations have
/// their own id files (including any subsequent disk-loss renewals).
struct Generation {
    ordinal: u32,
    id: u32,
    root: PathBuf,
    dir: PathBuf,
    multiple: bool,
}

impl Generation {
    /// Point the store at the current generation before starting the mesh or opening any cores.
    fn load(ordinal: u32, data: &mut [PathBuf]) -> Result<Self, Box<dyn Error>> {
        let multiple = data.len() > 1;
        let dir = data.first_mut().ok_or("--ordinal requires --data")?;
        let root = dir.clone();
        let initial = match std::fs::read_to_string(root.join("generation")) {
            Ok(_) if multiple => return Err("cannot add volumes to a regrown node".into()),
            Ok(v) => {
                let i: u32 = v.parse()?;
                if i < 2000 || i % 1000 != ordinal {
                    return Err("invalid storage generation".into());
                }
                dir.push(format!("host-{i}"));
                if !dir.is_dir() {
                    return Err("missing storage generation".into());
                }
                i
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => 1000 + ordinal,
            Err(e) => return Err(e.into()),
        };
        let f = dir.join("id");
        let id = match std::fs::read_to_string(&f) {
            Ok(v) => pflag(&f.display().to_string(), &v, v.trim().parse())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => initial,
            Err(e) => return Err(e.into()),
        };
        if id < initial || id % 1000 != ordinal {
            return Err(format!(
                "{}: node id {id} does not match --ordinal {ordinal}",
                f.display()
            )
            .into());
        }
        Ok(Self { ordinal, id, root, dir: dir.clone(), multiple })
    }

    fn monitor(self, stores: &[Store]) -> io::Result<()> {
        let Self { ordinal, id, root, dir, multiple } = self;
        // Only a local, explicit request can switch directories. Neither a
        // restart nor a leftover request file is an authorization to regrow.
        let mut requests = signal(SignalKind::user_defined1())?;
        let s = stores.to_vec();
        tokio::spawn(async move {
            while requests.recv().await.is_some() {
                if multiple {
                    eprintln!("tenon: cannot regrow a multi-volume node; replace the whole node");
                    continue;
                }
                match regrow(&s, &root).await {
                    Ok(next) => {
                        eprintln!("tenon: retired {id}, restarting with fresh storage as {next}");
                        std::process::exit(0);
                    }
                    Err(e) => eprintln!("tenon: refusing regrowth: {e}"),
                }
            }
        });
        let s = stores.to_vec();
        tokio::spawn(async move {
            for cell in &s {
                if !cell.fenced().await {
                    return;
                }
            }
            if multiple {
                eprintln!("tenon: multi-volume node {id} fenced; replace the whole node");
                std::process::exit(1);
            }
            // The next id not retired: a listed one may be this dir's own from before the wipe
            // (restarting under it retires it).
            let states: Vec<_> = s.iter().filter_map(Store::state).collect();
            let next = (1..).map(|k| 1000 * k + ordinal).find(|i| {
                *i > id && states.iter().all(|st| st.nodes.get(i).is_none_or(|x| !x.dead))
            });
            let next = next.unwrap().to_string();
            let r = tenon::coordinator::durable(&dir, "id", next.as_bytes());
            eprintln!("tenon: data dir lost under node id {id}: restarting as {next} ({r:?})");
            std::process::exit(1);
        });
        Ok(())
    }
}

async fn regrow(stores: &[Store], root: &Path) -> Result<u32, Box<dyn Error>> {
    let request = root.join("regrow");
    let bytes = std::fs::read(&request)?;
    std::fs::remove_file(request)?;
    let (id, nonce, version) = serde_json::from_slice(&bytes)?;
    let next = stores[0].regrow_id(id, nonce, version).await?;
    for s in &stores[1..] {
        // Versions are local. Each cell must independently confirm this retirement.
        s.regrow_id(id, nonce, 0).await?;
    }
    // Publish only after the empty directory is durable. Never adopt an
    // existing directory, even one orphaned by an interrupted switch.
    std::fs::create_dir(root.join(format!("host-{next}")))?;
    std::fs::File::open(root)?.sync_all()?;
    tenon::coordinator::durable(root, "generation", next.to_string().as_bytes())?;
    Ok(next)
}

/// `tenon admin (node add ID=ADDR | node remove ID | split G | ranges LO=G,...) --server https://HOST:PORT --cert F --key F --ca F`:
/// one POST to /tenon/admin/nodes (the node retries until the state shows the change).
async fn admin(args: &[String]) -> Result<(), Box<dyn Error>> {
    let (mut server, mut tls, mut pos) = (None, Tls::default(), vec![]);
    let mut cell = 0u32;
    for (f, v) in flags(&args[2..]).map_err(|e| format!("{e}\n{USAGE}"))? {
        match f.as_str() {
            "--server" => server = Some(v),
            "--cell" => cell = pflag(&f, &v, v.parse())?,
            "--cert" => tls.cert = v,
            "--key" => tls.key = v,
            "--ca" => tls.ca = v,
            "" => pos.push(v),
            _ => return Err(USAGE.into()),
        }
    }
    let pos: Vec<&str> = pos.iter().map(String::as_str).collect();
    let op = match pos[..] {
        ["node", "add", p] => {
            let (id, addr) = peer(p)?;
            Admin::Add(id, addr)
        }
        ["node", "remove", id] => Admin::Remove(id.parse()?),
        ["split", g] => Admin::Split(g.parse()?),
        ["ranges", r] => Admin::Ranges(
            (r.split(','))
                .map(|p| {
                    let (lo, g) = p.split_once('=').ok_or("expected LO=GROUP")?;
                    Ok((lo.parse()?, g.parse()?))
                })
                .collect::<Result<_, Box<dyn Error>>>()?,
        ),
        ["node", "add"] => return Err(format!("admin node add: missing ID=ADDR\n{USAGE}").into()),
        ["node", "remove"] => return Err(format!("admin node remove: missing ID\n{USAGE}").into()),
        ["split"] => return Err(format!("admin split: missing GROUP\n{USAGE}").into()),
        ["ranges"] => return Err(format!("admin ranges: missing LO=GROUP,...\n{USAGE}").into()),
        _ => return Err(USAGE.into()),
    };
    let server = server.ok_or(USAGE)?;
    let host = server.trim_start_matches("https://").trim_end_matches('/');
    if [&tls.cert, &tls.key, &tls.ca].iter().any(|f| f.is_empty()) {
        return Err(USAGE.into());
    }
    let cfg = tls.client()?;
    let name = host.rsplit_once(':').map_or(host, |h| h.0).trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(name.to_string())?;
    let resp = timeout(Duration::from_secs(30), async move {
        let tcp = tokio::net::TcpStream::connect(host).await?;
        let mut io = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await?;
        let body = serde_json::to_string(&op)?;
        let req = format!(
            "POST /tenon/admin/nodes?cell={cell} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        io.write_all(req.as_bytes()).await?;
        let mut resp = String::new();
        // Peers may close without close_notify; cap the read so a hostile server cannot OOM us.
        let _ = io.take(1 << 20).read_to_string(&mut resp).await;
        Ok::<_, Box<dyn Error>>(resp)
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "request timed out after 30s")
    })??;
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    println!("{body}");
    match head.split(' ').nth(1) {
        Some("200") => Ok(()),
        s => Err(format!("status {}", s.unwrap_or("none")).into()),
    }
}

fn parse_duration(s: &str) -> Result<Duration, Box<dyn Error>> {
    let units = [("ms", 1e-3), ("s", 1.0), ("m", 60.0), ("h", 3600.0)];
    let (num, unit) =
        (units.iter()).find_map(|&(u, k)| Some((s.strip_suffix(u)?, k))).unwrap_or((s, 1.0));
    Ok(Duration::from_secs_f64(num.parse::<f64>()? * unit))
}
