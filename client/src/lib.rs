//! Client for the Tenon API: pooled HTTP/2 connections over TLS, typed objects, watches,
//! conditional [`Transaction`]s, a watch-backed cache ([`Informer`]) and [`Controller`]s.
#![forbid(unsafe_code)]

mod controller;
mod election;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod identity;
pub mod metrics;
pub mod proxy;
mod queue;
#[doc(hidden)]
pub mod runtime;
pub mod stream;
mod token;
mod transaction;

pub use controller::{Cached, Controller, Finalizer, Queue, finalizer, remove_finalizer};
pub use election::{Election, ElectionOptions};
pub use token::Token;
pub use transaction::{Read, Transaction};

/// Immutable shard assigned to an object on creation.
pub const SHARD: &str = "tenon.io/shard";
pub const SHARDS: u32 = 64;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::hash::BuildHasher;
use std::io;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{RootCertStore, crypto::CryptoProvider};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit, mpsc, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_rustls::TlsConnector;

pub use bytes::Bytes;
pub use hyper::Method;

pub const MERGE_PATCH: &str = "application/merge-patch+json";
const JSON: &str = "application/json";
const CBOR: &str = "application/cbor";
const AFFINITY: &str = "tenon-affinity";
const META: &str = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
const CONNECT: Duration = Duration::from_secs(10);
// Outlives the server's 30 s write timeout, so its honest 504 arrives first.
const REQUEST: Duration = Duration::from_secs(35);
// 429, 503 and unreachable servers are retried (across servers) for this long.
const RETRY: Duration = Duration::from_secs(30);
const BACKOFF: Duration = Duration::from_millis(200);
// A body-less idempotent GET can race another server once the first is this slow.
const HEDGE: Duration = Duration::from_millis(100);
// A frozen server answers nothing, not even pings: detect it within about twice this, even
// while the connection is idle, so its slot reconnects instead of hanging requests.
const KEEPALIVE: Duration = Duration::from_secs(5);
// Fixed HTTP/2 receive windows, per connection and per stream. h2 ends a connection, and every
// request on it, once the DATA frames under 256 bytes not read yet cost more than half its
// window, at 256 bytes less their size each. Adaptive windows start at 64 KiB: some 250
// bookmarks, about one per watch, so a process busy for a few seconds lost its connections.
const WINDOWS: (u32, u32) = (5 << 20, 2 << 20);
// Tenon allows 250 concurrent streams per connection; leave 50 for unary requests.
const WATCH_STREAMS: usize = 200;
// Watches request bookmarks (every 3 s by default): a stream silent this long since its first is
// dead. Before it, the server is catching up, which for a selector matching little of a big type
// can be silent for minutes.
const IDLE: Duration = Duration::from_secs(30);

/// A failed request: the server's `Status`, or `code` 0 for transport and decode errors.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Error {
    pub code: u16,
    pub reason: String,
    pub message: String,
    /// Structured Status details, e.g. the earliest retained position on a stream gap.
    pub details: serde_json::Value,
}

// Only the transport knows whether it lost a possible success. Keep that
// decision separate from the server's Status and the public diagnostic.
struct RequestError {
    error: Error,
    ambiguous: bool,
}

impl From<Error> for RequestError {
    fn from(error: Error) -> Self {
        Self {
            error,
            ambiguous: false,
        }
    }
}

impl Error {
    /// A later bookmark cannot certify a watch that missed an event.
    #[doc(hidden)]
    pub fn relist(&self) -> bool {
        self.code == 410 || self.reason == "Decode"
    }

    fn ambiguous(mut self) -> RequestError {
        self.message
            .push_str("; the request may or may not have been applied");
        RequestError {
            error: self,
            ambiguous: true,
        }
    }

    fn new(reason: &str, message: impl std::fmt::Display) -> Self {
        let message = message.to_string();
        let reason = reason.into();
        Error {
            code: 0,
            reason,
            message,
            ..Default::default()
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.code, self.reason, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Object metadata. Fields not listed here are dropped when decoding typed objects.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Meta {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub generate_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resource_version: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub generation: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub creation_timestamp: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub deletion_timestamp: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub finalizers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub owner_references: Vec<serde_json::Value>,
}

fn is_zero<T: Default + PartialEq>(n: &T) -> bool {
    *n == T::default()
}

/// A typed API object.
pub trait Resource: Serialize + DeserializeOwned + Send + Sync + 'static {
    fn meta(&self) -> &Meta;
}

/// An object whose type is known only at runtime.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Object {
    #[serde(default)]
    pub metadata: Meta,
    #[serde(flatten)]
    pub rest: serde_json::Map<String, serde_json::Value>,
}

impl Resource for Object {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

// Metadata feeds, bookmarks and deletes skip all other fields.
#[derive(Deserialize, Serialize)]
struct Stub {
    #[serde(default)]
    metadata: Meta,
}

impl Resource for Stub {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

/// Connection settings, usually loaded from a TOML file with [`Config::load`]:
///
/// ```toml
/// servers = ["tenon.example.com:443"]   # DNS names stand for all their addresses
/// connections = 3
/// ca = "/etc/tenon/ca.crt"              # a file, or the PEM itself
/// cert = """
/// -----BEGIN CERTIFICATE-----
/// ...
/// """
/// key = "/etc/tenon/client.key"
/// # or: token = "/var/run/secrets/tenon/token"
/// ```
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Run platform agents against tenant workloads on shared infrastructure.
    pub fleet: bool,
    /// `host:port` of API servers. Any server serves any request, so the client connects to a
    /// few of their addresses at random and spreads requests across those.
    pub servers: Vec<String>,
    /// HTTP/2 connections to start with, each to a different address if there are enough and
    /// each multiplexing many requests; 0 means 3. More are opened when long-lived watches
    /// need capacity. A failed one is replaced with another address.
    pub connections: usize,
    /// Prefer an already connected leader for repeated requests to a named object.
    /// Off by default; requires at least two connections.
    pub affinity: bool,
    /// CA bundle for server certificates: PEM, the path of a PEM file, or an `https://` URL
    /// fetched once with curl, which trusts the system's CAs.
    pub ca: String,
    /// Client certificate and key, PEM or paths; empty when authenticating with a token.
    pub cert: String,
    pub key: String,
    /// Bearer token (OIDC, such as a Kubernetes service account token), or the path of a file
    /// holding one (a value with a `/`, which tokens lack), read again every minute.
    pub token: String,
    /// Command printing a bearer token, run (without a shell) again every minute, such as
    /// `["az", "account", "get-access-token", ...]`.
    pub token_command: Vec<String>,
    /// TLS server name; empty uses each server's host.
    pub server_name: String,
}

impl Config {
    pub fn load(path: &str) -> io::Result<Config> {
        let s = std::fs::read_to_string(path).map_err(|e| context(path, e))?;
        toml::from_str(&s).map_err(|e| context(path, io::Error::other(e)))
    }
}

fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// PEM text, or the contents of the file it names.
fn pem(v: &str) -> io::Result<Vec<u8>> {
    match v.trim_start().starts_with("-----BEGIN") {
        true => Ok(v.as_bytes().to_vec()),
        false => std::fs::read(v).map_err(|e| context(v, e)),
    }
}

#[derive(Clone)]
struct Connection {
    authority: String,
    addr: std::net::SocketAddr,
    tx: SendRequest<Full<Bytes>>,
    draining: Arc<AtomicBool>,
}

impl Connection {
    fn healthy(&self) -> bool {
        !self.tx.is_closed() && !self.draining.load(Ordering::Acquire)
    }

    async fn send(
        &mut self,
        req: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, hyper::client::conn::TrySendError<Request<Full<Bytes>>>> {
        let r = self.tx.try_send_request(req).await?;
        if r.headers().contains_key("tenon-draining") {
            // Retire just this connection, even if it was the hedge. Other streams
            // still own their responses; the next reservation advances to a new peer.
            self.draining.store(true, Ordering::Release);
        }
        Ok(r)
    }
}

/// One connection, its long-lived watches and unary attempts awaiting headers.
#[derive(Default)]
struct Slot {
    conn: Arc<Mutex<(Option<std::net::SocketAddr>, Option<Connection>)>>,
    issuer: AtomicU32,
    watches: AtomicUsize,
    unary: AtomicUsize,
}

impl Slot {
    fn ready(&self) -> Option<std::net::SocketAddr> {
        let guard = self.conn.try_lock().ok()?;
        let c = guard.1.as_ref()?;
        (self.watches.load(Ordering::Relaxed) < WATCH_STREAMS && c.healthy()).then_some(c.addr)
    }
}

// Direct-mapped: the high hash bits and leader change together, so a bucket
// collision costs a miss. A late failure can't clear a newer, different hint.
struct Affinity<'a> {
    bucket: &'a AtomicU64,
    key: u64,
    old: u64,
}

impl Affinity<'_> {
    fn leader(&self) -> u32 {
        let hit = self.old >> 32 == self.key >> 32;
        if hit { self.old as u32 } else { 0 }
    }

    fn update(
        self,
        pool: &Pool,
        r: &Reservation,
        conn: &Connection,
        headers: Option<&hyper::HeaderMap>,
    ) {
        use Ordering::Relaxed;
        let (issuer, leader) = headers.and_then(affinity_tags).unwrap_or_default();
        // A reply from a retired connection must never label its replacement.
        if issuer != 0
            && r.slot.issuer.load(Relaxed) != issuer
            && let Ok(guard) = r.slot.conn.try_lock()
            && let Some(current) = &guard.1
            && Arc::ptr_eq(&current.draining, &conn.draining)
        {
            pool.set_issuer(r, issuer);
        }
        if leader != self.leader() {
            let Self { bucket, key, old } = self;
            let next = key | u64::from(leader);
            let _ = bucket.compare_exchange(old, next, Relaxed, Relaxed);
        }
    }
}

fn affinity_tags(headers: &hyper::HeaderMap) -> Option<(u32, u32)> {
    let mut values = headers.get_all(AFFINITY).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() || raw.contains('+') {
        return None;
    }
    let (a, b) = raw.split_once('.')?;
    let tags = (a.parse().ok()?, b.parse().ok()?);
    (tags.0 != 0 && tags.1 != 0).then_some(tags)
}

struct Reservation {
    i: usize,
    slot: Arc<Slot>,
    watch: bool,
}

impl Reservation {
    fn new(slots: &[Arc<Slot>], i: usize, watch: bool) -> Self {
        let r = Self {
            i,
            slot: slots[i].clone(),
            watch,
        };
        r.counter().fetch_add(1, Ordering::Relaxed);
        r
    }

    fn counter(&self) -> &AtomicUsize {
        if self.watch {
            &self.slot.watches
        } else {
            &self.slot.unary
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.counter().fetch_sub(1, Ordering::Relaxed);
    }
}

struct Slots {
    all: Vec<Arc<Slot>>,
    by_issuer: HashMap<u32, Vec<usize>>,
}

/// Connection slots, grown as watches need room.
struct Pool {
    slots: RwLock<Slots>,
    next: AtomicUsize,
    hedges: Semaphore,
}

impl Pool {
    fn new(n: usize) -> Self {
        Pool {
            slots: RwLock::new(Slots {
                all: (0..n).map(|_| Arc::default()).collect(),
                by_issuer: HashMap::new(),
            }),
            next: AtomicUsize::new(0),
            // One extra read per other configured slot, with room for two even in
            // small pools. Adding connections for watches doesn't raise the limit.
            hedges: Semaphore::new((n - 1).max(2)),
        }
    }

    fn len(&self) -> usize {
        self.slots.read().unwrap().all.len()
    }

    // Caller holds this connection's mutex. Only learning or retiring a peer
    // changes the index; reservations only ever try_lock a connection.
    fn set_issuer(&self, r: &Reservation, issuer: u32) {
        let old = r.slot.issuer.load(Ordering::Relaxed);
        if old == issuer {
            return;
        }
        let mut slots = self.slots.write().unwrap();
        if old != 0 {
            let ids = slots.by_issuer.get_mut(&old).unwrap();
            ids.retain(|&i| i != r.i);
            if ids.is_empty() {
                slots.by_issuer.remove(&old);
            }
        }
        if issuer != 0 {
            let ids = slots.by_issuer.entry(issuer).or_default();
            ids.insert(ids.partition_point(|&i| i < r.i), r.i);
        }
        r.slot.issuer.store(issuer, Ordering::Relaxed);
    }

    async fn hedge(&self, i: usize) -> (Reservation, SemaphorePermit<'_>) {
        // Wait in FIFO order while the original request keeps running. Skipping
        // the hedge entirely could strand a read on a frozen peer.
        let permit = self.hedges.acquire().await.expect("never closed");
        let slots = &self.slots.read().unwrap().all;
        let r = Reservation::new(slots, (i + 1) % slots.len(), false);
        (r, permit)
    }

    // A slot is not a peer: several connections can lead to the same pod.
    // Never queue behind a reconnect on the fast rejection path.
    fn alternate(&self, addr: std::net::SocketAddr) -> Option<Reservation> {
        let slots = &self.slots.read().unwrap().all;
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let i = (0..slots.len())
            .map(|off| start.wrapping_add(off) % slots.len())
            .filter(|&i| slots[i].ready().is_some_and(|a| a != addr))
            .min_by_key(|&i| slots[i].unary.load(Ordering::Relaxed))?;
        Some(Reservation::new(slots, i, false))
    }

    /// Cap watches at WATCH_STREAMS to leave unary headroom. Only grow when
    /// every slot is watch-full, regardless of how many unary calls are pending.
    fn reserve(&self, watch: bool, leader: u32) -> Reservation {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let pick = |pool: &Slots| {
            let slots = &pool.all;
            let n = slots.len();
            let available = |&i: &usize| slots[i].watches.load(Ordering::Relaxed) < WATCH_STREAMS;
            let first = start % n;
            let mut i = (first..n).chain(0..first).find(available)?;
            // Keep round-robin on ties (including cold starts). Rotate the alternate
            // each lap so a stalled slot doesn't divert all its traffic to one peer.
            if !watch && n > 1 {
                let j = (i + 1 + (start / n) % (n - 1)) % n;
                if available(&j)
                    && slots[j].unary.load(Ordering::Relaxed)
                        < slots[i].unary.load(Ordering::Relaxed)
                {
                    i = j;
                }
                // Spill hot keys back to the normal choice before exhausting unary headroom.
                if leader != 0
                    && let Some(ids) = pool.by_issuer.get(&leader)
                {
                    // With several connections the extra load adds up at one peer.
                    let slack = match ids.len() {
                        1 => 8,
                        2 => 6,
                        _ => 4,
                    };
                    let mut limit = (slots[i].unary.load(Ordering::Relaxed) + slack).min(48);
                    // Prefer the least busy of a few matches, rotating on ties.
                    let at = ids.partition_point(|&k| k < first);
                    let matches = ids[at..].iter().chain(&ids[..at]).take(128);
                    for k in matches.copied().filter(available).take(4) {
                        let slot = &slots[k];
                        let load = slot.unary.load(Ordering::Relaxed);
                        if load < limit && slot.ready().is_some() {
                            i = k;
                            limit = load;
                            if load == 0 {
                                break;
                            }
                        }
                    }
                }
            }
            Some(i)
        };
        if !watch {
            let slots = self.slots.read().unwrap();
            if let Some(i) = pick(&slots) {
                return Reservation::new(&slots.all, i, false);
            }
        }
        // Recheck under the write lock: another caller may have grown the pool.
        let mut slots = self.slots.write().unwrap();
        let i = pick(&slots).unwrap_or_else(|| {
            slots.all.push(Arc::default());
            slots.all.len() - 1
        });
        Reservation::new(&slots.all, i, watch)
    }
}

/// Cumulative across a client and its clones. Responses include terminal errors;
/// retries count extra attempts started (including transport and auth, excluding hedges).
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub struct RetryStats {
    pub retries: u64,
    /// Speculative GET attempts started on a different peer, regardless of which reply wins.
    #[serde(default)]
    pub hedges: u64,
    pub http_429: u64,
    pub http_503: u64,
    /// Scheduled sleep for 429/503 responses, before any caller cancellation.
    pub wait_ms: u64,
}

impl RetryStats {
    /// Activity between two snapshots of the same client, including its clones.
    pub fn since(self, start: Self) -> Self {
        Self {
            retries: self.retries - start.retries,
            hedges: self.hedges - start.hedges,
            http_429: self.http_429 - start.http_429,
            http_503: self.http_503 - start.http_503,
            wait_ms: self.wait_ms - start.wait_ms,
        }
    }
}

#[derive(Default)]
struct RetryCounters {
    retries: AtomicU64,
    hedges: AtomicU64,
    http_429: AtomicU64,
    http_503: AtomicU64,
    wait_ms: AtomicU64,
}

type Peer = (String, std::net::SocketAddr);

// All cold slots share a resolution. A lost DNS reply can otherwise keep the
// whole pool behind the system resolver's five-second retransmit timer.
async fn lookup<T, F: Future<Output = io::Result<T>>>(query: impl Fn() -> F) -> io::Result<T> {
    let first = query();
    tokio::pin!(first);
    if let Ok(answer) = timeout(HEDGE, &mut first).await {
        return answer;
    }
    let second = query();
    tokio::pin!(second);
    tokio::select! {
        a = &mut first => if a.is_err() { second.await } else { a },
        b = &mut second => if b.is_err() { first.await } else { b },
    }
}

#[derive(Default)]
struct Routes {
    peers: Vec<Peer>,
    slots: Vec<usize>,
    checked: Option<Instant>,
}

impl Routes {
    // Keep each peer's balanced share, then fill the gaps. Replacing one pod
    // in a full pool should move just one slot, regardless of DNS order.
    fn update(&mut self, peers: Vec<Peer>, n: usize) {
        let mut counts = vec![0; peers.len()];
        let mut extra = n % peers.len();
        let base = n / peers.len();
        let mut slots = vec![usize::MAX; n];
        for (slot, &old) in slots.iter_mut().zip(&self.slots) {
            if let Some(i) = peers.iter().position(|p| p == &self.peers[old]) {
                if counts[i] == base && extra > 0 {
                    extra -= 1;
                } else if counts[i] >= base {
                    continue;
                }
                counts[i] += 1;
                *slot = i;
            }
        }
        for slot in slots.iter_mut().filter(|s| **s == usize::MAX) {
            let i = (0..peers.len()).min_by_key(|&i| counts[i]).unwrap();
            counts[i] += 1;
            *slot = i;
        }
        self.peers = peers;
        self.slots = slots;
    }
}

struct Inner {
    fleet: bool,
    feeds: runtime::Feeds,
    tls: TlsConnector,
    token: Option<Token>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    tunnel: Option<identity::Tunnel>,
    servers: Vec<String>,
    server_name: String,
    pool: Pool,
    affinity: Option<Box<[AtomicU64]>>,
    stats: RetryCounters,
    routes: RwLock<Routes>,
    lookup: Arc<Mutex<()>>,
    seed: std::collections::hash_map::RandomState,
    refresh: Duration,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Scope {
    Default,
    Platform,
    Tenant(Arc<str>),
    Cell(u32),
    Fleet, // Local informer fan-in, never a wire scope.
}

/// A cheaply cloneable handle to a pool of lazily (re)connected HTTP/2 connections.
#[derive(Clone)]
pub struct Client(Arc<Inner>, Scope);

fn tls_provider() -> Arc<CryptoProvider> {
    // Keep ring as the fallback; rustls 0.23.48 deprecated it for lack of post-quantum support.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    CryptoProvider::get_default()
        .expect("provider installed above")
        .clone()
}

impl Client {
    fn same_space(&self, other: &Self) -> bool {
        !matches!(self.1, Scope::Cell(_) | Scope::Fleet)
            && self.1 == other.1
            && Arc::ptr_eq(&self.0, &other.0)
    }

    /// Bind every request (including retries and transactions) to one tenant.
    /// Use its `metadata.uid` with either its client certificate or platform delegation.
    pub fn tenant(&self, uid: &str) -> Self {
        Self(self.0.clone(), Scope::Tenant(uid.into()))
    }

    /// Explicit platform scope. Tenant credentials cannot select it.
    pub fn platform(&self) -> Self {
        Self(self.0.clone(), Scope::Platform)
    }

    /// Discover the cells available to a platform principal with `aggregate` permission.
    pub async fn cells(&self) -> Result<Vec<u32>> {
        #[derive(Deserialize)]
        struct Cells {
            cells: Vec<u32>,
        }
        let Cells { mut cells } = self
            .call(Method::GET, "/tenon/cells", "", Bytes::new())
            .await?;
        cells.sort_unstable();
        cells.dedup();
        if cells.first() != Some(&0) {
            return Err(Error::new("Decode", "missing cell 0"));
        }
        Ok(cells)
    }

    /// Aggregate tenant lists and watches of platform-managed resources in one cell.
    /// Use [`Watch::next_scoped`] for events. Each cell has its own resource versions.
    pub fn cell(&self, id: u32) -> Self {
        Self(self.0.clone(), Scope::Cell(id))
    }

    pub fn fleet(&self) -> bool {
        self.0.fleet
    }

    /// When fleet mode is enabled, merge platform and cell streams in workload informers.
    pub fn workloads(&self) -> Self {
        if self.fleet() && matches!(self.1, Scope::Default | Scope::Platform) {
            Self(self.0.clone(), Scope::Fleet)
        } else {
            self.clone()
        }
    }

    /// Resolve the `UID:namespace` component of a fleet key, or `:namespace`
    /// for a platform object. Ordinary handles leave the namespace unchanged.
    pub fn resolve_namespace<'a>(&self, ns: &'a str) -> Result<(Self, &'a str)> {
        if self.1 != Scope::Fleet {
            return Ok((self.clone(), ns));
        }
        let (uid, ns) = ns
            .split_once(':')
            .ok_or_else(|| Error::new("BadRequest", "missing tenant UID"))?;
        if uid.is_empty() {
            return Ok((self.platform(), ns));
        }
        Ok((self.tenant(uid), ns))
    }
    /// Snapshot of retry counters shared by all clones.
    pub fn retry_stats(&self) -> RetryStats {
        let stats = &self.0.stats;
        RetryStats {
            retries: stats.retries.load(Ordering::Relaxed),
            hedges: stats.hedges.load(Ordering::Relaxed),
            http_429: stats.http_429.load(Ordering::Relaxed),
            http_503: stats.http_503.load(Ordering::Relaxed),
            wait_ms: stats.wait_ms.load(Ordering::Relaxed),
        }
    }

    pub fn new(c: &Config) -> io::Result<Client> {
        let provider = tls_provider();
        let ca = match c.ca.contains("://") {
            // Only https: the system's CAs vouch for the server that vouches for Tenon's.
            true => {
                let curl = "curl -fsSL --proto =https --proto-redir =https --max-time 30";
                let mut argv: Vec<&str> = curl.split(' ').collect();
                argv.push(&c.ca);
                token::run(&argv, REQUEST)?.into_bytes()
            }
            false => pem(&c.ca)?,
        };
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&ca) {
            roots
                .add(cert.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        }
        if roots.is_empty() {
            return Err(io::Error::other("no certificates in ca"));
        }
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots);
        let mut tls = if c.cert.is_empty() {
            builder.with_no_client_auth()
        } else {
            let certs = CertificateDer::pem_slice_iter(&pem(&c.cert)?)
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?;
            let key = PrivateKeyDer::pem_slice_iter(&pem(&c.key)?)
                .next()
                .transpose()
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("no private key in key"))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(io::Error::other)?
        };
        tls.alpn_protocols = vec![b"h2".to_vec()];
        if c.servers.is_empty() {
            return Err(io::Error::other("no servers"));
        }
        let n = if c.connections == 0 { 3 } else { c.connections };
        let seed = std::collections::hash_map::RandomState::new();
        Ok(Client(
            Arc::new(Inner {
                fleet: c.fleet,
                feeds: runtime::Feeds::default(),
                tls: TlsConnector::from(Arc::new(tls)),
                token: Token::load(&c.token, &c.token_command)?,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                tunnel: None,
                servers: c.servers.clone(),
                server_name: c.server_name.clone(),
                pool: Pool::new(n),
                affinity: (c.affinity && n > 1)
                    .then(|| (0..32768).map(|_| AtomicU64::default()).collect()),
                stats: RetryCounters::default(),
                routes: RwLock::default(),
                lookup: Arc::default(),
                refresh: Duration::from_secs(30 + seed.hash_one(0) % 15),
                seed,
            }),
            Scope::Default,
        ))
    }

    /// Open the shared pool concurrently, waiting for a round trip on each connection.
    /// Any HTTP response to `HEAD /` confirms transport readiness, not authorization.
    pub async fn warm_connections(&self) -> io::Result<()> {
        let deadline = Instant::now() + RETRY;
        let mut tasks = tokio::task::JoinSet::new();
        timeout(RETRY, async {
            let _guard = self.0.lookup.lock().await;
            self.resolve().await
        })
        .await??;
        let slots = self.0.pool.slots.read().unwrap().all.clone();
        for i in 0..slots.len() {
            let r = Reservation::new(&slots, i, false);
            let client = self.clone();
            tasks.spawn(async move {
                let mut c = client
                    .conn(&r, deadline)
                    .await
                    .map_err(|(s, e)| io::Error::new(e.kind(), format!("{s}: {e}")))?;
                let req = Request::head(format!("https://{}/", c.authority))
                    .body(Full::default())
                    .map_err(io::Error::other)?;
                c.tx.send_request(req).await.map_err(io::Error::other)?;
                io::Result::Ok(())
            });
        }
        while let Some(result) = timeout_at(deadline, tasks.join_next()).await? {
            result??;
        }
        Ok(())
    }

    // The caller holds lookup. Leave the last snapshot readable while waiting for DNS.
    async fn resolve(&self) -> io::Result<()> {
        self.0.routes.write().unwrap().checked = Some(Instant::now());
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.0.tunnel.is_some() {
            // One logical peer for pooling/hedging. Its address is never dialed.
            let peer = (self.0.server_name.clone(), ([0; 4], 0).into());
            self.0
                .routes
                .write()
                .unwrap()
                .update(vec![peer], self.0.pool.len());
            return Ok(());
        }
        let mut all = Vec::new();
        for s in &self.0.servers {
            match lookup(|| tokio::net::lookup_host(s.as_str())).await {
                Ok(addrs) => all.extend(addrs.map(|a| (s.clone(), a))),
                Err(e) => eprintln!("tenon-client: {s}: {e}"),
            }
        }
        // Different runners should fail over to different neighbors.
        all.sort_by_key(|(_, a)| (self.0.seed.hash_one(a), *a));
        all.dedup_by_key(|(_, a)| *a);
        let mut routes = self.0.routes.write().unwrap();
        routes.checked = Some(Instant::now());
        if all.is_empty() {
            Err(io::Error::other("no server address resolves"))
        } else {
            routes.update(all, self.0.pool.len());
            Ok(())
        }
    }

    async fn conn(
        &self,
        r: &Reservation,
        deadline: Instant,
    ) -> Result<Connection, (String, io::Error)> {
        let mut conn = match r.slot.conn.clone().try_lock_owned() {
            Ok(guard) => guard,
            Err(_) => timeout_at(deadline, r.slot.conn.clone().lock_owned())
                .await
                .map_err(|_| ("servers".into(), io::ErrorKind::TimedOut.into()))?,
        };
        if let Some(c) = conn.1.as_ref().filter(|c| c.healthy()) {
            // Refresh on traffic, off the request path. Keep serving through a
            // slow lookup; changed slots reconnect on their next reservation.
            let routes = self.0.routes.read().unwrap();
            let peer = &routes.peers[routes.slots[r.i]];
            if peer.1 == c.addr && peer.0 == c.authority {
                let now = Instant::now();
                if now >= deadline {
                    return Err((c.authority.clone(), io::ErrorKind::TimedOut.into()));
                }
                if routes
                    .checked
                    .is_some_and(|t| now.duration_since(t) >= self.0.refresh)
                    && let Ok(guard) = self.0.lookup.clone().try_lock_owned()
                {
                    let client = self.clone();
                    tokio::spawn(async move {
                        let _guard = guard;
                        let _ = timeout(CONNECT, client.resolve()).await;
                    });
                }
                return Ok(c.clone());
            }
        }
        conn.1 = None;
        self.0.pool.set_issuer(r, 0);
        // Each slot starts at a different address and moves on to the next after a failure.
        let ((s, addr), only_peer) = timeout_at(deadline, async {
            let _guard = self.0.lookup.lock().await;
            let checked = self.0.routes.read().unwrap().checked;
            if checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                self.resolve().await?;
            }
            let mut routes = self.0.routes.write().unwrap();
            let n = routes.peers.len();
            if n == 0 {
                return Err(io::Error::other("no server address resolves"));
            }
            if routes.slots.len() <= r.i {
                let start = routes.slots.len();
                routes.slots.extend((start..=r.i).map(|i| i % n));
            }
            let mut i = routes.slots[r.i];
            // A refresh may already have replaced the failed address.
            if conn.0 == Some(routes.peers[i].1) {
                i = (i + 1) % n;
            }
            conn.0 = Some(routes.peers[i].1);
            routes.slots[r.i] = i;
            Ok((routes.peers[i].clone(), n == 1))
        })
        .await
        .map_err(|_| ("servers".into(), io::ErrorKind::TimedOut.into()))?
        .map_err(|e| ("servers".into(), e))?;
        let now = Instant::now();
        if now >= deadline {
            return Err((s, io::ErrorKind::TimedOut.into()));
        }
        let host = match self.0.server_name.as_str() {
            "" => s.rsplit_once(':').map_or(s.as_str(), |(h, _)| h),
            n => n,
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name =
            ServerName::try_from(host.to_string()).map_err(|e| (s.clone(), io::Error::other(e)))?;
        let connector = self.0.tls.clone();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let port = self.0.tunnel.as_ref().map(|t| t.port);
        let stream = async move {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(port) = port {
                return identity::stream(port).await;
            }
            let tcp = TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            io::Result::Ok(tcp)
        };
        let connect = async move {
            let tls = connector.connect(name, stream.await?).await?;
            let (tx, conn) = http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .initial_connection_window_size(WINDOWS.0)
                .initial_stream_window_size(WINDOWS.1)
                .keep_alive_interval(KEEPALIVE)
                .keep_alive_timeout(KEEPALIVE)
                .keep_alive_while_idle(true)
                // Hyper uses one future type for both the connection and each
                // stream. Keep the TLS state out of every stream's task allocation.
                .handshake(TokioIo::new(Box::new(tls)))
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(conn);
            io::Result::Ok(tx)
        };
        let by = deadline.min(now + CONNECT);
        let setup = async move {
            let tx = match timeout_at(by, connect).await {
                Ok(r) if Instant::now() < by => r.map_err(|e| (s.clone(), e))?,
                _ => return Err((s, io::ErrorKind::TimedOut.into())),
            };
            let c = Connection {
                draining: Arc::new(AtomicBool::new(false)),
                authority: s,
                addr,
                tx,
            };
            conn.1 = Some(c.clone());
            Ok(c)
        };
        // Keep a slow handshake alive across short calls only when there is
        // nowhere else to dial. Otherwise cancellation frees the slot so the
        // next caller can rotate away from a stalled address immediately.
        let c = if only_peer {
            tokio::spawn(setup)
                .await
                .map_err(|e| ("servers".into(), io::Error::other(e)))??
        } else {
            setup.await?
        };
        if Instant::now() >= deadline {
            return Err((c.authority, io::ErrorKind::TimedOut.into()));
        }
        Ok(c)
    }

    /// The `Authorization` header. A token file or command is read again after a minute, or
    /// as soon as the server rejects the current token (`stale`).
    async fn auth(&self, stale: Option<&HeaderValue>) -> Result<Option<HeaderValue>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(t) = &self.0.tunnel {
            let (token, expiry) = t.bearer.borrow().clone();
            if t.bearer.has_changed().is_err() || expiry <= std::time::SystemTime::now() {
                return Err(Error::new("Unauthorized", "workload credential expired"));
            }
            return Self::bearer(&token);
        }
        let Some(source) = &self.0.token else {
            return Ok(None);
        };
        let stale = stale.and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "));
        let token = source
            .get(stale)
            .await
            .map_err(|e| Error::new("Unauthorized", e))?;
        Self::bearer(&token)
    }

    fn bearer(token: &str) -> Result<Option<HeaderValue>> {
        let mut h = HeaderValue::try_from(format!("Bearer {token}"))
            .map_err(|e| Error::new("Unauthorized", e))?;
        h.set_sensitive(true);
        Ok(Some(h))
    }

    fn affinity(&self, method: &Method, path: &str, watch: bool) -> Option<Affinity<'_>> {
        let table = self.0.affinity.as_ref()?;
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        // A raw call can also encode a watch in its query.
        let stream = |s: &str| {
            s.split_once('=').is_some_and(|(k, v)| {
                (k == "watch" || k.contains('%')) && (matches!(v, "1" | "true") || v.contains('%'))
            })
        };
        match *method {
            Method::GET if !watch && !query.split('&').any(stream) => (),
            Method::PATCH | Method::PUT | Method::DELETE if !watch => (),
            _ => return None,
        }
        let api = path.strip_prefix("/apis/")?;
        let mut parts = api.split('/').filter(|s| !s.is_empty());
        if !matches!((parts.nth(2)?, parts.count()), (_, 1) | ("namespaces", 3)) {
            return None;
        }
        let hash = self.0.seed.hash_one((&self.1, path));
        let bucket = &table[hash as usize % table.len()];
        let key = hash & 0xffff_ffff_0000_0000;
        let old = bucket.load(Ordering::Relaxed);
        Some(Affinity { bucket, key, old })
    }

    /// Sends a request, reserving a long-lived stream slot when `watch` is set.
    /// The returned guard keeps that slot accounted until the watch is dropped.
    async fn send_inner(
        &self,
        method: Method,
        path: &str,
        accept: &'static str,
        ctype: &str,
        body: Bytes,
        watch: bool,
    ) -> Result<(Response<Incoming>, Option<Reservation>), RequestError> {
        let mut tenant: Option<&str> = None;
        let scope = match &self.1 {
            Scope::Default => None,
            Scope::Platform => Some("platform".into()),
            Scope::Tenant(uid) => {
                // Direct mTLS requires the same path prefix that platform delegation accepts.
                if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err(Error::new("BadRequest", "invalid tenant UID").into());
                }
                if !path.starts_with('/') {
                    return Err(Error::new("BadRequest", "expected absolute path").into());
                }
                tenant = Some(uid);
                None
            }
            Scope::Cell(id) if method == Method::GET => Some(format!("cell/{id}")),
            Scope::Cell(_) => {
                return Err(Error::new("BadRequest", "cell scope is read-only").into());
            }
            Scope::Fleet => return Err(Error::new("BadRequest", "select a single scope").into()),
        };
        let (mut auth, mut renewed) = (self.auth(None).await?, false);
        let deadline = Instant::now() + RETRY;
        let mut alternate = None;
        let mut rerouted = false;
        let mut affinity = self.affinity(&method, path, watch);
        for attempt in 1.. {
            if attempt > 1 {
                self.0.stats.retries.fetch_add(1, Ordering::Relaxed);
            }
            let hint = affinity.take();
            let leader = hint.as_ref().map_or(0, Affinity::leader);
            let reserved = alternate
                .take()
                .unwrap_or_else(|| self.0.pool.reserve(watch, leader));
            let conn = self.conn(&reserved, deadline).await;
            let (err, sent) = match conn {
                // A server that is not trusted is not worth retrying.
                Err((s, e)) if e.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(Error::new("Forbidden", format_args!("{s}: {e}")).into());
                }
                Err((s, e)) => {
                    drop(reserved);
                    (Error::new("Unavailable", format_args!("{s}: {e}")), false)
                }
                Ok(mut conn) => {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if self.0.tunnel.is_some() {
                        // A reconnect or Retry-After may have outlived a short token.
                        auth = self.auth(None).await?;
                    }
                    let addr = conn.addr;
                    let s = std::mem::take(&mut conn.authority);
                    let build = |s: &str, affinity: bool| -> Result<Request<Full<Bytes>>> {
                        let uri = match tenant {
                            Some(uid) => ["https://", s, "/tenants/", uid, path].concat(),
                            None => ["https://", s, path].concat(),
                        };
                        let mut req = Request::builder()
                            .method(method.clone())
                            .uri(uri)
                            .header(header::ACCEPT, HeaderValue::from_static(accept));
                        if !ctype.is_empty() {
                            req = req.header(header::CONTENT_TYPE, ctype);
                        }
                        if let Some(auth) = &auth {
                            req = req.header(header::AUTHORIZATION, auth);
                        }
                        if let Some(scope) = &scope {
                            req = req.header("tenon-scope", scope);
                        }
                        if affinity {
                            req = req.header(AFFINITY, "1");
                        }
                        req.body(Full::new(body.clone()))
                            .map_err(|e| Error::new("BadRequest", e))
                    };
                    // Only body-less GETs are safe to repeat: writes may have been applied, and watches are
                    // long-lived streams.
                    let hedge = method == Method::GET && !watch && body.is_empty();
                    let first = conn.send(build(&s, hint.is_some())?);
                    let mut hedged = false;
                    let r = if !hedge {
                        timeout(REQUEST, first).await
                    } else {
                        tokio::pin!(first);
                        match timeout(HEDGE, &mut first).await {
                            Ok(r) => Ok(r),
                            Err(_) => {
                                let second = async {
                                    let (second, permit) = self.0.pool.hedge(reserved.i).await;
                                    hedged = true;
                                    // One DNS name can cover multiple peers, even during a rollout.
                                    if let Ok(mut other) = self.conn(&second, deadline).await
                                        && other.addr != addr
                                        && let Ok(req) = build(&other.authority, false)
                                    {
                                        self.0.stats.hedges.fetch_add(1, Ordering::Relaxed);
                                        timeout(REQUEST, other.send(req)).await
                                    } else {
                                        drop((second, permit));
                                        std::future::pending().await
                                    }
                                };
                                tokio::select! {
                                    r = timeout(REQUEST - HEDGE, &mut first) => r,
                                    r = second => r,
                                }
                            }
                        }
                    };
                    if let Some(hint) = hint {
                        let headers = match &r {
                            Ok(Ok(r)) if !hedged && r.status().is_success() => Some(r.headers()),
                            _ => None,
                        };
                        hint.update(&self.0.pool, &reserved, &conn, headers);
                    }
                    // Only watches retain their reservation beyond response headers.
                    let reserved = watch.then_some(reserved);
                    match r {
                        Err(_) => (
                            Error::new("Timeout", format_args!("{s}: no response")),
                            true,
                        ),
                        // Servers authenticate before doing anything, so any request is safe
                        // to retry.
                        Ok(Ok(r)) if r.status() == 401 && !renewed => {
                            let new = self.auth(auth.as_ref()).await?;
                            if new == auth {
                                return Ok((r, reserved));
                            }
                            (auth, renewed) = (new, true);
                            continue;
                        }
                        Ok(Ok(r)) if !matches!(r.status().as_u16(), 429 | 503) => {
                            return Ok((r, reserved));
                        }
                        Ok(Ok(r)) => {
                            let stats = &self.0.stats;
                            let counter = if r.status() == 429 {
                                &stats.http_429
                            } else {
                                &stats.http_503
                            };
                            counter.fetch_add(1, Ordering::Relaxed);
                            let wait = retry_after(r.headers());
                            // Don't treat an unsupported delay as permission to retry early.
                            if method == Method::GET
                                && r.headers().contains_key(header::RETRY_AFTER)
                                && wait.is_none()
                            {
                                return Err(error(r).await.into());
                            }
                            let (e, rejected) = response_error(r).await;
                            // Tenon explicitly asks us to retry rejected operations. A
                            // bare gateway 503 or truncated Status is not such a promise.
                            if method != Method::GET && (wait.is_none() || !rejected) {
                                return Err(e.ambiguous());
                            }
                            // A GET still waiting for a hedge permit hasn't had its
                            // chance at another peer, so allow the immediate reroute.
                            if attempt == 1
                                && !watch
                                && !hedged
                                && rejected
                                && e.code == 503
                                && wait == Some(0)
                                && Instant::now() < deadline
                                && let Some(next) = self.0.pool.alternate(addr)
                            {
                                alternate = Some(next);
                                rerouted = true;
                                continue;
                            }
                            let wait = retry_delay(e.code, wait, attempt - usize::from(rerouted));
                            if wait >= deadline.saturating_duration_since(Instant::now()) {
                                return Err(e.into());
                            }
                            drop(reserved);
                            stats
                                .wait_ms
                                .fetch_add(wait.as_millis() as u64, Ordering::Relaxed);
                            sleep(wait).await;
                            continue;
                        }
                        Ok(Err(e)) => {
                            // GOAWAY alone does not prove this stream was unprocessed.
                            let sent = e.message().is_none();
                            (dispatch_error(&s, e.into_error()), sent)
                        }
                    }
                }
            };
            if sent && method != Method::GET {
                return Err(err.ambiguous());
            }
            if Instant::now() >= deadline {
                return Err(err.into());
            }
            if attempt % self.0.pool.len() == 0 {
                sleep(BACKOFF).await;
            }
        }
        unreachable!()
    }

    /// Sends a request and decodes the JSON response, or returns the server's `Status`.
    pub async fn call<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        ctype: &str,
        body: Bytes,
    ) -> Result<R> {
        self.call_inner(method, path, JSON, ctype, body, false)
            .await
            .map_err(|e| e.error)
    }

    async fn call_inner<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        accept: &'static str,
        ctype: &str,
        body: Bytes,
        long_poll: bool,
    ) -> Result<R, RequestError> {
        let write = method != Method::GET;
        let (r, _slot) = self
            .send_inner(method, path, accept, ctype, body, long_poll)
            .await?;
        if !r.status().is_success() {
            return Err(error(r).await.into());
        }
        // A lost or undecodable success body must not look like a transient
        // failure to callers deciding whether to resubmit a mutation.
        timeout(REQUEST, r.into_body().collect())
            .await
            .map_err(|_| Error::new("Timeout", "response body"))
            .and_then(|b| b.map_err(|e| Error::new("Unavailable", e)))
            .and_then(|b| {
                if accept == CBOR {
                    ciborium::from_reader(b.aggregate().reader())
                        .map_err(|e| Error::new("Decode", e))
                } else {
                    serde_json::from_slice(&b.to_bytes()).map_err(|e| Error::new("Decode", e))
                }
            })
            .map_err(|e| if write { e.ambiguous() } else { e.into() })
    }

    /// Posts a transaction, `{"reads": [...], "writes": [...]}`, returning the
    /// `TransactionResult`.
    pub async fn transaction(&self, txn: &serde_json::Value) -> Result<serde_json::Value> {
        self.transaction_inner(txn).await.map_err(|e| e.error)
    }

    async fn transaction_inner(
        &self,
        txn: &serde_json::Value,
    ) -> Result<serde_json::Value, RequestError> {
        let body = serde_json::to_vec(txn).map_err(|e| Error::new("BadRequest", e))?;
        let path = "/apis/tenon.io/v1/transactions";
        self.call_inner(Method::POST, path, JSON, JSON, body.into(), false)
            .await
    }
}

fn dispatch_error(server: &str, e: hyper::Error) -> Error {
    let mut err = Error::new("Unavailable", format_args!("{server}: {e}"));
    if let Some(cause) = std::error::Error::source(&e) {
        let h2 = cause.downcast_ref::<h2::Error>();
        if let Some(io) = cause.downcast_ref::<io::Error>().or_else(|| h2?.get_io()) {
            let _ = write!(err.message, ": {}", io.kind());
        } else if let Some(h) = h2 {
            // GOAWAY debug data is arbitrary peer-supplied text.
            let _ = match h.reason() {
                Some(r) if h.is_go_away() => write!(err.message, ": GOAWAY {r:?}"),
                Some(r) if h.is_reset() => write!(err.message, ": RST_STREAM {r:?}"),
                Some(r) => write!(err.message, ": {r:?}"),
                None => Ok(()),
            };
        }
    }
    err
}

fn retry_after(headers: &hyper::HeaderMap) -> Option<u64> {
    let mut hints = headers.get_all(header::RETRY_AFTER).iter();
    let hint = hints.next()?.to_str().ok()?;
    if hints.next().is_some() || !hint.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    hint.parse().ok()
}

fn retry_delay(code: u16, seconds: Option<u64>, attempt: usize) -> Duration {
    match (code, seconds) {
        // A brief leadership gap needn't cost a whole second. Back off even
        // when the server permits immediate retry, in case the gap persists.
        (503, None | Some(0)) => Duration::from_millis(25 << (attempt - 1).min(5)),
        // Keep overload retries slow and never shorten a positive Retry-After.
        (_, seconds) => Duration::from_secs(seconds.unwrap_or(1).max(1)),
    }
}

async fn error(r: Response<Incoming>) -> Error {
    response_error(r).await.0
}

async fn response_error(r: Response<Incoming>) -> (Error, bool) {
    let status = r.status();
    let cbor = r
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == CBOR);
    let body = timeout(REQUEST, r.into_body().collect()).await;
    let body = body
        .ok()
        .and_then(|b| b.ok())
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    decode_error(status, &body, cbor)
}

fn decode_error(status: hyper::StatusCode, body: &[u8], cbor: bool) -> (Error, bool) {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Status {
        kind: String,
        status: String,
        #[serde(flatten)]
        error: Error,
    }
    let s: Status = if cbor {
        let mut rest = body;
        ciborium::from_reader(&mut rest)
            .ok()
            .filter(|_| rest.is_empty())
    } else {
        serde_json::from_slice(body).ok()
    }
    .unwrap_or_default();
    let mut e = s.error;
    // Check the body's code before replacing it with the HTTP status for callers.
    let rejected = s.kind == "Status"
        && s.status == "Failure"
        && e.code == status.as_u16()
        && matches!(
            (e.code, e.reason.as_str()),
            (429, "TooManyRequests") | (503, "ServiceUnavailable")
        );
    if e.message.is_empty() {
        e.message = String::from_utf8_lossy(body).into_owned();
    }
    if e.reason.is_empty() {
        e.reason = status.canonical_reason().unwrap_or_default().into();
    }
    e.code = status.as_u16();
    (e, rejected)
}

fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// An optional server-side filter for an aggregate [`Client::cell`] watch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchPartition {
    index: u32,
    count: u32,
    label: Option<String>,
}

impl WatchPartition {
    /// Select `hash % count == index`, with `index < count`. A count of one skips filtering.
    /// The hash is unsigned FNV-1a-64 of tenant UID, a zero byte and object UID, or the
    /// 16 hex digits in a trusted label. Missing or malformed hashes are broadcast.
    pub fn new(index: u32, count: u32, label: Option<&str>) -> Result<Self> {
        if index >= count {
            return Err(Error::new("BadRequest", "partition requires index < count"));
        }
        if let Some(key) = label
            && !Self::qualified(key)
        {
            return Err(Error::new("BadRequest", "expected a qualified label key"));
        }
        Ok(Self {
            index,
            count,
            label: label.map(str::to_owned),
        })
    }

    fn qualified(key: &str) -> bool {
        let Some((prefix, name)) = key.split_once('/') else {
            return false;
        };
        valid_name(prefix)
            && name.len() <= 63
            && name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name.ends_with(|c: char| c.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    }
}

/// Typed access to one resource. `ns` arguments are "" for cluster-scoped resources and, in
/// `watch`, for all namespaces.
pub struct Api<T> {
    client: Client,
    api_version: String,
    plural: String,
    _t: PhantomData<fn() -> T>,
}

impl<T> Clone for Api<T> {
    fn clone(&self) -> Self {
        let (client, api_version, plural) = (
            self.client.clone(),
            self.api_version.clone(),
            self.plural.clone(),
        );
        Api {
            client,
            api_version,
            plural,
            _t: PhantomData,
        }
    }
}

impl<T: Resource> Api<T> {
    /// `api_version` is `group/version`; `plural` names the resource.
    pub fn new(client: &Client, api_version: &str, plural: &str) -> Self {
        let (api_version, plural) = (api_version.into(), plural.into());
        Api {
            client: client.clone(),
            api_version,
            plural,
            _t: PhantomData,
        }
    }

    fn path(&self, ns: &str, name: &str) -> String {
        let (api, plural) = (self.api_version.as_str(), self.plural.as_str());
        let slash = if name.is_empty() { "" } else { "/" };
        if ns.is_empty() {
            ["/apis/", api, "/", plural, slash, name].concat()
        } else {
            ["/apis/", api, "/namespaces/", ns, "/", plural, slash, name].concat()
        }
    }

    fn query(&self, ns: &str, selector: &str) -> String {
        let mut q = self.path(ns, "") + "?";
        if !selector.is_empty() {
            q = q + "labelSelector=" + &enc(selector) + "&";
        }
        q
    }

    pub async fn get(&self, ns: &str, name: &str) -> Result<T> {
        let (client, ns) = self.client.resolve_namespace(ns)?;
        client
            .call(Method::GET, &self.path(ns, name), "", Bytes::new())
            .await
    }

    pub async fn create(&self, ns: &str, obj: &T) -> Result<T> {
        let body = serde_json::to_vec(obj).map_err(|e| Error::new("BadRequest", e))?;
        self.client
            .call(Method::POST, &self.path(ns, ""), JSON, body.into())
            .await
    }

    /// Patches with `ctype` such as [`MERGE_PATCH`].
    pub async fn patch(
        &self,
        ns: &str,
        name: &str,
        ctype: &str,
        patch: &impl Serialize,
    ) -> Result<T> {
        let body = serde_json::to_vec(patch).map_err(|e| Error::new("BadRequest", e))?;
        let (client, ns) = self.client.resolve_namespace(ns)?;
        client
            .call(Method::PATCH, &self.path(ns, name), ctype, body.into())
            .await
    }

    /// Deletes if the object still has `uid` and `rv` (each ignored when empty).
    pub async fn delete(&self, ns: &str, name: &str, uid: &str, rv: &str) -> Result<()> {
        let mut pre = serde_json::Map::new();
        if !uid.is_empty() {
            pre.insert("uid".into(), uid.into());
        }
        if !rv.is_empty() {
            pre.insert("resourceVersion".into(), rv.into());
        }
        let body = serde_json::json!({ "preconditions": pre }).to_string();
        let (client, ns) = self.client.resolve_namespace(ns)?;
        let path = self.path(ns, name);
        let r = client.call::<serde_json::Value>(Method::DELETE, &path, JSON, body.into());
        r.await.map(drop)
    }

    /// Watches changes after `rv`. From "", the current objects arrive first as `Added`, then a
    /// bookmark that [`Event::initial_end`] recognizes. With `meta`, objects arrive as
    /// `PartialObjectMetadata`: `kind`, `apiVersion` and `metadata` only.
    pub async fn watch(&self, ns: &str, selector: &str, rv: &str, meta: bool) -> Result<Watch<T>> {
        self.watch_partitioned(ns, selector, rv, meta, None).await
    }

    fn watch_query(
        &self,
        ns: &str,
        selector: &str,
        rv: &str,
        partition: Option<&WatchPartition>,
    ) -> Result<String> {
        let mut q = self.query(ns, selector) + "watch=true&allowWatchBookmarks=true";
        match rv {
            "" => q += "&sendInitialEvents=true&resourceVersionMatch=NotOlderThan",
            rv => q = q + "&resourceVersion=" + &enc(rv),
        }
        if let Some(p) = partition {
            if !matches!(self.client.1, Scope::Cell(_)) {
                return Err(Error::new("BadRequest", "partition requires a cell watch"));
            }
            if p.count > 1 {
                let _ = write!(q, "&partition={}/{}", p.index, p.count);
                if let Some(key) = &p.label {
                    q = q + "&partitionLabel=" + &enc(key);
                }
            }
        }
        Ok(q)
    }

    /// Like [`Self::watch`], optionally requesting one partition of a cell's aggregate
    /// stream. Check ownership locally too: older servers ignore the filter.
    pub async fn watch_partitioned(
        &self,
        ns: &str,
        selector: &str,
        rv: &str,
        meta: bool,
        partition: Option<&WatchPartition>,
    ) -> Result<Watch<T>> {
        let q = self.watch_query(ns, selector, rv, partition)?;
        let accept = if meta { META } else { JSON };
        let r = self
            .client
            .send_inner(Method::GET, &q, accept, "", Bytes::new(), true);
        let (r, slot) = r.await.map_err(|e| e.error)?;
        if !r.status().is_success() {
            return Err(error(r).await);
        }
        Ok(Watch {
            aggregate: matches!(self.client.1, Scope::Cell(_)),
            membership: r
                .headers()
                .get("tenon-membership")
                .and_then(|v| v.to_str().ok()?.parse().ok()),
            body: r.into_body(),
            buf: BytesMut::new(),
            scan: 0,
            _slot: slot,
            _t: PhantomData,
        })
    }
}

pub enum Event<T> {
    /// Also an object entering a label selector shows up as `Modified`.
    Added(T),
    Modified(T),
    /// May carry only `name`, `namespace` and `resourceVersion`.
    Deleted(Meta),
    Bookmark(Meta),
}

impl<T> Event<T> {
    /// Whether this is the bookmark ending the initial events of a watch from "".
    pub fn initial_end(&self) -> bool {
        let Event::Bookmark(m) = self else {
            return false;
        };
        m.annotations
            .get("k8s.io/initial-events-end")
            .is_some_and(|v| v == "true")
    }
}

impl<T: Resource> Event<T> {
    fn meta(&self) -> &Meta {
        match self {
            Self::Added(o) | Self::Modified(o) => o.meta(),
            Self::Deleted(m) | Self::Bookmark(m) => m,
        }
    }

    // Classify without advancing anything. Each consumer commits the step at
    // its own boundary: cache mutation, ordered channel send or worker apply.
    #[doc(hidden)]
    pub fn step(&self, floor: u64, scanning: bool) -> Result<WatchStep> {
        use WatchStep::*;
        let meta = self.meta();
        let rv = meta
            .resource_version
            .parse::<u64>()
            .map_err(|_| Error::new("Decode", "invalid watch resource version"))?;
        if !matches!(self, Self::Bookmark(_)) {
            if meta.name.is_empty() {
                return Err(Error::new("Decode", "missing watch object name"));
            }
            if scanning {
                return Ok(Initial(rv));
            }
            return Ok(if rv > floor { Advance(rv) } else { Ignore });
        }
        if scanning {
            if !self.initial_end() {
                return Ok(Ignore);
            }
            if rv < floor {
                return Err(Error::new("Decode", "stale watch snapshot"));
            }
            return Ok(Advance(rv));
        }
        Ok(match rv.cmp(&floor) {
            std::cmp::Ordering::Less => StaleBookmark,
            std::cmp::Ordering::Equal => CaughtUp,
            std::cmp::Ordering::Greater => Advance(rv),
        })
    }
}

#[doc(hidden)]
pub enum WatchStep {
    Ignore,
    /// Unordered scan row, including catch-up changes. Never a checkpoint.
    Initial(u64),
    /// A complete snapshot (possibly at the old floor), or new live progress.
    Advance(u64),
    /// An unchanged bookmark can certify readiness on a resumed stream.
    CaughtUp,
    StaleBookmark,
}

/// Numeric watch position. The revision remains a floor even after expiry.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct WatchPosition {
    pub rv: u64,
    pub membership: Option<u64>,
}

impl WatchPosition {
    pub fn version(self) -> String {
        self.rv.to_string()
    }

    pub fn resumable(self, cell: bool) -> bool {
        // Zero starts a scan without a closing bookmark. A cell revision
        // alone can't establish which tenants it covered.
        self.rv != 0 && (!cell || self.membership.is_some())
    }
}

/// A stream of watch events.
pub struct Watch<T> {
    aggregate: bool,
    /// Opaque membership token for a cell stream. Relist if this changes on resume,
    /// even when the cell's own revision hasn't advanced.
    pub membership: Option<u64>,
    body: Incoming,
    buf: BytesMut,
    scan: usize,
    _slot: Option<Reservation>,
    _t: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> Watch<T> {
    /// A disconnect may have hidden a terminal 410 at the very same cell RV.
    #[doc(hidden)]
    pub fn same_membership(&self, previous: Option<u64>) -> bool {
        !self.aggregate || (previous.is_some() && self.membership == previous)
    }

    /// The next event, or `None` at the end of the stream. ERROR events (such as a 410 for an
    /// expired `rv`) end the stream as `Err`.
    pub async fn next(&mut self) -> Result<Option<Event<T>>> {
        if self.aggregate {
            return Err(Error::new(
                "BadRequest",
                "aggregate watch requires next_scoped",
            ));
        }
        self.frame(false).await.map(|v| v.map(|(_, ev)| ev))
    }

    /// The first component is the tenant UID, absent on bookmarks and ordinary watches.
    pub async fn next_scoped(&mut self) -> Result<Option<(Option<String>, Event<T>)>> {
        self.frame(false).await
    }

    async fn frame(&mut self, qualify: bool) -> Result<Option<(Option<String>, Event<T>)>> {
        loop {
            if let Some(i) = self.buf[self.scan..].iter().position(|&b| b == b'\n') {
                let line = self.buf.split_to(self.scan + i + 1);
                self.scan = 0;
                return event(&line, self.aggregate, qualify).map(Some);
            }
            self.scan = self.buf.len();
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(e)) => return Err(Error::new("Unavailable", e)),
                Some(Ok(f)) => {
                    if let Ok(data) = f.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

fn event<T: DeserializeOwned>(
    line: &[u8],
    aggregate: bool,
    qualify: bool,
) -> Result<(Option<String>, Event<T>)> {
    #[derive(Deserialize)]
    struct Raw<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
        #[serde(rename = "tenantUID")]
        uid: Option<&'a str>,
        #[serde(borrow)]
        object: &'a RawValue,
    }
    let decode = |e| Error::new("Decode", e);
    let raw: Raw = serde_json::from_slice(line).map_err(decode)?;
    let obj = raw.object.get();
    let meta = || Ok::<_, Error>(serde_json::from_str::<Stub>(obj).map_err(decode)?.metadata);
    match raw.kind {
        "BOOKMARK" => return Ok((None, Event::Bookmark(meta()?))),
        "ERROR" => return Err(serde_json::from_str(obj).map_err(decode)?),
        _ => {}
    }
    let uid = if aggregate {
        let uid = raw.uid.filter(|s| !s.is_empty() && !s.contains([':', '/']));
        Some(uid.ok_or_else(|| Error::new("Decode", "missing or invalid tenant UID"))?)
    } else {
        None
    };
    let namespace = |ns: &str| format!("{}:{ns}", uid.unwrap_or_default());
    let object = || {
        if !qualify {
            return serde_json::from_str(obj).map_err(decode);
        }
        let mut o: serde_json::Value = serde_json::from_str(obj).map_err(decode)?;
        let m = o
            .get_mut("metadata")
            .and_then(|v| v.as_object_mut())
            .ok_or_else(|| Error::new("Decode", "missing metadata"))?;
        let ns = match m.get("namespace") {
            None => "",
            Some(v) => v
                .as_str()
                .ok_or_else(|| Error::new("Decode", "invalid namespace"))?,
        };
        m.insert("namespace".into(), namespace(ns).into());
        serde_json::from_value(o).map_err(decode)
    };
    let ev = match raw.kind {
        "ADDED" => Event::Added(object()?),
        "MODIFIED" => Event::Modified(object()?),
        "DELETED" => {
            let mut m = meta()?;
            if qualify {
                m.namespace = namespace(&m.namespace);
            }
            Event::Deleted(m)
        }
        t => {
            return Err(Error::new(
                "Decode",
                format_args!("unknown watch event {t}"),
            ));
        }
    };
    Ok((uid.map(String::from), ev))
}

/// `(namespace, name)`; the namespace is "" for cluster-scoped objects.
pub type Key = (String, String);

/// A Tenon object name: lowercase, dot-separated labels, at most 253 bytes in total.
pub fn valid_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

// A relist replaces only entries owned by that stream. None is the ordinary
// platform or single-tenant stream; even cell 0 has its own cursor.
type Cache<T> = HashMap<Key, (Option<u32>, Arc<T>)>;

/// Optional secondary keys maintained with the informer's published objects.
/// Updates run under the cache write lock; use only the supplied values.
pub trait Index<T>: Send + Sync + 'static {
    fn update(&mut self, key: &Key, old: Option<&T>, new: Option<&T>);
}

impl<T> Index<T> for () {
    fn update(&mut self, _: &Key, _: Option<&T>, _: Option<&T>) {}
}

struct View<T, I> {
    objects: Cache<T>,
    index: I,
}

impl<T, I: Index<T>> View<T, I> {
    fn put(&mut self, key: Key, value: (Option<u32>, Arc<T>), tx: &mpsc::UnboundedSender<Key>) {
        use std::collections::hash_map::Entry;
        match self.objects.entry(key.clone()) {
            Entry::Occupied(mut slot) => {
                self.index.update(&key, Some(&slot.get().1), Some(&value.1));
                slot.insert(value);
            }
            Entry::Vacant(slot) => {
                self.index.update(&key, None, Some(&value.1));
                slot.insert(value);
            }
        }
        let _ = tx.send(key);
    }
}

#[derive(Default)]
struct Cursor {
    cell: Option<u32>,
    // Keep the wire spelling on resume. Clearing it doesn't lower the floor.
    rv: String,
    position: WatchPosition,
    published: bool,
}

/// A cache of the objects matching a label selector, kept current by watches.
pub struct Informer<T, I = ()> {
    cache: RwLock<View<T, I>>,
    pending: watch::Sender<usize>,
    revision: Option<AtomicU64>,
}

impl<T: Resource> Informer<T> {
    /// Starts watching; sends the key of every added, changed or removed object on `tx`.
    /// Full replays publish at the closing bookmark, coalescing changes by key.
    /// Stops when `tx`'s receiver is dropped.
    pub fn start(
        api: Api<T>,
        ns: &str,
        selector: &str,
        tx: mpsc::UnboundedSender<Key>,
    ) -> Arc<Self> {
        Self::indexed(api, ns, selector, tx, ())
    }

    /// Like [`Self::start`], but watches only the distinct cells supplied, without
    /// discovery or a platform stream. Keys use `UID:namespace` even for one cell.
    pub fn start_cells(
        api: Api<T>,
        cells: impl IntoIterator<Item = u32>,
        ns: &str,
        selector: &str,
        tx: mpsc::UnboundedSender<Key>,
    ) -> Arc<Self> {
        Self::indexed_cells(api, cells, ns, selector, tx, ())
    }
}

impl<T: Resource, I: Index<T>> Informer<T, I> {
    fn new(fleet: bool, index: I) -> Self {
        Self {
            cache: RwLock::new(View {
                objects: HashMap::new(),
                index,
            }),
            pending: watch::channel(1).0,
            revision: (!fleet).then(AtomicU64::default),
        }
    }

    /// Like [`Informer::start`], with an initially empty index.
    pub fn indexed(
        mut api: Api<T>,
        ns: &str,
        selector: &str,
        tx: mpsc::UnboundedSender<Key>,
        index: I,
    ) -> Arc<Self> {
        let fleet = api.client.1 == Scope::Fleet;
        let inf = Arc::new(Self::new(fleet, index));
        let (out, ns, selector) = (inf.clone(), ns.to_owned(), selector.to_owned());
        tokio::spawn(async move {
            if fleet {
                api.client = api.client.platform();
                let cells = loop {
                    tokio::select! {
                        _ = tx.closed() => return,
                        r = api.client.cells() => match r {
                            Ok(cells) => break cells,
                            Err(e) => eprintln!("tenon-client: discover cells: {e}"),
                        }
                    }
                    sleep(BACKOFF).await;
                };
                out.pending.send_replace(cells.len() + 1);
                out.spawn_cells(&api, cells, &ns, &selector, &tx);
            }
            out.run(api, ns, selector, tx).await;
        });
        inf
    }

    /// Like [`Informer::start_cells`], with an initially empty index.
    pub fn indexed_cells(
        api: Api<T>,
        cells: impl IntoIterator<Item = u32>,
        ns: &str,
        selector: &str,
        tx: mpsc::UnboundedSender<Key>,
        index: I,
    ) -> Arc<Self> {
        let cells: BTreeSet<_> = cells.into_iter().collect();
        let inf = Arc::new(Self::new(true, index));
        inf.pending.send_replace(cells.len());
        inf.spawn_cells(&api, cells, ns, selector, &tx);
        inf
    }

    fn spawn_cells(
        self: &Arc<Self>,
        api: &Api<T>,
        cells: impl IntoIterator<Item = u32>,
        ns: &str,
        selector: &str,
        tx: &mpsc::UnboundedSender<Key>,
    ) {
        for id in cells {
            let cell = Api::new(&api.client.cell(id), &api.api_version, &api.plural);
            tokio::spawn(
                self.clone()
                    .run(cell, ns.into(), selector.into(), tx.clone()),
            );
        }
    }

    pub fn get(&self, key: &Key) -> Option<Arc<T>> {
        self.cache
            .read()
            .unwrap()
            .objects
            .get(key)
            .map(|(_, o)| o.clone())
    }

    pub fn keys(&self) -> Vec<Key> {
        self.cache.read().unwrap().objects.keys().cloned().collect()
    }

    /// Read the index and its matching objects together. Copy out the keys or
    /// shared objects needed before doing I/O or accessing another cache.
    pub fn lookup<R>(&self, f: impl FnOnce(&I, &dyn Fn(&Key) -> Option<Arc<T>>) -> R) -> R {
        let view = self.cache.read().unwrap();
        f(&view.index, &|key| {
            view.objects.get(key).map(|(_, o)| o.clone())
        })
    }

    /// Take a point-in-time snapshot for a full scan. The caller owns only
    /// shared references; neither iteration nor I/O holds the cache lock.
    pub fn values(&self) -> Vec<Arc<T>> {
        self.cache
            .read()
            .unwrap()
            .objects
            .values()
            .map(|(_, o)| o.clone())
            .collect()
    }

    /// Waits for the first complete snapshot of every stream.
    pub async fn synced(&self) {
        let _ = self.pending.subscribe().wait_for(|n| *n == 0).await;
    }

    /// The resourceVersion the cache is current to: it reflects every write at or below it
    /// (0 until synced). Fleet informers have no common revision and always return 0.
    pub fn revision(&self) -> u64 {
        self.revision
            .as_ref()
            .map_or(0, |v| v.load(Ordering::Acquire))
    }

    async fn run(
        self: Arc<Self>,
        api: Api<T>,
        ns: String,
        selector: String,
        tx: mpsc::UnboundedSender<Key>,
    ) {
        let mut cursor = Cursor::default();
        if let Scope::Cell(id) = api.client.1 {
            cursor.cell = Some(id);
        }
        let watch = async {
            loop {
                match api.watch(&ns, &selector, &cursor.rv, false).await {
                    Ok(w) => self.consume(w, &mut cursor, &tx).await,
                    Err(e) => {
                        eprintln!("tenon-client: watch {}: {e}", api.plural);
                        if e.relist() {
                            cursor.rv.clear();
                        }
                    }
                }
                sleep(BACKOFF).await;
            }
        };
        tokio::select! {
            _ = watch => {}
            _ = tx.closed() => {}
        }
    }

    async fn consume(&self, mut w: Watch<T>, cursor: &mut Cursor, tx: &mpsc::UnboundedSender<Key>) {
        if !cursor.rv.is_empty() && !w.same_membership(cursor.position.membership) {
            cursor.rv.clear();
            return;
        }
        cursor.position.membership = w.membership;
        // After a 410 workers are already running. A scan can be followed by catch-up
        // changes before initial-events-end; never expose that intermediate state.
        let mut fresh = cursor.rv.is_empty().then(HashMap::new);
        let qualify = w.aggregate || self.revision.is_none();
        let mut idle = Duration::MAX;
        loop {
            let ev = match timeout(idle, w.frame(qualify)).await {
                Ok(Ok(Some((_, ev)))) => ev,
                Ok(Ok(None)) => return,
                Ok(Err(e)) => {
                    eprintln!("tenon-client: watch: {e}");
                    if e.relist() {
                        cursor.rv.clear();
                    }
                    return;
                }
                Err(_) => return eprintln!("tenon-client: watch: idle for {IDLE:?}"),
            };
            if matches!(ev, Event::Bookmark(_)) {
                idle = IDLE;
            }
            if self.apply(ev, &mut fresh, cursor, tx).is_none() {
                cursor.rv.clear();
                return;
            }
        }
    }

    // None restarts the watch without committing an invalid or stale snapshot.
    fn apply(
        &self,
        ev: Event<T>,
        fresh: &mut Option<Cache<T>>,
        cursor: &mut Cursor,
        tx: &mpsc::UnboundedSender<Key>,
    ) -> Option<()> {
        let n = match ev.step(cursor.position.rv, fresh.is_some()).ok()? {
            WatchStep::Initial(n) | WatchStep::Advance(n) => n,
            _ => return Some(()),
        };
        // Publish the revision before releasing the write lock. A worker that
        // has read a changed object must not reuse an index at the old revision.
        let mut live;
        match ev {
            Event::Added(o) | Event::Modified(o) => {
                let m = o.meta();
                let key = (m.namespace.clone(), m.name.clone());
                if let Some(snapshot) = fresh {
                    snapshot.insert(key, (cursor.cell, Arc::new(o)));
                    return Some(());
                }
                cursor.rv.clone_from(&m.resource_version);
                let value = (cursor.cell, Arc::new(o));
                live = self.cache.write().unwrap();
                live.put(key, value, tx);
            }
            Event::Deleted(m) => {
                let key = (m.namespace, m.name);
                if let Some(snapshot) = fresh {
                    snapshot.remove(&key);
                    return Some(());
                }
                cursor.rv = m.resource_version;
                live = self.cache.write().unwrap();
                if let Some((_, old)) = live.objects.remove(&key) {
                    live.index.update(&key, Some(&old), None);
                    let _ = tx.send(key);
                }
            }
            Event::Bookmark(m) => {
                if let Some(snapshot) = fresh.take() {
                    live = self.cache.write().unwrap();
                    Self::replace(&mut live, snapshot, cursor, tx);
                }
                cursor.rv = m.resource_version;
            }
        }
        if let Some(revision) = &self.revision {
            revision.store(n, Ordering::Release);
        }
        cursor.position.rv = n;
        if !cursor.position.resumable(cursor.cell.is_some()) {
            // Keep following this connection, but a reconnect must scan
            // again if we can't identify its membership or resume point.
            cursor.rv.clear();
        }
        if !std::mem::replace(&mut cursor.published, true) {
            self.pending.send_modify(|n| *n -= 1);
        }
        Some(())
    }

    // A cell can only evict its own keys. Notify once per removed or replayed key.
    fn replace(
        view: &mut View<T, I>,
        snapshot: Cache<T>,
        cursor: &Cursor,
        tx: &mpsc::UnboundedSender<Key>,
    ) {
        if cursor.published {
            view.objects.retain(|key, (cell, old)| {
                if *cell != cursor.cell || snapshot.contains_key(key) {
                    return true;
                }
                view.index.update(key, Some(old), None);
                let _ = tx.send(key.clone());
                false
            });
        }
        if view.objects.is_empty() {
            for (key, (_, value)) in &snapshot {
                view.index.update(key, None, Some(value));
                let _ = tx.send(key.clone());
            }
            view.objects = snapshot;
        } else {
            for (key, value) in snapshot {
                view.put(key, value, tx);
            }
        }
    }
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(t: i64) -> String {
    // Howard Hinnant's civil_from_days.
    let (days, s) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719468;
    let (era, doe) = (z.div_euclid(146097), z.rem_euclid(146097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    let (h, min, s) = (s / 3600, s / 60 % 60, s % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

#[cfg(test)]
#[path = "../tests/unit/client.rs"]
mod tests;
