//! HTTPS API surface: routing, discovery, CRUD, lists, watches and encodings.

pub use cache::TYPES as CACHE_TYPES;
use watch::cache;

mod extension;
pub use extension::Extensions;
mod fair;
mod mortise;
mod openapi;
mod stream;
mod table;
use table::View;
mod watch;

use crate::error::ApiError;
use crate::node::{Join, Store, join_all};
use crate::obj::{self, Ctx, Data, Key, Op, Resource, TenantAccess};
use bytes::Bytes;
use http_body_util::combinators::{BoxBody, UnsyncBoxBody};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use selector::{Filter, SelectorOp};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::task::JoinSet;

pub type RespBody = BoxBody<Bytes, Infallible>;
type Resp = Result<Response<RespBody>, ApiError>;

/// Authenticated principal, also carried to the leader for forwarded writes.
#[derive(Clone, Debug, Default)]
pub struct Identity {
    pub user: String,
    pub groups: Vec<String>,
}

impl Identity {
    pub(crate) fn master(&self) -> bool {
        self.groups.iter().any(|g| g == "system:masters")
    }

    pub(crate) fn runtime(&self) -> bool {
        // Platform Mortise certificates use the two-part CN mortise:NAME.
        self.user.starts_with("mortise:") && self.user.split(':').count() == 4
    }

    fn guest(&self) -> bool {
        self.runtime() || self.user.starts_with("controller:")
    }
}

/// Keeps a hot atomic on its own cache line (128: adjacent-line prefetch on x86).
#[repr(align(128))]
#[derive(Default)]
pub struct Padded<T>(pub T);

/// The store, metadata stream and watch hub are selected as a unit.
pub struct Cell {
    pub store: Store,
    root: cache::Shared,
    cache_rev: tokio::sync::watch::Receiver<u64>,
    watches: watch::Hub,
    requests: Padded<AtomicU64>,
    /// Last observed platform membership change and the corresponding local watch floor.
    membership: std::sync::Mutex<Option<(u64, u64)>>,
}

impl Cell {
    fn ready(&self) -> bool {
        self.store.serving() && !self.store.stalled() && self.root.read().unwrap().ready
    }
}

/// Compare two distinct cells. A global minimum sends every concurrent create
/// to the same cell until the next usage report, even for a one-byte lead.
fn choose_cell<T: Ord>(uid: &str, count: u32, load: impl Fn(u32) -> Option<T>) -> u32 {
    let home = obj::default_cell(uid, count);
    if count <= 2 {
        return home;
    }
    let hash = xxhash_rust::xxh3::xxh3_64(uid.as_bytes());
    let other = 1 + (home + (hash >> 32) as u32 % (count - 2)) % (count - 1);
    let ready = |i| load(i).map(|weight| (i, weight));
    [home, other]
        .into_iter()
        .filter_map(ready)
        .min_by(|a, b| a.1.cmp(&b.1))
        .or_else(|| (1..count).filter_map(ready).min_by(|a, b| a.1.cmp(&b.1)))
        .map_or(home, |(i, _)| i)
}

/// A request scope pins only its tenant snapshot. All other cell resources
/// are borrowed from the same server, including after a watch is handed off.
#[derive(Clone)]
pub struct Api {
    server: Arc<Server>,
    /// Only listener handles keep detached watch tasks alive.
    listener: Option<tokio::sync::watch::Sender<()>>,
    cell: u32,
    uid: String,
    tenant: Option<Arc<crate::authn::Tenant>>,
    oidc: Option<(Arc<crate::authn::TenantIssuer>, u64)>,
    mortise: Option<(Identity, u64, Arc<Value>)>,
    delegated: bool,
    aggregate: bool,
    child: Option<cache::Shared>,
    seen: [u64; 2],
    #[cfg(test)]
    test_cell: Option<Arc<Cell>>,
}

impl std::ops::Deref for Api {
    type Target = Cell;

    fn deref(&self) -> &Cell {
        #[cfg(test)]
        if let Some(cell) = &self.test_cell {
            return cell;
        }
        &self.server.cells[self.cell as usize]
    }
}

/// Listener settings are fixed before stores can forward requests to this API.
pub struct Config {
    pub bookmark: Duration,
    /// Concurrent reads and writes (zero means unlimited).
    pub max_read: usize,
    pub max_write: usize,
    pub list_budget: usize,
    pub reserved: crate::authn::Reserved,
    pub issuer: Option<crate::issuer::Issuer>,
    pub extensions: Option<Extensions>,
    /// Set on SIGTERM: `/readyz` fails at once while the node keeps serving for
    /// `--shutdown-delay-duration` before it drains and exits.
    pub shutting_down: Arc<AtomicBool>,
    /// When set, `/readyz` waits for the cluster to list this peer address.
    pub peer_advertise: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bookmark: Duration::from_secs(3),
            max_read: 400,
            max_write: 200,
            list_budget: LIST_BUDGET,
            reserved: Default::default(),
            issuer: None,
            extensions: None,
            shutting_down: Arc::default(),
            peer_advertise: None,
        }
    }
}

struct Server {
    cells: Vec<Cell>,
    listening: tokio::sync::watch::Receiver<()>,
    issuer: Option<crate::issuer::Issuer>,
    extensions: Option<Extensions>,
    shutting_down: Arc<AtomicBool>,
    peer_advertise: Option<String>,
    reserved: Arc<crate::authn::Reserved>,
    guests: mortise::Guests,
    bookmark: Duration,
    /// kube-apiserver `--max-requests-inflight` / `--max-mutating-requests-inflight` (0 =
    /// unlimited): [reads, writes].
    inflight: fair::Classes,
    budgets: fair::Budgets,
    /// Only an authorized registry miss can trigger a platform-wide UID lookup.
    confirming: tokio::sync::Mutex<()>,
    /// Hints for stream long polls. A hash collision just causes an extra read.
    stream_wake: Box<[tokio::sync::watch::Sender<u64>]>,
    // Cancel metadata followers and cleanup workers on startup failure or teardown.
    _tasks: JoinSet<()>,
}

/// Request body bytes being decoded at once, across all requests.
const DECODE_BUDGET: usize = 64 << 20;
/// Deletes one deletecollection issues at once.
const DELETE_CONCURRENCY: usize = 8;
/// List/index response bytes held in memory at once, across all requests.
pub const LIST_BUDGET: usize = 64 << 20;
/// Total time a handler may spend reading a request body: a trickle must not hold its
/// connection, inflight slot and buffer open indefinitely.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

impl Api {
    pub async fn new(store: Store, bookmark: Duration) -> Self {
        Self::start(&[store], Config { bookmark, ..Default::default() })
            .await
            .expect("default API configuration")
    }

    /// `r`/`w`: concurrent reads and writes allowed (0 = unlimited); 429 beyond.
    pub async fn with_limits(store: Store, bookmark: Duration, r: usize, w: usize) -> Self {
        Self::with_list_budget(store, bookmark, r, w, LIST_BUDGET).await
    }

    /// `with_limits`, with `list_budget` bytes of list/index responses in memory at once.
    pub async fn with_list_budget(
        store: Store,
        bookmark: Duration,
        r: usize,
        w: usize,
        list_budget: usize,
    ) -> Self {
        Self::with_cells(&[store], bookmark, r, w, list_budget).await
    }

    pub async fn with_cells(
        stores: &[Store],
        bookmark: Duration,
        r: usize,
        w: usize,
        list_budget: usize,
    ) -> Self {
        let config =
            Config { bookmark, max_read: r, max_write: w, list_budget, ..Default::default() };
        Self::start(stores, config).await.expect("default API configuration")
    }

    pub async fn start(stores: &[Store], config: Config) -> Result<Self, String> {
        if stores.is_empty() {
            return Err("API requires a platform store".into());
        }
        let inflight =
            Arc::new([config.max_read, config.max_write].map(|n| Padded(fair::Class::new(n))));
        let mut tasks = JoinSet::new();
        let mut cells: Vec<Cell> = Vec::with_capacity(stores.len());
        for (i, s) in stores.iter().enumerate() {
            s.start_usage();
            let platform = cells.first().map(|c| c.root.clone());
            let (root, cache_rev) =
                cache::start(&mut tasks, s, i as u32, platform, (i == 0).then(|| inflight.clone()))
                    .await;
            cells.push(Cell {
                store: s.clone(),
                root,
                cache_rev,
                watches: watch::Hub::spawn(s.weak()),
                requests: Default::default(),
                membership: Default::default(),
            });
        }
        {
            let root = cells[0].root.read().unwrap();
            if !root.ready {
                return Err("platform registry unavailable".into());
            }
            root.registry.as_ref().unwrap().borrow().check_reserved(&config.reserved)?;
        }
        cache::spawn_tenant_controller(
            &mut tasks,
            cells.iter().map(|c| (c.store.weak(), c.root.clone())).collect(),
        );
        let (listener, listening) = tokio::sync::watch::channel(());
        let server = Arc::new(Server {
            cells,
            listening,
            issuer: config.issuer,
            extensions: config.extensions,
            shutting_down: config.shutting_down,
            peer_advertise: config.peer_advertise,
            reserved: Arc::new(config.reserved),
            guests: Default::default(),
            bookmark: config.bookmark,
            inflight,
            budgets: fair::Budgets::new(config.list_budget),
            confirming: Default::default(),
            stream_wake: (0..4096).map(|_| tokio::sync::watch::Sender::new(0)).collect(),
            _tasks: tasks,
        });
        for (i, cell) in server.cells.iter().enumerate() {
            cell.store.set_ctx(Self::forwarder(&server, i as u32));
        }
        Ok(Self { listener: Some(listener), ..Self::at(server, 0) })
    }

    // Store::weak still owns the store's Inner, which owns this callback. Never
    // capture a scope here: upgrade the server only for the forwarded operation.
    fn forwarder(server: &Arc<Server>, cell: u32) -> crate::node::CtxFn {
        let server = Arc::downgrade(server);
        Arc::new(move |ident, key, version, rev, delegated| {
            let server = server.upgrade();
            Box::pin(async move {
                let server = server.ok_or_else(|| {
                    ApiError::new(503, "ServiceUnavailable", "API server stopped")
                })?;
                Self::at(server, cell).ctx_for(ident, key, version, rev, delegated).await
            })
        })
    }

    fn at(server: Arc<Server>, cell: u32) -> Self {
        Self {
            server,
            listener: None,
            cell,
            uid: String::new(),
            tenant: None,
            oidc: None,
            mortise: None,
            delegated: false,
            aggregate: false,
            child: None,
            seen: [0; 2],
            #[cfg(test)]
            test_cell: None,
        }
    }

    fn platform(&self) -> &Cell {
        &self.server.cells[0]
    }

    /// The response body may outlive the listener. Cancel even a quiet watch
    /// when the last listener goes away, so it cannot keep the stores running.
    fn spawn_watch<F>(&self, run: impl FnOnce(Self) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut listening = self.server.listening.clone();
        let mut scope = self.clone();
        scope.listener = None;
        let watch = run(scope);
        tokio::spawn(async move {
            tokio::select! {
                _ = listening.changed() => (),
                _ = watch => (),
            }
        });
    }

    fn cache(&self) -> &cache::Shared {
        self.child.as_ref().unwrap_or(&self.root)
    }

    // A fleet read uses the platform definition, but its store and local
    // authorization watermark still belong to the selected cell.
    fn definition_cache(&self) -> &cache::Shared {
        if self.aggregate { &self.platform().root } else { self.cache() }
    }

    pub fn metrics(&self, out: &mut String) {
        self.server.metrics(out)
    }

    pub fn stats(&self) -> Value {
        self.server.stats()
    }
}

impl Server {
    fn registry(&self) -> tokio::sync::watch::Receiver<Arc<crate::authn::Registry>> {
        self.cells[0].root.read().unwrap().registry.as_ref().unwrap().subscribe()
    }

    fn place(&self, uid: &str) -> u32 {
        choose_cell(uid, self.cells.len() as u32, |i| {
            let c = &self.cells[i as usize];
            if !c.ready() {
                return None;
            }
            let usage = c.store.cell_usage();
            let u = usage.unwrap_or_default();
            Some((usage.is_none(), u.bytes, u.objects, c.watches.open()))
        })
    }

    // The same bounded, node-local sample goes to the exporter and fleet observers.
    // No request identities, topology, or coordinator RPC on this path.
    fn capacity(&self) -> [(&'static str, u64); 8] {
        use crate::stats::*;
        use std::sync::atomic::Ordering::Relaxed;
        let (reads, r) = self.inflight[0].0.sample();
        let (writes, w) = self.inflight[1].0.sample();
        [
            ("tenon_api_reads_running", reads as u64),
            ("tenon_api_reads_limit", r as u64),
            ("tenon_api_writes_running", writes as u64),
            ("tenon_api_writes_limit", w as u64),
            ("tenon_disk_available_bytes", DISK_AVAILABLE_BYTES.load(Relaxed)),
            ("tenon_disk_capacity_bytes", DISK_CAPACITY_BYTES.load(Relaxed)),
            ("tenon_disk_reserve_bytes", DISK_RESERVE_BYTES.load(Relaxed)),
            ("tenon_disk_sample_errors_total", DISK_SAMPLE_ERRORS.load(Relaxed)),
        ]
    }

    fn metrics(&self, out: &mut String) {
        use crate::stats::*;
        use std::fmt::Write;
        use std::sync::atomic::Ordering::Relaxed;
        use tenon_client::metrics::header;

        for (name, hist) in [
            ("tenon_api_request_duration_seconds", &API),
            ("tenon_fsync_duration_seconds", &FSYNC),
            ("tenon_wal_sync_duration_seconds", &WAL_SYNC),
            ("tenon_sst_sync_duration_seconds", &SST_SYNC),
            ("tenon_manifest_sync_duration_seconds", &MANIFEST_SYNC),
            ("tenon_dir_sync_duration_seconds", &DIR_SYNC),
            ("tenon_core_loop_duration_seconds", &CORE_LOOP),
            ("tenon_core_flush_duration_seconds", &CORE_FLUSH),
            ("tenon_next_grant_duration_seconds", &NEXT_GRANT),
            ("tenon_maintenance_duration_seconds", &MAINTAIN),
            ("tenon_compaction_duration_seconds", &COMPACT),
        ] {
            hist.export(out, name);
        }
        for (name, value) in self.capacity() {
            header(out, name, if name.ends_with("_total") { "counter" } else { "gauge" });
            writeln!(out, "{name} {value}").unwrap();
        }
        for (name, counter) in [
            ("tenon_api_inflight_requests", &INFLIGHT),
            ("tenon_disk_refused_total", &DISK_REFUSED),
            ("tenon_router_frames_total", &ROUTER_FRAMES),
            ("tenon_direct_frames_total", &DIRECT_FRAMES),
            ("tenon_leader_updates_total", &LEADER_UPDATES),
            ("tenon_peer_dial_failures_total", &DIAL_FAILURES),
        ] {
            header(out, name, if name.ends_with("_total") { "counter" } else { "gauge" });
            writeln!(out, "{name} {}", counter.load(Relaxed)).unwrap();
        }
        header(out, "tenon_api_requests_total", "counter");
        for (class, n) in RESPONSES.iter().enumerate().skip(1) {
            writeln!(out, "tenon_api_requests_total{{class=\"{class}xx\"}} {}", n.load(Relaxed))
                .unwrap();
        }
        header(out, "tenon_api_admission_refused_total", "counter");
        for (reason, n) in [
            ("rate", &API_RATE_FULL),
            ("watches", &API_WATCH_FULL),
            ("tenant_queue", &API_LANE_FULL),
            ("shared_queue", &API_QUEUE_FULL),
            ("expired", &API_QUEUE_EXPIRED),
        ] {
            writeln!(
                out,
                "tenon_api_admission_refused_total{{reason=\"{reason}\"}} {}",
                n.load(Relaxed)
            )
            .unwrap();
        }
        header(out, "tenon_peer_refused_total", "counter");
        for (reason, n) in [
            ("read", &PEER_REFUSED[0]),
            ("scan", &PEER_REFUSED[1]),
            ("write", &PEER_REFUSED[2]),
            ("handshake", &HANDSHAKE_FULL),
            ("oversize", &SEND_OVERSIZE),
            ("bytes", &SEND_BYTES_FULL),
            ("queue", &SEND_QUEUE_FULL),
            ("cell", &CELL_FULL),
        ] {
            writeln!(out, "tenon_peer_refused_total{{reason=\"{reason}\"}} {}", n.load(Relaxed))
                .unwrap();
        }
        header(out, "tenon_storage_written_bytes_total", "counter");
        for (operation, n) in
            ["wal", "flush", "l0", "tier", "rewrite"].into_iter().zip(&STORE_BYTES)
        {
            writeln!(
                out,
                "tenon_storage_written_bytes_total{{operation=\"{operation}\"}} {}",
                n.load(Relaxed)
            )
            .unwrap();
        }
        for (cell, c) in self.cells.iter().enumerate() {
            let mut emit = |name: &str, value: u64| {
                if cell == 0 {
                    header(out, name, if name.ends_with("_total") { "counter" } else { "gauge" });
                }
                writeln!(out, "{name}{{cell=\"{cell}\"}} {value}").unwrap();
            };
            emit("tenon_cell_ready", c.ready().into());
            emit("tenon_cell_stalled", c.store.stalled().into());
            emit("tenon_cell_requests_total", c.requests.0.load(Relaxed));
            emit("tenon_api_watches", c.watches.open() as u64);
            let latest = c.store.latest();
            emit("tenon_cell_watermark", latest);
            if let Some(lag) = c.watches.lag(latest) {
                emit("tenon_api_watch_lag_revisions", lag);
            }
            if let Some(u) = c.store.cell_usage() {
                emit("tenon_cell_objects", u.objects.max(0) as u64);
                emit("tenon_cell_storage_bytes", u.bytes.max(0) as u64);
            }
            if let Some(state) = c.store.state() {
                let groups = &state.groups;
                emit("tenon_replication_groups", groups.len() as u64);
                emit(
                    "tenon_replication_leaders",
                    groups.iter().filter(|g| g.leader == c.store.id()).count() as u64,
                );
                emit(
                    "tenon_replication_skipped_groups",
                    groups.iter().filter(|g| g.skip.0 > 0).count() as u64,
                );
                emit(
                    "tenon_replication_recovering_groups",
                    groups.iter().filter(|g| !g.new.is_empty() || !g.prev.is_empty()).count()
                        as u64,
                );
            }
        }
    }

    fn stats(&self) -> Value {
        let mut tenants = vec![0usize; self.cells.len()];
        for t in self.registry().borrow().tenants.values() {
            if let Some(n) = tenants.get_mut(t.cell as usize) {
                *n += 1;
            }
        }
        let mut stats = crate::stats::json();
        stats["cells"] = self
            .cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let usage = c.store.cell_usage();
                let latest = c.store.latest();
                json!({
                    "cell": i,
                    "ready": c.ready(),
                    "tenants": tenants[i],
                    "objects": usage.map(|u| u.objects),
                    "storage_bytes": usage.map(|u| u.bytes),
                    "requests": c.requests.0.load(Ordering::Relaxed),
                    "watches": c.watches.open(),
                    "watermark": latest,
                    "watch_lag_revisions": c.watches.lag(latest),
                    "stalled": c.store.stalled(),
                })
            })
            .collect();
        stats
    }
}

impl Api {
    fn select_ready(&mut self, cell: u32) -> Result<(), ApiError> {
        let Some(local) = self.server.cells.get(cell as usize) else {
            return Err(ApiError::new(
                503,
                "ServiceUnavailable",
                "tenant cell unavailable on this server",
            ));
        };
        if cell != 0 && !local.root.read().unwrap().ready {
            return Err(ApiError::new(503, "ServiceUnavailable", "cell metadata is recovering"));
        }
        self.cell = cell;
        Ok(())
    }

    /// Watch setup takes a read turn like any GET; the stream has its own budget.
    /// Only the POST transaction handler takes its own turn (and may change class).
    /// Extract flags synchronously: Req's body is Send but not Sync.
    fn admit<'a>(
        &'a self,
        r: &Req,
        mutating: bool,
        txn: bool,
    ) -> impl Future<Output = Result<Option<fair::Permit<'a>>, ApiError>> + Send + use<'a> {
        let transaction = txn && r.method == Method::POST;
        let master = r.ident.master();
        async move {
            self.requests.0.fetch_add(1, Ordering::Relaxed);
            // Charge the HTTP request exactly once, including watch setup and
            // transactions that later switch from the read to the write class.
            if let Some(t) = &self.tenant
                && let Some((id, ..)) = &self.mortise
                && let Some(uid) = id.user.strip_prefix("controller:")
                && !t.allow_controller(uid)
            {
                crate::stats::API_RATE_FULL.fetch_add(1, Ordering::Relaxed);
                return Err(ApiError::too_many("controller request limit on this server exceeded"));
            }
            if self.tenant.as_ref().is_some_and(|t| !t.allow_request()) {
                crate::stats::API_RATE_FULL.fetch_add(1, Ordering::Relaxed);
                return Err(ApiError::too_many("tenant requestsPerSecond on this server exceeded"));
            }
            if transaction {
                return Ok(None);
            }
            self.permit(master, mutating).await
        }
    }

    async fn permit(
        &self,
        master: bool,
        mutating: bool,
    ) -> Result<Option<fair::Permit<'_>>, ApiError> {
        if self.uid.is_empty() && master {
            return Ok(None);
        }
        let class = &self.server.inflight[mutating as usize].0;
        class.acquire(&self.uid, mutating).await.map(Some)
    }

    /// The leader's auth caches usually already cover the forwarded revision. Only
    /// subscribe and arm a deadline when behind; wait_for rechecks after cloning.
    async fn caught_up(rx: &tokio::sync::watch::Receiver<u64>, rev: u64) -> bool {
        if rev == 0 || *rx.borrow() >= rev {
            return true;
        }
        let mut rx = rx.clone();
        let wait = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|r| *r >= rev));
        matches!(wait.await, Ok(Ok(_)))
    }

    async fn synced(&self, rev: u64) -> bool {
        Self::caught_up(&self.cache_rev, rev).await
    }

    /// A builtin write's reply path: wait only briefly for the cache to apply `rev` (best
    /// effort, ignored). A stalled group can hold the merged stream back for `RETRY`; a write
    /// already committed and caches converge, so its reply must not pay that.
    async fn synced_reply(&self, rev: u64) {
        let _ = tokio::time::timeout(Duration::from_millis(250), self.synced(rev)).await;
    }

    /// Rebuild a forwarded write's `Ctx` from this (leader's) caches, once they reach `auth_rev`.
    async fn ctx_for(
        &self,
        id: Identity,
        key: &Key,
        v: String,
        (rev, platform_rev): (u64, u64),
        delegated: bool,
    ) -> Result<Ctx, ApiError> {
        if id.guest()
            && (delegated
                || matches!(key.tenant.as_str(), "" | obj::ALL_TENANTS)
                || !id.groups.is_empty())
        {
            return Err(ApiError::forbidden("invalid Mortise write scope"));
        }
        // The two watermarks are independent, even for a delegated write.
        if !self.synced(rev).await
            || !Self::caught_up(&self.platform().cache_rev, platform_rev).await
        {
            let msg = "RBAC cache is behind the request's authorization revision; retry later";
            return Err(ApiError::new(503, "ServiceUnavailable", msg));
        }
        let api = self.scoped(&id, &key.tenant, delegated)?;
        if api.cell != self.cell || key.tenant.is_empty() && self.cell != 0 {
            return Err(ApiError::forbidden("wrong cell for forwarded write"));
        }
        let Some(res) = api.definition(&key.group, &v, &key.plural) else {
            // The tenant sweeper also visits orphan data after a TRD was removed.
            if !key.tenant.is_empty() && id.master() && id.user == "system:tenon-tenant-controller"
            {
                return Ok(Ctx { cell: self.cell, ident: id, version: v, ..Ctx::default() });
            }
            return Err(ApiError::not_found("resource", &key.plural));
        };
        let mut ctx = api.ctx(id, &res, &v);
        ctx.auth_rev = rev;
        Ok(ctx)
    }

    /// The leader waits only for the auth objects this RBAC saw, not for this node's whole stream.
    fn ctx(&self, ident: Identity, res: &Resource, version: &str) -> Ctx {
        let (local, auth_rev) = self.cache().read().map(|c| (c.rbac.clone(), c.rev)).unwrap();
        let (rbac, binding_roles, platform_rev) = if self.uid.is_empty() {
            (local, None, 0)
        } else {
            let root = self.platform().root.read().unwrap();
            if self.delegated {
                (root.rbac.clone(), Some(local), root.rev)
            } else {
                (local, None, root.registry_rev)
            }
        };
        let (schema, version, kind) = (res.schema.clone(), version.into(), res.kind.clone());
        Ctx {
            seen: self.seen,
            terminating: res.terminating,
            cell: self.cell,
            cells: self.server.cells.len() as u32,
            platform_rev,
            access: res.access.for_scope(&self.uid),
            quota: self
                .tenant
                .as_ref()
                .map(|t| self.store.quota(&self.uid, t.objects, t.storage_mb))
                .unwrap_or_default(),
            delegated: self.delegated,
            binding_roles,
            reserved: self.server.reserved.clone(),
            ident,
            rbac,
            schema,
            strict_fields: false,
            indexes: res.indexes.clone(),
            immutable_fields: res.immutable_fields.clone(),
            version,
            kind,
            auth_rev,
        }
    }

    /// Check parents in memory. Cleanup fences stale creates before scanning children.
    fn check_namespace(&self, key: &Key) -> Result<(), ApiError> {
        match self.cache().read().unwrap().namespaces.get(&key.ns) {
            None if !key.ns.is_empty() => Err(ApiError::not_found("namespaces", &key.ns)),
            Some(ns) if ns["metadata"].get("deletionTimestamp").is_some() => {
                Err(ApiError::forbidden(format!(
                    "{} \"{}\" is forbidden: unable to create new content in namespace {} because namespace {} is being terminated",
                    key.plural, key.name, key.ns, key.ns
                )))
            }
            _ => Ok(()),
        }
    }

    pub fn registry(&self) -> tokio::sync::watch::Receiver<Arc<crate::authn::Registry>> {
        self.server.registry()
    }

    fn active(&self, uid: &str) -> bool {
        self.platform()
            .root
            .read()
            .unwrap()
            .registry
            .as_ref()
            .unwrap()
            .borrow()
            .tenants
            .get(uid)
            .is_some_and(|t| t.cell == self.cell)
    }

    // The membership revision is a change token, not a timestamp in the tenant
    // cell. When the registry changes, rebase fleet resumes at our own watermark.
    fn fleet_floor(
        &self,
        registry: &tokio::sync::watch::Receiver<Arc<crate::authn::Registry>>,
    ) -> (u64, u64) {
        // All hubs, including a cold resume, share the serving cell's floor.
        let mut seen = self.server.cells[self.cell as usize].membership.lock().unwrap();
        let rev = registry.borrow().membership(self.cell);
        if let Some(pair) = *seen
            && pair.0 == rev
        {
            return pair;
        }
        let floor = if self.cell == 0 { rev } else { self.store.latest() };
        *seen.insert((rev, floor))
    }

    fn scoped_proxy(&self, p: &Arc<crate::authn::Proxy>) -> Result<Self, ApiError> {
        self.scoped_direct(&p.uid, |t| t.trusts_proxy(p))
    }

    /// Revalidate the exact credential after TLS or asynchronous discovery. Take
    /// the current limits and cell from the same registration, without delegation.
    fn scoped_direct(
        &self,
        uid: &str,
        valid: impl FnOnce(&crate::authn::Tenant) -> bool,
    ) -> Result<Self, ApiError> {
        let seen = *self.platform().cache_rev.borrow();
        let root = self.platform().root.read().unwrap();
        let tenant =
            root.registry.as_ref().unwrap().borrow().tenants.get(uid).filter(|t| valid(t)).cloned();
        drop(root);
        let tenant = tenant.ok_or_else(|| ApiError::unauthorized("tenant registration changed"))?;
        let mut api = Self::at(self.server.clone(), 0);
        api.seen[1] = seen;
        api.uid = uid.into();
        let cell = tenant.cell;
        api.tenant = Some(tenant);
        api.select_tenant_cell(cell)?;
        api.select_tenant_cache();
        Ok(api)
    }

    fn scoped(&self, id: &Identity, uid: &str, delegated: bool) -> Result<Self, ApiError> {
        self.scoped_cell(id, uid, delegated, false)?.ok_or_else(|| {
            ApiError::new(503, "ServiceUnavailable", "tenant registration unavailable")
        })
    }

    /// Check delegation before looking up the tenant. Only usage sweeps may skip
    /// pinning a tenant's definitions and RBAC for the lifetime of the request.
    fn scoped_cell(
        &self,
        id: &Identity,
        uid: &str,
        delegated: bool,
        usage: bool,
    ) -> Result<Option<Self>, ApiError> {
        let mut api =
            if uid.is_empty() { self.clone() } else { Self::at(self.server.clone(), self.cell) };
        api.seen[1] = *self.platform().cache_rev.borrow();
        if uid.is_empty() {
            api.seen[0] = if self.cell == 0 { api.seen[1] } else { *self.cache_rev.borrow() };
            return Ok(Some(api));
        }
        let root = self.platform().root.read().unwrap();
        api.uid = uid.into();
        api.aggregate = uid == obj::ALL_TENANTS;
        if delegated {
            root.rbac
                .check(
                    id,
                    &crate::authz::Request {
                        verb: if api.aggregate { "aggregate" } else { "use" },
                        api_group: obj::BUILTIN_GROUP,
                        resource: "tenontenants",
                        namespace: "",
                        name: (!api.aggregate).then_some(uid),
                        selector_eq: &[],
                        old: None,
                        new: None,
                    },
                )
                .map_err(|e| ApiError::forbidden(e.0))?;
            api.delegated = true;
        }
        if !api.aggregate {
            api.tenant = root.registry.as_ref().unwrap().borrow().tenants.get(uid).cloned();
            let cell = match &api.tenant {
                Some(t) => t.cell,
                None if id.master()
                    && id.user == "system:tenon-tenant-controller"
                    && root.terminating.contains_key(uid) =>
                {
                    self.cell
                }
                _ => return Ok(None),
            };
            drop(root);
            api.select_tenant_cell(cell)?;
            if !usage {
                api.select_tenant_cache();
            }
        }
        Ok(Some(api))
    }

    fn select_tenant_cell(&mut self, cell: u32) -> Result<(), ApiError> {
        self.select_ready(cell)?;
        let local = *self.cache_rev.borrow();
        self.seen[0] = local;
        Ok(())
    }

    fn select_tenant_cache(&mut self) {
        self.child = Some(cache::child(&self.root, &self.uid));
    }

    /// A follower can miss a recent registration. Only a complete read from
    /// the platform leaders can turn that miss into a definitive response.
    /// Tenants are keyed by name, not UID; bound concurrent scans to one and
    /// fail closed on unreadable records, repartition or partial results.
    async fn missing_tenant(&self, uid: &str) -> ApiError {
        let retry = || ApiError::new(503, "ServiceUnavailable", "tenant registration unavailable");
        let platform = self.platform();
        let Ok(_guard) = self.server.confirming.try_lock() else { return retry() };
        let check = async {
            let store = &platform.store;
            let topo = store.topo().await?;
            let epoch = topo.1;
            let lo = obj::type_data_prefix(obj::TENANT_TYPE);
            let mut pages = store.pages(&lo, &lo, &obj::prefix_end(&lo), 128, topo);
            while let Some((_, rows, _)) = pages.next(usize::MAX).await? {
                for (_, bytes) in rows {
                    let record = obj::decode_record(&bytes).ok_or_else(retry)?;
                    if record.is_tombstone() {
                        continue;
                    }
                    let meta = &record.object().ok_or_else(retry)?["metadata"];
                    if meta["uid"].as_str().ok_or_else(retry)? == uid
                        && meta["deletionTimestamp"].is_null()
                    {
                        return Err(retry());
                    }
                }
            }
            if store.topo().await?.1 != epoch
                || !platform.ready()
                || self.registry().borrow().tenants.contains_key(uid)
            {
                return Err(retry());
            }
            Ok::<_, ApiError>(())
        };
        if matches!(tokio::time::timeout(crate::node::RETRY, check).await, Ok(Ok(()))) {
            ApiError::new(403, "TenantGone", "unknown tenant")
        } else {
            retry()
        }
    }

    pub fn lookup(&self, group: &str, version: &str, plural: &str) -> Option<Resource> {
        self.definition(group, version, plural).map(Arc::unwrap_or_clone)
    }

    /// Pin just the matching definition across I/O. Only fleet requests rewrite it.
    fn definition(&self, group: &str, version: &str, plural: &str) -> Option<Arc<Resource>> {
        let mut res = self
            .definition_cache()
            .read()
            .unwrap()
            .resources
            .iter()
            .find(|r| r.group == group && r.version == version && r.plural == plural)?
            .clone();
        if self.aggregate {
            if !res.access.managed() {
                return None;
            }
            let r = Arc::make_mut(&mut res);
            r.tenant = obj::ALL_TENANTS.into();
            r.indexes = Arc::default();
        }
        Some(res)
    }

    fn verbs(&self, res: &Resource) -> &'static [&'static str] {
        if !self.uid.is_empty() && !self.delegated {
            match res.access {
                TenantAccess::PlatformOnly => return &[],
                TenantAccess::CreateOnly => return obj::CREATE_ONLY_VERBS,
                TenantAccess::Local | TenantAccess::Managed => {}
            }
        }
        &["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"]
    }

    /// A controller must not mistake a tenant's pre-existing lookalike for a protected
    /// platform type. The cleanup controllers still need the underlying local definition.
    fn resolve(&self, group: &str, version: &str, plural: &str) -> Result<Arc<Resource>, ApiError> {
        let res = self
            .definition(group, version, plural)
            .ok_or_else(|| ApiError::not_found("resource", plural))?;
        self.check_policy(&res)?;
        Ok(res)
    }

    fn check_policy(&self, res: &Resource) -> Result<(), ApiError> {
        if self.verbs(res).is_empty() {
            return Err(ApiError::forbidden("resource requires platform authority"));
        }
        if !self.aggregate
            && self.delegated
            && res.group != obj::BUILTIN_GROUP
            && self.platform().root.read().unwrap().resources.iter().any(|r| {
                r.access.restricted()
                    && r.group == res.group
                    && r.plural == res.plural
                    && r.access != res.access
            })
        {
            return Err(ApiError::forbidden(
                "tenant definition does not match platform access policy",
            ));
        }
        Ok(())
    }

    /// Apply `op`, or with `dry` only evaluate it (authz, validation, defaulting, preconditions).
    async fn apply(&self, op: Op, ctx: &Ctx, dry: bool) -> Result<obj::Outcome, ApiError> {
        if !dry {
            return self.store.op(op, ctx.clone()).await;
        }
        let cur = self.store.get(&op.key().data()).await?;
        let rev = self.store.latest() + 1;
        obj::evaluate(&op, ctx, cur.as_ref(), rev, &obj::now_rfc3339())
    }
}

/// One authenticated request, parsed once.
struct Req {
    query: Option<String>,
    ident: Identity,
    method: Method,
    headers: HeaderMap,
    q: HashMap<String, String>,
    watch: bool,
    body: UnsyncBoxBody<Bytes, ApiError>,
    /// Decode-budget permit, held until the request ends.
    budget: Option<fair::Charge>,
}

/// Reserve a known length before polling, then account for actual bytes before
/// retaining each frame. Do not build a chain of arbitrarily many tiny frames.
async fn collect_body(
    body: UnsyncBoxBody<Bytes, ApiError>,
    limit: usize,
    within: Duration,
    mut reserve: impl FnMut(usize) -> Result<(), ApiError>,
) -> Result<Bytes, ApiError> {
    let too_large = || ApiError::new(413, "RequestEntityTooLarge", "request body too large");
    let mut reserved = body.size_hint().lower();
    if reserved > limit as u64 {
        return Err(too_large());
    }
    reserve(reserved as usize)?;
    let mut body = Limited::new(body, limit);
    let read = async {
        let mut first = Bytes::new();
        let mut buf = Vec::new();
        let mut n = 0;
        while let Some(frame) = body.frame().await {
            let Ok(data) = frame.map_err(|_| too_large())?.into_data() else { continue };
            n += data.len() as u64;
            if n > reserved {
                reserve((n - reserved) as usize)?;
                reserved = n;
            }
            if first.is_empty() && buf.is_empty() {
                first = data;
            } else {
                if !first.is_empty() {
                    buf.extend_from_slice(&first);
                    first = Bytes::new();
                }
                buf.extend_from_slice(&data);
            }
        }
        Ok(if buf.is_empty() { first } else { buf.into() })
    };
    tokio::time::timeout(within, read)
        .await
        .map_err(|_| ApiError::new(408, "RequestTimeout", "request body read timed out"))?
}

impl Req {
    /// Read the body, capped in size and time, once the handler has authorized the request.
    async fn read(&mut self, api: &Api) -> Result<Bytes, ApiError> {
        self.read_limited(api, obj::MAX_OBJECT_SIZE).await
    }

    async fn read_limited(&mut self, api: &Api, limit: usize) -> Result<Bytes, ApiError> {
        let mut charge = api.server.budgets.bodies.charge(&api.uid);
        let reserve = |n| charge.add(n);
        let body =
            collect_body(std::mem::take(&mut self.body), limit, BODY_READ_TIMEOUT, reserve).await?;
        self.budget = Some(charge);
        Ok(body)
    }
}

/// Lazy so a point read or write doesn't allocate a list reservation.
#[derive(Default)]
struct MemCharge(Option<fair::Charge>);

impl MemCharge {
    /// Include list envelopes, empty pages, cursors and encoding overhead. Only
    /// read-only handlers may reject here; a delete must not fail after commit.
    fn cover(&mut self, api: &Api, resp: &Response<RespBody>) -> Result<(), ApiError> {
        self.cover_bytes(api, resp.body().size_hint().lower() as usize)
    }

    fn cover_bytes(&mut self, api: &Api, n: usize) -> Result<(), ApiError> {
        self.add(api, n.saturating_sub(self.0.as_ref().map_or(0, fair::Charge::amount)))
    }

    fn add(&mut self, api: &Api, bytes: usize) -> Result<(), ApiError> {
        self.0.get_or_insert_with(|| api.server.budgets.lists.charge(&api.uid)).add(bytes)
    }
}

/// Hyper can drop the body while the transport still owns slices of a frame.
fn charged(bytes: Bytes, charge: impl Send + 'static) -> Bytes {
    struct Buffered<T>(Bytes, T);
    impl<T> AsRef<[u8]> for Buffered<T> {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    Bytes::from_owner(Buffered(bytes, charge))
}

/// Charged responses are `Full`: transfer the reservation to their single data frame.
fn hold_charge(resp: Response<RespBody>, mut charge: MemCharge) -> Response<RespBody> {
    if charge.0.is_none() {
        return resp;
    }
    resp.map(|body| {
        body.map_frame(move |f| f.map_data(|b| charged(b, std::mem::take(&mut charge)))).boxed()
    })
}

/// Authentication happens before the first body poll. Handlers read the body only after
/// authorizing the request, so a refused write never makes us buffer it.
pub async fn route<B>(api: &Api, ident: Option<Identity>, req: Request<B>) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + 'static,
{
    route_authenticated(api, ident, None, req).await
}

pub async fn route_authenticated<B>(
    api: &Api,
    ident: Option<Identity>,
    proxy: Option<Arc<crate::authn::Proxy>>,
    req: Request<B>,
) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + 'static,
{
    let cbor = header(req.headers(), ACCEPT).contains("application/cbor");
    // Admission can refuse a write before consuming the body. HTTP/1 clients
    // mustn't reuse that connection for the next request; HTTP/2 isolates streams.
    let mut close_on_throttle =
        req.version() == hyper::Version::HTTP_11 && !req.body().is_end_stream();
    if api.store.restarting() {
        // Refuse before routing so clients can move new streams elsewhere before GOAWAY.
        let e = ApiError::new(503, "ServiceUnavailable", "node restarting");
        return draining(cbor, &e);
    }
    let resp: Resp = async {
        let (mut parts, body) = req.into_parts();
        // Direct kubeconfigs need a distinct discovery path. Match the literal UID
        // before decoding resource segments; leave the query on the original URI.
        let path = parts.uri.path();
        let (path_uid, path) = match path.strip_prefix("/tenants/") {
            Some(s) => {
                let (uid, rest) = s.split_at(s.find('/').unwrap_or(s.len()));
                if matches!(uid, "" | obj::ALL_TENANTS) || rest.is_empty() {
                    return Err(ApiError::forbidden("invalid tenant URL prefix"));
                }
                (Some(uid), rest)
            }
            None => (None, path),
        };
        // A direct certificate requires its own prefix; a front proxy supplies none.
        if let Some(p) = &proxy
            && path_uid != p.is_direct().then_some(p.uid.as_str())
        {
            return Err(ApiError::forbidden("tenant URL prefix does not match client certificate"));
        }
        // Reserve mr1 before even public discovery. A rejected credential must
        // never fall through to a certificate, a proxy or a tenant issuer.
        let mut mortise = None;
        if let Some(token) = crate::authn::mortise_bearer(&parts.headers) {
            let invalid = || ApiError::unauthorized("invalid Mortise credentials or scope");
            let uid = path_uid.filter(|uid| obj::valid_name(uid)).ok_or_else(invalid)?;
            if ident.is_some()
                || proxy.is_some()
                || parts.headers.contains_key("tenon-scope")
                || parts.headers.get_all(AUTHORIZATION).iter().count() != 1
                || parts.headers[AUTHORIZATION].as_bytes().contains(&b',')
                || parts.headers.keys().any(|k| k.as_str().starts_with("x-remote-"))
                || token.len() > 16 << 10
                || !token.iter().all(u8::is_ascii_graphic)
            {
                return Err(invalid());
            }
            let token = std::str::from_utf8(token).map_err(|_| invalid())?;
            let (id, exp, claims) = mortise::authenticate(api, uid, token).await?;
            if !id.guest()
                || !id.groups.is_empty()
                || exp <= rustls::pki_types::UnixTime::now().as_secs()
            {
                return Err(invalid());
            }
            mortise = Some((id, exp, claims));
            parts.headers.remove(AUTHORIZATION);
        } else if ident.as_ref().is_some_and(Identity::guest) {
            return Err(ApiError::unauthorized("reserved Mortise identity"));
        }
        // Anonymous issuer discovery is public at the origin. A request on a
        // tenant connection still needs a live credential and a read turn.
        let issuer_doc = api.server.issuer.as_ref().and_then(|i| match (&parts.method, path) {
            (&Method::GET, "/.well-known/openid-configuration") => Some(&i.discovery),
            (&Method::GET, "/openid/v1/jwks") => Some(&i.jwks),
            _ => None,
        });
        if let Some(doc) = issuer_doc
            && proxy.is_none()
            && path_uid.is_none()
            && !parts.headers.contains_key("tenon-scope")
        {
            return Ok(json_response(StatusCode::OK, doc, false));
        }
        // Only a literal tenant URL selects bearer trust. No registry lock is
        // held across discovery, and a client certificate fixes the auth method.
        let mut oidc = None;
        let ident = if let Some((id, ..)) = &mortise {
            Some(id.clone())
        } else if let (None, None, Some(uid)) = (&ident, &proxy, path_uid)
            && parts.headers.contains_key(AUTHORIZATION)
            && !parts.headers.contains_key("tenon-scope")
        {
            let tenant = api
                .platform()
                .root
                .read()
                .unwrap()
                .registry
                .as_ref()
                .unwrap()
                .borrow()
                .tenants
                .get(uid)
                .cloned();
            match tenant {
                Some(t) => {
                    t.bearer(&parts.headers, &api.server.reserved).await.map(|(o, verified)| {
                        oidc = Some((o, verified.exp));
                        verified.identity
                    })
                }
                None => None,
            }
        } else {
            ident.filter(|i| !i.user.is_empty())
        };
        let ident = ident.ok_or_else(|| ApiError::unauthorized("request did not authenticate"))?;
        // A removed node serves nothing (not even watches): fail every request at once.
        if let Some(e) = api.store.removed() {
            return Ok(draining(cbor, &e));
        }
        // Even the namespaced subresource path fits in eight borrowed segments.
        let mut segs = Vec::with_capacity(8);
        segs.extend(path.split('/').filter(|s| !s.is_empty()));
        let decoded;
        if path.as_bytes().contains(&b'%') || path.as_bytes().contains(&b'+') {
            decoded = segs.iter().map(|s| selector::percent_decode(s)).collect::<Vec<_>>();
            segs = decoded.iter().map(String::as_str).collect();
        }
        let segs = segs.as_slice();
        let q = query_map(parts.uri.query().unwrap_or(""));
        // Only a GET is a watch (as in kube-apiserver's request info: other methods ignore the
        // param, so DELETE.../NAME?watch=1 stays a delete).
        let watch =
            parts.method == Method::GET && q.get("watch").is_some_and(|w| w == "1" || w == "true");
        let mutating = !matches!(parts.method, Method::GET | Method::HEAD);
        // A transaction takes its own once it knows whether it writes (`transaction`).
        let txn = segs == ["apis", "tenon.io", "v1", "transactions"];
        let body = UnsyncBoxBody::new(body.map_err(|_| ApiError::internal("body read")));
        let (method, headers) = (parts.method, parts.headers);
        // Borrow one parsed request down the handler stack. Drop its decode
        // charge before returning the admission slot, including on cancellation.
        let mut scoped;
        let _permit;
        let query =
            api.server.extensions.as_ref().and_then(|_| parts.uri.query().map(str::to_owned));
        let mut r = Req { ident, method, headers, q, watch, body, budget: None, query };
        let mut hints = r.headers.get_all("tenon-scope").iter();
        let hint = hints.next();
        // Reject conflicting scopes, including a second tenant prefix.
        if hints.next().is_some()
            || (hint.is_some() && (proxy.is_some() || path_uid.is_some()))
            || segs.first() == Some(&"tenants")
        {
            return Err(ApiError::forbidden("invalid scope override"));
        }
        let mut cell = None;
        let uid = match (&proxy, hint) {
            (Some(p), _) => p.uid.as_str(),
            (_, None) => path_uid.unwrap_or_default(),
            (_, Some(h)) => match h.to_str().unwrap_or_default() {
                "platform" => "",
                s if s.starts_with("cell/")
                    && r.method == Method::GET
                    && target(segs).is_some_and(|t| t.4.is_none()) =>
                {
                    let n = s[5..]
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (*n as usize) < api.server.cells.len());
                    cell = Some(n.ok_or_else(|| ApiError::bad_request("unknown cell"))?);
                    obj::ALL_TENANTS
                }
                s => s
                    .strip_prefix("tenant/")
                    .filter(|v| !v.is_empty() && *v != obj::ALL_TENANTS)
                    .ok_or_else(|| ApiError::bad_request("invalid scope for this request"))?,
            },
        };
        if uid.is_empty() && proxy.is_none() {
            _permit = api.admit(&r, mutating, txn).await?;
            if segs == ["tenon", "cells"] && r.method == Method::GET {
                api.scoped(&r.ident, obj::ALL_TENANTS, true)?;
                let cells: Vec<_> = (0..api.server.cells.len()).collect();
                return Ok(json_response(StatusCode::OK, &json!({"cells":cells}), cbor));
            }
            if !mutating {
                return dispatch(api, &mut r, segs, cbor).await;
            }
            scoped = api.scoped(&r.ident, "", false)?;
        } else {
            // A usage sweep reads the cell's counters without populating every idle tenant's cache.
            let usage = segs == ["tenon", "usage"] && r.method == Method::GET;
            scoped = match (&proxy, &oidc) {
                (Some(p), _) => api.scoped_proxy(p)?,
                (_, Some((o, _))) => api.scoped_direct(uid, |t| t.trusts(o))?,
                _ if mortise.is_some() => api.scoped_direct(uid, |_| true)?,
                _ => match api.scoped_cell(&r.ident, uid, true, usage)? {
                    Some(scope) => scope,
                    None => return Err(Box::pin(api.missing_tenant(uid)).await),
                },
            };
            scoped.oidc = oidc;
            scoped.mortise = mortise;
            if let Some(cell) = cell {
                scoped.select_ready(cell)?;
            }
            _permit = scoped.admit(&r, mutating, txn).await?;
            if let Some(e) = scoped.store.removed() {
                return Ok(draining(cbor, &e));
            }
            if let Some(doc) = issuer_doc
                && !scoped.delegated
                && !r.ident.runtime()
            {
                return Ok(json_response(StatusCode::OK, doc, false));
            }
            if usage && scoped.delegated {
                let usage = scoped.store.usage(uid)?;
                return Ok(json_response(StatusCode::OK, &json!(usage), cbor));
            }
            if segs.first() == Some(&"tenon") {
                return Err(ApiError::forbidden("platform only"));
            }
        }
        if let Some(cell) = cell {
            // Membership and the serving TRD can change without advancing this cell's
            // revision. Both changes are ordered by the platform's revision clock.
            let registry = scoped.registry();
            let token = || {
                let definition = target(segs)
                    .and_then(|(g, v, _, p, ..)| scoped.lookup(g, v, p))
                    .map_or(0, |r| r.definition_rev);
                registry.borrow().membership(cell).max(definition)
            };
            let membership = token();
            let mut resp = dispatch(&scoped, &mut r, segs, cbor).await?;
            if token() != membership {
                return Err(ApiError::expired("tenant registry or resource definition changed"));
            }
            resp.headers_mut().insert("tenon-membership", membership.into());
            return Ok(resp);
        }
        let result = dispatch(&scoped, &mut r, segs, cbor).await;
        // Req::read installs the charge only after consuming the full body.
        // A later 429 (e.g. at write admission) can keep the connection.
        close_on_throttle &= r.budget.is_none();
        result
    }
    .await;
    resp.unwrap_or_else(|e| {
        let mut response = error_response(cbor, &e);
        if close_on_throttle && e.code == 429 {
            response
                .headers_mut()
                .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    })
}

/// `/apis/G/V[/namespaces/NS]/PLURAL[/NAME]`: group, version, namespace, plural, name and whether
/// the path names a namespace.
type Target<'a> = (&'a str, &'a str, &'a str, &'a str, Option<&'a str>, bool);

fn target<'a>(segs: &[&'a str]) -> Option<Target<'a>> {
    Some(match *segs {
        ["apis", g, v, "namespaces", ns, p] => (g, v, ns, p, None, true),
        ["apis", g, v, "namespaces", ns, p, n] => (g, v, ns, p, Some(n), true),
        ["apis", g, v, p] => (g, v, "", p, None, false),
        ["apis", g, v, p, n] => (g, v, "", p, Some(n), false),
        _ => return None,
    })
}

async fn dispatch(api: &Api, r: &mut Req, segs: &[&str], cbor: bool) -> Resp {
    // No discovery, subresources, transactions or other non-resource handlers
    // for the guest runtime. Ctx checks the actual objects, also on a leader.
    if r.ident.runtime()
        && !matches!(
            target(segs),
            Some(("mortise.tenon.io", "v1alpha1", "", "controllers", Some(_), false))
                | Some(("coordination.tenon.io", "v1alpha1", "", "keepalives", _, false))
        )
    {
        return Err(ApiError::forbidden("not a Mortise runtime resource"));
    }
    // Discovery/version documents are decoded by client-go's JSON-only UniversalDecoder even
    // when ClientsPreferCBOR makes it offer "application/cbor" on the wire, so keep them JSON.
    // Resource paths below still negotiate CBOR normally.
    let ok = |v: Value| Ok(json_response(StatusCode::OK, &v, false));
    match *segs {
        [
            "apis",
            "compute.tenon.io",
            "v1alpha1",
            "namespaces",
            ns,
            plural @ "virtualmachines",
            name,
            "token",
        ] if r.method == Method::POST => workload_token(api, r, ns, plural, name, cbor).await,
        ["tenon", "admin", "nodes"] => admin::nodes(api, r).await,
        ["tenon", "admin", "maintenance"] => admin::maintenance(api, r).await,
        ["tenon", "admin", "capacity"] => admin::capacity(api, r),
        ["tenon", "admin", "stats"] => admin::stats(api, r),
        ["healthz" | "livez"] => Ok(respond(StatusCode::OK, "text/plain", "ok")),
        ["readyz"] if api.server.shutting_down.load(Ordering::Acquire) => {
            Ok(respond(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "shutting down"))
        }
        ["readyz"] if !api.store.serving_at(api.server.peer_advertise.as_deref()) => {
            Ok(respond(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "not ready"))
        }
        ["readyz"] => Ok(respond(StatusCode::OK, "text/plain", "ok")),
        ["openapi", "v2"] => openapi::document(api, None, header(&r.headers, ACCEPT)),
        ["openapi", "v3"] => ok(openapi::index(api)),
        ["openapi", "v3", "apis", g, v] => openapi::document(api, Some((g, v)), ""),
        ["version"] => ok(json!({
            "major": "1", "minor": "33", "gitVersion": "v1.33.0-tenon",
            "gitCommit": "", "gitTreeState": "clean", "buildDate": "",
            "goVersion": "", "compiler": "rustc", "platform": "linux/amd64",
        })),
        ["api"] => ok(
            json!({"kind": "APIVersions", "apiVersion": "v1", "versions": ["v1"], "serverAddressByClientCIDRs": []}),
        ),
        ["api", "v1"] => {
            ok(json!({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "v1",
            "resources": [{"name": "namespaces", "singularName": "namespace", "namespaced": false,
                "kind": "Namespace", "verbs": ["get", "list"], "shortNames": ["ns"]}]}))
        }
        ["api", "v1", "namespaces", ref name @ ..] if name.len() < 2 => {
            core_namespaces(api, r, name.first().copied()).await
        }
        ["apis"] => {
            ok(json!({"kind": "APIGroupList", "apiVersion": "v1", "groups": groups(api, None)}))
        }
        ["apis", g] => {
            let mut v =
                groups(api, Some(g)).pop().ok_or_else(|| ApiError::not_found("group", g))?;
            v["kind"] = json!("APIGroup");
            v["apiVersion"] = json!("v1");
            ok(v)
        }
        ["apis", g, v] => {
            let resources = api.cache().read().unwrap().resources.clone();
            let mut resources: Vec<Value> = resources.iter()
                .filter(|r| r.group == g && r.version == v && api.check_policy(r).is_ok())
                .map(|r| json!({
                    "name": r.plural, "singularName": r.singular, "namespaced": r.namespaced, "kind": r.kind,
                    "verbs": api.verbs(r),
                }))
                .collect();
            let gv = format!("{g}/{v}");
            if gv == "tenon.io/v1" {
                resources.push(json!({"name":stream::RECORDS, "singularName":"",
                    "namespaced":true, "kind":"TenonStream", "verbs":["create","get"]}));
            }
            if let Some(ext) = &api.server.extensions {
                ext.discover(&gv, &mut resources);
            }
            if resources.is_empty() {
                return Err(ApiError::not_found("groupVersion", &gv));
            }
            ok(
                json!({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": gv, "resources": resources}),
            )
        }
        ["apis", "tenon.io", "v1", "transactions"] => transaction(api, r, cbor).await,
        ["apis", "tenon.io", "v1", "namespaces", ns, "tenonstreams", name, "records"] => {
            stream::serve(api, r, ns, name, cbor).await
        }
        ["apis", g, v, "namespaces", ns, p, name, sub] => {
            extension::serve(api, r, (g, v, ns, p, Some(name), true), sub).await
        }
        ["apis", g, v, p, name, sub] if p != "namespaces" => {
            extension::serve(api, r, (g, v, "", p, Some(name), false), sub).await
        }
        _ => match target(segs) {
            Some(t) => {
                let list = r.method == Method::GET && !r.watch && t.4.is_none();
                let hint = t.4.is_some()
                    && !r.watch
                    && r.method != Method::POST
                    && r.headers.get("tenon-affinity").is_some_and(|h| h == "1")
                    && !r.q.contains_key("dryRun");
                let mut charge = MemCharge::default();
                let format = if cbor { Format::Cbor } else { Format::Json };
                let mut resp = resource(api, r, t, format, &mut charge).await?;
                if list {
                    charge.cover(api, &resp)?;
                } else if hint && let Some(value) = affinity(api, t) {
                    resp.headers_mut().insert("tenon-affinity", value);
                }
                Ok(hold_charge(resp, charge))
            }
            None => Err(ApiError::not_found("path", &format!("/{}", segs.join("/")))),
        },
    }
}

/// Reply only on an authorized point operation. Tags describe serving nodes, not
/// addresses: the client can only reuse a connection it authenticated itself.
/// A stale hint costs one forwarded request and never changes the store route.
fn affinity(api: &Api, (group, _, ns, plural, name, _): Target<'_>) -> Option<HeaderValue> {
    let state = api.store.state()?;
    let key = obj::scoped_data_key(group, plural, &api.uid, ns, name?);
    let g = crate::node::route(&state, &key);
    let tag = |id| {
        let n = state.nodes.get(&id)?;
        if n.nonce == 0 || n.dead {
            return None;
        }
        let hash = xxhash_rust::xxh3::xxh3_64(&n.nonce.to_le_bytes()) as u32;
        (hash != 0).then_some(hash)
    };
    let here = tag(api.store.id())?;
    let leader = tag(state.groups.get(g as usize)?.leader)?;
    format!("{here}.{leader}").parse().ok()
}

/// Core `v1` view of TenonNamespace: just enough for kubectl's namespace existence probe and
/// `kubectl get ns`. Requests are mapped onto the tenonnamespaces handlers, so storage keys and
/// RBAC are identical; only apiVersion/kind are rewritten. Read-only: namespaces are created as
/// TenonNamespace objects.
async fn core_namespaces(api: &Api, r: &mut Req, name: Option<&str>) -> Resp {
    if r.method != Method::GET || r.watch {
        return Err(ApiError::new(405, "MethodNotAllowed", "method not allowed"));
    }
    let t = (obj::BUILTIN_GROUP, "v1", "", "tenonnamespaces", name, false);
    let mut charge = MemCharge::default();
    let resp =
        resource(api, r, t, Format::CoreNamespace, &mut charge).await.map_err(|e| match name {
            Some(n) if e.code == 404 => {
                ApiError::not_found("namespaces", n).with(json!({"name": n, "kind": "namespaces"}))
            }
            _ => e,
        })?;
    if name.is_none() {
        charge.cover(api, &resp)?;
    }
    Ok(hold_charge(resp, charge))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Cbor,
    /// The core alias is JSON only, including when the client also offers CBOR.
    CoreNamespace,
}

fn namespace(mut object: Value) -> Value {
    object["kind"] = json!("Namespace");
    object["apiVersion"] = json!("v1");
    object
}

impl Format {
    fn table(self, mut table: Value) -> Response<RespBody> {
        if self == Self::CoreNamespace {
            for row in table["rows"].as_array_mut().unwrap() {
                if row["object"]["kind"] == "TenonNamespace" {
                    row["object"] = namespace(row["object"].take());
                }
            }
        }
        json_response(StatusCode::OK, &table, false)
    }
}

async fn resource(
    api: &Api,
    r: &mut Req,
    t: Target<'_>,
    format: Format,
    charge: &mut MemCharge,
) -> Resp {
    let (group, version, ns, plural, name, ns_path) = t;
    if bad_segment(ns) || name.is_some_and(bad_segment) {
        let msg = format!("invalid path segment {:?}", [ns, name.unwrap_or("")].join("/"));
        return Err(ApiError::bad_request(msg));
    }
    let res = api.resolve(group, version, plural)?;
    if res.namespaced && !ns_path && (name.is_some() || r.method == Method::POST) {
        let msg = format!("namespace is required for {}", res.plural);
        return Err(ApiError::bad_request(msg));
    }
    if !res.namespaced && ns_path {
        return Err(ApiError::not_found("resource", plural));
    }
    let collection = name.is_none() || r.watch;
    let verb = match (r.method.clone(), name) {
        (Method::GET, _) if r.watch => "watch",
        (Method::GET, _) if collection => "list",
        (Method::DELETE, _) if collection => "deletecollection",
        (Method::POST, _) => "create",
        (Method::GET, Some(_)) => "get",
        (Method::PUT, Some(_)) => "update",
        (Method::PATCH, Some(_)) => "patch",
        (Method::DELETE, Some(_)) => "delete",
        _ => return Err(ApiError::new(405, "MethodNotAllowed", "method not allowed")),
    };
    let mut ctx = api.ctx(std::mem::take(&mut r.ident), &res, version);
    let dry = match r.q.get("dryRun").map(String::as_str) {
        None => false,
        Some("All") => true,
        Some(_) => return Err(ApiError::bad_request("unsupported dry run value")),
    };
    let view = if r.method == Method::GET {
        View::negotiate(r, &res, api.aggregate)?
    } else {
        View::Object
    };
    let cbor = format == Format::Cbor && !matches!(view, View::Table(_));
    if collection {
        // Resolve only fields actually selected. Watches have no index-backed fields.
        let mut filter = Filter::parse_with(ns, name, &r.q, |path| {
            if verb == "watch" || !res.indexes.iter().any(|ix| ix.fields.contains(path)) {
                return None;
            }
            let ty = res.schema.as_ref().and_then(|s| s.type_at(path));
            Some(
                path.first().is_some_and(|k| k != "metadata")
                    && matches!(ty, Some("number" | "integer")),
            )
        })?;
        if matches!(verb, "watch" | "list" | "deletecollection") {
            // The selector must imply any label selector of the granting rule.
            let pairs = filter.equalities();
            let rule = ctx.authorize(&crate::authz::Request {
                verb,
                api_group: &res.group,
                resource: &res.plural,
                namespace: &filter.ns,
                name: filter.name.as_deref(),
                selector_eq: &pairs,
                old: None,
                new: None,
            })?;
            if ctx.ident.runtime() {
                // The election client selects the group role; also constrain
                // every list and watch path to the cleanup label and keyspace.
                let [(_, kind), (key, uid)] = rule.as_slice() else {
                    return Err(ApiError::forbidden("missing Mortise selector"));
                };
                filter.lease = Some((format!("mr-{uid}."), kind.clone()));
                filter.labels.push(selector::Pair {
                    key: key.clone(),
                    values: vec![uid.clone()],
                    op: SelectorOp::Eq,
                });
            }
            if verb == "watch" {
                let (user, q) = (&ctx.ident.user, &r.q);
                return watch::start(api, user, rule, &res, filter, q, cbor, view);
            }
            let (mut l, items) = list(api, &res, &filter, &r.q, charge).await?;
            if let View::Table(table) = view {
                let v = table.render(l["metadata"].take(), items.iter().map(obj::Obj::get));
                return Ok(format.table(v));
            }
            l["items"] = if verb == "deletecollection" {
                if l["metadata"].get("continue").is_some() && !r.q.contains_key("limit") {
                    return Err(ApiError::new(
                        413,
                        "RequestEntityTooLarge",
                        "deletecollection exceeds one page; use limit and continue",
                    ));
                }
                delete_collection(api, &res, &ctx, items, dry).await?
            } else if view == View::Metadata && api.aggregate {
                items.iter().map(|o| json!({"tenantUID":o.get()["tenantUID"], "object":partial(&o.get()["object"])})).collect()
            } else if view == View::Metadata {
                l["kind"] = json!("PartialObjectMetadataList");
                l["apiVersion"] = json!(META_GV);
                items.iter().map(|o| partial(o.get())).collect()
            } else if format == Format::CoreNamespace {
                l["kind"] = json!("NamespaceList");
                l["apiVersion"] = json!("v1");
                items.into_iter().map(|o| namespace(o.into_value())).collect()
            } else if cbor {
                items.into_iter().map(obj::Obj::into_value).collect()
            } else {
                let n = items.iter().map(|o| o.raw().len() + 1).sum::<usize>();
                let mut b = serde_json::to_string(&l).expect("JSON serialization");
                b.reserve(n + 12);
                b.pop();
                b += ",\"items\":[";
                for (i, o) in items.iter().enumerate() {
                    if i > 0 {
                        b.push(',');
                    }
                    b += o.raw();
                }
                b += "]}";
                return Ok(respond(StatusCode::OK, "application/json", b));
            };
            return Ok(json_response(StatusCode::OK, &l, cbor));
        }
    }
    let name = name.unwrap_or_default();
    if verb == "get" {
        let key = obj::scoped_data_key(group, plural, &res.tenant, ns, name);
        let row = Bytes::from(api.store.get_row(key).await?.unwrap_or_default());
        let o = may_get(&ctx, group, plural, ns, name, &row)?.ok_or_else(|| {
            ApiError::not_found(&res.plural, name)
                .with(json!({"name": name, "group": res.group, "kind": res.plural}))
        })?;
        return Ok(match view {
            View::Table(table) => format.table(table.one(o.get())),
            View::Metadata => json_response(StatusCode::OK, &partial(o.get()), cbor),
            View::Object if format == Format::CoreNamespace => {
                json_response(StatusCode::OK, &namespace(o.into_value()), false)
            }
            View::Object if cbor => json_response(StatusCode::OK, o.get(), true),
            View::Object => {
                let body = match o.raw {
                    Cow::Borrowed(s) => row.slice_ref(s.as_bytes()),
                    Cow::Owned(s) => s.into(),
                };
                respond(StatusCode::OK, "application/json", body)
            }
        });
    }
    may(&ctx, verb, &res, ns)?;
    if matches!(verb, "create" | "update" | "patch") {
        ctx.strict_fields = match r.q.get("fieldValidation").map(String::as_str) {
            Some("Strict") => true,
            None | Some("" | "Ignore" | "Warn") => false,
            Some(_) => {
                let msg = "fieldValidation must be Ignore, Warn or Strict";
                return Err(ApiError::bad_request(msg));
            }
        };
    }
    let body = r.read(api).await?;
    let ctype = header(&r.headers, CONTENT_TYPE);
    let decode = || decode_body(ctype, &body);
    let op = match verb {
        "create" => create(api, &ctx, &res, ns, decode()?)?,
        "update" => update(&res, res.key(ns, name), decode()?)?,
        "patch" => {
            // PATCH requires a patch media type; plain JSON is not one.
            let json = ctype.contains("json-patch");
            let merge = (ctype.contains("merge-patch") && !ctype.contains("strategic"))
                || (ctype.contains("cbor") && !ctype.contains("apply-patch"));
            if !json && !merge {
                return Err(ApiError::unsupported_media_type(format!(
                    "unsupported patch type \"{ctype}\"; use application/json-patch+json or application/merge-patch+json"
                )));
            }
            let (key, patch) = (res.key(ns, name), decode()?);
            match json {
                true => Op::PatchJson { key, patch },
                false => Op::PatchMerge { key, patch },
            }
        }
        _ => {
            let opts = match body.is_empty() {
                true => Value::Null,
                false => decode()?,
            };
            delete(res.key(ns, name), &opts)
        }
    };
    let status = match verb {
        "create" => StatusCode::CREATED,
        _ => StatusCode::OK,
    };
    let out = api.apply(op, &ctx, dry).await?;
    if res.group == obj::BUILTIN_GROUP && !dry {
        api.synced_reply(out.record.rev).await;
    }
    if verb == "delete" && out.record.is_tombstone() {
        let details = json!({"name": name, "group": res.group, "kind": res.plural});
        let v = json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Success", "details": details});
        return Ok(json_response(status, &v, cbor));
    }
    if dry && verb == "create" {
        let mut o = out.into_object();
        o["metadata"].as_object_mut().unwrap().remove("resourceVersion");
        return Ok(json_response(status, &o, cbor));
    }
    match out.record.data {
        // The stored text is the evaluated object: send it instead of re-serializing the Value.
        Data::Full(o) if !cbor && !dry && out.object.is_none() => {
            Ok(respond(status, "application/json", o.into_string()))
        }
        _ => Ok(json_response(status, out.object(), cbor)),
    }
}

async fn workload_token(
    api: &Api,
    r: &mut Req,
    ns: &str,
    plural: &str,
    name: &str,
    cbor: bool,
) -> Resp {
    let issuer =
        api.server.issuer.as_ref().ok_or_else(|| ApiError::not_found("subresource", "token"))?;
    if bad_segment(ns) || bad_segment(name) || r.q.contains_key("dryRun") {
        return Err(ApiError::bad_request("invalid token request"));
    }
    let res = api.resolve("compute.tenon.io", "v1alpha1", plural)?;
    if !res.namespaced {
        return Err(ApiError::not_found("resource", plural));
    }
    let resource = format!("{plural}/token");
    let ctx = api.ctx(std::mem::take(&mut r.ident), &res, "v1alpha1");
    // Tenant-local grants cannot mint credentials on behalf of a host.
    if (!res.tenant.is_empty() && (!api.delegated || !res.access.managed()))
        || !ctx.rbac.may(&ctx.ident, "create", &res.group, &resource, ns)
    {
        return Err(ApiError::forbidden("cannot issue workload tokens"));
    }
    let body = r.read(api).await?;
    let request = decode_body(header(&r.headers, CONTENT_TYPE), &body)?;
    let audience = request["audience"]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 512)
        .ok_or_else(|| ApiError::bad_request("expected audience"))?;
    let record = api.store.get(&res.key(ns, name).data()).await?;
    let o = record
        .as_ref()
        .filter(|r| res.accepts(r))
        .and_then(obj::Record::raw)
        .ok_or_else(|| ApiError::not_found(plural, name))?
        .get();
    // Both sides are the same stored object: issuance changes no protected labels.
    ctx.authorize(&crate::authz::Request {
        verb: "create",
        api_group: &res.group,
        resource: &resource,
        namespace: ns,
        name: Some(name),
        selector_eq: &[],
        old: Some(o),
        new: Some(o),
    })?;
    let m = &o["metadata"];
    let uid = m["uid"].as_str().unwrap_or_default();
    let node = m["labels"]["compute.tenon.io/node"].as_str().unwrap_or_default();
    if node.is_empty()
        || uid.is_empty()
        || request["uid"] != uid
        || !m["deletionTimestamp"].is_null()
        || o["spec"]["running"] != true
    {
        return Err(ApiError::conflict("workload is no longer assigned and running"));
    }
    let vm = crate::issuer::Workload { tenant: &res.tenant, uid, namespace: ns, name, node };
    let credential = if matches!(audience, "mortise-runtime" | "mortise-script") {
        let assignment = mortise::assignment(api, &vm).await?;
        issuer.issue(vm, audience, Some(assignment))?
    } else {
        issuer.sign(vm, audience)?
    };
    let mut response = json_response(StatusCode::OK, &credential, cbor);
    response.headers_mut().insert("cache-control", HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Coarse authorization of a write, before its body is read: deny if no rule could allow `verb`.
fn may(ctx: &Ctx, verb: &str, res: &Resource, ns: &str) -> Result<(), ApiError> {
    ctx.check_access(verb, None)?;
    let allowed = if ctx.ident.runtime() {
        res.access.managed()
            && res.group == "coordination.tenon.io"
            && res.plural == "keepalives"
            && matches!(verb, "create" | "patch" | "delete")
    } else {
        ctx.rbac.may(&ctx.ident, verb, &res.group, &res.plural, ns)
    };
    if allowed {
        return Ok(());
    }
    let (user, p, g) = (&ctx.ident.user, &res.plural, &res.group);
    let msg = format!("user \"{user}\" cannot {verb} resource \"{p}\" in API group \"{g}\"");
    Err(ApiError::forbidden(msg))
}

/// A named read shares its JSON with the row. Parse at most once for label checks,
/// partial metadata, CBOR or a transaction result.
struct ReadObject<'a> {
    rev: u64,
    raw: Cow<'a, str>,
    parsed: std::sync::OnceLock<Value>,
}

impl ReadObject<'_> {
    fn get(&self) -> &Value {
        self.parsed.get_or_init(|| serde_json::from_str(&self.raw).unwrap_or_default())
    }

    fn into_value(self) -> Value {
        self.parsed
            .into_inner()
            .unwrap_or_else(|| serde_json::from_str(&self.raw).unwrap_or_default())
    }
}

/// Authorize a named read, parsing the object only if a label rule might grant it.
/// A missing or inaccessible object cannot satisfy such a rule.
fn may_get<'a>(
    ctx: &Ctx,
    group: &str,
    plural: &str,
    ns: &str,
    name: &str,
    row: &'a [u8],
) -> Result<Option<ReadObject<'a>>, ApiError> {
    let o = obj::decode_get(row, ctx.access, ctx.ident.runtime()).map(|(rev, raw)| ReadObject {
        rev,
        raw,
        parsed: Default::default(),
    });
    let check = |obj| {
        ctx.authorize(&crate::authz::Request {
            verb: "get",
            api_group: group,
            resource: plural,
            namespace: ns,
            name: Some(name),
            selector_eq: &[],
            old: obj,
            new: obj,
        })
    };
    if ctx.ident.runtime() || check(None).is_err() {
        check(o.as_ref().map(ReadObject::get))?;
    }
    Ok(o)
}

/// Admission is an API-layer read: authorize first when it would fail, so a
/// missing/terminating namespace reveals nothing to an unauthorized client.
fn create(api: &Api, ctx: &Ctx, res: &Resource, ns: &str, object: Value) -> Result<Op, ApiError> {
    ctx.check_access("create", Some(&object))?;
    check_type(&object, res)?;
    let key = res.key(ns, &obj::resolve_name(&object)?);
    // Reserve protected platform names even between deleting and reinstalling a tenant TRD.
    if !key.tenant.is_empty()
        && key.group == obj::BUILTIN_GROUP
        && key.plural == "tenonresourcedefinitions"
    {
        if ctx.delegated {
            // All served versions share the same policy.
            api.check_policy(&obj::resources_from_trd(&object)?[0])?;
        } else if api
            .platform()
            .root
            .read()
            .unwrap()
            .resources
            .iter()
            .any(|r| r.access.restricted() && key.name == format!("{}.{}", r.plural, r.group))
        {
            return Err(ApiError::forbidden("definition name reserved by the platform"));
        }
    }
    if let Err(e) = api.check_namespace(&key) {
        ctx.check("create", &key, None, Some(&object))?;
        return Err(e);
    }
    // Pin both server defaults in the forwarded operation, before any replan or retry.
    if key.group == obj::BUILTIN_GROUP
        && key.plural == "tenontenants"
        && object["spec"].get("cell").is_none()
    {
        let uid = obj::random_uid();
        let cell = api.server.place(&uid);
        return Ok(Op::Register { key, object, uid, cell });
    }
    Ok(Op::Create { key, object })
}

fn update(res: &Resource, key: Key, object: Value) -> Result<Op, ApiError> {
    check_type(&object, res)?;
    check_address(&object, &key.ns, &key.name)?;
    let rv = object["metadata"]["resourceVersion"].as_str();
    let rv = rv.filter(|s| !s.is_empty()).ok_or_else(|| {
        ApiError::invalid_cause(
            "metadata.resourceVersion",
            "FieldValueInvalid",
            "metadata.resourceVersion: Invalid value: 0x0: must be specified for an update",
        )
    })?;
    Ok(Op::Update { key, rv: Some(rv.into()), object })
}

/// Delete only the versions selected by the list. Finish a batch even on conflict,
/// but start no further deletes after a non-404 error.
async fn delete_collection(
    api: &Api,
    res: &Resource,
    ctx: &Ctx,
    items: Vec<obj::Obj>,
    dry: bool,
) -> Result<Value, ApiError> {
    let (mut out, mut last_rev, mut errors) = (Vec::new(), 0, Vec::new());
    for chunk in items.chunks(DELETE_CONCURRENCY) {
        let futs = chunk.iter().enumerate().map(|(i, o)| {
            let md = |f| o.get()["metadata"][f].as_str().unwrap_or("");
            let op = Op::Delete {
                key: res.key(md("namespace"), md("name")),
                uid: Some(md("uid").into()),
                rv: Some(md("resourceVersion").into()),
            };
            Box::pin(async move { Ok((i, api.apply(op, ctx, dry).await)) }) as Join<'_, _>
        });
        // Each delete reports its error in its result, so the join itself cannot fail.
        let mut rs: Vec<(usize, Result<obj::Outcome, ApiError>)> =
            join_all(futs.collect()).await.unwrap_or_default();
        rs.sort_by_key(|r| r.0);
        for (_, r) in rs {
            match r {
                Ok(o) => {
                    last_rev = last_rev.max(o.record.rev);
                    out.push(o.into_object());
                }
                Err(e) if e.code == 404 => {}
                Err(e) => errors.push(e),
            }
        }
        if !errors.is_empty() {
            break;
        }
    }
    // RBAC/TRD changes take effect even if a later delete failed.
    if res.group == obj::BUILTIN_GROUP && !dry {
        api.synced_reply(last_rev).await;
    }
    delete_collection_result(out, errors, dry)
}

fn delete_collection_result(
    out: Vec<Value>,
    errors: Vec<ApiError>,
    dry: bool,
) -> Result<Value, ApiError> {
    // A 429/503 carries Retry-After. Never let one hide a conflict or an unknown
    // outcome in the same batch, or invite replay after any successful write.
    let rejected = |e: &ApiError| matches!(e.code, 429 | 503);
    let Some(mut e) = errors.into_iter().min_by_key(rejected) else {
        return Ok(Value::Array(out));
    };
    if !dry && !out.is_empty() {
        if rejected(&e) {
            e = ApiError::new(
                504,
                "Timeout",
                format!("collection delete interrupted ({})", e.reason),
            );
        }
        e.message.push_str("; some deletes succeeded; relist before retrying");
    }
    Err(e)
}

/// A delete with the preconditions of `opts` (`DeleteOptions`, or a transaction item).
fn delete(key: Key, opts: &Value) -> Op {
    let pre = |f: &str| opts["preconditions"][f].as_str().map(Into::into);
    Op::Delete { key, uid: pre("uid"), rv: pre("resourceVersion") }
}

/// Most items of one transaction.
const MAX_TXN: usize = 1000;
// Point reads return full objects. Charge one small batch before fetching the next,
// even if a transaction or secondary index refers to thousands of large values.
const READ_BATCH: usize = 4;
const SCAN_ROWS: usize = 16_384;

// Coalesce index members by leader, keeping at most 4 MiB of small rows in
// flight per batch. On overflow use ordinary, short batches for the rest of
// the page. Never consume a partial result or treat a large object as absent.
const INDEX_BATCH: usize = 128;

async fn index_batch<'a>(
    api: &Api,
    members: impl Iterator<Item = &'a Vec<u8>>,
    batch: &mut usize,
) -> Result<(Vec<Vec<u8>>, Vec<Option<obj::Record>>), ApiError> {
    let mut keys: Vec<_> = members
        .take(*batch)
        .map(|k| obj::member_data(k))
        .collect::<Option<_>>()
        .ok_or_else(|| ApiError::internal("invalid index member"))?;
    let rows = if keys.len() <= READ_BATCH {
        api.store.read_batch(&mut keys, false).await
    } else {
        api.store.small_rows(&mut keys).await
    };
    let rows = match rows {
        Err(e) if e.code == 413 && keys.len() > READ_BATCH => {
            *batch = READ_BATCH;
            keys.truncate(*batch);
            api.store.read_batch(&mut keys, false).await?
        }
        r => r?,
    };
    let recs = rows.into_iter().map(|v| v.and_then(|v| obj::decode_record(&v))).collect();
    Ok((keys, recs))
}

/// One item reservation shared by the handler and any detached transaction work.
#[derive(Clone)]
pub(crate) struct TxnWork {
    _items: Arc<fair::Charge>,
}

/// `POST /apis/tenon.io/v1/transactions`, `{"reads": [...], "writes": [...]}`. Reads only: the
/// objects (and index values' members), in one request. With writes: every read is a condition
/// (its `resourceVersion` unchanged; none or "0": absent, or no members) and the writes apply
/// all or none. Each item is authorized as its single-object request (reads need `get`, index
/// reads `list`); errors name the item. It takes a read's inflight slot, a write's once it has
/// writes.
async fn transaction(api: &Api, r: &mut Req, cbor: bool) -> Resp {
    if r.method != Method::POST {
        return Err(ApiError::new(405, "MethodNotAllowed", "method not allowed"));
    }
    if r.q.contains_key("dryRun") {
        return Err(ApiError::bad_request("transactions have no dry run"));
    }
    // Per-item authorization needs the body; at least refuse a caller with no permissions at
    // all before buffering it.
    let authority = if api.delegated { &api.platform().root } else { api.cache() };
    if !authority.read().unwrap().rbac.has_any_rule(&r.ident) {
        let user = &r.ident.user;
        return Err(ApiError::forbidden(format!(
            "user \"{user}\" cannot use transactions: no permissions"
        )));
    }
    let permit = api.permit(r.ident.master(), false).await?;
    let body = r.read(api).await?;
    let mut v = decode_body(header(&r.headers, CONTENT_TYPE), &body)?;
    let mut items = |f: &str| match v.get_mut(f).map(Value::take) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => Ok(a),
        _ => Err(ApiError::bad_request(format!("{f} must be a list"))),
    };
    let (reads, writes) = (items("reads")?, items("writes")?);
    let n = reads.len() + writes.len();
    if n > MAX_TXN {
        let msg = format!("a transaction has at most {MAX_TXN} items");
        return Err(ApiError::new(413, "RequestEntityTooLarge", msg));
    }
    let mut work = api.server.budgets.items.charge(&api.uid);
    work.add(n)?;
    let _permit = match writes.is_empty() {
        true => permit,
        false => {
            drop(permit);
            api.permit(r.ident.master(), true).await?
        }
    };
    let at = |f: &'static str, i: usize| {
        move |e: ApiError| ApiError { message: format!("{f}[{i}]: {}", e.message), ..e }
    };
    let ident = std::mem::take(&mut r.ident);
    let mut conds = Vec::with_capacity(reads.len());
    let mut ops = Vec::with_capacity(writes.len());
    for (i, x) in reads.iter().enumerate() {
        conds.push(read_item(api, &ident, x).map_err(at("reads", i))?);
    }
    for (i, x) in writes.into_iter().enumerate() {
        ops.push(write_item(api, &ident, x).map_err(at("writes", i))?);
    }
    // Objects are read for a reads-only request, or for the reads a rule grants by label.
    let read: Vec<(usize, &Key, &Ctx)> = (conds.iter().enumerate())
        .filter_map(|(i, c)| match c {
            ReadItem::Key(k, _, ctx) => Some((i, k, ctx.as_ref())),
            ReadItem::Index(..) => None,
        })
        .filter(|(_, k, ctx)| ops.is_empty() || ctx.check("get", k, None, None).is_err())
        .collect();
    // A reads-only reply accumulates all its items: charge them to the shared list budget.
    let mut charge = MemCharge::default();
    let mut out = vec![Value::Null; conds.len()];
    for batch in read.chunks(READ_BATCH) {
        let rows = api.store.get_rows(batch.iter().map(|x| x.1.data()).collect()).await?;
        for (&(i, k, ctx), row) in batch.iter().zip(rows) {
            let row = row.as_deref().unwrap_or_default();
            let o =
                may_get(ctx, &k.group, &k.plural, &k.ns, &k.name, row).map_err(at("reads", i))?;
            if !ops.is_empty() {
                continue;
            }
            out[i] = match o {
                Some(o) => {
                    charge.add(api, o.raw.len()).map_err(at("reads", i))?;
                    // Embedding the object in json! would rebuild its entire Value tree.
                    let mut item = json!({"resourceVersion": o.rev.to_string()});
                    item["object"] = o.into_value();
                    item
                }
                None => json!({"resourceVersion": "0"}),
            };
        }
    }
    let mut doc = json!({"kind": "TransactionResult", "apiVersion": "tenon.io/v1"});
    if ops.is_empty() {
        // Overlap index round trips in small batches. The shared charge's guard is
        // never held across an await.
        let charge = std::sync::Mutex::new(charge);
        let mut lists = (conds.iter().enumerate()).filter_map(|(i, c)| match c {
            ReadItem::Index(vk, prefix, ix, vals, access, rv) => {
                let r = index_read(api, (vk, prefix, ix, vals, *rv), *access, &reads[i], &charge);
                Some(Box::pin(async move { Ok((i, r.await.map_err(at("reads", i))?)) }) as Join<_>)
            }
            ReadItem::Key(..) => None,
        });
        loop {
            let batch: Vec<_> = lists.by_ref().take(READ_BATCH).collect();
            if batch.is_empty() {
                break;
            }
            for (i, r) in join_all(batch).await? {
                out[i] = r;
            }
        }
        doc["reads"] = Value::Array(out);
        let out = json_response(StatusCode::OK, &doc, cbor);
        let mut charge = charge.into_inner().unwrap();
        charge.cover(api, &out)?;
        return Ok(hold_charge(out, charge));
    }
    let builtin = (ops.iter()).any(|(op, _)| op.key().group == obj::BUILTIN_GROUP);
    let conds = (conds.into_iter())
        .map(|c| match c {
            ReadItem::Key(k, rv, _) => (k.data(), rv),
            ReadItem::Index(vk, .., rv) => (vk, rv),
        })
        .collect();
    let work = TxnWork { _items: Arc::new(work) };
    let outs = api.store.txn_held(conds, ops, Some(&work)).await?;
    let rev = outs.iter().map(|o| o.record.rev).max().unwrap_or(0);
    // RBAC/TRD changes take effect before the reply, as for single writes.
    if builtin {
        api.synced_reply(rev).await;
    }
    // Move the stored Value into the reply, as for reads. json! around the
    // object would serialize it into a second tree before encoding the body.
    let outs = outs.into_iter().map(|o| {
        let mut item = json!({});
        item["object"] = o.into_object();
        item
    });
    doc["writes"] = outs.collect();
    Ok(json_response(StatusCode::OK, &doc, cbor))
}

/// A transaction item's resource, API version and namespace, checked as a request path's
/// (`all`: a namespaced type's may be none, all namespaces).
fn item_res<'a>(
    api: &Api,
    x: &'a Value,
    all: bool,
) -> Result<(Arc<Resource>, &'a str, &'a str), ApiError> {
    if ["tenant", "tenantUID", "cell", "scope"].iter().any(|f| x.get(*f).is_some()) {
        return Err(ApiError::bad_request("transaction items cannot override scope"));
    }
    let s = |f: &str| x[f].as_str().unwrap_or("");
    let (g, v) = (s("apiVersion").split_once('/'))
        .ok_or_else(|| ApiError::bad_request("apiVersion must be group/version"))?;
    let (p, ns) = (s("resource"), s("namespace"));
    let res = api.resolve(g, v, p)?;
    if bad_segment(ns) {
        return Err(ApiError::bad_request(format!("invalid namespace {ns:?}")));
    }
    if res.namespaced && ns.is_empty() && !all {
        let msg = format!("namespace is required for {}", res.plural);
        return Err(ApiError::bad_request(msg));
    }
    if !res.namespaced && !ns.is_empty() {
        return Err(ApiError::not_found("resource", p));
    }
    Ok((res, v, ns))
}

/// The item's name (required unless `or` is given).
fn item_name<'a>(x: &'a Value, or: Option<&'a str>) -> Result<&'a str, ApiError> {
    let n = x["name"].as_str().or(or).unwrap_or("");
    match n.is_empty() || bad_segment(n) {
        true => Err(ApiError::bad_request(format!("invalid name {n:?}"))),
        false => Ok(n),
    }
}

/// A transaction's read item: a key's (key, resourceVersion, context), or an index value's
/// (value row key, member rows prefix, index, values, access, resourceVersion).
enum ReadItem {
    Key(Key, u64, Box<Ctx>),
    Index(Vec<u8>, Vec<u8>, obj::Index, Vec<String>, TenantAccess, u64),
}

/// A read item: a key (`name`), or the members of an `index` value (`values`, scalars), whose
/// reader needs `list` on the type in the item's namespace (none: all of them).
fn read_item(api: &Api, ident: &Identity, x: &Value) -> Result<ReadItem, ApiError> {
    // Only an explicitly delegated platform principal may couple placement to
    // shared inventory. Authorization is still checked on each inventory read.
    let platform;
    let api = if x["platform"] == true {
        if api.cell != 0 {
            return Err(ApiError::bad_request("transactions cannot cross cells"));
        }
        if !api.delegated {
            return Err(ApiError::forbidden("platform read requires delegated scope"));
        }
        platform = Api { seen: api.seen, ..Api::at(api.server.clone(), 0) };
        &platform
    } else {
        api
    };
    let rv = match &x["resourceVersion"] {
        Value::Null => Some(0),
        rv => rv.as_str().and_then(|s| s.parse().ok()),
    };
    let rv = rv.ok_or_else(|| ApiError::bad_request("invalid resourceVersion"))?;
    let Some(name) = x.get("index") else {
        let (res, v, ns) = item_res(api, x, false)?;
        let key = res.key(ns, item_name(x, None)?);
        return Ok(ReadItem::Key(key, rv, Box::new(api.ctx(ident.clone(), &res, v))));
    };
    let (res, v, ns) = item_res(api, x, true)?;
    let name = name.as_str().unwrap_or_default();
    let ix = res.indexes.iter().find(|i| i.name == name);
    let ix = ix.ok_or_else(|| ApiError::bad_request(format!("no index {name:?}")))?;
    let vals = x["values"].as_array().into_iter().flatten();
    let vals = vals.map(obj::index_text).collect::<Option<Vec<_>>>();
    let vals = vals.filter(|v| v.len() == ix.fields.len()).ok_or_else(|| {
        let n = ix.fields.len();
        ApiError::bad_request(format!("values must be {n} strings, numbers or bools"))
    })?;
    let vk = ix.key(&res.group, &res.tenant, res.access, &vals)?;
    let ctx = api.ctx(ident.clone(), &res, v);
    ctx.authorize(&crate::authz::Request {
        verb: "list",
        api_group: &res.group,
        resource: &res.plural,
        namespace: ns,
        name: None,
        selector_eq: &[],
        old: None,
        new: None,
    })?;
    let prefix = obj::member_prefix(&vk, &res.plural, ns);
    Ok(ReadItem::Index(vk, prefix, ix.clone(), vals, ctx.access, rv))
}

/// An index read of a reads-only transaction: the value's version (its value row's rev, "0":
/// no members) and its members of the item's type (and namespace) that still have the value,
/// `limit` at a time (`continue`: the last member row's key). A later page (with the first's
/// `resourceVersion`) fails 409 if the value changed since.
async fn index_read(
    api: &Api,
    (vk, prefix, ix, vals, rv): (&[u8], &[u8], &obj::Index, &[String], u64),
    access: TenantAccess,
    x: &Value,
    charge: &std::sync::Mutex<MemCharge>,
) -> Result<Value, ApiError> {
    let cont = match &x["continue"] {
        Value::Null => None,
        t => Some(
            (t.as_str().and_then(unhex).and_then(|t| resume(&t, &prefix[4..])))
                .ok_or_else(|| ApiError::bad_request("invalid continue token"))?,
        ),
    };
    // A value and all its members share a leader. Start the first scan at
    // the value row so its version and the first members share a read index.
    // Any scan starting past the value needs a version check *after* the
    // last scan: checking before can miss a concurrent insertion.
    let mut version = rv;
    let mut recheck = false;
    let mut from = if let Some(t) = cont { [&[0; 4][..], &t, &[0]].concat() } else { vk.to_vec() };
    let limit = x["limit"].as_u64().filter(|n| *n > 0);
    let limit = limit.map_or(SCAN_ROWS, |n| (n as usize).min(SCAN_ROWS));
    let (to, mut keys) = (obj::prefix_end(prefix), vec![]);
    // One more than the limit shows there is a next page.
    while keys.len() <= limit {
        let (g, e) = api.store.owner(vk).await?;
        let first = from == vk;
        let n = (limit - keys.len() + 1 + usize::from(first)).min(1024);
        let rows = match api.store.page_of(g, e, &from, &to, n).await {
            Err(x) if x.code == 1 => continue,
            r => r?,
        };
        let more = crate::node::core::more(&rows, n);
        if first {
            version = rows.first().filter(|(k, _)| k == vk).map_or(0, |(_, v)| obj::value_of(v).0);
        } else {
            recheck = true;
        }
        if let Some((k, _)) = rows.last() {
            // Other types and namespaces can sort between the header and
            // this prefix. Skip directly to our range on the next page.
            from = if k.as_slice() < prefix { prefix.to_vec() } else { [&k[..], &[0]].concat() };
        }
        let bytes = rows.iter().map(|r| r.0.len()).sum::<usize>();
        keys.extend(rows.into_iter().map(|r| r.0).filter(|k| k.starts_with(prefix)));
        charge.lock().unwrap().add(api, bytes)?;
        if !more {
            break;
        }
    }
    if recheck {
        let row = api.store.get_rows(vec![vk.to_vec()]).await?.pop().flatten();
        if !row.map_or(version == 0, |v| obj::value_of(&v).0 <= version) {
            return Err(ApiError::conflict("the index value's members changed"));
        }
    }
    let more = keys.len() > limit;
    keys.truncate(limit);
    let mut items = Vec::new();
    let mut batch = INDEX_BATCH;
    let mut rest = &keys[..];
    while !rest.is_empty() {
        let (_, recs) = index_batch(api, rest.iter(), &mut batch).await?;
        rest = &rest[recs.len()..];
        for rec in recs.into_iter().flatten() {
            if !rec.access.same_limits(access) {
                continue;
            }
            let Data::Full(raw) = rec.data else { continue };
            if obj::index_values(ix, raw.get()).ok().flatten().as_deref() == Some(vals) {
                charge.lock().unwrap().add(api, raw.raw().len())?;
                items.push(raw.into_value());
            }
        }
    }
    let mut r = json!({"resourceVersion": version.to_string()});
    r["items"] = Value::Array(items);
    if let Some(k) = keys.last().filter(|_| more) {
        r["continue"] = json!(hex(&cursor_key(&k[4..], &prefix[4..])));
    }
    Ok(r)
}

/// A write item as its single-object request: `create` (`object`), `update` (`object` with
/// `metadata.resourceVersion`), `patch` (JSON merge `patch`) or `delete` (`preconditions`).
fn write_item(api: &Api, ident: &Identity, mut x: Value) -> Result<(Op, Ctx), ApiError> {
    if x.get("platform").is_some() {
        return Err(ApiError::forbidden("platform inventory is read-only"));
    }
    let object = x.get_mut("object").map(Value::take).unwrap_or_default();
    let (res, v, ns) = item_res(api, &x, false)?;
    let verb = x["verb"].as_str().unwrap_or("");
    if !matches!(verb, "create" | "update" | "patch" | "delete") {
        return Err(ApiError::bad_request(format!("unsupported verb {verb:?}")));
    }
    let ctx = api.ctx(ident.clone(), &res, v);
    may(&ctx, verb, &res, ns)?;
    let op = match verb {
        "create" => create(api, &ctx, &res, ns, object)?,
        "update" => {
            let name = item_name(&x, object["metadata"]["name"].as_str())?;
            let key = res.key(ns, name);
            update(&res, key, object)?
        }
        "patch" => {
            Op::PatchMerge { key: res.key(ns, item_name(&x, None)?), patch: x["patch"].take() }
        }
        _ => delete(res.key(ns, item_name(&x, None)?), &x),
    };
    Ok((op, ctx))
}

/// kube's path segment validation: a segment cannot be "." or ".." or contain '/' or '%'.
fn bad_segment(s: &str) -> bool {
    matches!(s, "." | "..") || s.contains(['/', '%'])
}

async fn list(
    api: &Api,
    res: &Resource,
    filter: &Filter,
    q: &HashMap<String, String>,
    charge: &mut MemCharge,
) -> Result<(Value, Vec<obj::Obj>), ApiError> {
    let typ = res.type_();
    let ns = filter.namespace();
    // A declared index whose every field an equality term (or the namespace) covers: the member
    // rows of its value (in key order, like data rows), whose objects are read and filtered.
    let covering = res.indexes.iter().find_map(|ix| {
        let vals = ix.fields.iter().map(|f| filter.eq(f).map(Into::into));
        ix.key(&res.group, &res.tenant, res.access, &vals.collect::<Option<Vec<_>>>()?).ok()
    });
    // Else data rows: records, in key order.
    let prefix = match &covering {
        Some(vk) => obj::member_prefix(vk, &res.plural, ns),
        None if api.aggregate => obj::type_data_prefix(&typ),
        None => filter.data_prefix(&typ),
    };
    let end = obj::prefix_end(&prefix);
    let bad_token = || ApiError::bad_request("invalid continue token");
    // Keep the first page's watch lower bound. A write racing an early page must be
    // replayed even when the stream has advanced by the time we read the last page.
    api.store.ready().await?;
    let floor = if api.aggregate { api.fleet_floor(&api.registry()).1 } else { 0 };
    let mut rv = api.store.latest();
    let e = api.store.topo().await?.1.to_be_bytes();
    let scope = serde_json::to_vec(&(
        api.cell,
        &typ,
        &res.version,
        ns,
        q.get("labelSelector"),
        q.get("fieldSelector"),
    ))
    .unwrap();
    let scope = ring::digest::digest(&ring::digest::SHA256, &scope);
    // Epoch, group, scope digest, lower bound, prefix-bound key suffix.
    let cursor = match q.get("continue").map(|t| unhex(t).filter(|t| t.len() >= 84)) {
        Some(None) => return Err(bad_token()),
        Some(Some(t)) if t[..8] != e => {
            return Err(ApiError::expired("continue token predates a repartition"));
        }
        Some(Some(t)) if &t[12..44] == scope.as_ref() => {
            rv = u64::from_be_bytes(t[44..52].try_into().unwrap());
            if rv < api.store.horizon().max(floor) {
                return Err(ApiError::expired(
                    "continue token predates compaction or membership change",
                ));
            }
            let key = resume(&t[52..], &prefix[4..]).ok_or_else(bad_token)?;
            [&t[8..12], &key, &[0]].concat()
        }
        Some(_) => return Err(bad_token()),
        None => prefix.clone(),
    };
    if cursor.len() < 4 || !cursor[4..].starts_with(&prefix[4..]) || cursor[4..] >= end[4..] {
        return Err(bad_token());
    }
    let limit = q.get("limit").and_then(|s| s.parse().ok());
    let limit = limit.filter(|n| *n > 0).unwrap_or(usize::MAX);
    let mut out = json!({
        "apiVersion": res.gv(),
        "kind": if api.aggregate { "ScopedList" } else { &res.list_kind },
        "metadata": {"resourceVersion": rv.to_string()},
    });
    // One name in one namespace (or cluster-scoped): a point read.
    if let Some(name) = &filter.name
        && !api.aggregate
        && (!ns.is_empty() || !res.namespaced)
        && !q.contains_key("continue")
    {
        let rec = api.store.get(&obj::data_key(&typ, ns, name)).await?;
        let rec = rec.filter(|r| res.accepts(r) && filter.matches_record(ns, name, r));
        let item = rec.and_then(|r| r.raw().cloned());
        if let Some(o) = &item {
            charge.add(api, o.raw().len())?;
        }
        return Ok((out, item.into_iter().collect()));
    }
    let page = limit.saturating_add(1).clamp(32, 1024);
    let mut topo = api.store.topo().await?;
    let epoch = topo.1;
    if let Some(vk) = &covering {
        // All of a value's rows are in its group.
        let (g, e) = api.store.owner(vk).await?;
        topo = (Arc::from([g]), e);
    }
    if epoch.to_be_bytes() != e || topo.1 != epoch {
        return relist(api, res, filter, q, charge).await;
    }
    let mut pages = (api.store).pages(&cursor, &prefix, &end, page, topo);
    let (mut items, mut last, mut taken) = (Vec::new(), Vec::new(), 0usize);
    let mut scanned = 0usize;
    let mut bytes = 0usize;
    let mut batch = INDEX_BATCH;
    'scan: loop {
        // Rows still wanted: the items still wanted (one more shows there is a next page),
        // scaled by the share of the rows taken so far that matched.
        let want = (limit.saturating_add(1) - items.len()).saturating_mul(taken + 1);
        let r = pages.next((want / (items.len() + 1)).min(SCAN_ROWS + 1 - scanned)).await;
        if api.store.topo().await?.1 != epoch {
            // Release the abandoned page and objects before resetting their charge.
            drop((pages, r, items));
            return relist(api, res, filter, q, charge).await;
        }
        let Some((g, rows, _)) = r? else {
            break;
        };
        taken += rows.len();
        let g4 = g.to_be_bytes();
        let mut rest = &rows[..];
        while !rest.is_empty() {
            let (keys, records) = if covering.is_some() {
                // Scans return at least a small page; don't fetch a whole page
                // of objects just to satisfy a small limit.
                let need = (limit.saturating_add(1) - items.len()).max(READ_BATCH);
                let members = rest.iter().take(need).map(|(k, _)| k);
                index_batch(api, members, &mut batch).await?
            } else {
                (vec![], vec![])
            };
            let n = if covering.is_some() { keys.len() } else { rest.len() };
            let mut recs = records.into_iter();
            let (chunk, tail) = rest.split_at(n);
            rest = tail;
            for (i, (k, v)) in chunk.iter().enumerate() {
                // Sparse selectors must also yield. A continuation may follow an empty page.
                if scanned >= SCAN_ROWS || bytes >= 8 << 20 {
                    out["metadata"]["continue"] = json!(hex(&last));
                    break 'scan;
                }
                let rec = recs.next().unwrap_or_else(|| obj::decode_record(v));
                scanned += 1;
                bytes += rec.as_ref().and_then(obj::Record::raw).map_or(0, |o| o.raw().len());
                let (ns, name) = obj::key_scope(keys.get(i).unwrap_or(k)).unwrap_or_default();
                let rec = rec.filter(|r| res.accepts(r) && filter.matches_record(ns, name, r));
                if rec.is_some() && items.len() >= limit {
                    out["metadata"]["continue"] = json!(hex(&last));
                    break 'scan;
                }
                // Only the last requested match or a scan cutoff can become the cursor.
                if (rec.is_some() && items.len() + 1 == limit)
                    || scanned == SCAN_ROWS
                    || bytes >= 8 << 20
                {
                    last = [
                        &e[..],
                        &g4,
                        scope.as_ref(),
                        &rv.to_be_bytes(),
                        &cursor_key(&k[4..], &prefix[4..]),
                    ]
                    .concat();
                }
                let Some(rec) = rec else {
                    continue;
                };
                let raw = rec.raw().expect("matched a full record");
                if api.aggregate {
                    let Some(key) = obj::parse_data_key(k) else { continue };
                    if !api.active(&key.tenant) {
                        continue;
                    }
                    charge.add(api, raw.raw().len())?;
                    items.push(obj::Obj::new(json!({"tenantUID":key.tenant,"object":raw.get()})));
                } else {
                    charge.add(api, raw.raw().len())?;
                    items.push(raw.clone());
                }
            }
        }
    }
    Ok((out, items))
}

/// A repartition mid-request moves keys between groups: pages from both topologies could skip
/// or repeat keys, so start over (a token's cursor is void: 410).
async fn relist(
    api: &Api,
    res: &Resource,
    filter: &Filter,
    q: &HashMap<String, String>,
    charge: &mut MemCharge,
) -> Result<(Value, Vec<obj::Obj>), ApiError> {
    if q.contains_key("continue") {
        return Err(ApiError::expired("continue token predates a repartition"));
    }
    // The abandoned scan's items are gone; start its charge afresh.
    *charge = MemCharge::default();
    Box::pin(list(api, res, filter, q, charge)).await
}

const META_GV: &str = "meta.k8s.io/v1";

/// The PartialObjectMetadata of `o` (`Accept: ...;as=PartialObjectMetadata[List]`).
fn partial(o: &Value) -> Value {
    json!({"kind": "PartialObjectMetadata", "apiVersion": META_GV, "metadata": o["metadata"]})
}

fn header(headers: &HeaderMap, name: hyper::header::HeaderName) -> &str {
    (headers.get(name)).map_or("", |v| v.to_str().unwrap_or(""))
}

fn decode_body(ctype: &str, body: &[u8]) -> Result<Value, ApiError> {
    if ctype.contains("application/cbor") {
        return cbor::decode(body);
    }
    decode_json(ctype, body)
}

fn decode_json<T: serde::de::DeserializeOwned>(ctype: &str, body: &[u8]) -> Result<T, ApiError> {
    if !ctype.is_empty() && !ctype.contains("json") {
        return Err(ApiError::unsupported_media_type(format!(
            "unsupported media type {ctype:?}; use application/json"
        )));
    }
    serde_json::from_slice(body).map_err(|e| ApiError::bad_request(format!("invalid JSON: {e}")))
}

/// kube rejects an update whose body name/namespace disagree with the URL before OCC checks.
fn check_address(object: &Value, ns: &str, name: &str) -> Result<(), ApiError> {
    if object["metadata"]["name"].as_str() != Some(name) {
        return Err(ApiError::bad_request(format!(
            "the name of the object does not match the name on the URL ({name})"
        )));
    }
    if let Some(n) = object["metadata"]["namespace"].as_str()
        && !n.is_empty()
        && n != ns
    {
        return Err(ApiError::bad_request(obj::NS_MISMATCH));
    }
    Ok(())
}

/// The body must describe the resource the URL addresses, as kube's request-info check requires.
fn check_type(object: &Value, res: &Resource) -> Result<(), ApiError> {
    if let Some(av) = object["apiVersion"].as_str()
        && av != res.gv()
    {
        return Err(ApiError::bad_request(format!(
            "the API version in the data ({av}) does not match the expected API version ({})",
            res.gv()
        )));
    }
    if let Some(kind) = object["kind"].as_str()
        && kind != res.kind
    {
        return Err(ApiError::invalid_cause(
            "kind",
            "FieldValueInvalid",
            format!("kind must be {}", res.kind),
        ));
    }
    Ok(())
}

fn query_map(query: &str) -> HashMap<String, String> {
    let pairs = query.split('&').filter(|s| !s.is_empty());
    pairs
        .map(|s| {
            let (k, v) = s.split_once('=').unwrap_or((s, ""));
            (selector::percent_decode(k), selector::percent_decode(v))
        })
        .collect()
}

// Bind cursors to their scan prefix without returning internal scope IDs to clients.
fn cursor_key(key: &[u8], prefix: &[u8]) -> Vec<u8> {
    let hash = ring::digest::digest(&ring::digest::SHA256, prefix);
    [hash.as_ref(), &key[prefix.len()..]].concat()
}

fn resume(token: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    let hash = ring::digest::digest(&ring::digest::SHA256, prefix);
    Some([prefix, token.strip_prefix(hash.as_ref())?].concat())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    // k8s continue tokens are even-length hex; an odd-length token (a trailing lone nibble)
    // used to decode the last char as a byte 0x0-0x0f and slip past the length filter.
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let byte = |i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok();
    (0..s.len()).step_by(2).map(byte).collect()
}

pub fn respond(
    status: StatusCode,
    ctype: &'static str,
    body: impl Into<Bytes>,
) -> Response<RespBody> {
    let body = Full::new(body.into()).boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(ctype));
    resp
}

fn json_response(status: StatusCode, v: &impl serde::Serialize, cbor: bool) -> Response<RespBody> {
    match cbor {
        true => respond(status, "application/cbor", cbor::encode(v)),
        false => respond(status, "application/json", serde_json::to_vec(v).expect("JSON")),
    }
}

/// Name the tenant cap when it prevents the next turn, even if the shared class has room.
fn inflight(mutating: bool, capped: bool) -> ApiError {
    ApiError::too_many(match (mutating, capped) {
        (false, true) => "tenant maxReadsInFlight on this server reached",
        (true, true) => "tenant maxWritesInFlight on this server reached",
        (false, false) => {
            "this server's limit of concurrent reads (--max-requests-inflight) is reached"
        }
        (true, false) => {
            "this server's limit of concurrent writes (--max-mutating-requests-inflight) is reached"
        }
    })
}

fn draining(cbor: bool, e: &ApiError) -> Response<RespBody> {
    let mut r = error_response(cbor, e);
    r.headers_mut().insert("tenon-draining", HeaderValue::from_static("true"));
    r
}

fn error_response(cbor: bool, e: &ApiError) -> Response<RespBody> {
    let status = StatusCode::from_u16(e.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut r = json_response(status, &e.status(), cbor);
    // 503 explicitly rejects the operation before acceptance. Another route
    // may already be usable. Keep the overload cooldown and never hint on 504.
    let delay = match e.code {
        429 => "1",
        503 => "0",
        _ => return r,
    };
    r.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static(delay));
    r
}

/// APIGroup documents of the served groups (or of `only`), versions sorted, the first preferred.
fn groups(api: &Api, only: Option<&str>) -> Vec<Value> {
    let resources = api.cache().read().unwrap().resources.clone();
    let mut by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for r in resources
        .iter()
        .filter(|r| only.is_none_or(|g| g == r.group) && api.check_policy(r).is_ok())
    {
        by.entry(&r.group).or_default().insert(&r.version);
    }
    let group = |(g, vs): (&str, BTreeSet<&str>)| {
        let vs: Vec<Value> = (vs.into_iter())
            .map(|v| json!({"groupVersion": format!("{g}/{v}"), "version": v}))
            .collect();
        json!({"name": g, "versions": vs, "preferredVersion": vs.first()})
    };
    by.into_iter().map(group).collect()
}

mod admin {
    //! `/tenon/admin/nodes`: GET the cluster state; POST a membership change,
    //! `{"Add":[ID,"HOST:PORT"]}` or `{"Remove":ID}`, or a repartition (`{"Split":G}`,
    //! `{"Ranges":[[LO,G],...]}`), answered with the state that shows it. `/tenon/admin/stats`:
    //! this node's counters.

    use super::{Api, Join, Req, RespBody, join_all, json_response};
    use crate::error::ApiError;
    use crate::repl::coord::Admin;
    use hyper::{Method, Response, StatusCode};

    fn permit(api: &Api, r: &Req, verb: &str, resource: &str) -> Result<(), ApiError> {
        let req = crate::authz::Request {
            verb,
            api_group: "tenon.io",
            resource,
            namespace: "",
            name: None,
            selector_eq: &[],
            old: None,
            new: None,
        };
        let cache = api.cache().read().unwrap();
        cache.rbac.check(&r.ident, &req).map_err(|e| ApiError::forbidden(e.0))?;
        Ok(())
    }

    pub async fn nodes(api: &Api, r: &mut Req) -> Result<Response<RespBody>, ApiError> {
        let full = r.ident.master();
        if !full {
            if r.method != Method::POST || !r.q.contains_key("address") {
                return Err(ApiError::forbidden("membership changes require system:masters"));
            }
            permit(api, r, "delete", "maintenancemembers")?;
        }
        let cell =
            r.q.get("cell")
                .map_or(Some(0), |n| n.parse::<usize>().ok())
                .filter(|&n| n < api.server.cells.len())
                .ok_or_else(|| ApiError::bad_request("unknown cell"))?;
        let store = &api.server.cells[cell].store;
        let st = match r.method {
            Method::GET => store.state(),
            Method::POST => {
                let op: Admin = serde_json::from_slice(&r.read(api).await?)
                    .map_err(|e| ApiError::bad_request(e.to_string()))?;
                if !full && !matches!(op, Admin::Remove(_)) {
                    return Err(ApiError::forbidden("only node removal is authorized"));
                }
                // Validate before sending anything. Membership changes are idempotent: retry
                // the same operation after an interrupted fan-out. Repartition is local.
                let membership = matches!(op, Admin::Add(..) | Admin::Remove(_));
                let mut changes = Vec::new();
                for (i, c) in api.server.cells.iter().enumerate() {
                    if !membership && i != cell {
                        continue;
                    }
                    // A maintenance client can retire only the exact incarnation it
                    // inspected. Replaying a partial fan-out may see tombstones.
                    let cur = if let Admin::Remove(id) = &op
                        && !full
                    {
                        let (s, blocker) = c.store.maintenance().await?;
                        let target =
                            s.nodes.get(id).ok_or_else(|| ApiError::conflict("unknown member"))?;
                        if r.q.get("address") != Some(&target.addr)
                            || (!target.dead && blocker.is_some())
                            || s.nodes.iter().filter(|(n, m)| *n != id && !m.dead).count() < 3
                        {
                            return Err(ApiError::conflict("member changed or unsafe to remove"));
                        }
                        std::sync::Arc::new(s)
                    } else {
                        c.store.state().ok_or_else(|| {
                            ApiError::new(503, "ServiceUnavailable", "cluster state not ready")
                        })?
                    };
                    if let Admin::Add(id, _) = &op
                        && cur.nodes.get(id).is_some_and(|n| n.dead)
                    {
                        return Err(ApiError::conflict("node ids are never reused"));
                    }
                    if let Admin::Remove(id) = &op
                        && !cur.nodes.contains_key(id)
                    {
                        return Err(ApiError::not_found("node", &id.to_string()));
                    }
                    op.valid(&cur, c.store.coords()).map_err(|e| {
                        if !membership && cur.topo.len() > 1 {
                            ApiError::conflict(e)
                        } else {
                            ApiError::bad_request(e)
                        }
                    })?;
                    changes.push(Box::pin(c.store.admin(op.clone())) as Join<'_, _>);
                }
                join_all(changes).await?;
                if !full {
                    return Ok(json_response(StatusCode::OK, &serde_json::json!({}), false));
                }
                store.state()
            }
            _ => return Err(ApiError::new(405, "MethodNotAllowed", "GET or POST")),
        };
        let v = serde_json::to_value(st.as_deref()).expect("state serializes");
        Ok(json_response(StatusCode::OK, &v, false))
    }

    /// Operators can check recovery without seeing the replication topology.
    pub async fn maintenance(api: &Api, r: &mut Req) -> Result<Response<RespBody>, ApiError> {
        let full = r.ident.master();
        let members = r.q.get("members").is_some_and(|s| s == "true");
        if !full {
            if r.method != Method::GET {
                return Err(ApiError::forbidden("maintenance is read-only"));
            }
            permit(api, r, "get", "maintenance")?;
            if members {
                permit(api, r, "get", "maintenancemembers")?;
            }
        }
        if r.method != Method::GET {
            return Err(ApiError::new(405, "MethodNotAllowed", "GET"));
        }
        let checks = api.server.cells.iter().enumerate().map(|(i, c)| {
            Box::pin(async move { Ok((i, c.store.maintenance().await?)) })
                as Join<'_, (usize, (crate::repl::coord::ClusterState, Option<String>))>
        });
        let mut reports = join_all(checks.collect()).await?;
        reports.sort_by_key(|r| r.0);
        let blocker = reports.iter().find_map(|(i, (_, b))| {
            b.as_ref().map(|s| {
                if api.server.cells.len() == 1 { s.clone() } else { format!("cell {i}: {s}") }
            })
        });
        let mut v = serde_json::json!({"ready": blocker.is_none()});
        if members {
            // Use the same fresh reads as the readiness verdict. A node can have
            // rejoined under a new ID; never include its tombstoned incarnation.
            let cells: Vec<_> = reports
                .iter()
                .map(|(_, (st, _))| {
                    st.nodes.values().filter(|n| !n.dead).map(|n| &n.addr).collect::<Vec<_>>()
                })
                .collect();
            v["members"] = serde_json::json!(cells);
        }
        if full {
            v["blocker"] = blocker.into();
            v["state"] = serde_json::to_value(&reports[0].1.0).expect("state serializes");
        }
        Ok(json_response(StatusCode::OK, &v, false))
    }

    pub fn capacity(api: &Api, r: &Req) -> Result<Response<RespBody>, ApiError> {
        if r.method != Method::GET {
            return Err(ApiError::new(405, "MethodNotAllowed", "GET"));
        }
        if !r.ident.master() {
            permit(api, r, "get", "nodecapacity")?;
        }
        let mut report: std::collections::BTreeMap<_, _> =
            api.server.capacity().into_iter().collect();
        report.insert(
            "shared_queue",
            crate::stats::API_QUEUE_FULL.load(std::sync::atomic::Ordering::Relaxed),
        );
        Ok(json_response(StatusCode::OK, &serde_json::json!(report), false))
    }

    /// `/tenon/admin/stats` (system:masters only): GET this node's counters.
    pub fn stats(api: &Api, r: &Req) -> Result<Response<RespBody>, ApiError> {
        if !r.ident.master() {
            return Err(ApiError::forbidden("stats require system:masters"));
        }
        if r.method != Method::GET {
            return Err(ApiError::new(405, "MethodNotAllowed", "GET"));
        }
        Ok(json_response(StatusCode::OK, &api.stats(), false))
    }
}

pub mod cbor {
    //! CBOR wire encoding: JSON value <-> CBOR with the Kubernetes self-described tag.

    use crate::error::ApiError;
    use serde_json::Value;

    const TAG: [u8; 3] = [0xd9, 0xd9, 0xf7];

    pub fn encode(v: &impl serde::Serialize) -> Vec<u8> {
        let mut out = TAG.to_vec();
        ciborium::ser::into_writer(v, &mut out).expect("CBOR serialization");
        out
    }

    pub(super) fn decode_as<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, ApiError> {
        let b = b.strip_prefix(&TAG).unwrap_or(b);
        ciborium::de::from_reader(b)
            .map_err(|e| ApiError::bad_request(format!("invalid CBOR: {e}")))
    }

    pub fn decode(b: &[u8]) -> Result<Value, ApiError> {
        to_json(decode_as(b)?)
            .ok_or_else(|| ApiError::bad_request("invalid CBOR: unsupported value"))
    }

    /// client-go (KEP-4222) encodes every Go string, including map keys, as a CBOR *byte* string.
    /// JSON has only text strings, so flatten byte strings to strings and reject duplicate keys.
    fn to_json(v: ciborium::value::Value) -> Option<Value> {
        use ciborium::value::Value as C;
        Some(match v {
            C::Integer(i) => match (i64::try_from(i), u64::try_from(i)) {
                (Ok(n), _) => Value::from(n),
                (_, Ok(n)) => Value::from(n),
                _ => Value::from(i128::from(i) as f64),
            },
            C::Bytes(b) => Value::String(String::from_utf8(b).ok()?),
            C::Float(f) => Value::from(serde_json::Number::from_f64(f)?),
            C::Text(s) => Value::String(s),
            C::Bool(b) => Value::Bool(b),
            C::Null => Value::Null,
            C::Tag(_, v) => to_json(*v)?,
            C::Array(a) => Value::Array(a.into_iter().map(to_json).collect::<Option<_>>()?),
            C::Map(m) => {
                let mut out = serde_json::Map::new();
                for (k, v) in m {
                    let k = match k {
                        C::Text(s) => s,
                        C::Bytes(b) => String::from_utf8(b).ok()?,
                        _ => return None,
                    };
                    if out.insert(k, to_json(v)?).is_some() {
                        return None;
                    }
                }
                Value::Object(out)
            }
            _ => return None,
        })
    }
}

pub mod selector {
    //! Label and field selectors, matched against records and objects.

    use crate::error::ApiError;
    use crate::obj::{self, Record};
    use serde_json::Value;
    use std::collections::HashMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SelectorOp {
        Eq,
        Ne,
        In,
        NotIn,
        Exists,
        NotExists,
    }

    /// A selector term; `Eq`/`Ne` have exactly one value.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Pair<K = String> {
        pub key: K,
        pub values: Vec<String>,
        pub op: SelectorOp,
    }

    impl<K> Pair<K> {
        /// Evaluate this term against the field's value (`None` = field absent).
        fn eval(&self, got: Option<&str>) -> bool {
            let found = got.is_some_and(|g| self.values.iter().any(|v| v == g));
            match self.op {
                SelectorOp::Eq | SelectorOp::In => found,
                SelectorOp::Ne | SelectorOp::NotIn => !found,
                SelectorOp::Exists => got.is_some(),
                SelectorOp::NotExists => got.is_none(),
            }
        }
    }

    fn parse(s: &str) -> Result<Vec<Pair>, ApiError> {
        use SelectorOp::*;
        let ops = [(" notin ", NotIn), (" in ", In), ("!=", Ne), ("==", Eq), ("=", Eq)];
        let mut out = Vec::new();
        for part in split_terms(s).into_iter().map(str::trim) {
            if part.is_empty() {
                return Err(ApiError::bad_request("empty selector term"));
            }
            let bad = || ApiError::bad_request(format!("invalid selector term: {part}"));
            let (key, op, v) = (ops.iter())
                .find_map(|&(o, op)| part.split_once(o).map(|(k, v)| (k, op, v)))
                .or(part.strip_prefix('!').map(|k| (k, NotExists, "")))
                .unwrap_or((part, Exists, ""));
            let values = match op {
                In | NotIn => {
                    let v = v.trim().strip_prefix('(').and_then(|v| v.strip_suffix(')'));
                    v.ok_or_else(bad)?.split(',').map(|s| s.trim().into()).collect()
                }
                Eq | Ne => vec![v.into()],
                Exists | NotExists => vec![],
            };
            let key = key.trim();
            if key.is_empty() {
                return Err(bad());
            }
            out.push(Pair { key: key.into(), values, op });
        }
        Ok(out)
    }

    /// Split on commas outside `in (...)` value parentheses.
    fn split_terms(s: &str) -> Vec<&str> {
        if s.is_empty() {
            return vec![];
        }
        let (mut out, mut start, mut depth) = (Vec::new(), 0, 0);
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        out.push(&s[start..]);
        out
    }

    /// Name and namespace come from the storage key, even on a watch deletion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Field {
        Name,
        Namespace,
        Path(Vec<String>),
    }

    /// What a list or watch selects: path scope (namespace, name) plus label and field selectors.
    #[derive(Clone)]
    pub struct Filter {
        pub ns: String,
        pub name: Option<String>,
        pub labels: Vec<Pair>,
        pub fields: Vec<Pair<Field>>,
        /// Guest election prefix and role (member or shard), assigned by the server.
        pub(super) lease: Option<(String, String)>,
    }

    impl Filter {
        /// `paths`: fields a field selector may name besides `metadata.name` and
        /// `metadata.namespace` (a list's type's declared index fields); `numeric`: those whose
        /// schema type is number or integer, whose selector values use canonical number text.
        pub fn parse(
            ns: &str,
            name: Option<&str>,
            q: &HashMap<String, String>,
            paths: &[Vec<String>],
            numeric: &[Vec<String>],
        ) -> Result<Self, ApiError> {
            Self::parse_with(ns, name, q, |path| {
                paths.contains(path).then(|| numeric.contains(path))
            })
        }

        /// The field lookup returns None for unsupported paths, otherwise whether the
        /// field is numeric. A string such as a version "2.10" must stay as given.
        pub(super) fn parse_with(
            ns: &str,
            name: Option<&str>,
            q: &HashMap<String, String>,
            field: impl Fn(&Vec<String>) -> Option<bool>,
        ) -> Result<Self, ApiError> {
            // A namespace path scope must be an RFC 1123 label: at most 63 chars, no dots.
            let valid_label = ns.len() <= 63 && !ns.contains('.') && obj::valid_name(ns);
            if !ns.is_empty() && !valid_label {
                let msg = format!("invalid namespace: {ns:.63}");
                return Err(ApiError::bad_request(msg));
            }
            let get = |k: &str| q.get(k).map_or("", String::as_str);
            let mut fields = Vec::new();
            for Pair { key, mut values, op } in parse(get("fieldSelector"))? {
                let key = match key.as_str() {
                    "metadata.name" => Field::Name,
                    "metadata.namespace" => Field::Namespace,
                    _ => {
                        let unsupported =
                            || ApiError::bad_request(format!("field label not supported: {key}"));
                        let path = obj::parse_path(&key).ok_or_else(unsupported)?;
                        if field(&path).ok_or_else(unsupported)? {
                            for v in &mut values {
                                *v = obj::index_query_text(v);
                            }
                        }
                        Field::Path(path)
                    }
                };
                fields.push(Pair { key, values, op });
            }
            // A metadata.name equality is also path scope, so watch deletions of other names never leak.
            let field_name =
                (fields.iter()).find(|p| p.op == SelectorOp::Eq && p.key == Field::Name);
            Ok(Self {
                ns: ns.into(),
                name: name.or(field_name.map(|p| &*p.values[0])).map(Into::into),
                labels: parse(get("labelSelector"))?,
                fields,
                lease: None,
            })
        }

        pub(super) fn equalities(&self) -> Vec<(String, String)> {
            self.labels
                .iter()
                .filter(|p| p.op == SelectorOp::Eq)
                .map(|p| (p.key.clone(), p.values[0].clone()))
                .collect()
        }

        /// The data rows to list: the namespace's, or the whole type's. Rows hold the records, so a
        /// list needs no point read per object.
        pub fn data_prefix(&self, typ: &str) -> Vec<u8> {
            match self.namespace() {
                "" => obj::type_data_prefix(typ),
                ns => obj::data_key(typ, ns, ""),
            }
        }

        /// Namespace from the path or a `metadata.namespace` equality; "" for all.
        pub fn namespace(&self) -> &str {
            (self.fields.iter())
                .find(|p| p.op == SelectorOp::Eq && p.key == Field::Namespace)
                .map_or(&self.ns, |p| &p.values[0])
        }

        /// The value field `path` has in every selected object, by an equality term or the scope.
        pub fn eq(&self, path: &[String]) -> Option<&str> {
            if let Some(p) = self.fields.iter().find(|p| {
                p.op == SelectorOp::Eq
                    && match &p.key {
                        Field::Name => path == ["metadata", "name"],
                        Field::Namespace => path == ["metadata", "namespace"],
                        Field::Path(key) => key == path,
                    }
            }) {
                return Some(&p.values[0]);
            }
            match path {
                [m, f] if m == "metadata" && f == "namespace" => {
                    (!self.ns.is_empty()).then_some(&self.ns)
                }
                [m, f] if m == "metadata" && f == "name" => self.name.as_deref(),
                [m, l, k] if m == "metadata" && l == "labels" => self
                    .labels
                    .iter()
                    .find(|p| p.op == SelectorOp::Eq && p.key == *k)
                    .map(|p| p.values[0].as_str()),
                _ => None,
            }
        }

        /// Shards admitted by the selector for a defined type, where `SHARD_LABEL` is always set.
        pub fn shards(&self) -> u64 {
            let terms = || (self.labels.iter()).filter(|p| p.key == obj::SHARD_LABEL);
            if terms().next().is_none() {
                return u64::MAX;
            }
            (0..obj::SHARDS)
                .filter(|s| terms().all(|p| p.eval(Some(&s.to_string()))))
                .fold(0, |m, s| m | 1 << s)
        }

        /// Path scope by key alone, so deletions of other namespaces/names never leak.
        pub fn in_scope(&self, ns: &str, name: &str) -> bool {
            (self.ns.is_empty() || ns == self.ns)
                && self.name.as_ref().is_none_or(|n| n == name)
                && self.lease.as_ref().is_none_or(|(prefix, kind)| {
                    ns.is_empty() && crate::authz::lease_kind(prefix, name) == Some(kind.as_str())
                })
        }

        /// `matches` on the record stored under namespace `ns` and `name`, without parsing it
        /// (unless a field term names another field): `Record.pairs` holds every string label.
        pub fn matches_record(&self, ns: &str, name: &str, r: &Record) -> bool {
            r.raw().is_some()
                && (self.lease.is_none() || r.access.managed())
                && self.matches_labeled(ns, name, &r.pairs, || r.object())
        }

        /// Whether an object with label `pairs` under namespace `ns` and `name` matches, if they
        /// decide it: not if a field term names another field.
        pub fn matches_pairs(&self, ns: &str, name: &str, pairs: &[String]) -> Option<bool> {
            self.fields
                .iter()
                .all(|p| !matches!(p.key, Field::Path(_)))
                .then(|| self.matches_labeled(ns, name, pairs, || None))
        }

        /// `o`: the object, read only for a field term on another field than the name or namespace.
        fn matches_labeled<'a>(
            &self,
            ns: &'a str,
            name: &'a str,
            pairs: &[String],
            o: impl Fn() -> Option<&'a Value>,
        ) -> bool {
            let label = |k: &str| (pairs.iter()).find_map(|p| p.strip_prefix(k)?.strip_prefix('='));
            self.in_scope(ns, name)
                && (self.labels.iter()).all(|p| p.eval(label(&p.key)))
                && self.matches_fields(ns, name, o)
        }

        pub fn matches(&self, obj: &Value) -> bool {
            let md = &obj["metadata"];
            let s = |f: &str| md[f].as_str().unwrap_or("");
            (self.ns.is_empty() || md["namespace"] == *self.ns)
                && self.name.as_ref().is_none_or(|n| md["name"] == **n)
                && (self.labels.iter()).all(|p| p.eval(md["labels"][&p.key].as_str()))
                && self.matches_fields(s("namespace"), s("name"), || Some(obj))
        }

        fn matches_fields<'a>(
            &self,
            ns: &str,
            name: &str,
            object: impl Fn() -> Option<&'a Value>,
        ) -> bool {
            self.fields.iter().all(|p| {
                // Only `=`/`!=`; existence and set terms never match fields.
                if !matches!(p.op, SelectorOp::Eq | SelectorOp::Ne) {
                    return false;
                }
                match &p.key {
                    Field::Name => p.eval(Some(name)),
                    Field::Namespace => p.eval((!ns.is_empty()).then_some(ns)),
                    Field::Path(path) => match object().and_then(|o| obj::at(o, path)) {
                        Some(Value::String(s)) => p.eval(Some(s)),
                        v => p.eval(v.and_then(obj::index_text).as_deref()),
                    },
                }
            })
        }
    }

    /// Decode `application/x-www-form-urlencoded`-style query values.
    pub fn percent_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let hex = b
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
            match (b[i], hex) {
                (b'+', _) => out.push(b' '),
                (b'%', Some(v)) => {
                    out.push(v);
                    i += 2;
                }
                (c, _) => out.push(c),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api.rs"]
mod requests;

#[cfg(test)]
#[path = "../../tests/unit/api_workload.rs"]
mod workload;
