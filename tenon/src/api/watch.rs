//! Watch streams: catch up with a cursor scan over the type's index rows (or, resuming close
//! behind the commit hub, from its recent batches), then follow the commit hub.
//! The hub is a few fan-out tasks (shards), each serving its own watchers: each receives the
//! ordered stream of committed batches, indexes its watchers by resource type, filters each event
//! once, encodes it once per (format, view, event type) and sends the shared bytes to
//! every watcher that matches. A watcher's task only wakes when it has frames to write (or for a
//! bookmark), and a full channel makes it rescan from its cursor.

use super::selector::{Filter, Pair, SelectorOp};
use super::{Api, RespBody, View, cbor, charged};
use crate::error::ApiError;
use crate::node::{Committed, Event, Store, stream};

/// A watch whose bookmark has been held back this long ends with 504.
const STALL: Duration = Duration::from_secs(10);
/// A quiet watch still wakes this often (stall checks).
const TICK: Duration = Duration::from_secs(1);
/// A held bookmark re-checks the hub's mark this often.
const POLL: Duration = Duration::from_millis(5);
/// A client that stops reading its watch ends it after this long, releasing its task, hub
/// registration and buffered events.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Catch-up scan page per group.
const PAGE: usize = 256;
/// Initial fleet replay overlaps at most four point-read batches (including the next one).
const FLEET_BATCHES: usize = 4;
/// Per extra batch: at most 3 MiB of charged lookahead per watch. Even a metadata-only
/// watch reads full objects, so a larger reply is discarded and fetched again in turn.
const PREFETCH_BYTES: usize = 1 << 20;
/// Concurrent catch-up group scans per process with peers: 1000 watches opened at once otherwise
/// send ~24k group scans to peers at once, which time out (2 s), retry and starve forwarded writes.
/// Counted per group (not per watch: 64 watches x 16 remote groups filled a peer's 1024 peer
/// tasks and got writes refused), so 2 peers fill at most half of a leader's `PEER_SCANS` (1024).
static SCANS: std::sync::LazyLock<super::fair::Class> = std::sync::LazyLock::new(|| {
    let scans = super::fair::Class::new(256);
    // Fleet watches span cells, each with its own UID semaphore.
    scans.configure(obj::ALL_TENANTS, Some(UID_SCANS), Default::default());
    scans
});
/// One user's share of `SCANS` (one user's watch burst queued everyone behind it).
/// 3/4: other users keep 64; 64 slowed a 1000-watch burst 4x.
const USER_SCANS: usize = 192;
/// A UID cannot fill the shared pools by opening watches under many identities. Acquire the
/// UID permit first, so a burst queues at its own limit rather than ahead of other UIDs.
const UID_SCANS: usize = 64;
const UID_CATCHUPS: usize = 16;
const CELL_CATCHUPS: usize = 64;
const UID_WATCHES: usize = crate::authn::Throughput::MAX_WATCHES;
const CELL_WATCHES: usize = 16384;
const UID_BYTES: usize = 128 << 20;
const CELL_BYTES: usize = 512 << 20;
use super::READ_BATCH;
use crate::obj::{self, Record, Resource};
use bytes::{Bytes, BytesMut};
use http_body_util::combinators::BoxBody;
use hyper::Response;
use hyper::body::{Body, Frame};
use hyper::header::CONTENT_TYPE;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot};
use tokio::time::Instant;

type Tx = mpsc::Sender<Bytes>;
type IndexRow = (u64, (Vec<u8>, Vec<u8>));
type RecordBatch = (Vec<Option<Vec<u8>>>, Charge);

fn data_keys(rows: &[IndexRow]) -> Vec<Vec<u8>> {
    rows.iter().map(|(_, (_, v))| obj::index_value(v).2.to_vec()).collect()
}

/// A committed batch's frames for one watcher. Most batches carry one: that needs no allocation,
/// so a queued batch costs one channel slot (the frame bytes are shared with the shard's other
/// watchers).
enum Msg {
    One(u64, Bytes),
    Many(Vec<(u64, Bytes)>),
}

/// Batches a watcher's channel holds. A full one makes the watcher rescan (O(groups)) from its
/// cursor, so it must absorb the batches committed while the watcher's task is busy (a catch-up
/// scan waits up to `RETRY` for permits) or not scheduled: 64 (0.64 s of a 100/s writer) made
/// watchers lag under load. Like the store's own buffer (`HUB_CAPACITY`), 1024: a full channel is
/// ~40 KB of slots plus references to frames shared with the shard's other watchers.
const QUEUE: usize = 1024;

/// At this many watchers, coalesce queued body frames: HTTP/2 and TLS charge per frame.
const FANOUT: usize = 64;

/// A fleet consumer can split the same feed across workers without trusting
/// a creator-selected shard label. Related objects can carry the same hash
/// in a controller-owned label, independent of the worker count.
struct Partition {
    index: u32,
    count: u32,
    label: Option<String>,
}

impl Partition {
    fn parse(q: &HashMap<String, String>, aggregate: bool) -> Result<Option<Self>, ApiError> {
        let label = q.get("partitionLabel");
        let invalid =
            || ApiError::new(400, "Invalid", "expected partition=index/count on a cell watch");
        let Some(pair) = q.get("partition") else {
            return if label.is_some() { Err(invalid()) } else { Ok(None) };
        };
        let (index, count) = pair.split_once('/').ok_or_else(invalid)?;
        let index = index.parse::<u32>().map_err(|_| invalid())?;
        let count = count.parse::<u32>().map_err(|_| invalid())?;
        if !aggregate || index >= count {
            return Err(invalid());
        }
        if label.is_some_and(|k| !obj::valid_label_key(k)) {
            return Err(ApiError::new(400, "Invalid", "invalid partitionLabel key"));
        }
        Ok(Some(Self { index, count, label: label.cloned() }))
    }

    // Can the current record also attest the route at a previous cursor?
    fn stable(&self, r: &Record, cursor: u64) -> bool {
        if self.label.is_some() {
            (1..=cursor).contains(&r.since)
        } else {
            !r.is_tombstone() && r.create_rev <= cursor
        }
    }

    fn includes(&self, tenant: &str, r: &Record) -> bool {
        let hash = if let Some(key) = &self.label {
            r.pairs
                .iter()
                .find_map(|s| s.strip_prefix(key)?.strip_prefix('='))
                .filter(|s| s.len() == 16 && s.as_bytes()[0].is_ascii_hexdigit())
                .and_then(|s| u64::from_str_radix(s, 16).ok())
        } else {
            let Some(o) = r.object() else { return false };
            let meta = &o["metadata"];
            meta["uid"].as_str().filter(|s| !s.is_empty()).map(|uid| {
                tenant.bytes().chain([0]).chain(uid.bytes()).fold(0xcbf29ce484222325u64, |h, b| {
                    (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
                })
            })
        };
        // Missing or malformed routing hints reach every partition.
        hash.is_none_or(|h| h % u64::from(self.count) == u64::from(self.index))
    }
}

/// What a watcher asked for, shared by its task and the hub.
struct Spec {
    aggregate: Option<(u32, tokio::sync::watch::Receiver<Arc<crate::authn::Registry>>)>,
    partition: Option<Partition>,
    budget: Arc<Budget>,
    /// No partial batch or bookmark may be delivered after a byte refusal.
    full: AtomicBool,
    res: Resource,
    filter: Filter,
    /// The granting rule's label selector. Empty: may see a selector-leaving object's new state.
    /// Else catch-up stubs only name objects whose last state is inside it (see `Spec::event`).
    rule: Vec<(String, String)>,
    cbor: bool,
    view: View,
    /// Watch-list: current state first, then the initial-events-end bookmark.
    list: bool,
    /// Set when the watcher missed frames and must rescan from its cursor.
    lag: AtomicBool,
    /// Set when a group came back from a skip (`Committed::skipped`): check before delivering
    /// anything after it (`Watch::checked`).
    check: AtomicBool,
    wake: Notify,
}

impl Spec {
    fn active(&self, tenant: &str) -> bool {
        self.aggregate.as_ref().is_none_or(|(cell, registry)| {
            registry.borrow().tenants.get(tenant).is_some_and(|t| t.cell == *cell)
        })
    }

    fn includes(&self, tenant: &str, r: &Record) -> bool {
        self.partition.as_ref().is_none_or(|p| p.includes(tenant, r))
    }

    fn lagged(&self) {
        self.lag.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    fn overflow(&self) {
        self.full.store(true, Ordering::SeqCst);
        self.lagged();
    }
}

struct Reg {
    spec: Arc<Spec>,
    tx: mpsc::Sender<Msg>,
    /// Replaying when the current batch first reached it: gets none of it.
    stalled: bool,
    /// The batch `stalled` was taken for.
    seq: u64,
    /// Frames for the current batch, sent together at its end.
    pending: Vec<(u64, Bytes)>,
}

/// Charged through the hub queue, the body channel and any outstanding HTTP buffers. In
/// particular a disconnected task does not refund bytes still owned by a slow client's body.
#[derive(Default)]
struct Budget {
    used: AtomicUsize,
    cell: Arc<AtomicUsize>,
}

struct Charge(Arc<Budget>, usize);

impl Drop for Charge {
    fn drop(&mut self) {
        self.0.used.fetch_sub(self.1, Ordering::Relaxed);
        self.0.cell.fetch_sub(self.1, Ordering::Relaxed);
    }
}

fn busy() -> ApiError {
    ApiError::too_many("watch buffer byte limit reached")
}

impl Budget {
    fn charge(self: &Arc<Self>, n: usize) -> Result<Charge, ApiError> {
        let take = |used: &AtomicUsize, max| {
            used.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                v.checked_add(n).filter(|&v| v <= max)
            })
            .is_ok()
        };
        if !take(&self.used, UID_BYTES) {
            return Err(busy());
        }
        if !take(&self.cell, CELL_BYTES) {
            self.used.fetch_sub(n, Ordering::Relaxed);
            return Err(busy());
        }
        Ok(Charge(self.clone(), n))
    }

    fn buffer(self: &Arc<Self>, bytes: Bytes) -> Result<Bytes, ApiError> {
        let charge = self.charge(bytes.len() + 64)?;
        Ok(charged(bytes, charge))
    }
}

struct Tenant {
    uid: String,
    open: Arc<Semaphore>,
    controllers: Arc<Semaphore>,
    scans: Arc<Semaphore>,
    catchups: Arc<Semaphore>,
    budget: Arc<Budget>,
}

#[derive(Default)]
struct Accounts {
    users: HashMap<(String, String), (Arc<Semaphore>, Arc<Semaphore>)>,
    tenants: HashMap<String, Arc<Tenant>>,
    swept: usize,
}

struct Limits {
    accounts: Mutex<Accounts>,
    open: Arc<Semaphore>,
    catchups: super::fair::Class,
    bytes: Arc<AtomicUsize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            accounts: Mutex::default(),
            open: Arc::new(Semaphore::new(CELL_WATCHES)),
            catchups: super::fair::Class::new(CELL_CATCHUPS),
            bytes: Arc::default(),
        }
    }
}

struct Slot {
    _open: [OwnedSemaphorePermit; 3],
    _controller: Option<OwnedSemaphorePermit>,
    user: Arc<Semaphore>,
    tenant: Arc<Tenant>,
}

/// Handle used by watch requests to register with the fan-out tasks.
#[derive(Clone)]
pub struct Hub {
    shards: Arc<[Shard]>,
    /// Watchers a shard takes before the next one is used.
    fill: usize,
    limits: Arc<Limits>,
}

/// One fan-out task: its registrations, and how far it has delivered.
struct Shard {
    regs: mpsc::UnboundedSender<Join>,
    /// Watermark of the last batch whose frames are all enqueued to this shard's watchers.
    mark: Arc<AtomicU64>,
    /// Open watches registered here.
    load: Arc<AtomicUsize>,
}

/// A watcher joining a shard under its index key. `from`: the rev it resumes after, if it may
/// skip its catch-up scan; `joined` is told once it is installed.
struct Join {
    key: String,
    reg: Reg,
    from: Option<u64>,
    joined: oneshot::Sender<()>,
}

/// A watch's place in its shard: the shard's `mark`, and one of its `load` (released on drop).
struct Member {
    mark: Arc<AtomicU64>,
    load: Arc<AtomicUsize>,
}

impl Drop for Member {
    fn drop(&mut self) {
        self.load.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Open watches per user; more get 429.
const MAX_WATCHES_PER_USER: usize = 4096;
/// Watchers per shard before the next shard is used. Every shard with watchers filters every
/// batch: a few watchers share one task, and past this many the deliveries dominate that cost.
const FILL: usize = 256;

/// Fan-out tasks per process. One task delivered at most ~1.3M frames/s (~0.8 us each: filter,
/// refcount, enqueue, wake), then fell behind the stream and every watcher rescanned; 8 on a
/// 64-CPU node delivered 1.7M/s per node with headroom. One per 4 tokio workers (8 of the
/// default 32) keeps the fan-out a fixed share of the threads that also write frames to clients.
fn shards() -> usize {
    let workers = tokio::runtime::Handle::current().metrics().num_workers();
    workers.div_ceil(4).clamp(1, 16)
}

/// Recent events a shard keeps to replay to a watch resuming just behind it (an informer's list
/// rv is often some batches old when its watch arrives), instead of its catch-up scan over every
/// group: 4096 events (~40 s of a 100/s writer) or `RECENT_BYTES` of objects (shared by shards).
const RECENT: usize = 4096;
const RECENT_BYTES: usize = 16 << 20;

impl Hub {
    pub fn spawn(store: Store) -> Self {
        Self::with_shards(store, shards(), FILL, RECENT)
    }

    pub(super) fn open(&self) -> usize {
        CELL_WATCHES - self.limits.open.available_permits()
    }

    /// Worst local fan-out gap. Shards enqueue frames; client consumption is unknown.
    pub(super) fn lag(&self, latest: u64) -> Option<u64> {
        self.shards
            .iter()
            .filter(|s| s.load.load(Ordering::Relaxed) != 0)
            .map(|s| s.mark.load(Ordering::Relaxed))
            .filter(|&mark| mark != 0)
            .min()
            .map(|mark| latest.saturating_sub(mark))
    }

    /// `keep`: recent events each shard keeps for replay.
    pub(super) fn with_shards(store: Store, n: usize, fill: usize, keep: usize) -> Self {
        let shards = (0..n.max(1)).map(|_| {
            let (regs, rx) = mpsc::unbounded_channel();
            let mark = Arc::<AtomicU64>::default();
            tokio::spawn(run(store.subscribe(), rx, mark.clone(), keep));
            let load = Arc::default();
            Shard { regs, mark, load }
        });
        Self { shards: shards.collect(), fill, limits: Arc::default() }
    }

    /// Open watches are counted before registering a type, allocating channels or spawning work.
    fn admit(&self, uid: &str, user: &str, limit: usize) -> Result<Slot, ApiError> {
        let Accounts { users, tenants, swept } = &mut *self.limits.accounts.lock().unwrap();
        // Drop idle users' entries, amortised: only when the map doubles since the last sweep.
        if users.len() >= 2 * (*swept).max(1) {
            users.retain(|_, s| s.0.available_permits() < MAX_WATCHES_PER_USER);
            tenants.retain(|_, t| Arc::strong_count(t) > 1 || Arc::strong_count(&t.budget) > 1);
            *swept = users.len();
        }
        let (w, s) = users.entry((uid.into(), user.into())).or_insert_with(|| {
            let s = Arc::new(Semaphore::new(USER_SCANS));
            (Arc::new(Semaphore::new(MAX_WATCHES_PER_USER)), s)
        });
        // Replicas of a script share the same user. Leave watch slots for
        // other scripts and for non-script traffic, including election watches.
        let controller = user.starts_with("controller:");
        if controller && MAX_WATCHES_PER_USER - w.available_permits() >= (limit / 4).clamp(1, 512) {
            return Err(ApiError::too_many("controller watch limit on this server reached"));
        }
        let p = w.clone().try_acquire_owned();
        let full = |_| {
            let why = format!("this user has the maximum of {MAX_WATCHES_PER_USER} watches open");
            ApiError::too_many(&why)
        };
        let user_open = p.map_err(full)?;
        let tenant = tenants.entry(uid.into()).or_insert_with(|| {
            Arc::new(Tenant {
                uid: uid.into(),
                controllers: Arc::new(Semaphore::new(UID_WATCHES)),
                open: Arc::new(Semaphore::new(if uid.is_empty() {
                    CELL_WATCHES / 2
                } else {
                    UID_WATCHES
                })),
                scans: Arc::new(Semaphore::new(if uid.is_empty() {
                    USER_SCANS
                } else {
                    UID_SCANS
                })),
                catchups: Arc::new(Semaphore::new(UID_CATCHUPS)),
                budget: Arc::new(Budget {
                    used: AtomicUsize::new(0),
                    cell: self.limits.bytes.clone(),
                }),
            })
        });
        // The accounts lock serializes all admissions. A concurrent drop can
        // only free a permit, so reducing the live ceiling never evicts a watch.
        if !uid.is_empty() && UID_WATCHES - tenant.open.available_permits() >= limit {
            return Err(ApiError::too_many("tenant maxWatches on this server reached"));
        }
        let controllers = if controller {
            if UID_WATCHES - tenant.controllers.available_permits() >= (limit / 2).clamp(1, 2048) {
                return Err(ApiError::too_many(
                    "tenant controller watch limit on this server reached",
                ));
            }
            Some(tenant.controllers.clone().try_acquire_owned().unwrap())
        } else {
            None
        };
        let uid_open = tenant.open.clone().try_acquire_owned().map_err(|_| {
            ApiError::too_many("this tenant has the maximum number of watches open")
        })?;
        let cell_open =
            self.limits.open.clone().try_acquire_owned().map_err(|_| {
                ApiError::too_many("this cell has the maximum number of watches open")
            })?;
        Ok(Slot {
            _open: [user_open, uid_open, cell_open],
            _controller: controllers,
            user: s.clone(),
            tenant: tenant.clone(),
        })
    }

    /// Register a watcher with one shard: the first below `fill`, else the least loaded. It
    /// receives batches on the returned channel, once the returned receiver fires. Watchers are
    /// indexed by type, or by (type, first equality label) when they have one, else (type,
    /// `@` namespace). See `run` for `from`.
    fn register(
        &self,
        spec: Arc<Spec>,
        from: Option<u64>,
    ) -> (mpsc::Receiver<Msg>, Member, oneshot::Receiver<()>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        let mut key = spec.res.type_();
        if let Some(p) = spec.filter.labels.iter().find(|p| p.op == SelectorOp::Eq) {
            key += &format!("\0{}={}", p.key, p.values[0]);
        } else if !spec.filter.ns.is_empty() {
            key += &format!("\0@{}", spec.filter.ns);
        }
        let load = |s: &&Shard| s.load.load(Ordering::Relaxed);
        let s = (self.shards.iter().find(|s| load(s) < self.fill))
            .or_else(|| self.shards.iter().min_by_key(load))
            .expect("at least one shard");
        s.load.fetch_add(1, Ordering::Relaxed);
        let (joined, ack) = oneshot::channel();
        let reg = Reg { spec, tx, stalled: false, seq: 0, pending: Vec::new() };
        let _ = s.regs.send(Join { key, reg, from, joined });
        let (mark, load) = (s.mark.clone(), s.load.clone());
        (rx, Member { mark, load }, ack)
    }
}

/// Watchers by index key; `index` maps a key to its position in `lists`.
#[derive(Default)]
struct Lists {
    lists: Vec<(String, Vec<Reg>)>,
    index: HashMap<String, usize>,
}

impl Lists {
    fn add(&mut self, key: String, r: Reg) {
        let lists = &mut self.lists;
        let i = *self.index.entry(key).or_insert_with_key(|k| {
            lists.push((k.clone(), Vec::new()));
            lists.len() - 1
        });
        lists[i].1.push(r);
    }

    /// Drops closed watchers (and empty lists); positions change.
    fn sweep(&mut self) {
        self.lists.retain_mut(|(_, v)| {
            v.retain(|e| !e.tx.is_closed());
            !v.is_empty()
        });
        let keys = self.lists.iter().enumerate();
        self.index = keys.map(|(i, (k, _))| (k.clone(), i)).collect();
    }

    fn regs(&self) -> impl Iterator<Item = &Reg> {
        self.lists.iter().flat_map(|l| &l.1)
    }
}

/// Per-UID suffixes share one bounded replay cache. A hot UID evicts its own oldest batches
/// before those of a smaller UID. A fleet resume needs a complete suffix across all UIDs.
#[derive(Default)]
struct Window {
    /// (watermark before the batch, its size, batch).
    batches: VecDeque<(u64, usize, Arc<Committed>)>,
    events: usize,
    bytes: usize,
}

impl Window {
    fn after(&self, from: u64) -> impl Iterator<Item = &Event> {
        let i = self.batches.partition_point(|b| b.2.watermark <= from);
        let evs = self.batches.range(i..).flat_map(|b| &b.2.events);
        evs.filter(move |e| e.rev > from)
    }
}

#[derive(Default)]
struct Recent {
    windows: HashMap<String, Window>,
    /// The last handled batch's watermark; unknown until the first batch after subscribing
    /// (earlier ones were missed) or after a gap.
    base: Option<u64>,
    /// Highest discarded watermark, also safe for a UID whose window was entirely evicted.
    lost: u64,
    /// Retained events and their objects' bytes; at most `keep` events and `RECENT_BYTES`.
    events: usize,
    bytes: usize,
    keep: usize,
}

impl Recent {
    fn new(keep: usize) -> Self {
        Self { keep, ..Self::default() }
    }

    fn floor(&self, uid: &str) -> Option<u64> {
        self.base?;
        Some(self.windows.get(uid).map_or(self.lost, |h| h.batches[0].0))
    }

    /// The batches since the last gap were not all handled.
    fn gap(&mut self) {
        *self = Self::new(self.keep);
    }

    fn push(&mut self, b: &Arc<Committed>) {
        let Some(base) = self.base.replace(b.watermark).filter(|_| self.keep > 0) else {
            self.lost = b.watermark;
            return;
        };
        let Some(first) = b.events.first() else { return };
        let uid = &first.key.tenant;
        if b.events.iter().all(|e| e.key.tenant == *uid) {
            self.retain(uid, base, b.clone());
            return;
        }
        // Do not let retaining one small event pin an entire mixed batch from other tenants.
        // Objects themselves are shared (Obj is an Arc).
        let mut split = HashMap::<&str, Vec<Event>>::new();
        for e in &b.events {
            split.entry(&e.key.tenant).or_default().push(Event {
                rev: e.rev,
                key: e.key.clone(),
                old: e.old.clone(),
                new: e.new.clone(),
            });
        }
        for (uid, events) in split {
            let batch = Committed { events, watermark: b.watermark, reset: false, skipped: false };
            self.retain(uid, base, Arc::new(batch));
        }
    }

    fn retain(&mut self, uid: &str, base: u64, b: Arc<Committed>) {
        let size = |r: &Record| {
            r.raw().map_or(0, |o| o.raw().len())
                + r.pairs.iter().map(|p| p.len() + size_of::<String>()).sum::<usize>()
        };
        let bytes: usize = b
            .events
            .iter()
            .map(|e| {
                let k = &e.key;
                size_of::<Event>()
                    + 64
                    + k.tenant.len()
                    + k.group.len()
                    + k.plural.len()
                    + k.ns.len()
                    + k.name.len()
                    + size(&e.new)
                    + e.old.as_ref().map_or(0, size)
            })
            .sum();
        let count = b.events.len();
        if !self.windows.contains_key(uid) {
            self.windows.insert(uid.into(), Window::default());
        }
        let h = self.windows.get_mut(uid).unwrap();
        let before = if h.events == 0 { self.lost.min(base) } else { base };
        h.batches.push_back((before, bytes, b));
        h.events += count;
        h.bytes += bytes;
        self.events += count;
        self.bytes += bytes;
        while self.events > self.keep || self.bytes > RECENT_BYTES {
            let by_bytes = self.bytes > RECENT_BYTES;
            let cost = |w: &Window| if by_bytes { w.bytes } else { w.events };
            let share = if by_bytes { RECENT_BYTES } else { self.keep } / self.windows.len();
            let victim = if self.windows.get(uid).is_some_and(|h| cost(h) > share.max(1)) {
                uid
            } else {
                self.windows
                    .iter()
                    .max_by_key(|(_, h)| (cost(h), std::cmp::Reverse(h.batches[0].0)))
                    .unwrap()
                    .0
                    .as_str()
            };
            let victim = self.windows.get_key_value(victim).unwrap().0.clone();
            let h = self.windows.get_mut(&victim).unwrap();
            let (_, size, b) = h.batches.pop_front().unwrap();
            h.events -= b.events.len();
            h.bytes -= size;
            self.events -= b.events.len();
            self.bytes -= size;
            self.lost = self.lost.max(b.watermark);
            if h.events == 0 {
                self.windows.remove(&victim);
            }
        }
    }

    /// Retained events above `from`, in order.
    fn after(&self, uid: &str, from: u64) -> impl Iterator<Item = &Event> {
        let mut out = vec![];
        if uid == obj::ALL_TENANTS {
            out.extend(self.windows.values().flat_map(|h| h.after(from)));
            out.sort_unstable_by_key(|e| e.rev);
        }
        self.windows.get(uid).into_iter().flat_map(move |h| h.after(from)).chain(out)
    }
}

/// Whether the hub sends `ev` to watchers indexed under `key` (see `Hub::register`).
fn routes(ev: &Event, key: &str) -> bool {
    let typ = ev.key.storage_type();
    let scope = key.split('\0').next().unwrap();
    if scope != typ
        && (!ev.new.access.managed()
            || ev.key.tenant.is_empty()
            || scope != obj::scoped(&ev.key.typ(), obj::ALL_TENANTS))
    {
        return false;
    }
    let rest = &key[scope.len()..];
    let Some(p) = rest.strip_prefix('\0') else {
        return rest.is_empty();
    };
    if let Some(ns) = p.strip_prefix('@') {
        return ns == ev.key.ns;
    }
    let old = ev.old.as_ref().map_or(&[][..], Record::live_pairs);
    ev.new.live_pairs().iter().chain(old).any(|q| q == p)
}

async fn run(
    mut hub: broadcast::Receiver<Arc<Committed>>,
    mut regs: mpsc::UnboundedReceiver<Join>,
    mark: Arc<AtomicU64>,
    keep: usize,
) {
    let (mut by_key, mut sweep_in) = (Lists::default(), 0);
    let mut recent = Recent::new(keep);
    // `touched`: (list, position) of each watcher with frames in the current batch.
    let (mut seq, mut touched, mut key) = (0, Vec::<(usize, usize)>::new(), String::new());
    loop {
        // Registration is biased: a watcher scans after registering, so the hub must install it
        // before it handles any batch that could have been published after that registration.
        let batch = tokio::select! {
            biased;
            j = regs.recv() => {
                let Some(j) = j else { return };
                if j.reg.tx.is_closed() {
                    continue;
                }
                // Quiet watchers are never sent to, so closed ones are swept here, amortised: once
                // per as many registrations as there were watchers left after the last sweep.
                if sweep_in == 0 {
                    by_key.sweep();
                    sweep_in = by_key.regs().count() + 1;
                }
                sweep_in -= 1;
                // A watcher resuming at or above `floor` needs no catch-up scan over every group:
                // the retained events above its rev are replayed to it now, and the rest come
                // in the batches after this point.
                let uid = &j.reg.spec.res.tenant;
                if let Some(from) = j.from.filter(|&f| recent.floor(uid).is_some_and(|l| f >= l)) {
                    let mut frames = vec![];
                    for ev in recent.after(uid, from).filter(|ev| routes(ev, &j.key)) {
                        if let Some(b) = frame(None, ev, &j.reg.spec) {
                            let Ok(b) = j.reg.spec.budget.buffer(b) else {
                                j.reg.spec.overflow();
                                break;
                            };
                            frames.push((ev.rev, b));
                        }
                    }
                    // The channel is new and empty: it takes the replay.
                    if !j.reg.spec.full.load(Ordering::SeqCst)
                        && (frames.is_empty() || j.reg.tx.try_send(Msg::Many(frames)).is_ok()) {
                        j.reg.spec.lag.store(false, Ordering::SeqCst);
                    }
                }
                by_key.add(j.key, j.reg);
                let _ = j.joined.send(());
                continue;
            }
            r = hub.recv() => match r {
                Ok(b) if b.skipped => {
                    // A lagging watcher's rescan checks; the others before going on.
                    for e in by_key.regs().filter(|e| !e.spec.lag.load(Ordering::SeqCst)) {
                        e.spec.check.store(true, Ordering::SeqCst);
                        e.spec.wake.notify_one();
                    }
                    recent.gap();
                    continue;
                }
                Ok(b) if !b.reset => b,
                // The hub itself fell behind (or the stream restarted with a gap): every watcher
                // must replay from its own cursor.
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    by_key.regs().for_each(|e| e.spec.lagged());
                    recent.gap();
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
        };
        // Snapshot whether a watcher is replaying when the batch first reaches it: one that
        // finishes its rescan mid-batch must not receive only the tail of the batch.
        seq += 1;
        for ev in &batch.events {
            if by_key.lists.is_empty() {
                break;
            }
            let all = (ev.new.access.managed() && !ev.key.tenant.is_empty())
                .then(|| obj::scoped(&ev.key.typ(), obj::ALL_TENANTS));
            for typ in std::iter::once(ev.key.storage_type()).chain(all) {
                let new = ev.new.live_pairs();
                let old = ev.old.as_ref().map_or(&[][..], Record::live_pairs);
                let old = old.iter().filter(|p| !new.contains(p));
                // Index keys: the type's, its namespace's and each pair's (see `Hub::register`).
                let ns = Some(("\0@", ev.key.ns.as_str())).filter(|k| !k.1.is_empty());
                let pairs = new.iter().chain(old).map(|p| ("\0", p.as_str()));
                let mut frames = Vec::new();
                for (sep, p) in std::iter::once(("", "")).chain(ns).chain(pairs) {
                    key.clear();
                    key.push_str(&typ);
                    key.push_str(sep);
                    key.push_str(p);
                    let Some(&l) = by_key.index.get(&key) else {
                        continue;
                    };
                    for (i, e) in by_key.lists[l].1.iter_mut().enumerate() {
                        if e.seq != seq {
                            (e.seq, e.stalled) = (seq, e.spec.lag.load(Ordering::SeqCst));
                        }
                        if !e.stalled
                            && let Some(b) = frame(Some(&mut frames), ev, &e.spec)
                        {
                            // Charge even a shared frame per recipient: each can pin the whole
                            // allocation. Transfer the charge with the bytes all the way to HTTP.
                            let Ok(b) = e.spec.budget.buffer(b) else {
                                e.stalled = true;
                                e.spec.overflow();
                                continue;
                            };
                            if e.pending.is_empty() {
                                touched.push((l, i));
                            }
                            e.pending.push((ev.rev, b));
                        }
                    }
                }
            }
        }
        let mut closed = false;
        for (l, i) in touched.drain(..) {
            let e = &mut by_key.lists[l].1[i];
            if e.stalled {
                e.pending.clear();
                continue;
            }
            // Not reading fast enough: drop this batch and make it replay from its cursor.
            let msg = match e.pending.len() {
                1 => {
                    let (rev, b) = e.pending.pop().expect("one frame");
                    Msg::One(rev, b)
                }
                _ => Msg::Many(std::mem::take(&mut e.pending)),
            };
            match e.tx.try_send(msg) {
                Err(mpsc::error::TrySendError::Full(_)) => e.spec.lagged(),
                Err(mpsc::error::TrySendError::Closed(_)) => closed = true,
                Ok(()) => {}
            }
        }
        if closed {
            by_key.sweep();
        }
        // Published only after every frame of the batch is enqueued (or its watcher flagged
        // lagging), so a watcher that reads `mark` and then drains its channel has everything
        // through it: see the BOOKMARK in `Watch::run`.
        mark.store(batch.watermark, Ordering::SeqCst);
        recent.push(&batch);
    }
}

/// Each event and scope has its own cache (tenant and fleet envelopes never mix).
type Frames = Vec<((bool, View, &'static str), Bytes)>;

/// The frame for a committed change, if this watcher should see one, encoded once per (format,
/// view, event type) and shared with every matching watcher. A live watcher's cursor is
/// always at least the previous batch's watermark, so an event is ADDED exactly when it is the
/// object's create (a property of the event, not the watcher).
fn frame(cache: Option<&mut Frames>, ev: &Event, w: &Spec) -> Option<Bytes> {
    let (ns, name) = (ev.key.ns.as_str(), ev.key.name.as_str());
    if !w.res.accepts(&ev.new) || !w.active(&ev.key.tenant) || !w.filter.in_scope(ns, name) {
        return None;
    }
    // On update `old` is compact: it has labels but no UID. The UID is
    // immutable, so route both sides by the full live object, once. On a
    // real delete `old` is full. Labels can change: match each side separately.
    let by_label = match &w.partition {
        Some(p) if p.label.is_none() => {
            let live = if ev.new.is_tombstone() { ev.old.as_ref()? } else { &ev.new };
            if !p.includes(&ev.key.tenant, live) {
                return None;
            }
            None
        }
        p => p.as_ref(),
    };
    let matches = |r: &Record| {
        w.filter.matches_record(ns, name, r)
            && by_label.is_none_or(|p| p.includes(&ev.key.tenant, r))
    };
    let (kind, object) = if matches(&ev.new) {
        (added(ev.new.create_rev == ev.rev), Object::Stored(ev.new.raw()?))
    } else {
        let old = ev.old.as_ref().filter(|r| w.res.accepts(r) && matches(r))?;
        // Kubernetes sends the object's last state (with the deletion revision) on a real
        // deletion, and the new state when it left the selector. A watcher restricted by a label
        // selector must not see a state outside it, so it gets a stub with the labels it saw
        // (small and naming the watched resource version: not shared).
        let object = match ev.new.is_tombstone() {
            true => Object::Last(old.raw()?, ev.rev),
            false if w.rule.is_empty() && w.partition.is_none() => Object::Stored(ev.new.raw()?),
            false => Object::Stub { ns, name, rev: ev.rev, pairs: &old.pairs },
        };
        ("DELETED", object)
    };
    let tenant = w.aggregate.as_ref().map(|_| ev.key.tenant.as_str());
    let change = Change { kind, tenant, object };
    // A recent replay has a single recipient. Selector exits can have watcher-specific stubs.
    let Some(cache) = cache.filter(|_| !matches!(change.object, Object::Stub { .. })) else {
        return Some(change.encode(w));
    };
    // Include the negotiated columns, Table version and includeObject in the shared-frame key.
    let key = (w.cbor, w.view.clone(), kind);
    if let Some((_, b)) = cache.iter().find(|(k, _)| *k == key) {
        return Some(b.clone());
    }
    let bytes = change.encode(w);
    cache.push((key, bytes.clone()));
    Some(bytes)
}

/// A selected change, before projection. Keep the source borrowed until a frame is needed:
/// a cache hit, a history check or an initial scan skipping a deletion needs no object tree.
struct Change<'a> {
    kind: &'static str,
    /// Only fleet changes carry the origin UID, taken from the storage key.
    tenant: Option<&'a str>,
    object: Object<'a>,
}

enum Object<'a> {
    Stored(&'a obj::Obj),
    /// Only a committed delete has the last full image and a separate deletion revision.
    Last(&'a obj::Obj, u64),
    Stub {
        ns: &'a str,
        name: &'a str,
        rev: u64,
        pairs: &'a [String],
    },
}

impl Change<'_> {
    fn encode(self, w: &Spec) -> Bytes {
        use std::borrow::Cow;

        let Self { kind, tenant, object } = self;
        let encode_event = |v: &Value| match (tenant, &w.view) {
            (None, View::Table(table)) => encode(false, kind, None, &table.one(v)),
            _ => encode(w.cbor, kind, tenant, v),
        };
        let (o, deletion) = match object {
            Object::Stored(o) if !w.cbor && w.view == View::Object => {
                return wrap_stored(kind, tenant, o.raw().as_bytes());
            }
            Object::Stored(o) => (o, None),
            Object::Last(o, rev) => (o, Some(rev)),
            Object::Stub { ns, name, rev, pairs } => {
                return encode_event(&deleted(w, ns, name, rev, pairs));
            }
        };
        let mut v = match w.view {
            View::Metadata => Cow::Owned(super::partial(o.get())),
            _ => Cow::Borrowed(o.get()),
        };
        if let Some(rev) = deletion {
            v.to_mut()["metadata"]["resourceVersion"] = json!(rev.to_string());
        }
        encode_event(&v)
    }
}

fn encode(cbor: bool, kind: &str, tenant: Option<&str>, object: &Value) -> Bytes {
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        object: &'a Value,
        #[serde(rename = "tenantUID", skip_serializing_if = "Option::is_none")]
        tenant: Option<&'a str>,
        #[serde(rename = "type")]
        kind: &'a str,
    }
    let frame = Envelope { object, tenant, kind };
    if cbor {
        return Bytes::from(cbor::encode(&frame));
    }
    if tenant.is_none() {
        return wrap(kind, &serde_json::to_vec(object).expect("JSON serialization"));
    }
    let mut bytes = serde_json::to_vec(&frame).expect("JSON serialization");
    bytes.push(b'\n');
    Bytes::from(bytes)
}

/// Splice the stored JSON directly into either envelope, preserving its field order.
fn wrap_stored(kind: &str, tenant: Option<&str>, body: &[u8]) -> Bytes {
    let Some(uid) = tenant else { return wrap(kind, body) };
    let mut out = Vec::with_capacity(body.len() + kind.len() + uid.len() + 40);
    out.extend_from_slice(b"{\"object\":");
    out.extend_from_slice(body);
    out.extend_from_slice(b",\"tenantUID\":");
    serde_json::to_writer(&mut out, uid).expect("JSON serialization");
    out.extend_from_slice(b",\"type\":\"");
    out.extend_from_slice(kind.as_bytes());
    out.extend_from_slice(b"\"}\n");
    Bytes::from(out)
}

fn wrap(kind: &str, body: &[u8]) -> Bytes {
    // Capacity: `{"type":"` + kind + `","object":` + body + `}\n`.
    let mut out = Vec::with_capacity(body.len() + kind.len() + 24);
    out.extend_from_slice(b"{\"type\":\"");
    out.extend_from_slice(kind.as_bytes());
    out.extend_from_slice(b"\",\"object\":");
    out.extend_from_slice(body);
    out.extend_from_slice(b"}\n");
    Bytes::from(out)
}

fn added(created: bool) -> &'static str {
    if created { "ADDED" } else { "MODIFIED" }
}

/// A deletion stub: the object's name, namespace and labels (`pairs`).
fn deleted(w: &Spec, ns: &str, name: &str, rev: u64, pairs: &[String]) -> Value {
    let mut md = json!({"name": name});
    if !ns.is_empty() {
        md["namespace"] = json!(ns);
    }
    let labels: serde_json::Map<_, _> = (pairs.iter())
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
    if !labels.is_empty() {
        md["labels"] = labels.into();
    }
    stub(w, rev, md)
}

/// A bare object of this watch's kind at `rv` (bookmarks, deletions).
fn stub(w: &Spec, rv: u64, mut md: Value) -> Value {
    md["resourceVersion"] = json!(rv.to_string());
    let o = json!({"apiVersion": w.res.gv(), "kind": w.res.kind, "metadata": md});
    if w.view == View::Metadata { super::partial(&o) } else { o }
}

struct Watch {
    api: Api,
    /// The watch's spec, shared with the hub.
    w: Arc<Spec>,
    tx: Tx,
    slot: Arc<Slot>,
    _typ: TypeSlot,
    /// The hub shard delivering to this watch.
    shard: Member,
    /// This watch's random delay in `0..STALL`, spreading the relists after a stall.
    jitter: Duration,
}

/// Keeps the watch's type (in its namespace) in this node's merged stream while the watch is open.
struct TypeSlot(Store, String);

impl Drop for TypeSlot {
    fn drop(&mut self) {
        self.0.watch_type(&self.1, -1);
    }
}

/// `rule`: the granting rule's label selector. Without one, a selector-leaving object's new state
/// may be shown (Kubernetes semantics); restricted watchers get the stub.
#[allow(clippy::too_many_arguments)]
pub fn start(
    api: &Api,
    user: &str,
    rule: Vec<(String, String)>,
    res: &Resource,
    filter: Filter,
    q: &HashMap<String, String>,
    cbor: bool,
    view: View,
) -> Result<Response<RespBody>, ApiError> {
    let partition = Partition::parse(q, api.aggregate)?;
    let flag = |k: &str| q.get(k).map(|v| v == "true" || v == "1");
    // client-go's watch-list sends sendInitialEvents + NotOlderThan + allowWatchBookmarks. Any
    // sendInitialEvents value (even false) requires the match; the match is invalid otherwise.
    let send_initial = flag("sendInitialEvents");
    let msg = match (send_initial, q.get("resourceVersionMatch").map(String::as_str)) {
        (Some(_), Some("NotOlderThan")) | (None, None) => "",
        (Some(_), _) => "sendInitialEvents requires resourceVersionMatch=NotOlderThan",
        (None, Some(_)) => "resourceVersionMatch is only supported with sendInitialEvents",
    };
    if !msg.is_empty() {
        return Err(ApiError::new(400, "Invalid", msg));
    }
    let bookmarks = flag("allowWatchBookmarks") == Some(true);
    let from = match q.get("resourceVersion").map(String::as_str) {
        None | Some("") => 0,
        Some(rv) => {
            rv.parse().map_err(|_| ApiError::new(400, "Invalid", "invalid resourceVersion"))?
        }
    };
    // A watch-list, or a watch from 0 (no client state, so no tombstones needed), scans current
    // state; a watch-list then bookmarks its sync point.
    let list = send_initial == Some(true);
    let initial = list || from == 0;
    // A replacement can filter out the previous definition's tombstones. A fleet
    // stream in another cell compares the platform revision via Tenon-Membership.
    if !initial && (!api.aggregate || api.cell == 0) && from < res.definition_rev {
        return Err(ApiError::expired("resource definition changed"));
    }
    let mut registry = (!api.uid.is_empty()).then(|| api.registry());
    if !api.uid.is_empty() && !api.aggregate && !api.active(&api.uid) {
        return Err(ApiError::expired("tenant registry changed"));
    }
    let mut membership = 0;
    if api.aggregate {
        let (rev, floor) = api.fleet_floor(registry.as_ref().unwrap());
        membership = rev;
        if !initial && from < floor {
            return Err(ApiError::expired("tenant registry changed"));
        }
    }
    if !initial && from < api.store.horizon() {
        return Err(ApiError::expired("too old resource version"));
    }
    // kube caps a watch at 30 minutes; the cap also keeps a huge timeoutSeconds from overflowing.
    let timeout = q.get("timeoutSeconds").and_then(|s| s.parse().ok());
    let deadline = timeout.map(|s: u64| Instant::now() + Duration::from_secs(s.min(1800)));
    // Register before the spawned task scans, so the scan is the only catch-up and later batches
    // are delivered by the hub. The body channel only paces this watch's task (a full one never
    // makes it lag: `QUEUE` buffers for it) and holds its catch-up frames, which are not shared:
    // 64 frames of up to an object's size each.
    let limit = registry
        .as_ref()
        .and_then(|rx| rx.borrow().tenants.get(&api.uid).map(|t| t.throughput.max_watches));
    let slot =
        api.watches.admit(&api.uid, user, limit.unwrap_or(UID_WATCHES)).inspect_err(|_| {
            crate::stats::API_WATCH_FULL.fetch_add(1, Ordering::Relaxed);
        })?;
    let (tx, body) = mpsc::channel(64);
    // Cache subscriptions already carry the builtins of every UID from the start. Count those
    // under the shared subscription, while the fan-out key and scan stay fully scoped.
    let base = format!("{}/{}", res.group, res.plural);
    let scope = match filter.ns.as_str() {
        _ if cache::TYPES.contains(&base.as_str()) => base,
        "" => obj::scoped(&base, &res.tenant),
        ns => format!("{}/{ns}", obj::scoped(&base, &res.tenant)),
    };
    // Starts lagging (the hub sends nothing until the first scan, a rescan from 0/`from`) unless
    // its shard finds that it has nothing to catch up on (`run`).
    let spec = Arc::new(Spec {
        aggregate: api.aggregate.then(|| (api.cell, registry.as_ref().unwrap().clone())),
        partition,
        budget: slot.tenant.budget.clone(),
        full: AtomicBool::new(false),
        res: res.clone(),
        filter,
        rule,
        cbor,
        view,
        list,
        lag: AtomicBool::new(true),
        check: AtomicBool::new(false),
        wake: Notify::new(),
    });
    let typ = TypeSlot(api.store.clone(), scope.clone());
    // Hub batches carry this scope only above `since`: a watch may skip its scan only above it,
    // and not from where streams may have passed a skipped group's events (its scan checks).
    let since = api.store.watch_type(&scope, 1);
    let joined = since.map(|s| join(api, &spec, from, initial, Some(s)));
    let body = RxBody {
        rx: body,
        watches: api.watches.clone(),
        budget: spec.budget.clone(),
        pending: VecDeque::new(),
    };
    // Like kube-apiserver, a failed watch ends with an ERROR event carrying its Status.
    api.spawn_watch(move |api| async move {
        // The first watch of a scope waits for the stream to carry it: registered before, it
        // could not resume, and its scan would collapse changes committed meanwhile (an index
        // row only holds a key's last change), losing events after `from`.
        let (hub, shard, joined) = match joined {
            Some(j) => j,
            None => {
                let since = tokio::select! {
                    _ = tx.closed() => return,
                    r = carried(&api.store, &scope) => r,
                };
                join(&api, &spec, from, initial, since)
            }
        };
        let w = Watch {
            api,
            w: spec,
            tx,
            slot: Arc::new(slot),
            _typ: typ,
            shard,
            jitter: Duration::from_millis(obj::rand64() % STALL.as_millis() as u64),
        };
        // Installed by its shard, which has also decided whether it starts with a scan.
        tokio::select! {
            _ = w.tx.closed() => return,
            _ = joined => (),
        }
        let reset = async {
            if let Some(rx) = &mut registry {
                if w.api.aggregate {
                    let _ = rx.wait_for(|r| r.membership(w.api.cell) != membership).await;
                } else {
                    // A delegated watch uses a platform connection. The proxy's
                    // connection shutdown cannot revoke it on tenant removal.
                    let _ = rx
                        .wait_for(|r| {
                            r.tenants.get(&w.api.uid).is_none_or(|t| {
                                t.cell != w.api.cell
                                    || w.api.oidc.as_ref().is_some_and(|(o, _)| !t.trusts(o))
                            })
                        })
                        .await;
                }
            } else {
                std::future::pending::<()>().await;
            }
        };
        // Unlike timeoutSeconds, expiry must interrupt even an initial scan.
        let expiry = async {
            let exp =
                w.api.oidc.as_ref().map(|o| o.1).or_else(|| w.api.mortise.as_ref().map(|m| m.1));
            if let Some(exp) = exp {
                let now = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
                if let Some(remaining) = Duration::from_secs(exp).checked_sub(now) {
                    tokio::time::sleep(remaining).await;
                }
            } else {
                std::future::pending::<()>().await;
            }
        };
        let result = tokio::select! {
            biased;
            _ = expiry => Err(ApiError::unauthorized("bearer token expired")),
            _ = reset => Err(ApiError::expired("tenant registry changed")),
            e = w.mortise_revoked(), if w.api.mortise.is_some() => Err(e),
            _ = w.tx.closed() => return,
            r = w.run(hub, from, initial, list, bookmarks, deadline) => r,
        };
        if let Err(e) = result {
            // One terminal Status per admitted watch must still fit when data bytes ran out.
            let bytes = encode(w.w.cbor, "ERROR", None, &e.status());
            let tx = w.tx.clone();
            drop(w);
            let _ = send_frame(&tx, bytes, SEND_TIMEOUT).await;
        }
    });
    // client-go refuses to stream "application/cbor" (exactly one item); CBOR watches are an
    // RFC 8742 sequence of one self-delimited tagged item per event.
    let ctype = if cbor { "application/cbor-seq" } else { "application/json" };
    Ok(Response::builder()
        .status(200)
        .header(CONTENT_TYPE, ctype)
        .body(BoxBody::new(body))
        .unwrap())
}

/// Registers a watch from `from` with a hub shard, resuming there if hub batches carry its scope
/// above `since` (else it starts with a scan).
fn join(
    api: &Api,
    spec: &Arc<Spec>,
    from: u64,
    initial: bool,
    since: Option<u64>,
) -> (mpsc::Receiver<Msg>, Member, oneshot::Receiver<()>) {
    let blind = api.store.blind().iter().any(|b| b.1 < from && from <= b.2);
    let resume = since.filter(|&s| !initial && s <= from && !blind).map(|_| from);
    // (A skip may clear before its shard installs it: it then checks first.)
    spec.check.store(resume.is_some(), Ordering::SeqCst);
    api.watches.register(spec.clone(), resume)
}

/// The rev above which hub batches carry `scope` (counted by `watch_type`), once they do; None
/// if they still do not after 5 s.
async fn carried(store: &Store, scope: &str) -> Option<u64> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match store.watch_type(scope, 0) {
            Some(s) => return Some(s),
            None if Instant::now() > until => return None,
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
}

impl Watch {
    async fn mortise_revoked(&self) -> ApiError {
        let (id, _, claims) = self.api.mortise.as_ref().unwrap();
        let assignment = async {
            let period = Duration::from_secs(2);
            loop {
                tokio::time::sleep(period).await;
                let check = super::mortise::live(&self.api, claims);
                if !matches!(tokio::time::timeout(period, check).await, Ok(true)) {
                    return ApiError::unauthorized("Mortise assignment revoked");
                }
            }
        };
        let permissions = async {
            let f = &self.w.filter;
            let pairs = f.equalities();
            let req = crate::authz::Request {
                verb: "watch",
                api_group: &self.w.res.group,
                resource: &self.w.res.plural,
                namespace: &f.ns,
                name: f.name.as_deref(),
                selector_eq: &pairs,
                old: None,
                new: None,
            };
            loop {
                // Arm under the same lock as publication. If the granting
                // selector changed, old deletion-stub semantics may be unsafe.
                let (rbac, changed) = {
                    let c = self.api.cache().read().unwrap();
                    (c.rbac.clone(), c.rbac_changed.clone().notified_owned())
                };
                if !matches!(rbac.check(id, &req), Ok(rule) if rule == self.w.rule) {
                    return ApiError::forbidden("Controller watch grant changed");
                }
                changed.await;
            }
        };
        tokio::select! {
            e = assignment => e,
            e = permissions, if !id.runtime() => e,
        }
    }

    /// Only search the type table when this space's definitions have changed. A
    /// creation revision identifies one definition across all its served versions.
    fn check_definition(&self, seen: &mut u64) -> Result<(), ApiError> {
        let res = &self.w.res;
        if res.definition_rev == 0 {
            return Ok(());
        }
        let c = self.api.definition_cache().read().unwrap();
        if *seen != c.trd_rev {
            *seen = c.trd_rev;
            if !c.resources.iter().any(|r| {
                r.definition_rev == res.definition_rev
                    && r.group == res.group
                    && r.plural == res.plural
                    && r.version == res.version
            }) {
                return Err(ApiError::expired("resource definition changed"));
            }
        }
        Ok(())
    }

    /// Catch up by scanning the index from `cursor`, then follow delivered frames. A watcher that
    /// lags its channel drops queued frames and re-scans from its cursor (or gets 410 below the
    /// horizon).
    async fn run(
        &self,
        mut hub: mpsc::Receiver<Msg>,
        from: u64,
        mut initial: bool,
        list: bool,
        bookmarks: bool,
        deadline: Option<Instant>,
    ) -> Result<(), ApiError> {
        let (lag, wake) = (&self.w.lag, &self.w.wake);
        let mut cursor = if initial { 0 } else { from };
        let mut trd_rev = 0;
        // `end`: owes the initial-events-end bookmark; `poll`: waiting for `hold`; `poll_at`: since when.
        let (mut end, mut poll, mut hold, mut poll_at) = (false, false, 0, None);
        let mut stall_at: Option<Instant> = None;
        let mut next_bookmark = Instant::now() + self.api.server.bookmark;
        // Hub batches carry this type only above `since`: scan at least up to it.
        let Some(since) = carried(&self.api.store, &self._typ.1).await else {
            return Err(ApiError::new(504, "Timeout", "watch stream not ready"));
        };
        // Wait for the requested revision even on a watch-list: NotOlderThan sets
        // a freshness floor, but the scan still enumerates every match from zero.
        self.api.store.fresh(since.max(from)).await?;
        // One timer per watch, re-armed only when its target moves: sleeps created per loop
        // registered and dropped timer entries for every delivered batch, and all watches
        // contended on the timer wheel's lock.
        let (mut tick, mut repoll) = (Instant::now() + TICK, Instant::now());
        let timer = tokio::time::sleep_until(tick);
        tokio::pin!(timer);
        loop {
            if self.w.full.load(Ordering::SeqCst) {
                return Err(busy());
            }
            // Neither events nor bookmarks can come: end with an error the client sees (and
            // relists on) instead of a silent stream. A node-wide stall ends every watch, so each
            // waits its own random extra delay: the relists spread instead of arriving at once.
            let stalled = self.api.store.stalled();
            stall_at = stalled.then(|| stall_at.unwrap_or_else(Instant::now));
            if stall_at.is_some_and(|t| t.elapsed() > self.jitter)
                || poll_at.is_some_and(|t: Instant| t.elapsed() > STALL + self.jitter)
            {
                return Err(ApiError::new(504, "Timeout", "watch stream stalled"));
            }
            self.checked(cursor).await?;
            if lag.load(Ordering::SeqCst) {
                // Everything queued is older than the gap (the hub sends nothing while lagging).
                while hub.try_recv().is_ok() {}
                // Initial watch-list events are paged and written as they are scanned (a
                // bounded per-watch channel), never accumulated into one response, so they
                // do not charge the list-response budget.
                // A client that left ends the scan at once: it may wait seconds for permits and
                // run many rounds without an event to send (and fail).
                let scan = {
                    let _permit = self.catchup().await?;
                    // Stay lagged while queued. Clear before scanning so anything committed
                    // after the scan reads `latest` will be delivered by the hub.
                    lag.store(false, Ordering::SeqCst);
                    if self.w.full.load(Ordering::SeqCst) {
                        return Err(busy());
                    }
                    self.scan(&mut cursor, initial).await?
                };
                let Some(h) = scan else {
                    return Err(ApiError::expired("too old resource version"));
                };
                (hold, end, initial) = (hold.max(h), end || initial && list, false);
            }
            // Like k8s, only send keepalive bookmarks when the client asked for them: `kubectl get
            // -w` does not, and would print a blank row for every event. Watch-list always gets
            // the single initial-events-end bookmark.
            if end || (bookmarks && Instant::now() >= next_bookmark) {
                // The bookmark must not run ahead of what this stream has delivered. The hub
                // enqueues a batch's frames before publishing its watermark, so after draining
                // the channel everything through `mark` is written, unless this watcher lagged
                // (then rescan first; a lag set before `mark` was published is visible here).
                // A key the scan skipped (rewritten above its `latest`) is only delivered by its
                // event at or below `hold`: wait for it.
                let mark = self.shard.mark.load(Ordering::SeqCst);
                while let Ok(evs) = hub.try_recv() {
                    self.deliver(evs, &mut cursor).await?;
                }
                self.checked(cursor).await?;
                if lag.load(Ordering::SeqCst) {
                    continue;
                }
                poll = cursor.max(mark) < hold;
                poll_at = if poll { poll_at.or(Some(Instant::now())) } else { None };
                if !poll {
                    cursor = cursor.max(mark);
                    // The hub and definition cache consume the same stream independently.
                    // Never bookmark past a replacement the cache hasn't observed yet.
                    if self.w.res.definition_rev != 0
                        && (!self.api.aggregate || self.api.cell == 0)
                        && *self.api.cache_rev.borrow() < cursor
                        && !self.api.synced(cursor).await
                    {
                        return Err(ApiError::new(504, "Timeout", "definition cache behind watch"));
                    }
                    self.check_definition(&mut trd_rev)?;
                    let md = json!({});
                    let end_md = json!({"annotations": {"k8s.io/initial-events-end": "true"}});
                    let md = if end { end_md } else { md };
                    self.send("BOOKMARK", stub(&self.w, cursor, md)).await?;
                    next_bookmark =
                        end.then(Instant::now).unwrap_or(next_bookmark) + self.api.server.bookmark;
                    end = false;
                }
            }
            // Wake for the deadline, the next keepalive bookmark, a held bookmark's re-check
            // (`poll`), and at least every `TICK` (stall checks).
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                return Ok(());
            }
            if now >= tick {
                self.check_definition(&mut trd_rev)?;
                tick = now + TICK;
            }
            let mut at = deadline.map_or(tick, |d| d.min(tick));
            if bookmarks && !poll {
                at = at.min(next_bookmark);
            }
            if poll {
                if now >= repoll {
                    repoll = now + POLL;
                }
                at = at.min(repoll);
            }
            if timer.deadline() != at {
                timer.as_mut().reset(at);
            }
            tokio::select! {
                _ = &mut timer => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Ok(());
                    }
                }
                _ = wake.notified() => {}
                m = hub.recv() => match m {
                    Some(evs) => self.deliver(evs, &mut cursor).await?,
                    None => return Ok(()),
                },
            }
        }
    }

    async fn catchup(
        &self,
    ) -> Result<(tokio::sync::SemaphorePermit<'_>, super::fair::Permit<'_>), ApiError> {
        let busy = || ApiError::too_many("watch catch-ups busy");
        let tenant = tokio::time::timeout(crate::node::RETRY, self.slot.tenant.catchups.acquire())
            .await
            .map_err(|_| busy())?
            .unwrap();
        let cell = self
            .api
            .watches
            .limits
            .catchups
            .acquire(&self.api.uid, false)
            .await
            .map_err(|_| busy())?;
        Ok((tenant, cell))
    }

    /// The current state for a watch-list, from data rows rather than the type's whole index:
    /// records at or below `latest`; returns the max rev of one changed after it (the hub still
    /// owes that event, so the caller holds the initial-events-end bookmark for it).
    async fn current(&self, latest: u64) -> Result<u64, ApiError> {
        let prefix = self.w.filter.data_prefix(&self.w.res.type_());
        let end = obj::prefix_end(&prefix);
        // A topology restart rescans from the start; keys already sent must not be sent again.
        let (mut ahead, mut seen) = (0, std::collections::HashSet::new());
        let mut keys = Vec::new();
        let (mut gs, mut e) = self.api.store.topo().await?;
        let deadline = tokio::time::Instant::now() + crate::node::RETRY;
        let (mut i, mut from) = (0, prefix.clone());
        while i < gs.len() {
            let r = page(&self.api.store, &self.slot, gs[i], e, &from, &end).await;
            if matches!(r, Err(ref x) if x.code == 1) {
                if !crate::node::stale(&r, deadline).await {
                    r?;
                }
                (gs, e) = self.api.store.topo().await?;
                (i, from) = (0, prefix.clone());
                continue;
            }
            let (rows, _, _bytes) = r?;
            from = match rows.last() {
                Some((k, _)) if crate::node::core::more(&rows, PAGE) => {
                    [k.as_slice(), &[0]].concat()
                }
                _ => {
                    i += 1;
                    prefix.clone()
                }
            };
            let mut retained = 0;
            let evs = rows.into_iter().filter_map(|(k, v)| {
                let (ns, name) = obj::key_scope(&k)?;
                let r = obj::decode_record(&v)?;
                if r.rev > latest {
                    ahead = ahead.max(r.rev);
                    return None;
                }
                let size = k.len() + 64;
                if !self.w.res.accepts(&r)
                    || !self.w.filter.matches_record(ns, name, &r)
                    || !seen.insert(k)
                {
                    return None;
                }
                retained += size;
                let change =
                    Change { kind: "ADDED", tenant: None, object: Object::Stored(r.raw()?) };
                Some(change.encode(&self.w))
            });
            for b in evs {
                self.write(b).await?;
            }
            if retained > 0 {
                keys.push(self.w.budget.charge(retained)?);
            }
        }
        Ok(ahead)
    }

    /// Replay type-index rows in `(cursor, latest]` and advance `cursor`; None if history is gone,
    /// else the max rev of a record that changed after `latest`.
    async fn scan(&self, cursor: &mut u64, initial: bool) -> Result<Option<u64>, ApiError> {
        let store = &self.api.store;
        let expired = || !initial && store.horizon() > *cursor;
        if expired() {
            return Ok(None);
        }
        let (prefix, shard, shards) = self.rows();
        let wanted = |v: &[u8]| self.wanted(v);
        // Streams may have passed a skipped group's revisions without its events: one this
        // watch would have been sent up to its cursor, and it relists.
        let blind = store.blind().into_iter().filter(|b| b.1 < *cursor && *cursor <= b.2);
        for (g, lo, _) in blind.filter(|_| !initial) {
            if self.passed(g, lo, *cursor).await? {
                return Ok(None);
            }
        }
        // Also cover the cursor: right after a restart `latest` starts at 0, and a scan that
        // ended below the cursor would move it back (old events replayed, bookmarks at 0).
        store.fresh(*cursor).await?;
        let latest = store.latest();
        #[cfg(test)]
        tests::before_scan(latest).await?;
        if initial && self.w.list && shard.is_none() && self.w.aggregate.is_none() {
            let ahead = self.current(latest).await?;
            *cursor = latest;
            return Ok(Some(ahead));
        }
        // Per-group pages k-way merged by rev (`stream::kmerge`): every round emits up to the
        // smallest last rev among full pages and re-scans only those groups above it.
        // No upper bound: a write above `latest` deletes the key's older index entry, so a key
        // whose entry in the window vanished is only visible through its entry above `latest`.
        // The hub (registered before `latest` was read) delivers newer matching states. Check
        // selector exits below before relying on it; the caller holds bookmarks until delivery.
        // Per-group scan state: groups, topology epoch, end of the rev range.
        let ((mut gs, mut e), hi) = (store.topo().await?, obj::with_rev(prefix.clone(), u64::MAX));
        let (mut live, mut from, mut horizon) = (vec![true; gs.len()], *cursor, 0);
        let deadline = tokio::time::Instant::now() + crate::node::RETRY;
        // Max rev of a record that changed after `latest` (its entry in the window is skipped).
        let mut ahead = 0;
        let mut prefetch = initial && self.w.aggregate.is_some();
        loop {
            let n = gs.len();
            let lo = obj::with_rev(prefix.clone(), from + 1);
            let mut js = tokio::task::JoinSet::new();
            for g in (0..n).filter(|&g| live[g]) {
                let (st, lo, hi, id) = (store.clone(), lo.clone(), hi.clone(), gs[g]);
                let slot = self.slot.clone();
                js.spawn(async move { (g, page(&st, &slot, id, e, &lo, &hi).await) });
            }
            let mut pages: Vec<_> = (0..n).map(|_| (vec![], false)).collect();
            let mut charges = Vec::new();
            let mut moved = None;
            while let Some(r) = js.join_next().await {
                let (g, rows) = r.map_err(|e| ApiError::internal(e.to_string()))?;
                // Routed by an older topology epoch: redo this round with the new groups.
                let (rows, h, charge) = match rows {
                    Err(x) if x.code == 1 => {
                        moved = Some(Err(x));
                        continue;
                    }
                    r => r?,
                };
                charges.push(charge);
                horizon = horizon.max(h);
                let full = crate::node::core::more(&rows, PAGE);
                let revs =
                    rows.into_iter().filter_map(|(k, v)| Some((obj::index_rev(&k)?, (k, v))));
                pages[g] = (revs.collect(), full);
            }
            if let Some(r) = moved {
                if !crate::node::stale(&r, deadline).await {
                    r?;
                }
                (gs, e) = store.topo().await?;
                live = vec![true; gs.len()];
                continue;
            }
            let (evs, bound, refill) = stream::kmerge(pages);
            let evs: Vec<_> = evs.into_iter().filter(|e| wanted(&e.1.1)).collect();
            let mut ready = Vec::new().into_iter();
            for (i, chunk) in evs.chunks(READ_BATCH).enumerate() {
                if prefetch && ready.len() == 0 {
                    let batches = self.fleet_reads(&evs[i * READ_BATCH..]).await?;
                    // An oversized lookahead is read again in turn. Stay serial from then on.
                    prefetch = batches.iter().all(Option::is_some);
                    ready = batches.into_iter();
                }
                let (records, _bytes) = match ready.next().flatten() {
                    Some(batch) => batch,
                    None => self.records(data_keys(chunk)).await?,
                };
                for ((rev, (_, v)), rec) in chunk.iter().zip(records) {
                    let (rev, rec) = (*rev, rec.and_then(|v| obj::decode_record(&v)));
                    ahead = ahead.max(rec.as_ref().map_or(0, |r| r.rev)).max(rev);
                    // A key may have left the selector before `latest` and been rewritten
                    // outside it afterwards. The hub omits nonmatch → nonmatch. Relist if
                    // this may hide an exit, whether the index or only the point read raced.
                    if !initial
                        && let Some(r) = rec.as_ref().filter(|r| r.rev > latest)
                        && let Some((ns, name)) = obj::key_scope(obj::index_value(v).2)
                    {
                        // A tombstone carries its previous labels; if they match, the hub
                        // sends the deletion. Stable nonmatching labels exclude a prior hit.
                        let known = self.w.filter.matches_pairs(ns, name, &r.pairs);
                        let safe = match known {
                            Some(true) => true,
                            Some(false) => (1..=*cursor).contains(&r.since),
                            None => self.w.filter.matches_record(ns, name, r),
                        };
                        // A concurrent rewrite may hide a partition exit. A UID
                        // present at the cursor cannot have changed partitions
                        // unless we are routing by a mutable label.
                        let exit = self.w.partition.as_ref().is_some_and(|p| {
                            !p.stable(r, *cursor)
                                && !obj::data_key_parts(obj::index_value(v).2)
                                    .is_some_and(|[uid, ..]| p.includes(uid, r))
                        });
                        if !safe || exit {
                            return Ok(None);
                        }
                    }
                    if rev > latest {
                        continue;
                    }
                    #[cfg(test)]
                    let rec = rec.filter(|_| !tests::SCAN_MISSING.replace(false));
                    let bytes = match self.w.event(rev, v, rec.as_ref(), *cursor, shard, shards) {
                        // Watch-list initial events are the current state: only ADDED, no history.
                        Ok(Some(change)) if !initial || change.kind == "ADDED" => {
                            change.encode(&self.w)
                        }
                        Err(()) if !initial => return Ok(None),
                        _ => continue,
                    };
                    drop(rec);
                    self.write(bytes).await?;
                }
            }
            let Some(b) = bound else { break };
            (live, from) = (refill, b);
        }
        // Tombstones in the window may have been compacted mid-scan: any serving replica's
        // horizon (read after its scan) above the cursor means history is gone.
        if expired() || (!initial && horizon > *cursor) {
            return Ok(None);
        }
        *cursor = latest;
        Ok(Some(ahead))
    }

    /// This watch's index rows, and `event`'s `shard` and `shards`: a selector's shard has rows
    /// of its own (objects of defined types never change theirs).
    fn rows(&self) -> (Vec<u8>, Option<u8>, u64) {
        let (f, typ) = (&self.w.filter, self.w.res.type_());
        let defined = self.w.res.group != obj::BUILTIN_GROUP;
        let eq = |p: &&Pair| p.op == SelectorOp::Eq && p.key == obj::SHARD_LABEL;
        let shard = (f.labels.iter().find(eq))
            .filter(|_| defined)
            .map(|p| obj::shard_byte(Some(&p.values[0])));
        let shards = if defined { f.shards() } else { u64::MAX };
        let prefix = shard.map_or_else(|| obj::type_prefix(&typ), |s| obj::shard_prefix(&typ, s));
        (prefix, shard, shards)
    }

    /// Whether an index row's object is in this watch's scope (others are not read).
    fn wanted(&self, v: &[u8]) -> bool {
        let scope = obj::key_scope(obj::index_value(v).2);
        scope.is_some_and(|(ns, name)| self.w.filter.in_scope(ns, name))
    }

    /// Borrow idle fleet catch-up slots for extra in-flight batches. Never queue for them or
    /// hold them across writes to the client. Each future charges its reply before retaining
    /// it, in its original slot: completion order must not change the revision/record pairing.
    async fn fleet_reads(&self, rows: &[IndexRow]) -> Result<Vec<Option<RecordBatch>>, ApiError> {
        let n = rows.len().div_ceil(READ_BATCH).min(FLEET_BATCHES);
        if n < 2 {
            return Ok(vec![]);
        }
        let Ok(_spare) = self.slot.tenant.catchups.try_acquire_many((n - 1) as u32) else {
            return Ok(vec![]);
        };
        let mut batches: Vec<_> = (0..n).map(|_| None).collect();
        let chunks = rows.chunks(READ_BATCH).zip(&mut batches);
        let reads = chunks.enumerate().map(|(i, (chunk, slot))| {
            Box::pin(async move {
                *slot = self.read_records(data_keys(chunk), i != 0).await?;
                #[cfg(test)]
                if let Some(tx) = tests::READ_PAUSE.with_borrow(Clone::clone) {
                    let (go, wait) = oneshot::channel();
                    let _ = tx.send((i, go));
                    let _ = wait.await;
                }
                Ok(())
            }) as super::Join<'_, ()>
        });
        super::join_all(reads.collect()).await?;
        Ok(batches)
    }

    async fn records(&self, keys: Vec<Vec<u8>>) -> Result<RecordBatch, ApiError> {
        Ok(self.read_records(keys, false).await?.expect("only lookahead can be discarded"))
    }

    async fn read_records(
        &self,
        keys: Vec<Vec<u8>>,
        lookahead: bool,
    ) -> Result<Option<RecordBatch>, ApiError> {
        let records = self.api.store.read_batch(keys, self.w.aggregate.is_some()).await?;
        let bytes = records.iter().flatten().map(Vec::len).sum();
        if lookahead && bytes > PREFETCH_BYTES {
            return Ok(None);
        }
        Ok(Some((records, self.w.budget.charge(bytes)?)))
    }

    /// Whether group g committed at revisions `(lo, to]` a change this watch would have been sent
    /// from `lo`.
    async fn passed(&self, g: u32, lo: u64, to: u64) -> Result<bool, ApiError> {
        let (store, (prefix, shard, shards)) = (&self.api.store, self.rows());
        let hi = obj::with_rev(prefix.clone(), to + 1);
        let deadline = Instant::now() + crate::node::RETRY;
        let mut from = obj::with_rev(prefix.clone(), lo + 1);
        loop {
            let e = store.topo().await?.1;
            let r = page(store, &self.slot, g, e, &from, &hi).await;
            if crate::node::stale(&r, deadline).await {
                continue;
            }
            let (rows, _, _page) = r?;
            let full = crate::node::core::more(&rows, PAGE);
            let last = rows.last().and_then(|r| obj::index_rev(&r.0));
            let rows: Vec<_> = rows.into_iter().filter(|r| self.wanted(&r.1)).collect();
            for chunk in rows.chunks(READ_BATCH) {
                let keys = chunk.iter().map(|(_, v)| obj::index_value(v).2.to_vec());
                let (records, _bytes) = self.records(keys.collect()).await?;
                for ((k, v), rec) in chunk.iter().zip(records) {
                    let rev = obj::index_rev(k).unwrap_or(0);
                    let rec = rec.and_then(|v| obj::decode_record(&v));
                    if !matches!(self.w.event(rev, v, rec.as_ref(), lo, shard, shards), Ok(None)) {
                        return Ok(true);
                    }
                }
            }
            match last.filter(|_| full) {
                Some(r) => from = obj::with_rev(prefix.clone(), r + 1),
                None => return Ok(false),
            }
        }
    }

    /// Once a group came back from a skip (`Spec::check`): a change this watch would see where
    /// streams may have passed it (`Store::blind`), or a skip whose revisions are not known
    /// (`ClusterState::floor`), ends it before it delivers anything past.
    async fn checked(&self, cursor: u64) -> Result<(), ApiError> {
        if !self.w.check.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        let expired = || ApiError::expired("too old resource version");
        if self.api.store.state().is_some_and(|s| s.floor() > cursor) {
            return Err(expired());
        }
        for (g, lo, hi) in self.api.store.blind().into_iter().filter(|b| cursor <= b.2) {
            let _permit = self.catchup().await?;
            if self.passed(g, lo, hi).await? {
                return Err(expired());
            }
        }
        Ok(())
    }
}

impl Spec {
    /// The event for the type-index row at `rev` with value `v` (of shard byte `shard`'s rows,
    /// if given), whose record is now `rec`, if this watch should see one: the object if it
    /// matches, else a DELETED stub, none if it did not match at the cursor (by its labels then
    /// if `Record::since` tells them, else by its shard then: `shards` holds the selector's, a bit
    /// each); a stub is spurious if it never matched in a way these cannot tell. Err: history is
    /// missing or a restricted watcher may have seen an object now outside its rule; a resume
    /// must relist rather than guess or name an object it may not see.
    fn event<'a>(
        &self,
        rev: u64,
        v: &'a [u8],
        rec: Option<&'a Record>,
        cursor: u64,
        shard: Option<u8>,
        shards: u64,
    ) -> Result<Option<Change<'a>>, ()> {
        let (deleted_row, _, dk) = obj::index_value(v);
        if !self.res.tenant.is_empty() {
            // An index row alone cannot attest management or access, even for a DELETED
            // stub. A newer incarnation cannot stand in for an old protected tombstone.
            let r = rec.ok_or(())?;
            if !self.res.accepts(r) || self.filter.lease.is_some() && !r.access.managed() {
                return if r.rev == rev { Ok(None) } else { Err(()) };
            }
        }
        let (tenant, ns, name, included) = if self.aggregate.is_some() {
            let r = rec.ok_or(())?;
            let [uid, _, _, ns, name] = obj::data_key_parts(dk).ok_or(())?;
            if !self.active(uid) {
                return Ok(None);
            }
            let included = self.includes(uid, r);
            // Skip unrelated objects. A cold scan has no prior key to
            // invalidate. On catch-up an unseen replacement or label
            // edit may need a DELETED stub instead. Tombstones lack UIDs.
            if !included
                && (cursor == 0 || self.partition.as_ref().is_some_and(|p| p.stable(r, cursor)))
            {
                return Ok(None);
            }
            (Some(uid), ns, name, included)
        } else {
            let Some((ns, name)) = obj::key_scope(dk) else { return Ok(None) };
            (None, ns, name, true)
        };
        // The point read follows the index scan. A missing live row (e.g. a later delete
        // already compacted) is not a deletion at this revision. Only a tombstone index
        // entry can stand in for an absent record; otherwise a resume must relist.
        if rec.map_or(!deleted_row, |r| r.rev < rev) {
            return Err(());
        }
        let in_rule = || {
            let has = |(k, v): &(String, String)| {
                let ps = rec.map_or(&[][..], |r| &r.pairs);
                ps.iter().any(|p| p.split_once('=') == Some((k.as_str(), v.as_str())))
            };
            self.rule.iter().all(has)
        };
        // Whether it may have matched at the cursor: by its labels then if it has had no others
        // since (or none: it did not exist yet); else by its shard then, this incarnation's if it
        // existed then (an object never changes its shard), else any.
        let labels = rec.filter(|r| (1..=cursor).contains(&r.since));
        let then = rec.filter(|r| r.create_rev <= cursor);
        let among = |s: u8| shards.checked_shr(s.into()).is_some_and(|m| m & 1 == 1);
        let seen = match labels.and_then(|r| self.filter.matches_pairs(ns, name, &r.pairs)) {
            Some(m) => m,
            None if shards == u64::MAX => true, // Includes builtins, which may have no shard.
            None => then.map_or(shards != 0, |r| among(obj::record_shard(r))),
        };
        Ok(match rec {
            // Changed after this row: its newer row comes later (or above `latest`: the hub's),
            // unless it was created again in another shard.
            Some(r) if r.rev > rev && shard.is_none_or(|s| s == obj::record_shard(r)) => None,
            // Like the hub's and lists' filter: on the record, without parsing its object.
            Some(r) if included && self.filter.matches_record(ns, name, r) => {
                let kind = added(r.create_rev > cursor);
                let object = Object::Stored(r.raw().expect("matched a full record"));
                Some(Change { kind, tenant, object })
            }
            // Never matched: the watcher has nothing to delete.
            _ if !seen => None,
            _ if in_rule() => {
                // For an exit the old labels are unknown. Invalidate the key
                // without attaching the new partition's routing information.
                let pairs = rec.filter(|_| included).map_or(&[][..], |r| &r.pairs);
                let object = Object::Stub { ns, name, rev, pairs };
                Some(Change { kind: "DELETED", tenant, object })
            }
            _ => return Err(()),
        })
    }
}

impl Watch {
    async fn deliver(&self, evs: Msg, cursor: &mut u64) -> Result<(), ApiError> {
        let (one, many) = match evs {
            Msg::One(rev, bytes) => (Some((rev, bytes)), Vec::new()),
            Msg::Many(v) => (None, v),
        };
        self.checked(*cursor).await?;
        for (rev, bytes) in one.into_iter().chain(many) {
            if rev > *cursor {
                // A hub or replay frame carries its original charge into the body channel.
                send_frame(&self.tx, bytes, SEND_TIMEOUT).await?;
                *cursor = rev;
            }
        }
        Ok(())
    }

    async fn send(&self, typ: &str, object: Value) -> Result<(), ApiError> {
        self.write(encode(self.w.cbor, typ, None, &object)).await
    }

    async fn write(&self, bytes: Bytes) -> Result<(), ApiError> {
        if self.w.full.load(Ordering::SeqCst) {
            return Err(busy());
        }
        send_frame(&self.tx, self.w.budget.buffer(bytes)?, SEND_TIMEOUT).await
    }
}

/// Enqueue a frame for the client, ending the watch if it stops reading: a full body channel
/// would otherwise hold the watch task (and its registration and buffers) forever.
async fn send_frame(tx: &Tx, bytes: Bytes, within: Duration) -> Result<(), ApiError> {
    let closed = |_| ApiError::internal("watch closed");
    match tokio::time::timeout(within, tx.send(bytes)).await {
        Ok(r) => r.map_err(closed),
        Err(_) => Err(ApiError::new(504, "Timeout", "watch client stopped reading")),
    }
}

struct RxBody {
    rx: mpsc::Receiver<Bytes>,
    watches: Hub,
    budget: Arc<Budget>,
    pending: VecDeque<Bytes>,
}

impl Body for RxBody {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if let Some(b) = this.pending.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        let first = match this.rx.poll_recv(cx) {
            Poll::Ready(Some(b)) => b,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => return Poll::Pending,
        };
        let fanout =
            this.watches.shards.iter().map(|s| s.load.load(Ordering::Relaxed)).sum::<usize>()
                >= FANOUT;
        // Coalesce only small frames, and charge the new allocation before releasing the old
        // ones. If it would exceed the budget just return the original frames in order.
        if fanout {
            let mut n = first.len();
            const MAX: usize = 64 << 10;
            while n < MAX
                && let Ok(next) = this.rx.try_recv()
            {
                n += next.len();
                this.pending.push_back(next);
            }
            if n <= MAX
                && !this.pending.is_empty()
                && let Ok(charge) = this.budget.charge(n + 64)
            {
                let mut out = BytesMut::with_capacity(n);
                out.extend_from_slice(&first);
                for b in this.pending.drain(..) {
                    out.extend_from_slice(&b);
                }
                return Poll::Ready(Some(Ok(Frame::data(charged(out.freeze(), charge)))));
            }
        }
        Poll::Ready(Some(Ok(Frame::data(first))))
    }
}

/// One catch-up page of group g (`Store::scan_group`), under the user's and the process's scan
/// permits if reads may be remote. A leader over its peer budget answers 429: back off (without
/// the permit), do not end the watch; each group's retries get their own deadline.
async fn page(
    st: &Store,
    slot: &Slot,
    g: u32,
    e: u64,
    lo: &[u8],
    hi: &[u8],
) -> Result<(crate::node::Rows, u64, Charge), ApiError> {
    let (mut backoff, at) = (10, Instant::now() + crate::node::RETRY);
    loop {
        let tenant = tokio::time::timeout_at(at, slot.tenant.scans.acquire())
            .await
            .map_err(|_| ApiError::too_many("tenant watch scans busy"))?
            .unwrap();
        let permit = match st.peers() {
            true => Some(scan_permit(&SCANS, slot, at).await?),
            false => None,
        };
        let r = st.scan_group(g, e, lo, hi, PAGE).await;
        #[cfg(test)]
        let r = match tests::SCAN_ERR.replace(0) {
            0 => r,
            c => r.and(Err(ApiError::new(c, "Injected", "injected"))),
        };
        drop((permit, tenant));
        match r {
            Err(x) if x.code == 429 => {
                tokio::time::sleep(Duration::from_millis(backoff)).await;
                if Instant::now() >= at {
                    return Err(x);
                }
                backoff = (backoff * 2).min(500);
            }
            r => {
                let (rows, h) = r?;
                let n = rows.iter().map(|(k, v)| k.len() + v.len() + 64).sum();
                return Ok((rows, h, slot.tenant.budget.charge(n)?));
            }
        }
    }
}

/// A user's and the process's catch-up scan permits, queued round-robin by UID.
async fn scan_permit<'a>(
    scans: &'a super::fair::Class,
    slot: &'a Slot,
    at: tokio::time::Instant,
) -> Result<(OwnedSemaphorePermit, super::fair::Permit<'a>), ApiError> {
    let both = async {
        (slot.user.clone().acquire_owned().await, scans.acquire(&slot.tenant.uid, false).await)
    };
    match tokio::time::timeout_at(at, both).await {
        Ok((Ok(u), Ok(s))) => Ok((u, s)),
        _ => Err(ApiError::too_many("watch catch-up scans busy")),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api_watch.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/api_watch_response.rs"]
mod response_tests;

pub(super) mod cache {
    //! Caches derived from the committed event stream: type table, RBAC and namespaces.
    //! The commit actor never reads other keys. API-layer admission and policy reads use these
    //! in-memory snapshots, which a single task updates from committed events. Writes wait for the
    //! cache revision so reads on the same node observe their own writes.

    use crate::api::Identity;
    use crate::authn::Registry;
    use crate::authz::Rbac;
    use crate::error::ApiError;
    use crate::node::{self, Committed, Event, Store};
    use crate::obj::{self, Ctx, Key, Op, Record, Resource};
    use serde_json::Value;
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::future::Future;
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Duration;
    use tokio::sync::{Notify, broadcast, watch};
    use tokio::task::JoinSet;
    use tokio::time::Instant;

    pub const TYPES: [&str; 5] =
        [obj::TRD_TYPE, obj::ROLE_TYPE, obj::BINDING_TYPE, obj::NAMESPACE_TYPE, obj::TENANT_TYPE];

    /// Creation revision and object by type and name. A TRD keeps its revision across edits.
    type Objects = HashMap<&'static str, HashMap<String, (u64, Value)>>;
    #[derive(Default)]
    struct Cache {
        spaces: HashMap<String, Objects>,
        /// A leader scan can run ahead of the stream, including on a tombstone.
        seen: u64,
    }

    /// What API requests read, rebuilt from the cache after each batch that changes it.
    #[derive(Default)]
    pub struct Snapshot {
        /// The first complete scan and replay for this cell have been published.
        pub ready: bool,
        tenants: HashMap<String, Shared>,
        pub registry: Option<watch::Sender<Arc<Registry>>>,
        inflight: Option<crate::api::fair::Classes>,
        storage: node::StorageGates,
        pub terminating: Arc<HashMap<String, Value>>,
        pub registry_rev: u64,
        pub resources: Arc<Vec<Arc<Resource>>>,
        pub rbac: Arc<Rbac>,
        pub(super) rbac_changed: Arc<Notify>,
        pub namespaces: Arc<HashMap<String, Value>>,
        /// Revision of the newest change to these objects (a forward's `auth_rev`).
        pub rev: u64,
        // Only the platform owns the other cell roots and the tenant work queue.
        cells: HashMap<u32, Shared>,
        tenant_gc: Option<Box<[Arc<Queue>; TENANT_LANES]>>,
        // Local metadata can arrive before registration or the first request on this node.
        // Until `child` adopts it, drop this snapshot when the metadata disappears.
        early: HashMap<String, Shared>,
        pub(in crate::api) trd_rev: u64,
    }

    pub type Shared = Arc<RwLock<Snapshot>>;

    fn builtins(uid: &str) -> Vec<Arc<Resource>> {
        let mut resources = obj::builtin_resources();
        if !uid.is_empty() {
            resources.retain(|r| r.type_() != obj::TENANT_TYPE);
            for r in &mut resources {
                r.tenant = uid.to_owned();
            }
        }
        resources.into_iter().map(Arc::new).collect()
    }

    fn new_child(uid: &str) -> Shared {
        let resources = Arc::new(builtins(uid));
        Arc::new(RwLock::new(Snapshot { resources, ..Snapshot::default() }))
    }

    /// The caller has already checked the registration and cell. A request or local commit
    /// can beat the platform's notification; all three must install the same child.
    pub fn child(shared: &Shared, uid: &str) -> Shared {
        if let Some(c) = shared.read().unwrap().tenants.get(uid) {
            return c.clone();
        }
        let mut root = shared.write().unwrap();
        let early = root.early.remove(uid);
        root.tenants
            .entry(uid.to_owned())
            .or_insert_with(|| early.unwrap_or_else(|| new_child(uid)))
            .clone()
    }

    #[derive(Default)]
    struct Changed {
        trds: HashSet<String>,
        replaced: bool,
        rbac: bool,
        namespaces: HashSet<String>,
        finished: Vec<String>,
        /// Both UIDs when a name is deleted and recreated within one publish.
        tenants: HashMap<String, String>,
    }

    type Changes = HashMap<String, Changed>;

    impl Cache {
        fn apply(&mut self, batch: &Committed, rev: u64, changes: &mut Changes) {
            for ev in batch.events.iter().filter(|e| e.rev > rev) {
                let k = &ev.key;
                let Some(typ) = cached_type(k) else { continue };
                let space = self.spaces.entry(k.tenant.clone()).or_default();
                let objs = space.entry(typ).or_default();
                let new = ev.new.object();
                let old = match new {
                    Some(o) => objs.insert(k.name.clone(), (ev.new.create_rev, o.clone())),
                    None => objs.remove(&k.name),
                }
                .map(|(_, o)| o);
                let changed = changes.entry(k.tenant.clone()).or_default();
                // A platform tombstone can evict the child before the local deletion
                // arrives. Cancel even on a standby that no longer has its snapshot.
                if matches!(typ, obj::NAMESPACE_TYPE | obj::TRD_TYPE)
                    && let Some(o) = old.as_ref().filter(|o| terminating(o))
                    && let Some(id) = o["metadata"]["uid"].as_str()
                    && new.is_none_or(|o| o["metadata"]["uid"] != id)
                {
                    changed.finished.push(id.to_owned());
                }
                match typ {
                    obj::TRD_TYPE => {
                        changed.trds.insert(k.name.clone());
                        changed.replaced |= old.is_some();
                    }
                    obj::NAMESPACE_TYPE => {
                        changed.namespaces.insert(k.name.clone());
                    }
                    obj::TENANT_TYPE => {
                        for o in old.as_ref().into_iter().chain(new) {
                            if let Some(uid) = o["metadata"]["uid"].as_str() {
                                changed.tenants.insert(uid.to_owned(), k.name.clone());
                            }
                        }
                    }
                    _ => changed.rbac = true,
                }
                if objs.is_empty() {
                    space.remove(typ);
                    if space.is_empty() {
                        self.spaces.remove(&k.tenant);
                    }
                }
                self.seen = self.seen.max(ev.rev);
            }
        }
    }

    fn tenant_cell(o: &Value) -> u32 {
        o["spec"]["cell"].as_u64().unwrap_or_default() as u32
    }

    fn terminating(o: &Value) -> bool {
        !o["metadata"]["deletionTimestamp"].is_null()
    }

    /// Only a request, local metadata or a pending cleanup needs a child snapshot. In
    /// particular, booting another cell doesn't have to walk every idle registration.
    fn attach(platform: &Shared, cell: u32, local: &Shared) {
        let mut root = platform.write().unwrap();
        root.cells.insert(cell, local.clone());
        for (uid, o) in root.terminating.iter() {
            if tenant_cell(o) == cell {
                child(local, uid);
            }
        }
    }

    fn registrations(shared: &Shared, cache: &Objects, rev: u64, changed: Option<&Changed>) {
        let tx = shared.read().unwrap().registry.clone().unwrap();
        let objects = cache.get(obj::TENANT_TYPE);
        let old = tx.borrow().clone();
        let each = || objects.into_iter().flat_map(HashMap::values).map(|(_, o)| o);
        let get = |uid: &str, name: &str| {
            objects?.get(name).map(|(_, o)| o).filter(|o| o["metadata"]["uid"] == uid)
        };
        let mut registry = match changed {
            Some(c) => {
                Registry::build(c.tenants.iter().filter_map(|(uid, name)| get(uid, name)), &old)
            }
            None => Registry::build(each(), &old),
        };
        let mut root = shared.write().unwrap();
        // Publish once per policy change, including removal. A queued request
        // or a transaction waiting for its body may outlive this registration.
        {
            let configure = |uid: &String| {
                let before = old.tenants.get(uid).map(|t| t.throughput).unwrap_or_default();
                let now = registry.tenants.get(uid).map(|t| t.throughput).unwrap_or_default();
                if before != now
                    && let Some(classes) = &root.inflight
                {
                    classes[0].0.configure(uid, now.max_reads_in_flight, now);
                    classes[1].0.configure(uid, now.max_writes_in_flight, now);
                }
                root.storage.configure(uid, before, now);
            };
            if let Some(c) = changed {
                c.tenants.keys().for_each(configure);
            } else {
                registry.tenants.keys().for_each(configure);
                old.tenants
                    .keys()
                    .filter(|u| !registry.tenants.contains_key(*u))
                    .for_each(configure);
            }
        }
        let Snapshot { cells, tenant_gc, terminating: ending, .. } = &mut *root;
        let queues = tenant_gc.as_ref().unwrap();
        let queue =
            |uid: &str| &queues[xxhash_rust::xxh3::xxh3_64(uid.as_bytes()) as usize % queues.len()];
        let pending = Arc::make_mut(ending);
        let mut updates = Vec::new();
        let mut change = |uid: &str, cell: u32, add: bool| {
            let local = if cell == 0 { Some(shared) } else { cells.get(&cell) };
            if let Some(local) = local {
                updates.push((local.clone(), uid.to_owned(), add));
            }
        };
        if let Some(changed) = changed {
            for (uid, name) in &changed.tenants {
                let before = old
                    .tenants
                    .get(uid)
                    .map(|t| t.cell)
                    .or_else(|| pending.get(uid).map(tenant_cell));
                let now = get(uid, name);
                if let Some(o) = now.filter(|o| terminating(o)) {
                    if pending.insert(uid.clone(), o.clone()).is_none() {
                        change(uid, tenant_cell(o), true);
                    }
                    queue(uid).track("", obj::TENANT_TYPE, o);
                } else if pending.remove(uid).is_some() {
                    queue(uid).cancel(uid);
                }
                if now.is_none()
                    && let Some(cell) = before
                {
                    change(uid, cell, false);
                }
            }
        } else {
            for q in queues.iter() {
                q.clear();
            }
            let prior = std::mem::take(pending);
            for o in each().filter(|o| terminating(o)) {
                if let Some(uid) = o["metadata"]["uid"].as_str() {
                    pending.insert(uid.to_owned(), o.clone());
                    queue(uid).track("", obj::TENANT_TYPE, o);
                }
            }
            for (uid, cell) in old
                .tenants
                .iter()
                .map(|(u, t)| (u, t.cell))
                .chain(prior.iter().map(|(u, o)| (u, tenant_cell(o))))
            {
                if !registry.tenants.contains_key(uid) && !pending.contains_key(uid) {
                    change(uid, cell, false);
                }
            }
            for (uid, o) in pending.iter() {
                change(uid, tenant_cell(o), true);
            }
        }
        root.registry_rev = rev;
        drop(old);
        if let Some(c) = changed {
            // Policy edits are visible to every borrow, but only invalidation
            // needs to wake all open mTLS connections and scoped watches.
            tx.send_if_modified(|r| Arc::make_mut(r).update(c.tenants.keys(), registry, rev));
        } else {
            registry.reset = rev;
            tx.send_replace(Arc::new(registry));
        }
        drop(root);
        // Don't nest the platform lock and a serving cell's lock. The registry is already
        // visible, so a concurrent first request can use `child` while this catches up.
        for (local, uid, add) in updates {
            if add {
                child(&local, &uid);
            } else {
                local.write().unwrap().tenants.remove(&uid);
            }
        }
    }

    fn publish(cache: &Cache, shared: &Shared, queue: &Queue, rev: u64, changes: Option<&Changes>) {
        let empty = Objects::new();
        let apply = |uid: &str, changed| {
            let objs = cache.spaces.get(uid).unwrap_or(&empty);
            let space = if uid.is_empty() {
                shared.clone()
            } else {
                let mut root = shared.write().unwrap();
                if let Some(c) = root.tenants.get(uid) {
                    c.clone()
                } else if objs.is_empty() {
                    let Some(c) = root.early.remove(uid) else { return };
                    c
                } else {
                    root.early.entry(uid.to_owned()).or_insert_with(|| new_child(uid)).clone()
                }
            };
            update(uid, objs, &space, queue, rev, changed);
        };
        if let Some(changes) = changes {
            for (uid, changed) in changes {
                for id in &changed.finished {
                    queue.cancel(id);
                }
                apply(uid, Some(changed));
            }
        } else {
            queue.clear();
            apply("", None);
            // A reset must also clear children whose last local object disappeared in the gap.
            let tenants: Vec<_> = {
                let mut root = shared.write().unwrap();
                root.early.retain(|uid, _| cache.spaces.contains_key(uid));
                root.tenants.keys().cloned().collect()
            };
            for uid in tenants.iter().filter(|u| !cache.spaces.contains_key(*u)) {
                apply(uid, None);
            }
            for uid in cache.spaces.keys().filter(|u| !u.is_empty()) {
                apply(uid, None);
            }
        }
        if changes.is_none_or(|c| c.get("").is_some_and(|c| !c.tenants.is_empty()))
            && shared.read().unwrap().registry.is_some()
        {
            registrations(
                shared,
                cache.spaces.get("").unwrap_or(&empty),
                rev,
                changes.and_then(|c| c.get("")),
            );
        }
    }

    fn update(
        uid: &str,
        cache: &Objects,
        shared: &Shared,
        queue: &Queue,
        rev: u64,
        changed: Option<&Changed>,
    ) {
        let each = |t| cache.get(t).into_iter().flat_map(HashMap::values);
        let definitions: Vec<_> = match changed {
            Some(c) => {
                c.trds.iter().filter_map(|name| cache.get(obj::TRD_TYPE)?.get(name)).collect()
            }
            None => each(obj::TRD_TYPE).collect(),
        };
        let mut compiled = Vec::new();
        for (created, t) in &definitions {
            for mut r in obj::resources_from_trd(t).into_iter().flatten() {
                r.definition_rev = *created;
                r.tenant = uid.to_owned();
                compiled.push(Arc::new(r));
            }
        }
        let rbac = changed.is_none_or(|c| c.rbac).then(|| {
            let roles: Vec<Value> = each(obj::ROLE_TYPE).map(|(_, o)| o.clone()).collect();
            let bindings: Vec<Value> = each(obj::BINDING_TYPE).map(|(_, o)| o.clone()).collect();
            Arc::new(Rbac::new(&roles, &bindings))
        });
        let mut cur = shared.write().unwrap();
        cur.rev = rev;
        if let Some(rbac) = rbac {
            cur.rbac = rbac;
            cur.rbac_changed.notify_waiters();
        }
        if changed.is_none_or(|c| !c.trds.is_empty()) {
            cur.trd_rev = rev;
            if let Some(c) = changed {
                let resources = Arc::make_mut(&mut cur.resources);
                if c.replaced {
                    resources.retain(|r| {
                        r.group == obj::BUILTIN_GROUP
                            || !c.trds.contains(&format!("{}.{}", r.plural, r.group))
                    });
                }
                resources.extend(compiled);
            } else {
                let mut resources = builtins(uid);
                resources.extend(compiled);
                cur.resources = Arc::new(resources);
            }
            // Continue serving all versions for reads, deletes and object finalizer removal.
            // Schedule after installing their index context, including on startup and reset.
            for (_, o) in definitions {
                queue.track(uid, obj::TRD_TYPE, o);
            }
        }
        if let Some(c) = changed {
            for name in &c.namespaces {
                let ns = Arc::make_mut(&mut cur.namespaces);
                if let Some((_, o)) = cache.get(obj::NAMESPACE_TYPE).and_then(|m| m.get(name)) {
                    ns.insert(name.clone(), o.clone());
                    queue.track(uid, obj::NAMESPACE_TYPE, o);
                } else {
                    ns.remove(name);
                }
            }
        } else {
            cur.namespaces = Arc::new(
                cache
                    .get(obj::NAMESPACE_TYPE)
                    .into_iter()
                    .flatten()
                    .map(|(name, (_, o))| (name.clone(), o.clone()))
                    .collect(),
            );
            for o in cur.namespaces.values() {
                queue.track(uid, obj::NAMESPACE_TYPE, o);
            }
        }
    }

    async fn scan(store: &Store) -> Result<Cache, ApiError> {
        let mut cache = Cache::default();
        let topo = store.topo().await?;
        let epoch = topo.1;
        // The reserved tenon.io/ prefix covers both platform and tenant builtins.
        // Scan it once per group with the same bounded read-ahead as LIST.
        let lo = obj::type_data_prefix(obj::BUILTIN_GROUP);
        let mut pages = store.pages(&lo, &lo, &obj::prefix_end(&lo), 512, topo);
        while let Some((_, rows, _)) = pages.next(usize::MAX).await? {
            for (k, v) in rows {
                let r =
                    obj::decode_record(&v).ok_or_else(|| ApiError::internal("bad cache record"))?;
                cache.seen = cache.seen.max(r.rev);
                if let Some(o) = r.object()
                    && let Some(k) = obj::parse_data_key(&k)
                    && let Some(typ) = cached_type(&k)
                {
                    let space = cache.spaces.entry(k.tenant).or_default();
                    space.entry(typ).or_default().insert(k.name, (r.create_rev, o.clone()));
                }
            }
        }
        if store.topo().await?.1 != epoch {
            return Err(node::core::stale());
        }
        Ok(cache)
    }

    /// Scan the tenon.io objects at startup and after a stream gap. Don't publish a partial cache.
    async fn load(store: &Store) -> Cache {
        let mut backoff = Duration::from_millis(100);
        loop {
            match scan(store).await {
                Ok(cache) => return cache,
                Err(e) => eprintln!("tenon: cache scan: {e}; retrying"),
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(1));
        }
    }

    /// Replay batches retained while a scan runs, and their estimated payload bytes.
    /// The byte figure counts decoded keys, record headers, label pairs and old/new raw JSON (the
    /// serialized length `Record::raw` already has): it is a retained-payload estimate, not a strict
    /// heap bound (allocator slack and spare `Vec` capacity are not counted). A batch that alone
    /// exceeds it is not retained; `live` restarts the scan instead, so it cannot pin a huge object
    /// and a partial cache is never returned.
    const REPLAY_BATCHES: usize = 1024;
    const REPLAY_BYTES: usize = 64 << 20;

    fn cached_type(key: &Key) -> Option<&'static str> {
        let parts = (key.group.as_str(), key.plural.as_str());
        TYPES.into_iter().find(|t| t.split_once('/') == Some(parts))
    }

    /// Drops events for types the cache does not consume before they consume replay budget.
    /// Returns the original batch when every event is relevant; otherwise a batch with the same
    /// watermark and the relevant events in order (empty when none, so it coalesces as a mark).
    fn cache_only(b: Arc<Committed>) -> Arc<Committed> {
        if b.events.iter().all(|e| cached_type(&e.key).is_some()) {
            return b;
        }
        let events = b
            .events
            .iter()
            .filter(|e| cached_type(&e.key).is_some())
            .map(|e| Event {
                rev: e.rev,
                key: e.key.clone(),
                old: e.old.clone(),
                new: e.new.clone(),
            })
            .collect();
        Arc::new(Committed { events, watermark: b.watermark, reset: b.reset, skipped: b.skipped })
    }

    struct Replay {
        batches: VecDeque<Arc<Committed>>,
        bytes: usize,
        max_batches: usize,
        max_bytes: usize,
    }

    impl Replay {
        fn new() -> Self {
            Self::with_limits(REPLAY_BATCHES, REPLAY_BYTES)
        }

        fn with_limits(max_batches: usize, max_bytes: usize) -> Self {
            Self { batches: VecDeque::new(), bytes: 0, max_batches, max_bytes }
        }

        /// Buffers `b`, or returns false when it would exceed either bound (the scan must restart).
        /// Successive watermark-only batches coalesce: the merger emits those every tick, and letting
        /// them fill the count bound would make a slow scan lag and rescan without any real change.
        fn push(&mut self, b: Arc<Committed>) -> bool {
            debug_assert!(!b.reset && !b.skipped, "reset batches restart, they are not replayed");
            let b = cache_only(b);
            if b.events.is_empty()
                && let Some(last) = self.batches.back_mut()
                && last.events.is_empty()
            {
                if b.watermark > last.watermark {
                    *last = Arc::new(Committed {
                        events: Vec::new(),
                        watermark: b.watermark,
                        reset: false,
                        skipped: false,
                    });
                }
                return true;
            }
            let bytes = replay_bytes(&b);
            if self.batches.len() >= self.max_batches
                || self.bytes.saturating_add(bytes) > self.max_bytes
            {
                return false;
            }
            self.bytes += bytes;
            self.batches.push_back(b);
            true
        }

        fn into_batches(self) -> VecDeque<Arc<Committed>> {
            self.batches
        }
    }

    /// Estimated retained payload of one batch (see `REPLAY_BYTES`).
    fn replay_bytes(b: &Committed) -> usize {
        let record = |r: &Record| {
            std::mem::size_of::<Record>()
                + r.pairs.iter().map(String::len).sum::<usize>()
                + r.raw().map_or(0, |o| o.raw().len())
        };
        b.events
            .iter()
            .map(|e| {
                std::mem::size_of::<Event>()
                    + e.key.group.len()
                    + e.key.tenant.len()
                    + e.key.plural.len()
                    + e.key.ns.len()
                    + e.key.name.len()
                    + e.old.as_ref().map_or(0, record)
                    + record(&e.new)
            })
            .sum()
    }

    enum Follow {
        Ready(u64, Cache, VecDeque<Arc<Committed>>),
        /// Reset, lag or replay overflow: restart the scan.
        Restart,
        Closed,
    }

    /// Receives events while `scan` runs. Returns only a complete scan: the caller applies the
    /// buffered batches after it. A reset, lag or full replay buffer drops the scan and restarts.
    async fn follow(
        rev: u64,
        events: &mut broadcast::Receiver<Arc<Committed>>,
        scan: impl Future<Output = Cache>,
    ) -> Follow {
        let mut replay = Replay::new();
        let mut scan = std::pin::pin!(scan);
        loop {
            tokio::select! {
                cache = &mut scan => return Follow::Ready(rev, cache, replay.into_batches()),
                b = events.recv() => match b {
                    Ok(b) if !b.reset && !b.skipped => if !replay.push(b) { return Follow::Restart },
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => return Follow::Restart,
                    Err(broadcast::error::RecvError::Closed) => return Follow::Closed,
                },
            }
        }
    }

    /// A paged scan isn't a snapshot. Replay through its last observed revision (even a
    /// tombstone) before publishing anything, so older batches cannot resurrect a registration
    /// or temporarily restore an old policy. A gap during catch-up invalidates the scan too.
    async fn live(
        store: &Store,
        events: &mut broadcast::Receiver<Arc<Committed>>,
    ) -> Option<(u64, Cache)> {
        'scan: loop {
            let rev = store.latest();
            let (mut rev, mut cache, mut buf) = match follow(rev, events, load(store)).await {
                Follow::Ready(rev, cache, buf) => (rev, cache, buf),
                Follow::Restart => continue,
                Follow::Closed => return None,
            };
            let hold = store.latest().max(cache.seen);
            while !buf.is_empty() || rev < hold {
                let b = match buf.pop_front() {
                    Some(b) => b,
                    None => match events.recv().await {
                        Ok(b) if !b.reset && !b.skipped => b,
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue 'scan,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    },
                };
                cache.apply(&b, rev, &mut Changes::new());
                rev = rev.max(b.watermark);
            }
            return Some((rev, cache));
        }
    }

    /// Load the caches, keep them following the committed stream and start the namespace controller.
    /// Returns the snapshot and the revision the cache has applied.
    pub async fn start(
        tasks: &mut JoinSet<()>,
        store: &Store,
        cell: u32,
        platform: Option<Shared>,
        inflight: Option<crate::api::fair::Classes>,
    ) -> (Shared, watch::Receiver<u64>) {
        let shared = Shared::default();
        let queue = Arc::<Queue>::default();
        if let Some(platform) = &platform {
            attach(platform, cell, &shared);
        } else {
            let mut root = shared.write().unwrap();
            root.registry = Some(watch::channel(Arc::default()).0);
            root.inflight = inflight;
            root.tenant_gc = Some(Box::default());
        }
        {
            let mut root = platform.as_ref().unwrap_or(&shared).write().unwrap();
            let Snapshot { registry, storage, .. } = &mut *root;
            store.attach_gates(storage, &registry.as_ref().unwrap().borrow());
        }
        let (rev_tx, rev_rx) = watch::channel(0);
        let (store, out) = (store.weak(), shared.clone());
        let (loaded, wait) = tokio::sync::oneshot::channel();
        tasks.spawn(async move {
            // Subscribe before the scan so every change is scanned or replayed. Only
            // the platform registry is required before accepting TLS connections.
            let mut events = store.subscribe();
            store.recovered().await;
            let Some((mut rev, mut cache)) = live(&store, &mut events).await else { return };
            publish(&cache, &shared, &queue, rev, None);
            rev_tx.send_replace(rev);
            shared.write().unwrap().ready = true;
            let mut cleanup = JoinSet::new();
            spawn_controller(
                &mut cleanup,
                Arc::from([(store.clone(), shared.clone())]),
                queue.clone(),
                cell,
            );
            let _ = loaded.send(());
            let (mut changed, mut deferred) = (Changes::new(), 0);
            loop {
                match events.recv().await {
                    Ok(b) if !b.reset && !b.skipped => {
                        cache.apply(&b, rev, &mut changed);
                        rev = rev.max(b.watermark);
                        // Coalesce a bounded burst; advance the published watermark only with
                        // its changes, including when the last batch is a watermark alone.
                        if !changed.is_empty() {
                            if deferred < 64 && !events.is_empty() {
                                deferred += 1;
                                continue;
                            }
                            publish(&cache, &shared, &queue, cache.seen, Some(&changed));
                        }
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        let Some(l) = live(&store, &mut events).await else {
                            return;
                        };
                        (rev, cache) = l;
                        publish(&cache, &shared, &queue, rev, None);
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
                changed.clear();
                deferred = 0;
                rev_tx.send_if_modified(|r| {
                    if *r < rev {
                        *r = rev;
                        true
                    } else {
                        false
                    }
                });
            }
        });
        if cell == 0 {
            let _ = wait.await;
        }
        (out, rev_rx)
    }

    // One turn reads at most one group page, including unrelated rows and tombstones, and
    // submits at most this many writes. Large and sparse jobs yield to the next job every turn.
    const CLEANUP_PAGE: usize = 32;
    const TENANT_LANES: usize = 4;
    const RETRY: Duration = Duration::from_millis(100);

    #[derive(Default)]
    struct Pass {
        epoch: u64,
        unlocked: bool,
        trd_rev: u64,
        resource: usize,
        cursor: Vec<u8>,
        found: bool,
        definitions: bool,
        saw_definition: bool,
    }

    enum Cascade {
        Namespace,
        /// All namespaces of this single scoped storage type (one prefix across versions).
        Definition(String),
        /// Only a whole tenant can cross cells and bypass instance finalizers.
        Tenant(u32),
    }

    struct Job {
        parent: Key,
        rev: u64,
        uid: String,
        cascade: Cascade,
        pass: Pass,
    }

    #[derive(Default)]
    struct Pending {
        /// None while a page is in flight. A cancellation or rescan during that page wins.
        due: HashMap<String, Option<Instant>>,
        jobs: BTreeMap<(Instant, String), Job>,
    }

    impl Pending {
        fn schedule(&mut self, job: Job, delay: Duration) {
            let at = Instant::now() + delay;
            self.due.insert(job.uid.clone(), Some(at));
            self.jobs.insert((at, job.uid.clone()), job);
        }
    }

    /// All replicas keep just the unfinished cascades, incrementally from cache publication.
    /// A standby can take over without listing namespaces or waiting for another commit.
    #[derive(Default)]
    struct Queue {
        pending: Mutex<Pending>,
        wake: Notify,
    }

    impl Queue {
        fn track(&self, tenant: &str, typ: &str, o: &Value) {
            if !terminating(o) {
                return;
            }
            let meta = &o["metadata"];
            let Some(uid) = meta["uid"].as_str().filter(|s| !s.is_empty()) else { return };
            let Some(name) = meta["name"].as_str() else { return };
            let cascade = match typ {
                obj::TENANT_TYPE => Cascade::Tenant(tenant_cell(o)),
                obj::NAMESPACE_TYPE => Cascade::Namespace,
                obj::TRD_TYPE if !tenant.is_empty() => {
                    let Some(group) = o["spec"]["group"].as_str() else { return };
                    let Some(plural) = o["spec"]["names"]["plural"].as_str() else { return };
                    Cascade::Definition(obj::scoped(&format!("{group}/{plural}"), tenant))
                }
                _ => return,
            };
            let (group, plural) = typ.split_once('/').unwrap();
            let parent = Key {
                tenant: tenant.into(),
                group: group.into(),
                plural: plural.into(),
                ns: String::new(),
                name: name.into(),
            };
            let Some(rev) = meta["resourceVersion"].as_str().and_then(|s| s.parse().ok()) else {
                return;
            };
            let job = Job { parent, rev, uid: uid.into(), cascade, pass: Pass::default() };
            if job.matches(o) {
                let mut p = self.pending.lock().unwrap();
                if !p.due.contains_key(uid) {
                    p.schedule(job, Duration::ZERO);
                    self.wake.notify_one();
                }
            } else {
                self.cancel(uid);
            }
        }

        fn clear(&self) {
            *self.pending.lock().unwrap() = Pending::default();
        }

        fn cancel(&self, uid: &str) {
            let mut p = self.pending.lock().unwrap();
            if let Some(Some(at)) = p.due.remove(uid) {
                p.jobs.remove(&(at, uid.to_owned()));
            }
        }

        fn complete(&self, job: Job, delay: Option<Duration>) {
            let mut p = self.pending.lock().unwrap();
            if p.due.get(&job.uid) == Some(&None) {
                if let Some(delay) = delay {
                    p.schedule(job, delay);
                } else {
                    p.due.remove(&job.uid);
                }
            }
        }

        async fn next(&self) -> Job {
            loop {
                let at = {
                    let mut p = self.pending.lock().unwrap();
                    let at = p.jobs.first_key_value().map(|(key, _)| key.0);
                    if at.is_some_and(|at| at <= Instant::now()) {
                        let (_, job) = p.jobs.pop_first().unwrap();
                        *p.due.get_mut(&job.uid).unwrap() = None;
                        return job;
                    }
                    at
                };
                match at {
                    Some(at) => tokio::select! {
                        _ = self.wake.notified() => {}
                        _ = tokio::time::sleep_until(at) => {}
                    },
                    None => self.wake.notified().await,
                }
            }
        }
    }

    /// The lowest-id live node in the parent store's cluster runs its controller.
    fn is_controller(store: &Store) -> bool {
        if !store.peers() {
            return true;
        }
        let me = store.id();
        store
            .state()
            .is_some_and(|s| s.nodes.iter().find(|(_, n)| !n.dead).is_some_and(|(id, _)| *id == me))
    }

    pub fn spawn_tenant_controller(tasks: &mut JoinSet<()>, cells: Arc<[(Store, Shared)]>) {
        // A scan can take several round trips per group. Run independent tenants in
        // parallel, but serialize a UID even when a cache rebuild requeues it mid-page.
        let queues = cells[0].1.read().unwrap().tenant_gc.clone().expect("platform cache");
        for queue in *queues {
            spawn_controller(tasks, cells.clone(), queue, 0);
        }
    }

    fn spawn_controller(
        tasks: &mut JoinSet<()>,
        cells: Arc<[(Store, Shared)]>,
        queue: Arc<Queue>,
        cell: u32,
    ) {
        tasks.spawn(async move {
            let store = &cells[0].0;
            let mut state = store.state_changes();
            loop {
                while !is_controller(store) {
                    if state.changed().await.is_err() {
                        return;
                    }
                }
                // A partial pass from a previous term can't establish emptiness now.
                for job in queue.pending.lock().unwrap().jobs.values_mut() {
                    job.pass = Pass::default();
                }
                while is_controller(store) {
                    let mut job = tokio::select! {
                        job = queue.next() => job,
                        r = state.changed() => {
                            if r.is_err() { return; }
                            continue;
                        }
                    };
                    let delay = job.step(&cells, cell).await.unwrap_or(Some(RETRY));
                    queue.complete(job, delay);
                }
            }
        });
    }

    impl Job {
        fn tenant_cell(&self) -> Option<u32> {
            match self.cascade {
                Cascade::Tenant(cell) => Some(cell),
                _ => None,
            }
        }

        fn finalizer(&self) -> &'static str {
            self.parent.cleanup().unwrap().0
        }

        fn matches(&self, o: &Value) -> bool {
            let m = &o["metadata"];
            terminating(o)
                && m["uid"] == self.uid
                && m["finalizers"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|f| f == self.finalizer()))
        }

        fn context(&self, cell: u32) -> Ctx {
            let (_, user) = self.parent.cleanup().unwrap();
            Ctx {
                cell,
                // Removing the finalizer on a managed TRD requires platform authority.
                delegated: matches!(self.cascade, Cascade::Definition(_)),
                ident: Identity { user: user.into(), groups: vec!["system:masters".into()] },
                version: "v1".into(),
                ..Ctx::default()
            }
        }

        /// A tenant's UID is a suffix of the type, not a leading key component. Walk data
        /// keys to include orphan types, skipping other tenants' runs. A completely empty
        /// non-definition pass must precede deleting any TRD, then verify the whole space.
        fn prefix(&mut self, resources: &[Arc<Resource>]) -> Option<Vec<u8>> {
            if let Cascade::Definition(typ) = &self.cascade {
                return Some(obj::type_data_prefix(typ));
            }
            if self.tenant_cell().is_some() {
                return Some(if self.pass.definitions {
                    obj::type_data_prefix(&obj::scoped(obj::TRD_TYPE, &self.uid))
                } else {
                    vec![0, 0, 0, 0, b'd']
                });
            }
            while let Some(r) = resources.get(self.pass.resource) {
                if r.namespaced {
                    return Some(obj::data_key(&r.type_(), &self.parent.name, ""));
                }
                self.pass.resource += 1;
            }
            None
        }

        /// Within each `group/plural`, `!UID/` sorts before the platform's `/`. Seek
        /// over the tail of a page's last unrelated run without reading its payloads.
        fn advance(&self, lo: &[u8], group: u32, rows: &node::Rows, limit: usize) -> Vec<u8> {
            if !node::core::more(rows, limit) {
                return node::in_group(lo, group + 1);
            }
            if self.tenant_cell().is_some()
                && !self.pass.definitions
                && let Some((k, _)) = rows.last()
                && let Some(last) = obj::parse_data_key(k)
                && last.tenant != self.uid
            {
                let typ = last.typ();
                let target = obj::type_data_prefix(&obj::scoped(&typ, &self.uid));
                let next = if last.tenant.is_empty() {
                    obj::prefix_end(&obj::type_data_prefix(&typ))
                } else if k < &target {
                    target
                } else {
                    obj::prefix_end(&obj::type_data_prefix(&obj::scoped(&typ, obj::ALL_TENANTS)))
                };
                return node::in_group(&next, group);
            }
            let mut from = Vec::new();
            node::page_past(lo, group, &mut from, rows);
            from
        }

        fn select(&mut self, rows: node::Rows) -> Result<Vec<(Key, Record)>, ApiError> {
            let mut deletes = Vec::new();
            let tenant = self.tenant_cell().is_some();
            for (k, v) in rows {
                let key =
                    obj::parse_data_key(&k).ok_or_else(|| ApiError::internal("bad data key"))?;
                if tenant && key.tenant != self.uid {
                    continue;
                }
                let rec =
                    obj::decode_record(&v).ok_or_else(|| ApiError::internal("bad data record"))?;
                if rec.is_tombstone() {
                    continue;
                }
                if tenant && !self.pass.definitions && key.typ() == obj::TRD_TYPE {
                    self.pass.saw_definition = true;
                    continue;
                }
                self.pass.found = true;
                // Deleting a tenant namespace is not authority to delete a private child.
                // Wait for its platform controller; only a definition/tenant sweep owns it.
                if matches!(self.cascade, Cascade::Namespace)
                    && rec.access == obj::TenantAccess::PlatformOnly
                {
                    continue;
                }
                // Namespace and definition deletion wait for each object's own finalizers.
                if !tenant && rec.object().is_some_and(terminating) {
                    continue;
                }
                deletes.push((key, rec));
            }
            Ok(deletes)
        }

        async fn step(
            &mut self,
            cells: &[(Store, Shared)],
            cell: u32,
        ) -> Result<Option<Duration>, ApiError> {
            let (owner, root) = &cells[0];
            let target = self.tenant_cell();
            let Some((store, local)) = cells.get(target.unwrap_or(0) as usize) else {
                return Ok(Some(Duration::from_secs(1)));
            };
            let tenant = target.is_some();
            // Share the original row and child-delete budget across tenant lanes.
            let limit = if tenant { CLEANUP_PAGE / TENANT_LANES } else { CLEANUP_PAGE };
            if tenant && !local.read().unwrap().ready {
                return Ok(Some(RETRY));
            }
            if self.rev != 0 {
                if !store.creates_fenced(tenant, self.rev) {
                    return Ok(Some(RETRY));
                }
                self.rev = 0;
            }
            let uid = if tenant { &self.uid } else { &self.parent.tenant };
            let space = if uid.is_empty() {
                Some(local.clone())
            } else {
                let root = local.read().unwrap();
                root.tenants.get(uid).or_else(|| root.early.get(uid)).cloned()
            };
            let Some(space) = space else {
                // A platform membership update can be in flight, or the parent is gone.
                let cur = owner.get(&self.parent.data()).await?;
                return Ok(cur
                    .as_ref()
                    .and_then(Record::object)
                    .filter(|o| self.matches(o))
                    .map(|_| RETRY));
            };
            let (resources, trd_rev) = {
                let c = space.read().unwrap();
                (c.resources.clone(), c.trd_rev)
            };
            let (groups, epoch) = store.topo().await?;
            let namespace = matches!(self.cascade, Cascade::Namespace);
            if epoch != self.pass.epoch || namespace && trd_rev != self.pass.trd_rev {
                self.pass = Pass { epoch, trd_rev, ..Pass::default() };
            }
            let Some(lo) = self.prefix(&resources) else {
                return self.finish(owner, cell).await;
            };
            // A pre-fence Prepare can still commit. Check its lock *before* the
            // data scan: Finish atomically replaces a lock with the object.
            if !self.pass.unlocked {
                let locks = node::core::machine::lock_key(&lo);
                let cursor = &mut self.pass.cursor;
                if cursor.is_empty() {
                    cursor.clone_from(&locks);
                }
                if let Some(g) = node::page_group(&groups, &locks, cursor) {
                    let to = obj::prefix_end(&locks);
                    let (rows, _) = store.scan_group(g, epoch, cursor, &to, limit).await?;
                    for (k, v) in &rows {
                        if tenant {
                            let data = [&[0, 0, 0, 0][..], &k[5..]].concat();
                            if obj::parse_data_key(&data).is_some_and(|k| k.tenant != self.uid) {
                                continue;
                            }
                        }
                        if node::core::machine::creating(v) {
                            return Ok(Some(RETRY));
                        }
                    }
                    if node::core::more(&rows, limit) {
                        node::page_past(&locks, g, cursor, &rows);
                    } else {
                        *cursor = node::in_group(&locks, g + 1);
                    }
                    return Ok(Some(Duration::ZERO));
                }
                cursor.clear();
                self.pass.unlocked = true;
            }
            let mut from = self.pass.cursor.clone();
            if from.is_empty() {
                from.clone_from(&lo);
            }
            let Some(g) = node::page_group(&groups, &lo, &mut from) else {
                if namespace {
                    self.pass.resource += 1;
                    self.pass.unlocked = false;
                    self.pass.cursor.clear();
                } else {
                    return self.finish(owner, cell).await;
                }
                return Ok(Some(Duration::ZERO));
            };
            let to = obj::prefix_end(&lo);
            let (rows, _) = store.scan_group(g, epoch, &from, &to, limit).await?;
            let next = self.advance(&lo, g, &rows, limit);
            let deletes = self.select(rows)?;
            if !deletes.is_empty() {
                // Recheck the parent *after* scanning. A stale job must not delete children of
                // a recreated namespace. Each child delete also checks its scanned revision.
                let current = owner.get(&self.parent.data()).await?;
                if !current.as_ref().and_then(Record::object).is_some_and(|o| self.matches(o)) {
                    return Ok(None);
                }
                let mut ctx = self.context(target.unwrap_or(cell));
                ctx.auth_rev = trd_rev;
                ctx.cells = cells.len() as u32;
                ctx.platform_rev = root.read().unwrap().registry_rev;
                let mut js = tokio::task::JoinSet::new();
                for (key, rec) in deletes {
                    let (store, resources, ctx) = (store.clone(), resources.clone(), ctx.clone());
                    js.spawn(async move { delete(&store, &resources, key, rec, ctx).await });
                }
                // A conflict, failed forward or object with finalizers still counts as found:
                // keep going past it and retry on the next pass, never finalize on this pass.
                while js.join_next().await.is_some() {}
            }
            self.pass.cursor = next;
            Ok(Some(Duration::ZERO))
        }

        async fn finish(&mut self, owner: &Store, cell: u32) -> Result<Option<Duration>, ApiError> {
            let p = &mut self.pass;
            if p.found || p.saw_definition || p.definitions {
                let delay = if p.found { RETRY } else { Duration::ZERO };
                *p = Pass {
                    epoch: p.epoch,
                    trd_rev: p.trd_rev,
                    definitions: !p.found && p.saw_definition,
                    ..Pass::default()
                };
                return Ok(Some(delay));
            }
            let key = self.parent.clone();
            let rec = owner.get(&key.data()).await?;
            let Some(mut object) =
                rec.as_ref().and_then(Record::object).filter(|o| self.matches(o)).cloned()
            else {
                return Ok(None);
            };
            let fs = object["metadata"]["finalizers"].as_array_mut().unwrap();
            fs.retain(|f| f != self.finalizer());
            let rv = object["metadata"]["resourceVersion"].as_str().map(Into::into);
            // Any error, including a concurrent change, requires a fresh emptiness check.
            self.pass = Pass::default();
            owner.op(Op::Update { key, object, rv }, self.context(cell)).await?;
            Ok(None)
        }
    }

    async fn delete(
        store: &Store,
        resources: &[Arc<Resource>],
        key: Key,
        rec: Record,
        mut ctx: Ctx,
    ) -> Result<(), ApiError> {
        let mut res = resources
            .iter()
            .find(|r| r.group == key.group && r.plural == key.plural)
            .map(|r| r.as_ref().clone());
        if res.is_none() {
            // An independent cell stream can lag the platform. Check the actual definition
            // before treating a type as orphaned and deleting without its index context.
            let name = format!("{}.{}", key.plural, key.group);
            let dk = obj::data_key(&obj::scoped(obj::TRD_TYPE, &key.tenant), "", &name);
            if let Some(trd) = store.get(&dk).await?.filter(|r| !r.is_tombstone()) {
                let o = trd.object().ok_or_else(|| ApiError::internal("bad definition"))?;
                res = obj::resources_from_trd(o)?.into_iter().next();
                ctx.auth_rev = ctx.auth_rev.max(trd.rev);
            }
        }
        if let Some(r) = res {
            ctx.version = r.version;
            ctx.indexes = r.indexes;
            ctx.schema = r.schema;
            ctx.access = r.access.for_scope(&key.tenant);
        } else {
            // An already removed TRD leaves no way to reconstruct custom index declarations.
            // The stored record suffices to remove the object and its type/shard indexes.
            ctx.access = rec.access;
            if let Some(v) =
                rec.object().and_then(|o| o["apiVersion"].as_str()).and_then(|s| s.split_once('/'))
            {
                ctx.version = v.1.into();
            }
        }
        // This internal request is admitted against the exact record just scanned.
        ctx.seen[0] = rec.rev;
        let rv = Some(rec.rev.to_string());
        store.op(Op::Delete { key, uid: None, rv }, ctx).await.map(drop)
    }

    #[cfg(test)]
    mod tests {
        include!("../../tests/unit/api_cache.rs");
    }
}
