//! `tenon node` storage: C storage-core threads (`core.rs`), each a `repl::host::Host` over its own
//! LSM, and `Store`, the API layer's handle: it routes every request to the leader of the key's
//! group (a local core or a peer via `host::Frame::Forward`/`Txn`/`Read`/`Scan`), retries explicit
//! NotLeader answers, and merges every group's watch stream (`stream::Merger`) into the hub. A dev server is
//! a 1-node cluster with the coordinator embedded in the router task.

pub mod core;
mod layout;
pub mod records;
pub(crate) use core::StorageGates;
pub use core::machine;
pub mod stream;
pub mod usage;

use self::core::{Core, CoreIn, CoreOut, CoreTx};
use self::machine::{Item, MOp, Step, Submit};
use self::stream::Router;
use crate::api::{Identity, TxnWork};
use crate::coordinator;
use crate::error::ApiError;
use crate::net::Net;
use crate::obj::{self, Ctx, Key, Op, Outcome, Record};
use crate::repl::coord::{self, ClusterState, Coordinator, Msg as C};
use crate::repl::host::{FIRST_STREAM_FRAME, Frame, REQ_SHIFT};
use crate::repl::{self, NodeId, Rng};
use crate::store::disk::create_dir_durable;
use crate::store::{Disk, Lsm, Options, RealDisk, SimDisk};
use bytes::Bytes;
pub(crate) use machine::events;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
#[cfg(test)]
pub(crate) use stream::{Positions, coalesce};
pub use stream::{router_stats, typ_of};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

pub type Tx<T> = oneshot::Sender<Result<T, ApiError>>;
pub type Rows = Vec<(Vec<u8>, Vec<u8>)>;
type State = Option<Arc<ClusterState>>;

/// A majority of slow WAL flushes across two successive samples is a
/// persistent stall, not a single expensive sync. After handoff the disk may
/// get less work: keep the hint for a few quiet intervals to avoid oscillation.
#[derive(Default)]
pub(crate) struct DiskPressure {
    stalled: bool,
    hold: u8,
}

impl DiskPressure {
    pub(crate) fn sample(&mut self, fast: u64, slow: u64, pending: bool) -> bool {
        // A frozen disk stops contributing latency samples altogether. An idle
        // one has no outstanding sync, and must keep its leaders.
        let stalled = (slow > fast && slow >= 3) || (pending && fast + slow == 0);
        // Keep the hint for four seconds as leadership (and thus load) shifts.
        self.hold = if stalled && self.stalled { 20 } else { self.hold.saturating_sub(1) };
        self.stalled = stalled;
        self.hold != 0
    }
}

/// Use the normal grant drain, not a membership change. Coordinators decide
/// whether another live replica can lead; the hint expires on its own.
pub async fn watch_disk(cells: Vec<Store>) {
    let mut pressure = DiskPressure::default();
    let mut last = crate::stats::wal_syncs();
    let mut pending = false;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = crate::stats::WAL_STARTED.load(Ordering::Relaxed);
        let now = crate::stats::wal_syncs();
        let yielding = pressure.hold != 0;
        // At least one sync was already pending an entire interval ago and
        // none completed. Reopen on the first progress, even during cooldown.
        let frozen = pending && now == last;
        pending = started > now[0] + now[1];
        let slow = pressure.sample(now[0] - last[0], now[1] - last[1], pending);
        last = now;
        if slow != yielding {
            eprintln!("tenon: yielding leadership for slow WAL syncs: {slow}");
        }
        for cell in &cells {
            cell.0.frozen.store(frozen, Ordering::Relaxed);
            if slow {
                cell.yield_leadership();
            }
        }
    }
}

/// Silence can mean coordinators are sending State to an obsolete address. Only
/// suppress advertisements while newer states confirm the correct address.
pub(crate) fn advertise_due(
    s: Option<&ClusterState>,
    id: NodeId,
    addr: &str,
    last: &mut Option<u64>,
) -> bool {
    let Some(s) = s else { return true };
    last.replace(s.version) == Some(s.version) || s.nodes.get(&id).is_none_or(|i| i.addr != addr)
}
/// A retry deadline.
type Deadline = tokio::time::Instant;
#[derive(Clone, Default)]
pub(crate) struct Hb {
    version: u64,
    lost: Vec<u32>,
    done: Vec<(u32, u64)>,
    seal: Vec<(u32, u64)>,
    nonce: u64,
    at: u64,
}
/// Rebuilds a forwarded op's `Ctx` on the leader from its own caches: (ident, key, version, auth_rev).
pub type CtxFn = Arc<
    dyn for<'a> Fn(
            Identity,
            &'a Key,
            String,
            (u64, u64),
            bool,
        ) -> Pin<Box<dyn Future<Output = Result<Ctx, ApiError>> + Send + 'a>>
        + Send
        + Sync,
>;

/// JSON payload shared by forwarded writes and transaction items.
#[derive(serde::Serialize, serde::Deserialize)]
struct Forwarded<T>(T, bool, u64, [u64; 2], bool);

fn forward_write(s: &Submit) -> Vec<u8> {
    let ctx = &s.ctx;
    serde_json::to_vec(&Forwarded(
        &s.op,
        ctx.delegated,
        ctx.platform_rev,
        ctx.seen,
        ctx.strict_fields,
    ))
    .unwrap_or_default()
}

/// Id of the coordinator embedded in a dev-mode node.
pub const DEV_COORD: NodeId = u32::MAX - 1;
/// On-disk data format, pinned in `{data}/cores`; bump it on any on-disk change.
const FORMAT: &str = "tenon-data-v9";

/// Storage cores of a node: `given` (`--cores`), else the count data dir `data` was created with
/// (fixed per dir), else half the CPUs up to 8, and 16 from 64 CPUs on: writes are bound by the
/// core threads (all 8 busy on a 64-CPU node; 3-node updates +35% with 16), and with a power of
/// two `core_of` spreads the groups a node holds (a few residues mod the node count) over every
/// core.
pub fn cores(given: Option<usize>, data: Option<&str>, cpus: usize) -> usize {
    let stored = || {
        let c = std::fs::read_to_string(std::path::Path::new(data?).join("cores")).ok()?;
        let c = c.trim().strip_prefix(FORMAT)?.strip_prefix(" cores=")?;
        c.split_whitespace().next()?.parse().ok()
    };
    let default = match cpus {
        64.. => 16,
        _ => (cpus / 2).clamp(1, 8),
    };
    given.or_else(stored).unwrap_or(default).max(1)
}
/// NotLeader retries (waiting for the next ClusterState) stop after this: 503.
pub(crate) const RETRY: Duration = Duration::from_secs(5);
/// A transaction commits within this of its start or not at all (`Step::Decide`), and its lock
/// or commit record left this long is resolved (`Store::resolve`, every `RESOLVE`): with
/// `RESOLVE`, short of `RETRY`, so a write waits out what a crashed node left locked.
const TXN_TIMEOUT: Duration = Duration::from_secs(2);
const RESOLVE: Duration = Duration::from_secs(1);
/// Plans of a write whose index changes keep changing (`Store::replan`).
const REPLANS: usize = 5;
/// Sorted, deduped scopes; a type with more than MAX_NS_SCOPES namespace scopes ("type/ns") is
/// carried whole instead, bounding the Sub size and the per-event `wants` cost.
fn cap_scopes(want: &mut Vec<&str>) {
    let mut per = HashMap::<&str, usize>::new();
    for w in want.iter() {
        if let Some((t, _)) = w.rsplit_once('/').filter(|(t, _)| t.contains('/')) {
            *per.entry(t).or_default() += 1;
        }
    }
    for w in want.iter_mut() {
        let big = |t: &&str| per.get(t).is_some_and(|c| *c > MAX_NS_SCOPES);
        if let Some((t, _)) = w.rsplit_once('/').filter(|(t, _)| big(t)) {
            *w = t;
        }
    }
    want.sort_unstable();
    want.dedup();
}

/// Peer Scan page cap.
const PEER_LIMIT: u32 = 4096;
/// One pool across all cells. At 45k reads/s a 150 ms sync pause can hold ~6750 reads
/// through queueing and read index. Allow 1024 per physical storage core, shared, with
/// the original 4096 floor and a hard ceiling even on larger nodes.
fn peer_reads(cores: usize) -> usize {
    cores.clamp(4, 16) * 1024
}
/// Scans are pages of up to `PEER_LIMIT` rows or ~16 MiB: fewer.
const PEER_SCANS: usize = 1024;
/// One 256 MiB pool per node, in 8 KiB units. A forward holds its charge until commit, so
/// a slow sync can tie up a whole core's worth of writes. Allow up to one group queue (4096)
/// of small forwards per storage core, shared, capped at 32768 tasks even on larger nodes.
/// Neither peer count nor the number of groups increases the memory budget.
const WRITE_UNIT: usize = 8 << 10;
const PEER_WRITES: usize = (256 << 20) / WRITE_UNIT;
const WRITE_QUANTUM: usize = (64 << 10) / WRITE_UNIT;
/// Lock cleanup can proceed even when writes are saturated. Bound retries behind a stalled
/// core separately: one maximum frame or up to 4096 small completions.
const PEER_CLEANUP: usize = crate::net::MAX_FRAME / WRITE_UNIT;
/// Namespace scopes carried per type before the stream carries the whole type.
const MAX_NS_SCOPES: usize = 64;

/// Folds core `k`'s data-dir nonce `x` into the node nonce `n` (never 0; core 0's alone if 1 core).
pub fn node_nonce(n: u64, k: usize, x: u64) -> u64 {
    if k == 0 { x } else { xxhash_rust::xxh3::xxh3_64_with_seed(&x.to_le_bytes(), n) | 1 }
}
/// Waits until the merged stream has published (`latest` is not the initial 0 even for
/// `rev` = 0: an unready merger would make lists and watches from 0 miss rows) up to `rev`.
async fn published(mut rx: watch::Receiver<u64>, rev: u64) -> Result<(), ApiError> {
    let wait = async {
        if !crate::repl::bug(88) {
            rx.changed().await?;
        }
        rx.wait_for(|l| *l >= rev).await.map(drop)
    };
    match tokio::time::timeout(RETRY, wait).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(ApiError::new(504, "Timeout", "stream behind acked writes")),
    }
}

/// Milliseconds the merged stream may stay unready before watches end with 504.
const STALL: u64 = 10_000;
const READ_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// The node a merger subscribes at for group `gr`: a local replica (follower or leader) unless
/// `leader` is asked for, before the remote leader.
pub(crate) fn source(gr: &coord::Group, me: NodeId, leader: bool) -> NodeId {
    match !leader && gr.members.contains(&me) {
        true => me,
        false => gr.leader,
    }
}
/// Stream event payload: an effect's encoded `Fx` without its mutations (`events`).
/// Shared: one event goes to every subscriber of its group (same wire as a byte buffer).
type Ev = bytes::Bytes;
/// Batches a watcher may fall behind by before it lags and re-scans from its cursor.
const HUB_CAPACITY: usize = 1024;

/// One committed change: the record before (if any) and after (possibly a tombstone).
pub struct Event {
    pub rev: u64,
    pub key: obj::Key,
    pub old: Option<Record>,
    pub new: Record,
}

/// What the merged commit stream publishes: events in rev order, complete through `watermark`.
pub struct Committed {
    pub events: Vec<Event>,
    pub watermark: u64,
    /// The stream restarted with a gap: like `RecvError::Lagged`, rescan from your cursor.
    pub reset: bool,
    /// A group came back from a skip (`coord::Group::skip`): streams may have passed what it
    /// committed there (`Store::blind`). Watchers check, caches reload.
    pub skipped: bool,
}

/// `k` (an object key, `obj::data_key` etc.) with its 4-byte group prefix set to `g`: the
/// replication layer's row of g (`repl::host::data_key`), so snapshots and removal cover it.
pub fn in_group(k: &[u8], g: u32) -> Vec<u8> {
    crate::repl::host::data_key(g, &k[4..])
}

/// Point reads only: a non-group prefix marks fleet watch lookups for admission.
/// `route` ignores it and the serving core replaces it with the home before lookup.
const FLEET_READ: [u8; 4] = [0xff; 4];
/// An index lookup can group many small objects into one read. Limit the reply
/// at the serving core, before queueing it locally or encoding a peer frame.
const SMALL_READ: [u8; 4] = [0xfe; 4];

/// Group owning object key `k` (group prefix ignored) in the newest topology epoch.
pub fn route(st: &ClusterState, k: &[u8]) -> u32 {
    let t = obj::route_tail(k.get(4..).unwrap_or_default());
    st.route(xxhash_rust::xxh3::xxh3_64(t))
}

/// `Store::scan_page`'s cursor: the first of the owners `gs` at or after the cursor's group (the
/// cursor moved to its start if it is a later one), None when done.
pub fn page_group(gs: &[u32], lo: &[u8], cursor: &mut Vec<u8>) -> Option<u32> {
    let c = u32::from_be_bytes(cursor[..4].try_into().unwrap());
    let &g = gs.get(gs.partition_point(|&g| g < c))?;
    if g != c {
        *cursor = in_group(lo, g);
    }
    Some(g)
}

/// Moves the cursor past a page of g, or to the next group if the page is empty (false).
pub fn page_past(lo: &[u8], g: u32, cursor: &mut Vec<u8>, rows: &Rows) -> bool {
    let Some((k, _)) = rows.last() else {
        *cursor = in_group(lo, g + 1);
        return false;
    };
    *cursor = in_group(&[&k[..], &[0]].concat(), g);
    true
}

/// Index of group g's core: `home % cores` (colocated groups share one LSM).
fn core_of(st: &State, g: u32, cores: usize) -> usize {
    let home = st.as_ref().and_then(|s| s.groups.get(g as usize)).map_or(g, |gr| gr.home);
    home as usize % cores
}

/// True, after a 20 ms pause, if `r` was routed by an older topology epoch (code 1,
/// `core::stale`) and `deadline` has not passed: retry.
pub(crate) async fn stale<T>(r: &Result<T, ApiError>, deadline: tokio::time::Instant) -> bool {
    let retry = matches!(r, Err(e) if e.code == 1) && tokio::time::Instant::now() < deadline;
    if retry {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    retry
}

/// Retries `f` while it was routed by an older topology epoch, or (after a jittered backoff)
/// while another transaction holds a lock it needs or its own was aborted (`machine::locked`,
/// `aborted`; then 429).
async fn rerouted<T, F: Future<Output = Result<T, ApiError>>>(
    f: impl Fn() -> F,
) -> Result<T, ApiError> {
    let deadline = tokio::time::Instant::now() + RETRY;
    let mut n = 0;
    loop {
        let r = f().await;
        if let Err(e) = &r
            && e.code == 2
        {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ApiError::too_many(machine::LOCKED));
            }
            tokio::time::sleep(backoff(n).min(left)).await;
            n += 1;
            continue;
        }
        if !stale(&r, deadline).await {
            return r;
        }
    }
}

/// One group's `Finish`: its reply, and its keys' positions in the request.
type Fin = (Result<Vec<Outcome>, ApiError>, Vec<usize>);

/// One group's read: positions in the request, and the stored values.
type Read = (Vec<usize>, Vec<Option<Vec<u8>>>);

pub(crate) type Join<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// Runs `futs` concurrently; the first error wins. Results are in completion order.
pub(crate) async fn join_all<T>(mut futs: Vec<Join<'_, T>>) -> Result<Vec<T>, ApiError> {
    let mut out = Vec::with_capacity(futs.len());
    std::future::poll_fn(|cx| {
        let mut i = 0;
        while i < futs.len() {
            match futs[i].as_mut().poll(cx) {
                std::task::Poll::Ready(r) => {
                    drop(futs.swap_remove(i));
                    out.push(r?);
                }
                std::task::Poll::Pending => i += 1,
            }
        }
        match futs.is_empty() {
            true => std::task::Poll::Ready(Ok::<_, ApiError>(())),
            false => std::task::Poll::Pending,
        }
    })
    .await?;
    Ok(out)
}

/// Internal only (code 0): the target is not (or no longer) the group leader; safe to retry.
pub fn not_leader() -> ApiError {
    ApiError::new(0, "NotLeader", "not the group leader")
}

pub struct Config {
    pub id: NodeId,
    /// Storage core k lives on volume k % data.len(). Empty = memory only.
    pub data: Vec<PathBuf>,
    pub retention: Duration,
    pub cores: usize,
    /// Empty: dev mode (embedded coordinator, no network).
    pub coords: Vec<(NodeId, String)>,
    /// Tests: one disk per core instead of `data`.
    pub disks: Vec<Box<dyn Disk>>,
}

#[derive(Clone)]
pub struct Store(Arc<Inner>, #[allow(dead_code)] Option<Arc<Life>>);

/// Held by every user handle (not the router's): dropping the last one stops the router and cores
/// even without `shutdown` (the router and the ctx hook hold handles without it).
struct Life(Arc<Inner>);

impl Drop for Life {
    fn drop(&mut self) {
        if let Some((stop, _)) = self.0.stop.lock().unwrap().take() {
            let _ = stop.send(());
        }
        for c in &self.0.cores {
            let _ = c.send(CoreIn::Shutdown(oneshot::channel().0));
        }
    }
}

/// Per group (watermark, source), the merged stream's readiness bound (its highest group start
/// while unready, else 0), and when a 504 was last logged (None: never).
type Behind = (Vec<(u64, NodeId)>, u64, Option<Instant>);

/// The groups (at most 8) whose watermark holds `rev` back; while the stream is unready, those
/// below its highest start, which hold back every rev (even 0).
fn behind(b: &Behind, rev: u64) -> String {
    let rev = rev.max(b.1);
    let h = b.0.iter().enumerate().filter(|(_, g)| g.0 < rev).take(8);
    let h: Vec<String> = h.map(|(g, (w, s))| format!("g{g} wm {w} @{s}")).collect();
    format!("rev {rev}: {}", h.join(", "))
}

#[derive(Default)]
struct Cut {
    want: [u64; 2],
    ack: [u64; 2],
    through: u64,
}

struct Inner {
    cut: Mutex<Cut>,
    id: NodeId,
    /// This data dir's nonce (`node_nonce`).
    nonce: u64,
    /// Highest rev acked to a write through this Store (`fresh`).
    acked: crate::api::Padded<AtomicU64>,
    /// Writes and transactions whose first attempt a group rejected for their index changes
    /// (`NeedsTxn`) and that ran again with a plan (`replan`).
    replans: crate::api::Padded<AtomicU64>,
    cores: Vec<CoreTx>,
    state: watch::Receiver<State>,
    /// The ordered scan targets change only on repartition, not on leader changes.
    owners: Mutex<(Arc<[u32]>, u64)>,
    /// Highest cluster version reported by every storage core, and when it advanced.
    applied: Mutex<(u64, Instant)>,
    net: Option<Arc<Net>>,
    /// The caller's runtime if multi-threaded (a server): peer requests are served there, not
    /// on the router's thread.
    rt: Option<tokio::runtime::Handle>,
    coords: Vec<NodeId>,
    pending: Waits,
    peer_tasks: PeerTasks,
    restarting: AtomicBool,
    frozen: AtomicBool,
    ids: crate::api::Padded<AtomicU64>,
    latest: watch::Receiver<u64>,
    horizon: Arc<AtomicU64>,
    hub: broadcast::Sender<Arc<Committed>>,
    ctx: OnceLock<CtxFn>,
    usage: OnceLock<watch::Receiver<Option<usage::Report>>>,
    recovered: u64,
    /// Open watches per type, and the types the merged stream carries with the rev above which
    /// each is complete (`Router::retype`).
    types: Mutex<(HashMap<String, usize>, HashMap<String, u64>)>,
    /// A watch needs a scope the stream does not carry: retype now, not at the next tick.
    retype: tokio::sync::Notify,
    /// The merged stream has not been ready for `STALL`: watches end with an error (`stalled`).
    stalled: AtomicBool,
    /// Draining (`leave`) until the primary releases this node.
    leaving: AtomicBool,
    released: tokio::sync::Notify,
    /// As last seen by the router (`log_behind`).
    behind: Mutex<Behind>,
    stop: Mutex<Option<(oneshot::Sender<()>, std::thread::JoinHandle<()>)>>,
}

/// A request's `Waits` slot: removed on drop, including when the call future is canceled (a
/// cache reset/lag drops `load` while it awaits the reply). A reply, leader move or the sweeper
/// can remove it first; without the guard a canceled id would remain until it expires.
struct Pending<'a> {
    waits: Option<&'a Waits>,
    id: u64,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(w) = self.waits {
            let _slot = w.shard(self.id).remove(&self.id);
        }
    }
}

/// How often `Waits` drops overdue slots: its precision, far below `READ_TIMEOUT`.
const SWEEP: Duration = Duration::from_millis(10);
const WAIT_SHARDS: usize = 64;

/// An in-flight request's slot: `tx` is dropped once `due` passed, so the waiter sees the
/// request lost. `peer`: a remote call's target, whose reply alone completes it; None: a local
/// ask's (its answer comes from the core), which only expires.
struct Slot {
    due: Instant,
    tx: oneshot::Sender<Frame>,
    peer: Option<NodeId>,
    /// Forwarded group operations follow leadership, unlike local asks or admin RPCs.
    group: Option<u32>,
    write: bool,
}

/// Requests in flight (remote calls, local core asks) by id, sharded by id, with deadlines that
/// one sweeper thread enforces every `SWEEP`. Not a tokio timer per request: the timer wheel is
/// one lock, and timers per GET made it the node's most contended lock (~31% of context
/// switches at 30 nodes, where GETs stayed at ~176k/s per node with most CPUs idle).
struct Waits(Arc<[Shard]>);

type Shard = crate::api::Padded<Mutex<HashMap<u64, Slot>>>;

/// Every live `Waits`, swept by one "deadlines" thread, which runs while this is not empty.
static SWEPT: Mutex<Vec<std::sync::Weak<[Shard]>>> = Mutex::new(Vec::new());

impl Waits {
    fn start() -> std::io::Result<Self> {
        let w = Waits((0..WAIT_SHARDS).map(|_| Default::default()).collect());
        let mut all = SWEPT.lock().unwrap();
        if all.is_empty() {
            std::thread::Builder::new().name("deadlines".into()).spawn(sweep)?;
        }
        all.push(Arc::downgrade(&w.0));
        Ok(w)
    }

    fn shard(&self, id: u64) -> std::sync::MutexGuard<'_, HashMap<u64, Slot>> {
        self.0[id as usize % WAIT_SHARDS].0.lock().unwrap()
    }

    /// Drops the slots due by `now`: their waiters see the request lost.
    fn expire(&self, now: Instant) {
        self.remove_if(|x| x.due <= now);
    }

    /// Reads may retry immediately. State can overtake the old leader's write
    /// reply, so give it one second to report success, Unknown or NotLeader.
    /// Never extend the original deadline, including across successive moves.
    fn redirect(&self, state: Option<&ClusterState>) {
        let until = Instant::now() + Duration::from_secs(1);
        self.remove_if(|x| {
            let Some(g) = x.group else { return false };
            if state.and_then(|s| s.groups.get(g as usize)).map(|g| g.leader) == x.peer {
                return false;
            }
            if x.write {
                x.due = x.due.min(until);
            }
            !x.write
        });
    }

    fn remove_if(&self, remove: impl Fn(&mut Slot) -> bool) {
        for s in self.0.iter() {
            let mut s = s.0.lock().unwrap();
            let removed: Vec<_> = s.extract_if(|_, x| remove(x)).collect();
            drop(s);
            // Outside the lock: each drop wakes a waiter.
            drop(removed);
        }
    }

    /// The sender of `id`'s reply slot, if `from`'s reply is still awaited there.
    fn reply(&self, id: u64, from: NodeId) -> Option<oneshot::Sender<Frame>> {
        match self.shard(id).entry(id) {
            std::collections::hash_map::Entry::Occupied(e) if e.get().peer == Some(from) => {
                Some(e.remove().tx)
            }
            _ => None,
        }
    }
}

/// The "deadlines" thread: expires every live `Waits` each `SWEEP`, until none is left.
fn sweep() {
    loop {
        std::thread::sleep(SWEEP);
        let live: Vec<_> = {
            let mut all = SWEPT.lock().unwrap();
            all.retain(|w| w.strong_count() > 0);
            if all.is_empty() {
                return;
            }
            all.iter().filter_map(std::sync::Weak::upgrade).collect()
        };
        let now = Instant::now();
        for w in live {
            Waits(w).expire(now);
        }
    }
}

impl Inner {
    /// Builds the state shared by the cores, router and store handles.
    fn new(
        id: NodeId,
        cores: Vec<CoreTx>,
        state: watch::Receiver<State>,
        net: Option<Arc<Net>>,
        peer_tasks: PeerTasks,
        coords: Vec<NodeId>,
        latest: watch::Receiver<u64>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            id,
            nonce: 0,
            acked: Default::default(),
            cut: Mutex::default(),
            replans: Default::default(),
            cores,
            state,
            applied: Mutex::new((0, Instant::now())),
            owners: Mutex::default(),
            net,
            rt: None,
            coords,
            pending: Waits::start()?,
            peer_tasks,
            restarting: AtomicBool::new(false),
            frozen: AtomicBool::new(false),
            // Random: a stale reply (e.g. to before a restart) must not match a new request.
            ids: crate::api::Padded(AtomicU64::new(obj::rand64())),
            latest,
            horizon: Default::default(),
            hub: broadcast::channel(HUB_CAPACITY).0,
            ctx: OnceLock::new(),
            usage: OnceLock::new(),
            recovered: 0,
            types: Mutex::default(),
            retype: tokio::sync::Notify::new(),
            stalled: AtomicBool::new(false),
            leaving: AtomicBool::new(false),
            released: tokio::sync::Notify::new(),
            behind: Mutex::default(),
            stop: Mutex::default(),
        })
    }

    /// Register before sending. Dropping the guard cancels the slot, even if
    /// the call is abandoned while waiting on the returned receiver.
    fn register(
        &self,
        t: Duration,
        peer: Option<NodeId>,
        group: Option<u32>,
    ) -> (Pending<'_>, oneshot::Receiver<Frame>) {
        let (tx, rx) = oneshot::channel();
        let id = self.ids.0.fetch_add(1, Ordering::Relaxed);
        let due = Instant::now() + t;
        self.pending.shard(id).insert(id, Slot { due, tx, peer, group, write: t == WRITE_TIMEOUT });
        (Pending { waits: Some(&self.pending), id }, rx)
    }

    fn removed(&self, s: &ClusterState) -> Option<ApiError> {
        s.nodes
            .get(&self.id)
            .is_none_or(|i| i.dead)
            .then(|| ApiError::new(503, "ServiceUnavailable", "node removed from cluster"))
    }

    fn peer_route(&self, keys: &[Vec<u8>]) -> Option<(u32, usize)> {
        if keys.iter().any(|k| k.len() < 4) {
            return None;
        }
        let st = self.state.borrow();
        let s = st.as_ref()?;
        if self.removed(s).is_some() {
            return None;
        }
        let g = keys.first().map_or(0, |k| route(s, k));
        Some((g, core_of(&st, g, self.cores.len())))
    }

    /// One line per 10 s naming the groups whose stream watermark holds `rev` back.
    fn log_behind(&self, rev: u64) {
        let mut b = self.behind.lock().unwrap();
        if b.2.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return;
        }
        b.2 = Some(Instant::now());
        eprintln!("tenon: 504 stream behind {}", behind(&b, rev));
    }

    /// Frame `f` from `from` to group g's core (None: every core).
    fn to_cores(&self, from: NodeId, g: Option<u32>, f: Frame) {
        if let Some(g) = g {
            let _ = self.cores[core_of(&self.state.borrow(), g, self.cores.len())]
                .send(CoreIn::Frame(from, f));
            return;
        }
        for c in &self.cores {
            let _ = c.send(CoreIn::Frame(from, f.clone()));
        }
    }

    /// Frame `f` to the cores of the groups this node leads (by the router's state).
    fn to_leaders(&self, from: NodeId, f: Frame) {
        let mut ks = vec![false; self.cores.len()];
        if let Some(st) = self.state.borrow().as_ref() {
            for gr in st.groups.iter().filter(|gr| gr.leader == self.id) {
                ks[gr.home as usize % self.cores.len()] = true;
            }
        }
        for (c, _) in self.cores.iter().zip(ks).filter(|x| x.1) {
            let _ = c.send(CoreIn::Frame(from, f.clone()));
        }
    }

    /// One immutable state shared by every core queue; each core clones it before projecting.
    fn to_cores_state(&self, from: NodeId, st: Arc<ClusterState>) {
        for c in &self.cores {
            let _ = c.send(CoreIn::State(from, Arc::clone(&st)));
        }
    }

    /// Data traffic needs neither the merger nor the coordinator. A peer reader may dispatch
    /// it directly, keeping decode, core wakeups and request spawning off the router's thread.
    /// A group frame keeps `raw` (holding the peer's inbound budget) until its core dequeues it.
    #[allow(clippy::result_large_err)]
    fn peer_held(self: &Arc<Self>, from: NodeId, f: Frame, raw: Bytes) -> Result<(), Frame> {
        match f {
            Frame::Group(g, _) => {
                let k = core_of(&self.state.borrow(), g, self.cores.len());
                let _ = self.cores[k].send(CoreIn::Peer(from, f, raw));
            }
            Frame::Reply { id, .. } | Frame::Rows { id, .. } => {
                if let Some(tx) = self.pending.reply(id, from) {
                    let _ = tx.send(f);
                }
            }
            Frame::Read { id, keys } => {
                let Some((g, k)) = self.peer_route(&keys) else {
                    self.peer_task(from, Frame::Read { id, keys }, raw.len());
                    return Ok(());
                };
                let p = self.peer_tasks[0].clone().try_acquire_many_owned(1).ok();
                let Some(p) = p else {
                    if let Some(r) = refused(Frame::Read { id, keys }, self.cores.len()) {
                        self.respond(from, r);
                    }
                    return Ok(());
                };
                // A closed core queue drops the read; the caller's slot expires and retries.
                let read = CoreIn::PeerRead(from, id, g, keys, p);
                let refuse = |err| {
                    let r = Frame::Rows { id, result: Err(err), horizon: 0 };
                    self.respond(from, r);
                };
                let _ = self.cores[k].send_with(read, Some(&refuse));
            }
            Frame::Forward { .. }
            | Frame::Records { .. }
            | Frame::Txn { .. }
            | Frame::Scan { .. }
            | Frame::Usage { .. } => {
                self.peer_task(from, f, raw.len());
            }
            f => return Err(f),
        }
        Ok(())
    }

    fn peer_task(self: &Arc<Self>, from: NodeId, f: Frame, bytes: usize) {
        let p = permit(&self.peer_tasks, &f, self.cores.len(), bytes);
        // Check after taking a permit so a racing restart either waits for
        // the reply or refuses before enqueue. Lock cleanup still runs.
        if let Frame::Forward { id, .. } | Frame::Txn { id, .. } | Frame::Records { id, .. } = &f
            && self.restarting.load(Ordering::Acquire)
            && !cleanup(&f)
        {
            let r = Frame::Reply { id: *id, result: Err(not_leader()) };
            self.respond(from, r);
            return;
        }
        match p {
            Some(p) => {
                let st = Store(self.clone(), None);
                let serve = async move {
                    st.serve(from, f).await;
                    drop(p)
                };
                match &self.rt {
                    Some(rt) => drop(rt.spawn(serve)),
                    None => drop(tokio::spawn(serve)),
                }
            }
            None => {
                if let Some(r) = refused(f, self.cores.len()) {
                    self.respond(from, r);
                }
            }
        }
    }

    fn respond(&self, to: NodeId, reply: Frame) {
        if !self.net.as_ref().is_some_and(|n| n.reply(to, repl::encode(&reply))) {
            eprintln!("tenon: reply to peer {to} dropped: its send queue is full");
        }
    }

    // A write queued behind a frozen sync can outlive the ballot. Before
    // enqueue we can still safely retry against the next leader; after that
    // a missing result must be reported as Unknown.
    fn submit(&self, k: usize, msg: CoreIn) -> Result<(), ApiError> {
        if matches!(msg, CoreIn::Op(..)) && self.frozen.load(Ordering::Relaxed) {
            return Err(not_leader());
        }
        self.cores[k].send(msg).map_err(|_| not_leader())
    }
}

impl Store {
    /// Dev mode with 2 cores (tests); `data: None` = in memory.
    pub fn spawn(data: Option<&str>, retention: Duration) -> Self {
        let cfg = Config {
            id: 1,
            data: data.into_iter().map(PathBuf::from).collect(),
            retention,
            cores: 2,
            coords: vec![],
            disks: vec![],
        };
        Self::start(cfg, None).expect("start store")
    }

    /// Starts the cores and the router. `net`: the started peer mesh (cluster mode).
    pub fn start(
        cfg: Config,
        net: Option<(Net, mpsc::Receiver<(u32, Bytes)>)>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self::start_cells(cfg, net, 1, None)?.remove(0))
    }

    /// One mesh and one set of storage cores. A physical group id is (cell, group);
    /// inside a cell, group and home numbers remain dense, starting at zero.
    pub fn start_cells(
        cfg: Config,
        net: Option<(Net, mpsc::Receiver<(u32, Bytes)>)>,
        cells: u32,
        groups: Option<u32>,
    ) -> Result<Vec<Self>, Box<dyn std::error::Error>> {
        if !(1..=256).contains(&cells) {
            return Err("--cells must be 1..=256".into());
        }
        if groups.is_some() && !cfg.coords.is_empty() {
            return Err("set --groups on coordinators".into());
        }
        let groups = groups.unwrap_or((8 * cfg.cores as u32).max(cells));
        if groups < cells || groups >= (1 << 24) {
            return Err(
                "invalid group count: need at least one per cell and fewer than 2^24".into()
            );
        }
        let layout = layout::pin(&cfg.data, cfg.cores, cells)?;
        let dir = cfg.data.first();
        let dev = cfg.coords.is_empty();
        let coords: Vec<NodeId> = match dev {
            true => vec![DEV_COORD],
            false => cfg.coords.iter().map(|c| c.0).collect(),
        };
        let start = Instant::now();
        let (mesh, net_rx) = net.unzip();
        let mut recovered = vec![0u64; cells as usize];
        let mut nonce = 0;
        let mut disks = cfg.disks.into_iter();
        let disk = |k: usize, given: Option<Box<dyn Disk>>| -> std::io::Result<Box<dyn Disk>> {
            Ok(match (given, dir) {
                (Some(d), _) => d,
                (_, Some(_)) => {
                    Box::new(RealDisk::new(cfg.data[k % cfg.data.len()].join(format!("core-{k}")))?)
                }
                (_, None) => Box::new(SimDisk::new(k as u64)),
            })
        };
        let ds = (0..cfg.cores).map(|k| disk(k, disks.next()));
        let ds = ds.collect::<std::io::Result<Vec<_>>>()?;
        if let Some(d) = dir {
            coordinator::pin_id(d, "id", cfg.id)?;
        }
        // Cores recover (WAL replay) in parallel.
        let opened: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (ds.into_iter())
                .map(|d| s.spawn(|| Lsm::open(d, Options::new(obj::merge, obj::filter))))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut lsms = vec![];
        for (k, lsm) in opened.into_iter().enumerate() {
            let mut lsm = lsm?;
            lsm.cells(cells);
            // Replay can discard a torn first record. Never let data_nonce mint
            // a replacement for an initialized volume set's cell-zero nonce.
            // All cores' data-dir nonces stand for the node (nonce fence): wiping any core changes it.
            let core_id = repl::host::open_nonce(&mut lsm, !layout.initialized_set())
                .map_err(|e| format!("storage core {k}: {e}"))?;
            nonce = node_nonce(nonce, k, core_id);
            for cell in 0..cells {
                lsm.select(cell);
                let r = &mut recovered[cell as usize];
                *r = (*r).max(machine::recovered(&lsm));
            }
            lsm.select(0);
            lsms.push(lsm);
        }
        layout.finish()?;
        let pressure = core::disk_pressure(&cfg.data)?;
        let mut inputs: Vec<_> =
            (0..cfg.cores).map(|_| (Arc::new(core::Bell::default()), vec![])).collect();
        let mut net_rx = net_rx.map(|rx| coordinator::inputs(cells, rx).into_iter());
        let mut stores = Vec::new();
        let tasks = peer_tasks(cfg.cores);
        for cell in 0..cells {
            let net = mesh.as_ref().map(|net| Arc::new(net.cell(cell, cells)));
            let net_rx = net_rx.as_mut().and_then(Iterator::next);
            let (out, out_rx) = mpsc::unbounded_channel();
            let horizon = Arc::new(AtomicU64::new(0));
            let mut cores = vec![];
            // Rotate the logical cores on disk so cells with few groups don't all
            // put home 0 on the same physical core. Both counts are pinned on disk.
            let offset = cell as usize % cfg.cores;
            let (before, after) = inputs.split_at_mut(offset);
            for (k, (bell, drivers)) in after.iter_mut().chain(before).enumerate() {
                let core = Core {
                    pressure: pressure.clone(),
                    idx: k,
                    cores: cfg.cores,
                    id: cfg.id,
                    coords: coords.clone(),
                    retention: cfg.retention,
                    start,
                    out: out.clone(),
                    horizon: horizon.clone(),
                    nonce,
                    net: net.clone(),
                };
                let (tx, rx) = core::inbox_on(bell.clone());
                drivers.push((core, rx));
                cores.push(tx);
            }
            let (state_tx, state) = watch::channel(None);
            let (latest_tx, latest) = watch::channel(0);
            let rt = tokio::runtime::Handle::try_current().ok();
            let rt =
                rt.filter(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
            let mut inner =
                Inner::new(cfg.id, cores, state, net, tasks.clone(), coords.clone(), latest)?;
            inner.rt = rt;
            inner.nonce = nonce;
            inner.horizon = horizon;
            inner.recovered = recovered[cell as usize];
            let inner = Arc::new(inner);
            let store = Store(inner.clone(), Some(Arc::new(Life(inner.clone()))));
            let (stop, stop_rx) = oneshot::channel();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            let cdir = dir.filter(|_| dev).map(|d| d.join(format!("coordinator-{cell}")));
            if let Some(d) = &cdir {
                create_dir_durable(d)?;
            }
            // Own thread: the embedded `Coordinator` is not `Send`.
            let run = move || {
                let (mut done, mut coord, mut disk_h) = (None, None, None);
                if dev {
                    let durable = cdir.as_deref().map(coordinator::load).transpose();
                    let durable = durable
                        .unwrap_or_else(|e| core::fatal(&format!("coordinator register: {e}")))
                        .flatten();
                    let cc = coord::Config {
                        coords: vec![DEV_COORD],
                        nodes: vec![cfg.id],
                        addrs: vec![],
                        groups: groups / cells + u32::from(cell < groups % cells),
                        chunk: coord::CHUNK,
                        seq_lease: coord::SEQ_LEASE,
                        dead_timeout: 30 * 60_000,
                        split: 0,
                    };
                    let seed = start.elapsed().as_nanos() as u64 ^ 0x5eed;
                    let (disk, d, h) = coordinator::disk::<Vec<C>>(cdir);
                    let c = Coordinator::new(DEV_COORD, cc, durable.as_ref(), Rng(seed));
                    (done, coord, disk_h) = (Some(d), Some((c, disk)), Some(h));
                }
                let r = Router::new(
                    Store(inner.clone(), None),
                    start,
                    state_tx,
                    vec![Default::default(); cfg.cores],
                    latest_tx,
                    coord,
                );
                rt.block_on(r.run(out_rx, net_rx, done, stop_rx));
                inner.pending.redirect(None);
                // The router dropped its sender: no register write after shutdown.
                disk_h.map(|h| h.join());
            };
            let h = std::thread::Builder::new().name(format!("router-{cell}")).spawn(run)?;
            *store.0.stop.lock().unwrap() = Some((stop, h));
            stores.push(store);
        }
        if let Some(net) = mesh
            && stores[0].0.rt.is_some()
        {
            let weak: Vec<_> = stores.iter().map(|s| Arc::downgrade(&s.0)).collect();
            net.intercept(move |from, frame| {
                if coords.contains(&from) {
                    return false;
                }
                let Some((cell, b)) = Net::split(cells, frame.clone()) else { return true };
                let Some(s) = weak[cell as usize].upgrade() else { return true };
                // Data goes straight to the core. Keep stream/control frames in router order.
                let Some((tag, _)) = repl::decode_prefix::<u32>(&b) else { return false };
                if !(1..FIRST_STREAM_FRAME).contains(&tag) && tag != repl::host::RECORDS_FRAME {
                    return false;
                }
                repl::decode::<Frame>(&b).is_none_or(|f| s.peer_held(from, f, b).is_ok())
            });
        }
        for (k, (mut lsm, (_, drivers))) in lsms.into_iter().zip(inputs).enumerate() {
            lsm.background(&format!("compact-{k}"))?;
            std::thread::Builder::new()
                .name(format!("core-{k}"))
                .spawn(move || Core::run_cells(lsm, drivers))?;
        }
        Ok(stores)
    }

    /// A fresh scan needs a live stream even on an empty store: the first cut omits
    /// everything at or below the latest group start. Only the extra wait for
    /// locally recovered revisions is optional (the scan reads from leaders).
    pub async fn recovered(&self) {
        let mut rx = self.0.latest.clone();
        if rx.changed().await.is_err() {
            return;
        }
        let r = self.0.recovered;
        let _ = tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|l| *l >= r)).await;
    }

    /// Waits (bounded) until the merged stream has published once. A list may scan from here:
    /// each group's leader serves its own rows, so an acked write is already in the answer even
    /// when a stalled group holds the merged watermark (and this Store's `acked` rev) back.
    pub async fn ready(&self) -> Result<(), ApiError> {
        published(self.0.latest.clone(), 0).await
    }

    /// A handle that does not keep the node running (for hooks stored inside it).
    pub fn weak(&self) -> Self {
        Store(self.0.clone(), None)
    }

    pub fn set_ctx(&self, f: CtxFn) {
        let _ = self.0.ctx.set(f);
    }

    pub(crate) fn attach_gates(&self, gates: &mut StorageGates, registry: &crate::authn::Registry) {
        gates.attach(&self.0.cores, registry);
    }

    /// Writes and transactions whose first attempt a group rejected for their index changes
    /// (`NeedsTxn`), or whose planned unique-value join was stale (`409 Conflict`), and that
    /// ran again with a plan (`replan`); zero when the plan was right the first time.
    pub fn replans(&self) -> u64 {
        self.0.replans.0.load(Ordering::Relaxed)
    }

    pub async fn op(&self, op: Op, ctx: Ctx) -> Result<Outcome, ApiError> {
        let s = Arc::new(Submit { op, ctx, exp: vec![] });
        let raw = [Item::Write(s.clone())];
        let mut outs = match self.preplan(&raw).await {
            Some(plan) => self.commit(&raw, &plan, None).await?,
            // No index changes elsewhere: its own group commits it in one round.
            None => match rerouted(|| self.op1(s.clone())).await {
                Err(e) if e.code == 3 => self.replan(&raw, e, None).await?,
                r => return r,
            },
        };
        outs.pop().ok_or_else(|| ApiError::internal("bad reply"))
    }

    async fn op1(&self, s: Arc<Submit>) -> Result<Outcome, ApiError> {
        let g = route(&*self.st().await?, &s.op.key().data());
        let forward = |id| Frame::Forward {
            id,
            op: forward_write(&s),
            user: s.ctx.ident.user.clone(),
            groups: s.ctx.ident.groups.clone(),
            version: s.ctx.version.clone(),
            auth_rev: s.ctx.auth_rev,
        };
        let local = |tx| CoreIn::Op(g, MOp::Op(s.clone()), tx);
        let out = self.call(g, local, forward, outcomes, WRITE_TIMEOUT).await?;
        let out = out.into_iter().next().ok_or_else(|| ApiError::internal("bad reply"))?;
        self.0.acked.0.fetch_max(out.record.rev, Ordering::Relaxed);
        Ok(out)
    }

    /// A transaction: every condition `(key, rv)` holds (`machine::Item::Cond`) and every write
    /// applies, each at its own revision, or nothing does (409 naming the failed condition, or
    /// the failed write's error). The writes' outcomes, in order. Items of one group commit in
    /// one round; across groups, see `txn2`.
    pub async fn txn(
        &self,
        conds: Vec<(Vec<u8>, u64)>,
        writes: Vec<(Op, Ctx)>,
    ) -> Result<Vec<Outcome>, ApiError> {
        self.txn_held(conds, writes, None).await
    }

    pub(crate) async fn txn_held(
        &self,
        conds: Vec<(Vec<u8>, u64)>,
        writes: Vec<(Op, Ctx)>,
        work: Option<&TxnWork>,
    ) -> Result<Vec<Outcome>, ApiError> {
        let conds = conds.into_iter().map(|(k, rv)| Item::Cond(k, rv));
        let writes = (writes.into_iter()).map(|(op, ctx)| Submit { op, ctx, exp: vec![] });
        let items: Vec<Item> = conds.chain(writes.map(|s| Item::Write(s.into()))).collect();
        let plan = self.preplan(&items).await;
        self.commit(&items, plan.as_deref().unwrap_or(&items), work).await
    }

    async fn commit(
        &self,
        raw: &[Item],
        plan: &[Item],
        work: Option<&TxnWork>,
    ) -> Result<Vec<Outcome>, ApiError> {
        match rerouted(|| self.txn1(plan, work)).await {
            Err(e) if e.code == 3 => self.replan(plan, e, work).await,
            // A stale preplan can expect a unique join the object already has: re-evaluate
            // with empty expectations (a genuine unique conflict still fails after that).
            Err(e) if e.code == 409 && plan.len() > raw.len() => self.replan(raw, e, work).await,
            r => r.inspect(|outs| self.acked(outs)),
        }
    }

    /// `items` with its writes' index changes planned from the objects' current records
    /// (`machine::planned`), so the first Prepare expects them and no attempt is wasted on
    /// `NeedsTxn`. A create has no old values (it commits only on an absent key); a patch,
    /// update or delete likely to change memberships reads its record first, one point read
    /// per group, in parallel. A write that cannot be evaluated now is left
    /// unplanned: the commit decides, and `replan` still covers an object that changed after
    /// this read.
    async fn preplan(&self, items: &[Item]) -> Option<Vec<Item>> {
        if self.state().is_some_and(|s| s.groups.len() <= 1) {
            return None;
        }
        fn indexed(item: &Item) -> Option<&Submit> {
            let Item::Write(s) = item else { return None };
            s.op.may_reindex(&s.ctx.indexes).then_some(s)
        }
        let writes = items.iter().filter_map(indexed);
        writes.clone().next()?;
        // get_many returns results in request order, so the second pass consumes one
        // record per non-create without a map from item positions to records.
        let reads: Vec<_> =
            writes.clone().filter(|s| !s.op.is_create()).map(|s| s.op.key().data()).collect();
        let mut records =
            if reads.is_empty() { vec![] } else { self.get_many(reads).await.ok()? }.into_iter();
        let now = obj::now_rfc3339();
        let mut cs = HashMap::new();
        for s in writes {
            let cur = if s.op.is_create() { None } else { records.next()? };
            let p = obj::plan(&s.op, &s.ctx, cur.as_ref(), &now).ok()?;
            let ch = obj::changes(&s.ctx, s.op.key(), cur.as_ref(), &p).ok()?;
            if !ch.is_empty() {
                cs.insert(s.op.key().data(), ch);
            }
        }
        if cs.is_empty() {
            return None;
        }
        let st = self.st().await.ok()?;
        let plan = machine::planned(items, &cs, |k| route(&st, k));
        (plan.len() > items.len()).then_some(plan)
    }

    fn acked(&self, outs: &[Outcome]) {
        let rev = outs.iter().map(|o| o.record.rev).max().unwrap_or(0);
        self.0.acked.0.fetch_max(rev, Ordering::Relaxed);
    }

    /// `items` as a transaction with the index changes of their writes (`machine::planned`):
    /// the ones planned before (`Submit::exp`) and those named by `NeedsTxn` `e`, which
    /// overwrite a stale plan (a write's changes depend on its object, which may change
    /// meanwhile: at most `REPLANS` times).
    async fn replan(
        &self,
        items: &[Item],
        mut e: ApiError,
        work: Option<&TxnWork>,
    ) -> Result<Vec<Outcome>, ApiError> {
        self.0.replans.0.fetch_add(1, Ordering::Relaxed);
        // Keep the writes whose preplan was right: only a stale write needs a new plan.
        let mut cs: HashMap<Vec<u8>, Vec<obj::Chg>> = items
            .iter()
            .filter_map(|i| match i {
                Item::Write(s) if !s.exp.is_empty() => Some((s.op.key().data(), s.exp.clone())),
                _ => None,
            })
            .collect();
        for _ in 0..REPLANS {
            cs.extend(machine::needed(&e).into_iter().map(|(k, c)| (k.into_vec(), c)));
            let st = self.st().await?;
            let items = machine::planned(items, &cs, |k| route(&st, k));
            match rerouted(|| self.txn1(&items, work)).await {
                Err(x) if x.code == 3 => e = x,
                r => return r.inspect(|outs| self.acked(outs)),
            }
        }
        Err(ApiError::conflict("the written objects' index values keep changing; please retry"))
    }

    async fn txn1(&self, items: &[Item], work: Option<&TxnWork>) -> Result<Vec<Outcome>, ApiError> {
        let st = self.st().await?;
        let gs: Vec<u32> = items.iter().map(|i| route(&st, &i.key())).collect();
        // The primary, where it commits: the first write (the first item if none).
        let p = (items.iter()).position(|i| matches!(i, Item::Write(_))).unwrap_or(0);
        match gs.get(p) {
            None => Ok(vec![]),
            Some(&g) if gs.iter().all(|&x| x == g) => self.txn_at(g, Step::One, items).await,
            // A task of its own: a request dropped mid-way (its client gone) must not leave the
            // locks it took for the resolver. Share the item reservation before detaching.
            Some(_) => {
                let (st, items) = (self.weak(), items.to_vec());
                let work = work.cloned();
                let t = tokio::spawn(async move { st.txn2(&items, &gs, p, work.as_ref()).await });
                t.await.map_err(|e| ApiError::internal(e.to_string()))?
            }
        }
    }

    /// Items in several groups (`gs`; `p`: the primary): tx locks them with `Prepare` in each
    /// group but the primary's, in parallel (any failure aborts), then `Decide` there evaluates
    /// the primary's own items and commits (if its outcome is unknown, an abort decides), then
    /// `Finish` applies the writes and releases the locks: the writes' groups' before the
    /// reply, the others' after it, and then the commit record goes.
    async fn txn2(
        &self,
        items: &[Item],
        gs: &[u32],
        p: usize,
        work: Option<&TxnWork>,
    ) -> Result<Vec<Outcome>, ApiError> {
        let (tx, pg, primary) = (obj::rand64().max(1), gs[p], items[p].key());
        let until = obj::now_ms() + TXN_TIMEOUT.as_millis() as u64;
        // Per group: its items, and their indices among the request's conditions and writes.
        let mut by: BTreeMap<u32, (Vec<Item>, [Vec<usize>; 2])> = BTreeMap::new();
        let mut n = [0, 0];
        for (i, &g) in items.iter().zip(gs) {
            let (is, ix) = by.entry(g).or_default();
            if let Some(w) = match i {
                Item::Cond(..) => Some(0),
                Item::Write(_) => Some(1),
                Item::Change(_) => None,
            } {
                ix[w].push(n[w]);
                n[w] += 1;
            }
            is.push(i.clone());
        }
        let (mine, ix) = by.remove(&pg).unwrap_or_default();
        // The other groups' locked keys: the writes (with their request index), the other
        // keys of the groups with writes or index changes, the others.
        let (mut ws, mut rs, mut ro) = (vec![], vec![], vec![]);
        for (is, x) in by.values() {
            let mut w = x[1].iter();
            let ro1 = is.iter().all(|i| matches!(i, Item::Cond(..)));
            for i in is {
                match i {
                    Item::Write(_) => ws.push((*w.next().unwrap(), i.key())),
                    _ if ro1 => ro.push(i.key()),
                    _ => rs.push(i.key()),
                }
            }
        }
        ws.sort();
        rs.sort();
        rs.dedup();
        let parts: Vec<Vec<u8>> = ws.iter().map(|w| w.1.clone()).chain(rs).collect();
        let all: Vec<Vec<u8>> = parts.iter().chain(&ro).cloned().collect();
        let prepare = Step::Prepare { tx, primary: primary.clone().into() };
        let prep = by.iter().map(|(&g, (is, x))| {
            let step = prepare.clone();
            Box::pin(async move { Ok(self.txn_at(g, step, is).await.map_err(|e| renamed(e, x))) })
                as Join<'_, _>
        });
        let errs = join_all(prep.collect()).await?.into_iter().filter_map(Result::err);
        let errs: Vec<ApiError> = errs.collect();
        if !errs.is_empty() {
            let _ = self.finish(tx, 0, &all, 0).await;
            // Every write needing other index changes, so one plan has them all.
            let need = || machine::needs(errs.iter().flat_map(machine::needed).collect());
            return Err(errs.iter().find(|e| e.code != 3).cloned().unwrap_or_else(need));
        }
        let step = Step::Decide {
            tx,
            primary: primary.clone().into(),
            commit: true,
            parts: parts.iter().map(|k| k.clone().into()).collect(),
            until,
        };
        let r = (self.txn_at(pg, step, &mine).await).and_then(|mut v| {
            let d = v.pop().ok_or_else(|| ApiError::internal("bad reply"))?;
            Ok((d.record.rev, v))
        });
        let (d, outs) = match r {
            Ok(r) => r,
            Err(e) if e.code != 500 && e.code != 504 => {
                let _ = self.finish(tx, 0, &all, 0).await;
                return Err(renamed(e, &ix));
            }
            Err(e) => match self.decide(tx, &primary).await {
                Ok(d) if d > 0 => (d, vec![]),
                Ok(_) => {
                    let _ = self.finish(tx, 0, &all, 0).await;
                    return Err(e);
                }
                Err(_) => return Err(e),
            },
        };
        // An index-only participant returns no object outcome. Even when the
        // primary supplied every object, do not acknowledge until all index
        // updates are visible. On failure leave the decision for the resolver.
        let done = self.finish(tx, d, &parts, ws.len()).await.map_err(|_| lost(WRITE_TIMEOUT))?;
        let (st, record) = (self.weak(), !parts.is_empty());
        let work = work.cloned();
        tokio::spawn(async move {
            let _work = work;
            if st.finish(tx, d, &ro, 0).await.is_ok() && record {
                let step = Step::Forget { tx, primary: primary.clone().into() };
                let _ = st.at_primary(&primary, step).await;
            }
        });
        // Committed: an outcome missing (another finished it: the resolver, or after an
        // unknown Decide) or not known yet (the resolver finishes it) is unknown to the client.
        let mut out: Vec<Option<Outcome>> = (0..n[1]).map(|_| None).collect();
        for (&w, o) in ix[1].iter().zip(outs) {
            out[w] = Some(o);
        }
        for ((w, _), o) in ws.iter().zip(done) {
            out[*w] = o;
        }
        let out = out.into_iter().collect::<Option<_>>();
        out.ok_or_else(|| ApiError::new(504, "Timeout", core::UNKNOWN))
    }

    /// `Finish` of tx's locks on `keys` at `at`, each sent to its group now (again if it moved).
    /// Per key, its write's outcome if it is one of the first `want` and found (a group replies
    /// its writes' outcomes in order).
    async fn finish(
        &self,
        tx: u64,
        at: u64,
        keys: &[Vec<u8>],
        want: usize,
    ) -> Result<Vec<Option<Outcome>>, ApiError> {
        let deadline = tokio::time::Instant::now() + RETRY;
        let mut out: Vec<Option<Outcome>> = keys.iter().map(|_| None).collect();
        let mut left: Vec<usize> = (0..keys.len()).collect();
        let mut chunk = usize::MAX;
        while !left.is_empty() {
            let st = self.st().await?;
            if chunk != usize::MAX {
                // A key may also be a condition. Keep its first occurrence (writes come
                // first) so a different chunk cannot release it and take the reply.
                let mut seen = std::collections::HashSet::new();
                left.retain(|&i| seen.insert(&keys[i]));
            }
            let mut by: BTreeMap<(u32, usize), Vec<usize>> = BTreeMap::new();
            for (pos, i) in left.drain(..).enumerate() {
                by.entry((route(&st, &keys[i]), pos / chunk)).or_default().push(i);
            }
            let fs = by.into_iter().map(|((g, _), ix)| {
                let keys = ix.iter().map(|&i| keys[i].clone().into()).collect();
                let step = Step::Finish { tx, at, keys };
                Box::pin(async move { Ok((self.txn_at(g, step, &[]).await, ix)) }) as Join<'_, Fin>
            });
            for (r, ix) in join_all(fs.collect()).await? {
                match r {
                    Ok(outs) => {
                        let w: Vec<usize> = ix.into_iter().filter(|&i| i < want).collect();
                        if w.len() == outs.len() {
                            w.into_iter().zip(outs).for_each(|(i, o)| out[i] = Some(o));
                        }
                    }
                    // A move can coalesce separately prepared groups; shared lock rows
                    // can grow, too. A refused Finish applied nothing. As after a split,
                    // finish smaller sets of locks at the same decision, down to one
                    // indivisible key (bounded at Prepare). Also covers resolver/abort.
                    Err(e) if e.code == 413 && ix.len() > 1 => {
                        chunk = chunk.min(ix.len() / 2);
                        left.extend(ix);
                    }
                    // Finish is idempotent at the same transaction and decision.
                    // A lost reply can safely be redelivered, even after a move.
                    Err(e)
                        if matches!(e.code, 1 | 429 | 504)
                            && tokio::time::Instant::now() < deadline =>
                    {
                        left.extend(ix)
                    }
                    Err(e) => return Err(e),
                }
            }
            if !left.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        Ok(out)
    }

    /// `step` (without items) at the group of `primary`, routed at each try.
    async fn at_primary(&self, primary: &[u8], step: Step) -> Result<Vec<Outcome>, ApiError> {
        rerouted(|| {
            let step = step.clone();
            async move {
                let g = route(&*self.st().await?, primary);
                self.txn_at(g, step, &[]).await
            }
        })
        .await
    }

    /// Decides tx at its primary's group, by an abort unless it committed: the commit's rev,
    /// else 0.
    async fn decide(&self, tx: u64, primary: &[u8]) -> Result<u64, ApiError> {
        let step = Step::Decide {
            tx,
            primary: primary.to_vec().into(),
            commit: false,
            parts: vec![],
            until: 0,
        };
        let v = self.at_primary(primary, step).await?;
        Ok(v.last().map_or(0, |o| o.record.rev))
    }

    /// One sweep per core at a time. A stalled disk or unreachable primary
    /// must not block the next sweep on every other core in this cell.
    fn resolve(&self, tasks: &mut [Option<tokio::task::JoinHandle<()>>], old: u64) {
        for (k, task) in tasks.iter_mut().enumerate() {
            if task.as_ref().is_none_or(|r| r.is_finished()) {
                let sweep = self.clone().resolve_core(k, old);
                *task = Some(match &self.0.rt {
                    Some(rt) => rt.spawn(sweep),
                    None => tokio::spawn(sweep),
                });
            }
        }
    }

    /// Resolve old locks at their primary. Forget a commit only after
    /// confirming all its participants have finished.
    async fn resolve_core(self, k: usize, old: u64) {
        let Ok(v) = self.ask(k, |tx| CoreIn::Stuck(old, tx), READ_TIMEOUT).await else {
            return;
        };
        let st = &self;
        let one = |(tx, primary, keys, d): machine::Stuck| {
            Box::pin(async move {
                let at = match d {
                    Some(d) => Ok(d),
                    None => st.decide(tx, &primary).await,
                };
                if let Ok(at) = at
                    && st.finish(tx, at, &keys, 0).await.is_ok()
                    && d.is_some()
                {
                    let step = Step::Forget { tx, primary: primary.clone().into() };
                    let _ = st.at_primary(&primary, step).await;
                }
                Ok(())
            }) as Join<'_, ()>
        };
        let _ = join_all(v.into_iter().map(one).collect()).await;
    }

    /// `step` on `items` (all in group g) at g's leader.
    async fn txn_at(&self, g: u32, step: Step, items: &[Item]) -> Result<Vec<Outcome>, ApiError> {
        let forward = |id| {
            let (mut conds, mut changes, mut writes) = (vec![], vec![], vec![]);
            let mut ident = Identity::default();
            let mut auth_rev = 0;
            for item in items {
                match item {
                    Item::Cond(key, rv) => conds.push((key.clone().into(), *rv)),
                    Item::Change(c) => changes.push(c.clone()),
                    Item::Write(s) => {
                        if writes.is_empty() {
                            ident = s.ctx.ident.clone();
                        }
                        auth_rev = auth_rev.max(s.ctx.auth_rev);
                        let op = forward_write(s).into();
                        writes.push((op, s.ctx.version.clone(), s.exp.clone()));
                    }
                }
            }
            Frame::Txn {
                id,
                g,
                step: Box::new(rebase(step.clone(), obj::now_ms(), 0)),
                conds,
                changes,
                writes,
                user: ident.user,
                groups: ident.groups,
                auth_rev,
            }
        };
        let local = |tx| {
            let (step, items) = (step.clone(), items.to_vec());
            CoreIn::Op(g, MOp::Txn { step, items }, tx)
        };
        self.call(g, local, forward, outcomes, WRITE_TIMEOUT).await
    }

    /// Before cleanup, wait for a durable grant floor, then for all earlier
    /// grants to settle. The router coalesces all jobs into one request.
    pub(crate) fn creates_fenced(&self, platform: bool, rev: u64) -> bool {
        let mut c = self.0.cut.lock().unwrap();
        let i = usize::from(platform);
        c.want[i] = c.want[i].max(rev);
        c.ack[i] >= rev && self.latest() >= c.through
    }

    /// Waits until the merged stream published `rev` and every write acked through this Store
    /// (read-your-writes: a list or watch started after an acked write includes it). 504 if it
    /// did not catch up within `RETRY`: the caller must fail rather than miss it.
    pub async fn fresh(&self, rev: u64) -> Result<(), ApiError> {
        let rev = rev.max(self.0.acked.0.load(Ordering::Relaxed));
        let r = published(self.0.latest.clone(), rev).await;
        r.inspect_err(|_| self.0.log_behind(rev))
    }

    pub async fn get(&self, key: &[u8]) -> Result<Option<Record>, ApiError> {
        Ok(self.get_row(key.to_vec()).await?.and_then(|b| obj::decode_record(&b)))
    }

    pub(crate) async fn get_row(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>, ApiError> {
        let mut rows = self.read_batch([key], false).await?;
        Ok(rows.pop().flatten())
    }

    /// Point reads of object keys, one request per group, on each group's leader; the groups are
    /// read concurrently.
    pub async fn get_many(&self, keys: Vec<Vec<u8>>) -> Result<Vec<Option<Record>>, ApiError> {
        let rows = self.get_rows(keys).await?;
        Ok(rows.into_iter().map(|v| v.and_then(|b| obj::decode_record(&b))).collect())
    }

    /// `get_many`'s stored rows.
    pub async fn get_rows(&self, keys: Vec<Vec<u8>>) -> Result<Vec<Option<Vec<u8>>>, ApiError> {
        self.read_batch(keys, false).await
    }

    /// As `get_rows` for an index's data keys, but refuse an oversized batch
    /// so the caller can fall back to ordinary point reads in member order.
    pub(crate) async fn small_rows(
        &self,
        keys: &mut [Vec<u8>],
    ) -> Result<Vec<Option<Vec<u8>>>, ApiError> {
        for k in &mut *keys {
            k[..4].copy_from_slice(&SMALL_READ);
        }
        let rows = rerouted(|| self.get_many1(keys)).await;
        for k in keys {
            k[..4].fill(0);
        }
        rows
    }

    pub(crate) async fn read_batch(
        &self,
        mut keys: impl AsMut<[Vec<u8>]>,
        fleet: bool,
    ) -> Result<Vec<Option<Vec<u8>>>, ApiError> {
        // Only the authorized watch knows the scope. Set it on every key before
        // splitting by group: a fleet batch can reach a leader as a single UID.
        let keys = keys.as_mut();
        for k in &mut *keys {
            let prefix = k.first_chunk_mut().ok_or_else(|| ApiError::bad_request("short key"))?;
            *prefix = if fleet { FLEET_READ } else { [0; 4] };
        }
        rerouted(|| self.get_many1(keys)).await
    }

    /// The group owning key k, and the topology epoch.
    pub async fn owner(&self, k: &[u8]) -> Result<(u32, u64), ApiError> {
        let st = self.st().await?;
        Ok((route(&st, k), st.topo.last().map_or(0, |t| t.e)))
    }

    async fn read_group<'a>(
        &self,
        g: u32,
        keys: impl ExactSizeIterator<Item = &'a Vec<u8>> + Clone,
    ) -> Result<Vec<Option<Vec<u8>>>, ApiError> {
        // Only the local queue needs owned keys. Encode forwards from the caller's batch.
        let local = |tx| CoreIn::Read(g, keys.clone().cloned().collect(), tx);
        let remote = |id| repl::host::read_frame(id, keys.clone());
        self.call(g, local, remote, |f| Ok(rows(f)?.0), READ_TIMEOUT).await
    }

    // An interrupted transaction can publish the object before its index.
    // Every member, including a continuation, shares the value's lock.
    async fn index_ready(&self, g: u32, key: &[u8]) -> Result<(), ApiError> {
        let v = obj::value_of_member(&key[4..]);
        let lock = machine::lock_key(&key[..4 + v.len()]);
        let deadline = tokio::time::Instant::now() + RETRY;
        let mut through = None;
        let mut delay = Duration::from_millis(1);
        loop {
            let rows = self.read_group(g, std::iter::once(&lock)).await?;
            let [row] = &rows[..] else { return Err(ApiError::internal("missing lock reply")) };
            let Some(raw) = row else { return Ok(()) };
            if !machine::index_pending(raw, &mut through)? {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(ApiError::too_many(machine::LOCKED));
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(100));
        }
    }

    async fn get_many1(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>, ApiError> {
        let st = self.st().await?;
        for key in keys.iter().filter(|k| k.get(4) == Some(&b'g')) {
            self.index_ready(route(&st, key), key).await?;
        }
        if let [key] = keys {
            // No fan-out or reordering. Keep the same zip semantics for a short or long reply.
            let mut vals = self.read_group(route(&st, key), keys.iter()).await?;
            vals.resize_with(1, || None);
            return Ok(vals);
        }
        let mut by: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (i, k) in keys.iter().enumerate() {
            by.entry(route(&st, k)).or_default().push(i);
        }
        let read = |g: u32, idx: Vec<usize>| async move {
            let vals = self.read_group(g, idx.iter().map(|&i| &keys[i])).await?;
            Ok::<Read, ApiError>((idx, vals))
        };
        let reads = by.into_iter().map(|(g, idx)| Box::pin(read(g, idx)) as Join<'_, Read>);
        let mut out = vec![None; keys.len()];
        for (idx, vals) in join_all(reads.collect()).await? {
            for (i, v) in idx.into_iter().zip(vals) {
                out[i] = v;
            }
        }
        Ok(out)
    }

    /// Next page of `[lo, to)` over all groups in order: `cursor`'s group prefix is the group being
    /// scanned (start with `cursor = lo`, prefix 0). Returned keys have prefix 0; `cursor` advances
    /// past them. Empty = done.
    pub async fn scan_page(
        &self,
        cursor: &mut Vec<u8>,
        lo: &[u8],
        to: &[u8],
        limit: usize,
    ) -> Result<Rows, ApiError> {
        let deadline = tokio::time::Instant::now() + RETRY;
        loop {
            let (gs, e) = self.topo().await?;
            let Some(g) = page_group(&gs, lo, cursor) else {
                return Ok(vec![]);
            };
            let r = self.scan_group(g, e, cursor, to, limit).await;
            if stale(&r, deadline).await {
                continue;
            }
            let rows = r?.0;
            if page_past(lo, g, cursor, &rows) {
                return Ok(rows);
            }
        }
    }

    /// One page of `[from, to)` (prefix ignored) of group g; keys with prefix 0, and the serving
    /// replica's horizon read after the scan.
    pub async fn scan_group(
        &self,
        g: u32,
        e: u64,
        from: &[u8],
        to: &[u8],
        limit: usize,
    ) -> Result<(Rows, u64), ApiError> {
        if from.get(4) == Some(&b'g') {
            self.index_ready(g, from).await?;
        }
        let (from, to) = (in_group(from, g), in_group(to, g));
        let local = |tx| CoreIn::Scan(g, e, from.clone(), to.clone(), limit, tx);
        let remote =
            |id| Frame::Scan { id, e, from: from.clone(), to: to.clone(), limit: limit as u32 };
        let parse = |f| {
            let (v, h) = rows(f)?;
            let mut v = v.into_iter().map(Option::unwrap_or_default);
            let mut r = Vec::with_capacity(v.len() / 2);
            while let (Some(k), Some(v)) = (v.next(), v.next()) {
                r.push((k, v));
            }
            Ok((r, h))
        };
        let (mut rows, h): (Rows, _) = self.call(g, local, remote, parse, READ_TIMEOUT).await?;
        for (key, _) in &mut rows {
            key[..4].fill(0);
        }
        Ok((rows, h))
    }

    /// `Pages` of `[lo, to)` over the owners `gs` of epoch `e` from `cursor` (as `scan_page`'s:
    /// its group prefix is the group to resume), at most `page` rows per request.
    pub fn pages(
        &self,
        cursor: &[u8],
        lo: &[u8],
        to: &[u8],
        page: usize,
        (gs, e): (Arc<[u32]>, u64),
    ) -> Pages {
        let c = u32::from_be_bytes(cursor[..4].try_into().unwrap());
        Pages {
            st: self.clone(),
            e,
            cursor: cursor.to_vec(),
            lo: lo.to_vec(),
            to: to.to_vec(),
            page,
            next: gs.partition_point(|&g| g < c),
            groups: gs,
            slots: BTreeMap::new(),
            js: tokio::task::JoinSet::new(),
            flying: (0, 0),
            buffered: 0,
            seen: (0, 0),
            sized: (0, 0),
            throttled: false,
        }
    }

    /// One page of g (as `scan_group`'s rows), retried while routed by an older epoch until the
    /// topology moved past `e` (then Stale: the caller starts over).
    pub async fn page_of(
        &self,
        g: u32,
        e: u64,
        from: &[u8],
        to: &[u8],
        limit: usize,
    ) -> Result<Rows, ApiError> {
        let deadline = tokio::time::Instant::now() + RETRY;
        loop {
            let r = self.scan_group(g, e, from, to, limit).await;
            if !stale(&r, deadline).await || self.topo().await?.1 != e {
                return r.map(|(rows, _)| rows);
            }
        }
    }

    /// Whether this node has peers (reads may be remote).
    pub fn peers(&self) -> bool {
        self.0.net.is_some()
    }

    /// Count a watch of `typ` (`n` = 1 or -1); `Some(since)` once the stream carries `typ`.
    pub fn watch_type(&self, typ: &str, n: isize) -> Option<u64> {
        let mut t = self.0.types.lock().unwrap();
        let c = t.0.entry(typ.into()).or_default();
        *c = c.saturating_add_signed(n);
        // A namespace scope is also carried by its type's whole-type scope (`retype` cap).
        let whole = typ.rsplit_once('/').and_then(|(w, _)| t.1.get(w));
        let since = t.1.get(typ).or(whole).copied();
        if since.is_none() {
            self.0.retype.notify_one();
        }
        since
    }

    /// Committed batches from now on; subscribe before reading `latest` so nothing is missed.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Committed>> {
        self.0.hub.subscribe()
    }

    /// The merged stream is not making progress (restarting for longer than `STALL`).
    pub fn stalled(&self) -> bool {
        self.0.stalled.load(Ordering::Relaxed)
    }

    pub fn latest(&self) -> u64 {
        *self.0.latest.borrow()
    }

    /// Each group back from a skip, with the revisions `(lo, hi]` where streams may have passed
    /// its events (`coord::Group::lo`): `(g, lo, hi)`.
    pub fn blind(&self) -> Vec<(u32, u64, u64)> {
        let Some(s) = self.state() else {
            return vec![];
        };
        let gs = (0u32..).zip(&s.groups);
        let gs = gs.filter(|(_, g)| g.skip.0 == 0 && g.lo > 0 && g.skip.1 > g.lo + 1);
        gs.map(|(i, g)| (i, g.lo, g.skip.1 - 1)).collect()
    }

    /// Revs at or below this may be compacted: a watch cursor below it gets 410.
    /// This node's cores only; watch replay also checks the `horizon` of every scan reply.
    pub fn horizon(&self) -> u64 {
        self.0.horizon.load(Ordering::Relaxed)
    }

    pub(crate) fn restarting(&self) -> bool {
        self.0.restarting.load(Ordering::Acquire)
    }

    /// Ask for a handoff while we can still finish forwarded writes.
    /// Only the coordinators can change leadership.
    pub fn yield_leadership(&self) {
        let Some(net) = &self.0.net else { return };
        let frame = repl::encode(&C::Yield { nonce: self.0.nonce });
        for &c in &self.0.coords {
            net.send(c, frame.clone());
        }
    }

    /// Stop admitting API requests and forwarded writes. HTTP connection drain
    /// cannot see the latter: keep replication running until their replies are queued.
    pub async fn prepare_restart(&self) {
        self.0.restarting.store(true, Ordering::Release);
        let writes = &self.0.peer_tasks[2];
        let _ = writes.acquire_many(PEER_WRITES as u32).await;
    }

    /// Flush and stop the cores and the router (and the embedded coordinator).
    pub async fn shutdown(&self) {
        let stop = self.0.stop.lock().unwrap().take();
        if let Some((stop, h)) = stop {
            let _ = stop.send(());
            let _ = tokio::task::spawn_blocking(move || h.join()).await;
        }
        for c in &self.0.cores {
            let (tx, rx) = oneshot::channel();
            if c.send(CoreIn::Shutdown(tx)).is_ok() {
                let _ = tokio::time::timeout(WRITE_TIMEOUT, rx).await;
            }
        }
    }

    /// The error for a node whose tombstone is dead (or that is absent from the state), if any.
    /// Checked by every API request, so an admin-removed node fails fast instead of retrying
    /// NotLeader/lost forwards until `RETRY`.
    pub fn removed(&self) -> Option<ApiError> {
        self.0.removed(self.0.state.borrow().as_ref()?)
    }

    /// Waits until our id is retired with another data dir's nonce: this one was wiped, so its
    /// cores serve and store nothing under that id (host.rs `fenced`); it may join under a new id.
    /// False if the store stopped first.
    pub async fn fenced(&self) -> bool {
        let (mut rx, me, n) = (self.0.state.clone(), self.0.id, self.0.nonce);
        let fenced = |s: &State| {
            (s.as_ref().and_then(|s| s.nodes.get(&me)))
                .is_some_and(|i| i.dead && i.nonce != 0 && i.nonce != n)
        };
        rx.wait_for(fenced).await.is_ok()
    }

    /// Drains before exiting (SIGTERM): heartbeats ask the primary to move this node's replicas
    /// and leaderships away; returns once it released the node, or the node is not listed (or no state yet).
    pub async fn leave(&self) {
        self.0.leaving.store(true, Ordering::Relaxed);
        let (mut rx, me) = (self.0.state.clone(), self.0.id);
        let gone = |s: &State| s.as_ref().is_none_or(|s| s.nodes.get(&me).is_none_or(|i| i.dead));
        tokio::select! {
            _ = self.0.released.notified() => {}
            _ = rx.wait_for(gone) => {}
        }
    }

    /// Liveness remains independent of coordinator progress.
    pub fn serving(&self) -> bool {
        self.listed(|_| true)
    }

    /// A delayed advertisement can redirect State away from us. Don't keep passing
    /// rollout probes on the cached address indefinitely while we re-advertise.
    pub fn serving_at(&self, addr: Option<&str>) -> bool {
        if self.0.net.is_none() && addr.is_none() {
            return self.serving(); // embedded coordinator
        }
        let (version, seen) = *self.0.applied.lock().unwrap();
        version != 0
            && seen.elapsed() < Duration::from_millis(5 * coord::SEQ_LEASE)
            && self.listed(|i| i.nonce == self.0.nonce && addr.is_none_or(|a| a == i.addr))
    }

    fn listed(&self, check: impl FnOnce(&coord::NodeInfo) -> bool) -> bool {
        !self.0.leaving.load(Ordering::Relaxed)
            && self.0.state.has_changed().is_ok()
            && self
                .state()
                .is_some_and(|s| s.nodes.get(&self.0.id).is_some_and(|i| !i.dead && check(i)))
    }

    /// The cluster state (waits for the first one).
    async fn st(&self) -> Result<Arc<ClusterState>, ApiError> {
        // Known (always, once started): no timer, no receiver clone.
        let s = match self.state() {
            Some(s) => s,
            None => {
                let mut rx = self.0.state.clone();
                let st = tokio::time::timeout(RETRY, rx.wait_for(Option::is_some)).await;
                let Ok(Ok(s)) = st.map(|r| r.map(|s| s.clone())) else {
                    return Err(unavailable());
                };
                s.unwrap()
            }
        };
        match self.0.removed(&s) {
            Some(e) => Err(e),
            None => Ok(s),
        }
    }

    /// Groups owning keys in the newest topology epoch, ascending, and that epoch (scans pass it; a mismatch is Stale).
    pub async fn topo(&self) -> Result<(Arc<[u32]>, u64), ApiError> {
        let st = self.st().await?;
        let epoch = st.topo.last().map_or(0, |t| t.e);
        let mut owners = self.0.owners.lock().unwrap();
        if owners.1 != epoch || owners.0.is_empty() {
            *owners = (st.owners().into(), epoch);
        }
        Ok(owners.clone())
    }

    /// This node's id in the cluster state.
    pub fn id(&self) -> NodeId {
        self.0.id
    }

    /// An operator may retire this directory only after its exact incarnation has
    /// left every group. A different nonce follows the disk-loss path instead.
    pub async fn regrow_id(
        &self,
        id: NodeId,
        nonce: u64,
        version: u64,
    ) -> Result<NodeId, &'static str> {
        // Running is not Ready: this pod may still be learning its removal.
        let mut rx = self.state_changes();
        let current = rx.wait_for(|s| s.as_ref().is_some_and(|s| s.version >= version));
        let s = tokio::time::timeout(Duration::from_secs(30), current)
            .await
            .map_err(|_| "cluster state behind survivor")?
            .map_err(|_| "store stopped")?
            .clone()
            .unwrap();
        if id != self.id()
            || nonce == 0
            || nonce != self.0.nonce
            || !s.nodes.get(&id).is_some_and(|n| n.dead && n.nonce == nonce)
        {
            return Err("expected this retired directory and current cluster state");
        }
        if s.groups.is_empty()
            || s.groups
                .iter()
                .any(|g| g.members.contains(&id) || g.prev.contains(&id) || g.new.contains(&id))
        {
            return Err("removal incomplete");
        }
        // Never step over a replacement, even if its address differs from ours.
        if s.nodes
            .keys()
            .any(|&i| i >= 1000 && i % 1000 == id % 1000 && (i > id || !s.nodes[&i].dead))
        {
            return Err("ordinal already replaced");
        }
        let next = id.checked_add(1000).ok_or("ordinal exhausted")?;
        coord::Admin::Add(next, s.nodes[&id].addr.clone())
            .valid(&s, self.coords())
            .map_err(|_| "invalid replacement")?;
        Ok(next)
    }

    /// Latest cluster state, if any.
    pub fn state(&self) -> State {
        self.0.state.borrow().clone()
    }

    /// Cluster-state changes, for node-local background work.
    pub(crate) fn state_changes(&self) -> watch::Receiver<State> {
        self.0.state.clone()
    }

    /// Coordinator ids (reserved: they are never valid `Admin::Add` targets).
    pub fn coords(&self) -> &[NodeId] {
        &self.0.coords
    }

    /// Keep advertising even after joining: a delayed Add can redirect the very State
    /// messages that would tell us our address is wrong. Reassert on silence, too.
    pub async fn advertise(&self, addr: String) {
        let Some(net) = &self.0.net else { return };
        let id = self.0.id;
        let frame = repl::encode(&C::Admin(coord::Admin::Add(id, addr.clone()), 0));
        let mut last = None;
        loop {
            let due = advertise_due(self.state().as_deref(), id, &addr, &mut last);
            if due {
                for &c in &self.0.coords {
                    net.send(c, frame.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(if due { 500 } else { 2000 })).await;
        }
    }

    // Reservation renewals alone don't invalidate a report. A newer local
    // placement or a different sequencer tenure does, even for the same owner.
    fn current_report(&self, report: &ClusterState) -> bool {
        self.state().is_some_and(|s| {
            s.seq.owner == report.seq.owner
                && s.seq.ep == report.seq.ep
                && (s.version <= report.version
                    || s.nodes == report.nodes
                        && s.groups == report.groups
                        && s.topo == report.topo)
        })
    }

    /// Ask the current owner for a fresh report; never reuse a cached success.
    pub async fn maintenance(&self) -> Result<(ClusterState, Option<String>), ApiError> {
        let net = self.0.net.as_ref().ok_or_else(|| ApiError::bad_request("not a cluster node"))?;
        let deadline = Instant::now() + Duration::from_secs(1);
        for _ in 0..2 {
            let owner = self.st().await?.seq.owner;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || !self.0.coords.contains(&owner) {
                break;
            }
            let (pending, rx) = self.0.register(left, Some(owner), None);
            net.send(owner, repl::encode(&C::CheckMaintenance { req: pending.id }));
            let Ok(Frame::Coord(C::Maintenance { state, blocker, .. })) = rx.await else { break };
            if state.seq.owner == owner && self.current_report(&state) {
                return Ok((state, blocker));
            }
        }
        Err(ApiError::new(503, "ServiceUnavailable", "no maintenance report from primary"))
    }

    /// Sends a membership change to every coordinator until the state shows it: `Admin` has no
    /// reply and is lost if the primary fails. Authorization is the caller's (masters only).
    pub async fn admin(&self, op: coord::Admin) -> Result<Arc<ClusterState>, ApiError> {
        let net = self.0.net.as_ref().ok_or_else(|| ApiError::bad_request("not a cluster node"))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut rx = self.0.state.clone();
        let (mut want, mut e) = (None, None);
        loop {
            // Copy the state out first: holding the watch guard across `removed`/`state`
            // deadlocks against a queued `send_replace` (see `st`).
            let s = rx.borrow_and_update().clone();
            if let Some(s) = s {
                let last = s.topo.last().map_or(0, |t| t.e);
                let topo = matches!(op, coord::Admin::Split(_) | coord::Admin::Ranges(_));
                if topo && want.is_none() {
                    want = Some(s.next_epoch(&op).map_err(ApiError::conflict)?.0);
                }
                // The epoch this op applies to (the coordinator drops it once that changed).
                let at = *e.get_or_insert(last);
                let done = match &op {
                    coord::Admin::Add(id, a) => s.nodes.get(id).is_some_and(|i| i.addr == *a),
                    coord::Admin::Remove(id) => s.nodes.get(id).is_none_or(|i| i.dead),
                    _ => s.topo.last().map(|e| &e.ranges) == want.as_ref(),
                };
                if done {
                    return Ok(s);
                }
                if topo && last != at {
                    return Err(ApiError::conflict(
                        "topology changed (another split or ranges change applied first)",
                    ));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(ApiError::new(504, "Timeout", "admin change not applied"));
            }
            for &c in &self.0.coords {
                net.send(c, repl::encode(&C::Admin(op.clone(), e.unwrap_or(0))));
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), rx.changed()).await;
        }
    }

    /// One request to group g's leader: a local core or a peer. Retries NotLeader answers (and,
    /// for reads, lost forwards) after the next ClusterState, for at most `RETRY`.
    async fn call<T, F: serde::Serialize>(
        &self,
        g: u32,
        local: impl Fn(Tx<T>) -> CoreIn,
        remote: impl Fn(u64) -> F,
        parse: impl Fn(Frame) -> Result<T, ApiError>,
        t: Duration,
    ) -> Result<T, ApiError> {
        enum Target<'a> {
            Local(usize),
            Peer(NodeId, Pending<'a>, oneshot::Receiver<Frame>),
        }
        // Register under the state borrow so a move either precedes leader
        // selection or sees this slot. No per-request watch waiter is needed.
        let target = |s: &State| {
            let l = s.as_ref()?.groups[g as usize].leader;
            if l == self.0.id {
                return Some(Target::Local(core_of(s, g, self.0.cores.len())));
            }
            self.0.net.as_ref()?;
            let (pending, rx) = self.0.register(t, Some(l), Some(g));
            Some(Target::Peer(l, pending, rx))
        };
        let deadline = tokio::time::Instant::now() + RETRY;
        let mut state = self.0.state.clone();
        let mut n = 0;
        loop {
            let dest = target(&state.borrow_and_update());
            let r = match dest {
                Some(Target::Local(k)) => self.ask(k, &local, t).await,
                Some(Target::Peer(l, mut pending, rx)) => {
                    // Never sent, so it cannot have applied. Also handle a call
                    // registered after the router closed outstanding slots.
                    if state.has_changed().is_err() || !self.send(l, &remote(pending.id)) {
                        Err(not_leader())
                    } else {
                        let reply = rx.await;
                        // A reply, redirect or expiry already removed this slot.
                        pending.waits = None;
                        reply.map_err(|_| lost(t)).and_then(&parse)
                    }
                }
                _ => Err(not_leader()),
            };
            match r {
                Err(e) if e.code == 0 => n = pause(&mut state, n, deadline).await?,
                r => return r,
            }
        }
    }

    /// Core k's reply, bounded like a forward: a core answers every ask (or drops it when it
    /// stops), but a leader cut off from its majority holds reads and uncommitted ops until it
    /// is replaced.
    async fn ask<T>(
        &self,
        k: usize,
        m: impl FnOnce(Tx<T>) -> CoreIn,
        t: Duration,
    ) -> Result<T, ApiError> {
        let (tx, rx) = oneshot::channel();
        // Never sent to: closed when overdue.
        let (_pending, overdue) = self.0.register(t, None, None);
        self.0.submit(k, m(tx))?;
        tokio::select! {
            biased;
            r = rx => r.unwrap_or_else(|_| Err(lost(t))),
            _ = overdue => Err(lost(t)),
        }
    }

    fn send(&self, to: NodeId, f: &impl serde::Serialize) -> bool {
        self.0.net.as_ref().is_some_and(|n| n.send(to, repl::encode(f)))
    }

    async fn forwarded(
        context: &CtxFn,
        bytes: &[u8],
        ident: Identity,
        version: String,
        rev: u64,
        exp: Vec<obj::Chg>,
    ) -> Result<Arc<Submit>, ApiError> {
        let Forwarded(op, delegated, platform_rev, seen, strict_fields): Forwarded<Op> =
            serde_json::from_slice(bytes).map_err(|e| ApiError::bad_request(e.to_string()))?;
        let mut ctx = context(ident, op.key(), version, (rev, platform_rev), delegated).await?;
        ctx.strict_fields = strict_fields;
        // The leader has not rechecked the originating request's namespace admission.
        ctx.seen = seen;
        Ok(Arc::new(Submit { op, ctx, exp }))
    }

    /// The forwarding node already times out its reply slot. Here a second timeout would
    /// release the permit while the write still sits in a stalled core's unbounded inbox.
    async fn peer_write(&self, k: usize, g: u32, op: MOp) -> Result<Vec<Outcome>, ApiError> {
        let (tx, rx) = oneshot::channel();
        self.0.submit(k, CoreIn::Op(g, op, tx))?;
        rx.await.unwrap_or_else(|_| Err(lost(WRITE_TIMEOUT)))
    }

    /// A peer's Forward/Txn/Read/Scan, answered from the local cores only.
    async fn serve(self, from: NodeId, f: Frame) {
        let k = |g| core_of(&self.0.state.borrow(), g, self.0.cores.len());
        let reply = match f {
            // Cores index keys by their 4-byte group prefix (`in_group` slices `[4..]`): reject a
            // short key here so a peer cannot panic a core thread.
            Frame::Read { id, keys } if keys.iter().any(|k| k.len() < 4) => {
                Frame::Rows { id, result: Err(ApiError::bad_request("short key")), horizon: 0 }
            }
            Frame::Txn { id, ref step, ref conds, ref changes, .. }
                if short(step, conds, changes) =>
            {
                Frame::Reply { id, result: Err(ApiError::bad_request("short key")) }
            }
            Frame::Scan { id, from, to, .. } if from.len() < 4 || to.len() < 4 => Frame::Rows {
                id,
                result: Err(ApiError::bad_request("short scan range")),
                horizon: 0,
            },
            Frame::Records { id, op } => {
                let r = async {
                    let g = route(&*self.st().await?, &op.route());
                    let op = op.local(&self);
                    self.peer_write(k(g), g, op).await.map(reply)
                };
                Frame::Reply { id, result: r.await }
            }
            Frame::Forward { id, op, user, groups, version, auth_rev } => {
                let r = async {
                    let ident = Identity { user, groups };
                    let ctx = self.0.ctx.get().ok_or_else(not_leader)?;
                    let s = Self::forwarded(ctx, &op, ident, version, auth_rev, vec![]).await?;
                    let g = route(&*self.st().await?, &s.op.key().data());
                    drop(op);
                    Ok(reply(self.peer_write(k(g), g, MOp::Op(s)).await?))
                };
                Frame::Reply { id, result: r.await }
            }
            Frame::Txn { id, g, step, conds, changes, writes, user, groups, auth_rev } => {
                let r = async {
                    let ctx = self.0.ctx.get().ok_or_else(not_leader)?;
                    let mut items = Vec::with_capacity(conds.len() + changes.len() + writes.len());
                    items.extend(conds.into_iter().map(|(k, rv)| Item::Cond(k.into_vec(), rv)));
                    items.extend(changes.into_iter().map(Item::Change));
                    let ident = Identity { user, groups };
                    for (op, version, exp) in writes {
                        let s = Self::forwarded(ctx, &op, ident.clone(), version, auth_rev, exp)
                            .await?;
                        items.push(Item::Write(s));
                    }
                    // Every key is in g (else Stale, and the sender re-routes).
                    let step = rebase(*step, 0, obj::now_ms());
                    let op = MOp::Txn { step, items };
                    Ok(reply(self.peer_write(k(g), g, op).await?))
                };
                Frame::Reply { id, result: r.await }
            }
            Frame::Read { id, keys } => {
                let st = self.st().await;
                let g = (keys.first().zip(st.ok())).map_or(0, |(k, st)| route(&st, k));
                // Stored values already have the Rows representation: no decode/re-encode.
                let r = self.ask(k(g), |tx| CoreIn::Read(g, keys, tx), READ_TIMEOUT).await;
                Frame::Rows { id, result: r, horizon: 0 }
            }
            Frame::Usage { id, group, since, after } => {
                let r = self.usage_local(from, group, since, &after).await;
                Frame::Reply { id, result: r.map(|u| repl::encode(&u).into()) }
            }
            Frame::Scan { id, e, from, to, limit } => {
                let g = u32::from_be_bytes(from[..4].try_into().unwrap());
                let limit = limit.min(PEER_LIMIT) as usize;
                let m = |tx| CoreIn::Scan(g, e, from, to, limit, tx);
                let r = self.ask(k(g), m, READ_TIMEOUT).await;
                let horizon = r.as_ref().map_or(0, |r| r.1);
                let r =
                    r.map(|(v, _)| v.into_iter().flat_map(|(k, v)| [Some(k), Some(v)]).collect());
                Frame::Rows { id, result: r, horizon }
            }
            _ => return,
        };
        self.0.respond(from, reply);
    }
}

/// Scans a `Pages` keeps in flight, with the one its caller waits for.
const AHEAD: usize = 32;
/// Bytes a `Pages` keeps in flight (estimated) and received but not taken.
const AHEAD_BYTES: usize = 32 << 20;
/// Row size assumed until a `Pages` received rows.
const ROW_GUESS: usize = 64 << 10;
/// Fewest rows a `Pages` asks a group for.
const MIN_PAGE: usize = 32;
/// Scans ahead in flight per node (a caller's next page is not counted, so it never waits on
/// others' prefetch): bounds what lists add to peers' `PEER_SCANS`, shared with watch scans.
static PREFETCH: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);

/// A group being scanned by `Pages`.
struct GroupScan {
    /// Where its next request starts.
    from: Vec<u8>,
    /// Received pages not taken yet.
    pages: VecDeque<Rows>,
    /// Rows received; `whole`: from the group's first row, so they estimate a group's size.
    got: usize,
    whole: bool,
    /// No rows after `from`.
    done: bool,
    /// The request in flight: rows asked, estimated bytes, whether the caller waits for it.
    busy: Option<(usize, usize, bool)>,
    /// Its request failed: raised when its rows are next.
    err: Option<ApiError>,
}

/// Pages of a range over a topology epoch's groups in order (rows in key order within a group),
/// with later groups scanned ahead concurrently: as many as the caller is expected to still take
/// (`next`'s `need`, against the group sizes seen so far), bounded in scans and bytes. A short
/// page ends its group (`core::more`), so a finished or empty group costs no extra request.
/// Dropping it cancels its scans.
pub struct Pages {
    st: Store,
    e: u64,
    cursor: Vec<u8>,
    lo: Vec<u8>,
    to: Vec<u8>,
    page: usize,
    /// Open `groups[next..]` in order. The first open group is being taken.
    groups: Arc<[u32]>,
    next: usize,
    slots: BTreeMap<u32, GroupScan>,
    js: tokio::task::JoinSet<(u32, Result<Rows, ApiError>)>,
    /// Requests in flight and their estimated bytes; bytes received and not taken.
    flying: (usize, usize),
    buffered: usize,
    /// (rows, bytes) received; (groups, rows) of the groups received whole.
    seen: (usize, usize),
    sized: (usize, usize),
    /// A peer refused a scan ahead (429): scan no further ahead.
    throttled: bool,
}

fn row_bytes(rows: &Rows) -> usize {
    rows.iter().map(|(k, v)| k.len() + v.len()).sum()
}

impl Pages {
    /// The next page in order: its group, its rows, and whether it is the group's last; None
    /// once every group is done. `need`: rows the caller still expects to take (`usize::MAX`:
    /// all of them).
    pub async fn next(&mut self, need: usize) -> Result<Option<(u32, Rows, bool)>, ApiError> {
        loop {
            self.fill(need.max(1));
            if let Some(p) = self.ready() {
                return Ok(Some(p));
            }
            match self.slots.values_mut().next() {
                None if self.next == self.groups.len() => return Ok(None),
                None => continue,
                Some(s) => {
                    if let Some(x) = s.err.take() {
                        return Err(x);
                    }
                }
            }
            // `fill` keeps the first group's request in flight.
            let Some(r) = self.js.join_next().await else {
                return Err(ApiError::internal("scan not in flight"));
            };
            let (g, r) = r.map_err(|e| ApiError::internal(e.to_string()))?;
            self.land(g, r);
        }
    }

    /// The next page if it is already here.
    fn ready(&mut self) -> Option<(u32, Rows, bool)> {
        loop {
            let mut s = self.slots.first_entry()?;
            if let Some(rows) = s.get_mut().pages.pop_front() {
                self.buffered -= row_bytes(&rows);
                let last = s.get().done && s.get().pages.is_empty();
                return Some((*s.key(), rows, last));
            }
            if !s.get().done {
                return None;
            }
            s.remove();
        }
    }

    /// Requests the pages the caller is expected to take next: the next group's always, later
    /// groups' while the rows before them (received, or expected from requests in flight) fall
    /// short of `need`, within `AHEAD`, `AHEAD_BYTES` and `PREFETCH`.
    fn fill(&mut self, need: usize) {
        // `first`: nothing before this group is left for the caller.
        let (mut cover, mut first) = (0usize, true);
        let open: Vec<u32> = self.slots.keys().copied().collect();
        for g in open {
            let s = &self.slots[&g];
            if s.err.is_some() {
                return;
            }
            let (held, done) = (s.pages.iter().map(Vec::len).sum::<usize>(), s.done);
            cover = cover.saturating_add(held);
            match s.busy {
                _ if done => {}
                Some((n, ..)) => cover = cover.saturating_add(self.expect(s, n)),
                // More of this group comes before any later group's rows.
                None if cover >= need => return,
                None => match self.ask(g, need - cover, first && held == 0) {
                    Some(n) => cover = cover.saturating_add(n),
                    None => return,
                },
            }
            first &= done && held == 0;
            if cover >= need {
                return;
            }
        }
        while cover < need
            && let Some(&g) = self.groups.get(self.next)
        {
            let from = match g == u32::from_be_bytes(self.cursor[..4].try_into().unwrap()) {
                true => self.cursor.clone(),
                false => in_group(&self.lo, g),
            };
            let whole = from == in_group(&self.lo, g);
            let s = GroupScan {
                from,
                pages: VecDeque::new(),
                got: 0,
                whole,
                done: false,
                busy: None,
                err: None,
            };
            self.slots.insert(g, s);
            let Some(n) = self.ask(g, need - cover, first) else {
                self.slots.remove(&g);
                return;
            };
            self.next += 1;
            cover = cover.saturating_add(n);
            first = false;
        }
    }

    /// Rows a request of `n` for slot `s` is expected to return: the rest of an average group
    /// (at least 1), or all `n` while no group was received whole.
    fn expect(&self, s: &GroupScan, n: usize) -> usize {
        match self.sized {
            (k, rows) if k > 0 && s.whole => n.min((rows / k).saturating_sub(s.got).max(1)),
            _ => n,
        }
    }

    /// Sends g's next request for up to `want` rows unless it is a scan ahead (not `waited` for)
    /// over the limits; the rows it is expected to return.
    fn ask(&mut self, g: u32, want: usize, waited: bool) -> Option<usize> {
        let n = want.clamp(MIN_PAGE.min(self.page), self.page);
        let s = &self.slots[&g];
        let rows = self.expect(s, n);
        let per = match self.seen {
            (0, _) => ROW_GUESS,
            (r, b) => b.div_ceil(r),
        };
        let cost = rows.saturating_mul(per).min(core::SCAN_BYTES);
        let permit = match waited {
            true => None,
            false
                if self.throttled
                    || self.flying.0 >= AHEAD
                    || self.flying.1 + self.buffered + cost > AHEAD_BYTES =>
            {
                return None;
            }
            false => Some(PREFETCH.try_acquire().ok()?),
        };
        let (st, e, from, to) = (self.st.clone(), self.e, s.from.clone(), self.to.clone());
        self.js.spawn(async move {
            let r = st.page_of(g, e, &from, &to, n).await;
            drop(permit);
            (g, r)
        });
        self.slots.get_mut(&g).unwrap().busy = Some((n, cost, waited));
        self.flying = (self.flying.0 + 1, self.flying.1 + cost);
        Some(rows)
    }

    fn land(&mut self, g: u32, r: Result<Rows, ApiError>) {
        let s = self.slots.get_mut(&g).expect("a slot in flight");
        let (n, cost, waited) = s.busy.take().expect("a slot in flight");
        self.flying = (self.flying.0 - 1, self.flying.1 - cost);
        match r {
            Ok(rows) => {
                let bytes = row_bytes(&rows);
                // A peer serves at most PEER_LIMIT rows.
                s.done = !core::more(&rows, n.min(PEER_LIMIT as usize));
                if let Some((k, _)) = rows.last() {
                    s.from = in_group(&[&k[..], &[0]].concat(), g);
                }
                s.got += rows.len();
                self.seen = (self.seen.0 + rows.len(), self.seen.1 + bytes);
                if s.done && s.whole {
                    self.sized = (self.sized.0 + 1, self.sized.1 + s.got);
                }
                if !rows.is_empty() {
                    self.buffered += bytes;
                    s.pages.push_back(rows);
                }
            }
            // A scan ahead refused by a busy peer: asked again once its rows are next.
            Err(x) if x.code == 429 && !waited => self.throttled = true,
            Err(x) => s.err = Some(x),
        }
    }
}

/// In-flight peer requests, [Read, Scan, Forward, Cleanup] (`permit`), shared by all cells.
type PeerTasks = [Arc<tokio::sync::Semaphore>; 4];

fn peer_tasks(cores: usize) -> PeerTasks {
    budgets([peer_reads(cores), PEER_SCANS, PEER_WRITES])
}

fn budgets([reads, scans, writes]: [usize; 3]) -> PeerTasks {
    [reads, scans, writes, PEER_CLEANUP].map(|n| Arc::new(tokio::sync::Semaphore::new(n)))
}

fn cleanup(f: &Frame) -> bool {
    matches!(f, Frame::Txn { step, conds, changes, writes, .. }
        if conds.is_empty() && changes.is_empty() && writes.is_empty()
            && matches!(**step, Step::Decide { commit: false, .. } | Step::Finish { .. } | Step::Forget { .. }))
}

/// A peer request's task permit from its kind's budget in `t`; None if
/// spent. Not a wait: `peer` runs on the peer's net reader, which must not stall its replication
/// and reply frames, and like every other limit here an overloaded leader fails fast (429).
fn permit(
    t: &PeerTasks,
    f: &Frame,
    cores: usize,
    frame_bytes: usize,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let (i, n) = match f {
        Frame::Read { .. } => (0, 1),
        Frame::Scan { .. } | Frame::Usage { .. } => (1, 1),
        // Charge the whole encoded frame (including identity), with a floor for task overhead.
        Frame::Forward { .. } | Frame::Records { .. } => {
            (2, weight(frame_bytes, WRITE_QUANTUM.div_ceil(cores.max(1))))
        }
        _ if cleanup(f) => (3, weight(frame_bytes, 2).min(PEER_CLEANUP as u32)),
        Frame::Txn { conds, changes, writes, user, groups, .. } => {
            // Conditions, index changes and participant keys can dominate even with no
            // writes. Also charge the decoded item array and each Submit, including its
            // private copy of the identity (sent just once on the wire).
            let ident = user.len()
                + size_of_val(groups.as_slice())
                + groups.iter().map(String::len).sum::<usize>();
            let items = conds.len() + changes.len() + writes.len();
            let bytes = frame_bytes + items * size_of::<Item>();
            let bytes =
                bytes.saturating_add((size_of::<Submit>() + ident).saturating_mul(writes.len()));
            if bytes > PEER_WRITES * WRITE_UNIT {
                return None;
            }
            (2, weight(bytes, WRITE_QUANTUM))
        }
        _ => return None,
    };
    t[i].clone().try_acquire_many_owned(n).ok()
}

/// Round up to the next whole quantum, including one for an empty request.
fn weight(len: usize, quantum: usize) -> u32 {
    ((1 + len / (quantum * WRITE_UNIT)) * quantum).min(PEER_WRITES) as u32
}

/// The 429 answer to a peer request that is refused before it reaches a core.
fn refused(f: Frame, cores: usize) -> Option<Frame> {
    let busy = |budget: usize, what: String| {
        crate::stats::PEER_REFUSED[budget].fetch_add(1, Ordering::Relaxed);
        ApiError::too_many(&format!("the group leader has {what} in progress"))
    };
    let rows = |id, err| Frame::Rows { id, result: Err(err), horizon: 0 };
    match f {
        Frame::Txn { id, .. } if cleanup(&f) => Some(Frame::Reply {
            id,
            result: Err(busy(2, "its full budget of transaction cleanup requests".into())),
        }),
        Frame::Forward { id, .. } | Frame::Txn { id, .. } | Frame::Records { id, .. } => {
            Some(Frame::Reply {
                id,
                result: Err(busy(
                    2,
                    format!(
                        "its full {} MiB budget of forwarded writes",
                        (PEER_WRITES * WRITE_UNIT) >> 20
                    ),
                )),
            })
        }
        Frame::Read { id, .. } => {
            Some(rows(id, busy(0, format!("{} forwarded reads", peer_reads(cores)))))
        }
        Frame::Usage { id, .. } => {
            Some(Frame::Reply { id, result: Err(busy(1, format!("{PEER_SCANS} forwarded scans"))) })
        }
        Frame::Scan { id, .. } => Some(rows(id, busy(1, format!("{PEER_SCANS} forwarded scans")))),
        _ => None,
    }
}

#[allow(clippy::type_complexity)]
fn rows(f: Frame) -> Result<(Vec<Option<Vec<u8>>>, u64), ApiError> {
    match f {
        Frame::Rows { result, horizon, .. } => Ok((result?, horizon)),
        _ => Err(ApiError::internal("bad reply")),
    }
}

/// `step` with a Decide's deadline moved from clock `from` to clock `to`: a `Frame::Txn` carries
/// the time left, so the primary's clock, not its skew from the driver's, bounds the commit.
fn rebase(mut step: Step, from: u64, to: u64) -> Step {
    if let Step::Decide { until, .. } = &mut step {
        *until = until.saturating_sub(from).saturating_add(to);
    }
    step
}

/// Whether a `Frame::Txn` names a key shorter than its group prefix (it would panic a core).
fn short(step: &Step, conds: &[(serde_bytes::ByteBuf, u64)], changes: &[obj::Chg]) -> bool {
    let none: &[serde_bytes::ByteBuf] = &[];
    let (p, ks): (&[u8], _) = match step {
        Step::One => (&[0; 4], none),
        Step::Prepare { primary, .. } | Step::Forget { primary, .. } => (primary, none),
        Step::Decide { primary, parts, .. } => (primary, &parts[..]),
        Step::Finish { keys, .. } => (&[0; 4], &keys[..]),
    };
    let vs = changes.iter().map(|c| obj::value_of_member(&c.0));
    let ks = (ks.iter().map(|k| &k[..])).chain(conds.iter().map(|c| &c.0[..]));
    p.len() < 4 || ks.chain(vs).any(|k| k.len() < 4)
}

/// `e` of a group's items named as the request's: `ix` holds the request indices of the group's
/// conditions and writes.
fn renamed(e: ApiError, ix: &[Vec<usize>; 2]) -> ApiError {
    let name = |p: &str, ix: &[usize]| {
        let (n, rest) = e.message.strip_prefix(p)?.split_once(']')?;
        Some(format!("{p}{}]{rest}", ix.get(n.parse::<usize>().ok()?)?))
    };
    match name("reads[", &ix[0]).or_else(|| name("writes[", &ix[1])) {
        Some(message) => ApiError { message, ..e },
        None => e,
    }
}

/// A forwarded write's or transaction's `Frame::Reply`: an object is sent only for a tombstone
/// (else it is the record's own).
fn reply(outs: Vec<Outcome>) -> Vec<u8> {
    let o = |o: Outcome| {
        let x = o.record.is_tombstone().then(|| o.object().clone());
        (o.record, x)
    };
    let mut b = vec![];
    let v: Vec<_> = outs.into_iter().map(o).collect();
    ciborium::ser::into_writer(&v, &mut b).expect("CBOR");
    b
}

fn outcomes(f: Frame) -> Result<Vec<Outcome>, ApiError> {
    let Frame::Reply { result, .. } = f else {
        return Err(ApiError::internal("bad reply"));
    };
    let v: Vec<(Record, Option<_>)> =
        ciborium::de::from_reader(&result?[..]).map_err(|e| ApiError::internal(e.to_string()))?;
    let o = |(record, object)| Outcome { record, object, mutations: vec![] };
    Ok(v.into_iter().map(o).collect())
}

fn stopped() -> ApiError {
    ApiError::new(503, "ServiceUnavailable", "storage stopped")
}

/// A request whose answer is lost: a write may still apply (Unknown), a read is retried.
fn lost(t: Duration) -> ApiError {
    match t == WRITE_TIMEOUT {
        true => ApiError::new(504, "Timeout", core::UNKNOWN),
        false => not_leader(),
    }
}

/// Waits out retry `n`'s backoff (at most until `at`) or the next State; returns the next retry's
/// number, or 503 once `at` has passed. A new State (e.g. naming the awaited leader) restarts the
/// backoff instead of growing it: counting it made a request wait 173-180 ms for a leader elected
/// right after.
async fn pause(st: &mut watch::Receiver<State>, n: u32, at: Deadline) -> Result<u32, ApiError> {
    let left = at.checked_duration_since(Deadline::now());
    let left = left.filter(|d| !d.is_zero()).ok_or_else(unavailable)?;
    match tokio::time::timeout(backoff(n).min(left), st.changed()).await {
        Ok(Ok(())) if !repl::bug(125) => Ok(0),
        // The State sender is gone (shutdown): `changed` would return at once, forever.
        Ok(Err(_)) => Err(stopped()),
        _ => Ok(n + 1),
    }
}

/// Wait before retry `n` of a forwarded call: 25 ms doubling to 800 ms, jittered down by up to
/// half, so callers whose reads timed out together under a scan flood do not re-send together.
fn backoff(n: u32) -> Duration {
    let ms = 25u64 << n.min(5);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let r = xxhash_rust::xxh3::xxh3_64(&t.unwrap_or_default().as_nanos().to_le_bytes());
    Duration::from_millis(ms - r % (ms / 2))
}

fn unavailable() -> ApiError {
    ApiError::new(503, "ServiceUnavailable", "no leader for the key's group; retry later")
}

#[cfg(test)]
#[path = "../../tests/unit/node.rs"]
mod tests;
