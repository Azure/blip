//! The metadata controller loop. Mortise plugs its interpreter in here; native
//! controllers use the same loop with ordinary async functions.
mod discovery;
mod feed;

pub use discovery::{Discovery, discover};

pub use crate::election::Membership;
use crate::election::hash;
use crate::queue::{Done, Recovery, WorkQueue};
use crate::transaction::{MAX_TXN, SLOW, WatchSpec as Watch, key_of, transaction};
pub use crate::transaction::{Op, ReadBatch, ReadReply, ReadResults, Tx, WatchSpec};
use crate::{Api, Client, Error, Meta, RequestError, SHARD, SHARDS, Scope, Transaction};
pub(crate) use feed::Feeds;
use feed::{Position, Subscriber, Subscription};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout};

// A watch keeps the bearer it opened with. Arm before sending the request so
// even a rotation while waiting for headers wakes this stream. Only resume
// between complete deliveries and never abandon an unfinished initial scan.
#[derive(Default)]
struct Rotation {
    wait: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    due: bool,
}

impl Rotation {
    fn new(_client: &Client) -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(tunnel) = &_client.0.tunnel {
            use std::collections::hash_map::RandomState;
            use std::hash::BuildHasher;

            let mut bearer = tunnel.bearer.clone();
            bearer.mark_unchanged();
            let wait = async move {
                if bearer.changed().await.is_ok() {
                    // Spread up to 512 shard requests across the script rate
                    // budget while the old streams keep delivering events.
                    let ms = RandomState::new().hash_one(0) % 3000;
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
            };
            return Self {
                wait: Some(Box::pin(wait)),
                due: false,
            };
        }
        Self::default()
    }

    async fn next<T>(
        &mut self,
        resumable: bool,
        idle: Duration,
        read: impl Future<Output = crate::Result<Option<T>>>,
    ) -> crate::Result<Option<T>> {
        let event = timeout(idle, read);
        tokio::pin!(event);
        let result = if resumable && let Some(wait) = &mut self.wait {
            tokio::select! {
                _ = wait => {
                    self.due = true;
                    return Ok(None);
                }
                r = event => r,
            }
        } else {
            event.await
        };
        result.unwrap_or(Ok(None))
    }
}

fn unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Maximum pending keys in one controller's checkpoint for a shard.
const PENDING: usize = 4096;
/// Error lines logged per task and second.
const LOGS: u32 = 10;

/// Whether shard `s` is in `mask`.
fn has(mask: u64, s: u32) -> bool {
    s < SHARDS && (mask >> s) & 1 == 1
}

/// The shards a label selector admits by its `SHARD` terms: those with `=`, `==` or `in`, split
/// as Tenon splits them; the others admit every shard.
fn admitted(sel: &str) -> u64 {
    let mut depth = 0;
    let terms = sel.split(|c| {
        depth += (c == '(') as i32 - (c == ')') as i32;
        c == ',' && depth == 0
    });
    let mut mask = u64::MAX;
    for t in terms.map(str::trim) {
        let ops = [" notin ", " in ", "!=", "==", "="];
        let Some((op, (k, v))) = (ops.iter()).find_map(|&o| Some((o, t.split_once(o)?))) else {
            continue;
        };
        let vs = match op {
            " in " => v.trim().strip_prefix('(').and_then(|v| v.strip_suffix(')')),
            "==" | "=" => Some(v),
            _ => None,
        };
        if let Some(vs) = vs.filter(|_| k.trim() == SHARD) {
            let ss = vs.split(',').filter_map(|v| v.trim().parse::<u32>().ok());
            mask &= ss.filter(|&s| s < SHARDS).fold(0, |m, s| m | 1 << s);
        }
    }
    mask
}

/// The read item an error names: `reads[3] changed`, `reads[3]: ...`.
fn named(m: &str) -> Option<usize> {
    m.strip_prefix("reads[")?.split(']').next()?.parse().ok()
}

/// A shard the Controller runs in: every shard held, or for an unsharded one its home.
struct Shard {
    epoch: u64,
    _worker: Option<crate::election::Worker>,
    follows: Vec<Subscription>,
    /// Per watch, where it has been followed to: none while it replays the current objects.
    cursors: Vec<Option<Position>>,
    /// Reconciles ran before every secondary established a position.
    uncovered: bool,
    /// Report an overfull checkpoint once per backlog, not every tick.
    deferred: bool,
    /// Active primary replay, and whether `resync` was requested again meanwhile.
    resync: Option<(u64, Subscription)>,
    again: bool,
}

enum Checkpoint {
    Complete(Value),
    /// More explicit work than fits. Keep the last complete cut, supplementing
    /// it with timers that a replay of the intervening events may not schedule.
    Timers(Map<String, Value>),
}

/// Per-shard recovery budget. Reserve space for explicit requests first,
/// then the oldest deletes. The rest must be recoverable by replay or list.
#[derive(Default)]
struct Backlog {
    total: usize,
    required: usize,
    relist: bool,
    deletes: BinaryHeap<u64>,
    before: Option<u64>,
    pending: Map<String, Value>,
}

impl Backlog {
    fn reserve(&mut self, recovery: Recovery) {
        self.total += 1;
        match recovery {
            Recovery::Pending => self.required += 1,
            Recovery::Listed => return,
            Recovery::Deleted(rv) => self.deletes.push(rv),
        }
        // Let the cursor advance as a long backlog drains, even if it never
        // falls below the limit. Rewind to just before the first omitted delete.
        if self.required + self.deletes.len() > PENDING
            && let Some(rv) = self.deletes.pop()
        {
            self.before = Some(self.before.map_or(rv, |old| old.min(rv)));
        }
    }

    fn save(&mut self, key: &str, recovery: Recovery, due: Option<f64>) {
        if self.required > PENDING {
            // Only timers can supplement the last complete checkpoint.
            if recovery != Recovery::Pending || due.is_none() || self.pending.len() == PENDING {
                return;
            }
        } else {
            match recovery {
                Recovery::Listed if self.total > PENDING => {
                    self.relist = true;
                    return;
                }
                Recovery::Deleted(rv) if self.before.is_some_and(|cut| rv >= cut) => return,
                _ => {}
            }
        }
        // Unix seconds, rounded up to the next millisecond. Zero means now,
        // including any reconcile interrupted by handoff.
        let due = due.map_or_else(|| 0.into(), |at| ((at * 1000.0).ceil() / 1000.0).into());
        self.pending.insert(key.to_owned(), due);
    }

    fn checkpoint(
        self,
        shard: &Shard,
        watches: &[Watch],
        spec: &str,
        cell: Option<u32>,
    ) -> Option<Checkpoint> {
        if self.required > PENDING {
            return (!self.pending.is_empty()).then_some(Checkpoint::Timers(self.pending));
        }
        let mut cursors = Map::new();
        let mut membership = Map::new();
        for (watch, cursor) in watches.iter().zip(&shard.cursors) {
            if let Some(c) = cursor {
                cursors.insert(watch.name.clone(), c.rv.to_string().into());
                if let Some(token) = c.membership {
                    membership.insert(watch.name.clone(), token.into());
                }
            }
        }
        if let Some(rv) = self.before {
            cursors.insert(watches[0].name.clone(), rv.to_string().into());
        }
        // Move the completed maps; json! would serialize every pending key again.
        let mut state = json!({"spec": spec});
        state["cursors"] = cursors.into();
        state["pending"] = self.pending.into();
        if let Some(cell) = cell {
            state["cell"] = cell.into();
            state["membership"] = membership.into();
        }
        // Without a cursor the next holder lists the shard anyway.
        if shard.cursors[0].is_some() && (self.relist || shard.resync.is_some()) {
            state["resync"] = true.into();
        }
        Some(Checkpoint::Complete(state))
    }
}

/// Effects are applied before advancing to another event or publishing a checkpoint,
/// even if the invocation failed. Delays start when requested.
#[derive(Debug, Default)]
pub struct Effects {
    pub queued: Vec<(String, Instant)>,
    pub resync: bool,
}

/// A guest callback can fan out beyond the last free slot. Keep just the
/// unadmitted suffix of that callback and withhold its cursor until it fits.
struct Blocked {
    watch: usize,
    shard: u32,
    cursor: Option<Position>,
    replay: Option<u64>,
    effects: Effects,
}

/// One invocation can wait for a batch of reads, yield for other I/O, or finish.
pub enum Step {
    Read(Vec<Value>),
    /// Another future woke up, but the same read is still wanted.
    Reading,
    Pending,
    Commit(Box<Transaction>),
}

/// Keep request failures typed so conflicts and outages get the right backoff.
pub enum Failure {
    Request(Error),
    Other(String),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Request(e)
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

pub struct Start<'a> {
    pub key: &'a str,
    pub shard: u32,
    pub transaction: Transaction,
    membership: &'a Membership,
    epoch: u64,
    pub(crate) sender: &'a mpsc::UnboundedSender<Msg>,
    pub(crate) id: u64,
}

impl Start<'_> {
    /// Use this acquisition's write permit for side effects outside the transaction.
    pub fn lease(&self) -> Lease {
        Lease {
            member: self.membership.clone(),
            shard: self.shard,
            epoch: self.epoch,
        }
    }
}

/// Low-level interpreter adapter. A resume runs synchronously to its next yield.
pub trait Program {
    type Job;
    /// Jobs can hold references into shared caches discarded by reset. Native
    /// futures have no such interpreter state and need not be cancelled.
    const SHARED_CACHE: bool = false;
    fn start(&mut self, start: Start<'_>) -> Result<Self::Job, String>;
    fn resume(
        &mut self,
        job: &mut Self::Job,
        reply: Option<Result<&mut [Value], Error>>,
        effects: &mut Effects,
    ) -> Result<Step, Failure>;
    /// `exists` is true for a live watch entry, false for a deletion and
    /// unknown for a resync that may be older than the watch.
    fn changed(
        &mut self,
        watch: usize,
        shard: u32,
        meta: &Meta,
        exists: Option<bool>,
        effects: &mut Effects,
    ) -> Result<(), String>;
    fn reset(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn report(&mut self, _held: u64, _failing: &HashMap<String, (u32, String)>) {}
}

struct Run<J> {
    started: Instant,
    id: u64,
    shard: u32,
    job: Option<J>,
    read: Option<Read>,
    alone: bool,
    _permit: OwnedSemaphorePermit,
}

/// A suspended interpreter could restore pre-reset state when its read returns.
/// Retry those keys from scratch. A submitted commit must finish before its retry.
fn restart<J>(runs: &mut HashMap<String, Run<J>>, queue: &mut WorkQueue) {
    let now = Instant::now();
    runs.retain(|key, run| {
        queue.push(key, run.shard, now, None);
        if run.job.is_none() {
            return true;
        }
        queue.finish(key, &Done::Ok);
        false
    });
}

// A reconcile may drop one read and start another before the first reply arrives.
struct Read {
    id: u64,
    items: Option<Vec<Value>>, // None while in flight
}

/// An object's metadata; whether it still exists: unknown in a resync, whose list may be older
/// than what the watch heard; and if a replay lists it, not changed since the watch's cursor as
/// far as that shows, its version.
type Change = (Arc<Meta>, Option<bool>, Option<u64>);

pub(crate) enum Msg {
    /// The metadata of an object watch `w` in shard `s` (by epoch) saw change, and the cursor the
    /// event moves the watch to.
    Event(usize, u32, u64, Option<Change>, Option<Position>),
    /// A metadata watch failed or recovered.
    Watch(usize, u32, u64, Option<String>),
    /// A watch is replacing a stream that may have missed deletions.
    Relist(usize, u32, u64),
    /// The resync of a shard ended.
    Resynced(u32, u64),
    /// What these reconciles (key, id, items) read.
    Read(Vec<(String, u64, usize)>, Result<Value, (Error, Value)>),
    /// A commit's outcome, and the key's object as written.
    Commit(String, u64, Result<Option<Value>, RequestError>),
    Wake(String, u64),
}

#[derive(Clone)]
pub struct Runtime {
    pub name: String,
    /// Explicit placement for a singleton, fixed for the life of the controller.
    pub home_shard: Option<u32>,
    pub spec: String,
    pub watches: Vec<Watch>,
    pub membership: Membership,
    pub group: u64,
    pub reconciles: Arc<Semaphore>,
    pub share: usize,
    pub rt: Handle,
}

/// One worker's last sample. Delayed retries and in-flight work are not ready keys.
#[derive(Default, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Load {
    pub ready: usize,
    pub oldest_ready_ms: u64,
    pub busy_shards: u32,
    pub utilization: f64,
    pub error: String,
    pub running: bool,
}

struct Bounded {
    // First small batch under pressure sets the deadline. New arrivals must
    // never slide it, even if every reactor turn handles another message.
    flush_by: Option<Instant>,
    // Recent secondary wakes, not extra work. A guest has few slots: keep
    // a short window of dependency responses moving through a primary burst.
    wakes: VecDeque<String>,
    load: watch::Sender<Load>,
    since: Instant,
    busy: Duration,
}

impl Bounded {
    fn new(load: watch::Sender<Load>) -> Self {
        Self {
            flush_by: None,
            wakes: VecDeque::new(),
            load,
            since: Instant::now(),
            busy: Duration::ZERO,
        }
    }

    fn wake(&mut self, key: &str) {
        // Bound the priority scan independently of queue depth and fan-out.
        // An evicted hint leaves the key at its original deadline.
        if self.wakes.len() == 32 {
            self.wakes.pop_front();
        }
        self.wakes.push_back(key.to_owned());
    }
}

/// A controller with its own feeds may use this acquisition's write permits.
/// A coalesced loss and reacquisition still ends this particular run.
#[derive(Clone)]
pub struct Lease {
    member: Membership,
    shard: u32,
    epoch: u64,
}

impl Lease {
    pub async fn lost(&self) {
        let mut held = self.member.held.clone();
        let _ = held
            .wait_for(|mask| !has(*mask, self.shard) || self.member.epoch(self.shard) != self.epoch)
            .await;
    }

    /// Shares the elected process's write budget with ordinary controllers.
    pub async fn write(&self) -> Option<OwnedSemaphorePermit> {
        self.member.clone().write(self.shard, self.epoch).await
    }
}

/// The same coalescing, delayed retries and in-flight exclusion as a regular
/// controller, for programs that derive their own keys from multiple feeds.
#[derive(Default)]
pub struct KeyQueue(WorkQueue);

impl KeyQueue {
    pub fn push(&mut self, key: &str, at: Instant) {
        self.0.push(key, 0, at, None);
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.0.next()
    }

    pub fn pop(&mut self) -> Option<String> {
        self.0.pop().map(|item| item.0)
    }

    pub fn finish(&mut self, key: &str, result: Result<(), String>) {
        self.0
            .finish(key, &result.err().map_or(Done::Ok, Done::Transient));
    }
}

impl Runtime {
    /// Wait for the next period in which this replica owns the singleton.
    pub async fn lease(&self) -> Option<Lease> {
        let member = self.membership.clone();
        let shard = self.home();
        let mut held = member.held.clone();
        held.wait_for(|mask| has(*mask, shard)).await.ok()?;
        held.has_changed().ok()?;
        Some(Lease {
            epoch: member.epoch(shard),
            member,
            shard,
        })
    }

    pub fn home(&self) -> u32 {
        Self::home_for(&self.name, self.home_shard)
    }

    pub fn home_for(name: &str, shard: Option<u32>) -> u32 {
        shard.unwrap_or_else(|| (hash(name) % SHARDS as u64) as u32)
    }

    pub async fn run<P: Program>(self, client: Client, program: P) {
        self.run_inner(client, program, None, None, None).await
    }

    /// One dedicated worker with private watches. Backpressure the watch streams
    /// separately from read and commit replies so reconciles can drain the queue.
    pub async fn run_bounded<P: Program>(
        self,
        client: Client,
        program: P,
        load: watch::Sender<Load>,
    ) {
        self.run_inner(client, program, None, None, Some(Bounded::new(load)))
            .await
    }

    /// Instantiate a singleton only while holding its home. The loader supplies
    /// the spec and watches, so idle instances can share their definition.
    /// A singleton can share metadata watches in its tenant's cell.
    /// All reads and writes still go through the tenant-pinned client.
    pub async fn run_on_home<P: Program>(
        self,
        client: Client,
        cell: Option<u32>,
        load: impl Fn(&mut Self) -> P,
    ) {
        let mut held = self.membership.held.clone();
        let home = self.home();
        if !has(self.group, home) {
            return;
        }
        while held.wait_for(|mask| has(*mask, home)).await.is_ok() {
            if held.has_changed().is_err() {
                break;
            }
            let epoch = self.membership.epoch(home);
            let mut runtime = self.clone();
            let program = load(&mut runtime);
            // Keep the controller loop out of the waiting task's allocation.
            Box::pin(runtime.run_inner(client.clone(), program, Some(epoch), cell, None)).await;
        }
    }

    async fn run_inner<P: Program>(
        self,
        client: Client,
        program: P,
        home_epoch: Option<u64>,
        cell: Option<u32>,
        bounded: Option<Bounded>,
    ) {
        let (ctl, rx) = self.controller(client, program, cell, bounded);
        ctl.run(rx, home_epoch).await
    }

    fn controller<P: Program>(
        self,
        client: Client,
        program: P,
        cell: Option<u32>,
        bounded: Option<Bounded>,
    ) -> (Ctl<P>, mpsc::UnboundedReceiver<Msg>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (events, changes) = mpsc::channel(128);
        let home = self.home();
        let sharded = self.watches.first().is_some_and(|w| w.scope != "all");
        let cell = cell.map(|cell| {
            let Scope::Tenant(uid) = &client.1 else {
                panic!("cell feeds require a tenant client");
            };
            assert!(client.fleet() && !uid.is_empty());
            assert!(!sharded && self.watches.iter().all(|w| !w.platform));
            (cell, uid.clone())
        });
        let mut watches = self.watches;
        for w in &mut watches {
            w.delegated = w.platform && matches!(client.1, Scope::Tenant(_));
            w.scoped = sharded && w.scope != "all";
            w.shards = if w.scoped {
                admitted(&w.selector)
            } else {
                u64::MAX
            };
        }
        let ctl = Ctl {
            bounded,
            home,
            sharded,
            watches: Arc::new(watches),
            group: self.group,
            spec: format!("{:016x}", hash(&self.spec)),
            name: self.name,
            client,
            cell,
            events,
            changes,
            blocked: None,
            membership: self.membership,
            rt: self.rt,
            reconciles: self.reconciles,
            share: self.share,
            permit: None,
            program,
            tx,
            shards: HashMap::new(),
            ids: 0,
            queue: WorkQueue::default(),
            runs: HashMap::new(),
            pending_reads: false,
            failing: HashMap::new(),
            logs: 0,
            wrote: HashMap::new(),
        };
        (ctl, rx)
    }
}

struct Ctl<P: Program> {
    bounded: Option<Bounded>,
    program: P,
    membership: Membership,
    share: usize,
    name: String,
    client: Client,
    cell: Option<(u32, Arc<str>)>,
    /// Metadata has a bounded lane separate from replies that drain pending work.
    events: mpsc::Sender<Msg>,
    changes: mpsc::Receiver<Msg>,
    blocked: Option<Blocked>,
    /// The process's runtime.
    rt: Handle,
    /// Reconciles running at once, shared by the Controller's tasks, and one waited for.
    reconciles: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
    watches: Arc<Vec<Watch>>,
    /// Whether the primary watch is per shard; if not, the Controller runs on the holder of
    /// `home`.
    sharded: bool,
    home: u32,
    /// The shards of this task's group.
    group: u64,
    /// Which spec a state was left by.
    spec: String,
    tx: mpsc::UnboundedSender<Msg>,
    shards: HashMap<u32, Shard>,
    /// Resync and reconcile ids.
    ids: u64,
    queue: WorkQueue,
    runs: HashMap<String, Run<P::Job>>,
    /// At least one read was queued since the last flush. It may since have
    /// been answered from the last commit, or cancelled on lease loss.
    pending_reads: bool,
    /// `(shard, message)` by key, or by watch and key for `changed`.
    failing: HashMap<String, (u32, String)>,
    logs: u32,
    /// By key, the objects commits wrote, and when, until their change is heard of.
    wrote: HashMap<String, (Instant, Value)>,
}

impl<P: Program> Drop for Ctl<P> {
    fn drop(&mut self) {
        // Workers are stopped and joined before releasing the claims.
        self.publish(u64::MAX);
    }
}

impl<P: Program> Ctl<P> {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>, home_epoch: Option<u64>) {
        let worker = crate::metrics::worker();
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut mask = self.reshard(home_epoch);
        // Always reshard before unloading: stop publishes pending keys and cursors.
        while home_epoch.is_none() || has(mask, self.home) {
            let due = self.queue.ready(self.share);
            let next = self.queue.next().filter(|_| due == 0);
            let flush = self.bounded.as_ref().and_then(|b| b.flush_by);
            let next = next.into_iter().chain(flush).min();
            // Backpressure a ready backlog, not timers or sleeping retries:
            // otherwise a shard full of long delays can stall a shared stream
            // (and the event that would wake those keys). Guests have a hard
            // admission limit, including delayed work.
            let room = PENDING.saturating_sub(self.queue.keys.len());
            let accept =
                self.blocked.is_none() && (room > 0 || (self.bounded.is_none() && due == 0));
            let (mut batch, mut reshard, mut ticked) = (Vec::new(), false, false);
            let mut change = None;
            let waiting = self.bounded.as_ref().map(|_| Instant::now());
            tokio::select! {
                Some(m) = self.changes.recv(), if accept => change = Some(m),
                m = rx.recv() => {
                    batch.extend(m);
                    while batch.len() < 4096 {
                        let Ok(m) = rx.try_recv() else { break };
                        batch.push(m);
                    }
                }
                r = self.membership.held.changed() => match r {
                    Ok(()) => reshard = true,
                    Err(_) => return,
                },
                p = self.reconciles.clone().acquire_many_owned(due as u32), if due > 0 => {
                    self.permit = p.ok()
                }
                _ = sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {}
                _ = tick.tick() => ticked = true,
            }
            let working = waiting.map(|start| {
                // Synchronous callbacks occupy the whole worker; while waiting
                // for I/O count the fraction of reconcile slots in use.
                let used = self.runs.len() as f64 / self.share as f64;
                self.bounded.as_mut().unwrap().busy += start.elapsed().mul_f64(used);
                Instant::now()
            });
            // A read reply can be ready in the same turn as a handoff.
            if reshard || self.membership.held.has_changed().unwrap_or(false) {
                mask = self.reshard(home_epoch);
            }
            for m in batch {
                self.handle(m);
            }
            if let Some(m) = change {
                self.drain_changes(m, room);
            }
            if self.blocked.is_some() && self.queue.keys.len() < PENDING {
                self.unblock();
            }
            if ticked {
                self.tick(worker.as_ref());
            }
            self.work();
            self.flush();
            if let Some(start) = working {
                self.bounded.as_mut().unwrap().busy += start.elapsed();
            }
        }
    }

    fn drain_changes(&mut self, first: Msg, room: usize) {
        // Apply each callback before accepting another. Even one guest
        // event can fill the queue and withhold its cursor mid-fan-out.
        self.handle(first);
        let limit = if self.bounded.is_some() {
            self.share
        } else {
            128
        };
        for _ in 1..room.min(limit) {
            if self.bounded.is_some()
                && (self.blocked.is_some() || self.queue.keys.len() >= PENDING)
            {
                break;
            }
            let Ok(m) = self.changes.try_recv() else {
                break;
            };
            self.handle(m);
        }
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Event(w, s, epoch, change, cursor) => self.event(w, s, epoch, change, cursor),
            Msg::Watch(w, s, epoch, error) => {
                if self.shards.get(&s).is_some_and(|sh| sh.epoch == epoch) {
                    let id = format!("watch {} in shard {s}", self.watches[w].name);
                    if let Some(error) = error {
                        crate::metrics::add("mortise_watch_errors_total", "mode=\"keyed\"", 1);
                        self.record(id, s, error);
                    } else {
                        self.failing.remove(&id);
                    }
                }
            }
            Msg::Relist(w, s, epoch) => {
                let Some(sh) = self.shards.get_mut(&s).filter(|sh| sh.epoch == epoch) else {
                    return;
                };
                sh.cursors[w] = None;
                if w == 0 {
                    // The new membership cannot replay the old stream's
                    // deletes. Even previously listed keys might have been
                    // deleted in the gap. Keep outstanding work by key.
                    for i in self.queue.keys.values_mut().filter(|i| i.shard == s) {
                        i.recovery = Recovery::Pending;
                    }
                }
                // A replacement scan can't supply previous labels. Discard
                // stale hints and reconcile primaries; if the primary itself
                // expired its replacement is already doing that work.
                if P::SHARED_CACHE {
                    self.reset();
                    for shard in self.shards.keys().copied().collect::<Vec<_>>() {
                        if w != 0 || shard != s {
                            self.resync(shard)
                        }
                    }
                } else if w != 0 {
                    self.resync(s);
                }
            }
            Msg::Resynced(s, id) => {
                if let Some(sh) = self.shards.get_mut(&s)
                    && sh.resync.as_ref().is_some_and(|r| r.0 == id)
                {
                    sh.resync = None;
                    if std::mem::take(&mut sh.again) {
                        self.resync(s);
                    }
                }
            }
            Msg::Read(batch, r) => self.read(batch, r),
            Msg::Commit(key, id, r) => {
                if self.runs.get(&key).is_some_and(|r| r.id == id) {
                    let d = match r {
                        Ok(o) => {
                            if self.bounded.is_none()
                                && self.wrote.len() < PENDING
                                && let Some(o) = o.filter(Value::is_object)
                            {
                                self.wrote.insert(key.clone(), (Instant::now(), o));
                            }
                            Done::Ok
                        }
                        Err(e) => Done::commit(e),
                    };
                    self.finish(&key, d);
                }
            }
            Msg::Wake(key, id) => {
                if self
                    .runs
                    .get(&key)
                    .is_some_and(|r| r.id == id && r.job.is_some())
                {
                    self.step(&key, None);
                }
            }
        }
    }

    /// Events of the primary watch queue their key; every event goes to `changed`.
    fn event(&mut self, w: usize, s: u32, epoch: u64, ch: Option<Change>, c: Option<Position>) {
        let Some(sh) = self.shards.get_mut(&s).filter(|sh| sh.epoch == epoch) else {
            return;
        };
        // A subscriber can join an earlier catch-up stream after a bookmark.
        // No duplicate may move its checkpoint backwards or invoke changed.
        if let (Some(next), Some(last)) = (c, sh.cursors[w])
            && next.rv <= last.rv
        {
            return;
        }
        let first = c.is_some() && sh.cursors[w].is_none();
        let before = c.and_then(|c| sh.cursors[w].replace(c));
        let Some((meta, exists, rv)) = ch else {
            // Establish a resume point before a burst of live events can fill
            // the queue. A cold list alone cannot replay subsequent deletes.
            if first {
                if w != 0
                    && sh.uncovered
                    && self.watches.iter().enumerate().skip(1).all(|(i, watch)| {
                        watch.passive || !has(watch.shards, s) || sh.cursors[i].is_some()
                    })
                {
                    sh.uncovered = false;
                    self.resync(s);
                }
                self.publish(1 << s);
            }
            return;
        };
        let key = key_of(&meta.namespace, &meta.name);
        if w == 0 {
            let new = !self.queue.keys.contains_key(&key);
            // The change its last commit made, unless it runs again already: the reconcile this
            // queues gets the object from the commit's reply.
            let own = self.wrote.remove(&key).map(|w| w.1).filter(|o| {
                o["metadata"]["resourceVersion"] == meta.resource_version.as_str()
                    && exists != Some(false)
                    && !self.runs.contains_key(&key)
            });
            self.queue.push(&key, s, Instant::now(), rv);
            if let Some(i) = self.queue.keys.get_mut(&key) {
                i.recovery = match exists {
                    _ if i.shard != s => Recovery::Pending,
                    Some(true) if new || c.is_some() => Recovery::Listed,
                    None if new => Recovery::Listed,
                    Some(false) if new || i.recovery == Recovery::Listed => before
                        .filter(|p| p.resumable(self.cell.is_some()))
                        .map(|p| p.rv)
                        .map_or(Recovery::Pending, Recovery::Deleted),
                    _ => i.recovery,
                };
                i.own = own;
            }
        }
        let mut effects = Effects::default();
        let r = self.program.changed(w, s, &meta, exists, &mut effects);
        // A single immediate secondary wake often completes an in-progress
        // request. Keep replays, timers and bulk fan-out in their usual order.
        if w != 0
            && rv.is_none()
            && let Some(b) = &mut self.bounded
            && let [(key, at)] = effects.queued.as_slice()
            && *at <= Instant::now()
        {
            b.wake(key);
        }
        if let Err(effects) = self.after(effects, s, rv) {
            if c.is_some() {
                self.shards.get_mut(&s).unwrap().cursors[w] = before;
            }
            self.blocked = Some(Blocked {
                watch: w,
                shard: s,
                cursor: c,
                replay: rv,
                effects,
            });
        }
        let id = format!("{} {key}", self.watches[w].name);
        match r {
            Ok(()) => drop(self.failing.remove(&id)),
            Err(m) => self.record(id, s, m),
        }
    }

    /// Queues what a call in shard `s` asked for, as replays if it heard of a replay (`rv`).
    fn after(&mut self, mut effects: Effects, s: u32, rv: Option<u64>) -> Result<(), Effects> {
        for (n, (k, at)) in effects.queued.iter().enumerate() {
            if self.bounded.is_some()
                && self.queue.keys.len() >= PENDING
                && !self.queue.keys.contains_key(k)
            {
                effects.queued.drain(..n);
                return Err(effects);
            }
            self.queue.push(k, s, *at, rv);
            // Explicit work, especially timers scheduled from a reconcile,
            // cannot in general be reconstructed by listing the primary.
            self.queue.keys.get_mut(k).unwrap().recovery = Recovery::Pending;
        }
        if effects.resync {
            self.resync(s);
        }
        Ok(())
    }

    fn unblock(&mut self) {
        let mut b = self.blocked.take().unwrap();
        if let Err(effects) = self.after(b.effects, b.shard, b.replay) {
            b.effects = effects;
            self.blocked = Some(b);
        } else if let Some(cursor) = b.cursor {
            self.shards.get_mut(&b.shard).unwrap().cursors[b.watch] = Some(cursor);
        }
    }

    /// The namespace and label selector of watch `w` in shard `s`.
    fn filter(&self, w: usize, s: u32) -> (String, String) {
        let watch = &self.watches[w];
        let selector = match (watch.scoped, watch.selector.as_str()) {
            (false, sel) => sel.to_string(),
            (true, "") => format!("{SHARD}={s}"),
            (true, sel) => format!("{SHARD}={s},{sel}"),
        };
        (watch.namespace.clone(), selector)
    }

    /// Starts and stops shards to follow the shards of the group held.
    fn reshard(&mut self, home_epoch: Option<u64>) -> u64 {
        let mut held = *self.membership.held.borrow_and_update() & self.group;
        // A singleton's interpreter belongs to one acquisition of its home.
        if home_epoch.is_some_and(|epoch| epoch != self.membership.epoch(self.home)) {
            held = 0;
        }
        let on = |s: &u32| {
            !self.watches.is_empty() && has(held, *s) && (self.sharded || *s == self.home)
        };
        let want: BTreeMap<_, _> = (0..SHARDS)
            .filter(on)
            .map(|s| (s, home_epoch.unwrap_or_else(|| self.membership.epoch(s))))
            .collect();
        let gone = self
            .shards
            .iter()
            .filter(|(s, sh)| want.get(s) != Some(&sh.epoch))
            .fold(0, |m, (s, _)| m | 1 << s);
        let mut changed = gone != 0;
        if changed {
            self.stop(gone);
        }
        for (s, epoch) in want {
            if !self.shards.contains_key(&s) {
                self.start(s, epoch);
                changed = true;
            }
        }
        if changed {
            self.reset();
        }
        held
    }

    fn reset(&mut self) {
        // Jobs on retained shards share the cache being discarded too.
        if P::SHARED_CACHE {
            restart(&mut self.runs, &mut self.queue);
        }
        match self.program.reset() {
            Err(m) if self.bounded.is_some() && !self.shards.is_empty() => {
                self.record("reset".into(), *self.shards.keys().next().unwrap(), m);
            }
            Err(m) => eprintln!("{}: reset: {m}", self.name),
            Ok(()) if self.bounded.is_some() => {
                self.failing.remove("reset");
            }
            Ok(()) => {}
        }
    }

    fn subscriber(&self, w: usize, s: u32, epoch: u64) -> Subscriber {
        Subscriber {
            dest: (w, s, epoch),
            tx: self.events.clone(),
            uid: self
                .cell
                .as_ref()
                .map_or_else(Arc::default, |(_, uid)| uid.clone()),
        }
    }

    /// Follows the watches of shard `s` from the state its last holder left, if that ran this
    /// spec, and queues the keys pending there.
    fn start(&mut self, s: u32, epoch: u64) {
        let mut sh = Shard {
            epoch,
            _worker: self
                .membership
                .states
                .as_ref()
                .map(|states| states.worker(s)),
            follows: Vec::new(),
            cursors: Vec::new(),
            uncovered: false,
            deferred: false,
            resync: None,
            again: false,
        };
        let cell = self.cell.as_ref().map(|&(id, _)| id);
        let state = self.membership.states.as_ref().and_then(|states| {
            let states = states.shards.lock().unwrap();
            let state = states.get(&s)?.get(&self.name)?;
            (state["spec"] == *self.spec).then(|| state.clone())
        });
        let state = state.unwrap_or_default();
        // Pending work belongs to this tenant instance. Only the positions
        // belong to its old cell and must be discarded on a placement change.
        let same_cell = state["cell"].as_u64() == cell.map(u64::from);
        let mut interrupted = false;
        for (w, watch) in self.watches.iter().enumerate() {
            if watch.passive {
                sh.cursors.push(None);
                continue;
            }
            let c = state["cursors"][&watch.name].as_str().and_then(|rv| {
                let p = Position {
                    rv: rv.parse().ok()?,
                    membership: state["membership"][&watch.name].as_u64(),
                };
                (same_cell && p.resumable(cell.is_some())).then_some(p)
            });
            // A shard its selector leaves out has nothing to follow.
            if has(watch.shards, s) {
                // A handoff mid-secondary scan loses the watch's retry flag.
                // Its replacement list cannot report deletes from that scan.
                interrupted |= w != 0 && c.is_none() && sh.cursors[0].is_some();
                let client = if let Some(id) = cell {
                    self.client.cell(id)
                } else if watch.platform {
                    self.client.platform()
                } else {
                    self.client.clone()
                };
                let api = Api::new(&client, &watch.api_version, &watch.resource);
                let filter = self.filter(w, s);
                let shared = cell.is_some()
                    || (self.bounded.is_none()
                        && w != 0
                        && (watch.platform || (self.sharded && !watch.scoped)));
                sh.follows.push(
                    self.subscriber(w, s, epoch)
                        .follow(&self.rt, api, filter, c, shared, None),
                );
            }
            sh.cursors.push(c);
        }
        self.shards.insert(s, sh);
        if interrupted || (self.shards[&s].cursors[0].is_some() && state["resync"] == true) {
            self.resync(s);
        }
        let (now, unix) = (Instant::now(), unix());
        for (k, due) in state["pending"].as_object().into_iter().flatten() {
            let wait = (due.as_f64().unwrap_or(0.0) - unix).clamp(0.0, 1e8);
            self.queue
                .push(k, s, now + Duration::from_secs_f64(wait), None);
        }
    }

    /// Stops the shards in `gone`, leaving their states, and forgets their keys.
    fn stop(&mut self, gone: u64) {
        self.publish(gone);
        self.blocked.take_if(|b| has(gone, b.shard));
        self.shards.retain(|s, _| !has(gone, *s));
        self.wrote.clear();
        if let Some(b) = &mut self.bounded {
            b.wakes.clear();
        }
        self.queue.retain(|s| !has(gone, s));
        self.runs.retain(|_, r| !has(gone, r.shard));
        self.failing.retain(|_, f| !has(gone, f.0));
    }

    /// Replays the primary watch of shard `s` (if followed there), queuing every key in it; if a
    /// replay is running, once more after it, so that churn cannot keep restarting it. Until the
    /// replays end, the shard's state asks its next holder to replay it too.
    fn resync(&mut self, s: u32) {
        self.ids += 1;
        let (id, filter) = (self.ids, self.filter(0, s));
        let followed = has(self.watches[0].shards, s);
        let Some(sh) = self.shards.get_mut(&s).filter(|_| followed) else {
            return;
        };
        if sh.resync.is_some() {
            sh.again = true;
            return;
        }
        let w = &self.watches[0];
        // Resync only this UID, never the whole cell. Reads stay tenant-pinned.
        let api = Api::new(&self.client, &w.api_version, &w.resource);
        let epoch = sh.epoch;
        let mut sub = self.subscriber(0, s, epoch);
        sub.uid = Arc::default();
        let task = sub.follow(&self.rt, api, filter, None, false, Some(id));
        self.shards.get_mut(&s).unwrap().resync = Some((id, task));
    }

    /// Starts reconciling due keys, as many as may run.
    fn work(&mut self) {
        let mut permit = self.permit.take();
        // A script may enqueue new keys and finish synchronously forever. Take
        // another turn through select! before that can starve lease changes.
        let mut budget = self.share;
        while self.queue.ready(1) != 0 {
            if budget == 0 {
                return;
            }
            budget -= 1;
            let p = match permit.as_mut() {
                Some(p) if p.num_permits() > 1 => p.split(1),
                _ => permit.take(),
            };
            let Some(p) = p.or_else(|| self.reconciles.clone().try_acquire_owned().ok()) else {
                return;
            };
            let next = match &self.bounded {
                Some(b) => self.queue.pop_preferred(b.wakes.iter()),
                None => self.queue.pop(),
            };
            let Some((key, shard, alone, own)) = next else {
                return;
            };
            if let Some(b) = &mut self.bounded {
                b.wakes.retain(|k| k != &key);
            }
            let sh = self.shards.get_mut(&shard).unwrap();
            sh.uncovered |= self
                .watches
                .iter()
                .enumerate()
                .skip(1)
                .any(|(i, w)| !w.passive && has(w.shards, shard) && sh.cursors[i].is_none());
            self.ids += 1;
            let transaction = Transaction::new(
                &self.client,
                self.watches.clone(),
                self.sharded.then_some(shard),
            );
            let start = Start {
                key: &key,
                shard,
                transaction,
                membership: &self.membership,
                epoch: self.shards[&shard].epoch,
                sender: &self.tx,
                id: self.ids,
            };
            let job = match self.program.start(start) {
                Ok(t) => t,
                Err(m) => {
                    self.finish(&key, Done::Failed(m));
                    continue;
                }
            };
            let run = Run {
                started: Instant::now(),
                id: self.ids,
                shard,
                job: Some(job),
                read: None,
                alone,
                _permit: p,
            };
            self.runs.insert(key.clone(), run);
            self.step(&key, None);
            // A first read of its object alone gets what its last commit's reply had.
            let Some(o) = own else {
                continue;
            };
            if let Some(read) = self.runs.get(&key).and_then(|run| run.read.as_ref())
                && let Some([item]) = read.items.as_deref()
                && self.primary(item, &key)
            {
                let rv = o["metadata"]["resourceVersion"].clone();
                let row = Map::from_iter([("resourceVersion".into(), rv), ("object".into(), o)]);
                let reads = Map::from_iter([("reads".into(), vec![row].into())]);
                self.read(vec![(key, read.id, 1)], Ok(reads.into()));
            }
        }
    }

    fn primary(&self, r: &Value, key: &str) -> bool {
        let w = &self.watches[0];
        let (ns, name) = key.split_once('/').unwrap_or(("", key));
        r["platform"] != true
            && r["apiVersion"] == w.api_version
            && r["resource"] == w.resource
            && r["name"] == name
            && r["namespace"].as_str().unwrap_or_default() == ns
    }

    fn step(&mut self, key: &str, reply: Option<Result<&mut [Value], Error>>) {
        let Some(run) = self.runs.get_mut(key) else {
            return;
        };
        let mut effects = Effects::default();
        let s = run.shard;
        let r = self
            .program
            .resume(run.job.as_mut().expect("active job"), reply, &mut effects);
        let r = self
            .after(effects, s, None)
            .map_err(|_| Failure::Other("queue full".into()))
            .and(r);
        match r {
            Ok(Step::Read(items)) => {
                self.pending_reads = true;
                self.ids += 1;
                self.runs.get_mut(key).unwrap().read = Some(Read {
                    id: self.ids,
                    items: Some(items),
                });
            }
            Ok(Step::Reading) => {}
            Ok(Step::Pending) => self.runs.get_mut(key).unwrap().read = None,
            Ok(Step::Commit(tx)) => {
                let run = self.runs.get_mut(key).unwrap();
                run.job = None;
                run.read = None;
                self.commit(key, *tx);
            }
            Err(Failure::Request(e)) => self.finish(key, Done::read(&e)),
            Err(Failure::Other(m)) => self.finish(key, Done::Failed(m)),
        }
    }

    /// Sends the reads reconciles wait for: one transaction for all, unless that is too many
    /// items, or they read alone. A reconcile whose own reads alone exceed a transaction fails
    /// with the count, rather than asking Tenon for a request it rejects.
    fn flush(&mut self) {
        if !self.pending_reads {
            return;
        }
        // Overlapping commits return a slot at a time. A saturated guest can
        // otherwise spend its request budget on singleton GETs. Coalesce up to
        // half a wave or one millisecond; never delay an isolated reconcile.
        if let Some(b) = &mut self.bounded {
            let n = self
                .runs
                .values()
                .filter(|run| !run.alone && run.read.as_ref().is_some_and(|r| r.items.is_some()))
                .count();
            if n > 0 && n < self.share / 2 && self.queue.ready(1) != 0 {
                let now = Instant::now();
                if now < *b.flush_by.get_or_insert(now + Duration::from_millis(1)) {
                    return;
                }
            }
            b.flush_by = None;
        }
        self.pending_reads = false;
        let mut batches: Vec<(Vec<_>, Vec<Value>)> = Vec::new();
        let (mut alone, mut many) = (Vec::new(), Vec::new());
        for (key, run) in &mut self.runs {
            let Some(read) = &mut run.read else { continue };
            let Some(items) = read.items.take() else {
                continue;
            };
            let n = items.len();
            if n > MAX_TXN {
                many.push((key.clone(), n));
                continue;
            }
            let read = (key.clone(), read.id, n);
            if run.alone {
                alone.push((vec![read], items));
                continue;
            }
            if batches.last().is_none_or(|b| b.1.len() + n > MAX_TXN) {
                batches.push((Vec::new(), Vec::new()));
            }
            let b = batches.last_mut().expect("a batch");
            b.0.push(read);
            b.1.extend(items);
        }
        for (key, n) in many {
            let m = format!("read: {n} items in one request; the most is {MAX_TXN}");
            self.finish(&key, Done::Failed(m));
        }
        for (batch, reads) in batches.into_iter().chain(alone) {
            let (client, tx) = (self.client.clone(), self.tx.clone());
            self.rt.spawn(async move {
                let txn = Value::Object(Map::from_iter([("reads".into(), reads.into())]));
                let r = transaction(&client, &txn).await.map_err(|e| (e, txn));
                let _ = tx.send(Msg::Read(batch, r));
            });
        }
    }

    /// Hands reconciles what they read. If the request failed on another's read, they read
    /// again; if it failed naming none of several, each reads again alone.
    fn read(&mut self, batch: Vec<(String, u64, usize)>, mut r: Result<Value, (Error, Value)>) {
        let bad = r.as_ref().err().and_then(|(e, _)| named(&e.message));
        let bad = bad.filter(|&i| i < batch.iter().map(|b| b.2).sum());
        let split = r.is_err() && bad.is_none() && batch.len() > 1;
        let mut off = 0;
        for (key, id, n) in batch {
            let at = off..off + n;
            off += n;
            let Some(run) = self.runs.get_mut(&key) else {
                continue;
            };
            let Some(read) = run.read.as_mut().filter(|r| r.id == id) else {
                continue;
            };
            let reply = match &mut r {
                Ok(v) => Ok(v
                    .get_mut("reads")
                    .and_then(Value::as_array_mut)
                    .and_then(|a| a.get_mut(at))
                    .unwrap_or_default()),
                Err((_, txn)) if split || bad.is_some_and(|i| !at.contains(&i)) => {
                    // Recover the original items only on error. No copy on the hot path.
                    let items = &mut txn["reads"].as_array_mut().unwrap()[at];
                    read.items = Some(items.iter_mut().map(Value::take).collect());
                    self.pending_reads = true;
                    run.alone |= split;
                    continue;
                }
                Err((e, _)) => Err(e.clone()),
            };
            run.read = None;
            self.step(&key, Some(reply));
        }
    }

    /// Commits the writes of a reconcile that returned, on condition that what it read is
    /// unchanged. Commits only while the shard is held: not a fence, the conditions are.
    fn commit(&mut self, key: &str, transaction: Transaction) {
        let (txn, own) = match transaction.prepare(key) {
            Ok(Some(txn)) => txn,
            Ok(None) => return self.finish(key, Done::Ok),
            Err(m) => return self.finish(key, Done::Failed(m)),
        };
        let run = &self.runs[key];
        let shard = run.shard;
        let epoch = self.shards[&shard].epoch;
        let (id, key, client) = (run.id, key.to_string(), self.client.clone());
        let (membership, tx) = (self.membership.clone(), self.tx.clone());
        self.rt.spawn(async move {
            // The controller or shard can stop while we wait for write capacity.
            // Once sent, the commit must finish even if the controller stops.
            let permit = tokio::select! {
                biased;
                _ = tx.closed() => return,
                p = membership.write(shard, epoch) => p,
            };
            let Some(permit) = permit else {
                let e = Error::new("Election", format!("no longer holding shard {shard}"));
                let _ = tx.send(Msg::Commit(key, id, Err(e.into())));
                return;
            };
            // Never given up: one cut short leaves Tenon's locks on what it writes until Tenon
            // resolves it, and its outcome decides what the key does next. Boxed, so that
            // commits waiting for a permit are small.
            let mut commit = Box::pin(client.transaction_inner(&txn));
            let r = match timeout(SLOW, &mut commit).await {
                Ok(r) => r,
                Err(_) => {
                    drop(permit);
                    commit.await
                }
            };
            let mut r = r.map(|mut v| own.map(|i| v["writes"][i]["object"].take()));
            // Tenon maps the failing condition back to its request index. Report
            // the resource, never the selector, token or body of the request.
            if let Err(RequestError { error: e, .. }) = &mut r
                && e.code == 409
                && let Some(i) = named(&e.message)
                && let Some(resource) = txn["reads"][i]["resource"].as_str()
            {
                e.message.push_str(&format!(" ({resource})"));
            }
            let _ = tx.send(Msg::Commit(key, id, r));
        });
    }

    fn finish(&mut self, key: &str, d: Done) {
        if let Some(run) = self.runs.remove(key) {
            crate::metrics::observe(
                "mortise_reconcile_duration_seconds",
                "mode=\"keyed\"",
                run.started.elapsed(),
            );
        }
        let shard = self.queue.finish(key, &d);
        let (result, message) = match d {
            Done::Ok => ("mode=\"keyed\",result=\"ok\"", None),
            Done::Failed(m) => ("mode=\"keyed\",result=\"failed\"", Some(m)),
            Done::Unknown(m) => ("mode=\"keyed\",result=\"unknown\"", Some(m)),
            Done::Conflict { message, .. } => ("mode=\"keyed\",result=\"conflict\"", Some(message)),
            Done::Transient(m) => ("mode=\"keyed\",result=\"transient\"", Some(m)),
        };
        crate::metrics::add("mortise_reconciles_total", result, 1);
        let Some(s) = shard else { return };
        match message {
            Some(m) => self.record(key.to_string(), s, m),
            None => drop(self.failing.remove(key)),
        }
    }

    /// Logs an error and keeps it for the status of its shard.
    fn record(&mut self, id: String, s: u32, mut m: String) {
        if self.bounded.is_some() {
            m = m.chars().take(512).collect();
        }
        if self.failing.len() >= 256 && !self.failing.contains_key(&id) {
            return;
        }
        self.logs += 1;
        if self.logs <= LOGS {
            eprintln!("{}: {id}: {m}", self.name);
        }
        if self.shards.contains_key(&s) {
            self.failing.insert(id, (s, m));
        }
    }

    fn tick(&mut self, worker: Option<&crate::metrics::Worker>) {
        self.publish(u64::MAX);
        let now = Instant::now();
        let mut oldest = now;
        let mut ready = 0;
        let mut shards = 0u64;
        if self.bounded.is_some() || worker.is_some() {
            shards = self.runs.values().fold(0u64, |m, run| m | 1 << run.shard);
            for item in self.queue.keys.values() {
                if let Some(at) = item.deadline().filter(|&at| at <= now) {
                    ready += 1;
                    oldest = oldest.min(at);
                    shards |= 1 << item.shard;
                }
            }
        }
        let oldest = now - oldest;
        if let Some(worker) = worker {
            worker.update(crate::metrics::Work {
                busy: shards,
                ready,
                queued: self.queue.keys.len().saturating_sub(self.runs.len()),
                running: self.runs.len(),
                oldest: oldest.as_secs_f64(),
                failures: self.failing.len(),
                shards: self.shards.len(),
            });
        }
        if let Some(b) = &mut self.bounded {
            let elapsed = now - std::mem::replace(&mut b.since, now);
            let busy = std::mem::take(&mut b.busy);
            let mut sample = Load {
                running: !self.shards.is_empty(),
                utilization: (busy.as_secs_f64() / elapsed.as_secs_f64().max(0.001)).min(1.0),
                ready,
                busy_shards: shards.count_ones(),
                oldest_ready_ms: oldest.as_millis() as u64,
                ..Load::default()
            };
            if let Some((id, (_, message))) = self.failing.iter().min_by_key(|(id, _)| *id) {
                sample.error = format!("{id}: {message}").chars().take(512).collect();
            } else if self.queue.keys.len() >= PENDING && sample.ready == 0 && self.runs.is_empty()
            {
                sample.error = "queue full".into();
            }
            b.load.send_replace(sample);
        }
        if self.logs > LOGS {
            eprintln!("{}: {} more errors", self.name, self.logs - LOGS);
        }
        self.logs = 0;
        // The tables a backlog grew are not kept once it is worked off.
        self.queue.keys.shrink_to(2 * self.queue.keys.len());
        self.runs.shrink_to(2 * self.runs.len());
        self.failing.shrink_to(2 * self.failing.len());
        // Changes not heard of soon are not waited for: the watch may be behind, or not see them.
        self.wrote.retain(|_, w| w.0.elapsed() < SLOW);
        self.wrote.shrink_to(2 * self.wrote.len());
        self.program
            .report(*self.membership.held.borrow() & self.group, &self.failing);
    }

    /// Complete checkpoints only. Never advance a cursor past work that neither
    /// the saved keys nor a replay will recover, including on the final stop.
    fn states(&mut self, mask: u64) -> Vec<(u32, Checkpoint)> {
        let (now, unix) = (Instant::now(), unix());
        let mut batches: [_; SHARDS as usize] = std::array::from_fn(|_| Backlog::default());
        // If the whole queue fits, every shard can save its keys directly.
        if self.queue.keys.len() > PENDING {
            for i in self.queue.keys.values().filter(|i| has(mask, i.shard)) {
                batches[i.shard as usize].reserve(i.recovery);
            }
        }
        for (k, i) in &self.queue.keys {
            if !has(mask, i.shard) {
                continue;
            }
            let due = i
                .deadline()
                .filter(|t| *t > now)
                .map(|t| unix + (t - now).as_secs_f64());
            batches[i.shard as usize].save(k, i.recovery, due);
        }
        let mut states = Vec::with_capacity(self.shards.len().min(mask.count_ones() as usize));
        let cell = self.cell.as_ref().map(|&(id, _)| id);
        for (&s, sh) in self.shards.iter_mut().filter(|(s, _)| has(mask, **s)) {
            let b = std::mem::take(&mut batches[s as usize]);
            let deferred = b.required > PENDING || b.before.is_some();
            if deferred && !sh.deferred {
                eprintln!(
                    "{}: shard {s}: checkpoint limited to {PENDING} pending keys; handoff relies on retained watch history",
                    self.name
                );
            }
            sh.deferred = deferred;
            if let Some(state) = b.checkpoint(sh, &self.watches, &self.spec, cell) {
                states.push((s, state));
            }
        }
        states
    }

    /// Publishes the states of the shards in `mask` for the election to save.
    fn publish(&mut self, mask: u64) {
        let Some(all) = self.membership.states.clone() else {
            return;
        };
        let states = self.states(mask);
        let mut all = all.shards.lock().unwrap();
        for (s, state) in states {
            // A new acquisition already installed its own checkpoint.
            if self.shards[&s].epoch != self.membership.epoch(s) {
                continue;
            }
            let Some(m) = all.get_mut(&s) else { continue };
            match state {
                Checkpoint::Complete(state) => {
                    m.insert(self.name.clone(), state);
                }
                Checkpoint::Timers(timers) => {
                    let old = m.entry(self.name.clone()).or_insert(Value::Null);
                    if old["spec"] != self.spec {
                        *old = json!({"spec": self.spec, "cursors": {}});
                    }
                    if !old["pending"].is_object() {
                        old["pending"] = json!({});
                    }
                    let pending = old["pending"].as_object_mut().unwrap();
                    for (key, due) in timers {
                        if let Some(prev) = pending.get_mut(&key) {
                            if due.as_f64() < prev.as_f64() {
                                *prev = due;
                            }
                        } else if pending.len() < PENDING {
                            pending.insert(key, due);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/runtime.rs"]
mod tests;
