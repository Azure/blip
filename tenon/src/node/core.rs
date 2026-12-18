//! Storage core: one thread owning one LSM and a `Host<ObjMachine>` for the groups `g % C == k`.
//! Loop: drain ready cells, sync their shared WAL, then perform the dependent actions.

use super::stream::{Scopes, Subs};
use super::{Rows, Tx, in_group, not_leader};
use crate::error::ApiError;
use crate::obj::{self, Outcome};
use crate::repl::coord::{self, ClusterState, Epoch, Msg as C, Ranges};
use crate::repl::group::{self, Entry, Error};
use crate::repl::host::{Event, Flush, Frame, Host};
use crate::repl::{Action, NodeId, bug};
use crate::store::Lsm;
use machine::{MOp, ObjMachine};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SendError, Sender, TryRecvError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};

const TICK: Duration = Duration::from_millis(10);
// Sample slow sequencer rounds across all cores, at most once per second per process.
static LAST_SLOW_GRANT_MS: AtomicU64 = AtomicU64::new(0);
const DRAIN: usize = 1024;
/// Snapshot bytes applied between two LSM syncs/maintains. A drain of 1024 chunks at
/// `MAX_MSG / 2` each would otherwise write gigabytes to the WAL and memtable at once.
const SNAP_DRAIN_BYTES: usize = 512 << 20;
// Bound the work and delay, not the number of cells sharing a WAL. Never wait for a batch.
const GROUP_BYTES: usize = 1 << 20;
const GROUP_TIME: Duration = Duration::from_micros(500);
/// Submitted-but-unanswered ops per group before 429.
const MAX_QUEUE: usize = 4096;
/// Why an op is refused with 429.
const DISK_FULL: &str = "the storage leader is low on free disk space";
const QUEUE_FULL: &str = "the object's replication group has the maximum number of writes queued";
const LOG_FULL: &str =
    "the object's replication group's log is full (GC held by a move or a slow majority)";

pub enum CoreIn {
    Op(u32, MOp, Tx<Vec<Outcome>>),
    /// Point reads of object keys of group g (on its leader), as stored value bytes.
    Read(u32, Vec<Vec<u8>>, Tx<Vec<Option<Vec<u8>>>>),
    /// A peer's point read, answered by the core itself: the peer id, request id, group and
    /// keys. Its permit holds the forwarded-read budget until the reply is queued.
    PeerRead(NodeId, u64, u32, Vec<Vec<u8>>, OwnedSemaphorePermit),
    /// `[from, to)` of group g (keys already carry the group prefix), on its leader after a
    /// read-index round. Replies with the rows and this LSM's horizon after the scan;
    /// the caller must 410 a resume from `R < horizon`.
    /// `u64`: the topology epoch the caller routed by (else Stale).
    Scan(u32, u64, Vec<u8>, Vec<u8>, usize, Tx<(Rows, u64)>),
    /// Internal poll of committed usage since the previous cursor (also a read-index read).
    Usage(u32, u64, Tx<super::usage::Update>),
    Frame(NodeId, Frame),
    /// A peer's frame; its received bytes hold the connection's inbound budget until dequeued,
    /// so a fast peer cannot grow the inbox without bound.
    Peer(NodeId, Frame, bytes::Bytes),
    /// Internal, never wire: the router's one immutable state, shared by every core queue.
    /// Each core clones it locally and normalizes it to `Frame::Coord(C::State(_))` before the
    /// existing ingress path (so the Host still owns its projected `ClusterState`).
    State(NodeId, Arc<ClusterState>),
    #[cfg(test)]
    Horizon(u64, oneshot::Sender<()>),
    /// Transactions to resolve in the groups led here (`machine::stuck`), older than the time
    /// (ms) given.
    Stuck(u64, Tx<Vec<machine::Stuck>>),
    Shutdown(oneshot::Sender<()>),
}

/// A client read or scan held for its read-index round: `serve` takes only these.
pub(crate) enum Held {
    Usage(u32, u64, Tx<super::usage::Update>),
    Read(u32, Vec<Vec<u8>>, Tx<Vec<Option<Vec<u8>>>>),
    /// A peer read answered directly by the core (see `CoreIn::PeerRead`).
    PeerRead(NodeId, u64, u32, Vec<Vec<u8>>, OwnedSemaphorePermit),
    Scan(u32, u64, Vec<u8>, Vec<u8>, usize, Tx<(Rows, u64)>),
}

/// What a core hands to the tokio side.
pub type CoreOut = (usize, NodeId, Frame);

#[path = "fair.rs"]
mod fair;
pub(crate) use fair::StorageGates;

/// A core's inbox: (sender, the core's end).
pub fn inbox() -> (CoreTx, CoreRx) {
    inbox_on(Arc::default())
}

pub fn inbox_on(bell: Arc<Bell>) -> (CoreTx, CoreRx) {
    let (tx, rx) = std::sync::mpsc::channel();
    (CoreTx(Channel::Inbox(tx, bell.clone())), CoreRx(rx, bell))
}

/// Sends to a core and rings its `Bell`. The core never waits in the channel's own blocking
/// receive: while it does, every send takes the channel's waker mutex, and tokio threads handing
/// reads to cores contended on it (6.5% of context switches serving GETs on 9 nodes).
#[derive(Clone)]
pub struct CoreTx(Channel);

#[derive(Clone)]
enum Channel {
    Inbox(Sender<fair::Input>, Arc<Bell>),
    Direct(Sender<CoreIn>),
}

impl StorageGates {
    pub(super) fn attach(&mut self, cores: &[CoreTx], registry: &crate::authn::Registry) {
        // Cells normally share every bell, in a different order. Only a new
        // physical gate needs the current policies on attachment.
        let mut added = Self::default();
        for core in cores {
            if let Channel::Inbox(_, bell) = &core.0
                && !self.0.iter().any(|g| Arc::ptr_eq(g, &bell.gate))
            {
                added.0.push(bell.gate.clone());
            }
        }
        if !added.0.is_empty() {
            added.reset(&crate::authn::Registry::default(), registry);
            self.0.extend(added.0);
        }
    }
}

impl CoreTx {
    /// `Sender::send`, then the bell.
    #[allow(clippy::result_large_err)]
    pub fn send(&self, m: CoreIn) -> Result<(), SendError<CoreIn>> {
        self.send_with(m, None)
    }

    /// A reader can answer a known refusal immediately. Queuing these behind
    /// a stalled core would let one over-limit UID tie up all peer permits.
    #[allow(clippy::result_large_err)]
    pub(super) fn send_with(
        &self,
        m: CoreIn,
        refuse: Option<&dyn Fn(ApiError)>,
    ) -> Result<(), SendError<CoreIn>> {
        let (tx, bell) = match &self.0 {
            Channel::Direct(tx) => return tx.send(m),
            Channel::Inbox(tx, bell) => (tx, bell),
        };
        let Some(input) = bell.gate.admit(m) else { return Ok(()) };
        if let Some(reply) = refuse
            && let fair::Input::Refused(_, _, _permit, err) = input
        {
            reply(err);
            return Ok(());
        }
        tx.send(input).map_err(|e| SendError(e.0.message()))?;
        bell.ring();
        Ok(())
    }
}

/// A sender whose receiver does not park on a bell (tests read it directly).
impl From<Sender<CoreIn>> for CoreTx {
    fn from(tx: Sender<CoreIn>) -> Self {
        CoreTx(Channel::Direct(tx))
    }
}

/// Wakes a core parked on its empty inbox.
#[derive(Default)]
pub struct Bell {
    parked: AtomicBool,
    core: OnceLock<std::thread::Thread>,
    /// All cells on this physical core share the same ingress limits.
    gate: Arc<fair::Gate>,
}

impl Bell {
    fn ring(&self) {
        // Pairs with the fence in `recv`: the core sees the message, or this sees it
        // parked (or about to park).
        fence(Ordering::SeqCst);
        if self.parked.load(Ordering::Relaxed)
            && self.parked.swap(false, Ordering::Relaxed)
            && let Some(core) = self.core.get()
        {
            core.unpark();
        }
    }
}

/// The core's end of its inbox.
pub struct CoreRx(Receiver<fair::Input>, Arc<Bell>);

impl CoreRx {
    /// `Receiver::recv_timeout`, parked on the bell; it may time out early, and a disconnect
    /// while parked is seen at the end of `wait`.
    fn recv(&self, wait: Duration) -> Result<fair::Input, RecvTimeoutError> {
        let mut r = self.0.try_recv();
        if matches!(r, Err(TryRecvError::Empty)) && !wait.is_zero() {
            let bell = &self.1;
            bell.core.get_or_init(std::thread::current);
            bell.parked.store(true, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            r = self.0.try_recv();
            if matches!(r, Err(TryRecvError::Empty)) {
                std::thread::park_timeout(wait);
                r = self.0.try_recv();
            }
            bell.parked.store(false, Ordering::Relaxed);
        }
        r.map_err(|e| match e {
            TryRecvError::Empty => RecvTimeoutError::Timeout,
            TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
        })
    }
}

/// Keep each root's last good (available, reserve, total) on transient errors (initially open).
fn update_pressure(
    flag: &AtomicBool,
    last: &mut [Option<(u64, u64, u64)>],
    samples: impl IntoIterator<Item = Option<(u64, u64)>>,
) {
    use Ordering::Relaxed;
    for (prev, sample) in last.iter_mut().zip(samples) {
        let Some((total, available)) = sample else {
            crate::stats::DISK_SAMPLE_ERRORS.fetch_add(1, Relaxed);
            continue;
        };
        // Leave 10% for WAL, compaction and incoming snapshots. Aim for at least 1 GiB
        // (two snapshot drains), but never reserve more than a quarter of a small volume.
        let limit = (total / 10).max(1 << 30).min(total / 4);
        *prev = Some((available, limit, total));
    }
    // The least headroom determines both the node-wide decision and the reported bytes.
    let Some((available, limit, total)) =
        last.iter().flatten().copied().min_by_key(|&(a, r, _)| a as i128 - r as i128)
    else {
        return;
    };
    crate::stats::DISK_AVAILABLE_BYTES.store(available, Relaxed);
    crate::stats::DISK_CAPACITY_BYTES.store(total, Relaxed);
    crate::stats::DISK_RESERVE_BYTES.store(limit, Relaxed);
    flag.store(available <= limit, Relaxed);
}

/// One sampler per node, never a filesystem call on a core or per request. No disk in simulations.
pub(super) fn disk_pressure(dirs: &[std::path::PathBuf]) -> std::io::Result<Arc<AtomicBool>> {
    let pressure = Arc::new(AtomicBool::new(false));
    if dirs.is_empty() {
        return Ok(pressure);
    }
    let dirs = dirs.iter().map(std::fs::File::open).collect::<std::io::Result<Vec<_>>>()?;
    let mut last = vec![None; dirs.len()];
    let mut sample = move |flag: &AtomicBool| {
        let samples = dirs.iter().map(|dir| {
            let s = rustix::fs::fstatvfs(dir).ok()?;
            // Available to this process, excluding filesystem-reserved blocks.
            let available = s.f_bavail.saturating_mul(s.f_frsize);
            Some((s.f_blocks.saturating_mul(s.f_frsize), available))
        });
        update_pressure(flag, &mut last, samples);
    };
    sample(&pressure);
    let weak = Arc::downgrade(&pressure);
    std::thread::Builder::new().name("disk-space".into()).spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let Some(flag) = weak.upgrade() else { break };
            sample(&flag);
        }
    })?;
    Ok(pressure)
}

/// Only new writes. A delete may also need remote index removals; a failed Prepare
/// or commit must still be able to abort, release locks and forget the decision.
fn needs_space(op: &MOp) -> bool {
    use machine::{Item, Step, Submit};
    let write = |s: &Submit| match &s.op {
        obj::Op::Delete { .. } => false,
        // Controllers remove their finalizers after the cascade.
        obj::Op::Update { key, .. }
            if key.cleanup().is_some_and(|(_, user)| s.ctx.ident.user == user) =>
        {
            false
        }
        _ => true,
    };
    match op {
        MOp::Op(s) => write(s),
        MOp::Records(w, _) => w.grows(),
        MOp::Seal(_) => false,
        MOp::Txn { step, items } => match step {
            Step::One | Step::Prepare { .. } | Step::Decide { commit: true, .. } => {
                items.iter().any(|i| match i {
                    Item::Write(s) => write(s),
                    Item::Change((_, join, _)) => *join,
                    Item::Cond(..) => false,
                })
            }
            Step::Decide { commit: false, .. } | Step::Finish { .. } | Step::Forget { .. } => false,
        },
    }
}

pub struct Core {
    pub pressure: Arc<AtomicBool>,
    /// This core's index.
    pub idx: usize,
    pub cores: usize,
    pub id: NodeId,
    pub coords: Vec<NodeId>,
    pub retention: Duration,
    pub start: Instant,
    pub out: mpsc::UnboundedSender<CoreOut>,
    pub horizon: Arc<AtomicU64>,
    pub nonce: u64,
    /// The peer mesh (cluster mode): peer frames are queued from here, not by the router.
    pub net: Option<Arc<crate::net::Net>>,
}

/// Frames a core may encode and send over the peer mesh itself. Heartbeats are merged and
/// Position polls coalesced by the router, across cores, so both must go through `CoreOut`.
fn direct(f: &Frame) -> bool {
    !matches!(f, Frame::Coord(C::Heartbeat { .. } | C::Position { .. }))
}

/// The last encoded Accept, keyed by (group, ballot, from, entries, commit, gc): a broadcast
/// sends the same one to every member, and a leader's log never changes within its ballot.
type Sent = RefCell<Option<((u32, u64, usize, usize, usize, usize), bytes::Bytes)>>;

/// A group homed on another core contributes no replica here. Project the router's shared
/// state while cloning so only the home core allocates each membership list.
fn normalized(m: CoreIn, idx: usize, cores: usize) -> CoreIn {
    let local = |gr: &coord::Group| gr.home as usize % cores == idx;
    match m {
        CoreIn::State(from, st) => {
            let groups = st
                .groups
                .iter()
                .map(|gr| {
                    if local(gr) {
                        gr.clone()
                    } else {
                        coord::Group { members: vec![], prev: vec![], new: gr.new.clone(), ..*gr }
                    }
                })
                .collect();
            let st = ClusterState { groups, nodes: st.nodes.clone(), topo: st.topo.clone(), ..*st };
            CoreIn::Frame(from, Frame::Coord(C::State(st)))
        }
        CoreIn::Peer(from, Frame::Coord(C::State(mut st)), _)
        | CoreIn::Frame(from, Frame::Coord(C::State(mut st))) => {
            for gr in &mut st.groups {
                if !local(gr) {
                    gr.members.clear();
                    gr.prev.clear();
                }
            }
            CoreIn::Frame(from, Frame::Coord(C::State(st)))
        }
        CoreIn::Peer(from, f, _) => CoreIn::Frame(from, f),
        m => m,
    }
}

enum Turn {
    Wait(Duration),
    Sync(Instant),
    Stop(Option<oneshot::Sender<()>>),
}

impl Core {
    /// One physical core, WAL and wake-up bell. A driver yields only at its sync
    /// boundary. Reselect its cell before resuming; never run another drain on it first.
    pub fn run_cells(lsm: Lsm, inputs: Vec<(Core, CoreRx)>) {
        Self::drive(lsm, inputs, GROUP_TIME);
    }

    fn drive(lsm: Lsm, inputs: Vec<(Core, CoreRx)>, budget: Duration) {
        let bell = inputs[0].1.1.clone();
        let single = inputs.len() == 1;
        let lsm = Rc::new(RefCell::new(lsm));
        let mut drivers: Vec<_> = inputs
            .into_iter()
            .enumerate()
            .map(|(cell, (core, rx))| {
                lsm.borrow_mut().select(cell as u32);
                Some(core.driver(lsm.clone(), rx, single))
            })
            .collect();
        bell.core.get_or_init(std::thread::current);
        let mut running = drivers.len();
        let cells = running;
        let mut pending = Vec::new();
        let mut ack = None;
        while running > 0 {
            if !single {
                bell.parked.store(true, Ordering::Relaxed);
                fence(Ordering::SeqCst);
            }
            let mut wait = TICK;
            let mut step = |cell: usize, maintain| {
                let driver = &mut drivers[cell];
                let run = driver.as_mut()?;
                lsm.borrow_mut().select(cell as u32);
                match run(maintain) {
                    Turn::Wait(due) => wait = wait.min(due),
                    Turn::Sync(at) => return Some(at),
                    Turn::Stop(stop) => {
                        *driver = None;
                        running -= 1;
                        if running == 0 {
                            ack = stop;
                        } else if let Some(tx) = stop {
                            let _ = tx.send(());
                        }
                    }
                }
                None
            };
            for cell in 0..cells {
                if let Some(at) = step(cell, pending.is_empty()) {
                    pending.push((cell, at));
                }
                let Some(&(_, first)) = pending.first() else { continue };
                if cell + 1 < cells
                    && first.elapsed() < budget
                    && lsm.borrow().pending_bytes() < GROUP_BYTES
                    && !lsm.borrow().busy()
                {
                    continue;
                }
                or_die(lsm.borrow_mut().sync(), "WAL sync failed");
                // Only the last cell runs shared maintenance, after everyone's votes are out.
                let last = pending.len() - 1;
                for (i, (cell, _)) in pending.drain(..).enumerate() {
                    let again = step(cell, i == last);
                    assert!(again.is_none(), "drained a prepared cell twice");
                }
            }
            if !single && running > 0 && !wait.is_zero() && bell.parked.load(Ordering::Relaxed) {
                std::thread::park_timeout(wait);
            }
            bell.parked.store(false, Ordering::Relaxed);
        }
        drop(lsm);
        if let Some(tx) = ack {
            let _ = tx.send(());
        }
    }

    fn driver(self, lsm: Rc<RefCell<Lsm>>, rx: CoreRx, single: bool) -> impl FnMut(bool) -> Turn {
        let mut h = load_horizon(&lsm.borrow());
        lsm.borrow_mut().set_horizon(h);
        self.horizon.fetch_max(h, Ordering::Relaxed);
        // Emitted watermark per group: the horizon never passes one.
        let mut wms: HashMap<u32, u64> = HashMap::new();
        let (l2, topo) = (lsm.clone(), Topo::default());
        let t2 = topo.clone();
        let mk = move |g| ObjMachine::new(l2.clone(), g, t2.clone());
        let host = Host::new(self.id, self.coords.clone(), lsm.clone(), mk);
        let mut host = or_die(host, "cannot recover");
        host.hmeta = Some(obj::meta_mutation);
        host.nonce = self.nonce;
        host.probe_replicas = true;
        let mut waiting = HashMap::new();
        let mut ops = HashMap::new();
        let mut queued = HashMap::new();
        // One outstanding Next per group. Time from first dispatch through core receipt,
        // including transport, router and inbox delay. Retries reuse the request id.
        let mut next = HashMap::<u32, (u64, u64, Instant, u64)>::new();
        let mut turn = 0u64;
        let mut samples: VecDeque<(Instant, u64)> = VecDeque::new();
        let mut raised = Instant::now();
        let sent = Sent::default();
        let mut id = 0u64;
        let mut src = Src::default();
        src.subs.local = Some(self.id);
        let mut mv = Moves::default();
        // No second FIFO for compaction holds: they keep their original turns
        // and reservations and compete with new arrivals on recovery.
        let mut schedule = fair::Scheduler::default();
        let mut tick = Instant::now();
        let mut reap = tick;
        let mut pending = None;
        move |maintain| {
            let (woke, now, subs, stop, resume) = if let Some(turn) = pending.take() {
                turn
            } else {
                let busy = lsm.borrow().busy();
                let pressure = |host: &Host<ObjMachine>, g, op: &MOp| {
                    if self.pressure.load(Ordering::Relaxed)
                        && host.group(g).is_some_and(|x| x.leading())
                        && needs_space(op)
                    {
                        crate::stats::DISK_REFUSED.fetch_add(1, Ordering::Relaxed);
                        return Some(ApiError::too_many(DISK_FULL));
                    }
                    None
                };
                let wait = if single { lsm.borrow().due().unwrap_or(TICK) } else { Duration::ZERO };
                let first = match (!schedule.ready(busy)).then(|| rx.recv(wait)) {
                    Some(Err(RecvTimeoutError::Disconnected)) => return Turn::Stop(None),
                    Some(Err(RecvTimeoutError::Timeout)) if !single && tick > Instant::now() => {
                        let due = tick.saturating_duration_since(Instant::now());
                        if !lsm.borrow().due().is_some_and(|t| t.is_zero()) {
                            return Turn::Wait(due.min(lsm.borrow().due().unwrap_or(TICK)));
                        }
                        None
                    }
                    r => r.and_then(Result::ok),
                };
                tick = Instant::now() + TICK;
                // Host time unit = 200µs, so `group::PERIOD` (50) is 10 ms: watermarks of idle groups,
                // and so the merged stream, advance within ~10-20 ms.
                let woke = Instant::now();
                turn += 1;
                let now = (self.start.elapsed().as_micros() / 200) as u64;
                let (mut subs, mut stop) = (vec![], None);
                let mut snap_bytes = 0;
                let batch = first.into_iter().chain(std::iter::from_fn(|| rx.0.try_recv().ok()));
                let reject = |to, f| self.send(&sent, to, f);
                for (m, ticket) in schedule.turn(batch, busy, DRAIN, reject) {
                    // Each coordinator sends each state: skip the copy of one the host would ignore.
                    if let CoreIn::State(_, st) = &m
                        && host.stale(st)
                    {
                        continue;
                    }
                    let m = normalized(m, self.idx, self.cores);
                    if let CoreIn::Frame(_, Frame::Group(_, group::Msg::SnapChunk { kvs, .. })) = &m
                    {
                        snap_bytes += kvs.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
                    }
                    match m {
                        CoreIn::Op(g, op, tx) => {
                            if let Some(e) = pressure(&host, g, &op) {
                                let _ = tx.send(Err(e));
                                continue;
                            }
                            let n = queued.entry(g).or_insert(0usize);
                            // Keep room for resolution of already-prepared transactions.
                            let cleanup = ticket.as_ref().is_some_and(fair::Ticket::cleanup);
                            let limit = if cleanup { MAX_QUEUE } else { MAX_QUEUE - 64 };
                            if *n >= limit || host.full(g) {
                                let why = [LOG_FULL, QUEUE_FULL][(*n >= limit) as usize];
                                let _ = tx.send(Err(ApiError::too_many(why)));
                                continue;
                            }
                            *n += 1;
                            id += 1;
                            ops.insert(id, (g, tx, ticket));
                            or_die(host.submit(now, g, id, op), WRITE);
                        }
                        // Answered after the flush: replays only durable state.
                        CoreIn::Frame(from, f @ (Frame::Sub(_) | Frame::Unsub(_))) => {
                            subs.push((from, f))
                        }
                        CoreIn::Frame(from, f) => {
                            if let Frame::Coord(C::Grant { group, bal, req, n, .. }) = &f
                                && next.get(group).is_some_and(|x| (x.0, x.1) == (*bal, *req))
                                && let Some((_, _, sent, start)) = next.remove(group)
                            {
                                let elapsed = sent.elapsed();
                                crate::stats::NEXT_GRANT.record(elapsed);
                                if elapsed >= TICK {
                                    let ms = obj::now_ms();
                                    let last = LAST_SLOW_GRANT_MS.load(Ordering::Relaxed);
                                    if ms.saturating_sub(last) >= 1000
                                        && LAST_SLOW_GRANT_MS
                                            .compare_exchange(
                                                last,
                                                ms,
                                                Ordering::Relaxed,
                                                Ordering::Relaxed,
                                            )
                                            .is_ok()
                                    {
                                        eprintln!(
                                            "tenon: slow grant at_ms={ms} core={} group={group} from={from} n={n} elapsed_us={} turns={} queued={}",
                                            self.idx,
                                            elapsed.as_micros(),
                                            turn - start,
                                            queued.get(group).copied().unwrap_or_default()
                                        );
                                    }
                                }
                            }
                            let state = matches!(f, Frame::Coord(C::State(_)));
                            let r = host.handle(now, from, f);
                            // Only a state the host accepted (version check).
                            if let (true, Some(st)) = (state, &host.state) {
                                *topo.borrow_mut() =
                                    TopoV::new(st.topo.clone(), st.groups.iter().map(|g| g.home));
                            }
                            or_die(r, WRITE);
                        }
                        #[cfg(test)]
                        CoreIn::Horizon(v, done) => {
                            raise(&self.horizon, &mut lsm.borrow_mut(), &mut h, v);
                            let _ = done.send(());
                        }
                        CoreIn::Stuck(old, tx) => {
                            let (l, t) = (lsm.borrow(), topo.borrow());
                            let led = |g: &u32| host.group(*g).is_some_and(|x| x.is_leader());
                            let gs = (0..t.1.len() as u32).filter(led);
                            let _ = tx.send(Ok(machine::stuck(&l, &t, gs, old)));
                        }
                        CoreIn::State(..) => {
                            unreachable!("CoreIn::State normalized before dispatch")
                        }
                        CoreIn::Peer(..) => unreachable!("CoreIn::Peer normalized before dispatch"),
                        CoreIn::Shutdown(tx) => stop = Some(tx),
                        CoreIn::Read(g, keys, tx) => {
                            id += 1;
                            waiting.insert(id, (Held::Read(g, keys, tx), h, ticket));
                            or_die(host.read(now, g, id), WRITE);
                        }
                        CoreIn::Usage(g, since, tx) => {
                            id += 1;
                            waiting.insert(id, (Held::Usage(g, since, tx), h, ticket));
                            or_die(host.read(now, g, id), WRITE);
                        }
                        CoreIn::PeerRead(from, req, g, keys, permit) => {
                            id += 1;
                            waiting.insert(
                                id,
                                (Held::PeerRead(from, req, g, keys, permit), h, ticket),
                            );
                            or_die(host.read(now, g, id), WRITE);
                        }
                        CoreIn::Scan(g, e, from, to, limit, tx) => {
                            id += 1;
                            waiting.insert(id, (Held::Scan(g, e, from, to, limit, tx), h, ticket));
                            or_die(host.read(now, g, id), WRITE);
                        }
                    }
                    if snap_bytes >= SNAP_DRAIN_BYTES {
                        break;
                    }
                }
                if busy && woke >= reap {
                    // Step-down only answers submitted writes. Return held ones
                    // for safe retry during the forwarder's reply grace period.
                    schedule.reap(|g, op| match host.group(g) {
                        Some(x) if x.leading() => pressure(&host, g, op),
                        _ => Some(not_leader()),
                    });
                    reap = woke + Duration::from_millis(100);
                }
                or_die(host.tick(now), WRITE);
                (woke, now, subs, stop, None)
            };
            // The leader's Accept/Commit and replies to ops committed by a durable majority go
            // before our sync; everything else only after it.
            let mut reads = vec![];
            let mut dispatch = |a| match a {
                Action::Send { to, msg } => {
                    if let Frame::Coord(C::Next { group, bal, req, .. }) = &msg
                        && next.get(group).is_none_or(|x| (x.0, x.1) != (*bal, *req))
                    {
                        next.insert(*group, (*bal, *req, Instant::now(), turn));
                    }
                    self.send(&sent, to, msg)
                }
                Action::Done { id, result: Event::Reply(r) } => {
                    let Some((g, tx, _ticket)) = ops.remove(&id) else {
                        // Seal proposals share the id counter but have no client entry.
                        mv.sealing.retain(|_, i| *i != id);
                        return;
                    };
                    *queued.get_mut(&g).unwrap() -= 1;
                    let _ = tx.send(match r {
                        Ok(r) => r,
                        Err(Error::NotLeader) => Err(not_leader()),
                        Err(Error::Unknown) => Err(ApiError::new(504, "Timeout", UNKNOWN)),
                    });
                }
                Action::Done { result: Event::Committed { group, from, ents, wm }, .. } => {
                    if let Some(e) = ents.last() {
                        sample(&mut samples, Instant::now(), e.rev);
                    }
                    wms.insert(group, wm);
                    let (l, t) = (&lsm.borrow(), &*topo.borrow());
                    src.committed(now, group, (from, &ents), wm, (l, t), |to, f| {
                        self.send(&sent, to, f)
                    });
                }
                Action::Done { result: Event::ReadReady { ids, ok, .. }, .. } => {
                    reads.extend(ids.iter().filter_map(|i| {
                        let (read, h, _ticket) = waiting.remove(i)?;
                        Some((ok, (read, h)))
                    }));
                }
                Action::Persist(()) => {}
            };
            let (t, acts) = if let Some((t, cut)) = resume {
                (t, or_die(host.finish_sync(cut), "WAL sync failed"))
            } else {
                host.early().into_iter().for_each(&mut dispatch);
                let t = Instant::now();
                if single {
                    (t, or_die(host.sync(), "WAL sync failed"))
                } else {
                    match or_die(host.prepare_sync(), "WAL sync failed") {
                        Flush::Ready(acts) => (t, acts),
                        Flush::Pending(cut) => {
                            pending = Some((woke, now, subs, stop, Some((t, cut))));
                            return Turn::Sync(t);
                        }
                    }
                }
            };
            crate::stats::CORE_FLUSH.since(t);
            // At 20k writes/sec a 200ms stall can exhaust the entire peer write budget.
            if t.elapsed() > Duration::from_millis(150) {
                eprintln!("tenon: core {} sync took {:?}", self.idx, t.elapsed());
            }
            acts.into_iter().for_each(&mut dispatch);
            let t = &*topo.borrow();
            for (from, f) in subs {
                src.frame(&host, t, now, from, f, |to, f| self.send(&sent, to, f));
            }
            src.tick(&host, t, now, |to, f| self.send(&sent, to, f));
            let mut emit = |to, f| self.send(&sent, to, f);
            serve_reads(&lsm.borrow(), &mut h, t, &host, reads, &mut emit);
            let r = mv.step(&mut host, &topo.borrow().0, now, &mut id);
            or_die(r, WRITE);
            // A snapshot install raises the horizon durably; adopt it.
            h = h.max(lsm.borrow().horizon());
            self.horizon.fetch_max(h, Ordering::Relaxed);
            // A replica removed here (its rows dropped) no longer holds the horizon back.
            wms.retain(|g, _| host.group(*g).is_some());
            let wm = wms.values().copied().min().unwrap_or(0);
            // Each raise is a WAL write and fsync (and empties the LSM's hot-row cache): pace them.
            if raised.elapsed() >= (self.retention / 8).min(Duration::from_secs(1))
                && let Some(t) =
                    advance(&mut samples, Instant::now().checked_sub(self.retention), h)
            {
                raise(&self.horizon, &mut lsm.borrow_mut(), &mut h, t.min(wm));
                raised = Instant::now();
            }
            // Flush and compaction last: nothing above waits for them.
            if maintain {
                or_die(host.maintain(), "LSM compaction failed");
            } else {
                host.observe_installs();
            }
            crate::stats::CORE_LOOP.since(woke);
            if stop.is_some() {
                return Turn::Stop(stop);
            }
            Turn::Wait(Duration::ZERO)
        }
    }

    /// Encoded and queued on this thread unless the router must see it (heartbeats are merged
    /// and Position polls coalesced across cores, frames to this node are local) or the peer
    /// refused it (the router retries, and drops a refused subscription).
    fn send(&self, sent: &Sent, to: NodeId, f: Frame) {
        let b = match &f {
            _ if to == self.id || !direct(&f) => None,
            Frame::Coord(m) => Some(crate::repl::encode(m)),
            &Frame::Group(g, group::Msg::Accept { bal, from, ref ents, commit, gc }) => {
                let key = (g, bal, from, ents.len(), commit, gc);
                let mut sent = sent.borrow_mut();
                match &*sent {
                    Some((k, b)) if *k == key => Some(b.clone()),
                    _ => Some(sent.insert((key, crate::repl::encode(&f))).1.clone()),
                }
            }
            f => Some(crate::repl::encode(f)),
        };
        if let (Some(b), Some(n)) = (b, &self.net) {
            // A direct peer read needs the same reply headroom as a routed one.
            let sent = match f {
                Frame::Rows { .. } => n.reply(to, b),
                _ => n.send(to, b),
            };
            if sent {
                return;
            }
        }
        let _ = self.out.send((self.idx, to, f));
    }
}

/// The durable horizon, loaded at restart.
pub(crate) fn load_horizon(lsm: &Lsm) -> u64 {
    let meta = or_die(lsm.get(&obj::meta_key()), "cannot read horizon");
    let meta = meta.filter(|_| !bug(103));
    meta.and_then(|b| crate::repl::decode(&b)).unwrap_or(0)
}

/// Monotone: the metadata key is durable before compaction (and
/// reads) may use the new horizon.
pub(crate) fn raise(a: &AtomicU64, l: &mut Lsm, h: &mut u64, t: u64) {
    // A snapshot install may have raised the LSM horizon past `h` (never lower it).
    *h = (*h).max(l.horizon());
    if t <= *h {
        return;
    }
    if bug(101) {
        l.set_horizon(t);
        a.fetch_max(t, Ordering::Relaxed);
    }
    let w = l.write(vec![obj::meta_mutation(t)]).and_then(|_| l.sync());
    or_die(w, "cannot write metadata");
    *h = t;
    l.set_horizon(t);
    a.fetch_max(t, Ordering::Relaxed);
}

/// Watch-stream sources of this core's replicas (`node::stream::Subs`).
/// Destinations are merger node ids (the router delivers its own id locally).
#[derive(Default)]
pub(crate) struct Src {
    subs: Subs<NodeId>,
    /// Last emitted wm per group.
    wm: HashMap<u32, u64>,
    /// Highest emitted Seal epoch per group, including those held back from the LSM.
    seal: HashMap<u32, u64>,
    /// End (slot) of the last emitted batch per group.
    end: HashMap<u32, usize>,
    /// `past` per group, for the newest epoch and `end` it was read at: the seal row changes
    /// only by applying an emitted batch or an install (both move `end`), and every tick would
    /// otherwise read it, probing every LSM run.
    past: Past,
}

type Past = RefCell<HashMap<u32, ((u64, Option<usize>), bool)>>;

use super::Ev;

impl Src {
    pub(crate) fn frame(
        &mut self,
        host: &Host<ObjMachine>,
        t: &TopoV,
        now: u64,
        from: NodeId,
        f: Frame,
        mut send: impl FnMut(NodeId, Frame),
    ) {
        let s = match f {
            Frame::Unsub(u) => return self.subs.unsub(&from, u.sid),
            Frame::Sub(s) => s,
            _ => return,
        };
        // Not a replica here (stale routing): stay silent, the merger re-subscribes elsewhere.
        let Some(gr) = host.group(s.g) else { return };
        self.sync(host, s.g, &mut send);
        let wm = wm_of(&self.wm, host, s.g);
        // Held: not past the merger's position (a new merger's S covers its start).
        let wm = match held(&host.lsm.borrow(), t, s.g, s.n, emitted(&self.seal, s.g)) {
            true => wm.min(s.from.unwrap_or(u64::MAX)),
            false => wm,
        };
        // None (-> Gone) once the log is truncated above `from`.
        // `since` may start with an entry at or below `from` whose later effects are above it.
        let replay = |from: u64, scopes: &Scopes| {
            let mut out = vec![];
            for d in gr.since(from)?.into_iter().filter_map(|e| e.data) {
                for (rev, head, typ) in super::events(&d) {
                    if rev > from && scopes.matches(typ, head) {
                        out.push((rev, d.slice_ref(head)));
                    }
                }
            }
            Some(out)
        };
        let r = self.subs.sub(now, from, s, wm, replay);
        match r {
            Ok(e) => split(e).into_iter().for_each(|e| send(from, Frame::Events(e))),
            Err(x) => send(from, Frame::Gone(x)),
        }
    }

    /// Not `wm_of`: the host may already have emitted later batches still queued behind this one,
    /// so its log would claim revs whose events these subscriptions have not been sent yet.
    pub(crate) fn committed(
        &mut self,
        now: u64,
        g: u32,
        (from, ents): (usize, &[Entry]),
        wm: u64,
        (l, t): (&Lsm, &TopoV),
        mut send: impl FnMut(NodeId, Frame),
    ) {
        // A batch not starting where the last one ended (step-down, snapshot install): what the
        // subs were sent is no longer a prefix of this stream, so they restart.
        let end = self.end.insert(g, from + ents.len());
        if end.is_some_and(|e| e != from) && !bug(94) {
            self.reset(g, &mut send);
        }
        if let Some(epoch) = ents.iter().filter_map(|x| Some(seal_of(x.data.as_deref()?)?.0)).max()
        {
            let highest = self.seal.entry(g).or_default();
            *highest = (*highest).max(epoch);
        }
        let w = self.wm.entry(g).or_insert(0);
        *w = (*w).max(wm).max(ents.last().map_or(0, |e| e.rev));
        let wm = *w;
        if !self.subs.has(g) {
            return;
        }
        // Subscribers get no mutations: per effect, its rev and the key and records.
        let evs: Vec<_> = (ents.iter())
            .filter_map(|e| e.data.as_ref())
            .flat_map(|d| super::events(d).map(move |(r, h, typ)| (typ, r, d.slice_ref(h))))
            .collect();
        // Held: wm 0, the merger keeps its own.
        let (p, e) = (&self.past, self.end.get(&g).copied());
        let held = |n| n < t.1.len() as u32 || cached(p, e, l, t, g, emitted(&self.seal, g));
        let wm = |n| if held(n) { 0 } else { wm };
        for (to, e) in self.subs.on_committed(now, g, &evs, wm) {
            send(to, Frame::Events(e));
        }
    }

    fn reset(&mut self, g: u32, send: &mut impl FnMut(NodeId, Frame)) {
        self.wm.remove(&g);
        for (to, x) in self.subs.reset(g) {
            send(to, Frame::Gone(x));
        }
    }

    /// Called after the batches of a step: the host's emitted slot moved without one (snapshot
    /// install), so `wm_of` would claim revs never sent: a gap as in `committed`.
    fn sync(&mut self, host: &Host<ObjMachine>, g: u32, send: &mut impl FnMut(NodeId, Frame)) {
        let Some(e) = host.group(g).map(|x| x.emitted()) else {
            return;
        };
        if self.end.insert(g, e).is_some_and(|x| x != e) && !bug(95) {
            self.reset(g, send);
        }
    }

    pub(crate) fn tick(
        &mut self,
        host: &Host<ObjMachine>,
        t: &TopoV,
        now: u64,
        mut send: impl FnMut(NodeId, Frame),
    ) {
        for g in self.end.keys().copied().collect::<Vec<_>>() {
            if host.group(g).is_none() {
                // Replica removed: its subs re-subscribe elsewhere.
                self.reset(g, &mut send);
                self.end.remove(&g);
                self.seal.remove(&g);
                self.past.borrow_mut().remove(&g);
            }
            self.sync(host, g, &mut send);
        }
        let l = host.lsm.borrow();
        let wm = |g, n| {
            let e = self.end.get(&g).copied();
            match n < t.1.len() as u32 || cached(&self.past, e, &l, t, g, emitted(&self.seal, g)) {
                true => 0,
                false => wm_of(&self.wm, host, g),
            }
        };
        // Keepalives every 100 ms, within the merger's silence wait (5 * stream::PERIOD ms).
        for (to, e) in self.subs.tick::<Ev>(now, 10 * super::stream::PERIOD, wm) {
            send(to, Frame::Events(e));
        }
    }
}

/// Replay frame budget, well under the codec limit: a larger frame is refused and the sub
/// retried forever.
const FRAME_BYTES: usize = 8 << 20;

/// Splits a replay into consecutive frames of at most ~`FRAME_BYTES`. Only the last carries
/// the wm (0: the merger keeps its own) and only the first the start.
fn split(mut e: super::stream::Events<Ev>) -> Vec<super::stream::Events<Ev>> {
    let mut out = vec![];
    let (mut n, mut i) = (0, 0);
    while i < e.events.len() {
        n += e.events[i].1.len() + 32;
        if n > FRAME_BYTES && i > 0 {
            let rest = e.events.split_off(i);
            let prev = e.events[i - 1].0;
            let next =
                super::stream::Events { typ: e.typ.clone(), start: None, prev, events: rest, ..e };
            out.push(super::stream::Events { wm: 0, ..e });
            (e, n, i) = (next, 0, 0);
        } else {
            i += 1;
        }
    }
    out.push(e);
    out
}

/// Highest Seal epoch emitted here, even if the apply gate still holds it.
fn emitted(seal: &HashMap<u32, u64>, g: u32) -> u64 {
    seal.get(&g).copied().filter(|_| !bug(87)).unwrap_or(0)
}

/// Whether g's stream holds its wm for a merger of `n` groups: the merger lacks a group this
/// core knows of (`t.1` lists every group; none is ever removed), or g sealed an epoch past `t`
/// (a group it created may be unknown here). Such a group's commits follow its parent's Seal
/// (RP-8), but this core may not know that Seal: g may have split more than once (seed 84144),
/// its epoch may be retired from `t` (split, merge back: seed 253860), and a restart or snapshot
/// install leaves only the last one (the `e g` row; seed 20291268). So the merger gets no wm
/// past what it was sent until it regroups. Only the maximum epoch matters: any Seal
/// ahead of the topology holds the watermark, regardless of its revision.
fn held(l: &Lsm, t: &TopoV, g: u32, n: u32, emitted: u64) -> bool {
    n < t.1.len() as u32 || past(l, t, g, emitted)
}

/// `past`, cached in `c` for the newest epoch and g's `end` (`Src.past`).
fn cached(c: &Past, end: Option<usize>, l: &Lsm, t: &TopoV, g: u32, s: u64) -> bool {
    let at = (t.0.last().map_or(0, |x| x.e), end);
    let mut m = c.borrow_mut();
    match m.get(&g) {
        Some(&(a, p)) if a == at => p,
        _ => {
            let p = past(l, t, g, s);
            m.insert(g, (at, p));
            p
        }
    }
}

/// The Seal half of `held` (independent of the merger).
fn past(l: &Lsm, t: &TopoV, g: u32, emitted: u64) -> bool {
    let last = t.0.last().map_or(0, |x| x.e);
    emitted > last || sealed(l, g).0 > last
}

/// Emitted wm of g: also covers the last emitted rev (later commits have higher revs).
fn wm_of(wm: &HashMap<u32, u64>, host: &Host<ObjMachine>, g: u32) -> u64 {
    let last = host.group(g).and_then(|x| {
        let n = x.held().checked_sub(1)?;
        Some(x.acc.log.get(n).map_or(x.acc.log.rev, |e| e.rev))
    });
    wm.get(&g).copied().unwrap_or(0).max(last.unwrap_or(0))
}

/// Read-index reads and scans confirmed this step (with the horizon when each was queued),
/// after the sync. A snapshot install raises the horizon durably; adopt it before serving.
pub(crate) fn serve_reads(
    lsm: &Lsm,
    h: &mut u64,
    t: &TopoV,
    host: &Host<ObjMachine>,
    reads: Vec<(bool, (Held, u64))>,
    emit: &mut dyn FnMut(NodeId, Frame),
) {
    *h = (*h).max(lsm.horizon());
    for (ok, (r, h0)) in reads {
        if let Held::Usage(g, since, tx) = r {
            if tx.is_closed() {
                continue;
            }
            let leader = host.group(g).filter(|x| ok && x.is_leader() && x.pin == usize::MAX);
            let r = leader.ok_or_else(not_leader).and_then(|x| x.machine.usage(since));
            let _ = tx.send(r);
            continue;
        }
        let sealed = |g| host.group(g).map_or(0, |x| x.machine.sealed);
        serve(lsm, (h0, *h), t, sealed, ok, r, emit);
    }
}

/// `h`: the horizon after the scan (the core thread is the only writer of it); `h0`: when
/// the read was queued.
pub(crate) fn serve(
    lsm: &Lsm,
    (h0, h): (u64, u64),
    t: &TopoV,
    sealed: impl Fn(u32) -> u64,
    ok: bool,
    r: Held,
    emit: &mut dyn FnMut(NodeId, Frame),
) {
    let io = |e: std::io::Error| ApiError::internal(e.to_string());
    let h = if bug(102) { h0 } else { h };
    let get = |g: u32, keys: Vec<Vec<u8>>| {
        // A proportional cap survives fan-out: even if every key has a different
        // leader, a small-object batch can return at most 32 KiB per key on average.
        let mut left = if keys.first().is_some_and(|k| k.starts_with(&super::SMALL_READ)) {
            keys.len() * (32 << 10)
        } else {
            usize::MAX
        };
        keys.into_iter()
            .map(|mut k| {
                check(lsm, &t.0, g, sealed(g), &k)?;
                // Admission consumed the scope marker; reuse the key for the physical lookup.
                k[..4].copy_from_slice(&crate::repl::host::data_prefix(home(t, g)));
                machine::readable(lsm, &k)?;
                let row = lsm.get(&k).map_err(io)?;
                left = left.checked_sub(row.as_ref().map_or(0, Vec::len)).ok_or_else(|| {
                    ApiError::new(413, "RequestEntityTooLarge", "index read batch too large")
                })?;
                Ok(row)
            })
            .collect()
    };
    match r {
        Held::Usage(..) => unreachable!("handled by serve_reads"),
        Held::Read(.., tx) if !ok => drop(tx.send(Err(not_leader()))),
        Held::Scan(.., tx) if !ok => drop(tx.send(Err(not_leader()))),
        Held::Read(g, keys, tx) => {
            let _ = tx.send(get(g, keys));
        }
        Held::PeerRead(from, id, g, keys, _permit) => {
            let result = if ok { get(g, keys) } else { Err(not_leader()) };
            emit(from, Frame::Rows { id, result, horizon: 0 });
        }
        Held::Scan(_, e, .., tx) if t.0.last().map_or(0, |l| l.e) != e => {
            drop(tx.send(Err(stale())))
        }
        Held::Scan(g, _, from, to, limit, tx) => {
            drop(tx.send(scan(lsm, t, g, &from, &to, limit).map(|r| (r, h))))
        }
    }
}

// Repartition, data path: rows are keyed by the group's home, shared by split siblings, so a
// move copies nothing. Apply gates and epoch seals prevent sibling groups from writing a row twice.

/// The core's copy of the topology epochs and group homes (from the host's latest State).
#[derive(Default, Clone)]
pub struct TopoV(pub Vec<Epoch>, Vec<(u32, u32)>);
pub type Topo = Rc<RefCell<TopoV>>;

impl TopoV {
    /// A group starts at its own home. Splits append a group with the same home
    /// as its parent. Link each (home, next sibling) ring once per State, so a
    /// write or scan never has to walk unrelated groups to check a Seal.
    pub fn new(epochs: Vec<Epoch>, homes: impl IntoIterator<Item = u32>) -> Self {
        let homes = homes.into_iter();
        let mut groups: Vec<(u32, u32)> = Vec::with_capacity(homes.size_hint().0);
        for h in homes {
            let g = groups.len() as u32;
            let next = if g == h {
                g
            } else {
                let root = &mut groups[h as usize];
                assert_eq!(root.0, h);
                std::mem::replace(&mut root.1, g)
            };
            groups.push((h, next));
        }
        Self(epochs, groups)
    }

    fn next(&self, g: u32) -> u32 {
        self.1.get(g as usize).map_or(g, |x| x.1)
    }
}

pub fn home(t: &TopoV, g: u32) -> u32 {
    t.1.get(g as usize).map_or(g, |x| x.0)
}

const SEAL: &[u8] = b"SEAL\xff";

/// Data of group g's `Seal(e)`.
pub fn seal_data(g: u32, e: u64) -> Vec<u8> {
    [SEAL, &crate::repl::encode(&(e, g))].concat()
}

/// (epoch, group) of a `Seal` entry's data.
pub fn seal_of(d: &[u8]) -> Option<(u64, u32)> {
    let d = d.strip_prefix(SEAL)?;
    let (seal, _) = crate::repl::decode_prefix(d)
        .filter(|(_, n)| *n == d.len())
        .unwrap_or_else(|| fatal("corrupt object log Seal"));
    Some(seal)
}

pub fn seal_key(g: u32) -> Vec<u8> {
    crate::repl::host::key(b'e', g, &[])
}

/// (epoch, rev) of the last `Seal` applied to this LSM's replica of g.
pub fn sealed(l: &Lsm, g: u32) -> (u64, u64) {
    let v = l.get_hot(&seal_key(g)).ok().flatten();
    v.and_then(|v| crate::repl::decode(&v)).unwrap_or_default()
}

pub fn owner(r: &Ranges, k: &[u8]) -> u32 {
    let t = obj::route_tail(k.get(4..).unwrap_or_default());
    coord::owner(r, xxhash_rust::xxh3::xxh3_64(t))
}

/// Owner of an object row (data, an index value's or member's by its value, a lock or decision
/// by the key it names, or type or shard index by the data key it names) in `r`. A usage
/// contribution always belongs to the logical group in its key, regardless of `r`.
pub fn row_owner(r: &Ranges, k: &[u8], v: &[u8]) -> Option<u32> {
    match k.get(4) {
        Some(b'd' | b'g' | b'x' | b't' | b'Q' | b'D' | b'A' | b'B' | b'I' | b'P' | b'F' | b'R') => {
            Some(owner(r, k))
        }
        Some(b'r' | b's') => Some(owner(r, obj::index_value(v).2)),
        Some(&super::usage::TAG) => Some(u32::from_be_bytes(k.get(5..9)?.try_into().ok()?)),
        _ => None,
    }
}

/// Internal (code 1): routed by an older topology epoch; the caller re-routes.
pub fn stale() -> ApiError {
    ApiError::new(1, "Stale", "routed by an older topology epoch")
}

/// An op or read of object key k at group g (`sealed`: g's machine). Stale unless g owns k in
/// the newest epoch (RP-1); NotLeader until the local replica of k's old owner applied its
/// Seal (RP-2), after which the shared row is current.
pub fn check(l: &Lsm, t: &[Epoch], g: u32, sealed_e: u64, k: &[u8]) -> Result<(), ApiError> {
    let o = |e: &Epoch| owner(&e.ranges, k);
    match t {
        // bug(68) guard: g owns k in the newest epoch (one writer per key).
        [.., last] if sealed_e > last.e || (o(last) != g && !bug(68)) => Err(stale()),
        // Injected bug 24 (sim/obj_dst.rs): no wait for the local old owner's Seal (RP-2).
        [a, last] if o(a) != g && sealed(l, o(a)).0 < last.e && !bug(24) => Err(not_leader()),
        _ => Ok(()),
    }
}

/// RP-8: an op of g at `rev` follows the Seals applied here of the groups sharing g's home (a
/// split's parent and siblings). A watch merger that has not regrouped to g yet may get the
/// parent's wm up to its Seal (then `held`), so g must not commit below it: a rev granted
/// before the Seal's but evaluated once the Seal is applied (as RP-2 allows) gets NotLeader,
/// and the op retries with a new rev (watch seed 8181636).
pub fn after_seals(l: &Lsm, t: &TopoV, g: u32, rev: u64) -> Result<(), ApiError> {
    let mut o = t.next(g);
    while o != g {
        if sealed(l, o).1 >= rev {
            return Err(not_leader());
        }
        o = t.next(o);
    }
    Ok(())
}

/// `[from, to)` of g (prefix ignored): g's rows of its home in the newest epoch (siblings'
/// rows skipped); NotLeader during a move until the old owners' local Seals are applied.
fn scan(
    l: &Lsm,
    t: &TopoV,
    g: u32,
    from: &[u8],
    to: &[u8],
    limit: usize,
) -> Result<Rows, ApiError> {
    let io = |e: std::io::Error| ApiError::internal(e.to_string());
    let h = home(t, g);
    let (from, to) = (in_group(from, h), in_group(to, h));
    if let [a, last] = &t.0[..]
        && coord::changed(&a.ranges, &last.ranges)
            .iter()
            .any(|p| p.1 == g && sealed(l, p.0).0 < last.e)
    {
        return Err(not_leader());
    }
    let (shared, last) = (t.next(g) != g, t.0.last());
    let keep = |k: &[u8], v: &[u8]| {
        !shared || last.is_none_or(|l| row_owner(&l.ranges, k, v).is_none_or(|o| o == g))
    };
    // A skipped sibling must not make the reply look like a short final page to `more`.
    l.scan_page(&from, &to, limit, SCAN_BYTES, keep).map_err(io)
}

/// Bytes after which a scan page ends early (rows of large objects; frames are capped).
pub(crate) const SCAN_BYTES: usize = 16 << 20;

/// Whether rows may follow a `scan` page of `limit`: it ends early only when full or at
/// `SCAN_BYTES`, so a shorter page is the end of the range (no request for an empty page).
pub fn more(rows: &Rows, limit: usize) -> bool {
    !rows.is_empty()
        && (rows.len() >= limit
            || rows.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() >= SCAN_BYTES)
}

/// Per-core Seal proposals of the newest epoch's losing groups led here.
#[derive(Default)]
pub(crate) struct Moves {
    /// Topology epoch of `sealing`.
    e: u64,
    /// Losing group -> id of its pending `Seal` proposal.
    pub(crate) sealing: HashMap<u32, u64>,
    /// Losing group -> `Host::durable_ticket` taken once its Seal was applied: reported only
    /// once durable (logwal: applied rows are unlogged until flushed; a pruned move has no gate).
    durable: HashMap<u32, u64>,
}

impl Moves {
    /// Proposes Seals and sets the heartbeat report of locally applied ones (RP-5).
    pub(crate) fn step(
        &mut self,
        host: &mut Host<ObjMachine>,
        t: &[Epoch],
        now: u64,
        id: &mut u64,
    ) -> std::io::Result<()> {
        let (moved, e) = match t {
            [a, last] => (coord::changed(&a.ranges, &last.ranges), last.e),
            _ => (vec![], 0),
        };
        if self.e != e {
            *self = Moves::default();
            self.e = e;
        }
        let mut seals = vec![];
        for (o, _) in moved {
            let Some(gr) = host.group(o) else { continue };
            if !gr.is_leader() {
                // A proposal lost with the leadership is re-proposed by the next leader here.
                self.sealing.remove(&o);
            } else if gr.machine.sealed < e && !self.sealing.contains_key(&o) {
                *id += 1;
                self.sealing.insert(o, *id);
                host.submit(now, o, *id, MOp::Seal(e))?;
            }
            if sealed(&host.lsm.borrow(), o).0 >= e {
                let t = *self.durable.entry(o).or_insert_with(|| host.durable_ticket());
                if host.is_durable(t) || bug(105) {
                    seals.push((o, e));
                }
            }
        }
        seals.dedup();
        host.seals = seals;
        Ok(())
    }
}

const WRITE: &str = "LSM write failed";
pub(crate) const UNKNOWN: &str = "request may or may not have been applied";

/// Record that `rev` committed at `now`, keeping samples ~`SAMPLE` apart: while the one before
/// the newest is younger than that, the newest absorbs the commit (moving later, so the horizon
/// only lags more), which bounds the queue to ~`retention / SAMPLE` entries.
fn sample(samples: &mut VecDeque<(Instant, u64)>, now: Instant, rev: u64) {
    const SAMPLE: Duration = Duration::from_millis(100);
    let n = samples.len();
    if n >= 2 && now.saturating_duration_since(samples[n - 2].0) < SAMPLE {
        let last = &mut samples[n - 1];
        *last = (now, last.1.max(rev));
    } else {
        samples.push_back((now, rev));
    }
}

/// Highest revision committed at or before `cutoff` (`retention` ago; None: nothing is that
/// old), from samples ordered by commit time, if above `horizon`.
pub(crate) fn advance<T: Copy + PartialOrd>(
    samples: &mut VecDeque<(T, u64)>,
    cutoff: Option<T>,
    horizon: u64,
) -> Option<u64> {
    let mut new = None;
    while let Some(&(t, r)) = samples.front()
        && cutoff.is_some_and(|c| t <= c)
    {
        new = Some(r);
        samples.pop_front();
    }
    new.filter(|r| *r > horizon)
}

fn or_die<T>(r: std::io::Result<T>, what: &str) -> T {
    r.unwrap_or_else(|e| fatal(&format!("{what}: {e}")))
}

pub fn fatal(msg: &str) -> ! {
    eprintln!("tenon: fatal: {msg}");
    // Tests need to observe that the core dies without taking the harness down.
    if cfg!(test) {
        panic!("{msg}");
    }
    std::process::abort();
}

#[cfg(test)]
#[path = "../../tests/unit/node_core.rs"]
mod tests;

#[path = "."] // Resolve the nested test module relative to this file.
pub mod machine {
    //! `ObjMachine`: the replicated object store of one group. The leader evaluates ops against the
    //! committed LSM state plus its uncommitted entries (`overlay`, `rows`); entries carry their
    //! `Batch` of effects, so followers only apply.

    use crate::error::ApiError;
    use crate::node::core::{self, Topo};
    use crate::node::in_group;
    use crate::node::usage::{Charges, Dirty, Update};
    use crate::obj::{self, Chg, Ctx, Op, Outcome, Plan, Record};
    use crate::repl::coord::ClusterState;
    use crate::repl::group::{Entry, Machine};
    use crate::repl::host::{Apply, key};
    use crate::repl::{self, bug};
    use crate::store::{Lsm, Mutation};
    use serde::{Deserialize, Serialize};
    use serde_bytes::ByteBuf;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::rc::Rc;
    use std::sync::Arc;

    pub struct Submit {
        pub op: Op,
        pub ctx: Ctx,
        /// The write's index changes applied elsewhere (`Item::Change`), sorted: those of other
        /// groups' value rows, or all of them in a Prepare (`planned`).
        pub exp: Vec<Chg>,
    }

    /// A client op, a transaction's op in one group (`Step`), or `Seal(epoch)`: the losing group's
    /// fence of a repartition.
    #[derive(Clone)]
    pub enum MOp {
        Op(Arc<Submit>),
        Records(Arc<crate::node::records::Write>, crate::node::usage::Quota),
        Txn { step: Step, items: Vec<Item> },
        Seal(u64),
    }

    /// A transaction item: `Cond(key, rv)` holds if the key's record is at rev `rv` (0: absent or a
    /// tombstone), or for a value row key if the value's members last changed at or before `rv`
    /// (0: it has none); `Change` is an index change of a write (in another group, or Prepared).
    #[derive(Clone)]
    pub enum Item {
        Cond(Vec<u8>, u64),
        Write(Arc<Submit>),
        Change(Chg),
    }

    impl Item {
        /// The key it is routed and locked by.
        pub fn key(&self) -> Vec<u8> {
            match self {
                Item::Cond(k, _) => k.clone(),
                Item::Write(s) => s.op.key().data(),
                Item::Change(c) => obj::value_of_member(&c.0).to_vec(),
            }
        }
    }

    /// `items` with their writes' index changes `cs` (by data key) planned: a write in the primary's
    /// group (the first write's) applies those of its group's value rows and expects the others; any
    /// other write is Prepared and expects them all (its group locks them too). The expected ones
    /// become `Change` items, routed to their value rows.
    pub fn planned(
        items: &[Item],
        cs: &HashMap<Vec<u8>, Vec<Chg>>,
        route: impl Fn(&[u8]) -> u32,
    ) -> Vec<Item> {
        let ws = items.iter().filter(|i| matches!(i, Item::Write(_)));
        let pg = ws.map(|i| route(&i.key())).next();
        let (mut out, mut chg) = (Vec::with_capacity(items.len()), vec![]);
        for i in items {
            let Item::Write(s) = i else {
                out.extend(matches!(i, Item::Cond(..)).then(|| i.clone()));
                continue;
            };
            let k = i.key();
            let g = route(&k);
            let mine = |c: &&Chg| Some(g) == pg && route(obj::value_of_member(&c.0)) == g;
            let exp = cs.get(&k).into_iter().flatten().filter(|c| !mine(c));
            let mut exp: Vec<Chg> = exp.cloned().collect();
            exp.sort();
            chg.extend(exp.iter().cloned().map(Item::Change));
            if s.exp == exp {
                out.push(i.clone());
            } else {
                let (op, ctx) = (s.op.clone(), s.ctx.clone());
                out.push(Item::Write(Arc::new(Submit { op, ctx, exp })));
            }
        }
        out.extend(chg);
        out
    }

    /// A transaction's op in one group (`node::Store::txn` drives them). A lock is the row `x` of its
    /// object key (`lock_key`), a decision the row `t` of the primary key and tx (`record_key`): both
    /// are routed, and move, with their key.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub enum Step {
        /// A whole transaction, its items all in this group: its conditions hold and its writes
        /// apply, each at its own revision, or nothing does.
        One,
        /// Locks of transaction tx (decided in `primary`'s group) on its items here: shared for a
        /// condition (checked now), exclusive for a write (evaluated now, its result held). Another
        /// transaction's conflicting lock fails it at once (`locked`); a repeat is a no-op.
        Prepare { tx: u64, primary: ByteBuf },
        /// In `primary`'s group, the commit point: tx's decision if it has one; else `commit`
        /// evaluates the items as `One` and records the commit (its rev, `parts`: the locked keys of
        /// the other groups with writes) unless `parts` is empty, and an abort is recorded. A commit
        /// is replied as a last outcome at its rev (`decided`), an abort as none. A commit fails
        /// past `until` (ms; the resolver may have aborted tx, and its record be gone below the
        /// horizon).
        Decide { tx: u64, primary: ByteBuf, commit: bool, parts: Vec<ByteBuf>, until: u64 },
        /// Releases tx's locks on `keys`, applying the writes prepared below `at` (its commit's rev;
        /// 0: abort) at this op's revisions: a Prepare repeated after its Finish is above it.
        Finish { tx: u64, at: u64, keys: Vec<ByteBuf> },
        /// Deletes tx's commit record (its parts are finished).
        Forget { tx: u64, primary: ByteBuf },
    }

    /// A lock's holder: transaction, its primary key, its Prepare's rev and time (ms), and the
    /// prepared write (None: a read).
    pub(crate) type Hold = (u64, ByteBuf, u64, u64, Option<Plan>);

    /// A transaction to resolve (`stuck`): tx, its primary key, the keys to finish, and its commit's
    /// rev if known.
    pub type Stuck = (u64, Vec<u8>, Vec<Vec<u8>>, Option<u64>);

    type Eval = Result<(Batch, Vec<Outcome>, Vec<Record>), ApiError>;

    /// Lock row of object key k.
    pub fn lock_key(k: &[u8]) -> Vec<u8> {
        [&[0, 0, 0, 0, b'x'][..], &k[4..]].concat()
    }

    fn holders(mut v: &[u8]) -> Result<Vec<Hold>, ApiError> {
        let invalid = || ApiError::internal("invalid transaction lock");
        let hs: Vec<Hold> = ciborium::de::from_reader(&mut v).map_err(|_| invalid())?;
        // Releasing the last holder deletes the row. An empty array, even as
        // the prefix of a longer value, must not let a reader pass a lock.
        if hs.is_empty() || !v.is_empty() || hs.iter().any(|h| h.1.len() < 5) {
            return Err(invalid());
        }
        Ok(hs)
    }

    /// Decide may already be visible at the primary. Check an object's
    /// exclusive lock at the same read index, even for a missing object.
    pub(super) fn readable(l: &Lsm, key: &[u8]) -> Result<(), ApiError> {
        if key.get(4) != Some(&b'd') {
            return Ok(());
        }
        let lock = [&key[..4], b"x", &key[4..]].concat();
        if let Some(v) = l.get(&lock).map_err(|e| ApiError::internal(e.to_string()))?
            && holders(&v)?.iter().any(|h| h.4.is_some())
        {
            return Err(locked());
        }
        Ok(())
    }

    /// A shared index can have overlapping writes forever. Capture the last
    /// prepare at the first read index. Later prepares are concurrent with
    /// this read and must not extend its wait.
    pub(crate) fn index_pending(v: &[u8], through: &mut Option<u64>) -> Result<bool, ApiError> {
        let writers = holders(v)?;
        let revisions = writers.iter().filter(|h| h.4.is_some()).map(|h| h.2);
        let Some(first) = revisions.clone().min() else { return Ok(false) };
        Ok(first <= *through.get_or_insert_with(|| revisions.max().unwrap()))
    }

    /// A previously prepared create may still install an object at Finish.
    pub fn creating(v: &[u8]) -> bool {
        !holders(v).is_ok_and(|hs| !hs.iter().any(|h| matches!(h.4, Some(Plan::Put(_, None, ..)))))
    }

    /// Decision row of tx with primary key p: `[C|A][rev u64 BE] ++ CBOR (time ms, parts)`.
    pub fn record_key(p: &[u8], tx: u64) -> Vec<u8> {
        [&[0, 0, 0, 0, b't'][..], &p[4..], &tx.to_be_bytes()].concat()
    }

    fn record(kind: u8, rev: u64, parts: &[ByteBuf]) -> Vec<u8> {
        let mut v = [&[kind][..], &rev.to_be_bytes()].concat();
        ciborium::ser::into_writer(&(obj::now_ms(), parts), &mut v).expect("CBOR");
        v
    }

    /// (commit, rev, time, parts) of a decision row.
    fn decision(v: &[u8]) -> Result<(bool, u64, u64, Vec<ByteBuf>), ApiError> {
        // An unreadable decision is never permission to abort a committed transaction.
        let invalid = || ApiError::internal("invalid transaction decision");
        let Some((&kind @ (b'C' | b'A'), data)) = v.split_first() else { return Err(invalid()) };
        let (rev, mut rest) = data.split_first_chunk::<8>().ok_or_else(invalid)?;
        let (at, parts): (u64, Vec<ByteBuf>) =
            ciborium::de::from_reader(&mut rest).map_err(|_| invalid())?;
        if !rest.is_empty()
            || *rev == [0; 8]
            || (kind == b'A') != parts.is_empty()
            || parts.iter().any(|key| key.len() < 5)
        {
            return Err(invalid());
        }
        Ok((kind == b'C', u64::from_be_bytes(*rev), at, parts))
    }

    /// The mutation of k's lock row to holders `hs` (a delete if none).
    fn lock_row(k: &[u8], hs: &[Hold]) -> (u8, ByteBuf, ByteBuf) {
        let mut v = vec![];
        if !hs.is_empty() {
            ciborium::ser::into_writer(hs, &mut v).expect("CBOR");
        }
        (hs.is_empty() as u8, lock_key(k).into(), v.into())
    }

    /// An entry's batch of rows alone, no effect.
    fn rows(e: u64, muts: Vec<(u8, ByteBuf, ByteBuf)>) -> (Batch, Vec<Outcome>, Vec<Record>) {
        let fx = vec![];
        (Batch { e, fx, muts }, vec![], vec![])
    }

    /// A commit's reply after its writes' outcomes: no write, at the commit's rev.
    fn decided(rev: u64) -> Outcome {
        let (pairs, data) = (vec![], obj::Data::Tombstone);
        let record = Record {
            access: Default::default(),
            rev,
            create_rev: rev,
            pairs,
            data,
            chain: 0,
            since: 0,
        };
        Outcome { record, object: None, mutations: vec![] }
    }

    pub const LOCKED: &str = "the object is locked by a transaction in progress";

    /// Internal (code 2): another transaction holds a conflicting lock (`Store` retries, then 429).
    pub fn locked() -> ApiError {
        ApiError::new(2, "Locked", LOCKED)
    }

    /// Internal (code 2, retried as `locked`): a commit after its abort, or too late (the resolver
    /// aborts such transactions); nothing of it applies.
    fn aborted() -> ApiError {
        let why = "the transaction was aborted: it took too long";
        ApiError::new(2, "Aborted", why)
    }

    /// Internal (code 3): writes change index values otherwise than they expect (`Submit::exp`):
    /// each write's key and changes (`needed`), which `Store` plans as a transaction.
    pub fn needs(ws: Vec<(ByteBuf, Vec<Chg>)>) -> ApiError {
        let d = serde_json::to_string(&ws).unwrap_or_default();
        let e = ApiError::new(3, "NeedsTxn", "the write changes index values of other groups");
        ApiError { details: Some(d), ..e }
    }

    /// The writes and their changes of a `needs` error.
    pub fn needed(e: &ApiError) -> Vec<(ByteBuf, Vec<Chg>)> {
        let d = e.details.as_deref().filter(|_| e.code == 3);
        d.and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default()
    }

    /// A join of a set it may not join: a unique index's needs it empty, another's without a
    /// unique member.
    fn taken(c: &Chg) -> ApiError {
        let s = String::from_utf8_lossy(c.0.get(5..).unwrap_or_default());
        let ix = s.split('/').nth(1).unwrap_or_default();
        let m = s.rsplit('\x01').next().unwrap_or_default();
        let (plural, name) = (m.split('/').next(), m.split('/').nth(2));
        let (p, n) = (plural.unwrap_or_default(), name.unwrap_or_default());
        ApiError::conflict(format!(
            "{p} \"{n}\": another object has its value of unique index {ix}"
        ))
    }

    /// A lock holder's mode: 0 read, 1 change (of a non-unique index: they commute), 2 write.
    fn mode(w: &Option<Plan>) -> u8 {
        match w {
            None => 0,
            Some(Plan::Index(cs, false)) if cs.iter().all(|c| !c.2) => 1,
            _ => 2,
        }
    }

    /// Value rows a batch changes: (members, unique member) by value row key.
    type Vals = BTreeMap<Vec<u8>, (u64, bool)>;

    /// An entry's data: the effects of its revisions, and rows that are not objects'.
    #[derive(Serialize, Deserialize)]
    pub struct Batch {
        /// Topology epoch it was evaluated in.
        pub e: u64,
        pub fx: Vec<Fx>,
        /// Lock, decision, index and usage rows: (0 put | 1 delete, key, value)
        pub muts: Vec<(u8, ByteBuf, ByteBuf)>,
    }

    /// One committed change. Keys are object keys with a zero group prefix (`obj::data_key`).
    #[derive(Serialize, Deserialize)]
    pub struct Fx {
        pub rev: u64,
        #[serde(with = "serde_bytes")]
        pub key: Vec<u8>,
        pub old: Option<ByteBuf>,
        #[serde(with = "serde_bytes")]
        pub new: Vec<u8>,
        /// (0 put | 1 delete | 2 merge | 3 put `new`, key, value)
        pub muts: Vec<(u8, ByteBuf, ByteBuf)>,
    }

    // A single entry travels inside Entry, Accept/Stage, recovery and watch frames. Leave
    // headroom for framing and bincode's decoder claims. This is an admission limit only:
    // replicas must still read older entries up to the codec limit.
    const MAX_EFFECT_BYTES: usize = repl::CODEC_LIMIT * 3 / 4;

    fn too_large() -> ApiError {
        ApiError::new(413, "RequestEntityTooLarge", "replicated write effects too large")
    }

    fn size(v: &impl Serialize) -> Result<usize, ApiError> {
        repl::encoded_size(v).map_err(|_| ApiError::internal("cannot size write effects"))
    }

    /// Charge as we evaluate: a tiny request can delete many full-sized objects. At Prepare
    /// this budgets the future Finish independently of the locks we actually propose.
    struct Budget(usize);

    impl Budget {
        fn new(limit: usize) -> Self {
            Self(limit.saturating_sub(3 * 9)) // epoch and two vector lengths, widest varints
        }

        fn take(&mut self, n: usize) -> Result<(), ApiError> {
            self.0 = self.0.checked_sub(n).ok_or_else(too_large)?;
            Ok(())
        }

        fn row(key: usize, value: usize) -> usize {
            1 + 2 * 9 + key + value // tag and two length-prefixed byte strings
        }

        fn index(key: &[u8], cs: &[Chg]) -> usize {
            // One value row (even if empty now) and one member row per change.
            Self::row(key.len(), 17) + cs.iter().map(|c| Self::row(c.0.len(), 0)).sum::<usize>()
        }

        fn effect(&mut self, f: &Fx, prepared: bool) -> Result<(), ApiError> {
            let mut n = size(f)?;
            if prepared {
                // A different resourceVersion can change whether a diff wins. Finish can
                // always put `new` instead; the merge operand is optional (Batch::encode).
                for (_, _, v) in f.muts.iter().filter(|m| m.0 == 2) {
                    n -= size(v)? - 1; // empty byte string
                }
            }
            self.take(n)
        }
    }

    impl Batch {
        /// Check the *entire* serialized entry, including usage, locks and the primary's
        /// decision and participant list. Never publish a failed encoding as an empty slot.
        fn encode(mut self, limit: usize, finish: bool) -> Result<Vec<u8>, ApiError> {
            let mut n = size(&self)?;
            if n > limit && finish {
                // As with a folded merge in the LSM, the full record (including its
                // conservative chain count) represents exactly the same state.
                for f in &mut self.fx {
                    for (t, _, v) in f.muts.iter_mut().filter(|m| m.0 == 2) {
                        *t = 3;
                        *v = ByteBuf::new();
                    }
                }
                n = size(&self)?;
            }
            if n > limit {
                return Err(too_large());
            }
            repl::encode_sized(&self, n)
                .ok()
                .filter(|v| !v.is_empty() && v.len() == n)
                .ok_or_else(|| ApiError::internal("cannot encode write effects"))
        }
    }

    type SBytes = serde_bytes::Bytes;
    type Head<'a> = (u64, &'a SBytes, Option<&'a SBytes>, &'a SBytes);
    type Muts<'a> = Vec<(u8, &'a SBytes, &'a SBytes)>;

    struct FxView<'a> {
        head: &'a [u8],
        rev: u64,
        key: &'a SBytes,
        old: Option<&'a SBytes>,
        new: &'a SBytes,
        muts: Muts<'a>,
    }

    fn corrupt() -> ! {
        core::fatal("corrupt object log Batch")
    }

    fn take<'a, T: Deserialize<'a>>(data: &mut &'a [u8]) -> T {
        let (v, len) = repl::decode_prefix(data).unwrap_or_else(|| corrupt());
        *data = &data[len..];
        v
    }

    /// One checked, borrowed decoder for speculative apply, durable apply and watch replay.
    /// Decode through the last row before returning *any* effects: advancing the applied
    /// index or a watch watermark past a partial batch would silently lose a committed write.
    fn view(mut data: &[u8]) -> (u64, Vec<FxView<'_>>, Muts<'_>) {
        if data.len() > repl::CODEC_LIMIT {
            corrupt();
        }
        let (e, n): (u64, u64) = take(&mut data);
        let mut fx = Vec::new(); // never reserve an unchecked count from the log
        for _ in 0..n {
            let start = data;
            let (rev, key, old, new): Head = take(&mut data);
            let head = &start[..start.len() - data.len()];
            let muts: Muts = take(&mut data);
            let mut writes = 0;
            for &(t, k, v) in &muts {
                if k == key {
                    writes += 1;
                    match t {
                        0 if v == new => {} // older, explicit record put
                        2 if !v.is_empty() => {}
                        3 if v.is_empty() => {}
                        _ => corrupt(),
                    }
                } else if k.len() < 5 || t > 1 {
                    corrupt();
                }
            }
            if writes != 1
                || obj::data_key_parts(key).is_none()
                || !obj::valid_effect_record(new, Some(rev))
                || old.is_some_and(|v| !obj::valid_effect_record(v, None))
            {
                corrupt();
            }
            fx.push(FxView { head, rev, key, old, new, muts });
        }
        let muts: Muts = take(&mut data);
        if !data.is_empty() || muts.iter().any(|(t, k, _)| *t > 1 || k.len() < 5) {
            corrupt();
        }
        (e, fx, muts)
    }

    /// Borrow both the exact encoded `Fx` head and its scope from the checked
    /// view. Neither replay nor live delivery needs to decode the key again.
    pub(crate) fn events(data: &[u8]) -> impl ExactSizeIterator<Item = (u64, &[u8], &str)> {
        let fx = if core::seal_of(data).is_some() { vec![] } else { view(data).1 };
        fx.into_iter()
            .map(|f| (f.rev, f.head, crate::node::stream::scope(f.key).unwrap_or_default()))
    }

    /// The `old` an effect carries: in full only for a delete (its DELETED frame is the old object),
    /// else just what watch routing and selectors read (pairs, name, namespace, labels).
    pub(crate) fn slim(r: &Record, new: &Record) -> Record {
        let data = match (new.is_tombstone(), r.object()) {
            (false, Some(o)) => obj::Data::Full(obj::Obj::watch_metadata(o)),
            _ => r.data.clone(),
        };
        Record { data, pairs: r.pairs.clone(), since: 0, ..*r }
    }

    pub struct ObjMachine {
        pub(crate) lsm: Rc<RefCell<Lsm>>,
        g: u32,
        overlay: HashMap<Vec<u8>, Record>,
        /// Non-object rows written by entries not in the LSM yet: (rev, value; None: deleted).
        rows: HashMap<Vec<u8>, (u64, Option<Vec<u8>>)>,
        dirty: RefCell<Dirty>,
        cut: [u64; 2],
        /// Last committed rev already in the LSM: replays up to it are skipped.
        done: u64,
        /// Records produced by the last `eval` (one per effect), so the leader's `apply` need not
        /// decode them again.
        last: RefCell<Option<(u64, Vec<Record>)>>,
        limit: usize,
        topo: Topo,
        /// Highest epoch sealed in this group's log as seen by this machine (RP-1: a leader never
        /// routes by an epoch older than one it sealed).
        pub sealed: u64,
    }

    impl ObjMachine {
        pub fn new(lsm: Rc<RefCell<Lsm>>, g: u32, topo: Topo) -> Self {
            let (done, sealed) = (applied_rev(&lsm.borrow(), g), core::sealed(&lsm.borrow(), g).0);
            ObjMachine {
                lsm,
                g,
                overlay: HashMap::new(),
                rows: HashMap::new(),
                dirty: RefCell::default(),
                cut: [0; 2],
                done,
                last: RefCell::new(None),
                limit: MAX_EFFECT_BYTES,
                topo,
                sealed,
            }
        }

        pub(crate) fn usage(&self, since: u64) -> Result<Update, ApiError> {
            self.dirty.borrow_mut().take(since)
        }

        /// Key k's stored record, if the overlay has none.
        fn stored(&self, l: &Lsm, h: u32, k: &[u8]) -> Result<Option<Record>, ApiError> {
            match self.overlay.contains_key(k) {
                false => (l.get(&in_group(k, h)))
                    .map(|v| v.and_then(|b| obj::decode_record(&b)))
                    .map_err(|e| ApiError::internal(e.to_string())),
                true => Ok(None),
            }
        }

        /// Non-object row k: an entry's not in the LSM yet, else the LSM's.
        fn row(&self, l: &Lsm, h: u32, k: &[u8]) -> Result<Option<Vec<u8>>, ApiError> {
            // Injected bug 143 (sim/obj_dst.rs): rows are read from the LSM only.
            match self.rows.get(k).filter(|_| !bug(143)) {
                Some(r) => Ok(r.1.clone()),
                None => (l.get(&in_group(k, h))).map_err(|e| ApiError::internal(e.to_string())),
            }
        }

        fn records(
            &self,
            w: &crate::node::records::Write,
            quota: &crate::node::usage::Quota,
            rev: u64,
        ) -> Eval {
            let l = self.lsm.borrow();
            let t = self.topo.borrow();
            let k = w.route();
            core::check(&l, &t.0, self.g, self.sealed, &k)?;
            core::after_seals(&l, &t, self.g, rev)?;
            let h = core::home(&t, self.g);
            let mut muts = vec![];
            let read = |key: &[u8]| self.row(&l, h, key);
            let st;
            let parent = if k[4] == b'd' {
                self.free(&l, h, &k, 0, 0, &[])?;
                st = self.stored(&l, h, &k)?;
                self.overlay.get(&k).or(st.as_ref())
            } else {
                None
            };
            let (result, bytes) = w.apply(parent, read, &mut muts)?;
            // A cleanup page can straddle a split since it was scanned.
            if k[4] == b'B' && !w.grows() {
                for (_, key, _) in &muts {
                    core::check(&l, &t.0, self.g, self.sealed, key)?;
                }
            }
            let mut charges = Charges::default();
            charges.records(&w.key.tenant, bytes, quota)?;
            charges.rows(self.g, read, &mut muts)?;
            let mut batch = rows(t.0.last().map_or(0, |x| x.e), muts);
            if let Some(result) = result {
                let mut out = decided(rev);
                out.object = Some(result);
                batch.1.push(out);
            }
            Ok(batch)
        }

        /// The holders of object key k's lock.
        fn holds(&self, l: &Lsm, h: u32, k: &[u8]) -> Result<Vec<Hold>, ApiError> {
            let v = self.row(l, h, &lock_key(k))?;
            v.as_deref().map_or_else(|| Ok(vec![]), holders)
        }

        /// k's holders, unless a transaction other than `tx` holds it in a mode conflicting with `m`
        /// (`locked`): reads share, and changes of distinct members `cs`.
        fn free(
            &self,
            l: &Lsm,
            h: u32,
            k: &[u8],
            tx: u64,
            m: u8,
            cs: &[Chg],
        ) -> Result<Vec<Hold>, ApiError> {
            let hs = self.holds(l, h, k)?;
            let ok = |x: &Hold| match (m, mode(&x.4), &x.4) {
                (1, 1, Some(Plan::Index(o, _))) => !o.iter().any(|a| cs.iter().any(|b| a.0 == b.0)),
                // Injected bug 144 (sim/obj_dst.rs): changes share a value with its reads.
                (0 | 1, 0 | 1, _) if bug(144) => true,
                (m, n, _) => m == 0 && n == 0,
            };
            match hs.iter().any(|x| x.0 != tx && !ok(x)) {
                true => Err(locked()),
                false => Ok(hs),
            }
        }

        /// Change c applied to the value rows `vs` (read on first use), its member row to `muts`;
        /// `check`: a join must find the set empty for a unique index, else without a unique member.
        fn change(
            &self,
            l: &Lsm,
            h: u32,
            (vs, muts): (&mut Vals, &mut Vec<(u8, ByteBuf, ByteBuf)>),
            c: &Chg,
            check: bool,
        ) -> Result<(), ApiError> {
            let vk = obj::value_of_member(&c.0);
            let v = match vs.entry(vk.to_vec()) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let r = self.row(l, h, vk)?.map(|v| obj::value_of(&v));
                    e.insert(r.map_or((0, false), |r| (r.1, r.2)))
                }
            };
            // Injected bug 145 (sim/obj_dst.rs): no uniqueness check.
            if c.1 && check && v.0 > 0 && (c.2 || v.1) && !bug(145) {
                return Err(taken(c));
            }
            *v = match c.1 {
                true => (v.0 + 1, c.2),
                false => (v.0.saturating_sub(1), v.1 && v.0 > 1),
            };
            muts.push((!c.1 as u8, c.0.clone(), ByteBuf::new()));
            Ok(())
        }

        /// The batch of `items` from `rev` and its writes' outcomes and records: conditions are
        /// checked first, then the writes are evaluated in order (on the state before the batch:
        /// distinct keys), each at the next revision. `tx`: a transaction's (0: of one group), whose
        /// errors name the failing item. Another transaction's conflicting lock fails it (`free`).
        /// `prep` (a Prepare's primary): tx locks the items instead, a write holding its evaluation,
        /// an index change its value row's (`Plan::Index`). Else index changes apply now: the
        /// `Change` items and the writes' changes of this group's value rows (at `rev`). Writes
        /// whose other changes are not the ones they expect fail together (`needs`).
        fn batch(&self, items: &[Item], tx: Option<u64>, prep: Option<&[u8]>, rev: u64) -> Eval {
            let l = self.lsm.borrow();
            let t = self.topo.borrow();
            let keys: Vec<Vec<u8>> = items.iter().map(Item::key).collect();
            for k in &keys {
                core::check(&l, &t.0, self.g, self.sealed, k)?;
            }
            core::after_seals(&l, &t, self.g, rev)?;
            let (h, e) = (core::home(&t, self.g), t.0.last().map_or(0, |x| x.e));
            let me = tx.unwrap_or(0);
            for k in keys.iter().filter(|_| prep.is_some()) {
                // A repeated Prepare: tx holds its locks already.
                if self.holds(&l, h, k)?.iter().any(|x| x.0 == me) {
                    return Ok(rows(e, vec![]));
                }
            }
            // Injected bug 142 (sim/obj_dst.rs): a Prepare ignores other transactions' locks.
            let free = |k: &[u8], m, cs: &[Chg]| match prep.is_some() && bug(142) {
                true => self.holds(&l, h, k),
                false => self.free(&l, h, k, me, m, cs),
            };
            let mut locks: BTreeMap<&[u8], (Vec<Hold>, Option<Plan>)> = BTreeMap::new();
            let mut c = 0;
            for (i, k) in items.iter().zip(&keys) {
                let Item::Cond(_, rv) = i else { continue };
                let hs = free(k, 0, &[])?;
                let ok = match k.get(4) {
                    Some(b'g') => {
                        (self.row(&l, h, k)?).map_or(*rv == 0, |v| obj::value_of(&v).0 <= *rv)
                    }
                    _ => {
                        let s = self.stored(&l, h, k)?;
                        let cur = self.overlay.get(k).or(s.as_ref());
                        cur.filter(|r| r.raw().is_some()).map_or(0, |r| r.rev) == *rv
                    }
                };
                if !ok {
                    return Err(ApiError::conflict(format!("reads[{c}] changed")));
                }
                c += 1;
                locks.entry(k).or_insert((hs, None));
            }
            let (mut vals, mut muts) = (Vals::new(), vec![]);
            for (i, k) in items.iter().zip(&keys) {
                let Item::Change(ch) = i else { continue };
                let hs = free(k, 1 + ch.2 as u8, std::slice::from_ref(ch))?;
                self.change(&l, h, (&mut vals, &mut muts), ch, true)?;
                // Read too (a condition's entry): exclusive.
                let read = locks.contains_key(&k[..]);
                match locks.entry(k).or_insert((hs, None)) {
                    (_, Some(Plan::Index(cs, _))) => cs.push(ch.clone()),
                    (_, w) => *w = Some(Plan::Index(vec![ch.clone()], read)),
                }
            }
            let (mut fx, mut outs, mut recs, now) = (vec![], vec![], vec![], obj::now_rfc3339());
            let (mut seen, mut need) = (std::collections::HashSet::new(), vec![]);
            let mut charges = Charges::default();
            let mut effects = Budget::new(self.limit);
            let writes = items.iter().zip(&keys).filter_map(|(i, k)| match i {
                Item::Write(s) => Some((s, k)),
                _ => None,
            });
            let error = |w, e: ApiError| match tx {
                Some(_) => ApiError { message: format!("writes[{w}]: {}", e.message), ..e },
                None => e,
            };
            for (w, (s, k)) in writes.enumerate() {
                let at = |e| error(w, e);
                // Stale admissions can arrive even after the controller's last empty scan.
                // Check at evaluation (including Prepare), never on Finish or replay.
                if s.op.is_create()
                    && (s.ctx.seen[0] < self.cut[0]
                        || !s.op.key().tenant.is_empty() && s.ctx.seen[1] < self.cut[1])
                {
                    return Err(at(ApiError::conflict("metadata changed during creation; retry")));
                }
                if tx.is_some() && !seen.insert(k) {
                    return Err(at(ApiError::bad_request("an earlier write has the same key")));
                }
                let hs = free(k, 2, &[])?;
                let mut op = std::borrow::Cow::Borrowed(&s.op);
                // Injected bug 23 (sim/obj_dst.rs): the leader skips the resourceVersion check.
                if bug(23)
                    && let Op::Update { rv, .. } = op.to_mut()
                {
                    *rv = None;
                }
                let st = self.stored(&l, h, k)?;
                let cur = self.overlay.get(k).or(st.as_ref());
                // A blind patch or delete issued under a previous definition must
                // not apply its schema or index declarations to a replacement.
                if s.ctx.seen[0] < self.cut[0]
                    && op.key().group != obj::BUILTIN_GROUP
                    && cur.is_some_and(|r| r.create_rev > s.ctx.seen[0])
                {
                    return Err(at(ApiError::conflict("metadata changed during write; retry")));
                }
                let p = obj::plan(&op, &s.ctx, cur, &now).map_err(at)?;
                let cs = obj::changes(&s.ctx, op.key(), cur, &p).map_err(at)?;
                let here = |c: &Chg| {
                    let o = t.0.last().map(|x| core::owner(&x.ranges, obj::value_of_member(&c.0)));
                    prep.is_none() && o.is_none_or(|o| o == self.g)
                };
                let (mine, mut other): (Vec<Chg>, Vec<Chg>) = cs.iter().cloned().partition(here);
                other.sort();
                if other != s.exp {
                    need.push((k.clone().into(), cs));
                    continue;
                }
                if prep.is_some() {
                    // The exclusive lock fixes the old object; stamp at the longest possible
                    // resourceVersion. Include the full old object for a delete, even though
                    // its Prepare can be just a few bytes (Plan::Delete(None)).
                    let mut out = obj::stamp(op.key(), cur, u64::MAX, p.clone()).map_err(at)?;
                    charges.plan(w, s, cur, &out.record);
                    if !out.mutations.is_empty() {
                        effects.effect(&effect(k, cur, &mut out), true)?;
                        // Optional CBOR `chain` field (a later stamp may merge) and a
                        // possible change of the bincode length prefix of `new`.
                        effects.take(16)?;
                        if !op.key().tenant.is_empty() {
                            // At most one usage row per write: tag + two group ids + UID,
                            // two signed counters. Other writers may change both counters.
                            effects.take(Budget::row(9 + op.key().tenant.len(), 2 * 9))?;
                        }
                    }
                    locks.insert(k, (hs, Some(p)));
                    continue;
                }
                for c in &mine {
                    let vk = obj::value_of_member(&c.0);
                    core::check(&l, &t.0, self.g, self.sealed, vk)?;
                    self.free(&l, h, vk, me, 1 + c.2 as u8, std::slice::from_ref(c))?;
                    self.change(&l, h, (&mut vals, &mut muts), c, true).map_err(at)?;
                }
                let mut out = obj::stamp(op.key(), cur, rev + w as u64, p).map_err(at)?;
                if !out.mutations.is_empty() {
                    charges.plan(w, s, cur, &out.record);
                    let f = effect(k, cur, &mut out);
                    effects.effect(&f, false)?;
                    fx.push(f);
                    recs.push(out.record.clone());
                }
                outs.push(out);
            }
            if !need.is_empty() {
                return Err(needs(need));
            }
            charges.check().map_err(|(w, e)| error(w, e))?;
            let p = ByteBuf::from(prep.unwrap_or_default());
            match prep {
                Some(_) => muts.clear(),
                None => {
                    muts.extend(value_rows(vals, rev));
                    charges.rows(self.g, |k| self.row(&l, h, k), &mut muts)?;
                }
            }
            let mut prepare = Budget::new(self.limit);
            let half = prepare.0 / 2;
            for (k, (mut hs, w)) in locks.into_iter().filter(|_| prep.is_some()) {
                let mode = mode(&w);
                let index = match &w {
                    Some(Plan::Index(cs, _)) => Budget::index(k, cs),
                    _ => 0,
                };
                hs.push((me, p.clone(), rev, obj::now_ms(), w));
                let row = lock_row(k, &hs);
                let lock = Budget::row(row.1.len(), row.2.len());
                prepare.take(lock)?;
                // A shared index lock can grow after Prepare. Bound both halves of
                // an indivisible Finish: this key's changes and the remaining holders.
                if mode == 1 && index.max(lock) > half {
                    return Err(too_large());
                }
                effects.take(index)?;
                effects.take(if mode == 2 { Budget::row(row.1.len(), 0) } else { lock })?;
                muts.push(row);
            }
            Ok((Batch { e, fx, muts }, outs, recs))
        }

        /// A transaction's `step` on its `items` here, from `rev`.
        fn step(&self, step: &Step, items: &[Item], rev: u64) -> Eval {
            let (tx, primary) = match step {
                Step::One => return self.batch(items, Some(0), None, rev),
                Step::Prepare { tx, primary } => {
                    return self.batch(items, Some(*tx), Some(primary), rev);
                }
                Step::Finish { tx, at, keys } => return self.finish(*tx, *at, keys, rev),
                Step::Decide { tx, primary, .. } | Step::Forget { tx, primary } => (*tx, primary),
            };
            let (l, t) = (self.lsm.borrow(), self.topo.borrow());
            core::check(&l, &t.0, self.g, self.sealed, primary)?;
            core::after_seals(&l, &t, self.g, rev)?;
            let (k, e) = (record_key(primary, tx), t.0.last().map_or(0, |x| x.e));
            let d = self.row(&l, core::home(&t, self.g), &k)?;
            let none = |muts| Ok(rows(e, muts));
            match (step, d.as_deref().map(decision).transpose()?) {
                (Step::Forget { .. }, Some((true, ..))) => {
                    none(vec![(1, k.into(), ByteBuf::new())])
                }
                (Step::Forget { .. }, _) => none(vec![]),
                (_, Some((true, d, ..))) => Ok((rows(e, vec![]).0, vec![decided(d)], vec![])),
                (Step::Decide { commit: false, .. }, Some(_)) => none(vec![]),
                (Step::Decide { commit: false, .. }, None) => {
                    none(vec![(0, k.into(), record(b'A', rev, &[]).into())])
                }
                // Injected bug 141 (sim/obj_dst.rs): a commit ignores an abort (and its deadline).
                (_, Some(_)) if !bug(141) => Err(aborted()),
                (Step::Decide { until, .. }, _) if obj::now_ms() > *until && !bug(141) => {
                    Err(aborted())
                }
                (Step::Decide { parts, .. }, _) => {
                    let (mut b, mut outs, recs) = self.batch(items, Some(tx), None, rev)?;
                    if !parts.is_empty() {
                        b.muts.push((0, k.into(), record(b'C', rev, parts).into()));
                    }
                    outs.push(decided(rev));
                    Ok((b, outs, recs))
                }
                _ => unreachable!(),
            }
        }

        /// `Step::Finish`.
        fn finish(&self, tx: u64, at: u64, keys: &[ByteBuf], rev: u64) -> Eval {
            let (l, t) = (self.lsm.borrow(), self.topo.borrow());
            for k in keys {
                core::check(&l, &t.0, self.g, self.sealed, k)?;
            }
            core::after_seals(&l, &t, self.g, rev)?;
            let (h, e) = (core::home(&t, self.g), t.0.last().map_or(0, |x| x.e));
            let (mut fx, mut outs, mut recs, mut muts) = (vec![], vec![], vec![], vec![]);
            let (mut vals, mut seen) = (Vals::new(), std::collections::HashSet::new());
            let mut charges = Charges::default();
            let mut effects = Budget::new(self.limit);
            // (A key named twice, e.g. read and written, is finished once.)
            for k in keys.iter().filter(|k| seen.insert(*k)) {
                let mut hs = self.holds(&l, h, k)?;
                let Some(i) = hs.iter().position(|x| x.0 == tx) else {
                    continue;
                };
                let (.., p, _, w) = hs.remove(i);
                // Injected bug 140 (sim/obj_dst.rs): no prepare-rev test.
                match w.filter(|_| at > 0 && (p < at || bug(140))) {
                    Some(Plan::Index(cs, _)) => {
                        effects.take(Budget::index(k, &cs))?;
                        for c in &cs {
                            self.change(&l, h, (&mut vals, &mut muts), c, false)?;
                        }
                    }
                    Some(w) => {
                        let key =
                            obj::parse_data_key(k).ok_or_else(|| ApiError::internal("bad key"))?;
                        let st = self.stored(&l, h, k)?;
                        let cur = self.overlay.get(&k[..]).or(st.as_ref());
                        let mut out = obj::stamp(&key, cur, rev + outs.len() as u64, w)?;
                        if !out.mutations.is_empty() {
                            charges.add(&key.tenant, cur, &out.record);
                            let f = effect(k, cur, &mut out);
                            effects.effect(&f, true)?;
                            fx.push(f);
                            recs.push(out.record.clone());
                        }
                        outs.push(out);
                    }
                    None => {}
                }
                let row = lock_row(k, &hs);
                effects.take(Budget::row(row.1.len(), row.2.len()))?;
                muts.push(row);
            }
            // Injected bug 146 (sim/obj_dst.rs): the members change, not their count.
            if !bug(146) {
                muts.extend(value_rows(vals, rev));
            }
            charges.rows(self.g, |k| self.row(&l, h, k), &mut muts)?;
            Ok((Batch { e, fx, muts }, outs, recs))
        }
    }

    /// The value rows `vs` at `rev` (deleted once they have no member).
    fn value_rows(vs: Vals, rev: u64) -> impl Iterator<Item = (u8, ByteBuf, ByteBuf)> {
        vs.into_iter().map(move |(k, (n, u))| match n {
            0 => (1, k.into(), ByteBuf::new()),
            n => (0, k.into(), obj::value_row(rev, n, u).into()),
        })
    }

    /// `out`'s change of `key` (its mutations move into the effect), read on `cur`.
    fn effect(key: &[u8], cur: Option<&Record>, out: &mut Outcome) -> Fx {
        let mut new = None;
        let muts = (std::mem::take(&mut out.mutations).into_iter())
            .map(|m| match m {
                // The record put is `Fx.new`: not logged twice.
                Mutation::Put(k, v) if k == key => {
                    new = Some(v);
                    (3, k.into(), vec![].into())
                }
                Mutation::Put(k, v) => (0, k.into(), v.into()),
                Mutation::Delete(k) => (1, k.into(), vec![].into()),
                Mutation::Merge(k, v) => (2, k.into(), v.into()),
            })
            .collect();
        Fx {
            rev: out.record.rev,
            key: key.to_vec(),
            old: cur.map(|r| obj::encode_record(&slim(r, &out.record)).into()),
            new: new.unwrap_or_else(|| obj::encode_record(&out.record)),
            muts,
        }
    }

    /// Recovery is per logical group. Even if siblings hold locks for the same
    /// transaction, only a decision supplies the complete list of participants.
    #[derive(Default)]
    struct Recovery {
        locks: BTreeMap<u64, Stuck>,
        commits: Vec<Stuck>,
    }

    impl Recovery {
        /// Keep only work older than `old` (ms), dropping each prepared plan and
        /// raw row before the next scan step. None denotes a malformed row.
        fn visit(&mut self, k: &[u8], v: &[u8], old: u64) -> Option<()> {
            let key = |tail: &[u8]| [&[0; 4][..], tail].concat();
            if k[4] == b'x' {
                for (tx, p, _, at, _) in holders(v).ok()? {
                    if at < old {
                        let s = self
                            .locks
                            .entry(tx)
                            .or_insert_with(|| (tx, p.into_vec(), vec![], None));
                        s.2.push(key(&k[5..]));
                    }
                }
            } else {
                let (primary, tx) =
                    k[5..].split_last_chunk::<8>().filter(|(p, _)| !p.is_empty())?;
                let (commit, rev, at, parts) = decision(v).ok()?;
                if commit && at < old {
                    let parts = parts.into_iter().map(ByteBuf::into_vec).collect();
                    self.commits.push((u64::from_be_bytes(*tx), key(primary), parts, Some(rev)));
                }
            }
            Some(())
        }
    }

    /// Scan each physical lock and decision prefix once, routing rows by the
    /// newest topology before decoding values. Only local leaders resolve them.
    pub fn stuck(
        l: &Lsm,
        t: &core::TopoV,
        groups: impl IntoIterator<Item = u32>,
        old: u64,
    ) -> Vec<Stuck> {
        let mut led = BTreeMap::<u32, Recovery>::new();
        let mut homes = BTreeSet::new();
        for g in groups {
            led.entry(g).or_default();
            homes.insert(core::home(t, g));
        }
        for h in homes {
            let mut invalid = 0;
            let prefix = |tag| repl::host::data_key(h, &[tag]);
            for tag in [b'x', b't'] {
                let scan = l.scan_while(&prefix(tag), &prefix(tag + 1), |k, v| {
                    // A lock or decision must name an object or an index value.
                    // Never try to route a malformed nested lock/decision key.
                    if !matches!(k.get(5), Some(b'd' | b'g')) {
                        invalid += 1;
                        return Ok(true);
                    }
                    let g = t.0.last().map_or(h, |e| core::owner(&e.ranges, &k));
                    if core::home(t, g) == h
                        && let Some(r) = led.get_mut(&g)
                        && r.visit(&k, &v, old).is_none()
                    {
                        invalid += 1;
                    }
                    Ok(true) // one bad row must not suppress unrelated work
                });
                if let Err(e) = scan {
                    eprintln!("tenon: transaction recovery scan failed in home {h}: {e}");
                }
            }
            if invalid > 0 {
                eprintln!("tenon: skipped {invalid} malformed transaction rows in home {h}");
            }
        }
        // Preserve group order, then locks by tx and commits by key as before.
        led.into_values().flat_map(|r| r.locks.into_values().chain(r.commits)).collect()
    }

    /// Highest applied rev over all groups of this LSM.
    pub fn recovered(lsm: &Lsm) -> u64 {
        let ms = lsm.scan(b"m", b"n", usize::MAX).unwrap_or_default();
        let g = |k: &[u8]| u32::from_be_bytes(k[1..5].try_into().unwrap());
        ms.iter().map(|(k, _)| applied_rev(lsm, g(k))).max().unwrap_or(0)
    }

    /// Rev of the last applied entry of group `g`.
    pub fn applied_rev(lsm: &Lsm, g: u32) -> u64 {
        crate::repl::host::stored_applied(lsm, g).ok().flatten().map_or(0, |a| a.1)
    }

    impl Machine for ObjMachine {
        fn create_floor(&mut self, cut: [u64; 2]) {
            self.cut = cut;
        }

        type Op = MOp;
        type Reply = Result<Vec<Outcome>, ApiError>;

        /// A write takes a revision (a Finish, one per key).
        fn width(&self, op: &MOp) -> u64 {
            let n = match op {
                MOp::Txn { step: Step::Finish { keys, .. }, .. } => keys.len(),
                MOp::Txn { step: Step::One | Step::Decide { .. }, items } => {
                    (items.iter()).filter(|i| matches!(i, Item::Write(_))).count()
                }
                _ => 1,
            };
            n.max(1) as u64
        }

        fn eval(&self, s: &MOp, rev: u64) -> (Option<Vec<u8>>, Self::Reply) {
            let r = match s {
                MOp::Seal(e) => {
                    return (Some(core::seal_data(self.g, *e)), Err(super::not_leader()));
                }
                MOp::Op(s) => self.batch(&[Item::Write(s.clone())], None, None, rev),
                MOp::Records(w, quota) => self.records(w, quota, rev),
                MOp::Txn { step, items } => self.step(step, items, rev),
            };
            match r {
                Ok((b, outs, recs)) if !b.fx.is_empty() || !b.muts.is_empty() => {
                    let finish = matches!(s, MOp::Txn { step: Step::Finish { .. }, .. });
                    let data = match b.encode(self.limit, finish) {
                        Ok(data) => data,
                        Err(e) => return (None, Err(e)),
                    };
                    *self.last.borrow_mut() = Some((rev, recs));
                    (Some(data), Ok(outs))
                }
                r => (None, r.map(|x| x.1)),
            }
        }

        fn apply(&mut self, rev: u64, data: &[u8]) {
            if let Some((e, g)) = core::seal_of(data) {
                if g != self.g {
                    core::fatal("object log Seal for another group");
                }
                self.sealed = self.sealed.max(e);
                return;
            }
            let (_, fx, muts) = view(data);
            if rev <= self.done {
                return;
            }
            let last = self.last.get_mut().take().filter(|l| l.0 == rev);
            let mut last = last.into_iter().flat_map(|l| l.1);
            for f in fx {
                let rec =
                    last.next().or_else(|| obj::decode_record(f.new)).unwrap_or_else(|| corrupt());
                self.overlay.insert(f.key.to_vec(), rec);
            }
            for (t, k, v) in muts {
                // Stream publication only consults the head, ordinals and receipts.
                // Payload blocks and replay indexes are read after commit.
                if matches!(k.get(4), Some(b'A' | b'B' | b'D' | b'I' | b'P')) {
                    continue;
                }
                if k.get(4) == Some(&crate::node::usage::TAG) {
                    self.dirty.get_mut().stage(rev, k, (t != 1).then_some(v));
                }
                self.rows.insert(k.to_vec(), (rev, (t != 1).then(|| v.to_vec())));
            }
        }

        /// Drop overlay entries now in the LSM (`upto` may be emitted but still gated: not in it).
        fn committed(&mut self, upto: u64) {
            self.done = applied_rev(&self.lsm.borrow(), self.g);
            // Injected bug 41 (sim/obj_dst.rs): trust `upto` (drops gated entries from the overlay).
            if bug(41) {
                self.done = self.done.max(upto);
            }
            self.overlay.retain(|_, r| r.rev > self.done);
            self.rows.retain(|_, r| r.0 > self.done);
            self.dirty.get_mut().committed(self.done);
        }

        fn reset(&mut self) {
            self.overlay.clear();
            self.rows.clear();
            *self.dirty.get_mut() = Dirty::default();
            *self.last.get_mut() = None;
            self.done = applied_rev(&self.lsm.borrow(), self.g);
            self.sealed = core::sealed(&self.lsm.borrow(), self.g).0;
        }

        /// RP-6: by the newest epoch; rows that are not objects belong to the home's own group.
        fn owns(st: &ClusterState, g: u32, k: &[u8], v: &[u8]) -> bool {
            let Some(last) = st.topo.last() else {
                return true;
            };
            match core::row_owner(&last.ranges, k, v) {
                Some(o) => o == g,
                None => st.groups.get(g as usize).is_some_and(|x| x.home == g),
            }
        }
    }

    impl Apply for ObjMachine {
        /// Apply gate (RP-3): an entry of a newer epoch than we know waits for the topology; one
        /// of the move in progress for a key moved here (an object's, or a lock's or decision's)
        /// waits until this node's replica of the old owner (if any) applied its Seal, else that
        /// replica's older write could overwrite it.
        fn try_apply(&self, h: u32, ent: &Entry, batch: &mut Vec<Mutation>) -> bool {
            let Some(d) = ent.data.as_deref() else {
                return true;
            };
            let t = self.topo.borrow();
            let le = t.0.last().map_or(0, |l| l.e);
            // A Seal waits for its epoch too: a replica past it knows the move (no snapshot of it
            // is then served or installed until prune, RP-7).
            if let Some((e, g)) = core::seal_of(d) {
                if g != self.g {
                    core::fatal("object log Seal for another group");
                }
                if e > le && !bug(43) {
                    return false;
                }
                let v = repl::encode(&(e, ent.rev)).into();
                batch.push(Mutation::Put(core::seal_key(g), v));
                return true;
            }
            let (ep, fx, muts) = view(d);
            let ready = match &t.0[..] {
                _ if bug(104) || ep < le => true,
                [a, last] if ep == last.e => {
                    let l = self.lsm.borrow();
                    let rows = muts.iter().filter_map(|m| core::row_owner(&a.ranges, m.1, m.2));
                    let mut os = (fx.iter().map(|f| core::owner(&a.ranges, f.key))).chain(rows);
                    os.all(|o| {
                        // A read error fails closed: the entry waits.
                        o == self.g
                            || matches!(l.get(&key(b'm', o, &[])), Ok(None))
                            || core::sealed(&l, o).0 >= last.e
                    })
                }
                _ => ep == le,
            };
            // Check even the last non-object row before appending the first effect.
            if ready {
                append(h, fx, muts, batch);
            }
            ready
        }
    }

    fn append(h: u32, fx: Vec<FxView<'_>>, muts: Muts<'_>, batch: &mut Vec<Mutation>) {
        let mut put = |t, k: &[u8], v: &[u8]| {
            let k = in_group(k, h);
            batch.push(match t {
                0 | 3 => Mutation::Put(k, v.to_vec()),
                1 => Mutation::Delete(k),
                2 => Mutation::Merge(k, v.to_vec()),
                _ => corrupt(),
            })
        };
        for f in fx {
            for (t, k, v) in f.muts {
                // Injected bug (sim/obj_dst.rs): updates leave the index rows unchanged.
                if bug(21) && f.old.is_some() && k.get(4) == Some(&b'r') {
                    continue;
                }
                put(t, k, if t == 3 { f.new } else { v });
            }
        }
        for (t, k, v) in muts {
            put(t, k, v);
        }
    }

    #[cfg(test)]
    #[path = "../../tests/unit/node_machine.rs"]
    mod tests;
}
