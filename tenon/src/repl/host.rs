//! Storage-core host: every group replica of this node over ONE shared LSM, wired to the
//! coordinators. Sans-IO except for the LSM (whose `Disk` is injected). Callers feed inputs
//! (`submit`/`handle`/`tick`), then call `flush`: one `lsm.sync`, and only then are the
//! queued sends and outputs released (Persist-before-Send).
//! LSM layout (g = group id, u32 BE):
//! Values are `repl::encode`d (bincode):
//! `m g` -> `Meta`
//! `l g slot(BE)` -> `Entry` WAL-only (`Lsm::write_split`): never in the memtable; replayed
//! from retained WALs on open (later write of a slot wins; only gc..len)
//! `a g` -> (applied, arev): memtable-only, like the `Apply` rows it describes
//! `h...` -> machine data of every group with home h (split siblings share it),
//! written by `Apply` for committed entries only (no tag: h < 2^24, so
//! byte 0 is 0, below the tags; node objects live here); memtable-only
//! `e g` -> the machine's per-group record (node: last applied `Seal`)
//! `s g` -> snapshot being received: (src, idx, horizon, resume key)
//! `v ffffffff` -> version of the last qualifying configuration state (nodes, groups, topology,
//! sequencer epoch/owner): reservation-only states need not advance it, and an older state is
//! never applied
//! `v ffffffff n` -> data-dir nonce; `v ffffffff h` -> node horizon (`obj::meta_key`)
//! Every group call's effects (acceptor deltas, committed data, applied index) go into one atomic
//! LSM batch, so recovery sees a prefix of calls. Apply rows and `a g` are not logged: after a
//! crash they come back as of the last installed flush (one memtable = one cut of every group),
//! and the entries above it are re-applied from the log. So `dapplied` (bounds log GC) is the
//! applied index at the last installed freeze, and a WAL is kept while it holds a slot >= some
//! group's gc. Snapshot transfer installs both the applied index and the matching rows.

use super::coord::{self, ClusterState, NO_OWNER};
use super::group::{self, Acceptor, Entry, Error, Group, Machine, Out, Persist, SeqReq};
use super::{Action, NodeId, bug, decode, encode};
use crate::node::stream::{Events, Gone, Sub, Unsub};
use crate::store::{Lsm, Mutation};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::ops::Range;
use std::rc::Rc;

/// Everything a node sends or receives. `Coord` frames travel raw (`coord::Msg`) on the wire;
/// the node-level variants (forwarding, remote reads) are handled by `crate::node`. Data
/// variants use 1..`FIRST_STREAM_FRAME` and `RECORDS_FRAME` (keep existing wire tags).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Frame {
    Coord(coord::Msg),
    Group(u32, group::Msg),
    /// `op`: JSON `obj::Op`; `ident`: (user, groups).
    Forward {
        id: u64,
        #[serde(with = "serde_bytes")]
        op: Vec<u8>,
        user: String,
        groups: Vec<String>,
        version: String,
        auth_rev: u64,
    },
    /// A transaction's op in group g (`node::machine::Step`), forwarded: conditions (key, rv),
    /// index changes, and writes (JSON `obj::Op`, API version, expected index changes), as
    /// `Forward`.
    Txn {
        id: u64,
        g: u32,
        step: Box<crate::node::machine::Step>,
        conds: Vec<(serde_bytes::ByteBuf, u64)>,
        changes: Vec<crate::obj::Chg>,
        writes: Vec<(serde_bytes::ByteBuf, String, Vec<crate::obj::Chg>)>,
        user: String,
        groups: Vec<String>,
        auth_rev: u64,
    },
    /// `Ok`: CBOR `[(Record, object)]`, an object `None` unless its record is a tombstone;
    /// for `Usage`, a bincode usage update.
    Reply {
        id: u64,
        #[serde(with = "reply_bytes")]
        result: Result<Vec<u8>, crate::error::ApiError>,
    },
    Read {
        id: u64,
        #[serde(with = "keys_bytes")]
        keys: Vec<Vec<u8>>,
    },
    Scan {
        id: u64,
        /// Topology epoch the sender routed by.
        e: u64,
        #[serde(with = "serde_bytes")]
        from: Vec<u8>,
        #[serde(with = "serde_bytes")]
        to: Vec<u8>,
        limit: u32,
    },
    /// Read: encoded records; Scan: alternating key, value, and the serving LSM's horizon read
    /// after the scan (0 for Read).
    Rows {
        id: u64,
        #[serde(with = "rows_bytes")]
        result: Result<Vec<Option<Vec<u8>>>, crate::error::ApiError>,
        horizon: u64,
    },
    /// Watch streams (`node::stream`); event payload = an effect's encoded `Fx` without its
    /// mutations.
    Sub(Sub),
    Events(Events<bytes::Bytes>),
    Unsub(Unsub),
    Gone(Gone),
    /// Cell usage control request. Some(group) polls its leader; None pulls the combined
    /// report from group zero's leader. Replies use the ordinary request-id path.
    Usage {
        id: u64,
        group: Option<u32>,
        since: u64,
        after: String,
    },
    Records {
        id: u64,
        op: std::sync::Arc<crate::node::records::Write>,
    },
}

/// Variant index of `Frame::Sub`; it and every later variant are stream/control frames, which
/// the peer intercept leaves to the router (data variants come first).
pub(crate) const FIRST_STREAM_FRAME: u32 = 8;
pub(crate) const RECORDS_FRAME: u32 = 13;

/// Encode a borrowed sequence twice (size, then payload) without a scratch vector.
struct Seq<I>(I);

impl<I: ExactSizeIterator + Clone> Serialize for Seq<I>
where
    I::Item: Serialize,
{
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.clone())
    }
}

/// `Frame::Read` (variant 5) over a group's borrowed keys, in request order.
pub(crate) fn read_frame<'a>(
    id: u64,
    keys: impl ExactSizeIterator<Item = &'a Vec<u8>> + Clone,
) -> impl Serialize {
    (5u32, id, Seq(keys.map(|k| serde_bytes::Bytes::new(k))))
}

/// `Frame::Rows.result`: bincode writes a plain `Vec<u8>` byte by byte; `serde_bytes` makes each
/// row value one length-prefixed blob (same bytes on the wire). `reply_bytes` and `keys_bytes`
/// do the same for `Reply.result` and `Read.keys`.
mod rows_bytes {
    use super::*;

    type Res = Result<Vec<Option<Vec<u8>>>, crate::error::ApiError>;

    pub fn serialize<S: serde::Serializer>(v: &Res, s: S) -> Result<S::Ok, S::Error> {
        let b = |r| Option::as_deref(r).map(serde_bytes::Bytes::new);
        v.as_ref().map(|rows| Seq(rows.iter().map(b))).serialize(s)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Res, D::Error> {
        type Owned = Result<Vec<Option<serde_bytes::ByteBuf>>, crate::error::ApiError>;
        let r = Owned::deserialize(d)?;
        Ok(r.map(|rows| rows.into_iter().map(|r| r.map(serde_bytes::ByteBuf::into_vec)).collect()))
    }
}

mod reply_bytes {
    use super::*;

    type Res = Result<Vec<u8>, crate::error::ApiError>;

    pub fn serialize<S: serde::Serializer>(v: &Res, s: S) -> Result<S::Ok, S::Error> {
        v.as_deref().map(serde_bytes::Bytes::new).serialize(s)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Res, D::Error> {
        type Owned = Result<serde_bytes::ByteBuf, crate::error::ApiError>;
        Ok(Owned::deserialize(d)?.map(serde_bytes::ByteBuf::into_vec))
    }
}

mod keys_bytes {
    use super::*;

    pub fn serialize<S: serde::Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|k| serde_bytes::Bytes::new(k)))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        let v = Vec::<serde_bytes::ByteBuf>::deserialize(d)?;
        Ok(v.into_iter().map(serde_bytes::ByteBuf::into_vec).collect())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event<R> {
    Reply(Result<R, Error>),
    /// Per-group committed stream (see `group::Out::Committed`).
    Committed {
        group: u32,
        from: usize,
        ents: Vec<Entry>,
        wm: u64,
    },
    /// See `group::Out::ReadReady`.
    ReadReady {
        group: u32,
        ids: Vec<u64>,
        ok: bool,
    },
}

pub type Act<R> = Action<Frame, (), Event<R>>;

/// A prepared host must not take more input until the core has synced its WAL prefix
/// and resumed it with the same cell selected. Other cells can still append or freeze.
pub(crate) enum Flush<R> {
    Ready(Vec<Act<R>>),
    Pending(WalCut),
}

pub(crate) struct WalCut(u64);

/// The host's committed write path, distinct from speculative `Machine::apply`.
pub trait Apply: Machine {
    /// Append all mutations for `e` under `data_key(home, ..)`. If gated, return
    /// false with `batch` untouched; the host pins this entry and retries later.
    fn try_apply(&self, home: u32, e: &Entry, batch: &mut Vec<Mutation>) -> bool;
}

/// Host SeqReq id = group << REQ_SHIFT | (bal & MASK).
pub const REQ_SHIFT: u32 = 40;
const MASK: u64 = (1 << REQ_SHIFT) - 1;
/// A snapshot under way: its source holds its apply fence this long after each `SnapReq`, and
/// its receiver asks again (another member) this long after the last chunk. Before the first
/// chunk only 200 ms and 40 ms (the receiver takes whichever member's comes first), after the
/// last none. A busy receiver writes and syncs MiBs between chunks: at 200 / 40 ms, joins under
/// load restarted or dropped each late chunk, never finished, and kept their sources' apply (a
/// leader's reads) paused.
pub const SNAP_IDLE: u64 = 100 * group::PERIOD;

pub fn key(tag: u8, g: u32, rest: &[u8]) -> Vec<u8> {
    let mut k = vec![tag];
    k.extend(g.to_be_bytes());
    k.extend(rest);
    k
}

/// Machine rows of home h: `h(BE) k` with no tag (node object keys are `h ++ obj key`).
/// h < 2^24 keeps the first byte 0, below the ASCII tags of the keys above.
pub fn data_key(g: u32, k: &[u8]) -> Vec<u8> {
    [&data_prefix(g)[..], k].concat()
}

pub(crate) fn data_prefix(g: u32) -> [u8; 4] {
    assert!(g < 1 << 24);
    g.to_be_bytes()
}

struct Slot<M: Machine> {
    g: Group<M>,
    /// Prefix of the rows (`ClusterState` group home; never changes).
    home: u32,
    /// Applied index (entries whose data is in the LSM) and the rev of its last entry.
    applied: usize,
    arev: u64,
    /// Index of the last snapshot install written: durable (`dapplied`) at the next sync.
    inst: usize,
    /// We are tombstoned and g is in no move: a prune may have skipped our Seal, so the
    /// apply gate is gone. Apply stops and no snapshot is served.
    dead: bool,
    /// Epoch at which this process last saw g in no move while we were not tombstoned: if it
    /// is still the current one, no prune skipped our Seal since, so we are not `dead` (drain).
    alive_at: Option<u64>,
    /// A barrier ran since `snap` was set: its chunks' deletes may use the visible state.
    bar: bool,
    /// Snapshot source fence (idx, rev, last request time): apply paused at idx.
    fence: Option<(usize, u64, u64)>,
    /// Snapshot being received (src, idx, resume key, last progress time, max source horizon):
    /// apply paused, `d g` partially overwritten.
    snap: Option<Snap>,
    /// Confirmed reads held while apply is paused (their LSM state would be stale).
    parked_reads: Vec<u64>,
    /// Last (leader, bal) assigned; `lost`: assigned to us at a ballot we already promised past
    /// (we cannot lead it; reported in heartbeats).
    cfg: (NodeId, u64),
    lost: bool,
    /// Leadership given up at (bal, v) (`group::Out::Abandon`): reported while assigned it.
    abandon: Option<(u64, u64)>,
    /// Latest Position/Epoch request: (bal, group req). The host req sent to the coordinator
    /// encodes (group, bal), so an answer to an older request of the same ballot is delivered
    /// as the answer to the latest one: a register read takes longer than the group's retry
    /// period, and any answer to a request sent under this ballot is an equally valid bound.
    poll: Option<(u64, u64)>,
    /// In-RAM log bytes at the last heartbeat, and when it last logged a held-GC warning.
    bytes: usize,
    warned: u64,
}

impl<M: Apply> Slot<M> {
    /// Apply paused: a snapshot source fence, a snapshot being received, or leaving.
    fn paused(&self) -> bool {
        (self.fence.is_some() && !bug(5)) || self.snap.is_some() || self.dead
            // In `prev` only (being removed, never leader): it stops applying. Its sibling's slot
            // may already be gone, and with it the apply gate.
            || !self.g.members.contains(&self.g.id)
    }

    /// Applies `ents` (from index `from`) past `applied` into `mem`; true if the apply gate
    /// holds one back (like a pause, reads included).
    fn apply(&mut self, from: usize, ents: &[Entry], mem: &mut Vec<Mutation>) -> bool {
        let a = self.applied;
        for (i, e) in slots(from, ents).filter(|x| x.0 >= a) {
            let n = mem.len();
            if !self.g.machine.try_apply(self.home, e, mem) {
                debug_assert_eq!(mem.len(), n);
                return true;
            }
            // Injected bug (sim/obj_dst.rs): a follower applies merges twice.
            if bug(22) && !self.g.is_leader() {
                let m = mem[n..].iter().filter(|m| matches!(m, Mutation::Merge(..)));
                mem.extend(m.cloned().collect::<Vec<_>>());
            }
            (self.applied, self.arev) = (i.saturating_add(1), e.rev);
        }
        false
    }
}

/// Snapshot being received (src, idx, resume key, last progress time, max source horizon).
type Snap = (NodeId, usize, Vec<u8>, u64, u64);
type Stored = (Acceptor, usize, u64, Option<Snap>);

pub struct Host<M: Machine> {
    pub id: NodeId,
    coords: Vec<NodeId>,
    pub lsm: Rc<RefCell<Lsm>>,
    mk: Box<dyn Fn(u32) -> M>,
    groups: BTreeMap<u32, Slot<M>>,
    /// Latest pushed sequencer position (ep, rev), applied at the next tick.
    pushed: Option<(u64, u64)>,
    /// Heartbeat `watch` flag (the node overrides it with its open client watches).
    pub watch: bool,
    /// Heartbeat `leaving` flag (the node overrides it once draining).
    pub leaving: bool,
    /// Probe all replica paths when serving the cluster maintenance API.
    pub probe_replicas: bool,
    /// Recovered acceptors (and applied, applied rev, snapshot progress) of groups not yet seen.
    stored: BTreeMap<u32, Stored>,
    /// Recovered `alive_at` (`x g`) of the groups in `stored`.
    stored_alive: BTreeMap<u32, u64>,
    /// Max entry bytes a member may lag and still hold back log GC; snapshot chunk bytes.
    pub max_lag: usize,
    pub chunk: usize,
    /// Per-group share of the core's log budget, refreshed by `config` and `tick`.
    share: usize,
    /// Durable horizon record, written with a snapshot install.
    pub hmeta: Option<fn(u64) -> Mutation>,
    /// Random data-dir nonce, persisted at creation (sent in heartbeats).
    pub nonce: u64,
    /// Our id belongs to another data dir and is tombstoned: silent (no heartbeats).
    fenced: bool,
    pub state: Option<ClusterState>,
    /// Groups in a move under `state`: computed once per state, asked per group per tick.
    moving: BTreeSet<u32>,
    /// Repartition report for the heartbeat: (group, epoch) of an applied `Seal`.
    pub seals: Vec<(u32, u64)>,
    /// Version of the last qualifying configuration state, durable (`v`): after a restart an
    /// older state (from a lagging coordinator) must not drop or recreate replicas this node
    /// already holds. States changing only `version` or `seq.res` do not advance it.
    floor: u64,
    last_hb: u64,
    /// Heartbeats sent (staggers per-group log-size checks); round-robin coordinator cursor.
    hbs: u64,
    rr: u64,
    /// Released before the sync (`early`): the leader's Accept/Commit and client replies, whose
    /// commit already counts only durable votes.
    early: Vec<Act<M::Reply>>,
    sends: Vec<Act<M::Reply>>,
    outs: Vec<Act<M::Reply>>,
    /// Groups with LSM writes since the last sync.
    touched: BTreeSet<u32>,
    /// Groups whose only writes since the last sync are lazy (`write_lazy`: a commit index, applied
    /// rows): synced with the next urgent write, or `LAZY` after `lazy_at` (host time).
    lazy: BTreeSet<u32>,
    lazy_at: u64,
    /// Host time of the last `tick`.
    now: u64,
    /// Per WAL and group, the intervals containing its live log slots.
    wals: BTreeMap<u64, BTreeMap<u32, Pins>>,
    /// Latest applied index per group in each not-yet-installed memtable, by freeze number.
    /// Tag at write time: a different cell can freeze and install between any two host calls.
    pend: BTreeMap<u64, BTreeMap<u32, usize>>,
    /// Removed replicas whose keys `flush` deletes (home, state that removed them).
    pub(crate) drops: Vec<(u32, u32, ClusterState)>,
    /// Drops past their barrier, deleting a few pages per sync (`drop_pages`).
    dropping: VecDeque<Dropping>,
    /// Barriers run by `flush`, and the number some caller waits for.
    bars: u64,
    want: u64,
}

/// A WAL can hold a copied prefix and fresh appends far beyond it. Covering the
/// gap would copy most of a growing log for each such WAL. Keep the larger gap;
/// even with out-of-order rewrites, space stays constant per group and WAL.
#[derive(Default)]
struct Pins([Range<usize>; 2]);

impl Pins {
    fn add(&mut self, mut r: Range<usize>) {
        let [a, b] = &mut self.0;
        if a.start == a.end {
            *a = r;
        } else if b.start == b.end {
            *b = r;
        } else {
            // Insert in start order, then bridge the smaller of the two gaps.
            if r.start < a.start {
                std::mem::swap(a, &mut r);
            }
            if r.start < b.start {
                std::mem::swap(b, &mut r);
            }
            if b.start.saturating_sub(a.end) <= r.start.saturating_sub(b.end) {
                a.end = a.end.max(b.end);
                *b = r;
            } else {
                b.end = b.end.max(r.end);
            }
        }
        if b.start == b.end {
            return;
        }
        if b.start < a.start {
            std::mem::swap(a, b);
        }
        if b.start <= a.end {
            a.end = a.end.max(b.end);
            *b = 0..0;
        }
    }
}

/// Retained WALs below the memtable's are freed by copying their groups' live log forward once
/// they hold more than this many half-memtables of log (an idle or paused group would otherwise
/// pin every later WAL).
const OLD_WALS: usize = 2;
/// Live log bytes copied forward per sync, so one core iteration stays short.
const COPY_BYTES: usize = 1 << 20;

/// Visible rows and bytes per drop page, including siblings. Finish the row crossing the limit.
const PAGE: usize = 4096;
const PAGE_BYTES: usize = 1 << 20;

/// Pages of a removed replica's deletes per sync: a large drop must not stall the core.
const DROP_PAGES: usize = if cfg!(test) { 1 } else { 4 };

/// A removed replica's deletes in progress: the state that removed it, and the next range
/// (`at`: home data, then its `a`/`e`/`m`/`s`/`x` keys) from `lo`.
struct Dropping {
    g: u32,
    h: u32,
    st: ClusterState,
    at: usize,
    lo: Vec<u8>,
}

/// The data dir's random nonce, created and synced on first use.
pub fn data_nonce(l: &mut Lsm) -> io::Result<u64> {
    open_nonce(l, true)
}

pub(crate) fn open_nonce(l: &mut Lsm, allow_create: bool) -> io::Result<u64> {
    let k = key(b'v', u32::MAX, b"n");
    match stored_field(l, &k, "nonce")? {
        Some(0) => return Err(io::Error::other("bad nonce")),
        Some(nonce) => return Ok(nonce),
        None if !allow_create => return Err(io::Error::other("missing nonce")),
        None => {}
    }
    #[cfg(not(test))]
    let x = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0) | 1;
    #[cfg(test)] // deterministic simulation
    let x = NONCE.with(|n| n.replace(n.get() + 2));
    l.write(vec![Mutation::Put(k, encode(&x).into())])?;
    l.sync()?;
    Ok(x)
}

/// Whether `next` changes the configuration the durable floor fences, relative to the previous
/// accepted state: everything except the state version and the coordinator's reservation ceiling
/// (`seq.res`). The full maps/vectors keep node incarnations and addresses, same-ballot membership
/// progress, both topology epochs, and sequencer ownership meaningful.
fn changes_floor(prev: &ClusterState, next: &ClusterState) -> bool {
    prev.nodes != next.nodes
        || prev.groups != next.groups
        || prev.topo != next.topo
        || prev.seq.ep != next.seq.ep
        || prev.seq.owner != next.seq.owner
}

impl<M: Apply> Host<M> {
    /// Recovers every group's acceptor from `lsm`; `mk(g)` builds group g's machine.
    pub fn new(
        id: NodeId,
        coords: Vec<NodeId>,
        lsm: Rc<RefCell<Lsm>>,
        mk: impl Fn(u32) -> M + 'static,
    ) -> io::Result<Self> {
        let mut stored = BTreeMap::new();
        let mut l = lsm.borrow_mut();
        let key_g = |k: &[u8]| Some(u32::from_be_bytes(k.get(1..5)?.try_into().ok()?));
        let mut metas = BTreeMap::new();
        l.scan_while(b"m", b"n", |k, v| {
            let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
            let g = key_g(&k).ok_or_else(|| bad("short group meta key"))?;
            let m: Meta = decode(&v).ok_or_else(|| bad(&format!("group {g}: corrupt meta")))?;
            metas.insert(g, m);
            Ok(true)
        })?;
        let slot = |k: &[u8]| {
            Some((key_g(k)?, u64::from_be_bytes(k.get(5..13)?.try_into().ok()?) as usize))
        };
        // Every live log put (gc..len), later writes of a slot first; the pins they hold.
        let (mut puts, mut wals) = (BTreeMap::new(), BTreeMap::<_, BTreeMap<_, Pins>>::new());
        for (id, log) in l.take_log(|k| {
            slot(k).is_some_and(|(g, i)| metas.get(&g).is_some_and(|m| (m.gc..m.len).contains(&i)))
        })? {
            for (k, v) in log {
                let Some((g, i)) = slot(&k) else {
                    continue;
                };
                wals.entry(id).or_default().entry(g).or_default().add(i..i + 1);
                puts.insert((g, i), v);
            }
        }
        l.retain = wals.keys().next().copied().unwrap_or(u64::MAX);
        let mut stored_alive = BTreeMap::new();
        for (g, m) in metas {
            let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
            let bad = |m: &str| bad(&format!("group {g}: {m}"));
            let (gc, len) = (m.gc, m.len);
            let e = |i| {
                let v = puts.get(&(g, i)).ok_or_else(|| bad("log hole"))?;
                decode(v).ok_or_else(|| bad("corrupt log entry"))
            };
            let v = (gc..len).map(e).collect::<io::Result<_>>()?;
            let log = group::Log { gc, rev: m.rev, v };
            let acc = Acceptor { prom: m.prom, lbal: m.lbal, log, commit: m.commit.min(len) };
            let snap = (l.get(&key(b's', g, &[]))?.map(|v| decode(&v)))
                .map(|s| s.ok_or_else(|| bad("corrupt snap")))
                .transpose()?
                .map(|(src, idx, end, hz): (_, _, serde_bytes::ByteBuf, _)| {
                    (src, idx, end.into_vec(), 0, hz)
                });
            // Injected bug 54: the applied index from `m g` (rows above the flush are gone).
            let (applied, arev) = match bug(54) {
                true => (m.applied, m.arev),
                false => stored_applied(&l, g)?.unwrap_or((0, 0)),
            };
            if let Some(e) = stored_field(&l, &key(b'x', g, &[]), "live epoch")? {
                stored_alive.insert(g, e);
            }
            stored.insert(g, (acc, applied, arev, snap));
        }
        let floor =
            stored_field(&l, &key(b'v', u32::MAX, &[]), "configuration floor")?.unwrap_or(0);
        // A crash in `drop_rows` between deleting `m` (which reloads the slot) and `a`/`e`/`s`
        // leaks those rows forever: finish the drop. Idempotent; groups with `m` (and data
        // rows, tag 0) are never touched.
        let mut stale = vec![];
        for t in [b'a', b'e', b's', b'x'] {
            l.scan_while(&[t], &[t + 1], |k, _| {
                if key_g(&k).is_some_and(|g| !stored.contains_key(&g)) {
                    stale.push(Mutation::Delete(k));
                }
                Ok(true)
            })?;
        }
        if !stale.is_empty() {
            l.write(stale)?;
        }
        drop(l);
        let nonce = data_nonce(&mut lsm.borrow_mut())?;
        let max_lag = 32 << 20;
        let share = LOG_CAP * max_lag + 2 * lsm.borrow().memtable_bytes();
        Ok(Host {
            id,
            coords,
            lsm,
            mk: Box::new(mk),
            groups: BTreeMap::new(),
            pushed: None,
            watch: true,
            leaving: false,
            stored,
            stored_alive,
            max_lag,
            chunk: group::MAX_MSG / 2,
            share,
            hmeta: None,
            nonce,
            fenced: false,
            state: None,
            moving: BTreeSet::new(),
            seals: vec![],
            floor,
            last_hb: 0,
            probe_replicas: false,
            hbs: 0,
            rr: 0,
            early: vec![],
            sends: vec![],
            outs: vec![],
            touched: Default::default(),
            lazy: Default::default(),
            lazy_at: 0,
            now: 0,
            wals,
            pend: BTreeMap::new(),
            drops: vec![],
            dropping: VecDeque::new(),
            bars: 0,
            want: 0,
        })
    }

    /// Client ops for g are refused (retryable) while its in-RAM log is over its share of the
    /// core's log budget.
    pub fn full(&self, g: u32) -> bool {
        self.groups.get(&g).is_some_and(|s| s.bytes > self.share)
    }

    /// Per-group share of this core's in-RAM log budget: one group's former cap, split between
    /// groups already holding their fair share, so a trickle does not dilute a hot group's.
    fn cap(&self) -> usize {
        let lsm = self.lsm.borrow();
        let budget = LOG_CAP * self.max_lag + 2 * lsm.memtable_bytes();
        let fair = budget / self.groups.len().max(1);
        let active = self.groups.values().filter(|s| s.bytes >= fair).count().max(1);
        budget / active
    }

    pub fn submit(&mut self, now: u64, g: u32, id: u64, op: M::Op) -> io::Result<()> {
        let Some(s) = self.groups.get_mut(&g) else {
            let result = Event::Reply(Err(Error::NotLeader));
            self.outs.push(Action::Done { id, result });
            return Ok(());
        };
        let acts = s.g.submit(now, id, op);
        self.run(g, acts)
    }

    pub fn read(&mut self, now: u64, g: u32, id: u64) -> io::Result<()> {
        let Some(s) = self.groups.get_mut(&g) else {
            self.ready(g, vec![id], false);
            return Ok(());
        };
        let acts = s.g.read(now, id);
        self.run(g, acts)
    }

    fn ready(&mut self, group: u32, ids: Vec<u64>, ok: bool) {
        let result = Event::ReadReady { group, ids, ok };
        self.outs.push(Action::Done { id: 0, result });
    }

    /// `from` must be the transport-authenticated sender: coordinator messages are accepted only
    /// from coordinators, group messages only from that group's members (checked by `Group`).
    pub fn handle(&mut self, now: u64, from: NodeId, msg: Frame) -> io::Result<()> {
        use coord::Msg as C;
        if matches!(msg, Frame::Coord(_)) && !self.coords.contains(&from) {
            return Ok(());
        }
        let (g, acts) = match msg {
            Frame::Group(g, m) => match (self.groups.get_mut(&g), m) {
                (None, _) => return Ok(()),
                (Some(_), group::Msg::SnapReq { idx, after }) => {
                    self.snap_req(now, g, from, idx, after);
                    return self.run(g, vec![]);
                }
                (Some(_), m @ group::Msg::SnapChunk { .. }) => {
                    return self.snap_chunk(now, g, from, m);
                }
                (Some(s), m) => (g, s.g.handle(now, from, m)),
            },
            Frame::Coord(C::State(st)) => return self.config(now, st),
            Frame::Coord(C::Drain { group, bal, rev }) => {
                if self.groups.get_mut(&group).is_some_and(|s| s.g.drain(bal)) {
                    let msg = Frame::Coord(C::Drained { group, bal, rev });
                    self.sends.push(Action::Send { to: from, msg });
                }
                return Ok(());
            }
            Frame::Coord(C::Grant { group, bal, req, ep, first, n, cut }) => {
                match self.groups.get_mut(&group) {
                    Some(s) => {
                        s.g.machine.create_floor(cut);
                        (group, s.g.on_grant(now, bal, req, ep, first, n as u64))
                    }
                    None => return Ok(()),
                }
            }
            Frame::Coord(C::Pos { req, ep, rev }) if req == coord::PUSH => {
                self.pushed = self.pushed.max(Some((ep, rev)));
                return Ok(());
            }
            Frame::Coord(C::Pos { req, ep, rev }) => match self.polled(req) {
                Some((g, x, b, r)) => (g, x.on_position(now, b, r, ep, rev)),
                None => return Ok(()),
            },
            Frame::Coord(C::Ep { req, ep }) => match self.polled(req) {
                Some((g, x, b, r)) => (g, x.on_epoch(now, b, r, ep)),
                None => return Ok(()),
            },
            _ => return Ok(()),
        };
        self.run(g, acts)
    }

    pub fn tick(&mut self, now: u64) -> io::Result<()> {
        self.now = now;
        // Pushed positions, coalesced per call (one pass over the groups per core loop).
        if let Some((ep, rev)) = self.pushed.take() {
            for g in self.groups.keys().copied().collect::<Vec<_>>() {
                let s = self.groups.get_mut(&g).unwrap();
                if s.snap.is_none() {
                    let acts = s.g.on_push(now, ep, rev);
                    self.run(g, acts)?;
                }
            }
        }
        if now >= self.last_hb + group::PERIOD && !self.fenced {
            self.last_hb = now;
            self.hbs += 1;
            let version = self.state.as_ref().map_or(0, |s| s.version);
            let mv = |g| self.moving.contains(&g);
            let (mut lost, mut done, mut seal, mut lead) =
                (vec![], vec![], self.seals.clone(), vec![]);
            let mut gave = vec![];
            for (&g, s) in &mut self.groups {
                // A recovered replica cannot re-lead a ballot it already promised: report it.
                if s.lost || s.snap.is_some() {
                    lost.push(g);
                }
                if let Some((bal, v)) = s.abandon.filter(|a| s.cfg == (self.id, a.0)) {
                    gave.push(coord::Msg::Abandon { group: g, bal, v });
                }
                // Established: the coordinator clears `prev`, and `void` (our log holds it).
                let clear = !s.g.prev.is_empty() || s.g.void != (0, 0);
                let caught = s.g.is_leader() && !s.g.behind();
                // Stable ballots report only once all replicas have caught up. Never
                // delay clearing prev/void on a minority that may be unavailable.
                if let Some(b) = s.g.established_at()
                    && (clear
                        || caught
                            && s.g.recovered(now)
                            && (!self.probe_replicas || s.g.reachable(now)))
                {
                    done.push((g, b));
                }
                // Plus a replica waiting for a snapshot: `(g, MAX)` if it never applied and knows
                // g moves (a joiner: waits for prune), else `(g, 0)` (the coord starts no move of
                // g, and replaces it in one).
                if s.snap.is_some() {
                    seal.push((g, if s.applied == 0 && mv(g) { u64::MAX } else { 0 }));
                }
                // Rule (a): `(g, MAX - 1)`: we lead g and no member lacks our log start (it would
                // wait for a snapshot, which the move holds back): the coord may start a move of g.
                if caught {
                    lead.push((g, u64::MAX - 1));
                }
            }
            seal.append(&mut lead);
            let msg = coord::Msg::Heartbeat {
                version,
                lost,
                done,
                seal,
                nonce: self.nonce,
                watch: self.watch,
                leaving: self.leaving,
            };
            for &to in &self.coords {
                let msg = Frame::Coord(msg.clone());
                self.sends.push(Action::Send { to, msg });
            }
            for m in gave {
                let (to, msg) = (self.primary(), Frame::Coord(m));
                self.sends.push(Action::Send { to, msg });
            }
        }
        self.share = self.cap();
        let old_lag = self.max_lag + 2 * self.lsm.borrow().memtable_bytes();
        let (ids, lim): (Vec<u32>, _) = (self.groups.keys().copied().collect(), self.share);
        let mut need_barrier = false;
        for g in ids {
            let mv = self.moving.contains(&g);
            let me = self.id;
            let s = self.groups.get_mut(&g).unwrap();
            // Every 20 heartbeats (~200 ms), staggered by group.
            if now == self.last_hb && self.hbs % 20 == g as u64 % 20 {
                // GC held (move live: snapshots/GC frozen; a slow majority: maj_applied) grows the log past max_lag.
                s.bytes = (s.g.acc.log.v.iter())
                    .try_fold(0, |n, e| {
                        let n = n + 16 + e.data.as_ref().map_or(0, |d| d.len());
                        if n > lim { Err(n) } else { Ok(n) }
                    })
                    .unwrap_or_else(|n| n);
                if s.bytes > s.g.max_lag.unwrap_or(self.max_lag)
                    && now >= s.warned + 1000 * group::PERIOD
                {
                    s.warned = now;
                    let why = ["majority slow", "move live"][s.g.max_lag.is_none() as usize];
                    eprintln!("tenon: g{g} log over max_lag ({} B in RAM): {why}", s.bytes);
                }
            }
            if !mv {
                s.g.max_lag = Some(lim.min(old_lag));
            }
            s.fence = s.fence.filter(|f| now < f.2);
            if let Some((src, idx, after, t, _)) = &mut s.snap
                && now >= *t + [SNAP_IDLE, 4 * group::PERIOD][after.is_empty() as usize]
            {
                // No progress: ask again, rotating over the other members.
                if *t > 0 {
                    let all = s.g.members.iter().chain(&s.g.prev);
                    let o: BTreeSet<NodeId> = all.copied().filter(|&m| m != self.id).collect();
                    let i = o.iter().position(|&m| m == *src).map_or(0, |i| i + 1);
                    *src = o.iter().nth(i % o.len().max(1)).map_or(*src, |&m| m);
                }
                *t = now;
                ask(&mut self.sends, g, *src, *idx, after.clone());
            }
            // A snapshot asked for (Phase 1 short of a promiser's log, or a Commit's position)
            // but not started (no chunk written), by a replica that applied before (not a
            // joiner) and whose own log goes on from its applied index: while g moves none can
            // come (rule 7), and it would wedge the move (prune needs our Seal; seed 1438294).
            // Apply resumes from our log (chosen slots only); the group asks again if it really
            // is short (an Accept past our commit installs its position: then applied < gc).
            // Not while we lead or are named leader (seeds 20286444, 20256024): a Phase 1 short
            // of a promiser's log really needs it, and the request is what reports us `lost`, so
            // the coordinator moves the leadership to a member with the log.
            let mut b = vec![];
            if mv
                && s.snap.as_ref().is_some_and(|x| x.2.is_empty())
                && s.applied > 0
                && s.applied >= s.g.acc.log.gc
                && !s.g.leading()
                && s.cfg.0 != me
            {
                s.snap = None;
                b.push(Mutation::Delete(key(b's', g, &[])));
            }
            let acts = s.g.tick(now);
            self.run_with(g, acts, b)?;
            // A full log whose GC is held by durable applied state would stay full: rejected writes
            // make no memtable rows to trigger the freeze that advances `dapplied`.
            let s = self.groups.get(&g).unwrap();
            need_barrier |= s.bytes > lim && s.g.dapplied < s.applied;
        }
        if need_barrier {
            self.barrier()?;
        }
        Ok(())
    }

    /// Actions safe before this iteration's sync: the leader's Accept/Commit/Ping, its sequencer
    /// requests and replies already backed by a durable quorum. Acceptor votes remain queued
    /// until after sync.
    pub fn early(&mut self) -> Vec<Act<M::Reply>> {
        self.cover_queued();
        let mut acts = std::mem::take(&mut self.early);
        superseded(&mut acts);
        acts
    }

    /// Both release paths cover reads queued before their first Ping leaves, and widen
    /// the live Next and its still-queued wire frame for ops queued since it was emitted.
    fn cover_queued(&mut self) {
        for a in &mut self.early {
            if let Action::Send { msg: Frame::Group(g, group::Msg::Ping { bal, id }), .. } = a
                && let Some(s) = self.groups.get_mut(g)
            {
                s.g.release_ping(*bal, *id);
                continue;
            }
            let Action::Send { msg: Frame::Coord(coord::Msg::Next { group, bal, req, n }), .. } = a
            else {
                continue;
            };
            let Some(s) = self.groups.get_mut(group) else {
                continue;
            };
            if let Some(len) = s.g.cover_queued(*bal, *req) {
                *n = len.min(u32::MAX as u64) as u32;
            }
        }
    }

    /// `sync`, then `maintain`.
    pub fn flush(&mut self) -> io::Result<Vec<Act<M::Reply>>> {
        let acts = self.sync()?;
        self.maintain()?;
        Ok(acts)
    }

    /// One sync for everything written since the last one; then our own votes and applied
    /// index up to it are durable (which may commit), and every queued action is released.
    /// No compaction: the caller runs `maintain` once the released actions are on their way.
    pub fn sync(&mut self) -> io::Result<Vec<Act<M::Reply>>> {
        match self.prepare_sync()? {
            Flush::Ready(acts) => Ok(acts),
            Flush::Pending(cut) => {
                self.lsm.borrow_mut().sync()?;
                self.finish_sync(cut)
            }
        }
    }

    pub(crate) fn prepare_sync(&mut self) -> io::Result<Flush<M::Reply>> {
        let bar = !self.drops.is_empty() || self.want > self.bars;
        let snap_bar = self.groups.values().any(|s| s.snap.is_some() && !s.bar);
        let due = !self.lazy.is_empty() && self.now >= self.lazy_at + group::PERIOD;
        let sync = bar || snap_bar || due || !self.touched.is_empty() || !self.dropping.is_empty();
        // A busy peer can rotate the shared WAL even while this host is idle. Give this
        // host's pins a chance to move too, trimming them against durable GC before copying.
        let sync = sync || {
            let l = self.lsm.borrow();
            l.urgent() || l.multiplexed() && self.copy_due(&l)
        };
        if !sync {
            // Only lazy writes, if any: release without a sync (nothing queued waits for them).
            return Ok(Flush::Ready(self.release()));
        }
        self.touched.append(&mut self.lazy);
        if bar || snap_bar {
            self.barrier()?;
            self.bars += 1;
            for s in self.groups.values_mut() {
                s.bar = s.snap.is_some();
            }
            for (g, h, st) in std::mem::take(&mut self.drops) {
                self.drop_rows(g, h, st)?;
            }
        }
        self.drop_pages(DROP_PAGES)?;
        let l = self.lsm.borrow();
        Ok(Flush::Pending(WalCut(l.wal_bytes + l.pending_bytes() as u64)))
    }

    pub(crate) fn finish_sync(&mut self, cut: WalCut) -> io::Result<Vec<Act<M::Reply>>> {
        let mut l = self.lsm.borrow_mut();
        assert!(l.wal_bytes >= cut.0, "host resumed before WAL sync");
        // Everything written is durable: WALs before the first one holding a slot >= its
        // group's gc may go (injected bug 49: at once). A dropping group's `m` reloads its log
        // after a crash until its last page deletes it.
        let (groups, stored, dropping) = (&self.groups, &self.stored, &self.dropping);
        self.wals.retain(|_, m| {
            m.retain(|g, pins| match acc(groups, stored, g) {
                Some(a) => {
                    for r in &mut pins.0 {
                        r.start = r.start.max(a.log.gc);
                        r.end = r.end.min(a.log.len());
                        if r.start >= r.end {
                            *r = 0..0;
                        }
                    }
                    pins.0.iter().any(|r| !r.is_empty())
                }
                None => dropping.iter().any(|d| d.g == *g),
            });
            !m.is_empty()
        });
        l.retain = self.wals.keys().next().copied().unwrap_or(u64::MAX);
        if bug(49) {
            l.retain = u64::MAX;
        }
        drop(l);
        // Take only the writes covered by this sync. A copy below must force our *next* sync
        // to retire the old pin, even if another host drains the urgent WAL buffer first.
        let synced = std::mem::take(&mut self.touched);
        self.copy_forward()?;
        for g in synced {
            let Some(s) = self.groups.get_mut(&g) else {
                continue;
            };
            (s.g.synced, s.g.dcommit) = (s.g.acc.log.len(), s.g.acc.commit);
            s.g.dapplied = s.g.dapplied.max(s.inst);
            // Injected bug 50: applied counted durable at the sync.
            if bug(50) {
                s.g.dapplied = s.applied;
            }
            if s.g.leading() {
                let acts = s.g.on_synced(self.last_hb);
                self.run(g, acts)?;
            }
        }
        Ok(self.release())
    }

    fn release(&mut self) -> Vec<Act<M::Reply>> {
        self.cover_queued();
        let qs = [&mut self.early, &mut self.sends, &mut self.outs];
        let mut acts = qs.into_iter().flat_map(std::mem::take).collect();
        superseded(&mut acts);
        acts
    }

    /// Starts deleting a removed replica's keys. The deletes cover what is visible now, unlogged
    /// rows included, so they start after a barrier (`flush`): replayed after a crash, they must
    /// not meet older rows (whose unlogged deletes were lost) that no replica re-applies.
    fn drop_rows(&mut self, g: u32, h: u32, st: ClusterState) -> io::Result<()> {
        if self.groups.contains_key(&g) || self.stored.contains_key(&g) {
            return Ok(()); // re-added meanwhile
        }
        // First mark the slot as waiting for a snapshot (applied index gone): reloaded after a
        // crash mid-drop and re-added, its partly deleted rows must not count as applied.
        if !bug(74) {
            let k = |t| key(t, g, &[]);
            let mark = Mutation::Put(k(b's'), snap_rec(self.id, 0, &[], 0));
            self.lsm.borrow_mut().write(vec![mark, Mutation::Delete(k(b'a'))])?;
        }
        let lo = data_key(h, &[]);
        self.dropping.push_back(Dropping { g, h, st, at: 0, lo });
        Ok(())
    }

    /// Up to `pages` pages of the started drops' deletes, oldest drop first. In bounded batches;
    /// `m` (what reloads the slot) goes before the mark `s` and after the rest, so a crash
    /// retries. Home rows owned by no remaining local replica of h (a sibling's stay: its lagging
    /// writes before a Seal may still merge onto them).
    fn drop_pages(&mut self, mut pages: usize) -> io::Result<()> {
        while pages > 0 {
            // A state applied since may have re-added the replica: its keys are its own again.
            if self
                .dropping
                .front()
                .is_some_and(|d| self.groups.contains_key(&d.g) || self.stored.contains_key(&d.g))
            {
                self.dropping.pop_front();
                continue;
            }
            let Some(d) = self.dropping.front_mut() else {
                break;
            };
            let (g, h, st) = (d.g, d.h, &d.st);
            let local: Vec<u32> = (0..st.groups.len() as u32)
                .filter(|&x| {
                    st.groups[x as usize].home == h && has(&st.groups[x as usize], self.id)
                })
                .collect();
            // Ownership in every epoch of a move in progress: a local losing sibling (e.g. a
            // merge-back source) owns its rows only in the old epoch, and until it applies its
            // Seal its pre-Seal writes still merge onto them.
            let views: Vec<ClusterState> = (1..=st.topo.len().max(1))
                .map(|n| {
                    let mut v = st.clone();
                    v.topo.truncate(n);
                    v
                })
                .collect();
            let kept = |k: &[u8], v: &[u8]| {
                (local.iter()).any(|&x| views.iter().any(|s| M::owns(s, x, k, v)))
            };
            let rs = [b'a', b'e', b'm', b's', b'x'].map(|t| (key(t, g, &[]), key(t, g + 1, &[])));
            let ranges: Vec<_> =
                std::iter::once((data_key(h, &[]), data_key(h + 1, &[]))).chain(rs).collect();
            while pages > 0 && d.at < ranges.len() {
                pages -= 1;
                let hi = &ranges[d.at].1;
                let (mut batch, mut next) = (vec![], None);
                let (mut rows, mut bytes) = (0, 0);
                self.lsm.borrow().scan_while(&d.lo, hi, |k, v| {
                    rows += 1;
                    bytes += k.len() + v.len();
                    // Resume after the last row examined, even if the whole page was kept.
                    if rows == PAGE || bytes >= PAGE_BYTES {
                        next = Some([&k[..], &[0]].concat());
                    }
                    if k[0] != 0 || !kept(&k, &v) {
                        batch.push(Mutation::Delete(k));
                    }
                    Ok(next.is_none())
                })?;
                self.lsm.borrow_mut().write(batch)?;
                if let Some(lo) = next {
                    d.lo = lo;
                } else {
                    d.at += 1;
                    d.lo = ranges.get(d.at).map_or(vec![], |r| r.0.clone());
                }
            }
            if d.at == ranges.len() {
                self.dropping.pop_front();
                self.touched.insert(g);
            }
        }
        Ok(())
    }

    /// Everything applied so far is durable once `is_durable(ticket)` (a later `flush`).
    pub fn durable_ticket(&mut self) -> u64 {
        self.want = self.bars + 1;
        self.want
    }

    pub fn is_durable(&self, ticket: u64) -> bool {
        self.bars >= ticket
    }

    /// `Lsm::barrier`: every applied row so far is durable.
    fn barrier(&mut self) -> io::Result<()> {
        // Injected bug 52: no barrier before scan-derived deletes.
        if bug(52) {
            return Ok(());
        }
        self.lsm.borrow_mut().barrier()?;
        self.pend.clear();
        for s in self.groups.values_mut() {
            s.g.dapplied = s.g.dapplied.max(s.applied);
        }
        Ok(())
    }

    fn copy_due(&self, l: &Lsm) -> bool {
        let Some(&oldest) = self.wals.keys().next() else { return false };
        oldest < l.mem_from()
            && !bug(111)
            && l.held_bytes(oldest) > (OLD_WALS * l.memtable_bytes() / 2) as u64
            && l.copy_ready(oldest)
    }

    /// Evacuate the oldest pin a chunk at a time. Advance only prefixes covered by
    /// this copy; later rewrites lower their own pin again. `retain` moves only on
    /// the next successful sync, so the old copy remains durable until then.
    /// A chunk may overshoot by one entry. Its full encoded size, including
    /// framing, must be paid back before the next chunk, even across freezes.
    fn copy_forward(&mut self) -> io::Result<()> {
        let mut l = self.lsm.borrow_mut();
        if !self.copy_due(&l) {
            return Ok(());
        }
        let (_, gs) = self.wals.first_key_value().unwrap();
        let cur = l.cur_wal();
        let mut budget = COPY_BYTES.min(l.memtable_bytes().div_ceil(2)).max(1);
        let mut moved = vec![];
        for (&g, pins) in gs {
            if budget == 0 {
                break;
            }
            let Some(acc) = acc(&self.groups, &self.stored, &g) else {
                continue;
            };
            let mut puts = vec![];
            let mut size = 12; // WAL header and batch count
            for r in pins.0.iter().filter(|r| !r.is_empty()) {
                let first = puts.len();
                for i in r.clone() {
                    let k = lkey(g, i);
                    let v = encode(&acc.log[i]).to_vec();
                    size += l.log_put_size(&k, &v);
                    puts.push((k, v));
                    if size >= budget {
                        break;
                    }
                }
                moved.push((g, r.start..r.start + (puts.len() - first)));
                if size >= budget {
                    break;
                }
            }
            let size = l.copy_log(&puts)?;
            budget = budget.saturating_sub(size);
        }
        for (g, chunk) in moved {
            for m in self.wals.range_mut(..cur).map(|w| w.1) {
                if let Some(pins) = m.get_mut(&g) {
                    for r in &mut pins.0 {
                        if chunk.contains(&r.start) {
                            r.start = chunk.end.min(r.end);
                        }
                    }
                }
            }
            self.wals.entry(cur).or_default().entry(g).or_default().add(chunk);
            self.touched.insert(g);
        }
        Ok(())
    }

    /// Any host's maintenance or barrier can install a shared freeze. Only promote the applied
    /// indices actually written to installed memtables, never a newer in-memory index.
    pub fn maintain(&mut self) -> io::Result<()> {
        self.lsm.borrow_mut().maintain()?;
        self.observe_installs();
        Ok(())
    }

    pub(crate) fn observe_installs(&mut self) {
        let installs = self.lsm.borrow().installs;
        while self.pend.keys().next().is_some_and(|&f| f <= installs) {
            for (g, a) in self.pend.pop_first().unwrap().1 {
                if let Some(s) = self.groups.get_mut(&g) {
                    s.g.dapplied = s.g.dapplied.max(a);
                }
            }
        }
    }

    /// LSM writes not yet covered by a sync.
    pub fn unsynced(&self) -> bool {
        !self.touched.is_empty() || !self.lazy.is_empty()
    }

    pub fn group(&self, g: u32) -> Option<&Group<M>> {
        self.groups.get(&g).map(|s| &s.g)
    }

    /// A state `config` would ignore: not newer than ours, nor recording another data dir's
    /// nonce for our id.
    pub fn stale(&self, st: &ClusterState) -> bool {
        self.state.as_ref().is_some_and(|s| s.version >= st.version)
            && !st.nodes.get(&self.id).is_some_and(|i| self.other(i))
    }

    fn other(&self, i: &coord::NodeInfo) -> bool {
        i.nonce != 0 && i.nonce != self.nonce && !bug(46)
    }

    fn config(&mut self, now: u64, st: ClusterState) -> io::Result<()> {
        let old = self.state.as_ref().is_some_and(|s| s.version >= st.version);
        // Our id was used by another data dir (we were wiped in place): serve nothing, and
        // heartbeat (our nonce) until tombstoned, then go silent so we lose any leadership.
        if let Some(i) = st.nodes.get(&self.id).filter(|i| self.other(i)) {
            self.fenced = i.dead;
            return Ok(());
        }
        // Nor a state not recording our nonce yet (a lagging coordinator's) that would make us a
        // new voting replica: wiped in place, we would vote with an empty log (seed 2219, bug 114).
        // (A lone node, e.g. dev mode, has no other voter: no wait for a nonce record.)
        let unrec =
            st.nodes.len() > 1 && st.nodes.get(&self.id).is_some_and(|i| i.nonce != self.nonce);
        let fresh = |(g, gr): (usize, &coord::Group)| {
            let g = g as u32;
            has(gr, self.id)
                && !gr.new.contains(&self.id)
                && !self.groups.contains_key(&g)
                && !self.stored.contains_key(&g)
        };
        if unrec && !bug(114) && st.groups.iter().enumerate().any(fresh) {
            return Ok(());
        }
        if old || st.version < self.floor {
            return Ok(());
        }
        // Reservation-only broadcasts still update the live state, but need no floor record: only
        // a change to the configuration this node could act on needs a durable version fence.
        let meaningful = self.state.as_ref().is_none_or(|p| changes_floor(p, &st));
        // A drop in progress continues under the new state: a local sibling added since keeps
        // its rows, and a re-added replica's drop is cancelled (its snapshot replaces the rows).
        if meaningful {
            for d in &mut self.drops {
                d.2 = st.clone();
            }
            for d in &mut self.dropping {
                d.st = st.clone();
            }
        }
        if st.version > self.floor && meaningful && !bug(30) {
            self.floor = st.version;
            let k = key(b'v', u32::MAX, &[]);
            let v = encode(&st.version).into();
            self.lsm.borrow_mut().write(vec![Mutation::Put(k, v)])?;
        }
        let (pairs, moves) = (st.moving(), moving(&st));
        for (g, gr) in st.groups.iter().enumerate() {
            let g = g as u32;
            if !has(gr, self.id) {
                // Removed (or never ours): fail its pending ops while the slot still exists, then
                // drop the replica. Its keys go in `flush` after a barrier (`drop_rows`), so no
                // catch-up apply of another group in this state can see them gone.
                if let Some(s) = self.groups.get_mut(&g) {
                    let acts = s.g.on_config(now, NO_OWNER, u64::MAX);
                    self.run(g, acts)?;
                }
                self.stored_alive.remove(&g);
                if (self.groups.remove(&g).is_some() | self.stored.remove(&g).is_some()) && !bug(13)
                {
                    self.drops.push((g, gr.home, st.clone()));
                    for applied in self.pend.values_mut() {
                        applied.remove(&g);
                    }
                }
                continue;
            }
            // A joiner needs a snapshot: g's log need not hold every write to g's rows
            // (a sibling's, before a split or a merge-back). Serving it pauses apply, so
            // try a staying follower first. The usual timeout rotates over all members.
            let missing = !self.groups.contains_key(&g);
            let fresh = missing && !self.stored.contains_key(&g);
            let src = if missing && (gr.leader == self.id || gr.new.contains(&self.id)) && !bug(80)
            {
                // We might already be the assigned leader. Never request from ourselves.
                gr.members
                    .iter()
                    .chain(&gr.prev)
                    .copied()
                    .filter(|m| *m != self.id && !gr.new.contains(m))
                    .min_by_key(|m| (!gr.members.contains(m), *m == gr.leader))
                    .unwrap_or(gr.leader)
            } else {
                gr.leader
            };
            // Only in `prev` (added and removed while it was away) and no local sibling (a split
            // lists the old members in `prev`): it never got g's rows. A sibling still receiving
            // a snapshot (e.g. a join created just above for the same home) has none either.
            // Only g's old owner in the move in progress holds g's rows: any other sibling
            // installed a snapshot of its own rows only (owner filter), and once pruned the rows
            // of g are only with g's replicas.
            let sib = |x: &u32| {
                (st.groups.get(*x as usize)).is_some_and(|o| o.home == gr.home)
                    && (pairs.contains(&(*x, g)) || bug(135))
            };
            let has = |x: &u32| self.groups.get(x).is_none_or(|s| s.snap.is_none()) || bug(126);
            let stored = self.stored.iter().filter(|s| s.1.3.is_none()).map(|s| s.0);
            let sib = self.groups.keys().filter(|x| has(x)).chain(stored).any(sib);
            let gone = !gr.members.contains(&self.id) && !sib && !bug(75);
            let join = fresh && (gr.new.contains(&self.id) || gone) && src != self.id;
            let join = join && !bug(42);
            self.groups.entry(g).or_insert_with(|| {
                // A new replica (maybe a re-added one whose data was deleted) is fenced
                // against ballots older than the one that added it.
                let (acc, applied, arev, snap) = self.stored.remove(&g).unwrap_or_else(|| {
                    let prom = gr.bal.saturating_sub(1);
                    let acc = Acceptor { prom, ..Default::default() };
                    (acc, 0, 0, join.then(|| (src, 0, vec![], 0, 0)))
                });
                // The log may start past the data (a pending snapshot is not stored).
                let snap = snap.or((applied < acc.log.gc).then(|| (src, 0, vec![], 0, 0)));
                let x = Group::new(self.id, gr.members.clone(), acc, (self.mk)(g), applied);
                let bytes = x
                    .acc
                    .log
                    .v
                    .iter()
                    .fold(0, |n, e| n + 16 + e.data.as_ref().map_or(0, |d| d.len()));
                Slot {
                    g: x,
                    home: gr.home,
                    applied,
                    arev,
                    bar: false,
                    fence: None,
                    snap,
                    parked_reads: vec![],
                    cfg: (NO_OWNER, 0),
                    lost: false,
                    abandon: None,
                    poll: None,
                    bytes,
                    warned: 0,
                    inst: 0,
                    dead: false,
                    alive_at: None,
                }
            });
            // Durable: a restart within the same epoch (no prune since) is still not `dead`.
            let alive = self.stored_alive.remove(&g);
            let s = self.groups.get_mut(&g).unwrap();
            s.alive_at = s.alive_at.or(alive);
            // Stored at once (`m`, and `s` if joining): a restart must not take it for new.
            if fresh {
                // Re-added before its deferred drop ran: the old replica's applied index and Seal
                // row go now (unconditional, so no barrier); the join snapshot replaces its rows.
                let k = |t| key(t, g, &[]);
                let mut b = vec![];
                let dropped = self.drops.iter().position(|d| d.0 == g);
                let dropping = self.dropping.iter().position(|d| d.g == g);
                if let Some(i) = dropped {
                    self.drops.remove(i);
                }
                if let Some(i) = dropping {
                    self.dropping.remove(i);
                }
                if dropped.is_some() || dropping.is_some() {
                    b = vec![Mutation::Delete(k(b'a')), Mutation::Delete(k(b'e'))];
                    b.push(Mutation::Delete(k(b'x')));
                }
                b.push(match join {
                    true => Mutation::Put(k(b's'), snap_rec(src, 0, &[], 0)),
                    false => Mutation::Delete(k(b's')),
                });
                self.run_with(g, vec![], b)?;
            }
            let s = self.groups.get_mut(&g).unwrap();
            if !bug(12) || s.cfg == (NO_OWNER, 0) {
                (s.g.members, s.g.prev) = (gr.members.clone(), gr.prev.clone());
            }
            s.g.tomb = (st.nodes.iter()).filter(|n| n.1.dead).map(|n| *n.0).collect();
            // Rule 7: no log GC while g is in a move, so no member needs a snapshot of it.
            // Plus two memtables: a member's reported (durable) applied index lags its apply
            // by up to the rows of the memtable being filled and the one being flushed.
            let mem = 2 * self.lsm.borrow().memtable_bytes();
            s.g.max_lag = (!moves.contains(&g)).then_some(self.max_lag + mem);
            let me = st.nodes.get(&self.id).is_some_and(|i| i.dead);
            let e = st.topo.last().map(|t| t.e);
            if !me && !moves.contains(&g) && s.alive_at != e {
                s.alive_at = e;
                if let Some(e) = e {
                    let x = Mutation::Put(key(b'x', g, &[]), encode(&e).into());
                    self.lsm.borrow_mut().write(vec![x])?;
                }
            }
            s.dead =
                me && (!moves.contains(&g) || s.dead) && (s.alive_at != e || bug(91)) && !bug(85);
            s.g.void = gr.void;
            if s.cfg != (gr.leader, gr.bal) {
                s.cfg = (gr.leader, gr.bal);
                s.lost = gr.leader == self.id && gr.bal <= s.g.acc.prom;
                let acts = s.g.on_config(now, gr.leader, gr.bal);
                self.run(g, acts)?;
            }
        }
        (self.state, self.moving) = (Some(st), moves);
        self.share = self.cap();
        Ok(())
    }

    /// The group whose latest Position/Epoch poll has the ballot of `req` (taken), if any.
    fn polled(&mut self, req: u64) -> Option<(u32, &mut Group<M>, u64, u64)> {
        let g = (req >> REQ_SHIFT) as u32;
        let s = self.groups.get_mut(&g)?;
        // A receiver's data is mixed until the snapshot is installed: never lead on it.
        if s.snap.is_some() || s.poll.is_none_or(|p| p.0 & MASK != req & MASK) {
            return None;
        }
        let (b, r) = s.poll.take()?;
        Some((g, &mut s.g, b, r))
    }

    fn primary(&mut self) -> NodeId {
        match self.state.as_ref().map(|s| s.seq.owner) {
            Some(o) if self.coords.contains(&o) => o,
            _ => {
                self.rr += 1;
                self.coords[self.rr as usize % self.coords.len()]
            }
        }
    }

    /// Snapshot source: the next chunk after `after` of the fenced state.
    fn snap_req(&mut self, now: u64, g: u32, from: NodeId, idx: usize, after: Vec<u8>) {
        let s = self.groups.get_mut(&g).unwrap();
        let known = s.g.members.contains(&from) || s.g.prev.contains(&from);
        if from == self.id || !known || s.snap.is_some() || s.dead || self.moving.contains(&g) {
            return;
        }
        let st = self.state.as_ref().unwrap();
        let f = s.fence.get_or_insert((s.applied, s.arev, now));
        let (fi, rev) = (f.0, f.1);
        let after = if idx == fi { after } else { vec![] };
        let hold = [SNAP_IDLE, 20 * group::PERIOD][after.is_empty() as usize];
        f.2 = f.2.max(now + hold);
        let l = self.lsm.borrow();
        let (mut lo, mut hi) = (data_key(s.home, &after), data_key(s.home + 1, &[]));
        lo.push(0);
        if bug(20) {
            // Injected bug (sim/obj_dst.rs): the snapshot range misses the object rows
            hi = data_key(s.home, b"d");
        }
        let (mut kvs, mut n, mut scanned) = (vec![], 0, 0);
        let mut end = after.clone();
        // Owned rows may be sparse. A chunk of just siblings still advances `end`; only
        // exhaustion releases the fence (an empty final chunk is fine).
        let Ok(last) = l.scan_while(&lo, &hi, |k, v| {
            let bytes = k.len() + v.len();
            scanned += bytes;
            end.clear();
            end.extend_from_slice(&k[4..]);
            // Injected bug 26 (sim/obj_dst.rs): no owner filter on snapshots.
            if M::owns(st, g, &k, &v) || bug(26) {
                n += bytes;
                kvs.push((end.clone().into(), v.into()));
            }
            Ok(n < self.chunk && scanned < 4 * self.chunk)
        }) else {
            return; // Read error: the receiver re-requests.
        };
        let hz = l.horizon();
        drop(l);
        // All sent: apply goes on (asked again, we start a new snapshot).
        if last {
            s.fence = None;
        }
        let m = group::Msg::SnapChunk {
            idx: fi,
            rev,
            after,
            kvs,
            last,
            hz,
            e: st.topo.last().map_or(0, |t| t.e),
            end,
        };
        let msg = Frame::Group(g, m);
        self.sends.push(Action::Send { to: from, msg });
    }

    /// Snapshot receiver: one chunk in one batch with its progress; the last one installs.
    fn snap_chunk(&mut self, now: u64, g: u32, from: NodeId, m: group::Msg) -> io::Result<()> {
        let group::Msg::SnapChunk { idx, rev, after, kvs, last, hz, e, end } = m else {
            return Ok(());
        };
        let st = self.state.as_ref();
        if st.and_then(|s| s.topo.last()).map_or(0, |t| t.e) != e && !bug(44) {
            return Ok(());
        }
        let s = self.groups.get_mut(&g).unwrap();
        let Some((src, sidx, safter, _, shz)) = &s.snap else {
            return Ok(());
        };
        if self.moving.contains(&g) {
            return Ok(());
        }
        let same = idx == *sidx || bug(7);
        let exp: &[u8] = if same { safter } else { &[] };
        // Our log may start past the source's fence: we need a newer one.
        // The deletes below use the visible state, unlogged rows included: only after a barrier
        // (`flush`) since apply paused, so a crash cannot bring back rows they missed.
        // Our data may already be past idx (applied as leader): only the log needs the install.
        let past = idx <= s.applied && s.applied > 0;
        // Before the first chunk we may have asked several members: the first to come starts.
        let ours = from == *src || safter.is_empty() && after.is_empty();
        if !ours || after != exp || idx < s.g.acc.log.gc || !s.bar || past && *sidx != 0 {
            return Ok(());
        }
        let mut batch = vec![];
        if !past {
            let (src, hz, h) = (from, hz.max(*shz), s.home);
            let lo = [data_key(h, &after), vec![0; !after.is_empty() as usize]].concat();
            let hi = match last {
                true => data_key(h + 1, &[]),
                false => [data_key(h, &end), vec![0]].concat(),
            };
            if !bug(6) {
                let new: BTreeSet<&[u8]> = kvs.iter().map(|k| &k.0[..]).collect();
                let st = st.unwrap();
                // Keep only delete keys for the atomic install; discard each value immediately.
                self.lsm.borrow().scan_while(&lo, &hi, |k, v| {
                    if !new.contains(&k[4..]) && (M::owns(st, g, &k, &v) || bug(26)) {
                        batch.push(Mutation::Delete(k));
                    }
                    Ok(true)
                })?;
            }
            for (k, v) in kvs {
                batch.push(Mutation::Put(data_key(h, &k), v.into_vec()));
            }
            let s = self.groups.get_mut(&g).unwrap();
            if !last {
                let rec = snap_rec(src, idx, &end, hz);
                batch.push(Mutation::Put(key(b's', g, &[]), rec));
                ask(&mut self.sends, g, src, idx, end.clone());
                s.snap = Some((src, idx, end, now, hz));
                return self.run_with(g, vec![], batch);
            }
            batch.push(Mutation::Delete(key(b's', g, &[])));
            // Logged (unlike apply's `a g`): the installed rows above are logged too.
            batch.push(Mutation::Put(key(b'a', g, &[]), encode(&(idx, rev)).into()));
            // Injected bug 76: durable before the sync.
            if bug(76) {
                s.g.dapplied = idx;
            }
            s.inst = idx;
            if let Some(f) = self.hmeta
                && hz > self.lsm.borrow().horizon()
            {
                batch.push(f(hz));
                self.lsm.borrow_mut().set_horizon(hz);
            }
            (s.applied, s.arev) = (idx, rev);
        }
        let s = self.groups.get_mut(&g).unwrap();
        s.snap = None;
        let acts = s.g.install(now, idx, rev, s.applied);
        self.run_with(g, acts, batch)?;
        self.groups.get_mut(&g).unwrap().g.set_machine((self.mk)(g));
        Ok(())
    }

    /// Executes one group call's actions: durable effects into one LSM batch, the rest queued.
    fn run(&mut self, g: u32, acts: Vec<group::Act<M::Reply>>) -> io::Result<()> {
        self.run_with(g, acts, vec![])
    }

    fn run_with(
        &mut self,
        g: u32,
        acts: Vec<group::Act<M::Reply>>,
        mut batch: Vec<Mutation>,
    ) -> io::Result<()> {
        // `batch` logged; `log` WAL-only; `mem` (apply rows, `a g`) memtable-only.
        let (mut log, mut mem) = (vec![], vec![]);
        let wal = self.lsm.borrow().cur_wal();
        let a0 = self.groups.get(&g).map(|s| (s.applied, s.arev));
        // Neither the topology nor another replica's Seal changes within this call.
        let mut gated = false;
        let mut dirty = !batch.is_empty();
        // A commit index alone (and the apply it allows) waits for a later sync: after a crash
        // the group learns it again, and the applied rows (memtable) are durable only after a
        // freeze, which syncs the WAL first.
        let mut urgent = dirty;
        for a in acts {
            let s = self.groups.get_mut(&g).unwrap();
            let (id, result) = match a {
                Action::Send { to, msg } => {
                    // Not votes: the leader's own requests, which promise nothing.
                    let early = match &msg {
                        group::Msg::Accept { .. }
                        | group::Msg::Stage { .. }
                        | group::Msg::Commit { .. }
                        | group::Msg::Ping { .. } => true,
                        group::Msg::Accepted { .. } => bug(15),
                        _ => false,
                    };
                    let msg = Frame::Group(g, msg);
                    let q = if early { &mut self.early } else { &mut self.sends };
                    q.push(Action::Send { to, msg });
                    continue;
                }
                Action::Persist(p) => {
                    dirty = true;
                    urgent |= !matches!(p, Persist::Commit(_));
                    if let Persist::Accept { from, ents, .. } = p {
                        for (slot, e) in slots(from, &ents).filter(|x| x.0 >= s.g.acc.log.gc) {
                            log.push((lkey(g, slot), encode(e).into()));
                            self.wals
                                .entry(wal)
                                .or_default()
                                .entry(g)
                                .or_default()
                                .add(slot..slot + 1);
                        }
                    }
                    continue;
                }
                Action::Done { id, result } => (id, result),
            };
            match result {
                // Rule 7: no snapshot moves while g is in a move (owner ambiguous): it waits,
                // reported stuck, until its node leaves the pair (coord) or prune.
                Out::Snap(src) if s.snap.is_none() => {
                    s.fence = None;
                    (s.snap, s.bar) = (Some((src, 0, vec![], 0, 0)), false);
                }
                Out::Snap(_) => {}
                Out::Abandon { bal, v } => {
                    eprintln!("tenon: g{g} gave up ballot {bal}: no commit for 5 s");
                    s.abandon = Some((bal, v));
                }
                Out::Reply(r) => self.early.push(Action::Done { id, result: Event::Reply(r) }),
                Out::ReadReady { ids, .. } if s.dead => self.ready(g, ids, false),
                Out::ReadReady { mut ids, ok } if ok && s.g.pin != usize::MAX => {
                    s.parked_reads.append(&mut ids)
                }
                Out::ReadReady { ids, ok } => self.ready(g, ids, ok),
                Out::Committed { from, ents, wm } => {
                    if !gated && !s.paused() && from <= s.applied {
                        gated = s.apply(from, &ents, &mut mem);
                    }
                    let result = Event::Committed { group: g, from, ents, wm };
                    self.outs.push(Action::Done { id: 0, result });
                }
                Out::Seq(r) => {
                    let msg = match r {
                        SeqReq::Next { bal, req, n } => {
                            let n = n.min(u32::MAX as u64) as u32;
                            let group = g;
                            coord::Msg::Next { group, bal, req, n }
                        }
                        SeqReq::Position { bal, req } | SeqReq::Epoch { bal, req } => {
                            s.poll = Some((bal, req));
                            let req = (g as u64) << REQ_SHIFT | (bal & MASK);
                            match r {
                                SeqReq::Position { .. } => coord::Msg::Position { req },
                                _ => coord::Msg::Epoch { req },
                            }
                        }
                    };
                    let (to, msg) = (self.primary(), Frame::Coord(msg));
                    self.early.push(Action::Send { to, msg });
                }
            }
        }
        // Catch up apply after a pause (fence released, snapshot installed, restart) and pin the
        // log at the applied index while paused.
        let s = self.groups.get_mut(&g).unwrap();
        let (lo, hi) = (s.applied, s.g.held());
        // Entry by entry: while the apply gate holds one back, each call copies only that one.
        let paused = s.paused()
            || (gated && lo < hi)
            || (lo..hi).any(|i| {
                let e = s.g.acc.log.get(i).cloned();
                e.is_some_and(|e| s.apply(i, std::slice::from_ref(&e), &mut mem))
            });
        // Confirmed reads belong to the host, not the group's step-down queue.
        // A departing replica may never resume apply; release its callers and tickets.
        let serving = s.g.leading() && !s.dead;
        if !s.parked_reads.is_empty() && (!paused || !serving) {
            let ids = std::mem::take(&mut s.parked_reads);
            self.ready(g, ids, serving);
        }
        let s = self.groups.get_mut(&g).unwrap();
        s.g.pin = if paused { s.applied } else { usize::MAX };
        if dirty {
            batch.push(Mutation::Put(key(b'm', g, &[]), meta(s)));
        }
        let applied = a0 != Some((s.applied, s.arev));
        if applied {
            dirty = true;
            let v = encode(&(s.applied, s.arev)).into();
            mem.push(Mutation::Put(key(b'a', g, &[]), v));
        }
        if !batch.is_empty() || !log.is_empty() || !mem.is_empty() {
            let mut l = self.lsm.borrow_mut();
            if urgent || !log.is_empty() {
                l.write_split(batch, &log, mem)?;
                // A host with no live slots pins nothing. Its first append must pin immediately:
                // another cell can sync, freeze and reap this WAL before our next `sync`.
                if !log.is_empty() {
                    l.retain = l.retain.min(wal);
                }
                self.touched.insert(g);
            } else {
                l.write_lazy(batch, mem)?;
                if self.lazy.is_empty() {
                    self.lazy_at = self.now;
                }
                self.lazy.insert(g);
            }
            if applied {
                self.pend.entry(l.freezes + 1).or_default().insert(g, s.applied);
            }
        }
        // After the write: the machine's committed state is what is in the LSM.
        let s = self.groups.get_mut(&g).unwrap();
        if dirty {
            s.g.machine.committed(s.arev);
        }
        Ok(())
    }
}

/// In-RAM log budget per storage core: LOG_CAP x max_lag + two memtables (256 MiB by
/// default), shared by the core's groups holding their fair share.
const LOG_CAP: usize = 4;

/// g is one of the `(old, new)` groups of the move in progress.
/// `id` holds a replica of group `gr` (a member, or in `prev`).
fn has(gr: &coord::Group, id: NodeId) -> bool {
    gr.members.contains(&id) || gr.prev.contains(&id)
}

fn moving(st: &ClusterState) -> BTreeSet<u32> {
    // Injected bug 27 (sim/obj_dst.rs): log GC and snapshots during a move.
    match bug(27) {
        true => BTreeSet::new(),
        false => st.moving().into_iter().flat_map(|p| [p.0, p.1]).collect(),
    }
}

/// Durable acceptor and apply state of a group (`m g`).
#[derive(Default, Serialize, Deserialize)]
pub struct Meta {
    pub prom: u64,
    pub lbal: u64,
    pub commit: usize,
    pub len: usize,
    pub applied: usize,
    pub gc: usize,
    /// Rev of slot gc-1 and of the last applied entry.
    pub rev: u64,
    pub arev: u64,
}

fn meta<M: Machine>(s: &Slot<M>) -> Vec<u8> {
    let (a, l) = (&s.g.acc, &s.g.acc.log);
    encode(&Meta {
        prom: a.prom,
        lbal: a.lbal,
        commit: a.commit,
        len: l.len(),
        applied: s.applied,
        gc: l.gc,
        rev: l.rev,
        arev: s.arev,
    })
    .into()
}

/// A missing fence is valid on first open. A corrupt one must never reset it. These small
/// numeric fields each occupy an entire row; `decode` alone also accepts a prefix.
fn stored_field<T: serde::de::DeserializeOwned + Serialize>(
    l: &Lsm,
    key: &[u8],
    field: &'static str,
) -> io::Result<Option<T>> {
    let Some(v) = l.get(key)? else { return Ok(None) };
    decode(&v)
        .filter(|x| super::encoded_size(x).ok() == Some(v.len()))
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("corrupt {field}")))
}

/// Group g's stored (applied, applied rev), None only if absent.
pub fn stored_applied(l: &Lsm, g: u32) -> io::Result<Option<(usize, u64)>> {
    stored_field(l, &key(b'a', g, &[]), "applied")
}

/// Group g's acceptor, live or recovered.
fn acc<'a, M: Machine>(
    groups: &'a BTreeMap<u32, Slot<M>>,
    stored: &'a BTreeMap<u32, Stored>,
    g: &u32,
) -> Option<&'a Acceptor> {
    (groups.get(g).map(|s| &s.g.acc)).or(stored.get(g).map(|x| &x.0))
}

/// `ents` numbered from `from` (until the index overflows).
fn slots(from: usize, ents: &[Entry]) -> impl Iterator<Item = (usize, &Entry)> {
    (ents.iter().enumerate()).map_while(move |(i, e)| Some((from.checked_add(i)?, e)))
}

fn lkey(g: u32, i: usize) -> Vec<u8> {
    key(b'l', g, &(i as u64).to_be_bytes())
}

/// Asks `to` for group g's snapshot chunk after `after`.
fn ask<R>(q: &mut Vec<Act<R>>, g: u32, to: NodeId, idx: usize, after: Vec<u8>) {
    let msg = Frame::Group(g, group::Msg::SnapReq { idx, after });
    q.push(Action::Send { to, msg });
}

/// Keeps only the last Commit and the last Accepted per (group, peer, ballot): each carries all
/// the earlier ones say, and dropping a frame is no different from losing it.
fn superseded<R>(acts: &mut Vec<Act<R>>) {
    if acts.len() < 2 {
        return;
    }
    let mut seen = std::collections::HashSet::new();
    let keep: Vec<bool> = (acts.iter().rev())
        .map(|a| match a {
            Action::Send { to, msg: Frame::Group(g, group::Msg::Commit { bal, .. }) } => {
                seen.insert((*g, *to, *bal, false))
            }
            Action::Send { to, msg: Frame::Group(g, group::Msg::Accepted { bal, .. }) } => {
                seen.insert((*g, *to, *bal, true))
            }
            _ => true,
        })
        .collect();
    let mut keep = keep.into_iter().rev();
    acts.retain(|_| keep.next().unwrap_or(true));
}

fn snap_rec(src: NodeId, idx: usize, end: &[u8], hz: u64) -> Vec<u8> {
    encode(&(src, idx, serde_bytes::Bytes::new(end), hz)).into()
}

// Keep the original test module paths, including the separate recovery and batching suites.
#[cfg(test)]
include!("../../tests/unit/repl_host.rs");
