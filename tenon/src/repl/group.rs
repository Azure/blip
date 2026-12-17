//! One replication group on one node: acceptor + (when assigned) leader. Vertical Paxos (the
//! coordinator assigns a unique ballot and its leader), whole-log VR-style recovery, one log slot
//! = one revision from the global sequencer (an entry of several revisions is followed by an
//! empty slot per further revision, never split from them), and per-group watermarks.
//! The leader evaluates client ops against committed state plus its own uncommitted entries
//! (the machine is applied speculatively through the whole leader log); entries carry the
//! encoded effect so followers only apply. Losing leadership rebuilds the machine from the
//! committed prefix.

use super::{Action, NodeId};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Retransmission / polling period (virtual time units).
pub const PERIOD: u64 = 50;
/// Max entry bytes per Accept (a single larger entry still goes alone) and Accepts per
/// member per retransmission round.
#[cfg(not(test))]
pub const MAX_MSG: usize = 8 << 20;
/// Tiny in unit tests and DSTs so every run sends chunked Accepts.
#[cfg(test)]
pub const MAX_MSG: usize = 64;
const WINDOW: usize = 4;
/// Retransmit timeout (150 ms, above a loaded follower's fsync p99 of ~130 ms at 64 KiB), counted
/// from a member's last ack progress or last relevant Accept: a follower that saw a gap
/// asks for a resend. During chunked catch-up only the probe or ack progress restarts
/// the timer, not broadcasts of a newer suffix. A member without
/// any ack in this ballot is probed at the leader's first tick, then on the same clock (per tick,
/// a paused member's peer queue filled with MAX_MSG chunks); a resent chunk
/// short of the log end is followed by the next one as soon as it is acked.
const RTO: u64 = 15 * PERIOD;
pub(crate) const RECOVERY_WINDOW: u64 = 2 * RTO;
/// Host time unit = 200µs: an op may wait this long (30 s) for a revision before the leader
/// gives up on it (`NotLeader`: it was never proposed, so the client may simply retry).
pub const QUEUE_TIMEOUT: u64 = 3000 * PERIOD;
/// Two seconds per read round (node READ_TIMEOUT). Caller timeout alone doesn't release
/// the serving core's Held::PeerRead permits, shared across groups. With no writes the
/// commit stall check never fires, so fail both batches on a stalled round. A read queued
/// behind a successful round can wait up to two rounds.
const READ_ROUND_TIMEOUT: u64 = 200 * PERIOD;
/// A leader whose commit has not moved for this long (5 s) while entries wait gives up its
/// ballot (`Out::Abandon`): a group without a quorum must not hold back every watch stream
/// until it has one again (`Group::void`).
pub const STUCK: u64 = 500 * PERIOD;
#[cfg(test)]
thread_local!(/// `STUCK` in DSTs whose partitions are to make leaders give up.
    pub static SHORT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) });

fn stuck() -> u64 {
    #[cfg(test)]
    return SHORT.get().unwrap_or(STUCK);
    #[cfg(not(test))]
    STUCK
}

pub trait Machine {
    type Op;
    type Reply;
    /// Admission floors accompanying this grant. Never checked when applying a log entry.
    fn create_floor(&mut self, _cut: [u64; 2]) {}
    /// Revisions `op` takes: its entry is followed by `width - 1` empty slots, one per revision.
    fn width(&self, _op: &Self::Op) -> u64 {
        1
    }
    /// Effect of `op` at revs `rev..rev + width` against the current (possibly speculative)
    /// state, and its reply. `None` = no state change (the entry still consumes its slots and
    /// revisions).
    fn eval(&self, op: &Self::Op, rev: u64) -> (Option<Vec<u8>>, Self::Reply);
    fn apply(&mut self, rev: u64, data: &[u8]);
    /// Every entry with rev <= `upto` has been emitted as committed.
    fn committed(&mut self, _upto: u64) {}
    /// Drop the speculative state: back to the committed state (all emitted entries).
    fn reset(&mut self);
    /// Apply gate: committed `e` may be written to the LSM now (else retried later).
    fn ready(&self, _e: &Entry) -> bool {
        true
    }
    /// Row `(k, v)` of the group's home prefix belongs to group g in `st`'s newest epoch
    /// (snapshot send/install and slot removal touch only those).
    fn owns(_st: &super::coord::ClusterState, _g: u32, _k: &[u8], _v: &[u8]) -> bool {
        true
    }
}

use super::bug;

/// Log slots `gc..len()` (absolute indices); slots below `gc` are truncated, `rev` = rev of
/// slot `gc - 1` (0 if none).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Log {
    pub gc: usize,
    pub rev: u64,
    pub v: VecDeque<Entry>,
}

impl Log {
    pub fn len(&self) -> usize {
        self.gc.saturating_add(self.v.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn get(&self, i: usize) -> Option<&Entry> {
        self.v.get(i.checked_sub(self.gc)?)
    }
    pub fn range(&self, a: usize, b: usize) -> Vec<Entry> {
        self.v.range(a - self.gc..b - self.gc).cloned().collect()
    }
    pub fn last_rev(&self) -> u64 {
        self.v.back().map_or(self.rev, |e| e.rev)
    }
    /// Drops slots below `n` (`rev` = rev of slot n-1 if unknown here).
    fn trim(&mut self, n: usize, rev: u64) {
        if n <= self.gc {
            return;
        }
        self.rev = self.get(n - 1).map_or(rev, |e| e.rev);
        let k = (n - self.gc).min(self.v.len());
        self.v.drain(..k);
        self.gc = n;
    }
}

impl std::ops::Index<usize> for Log {
    type Output = Entry;
    fn index(&self, i: usize) -> &Entry {
        &self.v[i - self.gc]
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub rev: u64,
    /// Shared: the log, sends and catch-up copies of one entry are one buffer.
    pub data: Option<Bytes>,
}

/// Durable acceptor state. `commit` = number of committed slots.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Acceptor {
    pub prom: u64,
    pub lbal: u64,
    pub log: Log,
    pub commit: usize,
}

/// Durable change; the host applies these in order (`Acceptor::apply`) before later sends.
#[derive(Clone, Debug, PartialEq)]
pub enum Persist {
    Promise(u64),
    /// Truncate the log to `from` slots, append `ents`, set prom = lbal = bal.
    Accept {
        bal: u64,
        from: usize,
        ents: Vec<Entry>,
    },
    Commit(usize),
    /// Drop slots below n (all committed and applied here).
    Gc(usize),
    /// A snapshot of slots < idx (last rev `rev`) is installed: blank them, keep
    /// `log[idx..]`, lbal unchanged.
    Install(usize, u64),
}

impl Acceptor {
    pub fn apply(&mut self, p: &Persist) {
        match p {
            Persist::Promise(b) => self.prom = *b,
            Persist::Accept { bal, from, ents } => {
                // A forged/corrupt install can leave gc/commit at usize::MAX: never wrap.
                let Some(end) = from.checked_add(ents.len()) else {
                    return;
                };
                let l = &mut self.log;
                for (i, e) in ents.iter().enumerate() {
                    match (from + i).checked_sub(l.gc) {
                        Some(j) if j < l.v.len() => l.v[j] = e.clone(),
                        Some(_) => l.v.push_back(e.clone()),
                        None => {}
                    }
                }
                // Committed slots are the same in every later ballot's log: never cut below them.
                let n = end.max(self.commit);
                l.v.truncate(n.saturating_sub(l.gc));
                (self.prom, self.lbal) = (*bal, *bal);
                debug_assert!(self.commit <= self.log.len());
            }
            Persist::Commit(c) => self.commit = *c,
            Persist::Gc(n) => self.log.trim(*n, 0),
            Persist::Install(idx, rev) => {
                let n = if bug(8) { (*idx).min(self.log.len()) } else { *idx };
                let (gc, commit) = (self.log.gc, self.commit);
                self.log.trim(n, *rev);
                // Past our commit, our slot n-1 may hold another ballot's entry, not the chosen
                // one: its rev is unknown here (a stale, lower one lets watch `since` skip the
                // chosen entry's rev).
                if n > gc && n > commit {
                    self.log.rev = *rev;
                }
                // The position install (rev 0) left rev unknown: a snapshot at that index knows it.
                if self.log.gc == *idx && self.log.rev == 0 {
                    self.log.rev = *rev;
                }
                self.commit = self.commit.max(*idx);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Msg {
    /// `commit`: the leader's own committed prefix, which promises omit.
    Prepare {
        bal: u64,
        commit: usize,
    },
    /// Acceptor log slots `from..` (at most MAX_MSG bytes, >= 1 entry), where `from` =
    /// min(Prepare commit, log len); `len`: acceptor log length.
    Promise {
        bal: u64,
        lbal: u64,
        from: usize,
        log: Vec<Entry>,
        commit: usize,
        w: bool,
        len: usize,
        /// Slots below `from` asked for are truncated here (log GC).
        cut: bool,
    },
    /// Slots `from..from+ents.len()` of the leader log, plus the leader's commit index.
    Accept {
        bal: u64,
        from: usize,
        ents: Vec<Entry>,
        commit: usize,
        /// Leader log start = its truncation point (followers truncate to min(gc, commit, applied)).
        gc: usize,
    },
    /// Leading slots of the next Accept at `bal`, staged by the acceptor until it arrives: an
    /// Accept from below the leader's base must reach it, which may take more than one frame.
    Stage {
        bal: u64,
        from: usize,
        ents: Vec<Entry>,
    },
    /// `applied`: the sender's host applied index (bounds the leader's gc).
    Accepted {
        bal: u64,
        len: usize,
        applied: usize,
        /// Awaiting a snapshot (rule (a)): never counted toward a quorum.
        w: bool,
        /// The sender's log start (bounds the leader's move readiness).
        gc: usize,
    },
    Commit {
        bal: u64,
        commit: usize,
        wm: u64,
        gc: usize,
    },
    /// Snapshot transfer (handled by the host): pull `d g` after `after`
    /// of the source's snapshot at `idx`.
    SnapReq {
        idx: usize,
        #[serde(with = "serde_bytes")]
        after: Vec<u8>,
    },
    /// `kvs`: keys after `after` (raw, `d g` prefix removed); `hz`: source horizon after the scan.
    SnapChunk {
        idx: usize,
        rev: u64,
        #[serde(with = "serde_bytes")]
        after: Vec<u8>,
        kvs: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf)>,
        last: bool,
        hz: u64,
        /// The sender's newest topology epoch (its owner filter): installed only at the same.
        #[serde(default)]
        e: u64,
        /// Last key the source scanned: the next `after` (owned rows may be sparse).
        #[serde(with = "serde_bytes", default)]
        end: Vec<u8>,
    },
    Ping {
        bal: u64,
        id: u64,
    },
    Pong {
        bal: u64,
        id: u64,
        w: bool,
    },
}

/// Requests to the sequencer / coordinator register; answers come back via `on_*`.
#[derive(Clone, Debug, PartialEq)]
pub enum SeqReq {
    /// `n` consecutive revisions.
    Next { bal: u64, req: u64, n: u64 },
    /// Last revision issued so far.
    Position { bal: u64, req: u64 },
    /// Linearizable read of the register's current seq_epoch.
    Epoch { bal: u64, req: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Error {
    NotLeader,
    /// Leadership lost after the op got a slot: it may or may not commit.
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Out<R> {
    Reply(Result<R, Error>),
    Seq(SeqReq),
    /// Newly committed slots `from..` in log order; afterwards no entry with rev <= `wm`
    /// will ever be committed in this group except those already reported.
    Committed {
        from: usize,
        ents: Vec<Entry>,
        wm: u64,
    },
    /// Read-index result: with `ok`, the state emitted so far reflects every write acked
    /// before these reads were issued; else retry at the current leader.
    ReadReady {
        ids: Vec<u64>,
        ok: bool,
    },
    /// Slots below the leader's gc are missing here: pull a snapshot (hint: a source).
    Snap(NodeId),
    /// Leadership of `bal` given up (`STUCK`): nothing past rev `v` was or will be reported
    /// committed at `bal`, so the coordinator may void the rest (`Group::void`).
    Abandon {
        bal: u64,
        v: u64,
    },
}

pub type Act<R> = Action<Msg, Persist, Out<R>>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum St {
    P1,
    Reg,
    Lead,
}

#[derive(Debug)]
struct Leader<M: Machine> {
    st: St,
    bal: u64,
    /// Own commit index sent in Prepare. promises: p.0 lbal, p.1 from, p.2 pulled suffix,
    /// p.3 commit, p.4 len.
    prep_commit: usize,
    promises: BTreeMap<NodeId, (u64, usize, Vec<Entry>, usize, usize)>,
    /// Pull progress: (promiser, pulled end, since).
    pulled: (NodeId, usize, u64),
    /// When a tick resends Prepares (per RTO); Promise chunks still owed
    /// by the last pull (WINDOW per Prepare): only the last one pulls on.
    resend: u64,
    owed: usize,
    /// Replicas awaiting a snapshot, with the highest applied index known
    /// when marked: only an Accepted reporting more clears it (a stale `w = false` can't).
    wait: BTreeMap<NodeId, usize>,
    log: Log,
    /// Recovered (Phase 1) log length: established = a majority acked >= base.
    base: usize,
    /// Members' reported applied index.
    applied: BTreeMap<NodeId, usize>,
    /// (commit, last sampled at), at most one per heartbeat in the recovery window.
    checkpoints: VecDeque<(usize, u64)>,
    /// Latest two maintenance probes (id, sent at) and last contact on each replica path.
    probes: [(u64, u64); 2],
    contact: BTreeMap<NodeId, u64>,
    /// Highest index a majority of members has applied: bounds our gc
    /// and the gc we send (the position install).
    maj_applied: usize,
    /// Highest log start a member reported (Accepted): a member applied below it may need a
    /// snapshot should that member lead.
    max_gc: usize,
    commit: usize,
    /// Per member: log length acked at our ballot.
    acks: BTreeMap<NodeId, usize>,
    /// Per member: (ack, time of its last progress or of our last Accept to it (0 = gap
    /// reported), end of the resent chunk while catching it up (0 = none)).
    seen: BTreeMap<NodeId, (Option<usize>, u64, usize)>,
    /// (commit, when it last moved or the log was all committed).
    prog: (usize, u64),
    /// A pause restarts the `STUCK` grace period, but is not maintenance progress.
    resumed: u64,
    /// Highest sequencer epoch seen; last rev obtained.
    max_ep: u64,
    last_rev: u64,
    queue: VecDeque<(u64, M::Op)>,
    /// When the oldest queued op was submitted (bounded by QUEUE_TIMEOUT).
    qtime: u64,
    /// Slot -> (client id, reply) until committed.
    pending: BTreeMap<usize, (u64, M::Reply)>,
    /// Last SeqReq / ping id.
    req: u64,
    /// Outstanding Next (req, n, sent) / Position / Epoch request ids.
    next: Option<(u64, u64, u64)>,
    /// Next retry period: doubles per unanswered Next (cap 16 x PERIOD), reset by a grant.
    retry: u64,
    /// Outstanding Position request id.
    pos: Option<u64>,
    /// Watermark round: (ping id, wm being reported, pongs).
    ping: Option<(u64, u64, BTreeSet<NodeId>)>,
    /// Wm last reported (sent in Commit).
    reported: u64,
    /// Per granted batch: (log length after it, last rev obtained then). Once committed, a
    /// majority accepted it at our ballot after those revisions were issued: a watermark round.
    granted: VecDeque<(usize, u64)>,
    /// A watermark round completed at our ballot: a majority of members accepted it.
    confirmed: bool,
    /// The other ponger of the last completed watermark round of a 3-member group: the next
    /// round pings only it and us (a majority), unless a round lapsed since.
    fast: Option<NodeId>,
    last_tick: u64,
    /// (commit, wm, gc) last sent to the members, and when a tick last sent it: an idle
    /// leader resends an unchanged Commit per RTO, not per tick.
    told: ((usize, u64, usize), u64),
    /// When we started leading (Phase 1).
    t0: u64,
    /// Reads waiting for the next round, in the outstanding round (ping id, pongs, reads),
    /// and confirmed (emitted by this call's flush, after its Committed).
    reads: Vec<u64>,
    rping: Option<(u64, BTreeSet<NodeId>, Vec<u64>)>,
    /// The host has released this round's first Ping (ticks can queue it again).
    rsent: bool,
    rtime: u64,
    ready: Vec<u64>,
}

pub struct Group<M: Machine> {
    pub id: NodeId,
    pub members: Vec<NodeId>,
    /// Members of the previous configuration while a change is in progress: they
    /// get Prepares, and Phase 1 needs a majority of them too.
    pub prev: Vec<NodeId>,
    /// Tombstoned nodes (host-maintained): Phase 1 snapshots from them only as a last resort.
    pub tomb: Vec<NodeId>,
    pub acc: Acceptor,
    pub machine: M,
    /// Host applied index while its apply is paused (snapshot source/receiver), else MAX.
    pub pin: usize,
    /// Byte bound on a member's lag for it to hold back GC; None = no GC.
    pub max_lag: Option<usize>,
    /// Own log length and applied index known durable (set by the host after each sync): the
    /// leader counts its own vote only up to `synced`, and bounds log GC by `dapplied`.
    /// The d prefix / `synced` = durable as of the last sync.
    pub synced: usize,
    pub dapplied: usize,
    /// Own commit index known durable (set by the host after each sync, like `synced`).
    pub dcommit: usize,
    emitted: usize,
    /// Watermark emitted so far, and the highest learned from the leader's Commit (follower).
    wm: u64,
    learned: u64,
    /// Revisions `(a, b]` the coordinator voided (`coord::Group::void`): an abandoned leader's
    /// entries there were never reported committed, so a recovered log commits them without data.
    pub void: (u64, u64),
    lead: Option<Leader<M>>,
    inbox: VecDeque<(NodeId, Msg)>,
    out: Vec<Act<M::Reply>>,
    /// Staged slots (ballot, from, entries) of the next Accept (`Msg::Stage`).
    stage: Option<(u64, usize, Vec<Entry>)>,
}

/// The whole state (`sim::explore` fingerprints it); derive would not bound `M::Op`.
impl<M: Machine + std::fmt::Debug> std::fmt::Debug for Group<M>
where
    M::Op: std::fmt::Debug,
    M::Reply: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = (self.id, &self.members, &self.prev, &self.tomb);
        let d = (self.pin, self.max_lag, self.synced, self.dapplied);
        let e = (self.dcommit, self.emitted, self.wm, self.learned, self.void);
        let s = (&self.acc, &self.machine, &self.lead);
        (g, d, e, s, &self.inbox, &self.out, &self.stage).fmt(f)
    }
}

impl<M: Machine> Group<M> {
    /// Recovers from durable acceptor state (default for a fresh replica); `machine` holds the
    /// committed state through slot `applied` (>= acc.log.gc); later committed slots are re-emitted.
    pub fn new(
        id: NodeId,
        members: Vec<NodeId>,
        acc: Acceptor,
        machine: M,
        applied: usize,
    ) -> Self {
        let mut g = Group {
            id,
            members,
            prev: vec![],
            tomb: vec![],
            acc,
            machine,
            pin: usize::MAX,
            max_lag: None,
            synced: 0,
            dapplied: applied,
            dcommit: 0,
            emitted: 0,
            wm: 0,
            learned: 0,
            void: (0, 0),
            lead: None,
            inbox: VecDeque::new(),
            out: vec![],
            stage: None,
        };
        g.acc.commit = g.acc.commit.min(g.acc.log.len());
        g.emitted = applied.min(g.acc.commit).max(g.acc.log.gc); // log may start past `applied`
        (g.synced, g.dcommit) = (g.acc.log.len(), g.acc.commit);
        if applied < g.acc.log.gc {
            g.pin = applied; // waiting for a snapshot (rule (a)) until the host's first pass
        }
        g
    }

    /// Committed entries with rev > `from`, and the last one with data below them (its effects
    /// may reach past `from`, `Machine::width`), or `None` if some were truncated (watch `Gone`).
    pub fn since(&self, from: u64) -> Option<Vec<Entry>> {
        // A leader emits from its own log: read every emitted slot there.
        let (l, n) = match &self.lead {
            // bug(86) guard: watch replay reads the log the leader emitted from.
            Some(l) if l.st == St::Lead && !bug(86) => (&l.log, self.emitted),
            _ => (&self.acc.log, self.held()),
        };
        let n = n.saturating_sub(l.gc).min(l.v.len());
        // rev 0 past a truncation: unknown (position install), so Gone unless `from` is at least
        // just below the first kept entry (every truncated entry has a lower rev).
        // bug(96) guard: a position-installed log (rev 0) still serves `from` >= its start.
        let kept = l.v.front().is_some_and(|e| from.saturating_add(1) >= e.rev) && !bug(96);
        (from >= l.rev && (l.gc == 0 || l.rev > 0 || kept)).then(|| {
            let i = l.v.range(..n).position(|e| e.rev > from).unwrap_or(n);
            let j = l.v.range(..i).rposition(|e| e.data.is_some()).unwrap_or(i);
            l.v.range(j..n).cloned().collect()
        })
    }

    /// The host installed a snapshot of slots < idx (its store now holds slots < applied >= idx).
    pub fn install(
        &mut self,
        now: u64,
        idx: usize,
        rev: u64,
        applied: usize,
    ) -> Vec<Act<M::Reply>> {
        if self.acc.commit < idx || (self.acc.log.gc == idx && self.acc.log.rev == 0) {
            self.persist(Persist::Install(idx, rev));
        }
        self.pin = self.pin.max(applied);
        // Slots we emitted as leader may since be cut from our log: re-emit those.
        self.emitted = idx.max(applied).max(self.held());
        // A leader in P1 that lacked committed slots re-prepares with its new commit (else it
        // keeps its promises: a stale pulled chunk may have asked for this snapshot).
        if let Some(l) =
            (self.lead.as_mut()).filter(|l| l.st == St::P1 && l.prep_commit < self.acc.commit)
        {
            (l.prep_commit, l.promises) = (self.acc.commit, BTreeMap::new());
            self.prepare();
        }
        self.flush(now)
    }

    /// A fresh machine (after an install) re-applies a leader's speculative suffix: the next
    /// eval must see the entries it already evaluated (sr6).
    pub fn set_machine(&mut self, m: M) {
        self.machine = m;
        if let Some(l) = self.lead.as_ref().filter(|l| l.st == St::Lead && !bug(129)) {
            reset(&mut self.machine, &l.log, self.emitted.min(self.pin), l.log.len());
        }
    }

    /// Number of committed slots emitted (applied to the machine's committed state).
    pub fn emitted(&self) -> usize {
        self.emitted
    }

    /// Emitted slots our acceptor's log holds (read them there): a leader emits from its own
    /// log, which may be ahead of its acceptor's.
    pub fn held(&self) -> usize {
        self.emitted.min(self.chosen())
    }

    /// Prefix of our acceptor's log holding chosen entries: as leader, until our acceptor accepts
    /// at our ballot, slots past its commit may hold another ballot's entries (bug 78).
    fn chosen(&self) -> usize {
        match &self.lead {
            Some(l) if l.st == St::Lead && self.acc.lbal != l.bal && !bug(78) => self.acc.commit,
            _ => self.acc.log.len(),
        }
    }

    /// Ballot this node leads with an established log (acks >= base from a majority of members):
    /// the coordinator may then drop `prev`.
    pub fn established_at(&self) -> Option<u64> {
        // Majority of members (`prev` is checked separately by `quorum`).
        let maj = self.members.len() / 2 + 1;
        let l = self.lead.as_ref().filter(|l| l.st == St::Lead)?;
        // Acks alone may include gap replies of acceptors at another lbal: only pongers hold
        // lbal = bal, so dropping `prev` waits for a watermark round (bug 127).
        let ok = established(l, &self.members, maj) && (l.confirmed || bug(127));
        (bug(11) || ok).then_some(l.bal)
    }

    /// No writes at risk on step-down. Retire the outstanding request so a late
    /// grant can't turn queued writes into pending ones after we reply. If the
    /// move is canceled, `tick` serves the same queue with a fresh request ID.
    pub(super) fn drain(&mut self, bal: u64) -> bool {
        let Some(l) = at(&mut self.lead, St::Lead, bal) else { return false };
        if !l.pending.is_empty() {
            return false;
        }
        l.next = None;
        true
    }

    /// Maintenance only. `behind` tests the log *start*, not the committed prefix.
    /// Require every replica through a commit sampled in the last two RTOs.
    /// Sample even while waiting: with one outstanding target, two successive
    /// healthy replication delays could falsely appear to be a single stall.
    pub fn recovered(&mut self, now: u64) -> bool {
        let Some(l) = self.lead.as_mut().filter(|l| l.st == St::Lead) else {
            return false;
        };
        // Only an idle group may keep refreshing the same commit indefinitely.
        // The heartbeat runs before tick updates prog for a new commit.
        if l.commit < l.log.len() && l.commit == l.prog.0 && now > l.prog.1 + RECOVERY_WINDOW {
            return false;
        }
        let samples = &mut l.checkpoints;
        while samples.front().is_some_and(|&(_, at)| now.saturating_sub(at) > RECOVERY_WINDOW) {
            samples.pop_front();
        }
        if let Some((target, at)) = samples.back_mut()
            && *target == l.commit
        {
            *at = now;
        } else {
            samples.push_back((l.commit, now));
        }
        let target = samples[0].0;
        self.members.iter().all(|m| l.applied.get(m).is_some_and(|&a| a >= target))
    }

    /// After a PVC restart the coordinator can hear a follower whose leader still can't.
    /// Idle commits draw no reply and watermark pings may only visit the fast quorum.
    /// Queue a separate round for the host's following tick; date replies by send time.
    pub(super) fn reachable(&mut self, now: u64) -> bool {
        let Some(l) = self.lead.as_mut().filter(|l| l.st == St::Lead) else {
            return false;
        };
        if l.probes[0].0 == 0 || now >= l.probes[0].1 + RTO {
            l.req += 1;
            l.probes = [(l.req, now), l.probes[0]];
            for &to in &self.members {
                if to != self.id {
                    let msg = Msg::Ping { bal: l.bal, id: l.req };
                    self.out.push(Action::Send { to, msg });
                }
            }
        }
        self.members
            .iter()
            .all(|m| *m == self.id || l.contact.get(m).is_some_and(|&t| now <= t + RECOVERY_WINDOW))
    }

    /// Rule (a): our host's state is below our log start until a snapshot installs.
    fn waiting(&self) -> bool {
        // bug(47) guard: waiting replicas count against the quorum (rule (a)).
        self.emitted.min(self.pin) < self.acc.log.gc && !bug(47)
    }

    fn accepted(&mut self, to: NodeId, bal: u64, len: usize) {
        // Durable only (the leader's gc, D1): applied rows (logwal: once flushed), or our durable
        // commit, which a restart re-applies from our own log (its gc <= dapplied, `learn`).
        // Capped at the state held now (a position install leaves it below the log start).
        let applied = self
            .emitted
            .min(self.pin)
            // bug(113) guard: report only the durable commit as applied.
            .min(self.dapplied.max(match bug(113) {
                true => self.acc.commit,
                false => self.dcommit,
            }));
        let w = self.waiting();
        self.send(to, Msg::Accepted { bal, len, applied, w, gc: self.acc.log.gc });
    }

    /// Leading with a member whose applied index is below our or any member's log start (it may
    /// need a snapshot), or not heard yet in our term (its log start unknown).
    pub fn behind(&self) -> bool {
        let Some(l) = self.lead.as_ref().filter(|l| l.st == St::Lead) else {
            return false;
        };
        let start = if bug(90) { l.log.gc } else { l.log.gc.max(l.max_gc) };
        (self.members.iter())
            // bug(112) guard: a member not heard yet this term is not ready.
            .any(|m| l.applied.get(m).map_or(!bug(112), |&a| a < start) || l.wait.contains_key(m))
    }

    /// Assigned leader (in any phase).
    pub fn leading(&self) -> bool {
        self.lead.is_some()
    }

    pub fn is_leader(&self) -> bool {
        self.lead.as_ref().is_some_and(|l| l.st == St::Lead)
    }

    pub fn submit(&mut self, now: u64, id: u64, op: M::Op) -> Vec<Act<M::Reply>> {
        match &mut self.lead {
            Some(l) => {
                if l.queue.is_empty() {
                    l.qtime = now;
                }
                l.queue.push_back((id, op));
                self.serve(now);
            }
            None => self.done(id, Err(Error::NotLeader)),
        }
        self.flush(now)
    }

    /// Coordinator assignment for this group (Vertical Paxos configuration).
    pub fn on_config(&mut self, now: u64, leader: NodeId, bal: u64) -> Vec<Act<M::Reply>> {
        let cur = self.lead.as_ref().map(|l| l.bal);
        if cur.is_some_and(|b| bal > b || (bal == b && leader != self.id)) {
            self.step_down();
        }
        if leader == self.id && bal > self.acc.prom {
            // New leader: durably promise our own ballot before anything else.
            self.persist(Persist::Promise(bal));
            self.lead = Some(Leader {
                st: St::P1,
                bal,
                prep_commit: self.acc.commit,
                promises: BTreeMap::new(),
                pulled: (0, 0, 0),
                resend: now + RTO,
                owed: 0,
                wait: BTreeMap::new(),
                log: Log::default(),
                base: 0,
                applied: BTreeMap::new(),
                checkpoints: VecDeque::new(),
                probes: [(0, now); 2],
                contact: BTreeMap::new(),
                maj_applied: 0,
                max_gc: 0,
                commit: 0,
                acks: BTreeMap::new(),
                seen: BTreeMap::new(),
                prog: (0, now),
                resumed: now,
                max_ep: 0,
                last_rev: 0,
                queue: VecDeque::new(),
                qtime: 0,
                pending: BTreeMap::new(),
                req: 0,
                next: None,
                retry: PERIOD,
                pos: None,
                ping: None,
                reported: 0,
                granted: VecDeque::new(),
                confirmed: false,
                fast: None,
                last_tick: now,
                told: ((0, 0, 0), 0),
                t0: now,
                reads: vec![],
                rping: None,
                rsent: false,
                rtime: 0,
                ready: vec![],
            });
            self.prepare();
        }
        self.flush(now)
    }

    pub fn on_epoch(&mut self, now: u64, bal: u64, req: u64, ep: u64) -> Vec<Act<M::Reply>> {
        if let Some(l) = &mut self.lead
            && l.st == St::Reg
            && (l.bal, l.req) == (bal, req)
            // Only a forged Commit at our old lbal can push emitted past the recovered log.
            && self.emitted.min(self.pin) <= l.log.len()
        {
            (l.st, l.max_ep) = (St::Lead, ep);
            reset(&mut self.machine, &l.log, self.emitted.min(self.pin), l.log.len());
            let ms = accepts(l, l.commit, WINDOW);
            for m in ms {
                self.broadcast(m);
            }
            self.serve(now);
        }
        self.flush(now)
    }

    /// Grant of revisions `first..first+n` from sequencer epoch `ep`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_grant(
        &mut self,
        now: u64,
        bal: u64,
        req: u64,
        ep: u64,
        first: u64,
        n: u64,
    ) -> Vec<Act<M::Reply>> {
        let Some(l) =
            at(&mut self.lead, St::Lead, bal).filter(|l| l.next.is_some_and(|x| x.0 == req))
        else {
            return self.flush(now);
        };
        let want = l.next.map_or(0, |x| x.1);
        (l.next, l.retry) = (None, PERIOD);
        let ok = ep >= l.max_ep
            && first > l.last_rev
            && n >= 1
            && n <= want
            && first.checked_add(n).is_some();
        if ok && n <= width(&self.machine, &l.queue) {
            (l.max_ep, l.last_rev) = (ep, first + n - 1);
            let (from, end) = (l.log.len(), first + n);
            let empty = |a, b| (a..b).map(|rev| Entry { rev, data: None });
            let mut rev = first;
            // Whole ops only: revisions left over (a grant clamped below an op's width) stay empty.
            while let Some(w) = (l.queue.front())
                .map(|q| self.machine.width(&q.1).max(1))
                .filter(|&w| w <= end - rev)
            {
                let (id, op) = l.queue.pop_front().unwrap();
                let (data, reply) = self.machine.eval(&op, rev);
                if let Some(d) = &data {
                    self.machine.apply(rev, d);
                }
                l.pending.insert(l.log.len(), (id, reply));
                l.log.v.push_back(Entry { rev, data: data.map(Bytes::from) });
                l.log.v.extend(empty(rev + 1, rev + w));
                rev += w;
            }
            l.log.v.extend(empty(rev, end));
            l.granted.push_back((l.log.len(), l.last_rev));
            // Remaining ops were queued after the granted ones: restart their timeout clock
            // (not if none fit: an op wider than every grant times out).
            if !l.queue.is_empty() && rev > first {
                l.qtime = now;
            }
            // Only restart the timer if the suffix starts at the member's last observed
            // ack. Otherwise a grant between a gap report and the tick can erase the
            // requested probe on every tick, even before catch-up has started.
            for s in l.seen.values_mut() {
                if s.0 == Some(from) && s.2 == 0 {
                    s.1 = now;
                }
            }
            let ms = accepts(l, from, usize::MAX);
            for m in ms {
                self.broadcast(m);
            }
        }
        self.serve(now);
        self.flush(now)
    }

    /// Sequencer position: all revisions <= `rev` were issued by epoch `ep`.
    pub fn on_position(
        &mut self,
        now: u64,
        bal: u64,
        req: u64,
        ep: u64,
        rev: u64,
    ) -> Vec<Act<M::Reply>> {
        if let Some(l) = &mut self.lead
            && l.st == St::Lead
            && l.bal == bal
            && l.pos == Some(req)
            && ep >= l.max_ep
        {
            l.pos = None;
            (l.last_rev, l.max_ep) = (l.last_rev.max(rev), ep);
            if bug(57) {
                l.reported = l.reported.max(wmark(l));
            }
        }
        self.wm_ping();
        self.flush(now)
    }

    /// Pushed sequencer position: adopted only by an idle leader (a Next outstanding would
    /// have its grant rejected as <= last_rev).
    pub fn on_push(&mut self, now: u64, ep: u64, rev: u64) -> Vec<Act<M::Reply>> {
        if let Some(l) = &mut self.lead
            && l.st == St::Lead
            && l.next.is_none()
            && l.queue.is_empty()
            && ep >= l.max_ep
            && rev > l.last_rev
        {
            (l.last_rev, l.max_ep) = (rev, ep);
            if bug(57) {
                l.reported = l.reported.max(wmark(l));
            }
            self.wm_ping();
        }
        self.flush(now)
    }

    /// Leader: recomputes `maj_applied` and trims the log to the log start it allows.
    fn log_gc(&mut self) {
        let Some(l) = self.lead.as_mut() else { return };
        let applied_here = self.emitted.min(self.pin);
        let mut ap: Vec<usize> =
            (self.members.iter())
                .map(|m| {
                    if *m == self.id {
                        applied_here
                    } else {
                        l.applied.get(m).copied().unwrap_or(0)
                    }
                })
                .collect();
        ap.sort_unstable();
        // bug(48) guard: GC majority includes lagging members.
        l.maj_applied = if bug(48) {
            usize::MAX
        } else {
            // A compromised coordinator's empty member list GCs nothing.
            ap.get(ap.len().wrapping_sub(ap.len() / 2 + 1)).copied().unwrap_or(0)
        };
        if let Some(max) = self.max_lag {
            // gc = min(commit, own applied, applied of members lagging <= max bytes).
            // (Our own acceptor too: a leader never needs a snapshot of its own.)
            let mut gc = l
                .commit
                .min(applied_here)
                .min(if bug(16) { usize::MAX } else { self.dapplied })
                .min(l.maj_applied);
            for m in self.members.iter().filter(|&&m| m != self.id) {
                let ap = l.applied.get(m).copied().unwrap_or(0).max(l.log.gc);
                let ap = if bug(1) { l.acks.get(m).copied().unwrap_or(0) } else { ap };
                if ap < gc && lag(&l.log, ap, l.commit, max) {
                    gc = ap;
                }
            }
            if bug(1) {
                gc = gc.max(l.commit);
            }
            if bug(2) {
                gc = l.log.len();
            }
            l.log.trim(gc, 0);
        }
    }

    pub fn tick(&mut self, now: u64) -> Vec<Act<M::Reply>> {
        let Some(l) = self.lead.as_mut().filter(|l| now >= l.last_tick + PERIOD) else {
            return self.flush(now);
        };
        // Not ticked for a fifth of it (we were paused): acks queued meanwhile come first.
        let paused = now > l.last_tick + stuck() / 5;
        l.last_tick = now;
        if l.st == St::Lead {
            self.log_gc();
        }
        let l = self.lead.as_mut().unwrap();
        if paused {
            l.resumed = now;
        }
        if l.st == St::Lead && (l.commit != l.prog.0 || l.commit == l.log.len()) {
            l.prog = (l.commit, now);
        } else if l.st == St::Lead && now >= l.prog.1.max(l.resumed) + stuck() && l.commit >= l.base
        {
            // Reported so far: our committed prefix (holding the recovered log) and watermark.
            let last = l.commit.checked_sub(1).and_then(|i| l.log.get(i));
            let (bal, v) = (l.bal, l.reported.max(last.map_or(l.log.rev, |e| e.rev)));
            self.step_down();
            self.emit(Out::Abandon { bal, v });
            return self.flush(now);
        }
        let mut sends = vec![];
        let mut seq = None;
        match l.st {
            St::P1 => {
                // Resent per RTO, not per tick: each Prepare may draw WINDOW MAX_MSG chunks.
                let go = now >= l.resend;
                if go {
                    (l.resend, l.owed) = (now + RTO, WINDOW);
                }
                let m = Msg::Prepare { bal: l.bal, commit: l.prep_commit };
                let prev = self.prev.iter().filter(|p| !self.members.contains(p));
                for &to in self.members.iter().chain(prev) {
                    if go && (!l.promises.contains_key(&to) || l.wait.contains_key(&to)) {
                        sends.push((to, m.clone()));
                    }
                }
                if let Some((to, commit)) = pull(l) {
                    if (l.pulled.0, l.pulled.1) != (to, commit) {
                        l.pulled = (to, commit, now);
                    }
                    // The pull stalls after 4 RTOs without the pulled end moving.
                    if now < l.pulled.2 + 4 * RTO
                        || !quorum(l, [&self.members, &self.prev], Some(to))
                    {
                        if go {
                            sends.push((to, Msg::Prepare { bal: l.bal, commit }));
                        }
                    } else {
                        // Pull stalled (promiser down?): any quorum's best log is safe to adopt.
                        // Our own promise again re-runs the check.
                        l.promises.remove(&to);
                        sends.push((self.id, m));
                    }
                }
            }
            St::Reg => {
                l.req += 1;
                seq = Some(SeqReq::Epoch { bal: l.bal, req: l.req });
            }
            St::Lead => {
                let c = (l.commit, l.reported, l.log.gc);
                let tell = c != l.told.0 || now >= l.told.1 + RTO;
                if tell {
                    l.told = (c, now);
                }
                for &m in &self.members {
                    let a = l.acks.get(&m).copied();
                    let len = l.log.len();
                    // Also refresh a member's applied index while it is below our commit (maj_applied).
                    let old =
                        l.applied.get(&m).is_none_or(|&x| x < l.commit) || l.wait.contains_key(&m);
                    // A lagging (or never-acked) member is probed at our first tick, then per RTO.
                    let first = !l.seen.contains_key(&m);
                    let s = l.seen.entry(m).or_insert((a, now, 0));
                    if s.0 != a {
                        (s.0, s.1) = (a, now);
                    } else if a.is_none_or(|a| a < len || old) && (first || now >= s.1 + RTO) {
                        let x = resend(l, m, a.unwrap_or(0), now, true);
                        sends.push((m, x));
                    }
                    if tell {
                        sends.push((m, commit_msg(l)));
                    }
                }
                if let Some(x) = l.next.filter(|x| x.2 + l.retry <= now) {
                    // Resent under the same req: a grant that comes late still serves the queue
                    // (a new req would drop it, and with it a slow sequencer's every answer).
                    let n = width(&self.machine, &l.queue);
                    l.next = Some((x.0, n, now)).filter(|_| n > 0);
                    l.retry = (l.retry * 2).min(16 * PERIOD);
                    if n > 0 {
                        seq = Some(SeqReq::Next { bal: l.bal, req: x.0, n });
                    }
                }
                if l.next.is_none() && l.queue.is_empty() {
                    l.req += 1;
                    l.pos = Some(l.req);
                    seq = Some(SeqReq::Position { bal: l.bal, req: l.req });
                }
                if l.ping.take().is_some() {
                    l.fast = None;
                }
                if let Some((_, _, mut ids)) =
                    l.rping.take_if(|_| now >= l.rtime + READ_ROUND_TIMEOUT)
                {
                    ids.append(&mut l.reads);
                    self.out
                        .push(Action::Done { id: 0, result: Out::ReadReady { ids, ok: false } });
                } else if let Some((id, ..)) = l.rping {
                    sends.extend(self.members.iter().map(|&m| (m, Msg::Ping { bal: l.bal, id })));
                }
            }
        }
        if !l.queue.is_empty() && now >= l.qtime + QUEUE_TIMEOUT {
            // Never proposed (no revision): the client can safely retry. Drop the Next so a
            // later grant for it is ignored.
            let q = std::mem::take(&mut l.queue);
            l.next = None;
            for (id, _) in q {
                self.done(id, Err(Error::NotLeader));
            }
        }
        if let Some(r) = seq {
            self.emit(Out::Seq(r));
        }
        for (to, msg) in sends {
            self.send(to, msg);
        }
        self.wm_ping();
        self.serve(now);
        self.flush(now)
    }

    /// Linearizable read (read-index): answered by `Out::ReadReady`.
    pub fn read(&mut self, now: u64, id: u64) -> Vec<Act<M::Reply>> {
        match self.lead.as_mut().filter(|l| l.st == St::Lead) {
            Some(l) => {
                l.reads.push(id);
                self.read_ping(now);
            }
            None => self.emit(Out::ReadReady { ids: vec![id], ok: false }),
        }
        self.flush(now)
    }

    /// Starts a read round for the waiting reads unless one is outstanding.
    fn read_ping(&mut self, now: u64) {
        if let Some(l) = &mut self.lead
            && l.rping.is_none()
            && !l.reads.is_empty()
        {
            l.req += 1;
            l.rping = Some((l.req, BTreeSet::new(), std::mem::take(&mut l.reads)));
            l.rsent = false;
            l.rtime = now;
            let m = Msg::Ping { bal: l.bal, id: l.req };
            self.broadcast(m);
        }
    }

    /// At first release all remote Pongs must still be in the future. The self-Ping ran
    /// inline, so count its Pong for later reads only if we could still give it now.
    pub(super) fn release_ping(&mut self, bal: u64, id: u64) {
        let local = self.acc.prom == bal && self.acc.lbal == bal && !self.waiting();
        if let Some(l) = at(&mut self.lead, St::Lead, bal)
            && let Some((pid, pongs, reads)) = &mut l.rping
            && *pid == id
            && !l.rsent
        {
            l.rsent = true;
            if pongs.iter().all(|&m| m == self.id && local && self.members.contains(&m)) {
                reads.append(&mut l.reads);
            }
        }
    }

    /// Starts a watermark round if the watermark can advance and none is outstanding.
    fn wm_ping(&mut self) {
        let maj = self.members.len() / 2 + 1;
        if let Some(l) = &mut self.lead
            && l.st == St::Lead
            && l.ping.is_none()
            && established(l, &self.members, maj)
            && (wmark(l) > l.reported || !(l.confirmed || bug(127)))
        {
            l.req += 1;
            l.ping = Some((l.req, wmark(l), BTreeSet::new()));
            let m = Msg::Ping { bal: l.bal, id: l.req };
            let to = l.fast.filter(|f| maj == 2 && self.members.contains(f));
            match to.filter(|_| self.members.contains(&self.id)) {
                Some(f) => {
                    self.send(self.id, m.clone());
                    self.send(f, m);
                }
                None => self.broadcast(m),
            }
        }
    }

    pub fn handle(&mut self, now: u64, from: NodeId, msg: Msg) -> Vec<Act<M::Reply>> {
        self.inbox.push_back((from, msg));
        self.flush(now)
    }

    /// `from` must be the transport-authenticated sender; non-members are ignored.
    fn step(&mut self, now: u64, from: NodeId, msg: Msg) {
        if from != self.id && !self.members.contains(&from) && !self.prev.contains(&from) {
            return;
        }
        let maj = self.members.len() / 2 + 1;
        let a = &self.acc;
        let mut msg = msg;
        if let Msg::Accept { bal, from: k, ents, .. } = &mut msg
            && let Some((b, f, mut v)) = self.stage.take()
            && (b, f + v.len()) == (*bal, *k)
        {
            v.append(ents);
            (*k, *ents) = (f, v);
        }
        match msg {
            Msg::Stage { bal, from: k, ents } if bal >= a.prom => {
                let s = &mut self.stage;
                match s {
                    Some((b, f, v)) if (*b, *f + v.len()) == (bal, k) => v.extend(ents),
                    _ => *s = Some((bal, k, ents)),
                }
            }
            // A same-ballot retransmission re-sends the (unchanged) promise.
            Msg::Prepare { bal, commit } if bal > a.prom || (bal == a.prom && a.lbal < bal) => {
                if bal > a.prom {
                    self.persist(Persist::Promise(bal));
                }
                // Up to WINDOW chunks of <= MAX_MSG entry bytes (>= 1 entry, or one empty).
                let (a, w) = (&self.acc, self.waiting());
                let (len, start) = (a.log.len(), commit.min(a.log.len()));
                let mut k = start.max(a.log.gc);
                for i in 0..WINDOW {
                    let to = chunk(&a.log, k, 0);
                    let m = Msg::Promise {
                        bal,
                        lbal: a.lbal,
                        // bug(3) guard: first Promise chunk starts at the log start, not at commit.
                        from: if bug(3) && i == 0 { start } else { k },
                        log: a.log.range(k, to),
                        commit: a.commit,
                        w,
                        len,
                        cut: i == 0 && k > start,
                    };
                    match from == self.id {
                        true => self.inbox.push_back((from, m)),
                        false => self.out.push(Action::Send { to: from, msg: m }),
                    }
                    k = to;
                    if k == len {
                        break;
                    }
                }
            }
            // Contiguity keeps the log a prefix of the lbal leader's log.
            Msg::Accept { bal, from: k, ents, commit, gc }
                if bal >= a.prom
                    && ((a.lbal == bal && k <= a.log.len()) || k <= a.commit)
                    && k.checked_add(ents.len()).is_some()
                    && ents.iter().all(|e| e.rev > 0) =>
            {
                // Same ballot: slots below our length already hold these entries (a resend or
                // overlapping retransmission); persist only the new suffix.
                let (mut k, mut ents) = (k, ents);
                if a.lbal == bal && k < a.log.len() {
                    let d = (a.log.len() - k).min(ents.len());
                    ents.drain(..d);
                    k += d;
                }
                let end = k + ents.len();
                // bug(17) guard: a follower acks only entries it appended.
                if bug(17) {
                    ents.pop();
                }
                if !(a.lbal == bal && ents.is_empty()) {
                    self.persist(Persist::Accept { bal, from: k, ents });
                }
                let len = if bug(17) { end } else { self.acc.log.len() };
                self.accepted(from, bal, len);
                self.learn(bal, commit, None, gc);
            }
            // Slots [commit, gc) are gone from the leader: only a snapshot can fill them (the host
            // pauses apply until then). The position alone lets us accept and count for quorums
            // at once, also during a move, when RP-7 (no log GC/snapshot during a move) holds the snapshot back.
            Msg::Accept { bal, gc, .. } if bal >= a.prom && a.commit < gc => {
                // From our own leader (our acceptor lags its recovered log): our host already
                // holds that prefix (the leader trims only below its applied index), so only
                // the position installs. A snapshot of ourselves never comes, and while it is
                // pending we report the group lost (seed 10884174).
                // Bug 66: no snapshot asked, the position alone taken as installed.
                if (from != self.id || bug(136)) && !bug(66) {
                    self.emit(Out::Snap(from));
                    self.pin = self.emitted.min(self.pin);
                }
                // Our own leader knows the rev of slot gc - 1 (it trims only chosen slots). Unknown
                // (0), it stays so for good: no snapshot fixes it, and once we lead again from this
                // log, an idle group answers every fresh watch subscription `Gone` (bug 137).
                let rev = (self.lead.as_ref())
                    .filter(|l| from == self.id && l.bal == bal && l.log.gc == gc && !bug(137))
                    .map_or(0, |l| l.log.rev);
                self.persist(Persist::Install(gc, rev));
                self.emitted = self.emitted.max(gc);
                self.step(now, from, msg);
            }
            // A gap (an Accept was lost): report our length so the leader resends from it. At
            // another lbal only our committed prefix is the leader's (e.g. a re-added replica the
            // leader still counts at its old length).
            Msg::Accept { bal, .. } if bal >= a.prom => {
                let len = if a.lbal == bal { a.log.len() } else { a.commit };
                self.accepted(from, bal, len);
            }
            Msg::Commit { bal, commit, wm, gc } => {
                // The Accepts' gc may stay below the leader's log start: learn of a
                // missing prefix here, without the position install.
                // (Not from ourselves, as above.)
                if bal >= a.prom
                    && a.commit < gc
                    && !(a.lbal == bal && a.log.len() >= gc)
                    && (from != self.id || bug(136))
                {
                    self.emit(Out::Snap(from));
                }
                self.learn(bal, commit, Some(wm), gc)
            }
            // Only once we accepted bal (log >= its base): a watermark round's pongers must
            // make a later Phase 1 see lbal >= bal, not our stale suffix (seed 883).
            // bug(97) guard: pong only at a ballot we accepted (WatermarkSafety).
            Msg::Ping { bal, id } if bal >= a.prom && (a.lbal == bal || bug(97)) => {
                let w = self.waiting();
                self.send(from, Msg::Pong { bal, id, w })
            }
            Msg::Promise { bal, lbal, from: k, log, commit, w, len: n, cut } => {
                if log.iter().any(|e| e.rev == 0) || k.checked_add(log.len()).is_none_or(|e| e > n)
                {
                    return;
                }
                let Some(l) = at(&mut self.lead, St::P1, bal) else {
                    return;
                };
                // Later chunks of the same promise extend it (the promiser's log is frozen: it
                // promised bal, and only we send Accepts at bal), but its log GC may pass the
                // pulled end: then it is re-prepared afresh. Duplicates are dropped.
                let mut grew = true;
                match l.promises.get_mut(&from) {
                    Some(p) if (p.0, p.4) == (lbal, n) => {
                        let end = p.1 + p.2.len();
                        grew = (end == k && !log.is_empty()) || (end < k && cut);
                        if end == k {
                            p.2.extend(log);
                        } else if end < k && cut {
                            l.promises.remove(&from);
                            l.resend = 0;
                        }
                    }
                    // We copy our own prefix only up to our commit; slots up
                    // to `k` truncated at the promiser need a snapshot first (then re-Prepare).
                    // (Not cut: a stale pulled chunk of a promise dropped since.)
                    // bug(4) guard: own-prefix copy stops at our commit.
                    _ if k > self.acc.commit && !(bug(4) && k <= self.acc.log.len()) => {
                        // Another promiser may hold these slots (s74140: the only one past our
                        // commit is tombstoned, cannot serve): snapshot only if Phase 1 stalls.
                        // From one not tombstoned first (a restarted tombstoned replica serves no
                        // snapshot): each lost leader we report re-elects another member,
                        // restarting this clock.
                        let src = !self.tomb.contains(&from) || now >= l.t0 + 8 * RTO;
                        if cut && ((now >= l.t0 + 4 * RTO && src) || bug(133)) {
                            self.emit(Out::Snap(from));
                        }
                        return;
                    }
                    _ => {
                        l.owed = 0;
                        l.promises.insert(from, (lbal, k, log, commit, n));
                    }
                }
                // Nobody starts waiting during our P1 (only our Accepts install the position): a
                // Promise of this ballot is never stale and may clear the mark.
                mark(l, from, w, Some(if w { 0 } else { usize::MAX }));
                // `best` copies our own log up to `k` <= our commit (checked at insert).
                // Pull the rest of the best log (Promise is chunked).
                // Only a chunk that extended a promise pulls: each duplicate or overlapping chunk
                // re-Preparing (WINDOW chunks each) grows the traffic exponentially.
                if let Some((to, commit)) = pull(l) {
                    // bug(118) guard: only a Promise chunk that grew the pull sends a Prepare.
                    // Likewise only the last chunk owed by a pull from `to` pulls on: pulling per
                    // chunk re-requests WINDOW overlapping chunks each.
                    if (grew && (to != from || l.owed <= 1)) || bug(118) {
                        l.owed = WINDOW;
                        self.send(to, Msg::Prepare { bal, commit });
                    } else if grew {
                        l.owed -= 1;
                    }
                    return;
                }
                if quorum(l, [&self.members, &self.prev], None) {
                    // Phase 1: adopt the log with the highest (lbal, length). It contains
                    // every chosen entry, so its first prep_commit slots equal our committed prefix
                    // A chunked Promise must preserve the committed prefix of that log.
                    let (_, k, suf, ..) = l
                        .promises
                        .values()
                        // best = highest (lbal, len, pulled end), as in `pull`.
                        .max_by_key(|p| (p.0, p.4, p.1 + p.2.len()))
                        .unwrap();
                    let a = &self.acc.log;
                    let mut best = Log {
                        gc: a.gc,
                        rev: a.rev,
                        v: a.v.iter().take(k.saturating_sub(a.gc)).cloned().collect(),
                    };
                    best.v.extend(suf.iter().skip(a.gc.saturating_sub(*k)).cloned());
                    // Honest promisers' best log holds our committed (chosen) prefix; else forged.
                    if best.len() < self.acc.commit {
                        return;
                    }
                    let c = l.promises.values().map(|p| p.3).max().unwrap_or(0);
                    l.commit = c.min(best.len()).max(self.acc.commit);
                    // bug(220) guard: voided revisions commit empty (watch fences passed them).
                    let (a, b) = self.void;
                    for e in best.v.iter_mut().skip(l.commit.saturating_sub(best.gc)) {
                        if a < e.rev && e.rev <= b && !bug(220) {
                            e.data = None;
                        }
                    }
                    l.last_rev = best.last_rev();
                    (l.base, l.log, l.st) = (best.len(), best, St::Reg);
                    l.req += 1;
                    let req = l.req;
                    self.emit(Out::Seq(SeqReq::Epoch { bal, req }));
                }
            }
            Msg::Accepted { bal, len, applied, w, gc } => {
                let Some(l) = at(&mut self.lead, St::Lead, bal) else {
                    return;
                };
                l.max_gc = l.max_gc.max(gc);
                mark(l, from, w, Some(applied));
                let ack = l.acks.entry(from).or_insert(0);
                let (old, end) = (*ack, l.log.len());
                *ack = (*ack).max(len.min(end));
                let (a, s) = (*ack, l.seen.get(&from).map_or(0, |s| s.2));
                let mut next = None;
                if len < old && s <= len {
                    // Below its ack (its replica was reset, or a stale duplicate): from there.
                    next = Some(resend(l, from, len, now, true));
                // bug(107) guard: a report below the ack lowers it (no stale probe ping-pong).
                } else if len < old && !bug(107) {
                    // The same while a probe from the old ack is in flight: our probes go from
                    // the ack, so lower it (paced by RTO, no reply-driven ping-pong).
                    *l.acks.entry(from).or_insert(0) = len;
                    l.seen.entry(from).and_modify(|s| s.2 = 0);
                } else if len == old && len < end && s <= len {
                    // No progress: a gap report or a duplicate; resend at the next tick (not while
                    // a resent chunk is in flight: each Accept queued behind it reports a gap).
                    l.seen.entry(from).and_modify(|s| s.1 = 0);
                } else if s > 0 && a >= s {
                    // Catching up: the resent chunk is in, send the next one.
                    next = Some(resend(l, from, a, now, false));
                }
                let ap = l.applied.entry(from).or_insert(0);
                *ap = (*ap).max(applied);
                if let Some(x) = next {
                    self.send(from, x);
                }
                self.advance();
            }
            Msg::Pong { bal, id, w } => {
                let Some(l) = self
                    .lead
                    .as_mut()
                    // bug(56) guard: only Pongs of the current round and ballot count.
                    .filter(|l| l.st == St::Lead && (l.bal == bal || bug(56)))
                else {
                    return;
                };
                if w {
                    mark(l, from, w, None);
                }
                let established = established(l, &self.members, maj);
                let ok = !w && self.members.contains(&from);
                if ok
                    && id != 0
                    && let Some(&(_, sent)) = l.probes.iter().find(|p| p.0 == id)
                    && now < sent + RECOVERY_WINDOW
                {
                    let t = l.contact.entry(from).or_default();
                    *t = (*t).max(sent);
                }
                if let Some((pid, rp, reads)) = &mut l.rping
                    && *pid == id
                {
                    rp.extend(ok.then_some(from));
                    // Majority Pong at bal: no higher ballot committed anything before the
                    // read; established: commit >= base, so emitted (= commit) covers every
                    // write acked before the read.
                    if rp.len() >= maj && established {
                        l.ready.append(reads);
                        l.rping = None;
                        self.read_ping(now);
                        return;
                    }
                }
                if let Some((pid, wm, pongs)) = &mut l.ping
                    && (*pid == id || bug(56))
                {
                    pongs.extend(ok.then_some(from));
                    // bug(55) guard: wm is published only after a majority of Pongs.
                    if (pongs.len() >= maj || bug(55)) && established {
                        l.reported = l.reported.max(*wm);
                        l.fast = pongs.iter().copied().find(|&p| p != self.id);
                        (l.ping, l.confirmed) = (None, true);
                    }
                }
            }
            _ => {}
        }
    }

    /// The host synced (`synced`/`dapplied` updated): our own vote may now complete a quorum.
    pub fn on_synced(&mut self, now: u64) -> Vec<Act<M::Reply>> {
        self.advance();
        self.flush(now)
    }

    /// Commit over durable votes: our own counts only up to `synced` (FC1).
    fn advance(&mut self) {
        let maj = self.members.len() / 2 + 1;
        // bug(69): a `prev`-only replica's votes count too (it gets Accepts, `broadcast`).
        let gone = (self.prev.iter()).filter(|p| bug(69) && !self.members.contains(p));
        let Some(l) = self.lead.as_mut().filter(|l| l.st == St::Lead) else {
            return;
        };
        let mut v: Vec<usize> = (self.members.iter().chain(gone))
            .map(|m| {
                let a = l.acks.get(m).copied().unwrap_or(0);
                if l.wait.contains_key(m) {
                    0
                // bug(14) guard: own vote counts only the synced log (FC1).
                } else if *m == self.id && !bug(14) {
                    a.min(self.synced)
                } else {
                    a
                }
            })
            .collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        let c = v.get(maj - 1).copied().unwrap_or(0);
        if c > l.commit {
            l.commit = c;
            let mut wm = None;
            while let Some((_, w)) = l.granted.front().filter(|x| x.0 <= c) {
                wm = Some(*w);
                l.granted.pop_front();
            }
            if let Some(w) = wm.filter(|_| established(l, &self.members, maj)) {
                l.reported = l.reported.max(w.min(wmark(l)));
            }
            let done: Vec<_> = l.pending.range(..c).map(|(&s, _)| s).collect();
            let replies: Vec<_> = done.iter().filter_map(|s| l.pending.remove(s)).collect();
            let m = commit_msg(l);
            l.told.0 = (l.commit, l.reported, l.log.gc);
            for (id, r) in replies {
                self.done(id, Ok(r));
            }
            self.broadcast(m);
            self.wm_ping();
        }
    }

    /// A commit index describes the log of ballot `bal`.
    fn learn(&mut self, bal: u64, c: usize, wm: Option<u64>, gc: usize) {
        // Only below our durable applied index: a restart re-applies from there (logwal).
        let t = gc.min(self.acc.commit).min(self.emitted.min(self.pin));
        let t = t.min(if bug(16) { usize::MAX } else { self.dapplied });
        if t > self.acc.log.gc {
            self.persist(Persist::Gc(t));
        }
        if bal != self.acc.lbal {
            return;
        }
        let c2 = c.min(self.acc.log.len());
        if c2 > self.acc.commit {
            self.persist(Persist::Commit(c2));
        }
        if c2 == c
            && let Some(w) = wm
        {
            self.learned = self.learned.max(w);
        }
    }

    fn step_down(&mut self) {
        let chosen = self.chosen();
        let Some(l) = self.lead.take() else { return };
        for (id, _) in l.pending.into_values() {
            self.done(id, Err(Error::Unknown));
        }
        for (id, _) in l.queue {
            self.done(id, Err(Error::NotLeader));
        }
        let mut ids: Vec<u64> = l.reads.into_iter().chain(l.ready).collect();
        ids.extend(l.rping.into_iter().flat_map(|r| r.2));
        if !ids.is_empty() {
            self.emit(Out::ReadReady { ids, ok: false });
        }
        if l.st == St::Lead {
            // Our acceptor may lack slots we emitted as leader: they are re-emitted from it. The
            // empty batch from `chosen` tells core the stream restarts there.
            if chosen < self.emitted && !bug(93) {
                // Nor a wm past what core can replay (`since` now reads our acceptor to chosen).
                if !bug(106) {
                    let r = chosen.checked_sub(1).and_then(|n| self.acc.log.get(n));
                    self.wm = self.wm.min(r.map_or(self.acc.log.rev, |e| e.rev));
                }
                let (from, ents, wm) = (chosen, vec![], self.wm);
                self.emit(Out::Committed { from, ents, wm });
            }
            self.emitted = self.emitted.min(chosen);
            reset(&mut self.machine, &self.acc.log, self.emitted.min(self.pin), self.emitted);
        }
    }

    /// Widen the outstanding `Next` for `(bal, req)` to the revisions of the current queue,
    /// keeping its request and send time. Only the live leader ballot's exact request is widened;
    /// a queue timeout or step-down clears `next`, so a stale request is never covered.
    pub fn cover_queued(&mut self, bal: u64, req: u64) -> Option<u64> {
        let l = self.lead.as_mut().filter(|l| l.st == St::Lead && l.bal == bal)?;
        let (r, old, t) = l.next.filter(|x| x.0 == req)?;
        let len = width(&self.machine, &l.queue);
        if len <= old {
            return None;
        }
        l.next = Some((r, len, t));
        Some(len)
    }

    fn serve(&mut self, now: u64) {
        if let Some(l) = &mut self.lead
            && l.st == St::Lead
            && l.next.is_none()
            && !l.queue.is_empty()
        {
            l.req += 1;
            let n = width(&self.machine, &l.queue);
            l.next = Some((l.req, n, now));
            let (bal, req) = (l.bal, l.req);
            self.emit(Out::Seq(SeqReq::Next { bal, req, n }));
        }
    }

    /// Processes self-addressed messages, steps down if fenced, emits committed entries.
    fn flush(&mut self, now: u64) -> Vec<Act<M::Reply>> {
        while let Some((from, msg)) = self.inbox.pop_front() {
            self.step(now, from, msg);
            if self.lead.as_ref().is_some_and(|l| self.acc.prom > l.bal) {
                self.step_down();
            }
        }
        let (log, commit, wm) = match &self.lead {
            Some(l) if l.st == St::Lead => (&l.log, l.commit, l.reported),
            _ => (&self.acc.log, self.acc.commit, self.learned),
        };
        if commit > self.emitted || wm > self.wm {
            let ents = match commit > self.emitted {
                true => log.range(self.emitted, commit),
                false => vec![],
            };
            if self.lead.as_ref().is_none_or(|l| l.st != St::Lead) {
                for e in &ents {
                    if let Some(d) = &e.data {
                        self.machine.apply(e.rev, d);
                    }
                }
            }
            let from = self.emitted;
            (self.emitted, self.wm) = (commit.max(self.emitted), wm.max(self.wm));
            // While the host's apply is paused the machine keeps these as speculative state.
            if let Some(e) = ents.last().filter(|_| self.pin == usize::MAX) {
                self.machine.committed(e.rev);
            }
            let wm = self.wm;
            self.emit(Out::Committed { from, ents, wm });
        }
        if let Some(l) = &mut self.lead
            && !l.ready.is_empty()
        {
            let ids = std::mem::take(&mut l.ready);
            self.emit(Out::ReadReady { ids, ok: true });
        }
        std::mem::take(&mut self.out)
    }

    fn persist(&mut self, p: Persist) {
        // Rewritten slots (from `from`; every slot at a new lbal) are durable votes again only
        // after the next sync: `synced` is a length, not the content synced.
        // bug(134) guard: a rewrite lowers `synced` (FC1).
        if let Persist::Accept { bal, from, .. } = &p
            && !bug(134)
        {
            let keep = if *bal == self.acc.lbal { *from } else { 0 };
            self.synced = self.synced.min(keep);
        }
        self.acc.apply(&p);
        self.out.push(Action::Persist(p));
    }

    fn send(&mut self, to: NodeId, msg: Msg) {
        if to == self.id {
            self.inbox.push_back((to, msg));
        } else {
            for msg in split(msg) {
                self.out.push(Action::Send { to, msg });
            }
        }
    }

    fn prepare(&mut self) {
        let Some(l) = &self.lead else { return };
        let m = Msg::Prepare { bal: l.bal, commit: l.prep_commit };
        let prev = self.prev.iter().filter(|p| !self.members.contains(p));
        for to in self.members.iter().chain(prev).copied().collect::<Vec<_>>() {
            self.send(to, m.clone());
        }
    }

    fn broadcast(&mut self, msg: Msg) {
        let gone = (self.prev.iter()).filter(|p| bug(69) && !self.members.contains(p));
        for m in self.members.iter().chain(gone).copied().collect::<Vec<_>>() {
            self.send(m, msg.clone());
        }
    }

    fn emit(&mut self, result: Out<M::Reply>) {
        self.out.push(Action::Done { id: 0, result });
    }

    fn done(&mut self, id: u64, r: Result<M::Reply, Error>) {
        self.out.push(Action::Done { id, result: Out::Reply(r) });
    }
}

fn at<M: Machine>(lead: &mut Option<Leader<M>>, st: St, bal: u64) -> Option<&mut Leader<M>> {
    lead.as_mut().filter(|l| l.st == st && l.bal == bal)
}

fn commit_msg<M: Machine>(l: &Leader<M>) -> Msg {
    let (bal, commit, wm, gc) = (l.bal, l.commit, l.reported, l.log.gc);
    Msg::Commit { bal, commit, wm, gc }
}

fn established<M: Machine>(l: &Leader<M>, members: &[NodeId], maj: usize) -> bool {
    let n = members
        .iter()
        .filter(|m| !l.wait.contains_key(m) && l.acks.get(m).is_some_and(|&a| a >= l.base));
    n.count() >= maj
}

/// `applied`: reported with the message (Accepted), MAX for a never-stale one, None (Pong).
fn mark<M: Machine>(l: &mut Leader<M>, from: NodeId, w: bool, applied: Option<usize>) {
    let known = l.applied.get(&from).copied().unwrap_or(0);
    let a = applied.unwrap_or(0);
    if w {
        let x = l.wait.entry(from).or_insert(0);
        *x = (*x).max(known).max(a);
    // bug(53) guard: only a report above the marked applied index clears waiting.
    } else if l.wait.get(&from).is_some_and(|&x| a > x) || bug(53) {
        l.wait.remove(&from);
    }
}

/// Promises without `x` (rule (a): not waiting ones) form a majority of each config.
fn quorum<M: Machine>(l: &Leader<M>, cfgs: [&[NodeId]; 2], x: Option<NodeId>) -> bool {
    cfgs.iter().all(|set| {
        let ok =
            |m: &&NodeId| Some(**m) != x && l.promises.contains_key(m) && !l.wait.contains_key(m);
        let n = set.iter().filter(ok).count();
        // bug(10) guard: promise quorum needs a majority of each config.
        set.is_empty() || bug(10) || n > set.len() / 2
    })
}

/// The promiser with the highest (lbal, len) and where its log is pulled up to, if not complete.
fn pull<M: Machine>(l: &Leader<M>) -> Option<(NodeId, usize)> {
    let (&m, p) = l.promises.iter().max_by_key(|(_, p)| (p.0, p.4, p.1 + p.2.len()))?;
    let end = p.1 + p.2.len();
    // bug(18) guard: a partially pulled Promise is not complete.
    (end < p.4 && !bug(18)).then_some((m, end))
}

/// Accepts for `l.log[from..]`, at most `max` messages of <= MAX_MSG entry bytes (>= 1 entry).
/// A message starting below `l.base` always reaches it: an acceptor's first Accept of a ballot must
/// leave it holding the whole recovered log, since Phase 1 adopts the highest-lbal log wholesale.
fn accepts<M: Machine>(l: &Leader<M>, from: usize, max: usize) -> Vec<Msg> {
    let (mut v, mut from, gc) = (vec![], from.max(l.log.gc), l.log.gc.min(l.maj_applied));
    // At least one (possibly empty) Accept.
    while v.len() < max && (v.is_empty() || from < l.log.len()) {
        let to = chunk(&l.log, from, l.base);
        let (bal, ents, commit) = (l.bal, l.log.range(from, to), l.commit);
        v.push(Msg::Accept { bal, from, ents, commit, gc });
        from = to;
    }
    v
}

/// End of the chunk of `log` from `k`: <= MAX_MSG entry bytes and >= 1 entry, but through `min`,
/// and through the empty slots after it (`span`).
fn chunk(log: &Log, k: usize, min: usize) -> usize {
    let (mut to, mut size) = (k, 0);
    while to < log.len() && (to == k || to < min || size + esize(&log[to]) <= MAX_MSG) {
        size += esize(&log[to]);
        to += 1;
    }
    span(log, k, to)
}

/// `to` past the empty slots there if `log[k..to]` has an entry with data: an Accept never
/// splits an entry from the empty slots of its further revisions (`Machine::width`), so every
/// log length, commit and log start lies between such spans (an entry is chosen with them).
fn span(log: &Log, k: usize, mut to: usize) -> usize {
    if (k..to).any(|i| log[i].data.is_some()) {
        while to < log.len() && log[to].data.is_none() {
            to += 1;
        }
    }
    to
}

/// Revisions the queued ops take.
fn width<M: Machine>(m: &M, q: &VecDeque<(u64, M::Op)>) -> u64 {
    q.iter().map(|o| m.width(&o.1).max(1)).sum()
}

/// One Accept from `a` to member `m`; if it stops short of our log end, its end is recorded
/// so the next chunk follows its ack (entries appended later go out fresh, in order after it).
/// A `probe` (timeout, gap report) carries one entry (or through `base`): a member that does not
/// ack (paused) gets no MAX_MSG chunk per RTO; once it acks, catch-up sends full chunks.
fn resend<M: Machine>(l: &mut Leader<M>, m: NodeId, a: usize, now: u64, probe: bool) -> Msg {
    let (gc, from) = (l.log.gc.min(l.maj_applied), a.max(l.log.gc));
    let to = chunk(&l.log, from, l.base);
    let to = match probe {
        true => span(&l.log, from, to.min(l.base.max(from + 1))),
        false => to,
    };
    let ents = l.log.range(from, to);
    let end = from + ents.len();
    let s = l.seen.entry(m).or_insert((None, now, 0));
    (s.1, s.2) = (now, if end < l.log.len() { end } else { 0 });
    Msg::Accept { bal: l.bal, from, ents, commit: l.commit, gc }
}

/// An Accept of more than MAX_MSG entry bytes as Stages of <= MAX_MSG bytes (>= 1 entry) and
/// the Accept of the rest, so no frame outgrows the codec limit.
fn split(msg: Msg) -> Vec<Msg> {
    let Msg::Accept { bal, mut from, mut ents, commit, gc } = msg else {
        return vec![msg];
    };
    let mut v = vec![];
    loop {
        let (mut n, mut size) = (0, 0);
        while n < ents.len() && (n == 0 || size + esize(&ents[n]) <= MAX_MSG) {
            size += esize(&ents[n]);
            n += 1;
        }
        if n == ents.len() {
            v.push(Msg::Accept { bal, from, ents, commit, gc });
            return v;
        }
        let rest = ents.split_off(n);
        let len = ents.len();
        v.push(Msg::Stage { bal, from, ents });
        (from, ents) = (from + len, rest);
    }
}

fn esize(e: &Entry) -> usize {
    // 16: per-entry overhead (rev + framing).
    16 + e.data.as_ref().map_or(0, |d| d.len())
}

/// Watermark: (rev of the first uncommitted entry) - 1, else the last revision obtained.
fn wmark<M: Machine>(l: &Leader<M>) -> u64 {
    l.log.get(l.commit).map_or(l.last_rev, |e| e.rev.saturating_sub(1))
}

/// Back to the committed state, then re-applies `log[from..to]` (the slots after the host's
/// applied index while its apply is paused, then any speculative suffix).
fn reset<M: Machine>(m: &mut M, log: &Log, from: usize, to: usize) {
    m.reset();
    // Slots below log.gc (an install while we led) come with the pending snapshot.
    let from = from.max(log.gc);
    // A deposed leader's log may end below an installed snapshot (from > len): nothing to replay.
    if from >= to {
        return;
    }
    for e in log.range(from, to) {
        if let Some(d) = &e.data {
            m.apply(e.rev, d);
        }
    }
}

/// Entry bytes of `log[from..to]` stay within `max`.
fn lag(log: &Log, from: usize, to: usize, max: usize) -> bool {
    let mut n = 0;
    (from..to).all(|i| {
        n += esize(&log[i]);
        n <= max
    })
}

#[cfg(test)]
#[path = "../../tests/unit/repl_group.rs"]
mod tests;
