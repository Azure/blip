//! Coordinator: the cluster register (CASPaxos over `ClusterState` JSON) plus the sequencer and
//! the single decider (the primary = `seq.owner`). Sans-IO: drivers execute the returned
//! actions in order.

use super::bug;
use super::register::{self, Acceptor, Change, Node, UNKNOWN};
use super::{Action, NodeId, Rng};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Act = Action<Msg, Acceptor, ()>;

/// Primary -> coordinators State heartbeat period; also the decision period.
pub const PING: u64 = 50;
/// Leave four decision ticks between cells starting routine snapshot transfers.
const COPY_SPACING: u64 = 4 * PING;
/// A non-primary takes over after the primary is silent for `PRIMARY_TIMEOUT..2*PRIMARY_TIMEOUT`.
pub const PRIMARY_TIMEOUT: u64 = 500;
/// A group leader is replaced after its node missed heartbeats for this long.
pub const LEADER_TIMEOUT: u64 = 1000;
pub const NO_OWNER: NodeId = NodeId::MAX;
/// An `Add` id may not jump further than this above the current maximum (id space is never reused).
const MAX_ID_GAP: NodeId = 1_000_000;
/// A group whose watch watermark has not risen for this long, its leadership moved since its
/// last grant, is skipped (`Group::skip`).
pub const SKIP_AFTER: u64 = 5000;
#[cfg(test)]
thread_local!(/// `SKIP_AFTER` in DSTs whose partitions are to skip groups.
    pub static SKIP: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) });

fn skip_after() -> u64 {
    #[cfg(test)]
    return SKIP.get().unwrap_or(SKIP_AFTER);
    #[cfg(not(test))]
    SKIP_AFTER
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub members: Vec<NodeId>,
    /// Previous members while a membership change is in progress (empty = stable): the leader's
    /// Phase 1 needs a majority of both.
    #[serde(default)]
    pub prev: Vec<NodeId>,
    /// Members added by a reconfig that have not installed their join snapshot yet (a split
    /// copies them): a fresh slot of a listed node starts from a snapshot, else empty.
    #[serde(default)]
    pub new: Vec<NodeId>,
    pub leader: NodeId,
    pub bal: u64,
    /// Placement: the group's core is `home % cores` (a split copies its parent's).
    pub home: u32,
    /// Revisions `(a, b]` voided when a leader gave up (`group::Out::Abandon`; (0, 0): none):
    /// no leader commits data there, until one at this ballot or later is established.
    #[serde(default)]
    pub void: (u64, u64),
    /// Skipped while down, with revisions maybe committed that no watch stream has (its leader
    /// went down with writes in flight): watch streams take it as complete through `.0`
    /// (0: none, renewed each second) and hold there. Once its watermark passes `.0`, `.1` =
    /// `.0` + 1: every watch checks what the group committed where streams skipped (`lo`);
    /// without a `lo`, watches from below `.1` end (410).
    #[serde(default)]
    pub skip: (u64, u64),
    /// No stream skipped the group's events at or below it (0: unknown): a stream takes the skip
    /// once it has the group through `lo` (lowered while skipped to a stream reporting less).
    /// A watch from before the skip cleared (or resuming from within it) then ends only if the
    /// group committed in `(lo, skip]` what it would see. Cleared by a repartition (keys move).
    #[serde(default)]
    pub lo: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
/// `ep`: sequencer epoch; `owner`: coordinator serving it; `res`: highest rev reserved (durable).
pub struct Seq {
    pub ep: u64,
    pub owner: NodeId,
    pub res: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub addr: String,
    /// Admin-removed: replaced in every group, then kept as a tombstone so the id is never
    /// reused (a wiped node rejoins under a new id).
    pub dead: bool,
    /// Data-dir nonce of its first heartbeat: another one means wiped in place (tombstoned).
    #[serde(default)]
    pub nonce: u64,
    /// Losing groups of the live move whose Seal this member has not reported (admin-visible:
    /// a stuck move names the node it waits for).
    #[serde(default)]
    pub owes: Vec<u32>,
}

pub type Ranges = Vec<(u64, u32)>;

/// Topology epoch: `ranges` = sorted `(hash_lo, group)`, `ranges[0].0 == 0`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Epoch {
    pub e: u64,
    pub ranges: Ranges,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClusterState {
    pub version: u64,
    pub nodes: BTreeMap<NodeId, NodeInfo>,
    pub groups: Vec<Group>,
    pub seq: Seq,
    /// Oldest cache watermarks acceptable for a new create: [local, platform].
    /// Independent clocks, so advance each component separately.
    pub cut: [u64; 2],
    /// One epoch, or two while a move is in progress.
    pub topo: Vec<Epoch>,
}

pub fn owner(r: &[(u64, u32)], h: u64) -> u32 {
    r.get(r.partition_point(|x| x.0 <= h).saturating_sub(1)).map_or(0, |x| x.1)
}

/// `(old, new)` owners of every hash range that changes from `a` to `b`.
pub fn changed(a: &[(u64, u32)], b: &[(u64, u32)]) -> Vec<(u32, u32)> {
    let mut v: Vec<_> = (a.iter().chain(b).map(|x| (owner(a, x.0), owner(b, x.0))))
        .filter(|(o, n)| o != n)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub(crate) fn moving(topo: &[Epoch]) -> Vec<(u32, u32)> {
    match topo {
        [a, b] => changed(&a.ranges, &b.ranges),
        _ => vec![],
    }
}

/// Both owners of each changed range belong to the same placement component. Start
/// each traversal at the lowest remaining group and remove each adjacency list once.
fn move_roots(pairs: &[(u32, u32)]) -> BTreeMap<u32, u32> {
    // A split or simple merge needs no adjacency lists.
    if let &[(o, n)] = pairs {
        let root = o.min(n);
        return BTreeMap::from([(o, root), (n, root)]);
    }
    let mut edges = BTreeMap::<_, Vec<_>>::new();
    for &(o, n) in pairs {
        edges.entry(o).or_default().push(n);
        edges.entry(n).or_default().push(o);
    }
    let mut roots = BTreeMap::new();
    while let Some((root, mut pending)) = edges.pop_first() {
        roots.insert(root, root);
        while let Some(g) = pending.pop() {
            if let Some(neighbors) = edges.remove(&g) {
                roots.insert(g, root);
                pending.extend(neighbors);
            }
        }
    }
    roots
}

/// A replacement covers the groups in ascending order, but its seal and snapshot
/// evidence is for the original directed pairs, not the edges to the root.
#[derive(Default)]
struct MoveSet {
    groups: Vec<u32>,
    pairs: Vec<(u32, u32)>,
}

/// Width of hash range `i`.
fn width(r: &[(u64, u32)], i: usize) -> u128 {
    r.get(i + 1).map_or(1 << 64, |x| x.0 as u128) - r[i].0 as u128
}

impl ClusterState {
    /// Watches from below this end: skips whose revisions streams passed are not known
    /// (`Group::lo`).
    pub fn floor(&self) -> u64 {
        let gs = self.groups.iter().filter(|g| g.skip.0 > 0 || g.lo == 0);
        gs.map(|g| g.skip.1).max().unwrap_or(0)
    }

    /// Group owning object-key hash `h` in the newest epoch.
    pub fn route(&self, h: u64) -> u32 {
        self.topo.last().map_or(0, |t| owner(&t.ranges, h))
    }

    /// Groups owning a range in the newest epoch, ascending.
    pub fn owners(&self) -> Vec<u32> {
        let r = self.topo.last().map_or(&[][..], |t| &t.ranges);
        let mut v: Vec<u32> = r.iter().map(|r| r.1).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// `(old, new)` pairs of the move in progress (empty with one epoch).
    pub fn moving(&self) -> Vec<(u32, u32)> {
        moving(&self.topo)
    }

    /// The epoch `Admin::Split`/`Ranges` would append (colocation, single-move and shape checked), plus a new group.
    pub fn next_epoch(&self, op: &Admin) -> Result<(Ranges, Option<Group>), String> {
        let [cur] = &self.topo[..] else {
            return Err("a repartition is already in progress".into());
        };
        let (r, ng) = (&cur.ranges, self.groups.len() as u32);
        let stable = |g: u32| self.groups.get(g as usize).is_some_and(|g| g.prev.is_empty());
        match op {
            Admin::Split(o) => {
                // group ids are 24 bits in host request ids.
                if ng >= 1 << 24 {
                    return Err("too many groups".into());
                }
                if !stable(*o) || self.groups[*o as usize].members.is_empty() {
                    return Err(format!("group {o} is missing, empty or changing membership"));
                }
                let i = (0..r.len()).filter(|&i| r[i].1 == *o).max_by_key(|&i| width(r, i));
                let Some(i) = i.filter(|&i| width(r, i) >= 2) else {
                    return Err(format!("group {o} owns no splittable range"));
                };
                let mut v = r.clone();
                v.insert(i + 1, (r[i].0 + (width(r, i) / 2) as u64, ng));
                let g = &self.groups[*o as usize];
                let n = Group { prev: vec![], bal: 1, ..g.clone() };
                Ok((v, Some(n)))
            }
            Admin::Ranges(v) => {
                let ok = v.len() <= 4096
                    && v.first().is_some_and(|x| x.0 == 0)
                    && v.windows(2).all(|w| w[0].0 < w[1].0)
                    && v.iter().all(|x| x.1 < ng);
                if !ok {
                    return Err(
                        "ranges must start at 0, ascend strictly, name existing groups".into()
                    );
                }
                let ch = changed(r, v);
                if ch.is_empty() {
                    return Err("ranges unchanged".into());
                }
                // Membership (same members, no `prev`) is converged by the primary first.
                if let Some((o, n)) = ch
                    .into_iter()
                    .find(|&(o, n)| self.groups[o as usize].home != self.groups[n as usize].home)
                {
                    return Err(format!("groups {o} and {n} have different homes (C1)"));
                }
                Ok((v.clone(), None))
            }
            _ => Err("not a topology change".into()),
        }
    }

    /// Changed pairs of `v` that are not yet colocated and stable, as `(o, a - b, b - a)`
    /// of their members `a`, `b`; empty once `v` may be applied.
    pub fn apart(&self, v: &Ranges) -> Vec<(u32, Vec<NodeId>, Vec<NodeId>)> {
        let minus = |a: &Group, b: &Group| -> Vec<NodeId> {
            (a.members.iter()).filter(|m| !b.members.contains(m)).copied().collect()
        };
        let mut ps = changed(&self.topo[0].ranges, v);
        // Each group of a connected set of pairs joins the members of the set's lowest group:
        // a loser following each of its gainers oscillates when they differ (bug 132).
        if !bug(132) {
            ps = move_roots(&ps).into_iter().filter(|(g, root)| g != root).collect();
        }
        ps.into_iter()
            .map(|(o, n)| (o, &self.groups[o as usize], &self.groups[n as usize]))
            .map(|(o, a, b)| (o, minus(a, b), minus(b, a), a.prev.len() + b.prev.len()))
            .filter(|x| !x.1.is_empty() || !x.2.is_empty() || x.3 > 0)
            .map(|(o, x, y, _)| (o, x, y))
            .collect()
    }

    /// Nodes in use: not removed, or removed but still in some group (not yet a tombstone).
    pub fn listed(&self) -> Vec<NodeId> {
        (self.nodes.keys()).filter(|m| self.lists(m)).copied().collect()
    }

    /// `listed().contains(m)`, without building the list (asked of every request).
    pub fn lists(&self, m: &NodeId) -> bool {
        let used = |m| (self.groups.iter()).any(|g| g.members.contains(m) || g.prev.contains(m));
        self.nodes.get(m).is_some_and(|i| !i.dead || used(m))
    }
}

/// Sequencer reservation chunk (revs per register CAS) and lease L in ms (see `Config`).
pub const CHUNK: u64 = 1 << 20;
pub const SEQ_LEASE: u64 = 1000;

/// A cell owns its own register, including dense group indices starting at zero. Divide
/// cluster-wide targets (including the current usable-node split target) without rounding
/// every cell up independently.
#[derive(Clone, Copy, Debug)]
struct Cell {
    index: usize,
    count: usize,
}

impl Cell {
    fn share(self, total: usize) -> usize {
        total / self.count + usize::from(self.index < total % self.count)
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub coords: Vec<NodeId>,
    pub nodes: Vec<NodeId>,
    /// Peer addresses of `nodes` (same order; missing = empty) for the initial state.
    pub addrs: Vec<String>,
    pub groups: u32,
    pub chunk: u64,
    /// Sequencer lease L: the owner issues only before `start of its last successful register
    /// write + L` (own clock); a challenger takes over only after seeing the register version
    /// unchanged for `L + L/10`. Safe for clock rates within +-4% (1.04/0.96 < 1.1).
    pub seq_lease: u64,
    /// A node silent this long is replaced in every group.
    pub dead_timeout: u64,
    /// Groups per usable node to split up to (0: off).
    pub split: u32,
}

impl Config {
    /// Seed disjoint triples in node order when possible. This is only the initial placement:
    /// replacements and rebalancing can still move replicas between triples.
    pub fn initial(&self) -> ClusterState {
        self.seed(Placement::default())
    }

    fn seed(&self, placement: Placement) -> ClusterState {
        let n = self.nodes.len().max(1);
        let mut load: BTreeMap<_, _> = self.nodes.iter().map(|&m| (m, placement.empty())).collect();
        let groups = (0..self.groups as usize)
            .map(|g| {
                let (mut members, leader) = if n > 3 && n.is_multiple_of(3) {
                    // Give each leader (and thus each triple) consecutive homes, so `home % cores`
                    // spreads both roles evenly for any core count. Keep home == group for recovery.
                    let i = (g as u64 * n as u64 / self.groups as u64) as usize;
                    let start = i / 3 * 3;
                    (self.nodes[start..start + 3].to_vec(), self.nodes[i])
                } else {
                    // Preserve three-node seeds and sliding windows for incomplete triples.
                    let members: Vec<_> =
                        (0..3.min(self.nodes.len())).map(|i| self.nodes[(g + i) % n]).collect();
                    let leader = members.get(g / n % members.len().max(1)).copied().unwrap_or(0);
                    (members, leader)
                };
                // Preserve the leader and the seed order whenever racks already differ.
                if placement.racks > 1 {
                    for i in 0..members.len() {
                        let out = members[i];
                        if out != leader
                            && placement.duplicate(&members, out)
                            && let Some(m) =
                                placement.pick(&load, &members, out, g as u32, |_| true)
                        {
                            members[i] = m;
                        }
                    }
                    for m in &members {
                        load.get_mut(m).unwrap().add(g as u32);
                    }
                }
                let home = g as u32;
                let bal = 1;
                Group { members, leader, bal, home, ..Default::default() }
            })
            .collect();
        let seq = Seq { ep: 0, owner: NO_OWNER, res: 0 };
        ClusterState {
            version: 1,
            nodes: (self.nodes.iter().enumerate())
                .map(|(i, &n)| {
                    let addr = self.addrs.get(i).cloned().unwrap_or_default();
                    (n, NodeInfo { addr, ..Default::default() })
                })
                .collect(),
            groups,
            seq,
            cut: [0; 2],
            topo: vec![Epoch {
                e: 0,
                ranges: (0..self.groups.max(1) as u128)
                    .map(|g| (((g << 64) / self.groups.max(1) as u128) as u64, g as u32))
                    .collect(),
            }],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Msg {
    // node -> coordinator
    /// `lost`: groups this node is assigned to lead but cannot (it already promised that
    /// ballot before a restart); the primary moves them as if the node were dead.
    /// `done`: established (group, bal) to clear prev/void; in stable configs,
    /// established and all replicas through a recent commit (maintenance).
    Heartbeat {
        version: u64,
        lost: Vec<u32>,
        #[serde(default)]
        done: Vec<(u32, u64)>,
        /// (group, epoch) of a `Seal` this node's replica of the group applied.
        #[serde(default)]
        seal: Vec<(u32, u64)>,
        /// The node's data-dir nonce (0 = unknown).
        #[serde(default)]
        nonce: u64,
        /// The node has open client watches: it wants pushed positions (fresher watermarks).
        #[serde(default)]
        watch: bool,
        /// Draining before it exits (SIGTERM): its replicas and leaderships move away.
        #[serde(default)]
        leaving: bool,
    },
    /// Forwarded by a node after its own authorization (masters only); applied by the primary.
    /// With the newest topology epoch the node saw: a Split/Ranges applies only to that epoch
    /// (a resend after it applied, or one racing another repartition, is dropped).
    Admin(Admin, u64),
    /// Coalesced namespace/definition and tenant deletion barriers.
    Cut([u64; 2]),
    Next {
        group: u32,
        bal: u64,
        req: u64,
        n: u32,
    },
    Position {
        req: u64,
    },
    GetState,
    /// Linearizable read of `seq.ep`: answered with `Ep` only after a register round trip that
    /// started after this request arrived (group.rs reads it after phase 1).
    Epoch {
        req: u64,
    },
    // coordinator -> node
    /// No grant above this position can admit a create older than these floors.
    CutAck([u64; 2], u64),
    Grant {
        cut: [u64; 2],
        group: u32,
        bal: u64,
        req: u64,
        ep: u64,
        first: u64,
        n: u32,
    },
    Pos {
        req: u64,
        ep: u64,
        rev: u64,
    },
    Ep {
        req: u64,
        ep: u64,
    },
    /// Also the primary's heartbeat to the other coordinators.
    State(ClusterState),
    // coordinator <-> coordinator
    Reg(register::Msg),
    /// To a `leaving` node drained as far as it can be: it may exit.
    Released,
    // node -> coordinator
    /// The group's leader at `bal` gave it up (`group::Out::Abandon`): it reported nothing past
    /// `v` committed.
    Abandon {
        group: u32,
        bal: u64,
        v: u64,
    },
    /// The node's merged watch stream waits for the group (or holds it at its skip), which it
    /// has through `wm`: answered with a `Fence` if any.
    Stuck {
        group: u32,
        wm: u64,
    },
    // coordinator -> node
    /// The group commits no data at revisions `(v, rev]`: its last grant is at or below `v`
    /// (or `Group::void` covers them) and every later one is above `rev`; nor does a group
    /// beyond the first `groups` (a split's commits follow its parent's Seal).
    Fence {
        group: u32,
        v: u64,
        rev: u64,
        groups: u32,
    },
    /// Sent with pushed positions: every group's `Fence` through `rev` (`v` in group order), so
    /// merged watch streams pass idle groups without waiting for their watermarks.
    Fences {
        rev: u64,
        v: Vec<u64>,
    },
    // Append only: older peers ignore unknown variants. Maintenance fails closed.
    CheckMaintenance {
        req: u64,
    },
    Maintenance {
        req: u64,
        state: ClusterState,
        blocker: Option<String>,
    },
    /// Advisory probe before an elective ballot change. Older peers ignore it.
    Drain {
        group: u32,
        bal: u64,
        rev: u64,
    },
    /// The leader has no pending writes and cannot still accept grants through `rev`.
    Drained {
        group: u32,
        bal: u64,
        rev: u64,
    },
    /// Planned process restart: hand off leaders, keep the replicas in place.
    Yield {
        nonce: u64,
    },
    /// Local send action only: a State or Fences encoded once before fan-out.
    /// Keep skipped variants last so serde's wire discriminants stay contiguous.
    #[serde(skip)]
    Encoded(bytes::Bytes),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Admin {
    Add(NodeId, String),
    Remove(NodeId),
    /// New group with the members and home of the given one, owning the upper half of its
    /// largest hash range.
    Split(u32),
    /// Whole new `(hash_lo, group)` map; every changed range's owners must be colocated.
    Ranges(Vec<(u64, u32)>),
}

impl Admin {
    /// Nodes forward these untrusted, so both the API and the applying coordinator check them.
    /// `Add` must be a bounded, parseable `HOST:PORT`, with an id outside the reserved and
    /// coordinator ranges, and no more than `MAX_ID_GAP` above the highest known id. For a known
    /// id it only sets the address (the node restarted elsewhere, e.g. a pod; ids are never
    /// reused: the API refuses removed ones).
    pub fn valid(&self, s: &ClusterState, coords: &[NodeId]) -> Result<(), String> {
        if matches!(self, Admin::Split(_) | Admin::Ranges(_)) {
            return s.next_epoch(self).map(|_| ());
        }
        let Admin::Add(id, addr) = self else {
            return Ok(());
        };
        if !host_port(addr) {
            return Err(format!("Add address must be HOST:PORT of at most 64 bytes: {addr:?}"));
        }
        let max = s.nodes.keys().next_back().copied().unwrap_or(0);
        if *id == 0 || *id == NO_OWNER || coords.contains(id) {
            return Err(format!("Add id {id} is reserved"));
        }
        if *id > max.saturating_add(MAX_ID_GAP) {
            return Err(format!("Add id {id} is too far above the current maximum {max}"));
        }
        Ok(())
    }
}

/// A peer address: `HOST:PORT` (a name or IP, resolved at each connect) of at most 64 bytes.
pub fn host_port(a: &str) -> bool {
    a.len() <= 64
        && a.rsplit_once(':').is_some_and(|(h, p)| {
            !h.is_empty() && h.bytes().all(|b| b.is_ascii_graphic()) && p.parse::<u16>().is_ok()
        })
}

/// `Pos.req` of a pushed (unrequested) position.
pub const PUSH: u64 = u64::MAX;

#[derive(Debug)]
pub struct Coordinator {
    pub id: NodeId,
    pub placement: Placement,
    cell: Cell,
    cfg: Config,
    reg: Node,
    rng: Rng,
    pub state: Option<ClusterState>,
    /// Volatile sequencer: serving iff `on`; may issue `v.next..=v.lim` of epoch `v.ep`.
    pub on: bool,
    timeout: u64,
    v: Vol,
}

/// Volatile coordinator state (lost on restart).
#[derive(Debug, Default)]
struct Vol {
    encode_broadcasts: bool,
    /// Shared by the broadcast, pings and stale heartbeat replies until the next version.
    encoded_state: std::sync::OnceLock<bytes::Bytes>,
    ep: u64,
    next: u64,
    lim: u64,
    /// The last reservation skipped placement decisions.
    reserved_only: bool,
    /// Next requests (from, group, bal, req, n) awaiting a lease.
    queue: VecDeque<(NodeId, u32, u64, u64, u32)>,
    inflight: bool,
    /// Register op id in flight.
    op: u64,
    since: u64,
    last_primary: u64,
    /// First time this voter could compete with the preferred bootstrap proposer.
    voting_since: Option<u64>,
    last_ping: u64,
    /// Last tick, and the end of the quiet window after a tick gap (we were paused).
    last_tick: u64,
    quiet: u64,
    /// Last heartbeat time per node.
    hb: BTreeMap<NodeId, u64>,
    nonce: BTreeMap<NodeId, u64>,
    /// Newest state version each node reported (heartbeat).
    vers: BTreeMap<NodeId, u64>,
    /// (node, group) -> state version that removed the node from the group: it is not re-added
    /// before it reports that version (else it may keep its old slot, stale, as if current).
    left: BTreeMap<(NodeId, u32), u64>,
    /// group -> state version that last changed its members: older leader reports are stale.
    moved: BTreeMap<u32, u64>,
    /// Pace voluntary replica copies across cells sharing the same disks.
    next_balance: u64,
    /// First version assigning the current ballot. A lost report names only the group.
    elected: BTreeMap<u32, u64>,
    /// (epoch, state version this coordinator first saw it at): a heartbeat older than that
    /// (e.g. delayed) predates the move, so its epoch-less join reports are another move's.
    ep_at: (u64, u64),
    /// The version this coordinator took over at: `left`, `moved` and `elected` of earlier primaries are
    /// unknown, so a node counts as having seen them only once it reported this version.
    base: u64,
    /// Owner: may issue while `now < lease`; `started`: start of the in-flight write.
    lease: u64,
    started: Option<u64>,
    /// Stepping down (`step_down`): serves nothing, never takes over.
    quit: bool,
    /// When this coordinator first saw the current `state.version`.
    seen: u64,
    /// Epoch reads waiting for the next register op / covered by the op in flight.
    reads: Vec<(NodeId, u64)>,
    reading: Vec<(NodeId, u64)>,
    /// Groups each node reported lost.
    lost: BTreeMap<NodeId, Vec<u32>>,
    /// group -> (leader, bal) reported established.
    done: BTreeMap<u32, (NodeId, u64)>,
    /// Unlike `done` (election history), only the latest heartbeat per node.
    reports: BTreeMap<NodeId, BTreeMap<u32, u64>>,
    progressed: BTreeMap<NodeId, u64>,
    /// First version with this placement, including clearing prev/void.
    placement: u64,
    /// Admin ops not yet in the state.
    admin: Vec<(Admin, u64)>,
    cut: [u64; 2],
    /// Per node: its last heartbeat's seal/snapshot reports, (group, epoch) pairs (<= 2 per group).
    seals: BTreeMap<NodeId, Vec<(u32, u64)>>,
    /// Nodes whose last heartbeat reported open watches: positions are pushed only while any.
    watch: BTreeSet<NodeId>,
    /// When positions were last pushed (at most one push per node per ms), and their rev.
    pushed: Option<(u64, u64)>,
    /// Nodes whose last heartbeat was `leaving` (kept while they are silent), and those of them
    /// the last decision found drained.
    leaving: BTreeSet<NodeId>,
    released: BTreeSet<NodeId>,
    /// Refreshed during the pre-stop delay. Expire without an explicit resume:
    /// the restarted process normally retains the same data directory nonce.
    yielding: BTreeMap<NodeId, u64>,
    /// Last revision granted to each group in this epoch (and its ballot and time), above `start` (the
    /// takeover reservation: the earlier owners' grants are at or below it).
    granted: Vec<Option<(u64, u64, u64)>>,
    /// Old ballots frozen through the placement CAS, and when each drain began.
    draining: BTreeMap<(u32, u64), u64>,
    /// Last grant confirmed drained by the outgoing leader, per group.
    drained: BTreeMap<u32, u64>,
    start: u64,
    /// Group -> the highest watermark `Stuck` reported since its stall began (no report for a
    /// second ends one), when it last rose, when last heard, and the lowest reported.
    down: BTreeMap<u32, (u64, u64, u64, u64)>,
    /// When skips were last set.
    skipped: u64,
    /// Group -> (leader, ballot, v) of its last `Abandon`.
    abandon: BTreeMap<u32, (NodeId, u64, u64)>,
}

impl Vol {
    fn last_grant(&self, g: u32) -> Option<(u64, u64, u64)> {
        self.granted.get(g as usize).copied().flatten()
    }

    fn yielding(&self, m: &NodeId, now: u64) -> bool {
        self.yielding.get(m).is_some_and(|&until| now < until)
    }

    /// A takeover loses grant history, not the leaders' pending writes. For an
    /// inherited ballot the previous reservation bounds every possible grant.
    fn drain_grant(&self, g: u32, bal: u64) -> Option<(u64, u64)> {
        match self.last_grant(g) {
            Some((rev, b, t)) => (b == bal).then_some((rev, t)),
            None => (self.start > 0 && self.elected.get(&g).is_none_or(|&v| v <= self.base))
                .then_some((self.start, self.since)),
        }
    }
}

/// Where group g's fence starts: its last grant, or the start of its void if that covers it.
fn fenced(v: &Vol, g: u32, gr: &Group) -> u64 {
    let a = v.last_grant(g).map_or(v.start, |r| r.0.max(v.start));
    if a <= gr.void.1 { gr.void.0 } else { a }
}

fn dec(v: &[u8]) -> Option<ClusterState> {
    serde_json::from_slice(v).ok()
}

fn enc(s: &ClusterState) -> Vec<u8> {
    serde_json::to_vec(s).unwrap_or_default()
}

/// Conditional change: `f` returns false to abort; the observed state is the error value.
fn cas(f: impl Fn(&mut ClusterState) -> bool + Send + 'static) -> Change {
    Box::new(move |v| {
        let mut s = dec(v).ok_or_else(|| "empty".to_string())?;
        // A peer-supplied u64::MAX version/epoch/ballot must reject, never wrap.
        match s.version.checked_add(1) {
            Some(n) if f(&mut s) => s.version = n,
            _ => return Err(String::from_utf8_lossy(v).into_owned()),
        }
        Ok(enc(&s))
    })
}

impl Coordinator {
    pub fn new(id: NodeId, cfg: Config, durable: Option<&Acceptor>, rng: Rng) -> Self {
        Self::new_cell(id, cfg, durable, rng, 0, 1)
    }

    /// Instantiate one worker from the common cluster configuration. Rotate the preferred
    /// proposer and seed leaders, keeping node ids and their addresses paired. Only the
    /// initial placement uses the seeds; an existing register always wins on restart.
    pub fn new_cell(
        id: NodeId,
        mut cfg: Config,
        durable: Option<&Acceptor>,
        mut rng: Rng,
        index: u32,
        count: u32,
    ) -> Self {
        assert!(index < count && count <= 256);
        let cell = Cell { index: index as usize, count: count as usize };
        if count > 1 {
            cfg.groups = cell.share(cfg.groups as usize).max(1) as u32;
            let first = cell.index % cfg.coords.len();
            cfg.coords.rotate_left(first);
            if !cfg.nodes.is_empty() {
                let first = cell.index % cfg.nodes.len();
                cfg.nodes.rotate_left(first);
                cfg.addrs.resize(cfg.nodes.len(), String::new());
                cfg.addrs.rotate_left(first);
            }
        }
        let acceptor = durable.cloned().unwrap_or_default();
        let reg = Node::new(id, cfg.coords.clone(), acceptor, Rng(rng.next_u64()));
        let timeout = PRIMARY_TIMEOUT + rng.below(PRIMARY_TIMEOUT);
        let v = Vol::default();
        let (state, on) = (None, false);
        Coordinator {
            id,
            cfg,
            cell,
            reg,
            rng,
            state,
            on,
            timeout,
            v,
            placement: Placement::default(),
        }
    }

    fn version(&self) -> u64 {
        self.state.as_ref().map_or(0, |s| s.version)
    }

    /// Listed nodes (the CLI seed list before the first state).
    fn nodes(&self) -> Vec<NodeId> {
        match &self.state {
            Some(s) => s.listed(),
            None => self.cfg.nodes.clone(),
        }
    }

    /// `nodes().contains(m)`.
    fn is_node(&self, m: &NodeId) -> bool {
        match &self.state {
            Some(s) => s.lists(m),
            None => self.cfg.nodes.contains(m),
        }
    }

    fn ngroups(&self) -> usize {
        (self.state.as_ref()).map_or(self.cfg.groups as usize, |s| s.groups.len())
    }

    /// For the standalone driver. Keep grants and positions explicit for the disk/lease gates.
    pub(crate) fn encode_broadcasts(&mut self) {
        self.v.encode_broadcasts = true;
    }

    fn broadcast(&self, msg: Msg) -> Msg {
        if self.v.encode_broadcasts {
            debug_assert!(matches!(msg, Msg::State(_) | Msg::Fences { .. }));
            Msg::Encoded(super::encode(&msg))
        } else {
            msg
        }
    }

    /// The current state to each of `to` but this coordinator.
    fn state_to(&self, to: &[NodeId]) -> Vec<Act> {
        let Some(s) = &self.state else { return vec![] };
        // Not to a live node whose nonce is unrecorded (multi-node): it creates no replica from it
        // (host.rs, bug(114) guard) but subscribes its stream to the groups and waits out the silent-source
        // timeout (5 x stream::PERIOD) once they exist. Bug 39: sent anyway.
        let skip = |s: &ClusterState, t| {
            !bug(39) && s.nodes.len() > 1 && s.nodes.get(t).is_some_and(|i| i.nonce == 0 && !i.dead)
        };
        let state = || Msg::State(s.clone());
        to.iter()
            .filter(|&t| *t != self.id && !skip(s, t))
            .map(|&t| {
                let msg = if self.v.encode_broadcasts {
                    let b = self.v.encoded_state.get_or_init(|| super::encode(&state()));
                    Msg::Encoded(b.clone())
                } else {
                    state()
                };
                send(t, msg)
            })
            .collect()
    }

    /// `m`'s last heartbeat reported `x` (a seal or a snapshot/log-start report).
    fn has(&self, m: &NodeId, x: (u32, u64)) -> bool {
        self.v.seals.get(m).is_some_and(|d| d.contains(&x))
    }

    /// `m` waits for a snapshot of `g` (has no data to lead on).
    fn waits(&self, m: &NodeId, g: u32) -> bool {
        self.has(m, (g, 0)) || self.has(m, (g, u64::MAX))
    }

    /// `m` waits for a snapshot of any group: still catching up (after a restart, say).
    fn catching_up(&self, m: &NodeId) -> bool {
        (self.v.seals.get(m)).is_some_and(|d| d.iter().any(|&(_, i)| i == 0 || i == u64::MAX))
    }

    /// Advisory snapshot for planned disruptions, independent of API serving.
    fn maintenance_blocker(&self, now: u64, s: &ClusterState) -> Option<String> {
        let v = &self.v;
        if s.topo.len() != 1 || s.groups.is_empty() {
            return Some("topology changing or empty".into());
        }
        for (m, node) in s.nodes.iter().filter(|(_, n)| !n.dead) {
            if node.nonce == 0
                || v.nonce.get(m) != Some(&node.nonce)
                || v.hb.get(m).is_none_or(|t| now > t + LEADER_TIMEOUT)
                || v.progressed.get(m).is_none_or(|t| now > t + 5 * self.cfg.seq_lease)
                || v.vers.get(m).is_none_or(|&x| x < v.placement.max(v.base))
                || v.leaving.contains(m)
                || v.yielding(m, now)
            {
                return Some(format!("node {m} missing a fresh placement heartbeat or leaving"));
            }
            if self.catching_up(m) {
                return Some(format!("node {m} waiting for snapshot"));
            }
        }
        for (g, gr) in (0u32..).zip(&s.groups) {
            let l = gr.leader;
            if !gr.prev.is_empty()
                || !gr.new.is_empty()
                || gr.void != (0, 0)
                || gr.skip.0 != 0
                || gr.members.len() != 3
                || !gr.members.contains(&l)
                || gr.members.iter().enumerate().any(|(i, m)| {
                    gr.members[..i].contains(m) || s.nodes.get(m).is_none_or(|n| n.dead)
                })
            {
                return Some(format!("group {g} lacks stable three-member placement"));
            }
            if v.reports.get(&l).and_then(|d| d.get(&g)) != Some(&gr.bal)
                || v.lost.get(&l).is_some_and(|lost| lost.contains(&g))
            {
                return Some(format!("group {g} leader {l} has not confirmed replica recovery"));
            }
        }
        None
    }

    /// What Grants and positions derive from: (on, ep, lim, lease).
    pub fn seq(&self) -> (bool, u64, u64, u64) {
        (self.on, self.v.ep, self.v.lim, self.v.lease)
    }

    /// When this coordinator last heard node `n` (the sim's fault budget).
    pub fn heard(&self, n: NodeId) -> u64 {
        *self.v.hb.get(&n).unwrap_or(&self.v.since)
    }

    /// Its acceptor votes: it has joined the register.
    pub fn voting(&self) -> bool {
        self.reg.acceptor.join == register::Join::Vote && self.reg.witnessed()
    }

    /// Lease renewals advance the state version even on an idle cluster. Allow a takeover,
    /// but don't count a stalled or isolated voter as ready indefinitely during a rollout.
    pub(crate) fn ready_until(&self) -> u64 {
        if self.v.quit || !self.voting() || self.state.is_none() {
            return 0;
        }
        self.v.seen + 5 * self.cfg.seq_lease
    }

    /// Before exiting (SIGTERM): stop serving, then commit `owner = NO_OWNER` so another
    /// coordinator takes over at once instead of outwaiting the lease. Done when `!on`.
    pub fn step_down(&mut self) {
        self.v.quit = true;
    }

    fn propose(&mut self, now: u64, change: Change) -> Vec<Act> {
        self.v.inflight = true;
        self.v.op += 1;
        self.v.started = Some(now);
        self.v.reading.append(&mut self.v.reads);
        let acts = self.reg.proposer.propose(now, self.v.op, change);
        self.wrap(now, acts)
    }

    fn wrap(&mut self, now: u64, acts: Vec<register::Act>) -> Vec<Act> {
        let mut out = vec![];
        for a in acts {
            match a {
                Action::Send { to, msg } => out.push(send(to, Msg::Reg(msg))),
                Action::Persist(d) => out.push(Action::Persist(d)),
                Action::Done { result, .. } => {
                    self.v.inflight = false;
                    out.extend(self.done(now, result));
                }
            }
        }
        out
    }

    /// Register result: adopt the observed state; an unknown outcome is resolved by a read
    /// (which writes the initial state into an empty register).
    fn done(&mut self, now: u64, r: register::Outcome) -> Vec<Act> {
        if r.as_ref().is_err_and(|e| e == UNKNOWN) {
            let init = enc(&self.cfg.seed(self.placement));
            let read =
                move |v: &[u8]| Ok(Some(v).filter(|v| !v.is_empty()).unwrap_or(&init[..]).to_vec());
            let out = self.propose(now, Box::new(read));
            self.v.started = None;
            return out;
        }
        let v = r.as_ref().map_or_else(|e| e.as_bytes(), |v| &v[..]);
        let Some(s) = dec(v) else { return vec![] };
        if let Some(t) = self.v.started.filter(|_| r.is_ok() && s.seq.owner == self.id) {
            self.v.lease = if bug(131) { now } else { t } + self.cfg.seq_lease;
        }
        let ep = s.seq.ep;
        let mut out: Vec<Act> =
            (self.v.reading.drain(..)).map(|(to, req)| send(to, Msg::Ep { req, ep })).collect();
        out.extend(self.adopt(now, s));
        out
    }

    fn adopt(&mut self, now: u64, s: ClusterState) -> Vec<Act> {
        let changed = s.version > self.version();
        if s.seq.owner != self.id {
            self.on = false;
            self.v.queue.clear();
        } else if !self.on || self.v.ep != s.seq.ep {
            // SeqTakeover outcome: start right above the old reservation, no chunk yet.
            let v = &mut self.v;
            (self.on, v.ep, v.next, v.lim) =
                (true, s.seq.ep, s.seq.res.saturating_add(1), s.seq.res);
            (v.since, v.base) = (now, s.version);
            v.released.clear();
            // Another primary may have moved a node since our last tenure. Only
            // the still-current advertiser will retry an uncommitted address.
            v.admin.retain(|(op, _)| !matches!(op, Admin::Add(..)));
            v.granted.clear();
            v.start = s.seq.res;
            v.draining.clear();
            v.drained.clear();
            v.reserved_only = false;
        } else {
            self.v.lim = self.v.lim.max(s.seq.res);
        }
        if changed {
            if self.state.as_ref().is_none_or(|old| {
                old.groups != s.groups || old.nodes != s.nodes || old.topo != s.topo
            }) {
                self.v.placement = s.version;
            }
            self.install(now, s);
        }
        let mut out = self.drain(now);
        if (self.on || self.v.quit) && changed {
            out.extend(self.state_to(&[self.nodes(), self.cfg.coords.clone()].concat()));
        }
        out
    }

    fn install(&mut self, now: u64, s: ClusterState) {
        self.state = Some(s);
        self.v.encoded_state.take();
        self.v.seen = now;
    }

    fn drain(&mut self, now: u64) -> Vec<Act> {
        let (mut out, v) = (vec![], &mut self.v);
        while let Some(&(to, group, bal, req, n)) = v.queue.front() {
            if !self.on
                || v.quit && !bug(208)
                || now >= v.lease && !bug(36)
                || v.next.saturating_add(n as u64) > v.lim.saturating_add(1)
            {
                break;
            }
            v.queue.pop_front();
            // A deposed leader may still be waiting for State. Don't turn its queued writes
            // into pending (possibly committed) ones. A skipped group needs its exact ballot.
            let cur = (self.state.as_ref()).and_then(|s| s.groups.get(group as usize));
            let stale = cur.is_some_and(|g| bal < g.bal || g.skip.0 > 0 && g.bal != bal);
            if stale
                || v.draining.contains_key(&(group, bal))
                || v.abandon.get(&group).is_some_and(|a| a.1 >= bal)
            {
                continue;
            }
            let (ep, first) = (v.ep, v.next);
            v.next += n as u64;
            // Next validates the dense group index before enqueueing.
            let i = group as usize;
            if i >= v.granted.len() {
                v.granted.resize(i + 1, None);
            }
            v.granted[i] = Some((v.next - 1, bal, now));
            let cut = self.state.as_ref().map_or([0; 2], |s| s.cut);
            let msg = Msg::Grant { group, bal, req, ep, first, n, cut };
            out.push(send(to, msg));
        }
        // Push the position to every listed node: idle leaders there adopt it at once (RecvCur),
        // so merged watch streams need not wait for their next Position poll. Only while some
        // node watches (else each push only costs a confirmation round per idle leader), and at
        // most once per ms (`tick` pushes what that left out).
        if !out.is_empty() && !v.watch.is_empty() && v.pushed.is_none_or(|t| now > t.0) {
            out.extend(self.push(now));
        }
        out
    }

    /// The position, and every group's `Fence` through it, to every node.
    fn push(&mut self, now: u64) -> Vec<Act> {
        let (ep, rev) = (self.v.ep, self.v.next - 1);
        self.v.pushed = Some((now, rev));
        let gs = self.state.as_ref().map_or(&[][..], |s| &s.groups[..]);
        let v = (0..).zip(gs).map(|(g, gr)| fenced(&self.v, g, gr)).collect();
        let fences = self.broadcast(Msg::Fences { rev, v });
        let pos = Msg::Pos { req: PUSH, ep, rev };
        let to = self.nodes().into_iter();
        to.flat_map(|to| [send(to, pos.clone()), send(to, fences.clone())]).collect()
    }

    /// `from` must be the transport-authenticated sender. Register and State traffic is
    /// accepted only from coordinators, requests only from nodes.
    pub fn handle(&mut self, now: u64, from: NodeId, msg: Msg) -> Vec<Act> {
        let ok = match msg {
            Msg::Reg(_) | Msg::State(_) => self.cfg.coords.contains(&from),
            Msg::Grant { .. }
            | Msg::CutAck(..)
            | Msg::Pos { .. }
            | Msg::Ep { .. }
            | Msg::Released
            | Msg::Drain { .. }
            | Msg::Maintenance { .. }
            | Msg::Fence { .. }
            | Msg::Encoded(_)
            | Msg::Fences { .. } => false,
            // A new node joins itself (holding a node certificate admits it).
            Msg::Admin(Admin::Add(id, _), _) => id == from || self.is_node(&from),
            _ => self.is_node(&from),
        };
        if !ok {
            // A tombstoned node learns its removal (and drops its replicas' rows).
            let dead = |s: &ClusterState| s.nodes.get(&from).is_some_and(|i| i.dead);
            if let Msg::Heartbeat { version, .. } = msg
                && version < self.version()
                && self.state.as_ref().is_some_and(dead)
                && !bug(71)
            {
                return self.state_to(&[from]);
            }
            return vec![];
        }
        match msg {
            Msg::Reg(m) => {
                let acts = self.reg.handle(now, from, m);
                self.wrap(now, acts)
            }
            Msg::State(s) => {
                if s.seq.owner == from && s.version >= self.version() {
                    self.v.last_primary = now;
                }
                if s.version > self.version() && (!self.on || s.seq.ep > self.v.ep) {
                    self.on = false;
                    self.v.queue.clear();
                    self.install(now, s);
                }
                vec![]
            }
            Msg::Yield { nonce } => {
                if nonce != 0 && self.v.nonce.get(&from) == Some(&nonce) {
                    self.v.yielding.insert(from, now + 2 * LEADER_TIMEOUT);
                }
                vec![]
            }
            Msg::Drained { group, bal, rev } if self.on => {
                if self.v.draining.contains_key(&(group, bal))
                    && self.v.drain_grant(group, bal).is_some_and(|x| x.0 == rev)
                    && self
                        .state
                        .as_ref()
                        .and_then(|s| s.groups.get(group as usize))
                        .is_some_and(|g| (g.leader, g.bal) == (from, bal))
                {
                    self.v.drained.insert(group, rev);
                }
                vec![]
            }
            Msg::CheckMaintenance { req } => {
                if self.on
                    && !self.v.quit
                    && now < self.v.lease
                    && let Some(s) = &self.state
                {
                    let blocker = self.maintenance_blocker(now, s);
                    return vec![send(from, Msg::Maintenance { req, state: s.clone(), blocker })];
                }
                vec![]
            }
            Msg::Heartbeat { version, lost, done, seal, nonce, watch, leaving } => {
                let (stale, n, v) = (version < self.version(), self.ngroups() as u32, &mut self.v);
                // A late copy (older than a version it already reported, same data dir) is no
                // sign of life, and its seal/snapshot reports are stale.
                let renewed = nonce != 0 && v.nonce.get(&from) != Some(&nonce);
                if renewed {
                    v.yielding.remove(&from);
                }
                let fresh = renewed || version >= v.vers.get(&from).copied().unwrap_or(0);
                if fresh {
                    v.hb.insert(from, now);
                }
                v.nonce.extend((nonce != 0).then_some((from, nonce)));
                if !fresh {
                    return self.state_to(&[from][..stale as usize]);
                }
                let v = &mut self.v;
                v.watch.remove(&from);
                v.watch.extend(watch.then_some(from));
                v.leaving.remove(&from);
                v.leaving.extend(leaving.then_some(from));
                if v.vers.insert(from, version) != Some(version) || renewed {
                    v.progressed.insert(from, now);
                }
                // At most one seal and one snapshot report per group.
                let seal = seal.into_iter().filter(|x| x.0 < n);
                v.seals.insert(from, seal.take(2 * n as usize).collect());
                let done: BTreeMap<_, _> = done.into_iter().filter(|d| d.0 < n).collect();
                v.done.extend(done.iter().map(|(&g, &bal)| (g, (from, bal))));
                v.reports.insert(from, done);
                let mut lost: Vec<u32> = lost.into_iter().filter(|&g| g < n).collect();
                lost.sort_unstable();
                lost.dedup();
                v.lost.insert(from, lost);
                let rel = (leaving && self.on && v.released.contains(&from))
                    .then(|| send(from, Msg::Released));
                let mut out = self.state_to(&[from][..stale as usize]);
                out.extend(rel);
                out
            }
            // Elections run in the groups and the state can lag them (`drain` drops old ballots).
            Msg::Next { group, .. } if self.on && group as usize >= self.ngroups() => vec![],
            Msg::Next { group, bal, req, n } if self.on => {
                let n = n.clamp(1, self.cfg.chunk.min(u32::MAX as u64) as u32);
                // Keep only the newest request per (node, group): bounded by nodes x groups.
                self.v.queue.retain(|q| (q.0, q.1) != (from, group));
                self.v.queue.push_back((from, group, bal, req, n));
                self.drain(now)
            }
            // Only while the lease is held (bug 36: also after; `drain` likewise).
            Msg::Position { req }
                if self.on && (!self.v.quit || bug(208)) && (now < self.v.lease || bug(36)) =>
            {
                let (ep, rev) = (self.v.ep, self.v.next - 1);
                vec![send(from, Msg::Pos { req, ep, rev })]
            }
            Msg::Cut(want) if self.on && !self.v.quit && now < self.v.lease => {
                for (v, w) in self.v.cut.iter_mut().zip(want) {
                    *v = (*v).max(w);
                }
                let cut = self.state.as_ref().unwrap().cut;
                if cut[0] >= want[0] && cut[1] >= want[1] {
                    vec![send(from, Msg::CutAck(cut, self.v.next - 1))]
                } else {
                    vec![]
                }
            }
            Msg::Admin(op, e) if self.on => {
                // Two addresses queued together would commit the last, then roll it
                // back on the next tick when only that last Add is marked applied.
                if let Admin::Add(id, _) = &op {
                    if self.state.as_ref().is_none_or(|s| op.valid(s, &self.cfg.coords).is_err()) {
                        return vec![];
                    }
                    self.v.admin.retain(|(a, _)| !matches!(a, Admin::Add(i, _) if i == id));
                }
                let op = (op, e);
                // Deduped: `Node::admin` resends every 500 ms, so copies of one postponed Split
                // would fill the queue and drop later Add/Remove. Bug 108.
                let dup = self.v.admin.contains(&op) && !bug(108);
                if self.v.admin.len() < 64 && !dup {
                    self.v.admin.push(op);
                }
                vec![]
            }
            Msg::Epoch { req } => {
                // At most one pending read per group per node (hosts poll once per group).
                if self.v.reads.iter().filter(|r| r.0 == from).count() >= self.ngroups().max(1) {
                    let i = self.v.reads.iter().position(|r| r.0 == from).unwrap();
                    self.v.reads.remove(i);
                }
                self.v.reads.push((from, req));
                vec![]
            }
            Msg::Abandon { group, bal, v } if self.on => {
                let s = (self.state.as_ref()).and_then(|s| s.groups.get(group as usize));
                if s.is_some_and(|g| (g.leader, g.bal) == (from, bal)) {
                    self.v.abandon.insert(group, (from, bal, v));
                }
                vec![]
            }
            // Revisions the group never got (nor kept data at, `void`) up to the last one issued.
            Msg::Stuck { group, wm } if self.on => {
                let (Some(s), v) = (&self.state, &mut self.v) else {
                    return vec![];
                };
                let Some(gr) = s.groups.get(group as usize) else {
                    return vec![];
                };
                let d = v.down.entry(group).or_default();
                *d = if wm > d.0 || now > d.2 + 1000 {
                    (wm, now, now, wm)
                } else {
                    (d.0, d.1, now, d.3.min(wm))
                };
                let (x, rev, groups) = (fenced(v, group, gr), v.next - 1, s.groups.len() as u32);
                let m = Msg::Fence { group, v: x, rev, groups };
                (x < rev).then(|| send(from, m)).into_iter().collect()
            }
            // Next, Position, GetState, Admin while not serving (Grant, Pos, Ep refused above).
            _ => self.state_to(&[from]),
        }
    }

    pub fn tick(&mut self, now: u64) -> Vec<Act> {
        // A tick gap: we were paused, and heartbeats queued meanwhile look fresh. No
        // liveness-based replacement until they aged out.
        if self.v.last_tick != 0 && now > self.v.last_tick + PRIMARY_TIMEOUT / 2 {
            self.v.quiet = now + LEADER_TIMEOUT + PING;
        }
        self.v.last_tick = now;
        let acts = self.reg.tick(now);
        let mut out = self.wrap(now, acts);
        // A blank acceptor already has a recovery proposer. Starting a second
        // ballot for bootstrap, Epoch reads or takeover can keep outbidding
        // both recovery and the serving primary while return routes converge.
        if !self.voting() {
            return out;
        }
        // Rotating broadcast order alone does not distribute primaries: simultaneous
        // ballots favor the largest proposer id. Give the preferred voter a head start
        // at bootstrap, including over queued Epoch reads. Everyone still answers register
        // traffic and may take over if the preferred voter is absent.
        if self.cell.count > 1 && self.state.is_none() && self.id != self.cfg.coords[0] {
            let since = *self.v.voting_since.get_or_insert(now);
            if now - since < self.timeout {
                return out;
            }
        }
        // Grants since the last push (at most one per ms) are pushed by the next tick.
        let v = &self.v;
        if self.on
            && !v.quit
            && now < v.lease
            && !v.watch.is_empty()
            && v.pushed.is_some_and(|p| p.1 < v.next - 1 && now > p.0)
        {
            out.extend(self.push(now));
        }
        // Bug 121: a pending Epoch read takes the tick's write (starves decisions and the lease).
        if !self.v.inflight && (self.v.reads.is_empty() || !bug(121)) {
            out.extend(self.decide(now));
        }
        // Any write serves the pending reads (`propose`); else a read of its own.
        if !self.v.inflight && !self.v.reads.is_empty() {
            out.extend(self.propose(now, cas(|_| false)));
        }
        out
    }

    /// At most one register write: a takeover, a reservation or the primary's decisions.
    fn decide(&mut self, now: u64) -> Vec<Act> {
        let Some(s) = self.state.as_ref() else {
            return self.done(now, Err(UNKNOWN.into()));
        };
        let l = self.cfg.seq_lease;
        if self.v.quit {
            // Abdicate: serving stopped first (`drain`, Position; bug 208: it goes on).
            let id = self.id;
            let free = cas(move |s| std::mem::replace(&mut s.seq.owner, NO_OWNER) == id);
            return if self.on { self.propose(now, free) } else { vec![] };
        }
        if !self.on {
            // No owner (none ever, or it abdicated): no lease to outwait; the version check
            // below still lets only one of concurrent takeovers win (bug 124: any owner). Bug 37:
            // outwaits L only, no margin for a slower owner clock.
            let fresh = s.seq.owner == NO_OWNER || bug(124);
            if !fresh
                && (now.saturating_sub(self.v.last_primary) <= self.timeout
                    || now.saturating_sub(self.v.seen) < l + if bug(37) { 0 } else { l / 10 })
            {
                return vec![];
            }
            self.v.last_primary = now;
            self.timeout = PRIMARY_TIMEOUT + self.rng.below(PRIMARY_TIMEOUT);
            let (id, v) = (self.id, s.version);
            // SeqTakeover: the version check makes the register's `seq.ep` the one seen here.
            return self.propose(
                now,
                cas(move |s| {
                    let ep = s.seq.ep.checked_add(1).filter(|_| s.version == v);
                    ep.map(|ep| (s.seq.ep, s.seq.owner) = (ep, id)).is_some()
                }),
            );
        }
        let mut out = vec![];
        if now >= self.v.last_ping + PING {
            self.v.last_ping = now;
            out = self.state_to(&self.cfg.coords);
        }
        let (ep, chunk, v) = (self.v.ep, self.cfg.chunk, &self.v);
        let reserve = v.lim.saturating_add(1) < v.next.saturating_add(chunk / 2)
            || !v.queue.is_empty()
            || now + l * 2 / 3 >= v.lease;
        // A successful register round can itself consume a third of the lease.
        // Fold decisions into the next renewal rather than starving them forever.
        if reserve && (!v.reserved_only || now >= v.lease) {
            self.v.reserved_only = true;
            out.extend(self.propose(
                now,
                cas(move |s| {
                    let r = s.seq.res.checked_add(chunk).filter(|_| s.seq.ep == ep);
                    r.map(|r| s.seq.res = r).is_some()
                }),
            ));
            return out;
        }
        self.v.reserved_only = false;
        // Everything decided this tick goes into one CAS on `version`: admin ops, leader moves,
        // `prev` clears, at most one membership change per group (only while `prev` is empty).
        let mut n = s.clone();
        for (c, w) in n.cut.iter_mut().zip(self.v.cut) {
            *c = (*c).max(w);
        }
        // Kept (and re-applied) until a committed state shows their effect: a failed CAS
        // must not lose them.
        let coords = &self.cfg.coords;
        self.v.admin.retain(|(op, e)| {
            let applied = match op {
                Admin::Add(id, a) => s.nodes.get(id).is_some_and(|i| i.addr == *a),
                Admin::Remove(id) => s.nodes.get(id).is_none_or(|i| i.dead),
                // Applied, or another repartition came first (bug 122: applied again).
                _ => s.topo.last().is_some_and(|t| t.e != *e) && !bug(122),
            };
            !applied && op.valid(s, coords).is_ok()
        });
        if let Some(t) = s.topo.last().filter(|t| t.e != self.v.ep_at.0) {
            self.v.ep_at = (t.e, s.version);
        }
        let v = &self.v;
        let silent = |n: NodeId| now.saturating_sub(*v.hb.get(&n).unwrap_or(&v.since));
        // Live: actually heard within LEADER_TIMEOUT (not merely unheard since a takeover).
        let live = |n: NodeId| v.hb.contains_key(&n) && silent(n) <= LEADER_TIMEOUT;
        let yielding = |m: &NodeId| v.yielding(m, now);
        // `m` reported version `x` or later; a remembered `x` is never older than the takeover
        // (it may come from an earlier tenure), an unknown one is taken as the takeover state
        // (injected bug `b`: no floor, as 0).
        let knows = |m: NodeId, x: Option<&u64>, b: u8| {
            let x = x.copied().unwrap_or(0).max(if bug(b) { 0 } else { v.base });
            v.vers.get(&m).copied().unwrap_or(0) >= x
        };
        // Wiped in place (a new data-dir nonce under a known id): tombstoned like a removal (it
        // may have promised before and voted since with empty state); it rejoins under a new id.
        for (id, i) in n.nodes.iter_mut() {
            match v.nonce.get(id) {
                Some(&x) if i.nonce == 0 => i.nonce = x,
                Some(&x) if x != i.nonce && !bug(46) => i.dead = true,
                _ => {}
            }
        }
        // Even replacing a follower bumps the ballot: step_down reports Unknown for every
        // pending write. Withhold grants through the CAS and ask the leader whether its
        // last grant settled. A lost grant, old peer or failed quorum must not block a
        // move forever. Recompute each decision in case the move no longer applies.
        let mut draining = BTreeSet::new();
        let drained = |g: u32| {
            let Some(gr) = s.groups.get(g as usize) else { return true };
            v.drain_grant(g, gr.bal).is_none_or(|(rev, issued)| {
                // An old grant may only just have reached a live leader. Give it
                // a full probe window, without restarting a silent leader's clock.
                let (since, timeout) = if live(gr.leader) {
                    // A planned restart leaves room for a replication retransmit.
                    // Once a heartbeat expires, fail over on the normal deadline.
                    let timeout =
                        if yielding(&gr.leader) { 3 * LEADER_TIMEOUT } else { LEADER_TIMEOUT };
                    (v.draining.get(&(g, gr.bal)).copied().unwrap_or(now), timeout)
                } else {
                    (issued, LEADER_TIMEOUT)
                };
                v.drained.get(&g) == Some(&rev) || now.saturating_sub(since) >= timeout
            })
        };
        let (mut apart, mut queued) = (vec![], false);
        for (op, _) in &v.admin {
            match op {
                Admin::Add(id, addr) => {
                    let i = n.nodes.entry(*id).or_default();
                    if i.dead && bug(9) {
                        *i = NodeInfo::default();
                    }
                    // New, or at a new address (restarted elsewhere; a removed one learns it is).
                    i.addr = addr.clone();
                }
                Admin::Remove(id) => {
                    // A grant can precede the first heartbeat, especially after takeover.
                    // Drain all affected ballots before the tombstone fences the node.
                    let mut affected =
                        (0..).zip(&s.groups).filter(|(_, gr)| gr.members.contains(id));
                    draining.extend(affected.clone().map(|(g, gr)| (g, gr.bal)));
                    if !affected.all(|(g, _)| drained(g)) {
                        continue;
                    }
                    if let Some(i) = n.nodes.get_mut(id) {
                        i.dead = true;
                    }
                }
                Admin::Split(_) | Admin::Ranges(_) => {
                    // Postponed while a replica of a moving group is down or needs a snapshot
                    // (`(g, 0)`): the snapshot/GC freeze would block it for the whole move. Rule (a):
                    // nor unless its leader reports every member at or past its log start
                    // (`(g, MAX - 1)`) for the current members, nor while one lists a joiner.
                    let busy = |r: &Ranges| {
                        changed(&n.topo[0].ranges, r).iter().any(|&(o, p)| {
                            let gs = [o, p].map(|g| n.groups.get(g as usize).map(|gr| (g, gr)));
                            gs.into_iter().flatten().any(|(g, gr)| {
                                !gr.new.is_empty()
                                    || !knows(gr.leader, v.moved.get(&g), 120)
                                    || !self.has(&gr.leader, (g, u64::MAX - 1))
                                    || gr.members.iter().any(|m| {
                                        !live(*m) || self.has(m, (o, 0)) || self.has(m, (p, 0))
                                            // A tombstoned member is about to be replaced: its
                                            // joiner could not snapshot during the move.
                                            || n.nodes.get(m).is_none_or(|i| i.dead)
                                    })
                            })
                        })
                    };
                    // A merge waits for colocation, converged below one replica at a time.
                    let ep = n.next_epoch(op).ok();
                    let far = match (op, &ep) {
                        (Admin::Ranges(_), Some((r, _))) => n.apart(r),
                        _ => vec![],
                    };
                    if !far.is_empty() {
                        // Only the oldest pending repartition colocates: two merges with other
                        // targets would move a replica back and forth forever, each undoing the
                        // other's colocation before it applies (seed 4752852).
                        if !queued {
                            apart = far;
                        }
                    } else if let Some((ranges, g)) = ep.filter(|x| !busy(&x.0)) {
                        n.groups.extend(g);
                        // Keys move: a group's skipped revisions may end up in another.
                        n.groups.iter_mut().for_each(|g| g.lo = 0);
                        let e = n.topo[0].e + 1;
                        n.topo.push(Epoch { e, ranges });
                    }
                    queued = true;
                }
            }
        }
        // Prune once every member of every losing group reported its Seal applied.
        let mut pairs = n.moving();
        if let [_, l] = &n.topo[..] {
            // A joiner of both (no state, snapshot after prune) needs no Seal. Its `(g, MAX)`
            // reports carry no epoch: only from a heartbeat that knew this move (a delayed one
            // from joining an earlier move must not stand in for a lagging member's Seal).
            let since = if v.ep_at.0 == l.e { v.ep_at.1 } else { u64::MAX };
            let knew = |m: &NodeId| v.vers.get(m).is_some_and(|&x| x >= since);
            let sealed = |(g, p): (u32, u32)| {
                let ok = |m: &NodeId| {
                    self.has(m, (g, l.e))
                        || knew(m) && self.has(m, (g, u64::MAX)) && self.has(m, (p, u64::MAX))
                };
                // Injected bug 25 (sim/obj_dst.rs): prune once any member applied the Seal.
                // Only once both have no `prev`: a removed replica of p still applies p (ungated
                // after prune) and may serve a snapshot without g's pre-Seal rows.
                let free = [g, p].iter().all(|&x| n.groups[x as usize].prev.is_empty());
                let mut ms = n.groups[g as usize].members.iter();
                if bug(25) {
                    ms.any(ok)
                } else {
                    // A tombstoned member that is down (not heartbeating) is replaced: no Seal
                    // needed (else it and a joiner waiting for this prune block each other).
                    free && ms.all(|m| ok(m) || !live(*m) && n.nodes.get(m).is_some_and(|i| i.dead))
                }
            };
            if pairs.iter().all(|&p| sealed(p)) {
                n.topo.remove(0);
                pairs.clear();
            }
        }
        let e = n.topo.last().map_or(0, |t| t.e);
        for (id, i) in n.nodes.iter_mut() {
            let owes =
                |&g: &u32| n.groups[g as usize].members.contains(id) && !self.has(id, (g, e));
            i.owes = pairs.iter().map(|p| p.0).filter(owes).collect();
        }
        let roots = move_roots(&pairs);
        let moves = |g: u32| roots.contains_key(&g);
        let nodes = n.nodes.clone();
        let gone = |m: &NodeId| nodes.get(m).is_none_or(|i| i.dead);
        let leaving = |m: &NodeId| v.leaving.contains(m);
        // A leaving node is replaced like a dead one.
        let dead = |m: &NodeId| gone(m) || leaving(m) || silent(*m) > self.cfg.dead_timeout;
        let up = |m: &NodeId| live(*m) && !dead(m);
        // Not re-added to a group it left before it reported the state that removed it.
        let back = |m: &NodeId, g: u32| knows(*m, v.left.get(&(*m, g)), 119);
        // Replicas per usable (live, not dead, heard by this leader) node: replacement targets.
        let placement = self.placement;
        let mut load: BTreeMap<_, _> = (nodes.keys())
            .filter(|&m| up(m) && v.hb.contains_key(m))
            .map(|&m| (m, placement.empty()))
            .collect();
        for gr in &n.groups {
            for m in &gr.members {
                if let Some(l) = load.get_mut(m) {
                    l.add(gr.home);
                }
            }
        }
        // A dead member of a moving pair, or one that needs a snapshot of it (reported as seal
        // `(g, 0)`), would block prune forever: it leaves both groups (its rows of the pair go
        // with both slots) for a joiner, which snapshots both after prune. Prune counts
        // current members only.
        // Connected sets of moving pairs (a group in several pairs): their members stay
        // identical, so a replacement covers every group of the set.
        let mut sets = BTreeMap::<_, MoveSet>::new();
        for (&g, &root) in &roots {
            sets.entry(root).or_default().groups.push(g);
        }
        for &pair in &pairs {
            sets.entry(roots[&pair.0]).or_default().pairs.push(pair);
        }
        // Keep pair order: a member can be stuck on just one edge of the set.
        for &(o, p) in &pairs {
            let MoveSet { groups: gs, pairs: lose } = &sets[&roots[&o]];
            let ms: Vec<NodeId> =
                (gs.iter()).flat_map(|&g| n.groups[g as usize].members.iter().copied()).collect();
            // A tombstoned one first: a silent one may come back (rule (a): a joiner can't count).
            // Stuck: needs a snapshot with state, or of one group only (not a joiner of both).
            let half = |m: &NodeId| self.has(m, (o, u64::MAX)) != self.has(m, (p, u64::MAX));
            let stuck = |m: &NodeId| self.has(m, (o, 0)) || self.has(m, (p, 0)) || half(m);
            let cands = (ms.iter().filter(|m| gone(m)))
                .chain(ms.iter().filter(|m| dead(m)))
                .chain(ms.iter().filter(|m| stuck(m)));
            // Rule (a): not while another joiner waits (for prune): two would leave no majority.
            let idle =
                |m: &NodeId| (gs.iter()).all(|&g| n.groups[g as usize].new.iter().all(|j| j == m));
            let free = gs.iter().all(|&g| n.groups[g as usize].prev.is_empty());
            // A silent (not tombstoned) one only while the others are live: its joiner can't
            // count, so a down other (maybe wiped) would leave the new config no quorum, and
            // The move holds the joiner's snapshot until prune, which needs `prev` cleared.
            // (Heard by this leader: one never heard counts as live for a while after takeover.)
            // A tombstoned member still counts while it is live and has been heard from since
            // this state: a wiped one's last heartbeat predates it.
            let up = |x: &NodeId| {
                live(*x)
                    && v.hb.contains_key(x)
                    && (!gone(x) || v.hb.get(x).is_some_and(|&t| t >= v.seen))
            };
            // Not right after a pause: heartbeats queued meanwhile look fresh.
            let calm = now >= v.quiet;
            // ...and only once the others applied the Seal of each losing group of the set (or
            // join all of it): prune needs them, and one that can no longer apply it (it needs a
            // snapshot, frozen by the move) would wedge the set behind the joiner (seed 985861).
            let sealed = |x: &NodeId| {
                (lose.iter()).all(|&(g, q)| {
                    self.has(x, (g, e)) || self.has(x, (g, u64::MAX)) && self.has(x, (q, u64::MAX))
                })
            };
            // A tombstoned one too: an admin-removed member still serves and applies the Seal,
            // so replacing it while another can't (stuck) wedges the set (seeds 160734, 1236625);
            // then the stuck one goes first (the next candidate). (A tombstoned one that is down
            // needs no replacement for prune.)
            let others =
                |m: &NodeId| bug(77) || calm && ms.iter().all(|x| x == m || up(x) && sealed(x));
            let mut cands = cands;
            let Some(&m) = cands.find(|m| free && idle(m) && others(m)) else {
                continue;
            };
            // Replaced in both by a joiner.
            let eligible = |x: &NodeId| gs.iter().all(|&g| back(x, g));
            let Some(new) = placement.pick(&load, &ms, m, n.groups[o as usize].home, eligible)
            else {
                continue;
            };
            // The whole set changes ballots together. Freeze even idle groups
            // while the others settle so a new grant cannot race the joint move.
            draining.extend(gs.iter().map(|&g| (g, n.groups[g as usize].bal)));
            if !gs.iter().copied().all(drained) {
                continue;
            }
            for &g in gs {
                let gr = &mut n.groups[g as usize];
                if gr.members.contains(&m) {
                    reconfig(gr, m, new, &live, &yielding, &mut load);
                }
            }
        }
        let (mut moved, mut changed, mut skipped) = (vec![], false, false);
        let last = v.next - 1;
        // A skip clears only above every skip that stays: their streams' W must be able to pass
        // the floor it raises, else every watch on them would end at once, again and again.
        let past = |g: u32, s: u64| v.down.get(&g).is_some_and(|d| d.0 >= s);
        let stays = |(g, gr): &(u32, &Group)| gr.skip.0 > 0 && !past(*g, gr.skip.0);
        let held = (0u32..).zip(&n.groups).filter(stays).map(|x| x.1.skip.0);
        let held = held.min().unwrap_or(u64::MAX);
        for (g, gr) in (0u32..).zip(n.groups.iter_mut()) {
            let Some(b) = gr.bal.checked_add(1) else {
                continue;
            };
            // Its leader gave it up (`group::STUCK`): elected again, every revision it may hold
            // but never reported committed voided (the next leader's log keeps no data there).
            if let Some(&(_, _, x)) =
                (v.abandon.get(&g)).filter(|a| (a.0, a.1) == (gr.leader, gr.bal))
            {
                (gr.void, gr.bal) = ((x, last), b);
                continue;
            }
            if gr.void != (0, 0) && v.done.get(&g) == Some(&(gr.leader, gr.bal)) {
                gr.void = (0, 0);
            }
            // Down for SKIP_AFTER (its leadership moved since its last grant), with revisions
            // past every watch stream's watermark and its fence: skipped from the lowest one,
            // renewed each second while it stays down. A watermark past the skip clears it.
            let d = v.down.get(&g).copied().unwrap_or_default();
            let away = v.last_grant(g).map_or(0, |x| x.1) < gr.bal;
            if gr.skip.0 > 0 && d.0 >= gr.skip.0 && gr.skip.0 < held {
                gr.skip = (0, gr.skip.0 + 1);
            } else if now < d.2 + 1000
                && now >= d.1 + skip_after()
                && away
                && now >= v.skipped + 1000
                && last > gr.skip.0
                && d.0 < fenced(v, g, gr)
            {
                if gr.skip.0 == 0 {
                    gr.lo = d.3;
                }
                (gr.skip.0, skipped) = (last, true);
            }
            if gr.skip.0 > 0 && now < d.2 + 1000 && d.3 < gr.lo {
                gr.lo = d.3;
            }
            // Compare reports to this group's change, not the latest global version: moves
            // in other triples and sequencer reservations can outrun every heartbeat.
            let waits = |m: &NodeId| self.waits(m, g);
            // `s` lists it (one added this tick is not listed yet) and it saw its addition.
            let listed = |m: &NodeId| s.groups.get(g as usize).is_some_and(|x| x.new.contains(m));
            let reported = |m: &NodeId, since: Option<&u64>| {
                let floor = v.base.max(since.copied().unwrap_or(0));
                v.vers.get(m).is_some_and(|&x| x >= floor)
            };
            let seen = |m: &NodeId| listed(m) && reported(m, v.moved.get(&g));
            gr.new.retain(|m| gr.members.contains(m) && (!seen(m) || waits(m)));
            let lost = v.lost.get(&gr.leader).is_some_and(|l| l.binary_search(&g).is_ok())
                && reported(&gr.leader, v.elected.get(&g));
            let ready = |m: NodeId| up(&m) && !waits(&m);
            let l = gr.leader;
            let removed = gone(&l) && v.nonce.get(&l) == nodes.get(&l).map(|i| &i.nonce);
            // SIGTERM has no Admin::Remove to drain grants. A replacement deferred
            // past the tombstone (e.g. waiting for a spare) can also have fresh grants.
            // Only pause when we actually have a move, never while waiting for one.
            let mut drain = || {
                draining.insert((g, gr.bal));
                drained(g)
            };
            // A handoff followed by replacement would preempt the successor's writes again.
            // Do both in one ballot when the staying replicas alone can form both majorities.
            // Otherwise hand off promptly even if membership has to wait.
            if (leaving(&l) || removed)
                && live(l)
                && !lost
                && !moves(g)
                && gr.prev.is_empty()
                && gr.new.is_empty()
                && gr.members.iter().filter(|&&m| ready(m)).count() > gr.members.len() / 2
                && let Some(new) = placement.pick(&load, &gr.members, l, gr.home, |m| back(m, g))
            {
                if !drain() {
                    continue;
                }
                moved.push(l);
                changed |= reconfig(gr, l, new, &ready, &yielding, &mut load);
                continue;
            }
            // A restart uses the same grant drain as leave, but never marks a replica dead.
            let stays = |m: &NodeId| ready(*m) && !gr.new.contains(m) && !yielding(m);
            if (leaving(&gr.leader) || yielding(&gr.leader))
                && let Some(&new) = gr.members.iter().find(|m| stays(m))
            {
                if !lost && !drain() {
                    continue;
                }
                moved.push(gr.leader);
                (gr.leader, gr.bal) = (new, b);
                continue;
            }
            // A removed leader stops serving but may still heartbeat. Not a wiped one: it
            // votes with empty state, so it is replaced (`reconfig`) rather than bypassed.
            if !live(gr.leader) || removed || lost {
                // Leader move within `members`; `prev` stays until the new leader is established.
                // Another member first (a lost one may be snapshotting: it can't lead).
                let ms = || gr.members.iter().filter(|&&m| live(m) && !gone(&m));
                // Preferably one not waiting for a snapshot of g (no data to lead on).
                // A joiner only when no other member is live (bug 81).
                let old = |m: &NodeId| !gr.new.contains(m) || bug(81);
                let other = ms().filter(|&&m| m != gr.leader).min_by_key(|m| {
                    let waiting = waits(m);
                    (waiting, !waiting && !old(m), yielding(m))
                });
                if let Some(&new) = other.or_else(|| ms().find(|_| lost)) {
                    // The first heartbeat can lag a grant or a coordinator takeover.
                    if !lost && !drain() {
                        continue;
                    }
                    moved.push(gr.leader);
                    (gr.leader, gr.bal) = (new, b);
                    continue;
                }
                // Every member removed: the live removed leader still drives the replacement
                // Otherwise the removed leader would leave the replacement stuck (bug 92).
                if !removed || !live(gr.leader) || lost || bug(92) {
                    continue;
                }
            }
            if !gr.prev.is_empty() {
                if v.done.get(&g) == Some(&(gr.leader, gr.bal)) {
                    gr.prev.clear();
                }
                continue;
            }
            // No membership change while g moves: a row's owner is ambiguous, so snapshots
            // and slot removal (owner-filtered) must wait.
            // Nor while another joiner waits (two could leave one base-state holder).
            let idle = |m: &NodeId| bug(73) || gr.new.iter().all(|j| j == m);
            let Some(&out) = (gr.members.iter()).find(|m| !moves(g) && dead(m) && idle(m)) else {
                continue;
            };
            let Some(new) = placement.pick(&load, &gr.members, out, gr.home, |m| back(m, g)) else {
                continue;
            };
            if !drain() {
                continue;
            }
            changed |= reconfig(gr, out, new, &live, &yielding, &mut load);
        }
        // Colocation for a pending merge: one replica of a group `o` to its pair set's root's members.
        // (Not once a Split queued after it started a move.)
        apart.retain(|_| pairs.is_empty());
        for (o, xs, ys) in &apart {
            let gr = &s.groups[*o as usize];
            let Some(&x) = xs.first() else { continue };
            let Some(y) =
                placement.pick(&load, &gr.members, x, gr.home, |m| ys.contains(m) && back(m, *o))
            else {
                continue;
            };
            if gr.prev.is_empty() && (gr.new.is_empty() || bug(73)) && !changed {
                draining.insert((*o, gr.bal));
                if !drained(*o) {
                    continue;
                }
                changed = reconfig(&mut n.groups[*o as usize], x, y, &live, &yielding, &mut load);
            }
        }
        // Stagger the first copy when new nodes appear in several cells at once.
        let mut next_balance = v.next_balance;
        if n.nodes.len() > s.nodes.len() {
            next_balance = next_balance.max(now + self.cell.index as u64 * COPY_SPACING);
        }
        // Rebalance (one replica per tick): repair rack collisions, then balance node loads. Not
        // while a split/merge is queued: it would undo the colocation it waits on.
        let moving =
            (self.v.admin.iter()).any(|a| matches!(a.0, Admin::Split(_) | Admin::Ranges(_)));
        if !changed
            && moved.is_empty()
            && draining.is_empty()
            && now >= next_balance
            && (!moving || bug(100))
            && let Some((g, hi, lo)) = placement.balance(
                &load,
                &n.groups,
                |g, gr| {
                    s.groups.get(g as usize) == Some(gr)
                        && !moves(g)
                        && gr.prev.is_empty()
                        && (gr.new.is_empty() || bug(73))
                        && live(gr.leader)
                },
                back,
            )
        {
            let gr = &mut n.groups[g as usize];
            draining.insert((g, gr.bal));
            if drained(g) {
                reconfig(gr, hi, lo, &live, &yielding, &mut load);
            }
        }
        // Leader balance (one move, when nothing else changes; see `leader_move`): not of a
        // moving group, nor to a node waiting for a snapshot of any group: while it catches up
        // it would hold up the groups it leads.
        let mut leads: BTreeMap<NodeId, usize> = load.keys().map(|&m| (m, 0)).collect();
        for gr in &n.groups {
            leads.entry(gr.leader).and_modify(|c| *c += 1);
        }
        // Only applied leader hops and the final reservation can still change n. Avoid
        // comparing every group again for auto-split and for the no-op return.
        let mut unchanged = n == *s;
        if unchanged && !moving && draining.is_empty() {
            let ok = |g: u32, m: &NodeId| !moves(g) && !self.catching_up(m) && !yielding(m);
            let hops = leader_move(&n.groups, &leads, placement, ok);
            draining.extend(hops.iter().map(|&(g, _)| (g, s.groups[g as usize].bal)));
            if hops.iter().all(|&(g, _)| drained(g)) {
                for (g, m) in hops {
                    let gr = &mut n.groups[g as usize];
                    (gr.leader, gr.bal) = (m, gr.bal + 1);
                    unchanged = false;
                }
            }
        }
        // Drained as far as it can be: in no `prev`, leads only where no other member is up, is
        // a member only where every usable node already is and every other is live with data.
        let released = (v.leaving.iter().copied())
            .filter(|x| {
                (0u32..).zip(&s.groups).all(|(g, gr)| {
                    !gr.prev.contains(x)
                        && (gr.leader != *x || !gr.members.iter().any(up))
                        && (!gr.members.contains(x)
                            || load.keys().all(|m| gr.members.contains(m))
                                && (gr.members.iter())
                                    .all(|m| m == x || live(*m) && !self.waits(m, g)))
                })
            })
            .collect();
        for &(group, bal) in &draining {
            if !drained(group) && (!v.draining.contains_key(&(group, bal)) || now == v.last_ping) {
                let Some((rev, _)) = v.drain_grant(group, bal) else { continue };
                out.push(send(s.groups[group as usize].leader, Msg::Drain { group, bal, rev }));
            }
        }
        self.v.draining = draining
            .into_iter()
            .map(|key| (key, v.draining.get(&key).copied().unwrap_or(now)))
            .collect();
        self.v.released = released;
        self.v.next_balance = next_balance;
        // Auto split (`cfg.split`), when nothing else changes: the largest range, queued like
        // `Admin::Split`.
        let r = &s.topo[0].ranges;
        let target = self.cell.share(self.cfg.split as usize * load.len());
        if unchanged && !moving && s.topo.len() == 1 && r.len() < target {
            let i = (0..r.len()).max_by_key(|&i| width(r, i));
            (self.v.admin).extend(i.map(|i| (Admin::Split(r[i].1), s.topo[0].e)));
        }
        for m in moved {
            self.v.lost.remove(&m);
        }
        if skipped {
            self.v.skipped = now;
        }
        if reserve && let Some(res) = n.seq.res.checked_add(chunk) {
            n.seq.res = res;
            unchanged &= res == s.seq.res;
        }
        debug_assert_eq!(unchanged, n == *s);
        if unchanged {
            return out;
        }
        for (g, (a, b)) in (0u32..).zip(s.groups.iter().zip(&n.groups)) {
            let has = |x: &Group, m| x.members.contains(m) || x.prev.contains(m);
            if a.members != b.members {
                self.v.moved.insert(g, s.version + 1);
                // Allow one copy per tick in a single cell. Additional cells share
                // the bandwidth. Repairs and admin requests never wait on this.
                self.v.next_balance = now + (self.cell.count - 1) as u64 * COPY_SPACING;
            }
            if a.bal != b.bal {
                self.v.elected.insert(g, s.version + 1);
            }
            for m in a.members.iter().chain(&a.prev).filter(|m| !has(b, m)) {
                self.v.left.insert((*m, g), s.version + 1);
            }
        }
        let v = s.version;
        // `n.version == v`: the CAS bumps it.
        out.extend(self.propose(now, cas(move |s| std::mem::replace(s, n.clone()).version == v)));
        out
    }
}

fn send(to: NodeId, msg: Msg) -> Act {
    Action::Send { to, msg }
}

/// Coordinator-local hints, never used to route data. Ordinals survive disk replacement.
#[derive(Clone, Copy, Debug)]
pub struct Placement {
    pub racks: u32,
    pub cores: usize,
}

impl Default for Placement {
    fn default() -> Self {
        Self { racks: 0, cores: 8 }
    }
}

struct Load {
    total: usize,
    cores: Vec<usize>,
}

impl Load {
    fn add(&mut self, home: u32) {
        self.total += 1;
        let i = home as usize % self.cores.len();
        self.cores[i] += 1;
    }

    fn core(&self, home: u32) -> usize {
        self.cores[home as usize % self.cores.len()]
    }
}

impl Placement {
    fn empty(self) -> Load {
        Load { total: 0, cores: vec![0; self.cores.max(1)] }
    }

    fn duplicate(self, ms: &[NodeId], out: NodeId) -> bool {
        self.conflict(ms, out, out)
    }

    fn conflict(self, ms: &[NodeId], out: NodeId, new: NodeId) -> bool {
        let rack = |m: NodeId| m % 1000 % self.racks;
        self.racks > 1 && ms.iter().any(|&m| m != out && rack(m) == rack(new))
    }

    /// Emergency replacements must still progress when a rack is down.
    fn pick(
        self,
        load: &BTreeMap<NodeId, Load>,
        ms: &[NodeId],
        out: NodeId,
        home: u32,
        ok: impl Fn(&NodeId) -> bool,
    ) -> Option<NodeId> {
        load.iter()
            .filter(|(m, _)| !ms.contains(m) && ok(m))
            .min_by_key(|&(&m, l)| (self.conflict(ms, out, m), l.total, l.core(home)))
            .map(|(&m, _)| m)
    }

    /// Each move either adds a distinct rack, or preserves diversity and strictly lowers
    /// the sum of squared node loads. Core counts only break ties: no idle reshuffling.
    fn balance(
        self,
        load: &BTreeMap<NodeId, Load>,
        groups: &[Group],
        eligible: impl Fn(u32, &Group) -> bool,
        back: impl Fn(&NodeId, u32) -> bool,
    ) -> Option<(u32, NodeId, NodeId)> {
        let (&lo, least) = load.iter().min_by_key(|(_, l)| l.total)?;
        let (&hi, most) = load.iter().max_by_key(|(_, l)| l.total)?;
        let min = least.total;
        // With loads at most one apart the only possible improvement is a rack repair.
        let collision = |g: &Group| g.members.iter().any(|&m| self.duplicate(&g.members, m));
        if most.total <= min + 1 && (self.racks <= 1 || !groups.iter().any(collision)) {
            return None;
        }
        // One core and no racks: the first eligible group between the extremes is optimal.
        if self.racks <= 1 && self.cores == 1 {
            return (0..).zip(groups).find_map(|(g, gr)| {
                (eligible(g, gr)
                    && gr.members.contains(&hi)
                    && !gr.members.contains(&lo)
                    && back(&lo, g))
                .then_some((g, hi, lo))
            });
        }
        let mut targets: Vec<_> = load.iter().collect();
        targets.sort_unstable_by_key(|&(&m, l)| (l.total, m));
        let mut best = None;
        for (g, gr) in (0..).zip(groups) {
            if !eligible(g, gr) {
                continue;
            }
            for &out in &gr.members {
                let Some(src) = load.get(&out) else { continue };
                let dup = self.duplicate(&gr.members, out);
                if !dup && src.total <= min + 1 {
                    continue;
                }
                for &(&new, dst) in &targets {
                    if !dup && dst.total + 1 >= src.total {
                        break;
                    }
                    if gr.members.contains(&new) || !back(&new, g) {
                        continue;
                    }
                    let conflict = self.conflict(&gr.members, out, new);
                    if conflict && (!dup || dst.total + 1 >= src.total) {
                        continue;
                    }
                    let rank = (
                        dup && !conflict,
                        src.total,
                        Reverse(dst.total),
                        Reverse(dst.core(gr.home)),
                        src.core(gr.home),
                        out,
                        Reverse(new),
                        Reverse(g),
                    );
                    best = best.max(Some((rank, (g, out, new))));
                    if !conflict {
                        break;
                    }
                }
            }
        }
        best.map(|(_, mv)| mv)
    }
}

/// One leader-balance move, as `(group, new leader)` hops. `leads`: leaderships per usable node;
/// only a group with a usable leader and no membership change in progress moves, to a usable
/// member `m` with `ok(g, m)`. Directly from a node leading at least two more than a member of
/// one of its groups (most to least, breaking ties by core load then group);
/// else along the shortest chain from a node leading `l` to one leading at most `l - 2` (highest
/// `l` first): each hop moves a group led by the previous hop's receiver, so only the ends'
/// counts change (with contiguous replica sets the most and least loaded nodes often share no
/// group). Each move lowers the sum of squared counts, so balancing settles; none is left only
/// once no reassignment of the movable leaderships narrows the spread.
fn leader_move(
    groups: &[Group],
    leads: &BTreeMap<NodeId, usize>,
    placement: Placement,
    ok: impl Fn(u32, &NodeId) -> bool,
) -> Vec<(u32, NodeId)> {
    let (Some(&lo), Some(&hi)) = (leads.values().min(), leads.values().max()) else {
        return vec![];
    };
    if hi < lo + 2 {
        return vec![];
    }
    let usable = |m: &NodeId| leads.contains_key(m);
    // Per leader: (group, member) its leadership may go to, by group then member.
    let mut to: BTreeMap<NodeId, Vec<(u32, NodeId)>> = BTreeMap::new();
    let mut cores: BTreeMap<_, _> = leads.keys().map(|&m| (m, placement.empty())).collect();
    for (g, gr) in (0u32..).zip(groups) {
        if let Some(l) = cores.get_mut(&gr.leader) {
            l.add(gr.home);
        }
        if gr.prev.is_empty() && gr.new.is_empty() && gr.bal < u64::MAX && usable(&gr.leader) {
            let ms = (gr.members.iter()).filter(|m| **m != gr.leader && usable(m) && ok(g, m));
            to.entry(gr.leader).or_default().extend(ms.map(|&m| (g, m)));
        }
    }
    let one = (to.iter())
        .flat_map(|(l, es)| es.iter().map(move |&(g, m)| (leads[l], leads[&m], g, m)))
        .filter(|&(lc, mc, ..)| mc + 2 <= lc)
        .min_by_key(|&(lc, mc, g, m)| {
            let gr = &groups[g as usize];
            (Reverse(lc), mc, cores[&m].core(gr.home), Reverse(cores[&gr.leader].core(gr.home)), g)
        });
    if let Some((.., g, m)) = one {
        return vec![(g, m)];
    }
    let mut ls: Vec<usize> = leads.values().copied().filter(|&l| l >= lo + 2).collect();
    ls.sort_unstable_by(|a, b| b.cmp(a));
    ls.dedup();
    for l in ls {
        // Breadth first from every node leading `l`; `from`: how each node was reached.
        let mut from: BTreeMap<NodeId, Option<(NodeId, u32)>> =
            (leads.iter()).filter(|x| *x.1 == l).map(|x| (*x.0, None)).collect();
        let mut q: VecDeque<NodeId> = from.keys().copied().collect();
        while let Some(u) = q.pop_front() {
            for &(g, m) in to.get(&u).into_iter().flatten() {
                if from.contains_key(&m) {
                    continue;
                }
                from.insert(m, Some((u, g)));
                if leads[&m] + 2 <= l {
                    let mut hops = vec![];
                    let mut x = m;
                    while let Some(&Some((p, g))) = from.get(&x) {
                        hops.push((g, x));
                        x = p;
                    }
                    return hops;
                }
                q.push_back(m);
            }
        }
    }
    vec![]
}

/// One membership change unless the ballot would overflow: `prev:= members`, `out` replaced
/// by `new` (counted in `load`), ballot bumped, leader kept unless it leaves (then a live
/// member of old and new).
fn reconfig(
    gr: &mut Group,
    out: NodeId,
    new: NodeId,
    live: &impl Fn(NodeId) -> bool,
    yielding: &impl Fn(&NodeId) -> bool,
    load: &mut BTreeMap<NodeId, Load>,
) -> bool {
    let Some(bal) = gr.bal.checked_add(1) else {
        return false;
    };
    gr.prev = gr.members.clone();
    gr.new.retain(|&m| m != out);
    gr.new.push(new);
    for m in &mut gr.members {
        if *m == out {
            *m = new;
        }
    }
    if gr.leader == out {
        let keep = gr.members.iter().filter(|&&m| m != new && live(m)).min_by_key(|m| yielding(m));
        gr.leader = keep.copied().unwrap_or(new);
    }
    gr.bal = bal;
    load.get_mut(&new).unwrap().add(gr.home);
    true
}

#[cfg(test)]
#[path = "../../tests/unit/repl_coord.rs"]
mod tests;
