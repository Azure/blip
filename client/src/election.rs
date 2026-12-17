//! Shard leases. Every process renews a member Keepalive, `<group>.<name>`, each heartbeat.
//! One claim Keepalive per shard, `<group>.shard.<i>`, names its holder and is never renewed:
//! it is valid while the holder's member Keepalive is. A shard belongs to the live process that
//! hashes highest with it (rendezvous hashing), so a process joining or leaving moves only its
//! share. A process takes a shard by creating its claim, or by replacing a dead or empty holder
//! with a resourceVersion precondition, and hands one over by stopping it, then emptying the
//! holder. A claim's `spec.state` holds what each Controller leaves the shard's next holder
//! (see runtime.rs): its holder, the only process writing it, saves it every few seconds and when
//! it lets go; the next holder starts from it.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::runtime::discover;
use crate::{
    Api, Client, Error, MERGE_PATCH, Meta, Object as Obj, Resource, Result, SHARDS, rfc3339,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;

pub(crate) struct States {
    /// Per shard held, by Controller: the state it leaves the shard's next holder.
    pub(crate) shards: Mutex<HashMap<u32, Map<String, Value>>>,
    // The mask watch can coalesce a loss and reacquisition. Commits check the
    // acquisition they started under without locking the checkpoint map.
    epochs: [AtomicU64; SHARDS as usize],
    workers: [AtomicUsize; SHARDS as usize],
}

/// A worker acknowledges lease loss only after publishing its final checkpoint.
pub(crate) struct Worker(Arc<States>, usize);

impl Drop for Worker {
    fn drop(&mut self) {
        self.0.workers[self.1].fetch_sub(1, Ordering::Release);
    }
}

impl States {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            shards: Mutex::default(),
            epochs: [const { AtomicU64::new(0) }; SHARDS as usize],
            workers: [const { AtomicUsize::new(0) }; SHARDS as usize],
        })
    }

    pub(crate) fn worker(self: &Arc<Self>, shard: u32) -> Worker {
        self.workers[shard as usize].fetch_add(1, Ordering::Relaxed);
        Worker(self.clone(), shard as usize)
    }

    fn busy(&self, shard: u32) -> bool {
        self.workers[shard as usize].load(Ordering::Acquire) != 0
    }

    /// A preference change can reverse while workers are still stopping or
    /// a save is in flight. Finish releasing that claim, even at a newer RV,
    /// rather than overwrite its final publication with the last remote save.
    fn activate(
        &self,
        held: u64,
        mut next: u64,
        mine: &HashMap<u32, (String, Arc<Value>)>,
        actions: &mut Vec<Action>,
    ) -> u64 {
        let gained = next & !held;
        for i in (0..SHARDS).filter(|i| gained >> i & 1 == 1) {
            let (rv, saved) = &mine[&i];
            // Entries survive until the claim watch observes a different holder.
            if self.shards.lock().unwrap().contains_key(&i) {
                next &= !(1 << i);
                actions.push(Action::Release(i, rv.clone()));
            } else {
                self.acquire(i, saved.as_object().cloned().unwrap_or_default());
            }
        }
        next
    }

    pub(crate) fn acquire(&self, shard: u32, state: Map<String, Value>) {
        let mut shards = self.shards.lock().unwrap();
        shards.insert(shard, state);
        self.epochs[shard as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn epoch(&self, shard: u32) -> u64 {
        self.epochs[shard as usize].load(Ordering::Relaxed)
    }
}

/// FNV-1a, finished with MurmurHash3's fmix64 so every bit depends on every input byte.
pub(crate) fn hash(s: &str) -> u64 {
    let mut h = s.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    });
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^ h >> 33
}

/// A process's membership in one group of controllers. Share one election and its
/// write budget across all controllers in the group. Dropping it requests release.
pub struct Election {
    membership: Membership,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    sized: JoinHandle<()>,
}

/// A dedicated group may need only one shard. Extra labels are for observers;
/// members still discover each other with the group's own keepalive selector.
pub struct ElectionOptions {
    pub heartbeat: Duration,
    pub writes: usize,
    pub shards: u64,
    pub labels: BTreeMap<String, String>,
    pub member_state: Option<Box<dyn FnMut() -> Value + Send>>,
}

impl Default for ElectionOptions {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(10),
            writes: 32,
            shards: u64::MAX,
            labels: BTreeMap::new(),
            member_state: None,
        }
    }
}

#[derive(Clone)]
pub struct Membership {
    pub(crate) held: watch::Receiver<u64>,
    pub(crate) writes: Arc<Semaphore>,
    pub(crate) states: Option<Arc<States>>,
}

impl Membership {
    /// Current shard mask and subsequent changes, for idempotent background work.
    pub fn shards(&self) -> watch::Receiver<u64> {
        self.held.clone()
    }

    pub(crate) fn epoch(&self, shard: u32) -> u64 {
        self.states.as_ref().map_or(0, |s| s.epoch(shard))
    }

    /// Wait for write capacity only for the acquisition that started this reconcile.
    pub(crate) async fn write(mut self, shard: u32, epoch: u64) -> Option<OwnedSemaphorePermit> {
        let states = self.states;
        let lost = |mask: &u64| {
            mask >> shard & 1 == 0 || states.as_ref().is_some_and(|s| s.epoch(shard) != epoch)
        };
        let permit = tokio::select! {
            biased;
            _ = self.held.wait_for(lost) => return None,
            p = self.writes.acquire_owned() => p.expect("never closed"),
        };
        // The permit could have arrived between polling the watch and the semaphore.
        (!lost(&self.held.borrow())).then_some(permit)
    }

    /// Forget checkpoints for deleted controllers in a dynamic group.
    pub fn retain(&self, keep: impl Fn(&str) -> bool) {
        let Some(states) = &self.states else { return };
        for m in states.shards.lock().unwrap().values_mut() {
            m.retain(|n, _| keep(n));
        }
    }
}

impl Election {
    /// `group` and `name` are DNS labels. The name must be unique among the group's
    /// live processes. Each claim is saved under `<group>.shard.<number>`.
    pub fn start(client: &Client, group: &str, name: &str) -> Result<Self> {
        Self::with_options(client, group, name, ElectionOptions::default())
    }

    /// Set the member heartbeat and simultaneous commits per held shard.
    pub fn with_limits(
        client: &Client,
        group: &str,
        name: &str,
        heartbeat: Duration,
        writes: usize,
    ) -> Result<Self> {
        Self::with_options(
            client,
            group,
            name,
            ElectionOptions {
                heartbeat,
                writes,
                ..Default::default()
            },
        )
    }

    pub fn with_options(
        client: &Client,
        group: &str,
        name: &str,
        options: ElectionOptions,
    ) -> Result<Self> {
        let ElectionOptions {
            heartbeat, writes, ..
        } = options;
        for s in [group, name] {
            if s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(Error::new(
                    "Election",
                    "group and member names must be DNS labels",
                ));
            }
        }
        if heartbeat < Duration::from_secs(2)
            || heartbeat.as_secs() > u32::MAX as u64 / 4
            || writes == 0
            || writes > Semaphore::MAX_PERMITS.min(u32::MAX as usize) / SHARDS as usize
        {
            return Err(Error::new("Election", "invalid heartbeat or write limit"));
        }
        let (held_tx, held) = watch::channel(0);
        let (stop, stopped) = watch::channel(false);
        let states = States::new();
        let task = tokio::spawn(run(
            group.into(),
            client.clone(),
            name.into(),
            options,
            held_tx,
            states.clone(),
            stopped,
        ));
        let permits = Arc::new(Semaphore::new(0));
        let sized = tokio::spawn(size(permits.clone(), held.clone(), writes));
        let membership = Membership {
            held,
            writes: permits,
            states: Some(states),
        };
        Ok(Self {
            membership,
            stop,
            task,
            sized,
        })
    }

    #[doc(hidden)]
    pub fn membership(&self) -> Membership {
        self.membership.clone()
    }

    /// Release claims and allow outstanding commits to finish.
    pub async fn shutdown(mut self) {
        self.stop.send_replace(true);
        let _ = tokio::time::timeout(Duration::from_secs(10), &mut self.task).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut self.sized).await;
    }
}

impl Drop for Election {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

/// Keeps `per` permits for each shard held, and two shards' worth for one: its commits still
/// go to every Tenon node it talks to, and those a slow one holds up (each 429 is retried a
/// second later) must leave it enough. Taking permits back waits for the commits holding them,
/// so once nothing is held and the election has ended, none is in flight.
async fn size(permits: Arc<Semaphore>, mut held: watch::Receiver<u64>, per: usize) {
    let mut have = 0;
    loop {
        let n = held.borrow_and_update().count_ones() as usize;
        let want = if n == 0 { 0 } else { n.max(2) * per };
        if want > have {
            permits.add_permits(want - have);
        } else if want < have {
            let back = permits.acquire_many((have - want) as u32).await;
            back.expect("never closed").forget();
        }
        have = want;
        if held.changed().await.is_err() {
            return;
        }
    }
}

const KEEPALIVES: &str = "coordination.tenon.io/v1alpha1";
/// How often the claims held save their state, if it changed.
const SAVE: Duration = Duration::from_secs(2);

/// Decode checkpoints only for our own claims. A peer may save thousands of
/// keys every few seconds; we only need its holder and CAS version.
#[derive(Clone, Default, Deserialize, Serialize)]
struct Claim {
    #[serde(default)]
    metadata: Meta,
    #[serde(default)]
    spec: ClaimSpec,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct ClaimSpec {
    #[serde(default)]
    holder: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<Box<RawValue>>,
}

impl Resource for Claim {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

struct Peer {
    lease: Duration,
    draining: bool,
    seen: Instant,
}

struct Owner {
    holder: String,
    rv: String,
    state: Option<Box<RawValue>>,
}

#[derive(Debug, PartialEq)]
enum Action {
    /// Create the missing claim of a shard.
    Create(u32),
    /// Replace the dead or empty holder of the claim with this resourceVersion.
    Take(u32, String),
    /// Empty the holder of the claim with this resourceVersion, saving its state: a live
    /// process is preferred now.
    Release(u32, String),
    /// Save the state of the claim with this resourceVersion.
    Save(u32, String),
}

/// Age peers only through a renewal the members watch has actually seen. If both
/// renewal and watch stall, the last successful renewal still matches the cache.
fn shown_at(
    renewed: Option<(Instant, u64)>,
    revision: u64,
    shown: &mut Option<Instant>,
) -> Option<Instant> {
    match renewed {
        Some((start, rv)) if rv <= revision => {
            *shown = Some(start);
            Some(start)
        }
        _ => *shown,
    }
}

/// The lease in seconds of member Keepalive `<group>.<m>`, whose spec must name `m` as its
/// holder: a missing spec or another holder is no valid member.
fn member_lease(o: &Obj, m: &str) -> Option<u64> {
    let spec = o.rest.get("spec")?.as_object()?;
    if spec.get("holder").and_then(Value::as_str) != Some(m) {
        return None;
    }
    Some(
        spec.get("durationSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(40),
    )
}

/// Which shards `me` may run, and what to do with the claims (`(holder, resourceVersion)` per
/// shard). A shard runs only where its claim names its preferred live process.
fn plan(
    me: &str,
    live: &BTreeSet<String>,
    draining: &BTreeSet<String>,
    claims: &[Option<(String, String)>],
    members_at: u64,
    revoked: &[u64; SHARDS as usize],
    shards: u64,
) -> (u64, Vec<Action>) {
    let (mut run, mut actions) = (0, Vec::new());
    if !live.contains(me) {
        return (run, actions);
    }
    for (i, claim) in claims.iter().enumerate() {
        let i = i as u32;
        if shards >> i & 1 == 0 {
            continue;
        }
        // A draining member still holds its leases. Peers must wait for the
        // final checkpoint and release, even if they see the drain first.
        let best = live
            .difference(draining)
            .max_by_key(|m| (hash(&format!("{i}/{m}")), *m));
        let mine = best.is_some_and(|m| m == me);
        match claim {
            None if mine => actions.push(Action::Create(i)),
            Some((holder, rv)) if holder == me => {
                // An old claim can still be in the cache after a takeover or a
                // lost release reply. Clear it by CAS before acquiring it anew.
                if mine && rv.parse::<u64>().unwrap_or(0) > revoked[i as usize] {
                    run |= 1 << i;
                } else {
                    actions.push(Action::Release(i, rv.clone()));
                }
            }
            // A new claim may follow a renewal our members watch hasn't seen.
            Some((holder, rv))
                if mine
                    && !live.contains(holder)
                    && (holder.is_empty() || rv.parse::<u64>().is_ok_and(|v| v <= members_at)) =>
            {
                actions.push(Action::Take(i, rv.clone()))
            }
            _ => {}
        }
    }
    (run, actions)
}

/// Aborts the renewal task when dropped, so an election loop that ends or panics cannot leave
/// this process's member Keepalive renewing.
struct RenewTask(JoinHandle<()>);

#[derive(Clone)]
struct Group {
    name: String,
    labels: BTreeMap<String, String>,
}

impl Group {
    fn labels(&self, role: &str) -> BTreeMap<String, String> {
        let mut labels = self.labels.clone();
        labels.insert(format!("{}.tenon.io/keepalive", self.name), role.into());
        labels
    }
}

impl Drop for RenewTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Publishes the shards this process may run on `held` until `stop`, then releases them.
async fn run(
    group: String,
    client: Client,
    me: String,
    options: ElectionOptions,
    held: watch::Sender<u64>,
    states: Arc<States>,
    mut stop: watch::Receiver<bool>,
) {
    let ElectionOptions {
        heartbeat,
        labels,
        shards: allowed,
        member_state,
        ..
    } = options;
    let election = Group {
        name: group.clone(),
        labels,
    };
    let api = Api::<Obj>::new(&client, KEEPALIVES, "keepalives");
    let leases = Api::<Claim>::new(&client, KEEPALIVES, "keepalives");
    let role = format!("{group}.tenon.io/keepalive");
    let prefix = format!("{group}.");
    let duration = heartbeat * 4;
    let (renewed_tx, renewed) = watch::channel(None);
    let renew = RenewTask(tokio::spawn(renew(
        election.clone(),
        api.clone(),
        me.clone(),
        heartbeat,
        renewed_tx,
        member_state,
    )));
    let mut peers = discover(api.clone(), format!("{role}=member"), move |o| {
        let member = o.metadata.name.strip_prefix(&prefix)?;
        Some(Peer {
            lease: Duration::from_secs(member_lease(&o, member)?),
            draining: o
                .metadata
                .annotations
                .contains_key("coordination.tenon.io/drain"),
            seen: Instant::now(),
        })
    });
    let local = me.clone();
    let shard_prefix = format!("{group}.shard.");
    let mut owners = discover(leases.clone(), format!("{role}=shard"), move |o| {
        let i = o
            .metadata
            .name
            .strip_prefix(&shard_prefix)?
            .parse::<u32>()
            .ok()?;
        if i >= SHARDS || allowed >> i & 1 == 0 {
            return None;
        }
        Some(Owner {
            state: if o.spec.holder == local {
                o.spec.state
            } else {
                None
            },
            holder: o.spec.holder,
            rv: o.metadata.resource_version,
        })
    });
    let (mut members, mut claims) = (HashMap::new(), HashMap::new());
    let mut members_at = 0;
    tokio::select! {
        _ = async {
            if let Some((rv, snapshot)) = peers.recv().await {
                snapshot.apply(&mut members);
                members_at = rv;
            }
            if let Some((_, snapshot)) = owners.recv().await { snapshot.apply(&mut claims) }
        } => {}
        _ = stop.changed() => {}
    }
    let mut shown = None;
    let mut valid_until = None;
    let mut revoked = [0; SHARDS as usize];
    // Per claim of ours: the latest known resourceVersion and its matching state.
    let mut mine: HashMap<u32, (String, Arc<Value>)> = HashMap::new();
    let (mut mask, mut saved) = (0, Instant::now());
    let mut acting: Option<JoinHandle<Saved>> = None;
    let mut logged = (0, Instant::now());
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    while !*stop.borrow() {
        if let Some(a) = acting.take_if(|a| a.is_finished()) {
            note(&mut mine, a.await.unwrap_or_default());
        }
        let now = Instant::now();
        let renewal = *renewed.borrow();
        let at = shown_at(renewal, members_at, &mut shown);
        let mut live = BTreeSet::new();
        let mut draining = BTreeSet::new();
        for (name, peer) in &members {
            let m = &name[group.len() + 1..];
            if peer.draining {
                draining.insert(m.to_string());
            }
            if at.is_none_or(|t| t.saturating_duration_since(peer.seen) < peer.lease) && m != me {
                live.insert(m.to_string());
            }
        }
        // This process judges itself by its renewals: it stops a heartbeat before others could
        // see it as dead.
        if let Some((t, rv)) = renewal {
            // On startup or after a lease gap, another member could already
            // have taken any claim predating this renewal.
            if valid_until.is_none_or(|end| t >= end) {
                for v in &mut revoked {
                    *v = (*v).max(rv);
                }
            }
            let end = t + duration - heartbeat;
            valid_until = Some(end);
            if now < end {
                live.insert(me.clone());
            }
        }
        let owned = owned(&group, &claims, &me, &mut mine);
        let (next, mut actions) =
            plan(&me, &live, &draining, &owned, members_at, &revoked, allowed);
        let next = states.activate(mask, next, &mine, &mut actions);
        {
            let mut st = states.shards.lock().unwrap();
            let ours = |i: &u32| {
                let o = owned[*i as usize].as_ref();
                next >> i & 1 == 1 || o.is_some_and(|(h, _)| *h == me)
            };
            st.retain(|i, _| ours(i));
            mine.retain(|i, _| ours(i));
            // A second watch update can arrive before a worker on another
            // thread has seen the loss. Wait for its final state, not a tick.
            actions.retain(
                |a| !matches!(a, Action::Release(i, _) if mask >> i & 1 == 1 || states.busy(*i)),
            );
            if saved.elapsed() >= SAVE {
                saved = now;
                for (i, (rv, state)) in &mine {
                    if next >> i & 1 == 1
                        && st
                            .get(i)
                            .is_some_and(|have| state.as_object() != Some(have))
                    {
                        actions.push(Action::Save(*i, rv.clone()));
                    }
                }
            }
        }
        mask = next;
        held.send_if_modified(|h| std::mem::replace(h, mask) != mask);
        // Claims move one at a time: log where they settle, at most once a second.
        if mask != logged.0 && logged.1.elapsed() >= Duration::from_secs(1) {
            eprintln!("{group}: {me}: holding shards {}", shards(mask));
            logged = (mask, now);
        }
        if !actions.is_empty() && acting.is_none() {
            // Once dispatched, even a timed-out release can still succeed.
            for a in &actions {
                if let Action::Release(i, rv) = a {
                    revoked[*i as usize] = revoked[*i as usize].max(rv.parse().unwrap_or(0));
                }
            }
            let (api, me, st) = (leases.clone(), me.clone(), states.clone());
            let base = bases(&mine, &actions);
            acting = Some(tokio::spawn(act(
                election.clone(),
                api,
                me,
                actions,
                st,
                base,
            )));
        }
        tokio::select! {
            Some((rv, update)) = peers.recv() => {
                update.apply(&mut members);
                members_at = rv;
            }
            Some((_, update)) = owners.recv() => {
                update.apply(&mut claims);
                for _ in 0..owners.len() {
                    let Ok((_, update)) = owners.try_recv() else { break };
                    update.apply(&mut claims);
                }
            }
            _ = tick.tick() => {}
            _ = stop.changed() => {}
        }
    }
    held.send_replace(0);
    drop(renew);
    if let Some(a) = acting {
        note(&mut mine, a.await.unwrap_or_default());
    }
    // Native controllers may still be consuming the final mask. Bound the
    // wait in case the caller is itself responsible for polling one of them.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while (0..SHARDS).any(|i| states.busy(i)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let owned = owned(&group, &claims, &me, &mut mine);
    let release: Vec<Action> = owned
        .iter()
        .enumerate()
        .filter_map(|(i, o)| match o {
            Some((h, rv)) if *h == me => Some(Action::Release(i as u32, rv.clone())),
            _ => None,
        })
        .collect();
    let base = bases(&mine, &release);
    act(election, leases, me.clone(), release, states, base).await;
    let _ = api.delete("", &format!("{group}.{me}"), "", "").await;
}

/// Keep the newer of our write reply and the claim stream: either can arrive first,
/// and a lost save reply must not leave release retrying a stale precondition.
fn owned(
    group: &str,
    claims: &HashMap<String, Owner>,
    me: &str,
    mine: &mut HashMap<u32, (String, Arc<Value>)>,
) -> Vec<Option<(String, String)>> {
    let claim = |i: u32| {
        let o = claims.get(&format!("{group}.shard.{i}"))?;
        let holder = o.holder.as_str();
        let rv = &o.rv;
        if holder == me {
            if let Some((saved, _)) = mine.get(&i)
                && saved.parse::<u64>().ok() >= rv.parse::<u64>().ok()
            {
                return Some((me.to_string(), saved.clone()));
            }
            let state = o
                .state
                .as_ref()
                .and_then(|s| serde_json::from_str(s.get()).ok())
                .unwrap_or_default();
            mine.insert(i, (rv.clone(), Arc::new(Value::Object(state))));
        }
        Some((holder.to_string(), rv.clone()))
    };
    (0..SHARDS).map(claim).collect()
}

/// The claims saved: their new resourceVersion and the state they hold, or none if lost.
type Saved = Vec<(u32, Option<(String, Arc<Value>)>)>;

fn note(mine: &mut HashMap<u32, (String, Arc<Value>)>, saved: Saved) {
    for (i, s) in saved {
        match s {
            Some(s) => drop(mine.insert(i, s)),
            None => drop(mine.remove(&i)),
        }
    }
}

/// The state each claim holds, shared rather than copied, for the shards `actions` save or
/// release.
fn bases(
    mine: &HashMap<u32, (String, Arc<Value>)>,
    actions: &[Action],
) -> HashMap<u32, Arc<Value>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Release(i, _) | Action::Save(i, _) => Some((*i, mine.get(i)?.1.clone())),
            _ => None,
        })
        .collect()
}

/// Renews the member Keepalive every heartbeat (±10%), retrying a failed renewal after a
/// second, and publishing when the last successful renewal started and what it wrote. An attempt
/// is abandoned after a third of a heartbeat, so that several fit before this process would stop
/// (one sent on a connection to a server that hangs gets no answer).
async fn renew(
    election: Group,
    api: Api<Obj>,
    me: String,
    heartbeat: Duration,
    renewed: watch::Sender<Option<(Instant, u64)>>,
    mut state: Option<Box<dyn FnMut() -> Value + Send>>,
) {
    let group = &election.name;
    let name = format!("{group}.{me}");
    let attempt = (heartbeat / 3).max(Duration::from_secs(1));
    loop {
        let start = Instant::now();
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut spec = json!({
            "holder": me,
            "renewTime": rfc3339(secs as i64),
            "durationSeconds": (heartbeat * 4).as_secs(),
        });
        if let Some(state) = &mut state {
            spec["state"] = state();
        }
        let rv = match tokio::time::timeout(attempt, put(&api, &name, &election, spec)).await {
            Ok(Ok(rv)) => Some(rv),
            Ok(Err(e)) => {
                eprintln!("{group}: {me}: renewing Keepalive {name}: {e}");
                None
            }
            Err(_) => {
                eprintln!("{group}: {me}: renewing Keepalive {name}: timed out");
                None
            }
        };
        if let Some(rv) = rv {
            let _ = renewed.send_replace(Some((start, rv)));
        }
        let jitter = 0.9 + (RandomState::new().hash_one(0) % 1000) as f64 / 5000.0;
        let wait = match rv {
            Some(_) => heartbeat.mul_f64(jitter),
            None => Duration::from_secs(1),
        };
        tokio::time::sleep(wait).await;
    }
}

/// Merge-patches the spec of a Keepalive, creating it if missing; returns its resourceVersion.
async fn put(api: &Api<Obj>, name: &str, group: &Group, spec: Value) -> Result<u64> {
    let body = json!({ "spec": spec });
    let o = match api.patch("", name, MERGE_PATCH, &body).await {
        Err(e) if e.code == 403 || e.code == 404 => {
            let mut obj = Obj {
                metadata: Meta {
                    name: name.into(),
                    labels: group.labels("member"),
                    ..Meta::default()
                },
                ..Obj::default()
            };
            obj.rest.insert("apiVersion".into(), KEEPALIVES.into());
            obj.rest.insert("kind".into(), "Keepalive".into());
            obj.rest.insert("spec".into(), body["spec"].clone());
            api.create("", &obj).await?
        }
        r => r?,
    };
    Ok(o.metadata.resource_version.parse().unwrap_or(0))
}

/// Carries out `actions` concurrently; `base` is the state each claim of ours holds.
async fn act(
    group: Group,
    api: Api<Claim>,
    me: String,
    actions: Vec<Action>,
    states: Arc<States>,
    base: HashMap<u32, Arc<Value>>,
) -> Saved {
    let base = Arc::new(base);
    let mut tasks = tokio::task::JoinSet::new();
    for a in actions {
        let (api, me, states, base) = (api.clone(), me.clone(), states.clone(), base.clone());
        tasks.spawn(act_one(group.clone(), api, me, a, states, base));
    }
    let mut out = Vec::new();
    while let Some(r) = tasks.join_next().await {
        out.extend(r.unwrap_or_default());
    }
    out
}

/// Carries out one claim action.
async fn act_one(
    election: Group,
    api: Api<Claim>,
    me: String,
    a: Action,
    states: Arc<States>,
    base: Arc<HashMap<u32, Arc<Value>>>,
) -> Saved {
    let group = &election.name;
    let mut out = Vec::new();
    let i = match &a {
        Action::Create(i) | Action::Take(i, _) | Action::Release(i, _) | Action::Save(i, _) => *i,
    };
    let name = format!("{group}.shard.{i}");
    let r = match &a {
        Action::Create(_) => {
            let mut obj = Claim::default();
            obj.metadata.name = name;
            obj.metadata.labels = election.labels("shard");
            obj.rest.insert("apiVersion".into(), KEEPALIVES.into());
            obj.rest.insert("kind".into(), "Keepalive".into());
            obj.spec.holder = me.clone();
            api.create("", &obj).await.map(drop)
        }
        Action::Take(_, rv) => {
            let body = json!({ "metadata": { "resourceVersion": rv }, "spec": { "holder": me } });
            api.patch("", &name, MERGE_PATCH, &body).await.map(drop)
        }
        Action::Release(_, rv) | Action::Save(_, rv) => {
            let state = states.shards.lock().unwrap().get(&i).cloned();
            let state = state.map(Value::Object);
            let mut spec = json!({});
            if let Some(state) = &state {
                // Controllers no longer running leave nothing.
                spec["state"] = diff(base.get(&i).map_or(&Value::Null, |b| b), state);
            }
            if let Action::Release(..) = a {
                spec["holder"] = "".into();
            }
            let body = json!({ "metadata": { "resourceVersion": rv }, "spec": spec });
            let r = api.patch("", &name, MERGE_PATCH, &body).await;
            match (&a, &r, state) {
                (Action::Save(..), Ok(o), Some(s)) => {
                    out.push((i, Some((o.metadata.resource_version.clone(), Arc::new(s)))))
                }
                (Action::Save(..), Err(e), _) if matches!(e.code, 403 | 404 | 409) => {
                    out.push((i, None))
                }
                _ => {}
            }
            r.map(drop)
        }
    };
    match r {
        // Another process moved first: the next plan sees what it did. Tenon answers 403
        // for a claim that is gone, as access depends on its label.
        Err(e) if matches!(e.code, 403 | 404 | 409) => {}
        Err(e) => eprintln!("{group}: {me}: shard {i}: {a:?}: {e}"),
        Ok(()) => {}
    }
    out
}

/// The merge patch that turns `a` into `b` (which holds no nulls).
fn diff(a: &Value, b: &Value) -> Value {
    let (Value::Object(a), Value::Object(b)) = (a, b) else {
        return b.clone();
    };
    let mut p = serde_json::Map::new();
    for (k, v) in b.iter().filter(|(k, v)| a.get(*k) != Some(v)) {
        p.insert(k.clone(), diff(a.get(k).unwrap_or(&Value::Null), v));
    }
    for k in a.keys().filter(|k| !b.contains_key(*k)) {
        p.insert(k.clone(), Value::Null);
    }
    Value::Object(p)
}

/// `0-3,7`
fn shards(mask: u64) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < 64 {
        if mask >> i & 1 == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < 64 && mask >> i & 1 == 1 {
            i += 1;
        }
        out.push(match i - 1 - start {
            0 => format!("{start}"),
            _ => format!("{start}-{}", i - 1),
        });
    }
    match out.is_empty() {
        true => "none".into(),
        false => out.join(","),
    }
}

#[cfg(test)]
#[path = "../tests/unit/election.rs"]
mod tests;
