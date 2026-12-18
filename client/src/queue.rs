//! Keyed scheduling shared by cached and transactional controllers.
use crate::Error;
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::time::Duration;
use tokio::time::Instant;

/// Failures back off, in seconds, up to this; Tenon being unavailable, overloaded or slow up
/// to `MAX_TRANSIENT`.
const MAX_BACKOFF: u64 = 300;
const MAX_TRANSIENT: u64 = 10;
/// Conflicts are retried at once while a key has had fewer since it last reconciled cleanly.
const CONFLICTS: u32 = 3;
/// A key that has had this many conflicts in a row that reading cannot resolve (it creates an
/// object already there) retries after a longer jitter: a permanent conflict must not spin.
const CONFLICT_CAP: u32 = 20;
/// The jitter, in milliseconds, of a conflict retry: short while a key has had few, longer once
/// an unresolvable one reaches `CONFLICT_CAP`.
const CONFLICT_JITTER: (u64, u64) = (10, 50);
const CONFLICT_CAP_JITTER: (u64, u64) = (250, 1000);
/// An unknown commit outcome backs off from this, doubling up to `MAX_TRANSIENT`.
const UNKNOWN: Duration = Duration::from_millis(100);
/// A key queued while it runs waits this long after it before running again, so that the changes
/// its own commit causes and the agent's answers to them arrive first and one run sees them all.
/// A wider window cost C=1 about 2-3 ms a claim; one stays within run noise and still coalesces
/// a busy key.
const DEBOUNCE: Duration = Duration::from_millis(1);

/// How a failed request ends a reconcile. A 409 is a conflict: in a transaction across Tenon's
/// groups, a write's group may fail it (an object created meanwhile) before the group of the
/// read that changed. A commit whose outcome is unknown is read again after its own short
/// backoff: the next run reads what it did. Tenon being unreachable, overloaded or slow is
/// transient.
pub(crate) fn fail(what: &str, e: &Error) -> Done {
    let m = format!("{what}: {e}");
    let unknown = e.code == 504 || e.message.contains("may or may not have been applied");
    match e.code {
        409 => Done::Conflict(m),
        _ if unknown && what == "commit" => Done::Unknown(m),
        0 | 429 | 500.. => Done::Transient(m),
        _ => Done::Failed(m),
    }
}

/// How a distributed controller can recover a pending key on handoff.
#[derive(Clone, Copy, Default, PartialEq)]
pub(crate) enum Recovery {
    /// Save the key itself, including keys restored from the previous checkpoint.
    #[default]
    Pending,
    /// The primary existed at the cursor. A list or a subsequent deletion queues it.
    Listed,
    /// A deletion on the current primary stream. Resuming from this earlier
    /// watch cursor queues the key even though a list would miss it.
    Deleted(u64),
}

/// A key queued, backing off or being reconciled.
pub(crate) struct Item<R = Recovery> {
    started: Option<Instant>,
    pub shard: u32,
    /// When it is due, if queued.
    at: Option<Instant>,
    /// If only replays queued it, of its object maybe unchanged since last heard of: the
    /// version replayed.
    replayed: Option<u64>,
    /// Conflicts since it last reconciled cleanly; failures in a row, and until when they hold
    /// it back.
    conflicts: u32,
    fails: u32,
    until: Instant,
    pub recovery: R,
    /// Its object as its last commit wrote it, if its last event was that write.
    pub own: Option<Value>,
}

impl<R> Item<R> {
    /// An interrupted run is due immediately, even if it also scheduled a later run.
    pub fn deadline(&self) -> Option<Instant> {
        self.at.filter(|_| self.started.is_none())
    }
}

pub(crate) enum Done {
    Ok,
    Conflict(String),
    /// A commit whose outcome is unknown: it may or may not have been applied.
    Unknown(String),
    Transient(String),
    Failed(String),
}

/// How a finished reconcile retries.
#[derive(Debug, PartialEq)]
enum Retry {
    /// Reconciled cleanly: forget conflicts and failures.
    Clean,
    /// Run again at once, keeping the conflict count.
    Now,
    /// Run again after this delay.
    Jitter(Duration),
    /// Back off, from `base` doubling with each failure up to `max` seconds.
    Backoff { base: Duration, max: u64 },
}

/// A jittered delay in milliseconds, from the key: keys that retry together may retry apart.
fn jitter(key: &str, (lo, hi): (u64, u64)) -> Duration {
    Duration::from_millis(lo + RandomState::new().hash_one(key) % (hi - lo + 1))
}

/// What a reconcile that ended with `d` does next. A conflict is the state changing under a
/// read, not a failure: the first few run again at once, then after a short jitter. A conflict
/// that can never resolve by reading again, because the object it creates is there already,
/// backs off further after `CONFLICT_CAP` in a row, so that it cannot spin. An unknown commit
/// outcome keeps the failure count and doubles from `UNKNOWN`; other failures double from 1
/// second.
fn retry(d: &Done, conflicts: u32, key: &str) -> Retry {
    match d {
        Done::Ok => Retry::Clean,
        Done::Conflict(_) if conflicts < CONFLICTS => Retry::Now,
        Done::Conflict(m) if m.contains("already exists") && conflicts >= CONFLICT_CAP => {
            Retry::Jitter(jitter(key, CONFLICT_CAP_JITTER))
        }
        Done::Conflict(_) => Retry::Jitter(jitter(key, CONFLICT_JITTER)),
        Done::Unknown(_) => Retry::Backoff {
            base: UNKNOWN,
            max: MAX_TRANSIENT,
        },
        Done::Transient(_) => Retry::Backoff {
            base: Duration::from_secs(1),
            max: MAX_TRANSIENT,
        },
        Done::Failed(_) => Retry::Backoff {
            base: Duration::from_secs(1),
            max: MAX_BACKOFF,
        },
    }
}

/// The message a finished reconcile records, if any.
pub(crate) fn message(d: &Done) -> Option<String> {
    match d {
        Done::Ok => None,
        Done::Conflict(m) | Done::Unknown(m) | Done::Transient(m) | Done::Failed(m) => {
            Some(m.clone())
        }
    }
}

/// Applies a finished reconcile to its key's item: a key queued while it ran waits a quiet
/// window after it, so that the changes its own commit caused and the agent's answers arrive
/// first and the next run sees them all.
fn apply<R>(i: &mut Item<R>, d: &Done, key: &str, started: Option<Instant>, now: Instant) {
    if let Some(t) = i.at {
        i.at = Some(t.max(now + DEBOUNCE));
    }
    match retry(d, i.conflicts, key) {
        Retry::Clean => (i.conflicts, i.fails, i.until) = (0, 0, now),
        Retry::Now => {
            i.conflicts += 1;
            (i.at, i.replayed) = (Some(now), None);
        }
        Retry::Jitter(delay) => {
            i.conflicts = i.conflicts.saturating_add(1);
            i.fails = 0;
            i.until = now + delay;
            (i.at, i.replayed) = (Some(i.until), None);
        }
        Retry::Backoff { base, max } => {
            i.fails = i.fails.saturating_add(1);
            let ms = (base.as_millis() as u64)
                .saturating_mul(1u64 << (i.fails - 1).min(9))
                .min(max.saturating_mul(1000));
            // Keys that failed together retry apart.
            let jitter = 0.5 + (RandomState::new().hash_one(key) % 1000) as f64 / 2000.0;
            i.until = started.unwrap_or(now) + Duration::from_millis(ms).mul_f64(jitter);
            (i.at, i.replayed) = (Some(i.until), None);
        }
    }
}

// Both schedulers use the same exclusion, debounce and retry machinery. Only
// the information needed to recover a key on handoff differs.
pub(crate) type WorkQueue = Queue<Recovery>;

#[derive(Default)]
pub(crate) struct Queue<R> {
    starts: usize,
    pub keys: HashMap<String, Item<R>>,
    /// The keys queued and not running, by when they are due.
    due: BTreeSet<(Instant, String)>,
    /// The keys queued by replays only, due now, the most recently changed first: most are of
    /// objects reconciled since they last changed, so they give way to the others.
    replays: BTreeSet<(Reverse<u64>, String)>,
}

impl<R: Default> Queue<R> {
    pub fn next(&self) -> Option<Instant> {
        self.due.first().map(|d| d.0)
    }

    pub fn ready(&self, limit: usize) -> usize {
        let now = Instant::now();
        let due = self
            .due
            .iter()
            .take_while(|d| d.0 <= now)
            .take(limit)
            .count();
        (due + self.replays.len()).min(limit)
    }

    pub fn retain(&mut self, keep: impl Fn(u32) -> bool) {
        self.keys.retain(|_, i| keep(i.shard));
        let keys = &self.keys;
        self.due.retain(|(_, k)| keys.contains_key(k));
        self.replays.retain(|(_, k)| keys.contains_key(k));
    }

    /// Queues `key` in shard `s` for `at`, unless it is due sooner; one backing off waits. A
    /// replay of its object, at version `rv`, queues it among the replays unless it is queued
    /// otherwise or backing off; anything else moves it from there to `due`.
    pub fn push(&mut self, key: &str, s: u32, at: Instant, rv: Option<u64>) -> &mut Item<R> {
        let now = Instant::now();
        let i = self.keys.entry(key.to_string()).or_insert(Item {
            shard: s,
            started: None,
            at: None,
            replayed: None,
            conflicts: 0,
            fails: 0,
            until: now,
            recovery: R::default(),
            own: None,
        });
        let at = at.max(i.until);
        let rv = rv.filter(|_| at <= now);
        if i.at.is_some_and(|t| t <= at) && (rv.is_some() || i.replayed.is_none()) {
            return i;
        }
        let at = i.at.map_or(at, |t| t.min(at));
        let old = (i.at.replace(at), std::mem::replace(&mut i.replayed, rv));
        // A key running is queued again once it is done.
        if i.started.is_some() {
            return i;
        }
        let key = key.to_string();
        if let Some(v) = old.1 {
            self.replays.remove(&(Reverse(v), key.clone()));
        }
        if let Some(t) = old.0 {
            self.due.remove(&(t, key.clone()));
        }
        match rv {
            Some(v) => drop(self.replays.insert((Reverse(v), key))),
            None => drop(self.due.insert((at, key))),
        }
        i
    }

    pub fn pop(&mut self) -> Option<(String, u32, bool, Option<Value>)> {
        self.pop_preferred(std::iter::empty())
    }

    /// Prefer the oldest ready wake, but reserve one turn in four for the
    /// normal queue in addition to the existing replay turn. Hints do
    /// not bypass running-key exclusion, debounce or retry deadlines.
    pub fn pop_preferred<'a>(
        &mut self,
        wakes: impl Iterator<Item = &'a String>,
    ) -> Option<(String, u32, bool, Option<Value>)> {
        let now = Instant::now();
        let due = self.due.first().is_some_and(|d| d.0 <= now);
        // Replays wait for the others, but for every fourth start, so that a steady flow of
        // changes cannot hold them up for ever.
        let replay = !self.replays.is_empty() && (!due || self.starts.is_multiple_of(4));
        if !due && !replay {
            return None;
        }
        let key = if replay {
            self.replays.pop_first().expect("a replay").1
        } else if self.starts % 4 != 1
            && let Some((at, k)) = wakes
                .filter_map(|k| {
                    let i = self.keys.get(k)?;
                    let at = i.deadline()?;
                    (at <= now && i.replayed.is_none()).then_some((at, k))
                })
                .min()
        {
            self.due.take(&(at, k.clone())).expect("a ready wake").1
        } else {
            self.due.pop_first().expect("a key due").1
        };

        self.starts = self.starts.wrapping_add(1);
        let i = self.keys.get_mut(&key).expect("queued key");
        i.started = Some(now);
        (i.at, i.replayed) = (None, None);
        Some((key, i.shard, i.fails > 0, i.own.take()))
    }

    pub fn finish(&mut self, key: &str, d: &Done) -> Option<u32> {
        let i = self.keys.get_mut(key)?;
        let started = i.started.take();
        apply(i, d, key, started, Instant::now());
        let s = i.shard;
        match (i.at, i.replayed) {
            (Some(_), Some(v)) => drop(self.replays.insert((Reverse(v), key.to_string()))),
            (Some(t), None) => drop(self.due.insert((t, key.to_string()))),
            (None, _) => drop(self.keys.remove(key)),
        }
        Some(s)
    }
}

/// A key's recovery metadata here is its earliest requested wall deadline.
/// Local debounce, scheduling and retry backoff always use monotonic time.
pub struct ScheduledQueue {
    queue: Queue<Option<f64>>,
    edits: Option<HashMap<String, Option<f64>>>,
}

impl crate::runtime::KeyQueue {
    /// Track coalesced changes for a controller that checkpoints its own feeds.
    pub fn checkpointed() -> ScheduledQueue {
        ScheduledQueue {
            queue: Queue::default(),
            edits: Some(HashMap::new()),
        }
    }
}

impl ScheduledQueue {
    /// A controller may only discover after initialization that it has no
    /// journal. Do not accumulate tombstones in that case.
    pub fn disable_checkpoints(&mut self) {
        self.edits = None;
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.queue.next()
    }

    pub fn push(&mut self, key: String, delay: Duration, now: f64) {
        let item = self.queue.push(&key, 0, Instant::now() + delay, None);
        let at = now + delay.as_secs_f64();
        if item.recovery.is_some_and(|t| t <= at) {
            return;
        }
        item.recovery = Some(at);
        // A wake during a reconcile only becomes durable on success. Until
        // then an interrupted reconcile must be redone immediately.
        if item.started.is_none()
            && let Some(edits) = &mut self.edits
        {
            edits.insert(key, Some(at));
        }
    }

    /// Seed a saved deadline without marking it dirty. Initialization may
    /// already have scheduled this key earlier, in either clock domain.
    pub fn restore(&mut self, key: &str, delay: Duration, at: f64) {
        let item = self.queue.push(key, 0, Instant::now() + delay, None);
        if item.recovery.is_none_or(|t| at <= t) {
            item.recovery = Some(at);
            if let Some(edits) = &mut self.edits {
                edits.remove(key);
            }
        }
    }

    pub fn pop(&mut self) -> Option<String> {
        let (key, ..) = self.queue.pop()?;
        self.queue.keys.get_mut(&key).unwrap().recovery = None;
        if let Some(edits) = &mut self.edits {
            edits.insert(key.clone(), Some(0.));
        }
        Some(key)
    }

    pub fn finish(&mut self, key: String, result: Result<(), String>) {
        let done = result.err().map_or(Done::Ok, Done::Transient);
        self.queue.finish(&key, &done);
        // A failed key backs off here, but its next owner retries immediately
        // even if the interrupted run had requested a later wake.
        let at = self.queue.keys.get_mut(&key).and_then(|item| {
            if !matches!(done, Done::Ok) {
                item.recovery = Some(0.);
            }
            item.recovery
        });
        if let Some(edits) = &mut self.edits {
            edits.insert(key, at);
        }
    }

    /// One cut in flight; new changes belong to the next one. None is a
    /// tombstone, and zero marks work that is due immediately on handoff.
    pub fn take_edits(&mut self) -> HashMap<String, Option<f64>> {
        std::mem::take(self.edits.as_mut().expect("checkpoints enabled"))
    }

    /// Only visit the ready prefix. A handoff deadline of zero is never an
    /// age since the Unix epoch, nor a reason to count a sleeping retry.
    pub fn workload(&self) -> crate::metrics::Work {
        let queued = self.queue.due.len();
        crate::metrics::Work {
            queued,
            running: self.queue.keys.len() - queued,
            ready: self.queue.ready(usize::MAX),
            oldest: self.deadline().map_or(0., |at| at.elapsed().as_secs_f64()),
            ..Default::default()
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/queue.rs"]
mod tests;
