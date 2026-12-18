//! Keyed scheduling shared by cached and transactional controllers.
use crate::{Error, RequestError};
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::time::Duration;
use tokio::time::Instant;

/// Unavailability, overload and slow replies have a shorter backoff cap.
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const MAX_TRANSIENT: Duration = Duration::from_secs(10);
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

pub(crate) enum Done {
    Ok,
    Conflict { exists: bool, message: String },
    Unknown(String),
    Transient(String),
    Failed(String),
}

impl Done {
    pub fn read(e: &Error) -> Self {
        Self::request(e, format!("read: {e}"))
    }

    pub fn commit(e: RequestError) -> Self {
        let message = format!("commit: {}", e.error);
        // A read transaction also uses POST. Only a commit needs to reread
        // after a lost reply or Tenon's timeout to find out what it wrote.
        if e.ambiguous || e.error.code == 504 {
            Self::Unknown(message)
        } else {
            Self::request(&e.error, message)
        }
    }

    fn request(e: &Error, message: String) -> Self {
        match e.code {
            // A write's group may report a concurrent create before the
            // group of the read that changed. Both require a fresh read.
            409 => Self::Conflict {
                exists: e.reason == "AlreadyExists",
                message,
            },
            0 | 429 | 500.. => Self::Transient(message),
            _ => Self::Failed(message),
        }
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

    fn finish(&mut self, key: &str, done: &Done, now: Instant) {
        let started = self.started.take().unwrap_or(now);
        let (base, max) = match done {
            Done::Ok => {
                (self.conflicts, self.fails, self.until) = (0, 0, now);
                self.at = self.at.map(|t| t.max(now + DEBOUNCE));
                return;
            }
            Done::Conflict { exists, .. } => {
                self.at = Some(self.conflict(key, *exists, now));
                self.replayed = None;
                return;
            }
            Done::Unknown(_) => (UNKNOWN, MAX_TRANSIENT),
            Done::Transient(_) => (Duration::from_secs(1), MAX_TRANSIENT),
            Done::Failed(_) => (Duration::from_secs(1), MAX_BACKOFF),
        };
        // Count the time spent waiting for the request against the backoff.
        let delay = (base * (1 << self.fails.min(9))).min(max);
        self.fails = self.fails.saturating_add(1);
        let jitter = 0.5 + (RandomState::new().hash_one(key) % 1000) as f64 / 2000.0;
        self.until = started + delay.mul_f64(jitter);
        (self.at, self.replayed) = (Some(self.until), None);
    }

    fn conflict(&mut self, key: &str, exists: bool, now: Instant) -> Instant {
        let n = self.conflicts;
        self.conflicts = n.saturating_add(1);
        // Immediate retries keep a failed key reading alone.
        if n < CONFLICTS {
            return now;
        }
        self.fails = 0;
        let (lo, hi) = if exists && n >= CONFLICT_CAP {
            CONFLICT_CAP_JITTER
        } else {
            CONFLICT_JITTER
        };
        let ms = lo + RandomState::new().hash_one(key) % (hi - lo + 1);
        self.until = now + Duration::from_millis(ms);
        self.until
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
        i.finish(key, d, Instant::now());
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
