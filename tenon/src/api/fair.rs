//! Request scheduling and reservations shared by every cell behind one listener.

use super::{ApiError, DECODE_BUDGET, LIST_BUDGET, MAX_TXN, inflight};
use crate::authn::Throughput;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::Instant;

const QUEUED: usize = 2048;
const WAIT: Duration = Duration::from_millis(250);

pub(super) type Classes = Arc<[super::Padded<Class>; 2]>;

/// One independent class (reads or writes). Neither a dispatcher task nor a
/// semaphore FIFO in front of the per-UID queues: release grants the next turn.
pub(super) struct Class {
    limit: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    running: usize,
    queued: usize,
    next: u64,
    lanes: HashMap<Arc<str>, Lane>,
    ready: VecDeque<Arc<str>>,
}

struct Lane {
    running: usize,
    cap: usize,
    max_queued: usize,
    weight: u8,
    spent: u8,
    wait: VecDeque<(u64, oneshot::Sender<()>)>,
}

impl Lane {
    fn new(cap: usize, Throughput { max_queued, weight, .. }: Throughput) -> Self {
        Self { running: 0, cap, max_queued, weight, spent: 0, wait: VecDeque::new() }
    }
}

pub(super) struct Permit<'a> {
    class: &'a Class,
    uid: &'a str,
    ticket: Option<u64>,
}

impl Class {
    pub(super) fn sample(&self) -> (usize, usize) {
        let s = self.state.lock().unwrap();
        (s.running, if self.limit == usize::MAX { 0 } else { self.limit })
    }

    pub(super) fn new(limit: usize) -> Self {
        Self { limit: if limit == 0 { usize::MAX } else { limit }, state: Default::default() }
    }

    fn cap(&self, cap: Option<usize>) -> usize {
        // A cap at the shared ceiling can never make a UID ineligible when a
        // slot opens. Keep its turn in the ring even with a single slot.
        let cap = cap.unwrap_or_else(|| self.limit.div_ceil(2));
        if cap >= self.limit { usize::MAX } else { cap }
    }

    fn discard_idle(&self, lane: &mut Lane) -> bool {
        if lane.running != 0 || !lane.wait.is_empty() {
            return false;
        }
        if lane.weight == 1
            && lane.cap == self.cap(None)
            && lane.max_queued == Throughput::default().max_queued
        {
            return true;
        }
        // Keep a configured lane, but don't pin every tenant's peak backlog.
        lane.wait.shrink_to_fit();
        false
    }

    /// Only registry publication can change a lane's policy. A transaction
    /// switching to writes after decoding cannot restore an obsolete cap.
    pub(super) fn configure(&self, uid: &str, cap: Option<usize>, policy: Throughput) {
        let cap = self.cap(cap);
        let mut s = self.state.lock().unwrap();
        let Some(lane) = s.lanes.get_mut(uid) else {
            let mut lane = Lane::new(cap, policy);
            if !self.discard_idle(&mut lane) {
                s.lanes.insert(uid.into(), lane);
            }
            return;
        };
        let was_ready = lane.running < lane.cap;
        lane.cap = cap;
        lane.weight = policy.weight;
        lane.max_queued = policy.max_queued;
        if lane.wait.is_empty() {
            if self.discard_idle(lane) {
                s.lanes.remove(uid);
            }
            return;
        }
        let ready = lane.running < cap;
        // Preserve the position of a continuously eligible lane. Repeated cap
        // changes must not move it to the back before it gets a turn.
        if ready == was_ready && lane.spent < lane.weight {
            return;
        }
        lane.spent = 0;
        if was_ready {
            s.ready.retain(|k| &**k != uid);
        }
        if !ready {
            return;
        }
        s.activate(uid);
        let mut wake = Vec::new();
        while s.running < self.limit {
            let Some(tx) = s.grant() else { break };
            wake.push(tx);
        }
        drop(s);
        for tx in wake {
            let _ = tx.send(());
        }
    }

    /// Platform fast path: no allocation, hashing, timer or channel.
    fn try_platform(&self, s: &mut State) -> Option<Permit<'_>> {
        if s.running == self.limit {
            return None;
        }
        s.running += 1;
        Some(Permit { class: self, uid: "", ticket: None })
    }

    pub(super) async fn acquire<'a>(
        &'a self,
        uid: &'a str,
        mutating: bool,
    ) -> Result<Permit<'a>, ApiError> {
        let (id, rx, deadline) = {
            let s = &mut *self.state.lock().unwrap();
            if uid.is_empty()
                && let Some(p) = self.try_platform(s)
            {
                return Ok(p);
            }
            let lane = s.lanes.get_mut(uid);
            let capped = lane.as_ref().is_some_and(|l| l.running >= l.cap);
            let free = s.running < self.limit && !capped;
            if !free && s.queued == QUEUED {
                crate::stats::API_QUEUE_FULL.fetch_add(1, Relaxed);
                return Err(inflight(mutating, capped));
            }
            let lane = match lane {
                Some(lane) => lane,
                None => s
                    .lanes
                    .entry(uid.into())
                    .or_insert_with(|| Lane::new(self.cap(None), Throughput::default())),
            };
            if free {
                lane.running += 1;
                s.running += 1;
                return Ok(Permit { class: self, uid, ticket: None });
            }
            // Lowering the limit leaves existing waiters in place, even if
            // there are now more than can be admitted to this queue.
            if lane.wait.len() >= lane.max_queued {
                crate::stats::API_LANE_FULL.fetch_add(1, Relaxed);
                if !capped && !uid.is_empty() {
                    return Err(ApiError::too_many("tenant maxQueued on this server reached"));
                }
                return Err(inflight(mutating, capped));
            }
            let (tx, rx) = oneshot::channel();
            s.queued += 1;
            s.next += 1;
            let id = s.next;
            let deadline = Instant::now() + WAIT;
            lane.wait.push_back((id, tx));
            if lane.wait.len() == 1 && !capped {
                lane.spent = 0;
                s.activate(uid);
            }
            (id, rx, deadline)
        };
        let mut permit = Permit { class: self, uid, ticket: Some(id) };
        // The permit owns the queue position even while asleep, including the
        // interval between the grant and the task being polled again.
        // A grant and the timer may both be ready when the task resumes.
        // Tokio polls the receiver first; return an expired slot via Drop.
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(())) if Instant::now() < deadline => {
                permit.ticket = None;
                Ok(permit)
            }
            _ => {
                crate::stats::API_QUEUE_EXPIRED.fetch_add(1, Relaxed);
                let s = self.state.lock().unwrap();
                Err(inflight(mutating, s.lanes.get(uid).is_some_and(|l| l.running >= l.cap)))
            }
        }
    }
}

impl State {
    fn activate(&mut self, uid: &str) {
        self.ready.push_back(self.lanes.get_key_value(uid).unwrap().0.clone());
    }

    /// Spend at most one quantum on a continuously eligible UID before
    /// rotating. Credit is never accumulated while idle or at a cap.
    fn grant(&mut self) -> Option<oneshot::Sender<()>> {
        let uid = self.ready.pop_front()?;
        let lane = self.lanes.get_mut(&uid).unwrap();
        let (_, tx) = lane.wait.pop_front().unwrap();
        if !uid.is_empty() {
            lane.running += 1;
        }
        if lane.wait.is_empty() && uid.is_empty() {
            self.lanes.remove(&uid);
        } else if !lane.wait.is_empty() && lane.running < lane.cap {
            lane.spent += 1;
            if lane.spent < lane.weight {
                self.ready.push_front(uid);
            } else {
                lane.spent = 0;
                self.ready.push_back(uid);
            }
        }
        self.running += 1;
        self.queued -= 1;
        Some(tx)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut s = self.class.state.lock().unwrap();
        let uid = self.uid;
        if let Some(id) = self.ticket
            && let Some(lane) = s.lanes.get_mut(uid)
            && let Some(i) = lane.wait.iter().position(|x| x.0 == id)
        {
            lane.wait.remove(i);
            let deactivate = lane.wait.is_empty() && lane.running < lane.cap;
            if self.class.discard_idle(lane) {
                s.lanes.remove(uid);
            }
            if deactivate {
                s.ready.retain(|k| &**k != uid);
            }
            s.queued -= 1;
            return;
        }
        // Either admitted immediately, or already granted. A lane at its cap
        // was off the ring: it becomes eligible again on this release.
        s.running -= 1;
        if !uid.is_empty() {
            let lane = s.lanes.get_mut(uid).unwrap();
            lane.running -= 1;
            if self.class.discard_idle(lane) {
                s.lanes.remove(uid);
            } else if lane.running + 1 == lane.cap && !lane.wait.is_empty() {
                lane.spent = 0;
                s.activate(uid);
            }
        }
        if let Some(tx) = s.grant() {
            drop(s);
            // On a racing cancellation the permit itself returns the grant.
            let _ = tx.send(());
        }
    }
}

/// Exact, non-waiting reservations. In particular a partial buffer never waits
/// for another partial buffer to be released. Idle UIDs occupy no entries.
pub(super) struct Budget {
    limit: usize,
    per_uid: usize,
    max_blocks: Option<usize>,
    why: &'static str,
    used: Mutex<Used>,
}

#[derive(Default)]
struct Used {
    total: usize,
    blocks: usize,
    tenants: HashMap<Arc<str>, usize>,
}

pub(super) struct Charge {
    budget: Arc<Budget>,
    uid: Arc<str>,
    amount: usize,
}

impl Budget {
    fn new(limit: usize, why: &'static str) -> Self {
        Self { limit, per_uid: limit / 2, max_blocks: None, why, used: Mutex::default() }
    }

    pub(super) fn charge(self: &Arc<Self>, uid: &str) -> Charge {
        Charge { budget: self.clone(), uid: uid.into(), amount: 0 }
    }
}

impl Charge {
    pub(super) fn amount(&self) -> usize {
        self.amount
    }

    pub(super) fn add(&mut self, n: usize) -> Result<(), ApiError> {
        if n == 0 {
            return Ok(());
        }
        let mut used = self.budget.used.lock().unwrap();
        let limit = self.budget.limit;
        if n > limit - used.total {
            return Err(ApiError::too_many(self.budget.why));
        }
        let blocks = if let Some(max) = self.budget.max_blocks {
            let extra = (self.amount + n) / BLOCK - self.amount / BLOCK;
            if extra > max - used.blocks {
                return Err(ApiError::too_many(self.budget.why));
            }
            extra
        } else {
            0
        };
        if !self.uid.is_empty() {
            let mine = used.tenants.get(&self.uid).copied().unwrap_or(0);
            if n > self.budget.per_uid - mine {
                return Err(ApiError::too_many(self.budget.why));
            }
            used.tenants.insert(self.uid.clone(), mine + n);
        }
        used.total += n;
        used.blocks += blocks;
        self.amount += n;
        Ok(())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.amount == 0 {
            return;
        }
        let mut used = self.budget.used.lock().unwrap();
        used.total -= self.amount;
        if self.budget.max_blocks.is_some() {
            used.blocks -= self.amount / BLOCK;
        }
        if !self.uid.is_empty() {
            let mine = used.tenants.get_mut(&self.uid).unwrap();
            *mine -= self.amount;
            if *mine == 0 {
                used.tenants.remove(&self.uid);
            }
        }
    }
}

pub(super) const BODY_FULL: &str =
    "request bodies being decoded exceed this server's memory budget";
pub(super) const LIST_FULL: &str =
    "list and index responses exceed this server's memory budget; use limit and continue to page";
const BLOCK: usize = 64 << 10;

pub(super) struct Budgets {
    pub bodies: Arc<Budget>,
    pub lists: Arc<Budget>,
    pub items: Arc<Budget>,
}

impl Budgets {
    pub(super) fn new(list_budget: usize) -> Self {
        let mut lists = Budget::new(list_budget, LIST_FULL);
        // Sum(floor(bytes_i / BLOCK)) <= floor(total / BLOCK): exact accounting
        // implies the old block ceiling for both production budgets. Small custom
        // lists allow one shared tail, but keep the original per-UID ceiling. Only
        // an unaligned limit can then admit an extra whole block; check it under
        // the same lock so a failed reservation never needs a partial refund.
        if list_budget < LIST_BUDGET {
            lists.limit = (list_budget + BLOCK - 1).min(LIST_BUDGET);
            if lists.limit / BLOCK > list_budget / BLOCK {
                lists.max_blocks = Some(list_budget / BLOCK);
            }
        }
        Self {
            bodies: Arc::new(Budget::new(DECODE_BUDGET, BODY_FULL)),
            lists: Arc::new(lists),
            items: Arc::new(Budget::new(8 * MAX_TXN, "too many transaction items in progress")),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api_fair.rs"]
mod tests;
