use super::*;
use crate::api::{Api, Identity, MemCharge, Req, hold_charge, requests, respond};
use crate::node::Store;
use crate::repl::Rng;
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

impl Class {
    pub(in crate::api) fn try_acquire(&self) -> Option<Permit<'_>> {
        self.try_platform(&mut self.state.lock().unwrap())
    }
}

// Keep cooperative yields distinct from a request still waiting for a grant.
fn poll<F: Future>(f: &mut Pin<Box<F>>) -> Poll<F::Output> {
    Pin::new(&mut tokio::task::unconstrained(f)).poll(&mut Context::from_waker(Waker::noop()))
}

fn queue<F: Future>(f: F) -> Pin<Box<F>> {
    let mut f = Box::pin(f);
    assert!(poll(&mut f).is_pending());
    f
}

fn assert_drained(c: &Class) {
    for uid in ["a", "b", "*"] {
        c.configure(uid, None, Default::default());
    }
    let s = c.state.lock().unwrap();
    assert_eq!((s.running, s.queued), (0, 0));
    assert!(s.lanes.is_empty() && s.ready.is_empty());
}

#[tokio::test(start_paused = true)]
async fn weighted_share_between_unit_turns() {
    for limit in [1, 2, 7] {
        weighted_trace(limit, limit);
    }
}

#[tokio::test(start_paused = true)]
async fn resizing_a_continuously_eligible_lane_preserves_its_turn() {
    weighted_trace(7, 6);
}

#[tokio::test(start_paused = true)]
async fn raising_a_cap_cannot_revive_an_expired_waiter() {
    let c = Class::new(2);
    let first = c.acquire("a", false).await.unwrap();
    let late = queue(c.acquire("a", false));
    // No poll between deadline expiry and publication of the higher cap.
    tokio::time::advance(WAIT).await;
    c.configure("a", Some(2), Default::default());
    assert_eq!(late.await.err().unwrap().code, 429);
    let other = c.acquire("b", false).await.unwrap();
    drop((first, other));
    assert_drained(&c);
}

fn weighted_trace(limit: usize, new_cap: usize) {
    let mut rng = Rng(73);
    let c = Class::new(limit);
    let mut held: Vec<_> = (0..limit).map(|_| c.try_acquire().unwrap()).collect();
    c.configure("b", Some(limit), Throughput::default());
    let mut a = VecDeque::new();
    for _ in 0..64 {
        let weight = 1 + rng.below(8) as u8;
        let policy = Throughput { weight, ..Default::default() };
        c.configure("a", Some(limit), policy);
        // Keep A backlogged across policy changes, even for two maximum-sized turns.
        a.extend((a.len()..17).map(|_| queue(c.acquire("a", false))));
        // The first B ends any old quantum. Count grants until B's next turn.
        let mut markers = [(); 2].map(|_| queue(c.acquire("b", false))).into_iter();
        let mut until_b = || {
            let mut b = markers.next().unwrap();
            drop(held.swap_remove(rng.below(limit as u64) as usize));
            let mut grants = 0;
            held.push(loop {
                if let Poll::Ready(p) = poll(&mut b) {
                    break p.unwrap();
                }
                let mut next = a.pop_front().unwrap();
                // Either use the grant or cancel it before polling. Both spend a turn.
                if rng.chance(500) {
                    assert!(matches!(poll(&mut next), Poll::Ready(Ok(_))));
                }
                grants += 1;
            });
            grants
        };
        until_b();
        c.configure("a", Some(new_cap), policy); // No A running; both caps leave A eligible.
        assert_eq!(until_b(), weight, "limit {limit}, cap {new_cap}");
    }
    drop((held, a));
    assert_drained(&c);
}

#[tokio::test(start_paused = true)]
async fn live_caps_fifo_and_slot_conservation() {
    crate::sim::for_seeds(4, |seed| {
        for slots in [1, 2, 5, 12, 0] {
            admission_history(slots, Rng(seed ^ slots as u64));
        }
    });
}

fn admission_history(slots: usize, mut rng: Rng) {
    const UIDS: [&str; 4] = ["a", "b", "*", ""];
    let c = Class::new(slots);
    let limit = if slots == 0 { usize::MAX } else { slots };
    let mut caps = UIDS.map(|uid| if uid.is_empty() { limit } else { limit.div_ceil(2) });
    let mut depths = [Throughput::default().max_queued; UIDS.len()];
    let (mut waiting, mut held) = (UIDS.map(|_| VecDeque::new()), Vec::new());
    for step in 0..2000 {
        let i = rng.below(UIDS.len() as u64) as usize;
        let q = &mut waiting[i];
        if !matches!(UIDS[i], "*" | "") && rng.chance(400) {
            // Publish independently of arrivals, including reductions below the backlog.
            let cap = rng.chance(800).then(|| 1 + rng.below(6) as usize);
            let weight = 1 + rng.below(8) as u8;
            let max_queued = 1 + rng.below(8) as usize;
            c.configure(UIDS[i], cap, Throughput { weight, max_queued, ..Default::default() });
            caps[i] = cap.unwrap_or(limit.div_ceil(2));
            depths[i] = max_queued;
        } else if !held.is_empty() && rng.chance(350) {
            drop(held.swap_remove(rng.below(held.len() as u64) as usize));
        } else if !q.is_empty() && (q.len() >= 12 || rng.chance(300)) {
            q.remove(rng.below(q.len() as u64) as usize);
        } else {
            let mut f = Box::pin(c.acquire(UIDS[i], true));
            if q.len() >= depths[i] {
                let Poll::Ready(Err(e)) = poll(&mut f) else {
                    panic!("full queue admitted a request: slots {slots}, step {step}")
                };
                assert_eq!(e.code, 429);
            } else {
                q.push_back(f);
            }
        }

        let mut runnable = false;
        for (i, q) in waiting.iter_mut().enumerate() {
            // Shrinking a cap grandfathers existing permits, but bars new grants.
            let running = held.iter().filter(|(uid, _)| *uid == i).count();
            // Poll newest first: a cap change may wake a whole prefix of older requests.
            let mut granted = 0;
            for f in q.iter_mut().rev() {
                if let Poll::Ready(p) = poll(f) {
                    assert!(running + granted < caps[i], "cap: slots {slots}, step {step}");
                    held.push((i, p.unwrap()));
                    granted += 1;
                } else {
                    assert_eq!(granted, 0, "FIFO: slots {slots}, step {step}");
                }
            }
            q.drain(..granted);
            runnable |= !q.is_empty() && running + granted < caps[i];
            let s = c.state.lock().unwrap();
            let lane = s.lanes.get(UIDS[i]);
            assert_eq!(lane.map_or(0, |l| l.wait.len()), q.len());
            if !UIDS[i].is_empty() {
                assert_eq!(lane.map_or(0, |l| l.running), running + granted);
            }
        }
        assert!(held.len() <= limit && (!runnable || held.len() == limit), "{slots}, {step}");
        let s = c.state.lock().unwrap();
        assert_eq!(s.running, held.len());
        assert_eq!(s.queued, waiting.iter().map(VecDeque::len).sum::<usize>());
    }
    drop((held, waiting));
    assert_drained(&c);
}

#[tokio::test(start_paused = true)]
async fn round_robin_cancellation_before_and_after_handoff() {
    let c = Class::new(1);
    let initial = c.try_acquire().unwrap();
    let a = queue(c.acquire("a", false));
    let a2 = queue(c.acquire("a", false));
    let cancelled = queue(c.acquire("gone", false));
    let b = queue(c.acquire("b", false));
    let b2 = queue(c.acquire("b", false));
    drop(cancelled);
    drop(initial);
    // Granted to A, which disappears before its wake-up. B must still
    // get the next turn ahead of A's earlier second request.
    drop(a);
    let b = b.await.unwrap();
    assert!(c.try_acquire().is_none());
    drop(b);
    drop(a2.await.unwrap());
    drop(b2.await.unwrap());
    let s = c.state.lock().unwrap();
    assert_eq!((s.running, s.queued), (0, 0));
    assert!(s.lanes.is_empty() && s.ready.is_empty());
}

#[tokio::test(start_paused = true)]
async fn bounded_backlog_leaves_room_for_another_uid() {
    let c = Class::new(2);
    let _first = c.acquire("a", true).await.unwrap();
    let waiting: Vec<_> =
        (0..Throughput::default().max_queued).map(|_| queue(c.acquire("a", true))).collect();
    let err = c.acquire("a", true).await.err().unwrap();
    assert_eq!(err.code, 429);
    assert!(err.message.contains("maxWritesInFlight"));
    let _other = c.acquire("b", true).await.unwrap();
    drop(waiting);
    assert_eq!(c.state.lock().unwrap().queued, 0);
}

#[tokio::test(start_paused = true)]
async fn queue_resize_keeps_waiters_and_their_place_in_the_ring() {
    let c = Class::new(1);
    let held = c.try_acquire().unwrap();
    let resize =
        |max_queued| c.configure("a", None, Throughput { max_queued, ..Default::default() });
    resize(1);
    let first = queue(c.acquire("a", false));
    let err = c.acquire("a", false).await.err().unwrap();
    assert_eq!(err.code, 429);
    assert!(err.message.contains("maxQueued"));
    let peer = queue(c.acquire("b", false));
    resize(128);
    let rest: Vec<_> = (1..128).map(|_| queue(c.acquire("a", false))).collect();
    resize(2);
    assert_eq!(c.acquire("a", false).await.err().unwrap().code, 429);
    assert_eq!(c.state.lock().unwrap().queued, 129);
    drop(held);
    drop(first.await.unwrap());
    drop(peer.await.unwrap());
    for waiter in rest {
        drop(waiter.await.unwrap());
    }
    assert_eq!(c.state.lock().unwrap().lanes["a"].wait.capacity(), 0);
    c.configure("a", None, Throughput::default());
    let state = c.state.lock().unwrap();
    assert!(state.lanes.is_empty());
    assert_eq!((state.queued, state.running), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn backlogged_uids_receive_weighted_fifo_turns_even_at_one_slot() {
    let c = Class::new(1);
    let held = c.try_acquire().unwrap();
    c.configure("a", None, Throughput { weight: 3, ..Default::default() });
    let mut a = (0..8).map(|_| queue(c.acquire("a", false))).collect::<VecDeque<_>>();
    let mut b = (0..3).map(|_| queue(c.acquire("b", false))).collect::<VecDeque<_>>();
    drop(held);
    for grant in "aaabaaabaab".bytes() {
        let mut next = if grant == b'a' { a.pop_front() } else { b.pop_front() }.unwrap();
        assert!(matches!(poll(&mut next), Poll::Ready(Ok(_))), "wrong turn");
    }
    c.configure("a", None, Throughput::default());
    assert!(c.state.lock().unwrap().lanes.is_empty());
}

#[tokio::test(start_paused = true)]
async fn live_cap_changes_preserve_grants_and_fifo_and_never_exceed_shared_limit() {
    let c = Class::new(4);
    c.configure("a", Some(1), Throughput::default());
    let first = c.acquire("a", false).await.unwrap();
    let second = queue(c.acquire("a", false));
    let third = queue(c.acquire("a", false));
    // Expanding the cap must wake both waiters, including one cancelled after its grant.
    c.configure("a", Some(100), Throughput::default());
    assert_eq!(c.state.lock().unwrap().running, 3);
    let fourth = c.acquire("a", false).await.unwrap();
    assert!(c.try_acquire().is_none());
    let fifth = queue(c.acquire("a", false));
    c.configure("a", Some(1), Throughput::default());
    let sixth = queue(c.acquire("a", false));
    let other = queue(c.acquire("b", false));
    drop(second);
    let other = other.await.unwrap();
    drop((third.await.unwrap(), fourth));
    assert_eq!(c.state.lock().unwrap().queued, 2);
    drop(first);
    drop(fifth.await.unwrap());
    drop((sixth.await.unwrap(), other));
    c.configure("a", None, Throughput::default());
    assert!(c.state.lock().unwrap().lanes.is_empty());
}

#[tokio::test(start_paused = true)]
async fn explicit_uid_limit_applies_even_without_a_listener_limit() {
    let c = Class::new(0);
    for uid in ["a", "b"] {
        c.configure(uid, Some(1), Throughput { weight: 2, ..Default::default() });
    }
    let first = c.acquire("a", true).await.unwrap();
    let queued = queue(c.acquire("a", true));
    let _other = c.acquire("b", true).await.unwrap();
    drop(first);
    drop(queued.await.unwrap());
}

fn trickle() -> Req {
    Req {
        query: None,
        ident: Identity::default(),
        method: hyper::Method::POST,
        headers: Default::default(),
        q: Default::default(),
        watch: false,
        body: UnsyncBoxBody::new(requests::Trickle(true)),
        budget: None,
    }
}

#[tokio::test]
async fn scoped_master_and_watch_setup_still_need_read_turns() {
    let api = Api::with_limits(
        Store::spawn(None, Duration::from_secs(3600)),
        Duration::from_secs(1),
        1,
        1,
    )
    .await;
    let mut req = trickle();
    req.method = hyper::Method::GET;
    req.watch = true;
    req.ident.groups = vec!["system:masters".into()];
    let a = Api { uid: "a".into(), ..api.clone() };
    let b = Api { uid: "b".into(), ..api.clone() };
    let first = a.admit(&req, false, false).await.unwrap().unwrap();
    let waiting = queue(b.admit(&req, false, false));
    assert!(api.admit(&req, false, false).await.unwrap().is_none());
    drop(first);
    assert!(waiting.await.unwrap().is_some());
}

#[tokio::test]
async fn streaming_body_keeps_exact_uid_charge() {
    let mut api = requests::api().await;
    api.uid = "a".into();
    let mut occupied = api.server.budgets.bodies.charge("a");
    occupied.add(DECODE_BUDGET / 2 - 1).unwrap();
    let mut req = trickle();
    let pending = queue(req.read(&api));
    assert_eq!(trickle().read(&api).await.unwrap_err().code, 429);
    api.server.budgets.bodies.charge("b").add(1).unwrap();
    drop(pending);
    occupied.add(1).unwrap();
    drop(occupied);
    assert!(api.server.budgets.bodies.used.lock().unwrap().tenants.is_empty());
}

#[test]
fn exact_budgets_reject_one_extra_byte_and_refund_every_fragment() {
    let budgets = Budgets::new(LIST_BUDGET);
    for (budget, limit) in [(&budgets.bodies, DECODE_BUDGET), (&budgets.lists, LIST_BUDGET)] {
        let mut a = budget.charge("a");
        let mut b = budget.charge("b");
        a.add(BLOCK - 1).unwrap();
        a.add(limit / 2 - BLOCK + 1).unwrap();
        assert_eq!(a.add(1).unwrap_err().code, 429);
        b.add(limit / 2 - 1).unwrap();
        let mut last = budget.charge("");
        last.add(1).unwrap();
        assert_eq!(b.add(1).unwrap_err().code, 429);
        drop(last);
        b.add(1).unwrap();
        drop((a, b));
        budget.charge("").add(limit).unwrap();
        let used = budget.used.lock().unwrap();
        assert_eq!(used.total, 0);
        assert!(used.tenants.is_empty());
    }
}

#[test]
fn custom_lists_share_one_tail_and_keep_the_original_uid_limit() {
    for limit in [0, BLOCK, 2 * BLOCK, LIST_BUDGET - BLOCK] {
        let budget = Budgets::new(limit).lists;
        let mut tenant = budget.charge("a");
        tenant.add(limit / 2).unwrap();
        assert_eq!(tenant.add(1).unwrap_err().code, 429);
        let mut platform = budget.charge("");
        platform.add(limit / 2 + BLOCK - 1).unwrap();
        assert_eq!(budget.charge("").add(1).unwrap_err().code, 429);
    }

    // Both layouts below use exactly two blocks of bytes. For a budget of
    // 64 KiB + 1, only one response can own a whole block at a time.
    let budget = Budgets::new(BLOCK + 1).lists;
    let mut first = budget.charge("");
    let mut second = budget.charge("");
    first.add(BLOCK).unwrap();
    second.add(BLOCK - 1).unwrap();
    assert_eq!(second.add(1).unwrap_err().code, 429);
    let mut tail = budget.charge("");
    tail.add(1).unwrap(); // the rejected growth didn't leak a byte
    drop(first);
    second.add(1).unwrap();
    drop((second, tail));
    let used = budget.used.lock().unwrap();
    assert_eq!((used.total, used.blocks), (0, 0));
}

#[tokio::test]
async fn cancelling_tenant_upload_returns_body_budget_and_write_turn() {
    use crate::api::route;
    use http_body_util::Full;
    use hyper::{Method, Request};
    use serde_json::json;

    let api = requests::api().await;
    let tenant = json!({"metadata":{"name":"t"},"spec":{"throughput":{"maxWritesInFlight":1}}});
    let (s, t) =
        requests::call_json(&api, Method::POST, "/apis/tenon.io/v1/tenontenants", tenant).await;
    assert_eq!(s, 201, "{t}");
    let rev = t["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
    assert!(api.synced(rev).await);
    let uid = t["metadata"]["uid"].as_str().unwrap();
    let post = || Request::post(format!("/tenants/{uid}{}", requests::NS));
    let body = Bytes::from_static(br#"{"metadata":{"name":"next"}}"#);
    // The queued upload needs every remaining byte, including the one
    // reserved by the stalled reader.
    let mut held = api.server.budgets.bodies.charge(uid);
    held.add(DECODE_BUDGET / 2 - body.len()).unwrap();
    let first =
        queue(route(&api, requests::ident(), post().body(requests::Trickle(true)).unwrap()));
    let next = queue(route(&api, requests::ident(), post().body(Full::new(body)).unwrap()));
    assert_eq!(api.server.inflight[1].0.state.lock().unwrap().queued, 1);
    drop(first);
    assert_eq!(next.await.status(), 201);
    drop(held);
    assert_eq!(api.server.budgets.bodies.used.lock().unwrap().total, 0);
}

#[tokio::test]
async fn list_charge_follows_the_last_response_slice() {
    use http_body_util::BodyExt;
    let mut api = requests::api().await;
    api.uid = "a".into();
    let mut charge = MemCharge::default();
    let resp = respond(hyper::StatusCode::OK, "application/json", "[]");
    charge.cover(&api, &resp).unwrap();
    let resp = hold_charge(resp, charge);
    let mut held = api.server.budgets.lists.charge("a");
    assert_eq!(held.add(LIST_BUDGET / 2).unwrap_err().code, 429);
    api.server.budgets.lists.charge("b").add(LIST_BUDGET / 2).unwrap();
    // Hyper can drop the body while the transport still owns part of its frame.
    let tail = resp.into_body().collect().await.unwrap().to_bytes().slice(1..);
    assert_eq!(held.add(LIST_BUDGET / 2).unwrap_err().code, 429);
    drop(tail);
    held.add(LIST_BUDGET / 2).unwrap();
}

#[tokio::test]
async fn watch_parameter_cannot_bypass_transaction_work_limit() {
    use http_body_util::Full;
    let api = requests::api().await;
    let mut occupied = api.server.budgets.items.charge("");
    occupied.add(8 * MAX_TXN).unwrap();
    for items in [r#"{"reads":[{}]}"#, r#"{"writes":[{}]}"#] {
        let req = hyper::Request::post("/apis/tenon.io/v1/transactions?watch=1")
            .body(Full::new(Bytes::from_static(items.as_bytes())))
            .unwrap();
        let id = Identity { user: "a".into(), groups: vec!["system:masters".into()] };
        let resp = crate::api::route(&api, Some(id), req).await;
        assert_eq!(resp.status(), 429);
        assert_eq!(resp.headers()["retry-after"], "1");
    }
}
