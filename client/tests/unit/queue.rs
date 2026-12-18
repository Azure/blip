use super::*;
use crate::runtime::KeyQueue;

#[tokio::test(start_paused = true)]
async fn restore_merges_init_and_wall_edits_do_not_move_local_time() {
    let mut work = KeyQueue::checkpointed();
    work.push("earlier".into(), Duration::from_secs(5), 1000.);
    work.push("later".into(), Duration::from_secs(20), 1000.);
    for key in ["earlier", "later", "sleep"] {
        work.restore(key, Duration::from_secs(10), 1010.);
    }
    assert_eq!(
        work.take_edits(),
        HashMap::from([("earlier".into(), Some(1005.))])
    );
    // A wall clock step backwards can move the handoff time earlier without
    // postponing the local wake. A forward step must not hide an earlier wake.
    work.push("sleep".into(), Duration::from_secs(100), 800.);
    work.push("later".into(), Duration::from_secs(1), 1100.);
    assert_eq!(
        work.take_edits(),
        HashMap::from([("sleep".into(), Some(900.))])
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(work.pop().as_deref(), Some("later"));
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(work.pop().as_deref(), Some("earlier"));
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(work.pop().as_deref(), Some("sleep"));
}

#[tokio::test(start_paused = true)]
async fn local_load_observes_exclusion_debounce_and_retry_instead_of_handoff_time() {
    let mut q = KeyQueue::checkpointed();
    q.restore("running", Duration::ZERO, 0.);
    assert_eq!(q.workload().ready, 1);
    let key = q.pop().unwrap();
    q.push(key.clone(), Duration::ZERO, 1000.);
    let load = q.workload();
    assert_eq!((load.ready, load.running), (0, 1));
    q.finish(key, Ok(()));
    assert_eq!(q.workload().ready, 0);
    tokio::time::advance(DEBOUNCE).await;
    let key = q.pop().unwrap();
    q.finish(key, Err("retry".into()));
    let load = q.workload();
    assert_eq!(
        (load.queued, load.running, load.ready, load.oldest),
        (1, 0, 0, 0.)
    );
    assert_eq!(q.take_edits()["running"], Some(0.));
    tokio::time::advance(Duration::from_secs(2)).await;
    let load = q.workload();
    assert_eq!(load.ready, 1);
    assert!((1.0..=1.5).contains(&load.oldest));
}

#[test]
fn coalesces_and_prioritizes_live_changes() {
    let mut q = WorkQueue::default();
    let now = Instant::now();
    q.push("a", 0, now, Some(1));
    q.push("a", 0, now, None);
    q.push("b", 1, now, Some(2));
    assert_eq!(q.ready(5), 2);
    assert_eq!(q.pop().unwrap().0, "b");
    assert_eq!(q.pop().unwrap().0, "a");
    for secs in [10, 4, 8] {
        q.push("a", 0, now + Duration::from_secs(secs), None);
    }
    assert!(q.next().is_none() && q.pop().is_none());
    q.finish("a", &Done::Ok);
    assert_eq!(q.next(), Some(now + Duration::from_secs(4)));
    q.retain(|s| s == 1);
    assert!(q.next().is_none());
    q.finish("b", &Done::Ok);
    assert!(q.keys.is_empty());
}

#[test]
fn dependency_wakes_share_turns_with_live_and_replayed_keys() {
    let mut q = WorkQueue::default();
    let now = Instant::now();
    q.push("sleep", 0, now + Duration::from_secs(60), None);
    for i in 0..4 {
        q.push(&format!("live{i}"), 0, now, None);
        q.push(&format!("replay{i}"), 0, now, Some(i));
    }
    let mut wakes = vec![
        "sleep".to_string(),
        "missing".to_string(),
        "replay0".to_string(),
    ];
    for i in 0..8 {
        let key = format!("wake{i}");
        q.push(&key, 0, now, None);
        wakes.push(key);
    }
    wakes.reverse();
    // Keep a previous wake running and requeued. It must not overlap.
    let mut served = Vec::new();
    while let Some((key, ..)) = q.pop_preferred(wakes.iter()) {
        if key == "wake0" {
            q.push(&key, 0, now, None);
        }
        served.push(key);
    }
    assert_eq!(served.len(), 16);
    for four in served.chunks(4) {
        assert!(four.iter().any(|key| key.starts_with("live")));
        assert!(four.iter().any(|key| key.starts_with("replay")));
    }
    assert_eq!(served[2], "wake0");
    assert_eq!(q.next(), Some(now + Duration::from_secs(60)));
}

fn status(code: u16, reason: &str) -> Error {
    Error {
        code,
        reason: reason.into(),
        ..Error::default()
    }
}

#[test]
fn only_lost_or_timed_out_commits_are_unknown() {
    assert!(matches!(Done::read(&status(403, "")), Done::Failed(_)));
    for code in [0, 429, 500, 503, 504] {
        assert!(matches!(Done::read(&status(code, "")), Done::Transient(_)));
    }
    let timeout = Done::commit(status(504, "").into());
    assert!(matches!(timeout, Done::Unknown(_)));
    for code in [0, 429, 503] {
        let mut e = status(code, "");
        e.message = "the request may or may not have been applied".into();
        assert!(matches!(Done::commit(e.into()), Done::Transient(_)));
        let mut lost = status(code, "").ambiguous();
        assert!(matches!(Done::read(&lost.error), Done::Transient(_)));
        lost.error.message.clear();
        assert!(matches!(Done::commit(lost), Done::Unknown(_)));
    }
}

#[tokio::test(start_paused = true)]
async fn conflicts_retry_immediately_then_jitter_by_reason() {
    for reason in ["Conflict", "AlreadyExists"] {
        let mut e = status(409, reason);
        if reason == "Conflict" {
            e.message = "already exists".into();
        }
        let conflict = Done::commit(e.into());
        let mut q = WorkQueue::default();
        q.push("k", 0, Instant::now(), None);
        q.pop().unwrap();
        q.finish("k", &Done::Unknown("lost".into()));
        tokio::time::advance(UNKNOWN).await;
        for n in 0..=CONFLICT_CAP {
            // Immediate conflicts keep the prior failure's isolated read.
            assert_eq!(q.pop().unwrap().2, n <= CONFLICTS);
            let now = Instant::now();
            q.finish("k", &conflict);
            let delay = q.next().unwrap() - now;
            let (lo, hi) = match n {
                0..3 => (0, 0),
                20.. if reason == "AlreadyExists" => (250, 1000),
                _ => (10, 50),
            };
            assert!((Duration::from_millis(lo)..=Duration::from_millis(hi)).contains(&delay));
            tokio::time::advance(delay).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn backoff_counts_from_start_and_holds_new_wakes_until_reread() {
    for (done, base, cap) in [
        (Done::commit(status(504, "").into()), 100, 10_000),
        (Done::read(&status(503, "")), 1000, 10_000),
        (Done::read(&status(403, "")), 1000, 300_000),
    ] {
        let mut q = WorkQueue::default();
        q.push("k", 0, Instant::now(), None);
        for n in 0..12 {
            let start = Instant::now();
            assert_eq!(q.pop().unwrap().2, n > 0);
            let max = Duration::from_millis((base << n).min(cap));
            tokio::time::advance(max / 2).await;
            q.push("k", 0, Instant::now(), Some(7));
            q.finish("k", &done);
            let at = q.next().unwrap();
            assert!((max / 2..=max).contains(&(at - start)));
            q.push("k", 0, Instant::now(), None);
            assert_eq!(q.next(), Some(at));
            tokio::time::advance(at - Instant::now()).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn queues_a_key_after_a_quiet_window() {
    let now = Instant::now();
    let mut q = WorkQueue::default();
    q.push("k", 0, now, None);
    q.pop().unwrap();
    q.push("k", 0, now, None);
    q.finish("k", &Done::Ok);
    assert_eq!(q.next(), Some(now + DEBOUNCE));
    tokio::time::advance(DEBOUNCE).await;
    // A request already later than the window is not pulled earlier.
    let later = now + Duration::from_secs(1);
    q.pop().unwrap();
    q.push("k", 0, later, None);
    q.finish("k", &Done::Ok);
    assert_eq!(q.next(), Some(later));
}
