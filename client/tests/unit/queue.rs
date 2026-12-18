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

#[test]
fn classifies_failures() {
    let e = |code, m: &str| Error {
        code,
        message: m.into(),
        ..Error::default()
    };
    let conflict = fail("commit", &e(409, "reads[2] changed"));
    assert!(matches!(conflict, Done::Conflict(_)));
    let exists = fail("commit", &e(409, "writes[0]: already exists"));
    assert!(matches!(exists, Done::Conflict(_)));
    let lost = fail(
        "commit",
        &e(
            0,
            "x: no response; the request may or may not have been applied",
        ),
    );
    assert!(matches!(lost, Done::Unknown(_)));
    assert!(matches!(fail("commit", &e(504, "")), Done::Unknown(_)));
    let forbidden = fail("read", &e(403, "reads[0]: forbidden"));
    assert!(matches!(forbidden, Done::Failed(_)));
    for code in [0, 429, 500, 503, 504] {
        assert!(matches!(fail("read", &e(code, "")), Done::Transient(_)));
    }
    assert!(matches!(fail("commit", &e(503, "")), Done::Transient(_)));
}

fn item() -> Item {
    Item {
        shard: 3,
        started: None,
        at: None,
        replayed: None,
        conflicts: 0,
        fails: 0,
        until: Instant::now(),
        recovery: Recovery::Pending,
        own: None,
    }
}

#[test]
fn retries() {
    let now = Instant::now();
    let conflict = Done::Conflict("changed".into());
    let mut i = item();
    for n in 0..CONFLICTS {
        apply(&mut i, &conflict, "k", Some(now), now);
        assert_eq!(i.at, Some(now), "conflict {n} is immediate");
        assert_eq!(i.fails, 0, "a conflict is not a failure");
        assert_eq!(i.conflicts, n + 1);
    }
    apply(&mut i, &conflict, "k", Some(now), now);
    let d = i.at.unwrap() - now;
    assert!(
        d >= Duration::from_millis(10) && d <= Duration::from_millis(50),
        "{d:?}"
    );
    assert_eq!(i.fails, 0);

    // A conflict that reading cannot resolve backs off further, so it cannot spin; one that
    // a later read may resolve (the state changed) keeps the short jitter.
    let exists = Done::Conflict("writes[0]: already exists".into());
    let mut i = item();
    i.conflicts = CONFLICT_CAP;
    apply(&mut i, &exists, "k", Some(now), now);
    let d = i.at.unwrap() - now;
    assert!(
        d >= Duration::from_millis(250) && d <= Duration::from_millis(1000),
        "{d:?}"
    );
    let mut i = item();
    i.conflicts = CONFLICT_CAP;
    apply(&mut i, &conflict, "k", Some(now), now);
    let d = i.at.unwrap() - now;
    assert!(d <= Duration::from_millis(50), "{d:?}");

    // An unknown commit outcome keeps and doubles the failure count from 100 ms.
    for (fails, lo, hi) in [(1, 50, 100), (2, 100, 200), (3, 200, 400)] {
        let mut i = item();
        i.fails = fails - 1;
        apply(&mut i, &Done::Unknown("lost".into()), "k", Some(now), now);
        assert_eq!(i.fails, fails);
        let d = i.at.unwrap() - now;
        assert!(d >= Duration::from_millis(lo), "{fails}: {d:?}");
        assert!(d <= Duration::from_millis(hi), "{fails}: {d:?}");
    }
    let Retry::Backoff { base, max } = retry(&Done::Transient("".into()), 0, "k") else {
        panic!("transient backs off")
    };
    assert_eq!((base, max), (Duration::from_secs(1), MAX_TRANSIENT));
    let Retry::Backoff { base, max } = retry(&Done::Failed("".into()), 0, "k") else {
        panic!("a failure backs off")
    };
    assert_eq!((base, max), (Duration::from_secs(1), MAX_BACKOFF));
    assert_eq!(retry(&Done::Ok, 9, "k"), Retry::Clean);
}

#[test]
fn queues_a_key_after_a_quiet_window() {
    let now = Instant::now();
    let mut i = item();
    i.at = Some(now);
    apply(&mut i, &Done::Ok, "k", Some(now), now);
    assert_eq!(i.at, Some(now + DEBOUNCE));
    // A request already later than the window is not pulled earlier.
    let later = now + Duration::from_secs(1);
    i.at = Some(later);
    apply(&mut i, &Done::Ok, "k", Some(now), now);
    assert_eq!(i.at, Some(later));
}
