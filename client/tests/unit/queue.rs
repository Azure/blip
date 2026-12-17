use super::*;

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
