use super::*;

struct Fanout;

impl Program for Fanout {
    type Job = ();

    fn start(&mut self, _: Start<'_>) -> Result<(), String> {
        unreachable!()
    }

    fn resume(
        &mut self,
        _: &mut (),
        _: Option<Result<&mut [Value], Error>>,
        _: &mut Effects,
    ) -> Result<Step, Failure> {
        unreachable!()
    }

    fn changed(
        &mut self,
        w: usize,
        _: u32,
        _: &Meta,
        _: Option<bool>,
        effects: &mut Effects,
    ) -> Result<(), String> {
        if w == 1 {
            let now = Instant::now();
            effects
                .queued
                .extend((0..PENDING).map(|i| (format!("q{i}"), now)));
        }
        Ok(())
    }
}

// Drive events directly. Drop the subscriptions before yielding to virtual time.
fn controller() -> (Ctl<Fanout>, Arc<crate::election::States>) {
    let states = crate::election::States::new();
    let client = Client::new(&crate::Config {
        servers: vec!["localhost:1".into()],
        ca: crate::tests::test_ca(),
        ..Default::default()
    })
    .unwrap();
    let rt = Runtime {
        name: "ctl".into(),
        home_shard: None,
        spec: "test".into(),
        watches: vec![Watch::new("v1", "widgets"), Watch::new("v1", "owners")],
        membership: Membership {
            held: tokio::sync::watch::channel(3).1,
            writes: Arc::new(Semaphore::new(0)),
            states: Some(states.clone()),
        },
        group: u64::MAX,
        reconciles: Arc::new(Semaphore::new(1)),
        share: 1,
        rt: Handle::current(),
    };
    (rt.controller(client, Fanout, None, None).0, states)
}

fn change(name: String, rv: usize, exists: bool) -> Option<Change> {
    let meta = Meta {
        name,
        resource_version: rv.to_string(),
        ..Meta::default()
    };
    Some((Arc::new(meta), Some(exists), None))
}

fn position(rv: usize) -> Option<Position> {
    Some(Position {
        rv: rv as u64,
        membership: None,
    })
}

#[tokio::test(start_paused = true)]
async fn handoff_fences_stale_publications_and_queued_messages_per_shard() {
    // Lose either shard or both. The watch may deliver the loss separately
    // or skip straight to the original mask with a new acquisition epoch.
    for lost in 1..=3 {
        for coalesced in [false, true] {
            let (mut ctl, states) = controller();
            let (leases, held) = watch::channel(3);
            ctl.membership.held = held;
            for s in 0..2 {
                states.acquire(s, Map::new());
            }
            ctl.reshard(None);
            for s in 0..2 {
                ctl.event(0, s, 1, None, position(10));
                ctl.event(1, s, 1, None, position(12));
                ctl.event(
                    0,
                    s,
                    1,
                    change(format!("local{s}"), 11, false),
                    position(11),
                );
            }
            leases.send_replace(3 ^ lost);
            if !coalesced {
                ctl.reshard(None);
            }
            for s in (0..2).filter(|&s| has(lost, s)) {
                // Another holder ran the local delete and left different work.
                let saved = json!({"spec":ctl.spec, "cursors":{"widgets":"20","owners":"21"},
                    "pending":{format!("remote{s}"):0}});
                states.acquire(s, Map::from_iter([("ctl".into(), saved)]));
            }
            leases.send_replace(3);
            ctl.reshard(None);
            for s in (0..2).filter(|&s| has(lost, s)) {
                ctl.handle(Msg::Relist(1, s, 1));
                ctl.handle(Msg::Event(
                    0,
                    s,
                    1,
                    change(format!("late{s}"), 99, true),
                    position(99),
                ));
            }
            ctl.stop(3);
            let saved = states.shards.lock().unwrap();
            for s in 0..2 {
                let (key, primary, secondary) = if has(lost, s) {
                    (format!("remote{s}"), "20", "21")
                } else {
                    (format!("local{s}"), "11", "12")
                };
                assert_eq!(
                    saved[&s]["ctl"],
                    json!({"spec":ctl.spec,
                    "cursors":{"widgets":primary,"owners":secondary}, "pending":{key:0}}),
                    "lost={lost:b}, coalesced={coalesced}, shard={s}"
                );
            }
        }
    }
}

#[tokio::test]
async fn cell_handoff_restores_timers_pending_deletes_and_membership_and_fences_old_work() {
    let (mut ctl, states) = controller();
    ctl.cell = Some((3, "a".into()));
    states.acquire(0, Map::new());
    ctl.start(0, 1);
    let at = |rv| {
        Some(Position {
            rv,
            membership: Some(77),
        })
    };
    ctl.event(0, 0, 1, None, at(12));
    ctl.event(1, 0, 1, None, at(10));
    ctl.event(0, 0, 1, change("gone".into(), 13, false), at(13));
    ctl.event(0, 0, 1, change("duplicate".into(), 12, true), at(12));
    let due = Instant::now() + Duration::from_millis(10875);
    ctl.after(
        Effects {
            queued: vec![("timer".into(), due)],
            resync: false,
        },
        0,
        None,
    )
    .unwrap();
    assert_eq!(ctl.queue.pop().unwrap().0, "gone");
    ctl.stop(1);
    let saved = states.shards.lock().unwrap()[&0].clone();
    assert_eq!(saved["ctl"]["cell"], 3);
    assert_eq!(
        saved["ctl"]["membership"],
        json!({"widgets":77,"owners":77})
    );
    assert_eq!(
        saved["ctl"]["cursors"],
        json!({"widgets":"13","owners":"10"})
    );
    states.acquire(0, saved);
    ctl.start(0, 2);
    ctl.event(0, 0, 1, change("stale".into(), 14, false), at(14));
    assert_eq!(ctl.shards[&0].cursors, [at(13), at(10)]);
    assert_eq!(ctl.queue.keys.len(), 2);
    assert_eq!(ctl.queue.pop().unwrap().0, "gone");
    let restored = ctl.queue.next().unwrap();
    assert!(
        restored + Duration::from_millis(1) >= due && restored <= due + Duration::from_millis(2)
    );
    states.acquire(0, Map::new());
    ctl.stop(1);
    assert!(states.shards.lock().unwrap()[&0].is_empty());
}

#[tokio::test(start_paused = true)]
async fn delete_backlog_hands_off_a_bounded_prefix_and_replays_the_rest() {
    let (mut ctl, states) = controller();
    states.acquire(0, Map::new());
    ctl.start(0, 1);
    ctl.queue
        .push("timer", 0, Instant::now() + Duration::from_secs(3600), None);
    ctl.event(0, 0, 1, None, position(10));
    ctl.event(1, 0, 1, None, position(10));
    assert_eq!(
        states.shards.lock().unwrap()[&0]["ctl"]["cursors"]["widgets"],
        "10"
    );
    let deletes = |ctl: &mut Ctl<Fanout>, epoch, from, through| {
        for rv in from + 1..=through {
            ctl.event(
                0,
                0,
                epoch,
                change(format!("d{rv}"), rv, false),
                position(rv),
            );
        }
    };
    let wave = PENDING * 2;
    let end = 10 + wave;
    deletes(&mut ctl, 1, 10, end);
    ctl.tick(None);
    // Stay above the limit as the original wave drains. The checkpoint
    // should be able to move on without waiting for an empty queue.
    ctl.shards.get_mut(&0).unwrap().follows.clear();
    tokio::time::advance(Duration::from_millis(1)).await;
    let last = end + wave;
    deletes(&mut ctl, 1, end, last);
    for _ in 0..wave {
        let (k, ..) = ctl.queue.pop().unwrap();
        ctl.finish(&k, Done::Ok);
    }
    ctl.stop(1);
    let saved = states.shards.lock().unwrap()[&0].clone();
    let state = &saved["ctl"];
    assert_eq!(state["pending"].as_object().unwrap().len(), PENDING);
    let cursor = state["cursors"]["widgets"]
        .as_str()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert_eq!(cursor, end + PENDING - 1); // reserve one slot for the timer

    states.acquire(0, saved);
    ctl.start(0, 2);
    // No live widgets remain. Only saved keys and events after the
    // checkpoint's cursor can possibly wake these reconciles.
    deletes(&mut ctl, 2, cursor, last);
    assert!(ctl.queue.keys.contains_key("timer"));
    for rv in end + 1..=last {
        assert!(
            ctl.queue.keys.contains_key(&format!("d{rv}")),
            "lost deletion {rv}"
        );
    }
}

#[tokio::test]
async fn a_full_delete_checkpoint_can_make_room_for_a_late_timer() {
    let (mut ctl, states) = controller();
    states.acquire(0, Map::new());
    ctl.start(0, 1);
    ctl.event(0, 0, 1, None, position(1));
    for rv in 2..=PENDING + 1 {
        ctl.event(0, 0, 1, change(format!("d{rv}"), rv, false), position(rv));
    }
    ctl.tick(None);
    {
        let saved = states.shards.lock().unwrap();
        let full = &saved[&0]["ctl"];
        assert_eq!(full["cursors"]["widgets"], (PENDING + 1).to_string());
        assert_eq!(full["pending"].as_object().unwrap().len(), PENDING);
    }
    ctl.after(
        Effects {
            queued: vec![("late".into(), Instant::now() + Duration::from_secs(60))],
            resync: false,
        },
        0,
        None,
    )
    .unwrap();
    ctl.stop(1);
    let saved = states.shards.lock().unwrap()[&0].clone();
    let state = &saved["ctl"];
    assert_eq!(state["pending"].as_object().unwrap().len(), PENDING);
    assert!(state["pending"]["late"].as_f64().unwrap() > unix());
    assert_eq!(state["cursors"]["widgets"], PENDING.to_string());
    assert!(state.get("resync").is_none());
    states.acquire(0, saved);
    ctl.start(0, 2);
    let last = PENDING + 1;
    ctl.event(
        0,
        0,
        2,
        change(format!("d{last}"), last, false),
        position(last),
    );
    assert_eq!(ctl.queue.keys.len(), PENDING + 1);
}

#[tokio::test]
async fn a_replacement_membership_cannot_rewind_to_an_old_delete() {
    let (mut ctl, states) = controller();
    ctl.cell = Some((3, "a".into()));
    let state = json!({"spec":ctl.spec, "cell":3, "cursors":{"widgets":"12", "owners":"15"},
        "membership":{"widgets":42}, "pending":{}});
    states.acquire(0, Map::from_iter([("ctl".into(), state)]));
    ctl.start(0, 1);
    assert!(ctl.shards[&0].cursors[1].is_none());
    let at = |rv, token| {
        Some(Position {
            rv,
            membership: Some(token),
        })
    };
    ctl.event(0, 0, 1, change("gone".into(), 13, false), at(13, 42));
    ctl.event(0, 0, 1, change("missing".into(), 14, true), at(14, 42));
    ctl.handle(Msg::Relist(0, 0, 1));
    for i in 0..PENDING {
        ctl.event(0, 0, 1, change(format!("live{i}"), 1, true), None);
    }
    ctl.event(0, 0, 1, None, at(14, 43));
    ctl.event(1, 0, 1, None, at(15, 43));
    // The next secondary event would use every slot and force the old
    // delete out of the checkpoint if its cursor were still eligible.
    ctl.event(1, 0, 1, change("owner".into(), 16, false), at(16, 43));
    ctl.stop(1);
    let saved = states.shards.lock().unwrap()[&0].clone();
    assert_eq!(saved["ctl"]["membership"]["widgets"], 43);
    assert_eq!(saved["ctl"]["cursors"]["widgets"], "14");
    assert_eq!(saved["ctl"]["pending"]["gone"], 0);
    assert_eq!(saved["ctl"]["pending"]["missing"], 0);
    // Moving this UID to another cell invalidates all its positions, but
    // cannot discard the deletes already admitted in the old cell.
    ctl.cell = Some((4, "a".into()));
    states.acquire(0, saved);
    ctl.start(0, 2);
    assert_eq!(ctl.shards[&0].cursors, [None, None]);
    assert!(ctl.queue.keys.contains_key("gone"));
}

#[tokio::test(start_paused = true)]
async fn guest_read_waiting_for_a_batch_is_recoverable_and_flushes_under_pressure() {
    let (mut ctl, states) = controller();
    ctl.bounded = Some(Bounded::new(watch::channel(Load::default()).0));
    ctl.share = 8;
    states.acquire(0, Map::new());
    ctl.start(0, 1);
    ctl.event(0, 0, 1, None, position(7));
    ctl.event(0, 0, 1, change("a".into(), 8, true), position(8));
    let (key, shard, alone, _) = ctl.queue.pop().unwrap();
    ctl.runs.insert(
        key,
        Run {
            started: Instant::now(),
            id: 1,
            shard,
            alone,
            job: Some(()),
            read: Some(Read {
                id: 2,
                items: Some(vec![json!({"name":"a"})]),
            }),
            _permit: ctl.reconciles.clone().try_acquire_owned().unwrap(),
        },
    );
    ctl.pending_reads = true;
    ctl.event(0, 0, 1, change("b".into(), 9, true), position(9));
    ctl.flush();
    assert!(ctl.runs["a"].read.as_ref().unwrap().items.is_some());
    ctl.tick(None);
    let saved = states.shards.lock().unwrap()[&0]["ctl"].clone();
    assert_eq!(saved["cursors"]["widgets"], "9");
    assert_eq!(saved["pending"], json!({"a":0,"b":0}));
    // Another turn before the deadline must neither send the read nor slide
    // the deadline. No more replies can arrive to free a slot for b.
    ctl.shards.get_mut(&0).unwrap().follows.clear();
    tokio::time::advance(Duration::from_micros(999)).await;
    ctl.flush();
    assert!(ctl.runs["a"].read.as_ref().unwrap().items.is_some());
    tokio::time::advance(Duration::from_micros(1)).await;
    ctl.flush();
    assert!(ctl.runs["a"].read.as_ref().unwrap().items.is_none());
}

#[tokio::test(start_paused = true)]
async fn guest_fanout_does_not_checkpoint_past_a_full_queue() {
    let (mut ctl, states) = controller();
    ctl.bounded = Some(Bounded::new(watch::channel(Load::default()).0));
    states.acquire(0, Map::new());
    ctl.start(0, 1);
    ctl.queue.push("first", 0, Instant::now(), None);
    ctl.queue.push("second", 0, Instant::now(), None);
    ctl.shards.get_mut(&0).unwrap().follows.clear();
    tokio::time::advance(Duration::from_millis(1)).await;
    ctl.share = 8;
    let owner = Msg::Event(1, 0, 1, change("owner".into(), 21, false), position(21));
    ctl.events.try_send(owner).unwrap();
    ctl.events
        .try_send(Msg::Event(1, 0, 1, None, position(22)))
        .unwrap();
    ctl.drain_changes(Msg::Event(1, 0, 1, None, position(20)), PENDING - 2);
    assert_eq!(ctl.changes.len(), 1);
    for key in ["first", "second"] {
        ctl.tick(None);
        assert_eq!(ctl.queue.keys.len(), PENDING);
        assert_eq!(
            states.shards.lock().unwrap()[&0]["ctl"]["cursors"]["owners"],
            "20"
        );
        assert_eq!(ctl.queue.pop().unwrap().0, key);
        ctl.finish(key, Done::Ok);
        ctl.unblock();
    }
    assert!(ctl.blocked.is_none());
    ctl.stop(1);
    let saved = states.shards.lock().unwrap()[&0].clone();
    assert_eq!(saved["ctl"]["cursors"]["owners"], "21");
    assert_eq!(saved["ctl"]["pending"].as_object().unwrap().len(), PENDING);
    assert_eq!(saved["ctl"]["pending"][format!("q{}", PENDING - 1)], 0);
}

#[tokio::test]
async fn explicit_overflow_keeps_the_acquired_checkpoint_through_stop() {
    let (mut ctl, states) = controller();
    let acquired = json!({"spec": ctl.spec, "cursors": {"widgets":"10", "owners":"20"},
        "pending":{"timer": unix() as u64 + 3600}, "resync": true});
    states.acquire(0, Map::from_iter([("ctl".into(), acquired.clone())]));
    states.acquire(1, Map::new());
    ctl.start(0, 1);
    ctl.start(1, 1);
    let fanout = |ctl: &mut Ctl<Fanout>, epoch| {
        assert_eq!(ctl.shards[&0].cursors[1], position(20));
        ctl.event(1, 0, epoch, change("owner".into(), 21, true), position(21));
    };
    fanout(&mut ctl, 1);
    ctl.event(0, 1, 1, change("other".into(), 30, false), position(30));
    ctl.tick(None);
    assert_eq!(
        states.shards.lock().unwrap()[&1]["ctl"]["pending"]["other"],
        0
    );
    assert_eq!(states.shards.lock().unwrap()[&0]["ctl"], acquired);
    // A reconcile can still request a timer while this secondary's
    // fan-out is draining. Replaying the secondary won't recreate it.
    let deadline = Instant::now() + Duration::from_secs(60);
    ctl.queue.push("later", 0, deadline, None);
    ctl.stop(3);
    let saved = states.shards.lock().unwrap()[&0].clone();
    assert_eq!(saved["ctl"]["cursors"], acquired["cursors"]);
    assert!(saved["ctl"]["pending"]["later"].as_f64().unwrap() > unix());

    states.acquire(0, saved);
    ctl.start(0, 2);
    assert!(ctl.queue.next().unwrap() <= deadline + Duration::from_millis(2));
    fanout(&mut ctl, 2);
    let (key, ..) = ctl.queue.pop().unwrap();
    ctl.finish(&key, Done::Ok);
    let (next, ..) = ctl.queue.pop().unwrap();
    ctl.finish(&next, Done::Ok);
    ctl.stop(1);
    let saved = states.shards.lock().unwrap();
    let state = &saved[&0]["ctl"];
    assert_eq!(state["cursors"]["owners"], "21");
    assert_eq!(state["pending"].as_object().unwrap().len(), PENDING);
    assert!(state["pending"]["timer"].as_f64().unwrap() > unix());
    assert!(state["pending"].get(key).is_none());
}

#[test]
fn reset_retries_suspended_keys_but_serializes_with_commits() {
    let permits = Arc::new(Semaphore::new(2));
    let mut queue = WorkQueue::default();
    let mut runs = HashMap::new();
    for (key, shard, job) in [("pool:ns/p", 1, Some(())), ("ns/c", 2, None)] {
        queue.push(key, shard, Instant::now(), None);
        let (key, ..) = queue.pop().unwrap();
        runs.insert(
            key,
            Run {
                started: Instant::now(),
                id: 1,
                shard,
                job,
                read: None,
                alone: false,
                _permit: permits.clone().try_acquire_owned().unwrap(),
            },
        );
    }
    restart(&mut runs, &mut queue);
    assert!(!runs.contains_key("pool:ns/p"));
    assert!(queue.keys["pool:ns/p"].deadline().is_some());
    assert!(runs.contains_key("ns/c"));
    assert!(queue.keys["ns/c"].deadline().is_none());
    assert_eq!(queue.finish("ns/c", &Done::Ok), Some(2));
    assert!(queue.keys["ns/c"].deadline().is_some());
}

#[test]
fn masks_and_names() {
    assert!(has(1, 0) && !has(1, 1) && has(1 << 63, 63));
    assert!(!has(u64::MAX, SHARDS));
    assert_eq!(named("reads[3] changed"), Some(3));
    assert_eq!(named("reads[12]: forbidden"), Some(12));
    assert_eq!(named("writes[0]: already exists"), None);
}

#[test]
fn admits_the_shards_a_selector_names() {
    assert_eq!(admitted(""), u64::MAX);
    let sel = "app=x, tenon.io/shard in (9, 29,49),b notin (1,2)";
    assert_eq!(admitted(sel), 1 << 9 | 1 << 29 | 1 << 49);
    assert_eq!(
        admitted("tenon.io/shard==3,tenon.io/shard in (3,4)"),
        1 << 3
    );
    assert_eq!(admitted("tenon.io/shard=3,tenon.io/shard=4"), 0);
    assert_eq!(admitted("tenon.io/shard=x"), 0);
    let others = "tenon.io/shard notin (3),tenon.io/shard!=4,tenon.io/shard,!tenon.io/shards";
    assert_eq!(admitted(others), u64::MAX);
}
