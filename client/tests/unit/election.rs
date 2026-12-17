use super::*;

#[tokio::test]
async fn waiting_commits_require_the_same_acquisition() {
    let states = States::new();
    states.acquire(0, Map::new());
    states.acquire(1, Map::new());
    let (leases, held) = watch::channel(3);
    let writes = Arc::new(Semaphore::new(0));
    let member = Membership {
        held,
        writes: writes.clone(),
        states: Some(states.clone()),
    };
    let (lost, kept, ()) = tokio::join!(
        biased;
        member.clone().write(0, states.epoch(0)),
        member.write(1, states.epoch(1)),
        async {
            leases.send_replace(2);
            states.acquire(0, Map::new());
            leases.send_replace(3);
            writes.add_permits(2);
        },
    );
    assert!(lost.is_none());
    assert!(kept.is_some());
}

#[test]
fn reversed_handoff_keeps_the_final_checkpoint_until_release() {
    let states = States::new();
    let mut actions = Vec::new();
    let mut mine = HashMap::from([(0, ("8".into(), Arc::new(json!({}))))]);
    assert_eq!(states.activate(0, 1, &mine, &mut actions), 1);
    let worker = states.worker(0);
    assert_eq!(states.activate(1, 0, &mine, &mut actions), 0);
    // A save completes, then we become preferred again before releasing.
    mine.get_mut(&0).unwrap().0 = "9".into();
    let final_cut = json!({"pending":{"timer":123}});
    states
        .shards
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .insert("ctl".into(), final_cut.clone());
    drop(worker);
    assert_eq!(states.activate(0, 1, &mine, &mut actions), 0);
    assert_eq!(actions, [Action::Release(0, "9".into())]);
    assert_eq!(states.epoch(0), 1);
    assert_eq!(states.shards.lock().unwrap()[&0]["ctl"], final_cut);
}

fn live(ms: &[&str]) -> BTreeSet<String> {
    ms.iter().map(|m| m.to_string()).collect()
}

fn plan(
    me: &str,
    live: &BTreeSet<String>,
    claims: &[Option<(String, String)>],
) -> (u64, Vec<Action>) {
    super::plan(
        me,
        live,
        &BTreeSet::new(),
        claims,
        u64::MAX,
        &[0; SHARDS as usize],
        u64::MAX,
    )
}

#[test]
fn drain_waits_for_the_owner_to_publish_its_checkpoint() {
    let members = live(&["a", "b"]);
    let draining = live(&["a"]);
    let step = |me, holder: &str| {
        super::plan(
            me,
            &members,
            &draining,
            &[Some((holder.into(), "3".into()))],
            3,
            &[0; SHARDS as usize],
            1,
        )
    };
    assert_eq!(step("a", "a"), (0, vec![Action::Release(0, "3".into())]));
    assert_eq!(step("b", "a"), (0, vec![]));
    assert_eq!(step("b", ""), (0, vec![Action::Take(0, "3".into())]));
    assert_eq!(step("a", ""), (0, vec![]));
}

#[test]
fn stale_claim_cannot_restart_a_prior_leader() {
    let claims = |rv: &str| [Some(("a".into(), rv.into()))];
    let revoked = [10; SHARDS as usize];
    // A pre-renewal claim, or the exact version released in flight.
    for rv in ["9", "10"] {
        assert_eq!(
            super::plan(
                "a",
                &live(&["a"]),
                &live(&[]),
                &claims(rv),
                10,
                &revoked,
                u64::MAX
            ),
            (0, vec![Action::Release(0, rv.into())])
        );
    }
    let fresh = claims("11");
    assert_eq!(
        super::plan(
            "a",
            &live(&["a"]),
            &live(&[]),
            &fresh,
            10,
            &revoked,
            u64::MAX
        ),
        (1, vec![])
    );
    // A split peer sees the new claim before seeing a's renewal.
    assert_eq!(
        super::plan(
            "b",
            &live(&["b"]),
            &live(&[]),
            &fresh,
            9,
            &revoked,
            u64::MAX
        ),
        (0, vec![])
    );
}

/// Runs plan for every process against shared claims until nobody acts.
fn settle(all: &[&str], claims: &mut [Option<(String, String)>]) -> Vec<u64> {
    let live = live(all);
    for round in 0.. {
        assert!(round < 10, "no fixpoint");
        let mut acted = false;
        for m in all {
            for a in plan(m, &live, claims).1 {
                acted = true;
                let (i, holder) = match a {
                    Action::Create(i) | Action::Take(i, _) => (i, m.to_string()),
                    Action::Release(i, _) => (i, String::new()),
                    Action::Save(..) => unreachable!(),
                };
                claims[i as usize] = Some((holder, (round + 1).to_string()));
            }
        }
        if !acted {
            break;
        }
    }
    all.iter().map(|m| plan(m, &live, claims).0).collect()
}

#[test]
fn shards_split_and_move() {
    let mut claims = vec![None; 64];
    let one = settle(&["a"], &mut claims);
    assert_eq!(one, vec![u64::MAX]);
    let three = settle(&["a", "b", "c"], &mut claims);
    assert_eq!(three.iter().fold(0, |m, s| m | s), u64::MAX);
    assert_eq!(
        three[0] & three[1] | three[0] & three[2] | three[1] & three[2],
        0
    );
    for s in &three {
        assert!((10..=32).contains(&s.count_ones()), "{three:?}");
    }
    // b dies: its claims stay until a and c see it dead, then only its shards move.
    let two = settle(&["a", "c"], &mut claims);
    assert_eq!(two[0] | two[1], u64::MAX);
    assert_eq!(two[0] & three[0], three[0]);
    assert_eq!(two[1] & three[2], three[2]);
}

#[test]
fn a_dead_process_runs_nothing() {
    let claims = vec![Some(("a".to_string(), "1".to_string())); 64];
    assert_eq!(plan("a", &live(&["b"]), &claims), (0, vec![]));
    let (run, actions) = plan("b", &live(&["b"]), &claims);
    assert_eq!((run, actions.len()), (0, 64));
    assert_eq!(actions[5], Action::Take(5, "1".into()));
    // An empty holder is taken like a dead one.
    let claims = vec![Some((String::new(), "2".to_string())); 64];
    assert_eq!(
        plan("b", &live(&["b"]), &claims).1[7],
        Action::Take(7, "2".into())
    );
}

#[test]
fn a_stalled_watch_stops_the_clock() {
    let t = Instant::now();
    let s = Duration::from_secs(1);
    let mut shown = None;
    assert_eq!(shown_at(None, 5, &mut shown), None);
    assert_eq!(shown_at(Some((t, 5)), 5, &mut shown), Some(t));
    // It has not shown the next one yet: time stands where that one started.
    let next = Some((t + 10 * s, 9));
    assert_eq!(shown_at(next, 8, &mut shown), Some(t));
    assert_eq!(shown_at(next, 9, &mut shown), Some(t + 10 * s));
    assert_eq!(shown, Some(t + 10 * s));
}

#[test]
fn member_leases_need_a_valid_spec() {
    let mut o = Obj::default();
    assert_eq!(member_lease(&o, "a"), None);
    o.rest.insert("spec".into(), json!({"holder": "a"}));
    assert_eq!(member_lease(&o, "a"), Some(40));
    o.rest
        .insert("spec".into(), json!({"holder": "a", "durationSeconds": 7}));
    assert_eq!(member_lease(&o, "a"), Some(7));
    // Another holder or no spec object is no member; a malformed duration keeps the default.
    o.rest.insert("spec".into(), json!({"holder": "b"}));
    assert_eq!(member_lease(&o, "a"), None);
    o.rest.insert(
        "spec".into(),
        json!({"holder": "a", "durationSeconds": "7"}),
    );
    assert_eq!(member_lease(&o, "a"), Some(40));
    o.rest.insert("spec".into(), json!("a"));
    assert_eq!(member_lease(&o, "a"), None);
}

#[test]
fn diffs() {
    let a = json!({"x": {"cursors": {"w": "1"}, "pending": {"k": 0, "j": 5}}, "gone": {}});
    let b = json!({"x": {"cursors": {"w": "2"}, "pending": {"k": 0}}, "new": {"p": 1}});
    let p = diff(&a, &b);
    assert_eq!(
        p,
        json!({"x": {"cursors": {"w": "2"}, "pending": {"j": null}}, "gone": null, "new": {"p": 1}})
    );
    let mut a = a;
    crate::transaction::merge(&mut a, &p);
    assert_eq!(a, b);
}

#[test]
fn release_after_a_lost_save_reply_and_claim_replay() {
    let members = live(&["a", "b"]);
    let s = (hash("singleton") % SHARDS as u64) as u32;
    let me = members
        .iter()
        .min_by_key(|m| hash(&format!("{s}/{m}")))
        .unwrap();
    let old = json!({"singleton":{"pending":{"old":0}}});
    let saved = json!({"singleton":{"pending":{"new":0}}});
    let mut mine = HashMap::from([(s, ("9".into(), Arc::new(old)))]);
    let claim = Owner {
        rv: "10".into(),
        holder: me.clone(),
        state: Some(serde_json::value::to_raw_value(&saved).unwrap()),
    };
    let claims = HashMap::from([(format!("mortise.shard.{s}"), claim)]);
    let seen = owned("mortise", &claims, me, &mut mine);
    let (_, actions) = plan(me, &members, &seen);
    assert!(actions.contains(&Action::Release(s, "10".into())));
    assert_eq!(*bases(&mine, &actions)[&s], saved);

    // Conversely, the claim stream can still be behind our last successful save.
    let latest = json!({"singleton":{"pending":{}}});
    note(
        &mut mine,
        vec![(s, Some(("12".into(), Arc::new(latest.clone()))))],
    );
    let seen = owned("mortise", &claims, me, &mut mine);
    let (_, actions) = plan(me, &members, &seen);
    assert!(actions.contains(&Action::Release(s, "12".into())));
    assert_eq!(*bases(&mine, &actions)[&s], latest);
}

#[test]
fn claims_keep_states_as_json() {
    let c: Claim = serde_json::from_value(json!({"apiVersion": "v", "kind": "Keepalive",
        "metadata": {"name": "mortise.shard.1"},
        "spec": {"holder": "a", "state": {"c": {"pending": {"k": 0}}}}}))
    .unwrap();
    assert_eq!(c.spec.holder, "a");
    let state = c.spec.state.as_ref().map(|s| s.get());
    assert_eq!(state, Some(r#"{"c":{"pending":{"k":0}}}"#));
    let mut c = Claim::default();
    c.spec.holder = "b".into();
    let v = serde_json::to_value(&c).unwrap();
    assert_eq!(v["spec"], json!({"holder": "b"}));
}

#[test]
fn formats_shards() {
    assert_eq!(shards(0), "none");
    assert_eq!(shards(0b1011_0001), "0,4-5,7");
    assert_eq!(shards(u64::MAX), "0-63");
    assert_eq!(shards(1 << 63), "63");
}

#[test]
fn hashes_spread() {
    let mut counts = [0; SHARDS as usize];
    for i in 0..64_000 {
        counts[(hash(&format!("c{i}")) % SHARDS as u64) as usize] += 1;
    }
    assert!(
        counts.iter().all(|&n| (800..1200).contains(&n)),
        "{counts:?}"
    );
}
