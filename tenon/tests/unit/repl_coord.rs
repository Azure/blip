use super::*;

fn cfg(
    coords: Vec<NodeId>,
    nodes: Vec<NodeId>,
    groups: u32,
    chunk: u64,
    dead_timeout: u64,
) -> Config {
    let (addrs, seq_lease) = (vec![], 1000);
    Config { coords, nodes, addrs, groups, chunk, seq_lease, dead_timeout, split: 0 }
}

#[test]
fn admin_add_validation() {
    let cfg = cfg(vec![0], vec![1, 2, 3], 2, 1 << 20, 30 * 60_000);
    let s = cfg.initial();
    let ok = |op: Admin| op.valid(&s, &cfg.coords).is_ok();
    assert!(ok(Admin::Add(4, "127.0.0.1:7000".into())));
    assert!(ok(Admin::Add(1_000_003, "127.0.0.1:7000".into())));
    assert!(!ok(Admin::Add(1_000_004, "127.0.0.1:7000".into())));
    assert!(!ok(Admin::Add(0, "127.0.0.1:7000".into())));
    assert!(!ok(Admin::Add(NO_OWNER, "127.0.0.1:7000".into())));
    assert!(!ok(Admin::Add(4, "not-an-address".into())));
    assert!(ok(Admin::Add(4, "tenon-3.tenon:7000".into())));
    assert!(!ok(Admin::Add(4, ":7000".into())));
    assert!(!ok(Admin::Add(4, "a b:7000".into())));
    assert!(!ok(Admin::Add(4, "1.2.3.4:99999".into())));
    assert!(!ok(Admin::Add(4, format!("1.2.3.4:{}", "1".repeat(60)))));
    assert!(ok(Admin::Add(1, "127.0.0.1:7000".into()))); // a new address for node 1
    assert!(ok(Admin::Remove(0)));
}

#[test]
fn blank_voter_does_not_compete_with_its_recovery() {
    let cfg = cfg(vec![10, 11, 12], vec![1], 2, 1 << 20, 30 * 60_000);
    let mut c = Coordinator::new(10, cfg, None, Rng(1));
    c.handle(0, 1, Msg::Epoch { req: 1 });
    let first = c.tick(1);
    let nonce = first
        .iter()
        .find_map(|a| match a {
            Action::Send { msg: Msg::Reg(register::Msg::Probe(n)), .. } => Some(*n),
            _ => None,
        })
        .unwrap();
    for id in [11, 12] {
        c.handle(4 * register::TIMEOUT, id, Msg::Reg(register::Msg::Listed(nonce, true, true)));
    }
    let recovery = c.tick(1 + 5 * register::TIMEOUT);
    assert!(
        recovery
            .iter()
            .any(|a| matches!(a, Action::Send { msg: Msg::Reg(register::Msg::Prepare(_)), .. }))
    );
    assert!(!c.v.inflight && !c.on);
    assert_eq!(c.v.reads.len(), 1);
}

#[test]
fn pending_requests_bounded() {
    let cfg = cfg(vec![10, 11, 12], vec![1], 2, 1 << 20, 30 * 60_000);
    let mut c = Coordinator::new(10, cfg, None, Rng(1));
    for req in 0..1000 {
        c.handle(0, 1, Msg::Epoch { req });
    }
    assert_eq!(c.v.reads.len(), 2); // one per group
    c.handle(
        0,
        1,
        Msg::Heartbeat {
            version: 0,
            lost: vec![7, 1, 1, u32::MAX],
            done: vec![],
            seal: vec![],
            nonce: 0,
            watch: false,
            leaving: false,
        },
    );
    assert_eq!(c.v.lost[&1], vec![1]);
}

/// Single-coordinator primary over `s` (nodes 1..=3 alive at `now`).
fn primary(mut s: ClusterState, now: u64) -> Coordinator {
    let cfg = cfg(vec![0], vec![1, 2, 3, 4], 2, 8, 3000);
    s.seq = Seq { ep: 1, owner: 0, res: s.seq.res };
    let durable =
        Acceptor { promise: (1, 0, 0), accepted: (1, 0, 0), value: enc(&s), ..Default::default() };
    let mut c = Coordinator::new(0, cfg, Some(&durable), Rng(1));
    c.adopt(0, s);
    (c.v.lease, c.v.lim) = (u64::MAX, 10_000);
    for m in 1..=4 {
        c.v.hb.insert(m, now);
    }
    c.v.base = 0; // as if it had been primary all along (`failover` undoes this)
    c
}

#[test]
fn encoded_state_tracks_local_and_remote_versions() {
    let mut s = cfg(vec![0], vec![1, 2, 3], 12, 8, 3000).initial();
    s.nodes.get_mut(&1).unwrap().nonce = 1;
    let mut c = primary(s, 0);
    c.encode_broadcasts();
    let reply = |c: &Coordinator| {
        let Action::Send { msg: Msg::Encoded(b), .. } = c.state_to(&[1]).pop().unwrap() else {
            panic!()
        };
        assert_eq!(b, crate::repl::encode(&Msg::State(c.state.clone().unwrap())));
        b
    };
    let first = reply(&c);
    assert_eq!(first.as_ptr(), reply(&c).as_ptr());
    let mut s = c.state.clone().unwrap();
    s.version += 1;
    s.seq.res += 100;
    c.adopt(1, s.clone());
    let second = reply(&c);
    assert_ne!(first, second);
    s.version += 1;
    s.seq.ep += 1;
    c.handle(2, 0, Msg::State(s));
    assert_ne!(second, reply(&c));
}

#[test]
fn encoded_broadcasts_preserve_frames_and_order() {
    let mut s = cfg(vec![0], vec![1, 2, 3], 12, 8, 3000).initial();
    s.nodes.get_mut(&1).unwrap().nonce = 1;
    s.nodes.get_mut(&3).unwrap().nonce = 3;
    let mut c = primary(s, 0);
    let batch = |c: &mut Coordinator| {
        let mut acts = c.state_to(&[0, 1, 2, 3]);
        acts.extend(c.push(1));
        acts
    };
    let expected = batch(&mut c);
    c.encode_broadcasts();
    let actual = batch(&mut c);
    assert_eq!(actual.len(), expected.len());
    let mut shared = 0;
    for (a, b) in expected.into_iter().zip(actual) {
        let Action::Send { to, msg } = a else { panic!() };
        let Action::Send { to: dest, msg: got } = b else { panic!() };
        assert_eq!(to, dest);
        match got {
            Msg::Encoded(bytes) => {
                assert!(matches!(msg, Msg::State(_) | Msg::Fences { .. }));
                assert_eq!(bytes, crate::repl::encode(&msg));
                shared += 1;
            }
            Msg::Pos { .. } => assert_eq!(crate::repl::encode(&got), crate::repl::encode(&msg)),
            _ => panic!(),
        }
    }
    assert_eq!(shared, 5); // two states (nonce guard), three fences
}

#[test]
fn maintenance_requires_current_reports_not_election_history() {
    let mut s = cfg(vec![0], vec![1, 2, 3], 1, 8, 3000).initial();
    for node in s.nodes.values_mut() {
        node.nonce = 42;
    }
    let mut c = primary(s.clone(), 0);
    let hb = |done, seal| Msg::Heartbeat {
        version: 1,
        lost: vec![],
        done,
        seal,
        nonce: 42,
        watch: false,
        leaving: false,
    };
    let report = || hb(vec![(0, 1)], vec![]);
    for m in [2, 3] {
        c.handle(1, m, hb(vec![], vec![]));
    }
    c.handle(1, 1, report());
    assert_eq!(c.maintenance_blocker(1, &s), None);
    assert!(c.maintenance_blocker(2 + LEADER_TIMEOUT, &s).is_some());
    c.handle(2, 1, hb(vec![], vec![]));
    assert!(c.maintenance_blocker(2, &s).is_some());
    c.handle(3, 1, report());
    c.handle(3, 2, hb(vec![], vec![(0, 0)]));
    assert!(c.maintenance_blocker(3, &s).unwrap().contains("snapshot"));
    c.handle(4, 2, hb(vec![], vec![]));
    assert_eq!(c.maintenance_blocker(4, &s), None);
    s.groups[0].new.push(2);
    assert!(c.maintenance_blocker(4, &s).is_some());
    s.groups[0].new.clear();
    s.groups[0].bal += 1;
    assert!(c.maintenance_blocker(4, &s).is_some());
    c.v.lease = 4;
    assert!(c.handle(4, 1, Msg::CheckMaintenance { req: 1 }).is_empty());
}

/// One tick, register messages looped back; returns the resulting state.
fn step(c: &mut Coordinator, now: u64) -> ClusterState {
    // Ticked all along (no pause).
    c.v.last_tick = now;
    let mut acts = c.tick(now);
    while let Some(a) = acts.pop() {
        if let Action::Send { to: 0, msg: Msg::Reg(m) } = a {
            acts.extend(c.handle(now, 0, Msg::Reg(m)));
        }
    }
    c.state.clone().unwrap()
}

fn base(groups: u32) -> ClusterState {
    cfg(vec![0], vec![1, 2, 3], groups, 8, 3000).initial()
}

#[test]
fn split_and_ranges_validation() {
    let mut s = base(2);
    s.groups[1].members = vec![1, 2, 4];
    let (r, g) = s.next_epoch(&Admin::Split(0)).unwrap();
    assert_eq!(r, vec![(0, 0), (1 << 62, 2), (1 << 63, 1)]);
    let g = g.unwrap();
    assert_eq!(
        (g.members.clone(), g.home, g.leader, g.bal),
        (s.groups[0].members.clone(), 0, s.groups[0].leader, 1)
    );
    assert!(Admin::Split(2).valid(&s, &[0]).is_err());
    // Groups 0 and 1 have different homes; 0 and a copy of 0 do not.
    assert!(Admin::Ranges(vec![(0, 1)]).valid(&s, &[0]).is_err());
    s.groups.push(g);
    assert!(Admin::Ranges(vec![(0, 0), (5, 2), (1 << 63, 1)]).valid(&s, &[0]).is_ok());
    assert!(Admin::Ranges(vec![(0, 0), (1 << 63, 1)]).valid(&s, &[0]).is_err()); // unchanged
    assert!(Admin::Ranges(vec![(1, 0)]).valid(&s, &[0]).is_err());
    assert!(Admin::Ranges(vec![(0, 0), (0, 2)]).valid(&s, &[0]).is_err());
    assert!(Admin::Ranges(vec![(0, 9)]).valid(&s, &[0]).is_err());
    s.groups[2].home = 1;
    assert!(Admin::Ranges(vec![(0, 0), (5, 2), (1 << 63, 1)]).valid(&s, &[0]).is_err());
    // Mid membership change: refused.
    s.groups[0].prev = vec![1, 2, 3];
    assert!(Admin::Split(0).valid(&s, &[0]).is_err());
    // A second move is rejected while the current epoch change is in progress.
    s.groups[0].prev.clear();
    s.topo.push(s.topo[0].clone());
    assert!(Admin::Split(0).valid(&s, &[0]).is_err());
}

/// Every leader reports its members at its log start (rule (a)): moves may start.
fn ready(c: &mut Coordinator) {
    for m in 1..=4 {
        c.v.seals.insert(m, (0..3).map(|g| (g, u64::MAX - 1)).collect());
    }
}

/// Seed 619: a silent member of a moving pair is not replaced while
/// another member is down: the joiner can't count, so the new config would have no quorum
/// (bug 77: replaced anyway).
#[test]
fn moving_pair_no_replace_while_other_down() {
    for b in [0, 77] {
        crate::repl::BUG.with(|x| x.set(b));
        let mut s = base(2);
        s.nodes.insert(4, NodeInfo::default());
        let mut c = primary(s, 0);
        ready(&mut c);
        c.handle(0, 1, Msg::Admin(Admin::Split(0), 0));
        assert_eq!(step(&mut c, 10).moving(), vec![(0, 2)]);
        _ = [(1, 5000), (2, 3500), (3, 0), (4, 5000)].map(|(m, t)| c.v.hb.insert(m, t));
        step(&mut c, 5000); // sequencer reservation
        let s = step(&mut c, 5000);
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(s.groups[0].members.contains(&3), b == 0, "{s:?}");
    }
}

#[test]
fn planned_leader_exit_replaces_replica_in_one_ballot() {
    for admin in [false, true] {
        for (spare, waiting) in [(false, false), (true, true), (true, false)] {
            let mut s = base(1);
            if spare {
                s.nodes.insert(4, NodeInfo::default());
            }
            let old = s.groups[0].clone();
            let mut c = primary(s, 0);
            c.v.nonce.insert(old.leader, 42);
            if waiting {
                c.v.seals.insert(2, vec![(0, 0)]);
            }
            if admin {
                c.handle(1, 1, Msg::Admin(Admin::Remove(old.leader), 0));
            } else {
                c.v.leaving.insert(old.leader);
            }
            let next = step(&mut c, 10);
            let gr = &next.groups[0];
            assert_ne!(gr.leader, old.leader);
            assert!(old.members.contains(&gr.leader));
            assert_eq!(gr.bal, old.bal + 1);
            if spare && !waiting {
                assert_eq!(gr.prev, old.members);
                assert_eq!(gr.new, [4]);
                assert!(!gr.members.contains(&old.leader));
                c.v.done.insert(0, (gr.leader, gr.bal));
                let established = step(&mut c, 20);
                assert!(established.groups[0].prev.is_empty());
                assert_eq!(established.groups[0].bal, gr.bal);
            } else {
                assert_eq!(gr.members, old.members);
                assert!(gr.prev.is_empty());
                if waiting {
                    assert_eq!(gr.leader, 3);
                }
            }
        }
    }
}

/// the leader dies while a joiner that has not yet
/// reported the state adding it (so no `(g, 0)`/`(g, MAX)` seal) is listed first among the
/// live members: leadership must not go to the joiner (its first state then makes it leader
/// with `prev` empty, so `src == self` and it leads on empty rows).
#[test]
fn leader_not_moved_to_unreported_joiner() {
    for bug in [false, true] {
        let mut s = base(1);
        s.nodes.insert(4, NodeInfo::default());
        (s.groups[0].members, s.groups[0].new) = (vec![1, 4, 2], vec![4]);
        let mut c = primary(s, 0);
        _ = [2, 3, 4].map(|m| c.v.hb.insert(m, 5000));
        crate::repl::BUG.set(if bug { 81 } else { 0 });
        let s = step(&mut c, 5000);
        crate::repl::BUG.set(0);
        assert!(s.groups[0].leader != 1, "{s:?}");
        assert_eq!(s.groups[0].leader == 4, bug, "joiner made leader: {s:?}");
    }
}

/// Rebalance (bug 100): a queued split/merge waits for readiness; rebalancing
/// in the same tick would move a replica off the colocated pair and colocation moves it back.
#[test]
fn no_rebalance_while_repartition_queued() {
    for b in [0, 100] {
        let mut s = base(2);
        s.nodes.insert(4, NodeInfo::default());
        let mut c = primary(s, 0);
        c.handle(0, 1, Msg::Admin(Admin::Split(0), 0)); // not ready: stays queued
        let s = with_bug(b, || step(&mut c, 10));
        let moved = s.groups.iter().any(|g| g.members.contains(&4));
        assert_eq!(moved, b == 100, "bug {b}: {s:?}");
    }
}

/// A postponed Split resent 64 times must not crowd out a later Remove/Add (bug 108).
#[test]
fn duplicate_admin_does_not_block_membership() {
    for b in [0, 108] {
        crate::repl::BUG.with(|x| x.set(b));
        let mut c = primary(base(2), 0);
        (1..5).for_each(|t| _ = step(&mut c, t));
        // No `ready` seals: rule (a) postpones the Split.
        for _ in 0..64 {
            c.handle(5, 1, Msg::Admin(Admin::Split(0), 0));
        }
        c.handle(5, 1, Msg::Admin(Admin::Remove(3), 0));
        c.handle(5, 1, Msg::Admin(Admin::Add(5, "127.0.0.1:7000".into()), 0));
        let s = (1..10).map(|t| step(&mut c, 10 + t * 100)).last().unwrap();
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(s.topo.len(), 1);
        let ok = s.nodes[&3].dead && s.nodes.contains_key(&5);
        assert_eq!(ok, b == 0, "bug {b}: {s:?}");
    }
}

/// Node 4 left every group at version 5 (it reported 4: it never saw that, so it still
/// holds its old slots); nodes 1..=3 carry 3 replicas each, so rebalance wants 4 back.
fn left_at_5() -> ClusterState {
    let mut s = base(3);
    s.version = 5;
    s.nodes.insert(4, NodeInfo::default());
    s
}

#[test]
fn moving_set_waits_for_retirement_from_every_group() {
    let mut s = left_at_5();
    for gr in &mut s.groups {
        gr.home = 0;
    }
    s.topo.push(Epoch { e: 1, ranges: vec![(0, 0)] });
    assert_eq!(s.moving(), [(1, 0), (2, 0)]);
    let mut c = primary(s, 0);
    for m in [1, 2] {
        c.v.hb.insert(m, 5000);
        c.v.seals.insert(m, vec![(1, 1), (2, 1)]);
    }
    // Node 3 is silent. Node 4 could join the first pair, but still holds group 2.
    c.v.hb.insert(4, 5000);
    c.v.left.insert((4, 2), 5);
    c.v.vers.insert(4, 4);
    assert!(step(&mut c, 5000).groups.iter().all(|g| !g.members.contains(&4)));
    c.v.vers.insert(4, 5);
    assert!(step(&mut c, 5010).groups.iter().all(|g| g.new == [4]));
}

/// Runs `f` with injected bug `b` (0 = none).
fn with_bug<R>(b: u8, f: impl FnOnce() -> R) -> R {
    crate::repl::BUG.with(|x| x.set(b));
    let r = f();
    crate::repl::BUG.with(|x| x.set(0));
    r
}

/// `left` is volatile. A new primary must not re-add node 4 (removed by
/// an earlier primary) before it reported the takeover state: its slot never dropped
/// (host `config`: not `fresh`, no join snapshot), so the stale slot would resume.
#[test]
fn retirement_survives_failover() {
    for b in [0, 119] {
        let s = with_bug(b, || {
            let mut c = primary(left_at_5(), 0);
            c.v.base = 5; // took over at version 5
            (1..=4).for_each(|m| _ = c.v.vers.insert(m, 5));
            c.v.vers.insert(4, 4);
            step(&mut c, 10)
        });
        let ok = s.groups.iter().all(|g| !g.members.contains(&4));
        assert_eq!(ok, b == 0, "bug {b}: {s:?}");
    }
}

/// `moved` is volatile too. A new primary does not know when g0's members
/// last changed, so its leader's rule (a) report counts only from the takeover version on.
#[test]
fn moved_guard_survives_failover() {
    for b in [0, 120] {
        let s = with_bug(b, || {
            let mut c = primary(base(2), 0);
            ready(&mut c);
            c.v.base = 1; // took over at version 1
            (1..=3).for_each(|m| _ = c.v.vers.insert(m, 0));
            c.handle(0, 1, Msg::Admin(Admin::Split(0), 0));
            step(&mut c, 10)
        });
        assert_eq!(s.topo.len() == 1, b == 0, "bug {b}: {s:?}");
    }
}

/// one Epoch read per register round trip (one node may keep one pending
/// per group) must not starve decisions and the lease renewal (a read never renews it).
#[test]
fn epoch_reads_do_not_starve_decide() {
    for b in [0, 121] {
        let (lease, eps) = with_bug(b, || {
            let mut c = primary(base(2), 0);
            c.v.lease = 5000;
            let mut eps = 0;
            for t in 1..80u64 {
                let mut acts = c.tick(t * 100);
                // Arrives while this tick's register op is in flight.
                acts.extend(c.handle(t * 100, 1, Msg::Epoch { req: t }));
                while let Some(a) = acts.pop() {
                    match a {
                        Action::Send { to: 0, msg: Msg::Reg(m) } => {
                            acts.extend(c.handle(t * 100, 0, Msg::Reg(m)))
                        }
                        Action::Send { msg: Msg::Ep { .. }, .. } => eps += 1,
                        _ => {}
                    }
                }
            }
            (c.v.lease, eps)
        });
        assert_eq!(lease > 7000, b == 0, "bug {b}: lease {lease}");
        assert!(eps >= 78, "bug {b}: {eps} reads answered");
    }
}

/// Split until pruned (every member reports the Seal of epoch 1).
fn split_pruned(c: &mut Coordinator, t: u64) -> ClusterState {
    let s = step(c, t);
    for m in 1..=3 {
        let seal = (0..s.groups.len() as u32).map(|g| (g, 1)).collect();
        c.v.seals.insert(m, seal);
    }
    step(c, t + 1)
}

#[test]
fn cells_share_the_usable_node_split_target() {
    let mut config = cfg(vec![0], vec![1, 2, 3], 1, 8, 3000);
    config.addrs = vec!["a:1".into(), "b:2".into(), "c:3".into()];
    config.split = 1;
    let sizes = [0, 1].map(|i| {
        let mut c = Coordinator::new_cell(0, config.clone(), None, Rng(1), i, 2);
        let s = step(&mut c, 0);
        assert_eq!(s.nodes, config.initial().nodes);
        assert_eq!(s.groups.len(), 1);
        assert_eq!(s.groups[0].leader, i + 1);
        step(&mut c, 10); // takeover
        let s = step(&mut c, 20); // reservation
        for m in 1..=3 {
            c.v.hb.insert(m, 20);
            c.v.vers.insert(m, s.version);
        }
        ready(&mut c);
        step(&mut c, 30); // enqueue the split only in the cell below its target
        step(&mut c, 40).groups.len()
    });
    assert_eq!(sizes, [2, 1]);
}

/// a Split/Ranges applies only to the epoch the node saw. A resend of an
/// applied Split does not split again; of two racing Splits only the first applies.
#[test]
fn split_applies_once() {
    for b in [0, 122] {
        let (resent, raced) = with_bug(b, || {
            let mut c = primary(base(2), 0);
            ready(&mut c);
            c.handle(0, 1, Msg::Admin(Admin::Split(0), 0));
            let s = split_pruned(&mut c, 10);
            assert_eq!((s.groups.len(), s.topo.len(), s.topo[0].e), (3, 1, 1));
            ready(&mut c);
            c.handle(20, 1, Msg::Admin(Admin::Split(0), 0)); // late resend
            let resent = split_pruned(&mut c, 30).groups.len();
            let mut c = primary(base(2), 0);
            ready(&mut c);
            c.handle(0, 1, Msg::Admin(Admin::Split(0), 0));
            c.handle(0, 2, Msg::Admin(Admin::Split(1), 0));
            split_pruned(&mut c, 10);
            ready(&mut c);
            c.handle(20, 2, Msg::Admin(Admin::Split(1), 0)); // resent: lost the race
            (resent, split_pruned(&mut c, 30).groups.len())
        });
        assert_eq!((resent == 3, raced == 3), (b == 0, b == 0), "bug {b}");
    }
}

/// Nodes `1..=n`, `per` groups each, contiguous replica sets `[w, w+1, w+2]` (mod n,
/// `w = g % n`, as in older persisted states); g's leader is its member `lead(g)` (an index).
fn contiguous(n: NodeId, per: u32, lead: impl Fn(usize) -> usize) -> ClusterState {
    let mut s = cfg(vec![0], (1..=n).collect(), n * per, 8, 3000).initial();
    for (g, gr) in s.groups.iter_mut().enumerate() {
        gr.members = (0..3).map(|i| (g as u32 + i) % n + 1).collect();
        gr.leader = gr.members[lead(g)];
    }
    s
}

/// Leaderships per node, by node id.
fn leaders(s: &ClusterState) -> Vec<usize> {
    let n = |m: &NodeId| s.groups.iter().filter(|g| g.leader == *m).count();
    s.nodes.keys().map(n).collect()
}

fn spread(v: &[usize]) -> usize {
    v.iter().max().unwrap() - v.iter().min().unwrap()
}

#[test]
fn seeded_triples_balance_nodes_and_cores() {
    for n in [6, 9, 12, 24, 30] {
        let nodes: Vec<_> = (1..=n).rev().map(|m| m * 10).collect();
        for count in [2, n * 8, n * 8 + 5] {
            let s = cfg(vec![0], nodes.clone(), count, 8, 3000).initial();
            for (g, gr) in s.groups.iter().enumerate() {
                assert_eq!(gr.home, g as u32);
                assert!(nodes.chunks_exact(3).any(|ms| ms == gr.members));
                assert!(gr.members.contains(&gr.leader));
            }
            for cores in [1, 3, 4, 8] {
                let mut leads = vec![0; nodes.len() * cores];
                let mut replicas = leads.clone();
                for (i, m) in nodes.iter().enumerate() {
                    for gr in &s.groups {
                        let k = i * cores + gr.home as usize % cores;
                        leads[k] += (gr.leader == *m) as usize;
                        replicas[k] += gr.members.contains(m) as usize;
                    }
                }
                assert!(spread(&leads) <= 1 && spread(&replicas) <= 1);
            }
        }
    }

    // Azure assigns node 1000 + n to zone 1 + n % 3. Each cell should seed
    // all 18 nodes with 12 replicas and four leaders each (checked by settle).
    let config = cfg(vec![0], (1000..1018).collect(), 432, 8, 3000);
    for cell in 0..6 {
        let mut c = Coordinator::new_cell(0, config.clone(), None, Rng(1), cell, 6);
        c.placement = Placement { racks: 3, cores: 16 };
        let s = step(&mut c, 0);
        assert_eq!(s.groups.len(), 72);
        for g in &s.groups {
            let zones: BTreeSet<_> = g.members.iter().map(|m| 1 + (m - 1000) % 3).collect();
            assert_eq!(zones.len(), 3, "cell {cell}: {:?}", g.members);
        }
        settle(&mut c, &mut 0, &config.nodes, &[]);
        assert_eq!(c.state.unwrap().groups, s.groups, "cell {cell}");
    }
}

#[test]
fn rebalance_drains_only_the_outgoing_ballot() {
    for replica in [true, false] {
        let mut s = base(3);
        if replica {
            s.nodes.insert(4, NodeInfo::default());
        } else {
            s.groups.iter_mut().for_each(|g| g.leader = 1);
        }
        let mut c = heard_all(s.clone(), 0);
        let grant = |c: &mut Coordinator, now, group: u32, bal| {
            let leader = c.state.as_ref().unwrap().groups[group as usize].leader;
            let next = Msg::Next { group, bal, req: now, n: 1 };
            c.handle(now, leader, next)
                .iter()
                .any(|a| matches!(a, Action::Send { msg: Msg::Grant { .. }, .. }))
        };
        assert!(grant(&mut c, 1, 0, 1));
        let wire = |m: &Msg| crate::repl::decode::<Msg>(&crate::repl::encode(m)).unwrap();
        let probe = c.tick(2).into_iter().find_map(|a| match a {
            Action::Send { to: 1, msg: m @ Msg::Drain { .. } } => Some(wire(&m)),
            _ => None,
        });
        let Some(Msg::Drain { group: 0, bal: 1, rev }) = probe else { panic!("no probe") };
        assert!(!grant(&mut c, 3, 0, 1));
        assert!(grant(&mut c, 3, 1, 1));
        let ack = |rev| wire(&Msg::Drained { group: 0, bal: 1, rev });
        c.handle(4, 2, ack(rev)); // wrong leader
        c.handle(4, 1, ack(rev - 1)); // stale grant
        assert_eq!(step(&mut c, 1 + PING).groups, s.groups);
        c.handle(2 + PING, 1, ack(rev));
        let next = step(&mut c, 2 + PING);
        assert_eq!(next.groups[0].bal, 2);
        assert_eq!(next.groups[0].members.contains(&4), replica);
        assert!(!grant(&mut c, 2 + PING, 0, 1));
        assert!(grant(&mut c, 2 + PING, 0, 2));
    }
}

#[test]
fn merge_colocation_drains_live_leader() {
    let mut s = base(2);
    s.nodes.insert(4, NodeInfo::default());
    s.groups[1].home = 0;
    s.groups[1].members = vec![1, 2, 4];
    let mut c = heard_all(s.clone(), 0);
    c.handle(1, 1, Msg::Admin(Admin::Ranges(vec![(0, 0)]), 0));
    let acts = c.handle(1, 2, Msg::Next { group: 1, bal: 1, req: 1, n: 1 });
    let Action::Send { msg: Msg::Grant { first, .. }, .. } = acts[0] else { panic!() };
    assert_eq!(step(&mut c, 2).groups, s.groups);
    c.handle(3, 2, Msg::Drained { group: 1, bal: 1, rev: first });
    assert_eq!(step(&mut c, 4).groups[1].new, [3]);
}

#[test]
fn moving_pair_drains_together() {
    let mut s = base(2);
    s.nodes.insert(4, NodeInfo::default());
    s.groups[1].home = 0;
    s.topo.push(Epoch { e: 1, ranges: vec![(0, 0)] });
    let mut c = heard_all(s.clone(), 4000);
    c.v.hb.insert(3, 0);
    for m in [1, 2] {
        c.v.seals.insert(m, vec![(1, 1)]);
    }
    let acts = c.handle(4000, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
    let Action::Send { msg: Msg::Grant { first, .. }, .. } = acts[0] else { panic!() };
    assert_eq!(step(&mut c, 4001).groups, s.groups);
    assert!(c.handle(4002, 2, Msg::Next { group: 1, bal: 1, req: 2, n: 1 }).is_empty());
    c.handle(4002, 1, Msg::Drained { group: 0, bal: 1, rev: first });
    assert!(step(&mut c, 4003).groups.iter().all(|g| g.new == [4]));
}

#[test]
fn moving_set_needs_each_pair_and_drains_both_epochs() {
    let mut s = base(3);
    s.nodes.insert(4, NodeInfo::default());
    for gr in &mut s.groups {
        gr.home = 0;
    }
    s.topo[0].ranges = vec![(0, 0)];
    s.topo.push(Epoch { e: 1, ranges: vec![(0, 1), (1 << 63, 2)] });
    assert_eq!(s.moving(), [(0, 1), (0, 2)]);
    let mut c = heard_all(s.clone(), 0);
    c.v.seals.insert(1, vec![(0, 1)]);
    // Node 3 is stuck only on the second pair. Node 2 can account for the first
    // pair as a joiner, but that isn't enough to replace 3 across the set.
    c.v.seals.insert(2, vec![(0, u64::MAX), (1, u64::MAX)]);
    c.v.seals.insert(3, vec![(2, 0)]);
    assert_eq!(step(&mut c, 1).groups, s.groups);
    assert!(c.v.draining.is_empty());

    let acts = c.handle(2, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
    let Action::Send { msg: Msg::Grant { first, .. }, .. } = acts[0] else { panic!() };
    c.v.seals.get_mut(&2).unwrap().push((2, u64::MAX));
    assert_eq!(step(&mut c, 3).groups, s.groups);
    // The old-only owner has a grant in flight. Both new-only owners must freeze too.
    for group in [1, 2] {
        assert!(c.handle(4, group + 1, Msg::Next { group, bal: 1, req: 2, n: 1 }).is_empty());
    }
    c.handle(5, 1, Msg::Drained { group: 0, bal: 1, rev: first });
    let moved = step(&mut c, 6);
    for (old, gr) in s.groups.iter().zip(&moved.groups) {
        assert_eq!(gr.prev, old.members);
        assert_eq!(gr.new, [4]);
        assert!(!gr.members.contains(&3));
    }
}

#[test]
fn silent_follower_replacement_drains_live_leader() {
    let mut s = base(1);
    s.nodes.insert(4, NodeInfo::default());
    let mut c = heard_all(s.clone(), 4000);
    c.v.hb.insert(3, 0);
    let acts = c.handle(4000, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
    let Action::Send { msg: Msg::Grant { first, .. }, .. } = acts[0] else { panic!() };
    assert_eq!(step(&mut c, 4001).groups, s.groups);
    c.handle(4002, 1, Msg::Drained { group: 0, bal: 1, rev: first });
    assert_eq!(step(&mut c, 4003).groups[0].new, [4]);
}

#[test]
fn restart_drains_grants_without_moving_replicas() {
    let mut s = base(3);
    s.nodes.get_mut(&1).unwrap().nonce = 42;
    let mut c = heard_all(s.clone(), 0);
    c.v.nonce.insert(1, 42);
    let acts = c.handle(1, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
    let Action::Send { msg: Msg::Grant { first, .. }, .. } = acts[0] else { panic!() };
    c.handle(2, 1, Msg::Yield { nonce: 41 });
    assert_eq!(step(&mut c, 3).groups, s.groups);
    assert!(c.v.draining.is_empty());

    c.handle(4, 1, Msg::Yield { nonce: 42 });
    assert_eq!(step(&mut c, 5).groups, s.groups);
    assert!(c.v.draining.contains_key(&(0, 1)));
    c.handle(6, 1, Msg::Drained { group: 0, bal: 1, rev: first });
    let after = step(&mut c, 7);
    assert!(after.groups.iter().all(|gr| gr.leader != 1));
    assert_eq!(step(&mut c, 8).groups, after.groups);
    for (g, old) in after.groups.iter().zip(&s.groups) {
        assert_eq!(g.members, old.members);
        assert!(g.prev.is_empty() && g.new.is_empty());
    }
    // Normal balancing can put one leader back once the signal expires.
    assert_eq!(balances(&mut c, 4 + 2 * LEADER_TIMEOUT), 1);
}

#[test]
fn restart_waits_for_a_late_grant_but_not_a_failed_leader() {
    for failed in [false, true] {
        let mut c = primary(base(1), 0);
        let a = c.handle(1, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
        let Action::Send { msg: Msg::Grant { first, .. }, .. } = a[0] else { panic!() };
        c.v.yielding.insert(1, 2 * LEADER_TIMEOUT);
        assert_eq!(step(&mut c, 2).groups[0].leader, 1);
        let now = LEADER_TIMEOUT + 3;
        for m in 1..=3 {
            if m != 1 || !failed {
                c.v.hb.insert(m, now);
            }
        }
        let leader = step(&mut c, now).groups[0].leader;
        if failed {
            assert_ne!(leader, 1);
        } else {
            assert_eq!(leader, 1);
            c.handle(now + 1, 1, Msg::Drained { group: 0, bal: 1, rev: first });
            assert_ne!(step(&mut c, now + 2).groups[0].leader, 1);
        }
    }
}

#[test]
fn prefer_a_staying_leader_during_concurrent_failover_or_removal() {
    for remove in [false, true] {
        let mut s = base(1);
        if remove {
            s.nodes.insert(4, NodeInfo::default());
        }
        let mut c = primary(s, 0);
        c.v.yielding.insert(2, 2 * LEADER_TIMEOUT);
        if remove {
            c.v.leaving.insert(1);
        } else {
            c.v.hb.remove(&1);
        }
        let after = step(&mut c, 1);
        assert_eq!(after.groups[0].leader, 3);
        assert_eq!(after.groups[0].members.contains(&4), remove);
    }
}

#[test]
fn sparse_grants_keep_inherited_drain_bounds_until_takeover() {
    let mut s = base(3);
    s.seq.res = 100;
    let mut c = primary(s.clone(), 0);
    c.handle(1, s.groups[2].leader, Msg::Next { group: 2, bal: 1, req: 1, n: 3 });
    assert_eq!(c.v.drain_grant(2, 1), Some((103, 1)));
    assert_eq!(c.v.drain_grant(0, 1), Some((100, 0)));

    s.version += 1;
    s.seq = Seq { ep: 2, owner: 0, res: 200 };
    c.adopt(2, s);
    assert_eq!(c.v.drain_grant(2, 1), Some((200, 2)));
}

#[test]
fn takeover_drains_previous_owners_reservation() {
    let mut s = base(1);
    s.nodes.insert(4, NodeInfo::default());
    s.seq.res = 2000;
    for heard in [true, false] {
        let mut c = heard_all(s.clone(), 0);
        if heard {
            c.v.leaving.insert(1);
        } else {
            c.v.hb.remove(&1);
        }
        assert!(c.tick(2).iter().any(|a| matches!(
            a,
            Action::Send { to: 1, msg: Msg::Drain { group: 0, bal: 1, rev: 2000 } }
        )));
        assert_eq!(step(&mut c, 3).groups, s.groups);
        if heard {
            c.handle(4, 1, Msg::Drained { group: 0, bal: 1, rev: s.seq.res });
            assert_eq!(step(&mut c, 5).groups[0].new, [4]);
        } else {
            // No reply from a dead or older peer. Election still progresses.
            assert_eq!(step(&mut c, LEADER_TIMEOUT - 1).groups, s.groups);
            assert_ne!(step(&mut c, LEADER_TIMEOUT).groups[0].leader, 1);
        }
    }
}

#[test]
fn removal_before_first_heartbeat_waits_for_current_and_inherited_grants() {
    for inherited in [false, true] {
        let mut s = base(1);
        if inherited {
            s.seq.res = 100;
        }
        let mut c = primary(s, 0);
        c.v.hb.remove(&1);
        let rev = if inherited {
            100
        } else {
            let acts = c.handle(1, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
            let Action::Send { msg: Msg::Grant { first, .. }, .. } = acts[0] else { panic!() };
            first
        };
        c.handle(2, 2, Msg::Admin(Admin::Remove(1), 0));
        assert!(!step(&mut c, 3).nodes[&1].dead);
        assert!(c.handle(4, 1, Msg::Next { group: 0, bal: 1, req: 2, n: 1 }).is_empty());
        c.handle(5, 1, Msg::Drained { group: 0, bal: 1, rev });
        assert!(step(&mut c, 6).nodes[&1].dead);
    }
}

#[test]
fn old_grant_gets_a_probe_window_only_for_a_live_leader() {
    let start = LEADER_TIMEOUT + 10;
    for live in [true, false] {
        let mut c = primary(base(1), 0);
        c.handle(1, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
        for m in 1..=3 {
            if live || m != 1 {
                c.v.hb.insert(m, start);
            }
        }
        if !live {
            assert_ne!(step(&mut c, start).groups[0].leader, 1);
            continue;
        }
        c.v.leaving.insert(1);
        assert!(c.tick(start).iter().any(|a| matches!(
            a,
            Action::Send { to: 1, msg: Msg::Drain { group: 0, bal: 1, .. } }
        )));
        assert_eq!(step(&mut c, start + LEADER_TIMEOUT - 1).groups[0].leader, 1);
        assert_ne!(step(&mut c, start + LEADER_TIMEOUT).groups[0].leader, 1);
    }
}

#[test]
fn delayed_follower_replacement_drains_new_writes() {
    // No spare at removal. The surviving leader resumes granting writes before
    // another node joins, so draining at the tombstone alone isn't enough.
    let mut c = heard_all(base(1), 0);
    c.handle(1, 1, Msg::Admin(Admin::Remove(3), 0));
    let s = step(&mut c, 2);
    assert!(s.nodes[&3].dead && s.groups[0].members.contains(&3));
    step(&mut c, 3);
    let next = |req| Msg::Next { group: 0, bal: 1, req, n: 1 };
    assert!(
        c.handle(4, 1, next(1))
            .iter()
            .any(|a| matches!(a, Action::Send { msg: Msg::Grant { .. }, .. }))
    );
    c.handle(5, 1, Msg::Admin(Admin::Add(4, "node-4:7000".into()), 0));
    assert_eq!(step(&mut c, 6).groups, s.groups);
    assert!(c.handle(7, 1, next(2)).is_empty());
    // A peer that doesn't implement Drain must not prevent reconfiguration.
    c.v.lease = u64::MAX;
    c.v.hb.values_mut().for_each(|t| *t = 6);
    let after = step(&mut c, 6 + LEADER_TIMEOUT);
    assert!(after.groups[0].members.contains(&4));
    assert_eq!(after.groups[0].bal, 2);
}

#[test]
fn seeded_triples_stay_until_node_added() {
    let mut s = cfg(vec![0], (1..=6).collect(), 12, 8, 3000).initial();
    assert_eq!(step(&mut heard_all(s.clone(), 0), 10).groups, s.groups);
    s.nodes.insert(7, NodeInfo::default());
    let after = step(&mut heard_all(s.clone(), 0), 10);
    assert!(after.groups.iter().any(|gr| gr.new.contains(&7)));
    assert!(after.groups.iter().zip(&s.groups).all(|(a, b)| a.home == b.home));
}

/// All nodes report each decision, including completed elections and join snapshots.
fn settle(c: &mut Coordinator, now: &mut u64, live: &[NodeId], wiped: &[NodeId]) {
    let mut s = c.state.clone().unwrap();
    for _ in 0..500 {
        *now += 10;
        for &m in s.nodes.keys() {
            let done = (0..)
                .zip(&s.groups)
                .filter(|(_, g)| g.leader == m)
                .map(|(i, g)| (i, g.bal))
                .collect();
            c.handle(
                *now,
                m,
                Msg::Heartbeat {
                    version: s.version,
                    lost: vec![],
                    done,
                    seal: vec![],
                    nonce: if wiped.contains(&m) { 2 } else { 1 },
                    watch: false,
                    leaving: false,
                },
            );
        }
        c.v.lease = u64::MAX;
        let next = step(c, *now);
        for (i, g) in next.groups.iter().enumerate() {
            assert_eq!(g.home, i as u32);
            assert_eq!(g.members.len(), 3);
            assert!(g.members.contains(&g.leader));
            assert!(g.new.len() <= 1);
            if g.members != s.groups[i].members {
                assert_eq!(g.prev, s.groups[i].members);
                assert_eq!(g.members.iter().filter(|m| !g.prev.contains(m)).count(), 1);
            }
        }
        if next == s {
            let active: Vec<_> = s.nodes.iter().filter(|(_, i)| !i.dead).map(|(&m, _)| m).collect();
            assert_eq!(active, live);
            assert!(s.groups.iter().all(|g| g.prev.is_empty() && g.new.is_empty()));
            for m in live {
                let replicas = s.groups.iter().filter(|g| g.members.contains(m)).count();
                let leads = s.groups.iter().filter(|g| g.leader == *m).count();
                assert_eq!(replicas, 3 * s.groups.len() / live.len(), "node {m}");
                assert_eq!(leads, s.groups.len() / live.len(), "node {m}");
            }
            return;
        }
        s = next;
    }
    panic!("placement did not settle for {live:?}");
}

#[test]
fn balance_matches_possible_replica_swaps() {
    // One triple and one spare. With three racks the spare repairs a collision even
    // at equal load; with two it can't; with four the triple is already diverse.
    let members = [1000, 1001, 2003];
    let spare = 3002;
    let groups = [Group { members: members.to_vec(), ..Default::default() }];
    for racks in [0, 1, 2, 3, 4] {
        let p = Placement { racks, cores: 2 };
        let diversity = |ms: [NodeId; 3]| {
            ms.map(|m| m % 1000 % racks.max(1)).into_iter().collect::<BTreeSet<_>>().len()
        };
        // Two bits per node: absent, or 1..=3 replicas (0..=2 for the spare).
        for counts in 0..256usize {
            let mut load = BTreeMap::new();
            for (i, m) in members.into_iter().chain([spare]).enumerate() {
                let count = counts >> (2 * i) & 3;
                if count > 0 {
                    let total = count - usize::from(m == spare);
                    load.insert(m, Load { total, cores: vec![total, 0] });
                }
            }
            // Score actual swaps by distinct racks, then source load and node id.
            let score = |out| {
                let (a, b) = (load.get(&out)?, load.get(&spare)?);
                let next = members.map(|m| if m == out { spare } else { m });
                let rank = (diversity(next), a.total);
                (rank > (diversity(members), b.total + 1)).then_some((rank, out))
            };
            let best = members.into_iter().filter_map(score).max().map(|(_, m)| (0, m, spare));
            let mv = p.balance(&load, &groups, |_, _| true, |_, _| true);
            assert_eq!(mv, best, "racks={racks} {counts:#010b}");
        }
    }
}

#[test]
fn repair_racks_when_capacity_returns() {
    let placement = Placement { racks: 3, cores: 2 };
    // Unordered seeds and renewed IDs: the thousands digit is not part of the rack.
    let nodes = vec![1000, 1003, 1001, 1004, 2002, 3005];
    let distinct = |s: &ClusterState| {
        s.groups
            .iter()
            .all(|g| g.members.iter().map(|m| m % 1000 % 3).collect::<BTreeSet<_>>().len() == 3)
    };
    let mut config = cfg(vec![0], nodes.clone(), 12, 8, 3000);
    assert!(distinct(&config.seed(placement)));
    config.nodes.truncate(4);
    let mut c = heard_all(config.seed(placement), 0);
    c.placement = placement;
    let mut now = 0;
    settle(&mut c, &mut now, &[1000, 1001, 1003, 1004], &[]);
    for &m in &nodes[4..] {
        c.handle(now, 1000, Msg::Admin(Admin::Add(m, format!("node-{m}:7000")), 0));
    }
    settle(&mut c, &mut now, &[1000, 1001, 1003, 1004, 2002, 3005], &[]);
    assert!(distinct(c.state.as_ref().unwrap()));
}

#[test]
fn voluntary_copies_share_disks_but_removal_does_not_wait() {
    let s = cfg(vec![0], (1..=9).collect(), 18, 8, 3000).initial();
    for remove in [false, true] {
        let mut c = heard_all(s.clone(), 0);
        c.cell = Cell { index: 1, count: 4 };
        for m in 10..=18 {
            c.handle(0, m, Msg::Admin(Admin::Add(m, format!("node-{m}:7000")), 0));
            c.v.hb.insert(m, 0);
        }
        let moved = |s: &ClusterState| s.groups.iter().filter(|g| !g.new.is_empty()).count();
        assert_eq!(moved(&step(&mut c, 10)), 0);
        assert_eq!(moved(&step(&mut c, 100)), 0);
        assert_eq!(moved(&step(&mut c, 210)), 1);
        if remove {
            c.handle(220, 1, Msg::Admin(Admin::Remove(2), 0));
            let after = step(&mut c, 230);
            assert!(after.nodes[&2].dead);
            assert!(moved(&after) > 1);
        } else {
            assert_eq!(moved(&step(&mut c, 700)), 1);
            c.v.lease = u64::MAX;
            assert_eq!(moved(&step(&mut c, 920)), 2);
        }
    }
}

#[test]
fn balance_after_batch_membership_changes() {
    for n in [3, 6, 12, 24] {
        let nodes: Vec<_> = (1..=n).collect();
        let s = cfg(vec![0], nodes.clone(), 48, 8, 3000).initial();
        let mut c = heard_all(s.clone(), 0);
        let mut now = 0;
        settle(&mut c, &mut now, &nodes, &[]);
        assert_eq!(c.state.as_ref().unwrap().groups, s.groups);
        let seeded = c.state.clone().unwrap();

        let add = |m| Admin::Add(m, format!("node-{m}:7000"));
        for m in n + 1..=2 * n {
            c.handle(now, 1, Msg::Admin(add(m), 0));
        }
        settle(&mut c, &mut now, &(1..=2 * n).collect::<Vec<_>>(), &[]);
        for m in n + 1..=2 * n {
            c.handle(now, 1, Msg::Admin(Admin::Remove(m), 0));
        }
        settle(&mut c, &mut now, &nodes, &[]);

        // One disk lost per original triple; fresh IDs replace the wiped nodes.
        let mut c = heard_all(seeded, now);
        let wiped: Vec<_> = nodes.iter().copied().step_by(3).collect();
        let mut live = nodes.clone();
        live.retain(|m| !wiped.contains(m));
        for m in n + 1..=n + n / 3 {
            c.handle(now, m, Msg::Admin(add(m), 0));
            live.push(m);
        }
        settle(&mut c, &mut now, &live, &wiped);
    }
}

/// One version behind throughout a scale-out: reports must cover the group's own
/// change, but need not cover subsequent moves in other groups.
#[test]
fn lagging_heartbeat_during_scale_out() {
    let mut s = cfg(vec![0], (1..=30).collect(), 240, 8, 3000).initial();
    s.nodes.insert(31, NodeInfo::default());
    let mut c = heard_all(s, 0);
    let added = step(&mut c, 10);
    let g = added.groups.iter().position(|gr| gr.new.contains(&31)).unwrap();
    let gr = &added.groups[g];
    let report = |m, version| Msg::Heartbeat {
        version,
        lost: (m == gr.leader).then_some(g as u32).into_iter().collect(),
        done: vec![],
        seal: vec![],
        nonce: 0,
        watch: false,
        leaving: false,
    };
    for m in [31, gr.leader] {
        c.handle(20, m, report(m, added.version - 1));
    }
    let next = step(&mut c, 20);
    assert!(next.version > added.version);
    assert_eq!(&next.groups[g], gr);
    // After takeover, the new primary has no history before its own version.
    let mut takeover = heard_all(next.clone(), 20);
    takeover.v.base = next.version;
    for m in [31, gr.leader] {
        c.handle(30, m, report(m, added.version));
        takeover.handle(30, m, report(m, added.version));
    }
    assert_eq!(&step(&mut takeover, 30).groups[g], gr);
    let changed = &step(&mut c, 30).groups[g];
    assert!(changed.new.is_empty());
    assert_ne!(changed.leader, gr.leader);
    assert_eq!(changed.prev, gr.prev);
}

/// Ticks `c` (every node heartbeating) from `now` on: one leader move per tick, each lowering
/// the sum of squared counts by at least 2, so the spread is at most 1 within
/// `(sum - balanced sum) / 2` ticks, and then nothing moves. Returns the most groups moved
/// in one tick (a chain moves several).
fn balances(c: &mut Coordinator, now: u64) -> usize {
    let sq = |v: &[usize]| v.iter().map(|x| x * x).sum::<usize>();
    let mut s = c.state.clone().unwrap();
    let v = leaders(&s);
    let (n, sum) = (v.len(), v.iter().sum::<usize>());
    let even: Vec<usize> = (0..n).map(|i| sum / n + (i < sum % n) as usize).collect();
    let bound = (sq(&v) - sq(&even)) / 2;
    let (mut settled, mut hops) = ((spread(&v) <= 1).then_some(0), 0);
    for t in 1..=bound as u64 + 20 {
        let now = now + t * 10;
        s.nodes.keys().for_each(|&m| _ = c.v.hb.insert(m, now));
        c.v.lease = u64::MAX; // no lease renewals: every tick decides
        let x = step(c, now);
        let moved: Vec<_> =
            (x.groups.iter().zip(&s.groups)).filter(|(a, b)| a.leader != b.leader).collect();
        for (a, b) in &moved {
            assert!(a.bal == b.bal + 1 && a.members.contains(&a.leader), "{a:?}");
            assert!(a.members == b.members && a.prev.is_empty(), "{a:?}");
        }
        hops = hops.max(moved.len());
        if settled.is_some() {
            let v = leaders(&x);
            assert_eq!(x.groups, s.groups, "moved after settling: {v:?}");
        } else if spread(&leaders(&x)) <= 1 {
            settled = Some(t);
        }
        s = x;
    }
    let v = leaders(&s);
    let ok = settled.is_some_and(|t| t <= bound as u64);
    assert!(ok, "{v:?} within {bound}");
    hops
}

/// The primary of `s`, every node heard at `now`.
fn heard_all(s: ClusterState, now: u64) -> Coordinator {
    let ms: Vec<NodeId> = s.nodes.keys().copied().collect();
    let mut c = primary(s, now);
    ms.into_iter().for_each(|m| _ = c.v.hb.insert(m, now));
    c
}

/// Contiguous replica sets: the node leading most may share no group with the least loaded
/// one (seen on 9 nodes: [9, 10, 9, 9, 9, 9, 4, 4, 9] stuck). Skewed leaders on 3, 9 and 30
/// nodes end at most 1 apart and stay.
#[test]
fn leader_balance_contiguous() {
    // Per window `w`: how many of its 8 groups `w`, `w + 1`, `w + 2` lead.
    let split: [[usize; 3]; 9] = [
        [4, 2, 2],
        [3, 3, 2],
        [4, 3, 1],
        [4, 3, 1],
        [5, 3, 0],
        [5, 2, 1],
        [2, 2, 4],
        [1, 3, 4],
        [2, 1, 5],
    ];
    let seen = |g: usize| {
        let (w, k) = (g % 9, g / 9);
        (0..3).find(|&i| k < split[w][..=i].iter().sum()).unwrap()
    };
    let s = contiguous(9, 8, seen);
    let v = leaders(&s);
    assert_eq!(v, [9, 10, 9, 9, 9, 9, 4, 4, 9]);
    // The old rule (from a node leading most to a member leading two fewer) is stuck.
    let few = |gr: &Group| gr.members.iter().any(|m| v[*m as usize - 1] <= 8);
    assert!(!s.groups.iter().any(|gr| gr.leader == 2 && few(gr)));
    assert!(balances(&mut heard_all(s, 0), 0) > 1, "no chain needed");
    let mut rng = Rng(7);
    for n in [3, 9, 30] {
        let r: Vec<usize> = (0..n * 8).map(|_| rng.below(3) as usize).collect();
        // Led by node 1 where it is a member, else at random; at random.
        let one = |g: usize| Some((n as usize - g % n as usize) % n as usize);
        let one = |g: usize| one(g).filter(|&i| i < 3).unwrap_or(r[g]);
        balances(&mut heard_all(contiguous(n, 8, one), 0), 0);
        balances(&mut heard_all(contiguous(n, 8, |g| r[g]), 0), 0);
    }
}

/// Leaderships move off nodes that stop heartbeating and come back once they are live again
/// (on 30 nodes a few nodes kept leading 0-2 groups after restarts).
#[test]
fn leader_balance_after_restarts() {
    let mut c = heard_all(contiguous(30, 8, |g| g / 30 % 3), 0);
    assert!(leaders(c.state.as_ref().unwrap()).iter().all(|&l| l == 8));
    let down = [5, 16, 17, 29];
    for t in 1..10 {
        let now = 1500 + t * 10;
        let up = (1..=30).filter(|m| !down.contains(m));
        up.for_each(|m| _ = c.v.hb.insert(m, now));
        step(&mut c, now);
    }
    let v = leaders(c.state.as_ref().unwrap());
    assert!(down.iter().all(|&m| v[m as usize - 1] == 0), "{v:?}");
    balances(&mut c, 2000);
}

/// A node still waiting for a snapshot of some group (catching up) gets no leaderships by
/// balancing, of any group; once it has its snapshots it does.
#[test]
fn leader_balance_skips_catching_up_nodes() {
    let mut c = heard_all(contiguous(30, 8, |g| g / 30 % 3), 0);
    for t in 1..10 {
        let now = 1500 + t * 10;
        (1..=30).filter(|&m| m != 5).for_each(|m| _ = c.v.hb.insert(m, now));
        step(&mut c, now);
    }
    assert_eq!(leaders(c.state.as_ref().unwrap())[4], 0);
    let g = (c.state.as_ref().unwrap().groups.iter())
        .position(|gr| gr.members.contains(&5))
        .unwrap() as u32;
    c.v.seals.insert(5, vec![(g, 0)]);
    for t in 0..60 {
        let now = 2000 + t * 10;
        (1..=30).for_each(|m| _ = c.v.hb.insert(m, now));
        c.v.lease = u64::MAX;
        step(&mut c, now);
    }
    assert_eq!(leaders(c.state.as_ref().unwrap())[4], 0);
    c.v.seals.remove(&5);
    balances(&mut c, 3000);
}

#[test]
fn leader_balance_and_renewal_share_one_decision() {
    for (skew, pending) in [(false, false), (true, true), (true, false)] {
        for renew in [false, true] {
            let mut s = base(3);
            if skew {
                s.groups[1].leader = 1;
            }
            let mut c = primary(s, 0);
            c.cfg.split = 2; // below target: only an applied hop should defer the split
            if pending {
                c.handle(1, 1, Msg::Next { group: 0, bal: 1, req: 1, n: 1 });
            }
            if renew {
                c.v.reserved_only = true;
                c.v.lease = 500;
            }
            let before = c.state.clone().unwrap();
            let after = step(&mut c, 10);
            let elect = skew && !pending;
            assert_eq!(after.version, before.version + u64::from(elect || renew));
            assert_eq!(after.seq.res, before.seq.res + if renew { c.cfg.chunk } else { 0 });
            assert_eq!(leaders(&after), if pending { [2, 0, 1] } else { [1, 1, 1] });
            assert_eq!(c.v.elected.len(), usize::from(elect));
            assert_eq!(c.v.admin.is_empty(), elect);
        }
    }
}

/// No group shares the two ends: a chain moves one leadership per hop, the middle nodes keep
/// their counts. Not through a group changing membership, nor to a member `ok` refuses.
#[test]
fn leader_move_chain() {
    let gr = |members: Vec<NodeId>, leader| Group { members, leader, bal: 1, ..Default::default() };
    let mut gs = vec![gr(vec![1, 2], 1), gr(vec![1, 2], 1), gr(vec![2, 3], 2), gr(vec![3, 4], 3)];
    let leads = BTreeMap::from([(1, 2), (2, 1), (3, 1), (4, 0)]);
    let all = |_: u32, _: &NodeId| true;
    let p = Placement::default();
    assert_eq!(leader_move(&gs, &leads, p, all), [(3, 4), (2, 3), (0, 2)]);
    assert_eq!(leader_move(&gs, &leads, p, |g, _| g != 2), []);
    gs[2].prev = vec![2, 5];
    assert_eq!(leader_move(&gs, &leads, p, all), []);
    // A direct move first, from the node leading most.
    gs[2].prev.clear();
    gs.push(gr(vec![2, 4], 2));
    let leads = BTreeMap::from([(1, 2), (2, 2), (3, 1), (4, 0)]);
    assert_eq!(leader_move(&gs, &leads, p, all), [(4, 4)]);
}

/// A register without owner (none ever, or it abdicated) is taken over at once; one with
/// an owner (maybe still leased) only after the lease wait.
#[test]
fn takeover_waits_only_after_an_owner() {
    for b in [0, 124] {
        for o in [NO_OWNER, 9] {
            let mut s = base(2);
            s.version = 3;
            s.seq = Seq { ep: 1, owner: o, res: 0 };
            let durable = Acceptor {
                promise: (1, 0, 0),
                accepted: (1, 0, 0),
                value: enc(&s),
                ..Default::default()
            };
            let cfg = cfg(vec![0], vec![1, 2, 3], 2, 8, 3000);
            let mut c = Coordinator::new(0, cfg, Some(&durable), Rng(1));
            let owner = with_bug(b, || {
                step(&mut c, 10);
                step(&mut c, 20).seq.owner
            });
            assert_eq!(owner == 0, o == NO_OWNER || b == 124, "bug {b} owner {o}");
        }
    }
}

#[test]
fn readiness_needs_progress_and_ends_at_step_down() {
    let mut c = primary(base(2), 0);
    c.reg.acceptor.join = register::Join::Vote;
    let expiry = c.ready_until();
    assert!(expiry > 0);
    let mut s = c.state.clone().unwrap();
    c.adopt(expiry, s.clone());
    assert_eq!(c.ready_until(), expiry, "stale state extended readiness");
    s.version += 1;
    c.adopt(expiry, s);
    assert!(c.ready_until() > expiry);
    c.step_down();
    assert_eq!(c.ready_until(), 0);
}

/// Step-down: nothing served from then on (bug 208: it goes on), then the owner cleared.
#[test]
fn step_down_stops_serving_then_abdicates() {
    for b in [0, 208] {
        let (served, s, on) = with_bug(b, || {
            let mut c = primary(base(2), 0);
            c.step_down();
            let mut served = c.handle(5, 1, Msg::Position { req: 1 }).len();
            let next = Msg::Next { group: 0, bal: 1, req: 2, n: 1 };
            served += c.handle(5, 1, next).len();
            (served, step(&mut c, 10), c.on)
        });
        assert_eq!(served > 0, b == 208, "bug {b}");
        assert_eq!((s.seq.owner, s.seq.ep, on), (NO_OWNER, 1, false));
    }
}

fn reg_sent(acts: &[Act]) -> bool {
    acts.iter().any(|a| matches!(a, Action::Send { msg: Msg::Reg(_), .. }))
}

#[test]
fn slow_renewals_commit_an_acknowledged_removal() {
    let mut s = base(1);
    s.seq.res = 100;
    let mut c = primary(s, 0);
    c.v.lease = 1000;
    c.handle(1, 1, Msg::Admin(Admin::Remove(3), 0));
    assert!(!step(&mut c, 2).nodes[&3].dead);
    // Both phases finish before their 250 ms deadline, but the next renewal
    // is already due at completion. The ack arrives during the first round.
    for start in [334, 685] {
        let mut acts = c.tick(start);
        assert!(reg_sent(&acts));
        if start == 334 {
            c.handle(340, 1, Msg::Drained { group: 0, bal: 1, rev: 100 });
        }
        let mut now = start;
        while let Some(a) = acts.pop() {
            if let Action::Send { to: 0, msg: Msg::Reg(m) } = a {
                if matches!(m, register::Msg::Promise(..) | register::Msg::Accepted(..)) {
                    now += 175;
                }
                acts.extend(c.handle(now, 0, Msg::Reg(m)));
            }
        }
        assert_eq!(now, start + 350);
        assert_eq!(c.v.lease, start + 1000);
    }
    let s = c.state.unwrap();
    assert_eq!(s.seq.res, 116);
    assert!(s.nodes[&3].dead);
}

/// Bug 131: the lease runs from the renewal write's start, not its
/// reply; a challenger may take over from start + L (+ L/10) on.
#[test]
fn lease_starts_at_write_start() {
    for b in [0, 131] {
        let served = with_bug(b, || {
            let mut c = primary(base(2), 0);
            // A slow write, still within the register's phase deadline.
            let (t0, d, l) = (10_000, register::TIMEOUT - 1, c.cfg.seq_lease);
            c.v.lease = t0 + 1;
            let mut acts = c.tick(t0);
            while let Some(a) = acts.pop() {
                if let Action::Send { to: 0, msg: Msg::Reg(m) } = a {
                    acts.extend(c.handle(t0 + d, 0, Msg::Reg(m)));
                }
            }
            assert!(c.v.lease > t0 + 1, "bug {b}: not renewed");
            let pos = c.handle(t0 + l, 1, Msg::Position { req: 7 });
            pos.iter().any(|a| matches!(a, Action::Send { msg: Msg::Pos { .. }, .. }))
        });
        assert_eq!(served, b == 131, "bug {b}: position served past start + L");
    }
}

/// A heartbeat nonce recorded under a known id: unrecorded in the state adopts it, a
/// different one means wiped in place (tombstoned), the same one is the same data dir.
#[test]
fn heartbeat_nonce_tombstones_a_wiped_node() {
    let run = |state_nonce: u64, recorded: u64, b: u8| {
        let mut s = base(1);
        s.nodes.get_mut(&3).unwrap().nonce = state_nonce;
        let mut c = primary(s, 0);
        c.v.nonce.insert(3, recorded);
        // Force a state write the same tick (the leader is silent): the nonce fix must ride
        // on it.
        with_bug(b, || step(&mut c, 10_000)).nodes[&3].clone()
    };
    let i = run(0, 7, 0);
    assert_eq!((i.nonce, i.dead), (7, false), "unrecorded nonce not adopted");
    assert!(run(7, 8, 0).dead, "wiped in place not tombstoned");
    assert!(!run(7, 8, 46).dead, "bug 46 not caught");
    assert!(!run(7, 7, 0).dead, "same data dir tombstoned");
}

/// The sequencer reserves a new chunk when the remainder is under `chunk / 2` or near the
/// lease end (`l * 2 / 3`), and not before (no write on an idle owner with room).
#[test]
fn sequencer_reservation_boundaries() {
    let run = |lim: u64, lease: u64| {
        let mut c = primary(base(1), 0);
        (c.v.next, c.v.lim, c.v.lease) = (100, lim, lease);
        reg_sent(&c.tick(1000))
    };
    // next + chunk/2 = 104.
    assert!(run(102, 10_000), "no reservation below the threshold");
    assert!(!run(103, 10_000), "reserved at the threshold");
    assert!(!run(110, 10_000), "reserved with chunk*2 headroom");
    // now + l * 2 / 3 = 1666.
    assert!(run(10_000, 1666), "no reservation near the lease end");
    assert!(!run(10_000, 1667), "reserved before the lease window");
    assert!(!run(10_000, 7000), "reserved too early in the lease");
}

/// `next_epoch` refuses a non-ascending range map and a group id past the last group.
#[test]
fn ranges_must_ascend_and_name_existing_groups() {
    let mut s = base(2);
    s.groups[1].home = 0; // colocated, so only the ascending check can refuse it
    assert!(s.next_epoch(&Admin::Ranges(vec![(0, 0), (0, 1)])).is_err());
    let ng = s.groups.len() as u32;
    assert!(s.next_epoch(&Admin::Ranges(vec![(0, 0), (5, ng)])).is_err());
}

#[test]
fn apart_uses_each_components_lowest_group_in_group_order() {
    let mut s = base(6);
    for (i, gr) in (0..).zip(&mut s.groups) {
        gr.home = 0;
        gr.members = vec![1, 2, 10 + i];
    }
    // 2 -> 4 -> 0, 1 <-> 3, and 5 stays put. Group 0 only appears in the new map.
    s.topo[0].ranges = vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)];
    let next = vec![(0, 3), (1, 4), (2, 1), (3, 0), (4, 5)];
    assert_eq!(
        s.apart(&next),
        [(2, vec![12], vec![10]), (3, vec![13], vec![11]), (4, vec![14], vec![10])]
    );
}

/// Seed 600: `Ranges` giving group 0's ranges to two groups with
/// different members. Colocating one replica at a time (as `tick` does) converges; bug
/// 132 (each loser follows each of its gainers) moves group 0 back and forth forever.
#[test]
fn apart_one_to_many_converges() {
    for b in [0, 132] {
        crate::repl::BUG.set(b);
        let steps = apart_one_to_many_steps();
        crate::repl::BUG.set(0);
        assert_eq!(steps, (b == 0).then_some(4), "bug {b}");
    }
}

fn apart_one_to_many_steps() -> Option<usize> {
    let mut s = base(3);
    s.topo[0].ranges = vec![(0, 0)];
    (s.groups[0].members, s.groups[1].members) = (vec![1, 2, 3], vec![1, 4, 5]);
    s.groups[2].members = vec![1, 6, 7];
    let v = vec![(0, 0), (1 << 62, 1), (2 << 62, 2)];
    for i in 0..20 {
        let Some((o, x, y)) = s.apart(&v).into_iter().next() else {
            return Some(i);
        };
        let ms = &mut s.groups[o as usize].members;
        *ms.iter_mut().find(|m| **m == x[0]).unwrap() = y[0];
    }
    None
}

#[test]
fn takeover_drops_address_from_previous_tenure() {
    let mut s = base(1);
    s.nodes.get_mut(&1).unwrap().addr = "new:7000".into();
    let mut c = primary(s, 0);
    c.handle(0, 1, Msg::Admin(Admin::Add(1, "old:7000".into()), 0));
    c.on = false;
    c.adopt(5, c.state.clone().unwrap());
    c.v.lim = 10_000;
    assert_eq!(step(&mut c, 20).nodes[&1].addr, "new:7000");
}

/// `Add` inserts a new node (with its address), or sets a listed node's address.
#[test]
fn admin_add_inserts_or_readdresses() {
    let mut c = primary(base(1), 0);
    c.handle(0, 1, Msg::Admin(Admin::Add(1, "127.0.0.1:7000".into()), 0));
    let s = step(&mut c, 10);
    assert_eq!(s.nodes[&1].addr, "127.0.0.1:7000");
    c.handle(0, 1, Msg::Admin(Admin::Add(4, "127.0.0.1:7001".into()), 0));
    let s = step(&mut c, 20);
    assert_eq!(s.nodes[&4].addr, "127.0.0.1:7001");
    // A removed node restarted elsewhere: it moves (to learn it was removed), stays dead.
    c.handle(0, 1, Msg::Admin(Admin::Remove(2), 0));
    step(&mut c, 30);
    c.handle(0, 2, Msg::Admin(Admin::Add(2, "127.0.0.1:7002".into()), 0));
    let s = step(&mut c, 40);
    assert_eq!(s.nodes[&2].addr, "127.0.0.1:7002");
    assert!(s.nodes[&2].dead);
}
