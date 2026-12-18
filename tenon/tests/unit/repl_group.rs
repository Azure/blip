use super::*;
use crate::repl::{BUG, Rng};

impl<M: Machine> Group<M> {
    pub fn next_want(&self) -> Option<u64> {
        self.lead.as_ref().and_then(|l| l.next).map(|x| x.1)
    }
}

struct M;
impl Machine for M {
    type Op = u32;
    type Reply = ();
    fn eval(&self, _: &u32, _: u64) -> (Option<Vec<u8>>, ()) {
        (None, ())
    }
    fn apply(&mut self, _: u64, _: &[u8]) {}
    fn reset(&mut self) {}
}

fn leader() -> Group<M> {
    lead(M)
}

#[test]
fn idle_leader_retires_reads_without_quorum() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    let bal = g.lead.as_ref().unwrap().bal;
    g.handle(0, 1, Msg::Accepted { bal, len: 0, applied: 0, w: false, gc: 0 });
    let pong = |acts: Vec<Act<()>>| {
        acts.into_iter()
            .find_map(|a| match a {
                Action::Send { to: 1, msg: Msg::Ping { id, .. } } => {
                    Some(Msg::Pong { bal, id, w: false })
                }
                _ => None,
            })
            .unwrap()
    };
    let replies = |acts: Vec<Act<()>>| {
        acts.into_iter().filter_map(|a| match a {
            Action::Done { result: Out::ReadReady { ids, ok }, .. } => Some((ids, ok)),
            _ => None,
        })
    };
    let old = pong(g.read(0, 1));
    let end = READ_ROUND_TIMEOUT;
    for i in 1..end / PERIOD {
        assert!(replies(g.tick(i * PERIOD)).next().is_none());
    }
    assert!(replies(g.read(end - 1, 2)).next().is_none());
    assert_eq!(replies(g.tick(end)).collect::<Vec<_>>(), [(vec![1, 2], false)]);
    let fresh = pong(g.read(end, 3));
    assert!(replies(g.handle(end, 1, old)).next().is_none());
    assert_eq!(replies(g.handle(end, 1, fresh)).collect::<Vec<_>>(), [(vec![3], true)]);
}

#[test]
fn maintenance_idle_replica_must_answer_after_restart() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    let bal = g.lead.as_ref().unwrap().bal;
    for m in 1..=2 {
        g.handle(0, m, Msg::Accepted { bal, len: 0, applied: 0, w: false, gc: 0 });
    }
    assert!(g.recovered(0));
    let probe = |g: &mut Group<M>, now| {
        g.reachable(now);
        let id = g.tick(now).into_iter().find_map(|a| match a {
            Action::Send { to: 2, msg: Msg::Ping { id, .. } } => Some(id),
            _ => None,
        });
        let pong = Msg::Pong { bal, id: id.unwrap(), w: false };
        g.handle(now, 1, pong.clone());
        pong
    };
    let first = probe(&mut g, 0);
    g.handle(0, 2, first);
    assert!(g.reachable(0));
    let old = probe(&mut g, RTO);
    let current = probe(&mut g, 3 * RTO);
    assert!(g.recovered(3 * RTO), "idle applied indices still match");
    g.handle(3 * RTO, 2, old);
    assert!(!g.reachable(3 * RTO), "delayed pong");
    g.handle(3 * RTO, 2, current);
    assert!(g.reachable(3 * RTO));
}

#[test]
fn maintenance_allows_180ms_replica_rtt() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    let pong = |g: &Group<M>| {
        let l = g.lead.as_ref().unwrap();
        Msg::Pong { bal: l.bal, id: l.probes[0].0, w: false }
    };
    assert!(!g.reachable(0));
    let first = pong(&g);
    assert!(!g.reachable(RTO));
    let second = pong(&g);
    let rtt = 18 * PERIOD;
    g.handle(rtt, 1, second.clone());
    for m in 1..=2 {
        g.handle(rtt, m, first.clone());
    }
    assert!(g.reachable(rtt));
    assert!(!g.reachable(2 * RTO + 1), "contact dates from send, not arrival");
    g.handle(RTO + rtt, 2, second);
    assert!(g.reachable(RTO + rtt), "late first reply regressed member 1");
}

#[test]
fn maintenance_expires_a_lagging_follower_above_log_start() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    let l = g.lead.as_mut().unwrap();
    l.commit = 10;
    l.applied = [(0, 10), (1, 10), (2, 9)].into();
    assert!(!g.behind(), "all have the log start");
    assert!(!g.recovered(0));
    g.lead.as_mut().unwrap().applied.insert(2, 10);
    assert!(g.recovered(1));
    g.lead.as_mut().unwrap().commit = 11;
    assert!(g.recovered(2), "allow in-flight writes");
    assert!(!g.recovered(3 + 2 * RTO));
}

#[test]
fn maintenance_expires_a_stalled_commit_but_not_an_idle_group() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    let l = g.lead.as_mut().unwrap();
    l.acks = [(0, 0), (1, 0), (2, 0)].into();
    l.applied = l.acks.clone();
    l.confirmed = true;
    for i in 1..=40 {
        g.tick(i * PERIOD);
        assert!(g.recovered(i * PERIOD));
    }
    let now = 40 * PERIOD;
    let Some(SeqReq::Next { bal, req, .. }) = seq(g.submit(now, 1, 1)) else { panic!() };
    g.on_grant(now, bal, req, 1, 1, 1);
    // Heartbeats continue, but neither follower returns a durable vote.
    for i in 1..=250 {
        let t = now + i * PERIOD;
        assert_eq!(g.established_at(), Some(bal));
        assert!(!g.behind());
        assert_eq!(g.recovered(t), t <= now + 2 * RTO);
        g.tick(t);
    }
}

#[test]
fn maintenance_pause_does_not_revive_a_stalled_commit() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    let l = g.lead.as_mut().unwrap();
    l.acks = [(0, 0), (1, 0), (2, 0)].into();
    l.applied = l.acks.clone();
    l.confirmed = true;
    let Some(SeqReq::Next { bal, req, .. }) = seq(g.submit(0, 1, 1)) else { panic!() };
    g.on_grant(0, bal, req, 1, 1, 1);
    g.tick(PERIOD);
    // Host heartbeats precede ticks. A pause buys time to process queued
    // votes before abandoning leadership, but no vote has actually arrived.
    let now = STUCK + PERIOD;
    assert!(!g.recovered(now));
    g.tick(now);
    assert_eq!(g.established_at(), Some(bal));
    assert!(!g.behind());
    assert!(!g.recovered(now + PERIOD));
}

#[test]
fn maintenance_under_continuous_writes_measures_one_replication_delay() {
    let mut g = leader();
    g.members = vec![0, 1, 2];
    // One new commit per heartbeat, all durably applied within 200 ms.
    for i in 1..=120usize {
        let l = g.lead.as_mut().unwrap();
        l.commit = i;
        l.applied = [(0, i), (1, i), (2, i.saturating_sub(20))].into();
        assert_eq!(g.recovered(i as u64 * PERIOD), i > 20, "heartbeat {i}");
    }
    // A real stall must still expire, even as the other two keep advancing.
    let l = g.lead.as_mut().unwrap();
    l.commit = 140;
    l.applied.extend([(0, 140), (1, 140)]);
    assert!(!g.recovered(140 * PERIOD));
    g.lead.as_mut().unwrap().applied.insert(2, 140);
    assert!(g.recovered(141 * PERIOD));
}

fn lead<X: Machine>(m: X) -> Group<X> {
    let mut g = Group::new(0, vec![0], Acceptor::default(), m, 0);
    let mut epoch = None;
    for a in g.on_config(0, 0, 1) {
        if let Action::Done { result: Out::Seq(r @ SeqReq::Epoch { .. }), .. } = a {
            epoch = Some(r);
        }
    }
    let Some(SeqReq::Epoch { bal, req }) = epoch else {
        panic!("no Epoch");
    };
    g.on_epoch(0, bal, req, 1);
    assert!(g.is_leader());
    g
}

fn seq(acts: Vec<Act<()>>) -> Option<SeqReq> {
    (acts.into_iter()).find_map(|a| match a {
        Action::Done { result: Out::Seq(r), .. } => Some(r),
        _ => None,
    })
}

#[test]
fn drain_retires_in_flight_grant_and_resumes_if_move_canceled() {
    let mut g = leader();
    let Some(SeqReq::Next { bal, req, .. }) = seq(g.submit(0, 1, 1)) else { panic!() };
    assert!(g.drain(bal));
    let Some(SeqReq::Next { req: fresh, .. }) = seq(g.tick(PERIOD)) else { panic!() };
    assert_ne!(req, fresh);
    g.on_grant(PERIOD, bal, req, 1, 1, 1);
    assert_eq!(g.next_want(), Some(1));
    g.on_grant(PERIOD, bal, fresh, 1, 2, 1);
    assert!(!g.drain(bal));
    g.synced = 1;
    let replies = g.on_synced(PERIOD);
    assert!(
        replies.iter().any(|a| matches!(a, Action::Done { id: 1, result: Out::Reply(Ok(())) }))
    );
    assert!(g.drain(bal));
}

/// On reassignment only the write still waiting for a grant can be retried.
#[test]
fn reassigned_write_replies() {
    let mut g = leader();
    let mut replies = vec![];
    for id in 1..=3 {
        let Some(SeqReq::Next { bal, req, .. }) = seq(g.submit(0, id, 1)) else {
            panic!("no Next");
        };
        if id < 3 {
            replies.extend(g.on_grant(0, bal, req, 1, id, 1));
        }
        if id == 1 {
            g.synced = 1;
            replies.extend(g.on_synced(0));
        }
    }
    replies.extend(g.on_config(1, 1, 2));
    let mut got = vec![];
    for a in replies {
        if let Action::Done { id, result: Out::Reply(r) } = a {
            got.push((id, r));
        }
    }
    assert_eq!(got, [(1, Ok(())), (2, Err(Error::Unknown)), (3, Err(Error::NotLeader))]);
}

/// The release-boundary helper widens only the live `(ballot, request)`, and a grant of the
/// widened prefix is accepted; an over-sized grant is still rejected.
#[test]
fn cover_queued_widens_only_the_live_next() {
    let mut g = leader();
    let Some(SeqReq::Next { bal, req, n: 1 }) = seq(g.submit(0, 1, 1)) else {
        panic!("no Next");
    };
    assert_eq!(g.cover_queued(bal, req), None, "nothing queued after Next");
    assert_eq!(g.next_want(), Some(1));
    assert_eq!(seq(g.submit(0, 2, 2)), None, "second op widened early");
    assert_eq!(g.cover_queued(bal + 1, req), None, "stale ballot");
    assert_eq!(g.cover_queued(bal, req + 1), None, "stale request");
    assert_eq!(g.cover_queued(bal, req), Some(2));
    assert_eq!(g.next_want(), Some(2));
    let acts = g.on_grant(0, bal, req, 1, 10, 3);
    assert!(g.acc.log.is_empty(), "grant larger than the queue accepted");
    let Some(SeqReq::Next { bal, req, n: 2 }) = seq(acts) else {
        panic!("no Next after the rejected grant")
    };
    assert_eq!(g.next_want(), Some(2));
    g.on_grant(0, bal, req, 1, 10, 2);
    assert_eq!(g.acc.log.len(), 2);
    assert_eq!(g.next_want(), None);
}

/// Op `w` takes `w` revisions; its data is larger than a test MAX_MSG.
struct Wide;
impl Machine for Wide {
    type Op = u64;
    type Reply = ();
    fn width(&self, w: &u64) -> u64 {
        *w
    }
    fn eval(&self, _: &u64, _: u64) -> (Option<Vec<u8>>, ()) {
        (Some(vec![7; MAX_MSG]), ())
    }
    fn apply(&mut self, _: u64, _: &[u8]) {}
    fn reset(&mut self) {}
}

/// Next asks for the revisions of the queued ops; a grant takes whole ops, an entry then
/// an empty slot per further revision, and leaves the revisions no op fits empty (the op
/// waits for the next grant).
#[test]
fn grant_takes_whole_ops_and_fills_the_rest() {
    let mut g = lead(Wide);
    let Some(SeqReq::Next { bal, req, n: 3 }) = seq(g.submit(0, 1, 3)) else {
        panic!("no Next");
    };
    g.submit(0, 2, 1);
    assert_eq!(g.cover_queued(bal, req), Some(4));
    let acts = g.on_grant(0, bal, req, 1, 10, 5);
    assert!(g.acc.log.is_empty(), "grant past the queued revisions accepted");
    let Some(SeqReq::Next { bal, req, n: 4 }) = seq(acts) else {
        panic!("no retry Next");
    };
    // Clamped below the first op's width: two empty slots, and a new Next for 4.
    let Some(SeqReq::Next { bal, req, n: 4 }) = seq(g.on_grant(0, bal, req, 1, 10, 2)) else {
        panic!("no Next after a partial grant");
    };
    g.on_grant(0, bal, req, 1, 20, 4);
    let slots = |g: &Group<Wide>| {
        let l = &g.lead.as_ref().unwrap().log;
        l.v.iter().map(|e| (e.rev, e.data.is_some())).collect::<Vec<_>>()
    };
    let want = [10, 11, 20, 21, 22, 23].map(|r| (r, r == 20 || r == 23));
    assert_eq!(slots(&g), want);
    assert_eq!(g.next_want(), None);
    assert_eq!(g.lead.as_ref().unwrap().last_rev, 23);
    for (synced, want) in [(2, vec![]), (5, vec![1]), (6, vec![2])] {
        g.synced = synced;
        let replies = g.on_synced(0).into_iter().filter_map(|a| match a {
            Action::Done { id, result: Out::Reply(Ok(())) } => Some(id),
            _ => None,
        });
        assert_eq!(replies.collect::<Vec<_>>(), want);
    }
}

/// An Accept never ends between an entry and the empty slots of its further revisions,
/// whatever MAX_MSG (or a probe's one entry) allows.
#[test]
fn chunks_keep_spans_whole() {
    let e = |rev, d: bool| Entry { rev, data: d.then(|| Bytes::from(vec![7; MAX_MSG])) };
    let log = Log {
        gc: 0,
        rev: 0,
        v: [e(5, true), e(6, false), e(7, false), e(8, true), e(9, false)].into(),
    };
    assert_eq!(chunk(&log, 0, 0), 3);
    assert_eq!(chunk(&log, 3, 0), 5);
    assert_eq!(span(&log, 0, 1), 3);
    // Empty slots alone are not a span: a failed op's slot stays apart.
    assert_eq!(span(&log, 1, 2), 2);
    assert_eq!(chunk(&log, 1, 0), 3);
}

/// sr6 (BUG=129): a machine replaced while leading (snapshot install) re-applies the
/// leader's evaluated, uncommitted entries; else the next eval reads stale state.
#[test]
fn new_machine_reapplies_leader_suffix() {
    use std::{cell::RefCell, rc::Rc};
    struct R(Rc<RefCell<Vec<u64>>>);
    impl Machine for R {
        type Op = u32;
        type Reply = ();
        fn eval(&self, _: &u32, _: u64) -> (Option<Vec<u8>>, ()) {
            (Some(vec![1]), ())
        }
        fn apply(&mut self, rev: u64, _: &[u8]) {
            self.0.borrow_mut().push(rev);
        }
        fn reset(&mut self) {}
    }
    let mut g = Group::new(0, vec![0], Acceptor::default(), R(Default::default()), 0);
    let epoch = |acts: Vec<Act<()>>| {
        acts.into_iter().find_map(|a| match a {
            Action::Done { result: Out::Seq(r), .. } => Some(r),
            _ => None,
        })
    };
    let Some(SeqReq::Epoch { bal, req }) = epoch(g.on_config(0, 0, 1)) else {
        panic!("no Epoch");
    };
    g.on_epoch(0, bal, req, 1);
    let Some(SeqReq::Next { bal, req, n }) = epoch(g.submit(0, 1, 7)) else {
        panic!("no Next");
    };
    g.on_grant(0, bal, req, 1, 5, n);
    assert_eq!(g.emitted(), 0, "rev 5 is evaluated, not committed");
    let fresh = Rc::new(RefCell::new(vec![]));
    for (b, want) in [(129, vec![]), (0, vec![5])] {
        BUG.set(b);
        fresh.borrow_mut().clear();
        g.set_machine(R(fresh.clone()));
        assert_eq!(*fresh.borrow(), want, "BUG={b}");
    }
    BUG.set(0);
}

/// A new leader's own acceptor may hold another ballot's entries past its commit until it
/// accepts at the leader's ballot: the host, watches and wm read it only up to `held`
/// (`bug(78)`: up to `emitted`).
/// Seed 883: an acceptor whose lbal is older than the Ping's ballot (it answered a gap
/// Accept with its commit, which the leader counts as established) does not pong: the
/// watermark round needs pongers that a later Phase 1 sees at lbal >= bal.
#[test]
fn no_pong_before_accepting_ballot() {
    for b in [0, 97] {
        BUG.with(|x| x.set(b));
        let e = |rev| Entry { rev, data: None };
        let mut acc = Acceptor::default();
        acc.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![e(5), e(6), e(31)] });
        acc.apply(&Persist::Commit(2));
        let mut g = Group::new(1, vec![0, 1, 2], acc, M, 0);
        let gap = Msg::Accept { bal: 3, from: 7, ents: vec![e(78)], commit: 7, gc: 0 };
        g.handle(0, 0, gap);
        let acts = g.handle(0, 0, Msg::Ping { bal: 3, id: 1 });
        BUG.with(|x| x.set(0));
        let pong = acts.iter().any(|a| matches!(a, Action::Send { msg: Msg::Pong { .. }, .. }));
        assert_eq!(pong, b == 97, "bug {b}");
    }
}

/// Mutant 96 (watch-dst seed 1545): a position-installed log (gc > 0, rev 0) answers a
/// watch from just below its first kept entry.
#[test]
fn since_keeps_position_installed_log() {
    for b in [0, 96] {
        let e = |rev| Entry { rev, data: None };
        let mut acc = Acceptor::default();
        acc.apply(&Persist::Install(5, 0));
        acc.apply(&Persist::Accept { bal: 1, from: 5, ents: vec![e(10), e(11)] });
        acc.apply(&Persist::Commit(7));
        let g = Group::new(1, vec![0, 1, 2], acc, M, 7);
        BUG.with(|x| x.set(b));
        let r = g.since(9);
        BUG.with(|x| x.set(0));
        assert_eq!(r.is_some(), b == 0, "bug {b}");
    }
}

/// Mutant 118 (watch_dst seed 5646): every Promise chunk, duplicate or overlapping, pulled
/// with a Prepare that is answered with WINDOW chunks: the Phase 1 traffic grew
/// exponentially (millions of frames at one instant). Only an extending chunk pulls.
#[test]
fn duplicate_promise_chunk_does_not_pull() {
    for b in [0, 118] {
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
        g.on_config(0, 0, 3);
        let p = Msg::Promise {
            bal: 3,
            lbal: 2,
            from: 0,
            log: vec![Entry { rev: 7, data: None }],
            commit: 0,
            w: false,
            len: 3,
            cut: false,
        };
        let prepares = |acts: Vec<Act<()>>| {
            let is = |a: &Act<()>| matches!(a, Action::Send { msg: Msg::Prepare { .. }, .. });
            acts.iter().filter(|a| is(a)).count()
        };
        BUG.with(|x| x.set(b));
        let first = prepares(g.handle(0, 1, p.clone()));
        let dup = prepares(g.handle(0, 1, p));
        BUG.with(|x| x.set(0));
        assert_eq!((first, dup), (1, (b == 118) as usize), "bug {b}");
    }
}

/// A pull draws WINDOW chunks: only the last of them pulls on, not each one.
#[test]
fn pull_per_window_not_per_chunk() {
    let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
    g.on_config(0, 0, 3);
    let pulls = (0..=2 * WINDOW).map(|k| {
        let p = Msg::Promise {
            bal: 3,
            lbal: 2,
            from: k,
            log: vec![Entry { rev: 7, data: None }],
            commit: 0,
            w: false,
            len: 100,
            cut: false,
        };
        let acts = g.handle(0, 1, p);
        acts.iter().any(|a| matches!(a, Action::Send { msg: Msg::Prepare { .. }, .. }))
    });
    let at: Vec<usize> = pulls.enumerate().filter(|p| p.1).map(|p| p.0).collect();
    assert_eq!(at, [0, WINDOW, 2 * WINDOW]);
}

/// s74140 (bug 133): a promise cut above our commit (the promiser's log GC passed it) does
/// not make a fresh Phase 1 leader ask for a snapshot when another promiser holds the slots:
/// that promiser was tombstoned (serves no snapshot), and the leader, reported lost while
/// waiting for one, ping-ponged with another member forever.
#[test]
fn cut_promise_waits_for_other_promisers() {
    let e = |rev| Entry { rev, data: None };
    let promise = |from, log: Vec<Entry>, cut| Msg::Promise {
        bal: 3,
        lbal: 2,
        from,
        log,
        commit: 4,
        w: false,
        len: 4,
        cut,
    };
    for b in [0, 133] {
        BUG.with(|x| x.set(b));
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
        g.on_config(0, 0, 3);
        let mut acts = g.handle(0, 1, promise(2, vec![e(7), e(8)], true));
        acts.extend(g.handle(0, 2, promise(0, vec![e(5), e(6), e(7), e(8)], false)));
        BUG.with(|x| x.set(0));
        let snap = (acts.iter()).any(|a| matches!(a, Action::Done { result: Out::Snap(_), .. }));
        let l = g.lead.as_ref().unwrap();
        assert_eq!((snap, l.st), (b == 133, St::Reg), "bug {b}");
        assert_eq!(l.log.v.iter().map(|e| e.rev).collect::<Vec<_>>(), [5, 6, 7, 8]);
    }
}

/// `since` computes `from + 1` unchecked: a Sub frame from u64::MAX panics in debug
/// builds (release wraps to 0, which is harmless). Fix: `from.saturating_add(1)`.
#[test]
fn since_max_from_no_overflow() {
    let mut acc = Acceptor::default();
    let ents = vec![Entry { rev: 5, data: None }];
    acc.apply(&Persist::Accept { bal: 1, from: 0, ents });
    let g = Group::new(0, vec![0, 1, 2], acc, M, 0);
    assert_eq!(g.since(u64::MAX), Some(vec![]));
}

/// The leader adopts revisions 7 and 8 while its own acceptor still holds 5 and 6.
fn leader_with_stale_acceptor() -> Group<M> {
    let e = |rev| Entry { rev, data: None };
    let mut acc = Acceptor::default();
    acc.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![e(5), e(6)] });
    let mut g = Group::new(0, vec![0, 1, 2], acc, M, 0);
    g.on_config(0, 0, 3);
    let d = |rev| Entry { rev, data: Some(vec![1].into()) };
    let p = Msg::Promise {
        bal: 3,
        lbal: 2,
        from: 0,
        log: vec![d(7), d(8)],
        commit: 2,
        w: false,
        len: 2,
        cut: false,
    };
    g.handle(0, 1, p);
    g
}

/// After step-down the leader can no longer replay 7 and 8. Its empty restart batch
/// must tell `Src` to drop the watermark, or a watch from 6 will skip both revisions.
#[test]
fn since_covers_emitted_after_step_down() {
    for b in [0, 93] {
        let mut g = leader_with_stale_acceptor();
        let mut wm = 0;
        for a in g.on_epoch(0, 3, 1, 1) {
            if let Action::Done { result: Out::Committed { ents, wm: w, .. }, .. } = a {
                wm = wm.max(w).max(ents.last().map_or(0, |e| e.rev));
            }
        }
        assert_eq!(wm, 8, "core's Src.wm[g] after the leader's Committed");
        crate::repl::BUG.with(|x| x.set(b));
        let acts = g.handle(0, 2, Msg::Prepare { bal: 5, commit: 0 });
        crate::repl::BUG.with(|x| x.set(0));
        assert!(!g.is_leader());
        assert_eq!(g.since(6).unwrap(), vec![], "replay now lacks 7, 8");
        let want: &[(usize, usize)] = if b == 0 { &[(0, 0)] } else { &[] };
        assert_eq!(batches(acts), want, "the stream restarts at slot 0 (bug {b})");
    }
}

/// An idle member applied its log up to the
/// commit, but its applied rows are durable only at its next flush. It reports its durable
/// commit as applied (a restart re-applies its own log up to it), so a leader whose (or a
/// joiner's) log starts there need not hold a move. Never a commit not yet synced (mutant 113:
/// a crash would lose it, and D1 log GC could pass a slot only its log held). A waiting
/// member still holds the move.
#[test]
fn accepted_reports_durable_commit() {
    for b in [0, 113] {
        let e = |rev| Entry { rev, data: None };
        let mut acc = Acceptor::default();
        acc.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![e(5), e(6)] });
        let mut g = Group::new(1, vec![0, 1, 2], acc, M, 0);
        let accept = Msg::Accept { bal: 1, from: 2, ents: vec![], commit: 2, gc: 0 };
        let reported = |acts: Vec<Act<()>>| {
            acts.into_iter().find_map(|a| match a {
                Action::Send { msg: Msg::Accepted { applied, .. }, .. } => Some(applied),
                _ => None,
            })
        };
        crate::repl::BUG.with(|x| x.set(b));
        g.handle(0, 0, accept.clone());
        assert_eq!((g.acc.commit, g.emitted(), g.dcommit), (2, 2, 0));
        let unsynced = reported(g.handle(0, 0, accept.clone()));
        g.dcommit = 2; // the host synced; dapplied stays 0 until the next memtable flush
        let synced = reported(g.handle(0, 0, accept));
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(unsynced, Some(if b == 113 { 2 } else { 0 }), "bug {b}");
        assert_eq!(synced, Some(2), "bug {b}");
    }
    // Leader side: idle members at the log start are not behind; a waiting one is.
    let mut acc = Acceptor::default();
    acc.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![] });
    let mut g = Group::new(0, vec![0, 1, 2], acc, M, 0);
    g.on_config(0, 0, 3);
    g.on_epoch(0, 3, 1, 1);
    let l = g.lead.as_mut().unwrap();
    (l.st, l.max_gc) = (St::Lead, 9);
    l.applied = [(0, 9), (1, 9), (2, 9)].into();
    assert!(!g.behind());
    g.lead.as_mut().unwrap().wait.insert(1, 9);
    assert!(g.behind());
}

/// (LIVENESS during a move): a new leader knows no member's log start
/// (`max_gc` = 0) nor ack until their Accepteds arrive; with its own log start 0 it reports ready
/// at once, although member 2 (a joiner's snapshot) starts its log at 9 and member 1 applied
/// nothing: the tstuck 1590 shape in the window after every election. Mutant 112 fails it.
#[test]
fn behind_before_members_heard() {
    for b in [0, 112] {
        crate::repl::BUG.with(|x| x.set(b));
        let behind = behind_before_members_heard_at();
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(behind, b == 0, "bug {b}");
    }
}

fn behind_before_members_heard_at() -> bool {
    let e = |rev| Entry { rev, data: None };
    let mut acc = Acceptor::default();
    acc.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![e(5), e(6)] });
    let mut g = Group::new(0, vec![0, 1, 2], acc, M, 2);
    g.on_config(0, 0, 3);
    let p = Msg::Promise {
        bal: 3,
        lbal: 1,
        from: 0,
        log: vec![],
        commit: 0,
        w: false,
        len: 0,
        cut: false,
    };
    g.handle(0, 1, p);
    g.on_epoch(0, 3, 1, 1);
    assert!(g.is_leader());
    g.behind()
}

/// (LIVENESS during a move): a member's log may start above the leader's
/// (a joiner's snapshot, reported as `gc` in Accepted). Another member applied between the
/// leader's log start and that `gc` cannot accept from it and needs a snapshot, which RP-7
/// holds. Mutant 90 compares with the leader's own log start only and reports ready.
#[test]
fn behind_uses_member_log_start() {
    for b in [0, 90] {
        crate::repl::BUG.with(|x| x.set(b));
        let behind = behind_uses_member_log_start_at();
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(behind, b == 0, "bug {b}");
    }
}

fn behind_uses_member_log_start_at() -> bool {
    let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
    g.on_config(0, 0, 3);
    let l = g.lead.as_mut().unwrap();
    l.st = St::Lead;
    assert_eq!(l.log.gc, 0);
    l.applied.insert(0, 9);
    let ack = |applied, gc| Msg::Accepted { bal: 3, len: 0, applied, w: false, gc };
    // Member 2 (a joiner) starts its log at 9 (snapshot); member 1 applied only 3.
    g.handle(0, 2, ack(9, 9));
    g.handle(0, 1, ack(3, 0));
    g.behind()
}

/// A leader elected under a new config (members != prev) reports its
/// ballot as established only after a majority of members ack the log base and pong a
/// watermark round. Mutant 11 reports it as soon as it leads (the coordinator drops `prev`
/// too early). Acks may be gap replies of acceptors still at an older lbal (seed
/// 47677: a later Phase 1 without `prev` revives their suffix below a reported wm); mutant
/// 127 reports on acks alone.
#[test]
fn config_done_needs_member_acks() {
    for b in [0, 11, 127] {
        crate::repl::BUG.with(|x| x.set(b));
        let r = established_at_before_members_acked();
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(r, (b == 11, b != 0, true), "bug {b}");
    }
}

fn established_at_before_members_acked() -> (bool, bool, bool) {
    let e = |rev| Entry { rev, data: None };
    let mut g = Group::new(0, vec![0, 1, 2, 3, 4], Acceptor::default(), M, 0);
    g.prev = vec![0, 1, 2];
    g.on_config(0, 0, 3);
    for (id, from, lbal, log, len) in
        [(0, 0, 0, vec![], 0), (1, 0, 2, vec![e(7), e(8)], 2), (2, 0, 0, vec![], 0)]
    {
        let p = Msg::Promise { bal: 3, lbal, from, log, commit: 0, w: false, len, cut: false };
        g.handle(0, id, p);
    }
    g.on_epoch(0, 3, 1, 1);
    let before = g.established_at().is_some();
    let ack = Msg::Accepted { bal: 3, len: 2, applied: 2, w: false, gc: 0 };
    let mut ping = None;
    for m in [1, 2, 3] {
        for a in g.handle(0, m, ack.clone()) {
            if let Action::Send { msg: Msg::Ping { bal, id }, .. } = a {
                ping = Some((bal, id));
            }
        }
    }
    let acked = g.established_at().is_some();
    let (bal, id) = ping.unwrap();
    for m in [1, 2, 3] {
        g.handle(0, m, Msg::Pong { bal, id, w: false });
    }
    (before, acked, g.established_at().is_some())
}

/// Even after a watermark round on members 1 and 2, the restart batch must not
/// advertise revisions the local acceptor can't replay.
#[test]
fn step_down_restart_batch_wm_not_ahead() {
    for b in [0, 106] {
        let mut g = leader_with_stale_acceptor();
        g.on_epoch(0, 3, 1, 1);
        let ack = Msg::Accepted { bal: 3, len: 2, applied: 2, w: false, gc: 0 };
        let mut acts = g.handle(0, 1, ack.clone());
        acts.extend(g.handle(0, 2, ack));
        acts.extend(g.on_push(0, 1, 9)); // no tick: it would probe our own acceptor
        let id = acts
            .into_iter()
            .find_map(|a| match a {
                Action::Send { msg: Msg::Ping { id, .. }, .. } => Some(id),
                _ => None,
            })
            .expect("wm round started");
        for m in [1, 2] {
            g.handle(0, m, Msg::Pong { bal: 3, id, w: false });
        }
        assert_eq!(g.lead.as_ref().unwrap().reported, 9, "wm round done");
        assert_eq!(g.held(), 0, "own acceptor still at lbal 1");
        crate::repl::BUG.with(|x| x.set(b));
        let acts = g.handle(0, 2, Msg::Prepare { bal: 5, commit: 0 });
        assert!(!g.is_leader());
        let wms: Vec<u64> = (acts.into_iter())
            .filter_map(|a| match a {
                Action::Done { result: Out::Committed { wm, .. }, .. } => Some(wm),
                _ => None,
            })
            .collect();
        assert_eq!(g.since(6).unwrap(), vec![], "replay lacks 7, 8");
        crate::repl::BUG.with(|x| x.set(0));
        let ok = wms.iter().all(|&w| w < 7);
        assert_eq!(ok, b == 0, "bug {b}: restart batch claims wm {wms:?}");
    }
}

/// (from, len) of each `Committed` batch.
fn batches<R>(acts: Vec<Act<R>>) -> Vec<(usize, usize)> {
    let b = |a| match a {
        Action::Done { result: Out::Committed { from, ents, .. }, .. } => Some((from, ents.len())),
        _ => None,
    };
    acts.into_iter().filter_map(b).collect()
}

/// A watch replay must cover every revision emitted as `Committed`, even when the
/// leader's own acceptor lags behind.
#[test]
fn since_covers_emitted_committed() {
    let mut g = leader_with_stale_acceptor();
    let mut emitted = vec![];
    for a in g.on_epoch(0, 3, 1, 1) {
        if let Action::Done { result: Out::Committed { ents, .. }, .. } = a {
            emitted.extend(ents.iter().map(|e| e.rev));
        }
    }
    assert_eq!(emitted, [7, 8], "emitted to core (its wm of g reaches 8)");
    let replay = |g: &Group<M>| -> Vec<u64> { g.since(6).unwrap().iter().map(|e| e.rev).collect() };
    assert_eq!(replay(&g), [7, 8], "a Sub from rev 6 gets wm 8 but misses these");
    crate::repl::BUG.with(|x| x.set(86));
    let r86 = replay(&g);
    crate::repl::BUG.with(|x| x.set(0));
    assert_eq!(r86, [] as [u64; 0], "mutant 86 caught");
}

/// a member whose replica was reset (re-added, wiped) while the leader still
/// counts it at ack 6 of 8. The tick probe from the stale ack records an in-flight chunk end
/// (s.2 = 7); the member answers with its commit 0, and `len < old && s <= len` ignores that
/// report while s > len. Every RTO probes from 6 again: the member never catches up (flood2
/// item 4 only works when no probe from the stale ack is outstanding).
/// Fix: a report below the ack takes precedence over the in-flight suppression (drop `s <=
/// len` from that arm, or clear s.2 there).
#[test]
fn reset_member_behind_stale_ack_catches_up() {
    for b in [0, 107] {
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
        g.on_config(0, 0, 1);
        let log: Vec<Entry> = (1..=5).map(|rev| Entry { rev, data: None }).collect();
        let p =
            Msg::Promise { bal: 1, lbal: 0, from: 0, log, commit: 0, w: false, len: 5, cut: false };
        g.handle(0, 1, p);
        g.on_epoch(0, 1, 1, 1);
        assert!(g.is_leader());
        let ack = |len| Msg::Accepted { bal: 1, len, applied: 0, w: false, gc: 0 };
        for id in 0..3 {
            for a in g.submit(0, id, 0) {
                if let Action::Done { result: Out::Seq(SeqReq::Next { bal, req, n }), .. } = a {
                    g.on_grant(0, bal, req, 1, 10 + 10 * id, n);
                }
            }
        }
        assert_eq!(g.lead.as_ref().unwrap().log.len(), 8, "log past base 5");
        g.handle(0, 1, ack(8));
        g.handle(0, 2, ack(6)); // then n2's replica is reset
        let mut f = Group::new(2, vec![0, 1, 2], Acceptor::default(), M, 0);
        fn to<R>(acts: Vec<Act<R>>, n: NodeId) -> Vec<Msg> {
            (acts.into_iter())
                .filter_map(|a| match a {
                    Action::Send { to, msg } if to == n => Some(msg),
                    _ => None,
                })
                .collect()
        }
        crate::repl::BUG.with(|x| x.set(b));
        for now in (PERIOD..=40 * RTO).step_by(PERIOD as usize) {
            let mut q = to(g.tick(now), 2);
            while let Some(m) = q.pop() {
                for r in to(f.handle(now, 0, m), 0) {
                    q.extend(to(g.handle(now, 2, r), 2));
                }
            }
        }
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(f.acc.log.len() == 8, b == 0, "bug {b}: reset member caught up");
    }
}

/// Lose a catch-up probe while writes keep arriving faster than RTO. New suffixes
/// cannot fill the hole, so the leader must retry the missing prefix anyway.
#[test]
fn busy_leader_retries_lost_probe() {
    busy_leader_probes(false);
}

#[test]
fn grant_between_gap_and_tick_preserves_probe() {
    busy_leader_probes(true);
}

fn busy_leader_probes(gap_first: bool) {
    let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
    g.on_config(0, 0, 1);
    let p = Msg::Promise {
        bal: 1,
        lbal: 0,
        from: 0,
        log: vec![],
        commit: 0,
        w: false,
        len: 0,
        cut: false,
    };
    g.handle(0, 1, p);
    g.on_epoch(0, 1, 1, 1);
    let gap = Msg::Accepted { bal: 1, len: 0, applied: 0, w: false, gc: 0 };
    g.handle(0, 1, gap.clone());
    g.tick(PERIOD);
    let mut probes = 0;
    for now in (RTO..=3 * RTO).step_by(PERIOD as usize) {
        if gap_first && now > RTO {
            g.handle(now, 1, gap.clone());
        }
        for a in g.submit(now, now, 0) {
            if let Action::Done { result: Out::Seq(SeqReq::Next { bal, req, n }), .. } = a {
                g.on_grant(now, bal, req, 1, now, n);
            }
        }
        if !gap_first && now > RTO {
            g.handle(now, 1, gap.clone());
        }
        for a in g.tick(now) {
            if let Action::Send { to: 1, msg: Msg::Accept { from: 0, .. } } = a {
                probes += 1;
            }
        }
    }
    assert!(probes >= 2, "lost probe never retried: {probes}");
}

/// Reorder, overlap and duplicate a leader's chunks, restarting from the persisted deltas.
/// The follower can only extend a contiguous prefix, and must never rewrite it in this ballot.
#[test]
fn follower_persists_only_new_entries() {
    let log: Vec<_> = (1..=64).map(|rev| Entry { rev, data: None }).collect();
    let restart = |acc| Group::new(1, vec![0, 1, 2], acc, M, 0);
    for seed in crate::sim::seeds(8) {
        let mut rng = Rng(seed);
        let mut disk = Acceptor::default();
        let mut g = restart(disk.clone());
        let mut len = 0;
        let fixed = [0..2, 0..3, 1..3, 1..4];
        for step in 0..100 {
            let range = fixed.get(step).cloned().unwrap_or_else(|| {
                let from = rng.below(64) as usize;
                from..(from + 1 + rng.below(12) as usize).min(log.len())
            });
            let (from, end) = (range.start, range.end);
            let ents = log[range].to_vec();
            let acts =
                g.handle(step as u64, 0, Msg::Accept { bal: 1, from, ents, commit: 0, gc: 0 });
            let old = len;
            if from <= len {
                len = len.max(end);
            }
            let mut ack = None;
            for a in acts {
                match a {
                    Action::Persist(p) => {
                        assert!(old < len && disk.log.len() == old, "seed {seed} step {step}");
                        assert_eq!(
                            p,
                            Persist::Accept { bal: 1, from: old, ents: log[old..len].to_vec() }
                        );
                        disk.apply(&p);
                    }
                    Action::Send { to: 0, msg: Msg::Accepted { len, .. } } => ack = Some(len),
                    _ => {}
                }
            }
            assert_eq!(ack, Some(len), "seed {seed} step {step}");
            assert_eq!(disk.log.v, &log[..len], "seed {seed} step {step}");
            assert_eq!(g.acc, disk);
            if rng.chance(200) {
                g = restart(disk.clone());
            }
        }
    }
}

#[test]
fn short_best_promise_keeps_quorum_until_adoption() {
    let e = |rev| Entry { rev, data: Some(Bytes::from_static(b"x")) };
    let mut acc = Acceptor::default();
    acc.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![e(1), e(2), e(3)] });
    acc.apply(&Persist::Commit(3));
    acc.apply(&Persist::Gc(1));
    let mut g = Group::new(0, vec![0, 1, 2], acc, M, 3);
    g.void = (3, 5);
    g.on_config(0, 0, 4);
    let promise = |lbal, from, log, len, commit| Msg::Promise {
        bal: 4,
        lbal,
        from,
        log,
        commit,
        w: false,
        len,
        cut: false,
    };
    // A higher ballot with a forged short log cannot cover our commit.
    assert_eq!(seq(g.handle(0, 1, promise(2, 2, vec![], 2, 2))), None);
    assert_eq!(g.lead.as_ref().unwrap().promises.len(), 2);
    assert_eq!(seq(g.handle(0, 2, promise(3, 3, vec![e(4)], 5, 4))), None);
    let acts = g.handle(0, 2, promise(3, 4, vec![e(5)], 5, 4));
    assert!(matches!(seq(acts), Some(SeqReq::Epoch { .. })));
    let l = g.lead.unwrap();
    assert!(l.promises.is_empty());
    assert_eq!((l.log.gc, l.log.rev, l.commit), (1, 1, 4));
    assert_eq!(l.log.v, [e(2), e(3), e(4), Entry { rev: 5, data: None }]);
}

/// Promise chunks are refused if they carry a rev-0 entry or extend past the promiser's
/// reported length; a chunk of a different (lbal, len) does not extend the old promise.
#[test]
fn malformed_promise_is_ignored() {
    let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
    g.on_config(0, 0, 3);
    let e = |rev| Entry { rev, data: None };
    let p = |lbal, log: Vec<Entry>, len| Msg::Promise {
        bal: 3,
        lbal,
        from: 0,
        log,
        commit: 0,
        w: false,
        len,
        cut: false,
    };
    // Past the reported length.
    g.handle(0, 1, p(2, vec![e(7)], 0));
    assert!(!g.lead.as_ref().unwrap().promises.contains_key(&1));
    // A rev-0 entry (not overlong): only the rev check refuses it.
    g.handle(0, 1, p(2, vec![e(0)], 1));
    assert!(!g.lead.as_ref().unwrap().promises.contains_key(&1));
    // A valid chunk is kept, and a different (lbal, len) does not extend it.
    g.handle(0, 1, p(2, vec![e(7)], 3));
    g.handle(0, 1, p(3, vec![e(8)], 4));
    let pr = &g.lead.as_ref().unwrap().promises[&1];
    assert_eq!((pr.0, pr.1, pr.2.len()), (3, 0, 1), "replaced, not extended");
}

struct D;
impl Machine for D {
    type Op = u32;
    type Reply = ();
    fn eval(&self, op: &u32, _: u64) -> (Option<Vec<u8>>, ()) {
        (Some(op.to_le_bytes().to_vec()), ())
    }
    fn apply(&mut self, _: u64, _: &[u8]) {}
    fn reset(&mut self) {}
}

/// Three replicas, instant sync; `snap`: waiting for a snapshot, which never arrives (the
/// host's applied index stays frozen); a Next is granted at once.
struct Net {
    gs: Vec<Group<D>>,
    applied: [usize; 3],
    snap: [bool; 3],
    acked: Vec<u64>,
    live: Vec<NodeId>,
    now: u64,
    /// Drop commit indices sent to this replica (lost Commits).
    nocommit: Option<usize>,
}

impl Net {
    fn new(live: Vec<NodeId>, max_lag: Option<usize>) -> Self {
        let gs = (0..3)
            .map(|i| {
                let mut g = Group::new(i, vec![0, 1, 2], Acceptor::default(), D, 0);
                g.max_lag = max_lag;
                g
            })
            .collect();
        Self { gs, applied: [0; 3], snap: [false; 3], acked: vec![], live, now: 0, nocommit: None }
    }

    fn elect_zero(&mut self, bal: u64) {
        self.run(0, |g, t| g.on_config(t, 0, bal));
        self.run(0, |g, t| g.on_epoch(t, bal, 1, bal));
    }

    fn run(&mut self, i: usize, f: impl FnOnce(&mut Group<D>, u64) -> Vec<Act<()>>) {
        let mut q = VecDeque::new();
        let mut todo = vec![(i, f(&mut self.gs[i], self.now))];
        loop {
            while let Some((i, acts)) = todo.pop() {
                for a in acts {
                    match a {
                        Action::Send { to, msg } => q.push_back((i, to as usize, msg)),
                        Action::Done { result: Out::Snap(_), .. } => self.snap[i] = true,
                        Action::Done { result: Out::Reply(Ok(())), id } => self.acked.push(id),
                        Action::Done { result: Out::Seq(SeqReq::Next { bal, req, n }), .. } => {
                            let rev = 10 * req + bal;
                            let acts = self.gs[i].on_grant(self.now, bal, req, 1, rev, n);
                            todo.push((i, acts));
                        }
                        _ => {}
                    }
                }
                let g = &mut self.gs[i];
                if !self.snap[i] {
                    self.applied[i] = g.emitted();
                }
                g.pin = if self.snap[i] { self.applied[i] } else { usize::MAX };
                (g.synced, g.dcommit, g.dapplied) =
                    (g.acc.log.len(), g.acc.commit, self.applied[i]);
                let acts = g.on_synced(self.now);
                if !acts.is_empty() {
                    todo.push((i, acts));
                }
            }
            let Some((from, to, mut m)) = q.pop_front() else {
                break;
            };
            if self.nocommit == Some(to) {
                match &mut m {
                    Msg::Commit { .. } => continue,
                    Msg::Accept { commit, .. } => *commit = 0,
                    _ => {}
                }
            }
            // Frame limit (net::MAX_FRAME, scaled to the test MAX_MSG): larger messages are lost.
            let fits = crate::repl::encode(&m).len() <= 4 * MAX_MSG;
            if fits && self.live.contains(&(to as NodeId)) && self.live.contains(&(from as NodeId))
            {
                todo.push((to, self.gs[to].handle(self.now, from as NodeId, m)));
            }
        }
    }

    fn ticks(&mut self, live: &[NodeId]) {
        self.live = live.to_vec();
        for _ in 0..4 {
            self.now += RTO;
            for &i in live {
                self.run(i as usize, |g, n| g.tick(n));
            }
        }
    }
}

fn waiting_replica() -> Net {
    let mut n = Net::new(vec![0, 1, 2], Some(0));
    n.elect_zero(1);
    assert!(n.gs[0].is_leader());
    // Slot 0 commits with n1 (n2 partitioned); n0 GCs to 1.
    n.live = vec![0, 1];
    n.run(0, |g, t| g.submit(t, 1, 1));
    n.ticks(&[0, 1]);
    assert_eq!(n.acked, [1]);
    assert_eq!(n.gs[0].lead.as_ref().unwrap().log.gc, 1);
    // n2 heals, takes the position (waits); slot 1 is proposed while n1 is partitioned.
    n.ticks(&[0, 2]);
    assert!(n.snap[2]);
    n.run(0, |g, t| g.submit(t, 2, 2));
    n.ticks(&[0, 2]);
    n
}

/// Slot 1 needs n1's ack: counting n2 while it waits for a snapshot can lose the
/// committed slot if n0 dies (bug 47).
fn waiting_replica_never_counts() {
    let mut n = waiting_replica();
    // n1 heals and is pushed to the position too if n0 GCd past it; then n0 dies.
    n.ticks(&[0, 1]);
    let (a, gs) = (n.applied, &n.gs);
    let base = |i: usize| a[i] >= gs[i].acc.log.gc;
    let held = (1..3).any(|i| a[i] >= 2 || (base(i) && gs[i].acc.log.len() >= 2));
    assert!(
        !n.acked.contains(&2) || held,
        "slot 1 acked, then lost with n0: applied {a:?}, waiting {:?}",
        n.snap
    );
    // With (a) slot 1 commits once n1 (which has data) acks it.
    assert!(n.acked.contains(&2) && held);
}

/// One crash and no membership change: n0 commits
/// slot 0 with n1, which has not learned the commit; n0 leads again at bal 2 and GCs past
/// n1 and n2 (lagging > max_lag); n1 takes the position and drops its copy; n0 dies.
/// Injected bug 48 (old gc: passes lagging members, stub with any gc) fails it.
fn gc_never_passes_majority() {
    let mut n = Net::new(vec![0, 1], Some(0));
    n.nocommit = Some(1);
    n.elect_zero(1);
    n.run(0, |g, t| g.submit(t, 1, 1));
    assert_eq!(n.acked, [1]);
    assert_eq!((n.gs[1].acc.log.len(), n.gs[1].acc.commit), (1, 0));
    n.nocommit = None;
    n.elect_zero(2);
    assert!(n.gs[0].is_leader());
    n.ticks(&[0, 1]);
    let (a, g1) = (n.applied[1], &n.gs[1].acc);
    let held = a >= 1 || (a >= g1.log.gc && !g1.log.is_empty());
    assert!(held, "slot 0 acked, then lost with n0: n1 applied {a}, gc {}", g1.log.gc);
}

/// A duplicate ack sent before n2 started waiting must not clear its wait flag.
fn stale_w_flag_counts_waiting_replica() {
    let mut n = waiting_replica();
    assert!(!n.acked.contains(&2), "rule (a) holds without the duplicate");
    // Duplicate of n2's first Accepted (bal 1, before it took the position).
    let dup = Msg::Accepted { bal: 1, len: 0, applied: 0, w: false, gc: 0 };
    n.run(0, |g, t| g.handle(t, 2, dup));
    assert!(
        !n.acked.contains(&2),
        "slot 1 committed by n0 + waiting n2 (n2 applied {}, log gc {})",
        n.applied[2],
        n.gs[2].acc.log.gc
    );
}

#[test]
fn replication_fault_histories() {
    for (bug, run) in [
        (53, stale_w_flag_counts_waiting_replica as fn()),
        (48, gc_never_passes_majority),
        (47, waiting_replica_never_counts),
        (18, long_suffix_promise_is_chunked),
    ] {
        run();
        BUG.set(bug);
        let failure = std::panic::catch_unwind(run);
        BUG.set(0);
        assert!(failure.is_err(), "bug {bug} not caught");
    }
}

/// n2 misses 100 committed slots (far over the frame limit), then n0 dies
/// and n2 leads. n1's Promise must arrive in chunks; n2 adopts all 100 slots and commits.
/// Injected bug 18 (a partially pulled log is taken as complete) fails it.
fn long_suffix_promise_is_chunked() {
    let mut n = Net::new(vec![0, 1], None);
    n.elect_zero(1);
    for id in 1..=100 {
        n.run(0, |g, t| g.submit(t, id, id as u32));
        n.ticks(&[0, 1]);
    }
    assert_eq!(n.acked.len(), 100);
    assert_eq!(n.gs[2].acc.log.len(), 0);
    n.live = vec![1, 2];
    n.run(2, |g, t| g.on_config(t, 2, 2));
    n.ticks(&[1, 2]);
    let l = n.gs[2].lead.as_ref().unwrap();
    assert_eq!(l.st, St::Reg, "n2 stuck in phase 1");
    assert_eq!(l.log, n.gs[1].acc.log, "adopted only part of the suffix");
    assert!(l.promises.is_empty(), "leader retained Phase 1 suffixes");
    let req = l.req;
    n.run(2, |g, t| g.on_epoch(t, 2, req, 1));
    assert!(n.gs[2].is_leader(), "n2 stuck in phase 1");
    n.run(2, |g, t| g.submit(t, 101, 101));
    n.ticks(&[1, 2]);
    assert!(n.acked.contains(&101));
    assert_eq!(n.gs[2].acc.log.len(), 101, "committed slots lost");
    assert!(n.gs[2].acc.commit >= 101);
}

/// Bug 8: a snapshot install past the log end moves both gc and commit to
/// idx. The old rule truncated to min(idx, len), leaving commit past the log end
/// (CommitLeLen).
#[test]
fn install_past_log_end_keeps_commit_within_log() {
    let e = |rev| Entry { rev, data: None };
    for b in [0, 8] {
        let mut a = Acceptor::default();
        a.apply(&Persist::Accept { bal: 1, from: 0, ents: vec![e(5)] });
        a.apply(&Persist::Commit(1));
        BUG.with(|x| x.set(b));
        a.apply(&Persist::Install(9, 20));
        BUG.with(|x| x.set(0));
        assert_eq!(a.commit <= a.log.len(), b == 0, "bug {b}");
        assert_eq!(
            (a.log.gc, a.log.len(), a.commit),
            if b == 0 { (9, 9, 9) } else { (1, 1, 9) },
            "bug {b}"
        );
    }
}

#[test]
fn lag_respects_the_byte_bound() {
    let e = |rev| Entry { rev, data: Some(vec![0; 4].into()) };
    let l = Log { gc: 0, rev: 0, v: vec![e(1), e(2), e(3)].into() };
    assert!(lag(&l, 0, 2, 40));
    assert!(!lag(&l, 0, 3, 40));
    assert!(lag(&l, 1, 3, 40));
    assert!(!lag(&l, 0, 1, 19));
}

/// obj_dst_repartition MEMBERSHIP seed 10884174: a leader whose own acceptor lags the log
/// it recovered (and already trimmed below its applied index) gets its own Accept with a
/// log start past its acceptor's commit. Only the position installs: no snapshot of itself
/// (it never comes, and pending it the group is reported lost: a leader ping-pong). A
/// follower's still asks the leader (bug 136: the leader asks itself too).
#[test]
fn own_accept_past_commit_installs_position_only() {
    let accept = Msg::Accept { bal: 3, from: 5, ents: vec![], commit: 5, gc: 5 };
    let snap = |acts: &[Act<()>], src| {
        (acts.iter()).any(|a| matches!(a, Action::Done { result: Out::Snap(s), .. } if *s == src))
    };
    for b in [0, 136] {
        crate::repl::BUG.with(|x| x.set(b));
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
        let own = g.handle(0, 0, accept.clone());
        let mut f = Group::new(1, vec![0, 1, 2], Acceptor::default(), M, 0);
        let other = f.handle(0, 0, accept.clone());
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(snap(&own, 0), b == 136, "bug {b}");
        assert_eq!((g.acc.log.gc, g.acc.commit), (5, 5), "position installed");
        assert!(snap(&other, 0), "a follower still asks the leader");
    }
}

/// watch_dst seed 43 (829 before leader balancing changed): that position install keeps the
/// rev our leader knows for slot gc - 1. Unknown, it stayed so (no snapshot of ourselves
/// comes), our next term's log started from it, and as the leader of an idle group we
/// answered every fresh watch subscription `Gone`: the merger restarted forever (bug 137).
#[test]
fn own_accept_past_commit_keeps_the_rev() {
    let accept = Msg::Accept { bal: 3, from: 5, ents: vec![], commit: 5, gc: 5 };
    for b in [0, 137] {
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
        g.on_config(0, 0, 3);
        let l = g.lead.as_mut().unwrap();
        l.st = St::Lead;
        l.log = Log { gc: 5, rev: 40, v: VecDeque::new() };
        crate::repl::BUG.with(|x| x.set(b));
        g.handle(0, 0, accept.clone());
        crate::repl::BUG.with(|x| x.set(0));
        let rev = if b == 0 { 40 } else { 0 };
        assert_eq!((g.acc.log.gc, g.acc.log.rev), (5, rev), "bug {b}");
    }
}

/// cluster_dst NOCUTPAUSE seed 1313539: a restarted leader's acceptor holds a longer stale
/// log (lbal 1, len 5: `synced` = 5). It adopts a shorter lbal-2 log and overwrites its own
/// suffix at ballot 3; that write is not synced, so its own vote must not count with one
/// follower's ack (a crash before the sync loses it: the slot is chosen on one acceptor).
#[test]
fn own_vote_waits_for_sync_of_rewritten_slots() {
    for b in [0, 134] {
        crate::repl::BUG.with(|x| x.set(b));
        let commit = own_vote_rewrite_commit();
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(commit, if b == 134 { 3 } else { 1 }, "bug {b}");
    }
}

/// Leader commit after one follower's ack, before the host syncs our rewrite (then checks
/// that the sync lets it commit).
fn own_vote_rewrite_commit() -> usize {
    let e = |rev| Entry { rev, data: None };
    let log = Log { gc: 0, rev: 0, v: (1..=5).map(e).collect() };
    let acc = Acceptor { prom: 1, lbal: 1, log, commit: 1 };
    let mut g = Group::new(0, vec![0, 1, 2], acc, M, 1);
    assert_eq!(g.synced, 5);
    g.on_config(0, 0, 3);
    let promise = Msg::Promise {
        bal: 3,
        lbal: 2,
        from: 1,
        log: vec![e(2), e(9)],
        commit: 1,
        w: false,
        len: 3,
        cut: false,
    };
    let acts = g.handle(0, 1, promise);
    let req = acts
        .iter()
        .find_map(|a| match a {
            Action::Done { result: Out::Seq(SeqReq::Epoch { req, .. }), .. } => Some(*req),
            _ => None,
        })
        .expect("Phase 1 done");
    g.on_epoch(0, 3, req, 1);
    assert_eq!((g.acc.lbal, g.acc.log.len()), (3, 3));
    let acked = Msg::Accepted { bal: 3, len: 3, applied: 1, w: false, gc: 0 };
    g.handle(0, 1, acked);
    let before = g.lead.as_ref().unwrap().commit;
    // The host syncs: now our vote counts.
    g.synced = g.acc.log.len();
    g.on_synced(0);
    assert_eq!(g.lead.as_ref().unwrap().commit, 3);
    before
}

/// Bug 14: the leader's own Accepted is handled before its sync, but its vote
/// completes a quorum only up to `synced`.
#[test]
fn own_vote_waits_for_sync() {
    let e = |rev| Entry { rev, data: None };
    for b in [0, 14] {
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), M, 0);
        g.on_config(0, 0, 3);
        let l = g.lead.as_mut().unwrap();
        l.st = St::Lead;
        l.log = Log { gc: 0, rev: 0, v: vec![e(5), e(6)].into() };
        l.base = 2;
        l.acks = [(0, 2), (1, 2)].into();
        g.synced = 0;
        BUG.with(|x| x.set(b));
        g.advance();
        BUG.with(|x| x.set(0));
        assert_eq!(g.lead.as_ref().unwrap().commit, if b == 14 { 2 } else { 0 }, "bug {b}");
        // Once the host syncs, the same votes commit.
        g.synced = 2;
        g.on_synced(0);
        assert_eq!(g.lead.as_ref().unwrap().commit, 2, "synced: bug {b}");
    }
}
