mod tests {
    use super::*;

    fn sends(acts: Vec<Act>) -> Vec<(NodeId, Msg)> {
        acts.into_iter()
            .filter_map(|a| if let Action::Send { to, msg } = a { Some((to, msg)) } else { None })
            .collect()
    }

    #[test]
    fn drift_margin_only_delays_listed_joiners() {
        let new = |a| Node::new(0, vec![0, 1, 2], a, Rng(4));
        assert_eq!(new(Acceptor::voter()).acceptor.join, Join::Vote);
        let mut fresh = new(Acceptor::default());
        fresh.tick(0);
        let nonce = fresh.proposer.nonce;
        for peer in [1, 2] {
            fresh.handle(1, peer, Msg::Listed(nonce, false, false));
        }
        assert_eq!(fresh.acceptor.join, Join::Enlist);
        for peer in [1, 2] {
            fresh.handle(2, peer, Msg::Listed(nonce, true, false));
        }
        assert_eq!(fresh.acceptor.join, Join::Vote);

        // Prompt probe replies: the first periodic retry past the old
        // strict 4x bound still starts recovery at 5x, not 6x.
        let mut wiped = new(Acceptor::default());
        for i in 0..5 {
            let now = i * TIMEOUT;
            for (peer, msg) in sends(wiped.tick(now)) {
                let Msg::Probe(n) = msg else { panic!("early recovery") };
                wiped.handle(now, peer, Msg::Listed(n, true, true));
            }
            assert!(wiped.recover.is_none());
        }
        let out = sends(wiped.tick(5 * TIMEOUT));
        assert!(matches!(out[0].1, Msg::Prepare(_)));
    }

    #[test]
    fn recovery_requires_return_paths_to_possible_voters() {
        let mut n = Node::new(0, vec![0, 1, 2, 3, 4], Acceptor::default(), Rng(4));
        n.tick(0);
        let nonce = n.proposer.nonce;
        let now = 5 * TIMEOUT;
        // Another wiped peer answers probes but cannot promise a ballot.
        n.handle(now, 1, Msg::Listed(nonce, true, true));
        n.handle(now, 2, Msg::Listed(nonce, false, true));
        n.handle(now, 3, Msg::Listed(nonce, false, false));
        n.handle(now, 4, Msg::Listed(nonce ^ 1, true, true));
        assert!(n.recover.is_none());
        // Even if a delayed negative arrives, the first listing requires recovery.
        n.handle(now, 1, Msg::Listed(nonce, false, true));
        n.handle(now, 4, Msg::Listed(nonce, false, false));
        assert_eq!(n.acceptor.join, Join::Probe);
        let now = now + 2 * TIMEOUT;
        assert!(sends(n.tick(now)).iter().any(|m| matches!(m, (3, Msg::Probe(_)))));
        let replies = sends(n.handle(now, 3, Msg::Listed(nonce, false, true)));
        assert!(matches!(replies[0].1, Msg::Prepare(_)));
    }

    #[test]
    fn recovery_rechecks_return_paths_before_retrying_a_ballot() {
        let mut n = Node::new(0, vec![0, 1, 2], Acceptor::default(), Rng(4));
        n.tick(0);
        let nonce = n.proposer.nonce;
        let reply = || Msg::Listed(nonce, true, true);
        let first = 5 * TIMEOUT;
        n.handle(first, 1, reply());
        assert!(sends(n.tick(first)).iter().all(|(_, m)| matches!(m, Msg::Probe(_))));
        assert!(n.recover.is_none());
        let r = sends(n.handle(first, 2, reply()));
        assert!(matches!(r[0].1, Msg::Prepare(_)));
        // Lose the second route after starting recovery. Two-way
        // traffic with the first voter alone cannot sustain retries.
        for i in 10..20 {
            n.handle(i * TIMEOUT, 1, reply());
            let r = sends(n.tick(i * TIMEOUT));
            assert!(matches!(r.as_slice(), [(2, Msg::Probe(_))]));
        }
        n.handle(20 * TIMEOUT, 2, reply());
        n.tick(20 * TIMEOUT);
        let r = sends(n.tick(21 * TIMEOUT));
        assert!(matches!(r[0].1, Msg::Prepare(_)));
        assert_eq!(n.acceptor.join, Join::Probe);
    }

    #[test]
    fn restored_voter_refreshes_missing_listings_before_readiness() {
        let mut n = Node::new(0, (0..5).collect(), Acceptor::voter(), Rng(8));
        let mut peers: Vec<_> = (0..5).map(|_| Acceptor::voter()).collect();
        peers[1].voters.push(0);
        let nonce = n.proposer.nonce;
        n.handle(0, 2, Msg::Listed(nonce, false, true));
        n.handle(0, 3, Msg::Listed(nonce ^ 1, true, true));
        n.handle(0, 3, Msg::Listed(nonce, true, false));
        n.handle(0, 0, Msg::Enlist(nonce));
        let ballot = (2, 1, 10);
        for (id, msg) in sends(n.tick(0)) {
            if id > 2 {
                continue;
            }
            assert!(!n.witnessed());
            assert!(n.handle(1, 1, Msg::Prepare(ballot)).is_empty());
            assert!(n.handle(1, 1, Msg::Accept(ballot, vec![42])).is_empty());
            let acts = peers[id as usize].handle(0, msg);
            if id == 2 {
                assert!(matches!(&acts[0], Action::Persist(a) if a.voters == [0]));
            }
            for (_, reply) in sends(acts) {
                n.handle(1, id, reply);
            }
        }
        assert!(n.witnessed());
        assert!(matches!(
            sends(n.handle(2, 1, Msg::Prepare(ballot))).as_slice(),
            [(1, Msg::Promise(..))]
        ));
        assert!(n.tick(TIMEOUT).is_empty());
    }

    #[test]
    fn simultaneous_refresh_persists_each_direction() {
        for join in [Join::Probe, Join::Enlist, Join::Vote] {
            let disk = Acceptor { join, ..Acceptor::default() };
            let mut b = Node::new(1, vec![0, 1, 2], disk, Rng(4));
            // A already listed B. The reply to B's probe/refresh isn't
            // durable proof that B also listed A.
            b.handle(1, 0, Msg::Listed(b.proposer.nonce, true, true));
            let acts = b.handle(2, 0, Msg::Enlist(123));
            assert!(matches!(acts.as_slice(), [Action::Persist(a),
                Action::Send { to: 0, msg: Msg::Listed(123, true, _) }]
                if a.voters == [0]));
        }
    }

    #[test]
    fn recovery_allows_two_round_trips_after_promises() {
        recover_with_delay(800, 800);
        recover_with_delay(20, 600);
    }

    fn recover_with_delay(rtt: u64, listing_rtt: u64) {
        // The adaptive timeout tops out at 1 s. At 800 ms RTT a
        // combined 1 s deadline would retry forever despite no loss.
        let mut n = Node::new(0, (0..5).collect(), Acceptor::default(), Rng(5));
        let mut peers: Vec<_> = (0..5).map(|_| Acceptor::voter()).collect();
        peers[1].voters.push(0);
        peers[2].value = vec![42];
        peers[2].accepted = (1, 2, 9);
        peers[2].promise = peers[2].accepted;
        let mut replies: VecDeque<(u64, NodeId, Msg)> = VecDeque::new();
        for t in (0..30_000).step_by(10) {
            let mut out = n.tick(t);
            while replies.front().is_some_and(|&(at, ..)| at <= t) {
                let (_, from, msg) = replies.pop_front().unwrap();
                out.extend(n.handle(t, from, msg));
            }
            for (id, msg) in sends(out) {
                if id == 0 || (id == 1 && !matches!(msg, Msg::Probe(_))) {
                    continue;
                }
                let delay = if matches!(msg, Msg::Enlist(_)) { listing_rtt } else { rtt };
                for (_, reply) in sends(peers[id as usize].handle(0, msg)) {
                    replies.push_back((t + delay, id, reply));
                }
            }
            replies.make_contiguous().sort_by_key(|x| x.0);
            if n.acceptor.join == Join::Vote {
                assert_eq!(n.acceptor.value, [42]);
                return;
            }
        }
        panic!("stalled recovery on reliable links");
    }

    #[test]
    fn recovery_rejects_stale_listing_replies() {
        let mut n = Node::new(0, vec![0, 1, 2], Acceptor::default(), Rng(5));
        n.tick(0);
        let nonce = n.proposer.nonce;
        let now = 5 * TIMEOUT;
        n.handle(now, 1, Msg::Listed(nonce, true, true));
        n.handle(now, 2, Msg::Listed(nonce, false, true));
        let b = n.recover.as_ref().unwrap().ballot;
        n.handle(now, 1, Msg::Promise(b, 10, (1, 1, 1), vec![42]));
        let asks = sends(n.handle(now, 2, Msg::Promise(b, 12, (0, 0, 0), vec![])));
        let [(1, Msg::Enlist(token)), (2, Msg::Enlist(_))] = asks.as_slice() else { panic!() };
        for stale in [nonce, token.wrapping_sub(2)] {
            assert!(n.handle(now, 1, Msg::Listed(stale, true, true)).is_empty());
        }
        assert!(matches!(sends(n.handle(now, 1, Msg::Listed(*token, true, true))).as_slice(),
            [(1, Msg::Accept(ballot, v))] if *ballot == b && v == &[42]));
    }

    #[test]
    fn interrupted_enlistment_survives_two_later_wipes() {
        fn restore(peers: &mut [Acceptor], seed: u64) -> Acceptor {
            let mut n = Node::new(0, (0..5).collect(), Acceptor::default(), Rng(seed));
            for now in (0..20).map(|i| i * TIMEOUT) {
                let mut q: VecDeque<_> = sends(n.tick(now)).into();
                while let Some((id, msg)) = q.pop_front() {
                    // Hear 1's listing but complete the ballot through 2,3,4.
                    if id == 0 || (id == 1 && matches!(msg, Msg::Prepare(_) | Msg::Accept(..))) {
                        continue;
                    }
                    for (_, reply) in sends(peers[id as usize].handle(0, msg)) {
                        q.extend(sends(n.handle(now, id, reply)));
                    }
                }
                if n.acceptor.join == Join::Vote {
                    return n.acceptor;
                }
            }
            panic!("recovery stalled")
        }

        // Only voter 1 received 0's first Enlist before 0 was wiped.
        let mut peers: Vec<_> = (0..5).map(|_| Acceptor::voter()).collect();
        peers[1].handle(0, Msg::Enlist(1));
        peers[0] = restore(&mut peers, 8);
        assert!(peers[0].accepted.0 > 0);
        // A later value is chosen through 0,1,2. Only 2 retains it
        // after losing 0 and 1. Empty votes from 0,3,4 would lose it.
        let b = (peers[0].promise.0 + 1, 2, 9);
        for a in &mut peers[..3] {
            a.handle(2, Msg::Prepare(b));
            assert!(matches!(
                sends(a.handle(2, Msg::Accept(b, vec![42]))).as_slice(),
                [(2, Msg::Accepted(..))]
            ));
        }
        peers[1] = Acceptor::default();
        assert_eq!(restore(&mut peers, 11).value, [42]);
    }

    /// A wiped acceptor that finds itself listed nowhere enlists afresh, but relists the others
    /// that may have voted (enlisted with it before the wipe): their own wipe must recover.
    #[test]
    fn enlisting_relists_who_may_have_voted() {
        for b in [0, 209] {
            crate::repl::BUG.with(|x| x.set(b));
            let mut n = Node::new(0, vec![0, 1, 2], Acceptor::default(), Rng(1));
            let nonce = n.proposer.nonce;
            n.handle(0, 1, Msg::Listed(nonce, false, true));
            let acts = n.handle(0, 2, Msg::Listed(nonce, false, false));
            crate::repl::BUG.with(|x| x.set(0));
            assert!(matches!(acts.as_slice(), [Action::Persist(a)] if a.join == Join::Enlist));
            assert_eq!(n.acceptor.voters, if b == 0 { vec![1] } else { vec![] });
        }
    }

    /// Node 0 promises node 2's ballot P, is wiped and recovers through nodes 1 and 2 (whose
    /// Prepare(P) is in flight) at a ballot R < P, then node 1 chooses at a ballot in between
    /// through node 0. Prepare(P) arriving now must not complete with node 0's pre-wipe
    /// promise, or P would overwrite node 1's chosen value: recovery waits out P's phase.
    #[test]
    fn recovery_waits_out_pre_wipe_promises() {
        pre_wipe_promise(TIMEOUT, 0, [1000; 3]);
    }

    #[test]
    fn recovery_waits_out_slow_preparer_after_fast_restart() {
        // After 980 real ms the joiner sees 1019 ms, but P is only 940 ms old.
        pre_wipe_promise(MAX_PREPARE, 980, [1040, 1000, 960]);
    }

    fn pre_wipe_promise(timeout: u64, mut now: u64, rates: [u64; 3]) {
        let local = |i: usize, t: u64| t * rates[i] / 1000;
        let peers = vec![0, 1, 2];
        let mut n: Vec<_> = (0..3)
            .map(|i| {
                let voters = peers.clone();
                let a = Acceptor { voters, ..Acceptor::voter() };
                Node::new(i, peers.clone(), a, Rng(i as u64 + 1))
            })
            .collect();
        let set = |v: u8| -> Change { Box::new(move |_| Ok(vec![v])) };
        n[2].proposer.timeout = timeout;
        let p = sends(n[2].proposer.propose(0, 1, set(2)));
        let promise0 = sends(n[0].handle(0, 2, p[0].1.clone()));
        n[0] = Node::new(0, peers, Acceptor::default(), Rng(9));
        // Node 2 pauses. Delivers everything but its Prepare(P) until node 0 votes.
        let mut q: VecDeque<_> = n[0].tick(0).into_iter().map(|a| (0, a)).collect();
        // Hold the initial probes until `now`, then deliver each round immediately.
        let mut budget = 1000;
        while n[0].acceptor.join != Join::Vote {
            assert!(budget > 0, "recovery stalled at {now} ms");
            budget -= 1;
            if q.is_empty() {
                now += 10;
                q.extend(
                    (0..2).flat_map(|i| n[i].tick(local(i, now)).into_iter().map(move |a| (i, a))),
                );
            }
            if let Some((from, Action::Send { to, msg })) = q.pop_front() {
                let out = n[to as usize].handle(local(to as usize, now), from as NodeId, msg);
                q.extend(out.into_iter().map(|a| (to as usize, a)));
            }
        }
        // Node 1 now chooses through nodes 0 and 1.
        let mut q: VecDeque<_> = sends(n[1].proposer.propose(now, 2, set(1))).into();
        let mut done = false;
        while let Some((to, msg)) = q.pop_front() {
            if to == 2 {
                continue;
            }
            for a in n[to as usize].handle(local(to as usize, now), 1, msg) {
                let Action::Send { to: 1, msg } = a else {
                    continue;
                };
                for a in n[1].handle(now, to, msg) {
                    match a {
                        Action::Send { to, msg } => q.push_back((to, msg)),
                        Action::Done { result, .. } => done = result.is_ok(),
                        _ => {}
                    }
                }
            }
        }
        assert!(done);
        let now = local(2, now);
        let promise2 = sends(n[2].handle(now, 2, p[2].1.clone()));
        let mut out = sends(n[2].handle(now, 0, promise0[0].1.clone()));
        out.extend(sends(n[2].handle(now, 2, promise2[0].1.clone())));
        assert!(
            !out.iter().any(|(_, m)| matches!(m, Msg::Accept(..))),
            "pre-wipe promise completed a stale ballot: {out:?}"
        );
    }

    /// An accept counts only from the incarnation that promised: a wiped (or restarted)
    /// acceptor forgot its promise, so its accept may follow a round the promise excluded.
    #[test]
    fn accepts_count_from_the_promising_incarnation() {
        for b in [0, 211] {
            crate::repl::BUG.with(|x| x.set(b));
            let mut p = Proposer::new(0, vec![0, 1, 2], Rng(12));
            p.propose(0, 1, Box::new(|_| Ok(vec![1])));
            let x = p.ballot;
            p.handle(0, 1, Msg::Promise(x, 5, (0, 0, 0), vec![]));
            p.handle(0, 2, Msg::Promise(x, 6, (0, 0, 0), vec![]));
            assert_eq!(p.phase, Phase::Accept);
            let done = |a: Vec<Act>| a.iter().any(|a| matches!(a, Action::Done { .. }));
            assert!(!done(p.handle(0, 0, Msg::Accepted(x, 9))), "not a promiser");
            assert!(!done(p.handle(0, 1, Msg::Accepted(x, 7))));
            let early = done(p.handle(0, 2, Msg::Accepted(x, 6)));
            let late = done(p.handle(0, 1, Msg::Accepted(x, 5)));
            crate::repl::BUG.with(|x| x.set(0));
            assert_eq!((early, late), (b != 0, b == 0), "decided by another incarnation");
        }
    }

    /// The phase timeout doubles per late reply (cap 4x) and halves per decision.
    #[test]
    fn timeouts_double_on_stale_replies_and_halve_on_decision() {
        let mut p = Proposer::new(0, vec![0, 1, 2], Rng(9));
        let nonce = p.nonce;
        p.propose(0, 1, Box::new(|_| Ok(vec![1])));
        let b = p.ballot;
        // A duplicate vote is a non-vote, not a reply to an earlier ballot.
        assert!(p.handle(0, 0, Msg::Promise(b, 0, (0, 0, 0), vec![])).is_empty());
        assert!(p.handle(0, 0, Msg::Promise(b, 0, (0, 0, 0), vec![])).is_empty());
        assert_eq!(p.timeout, TIMEOUT);
        // Replies of another incarnation, or to a ballot we have not used, are not late replies.
        for m in [
            Msg::Promise((0, 0, nonce + 1), 0, (0, 0, 0), vec![]),
            Msg::Promise((b.0 + 5, 0, nonce), 0, (0, 0, 0), vec![]),
        ] {
            assert!(p.handle(0, 1, m).is_empty());
            assert_eq!(p.timeout, TIMEOUT);
        }
        for (i, want) in [(1u32, 500), (2, 1000), (3, 1000), (4, 1000)] {
            let stale = (b.0 - (i as u64).min(b.0), 0, nonce);
            assert!(p.handle(0, i, Msg::Promise(stale, 0, (0, 0, 0), vec![])).is_empty());
            assert_eq!(p.timeout, want);
        }
        for from in 0..2 {
            p.handle(0, from, Msg::Promise(b, 0, (0, 0, 0), vec![]));
        }
        assert_eq!(p.phase, Phase::Accept);
        for from in 0..2 {
            p.handle(0, from, Msg::Accepted(b, 0));
        }
        assert_eq!(p.timeout, TIMEOUT * 2);
    }
}
