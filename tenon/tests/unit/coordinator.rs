mod tests {
    use super::*;

    #[tokio::test]
    async fn retired_routes_follow_heartbeats_not_history() {
        use crate::tls::{ca, cert, dir};
        let d = dir("retired");
        ca(&d, "ca");
        cert(&d, "ca", "c", "tenon:coordinator:1");
        cert(&d, "ca", "n", "tenon:node:3");
        let auth = |name| {
            Auth::Tls(Tls {
                cert: d.join(format!("{name}.crt")).display().to_string(),
                key: d.join(format!("{name}.key")).display().to_string(),
                ca: d.join("ca.crt").display().to_string(),
            })
        };
        let bind = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let a = bind();
        let (net, mut rx) = Net::start(1, a, HashMap::new(), auth("c"), true).await.unwrap();
        let b = bind();
        let cfg = Config {
            coords: vec![1],
            nodes: vec![2],
            addrs: vec![b.to_string()],
            groups: 1,
            chunk: 64,
            seq_lease: 1000,
            dead_timeout: 60_000,
            split: 0,
        };
        let mut s = cfg.initial();
        let mut peers = NodePeers::default();
        // Roll through 100 generations, leaving all ids explicitly tombstoned.
        for generation in 0..100 {
            let start = 3 + generation * 100;
            for n in start..start + 100 {
                s.nodes.insert(n, s.nodes[&2].clone());
            }
            s.version += 1;
            peers.sync(0, &s, &net, 1);
            for n in start..start + 100 {
                s.nodes.get_mut(&n).unwrap().dead = true;
            }
            s.version += 1;
            peers.sync(0, &s, &net, 1);
            tokio::task::yield_now().await;
        }
        for n in 3..10_003 {
            assert!(net.tasks(n).is_none(), "still routing to {n}");
        }
        s.groups[0].prev.push(4);
        s.groups[0].members.push(5);
        s.version += 1;
        peers.sync(0, &s, &net, 1);
        for n in [2, 4, 5] {
            assert!(net.tasks(n).is_some());
        }
        // A returning node can dial in as unknown and receive the actual State reply.
        let known = HashMap::from([(1, (Role::Coordinator, a.to_string()))]);
        let (node, mut replies) = Net::start(3, b, known, auth("n"), false).await.unwrap();
        let mut c = Coordinator::new(1, cfg, None, Rng(1));
        c.state = Some(s);
        let hb = Msg::Heartbeat {
            version: 1,
            lost: vec![],
            done: vec![],
            seal: vec![],
            nonce: 1,
            watch: false,
            leaving: false,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            assert!(node.send(1, repl::encode(&hb)));
            let (from, frame) = rx.recv().await.unwrap();
            peers.heartbeat(1, from, c.state.as_ref().unwrap());
            let acts = c.handle(1, from, repl::decode(&frame).unwrap());
            peers.sync(1, c.state.as_ref().unwrap(), &net, 1);
            for act in acts {
                if let Action::Send { to, msg } = act {
                    assert!(net.send(to, repl::encode(&msg)));
                }
            }
            let (from, frame) = replies.recv().await.unwrap();
            assert_eq!(from, 1);
            let Msg::State(st) = repl::decode(&frame).unwrap() else { panic!() };
            assert!(st.nodes[&3].dead);
            assert!(node.send(1, repl::encode(&hb)));
            assert_eq!(rx.recv().await.unwrap().0, 3);
        })
        .await
        .unwrap();
        let (out, incoming) = net.tasks(3).unwrap();
        let incoming = incoming.expect("returning socket still occupying an unknown slot");
        let s = c.state.as_mut().unwrap();
        peers.heartbeat(9_000, 3, s);
        s.version += 1;
        peers.sync(11_000, s, &net, 1);
        let (same, socket) = net.tasks(3).unwrap();
        assert_eq!(same.id(), out.id());
        assert_eq!(socket.unwrap().id(), incoming.id());
        peers.sync(19_000, s, &net, 1);
        assert!(net.tasks(3).is_none());
        tokio::time::timeout(Duration::from_secs(1), async {
            while !out.is_finished() || !incoming.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expired route still has running tasks");
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Coordinator 1 of 3 runs through `execute` + `Disk`; every batch it releases must find the
    /// latest acceptor it produced already on disk (Promise/Accepted, and decisions counting the
    /// self-vote, never precede the write). Returns the number of releases checked.
    fn run(dir: &Path, bug: bool) -> Result<usize, String> {
        let cfg = Config {
            coords: vec![1, 2, 3],
            nodes: vec![10],
            addrs: vec!["127.0.0.1:1".into()],
            groups: 2,
            chunk: 64,
            seq_lease: 1000,
            dead_timeout: u64::MAX / 4,
            split: 0,
        };
        let mut cs: Vec<_> =
            (1..=3).map(|i| Coordinator::new(i, cfg.clone(), None, Rng(i.into()))).collect();
        let (mut disk, mut done, h) = disk::<Vec<(u32, Msg)>>(Some(dir.into()));
        let (mut net, mut last, mut n) = (VecDeque::new(), None::<Acceptor>, 0);
        let mut release =
            |sends: Vec<(u32, Msg)>, last: &Option<Acceptor>, net: &mut VecDeque<_>| {
                let on_disk = load(dir).unwrap().map(|a| repl::encode(&a));
                if on_disk != last.as_ref().map(repl::encode) {
                    return Err(format!("released {sends:?} before the register write"));
                }
                n += 1;
                net.extend(sends.into_iter().map(|(to, m)| (1, to, m)));
                Ok(())
            };
        for t in (0..3000).step_by(10) {
            let mut inputs: Vec<(usize, Vec<Act>)> = (0..3).map(|i| (i, cs[i].tick(t))).collect();
            loop {
                for (i, acts) in inputs.drain(..) {
                    let (d, sends) = execute(i as u32 + 1, t, &mut cs[i], acts);
                    if i > 0 {
                        net.extend(sends.into_iter().map(|(to, m)| (i as u32 + 1, to, m)));
                        continue;
                    }
                    last = d.clone().or(last);
                    // Injected bug: release at once, the write still queued behind.
                    let s = match bug {
                        // Injected bug: release at once, the write still queued behind.
                        true => {
                            disk.1 += 1;
                            let _ = disk.0.send((d, vec![]));
                            Some(sends)
                        }
                        false => disk.submit(d, sends, cs[0].seq()),
                    };
                    if let Some(s) = s {
                        release(s, &last, &mut net)?;
                    }
                    while disk.1 > 0 {
                        let s = done.blocking_recv().unwrap();
                        disk.done(cs[0].seq());
                        release(s, &last, &mut net)?;
                    }
                }
                let Some((from, to, m)) = net.pop_front() else {
                    break;
                };
                if (1..=3).contains(&to) {
                    inputs.push((to as usize - 1, cs[to as usize - 1].handle(t, from, m)));
                }
            }
        }
        drop(disk);
        h.join().unwrap();
        assert!(cs[0].state.is_some(), "no decision");
        Ok(n)
    }

    /// Grants/positions may leave ahead of a slow register write only while no queued batch
    /// changed the sequencer state (lease, chunk, epoch): a grant derived from a write that is
    /// not yet durable could be lost by a crash.
    #[test]
    fn early_sends_require_no_queued_sequencer_change() {
        let (mut disk, _done, h) = disk::<()>(None);
        let grant = || {
            vec![(1, Msg::Grant { group: 0, bal: 1, req: 1, ep: 1, first: 11, n: 1, cut: [0; 2] })]
        };
        let s0 = Seq::default();
        let s1 = (true, 1, 10, 10);
        // The batch about to persist (nothing queued yet) changed no sequencer state either.
        let mut v = grant();
        assert_eq!(disk.early(s0, &mut v).len(), 1, "own write held a grant");
        // A queued batch that persists but changed no sequencer state: grants may go early.
        assert!(disk.submit(Some(Acceptor::default()), (), s0).is_none());
        let mut v = grant();
        assert_eq!(disk.early(s0, &mut v).len(), 1, "plain write held a grant");
        assert!(v.is_empty());
        let pos = Msg::Pos { req: 2, ep: 1, rev: 11 };
        let mut v = grant();
        v.push((1, pos.clone()));
        let early = disk.early(s0, &mut v);
        assert!(matches!(early[..], [(1, Msg::Grant { .. }), (1, Msg::Pos { .. })]));
        assert!(v.is_empty());
        // Mixed batches retain FIFO order on each side of the durability barrier.
        let mut v = grant();
        v.extend([(2, Msg::Released), (1, pos.clone()), (3, Msg::Released)]);
        let early = disk.early(s0, &mut v);
        assert!(matches!(early[..], [(1, Msg::Grant { .. }), (1, Msg::Pos { .. })]));
        assert!(matches!(v[..], [(2, Msg::Released), (3, Msg::Released)]));
        // A queued batch that changed it: everything derived from it waits for the write.
        assert!(disk.submit(Some(Acceptor::default()), (), s1).is_none());
        let mut v = grant();
        v.push((1, pos));
        assert!(disk.early(s1, &mut v).is_empty(), "grant left ahead of its register write");
        assert!(matches!(v[..], [(1, Msg::Grant { .. }), (1, Msg::Pos { .. })]));
        drop(disk);
        h.join().unwrap();
    }

    /// A grant issued under a lease is not delivered if its register write completes after the
    /// lease expired; other sends of the batch still are.
    #[test]
    fn late_release_drops_grants_past_the_lease() {
        let (mut disk, mut done, h) = disk::<(u64, Vec<(u32, Msg)>)>(None);
        let grant = Msg::Grant { group: 0, bal: 1, req: 1, ep: 1, first: 11, n: 1, cut: [0; 2] };
        let batch = vec![(1, grant), (1, Msg::Released)];
        assert!(disk.submit(Some(Acceptor::default()), (1000, batch), Seq::default()).is_none());
        let (lease, sends) = done.blocking_recv().unwrap();
        assert_eq!(live(999, lease, sends.clone()).len(), 2, "grant dropped within the lease");
        let late = live(1000, lease, sends);
        assert!(matches!(late[..], [(1, Msg::Released)]), "late grant sent: {late:?}");
        drop(disk);
        h.join().unwrap();
    }

    #[tokio::test]
    async fn stalled_cell_cannot_block_mesh_dispatch() {
        for (groups, limit) in [(0, DRAIN), (1536, 3072), (65536, 4096)] {
            stalled_cell(groups, limit).await;
        }
    }

    async fn stalled_cell(groups: usize, limit: usize) {
        let drops = || crate::stats::json()["mesh"]["cell_full"].as_u64().unwrap();
        let before = drops();
        let (tx, rx) = mpsc::channel(limit + 2);
        let [(mut stalled, n), (mut live, _)]: [CellInput; 2] = inputs(2, rx).try_into().unwrap();
        n.store(groups, Ordering::Relaxed);
        for i in 0..=limit {
            tx.try_send((i as u32, bytes::Bytes::from_static(&[0xff, 1, 1, 0, 7]))).unwrap();
        }
        tx.try_send((9, bytes::Bytes::from_static(&[0xff, 1, 1, 1, 8]))).unwrap();
        drop(tx);
        let frame = tokio::time::timeout(Duration::from_secs(1), live.recv()).await.unwrap();
        assert_eq!(frame, Some((9, bytes::Bytes::from_static(&[8]))));
        for i in 0..limit {
            assert_eq!(stalled.recv().await.unwrap().0, i as u32);
        }
        assert!(stalled.recv().await.is_none());
        assert!(drops() > before);
    }

    /// A nonempty ingress backlog is drained at most `DRAIN` frames per select iteration, FIFO:
    /// ticks (lease renewal), persist completions and SIGTERM still run under sustained load.
    #[test]
    fn inbound_batch_is_bounded_and_fifo() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(DRAIN + 10);
        for i in 0..DRAIN + 10 {
            tx.try_send((i as u32, bytes::Bytes::from(i.to_string()))).unwrap();
        }
        let first = rx.try_recv().unwrap();
        let got: Vec<_> = inbound(first, &mut rx).collect();
        let ids: Vec<_> = got.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, (0..DRAIN as u32).collect::<Vec<_>>(), "not FIFO");
        let rest: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).map(|(id, _)| id).collect();
        assert_eq!(
            rest,
            (DRAIN as u32..(DRAIN + 10) as u32).collect::<Vec<_>>(),
            "a bounded batch dropped or reordered the backlog"
        );
    }

    /// A coordinator that stopped serving (lease expiry takes the same `_` arm in `handle`)
    /// answers every `Position` poll with a freshly cloned whole `ClusterState`: the driver's
    /// `DRAIN` bound is what keeps a backlog of such polls from growing without limit. The
    /// protocol is unchanged; coalescing these states is not part of this fix.
    #[test]
    fn not_serving_positions_each_clone_the_whole_state() {
        let cfg = Config {
            coords: vec![1, 2, 3],
            nodes: vec![10],
            addrs: vec!["127.0.0.1:1".into()],
            groups: 8,
            chunk: 64,
            seq_lease: 1000,
            dead_timeout: u64::MAX / 4,
            split: 0,
        };
        let state = cfg.initial();
        let mut c = Coordinator::new(1, cfg, None, Rng(1));
        c.handle(0, 2, Msg::State(state.clone())); // accepted from a coordinator
        assert!(!c.on);
        let acts: Vec<_> =
            (0..DRAIN).flat_map(|req| c.handle(0, 10, Msg::Position { req: req as u64 })).collect();
        assert_eq!(acts.len(), DRAIN);
        for a in acts {
            match a {
                Action::Send { to: 10, msg: Msg::State(s) } => {
                    assert_eq!(s.version, state.version)
                }
                _ => panic!("a Position while not serving did not clone the state"),
            }
        }
    }

    /// A missing register file is a fresh acceptor; an unreadable or corrupt one is fatal (a
    /// fresh start would silently forget promises).
    #[test]
    fn load_rejects_unreadable_and_corrupt_register() {
        let dir = std::env::temp_dir().join(format!("tenon-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir).unwrap().is_none(), "missing register is not fresh");
        // Slots: the newest valid one wins.
        let a = |b: u64| Acceptor { value: vec![b as u8], ..Acceptor::default() };
        let mut seq = None;
        write_slot(&dir, &a(2), &mut seq).unwrap();
        write_slot(&dir, &a(3), &mut seq).unwrap();
        assert_eq!(load(&dir).unwrap().unwrap().value, [3]);
        // A torn write of the newer slot falls back to the older one (nothing acked from it).
        let newer = dir.join(format!("{FILE}.{}", seq.unwrap() % 2));
        let b = std::fs::read(&newer).unwrap();
        // A complete, checksummed slot that isn't an acceptor must not roll back to [2].
        let mut invalid = b[..16].to_vec();
        invalid[8..12].fill(0);
        let crc = crc32c::crc32c(&invalid[..12]);
        invalid[12..].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(&newer, invalid).unwrap();
        assert!(load(&dir).is_err());
        std::fs::write(&newer, &b[..b.len() - 1]).unwrap();
        assert_eq!(load(&dir).unwrap().unwrap().value, [2]);
        // A fresh writer resumes after the newest valid slot and overwrites the torn one.
        let mut seq = None;
        write_slot(&dir, &a(4), &mut seq).unwrap();
        assert_eq!(load(&dir).unwrap().unwrap().value, [4]);
        write_slot(&dir, &a(5), &mut seq).unwrap();
        assert_eq!(load(&dir).unwrap().unwrap().value, [5]);
        // Both slots corrupt: fatal.
        for i in 0..2 {
            std::fs::write(dir.join(format!("{FILE}.{i}")), b"torn").unwrap();
        }
        assert!(load(&dir).is_err(), "corrupt slots treated as fresh");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn released_only_after_persist() {
        let dir = std::env::temp_dir().join(format!("tenon-cdisk-{}", std::process::id()));
        for bug in [false, true] {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let r = run(&dir, bug);
            match bug {
                false => assert!(r.unwrap() > 100),
                true => assert!(r.is_err(), "injected early release not caught"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod cells {
    //! Exercise the standalone driver, including actual framed TLS, votes and disk workers.

    use super::*;
    use crate::repl::coord::ClusterState;
    use crate::tls::{ca, cert, dir};

    #[test]
    fn orphaned_registers_cannot_define_a_new_layout() {
        assert!(parse_cells("0").is_err());
        assert!(parse_cells("257").is_err());
        assert_eq!(parse_cells("256").unwrap(), 256);
        let d = dir("cell-layout");
        let a = Acceptor { promise: (2, 1, 5), ..Acceptor::voter() };
        write_slot(&d, &a, &mut None).unwrap();
        assert!(register_dirs(&d, 2).is_err());
        assert!(register_dirs(&d, 1).is_err());
        assert!(!d.join("cells").exists());
        assert_eq!(load(&d).unwrap(), Some(a));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn interrupted_bootstrap_resumes_without_enlisting_a_new_voter() {
        let root = dir("new-voter");
        pin_id(&root, "cells", 2).unwrap();
        let first = root.join("cell-0");
        std::fs::create_dir(&first).unwrap();
        write_slot(&first, &Acceptor::default(), &mut None).unwrap();
        std::fs::write(first.join("register.0.tmp"), b"torn").unwrap();
        assert!(register_dirs(&root, 1).is_err());
        let dirs = register_dirs(&root, 2).unwrap();
        // Crash after all slots are installed, before the ID rename.
        std::fs::write(root.join("coordinator-id.tmp"), b"").unwrap();
        assert_eq!(register_dirs(&root, 2).unwrap(), dirs);
        pin_id(&root, "coordinator-id", 1).unwrap();
        // A new voter can restart before it ever hears from the other voters.
        for d in register_dirs(&root, 2).unwrap() {
            assert_eq!(load(&d).unwrap(), Some(Acceptor::default()));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_started_coordinator_cannot_recreate_a_lost_cell() {
        let root = dir("lost-cell");
        let dirs = register_dirs(&root, 2).unwrap();
        pin_id(&root, "coordinator-id", 1).unwrap();
        let a = Acceptor { promise: (7, 1, 3), ..Acceptor::voter() };
        write_slot(&dirs[1], &a, &mut None).unwrap();
        std::fs::remove_dir_all(&dirs[1]).unwrap();
        assert!(register_dirs(&root, 2).is_err());
        assert!(!dirs[1].exists());
        std::os::unix::fs::symlink(&dirs[0], &dirs[1]).unwrap();
        assert!(register_dirs(&root, 2).is_err());
        std::fs::remove_file(&dirs[1]).unwrap();
        std::fs::create_dir(&dirs[1]).unwrap();
        assert!(register_dirs(&root, 2).is_err());
        assert!(std::fs::read_dir(&dirs[1]).unwrap().next().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn torn_overwrite_recovers_but_lost_slot_or_id_fails_closed() {
        let root = dir("lost-slot");
        assert_eq!(register_dirs(&root, 1).unwrap(), std::slice::from_ref(&root));
        pin_id(&root, "coordinator-id", 1).unwrap();
        let a = Acceptor { promise: (7, 1, 3), ..Acceptor::voter() };
        write_slot(&root, &a, &mut None).unwrap();
        std::fs::write(root.join("register.0"), b"torn").unwrap();
        register_dirs(&root, 1).unwrap();
        assert_eq!(load(&root).unwrap(), Some(a.clone()));
        let b = Acceptor { promise: (8, 1, 3), ..a };
        let mut seq = None;
        write_slot(&root, &b, &mut seq).unwrap();
        // Losing the latest file would otherwise silently roll back to ballot 7.
        std::fs::remove_file(root.join("register.0")).unwrap();
        assert!(register_dirs(&root, 1).is_err());
        assert!(!root.join("register.0").exists());
        // Even without the ID this is not an interrupted bootstrap.
        std::fs::remove_file(root.join("coordinator-id")).unwrap();
        assert!(register_dirs(&root, 1).is_err());
        assert!(!root.join("register.0").exists());
        // A running writer must not recreate its next slot either.
        std::fs::remove_file(root.join("register.1")).unwrap();
        assert!(write_slot(&root, &b, &mut seq).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn cells_share_seed_move_and_return_routes() {
        let d = dir("cell-routes");
        ca(&d, "ca");
        cert(&d, "ca", "c", "tenon:coordinator:1");
        let file = |f| d.join(f).display().to_string();
        let auth = Auth::Tls(Tls { cert: file("c.crt"), key: file("c.key"), ca: file("ca.crt") });
        let seed = "old:10";
        let peers = HashMap::from([(10, (Role::Node, seed.into()))]);
        let (base, _rx) =
            Net::start(1, "127.0.0.1:0".parse().unwrap(), peers, auth, true).await.unwrap();
        let [a, b] = [0, 1].map(|i| base.cell(i, 2));
        let original = base.tasks(10).unwrap().0.id();
        drop(base);
        a.set_peers(1, std::iter::empty());
        assert_eq!(b.tasks(10).unwrap().0.id(), original); // second worker still starting
        a.set_peers(1, [(10, "new:10")].into_iter());
        let moved = a.tasks(10).unwrap().0.id();
        assert_ne!(moved, original);
        b.set_peers(1, [(10, seed), (11, "other:11")].into_iter());
        assert_eq!(b.tasks(10).unwrap().0.id(), moved); // unrelated change with stale address
        b.set_peers(1, std::iter::empty());
        assert_eq!(a.tasks(10).unwrap().0.id(), moved);
        a.set_peers(1, std::iter::empty());
        assert!(b.tasks(10).is_none());

        let mut s = Config {
            coords: vec![1],
            nodes: vec![10],
            addrs: vec!["new:10".into()],
            groups: 0,
            chunk: 8,
            seq_lease: 1000,
            dead_timeout: 3000,
            split: 0,
        }
        .initial();
        s.nodes.get_mut(&10).unwrap().dead = true;
        let mut returning = NodePeers::default();
        returning.heartbeat(1, 10, &s);
        returning.sync(1, &s, &b, 1);
        let reply = b.tasks(10).unwrap().0.id();
        a.set_peers(1, [(11, "other:11")].into_iter());
        assert_eq!(a.tasks(10).unwrap().0.id(), reply);
        returning.sync(10_001, &s, &b, 1);
        assert!(a.tasks(10).is_none());
        assert!(a.tasks(11).is_some());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Ask all live voters until the desired primary has a reservation. Versions from
    /// different cells are deliberately incomparable.
    async fn state(node: &Net, rx: &mut Input, cell: u32, min_epoch: u64) -> ClusterState {
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                _ = poll.tick() => {
                    for id in 1..=3 {
                        node.cell(cell, 2).send(id, repl::encode(&Msg::GetState));
                    }
                }
                frame = rx.recv() => {
                    let (from, raw) = frame.unwrap();
                    let (index, body) = Net::split(2, raw).unwrap();
                    if index == cell && let Some(Msg::State(s)) = repl::decode(&body)
                        && s.seq.owner == from && s.seq.ep >= min_epoch && s.seq.res > 0 {
                        return s;
                    }
                }
            }
        }
    }

    async fn grant(node: &Net, rx: &mut Input, cell: u32, s: &ClusterState, n: u32) -> u64 {
        // Deliberately collide on group, ballot and request id.
        let request = Msg::Next { group: 0, bal: 1, req: 7, n };
        assert!(node.cell(cell, 2).send(s.seq.owner, repl::encode(&request)));
        loop {
            let (from, raw) = rx.recv().await.unwrap();
            let (index, body) = Net::split(2, raw).unwrap();
            if let Some(Msg::Grant { group: 0, req: 7, ep, first, n: got, .. }) =
                repl::decode(&body)
            {
                assert_eq!((index, from, ep, got), (cell, s.seq.owner, s.seq.ep, n));
                return first;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn shared_mesh_sequencers_overlap_and_fail_over_independently() {
        let d = dir("cell-failover");
        ca(&d, "ca");
        cert(&d, "ca", "c", "tenon:coordinator:*");
        cert(&d, "ca", "n", "tenon:node:10");
        let file = |f| d.join(f).display().to_string();
        let listeners: Vec<_> =
            (0..4).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
        let addrs: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        drop(listeners);
        let tls = Tls { cert: file("n.crt"), key: file("n.key"), ca: file("ca.crt") };
        let peers = (1..=3).map(|n| (n, (Role::Coordinator, addrs[n as usize].to_string())));
        let (node, mut rx) =
            Net::start(10, addrs[0], peers.collect(), Auth::Tls(tls), false).await.unwrap();
        let mut voters = Vec::new();
        for id in 1..=3 {
            let mut args = vec![
                "tenon".into(),
                "coordinator".into(),
                format!("--id={id}"),
                format!("--listen={}", addrs[id]),
                format!("--node=10={}", addrs[0]),
                format!("--cert={}", file("c.crt")),
                format!("--key={}", file("c.key")),
                format!("--ca={}", file("ca.crt")),
                format!("--data={}/{id}", d.display()),
                "--cells=2".into(),
                "--groups=5".into(),
            ];
            args.extend((1..=3).map(|i| format!("--coordinator={i}={}", addrs[i])));
            voters.push(tokio::spawn(async move { run(&args).await.unwrap() }));
        }
        tokio::time::timeout(Duration::from_secs(20), async {
            let a = state(&node, &mut rx, 0, 1).await;
            let b = state(&node, &mut rx, 1, 1).await;
            assert_eq!((a.seq.owner, b.seq.owner), (1, 2));
            assert_eq!((a.groups.len(), b.groups.len()), (3, 2));
            assert_eq!(a.nodes, b.nodes);
            assert_eq!(grant(&node, &mut rx, 0, &a, 9).await, 1);
            assert_eq!(grant(&node, &mut rx, 1, &b, 3).await, 1);

            // Kill a whole coordinator without stepping down. Only cell 0 loses its lease.
            voters[0].abort();
            let successor = state(&node, &mut rx, 0, a.seq.ep + 1).await;
            assert_ne!(successor.seq.owner, 1);
            assert!(grant(&node, &mut rx, 0, &successor, 1).await > a.seq.res);
            assert_eq!(grant(&node, &mut rx, 1, &b, 1).await, 4);
            for voter in voters {
                voter.abort();
                assert!(voter.await.unwrap_err().is_cancelled());
            }
            // A cancelled worker can still have queued disk writes. Reacquire every root
            // lock before recovering slots or removing the test directories.
            for id in 1..=3 {
                let root = d.join(id.to_string());
                loop {
                    match crate::store::disk::lock_dir(&root) {
                        Ok(_) => break,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            tokio::task::yield_now().await
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            let root = d.join("2");
            assert!(register_dirs(&root, 1).is_err());
            assert!(register_dirs(&root, 3).is_err());
            for (path, expected) in register_dirs(&root, 2).unwrap().iter().zip([successor, b]) {
                let disk = load(path).unwrap().unwrap();
                let s: ClusterState = serde_json::from_slice(&disk.value).unwrap();
                assert_eq!(s.seq.ep, expected.seq.ep);
                assert!(s.seq.res >= expected.seq.res);
                assert_eq!(s.groups.len(), expected.groups.len());
            }
        })
        .await
        .unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }
}
