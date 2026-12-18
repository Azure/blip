thread_local!(pub static NONCE: std::cell::Cell<u64> = const { std::cell::Cell::new(1) });

impl<M: Machine> Host<M> {
    /// Whether a removed replica's keys are still (to be) deleted.
    pub(crate) fn dropping(&self) -> bool {
        !self.drops.is_empty() || !self.dropping.is_empty()
    }

    pub fn dapplied(&self, g: u32) -> usize {
        self.groups[&g].g.dapplied
    }

    /// Takes the queued, unreleased committed-stream events (`flush` releases them after its
    /// sync). A process that fail-stops before then loses them, though a barrier or memtable
    /// flush in that `flush` may already have made their apply durable.
    pub fn take_committed(&mut self) -> Vec<Event<M::Reply>> {
        let (c, rest): (Vec<_>, _) = std::mem::take(&mut self.outs)
            .into_iter()
            .partition(|a| matches!(a, Action::Done { result: Event::Committed { .. }, .. }));
        self.outs = rest;
        (c.into_iter())
            .filter_map(|a| match a {
                Action::Done { result, .. } => Some(result),
                _ => None,
            })
            .collect()
    }

    /// Groups receiving a snapshot.
    pub fn snapping(&self) -> usize {
        self.groups.values().filter(|s| s.snap.is_some()).count()
    }

    pub fn snaps(&self) -> Vec<u32> {
        (self.groups.iter()).filter_map(|(g, s)| s.snap.as_ref().map(|_| *g)).collect()
    }
}

#[test]
fn borrowed_read_matches_frame() {
    for keys in [vec![], vec![vec![255; 300]], vec![vec![0; 4], vec![1; 255]]] {
        let wire = encode(&read_frame(u64::MAX, keys.iter()));
        assert_eq!(wire, encode(&Frame::Read { id: u64::MAX, keys }));
    }
}

mod row_bytes {
    use super::*;

    #[test]
    fn rows_keep_the_vector_wire_format() {
        for result in [
            Ok(vec![]),
            Ok(vec![None]),
            Ok(vec![Some(vec![])]),
            Ok(vec![Some(vec![255; 300])]),
            Ok(vec![Some(vec![1]), None, Some(vec![2])]),
            Err(crate::error::ApiError::bad_request("short key")),
        ] {
            let wire = encode(&(7u32, 42u64, &result, 9u64));
            assert_eq!(encode(&Frame::Rows { id: 42, result, horizon: 9 }), wire);
        }
    }
}

mod recovery_tests {
    use super::*;
    use crate::repl::Rng;
    use crate::store::{Options, SimDisk};

    #[derive(Default)]
    struct M {
        gated: Option<u64>,
        attempts: RefCell<Vec<u64>>,
    }
    impl Machine for M {
        type Op = ();
        type Reply = ();
        fn eval(&self, _: &(), _: u64) -> (Option<Vec<u8>>, ()) {
            (None, ())
        }
        fn apply(&mut self, _: u64, _: &[u8]) {}
        fn reset(&mut self) {}
    }

    impl Apply for M {
        fn try_apply(&self, _: u32, e: &Entry, _: &mut Vec<Mutation>) -> bool {
            self.attempts.borrow_mut().push(e.rev);
            self.gated != Some(e.rev)
        }
    }

    fn fixture(seed: u64) -> Host<M> {
        open_disk(&SimDisk::new(seed)).unwrap()
    }

    fn state(version: u64, members: &[Vec<NodeId>], topo: Vec<coord::Epoch>) -> ClusterState {
        ClusterState {
            version,
            nodes: [5, 6, 7, 8].into_iter().map(|n| (n, Default::default())).collect(),
            groups: (members.iter())
                .map(|m| coord::Group {
                    members: m.clone(),
                    prev: vec![],
                    new: vec![],
                    leader: 6,
                    bal: 1,
                    home: 0,
                    void: (0, 0),
                    skip: (0, 0),
                    lo: 0,
                })
                .collect(),
            seq: coord::Seq { ep: 1, owner: 0, res: 0 },
            cut: [0; 2],
            topo,
        }
    }

    fn open_disk(disk: &SimDisk) -> io::Result<Host<M>> {
        let o = Options::new(
            |_, b, ops| ops.last().map_or(b.unwrap_or(&[]), |v| v).to_vec(),
            |_, _, _| true,
        );
        let lsm = Rc::new(RefCell::new(Lsm::open(Box::new(disk.clone()), o)?));
        let mut h = Host::new(5, vec![0], lsm, |_| M::default())?;
        h.nonce = 0;
        Ok(h)
    }

    fn deliver(h: &mut Host<M>, st: ClusterState) {
        h.handle(0, 0, Frame::Coord(coord::Msg::State(st))).unwrap();
    }

    #[test]
    fn recovery_pins_only_the_latest_live_slots_and_rejects_holes() -> io::Result<()> {
        let disk = SimDisk::new(74);
        let h = open_disk(&disk)?;
        let meta = |g, gc, len| {
            let m = Meta { gc, len, commit: len, ..Meta::default() };
            Mutation::Put(key(b'm', g, &[]), encode(&m).into())
        };
        let slot = |g, i, rev| (lkey(g, i), encode(&Entry { rev, data: None }).to_vec());
        let mut l = h.lsm.borrow_mut();
        let old = l.cur_wal();
        l.retain = old;
        // Bad encodings below gc and overwritten in the next WAL are not live.
        let log = [(lkey(0, 0), vec![]), (lkey(0, 1), vec![]), slot(0, 2, 12), slot(1, 0, 8)];
        l.write_split(vec![meta(0, 1, 4), meta(1, 0, 1)], &log, vec![Mutation::Delete(vec![0])])?;
        l.barrier()?;
        let new = l.cur_wal();
        let log = [slot(0, 3, 9), slot(1, 0, 10), slot(0, 1, 11), slot(0, 3, 13)];
        l.write_split(vec![], &log, vec![])?;
        l.sync()?;
        drop(l);
        drop(h);
        disk.crash();
        let h = open_disk(&disk)?;
        let revs = |g| h.stored[&g].0.log.v.iter().map(|e| e.rev).collect::<Vec<_>>();
        assert_eq!(revs(0), [11, 12, 13]);
        assert_eq!(revs(1), [10]);
        assert_eq!(h.lsm.borrow().retain, old);
        assert_eq!(h.wals[&old][&0].0, [2..3, 0..0]);
        assert!(!h.wals[&old].contains_key(&1));
        assert_eq!(h.wals[&new][&0].0, [1..2, 3..4]);
        assert_eq!(h.wals[&new][&1].0, [0..1, 0..0]);

        // A slot in the next group cannot fill g0's hole. Once filled, its latest
        // encoding must decode, even if an older copy was valid.
        let mut l = h.lsm.borrow_mut();
        l.write(vec![meta(0, 1, 5)])?;
        l.sync()?;
        let err = open_disk(&disk).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "group 0: log hole");
        l.write_split(vec![], &[slot(0, 4, 14), (lkey(0, 4), vec![])], vec![])?;
        l.sync()?;
        let err = open_disk(&disk).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "group 0: corrupt log entry");
        Ok(())
    }

    #[test]
    fn gated_entry_is_tried_once_per_step_and_pins_its_suffix() -> io::Result<()> {
        let mut h = fixture(7);
        deliver(&mut h, state(1, &[vec![5, 6, 7]], vec![]));
        h.groups.get_mut(&0).unwrap().g.machine.gated = Some(11);
        let ents = (10..13).map(|rev| Entry { rev, data: None }).collect();
        let msg = group::Msg::Accept { bal: 1, from: 0, ents, commit: 3, gc: 0 };
        h.handle(1, 6, Frame::Group(0, msg))?;
        let s = &h.groups[&0];
        assert_eq!(s.g.machine.attempts.take(), [10, 11]);
        assert_eq!((s.applied, s.arev, s.g.pin), (1, 10, 1));
        assert_eq!(stored_applied(&h.lsm.borrow(), 0)?, Some((1, 10)));

        h.groups.get_mut(&0).unwrap().g.machine.gated = None;
        h.tick(2)?;
        let s = &h.groups[&0];
        assert_eq!(s.g.machine.attempts.take(), [11, 12]);
        assert_eq!((s.applied, s.arev, s.g.pin), (3, 12, usize::MAX));
        assert_eq!(stored_applied(&h.lsm.borrow(), 0)?, Some((3, 12)));
        Ok(())
    }

    fn heartbeat_version(acts: &[Act<()>]) -> Option<u64> {
        acts.iter()
            .find_map(|a| match a {
                Action::Send {
                    msg: Frame::Coord(coord::Msg::Heartbeat { version, .. }), ..
                } => Some(version),
                _ => None,
            })
            .copied()
    }

    type FenceMutation = fn(&mut ClusterState);

    /// Reservation-only state versions are accepted and heartbeated, but produce no new floor
    /// WAL records (the actual synced-byte counter, not `Host::unsynced`).
    #[test]
    fn reservation_only_states_skip_floor_writes() {
        let disk = SimDisk::new(11);
        let mut h = open_disk(&disk).unwrap();
        let base = state(3, &[vec![5, 6, 7]], vec![]);
        deliver(&mut h, base.clone());
        h.tick(group::PERIOD).unwrap();
        h.flush().unwrap();
        let synced = h.lsm.borrow().wal_bytes;
        assert_eq!(h.floor, 3);

        for v in 4..=24 {
            let mut st = base.clone();
            st.version = v;
            st.seq.res = v * 100;
            deliver(&mut h, st);
            assert_eq!(h.lsm.borrow().wal_bytes, synced, "v{v} wrote a floor record");
            let acts = {
                h.tick(v * group::PERIOD).unwrap();
                h.flush().unwrap()
            };
            assert_eq!(heartbeat_version(&acts), Some(v), "heartbeat v{v}");
        }
        let st = h.state.as_ref().unwrap();
        assert_eq!((st.version, st.seq.res), (24, 2400));
        assert_eq!(st.groups[0].members, vec![5, 6, 7]);
        assert_eq!(h.floor, 3, "idle versions advanced the memory floor");
        assert_eq!(h.lsm.borrow().wal_bytes, synced, "idle versions advanced the durable floor");

        drop(h);
        disk.crash();
        let h = open_disk(&disk).unwrap();
        assert!(h.state.is_none());
        assert_eq!(h.floor, 3, "durable floor changed by idle versions");
    }

    /// Every field in the floor projection is meaningful; only `version` and `seq.res` are not.
    #[test]
    fn floor_predicate_covers_configuration_not_reservation() {
        let moving = || {
            vec![
                coord::Epoch { e: 1, ranges: vec![(0, 0)] },
                coord::Epoch { e: 2, ranges: vec![(0, 0), (1 << 63, 1)] },
            ]
        };
        let base = state(10, &[vec![5, 6, 7]], moving());
        let mut version = base.clone();
        version.version += 1;
        assert!(!changes_floor(&base, &version), "version is ignored");
        let mut res = base.clone();
        res.seq.res += 100;
        assert!(!changes_floor(&base, &res), "seq.res is ignored");
        let mut both = base.clone();
        both.version += 1;
        both.seq.res += 100;
        assert!(!changes_floor(&base, &both), "version + seq.res");

        let cases: &[(&str, FenceMutation)] = &[
            ("node address", |s| s.nodes.get_mut(&6).unwrap().addr = "other:1".into()),
            ("node nonce", |s| s.nodes.get_mut(&6).unwrap().nonce = 9),
            ("node dead", |s| s.nodes.get_mut(&6).unwrap().dead = true),
            ("node owes", |s| s.nodes.get_mut(&6).unwrap().owes = vec![0]),
            ("node added", |s| {
                s.nodes.insert(9, Default::default());
            }),
            ("node removed", |s| {
                s.nodes.remove(&8);
            }),
            ("group members", |s| s.groups[0].members.push(8)),
            ("group prev", |s| s.groups[0].prev = vec![5, 6]),
            ("group new", |s| s.groups[0].new = vec![8]),
            ("group leader", |s| s.groups[0].leader = 7),
            ("group ballot", |s| s.groups[0].bal += 1),
            ("group home", |s| s.groups[0].home = 3),
            ("topo start", |s| s.topo = vec![coord::Epoch { e: 3, ranges: vec![(0, 0)] }]),
            ("topo old epoch", |s| s.topo[0].e += 1),
            ("topo old ranges", |s| s.topo[0].ranges[0].1 = 1),
            ("topo new ranges", |s| s.topo[1].ranges.push((3 << 62, 2))),
            ("topo prune", |s| {
                s.topo.remove(0);
            }),
            ("seq epoch", |s| s.seq.ep += 1),
            ("seq owner", |s| s.seq.owner = 1),
        ];
        // Same-ballot one-way membership progress is meaningful in both directions (the clear
        // cannot be distinguished by ballot: it must be compared explicitly).
        let mut inflight = base.clone();
        (inflight.groups[0].prev, inflight.groups[0].new) = (vec![5, 6, 7], vec![8]);
        let mut prev_cleared = inflight.clone();
        prev_cleared.groups[0].prev.clear();
        assert!(changes_floor(&inflight, &prev_cleared), "prev clear");
        let mut new_cleared = inflight.clone();
        new_cleared.groups[0].new.clear();
        assert!(changes_floor(&inflight, &new_cleared), "new clear");

        // Interleave each change with idle reservations, then crash and redeliver the stale
        // configuration. Each case starts on its own disk so no other change can mask it.
        for (seed, &(name, mutate)) in cases.iter().enumerate() {
            let mut rng = Rng(seed as u64);
            let disk = SimDisk::new(rng.next_u64());
            let mut h = open_disk(&disk).unwrap();
            deliver(&mut h, base.clone());
            h.tick(group::PERIOD).unwrap();
            h.flush().unwrap();
            assert_eq!(h.floor, 10);
            let before = h.lsm.borrow().wal_bytes;
            let mut next = base.clone();
            for _ in 0..1 + rng.below(8) {
                next.version += 1;
                next.seq.res += 100;
                deliver(&mut h, next.clone());
                h.tick((next.version - 9) * group::PERIOD).unwrap();
                h.flush().unwrap();
                assert_eq!(h.floor, 10, "{name}: idle state raised floor");
                assert_eq!(h.state.as_ref().unwrap().version, next.version);
                assert_eq!(h.lsm.borrow().wal_bytes, before);
            }
            let stale = next.clone();
            next.version += 1;
            mutate(&mut next);
            assert!(changes_floor(&stale, &next), "{name} is ignored");
            deliver(&mut h, next.clone());
            h.tick((next.version - 9) * group::PERIOD).unwrap();
            h.flush().unwrap();
            assert_eq!(h.floor, next.version, "{name} did not fence");
            drop(h);
            disk.crash();
            let mut h = open_disk(&disk).unwrap();
            assert_eq!(h.floor, next.version, "{name} did not survive restart");
            deliver(&mut h, stale);
            assert!(h.state.is_none(), "{name}: accepted stale state");
            deliver(&mut h, next.clone());
            assert_eq!(h.state.as_ref(), Some(&next), "{name}: rejected current state");
        }
    }

    #[test]
    fn corrupt_recovery_fences_fail_closed() -> io::Result<()> {
        let disk = SimDisk::new(18);
        let mut h = open_disk(&disk)?;
        let epoch = coord::Epoch { e: 1, ranges: vec![(0, 0)] };
        deliver(&mut h, state(10, &[vec![5, 6, 7]], vec![epoch]));
        h.flush()?;
        drop(h);
        for k in [key(b'v', u32::MAX, &[]), key(b'x', 0, &[])] {
            for bad in [vec![], vec![0xff], vec![1, 2]] {
                let copy = disk.clone_state();
                let h = open_disk(&copy)?;
                assert!(h.lsm.borrow().get(&k)?.is_some());
                h.lsm.borrow_mut().write(vec![Mutation::Put(k.clone(), bad)])?;
                h.lsm.borrow_mut().sync()?;
                drop(h);
                copy.crash();
                assert_eq!(open_disk(&copy).err().unwrap().kind(), io::ErrorKind::InvalidData);
            }
        }
        Ok(())
    }

    /// The first row alone exceeds the scan budget. Whether it is deleted or kept for a
    /// sibling, the next page must start at its immediate successor, not the next range.
    #[test]
    fn drop_pages_resume_after_oversized_rows() -> io::Result<()> {
        for sibling in [false, true] {
            let mut h = fixture(12);
            let other = if sibling { vec![5, 6, 7] } else { vec![6, 7, 8] };
            deliver(&mut h, state(1, &[vec![5, 6, 7], other.clone()], vec![]));
            let (a, b) = (data_key(0, b"a"), data_key(0, b"a\0"));
            h.lsm.borrow_mut().write(vec![
                Mutation::Put(a.clone(), vec![1; PAGE_BYTES]),
                Mutation::Put(b.clone(), vec![2]),
            ])?;
            deliver(&mut h, state(2, &[vec![6, 7, 8], other], vec![]));
            h.flush()?;
            assert_eq!(h.dropping[0].lo, b);
            assert_eq!(h.lsm.borrow().get(&a)?.is_some(), sibling);
            assert!(h.lsm.borrow().get(&b)?.is_some());
            h.drop_pages(6)?;
            assert!(!h.dropping());
            assert_eq!(h.lsm.borrow().get(&b)?.is_some(), sibling);
        }
        Ok(())
    }

    /// A sibling joins between pages. It may own the object (and its index) in only one
    /// epoch, or own no range at all. Unrouted rows still belong to the removed home group.
    #[test]
    fn drop_pages_follow_accepted_siblings_in_both_epochs() -> io::Result<()> {
        use crate::node::machine::ObjMachine;

        for (old, new) in [(1, 0), (0, 1), (0, 0)] {
            let lsm = fixture(13).lsm;
            let mut h = Host::new(5, vec![0], lsm.clone(), move |g| {
                ObjMachine::new(lsm.clone(), g, Default::default())
            })?;
            h.nonce = 0;
            let epoch = |e, g| coord::Epoch { e, ranges: vec![(0, g)] };
            let remote = vec![6, 7, 8];
            h.config(0, state(1, &[vec![5, 6, 7], remote.clone()], vec![epoch(1, old)]))?;
            let object = data_key(0, b"dwidgets/ns/name");
            let index = data_key(0, b"rwidgets/1");
            let home = data_key(0, b"m");
            let usage = data_key(0, b"u\0\0\0\x01tenant");
            h.lsm.borrow_mut().write(vec![
                Mutation::Put(data_key(0, b"a"), vec![0; PAGE_BYTES]),
                Mutation::Put(object.clone(), vec![1]),
                Mutation::Put(index.clone(), [&[crate::obj::NO_SHARD][..], &object].concat()),
                Mutation::Put(home.clone(), vec![2]),
                Mutation::Put(usage.clone(), vec![3]),
            ])?;
            let away = state(2, &[remote.clone(), remote], vec![epoch(1, old)]);
            h.config(0, away.clone())?;
            h.flush()?;
            assert!(h.lsm.borrow().get(&object)?.is_some());

            let mut joined = away.clone();
            joined.version = 3;
            joined.groups[1].prev = vec![5, 6, 7];
            joined.topo.push(epoch(2, new));
            h.config(0, joined)?;
            h.config(0, away)?; // stale: the sibling still holds its rows
            for _ in 0..6 {
                h.flush()?;
            }
            assert!(!h.dropping());
            let l = h.lsm.borrow();
            for k in [object, index] {
                assert_eq!(l.get(&k)?.is_some(), old == 1 || new == 1, "{old} -> {new}: {k:?}");
            }
            assert_eq!(l.get(&usage)?, Some(vec![3]));
            assert_eq!(l.get(&home)?, None);
            assert_eq!(l.get(&key(b'm', 0, &[]))?, None);
            assert!(l.get(&key(b'm', 1, &[]))?.is_some());
        }
        Ok(())
    }

    #[test]
    fn readd_during_drop_cancels_remaining_pages_after_barrier() -> io::Result<()> {
        let disk = SimDisk::new(14);
        let mut h = open_disk(&disk)?;
        let (gone, first, last) = (data_key(0, b"a"), data_key(0, b"b"), data_key(0, b"c"));
        let seal = key(b'e', 0, &[]);
        deliver(&mut h, state(1, &[vec![5, 6, 7]], vec![]));
        h.lsm.borrow_mut().write(vec![
            Mutation::Put(gone.clone(), vec![1]),
            Mutation::Put(first.clone(), vec![2; PAGE_BYTES]),
            Mutation::Put(last.clone(), vec![3]),
            Mutation::Put(seal.clone(), vec![4]),
        ])?;
        h.flush()?;
        // The drop scan won't see this row. Its unlogged delete must survive a crash.
        h.lsm.borrow_mut().write_split(vec![], &[], vec![Mutation::Delete(gone.clone())])?;
        deliver(&mut h, state(2, &[vec![6, 7, 8]], vec![]));
        assert!(h.lsm.borrow().get(&first)?.is_some());
        h.flush()?;
        assert!(h.dropping());
        assert!(h.lsm.borrow().get(&first)?.is_none());
        let cut = disk.clone_state();
        cut.crash();
        assert_eq!(open_disk(&cut)?.lsm.borrow().get(&gone)?, None);

        let mut back = state(3, &[vec![5, 6, 7]], vec![]);
        back.groups[0].new = vec![5];
        deliver(&mut h, back);
        assert!(!h.dropping());
        h.flush()?;
        let l = h.lsm.borrow();
        assert_eq!(l.get(&last)?, Some(vec![3]));
        assert_eq!(l.get(&seal)?, None);
        assert!(l.get(&key(b's', 0, &[]))?.is_some());
        Ok(())
    }

    #[test]
    fn removal_fails_reads_parked_behind_a_snapshot() -> io::Result<()> {
        fn send(src: &mut Host<M>, dst: &mut Host<M>) -> io::Result<()> {
            for a in src.flush()? {
                if let Action::Send { to, msg } = a
                    && to == dst.id
                {
                    dst.handle(0, src.id, msg)?;
                }
            }
            Ok(())
        }

        let (mut h, mut peer) = (fixture(12), fixture(13));
        peer.id = 6;
        let mut st = state(1, &[vec![5, 6, 7]], vec![]);
        st.groups[0].leader = 5;
        deliver(&mut h, st.clone());
        deliver(&mut peer, st);
        send(&mut h, &mut peer)?; // Prepare
        send(&mut peer, &mut h)?;
        h.flush()?;
        h.handle(0, 0, Frame::Coord(coord::Msg::Ep { req: 1, ep: 1 }))?;
        send(&mut h, &mut peer)?; // Accept
        send(&mut peer, &mut h)?;

        // Serving 7 pauses apply, but 5 and 6 can still confirm the reads.
        h.lsm.borrow_mut().write(vec![Mutation::Put(data_key(0, b"k"), vec![1; h.chunk])])?;
        let req = group::Msg::SnapReq { idx: 0, after: vec![] };
        h.handle(0, 7, Frame::Group(0, req))?;
        h.read(0, 0, 41)?;
        h.read(0, 0, 42)?;
        send(&mut h, &mut peer)?; // Ping
        send(&mut peer, &mut h)?;
        assert_eq!(h.groups[&0].parked_reads, [41, 42]);

        // In prev only, apply stays paused even after the fence expires.
        let mut st = state(2, &[vec![8, 6, 7]], vec![]);
        st.groups[0].bal = 2;
        st.groups[0].prev = vec![5, 6, 7];
        st.groups[0].new = vec![8];
        deliver(&mut h, st.clone());
        h.tick(SNAP_IDLE)?;
        st.version += 1;
        st.groups[0].prev.clear();
        h.config(SNAP_IDLE, st)?;
        let reads = h.flush()?.into_iter().filter_map(|a| match a {
            Action::Done { result: Event::ReadReady { group: 0, ids, ok }, .. } => Some((ids, ok)),
            _ => None,
        });
        assert_eq!(reads.collect::<Vec<_>>(), [(vec![41, 42], false)]);
        Ok(())
    }

    /// A snapshot under way waits for slow chunks: re-asking another member after 40 ms dropped
    /// every late chunk on a busy cluster, and joins never finished. Before the first chunk a
    /// receiver asks around and takes whichever comes first; a source holds its apply fence
    /// briefly for a first chunk, long once the transfer goes on, and not after the last one.
    #[test]
    fn slow_snapshot_chunks_are_waited_for() {
        let p = group::PERIOD;
        let asks = |acts: Vec<Act<()>>| -> Vec<NodeId> {
            let ask = |a: &Act<()>| match a {
                Action::Send { to, msg: Frame::Group(0, group::Msg::SnapReq { .. }) } => Some(*to),
                _ => None,
            };
            acts.iter().filter_map(ask).collect()
        };
        let chunk = |after: &[u8], end: &[u8], last| group::Msg::SnapChunk {
            idx: 3,
            rev: 1,
            after: after.to_vec(),
            kvs: vec![],
            last,
            hz: 0,
            e: 0,
            end: end.to_vec(),
        };
        let mut h = fixture(10);
        let mut st = state(1, &[vec![5, 6, 7]], vec![]);
        st.groups[0].new = vec![5];
        h.handle(0, 0, Frame::Coord(coord::Msg::State(st))).unwrap();
        h.flush().unwrap();
        h.tick(4 * p).unwrap();
        assert_eq!(asks(h.flush().unwrap()), [7], "keep apply running on the leader");
        h.tick(8 * p).unwrap();
        assert_eq!(asks(h.flush().unwrap()), [6], "no other member asked");
        let first = Frame::Group(0, chunk(b"", b"k", false));
        h.handle(9 * p, 7, first).unwrap();
        assert_eq!(asks(h.flush().unwrap()), [7], "late first chunk not taken");
        h.tick(9 * p + SNAP_IDLE - 1).unwrap();
        assert!(asks(h.flush().unwrap()).is_empty(), "asked again under way");
        let last = Frame::Group(0, chunk(b"k", b"k", true));
        h.handle(9 * p + SNAP_IDLE - 1, 7, last).unwrap();
        assert!(h.groups[&0].snap.is_none(), "late chunk not installed");

        let mut h = fixture(11);
        let rows = (0..3).map(|i| Mutation::Put(data_key(0, &[b'k', i]), vec![i; 40]));
        h.lsm.borrow_mut().write(rows.collect()).unwrap();
        let mut st = state(1, &[vec![5, 6, 8]], vec![]);
        st.groups[0].new = vec![8];
        h.handle(0, 0, Frame::Coord(coord::Msg::State(st))).unwrap();
        h.flush().unwrap();
        let ask = |h: &mut Host<M>, now, after| {
            let req = group::Msg::SnapReq { idx: 0, after };
            h.handle(now, 8, Frame::Group(0, req)).unwrap();
            match h.sends.pop() {
                Some(Action::Send {
                    msg: Frame::Group(0, group::Msg::SnapChunk { end, last, .. }),
                    ..
                }) => (end, last),
                _ => panic!("no chunk"),
            }
        };
        let (end, _) = ask(&mut h, 0, vec![]);
        h.tick(20 * p).unwrap();
        assert!(!h.groups[&0].paused(), "fence held for a first chunk");
        let (end, last) = ask(&mut h, 20 * p, end);
        assert!(!last);
        h.tick(20 * p + SNAP_IDLE - 1).unwrap();
        assert!(h.groups[&0].paused(), "fence released under way");
        let (end, last) = ask(&mut h, 20 * p + SNAP_IDLE - 1, end);
        assert!(!last);
        let (_, last) = ask(&mut h, 20 * p + SNAP_IDLE - 1, end);
        assert!(last && !h.groups[&0].paused(), "fence held after all");
    }
}

mod snapshot_tests {
    use super::*;
    use crate::store::{Options, SimDisk};

    /// A short/corrupt stored nonce decodes as 0 ("unknown"), which disables the nonce fence
    /// for this node instead of failing stop.
    #[test]
    fn corrupt_nonce_is_error() {
        let disk = Box::new(SimDisk::new(7));
        let mut l = Lsm::open(disk, Options::new(crate::obj::merge, crate::obj::filter)).unwrap();
        l.write(vec![Mutation::Put(key(b'v', u32::MAX, b"n"), vec![1, 2])]).unwrap();
        assert!(data_nonce(&mut l).is_err(), "corrupt nonce read as {:?}", data_nonce(&mut l));
    }

    /// a corrupt `a g` row (or an I/O error reading it) reads
    /// as "absent", i.e. applied 0, so with gc 0 recovery re-applies the whole log over rows that
    /// already hold it instead of failing stop.
    #[test]
    fn corrupt_applied_row_is_not_absent() {
        let opts = || Options::new(crate::obj::merge, crate::obj::filter);
        let mut l = Lsm::open(Box::new(SimDisk::new(7)), opts()).unwrap();
        l.write(vec![Mutation::Put(key(b'a', 1, &[]), vec![0xff])]).unwrap();
        let empty = Lsm::open(Box::new(SimDisk::new(8)), opts()).unwrap();
        assert!(stored_applied(&l, 1).is_err());
        assert_eq!(stored_applied(&empty, 1).unwrap(), None);
    }
}

mod next_batching_tests {
    use super::*;
    use crate::store::{Options, SimDisk};

    #[derive(Clone)]
    struct Rec(Rc<RefCell<Vec<(u64, u64)>>>);

    impl Machine for Rec {
        type Op = u64;
        type Reply = u64;
        fn eval(&self, op: &u64, rev: u64) -> (Option<Vec<u8>>, u64) {
            self.0.borrow_mut().push((*op, rev));
            (None, *op)
        }
        fn apply(&mut self, _: u64, _: &[u8]) {}
        fn reset(&mut self) {}
    }

    impl Apply for Rec {
        fn try_apply(&self, _: u32, _: &Entry, _: &mut Vec<Mutation>) -> bool {
            true
        }
    }

    fn state() -> ClusterState {
        ClusterState {
            version: 1,
            nodes: [(5, Default::default())].into_iter().collect(),
            groups: vec![coord::Group {
                members: vec![5],
                prev: vec![],
                new: vec![],
                leader: 5,
                bal: 1,
                home: 0,
                void: (0, 0),
                skip: (0, 0),
                lo: 0,
            }],
            seq: coord::Seq { ep: 1, owner: 0, res: 0 },
            cut: [0; 2],
            topo: vec![],
        }
    }

    /// A one-member group made leader through the same Phase-1/Epoch exchange the host uses.
    fn leader_host(seed: u64, hist: Rc<RefCell<Vec<(u64, u64)>>>) -> (Host<Rec>, SimDisk) {
        let o = Options::new(
            |_, b, ops| ops.last().map_or(b.unwrap_or(&[]), |v| v).to_vec(),
            |_, _, _| true,
        );
        leader_host_opts(seed, hist, o)
    }

    fn leader_host_opts(
        seed: u64,
        hist: Rc<RefCell<Vec<(u64, u64)>>>,
        o: Options,
    ) -> (Host<Rec>, SimDisk) {
        let disk = SimDisk::new(seed);
        let lsm = Rc::new(RefCell::new(Lsm::open(Box::new(disk.clone()), o).unwrap()));
        (leader_on(lsm, hist), disk)
    }

    fn leader_on(lsm: Rc<RefCell<Lsm>>, hist: Rc<RefCell<Vec<(u64, u64)>>>) -> Host<Rec> {
        let mut h = Host::new(5, vec![0], lsm, move |_| Rec(hist.clone())).unwrap();
        h.nonce = 0;
        h.handle(0, 0, Frame::Coord(coord::Msg::State(state()))).unwrap();
        h.flush().unwrap();
        // Host request for Position/Epoch encodes the group; the group's own request is 1.
        h.handle(0, 0, Frame::Coord(coord::Msg::Ep { req: 1, ep: 1 })).unwrap();
        h.flush().unwrap();
        assert!(h.groups[&0].g.is_leader());
        h.early.clear();
        h.sends.clear();
        h.outs.clear();
        h
    }

    fn nexts(acts: &[Act<u64>]) -> Vec<(u32, u64, u64, u32)> {
        acts.iter()
            .filter_map(|a| match a {
                Action::Send {
                    msg: Frame::Coord(coord::Msg::Next { group, bal, req, n }), ..
                } => Some((*group, *bal, *req, *n)),
                _ => None,
            })
            .collect()
    }

    fn replies(acts: &[Act<u64>]) -> Vec<(u64, u64)> {
        acts.iter()
            .filter_map(|a| match a {
                Action::Done { id, result: Event::Reply(Ok(v)) } => Some((*id, *v)),
                _ => None,
            })
            .collect()
    }

    fn failures(acts: &[Act<u64>]) -> Vec<u64> {
        acts.iter()
            .filter_map(|a| match a {
                Action::Done { id, result: Event::Reply(Err(_)) } => Some(*id),
                _ => None,
            })
            .collect()
    }

    fn grant(h: &mut Host<Rec>, bal: u64, req: u64, first: u64, n: u32) {
        let m =
            Frame::Coord(coord::Msg::Grant { group: 0, bal, req, ep: 1, first, n, cut: [0; 2] });
        h.handle(0, 0, m).unwrap();
    }

    fn submit(h: &mut Host<Rec>, ids: impl IntoIterator<Item = u64>) {
        for id in ids {
            h.submit(0, 0, id, 100 + id).unwrap();
        }
    }

    fn queued_reply(h: &Host<Rec>) -> bool {
        [&h.early, &h.sends, &h.outs]
            .iter()
            .any(|q| q.iter().any(|a| matches!(a, Action::Done { result: Event::Reply(_), .. })))
    }

    #[test]
    fn read_ping_covers_only_reads_before_first_release() -> io::Result<()> {
        use group::Msg::{Accepted, Ping, Pong};
        let pings = |acts: &[Act<u64>]| {
            acts.iter()
                .filter_map(|a| match a {
                    Action::Send { to: 6, msg: Frame::Group(0, Ping { id, .. }) } => Some(*id),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let pong = |id| Frame::Group(0, Pong { bal: 1, id, w: false });
        let ready = |acts: Vec<Act<u64>>| {
            let [Action::Done { result: Event::ReadReady { group: 0, ids, ok: true }, .. }] =
                &acts[..]
            else {
                panic!("{acts:?}")
            };
            ids.clone()
        };
        for (early, ids) in [(true, vec![1, 2]), (false, vec![1, 2]), (true, vec![1])] {
            let (mut h, _) = leader_host(11, Default::default());
            h.groups.get_mut(&0).unwrap().g.members = vec![5, 6, 7];
            let ack = Accepted { bal: 1, len: 0, applied: 0, w: false, gc: 0 };
            h.handle(0, 6, Frame::Group(0, ack))?;
            for &id in &ids {
                h.read(0, 0, id)?;
            }
            let acts = if early { h.early() } else { h.sync()? };
            let [first] = pings(&acts)[..] else { panic!() };
            assert!(h.sync()?.is_empty());

            // Same clock value, but the Ping has left. Even a queued retry cannot cover 3.
            h.read(0, 0, 3)?;
            let t = group::PERIOD;
            h.tick(t)?;
            assert!(pings(&h.sync()?).contains(&first));
            h.handle(t, 6, pong(first))?;
            // That Pong started the next round, still queued when 4 arrives.
            h.read(t, 0, 4)?;
            let [second] = pings(&h.early())[..] else { panic!() };
            assert_ne!(first, second);
            assert_eq!(ready(h.sync()?), ids);
            h.handle(t, 7, pong(first))?;
            assert!(h.sync()?.is_empty());
            h.handle(t, 6, pong(second))?;
            assert_eq!(ready(h.sync()?), [3, 4]);
        }
        Ok(())
    }

    #[test]
    fn cell_barriers_and_idle_log_copy() -> io::Result<()> {
        let disk = SimDisk::new(9);
        let open = || -> io::Result<_> {
            let mut opts = Options::new(|_, _, _| unreachable!(), |_, _, _| true);
            opts.memtable_bytes = 4096;
            let mut l = Lsm::open(Box::new(disk.clone()), opts)?;
            l.cells(2);
            Ok(Rc::new(RefCell::new(l)))
        };
        let l = open()?;
        let [mut a, mut b] = [0, 1].map(|c| {
            l.borrow_mut().select(c);
            leader_on(l.clone(), Default::default())
        });
        let nonces = [0, 1].map(|c| {
            l.borrow_mut().select(c);
            data_nonce(&mut l.borrow_mut()).unwrap()
        });
        assert_ne!(nonces[0], nonces[1]);
        let append = |h: &mut Host<Rec>, rev| {
            submit(h, [rev]);
            let req = nexts(&h.early())[0].2;
            grant(h, 1, req, rev, 1);
        };
        l.borrow_mut().select(0);
        let old = l.borrow().cur_wal();
        append(&mut a, 10);
        let Flush::Pending(cut) = a.prepare_sync()? else { panic!("vote released early") };
        assert_eq!(a.group(0).unwrap().synced, 0);
        // A cell with no prior pins must protect its first append even before its own sync.
        l.borrow_mut().select(1);
        l.borrow_mut().write_lazy(vec![], vec![Mutation::Delete(vec![0])])?;
        b.barrier()?;
        assert!(l.borrow().wal_size(old) > 0);
        l.borrow_mut().select(0);
        // The other host sealed and synced our WAL. Completion applies into the new one.
        assert_eq!(a.group(0).unwrap().synced, 0);
        assert_eq!(replies(&a.finish_sync(cut)?), [(10, 110)]);
        a.observe_installs();
        assert_eq!((a.dapplied(0), a.groups[&0].applied), (0, 1));
        l.borrow_mut().select(1);
        b.barrier()?;
        l.borrow_mut().select(0);
        append(&mut a, 11); // newer than the freeze a has not observed yet
        a.sync()?;
        a.maintain()?;
        assert_eq!((a.dapplied(0), a.groups[&0].applied), (1, 2));

        l.borrow_mut().select(1);
        append(&mut b, 40);
        b.sync()?;
        b.tick(group::PERIOD)?; // lazy commit due, before the barrier enables log GC
        l.borrow_mut().write(vec![Mutation::Put(vec![0], vec![0; 8192])])?;
        b.barrier()?;
        assert_eq!(b.dapplied(0), 1);
        l.borrow_mut().select(0);
        a.maintain()?;
        assert_eq!(a.dapplied(0), 2);
        assert!(!l.borrow().urgent());
        // Idle: only peer traffic made the pin old enough to copy. Finish both hosts
        // against one cut; the copy made while resuming A isn't covered by B's cut.
        let Flush::Pending(ca) = a.prepare_sync()? else { panic!("idle pin") };
        l.borrow_mut().select(1);
        let Flush::Pending(cb) = b.prepare_sync()? else { panic!("lazy commit due") };
        l.borrow_mut().sync()?;
        l.borrow_mut().select(0);
        a.finish_sync(ca)?;
        assert!(l.borrow().urgent());
        l.borrow_mut().select(1);
        b.finish_sync(cb)?;
        assert!(l.borrow().urgent());
        b.maintain()?;
        assert!(l.borrow().wal_size(old) > 0, "copy is still buffered");
        b.sync()?;
        assert!(!l.borrow().urgent(), "one copy cannot fund another cell's copy");
        l.borrow_mut().select(0);
        a.sync()?;
        a.maintain()?;
        assert_eq!(l.borrow().wal_size(old), 0);
        drop((a, b, l));
        disk.crash();

        let l = open()?;
        for (c, revs) in [(1, vec![40]), (0, vec![10, 11])] {
            l.borrow_mut().select(c);
            let h = Host::new(5, vec![0], l.clone(), |_| Rec(Default::default()))?;
            assert_eq!(h.nonce, nonces[c as usize]);
            let (acc, applied, _, _) = &h.stored[&0];
            assert_eq!(*applied, revs.len());
            assert_eq!(acc.log.v.iter().map(|e| e.rev).collect::<Vec<_>>(), revs);
        }
        Ok(())
    }

    /// The core's log budget is shared by groups with logs, so many groups cannot each retain
    /// one group's former cap.
    #[test]
    fn log_cap_is_shared_by_groups_with_logs() {
        let hist = Rc::new(RefCell::new(vec![]));
        let (mut h, _) = leader_host(1, hist.clone());
        let budget = LOG_CAP * h.max_lag + 2 * h.lsm.borrow().memtable_bytes();
        let entry = || group::Entry { rev: 1, data: Some(bytes::Bytes::from(vec![0; 16])) };
        h.groups.get_mut(&0).unwrap().g.acc.log.v.push_back(entry());
        assert_eq!(h.cap(), budget);
        let mut g = Group::new(5, vec![5], Acceptor::default(), Rec(hist), 0);
        g.acc.log.v.push_back(entry());
        h.groups.insert(
            1,
            Slot {
                g,
                home: 0,
                applied: 0,
                arev: 0,
                bar: false,
                fence: None,
                snap: None,
                parked_reads: vec![],
                cfg: (NO_OWNER, 0),
                lost: false,
                abandon: None,
                poll: None,
                bytes: 0,
                warned: 0,
                inst: 0,
                dead: false,
                alive_at: None,
            },
        );
        h.groups.get_mut(&0).unwrap().bytes = budget / 2;
        h.groups.get_mut(&1).unwrap().bytes = budget / 2;
        assert_eq!(h.cap(), budget / 2);
        h.share = h.cap();
        assert!(!h.full(1));
        h.groups.get_mut(&1).unwrap().bytes = budget / 2 + 1;
        assert!(h.full(1));
    }

    /// Copying the rest of a pin cannot release a rewrite below the copied prefix.
    #[test]
    fn partial_copy_series_keeps_rewritten_wals_pinned() {
        let hist = Rc::new(RefCell::new(vec![]));
        let mut o = Options::new(
            |_, b, ops| ops.last().map_or(b.unwrap_or(&[]), |v| v).to_vec(),
            |_, _, _| true,
        );
        o.memtable_bytes = 32 << 10;
        let (mut h, _) = leader_host_opts(1, hist, o);
        let old = h.lsm.borrow().cur_wal();
        h.lsm.borrow_mut().retain = old;
        // The oldest pin alone is below threshold; the WAL between the pin
        // and the memtable has no live slots but still takes space.
        h.lsm.borrow_mut().write_lazy(vec![], vec![Mutation::Delete(vec![1])]).unwrap();
        h.lsm.borrow_mut().barrier().unwrap();
        let roll = |l: &mut Lsm| {
            l.write_lazy(
                vec![Mutation::Put(vec![0], vec![0; 40 << 10])],
                vec![Mutation::Delete(vec![1])],
            )
            .unwrap();
            l.barrier().unwrap();
            l.cur_wal()
        };
        let newer = roll(&mut h.lsm.borrow_mut());
        let entry = || group::Entry { rev: 1, data: Some(bytes::Bytes::from(vec![0; 256])) };
        let log = &mut h.groups.get_mut(&0).unwrap().g.acc.log;
        log.v.clear();
        log.v.extend((0..120).map(|_| entry()));
        log.gc = 0;
        h.wals.clear();
        h.wals.entry(old).or_default().entry(0).or_default().add(0..100);
        h.copy_forward().unwrap();
        let start = h.wals[&old][&0].0[0].start;
        assert!((1..100).contains(&start));
        h.wals.get_mut(&newer).unwrap().entry(0).or_default().add(0..120);
        let cur = roll(&mut h.lsm.borrow_mut());
        h.copy_forward().unwrap();
        assert!(h.wals[&old][&0].0.iter().all(Range::is_empty));
        assert_eq!(h.wals[&newer][&0].0[0], 0..120);
        assert_eq!(h.wals[&cur][&0].0[0], start..100);
    }

    /// A full log whose GC is held by durable applied state stays full: rejected writes make
    /// no memtable rows to trigger the freeze. The tick's barrier breaks the cycle.
    #[test]
    fn full_log_barrier_releases_dapplied_gc() {
        let hist = Rc::new(RefCell::new(vec![]));
        let (mut h, _) = leader_host(1, hist);
        h.max_lag = 0;
        h.share = h.cap();
        submit(&mut h, [1]);
        let acts = h.early();
        let req = nexts(&acts).last().map(|x| x.2).expect("next request");
        grant(&mut h, 1, req, 1, 1);
        h.flush().unwrap();
        let cap = h.cap();
        let s = h.groups.get_mut(&0).unwrap();
        assert_eq!(s.applied, 1);
        s.g.dapplied = 0;
        s.bytes = cap + 1;
        assert!(h.full(0));
        h.tick(1000).unwrap();
        assert_eq!(h.groups[&0].g.dapplied, 1, "barrier did not run");
        h.tick(1050).unwrap();
        assert_eq!(h.groups[&0].g.acc.log.gc, 1, "log was not trimmed");
    }

    /// Enumerate every cut between the first Next and late submissions, with and
    /// without an intervening flush. Each grant can release only its own prefix.
    #[test]
    fn grant_histories() {
        for cut in 1..=5 {
            for chunk in 1..=5 {
                for flush in [false, true] {
                    let hist = Rc::new(RefCell::new(vec![]));
                    let (mut h, _) = leader_host(1, hist.clone());
                    submit(&mut h, 0..cut);
                    let mut acts = h.flush().unwrap();
                    assert!(replies(&acts).is_empty() && hist.borrow().is_empty());
                    submit(&mut h, cut..5);
                    if flush {
                        assert!(h.flush().unwrap().is_empty());
                    }
                    let mut done = 0;
                    while done < 5 {
                        let ns = nexts(&acts);
                        let &[(g, bal, req, n)] = ns.as_slice() else {
                            panic!("expected one Next: {ns:?}")
                        };
                        let want = if done == 0 { cut } else { 5 - done };
                        assert_eq!((g, bal, u64::from(n)), (0, 1, want));
                        assert_eq!(h.groups[&0].g.next_want(), Some(want));
                        assert!(req < 1 << REQ_SHIFT);
                        let take = n.min(chunk);
                        grant(&mut h, bal, req, 10 + done, take);
                        acts = h.flush().unwrap();
                        let start = done;
                        done += u64::from(take);
                        assert_eq!(
                            replies(&acts),
                            (start..done).map(|i| (i, 100 + i)).collect::<Vec<_>>()
                        );
                        assert_eq!(
                            *hist.borrow(),
                            (0..done).map(|i| (100 + i, 10 + i)).collect::<Vec<_>>()
                        );
                        assert_eq!(h.groups[&0].g.acc.log.len(), done as usize);
                    }
                    assert!(nexts(&acts).is_empty());
                }
            }
        }
    }

    /// A queued Next frame is not widened after a step-down: the stale frame keeps its old n,
    /// the live want is gone, and the queued ops fail as before. (The group test covers the
    /// queue timeout, which clears the same live Next.)
    #[test]
    fn stale_stepdown_not_widened() {
        let hist = Rc::new(RefCell::new(vec![]));
        let (mut h, _) = leader_host(5, hist);
        submit(&mut h, 0..2);
        let acts = h.groups.get_mut(&0).unwrap().g.on_config(0, 1, 2);
        h.run(0, acts).unwrap();
        assert_eq!(h.groups[&0].g.next_want(), None);
        let acts = h.flush().unwrap();
        let ns = nexts(&acts);
        assert_eq!(ns.len(), 1, "queued stale Next missing: {ns:?}");
        assert_eq!(ns[0].3, 1, "stale Next widened after step-down");
        let mut failed = failures(&acts);
        failed.sort_unstable();
        assert_eq!(failed, vec![0, 1]);
    }

    /// A failed sync releases no action or reply; the grant becomes visible only after a later
    /// durable sync.
    #[test]
    fn failed_sync_releases_no_reply() {
        let hist = Rc::new(RefCell::new(vec![]));
        let (mut h, disk) = leader_host(7, hist.clone());
        submit(&mut h, 0..2);
        let (_, bal, req, n) = nexts(&h.flush().unwrap())[0];
        grant(&mut h, bal, req, 10, n);
        assert!(!queued_reply(&h), "reply before sync");
        assert_eq!(h.groups[&0].g.acc.commit, 0);
        disk.fail(1000, false);
        assert!(h.flush().is_err(), "failed sync accepted");
        assert!(!queued_reply(&h), "reply after failed sync");
        assert_eq!(h.groups[&0].g.acc.commit, 0);
        disk.fail(0, false);
        let acts = h.flush().unwrap();
        assert_eq!(replies(&acts), vec![(0, 100), (1, 101)]);
        assert_eq!(h.groups[&0].g.acc.commit, 2);
        assert_eq!(*hist.borrow(), vec![(100, 10), (101, 11)]);
    }
}
