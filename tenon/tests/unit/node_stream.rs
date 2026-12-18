use super::*;

impl Payload for () {
    fn data(&self) -> &[u8] {
        &[]
    }
}

impl Payload for u64 {
    fn data(&self) -> &[u8] {
        &[]
    }
}

impl<E: Payload> Merger<E> {
    pub fn debug(&self) -> String {
        let g =
            self.gs.iter().map(|g| (g.start, g.wm, g.seen, g.sid, g.frame_at, g.adv_at, g.q.len()));
        format!("{:?}", g.collect::<Vec<_>>())
    }
}

#[test]
fn compiled_scopes_filter_fleet_replay_and_live_but_keep_private_and_cache() {
    use crate::obj::{self, TenantAccess::*};
    use bytes::Bytes;
    let effect = |typ: &str, ns: &str, rev, access, deleted| {
        let key = obj::data_key(typ, ns, "a");
        let rec = obj::Record {
            access,
            rev,
            create_rev: 1,
            pairs: vec![],
            since: 1,
            chain: 0,
            data: if deleted {
                obj::Data::Tombstone
            } else {
                obj::Data::Full(obj::Obj::new(serde_json::json!({})))
            },
        };
        let new = obj::encode_record(&rec);
        let old: Option<&serde_bytes::Bytes> = None;
        let data = crate::repl::encode(&(
            rev,
            serde_bytes::Bytes::new(&key),
            old,
            serde_bytes::Bytes::new(&new),
        ));
        (format!("{typ}/{ns}"), rev, data)
    };
    let cache = format!("{}!c", obj::TRD_TYPE);
    let batch = vec![
        effect("x.io/items!a", "ns", 1, Local, false),
        effect("x.io/items!a", "ns", 2, CreateOnly, false),
        effect("x.io/items!b", "ns", 3, Local, false),
        effect("x.io/items!a", "other", 4, Managed, false),
        effect("x.io/items!a", "ns", 5, PlatformOnly, true),
        effect("x.io/items!a", "ns", 6, Local, true),
        effect(&cache, "", 7, Local, false),
        effect("x.io/items", "ns", 8, Managed, false),
        effect("x.io/items!bb", "ns", 9, Local, false),
    ];
    let typ = format!("{},x.io/items!/ns,x.io/items!b", obj::TRD_TYPE);
    let mut subs = Subs::<u32>::default();
    let sub = |sid| Sub { sid, g: 0, typ: typ.clone(), from: Some(0), n: 1 };
    let replay = |from, scopes: &Scopes| {
        let wanted = batch.iter().filter(|e| e.1 > from && scopes.matches(&e.0, &e.2));
        Some(wanted.map(|e| (e.1, e.2.clone())).collect())
    };
    let first = subs.sub(0, 1, sub(1), 9, replay).unwrap();
    subs.sub(0, 2, sub(2), 0, |_, _| Some(Vec::<(u64, Bytes)>::new())).unwrap();
    let out = subs.on_committed(1, 0, &batch, |_| 9);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, 2);
    assert!(Arc::ptr_eq(&first.typ, &out[0].1.typ));
    assert_eq!(first.events, out[0].1.events);
    assert_eq!(first.events.iter().map(|e| e.0).collect::<Vec<_>>(), [2, 3, 5, 7]);
}

#[test]
fn replay_reuses_large_scope_sets_on_resubscribe_and_across_groups() {
    let mut subs = Subs::default();
    let typ = (0..512).map(|n| format!("x.io/items!t{n}/ns")).collect::<Vec<_>>().join(",");
    let names = ["x.io/items!t511/ns", "x.io/items!t1/no", "x.io/items!t10/ns", "x.io/other!t1/ns"];
    let expected: Vec<_> = names.iter().copied().filter(|t| wants(&typ, t)).collect();
    let mut shared = None;
    for (sid, g) in [(1, 0), (2, 0), (3, 1)] {
        let s = Sub { sid, g, typ: typ.clone(), from: Some(0), n: 2 };
        let frame = subs
            .sub::<()>(0, 1, s, 0, |_, scopes| {
                if let Some(old) = &shared {
                    assert!(std::ptr::eq(Arc::as_ref(old), scopes));
                }
                let got: Vec<_> =
                    names.iter().copied().filter(|t| scopes.matches(t, &[])).collect();
                assert_eq!(got, expected);
                Some(vec![])
            })
            .unwrap();
        let live = &subs.subs.last().unwrap().scopes;
        assert!(Arc::ptr_eq(&frame.typ, &live.typ));
        shared = Some(live.clone());
    }
}

#[test]
fn stalled_merger_bounds_payload_bytes_across_groups() {
    let (mut m, _) = Merger::<bytes::Bytes>::new("a", 3, 0, 0);
    let payload = bytes::Bytes::from(vec![0; 1 << 20]);
    for g in 0..3 {
        let n = QUEUED_BYTES / payload.len() / 3 + 1;
        let frame = Events {
            sid: m.sid(g).unwrap(),
            g,
            typ: "a".into(),
            start: Some(0),
            prev: 0,
            events: (1..=n as u64).map(|r| (3 * r + u64::from(g), payload.clone())).collect(),
            wm: 0,
        };
        let out = m.on_events(1, frame);
        assert_eq!(out.contains(&Out::Lagged), g == 2);
    }
    assert_eq!(m.bytes, 0);
    assert!(m.gs.iter().all(|g| g.q.is_empty()));
}

#[test]
fn kmerge_paged_equals_sorted() {
    let groups: Vec<Vec<u64>> =
        vec![(1..50).map(|i| i * 3).collect(), (0..7).map(|i| i * 9 + 1).collect(), vec![2, 5]];
    let mut cur = [0u64; 3];
    let mut got = vec![];
    let mut live = [true; 3];
    while live.iter().any(|l| *l) {
        let pages: Vec<_> = (0..3)
            .map(|g| {
                if !live[g] {
                    return (vec![], false);
                }
                let p: Vec<_> =
                    groups[g].iter().filter(|r| **r > cur[g]).take(4).map(|r| (*r, ())).collect();
                (p.clone(), p.len() == 4)
            })
            .collect();
        let (o, b, refill) = kmerge(pages);
        got.extend(o.into_iter().map(|e| e.0));
        match b {
            None => break,
            Some(b) => (0..3).for_each(|g| (live[g], cur[g]) = (live[g] && refill[g], b)),
        }
    }
    let mut want: Vec<u64> = groups.concat();
    want.sort();
    assert_eq!(got, want);
}

/// A peer re-subscribing with fresh sids keeps one sub per (group, type).
#[test]
fn subs_capped_per_peer_group() {
    let mut subs = Subs::<u32>::default();
    for sid in 0..100 {
        let s = Sub { sid, g: 3, typ: "t".into(), from: None, n: 1 };
        let _ = subs.sub(0, 7, s, 0, |_, _| Some(Vec::<(u64, ())>::new()));
    }
    assert_eq!(subs.subs.len(), 1);
    assert_eq!(subs.subs[0].sid, 99);
}

#[test]
fn remote_cache_miss_scans_the_batch_once() {
    struct Record(std::cell::Cell<usize>);
    impl AsRef<str> for Record {
        fn as_ref(&self) -> &str {
            self.0.set(self.0.get() + 1);
            "records/ns"
        }
    }
    let mut subs = Subs::<u32>::default();
    for dest in 0..96 {
        let typ = crate::api::CACHE_TYPES[dest as usize % 2].to_owned();
        let s = Sub { sid: 1, g: 0, typ, from: None, n: 1 };
        subs.sub(0, dest, s, 0, |_, _| Some(Vec::<(u64, ())>::new())).unwrap();
    }
    let batch = [(Record(0.into()), 1, ()), (Record(0.into()), 2, ())];
    assert!(subs.on_committed(1, 0, &batch, |_| 2).is_empty());
    assert!(batch.iter().all(|(t, _, _)| t.0.get() == 1));

    let hit = format!("{}/ns", crate::api::CACHE_TYPES[1]);
    let out = subs.on_committed(2, 0, &[("records/ns", 3, ()), (&hit, 4, ())], |_| 4);
    assert_eq!(out.len(), 48);
    assert!(out.iter().all(|(to, e)| to % 2 == 1 && e.prev == 0 && e.events == [(4, ())]));
}

#[test]
fn large_cache_paces_only_consecutive_remote_progress() {
    let mut subs = Subs::<u32> { local: Some(3), ..Default::default() };
    let cache = crate::api::CACHE_TYPES.join(",");
    for (dest, n) in [(1, 512), (2, 512), (3, 512), (4, 510), (5, 511)] {
        let typ = if dest == 2 { format!("{cache},other") } else { cache.clone() };
        let s = Sub { sid: 1, g: 0, typ, from: None, n };
        let start = subs.sub::<()>(0, dest, s, 0, |_, _| Some(vec![])).unwrap();
        assert_eq!(start.start, Some(0));
    }
    let tick = |subs: &mut Subs<u32>, i, rev| {
        let out = subs.tick::<()>(i * PERIOD, 10 * PERIOD, |_, n| if n < 511 { 0 } else { rev });
        out.into_iter().map(|(to, e)| (to, e.prev, e.wm)).collect::<Vec<_>>()
    };
    // First progress, even on an odd tick; n=510 is held across the split.
    assert_eq!(tick(&mut subs, 1, 1), [(1, 0, 1), (2, 0, 1), (3, 0, 1), (5, 0, 1)]);
    assert_eq!(tick(&mut subs, 2, 2).len(), 4);
    assert_eq!(tick(&mut subs, 3, 3), [(2, 2, 3), (3, 2, 3), (5, 2, 3)]);
    let event = (crate::api::CACHE_TYPES[0], 4, ());
    let out = subs.on_committed(4 * PERIOD, 0, &[event], |_| 4);
    assert_eq!(out.len(), 5);
    assert!(out.iter().all(|(_, e)| e.events == [(4, ())]));
    assert_eq!(out[0].1.prev, 2);
    assert_eq!(tick(&mut subs, 5, 5).len(), 4);
    assert_eq!(tick(&mut subs, 10, 5).len(), 5);
    assert_eq!(tick(&mut subs, 11, 6).len(), 4);
}

#[test]
fn cache_watermarks_coalesce_without_delaying_events_or_other_watches() {
    let mut subs = Subs::<u32> { local: Some(3), ..Default::default() };
    let cache = crate::api::CACHE_TYPES.join(",");
    for (dest, typ) in [(1, cache.clone()), (2, format!("{cache},other")), (3, cache)] {
        let s = Sub { sid: 1, g: 0, typ, from: None, n: 1 };
        subs.sub(0, dest, s, 0, |_, _| Some(Vec::<(u64, ())>::new())).unwrap();
    }
    for rev in 1..PERIOD {
        let out = subs.on_committed(rev, 0, &[("records", rev, ())], |_| rev);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|(to, e)| *to != 1 && e.wm == rev));
    }
    let out = subs.tick::<()>(PERIOD, 10 * PERIOD, |_, _| PERIOD - 1);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].0, out[0].1.prev, out[0].1.wm), (1, 0, PERIOD - 1));
    let event = (crate::api::CACHE_TYPES[0], PERIOD, ());
    let out = subs.on_committed(PERIOD, 0, &[event], |_| PERIOD);
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|(_, e)| e.prev == PERIOD - 1 && e.events == [(PERIOD, ())]));
}

/// Bug 201: a replaced source resumes after `seen` (events past the watermark already
/// queued), not at the watermark. Dedup by `seen` masks the replay; the cost is re-sent
/// events and a needless Gone/restart if the source's log no longer reaches the watermark.
#[test]
fn resub_resumes_from_seen() {
    let run = |b| {
        crate::repl::BUG.with(|x| x.set(b));
        let (mut m, out) = Merger::<()>::new("a", 1, 0, 0);
        let Out::Sub { sub, .. } = &out[0] else { panic!() };
        let e = Events {
            sid: sub.sid,
            g: 0,
            typ: "a".into(),
            start: Some(1),
            prev: 1,
            events: vec![(7, ())],
            wm: 5,
        };
        m.on_events(1, e);
        let from = m.replace(0, false, 2).into_iter().find_map(|o| match o {
            Out::Sub { sub, .. } => Some(sub.from),
            _ => None,
        });
        crate::repl::BUG.with(|x| x.set(0));
        from
    };
    assert_eq!(run(0), Some(Some(7)));
    assert_eq!(run(201), Some(Some(5)), "bug 201 not caught");
}

/// Bug 117: a Gone restart re-subscribes every group at its leader, not only the gone one:
/// a lagging replica of another group would stall it and Gone again, forever (seed 8408).
#[test]
fn gone_restarts_all_at_leaders() {
    let run = |b| {
        crate::repl::BUG.with(|x| x.set(b));
        let (mut m, _) = Merger::<()>::new("a", 3, 0, 0);
        let gone = Gone { sid: m.sid(1).unwrap(), g: 1, typ: "a".into() };
        let out = m.on_gone(1, gone);
        crate::repl::BUG.with(|x| x.set(0));
        let l = out.iter().filter_map(|o| match o {
            Out::Sub { leader, .. } => Some(*leader),
            _ => None,
        });
        l.collect::<Vec<_>>()
    };
    assert_eq!(run(0), [true; 3]);
    assert_ne!(run(117), [true; 3], "bug 117 not caught");
}

/// a frame of the current sid but another scope (a restarted node's sid collision) is
/// not this sub's stream. Bug 89: accepted.
#[test]
fn frame_of_other_scope_ignored() {
    for b in [0, 89] {
        crate::repl::BUG.with(|x| x.set(b));
        let (mut m, out) = Merger::<()>::new("t", 1, 0, 0);
        let Some(Out::Sub { sub, .. }) = out.into_iter().next() else { panic!() };
        let e = Events {
            sid: sub.sid,
            g: 0,
            typ: "u".into(),
            start: Some(0),
            prev: 0,
            events: vec![],
            wm: 5,
        };
        let _ = m.on_events(1, e);
        crate::repl::BUG.with(|x| x.set(0));
        assert_eq!(m.ready, b == 89, "bug {b}");
    }
}

/// A group's queue past MAX_Q while another group stalls -> Lagged + resubscribe.
#[test]
fn merger_queue_bounded() {
    let (mut m, out) = Merger::<()>::new("t", 2, 0, 0);
    let sids: Vec<u64> = out
        .iter()
        .filter_map(|o| match o {
            Out::Sub { sub, .. } => Some(sub.sid),
            _ => None,
        })
        .collect();
    let ev = |sid, g, start, events: Vec<(u64, ())>, wm| Events {
        sid,
        g,
        typ: "t".into(),
        start,
        prev: start.unwrap_or(0),
        events,
        wm,
    };
    let _ = m.on_events(1, ev(sids[1], 1, Some(0), vec![], 0));
    let _ = m.on_events(1, ev(sids[0], 0, Some(0), vec![], 0));
    let (mut lagged, mut unsub) = (false, false);
    for i in 0..(MAX_Q as u64 / 1024 + 2) {
        // A kept source the overflowing frame retires must still be Unsubbed.
        m.gs[0].old = Some(77);
        let evs = (1..=1024).map(|r| (i * 1024 + r, ())).collect();
        let out = m.on_events(2, ev(sids[0], 0, None, evs, 0));
        if out.iter().any(|o| matches!(o, Out::Lagged)) {
            lagged = true;
            unsub = out.contains(&Out::Unsub(Unsub { sid: 77 }));
            break;
        }
    }
    assert!(lagged && unsub);
    assert!(m.gs[0].q.len() <= MAX_Q);
}

/// While a leader probe is in flight the kept replica can fill the queue. The
/// leader's overlapping replay must release that backlog without forcing a rescan.
#[test]
fn probe_replay_does_not_count_queued_events_twice() {
    let (mut m, _) = Merger::<()>::new("t", 1, 0, 0);
    let old = m.sid(0).unwrap();
    let frame =
        |sid, start, events, wm| Events { sid, g: 0, typ: "t".into(), start, prev: 0, events, wm };
    m.on_events(1, frame(old, Some(0), vec![], 0));
    m.probe(0, 2);
    // A delayed tick from a previous incarnation can reuse even the kept sid.
    let probe = m.sid(0).unwrap();
    m.on_gone(3, Gone { sid: probe, g: 0, typ: "other".into() });
    assert_eq!(m.sid(0), Some(probe));
    let stale = Events { typ: "other".into(), ..frame(old, None, vec![], 42) };
    assert!(m.on_events(3, stale).is_empty());
    assert_eq!(m.w, 0);
    let last = MAX_Q as u64;
    let events: Vec<_> = (1..=last).map(|r| (r, ())).collect();
    assert!(m.on_events(3, frame(old, None, events.clone(), 0)).is_empty());
    let out = m.on_events(4, frame(m.sid(0).unwrap(), Some(0), events.clone(), last));
    assert!(matches!(&out[..], [Out::Unsub(_), Out::Publish { events: got, wm }]
        if got == &events && *wm == last));
}

/// A source whose first answer takes longer than the silence limit (a loaded peer) must
/// still start: re-subscribing at the same pace forever drops every answer as stale.
#[test]
fn slow_source_still_starts() {
    assert!(slow_source_starts(400));
    assert!(slow_source_starts(800), "leader probe preempted the longer retry window");
    crate::repl::BUG.with(|x| x.set(205));
    let caught = !slow_source_starts(400);
    crate::repl::BUG.with(|x| x.set(0));
    assert!(caught, "bug 205 not caught");
}

fn slow_source_starts(delay: u64) -> bool {
    let (mut m, out) = Merger::<()>::new("t", 1, 0, 0);
    let mut pending: Vec<(u64, u64)> = vec![];
    let sub_sid = |o: &Out<()>| match o {
        Out::Sub { sub, .. } => Some(sub.sid),
        _ => None,
    };
    pending.extend(out.iter().filter_map(sub_sid).map(|s| (s, delay)));
    for now in (0..20_000).step_by(PERIOD as usize) {
        for (sid, _) in pending.iter().filter(|p| p.1 == now) {
            let e = Events {
                sid: *sid,
                g: 0,
                typ: "t".into(),
                start: Some(1),
                prev: 1,
                events: vec![],
                wm: 1,
            };
            let _ = m.on_events(now, e);
        }
        let out = m.tick(now, |_, _| false);
        pending.extend(out.iter().filter_map(sub_sid).map(|s| (s, now + delay)));
    }
    m.ready
}

/// A stuck source is probed only after 10 periods without a watermark advance (not at the
/// boundary), and the deadline is `adv_at + 10 * PERIOD`, not a product.
#[test]
fn probe_only_after_the_full_stall_period() {
    let ev = |m: &Merger<()>, start, prev, wm| Events {
        sid: m.sid(0).unwrap(),
        g: 0,
        typ: "t".into(),
        start,
        prev,
        events: vec![],
        wm,
    };
    let (mut m, _) = Merger::new("t", 1, 0, 0);
    m.on_events(500, ev(&m, Some(0), 0, 0));
    assert!(m.tick(500, |_, _| false).is_empty(), "probed at the deadline");
    assert!(!m.tick(501, |_, _| false).is_empty(), "no probe after the stall");

    let (mut m, _) = Merger::new("t", 1, 0, 0);
    m.on_events(100, ev(&m, Some(0), 0, 3)); // advanced at 100
    m.on_events(880, ev(&m, None, 3, 3)); // answered, still at the minimum
    assert!(!m.tick(880, |_, _| false).is_empty(), "no probe of a long-stuck source");
}

/// After a Gone restart (subs at the leaders), a frame overtaking the leader's first frame
/// re-subscribes at the leader, not at a possibly lagging replica (stream_dst seed 65923942).
#[test]
fn unanswered_leader_sub_retries_the_leader() {
    let (mut m, out) = Merger::<()>::new("t", 1, 0, 0);
    let Some(Out::Sub { sub, .. }) = out.into_iter().next() else { panic!() };
    let gone = Gone { sid: sub.sid, g: 0, typ: "t".into() };
    let o = m.on_gone(1, gone);
    let Some(Out::Sub { leader: true, sub }) = o.into_iter().last() else {
        panic!("no restart at the leader")
    };
    let e =
        Events { sid: sub.sid, g: 0, typ: "t".into(), start: None, prev: 5, events: vec![], wm: 7 };
    let o = m.on_events(2, e);
    assert!(
        o.iter().any(|o| matches!(o, Out::Sub { leader: true, .. })),
        "unanswered leader sub moved off the leader: {o:?}"
    );
}

#[test]
fn last_tied_group_releases_events_after_a_fence_or_skip() {
    let (mut m, _) = Merger::<u64>::new("t", 3, 0, 0);
    let sids = [0, 1, 2].map(|g| m.sid(g).unwrap());
    let frame = |g, prev, events, wm| Events {
        sid: sids[g as usize],
        g,
        typ: "t".into(),
        start: (wm == 0).then_some(0),
        prev,
        events,
        wm,
    };
    for g in 0..3 {
        m.on_events(0, frame(g, 0, vec![], 0));
    }
    assert!(m.on_events(1, frame(0, 0, vec![(7, 70)], 7)).is_empty());
    assert!(m.on_events(2, frame(0, 7, vec![], 10)).is_empty());
    assert!(m.fence(1, 0, 10, 3, 3).is_empty());
    let out = m.on_events(4, frame(2, 0, vec![(6, 60)], 10));
    assert_eq!(out, [Out::Publish { wm: 10, events: vec![(6, 60), (7, 70)] }]);

    assert!(m.skip(2, 20, 10).is_empty());
    assert!(m.on_events(5, frame(0, 10, vec![(13, 130)], 20)).is_empty());
    let out = m.on_events(6, frame(1, 10, vec![], 20));
    assert_eq!(out, [Out::Publish { wm: 20, events: vec![(13, 130)] }]);
    assert!(m.skip(2, 0, 0).is_empty());
    assert!(m.on_events(7, frame(2, 10, vec![(12, 120)], 20)).is_empty());
}

/// Pushed fences complete each group through their rev once it is complete through its v,
/// at once or when its stream gets there, and only for a merger with every group.
#[test]
fn fences_complete_groups_through_their_v() {
    let (mut m, out) = Merger::<u64>::new("t", 2, 0, 0);
    let sid = |g| {
        out.iter()
            .find_map(|o| match o {
                Out::Sub { sub, .. } if sub.g == g => Some(sub.sid),
                _ => None,
            })
            .unwrap()
    };
    let ev = |g, start, prev, events, wm| Events {
        sid: sid(g),
        g,
        typ: "t".into(),
        start,
        prev,
        events,
        wm,
    };
    let _ = m.on_events(1, ev(0, Some(5), 5, vec![], 5));
    let _ = m.on_events(1, ev(1, Some(5), 5, vec![], 5));
    let _ = m.on_events(2, ev(0, None, 5, vec![(7, 70)], 7));
    assert!(m.fences(&[3, 3, 3], 9, 3).is_empty(), "lacking a group");
    assert!(m.fences(&[3, 6], 9, 3).is_empty(), "group 1 not through 6");
    let p = |events, wm| [Out::Publish { events, wm }];
    let o = m.on_events(4, ev(1, None, 5, vec![], 6));
    assert_eq!(o, p(vec![(7, 70)], 9));
    assert_eq!(m.fences(&[9, 8], 12, 5), p(vec![], 12));
}
