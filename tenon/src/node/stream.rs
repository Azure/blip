//! Per-(node, type) watch streams, sans-IO. `Subs` is the source side inside a core
//! holding a replica of group g; `Merger` is the consumer that merges every group's stream of a
//! type into one rev-ordered `Committed` stream; `kmerge` is the catch-up scan page merge.
//! Every `Events` frame carries `prev` = the source's cursor (max of `from`/start, sent wm and
//! sent revs) before it, so a merger detects a lost frame (`prev > seen_g`) on any transport.

use crate::repl::bug;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// The source counts 200 µs ticks (10 ms per period); the merger counts ms (50 ms per period).
/// Source progress within PERIOD (2 * PERIOD for busy large remote cache streams);
/// keepalive frames (wm unchanged) once per `keep`.
pub const PERIOD: u64 = 50;
/// Max events queued per group while another group's watermark stalls; past it -> `Lagged`.
const MAX_Q: usize = 1 << 16;
/// Across all groups of one merger. A stalled watermark can otherwise pin MAX_Q large objects
/// per group. Like the count limit, exhaustion restarts at a new cut and makes watches rescan.
const QUEUED_BYTES: usize = 128 << 20;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sub {
    pub sid: u64,
    pub g: u32,
    /// The wanted scopes, comma-separated (`Scopes`).
    pub typ: String,
    pub from: Option<u64>,
    /// The merger's group count: a source holds its wm while it lacks a group (`core::held`).
    pub n: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Events<E, T = Arc<str>> {
    pub sid: u64,
    pub g: u32,
    pub typ: T,
    /// `Some(s_g)` on the first frame after a `Sub`.
    pub start: Option<u64>,
    pub prev: u64,
    pub events: Vec<(u64, E)>,
    pub wm: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Unsub {
    pub sid: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Gone {
    pub sid: u64,
    pub g: u32,
    pub typ: String,
}

/// Independent key-only oracle for the stream simulations. A fleet hit additionally
/// requires a managed record on the production path.
#[cfg(test)]
pub fn wants(typ: &str, t: &str) -> bool {
    let has = |x: &str| {
        if let Some((base, rest)) = t.split_once('!') {
            if x == base && crate::api::CACHE_TYPES.contains(&base) {
                return true;
            }
            if let Some(scope) = x.strip_prefix(base).and_then(|s| s.strip_prefix('!')) {
                if scope.is_empty() {
                    return true;
                }
                if scope.starts_with('/') {
                    return rest.find('/').is_some_and(|i| &rest[i..] == scope);
                }
            }
        }
        t.strip_prefix(x).is_some_and(|r| r.is_empty() || r.starts_with('/'))
    };
    typ.is_empty() || typ.split(',').any(has)
}

/// Borrow the type and namespace directly from a validated effect's data key.
pub(super) fn scope(key: &[u8]) -> Option<&str> {
    let k = std::str::from_utf8(key.strip_prefix(&[0, 0, 0, 0, b'd'])?).ok()?;
    Some(k.rsplit_once('/')?.0)
}

/// Compiled once per subscription, shared across groups. Exact subscriptions are independent of
/// management. A fleet subscription alone never ships a tenant's private objects to the merger.
#[derive(Debug, Default)]
pub(crate) struct Scopes {
    /// Share the original wire string with every outgoing frame.
    typ: Arc<str>,
    exact: HashSet<String>,
    fleet: HashMap<String, HashSet<String>>,
    cache_only: bool,
}

impl Scopes {
    fn new(typ: &str) -> Self {
        let mut s = Self { typ: typ.into(), cache_only: true, ..Self::default() };
        for scope in typ.split(',') {
            s.cache_only &= crate::api::CACHE_TYPES.contains(&scope);
            if let Some((base, rest)) = scope.split_once('!')
                && (rest.is_empty() || rest.starts_with('/'))
            {
                s.fleet.entry(base.into()).or_default().insert(rest.into());
            } else {
                s.exact.insert(scope.into());
            }
        }
        s
    }

    pub(crate) fn matches(&self, t: &str, data: &[u8]) -> bool {
        if self.typ.is_empty() || self.exact.contains(t) {
            return true;
        }
        if let Some((typ, _)) = t.rsplit_once('/')
            && self.exact.contains(typ)
        {
            return true;
        }
        let Some((base, rest)) = t.split_once('!') else { return false };
        if crate::api::CACHE_TYPES.contains(&base) && self.exact.contains(base) {
            return true;
        }
        let Some(ns) = self.fleet.get(base) else { return false };
        (ns.contains("") || rest.find('/').is_some_and(|i| ns.contains(&rest[i..])))
            && router::managed(data)
    }
}

/// The wire payload (`Fx` header); synthetic stream simulations use marker events instead.
pub trait Payload {
    fn data(&self) -> &[u8];
}

impl Payload for bytes::Bytes {
    fn data(&self) -> &[u8] {
        self
    }
}

#[derive(Debug)]
struct Src<D> {
    g: u32,
    n: u32,
    scopes: Arc<Scopes>,
    coalesce: bool,
    /// Last frame was a tick advance eligible for the slower cadence.
    paced: bool,
    dest: D,
    sid: u64,
    cur: u64,
    /// Last frame.
    at: u64,
}

/// Source side: subscriptions of one core. `D` = destination (local channel or node id).
#[derive(Debug, Default)]
pub struct Subs<D> {
    subs: Vec<Src<D>>,
    /// All subscriptions check progress on the same PERIOD boundaries.
    checked: u64,
    pub(super) local: Option<D>,
}

impl<D: Clone + PartialEq> Subs<D> {
    /// Replay uses the same compiled scopes as live delivery. Only keep matching
    /// effects with rev > from, in rev order; `None` if not retained (-> `Gone`).
    pub(crate) fn sub<E>(
        &mut self,
        now: u64,
        dest: D,
        s: Sub,
        wm: u64,
        replay: impl FnOnce(u64, &Scopes) -> Option<Vec<(u64, E)>>,
    ) -> Result<Events<E>, Gone> {
        // Reuse even the subscription about to be replaced (e.g. after a gap).
        let scopes = self
            .subs
            .iter()
            .find(|x| x.scopes.typ.as_ref() == s.typ)
            .map_or_else(|| Arc::new(Scopes::new(&s.typ)), |x| x.scopes.clone());
        // One sub per (peer, group, type): an honest merger never holds two, so a new sid replaces.
        self.subs.retain(|x| !(x.dest == dest && x.g == s.g && x.scopes.typ.as_ref() == s.typ));
        let start = s.from.unwrap_or(wm);
        let events =
            if s.from.is_none() && bug(202) { Some(vec![]) } else { replay(start, &scopes) };
        let Some(events) = events else {
            return Err(Gone { sid: s.sid, g: s.g, typ: s.typ });
        };
        let coalesce = self.local.as_ref() != Some(&dest) && scopes.cache_only;
        let mut src = Src {
            g: s.g,
            n: s.n,
            scopes,
            coalesce,
            paced: false,
            dest,
            sid: s.sid,
            cur: start,
            at: now,
        };
        let mut e = frame(&mut src, now, events, wm);
        src.cur = src.cur.max(start);
        self.subs.push(src);
        e.start = Some(start);
        Ok(e)
    }

    pub fn unsub(&mut self, dest: &D, sid: u64) {
        self.subs.retain(|s| !(s.sid == sid && s.dest == *dest));
    }

    pub fn has(&self, g: u32) -> bool {
        self.subs.iter().any(|s| s.g == g)
    }

    /// Drop every subscription of g, returning the `Gone` each destination must get.
    pub fn reset(&mut self, g: u32) -> Vec<(D, Gone)> {
        let gone = |s: Src<D>| (s.dest, Gone { sid: s.sid, g, typ: s.scopes.typ.to_string() });
        self.subs.extract_if(.., |s| s.g == g).map(gone).collect()
    }

    /// Committed entries of group g decoded as `(typ, rev, event)`; `wm(n)` = the group's new wm
    /// for a merger of `n` groups.
    pub fn on_committed<E: Clone + Payload, T: AsRef<str>>(
        &mut self,
        now: u64,
        g: u32,
        ents: &[(T, u64, E)],
        wm: impl Fn(u32) -> u64,
    ) -> Vec<(D, Events<E>)> {
        let mut out = Vec::new();
        // Every remote cache-only subscription is a subset of CACHE_TYPES. Rule out an
        // ordinary data batch once, rather than parsing each peer's scopes for every entry.
        let mut cache_hit = None;
        for s in self.subs.iter_mut().filter(|s| s.g == g) {
            if s.coalesce
                && !*cache_hit.get_or_insert_with(|| {
                    ents.iter().any(|(t, _, _)| {
                        let t = t.as_ref();
                        let base = t.split_once('!').map_or(t, |x| x.0);
                        crate::api::CACHE_TYPES.contains(&base)
                            || base
                                .rsplit_once('/')
                                .is_some_and(|(typ, _)| crate::api::CACHE_TYPES.contains(&typ))
                    })
                })
            {
                continue;
            }
            let events: Vec<_> = ents
                .iter()
                .filter(|e| e.1 > s.cur && s.scopes.matches(e.0.as_ref(), e.2.data()))
                .map(|e| (e.1, e.2.clone()))
                .collect();
            // Every node subscribes to every group for its API caches. Let tick coalesce their
            // empty remote advances instead of broadcasting each commit cluster-wide. Other watches
            // need immediate progress to release events buffered at the merger.
            if s.coalesce && events.is_empty() {
                continue;
            }
            let wm = wm(s.n);
            if !events.is_empty() || wm > s.cur {
                out.push((s.dest.clone(), frame(s, now, events, wm)));
            }
        }
        out
    }

    /// At PERIOD boundaries: wm-only progress if the wm moved, else a keepalive once per `keep`
    /// (aligned, so a core's frames to one peer leave together). `wm(g, n)` = this core's emitted
    /// wm of g for a merger of `n` groups.
    pub fn tick<E>(
        &mut self,
        now: u64,
        keep: u64,
        wm: impl Fn(u32, u32) -> u64,
    ) -> Vec<(D, Events<E>)> {
        let period = now / PERIOD;
        if period <= self.checked {
            return vec![];
        }
        self.checked = period;
        let keep_at = now - now % keep;
        let mut last = None;
        let mut out = vec![];
        for s in self.subs.iter_mut().filter(|s| period > s.at / PERIOD) {
            // At 512+ groups, halve steady remote cache fanout (10 -> 20 ms). Always
            // check the first tick after a Sub, event or keepalive, and every keep boundary.
            let due = s.at < keep_at;
            if s.paced && !due && s.at / (2 * PERIOD) == period / 2 {
                continue;
            }
            // A leader often serves the same group to every peer. Different merger sizes
            // can hold different watermarks during a split; reuse only this tick's (g, n).
            let key = (s.g, s.n);
            let wm = match last {
                Some((k, w)) if k == key => w,
                _ => {
                    let w = wm(s.g, s.n);
                    last = Some((key, w));
                    w
                }
            };
            if wm > s.cur || due {
                let paced = s.coalesce && s.n >= 512 && wm > s.cur;
                out.push((s.dest.clone(), frame(s, now, vec![], wm)));
                s.paced = paced;
            }
        }
        out
    }
}

fn frame<D, E>(s: &mut Src<D>, now: u64, events: Vec<(u64, E)>, wm: u64) -> Events<E> {
    let prev = s.cur;
    s.cur = events.last().map_or(prev, |e| e.0).max(wm);
    s.at = now;
    s.paced = false;
    Events { sid: s.sid, g: s.g, typ: s.scopes.typ.clone(), start: None, prev, events, wm }
}

#[derive(Debug, PartialEq)]
pub enum Out<E> {
    /// Subscribe at a source of `sub.g`: the group leader if `leader`, else any (local first).
    Sub {
        leader: bool,
        sub: Sub,
    },
    Unsub(Unsub),
    /// `latest.send_replace(wm)` then `hub.send(Committed{events, watermark: wm})`.
    Publish {
        events: Vec<(u64, E)>,
        wm: u64,
    },
    /// Drop the hub (watchers see `RecvError::Lagged`); the merger has already restarted.
    Lagged,
}

#[derive(Debug)]
struct Grp<E> {
    q: VecDeque<(u64, E)>,
    wm: u64,
    seen: u64,
    sid: u64,
    start: Option<u64>,
    frame_at: u64,
    adv_at: u64,
    /// The current sid has answered.
    live: bool,
    /// The current sid was sent to the leader.
    lead: bool,
    /// The answering sid kept while a leader probe (`sid`) has not answered yet.
    old: Option<u64>,
    /// wm when a probe last got `Gone`: a second one without progress restarts.
    gone: Option<u64>,
    /// How long the source may stay silent: doubles while subs go unanswered (a loaded source
    /// answering slower than this would otherwise never start), reset by an answer.
    wait: u64,
    /// When wm last moved, or `stuck` last reported the group.
    moved: u64,
    /// The coordinator's skip (`coord::Group::skip`; 0: none): once wm reaches `lo`, W takes
    /// the group as complete through it, and no further.
    skip: u64,
    lo: u64,
    /// The newest pushed fence (v, rev) (`Merger::fences`).
    fence: (u64, u64),
}

impl<E> Grp<E> {
    /// Complete through the fence's rev once complete through its v.
    fn fenced(&mut self, now: u64) {
        let (v, rev) = self.fence;
        if self.start.is_some() && v <= self.wm && self.wm < rev {
            (self.wm, self.seen, self.adv_at) = (rev, self.seen.max(rev), now);
            // (A skipped one is reported each 10 periods: `stuck`.)
            if self.skip == 0 {
                self.moved = now;
            }
        }
    }

    /// The group's watermark for W.
    fn top(&self) -> u64 {
        if self.skip > 0 && self.wm >= self.lo { self.skip } else { self.wm }
    }
}

/// Consumer side of one type. `ready` once every group started and W >= S.
#[derive(Debug)]
pub struct Merger<E> {
    pub typ: String,
    pub ready: bool,
    pub s: u64,
    pub w: u64,
    /// Groups tied at W when ready. Zero disables the shortcut during and after a skip.
    tied: usize,
    gs: Vec<Grp<E>>,
    bytes: usize,
    next_sid: u64,
}

impl<E: Payload> Merger<E> {
    /// `sid_base` makes sids unique per node (e.g. a per-node counter shifted left).
    pub fn new(typ: &str, groups: u32, sid_base: u64, now: u64) -> (Self, Vec<Out<E>>) {
        let mut m = Merger {
            typ: typ.into(),
            ready: false,
            s: 0,
            w: 0,
            tied: 0,
            gs: vec![],
            bytes: 0,
            next_sid: sid_base,
        };
        let out = m.restart(groups, now);
        (m, out)
    }

    fn restart(&mut self, groups: u32, now: u64) -> Vec<Out<E>> {
        // The old subscriptions would otherwise keep streaming until their source drops them.
        let gone = self.gs.iter().flat_map(|gr| gr.old.into_iter().chain([gr.sid]));
        let mut out: Vec<_> =
            (gone.filter(|&sid| sid != 0)).map(|sid| Out::Unsub(Unsub { sid })).collect();
        (self.ready, self.s, self.w, self.tied, self.bytes) = (false, 0, 0, 0, 0);
        let skips: Vec<_> = self.gs.iter().map(|g| (g.skip, g.lo)).collect();
        self.gs = (0..groups)
            .map(|g| Grp {
                q: VecDeque::new(),
                wm: 0,
                seen: 0,
                sid: 0,
                start: None,
                frame_at: 0,
                adv_at: 0,
                live: false,
                lead: false,
                old: None,
                gone: None,
                wait: 5 * PERIOD,
                moved: 0,
                skip: skips.get(g as usize).map_or(0, |s| s.0),
                lo: skips.get(g as usize).map_or(0, |s| s.1),
                fence: (0, 0),
            })
            .collect();
        out.extend((0..groups).map(|g| self.resub(g, false, now)));
        out
    }

    /// Re-subscribe group g at a new source (also on membership change); caller sends the
    /// returned `Out::Sub` and a best-effort `Unsub` of the old sid.
    pub fn resub(&mut self, g: u32, leader: bool, now: u64) -> Out<E> {
        self.next_sid += 1;
        let gr = &mut self.gs[g as usize];
        (gr.sid, gr.frame_at, gr.adv_at, gr.live) = (self.next_sid, now, now, false);
        gr.lead = leader;
        let from = gr.start.map(|_| if bug(201) { gr.wm } else { gr.seen });
        Out::Sub {
            leader,
            sub: Sub { sid: gr.sid, g, typ: self.typ.clone(), from, n: self.gs.len() as u32 },
        }
    }

    pub fn sid(&self, g: u32) -> Option<u64> {
        self.gs.get(g as usize).map(|gr| gr.sid)
    }

    /// Each group's watermark, in group order (the 504 diagnostic snapshot).
    pub fn wms(&self) -> impl Iterator<Item = u64> + '_ {
        self.gs.iter().map(|g| g.wm)
    }

    pub fn replace(&mut self, g: u32, leader: bool, now: u64) -> Vec<Out<E>> {
        let gr = &mut self.gs[g as usize];
        let mut out: Vec<_> = gr
            .old
            .take()
            .into_iter()
            .chain([gr.sid])
            .map(|sid| Out::Unsub(Unsub { sid }))
            .collect();
        out.push(self.resub(g, leader, now));
        out
    }

    /// Stuck source: subscribe at the leader but keep consuming the current source until the
    /// leader answers. If the leader's log no longer reaches `seen` (Gone), stay on the current one.
    fn probe(&mut self, g: u32, now: u64) -> Vec<Out<E>> {
        let gr = &mut self.gs[g as usize];
        let out = match (gr.old, gr.live) {
            (Some(_), _) => vec![Out::Unsub(Unsub { sid: gr.sid })],
            (None, true) => {
                gr.old = Some(gr.sid);
                vec![]
            }
            (None, false) => return self.replace(g, true, now),
        };
        out.into_iter().chain([self.resub(g, true, now)]).collect()
    }

    /// Change the wanted types: every group re-subscribes from `seen`. Returns the rev above
    /// which the published stream is complete for the new types.
    pub fn retype(&mut self, typ: String, now: u64) -> (u64, Vec<Out<E>>) {
        self.typ = typ;
        let since = self.gs.iter().map(|g| g.seen).max().unwrap_or(0);
        let n = self.gs.len() as u32;
        (since, (0..n).flat_map(|g| self.replace(g, false, now)).collect())
    }

    /// The group set changed (repartition): restart over `groups`, watchers rescan.
    pub fn regroup(&mut self, groups: u32, now: u64) -> Vec<Out<E>> {
        [Out::Lagged].into_iter().chain(self.restart(groups, now)).collect()
    }

    pub fn on_gone(&mut self, now: u64, m: Gone) -> Vec<Out<E>> {
        let Some(gr) = self.gs.get_mut(m.g as usize) else { return vec![] };
        if gr.sid != m.sid || m.typ != self.typ {
            return vec![];
        }
        // A second Gone without progress restarts: `restart` must still Unsub the kept `old`.
        if let Some(old) = gr.old
            && gr.gone.replace(gr.wm) != Some(gr.wm)
        {
            (gr.sid, gr.old, gr.live, gr.adv_at) = (old, None, true, now);
            return vec![];
        }
        let mut out = self.regroup(self.gs.len() as u32, now);
        // Restart at the leaders: a lagging replica of any group would be stuck again (its
        // probe gets Gone too, restarting all groups again, forever: stream_dst seed 8408).
        for o in &mut out {
            if let Out::Sub { leader, sub } = o {
                *leader = sub.g == m.g || !bug(117);
                self.gs[sub.g as usize].lead = *leader;
            }
        }
        out
    }

    pub fn on_events(&mut self, now: u64, e: Events<E>) -> Vec<Out<E>> {
        self.merge_events(now, e)
    }

    fn merge_events(&mut self, now: u64, e: Events<E, impl AsRef<str>>) -> Vec<Out<E>> {
        let Some(gr) = self.gs.get_mut(e.g as usize) else {
            return vec![];
        };
        // A restarted peer may be reusing either sid for a different subscription.
        if e.typ.as_ref() != self.typ && !bug(89) && !bug(203) {
            return vec![];
        }
        let mut out = vec![];
        if gr.old == Some(e.sid) && gr.sid != e.sid {
            // The kept source: each frame is complete for (prev, wm], usable while prev <= seen.
            if e.prev > gr.seen {
                return vec![];
            }
        } else if gr.sid != e.sid && !bug(203) {
            return vec![];
        } else if let Some(sid) = gr.old.take() {
            out.push(Out::Unsub(Unsub { sid }));
        }
        if let Some(s) = e.start
            && gr.start.is_none()
        {
            (gr.start, gr.wm, gr.seen) = (Some(s), s, s);
        }
        if gr.start.is_none() || e.prev > gr.seen {
            // A sub to the leader whose first frame was lost (or overtaken) retries the leader: a
            // Gone restart must not land on a lagging replica (stream_dst seed 65923942).
            let lead = gr.start.is_none() && gr.lead;
            out.extend(self.replace(e.g, lead, now));
            return out;
        }
        if gr.sid == e.sid {
            (gr.live, gr.wait) = (true, 5 * PERIOD);
        }
        gr.frame_at = now;
        for (rev, ev) in e.events {
            if rev > gr.seen {
                // A probe can replay events already queued by the kept source.
                self.bytes += ev.data().len();
                if gr.q.len() == MAX_Q || self.bytes > QUEUED_BYTES {
                    out.extend(self.regroup(self.gs.len() as u32, now));
                    return out;
                }
                gr.seen = rev;
                gr.q.push_back((rev, ev));
            }
        }
        let old = gr.wm;
        if e.wm > gr.wm {
            (gr.wm, gr.adv_at) = (e.wm, now);
            // (A skipped one is reported each 10 periods: `stuck`.)
            if gr.skip == 0 {
                gr.moved = now;
            }
            gr.seen = gr.seen.max(e.wm);
        }
        gr.fenced(now);
        let move_min = old <= self.w && gr.wm > old;
        // Idle groups often share a sequencer position. Once ready, new events lie above W:
        // only the last group off W can release any. Scanning for each would be quadratic.
        if self.ready && move_min && self.tied > 1 {
            self.tied -= 1;
        } else if !self.ready || move_min {
            out.extend(self.publish());
        }
        out
    }

    /// Every PERIOD: replace silent sources, and a source stuck at the stream minimum by the leader.
    /// `same(g, leader)`: that replacement would pick the current, answering source and that is
    /// a local core (lossless) or, for `leader`, the leader: re-subscribing there cannot help and
    /// its log may be truncated past `seen` by now (Gone -> restart).
    pub fn tick(&mut self, now: u64, same: impl Fn(u32, bool) -> bool) -> Vec<Out<E>> {
        let mut out = vec![];
        let w = self.gs.iter().map(|g| g.wm).min().unwrap_or(0);
        for g in 0..self.gs.len() {
            let gr = &self.gs[g];
            let silent = now > gr.frame_at + gr.wait;
            if gr.live && same(g as u32, !silent) {
                continue;
            } else if silent {
                let gr = &mut self.gs[g];
                if !gr.live && !bug(205) {
                    gr.wait = (gr.wait * 2).min(200 * PERIOD);
                }
                out.extend(self.replace(g as u32, false, now));
            } else if gr.wm == w && now > gr.adv_at + 10 * PERIOD && !bug(204) {
                // Re-probing the same leader must respect the longer silence backoff.
                if gr.lead && !gr.live && now <= gr.adv_at + gr.wait {
                    continue;
                }
                out.extend(self.probe(g as u32, now));
            }
        }
        out
    }

    /// The coordinator's `Fence`: group g commits nothing in `(v, rev]`, nor a group past the
    /// first `groups`. Once complete through `v`, g is complete through `rev`: a group without a
    /// quorum (or leader) holds back the stream only as far as it may still commit.
    pub fn fence(&mut self, g: u32, v: u64, rev: u64, groups: u32, now: u64) -> Vec<Out<E>> {
        let (w, n) = (self.w, self.gs.len());
        let Some(gr) = (self.gs.get_mut(g as usize))
            .filter(|gr| n == groups as usize && gr.start.is_some() && v <= gr.wm && gr.wm < rev)
        else {
            return vec![];
        };
        let min = gr.wm <= w;
        (gr.wm, gr.seen, gr.adv_at, gr.moved) = (rev, gr.seen.max(rev), now, now);
        match !self.ready || min {
            true => self.publish(),
            false => vec![],
        }
    }

    /// The coordinator's `Fences` (every group's `fence` through `rev`, `v` in group order),
    /// pushed with its positions: a group is complete through `rev` once complete through its
    /// `v`, now or when its stream gets there.
    pub fn fences(&mut self, v: &[u64], rev: u64, now: u64) -> Vec<Out<E>> {
        if v.len() != self.gs.len() {
            return vec![];
        }
        let mut min = false;
        for (gr, &v) in self.gs.iter_mut().zip(v) {
            if rev > gr.fence.1 {
                gr.fence = (v, rev);
            }
            let old = gr.wm;
            gr.fenced(now);
            min |= old <= self.w && gr.wm > old;
        }
        match !self.ready || min {
            true => self.publish(),
            false => vec![],
        }
    }

    /// Groups behind another whose wm has not moved for 10 periods, and skipped ones, each
    /// reported at most once per 10 periods with its wm: ask the coordinator for a `fence`, or
    /// tell it a skipped group is past its skip.
    pub fn stuck(&mut self, now: u64) -> Vec<(u32, u64)> {
        let max = self.gs.iter().map(Grp::top).max().unwrap_or(0);
        let gs = (0..).zip(&mut self.gs).filter(|(_, gr)| {
            let behind = gr.skip > 0 || gr.wm < max;
            gr.start.is_some() && behind && now >= gr.moved + 10 * PERIOD
        });
        gs.map(|(g, gr)| {
            gr.moved = now;
            (g, gr.wm)
        })
        .collect()
    }

    /// The coordinator's skip of group g (`coord::Group::skip`, `lo`; 0: cleared): once complete
    /// through `lo`, complete through `s` whatever it holds, and held there. Its events that come
    /// once W passed them are dropped: watches check when the skip is cleared.
    pub fn skip(&mut self, g: u32, s: u64, lo: u64) -> Vec<Out<E>> {
        let Some(gr) = self.gs.get_mut(g as usize).filter(|gr| (gr.skip, gr.lo) != (s, lo)) else {
            return vec![];
        };
        (gr.skip, gr.lo) = (s, lo);
        self.publish()
    }

    fn publish(&mut self) -> Vec<Out<E>> {
        if self.gs.iter().any(|g| g.start.is_none()) {
            return vec![];
        }
        let w = self.gs.iter().map(Grp::top).min().unwrap_or(0);
        self.s = self.gs.iter().filter_map(|g| g.start).max().unwrap_or(0);
        let mut events = vec![];
        let (mut tied, mut skipped) = (0, false);
        for g in &mut self.gs {
            tied += usize::from(g.wm == w);
            skipped |= g.skip != 0;
            while g.q.front().is_some_and(|e| e.0 <= w) {
                let e = g.q.pop_front().unwrap();
                self.bytes -= e.1.data().len();
                if e.0 > self.s.max(self.w) {
                    events.push(e);
                }
            }
        }
        // Recount even if W stays put (e.g. a fence advanced one tied group). A skip can
        // admit late events below W; clearing it can put a group behind W.
        self.tied = if skipped || w < self.w { 0 } else { tied };
        events.sort_by_key(|e| e.0);
        let fresh = !self.ready && w >= self.s;
        self.ready |= fresh;
        if !self.ready || (events.is_empty() && w <= self.w && !fresh) {
            return vec![];
        }
        self.w = self.w.max(w);
        vec![Out::Publish { events, wm: self.w }]
    }
}

/// Catch-up scan merge: one page per group (rev-ordered, `full` = page hit the limit). Returns
/// the events to emit in rev order, the bound up to which they are complete (`None` = no full
/// page: everything emitted, done) and per group whether to re-scan it from rev > bound.
pub fn kmerge<T>(pages: Vec<(Vec<(u64, T)>, bool)>) -> (Vec<(u64, T)>, Option<u64>, Vec<bool>) {
    let bound = pages.iter().filter(|p| p.1).filter_map(|p| p.0.last().map(|e| e.0)).min();
    let b = bound.unwrap_or(u64::MAX);
    let refill = pages.iter().map(|p| p.1 || p.0.last().is_some_and(|e| e.0 > b)).collect();
    let mut out: Vec<_> = pages.into_iter().flat_map(|p| p.0).filter(|e| e.0 <= b).collect();
    out.sort_by_key(|e| e.0);
    (out, bound, refill)
}

#[cfg(test)]
#[path = "../../tests/unit/node_stream.rs"]
mod tests;

pub(crate) use router::Router;
#[cfg(test)]
pub(crate) use router::{Positions, coalesce};
pub use router::{router_stats, typ_of};

#[path = "."] // Resolve the nested test module relative to this file.
mod router {
    use super::super::*;
    use super::{Merger, Out};
    use std::sync::atomic::AtomicUsize;

    // One increment per network dispatch, before any filtering/coalescing. The transport's
    // router_frames counts at enqueue, so it can lead these counts by the queued backlog.
    static GRANT: AtomicU64 = AtomicU64::new(0);
    static POS: AtomicU64 = AtomicU64::new(0);
    static FENCE: AtomicU64 = AtomicU64::new(0);
    static FENCES: AtomicU64 = AtomicU64::new(0);
    static STATE: AtomicU64 = AtomicU64::new(0);
    static EVENTS: AtomicU64 = AtomicU64::new(0);
    static EMPTY_EVENTS: AtomicU64 = AtomicU64::new(0);
    static DATA: AtomicU64 = AtomicU64::new(0);
    static OTHER: AtomicU64 = AtomicU64::new(0);

    /// Network frames by kind and first Next dispatch to matching Grant at the core.
    pub fn router_stats() -> serde_json::Value {
        use Ordering::Relaxed;
        serde_json::json!({
            "grant": GRANT.load(Relaxed),
            "pos": POS.load(Relaxed),
            "fence": FENCE.load(Relaxed),
            "fences": FENCES.load(Relaxed),
            "state": STATE.load(Relaxed),
            "events": EVENTS.load(Relaxed),
            "empty_events": EMPTY_EVENTS.load(Relaxed),
            "data": DATA.load(Relaxed),
            "other": OTHER.load(Relaxed),
            "next_grant": crate::stats::NEXT_GRANT.phase_json(),
        })
    }

    /// `Fx` up to `muts`, borrowed.
    type Head<'a> = (u64, &'a SBytes, Option<&'a SBytes>, &'a SBytes);
    type SBytes = serde_bytes::Bytes;

    /// A stream event (`events`) as a hub `Event`.
    fn event(rev: u64, data: &[u8]) -> Option<Event> {
        let ((_, key, old, new), _) = repl::decode_prefix::<Head>(data)?;
        Some(Event {
            rev,
            key: obj::parse_data_key(key)?,
            old: old.and_then(|b| obj::decode_record(b)),
            new: obj::decode_record(new)?,
        })
    }

    /// "type/namespace" of a stream event (its effect's data key), without decoding the record.
    pub fn typ_of(data: &[u8]) -> Option<&str> {
        let ((_, key), _) = repl::decode_prefix::<(u64, &SBytes)>(data)?;
        super::scope(key)
    }

    /// Only an aggregate-only hit pays to inspect the new record (also for a tombstone).
    pub(super) fn managed(data: &[u8]) -> bool {
        let Some(((_, _, _, new), _)) = repl::decode_prefix::<Head>(data) else { return false };
        obj::decode_record(new).is_some_and(|r| r.access.managed())
    }

    /// `Position` polls are coalesced per coordinator at one per group tick: `group::PERIOD` host
    /// units of 200µs = 10ms. The router's clock is milliseconds.
    const POSITION_GAP: u64 = repl::group::PERIOD * 200 / 1000;
    const RECOVERY_MS: u64 = repl::group::RECOVERY_WINDOW * 200 / 1000;

    /// Per coordinator: the next router millisecond at which a coalesced `Position` may be sent.
    /// Also the newest pushed (ep, rev) passed to the cores: older pushes are dropped. A newer one
    /// within `PUSH_GAP` of the last is held back until then (only the newest), with that time.
    #[derive(Default)]
    pub(crate) struct Positions(HashMap<NodeId, u64>, (u64, u64), Option<(NodeId, C)>, u64);

    /// Router ms between pushes to the cores: each starts a watermark round in every idle group led
    /// here, whose result goes to every merger at once.
    const PUSH_GAP: u64 = 10;

    impl Positions {
        /// True if a poll to `to` may go out at `now`, starting its next interval. A suppressed
        /// poll leaves the deadline alone (a sliding debounce could starve the next send), and a
        /// refused send is retried after one interval rather than disabled.
        pub(crate) fn due(&mut self, to: NodeId, now: u64) -> bool {
            if self.0.get(&to).is_some_and(|&next| now < next) {
                return false;
            }
            self.0.insert(to, now.saturating_add(POSITION_GAP));
            true
        }
    }

    /// A `Position` poll becomes an unprompted `PUSH` (every group wants the same global sequencer
    /// position); `Epoch` and `Next` are sent exactly as the cores sent them.
    pub(crate) fn coalesce(m: C) -> C {
        match m {
            C::Position { .. } => C::Position { req: coord::PUSH },
            m => m,
        }
    }

    // Look past a burst of small watermarks, stopping after the frame that crosses the byte
    // threshold. Keep the original Bytes (and thus the transport's receive permits).
    const LOOKAHEAD: usize = 64;
    const LOOKAHEAD_BYTES: usize = 256 * 1024;
    const COORD_BURST: usize = 8;

    // With the standard bincode codec these small enum tags are one byte. Borrow the scope
    // list for the merger's comparison; only queued event payloads need to outlive the frame.
    fn peer_events(b: &[u8]) -> Option<stream::Events<Ev, &str>> {
        if u32::from(*b.first()?) != FIRST_STREAM_FRAME + 1 {
            return None;
        }
        let ((_, e), _) = repl::decode_prefix::<(u32, _)>(b)?;
        Some(e)
    }

    #[derive(Default)]
    struct Ingress {
        data: VecDeque<(NodeId, Bytes)>,
        bytes: usize,
        bypasses: usize,
    }

    impl Ingress {
        /// Only whole coordinator peers bypass the data FIFO. Stop at the first such frame,
        /// so even State, Drain and Grant from different coordinators retain their order.
        /// Dispatch one per select turn; never wait for more input with deferred data.
        async fn recv(
            &mut self,
            net: &mut mpsc::Receiver<(NodeId, Bytes)>,
            coords: &[NodeId],
        ) -> Option<(NodeId, Bytes)> {
            if self.data.is_empty() {
                let first = net.recv().await?;
                if coords.contains(&first.0) || net.is_empty() {
                    return Some(first);
                }
                self.bytes = first.1.len();
                self.data.push_back(first);
            } else {
                // try_recv alone would bypass Tokio's cooperative budget on a busy router.
                tokio::task::consume_budget().await;
            }
            while self.bypasses < COORD_BURST
                && self.data.len() < LOOKAHEAD
                && self.bytes < LOOKAHEAD_BYTES
            {
                let Ok(frame) = net.try_recv() else { break };
                if coords.contains(&frame.0) {
                    self.bypasses += 1;
                    return Some(frame);
                }
                self.bytes += frame.1.len();
                self.data.push_back(frame);
            }
            self.bypasses = 0;
            let frame = self.data.pop_front()?;
            self.bytes -= frame.1.len();
            Some(frame)
        }
    }

    /// The node's message switch (a tokio task): core sends -> coordinators/peers, inbound frames ->
    /// cores / `Store`, merged heartbeats, the embedded dev coordinator, and the commit merge.
    pub(crate) struct Router {
        store: Store,
        start: Instant,
        state: watch::Sender<State>,
        /// Per core: last heartbeat, merged into one per coordinator.
        hbs: Vec<Hb>,
        last_hb: HashMap<NodeId, Instant>,
        /// Coalesces Position polls across cores, per coordinator.
        positions: Positions,
        /// The node's watch stream over all groups (all types: `typ` = ""), once groups are known.
        merger: Option<Merger<Ev>>,
        /// Sizes the multi-cell inbox for the merger's synchronized progress frames.
        input_groups: Option<Arc<AtomicUsize>>,
        /// Current source node per group, and per live sid.
        srcs: Vec<NodeId>,
        sids: HashMap<u64, NodeId>,
        /// When the merged stream's types last changed.
        retyped: u64,
        /// When the merged stream was last ready (or not started).
        ready_at: u64,
        /// The merger restarted (`Gone`): the next publish tells watchers to rescan.
        reset: bool,
        /// The highest skip cleared (`coord::Group::skip`).
        cleared: u64,
        latest: watch::Sender<u64>,
        /// Dev mode: the embedded coordinator, its disk thread and the batches queued there.
        coord: Option<(Coordinator, coordinator::Disk<Vec<C>>)>,
    }

    impl Router {
        pub(crate) fn new(
            store: Store,
            start: Instant,
            state: watch::Sender<State>,
            hbs: Vec<Hb>,
            latest: watch::Sender<u64>,
            coord: Option<(Coordinator, coordinator::Disk<Vec<C>>)>,
        ) -> Self {
            Self {
                store,
                start,
                state,
                hbs,
                last_hb: HashMap::new(),
                positions: Positions::default(),
                merger: None,
                input_groups: None,
                srcs: vec![],
                sids: HashMap::new(),
                retyped: 0,
                ready_at: 0,
                reset: false,
                cleared: 0,
                latest,
                coord,
            }
        }

        pub(crate) async fn run(
            mut self,
            mut out: mpsc::UnboundedReceiver<CoreOut>,
            net: Option<coordinator::CellInput>,
            done: Option<mpsc::UnboundedReceiver<Vec<C>>>,
            mut stop: oneshot::Receiver<()>,
        ) {
            let (net, groups) = net.unzip();
            self.input_groups = groups;
            let mut net = net.unwrap_or_else(|| mpsc::channel(1).1);
            let mut ingress = Ingress::default();
            let mut done = done.unwrap_or_else(|| mpsc::unbounded_channel().1);
            let mut ticker = tokio::time::interval(coordinator::TICK);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut stream_tick = tokio::time::interval(Duration::from_millis(stream::PERIOD));
            let mut resolve = tokio::time::interval(RESOLVE);
            resolve.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut resolving = vec![];
            resolving.resize_with(self.store.0.cores.len(), || None);
            let mut gc = tokio::time::interval(Duration::from_secs(30));
            gc.tick().await;
            let mut collecting: Option<tokio::task::JoinHandle<()>> = None;
            let push = tokio::time::sleep(Duration::ZERO);
            tokio::pin!(push);
            let change = tokio::time::sleep(Duration::ZERO);
            tokio::pin!(change);
            let (mut changing, mut prune) = (false, 2000);
            let mut cut_at = 0;
            loop {
                let at = (self.start + Duration::from_millis(self.positions.3)).into();
                if self.positions.2.is_some() && push.deadline() != at {
                    push.as_mut().reset(at);
                }
                tokio::select! {
                    _ = &mut stop => return,
                    _ = &mut push, if self.positions.2.is_some() => self.release(),
                    o = out.recv() => match o {
                        Some((k, to, f)) => self.send(k, to, f),
                        None => return,
                    },
                    _ = resolve.tick() => {
                        let old = obj::now_ms().saturating_sub(TXN_TIMEOUT.as_millis() as u64);
                        self.store.resolve(&mut resolving, old);
                    }
                    _ = gc.tick(), if collecting.as_ref().is_none_or(|r| r.is_finished()) => {
                        let r = self.store.clone().collect_streams();
                        collecting = Some(match &self.store.0.rt {
                            Some(rt) => rt.spawn(r),
                            None => tokio::spawn(r),
                        });
                    }
                    _ = stream_tick.tick() => {
                        let now = self.now();
                        let (st, me, srcs) = (self.state.borrow().clone(), self.store.0.id, &self.srcs);
                        let same = |g: u32, leader: bool| {
                            let Some(gr) = st.as_ref().and_then(|s| s.groups.get(g as usize)) else {
                                return false;
                            };
                            let to = source(gr, me, leader);
                            (leader || to == me) && srcs.get(g as usize) == Some(&to)
                        };
                        let mut outs = self.merger.as_mut().map(|m| m.tick(now, same)).unwrap_or_default();
                        if self.merger.as_ref().is_none_or(|m| m.ready) {
                            self.ready_at = now;
                        }
                        self.store.0.stalled.store(now > self.ready_at + STALL, Ordering::Relaxed);
                        // Removals don't notify. Avoid rebuilding and sorting every UID's
                        // scope list on every watermark tick just to find a removal.
                        if now >= prune && !changing {
                            outs.extend(self.retype(now));
                            prune = now + 2000;
                        }
                        self.stream(outs);
                        // A group holding the stream back (no quorum?): what the sequencer knows.
                        let stuck = self.merger.as_mut().map_or(vec![], |m| m.stuck(now));
                        if let Some(to) = st.map(|s| s.seq.owner).filter(|&o| o != coord::NO_OWNER) {
                            if now >= cut_at {
                                let want = {
                                    let c = self.store.0.cut.lock().unwrap();
                                    (c.want[0] > c.ack[0] || c.want[1] > c.ack[1]).then_some(c.want)
                                };
                                if let Some(want) = want {
                                    self.send(0, to, Frame::Coord(C::Cut(want)));
                                }
                                cut_at = now + 50;
                            }
                            for (group, wm) in stuck {
                                self.send(0, to, Frame::Coord(C::Stuck { group, wm }));
                            }
                        }
                        let v = self.merger.iter().flat_map(|m| m.wms().zip(self.srcs.iter().copied()));
                        let mut b = self.store.0.behind.lock().unwrap();
                        b.0 = v.collect();
                        b.1 = self.merger.as_ref().filter(|m| !m.ready).map_or(0, |m| m.s);
                    }
                    Some((from, b)) = ingress.recv(&mut net, &self.store.0.coords) => self.inbound(from, b),
                    // Fixed, not sliding: even a continuous burst installs new scopes promptly.
                    _ = self.store.0.retype.notified(), if !changing && self.merger.is_some() => {
                        changing = true;
                        change.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(5));
                    }
                    _ = &mut change, if changing => {
                        changing = false;
                        let outs = self.retype(self.now());
                        self.stream(outs);
                    }
                    Some(msgs) = done.recv() => {
                        let (c, disk) = self.coord.as_mut().unwrap();
                        disk.done(c.seq());
                        msgs.into_iter().for_each(|m| self.deliver(DEV_COORD, m));
                    }
                    _ = ticker.tick(), if self.coord.is_some() => {
                        let now = self.now();
                        let acts = self.coord.as_mut().unwrap().0.tick(now);
                        self.coordinate(acts);
                    }
                }
            }
        }

        /// Carry only the types watched on this node (plus the API caches' types):
        /// additions coalesced briefly, removed after a quiet period. Under the lock, so a watch
        /// counted after this only sees its type in `have` while it is carried.
        fn retype(&mut self, now: u64) -> Vec<Out<Ev>> {
            let Some(m) = self.merger.as_mut() else {
                return vec![];
            };
            let mut t = self.store.0.types.lock().unwrap();
            let (n, have) = &mut *t;
            n.retain(|_, c| *c > 0);
            let mut want: Vec<&str> =
                n.keys().map(String::as_str).chain(crate::api::CACHE_TYPES).collect();
            cap_scopes(&mut want);
            // An explicit whole-type watch already carries its namespaces. Do not keep changing
            // the subscription as namespace watches come and go beneath it.
            want.retain(|w| !w.rsplit_once('/').is_some_and(|(t, _)| n.contains_key(t)));
            let add = want.iter().any(|w| !have.contains_key(*w));
            // Type removals are debounced 2 s.
            if !(add || (want.len() != have.len() && now >= self.retyped + 2000)) {
                return vec![];
            }
            self.retyped = now;
            let (since, outs) = m.retype(want.join(","), now);
            // During a restart the new merger can still be below the previously published cut.
            // No newly subscribed scope may claim the pre-restart hub history.
            let since = since.max(*self.latest.borrow());
            *have = want
                .iter()
                .map(|w| {
                    // Narrowing a whole-type subscription retains its continuity. A newly
                    // broadened scope still requires a scan through the retype's `since`.
                    let whole = w.rsplit_once('/').and_then(|(t, _)| have.get(t));
                    (w.to_string(), have.get(*w).or(whole).copied().unwrap_or(since))
                })
                .collect();
            outs
        }

        fn now(&self) -> u64 {
            self.start.elapsed().as_millis() as u64
        }

        /// Performs the merger's outputs.
        fn stream(&mut self, outs: Vec<Out<Ev>>) {
            // Most watermarks produce no outputs. Only subscriptions need a state snapshot.
            let mut state = None;
            for o in outs {
                match o {
                    Out::Sub { leader, sub } => {
                        let st = state.get_or_insert_with(|| self.state.borrow().clone());
                        let Some(gr) = st.as_ref().and_then(|s| s.groups.get(sub.g as usize))
                        else {
                            continue;
                        };
                        let me = self.store.0.id;
                        let to = source(gr, me, leader);
                        self.srcs[sub.g as usize] = to;
                        self.sids.insert(sub.sid, to);
                        self.at_source(to, Some(sub.g), Frame::Sub(sub));
                    }
                    Out::Unsub(u) => {
                        if let Some(to) = self.sids.remove(&u.sid) {
                            self.at_source(to, None, Frame::Unsub(u));
                        }
                    }
                    Out::Lagged => self.reset = true,
                    Out::Publish { events, wm } => {
                        let last = *self.latest.borrow();
                        let wm = wm.max(last);
                        let mut events: Vec<Event> = events
                            .into_iter()
                            .filter(|e| e.0 > last)
                            .filter_map(|(rev, d)| event(rev, &d))
                            .collect();
                        // After a restart events in (old W, S] were never seen: watchers rescan
                        // from their cursors up to `latest`, so this batch carries no events.
                        let reset = std::mem::take(&mut self.reset);
                        if reset {
                            events.clear();
                        }
                        self.latest.send_replace(wm);
                        // After `latest`: a watcher that subscribed late has already scanned up to it.
                        let c = Committed { events, watermark: wm, reset, skipped: false };
                        let _ = self.store.0.hub.send(Arc::new(c));
                    }
                }
            }
        }

        /// Enqueues a `Sub` to the exact core its group currently maps to.
        fn sub_core(&mut self, from: NodeId, g: u32, f: Frame) {
            let k = core_of(&self.store.0.state.borrow(), g, self.store.0.cores.len());
            let _ = self.store.0.cores[k].send(CoreIn::Frame(from, f));
        }

        /// Sub/Unsub to a source: a local core (Sub: exact; Unsub: every core) or a peer's router.
        fn at_source(&mut self, to: NodeId, g: Option<u32>, f: Frame) {
            if to != self.store.0.id {
                self.store.send(to, &f);
                return;
            }
            match f {
                Frame::Sub(s) => self.sub_core(to, s.g, Frame::Sub(s)),
                Frame::Unsub(u) => self.store.0.to_cores(to, None, Frame::Unsub(u)),
                f => self.store.0.to_cores(to, g, f),
            }
        }

        fn on_stream(&mut self, f: Frame) {
            let now = self.now();
            let outs = match (&mut self.merger, f) {
                (Some(m), Frame::Events(e)) => m.on_events(now, e),
                (Some(m), Frame::Gone(g)) => {
                    let (gi, outs) = (g.g as usize, m.on_gone(now, g));
                    // A failed leader probe reverts to the kept source.
                    if let Some(&to) = m.sid(gi as u32).and_then(|s| self.sids.get(&s)) {
                        self.srcs[gi] = to;
                    }
                    outs
                }
                _ => vec![],
            };
            self.stream(outs);
        }

        /// Starts the merger on the first state; re-subscribes groups whose source left them.
        fn on_state(&mut self) {
            let Some(st) = self.state.borrow().clone() else {
                return;
            };
            let now = self.now();
            let n = st.groups.len() as u32;
            if let Some(groups) = &self.input_groups {
                groups.store(st.groups.len(), Ordering::Relaxed);
            }
            let outs = match &mut self.merger {
                None => {
                    self.srcs = vec![0; n as usize];
                    // Per incarnation: a peer may still stream to a sid of this node's previous process.
                    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
                    let base = (self.store.0.id as u64) << 40
                        | (t.unwrap_or_default().as_millis() as u64 & 0xffff) << 24;
                    let (m, outs) = Merger::new(&crate::api::CACHE_TYPES.join(","), n, base, now);
                    let have = &mut self.store.0.types.lock().unwrap().1;
                    have.extend(crate::api::CACHE_TYPES.map(|t| (t.to_string(), 0)));
                    self.merger = Some(m);
                    outs
                }
                // A split changed the group set: watchers rescan from their cursor.
                Some(m) if self.srcs.len() != n as usize => {
                    self.srcs.resize(n as usize, 0);
                    m.regroup(n, now)
                }
                Some(m) => (0..n)
                    .filter(|&g| !st.groups[g as usize].members.contains(&self.srcs[g as usize]))
                    .flat_map(|g| m.replace(g, true, now))
                    .collect(),
            };
            self.store.0.horizon.fetch_max(st.floor(), Ordering::Relaxed);
            // A group back from a skip may have committed where streams skipped: watchers check
            // before a stream passes it (`Committed::skipped`).
            let cleared = st.groups.iter().map(|g| g.skip.1).max().unwrap_or(0);
            if cleared > self.cleared {
                self.cleared = cleared;
                let (events, watermark) = (vec![], *self.latest.borrow());
                let (reset, skipped) = (false, true);
                let c = Committed { events, watermark, reset, skipped };
                let _ = self.store.0.hub.send(Arc::new(c));
            }
            let mut outs = outs;
            let m = (self.merger.as_mut()).filter(|m| m.wms().count() == n as usize);
            if let Some(m) = m {
                let gs = st.groups.iter().map(|g| (g.skip.0, g.lo));
                outs.extend((0..n).zip(gs).flat_map(|(g, (s, lo))| m.skip(g, s, lo)));
            }
            self.stream(outs);
        }

        fn send(&mut self, k: usize, to: NodeId, f: Frame) {
            let mut m = match f {
                Frame::Coord(m) => m,
                Frame::Events(_) | Frame::Gone(_) if to == self.store.0.id => {
                    return self.on_stream(f);
                }
                Frame::Rows { .. } => return self.store.0.respond(to, f),
                f => {
                    if let (false, Frame::Events(e)) = (self.store.send(to, &f), &f) {
                        // Merger node unreachable: drop its subscription (it re-subscribes).
                        let u = Frame::Unsub(stream::Unsub { sid: e.sid });
                        let _ = self.store.0.cores[k].send(CoreIn::Frame(to, u));
                    }
                    return;
                }
            };
            if matches!(&m, C::Position { .. }) {
                if !self.positions.due(to, self.now()) {
                    return;
                }
                m = coalesce(m);
            }
            if let C::Heartbeat { version, lost, done, seal, nonce, .. } = m {
                let at = self.now();
                self.hbs[k] = Hb { version, lost, done, seal, nonce, at };
                let t = self.last_hb.entry(to).or_insert(self.start);
                if t.elapsed() < Duration::from_millis(repl::group::PERIOD / 2) {
                    return;
                }
                *t = Instant::now();
                // Another core's heartbeat must not renew a stalled leader's recovery report.
                // Keep its version, lost and seal evidence until that core speaks again.
                for h in &mut self.hbs {
                    if at > h.at + RECOVERY_MS {
                        h.done.clear();
                    }
                }
                let hbs = &self.hbs;
                // A queued State can still be rejected by a core's durable startup
                // fence. Count only versions actually applied by every core.
                let version = hbs.iter().map(|h| h.version).min().unwrap_or(0);
                {
                    let mut applied = self.store.0.applied.lock().unwrap();
                    if version > applied.0 {
                        *applied = (version, Instant::now());
                    }
                }
                let mut lost: Vec<u32> = hbs.iter().flat_map(|h| h.lost.iter().copied()).collect();
                lost.sort_unstable();
                let types = self.store.0.types.lock().unwrap();
                m = C::Heartbeat {
                    version,
                    lost,
                    done: hbs.iter().flat_map(|h| h.done.iter().copied()).collect(),
                    seal: hbs.iter().flat_map(|h| h.seal.iter().copied()).collect(),
                    watch: types.0.values().any(|c| *c > 0),
                    leaving: self.store.0.leaving.load(Ordering::Relaxed),
                    nonce: hbs[0].nonce,
                };
            }
            match (&mut self.coord, &self.store.0.net) {
                (Some((c, ..)), _) => {
                    let acts =
                        c.handle(self.start.elapsed().as_millis() as u64, self.store.0.id, m);
                    self.coordinate(acts);
                }
                (None, Some(n)) => {
                    n.send(to, repl::encode(&m));
                }
                _ => {}
            }
        }

        /// Executes the embedded coordinator's actions. A batch to persist, and every batch after it
        /// (it may depend on that state), is sent only once the disk thread has persisted it.
        fn coordinate(&mut self, acts: Vec<coord::Act>) {
            let now = self.now();
            let (c, disk) = self.coord.as_mut().unwrap();
            let (d, mut sends) = coordinator::execute(DEV_COORD, now, c, acts);
            let early = disk.early(c.seq(), &mut sends);
            let seq = c.seq();
            let late = disk.submit(d, sends.into_iter().map(|s| s.1).collect(), seq);
            for m in early.into_iter().map(|s| s.1).chain(late.into_iter().flatten()) {
                self.deliver(DEV_COORD, m);
            }
        }

        fn deliver(&mut self, from: NodeId, m: C) {
            if let C::State(_) = &m {
                let C::State(st) = m else { unreachable!("matched C::State above") };
                let newer = self.state.borrow().as_ref().is_none_or(|s| s.version < st.version);
                if newer {
                    // Dev mode has no admin: our tombstone means the data dir changed (lost WAL,
                    // wiped core); every request would 503 forever.
                    if self.coord.is_some() && st.nodes.get(&self.store.0.id).is_none_or(|i| i.dead)
                    {
                        core::fatal("node tombstoned: its data dir lost writes or was wiped");
                    }
                    if let Some(n) = &self.store.0.net {
                        let peers = st.listed().into_iter();
                        n.set_peers(
                            self.store.0.id,
                            peers.map(|id| (id, st.nodes[&id].addr.as_str())),
                        );
                    }
                }
                let st = Arc::new(st);
                self.store.0.to_cores_state(from, Arc::clone(&st));
                // Peer readers route using this state too: every core must receive it before
                // it becomes visible, not just before the router's subscription actions.
                if newer {
                    let old = self.state.send_replace(Some(st.clone()));
                    if let Some(old) = old
                        && old.groups.iter().zip(&st.groups).any(|(a, b)| a.leader != b.leader)
                    {
                        crate::stats::LEADER_UPDATES
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.store.0.pending.redirect(Some(&st));
                    }
                }
                // After the cores: they must know their groups before a `Sub` arrives.
                return self.on_state();
            }
            let g = match &m {
                C::CutAck(ack, through) => {
                    let mut c = self.store.0.cut.lock().unwrap();
                    if ack[0] > c.ack[0] || ack[1] > c.ack[1] {
                        c.ack = *ack;
                        c.through = *through;
                    }
                    return;
                }
                C::Maintenance { req, .. } => {
                    if let Some(tx) = self.store.0.pending.reply(*req, from) {
                        let _ = tx.send(Frame::Coord(m));
                    }
                    return;
                }
                C::Grant { group, .. } | C::Drain { group, .. } => Some(*group),
                C::Released => return self.store.0.released.notify_one(),
                C::Pos { req: coord::PUSH, ep, rev } => {
                    // Each push goes to every core leading a group here (only idle leaders adopt
                    // it): skip one older than the last. Not an equal one:
                    // it answers a coalesced Position poll, and a core applies a push only to the
                    // groups that are idle leaders then (`Host::tick`), so a group that took over
                    // since learns an unchanged position only from it.
                    if (*ep, *rev) < self.positions.1 {
                        return;
                    }
                    let paced = (*ep, *rev) > self.positions.1 || self.positions.2.is_some();
                    self.positions.1 = (*ep, *rev);
                    let now = self.now();
                    if paced && now < self.positions.3 {
                        self.positions.2 = Some((from, m));
                        return;
                    }
                    if paced {
                        (self.positions.2, self.positions.3) = (None, now + PUSH_GAP);
                    }
                    return self.store.0.to_leaders(from, Frame::Coord(m));
                }
                C::Pos { req, .. } | C::Ep { req, .. } => Some((req >> REQ_SHIFT) as u32),
                &C::Fence { group, v, rev, groups } => {
                    let now = self.now();
                    let outs = (self.merger.as_mut())
                        .map_or(vec![], |m| m.fence(group, v, rev, groups, now));
                    return self.stream(outs);
                }
                C::Fences { rev, v } => {
                    let now = self.now();
                    let outs = (self.merger.as_mut()).map_or(vec![], |m| m.fences(v, *rev, now));
                    return self.stream(outs);
                }
                C::State(_) => unreachable!("handled above"),
                _ => return,
            };
            self.store.0.to_cores(from, g, Frame::Coord(m));
        }

        /// The held-back push goes to the cores (`Positions`).
        fn release(&mut self) {
            if let Some((from, m)) = self.positions.2.take() {
                self.positions.3 = self.now() + PUSH_GAP;
                self.store.0.to_leaders(from, Frame::Coord(m));
            }
        }

        fn inbound(&mut self, from: NodeId, b: Bytes) {
            if self.store.0.coords.contains(&from) {
                let msg = repl::decode::<C>(&b);
                let counter = match &msg {
                    Some(C::Grant { .. }) => &GRANT,
                    Some(C::Pos { .. }) => &POS,
                    Some(C::Fence { .. }) => &FENCE,
                    Some(C::Fences { .. }) => &FENCES,
                    Some(C::State(_)) => &STATE,
                    _ => &OTHER,
                };
                counter.fetch_add(1, Ordering::Relaxed);
                if let Some(m) = msg {
                    self.deliver(from, m);
                }
                return;
            }
            if let Some(e) = peer_events(&b) {
                let counter = if e.events.is_empty() { &EMPTY_EVENTS } else { &EVENTS };
                counter.fetch_add(1, Ordering::Relaxed);
                let now = self.now();
                if let Some(m) = &mut self.merger {
                    let outs = m.merge_events(now, e);
                    drop(b);
                    self.stream(outs);
                }
                return;
            }
            let frame = repl::decode::<Frame>(&b);
            let counter = match &frame {
                Some(Frame::Events(e)) if e.events.is_empty() => &EMPTY_EVENTS,
                Some(Frame::Events(_)) => &EVENTS,
                Some(Frame::Sub(_) | Frame::Unsub(_) | Frame::Gone(_) | Frame::Coord(_)) | None => {
                    &OTHER
                }
                Some(_) => &DATA,
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let Some(f) = frame else { return };
            let Err(f) = self.store.0.peer_held(from, f, b) else {
                return;
            };
            match f {
                // A peer's merger subscribes here: the peer is the destination.
                Frame::Sub(s) => self.sub_core(from, s.g, Frame::Sub(s)),
                Frame::Unsub(u) => self.store.0.to_cores(from, None, Frame::Unsub(u)),
                Frame::Coord(_) => {}
                Frame::Events(_) | Frame::Gone(_) => self.on_stream(f),
                _ => unreachable!("data frame handled above"),
            }
        }
    }

    #[cfg(test)]
    #[path = "../../tests/unit/node_router.rs"]
    mod tests;
}
