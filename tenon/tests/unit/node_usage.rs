use super::*;
use crate::api::Identity;
use crate::node::machine::{Batch, Item, MOp, ObjMachine, Step};
use crate::obj::{self, Ctx, Key, Outcome};
use crate::repl::coord::Epoch;
use crate::repl::group::{Entry, Machine};
use crate::repl::host::Apply;
use crate::store::{Lsm, Options, SimDisk};
use serde_json::{Value, json};

fn machine() -> ObjMachine {
    let opts = Options::new(obj::merge, obj::filter);
    let l = Lsm::open(Box::new(SimDisk::new(1)), opts).unwrap();
    ObjMachine::new(std::rc::Rc::new(l.into()), 0, Default::default())
}

fn ctx(quota: Quota) -> Ctx {
    let ident = Identity { user: "a".into(), groups: vec!["system:masters".into()] };
    Ctx { quota, ident, ..Default::default() }
}

fn create(name: &str, object: Value) -> Op {
    let key = Key {
        tenant: "t".into(),
        group: "test.io".into(),
        plural: "things".into(),
        ns: String::new(),
        name: name.into(),
    };
    Op::Create { key, object }
}

fn submit(op: Op, quota: Quota) -> Arc<Submit> {
    Arc::new(Submit { op, ctx: ctx(quota), exp: vec![] })
}

/// Apply speculatively only. The test can persist a prefix separately with `try_apply`.
fn stage(m: &mut ObjMachine, rev: u64, op: MOp) -> (Entry, Vec<Outcome>) {
    let (data, r) = m.eval(&op, rev);
    let outs = r.unwrap();
    if let Some(d) = &data {
        m.apply(rev, d);
    }
    (Entry { rev, data: data.map(Into::into) }, outs)
}

fn counter(e: &Entry, g: u32) -> Option<Usage> {
    let b: Batch = crate::repl::decode(e.data.as_deref()?).unwrap();
    let (t, _, v) = b.muts.iter().find(|(_, k, _)| k[..] == key(g, "t"))?;
    Some(if *t == 1 { Usage::default() } else { Usage::decode(v).unwrap() })
}

fn size(out: &Outcome) -> i64 {
    out.object().to_string().len() as i64
}

#[test]
fn polls_only_advance_through_applied_and_rebase_on_lost_reply_or_reset() {
    let mut m = machine();
    let op = |n| MOp::Op(submit(create(n, json!({})), Quota::default()));
    let (a, _) = stage(&mut m, 1, op("a"));
    let first = m.usage(0).unwrap();
    assert!(first.full);
    let (b, _) = stage(&mut m, 2, op("b"));
    m.committed(2); // emitted, but the apply gate still holds both
    let empty = m.usage(first.token).unwrap();
    assert!(!empty.full && empty.rows.is_empty());
    let apply = |m: &mut ObjMachine, e: &Entry| {
        let mut kv = vec![];
        assert!(m.try_apply(0, e, &mut kv));
        let k = repl::host::key(b'a', 0, &[]);
        kv.push(crate::store::Mutation::Put(k, repl::encode(&(e.rev, e.rev)).into()));
        m.lsm.borrow_mut().write(kv).unwrap();
        m.committed(e.rev);
    };
    apply(&mut m, &a);
    let one = m.usage(empty.token).unwrap();
    assert_eq!(one.rows, [("t".into(), counter(&a, 0).unwrap())]);
    apply(&mut m, &b);
    let two = m.usage(one.token).unwrap();
    assert_eq!(two.rows, [("t".into(), counter(&b, 0).unwrap())]);
    assert!(m.usage(two.token).unwrap().rows.is_empty());
    let retry = m.usage(one.token).unwrap(); // caller never got `two`
    assert!(retry.full);
    m.reset();
    assert!(m.usage(retry.token).unwrap().full);
}

#[test]
fn coalesces_and_rebases_instead_of_retaining_unbounded_changes() {
    let mut d = Dirty::default();
    let token = d.take(0).unwrap().token;
    let k = key(0, "t");
    let v = repl::encode(&Usage { objects: -1, bytes: -500 });
    d.stage(1, &k, Some(&v));
    d.stage(2, &k, None);
    d.committed(2);
    let deleted = d.take(token).unwrap();
    assert_eq!(deleted.rows, [("t".into(), Usage::default())]);
    for i in 0..=MAX_DIRTY {
        d.stage(3, &key(0, &i.to_string()), Some(&v));
        d.committed(3);
    }
    assert!(d.take(deleted.token).unwrap().full);
    for _ in 0..=MAX_DIRTY {
        d.stage(4, &k, Some(&v));
    }
    assert!(d.take(0).is_err());
    d.committed(4);
    assert!(d.take(0).unwrap().full);
}

#[tokio::test]
async fn late_peers_get_the_latest_value_or_a_baseline_but_never_refresh_stale_usage() {
    let st = Store::spawn(None, Duration::from_secs(60));
    let src = source(&st.st().await.unwrap()).unwrap();
    let mut report = Report {
        source: src,
        started: Instant::now(),
        token: 1,
        totals: BTreeMap::new(),
        total: Usage::default(),
        history: VecDeque::new(),
    };
    for token in 2..=HISTORY as u64 + 2 {
        let value = Usage { objects: 1, bytes: token as i64 };
        let rows = vec![("t".into(), value)];
        report.replace(Update { token, rows, ..Default::default() }, Instant::now(), true);
    }
    let full = report.page(1, "");
    let changes = report.page(2, "");
    assert!(full.full && !changes.full);
    assert_eq!(changes.rows, full.rows);
    assert_eq!(changes.rows.len(), 1);
    assert_eq!(report.total, changes.rows[0].1);
    report.started = Instant::now() - FRESH;
    let (_tx, rx) = watch::channel(Some(report));
    assert!(st.0.usage.set(rx).is_ok());
    assert_eq!(st.cell_usage(), None);
    assert_eq!(st.usage("t").unwrap_err().code, 503);
    assert!(st.usage_local(2, None, changes.token, "").await.is_err());
    st.shutdown().await;
}

#[test]
fn speculative_patch_reset_and_signed_split() {
    let mut m = machine();
    let op = |o| MOp::Op(submit(o, Quota::default()));
    let a = create("a", json!({"spec":{"text":"x".repeat(20000)}}));
    let k = a.key().clone();
    let (first, a) = stage(&mut m, 1, op(a));
    let bytes = size(&a[0]);
    assert_eq!(counter(&first, 0), Some(Usage { objects: 1, bytes }));
    let (_, b) = stage(&mut m, 2, op(create("b", json!({}))));
    let patch = Op::PatchMerge { key: k.clone(), patch: json!({"spec":{"more":"é"}}) };
    let (third, p) = stage(&mut m, 3, op(patch));
    assert_eq!(p[0].record.chain, 1, "stored as a merge operand");
    let total = Usage { objects: 2, bytes: size(&b[0]) + size(&p[0]) };
    assert_eq!(counter(&third, 0), Some(total));

    // Only the first create survived. A delete here would zero this group's counter.
    let mut kv = vec![];
    assert!(m.try_apply(0, &first, &mut kv));
    m.lsm.borrow_mut().write(kv).unwrap();
    m.reset();
    let del = op(Op::Delete { key: k, uid: None, rv: None });
    assert_eq!(counter(&stage(&mut m, 4, del.clone()).0, 0), Some(Usage::default()));

    // Instead the parent loses *all* ranges before the delete; the sibling starts at 0.
    let ranges = vec![(0, 1)];
    let topo = core::Topo::default();
    *topo.borrow_mut() = core::TopoV::new(vec![Epoch { e: 2, ranges: ranges.clone() }], [0, 0]);
    let mut sibling = ObjMachine::new(m.lsm.clone(), 1, topo);
    let (last, _) = stage(&mut sibling, 5, del);
    assert_eq!(counter(&last, 1), Some(Usage { objects: -1, bytes: -bytes }));
    for g in 0..2 {
        assert_eq!(core::row_owner(&ranges, &key(g, "t"), &[]), Some(g));
    }
}

#[test]
fn admission_precedes_locks_and_commit_but_never_finish() {
    let mut m = machine();
    let quota = Quota(Some(Arc::new(Limits {
        objects: Some(1),
        bytes: None,
        sample: Some((Instant::now(), Usage::default())),
    })));
    let write = |name| Item::Write(submit(create(name, json!({})), quota.clone()));
    let primary = write("a").key();
    let prep = Step::Prepare { tx: 1, primary: primary.clone().into() };
    let decide = |commit| Step::Decide {
        tx: 1,
        primary: primary.clone().into(),
        commit,
        parts: vec![write("b").key().into()],
        until: u64::MAX,
    };
    for step in [Step::One, prep.clone(), decide(true)] {
        let op = MOp::Txn { step, items: vec![write("a"), write("b")] };
        let (d, r) = m.eval(&op, 1);
        assert!(d.is_none());
        assert_eq!(r.unwrap_err().code, 403, "growth checked across both writes");
    }
    let prepare = MOp::Txn { step: prep, items: vec![write("b")] };
    let (lock, _) = stage(&mut m, 2, prepare.clone());
    assert_eq!(counter(&lock, 0), None);
    let commit = MOp::Txn { step: decide(true), items: vec![write("a")] };
    let (decision, a) = stage(&mut m, 3, commit);
    assert_eq!(counter(&decision, 0), Some(Usage { objects: 1, bytes: size(&a[0]) }));
    let finish = Step::Finish { tx: 1, at: 3, keys: vec![write("b").key().into()] };
    let finish = MOp::Txn { step: finish, items: vec![] };
    let (done, b) = stage(&mut m, 4, finish.clone());
    let both = Usage { objects: 2, bytes: size(&a[0]) + size(&b[0]) };
    assert_eq!(counter(&done, 0), Some(both));
    assert!(stage(&mut m, 5, finish).0.data.is_none());

    m.reset();
    stage(&mut m, 6, prepare);
    let abort = MOp::Txn { step: decide(false), items: vec![write("a"), write("b")] };
    assert_eq!(counter(&stage(&mut m, 7, abort).0, 0), None);
    let step = Step::Finish { tx: 1, at: 0, keys: vec![write("b").key().into()] };
    let (release, outs) = stage(&mut m, 8, MOp::Txn { step, items: vec![] });
    assert!(outs.is_empty());
    assert_eq!(counter(&release, 0), None);
}

#[test]
fn stale_or_over_storage_still_allows_cleanup() {
    let mut m = machine();
    let a = create("a", json!({"metadata":{"finalizers":["f","g"]}}));
    let key = a.key().clone();
    let (_, created) = stage(&mut m, 1, MOp::Op(submit(a, Quota::default())));
    let used = Usage { objects: 1, bytes: size(&created[0]) };
    let limit = |at| {
        let limits = Limits { objects: Some(0), bytes: Some(0), sample: Some((at, used)) };
        Quota(Some(Arc::new(limits)))
    };
    let patch = |p| Op::PatchMerge { key: key.clone(), patch: p };
    let stale = limit(Instant::now() - FRESH);
    for (q, code) in [(limit(Instant::now()), 403), (stale.clone(), 503)] {
        let op = MOp::Op(submit(patch(json!({"spec":{"more":true}})), q));
        assert_eq!(m.eval(&op, 2).1.unwrap_err().code, code);
    }
    let clean = |o| MOp::Op(submit(o, stale.clone()));
    let del = Op::Delete { key: key.clone(), uid: None, rv: None };
    let (mark, marked) = stage(&mut m, 3, clean(del));
    assert!(size(&marked[0]) > used.bytes);
    assert_eq!(counter(&mark, 0).unwrap().bytes, size(&marked[0]));
    let remove = |fs| clean(patch(json!({"metadata":{"finalizers":fs}})));
    stage(&mut m, 10_000_000, remove(json!(["g"])));
    let (last, _) = stage(&mut m, 10_000_001, remove(json!([])));
    assert_eq!(counter(&last, 0), Some(Usage::default()));
}

#[tokio::test]
async fn reports_cover_pages_builtins_and_unlimited_tenants() {
    let st = Store::spawn(None, Duration::from_secs(60));
    assert_eq!(st.usage("t").unwrap_err().code, 503);
    let cold = ctx(st.quota("t", Some(1), None));
    assert_eq!(st.op(create("a", json!({})), cold).await.unwrap_err().code, 503);
    let c = ctx(Quota::default());
    let builtin = |uid: &str, plural: &str, name: &str, object| {
        let key = Key {
            tenant: uid.into(),
            group: obj::BUILTIN_GROUP.into(),
            plural: plural.into(),
            name: name.into(),
            ns: String::new(),
        };
        Op::Create { key, object }
    };
    let role = |uid: &str| builtin(uid, "tenonroles", "r", json!({"rules":[]}));
    let spec = json!({"group":"test.io", "names":{"plural":"things","kind":"Thing"},
        "scope":"Cluster", "versions":[{"name":"v1","served":true}]});
    let trd = builtin("t", "tenonresourcedefinitions", "things.test.io", json!({"spec":spec}));
    let writes = [trd, role("t")].map(|o| (o, c.clone()));
    let out = st.txn(vec![], writes.into()).await.unwrap();
    // Force a second page of logical group zero, using distinct tenant UIDs.
    let topology = st.state().unwrap();
    let ops = (0..100 * PAGE).map(|i| role(&format!("uid{i}")));
    let group = ops.filter(|o| crate::node::route(&topology, &o.key().data()) == 0);
    let writes: Vec<_> = group.take(PAGE + 1).map(|o| (o, c.clone())).collect();
    assert_eq!(writes.len(), PAGE + 1);
    let uids: Vec<_> = writes.iter().map(|(o, _)| o.key().tenant.clone()).collect();
    st.txn(vec![], writes).await.unwrap();
    st.start_usage();
    let mut rx = st.0.usage.get().unwrap().clone();
    let ready = rx.wait_for(Option::is_some);
    drop(tokio::time::timeout(Duration::from_secs(10), ready).await.unwrap().unwrap());
    assert!(uids.iter().all(|uid| st.usage(uid).unwrap().objects == 1));
    let before = st.cell_usage().unwrap();
    assert_eq!(before.objects, uids.len() as i64 + 2);
    let deleted = st.usage(&uids[0]).unwrap();
    assert_eq!(st.usage("t").unwrap(), Usage { objects: 2, bytes: out.iter().map(size).sum() });
    assert_eq!(st.usage("unknown").unwrap(), Usage::default());
    let full = ctx(st.quota("t", Some(2), None));
    assert_eq!(st.op(create("a", json!({})), full).await.unwrap_err().code, 403);
    let baseline = st.pull_totals(st.id(), 0).await.unwrap();
    assert!(baseline.full && baseline.rows.len() == uids.len() + 1);
    let idle = st.pull_totals(st.id(), baseline.token).await.unwrap();
    assert!(!idle.full && idle.rows.is_empty());
    let del = Op::Delete { key: role(&uids[0]).key().clone(), uid: None, rv: None };
    st.op(del, c).await.unwrap();
    let ready = rx.wait_for(|r| r.as_ref().is_some_and(|r| !r.totals.contains_key(&uids[0])));
    drop(tokio::time::timeout(Duration::from_secs(10), ready).await.unwrap().unwrap());
    let delta = st.pull_totals(st.id(), baseline.token).await.unwrap();
    assert!(!delta.full);
    assert_eq!(delta.rows, [(uids[0].clone(), Usage::default())]);
    let mut after = st.cell_usage().unwrap();
    after += deleted;
    assert_eq!(after, before);
    st.shutdown().await;
}

/// Exercise both directions of the protocol over the real peer transport. The write's
/// leader sends its contribution to a different node, then pulls the total back. After
/// losing the collector, both survivors must recover the baseline and see the delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn peers_rebuild_after_collector_loss() {
    use crate::net::{Auth, Net, Role, Tls};
    use crate::tls::{ca, cert, dir};
    let d = dir("usage-peers");
    ca(&d, "ca");
    cert(&d, "ca", "c", "tenon:coordinator:1");
    cert(&d, "ca", "n", "tenon:node:*");
    let file = |f| d.join(f).display().to_string();
    let listeners: Vec<_> =
        (0..4).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addr: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    drop(listeners);
    let mut args = vec![
        "tenon".into(),
        "coordinator".into(),
        "--id=1".into(),
        "--groups=3".into(),
        format!("--listen={}", addr[0]),
        format!("--coordinator=1={}", addr[0]),
        format!("--data={}", file("coord")),
        format!("--cert={}", file("c.crt")),
        format!("--key={}", file("c.key")),
        format!("--ca={}", file("ca.crt")),
    ];
    args.extend((1..4).map(|i| format!("--node={}={}", i + 1, addr[i])));
    let voter = tokio::spawn(async move { crate::coordinator::run(&args).await.unwrap() });
    let mut nodes = vec![];
    for i in 1..4 {
        let id = i as u32 + 1;
        let peers = (0..4).filter(|&j| j != i).map(|j| {
            let role = if j == 0 { Role::Coordinator } else { Role::Node };
            (j as u32 + 1, (role, addr[j].to_string()))
        });
        let tls = Tls { cert: file("n.crt"), key: file("n.key"), ca: file("ca.crt") };
        let net = Net::start(id, addr[i], peers.collect(), Auth::Tls(tls), false).await.unwrap();
        let cfg = crate::node::Config {
            id,
            data: vec![],
            retention: Duration::from_secs(60),
            cores: 1,
            coords: vec![(1, addr[0].to_string())],
            disks: vec![],
        };
        let st = Store::start(cfg, Some(net)).unwrap();
        st.set_ctx(Arc::new(|_, _, _, _, _| Box::pin(async { Ok(ctx(Quota::default())) })));
        st.start_usage();
        nodes.push(st);
    }
    async fn seen(nodes: &[Store], gone: NodeId, want: Usage) {
        for st in nodes {
            let mut rx = st.0.usage.get().unwrap().clone();
            let ready = rx.wait_for(|r| {
                r.as_ref().is_some_and(|r| {
                    r.source.node != gone
                        && r.started.elapsed() < FRESH
                        && r.totals.get("t").copied().unwrap_or_default() == want
                })
            });
            drop(tokio::time::timeout(Duration::from_secs(20), ready).await.unwrap().unwrap());
        }
    }
    seen(&nodes, 0, Usage::default()).await;
    let st = nodes[0].state().unwrap();
    let collector = st.groups[0].leader;
    let a = (0..100)
        .map(|i| create(&format!("a{i}"), json!({})))
        .find(|op| {
            let g = crate::node::route(&st, &op.key().data());
            st.groups[g as usize].leader != collector
        })
        .unwrap();
    let del = Op::Delete { key: a.key().clone(), uid: None, rv: None };
    let out = nodes[0].op(a, ctx(Quota::default())).await.unwrap();
    let want = Usage { objects: 1, bytes: size(&out) };
    seen(&nodes, 0, want).await;
    let i = nodes.iter().position(|s| s.id() == collector).unwrap();
    nodes.remove(i).shutdown().await;
    seen(&nodes, collector, want).await;
    nodes[0].op(del, ctx(Quota::default())).await.unwrap();
    seen(&nodes, collector, Usage::default()).await;
    for st in nodes {
        st.shutdown().await;
    }
    voter.abort();
    let _ = voter.await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while crate::store::disk::lock_dir(&d.join("coord")).is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(d).unwrap();
}
