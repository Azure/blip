//! Dynamic Controller lifecycle, Lua scheduling and status reporting. Scripts share
//! Controller workers; the client batches reads and commits on the process runtime.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod guest;
use crate::lua::{Host, Request, Script, StreamRead};
use crate::spec::{Mode, Spec, Tenant, parse};
use crate::{API_VERSION, Obj, fleet, stream};
use mlua::Thread;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tenon_client::runtime::{
    Discovery, Effects, Failure, KeyQueue, Lease, Membership, Program, ReadBatch, ReadReply,
    ReadResults, Runtime, Start, Step, discover,
};
use tenon_client::{Api, Client, Error, MERGE_PATCH, Meta, SHARDS, Transaction};
use tokio::runtime::{Builder, Handle};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// How long a status write is trusted before it is sent again, and how often a shard's errors
/// are rewritten while some remain.
const RESEND: Duration = Duration::from_secs(30);
/// Maximum worker threads per Controller, shared across all tenant instances.
const GROUPS: u32 = 8;

pub struct Opts {
    pub name: String,
    pub extensions: Option<Arc<crate::http::Server>>,
    pub membership: Membership,
    /// Reconciles running at once, per Controller.
    pub reconciles: usize,
    /// Bytes per script.
    pub memory: usize,
    /// How long a script may run before returning or yielding.
    pub timeout: Duration,
}

type Worker = (Handle, tokio::sync::oneshot::Sender<()>);

fn start_worker() -> Worker {
    let own = Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("a runtime");
    let handle = own.handle().clone();
    let (stop, done) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = own.block_on(done);
    });
    (handle, stop)
}

// Tenant UID (empty for the platform) and the cell to follow, if enabled.
type Instance = (String, Option<u32>);

// Use the same tenant membership and leases as the fleet runtime. Only copy
// platform-owned definitions, never scripts or grants. A pre-existing local
// type must be resolved by its owner, not silently promoted to managed.
async fn provision(client: &Client, uid: &str) -> Result<(), String> {
    let definitions = |c: &Client| Api::<Obj>::new(c, "tenon.io/v1", "tenonresourcedefinitions");
    let target = definitions(&client.tenant(uid));
    for name in [
        "keepalives.coordination.tenon.io",
        "controllers.mortise.tenon.io",
    ] {
        let object = match target.get("", name).await {
            Ok(obj) => obj,
            Err(e) if e.code == 404 => {
                let mut obj = definitions(client)
                    .get("", name)
                    .await
                    .map_err(|e| e.to_string())?;
                if obj.rest["spec"]["managed"] != true
                    || !obj.metadata.deletion_timestamp.is_empty()
                {
                    return Err(format!("missing managed platform definition {name}"));
                }
                obj.metadata = Meta {
                    name: name.into(),
                    ..Meta::default()
                };
                obj.rest.remove("status");
                target.create("", &obj).await.map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        if object.rest["spec"]["managed"] != true
            || !object.metadata.deletion_timestamp.is_empty()
            || name.starts_with("controllers.") && object.rest["spec"]["createOnly"] != true
        {
            return Err(format!("conflicting tenant definition {name}"));
        }
    }
    Ok(())
}

struct Status {
    rv: String,
    errors: HashMap<String, HashMap<u32, String>>,
}

fn error_slot(tenant: &str, shard: u32) -> String {
    if tenant.is_empty() {
        shard.to_string()
    } else {
        format!("{tenant}/{shard}")
    }
}

impl Status {
    // Index one discovery snapshot for all workers. An error in another tenant
    // should cost an idle reporter just a lookup, even for an all-shard lease.
    fn new(rv: String, raw: Value) -> Self {
        let mut errors = HashMap::<String, HashMap<u32, String>>::new();
        if let Value::Object(slots) = raw {
            for (slot, value) in slots {
                let (tenant, shard) = slot.rsplit_once('/').unwrap_or(("", &slot));
                if let (Ok(s), Value::String(message)) = (shard.parse::<u32>(), value)
                    && s < SHARDS
                    && slot == error_slot(tenant, s)
                {
                    errors.entry(tenant.into()).or_default().insert(s, message);
                }
            }
        }
        Self { rv, errors }
    }
}

struct Running {
    name: String,
    definition: Arc<Definition>,
    status: watch::Sender<Status>,
    workers: [Option<Worker>; GROUPS as usize],
    next: usize,
    tasks: HashMap<String, (Option<u32>, JoinSet<()>)>,
    permits: Arc<Semaphore>,
}

impl Running {
    fn start(&mut self, client: &Client, opts: &Arc<Opts>, (uid, cell): Instance) {
        let parsed = self.definition.parsed.as_ref().ok();
        if matches!(parsed.map(|s| &s.mode), Some(Mode::Inactive)) {
            return;
        }
        let client = if uid.is_empty() {
            client.clone()
        } else {
            client.tenant(&uid)
        };
        // Sharded instances take a full turn. Singletons take just the next
        // worker, independent of their home lease.
        let groups = if parsed.is_some_and(Spec::sharded) {
            GROUPS
        } else {
            1
        };
        let mut tasks = JoinSet::new();
        for g in 0..groups {
            let (worker, _) = self.workers[self.next].get_or_insert_with(start_worker);
            self.next = (self.next + 1) % GROUPS as usize;
            let mask = (0..SHARDS)
                .filter(|s| s % groups == g)
                .fold(0u64, |m, s| m | 1 << s);
            let ctl = (
                self.name.clone(),
                self.definition.clone(),
                mask,
                self.permits.clone(),
            );
            let f = control(
                ctl,
                client.clone(),
                (uid.clone(), cell),
                self.status.subscribe(),
                opts.clone(),
                Handle::current(),
            );
            tasks.spawn_on(f, worker);
        }
        self.tasks.insert(uid, (cell, tasks));
    }

    // Join before replacing an instance: a cancelled worker publishes its
    // last cursor and pending work as it drops, on another thread.
    async fn stop(&mut self) {
        for (_, tasks) in self.tasks.values_mut() {
            tasks.abort_all()
        }
        for (_, tasks) in self.tasks.values_mut() {
            tasks.shutdown().await
        }
    }

    async fn tenant(
        &mut self,
        client: &Client,
        opts: &Arc<Opts>,
        old: Option<&Tenant>,
        new: Option<&Tenant>,
    ) {
        let Some(selection) = self.definition.parsed.as_ref().ok().and_then(Spec::tenants) else {
            return;
        };
        let wanted = new.and_then(|t| selection.select(t));
        if let Some(old) = old {
            if let Some((uid, cell)) = &wanted
                && *uid == old.uid
                && self.tasks.get(uid).is_some_and(|t| t.0 == *cell)
            {
                return;
            }
            if let Some((_, mut tasks)) = self.tasks.remove(&old.uid) {
                tasks.shutdown().await;
            }
        }
        if let Some(instance) = wanted {
            self.start(client, opts, instance)
        }
    }
}

// Only a completed replacement can remove members that disappeared during a gap.
fn changes<T, R>(update: Discovery<T>, current: &HashMap<String, R>) -> Vec<(String, Option<T>)> {
    match update {
        Discovery::Replace(fresh) => {
            let mut changes: Vec<_> = current
                .keys()
                .filter(|name| !fresh.contains_key(*name))
                .map(|name| (name.clone(), None))
                .collect();
            changes.extend(fresh.into_iter().map(|(name, value)| (name, Some(value))));
            changes
        }
        Discovery::Change(name, value) => vec![(name, value)],
        Discovery::Bookmark => vec![],
    }
}

/// Only platform definitions are executable. A status update touches just its
/// reporters; a tenant update visits just that tenant's instances.
pub async fn run(
    client: Client,
    opts: Arc<Opts>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    let api = Api::<Obj>::new(&client, API_VERSION, "controllers");
    let mut definitions = discover(api, String::new(), |mut o| {
        let status = Status::new(
            o.metadata.resource_version,
            o.rest.remove("status").unwrap_or_default()["errors"].take(),
        );
        Some((
            o.metadata.uid,
            o.rest.remove("spec").unwrap_or_default(),
            status,
        ))
    });
    let mut placements = client.fleet().then(|| {
        let api = Api::<Obj>::new(&client, "tenon.io/v1", "tenontenants");
        discover(api, String::new(), Tenant::live)
    });
    let (mut defined, mut placed) = (false, placements.is_none());
    let mut running = HashMap::<String, Running>::new();
    let mut tenants = HashMap::<String, Tenant>::new();
    let mut held = opts.membership.shards();
    let mut mask = *held.borrow_and_update();
    let mut work = KeyQueue::default();
    let mut installing = JoinSet::new();
    loop {
        let mut prune = false;
        tokio::select! {
            _ = &mut shutdown => break,
            Some((_, update)) = definitions.recv() => {
                defined = true;
                prune = matches!(update, Discovery::Replace(_));
                for (name, value) in changes(update, &running) {
                    let Some((uid, spec, status)) = value else {
                        if let Some(mut r) = running.remove(&name) { r.stop().await }
                        prune = true;
                        continue;
                    };
                    if let Some(r) = running.get(&name) && r.definition.uid == uid && r.definition.spec == spec {
                        r.status.send_replace(status);
                        continue;
                    }
                    if let Some(mut r) = running.remove(&name) {
                        r.stop().await;
                        prune = true;
                    }
                    eprintln!("mortise: {name}: starting");
                    let parsed = parse(&spec).and_then(|s| s.for_process(&name, client.fleet(), opts.extensions.is_some()));
                    let mut r = Running {
                        name: name.clone(),
                        definition: Arc::new(Definition { uid, parsed, spec }),
                        status: watch::channel(status).0,
                        workers: Default::default(),
                        next: 0,
                        tasks: HashMap::new(),
                        permits: Arc::new(Semaphore::new(opts.reconciles)),
                    };
                    r.start(&client, &opts, (String::new(), None));
                    for t in tenants.values() { r.tenant(&client, &opts, None, Some(t)).await }
                    running.insert(name, r);
                }
            }
            Some((_, update)) = async { placements.as_mut().unwrap().recv().await }, if placements.is_some() => {
                placed = true;
                prune = matches!(update, Discovery::Replace(_));
                for (name, value) in changes(update, &tenants) {
                    let old = tenants.get(&name);
                    if old == value.as_ref() { continue }
                    prune |= old.is_some();
                    for r in running.values_mut() { r.tenant(&client, &opts, old, value.as_ref()).await }
                    if let Some(t) = value {
                        if mask >> Runtime::home_for(&name, None) & 1 != 0 { work.push(&name, Instant::now()) }
                        tenants.insert(name, t);
                    } else { tenants.remove(&name); }
                }
            }
            result = held.changed() => {
                if result.is_err() { break }
                let new = *held.borrow_and_update();
                let gained = new & !mask;
                mask = new;
                if gained != 0 {
                    prune = true;
                    for name in tenants.keys() {
                        if gained >> Runtime::home_for(name, None) & 1 != 0 { work.push(name, Instant::now()) }
                    }
                }
            }
            _ = async { tokio::time::sleep_until(work.deadline().unwrap()).await }, if installing.is_empty() && work.deadline().is_some() => {
                let Some(name) = work.pop() else { continue };
                if mask >> Runtime::home_for(&name, None) & 1 != 0 && let Some(t) = tenants.get(&name) {
                    let (client, uid) = (client.clone(), t.uid.clone());
                    installing.spawn(async move { (name, provision(&client, &uid).await) });
                } else { work.finish(&name, Ok(())) }
            }
            Some(Ok((name, result))) = installing.join_next() => {
                if let Err(e) = &result { eprintln!("mortise: provisioning {name}: {e}"); }
                work.finish(&name, result);
            }
        }
        // Never prune while either membership scan is incomplete. Waiting
        // singletons need their checkpoint even before acquiring the lease.
        if prune && defined && placed {
            opts.membership.retain(|n| {
                let (uid, name) = n.split_once('/').unwrap_or(("", n));
                running.get(name).is_some_and(|r| r.tasks.contains_key(uid))
            });
        }
    }
    for r in running.values_mut() {
        r.stop().await
    }
}

struct Definition {
    uid: String,
    spec: Value,
    parsed: Result<Spec, String>,
}

struct Interpreter {
    timings: Option<(String, Timings)>,
    script: Option<Script>,
    reporter: Option<Reporter>,
}

/// Writes only the Controller error slots owned by this worker. Fleet runs
/// its own interpreter and uses the same reporter directly.
pub(crate) struct Reporter {
    fatal: Option<String>,
    home: u32,
    on_home: bool,
    name: String,
    tenant: String,
    platform: Client,
    status: watch::Receiver<Status>,
    rt: Handle,
    sent: HashMap<u32, (bool, Instant)>,
    failed: Arc<AtomicU64>,
}

async fn control(
    (name, definition, group, reconciles): (String, Arc<Definition>, u64, Arc<Semaphore>),
    client: Client,
    (tenant, cell): Instance,
    status: watch::Receiver<Status>,
    opts: Arc<Opts>,
    rt: Handle,
) {
    let mut runtime = Runtime {
        name: if tenant.is_empty() {
            name.clone()
        } else {
            format!("{tenant}/{name}")
        },
        home_shard: definition.parsed.as_ref().ok().and_then(|s| s.home_shard),
        spec: String::new(),
        group,
        reconciles,
        share: (opts.reconciles / GROUPS as usize).max(1),
        rt,
        membership: opts.membership.clone(),
        watches: Vec::new(),
    };
    let on_home = !tenant.is_empty() && definition.parsed.as_ref().is_ok_and(|s| !s.sharded());
    if let Ok(spec) = &definition.parsed
        && let Mode::Fleet(plan) = &spec.mode
    {
        runtime.spec = format!("{}/{}", definition.uid, definition.spec);
        runtime.watches = spec.watches.clone();
        let reporter = Reporter::new(
            &runtime.rt,
            runtime.home(),
            (name, tenant, true),
            &client,
            status,
        );
        // Keep the fleet event loop out of every tenant's waiting task, just
        // as run_on_home allocates its controller loop only on acquisition.
        Box::pin(fleet::run(
            runtime,
            client,
            opts,
            &spec.script,
            plan,
            reporter,
        ))
        .await;
        return;
    }
    let load = |runtime: &mut Runtime| {
        runtime.spec = definition.spec.to_string();
        load_lua(
            runtime,
            (name.clone(), tenant.clone(), on_home),
            definition.parsed.as_ref().map_err(Clone::clone),
            client.clone(),
            status.clone(),
            &opts,
        )
    };
    if on_home {
        runtime.run_on_home(client.clone(), cell, load).await
    } else {
        let lua = load(&mut runtime);
        Box::pin(runtime.run(client, lua)).await
    }
}

fn load_lua(
    runtime: &mut Runtime,
    (name, tenant, on_home): (String, String, bool),
    spec: Result<&Spec, String>,
    client: Client,
    status: watch::Receiver<Status>,
    opts: &Opts,
) -> Interpreter {
    let script = spec.and_then(|spec| {
        let script = script(&name, spec, opts.memory, opts.timeout, false)?;
        script.host().bind_subresources(&spec.watches, &client);
        runtime.watches = spec.watches.clone();
        Ok(script)
    });
    let mut lua = reporter(runtime, (name, tenant, on_home), Some((&client, status)));
    match script {
        Ok(s) => lua.script = Some(s),
        Err(e) => {
            let reporter = lua.reporter.as_mut().expect("platform status");
            if runtime.group & (1 << reporter.home) != 0 {
                eprintln!("mortise: {}: {e}", reporter.name);
            }
            reporter.fatal = Some(e);
        }
    }
    lua
}

fn script(
    name: &str,
    spec: &Spec,
    memory: usize,
    timeout: Duration,
    bounded: bool,
) -> Result<Script, String> {
    let names = spec.watches.iter().map(|w| w.name.clone()).collect();
    let mut host = Host::new(names);
    host.budget = bounded.then_some(0);
    Script::new(name, &spec.script, host, memory, timeout)
}

// Guests have timing diagnostics too, but report load through their member
// lease and have no platform client or Controller status state.
fn reporter(
    runtime: &Runtime,
    (name, tenant, on_home): (String, String, bool),
    platform: Option<(&Client, watch::Receiver<Status>)>,
) -> Interpreter {
    Interpreter {
        timings: (std::env::var("MORTISE_TIMINGS").as_deref() == Ok("1"))
            .then(|| (name.clone(), Timings::default())),
        script: None,
        reporter: platform.map(|(client, status)| {
            Reporter::new(
                &runtime.rt,
                runtime.home(),
                (name, tenant, on_home),
                client,
                status,
            )
        }),
    }
}

struct Job {
    budget: Option<usize>,
    yielded: Option<Instant>,
    thread: Thread,
    key: String,
    transaction: Option<Box<Transaction>>,
    req: Option<ReadBatch>,
    io: Option<Box<JobIo>>,
}

// Only subresource calls wake outside the normal transaction batches. Dropping
// the job cancels the future, but a dispatched POST may already have taken effect.
struct JobIo {
    waker: Waker,
    lease: Option<Lease>,
    read: Option<StreamRead>,
    pending: Option<IoFuture>,
}

type IoFuture = Pin<Box<dyn Future<Output = Result<IoBatch, Failure>> + Send>>;

enum IoBatch {
    Reads(ReadResults, Option<(usize, stream::ReadPage)>),
    Steer(Vec<Option<Value>>),
}

/// One controller thread, reset on the runtime's one-second status tick.
/// Read waits include batching, transparent retries and dispatch back to Lua.
#[derive(Default)]
struct Timings {
    last: Option<Instant>,
    busy: Duration,
    longest: Duration,
    wait: Duration,
    reads: u64,
    conflicts: u64,
}

impl Timings {
    fn callback(&mut self, elapsed: Duration) {
        self.busy += elapsed;
        self.longest = self.longest.max(elapsed);
    }

    fn summary(&mut self, now: Instant) -> Option<String> {
        let sample = std::mem::take(self);
        self.last = Some(now);
        let gap = sample.last.map_or(Duration::ZERO, |last| now - last);
        if gap < Duration::from_millis(1250)
            && sample.busy < Duration::from_millis(500)
            && sample.longest.max(sample.wait) < Duration::from_millis(250)
            && sample.conflicts == 0
        {
            return None;
        }
        Some(format!(
            "tick_gap_ms={} callback_total_ms={} callback_max_ms={} read_wait_max_ms={} reads={} read_409={}",
            gap.as_millis(),
            sample.busy.as_millis(),
            sample.longest.as_millis(),
            sample.wait.as_millis(),
            sample.reads,
            sample.conflicts
        ))
    }
}

fn drain(h: &mut Host, q: &mut Effects) {
    let now = Instant::now();
    q.queued.extend(
        h.queued
            .drain(..)
            .map(|(k, secs)| (k, now + Duration::from_secs_f64(secs))),
    );
    q.resync = std::mem::take(&mut h.resync);
}

impl Program for Interpreter {
    type Job = Job;
    const SHARED_CACHE: bool = true;

    fn start(&mut self, start: Start<'_>) -> Result<Job, String> {
        let script = self.script.as_ref().unwrap();
        let thread = script.start()?;
        let host = script.host();
        let steering = !host.sandboxes.is_empty();
        let io = (steering || !host.streams.is_empty()).then(|| {
            Box::new(JobIo {
                waker: start.waker(),
                lease: steering.then(|| start.lease()),
                read: None,
                pending: None,
            })
        });
        Ok(Job {
            // Each reconcile starts a fresh byte count under the script's policy.
            budget: host.budget.map(|_| 0),
            yielded: None,
            thread,
            key: start.key.into(),
            transaction: Some(Box::new(start.transaction)),
            req: None,
            io,
        })
    }

    fn resume(
        &mut self,
        job: &mut Job,
        reply: Option<Result<&mut [Value], Error>>,
        q: &mut Effects,
    ) -> Result<Step, Failure> {
        let script = self.script.as_ref().unwrap();
        if self.timings.is_none() && !tenon_client::metrics::enabled() {
            return Self::step(script, job, reply, q);
        }
        let start = Instant::now();
        if let Some(at) = job.yielded.take() {
            tenon_client::metrics::observe("mortise_read_wait_duration_seconds", "", start - at);
            if let Some((_, t)) = &mut self.timings {
                t.wait = t.wait.max(start - at);
                t.reads += 1;
                if matches!(&reply, Some(Err(e)) if e.code == 409) {
                    t.conflicts += 1;
                }
            }
        }
        let result = Self::step(script, job, reply, q);
        let end = Instant::now();
        tenon_client::metrics::observe("mortise_lua_execution_duration_seconds", "", end - start);
        if let Some((_, t)) = &mut self.timings {
            t.callback(end - start);
        }
        if matches!(result, Ok(Step::Read(_) | Step::Pending)) {
            job.yielded = Some(end);
        }
        result
    }

    fn changed(
        &mut self,
        w: usize,
        s: u32,
        meta: &Meta,
        exists: Option<bool>,
        q: &mut Effects,
    ) -> Result<(), String> {
        let timing = self.timings.as_mut().map(|(_, t)| (t, Instant::now()));
        let script = self.script.as_ref().unwrap();
        script.host().shard = s;
        let name = script.host().watches[w].clone();
        let result = script.changed(&name, meta, exists);
        drain(&mut script.host(), q);
        if let Some((t, start)) = timing {
            t.callback(start.elapsed());
        }
        result
    }

    fn reset(&mut self) -> Result<(), String> {
        self.script.as_ref().unwrap().reset()
    }

    fn report(&mut self, held: u64, failing: &HashMap<String, (u32, String)>) {
        if let Some((name, t)) = &mut self.timings
            && let Some(summary) = t.summary(Instant::now())
        {
            eprintln!("mortise: {name}: held={held:#x} {summary}");
        }
        if let Some(reporter) = &mut self.reporter {
            reporter.status(held, failing);
        }
    }
}

impl Interpreter {
    fn step(
        script: &Script,
        job: &mut Job,
        reply: Option<Result<&mut [Value], Error>>,
        q: &mut Effects,
    ) -> Result<Step, Failure> {
        let tx = job.transaction.as_mut().unwrap();
        let reply = reply.transpose().map_err(|mut e| {
            // reads[N] is relative to a batch shared with other jobs. When
            // only one list remains, we can identify it without that offset.
            if e.code == 409
                && let Some((w, index, count)) = job.req.as_ref().and_then(ReadBatch::listing)
            {
                let watch = &script.host().watches[w];
                e.message += &format!(" (listing {watch} by {index:?} after {count} items)");
            }
            e
        })?;
        let mut batch = match reply {
            // A late wake from a completed records request must not interrupt a
            // subsequent get or list that's still in flight.
            None if job.req.is_some() => return Ok(Step::Reading),
            None => None,
            Some(rows) => {
                if let Some(bytes) = &mut job.budget {
                    Host::charge(bytes, serde_json::to_vec(rows).unwrap().len())?;
                }
                match tx.gather(job.req.take().unwrap(), rows)? {
                    ReadReply::More(req) => {
                        let items = tx.items(&req);
                        job.req = Some(req);
                        return Ok(Step::Read(items));
                    }
                    ReadReply::Done(results) => {
                        if let Some(io) = &mut job.io
                            && let Some(read) = io.read.take()
                        {
                            // Keep the conditioned parent in its slot. Only the matching
                            // UID may supply its Lua value, even if another slot overlaps.
                            io.pending = Some(Box::pin(async move {
                                let parent = results.object(read.at);
                                let page =
                                    stream::fetch(&read.api, &read.key, &read.options, parent)
                                        .await?;
                                Ok(IoBatch::Reads(results, Some((read.at, page))))
                            }));
                            None
                        } else {
                            Some(IoBatch::Reads(results, None))
                        }
                    }
                }
            }
        };
        if let Some(io) = &mut job.io
            && let Some(future) = &mut io.pending
        {
            let Poll::Ready(result) = future.as_mut().poll(&mut Context::from_waker(&io.waker))
            else {
                return Ok(Step::Pending);
            };
            io.pending = None;
            let result = result?;
            if let Some(bytes) = &mut job.budget {
                if let IoBatch::Reads(_, Some((_, stream::ReadPage::Records(p)))) = &result {
                    for r in &p.records {
                        Host::charge(
                            bytes,
                            size_of_val(r) + r.headers.to_string().len() + r.payload.len(),
                        )?;
                    }
                } else if let IoBatch::Steer(vals) = &result {
                    Host::charge(bytes, serde_json::to_vec(vals).unwrap().len())?;
                }
            }
            batch = Some(result);
        }
        let args = match batch {
            Some(IoBatch::Reads(results, page)) => {
                tx.finish(results, |slots| script.read_args(slots, page))?
            }
            Some(IoBatch::Steer(vals)) => script.read_args(&vals, None)?,
            None => script.read_args(&[Some(std::mem::take(&mut job.key).into())], None)?,
        };
        // No other coroutine runs during resume. Return the transaction to its
        // job and clear the request even if Lua raised after a protected yield.
        {
            let mut h = script.host();
            h.active = job.transaction.take();
            h.budget = job.budget;
        }
        let r = script.resume_read(&job.thread, args);
        let mut h = script.host();
        job.transaction = h.active.take();
        job.budget = h.budget;
        let request = h.request.take();
        drain(&mut h, q);
        if r? {
            return Ok(Step::Commit(job.transaction.take().unwrap()));
        }
        match request.ok_or_else(|| "the script yielded".to_string())? {
            Request::Steer(request) => {
                let io = job.io.as_mut().unwrap();
                let lease = io
                    .lease
                    .take()
                    .ok_or_else(|| "only one steer per reconcile".to_string())?;
                io.pending = Some(Box::pin(async move {
                    let _permit = lease
                        .write()
                        .await
                        .ok_or_else(|| "lost lease".to_string())?;
                    Ok(IoBatch::Steer(request.send().await))
                }));
                io.waker.wake_by_ref();
                Ok(Step::Pending)
            }
            Request::Read(req, stream) => {
                let items = job.transaction.as_ref().unwrap().items(&req);
                if let Some(read) = stream {
                    if let Some(bytes) = &mut job.budget {
                        Host::charge(bytes, read.options.uid.len())?;
                    }
                    job.io.as_mut().unwrap().read = Some(read);
                }
                if let Some(bytes) = &mut job.budget {
                    Host::charge(bytes, serde_json::to_vec(&items).unwrap().len())?;
                }
                job.req = Some(req);
                Ok(Step::Read(items))
            }
        }
    }
}

impl Reporter {
    fn new(
        rt: &Handle,
        home: u32,
        (name, tenant, on_home): (String, String, bool),
        client: &Client,
        status: watch::Receiver<Status>,
    ) -> Self {
        Self {
            fatal: None,
            home,
            on_home,
            name,
            tenant,
            platform: client.platform(),
            status,
            rt: rt.clone(),
            sent: HashMap::new(),
            failed: Arc::default(),
        }
    }

    pub(crate) fn status(&mut self, held: u64, failing: &HashMap<String, (u32, String)>) {
        let Some((shards, body)) = self.patch(held, failing) else {
            return;
        };
        let api = Api::<Obj>::new(&self.platform, API_VERSION, "controllers");
        let (name, failed) = (self.name.clone(), self.failed.clone());
        self.rt.spawn(async move {
            if let Err(e) = api.patch("", &name, MERGE_PATCH, &body).await {
                if e.code != 409 {
                    eprintln!("mortise: {name}: writing the status: {e}");
                }
                failed.fetch_or(shards, Ordering::Relaxed);
            }
        });
    }

    /// The attempted shards and a merge patch based on one discovery snapshot.
    fn patch(
        &mut self,
        held: u64,
        failing: &HashMap<String, (u32, String)>,
    ) -> Option<(u64, Value)> {
        // The sole tenant singleton reporter also clears errors left by a previous
        // sharded spec. A tick can race losing the lease.
        let held = if self.on_home {
            if held & (1 << self.home) == 0 {
                return None;
            }
            u64::MAX
        } else {
            held
        };
        // Failed writes invalidate suppression for exactly the attempted slots.
        let trusted = held & !self.failed.swap(0, Ordering::Relaxed);
        self.sent.retain(|&s, _| trusted & (1 << s) != 0);
        let status = self.status.borrow();
        let errors = status.errors.get(&self.tenant);
        if errors.is_none() && self.fatal.is_none() && failing.is_empty() {
            return None;
        }
        let (mut patch, mut shards, now) = (Map::new(), 0u64, Instant::now());
        let mut summaries = self.summaries(failing);
        // Both new failures and previously reported errors can require a patch.
        let mut candidates = summaries
            .keys()
            .chain(errors.into_iter().flat_map(HashMap::keys))
            .fold(0u64, |mask, &s| mask | (1 << s))
            & held;
        while candidates != 0 {
            let s = candidates.trailing_zeros();
            candidates &= candidates - 1;
            let want = summaries.remove(&s);
            if errors.and_then(|e| e.get(&s)) == want.as_ref() {
                continue;
            }
            // At most once per RESEND, unless errors appear or clear: counts of failures that
            // change every second would rewrite the Controller as often.
            if let Some(&(present, at)) = self.sent.get(&s)
                && now < at + RESEND
                && present == want.is_some()
            {
                continue;
            }
            shards |= 1 << s;
            self.sent.insert(s, (want.is_some(), now));
            patch.insert(
                error_slot(&self.tenant, s),
                want.map_or(Value::Null, Value::String),
            );
        }
        if patch.is_empty() {
            return None;
        }
        let mut body = json!({"metadata":{"resourceVersion":status.rv}});
        body["status"]["errors"] = Value::Object(patch);
        Some((shards, body))
    }

    /// The status errors by shard: the first failure and how many others there are.
    fn summaries(&self, failing: &HashMap<String, (u32, String)>) -> HashMap<u32, String> {
        if let Some(f) = &self.fatal {
            return HashMap::from([(self.home, f.clone())]);
        }
        let mut first: HashMap<u32, (&String, usize)> = HashMap::new();
        for (id, (s, _)) in failing {
            let f = first.entry(*s).or_insert((id, 0));
            f.0 = f.0.min(id);
            f.1 += 1;
        }
        let summary = |(s, (id, n)): (u32, (&String, usize))| {
            let mut m = format!("{id}: {}", failing[id].1);
            if n > 1 {
                m += &format!(" (and {} more)", n - 1);
            }
            if m.len() > 1000 {
                let cut = (0..=1000)
                    .rev()
                    .find(|&i| m.is_char_boundary(i))
                    .unwrap_or(0);
                m.truncate(cut);
                m += "...";
            }
            (s, m)
        };
        first.into_iter().map(summary).collect()
    }
}

#[cfg(test)]
#[path = "../tests/unit/run.rs"]
mod tests;
