//! Dynamic Controller lifecycle, Lua scheduling and status reporting. Scripts share
//! Controller workers; the client batches reads and commits on the process runtime.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod guest;
use crate::lua::{Host, Script, StreamRead};
use crate::spec::{Mode, Spec, Tenant, parse};
use crate::{API_VERSION, Obj, fleet, stream};
use mlua::Thread;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tenon_client::runtime::{
    Discovery, Effects, Failure, KeyQueue, Lease, Membership, Program, Reply, Req, Runtime, Start,
    Step, discover,
};
use tenon_client::{Api, Client, Error, MERGE_PATCH, Meta, SHARDS, Transaction};
use tokio::runtime::{Builder, Handle};
use tokio::sync::{Semaphore, mpsc, watch};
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
    errors: Value,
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
        let status = Status {
            rv: o.metadata.resource_version,
            errors: o.rest.remove("status").unwrap_or_default()["errors"].take(),
        };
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

pub(crate) struct Lua {
    timings: Option<Timings>,
    script: Option<Script>,
    fatal: Option<String>,
    home: u32,
    on_home: bool,
    name: String,
    tenant: String,
    platform: Option<(Client, watch::Receiver<Status>)>,
    rt: Handle,
    sent: HashMap<u32, (Option<String>, Instant)>,
    tx: mpsc::UnboundedSender<Vec<u32>>,
    rx: mpsc::UnboundedReceiver<Vec<u32>>,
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
        let reporter = reporter(
            &runtime,
            (name, tenant, true),
            Some((client.platform(), status)),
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
) -> Lua {
    let script = spec.and_then(|spec| {
        let script = script(&name, spec, opts.memory, opts.timeout, false)?;
        script.host().bind_subresources(&spec.watches, &client);
        runtime.watches = spec.watches.clone();
        Ok(script)
    });
    let mut lua = reporter(
        runtime,
        (name, tenant, on_home),
        Some((client.platform(), status)),
    );
    match script {
        Ok(s) => lua.script = Some(s),
        Err(e) => {
            if runtime.group & (1 << lua.home) != 0 {
                eprintln!("mortise: {}: {e}", lua.name);
            }
            lua.fatal = Some(e);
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
    let sharded = spec.sharded();
    let names = spec.watches.iter().map(|w| w.name.clone()).collect();
    let scoped = spec
        .watches
        .iter()
        .map(|w| sharded && w.scope != "all")
        .collect();
    let mut host = Host::new(names, scoped, sharded);
    host.budget = bounded.then_some(0);
    Script::new(name, &spec.script, host, memory, timeout)
}

fn reporter(
    runtime: &Runtime,
    (name, tenant, on_home): (String, String, bool),
    platform: Option<(Client, watch::Receiver<Status>)>,
) -> Lua {
    let (tx, rx) = mpsc::unbounded_channel();
    Lua {
        timings: (std::env::var("MORTISE_TIMINGS").as_deref() == Ok("1")).then(Timings::default),
        script: None,
        fatal: None,
        home: runtime.home(),
        on_home,
        name,
        tenant,
        platform,
        rt: runtime.rt.clone(),
        sent: HashMap::new(),
        tx,
        rx,
    }
}

pub(crate) struct Job {
    budget: Option<usize>,
    yielded: Option<Instant>,
    thread: Thread,
    shard: u32,
    key: String,
    transaction: Option<Box<Transaction>>,
    req: Option<Req>,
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

struct IoBatch {
    vals: Vec<Option<Value>>,
    inventory: Option<(usize, usize, Vec<Value>)>,
    page: Option<(usize, stream::ReadPage)>,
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

// Move the final list into seen after Lua conversion instead of deep-copying it
// in gather. Earlier reads (e.g. a pool get before its host list) must finish in
// this batch so gather applies their updates to seen first and resumes Lua now.
fn inventory(req: &mut Req, rows: &mut [Value]) -> Option<(usize, usize, Vec<Value>)> {
    let Req::Reads(parts, vals) = req else {
        return None;
    };
    let part = parts.last_mut()?;
    let Req::List(w, _, items) = &mut part.req else {
        return None;
    };
    if vals.is_empty()
        || rows
            .iter()
            .any(|row| row["continue"].as_str().is_some_and(|c| !c.is_empty()))
    {
        return None;
    }
    if let Some(page) = rows
        .last_mut()?
        .get_mut("items")
        .and_then(Value::as_array_mut)
    {
        if items.is_empty() {
            std::mem::swap(items, page);
        } else {
            items.append(page);
        }
    }
    (!items.is_empty()).then(|| (part.at, *w, std::mem::take(items)))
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

impl Program for Lua {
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
            budget: self.platform.is_none().then_some(0),
            yielded: None,
            thread,
            shard: start.shard,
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
            if let Some(t) = &mut self.timings {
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
        if let Some(t) = &mut self.timings {
            t.callback(end - start);
        }
        if matches!(result, Ok(Step::Read(_) | Step::Pending)) {
            job.yielded = Some(end);
        }
        result
    }

    fn changed(&mut self, w: usize, s: u32, meta: &Meta, q: &mut Effects) -> Result<(), String> {
        let timing = self.timings.as_mut().map(|t| (t, Instant::now()));
        let script = self.script.as_ref().unwrap();
        script.host().shard = s;
        let name = script.host().watches[w].clone();
        let result = script.changed(&name, meta);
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
        if let Some(t) = &mut self.timings
            && let Some(summary) = t.summary(Instant::now())
        {
            eprintln!("mortise: {}: held={held:#x} {summary}", self.name);
        }
        self.status(held, failing);
    }
}

impl Lua {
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
                && let Some(Req::Reads(parts, _)) = &job.req
                && let [part] = parts.as_slice()
                && let Req::List(w, query, items) = &part.req
                && !items.is_empty()
            {
                let watch = &script.host().watches[*w];
                let index = &query["index"];
                e.message += &format!(" (listing {watch} by {index} after {} items)", items.len());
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
                let mut req = job.req.take().unwrap();
                let inventory = inventory(&mut req, rows);
                match tx.gather(req, rows)? {
                    Reply::Values(vals, list) => Some((vals, list, inventory)),
                    Reply::More(req) => {
                        debug_assert!(inventory.is_none());
                        let items = tx.items(&req);
                        job.req = Some(req);
                        return Ok(Step::Read(items));
                    }
                }
            }
        };
        let mut page = None;
        if let Some(io) = &mut job.io {
            if let Some(read) = io.read.take() {
                // Gather has already installed the object version as a commit
                // condition. Only the matching UID may supply this slot's page.
                let (mut vals, _, inventory) = batch.take().unwrap();
                let parent = vals[read.at].take();
                io.pending = Some(Box::pin(async move {
                    let page =
                        stream::fetch(&read.api, &read.key, &read.options, parent.as_ref()).await?;
                    Ok(IoBatch {
                        vals,
                        inventory,
                        page: Some((read.at, page)),
                    })
                }));
            }
            if let Some(future) = &mut io.pending {
                let Poll::Ready(result) = future.as_mut().poll(&mut Context::from_waker(&io.waker))
                else {
                    return Ok(Step::Pending);
                };
                io.pending = None;
                let result = result?;
                if let Some(bytes) = &mut job.budget {
                    if let Some((_, stream::ReadPage::Records(p))) = &result.page {
                        for r in &p.records {
                            Host::charge(
                                bytes,
                                size_of_val(r) + r.headers.to_string().len() + r.payload.len(),
                            )?;
                        }
                    } else if result.page.is_none() {
                        Host::charge(bytes, serde_json::to_vec(&result.vals).unwrap().len())?;
                    }
                }
                page = result.page;
                batch = Some((result.vals, false, result.inventory));
            }
        }
        let (vals, list, inventory) =
            batch.unwrap_or_else(|| (vec![Some(std::mem::take(&mut job.key).into())], false, None));
        let mut h = script.host();
        (h.shard, h.reconciling) = (job.shard, true);
        std::mem::swap(&mut h.budget, &mut job.budget);
        std::mem::swap(&mut h.tx, tx.buffer());
        drop(h);
        let r = script.resume_read(&job.thread, vals, list, inventory, page);
        let mut h = script.host();
        h.reconciling = false;
        std::mem::swap(&mut h.budget, &mut job.budget);
        std::mem::swap(&mut h.tx, tx.buffer());
        drain(&mut h, q);
        match (r?, h.steer.take()) {
            (true, _) => Ok(Step::Commit(job.transaction.take().unwrap())),
            (false, Some(request)) => {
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
                    Ok(IoBatch {
                        vals: request.send().await,
                        inventory: None,
                        page: None,
                    })
                }));
                io.waker.wake_by_ref();
                Ok(Step::Pending)
            }
            (false, None) => {
                let req = h
                    .req
                    .take()
                    .ok_or_else(|| "the script yielded".to_string())?;
                let items = tx.items(&req);
                if let Some(read) = h.stream.take() {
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

    pub(crate) fn status(&mut self, held: u64, failing: &HashMap<String, (u32, String)>) {
        let Some((client, status)) = &self.platform else {
            return;
        };
        // The sole tenant singleton reporter also clears errors left by a previous
        // sharded spec. A tick can race losing the lease.
        let held = if self.on_home {
            if held & (1 << self.home) == 0 {
                return;
            }
            u64::MAX
        } else {
            held
        };
        self.sent.retain(|&s, _| held & (1 << s) != 0);
        while let Ok(shards) = self.rx.try_recv() {
            for s in shards {
                self.sent.remove(&s);
            }
        }
        let status = status.borrow();
        let errors = status.errors.as_object();
        if errors.is_none() && self.fatal.is_none() && failing.is_empty() {
            return;
        }
        let (mut patch, now) = (Map::new(), Instant::now());
        let mut summaries = self.summaries(failing);
        for s in (0..SHARDS).filter(|&s| held & (1 << s) != 0) {
            let want = summaries.remove(&s);
            let slot = if self.tenant.is_empty() {
                s.to_string()
            } else {
                format!("{}/{s}", self.tenant)
            };
            let have = errors.and_then(|e| e.get(&slot)).and_then(Value::as_str);
            if have == want.as_deref() {
                continue;
            }
            // At most once per RESEND, unless errors appear or clear: counts of failures that
            // change every second would rewrite the Controller as often.
            let recent = |(m, t): &(Option<String>, Instant)| {
                now < *t + RESEND && (*m == want || m.is_some() == want.is_some())
            };
            if self.sent.get(&s).is_some_and(recent) {
                continue;
            }
            patch.insert(slot, want.clone().map_or(Value::Null, Value::String));
            self.sent.insert(s, (want, now));
        }
        if patch.is_empty() {
            return;
        }
        let shards = patch
            .keys()
            .filter_map(|k| k.rsplit('/').next()?.parse().ok())
            .collect();
        let api = Api::<Obj>::new(client, API_VERSION, "controllers");
        let (name, tx) = (self.name.clone(), self.tx.clone());
        let rv = status.rv.clone();
        self.rt.spawn(async move {
            let body = json!({"metadata":{"resourceVersion":rv}, "status": {"errors": patch}});
            if let Err(e) = api.patch("", &name, MERGE_PATCH, &body).await {
                if e.code != 409 {
                    eprintln!("mortise: {name}: writing the status: {e}");
                }
                let _ = tx.send(shards);
            }
        });
    }
}

impl Lua {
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
