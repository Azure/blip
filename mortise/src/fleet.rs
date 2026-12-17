//! A lease owns one Lua heap. At a callback boundary we can save a consistent
//! cut of all feeds, the script's projection and the keyed work, including
//! suspended coroutines. Request handlers instead run on every listener.
mod checkpoint;
mod scheduler;
use crate::aggregate::{self, Event};
use crate::lua::{OPTS, Script, json, unix};
use crate::{http, run as controller, scoped};
use base64::{Engine, engine::general_purpose::STANDARD};
use checkpoint::{Journal, Rows};
use mlua::{Error, Function, Lua, LuaSerdeExt, Result, Table, Value};
use ring::digest::{SHA256, digest};
pub use scheduler::{member_state, metrics};
use serde_json::{Map, Value as Json};
use std::collections::{HashMap, HashSet};
use std::future::pending;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tenon_client::metrics;
use tenon_client::{
    Client, Meta, Object, WatchPartition,
    runtime::{KeyQueue, Lease, Runtime},
};
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{self, sleep};

fn duration(seconds: f64) -> Result<Duration> {
    Duration::try_from_secs_f64(seconds.min(31_536_000.)).map_err(Error::external)
}

#[derive(Default)]
struct Queue {
    keys: Mutex<Work>,
    added: Notify,
}

// Keep the first requested wall deadline for handoff. KeyQueue still owns
// monotonic scheduling, exclusion and local retry backoff.
#[derive(Default)]
struct Work {
    keys: KeyQueue,
    waiting: HashMap<String, f64>,
    running: HashSet<String>,
    dirty: bool,
}

impl Work {
    fn push(&mut self, key: String, delay: Duration, now: f64) {
        self.keys.push(&key, time::Instant::now() + delay);
        let at = now + delay.as_secs_f64();
        self.dirty = true;
        self.waiting
            .entry(key)
            .and_modify(|t| *t = t.min(at))
            .or_insert(at);
    }

    fn pop(&mut self) -> Option<String> {
        let key = self.keys.pop()?;
        self.dirty = true;
        self.waiting.remove(&key);
        self.running.insert(key.clone());
        Some(key)
    }

    fn finish(&mut self, key: &str, result: std::result::Result<(), String>) {
        self.dirty = true;
        self.running.remove(key);
        if result.is_err() {
            self.waiting.insert(key.to_owned(), 0.);
        }
        self.keys.finish(key, result);
    }

    // Only one cut can be in flight. Edits during its save belong to the next
    // cut; otherwise the journal already owns the exact pending map.
    fn snapshot(&mut self) -> Option<HashMap<String, f64>> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        let mut pending = self.waiting.clone();
        pending.extend(self.running.iter().map(|k| (k.clone(), 0.)));
        Some(pending)
    }
}

impl Queue {
    async fn due(&self) {
        let deadline = self.keys.lock().unwrap().keys.deadline();
        if let Some(at) = deadline {
            tokio::select! {
                _ = time::sleep_until(at) => (),
                _ = self.added.notified() => (),
            }
        } else {
            self.added.notified().await;
        }
    }
}

// mlua captures coroutine.yield when it builds an async wrapper. Expose it
// only during synchronous host-side registration, never to script code.
pub(crate) fn register<T>(lua: &Lua, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let globals = lua.globals();
    let previous: Value = globals.raw_get("coroutine")?;
    lua.load_std_libs(mlua::StdLib::COROUTINE)?;
    let result = f();
    globals.raw_set("coroutine", previous)?;
    result
}

// A watch event is a hint to reread one UID. Broadcasting every event to
// every long poll wakes idle guests and can overflow unrelated subscriptions.
#[derive(Default)]
struct Changes(Mutex<HashMap<String, watch::Sender<()>>>);

impl Changes {
    fn subscribe(self: &Arc<Self>, uid: String) -> Subscription {
        let mut senders = self.0.lock().unwrap();
        let tx = senders
            .entry(uid.clone())
            .or_insert_with(|| watch::channel(()).0);
        Subscription {
            changes: self.clone(),
            uid,
            rx: Some(tx.subscribe()),
        }
    }

    fn wake(&self, uid: &str) {
        if let Some(tx) = self.0.lock().unwrap().get(uid) {
            tx.send_replace(());
        }
    }
}

struct Subscription {
    changes: Arc<Changes>,
    uid: String,
    rx: Option<watch::Receiver<()>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut senders = self.changes.0.lock().unwrap();
        self.rx.take();
        if senders[&self.uid].is_closed() {
            senders.remove(&self.uid);
        }
    }
}

fn install(lua: &Lua, queue: Arc<Queue>, changes: Arc<Changes>) -> Result<()> {
    let globals = lua.globals();
    for name in [
        "get", "list", "reads", "steer", "expect", "create", "patch", "delete", "resync",
    ] {
        globals.set(name, Value::Nil)?;
    }
    globals.set(
        "queue",
        lua.create_function(move |_, (key, seconds): (String, Option<f64>)| {
            let delay = duration(seconds.unwrap_or_default())?;
            queue.keys.lock().unwrap().push(key, delay, unix());
            queue.added.notify_one();
            Ok(())
        })?,
    )?;
    let start = Instant::now();
    globals.set(
        "monotonic",
        lua.create_function(move |_, ()| Ok(start.elapsed().as_secs_f64()))?,
    )?;
    globals.set(
        "sleep",
        lua.create_async_function(|_, seconds: f64| async move {
            sleep(duration(seconds)?).await;
            Ok(())
        })?,
    )?;
    // Subscribe *before* reading, so a change between the read and the wait
    // cannot be missed. Multiple changes before the reread need only one wake.
    globals.set(
        "subscribe",
        lua.create_function(move |lua, uid: String| {
            let rx = Arc::new(tokio::sync::Mutex::new(changes.subscribe(uid)));
            register(lua, || {
                lua.create_async_function(move |_, seconds: f64| {
                    let rx = rx.clone();
                    async move {
                        let wait = async {
                            let mut sub = rx.lock().await;
                            sub.rx.as_mut().unwrap().changed().await.unwrap();
                        };
                        Ok(time::timeout(duration(seconds)?, wait).await.is_ok())
                    }
                })
            })
        })?,
    )?;
    globals.set(
        "array",
        lua.create_function(|lua, t: Option<Table>| {
            let t = match t {
                Some(t) => t,
                None => lua.create_table()?,
            };
            t.set_metatable(Some(lua.array_metatable()))?;
            Ok(t)
        })?,
    )?;
    globals.set(
        "json_encode",
        lua.create_function(|lua, v: Value| Ok(json(lua, v)?.to_string()))?,
    )?;
    globals.set(
        "json_decode",
        lua.create_function(|lua, s: mlua::LuaString| {
            let v: Json = serde_json::from_slice(&s.as_bytes()).map_err(Error::external)?;
            lua.to_value_with(&v, OPTS)
        })?,
    )?;
    globals.set(
        "base64_decode",
        lua.create_function(|lua, s: mlua::LuaString| {
            STANDARD
                .decode(s.as_bytes())
                .ok()
                .map(|s| lua.create_string(s))
                .transpose()
        })?,
    )?;
    globals.set(
        "sha256",
        lua.create_function(|_, s: mlua::LuaString| {
            let h = digest(&SHA256, &s.as_bytes());
            Ok(h.as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>())
        })?,
    )?;
    globals.set(
        "fnv1a",
        lua.create_function(|_, s: mlua::LuaString| {
            let hash = s.as_bytes().iter().fold(0xcbf29ce484222325_u64, |v, b| {
                (v ^ u64::from(*b)).wrapping_mul(0x100000001b3)
            });
            Ok(hash as i64)
        })?,
    )?;
    // Literal byte search for streams and paths; Lua patterns remain bounded.
    globals.set(
        "plain_find",
        lua.create_function(
            |_, (s, needle, at): (mlua::LuaString, mlua::LuaString, Option<usize>)| {
                let start = at.unwrap_or(1).saturating_sub(1);
                let bytes = s.as_bytes();
                let needle = needle.as_bytes();
                let Some(rest) = bytes.get(start..) else {
                    return Ok(None);
                };
                if needle.is_empty() {
                    return Ok(Some(start + 1));
                }
                Ok(rest
                    .windows(needle.len())
                    .position(|v| v == &*needle)
                    .map(|i| i + start + 1))
            },
        )?,
    )?;
    Ok(())
}

/// Only active watches have a feed; passive resources still have a transaction index.
#[derive(Debug)]
pub struct Feed {
    pub index: usize,
    pub metadata_only: bool,
    pub partition: Option<WatchPartition>,
}

#[derive(Debug, PartialEq)]
pub enum Placement {
    Elected,
    Serving,
}

#[derive(Debug)]
pub struct Plan {
    pub placement: Placement,
    pub settings: Map<String, Json>,
    pub feeds: Vec<Feed>,
}

// Stateless serving handlers subscribe by UID and queue work on deletion.
// Catch-up tombstones can omit the old UID, or a subsequent creation can
// subsume the tombstone. Remember only the key/UID
// for metadata feeds, not the objects or their labels.
#[derive(Default)]
struct Identities {
    entries: HashMap<String, (String, bool)>,
    scanning: bool,
}

struct Input<'a> {
    name: &'a str,
    cell: u32,
    feed: &'a Feed,
    ids: Option<Identities>,
}

impl Input<'_> {
    fn apply(
        &mut self,
        lua: &Lua,
        (index, cursor, event): aggregate::Message,
        deliver: impl Fn(&str, &Object, bool) -> Result<()>,
    ) -> Result<Option<&'static str>> {
        let removed = |tenant: &str, mut metadata: Meta| {
            metadata.resource_version = cursor.version();
            deliver(
                tenant,
                &Object {
                    metadata,
                    ..Object::default()
                },
                true,
            )
        };
        let phase = match event {
            Event::Bookmark => return Ok(None),
            Event::Change(tenant, mut obj, deleted) => {
                if let Some(ids) = &mut self.ids {
                    let old = ids.change(
                        &mut lua.app_data_mut::<Rows>().unwrap(),
                        index,
                        &tenant,
                        &mut obj.metadata,
                        deleted,
                    );
                    if let Some(uid) = old {
                        removed(
                            &tenant,
                            Meta {
                                uid,
                                name: obj.metadata.name.clone(),
                                namespace: obj.metadata.namespace.clone(),
                                ..Meta::default()
                            },
                        )?;
                    }
                }
                deliver(&tenant, &obj, deleted)?;
                return Ok(None);
            }
            Event::Reset => {
                if let Some(ids) = &mut self.ids {
                    ids.reset();
                }
                "reset"
            }
            Event::Resume => "resume",
            Event::Ready => {
                if let Some(ids) = &mut self.ids {
                    let gone = ids.missing(&mut lua.app_data_mut::<Rows>().unwrap());
                    for (tenant, m) in gone {
                        removed(&tenant, m)?;
                    }
                }
                "ready"
            }
            Event::Disconnected => "disconnected",
        };
        Ok(Some(phase))
    }
}

impl Identities {
    fn change(
        &mut self,
        rows: &mut Rows,
        index: usize,
        tenant: &str,
        m: &mut Meta,
        deleted: bool,
    ) -> Option<String> {
        let key = format!("{index}/{tenant}/{}/{}", m.namespace, m.name);
        if deleted {
            if let Some((uid, _)) = self.entries.remove(&key) {
                rows.insert(key, None);
                if m.uid.is_empty() {
                    m.uid = uid;
                } else if m.uid != uid {
                    // Catch-up can collapse delete/create/delete to the final
                    // tombstone. Subscribers to the old UID still need a wake.
                    return Some(uid);
                }
            }
            None
        } else {
            // An ordinary metadata update keeps its identity. A full scan
            // still needs to mark it seen even when there is no row to save.
            if let Some((id, seen)) = self.entries.get_mut(&key)
                && *id == m.uid
            {
                *seen = true;
                return None;
            }
            let prior = self.entries.insert(key.clone(), (m.uid.clone(), true));
            rows.insert(key, Some(m.uid.clone()));
            prior.map(|(uid, _)| uid)
        }
    }

    fn reset(&mut self) {
        self.scanning = true;
        for (_, seen) in self.entries.values_mut() {
            *seen = false;
        }
    }

    fn missing(&mut self, rows: &mut Rows) -> Vec<(String, Meta)> {
        let mut gone = Vec::new();
        if !std::mem::take(&mut self.scanning) {
            return gone;
        }
        self.entries.retain(|key, (uid, seen)| {
            if *seen {
                return true;
            }
            let mut parts = key.split('/').skip(1);
            let tenant = parts.next().unwrap().to_string();
            let namespace = parts.next().unwrap().to_string();
            let name = parts.next().unwrap().to_string();
            gone.push((
                tenant,
                Meta {
                    namespace,
                    name,
                    uid: uid.clone(),
                    ..Meta::default()
                },
            ));
            rows.insert(key.clone(), None);
            false
        });
        gone
    }
}

pub async fn run(
    runtime: Runtime,
    client: Client,
    opts: Arc<controller::Opts>,
    script: &str,
    plan: &Plan,
    mut reporter: controller::Lua,
) {
    loop {
        let lease = match plan.placement {
            Placement::Serving => None,
            Placement::Elected => match runtime.lease().await {
                Some(lease) => Some(lease),
                None => return,
            },
        };
        let lost = async {
            match &lease {
                Some(l) => l.lost().await,
                None => pending().await,
            }
        };
        let result = tokio::select! {
            biased;
            _ = lost => continue,
            result = instance(&runtime, &client, &opts, script, plan, lease.clone(), &mut reporter) => result,
        };
        if let Err(e) = result {
            eprintln!("mortise: {}: {e}", runtime.name);
            reporter.status(
                u64::MAX,
                &HashMap::from([("controller".into(), (runtime.home(), e.to_string()))]),
            );
            sleep(Duration::from_secs(2)).await;
        }
    }
}

async fn instance(
    runtime: &Runtime,
    client: &Client,
    opts: &controller::Opts,
    script: &str,
    plan: &Plan,
    lease: Option<Lease>,
    reporter: &mut controller::Lua,
) -> Result<()> {
    let (lua, budget) =
        Script::sandbox(&runtime.name, opts.memory, opts.timeout).map_err(Error::runtime)?;
    let queue = Arc::new(Queue::default());
    let changes = Arc::new(Changes::default());
    let server = opts
        .extensions
        .clone()
        .filter(|_| plan.placement == Placement::Serving);
    register(&lua, || install(&lua, queue.clone(), changes.clone()))?;
    lua.set_app_data(lease.clone());
    lua.set_app_data(Rows::default());
    scoped::install(
        &lua,
        client.clone(),
        &runtime.watches,
        plan.placement == Placement::Serving,
    )?;
    let globals = lua.globals();
    globals.set(
        "persist",
        lua.create_function(|lua, (key, value): (String, Value)| {
            let row = if value.is_nil() {
                None
            } else {
                Some(json(lua, value)?.to_string())
            };
            lua.app_data_mut::<Rows>()
                .unwrap()
                .insert(format!("s{key}"), row);
            Ok(())
        })?,
    )?;
    let _monitor = scheduler::install(&lua, &runtime.name, &plan.settings, runtime.home())?;
    let _replicas = scheduler::replicas(&lua, &runtime.name)?;
    globals.set("settings", lua.to_value_with(&plan.settings, OPTS)?)?;
    budget.reset();
    lua.load(script).set_name(&runtime.name).exec()?;
    let init: Option<Function> = globals.get("init")?;
    let generation = match init {
        Some(f) => budget.drive(f.call_async::<Option<String>>(())).await?,
        None => None,
    };
    let changed: Option<Function> = globals.get("changed")?;
    let lifecycle: Option<Function> = globals.get("lifecycle")?;
    let restore: Option<Function> = globals.get("restore")?;
    if restore.is_none() {
        // Do not collect projection changes a new heap could not consume.
        globals.set("persist", Value::Nil)?;
        if !lua.app_data_ref::<Rows>().unwrap().is_empty() {
            return Err(Error::runtime("persist requires restore"));
        }
    }
    let reconcile: Function = globals.get("reconcile")?;
    let serving = plan.placement == Placement::Serving;
    let mut streams = Vec::new();
    let cells = client.cells().await.map_err(Error::external)?;
    for &cell in &cells {
        for feed in &plan.feeds {
            let name = &runtime.watches[feed.index].name;
            // Every feed starts unavailable, including on handoff. Initialize
            // the entire topology before restore can register any work.
            if restore.is_some()
                && let Some(f) = &lifecycle
            {
                budget.reset();
                f.call::<()>((name.as_str(), cell, "disconnected"))?;
            }
            let ids =
                (serving && lifecycle.is_none() && feed.metadata_only).then(Identities::default);
            streams.push(Input {
                name,
                cell,
                feed,
                ids,
            });
        }
    }
    let mut cursors = vec![aggregate::Cursor::default(); streams.len()];
    // Resume a new heap only with its projection. Stateless listeners have
    // only keyed work and UID hints.
    let mut journal = if restore.is_some() || serving && lifecycle.is_none() {
        let j = Journal::open(
            client,
            &runtime.name,
            serving.then_some(opts.name.as_str()),
            &runtime.spec,
            generation.as_deref(),
            &cells,
        )
        .await?;
        if !j.image.cursors.is_empty() {
            if j.image.cursors.len() != streams.len() {
                return Err(Error::runtime("fleet checkpoint feed mismatch"));
            }
            cursors.clone_from(&j.image.cursors);
        }
        for (k, row) in &j.image.rows {
            let value = row.as_deref().unwrap();
            if let Some(key) = k.strip_prefix('s') {
                let f = restore
                    .as_ref()
                    .ok_or_else(|| Error::runtime("persist requires restore"))?;
                let v: Json = serde_json::from_str(value).map_err(Error::external)?;
                budget.reset();
                f.call::<()>((key, lua.to_value_with(&v, OPTS)?))?;
            } else {
                let i = k.split('/').next().and_then(|i| i.parse::<usize>().ok());
                let ids = i
                    .and_then(|i| streams.get_mut(i)?.ids.as_mut())
                    .ok_or_else(|| Error::runtime("invalid fleet UID projection"))?;
                ids.entries.insert(k.clone(), (value.to_owned(), true));
            }
        }
        let mut keys = queue.keys.lock().unwrap();
        for (k, &at) in &j.image.work {
            let now = unix();
            keys.push(k.clone(), duration((at - now).max(0.))?, now);
        }
        Some(j)
    } else {
        None
    };
    let mut saving = JoinSet::new();
    let mut background = JoinSet::new();
    if let Some(initial) = generation {
        let current: Function = globals.get("generation")?;
        let budget = budget.clone();
        background.spawn(async move {
            loop {
                sleep(Duration::from_secs(3)).await;
                match budget.drive(current.call_async::<String>(())).await {
                    Ok(now) if now != initial => return Ok(()),
                    Err(e) => eprintln!("mortise: checking generation: {e}"),
                    _ => (),
                }
            }
        });
    }
    if let Some(server) = server {
        let request: Function = globals.get("request")?;
        let permits = Arc::new(Semaphore::new(opts.reconciles));
        let budget = budget.clone();
        let handler = move |req| {
            let (budget, f, permits) = (budget.clone(), request.clone(), permits.clone());
            async move {
                let Ok(_permit) = permits.try_acquire() else {
                    return Ok((Some(503), Value::Nil));
                };
                budget.drive(f.call_async(req)).await
            }
        };
        let lua = lua.clone();
        background.spawn(async move {
            http::serve(server, handler, lua)
                .await
                .map_err(Error::runtime)
        });
    }
    let (send, mut rx) = mpsc::channel(1024);
    let mut feeds = JoinSet::new();
    for (index, input) in streams.iter().enumerate() {
        let feed = input.feed;
        let source = aggregate::Feed {
            watch: runtime.watches[feed.index].clone(),
            cell: input.cell,
            metadata_only: feed.metadata_only,
            partition: feed.partition.clone(),
            cursor: cursors[index],
        };
        feeds.spawn_on(
            source.watch(client.clone(), index, send.clone()),
            &runtime.rt,
        );
    }
    let mut jobs = JoinSet::new();
    let worker = metrics::worker();
    let mut tick = time::interval(Duration::from_secs(1));
    let mut failures = HashMap::new();
    loop {
        tokio::select! {
            Some(done) = background.join_next() => return done.map_err(Error::external)?,
            Some(done) = feeds.join_next() => {
                done.map_err(Error::external)?;
                return Err(Error::runtime("watch stopped"));
            }
            Some(done) = saving.join_next() => journal = Some(done.map_err(Error::external)??),
            _ = tick.tick() => {
                reporter.status(u64::MAX, &failures);
                if let Some(worker) = &worker {
                    let keys = queue.keys.lock().unwrap();
                    let now = unix();
                    // A failed key uses zero in the checkpoint until its retry.
                    // It is neither runnable work nor a wait since the Unix epoch.
                    let mut ready = 0;
                    let mut oldest = 0f64;
                    for (key, &at) in &keys.waiting {
                        if at > 0. && at <= now && !keys.running.contains(key) {
                            ready += 1;
                            oldest = oldest.max(now - at);
                        }
                    }
                    worker.update(metrics::Work {
                        ready, busy: if ready > 0 || !keys.running.is_empty() { 1 << runtime.home() } else { 0 },
                        queued: keys.waiting.len(), running: keys.running.len(),
                        oldest,
                        failures: failures.len(), shards: 0,
                    });
                }
                if let Some(j) = journal.take() {
                    // This task and all Lua coroutines share one current-thread
                    // worker. No callback can interleave this synchronous cut.
                    let work = queue.keys.lock().unwrap().snapshot();
                    let rows = std::mem::take(&mut *lua.app_data_mut::<Rows>().unwrap());
                    if work.is_none() && rows.is_empty() && j.current(&cursors) {
                        journal = Some(j);
                    } else {
                        saving.spawn_on(j.save(cursors.clone(), work, rows, lease.clone()), &runtime.rt);
                    }
                }
            }
            Some(message @ (index, cursor, _)) = rx.recv() => {
                let input = &mut streams[index];
                let (name, cell) = (input.name, input.cell);
                if matches!(&message.2, Event::Disconnected) {
                    metrics::add("mortise_watch_errors_total", "mode=\"fleet\"", 1);
                }
                let deliver = |tenant: &str, obj: &Object, deleted| -> Result<()> {
                    if let Some(f) = &changed {
                        budget.reset();
                        f.call::<()>((name, cell, tenant, lua.to_value_with(obj, OPTS)?, deleted))?;
                    }
                    changes.wake(&obj.metadata.uid);
                    Ok(())
                };
                let phase = input.apply(&lua, message, deliver)?;
                if let (Some(f), Some(phase)) = (&lifecycle, phase) {
                    budget.reset();
                    f.call::<()>((name, cell, phase))?;
                }
                cursors[index] = cursor;
            }
            _ = queue.due(), if jobs.len() < opts.reconciles => {
                let mut keys = queue.keys.lock().unwrap();
                while jobs.len() < opts.reconciles {
                    let Some(key) = keys.pop() else { break };
                    let (budget, f) = (budget.clone(), reconcile.clone());
                    jobs.spawn(async move {
                        let start = Instant::now();
                        let result = budget.drive(f.call_async::<()>(key.clone())).await;
                        metrics::observe("mortise_reconcile_duration_seconds", "mode=\"fleet\"", start.elapsed());
                        metrics::add("mortise_reconciles_total", if result.is_ok() {"mode=\"fleet\",result=\"ok\""} else {"mode=\"fleet\",result=\"failed\""}, 1);
                        (key, result.map_err(|e| e.to_string()))
                    });
                }
            }
            Some(done) = jobs.join_next() => {
                let (key, result) = done.map_err(Error::external)?;
                if let Err(e) = &result {
                    eprintln!("mortise: {}: {key}: {e}", runtime.name);
                    failures.insert(key.clone(), (runtime.home(), e.clone()));
                } else { failures.remove(&key); }
                queue.keys.lock().unwrap().finish(&key, result);
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/fleet.rs"]
mod tests;
