//! Replay: PLACEMENT_SEED=42 cargo test --test placement faults -- --nocapture
//! Set PLACEMENT_COUNT to run consecutive seeds starting at PLACEMENT_SEED (default 0).
//! Run the production placement script as manually stepped Lua coroutines.
//! Each step runs to the next read response or commit request. Use the real
//! client write buffer, including its elision of no-op patches and deletes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use mlua::serde::SerializeOptions;
use mlua::{
    Function, Lua, LuaSerdeExt, Table, Thread, UserData, UserDataFields, UserDataMethods,
    Value as Lv,
};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tenon_client::runtime::{Op, Tx};
use tenon_client::{Error, Object, Result};

const RESOURCES: [&str; 8] = [
    "sandboxes",
    "sandboxplacements",
    "sandboxattempts",
    "virtualmachineclaims",
    "virtualmachinepools",
    "snapshots",
    "transcripts",
    "streams",
];
const BOX: usize = 0;
const TICKET: usize = 1;
const ATTEMPT: usize = 2;
const CLAIM: usize = 3;
const POOL: usize = 4;
const SNAPSHOT: usize = 5;
const TRANSCRIPT: usize = 6;
const STREAM: usize = 7;
const HOSTS: [&str; 2] = ["east-uid", "west-uid"];
const NAME: &str = "default/same";

// Mortise reads expose JSON null as nil. The explicit null marker in a
// merge patch, on the other hand, must reach the client as JSON null.
const OPTS: SerializeOptions = SerializeOptions::new()
    .serialize_none_to_null(false)
    .serialize_unit_to_null(false);

/// Use the fleet checkpoint's string-valued row format. A scheduler that can
/// place the whole population but cannot checkpoint its shard must fail here.
#[test]
#[ignore = "make scale"]
fn scale() -> mlua::Result<()> {
    scale_run(&[])
}

#[test]
fn restore_scheduler_shard() -> mlua::Result<()> {
    scale_run(&[40000, 16, 400, 1600])
}

fn scale_run(shape: &[usize]) -> mlua::Result<()> {
    let lua = Lua::new();
    lua.set_memory_limit(768 << 20)?;
    let args = lua.create_table()?;
    args.set(0, "tests/scale.lua")?;
    for (i, n) in shape.iter().enumerate() {
        args.set(i + 1, *n)?;
    }
    lua.globals().set("arg", args)?;
    lua.set_app_data(BTreeMap::<String, String>::new());
    let persist = lua.create_function(|lua, (key, value): (String, Lv)| {
        let key = format!("s{key}");
        let mut rows = lua.app_data_mut::<BTreeMap<String, String>>().unwrap();
        if value.is_nil() {
            rows.remove(&key);
        } else {
            rows.insert(key, lua.from_value::<Value>(value)?.to_string());
        }
        Ok(())
    })?;
    let resume = lua.create_function(|lua, (restore, work): (Function, Table)| {
        // Mortise's full base includes unfinished work and one position per
        // active watch and cell. Budget full-width cursor values for all 16 cells.
        #[derive(serde::Serialize)]
        struct Cut {
            cursors: Vec<tenon_client::WatchPosition>,
            work: BTreeMap<String, f64>,
            rows: BTreeMap<String, String>,
        }
        let position = tenon_client::WatchPosition {
            rv: u64::MAX,
            membership: Some(u64::MAX),
        };
        let rows = std::mem::take(&mut *lua.app_data_mut::<BTreeMap<String, String>>().unwrap());
        let cut = Cut {
            cursors: vec![position; 4 * 16],
            work: lua.from_value(Lv::Table(work))?,
            rows,
        };
        let bytes = serde_json::to_vec(&cut).unwrap().len();
        println!(
            "{} projection rows, {} scheduled keys, {:.1} MiB checkpoint",
            cut.rows.len(),
            cut.work.len(),
            bytes as f64 / 1048576.0
        );
        assert!(!cut.rows.is_empty() && !cut.work.is_empty() && bytes <= 96 << 20);
        for (key, row) in &cut.rows {
            let value: Value = serde_json::from_str(row).unwrap();
            restore.call::<()>((&key[1..], lua.to_value_with(&value, OPTS)?))?;
        }
        Ok(cut.rows.len())
    })?;
    lua.globals().set("persist", persist)?;
    lua.globals().set("resume", resume)?;
    lua.load(include_str!("scale.lua")).exec()
}

fn resource(name: &str) -> usize {
    RESOURCES
        .iter()
        .position(|r| *r == name)
        .unwrap_or_else(|| panic!("unknown resource {name}"))
}

fn version(o: &Value) -> &str {
    o["metadata"]["resourceVersion"].as_str().unwrap_or("0")
}

#[derive(Default)]
struct Worker {
    // Only an exact placement read or successful create by this worker
    // since it took the pool condition witnesses the offer.
    placement: Value,
    commit_error: Option<u16>,
}

// Workspace tests also enable Mortise's thread-safe Lua callbacks. Keep
// reentrant writes a test failure rather than blocking the simulated worker.
#[derive(Default)]
struct Database(RwLock<Store>);

impl Database {
    fn borrow(&self) -> RwLockReadGuard<'_, Store> {
        self.0.try_read().unwrap()
    }

    fn borrow_mut(&self) -> RwLockWriteGuard<'_, Store> {
        self.0.try_write().unwrap()
    }
}

struct Transaction {
    store: Arc<Database>,
    tenant: String,
    tx: Tx,
}

fn error(code: u16) -> Error {
    Error {
        code,
        ..Error::default()
    }
}

impl UserData for Transaction {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        // The yielding methods live in Lua, outside the Rust callback frames.
        fields.add_meta_field_with("__index", |lua| lua.globals().get::<Table>("transport"));
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("reverse", |_, t, ()| Ok(t.store.borrow().reverse_reads));
        methods.add_method_mut("read", |lua, t, (name, k): (String, String)| {
            let r = resource(&name);
            let mut db = t.store.borrow_mut();
            db.reachable(&t.tenant).map_err(mlua::Error::external)?;
            let value = if r == CLAIM && db.stale_claim_reads {
                None
            } else {
                db.rows.get(&(t.tenant.clone(), r, k.clone())).cloned()
            };
            let mut worker = lua.app_data_mut::<Worker>().unwrap();
            match r {
                TICKET => worker.placement = value.clone().unwrap_or_default(),
                POOL => worker.placement = Value::Null,
                ATTEMPT | CLAIM => assert_ne!(
                    worker.placement["spec"]["phase"], "Closing",
                    "Closing must read the pool before checking for a late Open"
                ),
                _ => {}
            }
            let row = lua.to_value_with(&value, OPTS)?;
            assert!(t.tx.seen.insert((r, k), value).is_none());
            Ok(row)
        });
        methods.add_method_mut(
            "expect",
            |lua, t, (name, k, rv): (String, String, String)| {
                if resource(&name) == POOL {
                    lua.app_data_mut::<Worker>().unwrap().placement = Value::Null;
                }
                t.tx.expect(resource(&name), k, rv)
                    .map_err(mlua::Error::runtime)
            },
        );
        methods.add_method_mut("create", |lua, t, (name, o): (String, Lv)| {
            let r = resource(&name);
            let object = json!(lua.from_value::<Object>(o)?);
            if r == ATTEMPT {
                let offer = &object["spec"]["offer"];
                let key = pool_key(offer);
                let rv = if let Some(pool) = t.tx.seen.get(&key) {
                    let pool = pool.as_ref().unwrap();
                    assert!(pool["metadata"]["deletionTimestamp"].is_null());
                    version(pool)
                } else {
                    let (_, rv) = t.tx.expected.iter().find(|(k, _)| k == &key).unwrap();
                    rv.as_str()
                };
                assert!(rv.parse::<u64>().unwrap() > 0);
                let worker = lua.app_data_ref::<Worker>().unwrap();
                assert_eq!(worker.placement["spec"]["phase"], "Offered");
                assert_eq!(&worker.placement["spec"]["offer"], offer);
            }
            t.tx.create(r, object, None, false)
                .map_err(mlua::Error::runtime)
        });
        methods.add_method_mut("patch", |lua, t, (name, k, p): (String, String, Lv)| {
            t.tx.patch(resource(&name), &name, k, lua.from_value(p)?)
                .map_err(mlua::Error::runtime)
        });
        methods.add_method_mut("delete", |_, t, (name, k): (String, String)| {
            t.tx.delete(resource(&name), k);
            Ok(())
        });
        methods.add_method("dirty", |_, t, ()| Ok(!t.tx.writes.is_empty()));
        methods.add_method_once("send", |lua, t, ()| {
            let created = t.tx.writes.iter().find_map(|((r, _), op)| match op {
                Op::Create(o) if *r == TICKET => Some(o.clone()),
                _ => None,
            });
            let code = t.commit().err().map(|e| e.code);
            let mut worker = lua.app_data_mut::<Worker>().unwrap();
            if let (None, Some(ticket)) = (code, created) {
                worker.placement = ticket;
            }
            worker.commit_error = code;
            Ok((code.is_none(), code))
        });
    }
}

impl Transaction {
    fn commit(self) -> Result<()> {
        if self.tx.writes.is_empty() {
            return Ok(());
        }
        let mut db = self.store.borrow_mut();
        match std::mem::take(&mut db.fault) {
            Fault::Delay => {
                db.delayed.push((self.tenant, self.tx));
                db.count("delayed commit");
            }
            Fault::Lose => {
                db.apply(&self.tenant, &self.tx)?;
                db.count("lost commit reply");
            }
            Fault::None => return db.apply(&self.tenant, &self.tx),
        }
        Err(error(504))
    }
}

#[derive(Default)]
enum Fault {
    #[default]
    None,
    Delay,
    Lose,
}
type Row = (String, usize, String);
#[derive(Default)]
struct Store {
    rows: BTreeMap<Row, Value>,
    reverse_reads: bool,
    stale_claim_reads: bool,
    revision: usize,
    blocked: Option<String>,
    fault: Fault,
    delayed: Vec<(String, Tx)>,
    issued: Vec<Value>,
    retired: Vec<Value>,
    bindings: BTreeMap<String, Value>,
    counts: BTreeMap<&'static str, usize>,
}

fn pool_key(offer: &Value) -> (usize, String) {
    (POOL, format!("default/{}", offer["pool"].as_str().unwrap()))
}

fn merge(dst: &mut Value, src: &Value) {
    let Some(obj) = src.as_object() else {
        *dst = src.clone();
        return;
    };
    if !dst.is_object() {
        *dst = json!({});
    }
    for (k, v) in obj {
        if v.is_null() {
            dst.as_object_mut().unwrap().remove(k);
        } else {
            merge(&mut dst[k], v);
        }
    }
}

impl Store {
    fn count(&mut self, event: &'static str) {
        *self.counts.entry(event).or_default() += 1;
    }
    fn get(&self, t: &str, r: usize, name: &str) -> &Value {
        self.rows
            .get(&(t.into(), r, name.into()))
            .unwrap_or(&Value::Null)
    }
    fn reachable(&mut self, t: &str) -> Result<()> {
        if self.blocked.as_deref() == Some(t) {
            self.count("unreachable");
            return Err(error(504));
        }
        Ok(())
    }
    fn edit(&mut self, key: Row, patch: &Value) {
        let o = self.rows.entry(key.clone()).or_default();
        merge(o, patch);
        self.revision += 1;
        let m = &mut o["metadata"];
        if m["uid"].is_null() {
            m["uid"] = json!(format!("id-{}", self.revision));
        }
        m["resourceVersion"] = json!(self.revision.to_string());
        if !m["deletionTimestamp"].is_null() && m["finalizers"].as_array().is_none_or(Vec::is_empty)
        {
            self.rows.remove(&key);
        }
    }
    fn apply(&mut self, t: &str, tx: &Tx) -> Result<()> {
        self.reachable(t)?;
        // A zero-version expectation has the same CAS as an absent read.
        let reads = tx
            .seen
            .iter()
            .map(|(key, old)| (key, version(old.as_ref().unwrap_or(&Value::Null))));
        let expected = tx.expected.iter().map(|(key, rv)| (key, rv.as_str()));
        for ((r, k), rv) in reads.chain(expected) {
            if version(self.get(t, *r, k)) != rv {
                self.count("CAS conflict");
                return Err(error(409));
            }
        }
        let mut bump = None;
        for (key @ (r, k), op) in &tx.writes {
            assert!(tx.seen.contains_key(key) || tx.expected.iter().any(|(item, _)| item == key));
            if *r == POOL {
                let (_, name) = tx.seen.keys().find(|(r, _)| *r == ATTEMPT).unwrap();
                assert!(tx.seen[&(CLAIM, name.clone())].is_none());
                bump = Some((t, k.as_str()));
                self.count("pool RV bump");
            }
            if *r == ATTEMPT && !self.get(t, ATTEMPT, k)["metadata"]["deletionTimestamp"].is_null()
            {
                let pool = pool_key(&self.get(t, ATTEMPT, k)["spec"]["offer"]);
                assert!(
                    tx.seen[&pool].is_none() || tx.writes.contains_key(&pool),
                    "finalizer removed without atomic pool bump"
                );
            }
            let key = (t.into(), *r, k.clone());
            match op {
                Op::Create(o) => {
                    assert!(!self.rows.contains_key(&key));
                    self.edit(key, o);
                }
                Op::Patch(p) => self.edit(key, p),
                Op::Delete => self.edit(key, &json!({"metadata":{"deletionTimestamp":"now"}})),
            }
        }
        self.check(bump);
        Ok(())
    }

    // Observe committed history, not the worker's return codes. An outstanding
    // claim is a potential binding even before the pool reports Ready and until
    // it drops its finalizer. Check *all* destinations after each local commit.
    fn check(&mut self, bump: Option<(&str, &str)>) {
        let mut live = BTreeSet::new();
        let mut attempts = vec![];
        for ((t, r, k), o) in &self.rows {
            let spec = &o["spec"];
            let offer = &spec["offer"];
            match *r {
                TICKET => {
                    assert_eq!(offer["origin"], *t);
                    assert_eq!(offer["pool"], format!("pool-{t}"));
                    if !self.issued.contains(offer) {
                        let m = &self.get(t, BOX, k)["metadata"];
                        assert_eq!(offer["sandbox"], m["uid"]);
                        assert!(m["deletionTimestamp"].is_null() && m["finalizers"].is_array());
                        self.issued.push(offer.clone());
                    }
                }
                ATTEMPT => {
                    assert_eq!(offer["destination"], *t);
                    assert!(self.issued.contains(offer));
                    assert_ne!(spec["phase"], "Closed", "destination tombstone");
                    assert!(!self.retired.contains(offer), "resurrected attempt");
                    attempts.push(offer);
                    if !o["metadata"]["deletionTimestamp"].is_null() {
                        assert!(self.get(t, CLAIM, k).is_null());
                        let p = &self.get(offer["origin"].as_str().unwrap(), TICKET, NAME)["spec"];
                        assert_eq!(p["phase"], "Closing");
                        assert_eq!(&p["offer"], offer);
                    }
                }
                CLAIM => {
                    let a = &self.rows[&(t.clone(), ATTEMPT, k.clone())]["spec"];
                    assert_eq!(spec["pool"], a["offer"]["pool"]);
                    assert_eq!(spec["disks"], a["offer"]["disks"]);
                    assert_eq!(spec["disks"][0]["name"], "root");
                    assert!(spec["disks"][0]["snapshot"].is_string());
                    assert!(
                        live.insert(a["offer"]["sandbox"].as_str().unwrap()),
                        "double binding"
                    );
                    if !o["metadata"]["deletionTimestamp"].is_null() {
                        let origin = a["offer"]["origin"].as_str().unwrap();
                        let p = &self.get(origin, TICKET, NAME)["spec"];
                        assert_eq!(p["phase"], "Closing", "delete before durable revocation");
                        assert_eq!(p["offer"], a["offer"]);
                        let s = self.get(origin, BOX, NAME);
                        if s["metadata"]["uid"] == a["offer"]["sandbox"]
                            && s["metadata"]["deletionTimestamp"].is_null()
                            && s["status"]["control"]["runner"].is_null()
                        {
                            assert!(p["readyClaimUID"].is_null(), "released a live Sandbox");
                        }
                    }
                }
                BOX if o["status"]["phase"] == "Ready" => {
                    let bound = &self.bindings[o["status"]["address"].as_str().unwrap()];
                    assert_eq!(bound["origin"], *t);
                    assert_eq!(bound["sandbox"], o["metadata"]["uid"]);
                    assert_eq!(
                        bound,
                        &self.get(t, TICKET, k)["spec"]["offer"],
                        "stale result"
                    );
                }
                BOX => {
                    assert!(o["status"]["address"].is_null());
                    if o["status"]["phase"] == "Closing" {
                        assert!(
                            !o["metadata"]["deletionTimestamp"].is_null(),
                            "visible retry"
                        );
                    }
                }
                _ => {}
            }
        }
        // Only the oracle remembers retirement. Both rows must be gone in
        // durable Closing, with an atomic pool bump or no pool left to match.
        for offer in &self.issued {
            let p = &self.get(offer["origin"].as_str().unwrap(), TICKET, NAME)["spec"];
            if &p["offer"] != offer || p["phase"] == "Closed" {
                assert!(self.retired.contains(offer), "advanced without retirement");
            } else if p["phase"] == "Closing"
                && !attempts.contains(&offer)
                && !self.retired.contains(offer)
            {
                let dest = offer["destination"].as_str().unwrap();
                let (_, pool) = pool_key(offer);
                if bump == Some((dest, &pool)) || self.get(dest, POOL, &pool).is_null() {
                    self.retired.push(offer.clone());
                }
            }
        }
    }

    fn sandbox(&mut self, (tenant, uid): Id) {
        assert!(self.get(tenant, BOX, NAME).is_null());
        self.edit(
            (tenant.into(), BOX, NAME.into()),
            &json!({
            "metadata":{"uid":uid,"namespace":"default","name":"same"},
            "spec":{"image":"gold","class":"small"}}),
        );
        for (i, host) in HOSTS.iter().enumerate() {
            let key = (host.to_string(), POOL, format!("default/pool-{tenant}"));
            if self.rows.contains_key(&key) {
                continue;
            }
            self.edit(key, &json!({
                "spec":{"sandboxTenantUID":tenant,"sandboxImage":"gold","sandboxClass":"small","network":{"cidr":cidr(tenant, i)}}}));
        }
    }

    fn cancel(&mut self, (t, _): Id) {
        self.edit(
            (t.into(), BOX, NAME.into()),
            &json!({"metadata":{"deletionTimestamp":"now"}}),
        );
        self.check(None);
    }

    // Local pool controller: bind in one commit, keep the VM through delete,
    // release only when this controller takes another step.
    fn pool(&mut self, (t, _): Id, fail: bool) {
        let Some(key) = self
            .rows
            .iter()
            .find(|((_, r, _), o)| *r == CLAIM && o["spec"]["pool"] == format!("pool-{t}"))
            .map(|(k, _)| k.clone())
        else {
            return;
        };
        let o = &self.rows[&key];
        if !o["metadata"]["deletionTimestamp"].is_null() {
            self.edit(key, &json!({"metadata":{"finalizers":null}}));
            self.count("VM released");
        } else if fail {
            self.edit(key, &json!({"status":{"phase":"Failed"}}));
        } else if o["status"].is_null() {
            let i = HOSTS.iter().position(|h| **h == key.0).unwrap();
            let address = cidr(t, i).replace(".0/24", &format!(".{}", self.revision + 2));
            let offer = self.get(&key.0, ATTEMPT, &key.2)["spec"]["offer"].clone();
            assert!(self.bindings.insert(address.clone(), offer).is_none());
            self.edit(
                key,
                &json!({"metadata":{"finalizers":["compute.tenon.io/pool"]},
                "status":{"phase":"Ready","node":format!("host-{i}"),"address":address}}),
            );
            self.count("VM bound");
        }
        self.check(None);
    }
}

type Id = (&'static str, &'static str);
const A: Id = ("origin-a", "uid-1");
const B: Id = ("origin-b", "uid-2");
const REPLACEMENT: Id = ("origin-a", "uid-3");
const RECREATED: Id = ("new-origin-a", "uid-4");

fn cidr(t: &str, i: usize) -> String {
    let n = [A.0, B.0, RECREATED.0]
        .iter()
        .position(|u| *u == t)
        .unwrap();
    format!("10.{n}.{i}.0/24")
}

struct Client {
    store: Arc<Database>,
    lua: Lua,
    fabric: Table,
    start: Function,
}

struct Job {
    lua: Lua,
    thread: Thread,
    worker: Worker,
}

impl Client {
    fn new() -> mlua::Result<Self> {
        let store = Arc::new(Database::default());
        let lua = Lua::new();
        let g = lua.globals();
        let db = store.clone();
        g.set(
            "begin",
            lua.create_function(move |_, tenant: String| {
                Ok(Transaction {
                    store: db.clone(),
                    tenant,
                    tx: Tx::default(),
                })
            })?,
        )?;
        g.set("null", Lv::NULL)?;
        g.set(
            "sha256",
            lua.create_function(|_, input: mlua::LuaString| {
                let hash = digest(&SHA256, &input.as_bytes());
                let mut hex = String::with_capacity(64);
                for b in hash.as_ref() {
                    write!(hex, "{b:02x}").unwrap();
                }
                Ok(hex)
            })?,
        )?;
        g.set(
            "json_encode",
            lua.create_function(|lua, v: Lv| Ok(lua.from_value::<Value>(v)?.to_string()))?,
        )?;
        g.set(
            "json_decode",
            lua.create_function(|lua, s: String| {
                let v: Value = serde_json::from_str(&s).map_err(mlua::Error::external)?;
                lua.to_value_with(&v, OPTS)
            })?,
        )?;
        let mut fabric = json!({"hosts":{}, "tenants":{}});
        for (i, uid) in HOSTS.iter().enumerate() {
            fabric["hosts"][*uid] = json!({"uid":uid, "name":format!("host-{i}"), "cell":i});
        }
        for (t, _) in [A, B, RECREATED] {
            fabric["tenants"][t] = json!({"uid":t, "pool":format!("pool-{t}"), "image":"gold", "class":"small",
                "networks":{"host-0":cidr(t,0),"host-1":cidr(t,1)}});
        }
        let fabric = lua.to_value(&fabric)?.as_table().unwrap().clone();
        let start = lua
            .load(include_str!("placement/transport.lua"))
            .set_name("@transport.lua")
            .call((&fabric, lua.array_metatable()))?;
        lua.load(include_str!("../controllers/lib/naming.lua"))
            .set_name("@naming.lua")
            .exec()?;
        lua.load(include_str!("../controllers/lib/seal.lua"))
            .set_name("@seal.lua")
            .exec()?;
        lua.load(include_str!("../controllers/lib/retire.lua"))
            .set_name("@retire.lua")
            .exec()?;
        lua.load(include_str!("../controllers/lib/handoff.lua"))
            .set_name("@handoff.lua")
            .exec()?;
        Ok(Self {
            store,
            lua,
            fabric,
            start,
        })
    }

    fn job(&self, (t, uid): Id, prefer: usize) -> Job {
        Job {
            lua: self.lua.clone(),
            thread: self.start.call((t, uid, HOSTS[prefer])).unwrap(),
            worker: Worker::default(),
        }
    }

    fn informed(&self, (t, uid): Id, prefer: usize) -> Job {
        let dest = HOSTS[prefer];
        let db = self.store.borrow();
        let sandbox = self.lua.to_value_with(db.get(t, BOX, NAME), OPTS).unwrap();
        let rv = version(db.get(dest, POOL, &format!("default/pool-{t}")));
        assert_ne!(rv, "0");
        Job {
            lua: self.lua.clone(),
            thread: self.start.call((t, uid, dest, sandbox, rv)).unwrap(),
            worker: Worker::default(),
        }
    }
}

impl Job {
    fn resume(&mut self) -> mlua::Result<Option<String>> {
        // One call to place() opens transactions in multiple scopes. Keep
        // observations across those transactions, never across coroutines.
        self.lua.set_app_data(std::mem::take(&mut self.worker));
        let result = self.thread.resume(());
        self.worker = self.lua.remove_app_data().unwrap();
        result
    }
}

fn step(job: &mut Job) -> bool {
    match job.resume() {
        Ok(None) if job.thread.is_resumable() => return true,
        Ok(Some(step)) if step == "conflict" => assert_eq!(job.worker.commit_error, Some(409)),
        Ok(next) => assert!(
            matches!(
                next.as_deref(),
                Some("now" | "done" | "pending" | "wait" | "watch" | "ready" | "idle" | "recycled")
            ),
            "invalid queue action: {next:?}"
        ),
        Err(e) => {
            let read = e
                .chain()
                .any(|e| e.downcast_ref::<Error>().is_some_and(|e| e.code == 504));
            let commit = job.worker.commit_error == Some(504)
                && e.to_string().contains("commit failed: 504");
            assert!(read || commit, "{e}");
        }
    }
    false
}

#[track_caller]
fn pause_after(mut job: Job, polls: usize) -> Job {
    for _ in 0..polls {
        assert!(step(&mut job));
    }
    job
}

struct Schedule(u64);
impl Schedule {
    fn pick(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) as usize % n
    }
    fn run(&mut self, mut jobs: Vec<Job>) {
        for _ in 0..64 {
            if jobs.is_empty() {
                return;
            }
            let i = self.pick(jobs.len());
            if !step(&mut jobs[i]) {
                drop(jobs.swap_remove(i));
            }
        }
        panic!("reconcile did not finish");
    }
    fn rounds(&mut self, c: &Client, id: Id, host: usize, n: usize) {
        for _ in 0..n {
            self.run(vec![c.job(id, host)]);
            c.store.borrow_mut().pool(id, false);
        }
    }
    fn drain(&mut self, c: &Client, id: Id) {
        c.store.borrow_mut().cancel(id);
        self.rounds(c, id, 0, 6);
        let db = c.store.borrow();
        assert!(db.get(id.0, TICKET, NAME).is_null());
        assert!(db.get(id.0, BOX, NAME).is_null());
        assert!(
            !db.rows
                .iter()
                .any(|((_, r, _), o)| *r == ATTEMPT && o["spec"]["offer"]["sandbox"] == id.1)
        );
    }
}

#[test]
fn placement_and_claim_share_a_routing_hint_but_recover_without_it() {
    const HASH: &str = "compute.tenon.io/placement-hash";
    // FNV-1a-64 of origin UID, NUL, Sandbox UID: leading zero and high bit set.
    for (id, expected) in [
        (B, "0fa40fb1ba7675b1"),
        ((A.0, "uid-100"), "80cfa373db81c4c9"),
    ] {
        let c = Client::new().unwrap();
        let mut q = Schedule(0);
        c.store.borrow_mut().sandbox(id);
        q.rounds(&c, id, 0, 1);
        for r in [TICKET, CLAIM] {
            let mut db = c.store.borrow_mut();
            let key = db.rows.keys().find(|k| k.1 == r).unwrap().clone();
            assert_eq!(db.rows[&key]["metadata"]["labels"][HASH], expected);
            db.edit(key, &json!({"metadata":{"labels":{HASH:null}}}));
        }
        q.rounds(&c, id, 1, 1);
        assert_eq!(
            c.store.borrow().get(id.0, BOX, NAME)["status"]["phase"],
            "Ready"
        );
        q.drain(&c, id);
    }
}

fn snapshot(tenant: &str, name: &str) -> Row {
    (tenant.into(), SNAPSHOT, format!("default/{name}"))
}

fn backing_name(public: &Value) -> String {
    let uid = public["metadata"]["uid"].as_str().unwrap();
    let hash = digest(&SHA256, format!("{}/{uid}", A.0).as_bytes());
    let hex: String = hash.as_ref()[..24]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("save-{hex}")
}

#[test]
fn warm_restore_uses_two_commits_and_fences_cached_sources() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    let restore = |id: Id| {
        let mut db = c.store.borrow_mut();
        db.sandbox(id);
        db.edit(
            (id.0.into(), BOX, NAME.into()),
            &json!({"spec":{"image":null,"snapshot":"tools","disks":[
                {"name":"work","snapshot":"repo"},
                {"name":"ref","snapshot":"repo","mode":"ReadOnly"}]}}),
        );
    };
    let sources = |id: Id| c.store.borrow().get(id.0, BOX, NAME)["status"]["sources"].clone();
    // Same public names in two tenants must resolve independently.
    for id in [A, B] {
        for name in ["tools", "repo"] {
            c.store.borrow_mut().edit(
                snapshot(id.0, name),
                &json!({"metadata":{"uid":format!("{}-{name}", id.0)}, "spec":{"volume":"v"},
                    "status":{"phase":"Ready","origin":HOSTS[0],"backingUID":"physical"}}),
            );
        }
        restore(id);
        q.run(vec![c.informed(id, 0)]);
        assert_eq!(sources(id)["work"], format!("{}-repo", id.0));
        q.drain(&c, id);
    }

    restore(REPLACEMENT);
    // The transport yields for every read and write request. Only the origin
    // offer and the destination Open should suspend a warm worker.
    let mut warm = pause_after(c.informed(REPLACEMENT, 0), 2);
    assert_eq!(
        sources(REPLACEMENT),
        json!({"root":"origin-a-tools","work":"origin-a-repo","ref":"origin-a-repo"})
    );
    assert!(!step(&mut warm));
    {
        let db = c.store.borrow();
        let (_, claim) = db.rows.iter().find(|(k, _)| k.1 == CLAIM).unwrap();
        assert_eq!(claim["spec"]["disks"][2]["readOnly"], true);
    }
    q.drain(&c, REPLACEMENT);

    let next = (A.0, "uid-next");
    restore(next);
    c.store
        .borrow_mut()
        .edit(snapshot(A.0, "repo"), &json!({"metadata":{"uid":"new"}}));
    q.run(vec![c.informed(next, 0)]);
    assert_eq!(c.store.borrow().counts["CAS conflict"], 1);
    assert!(sources(next).is_null());
    assert!(c.store.borrow().get(A.0, TICKET, NAME).is_null());
    q.run(vec![c.job(next, 0)]);
    assert_eq!(sources(next)["work"], "new");
}

// Model the pool's capture before it releases the claim. A striped source
// need never have a full local copy, even at the original destination.
fn capture(db: &mut Store, index: usize, striped: bool) -> Row {
    let (key, claim) = db.rows.iter().find(|(k, _)| k.1 == CLAIM).unwrap();
    let d = &claim["spec"]["disks"][index];
    let serial = d["name"].as_str().unwrap();
    let claim_name = key.2.strip_prefix("default/").unwrap();
    let volume = if serial.contains('-') {
        format!("{claim_name}.disk-{serial}-v.vol")
    } else {
        format!("{claim_name}-{serial}")
    };
    let row = snapshot(&key.0, d["save"].as_str().unwrap());
    let mut s = json!({
        "metadata":{"annotations":{"compute.tenon.io/volume-uid":volume}},
        "spec":{"volume":volume},
        "status":{"origin":"host-0", "volumeSource":{"uid":volume,"node":"host-0"},
                  "hosts":{"host-0":{"phase":"Ready"}}, "sizeGiB":2}
    });
    if striped {
        s["spec"]["striping"] = json!({"width":3});
        s["status"]["striping"] = json!({"phase":"Distributing"});
    }
    db.edit(row.clone(), &s);
    row
}

#[test]
fn saves_publish_together_and_restore_on_another_host_with_a_fresh_session() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    let db = &c.store;
    let root = snapshot(A.0, "boot-v1");
    let data = snapshot(A.0, "repo-v1");
    let key = (A.0.into(), BOX, NAME.into());
    db.borrow_mut().sandbox(A);
    db.borrow_mut().edit(
        key.clone(),
        &json!({"spec":{"save":"boot-v1",
        "disks":[{"name":"work-tree","sizeGiB":2,"save":"repo-v1"}]}}),
    );
    db.borrow_mut().fault = Fault::Lose;
    q.run(vec![c.job(A, 0)]);
    for row in [&root, &data] {
        assert_eq!(db.borrow().rows[row]["status"]["phase"], "Pending");
    }
    assert!(db.borrow().issued.is_empty());
    q.rounds(&c, A, 0, 2);
    let disks = db.borrow().issued[0]["disks"].clone();
    assert_eq!(disks[0]["snapshot"], "gold");
    assert_eq!(disks[1]["sizeGiB"], 2);
    assert_ne!(disks[0]["save"], disks[1]["save"]);
    let boot = capture(&mut db.borrow_mut(), 0, false);
    let repo = capture(&mut db.borrow_mut(), 1, true);
    db.borrow_mut().edit(
        key.clone(),
        &json!({"status":{"control":{"session":"old"}}}),
    );
    db.borrow_mut().cancel(A);
    q.rounds(&c, A, 0, 6);
    // A Ready local copy does not certify an incomplete stripe layout.
    assert_eq!(db.borrow().rows[&key]["status"]["phase"], "Closing");
    assert_eq!(db.borrow().rows[&root]["status"]["phase"], "Pending");
    db.borrow_mut().edit(
        repo.clone(),
        &json!({"status":{
        "striping":{"phase":"Ready"}, "hosts":{"host-0":{"phase":"Stored"}},
        "volumeSource":{"uid":"replaced"}}}),
    );
    q.rounds(&c, A, 0, 1);
    assert_eq!(db.borrow().rows[&data]["status"]["phase"], "Pending");
    let volume = db.borrow().rows[&repo]["spec"]["volume"].clone();
    db.borrow_mut().edit(
        repo.clone(),
        &json!({"status":{"volumeSource":{"uid":volume}}}),
    );
    q.rounds(&c, A, 0, 3);
    assert!(!db.borrow().rows.contains_key(&key));
    for (row, physical, serial) in [(&root, &boot, "root"), (&data, &repo, "work-tree")] {
        let store = db.borrow();
        let public = &store.rows[row];
        assert_eq!(public["spec"], json!({"volume":A.1}));
        assert_eq!(
            public["status"],
            json!({"phase":"Ready","sizeGiB":2,"disk":serial,
            "origin":HOSTS[0], "backingUID":store.rows[physical]["metadata"]["uid"]})
        );
        assert_eq!(*physical, snapshot(HOSTS[0], &backing_name(public)));
    }
    db.borrow_mut().blocked = Some(HOSTS[0].into());
    db.borrow_mut().sandbox(REPLACEMENT);
    db.borrow_mut().edit(
        key.clone(),
        &json!({"spec":{"image":null,"snapshot":"boot-v1","disks":[
        {"name":"work","snapshot":"repo-v1","mode":"CopyOnWrite","save":"repo-v2"},
        {"name":"reference","snapshot":"repo-v1","mode":"ReadOnly"},
        {"name":"scratch","sizeGiB":1}]}}),
    );
    q.rounds(&c, REPLACEMENT, 1, 3);
    let store = db.borrow();
    let status = &store.rows[&key]["status"];
    assert_eq!(status["phase"], "Ready");
    assert!(status["control"].is_null());
    let uid = &store.rows[&data]["metadata"]["uid"];
    assert_eq!(
        status["sources"],
        json!({"root":store.rows[&root]["metadata"]["uid"], "work":uid, "reference":uid})
    );
    let offer = &store.issued[1];
    assert_eq!(offer["destination"], HOSTS[1]);
    assert_eq!(offer["image"], "gold");
    let next = backing_name(&store.rows[&snapshot(A.0, "repo-v2")]);
    assert_eq!(
        offer["disks"],
        json!([
        {"name":"root","snapshot":disks[0]["save"]},
        {"name":"work","snapshot":disks[1]["save"],"save":next},
        {"name":"reference","snapshot":disks[1]["save"],"readOnly":true},
        {"name":"scratch","sizeGiB":1}])
    );
}

#[test]
fn an_input_change_conflicts_before_a_pin_and_cannot_retarget_an_existing_pin() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    c.store.borrow_mut().sandbox(A);
    c.store.borrow_mut().edit(
        (A.0.into(), BOX, NAME.into()),
        &json!({"spec":{"disks":[{"name":"work","snapshot":"repo","save":"next"}]}}),
    );
    let publish = |uid: &str| {
        c.store.borrow_mut().edit(
            snapshot(A.0, "repo"),
            &json!({"metadata":{"uid":uid}, "spec":{"volume":"source"},
                "status":{"phase":"Ready","origin":HOSTS[0],"disk":"work","backingUID":"physical"}}),
        );
    };
    publish("b");
    let offer = pause_after(c.job(A, 0), 5);
    publish("a");
    q.run(vec![offer]);
    assert_eq!(c.store.borrow().counts["CAS conflict"], 1);
    assert!(!c.store.borrow().rows.contains_key(&snapshot(A.0, "next")));
    q.rounds(&c, A, 1, 1);
    assert_eq!(
        c.store.borrow().get(A.0, BOX, NAME)["status"]["sources"]["work"],
        "a"
    );
    publish("replacement");
    q.rounds(&c, A, 1, 1);
    assert_eq!(
        c.store.borrow().get(A.0, BOX, NAME)["status"]["reason"],
        "SnapshotReplaced"
    );
    assert!(c.store.borrow().issued.is_empty());
    q.drain(&c, A);
    assert!(!c.store.borrow().rows.contains_key(&snapshot(A.0, "next")));
    assert!(c.store.borrow().rows.contains_key(&snapshot(A.0, "repo")));
}

#[test]
fn any_captured_disk_stops_automatic_retry_and_unused_reservations_are_released() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    let db = &c.store;
    db.borrow_mut().sandbox(A);
    db.borrow_mut().edit(
        (A.0.into(), BOX, NAME.into()),
        &json!({"spec":{"save":"boot",
        "disks":[{"name":"work","sizeGiB":2,"save":"data"}]}}),
    );
    q.rounds(&c, A, 0, 2);
    capture(&mut db.borrow_mut(), 1, false);
    db.borrow_mut().pool(A, true);
    q.rounds(&c, A, 1, 6);
    assert_eq!(db.borrow().issued.len(), 1);
    assert_eq!(
        db.borrow().get(A.0, BOX, NAME)["status"]["reason"],
        "SavePending"
    );
    q.drain(&c, A);
    assert_eq!(
        db.borrow().rows[&snapshot(A.0, "data")]["status"]["phase"],
        "Ready"
    );
    assert!(!db.borrow().rows.contains_key(&snapshot(A.0, "boot")));
}

#[test]
fn closing_must_not_delete_a_replacement_claim() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    c.store.borrow_mut().sandbox(A);
    q.rounds(&c, A, 0, 2);
    c.store.borrow_mut().cancel(A);
    q.run(vec![c.job(A, 0)]);
    // Swap the claim after the destination reads. The old delete must lose
    // its CAS and the restarted worker must honor the attempt's pinned UID.
    let close = pause_after(c.job(A, 1), 5);
    let key = c
        .store
        .borrow()
        .rows
        .keys()
        .find(|k| k.1 == CLAIM)
        .unwrap()
        .clone();
    c.store
        .borrow_mut()
        .edit(key.clone(), &json!({"metadata":{"uid":"replacement"}}));
    q.run(vec![close]);
    assert_eq!(c.store.borrow().counts["CAS conflict"], 1);
    let mut retry = pause_after(c.job(A, 0), 5);
    let e = retry.resume().unwrap_err();
    assert!(e.to_string().contains("claim identity mismatch"), "{e}");
    assert!(c.store.borrow().rows[&key]["metadata"]["deletionTimestamp"].is_null());
}

#[test]
fn projection_clears_spoofed_status_and_preserves_other_finalizers() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    c.store.borrow_mut().sandbox(A);
    c.store.borrow_mut().edit(
        (A.0.into(), BOX, NAME.into()),
        &json!({
            "metadata":{"finalizers":["other"]},
            "status":{"phase":"Ready","address":"wrong","reason":"wrong","message":"wrong","destination":"wrong"}
        }),
    );
    q.rounds(&c, A, 0, 1);
    assert_eq!(
        c.store.borrow().get(A.0, BOX, NAME)["status"],
        json!({"phase":"Offered"})
    );
    c.store.borrow_mut().cancel(A);
    q.rounds(&c, A, 1, 6);
    let db = c.store.borrow();
    assert_eq!(
        db.get(A.0, BOX, NAME)["metadata"]["finalizers"],
        json!(["other"])
    );
    assert!(db.get(A.0, TICKET, NAME).is_null());
}

#[test]
fn tenant_reasons_distinguish_request_errors_saves_and_capacity() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    let db = &c.store;
    for (patch, reason) in [
        (json!({"class":"other"}), "ClassUnavailable"),
        (json!({"image":"other"}), "ImageUnavailable"),
        (json!({"image":null}), "InvalidSource"),
        (json!({"snapshot":"private"}), "InvalidSource"),
        (
            json!({"image":null,"snapshot":"absent"}),
            "SnapshotNotFound",
        ),
        (
            json!({"image":null,"snapshot":"private"}),
            "SnapshotNotReady",
        ),
        (json!({"save":"bad/name"}), "InvalidSaveName"),
        (json!({"save":"private"}), "SaveNameTaken"),
        (
            json!({"disks":[{"name":"root","sizeGiB":1}]}),
            "InvalidDisk",
        ),
        (
            json!({"disks":[{"name":"work","sizeGiB":1},{"name":"work","sizeGiB":2}]}),
            "InvalidDisk",
        ),
        (
            json!({"disks":[{"name":"work","sizeGiB":1,"mode":"ReadOnly"}]}),
            "InvalidDisk",
        ),
        (
            json!({"disks":[{"name":"work","snapshot":"x","mode":"ReadOnly","save":"new"}]}),
            "InvalidDisk",
        ),
        (
            json!({"disks":[{"name":"work","sizeGiB":1,"snapshot":"x"}]}),
            "InvalidDisk",
        ),
        (
            json!({"disks":[{"name":"work","snapshot":"other/repo"}]}),
            "InvalidSource",
        ),
        (
            json!({"save":"same","disks":[{"name":"work","sizeGiB":2,"save":"same"}]}),
            "InvalidSaveName",
        ),
        (
            json!({"save":"repo","disks":[{"name":"work","snapshot":"repo"}]}),
            "InvalidSaveName",
        ),
        (
            json!({"save":"new","disks":[{"name":"work","sizeGiB":2,"save":"private"}]}),
            "SaveNameTaken",
        ),
        (
            json!({"save":"new","disks":[{"name":"work","snapshot":"absent"}]}),
            "SnapshotNotFound",
        ),
        (json!({"save":"new"}), "ReservingSave"),
        (json!({}), "WaitingForCapacity"),
    ] {
        *db.borrow_mut() = Store::default();
        db.borrow_mut().sandbox(A);
        db.borrow_mut().edit(
            (A.0.into(), SNAPSHOT, "default/private".into()),
            &json!({"spec":{"volume":"other"},"status":{"phase":"Pending"}}),
        );
        db.borrow_mut()
            .edit((A.0.into(), BOX, NAME.into()), &json!({"spec":patch}));
        let hosts = c.fabric.get::<Table>("hosts").unwrap();
        let host = hosts.get::<Table>(HOSTS[0]).unwrap();
        hosts.raw_remove(HOSTS[0]).unwrap();
        q.run(vec![c.job(A, 0)]);
        let status = db.borrow().get(A.0, BOX, NAME)["status"].clone();
        let wait = matches!(reason, "ReservingSave" | "WaitingForCapacity");
        assert_eq!(
            db.borrow().rows.contains_key(&snapshot(A.0, "new")),
            reason == "ReservingSave"
        );
        assert_eq!(status["phase"], if wait { "Pending" } else { "Failed" });
        assert_eq!(status["reason"], reason);
        assert!(!status["message"].as_str().unwrap().is_empty());
        assert!(!status.to_string().contains("private"));
        assert!(db.borrow().issued.is_empty());
        hosts.set(HOSTS[0], host).unwrap();
        if reason == "WaitingForCapacity" {
            q.rounds(&c, A, 0, 2);
            let store = db.borrow();
            let status = &store.get(A.0, BOX, NAME)["status"];
            assert_eq!(status["phase"], "Ready");
            assert!(status["reason"].is_null() && status["message"].is_null());
        }
    }
}

#[test]
fn ready_loss_survives_restart_and_policy_changes() {
    for fault in [
        "failed",
        "missing pin",
        "missing pin during recovery",
        "policy",
        "invalid address",
        "releasing",
        "placement deletion",
        "claim missing",
        "missing",
        "replaced",
    ] {
        let c = Client::new().unwrap();
        let mut q = Schedule(0);
        let db = &c.store;
        db.borrow_mut().sandbox(A);
        let box_key = (A.0.into(), BOX, NAME.into());
        let ticket = (A.0.into(), TICKET, NAME.into());
        q.rounds(&c, A, 0, 1);
        let stale = pause_after(c.job(A, 1), 2);
        q.run(vec![c.job(A, 0)]);
        let claim = db
            .borrow()
            .rows
            .keys()
            .find(|k| k.1 == CLAIM)
            .unwrap()
            .clone();
        let original = db.borrow().rows[&claim].clone();
        let uid = &original["metadata"]["uid"];
        assert_eq!(db.borrow().rows[&ticket]["spec"]["readyClaimUID"], *uid);
        if fault == "failed" {
            db.borrow_mut().stale_claim_reads = true;
            q.run(vec![c.job(A, 1)]);
            db.borrow_mut().stale_claim_reads = false;
            assert_eq!(db.borrow().rows[&box_key]["status"]["phase"], "Ready");
            assert_eq!(db.borrow().counts["CAS conflict"], 1);
        }
        if fault == "missing pin during recovery" {
            // A transient host/session regression must not forget first use.
            db.borrow_mut()
                .edit(claim.clone(), &json!({"status":{"phase":"Pending"}}));
            q.run(vec![c.job(A, 1)]);
            let store = db.borrow();
            assert_eq!(store.rows[&ticket]["spec"]["readyClaimUID"], *uid);
            let status = &store.rows[&box_key]["status"];
            assert_eq!(status["reason"], "WaitingForRecovery");
            assert!(status["address"].is_null());
        }
        match fault {
            "missing pin" | "missing pin during recovery" => db
                .borrow_mut()
                .edit(ticket.clone(), &json!({"spec":{"readyClaimUID":null}})),
            "policy" => {
                let tenants = c.fabric.get::<Table>("tenants").unwrap();
                let tenant = tenants.get::<Table>(A.0).unwrap();
                tenant
                    .get::<Table>("networks")
                    .unwrap()
                    .raw_remove("host-0")
                    .unwrap();
            }
            "placement deletion" => db.borrow_mut().edit(
                ticket.clone(),
                &json!({"metadata":{"deletionTimestamp":"now"}}),
            ),
            "claim missing" => {
                db.borrow_mut().rows.remove(&claim);
            }
            "missing" => {
                db.borrow_mut()
                    .rows
                    .retain(|(_, r, _), _| !matches!(*r, CLAIM | ATTEMPT));
                // Even this pre-Ready worker must recheck the origin before Open.
                q.run(vec![stale]);
            }
            "replaced" => db
                .borrow_mut()
                .edit(claim.clone(), &json!({"metadata":{"uid":"replacement"}})),
            "invalid address" => db
                .borrow_mut()
                .edit(claim.clone(), &json!({"status":{"address":"192.0.2.1"}})),
            "releasing" => db
                .borrow_mut()
                .edit(claim.clone(), &json!({"status":{"phase":"Releasing"}})),
            _ => db.borrow_mut().edit(
                claim.clone(),
                &json!({"status":{"phase":"Failed", "message":"private-host: /dev/root"}}),
            ),
        }
        q.run(vec![c.job(A, 1)]);
        let status = db.borrow().rows[&box_key]["status"].clone();
        assert_eq!(status["phase"], "Failed", "{fault}");
        assert_eq!(status["reason"], "PlacementLost");
        let message = status["message"].as_str().unwrap();
        assert!(message.contains("not be recreated"));
        assert!(status["address"].is_null() && !status.to_string().contains("private-host"));
        assert_eq!(db.borrow().rows[&ticket]["spec"]["phase"], "Failed");
        if fault.starts_with("missing pin") {
            assert!(db.borrow().rows[&ticket]["spec"]["readyClaimUID"].is_null());
        }
        if matches!(fault, "missing" | "claim missing") {
            assert!(!db.borrow().rows.contains_key(&claim));
        } else {
            assert!(db.borrow().rows[&claim]["metadata"]["deletionTimestamp"].is_null());
            // Even restoring the original record and policy cannot resurrect it.
            db.borrow_mut().edit(claim.clone(), &original);
        }
        let restart = Client::new().unwrap();
        *restart.store.borrow_mut() = std::mem::take(&mut *db.borrow_mut());
        q.rounds(&restart, A, 1, 4);
        assert_eq!(restart.store.borrow().rows[&box_key]["status"], status);
        assert_eq!(restart.store.borrow().issued.len(), 1);
        q.drain(&restart, A);
        assert!(!restart.store.borrow().rows.contains_key(&claim));
    }
}

#[test]
fn lost_runner_still_interrupts_work_and_drains_without_replay() {
    let c = Client::new().unwrap();
    let mut q = Schedule(0);
    let db = &c.store;
    db.borrow_mut().sandbox(A);
    q.rounds(&c, A, 0, 2);
    let transcript = (A.0.into(), TRANSCRIPT, format!("default/{}", A.1));
    let name = format!("log-{}", A.1);
    let stream = (A.0.into(), STREAM, format!("default/{name}"));
    db.borrow_mut().edit(
        stream.clone(),
        &json!({"metadata":{
        "uid":"log-uid", "labels":{"compute.tenon.io/transcript":"true"}}, "spec":{"managed":true,"sealed":false}}),
    );
    db.borrow_mut().edit(
        transcript.clone(),
        &json!({"metadata":{"name":A.1},
        "status":{"phase":"Open", "streamRef":{"name":name,"uid":"log-uid"}}}),
    );
    db.borrow_mut().edit(
        (A.0.into(), BOX, NAME.into()),
        &json!({"status":{"control":{
            "runner":"runner-id", "transcript":true, "ready":true, "active":{"turn":1}
        }}}),
    );
    db.borrow_mut().pool(A, true);
    q.rounds(&c, A, 1, 7);
    let store = db.borrow();
    let status = &store.get(A.0, BOX, NAME)["status"];
    assert_eq!(status["reason"], "RunnerLost");
    assert_eq!(status["control"]["ready"], false);
    assert!(status["control"]["active"].is_null());
    assert_eq!(store.rows[&transcript]["status"]["phase"], "Interrupted");
    assert_eq!(store.rows[&stream]["spec"]["sealed"], true);
    assert_eq!(store.issued.len(), 1);
    assert_eq!(store.counts["VM released"], 1);
}

#[test]
fn recovery_must_not_revoke_a_concurrent_open() {
    let cases = [
        (3, false, false),
        (4, true, false),
        (2, false, true),
        (4, true, true),
    ];
    let c = Client::new().unwrap();
    for (reads, remove_pool, stale_claim) in cases {
        *c.store.borrow_mut() = Store::default();
        let mut q = Schedule(0);
        c.store.borrow_mut().sandbox(A);
        // Pause the winner after it records the offer and reads the pool.
        let open = pause_after(c.job(A, 0), 4);
        c.store.borrow_mut().reverse_reads = true;
        // Open wins between the destination reads, after both reads just
        // before pool removal, or before both reads with a lagging claim group.
        let recover = pause_after(c.job(A, 1), reads);
        q.run(vec![open]);
        c.store.borrow_mut().pool(A, false);
        if remove_pool {
            c.store.borrow_mut().rows.retain(|(_, r, _), _| *r != POOL);
        }
        // The claim group can still report absence on every reread even
        // after the attempt is visible. Destination CAS sees the live claim.
        c.store.borrow_mut().stale_claim_reads = stale_claim;
        q.run(vec![recover]);
        c.store.borrow_mut().stale_claim_reads = false;
        assert_eq!(
            c.store.borrow().get(A.0, TICKET, NAME)["spec"]["phase"],
            "Offered",
            "remove_pool={remove_pool}, stale_claim={stale_claim}"
        );
        if stale_claim && !remove_pool {
            assert_eq!(c.store.borrow().counts["CAS conflict"], 1);
        }
        q.run(vec![c.job(A, 1)]);
        let db = c.store.borrow();
        assert_eq!(db.get(A.0, BOX, NAME)["status"]["phase"], "Ready");
        assert_eq!(db.issued.len(), 1);
    }
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Stage {
    Pending,
    Offered,
    InvalidPool,
    Claimed,
    MissingClaim,
    Bound,
    Ready,
    Lost,
    Closing,
    Released,
    Deleting,
    Retired,
    Closed,
    Retry,
}

fn scenario(c: &Client, seed: u64, totals: &mut BTreeMap<&'static str, usize>) {
    use Stage::*;
    let stages = [
        Pending,
        Offered,
        InvalidPool,
        Claimed,
        MissingClaim,
        Bound,
        Ready,
        Lost,
        Closing,
        Released,
        Deleting,
        Retired,
        Closed,
        Retry,
    ];
    let stage = stages[seed as usize % stages.len()];
    let db = &c.store;
    *db.borrow_mut() = Store::default();
    let mut q = Schedule(seed);
    let phase = |id: Id| db.borrow().get(id.0, BOX, NAME)["status"]["phase"].clone();
    let ticket = || db.borrow().get(A.0, TICKET, NAME)["spec"].clone();
    db.borrow_mut().sandbox(A);

    // Race a cold worker with an informed worker. Both are about to submit
    // the offer; only the cold worker read the origin before preparing it.
    let mut workers = vec![
        pause_after(c.job(A, 0), 3),
        pause_after(c.informed(A, 1), 1),
    ];
    let mut late = vec![];
    if stage == Pending {
        late = workers;
    } else {
        // Pause the winner at the pool read or, for a watched pool, just
        // before sending Open. A cold worker can recover.
        let first = q.pick(2);
        let winner = pause_after(workers.swap_remove(first), 1);
        q.run(workers);
        assert_eq!(db.borrow().counts["CAS conflict"], 1);
        assert_eq!(phase(A), "Offered");
        late.push(pause_after(c.job(A, 1), 2)); // old origin, no destination read yet
        db.borrow_mut().fault = Fault::Delay;
        if q.pick(2) == 0 {
            q.run(vec![winner]);
        } else {
            late.push(winner);
            q.run(vec![c.job(A, 1)]);
        }
    }
    let delayed = db.borrow_mut().delayed.pop();
    let pool = || {
        let offer = &ticket()["offer"];
        let (r, k) = pool_key(offer);
        (offer["destination"].as_str().unwrap().to_owned(), r, k)
    };
    if stage >= Claimed {
        db.borrow_mut().fault = Fault::Lose;
        q.run(vec![c.job(A, 0)]);
    }
    if matches!(stage, InvalidPool | MissingClaim) {
        // No retirement fence until the origin revokes the offer. For a
        // missing claim we must first validate absence at the destination.
        let pool = pool();
        let spec = db.borrow().rows[&pool]["spec"].clone();
        if stage == InvalidPool {
            let mut store = db.borrow_mut();
            store.rows.remove(&pool);
            if q.pick(2) == 0 {
                store.edit(pool.clone(), &json!({"spec":{"sandboxImage":"wrong"}}));
            }
        } else {
            db.borrow_mut().rows.retain(|(_, r, _), _| *r != CLAIM);
        }
        db.borrow_mut().fault = Fault::Delay;
        q.run(vec![c.job(A, 1)]);
        let (tenant, closing) = db.borrow_mut().delayed.pop().unwrap();
        if stage == InvalidPool {
            assert_eq!(tenant, A.0);
            // Recreate a valid same-name pool while the origin is still Offered.
            // Only the pool RV can reject the first worker's delayed Open.
            let mut store = db.borrow_mut();
            store.rows.remove(&pool);
            store.edit(pool, &json!({"spec":spec}));
            let (t, tx) = delayed.as_ref().unwrap();
            assert_eq!(store.apply(t, tx).unwrap_err().code, 409);
            store.count("pool replaced");
        } else {
            assert_eq!(tenant, pool.0);
            assert!(closing.writes.keys().all(|(r, _)| *r == ATTEMPT));
            assert!(
                closing
                    .seen
                    .iter()
                    .any(|((r, _), v)| *r == CLAIM && v.is_none())
            );
        }
        db.borrow_mut().apply(&tenant, &closing).unwrap();
        if stage == MissingClaim {
            assert_eq!(ticket()["phase"], "Offered");
            q.run(vec![c.job(A, 1)]);
        }
        assert_eq!(ticket()["phase"], "Closing");
    }
    if stage >= Bound {
        db.borrow_mut().pool(A, false);
        assert_eq!(db.borrow().bindings.len(), 1);
    }
    if stage == Retry {
        // Lose the reply pinning the bound claim, then delay the retry's
        // Ready projection until a different claim is serving this Sandbox.
        db.borrow_mut().fault = Fault::Lose;
        q.run(vec![c.job(A, 0)]);
        db.borrow_mut().fault = Fault::Delay;
        q.run(vec![c.job(A, 1)]);
        assert_eq!(phase(A), "Offered");
    }
    if matches!(stage, Ready | Lost) {
        // Another worker read the offer before publication. Let it see the
        // failed claim *after* Ready: it must not send a speculative delete.
        let stale = pause_after(c.job(A, 0), 2);
        q.run(vec![c.job(A, 1)]);
        assert_eq!(phase(A), "Ready");
        if stage == Lost {
            let before = ticket();
            db.borrow_mut().pool(A, true);
            q.run(vec![stale]);
            assert_eq!(phase(A), "Ready");
            db.borrow_mut().fault = Fault::Lose;
            q.run(vec![c.job(A, 0)]);
            q.rounds(c, A, 1, 3);
            assert_eq!(phase(A), "Failed");
            assert_eq!(ticket()["phase"], "Failed");
            assert_eq!(ticket()["offer"], before["offer"]);
            assert_eq!(db.borrow().issued.len(), 1);
            db.borrow_mut().count("ready claim retained");
        }
    }
    if stage >= Closing {
        // The pool can bind before the origin has ever published Ready.
        // Only these unserved offers may be closed for automatic retry.
        db.borrow_mut().pool(A, true);
        q.run(vec![c.job(A, 0)]);
        assert_eq!(ticket()["phase"], "Closing");
        assert_eq!(
            db.borrow().get(A.0, BOX, NAME)["status"]["reason"],
            "RetryingPlacement"
        );
    }
    if stage >= Released {
        q.run(vec![c.job(A, 1)]);
        db.borrow_mut().pool(A, false);
    }
    if stage >= Deleting {
        q.run(vec![c.job(A, 0)]);
        assert_eq!(ticket()["phase"], "Closing");
        assert!(
            db.borrow().rows.iter().any(
                |((_, r, _), o)| *r == ATTEMPT && !o["metadata"]["deletionTimestamp"].is_null()
            )
        );
    }
    if stage >= Retired {
        // Lose the successful last delete + bump. A cold worker now sees
        // neither row and has to fence again before publishing Closed.
        db.borrow_mut().fault = Fault::Lose;
        q.run(vec![c.job(A, 1)]);
        assert_eq!(ticket()["phase"], "Closing");
        assert_eq!(db.borrow().retired.len(), 1);
    }
    if stage >= Closed {
        let pool = pool();
        let rv = || db.borrow().rows[&pool]["metadata"]["resourceVersion"].clone();
        let before = rv();
        q.run(vec![c.job(A, 0)]);
        assert_eq!(ticket()["phase"], "Closed");
        assert_ne!(rv(), before, "no-op retirement on restart");
    }
    if stage == Retry {
        let other = usize::from(ticket()["offer"]["destination"] == HOSTS[0]);
        q.rounds(c, A, other, 3);
        assert_eq!(ticket()["offer"]["attempt"], 2);
        assert_eq!(phase(A), "Ready");
        let (t, tx) = db.borrow_mut().delayed.pop().unwrap();
        assert_eq!(t, A.0);
        assert_eq!(db.borrow_mut().apply(&t, &tx).unwrap_err().code, 409);
        db.borrow_mut().count("stale result fenced");
    }
    assert_eq!(
        db.borrow().rows.keys().any(|k| k.1 == CLAIM),
        matches!(stage, Claimed | Bound | Ready | Lost | Closing | Retry)
    );
    let down = usize::from(ticket()["offer"]["destination"] == HOSTS[1]);
    let healthy = 1 - down;
    db.borrow_mut().blocked = Some(HOSTS[down].into());
    db.borrow_mut().cancel(A);
    db.borrow_mut().sandbox(B);
    for _ in 0..4 {
        q.run(vec![c.job(A, healthy), c.job(A, down), c.job(B, healthy)]);
        db.borrow_mut().pool(B, false);
    }
    assert_eq!(phase(B), "Ready", "healthy destination stalled");
    if !matches!(stage, Pending | Closed) {
        assert_eq!(ticket()["phase"], "Closing");
        assert_eq!(phase(A), "Closing");
        assert!(db.borrow().counts["unreachable"] > 0);
    }

    // A different worker takes over after heal. In some schedules a caller
    // removes the finalizer and reuses the name before the old ticket drains.
    db.borrow_mut().blocked = None;
    let early = q.pick(2) == 0;
    if early {
        if !db.borrow().get(A.0, BOX, NAME).is_null() {
            db.borrow_mut().edit(
                (A.0.into(), BOX, NAME.into()),
                &json!({"metadata":{"finalizers":null}}),
            );
        }
        db.borrow_mut().sandbox(REPLACEMENT);
    }
    if stage == Offered && q.pick(3) != 0 {
        // Stop after the Closing pool read or after both absence reads.
        // In either case Open can still win, even just before pool removal.
        let close = c.job(A, healthy);
        let remove = q.pick(2) == 0;
        let close = pause_after(close, if remove { 3 } else { 5 });
        let (t, tx) = delayed.as_ref().unwrap();
        db.borrow_mut().apply(t, tx).unwrap();
        db.borrow_mut().pool(A, false);
        if remove {
            let pool = pool();
            let mut store = db.borrow_mut();
            store.rows.remove(&pool).unwrap();
            store.count("pool removed during close");
        }
        q.run(vec![close]);
        db.borrow_mut().count("open before retirement");
    } else if stage == Offered {
        db.borrow_mut().count("retirement before open");
    }
    for i in 0..7 {
        let mut jobs = vec![c.job(A, 0), c.job(A, 1)];
        if early {
            jobs.push(c.job(REPLACEMENT, healthy));
        }
        if i < 2 && q.pick(3) == 0 {
            db.borrow_mut().fault = Fault::Lose;
        }
        q.run(jobs);
        db.borrow_mut().fault = Fault::None;
        db.borrow_mut().pool(A, false);
    }
    if stage != Pending {
        let mut store = db.borrow_mut();
        let (t, tx) = delayed.unwrap();
        assert!(store.retired.iter().any(|a| a["sandbox"] == A.1));
        // The original timed-out packet and an identical retransmission.
        for _ in 0..2 {
            assert_eq!(store.apply(&t, &tx).unwrap_err().code, 409);
            store.count("duplicate fenced");
        }
    }
    if !early {
        db.borrow_mut().sandbox(REPLACEMENT);
    }
    late.push(c.job(REPLACEMENT, healthy));
    q.run(late);
    q.rounds(c, REPLACEMENT, down, 3);
    assert_eq!(phase(REPLACEMENT), "Ready");

    // Drain before reusing the tenant name. Old jobs still address the dead UID.
    let old = pause_after(c.job(REPLACEMENT, down), 2);
    q.drain(c, REPLACEMENT);
    q.drain(c, B);
    db.borrow_mut().blocked = Some(A.0.into());
    db.borrow_mut().sandbox(RECREATED);
    q.run(vec![
        old,
        c.job(REPLACEMENT, down),
        c.job(RECREATED, healthy),
    ]);
    q.rounds(c, RECREATED, down, 2);
    assert_eq!(phase(RECREATED), "Ready");
    q.drain(c, RECREATED);
    let store = db.borrow();
    assert!(store.rows.keys().all(|(_, r, _)| *r == POOL));
    assert_eq!(store.counts["VM bound"], store.counts["VM released"]);
    assert_eq!(store.issued.len(), store.retired.len());
    for (&event, n) in &store.counts {
        *totals.entry(event).or_default() += n;
    }
}

#[test]
fn faults() {
    let env = |name| std::env::var(name).ok().map(|s| s.parse::<u64>().unwrap());
    let seed = env("PLACEMENT_SEED");
    let count = env("PLACEMENT_COUNT").unwrap_or(if seed.is_some() { 1 } else { 195 });
    assert!(count > 0, "PLACEMENT_COUNT must be positive");
    let first = seed.unwrap_or(0);
    let last = first.checked_add(count - 1).expect("seed range overflow");
    let mut totals = BTreeMap::new();
    let c = Client::new().unwrap();
    for s in first..=last {
        if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            scenario(&c, s, &mut totals)
        })) {
            eprintln!(
                "replay with PLACEMENT_SEED={s} PLACEMENT_COUNT=1 cargo test --test placement faults"
            );
            std::panic::resume_unwind(e);
        }
    }
    if first == 0 && count >= 195 {
        assert!(totals["retirement before open"] > 0 && totals["open before retirement"] > 0);
        assert!(totals["pool removed during close"] > 0 && totals["pool replaced"] > 0);
    }
    eprintln!("schedules: {count} (seeds {first}..={last}), handoff coverage: {totals:?}");
}
