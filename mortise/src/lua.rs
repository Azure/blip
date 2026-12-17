//! The script sandbox: one Lua 5.4 state per Controller, and the functions scripts call.
//! `reconcile` runs as a coroutine: `get` and `list` yield until the runtime has read for it,
//! and its writes are buffered in a [`Tx`] the runtime commits once it returns. The [`Host`], the
//! state's app data, holds what the call running works with.

use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{Obj, steer, stream};
use mlua::serde::SerializeOptions;
use mlua::state::{GcGenParams, GcMode};
use mlua::{
    AppDataRefMut, Function, HookTriggers, IntoLuaMulti, Lua, LuaOptions, LuaSerdeExt, MultiValue,
    StdLib, Thread, Value as Lv, Variadic, VmState,
};
use serde_json::Value;
use tenon_client::rfc3339;
use tenon_client::{
    Api, Client, Key, Meta,
    runtime::{Part as Read, Req, Tx, WatchSpec},
    stream::Read as RecordRead,
};

/// JSON nulls become nil, so absent and null fields read the same.
pub(crate) const OPTS: SerializeOptions = SerializeOptions::new()
    .serialize_none_to_null(false)
    .serialize_unit_to_null(false);

const PRELUDE: &str = r#"
local array, expired = ...
local yield, ask = coroutine.yield, read
local pcall_, xpcall_, error_ = pcall, xpcall, error
local setmetatable_, rawget_, type_ = setmetatable, rawget, type
coroutine, read = nil, nil
-- Lua runs __gc metamethods with hooks disabled, so one could loop past the deadline.
_G.setmetatable = function(t, mt)
  if type_(mt) == "table" and rawget_(mt, "__gc") ~= nil then
    error_("setmetatable: __gc metamethods are not allowed", 2)
  end
  return setmetatable_(t, mt)
end
-- A timeout is an error like any other to pcall, so a script could catch it and keep running.
-- Rethrow it (and anything caught once the deadline has passed) from the wrappers instead.
local function rethrow(ok, ...)
  if ok then return true, ... end
  if expired() then
    local e = ...
    error_(e, 0)
  end
  return false, ...
end
_G.pcall = function(...) return rethrow(pcall_(...)) end
_G.xpcall = function(f, h, ...)
  if type(h) ~= "function" then return xpcall_(f, h, ...) end
  return rethrow(xpcall_(f, function(e)
    -- Rethrowing from the handler would be an "error in error handling"; hand the error back
    -- to rethrow instead.
    if expired() then return e end
    return h(e)
  end, ...))
end
function get(...)
  ask("get", ...)
  return yield()
end
function list(...)
  ask("list", ...)
  return yield()
end
function reads(...)
  if select('#', ...) == 0 then return end
  ask("reads", ...)
  return yield()
end
function steer(...)
  ask("steer", ...)
  return yield()
end
function key(o)
  local m = o.metadata or o
  if m.namespace ~= nil and m.namespace ~= "" then return m.namespace .. "/" .. m.name end
  return m.name
end
function copy(t)
  if type(t) ~= "table" then return t end
  local c = {}
  for k, v in pairs(t) do c[k] = copy(v) end
  -- JSON arrays have a metatable that hides itself, so they stay arrays when empty.
  local m = getmetatable(t)
  return setmetatable(c, m == false and array or m)
end
"#;

/// The conditioned get occupies `at` in the batch until we replace it with its page.
pub struct StreamRead {
    pub at: usize,
    pub api: Api<Obj>,
    pub key: Key,
    pub options: RecordRead,
}

pub struct Host {
    pub watches: Vec<String>,
    /// Whether each watch covers one shard rather than all.
    pub scoped: Vec<bool>,
    pub sharded: bool,
    /// The shard of the key being reconciled, or of the watch whose event `changed` sees.
    pub shard: u32,
    pub reconciling: bool,
    pub tx: Tx,
    /// Guest transaction buffers live outside Lua's own memory limit.
    pub budget: Option<usize>,
    pub req: Option<Req>,
    pub streams: Vec<(usize, WatchSpec, Api<Obj>)>,
    pub stream: Option<StreamRead>,
    pub sandboxes: Vec<(WatchSpec, Client)>,
    pub steer: Option<steer::Request>,
    /// `(key, seconds)`
    pub queued: Vec<(String, f64)>,
    pub resync: bool,
}

impl Host {
    pub fn new(watches: Vec<String>, scoped: Vec<bool>, sharded: bool) -> Host {
        Host {
            watches,
            scoped,
            sharded,
            shard: 0,
            reconciling: false,
            tx: Tx::default(),
            budget: None,
            req: None,
            streams: Vec::new(),
            stream: None,
            sandboxes: Vec::new(),
            steer: None,
            queued: Vec::new(),
            resync: false,
        }
    }

    pub fn bind_subresources(&mut self, watches: &[WatchSpec], client: &Client) {
        for (i, w) in watches.iter().enumerate() {
            if !w.platform
                && w.api_version == "compute.tenon.io/v1alpha1"
                && w.resource == "sandboxes"
            {
                self.sandboxes.push((w.clone(), client.clone()));
            }
            if w.passive && w.api_version == "tenon.io/v1" && w.resource == "tenonstreams" {
                let client = if w.platform {
                    client.platform()
                } else {
                    client.clone()
                };
                self.streams
                    .push((i, w.clone(), Api::new(&client, &w.api_version, &w.resource)));
            }
        }
    }

    fn watch(&self, name: &str) -> mlua::Result<usize> {
        let w = self.watches.iter().position(|w| w == name);
        w.ok_or_else(|| mlua::Error::runtime(format!("no watch named {name:?}")))
    }

    pub(crate) fn charge(bytes: &mut usize, n: usize) -> Result<(), String> {
        *bytes = bytes.saturating_add(n);
        if *bytes > 2 << 20 {
            return Err("guest transaction exceeds 2 MiB".into());
        }
        Ok(())
    }

    fn writable(&mut self, key: &str, value: Option<&Value>) -> mlua::Result<()> {
        if let Some(bytes) = &mut self.budget {
            if self.tx.writes.len() + self.tx.expected.len() >= 128 {
                return Err(mlua::Error::runtime("too many writes or expectations"));
            }
            let size = value.map_or(0, |v| v.to_string().len());
            Self::charge(bytes, key.len() + size).map_err(mlua::Error::runtime)?;
        }
        match self.reconciling {
            true => Ok(()),
            false => Err(mlua::Error::runtime(
                "create, patch, delete and expect only work in reconcile",
            )),
        }
    }
}

// The hook, protected calls and both schedulers share one monotonic deadline.
pub(crate) struct Budget {
    deadline: Mutex<Instant>,
    timeout: Duration,
}

impl Budget {
    pub fn reset(&self) {
        *self.deadline.lock().unwrap() = Instant::now() + self.timeout;
    }

    fn expired(&self) -> bool {
        Instant::now() > *self.deadline.lock().unwrap()
    }

    // Each poll runs on the same single-threaded worker. Don't charge a
    // coroutine for time waiting on Tenon, a streaming client or another job.
    pub async fn drive<F: Future>(&self, f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        poll_fn(|cx| {
            self.reset();
            f.as_mut().poll(cx)
        })
        .await
    }
}

pub struct Script {
    lua: Lua,
    name: String,
    reconcile: Function,
    changed: Option<Function>,
    reset: Option<Function>,
    budget: Arc<Budget>,
}

impl Script {
    /// Shared sandbox, instruction budget and JSON helpers for both scheduling modes.
    pub(crate) fn sandbox(
        name: &str,
        memory: usize,
        timeout: Duration,
    ) -> Result<(Lua, Arc<Budget>), String> {
        let libs = StdLib::STRING | StdLib::TABLE | StdLib::MATH | StdLib::UTF8 | StdLib::COROUTINE;
        let lua = Lua::new_with(libs, LuaOptions::default()).map_err(|e| e.to_string())?;
        // Most read results die with a reconcile. Collect them without repeatedly
        // tracing the controller's long-lived inventory on every collection.
        // A minor collection stops every reconcile in this state. At 100k VMs
        // the default 20% lets tens of MB of temporary objects pile up per pause.
        lua.gc_set_mode(GcMode::Generational(
            GcGenParams::default().minor_multiplier(5),
        ));
        let budget = Arc::new(Budget {
            deadline: Mutex::new(Instant::now() + timeout),
            timeout,
        });
        let late = budget.clone();
        let hook = HookTriggers::new().every_nth_instruction(10_000);
        let limit = format!("the script ran longer than {timeout:?}");
        // Global: coroutines inherit it.
        let r = lua.set_global_hook(hook, move |_, _| match late.expired() {
            true => Err(mlua::Error::runtime(&limit)),
            false => Ok(VmState::Continue),
        });
        r.map_err(|e| e.to_string())?;
        install(&lua, name, budget.clone()).map_err(|e| e.to_string())?;
        lua.set_memory_limit(memory).map_err(|e| e.to_string())?;
        budget.reset();
        Ok((lua, budget))
    }

    pub fn new(
        name: &str,
        source: &str,
        host: Host,
        memory: usize,
        timeout: Duration,
    ) -> Result<Script, String> {
        let (lua, budget) = Self::sandbox(name, memory, timeout)?;
        lua.set_app_data(host);
        let chunk = lua.load(source).set_name(format!("={name}"));
        chunk.exec().map_err(|e| message(name, &e))?;
        let g = lua.globals();
        let reconcile = match g.get::<Option<Function>>("reconcile") {
            Ok(Some(f)) => f,
            _ => return Err("the script defines no reconcile function".into()),
        };
        let changed = g
            .get::<Option<Function>>("changed")
            .map_err(|e| e.to_string())?;
        let reset = g
            .get::<Option<Function>>("reset")
            .map_err(|e| e.to_string())?;
        Ok(Script {
            lua,
            name: name.to_string(),
            reconcile,
            changed,
            reset,
            budget,
        })
    }

    pub fn host(&self) -> AppDataRefMut<'_, Host> {
        self.lua.app_data_mut().expect("the host")
    }

    /// A coroutine of `reconcile`, to [`Script::resume_read`] with the key.
    pub fn start(&self) -> Result<Thread, String> {
        let t = self.lua.create_thread(self.reconcile.clone());
        t.map_err(|e| message(&self.name, &e))
    }

    /// Resumes a reconcile with `vals` (nil for none), or with them as one list. Returns whether
    /// it returned; if not, it waits for the read in `host().req`.
    pub fn resume_read(
        &self,
        t: &Thread,
        vals: Vec<Option<Value>>,
        list: bool,
        inventory: Option<(usize, usize, Vec<Value>)>,
        page: Option<(usize, stream::ReadPage)>,
    ) -> Result<bool, String> {
        let e = |e: mlua::Error| message(&self.name, &e);
        let lv = |v: &Option<Value>| match v {
            Some(v) => self.lua.to_value_with(v, OPTS),
            None => Ok(Lv::Nil),
        };
        let mut vals: Vec<Lv> = vals
            .iter()
            .map(lv)
            .collect::<mlua::Result<_>>()
            .map_err(e)?;
        if let Some((at, page)) = page {
            vals[at] = stream::value(&self.lua, page).map_err(e)?;
        }
        if let Some((at, w, items)) = inventory {
            vals[at] = self.lua.to_value_with(&items, OPTS).map_err(e)?;
            // Preserve the original objects for patch comparison and version checks,
            // independent of any changes the script makes to its tables.
            let mut h = self.host();
            h.tx.seen.reserve(items.len());
            for o in items {
                let md = |f: &str| o["metadata"][f].as_str().unwrap_or_default();
                let key = match (md("namespace"), md("name")) {
                    ("", name) => name.to_string(),
                    (ns, name) => format!("{ns}/{name}"),
                };
                h.tx.seen.insert((w, key), Some(o));
            }
        }
        let args = match list {
            true => MultiValue::from_vec(vec![Lv::Table(
                self.lua.create_sequence_from(vals).map_err(e)?,
            )]),
            false => MultiValue::from_vec(vals),
        };
        self.budget.reset();
        t.resume::<()>(args).map_err(e)?;
        Ok(!t.is_resumable())
    }

    /// Tells the script an object of `watch` changed; `meta` is its metadata.
    pub fn changed(&self, watch: &str, meta: &Meta) -> Result<(), String> {
        let Some(f) = &self.changed else {
            return Ok(());
        };
        let meta = self.lua.to_value_with(meta, OPTS);
        self.call(f, (watch, meta.map_err(|e| e.to_string())?))
    }

    /// Tells the script the shard set changed, so it may forget caches a hand-off left behind.
    pub fn reset(&self) -> Result<(), String> {
        let Some(f) = &self.reset else {
            return Ok(());
        };
        self.call(f, ())
    }

    fn call(&self, f: &Function, args: impl IntoLuaMulti) -> Result<(), String> {
        self.budget.reset();
        f.call::<()>(args).map_err(|e| message(&self.name, &e))
    }
}

/// The first line of an error, with the script line a Rust function was called from.
pub(crate) fn message(name: &str, e: &mlua::Error) -> String {
    match e {
        mlua::Error::CallbackError { traceback, cause } => {
            let at = traceback.lines().map(str::trim).find(|l| {
                l.strip_prefix(name)
                    .and_then(|l| l.strip_prefix(':'))
                    .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_digit()))
            });
            let cause = message(name, cause);
            match at.and_then(|l| l.split(": in ").next()) {
                Some(at) if !cause.starts_with(name) => format!("{at}: {cause}"),
                _ => cause,
            }
        }
        mlua::Error::RuntimeError(m) | mlua::Error::SyntaxError { message: m, .. } => {
            m.lines().next().unwrap_or_default().to_string()
        }
        e => e.to_string().lines().next().unwrap_or_default().to_string(),
    }
}

fn host(lua: &Lua) -> mlua::Result<AppDataRefMut<'_, Host>> {
    lua.app_data_mut()
        .ok_or_else(|| mlua::Error::runtime("no host"))
}

/// A Lua value as JSON, with integral numbers as integers.
pub(crate) fn json(lua: &Lua, v: Lv) -> mlua::Result<Value> {
    fn ints(v: &mut Value) {
        match v {
            Value::Number(n) if n.is_f64() => {
                let f = n.as_f64().unwrap_or_default();
                if f.fract() == 0.0 && f.abs() < 9.0e15 {
                    *v = (f as i64).into();
                }
            }
            Value::Array(a) => a.iter_mut().for_each(ints),
            Value::Object(o) => o.values_mut().for_each(ints),
            _ => {}
        }
    }
    let mut v: Value = lua.from_value(v)?;
    ints(&mut v);
    Ok(v)
}

/// The read a `get` or `list` asks for: `args` are the watch and key pairs, or the watch, index
/// and values.
fn read_req(lua: &Lua, host: &Host, kind: &str, args: &[Lv]) -> mlua::Result<Req> {
    let s = |v: &Lv| lua.unpack::<String>(v.clone());
    match kind {
        "get" if !args.is_empty() && args.len().is_multiple_of(2) => {
            let ks = args
                .chunks(2)
                .map(|p| Ok((host.watch(&s(&p[0])?)?, s(&p[1])?)));
            Ok(Req::Get(ks.collect::<mlua::Result<_>>()?))
        }
        "get" => Err(mlua::Error::runtime("get: expected watch, key, ...")),
        _ if args.len() < 2 => Err(mlua::Error::runtime(
            "list: expected watch, index, values...",
        )),
        _ => {
            let values = args[2..].iter().map(|v| json(lua, v.clone()));
            let values = values.collect::<mlua::Result<Vec<_>>>()?;
            let q = serde_json::json!({"index": s(&args[1])?, "values": values});
            Ok(Req::List(host.watch(&s(&args[0])?)?, q, Vec::new()))
        }
    }
}

fn stream_req(lua: &Lua, host: &Host, at: usize, args: &[Lv]) -> mlua::Result<(Req, StreamRead)> {
    let [Lv::String(w), Lv::String(k), Lv::Table(opts)] = args else {
        return Err(mlua::Error::runtime(
            "stream takes a watch, key and options",
        ));
    };
    let w = w.to_str()?;
    let Some((index, watch, api)) = host.streams.iter().find(|(_, spec, _)| spec.name == *w) else {
        return Err(mlua::Error::runtime(
            "stream requires a passive tenon.io/v1 tenonstreams watch",
        ));
    };
    let k = k.to_str()?;
    let (ns, name) = url_key(&k)?;
    let stream = StreamRead {
        at,
        api: api.clone(),
        key: (ns.into(), name.into()),
        options: stream::options(lua, watch, opts.clone(), false)?,
    };
    Ok((Req::Get(vec![(*index, k.to_owned())]), stream))
}

// Unlike transaction keys, these components also appear in a URL path.
pub(crate) fn url_key(k: &str) -> mlua::Result<(&str, &str)> {
    let valid = |s: &str| {
        s.len() <= 253
            && s.split('.').all(|p| {
                !p.is_empty()
                    && !p.starts_with('-')
                    && !p.ends_with('-')
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
    };
    k.split_once('/')
        .filter(|(ns, name)| valid(ns) && valid(name))
        .ok_or_else(|| mlua::Error::runtime("expected namespace/name"))
}

/// Whether a `string.match` can be allowed to run: C pattern matching gets no instruction hooks,
/// so bound its work. Controllers match short keys and addresses; anything larger is a script bug
/// or an attempt to stall the Controller.
fn pattern_ok(s: &[u8], p: &[u8]) -> bool {
    const SUBJECT: usize = 4096;
    const PATTERN: usize = 1024;
    const QUANTIFIERS: usize = 4;
    const BUDGET: u64 = 150_000_000;
    if s.len() > SUBJECT || p.len() > PATTERN {
        return false;
    }
    let (q, class) = pattern_cost(p);
    if q > QUANTIFIERS {
        return false;
    }
    // A match tries the pattern at each subject position, each quantifier can multiply the work
    // by the subject length, and a bracket class is scanned for each character it matches.
    let n = s.len() as u64;
    let mut cost = class as u64;
    for _ in 0..=q {
        cost = match cost.checked_mul(n) {
            Some(cost) if cost <= BUDGET => cost,
            _ => return false,
        };
    }
    true
}

/// What makes a pattern expensive: its quantifiers, balanced matches and capture references, and
/// its longest bracket class. Overcounting is fine: it only rejects more patterns.
fn pattern_cost(p: &[u8]) -> (usize, usize) {
    let (mut q, mut class, mut i) = (0, 1, 0);
    while i < p.len() {
        match p[i] {
            b'%' => {
                i += 1;
                if i < p.len() {
                    match p[i] {
                        // Balanced matches and capture references scan a variable length.
                        b'b' => {
                            q += 1;
                            i += 3;
                        }
                        b'0'..=b'9' => {
                            q += 1;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'[' => {
                let start = i;
                i += 1;
                if i < p.len() && p[i] == b'^' {
                    i += 1;
                }
                if i < p.len() && p[i] == b']' {
                    i += 1;
                }
                while i < p.len() && p[i] != b']' {
                    i += (p[i] == b'%') as usize + 1;
                }
                i += 1;
                class = class.max(i - start);
            }
            b'*' | b'+' | b'-' | b'?' => {
                q += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (q, class)
}

fn install(lua: &Lua, name: &str, budget: Arc<Budget>) -> mlua::Result<()> {
    let g = lua.globals();
    for f in ["load", "loadfile", "dofile", "require", "collectgarbage"] {
        g.set(f, Lv::Nil)?;
    }
    // These run in C without instruction hooks, so a pathological pattern or repetition would
    // outrun the deadline. Controllers use only string.match of the pattern functions.
    let string = g.get::<mlua::Table>("string")?;
    for f in ["find", "gmatch", "gsub", "rep"] {
        string.set(f, Lv::Nil)?;
    }
    let m = string.get::<Function>("match")?;
    string.set(
        "match",
        lua.create_function(move |lua, args: Variadic<Lv>| {
            if let (Some(s), Some(p)) = (args.first(), args.get(1)) {
                let s = lua.unpack::<mlua::LuaString>(s.clone());
                let p = lua.unpack::<mlua::LuaString>(p.clone());
                if let (Ok(s), Ok(p)) = (s, p)
                    && !pattern_ok(&s.as_bytes(), &p.as_bytes())
                {
                    return Err(mlua::Error::runtime("pattern too complex"));
                }
            }
            m.call::<MultiValue>(args)
        })?,
    )?;
    g.set("controller", name)?;
    g.set("null", Lv::NULL)?;
    g.set(
        "read",
        lua.create_function(|lua, (kind, args): (String, Variadic<Lv>)| {
            let mut host = host(lua)?;
            if !host.reconciling {
                return Err(mlua::Error::runtime(
                    "get, list, reads and steer only work in reconcile",
                ));
            }
            if host.budget.is_some() && args.len() > 128 {
                return Err(mlua::Error::runtime("too many read arguments"));
            }
            // A previous yield may have failed inside a protected Lua call.
            host.stream = None;
            host.steer = None;
            match kind.as_str() {
                "steer" => {
                    if !host.tx.writes.is_empty() || !host.tx.expected.is_empty() {
                        return Err(mlua::Error::runtime(
                            "steer: commit intent in a previous reconcile before steering",
                        ));
                    }
                    let request = steer::Request::new(lua, &host.sandboxes, &args)?;
                    if let Some(bytes) = &mut host.budget {
                        Host::charge(bytes, request.bytes()).map_err(mlua::Error::runtime)?;
                    }
                    host.req = None;
                    host.steer = Some(request);
                }
                "reads" => {
                    // No items: no request, and the script goes on with the call's nil values.
                    if args.is_empty() {
                        return Ok(());
                    }
                    let mut rs = Vec::with_capacity(args.len());
                    let mut stream = None;
                    for (at, a) in args.iter().enumerate() {
                        let bad = |m: String| {
                            mlua::Error::runtime(format!("reads: item {}: {m}", at + 1))
                        };
                        let Lv::Table(t) = a else {
                            return Err(bad("expected a table of kind, watch, ...".into()));
                        };
                        let len = t.raw_len();
                        let mut kind = lua
                            .unpack::<String>(t.raw_get(1)?)
                            .map_err(|e| bad(e.to_string()))?;
                        // A peek is read for its value, but what it lists is not a condition.
                        let cond = kind != "peek";
                        let first = if cond {
                            2
                        } else {
                            kind = lua
                                .unpack::<String>(t.raw_get(2)?)
                                .map_err(|e| bad(e.to_string()))?;
                            3
                        };
                        let n = len.saturating_sub(first - 1);
                        let mut a = Vec::with_capacity(n);
                        // Raw: an __index metamethod here would call back into the host while it
                        // is borrowed.
                        for i in first..=len {
                            a.push(t.raw_get(i)?);
                        }
                        let a = a.as_slice();
                        let req = match kind.as_str() {
                            "get" if n == 2 => read_req(lua, &host, "get", a),
                            "get" => return Err(bad("get takes a watch and a key".into())),
                            "list" if n >= 2 => read_req(lua, &host, "list", a),
                            "list" => return Err(bad("list takes a watch and an index".into())),
                            "stream" if !cond => return Err(bad("cannot peek a stream".into())),
                            "stream" if stream.is_some() => {
                                return Err(bad("at most one stream per call".into()));
                            }
                            "stream" => stream_req(lua, &host, at, a).map(|(req, read)| {
                                stream = Some(read);
                                req
                            }),
                            _ => return Err(bad("kind must be get, list, stream or peek".into())),
                        }
                        .map_err(|e| match e {
                            mlua::Error::RuntimeError(m) => bad(m),
                            e => e,
                        })?;
                        rs.push(Read { at, req, cond });
                    }
                    host.stream = stream;
                    host.req = Some(Req::Reads(rs, vec![None; args.len()]));
                }
                _ => host.req = Some(read_req(lua, &host, &kind, &args)?),
            }
            Ok(())
        })?,
    )?;
    g.set(
        "create",
        lua.create_function(|lua, (w, obj): (String, Lv)| {
            let obj = json(lua, obj)?;
            let obj: Obj = serde_json::from_value(obj)
                .map_err(|e| mlua::Error::runtime(format!("create: {e}")))?;
            let mut host = host(lua)?;
            let obj = serde_json::to_value(&obj).map_err(mlua::Error::runtime)?;
            host.writable("", Some(&obj))?;
            let w = host.watch(&w)?;

            let shard = host.sharded.then_some(host.shard);
            let scoped = host.scoped[w];
            host.tx
                .create(w, obj, shard, scoped)
                .map_err(mlua::Error::runtime)
        })?,
    )?;
    g.set(
        "patch",
        lua.create_function(|lua, (w, key, patch): (String, String, Lv)| {
            let patch = json(lua, patch)?;
            let mut host = host(lua)?;
            host.writable(&key, Some(&patch))?;

            let i = host.watch(&w)?;
            host.tx
                .patch(i, &w, key, patch)
                .map_err(mlua::Error::runtime)
        })?,
    )?;
    g.set(
        "delete",
        lua.create_function(|lua, (w, key): (String, String)| {
            let mut host = host(lua)?;
            host.writable(&key, None)?;

            let i = host.watch(&w)?;
            host.tx.delete(i, key);
            Ok(())
        })?,
    )?;
    g.set(
        "expect",
        lua.create_function(|lua, (w, key, rv): (String, String, Lv)| {
            let rv = match rv {
                Lv::String(s) => s.to_str()?.to_owned(),
                Lv::Integer(i) if i >= 0 => i.to_string(),
                _ => {
                    return Err(mlua::Error::runtime(
                        "expect: a resourceVersion is a decimal number",
                    ));
                }
            };
            let mut host = host(lua)?;
            host.writable(&key, None)?;
            let w = host.watch(&w)?;

            host.tx.expect(w, key, rv).map_err(mlua::Error::runtime)
        })?,
    )?;
    g.set(
        "queue",
        lua.create_function(|lua, (key, secs): (String, Option<f64>)| {
            let secs = secs.filter(|s| *s > 0.0).unwrap_or(0.0).min(1e8);
            let mut h = host(lua)?;
            if h.budget.is_some() && (key.len() > 512 || h.queued.len() >= 256) {
                return Err(mlua::Error::runtime(
                    "queue: at most 256 keys per call, 512 bytes each",
                ));
            }
            h.queued.push((key, secs));
            Ok(())
        })?,
    )?;
    g.set(
        "resync",
        lua.create_function(|lua, ()| {
            host(lua)?.resync = true;
            Ok(())
        })?,
    )?;
    g.set("now", lua.create_function(|_, ()| Ok(unix()))?)?;
    g.set(
        "time",
        lua.create_function(|_, s: Option<String>| Ok(s.as_deref().and_then(time)))?,
    )?;
    g.set(
        "rfc3339",
        lua.create_function(|_, t: f64| Ok(rfc3339(t.floor() as i64)))?,
    )?;
    let prefix = format!("mortise: {name}:");
    let log = lua.create_function(move |_, args: Variadic<Lv>| {
        let mut line = prefix.clone();
        for a in args.iter() {
            line.push(' ');
            line += &a.to_string()?;
        }
        eprintln!("{line}");
        Ok(())
    })?;
    g.set("log", log.clone())?;
    g.set("print", log)?;
    let expired = lua.create_function(move |_, ()| Ok(budget.expired()))?;
    lua.load(PRELUDE)
        .set_name("=prelude")
        .call((lua.array_metatable(), expired))
}

pub fn unix() -> f64 {
    let t = SystemTime::now().duration_since(UNIX_EPOCH);
    t.unwrap_or_default().as_secs_f64()
}

/// RFC 3339 as Unix seconds, dropping fractions.
pub fn time(s: &str) -> Option<i64> {
    let n = |a: usize, b: usize| {
        let d = s.get(a..b)?;
        d.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| d.parse::<i64>().ok())?
    };
    let b = s.as_bytes();
    let seps = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if b.len() < 20 || seps.iter().any(|&(i, c)| b[i] != c) || !b"Tt ".contains(&b[10]) {
        return None;
    }
    let (y, mo, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (h, mi, se) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &r[digits..];
    }
    let off = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && rest.as_bytes()[3] == b':' => {
            let o = n(s.len() - 5, s.len() - 3)? * 3600 + n(s.len() - 2, s.len())? * 60;
            match rest.as_bytes()[0] {
                b'+' => o,
                b'-' => -o,
                _ => return None,
            }
        }
        _ => return None,
    };
    // Howard Hinnant's days_from_civil.
    let y = if mo <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se - off)
}

#[cfg(test)]
#[path = "../tests/unit/lua.rs"]
mod tests;
