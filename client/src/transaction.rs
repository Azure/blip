//! Conditional transactions. The indexed form is also used by interpreters with a
//! fixed table of named resources, such as Mortise.
use crate::controller::Batch;
use crate::{Api, Client, Error, Key, Resource, Result, SHARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, hash_map::Entry};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

/// How long a read may take, or a commit hold its permit. One slower waits for a part of Tenon
/// that is unavailable, overloaded or locked: a read is given up so that it holds up nothing
/// else; a commit lets other commits have its permit.
pub(crate) const SLOW: Duration = Duration::from_secs(5);
/// Items per transaction.
pub(crate) const MAX_TXN: usize = 1000;
/// Objects per page of a list.
const PAGE: usize = 500;

/// A named resource and its watch filters. Transaction reads ignore these filters.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchSpec {
    pub name: String,
    pub api_version: String,
    pub resource: String,
    /// Empty watches all namespaces or a cluster-scoped resource.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(default)]
    pub selector: String,
    #[serde(default)]
    pub scope: String,
    /// Read-only shared platform inventory on a secondary watch.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub platform: bool,
    /// Transaction-only secondary: reads are conditional as usual, without
    /// opening a metadata stream or accepting writes in this runtime.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
    /// Only tenant instances need the platform flag on transaction reads.
    #[serde(skip)]
    pub(crate) delegated: bool,
    /// Followed per shard on its label, rather than whole.
    #[serde(skip)]
    pub(crate) scoped: bool,
    /// The shards it is followed in: all, or if `scoped`, those its selector admits.
    #[serde(skip)]
    pub(crate) shards: u64,
}

impl WatchSpec {
    pub(crate) fn new(version: &str, resource: &str) -> Self {
        Self {
            name: resource.into(),
            api_version: version.into(),
            resource: resource.into(),
            ..Self::default()
        }
    }
}

/// One item in a heterogeneous [`Transaction::reads`] request.
pub struct Read<'a> {
    client: &'a Client,
    version: &'a str,
    resource: &'a str,
    query: Result<Query>,
    cond: bool,
}

enum Query {
    Get(String),
    List(Value),
}

impl<'a> Read<'a> {
    pub fn get<T>(api: &'a Api<T>, key: &Key) -> Self {
        Self {
            client: &api.client,
            version: &api.api_version,
            resource: &api.plural,
            query: Ok(Query::Get(key_of(&key.0, &key.1))),
            cond: true,
        }
    }

    pub fn list<T>(api: &'a Api<T>, index: &str, values: impl Serialize) -> Self {
        let query = serde_json::to_value(values)
            .map_err(invalid)
            .map(|values| Query::List(json!({"index":index, "values":values})));
        Self {
            client: &api.client,
            version: &api.api_version,
            resource: &api.plural,
            query,
            cond: true,
        }
    }

    /// Omit the read condition. An object returned and then written still conditions the commit.
    pub fn peek(mut self) -> Self {
        self.cond = false;
        self
    }
}

fn invalid(e: impl std::fmt::Display) -> Error {
    Error::new("Transaction", e)
}

/// Reads go to Tenon (never to the write buffer). A successful commit applies all
/// writes together if the objects and index memberships read still match.
pub struct Transaction {
    client: Client,
    pub(crate) batch: Option<Batch>,
    watches: Arc<Vec<WatchSpec>>,
    pub(crate) shard: Option<u32>,
    tx: Tx,
    conds: Vec<Value>,
    /// Index in `conds` of each named object's condition.
    named: HashMap<(usize, String), usize>,
}

impl Client {
    /// Start a transaction. Use APIs from this client and scope (or a clone).
    /// Dropping the transaction discards its writes.
    pub fn begin(&self) -> Transaction {
        Transaction::new(self, Arc::default(), None)
    }
}

impl Transaction {
    pub(crate) fn new(client: &Client, watches: Arc<Vec<WatchSpec>>, shard: Option<u32>) -> Self {
        Self {
            client: client.clone(),
            batch: None,
            watches,
            shard,
            tx: Tx::default(),
            conds: Vec::new(),
            named: HashMap::new(),
        }
    }

    fn index(&mut self, client: &Client, version: &str, resource: &str) -> Result<usize> {
        // Only the transaction client sends requests. Never silently retarget an
        // API handle, even if both tenants have the same resource definition.
        if !self.client.same_space(client) {
            return Err(invalid(
                "API and transaction must use the same client and scope",
            ));
        }
        if let Some(w) = self
            .watches
            .iter()
            .position(|w| w.api_version == version && w.resource == resource)
        {
            return Ok(w);
        }
        let w = self.watches.len();
        Arc::make_mut(&mut self.watches).push(WatchSpec::new(version, resource));
        Ok(w)
    }

    pub async fn get<T: Resource>(&mut self, api: &Api<T>, key: &Key) -> Result<Option<T>> {
        let mut v = self.reads([Read::get(api, key)]).await?;
        v.pop()
            .flatten()
            .map(serde_json::from_value)
            .transpose()
            .map_err(invalid)
    }

    /// All objects under `values` in a declared index, across namespaces and pages.
    pub async fn list<T: Resource>(
        &mut self,
        api: &Api<T>,
        index: &str,
        values: impl Serialize,
    ) -> Result<Vec<T>> {
        let mut v = self.reads([Read::list(api, index, values)]).await?;
        serde_json::from_value(v.pop().flatten().unwrap_or_default()).map_err(invalid)
    }

    /// Read together, returning one value per request, in order: a get's object
    /// (None if absent), or a list's array. This is not an atomic snapshot.
    pub async fn reads<'a>(
        &mut self,
        reads: impl IntoIterator<Item = Read<'a>>,
    ) -> Result<Vec<Option<Value>>> {
        let mut parts = Vec::new();
        for r in reads {
            let w = self.index(r.client, r.version, r.resource)?;
            let req = match r.query? {
                Query::Get(k) => Req::Get(vec![(w, k)]),
                Query::List(q) => Req::List(w, q, vec![]),
            };
            parts.push(Part {
                at: parts.len(),
                req,
                cond: r.cond,
            });
        }
        if parts.len() > MAX_TXN {
            return Err(invalid(format!("at most {MAX_TXN} reads")));
        }
        let mut vals = vec![None; parts.len()];
        while !parts.is_empty() {
            let items: Vec<_> = parts
                .iter()
                .flat_map(|r| read_items(&self.watches, &r.req))
                .collect();
            let mut rows = match &self.batch {
                Some(batch) => batch.read(items).await?,
                None => {
                    let txn = Value::Object(Map::from_iter([("reads".into(), items.into())]));
                    let mut reply = transaction(&self.client, &txn).await?;
                    let Value::Array(rows) = reply["reads"].take() else {
                        return Err(invalid("missing reads"));
                    };
                    rows
                }
            };
            parts = gather_reads(
                &self.watches,
                &mut self.conds,
                &mut self.named,
                &mut self.tx.seen,
                parts,
                &mut rows,
                &mut vals,
            )
            .map_err(invalid)?;
        }
        Ok(vals)
    }

    pub fn create<T: Resource>(&mut self, api: &Api<T>, obj: &T) -> Result<()> {
        let w = self.index(&api.client, &api.api_version, &api.plural)?;
        self.tx
            .create(
                w,
                serde_json::to_value(obj).map_err(invalid)?,
                self.shard,
                self.watches[w].scoped,
            )
            .map_err(invalid)
    }

    /// Buffer a JSON merge patch; null removes a field.
    pub fn patch<T>(&mut self, api: &Api<T>, key: &Key, patch: Value) -> Result<()> {
        let w = self.index(&api.client, &api.api_version, &api.plural)?;
        self.tx
            .patch(w, &api.plural, key_of(&key.0, &key.1), patch)
            .map_err(invalid)
    }

    pub fn delete<T>(&mut self, api: &Api<T>, key: &Key) -> Result<()> {
        let w = self.index(&api.client, &api.api_version, &api.plural)?;
        self.tx.delete(w, key_of(&key.0, &key.1));
        Ok(())
    }

    /// Condition a write transaction on a version obtained outside this transaction.
    pub fn expect<T>(&mut self, api: &Api<T>, key: &Key, rv: &str) -> Result<()> {
        let w = self.index(&api.client, &api.api_version, &api.plural)?;
        self.tx
            .expect(w, key_of(&key.0, &key.1), rv.into())
            .map_err(invalid)
    }

    /// Send the buffered writes once. A read-only transaction sends nothing.
    pub async fn commit(self) -> Result<()> {
        let client = self.client.clone();
        let Some((txn, _)) = self.prepare("").map_err(invalid)? else {
            return Ok(());
        };
        client.transaction(&txn).await.map(drop)
    }

    pub(crate) fn prepare(mut self, key: &str) -> Result<Option<(Value, Option<usize>)>, String> {
        if self.tx.writes.is_empty() {
            return Ok(None);
        }
        let mut reads = self.conds;
        let (writes, own) = commit_items(
            &self.watches,
            &mut reads,
            &mut self.named,
            &self.tx.seen,
            self.tx.expected,
            self.tx.writes,
            key,
        )?;
        let txn = Value::Object(Map::from_iter([
            ("reads".into(), reads.into()),
            ("writes".into(), writes.into()),
        ]));
        Ok(Some((txn, own)))
    }

    #[doc(hidden)]
    pub fn buffer(&mut self) -> &mut Tx {
        &mut self.tx
    }

    #[doc(hidden)]
    pub fn items(&self, req: &Req) -> Vec<Value> {
        read_items(&self.watches, req)
    }

    #[doc(hidden)]
    pub fn gather(&mut self, req: Req, reads: &mut [Value]) -> Result<Reply, String> {
        // What it read is a condition of its commit. A list may have more pages. A get or a list
        // is one batch of reads, like a `reads` call, but a list resumes with one table.
        let (subs, mut vals, list) = match req {
            Req::Get(ks) if ks.len() == reads.len() => {
                let subs = ks
                    .into_iter()
                    .enumerate()
                    .map(|(at, (w, k))| Part {
                        at,
                        req: Req::Get(vec![(w, k)]),
                        cond: true,
                    })
                    .collect::<Vec<_>>();
                let vals = vec![None; subs.len()];
                (subs, vals, false)
            }
            Req::List(w, q, items) if reads.len() == 1 => {
                let read = Part {
                    at: 0,
                    req: Req::List(w, q, items),
                    cond: true,
                };
                (vec![read], Vec::new(), true)
            }
            Req::Reads(subs, vals) => {
                // A list call's pages carry no values until it completes.
                let list = vals.is_empty();
                if list && reads.len() != 1 {
                    return Err("read: a short reply".into());
                }
                (subs, vals, list)
            }
            _ => {
                return Err("read: a short reply".into());
            }
        };
        let g = gather_reads(
            &self.watches,
            &mut self.conds,
            &mut self.named,
            &mut self.tx.seen,
            subs,
            reads,
            &mut vals,
        );
        match g {
            Err(m) => Err(m),
            Ok(next) if next.is_empty() => Ok(Reply::Values(vals, list)),
            Ok(next) => Ok(Reply::More(Req::Reads(next, vals))),
        }
    }
}

#[doc(hidden)]
pub enum Reply {
    More(Req),
    Values(Vec<Option<Value>>, bool),
}

pub enum Op {
    Create(Value),
    /// A merge patch.
    Patch(Value),
    Delete,
}

/// The read a reconcile waits for.
pub enum Req {
    /// Objects by watch and key.
    Get(Vec<(usize, String)>),
    /// The objects of watch `w` in the value set of an index, a page at a time: the query
    /// (`index` and `values`, then the set's `resourceVersion` and the next page's `continue`)
    /// and the objects read so far.
    List(usize, Value, Vec<Value>),
    /// Several reads as one transaction: each fills its place in the values the reconcile
    /// resumes with, and a list with more pages is read again before that.
    Reads(Vec<Part>, Vec<Option<Value>>),
}

/// One read of a `reads` call: where its value goes, and what to read.
pub struct Part {
    pub at: usize,
    pub req: Req,
    /// Whether what it reads is a condition of the reconcile's commit. A `peek` is not: it is
    /// how a reconcile finds a candidate, and only what it then writes is conditioned on.
    pub cond: bool,
}

/// What a reconcile read, and the writes it buffered.
#[derive(Default)]
pub struct Tx {
    /// By watch and key: the object read, none if absent.
    pub seen: HashMap<(usize, String), Option<Value>>,
    pub writes: BTreeMap<(usize, String), Op>,
    /// By watch and key: a version to expect, from a read an earlier reconcile made.
    pub expected: Vec<((usize, String), String)>,
}

impl Tx {
    pub fn create(
        &mut self,
        w: usize,
        mut obj: Value,
        shard: Option<u32>,
        scoped: bool,
    ) -> Result<(), String> {
        let m = &obj["metadata"];
        let name = m["name"].as_str().unwrap_or_default();
        if name.is_empty() {
            return Err("create: metadata.name is required".into());
        }
        let k = (w, key_of(m["namespace"].as_str().unwrap_or_default(), name));
        if self.writes.contains_key(&k) || matches!(self.seen.get(&k), Some(Some(_))) {
            return Ok(());
        }
        if let Some(shard) = shard {
            let s = shard.to_string();
            let labels = &mut obj["metadata"]["labels"];
            if labels.is_null() {
                *labels = json!({});
            }
            let labels = labels.as_object_mut().ok_or("create: invalid labels")?;
            let at = labels.entry(SHARD).or_insert_with(|| s.clone().into());
            if scoped && *at != s {
                return Err(format!(
                    "create {}: a shard watch only creates objects in the shard of the key being reconciled ({SHARD}={s})",
                    k.1
                ));
            }
        }
        self.writes.insert(k, Op::Create(obj));
        Ok(())
    }

    pub fn patch(
        &mut self,
        w: usize,
        watch: &str,
        key: String,
        patch: Value,
    ) -> Result<(), String> {
        if !patch.is_object() {
            return Err("patch: the patch must be a table".into());
        }
        let k = (w, key);
        let gone = |why| Err(format!("patch {watch} {}: {why}", k.1));
        // Whether it changes the object as written so far, if known.
        let changes = match (self.writes.get(&k), self.seen.get(&k)) {
            (Some(Op::Delete), _) => return gone("deleted"),
            (Some(Op::Create(o)), _) => alters(o, &patch),
            (_, Some(None)) => return gone("not found"),
            (Some(Op::Patch(p)), Some(Some(o))) => {
                let mut o = o.clone();
                merge(&mut o, p);
                alters(&o, &patch)
            }
            (_, Some(Some(o))) => alters(o, &patch),
            _ => true,
        };
        if !changes {
            return Ok(());
        }
        let op = match self.writes.remove(&k) {
            Some(Op::Create(mut o)) => {
                merge(&mut o, &patch);
                Op::Create(o)
            }
            Some(Op::Patch(mut p)) => {
                fold(&mut p, &patch);
                Op::Patch(p)
            }
            _ => Op::Patch(patch),
        };
        self.writes.insert(k, op);
        Ok(())
    }

    pub fn delete(&mut self, w: usize, key: String) {
        let k = (w, key);
        let gone = match self.seen.get(&k) {
            Some(Some(o)) => !o["metadata"]["deletionTimestamp"].is_null(),
            Some(None) => true,
            None => false,
        };
        match self.writes.get(&k) {
            Some(Op::Create(_)) => drop(self.writes.remove(&k)),
            Some(Op::Delete) => {}
            _ if gone => {}
            _ => drop(self.writes.insert(k, Op::Delete)),
        }
    }

    pub fn expect(&mut self, w: usize, key: String, rv: String) -> Result<(), String> {
        if rv.is_empty() || !rv.bytes().all(|b| b.is_ascii_digit()) {
            return Err("expect: a resourceVersion is a decimal number".into());
        }
        if let Some((_, old)) = self
            .expected
            .iter()
            .find(|((w2, k2), _)| *w2 == w && *k2 == key)
        {
            if *old != rv {
                return Err(format!(
                    "expect {key}: already expects version {old}, not {rv}"
                ));
            }
            return Ok(());
        }
        self.expected.push(((w, key), rv));
        Ok(())
    }
}

/// "namespace/name", or "name" for cluster-scoped objects.
pub(crate) fn key_of(ns: &str, name: &str) -> String {
    match ns {
        "" => name.to_string(),
        ns => format!("{ns}/{name}"),
    }
}

/// The `(namespace, name)` of a key.
pub(crate) fn split(key: &str) -> (String, String) {
    match key.split_once('/') {
        Some((ns, name)) => (ns.to_string(), name.to_string()),
        None => (String::new(), key.to_string()),
    }
}

/// Applies a JSON merge patch (RFC 7386).
pub(crate) fn merge(doc: &mut Value, patch: &Value) {
    let Value::Object(p) = patch else {
        *doc = patch.clone();
        return;
    };
    if !doc.is_object() {
        *doc = Value::Object(Map::new());
    }
    let Value::Object(d) = doc else {
        return;
    };
    for (k, v) in p {
        match v {
            Value::Null => drop(d.remove(k)),
            v => merge(d.entry(k).or_insert(Value::Null), v),
        }
    }
}

/// Whether merge patch `patch` changes `doc`.
fn alters(doc: &Value, patch: &Value) -> bool {
    let (Value::Object(d), Value::Object(p)) = (doc, patch) else {
        return patch.is_object() || doc != patch;
    };
    p.iter().any(|(k, v)| match (d.get(k), v) {
        (None, Value::Null) => false,
        (None, _) | (Some(_), Value::Null) => true,
        (Some(x), v) => alters(x, v),
    })
}

/// Folds merge patch `b` into merge patch `a`, which then applies both.
fn fold(a: &mut Value, b: &Value) {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(k) {
                    Some(x) if x.is_object() && v.is_object() => fold(x, v),
                    _ => drop(a.insert(k.clone(), v.clone())),
                }
            }
        }
        (a, b) => *a = b.clone(),
    }
}

/// A read transaction, given up after `SLOW`.
pub(crate) async fn transaction(client: &Client, txn: &Value) -> Result<Value, Error> {
    match timeout(SLOW, client.transaction(txn)).await {
        Ok(r) => r,
        Err(_) => Err(Error {
            code: 504,
            reason: "Timeout".into(),
            message: format!("no reply in {}s", SLOW.as_secs()),
            ..Default::default()
        }),
    }
}

/// The resource version a read reply carries, as a condition's version.
fn read_rv(r: &Value) -> String {
    r["resourceVersion"].as_str().unwrap_or("0").to_string()
}

/// Fills the values of a `reads` reply: each item's value, its condition and the objects it saw,
/// and the items with a page left to read. A short reply is an error. Parts are gets or lists,
/// not nested batches.
fn gather_reads(
    watches: &[WatchSpec],
    conds: &mut Vec<Value>,
    named: &mut HashMap<(usize, String), usize>,
    seen: &mut HashMap<(usize, String), Option<Value>>,
    subs: Vec<Part>,
    reads: &mut [Value],
    vals: &mut Vec<Option<Value>>,
) -> Result<Vec<Part>, String> {
    // A list call has no value slots until it completes; a get or reads has one per item.
    let list = vals.is_empty();
    // A batch reads one item per entry: a `get` has one key.
    if reads.len() != subs.len() {
        return Err(format!(
            "read: a short reply: {} for {} items",
            reads.len(),
            subs.len()
        ));
    }
    let (mut next, mut off) = (Vec::new(), 0);
    for r in subs {
        let Part { at, req, cond } = r;
        match req {
            Req::Get(ks) => {
                let (w, k) = ks.into_iter().next().expect("one key a read");
                let reply = &mut reads[off];
                off += 1;
                if cond && let Entry::Vacant(entry) = named.entry((w, k.clone())) {
                    entry.insert(conds.len());
                    let mut c = item(&watches[w], &k);
                    c["resourceVersion"] = read_rv(reply).into();
                    conds.push(c);
                }
                let o = reply.get_mut("object").map(Value::take);
                seen.insert((w, k), o.clone());
                vals[at] = o;
            }
            Req::List(w, mut q, mut items) => {
                let reply = &mut reads[off];
                off += 1;
                if let Some(a) = reply.get_mut("items").and_then(Value::as_array_mut) {
                    items.append(a);
                }
                if q.get("resourceVersion").is_none() {
                    q["resourceVersion"] = read_rv(reply).into();
                }
                if let Some(c) = reply["continue"].as_str().filter(|c| !c.is_empty()) {
                    q["continue"] = c.into();
                    let req = Req::List(w, q, items);
                    next.push(Part { at, req, cond });
                    continue;
                }
                if cond {
                    let mut c = item(&watches[w], "");
                    q["continue"] = Value::Null;
                    merge(&mut c, &q);
                    if !conds.contains(&c) {
                        conds.push(c);
                    }
                }
                for o in &items {
                    let md = |f: &str| o["metadata"][f].as_str().unwrap_or_default();
                    let k = key_of(md("namespace"), md("name"));
                    seen.insert((w, k), Some(o.clone()));
                }
                match list {
                    true => *vals = items.into_iter().map(Some).collect(),
                    false => vals[at] = Some(Value::Array(items)),
                }
            }
            Req::Reads(..) => unreachable!("a batch of gets and lists"),
        }
    }
    Ok(next)
}

/// A transaction item naming watch `w`'s resource, and object `key` of it unless empty.
fn item(w: &WatchSpec, key: &str) -> Value {
    let mut it = json!({"apiVersion": w.api_version, "resource": w.resource});
    if w.delegated {
        it["platform"] = true.into();
    }
    if !key.is_empty() {
        let (ns, name) = split(key);
        it["name"] = name.into();
        if !ns.is_empty() {
            it["namespace"] = ns.into();
        }
    }
    it
}

/// The conditions a commit's writes and expectations add to what it read, and its writes.
/// `reads` holds the conditions the reads made, `named` the keys they cover. `expected` are
/// versions from an earlier reconcile (a cache): one for a key already conditioned differently
/// cannot be satisfied, so it is an error. `seen` holds what reads saw, to condition an object
/// written only as a list member. Returns the writes, and the index of `key`'s own write.
fn commit_items(
    watches: &[WatchSpec],
    reads: &mut Vec<Value>,
    named: &mut HashMap<(usize, String), usize>,
    seen: &HashMap<(usize, String), Option<Value>>,
    expected: Vec<((usize, String), String)>,
    ops: BTreeMap<(usize, String), Op>,
    key: &str,
) -> Result<(Vec<Value>, Option<usize>), String> {
    for (key, rv) in expected {
        // An explicit expectation must not override the version of a listed or
        // peeked object the caller is writing, even without a conditioned get.
        if let Some(Some(o)) = seen.get(&key)
            && ops.contains_key(&key)
            && o["metadata"]["resourceVersion"] != rv
        {
            return Err(format!(
                "expect {}: read a different version than {rv}",
                key.1
            ));
        }
        match named.entry(key) {
            Entry::Vacant(entry) => {
                let (w, k) = entry.key();
                let mut c = item(&watches[*w], k);
                c["resourceVersion"] = rv.into();
                entry.insert(reads.len());
                reads.push(c);
            }
            Entry::Occupied(entry) => {
                let old = &reads[*entry.get()]["resourceVersion"];
                if *old != rv {
                    return Err(format!("expect {}: versions {old} and {rv}", entry.key().1));
                }
            }
        }
    }
    let (mut writes, mut own) = (Vec::new(), None);
    for ((w, k), op) in ops {
        if watches[w].platform {
            return Err(format!(
                "{}: platform inventory is read-only",
                watches[w].name
            ));
        }
        if watches[w].passive {
            return Err(format!(
                "{}: passive resource is read-only",
                watches[w].name
            ));
        }
        // The reply has the key's object as written.
        if w == 0 && k == key && !matches!(op, Op::Delete) {
            own = Some(writes.len());
        }
        let mut it = item(&watches[w], &k);
        // An object seen only in a list is written on condition of its version too.
        if let Some(Some(o)) = seen.get(&(w, k.clone()))
            && !named.contains_key(&(w, k))
        {
            let mut c = it.clone();
            c["resourceVersion"] = o["metadata"]["resourceVersion"].clone();
            reads.push(c);
        }
        match op {
            Op::Create(o) => (it["verb"], it["object"]) = ("create".into(), o),
            Op::Patch(p) => (it["verb"], it["patch"]) = ("patch".into(), p),
            Op::Delete => it["verb"] = "delete".into(),
        }
        writes.push(it);
    }
    Ok((writes, own))
}

/// The transaction items of a read: a get's objects, or a list's query.
fn read_items(watches: &[WatchSpec], req: &Req) -> Vec<Value> {
    match req {
        Req::Get(ks) => ks.iter().map(|(w, k)| item(&watches[*w], k)).collect(),
        Req::List(w, q, _) => {
            let mut it = item(&watches[*w], "");
            merge(&mut it, q);
            it["limit"] = PAGE.into();
            vec![it]
        }
        Req::Reads(rs, _) => rs
            .iter()
            .flat_map(|r| read_items(watches, &r.req))
            .collect(),
    }
}

#[cfg(test)]
#[path = "../tests/unit/transaction.rs"]
mod tests;
