//! Conditional transactions. The indexed form is also used by interpreters with a
//! fixed table of named resources, such as Mortise.
use crate::controller::Batch;
use crate::{Api, Client, Error, Key, Resource, Result, SHARD};
use indexmap::{IndexMap, map::Entry as IndexEntry};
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

#[derive(Debug, PartialEq)]
enum Query {
    Get(String),
    // Keep the common get small. Only an index read carries a page accumulator.
    List(Box<IndexRead>),
}

#[derive(Debug, Default, PartialEq)]
struct IndexRead {
    index: String,
    values: Value,
    version: Option<String>,
    cursor: Option<String>,
    items: Vec<Value>,
}

impl IndexRead {
    // Both a read and a commit name the same set. Only a read has a limit and cursor.
    fn item(&self, watch: &WatchSpec) -> Value {
        let mut it = item(watch, "");
        it["index"] = self.index.as_str().into();
        if !self.values.is_null() {
            it["values"] = self.values.clone();
        }
        if let Some(rv) = &self.version {
            it["resourceVersion"] = rv.as_str().into();
        }
        it
    }

    /// Move a page, retaining the first membership version for all remaining requests.
    fn page(&mut self, row: &mut Value) -> bool {
        if let Some(page) = row.get_mut("items").and_then(Value::as_array_mut) {
            if self.items.is_empty() {
                std::mem::swap(&mut self.items, page);
            } else {
                self.items.append(page);
            }
        }
        self.version.get_or_insert_with(|| read_rv(row));
        self.cursor = row["continue"]
            .as_str()
            .filter(|c| !c.is_empty())
            .map(str::to_owned);
        self.cursor.is_some()
    }
}

impl Query {
    fn list(index: String, values: Value) -> Self {
        Self::List(Box::new(IndexRead {
            index,
            values,
            ..Default::default()
        }))
    }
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
            .map(|values| Query::list(index.into(), values));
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
        self.reads_with([Read::get(api, key)], |slots| {
            slots[0]
                .as_ref()
                .map(T::deserialize)
                .transpose()
                .map_err(invalid)
        })
        .await?
    }

    /// All objects under `values` in a declared index, across namespaces and pages.
    pub async fn list<T: Resource>(
        &mut self,
        api: &Api<T>,
        index: &str,
        values: impl Serialize,
    ) -> Result<Vec<T>> {
        self.reads_with([Read::list(api, index, values)], |slots| {
            Vec::deserialize(slots[0].as_ref().expect("a list")).map_err(invalid)
        })
        .await?
    }

    /// Read together, returning one value per request, in order: a get's object
    /// (None if absent), or a list's array. This is not an atomic snapshot.
    pub async fn reads<'a>(
        &mut self,
        reads: impl IntoIterator<Item = Read<'a>>,
    ) -> Result<Vec<Option<Value>>> {
        let mut results = self.read_batch(reads).await?;
        // The caller owns mutable JSON, independent of the originals retained for writes.
        self.remember(&mut results, |slot| slot.clone());
        Ok(results.slots)
    }

    /// Convert borrowed results and register the originals before returning, even
    /// when conversion fails or the caller cancels subsequent work.
    #[doc(hidden)]
    pub async fn reads_with<'a, T>(
        &mut self,
        reads: impl IntoIterator<Item = Read<'a>>,
        convert: impl FnOnce(&[Option<Value>]) -> T,
    ) -> Result<T> {
        let results = self.read_batch(reads).await?;
        Ok(self.finish(results, convert))
    }

    async fn read_batch<'a>(
        &mut self,
        reads: impl IntoIterator<Item = Read<'a>>,
    ) -> Result<ReadResults> {
        let reads = reads.into_iter();
        let mut batch = ReadBatch::with_capacity(reads.size_hint().0.min(MAX_TXN));
        for r in reads {
            if batch.pending.len() == MAX_TXN {
                return Err(invalid(format!("at most {MAX_TXN} reads")));
            }
            let w = self.index(r.client, r.version, r.resource)?;
            batch.push(w, r.query?, r.cond);
        }
        if batch.pending.is_empty() {
            return Ok(batch.results);
        }
        loop {
            let items = self.items(&batch);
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
            match self.gather(batch, &mut rows).map_err(invalid)? {
                ReadReply::More(mut next) => {
                    // A native caller can cancel the continuation or handle its error
                    // and still write. Protect completed reads before yielding again.
                    self.remember(&mut next.results, |slot| slot.clone());
                    batch = next;
                }
                ReadReply::Done(results) => return Ok(results),
            }
        }
    }

    pub fn create<T: Resource>(&mut self, api: &Api<T>, obj: &T) -> Result<()> {
        let w = self.index(&api.client, &api.api_version, &api.plural)?;
        self.create_at(w, serde_json::to_value(obj).map_err(invalid)?)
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
        self.delete_at(w, key_of(&key.0, &key.1));
        Ok(())
    }

    /// Condition a write transaction on a version obtained outside this transaction.
    pub fn expect<T>(&mut self, api: &Api<T>, key: &Key, rv: &str) -> Result<()> {
        let w = self.index(&api.client, &api.api_version, &api.plural)?;
        self.expect_at(w, key_of(&key.0, &key.1), rv.into())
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

    // Interpreter writes use the same watch indices and shard as transaction reads.
    #[doc(hidden)]
    pub fn create_at(&mut self, w: usize, obj: Value) -> Result<(), String> {
        self.tx.create(w, obj, self.shard, self.watches[w].scoped)
    }

    #[doc(hidden)]
    pub fn patch_at(&mut self, w: usize, key: String, patch: Value) -> Result<(), String> {
        self.tx.patch(w, &self.watches[w].name, key, patch)
    }

    #[doc(hidden)]
    pub fn delete_at(&mut self, w: usize, key: String) {
        self.tx.delete(w, key);
    }

    #[doc(hidden)]
    pub fn expect_at(&mut self, w: usize, key: String, rv: String) -> Result<(), String> {
        self.tx.expect(w, key, rv)
    }

    #[doc(hidden)]
    pub fn intent_count(&self) -> usize {
        self.tx.writes.len() + self.tx.expected.len()
    }

    #[doc(hidden)]
    pub fn items(&self, batch: &ReadBatch) -> Vec<Value> {
        batch
            .pending
            .iter()
            .map(|op| {
                let watch = &self.watches[op.watch];
                match &op.query {
                    Query::Get(key) => item(watch, key),
                    Query::List(list) => {
                        let mut it = list.item(watch);
                        it["limit"] = PAGE.into();
                        if let Some(c) = &list.cursor {
                            it["continue"] = c.as_str().into();
                        }
                        it
                    }
                }
            })
            .collect()
    }

    /// One row per outstanding operation. Only unfinished lists survive to the next round.
    #[doc(hidden)]
    pub fn gather(
        &mut self,
        mut batch: ReadBatch,
        rows: &mut [Value],
    ) -> Result<ReadReply, String> {
        if rows.len() != batch.pending.len() {
            return Err(format!(
                "read: a short reply: {} for {} items",
                rows.len(),
                batch.pending.len()
            ));
        }
        let mut rows = rows.iter_mut();
        let results = &mut batch.results;
        batch.pending.retain_mut(|op| {
            let row = rows.next().unwrap();
            let (w, at) = (op.watch, op.at);
            let watch = &self.watches[w];
            let key = match &mut op.query {
                Query::Get(key) => {
                    if op.cond
                        && let Entry::Vacant(entry) = self.named.entry((w, key.clone()))
                    {
                        entry.insert(self.conds.len());
                        let mut c = item(watch, key);
                        c["resourceVersion"] = read_rv(row).into();
                        self.conds.push(c);
                    }
                    results.slots[at] = row.get_mut("object").map(Value::take);
                    Some(std::mem::take(key))
                }
                Query::List(list) => {
                    if list.page(row) {
                        return true;
                    }
                    if op.cond {
                        let c = list.item(watch);
                        if !self.conds.contains(&c) {
                            self.conds.push(c);
                        }
                    }
                    results.slots[at] = Some(Value::Array(std::mem::take(&mut list.items)));
                    None
                }
            };
            results.completed.push(Original { at, watch: w, key });
            false
        });
        if batch.pending.is_empty() {
            Ok(ReadReply::Done(batch.results))
        } else {
            Ok(ReadReply::More(batch))
        }
    }

    /// Convert in request order, then move the originals into the write buffer before
    /// the caller can edit the returned objects or issue another read.
    #[doc(hidden)]
    pub fn finish<T>(
        &mut self,
        mut results: ReadResults,
        convert: impl FnOnce(&[Option<Value>]) -> T,
    ) -> T {
        let output = convert(&results.slots);
        self.remember(&mut results, Option::take);
        output
    }

    fn remember(
        &mut self,
        results: &mut ReadResults,
        original: impl Fn(&mut Option<Value>) -> Option<Value>,
    ) {
        let seen = &mut self.tx.seen;
        for Original { at, watch, key } in results.completed.drain(..) {
            let value = original(&mut results.slots[at]);
            if let Some(key) = key {
                seen.insert((watch, key), value);
            } else if let Some(Value::Array(items)) = value {
                seen.reserve(items.len());
                for obj in items {
                    let md = |field: &str| obj["metadata"][field].as_str().unwrap_or_default();
                    let key = key_of(md("namespace"), md("name"));
                    seen.insert((watch, key), Some(obj));
                }
            }
        }
    }
}

pub enum Op {
    Create(Value),
    /// A merge patch.
    Patch(Value),
    Delete,
}

/// Each get or list occupies exactly one result slot, including absent gets and empty lists.
#[derive(Debug, PartialEq)]
pub struct ReadBatch {
    pending: Vec<ReadOp>,
    results: ReadResults,
}

#[derive(Debug, PartialEq)]
struct ReadOp {
    at: usize,
    watch: usize,
    query: Query,
    cond: bool,
}

impl ReadBatch {
    pub fn with_capacity(n: usize) -> Self {
        Self {
            pending: Vec::with_capacity(n),
            results: ReadResults {
                slots: Vec::with_capacity(n),
                completed: Vec::with_capacity(n),
            },
        }
    }

    fn push(&mut self, watch: usize, query: Query, cond: bool) {
        let at = self.results.slots.len();
        self.results.slots.push(None);
        self.pending.push(ReadOp {
            at,
            watch,
            query,
            cond,
        });
    }

    pub fn get(&mut self, watch: usize, key: String, cond: bool) {
        self.push(watch, Query::Get(key), cond);
    }

    pub fn list(&mut self, watch: usize, index: String, values: Vec<Value>, cond: bool) {
        self.push(watch, Query::list(index, values.into()), cond);
    }

    /// Diagnose a conflict if a single partially read list is outstanding.
    pub fn listing(&self) -> Option<(usize, &str, usize)> {
        let [op] = self.pending.as_slice() else {
            return None;
        };
        let Query::List(list) = &op.query else {
            return None;
        };
        (!list.items.is_empty()).then_some((op.watch, &list.index, list.items.len()))
    }
}

pub enum ReadReply {
    More(ReadBatch),
    Done(ReadResults),
}

#[derive(Debug, PartialEq)]
pub struct ReadResults {
    slots: Vec<Option<Value>>,
    // Overlapping reads update seen in completion order, even if an earlier
    // slot needed more pages and thus finished after a later one.
    completed: Vec<Original>,
}

#[derive(Debug, PartialEq)]
struct Original {
    at: usize,
    watch: usize,
    /// A get uses the requested key even if absent. Lists use each object's metadata.
    key: Option<String>,
}

impl ReadResults {
    /// Borrow a stream's parent while fetching its records before conversion.
    pub fn object(&self, at: usize) -> Option<&Value> {
        self.slots[at].as_ref()
    }
}

/// What a reconcile read, and the writes it buffered.
#[derive(Default)]
pub struct Tx {
    /// By watch and key: the object read, none if absent.
    pub seen: HashMap<(usize, String), Option<Value>>,
    pub writes: BTreeMap<(usize, String), Op>,
    /// Versions from earlier reconciles, in first expectation order.
    pub expected: IndexMap<(usize, String), String>,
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
        match self.expected.entry((w, key)) {
            IndexEntry::Vacant(entry) => {
                entry.insert(rv);
            }
            IndexEntry::Occupied(entry) if *entry.get() != rv => {
                return Err(format!(
                    "expect {}: already expects version {}, not {rv}",
                    entry.key().1,
                    entry.get()
                ));
            }
            IndexEntry::Occupied(_) => {}
        }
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
    expected: IndexMap<(usize, String), String>,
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

#[cfg(test)]
#[path = "../tests/unit/transaction.rs"]
mod tests;
