//! TenonStream storage. A descriptor keyed by the batch's last position makes
//! `after` a seek. Only the parent group allocates positions. Its raw rows have
//! no object effects, so appends never flow through LIST/WATCH or change the RV.
use super::{
    ApiError, CoreIn, Frame, Key, MOp, Store, WRITE_TIMEOUT, obj, outcomes, repl, rerouted,
};
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_json::{Value, json};
use std::sync::Arc;
use tenon_client::stream::{Append, Page, Read, Receipt, Record};

type Result<T> = std::result::Result<T, ApiError>;
type Rows = Vec<(u8, ByteBuf, ByteBuf)>;
type Hash = [u8; 32];
const INLINE: usize = 64 << 10;
const MAX_RECORD: usize = 31 << 20;
const MAX_BATCH: usize = 32 << 20;
const TRIM: usize = 512;
const STAGING_MS: u64 = 60_000;

#[derive(Default, Serialize, Deserialize)]
struct Head {
    // The retained interval is (base, tail]. Clock never goes backwards, even
    // on leader change. A collector can advance it to fence a stalled upload.
    base: u64,
    tail: u64,
    bytes: u64,
    clock: u64,
    oldest: u64,
    age: Option<u64>,
    // The same interval in batch ordinals. Physical cleanup may trail retention.
    retired: u64,
    batches: u64,
    cleaned: u64,
    written: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Block {
    until: u64,
    nonce: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct Span {
    first: u64,
    last: u64,
    timestamp: u64,
    size: u64,
    offset: u64,
    block: Option<Block>,
    token: Option<Hash>,
}

#[derive(Debug, Serialize, Deserialize)]
enum Action {
    Stage(Block, Bytes),
    Drop(Vec<Block>),
    Publish(Publish),
    Sweep { fence: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
struct Publish {
    rv: u64,
    delegated: bool,
    expected: Option<u64>,
    count: u64,
    size: u64,
    token: Option<(Hash, Hash)>,
    block: Option<Block>,
    inline: Bytes,
}

impl Publish {
    // Both preflight and publication check the same snapshot. An exact retry
    // is a read of the original receipt, even after a seal or a later append.
    fn check(
        &self,
        h: &Head,
        spec: &Value,
        receipt: Option<Vec<u8>>,
        now: u64,
    ) -> Result<Option<Receipt>> {
        if !self.delegated && spec["managed"] == true {
            return Err(ApiError::forbidden("managed streams require platform authority"));
        }
        if let (Some((_, hash)), Some(v)) = (self.token, receipt) {
            let (prev, first, last, time): (Hash, u64, u64, u64) =
                repl::decode(&v).ok_or_else(corrupt)?;
            if last > h.base && !h.too_old(time, now) {
                if prev != hash {
                    return Err(ApiError::conflict("sequence reused with different batch"));
                }
                return Ok(Some(Receipt { first, last }));
            }
        }
        if spec["sealed"] == true {
            return Err(ApiError::conflict("stream sealed"));
        }
        if self.expected.is_some_and(|n| n != h.tail) {
            return Err(ApiError::conflict(format!("stream tail is {}", h.tail)));
        }
        if self.block.is_some_and(|b| b.until <= now) {
            return Err(ApiError::conflict("staged block expired"));
        }
        let retention = &spec["retention"];
        let max = retention["maxBytes"].as_u64().ok_or_else(corrupt)?;
        if self.size > max {
            return Err(large("batch exceeds stream capacity"));
        }
        if retention["whenFull"] == "Reject" && h.bytes > max - self.size && !h.expired(now) {
            return Err(large("stream full"));
        }
        Ok(None)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Write {
    pub(super) key: Key,
    uid: String,
    quota: Option<u64>,
    action: Action,
}

fn hash(data: &[u8]) -> Hash {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn corrupt() -> ApiError {
    ApiError::internal("invalid stream data")
}

fn large(message: &str) -> ApiError {
    ApiError::new(413, "RequestEntityTooLarge", message)
}

fn prefix(key: &Key, uid: &str) -> Vec<u8> {
    let data = key.data();
    [&data[..4], b"Q", &data[4..], &[0], uid.as_bytes(), &[0]].concat()
}

fn row(prefix: &[u8], tag: u8, suffix: &[u8]) -> Vec<u8> {
    let mut k = [prefix, suffix].concat();
    k[4] = tag;
    k
}

fn put(muts: &mut Rows, k: Vec<u8>, v: impl Into<Vec<u8>>) {
    muts.push((0, k.into(), ByteBuf::from(v)));
}

fn delete(muts: &mut Rows, k: Vec<u8>) {
    muts.push((1, k.into(), ByteBuf::new()));
}

fn head(value: Option<Vec<u8>>) -> Result<Head> {
    value.map_or(Ok(Head::default()), |v| repl::decode(&v).ok_or_else(corrupt))
}

fn spec<'a>(parent: Option<&'a obj::Record>, key: &Key, uid: &str, rv: u64) -> Result<&'a Value> {
    let missing = || ApiError::not_found("tenonstreams", &key.name);
    let parent = parent.ok_or_else(missing)?;
    let obj = parent.object().ok_or_else(missing)?;
    if obj["metadata"]["uid"] != uid || (rv != 0 && rv != parent.rev) {
        return Err(ApiError::conflict("stream changed"));
    }
    if !obj["metadata"]["deletionTimestamp"].is_null() {
        return Err(ApiError::conflict("stream deleting"));
    }
    Ok(&obj["spec"])
}

impl Write {
    pub(super) fn route(&self) -> Vec<u8> {
        match &self.action {
            Action::Stage(id, _) => row(&prefix(&self.key, &self.uid), b'B', &repl::encode(id)),
            Action::Drop(ids) => row(&prefix(&self.key, &self.uid), b'B', &repl::encode(&ids[0])),
            _ => self.key.data(),
        }
    }

    pub(super) fn local(self: &Arc<Self>, store: &Store) -> MOp {
        MOp::Records(self.clone(), store.quota(&self.key.tenant, None, self.quota))
    }

    pub(super) fn grows(&self) -> bool {
        matches!(self.action, Action::Stage(..) | Action::Publish(_))
    }

    pub(super) fn bytes(&self) -> usize {
        512 + match &self.action {
            Action::Stage(_, data) | Action::Publish(Publish { inline: data, .. }) => data.len(),
            Action::Drop(ids) => ids.len() * 32,
            _ => 0,
        }
    }

    pub(super) fn apply(
        &self,
        parent: Option<&obj::Record>,
        read: impl Fn(&[u8]) -> Result<Option<Vec<u8>>>,
        muts: &mut Rows,
    ) -> Result<(Option<Value>, i64)> {
        let p = prefix(&self.key, &self.uid);
        let mut h = match &self.action {
            Action::Stage(..) | Action::Drop(_) => Head::default(),
            _ => head(read(&p)?)?,
        };
        let old = h.bytes;
        if let Action::Sweep { fence } = self.action {
            h.clock = h.clock.max(fence);
        }
        let now = obj::now_ms().max(h.clock);
        h.clock = now;
        let mut cutoff = 0;
        let mut purge = false;
        let mut pending = None;
        match &self.action {
            Action::Stage(id, data) => {
                let id = repl::encode(id);
                put(muts, row(&p, b'B', &id), data.as_ref());
                put(muts, row(&p, b'I', &id), []);
                return Ok((None, 0));
            }
            Action::Drop(ids) => {
                for id in ids {
                    let id = repl::encode(id);
                    delete(muts, row(&p, b'B', &id));
                    delete(muts, row(&p, b'I', &id));
                }
                return Ok((None, 0));
            }
            Action::Publish(batch) => {
                let spec = spec(parent, &self.key, &self.uid, batch.rv)?;
                let retention = &spec["retention"];
                let max = retention["maxBytes"].as_u64().ok_or_else(corrupt)?;
                h.age = retention["maxAge"].as_str().and_then(obj::stream_age);
                let receipt = match &batch.token {
                    Some((key, _)) => read(&row(&p, b'R', key))?,
                    None => None,
                };
                if let Some(receipt) = batch.check(&h, spec, receipt, now)? {
                    return Ok((Some(json!(receipt)), 0));
                }
                if retention["whenFull"] == "ExpireOldest" {
                    cutoff = h.written.saturating_sub(max - batch.size);
                }
                pending = Some((max, batch));
            }
            Action::Sweep { .. } => {
                purge = parent
                    .and_then(obj::Record::object)
                    .is_none_or(|o| o["metadata"]["uid"] != self.uid);
            }
        }
        let ordinal = |n: u64| row(&p, b'F', &n.to_be_bytes());
        let span =
            |n| read(&ordinal(n))?.and_then(|v| repl::decode::<Span>(&v)).ok_or_else(corrupt);
        if purge || cutoff > h.written - h.bytes || h.expired(now) {
            // The first batch must go. Probe the next one first (steady state),
            // then bisect: one large append can expire millions of tiny batches.
            let mut lo = if purge { h.batches } else { h.retired + 1 };
            let mut hi = h.batches;
            let mut mid = lo;
            let mut keep = None;
            while lo < hi {
                let s = span(mid)?;
                if s.offset < cutoff || h.too_old(s.timestamp, now) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                    keep = Some(s);
                }
                mid = lo + (hi - lo) / 2;
            }
            h.retired = lo;
            h.base = keep.as_ref().map_or(h.tail, |s| s.first - 1);
            h.bytes = keep.as_ref().map_or(0, |s| h.written - s.offset);
            h.oldest = keep.map_or(now, |s| s.timestamp);
        }
        for _ in 0..TRIM {
            if h.cleaned == h.retired {
                break;
            }
            let span = span(h.cleaned)?;
            delete(muts, ordinal(h.cleaned));
            delete(muts, row(&p, b'D', &span.last.to_be_bytes()));
            if let Some(t) = span.token {
                // A producer can reuse an expired token before cleanup catches up.
                let k = row(&p, b'R', &t);
                if read(&k)?
                    .and_then(|v| repl::decode::<(Hash, u64, u64, u64)>(&v))
                    .is_some_and(|(_, _, last, _)| last == span.last)
                {
                    delete(muts, k);
                }
            }
            if let Some(b) = span.block {
                delete(muts, row(&p, b'P', &repl::encode(&b)));
            } else {
                delete(muts, row(&p, b'A', &span.first.to_be_bytes()));
            }
            h.cleaned += 1;
        }
        let mut result = (h.cleaned < h.retired).then_some(Value::Bool(true));
        if let Some((max, Publish { count, size, token, block, inline, .. })) = pending {
            if h.bytes > max - size {
                return Err(large("stream full"));
            }
            let last = h.tail.checked_add(*count).ok_or_else(|| large("stream exhausted"))?;
            let first = h.tail + 1;
            if h.tail == h.base {
                h.oldest = now;
            }
            muts.reserve(4 + usize::from(token.is_some()));
            if let Some((key, hash)) = token {
                put(muts, row(&p, b'R', key), repl::encode(&(hash, first, last, now)));
            }
            let span = Span {
                first,
                last,
                timestamp: now,
                size: *size,
                offset: h.written,
                block: *block,
                token: token.map(|t| t.0),
            };
            let value = repl::encode(&span);
            put(muts, ordinal(h.batches), value.as_ref());
            put(muts, row(&p, b'D', &last.to_be_bytes()), value);
            if let Some(b) = block {
                put(muts, row(&p, b'P', &repl::encode(b)), [1]);
            } else {
                put(muts, row(&p, b'A', &first.to_be_bytes()), inline.as_ref());
            }
            h.tail = last;
            h.batches += 1;
            h.written = h.written.checked_add(*size).ok_or_else(|| large("stream exhausted"))?;
            h.bytes += *size;
            result = Some(json!({"first":first,"last":last}));
        }
        if purge && h.cleaned == h.batches {
            delete(muts, p);
        } else {
            put(muts, p, repl::encode(&h));
        }
        Ok((result, h.bytes as i64 - old as i64))
    }
}

impl Head {
    fn too_old(&self, time: u64, now: u64) -> bool {
        self.age.is_some_and(|ms| now.saturating_sub(time) >= ms)
    }

    fn expired(&self, now: u64) -> bool {
        self.base < self.tail && self.too_old(self.oldest, now)
    }
}

pub(crate) struct Batch {
    append: Append,
    packed: Option<(u64, Bytes)>,
}

impl From<Append> for Batch {
    fn from(append: Append) -> Self {
        Self { append, packed: None }
    }
}

impl Batch {
    pub(crate) fn uid(&self) -> &str {
        &self.append.uid
    }

    // Pack directly from the wire slices, without a Record and Vec per payload.
    pub(crate) fn payloads<'a>(
        append: Append,
        bytes: usize,
        payloads: impl ExactSizeIterator<Item = Option<&'a [u8]>>,
    ) -> Option<Self> {
        let count = payloads.len() as u64;
        let mut data = Vec::with_capacity(bytes);
        for payload in payloads {
            let payload = payload?;
            if payload.len() + 6 > MAX_RECORD || data.len() + 6 + payload.len() > MAX_BATCH {
                return None;
            }
            data.extend_from_slice(&[0, 0]);
            data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            data.extend_from_slice(payload);
        }
        Some(Self { append, packed: Some((count, data.into())) })
    }
}

// Binary payloads are copied once into a contiguous block. Only the bounded,
// optional headers are JSON. A headers-only reader skips the payload slices.
fn pack(records: Vec<Record>) -> Result<Bytes> {
    let mut data = Vec::with_capacity(records.iter().map(|r| r.payload.len() + 6).sum());
    for record in records {
        if record.position != 0 || record.timestamp != 0 {
            return Err(ApiError::bad_request("position and timestamp are assigned by Tenon"));
        }
        let at = data.len();
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&(record.payload.len() as u32).to_le_bytes());
        if !record.headers.is_null() {
            if !record.headers.is_object() {
                return Err(ApiError::bad_request("headers must be an object"));
            }
            if obj::depth(&record.headers) > obj::MAX_DEPTH {
                return Err(ApiError::bad_request("record headers nested too deeply"));
            }
            serde_json::to_writer(&mut data, &record.headers).unwrap();
            let n = data.len() - at - 6;
            if n > 16 << 10 {
                return Err(large("record headers exceed 16 KiB"));
            }
            data[at..at + 2].copy_from_slice(&(n as u16).to_le_bytes());
        }
        data.extend_from_slice(&record.payload);
        // Leave room for a CBOR envelope in the per-tenant response budget.
        if data.len() - at > MAX_RECORD {
            return Err(large("stream record exceeds 31 MiB"));
        }
    }
    if data.len() > MAX_BATCH {
        return Err(large("stream batch exceeds 32 MiB"));
    }
    Ok(data.into())
}

fn unpack(
    mut data: &[u8],
    span: &Span,
    read: &Read,
    page: &mut Page,
    budget: &mut usize,
) -> Result<()> {
    for position in span.first..=span.last {
        let (sizes, rest) = data.split_first_chunk::<6>().ok_or_else(corrupt)?;
        let n = u16::from_le_bytes(sizes[..2].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(sizes[2..].try_into().unwrap()) as usize;
        let (record, rest) = rest.split_at_checked(n + len).ok_or_else(corrupt)?;
        data = rest;
        if position <= page.next {
            continue;
        }
        let size = (n + if read.headers_only { 0 } else { len }).max(1);
        if size > *budget {
            if page.records.is_empty() {
                return Err(large("first record exceeds maxBytes"));
            }
            break;
        }
        *budget -= size;
        let headers = if n == 0 {
            Value::Null
        } else {
            serde_json::from_slice(&record[..n]).map_err(|_| corrupt())?
        };
        let payload = if read.headers_only { vec![] } else { record[n..].to_vec() };
        page.records.push(Record { position, timestamp: span.timestamp, headers, payload });
        page.next = position;
        if page.records.len() == read.limit {
            break;
        }
    }
    Ok(())
}

impl Store {
    async fn write_records(&self, w: Write) -> Result<Option<Value>> {
        let op = Arc::new(w);
        let k = op.route();
        rerouted(|| async {
            let (g, _) = self.owner(&k).await?;
            let local = |tx| CoreIn::Op(g, op.local(self), tx);
            let forward = |id| Frame::Records { id, op: op.clone() };
            let mut out = self.call(g, local, forward, outcomes, WRITE_TIMEOUT).await?;
            Ok(out.pop().and_then(|o| o.object))
        })
        .await
    }

    pub(crate) async fn append(
        &self,
        key: Key,
        rv: u64,
        batch: impl Into<Batch>,
        quota: Option<u64>,
        delegated: bool,
    ) -> Result<Receipt> {
        let Batch { append, packed } = batch.into();
        let Append { uid, expected_tail: expected, producer, sequence, records } = append;
        let count = packed.as_ref().map_or(records.len() as u64, |p| p.0);
        if !(1..=65536).contains(&count) || uid.is_empty() || uid.len() > 128 || uid.contains('\0')
        {
            return Err(ApiError::bad_request("expected a stream UID and 1..65536 records"));
        }
        let inline = match packed {
            Some((_, data)) => data,
            None => pack(records)?,
        };
        let size = inline.len() as u64;
        let token = match (producer, sequence) {
            (Some(p), Some(s)) if (1..=128).contains(&p.len()) => {
                let mut body = ring::digest::Context::new(&SHA256);
                body.update(&repl::encode(&expected));
                body.update(&inline);
                Some((hash(&repl::encode(&(p, s))), body.finish().as_ref().try_into().unwrap()))
            }
            (None, None) => None,
            _ => {
                return Err(ApiError::bad_request("expected producer (1..128 bytes) and sequence"));
            }
        };
        let write = |action| Write { key: key.clone(), uid: uid.clone(), quota, action };
        let mut batch = Publish {
            rv,
            delegated: delegated || key.tenant.is_empty(),
            expected,
            count,
            size,
            token,
            block: None,
            inline,
        };
        if batch.inline.len() > INLINE && self.topo().await?.0.len() > 1 {
            // Check the parent before consuming staging capacity. The publish
            // rechecks it under the parent's transaction lock and speculative state.
            let p = prefix(&key, &uid);
            let mut keys = vec![key.data(), p.clone()];
            if let Some((t, _)) = token {
                keys.push(row(&p, b'R', &t));
            }
            let mut rows = self.get_rows(keys).await?.into_iter();
            let parent = rows.next().flatten().and_then(|v| obj::decode_record(&v));
            let s = spec(parent.as_ref(), &key, &uid, rv)?;
            let h = head(rows.next().flatten())?;
            let now = obj::now_ms().max(h.clock);
            if let Some(r) = batch.check(&h, s, rows.next().flatten(), now)? {
                return Ok(r);
            }
            if quota.is_some()
                && !h.expired(now)
                && h.bytes + size <= s["retention"]["maxBytes"].as_u64().unwrap()
            {
                let limits = self.quota(&key.tenant, None, quota);
                super::usage::Charges::default().records(&key.tenant, size as i64, &limits)?;
            }
            use ring::rand::{SecureRandom, SystemRandom};
            let mut nonce = [0; 16];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| ApiError::internal("random block ID"))?;
            let id = Block { until: now + STAGING_MS, nonce };
            let stage = write(Action::Stage(id, batch.inline.clone()));
            if self.owner(&stage.route()).await?.0 != self.owner(&key.data()).await?.0 {
                self.write_records(stage).await?;
                batch.block = Some(id);
                batch.inline = Bytes::new();
            }
        }
        let result = self.write_records(write(Action::Publish(batch))).await?;
        serde_json::from_value(result.ok_or_else(corrupt)?).map_err(|_| corrupt())
    }

    async fn sweep(&self, key: &Key, uid: &str, fence: u64) -> Result<bool> {
        let more = self
            .write_records(Write {
                key: key.clone(),
                uid: uid.into(),
                quota: None,
                action: Action::Sweep { fence },
            })
            .await?;
        Ok(more.is_some())
    }

    pub(crate) async fn records(
        &self,
        key: &Key,
        rv: u64,
        read: &Read,
        mut reserve: impl FnMut(usize) -> Result<()>,
    ) -> Result<Page> {
        if read.uid.len() > 128 || read.uid.contains('\0') {
            return Err(ApiError::bad_request("invalid stream UID"));
        }
        let p = prefix(key, &read.uid);
        // The parent and its head route together. Immutable blocks may be
        // reclaimed after this snapshot: in that case start over (usually 410).
        for _ in 0..8 {
            let mut rows = self.get_rows(vec![key.data(), p.clone()]).await?;
            let h = head(rows.pop().flatten())?;
            let parent = rows.pop().flatten().and_then(|v| obj::decode_record(&v));
            let spec = spec(parent.as_ref(), key, &read.uid, rv)?;
            let now = obj::now_ms().max(h.clock);
            if h.expired(now) {
                self.sweep(key, &read.uid, now).await?;
                continue;
            }
            let mut page = Page {
                records: vec![],
                next: read.after,
                earliest: h.base.saturating_add(1),
                latest: h.tail,
                sealed: spec["sealed"] == true,
            };
            if read.after < h.base {
                return Err(ApiError::expired(format!(
                    "earliest retained position is {}",
                    page.earliest
                ))
                .with(json!({"earliest":page.earliest})));
            }
            if read.after >= h.tail {
                return Ok(page);
            }
            let (g, e) = self.owner(&p).await?;
            let from = row(&p, b'D', &(read.after + 1).to_be_bytes());
            let to = obj::prefix_end(&row(&p, b'D', &[]));
            let avg = h.bytes / (h.batches - h.retired);
            let limit = read.limit.min(1024).min(2 + (read.max_bytes as u64 / avg) as usize);
            let desc = match self.scan_group(g, e, &from, &to, limit).await {
                Err(e) if e.code == 1 => continue,
                r => r?.0,
            };
            let mut spans = Vec::with_capacity(desc.len());
            let mut keys = Vec::with_capacity(desc.len());
            let mut bytes = 0;
            for (_, v) in desc {
                let s: Span = repl::decode(&v).ok_or_else(corrupt)?;
                if s.last > h.tail || s.first.saturating_sub(read.after) > read.limit as u64 {
                    break;
                }
                if bytes != 0 && bytes + s.size > (read.max_bytes as u64).min(32 << 20) {
                    break;
                }
                keys.push(match s.block {
                    Some(id) => row(&p, b'B', &repl::encode(&id)),
                    None => row(&p, b'A', &s.first.to_be_bytes()),
                });
                bytes += s.size;
                spans.push(s);
            }
            // Even one header can require fetching a full block. Reserve the
            // packed bytes before issuing parallel reads to storage leaders.
            reserve(bytes as usize)?;
            let mut budget = read.max_bytes;
            if let Some(s) = spans.last() {
                let count = s.last.saturating_sub(read.after) as usize;
                page.records.reserve(count.min(read.limit).min(budget));
            }
            for (s, v) in spans.iter().zip(self.get_rows(keys).await?) {
                let Some(v) = v else { break };
                if s.first > page.next + 1 {
                    break;
                }
                unpack(&v, s, read, &mut page, &mut budget)?;
                if page.next != s.last || page.records.len() == read.limit {
                    break;
                }
            }
            if !page.records.is_empty() {
                return Ok(page);
            }
        }
        Err(ApiError::too_many("stream retention advanced during read"))
    }

    // Never infer that a block can be removed just because a reference is
    // missing. First serialize a clock fence with publication, then re-read
    // the references. Even a paused publisher can no longer claim a block.
    async fn reclaim(&self, key: &Key, uid: &str, ids: Vec<Block>) -> Result<()> {
        let p = prefix(key, uid);
        let refs = |ids: &[Block]| ids.iter().map(|id| row(&p, b'P', &repl::encode(id))).collect();
        let mut dead: Vec<_> = self
            .get_rows(refs(&ids))
            .await?
            .into_iter()
            .zip(ids)
            .filter_map(|(v, id)| v.is_none().then_some(id))
            .collect();
        let Some(until) = dead.iter().map(|id| id.until).max() else { return Ok(()) };
        self.sweep(key, uid, until).await?;
        let mut live = self.get_rows(refs(&dead)).await?.into_iter();
        dead.retain(|_| matches!(live.next(), Some(None)));
        if !dead.is_empty() {
            self.write_records(Write {
                key: key.clone(),
                uid: uid.into(),
                quota: None,
                action: Action::Drop(dead),
            })
            .await?;
        }
        Ok(())
    }

    pub(super) async fn collect_streams(self) {
        let Ok((gs, e)) = self.topo().await else { return };
        for &g in gs.iter() {
            for tag in [b'Q', b'I'] {
                let mut from = vec![0, 0, 0, 0, tag];
                let end = obj::prefix_end(&from);
                while self.state().is_some_and(|s| s.groups[g as usize].leader == self.id()) {
                    let Ok((rows, _)) = self.scan_group(g, e, &from, &end, TRIM).await else {
                        break;
                    };
                    let Some((last, _)) = rows.last() else { break };
                    from = last.clone();
                    from.push(0);
                    let now = obj::now_ms();
                    let mut items = rows.iter().peekable();
                    while let Some((k, v)) = items.next() {
                        let mut parts = k[5..].splitn(3, |b| *b == 0);
                        let Some(key) =
                            obj::parse_data_key(&[&[0; 4][..], parts.next().unwrap()].concat())
                        else {
                            continue;
                        };
                        let Some(uid) = parts.next().and_then(|v| std::str::from_utf8(v).ok())
                        else {
                            continue;
                        };
                        if tag == b'Q' {
                            let Ok(o) = self.get(&key.data()).await else { continue };
                            if o.as_ref()
                                .and_then(obj::Record::object)
                                .is_none_or(|o| o["metadata"]["uid"] != uid)
                                || repl::decode::<Head>(v)
                                    .is_some_and(|h| h.expired(now) || h.cleaned < h.retired)
                            {
                                while let Ok(true) = self.sweep(&key, uid, now).await {}
                            }
                        } else {
                            let prefix = &k[..k.len() - parts.next().unwrap().len()];
                            let mut ids = vec![];
                            let mut add = |k: &[u8]| {
                                if let Some(id) = repl::decode::<Block>(&k[prefix.len()..])
                                    && id.until <= now
                                {
                                    ids.push(id);
                                }
                            };
                            add(k);
                            while let Some((k, _)) = items.next_if(|(k, _)| k.starts_with(prefix)) {
                                add(k);
                            }
                            if !ids.is_empty() {
                                let _ = self.reclaim(&key, uid, ids).await;
                            }
                        }
                    }
                    if rows.len() < TRIM {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/node_records.rs"]
mod tests;
