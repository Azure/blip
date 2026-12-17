//! Append to one hot TenonStream or spread the same load over streams and cells.
//! See the Benchmarks section of tenon/README.md for examples and timing boundaries.

mod common;

use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tenon::repl::Rng;
use tenon_client::stream::{Append, Read, Record};
use tenon_client::{Api, Client, Config, Key, Meta, Method, Object};
use tokio::task::JoinSet;
use xxhash_rust::xxh3::xxh3_64_with_seed;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug)]
struct Load {
    writers: usize,
    batches: usize,
    batch: usize,
    bytes: usize,
    readers: usize,
    streams: usize,
    cells: usize,
    fanout: usize,
    retain: usize,
}

impl Load {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        const USAGE: &str = "usage: streambench CONFIG WRITERS BATCHES_PER_WRITER RECORDS_PER_BATCH PAYLOAD_BYTES READERS [--streams N] [--cells N] [--fanout N] [--retain BATCHES_PER_STREAM]";
        let mut number = || -> Result<usize> { Ok(args.next().ok_or(USAGE)?.parse()?) };
        let mut p = Self {
            writers: number()?,
            batches: number()?,
            batch: number()?,
            bytes: number()?,
            readers: number()?,
            streams: 1,
            cells: 1,
            fanout: 1,
            retain: 0,
        };
        while let Some(flag) = args.next() {
            let n = args.next().ok_or(USAGE)?.parse()?;
            match flag.as_str() {
                "--streams" => p.streams = n,
                "--cells" => p.cells = n,
                "--fanout" => p.fanout = n,
                "--retain" => p.retain = n,
                _ => return Err(USAGE.into()),
            }
        }
        if !(1..=256).contains(&p.cells)
            || p.streams < p.cells
            || p.fanout == 0
            || (p.readers == 0 && p.fanout != 1)
            || !(1..=65536).contains(&p.batch)
            || p.bytes > (31 << 20) - 6
            || p.packed() > 32 << 20
        {
            return Err(USAGE.into());
        }
        let total = p.writers.checked_mul(p.batches).ok_or("batch count overflow")?;
        if total == 0 || total % p.streams != 0 || p.retain >= p.per_stream() {
            return Err("total batches must be a positive multiple of streams; retain must be smaller than batches per stream".into());
        }
        total
            .checked_mul(p.packed())
            .and_then(|n| n.checked_mul(p.fanout))
            .filter(|&n| n <= i64::MAX as usize)
            .ok_or("size overflow")?;
        p.readers.checked_mul(p.fanout).ok_or("reader count overflow")?;
        Ok(p)
    }

    fn packed(self) -> usize {
        self.batch * (self.bytes + 6)
    }

    fn per_stream(self) -> usize {
        self.writers * self.batches / self.streams
    }

    fn kept(self) -> usize {
        if self.retain == 0 { self.per_stream() } else { self.retain }
    }

    fn append(self, writer: usize) -> Append {
        Append {
            producer: Some(format!("writer-{writer}")),
            records: vec![
                Record { payload: vec![0; self.bytes], ..Default::default() };
                self.batch
            ],
            ..Default::default()
        }
    }
}

struct Stream {
    api: Api<Object>,
    key: Key,
    uid: String,
    complete: AtomicBool,
}

// Namespace and tenant admission use per-API-node caches. A fresh parent can be
// unknown on the next connection, even after a successful create on this one.
async fn setup_call<T>(mut call: impl AsyncFnMut() -> tenon_client::Result<T>) -> Result<T> {
    let start = Instant::now();
    loop {
        match call().await {
            Ok(o) => return Ok(o),
            Err(e)
                if start.elapsed() < Duration::from_secs(5)
                    && (e.code == 404 || (e.code == 403 && e.message == "unknown tenant")) =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

async fn setup(
    client: &Client,
    connections: usize,
    p: Load,
    cleanup: &mut Vec<(Api<Object>, Meta)>,
) -> Result<Arc<[Stream]>> {
    let tenants = Api::<Object>::new(client, "tenon.io/v1", "tenontenants");
    let mut spaces = vec![];
    for cell in 0..p.cells {
        let scoped = if cell == 0 {
            client.clone()
        } else {
            let tenant = serde_json::from_value(json!({
                "metadata":{"generateName":"streambench-"}, "spec":{"cell":cell}
            }))?;
            let t = tenants.create("", &tenant).await?.metadata;
            println!("tenant={} uid={} cell={cell}", t.name, t.uid);
            let scoped = client.tenant(&t.uid);
            cleanup.push((tenants.clone(), t));
            scoped
        };
        let namespaces = Api::<Object>::new(&scoped, "tenon.io/v1", "tenonnamespaces");
        let ns = serde_json::from_value(json!({"metadata":{"generateName":"streambench-"}}))?;
        let ns = setup_call(async || namespaces.create("", &ns).await).await?.metadata;
        println!("namespace={} cell={cell}", ns.name);
        spaces.push((Api::<Object>::new(&scoped, "tenon.io/v1", "tenonstreams"), ns.name.clone()));
        let path = format!("/apis/tenon.io/v1/namespaces/{}/tenonstreams?dryRun=All", ns.name);
        // Deleting a temporary tenant also removes its namespace.
        if cell == 0 {
            cleanup.push((namespaces, ns));
        }
        // Walk the warmed pool before timing appends (which check the same namespace).
        let probe = json!({"metadata":{"name":"probe"},
            "spec":{"retention":{"maxBytes":1,"whenFull":"Reject"}}});
        let body = tenon_client::Bytes::from(probe.to_string());
        // A retry may select a different peer. Require a full lap without a cache miss.
        setup_call(async || {
            for _ in 0..connections {
                scoped
                    .call::<Object>(Method::POST, &path, "application/json", body.clone())
                    .await?;
            }
            Ok(())
        })
        .await?;
    }
    let mode = if p.retain == 0 { "Reject" } else { "ExpireOldest" };
    let mut streams = vec![];
    for i in 0..p.streams {
        let (api, ns) = &spaces[i % p.cells];
        let stream = serde_json::from_value(json!({
            "metadata":{"name":format!("log-{i}")},
            "spec":{"retention":{"maxBytes":p.kept() * p.packed(),"whenFull":mode}}
        }))?;
        let meta = api.create(ns, &stream).await?.metadata;
        streams.push(Stream {
            api: api.clone(),
            key: (ns.clone(), meta.name),
            uid: meta.uid,
            complete: AtomicBool::new(false),
        });
    }
    Ok(streams.into())
}

// The global batch number lets us regenerate an exact retry without keeping the payloads.
fn fill(append: &mut Append, stream: &Stream, id: usize) -> u64 {
    append.uid.clone_from(&stream.uid);
    append.sequence = Some(id as u64);
    let mut rng = Rng(id as u64);
    let mut hash = 0;
    for record in &mut append.records {
        for chunk in record.payload.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
        }
        hash = xxh3_64_with_seed(&record.payload, hash);
    }
    hash
}

struct Batch {
    slot: usize, // stream-major, then by position within the stream
    id: usize,
    hash: u64,
    at: Instant,
}

#[derive(Default)]
struct Samples {
    calls: Vec<u64>,
    batches: Vec<Batch>,
    seconds: f64,
    active: usize,
}

async fn write(p: Load, streams: Arc<[Stream]>, writer: usize) -> Result<Samples> {
    let mut samples = Samples::default();
    let mut append = p.append(writer);
    let mut last = HashMap::new();
    for seq in 0..p.batches {
        let id = seq * p.writers + writer;
        let i = id % p.streams;
        let stream = &streams[i];
        let hash = fill(&mut append, stream, id);
        let at = Instant::now();
        let r = stream
            .api
            .append(&stream.key, &append)
            .await
            .map_err(|e| format!("append log-{i} writer={writer} sequence={id}: {e}"))?;
        samples.calls.push(at.elapsed().as_micros() as u64);
        if r.first == 0
            || r.first <= last.insert(i, r.last).unwrap_or(0)
            || r.last > (p.per_stream() * p.batch) as u64
            || r.last % p.batch as u64 != 0
            || r.last.checked_sub(r.first) != Some(p.batch as u64 - 1)
        {
            return Err(
                format!("invalid or out-of-order receipt log-{i} sequence={id}: {r:?}").into()
            );
        }
        let slot = i * p.per_stream() + r.last as usize / p.batch - 1;
        samples.batches.push(Batch { slot, id, hash, at });
    }
    Ok(samples)
}

async fn read(p: Load, streams: Arc<[Stream]>, reader: usize) -> Result<Samples> {
    let mut samples = Samples::default();
    // Share streams round-robin. Surplus readers stripe batch-aligned ranges of a hot stream.
    // Don't leave readers idle just because the replay fits in a single page.
    let share = p.kept() / p.readers.div_ceil(p.streams);
    let stride = p.batch * ((1 << 20) / p.packed()).min(share).max(1);
    let tail = p.per_stream() * p.batch;
    let mut cursors = VecDeque::new();
    let first = tail - p.kept() * p.batch + reader / p.streams * stride;
    for i in (reader % p.streams..p.streams).step_by(p.readers) {
        if first < tail {
            cursors.push_back((i, first, tail.min(first + stride), 0));
        }
    }
    while let Some((i, mut after, mut end, mut hash)) = cursors.pop_front() {
        let stream = &streams[i];
        let req = Read {
            uid: stream.uid.clone(),
            after: after as u64,
            follow: p.retain == 0,
            max_bytes: p.packed().max(1 << 20),
            limit: (end - after).min(65536),
            ..Default::default()
        };
        // A striped reader can be more than one 10 s follow window ahead of the writer.
        // Only retry empty polls begun before the final receipt, which may race the response.
        let pending = !stream.complete.load(Ordering::Relaxed);
        let start = Instant::now();
        let page = stream
            .api
            .records(&stream.key, &req)
            .await
            .map_err(|e| format!("read log-{i} reader={reader} after={after}: {e}"))?;
        let at = Instant::now();
        samples.calls.push((at - start).as_micros() as u64);
        if page.earliest != (tail - p.kept() * p.batch + 1) as u64
            || page.latest > tail as u64
            || (!pending && page.latest != tail as u64)
        {
            return Err(
                format!("unexpected range log-{i}: {}..{}", page.earliest, page.latest).into()
            );
        }
        if pending
            && req.follow
            && !page.sealed
            && page.records.is_empty()
            && page.next == req.after
            && page.latest <= req.after
        {
            cursors.push_back((i, after, end, hash));
            continue;
        }
        if page.records.is_empty() || page.records.len() > req.limit {
            return Err(format!(
                "stalled or oversized page log-{i} after={after} latest={}",
                page.latest
            )
            .into());
        }
        for r in page.records {
            after += 1;
            if r.position != after as u64 || r.payload.len() != p.bytes {
                return Err(format!("bad position or size log-{i} at {after}").into());
            }
            hash = xxh3_64_with_seed(&r.payload, hash);
            if after % p.batch == 0 {
                let slot = i * p.per_stream() + after / p.batch - 1;
                samples.batches.push(Batch { slot, id: 0, hash, at });
                hash = 0;
            }
        }
        if page.next != after as u64 || page.next > page.latest {
            return Err(format!("bad cursor log-{i} at {after}: next={}", page.next).into());
        }
        if after == end {
            let other_readers = (p.readers - 1).saturating_sub(i) / p.streams;
            after += other_readers * stride;
            end = tail.min(after + stride);
        }
        if after < tail {
            cursors.push_back((i, after, end, hash));
        }
    }
    Ok(samples)
}

fn p99(samples: &mut [u64]) -> u64 {
    let i = samples.len() - 1 - samples.len() / 100;
    *samples.select_nth_unstable(i).1
}

async fn measure(p: Load, streams: Arc<[Stream]>, writing: bool) -> Result<Samples> {
    let mut workers = JoinSet::new();
    let start = Instant::now();
    if writing {
        for i in 0..p.writers {
            workers.spawn(write(p, streams.clone(), i));
        }
    } else {
        for i in 0..p.readers * p.fanout {
            workers.spawn(read(p, streams.clone(), i % p.readers));
        }
    }
    let mut all = Samples::default();
    while let Some(worker) = workers.join_next().await {
        let samples = worker??;
        all.active += usize::from(!samples.calls.is_empty());
        all.calls.extend(samples.calls);
        all.batches.extend(samples.batches);
    }
    all.seconds = start.elapsed().as_secs_f64();
    if writing {
        for stream in &*streams {
            stream.complete.store(true, Ordering::Relaxed);
        }
    }
    Ok(all)
}

fn report(name: &str, p: Load, samples: &mut Samples) {
    let records = samples.batches.len() * p.batch;
    let seconds = samples.seconds;
    let rate = records as f64 / seconds;
    println!(
        "{name} records={records} seconds={seconds:.3} records_s={rate:.0} MB_s={:.2} calls={} p99_us={} active_workers={}",
        rate * p.bytes as f64 / 1e6,
        samples.calls.len(),
        p99(&mut samples.calls),
        samples.active
    );
}

async fn run(client: &Client, p: Load, streams: Arc<[Stream]>) -> Result<()> {
    let before = client.retry_stats();
    common::start().await?;
    let writes = measure(p, streams.clone(), true);
    let reads = measure(p, streams.clone(), false);
    let result = if p.retain == 0 {
        tokio::try_join!(writes, reads)
    } else {
        async { Ok((writes.await?, reads.await?)) }.await
    };
    let stats = client.retry_stats().since(before);
    println!(
        "retries={} http_429={} http_503={} wait_ms={}",
        stats.retries, stats.http_429, stats.http_503, stats.wait_ms
    );
    let (mut writes, mut reads) = result?;
    let sent = &mut writes.batches;
    sent.sort_unstable_by_key(|b| b.slot);
    for (slot, batch) in sent.iter().enumerate() {
        if batch.slot != slot {
            return Err(format!("missing or duplicate receipt at slot {slot}").into());
        }
    }
    if p.readers > 0 {
        let mut lag = vec![];
        let mut copies = vec![0usize; sent.len()];
        for b in &reads.batches {
            if b.hash != sent[b.slot].hash {
                return Err(format!("payload mismatch at slot {}", b.slot).into());
            }
            copies[b.slot] += 1;
            lag.push((b.at - sent[b.slot].at).as_micros() as u64);
        }
        for log in copies.chunks_exact(p.per_stream()) {
            if log[p.per_stream() - p.kept()..].iter().any(|&n| n != p.fanout) {
                return Err("missing or duplicate replay".into());
            }
        }
        let phase = if p.retain == 0 { "live" } else { "post_ingest" };
        println!("delivery batches={} lag_p99_us={} phase={phase}", lag.len(), p99(&mut lag));
    }
    verify_tails(p, &streams, sent).await?;
    report("append", p, &mut writes);
    if p.readers > 0 {
        report("replay", p, &mut reads);
    }
    Ok(())
}

// Check exact retries outside the timer. With retention only the suffix is retryable.
async fn verify_tails(p: Load, streams: &[Stream], sent: &[Batch]) -> Result<()> {
    let tail = (p.per_stream() * p.batch) as u64;
    let first = tail - (p.kept() * p.batch) as u64 + 1;
    for (i, stream) in streams.iter().enumerate() {
        let id = sent[(i + 1) * p.per_stream() - 1].id;
        let mut retry = p.append(id % p.writers);
        fill(&mut retry, stream, id);
        let r = stream.api.append(&stream.key, &retry).await?;
        // Even ingest-only runs must be able to read the acknowledged tail payload.
        let mut check = Read {
            uid: stream.uid.clone(),
            after: tail - 1,
            limit: 1,
            max_bytes: p.packed(),
            ..Default::default()
        };
        let page = stream.api.records(&stream.key, &check).await?;
        if r.last != tail
            || r.first != tail - p.batch as u64 + 1
            || page.latest != tail
            || page.earliest != first
            || page.next != tail
            || page.records.len() != 1
            || page.records[0].position != tail
            || page.records[0].payload != retry.records[p.batch - 1].payload
        {
            return Err(format!(
                "retry or retention mismatch log-{i}: {r:?} range={}..{}",
                page.earliest, page.latest
            )
            .into());
        }
        if p.retain > 0 {
            check.after = 0;
            match stream.api.records(&stream.key, &check).await {
                Err(e) if e.code == 410 && e.details["earliest"] == first => (),
                Err(e) => return Err(e.into()),
                Ok(_) => return Err(format!("expired cursor accepted on log-{i}").into()),
            }
        }
    }
    println!("dedup={} earliest={first} latest={tail}", streams.len());
    Ok(())
}

async fn cleanup(api: &Api<Object>, meta: &Meta) -> Result<()> {
    api.delete("", &meta.name, &meta.uid, "").await?;
    // Wait for the namespace/tenant cascade outside the measurement window.
    let start = Instant::now();
    loop {
        match api.get("", &meta.name).await {
            Err(e) if e.code == 404 => return Ok(()),
            Err(e) => return Err(e.into()),
            Ok(o) if o.metadata.uid != meta.uid => return Ok(()),
            Ok(_) if start.elapsed() >= Duration::from_secs(120) => {
                return Err("timed out waiting for deletion".into());
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let config = args.next().ok_or("missing client config")?;
    let p = Load::parse(args)?;
    println!("{p:?}");
    let config = Config::load(&config)?;
    let connections = if config.connections == 0 { 3 } else { config.connections };
    let client = Client::new(&config)?;
    client.warm_connections().await?;
    let mut fixtures = vec![];
    let mut result = async {
        let streams = setup(&client, connections, p, &mut fixtures).await?;
        run(&client, p, streams).await
    }
    .await;
    for (api, meta) in fixtures {
        if let Err(e) = cleanup(&api, &meta).await {
            eprintln!("cleanup {}: {e}", meta.name);
            result = result.and(Err(e));
        }
    }
    println!("errors={}", usize::from(result.is_err()));
    result
}
