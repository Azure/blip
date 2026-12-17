//! Fixed-rate, multi-tenant object and stream traffic. Run on a disposable cluster.
//! The seed command emits a manifest. Run takes that manifest on stdin and writes
//! one JSON line per tenant. Pass that output to verify after a fault or restart.
//! Measured requests never use the platform credential.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tenon_client::stream::{Append, Read, Record};
use tenon_client::{Api, Client, Config, Key, MERGE_PATCH, Object};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const API: &str = "tenon.io/v1";
const NS: &str = "default";
const VERSION: &str = "bench.example.org/v1";
const SETUP_PARALLELISM: usize = 64;
static CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(SETUP_PARALLELISM);

#[derive(Serialize, Deserialize)]
struct Tenant {
    #[serde(alias = "tenant")]
    name: String,
    uid: String,
    cell: u32,
    stream: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ack: Option<Ack>,
}

#[derive(Serialize, Deserialize)]
struct Ack {
    object: String,
    rv: String,
    value: u64,
    tail: u64,
}

// Registry and schema updates reach API nodes asynchronously. A partial
// seed can resume with the same private CA.
async fn ensure(
    client: &Client,
    version: &str,
    resource: &str,
    ns: &str,
    obj: Value,
) -> Result<Object> {
    let api = Api::<Object>::new(client, version, resource);
    let obj: Object = serde_json::from_value(obj)?;
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let result = match api.create(ns, &obj).await {
            Err(e) if e.code == 409 => api.get(ns, &obj.metadata.name).await,
            r => r,
        };
        match result {
            Err(e)
                if Instant::now() < until
                    && (e.code == 404 || e.code == 403 && e.message == "unknown tenant") =>
            {
                sleep(Duration::from_millis(50)).await;
            }
            result => return Ok(result?),
        }
    }
}

async fn seed(admin: &Client, name: String, ca: &str) -> Result<Tenant> {
    let input = json!({"metadata":{"name":name},"spec":{"clientCA":ca}});
    let tenant = ensure(admin, API, "tenontenants", "", input).await?;
    if tenant.rest["spec"]["clientCA"] != ca {
        return Err(format!("{name} already has a different CA").into());
    }
    let uid = tenant.metadata.uid;
    let cell = serde_json::from_value(tenant.rest["spec"]["cell"].clone())?;
    let client = admin.tenant(&uid);
    let create = |resource, obj| ensure(&client, API, resource, "", obj);
    create("tenonnamespaces", json!({"metadata":{"name":NS}})).await?;
    create("tenonroles", json!({"metadata":{"name":"load"},"rules":[
        {"apiGroups":["bench.example.org"],"resources":["items"],"verbs":["get","list","patch"]},
        {"apiGroups":["tenon.io"],"resources":["tenonstreams/records"],"verbs":["get","create"]}
    ]})).await?;
    create(
        "tenonrolebindings",
        json!({"metadata":{"name":"load"},"roleRef":{"name":"load"},
        "subjects":[{"kind":"User","name":"mtls:load"}]}),
    )
    .await?;
    create("tenonresourcedefinitions", json!({"metadata":{"name":"items.bench.example.org"},"spec":{
        "group":"bench.example.org","scope":"Namespaced","names":{"plural":"items","kind":"Item"},
        "versions":[{"name":"v1","served":true}],"indexes":[{"name":"slot","fields":["spec.slot"]}]
    }})).await?;
    let stream = json!({"metadata":{"name":"log"},"spec":{
        "retention":{"maxBytes":268435456,"whenFull":"Reject"}
    }});
    let stream = ensure(&client, API, "tenonstreams", NS, stream).await?.metadata.uid;
    let obj = json!({"metadata":{"name":"item"},"spec":{"owner":uid,"slot":"0","value":0,"body":"z".repeat(1024)}});
    ensure(&client, VERSION, "items", NS, obj).await?;
    Ok(Tenant { name, uid, cell, stream, ack: None })
}

struct Worker {
    tenant: Tenant,
    client: Client,
    objects: Api<Object>,
    streams: Api<Object>,
    key: Key,
    last: Object,
    tail: u64,
}

impl Worker {
    async fn new(client: &Client, tenant: Tenant) -> Result<Self> {
        let client = client.tenant(&tenant.uid);
        let objects = Api::<Object>::new(&client, VERSION, "items");
        let last = objects.get(NS, "item").await?;
        let streams = Api::new(&client, API, "tenonstreams");
        let key = (NS.into(), "log".into());
        let read = Read { uid: tenant.stream.clone(), limit: 1, ..Default::default() };
        let tail = streams.records(&key, &read).await?.latest;
        assert_eq!(last.rest["spec"]["owner"], tenant.uid);
        if let Some(ack) = &tenant.ack {
            assert_eq!(last.metadata.uid, ack.object, "{}: item replaced", tenant.name);
            assert_eq!(last.metadata.resource_version, ack.rv, "{}: object version", tenant.name);
            assert_eq!(last.rest["spec"]["value"], ack.value, "{}: object value", tenant.name);
            assert_eq!(tail, ack.tail, "{}: stream tail", tenant.name);
        }
        Ok(Self { tenant, client, objects, streams, key, last, tail })
    }

    // A sole writer per tenant. Each read, including the indexed lookup, must
    // return the last acknowledged version, not just a successful status code.
    async fn request(&mut self, op: usize, retry: bool) -> tenon_client::Result<()> {
        let spec = &self.last.rest["spec"];
        match op {
            0 => {
                let n = spec["value"].as_u64().unwrap() + 1;
                let patch = json!({"metadata":{"resourceVersion":self.last.metadata.resource_version},
                    "spec":{"value":n,"slot":(n%2).to_string()}});
                let r = match self.objects.patch(NS, "item", MERGE_PATCH, &patch).await {
                    // The previous attempt may have committed before the reply was
                    // lost. Reissuing its exact CAS fences out a late completion.
                    Err(e) if retry && e.code == 409 => self.objects.get(NS, "item").await?,
                    other => other?,
                };
                assert_eq!(r.metadata.uid, self.last.metadata.uid);
                assert_eq!(r.rest["spec"]["owner"], self.tenant.uid);
                assert_eq!(r.rest["spec"]["value"], n);
                assert_eq!(r.rest["spec"]["slot"], (n % 2).to_string());
                assert_eq!(r.rest["spec"]["body"], spec["body"]);
                self.last = r;
            }
            1 => self.check_index(true).await?,
            2 => {
                let n = self.tail + 1;
                let append = Append {
                    uid: self.tenant.stream.clone(),
                    producer: Some("bench".into()),
                    sequence: Some(n),
                    expected_tail: Some(self.tail),
                    records: vec![self.record(n)],
                };
                let r = self.streams.append(&self.key, &append).await?;
                assert_eq!((r.first, r.last), (n, n));
                self.tail = n;
            }
            _ => {
                let r = self.objects.get(NS, "item").await?;
                assert_eq!(r.metadata.uid, self.last.metadata.uid);
                assert_eq!(r.metadata.resource_version, self.last.metadata.resource_version);
                assert_eq!(r.rest["spec"], *spec);
            }
        }
        Ok(())
    }

    async fn check_index(&self, current: bool) -> tenon_client::Result<()> {
        let spec = &self.last.rest["spec"];
        let slot = spec["value"].as_u64().unwrap() % 2;
        let slot = if current { slot } else { 1 - slot };
        let txn = json!({"reads":[{"apiVersion":VERSION,"resource":"items","namespace":NS,
            "index":"slot","values":[slot.to_string()]}]});
        let r = self.client.transaction(&txn).await?;
        let items = r["reads"][0]["items"].as_array().unwrap();
        assert_eq!(items.len(), usize::from(current), "{}: slot {slot}", self.tenant.name);
        if current {
            assert_eq!(items[0]["metadata"]["uid"], self.last.metadata.uid);
            assert_eq!(
                items[0]["metadata"]["resourceVersion"],
                self.last.metadata.resource_version
            );
            assert_eq!(items[0]["spec"], *spec);
        }
        Ok(())
    }

    fn record(&self, n: u64) -> Record {
        Record {
            headers: json!({"owner":self.tenant.uid,"n":n}),
            payload: vec![n as u8; 512],
            ..Default::default()
        }
    }

    async fn verify(&mut self, mut after: u64) -> Result<()> {
        self.request(3, false).await?;
        self.check_index(true).await?;
        self.check_index(false).await?;
        while after < self.tail {
            let q = Read { uid: self.tenant.stream.clone(), after, ..Default::default() };
            let page = self.streams.records(&self.key, &q).await?;
            assert_eq!(page.latest, self.tail);
            assert!(!page.records.is_empty());
            for r in page.records {
                after += 1;
                let want = self.record(after);
                assert_eq!(r.position, after);
                assert_eq!(r.headers, want.headers);
                assert_eq!(r.payload, want.payload);
            }
            assert_eq!(page.next, after);
        }
        Ok(())
    }

    // Resolve a lost reply before issuing the next operation for this tenant.
    // The failed sample is never changed to success. Both CAS and producer
    // sequence are stable across retries. An unexplained version is fatal.
    async fn reconcile(&mut self, op: usize) -> Result<()> {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            sleep(Duration::from_millis(100)).await;
            match self.request(op, true).await {
                Err(e)
                    if Instant::now() < until
                        && (e.code >= 500
                            || e.code == 429
                            || matches!(e.reason.as_str(), "Unavailable" | "Timeout")) =>
                {
                    continue;
                }
                result => return Ok(result?),
            }
        }
    }

    async fn run(
        mut self,
        start: Instant,
        seconds: u64,
        rate: u64,
        offset: usize,
        count: usize,
    ) -> Result<Value> {
        let initial = self.tail;
        let before = self.client.retry_stats();
        let end = start + Duration::from_secs(seconds);
        let mut samples = Vec::new();
        let mut failed = 0;
        let total = seconds.checked_mul(rate).ok_or("too many requests")?;
        let phase = offset as f64 / count as f64;
        let mut i = 0;
        while i < total {
            let due = start + Duration::from_secs_f64((i as f64 + phase) / rate as f64);
            sleep_until(due).await;
            let sent = Instant::now();
            // Drop expired slots, not the kind of work they would have done.
            // Otherwise a slow PATCH preferentially drops the indexed read
            // behind it and changes the workload as the server saturates.
            let slot = (start.elapsed().as_secs_f64() * rate as f64 - phase) as u64;
            if slot > i {
                i = slot;
                continue;
            }
            let op = (samples.len() + offset) % 4;
            let response = self.request(op, false).await;
            let done = Instant::now();
            let ok = response.is_ok();
            if let Err(e) = response {
                if failed == 0 {
                    eprintln!("{} op={op}: {e}", self.tenant.name);
                }
                failed += 1;
                if matches!(op, 0 | 2) {
                    self.reconcile(op).await?;
                }
            }
            samples.push((
                op,
                (due - start).as_micros(),
                (sent - due).as_micros(),
                (done - due).as_micros(),
                ok,
            ));
            i += 1;
        }
        let retries = self.client.retry_stats().since(before);
        sleep_until(end).await;
        // Thousands of clients share the deadline. Don't send a coordinated
        // burst of verification reads while the last writes are finishing.
        {
            let _permit = CHECKS.acquire().await?;
            self.verify(initial).await?;
        }
        let mut latencies: Vec<_> = samples.iter().filter(|s| s.4).map(|s| s.3).collect();
        latencies.sort_unstable();
        let rank = (latencies.len() * 99).div_ceil(100);
        let p99_us = latencies.get(rank.saturating_sub(1));
        let ack = Ack {
            object: self.last.metadata.uid,
            rv: self.last.metadata.resource_version,
            value: self.last.rest["spec"]["value"].as_u64().unwrap(),
            tail: self.tail,
        };
        Ok(json!({
            "tenant":self.tenant.name, "uid":self.tenant.uid, "stream":self.tenant.stream,
            "cell":self.tenant.cell, "rate":rate, "seconds":seconds, "ack":ack,
            "ok_per_second":latencies.len() as f64 / seconds as f64, "p99_us":p99_us,
            "skipped":total-samples.len() as u64, "failed":failed, "samples":samples,
            "retries":retries
        }))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    const USAGE: &str = "tenantbench CONFIG seed PREFIX COUNT | run SECONDS RATE [HOT_RATE [START_EPOCH]] | verify | deny | clean";
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [config, command, opts @ ..] = args.as_slice() else { return Err(USAGE.into()) };
    let config = Config::load(config)?;
    if command == "seed" {
        let client = Client::new(&config)?;
        let [prefix, count] = opts else { return Err(USAGE.into()) };
        let mut jobs = JoinSet::new();
        for i in 0..count.parse::<usize>()? {
            let admin = client.clone();
            let name = format!("{prefix}-{i}");
            let ca = std::fs::read_to_string(format!("{name}/ca.crt"))?;
            jobs.spawn(async move { seed(&admin, name, &ca).await });
            if jobs.len() >= 32 {
                println!("{}", serde_json::to_string(&jobs.join_next().await.unwrap()??)?);
            }
        }
        while let Some(job) = jobs.join_next().await {
            println!("{}", serde_json::to_string(&job??)?);
        }
        return Ok(());
    }
    let mut workers = vec![];
    let mut jobs = JoinSet::new();
    let mut tenants = vec![];
    for line in std::io::stdin().lines() {
        let t: Tenant = serde_json::from_str(&line?)?;
        if t.name.is_empty() || !t.name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err("invalid fixture name".into());
        }
        tenants.push(t);
    }
    tenants.sort_by(|a, b| a.name.cmp(&b.name));
    let count = tenants.len();
    if count == 0 {
        return Err("empty tenant manifest".into());
    }
    let unique = tenants.iter().map(|t| &t.uid).collect::<std::collections::HashSet<_>>();
    if unique.len() != count || tenants.windows(2).any(|w| w[0].name == w[1].name) {
        return Err("a tenant may have only one writer".into());
    }
    if command == "clean" {
        let api = Api::<Object>::new(&Client::new(&config)?, API, "tenontenants");
        for t in tenants {
            api.delete("", &t.name, &t.uid, "").await?;
        }
        return Ok(());
    }
    if config.servers.is_empty() || command == "deny" && count < 2 {
        return Err(USAGE.into());
    }
    let connect = |t: &Tenant| {
        Client::new(&Config {
            cert: format!("{}/user.crt", t.name),
            key: format!("{}/user.key", t.name),
            connections: 1,
            ..config.clone()
        })
    };
    if command == "deny" {
        for (i, t) in tenants.iter().enumerate() {
            let other = connect(&tenants[(i + 1) % count])?.tenant(&t.uid);
            let obj = Api::<Object>::new(&other, VERSION, "items");
            assert_eq!(obj.get(NS, "item").await.unwrap_err().code, 403);
            let streams = Api::<Object>::new(&other, API, "tenonstreams");
            let read = Read { uid: t.stream.clone(), limit: 1, ..Default::default() };
            let key = (NS.into(), "log".into());
            assert_eq!(streams.records(&key, &read).await.unwrap_err().code, 403);
        }
        return Ok(());
    }
    for t in tenants {
        let c = connect(&t)?;
        let verify = command == "verify";
        jobs.spawn(async move {
            let mut w = Worker::new(&c, t).await?;
            if verify {
                w.verify(0).await?;
            }
            Result::Ok(w)
        });
        if jobs.len() >= SETUP_PARALLELISM {
            workers.push(jobs.join_next().await.unwrap()??);
        }
    }
    while let Some(job) = jobs.join_next().await {
        workers.push(job??);
    }
    if command == "verify" {
        return Ok(());
    }
    workers.sort_by(|a, b| a.tenant.name.cmp(&b.tenant.name));
    if command != "run" || !(2..=4).contains(&opts.len()) {
        return Err(USAGE.into());
    }
    let seconds = opts[0].parse::<u64>()?;
    let rate = opts[1].parse::<u64>()?;
    let hot = opts.get(2).map(|s| s.parse::<u64>()).transpose()?.unwrap_or(rate);
    if seconds == 0 || rate == 0 || hot == 0 {
        return Err(USAGE.into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let wait = match opts.get(3) {
        Some(s) => Duration::from_secs(s.parse()?).checked_sub(now).ok_or("missed start")?,
        None => Duration::from_secs(1),
    };
    let start = Instant::now() + wait;
    let mut runs = JoinSet::new();
    for (i, w) in workers.into_iter().enumerate() {
        runs.spawn(w.run(start, seconds, if i % 100 == 0 { hot } else { rate }, i, count));
    }
    let mut errors = 0;
    while let Some(job) = runs.join_next().await {
        let result = job??;
        errors += result["failed"].as_u64().unwrap();
        println!("{result}");
    }
    if errors > 0 {
        return Err(format!("{errors} requests failed").into());
    }
    Ok(())
}
