//! Optional loopback Prometheus exporter. Only static names and labels enter the event tables.
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::{self, BufRead, BufReader, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

static ENABLED: AtomicBool = AtomicBool::new(false);
type Key = (&'static str, &'static str);
static COUNTERS: Mutex<BTreeMap<Key, u64>> = Mutex::new(BTreeMap::new());
static TIMES: Mutex<BTreeMap<Key, Histogram>> = Mutex::new(BTreeMap::new());

// Each controller group publishes its own latest sample. Drop it on lease loss or cancellation.
static WORK: Mutex<BTreeMap<u64, (Instant, Work)>> = Mutex::new(BTreeMap::new());

#[derive(Default)]
pub struct Work {
    pub queued: usize,
    pub ready: usize,
    pub busy: u64,
    pub running: usize,
    pub oldest: f64,
    pub failures: usize,
    pub shards: usize,
}

pub struct Worker(u64);

pub fn worker() -> Option<Worker> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    enabled().then(|| Worker(NEXT.fetch_add(1, Relaxed)))
}

impl Worker {
    pub fn update(&self, sample: Work) {
        WORK.lock()
            .unwrap()
            .insert(self.0, (Instant::now(), sample));
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        WORK.lock().unwrap().remove(&self.0);
    }
}

/// A member heartbeat and a scrape must agree on what constitutes runnable work.
pub fn workload() -> (Work, usize, f64) {
    let mut total = Work::default();
    let work = WORK.lock().unwrap();
    let mut age = 0f64;
    for (at, w) in work.values() {
        age = age.max(at.elapsed().as_secs_f64());
        total.queued += w.queued;
        total.ready += w.ready;
        total.busy |= w.busy;
        total.running += w.running;
        total.oldest = total.oldest.max(w.oldest);
        total.failures += w.failures;
        total.shards += w.shards;
    }
    (total, work.len(), age)
}

pub fn controllers(out: &mut String) {
    let (total, groups, age) = workload();
    gauge(out, "mortise_controller_groups", groups);
    gauge(out, "mortise_worker_sample_age_seconds", age);
    gauge(out, "mortise_ready_keys", total.ready);
    gauge(out, "mortise_busy_shards", total.busy.count_ones());
    gauge(out, "mortise_queue_depth", total.queued);
    gauge(out, "mortise_active_reconciles", total.running);
    gauge(out, "mortise_queue_oldest_age_seconds", total.oldest);
    gauge(out, "mortise_failing_keys", total.failures);
    gauge(out, "mortise_controller_shards", total.shards);
}

pub fn enabled() -> bool {
    ENABLED.load(Relaxed)
}

/// Native reporters can collect measurements independently of the HTTP listener.
pub fn enable() {
    ENABLED.store(true, Relaxed);
}

pub fn add(name: &'static str, labels: &'static str, n: u64) {
    if enabled() {
        *COUNTERS.lock().unwrap().entry((name, labels)).or_default() += n;
    }
}

// Include the exact warm-start budgets. Store disjoint bins; accumulate only on scrape.
const BOUNDS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1., 1.5,
    2.5, 5., 10., 30., 60., 300.,
];

#[derive(Clone, Default)]
struct Histogram {
    bins: [u64; BOUNDS.len() + 1],
    sum: f64,
}

pub fn register_time(name: &'static str, labels: &'static str) {
    TIMES.lock().unwrap().entry((name, labels)).or_default();
}

pub fn observe(name: &'static str, labels: &'static str, elapsed: Duration) {
    if enabled() {
        let seconds = elapsed.as_secs_f64();
        let mut times = TIMES.lock().unwrap();
        let h = times.entry((name, labels)).or_default();
        h.bins[BOUNDS.partition_point(|&b| b < seconds)] += 1;
        h.sum += seconds;
    }
}

pub fn header(out: &mut String, name: &str, kind: &str) {
    writeln!(
        out,
        "# HELP {name} {}.\n# TYPE {name} {kind}",
        name.replace('_', " ")
    )
    .unwrap();
}

pub fn gauge(out: &mut String, name: &str, value: impl std::fmt::Display) {
    header(out, name, "gauge");
    writeln!(out, "{name} {value}").unwrap();
}

pub fn histogram(
    out: &mut String,
    name: &str,
    labels: &str,
    bounds: &[f64],
    bins: &[u64],
    sum: f64,
) {
    let comma = if labels.is_empty() { "" } else { "," };
    let mut count = 0;
    for (i, bin) in bins.iter().enumerate() {
        count += bin;
        let le = bounds.get(i).map_or_else(|| "+Inf".into(), f64::to_string);
        writeln!(out, "{name}_bucket{{{labels}{comma}le=\"{le}\"}} {count}").unwrap();
    }
    writeln!(
        out,
        "{name}_sum{{{labels}}} {sum}\n{name}_count{{{labels}}} {count}"
    )
    .unwrap();
}

fn events(out: &mut String) {
    let counters = COUNTERS.lock().unwrap().clone();
    let times = TIMES.lock().unwrap().clone();
    let mut last = "";
    for ((name, labels), value) in counters {
        if name != last {
            header(out, name, "counter");
            last = name;
        }
        writeln!(out, "{name}{{{labels}}} {value}").unwrap();
    }
    for ((name, labels), h) in times {
        if name != last {
            header(out, name, "histogram");
            last = name;
        }
        histogram(out, name, labels, BOUNDS, &h.bins, h.sum);
    }
}

/// One bounded request at a time, off the application runtime. Azure releases
/// replace the executables at these paths without changing the systemd units.
pub fn serve(collect: impl Fn(&mut String) + Send + 'static) -> io::Result<()> {
    let port = match std::env::var("BLIP_METRICS_PORT") {
        Ok(port) => port.parse::<u16>().map_err(io::Error::other)?,
        Err(_) => match std::env::args_os()
            .next()
            .as_deref()
            .and_then(|s| s.to_str())
        {
            Some("/opt/tenon/active/tenon-node") => 9411,
            Some("/opt/tenon/active/tenon-coordinator") => 9412,
            Some("/opt/tenon/active/mortise") => 9413,
            Some("/opt/tenon/active/blip") => 9414,
            _ => return Ok(()),
        },
    };
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("metrics listener on 127.0.0.1:{port}: {e}");
            return Ok(());
        }
    };
    enable();
    std::thread::Builder::new().name("metrics".into()).spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let timeout = Some(Duration::from_secs(2));
            if stream.set_read_timeout(timeout).is_err() || stream.set_write_timeout(timeout).is_err() {
                continue;
            }
            let mut reader = BufReader::new(&stream);
            let mut buf = Vec::new();
            let mut valid = false;
            while let Ok(data) = reader.fill_buf() {
                if data.is_empty() || buf.len() + data.len() > 8192 { break }
                buf.extend_from_slice(data);
                if buf.ends_with(b"\r\n\r\n") {
                    valid = buf.starts_with(b"GET /metrics HTTP/1.");
                    break;
                }
                let len = data.len();
                reader.consume(len);
            }
            if !valid {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
                continue;
            }
            let mut out = String::new();
            events(&mut out);
            collect(&mut out);
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
        }
    })?;
    Ok(())
}
