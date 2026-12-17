//! The elected platform scheduler owns lifecycle observations. Never export Lua strings as labels.
use mlua::{Lua, Result, Table};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::time::Duration;
use tenon_client::metrics::{self, add, observe};

const START: &str = "blip_sandbox_startup_duration_seconds";
const STAGES: [&str; 3] = [
    "stage=\"allocation\"",
    "stage=\"userspace\"",
    "stage=\"acp\"",
];
const PHASES: [&str; 6] = [
    "Pending", "Offered", "Ready", "Failed", "Closing", "Unknown",
];
const GAUGES: [&str; 18] = [
    "active",
    "deferred",
    "sleepers",
    "running",
    "workers",
    "shards",
    "waiting",
    "synced",
    "arrivals",
    "departures",
    "parked",
    "claimed",
    "backlog",
    "healthy",
    "claimed_cpus",
    "claimed_memory_mib",
    "hosts",
    "pools",
];

#[derive(Default)]
struct Sample {
    home: u32,
    gauges: [u64; GAUGES.len()],
    cells: BTreeMap<u32, [u64; PHASES.len()]>,
    timestamp: f64,
}

static SAMPLES: Mutex<BTreeMap<u32, Sample>> = Mutex::new(BTreeMap::new());
static REPLICAS: Mutex<Option<[u64; 4]>> = Mutex::new(None);

pub(super) struct Replicas;
impl Drop for Replicas {
    fn drop(&mut self) {
        *REPLICAS.lock().unwrap() = None;
    }
}

pub(super) fn replicas(lua: &Lua, name: &str) -> Result<Option<Replicas>> {
    if !metrics::enabled() || name != "mortise-replicas" {
        return Ok(None);
    }
    lua.globals().set(
        "replica_sample",
        lua.create_function(|_, (counts, synced): ([u64; 4], bool)| {
            *REPLICAS.lock().unwrap() = synced.then_some(counts);
            Ok(())
        })?,
    )?;
    Ok(Some(Replicas))
}

pub(super) struct Shard(u32);
impl Drop for Shard {
    fn drop(&mut self) {
        SAMPLES.lock().unwrap().remove(&self.0);
    }
}

pub fn member_state(limit: u64, retries: tenon_client::RetryStats) -> Value {
    let (w, groups, age) = metrics::workload();
    // An array replaces the whole set on renewal, including after a shard handoff.
    let schedulers: Vec<_> = SAMPLES
        .lock()
        .unwrap()
        .iter()
        .map(|(shard, s)| {
            let mut v = serde_json::json!({"shard": shard, "home": s.home, "at": s.timestamp});
            for (name, n) in GAUGES.iter().zip(s.gauges) {
                v[*name] = n.into();
            }
            v
        })
        .collect();
    serde_json::json!({"work": {
        "running": w.running, "limit": limit, "ready": w.ready, "oldest": w.oldest,
        "busy": [w.busy as u32, (w.busy >> 32) as u32], "groups": groups, "age": age,
        "failures": w.failures, "waitMs": retries.wait_ms
    }, "schedulers": schedulers})
}

pub fn metrics(out: &mut String) {
    metrics::controllers(out);
    if let Some([desired, ready, throttled, queued]) = *REPLICAS.lock().unwrap() {
        metrics::gauge(out, "mortise_guest_replicas_desired", desired);
        metrics::gauge(out, "mortise_guest_replicas_ready", ready);
        metrics::gauge(out, "mortise_guest_replicas_throttled", throttled);
        metrics::gauge(out, "mortise_guest_ready_keys", queued);
    }
    let samples = SAMPLES.lock().unwrap();
    for (i, field) in GAUGES.iter().enumerate() {
        let name = format!("blip_scheduler_{field}");
        metrics::header(out, &name, "gauge");
        for (shard, s) in samples.iter() {
            if i < 10 || *shard == 0 {
                writeln!(out, "{name}{{shard=\"{shard}\"}} {}", s.gauges[i]).unwrap();
            }
        }
    }
    metrics::header(out, "blip_scheduler_sample_timestamp_seconds", "gauge");
    metrics::header(out, "blip_sandbox_phase_count", "gauge");
    for (shard, s) in samples.iter() {
        writeln!(
            out,
            "blip_scheduler_sample_timestamp_seconds{{shard=\"{shard}\"}} {}",
            s.timestamp
        )
        .unwrap();
        for (cell, counts) in &s.cells {
            for (phase, count) in PHASES.iter().zip(counts) {
                writeln!(out, "blip_sandbox_phase_count{{shard=\"{shard}\",cell=\"{cell}\",phase=\"{phase}\"}} {count}").unwrap();
            }
        }
    }
}

pub(super) fn install(
    lua: &Lua,
    name: &str,
    settings: &Map<String, Value>,
    home: u32,
) -> Result<Option<Shard>> {
    let shard = settings.get("shard").and_then(Value::as_u64).unwrap_or(0);
    if !metrics::enabled()
        || shard >= 64
        || !(shard == 0 && name == "blip-scheduler" || name == format!("blip-scheduler-{shard}"))
    {
        return Ok(None);
    }
    let shard = shard as u32;
    add("blip_sandbox_requests_total", "", 0);
    add("blip_sandbox_incomplete_total", "", 0);
    for labels in STAGES {
        metrics::register_time(START, labels);
    }
    metrics::register_time("blip_sandbox_shutdown_duration_seconds", "");
    metrics::register_time("blip_scheduler_placement_duration_seconds", "");
    lua.globals().set(
        "scheduler_event",
        lua.create_function(
            |_, (event, seconds, reason): (String, Option<f64>, Option<String>)| {
                let elapsed =
                    Duration::try_from_secs_f64(seconds.unwrap_or_default()).unwrap_or_default();
                match event.as_str() {
                    "requested" => add("blip_sandbox_requests_total", "", 1),
                    "allocation" => observe(START, STAGES[0], elapsed),
                    "userspace" => observe(START, STAGES[1], elapsed),
                    "acp" => observe(START, STAGES[2], elapsed),
                    "shutdown" => observe("blip_sandbox_shutdown_duration_seconds", "", elapsed),
                    "incomplete" => add("blip_sandbox_incomplete_total", "", 1),
                    "failed" => add(
                        "blip_sandbox_failures_total",
                        match reason.as_deref() {
                            Some("ClassUnavailable" | "ImageUnavailable") => {
                                "reason=\"unavailable\""
                            }
                            Some("InvalidSource" | "InvalidDisk" | "InvalidSaveName") => {
                                "reason=\"invalid\""
                            }
                            Some("RunnerLost") => "reason=\"runner_lost\"",
                            Some("PlacementLost") => "reason=\"placement_lost\"",
                            Some("TranscriptFull" | "TranscriptUnavailable") => {
                                "reason=\"transcript\""
                            }
                            _ => "reason=\"other\"",
                        },
                        1,
                    ),
                    "attempt" => {
                        observe("blip_scheduler_placement_duration_seconds", "", elapsed);
                        add(
                            "blip_scheduler_attempts_total",
                            match reason.as_deref() {
                                Some("pending") => "result=\"capacity\"",
                                Some("wait") => "result=\"wait\"",
                                Some("conflict" | "now") => "result=\"retry\"",
                                Some("watch") => "result=\"watch\"",
                                _ => "result=\"done\"",
                            },
                            1,
                        );
                    }
                    _ => (),
                }
                Ok(())
            },
        )?,
    )?;
    lua.globals().set(
        "scheduler_sample",
        lua.create_function(move |_, (gauges, cells): (Table, Table)| {
            let mut sample = Sample {
                home,
                timestamp: crate::lua::unix(),
                ..Sample::default()
            };
            for (n, field) in sample.gauges.iter_mut().zip(GAUGES) {
                *n = gauges.get::<Option<u64>>(field)?.unwrap_or_default();
            }
            for pair in cells.pairs::<u32, Table>() {
                let (cell, phases) = pair?;
                let counts = sample.cells.entry(cell).or_default();
                for (n, phase) in counts.iter_mut().zip(PHASES) {
                    *n = phases.get::<Option<u64>>(phase)?.unwrap_or_default();
                }
            }
            SAMPLES.lock().unwrap().insert(shard, sample);
            Ok(())
        })?,
    )?;
    Ok(Some(Shard(shard)))
}
