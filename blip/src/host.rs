//! Host inventory, registration and lease renewal.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::{Api, Client, Informer, Key, MERGE_PATCH, Meta, Resource, Result, SHARD};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout_at};

use crate::{API_VERSION, NODE, nvme, pool};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Host {
    pub api_version: String,
    pub kind: String,
    pub metadata: Meta,
    pub spec: HostSpec,
    pub status: Value,
}

impl Resource for Host {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct HostSpec {
    pub underlays: Vec<Underlay>,
    /// The host's address on the WireGuard overlay.
    pub address: String,
}

/// A network the host is on, and the WireGuard endpoint other hosts on it can dial.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Underlay {
    pub name: String,
    pub endpoint: String,
    /// Dedicated NVMe address when the kernel and WireGuard use different networks.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub storage_address: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StoragePath {
    Rdma {
        source: Ipv4Addr,
        target: Ipv4Addr,
    },
    Tcp {
        source: Option<Ipv4Addr>,
        target: Ipv4Addr,
    },
}

/// Keep the local address on TCP fallback too. Only an addressless client
/// underlay delegates source selection to the kernel, and only for TCP.
pub fn endpoint(a: &Host, b: &Host, rdma: &str) -> Option<Vec<StoragePath>> {
    let ip = |u: &Underlay| {
        let ip = if u.storage_address.is_empty() {
            *u.endpoint.parse::<SocketAddrV4>().ok()?.ip()
        } else {
            u.storage_address.parse().ok()?
        };
        (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()).then_some(ip)
    };
    let mut paths = vec![];
    let mut preferred = 0;
    for u in &a.spec.underlays {
        if u.name.is_empty() {
            continue;
        }
        let source = ip(u);
        if !u.storage_address.is_empty() && source.is_none() {
            continue;
        }
        for target in b
            .spec
            .underlays
            .iter()
            // Never fall back to a WireGuard-only peer during partial rollout.
            .filter(|v| {
                v.name == u.name && v.storage_address.is_empty() == u.storage_address.is_empty()
            })
            .filter_map(ip)
        {
            // Only same-kernel peers (including the smoke tests) share loopback.
            if target.is_loopback() != source.is_some_and(|ip| ip.is_loopback())
                || (!target.is_loopback() && a.spec.underlays.iter().any(|v| ip(v) == Some(target)))
            {
                continue;
            }
            let tcp = StoragePath::Tcp { source, target };
            if !paths.contains(&tcp) {
                paths.push(tcp);
            }
            if u.name == rdma
                && b.status["storage"]["rdmaUnderlay"] == rdma
                && let Some(source) = source
                && !target.is_loopback()
            {
                let path = StoragePath::Rdma { source, target };
                if !paths.contains(&path) {
                    paths.insert(preferred, path);
                    preferred += 1;
                }
            }
        }
    }
    (!paths.is_empty()).then_some(paths)
}

#[derive(Clone)]
pub struct Local {
    pub hosts: Arc<Informer<Host>>,
    pub key: Key,
}

impl Local {
    // Capture before inspecting the runtime. A reconcile spanning a rejoin must
    // never certify the old observation with the new session ID.
    pub fn session(&self) -> Value {
        self.registration().unwrap_or_default()
    }

    fn registration(&self) -> Option<Value> {
        let agent = AGENT.get()?;
        let h = self.hosts.get(&self.key)?;
        // A replacement owns the registration while still synchronizing. The
        // session left on a non-ready Host can belong to its predecessor.
        (h.status["agent"] == agent.id).then(|| {
            if h.status["ready"] == true {
                h.status["session"].clone()
            } else {
                Value::Null
            }
        })
    }

    pub fn changes(self) -> impl FnMut(&Key) -> bool {
        session_changes(self.key.clone(), move || self.registration())
    }
}

// Sample before workers start: the initial workload list covers this state.
// Registration can precede the session, so distinguish it from no owner.
fn session_changes(local: Key, read: impl Fn() -> Option<Value>) -> impl FnMut(&Key) -> bool {
    let mut last = read();
    move |key| {
        if *key != local {
            return false;
        }
        let next = read();
        let changed = last != next;
        last = next;
        changed
    }
}

pub async fn run(
    client: Client,
    node: String,
    heartbeat: Duration,
    mut status: Value,
    bin: Option<String>,
    mut startup: watch::Receiver<Option<&'static str>>,
) {
    let version = bin.and_then(|bin| Command::new(bin).arg("--version").output().ok());
    let version = version.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    status["info"] = json!({
        "arch": std::env::consts::ARCH,
        "kernel": fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim(),
        "cloudHypervisor": version.unwrap_or_default(),
        "blip": env!("CARGO_PKG_VERSION"),
    });
    let changed = Arc::new(Notify::new());
    tokio::spawn(udev(changed.clone()));
    let mut renew = Instant::now();
    loop {
        // A member read can stall in the kernel. Keep one scan in flight,
        // withdrawing stale free disks without losing the whole host's lease.
        let mut scan = tokio::task::spawn_blocking(devices);
        let waiting = loop {
            let done = inventory(&mut scan, renew + heartbeat / 4, &mut status).await;
            let due = renew <= Instant::now();
            let waiting = *startup.borrow();
            if let Err(e) = report(&client, &node, &status, due.then_some(heartbeat), waiting).await
            {
                eprintln!("blip: host {node}: {e}");
                if displaced() {
                    return;
                }
            }
            if due {
                renew = Instant::now() + jitter(heartbeat);
            }
            if done {
                break waiting;
            }
        };
        tokio::select! {
            _ = sleep_until(renew) => {}
            // A fast startup needn't cost another heartbeat before placement.
            Ok(_) = startup.wait_for(Option::is_none), if waiting.is_some() => renew = Instant::now(),
            // Coalesce the burst of events a new or changed disk brings.
            _ = async {
                changed.notified().await;
                sleep(Duration::from_secs(1)).await;
            } => {}
        }
    }
}

async fn inventory(
    scan: &mut tokio::task::JoinHandle<Vec<Value>>,
    deadline: Instant,
    status: &mut Value,
) -> bool {
    let result = timeout_at(deadline, scan).await;
    let done = result.is_ok();
    status["blockDevices"] = Value::Array(result.ok().and_then(Result::ok).unwrap_or_default());
    done
}

/// Wakes `changed` on every block device event, until udevadm exits.
async fn udev(changed: Arc<Notify>) {
    let child = tokio::process::Command::new("udevadm")
        .args(["monitor", "--udev", "--subsystem-match=block"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn();
    if let Ok(mut child) = child
        && let Some(out) = child.stdout.take()
    {
        let mut lines = BufReader::new(out).lines();
        while let Ok(Some(_)) = lines.next_line().await {
            changed.notify_one();
        }
    }
    eprintln!("blip: udevadm monitor exited; checking disks every heartbeat");
}

/// The host's disks: the /sys/block entries backed by a device, which leaves out loop, dm and
/// ram devices. A disk is free if neither it nor a partition is used or holds any data.
fn devices() -> Vec<Value> {
    // The most stable link to each disk: a WWN, an NVMe EUI, then any other ID.
    let mut links = vec![];
    for e in fs::read_dir("/dev/disk/by-id")
        .into_iter()
        .flatten()
        .flatten()
    {
        let id = e.file_name().to_string_lossy().into_owned();
        if let Ok(target) = fs::read_link(e.path())
            && let Some(name) = target.file_name()
        {
            let rank = [id.starts_with("wwn-"), id.starts_with("nvme-eui.")];
            links.push((name.to_string_lossy().into_owned(), rank.map(|r| !r), id));
        }
    }
    links.sort();
    let mut ids = BTreeMap::new();
    for (name, _, id) in links {
        ids.entry(name).or_insert(id);
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounts: HashSet<&str> = mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(2))
        .collect();
    let mut names: Vec<_> = (fs::read_dir("/sys/block").into_iter().flatten().flatten())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut out = vec![];
    for name in names {
        let sys = Path::new("/sys/block").join(&name);
        let read = |f: &str| fs::read_to_string(sys.join(f)).unwrap_or_default();
        let size = read("size").trim().parse::<u64>().unwrap_or(0) << 9;
        if !sys.join("device").exists() || size == 0 {
            continue;
        }
        // Opening an empty removable drive can stall the inventory of all
        // fixed disks. Neither removable media nor incoming Snapshot exports
        // are candidates for a pool.
        if read("removable").trim() == "1" || read("device/subsysnqn").starts_with(nvme::NQN) {
            continue;
        }
        let mut parts = vec![sys.clone()];
        parts.extend(
            (fs::read_dir(&sys).into_iter().flatten().flatten())
                .map(|e| e.path())
                .filter(|p| p.join("partition").exists()),
        );
        let holders: Vec<_> = (parts.iter())
            .flat_map(|p| {
                fs::read_dir(p.join("holders"))
                    .into_iter()
                    .flatten()
                    .flatten()
            })
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let dev = format!("/dev/{name}");
        let owner = pool::owner(&dev);
        let usage = if owner.is_err() {
            // blkid exit 2 alone cannot distinguish unreadable from blank.
            "unreadable".into()
        } else if let Ok(Some(pool)) = owner {
            format!("diskPool {pool}")
        } else if (parts.iter()).any(|p| {
            let n = fs::read_to_string(p.join("dev")).unwrap_or_default();
            mounts.contains(n.trim())
        }) {
            "mounted".into()
        } else if !holders.is_empty() {
            format!("held by {}", holders.join(" "))
        } else {
            blkid(&dev)
        };
        let serial = Some(read("device/serial")).filter(|s| !s.trim().is_empty());
        out.push(json!({
            "name": name,
            "path": ids.get(&name).map_or(dev, |id| format!("/dev/disk/by-id/{id}")),
            "sizeBytes": size,
            "rotational": read("queue/rotational").trim() == "1",
            "model": read("device/model").trim(),
            "serial": serial.unwrap_or_else(|| read("wwid")).trim(),
            "free": usage.is_empty(),
            "usage": usage,
        }));
    }
    out
}

/// The type of filesystem or partition table `blkid` finds on `dev`, or "" if it is blank.
fn blkid(dev: &str) -> String {
    let Ok(o) = Command::new("blkid")
        .args(["-p", "-o", "export", dev])
        .output()
    else {
        return "unknown".into();
    };
    if o.status.code() == Some(2) {
        return String::new();
    }
    let out = String::from_utf8_lossy(&o.stdout);
    let mut types = out.lines().filter_map(|l| l.split_once('='));
    let kind = types.find(|(k, _)| *k == "TYPE" || *k == "PTTYPE");
    kind.map_or("unknown", |(_, v)| v).to_string()
}

const KEEPALIVE_VERSION: &str = "coordination.tenon.io/v1alpha1";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Obj {
    api_version: String,
    kind: String,
    metadata: Meta,
    #[serde(skip_serializing_if = "Value::is_null")]
    spec: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    status: Value,
}

impl Resource for Obj {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

// A network failure is not evidence of takeover, but once ownership is lost
// every runtime loop must stay fenced.
static AGENT: OnceLock<Agent> = OnceLock::new();

pub fn displaced() -> bool {
    AGENT
        .get()
        .is_some_and(|a| a.replaced.load(Ordering::Relaxed))
}

/// Disk changes between heartbeats update the host without renewing the lease.
async fn report(
    client: &Client,
    node: &str,
    status: &Value,
    heartbeat: Option<Duration>,
    waiting: Option<&str>,
) -> Result<()> {
    // Each daemon reports one node for its lifetime. Remember the owner we started
    // replacing, so a paused daemon can't take ownership back from its successor.
    if let Some(agent) = AGENT.get() {
        agent.ensure_active()?;
    } else if heartbeat.is_none() {
        return Ok(());
    }
    let hosts = Api::new(client, API_VERSION, "bliphosts");
    let keepalives = Api::new(client, KEEPALIVE_VERSION, "keepalives");
    // Read the lease before checking ownership. If a successor renews after
    // this read, our conditional write cannot overwrite its heartbeat.
    let mut previous = if heartbeat.is_some() {
        current(&keepalives, node).await?
    } else {
        None
    };
    let host = current(&hosts, node).await?;
    let owner = host.as_ref().and_then(|h| h.status["agent"].as_str());
    // Inventory-only updates cannot establish ownership without a lease read.
    if heartbeat.is_none() && owner.is_none() {
        return Ok(());
    }
    if owner.is_none() && previous.is_none() && AGENT.get().is_some() {
        // A lease may have appeared before the host disappeared.
        previous = current(&keepalives, node).await?;
    }
    if previous
        .as_ref()
        .is_some_and(|k| k.metadata.labels.get(NODE).map(String::as_str) != Some(node))
    {
        return Err(conflict("keepalive belongs to another node"));
    }
    let holder = previous
        .as_ref()
        .and_then(|k| k.spec["state"]["agent"].as_str());
    let agent = AGENT.get_or_init(|| Agent::new(owner, holder));
    agent.check(owner, holder)?;
    if heartbeat.is_none() && owner != Some(&agent.id) {
        return Ok(());
    }
    let current = host.as_ref().map_or(&Value::Null, |h| &h.status);
    let lost = heartbeat.is_some() && holder != Some(&agent.id);
    let report = agent.report_status(current, status, lost);
    let host_key = (String::new(), node.into());
    let host = match (report, owner) {
        (Some(report), None) => {
            // A successor may have registered, renewed and lost its Host
            // since our lease read. Check absence as well as a surviving RV.
            let mut tx = client.begin();
            let rv = previous
                .as_ref()
                .map_or("0", |k| k.metadata.resource_version.as_str());
            tx.expect(&keepalives, &host_key, rv)?;
            let body = json!({"status": report});
            if let Some(h) = &host {
                tx.expect(&hosts, &host_key, &h.metadata.resource_version)?;
                tx.patch(&hosts, &host_key, body)?;
            } else {
                let shard = previous.as_ref().and_then(|k| k.metadata.labels.get(SHARD));
                tx.create(&hosts, &new_obj(node, shard, body))?;
            }
            tx.commit().await?;
            // Commit returns no body. Don't renew against a replacement.
            let recovered = hosts.get("", node).await?;
            agent.validate_recovery(host.as_ref(), &recovered)?;
            recovered
        }
        (Some(report), _) => {
            let body = json!({"metadata":{"resourceVersion":host.unwrap().metadata.resource_version}, "status":report});
            hosts.patch("", node, MERGE_PATCH, &body).await?
        }
        (None, _) => host.unwrap(),
    };
    if let Some(beat) = heartbeat {
        let t = elapsed();
        let stamp = timestamp(t);
        let state = lease_state(
            &host.metadata.uid,
            &agent.id,
            previous.as_ref().filter(|_| !lost),
            t,
            &stamp,
            waiting,
        );
        let body = json!({"spec": {"holder": node, "renewTime": stamp, "durationSeconds": 4 * beat.as_secs(),
            "state": state}});
        // A deleted or displaced Host must not leave a fresh heartbeat behind.
        let mut tx = client.begin();
        tx.expect(&hosts, &host_key, &host.metadata.resource_version)?;
        if let Some(k) = previous {
            tx.expect(&keepalives, &host_key, &k.metadata.resource_version)?;
            tx.patch(&keepalives, &host_key, body)?;
        } else {
            let shard = host.metadata.labels.get(SHARD);
            tx.create(&keepalives, &new_obj(node, shard, body))?;
        }
        tx.commit().await?;
        agent.established.store(true, Ordering::Relaxed);
    }
    Ok(())
}

fn lease_state(
    uid: &str,
    agent: &str,
    previous: Option<&Obj>,
    t: Duration,
    stamp: &str,
    waiting: Option<&str>,
) -> Value {
    // Only operational heartbeats can extend a ready interval. A merge patch
    // from an older agent may retain startup, so bind it to this process.
    let interval = previous
        .filter(|k| k.spec["state"]["startup"].is_null())
        .and_then(|k| active_interval(&k.spec, t))
        .unwrap_or(stamp);
    json!({"hostUID": uid, "agent": agent, "interval": interval,
        "startup": waiting.map(|resource| json!({"agent": agent, "resource": resource}))})
}

/// Vary the heartbeat interval by up to 10%.
fn jitter(heartbeat: Duration) -> Duration {
    let jitter = 0.9 + (RandomState::new().hash_one(0) % 1000) as f64 / 5000.0;
    heartbeat.mul_f64(jitter)
}

fn stale(host: &Value, status: &Value) -> bool {
    let mut mine = status.as_object().into_iter().flatten();
    mine.any(|(k, v)| host[k] != *v)
}

struct Agent {
    id: String,
    predecessor: Option<String>,
    previous_holder: Option<String>,
    established: AtomicBool,
    replaced: AtomicBool,
}

impl Agent {
    fn report_status(&self, current: &Value, status: &Value, lost: bool) -> Option<Value> {
        let owned = current["agent"] == self.id;
        // Never publish new inventory under the preceding ready interval. The
        // lease write can fail, and Mortise may not reconcile immediately.
        let withdraw = (!owned || lost) && current["ready"] == true;
        if owned && !withdraw && !stale(current, status) {
            return None;
        }
        let mut report = status.clone();
        // Null clears a former compute host's capacity in a merge patch,
        // but is not a valid capacity on initial storage-only registration.
        if current["capacity"].is_null() && report["capacity"].is_null() {
            report.as_object_mut().unwrap().remove("capacity");
        }
        report["agent"] = json!(self.id);
        if withdraw {
            report["ready"] = json!(false);
            report["readyTime"] = json!(now());
        }
        Some(report)
    }

    fn new(owner: Option<&str>, holder: Option<&str>) -> Self {
        Self {
            id: format!("{:016x}", RandomState::new().hash_one(0)),
            predecessor: owner.map(String::from),
            // A restart can interrupt the preceding takeover between writes.
            previous_holder: holder.map(String::from),
            established: AtomicBool::new(false),
            replaced: AtomicBool::new(false),
        }
    }

    fn check(&self, owner: Option<&str>, holder: Option<&str>) -> Result<()> {
        // During takeover the Host can be ours while the lease still names
        // our predecessor. After a successful heartbeat either record can
        // prove displacement, even if the other was restored from stale state.
        let id = owner.or(holder);
        let displaced = if self.established.load(Ordering::Relaxed) {
            id != Some(self.id.as_str()) || holder.is_some_and(|h| h != self.id)
        } else {
            [owner, holder].into_iter().flatten().any(|i| {
                i != self.id
                    && Some(i) != self.predecessor.as_deref()
                    && Some(i) != self.previous_holder.as_deref()
            })
        };
        if displaced {
            self.replaced.store(true, Ordering::Relaxed);
        }
        self.ensure_active()
    }

    fn validate_recovery(&self, previous: Option<&Obj>, host: &Obj) -> Result<()> {
        let owner = host.status["agent"]
            .as_str()
            .ok_or_else(|| conflict("host lost ownership during recovery"))?;
        self.check(Some(owner), None)?;
        if !host.metadata.deletion_timestamp.is_empty()
            || host.metadata.uid.is_empty()
            || previous.is_some_and(|h| h.metadata.uid != host.metadata.uid)
            || owner != self.id
        {
            return Err(conflict("host changed during recovery"));
        }
        Ok(())
    }

    fn ensure_active(&self) -> Result<()> {
        if self.replaced.load(Ordering::Relaxed) {
            return Err(conflict("another agent has taken over this host"));
        }
        Ok(())
    }
}

fn conflict(message: &str) -> tenon_client::Error {
    tenon_client::Error {
        code: 409,
        reason: "Conflict".into(),
        message: message.into(),
        ..Default::default()
    }
}

async fn current(api: &Api<Obj>, name: &str) -> Result<Option<Obj>> {
    match api.get("", name).await {
        Ok(o) if !o.metadata.deletion_timestamp.is_empty() => Err(conflict("object is deleting")),
        Ok(o) => Ok(Some(o)),
        // A missing object has no label for the node's role. An unreadable
        // object permits only a create attempt, never a patch to that key.
        Err(e) if e.code == 403 || e.code == 404 => Ok(None),
        Err(e) => Err(e),
    }
}

fn new_obj(node: &str, shard: Option<&String>, mut body: Value) -> Obj {
    let (version, kind) = if body.get("spec").is_some() {
        (KEEPALIVE_VERSION, "Keepalive")
    } else {
        (API_VERSION, "BlipHost")
    };
    let mut obj = Obj {
        api_version: version.into(),
        kind: kind.into(),
        spec: body["spec"].take(),
        status: body["status"].take(),
        ..Default::default()
    };
    obj.metadata.name = node.into();
    obj.metadata.labels.insert(NODE.into(), node.into());
    if let Some(shard) = shard {
        obj.metadata.labels.insert(SHARD.into(), shard.clone());
    }
    obj
}

// Compare our fixed-width UTC stamps against the last committed renewal, not
// the last attempt. Mortise may miss the entire gap and several renewals.
fn active_interval(spec: &Value, t: Duration) -> Option<&str> {
    let duration = Duration::from_secs(spec["durationSeconds"].as_u64()?);
    if spec["renewTime"].as_str()? <= timestamp(t.saturating_sub(duration)).as_str() {
        return None;
    }
    spec["state"]["interval"].as_str()
}

fn elapsed() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

pub(crate) fn now() -> String {
    timestamp(elapsed())
}

fn timestamp(t: Duration) -> String {
    let mut stamp = rfc3339(t.as_secs());
    stamp.pop();
    format!("{stamp}.{:09}Z", t.subsec_nanos())
}

/// Seconds since the Unix epoch in RFC 3339, with Howard Hinnant's civil_from_days.
fn rfc3339(s: u64) -> String {
    let (z, t) = (s / 86400 + 719468, s % 86400);
    let (era, doe) = (z / 146097, z % 146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let y = era * 400 + yoe + (m <= 2) as u64;
    let (h, min, sec) = (t / 3600, t / 60 % 60, t % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
#[path = "../tests/unit/host.rs"]
mod tests;
