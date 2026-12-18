#![forbid(unsafe_code)]
//! Blip runs the VMs, overlay network and block storage assigned to this node.

mod agents;
mod boot;
mod cache;
mod controller;
mod crypt;
mod fabric;
mod guest;
mod host;
mod iface;
mod net;
mod nvme;
mod pool;
mod retire;
mod snapshot;
mod stripe;
mod thin;
mod vm;
mod volume;

use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tenon_client::{Api, Cached, Client, Config, Informer, Key, Resource};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{Id, JoinSet};

use crate::controller::Controller;

pub const API_VERSION: &str = "compute.tenon.io/v1alpha1";
pub const NODE: &str = "compute.tenon.io/node";
/// With a host's name, labels a Snapshot to keep a copy on that host.
pub const HOSTS: &str = "hosts.compute.tenon.io/";

const PROVIDER: &str = "compute.tenon.io/provider";

const USAGE: &str = "usage:
  blip [--config /etc/blip/tenon.toml] [--node HOSTNAME] [--runtime-dir /run/blip]
    [--cloud-hypervisor cloud-hypervisor] [--resync 10s] [--stop-timeout 30s] [--workers 16]
    [--state-dir /var/lib/blip] [--heartbeat 10s] [--storage-only]
    [--crane crane] [--pulls 4] [--rdma-underlay NAME] [--read-mode demand|complete]
    [--nvmet-tcp-port-id 4420]
    [--retire-pool NAME=UID] [--extensions FILE]";

#[tokio::main]
async fn main() {
    if let Err(e) = start(std::env::args().skip(1).collect()).await {
        eprintln!("blip: {e}");
        std::process::exit(2);
    }
}

async fn start(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let mut config = "/etc/blip/tenon.toml".to_string();
    let mut node = fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_string();
    let mut dir = PathBuf::from("/run/blip");
    let mut bin = "cloud-hypervisor".to_string();
    let (mut resync, mut stop, mut workers, mut heartbeat) = (10, 30, 16, 10);
    let mut state = PathBuf::from("/var/lib/blip");
    let mut storage_only = false;
    let mut pulls = 4;
    let mut crane = "crane".to_string();
    let mut rdma = String::new();
    let mut tcp_port_id = None;
    let mut read_mode = std::env::var_os("BLIP_READ_MODE");
    let mut retire = None;
    let mut extensions = None;
    let mut args = args.into_iter();
    while let Some(f) = args.next() {
        if f == "--storage-only" {
            storage_only = true;
            continue;
        }
        let Some(v) = args.next() else {
            return Err(format!("{f}: missing value\n{USAGE}").into());
        };
        let num = |v: &str| {
            let n = v.strip_suffix('s').unwrap_or(v).parse::<u64>();
            n.map_err(|e| format!("{f}: invalid value {v:?}: {e}"))
        };
        match f.as_str() {
            "--config" => config = v,
            "--extensions" => {
                extensions = Some(serde_json::from_slice::<agents::Config>(&fs::read(v)?)?)
            }
            "--node" => node = v,
            "--runtime-dir" => dir = v.into(),
            "--cloud-hypervisor" => bin = v,
            "--resync" => resync = num(&v)?.max(1),
            "--stop-timeout" => stop = num(&v)?,
            "--workers" => workers = num(&v)?.max(1),
            "--state-dir" => state = v.into(),
            "--crane" => crane = v,
            "--rdma-underlay" if !v.is_empty() => rdma = v,
            "--nvmet-tcp-port-id" => tcp_port_id = Some(v.parse::<u16>()?),
            "--read-mode" => read_mode = Some(v.into()),
            "--retire-pool" if retire.is_none() => retire = Some(v),
            "--pulls" => pulls = num(&v)?.max(1),
            "--heartbeat" => heartbeat = num(&v)?.max(1),
            _ => return Err(format!("unknown flag {f} {v}\n{USAGE}").into()),
        }
    }
    let complete_only = match read_mode.as_deref() {
        None => false,
        Some(mode) if mode == "demand" => false,
        Some(mode) if mode == "complete" => true,
        _ => return Err("read mode must be demand or complete".into()),
    };
    let config = Config::load(&config)?;
    if extensions.is_some() && (!config.fleet || storage_only || retire.is_some()) {
        return Err(USAGE.into());
    }
    let platform = Client::new(&config)?;
    if state == Path::new("/var/lib/blip")
        && Path::new("/var/lib/dowel/storage.key").try_exists()?
        && !state.join("storage.key").try_exists()?
    {
        return Err("move the existing storage state into /var/lib/blip before starting".into());
    }
    let thin = Arc::new(thin::Thin::open(state.clone())?);
    thin.lock()?;
    let (client, fabric) = if config.fleet {
        // Surviving taps must be quarantined even if bootstrap or the API stalls.
        if !storage_only && retire.is_none() {
            net::isolate()?;
        }
        let fabric = fabric::load(&platform, &node).await?;
        (
            platform.tenant(&fabric.spec.host.uid),
            (!storage_only).then_some(fabric),
        )
    } else {
        (platform.clone(), None)
    };
    if let Some(target) = retire {
        return retire::run(&client, &thin, &node, &target).await;
    }
    if let Err(e) = thin.recover_origins(&node) {
        eprintln!("blip: recovering suspended origins: {e}");
    }
    let striping = cache::load(complete_only)?;
    nvme::load(rdma, tcp_port_id)?;
    let cpus = std::thread::available_parallelism()?.get() as u64;
    let meminfo = fs::read_to_string("/proc/meminfo")?;
    let kib = meminfo
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u64>().ok());
    let memory = (kib.ok_or("/proc/meminfo: no MemTotal")? << 10) & !((128 << 20) - 1);
    let fixed = serde_json::json!({
        "storageOnly": storage_only,
        "capacity": (!storage_only).then(|| serde_json::json!({"cpus": cpus, "memoryMiB": memory >> 20})),
        "storage": {"publicKey": crypt::storage(&state)?, "striping": striping,
                    "completeOnly": complete_only, "rdmaUnderlay": nvme::rdma()},
    });
    let beat = Duration::from_secs(heartbeat);
    let bin = (!storage_only).then(|| vm::hypervisor(bin));
    let (mut loops, progress) = Loops::new();
    loops.spawn(
        "heartbeat",
        host::run(
            client.clone(),
            node.clone(),
            beat,
            fixed,
            bin.clone(),
            progress,
        ),
    );

    let on_node = format!("{NODE}={node}");
    let pools = Controller::new(Api::new(&client, API_VERSION, "diskpools"), &on_node, &node);
    let mut volumes = Controller::new(Api::new(&client, API_VERSION, "volumes"), &on_node, &node);
    let snapshots_api = Api::new(&client, API_VERSION, "snapshots");
    let mut snapshots = Controller::replicas(snapshots_api.clone(), &node);
    let (tx, mut host_changes) = mpsc::unbounded_channel();
    let hosts_api = Api::new(&client, API_VERSION, "bliphosts");
    let hosts = Informer::start(hosts_api.clone(), "", "", tx);
    // Each loop reads the cache of the one before it, so all start from a full view.
    loops.sync("diskpools", pools.cache.inf.synced()).await?;
    loops.sync("volumes", volumes.cache.inf.synced()).await?;
    loops
        .sync("snapshots", snapshots.cache.inf.synced())
        .await?;
    loops.sync("bliphosts", hosts.synced()).await?;
    let (resync, workers) = (Duration::from_secs(resync), workers as usize);
    // One stalled member probe must leave a worker for the other pools.
    let pool_workers = workers.max(2);
    let after = vec![volumes.cache.kick.clone(), snapshots.cache.kick.clone()];
    let pool_loop = pool::Pools {
        thin: thin.clone(),
        budget: beat,
        slots: Arc::new(tokio::sync::Semaphore::new(pool_workers)),
        dependents: after.clone(),
    };
    let snapshot_loop = snapshot::Snapshots {
        complete_only,
        node: node.clone(),
        thin: thin.clone(),
        crane,
        pulls: Arc::new(tokio::sync::Semaphore::new(pulls as usize)),
        api: snapshots_api,
        kick: snapshots.cache.kick.clone(),
        pools: pools.cache.inf.clone(),
        volumes: volumes.cache.inf.clone(),
        snapshots: snapshots.cache.inf.clone(),
        hosts: hosts.clone(),
        jobs: Default::default(),
    };
    let volume_loop = volume::Volumes {
        complete_only,
        node: node.clone(),
        thin: thin.clone(),
        pools: pools.cache.inf.clone(),
        snapshots: snapshots.cache.inf.clone(),
    };

    // The VM loop reads the same volume cache that provisions its disks. A
    // storage-only node needs neither VM/interface watches nor the overlay.
    let mut on_host = None;
    let mut wake_vm = None;
    let mut compute = None;
    let inventory = hosts.clone();
    if let Some(bin) = bin {
        let selector = format!("{PROVIDER}=cloud-hypervisor,{on_node}");
        let vms = Controller::new(
            Api::new(&client, API_VERSION, "virtualmachines"),
            &selector,
            &node,
        );
        let api = Api::new(&client, API_VERSION, "networkinterfaces");
        let mut ifaces = Controller::new(api.clone(), &on_node, &node);
        let links = Arc::new(iface::Links {
            inf: ifaces.cache.inf.clone(),
            api,
            ready: Default::default(),
        });
        let local = host::Local {
            hosts: hosts.clone(),
            key: (String::new(), node.clone()),
        };
        let mut relay = None;
        let (mode, fabric) = if let Some(fabric) = fabric {
            let host = fabric.spec.host.clone();
            let mut grants =
                fabric.watch(&platform, extensions.is_some(), ifaces.cache.kick.clone())?;
            if let Some(ext) = extensions {
                relay = Some(
                    ext.host(host, local.clone(), grants.clone())
                        .map_err(|e| e.to_string())?,
                );
            }
            // Wait for the first complete projection, not a key grant: the
            // fabric controller needs a Ready host to grant its key.
            loops
                .sync("blipnodenetworks", grants.wait_for(|p| p.status.is_some()))
                .await??;
            // A lost projection invalidates the network even if other watches are healthy.
            let mut watch = grants.clone();
            loops.spawn("blipnodenetworks", async move {
                while watch.changed().await.is_ok() {}
            });
            (net::Mode::Fabric(grants.clone()), Some(grants))
        } else {
            (net::Mode::Overlay, None)
        };
        loops
            .sync("virtualmachines", vms.cache.inf.synced())
            .await?;
        loops
            .sync("networkinterfaces", ifaces.cache.inf.synced())
            .await?;
        compute = Some((vms.cache.inf.clone(), ifaces.cache.inf.clone()));
        let identity = guest::Proxy::new(client.clone(), relay, config.servers);
        loops.spawn("boot cache", boot::sweep_periodically(dir.join("boot")));
        let vm_loop = vm::Vms {
            local: local.clone(),
            dir,
            locks: state.join("vmm-locks"),
            bin,
            stop: Duration::from_secs(stop),
            host: (cpus, memory),
            volumes: volumes.cache.inf.clone(),
            ifaces: links.clone(),
            fabric: fabric.clone(),
            identity,
            wake: Arc::new(vms.cache.kick_key()),
            vms: vms.cache.inf.clone(),
        };
        let net = net::Net {
            api: hosts_api,
            node: node.clone(),
            state,
            hosts: hosts.clone(),
            mode,
            ifaces: ifaces.cache.inf.clone(),
        };
        let network = Arc::new(Notify::new());
        loops.spawn("network", net.run(network.clone(), resync));
        on_host = Some((local.changes(), vms.cache.kick.clone(), network.clone()));
        let iface_loop = iface::Ifaces {
            node: node.clone(),
            fabric,
            hosts,
            ifaces: links,
            addresses: Default::default(),
            taps: Default::default(),
            dhcp: Default::default(),
        };
        let after = vec![network];
        ifaces
            .cache
            .on_change(vms.cache.kick_matching(vm::Vm::uses_interface));
        loops.spawn(
            "networkinterfaces",
            ifaces.run(iface_loop, workers, resync, after),
        );
        wake_vm = Some(vms.cache.kick_matching(vm::Vm::uses_volume));
        loops.spawn("virtualmachines", vms.run(vm_loop, workers, resync, vec![]));
    }
    let disks = pools.cache.inf.clone();
    let vols = volumes.cache.inf.clone();
    let snaps = snapshots.cache.inf.clone();
    let local = (String::new(), node.clone());
    if compute.is_some() {
        tenon_client::metrics::register_time("blip_vm_boot_duration_seconds", "");
    }
    tenon_client::metrics::serve(move |out| {
        use tenon_client::metrics::gauge;
        let ready = !host::displaced()
            && inventory
                .get(&local)
                .is_some_and(|h| h.status["ready"] == true);
        gauge(out, "blip_host_ready", u8::from(ready));
        let (mut capacity, mut free, mut healthy) = (0, 0, 0);
        let keys = disks.keys();
        for p in keys.iter().filter_map(|k| disks.get(k)) {
            capacity += p.status["sizeGiB"].as_u64().unwrap_or(0) << 30;
            if p.status["phase"] == "Ready" {
                healthy += 1;
                free += p.status["freeMiB"].as_u64().unwrap_or(0) << 20;
            }
        }
        gauge(out, "blip_diskpools", keys.len());
        gauge(out, "blip_diskpools_ready", healthy);
        gauge(out, "blip_diskpool_capacity_bytes", capacity);
        gauge(out, "blip_diskpool_available_bytes", free);
        let keys = vols.keys();
        gauge(out, "blip_volumes", keys.len());
        gauge(
            out,
            "blip_volumes_ready",
            keys.iter()
                .filter_map(|k| vols.get(k))
                .filter(|v| v.status["phase"] == "Ready")
                .count(),
        );
        let (mut ready, mut failed, mut hydrating) = (0, 0, 0);
        let (mut degraded, mut unavailable, mut copying) = (0, 0, 0);
        for s in snaps.keys().iter().filter_map(|k| snaps.get(k)) {
            match s.status["striping"]["phase"].as_str() {
                Some("Degraded") => degraded += 1,
                Some("Unavailable") => unavailable += 1,
                _ => (),
            }
            match s.status["hosts"][&local.1]["phase"].as_str() {
                Some("Ready" | "Stored") => ready += 1,
                Some("Copying") => copying += 1,
                Some("Failed") => failed += 1,
                Some("Hydrating") => hydrating += 1,
                _ => (),
            }
        }
        gauge(out, "blip_snapshot_replicas_ready", ready);
        gauge(out, "blip_snapshot_replicas_failed", failed);
        gauge(out, "blip_snapshot_replicas_hydrating", hydrating);
        gauge(out, "blip_snapshot_replicas_copying", copying);
        gauge(out, "blip_stripes_degraded", degraded);
        gauge(out, "blip_stripes_unavailable", unavailable);
        if let Some((vms, ifaces)) = &compute {
            gauge(
                out,
                "blip_network_routes",
                net::ROUTES.load(std::sync::atomic::Ordering::Relaxed),
            );
            let (mut running, mut cpu, mut ram) = (0, 0u64, 0u64);
            for (c, m) in vms.keys().iter().filter_map(|k| vms.get(k)?.running()) {
                running += 1;
                cpu += c;
                ram += m;
            }
            gauge(out, "blip_vm_running", running);
            gauge(out, "blip_vm_allocated_cpus", cpu);
            gauge(out, "blip_vm_allocated_memory_bytes", ram);
            let keys = ifaces.keys();
            gauge(out, "blip_interfaces", keys.len());
            gauge(
                out,
                "blip_interfaces_ready",
                keys.iter()
                    .filter_map(|k| ifaces.get(k))
                    .filter(|i| i.status["phase"] == "Ready")
                    .count(),
            );
        }
    })?;
    // Host changes in this tenant affect replica placement. Only a local
    // session change invalidates VM reports.
    let replicas = snapshots.cache.kick.clone();
    loops.spawn("bliphosts", async move {
        while let Some(key) = host_changes.recv().await {
            replicas.notify_one();
            if let Some((changed, vms, network)) = &mut on_host {
                if changed(&key) {
                    vms.notify_one();
                }
                network.notify_one();
            }
        }
    });
    loops.spawn(
        "diskpools",
        pools.run(pool_loop, pool_workers, resync, after),
    );
    let captures = snapshots
        .cache
        .kick_matching(|s, (ns, name)| s.metadata.namespace == *ns && capture(s) == name);
    let readers = volumes
        .cache
        .kick_matching(|v, (ns, name)| v.metadata.namespace == *ns && v.uses(name));
    let descendants = snapshots.cache.kick_matching(uses_base);
    let snapshot = source_waker(&volumes.cache, &snapshots.cache, |v| &v.spec.snapshot);
    let volume = source_waker(&snapshots.cache, &volumes.cache, capture);
    volumes.cache.on_change(move |key| {
        if let Some(wake) = &wake_vm {
            wake(key);
        }
        captures(key);
        snapshot(key);
    });
    snapshots.cache.on_change(move |key| {
        readers(key);
        descendants(key);
        volume(key);
    });
    loops.spawn("volumes", volumes.run(volume_loop, workers, resync, vec![]));
    loops.spawn(
        "snapshots",
        snapshots.run(snapshot_loop, workers, resync, vec![]),
    );
    let mut term = signal(SignalKind::terminate())?;
    eprintln!("blip: node {node}: running");
    loops.run(term.recv()).await
}

/// A healthy heartbeat must not outlive a failed controller, or vice versa.
struct Loops {
    startup: watch::Sender<Option<&'static str>>,
    tasks: JoinSet<()>,
    names: HashMap<Id, &'static str>,
}

impl Loops {
    fn new() -> (Self, watch::Receiver<Option<&'static str>>) {
        let (startup, progress) = watch::channel(Some("diskpools"));
        (
            Self {
                startup,
                tasks: JoinSet::new(),
                names: HashMap::new(),
            },
            progress,
        )
    }

    fn spawn(&mut self, name: &'static str, task: impl Future<Output = ()> + Send + 'static) {
        self.names.insert(self.tasks.spawn(task).id(), name);
    }

    async fn run(mut self, stop: impl Future) -> Result<(), Box<dyn Error>> {
        self.startup.send_replace(None);
        let result = tokio::select! {
            error = self.failure() => Err(error),
            _ = stop => Ok(()),
        };
        // VMs outlive the agent. The network loop can poll a timer on return from
        // block_in_place, so join it while the runtime's timer driver is still live.
        self.tasks.shutdown().await;
        result
    }

    async fn failure(&mut self) -> Box<dyn Error> {
        let exit = self.tasks.join_next_with_id().await;
        // After takeover the heartbeat and network intentionally stop. Stay
        // fenced until SIGTERM; restarting would contest the new registration.
        if host::displaced() {
            return std::future::pending().await;
        }
        match exit.expect("at least the heartbeat is running") {
            Ok((id, ())) => format!("{} loop exited unexpectedly", self.names[&id]).into(),
            Err(e) => format!("{} loop failed: {e}", self.names[&e.id()]).into(),
        }
    }

    // Keep reporting the blocking watch even if it never sends a bookmark.
    async fn sync<T>(
        &mut self,
        resource: &'static str,
        sync: impl Future<Output = T>,
    ) -> Result<T, Box<dyn Error>> {
        self.startup.send_replace(Some(resource));
        tokio::pin!(sync);
        tokio::select! {
            error = self.failure() => Err(error),
            result = async {
                if let Ok(result) = tokio::time::timeout(Duration::from_secs(5), &mut sync).await {
                    return result;
                }
                eprintln!("blip: waiting for initial {resource} watch synchronization");
                sync.await
            } => Ok(result),
        }
    }
}

// A projected Snapshot names the source's Volume, never a local one. Once
// captured even the source no longer needs it, including after name reuse.
fn capture(s: &snapshot::Snapshot) -> &str {
    if s.status["origin"].is_null() && !s.metadata.labels.contains_key(stripe::REPLICA) {
        &s.spec.volume
    } else {
        ""
    }
}

// Remote replica changes already queue the Snapshot itself. Other Snapshots can
// use it as a base for an incremental copy only if it is in their ancestry.
fn uses_base(s: &snapshot::Snapshot, (ns, name): &Key) -> bool {
    s.metadata.namespace == *ns
        && s.status["ancestors"]
            .as_array()
            .is_some_and(|a| a.iter().any(|base| base == name))
}

// Wake both directions: consumers wait for their source, and sources need to
// know when to serve or drain consumers. Keep only the last source per key so
// removal and retargeting can also wake the former source.
fn source_waker<T: Resource, U: Resource>(
    objects: &Cached<T>,
    peers: &Cached<U>,
    source: fn(&T) -> &str,
) -> impl Fn(&Key) + use<T, U> {
    let inf = objects.inf.clone();
    let wake = peers.kick_key();
    let previous = Mutex::new(HashMap::new());
    move |key| {
        let obj = inf.get(key);
        let name = obj.as_deref().map(source).unwrap_or_default();
        wake_sources(&mut previous.lock().unwrap(), key, name, &wake);
    }
}

fn wake_sources(
    previous: &mut HashMap<Key, Key>,
    key: &Key,
    name: &str,
    mut wake: impl FnMut(&Key),
) {
    if let Some(old) = previous.get(key) {
        wake(old);
        if old.1 == name {
            return;
        }
        previous.remove(key);
    }
    if !name.is_empty() {
        let current = (key.0.clone(), name.to_string());
        wake(&current);
        previous.insert(key.clone(), current);
    }
}

/// Writes a file only root can read, without flushing it.
pub fn write_now(p: &Path, s: &str) -> Result<(), String> {
    let e = |e: std::io::Error| format!("{}: {e}", p.display());
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .map_err(e)?;
    f.write_all(s.as_bytes()).map_err(e)
}

/// Writes a file only root can read, durably.
pub fn write(p: &Path, s: &str) -> Result<(), String> {
    write_now(p, s)?;
    File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Runs a command, returning its trimmed output or the first line of its errors.
pub fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    feed(cmd, args, "")
}

/// Like `run`, writing `input` to the command's stdin.
pub fn feed(cmd: &str, args: &[&str], input: &str) -> Result<String, String> {
    let e = |e: std::io::Error| format!("{cmd}: {e}");
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(e)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    // A command that exits early closes the pipe; its status tells what went wrong.
    drop(stdin.write_all(input.as_bytes()));
    drop(stdin);
    let out = child.wait_with_output().map_err(e)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let line = err.lines().next().unwrap_or_default();
        return Err(format!("{cmd} {}: {} {line}", args.join(" "), out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn fnv1a(b: impl IntoIterator<Item = u8>) -> u64 {
    b.into_iter().fold(0xcbf29ce484222325, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    })
}

pub fn base64(b: &[u8]) -> String {
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            let ch = abc[(n >> (18 - 6 * i) & 63) as usize];
            s.push(if i <= c.len() { ch as char } else { '=' });
        }
    }
    s
}

/// The bytes of standard base64 `s`, if it is canonical: the encoding of its bytes is `s`.
pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for chunk in b.chunks(4) {
        let (mut n, mut pad) = (0u32, 0);
        for (j, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                if j < 2 {
                    return None;
                }
                pad += 1;
                n <<= 6;
            } else {
                if pad > 0 {
                    return None;
                }
                n = (n << 6) | val(c)? as u32;
            }
        }
        out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8][..3 - pad]);
    }
    (base64(&out) == s).then_some(out)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;

#[cfg(test)]
mod supervision {
    use super::*;

    #[tokio::test]
    async fn failed_heartbeat_interrupts_initial_sync() {
        let (mut loops, progress) = Loops::new();
        loops.spawn("heartbeat", async { panic!("lost heartbeat") });
        let error = loops
            .sync("volumes", std::future::pending::<()>())
            .await
            .unwrap_err();
        assert_eq!(*progress.borrow(), Some("volumes"));
        assert!(error.to_string().contains("heartbeat loop failed"));
    }

    #[tokio::test]
    async fn closed_controller_watch_stops_healthy_siblings() {
        let (mut loops, _) = Loops::new();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        loops.spawn("heartbeat", async move {
            let _ = rx.await;
        });
        loops.spawn("snapshots", async {});
        let error = loops.run(std::future::pending::<()>()).await.unwrap_err();
        assert_eq!(error.to_string(), "snapshots loop exited unexpectedly");
        assert!(tx.is_closed());
    }
}
