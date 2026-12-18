//! The VirtualMachine control loop: one cloud-hypervisor VMM process per VM.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fs, io};

use bytes::Bytes;
use http::Method;
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::{Informer, Key, Meta, Resource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::{sleep, timeout};

use crate::boot;
use crate::controller::Reconciler;
use crate::guest::{self, Proxy, Service};
use crate::iface::{self, Iface};
use crate::run;
use crate::volume::{self, Volume};

/// Prefix of the annotations that would set individual cloud-hypervisor parameters.
const PARAM: &str = "cloud-hypervisor.compute.tenon.io/";
const CLAIM: &str = "compute.tenon.io/claim";
const OWNER: &str = "compute.tenon.io/claim-uid";
const POOL: &str = "compute.tenon.io/pool";

/// Pick the same executable for inventory and new VMMs. The dual-backend
/// release checks /dev/kvm first and has no backend flag.
pub fn hypervisor(bin: String) -> String {
    let mshv = fs::File::open("/dev/mshv")
        .and_then(|dev| dev.metadata())
        .is_ok_and(|m| m.file_type().is_char_device());
    if !mshv {
        return bin;
    }
    let preferred = format!("{bin}-mshv");
    if let Ok(out) = std::process::Command::new(&preferred)
        .args(["-v", "--version"])
        .output()
        && out.status.success()
        && mshv_only(&String::from_utf8_lossy(&out.stdout))
    {
        return preferred;
    }
    eprintln!("blip: no MSHV-only {preferred}; using {bin}");
    bin
}

fn mshv_only(version: &str) -> bool {
    version.lines().any(|line| {
        line.starts_with("Enabled features:")
            && line.contains("\"mshv\"")
            && !line.contains("\"kvm\"")
    })
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Vm {
    api_version: String,
    kind: String,
    metadata: Meta,
    spec: Spec,
    pub(crate) status: Value,
}

impl Resource for Vm {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Spec {
    running: bool,
    init: Option<String>,
    stop_token: Option<String>,
    /// How long the guest gets to shut down when stopped, instead of `--stop-timeout`.
    grace_period_seconds: Option<u64>,
    resources: Resources,
    boot: Boot,
    disks: Vec<Disk>,
    networks: Vec<Network>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Resources {
    cpus: u32,
    #[serde(rename = "memoryMiB")]
    memory_mib: u64,
    hugepages: bool,
    shared_memory: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Boot {
    kernel: boot::File,
    firmware: boot::File,
    initramfs: boot::File,
    cmdline: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Disk {
    /// The name of a Volume in the same namespace.
    volume: String,
    read_only: bool,
    /// The serial number the guest sees, such as the `blip.root=` of the shim.
    serial: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
struct Network {
    /// The name of a NetworkInterface in the same namespace, on the same host.
    interface: String,
}

pub struct Vms {
    pub local: crate::host::Local,
    /// Holds a directory per VM, named after its uid.
    pub dir: PathBuf,
    /// Shared across host pod replacements, unlike the runtime directory.
    pub locks: PathBuf,
    pub bin: String,
    pub stop: Duration,
    /// The host's CPUs and memory in bytes: how far a running guest can grow.
    pub host: (u64, u64),
    pub volumes: Arc<crate::dependencies::VolumeCache>,
    pub ifaces: Arc<iface::Links>,
    pub fabric: Option<crate::fabric::Grants>,
    /// Proxies each VM's token requests.
    pub identity: Proxy,
    pub wake: Arc<dyn Fn(&Key) + Send + Sync>,
    pub vms: Arc<Informer<Vm, crate::dependencies::Guests>>,
}

impl Reconciler for Vms {
    type Obj = Vm;
    const LABEL: &'static str = "operation=\"vm\"";

    async fn reconcile(&self, vm: &Vm) -> Result<Value, String> {
        let dir = self.dir.join(&vm.metadata.uid);
        let cache = self.dir.join("boot");
        if let Some(status) = vm
            .stop_if_requested(&dir, &self.locks, self.grace(vm))
            .await?
        {
            self.identity.stop(&vm.metadata.uid);
            boot::prune(&dir, &cache, &[]);
            return Ok(status);
        }
        let key = |name: &str| (vm.metadata.namespace.clone(), name.to_string());
        let waiting = |what: String| {
            let msg = format!("waiting for {what}");
            Ok(
                json!({"phase": "Pending", "message": msg, "stoppedToken": null,
                "userspace": false, "init": null}),
            )
        };
        let (mut disks, mut plugged) = (vec![], vec![]);
        let mut exclusive = HashSet::new();
        for d in &vm.spec.disks {
            if d.volume.is_empty() {
                return Err("each disk needs a volume".into());
            }
            if d.serial.len() > 20 || !d.serial.bytes().all(|b| b.is_ascii_graphic()) {
                return Err("a disk serial must be at most 20 printable ASCII characters".into());
            }
            let Some(v) = self.available(&key(&d.volume)) else {
                return waiting(format!("volume {}", d.volume));
            };
            let uid = &v.metadata.uid;
            // A fresh VMM can queue both disks before either increments the open count.
            if !exclusive.insert(uid.clone()) {
                return Err(format!("duplicate volume {}", d.volume));
            }
            // Without an explicit type, cloud-hypervisor keeps the guest from writing sector 0,
            // where it could forge an image format header.
            let mut disk = json!({"path": volume::device(uid),
                "readonly": d.read_only, "image_type": "Raw"});
            // Encryption and integrity take no discards, and while a Volume is copied one would
            // skip a region without writing its integrity tags.
            if v.status["encrypted"] == true
                || v.status["integrity"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            {
                disk["sparse"] = false.into();
            }
            if !d.serial.is_empty() {
                disk["serial"] = d.serial.clone().into();
            }
            disks.push(disk);
            plugged.push(d.volume.clone());
        }
        let mut nets = vec![];
        let mut taps = HashSet::new();
        for n in &vm.spec.networks {
            if n.interface.is_empty() {
                return Err("each network needs an interface".into());
            }
            let i = self.ifaces.inf.get(&key(&n.interface));
            if i.as_ref()
                .is_some_and(|i| !matches!(i.spec.kind.as_str(), "" | "tap"))
            {
                return Err(format!("network interface {} is not a tap", n.interface));
            }
            let Some(i) = i.filter(|i| i.status["phase"] == "Ready") else {
                return waiting(format!("network interface {}", n.interface));
            };
            if !taps.insert(iface::tap(&i.metadata.uid)) {
                return Err(format!("duplicate network interface {}", n.interface));
            }
            nets.push(i);
        }
        let b = &vm.spec.boot;
        let mut files = vec![];
        for (k, f) in [
            ("kernel", &b.kernel),
            ("firmware", &b.firmware),
            ("initramfs", &b.initramfs),
        ] {
            if !f.is_empty() {
                let path = boot::fetch(f, &cache, &dir).await;
                files.push((k, path.map_err(|e| format!("boot.{k}: {e}"))?));
            }
        }
        let session = self.local.session();
        if let Some(what) = converge(self, vm, &dir, &files, disks, nets).await? {
            return waiting(what.into());
        }
        let keep: Vec<_> = files.into_iter().map(|(_, p)| p).collect();
        boot::prune(&dir, &cache, &keep);
        let mut status = vm.status("Running", plugged);
        status["session"] = session;
        let guest = self.identity.guest(&vm.metadata.uid);
        status["userspace"] = guest.userspace.into();
        if let Some(code) = guest.exit {
            status["init"] = json!({"exitCode": code});
        }
        Ok(status)
    }

    async fn finalize(&self, vm: &Vm) -> Result<(), String> {
        let dir = self.dir.join(&vm.metadata.uid);
        let _guard = stop(&dir, self.grace(vm), &self.locks, &vm.metadata.uid).await?;
        self.identity.stop(&vm.metadata.uid);
        boot::prune(&dir, &self.dir.join("boot"), &[]);
        if let Err(e) = fs::remove_dir_all(&dir)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(format!("{}: {e}", dir.display()));
        }
        fs::remove_file(self.locks.join(&vm.metadata.uid)).map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl Vm {
    // Use the node projection, never a guest or Sandbox setting. A
    // parked isolated VM gets no sockets until its claim has a root disk.
    fn service(
        &self,
        fabric: Option<&crate::net::Mesh>,
        nets: &[Arc<Iface>],
        dir: &Path,
    ) -> Result<Option<Service>, String> {
        let m = &self.metadata;
        let claim = m
            .labels
            .get(CLAIM)
            .filter(|c| !c.is_empty() && self.spec.disks.iter().any(|d| d.serial == "root"));
        if let Some(mesh) = fabric {
            for i in nets {
                let policy = i
                    .address()
                    .and_then(|a| mesh.egress(a))
                    .ok_or("unknown fabric slice")?;
                if policy == crate::fabric::Egress::Peer && nets.len() != 1 {
                    return Err("peer VMs require a single interface".into());
                }
                if policy != crate::fabric::Egress::Isolated {
                    continue;
                }
                if nets.len() != 1 {
                    return Err("isolated VMs require a single interface".into());
                }
                let bound = claim.is_some()
                    && m.namespace == "default"
                    && i.metadata.name == m.name
                    && m.annotations.get(OWNER).is_some_and(|s| !s.is_empty())
                    && m.labels
                        .get(POOL)
                        .is_some_and(|p| !p.is_empty() && Some(p) == i.metadata.labels.get(POOL));
                return Ok(bound.then_some(Service::Mortise));
            }
        }
        if let (Some(claim), Some(i)) = (claim, nets.first()) {
            return Ok(Some(Service::Agent(crate::agents::Guest {
                claim: claim.clone(),
                path: dir.join("vsock.sock"),
                workspace: self.spec.disks.iter().any(|d| d.serial == "work"),
                init: self.spec.init.is_some(),
                iface: i.clone(),
            })));
        }
        // A pool guest must receive the claim's root and command together.
        Ok(Some(if m.labels.contains_key(POOL) {
            Service::Parked
        } else {
            Service::Workload
        }))
    }

    // Keep a socket across status updates, but never past a change of guest,
    // claim or setup. The informer lookup already pins the namespace and name.
    fn guest_binding(&self) -> impl Fn(&Vm) -> bool + use<> {
        let m = &self.metadata;
        let uid = m.uid.clone();
        let claim = m.labels.get(CLAIM).cloned();
        let owner = m.annotations.get(OWNER).cloned();
        let (networks, disks) = (self.spec.networks.clone(), self.spec.disks.clone());
        let init = self.spec.init.clone();
        move |v| {
            v.metadata.uid == uid
                && v.metadata.deletion_timestamp.is_empty()
                && v.spec.running
                && v.metadata.labels.get(CLAIM) == claim.as_ref()
                && v.metadata.annotations.get(OWNER) == owner.as_ref()
                && v.spec.networks == networks
                && v.spec.disks == disks
                && v.spec.init == init
        }
    }

    /// A save can request a stop after the runtime directory disappeared or the
    /// launch spec became invalid. Only the actual VMM needs to be stopped.
    async fn stop_if_requested(
        &self,
        dir: &Path,
        locks: &Path,
        grace: Duration,
    ) -> Result<Option<Value>, String> {
        if self.spec.running {
            return Ok(None);
        }
        let _guard = stop(dir, grace, locks, &self.metadata.uid).await?;
        Ok(Some(self.status("Stopped", vec![])))
    }

    pub fn volumes(&self) -> impl Iterator<Item = &str> + Clone {
        self.spec.disks.iter().map(|d| d.volume.as_str())
    }

    pub fn interfaces(&self) -> impl Iterator<Item = &str> + Clone {
        self.spec.networks.iter().map(|n| n.interface.as_str())
    }

    #[cfg(test)]
    pub fn uses_volume(&self, key: &Key) -> bool {
        self.metadata.namespace == key.0 && self.volumes().any(|name| name == key.1)
    }

    pub fn running(&self) -> Option<(u64, u64)> {
        let r = &self.spec.resources;
        (self.status["phase"] == "Running").then_some((r.cpus.into(), r.memory_mib << 20))
    }

    #[cfg(test)]
    pub fn uses_interface(&self, key: &Key) -> bool {
        self.metadata.namespace == key.0 && self.interfaces().any(|name| name == key.1)
    }

    fn status(&self, phase: &str, mut volumes: Vec<String>) -> Value {
        let token = if phase == "Stopped" {
            volumes.clear();
            self.spec.stop_token.as_deref()
        } else {
            None
        };
        json!({"phase": phase, "message": "", "volumes": volumes, "stoppedToken": token,
            "userspace": false, "init": null})
    }
}

impl Vms {
    fn available(&self, key: &Key) -> Option<Arc<Volume>> {
        self.volumes
            .get(key)
            .filter(|v| v.metadata.deletion_timestamp.is_empty() && v.available())
    }

    fn grace(&self, vm: &Vm) -> Duration {
        vm.spec
            .grace_period_seconds
            .map_or(self.stop, Duration::from_secs)
    }

    fn serve(&self, vm: &Vm, dir: &Path, nets: &[Arc<Iface>]) -> Result<(), String> {
        let m = &vm.metadata;
        let mesh = self.fabric.as_ref().map(|f| f.borrow().mesh.clone());
        let service = vm.service(mesh.as_deref(), nets, dir);
        let Ok(Some(service)) = service else {
            self.identity.stop(&m.uid);
            return service.map(|_| ());
        };
        let key = (m.namespace.clone(), m.name.clone());
        let inf = self.vms.clone();
        let bound = vm.guest_binding();
        // A relay can carry a long-lived watch. Pin both the actual tap and
        // the host session, even when the VM name and UID have not changed.
        let pin = matches!(service, Service::Mortise).then(|| {
            let ifaces = self.ifaces.inf.clone();
            let iface = nets[0].metadata.uid.clone();
            let pool = m.labels.get(POOL).cloned();
            let local = self.local.clone();
            let session = local.session();
            move |key: &Key, v: &Vm| {
                !session.is_null()
                    && local.session() == session
                    && v.metadata.labels.get(POOL) == pool.as_ref()
                    && ifaces.get(key).is_some_and(|i| {
                        i.metadata.uid == iface
                            && i.metadata.deletion_timestamp.is_empty()
                            && i.metadata.labels.get(POOL) == pool.as_ref()
                    })
            }
        });
        let live = guest::Live::new(move || {
            inf.get(&key)
                .is_some_and(|v| bound(&v) && pin.as_ref().is_none_or(|valid| valid(&key, &v)))
        });
        let name = format!("{}/virtualmachines/{}", m.namespace, m.name);
        self.identity.serve(&m.uid, dir, name, live, service, || {
            let wake = self.wake.clone();
            let key = (m.namespace.clone(), m.name.clone());
            guest::Bootstrap {
                command: vm.spec.init.clone(),
                network: !nets.is_empty(),
                wake: Box::new(move || wake(&key)),
            }
        })
    }
}

#[derive(Debug, PartialEq)]
enum Action {
    Start,
    WaitForInfo,
    WaitForResume,
    Update,
}

fn action(info: &Value, applied: Option<&Value>, want: &Value, memory: u64) -> Action {
    let plan = match info["state"].as_str() {
        Some("Running") => Action::Update,
        Some("Paused") => Action::WaitForResume,
        Some("Created" | "Shutdown") => return Action::Start,
        _ => return Action::WaitForInfo,
    };
    // A guest cannot give back hotplugged memory, so shrinking it takes a restart.
    if applied != Some(want) || info["config"]["memory"]["size"].as_u64() > Some(memory) {
        return Action::Start;
    }
    plan
}

async fn inspect(
    dir: &Path,
    sock: &Path,
    want: &Value,
    memory: u64,
) -> Result<(Action, Value), String> {
    let info = match info(sock).await {
        Ok(info) => info,
        // The VMM answered but has no VM, e.g. after an interrupted launch.
        Err(e) if e.starts_with("cloud-hypervisor vm.info: 404 ") => {
            return Ok((Action::Start, Value::Null));
        }
        Err(_) => Value::Null,
    };
    let applied = fs::read(dir.join("config.json")).ok();
    let applied = applied.and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let mut plan = action(&info, applied.as_ref(), want, memory);
    // A failed probe doesn't prove the old guest is gone. Retry on resync
    // without blocking a subsequent stop or deletion behind a polling loop.
    if plan == Action::WaitForInfo && vmm(dir, sock).map_err(|e| e.to_string())?.is_none() {
        plan = Action::Start;
    }
    Ok((plan, info))
}

/// Returns what the VM is waiting for, or None once running.
async fn converge(
    cx: &Vms,
    vm: &Vm,
    dir: &Path,
    files: &[(&str, String)],
    disks: Vec<Value>,
    nets: Vec<Arc<Iface>>,
) -> Result<Option<&'static str>, String> {
    let want = render(vm, dir, cx.host, files)?;
    let sock = dir.join("api.sock");
    let r = &vm.spec.resources;
    let memory = r.memory_mib << 20;
    let (plan, mut info) = inspect(dir, &sock, &want, memory).await?;
    if plan == Action::WaitForInfo {
        return Ok(Some("VMM to report its state"));
    }
    let fresh = plan == Action::Start;
    let started = Instant::now();
    if fresh {
        for i in &nets {
            if !cx.ifaces.prepared(i).await {
                return Err(format!("waiting for network interface {}", i.metadata.name));
            }
        }
        let guard = stop(dir, cx.grace(vm), &cx.locks, &vm.metadata.uid).await?;
        cx.identity.stop(&vm.metadata.uid);
        start(cx, dir, guard).await?;
        fs::write(dir.join("config.json"), want.to_string()).map_err(|e| e.to_string())?;
        ch(&sock, Method::PUT, "vm.create", Some(&want)).await?;
        info = Value::Null;
    }
    cx.serve(vm, dir, &nets)?;
    if plan == Action::WaitForResume {
        return Ok(Some("VM to resume"));
    }
    // Resources and devices are set the same way on a new VM before boot and on a running one.
    // Disks come last: a guest parked in the shim goes on as soon as its root appears.
    let live = &info["config"];
    if live["cpus"]["boot_vcpus"] != r.cpus || live["memory"]["size"] != memory {
        let resize = json!({"desired_vcpus": r.cpus, "desired_ram": memory});
        ch(&sock, Method::PUT, "vm.resize", Some(&resize)).await?;
    }
    let devices = nets
        .iter()
        .map(|i| fields(&[("tap", &iface::tap(&i.metadata.uid)), ("mac", &i.spec.mac)]))
        .collect();
    let add = changes(&sock, &live["net"], devices).await?;
    let added: Vec<_> = nets
        .into_iter()
        .filter(|i| add.iter().any(|w| w["tap"] == iface::tap(&i.metadata.uid)))
        .collect();
    let links = cx.ifaces.attach(&added).await?;
    for w in add {
        ch(&sock, Method::PUT, "vm.add-net", Some(&w)).await?;
    }
    // A running VMM has opened the taps. A fresh one may wait until vm.boot,
    // so only that path holds the ordered tap buckets while locking disks.
    if !fresh {
        drop(links);
    }
    {
        let current = live["disks"].as_array().into_iter().flatten();
        let attach = lock_disks(current.chain(&disks).filter_map(disk_uid)).await;
        // Boot fetches, shutdown and lock contention can outlive an unplug or
        // same-name Volume replacement. Never switch UIDs under the old locks.
        let uids: Vec<_> = disks
            .iter()
            .filter_map(disk_uid)
            .map(str::to_owned)
            .collect();
        let m = &vm.metadata;
        let check = || {
            let latest = cx.vms.get(&(m.namespace.clone(), m.name.clone()));
            check_plan(vm, latest.as_deref(), &uids, |name| {
                cx.available(&(m.namespace.clone(), name.to_owned()))
            })
        };
        check()?;
        let add = changes(&sock, &live["disks"], disks).await?;
        let boot_with_disks = fresh && !add.is_empty();
        for w in add {
            let uid = disk_uid(&w).ok_or_else(|| format!("disk is not a Volume: {w}"))?;
            // Eject is asynchronous. Wait for the old mapping to close even on re-add.
            tokio::task::block_in_place(|| check_device(uid, w["readonly"] == true))?;
            check()?;
            ch(&sock, Method::PUT, "vm.add-disk", Some(&w)).await?;
        }
        // A fresh VMM may not open its configured disks until boot.
        if boot_with_disks {
            check()?;
        } else {
            drop(attach);
        }
        if fresh {
            let boot = ch(&sock, Method::PUT, "vm.boot", None).await;
            tenon_client::metrics::add("blip_vm_boot_errors_total", "", boot.is_err().into());
            boot?;
            tenon_client::metrics::observe("blip_vm_boot_duration_seconds", "", started.elapsed());
        }
    }
    Ok(None)
}

fn check_plan(
    vm: &Vm,
    latest: Option<&Vm>,
    uids: &[String],
    available: impl Fn(&str) -> Option<Arc<Volume>>,
) -> Result<(), String> {
    if !latest.is_some_and(|v| {
        v.metadata.uid == vm.metadata.uid
            && v.metadata.deletion_timestamp.is_empty()
            && v.spec.running
            && v.spec.disks == vm.spec.disks
    }) || uids.len() != vm.spec.disks.len()
    {
        return Err("VM disk request changed".into());
    }
    // Hydrating/Copying progress and completion do not invalidate an attachment.
    for (d, uid) in vm.spec.disks.iter().zip(uids) {
        if available(&d.volume).is_none_or(|v| v.metadata.uid != *uid) {
            return Err(format!("volume {} changed or unavailable", d.volume));
        }
    }
    Ok(())
}

/// Renders the cloud-hypervisor VmConfig for a VM whose files live in `dir`, without the
/// resources and devices that converge sets through the API. `host` is the CPUs and memory a
/// guest can grow to and `files` the paths of its boot files.
fn render(
    vm: &Vm,
    dir: &Path,
    host: (u64, u64),
    files: &[(&str, String)],
) -> Result<Value, String> {
    let (r, b) = (&vm.spec.resources, &vm.spec.boot);
    if r.cpus == 0 || r.memory_mib == 0 || b.kernel.is_empty() == b.firmware.is_empty() {
        return Err(
            "spec needs resources.cpus, resources.memoryMiB and exactly one of boot.kernel and \
             boot.firmware"
                .into(),
        );
    }
    // No cloud-hypervisor parameter needs an annotation yet.
    if let Some(k) = vm
        .metadata
        .annotations
        .keys()
        .find(|k| k.starts_with(PARAM))
    {
        return Err(format!("unknown annotation {k}"));
    }
    let mut payload: Value = files.iter().map(|(k, p)| (*k, p.as_str())).collect();
    if !b.cmdline.is_empty() {
        payload["cmdline"] = b.cmdline.as_str().into();
    }
    // Minimal boot sizes that vm.resize replaces before boot.
    let config = json!({
        "vsock": {"cid": 3, "socket": dir.join("vsock.sock")},
        "cpus": {"boot_vcpus": 1, "max_vcpus": host.0},
        "memory": {"size": 128 << 20, "hotplug_size": host.1, "hugepages": r.hugepages,
            "shared": r.shared_memory},
        "payload": payload,
        "serial": {"mode": "File", "file": dir.join("serial.log")},
        "console": {"mode": "Off"},
        "rng": {"src": "/dev/urandom"},
    });
    Ok(config)
}

/// A JSON object of the non-empty fields, so cloud-hypervisor applies defaults for the rest.
fn fields(fields: &[(&str, &String)]) -> Value {
    let set = fields.iter().filter(|(_, v)| !v.is_empty());
    set.map(|(k, v)| (*k, v.as_str())).collect()
}

/// Launches an empty VMM in its own process group, so it outlives Blip restarts.
async fn start(cx: &Vms, dir: &Path, guard: fs::File) -> Result<(), String> {
    let e = |e: io::Error| format!("starting {}: {e}", cx.bin);
    fs::create_dir_all(dir).map_err(e)?;
    let sock = dir.join("api.sock");
    let log = fs::File::create(dir.join("vmm.log")).map_err(e)?;
    let stdout = log.try_clone().map_err(e)?;
    // Reserve the record before spawning. An interrupted launch must not look like no VMM.
    let record = dir.join("pid");
    fs::File::create_new(&record).map_err(e)?;
    let mut child = tokio::process::Command::new(&cx.bin)
        .arg("--api-socket")
        .arg(format!("path={}", sock.display()))
        // An empty file still gives EOF. Its flock follows the open file description
        // through exec and survives Blip death, even in another PID namespace.
        .stdin(guard)
        .stdout(stdout)
        .stderr(log)
        .process_group(0)
        .spawn()
        .map_err(|err| {
            let _ = fs::remove_file(&record);
            e(err)
        })?;
    if let Err(err) = fs::write(&record, child.id().unwrap().to_string()) {
        child.kill().await.map_err(e)?;
        fs::remove_file(record).map_err(e)?;
        return Err(e(err));
    }
    timeout(Duration::from_secs(5), async {
        let mut delay = Duration::from_millis(2);
        while ch(&sock, Method::GET, "vmm.ping", None).await.is_err() {
            sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(100));
        }
    })
    .await
    .map_err(|_| {
        format!(
            "{} did not start; see {}",
            cx.bin,
            dir.join("vmm.log").display()
        )
    })
}

/// Pin the process before checking its identity. Neither a signal nor an exit notification
/// through this descriptor can refer to a later user of the same PID.
fn vmm(dir: &Path, sock: &Path) -> io::Result<Option<OwnedFd>> {
    let record = match fs::read_to_string(dir.join("pid")) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if sock.try_exists()?
                || dir.join("config.json").try_exists()?
                || dir.join("vsock.sock").try_exists()?
            {
                return Err(io::Error::other("missing VMM pid record"));
            }
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let pid = record
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|p| *p > 0)
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::other("invalid VMM pid"))?;
    let fd = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(Errno::SRCH) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let cmdline = fs::read(format!("/proc/{}/cmdline", pid.as_raw_nonzero()));
    if exited(&fd)? {
        return Ok(None);
    }
    let cmdline = cmdline?;
    // An empty cmdline may mean the process is still exiting. Never signal an unidentified PID.
    if cmdline.is_empty() {
        return Err(io::Error::other("cannot identify VMM process"));
    }
    let args: Vec<_> = cmdline.split(|b| *b == 0).collect();
    let path = format!("path={}", sock.display());
    let matches = args
        .windows(2)
        .any(|a| a[0] == b"--api-socket" && a[1] == path.as_bytes());
    Ok(matches.then_some(fd))
}

fn exited(fd: &OwnedFd) -> io::Result<bool> {
    use rustix::event::{PollFd, PollFlags, poll};
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    poll(&mut fds, Some(&Default::default()))?;
    Ok(fds[0].revents().contains(PollFlags::IN))
}

/// Ends the VMM: with no grace, by killing it at once (the guest gets no clean shutdown);
/// otherwise by pressing its power button, giving it `grace` to shut down, and shutting it down.
async fn stop(dir: &Path, grace: Duration, locks: &Path, uid: &str) -> Result<fs::File, String> {
    stop_vmm(dir, grace, Duration::from_secs(10))
        .await
        .map_err(|e| format!("stopping VMM in {}: {e}", dir.display()))?;
    // A replacement pod may see neither the old PID nor its API socket. Require
    // exclusive ownership before acknowledging a save, finalizing or restarting.
    let guard = vmm_lock(locks, uid).map_err(|e| format!("confirming VMM {uid} exit: {e}"))?;
    for f in ["api.sock", "config.json", "vsock.sock", "pid"] {
        if let Err(e) = fs::remove_file(dir.join(f))
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(format!("removing {f} for VMM {uid}: {e}"));
        }
    }
    Ok(guard)
}

fn vmm_lock(locks: &Path, uid: &str) -> io::Result<fs::File> {
    fs::create_dir_all(locks)?;
    let guard = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join(uid))?;
    guard.try_lock()?;
    Ok(guard)
}

async fn stop_vmm(dir: &Path, grace: Duration, limit: Duration) -> io::Result<()> {
    let sock = dir.join("api.sock");
    if let Some(fd) = vmm(dir, &sock)? {
        if !grace.is_zero() {
            let running = || async { info(&sock).await.is_ok_and(|i| i["state"] == "Running") };
            if running().await {
                let _ = ch(&sock, Method::PUT, "vm.power-button", None).await;
                let start = Instant::now();
                while start.elapsed() < grace && running().await {
                    sleep(Duration::from_millis(200)).await;
                }
            }
            let _ = ch(&sock, Method::PUT, "vmm.shutdown", None).await;
        }
        // HTTP completion (or a disappearing socket) is not proof of exit.
        let start = Instant::now();
        let mut killed = false;
        while !exited(&fd)? {
            if start.elapsed() >= limit {
                tenon_client::metrics::add("blip_vm_stop_timeouts_total", "", 1);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "VMM did not exit"));
            }
            if !killed && (grace.is_zero() || start.elapsed() >= Duration::from_secs(5)) {
                match pidfd_send_signal(&fd, Signal::KILL) {
                    Ok(()) | Err(Errno::SRCH) => killed = true,
                    Err(e) => return Err(e.into()),
                }
            }
            sleep(Duration::from_millis(20)).await;
        }
        tenon_client::metrics::add(
            "blip_vm_stops_total",
            if killed {
                "result=\"killed\""
            } else {
                "result=\"exited\""
            },
            1,
        );
    }
    use io::ErrorKind::{ConnectionRefused, NotFound};
    match timeout(Duration::from_secs(1), UnixStream::connect(&sock)).await? {
        Err(e) if matches!(e.kind(), NotFound | ConnectionRefused) => (),
        Err(e) => return Err(e),
        Ok(_) => return Err(io::Error::other("VMM API socket still live")),
    }
    Ok(())
}

/// The uid of the Volume a cloud-hypervisor disk uses.
fn disk_uid(d: &Value) -> Option<&str> {
    let path = d["path"].as_str()?;
    Path::new(path).file_name()?.to_str()?.strip_prefix("blip-")
}

/// Removes unwanted devices and returns the missing devices. A live
/// device matches the wanted one with the most fields among those whose fields it has all of.
/// Removal completes when the guest acknowledges the eject.
async fn changes(sock: &Path, live: &Value, mut want: Vec<Value>) -> Result<Vec<Value>, String> {
    for d in live.as_array().into_iter().flatten() {
        let fit = want.iter().enumerate().filter(|(_, w)| {
            w.as_object()
                .is_some_and(|w| w.iter().all(|(k, v)| d[k] == *v))
        });
        match fit.max_by_key(|(_, w)| w.as_object().map_or(0, |w| w.len())) {
            Some((i, _)) => drop(want.remove(i)),
            None => {
                let id = json!({"id": d["id"]});
                ch(sock, Method::PUT, "vm.remove-device", Some(&id)).await?;
            }
        }
    }
    Ok(want)
}

async fn info(sock: &Path) -> Result<Value, String> {
    let body = ch(sock, Method::GET, "vm.info", None).await?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

/// Calls the cloud-hypervisor REST API on a VMM's socket.
async fn ch(
    sock: &Path,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Bytes, String> {
    let call = async {
        let mut io = UnixStream::connect(sock).await.map_err(|e| e.to_string())?;
        let body = body.map_or_else(String::new, |b| b.to_string());
        let req = format!(
            "{} /api/v1/{path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            method.as_str(),
            body.len()
        );
        io.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        // Cloud Hypervisor keeps HTTP/1.1 connections open even with Connection: close.
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut io = BufReader::new(io.take(1 << 20));
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if io.read_line(&mut head).await.map_err(|e| e.to_string())? == 0 {
                return Err("malformed response".into());
            }
        }
        let status = head
            .split("\r\n")
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or("malformed response")?;
        let len = head
            .lines()
            .filter_map(|s| s.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(Ok(0), |(_, v)| v.trim().parse::<usize>())
            .map_err(|_| "invalid content length")?;
        if len > (1 << 20) - head.len() {
            return Err("response too large".into());
        }
        let mut body = vec![0; len];
        io.read_exact(&mut body).await.map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("{status} {}", String::from_utf8_lossy(&body)));
        }
        Ok(Bytes::from(body))
    };
    match tokio::time::timeout(Duration::from_secs(10), call).await {
        Ok(r) => r.map_err(|e| format!("cloud-hypervisor {path}: {e}")),
        Err(_) => Err(format!("cloud-hypervisor {path}: timed out")),
    }
}

const BUCKETS: usize = 256;
static ATTACH: [Mutex<()>; BUCKETS] = [const { Mutex::const_new(()) }; BUCKETS];

/// Serialize the unused check through attach for each device, without
/// making unrelated VMs wait on one another's VMM calls.
async fn lock_disks<'a>(uids: impl Iterator<Item = &'a str>) -> Vec<MutexGuard<'static, ()>> {
    let mut buckets: Vec<_> = uids
        .map(|uid| {
            let mut h = DefaultHasher::new();
            uid.hash(&mut h);
            h.finish() as usize % BUCKETS
        })
        .collect();
    // Overlapping sets must acquire in the same order, even on a hash collision.
    buckets.sort_unstable();
    buckets.dedup();
    let mut guards = Vec::with_capacity(buckets.len());
    for b in buckets {
        guards.push(ATTACH[b].lock().await);
    }
    guards
}

/// Sharing requires both the consumer and the live mapping to be read-only.
fn check_device(uid: &str, read_only: bool) -> Result<(), String> {
    let dev = volume::device(uid);
    let out = run(
        "dmsetup",
        &[
            "info",
            "-c",
            "--noheadings",
            "--separator",
            ":",
            "-o",
            "open,attr",
            &dev,
        ],
    )?;
    check_open(&out, read_only).map_err(|e| format!("{dev}: {e}"))
}

fn check_open(out: &str, read_only: bool) -> Result<(), String> {
    let (count, attr) = out.trim().split_once(':').unwrap_or_default();
    match (count.trim().parse::<u64>(), attr.trim()) {
        (Ok(_), "L--r") if read_only => Ok(()),
        (Ok(0), "L--w") => Ok(()),
        (Ok(_), "L--w") => Err("in use".into()),
        (Ok(_), "L--r") => Err("read-only".into()),
        _ => Err(format!("unexpected device state {out:?}")),
    }
}

#[cfg(test)]
#[path = "../tests/unit/vm.rs"]
mod tests;
