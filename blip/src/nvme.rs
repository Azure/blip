//! Connections between hosts over NVMe-oF, to copy Snapshots. A host exports a Snapshot to each
//! host copying it from there as an NVMe subsystem of its own: namespace 1 is the thin device as
//! stored, encrypted or not, and namespace 2 is the block map. Only that host may
//! connect, and each side proves itself to the other with DH-HMAC-CHAP, with secrets the two hosts
//! derive from their storage keys. TCP is always available; both peers can opt into RDMA.

use crate::{host::StoragePath, run};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use crate::crypt;
use crate::thin::Thin;

const CONFIG: &str = "/sys/kernel/config/nvmet";
pub const NQN: &str = "nqn.2024-01.io.tenon.blip";
const TCP: &str = "4420";
const RDMA: &str = "4421";
static UNDERLAY: OnceLock<String> = OnceLock::new();
// Configfs port IDs are kernel-wide, but each TCP listener lives in the
// network namespace of the first exporter to link a subsystem to its port.
static TCP_PORT_ID: OnceLock<String> = OnceLock::new();

fn tcp_port_id() -> &'static str {
    TCP_PORT_ID.get().map_or(TCP, String::as_str)
}

pub fn rdma() -> &'static str {
    UNDERLAY.get().map_or("", String::as_str)
}

// Never hold the registry lock across kernel operations.
fn connection(nqn: &str) -> Arc<Registration> {
    type Locks = BTreeMap<String, Weak<Registration>>;
    static LOCKS: Mutex<Locks> = Mutex::new(Locks::new());
    let mut locks = LOCKS.lock().unwrap();
    locks.retain(|_, lock| lock.strong_count() != 0);
    let lock = locks.entry(nqn.to_owned()).or_default();
    let connection = lock.upgrade().unwrap_or_default();
    *lock = Arc::downgrade(&connection);
    connection
}

#[derive(Default)]
struct Registration {
    state: Mutex<Connection>,
    pending: Mutex<bool>,
}

impl Registration {
    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> T, cleanup: impl FnOnce()) -> T {
        let mut state = self.state.lock().unwrap();
        let result = f(&mut state);
        self.finish(state, cleanup);
        result
    }

    // Never wait for obsolete discovery before starting a healthy mirror.
    fn obsolete(&self, cleanup: impl FnOnce()) {
        let mut pending = self.pending.lock().unwrap();
        *pending = true;
        if let Ok(state) = self.state.try_lock() {
            drop(pending);
            self.finish(state, cleanup);
        }
    }

    fn finish(&self, mut state: std::sync::MutexGuard<'_, Connection>, cleanup: impl FnOnce()) {
        // Pair the final check and unlock with obsolete's try_lock. Even a
        // scan after the reader's last owner check cannot lose cleanup.
        let mut pending = self.pending.lock().unwrap();
        if *pending {
            drop(pending);
            *state = Connection::default();
            cleanup();
            pending = self.pending.lock().unwrap();
            *pending = false;
        }
        drop(state);
    }
}

#[derive(Default)]
struct Connection {
    rdma: bool,
    prefer_tcp: bool,
}

impl Connection {
    fn failed(&mut self) {
        self.prefer_tcp = std::mem::take(&mut self.rdma);
    }

    fn candidates(&mut self, paths: &[StoragePath]) -> Vec<StoragePath> {
        let mut candidates = paths.to_vec();
        if std::mem::take(&mut self.prefer_tcp) {
            candidates.sort_by_key(|p| matches!(p, StoragePath::Rdma { .. }));
        }
        candidates
    }
}

// Detached readers can outlive their copy. Serialize discovery (including its
// rollback) and error cleanup only against readers of the same subsystem.
pub(crate) struct StripeReader {
    uid: String,
    node: String,
    connection: Arc<Registration>,
    owner: Weak<()>,
}

impl StripeReader {
    pub fn new(uid: &str, node: &str, owner: &Arc<()>) -> Self {
        Self {
            uid: uid.to_owned(),
            node: node.to_owned(),
            connection: connection(&nqn(uid, node)),
            owner: Arc::downgrade(owner),
        }
    }

    fn while_current<T>(&self, f: impl FnOnce(&mut Connection) -> T) -> Option<T> {
        // Never extend the job's lifetime through a blocking operation.
        self.connection.with(
            |state| (self.owner.strong_count() != 0).then(|| f(state)),
            || delete(&nqn(&self.uid, &self.node)),
        )
    }

    pub fn connect(
        &self,
        thin: &Thin,
        peer: (&[StoragePath], &str),
    ) -> Result<(File, File), String> {
        self.while_current(|state| {
            let name = nqn(&self.uid, &self.node);
            let devices = connect_locked(state, thin, &self.node, &self.uid, peer);
            // The last cleanup scan may have run before fabrics exposed
            // this controller. No successor can reuse it under our lock.
            if self.owner.strong_count() == 0 {
                drop(devices);
                *state = Connection::default();
                delete(&name);
                return Err("retired stripe reader".into());
            }
            devices
        })
        .ok_or("retired stripe reader")?
    }

    pub fn disconnect(&self) {
        self.while_current(|state| {
            state.failed();
            delete(&nqn(&self.uid, &self.node));
        });
    }
}

/// Host entries and listener ports are shared across agents on this kernel.
fn lock(name: &str) -> Result<fs::File, String> {
    let path = Path::new(CONFIG).join(name);
    let err = |e| format!("{}: {e}", path.display());
    let dir = fs::File::open(&path).map_err(err)?;
    dir.lock().map_err(err)?;
    Ok(dir)
}

/// Loads the kernel modules, unless built in.
pub fn load(underlay: String, tcp_id: Option<u16>) -> Result<(), String> {
    if let Some(id) = tcp_id {
        let id = id.to_string();
        if id == "0" || id == RDMA {
            return Err(format!("invalid NVMe/TCP configfs port ID: {id}"));
        }
        TCP_PORT_ID.set(id).unwrap();
    }
    let load = |m: &str| {
        if let Err(e) = run("modprobe", &[m]) {
            eprintln!("blip: {e}");
            return false;
        }
        true
    };
    for m in ["nvmet", "nvmet-tcp", "nvme-tcp", "dm-clone"] {
        load(m);
    }
    // Recover orphaned entries after a crash. Normal reconciliation prunes
    // only the hosts whose allowed_hosts links it removes.
    prune();
    if !underlay.is_empty() {
        if load("nvmet-rdma")
            && load("nvme-rdma")
            && fs::read_dir("/sys/class/infiniband").is_ok_and(|mut d| d.next().is_some())
        {
            UNDERLAY.set(underlay).unwrap();
        } else {
            eprintln!("blip: RDMA unavailable on {underlay}; using TCP");
        }
    }
    Ok(())
}

/// Export the disk and its allocation map together to the authenticated reader.
pub fn export(
    thin: &Thin,
    uid: &str,
    reader: &str,
    public: &str,
    device: &str,
    map: &Path,
) -> Result<(), String> {
    let sub = Path::new(CONFIG).join("subsystems").join(nqn(uid, reader));
    let ns = |n: &str| sub.join("namespaces").join(n);
    let map = map.to_string_lossy();
    // A restart can leave device_path populated but the namespace disabled.
    let devices = [("1", device), ("2", map.as_ref())];
    if sub.exists()
        && devices.iter().any(|(n, dev)| {
            attr(ns(n).join("device_path")) != *dev || attr(ns(n).join("enable")) != "1"
        })
    {
        remove(&sub)?;
    }
    let r = (|| {
        if !sub.exists() {
            mkdir(&sub)?;
            for (n, dev) in devices {
                mkdir(&ns(n))?;
                set(&ns(n).join("device_path"), dev)?;
                set(&ns(n).join("enable"), "1")?;
            }
        }
        allow(thin, &sub, uid, reader, public)?;
        let _ports = lock("ports")?;
        port(&sub, tcp_port_id(), "tcp", TCP)?;
        if !rdma().is_empty() {
            match port(&sub, RDMA, "rdma", RDMA) {
                Ok(()) => return Ok(()),
                Err(e) => eprintln!("blip: RDMA export {uid}: {e}; using TCP"),
            }
        }
        // Failure to retire an optional listener must not tear down TCP.
        if let Err(e) = unlink(&sub, RDMA) {
            eprintln!("blip: RDMA cleanup {uid}: {e}");
        }
        Ok(())
    })();
    if r.is_err() {
        let _ = remove(&sub);
        prune();
    }
    r
}

/// Stops exporting the device of `uid` to any host but those in `keep`.
pub fn unexport(uid: &str, keep: &[String]) -> Result<(), String> {
    let mine = format!("{NQN}:{uid}:");
    let subs = fs::read_dir(Path::new(CONFIG).join("subsystems"));
    for e in subs.into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name
            .strip_prefix(&mine)
            .is_some_and(|r| !keep.iter().any(|k| k == r))
        {
            remove(&e.path())?;
        }
    }
    Ok(())
}

/// Removes the export at `sub`, and the ports it leaves empty.
fn remove(sub: &Path) -> Result<(), String> {
    {
        let _ports = lock("ports")?;
        unlink(sub, tcp_port_id())?;
        unlink(sub, RDMA)?;
    }
    if sub.exists() {
        let _hosts = lock("hosts")?;
        revoke_except(sub, None, &Path::new(CONFIG).join("hosts"))?;
    }
    for n in ["1", "2"] {
        let ns = sub.join("namespaces").join(n);
        if ns.exists() {
            set(&ns.join("enable"), "0")?;
            rmdir(&ns)?;
        }
    }
    if sub.exists() {
        rmdir(sub)?;
    }
    Ok(())
}

/// Lets only `reader` connect to the export at `sub`.
fn allow(thin: &Thin, sub: &Path, uid: &str, reader: &str, public: &str) -> Result<(), String> {
    // Reading the storage key and deriving secrets need no configfs lock.
    let keys = (!public.is_empty())
        .then(|| crypt::pair(&thin.dir, public))
        .transpose()?;
    let host = host_nqn(uid, reader);
    let hosts = Path::new(CONFIG).join("hosts");
    let _hosts = lock("hosts")?;
    if let Some((secret, ctrl)) = keys {
        let entry = hosts.join(&host);
        if !entry.exists() {
            mkdir(&entry)?;
            set(&entry.join("dhchap_hash"), "hmac(sha256)")?;
        }
        for (f, v) in [("dhchap_key", secret), ("dhchap_ctrl_key", ctrl)] {
            if attr(entry.join(f)) != v {
                set(&entry.join(f), &v)?;
            }
        }
        let link = sub.join("allowed_hosts").join(&host);
        if !link.exists() {
            std::os::unix::fs::symlink(&entry, &link)
                .map_err(|e| format!("{}: {e}", link.display()))?;
        }
        revoke_except(sub, Some(&host), &hosts)
    } else {
        revoke_except(sub, None, &hosts)
    }
}

// Caller holds the hosts lock through unlink and removal, so we cannot
// race a different export between creating its host entry and linking it.
fn revoke_except(sub: &Path, keep: Option<&str>, hosts: &Path) -> Result<(), String> {
    let allowed = sub.join("allowed_hosts");
    let links = fs::read_dir(&allowed).map_err(|e| format!("{}: {e}", allowed.display()))?;
    for e in links {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name();
        if keep.is_some_and(|k| name == k) {
            continue;
        }
        fs::remove_file(e.path()).map_err(|err| format!("{}: {err}", e.path().display()))?;
        prune_host(hosts, &name);
    }
    Ok(())
}

fn prune_host(hosts: &Path, name: &std::ffi::OsStr) {
    if name.to_string_lossy().starts_with(&format!("{NQN}:host:")) {
        // Configfs refuses removal while another export allows this host.
        let _ = fs::remove_dir(hosts.join(name));
    }
}

/// Removes the host entries that no export allows.
fn prune() {
    let Ok(_lock) = lock("hosts") else { return };
    let hosts = Path::new(CONFIG).join("hosts");
    for e in fs::read_dir(&hosts).into_iter().flatten().flatten() {
        prune_host(&hosts, &e.file_name());
    }
}

/// Disconnects host `node` from the export of `uid`.
pub fn disconnect(uid: &str, node: &str) {
    let name = nqn(uid, node);
    connection(&name).with(|_| delete(&name), || delete(&name));
}

fn delete(nqn: &str) {
    for c in controllers(nqn) {
        if let Ok(dir) = File::open(c) {
            let _ = delete_controller(&dir, nqn);
        }
    }
}

// The kernel may recycle nvmeN even under our NQN lock. Recheck identity
// and issue deletion relative to the same pinned sysfs directory.
fn delete_controller(dir: &File, nqn: &str) -> std::io::Result<()> {
    use rustix::fs::{Mode, OFlags, openat};
    let open = |name: &str, flags| openat(dir, name, flags | OFlags::CLOEXEC, Mode::empty());
    let mut name = String::new();
    File::from(open("subsysnqn", OFlags::RDONLY)?).read_to_string(&mut name)?;
    if name.trim() == nqn {
        File::from(open("delete_controller", OFlags::WRONLY)?).write_all(b"1")?;
    }
    Ok(())
}

/// A reader can have several independent sources, including a replaced slot.
pub fn disconnect_stripes(uid: &str, node: &str, keep: &[String]) {
    let visible = fs::read_dir("/sys/class/nvme")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| attr(entry.path().join("subsysnqn")));
    let prefix = format!("{NQN}:stripe-{uid}-");
    let suffix = format!(":{node}");
    let ours = |name: &str| name.starts_with(&prefix) && name.ends_with(&suffix);
    for name in visible.filter(|n| ours(n)) {
        if !keep.iter().any(|id| nqn(id, node) == name) {
            connection(&name).obsolete(|| delete(&name));
        }
    }
}

pub(crate) fn address(path: StoragePath) -> String {
    match path {
        StoragePath::Rdma { source, target } => {
            format!("transport=rdma,traddr={target},trsvcid={RDMA},host_traddr={source}")
        }
        StoragePath::Tcp {
            source: Some(source),
            target,
        } => {
            format!("transport=tcp,traddr={target},trsvcid={TCP},host_traddr={source}")
        }
        StoragePath::Tcp {
            source: None,
            target,
        } => format!("transport=tcp,traddr={target},trsvcid={TCP}"),
    }
}

/// Connects host `node` to its export of `uid` over `paths`, on a host whose storage key is
/// `public`, unless connected. Return open namespaces, never reusable /dev names.
pub fn connect(
    thin: &Thin,
    node: &str,
    uid: &str,
    peer: (&[StoragePath], &str),
) -> Result<(File, File), String> {
    let name = nqn(uid, node);
    connection(&name).with(
        |state| connect_locked(state, thin, node, uid, peer),
        || delete(&name),
    )
}

fn connect_locked(
    state: &mut Connection,
    thin: &Thin,
    node: &str,
    uid: &str,
    (paths, public): (&[StoragePath], &str),
) -> Result<(File, File), String> {
    let stripe = uid.starts_with("stripe-");
    let nqn = nqn(uid, node);
    let host = host_nqn(uid, node);
    let id = if stripe {
        let id = stripe_hostid(&host, paths, public);
        if controllers(&nqn)
            .iter()
            .any(|c| attr(c.join("hostid")) != id)
        {
            retire(&nqn)?;
            state.prefer_tcp = false;
        }
        id
    } else {
        hostid(node)
    };
    let candidates = state.candidates(paths);
    state.rdma = false;
    let mut open = |(raw, map, transport): Devices| {
        let raw = open_namespace(&raw, &nqn, "1", stripe)?;
        let map = open_namespace(&map, &nqn, "2", stripe)?;
        state.rdma = transport == "rdma";
        Ok::<_, String>((raw, map))
    };
    // An online clone may still hold this block device across agent restarts.
    // Apply new path preferences on the next connection, never tear it down here.
    let scan = || controllers(&nqn);
    match discover(&nqn, stripe, false, scan).and_then(|d| d.map(&mut open).transpose()) {
        Ok(Some(files)) => return Ok(files),
        Ok(None) => (),
        Err(e) if !stripe => return Err(e),
        Err(e) => {
            eprintln!("blip: {nqn}: discarding unusable stripe controller: {e}");
            retire(&nqn)?;
        }
    }
    let (secret, ctrl) = crypt::pair(&thin.dir, public)?;
    let create = |addr: &str| {
        let mut o = format!(
            "nqn={nqn},{addr},hostnqn={host},hostid={id},\
             dhchap_secret={secret},dhchap_ctrl_secret={ctrl}"
        );
        if stripe {
            // A striped reader can retry another
            // mirror and rediscover its current generation immediately. Don't
            // keep reconnecting to an export that the owner has retired.
            o.push_str(",ctrl_loss_tmo=0");
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/nvme-fabrics")
            .map_err(|e| format!("/dev/nvme-fabrics: {e}"))?;
        f.write_all(o.as_bytes()).map_err(|e| e.to_string())
    };
    let ready = |addr: &str| {
        let devices = discover(&nqn, stripe, true, scan)?.ok_or("controller disappeared")?;
        let message = format!("{} connected via {} ({addr})", devices.0, devices.2);
        let label = if devices.2 == "rdma" {
            "transport=\"rdma\""
        } else {
            "transport=\"tcp\""
        };
        let files = open(devices)?;
        tenon_client::metrics::add("blip_nvme_connections_total", label, 1);
        eprintln!("blip: {nqn}: {message}");
        Ok(files)
    };
    try_paths(candidates.into_iter().map(address), create, ready, || {
        retire(&nqn)
    })
}

fn retire(nqn: &str) -> Result<(), String> {
    delete(nqn);
    if !controllers(nqn).is_empty() {
        return Err(format!("{nqn}: controller still present after deletion"));
    }
    Ok(())
}

fn try_paths<T>(
    paths: impl Iterator<Item = String>,
    mut create: impl FnMut(&str) -> Result<(), String>,
    mut ready: impl FnMut(&str) -> Result<T, String>,
    mut rollback: impl FnMut() -> Result<(), String>,
) -> Result<T, String> {
    let mut errors = vec![];
    for addr in paths {
        if let Err(e) = create(&addr) {
            errors.push(format!("connecting via {addr}: {e}"));
            continue;
        }
        match ready(&addr) {
            Ok(files) => {
                tenon_client::metrics::add(
                    "blip_nvme_fallbacks_total",
                    "",
                    u64::from(!errors.is_empty()),
                );
                for e in errors {
                    eprintln!("blip: {e}");
                }
                return Ok(files);
            }
            Err(e) => {
                errors.push(format!("opening via {addr}: {e}"));
                rollback()?;
            }
        }
    }
    tenon_client::metrics::add("blip_nvme_failures_total", "", 1);
    Err(errors.join("; "))
}

type Devices = (String, String, String);

/// Use the pinned device number in device-mapper tables, not a fresh path lookup.
pub fn number(file: &File) -> Result<String, String> {
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.file_type().is_block_device() {
        return Err("expected NVMe block device".into());
    }
    Ok(format!(
        "{}:{}",
        rustix::fs::major(m.rdev()),
        rustix::fs::minor(m.rdev())
    ))
}

// A stripe's 5 ms sysfs poll can beat device node creation. Give each
// namespace up to 100 ms of retries, without retrying an identity mismatch.
fn open_ready<T>(stripe: bool, mut open: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut retries = if stripe { 20 } else { 0 };
    loop {
        match open() {
            Err(e) if retries > 0 && e.kind() == std::io::ErrorKind::NotFound => {
                retries -= 1;
                std::thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

fn open_namespace(name: &str, nqn: &str, id: &str, stripe: bool) -> Result<File, String> {
    let sys = Path::new("/sys/block").join(name);
    // Bracket open and all identity reads: even major:minor can be recycled.
    let (seq, file) = open_ready(stripe, || {
        let seq = fs::read_to_string(sys.join("diskseq"))?;
        let file = File::options()
            .read(true)
            .custom_flags(if stripe && id == "1" {
                rustix::fs::OFlags::DIRECT.bits() as i32
            } else {
                0
            })
            .open(format!("/dev/{name}"))?;
        Ok((seq, file))
    })
    .map_err(|e| format!("{name}: {e}"))?;
    if !matches_namespace(&sys, seq.trim(), &number(&file)?, nqn, id) {
        return Err(format!("{name}: expected {nqn} namespace {id} across open"));
    }
    Ok(file)
}

fn matches_namespace(sys: &Path, seq: &str, dev: &str, nqn: &str, id: &str) -> bool {
    !seq.is_empty()
        && attr(sys.join("dev")) == dev
        && attr(sys.join("device/subsysnqn")) == nqn
        && attr(sys.join("nsid")) == id
        && attr(sys.join("diskseq")) == seq
}

fn discover(
    nqn: &str,
    stripe: bool,
    mut awaiting_registration: bool,
    mut scan: impl FnMut() -> Vec<PathBuf>,
) -> Result<Option<Devices>, String> {
    // Namespace discovery is on the first read's critical path for a stripe.
    let delay = if stripe { 5 } else { 100 };
    for _ in 0..10_000 / delay {
        let ctrls = scan();
        // A controller can disappear during discovery. Only then may we
        // try another transport.
        if !ctrls.is_empty() {
            awaiting_registration = false;
        } else if !awaiting_registration {
            return Ok(None);
        }
        if let Some(c) = connected(nqn, &ctrls) {
            if stripe {
                // Fail promptly so multipath or the copier can retry the other mirror.
                for ctrl in ctrls {
                    for ns in fs::read_dir(&ctrl).map_err(|e| e.to_string())?.flatten() {
                        let timeout = ns.path().join("queue/io_timeout");
                        let deadline = "5000";
                        if timeout.exists() && attr(&timeout) != deadline {
                            set(&timeout, deadline)?;
                        }
                    }
                }
            }
            return Ok(Some(c));
        }
        std::thread::sleep(Duration::from_millis(delay));
    }
    Err(format!("{nqn}: no namespaces"))
}

/// The block devices of namespaces 1 and 2 of subsystem `nqn`, and the transport.
fn connected(nqn: &str, ctrls: &[PathBuf]) -> Option<Devices> {
    let ctrl = ctrls.iter().find(|c| attr(c.join("state")) == "live")?;
    let how = attr(ctrl.join("transport"));
    let (raw, map) = namespaces(Path::new("/sys/block"), nqn)?;
    Some((raw, map, how))
}

// Resolve both namespaces in one pass, regardless of registration order.
fn namespaces(blocks: &Path, nqn: &str) -> Option<(String, String)> {
    let mut raw = None;
    let mut map = None;
    for entry in fs::read_dir(blocks).ok()?.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        // Not the paths behind a multipath device, like nvme1c1n1.
        if !name.starts_with("nvme")
            || name.contains('c')
            || attr(entry.path().join("device/subsysnqn")) != nqn
        {
            continue;
        }
        match attr(entry.path().join("nsid")).as_str() {
            "1" => raw = Some(name),
            "2" => map = Some(name),
            _ => continue,
        }
        if raw.is_some() && map.is_some() {
            break;
        }
    }
    Some((raw?, map?))
}

fn controllers(nqn: &str) -> Vec<PathBuf> {
    let Ok(dir) = fs::read_dir("/sys/class/nvme") else {
        return vec![];
    };
    let paths = dir.flatten().map(|e| e.path());
    paths.filter(|p| attr(p.join("subsysnqn")) == nqn).collect()
}

fn unlink(sub: &Path, id: &str) -> Result<(), String> {
    let port = Path::new(CONFIG).join("ports").join(id);
    let subs = port.join("subsystems");
    let link = subs.join(sub.file_name().unwrap_or_default());
    if let Err(e) = fs::remove_file(&link) {
        // A port with no link to our subsystem may belong to another user.
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!("{}: {e}", link.display()));
    }
    if fs::read_dir(subs).is_ok_and(|mut d| d.next().is_none()) {
        rmdir(&port)?;
    }
    Ok(())
}

/// Adds the export at `sub` to port `id`, made if missing.
fn port(sub: &Path, id: &str, transport: &str, service: &str) -> Result<(), String> {
    let port = Path::new(CONFIG).join("ports").join(id);
    let new = !port.exists();
    if new {
        mkdir(&port)?;
    }
    let result = (|| {
        for (name, value) in [
            ("addr_trtype", transport),
            ("addr_adrfam", "ipv4"),
            ("addr_traddr", "0.0.0.0"),
            ("addr_trsvcid", service),
        ] {
            let path = port.join(name);
            if new {
                set(&path, value)?;
            } else if attr(&path) != value {
                return Err(format!("{}: expected {value}", path.display()));
            }
        }
        let link = port
            .join("subsystems")
            .join(sub.file_name().unwrap_or_default());
        if !link.exists() {
            std::os::unix::fs::symlink(sub, &link)
                .map_err(|e| format!("{}: {e}", link.display()))?;
        }
        Ok(())
    })();
    if new && result.is_err() {
        let _ = rmdir(&port);
    }
    result
}

fn nqn(uid: &str, reader: &str) -> String {
    format!("{NQN}:{uid}:{reader}")
}

fn host_nqn(uid: &str, node: &str) -> String {
    // Multiple storage hosts can share a kernel in the smoke test. Each pair's
    // authentication keys must still have their own configfs host entry.
    if uid.starts_with("stripe-") {
        format!("{NQN}:host:{node}:{:x}", crate::fnv1a(uid.bytes()))
    } else {
        format!("{NQN}:host:{node}")
    }
}

// Keep the connection fingerprint in the controller, so agent restarts
// preserve live DM paths. A new key or route still forces reauthentication.
fn stripe_hostid(host: &str, paths: &[StoragePath], public: &str) -> String {
    use ring::digest::{Context, SHA256};
    let mut hash = Context::new(&SHA256);
    hash.update(host.as_bytes());
    hash.update(public.as_bytes());
    for path in paths {
        hash.update(address(*path).as_bytes());
    }
    let id = crate::hex(&hash.finish().as_ref()[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

/// A stable host id: the kernel wants a different one for each host NQN.
fn hostid(node: &str) -> String {
    let (a, b) = (
        crate::fnv1a(node.bytes()),
        crate::fnv1a(format!("{node}/").into_bytes()),
    );
    let (a1, a2, a3) = (a >> 32, (a >> 16) & 0xffff, a & 0xffff);
    format!(
        "{a1:08x}-{a2:04x}-{a3:04x}-{:04x}-{:012x}",
        b >> 48,
        b & 0xffff_ffff_ffff
    )
}

fn attr(p: impl AsRef<Path>) -> String {
    let s = fs::read_to_string(p).unwrap_or_default();
    s.trim().to_string()
}

fn set(p: &Path, v: &str) -> Result<(), String> {
    fs::write(p, v).map_err(|e| format!("{}: {e}", p.display()))
}

fn mkdir(p: &Path) -> Result<(), String> {
    fs::create_dir(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn rmdir(p: &Path) -> Result<(), String> {
    fs::remove_dir(p).map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
#[path = "../tests/unit/nvme.rs"]
mod tests;
