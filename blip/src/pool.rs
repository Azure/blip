//! The DiskPool control loop: joins block devices or slab files into a dm-thin pool, active at
//! `/dev/mapper/blip-<uid>`, for Snapshots and Volumes. Slab files live in
//! `<state-dir>/slabs/<uid>-<index>`.
//!
//! Each device starts with a 1 MiB header naming its pool, so the pool is put together again
//! after a reboot and a device holding anything else is never used. The rest of the devices is
//! joined, linearly or striped, into `blip-<uid>-all`, whose start holds the pool's metadata.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use crate::controller::Reconciler;
use crate::run;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::{Meta, Resource};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::thin::{self, Thin, blocking};

/// The size of a device's header, in sectors.
const HEADER: u64 = 2048;
/// The size of a stripe, in sectors.
const CHUNK: u64 = 1024;
/// Opening a block device with O_EXCL fails while it is mounted or in use by device-mapper.
const O_EXCL: i32 = 0o200;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiskPool {
    api_version: String,
    kind: String,
    pub metadata: Meta,
    spec: Spec,
    pub status: Value,
}

impl Resource for DiskPool {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

impl DiskPool {
    pub(crate) fn detached(&self, dir: &Path) -> Result<(), String> {
        for (i, d) in self.spec.devices.iter().enumerate() {
            let file = slab(dir, &self.metadata.uid, i);
            let path = if d.path.is_empty() { &file } else { &d.path };
            if Path::new(path).try_exists().map_err(|e| e.to_string())?
                && (d.path.is_empty()
                    || !std::fs::metadata(path)
                        .map_err(|e| e.to_string())?
                        .file_type()
                        .is_block_device()
                    || !read(path)?.is_empty())
            {
                return Err(format!("detach old member {path} before retirement"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Spec {
    /// Linear or Striped.
    layout: String,
    devices: Vec<Device>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Device {
    /// A block device.
    path: String,
    /// Or the size of a slab file, which Blip creates and deletes.
    #[serde(rename = "sizeGiB")]
    size_gib: u64,
}

pub struct Pools {
    pub thin: Arc<Thin>,
    pub budget: Duration,
    pub slots: Arc<tokio::sync::Semaphore>,
    pub dependents: Vec<Arc<Notify>>,
}

/// The pool device of the DiskPool with `uid`.
pub fn device(uid: &str) -> String {
    thin::path(&format!("blip-{uid}"))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Probe {
    Pending,
    Verified(Option<u64>), // free MiB unavailable during a repeat probe
    Failed,
}

#[derive(Default)]
pub(crate) struct Capacity {
    probes: HashMap<String, Probe>,
    // Smallest placement that found no pool while this UID was being rechecked.
    waiting: HashMap<String, u64>,
    stalled: HashMap<String, JoinHandle<Result<Value, String>>>,
}

const TIMEOUT: &str = "disk pool probe timed out";

impl Capacity {
    pub(crate) fn insert(&mut self, uid: String, free: Option<u64>) {
        self.probes.insert(uid, Probe::Verified(free));
    }

    pub(crate) fn remove(&mut self, uid: &str) {
        self.probes.remove(uid);
    }

    // The controller serializes each key, but blocking I/O survives a timeout.
    // Never overlap assembly with another probe or teardown. Discard late
    // results: only a fresh probe of the current spec can restore capacity.
    fn idle(&mut self, uid: &str) -> Result<(), String> {
        if self.stalled.get(uid).is_some_and(|job| !job.is_finished()) {
            return Err(TIMEOUT.into());
        }
        self.stalled.remove(uid);
        Ok(())
    }
}

impl Thin {
    // dmsetup status may flush a failing pool. Only its own reconciler
    // should wait for that I/O, never placement on an unrelated pool.
    pub fn pick(&self, uids: &[String]) -> Option<String> {
        self.pick_with_space(uids, 1)
    }

    pub fn pick_with_space(&self, uids: &[String], min_mib: u64) -> Option<String> {
        let mut capacity = self.capacity.lock().unwrap();
        let pools = uids.iter().filter_map(|u| match capacity.probes.get(u)? {
            Probe::Verified(Some(free)) if *free >= min_mib => Some((free, u)),
            _ => None,
        });
        if let Some((_, u)) = pools.max() {
            return Some(u.clone());
        }
        // Register the miss under the same lock that restores free space.
        for uid in uids {
            if capacity.probes.get(uid) == Some(&Probe::Verified(None)) {
                let need = capacity.waiting.entry(uid.clone()).or_insert(min_mib);
                *need = (*need).min(min_mib);
            }
        }
        None
    }

    pub(crate) fn probe_state(&self, uid: &str) -> Probe {
        let capacity = self.capacity.lock().unwrap();
        capacity.probes.get(uid).copied().unwrap_or(Probe::Pending)
    }

    pub fn verified(&self, uid: &str) -> bool {
        matches!(self.probe_state(uid), Probe::Verified(_))
    }
}

impl Pools {
    async fn refresh(
        &self,
        uid: &str,
        probe: impl FnOnce(&Thin) -> Result<Value, String> + Send + 'static,
    ) -> Result<Value, String> {
        // Skip new placements during a probe without disrupting existing
        // users. A stale Ready watch event alone never establishes identity.
        {
            let mut capacity = self.thin.capacity.lock().unwrap();
            capacity.idle(uid)?;
            if let Some(Probe::Verified(free)) = capacity.probes.get_mut(uid) {
                *free = None;
            }
        }
        // Charge the blocking job, even after its controller worker returns.
        let slot = self.slots.clone().acquire_owned().await.unwrap();
        let thin = self.thin.clone();
        let mut job = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            probe(&thin)
        });
        let outcome = tokio::time::timeout(self.budget, &mut job).await;
        let mut capacity = self.thin.capacity.lock().unwrap();
        let result = match outcome {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => {
                capacity.stalled.insert(uid.into(), job);
                Err(TIMEOUT.into())
            }
        };
        let waiting = capacity.waiting.remove(uid);
        match &result {
            Ok(status) => {
                let first = !matches!(capacity.probes.get(uid), Some(Probe::Verified(_)));
                let free = status["freeMiB"].as_u64();
                capacity.insert(uid.into(), free);
                drop(capacity);
                // Ready can predate local verification. Also, every resync can
                // race placement with this probe without changing watch status.
                if first || waiting.zip(free).is_some_and(|(need, free)| free >= need) {
                    for d in &self.dependents {
                        d.notify_one();
                    }
                }
            }
            Err(_) => {
                capacity.probes.insert(uid.into(), Probe::Failed);
            }
        }
        result
    }
}

fn free_blocks(s: &str) -> Option<u64> {
    // A read-only or damaged pool still reports normal usage counters.
    let mut fields = s.split_whitespace();
    if fields.nth(2)? != "thin-pool" {
        return None;
    }
    let (used, all) = fields.nth(2)?.split_once('/')?;
    if !matches!(fields.nth(1)?, "rw" | "out_of_data_space") || fields.any(|f| f == "needs_check") {
        return None;
    }
    all.parse::<u64>().ok()?.checked_sub(used.parse().ok()?)
}

/// Blip owns the pool. With dm_lock held no metadata reader can still be
/// using its held root, even if the last process died before releasing it.
pub(crate) fn reconcile_metadata(pool: &str) -> Result<u64, String> {
    let status = run("dmsetup", &["status", pool])?;
    let blocks = free_blocks(&status).ok_or_else(|| format!("unhealthy thin-pool: {status}"))?;
    let fields: Vec<_> = status.split_whitespace().collect();
    match fields.as_slice() {
        [_, _, "thin-pool", _, _, _, "-", ..] => {}
        [_, _, "thin-pool", _, _, _, root, ..] if root.parse::<u64>().is_ok() => {
            run("dmsetup", &["message", pool, "0", "release_metadata_snap"])?;
        }
        _ => return Err(format!("unexpected thin-pool status: {status}")),
    }
    Ok(blocks)
}

impl Reconciler for Pools {
    type Obj = DiskPool;
    const LABEL: &'static str = "operation=\"diskpool\"";

    async fn reconcile(&self, p: &DiskPool) -> Result<Value, String> {
        let pool = p.clone();
        self.refresh(&p.metadata.uid, move |thin| assemble(&pool, thin))
            .await
    }

    /// Fails while Images or Volumes remain in the pool.
    async fn finalize(&self, p: &DiskPool) -> Result<(), String> {
        let p = p.clone();
        {
            let mut capacity = self.thin.capacity.lock().unwrap();
            capacity.idle(&p.metadata.uid)?;
            capacity.remove(&p.metadata.uid);
        }
        blocking(&self.thin, move |thin| {
            let lock = thin::dm_lock(&p.metadata.uid);
            let _dm = lock.lock().unwrap();
            let used = thin.devices(&p.metadata.uid)?;
            if !used.is_empty() {
                return Err(format!("in use by {}", used.join(", ")));
            }
            teardown(&p, &thin.dir)
        })
        .await
    }
}

// Mapper nodes can be missing during udev recovery even while the kernel
// still holds the old members. Check kernel names before writing headers.
pub(crate) fn mappings() -> Result<String, String> {
    run("dmsetup", &["info", "-c", "--noheadings", "-o", "name"])
}

fn mapped(uid: &str, live: &str) -> bool {
    let pool = format!("blip-{uid}");
    live.lines().any(|name| {
        matches!(
            name.trim().strip_prefix(&pool),
            Some("" | "-all" | "-meta" | "-data")
        )
    })
}

// Failed status is merge-patched, so sizeGiB survives even a long outage.
// Never recycle an established UID: old thin IDs and stripe completion marks
// in the host state directory would then refer to an unrelated empty pool.
fn check_new(p: &DiskPool, thin: &Thin, live: &str) -> Result<(), String> {
    let uid = &p.metadata.uid;
    if p.status["phase"] == "Ready"
        || !p.status["sizeGiB"].is_null()
        || !p.status["freeMiB"].is_null()
        || mapped(uid, live)
        || !thin.devices(uid)?.is_empty()
        || Path::new(&device(uid))
            .try_exists()
            .map_err(|e| e.to_string())?
        || Path::new(&format!("{}-all", device(uid)))
            .try_exists()
            .map_err(|e| e.to_string())?
        || thin
            .dir
            .join(format!("retired-{uid}"))
            .try_exists()
            .map_err(|e| e.to_string())?
    {
        return Err(format!(
            "missing headers for existing disk pool {uid}; replacement requires a new DiskPool UID"
        ));
    }
    Ok(())
}

fn assemble(p: &DiskPool, thin: &Thin) -> Result<Value, String> {
    let dir = &thin.dir;
    let (s, uid) = (&p.spec, &p.metadata.uid);
    let layout = match s.layout.as_str() {
        "" | "Linear" => "Linear",
        "Striped" => "Striped",
        l => return Err(format!("unknown layout {l}")),
    };
    let bad = |d: &Device| d.path.is_empty() == (d.size_gib == 0);
    if s.devices.is_empty() || s.devices.iter().any(bad) {
        return Err("spec needs devices, each with a path or a sizeGiB".into());
    }
    let paths = (s.devices.iter().enumerate())
        .map(|(i, d)| attach(d, &slab(dir, uid, i)))
        .collect::<Result<Vec<_>, _>>()?;
    // A by-id link can move between probing and dmsetup. Use the opened
    // member's device number for both alias detection and the mapping.
    let mut members = vec![];
    let mut devs = vec![];
    let mut sizes = vec![];
    for path in &paths {
        let mut f = open(path, false)?;
        let m = f.metadata().map_err(|e| format!("{path}: {e}"))?;
        if !m.file_type().is_block_device() {
            return Err(format!("{path} is not a block device"));
        }
        let id = m.rdev();
        devs.push(format!(
            "{}:{}",
            rustix::fs::major(id),
            rustix::fs::minor(id)
        ));
        let n = f
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("{path}: {e}"))?
            >> 9;
        sizes.push(
            n.checked_sub(HEADER)
                .ok_or(format!("{path} is too small"))?,
        );
        members.push(f);
    }
    if (1..devs.len()).any(|i| devs[i..].contains(&devs[i - 1])) {
        return Err("devices repeat".into());
    }
    let (table, total) = if layout == "Linear" {
        let mut start = 0;
        let lines = devs.iter().zip(&sizes).map(|(dev, n)| {
            start += n;
            format!("{} {n} linear {dev} {HEADER}", start - n)
        });
        (lines.collect::<Vec<_>>().join("\n"), sizes.iter().sum())
    } else {
        // Each device holds as much as the smallest.
        let total = sizes.iter().min().unwrap() / CHUNK * CHUNK * devs.len() as u64;
        let stripes: String = devs.iter().map(|d| format!(" {d} {HEADER}")).collect();
        let table = format!("0 {total} striped {} {CHUNK}{stripes}", devs.len());
        (table, total)
    };
    // Metadata takes 1/1024 of the pool, between 4 MiB and 16 GiB.
    let meta = (total / 1024).clamp(4 << 11, 16 << 21) & !7;
    let data = total.saturating_sub(meta) / 128 * 128;
    if data < meta {
        return Err("devices are too small".into());
    }

    let (mut ours, mut blank) = (0, 0);
    for (i, dev) in paths.iter().enumerate() {
        let have = probe(&members[i], dev)?;
        if have == header(p, layout, i, sizes[i]) {
            ours += 1;
        } else if belongs(&have, uid) {
            return Err("devices cannot change".into());
        } else if !have.is_empty() {
            return Err(format!("{dev} is in another disk pool: {have}"));
        } else {
            blank += 1;
        }
    }
    if blank == devs.len() {
        check_new(p, thin, &mappings()?)?;
        // Claim and recheck every member before modifying any. Another pool
        // may have won a race to initialize the same disk through an alias.
        let mut claims = vec![];
        for (path, member) in paths.iter().zip(&members) {
            let f = claim(path, member, "")?;
            let out = Command::new("blkid")
                .args(["-p", "/proc/self/fd/0"])
                .stdin(f.try_clone().map_err(|e| e.to_string())?)
                .output();
            if out.map_err(|e| format!("blkid: {e}"))?.status.code() != Some(2) {
                return Err(format!("{path} is not blank"));
            }
            claims.push(f);
        }
        // A new pool: dm-thin formats metadata whose first block is zero.
        write(&claims[0], HEADER << 9, "")?;
        for (i, f) in claims.iter().enumerate() {
            write(f, 0, &header(p, layout, i, sizes[i]))?;
        }
    } else if ours != devs.len() {
        return Err("devices cannot change".into());
    }
    let pool = format!("blip-{uid}");
    let all = activate(&format!("{pool}-all"), &table)?;
    let m = activate(&format!("{pool}-meta"), &format!("0 {meta} linear {all} 0"))?;
    let d = activate(
        &format!("{pool}-data"),
        &format!("0 {data} linear {all} {meta}"),
    )?;
    activate(
        &pool,
        &format!("0 {data} thin-pool {m} {d} 128 0 1 error_if_no_space"),
    )?;
    // A failed thin-pool target can still exist and answer status with "Fail".
    let lock = thin::dm_lock(uid);
    let _dm = lock.lock().unwrap();
    let blocks = reconcile_metadata(&pool)?;
    Ok(json!({"phase": "Ready", "sizeGiB": data >> 21, "freeMiB": blocks / 16, "message": ""}))
}

// A surviving upper target can still reference an old aggregate under a
// different name. Compare kernel device numbers at every layer on every scan.
fn activate(name: &str, table: &str) -> Result<String, String> {
    let path = thin::path(name);
    if !Path::new(&path).try_exists().map_err(|e| e.to_string())? {
        run("dmsetup", &["create", name, "--table", table])?;
    } else if !same_mapping(table, &run("dmsetup", &["table", name])?) {
        return Err(format!("{name}: mapped members differ from disk pool"));
    }
    // A stale udev link must not supply a different device number from
    // the named target whose table we just checked.
    let id = thin::device_number(&path)?;
    let actual = std::fs::read_to_string(format!("/sys/dev/block/{id}/dm/name"))
        .map_err(|e| format!("{path}: {e}"))?;
    if actual.trim_end() != name {
        return Err(format!("{path}: stale mapper link"));
    }
    Ok(id)
}

fn same_mapping(expected: &str, live: &str) -> bool {
    // The kernel can normalize thin-pool policy flags. Its extent, metadata,
    // data and block size are the identity-bearing fields.
    if expected.split_whitespace().nth(2) == Some("thin-pool") {
        return live.lines().count() == 1
            && expected
                .split_whitespace()
                .take(6)
                .eq(live.split_whitespace().take(6));
    }
    expected.split_whitespace().eq(live.split_whitespace())
}

/// Removes the pool and the headers of its devices, deleting its slab files.
fn teardown(p: &DiskPool, dir: &Path) -> Result<(), String> {
    let uid = &p.metadata.uid;
    for dm in ["", "-data", "-meta", "-all"] {
        thin::deactivate(&format!("blip-{uid}{dm}"))?;
    }
    if mapped(uid, &mappings()?) {
        return Err(format!("disk pool {uid} still mapped"));
    }
    for (i, d) in p.spec.devices.iter().enumerate() {
        let file = slab(dir, uid, i);
        if !d.path.is_empty() {
            if let Ok(f) = open(&d.path, false)
                && f.metadata().is_ok_and(|m| m.file_type().is_block_device())
                && let Ok(h) = probe(&f, &d.path)
                && belongs(&h, uid)
            {
                write(&claim(&d.path, &f, &h)?, 0, "")?;
            }
        } else if Path::new(&file).exists() {
            if let Some(dev) = attached(&file)? {
                run("losetup", &["-d", &dev])?;
            }
            std::fs::remove_file(&file).map_err(|e| format!("{file}: {e}"))?;
        }
    }
    Ok(())
}

/// The slab file of device `i` of the DiskPool with `uid`.
fn slab(dir: &Path, uid: &str, i: usize) -> String {
    dir.join("slabs")
        .join(format!("{uid}-{i}"))
        .display()
        .to_string()
}

/// The block device of `d`, or its slab `file`, created if missing, attached to a loop device.
fn attach(d: &Device, file: &str) -> Result<String, String> {
    if !d.path.is_empty() {
        return Ok(d.path.clone());
    }
    if d.size_gib > i64::MAX as u64 >> 30 {
        return Err("slab too large".into());
    }
    if !Path::new(file).exists() {
        let dir = Path::new(file).parent().unwrap_or(Path::new("/"));
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        run("fallocate", &["-l", &format!("{}GiB", d.size_gib), file])?;
    }
    let len = std::fs::metadata(file)
        .map_err(|e| format!("{file}: {e}"))?
        .len();
    if len != d.size_gib << 30 {
        return Err(format!("{file} is not {} GiB", d.size_gib));
    }
    match attached(file)? {
        Some(dev) => Ok(dev),
        None => run("losetup", &["--find", "--show", "--direct-io=on", file]),
    }
}

/// The loop device `file` is attached to.
fn attached(file: &str) -> Result<Option<String>, String> {
    let out = run("losetup", &["-j", file, "-nO", "NAME"])?;
    Ok(out.lines().next().map(String::from))
}

fn header(p: &DiskPool, layout: &str, i: usize, sectors: u64) -> String {
    let (m, n) = (&p.metadata, p.spec.devices.len());
    format!(
        "blip diskpool {} {} {layout} {i}/{n} {sectors}",
        m.uid, m.name
    )
}

/// The name of the DiskPool whose header `dev` starts with.
pub fn owner(dev: &str) -> Result<Option<String>, String> {
    Ok(read(dev)?.split(' ').nth(3).map(String::from))
}

fn belongs(header: &str, uid: &str) -> bool {
    header.split(' ').nth(2) == Some(uid)
}

/// The header of `dev`, or "" if there is none.
fn read(dev: &str) -> Result<String, String> {
    probe(&open(dev, false)?, dev)
}

#[repr(align(4096))]
struct Block([u8; 4096]);

fn open(dev: &str, exclusive: bool) -> Result<File, String> {
    File::options()
        .read(true)
        .write(exclusive)
        .custom_flags(rustix::fs::OFlags::DIRECT.bits() as i32 | if exclusive { O_EXCL } else { 0 })
        .open(dev)
        .map_err(|e| format!("{dev}: {e}"))
}

fn claim(dev: &str, original: &File, expected: &str) -> Result<File, String> {
    let f = open(dev, true)?;
    let identity = |f: &File| {
        f.metadata()
            .map(|m| (m.dev(), m.ino(), m.rdev()))
            .map_err(|e| e.to_string())
    };
    if identity(&f)? != identity(original)? || probe(&f, dev)? != expected {
        return Err(format!("{dev} changed"));
    }
    Ok(f)
}

fn probe(f: &File, dev: &str) -> Result<String, String> {
    // Repeated buffered reads can hit the page cache indefinitely after the
    // underlying disk starts returning EIO. Probe the actual member each time.
    let mut buf = Block([0; 4096]);
    let r = f.read_exact_at(&mut buf.0, 0);
    r.map_err(|e| format!("{dev}: {e}"))?;
    let line = buf.0.split(|b| *b == b'\n').next().unwrap_or_default();
    match String::from_utf8_lossy(line) {
        h if h.starts_with("blip diskpool ") => Ok(h.into_owned()),
        _ => Ok(String::new()),
    }
}

/// Writes `s` as a 4 KiB block at byte `at` of `dev`.
fn write(f: &File, at: u64, s: &str) -> Result<(), String> {
    let mut buf = Block([0; 4096]);
    if !s.is_empty() {
        buf.0[..s.len() + 1].copy_from_slice(format!("{s}\n").as_bytes());
    }
    f.write_all_at(&buf.0, at)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write pool header: {e}"))
}

#[cfg(test)]
#[path = "../tests/unit/pool.rs"]
mod tests;
