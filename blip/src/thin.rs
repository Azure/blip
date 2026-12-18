//! Thin devices in the dm-thin pools of DiskPools. Each device is recorded in a state file
//! holding its pool, id, size in GiB, format, key and its owner's details, written before the
//! device is created and removed after it is deleted, so no device leaks.

use crate::run;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use crate::crypt::{self, Format};

/// Serializes device id allocation and state-file renames. Never held across a flush or a
/// `dmsetup` call.
static IDS: Mutex<()> = Mutex::new(());

/// Pool locks protect teardown and metadata snapshots (including the IDs
/// referenced by thin_delta). Record locks protect individual devices.
static DM: LazyLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn dm_lock(key: &str) -> Arc<Mutex<()>> {
    let mut locks = DM.lock().unwrap();
    if let Some(lock) = locks.get(key) {
        return lock.clone();
    }
    // Discard only healthy locks owned solely by the registry.
    locks.retain(|_, lock| Arc::get_mut(lock).is_none() || lock.is_poisoned());
    locks.entry(key.to_string()).or_default().clone()
}

// All mappings of a device share its state name. In particular, activation
// must not resume an origin between suspend and create_snap. Lock both names
// across a rename or snapshot, in descending lexical order. Never take a
// record lock while holding a pool lock or IDS.
fn record_lock(name: &str) -> Arc<Mutex<()>> {
    dm_lock(&format!("record:{name}"))
}

fn with_records<T>(name: &str, other: Option<&str>, f: impl FnOnce() -> T) -> T {
    let (first, second) = match other {
        Some(o) if o > name => (o, Some(name)),
        Some(o) if o < name => (name, Some(o)),
        _ => (name, None),
    };
    let first = record_lock(first);
    let _first = first.lock().unwrap();
    let second = second.map(record_lock);
    let _second = second.as_ref().map(|l| l.lock().unwrap());
    f()
}

// Never resume a pending table switch: snapshot creation only suspends live tables.
fn suspended(dm: &str, attr: &str) -> Result<bool, String> {
    match attr.trim() {
        "L--w" | "L--r" => Ok(false),
        "L-sw" | "L-sr" => Ok(true),
        _ => Err(format!("{dm}: unexpected mapping attributes {attr}")),
    }
}

// An orphaned suspend or create_snap must finish before a replacement daemon
// can recover the origin or reuse the child's id. These commands take no input;
// pass the locked directory as stdin so the child shares our flock through exec.
fn change(directory: &File, args: &[&str]) -> Result<(), String> {
    check_change(args, &change_output(directory, "dmsetup", args)?)
}

fn change_output(
    directory: &File,
    cmd: &str,
    args: &[&str],
) -> Result<std::process::Output, String> {
    let err = |e| format!("{cmd}: {e}");
    std::process::Command::new(cmd)
        .args(args)
        .stdin(directory.try_clone().map_err(err)?)
        .output()
        .map_err(err)
}

fn check_change(args: &[&str], out: &std::process::Output) -> Result<(), String> {
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "dmsetup {}: {} {stderr}",
            args.join(" "),
            out.status
        ));
    }
    Ok(())
}

// -v asks dmsetup to report the attributes returned by the operation's own
// ioctl. Check the transition without forking a second helper for `info`.
fn set_suspended(directory: &File, dm: &str, pause: bool) -> Result<(), String> {
    let op = if pause { "suspend" } else { "resume" };
    let args = [op, dm, "-v", "-c", "--noheadings", "-o", "attr"];
    let out = change_output(directory, "dmsetup", &args)?;
    check_change(&args, &out)?;
    if suspended(dm, &String::from_utf8_lossy(&out.stdout))? != pause {
        return Err(format!("{dm}: failed to {op}"));
    }
    Ok(())
}

fn resume(directory: &File, dm: &str) -> Result<(), String> {
    let attr = run("dmsetup", &["info", "-c", "--noheadings", "-o", "attr", dm])?;
    if suspended(dm, &attr)? {
        set_suspended(directory, dm, false)?;
    }
    Ok(())
}

// Attempt every layer bottom up, even after a partial suspend or failed resume.
fn resume_stack(directory: &File, live: &[String]) -> Result<(), String> {
    let mut result = Ok(());
    for dm in live.iter().rev() {
        result = result.and(resume(directory, dm));
    }
    result
}

pub struct Thin {
    /// Holds the state files.
    pub dir: PathBuf,
    directory: File,
    // Only the exclusive directory owner can remember IDs between reservations.
    next_id: Mutex<Option<HashMap<String, Cursor>>>,
    pub(crate) capacity: Mutex<crate::pool::Capacity>,
}

const LIMIT: u32 = 1 << 24;

struct Cursor {
    next: u32,
    // Only needed after wrap. Deletions leave conservative skips until the
    // next pass; reservations always land behind the advancing cursor.
    skip: HashSet<u32>,
}

impl Cursor {
    fn take(&mut self) -> Option<u32> {
        while self.next < LIMIT {
            let id = self.next;
            self.next += 1;
            if !self.skip.contains(&id) {
                return Some(id);
            }
        }
        None
    }
}

/// A thin device as recorded in its state file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dev {
    /// The uid of its DiskPool.
    pub pool: String,
    pub id: u32,
    /// The size of its contents, as decoded.
    pub gib: u64,
    pub format: Format,
    /// "-" for a plain device.
    pub key: String,
    pub info: String,
}

impl Dev {
    pub fn record(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.pool,
            self.id,
            self.gib,
            self.format.token(),
            self.key,
            self.info
        )
    }

    fn parse(s: &str) -> Option<Self> {
        let mut f = s.splitn(6, ' ');
        let device = Dev {
            pool: f.next()?.to_string(),
            id: f.next()?.parse().ok()?,
            gib: f.next()?.parse().ok()?,
            format: Format::parse(f.next()?),
            key: f.next()?.to_string(),
            info: f.next().unwrap_or_default().to_string(),
        };
        device.format.check_size(device.gib).ok()?;
        Some(device)
    }

    /// Its device-mapper table.
    pub fn table(&self) -> String {
        self.table_on(&crate::pool::device(&self.pool))
    }

    fn table_on(&self, pool: &str) -> String {
        format!("0 {} thin {pool} {}", self.format.raw(self.gib), self.id)
    }

    // A surviving name alone cannot bind durable chunk marks to this disk.
    pub(crate) fn check_mapping(&self, dm: &str) -> Result<(), String> {
        let pool = device_number(&crate::pool::device(&self.pool))?;
        self.check_table(dm, &run("dmsetup", &["table", dm])?, &pool)
    }

    // The verbose table query also reports the live/inactive/suspended bits.
    // Validate both from the same ioctl before reusing a surviving mapping.
    fn resume_mapping(&self, directory: &File, dm: &str) -> Result<(), String> {
        let pool = device_number(&crate::pool::device(&self.pool))?;
        let report = run(
            "dmsetup",
            &["table", dm, "-v", "-c", "--noheadings", "-o", "attr"],
        )?;
        if self.check_report(dm, &report, &pool)? {
            set_suspended(directory, dm, false)?;
        }
        Ok(())
    }

    fn check_report(&self, dm: &str, report: &str, pool: &str) -> Result<bool, String> {
        // dmsetup buffers the column report until after the table.
        let (table, attr) = report
            .rsplit_once('\n')
            .ok_or_else(|| format!("{dm}: missing mapping attributes"))?;
        self.check_table(dm, table, pool)?;
        suspended(dm, attr)
    }

    fn check_table(&self, dm: &str, table: &str, pool: &str) -> Result<(), String> {
        if !table
            .split_whitespace()
            .eq(self.table_on(pool).split_whitespace())
        {
            return Err(format!("{dm}: mapped thin device differs from state"));
        }
        Ok(())
    }

    /// The devices, bottom up, that decode it as `top`: the thin device itself if plain, else
    /// `<base>-raw` under its layers.
    pub fn stack(&self, base: &str, top: &str) -> Vec<(String, String)> {
        if self.format.plain() {
            return vec![(top.into(), self.table())];
        }
        let (raw, int) = (format!("{base}-raw"), format!("{base}-int"));
        let layers = crypt::layers(&self.format, &self.key, self.gib, &path(&raw), &int, top);
        [(raw, self.table())].into_iter().chain(layers).collect()
    }
}

impl Thin {
    pub fn open(dir: PathBuf) -> Result<Thin, String> {
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let directory = File::open(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Thin {
            dir,
            directory,
            next_id: Mutex::default(),
            capacity: Mutex::default(),
        })
    }

    /// Exclude offline retirement until the last worker drops its Arc<Thin>.
    pub fn lock(&self) -> Result<(), String> {
        self.directory
            .try_lock()
            .map_err(|e| format!("cannot lock {}: {e}", self.dir.display()))?;
        *self.next_id.lock().unwrap() = Some(HashMap::new());
        Ok(())
    }

    pub(crate) fn sync_dir(&self) -> std::io::Result<()> {
        self.directory.sync_all()
    }

    // Run under the exclusive state lock before starting controllers. Ordinary
    // activation may never run again: deletion goes straight to finalization,
    // and a busy VM or NVMe export can require I/O to drain before removal.
    pub fn recover_origins(&self, node: &str) -> Result<(), String> {
        let listing = run(
            "dmsetup",
            &[
                "info",
                "-c",
                "--noheadings",
                "-o",
                "name,attr",
                "--separator",
                " ",
            ],
        )?;
        self.recover_list(node, &listing, Dev::check_mapping)
    }

    fn recover_list(
        &self,
        node: &str,
        listing: &str,
        check: impl Fn(&Dev, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        let paused: std::collections::HashSet<_> = listing
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let name = fields.next()?;
                (name.starts_with("blip-") && matches!(fields.next(), Some("L-sw" | "L-sr")))
                    .then_some(name)
            })
            .collect();
        if paused.is_empty() {
            return Ok(());
        }
        for entry in fs::read_dir(&self.dir).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let Some(name) = name.to_str().filter(|s| !s.contains('.')) else {
                continue;
            };
            let (device, top) = if let Some(uid) = name.strip_prefix("volume-") {
                (
                    crate::volume::state::capture(self, name),
                    format!("blip-{uid}"),
                )
            } else if let Some(uid) = name.strip_prefix("snapshot-") {
                let dm = match uid.rsplit_once('-') {
                    Some((uid, kind @ ("shard" | "seed"))) => {
                        format!("blip-{}-raw", crate::stripe::export_id(uid, node, kind))
                    }
                    _ => format!("blip-{uid}"),
                };
                if !paused.contains(dm.as_str()) {
                    continue;
                }
                (self.checked(name), dm)
            } else {
                continue;
            };
            let result = device.and_then(|d| {
                let Some(d) = d else { return Ok(()) };
                let mut live = if name.starts_with("volume-") {
                    d.stack(&top, &top)
                        .into_iter()
                        .rev()
                        .map(|(dm, _)| dm)
                        .collect::<Vec<_>>()
                } else {
                    vec![top]
                };
                let bottom = live.last().unwrap().clone();
                live.retain(|dm| paused.contains(dm.as_str()));
                if !live.is_empty() {
                    check(&d, &bottom)?;
                    resume_stack(&self.directory, &live)?;
                }
                Ok(())
            });
            if let Err(e) = result {
                eprintln!("blip: recovering {name}: {e}");
            }
        }
        Ok(())
    }

    /// Only genuine absence is None. Never normalize a damaged format token,
    /// follow a dangling symlink, or accept a truncated device record.
    pub fn checked(&self, name: &str) -> Result<Option<Dev>, String> {
        let path = self.dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{name}: {e}")),
            Ok(m) if !m.is_file() => return Err(format!("invalid device {name}")),
            _ => {}
        }
        let raw = fs::read_to_string(path).map_err(|e| format!("{name}: {e}"))?;
        Dev::parse(&raw)
            .filter(|d| !d.pool.is_empty() && !d.key.is_empty() && d.record() == raw)
            .map(Some)
            .ok_or_else(|| format!("invalid device {name}"))
    }

    /// A worker can die between rename and fsync, or return a sync error
    /// with the new name already visible. Fence it again before reporting
    /// completion or promoting a recovered replica.
    pub fn published(&self, name: &str) -> Result<Option<Dev>, String> {
        let d = self.checked(name)?;
        if d.is_some() {
            self.sync_dir().map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(d)
    }

    /// A partial directory scan must never make a thin ID or a whole pool look free.
    fn records(&self, pool: &str) -> Result<Vec<(String, u32)>, String> {
        let dir = fs::read_dir(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let mut records = Vec::new();
        for entry in dir {
            let name = entry
                .map_err(|e| e.to_string())?
                .file_name()
                .into_string()
                .map_err(|_| "invalid state filename")?;
            if !device_record(&name) {
                continue;
            }
            let d = self
                .checked(&name)?
                .ok_or_else(|| format!("device {name} disappeared during scan"))?;
            if d.pool == pool {
                records.push((name, d.id));
            }
        }
        Ok(records)
    }

    pub fn devices(&self, pool: &str) -> Result<Vec<String>, String> {
        let _ids = IDS.lock().unwrap();
        Ok(self.records(pool)?.into_iter().map(|(n, _)| n).collect())
    }

    /// Creates `d`, an empty device, recorded as `name` in place of any device recorded there
    /// before. Or, given `origin`, a snapshot of that device; `d` must then be the origin's but
    /// for its info. An active origin is suspended meanwhile, so the snapshot holds all its writes.
    pub fn create(&self, name: &str, d: &Dev, origin: Option<&str>) -> Result<(), String> {
        self.create_from(name, d, origin, None)
    }

    // A shard or seed is active under its node-specific raw export name, rather than
    // the conventional Volume stack. Suspend the actual thin mapping.
    pub fn create_from(
        &self,
        name: &str,
        d: &Dev,
        origin: Option<&str>,
        raw: Option<&str>,
    ) -> Result<(), String> {
        self.create_with(name, d, origin, raw, Dev::record)
    }

    // Format the reservation with the child's assigned ID. This runs under
    // IDS; the formatter may seal the record but must not perform I/O.
    pub(crate) fn create_with(
        &self,
        name: &str,
        d: &Dev,
        origin: Option<&str>,
        raw: Option<&str>,
        record: impl FnOnce(&Dev) -> String,
    ) -> Result<(), String> {
        d.format.check_size(d.gib)?;
        let source = match origin {
            None => None,
            Some(o) => {
                let src = self.checked(o)?.ok_or(format!("no device {o}"))?;
                if o == name
                    || src.pool != d.pool
                    || src.id != d.id
                    || src.gib != d.gib
                    || src.format != d.format
                    || src.key != d.key
                {
                    return Err(format!("invalid snapshot origin {o}"));
                }
                Some((o, src))
            }
        };
        self.delete(name)?;
        // volume-*.new sorts above snapshot-*. Reserve and flush independent
        // children before queuing on their shared origin. reserve_with drops
        // both pool and IDS locks before we take the lower record lock.
        with_records(name, origin.filter(|&o| o > name), || {
            let id = self.reserve_with(name, d, record)?;
            let lower = origin.filter(|&o| o < name).map(record_lock);
            let _lower = lower.as_ref().map(|lock| lock.lock().unwrap());
            self.create_locked(name, d, id, source, raw)
        })
    }

    fn create_locked(
        &self,
        name: &str,
        d: &Dev,
        id: u32,
        source: Option<(&str, Dev)>,
        raw: Option<&str>,
    ) -> Result<(), String> {
        let mut interrupted = false;
        let mut message = |m: &str| {
            let args = ["message", &format!("blip-{}", d.pool), "0", m];
            // A killed helper may have committed the create before losing
            // its exit status. Keep the durable reservation for retry/delete.
            interrupted = true;
            let out = change_output(&self.directory, "dmsetup", &args)?;
            interrupted = out.status.code().is_none();
            check_change(&args, &out)
        };
        let r = {
            match source {
                Some((o, src)) => {
                    // A deletion while waiting for the origin may have recycled this id.
                    self.revalidate(o, &src)
                        .inspect_err(|_| drop(fs::remove_file(self.dir.join(name))))?;
                    let oid = src.id;
                    // Devices are active as blip-<uid>, named <kind>-<uid>, with any layers
                    // over blip-<uid>-raw.
                    let dm = format!("blip-{}", o.split_once('-').map_or(o, |(_, uid)| uid));
                    let live: Vec<String> = if let Some(raw) = raw {
                        vec![raw.to_owned()]
                    } else {
                        let mut live = Vec::new();
                        for layer in [dm.clone(), format!("{dm}-int"), format!("{dm}-raw")] {
                            if mapped(&layer)
                                .inspect_err(|_| drop(fs::remove_file(self.dir.join(name))))?
                            {
                                live.push(layer);
                            }
                        }
                        live
                    };
                    // Capture can run before Volume activation on restart. Check
                    // the surviving bottom layer before resuming or suspending it.
                    if o.starts_with("volume-")
                        && let Some(bottom) = live.last()
                    {
                        src.check_mapping(bottom)
                            .inspect_err(|_| drop(fs::remove_file(self.dir.join(name))))?;
                    }
                    if let Err(e) = resume_stack(&self.directory, &live) {
                        let _ = fs::remove_file(self.dir.join(name));
                        return Err(e);
                    }
                    let r = live
                        .iter()
                        .try_for_each(|dm| set_suspended(&self.directory, dm, true));
                    let r = r.and_then(|_| message(&format!("create_snap {id} {oid}")));
                    // Return directly on cleanup failure: create_snap may have
                    // succeeded, so keep the record for deletion on retry.
                    resume_stack(&self.directory, &live)?;
                    r
                }
                None => message(&format!("create_thin {id}")),
            }
        };
        if r.is_err() && !interrupted {
            let _ = fs::remove_file(self.dir.join(name));
        }
        r
    }

    /// Renames device `from` to `to`, which must not exist.
    pub fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        let e = |e: std::io::Error| format!("{}: {e}", self.dir.display());
        with_records(from, Some(to), || {
            // Listing the directory while a file is renamed could miss it, and reuse its id.
            let _ids = IDS.lock().unwrap();
            rustix::fs::renameat_with(
                &self.directory,
                from,
                &self.directory,
                to,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|err| e(err.into()))
        })?;
        self.sync_dir().map_err(e)
    }

    fn revalidate(&self, name: &str, expected: &Dev) -> Result<(), String> {
        if self.checked(name)?.as_ref() != Some(expected) {
            return Err(format!("device {name} changed"));
        }
        Ok(())
    }

    /// Deletes the device recorded as `name`, if any. It must not be active.
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let Some(d) = self.checked(name)? else {
            return Ok(());
        };
        let record = record_lock(name);
        let _record = record.lock().unwrap();
        let lock = dm_lock(&d.pool);
        let _dm = lock.lock().unwrap();
        self.revalidate(name, &d)?;
        let pool = format!("blip-{}", d.pool);
        match change(
            &self.directory,
            &["message", &pool, "0", &format!("delete {}", d.id)],
        ) {
            Err(e) if !e.contains("No data available") => return Err(e),
            _ => {}
        }
        // A completed deletion must not resurrect a published record after
        // a crash, even if there is no subsequent reservation to sync it.
        fs::remove_file(self.dir.join(name))
            .and_then(|_| self.sync_dir())
            .map_err(|e| format!("{name}: {e}"))
    }

    /// Activates the device recorded as `name` at `path(dm)`.
    pub fn activate(&self, dm: &str, name: &str) -> Result<(), String> {
        let d = self.checked(name)?.ok_or(format!("no device {name}"))?;
        self.activate_checked(dm, name, &d)
    }

    // Bind activation to the exact record the caller checked, including a
    // clone bitmap authenticated by the destination's seal.
    pub(crate) fn activate_checked(&self, dm: &str, name: &str, d: &Dev) -> Result<(), String> {
        let lock = record_lock(name);
        let _record = lock.lock().unwrap();
        self.revalidate(name, d)?;
        if mapped(dm)? {
            return d.resume_mapping(&self.directory, dm);
        }
        self.create_mapping(dm, &d.table())
    }

    // A replacement daemon must not recycle staging devices underneath an
    // orphaned clone constructor or discard. Both inherit the state lock.
    pub(crate) fn create_mapping(&self, dm: &str, table: &str) -> Result<(), String> {
        let out = change_output(
            &self.directory,
            "dmsetup",
            &["create", dm, "--table", table],
        )?;
        check_change(&["create", dm], &out)
    }

    // An orphaned removal must also finish before a replacement can create
    // another device under the same private name.
    pub(crate) fn remove_mapping(&self, dm: &str) -> Result<(), String> {
        if mapped(dm)? {
            change(&self.directory, &["remove", "--retry", dm])?;
        }
        Ok(())
    }

    /// Also used on restart and finalization, before deleting a staging disk.
    pub(crate) fn close_staging(&self, dm: &str) -> Result<(), String> {
        self.remove_mapping(&format!("{dm}-chunks"))?;
        self.remove_mapping(dm)
    }

    fn discard(&self, args: &[&str]) -> Result<(), String> {
        let out = change_output(&self.directory, "blkdiscard", args)?;
        if !out.status.success() {
            return Err(format!(
                "blkdiscard {}: {} {}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    }

    /// Discard validated, aligned byte ranges on an unpublished mapping only.
    /// Callers must still prove hydration or mapping removal before publication.
    pub(crate) fn discard_ranges(
        &self,
        dm: &str,
        ranges: impl Iterator<Item = (u64, u64)>,
        stopped: impl Fn() -> bool,
    ) -> Result<(), String> {
        let mut ranges = ranges.peekable();
        let Some((at, len)) = ranges.next() else {
            return Ok(());
        };
        if stopped() {
            return Err("stopped".into());
        }
        let dev = path(dm);
        if ranges.peek().is_none() {
            return self.discard(&["-o", &at.to_string(), "-l", &len.to_string(), &dev]);
        }
        self.discard_many(
            &format!("{dm}-chunks"),
            &device_number(&dev)?,
            std::iter::once((at, len)).chain(ranges),
            stopped,
        )
    }

    fn discard_many(
        &self,
        chunks: &str,
        number: &str,
        mut ranges: impl Iterator<Item = (u64, u64)>,
        stopped: impl Fn() -> bool,
    ) -> Result<(), String> {
        use std::fmt::Write as _;
        // Bound both --table and the number of linear targets. Offsets on
        // the underlying disk stay absolute as the packed view restarts.
        let mut table = String::new();
        loop {
            table.clear();
            let mut sectors = 0;
            for (at, len) in ranges.by_ref().take(1024) {
                let (at, len) = (at / 512, len / 512);
                writeln!(table, "{sectors} {len} linear {number} {at}").unwrap();
                sectors += len;
            }
            if table.is_empty() {
                return Ok(());
            }
            if stopped() {
                return Err("stopped".into());
            }
            self.create_mapping(chunks, table.trim_end())?;
            let result =
                check_staging(chunks, &table).and_then(|()| self.discard(&[&path(chunks)]));
            change(&self.directory, &["remove", "--retry", chunks])?;
            result?;
        }
    }

    /// A Volume may have crashed with any prefix of its stack suspended.
    pub fn activate_volume(&self, d: &Dev, top: &str) -> Result<(), String> {
        let uid = top.strip_prefix("blip-").ok_or("invalid volume mapping")?;
        let lock = record_lock(&format!("volume-{uid}"));
        let _record = lock.lock().unwrap();
        crypt::open_with(&d.stack(top, top), false, |i, dm| {
            if i == 0 {
                d.resume_mapping(&self.directory, dm)
            } else {
                resume(&self.directory, dm)
            }
        })
    }

    // Under IDS, scan once per pool after taking the directory lock. Only reserve_with
    // introduces IDs; publication preserves them. Never rewind on failure or
    // deletion. After restart or at the 24-bit limit, scan before reusing any ID.
    fn allocate(&self, pool: &str) -> Result<u32, String> {
        let mut next = self.next_id.lock().unwrap();
        if let Some(cursor) = next.as_mut().and_then(|ids| ids.get_mut(pool))
            && let Some(id) = cursor.take()
        {
            return Ok(id);
        }
        let records = self.records(pool)?;
        let high = records.iter().map(|(_, id)| *id).max();
        let start = high.map_or(0, |id| id.saturating_add(1));
        let mut cursor = if next.is_some() && start < LIMIT {
            Cursor {
                next: start,
                skip: HashSet::new(),
            }
        } else {
            Cursor {
                next: 0,
                skip: records.into_iter().map(|(_, id)| id).collect(),
            }
        };
        let id = cursor
            .take()
            .ok_or_else(|| format!("no free thin IDs in pool {pool}"))?;
        if let Some(ids) = next.as_mut() {
            ids.insert(pool.into(), cursor);
        }
        Ok(id)
    }

    /// Serialize with pool teardown until the record is visible to devices().
    /// From then on the record pins the pool and its lock excludes deletion:
    /// unrelated creates can overlap both syncs and the subsequent dmsetup.
    fn reserve_with(
        &self,
        name: &str,
        d: &Dev,
        record: impl FnOnce(&Dev) -> String,
    ) -> Result<u32, String> {
        let err = |e| format!("{name}: {e}");
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir).map_err(err)?;
        let lock = dm_lock(&d.pool);
        let pool_guard = lock.lock().unwrap();
        let _ids = IDS.lock().unwrap();
        if self.checked(name)?.is_some() {
            return Err(format!("device {name} already reserved"));
        }
        let id = self.allocate(&d.pool)?;
        let line = record(&Dev { id, ..d.clone() });
        tmp.write_all(line.as_bytes()).map_err(err)?;
        let file = tmp
            .persist_noclobber(self.dir.join(name))
            .map_err(|e| err(e.error))?;
        drop(_ids);
        drop(pool_guard);
        // Linux reports writeback errors to descriptors open at the time of
        // failure. Reopening by name here could miss an earlier I/O error.
        if let Err(e) = file.sync_all().and_then(|_| self.sync_dir()) {
            let _ = fs::remove_file(self.dir.join(name));
            return Err(err(e));
        }
        Ok(id)
    }
}

pub(crate) fn device_record(name: &str) -> bool {
    (name.starts_with("snapshot-") || name.starts_with("volume-") || name.starts_with("image-"))
        && !name.ends_with(".ready")
}

pub(crate) fn mapped(dm: &str) -> Result<bool, String> {
    let p = path(dm);
    Path::new(&p).try_exists().map_err(|e| format!("{p}: {e}"))
}

pub(crate) fn check_staging(dm: &str, table: &str) -> Result<(), String> {
    let live = run("dmsetup", &["table", dm])?;
    if !live.split_whitespace().eq(table.split_whitespace()) {
        return Err(format!("{dm}: unexpected staging table"));
    }
    Ok(())
}

/// Deactivates `path(dm)`, if active. Fails while it is open, e.g. by a VM.
pub fn deactivate(dm: &str) -> Result<(), String> {
    if !mapped(dm)? {
        return Ok(());
    }
    run("dmsetup", &["remove", "--retry", dm]).map(drop)
}

pub(crate) fn device_number(path: &str) -> Result<String, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !m.file_type().is_block_device() {
        return Err(format!("{path}: expected block device"));
    }
    Ok(format!(
        "{}:{}",
        rustix::fs::major(m.rdev()),
        rustix::fs::minor(m.rdev())
    ))
}

pub fn path(dm: &str) -> String {
    format!("/dev/mapper/{dm}")
}

/// Runs blocking work off the async workers.
pub async fn blocking<T: Send + 'static>(
    thin: &Arc<Thin>,
    f: impl FnOnce(&Thin) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let thin = thin.clone();
    let r = tokio::task::spawn_blocking(move || f(&thin)).await;
    r.map_err(|e| e.to_string())?
}

#[cfg(test)]
#[path = "../tests/unit/thin.rs"]
pub(crate) mod tests;
