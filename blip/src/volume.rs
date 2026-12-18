//! The Volume control loop. A Volume is a writable device for VMs on one host, made blank or
//! from a Snapshot Ready on that host, and active, decoded, at `/dev/mapper/blip-<uid>`. From
//! a Snapshot in the same format, it is an instant copy-on-write thin snapshot; into another
//! format, it is rewritten with a key of its own, and usable while that happens.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::{Informer, Meta, Resource};

use crate::cache;
use crate::controller::Reconciler;
use crate::crypt::{self, Format};
use crate::pool::{self, DiskPool};
use crate::snapshot::{self, Snapshot};
use crate::stripe::Parent;
use crate::thin::{self, Dev, Thin, blocking, device_number, path};
use crate::{feed, run};

pub(crate) mod state;
use state::State;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Volume {
    api_version: String,
    kind: String,
    pub metadata: Meta,
    pub spec: Spec,
    pub status: Value,
}

impl Resource for Volume {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

impl Volume {
    pub fn uses(&self, snapshot: &str) -> bool {
        self.spec.snapshot == snapshot
    }

    pub fn available(&self) -> bool {
        matches!(self.status["phase"].as_str(), Some("Ready" | "Copying"))
            && Path::new(&device(&self.metadata.uid)).exists()
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Spec {
    /// The Snapshot in the same namespace to start from.
    pub snapshot: String,
    /// The size of a blank Volume, which has no Snapshot.
    #[serde(rename = "sizeGiB")]
    pub size_gib: u64,
    pub encrypted: bool,
    pub integrity: String,
}

/// The device of Volume `uid`, once active.
pub fn device(uid: &str) -> String {
    format!("/dev/mapper/blip-{uid}")
}

/// How many Snapshots back a Volume remembers, to copy its own Snapshots incrementally.
const ANCESTORS: usize = 16;

pub struct Volumes {
    pub node: String,
    pub complete_only: bool,
    pub thin: Arc<Thin>,
    pub pools: Arc<Informer<DiskPool>>,
    pub snapshots: Arc<Informer<Snapshot>>,
}

impl Reconciler for Volumes {
    type Obj = Volume;
    const LABEL: &'static str = "operation=\"volume\"";

    async fn reconcile(&self, v: &Volume) -> Result<Value, String> {
        let s = &v.spec;
        if s.snapshot.is_empty() == (s.size_gib == 0) {
            return Err("spec needs exactly one of snapshot and sizeGiB".into());
        }
        let format = Format {
            encrypted: s.encrypted,
            integrity: s.integrity.clone(),
        };
        format.check()?;
        if s.snapshot.is_empty() {
            format.check_size(s.size_gib)?;
        }
        let (pools, snapshots) = (self.pools.clone(), self.snapshots.clone());
        let (node, complete_only) = (self.node.clone(), self.complete_only);
        let v = v.clone();
        blocking(&self.thin, move |thin| {
            Disk {
                thin,
                pools: &pools,
                snapshots: &snapshots,
                node: &node,
                complete_only,
                name: format!("volume-{}", v.metadata.uid),
                top: format!("blip-{}", v.metadata.uid),
                format,
            }
            .reconcile(&v)
        })
        .await
    }

    /// Fails while a VM still has the device open.
    async fn finalize(&self, v: &Volume) -> Result<(), String> {
        let uid = v.metadata.uid.clone();
        blocking(&self.thin, move |thin| {
            let (name, top) = (format!("volume-{uid}"), format!("blip-{uid}"));
            let all = [
                "", "-chunks", "-seed", "-dst", "-int", "-raw", "-meta", "-src", "-src-int",
                "-src-raw",
            ];
            for s in all {
                thin::deactivate(&format!("{top}{s}"))?;
            }
            for n in [format!("{name}.clone"), format!("{name}.new"), name] {
                thin.delete(&n)?;
            }
            Ok(())
        })
        .await
    }
}

const WAIT_POOL: &str = "waiting for the disk pool";
const WAIT_SPACE: &str = "waiting for disk pool space";

fn pending(message: impl AsRef<str>) -> Value {
    json!({"phase": "Pending", "message": message.as_ref()})
}

/// One blocking reconcile. The informer handles are live, but no watch or
/// capacity lock is held during device operations.
struct Disk<'a> {
    thin: &'a Thin,
    pools: &'a Informer<DiskPool>,
    snapshots: &'a Informer<Snapshot>,
    node: &'a str,
    complete_only: bool,
    name: String,
    top: String,
    format: Format,
}

impl Disk<'_> {
    fn reconcile(&self, v: &Volume) -> Result<Value, String> {
        let current = state::load(self.thin, &self.name)?;
        if matches!(current, State::Fresh | State::Preparing(_))
            && (!v.status["sizeGiB"].is_null() || thin::mapped(&self.top)?)
        {
            return Err(format!("missing device {}", self.name));
        }
        if let Some(d) = current.destination() {
            if !self.up(&d.pool)? {
                return Ok(pending(WAIT_POOL));
            }
            if !matches!(current, State::Preparing(_)) && d.format != self.format {
                return Err("format cannot change".into());
            }
        }
        // After the flush barrier the source can already be gone. Neither
        // promotion nor ordinary activation needs a Snapshot lookup.
        match current {
            State::Local(d) => self.activate(&d),
            State::Finishing(d, c) => self.finish(&d, &c),
            State::Copying(d, c) => self.provision(v, Some((&d, &c))),
            State::Fresh => self.provision(v, None),
            State::Preparing(_) => {
                close_seed(&self.top)?;
                self.thin.delete(&format!("{}.clone", self.name))?;
                self.thin.delete(&format!("{}.new", self.name))?;
                self.provision(v, None)
            }
        }
    }

    fn activate(&self, d: &Dev) -> Result<Value, String> {
        self.thin.activate_volume(d, &self.top)?;
        if !writable_ready(self.thin, &d.pool, None) {
            return Ok(pending(WAIT_POOL));
        }
        Ok(status(d, "Ready", 100, ""))
    }

    // Re-read after publication or promotion. A staged destination or a
    // surviving metadata record is never enough to publish Ready.
    fn published(&self) -> Result<Value, String> {
        let d = state::capture(self.thin, &self.name)?
            .ok_or_else(|| format!("incomplete device {}", self.name))?;
        if !self.up(&d.pool)? {
            return Ok(pending(WAIT_POOL));
        }
        self.activate(&d)
    }

    fn ready_pools(&self) -> Vec<String> {
        let mut keys = HashMap::new();
        let mut pools = Vec::new();
        for key in self.pools.keys() {
            if let Some(p) = self.pools.get(&key) {
                keys.insert(p.metadata.uid.clone(), key);
                if ready_here(&p, self.node) {
                    pools.push(p.metadata.uid.clone());
                }
            }
        }
        std::mem::swap(&mut *self.thin.pool_keys.lock().unwrap(), &mut keys);
        pools
    }

    // The hint saves an inventory scan for an existing disk, never a UID,
    // assignment, readiness or probe check. Names can be reused.
    fn ready_pool(&self, uid: &str) -> bool {
        if !self.thin.verified(uid) {
            return false;
        }
        let key = self.thin.pool_keys.lock().unwrap().get(uid).cloned();
        match key {
            Some(key) => self
                .pools
                .get(&key)
                .is_some_and(|p| p.metadata.uid == uid && ready_here(&p, self.node)),
            None => self.ready_pools().iter().any(|p| p == uid),
        }
    }

    fn up(&self, uid: &str) -> Result<bool, String> {
        Ok(self.ready_pool(uid)
            && Path::new(&pool::device(uid))
                .try_exists()
                .map_err(|e| format!("pool {uid}: {e}"))?)
    }

    // A rewrite materializes even the holes. Include space for tags and the
    // journal. This is a placement check, not a reservation against other writers.
    fn destination(&self, gib: u64, rewrite: bool) -> Result<Option<Dev>, String> {
        self.format.check_size(gib)?;
        let mib = if rewrite {
            self.format.raw(gib) >> 11
        } else {
            1
        };
        Ok(self
            .thin
            .pick_with_space(&self.ready_pools(), mib)
            .map(|pool| Dev {
                pool,
                gib,
                format: self.format.clone(),
                key: crypt::key(&self.format),
                ..Dev::default()
            }))
    }

    fn provision(&self, v: &Volume, copying: Option<(&Dev, &Dev)>) -> Result<Value, String> {
        let what = &v.spec.snapshot;
        let snap = if what.is_empty() {
            None
        } else {
            self.snapshots
                .get(&(v.metadata.namespace.clone(), what.clone()))
                .filter(|s| s.matches_volume(v))
        };
        if snap.is_none() && v.metadata.annotations.contains_key(snapshot::SNAPSHOT_UID) {
            return Err(format!("pinned Snapshot {what} is gone"));
        }
        if what.is_empty() {
            return self.blank(v.spec.size_gib, copying);
        }
        if let Some(s) = snap.as_deref().filter(|s| s.spec.striping.is_some()) {
            return self.striped(v, s, copying);
        }
        if copying.is_some_and(|(_, c)| c.info.starts_with("stripe-")) {
            return Err("striped Snapshot is gone".into());
        }
        let Some(s) = snap else {
            return Ok(wait_snapshot(what));
        };
        self.mirrored(&s, copying)
    }

    fn mirrored(&self, s: &Snapshot, copying: Option<(&Dev, &Dev)>) -> Result<Value, String> {
        let what = &s.metadata.name;
        let origin = snapshot::state(&s.metadata.uid);
        let Some(source) = self.thin.checked(&origin)? else {
            return Ok(wait_snapshot(what));
        };
        if !self.up(&source.pool)? {
            return Ok(pending(WAIT_POOL));
        }
        if let Some((d, c)) = copying {
            if c.info != origin
                || c.format != source.format
                || c.key != source.key
                || d.gib != source.gib
            {
                return Err("clone source cannot change".into());
            }
        } else if source.format == self.format {
            let d = Dev {
                info: fork_info(s),
                ..source
            };
            state::create_local(self.thin, &self.name, &d, Some(&origin), None)?;
            return self.published();
        } else {
            let Some(mut d) = self.destination(source.gib, true)? else {
                return Ok(pending(WAIT_SPACE));
            };
            d.info = format!("parent:{}", s.metadata.uid);
            // Only the publication of the dependency must serialize with the
            // Snapshot finalizer, not placement, activation or hydration.
            snapshot::start_rewrite(self.thin, &origin, source.clone(), |src| {
                let c = Dev {
                    id: 0,
                    pool: d.pool.clone(),
                    gib: 1,
                    info: origin.clone(),
                    ..src
                };
                start_clone(self.thin, &self.name, &self.top, &d, &c, None)
            })?;
        }
        let from = format!("{}-src-raw", self.top);
        self.thin.activate_checked(&from, &origin, &source)?;
        self.copy(
            copying,
            &path(&from),
            Some(&source.pool),
            false,
            &format!("copying snapshot {what}"),
        )
    }

    fn blank(&self, size: u64, copying: Option<(&Dev, &Dev)>) -> Result<Value, String> {
        let zero = needs_zeroing(&self.format, size, copying)?;
        if copying.is_none() {
            let Some(d) = self.destination(size, zero)? else {
                return Ok(pending(WAIT_SPACE));
            };
            if !zero {
                state::create_local(self.thin, &self.name, &d, None, None)?;
                return self.published();
            }
            let c = metadata(&d, "zeros".into());
            start_clone(self.thin, &self.name, &self.top, &d, &c, None)?;
        }
        let from = format!("{}-src", self.top);
        crypt::open(&[(from.clone(), format!("0 {} zero", size << 21))], true)?;
        self.copy(copying, &path(&from), None, false, "writing zeros")
    }

    fn striped(
        &self,
        v: &Volume,
        s: &Snapshot,
        copying: Option<(&Dev, &Dev)>,
    ) -> Result<Value, String> {
        if self.complete_only {
            s.check_complete_reader()?;
        }
        let id = &s.metadata.uid;
        let info = format!("stripe-{id}");
        if copying.is_some_and(|(_, c)| c.info != info) {
            return Err("striped Snapshot cannot change".into());
        }
        let what = &v.spec.snapshot;
        let waiting = || pending(format!("waiting for striped snapshot {what}"));
        let host = &s.status["hosts"][self.node];
        let Some(pool) = stripe_pool(host, self.complete_only, |uid| self.ready_pool(uid)) else {
            return Ok(waiting());
        };
        let view = cache::view(&cache::id(id, self.node));
        let deleting = !s.metadata.deletion_timestamp.is_empty();
        if (deleting && copying.is_none())
            || !thin::mapped(&view)?
            || (self.complete_only
                && !crate::stripe::complete_reader(self.thin, s, self.node, pool))
        {
            return Ok(waiting());
        }
        let view = path(&view);
        // A capture must not inherit a live clone's dependency. Only an
        // on-demand clone that actually needs the view has to look for one.
        let demand = || {
            s.on_demand()
                && !deleting
                && !self
                    .snapshots
                    .keys()
                    .into_iter()
                    .filter(|k| k.0 == v.metadata.namespace)
                    .filter_map(|k| self.snapshots.get(&k))
                    .any(|child| crate::capture(&child) == v.metadata.name)
        };
        let lazy = if copying.is_some() {
            demand()
        } else {
            let gib = s.status["sizeGiB"].as_u64().ok_or("missing stripe size")?;
            let parent = Parent::open(self.thin, id, self.node, gib, &self.format);
            if let Some(p) = &parent
                && p.full()
            {
                p.fork(self.thin, &self.name, format!("stripe:{id}"))?;
                return self.published();
            }
            let lazy = demand();
            let Some(mut d) = self.destination(gib, !lazy)? else {
                return Ok(pending(WAIT_SPACE));
            };
            // Same-format clones keep the parent's key so raw chunks remain comparable.
            if let Some(p) = &parent {
                d.info = format!("stripe:{id}");
                d.key = p.dev.key.clone();
            } else {
                d.info = format!("parent:{id}");
            }
            let partial = parent
                .as_ref()
                .filter(|_| {
                    lazy && pool == d.pool
                        && s.status["encrypted"] == false
                        && s.status["integrity"] == ""
                })
                .map(|p| (p, view.as_str()));
            // The shared view already decodes the source.
            let c = metadata(&d, info);
            start_clone(self.thin, &self.name, &self.top, &d, &c, partial)?;
            lazy
        };
        self.copy(
            copying,
            &view,
            Some(pool),
            lazy,
            &format!("copying striped snapshot {what}"),
        )
    }

    fn copy(
        &self,
        copying: Option<(&Dev, &Dev)>,
        from: &str,
        source_pool: Option<&str>,
        demand: bool,
        message: &str,
    ) -> Result<Value, String> {
        // A fresh clone must cross the same sealed publication boundary as a
        // recovered clone. Never hydrate directly from the requested records.
        let published;
        let (d, c) = match copying {
            Some(pair) => pair,
            None => {
                published = state::load(self.thin, &self.name)?;
                let State::Copying(d, c) = &published else {
                    return Err(format!("no device {}", self.name));
                };
                (d, c)
            }
        };
        let start = std::time::Instant::now();
        let copied = self.hydrate(d, c, from, demand)?;
        tenon_client::metrics::observe("blip_volume_hydrate_duration_seconds", "", start.elapsed());
        if copied == 100 {
            state::flushed(self.thin, &self.name, d, c)?;
            return self.finish(d, c);
        }
        if !writable_ready(self.thin, &d.pool, source_pool) {
            return Ok(pending(WAIT_POOL));
        }
        let mut st = status(d, "Copying", copied, message);
        if let Some(uid) = c.info.strip_prefix("stripe-") {
            st["snapshotUID"] = uid.into();
            st["demand"] = demand.into();
        }
        Ok(st)
    }
}

fn wait_snapshot(what: &str) -> Value {
    pending(format!("waiting for snapshot {what} on this host"))
}

fn ready_here(p: &DiskPool, node: &str) -> bool {
    p.metadata
        .labels
        .get(crate::NODE)
        .is_some_and(|n| n == node)
        && p.metadata.deletion_timestamp.is_empty()
        && p.status["phase"] == "Ready"
}

// Snapshot status and live views can outlast the disk backing a stripe.
fn stripe_pool(
    host: &Value,
    complete_only: bool,
    ready: impl FnOnce(&str) -> bool,
) -> Option<&str> {
    if host["phase"] != "Ready" && (complete_only || host["phase"] != "Hydrating") {
        return None;
    }
    host["shardPool"].as_str().filter(|uid| ready(uid))
}

fn fork_info(s: &Snapshot) -> String {
    let mut info = format!("parent:{} {}", s.metadata.uid, s.metadata.name);
    for name in s.status["ancestors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(ANCESTORS - 1)
    {
        info.push(' ');
        info.push_str(name);
    }
    info
}

// The metadata device stays on the destination pool. Blanks and shared
// stripe views are already plaintext when they reach dm-clone.
fn metadata(d: &Dev, info: String) -> Dev {
    Dev {
        pool: d.pool.clone(),
        gib: 1,
        key: "-".into(),
        info,
        ..Dev::default()
    }
}

// Only plain thin holes read as plaintext zeros. Write zeros through the
// destination stack to produce ciphertext and/or initialize integrity tags.
fn needs_zeroing(format: &Format, gib: u64, copying: Option<(&Dev, &Dev)>) -> Result<bool, String> {
    if let Some((d, c)) = copying
        && (format.plain() || d.gib != gib || c.info != "zeros" || !c.format.plain())
    {
        return Err("clone source cannot change".into());
    }
    Ok(!format.plain())
}

// A probe can fail during activation or hydration. Unfinished clones may
// still depend on a separate source pool.
fn writable_ready(thin: &Thin, pool: &str, source: Option<&str>) -> bool {
    thin.verified(pool) && source.is_none_or(|uid| thin.verified(uid))
}

/// The status of a Volume stored as `d`, whose info lists the Snapshots it descends from.
fn status(d: &Dev, phase: &str, copied: u64, message: &str) -> Value {
    let f = &d.format;
    let (_, ancestors) = snapshot::lineage(&d.info);
    let mut st = json!({
        "phase": phase, "copied": copied, "message": message, "sizeGiB": d.gib,
        "encrypted": f.encrypted, "integrity": f.integrity, "ancestors": ancestors,
    });
    if phase == "Ready" {
        // Status is merge-patched: omission would retain a previous true.
        st["demand"] = Value::Null;
    }
    if let Some(uid) = d.info.strip_prefix("stripe:") {
        st["snapshotUID"] = uid.into();
    }
    st
}

fn start_clone(
    thin: &Thin,
    name: &str,
    top: &str,
    d: &Dev,
    c: &Dev,
    partial: Option<(&Parent, &str)>,
) -> Result<(), String> {
    let (new, clone) = (format!("{name}.new"), format!("{name}.clone"));
    let prepare = || {
        state::prepare(thin, name, c)?;
        thin.create(&clone, c, None)
    };
    if let Some((p, view)) = partial
        && let Some(have) = p.stage_partial(thin, &new, d)?
    {
        prepare()?;
        let seeded = seed_clone(thin, name, top, view, have);
        close_seed(top)?;
        match seeded {
            Ok(()) => return state::publish_clone(thin, name),
            Err(e) => eprintln!("{name}: cannot reuse local chunks: {e}"),
        }
        // Never reuse a failed attempt's bitmap with a fresh disk.
        thin.delete(&clone)?;
    }
    thin.create(&new, d, None)?;
    prepare()?;
    state::publish_clone(thin, name)
}

// dm-clone treats a discard as hydration without copying. Use it only on a
// private, unpublished clone with passdown disabled, then remove that table
// so the guest gets normal discard semantics. A crash leaves Preparing, never
// a bitmap to reconstruct from a newer set of marks or replay over VM writes.
fn seed_clone(thin: &Thin, name: &str, top: &str, view: &str, have: &[u8]) -> Result<(), String> {
    let (meta, dst) = (format!("{top}-meta"), format!("{top}-dst"));
    let (seed, chunks) = (format!("{top}-seed"), format!("{top}-chunks"));
    thin.activate(&meta, &format!("{name}.clone"))?;
    thin.activate(&dst, &format!("{name}.new"))?;
    let (meta, dst, src) = (
        device_number(&path(&meta))?,
        device_number(&path(&dst))?,
        device_number(view)?,
    );
    let sectors = have.len() as u64 * (crate::stripe::CHUNK / 512);
    let table =
        format!("0 {sectors} clone {meta} {dst} {src} 128 2 no_hydration no_discard_passdown");
    let create = |dm: &str, table: &str| {
        thin.create_mapping(dm, table)?;
        let live = run("dmsetup", &["table", dm])?;
        if !live.split_whitespace().eq(table.split_whitespace()) {
            return Err(format!("{dm}: unexpected staging table"));
        }
        Ok(())
    };
    create(&seed, &table)?;
    let check = |done| {
        let status = run("dmsetup", &["status", &seed])?;
        if !seed_status(&status, sectors, done) {
            return Err(format!("{seed}: {status}"));
        }
        Ok(())
    };
    check(0)?;
    let number = device_number(&path(&seed))?;
    // One discard per batch rather than a process per stripe. Bound --table
    // to at most 1024 linear targets even with alternating chunks.
    const BATCH: usize = 2048;
    let mut done = 0;
    for (i, batch) in have.chunks(BATCH).enumerate() {
        let (table, len) = seed_table(&number, i * BATCH, batch);
        if len != 0 {
            create(&chunks, &table)?;
            thin.discard_mapping(&chunks)?;
            thin::deactivate(&chunks)?;
            done += len / 128;
        }
    }
    std::fs::File::open(path(&seed))
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("{seed}: {e}"))?;
    check(done)
}

fn close_seed(top: &str) -> Result<(), String> {
    for suffix in ["-chunks", "-seed", "-dst", "-meta"] {
        thin::deactivate(&format!("{top}{suffix}"))?;
    }
    Ok(())
}

fn seed_table(device: &str, first: usize, have: &[u8]) -> (String, u64) {
    let chunk = crate::stripe::CHUNK / 512;
    let mut offset = first as u64 * chunk;
    let mut sectors = 0;
    let mut rows = Vec::new();
    for run in have.chunk_by(|a, b| a == b) {
        let len = run.len() as u64 * chunk;
        if run[0] == 1 {
            rows.push(format!("{sectors} {len} linear {device} {offset}"));
            sectors += len;
        }
        offset += len;
    }
    (rows.join("\n"), sectors)
}

fn seed_status(status: &str, sectors: u64, done: u64) -> bool {
    regions(status, sectors) == Some((done, sectors / 128, 0))
        && status.split_whitespace().skip(8).take(3).eq([
            "2",
            "no_hydration",
            "no_discard_passdown",
        ])
}

impl Disk<'_> {
    /// Rewrites `from` with dm-clone, at `blip-<uid>` all along: what is not
    /// rewritten yet is decoded with the source's key and encoded with the Volume's.
    fn hydrate(&self, d: &Dev, c: &Dev, from: &str, demand: bool) -> Result<u64, String> {
        let (thin, name, top) = (self.thin, &self.name, self.top.as_str());
        let none = || format!("no device {name}");
        let clone = format!("{name}.clone");
        let meta = format!("{top}-meta");
        thin.activate_checked(&meta, &clone, c)?;
        let (int, view) = (format!("{top}-src-int"), format!("{top}-src"));
        let view = crypt::layers(&c.format, &c.key, d.gib, from, &int, &view);
        crypt::open(&view, true)?;
        let src = view.last().map_or(from.to_string(), |(n, _)| path(n));
        let dst = d.stack(top, &format!("{top}-dst"));
        // crypt::open reuses surviving layers by name. After restart, bind the
        // bottom mapping to the sealed destination before trusting clone progress.
        let bottom = &dst.first().ok_or_else(none)?.0;
        if thin::mapped(bottom)? {
            d.check_mapping(bottom)?;
        }
        crypt::open(&dst, false)?;
        let into = dst.last().ok_or_else(none)?;
        let src = device_number(&src)?;
        clone_device(top, &meta, &into.0, &src, d.gib << 21, demand)
    }

    // Replayable after a crash on either side of the table switch. The source
    // need no longer exist once the destination has been flushed.
    fn finish(&self, d: &Dev, c: &Dev) -> Result<Value, String> {
        let (thin, name, top) = (self.thin, &self.name, self.top.as_str());
        if thin::mapped(top)? {
            let stack = d.stack(top, top);
            promote(top, &stack.last().unwrap().1)?;
        }
        for suffix in ["-dst", "-meta", "-src", "-src-int", "-src-raw"] {
            thin::deactivate(&format!("{top}{suffix}"))?;
        }
        state::complete(thin, name, d, c)?;
        thin.delete(&format!("{name}.clone"))?;
        let mut st = self.published()?;
        if st["phase"] == "Ready"
            && let Some(uid) = c.info.strip_prefix("stripe-")
        {
            st["snapshotUID"] = uid.into();
        }
        Ok(st)
    }
}

fn promote(top: &str, table: &str) -> Result<(), String> {
    feed("dmsetup", &["load", top], table)?;
    run("dmsetup", &["resume", top]).map(drop)
}

/// Serve missing regions from src (major:minor) until the destination can stand alone.
fn clone_device(
    top: &str,
    meta: &str,
    into: &str,
    src: &str,
    sectors: u64,
    demand: bool,
) -> Result<u64, String> {
    let (meta, dst) = (path(meta), path(into));
    if thin::mapped(top)? {
        // Status reports counts, not identities. A surviving clone can be
        // complete for a different destination or still pinned to an old source.
        let table = run("dmsetup", &["table", top])?;
        let devices = [device_number(&meta)?, device_number(&dst)?, src.to_owned()];
        if !clone_matches(&table, sectors, devices.each_ref().map(String::as_str)) {
            return Err(format!("{top}: clone devices changed"));
        }
    } else {
        let flags = if demand { "1 no_hydration" } else { "0" };
        // 64 KiB regions, copied 2 MiB at a time with up to 8 MiB in flight.
        let table = format!(
            "0 {sectors} clone {meta} {dst} {src} 128 {flags} 4 hydration_threshold 128 hydration_batch_size 32"
        );
        feed("dmsetup", &["create", top], &table)?;
    }
    let status = run("dmsetup", &["status", top])?;
    let copied = progress(&status, sectors).ok_or_else(|| format!("{top}: {status}"))?;
    if copied == 100 {
        std::fs::File::open(path(top))
            .and_then(|f| f.sync_all())
            .map_err(|e| format!("{top}: {e}"))?;
    } else if !demand && status.split_whitespace().any(|s| s == "no_hydration") {
        run("dmsetup", &["message", top, "0", "enable_hydration"])?;
    }
    Ok(copied)
}

fn clone_matches(table: &str, sectors: u64, devices: [&str; 3]) -> bool {
    let fields: Vec<_> = table.split_whitespace().collect();
    matches!(fields.as_slice(), ["0", len, "clone", meta, dst, src, "128", ..]
        if !table.contains('\n') && len.parse() == Ok(sectors) && [*meta, *dst, *src] == devices)
}

fn regions(status: &str, sectors: u64) -> Option<(u64, u64, u64)> {
    let fields: Vec<_> = status.split_whitespace().collect();
    let ["0", len, "clone", _, _, "128", regions, active, .., "rw"] = fields.as_slice() else {
        return None;
    };
    let (done, all) = regions.split_once('/')?;
    let (done, all) = (done.parse::<u64>().ok()?, all.parse::<u64>().ok()?);
    if status.contains('\n')
        || len.parse::<u64>().ok()? != sectors
        || all == 0
        || all != sectors.div_ceil(128)
        || done > all
    {
        return None;
    }
    Some((done, all, active.parse().ok()?))
}

fn progress(status: &str, sectors: u64) -> Option<u64> {
    let (done, all, active) = regions(status, sectors)?;
    if done == all && active != 0 {
        return Some(99);
    }
    Some(done * 100 / all)
}

#[cfg(test)]
#[path = "../tests/unit/volume.rs"]
mod tests;
