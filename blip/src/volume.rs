//! The Volume control loop. A Volume is a writable device for VMs on one host, made blank or
//! from a Snapshot Ready on that host, and active, decoded, at `/dev/mapper/blip-<uid>`. From
//! a Snapshot in the same format, it is an instant copy-on-write thin snapshot; into another
//! format, it is rewritten with a key of its own, and usable while that happens.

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

fn readable_phase(host: &Value, complete_only: bool) -> bool {
    host["phase"] == "Ready" || (!complete_only && host["phase"] == "Hydrating")
}

// Snapshot status and live views can outlast the disk backing a stripe.
fn stripe_pool<'a>(host: &Value, pools: &'a [String], complete_only: bool) -> Option<&'a String> {
    if !readable_phase(host, complete_only) {
        return None;
    }
    pools.iter().find(|uid| host["shardPool"] == **uid)
}

fn stripe_backing(
    thin: &Thin,
    s: &Snapshot,
    node: &str,
    pools: &[String],
    complete_only: bool,
) -> Option<String> {
    let pool = stripe_pool(&s.status["hosts"][node], pools, complete_only)?;
    (!complete_only || crate::stripe::complete_reader(thin, s, node, pool)).then(|| pool.clone())
}

impl Reconciler for Volumes {
    type Obj = Volume;
    const LABEL: &'static str = "operation=\"volume\"";

    async fn reconcile(&self, v: &Volume) -> Result<Value, String> {
        let (s, uid) = (&v.spec, v.metadata.uid.clone());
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
        let key = (v.metadata.namespace.clone(), s.snapshot.clone());
        let snap = self.snapshots.get(&key).filter(|s| s.matches_volume(v));
        let complete_only = self.complete_only;
        let missing_origin =
            snap.is_none() && v.metadata.annotations.contains_key(snapshot::SNAPSHOT_UID);
        let provisioned = !v.status["sizeGiB"].is_null();
        let pools: Vec<_> = (self.pools.keys().into_iter())
            .filter_map(|k| self.pools.get(&k))
            .filter(|p| p.metadata.labels.get(crate::NODE) == Some(&self.node))
            .filter(|p| p.metadata.deletion_timestamp.is_empty())
            .filter(|p| p.status["phase"] == "Ready")
            .filter(|p| self.thin.verified(&p.metadata.uid))
            .map(|p| p.metadata.uid.clone())
            .collect();
        let stripe = snap
            .as_ref()
            .filter(|s| s.spec.striping.is_some())
            .map(|s| {
                let id = &s.metadata.uid;
                let view = cache::view(&cache::id(id, &self.node));
                // A new Snapshot must not inherit a live clone's dependency. Finish
                // localizing first, including for an on-demand disk saved on release.
                let demand = s.on_demand()
                    && s.metadata.deletion_timestamp.is_empty()
                    && !self
                        .snapshots
                        .keys()
                        .into_iter()
                        .filter(|k| k.0 == v.metadata.namespace)
                        .filter_map(|k| self.snapshots.get(&k))
                        .any(|child| crate::capture(&child) == v.metadata.name);
                (s.clone(), path(&view), demand)
            });
        let parent_uid = snap.as_ref().map(|s| s.metadata.uid.clone());
        let source = (!s.snapshot.is_empty()).then(|| {
            let ancestors = snap
                .as_ref()
                .map(|s| snapshot::ancestors(s))
                .unwrap_or_default();
            let state = snap.map(|s| snapshot::state(&s.metadata.uid));
            (state, [vec![s.snapshot.clone()], ancestors].concat())
        });
        let (size, what) = (s.size_gib, s.snapshot.clone());
        let node = self.node.clone();
        blocking(&self.thin, move |thin| {
            let pending = |m: String| Ok(json!({"phase": "Pending", "message": m}));
            let up = |pool: &str| {
                pools.iter().any(|uid| uid == pool) && Path::new(&pool::device(pool)).exists()
            };
            let (name, top) = (format!("volume-{uid}"), format!("blip-{uid}"));
            let clone = format!("{name}.clone");
            let current = state::load(thin, &name)?;
            let metadata = match &current {
                State::Fresh | State::Preparing(_) if provisioned || thin::mapped(&top)? => {
                    return Err(format!("missing device {name}"));
                }
                State::Fresh => None,
                State::Preparing(d)
                | State::Local(d)
                | State::Copying(d, _)
                | State::Finishing(d, _)
                    if !up(&d.pool) =>
                {
                    return pending("waiting for the disk pool".into());
                }
                State::Preparing(_) => {
                    close_seed(&top)?;
                    thin.delete(&clone)?;
                    thin.delete(&format!("{name}.new"))?;
                    None
                }
                State::Local(d) | State::Copying(d, _) | State::Finishing(d, _)
                    if d.format != format =>
                {
                    return Err("format cannot change".into());
                }
                State::Copying(_, c) => Some(c),
                State::Finishing(d, c) => {
                    finish(thin, &name, &top, d, c)?;
                    None
                }
                State::Local(_) => None,
            };
            // Same-format striped clones keep the parent's key so unchanged
            // raw chunks remain comparable even after a dm-clone rewrite.
            let start = |source: Dev, parent: Option<(&str, Parent)>| {
                let mut d = Dev {
                    pool: source.pool.clone(),
                    gib: source.gib,
                    format: format.clone(),
                    key: crypt::key(&format),
                    ..Dev::default()
                };
                if let Some((id, p)) = &parent {
                    d.info = format!("stripe:{id}");
                    d.key = p.dev.key.clone();
                } else if let Some(id) = &parent_uid {
                    d.info = format!("parent:{id}");
                }
                let c = Dev {
                    id: 0,
                    gib: 1,
                    ..source
                };
                let partial = match (&parent, &stripe) {
                    (Some((_, p)), Some((s, view, true)))
                        if s.status["hosts"][&node]["shardPool"] == d.pool
                            && s.status["encrypted"] == false
                            && s.status["integrity"] == "" =>
                    {
                        Some((p, view.as_str()))
                    }
                    _ => None,
                };
                start_clone(thin, &name, &top, &d, &c, partial)
            };
            // A rewrite materializes even the holes. Include space for tags
            // and the journal, and keep the clone metadata with its destination.
            // This is a placement check, not a reservation against other writers.
            let destination = |gib, rewrite| -> Result<_, String> {
                format.check_size(gib)?;
                let mib = if rewrite { format.raw(gib) >> 11 } else { 1 };
                Ok(thin.pick_with_space(&pools, mib))
            };
            let mut source_pool = None;
            // Made once; later changes to the Snapshot do not affect it.
            'make: {
                if matches!(current, State::Local(_) | State::Finishing(..)) {
                    break 'make;
                }
                if missing_origin {
                    return Err(format!("pinned Snapshot {what} is gone"));
                }
                let mut demand = false;
                let (from, message) = match &source {
                    None => {
                        let zero = needs_zeroing(&format, size, &current)?;
                        if metadata.is_none() {
                            let Some(pool) = destination(size, zero)? else {
                                return pending("waiting for disk pool space".into());
                            };
                            let mut d = Dev {
                                pool,
                                gib: size,
                                key: "-".into(),
                                ..Dev::default()
                            };
                            if !zero {
                                state::create_local(thin, &name, &d, None, None)?;
                                break 'make;
                            }
                            d.info = "zeros".into();
                            start(d, None)?;
                        }
                        let from = format!("{top}-src");
                        crypt::open(&[(from.clone(), format!("0 {} zero", size << 21))], true)?;
                        (from, "writing zeros".to_string())
                    }
                    Some(_) if stripe.is_some() => {
                        let (s, view, lazy) = stripe.as_ref().unwrap();
                        if complete_only {
                            s.check_complete_reader()?;
                        }
                        let id = &s.metadata.uid;
                        let info = format!("stripe-{id}");
                        if let Some(c) = metadata
                            && c.info != info
                        {
                            return Err("striped Snapshot cannot change".into());
                        }
                        source_pool = stripe_backing(thin, s, &node, &pools, complete_only);
                        if source_pool.is_none()
                            || !Path::new(view).exists()
                            || (!s.metadata.deletion_timestamp.is_empty() && metadata.is_none())
                        {
                            return pending(format!("waiting for striped snapshot {what}"));
                        }
                        if metadata.is_none() {
                            let gib = s.status["sizeGiB"].as_u64().ok_or("missing stripe size")?;
                            let parent = Parent::open(thin, id, &node, gib, &format);
                            if let Some(p) = &parent
                                && p.full()
                            {
                                p.fork(thin, &name, format!("stripe:{id}"))?;
                                break 'make;
                            }
                            let Some(pool) = destination(gib, !*lazy)? else {
                                return pending("waiting for disk pool space".into());
                            };
                            // The shared view already decodes the source.
                            start(
                                Dev {
                                    pool,
                                    gib,
                                    key: "-".into(),
                                    info,
                                    ..Dev::default()
                                },
                                parent.map(|p| (id.as_str(), p)),
                            )?;
                        }
                        demand = *lazy;
                        (view.clone(), format!("copying striped snapshot {what}"))
                    }
                    Some((state, ancestors)) => {
                        if metadata.is_some_and(|c| c.info.starts_with("stripe-")) {
                            return Err("striped Snapshot is gone".into());
                        }
                        let waiting =
                            || pending(format!("waiting for snapshot {what} on this host"));
                        let Some(state) = state else { return waiting() };
                        let Some(d) = thin.checked(state)? else {
                            return waiting();
                        };
                        // E.g. after a reboot, until the pool is back.
                        if !up(&d.pool) {
                            return pending("waiting for the disk pool".into());
                        }
                        if metadata.is_some_and(|c| {
                            c.info != *state || c.format != d.format || c.key != d.key
                        }) {
                            return Err("clone source cannot change".into());
                        }
                        if metadata.is_none() && d.format == format {
                            let mut ancestors = ancestors.clone();
                            ancestors.truncate(ANCESTORS);
                            let info = format!(
                                "parent:{} {}",
                                parent_uid.as_ref().unwrap(),
                                ancestors.join(" ")
                            );
                            state::create_local(
                                thin,
                                &name,
                                &Dev { info, ..d },
                                Some(state),
                                None,
                            )?;
                            break 'make;
                        }
                        source_pool = Some(d.pool.clone());
                        if metadata.is_none() {
                            let Some(pool) = destination(d.gib, true)? else {
                                return pending("waiting for disk pool space".into());
                            };
                            snapshot::start_rewrite(thin, state, d, |d| {
                                start(
                                    Dev {
                                        pool,
                                        info: state.clone(),
                                        ..d
                                    },
                                    None,
                                )
                            })?;
                        }
                        let from = format!("{top}-src-raw");
                        thin.activate(&from, state)?;
                        (from, format!("copying snapshot {what}"))
                    }
                };
                let src = if stripe.is_some() { from } else { path(&from) };
                let start = std::time::Instant::now();
                let (copied, d) = hydrate(thin, &name, &uid, &src, demand)?;
                tenon_client::metrics::observe(
                    "blip_volume_hydrate_duration_seconds",
                    "",
                    start.elapsed(),
                );
                if copied < 100 {
                    if !writable_ready(thin, &d.pool, source_pool.as_deref()) {
                        return pending("waiting for the disk pool".into());
                    }
                    let mut st = status(&d, "Copying", copied, &message);
                    if let Some((s, ..)) = &stripe {
                        st["snapshotUID"] = s.metadata.uid.clone().into();
                        st["demand"] = demand.into();
                    }
                    return Ok(st);
                }
            }
            let d = state::capture(thin, &name)?.ok_or(format!("incomplete device {name}"))?;
            if !up(&d.pool) {
                return pending("waiting for the disk pool".into());
            }
            thin.activate_volume(&d, &top)?;
            if !writable_ready(thin, &d.pool, None) {
                return pending("waiting for the disk pool".into());
            }
            Ok(status(&d, "Ready", 100, ""))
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

// Only plain thin holes read as plaintext zeros. Write zeros through the
// destination stack to produce ciphertext and/or initialize integrity tags.
fn needs_zeroing(format: &Format, gib: u64, state: &State) -> Result<bool, String> {
    if let State::Copying(d, c) = state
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

/// Rewrites `from` into the device recorded as `name` with dm-clone, at `blip-<uid>` all
/// along: what is not rewritten yet is read from `from`, decoded with the source's key and
/// encoded with the Volume's. Returns the percentage done.
fn hydrate(
    thin: &Thin,
    name: &str,
    uid: &str,
    from: &str,
    demand: bool,
) -> Result<(u64, Dev), String> {
    let none = || format!("no device {name}");
    let clone = format!("{name}.clone");
    let State::Copying(d, c) = state::load(thin, name)? else {
        return Err(none());
    };
    let top = format!("blip-{uid}");
    let meta = format!("{top}-meta");
    thin.activate(&meta, &clone)?;
    let (int, view) = (format!("{top}-src-int"), format!("{top}-src"));
    let view = crypt::layers(&c.format, &c.key, d.gib, from, &int, &view);
    crypt::open(&view, true)?;
    let src = view.last().map_or(from.to_string(), |(n, _)| path(n));
    let dst = d.stack(&top, &format!("{top}-dst"));
    // crypt::open reuses surviving layers by name. After restart, bind the
    // bottom mapping to the sealed destination before trusting clone progress.
    let bottom = &dst.first().ok_or_else(none)?.0;
    if thin::mapped(bottom)? {
        d.check_mapping(bottom)?;
    }
    crypt::open(&dst, false)?;
    let into = dst.last().ok_or_else(none)?;
    let src = device_number(&src)?;
    let copied = clone_device(&top, &meta, &into.0, &src, d.gib << 21, demand)?;
    if copied == 100 {
        state::flushed(thin, name, &d, &c)?;
        finish(thin, name, &top, &d, &c)?;
    }
    Ok((copied, d))
}

// Replayable after a crash on either side of the table switch. The source
// need no longer exist once the destination has been flushed.
fn finish(thin: &Thin, name: &str, top: &str, d: &Dev, c: &Dev) -> Result<(), String> {
    if thin::mapped(top)? {
        let stack = d.stack(top, top);
        promote(top, &stack.last().unwrap().1)?;
    }
    for suffix in ["-dst", "-meta", "-src", "-src-int", "-src-raw"] {
        thin::deactivate(&format!("{top}{suffix}"))?;
    }
    state::complete(thin, name, d, c)?;
    thin.delete(&format!("{name}.clone"))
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
