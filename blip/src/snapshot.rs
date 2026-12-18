//! The Snapshot control loop. A Snapshot is a read-only disk with a copy on each host labeled
//! `hosts.compute.tenon.io/<host>: "true"`, active as stored at `/dev/mapper/blip-<uid>` while
//! other hosts copy it. It is made once, on one host: an instant thin snapshot of a Volume on that
//! Volume's host, or an OCI image's root filesystem pulled into a new ext4 device by the first
//! labeled host to claim it. Other hosts copy over NVMe-oF, taking only blocks that differ
//! from the nearest common ancestor.
//!
//! Each host keeps its own entry in `status.hosts`; the host that made the Snapshot also writes
//! what all copies share, such as its size, format and ancestors.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::controller::{Reconciler, applied};
use crate::dependencies::Completions;
use crate::host::{self, Host};
use crate::run;
use crate::volume::Volume;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::{Api, Informer, MERGE_PATCH, Meta, Resource};
use tokio::sync::Semaphore;

use crate::crypt::{self, Format};
use crate::nvme;
use crate::pool::{self, DiskPool};
use crate::thin::{self, Dev, Thin, blocking};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Snapshot {
    api_version: String,
    kind: String,
    pub metadata: Meta,
    pub(crate) spec: Spec,
    pub status: Value,
}

impl Resource for Snapshot {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct Spec {
    /// The Volume in the same namespace to snapshot.
    pub volume: String,
    /// Or the OCI image to pull, into a device of `sizeGiB` in `format`.
    pub image: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub striping: Option<crate::stripe::Striping>,
    #[serde(rename = "sizeGiB")]
    pub size_gib: u64,
    #[serde(flatten)]
    pub format: Format,
}

// Also written by the VM claim controller on save. Names can be reused as
// soon as the claim releases its disks, including on a different host.
const VOLUME_UID: &str = "compute.tenon.io/volume-uid";
pub(crate) const SNAPSHOT_UID: &str = "compute.tenon.io/snapshot-uid";

#[derive(Debug, PartialEq)]
enum Source {
    Replica,
    Pin(Value),
    Capture(String),
}

impl Snapshot {
    // A claim precedes the first pull. Once share publishes sizeGiB, a replacement host must not resolve mutable inputs again.
    fn initial_import(&self, node: &str) -> bool {
        let origin = self.status["origin"].as_str().unwrap_or_default();
        (origin.is_empty() || origin == node) && self.status["sizeGiB"].is_null()
    }

    // A pull spans multiple watch updates. Progress on any replica is fine,
    // but an old claim may not install an image for a different request.
    fn owns_import(&self, node: &str, uid: &str, spec: &Spec) -> bool {
        let host = format!("{}{node}", crate::HOSTS);
        self.metadata.uid == uid
            && self.metadata.deletion_timestamp.is_empty()
            && self.metadata.finalizers.contains(&host)
            && self.metadata.labels.get(&host).is_some_and(|v| v == "true")
            && self.status["origin"] == node
            && self.status["sizeGiB"].is_null()
            && self.status["striping"].is_null()
            && self.spec == *spec
    }

    // After rename but before publication the frozen device is authoritative.
    // A read error must not authorize another capture of a now changed Volume.
    fn needs_capture(&self, thin: &Thin) -> Result<bool, String> {
        let uid = &self.metadata.uid;
        let seed = if self.spec.striping.is_some() {
            state(&format!("{uid}-seed"))
        } else {
            state(uid)
        };
        Ok(thin.checked(&seed)?.is_none())
    }

    fn source(&self, node: &str, volume: Option<&Volume>) -> Result<Source, String> {
        let st = &self.status;
        // Published disks, including legacy ones without a pin, can only be
        // recovered from other copies. Even the original Volume may have changed.
        if !st["origin"].is_null() || !st["sizeGiB"].is_null() {
            return Ok(Source::Replica);
        }
        let pin = &st["volumeSource"];
        if (self.spec.striping.is_some() && st["striping"]["source"] != node)
            || (!pin.is_null() && pin["node"] != node)
        {
            return Ok(Source::Replica);
        }
        let Some(v) = volume.filter(|v| {
            v.metadata
                .labels
                .get(crate::NODE)
                .is_some_and(|n| n == node)
        }) else {
            return Ok(Source::Replica);
        };
        let uid = &v.metadata.uid;
        if uid.is_empty()
            || self
                .metadata
                .annotations
                .get(VOLUME_UID)
                .is_some_and(|u| u != uid)
            || (!pin.is_null() && pin["uid"] != *uid)
        {
            return Err(format!("source volume {} UID changed", self.spec.volume));
        }
        if pin.is_null() {
            // Bind both identities before touching thin state. Keep origin null
            // until publication: an on-demand clone still needs to materialize.
            return Ok(Source::Pin(json!({
                "metadata": {"resourceVersion": self.metadata.resource_version,
                    "annotations": {(VOLUME_UID): uid}},
                "status": {"volumeSource": {"node": node, "uid": uid}}
            })));
        }
        Ok(Source::Capture(uid.clone()))
    }

    pub(crate) fn check_complete_reader(&self) -> Result<(), String> {
        if self.on_demand() {
            return Err("OnDemand striped readers require --read-mode demand; use striping.cachePolicy: Hydrate for complete readers".into());
        }
        Ok(())
    }

    pub(crate) fn matches_volume(&self, v: &Volume) -> bool {
        v.uses(&self.metadata.name)
            && v.metadata
                .annotations
                .get(SNAPSHOT_UID)
                .is_none_or(|uid| !uid.is_empty() && *uid == self.metadata.uid)
    }

    fn drain_patch(&self, status: Value) -> Option<Value> {
        (!applied(&status, &self.status))
            .then(|| json!({"metadata":{"uid": self.metadata.uid}, "status":status}))
    }
}

// Pending includes the handshake before the replica can connect.
fn requesting_export(host: &Value, node: &str) -> bool {
    host["from"] == node && matches!(host["phase"].as_str(), Some("Pending" | "Copying"))
}

fn exported_to(source: &Value, node: &str, base: &Value) -> bool {
    let export = json!({"host": node, "base": base});
    source["exports"]
        .as_array()
        .is_some_and(|a| a.contains(&export))
}

fn acknowledged(hosts: &Value, node: &str) -> bool {
    let mine = &hosts[node];
    mine["from"]
        .as_str()
        .is_some_and(|h| requesting_export(mine, h) && exported_to(&hosts[h], node, &mine["base"]))
}

// Snapshot Ready can outlive the agent. Until the export is acknowledged,
// prefer a live agent even over a closer base. Native hosts may omit ready.
fn source_priority(storage_ready: Option<bool>, acknowledged: bool) -> u8 {
    match storage_ready {
        _ if acknowledged => 0,
        Some(true) => 0,
        None => 1,
        Some(false) => 2,
    }
}

// Serialize .clone publication with the finalizer's scan and delete. The
// destination may be on another pool, so take this before any pool lock.
fn rewrite_lock(parent: &str) -> Arc<Mutex<()>> {
    thin::dm_lock(&format!("rewrite:{parent}"))
}

pub(crate) fn start_rewrite(
    thin: &Thin,
    parent: &str,
    source: Dev,
    start: impl FnOnce(Dev) -> Result<(), String>,
) -> Result<(), String> {
    let lock = rewrite_lock(parent);
    let _guard = lock.lock().unwrap();
    if thin.checked(parent)?.as_ref() != Some(&source) {
        return Err(format!("rewrite source {parent} changed"));
    }
    start(source)
}

// A format rewrite needs its original device even when a reboot has removed
// the live mapping. Promotion and Volume finalization both remove .clone.
fn check_clones(thin: &Thin, parent: &str) -> Result<(), String> {
    for file in fs::read_dir(&thin.dir).map_err(|e| e.to_string())? {
        let name = file.map_err(|e| e.to_string())?.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("volume-")
            && name.ends_with(".clone")
            && thin.checked(&name)?.is_some_and(|c| c.info == parent)
        {
            return Err(format!("waiting for {name} to release {parent}"));
        }
    }
    Ok(())
}

/// The state file of Snapshot `uid`'s device.
pub fn state(uid: &str) -> String {
    format!("snapshot-{uid}")
}

/// Freeze a materialized Volume into a replica or striped seed. The caller
/// checks the pinned source and invalidates any seed-specific sidecars first.
pub(crate) fn capture_local(thin: &Thin, name: &str, from: &str, d: &Dev) -> Result<(), String> {
    let new = format!("{name}.new");
    let start = std::time::Instant::now();
    thin.create(&new, d, Some(from))?;
    thin.rename(&new, name)?;
    tenon_client::metrics::observe(
        "blip_snapshot_capture_duration_seconds",
        "",
        start.elapsed(),
    );
    Ok(())
}

/// The Snapshots that `s` descends from, nearest first.
pub fn ancestors(s: &Snapshot) -> Vec<String> {
    let a = s.status["ancestors"].as_array().into_iter().flatten();
    a.filter_map(|a| a.as_str().map(String::from)).collect()
}

// Only the leading device marker identifies the actual clone source. The
// remaining names (all of the info on older mirrors) are just delta hints.
pub fn lineage(info: &str) -> (Option<&str>, Vec<&str>) {
    let mut names = info.split_whitespace();
    let parent = names.clone().next().and_then(|first| {
        first
            .strip_prefix("stripe:")
            .or_else(|| first.strip_prefix("parent:"))
    });
    if parent.is_some() {
        names.next();
    }
    (
        parent.filter(|id| !id.is_empty()),
        names.filter(|a| !a.starts_with("stripe:")).collect(),
    )
}

pub struct Snapshots {
    pub node: String,
    pub complete_only: bool,
    pub thin: Arc<Thin>,
    pub crane: String,
    /// Limits the pulls at once.
    pub pulls: Arc<Semaphore>,
    pub api: Api<Snapshot>,
    /// Revisit completed jobs and waiting imports when a slot is released.
    pub kick: Arc<Completions>,
    pub pools: Arc<Informer<DiskPool>>,
    pub volumes: Arc<Informer<Volume>>,
    pub snapshots: Arc<Informer<Snapshot>>,
    pub hosts: Arc<Informer<Host>>,
    pub(crate) jobs: Mutex<BTreeMap<String, Arc<Job>>>,
}

/// An import or copy running on a thread of its own.
#[derive(Default)]
pub(crate) struct Job {
    pub percent: AtomicU64,
    stop: AtomicBool,
    children: Mutex<Vec<OwnedFd>>,
    // Only a regular image import. A striped seed has its own state machine.
    import: Option<Spec>,
    pub generation: u64,
    uid: String,
    pull: bool,
    kick: Arc<Completions>,
    end: Mutex<Option<Result<(), String>>>,
}

impl Job {
    fn finish(&self, result: Result<(), String>) {
        self.children.lock().unwrap().clear();
        *self.end.lock().unwrap() = Some(if self.stopped() { Ok(()) } else { result });
        self.kick.finish(&self.uid, self.pull);
    }

    pub fn cancel(&self) {
        self.stop.store(true, Ordering::Relaxed);
        for fd in self.children.lock().unwrap().iter() {
            let _ = pidfd_send_signal(fd, Signal::KILL);
        }
    }

    // A stalled registry must not indefinitely pin a pull slot or a deleting
    // Snapshot. Recheck cancellation under the registration lock. The worker
    // waits for every child before tearing down the mount and reporting done.
    fn spawn(&self, command: &mut Command) -> Result<Child, String> {
        if self.stopped() {
            return Err("stopped".into());
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("{}: {e}", command.get_program().to_string_lossy()))?;
        let pid = Pid::from_raw(child.id() as i32).unwrap();
        match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => {
                let mut children = self.children.lock().unwrap();
                if self.stopped() {
                    let _ = child.kill();
                }
                children.push(fd);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("track image import: {e}"));
            }
        }
        Ok(child)
    }

    fn run_import(&self, cmd: &str, args: &[&str]) -> Result<String, String> {
        let out = self
            .spawn(
                Command::new(cmd)
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
            )?
            .wait_with_output()
            .map_err(|e| format!("{cmd}: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let line = err.lines().next().unwrap_or_default();
            return Err(format!("{cmd} {}: {} {line}", args.join(" "), out.status));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().into())
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || crate::host::displaced()
    }

    pub(crate) fn finished(&self) -> bool {
        self.end.lock().unwrap().is_some()
    }
}

/// The state info of a copy, which no Snapshot name can be.
const COPY: &str = "(copy)";

/// A status with `node`'s entry, of `phase` and `message`.
fn entry(node: &str, phase: &str, message: &str) -> Value {
    let e = json!({
        "phase": phase, "from": null, "base": null, "copied": null, "message": message,
        "exports": null, "keys": null,
    });
    json!({"hosts": {node: e}})
}

impl Snapshots {
    pub(crate) fn start(
        &self,
        uid: &str,
        generation: u64,
        work: impl FnOnce(&Thin, &Job) -> Result<(), String> + Send + 'static,
    ) {
        self.launch(
            uid,
            Job {
                generation,
                ..Job::default()
            },
            work,
        );
    }

    fn launch(
        &self,
        uid: &str,
        mut job: Job,
        work: impl FnOnce(&Thin, &Job) -> Result<(), String> + Send + 'static,
    ) {
        job.uid = uid.to_owned();
        job.kick = self.kick.clone();
        let job = Arc::new(job);
        let thin = self.thin.clone();
        self.jobs
            .lock()
            .unwrap()
            .insert(uid.to_string(), job.clone());
        // Reconciliation and finalization both wait for an explicit result.
        // Losing a detached worker must not leave the snapshot busy forever.
        let worker = job.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&thin, &worker)))
                    .unwrap_or_else(|_| Err("snapshot worker panicked".into()));
            worker.finish(result);
        }) {
            job.finish(Err(format!("start snapshot worker: {e}")));
        }
    }

    // Keep the permit in the detached worker, including through cleanup. The
    // controller must stay available for saves, copies and finalizers even if
    // every pull slot is occupied.
    fn try_pull(
        &self,
        s: &Snapshot,
        work: impl FnOnce(&Thin, &Job) -> Result<(), String> + Send + 'static,
    ) -> Result<(), &'static str> {
        let permit = self.kick.try_pull(&self.pulls, &s.metadata.uid)?;
        let job = Job {
            pull: true,
            import: s.spec.striping.is_none().then(|| s.spec.clone()),
            ..Job::default()
        };
        self.launch(&s.metadata.uid, job, move |thin, job| {
            let _permit = permit;
            work(thin, job)
        });
        Ok(())
    }

    pub(crate) fn start_pull(&self, s: &Snapshot, token: &str) -> Result<(), &'static str> {
        let pool = self
            .thin
            .pick(&self.pools())
            .ok_or("waiting for a disk pool")?;
        let m = &s.metadata;
        let (spec, token, crane) = (s.spec.clone(), token.to_owned(), self.crane.clone());
        let key = (m.namespace.clone(), m.name.clone());
        let (node, snapshots) = (self.node.clone(), self.snapshots.clone());
        self.try_pull(s, move |thin, job| {
            let name = format!("{}/{}", key.0, key.1);
            let check = || {
                if job.stopped() {
                    return Err("stopped".into());
                }
                // Striped seeds have their own source and immutable spec pin,
                // and may be required by readers during deletion.
                if spec.striping.is_none()
                    && !snapshots
                        .get(&key)
                        .is_some_and(|s| s.owns_import(&node, &token, &spec))
                {
                    return Err("snapshot image request changed".into());
                }
                if !thin.verified(&pool) {
                    return Err("image disk pool no longer verified".into());
                }
                Ok(())
            };
            pull(thin, &crane, &pool, &token, &name, &spec, job, check)
        })
    }

    pub(crate) fn host(&self, name: &str) -> Option<Arc<Host>> {
        self.hosts.get(&(String::new(), name.to_string()))
    }

    /// Watch status alone is not proof that this process verified the pool.
    pub(crate) fn ready_pools(&self) -> impl Iterator<Item = Arc<DiskPool>> + '_ {
        self.pools
            .keys()
            .into_iter()
            .filter_map(|k| self.pools.get(&k))
            .filter(|p| p.metadata.labels.get(crate::NODE) == Some(&self.node))
            .filter(|p| p.metadata.deletion_timestamp.is_empty())
            .filter(|p| p.status["phase"] == "Ready")
    }

    pub(crate) fn pools(&self) -> Vec<String> {
        self.ready_pools()
            .filter(|p| self.thin.verified(&p.metadata.uid))
            .map(|p| p.metadata.uid.clone())
            .collect()
    }

    /// A Snapshot in namespace `ns` that this host has.
    fn have(&self, ns: &str, name: &str) -> Option<Arc<Snapshot>> {
        let s = self.snapshots.get(&(ns.to_string(), name.to_string()))?;
        let st = state(&s.metadata.uid);
        let d = self.thin.checked(&st).ok()??;
        self.thin.verified(&d.pool).then_some(s)
    }
}

impl Reconciler for Snapshots {
    type Obj = Snapshot;
    const LABEL: &'static str = "operation=\"snapshot\"";

    async fn reconcile(&self, s: &Snapshot) -> Result<Value, String> {
        let (m, node) = (&s.metadata, self.node.clone());
        let (uid, st) = (m.uid.clone(), state(&m.uid));
        let mut job = self.jobs.lock().unwrap().get(&uid).cloned();
        if let Some(j) = &job
            && let Some(spec) = &j.import
        {
            if !s.owns_import(&node, &uid, spec) {
                j.cancel();
                if !j.finished() {
                    return Ok(entry(&node, "Pending", "stopping image import"));
                }
                // A changed request observed just after rename must not publish
                // the old disk as its own. Finalization still owns that disk.
                if self.thin.checked(&st)?.is_some() {
                    return Err("snapshot image request changed".into());
                }
            } else if !j.finished() {
                return Ok(entry(&node, "Pending", &format!("pulling {}", spec.image)));
            }
        }
        if let Some(result) = job.as_ref().and_then(|j| j.end.lock().unwrap().clone()) {
            self.jobs.lock().unwrap().remove(&uid);
            job = None;
            result?;
        }
        let (image, volume) = (!s.spec.image.is_empty(), !s.spec.volume.is_empty());
        if image == volume || volume != (s.spec.size_gib == 0) {
            return Err("spec needs volume or image with sizeGiB".into());
        }
        let hash = || {
            let bytes = serde_json::to_vec(&s.spec).unwrap();
            crate::hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref())
        };
        if s.spec.striping.is_none() && !s.status["striping"].is_null() {
            return Err("Snapshot striping cannot change".into());
        }
        s.spec.format.check()?;
        if !volume {
            s.spec.format.check_size(s.spec.size_gib)?;
        }
        let striped = s.spec.striping.is_some();
        let origin = s.status["origin"].as_str().unwrap_or_default();
        let mut source = None;
        if job.is_none() && !crate::capture(s).is_empty() && s.needs_capture(&self.thin)? {
            let v = self
                .volumes
                .get(&(m.namespace.clone(), s.spec.volume.clone()));
            match s.source(&node, v.as_deref())? {
                Source::Replica => (),
                Source::Capture(id) => source = Some(id),
                Source::Pin(patch) => {
                    if crate::host::displaced() {
                        return Err("agent displaced".into());
                    }
                    if let Err(e) = self
                        .api
                        .patch(&m.namespace, &m.name, MERGE_PATCH, &patch)
                        .await
                        && e.code != 409
                    {
                        return Err(e.to_string());
                    }
                    return Ok(entry(&node, "Pending", "binding source volume"));
                }
            }
        }
        if striped {
            return tokio::task::block_in_place(|| {
                self.striped(s, job.as_deref(), hash(), source.as_deref())
            });
        }
        let local = self.thin.checked(&st)?;
        let made = local.as_ref().is_some_and(|d| d.info != COPY);
        if job.is_none() && local.is_none() {
            if let Some(id) = source {
                let vst = format!("volume-{id}");
                let what = s.spec.volume.clone();
                return blocking(&self.thin, move |thin| {
                    // Wait until it is Ready, e.g. rewritten into its format.
                    let Some(d) = crate::volume::state::capture(thin, &vst)? else {
                        return Ok(entry(
                            &node,
                            "Pending",
                            &format!("waiting for volume {what}"),
                        ));
                    };
                    capture_local(thin, &st, &vst, &d)?;
                    Ok(entry(&node, "Pending", ""))
                })
                .await;
            }
            if image && s.initial_import(&node) {
                let reference = s.spec.image.clone();
                if origin.is_empty() {
                    // The first host to claim it pulls it; the others copy it from there.
                    let claim = json!({"metadata": {"uid": uid, "resourceVersion": m.resource_version},
                        "status": {"origin": node}});
                    if crate::host::displaced() {
                        return Err("agent displaced".into());
                    }
                    return match self
                        .api
                        .patch(&m.namespace, &m.name, MERGE_PATCH, &claim)
                        .await
                    {
                        Err(e) if e.code == 409 => Ok(entry(&node, "Pending", "")),
                        Err(e) => Err(e.to_string()),
                        Ok(_) => Ok(entry(&node, "Pending", &format!("pulling {reference}"))),
                    };
                }
                if let Err(wait) = self.start_pull(s, &uid) {
                    return Ok(entry(&node, "Pending", wait));
                }
                return Ok(entry(&node, "Pending", &format!("pulling {reference}")));
            }
        }
        if let Some(j) = job {
            let e = &s.status["hosts"][&node];
            let mut status = entry(&node, "Copying", e["message"].as_str().unwrap_or_default());
            let mine = &mut status["hosts"][&node];
            for k in ["from", "base"] {
                mine[k] = e[k].clone();
            }
            mine["copied"] = j.percent.load(Ordering::Relaxed).into();
            return Ok(status);
        }
        if local.is_some() {
            if volume
                && made
                && ((!origin.is_empty() && origin != node)
                    || s.status["volumeSource"]["node"]
                        .as_str()
                        .is_some_and(|n| n != node))
            {
                return Err("local snapshot conflicts with the original volume host".into());
            }
            return self.share(s, made).await;
        }
        self.copy(s, origin).await
    }

    async fn finalize(&self, s: &Snapshot) -> Result<(), String> {
        let uid = s.metadata.uid.clone();
        let shared = s.wire_uid()?.to_owned();
        let striped = s.spec.striping.is_some() || !s.status["striping"].is_null();
        if striped {
            self.drain_stripe(s).await?;
        }
        let job = self.jobs.lock().unwrap().get(&uid).cloned();
        if let Some(j) = job {
            j.cancel();
            if !j.finished() {
                return Err("stopping snapshot worker".into());
            }
            self.jobs.lock().unwrap().remove(&uid);
        }
        let node = self.node.clone();
        blocking(&self.thin, move |thin| {
            let st = state(&uid);
            if striped {
                crate::stripe::close(thin, &uid, &shared, &node)?;
            }
            nvme::unexport(&uid, std::slice::from_ref(&node))?;
            nvme::disconnect(&uid, &node);
            abort(thin, &uid)?;
            for s in ["", "-new"] {
                thin::deactivate(&format!("blip-{uid}{s}"))?;
            }
            thin.delete(&format!("{st}.new"))?;
            if !striped {
                let lock = rewrite_lock(&st);
                let _guard = lock.lock().unwrap();
                check_clones(thin, &st)?;
                thin.delete(&st)?;
            } else {
                thin.delete(&st)?;
            }
            maps(thin, &uid, &[]);
            Ok(())
        })
        .await
    }
}

impl Snapshots {
    // Finalizers return no status to the controller. Publish the same merge
    // patch here so readers and exporters can renegotiate after a restart.
    pub(crate) async fn publish_drain(&self, s: &Snapshot, status: Value) -> Result<(), String> {
        let m = &s.metadata;
        if let Some(patch) = s.drain_patch(status)
            && !crate::host::displaced()
        {
            self.api
                .patch(&m.namespace, &m.name, MERGE_PATCH, &patch)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Exports the Snapshot, stored here, to the hosts copying it from here. The host that
    /// `made` it also writes what all copies share.
    async fn share(&self, s: &Snapshot, made: bool) -> Result<Value, String> {
        let (m, node) = (&s.metadata, &self.node);
        let hosts = &s.status["hosts"];
        // Resolve each requested name once. The UID, never this name or the
        // reader's identity, selects the disk to validate under the pool lock.
        let mut bases = BTreeMap::new();
        let mut readers = vec![];
        for (h, e) in hosts.as_object().into_iter().flatten() {
            if h == node || !requesting_export(e, node) {
                continue;
            }
            let Some(host) = self.host(h) else { continue };
            let Some(public) = host.status["storage"]["publicKey"]
                .as_str()
                .filter(|p| !p.is_empty())
            else {
                continue;
            };
            let name = e["base"].as_str().unwrap_or_default();
            let base = bases.entry(name).or_insert_with(|| {
                if name.is_empty() {
                    return None;
                }
                self.snapshots
                    .get(&(m.namespace.clone(), name.to_owned()))
                    .map(|b| b.metadata.uid.clone())
            });
            readers.push(ReplicaReader {
                host: h.clone(),
                public: public.into(),
                name: name.into(),
                base: base.clone(),
            });
        }
        let uid = m.uid.clone();
        let own = &hosts[node];
        let mine = own["keys"].clone();
        let mut status = entry(node, "Ready", "");
        let e = &mut status["hosts"][node];
        e["copied"] = 100.into();
        // A copy keeps saying where it came from.
        if !made {
            (e["from"], e["base"]) = (own["from"].clone(), own["base"].clone());
        }
        let image = !s.spec.image.is_empty();
        let node = node.clone();
        let pools = self.pools();
        blocking(&self.thin, move |thin| {
            let st = state(&uid);
            let d = thin.published(&st)?.ok_or(format!("no device {st}"))?;
            if !pools.contains(&d.pool) || !Path::new(&pool::device(&d.pool)).exists() {
                return Ok(entry(&node, "Pending", "waiting for the disk pool"));
            }
            let dm = format!("blip-{uid}");
            if !readers.is_empty() {
                thin.activate_checked(&dm, &st, &d)?;
            }
            let dev = thin::path(&dm);
            let e = &mut status["hosts"][&node];
            e["exports"] = export_replicas(
                thin,
                &uid,
                &d,
                &node,
                &readers,
                |r, file| nvme::export(thin, &uid, &r.host, &r.public, &dev, file),
                |keep| nvme::unexport(&uid, keep),
            )?;
            if readers.is_empty() {
                thin::deactivate(&dm)?;
            }
            let keyed: Vec<_> = readers.into_iter().map(|r| (r.host, r.public)).collect();
            e["keys"] = crypt::keys(&d.key, &keyed, &mine);
            if made {
                let f = &d.format;
                status["origin"] = node.clone().into();
                status["sizeGiB"] = d.gib.into();
                status["encrypted"] = f.encrypted.into();
                status["integrity"] = f.integrity.clone().into();
                status["digest"] = image.then(|| d.info.clone()).into();
                let (parent, ancestors) = if !image {
                    lineage(&d.info)
                } else {
                    (None, vec![])
                };
                status["parentUID"] = parent.into();
                status["ancestors"] = ancestors.into();
            }
            Ok(status)
        })
        .await
    }

    async fn copy(&self, s: &Snapshot, origin: &str) -> Result<Value, String> {
        let (m, node, st) = (&s.metadata, self.node.clone(), &s.status);
        let mine = &st["hosts"][&node];
        let Some(gib) = st["sizeGiB"].as_u64() else {
            return Ok(entry(&node, "Pending", "waiting for a host to make it"));
        };
        let me = self.host(&node).unwrap_or_default();
        let ancestors = ancestors(s);
        let acknowledged = acknowledged(&st["hosts"], &node);
        let mut from = vec![];
        for (h, _) in st["hosts"].as_object().into_iter().flatten() {
            let Some(host) = self
                .host(h)
                .filter(|_| *h != node && st["hosts"][h]["phase"] == "Ready")
            else {
                continue;
            };
            let priority = source_priority(host.status["ready"].as_bool(), acknowledged);
            let public = host.status["storage"]["publicKey"]
                .as_str()
                .unwrap_or_default();
            let Some(addr) =
                host::endpoint(&me, &host, nvme::rdma()).filter(|_| !public.is_empty())
            else {
                continue;
            };
            let base = ancestors.iter().position(|a| {
                self.have(&m.namespace, a)
                    .is_some_and(|b| b.status["hosts"][h]["phase"] == "Ready")
            });
            let rank = (
                priority,
                base.unwrap_or(usize::MAX),
                mine["from"] != h.as_str(),
                h != origin,
            );
            from.push((rank, h.clone(), base, addr, public.to_string()));
        }
        from.sort();
        let Some((_, from, base, addr, public)) = from.into_iter().next() else {
            return Ok(entry(
                &node,
                "Pending",
                "waiting for a host to copy it from",
            ));
        };
        // No base is "": a full copy.
        let base = base.map_or(String::new(), |i| ancestors[i].clone());
        let wait = format!("waiting for host {from} to export it");
        let mut status = entry(&node, "Pending", &wait);
        let e = &mut status["hosts"][&node];
        (e["from"], e["base"]) = (from.clone().into(), base.clone().into());
        let source = &st["hosts"][&from];
        if mine["from"] != e["from"] || mine["base"] != e["base"] || !acknowledged {
            return Ok(status);
        }
        let format = Format {
            encrypted: st["encrypted"] == true,
            integrity: st["integrity"].as_str().unwrap_or_default().into(),
        };
        let key = match format.plain() {
            true => Some("-".to_string()),
            false => crypt::unseal(&self.thin.dir, &node, &source["keys"])?,
        };
        let Some(key) = key else {
            e["message"] = format!("waiting for the key from host {from}").into();
            return Ok(status);
        };
        let base = self
            .have(&m.namespace, &base)
            .map(|b| b.metadata.uid.clone());
        let mut fresh = Dev {
            gib,
            format,
            key,
            info: COPY.into(),
            ..Dev::default()
        };
        let pools = self.pools();
        // A routine capacity probe can temporarily exclude even a healthy
        // pool from new placement. Keep the export request alive and wait
        // locally instead of connecting and then tearing down both ends.
        let Some(pool) = self.thin.pick(&pools) else {
            e["message"] = "waiting for a disk pool".into();
            return Ok(status);
        };
        fresh.pool = pool;
        let (uid, n) = (m.uid.clone(), node.clone());
        self.start(&m.uid, 0, move |thin, job| {
            let r = fetch(thin, &n, &uid, (&addr, &public), fresh, base, &pools, job);
            if r.is_err() {
                let _ = thin::deactivate(&format!("blip-{uid}-new"));
                nvme::disconnect(&uid, &n);
            }
            r
        });
        e["phase"] = "Copying".into();
        e["copied"] = 0.into();
        e["message"] = format!("copying from host {from}").into();
        Ok(status)
    }
}

// Ancestors are selected by name, which can now refer to a replacement.
// A raw delta inherits the local base's geometry and decoding key.
fn compatible_base(base: &Dev, target: &Dev) -> bool {
    base.gib == target.gib && base.format == target.format && base.key == target.key
}

const MAP_HEADER: &str = "blip-map 1\nblock 128\nbase ";
const MAX_REPLICA_MAP: u64 = 1 << 30;
pub(crate) const BLOCK: u64 = 128 * 512;

struct ReplicaReader {
    host: String,
    public: String,
    name: String,         // Requested ancestor name, echoed even on a full fallback.
    base: Option<String>, // Local incarnation of that name, if any.
}

fn export_replicas(
    thin: &Thin,
    uid: &str,
    d: &Dev,
    node: &str,
    readers: &[ReplicaReader],
    mut export: impl FnMut(&ReplicaReader, &Path) -> Result<(), String>,
    unexport: impl FnOnce(&[String]) -> Result<(), String>,
) -> Result<Value, String> {
    use std::collections::btree_map::Entry;

    // An export to this node belongs to another agent sharing this kernel.
    let mut keep = vec![node.to_owned()];
    let mut exports = vec![];
    // Only paths live across readers, and only for this pass. A later pass
    // must revalidate both devices even when the requested name is unchanged.
    let mut files = BTreeMap::new();
    for r in readers {
        let base = r.base.as_deref();
        let file = match files.entry(base) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(transfer_map(thin, uid, d, base, MapScope::Replica)?),
        };
        export(r, file)?;
        keep.push(r.host.clone());
        exports.push(json!({"host": r.host, "base": r.name}));
    }
    // Retire namespaces before unlinking files. A failed pass may still have
    // live readers of the previous descriptions; retry cleanup on success.
    unexport(&keep)?;
    maps(thin, uid, files.values());
    Ok((!exports.is_empty()).then_some(exports).into())
}

enum MapScope<'a> {
    Replica,
    // Striped seeds and shards have an explicit invalidation fence.
    Named(&'a str),
}

pub(crate) fn map(
    thin: &Thin,
    uid: &str,
    d: &Dev,
    scope: &str,
    base: Option<&(String, String)>,
) -> Result<PathBuf, String> {
    let base = base
        .filter(|(u, st)| state(u) == *st)
        .map(|(u, _)| u.as_str());
    transfer_map(thin, uid, d, base, MapScope::Named(scope))
}

// A thin id can be recycled, even with an identical device record. Bind
// the cache to the published state files as well as the exact raw geometry,
// format and key. Neither key material nor reader names enter the path.
fn replica_file(
    thin: &Thin,
    uid: &str,
    d: &Dev,
    base: Option<(&str, &Dev)>,
) -> Result<String, String> {
    use ring::digest::{Context, SHA256};

    let mut hash = Context::new(&SHA256);
    hash.update(MAP_HEADER.as_bytes());
    for (id, dev) in std::iter::once((uid, d)).chain(base) {
        let file = thin.dir.join(state(id));
        let meta = fs::symlink_metadata(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        hash.update(id.as_bytes());
        hash.update(&[0]);
        hash.update(dev.record().as_bytes());
        hash.update(&[0]);
        hash.update(&meta.ino().to_le_bytes());
        hash.update(&meta.ctime().to_le_bytes());
        hash.update(&meta.ctime_nsec().to_le_bytes());
    }
    Ok(format!(
        "{uid}-{}.v3.map",
        crate::hex(hash.finish().as_ref())
    ))
}

fn transfer_map(
    thin: &Thin,
    uid: &str,
    d: &Dev,
    base: Option<&str>,
    scope: MapScope<'_>,
) -> Result<PathBuf, String> {
    // Keep deletion from recycling the base's thin id between lookup and
    // thin_delta. Only a base in this pool can share blocks with the child.
    let lock = thin::dm_lock(&d.pool);
    let guard = lock.lock().unwrap();
    let base = base
        .filter(|&u| {
            u != uid
                && !matches!(u, "" | "full")
                && u.len() < 64
                && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .and_then(|u| Some((u, thin.checked(&state(u)).ok()??)))
        .filter(|(_, b)| b.pool == d.pool && b.id != d.id && compatible_base(b, d));
    let dir = thin.dir.join("export");
    let name = base.as_ref().map_or("full", |(u, _)| *u);
    let file = dir.join(match scope {
        MapScope::Named(scope) => format!("{uid}-{scope}-{name}.v2.map"),
        MapScope::Replica => replica_file(thin, uid, d, base.as_ref().map(|(u, b)| (*u, b)))?,
    });
    if fs::symlink_metadata(&file).is_ok_and(|m| {
        m.is_file()
            && (matches!(scope, MapScope::Named(_))
                || (4096..=MAX_REPLICA_MAP).contains(&m.len()) && m.len().is_multiple_of(4096))
    }) {
        return Ok(file);
    }
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let xml = metadata_xml_locked(d, base.as_ref().map(|(_, b)| b), guard)?;
    // Stream the translation: a fragmented dump can already occupy GiBs.
    // Never expose a prefix, even when the last XML tag or the flush fails.
    let error = |e| format!("{}: {e}", file.display());
    let tmp = tempfile::Builder::new()
        .prefix(&format!("{uid}-"))
        .tempfile_in(&dir)
        .map_err(error)?;
    let mut out = BufWriter::with_capacity(BLOCK as usize, tmp);
    writeln!(out, "{MAP_HEADER}{name}").map_err(error)?;
    ranges(
        &xml,
        d.id,
        base.map(|(_, b)| b.id),
        d.format.raw(d.gib) / 128,
        |op, at, len| writeln!(out, "{op} {at} {len}").map_err(error),
    )?;
    drop(xml);
    out.write_all(b"end\n").map_err(error)?;
    let tmp = out.into_inner().map_err(|e| error(e.into_error()))?;
    // A file namespace is read in whole 4 KiB blocks.
    let out = tmp.as_file();
    let len = out.metadata().map_err(error)?.len().next_multiple_of(4096);
    // Do not retain or advertise a description a replica can never accept.
    if matches!(scope, MapScope::Replica) && len > MAX_REPLICA_MAP {
        return Err("snapshot map too large".into());
    }
    out.set_len(len).map_err(error)?;
    out.sync_data().map_err(error)?;
    tmp.persist(&file).map_err(|e| error(e.error))?;
    Ok(file)
}

pub(crate) fn metadata_xml(d: &Dev, base: Option<&Dev>) -> Result<String, String> {
    let lock = thin::dm_lock(&d.pool);
    metadata_xml_locked(d, base, lock.lock().unwrap())
}

fn metadata_xml_locked(
    d: &Dev,
    base: Option<&Dev>,
    guard: std::sync::MutexGuard<'_, ()>,
) -> Result<String, String> {
    let (pool, meta) = (
        format!("blip-{}", d.pool),
        format!("/dev/mapper/blip-{}-meta", d.pool),
    );
    let id = d.id.to_string();
    pool::reconcile_metadata(&pool)?;
    // Reads the pool's metadata as committed, while the pool goes on.
    run("dmsetup", &["message", &pool, "0", "reserve_metadata_snap"])?;
    let xml = match base {
        Some(b) => crate::feed_bytes(
            "thin_delta",
            &["-m", "--snap1", &b.id.to_string(), "--snap2", &id, &meta],
            "",
        ),
        None => crate::feed_bytes("thin_dump", &["-m", "--dev-id", &id, &meta], ""),
    };
    run("dmsetup", &["message", &pool, "0", "release_metadata_snap"])?;
    drop(guard);
    String::from_utf8(xml?).map_err(|e| format!("invalid thin metadata: {}", e.utf8_error()))
}

/// Visit ordered, disjoint thin extents without materializing another copy of a
/// fragmented disk's map. Callers must discard all results on any error, even EOF.
pub(crate) fn ranges(
    xml: &str,
    id: u32,
    base: Option<u32>,
    blocks: u64,
    mut visit: impl FnMut(char, u64, u64) -> Result<(), String>,
) -> Result<(), String> {
    all_ranges(xml, id, base, blocks, |op, at, len| {
        if op != '=' {
            visit(op, at, len)?;
        }
        Ok(())
    })
}

/// Like ranges, but also report shared mappings ('=') for shard reuse.
pub(crate) fn all_ranges(
    xml: &str,
    id: u32,
    base: Option<u32>,
    blocks: u64,
    mut visit: impl FnMut(char, u64, u64) -> Result<(), String>,
) -> Result<(), String> {
    use quick_xml::events::{BytesStart, Event};

    const BAD: &str = "invalid or incomplete thin metadata";
    fn numbers(tag: &BytesStart<'_>, first: &[u8], second: &[u8]) -> Result<(u64, u64), String> {
        let mut a = None;
        let mut b = second.is_empty().then_some(1);
        for attr in tag.attributes() {
            let attr = attr.map_err(|_| BAD)?;
            let slot = match attr.key.as_ref() {
                key if key == first => &mut a,
                key if key == second => &mut b,
                _ => continue,
            };
            *slot = Some(
                std::str::from_utf8(&attr.value)
                    .map_err(|_| BAD)?
                    .parse()
                    .map_err(|_| BAD)?,
            );
        }
        Ok((a.ok_or(BAD)?, b.ok_or(BAD)?))
    }

    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut next = || reader.read_event().map_err(|e| format!("{BAD}: {e}"));
    let Event::Start(root) = next()? else {
        return Err(BAD.into());
    };
    if root.name().as_ref() != b"superblock" || numbers(&root, b"data_block_size", b"")?.0 != 128 {
        return Err(BAD.into());
    }
    let (device, empty) = match next()? {
        Event::Start(tag) => (tag, false),
        Event::Empty(tag) => (tag, true),
        _ => return Err(BAD.into()),
    };
    let expected = match (base, device.name().as_ref()) {
        (Some(left), b"diff")
            if numbers(&device, b"left", b"right")? == (left.into(), id.into()) =>
        {
            None
        }
        (None, b"device") => {
            let (dev, mapped) = numbers(&device, b"dev_id", b"mapped_blocks")?;
            if dev != u64::from(id) {
                return Err(BAD.into());
            }
            Some(mapped)
        }
        _ => return Err(BAD.into()),
    };
    let mut end = 0;
    let mut total = 0;
    if !empty {
        loop {
            let row = match next()? {
                Event::Empty(row) => row,
                Event::End(_) => break,
                _ => return Err(BAD.into()),
            };
            let (op, (at, len)) = match (base, row.name().as_ref()) {
                (None, b"single_mapping") => ('c', numbers(&row, b"origin_block", b"")?),
                (None, b"range_mapping") => ('c', numbers(&row, b"origin_begin", b"length")?),
                (Some(_), b"different" | b"right_only") => {
                    ('c', numbers(&row, b"begin", b"length")?)
                }
                (Some(_), b"left_only") => ('z', numbers(&row, b"begin", b"length")?),
                (Some(_), b"same") => ('=', numbers(&row, b"begin", b"length")?),
                _ => return Err(BAD.into()),
            };
            if at < end || len == 0 || at.checked_add(len).is_none_or(|n| n > blocks) {
                return Err(BAD.into());
            }
            end = at + len;
            total += len;
            visit(op, at, len)?;
        }
    }
    // quick-xml checks matching end names. Require both closing tags and EOF,
    // even when the advertised count was already reached (or was zero).
    if expected.is_some_and(|n| n != total)
        || !matches!(next()?, Event::End(_))
        || !matches!(next()?, Event::Eof)
    {
        return Err(BAD.into());
    }
    Ok(())
}

/// Removes the maps of Snapshot `uid` but those in `keep`.
pub(crate) fn maps<'a>(thin: &Thin, uid: &str, keep: impl IntoIterator<Item = &'a PathBuf>) {
    let prefix = format!("{uid}-");
    let keep: HashSet<_> = keep.into_iter().collect();
    let files = fs::read_dir(thin.dir.join("export"))
        .into_iter()
        .flatten()
        .flatten();
    for f in files {
        if f.file_name().to_string_lossy().starts_with(&prefix) && !keep.contains(&f.path()) {
            let _ = fs::remove_file(f.path());
        }
    }
}

/// Copy chunks are 4 MiB, copied by 8 workers.
const CHUNK: u64 = 4 << 20;
const WORKERS: usize = 8;

type Run = (char, u64, u64); // operation, byte offset, byte length

/// Read a full map or a delta against the requested UID. As with ranges(),
/// visitors see thin blocks and must discard all results on a late error.
pub(crate) fn read_map(
    input: impl Read,
    blocks: u64,
    expected: Option<&str>,
    mut visit: impl FnMut(char, u64, u64),
) -> io::Result<Option<&str>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid snapshot map");
    let mut input = BufReader::with_capacity(BLOCK as usize, input);
    let mut header = [0; MAP_HEADER.len()];
    input.read_exact(&mut header)?;
    if header != MAP_HEADER.as_bytes() {
        return Err(invalid());
    }
    // Bound every line, including a missing delimiter on a corrupt namespace.
    let mut next = |line: &mut String| {
        line.clear();
        input.by_ref().take(64).read_line(line)?;
        if line.pop() != Some('\n') {
            return Err(invalid());
        }
        Ok(())
    };
    let mut line = String::new();
    next(&mut line)?;
    let base = match line.as_str() {
        "full" => None,
        uid if !uid.is_empty() && Some(uid) == expected => expected,
        _ => return Err(invalid()),
    };
    let mut end = 0;
    loop {
        next(&mut line)?;
        if line == "end" {
            break;
        }
        let mut fields = line.split_whitespace();
        let op = match fields.next() {
            Some("c") => 'c',
            Some("z") if base.is_some() => 'z',
            _ => return Err(invalid()),
        };
        let mut number = || {
            fields
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(invalid)
        };
        let at = number()?;
        let len = number()?;
        if fields.next().is_some()
            || at < end
            || len == 0
            || at.checked_add(len).is_none_or(|n| n > blocks)
        {
            return Err(invalid());
        }
        end = at + len;
        visit(op, at, len);
    }
    let mut padding = Vec::new();
    input.take(4096).read_to_end(&mut padding)?;
    if padding.len() == 4096 || padding.iter().any(|&b| b != 0) {
        return Err(invalid());
    }
    Ok(base)
}

/// Validate the complete plan before changing the destination. Only join
/// adjacent runs of the same kind, preserving both holes and discards.
fn copy_map(
    input: impl Read,
    sectors: u64,
    expected: Option<&str>,
) -> io::Result<(Option<&str>, Vec<Run>)> {
    let blocks = sectors.checked_mul(512).ok_or(io::ErrorKind::InvalidData)? / BLOCK;
    let mut runs: Vec<Run> = Vec::new();
    // Preserve the replica map size bound without treating the limit as EOF.
    let mut input = input.take(MAX_REPLICA_MAP + 1);
    let base = read_map(&mut input, blocks, expected, |op, at, len| {
        let (at, len) = (at * BLOCK, len * BLOCK);
        if let Some((prev, start, n)) = runs.last_mut()
            && *prev == op
            && *start + *n == at
        {
            *n += len;
        } else {
            runs.push((op, at, len));
        }
    })?;
    if input.limit() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot map too large",
        ));
    }
    Ok((base, runs))
}

// A successful discard is only a hint. Even one inherited block left in a
// hole would expose parent data after the durable rename, including on reboot.
fn check_discards(xml: &str, d: &Dev, delta: &[Run]) -> Result<(), String> {
    let mut holes = delta.iter().copied().filter(|r| r.0 == 'z').peekable();
    ranges(xml, d.id, None, d.format.raw(d.gib) / 128, |_, start, n| {
        while holes
            .next_if(|&(_, at, len)| at + len <= start * BLOCK)
            .is_some()
        {}
        if let Some(&(_, at, _)) = holes.peek()
            && at < (start + n) * BLOCK
        {
            return Err(format!("incomplete replica discard at {at}"));
        }
        Ok(())
    })
}

/// Expand only the copy runs, as workers need them. A large dense snapshot
/// can have millions of chunks but only one extent.
fn chunks(runs: &[Run], chunk: u64) -> impl Iterator<Item = (u64, usize)> {
    runs.iter()
        .filter(|r| r.0 == 'c')
        .flat_map(move |&(_, begin, len)| {
            (0..len)
                .step_by(chunk as usize)
                .map(move |at| (begin + at, chunk.min(len - at) as usize))
        })
}

/// Linux sendfile splices through a kernel pipe. The source offset is explicit;
/// each worker opens its own destination because sendfile advances its cursor.
/// Allocate a userspace buffer only if the device doesn't support splicing.
fn copy_chunk(
    src: &File,
    dst: &mut File,
    mut at: u64,
    mut len: usize,
    buf: &mut Vec<u8>,
    job: &Job,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if buf.is_empty() {
        use rustix::io::Errno;
        dst.seek(SeekFrom::Start(at))?;
        while len != 0 {
            if job.stopped() {
                return Err(io::Error::other("stopped"));
            }
            match rustix::fs::sendfile(&*dst, src, Some(&mut at), len) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => len -= n,
                Err(Errno::INTR) => continue,
                Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => break,
                Err(e) => return Err(e.into()),
            }
        }
        if len == 0 {
            return Ok(());
        }
    }
    buf.resize(CHUNK as usize, 0);
    src.read_exact_at(&mut buf[..len], at)?;
    if job.stopped() {
        return Err(io::Error::other("stopped"));
    }
    dst.write_all_at(&buf[..len], at)
}

/// Copies Snapshot `uid` from the host at `addr` with storage key `public`: into a thin snapshot
/// of its `base` state, if the map is of the blocks that differ from it, else into a new `fresh`
/// device on the pool selected before connecting.
#[allow(clippy::too_many_arguments)]
fn fetch(
    thin: &Thin,
    node: &str,
    uid: &str,
    (addr, public): (&[host::StoragePath], &str),
    fresh: Dev,
    base: Option<String>,
    pools: &[String],
    job: &Job,
) -> Result<(), String> {
    fresh.format.check_size(fresh.gib)?;
    nvme::disconnect(uid, node);
    let (src, map) = nvme::connect(thin, node, uid, (addr, public))?;
    let (from, ranges) = copy_map(map, fresh.format.raw(fresh.gib), base.as_deref())
        .map_err(|e| format!("{uid} namespace 2: {e}"))?;
    if job.stopped() {
        return Err("stopped".into());
    }
    let (st, new) = (state(uid), format!("{}.new", state(uid)));
    // A process crash can leave the partially copied .new active. Retire
    // its mapping before create deletes the staging disk and reuses its id.
    let dm = format!("blip-{uid}-new");
    thin::deactivate(&dm)?;
    if let Some(from) = from {
        let b = state(from);
        let mut d = thin.checked(&b)?.ok_or(format!("missing {b}"))?;
        if !pools.contains(&d.pool) || !thin.verified(&d.pool) || !compatible_base(&d, &fresh) {
            return Err(format!("incompatible snapshot base {from}"));
        }
        d.info = fresh.info;
        thin.create(&new, &d, Some(&b))?;
    } else {
        if !thin.verified(&fresh.pool) {
            return Err("replica disk pool no longer verified".into());
        }
        thin.create(&new, &fresh, None)?;
    }
    thin.activate(&dm, &new)?;
    copy_mapped(&src, &thin::path(&dm), &ranges, job)
        .map_err(|e| format!("{uid} namespace 1 -> {dm}: {e}"))?;
    thin::deactivate(&dm)?;
    if ranges.iter().any(|r| r.0 == 'z') {
        let d = thin.checked(&new)?.ok_or("missing staged replica")?;
        check_discards(&metadata_xml(&d, None)?, &d, &ranges)?;
    }
    if job.stopped() {
        return Err("stopped".into());
    }
    thin.rename(&new, &st)?;
    nvme::disconnect(uid, node);
    Ok(())
}

/// Apply a validated map to the private staging disk. Open at least one
/// descriptor so even a discard-only delta reaches the flush barrier.
fn copy_mapped(src: &File, path: &str, ranges: &[Run], job: &Job) -> Result<(), String> {
    let mut total = 0;
    let mut count = 0;
    for &(c, at, len) in ranges {
        if job.stopped() {
            return Err("stopped".into());
        }
        if c == 'z' {
            // Blocks the base has and the Snapshot not: unmapped, they read as zeros.
            let (o, l) = (at.to_string(), len.to_string());
            run("blkdiscard", &["-o", &o, "-l", &l, path])?;
            continue;
        }
        total += len;
        count += len.div_ceil(CHUNK);
    }
    let mut outputs = (0..count.clamp(1, WORKERS as u64))
        .map(|_| OpenOptions::new().write(true).open(path))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    let work = Mutex::new(chunks(ranges, CHUNK));
    let done = AtomicU64::new(0);
    let err = OnceLock::new();
    std::thread::scope(|s| {
        for dst in &mut outputs {
            s.spawn(|| {
                let mut buf = Vec::new();
                loop {
                    let Some((at, n)) = work.lock().unwrap().next() else {
                        return;
                    };
                    if job.stopped() {
                        let _ = err.set("stopped".into());
                        return;
                    }
                    if err.get().is_some() {
                        return;
                    }
                    if let Err(e) = copy_chunk(src, dst, at, n, &mut buf, job) {
                        let _ = err.set(format!("at {at}: {e}"));
                        return;
                    }
                    let d = done.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                    let percent = (u128::from(d) * 100 / u128::from(total)) as u64;
                    job.percent.fetch_max(percent, Ordering::Relaxed);
                }
            });
        }
    });
    if let Some(e) = err.into_inner() {
        return Err(e);
    }
    outputs[0].sync_all().map_err(|e| e.to_string())
}

/// Integrity needs every block written before it is read.
fn zero(dev: &str, gib: u64, job: &Job) -> Result<(), String> {
    job.run_import(
        "dd",
        &[
            "if=/dev/zero",
            &format!("of={dev}"),
            "bs=1M",
            &format!("count={}", gib << 10),
            "oflag=direct",
            "status=none",
        ],
    )
    .map(drop)
}

// Only deployment-staged, content-addressed rootfs archives are local. Keep
// the verified descriptor open through extraction rather than reopening a path.
fn resolve(
    reference: &str,
    root: &Path,
    crane: &str,
    platform: &str,
    job: &Job,
) -> Result<(String, Option<File>), String> {
    use ring::digest::{Context, SHA256};
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};

    let Some(local) = reference.strip_prefix("local/") else {
        let digest = job.run_import(crane, &["digest", "--platform", platform, reference])?;
        return Ok((digest, None));
    };
    let (name, sha) = local.split_once("@sha256:").unwrap_or_default();
    if !matches!(name, "mortise" | "base")
        || sha.len() != 64
        || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid local rootfs reference".into());
    }
    let fd = openat2(
        CWD,
        root.join(sha),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|e| format!("{reference}: {e}"))?;
    let mut file = File::from(fd);
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("local rootfs must be a regular file".into());
    }
    let mut hash = Context::new(&SHA256);
    let mut buf = vec![0; 64 << 10];
    loop {
        if job.stopped() {
            return Err("stopped".into());
        }
        match file.read(&mut buf).map_err(|e| e.to_string())? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    if crate::hex(hash.finish().as_ref()) != sha {
        return Err(format!("{reference}: rootfs SHA-256 mismatch"));
    }
    file.rewind().map_err(|e| e.to_string())?;
    Ok((format!("sha256:{sha}"), Some(file)))
}

/// Imports the image for Snapshot `name` into a new ext4 device on `pool`.
#[allow(clippy::too_many_arguments)]
fn pull(
    thin: &Thin,
    crane: &str,
    pool: &str,
    uid: &str,
    name: &str,
    spec: &Spec,
    job: &Job,
    check: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    check()?;
    let (reference, gib) = (&spec.image, spec.size_gib);
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    let platform = format!("linux/{arch}");
    eprintln!("blip: resolving image for snapshot {name} on disk pool {pool}");
    let (digest, local) = resolve(
        reference,
        Path::new("/var/lib/blip/boot-assets"),
        crane,
        &platform,
        job,
    )?;
    let source = format!(
        "{}@{digest}",
        reference.split('@').next().unwrap_or_default()
    );
    eprintln!("blip: pulling {source} for snapshot {name}");
    abort(thin, uid)?;
    check()?;
    let (pulling, dm, mnt) = pulling(thin, uid);
    let dev = thin::path(&dm);
    let d = Dev {
        pool: pool.into(),
        gib,
        key: crypt::key(&spec.format),
        format: spec.format.clone(),
        info: digest,
        ..Dev::default()
    };
    thin.create(&pulling, &d, None)?;
    let d = thin
        .checked(&pulling)?
        .ok_or(format!("no device {pulling}"))?;
    let stack = d.stack(&dm, &dm);
    let r = crypt::open(&stack, false).and_then(|_| {
        if !d.format.integrity.is_empty() {
            zero(&dev, gib, job)?;
        }
        job.run_import("mkfs.ext4", &["-q", &dev])?;
        check()?;
        fs::create_dir_all(&mnt).map_err(|e| format!("{}: {e}", mnt.display()))?;
        run(
            "mount",
            &["-o", "nosuid,nodev", &dev, &mnt.to_string_lossy()],
        )?;
        match local {
            Some(file) => extract(file.into(), &mnt, job),
            None => unpack(crane, &platform, &source, &mnt, job),
        }
    });
    let _ = run("umount", &[&mnt.to_string_lossy()]);
    let _ = fs::remove_dir(&mnt);
    if let Err(e) = r.and_then(|_| crypt::close(&stack)).and_then(|_| check()) {
        let _ = abort(thin, uid);
        return Err(e);
    }
    thin.rename(&pulling, &state(uid))
}

/// The state file, device and mount point of a pull in progress.
fn pulling(thin: &Thin, uid: &str) -> (String, String, PathBuf) {
    let mnt = thin.dir.join("mnt").join(uid);
    (
        format!("{}.pull", state(uid)),
        format!("blip-{uid}-pull"),
        mnt,
    )
}

/// Removes what an unfinished pull left behind, e.g. when Blip stopped during one.
pub(crate) fn abort(thin: &Thin, uid: &str) -> Result<(), String> {
    let (pulling, dm, mnt) = pulling(thin, uid);
    if mnt.exists() {
        let _ = run("umount", &[&mnt.to_string_lossy()]);
        let _ = fs::remove_dir(&mnt);
    }
    for s in ["", "-int", "-raw"] {
        thin::deactivate(&format!("{dm}{s}"))?;
    }
    thin.delete(&pulling)
}

/// Streams the image's flattened root filesystem into `dir`.
fn unpack(crane: &str, platform: &str, source: &str, dir: &Path, job: &Job) -> Result<(), String> {
    let mut export = job.spawn(
        Command::new(crane)
            .args(["export", "--platform", platform, source, "-"])
            .stdout(Stdio::piped()),
    )?;
    let stdout = export.stdout.take().expect("piped crane output");
    let tar = extract(stdout.into(), dir, job);
    if tar.is_err() {
        let _ = export.kill();
    }
    let status = export.wait().map_err(|e| format!("{crane}: {e}"))?;
    tar?;
    if !status.success() {
        return Err(format!("{crane} export {source}: {status}"));
    }
    Ok(())
}

fn extract(input: Stdio, dir: &Path, job: &Job) -> Result<(), String> {
    let tar = job
        .spawn(
            Command::new("tar")
                .args([
                    "-xp",
                    "--numeric-owner",
                    "--xattrs",
                    "--xattrs-include=*",
                    "-C",
                ])
                .arg(dir)
                .stdin(input)
                .stderr(Stdio::piped()),
        )?
        .wait_with_output()
        .map_err(|e| format!("tar: {e}"))?;
    if !tar.status.success() {
        let err = String::from_utf8_lossy(&tar.stderr);
        return Err(format!("tar: {}", err.lines().next().unwrap_or_default()));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/snapshot.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/snapshot_transfer.rs"]
mod transfer;
