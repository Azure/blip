//! One-shot cold retirement. No reconcilers, heartbeat, workers or NVMe setup.
use std::collections::HashSet;
use std::error::Error;
use std::fs::{self, File};
use std::path::PathBuf;

use crate::controller::FINALIZER;
use crate::volume::Volume;
use crate::{API_VERSION, HOSTS, NODE};
use tenon_client::{Api, Client, Informer, remove_finalizer};
use tokio::sync::mpsc;

use crate::{pool::DiskPool, snapshot::Snapshot, stripe, thin::Thin};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const CONFIRM: &str = "compute.tenon.io/retire-pool-uid";

pub async fn run(client: &Client, thin: &Thin, node: &str, target: &str) -> Result<()> {
    let (name, uid) = target
        .split_once('=')
        .ok_or("expected --retire-pool NAME=UID")?;
    let api = Api::<DiskPool>::new(client, API_VERSION, "diskpools");
    let pool = api.get("", name).await?;
    authorize(&pool, node, uid)?;
    let (tx, _rx) = mpsc::unbounded_channel();
    let volumes = Informer::<Volume>::start(
        Api::new(client, API_VERSION, "volumes"),
        "",
        &format!("{NODE}={node}"),
        tx.clone(),
    );
    let snaps = Informer::<Snapshot>::start(
        Api::new(client, API_VERSION, "snapshots"),
        "",
        &format!("{HOSTS}{node}=true"),
        tx,
    );
    volumes.synced().await;
    snaps.synced().await;
    let deleting = volumes
        .keys()
        .iter()
        .filter_map(|k| volumes.get(k))
        .filter(|v| !v.metadata.deletion_timestamp.is_empty())
        .map(|v| v.metadata.uid.clone())
        .collect();
    let covered = snaps
        .keys()
        .iter()
        .filter_map(|k| snaps.get(k))
        .filter(|s| stripe::covered_elsewhere(s, node))
        .map(|s| s.metadata.uid.clone())
        .collect();
    // Recheck intent after the watches sync; finalizer removal also uses this RV.
    let pool = api.get("", name).await?;
    authorize(&pool, node, uid)?;
    pool.detached(&thin.dir)?;
    let live = crate::pool::mappings()?;
    quarantine(thin, node, uid, &deleting, &covered, &live)?;
    remove_finalizer(&api, &pool, FINALIZER).await?;
    Ok(())
}

fn authorize(pool: &DiskPool, node: &str, uid: &str) -> Result<()> {
    let m = &pool.metadata;
    if uid.is_empty()
        || m.uid != uid
        || m.labels.get(NODE).map(String::as_str) != Some(node)
        || m.annotations.get(CONFIRM) != Some(&m.uid)
        || m.deletion_timestamp.is_empty()
        || !m.finalizers.iter().any(|f| f == FINALIZER)
    {
        return Err(format!("expected a deleting DiskPool on {node} with {CONFIRM}={uid} and matching UID and finalizer").into());
    }
    Ok(())
}

pub(crate) fn quarantine(
    thin: &Thin,
    node: &str,
    uid: &str,
    deleting: &HashSet<String>,
    covered: &HashSet<String>,
    live: &str,
) -> Result<()> {
    if live
        .split_whitespace()
        .any(|name| name.starts_with("blip-"))
    {
        return Err("live Blip mappings; cold boot with Blip stopped first".into());
    }
    // Validate the entire plan before moving anything. A missing owner is not
    // consent to discard a writable disk or the only copy of a seed.
    let mut files = Vec::<PathBuf>::new();
    // Both dm-cache devices are disposable, even after an unclean stop.
    let mut caches = HashSet::new();
    for id in covered {
        let reader = crate::cache::id(id, node);
        caches.insert(format!("snapshot-{reader}.cache-data"));
        caches.insert(format!("snapshot-{reader}.cache-meta"));
    }
    for entry in fs::read_dir(&thin.dir)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| "invalid state filename")?;
        if !crate::thin::device_record(&name) {
            continue;
        }
        let d = thin
            .checked(&name)?
            .ok_or("state changed during retirement")?;
        if d.pool != uid {
            continue;
        }
        let base = name.strip_suffix(".new").unwrap_or(&name);
        if let Some(id) = base
            .strip_prefix("snapshot-")
            .and_then(|s| s.strip_suffix("-shard"))
            && covered.contains(id)
        {
            if base == name {
                let export = stripe::export_id(id, node, "shard");
                for sidecar in [
                    format!("{name}.ready"),
                    format!("export/{export}-stripe-full.map"),
                    format!("export/{export}-stripe-full.v2.map"),
                ] {
                    if thin.dir.join(&sidecar).try_exists()? {
                        files.push(sidecar.into());
                    }
                }
            }
        } else if !caches.contains(&name)
            && !base
                .strip_prefix("volume-")
                .is_some_and(|v| deleting.contains(v.strip_suffix(".clone").unwrap_or(v)))
        {
            return Err(format!(
                "{name}: expected a mirrored stripe fenced by Mortise or a deleting Volume"
            )
            .into());
        }
        files.push(name.into());
    }
    let archive = thin.dir.join(format!("retired-{uid}"));
    for path in &files {
        let from = thin.dir.join(path);
        if !fs::symlink_metadata(from.parent().unwrap())?.is_dir()
            || !fs::symlink_metadata(&from)?.is_file()
        {
            return Err(format!("invalid {}", from.display()).into());
        }
        let to = archive.join(path.file_name().unwrap());
        if to.try_exists()? {
            return Err(format!("already archived {}", to.display()).into());
        }
    }
    // A retry after the last rename needs evidence of this pool in the
    // archive. An empty directory alone cannot establish the state root.
    if files.is_empty() && !archived(thin, uid)? {
        return Err("no matching records here; check --state-dir or use normal deletion".into());
    }
    // Move sidecars first. On interruption the record still fences its shard;
    // repeating the command handles just the remaining records.
    use std::os::unix::fs::DirBuilderExt;
    if !archive.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&archive)?;
    }
    if !fs::symlink_metadata(&archive)?.is_dir() {
        return Err("invalid retirement archive".into());
    }
    eprintln!("retaining lost pool records in {}", archive.display());
    for path in files {
        let from = thin.dir.join(&path);
        let to = archive.join(path.file_name().unwrap());
        fs::rename(&from, to)?;
        File::open(&archive)?.sync_all()?;
        File::open(from.parent().unwrap())?.sync_all()?;
    }
    File::open(&archive)?.sync_all()?;
    File::open(&thin.dir)?.sync_all()?;
    Ok(())
}

fn archived(thin: &Thin, uid: &str) -> Result<bool> {
    let dir = format!("retired-{uid}");
    let path = thin.dir.join(&dir);
    if !path.try_exists()? || !fs::symlink_metadata(&path)?.is_dir() {
        return Ok(false);
    }
    for entry in fs::read_dir(path)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| "invalid archive filename")?;
        if crate::thin::device_record(&name)
            && thin
                .checked(&format!("{dir}/{name}"))?
                .is_some_and(|d| d.pool == uid)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "../tests/unit/retire.rs"]
mod tests;
