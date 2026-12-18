//! Boot files of VMs, such as kernels: an HTTPS URL, downloaded with curl, or a file staged
//! under /var/lib/blip/boot-assets, copied from its canonical path and pinned by SHA-256.
//! Files are kept once in a cache, named after their SHA-256 (or their URL's, if unpinned), and
//! hardlinked into the directory of each VM that boots them. A file leaves the cache once no VM
//! links it.

use crate::hex;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use ring::digest::{Context, SHA256, digest};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::task::block_in_place;

/// The only directory VM boot files may be read from with file:// URLs. Deployers stage files
/// here; VM authors cannot name arbitrary host paths.
const LOCAL_ROOT: &str = "/var/lib/blip/boot-assets";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct File {
    pub url: String,
    pub sha256: String,
}

impl File {
    pub fn is_empty(&self) -> bool {
        self.url.is_empty()
    }
}

// Only concurrent requests share a failure. A later reconcile can retry, as can
// another mirror of the same pin. Dropping a fetch releases the next waiter.
#[derive(Default)]
struct Flight {
    failed: Option<(String, String)>,
    verified: Option<(u64, u64)>,
}

fn flight(cached: &Path) -> Arc<tokio::sync::Mutex<Flight>> {
    type Flights = BTreeMap<PathBuf, Weak<tokio::sync::Mutex<Flight>>>;
    static FLIGHTS: Mutex<Flights> = Mutex::new(Flights::new());
    let mut flights = FLIGHTS.lock().unwrap();
    flights.retain(|_, f| f.strong_count() != 0);
    let slot = flights.entry(cached.into()).or_default();
    let flight = slot.upgrade().unwrap_or_default();
    *slot = Arc::downgrade(&flight);
    flight
}

/// Returns the path a VM in `dir` boots `f` from, downloading it if need be.
pub async fn fetch(f: &File, cache: &Path, dir: &Path) -> Result<String, String> {
    fetch_in(f, cache, dir, Path::new(LOCAL_ROOT), download).await
}

fn valid_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn fetch_in(
    f: &File,
    cache: &Path,
    dir: &Path,
    root: &Path,
    download: impl AsyncFnOnce(&str, &Path) -> Result<(), String>,
) -> Result<String, String> {
    let sha = f.sha256.to_ascii_lowercase();
    if !sha.is_empty() && !valid_key(&sha) {
        return Err("sha256 must be 64 hex digits".into());
    }
    let local = f.url.strip_prefix("file://");
    if let Some(name) = local {
        if sha.is_empty() {
            return Err("file urls require sha256".into());
        }
        if !name.starts_with('/') {
            return Err("file url must be absolute".into());
        }
    } else if !f.url.starts_with("https://") {
        return Err("url must be https or file".into());
    }
    let key = match sha.is_empty() {
        true => hex(digest(&SHA256, f.url.as_bytes()).as_ref()),
        false => sha.clone(),
    };
    let (cached, link) = (cache.join(&key), dir.join(format!("boot-{key}")));
    let e = |e: io::Error| e.to_string();
    fs::create_dir_all(cache)
        .and_then(|_| fs::create_dir_all(dir))
        .map_err(e)?;
    if link.exists() {
        return Ok(link.to_string_lossy().into());
    }
    let flight = flight(&cached);
    let mut active = flight.lock().await;
    if link.exists() || active.link(&cached, &link, &sha)? {
        tenon_client::metrics::add("blip_boot_cache_requests_total", "result=\"hit\"", 1);
        return Ok(link.to_string_lossy().into());
    }
    tenon_client::metrics::add("blip_boot_cache_requests_total", "result=\"miss\"", 1);
    if let Some((url, error)) = &active.failed
        && url == &f.url
    {
        return Err(error.clone());
    }
    let tmp = tempfile::Builder::new()
        .prefix("boot-")
        .tempfile_in(dir)
        .map_err(e)?
        .into_temp_path();
    let result = if let Some(name) = local {
        // Only resolve a staged file on a miss. Copy its canonical target, not the URL.
        block_in_place(|| {
            let path = local_file(name, root)?;
            fs::copy(&path, &tmp)
                .map(drop)
                .map_err(|e| format!("{}: {e}", path.display()))
        })
    } else {
        download(&f.url, &tmp).await
    };
    if let Err(err) = result.and_then(|_| match active.mismatch(&tmp, &sha)? {
        Some(got) => Err(format!("sha256 is {got}, not {sha}")),
        None => Ok(()),
    }) {
        active.failed = Some((f.url.clone(), err.clone()));
        return Err(err);
    }
    // Publish without replacing another producer. If it beat us, link its
    // inode instead. A filesystem without hardlinks can still boot our copy.
    if let Err(err) = fs::hard_link(&tmp, &cached)
        && err.kind() == io::ErrorKind::AlreadyExists
        && active.link(&cached, &link, &sha)?
    {
        return Ok(link.to_string_lossy().into());
    }
    tmp.persist(&link).map_err(|err| e(err.error))?;
    Ok(link.to_string_lossy().into())
}

impl Flight {
    // Check a cached pin once per wave of consumers, including a winner
    // published by another process while we fetched our own temporary file.
    fn mismatch(&mut self, path: &Path, sha: &str) -> Result<Option<String>, String> {
        if sha.is_empty() {
            return Ok(None);
        }
        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        let inode = (meta.dev(), meta.ino());
        if self.verified != Some(inode) {
            let got = block_in_place(|| sum(path)).map_err(|e| e.to_string())?;
            if got != sha {
                return Ok(Some(got));
            }
            self.verified = Some(inode);
        }
        Ok(None)
    }

    fn link(&mut self, cached: &Path, link: &Path, sha: &str) -> Result<bool, String> {
        if !fs::symlink_metadata(cached).is_ok_and(|m| m.is_file()) {
            return Ok(false);
        }
        // A damaged pin must neither be adopted nor prevent a fresh download.
        // Removing the cache name leaves existing VM links alone.
        if self.mismatch(cached, sha)?.is_some() {
            fs::remove_file(cached).map_err(|e| e.to_string())?;
            return Ok(false);
        }
        Ok(fs::hard_link(cached, link).is_ok())
    }
}

async fn download(url: &str, tmp: &Path) -> Result<(), String> {
    let out = Command::new("curl")
        .kill_on_drop(true)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "600",
            "-o",
        ])
        .args([tmp.as_os_str(), url.as_ref()])
        .output()
        .await
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().into());
    }
    Ok(())
}

/// The canonical path of a file:// name, confined to `root`. `fetch_in` checks it is absolute and
/// pinned before the cache, so only the path needs resolving and checking here.
fn local_file(name: &str, root: &Path) -> Result<PathBuf, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("{}: {e}", root.display()))?;
    let path = Path::new(name)
        .canonicalize()
        .map_err(|e| format!("{name}: {e}"))?;
    if !path.starts_with(&root) || !path.is_file() {
        return Err(format!(
            "file url must name a file under {}",
            root.display()
        ));
    }
    Ok(path)
}

/// Only the cache names corresponding to links we remove can have lost their
/// last consumer. In particular a steady VM never needs to walk the cache.
pub fn prune(dir: &Path, cache: &Path, keep: &[String]) {
    let Ok(files) = fs::read_dir(dir) else { return };
    for file in files.flatten() {
        let name = file.file_name();
        let Some(key) = name.to_str().and_then(|s| s.strip_prefix("boot-")) else {
            continue;
        };
        let path = file.path();
        // Remove abandoned boot-* temp files too, but they have no cache key.
        if !keep.iter().any(|k| Path::new(k) == path)
            && fs::remove_file(path).is_ok()
            && valid_key(key)
        {
            release(&cache.join(key));
        }
    }
}

fn release(cached: &Path) {
    // A producer may be between publication and linking its first consumer.
    // Never wait for a download: the next sweep can retry a busy key.
    if let Ok(_guard) = flight(cached).try_lock()
        && fs::symlink_metadata(cached).is_ok_and(|m| m.is_file() && m.nlink() == 1)
    {
        drop(fs::remove_file(cached));
    }
}

/// Recover orphaned cache names after a restart, failed link or busy flight.
pub async fn sweep_periodically(cache: PathBuf) {
    while !crate::host::displaced() {
        sweep(&cache).await;
        tokio::time::sleep(Duration::from_secs(300)).await;
    }
}

async fn sweep(cache: &Path) {
    let Ok(files) = fs::read_dir(cache) else {
        return;
    };
    for file in files.flatten() {
        tokio::task::consume_budget().await;
        if crate::host::displaced() {
            return;
        }
        if file.metadata().is_ok_and(|m| m.nlink() == 1) {
            release(&file.path());
        }
    }
}

fn sum(p: &Path) -> std::io::Result<String> {
    let (mut f, mut ctx, mut buf) = (fs::File::open(p)?, Context::new(&SHA256), vec![0; 64 << 10]);
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(hex(ctx.finish().as_ref())),
            n => ctx.update(&buf[..n]),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/boot.rs"]
mod tests;
