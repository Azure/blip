//! One independent LSM per core. Pin the ordered volume set before opening
//! any of them, so a missing or reordered mount cannot silently move a WAL.

use super::FORMAT;
use crate::{coordinator::durable, obj, store::disk::create_dir_durable};
use std::fs::{self, File};
use std::path::PathBuf;

struct RootLock(File);

impl Drop for RootLock {
    fn drop(&mut self) {
        // Closing a descriptor doesn't release flock until the last reference
        // to its open file description is gone. End the lock at the scope
        // boundary, including on a failed multi-volume startup.
        let _ = self.0.unlock();
    }
}

#[derive(Default)]
pub(super) struct Layout {
    locks: Vec<RootLock>,
    // Only the first marker changes, once, after every core has synced its nonce.
    publish: Option<(PathBuf, String)>,
}

impl Layout {
    pub(super) fn initialized_set(&self) -> bool {
        self.locks.len() > 1 && self.publish.is_none()
    }

    pub(super) fn finish(self) -> std::io::Result<()> {
        if let Some((dir, marker)) = self.publish {
            durable(&dir, "cores", marker.as_bytes())?;
        }
        Ok(())
    }
}

pub(super) fn pin(
    dirs: &[PathBuf],
    cores: usize,
    cells: u32,
) -> Result<Layout, Box<dyn std::error::Error>> {
    let Some(first) = dirs.first() else { return Ok(Layout::default()) };
    let width = dirs.len();
    if width > cores {
        return Err("more --data directories than storage cores".into());
    }
    // A single-directory start can race a set's creation too. Hold the root
    // locks through finish: no other opener can act on a stale initializing marker.
    let mut locks = Vec::with_capacity(width);
    for d in dirs {
        create_dir_durable(d)?;
        let f = File::open(d)?;
        f.try_lock().map_err(|e| format!("duplicate or busy --data {}: {e}", d.display()))?;
        locks.push(RootLock(f));
    }
    let marker = first.join("cores");
    let fresh = !marker.try_exists()?;
    let base = format!("{FORMAT} cores={cores} cells={cells}");
    let set = if width == 1 {
        0
    } else if fresh {
        obj::rand64()
    } else {
        fs::read_to_string(marker)?
            .trim()
            .rsplit_once(" set=")
            .ok_or("cannot add volumes to existing --data")?
            .1
            .parse::<u64>()?
    };
    let layout = |i, initializing| {
        if width == 1 {
            return base.clone();
        }
        let phase = if initializing && i == 0 { " initializing" } else { "" };
        format!("{base} volume={i}/{width}{phase} set={set}")
    };
    let mut initializing = fresh && width > 1;
    let mut staged = Vec::new();
    if !fresh {
        for (i, d) in dirs.iter().enumerate() {
            let mut marker = d.join("cores");
            if initializing && !marker.try_exists()? {
                let tmp = d.join("cores.tmp");
                if !tmp.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    return Err(format!("missing volume marker {}", marker.display()).into());
                }
                marker = tmp;
                staged.push(i);
            }
            let found =
                fs::read_to_string(&marker).map_err(|e| format!("{}: {e}", marker.display()))?;
            let want = layout(i, false);
            if i == 0 && width > 1 && found.trim() == layout(i, true) {
                initializing = true;
            } else if found.trim() != want {
                return Err(format!("{} has {found:?}, expected {want:?}: restore the original layout or wipe the entire node", d.display()).into());
            }
        }
    }
    if fresh || initializing {
        // Only after installing every marker can start_cells create cores and pin
        // the id. Embedded coordinator slots are always written after finish.
        let starting_cores = !fresh && staged.is_empty();
        for (i, d) in dirs.iter().enumerate() {
            for entry in fs::read_dir(d)? {
                let name = entry?.file_name();
                if name == "cores.tmp" || name == "lost+found" || (!fresh && name == "cores") {
                    continue;
                }
                if starting_cores
                    && ((i == 0 && (name == "id" || name == "id.tmp"))
                        || name.as_encoded_bytes().starts_with(b"core-"))
                {
                    continue;
                }
                return Err(format!(
                    "{} has unexpected data; refusing to initialize",
                    d.join(name).display()
                )
                .into());
            }
        }
    }
    if fresh {
        // Stage every secondary durably before publishing the set on the first
        // volume. A retry can finish the renames without adopting a blank disk.
        for (i, d) in dirs.iter().enumerate().skip(1) {
            fs::write(d.join("cores.tmp"), layout(i, false))?;
            staged.push(i);
        }
    }
    for &i in &staged {
        File::open(dirs[i].join("cores.tmp"))?.sync_all()?;
    }
    if width > 1 {
        // Stabilize staged names and any renames interrupted before directory
        // fsync. Never serve with a marker that could revert to initializing.
        for RootLock(dir) in &locks {
            dir.sync_all()?;
        }
    }
    if fresh {
        durable(first, "cores", layout(0, initializing).as_bytes())?;
    }
    for i in staged {
        fs::rename(dirs[i].join("cores.tmp"), dirs[i].join("cores"))?;
        locks[i].0.sync_all()?;
    }
    if !fresh && width > 1 {
        // start_cells locks all core directories, then pins the id, then
        // opens the LSMs. Only empty or lock-only cores can predate the id.
        let id = first.join("id");
        let pinned = id.try_exists()?;
        if !initializing && !pinned {
            return Err(format!("missing node id {}", id.display()).into());
        }
        for k in 0..cores {
            let core = dirs[k % width].join(format!("core-{k}"));
            match core.symlink_metadata() {
                Ok(m) if m.is_dir() => {}
                Err(e) if !pinned && e.kind() == std::io::ErrorKind::NotFound => continue,
                _ => return Err(format!("missing storage core {k} on volume {}", k % width).into()),
            }
            if pinned {
                // Without a manifest, Lsm::open would create a missing wal.0.
                // After a flush the nonce can be in an SST and the new WAL empty.
                let nonempty = |name: &str| {
                    core.join(name).symlink_metadata().is_ok_and(|m| m.is_file() && m.len() > 0)
                };
                if !initializing && !nonempty("MANIFEST") && !nonempty("wal.0") {
                    return Err(format!("missing data in core {k} on volume {}", k % width).into());
                }
                continue;
            }
            for entry in fs::read_dir(&core)? {
                if entry?.file_name() != "LOCK" {
                    let id = id.display();
                    return Err(format!("storage core {k} has data but {id} is missing").into());
                }
            }
        }
    }
    Ok(Layout { locks, publish: initializing.then(|| (first.clone(), layout(0, false))) })
}

#[cfg(test)]
#[path = "../../tests/unit/node_layout.rs"]
mod tests;
