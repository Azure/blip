//! Kernel read path for striped Snapshots. The decoded view stays open across
//! peer changes and the switch to a fully hydrated local disk.

use std::fs::{self, File};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::thin::{self, Dev, Thin, device_number, path};
use crate::{crypt, feed, nvme, run};

pub fn load(complete_only: bool) -> Result<bool, String> {
    let loaded = |module: &str| {
        Path::new("/sys/module")
            .join(module.replace('-', "_"))
            .exists()
            || run("modprobe", &[module]).is_ok()
    };
    let striping = check_udev().is_ok() && loaded("dm-flakey");
    if complete_only && !striping {
        return Err("complete readers require dm-flakey and the storage udev rules".into());
    }
    Ok(striping
        && (complete_only
            || [
                "dm-switch",
                "dm-multipath",
                "dm-round-robin",
                "dm-cache",
                "dm-cache-smq",
            ]
            .into_iter()
            .all(loaded)))
}

pub fn check_udev() -> Result<(), String> {
    if Path::new("/run/udev/control").exists()
        && !["/etc", "/run", "/usr/lib"]
            .iter()
            .any(|dir| Path::new(dir).join("udev/rules.d/59-blip.rules").exists())
    {
        return Err("install deploy/59-blip.rules and reload udev".into());
    }
    Ok(())
}

// Agents sharing a kernel can hold distinct copies of the same Snapshot.
pub fn id(uid: &str, node: &str) -> String {
    format!("{uid}-{:x}", crate::fnv1a(node.bytes()))
}

pub fn view(id: &str) -> String {
    format!("blip-{id}-cache")
}

fn reader(id: &str) -> String {
    format!("blip-{id}-read")
}

fn table(name: &str) -> Result<Option<String>, String> {
    if thin::mapped(name)? {
        Ok(Some(run("dmsetup", &["table", name])?))
    } else {
        Ok(None)
    }
}

fn install(name: &str, wanted: &str, readonly: bool) -> Result<(), String> {
    let current = table(name)?;
    // multipath remembers failed paths even after the device recovers. A
    // fresh table reinstates the namespaces we just validated, including
    // when both paths failed and the preferred group hasn't changed.
    if current.as_deref() == Some(wanted)
        && (!wanted.contains(" multipath ") || !run("dmsetup", &["status", name])?.contains(" F "))
    {
        return Ok(());
    }
    let mut args = vec![if current.is_some() { "load" } else { "create" }, name];
    args.extend(readonly.then_some("--readonly"));
    feed("dmsetup", &args, wanted)?;
    if current.is_some() {
        run("dmsetup", &["resume", name])?;
    }
    Ok(())
}

// nvmet and dm-cache open their backing devices read/write. Keep flakey
// permanently down with reads passing through and writes returning EIO.
pub fn open_immutable(name: &str, sectors: u64, backing: &str) -> Result<(), String> {
    let dev = device_number(backing)?;
    let wanted = format!("0 {sectors} flakey {dev} 0 0 1 1 error_writes");
    match table(name)? {
        Some(t) if t != wanted => Err(format!("{name}: immutable backing changed")),
        Some(_) => Ok(()),
        None => feed("dmsetup", &["create", name], &wanted).map(drop),
    }
}

pub fn partial(id: &str) -> Result<bool, String> {
    let t = table(&reader(id))?;
    match t.as_deref().and_then(|s| s.split_whitespace().nth(2)) {
        Some("switch" | "cache") => Ok(true),
        Some("linear") => Ok(false),
        None if !thin::mapped(&view(id))? => Ok(false),
        _ => Err(format!(
            "{id}: drain the existing stripe reader before upgrading"
        )),
    }
}

fn decode(id: &str, d: &Dev) -> Result<(), String> {
    let src = path(&reader(id));
    let mut layers = crypt::layers(
        &d.format,
        &d.key,
        d.gib,
        &src,
        &format!("blip-{id}-check"),
        &view(id),
    );
    if layers.is_empty() {
        layers.push((view(id), format!("0 {} linear {src} 0", d.gib << 21)));
    }
    crypt::open(&layers, true)
}

pub fn local(thin: &Thin, id: &str, d: &Dev, raw: &str) -> Result<(), String> {
    let source = device_number(&path(raw))?;
    install(
        &reader(id),
        &format!("0 {} linear {source} 0", d.format.raw(d.gib)),
        true,
    )?;
    drop_paths(thin, id)?;
    decode(id, d)
}

// dm-switch maps region i to path i % width at the original offset. Only
// owners i and i+1 have the data at that offset. A missing pair must fail,
// never fall through to another shard's sparse zeros.
fn column(sectors: u64, a: Option<&str>, b: Option<&str>) -> String {
    // multipath is immutable: even a degraded column must keep the target
    // type. With no paths and no queue_if_no_path, reads fail immediately.
    let groups = usize::from(a.is_some()) + usize::from(b.is_some());
    let first = usize::from(groups != 0);
    let mut table = format!("0 {sectors} multipath 2 queue_mode bio 0 {groups} {first}");
    for path in a.into_iter().chain(b) {
        table.push_str(&format!(" round-robin 0 1 1 {path} 1"));
    }
    table
}

pub fn remote(
    thin: &Thin,
    id: &str,
    d: &Dev,
    disks: &[Option<File>],
    demand: bool,
) -> Result<bool, String> {
    let sectors = d.format.raw(d.gib);
    let paths = disks
        .iter()
        .map(|f| f.as_ref().map(nvme::number).transpose())
        .collect::<Result<Vec<_>, _>>()?;
    let width = paths.len();
    let covered = (0..width).all(|i| paths[i].is_some() || paths[(i + 1) % width].is_some());
    let read = reader(id);
    if !covered && table(&read)?.is_none() {
        return Ok(false);
    }
    let region = crate::stripe::CHUNK / 512;
    let mut switch = format!("0 {sectors} switch {width} {region} 0");
    for i in 0..width {
        let name = format!("blip-{id}-column-{i}");
        let target = column(
            sectors,
            paths[i].as_deref(),
            paths[(i + 1) % width].as_deref(),
        );
        install(&name, &target, false)?;
        switch.push_str(&format!(" {} 0", device_number(&path(&name))?));
    }
    if demand {
        let origin = format!("blip-{id}-origin");
        install(&origin, &switch, false)?;
        let origin = device_number(&path(&origin))?;
        let live = table(&read)?;
        // Never reopen unclean cache metadata after a reboot. Only a surviving
        // kernel target can reuse its cache. Neither disk supplies shard marks.
        let disk = |kind: &str| -> Result<String, String> {
            let name = format!("snapshot-{id}.{kind}");
            let dm = format!("blip-{id}-{kind}");
            if live.is_none() {
                thin::deactivate(&dm)?;
                thin.create(
                    &name,
                    &Dev {
                        pool: d.pool.clone(),
                        gib: 1,
                        key: "-".into(),
                        ..Dev::default()
                    },
                    None,
                )?;
            }
            thin.activate(&dm, &name)?;
            device_number(&path(&dm))
        };
        let meta = disk("cache-meta")?;
        let data = disk("cache-data")?;
        let wanted = format!("0 {sectors} cache {meta} {data} {origin} 128 1 writethrough smq 0");
        match live {
            Some(t) if t != wanted => return Err(format!("{read}: cache devices changed")),
            Some(_) => (),
            None => {
                feed("dmsetup", &["create", &read, "--readonly"], &wanted)?;
            }
        }
    } else {
        install(&read, &switch, true)?;
    }
    if covered {
        decode(id, d)?;
    }
    Ok(covered)
}

// One best-effort pass per new shared image reader, never per writable clone.
// Pin the decoded view before detaching. A slow peer can hold a slot, but
// cannot queue more work or delay publication of the reader.
pub fn warm_boot(id: &str, gib: u64) {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let Ok(permit) = SLOTS.try_acquire() else {
        return;
    };
    let Ok(disk) = File::options()
        .read(true)
        .custom_flags(rustix::fs::OFlags::DIRECT.bits() as i32)
        .open(path(&view(id)))
    else {
        return;
    };
    let deadline = Instant::now() + Duration::from_millis(200);
    let _ = std::thread::Builder::new().spawn(move || {
        let _permit = permit;
        let _ = warm_ext4(gib << 30, |at, buf| {
            if Instant::now() >= deadline {
                return None;
            }
            disk.read_exact_at(buf, at).ok()
        });
    });
}

// Blip imports OCI roots with mkfs.ext4. Treat the common 4 KiB block,
// 256-byte inode layout only as hints: no mounts, tree walks or shard marks.
// At most eight 64 KiB windows, independent of the size or contents of the disk.
fn warm_ext4(bytes: u64, mut read: impl FnMut(u64, &mut [u8]) -> Option<()>) -> Option<()> {
    const PAGE: usize = 4096;
    const PAGES: u32 = 16;
    #[repr(align(4096))]
    struct Window([u8; PAGE * PAGES as usize]);
    let mut buf = Window([0; _]);
    let mut warm = |window: u32, buf: &mut Window| {
        let at = u64::from(window) * buf.0.len() as u64;
        if at + buf.0.len() as u64 > bytes {
            return None;
        }
        // Independent direct reads let smq observe repeated demand within a
        // hotspot. Finish at the start (superblock, first inodes, etc.).
        for (i, page) in buf.0.chunks_mut(PAGE).enumerate().rev() {
            read(at + (i * PAGE) as u64, page)?;
        }
        Some(())
    };
    let word = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    warm(0, &mut buf)?;
    let sb = &buf.0[1024..];
    if sb[56..58] != [0x53, 0xef] || word(sb, 24) != 2 || sb[88..90] != [0, 1] {
        return None;
    }
    // Group zero's inode table holds the root (2), journal (8) and often
    // early directories. A high block number can't fit on a <16 TiB stripe.
    let group = &buf.0[PAGE..];
    let table = word(group, 8);
    if table < PAGES || (word(sb, 96) & 0x80 != 0 && word(group, 40) != 0) {
        return None;
    }
    warm(table / PAGES, &mut buf)?;
    let inodes = &buf.0[(table % PAGES) as usize * PAGE..];
    let mut windows = vec![0, table / PAGES];
    for (i, inode) in inodes.chunks_exact(256).enumerate() {
        if (i + 1 != 8 && inode[1] & 0xf0 != 0x40) || word(inode, 32) & 0x80000 == 0 {
            continue;
        }
        // Only the first extent of a nonempty leaf in the inode itself.
        let ext = &inode[40..];
        if !matches!(ext[..8], [0x0a, 0xf3, 1..=4, 0, _, _, 0, 0]) || ext[18..20] != [0, 0] {
            continue;
        }
        let window = word(ext, 20) / PAGES;
        if !windows.contains(&window) {
            windows.push(window);
            if windows.len() == 8 {
                break;
            }
        }
    }
    for &window in &windows[2..] {
        warm(window, &mut buf)?;
    }
    Some(())
}

fn drop_paths(thin: &Thin, id: &str) -> Result<(), String> {
    for kind in ["cache-meta", "cache-data"] {
        thin::deactivate(&format!("blip-{id}-{kind}"))?;
        thin.delete(&format!("snapshot-{id}.{kind}"))?;
    }
    thin::deactivate(&format!("blip-{id}-origin"))?;
    let prefix = format!("blip-{id}-column-");
    for entry in fs::read_dir("/dev/mapper").map_err(|e| e.to_string())? {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        if let Some(dm) = name.to_str().filter(|n| n.starts_with(&prefix)) {
            thin::deactivate(dm)?;
        }
    }
    Ok(())
}

pub fn close_reader(thin: &Thin, id: &str) -> Result<(), String> {
    for dm in [view(id), format!("blip-{id}-check"), reader(id)] {
        thin::deactivate(&dm)?;
    }
    drop_paths(thin, id)
}

#[cfg(test)]
#[path = "../tests/unit/cache.rs"]
mod tests;
