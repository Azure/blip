//! Mirrored 4 MiB stripes. Slot i holds chunks i and i-1 modulo the width.
//! A shard and the hydrated copy share one sparse raw device. Only the local
//! completion file is per chunk; the control plane tracks whole slots and
//! a bounded, temporary list of reusable extents during incremental saves.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use ring::digest::{Context, SHA256, digest};
use rustix::fs::{MemfdFlags, memfd_create};
use rustix::pipe::{PipeFlags, SpliceFlags, fcntl_setpipe_size, pipe_with, splice};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::controller::Reconciler;
use crate::crypt::{self, Format};
use crate::snapshot::{self, Job, Kind, Snapshot, Snapshots, state};
use crate::thin::{self, Dev, Thin, path};
use crate::{cache, host, nvme, pool};

mod readers;
use readers::{Peer, Readers};

pub(crate) const CHUNK: u64 = 4 << 20;
pub(crate) const REPLICA: &str = "blip.tenon.io/stripe-uid";
const BRIDGE: &str = "blip.tenon.io/stripes";
const COPY_WORKERS: usize = 8;
pub(crate) const MAX_JOBS: usize = 8;

#[cfg(test)]
#[path = "../tests/stripe/dst.rs"]
mod dst;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Striping {
    cache_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    width: Option<u64>,
}

impl Snapshot {
    // Only the NVMe namespace is shared. Device names, completion records,
    // jobs, Volume pins and finalizers always use the *local* Tenon UID.
    pub(crate) fn wire_uid(&self) -> Result<&str, String> {
        let layout = &self.status["striping"];
        let replica = self.metadata.labels.get(REPLICA);
        if replica.is_none() && layout["uid"].is_null() && layout["peers"].is_null() {
            return Ok(&self.metadata.uid);
        }
        let uid = replica.unwrap_or(&self.metadata.uid);
        if layout["uid"] != *uid
            || !layout["peers"].is_object()
            || uid.len() != 36
            || !uid.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
        {
            return Err("invalid fabric stripe identity".into());
        }
        Ok(uid)
    }

    fn storage_peer(&self, node: &str) -> Option<host::Host> {
        let peer = &self.status["striping"]["peers"][node];
        let mut h = host::Host::default();
        h.spec.underlays.push(host::Underlay {
            name: "mesh".into(),
            endpoint: peer["endpoint"].as_str()?.into(),
            ..Default::default()
        });
        h.status = json!({"ready":true, "storage":{"striping":true,
            "publicKey":peer["publicKey"].as_str()?, "rdmaUnderlay":peer["rdmaUnderlay"]}});
        Some(h)
    }

    // An automatic source can be outside its own ring, or lose its slot to a
    // replacement. Keep its hydrated cache for comparison after clone finish.
    // This is not a dependency: deletion must still drain immediately.
    fn keep_parent(&self, v: &crate::volume::Volume) -> bool {
        self.metadata.deletion_timestamp.is_empty()
            && v.metadata.deletion_timestamp.is_empty()
            && v.status["snapshotUID"] == self.metadata.uid
            && self.matches_volume(v)
    }

    fn consumed_by(&self, thin: &Thin, v: &crate::volume::Volume) -> Result<bool, String> {
        if !self.matches_volume(v) || v.status["phase"] == "Ready" {
            return Ok(false);
        }
        // A Volume that never attached must not hold up deletion. Its UID
        // patch may lag the clone, so only genuine absence rules that out.
        Ok(self.metadata.deletion_timestamp.is_empty()
            || v.status["snapshotUID"] == self.metadata.uid
            || thin
                .checked(&format!("volume-{}.clone", v.metadata.uid))?
                .is_some_and(|c| c.info == format!("stripe-{}", self.metadata.uid)))
    }

    pub fn on_demand(&self) -> bool {
        self.spec
            .striping
            .as_ref()
            .is_some_and(|s| s.cache_policy.as_deref() == Some("OnDemand"))
    }
}

#[derive(Clone, Deserialize)]
struct Slot {
    node: String,
    generation: u64,
    #[serde(default)]
    offline: bool,
}

impl Slot {
    fn ring(layout: &Value) -> Result<Vec<Self>, String> {
        let slots = Vec::<Self>::deserialize(&layout["slots"]).map_err(|e| e.to_string())?;
        let mut seen = HashSet::with_capacity(slots.len());
        if slots.len() < 3
            || slots
                .iter()
                .any(|p| p.node.is_empty() || !seen.insert(&p.node))
        {
            return Err("striping needs at least three distinct hosts".into());
        }
        Ok(slots)
    }

    fn stored(&self, entry: &Value) -> bool {
        !self.offline
            && entry["shard"] == self.generation
            && entry["shardPool"].is_string()
            && matches!(
                entry["phase"].as_str(),
                Some("Stored" | "Ready" | "Hydrating" | "Copying")
            )
    }
}

// Visit just the two columns of a slot, in disk order even across the wrap.
fn slot_chunks(slot: usize, width: usize, count: usize) -> impl Iterator<Item = usize> {
    let columns = if slot == 0 {
        [0, width - 1]
    } else {
        [slot - 1, slot]
    };
    (0..count)
        .step_by(width)
        .flat_map(move |row| columns.map(|col| row + col))
        .take_while(move |&i| i < count)
}

fn complete(have: &[u8], slot: usize, width: usize) -> bool {
    slot_chunks(slot, width, have.len()).all(|i| have[i] == 1)
}

// Coalesce before batching, without materializing a fragmented disk's runs.
pub(crate) fn chunk_ranges(
    count: usize,
    selected: impl Fn(usize) -> bool,
) -> impl Iterator<Item = (u64, u64)> {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < count && !selected(i) {
            i += 1;
        }
        let start = i;
        while i < count && selected(i) {
            i += 1;
        }
        (i != start).then(|| (start as u64 * CHUNK, (i - start) as u64 * CHUNK))
    })
}

fn owners(chunk: usize, width: usize) -> [usize; 2] {
    [chunk % width, (chunk + 1) % width]
}

// A repair only needs the other owner of each of its two columns. A full
// cache fill or kernel demand reader can use every slot.
fn supplies(i: usize, slot: Option<usize>, width: usize) -> bool {
    slot.is_none_or(|s| (i + 1) % width == s || (s + 1) % width == i)
}

fn io(e: std::io::Error) -> String {
    e.to_string()
}

pub(crate) fn export_id(uid: &str, node: &str, kind: &str) -> String {
    format!("stripe-{}-{kind}", cache::id(uid, node))
}

// Wait for Mortise to fence the old assignment. Neither a stale Ready phase
// nor a copy still being built on a spare proves coverage without this node.
pub(crate) fn covered_elsewhere(s: &Snapshot, node: &str) -> bool {
    let layout = &s.status["striping"];
    let Ok(slots) = Slot::ring(layout) else {
        return false;
    };
    let stored = |i: usize| slots[i].stored(&s.status["hosts"][&slots[i].node]);
    s.spec.striping.is_some()
        && matches!(layout["phase"].as_str(), Some("Ready" | "Degraded"))
        && slots.iter().all(|p| p.node != node || p.offline)
        && (0..slots.len()).all(|i| stored(i) || stored((i + 1) % slots.len()))
}

// A delayed reader must not reconnect to a different slot on the same host:
// its sparse map would turn unavailable data into successful zero reads.
// Keep the original name for initial placement. The colon lets unexport(id, [])
// retire all generations while the local device keeps its stable name.
fn subsystem(id: &str, generation: u64) -> String {
    if generation == 1 {
        id.into()
    } else {
        format!("{id}:{generation}")
    }
}

/// Each remote has its own bounded queue. A request which times out can only
/// return bytes to its (now dropped) channel, never overwrite the mirror's data.
struct Reply {
    wanted: u64,
    tx: mpsc::Sender<Result<Staged, String>>,
    waiting: std::sync::Weak<()>,
}

impl Reply {
    fn expired(&self) -> bool {
        self.waiting.strong_count() == 0
    }

    fn send(self, result: Result<Staged, String>) -> Result<(), ()> {
        self.tx.send(result).map_err(|_| ())
    }
}

// A host can return with the same slot and name but a new storage key or
// address, without the reader ever observing an offline transition.
#[derive(Clone, Debug, PartialEq)]
struct Source {
    id: String,
    addr: Vec<host::StoragePath>,
    public: String,
}

impl Source {
    fn new(id: String, me: &host::Host, peer: &host::Host) -> Option<Self> {
        Some(Self {
            id,
            addr: host::endpoint(me, peer, nvme::rdma())?,
            public: peer.status["storage"]["publicKey"].as_str()?.to_string(),
        })
    }

    fn connect(&self, thin: &Thin, node: &str) -> Result<(File, File), String> {
        nvme::connect(thin, node, &self.id, (&self.addr, &self.public))
    }

    fn reader(self, readers: &Arc<Readers>, thin: Arc<Thin>, node: String, count: usize) -> Peer {
        let owner = Arc::new(());
        let current = Arc::downgrade(&owner);
        let mut reader = None;
        let mut disk = None;
        readers.peer(owner, move |chunk, reply| {
            // A stalled connect or splice can outlive the entire queue.
            if reply.expired() {
                return;
            }
            if reader.is_none() {
                let Some(owner) = current.upgrade() else {
                    return;
                };
                reader = Some(nvme::StripeReader::new(&self.id, &node, &owner));
            }
            let reader = reader.as_ref().unwrap();
            let result = (|| {
                if disk.is_none() {
                    let (raw, map) = reader.connect(&thin, (&self.addr, &self.public))?;
                    disk = Some((raw, read_allocated(map, &self.id, count)?));
                }
                let (raw, map) = disk.as_ref().unwrap();
                match stage_chunk(raw, map, chunk, Some(&reply)) {
                    Err(e)
                        if e.raw_os_error() == Some(rustix::io::Errno::CANCELED.raw_os_error())
                            && reply.expired() =>
                    {
                        Ok(None)
                    }
                    result => result.map(Some).map_err(io),
                }
            })();
            let Some(result) = result.transpose() else {
                return;
            };
            if result.is_err() {
                disk = None;
                reader.disconnect();
            }
            let _ = reply.send(result);
        })
    }
}

// A full thin_dump map, shared by all readers. Skip holes on the wire as well
// as on disk. One 64-bit mask covers one chunk's 64 KiB thin blocks.
const BLOCK_BYTES: usize = snapshot::BLOCK as usize;

fn allocated(file: &str, count: usize) -> Result<Vec<u64>, String> {
    read_allocated(File::open(file).map_err(io)?, file, count)
}

fn read_allocated(input: impl Read, file: &str, count: usize) -> Result<Vec<u64>, String> {
    let mut map = vec![0; count];
    snapshot::read_map(input, count as u64 * 64, None, |_, at, len| {
        mark_extent(&mut map, at as usize, (at + len) as usize);
    })
    .map_err(|e| format!("{file}: {e}"))?;
    Ok(map)
}

// An omitted mapping is not a hole: sparse copies leave its old bytes intact.
fn shard_mask(xml: &str, id: u32, count: usize) -> Result<Vec<u64>, String> {
    let mut map = vec![0; count];
    snapshot::ranges(xml, id, None, count as u64 * 64, |_, at, len| {
        mark_extent(&mut map, at as usize, (at + len) as usize);
        Ok(())
    })?;
    Ok(map)
}

fn mark_extent(map: &mut [u64], mut at: usize, end: usize) {
    while at < end {
        let n = (end - at).min(64 - at % 64);
        map[at / 64] |= (u64::MAX >> (64 - n)) << (at % 64);
        at += n;
    }
}

// Only a winning reply can reach the destination. Keep the allocated runs at
// their original offsets within a private, sparse chunk until then.
struct Staged {
    file: File,
    bits: u64,
    reused: u64,
}

impl Staged {
    fn put(self, dst: &File, i: usize) -> Result<(), String> {
        splice_runs(&self.file, 0, dst, i as u64 * CHUNK, self.bits, None).map_err(io)
    }
}

fn stage_chunk(
    raw: &File,
    map: &[u64],
    chunk: usize,
    reply: Option<&Reply>,
) -> std::io::Result<Staged> {
    let bits = map[chunk] & reply.map_or(u64::MAX, |r| r.wanted);
    stage_blocks(raw, chunk, bits, reply)
}

fn stage_blocks(
    raw: &File,
    chunk: usize,
    bits: u64,
    reply: Option<&Reply>,
) -> std::io::Result<Staged> {
    let file = File::from(memfd_create(c"stripe", MemfdFlags::CLOEXEC)?);
    splice_runs(raw, chunk as u64 * CHUNK, &file, 0, bits, reply)?;
    Ok(Staged {
        file,
        bits,
        reused: 0,
    })
}

// Fill an empty pipe once, then drain exactly what the kernel accepted.
fn pump(
    mut left: usize,
    mut fill: impl FnMut(usize) -> rustix::io::Result<usize>,
    mut drain: impl FnMut(usize) -> rustix::io::Result<usize>,
) -> std::io::Result<()> {
    while left != 0 {
        let mut filled = rustix::io::retry_on_intr(|| fill(left))?;
        if filled == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        left = left
            .checked_sub(filled)
            .ok_or(std::io::ErrorKind::InvalidData)?;
        while filled != 0 {
            let n = rustix::io::retry_on_intr(|| drain(filled))?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            filled = filled
                .checked_sub(n)
                .ok_or(std::io::ErrorKind::InvalidData)?;
        }
    }
    Ok(())
}

fn splice_runs(
    src: &File,
    from: u64,
    dst: &File,
    to: u64,
    mut bits: u64,
    reply: Option<&Reply>,
) -> std::io::Result<()> {
    if bits == 0 {
        return Ok(());
    }
    let (r, w) = pipe_with(PipeFlags::CLOEXEC)?;
    // Larger direct reads when permitted; the default pipe size works too.
    let _ = fcntl_setpipe_size(&w, 1 << 20);
    let flags = SpliceFlags::empty();
    while bits != 0 {
        let start = bits.trailing_zeros() as usize;
        let end = start + (bits >> start).trailing_ones() as usize;
        let offset = (start * BLOCK_BYTES) as u64;
        let (mut input, mut output) = (from + offset, to + offset);
        pump(
            (end - start) * BLOCK_BYTES,
            |n| {
                // An in-flight syscall may finish after failover. Don't submit
                // the rest of the chunk once its private staging file is lost.
                if reply.is_some_and(Reply::expired) {
                    return Err(rustix::io::Errno::CANCELED);
                }
                splice(src, Some(&mut input), &w, None, n, flags)
            },
            |n| splice(&r, None, dst, Some(&mut output), n, flags),
        )?;
        bits &= u64::MAX.checked_shl(end as u32).unwrap_or(0);
    }
    Ok(())
}

fn fetch_blocks<'a>(
    chunk: usize,
    sources: impl IntoIterator<Item = (&'a Peer, Duration)>,
    wanted: u64,
) -> Result<Staged, String> {
    let mut error = None;
    for (peer, timeout) in sources {
        let (tx, rx) = mpsc::channel();
        let waiting = Arc::new(());
        let reply = Reply {
            wanted,
            tx,
            waiting: Arc::downgrade(&waiting),
        };
        if let Err(e) = peer.request(chunk, reply) {
            error = Some(e);
            continue;
        }
        error = Some(match rx.recv_timeout(timeout) {
            Ok(Ok(bytes)) if bytes.bits & !wanted == 0 => return Ok(bytes),
            Ok(Ok(_)) => format!("unexpected blocks for chunk {chunk}"),
            Ok(Err(e)) => e,
            Err(e) => format!("chunk {chunk}: {e}"),
        });
    }
    Err(error.unwrap_or_else(|| format!("no source for chunk {chunk}")))
}

// One receipt per committed chunk, alongside the other disposable export
// files. An interrupted batch overwrites the same offsets on retry. A zero
// first byte means unknown (including pre-upgrade marks), never a zero-byte
// transfer. These records cannot authorize a read or a completion mark.
struct Transfer(File);

impl Transfer {
    fn open(thin: &Thin, id: &str, fresh: bool) -> Result<Self, String> {
        let dir = thin.dir.join("export");
        fs::create_dir_all(&dir).map_err(io)?;
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(fresh)
            .open(dir.join(format!("{id}-transfer")))
            .map_err(io)?;
        if fresh {
            File::open(dir).and_then(|f| f.sync_all()).map_err(io)?;
        }
        Ok(Self(file))
    }

    fn record(&self, i: usize, reused: u64, received: u64) -> Result<(), String> {
        let record = [1 + reused.count_ones() as u8, received.count_ones() as u8];
        self.0.write_all_at(&record, i as u64 * 2).map_err(io)
    }

    fn report(&self, slot: usize, width: usize, count: usize) -> Option<Value> {
        let mut records = vec![0; self.0.metadata().ok()?.len().min(2 * count as u64) as usize];
        self.0.read_exact_at(&mut records, 0).ok()?;
        let (mut reused, mut received, mut mixed) = (0u64, 0u64, 0u64);
        for i in slot_chunks(slot, width, count) {
            let record = records.get(2 * i..2 * i + 2)?;
            let local = u64::from(record[0].checked_sub(1)?);
            let remote = u64::from(record[1]);
            if local + remote > 64 {
                return None;
            }
            reused += local;
            received += remote;
            if remote != 0 {
                mixed += local;
            }
        }
        Some(json!({"reusedBlocks":reused, "replicatedBlocks":received, "mixedBlocks":mixed}))
    }
}

/// A byte is set only after the data flush, and flushed before advertising a slot.
/// A crash between the two just causes an immutable chunk to be fetched again.
struct Cache {
    raw: File,
    marks: File,
    // Marks at open. A copy visits each candidate once and consumes this
    // cache; the next reconciliation reopens the durable completion file.
    have: Vec<u8>,
    transfer: Option<Transfer>,
}

impl Cache {
    // A surviving view or export may already serve these sectors. Never
    // recreate empty marks and wipe them underneath a reader.
    fn check_live(thin: &Thin, name: &str, count: usize) -> Result<(), String> {
        let marks = thin.dir.join(format!("{name}.ready"));
        let meta = fs::symlink_metadata(marks).map_err(io)?;
        if !meta.is_file() || meta.len() != count as u64 {
            return Err(format!("{name}: invalid live stripe completion file"));
        }
        Ok(())
    }

    fn open(thin: &Thin, name: &str, raw: &str, count: usize) -> Result<Self, String> {
        let marks = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(thin.dir.join(format!("{name}.ready")))
            .map_err(io)?;
        if marks.metadata().map_err(io)?.len() == 0 {
            marks.set_len(count as u64).map_err(io)?;
        }
        if marks.metadata().map_err(io)?.len() != count as u64 {
            return Err(format!("{name}: wrong stripe completion length"));
        }
        // A worker can die after set_len or pwrite, before either flush.
        // Page-cache visibility alone must not acknowledge a stored slot.
        marks.sync_data().map_err(io)?;
        thin.sync_dir().map_err(io)?;
        let mut have = vec![0; count];
        marks.read_exact_at(&mut have, 0).map_err(io)?;
        if have.iter().any(|&v| v > 1) {
            return Err(format!("{name}: invalid stripe completion file"));
        }
        let raw = File::options().write(true).open(raw).map_err(io)?;
        // Buffered block writes are flushed a page at a time on dm-thin. A
        // partial first write also forces zeroing the rest of each allocation.
        // Splice submits page-aligned, whole thin blocks from the staging fd.
        if raw.metadata().map_err(io)?.file_type().is_block_device() {
            use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
            let flags = fcntl_getfl(&raw).map_err(|e| e.to_string())?;
            fcntl_setfl(&raw, flags | OFlags::DIRECT).map_err(|e| e.to_string())?;
        }
        Ok(Self {
            raw,
            marks,
            have,
            transfer: None,
        })
    }

    // A previous worker's fdatasync may have reported EIO and left clean
    // page-cache bytes that a newly opened fd can read but won't flush.
    // Every visible 1 follows a successful data flush. Re-dirty that evidence
    // before a new owner acknowledgement lets the controller retire a source.
    fn seal(&self) -> Result<(), String> {
        self.marks.write_all_at(&self.have, 0).map_err(io)?;
        self.marks.sync_data().map_err(io)
    }

    // A stopped worker may have written data without publishing its marks.
    // Sparse copies leave holes untouched, including blocks trimmed by the
    // child. Restore the empty-shard invariant only where old sectors exist.
    fn clear_unmarked(&self, allocated: &[u64]) -> Result<(), String> {
        #[repr(align(4096))]
        struct Zero([u8; BLOCK_BYTES]);
        let zero = Zero([0; BLOCK_BYTES]);
        for (i, mut bits) in allocated.iter().copied().enumerate() {
            if self.have[i] == 1 {
                continue;
            }
            while bits != 0 {
                let pos = i as u64 * CHUNK + bits.trailing_zeros() as u64 * BLOCK_BYTES as u64;
                self.raw.write_all_at(&zero.0, pos).map_err(io)?;
                bits &= bits - 1;
            }
        }
        Ok(())
    }

    fn publish(&self, chunks: &[usize]) -> Result<(), String> {
        self.raw.sync_data().map_err(io)?;
        if let Some(t) = &self.transfer {
            t.0.sync_data().map_err(io)?;
        }
        for &i in chunks {
            self.marks.write_all_at(&[1], i as u64).map_err(io)?;
        }
        self.marks.sync_data().map_err(io)?;
        tenon_client::metrics::add(
            "blip_stripe_published_bytes_total",
            "",
            chunks.len() as u64 * CHUNK,
        );
        Ok(())
    }

    // One bounded batch in flight, with one request and one reply per lane.
    // The same workers serve every batch, and scope exit joins every writer
    // before a replacement job can touch this disk, including on errors.
    fn copy(
        &self,
        job: &Job,
        mut chunks: impl Iterator<Item = usize>,
        write: impl Fn(usize) -> Result<Chunk, String> + Sync,
    ) -> Result<(), String> {
        let mut done = self.have.iter().filter(|&&v| v == 1).count();
        let mut unavailable = None;
        thread::scope(|scope| {
            let mut workers = Vec::with_capacity(COPY_WORKERS);
            let mut batch = Vec::with_capacity(COPY_WORKERS);
            let mut ready = Vec::with_capacity(COPY_WORKERS);
            while !job.stopped() {
                job.percent
                    .store((done * 100 / self.have.len()) as u64, Ordering::Relaxed);
                batch.extend(chunks.by_ref().take(COPY_WORKERS));
                if batch.is_empty() {
                    break;
                }
                while workers.len() < batch.len() {
                    let (send, requests) = mpsc::sync_channel(1);
                    let (reply, results) = mpsc::sync_channel(1);
                    let write = &write;
                    thread::Builder::new()
                        .spawn_scoped(scope, move || {
                            for i in requests {
                                if reply.send(write(i)).is_err() {
                                    break;
                                }
                            }
                        })
                        .map_err(io)?;
                    workers.push((send, results));
                }
                for (&i, (send, _)) in batch.iter().zip(&workers) {
                    send.send(i).map_err(|_| "stripe writer stopped")?;
                }
                ready.clear();
                let mut failure = None;
                for (i, (_, results)) in batch.drain(..).zip(&workers) {
                    match results.recv().map_err(|_| "stripe writer stopped")? {
                        Ok(Chunk::Written) => ready.push(i),
                        Ok(Chunk::Unavailable(e)) => {
                            unavailable.get_or_insert(e);
                        }
                        Err(e) => {
                            failure.get_or_insert(e);
                        }
                    }
                }
                // Flush successful siblings even if another peer failed.
                if !ready.is_empty() {
                    self.publish(&ready)?;
                    done += ready.len();
                }
                if let Some(e) = failure {
                    return Err(e);
                }
            }
            unavailable.map_or(Ok(()), Err)
        })
    }
}

struct Copy {
    slot: Option<usize>, // None fills the consumer cache
    width: usize,
    source: CopySource,
}

enum CopySource {
    Local(File, Vec<u64>),
    Seed {
        peer: Peer,
        parent: Option<Box<(Parent, Vec<u64>)>>,
    },
    Ring(Vec<Option<Peer>>),
}

enum Chunk {
    Written,
    Unavailable(String),
}

// Check reachability before taking a slot as well as when feeding the writers.
fn needed<'a, T>(
    slot: Option<usize>,
    width: usize,
    have: &'a [u8],
    peers: Option<&'a [Option<T>]>,
) -> impl Iterator<Item = usize> + 'a {
    let columns = slot
        .into_iter()
        .flat_map(move |s| slot_chunks(s, width, have.len()));
    let all = if slot.is_none() { have.len() } else { 0 };
    columns.chain(0..all).filter(move |&i| {
        have[i] == 0 && peers.is_none_or(|p| owners(i, width).iter().any(|&s| p[s].is_some()))
    })
}

impl Copy {
    fn needed<'a>(&'a self, have: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
        let peers = match &self.source {
            CopySource::Ring(peers) => Some(peers.as_slice()),
            _ => None,
        };
        needed(self.slot, self.width, have, peers)
    }

    fn chunk(&self, dst: &Cache, i: usize) -> Result<Chunk, String> {
        let data = match &self.source {
            CopySource::Local(raw, map) => {
                let pos = i as u64 * CHUNK;
                splice_runs(raw, pos, &dst.raw, pos, map[i], None).map_err(io)?;
                return Ok(Chunk::Written);
            }
            CopySource::Seed { peer, parent } => seed_chunk(peer, parent.as_deref(), i)?,
            CopySource::Ring(peers) => match mirror_chunk(peers, i) {
                Ok(data) => data,
                Err(e) => return Ok(Chunk::Unavailable(e)),
            },
        };
        let (reused, received) = (data.reused, data.bits & !data.reused);
        data.put(&dst.raw, i)?;
        for (source, blocks) in [("source=\"local\"", reused), ("source=\"peer\"", received)] {
            tenon_client::metrics::add(
                "blip_stripe_copied_bytes_total",
                source,
                u64::from(blocks.count_ones()) * snapshot::BLOCK,
            );
        }
        if let Some(t) = &dst.transfer {
            t.record(i, reused, received)?;
        }
        Ok(Chunk::Written)
    }

    fn run(self, dst: Cache, job: &Job) -> Result<(), String> {
        dst.copy(job, self.needed(&dst.have), |i| self.chunk(&dst, i))
    }
}

fn mirrors(peers: &[Option<Peer>], i: usize) -> [Option<&Peer>; 2] {
    owners(i, peers.len()).map(|s| peers[s].as_ref())
}

fn mirror_chunk(peers: &[Option<Peer>], i: usize) -> Result<Staged, String> {
    let mirrors = mirrors(peers, i);
    let both = mirrors.iter().all(Option::is_some);
    let timeout = Duration::from_secs(if both { 2 } else { 10 });
    let sources = mirrors.into_iter().flatten().map(|p| (p, timeout));
    fetch_blocks(i, sources, u64::MAX)
}

fn seed_chunk(
    seed: &Peer,
    parent: Option<&(Parent, Vec<u64>)>,
    i: usize,
) -> Result<Staged, String> {
    let source = [(seed, Duration::from_secs(10))];
    if let Some((p, map)) = parent {
        let same = p.same(i);
        // Stage local data first. If the base fails, discard this
        // private file and retry the ordinary whole seed chunk.
        if same != 0
            && let Ok(mut data) = stage_blocks(&p.disk, i, map[i] & same, None)
        {
            data.reused = data.bits;
            if same != u64::MAX {
                let delta = fetch_blocks(i, source, !same)?;
                splice_runs(&delta.file, 0, &data.file, 0, delta.bits, None).map_err(io)?;
                data.bits |= delta.bits;
            }
            return Ok(data);
        }
    }
    fetch_blocks(i, source, u64::MAX)
}

// Seeds and completed slots are exported in their immutable stored format.
fn wire(id: &str) -> String {
    format!("blip-{id}-wire")
}
fn raw(id: &str) -> String {
    format!("blip-{id}-raw")
}

// The .new device is disposable until its completion evidence is durable.
// A retry removes stale marks before reserving a new device under that name.
fn publish_fork(thin: &Thin, new: &str, name: &str, have: &[u8]) -> Result<(), String> {
    let marks = File::create_new(thin.dir.join(format!("{name}.ready"))).map_err(io)?;
    marks
        .write_all_at(have, 0)
        .and_then(|()| marks.sync_all())
        .and_then(|()| thin.sync_dir())
        .map_err(io)?;
    thin.rename(new, name)
}

// The immutable seed contains every column, including holes and integrity
// metadata. Snapshot its actual raw mapping: it may already serve NVMe readers,
// or may not have been activated yet if no peer has requested an export.
fn fork_seed(thin: &Thin, uid: &str, node: &str, seed: &Dev, target: Dev) -> Result<(), String> {
    let source = state(&format!("{uid}-seed"));
    let dm = raw(&export_id(uid, node, "seed"));
    let name = state(&format!("{uid}-shard"));
    let new = format!("{name}.new");
    // create_from checks the requested geometry and key against this exact
    // seed record, then allocates the shard its own id on the seed's pool.
    let shard = Dev {
        pool: seed.pool.clone(),
        id: seed.id,
        ..target
    };
    thin.activate(&dm, &source)?;
    thin.create_from(&new, &shard, Some(&source), Some(&dm))?;
    if !thin.verified(&seed.pool) {
        return Err("stripe seed pool no longer verified".into());
    }
    let count = (shard.format.raw(shard.gib) / (CHUNK / 512)) as usize;
    publish_fork(thin, &new, &name, &vec![1; count])
}

// Open the raw mapping first: it pins this incarnation of the shard while
// reading its record and completion bytes, even across concurrent deletion.
pub(crate) struct Parent {
    pub dev: Dev,
    name: String,
    dm: String,
    disk: File,
    have: Vec<u8>,
    // Check hash records in disk order. Only full matches may be inherited.
    partial: BTreeMap<usize, Evidence>,
}

enum Evidence {
    Same(u64),
    // The seed host didn't store this column. Compare here, where the
    // parent is present, before requesting any data from the seed.
    Hashes { nonzero: u64, hashes: Box<[u8]> },
}

impl Parent {
    fn same(&self, i: usize) -> u64 {
        if self.have[i] == 1 {
            return u64::MAX;
        }
        let Some(evidence) = self.partial.get(&i) else {
            return 0;
        };
        match evidence {
            Evidence::Same(mask) => *mask,
            Evidence::Hashes { nonzero, hashes } => {
                let mut data = vec![0; CHUNK as usize];
                if self
                    .disk
                    .read_exact_at(&mut data, i as u64 * CHUNK)
                    .is_err()
                {
                    return 0;
                }
                let mut hashes = hashes.chunks_exact(SHA256.output_len());
                let mut mask = 0;
                for (j, block) in data.chunks_exact(BLOCK_BYTES).enumerate() {
                    let same = if nonzero & (1 << j) == 0 {
                        block == ZERO_BLOCK
                    } else {
                        Some(digest(&SHA256, block).as_ref()) == hashes.next()
                    };
                    if same {
                        mask |= 1 << j;
                    }
                }
                mask
            }
        }
    }

    pub fn open(thin: &Thin, uid: &str, node: &str, gib: u64, format: &Format) -> Option<Self> {
        if uid.is_empty() || uid.contains('/') {
            return None;
        }
        let name = state(&format!("{uid}-shard"));
        let dm = raw(&export_id(uid, node, "shard"));
        let disk = File::open(path(&dm)).ok()?;
        let dev = thin.checked(&name).ok()??;
        if dev.gib != gib || dev.format != *format {
            return None;
        }
        dev.check_mapping(&dm).ok()?;
        let have = Self::marks(thin, &name, &dev)?;
        Some(Self {
            dev,
            name,
            dm,
            disk,
            have,
            partial: BTreeMap::new(),
        })
    }

    fn marks(thin: &Thin, name: &str, dev: &Dev) -> Option<Vec<u8>> {
        let count = dev.format.raw(dev.gib) / (CHUNK / 512);
        Cache::check_live(thin, name, count as usize).ok()?;
        let have = fs::read(thin.dir.join(format!("{name}.ready"))).ok()?;
        // The thin table can still match after the pool's own backing fails
        // verification. Cross-pool copies must then fall back to the seed.
        (have.len() as u64 == count && have.iter().all(|&b| b <= 1) && thin.verified(&dev.pool))
            .then_some(have)
    }

    pub fn full(&self) -> bool {
        self.have.iter().all(|&b| b == 1)
    }

    fn compatible(thin: &Thin, uid: &str, node: &str, d: &Dev) -> Option<Self> {
        let p = Self::open(thin, uid, node, d.gib, &d.format)?;
        (p.dev.key == d.key).then_some(p)
    }

    // Pin the open parent and this watch's proof together. Only copy the
    // potentially large strings if the local disk is a viable candidate.
    fn candidate(thin: &Thin, s: &Snapshot, node: &str, d: &Dev) -> Option<(Self, Reuse)> {
        let (uid, proof) = Reuse::published(s)?;
        let parent = Self::compatible(thin, uid, node, d)?;
        Some((parent, Reuse::deserialize(proof).ok()?))
    }

    // Decode and index evidence only in an admitted worker. Consume the
    // candidate so a late parse failure cannot leave usable partial marks.
    fn reusable(mut self, proof: Reuse) -> Option<Self> {
        proof.apply(&mut self)?;
        (self.have.contains(&1) || !self.partial.is_empty()).then_some(self)
    }

    // Resolve complete matches before deciding which inherited mappings to
    // discard. Otherwise a missing column on the source can turn a sparse
    // edit into thousands of discards or a full local rewrite on both owners.
    fn verify_columns(&mut self, job: &Job) {
        for (&i, evidence) in &self.partial {
            if job.stopped() {
                return;
            }
            if matches!(evidence, Evidence::Hashes { .. }) && self.same(i) == u64::MAX {
                self.have[i] = 1;
            }
        }
    }

    // Snapshot the local shard, including its holes. Only identical, previously
    // flushed chunks are complete. Remove all other inherited mappings before
    // publication: an NVMe export covers the raw disk, not just its slot.
    fn fork_shard(
        &self,
        thin: &Thin,
        new: &str,
        name: &str,
        dm: &str,
        transfer: Option<&Transfer>,
        job: &Job,
    ) -> Result<bool, String> {
        thin.create_from(new, &self.dev, Some(&self.name), Some(&self.dm))?;
        let child = thin.checked(new)?.ok_or("missing shard fork")?;
        let mappings = || {
            shard_mask(
                &snapshot::metadata_xml(&child, None)?,
                child.id,
                self.have.len(),
            )
        };
        let mut map = mappings()?;
        let mut dirty = chunk_ranges(map.len(), |i| self.have[i] == 0 && map[i] != 0).peekable();
        if dirty.peek().is_some() {
            thin.activate_checked(dm, new, &child)?;
            let result = thin.discard_ranges(dm, dirty, || job.stopped());
            thin.close_staging(dm)?;
            result?;
            if job.stopped() {
                return Err("stopped".into());
            }
            // A complete slot may go straight to export without a copy worker
            // to flush or scrub it. Check the committed mappings after discard.
            for (bits, &have) in map.iter_mut().zip(&self.have) {
                if have == 0 {
                    *bits = 0;
                }
            }
            if mappings()? != map {
                return Ok(false);
            }
        }
        if let Some(t) = transfer {
            for (i, &have) in self.have.iter().enumerate() {
                if have == 1 {
                    t.record(i, map[i], 0)?;
                }
            }
            t.0.sync_data().map_err(io)?;
        }
        publish_fork(thin, new, name, &self.have)?;
        Ok(true)
    }

    // Delta gaps alone don't prove holes. When both complete allocation
    // maps are available, a chunk of mixed shared extents and common holes
    // doesn't require a 4 MiB read from either disk.
    fn diff(&self, seed: &File, d: &Dev, job: &Job) -> Reuse {
        let count = self.have.len();
        let xml = (self.dev.pool == d.pool)
            .then(|| snapshot::metadata_xml(d, Some(&self.dev)).ok())
            .flatten()
            .unwrap_or_default();
        let allocation = |dev: &Dev| {
            if job.stopped() {
                return None;
            }
            shard_mask(&snapshot::metadata_xml(dev, None).ok()?, dev.id, count).ok()
        };
        let shared = shared_chunks(&xml, self.dev.id, d.id, count, || {
            Some((allocation(&self.dev)?, allocation(d)?))
        });
        self.compare(seed, shared, job)
    }

    // A different mapping (including a discard) may still hold identical
    // bytes after dm-clone. Never infer a difference from allocation alone.
    fn compare(&self, seed: &File, shared: Vec<bool>, job: &Job) -> Reuse {
        let mut buffers = None;
        let mut equal = |pos| {
            let (a, b) =
                buffers.get_or_insert_with(|| (vec![0; CHUNK as usize], vec![0; CHUNK as usize]));
            if self.disk.read_exact_at(a, pos).is_err() || seed.read_exact_at(b, pos).is_err() {
                return 0;
            }
            a.chunks_exact(BLOCK_BYTES)
                .zip(b.chunks_exact(BLOCK_BYTES))
                .enumerate()
                .fold(0, |mask, (j, (x, y))| mask | (u64::from(x == y) << j))
        };
        let mut reuse = Reuse::default();
        let mut full = Vec::new();
        let mut partial = Vec::new();
        for (i, same) in shared.into_iter().enumerate() {
            if job.stopped() {
                return Reuse::default();
            }
            if self.have[i] != 1 {
                continue;
            }
            let mask = if same {
                u64::MAX
            } else {
                equal(i as u64 * CHUNK)
            };
            if mask == u64::MAX {
                if i / 8 < FULL_BYTES {
                    full.resize(self.have.len().div_ceil(8).min(FULL_BYTES), 0u8);
                    full[i / 8] |= 1 << (i % 8);
                }
            } else if mask != 0
                && partial.len() + 12 <= PROOF_BYTES
                && let Ok(index) = u32::try_from(i)
            {
                partial.extend(index.to_le_bytes());
                partial.extend(mask.to_le_bytes());
            }
        }
        reuse.full = crate::hex(&full);
        reuse.partial = crate::hex(&partial);
        reuse.hashes = self.missing_hashes(seed, PROOF_BYTES - partial.len(), job);
        reuse
    }

    // An OnDemand reader normally owns only two columns. A materialized
    // dm-clone can be dense even for a sparse parent. Omit zero digests and
    // use only the budget left after the cheaper source-side comparisons.
    fn missing_hashes(&self, seed: &File, limit: usize, job: &Job) -> String {
        let mut hashes = Vec::new();
        let mut data = Vec::new();
        for (i, &have) in self.have.iter().enumerate() {
            if have == 1 {
                continue;
            }
            if job.stopped() || hashes.len() + 12 > limit {
                break;
            }
            data.resize(CHUNK as usize, 0);
            if seed.read_exact_at(&mut data, i as u64 * CHUNK).is_err() {
                continue;
            }
            let start = hashes.len();
            hashes.extend((i as u32).to_le_bytes());
            hashes.extend(0u64.to_le_bytes());
            let mut nonzero = 0u64;
            for (j, block) in data.chunks_exact(BLOCK_BYTES).enumerate() {
                if block != ZERO_BLOCK {
                    nonzero |= 1 << j;
                    hashes.extend(digest(&SHA256, block).as_ref());
                }
            }
            if hashes.len() > limit {
                hashes.truncate(start);
                break;
            }
            hashes[start + 4..start + 12].copy_from_slice(&nonzero.to_le_bytes());
        }
        crate::hex(&hashes)
    }

    // Only plain volumes have the same sector layout and discard semantics
    // as the raw shard. Return the marks read *before* create_snap: a worker
    // can complete more chunks on the origin after the fork.
    pub fn stage_partial(
        &self,
        thin: &Thin,
        new: &str,
        dst: &Dev,
        record: impl FnOnce(&Dev) -> String,
    ) -> Result<Option<&[u8]>, String> {
        if !dst.format.plain()
            || dst.format != self.dev.format
            || dst.pool != self.dev.pool
            || dst.gib != self.dev.gib
            || dst.key != self.dev.key
            || !self.have.contains(&1)
        {
            return Ok(None);
        }
        let d = Dev {
            id: self.dev.id,
            ..dst.clone()
        };
        thin.create_with(new, &d, Some(&self.name), Some(&self.dm), record)?;
        // An interrupted shard write may have left unmarked mappings. A
        // guest discard can skip hydration too, so require holes there.
        let child = thin.checked(new)?.ok_or("missing volume fork")?;
        let clean = snapshot::metadata_xml(&child, None)
            .and_then(|xml| shard_mask(&xml, child.id, self.have.len()))
            .is_ok_and(|map| {
                map.iter()
                    .zip(&self.have)
                    .all(|(&bits, &mark)| bits == 0 || mark == 1)
            });
        Ok(clean.then_some(&self.have))
    }

    pub fn fork(&self, thin: &Thin, name: &str, info: String) -> Result<(), String> {
        let dev = Dev {
            info,
            ..self.dev.clone()
        };
        crate::volume::state::create_local(thin, name, &dev, Some(&self.name), Some(&self.dm))
    }
}

// Tenon allows 16 MiB per object. Reserve at most 10 MiB of hex.
// Omitted evidence always means an ordinary seed read.
const FULL_BYTES: usize = 1 << 20;
const PROOF_BYTES: usize = 4 << 20;
const ZERO_BLOCK: &[u8] = &[0; BLOCK_BYTES];

#[derive(Default, Serialize, Deserialize)]
struct Reuse {
    full: String,
    #[serde(default)]
    partial: String,
    #[serde(default)]
    hashes: String,
}

impl Reuse {
    // The frozen Volume identifies the parent. A stale hint can name a
    // different local shard with identical geometry and even the same key.
    fn published(s: &Snapshot) -> Option<(&str, &Value)> {
        let reuse = &s.status["striping"]["reuse"];
        let uid = s.status["parentUID"].as_str()?;
        if s.spec.volume.is_empty() || uid == s.metadata.uid || reuse["uid"] != uid {
            return None;
        }
        Some((uid, reuse))
    }

    // Intersect with this incarnation's durable marks before clearing them.
    fn apply(&self, p: &mut Parent) -> Option<()> {
        let full = crypt::unhex(&self.full)?;
        let partial = crypt::unhex(&self.partial)?;
        if (!full.is_empty() && full.len() != p.have.len().div_ceil(8).min(FULL_BYTES))
            || !partial.len().is_multiple_of(12)
        {
            return None;
        }
        for record in partial.chunks_exact(12) {
            let i = u32::from_le_bytes(record[..4].try_into().ok()?) as usize;
            let mask = u64::from_le_bytes(record[4..].try_into().ok()?);
            if *p.have.get(i)? == 1 {
                p.partial.insert(i, Evidence::Same(mask));
            }
        }
        let bytes = crypt::unhex(&self.hashes)?;
        let mut next = bytes.as_slice();
        while !next.is_empty() {
            let (record, rest) = next.split_at_checked(12)?;
            let i = u32::from_le_bytes(record[..4].try_into().ok()?) as usize;
            let nonzero = u64::from_le_bytes(record[4..].try_into().ok()?);
            let (hashes, rest) =
                rest.split_at_checked(nonzero.count_ones() as usize * SHA256.output_len())?;
            if *p.have.get(i)? == 1 {
                p.partial.insert(
                    i,
                    Evidence::Hashes {
                        nonzero,
                        hashes: hashes.into(),
                    },
                );
            }
            next = rest;
        }
        for (i, have) in p.have.iter_mut().enumerate() {
            if full.get(i / 8).is_none_or(|b| b & (1 << (i % 8)) == 0) {
                *have = 0;
            }
        }
        Some(())
    }
}

// The local comparison can survive a restart between capture and publishing
// origin. Bind the proof to the child UID and complete immutable seed record
// (including parent UID), without copying the disk key into the export dir.
fn reuse_digest(uid: &str, seed: &Dev, runs: &[u8]) -> ring::digest::Digest {
    let mut digest = Context::new(&SHA256);
    for part in [uid.as_bytes(), seed.record().as_bytes(), runs] {
        digest.update(part);
        digest.update(&[0]);
    }
    digest.finish()
}

fn cached_runs(bytes: &[u8], uid: &str, seed: &Dev) -> Option<Reuse> {
    let (sum, runs) = bytes.split_at_checked(SHA256.output_len())?;
    if sum != reuse_digest(uid, seed, runs).as_ref() {
        return None;
    }
    serde_json::from_slice(runs).ok()
}

fn shared_chunks(
    xml: &str,
    parent: u32,
    seed: u32,
    count: usize,
    allocation: impl FnOnce() -> Option<(Vec<u64>, Vec<u64>)>,
) -> Vec<bool> {
    let mut shared = vec![0; count];
    let mut covered = 0;
    let result = snapshot::all_ranges(xml, seed, Some(parent), count as u64 * 64, |op, at, len| {
        covered += len;
        if op == '=' {
            mark_extent(&mut shared, at as usize, (at + len) as usize);
        }
        Ok(())
    });
    // Even a valid-looking prefix is unusable if the delta fails validation.
    if result.is_err() {
        shared.fill(0);
    }
    // An ordered, gapless delta needs no additional thin dumps.
    let maps = (covered < count as u64 * 64).then(allocation).flatten();
    shared
        .into_iter()
        .enumerate()
        .map(|(i, bits)| match &maps {
            Some((a, b)) => a[i] == b[i] && bits == a[i],
            None => bits == u64::MAX,
        })
        .collect()
}

fn expose(
    thin: &Thin,
    id: &str,
    name: &str,
    d: &Dev,
    readers: &[(String, String)],
) -> Result<(), String> {
    if !readers.is_empty() {
        thin.activate(&raw(id), name)?;
    }
    export(thin, id, id, 1, d, readers)
}

fn export(
    thin: &Thin,
    id: &str,
    target: &str,
    generation: u64,
    d: &Dev,
    readers: &[(String, String)],
) -> Result<(), String> {
    let sub = subsystem(target, generation);
    // unexport matches everything after the stable "id:" prefix.
    let keep: Vec<_> = readers
        .iter()
        .map(|(n, _)| match generation {
            1 => n.clone(),
            g => format!("{g}:{n}"),
        })
        .collect();
    nvme::unexport(target, &keep)?;
    if !readers.is_empty() {
        cache::open_immutable(&wire(id), d.format.raw(d.gib), &path(&raw(id)))?;
        let map = snapshot::map(thin, id, d, "stripe", None)?;
        for (node, public) in readers {
            nvme::export(thin, &sub, node, public, &path(&wire(id)), &map)?;
        }
    }
    Ok(())
}

fn remove(thin: &Thin, uid: &str, shared: &str, node: &str, kind: &str) -> Result<(), String> {
    let id = export_id(uid, node, kind);
    let name = state(&format!("{uid}-{kind}"));
    nvme::unexport(&export_id(shared, node, kind), &[])?;
    if kind == "shard" {
        thin.close_staging(&format!("blip-{id}-fork"))?;
    }
    for dm in [wire(&id), raw(&id)] {
        thin::deactivate(&dm)?;
    }
    snapshot::maps(thin, &id, &[]);
    if kind == "shard" {
        let _ = fs::remove_file(thin.dir.join(format!("{name}.ready")));
    }
    thin.delete(&format!("{name}.new"))?;
    thin.delete(&name)
}

pub(crate) fn close(thin: &Thin, uid: &str, shared: &str, node: &str) -> Result<(), String> {
    cache::close_reader(thin, &cache::id(uid, node))?;
    nvme::disconnect_stripes(shared, node, &[]);
    remove(thin, uid, shared, node, "seed")?;
    remove(thin, uid, shared, node, "shard")?;
    snapshot::abort(thin, &format!("{uid}-seed"))
}

fn pending_status(node: &str, message: &str) -> Value {
    json!({"hosts":{node:{"phase":"Pending", "message":message}}})
}

fn seed_origin(
    thin: &Thin,
    volume_uid: &str,
    seed_id: &str,
) -> Result<Option<(String, Dev)>, String> {
    let from = format!("volume-{volume_uid}");
    let Some(d) = crate::volume::state::capture(thin, &from)? else {
        return Ok(None);
    };
    invalidate_export(thin, seed_id)?;
    Ok(Some((from, d)))
}

fn remove_if_present(file: &Path) -> Result<(), String> {
    match fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

// Neither a recaptured seed nor a reassigned slot can reuse the old allocation
// map. Fence removals even on a retry after unlink, before reusing the ID.
fn invalidate_export(thin: &Thin, id: &str) -> Result<(), String> {
    let dir = thin.dir.join("export");
    let fence = match File::open(&dir) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(e)),
    };
    for suffix in ["reuse", "stripe-full.v2.map"] {
        remove_if_present(&dir.join(format!("{id}-{suffix}")))?;
    }
    fence.sync_all().map_err(io)
}

// Keep the phase stable across backfill worker changes.
fn mounted_reader(
    read: bool,
    mine: &Value,
    view: &Path,
    entry: &mut Value,
) -> Result<bool, String> {
    let mounted = read
        && matches!(mine["phase"].as_str(), Some("Hydrating" | "Ready"))
        && view.try_exists().map_err(io)?;
    if mounted {
        entry["phase"] = "Hydrating".into();
        entry["message"] = "".into();
    }
    Ok(mounted)
}

// Compare the actual immutable inputs used to open the readers. Local and
// remote distribution are distinct from repair of an already durable ring.
#[derive(Debug, PartialEq)]
pub(crate) struct Backfill {
    generation: u64,
    slot: Option<usize>,
    width: usize,
    routes: Routes,
}

#[derive(Debug, PartialEq)]
enum Routes {
    Local(Dev),
    Seed(Source),
    Ring(Vec<Option<Source>>),
}

impl Routes {
    // A demand view may mount every peer. Keep only the two suppliers of a
    // repair, at their original indices, for both comparison and execution.
    fn ring(slot: Option<usize>, peers: &[Option<Source>]) -> Self {
        Self::Ring(
            peers
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    p.as_ref()
                        .filter(|_| supplies(i, slot, peers.len()))
                        .cloned()
                })
                .collect(),
        )
    }
}

fn cancel_worker(job: &Job, next: Option<&Backfill>, mounted: bool, entry: &mut Value) -> bool {
    if let Kind::Backfill(active) = &job.kind
        && next == Some(active.as_ref())
        && !job.stopped()
    {
        return false;
    }
    job.cancel();
    // Don't revoke our remote exports until the replacement pass has
    // disconnected the reader. Omitting the field preserves the old request.
    if entry["reading"] == false {
        entry.as_object_mut().unwrap().remove("reading");
    }
    // Peer exports change as readers attach. Replacing the backfill
    // worker must not withdraw our already durable shard: peers would
    // drop us, replace their workers and withdraw their shards in turn.
    if !mounted && !entry["shard"].is_null() {
        entry["phase"] = "Stored".into();
        entry["message"] = "".into();
    }
    true
}

impl Snapshots {
    fn stripe_host(&self, s: &Snapshot, node: &str) -> Option<Arc<host::Host>> {
        if s.status["striping"]["peers"].is_null() {
            self.host(node)
        } else {
            s.storage_peer(node).map(Arc::new)
        }
    }

    fn source(&self, s: &Snapshot, shared: &str, host: &str, kind: &str) -> Option<Source> {
        let me = self.host(&self.node)?;
        let h = self.stripe_host(s, host)?;
        Source::new(export_id(shared, host, kind), &me, &h)
    }

    fn reader(&self, s: &Snapshot, node: &str) -> Option<(String, String)> {
        if node == self.node
            || (s.status["striping"]["peers"].is_null()
                && s.metadata.labels.get(&format!("{}{node}", crate::HOSTS))? != "true")
        {
            return None;
        }
        let h = self.stripe_host(s, node)?;
        Some((
            node.into(),
            h.status["storage"]["publicKey"].as_str()?.into(),
        ))
    }

    // Only the chosen source can create the seed. Pin the spec before resolving
    // tags; once origin is published a missing seed must never be remade.
    fn seed(
        &self,
        s: &Snapshot,
        slots: &[Slot],
        job: Option<&Job>,
        volume_uid: Option<&str>,
    ) -> Result<Value, String> {
        let (m, st, thin, node) = (&s.metadata, &s.status, &self.thin, &self.node);
        let uid = &m.uid;
        let token = format!("{uid}-seed");
        let name = state(&token);
        let id = export_id(uid, node, "seed");
        let reuse = thin.dir.join("export").join(format!("{id}-reuse"));
        let pending = |msg| Ok(pending_status(node, msg));
        if job.is_some() {
            return pending("preparing striped Snapshot");
        }
        if thin.checked(&name)?.is_none() {
            if !st["sizeGiB"].is_null() {
                return Err("striped Snapshot seed lost".into());
            }
            if !s.spec.volume.is_empty() {
                let Some(volume_uid) = volume_uid else {
                    return pending("waiting for volume");
                };
                let Some((from, d)) = seed_origin(thin, volume_uid, &id)? else {
                    return pending("waiting for volume to materialize");
                };
                snapshot::capture_local(thin, &name, &from, &d)?;
            } else {
                if let Err(wait) = self.start_pull(s, &token) {
                    return pending(wait);
                }
                return pending("preparing striped Snapshot");
            }
        }
        let d = thin.published(&name)?.ok_or("missing striped seed")?;
        if !thin.verified(&d.pool) {
            return pending("waiting for seed disk pool");
        }
        let readers: Vec<_> = slots
            .iter()
            .filter_map(|slot| self.reader(s, &slot.node))
            .collect();
        let mut status = pending_status(node, "distributing stripes");
        status["sizeGiB"] = d.gib.into();
        status["encrypted"] = d.format.encrypted.into();
        status["integrity"] = d.format.integrity.clone().into();
        if !s.spec.image.is_empty() {
            status["digest"] = d.info.clone().into();
        }
        if !s.spec.volume.is_empty() {
            if !st["striping"]["reuse"].is_null() {
                status["striping"]["reuse"] = Value::Null;
            }
            if let Some(parent) = d.info.strip_prefix("stripe:") {
                if let Some(proof) = fs::read(&reuse).ok().and_then(|b| cached_runs(&b, uid, &d)) {
                    if !proof.full.is_empty()
                        || !proof.partial.is_empty()
                        || !proof.hashes.is_empty()
                    {
                        status["striping"]["reuse"] = json!(proof);
                        status["striping"]["reuse"]["uid"] = parent.into();
                    }
                } else if let Some(p) = Parent::compatible(thin, parent, node, &d) {
                    let child = uid.clone();
                    if let Err(wait) = self.start(uid, Kind::Compare, move |thin, job| {
                        thin.activate_checked(&raw(&id), &name, &d)?;
                        let seed = File::open(path(&raw(&id))).map_err(io)?;
                        let runs = p.diff(&seed, &d, job);
                        if job.stopped() {
                            return Ok(());
                        }
                        if thin.checked(&name)?.as_ref() != Some(&d)
                            || !thin.verified(&d.pool)
                            || !thin.verified(&p.dev.pool)
                        {
                            return Err("stripe comparison device changed".into());
                        }
                        let bytes = serde_json::to_vec(&runs).unwrap();
                        let sum = reuse_digest(&child, &d, &bytes);
                        let tmp = reuse.with_extension("tmp");
                        fs::create_dir_all(reuse.parent().unwrap()).map_err(io)?;
                        fs::write(&tmp, [sum.as_ref(), &bytes].concat()).map_err(io)?;
                        File::open(&tmp).and_then(|f| f.sync_all()).map_err(io)?;
                        fs::rename(tmp, reuse).map_err(io)
                    }) {
                        return pending(wait);
                    }
                    return pending("comparing striped seed");
                }
            }
            let (parent, ancestors) = snapshot::lineage(&d.info);
            status["parentUID"] = parent.into();
            status["ancestors"] = ancestors.into();
        }
        status["hosts"][node]["keys"] = crypt::keys(&d.key, &readers, &st["hosts"][node]["keys"]);
        expose(thin, &id, &name, &d, &readers)?;
        status["origin"] = node.clone().into();
        Ok(status)
    }

    fn stripe_key(&self, s: &Snapshot, nodes: &[&str]) -> Result<Option<String>, String> {
        if s.status["encrypted"] == false && s.status["integrity"] == "" {
            return Ok(Some("-".into()));
        }
        for &node in nodes {
            if node == self.node {
                let seed = state(&format!("{}-seed", s.metadata.uid));
                if let Some(d) = self.thin.checked(&seed)? {
                    return Ok(Some(d.key));
                }
            } else if let Some(key) =
                crypt::unseal(&self.thin.dir, &self.node, &s.status["hosts"][node]["keys"])?
            {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    fn readers(&self, s: &Snapshot) -> Vec<Arc<crate::volume::Volume>> {
        let key = (s.metadata.namespace.clone(), s.metadata.name.clone());
        self.volumes
            .lookup(|i, get| i.get(&key).filter_map(get).collect())
    }

    fn consumers(&self, s: &Snapshot) -> Result<bool, String> {
        for v in self.readers(s) {
            if s.consumed_by(&self.thin, &v)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn striped(
        &self,
        s: &Snapshot,
        job: Option<&Job>,
        hash: String,
        volume_uid: Option<&str>,
    ) -> Result<Value, String> {
        let (uid, node, st, thin) = (&s.metadata.uid, &self.node, &s.status, &self.thin);
        let shared = s.wire_uid()?;
        let layout = &st["striping"];
        let mine = &st["hosts"][node];
        let pending = |msg| Ok(pending_status(node, msg));
        if layout["specHash"].as_str().is_some_and(|h| h != hash)
            || (!st["origin"].is_null() && layout["specHash"].is_null())
        {
            return Err("a striped Snapshot is immutable".into());
        }
        let Some(origin) = layout["source"].as_str() else {
            return pending("waiting for stripe placement");
        };
        if (origin == node && s.metadata.labels.contains_key(REPLICA))
            || st["origin"].as_str().is_some_and(|n| n != origin)
            || st["volumeSource"]["node"]
                .as_str()
                .is_some_and(|n| n != origin)
        {
            return Err("striped Snapshot source host cannot change".into());
        }
        let slots = Slot::ring(layout)?;
        let width = slots.len();
        let index = slots.iter().position(|p| p.node == *node);
        let stored = |p: &Slot| p.stored(&st["hosts"][&p.node]);
        // Even an uncovered ring must re-inspect returning shards and repair
        // from peers: the distribution seed may already be gone.
        let ready = layout["phase"] == "Ready";
        let durable = ready || matches!(layout["phase"].as_str(), Some("Degraded" | "Unavailable"));
        let consumer = (s.metadata.deletion_timestamp.is_empty()
            && layout["automatic"][node] != true)
            || self.consumers(s)?;
        // A complete-only host can store and repair an OnDemand shard, but must not
        // turn a consumer request for one into speculative background reads.
        let consumer = consumer && !(self.complete_only && s.on_demand());
        let gib = st["sizeGiB"].as_u64().unwrap_or(s.spec.size_gib);
        let format = if st["sizeGiB"].is_null() {
            s.spec.format.clone()
        } else {
            Format {
                encrypted: st["encrypted"] == true,
                integrity: st["integrity"].as_str().unwrap_or_default().into(),
            }
        };
        if gib >= 16384 || format.raw(gib) >= 1 << 35 {
            return Err("striped raw disk must be smaller than 16 TiB".into());
        }
        cache::check_udev()?;
        if layout["specHash"].is_null() {
            if origin != node {
                return pending("waiting for source");
            }
            return Ok(json!({"striping":{"specHash":hash}}));
        }
        if st["origin"].is_null() {
            if origin == node {
                return self.seed(s, &slots, job, volume_uid);
            }
            return pending("waiting for source");
        }
        // Like seed comparison, checking a non-resident column can read a
        // large part of the disk. Let the preparation job finish before
        // inspecting its new device.
        if job.is_some_and(|j| matches!(j.kind, Kind::Fork)) {
            return pending("comparing parent shard");
        }
        let seed_name = state(&format!("{uid}-seed"));
        let seed_id = export_id(uid, origin, "seed");
        let mut status = pending_status(node, "waiting for stripes");
        if ready && origin == node && !layout["reuse"].is_null() {
            status["striping"]["reuse"] = Value::Null;
        }
        let entry = &mut status["hosts"][node];
        // Once published, even a returning origin repairs from the ring. A
        // leftover distribution seed must never stand in for a repaired slot.
        let local_seed = if !durable && origin == node {
            let d = thin
                .checked(&seed_name)?
                .ok_or("striped Snapshot seed lost")?;
            if d.gib != gib || d.format != format {
                return Err("invalid stripe seed geometry".into());
            }
            if !thin.verified(&d.pool) {
                return pending("waiting for seed disk pool");
            }
            let readers: Vec<_> = slots
                .iter()
                .filter_map(|p| self.reader(s, &p.node))
                .collect();
            expose(thin, &seed_id, &seed_name, &d, &readers)?;
            entry["keys"] = crypt::keys(&d.key, &readers, &mine["keys"]);
            Some(d)
        } else {
            None
        };
        if ready && job.is_none() && thin.checked(&seed_name)?.is_some() {
            remove(thin, uid, shared, node, "seed")?;
        }
        let name = state(&format!("{uid}-shard"));
        let id = export_id(uid, node, "shard");
        let target = export_id(shared, node, "shard");
        let local = cache::id(uid, node);
        let view = cache::view(&local);
        // A compute host can warm its local view without owning a stripe.
        // Only assigned slots count toward durability or export chunks.
        let warm = ready
            && !self.complete_only
            && s.metadata.deletion_timestamp.is_empty()
            && s.metadata
                .annotations
                .get("compute.tenon.io/prewarm")
                .is_some_and(|v| v == "true");
        let read = consumer && durable;
        // A localized clone may have overwritten whole chunks without ever
        // fetching them. Retain its raw parent for comparison, but don't
        // request a reader or backfill those gaps just to keep it around.
        let retain = index.is_none()
            && !read
            && durable
            && thin.checked(&name)?.is_some()
            && self.readers(s).iter().any(|v| s.keep_parent(v));
        if index.is_none() && !read && !warm && !retain {
            if let Some(j) = job {
                j.cancel();
                return Ok(status);
            }
            if ready {
                entry["shard"] = Value::Null;
                entry["shardPool"] = Value::Null;
                entry["reading"] = false.into();
                entry["keys"] = Value::Null;
                entry["exports"] = Value::Null;
                if thin.checked(&name)?.is_some() || thin.checked(&format!("{name}.new"))?.is_some()
                {
                    close(thin, uid, shared, node)?;
                }
            }
            return Ok(status);
        }
        let count = (format.raw(gib) / (CHUNK / 512)) as usize;
        if count == 0 {
            return Err("missing stripe size".into());
        }
        let online = |p: &Slot| {
            stored(p)
                && self.stripe_host(s, &p.node).is_some_and(|h| {
                    h.status["ready"] == true
                        && h.status["storage"]["striping"] == true
                        && h.metadata.deletion_timestamp.is_empty()
                })
        };
        let track = !durable && origin != node && !s.spec.volume.is_empty() && job.is_none();
        let mut transfer = None;
        let (d, existing) = if let Some(d) = thin.checked(&name)? {
            if d.gib != gib || d.format != format {
                return Err("invalid stripe device geometry".into());
            }
            (d, true)
        } else {
            // activate() reuses a live mapping. Never let its marks describe
            // a newly allocated (and after reboot, empty) thin device.
            if thin::mapped(&raw(&id))? {
                return Err("missing or unreadable stripe device record".into());
            }
            entry["reading"] = durable.into();
            entry["shard"] = Value::Null;
            entry["shardPool"] = Value::Null;
            entry["exports"] = Value::Null;
            if let Some(j) = job {
                j.cancel();
                return Ok(status);
            }
            let pools = self.pools();
            let Some(pool) = thin.pick(&pools) else {
                return Ok(status);
            };
            let sources = if durable {
                slots
                    .iter()
                    .enumerate()
                    .filter(|(i, p)| (read || supplies(*i, index, width)) && online(p))
                    .map(|(_, p)| p.node.as_str())
                    .collect()
            } else {
                vec![origin]
            };
            let Some(key) = self.stripe_key(s, &sources)? else {
                return Ok(status);
            };
            // Completion records belong to this particular thin device.
            remove_if_present(&thin.dir.join(format!("{name}.ready")))?;
            let new = format!("{name}.new");
            let target = Dev {
                pool,
                gib,
                format,
                key,
                ..Dev::default()
            };
            let fork = format!("blip-{id}-fork");
            thin.close_staging(&fork)?;
            if track {
                transfer = Some(Transfer::open(thin, &id, true)?);
            }
            // Prefer the frozen child over an incremental parent on the
            // origin. This is the slot's own device, removed by normal GC.
            if let Some(seed) = &local_seed
                && s.on_demand()
                && pools.contains(&seed.pool)
                && thin.pick(std::slice::from_ref(&seed.pool)).is_some()
            {
                fork_seed(thin, uid, node, seed, target)?;
            } else if let Some((p, proof)) = Parent::candidate(thin, s, node, &target)
                && pools.contains(&p.dev.pool)
                && thin.pick(std::slice::from_ref(&p.dev.pool)).is_some()
            {
                if let Err(wait) = self.start(uid, Kind::Fork, move |thin, job| {
                    if let Some(mut p) = p.reusable(proof) {
                        p.verify_columns(job);
                        if !job.stopped()
                            && p.have.contains(&1)
                            && p.fork_shard(thin, &new, &name, &fork, transfer.as_ref(), job)?
                        {
                            return Ok(());
                        }
                    }
                    if job.stopped() {
                        return Ok(());
                    }
                    thin.create(&new, &target, None)?;
                    thin.rename(&new, &name)
                }) {
                    entry["message"] = wait.into();
                }
                return Ok(status);
            } else {
                thin.create(&new, &target, None)?;
                thin.rename(&new, &name)?;
            }
            (thin.checked(&name)?.ok_or("missing stripe device")?, false)
        };
        entry["shardPool"] = d.pool.clone().into();
        let ready_pool = self.ready_pools().any(|p| p.metadata.uid == d.pool);
        if !stripe_pool_ready(
            entry,
            ready_pool,
            thin.probe_state(&d.pool),
            || Path::new(&pool::device(&d.pool)).exists(),
            || nvme::unexport(&target, &[]),
        ) {
            if let Some(j) = job {
                j.cancel();
            }
            return Ok(status);
        }
        thin.activate(&raw(&id), &name)?;
        let live = cache::partial(&local)?;
        if read && self.complete_only && live {
            return Err("drain existing demand readers before changing read mode".into());
        }
        let mut cache = if job.is_none() {
            let direct_view = !live && thin::mapped(&view)?;
            let live = live || thin::mapped(&wire(&id))?;
            let mut cache = reopen_cache(thin, &name, &path(&raw(&id)), count, live, direct_view)?;
            if track && existing {
                transfer = Some(Transfer::open(thin, &id, false)?);
            }
            cache.transfer = transfer;
            Some(cache)
        } else {
            None
        };
        let missing = index.filter(|&i| {
            !cache.as_ref().map_or_else(
                || stored(&slots[i]) && mine["shardPool"] == d.pool,
                |c| complete(&c.have, i, width),
            )
        });
        let full = cache
            .as_ref()
            .is_some_and(|c| c.have.iter().all(|&b| b == 1));
        // Keep a verified local view open between bursts. Otherwise every
        // first fork waits for a volume watch, a mount and another status write.
        let read = read || (warm && full);
        let remote_read = read && !self.complete_only && !full;
        let mut mounted = mounted_reader(remote_read, mine, Path::new(&path(&view)), entry)?;
        entry["reading"] = (!full && (read || warm || (durable && missing.is_some()))).into();
        entry["shard"] = index
            .filter(|_| missing.is_none())
            .map(|i| slots[i].generation)
            .into();
        let new_owner = !entry["shard"].is_null()
            && (entry["shard"] != mine["shard"] || mine["shardPool"] != d.pool);
        if new_owner && let Some(c) = &cache {
            c.seal()?;
            if let (Some(t), Some(slot)) = (&c.transfer, index) {
                entry["transfer"] = t.report(slot, width, count).into();
            }
        }
        if durable {
            if entry["shard"] != mine["shard"] {
                // A former reader can take over a different slot. Its old map may
                // describe holes where the new owner now has allocated blocks.
                nvme::unexport(&target, &[])?;
                invalidate_export(thin, &id)?;
            }
            let readers: Vec<_> = st["hosts"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, e)| e["reading"] == true && !entry["shard"].is_null())
                .filter_map(|(n, _)| self.reader(s, n))
                .collect();
            export(
                thin,
                &id,
                &target,
                entry["shard"].as_u64().unwrap_or(1),
                &d,
                &readers,
            )?;
            entry["keys"] = crypt::keys(&d.key, &readers, &mine["keys"]);
            entry["exports"] = json!(
                readers
                    .iter()
                    .map(|(n, _)| json!({"host":n}))
                    .collect::<Vec<_>>()
            );
            // A running copy relies on the published slot rather than reopening
            // its completion file. Publish a repaired slot before backfill.
            if job.is_none() && entry["shard"] != mine["shard"] {
                if missing.is_none() && index.is_some() && !mounted {
                    entry["phase"] = "Stored".into();
                    entry["message"] = "".into();
                }
                return Ok(status);
            }
        }
        let available = |p: &Slot| {
            p.node != *node
                && online(p)
                && st["hosts"][&p.node]["exports"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|e| e["host"] == node.as_str())
        };
        // Resolve each source once. A second informer lookup could race a
        // host update and leave the worker using a different route.
        let seed = (!durable && origin != node)
            .then(|| self.source(s, shared, origin, "seed"))
            .flatten();
        let backfill = missing.is_some() || (!full && (warm || (read && !s.on_demand())));
        let peers: Vec<_> = slots
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let needed = remote_read || (backfill && supplies(i, missing, width));
                if !durable || !needed || !available(p) {
                    return None;
                }
                let mut src = self.source(s, shared, &p.node, "shard")?;
                src.id = subsystem(&src.id, p.generation);
                Some(src)
            })
            .collect();
        let inputs = if backfill {
            let routes = if durable {
                Some(Routes::ring(missing, &peers))
            } else if let Some(d) = local_seed {
                Some(Routes::Local(d))
            } else {
                seed.clone().map(Routes::Seed)
            };
            routes.map(|routes| Backfill {
                // An unrelated slot may move while we repair. Suppliers'
                // own generations are already part of their subsystem IDs.
                generation: missing.map_or_else(
                    || layout["generation"].as_u64().unwrap_or(1),
                    |i| slots[i].generation,
                ),
                slot: missing,
                width,
                routes,
            })
        } else {
            None
        };
        if let Some(j) = job
            && cancel_worker(j, inputs.as_ref(), mounted, entry)
        {
            return Ok(status);
        }
        if !read {
            cache::close_reader(thin, &local)?;
        } else if full {
            cache::local(thin, &local, &d, &raw(&id))?;
        } else if remote_read {
            // Hold verified namespaces open until the DM tables pin them. A
            // sparse shard is a valid path only for its two assigned columns.
            let mut disks = Vec::with_capacity(width);
            for (i, peer) in peers.iter().enumerate() {
                let disk = if Some(i) == index && missing.is_none() {
                    cache::open_immutable(&wire(&id), d.format.raw(gib), &path(&raw(&id)))?;
                    Some(File::open(path(&wire(&id))).map_err(io)?)
                } else if let Some(peer) = peer {
                    match peer.connect(thin, node) {
                        Ok((disk, _)) => Some(disk),
                        Err(e) => {
                            eprintln!("blip: {}: {e}", peer.id);
                            None
                        }
                    }
                } else {
                    None
                };
                disks.push(disk);
            }
            mounted = cache::remote(thin, &local, &d, &disks, s.on_demand())?;
            if mounted
                && !live
                && s.on_demand()
                // Saved Sandbox roots use the claim's root disk name on every
                // projection. Leave attached data volumes demand-only.
                && (!s.spec.image.is_empty() || s.spec.volume.ends_with("-root"))
                && s.metadata.deletion_timestamp.is_empty()
            {
                cache::warm_boot(&local, gib);
            }
        }
        if job.is_none() {
            // Keep all demand paths, including those outside the repair.
            // Retire obsolete paths even while waiting for a missing mirror.
            let keep: Vec<_> = seed
                .iter()
                .filter(|_| backfill)
                .chain(peers.iter().flatten())
                .map(|p| p.id.clone())
                .collect();
            nvme::disconnect_stripes(shared, node, &keep);
        }
        entry["phase"] = if read && full {
            "Ready"
        } else if mounted {
            "Hydrating"
        } else if missing.is_none() && index.is_some() {
            "Stored"
        } else {
            "Copying"
        }
        .into();
        if full || mounted || !read && missing.is_none() {
            entry["message"] = "".into();
        }
        let copied = job.map_or_else(
            || {
                cache.as_ref().map_or(0, |c| {
                    (c.have.iter().filter(|&&b| b == 1).count() * 100 / count) as u64
                })
            },
            |j| j.percent.load(Ordering::Relaxed),
        );
        entry["copied"] = copied.into();
        if let Some(dst) = cache.take().filter(|_| backfill) {
            let inputs = Arc::new(inputs.ok_or("no route to source")?);
            if let Routes::Ring(peers) = &inputs.routes
                && needed(inputs.slot, width, &dst.have, Some(peers))
                    .next()
                    .is_none()
            {
                return Ok(status);
            }
            // Cross-pool saves and interrupted copies may still reuse local data.
            let parent = matches!(inputs.routes, Routes::Seed(_))
                .then(|| Parent::candidate(thin, s, node, &d))
                .flatten();
            // The ring may have become durable while this worker was down.
            // Peer repairs skip holes just like the initial seed copy.
            let resume = existing && !s.spec.volume.is_empty();
            let (thin, node) = (thin.clone(), node.clone());
            if let Err(wait) = self.start(uid, Kind::Backfill(inputs.clone()), move |_, job| {
                let readers = Readers::new();
                let remote = |src: Source| src.reader(&readers, thin.clone(), node.clone(), count);
                let source = match &inputs.routes {
                    Routes::Ring(peers) => {
                        CopySource::Ring(peers.iter().cloned().map(|p| p.map(remote)).collect())
                    }
                    Routes::Local(seed) => {
                        thin.activate_checked(&raw(&seed_id), &seed_name, seed)?;
                        let map = snapshot::map(&thin, &seed_id, seed, "stripe", None)?;
                        CopySource::Local(
                            File::open(path(&raw(&seed_id))).map_err(io)?,
                            allocated(&map.to_string_lossy(), count)?,
                        )
                    }
                    Routes::Seed(seed) => {
                        let parent = parent.and_then(|(p, proof)| {
                            let p = p.reusable(proof)?;
                            if !dst.have.iter().enumerate().any(|(i, &b)| {
                                b == 0 && (p.have[i] == 1 || p.partial.contains_key(&i))
                            }) {
                                return None;
                            }
                            let xml = snapshot::metadata_xml(&p.dev, None).ok()?;
                            let map = shard_mask(&xml, p.dev.id, count).ok()?;
                            Some(Box::new((p, map)))
                        });
                        CopySource::Seed {
                            peer: remote(seed.clone()),
                            parent,
                        }
                    }
                };
                let copy = Copy {
                    slot: inputs.slot,
                    width: inputs.width,
                    source,
                };
                if resume {
                    // Flush buffered writes before inspecting committed mappings.
                    dst.raw.sync_data().map_err(io)?;
                    let xml = snapshot::metadata_xml(&d, None)?;
                    dst.clear_unmarked(&shard_mask(&xml, d.id, count)?)?;
                }
                copy.run(dst, job)
            }) {
                entry["message"] = wait.into();
            }
        }
        Ok(status)
    }

    pub(crate) async fn drain_stripe(&self, s: &Snapshot) -> Result<(), String> {
        let node = &self.node;
        let hosts = &s.status["hosts"];
        let m = &s.metadata;
        let bridge = m.finalizers.iter().any(|f| f == BRIDGE);
        let exporting = (!hosts[node]["shard"].is_null() || s.status["origin"] == *node)
            && hosts.as_object().into_iter().flatten().any(|(n, e)| {
                n != node
                    && e["reading"] == true
                    && (bridge || m.finalizers.contains(&format!("{}{n}", crate::HOSTS)))
            });
        let status = if self.consumers(s)? || exporting {
            // Finalization replaces ordinary reconcile. Keep serving attached
            // Volumes (including after a restart) until their dependencies drain.
            self.reconcile(s).await?
        } else if hosts[node]["reading"] == true {
            // Drop the kernel paths before allowing peers to unexport.
            if let Some(job) = self.jobs.lock().unwrap().get(&m.uid) {
                job.cancel();
                if !job.finished() {
                    return Err("stopping striped reader".into());
                }
            }
            tokio::task::block_in_place(|| {
                cache::close_reader(&self.thin, &cache::id(&m.uid, node))?;
                nvme::disconnect_stripes(s.wire_uid()?, node, &[]);
                Ok::<_, String>(())
            })?;
            json!({"hosts":{node:{"reading":false}}})
        } else if bridge {
            // A sibling may still be using this export even though its
            // reading request has not reached this tenant's projection yet.
            return Err("waiting for fabric readers to drain".into());
        } else {
            return Ok(());
        };
        self.publish_drain(s, status).await?;
        Err("draining striped Snapshot".into())
    }
}

// A Volume may run before the Snapshot on restart. A surviving Ready status
// does not prove that this view or its local copy is still complete.
pub(crate) fn complete_reader(thin: &Thin, s: &Snapshot, node: &str, pool: &str) -> bool {
    let uid = &s.metadata.uid;
    if !matches!(cache::partial(&cache::id(uid, node)), Ok(false)) {
        return false;
    }
    let Some(gib) = s.status["sizeGiB"].as_u64() else {
        return false;
    };
    let format = Format {
        encrypted: s.status["encrypted"] == true,
        integrity: s.status["integrity"].as_str().unwrap_or_default().into(),
    };
    Parent::open(thin, uid, node, gib, &format).is_some_and(|p| p.dev.pool == pool && p.full())
}

// A complete reader maps the raw shard directly. Recreating its marks
// or starting a sparse repair would let clear_unmarked wipe live sectors.
fn reopen_cache(
    thin: &Thin,
    name: &str,
    raw: &str,
    count: usize,
    live: bool,
    direct_view: bool,
) -> Result<Cache, String> {
    if live || direct_view {
        Cache::check_live(thin, name, count)?;
    }
    let cache = Cache::open(thin, name, raw, count)?;
    if direct_view && cache.have.contains(&0) {
        return Err(format!("{name}: incomplete stripe under live reader"));
    }
    Ok(cache)
}

// Mortise can replace a Failed slot immediately. A Ready watch on restart
// still needs local inspection before we can acknowledge or serve the shard.
fn stripe_pool_ready(
    entry: &mut Value,
    ready: bool,
    probe: pool::Probe,
    mapped: impl FnOnce() -> bool,
    withdraw: impl FnOnce() -> Result<(), String>,
) -> bool {
    let phase = match (ready, probe) {
        (true, pool::Probe::Pending) => "Pending",
        (true, pool::Probe::Verified(_)) if mapped() => return true,
        _ => "Failed",
    };
    entry["message"] = "waiting for disk pool".into();
    entry["phase"] = phase.into();
    entry["shard"] = Value::Null;
    entry["exports"] = Value::Null;
    // While the restarted agent probes its pool, the kernel can still be
    // reading from peers. Preserve that request until we can close the view.
    if phase == "Failed" {
        entry["reading"] = false.into();
    }
    // A cold reader can still connect using an older Snapshot watch. Retire
    // every generation even if our own watch no longer lists any exports.
    // A cleanup error must not hide the failed pool from placement.
    if phase == "Failed"
        && let Err(e) = withdraw()
    {
        entry["message"] = format!("waiting for disk pool; withdrawing shard: {e}").into();
    }
    false
}

#[cfg(test)]
#[path = "../tests/unit/stripe.rs"]
mod tests;
