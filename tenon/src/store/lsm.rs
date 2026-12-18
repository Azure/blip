//! LSM: WAL + memtable + clock-compacted sorted runs. L0 holds one overlapping SST per flush
//! (oldest first); every level below is one sorted, non-overlapping run, newer runs first.
//! Flush freezes the memtable (`imm`) behind a fresh WAL and writes it to L0. Compaction merges
//! either all of L0 into a new run (advancing the byte clock `clock` by the L0 input bytes), or
//! runs Generalized Clock Compaction (`F = 4, R = 2`): each run below L0 records the `clock` at
//! which it was last merged, and has period `clock_period(bytes) = 2 * 4^e` (smallest `e >= 0`
//! with `bytes <= 4^(e + 1)`). When `clock` crosses a multiple of a run's period, the oldest
//! overdue run is merged with all newer runs below L0 into one run, splitting output into
//! ~`sst_bytes` files. This guarantees `O(log n)` write amplification, `O(log n_last)` runs,
//! `O(n_last / n)` space amplification, and bounded `<= 2 * n_last` delete/MVCC lag even after
//! workload shrinkage.
//! Flushes and merges fold operands onto their base. Tombstones and filtered values are only
//! dropped where no older file may hold the key (by key range and bloom filter; else a
//! filtered value becomes a tombstone); operands without a base stay operands until they meet it.
//! A flush may run while a compaction is in progress. Each job is resumable and `maintain`
//! advances one of them by ~`STEP_BYTES` of output or discarded entries per step.
//! Write order: SSTs -> fsync -> dir fsync -> manifest (tmp, fsync, rename, dir fsync) -> remove
//! old files. The manifest names the oldest WAL the memtable needs (`mem_from`); every `wal.N`
//! with N >= it is replayed on open. Other files not named by the manifest are deleted on open,
//! except older WALs: they may hold WAL-only log puts the owner still needs (`retain`), so they
//! are replayed for those only (`take_log`) and deleted once below both `mem_from` and `retain`.
//! With `background`, a thread of its own runs the jobs' steps (flush first) on a snapshot of the
//! levels and frozen memtable; `maintain` only starts jobs, hands them over and installs (manifest
//! and version swap) what finished, so the owner's reads see one version until the install. A
//! dead SST that a running job's snapshot names is deleted only once no running job names it.
//! With multiple ordering cells, all storage (including WAL-only log puts and the hot cache) uses
//! physical keys `cell byte ++ logical key`. Only the API and merge/filter hooks see logical keys.
//! A flush or merge spans cells; it never depends on which cell the owner currently selected.

use crate::store::codec::{get_bytes, get_u32, get_u64, put_bytes, put_u32, put_u64};
use crate::store::sst::{Base, Cache, Entry, SstIter, SstMeta, SstWriter, fold};
use crate::store::wal::{Record, Wal};
use crate::store::{Disk, Mutation, Options};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map};
use std::io;
use std::ops::{Bound, Range};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const MANIFEST: &str = "MANIFEST";
const MANIFEST_TMP: &str = "MANIFEST.tmp";
/// Keys `get_hot` remembers before it forgets them all.
const HOT: usize = 4096;
/// Target uncompressed output per step; `SstWriter` paces syncs by bytes written.
#[cfg(not(test))]
const STEP_BYTES: usize = 256 << 10;
/// Small in tests so jobs span many steps and flushes interleave with compactions.
#[cfg(test)]
const STEP_BYTES: usize = 256;
const TIER: usize = 4;
/// Time `maintain` may spend per call (4x while `busy`), so the core loop keeps ticking.
#[cfg(not(test))]
const BUDGET: Duration = Duration::from_millis(5);
/// One step per call in tests, so only the hard caps bound the LSM.
#[cfg(test)]
const BUDGET: Duration = Duration::ZERO;
/// Past the hard caps, `maintain` still returns after this long: heartbeats and votes go out
/// between calls (replication writes keep coming; `busy` holds only client writes).
#[cfg(not(test))]
const MAX_STALL: Duration = Duration::from_millis(50);
#[cfg(test)]
const MAX_STALL: Duration = Duration::MAX;
/// While compaction is due, `maintain` writes up to this many SST bytes per byte written by the
/// user (write slowdown) before writers have to stall.
const SLOW_RATIO: usize = 16;
/// Tier merge bytes per user byte while no L0 merge is due: enough to keep up with ingest
/// (tiered WA is ~5), low enough that writes keep most of their throughput during big merges.
const DEEP_RATIO: usize = 4;
/// Beyond this many levels, tier merges also get `SLOW_RATIO` (reads probe every run).
const MAX_RUNS: usize = 3 * TIER;
/// Largest id accepted from the manifest. Leave ample headroom for later WAL and SST ids.
const MAX_ID: u64 = u64::MAX / 8;
/// While writers are held (`busy`) behind the background thread, the owner checks this often
/// for jobs to install.
const POLL: Duration = Duration::from_millis(1);
/// Writers held by `busy` this long flush past a full L0: a slow L0 merge (on a node catching
/// up after a restart) must not hold every client write until it finishes.
const MAX_HOLD: Duration = Duration::from_secs(1);

/// A sorted, non-overlapping run. Versions share the immutable metadata; a worker snapshot
/// pins whole runs, exactly the unit of retirement (one file per run in L0).
type Files = Arc<[SstMeta]>;

#[derive(Clone)]
struct Run {
    files: Files,
    /// Byte clock when this run was last merged.
    clock: u64,
    /// Fixed for the run's lifetime; scheduling need only visit runs, not every SST.
    period: u64,
}

impl Run {
    fn new(files: Files, clock: u64) -> Self {
        // Saturating because index offsets come from the manifest.
        let bytes = files.iter().map(|m| m.index_off).fold(0, u64::saturating_add);
        Self { files, clock, period: clock_period(bytes) }
    }
}

#[derive(Clone, Default)]
struct Levels {
    /// Overlapping flushes, oldest first.
    l0: Vec<Files>,
    /// Newest first, with non-increasing clocks. There are no empty runs.
    runs: Vec<Run>,
}

impl Levels {
    fn len(&self) -> usize {
        1 + self.runs.len()
    }

    /// Manifest order: L0 oldest first, then levels 1..=runs.len().
    fn files(&self) -> impl Iterator<Item = (usize, &SstMeta)> {
        let l0 = self.l0.iter().map(|f| (0, &f[0]));
        let runs =
            self.runs.iter().enumerate().flat_map(|(i, r)| r.files.iter().map(move |m| (i + 1, m)));
        l0.chain(runs)
    }
}

/// Merge order: newest first, including the individual files of L0.
fn sources<'a>(l0: &'a [Files], runs: &'a [Run]) -> impl Iterator<Item = &'a [SstMeta]> {
    l0.iter().rev().map(AsRef::as_ref).chain(runs.iter().map(|r| &*r.files))
}

type Mem = BTreeMap<Vec<u8>, Entry>;
/// WAL-only log puts per WAL id.
pub type Logs = Vec<(u64, Vec<(Vec<u8>, Vec<u8>)>)>;
const FLUSH: usize = 0;
const L0: usize = 1;
const TIERED: usize = 2;

struct Owner {
    /// The selected owner's pin lives in `Lsm::retain` instead (this slot is then MAX).
    retain: u64,
    /// Log-bearing records in replay order. Every batch belongs to one cell. `open` saves the
    /// first key byte here because only `cells` knows whether it's a cell or part of the key.
    log: Vec<(u64, u8, Record)>,
}

pub struct Lsm {
    opts: Options,
    disk: Box<dyn Disk>,
    /// Oldest WAL the memtable needs (the one named by the manifest).
    wal_id: u64,
    wal: Wal,
    /// Id of `wal`.
    cur: u64,
    cell: u8,
    owners: Vec<Owner>,
    /// The selected cell needs WALs >= this even after their memtables are flushed. Reclamation
    /// takes the minimum over all cells, including any still waiting to recover their log.
    pub retain: u64,
    /// Memtable freezes started / flushes installed since open.
    pub freezes: u64,
    pub installs: u64,
    /// The memtable holds `mem` (unlogged) mutations.
    unlogged: bool,
    mem: Mem,
    mem_bytes: usize,
    /// WAL-only log bytes since the freeze: the owner keeps them in RAM until a flush installs.
    log_bytes: usize,
    /// Compaction bytes owed by inline `maintain`. The background worker runs continuously.
    debt: usize,
    /// Frozen memtable being flushed; its WALs stay live until the flush is installed.
    imm: Arc<Mem>,
    /// Replaced, never changed in place, by an install.
    levels: Arc<Levels>,
    /// Cumulative compressed bytes ingested from L0 merges (the Clock compaction time axis).
    clock: u64,
    /// Inline or pending jobs. Hand-off moves the job to the worker; its slot stays active via
    /// `Worker::snaps` until install. The three jobs have disjoint inputs and may interleave.
    jobs: [Option<Job>; 3],
    next_id: Arc<AtomicU64>,
    horizons: Vec<u64>,
    cache: RefCell<Cache>,
    /// Blocks compaction reads: apart from `cache`, which a merge streaming whole files would
    /// otherwise empty (it empties when full) under the point reads every write evaluates.
    bulk: RefCell<Cache>,
    /// `get_hot` results: dropped by a write of the key or a horizon change.
    hot: RefCell<HashMap<Vec<u8>, Option<Vec<u8>>>>,
    /// The background thread, if any (`background`).
    worker: Option<Worker>,
    /// Bytes synced since open, including seals and records written at freeze.
    pub(crate) wal_bytes: u64,
    /// Shared copy-forward budget. Otherwise one cell's copies pay for another's, and a single
    /// new byte of traffic can buy a chunk in every cell.
    copy_at: u64,
    /// Cumulative WAL offsets, including retained files present at open. Pins can
    /// keep intervening WALs alive even after those files lose their last slot.
    wal_offsets: BTreeMap<u64, u64>,
}

/// Only an L0 merge can change the tiers while a tier merge runs, and it can only prepend.
/// Count from the oldest end so both steps and install find the same inputs after any prepends.
#[derive(Clone, Copy)]
struct RunSpan {
    older: usize,
    count: usize,
}

impl RunSpan {
    fn range(self, levels: &Levels) -> Range<usize> {
        let end = levels.runs.len() - self.older;
        end - self.count..end
    }
}

enum Input {
    /// Frozen memtable and the WAL started at freeze. A flush probes every L0 index per key;
    /// the shared cache may be too small to keep them all, so cache them for this flush.
    Flush { wal: u64, probes: RefCell<Cache> },
    /// Frozen oldest prefix. New flushes append beyond it.
    L0 { count: usize },
    /// The output inherits the clock at selection, even if L0 advances it before install.
    Tier { span: RunSpan, clock: u64 },
}

struct Job {
    input: Input,
    /// A later snapshot install can raise a cell's horizon before its WAL
    /// sync. Another cell's barrier may finish this job in the meantime.
    horizons: Vec<u64>,
    /// Last key processed, so the next step can resume after it even if discarded.
    last: Option<Vec<u8>>,
    out: Vec<SstMeta>,
    cur: Option<SstWriter>,
    /// One cached index per older run, relative to the start of the untouched suffix. `holds`
    /// probes in key order, so the file chosen in each run only moves forward.
    below: Vec<Option<(u64, SstIter)>>,
}

impl Job {
    fn new(input: Input, horizons: &[u64]) -> Job {
        Job {
            input,
            horizons: horizons.to_vec(),
            last: None,
            out: vec![],
            cur: None,
            below: vec![],
        }
    }
}

/// A job for the background thread, with the state its steps read (`Ctx`) as of the hand-over.
struct Task {
    slot: usize,
    job: Job,
    disk: Box<dyn Disk>,
    levels: Arc<Levels>,
    imm: Arc<Mem>,
}

enum WorkItem {
    Run(Box<Task>),
    Retire(Arc<Mem>),
}

/// A finished job from the background thread: its slot and the job with its output.
type Done = (usize, io::Result<Job>);

/// The owner's side of the background thread.
struct Worker {
    tx: Option<mpsc::Sender<WorkItem>>,
    rx: mpsc::Receiver<Done>,
    thread: Option<std::thread::JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    /// Jobs it finished that are not installed yet.
    ready: Arc<AtomicUsize>,
    /// Per slot handed over: the levels the job reads; their files stay until it finishes.
    snaps: [Option<Arc<Levels>>; 3],
    /// Retired runs still shared with a snapshot.
    zombies: Vec<Files>,
    /// Since when `busy` has held writers, while it does.
    held: Option<Instant>,
}

impl Drop for Worker {
    /// Stops the thread after its current step (a crash there leaves only orphan files).
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Clock compaction period (`F = 4, R = 2`) for a run holding `bytes` of compressed SST data:
/// smallest `e >= 0` with `bytes <= 4^(e + 1)` gives `period = 2 * 4^e = 2^(2e + 1)`.
/// Always a power of 2 in `[bytes / 2, 2 * bytes)` for `bytes > 4`.
fn clock_period(bytes: u64) -> u64 {
    if bytes <= 4 {
        return 2;
    }
    if bytes > (1u64 << 62) {
        return 1u64 << 63;
    }
    let bits = 64 - (bytes - 1).leading_zeros();
    let exp = bits.div_ceil(2);
    1u64 << (2 * exp - 1)
}

fn wal_num(name: &str) -> Option<u64> {
    name.strip_prefix("wal.")?.parse().ok()
}

/// First file of a sorted level whose range may hold keys >= `key`.
fn seek(files: &[SstMeta], key: &[u8]) -> usize {
    files.partition_point(|m| m.max.as_slice() < key)
}

impl Lsm {
    pub fn open(disk: Box<dyn Disk>, opts: Options) -> io::Result<Lsm> {
        let mut names: BTreeSet<_> = disk.list()?.into_iter().collect();
        // What we recover may be only in the page cache (a process killed before its fsync):
        // make it durable before it is used.
        for n in &names {
            disk.sync(n)?;
        }
        disk.sync_dir()?;
        let has_manifest = names.remove(MANIFEST);
        let (wal_id, levels, clock) = if has_manifest {
            let buf = disk.read_at(MANIFEST, 0, disk.size(MANIFEST)? as usize)?;
            let (wal_id, files, clock, clocks) = decode_manifest(&buf)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "manifest"))?;
            let mut files = files.into_iter();
            let l0 = files.next().unwrap().into_iter().map(|m| Files::from([m])).collect();
            let runs =
                files.zip(clocks).map(|(files, clock)| Run::new(files.into(), clock)).collect();
            (wal_id, Levels { l0, runs }, clock)
        } else {
            (0, Levels::default(), 0)
        };
        // Every file named by the manifest was dir-synced first. Validate against the one
        // directory listing before cleaning up orphans; an absent SST is not an empty run.
        let mut next_id = wal_id;
        for (_, m) in levels.files() {
            if !names.remove(&m.name()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("missing {}", m.name()),
                ));
            }
            next_id = next_id.max(m.id);
        }
        let mut wals: BTreeSet<_> = names.iter().filter_map(|n| wal_num(n)).collect();
        if !has_manifest && wals.is_empty() {
            wals.insert(0); // first open
        } else if !names.contains(&format!("wal.{wal_id}")) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing wal"));
        }
        let last = wals.last().copied().unwrap();
        // Before the first install, another freeze requires a reopen, which discards
        // unfinished SSTs and allocates the next ID immediately after the last WAL.
        if !has_manifest && last != wals.len() as u64 - 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing wal"));
        }
        let next_id = next_id.max(last);
        if next_id > MAX_ID {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "manifest id"));
        }
        let next_id = next_id + 1;
        let (mut wal, mut log) = (None, Vec::new());
        let (mut mem, mut mem_bytes) = (Mem::new(), 0);
        let mut wal_offsets = BTreeMap::new();
        let mut offset = 0;
        for id in wals {
            let name = format!("wal.{id}");
            names.remove(&name);
            wal_offsets.insert(id, offset);
            // Older WALs: their rows are in SSTs already (injected bug 51: replay them).
            // Log puts are read on demand, not held whole.
            let w = Wal::replay(&*disk, name, id == last, |record, (rows, l)| {
                if id >= wal_id || crate::repl::bug(51) {
                    for m in rows {
                        mem_bytes += Self::apply(&mut mem, m);
                    }
                }
                if let Some((k, _)) = l.first() {
                    log.push((id, k.first().copied().unwrap_or_default(), record));
                }
            })?;
            if id != last {
                offset += w.off + 8; // seal
            }
            wal = Some(w);
        }
        for orphan in names {
            disk.remove(&orphan)?;
        }
        let wal = wal.unwrap();
        // The replayed WAL counts as log: else a node killed before every freeze never rotates it.
        let log_bytes = if crate::repl::bug(128) { 0 } else { wal.off as usize };
        Ok(Lsm {
            cache: RefCell::new(Cache::new(opts.cache_bytes)),
            bulk: RefCell::new(Cache::new(opts.cache_bytes / 16)),
            hot: RefCell::default(),
            wal,
            cur: last,
            cell: 0,
            owners: vec![Owner { retain: u64::MAX, log }],
            retain: u64::MAX,
            freezes: 0,
            installs: 0,
            unlogged: false,
            opts,
            disk,
            wal_id,
            mem,
            mem_bytes,
            log_bytes,
            debt: 0,
            imm: Arc::default(),
            levels: Arc::new(levels),
            clock,
            jobs: Default::default(),
            next_id: Arc::new(AtomicU64::new(next_id)),
            horizons: vec![0],
            worker: None,
            wal_offsets,
            wal_bytes: 0,
            copy_at: 0,
        })
    }

    /// Set the fixed on-disk cell layout once, immediately after `open`, on every restart.
    /// A single cell (the default) uses the original unprefixed format. WAL replay above applies
    /// physical keys verbatim, so it needs no knowledge of the layout.
    pub fn cells(&mut self, count: u32) {
        assert!((1..=256).contains(&count));
        assert_eq!(self.owners.len(), 1);
        if count == 1 {
            return;
        }
        self.horizons.resize(count as usize, 0);
        self.owners.resize_with(count as usize, || Owner { retain: u64::MAX, log: vec![] });
        for r @ (_, cell, _) in std::mem::take(&mut self.owners[0].log) {
            self.owners[cell as usize].log.push(r);
        }
    }

    /// Select the owner before each synchronous slice of its work on the storage core.
    pub fn select(&mut self, cell: u32) {
        assert!((cell as usize) < self.owners.len());
        if cell != u32::from(self.cell) {
            self.owners[self.cell as usize].retain = self.retain;
            self.cell = cell as u8;
            self.retain = std::mem::replace(&mut self.owners[cell as usize].retain, u64::MAX);
        }
    }

    pub(crate) fn multiplexed(&self) -> bool {
        self.owners.len() > 1
    }

    fn prefix(&self) -> Option<u8> {
        self.multiplexed().then_some(self.cell)
    }

    fn physical<'a>(&self, key: &'a [u8]) -> Cow<'a, [u8]> {
        match self.prefix() {
            None => Cow::Borrowed(key),
            Some(cell) => Cow::Owned([&[cell][..], key].concat()),
        }
    }

    /// Run flush and compaction steps on a thread of their own named `name` from now on, if the
    /// disk can be shared (`Disk::fork`); `maintain` then only starts, hands over and installs
    /// jobs. Without it (simulations, most tests) they run inline, deterministically.
    pub fn background(&mut self, name: &str) -> io::Result<()> {
        if self.worker.is_some() || self.disk.fork().is_none() {
            return Ok(());
        }
        while self.working() {
            self.advance()?;
        }
        let (tx, rx) = mpsc::channel();
        let (done, done_rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::default();
        let w = Work {
            opts: self.opts.clone(),
            next_id: self.next_id.clone(),
            stop: stop.clone(),
            ready: Arc::clone(&ready),
        };
        let thread =
            std::thread::Builder::new().name(name.to_string()).spawn(move || w.run(rx, done))?;
        self.debt = 0;
        self.worker = Some(Worker {
            tx: Some(tx),
            rx: done_rx,
            thread: Some(thread),
            stop,
            ready,
            snaps: Default::default(),
            zombies: Vec::new(),
            held: None,
        });
        Ok(())
    }

    /// Apply a batch atomically to the WAL buffer and memtable. Durable only after `sync`.
    pub fn write(&mut self, batch: Vec<Mutation>) -> io::Result<()> {
        self.write_split(batch, &[], vec![])
    }

    /// One atomic batch: `batch` to the WAL and memtable, `log` puts to the WAL only (returned by
    /// `take_log` after a reopen while their WAL is retained), `mem` to the memtable only (durable
    /// once a flush containing it is installed: `installs`).
    pub fn write_split(
        &mut self,
        batch: Vec<Mutation>,
        log: &[(Vec<u8>, Vec<u8>)],
        mem: Vec<Mutation>,
    ) -> io::Result<()> {
        self.write_with(batch, log, mem, true)
    }

    /// Spend the shared budget on the oldest pin first: a busy cell cannot starve an idle one
    /// that is holding back reclamation.
    pub(crate) fn copy_ready(&self, from: u64) -> bool {
        self.wal_bytes >= self.copy_at && from <= self.oldest_pin()
    }

    /// Encoded log put including its tag, lengths and cell prefix, for the host's chunk budget.
    pub(crate) fn log_put_size(&self, k: &[u8], v: &[u8]) -> usize {
        9 + self.prefix().as_slice().len() + k.len() + v.len()
    }

    /// Re-log already resident slots. These add no new in-memory log and must not
    /// force a flush of unrelated rows.
    pub(crate) fn copy_log(&mut self, log: &[(Vec<u8>, Vec<u8>)]) -> io::Result<usize> {
        let before = self.wal.pending();
        self.wal.push_with(&[], log, true, self.prefix())?;
        let size = self.wal.pending() - before;
        // The next sync counts the copy too. Require at least as many *other* bytes before
        // starting another chunk; a chunk can include several groups' batches.
        self.copy_at = self.copy_at.max(self.wal_bytes) + 2 * size as u64;
        Ok(size)
    }

    /// `write_split` without `log`, whose WAL record need not be synced soon: `urgent` stays
    /// false for it, and any sync (`sync`, a freeze) still covers it in order.
    pub fn write_lazy(&mut self, batch: Vec<Mutation>, mem: Vec<Mutation>) -> io::Result<()> {
        self.write_with(batch, &[], mem, false)
    }

    /// Some buffered WAL record was written by `write`/`write_split`, not `write_lazy`.
    pub fn urgent(&self) -> bool {
        self.wal.urgent
    }

    /// Bytes a sync would add to `wal_bytes`, shared by all cells on this core.
    pub(crate) fn pending_bytes(&self) -> usize {
        self.wal.pending()
    }

    fn write_with(
        &mut self,
        mut batch: Vec<Mutation>,
        log: &[(Vec<u8>, Vec<u8>)],
        mut mem: Vec<Mutation>,
        urgent: bool,
    ) -> io::Result<()> {
        let prefix = self.prefix();
        if let Some(cell) = prefix {
            for m in batch.iter_mut().chain(&mut mem) {
                let (Mutation::Put(k, _) | Mutation::Delete(k) | Mutation::Merge(k, _)) = m;
                k.insert(0, cell);
            }
        }
        self.wal.push_with(&batch, log, urgent, prefix)?;
        self.unlogged |= !mem.is_empty();
        self.log_bytes +=
            log.iter().map(|(k, v)| prefix.as_slice().len() + k.len() + v.len()).sum::<usize>();
        let before = self.mem_bytes;
        let hot = self.hot.get_mut();
        for m in batch.into_iter().chain(mem) {
            if !hot.is_empty() {
                let (Mutation::Put(k, _) | Mutation::Delete(k) | Mutation::Merge(k, _)) = &m;
                hot.remove(k);
            }
            self.mem_bytes += Self::apply(&mut self.mem, m);
        }
        if self.worker.is_none() {
            let ratio = match self.score() >= 1.0 || self.levels.len() > MAX_RUNS {
                true => SLOW_RATIO,
                false => DEEP_RATIO * self.active(TIERED) as usize,
            };
            self.debt += (self.mem_bytes - before) * ratio;
        }
        Ok(())
    }

    /// Make every unlogged mutation durable (freeze and flush the memtable now), so that later
    /// logged writes derived from the current state (e.g. "delete what is there") cannot be
    /// replayed onto an older state after a crash.
    pub fn barrier(&mut self) -> io::Result<()> {
        while self.unlogged || self.active(FLUSH) {
            if !self.active(FLUSH) {
                self.start_flush()?;
            }
            if self.worker.is_some() {
                self.hand_over()?;
                self.collect(Duration::MAX)?;
                continue;
            }
            while self.active(FLUSH) {
                self.advance()?;
            }
        }
        Ok(())
    }

    /// This cell's WAL-only log puts, oldest first, whose logical keys `keep` accepts. A slot
    /// copied forward into a newer WAL is returned only from the newest WAL that holds it.
    pub fn take_log(&mut self, mut keep: impl FnMut(&[u8]) -> bool) -> io::Result<Logs> {
        let mut out = Logs::new();
        let mut seen = BTreeSet::new();
        self.replay_log(|id, k, v| {
            if out.last().is_none_or(|r| r.0 != id) {
                out.push((id, Vec::new()));
            }
            if keep(&k) && seen.insert(k.clone()) {
                out.last_mut().unwrap().1.push((k, v));
            }
        })?;
        for (_, kept) in &mut out {
            kept.reverse();
        }
        out.reverse();
        Ok(out)
    }

    /// Consume this cell's log puts newest first, including rewrites. The host can
    /// deduplicate directly in its slot index instead of materializing `Logs` too.
    pub(crate) fn replay_log(
        &mut self,
        mut put: impl FnMut(u64, Vec<u8>, Vec<u8>),
    ) -> io::Result<()> {
        let prefix = self.prefix();
        let records = std::mem::take(&mut self.owners[self.cell as usize].log);
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "corrupt WAL log");
        for wal in records.chunk_by(|a, b| a.0 == b.0).rev() {
            let id = wal[0].0;
            let name = format!("wal.{id}");
            for (_, _, record) in wal.iter().rev() {
                let (_, log) = record.read(&*self.disk, &name)?.ok_or_else(bad)?;
                for (mut k, v) in log.into_iter().rev() {
                    if let Some(cell) = prefix {
                        if k.first() != Some(&cell) {
                            return Err(bad());
                        }
                        k.remove(0);
                    }
                    put(id, k, v);
                }
            }
        }
        Ok(())
    }

    pub fn memtable_bytes(&self) -> usize {
        self.opts.memtable_bytes
    }

    /// All flushed WAL bytes pinned by `from`, including intervening unpinned files.
    pub(crate) fn held_bytes(&self, from: u64) -> u64 {
        let end = self.wal_offsets[&self.wal_id];
        end.saturating_sub(self.wal_offsets.get(&from).copied().unwrap_or(end))
    }

    /// Size of WAL `id` on disk, or 0 if it is gone.
    pub fn wal_size(&self, id: u64) -> u64 {
        self.disk.size(&format!("wal.{id}")).unwrap_or(0)
    }

    /// Id of the WAL that receives writes now.
    pub fn cur_wal(&self) -> u64 {
        self.cur
    }

    /// Oldest WAL the memtable (not yet installed) needs.
    pub fn mem_from(&self) -> u64 {
        self.wal_id
    }

    /// Make all previously written batches durable.
    pub fn sync(&mut self) -> io::Result<()> {
        let bytes = self.wal.pending();
        self.wal.sync(&*self.disk)?;
        self.wal_bytes += bytes as u64;
        Ok(())
    }

    /// `get` of a small row read far more often than written (a miss probes every run holding
    /// the key's range).
    pub fn get_hot(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let physical = self.physical(key);
        if let Some(v) = self.hot.borrow().get(physical.as_ref()) {
            return Ok(v.clone());
        }
        let v = self.get_physical(&physical, key)?;
        let mut hot = self.hot.borrow_mut();
        if hot.len() >= HOT {
            hot.clear();
        }
        hot.insert(physical.into_owned(), v.clone());
        Ok(v)
    }

    /// Fully merged value.
    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.get_physical(&self.physical(key), key)
    }

    fn get_physical(&self, key: &[u8], logical: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let keep = |v: &[u8]| (self.opts.filter)(logical, v, self.horizon());
        let value = |chain| fold(&self.opts, logical, chain).filter(|v| keep(v));
        // Probe layers newest first and stop once a base is found: `fold` never needs older
        // layers past it, so a point get does not pay for opening every run's iterator.
        let mut chain = Vec::new();
        for mem in [&self.mem, &*self.imm] {
            if let Some(e) = mem.get(key) {
                // With no operands to fold, filter in place and copy only a visible value.
                if chain.is_empty() && e.ops.is_empty() {
                    match &e.base {
                        Base::Put(v) => return Ok(keep(v).then(|| v.clone())),
                        Base::Del => return Ok(None),
                        Base::None => continue,
                    }
                }
                chain.push(e.clone());
                if !matches!(e.base, Base::None) {
                    return Ok(value(chain));
                }
            }
        }
        let files = sources(&self.levels.l0, &self.levels.runs)
            .filter_map(|files| files.get(seek(files, key)).filter(|m| m.contains(key)));
        for meta in files {
            let mut it = SstIter::new(&*self.disk, &self.cache, meta, key)?;
            if let Some(e) = it.get(&*self.disk, &self.cache, key)? {
                if chain.is_empty() && e.ops.is_empty() {
                    match e.base {
                        Base::Put(v) => return Ok(keep(&v).then_some(v)),
                        Base::Del => return Ok(None),
                        Base::None => continue,
                    }
                }
                let base = !matches!(e.base, Base::None);
                chain.push(e);
                if base {
                    break;
                }
            }
        }
        Ok(value(chain))
    }

    /// Up to `limit` fully merged entries with `from <= key < to`, ascending.
    pub fn scan(
        &self,
        from: &[u8],
        to: &[u8],
        limit: usize,
    ) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.scan_page(from, to, limit, usize::MAX, |_, _| true)
    }

    /// Like `scan`, charging only rows accepted by `keep` against both limits. Include the row
    /// reaching `bytes` (key + value), even an oversized first row: callers can detect a full
    /// page from its contents and resume just after its last key.
    pub(crate) fn scan_page(
        &self,
        from: &[u8],
        to: &[u8],
        limit: usize,
        mut bytes: usize,
        mut keep: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        if limit == 0 {
            return Ok(out);
        }
        self.scan_while(from, to, |k, v| {
            if !keep(&k, &v) {
                return Ok(true);
            }
            bytes = bytes.saturating_sub(k.len() + v.len());
            out.push((k, v));
            Ok(out.len() < limit && bytes > 0)
        })?;
        Ok(out)
    }

    /// Visit visible, fully merged rows in `[from, to)` one at a time. Returns true only on
    /// exhaustion; if `visit` returns false, resume after the row it just consumed.
    pub(crate) fn scan_while(
        &self,
        from: &[u8],
        to: &[u8],
        mut visit: impl FnMut(Vec<u8>, Vec<u8>) -> io::Result<bool>,
    ) -> io::Result<bool> {
        if from >= to {
            return Ok(true);
        }
        let (from, to) = (self.physical(from), self.physical(to));
        let (from, to) = (from.as_ref(), to.as_ref());
        let runs = sources(&self.levels.l0, &self.levels.runs).filter_map(|files| {
            let a = seek(files, from);
            let b = files.partition_point(|m| m.min.as_slice() < to).max(a);
            (a < b).then_some(&files[a..b])
        });
        let mems = [&self.mem, &*self.imm];
        let mut m = Merge::new(&*self.disk, &self.cache, from, Some(to), mems, runs);
        while let Some((mut key, chain)) = m.next()? {
            if self.prefix().is_some() {
                key.remove(0);
            }
            if let Some(v) = fold(&self.opts, &key, chain)
                && (self.opts.filter)(&key, &v, self.horizon())
                && !visit(key, v)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Values for which `filter(key, value, horizon)` is false may be dropped from now on.
    /// (Also applied on reads, so raising the horizon takes effect immediately.)
    pub fn horizon(&self) -> u64 {
        self.horizons[self.cell as usize]
    }

    pub fn set_horizon(&mut self, horizon: u64) {
        if horizon != self.horizon() {
            match self.prefix() {
                Some(cell) => self.hot.get_mut().retain(|k, _| k[0] != cell),
                None => self.hot.get_mut().clear(),
            }
            self.horizons[self.cell as usize] = horizon;
        }
    }

    /// Perform pending flush/compaction work for at most ~`BUDGET` (the owning core thread calls
    /// this after every batch; a step is ~`STEP_BYTES` of SST output). Flush steps go first; a
    /// flush waits while L0 holds `2 * l0_files` SSTs. Inline, while compaction is due, it does steps
    /// for up to `SLOW_RATIO` x the bytes written (write slowdown); debt carries over. If compaction
    /// falls behind, `busy` tells the caller to stop admitting new client writes; past hard caps
    /// (memtable at 4x, too many runs) it works on, up to `MAX_STALL` per call.
    /// With `background`, it installs the jobs the thread finished and hands it the due ones.
    /// Past the hard caps it waits for the thread, up to `MAX_STALL` per call; if the memtable
    /// is still at its cap, or writers were held for `MAX_HOLD`, it flushes even past a full L0.
    pub fn maintain(&mut self) -> io::Result<()> {
        let t = Instant::now();
        // A sync can release the last replica pin without another install ever coming due.
        // On recovery, let take_log read the sealed files before idle cleanup.
        if self.multiplexed() || self.owners[0].log.is_empty() {
            self.reap_wals()?;
        }
        if self.worker.is_some() {
            let mut wait = Duration::ZERO;
            loop {
                self.collect(wait)?;
                self.start_jobs()?;
                self.hand_over()?;
                wait = MAX_STALL.saturating_sub(t.elapsed());
                if !self.hard() || !self.working() || wait.is_zero() {
                    break;
                }
            }
            // Still at the hard memtable cap after `MAX_STALL` (writers that ignore `busy`, such
            // as snapshot installs, outran a slow L0 merge), or writers held for `MAX_HOLD`:
            // flush past the L0 gate rather than let the memtable take all memory or hold every
            // client write until the merge finishes.
            let busy = self.busy();
            let w = self.worker.as_mut().unwrap();
            w.held = w.held.or(Some(t)).filter(|_| busy);
            let held = w.held.is_some_and(|h| h.elapsed() >= MAX_HOLD);
            let hard = self.mem_bytes >= 4 * self.opts.memtable_bytes;
            if (hard || held) && !self.active(FLUSH) {
                self.start_flush()?;
                self.hand_over()?;
            }
            crate::stats::MAINTAIN.since(t);
            return Ok(());
        }
        loop {
            self.start_jobs()?;
            let idle = !self.working();
            self.advance()?;
            self.debt = self.debt.saturating_sub(STEP_BYTES);
            if !self.working() {
                self.debt = 0;
            }
            let budget = BUDGET * (1 + 3 * self.busy() as u32);
            let done = idle || (!self.busy() && !self.hard() && self.debt == 0);
            if done || (t.elapsed() >= budget && (!self.hard() || t.elapsed() >= MAX_STALL)) {
                break;
            }
        }
        crate::stats::MAINTAIN.since(t);
        Ok(())
    }

    /// Start the flush and merges that are due.
    fn start_jobs(&mut self) -> io::Result<()> {
        // Log puts also freeze (at half a memtable): that bounds the owner's in-RAM log and
        // the retained WALs, which wait for the flush. Writes log about as many bytes as they
        // apply, so a lower bound would flush small memtables.
        let log = self.log_bytes >= self.opts.memtable_bytes / 2;
        let full = (self.mem_bytes >= self.opts.memtable_bytes || log) && !self.mem.is_empty();
        if full && !self.active(FLUSH) && self.levels.l0.len() < 2 * self.opts.l0_files {
            self.start_flush()?;
        }
        self.start_l0();
        if !self.active(TIERED) {
            self.start_compact();
        }
        Ok(())
    }

    /// Hard caps for writers that ignore `busy` (replication): `maintain` works on (or waits for
    /// the background thread), up to `MAX_STALL`.
    fn hard(&self) -> bool {
        self.mem_bytes >= 4 * self.opts.memtable_bytes || self.levels.len() >= MAX_RUNS + 2 * TIER
    }

    fn active(&self, slot: usize) -> bool {
        self.jobs[slot].is_some() || self.worker.as_ref().is_some_and(|w| w.snaps[slot].is_some())
    }

    /// A flush or compaction is in progress.
    pub fn working(&self) -> bool {
        (0..self.jobs.len()).any(|i| self.active(i))
    }

    /// How soon the owner should call `maintain` again (None: whenever it next has work): at once
    /// while inline work is pending or the background thread finished a job; after `POLL` while
    /// writers are held (`busy`) behind the background thread.
    pub fn due(&self) -> Option<Duration> {
        match &self.worker {
            None => self.working().then_some(Duration::ZERO),
            Some(w) if w.ready.load(Relaxed) > 0 => Some(Duration::ZERO),
            Some(_) => (self.busy() && self.working()).then_some(POLL),
        }
    }

    /// Compaction is behind enough that the caller should stop admitting new client writes: the
    /// memtable is at twice its budget. L0 backlog and run count alone could hold every write for
    /// a whole background job. The flush gate bounds L0 and `hard` bounds the run count.
    pub fn busy(&self) -> bool {
        self.mem_bytes >= 2 * self.opts.memtable_bytes
    }

    /// SST count per level (L0 first), for benchmarks.
    #[doc(hidden)]
    pub fn level_files(&self) -> Vec<usize> {
        std::iter::once(self.levels.l0.len())
            .chain(self.levels.runs.iter().map(|r| r.files.len()))
            .collect()
    }

    /// Apply a physical mutation and return its charge, the same on replay and write.
    fn apply(mem: &mut Mem, m: Mutation) -> usize {
        let (n, k, base) = match m {
            Mutation::Put(k, v) => (k.len() + v.len(), k, Base::Put(v)),
            Mutation::Delete(k) => (k.len(), k, Base::Del),
            Mutation::Merge(k, op) => {
                let n = k.len() + 16 + op.len();
                mem.entry(k).or_default().ops.push(op);
                return n;
            }
        };
        mem.insert(k, base.into());
        n + 16
    }

    fn new_id(&self) -> u64 {
        self.next_id.fetch_add(1, Relaxed)
    }

    /// What a step reads besides its job: the current state.
    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            disk: &*self.disk,
            opts: &self.opts,
            levels: &self.levels,
            imm: &self.imm,
            cache: &self.cache,
            bulk: &self.bulk,
            next_id: &self.next_id,
        }
    }

    /// One step of the flush if any, else of the L0 merge, else of the clock compaction.
    fn advance(&mut self) -> io::Result<()> {
        if let Some(i) = self.jobs.iter().position(Option::is_some) {
            let mut job = self.jobs[i].take().unwrap();
            match self.ctx().step(&mut job)? {
                false => self.jobs[i] = Some(job),
                true => self.finish(job)?,
            }
        }
        Ok(())
    }

    /// Hand every job not yet handed over to the background thread, with the state it reads.
    fn hand_over(&mut self) -> io::Result<()> {
        let Some(w) = &mut self.worker else {
            return Ok(());
        };
        for (i, job) in self.jobs.iter_mut().enumerate() {
            let Some(job) = job.take() else {
                continue;
            };
            debug_assert!(w.snaps[i].is_none());
            let disk = self.disk.fork().ok_or_else(|| io::Error::other("disk not shared"))?;
            let task = Task {
                slot: i,
                job,
                disk,
                levels: self.levels.clone(),
                // Only a flush reads it (a merge must not keep it alive past the install).
                imm: if i == FLUSH { self.imm.clone() } else { Arc::default() },
            };
            let tx = w.tx.as_ref().unwrap();
            tx.send(WorkItem::Run(Box::new(task)))
                .map_err(|_| io::Error::other("compaction thread gone"))?;
            w.snaps[i] = Some(self.levels.clone());
        }
        Ok(())
    }

    /// Install the jobs the background thread finished, waiting up to `wait` for one if none
    /// has. The first error it hit is returned (it stops there).
    fn collect(&mut self, wait: Duration) -> io::Result<()> {
        let Some(w) = &self.worker else {
            return Ok(());
        };
        let gone = || io::Error::other("compaction thread gone");
        let mut next = match w.rx.try_recv() {
            Ok(d) => Some(d),
            Err(mpsc::TryRecvError::Empty) if !wait.is_zero() => match w.rx.recv_timeout(wait) {
                Ok(d) => Some(d),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(gone()),
            },
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => return Err(gone()),
        };
        while let Some(done) = next {
            self.install_done(done)?;
            next = self.worker.as_ref().unwrap().rx.try_recv().ok();
        }
        Ok(())
    }

    fn install_done(&mut self, (i, result): Done) -> io::Result<()> {
        let w = self.worker.as_mut().unwrap();
        w.ready.fetch_sub(1, Relaxed);
        w.snaps[i] = None;
        self.finish(result?)
    }

    /// Freeze the memtable behind a fresh WAL; the old WALs stay live until the flush installs.
    fn start_flush(&mut self) -> io::Result<()> {
        self.wal.seal();
        self.sync()?;
        let id = self.new_id();
        self.wal_offsets.insert(id, self.wal_offsets[&self.cur] + self.wal.off);
        self.wal = Wal::create(&*self.disk, format!("wal.{id}"))?;
        (self.cur, self.freezes, self.unlogged) = (id, self.freezes + 1, false);
        self.imm = Arc::new(std::mem::take(&mut self.mem));
        (self.mem_bytes, self.log_bytes) = (0, 0);
        let input = Input::Flush { wal: id, probes: RefCell::new(Cache::new(usize::MAX)) };
        self.jobs[FLUSH] = Some(Job::new(input, &self.horizons));
        Ok(())
    }

    /// Compaction pressure: L0 in flushes vs `l0_files` (`MAX` once flushes must wait), and at
    /// least 1 while an L0 merge runs.
    fn score(&self) -> f64 {
        match self.levels.l0.len() {
            n if n >= 2 * self.opts.l0_files => f64::MAX,
            n => (n as f64 / self.opts.l0_files as f64).max(self.active(L0) as u8 as f64),
        }
    }

    /// Start merging L0 into a new run if due. Returns whether it did.
    fn start_l0(&mut self) -> bool {
        let count = self.levels.l0.len();
        if self.active(L0) || count < self.opts.l0_files || count == 0 {
            return false;
        }
        self.jobs[L0] = Some(Job::new(Input::L0 { count }, &self.horizons));
        true
    }

    /// Start a Generalized Clock compaction (`F = 4, R = 2`) if any run is overdue.
    /// Scans oldest -> newest for the oldest run whose `run_clock` and current `clock` straddle a
    /// multiple of `clock_period(run_bytes)`, merging that run with all newer runs below L0.
    /// Falls back to merging the two newest runs if tiny `barrier()` runs exceed `MAX_RUNS + TIER`.
    fn start_compact(&mut self) -> bool {
        let runs = &self.levels.runs;
        let target = runs.iter().rposition(|r| r.clock / r.period < self.clock / r.period);
        let count = match target {
            Some(i) => i + 1,
            // Safety valve: many tiny `barrier()` runs above a large DB can span extra power-of-4
            // tiers without being overdue; collapse the two newest runs to keep below `hard()`.
            None if self.levels.len() >= MAX_RUNS + TIER => 2,
            None => return false,
        };
        let span = RunSpan { count, older: runs.len() - count };
        self.jobs[TIERED] = Some(Job::new(Input::Tier { span, clock: self.clock }, &self.horizons));
        true
    }

    /// Install the job's output in place of its inputs (and, for a flush, of the WALs before it).
    fn finish(&mut self, job: Job) -> io::Result<()> {
        let size = |m: &SstMeta| m.index_off + m.index_len as u64 + 20;
        let bytes = job.out.iter().map(size).sum();
        let out = (!job.out.is_empty()).then(|| Files::from(job.out));
        let mut levels = Levels::clone(&self.levels);
        let mut clock = self.clock;
        let mut wal_id = self.wal_id;
        let mut dead = Vec::new();
        let kind = match job.input {
            Input::Flush { wal, .. } => {
                wal_id = wal;
                debug_assert!(out.as_ref().is_none_or(|files| files.len() == 1));
                levels.l0.extend(out);
                FLUSH
            }
            Input::L0 { count } => {
                dead.extend(levels.l0.drain(..count));
                // Even a merge that discards everything advances the clock by its input bytes.
                let bytes = dead.iter().map(|f| f[0].index_off).fold(0, u64::saturating_add);
                clock = clock.saturating_add(bytes.max(1));
                if let Some(files) = out {
                    levels.runs.insert(0, Run::new(files, clock));
                }
                L0
            }
            Input::Tier { span, clock } => {
                let range = span.range(&levels);
                let clock =
                    if crate::repl::bug(99) { levels.runs[range.end - 1].clock } else { clock };
                let run = out.map(|files| Run::new(files, clock));
                dead.extend(levels.runs.splice(range, run).map(|r| r.files));
                TIERED
            }
        };
        crate::stats::STORE_BYTES[kind + 1].fetch_add(bytes, Relaxed);
        self.install(wal_id, levels, clock, dead)?;
        if kind == FLUSH {
            // Freeing a whole memtable can stall replication for tens of ms. Retire it only
            // after install, ahead of the next flush on the same FIFO: at most one awaits drop.
            let imm = std::mem::take(&mut self.imm);
            if let Some(w) = &self.worker {
                let _ = w.tx.as_ref().unwrap().send(WorkItem::Retire(imm));
            }
            self.installs += 1;
        }
        Ok(())
    }

    /// Atomically switch to a new set of live files, then delete `dead` ones.
    fn install(
        &mut self,
        wal_id: u64,
        levels: Levels,
        clock: u64,
        mut dead: Vec<Files>,
    ) -> io::Result<()> {
        let mut v = b"TNM3".to_vec();
        put_u64(&mut v, wal_id);
        put_u64(&mut v, clock);
        let run_count =
            u8::try_from(levels.runs.len()).map_err(|_| io::Error::other("too many runs"))?;
        v.push(run_count);
        for run in &levels.runs {
            put_u64(&mut v, run.clock);
        }
        for (level, m) in levels.files() {
            v.push(level as u8);
            put_u64(&mut v, m.id);
            put_u64(&mut v, m.index_off);
            put_u32(&mut v, m.index_len);
            put_bytes(&mut v, &m.min);
            put_bytes(&mut v, &m.max);
        }
        let crc = crc32c::crc32c(&v);
        put_u32(&mut v, crc);
        self.disk.create(MANIFEST_TMP)?;
        self.disk.write_at(MANIFEST_TMP, 0, &v)?;
        self.disk.sync(MANIFEST_TMP)?;
        self.disk.rename(MANIFEST_TMP, MANIFEST)?;
        self.disk.sync_dir()?;
        (self.wal_id, self.levels, self.clock) = (wal_id, Arc::new(levels), clock);
        self.reap_wals()?;
        // Only worker snapshots can still own a retired run after the version swap. No new
        // snapshot can acquire it, and every completed job releases its pin before install.
        if let Some(w) = &mut self.worker {
            w.zombies.append(&mut dead);
            for i in (0..w.zombies.len()).rev() {
                if Arc::strong_count(&w.zombies[i]) == 1 {
                    dead.push(w.zombies.swap_remove(i));
                }
            }
        }
        for m in dead.iter().flat_map(|files| files.iter()) {
            self.disk.remove(&m.name())?;
        }
        Ok(())
    }

    fn oldest_pin(&self) -> u64 {
        let mut keep = self.retain;
        // One host can force a flush while another has not even taken its recovered log yet.
        if self.multiplexed() {
            for owner in &self.owners {
                keep = keep.min(owner.retain);
                if let Some(&(id, _, _)) = owner.log.first() {
                    keep = keep.min(id);
                }
            }
        }
        keep
    }

    /// Only the installed manifest and all owners' durable log pins can release a WAL.
    fn reap_wals(&mut self) -> io::Result<()> {
        let keep = self.wal_id.min(self.oldest_pin());
        while let Some((&id, _)) = self.wal_offsets.first_key_value() {
            if id >= keep {
                break;
            }
            self.disk.remove(&format!("wal.{id}"))?;
            self.wal_offsets.pop_first();
        }
        Ok(())
    }
}

/// What a job step reads besides the job: the LSM's current state (inline), or the state when the
/// job was handed to the background thread (whose files stay until the job finishes).
struct Ctx<'a> {
    disk: &'a dyn Disk,
    opts: &'a Options,
    levels: &'a Levels,
    imm: &'a Mem,
    /// Index blocks probed by `holds`; merge inputs go through `bulk`.
    cache: &'a RefCell<Cache>,
    bulk: &'a RefCell<Cache>,
    next_id: &'a AtomicU64,
}

impl Ctx<'_> {
    /// Only a flush has older L0 files. The tier suffix starts strictly after the inputs.
    fn holds(&self, key: &[u8], job: &mut Job, older: &[Run]) -> io::Result<bool> {
        if let Input::Flush { probes, .. } = &job.input {
            for files in &self.levels.l0 {
                let m = &files[0];
                if m.contains(key) && SstIter::new(self.disk, probes, m, key)?.may_hold(key) {
                    return Ok(true);
                }
            }
        }
        let below = &mut job.below;
        for (level, run) in older.iter().enumerate() {
            let files = &run.files;
            let Some(m) = files.get(seek(files, key)) else {
                continue;
            };
            if !m.contains(key) {
                continue;
            }
            if below.len() <= level {
                below.resize_with(level + 1, || None);
            }
            let hit = match &below[level] {
                Some((id, it)) if *id == m.id => it.may_hold(key),
                _ => {
                    let it = SstIter::new(self.disk, self.cache, m, key)?;
                    let hit = it.may_hold(key);
                    below[level] = Some((m.id, it));
                    hit
                }
            };
            if hit {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Process ~`STEP_BYTES`. Returns true once all output and its names are durable.
    fn step(&self, job: &mut Job) -> io::Result<bool> {
        let last = job.last.take();
        let from = last.as_deref().unwrap_or_default();
        let tiers = self.levels.runs.as_slice();
        let (mem, l0, runs, older): (_, &[_], &[_], _) = match job.input {
            Input::Flush { .. } => (Some(self.imm), &[], &[], tiers),
            Input::L0 { count } => (None, &self.levels.l0[..count], &[], tiers),
            Input::Tier { span, .. } => {
                let range = span.range(self.levels);
                let (prefix, older) = tiers.split_at(range.end);
                (None, &[], &prefix[range.start..], older)
            }
        };
        // Files wholly before `from` are consumed: reopening them every step is O(files²).
        let runs = sources(l0, runs).map(|r| &r[seek(r, from)..]);
        let mut m = Merge::new(self.disk, self.bulk, from, None, mem, runs);
        let mut added = 0;
        while let Some((key, chain)) = m.next()? {
            if last.as_ref().is_some_and(|last| key <= *last) {
                continue;
            }
            let based = chain.iter().any(|e| !matches!(e.base, Base::None));
            let e = if !based && self.holds(&key, job, older)? {
                // Operands without a base: keep them (oldest first) until they reach it.
                let ops = chain.into_iter().rev().flat_map(|e| e.ops).collect();
                Some(Entry { base: Base::None, ops })
            } else {
                let (logical, horizon) = match job.horizons.as_slice() {
                    &[h] => (&key[..], h),
                    hs => {
                        let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid cell key");
                        let (&cell, logical) = key.split_first().ok_or_else(bad)?;
                        (logical, *hs.get(cell as usize).ok_or_else(bad)?)
                    }
                };
                let v = fold(self.opts, logical, chain);
                // Safe to drop: obj only writes operands onto live Full records, which `filter`
                // never drops (it drops tombstones and index markers), so no operand needs it.
                match v {
                    Some(v) if (self.opts.filter)(logical, &v, horizon) => {
                        Some(Base::Put(v).into())
                    }
                    _ if self.holds(&key, job, older)? => Some(Base::Del.into()),
                    _ => {
                        // A delete-only merge must yield even when it writes nothing.
                        added += key.len() + 9 + v.map_or(0, |v| v.len());
                        None
                    }
                }
            };
            if let Some(e) = e {
                let cur = match &mut job.cur {
                    Some(cur) => cur,
                    None => {
                        let id = self.next_id.fetch_add(1, Relaxed);
                        job.cur.insert(SstWriter::new(self.disk, id)?)
                    }
                };
                added += cur.add(&key, &e, self.opts.block_bytes);
                // A flush writes one L0 SST, so `l0_files` counts memtables.
                if mem.is_none() && cur.size() >= self.opts.sst_bytes {
                    job.out.push(job.cur.take().unwrap().finish(self.disk)?);
                }
            }
            if added >= STEP_BYTES {
                job.last = Some(key);
                if let Some(cur) = &mut job.cur {
                    cur.write_pending(self.disk)?;
                }
                return Ok(false);
            }
        }
        if let Some(cur) = job.cur.take() {
            job.out.push(cur.finish(self.disk)?);
        }
        // Make new SSTs durable before the manifest can name them. Do this here so the
        // background worker, rather than the WAL owner, waits for the directory sync.
        if !job.out.is_empty() {
            self.disk.sync_dir()?;
        }
        Ok(true)
    }
}

/// The background thread (`Lsm::background`).
struct Work {
    opts: Options,
    next_id: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    ready: Arc<AtomicUsize>,
}

impl Work {
    /// Steps the most urgent job it holds (flush, then L0 merge, then tier merge), so a flush
    /// waits behind a long merge for one step at most, and returns each finished job. Stops at
    /// the first error, or when the owner is gone.
    fn run(self, rx: mpsc::Receiver<WorkItem>, done: mpsc::Sender<Done>) {
        // Its own caches: index blocks `holds` probes, and the merge inputs.
        let cache = RefCell::new(Cache::new(self.opts.cache_bytes / 8));
        let bulk = RefCell::new(Cache::new(self.opts.cache_bytes / 16));
        let mut tasks: [Option<Box<Task>>; 3] = Default::default();
        loop {
            let first = if tasks.iter().all(Option::is_none) {
                let Ok(item) = rx.recv() else { return };
                Some(item)
            } else {
                None
            };
            for item in first.into_iter().chain(rx.try_iter()) {
                match item {
                    WorkItem::Run(t) => {
                        let i = t.slot;
                        tasks[i] = Some(t);
                    }
                    WorkItem::Retire(imm) => drop(imm),
                }
            }
            if self.stop.load(Relaxed) {
                return;
            }
            let Some(t) = tasks.iter_mut().flatten().next() else {
                continue;
            };
            let cx = Ctx {
                disk: &*t.disk,
                opts: &self.opts,
                levels: &t.levels,
                imm: &t.imm,
                cache: &cache,
                bulk: &bulk,
                next_id: &self.next_id,
            };
            let (at, slot) = (Instant::now(), t.slot);
            let r = cx.step(&mut t.job);
            crate::stats::COMPACT.since(at);
            let r = match r {
                Ok(false) => continue,
                Ok(true) => Ok(tasks[slot].take().unwrap().job),
                Err(e) => Err(e),
            };
            let failed = r.is_err();
            self.ready.fetch_add(1, Relaxed);
            if done.send((slot, r)).is_err() || failed {
                return;
            }
        }
    }
}

/// TNM3 keeps the clocks and file lists separate on disk only.
type Manifest = (u64, Vec<Vec<SstMeta>>, u64, Vec<u64>);

#[doc(hidden)]
pub fn decode_manifest(buf: &[u8]) -> Option<Manifest> {
    let (body, crc) = buf.split_at_checked(buf.len().checked_sub(4)?)?;
    if body.len() < 4 || crc32c::crc32c(body).to_le_bytes() != crc {
        return None;
    }
    let (magic, mut p) = body.split_at(4);
    let decode_meta = |p: &mut &[u8]| -> Option<SstMeta> {
        Some(SstMeta {
            id: get_u64(p)?,
            index_off: get_u64(p)?,
            index_len: get_u32(p)?,
            min: get_bytes(p)?.to_vec(),
            max: get_bytes(p)?.to_vec(),
        })
    };
    match magic {
        b"TNM3" => {
            let wal_id = get_u64(&mut p)?;
            let clock = get_u64(&mut p)?;
            let (&run_count, rest) = p.split_first()?;
            p = rest;
            let run_count = run_count as usize;
            let mut run_clocks = Vec::with_capacity(run_count);
            for _ in 0..run_count {
                let rc = get_u64(&mut p)?;
                if rc > clock || run_clocks.last().is_some_and(|&prev| rc > prev) {
                    return None;
                }
                run_clocks.push(rc);
            }
            let mut levels = vec![Vec::new(); run_count + 1];
            while let Some((&level, rest)) = p.split_first() {
                p = rest;
                let level = level as usize;
                if level >= levels.len() {
                    return None;
                }
                levels[level].push(decode_meta(&mut p)?);
            }
            if levels[1..].iter().any(Vec::is_empty) {
                return None;
            }
            Some((wal_id, levels, clock, run_clocks))
        }
        _ => None,
    }
}

/// One input of a merge: a memtable, or a run of sorted non-overlapping SSTs opened lazily (so a
/// short scan touches O(1) files no matter how many the range spans).
#[derive(Default)]
struct Src<'a> {
    head: Option<(Vec<u8>, Entry)>,
    done: bool,
    mem: Option<btree_map::Range<'a, Vec<u8>, Entry>>,
    files: &'a [SstMeta],
    iter: Option<SstIter>,
}

impl Src<'_> {
    fn advance(&mut self, disk: &dyn Disk, cache: &RefCell<Cache>, from: &[u8]) -> io::Result<()> {
        self.head = loop {
            let next = match (&mut self.mem, &mut self.iter) {
                (Some(mem), _) => mem.next().map(|(k, e)| (k.clone(), e.clone())),
                (_, Some(it)) => it.next(disk, cache)?,
                _ => None,
            };
            match (next, self.files.split_first()) {
                (Some((k, _)), _) if k.as_slice() < from => continue,
                (None, Some((f, rest))) => {
                    self.files = rest;
                    let mut it = SstIter::new(disk, cache, f, from)?;
                    it.seek(disk, cache, from)?;
                    self.iter = Some(it);
                }
                (next, _) => break next,
            }
        };
        self.done = self.head.is_none();
        Ok(())
    }
}

/// K-way merge over sources ordered newest first. Yields each key with its entries, newest first.
struct Merge<'a> {
    disk: &'a dyn Disk,
    cache: &'a RefCell<Cache>,
    from: &'a [u8],
    to: Option<&'a [u8]>,
    srcs: Vec<Src<'a>>,
}

impl<'a> Merge<'a> {
    /// `mems` and `runs` (each sorted and non-overlapping) newest first.
    fn new(
        disk: &'a dyn Disk,
        cache: &'a RefCell<Cache>,
        from: &'a [u8],
        to: Option<&'a [u8]>,
        mems: impl IntoIterator<Item = &'a Mem>,
        runs: impl IntoIterator<Item = &'a [SstMeta]>,
    ) -> Merge<'a> {
        let range = (Bound::Included(from), to.map_or(Bound::Unbounded, Bound::Excluded));
        let mems = mems
            .into_iter()
            .map(|m| Src { mem: Some(m.range::<[u8], _>(range)), ..Src::default() });
        let runs = runs.into_iter().map(|files| Src { files, ..Src::default() });
        let srcs = mems.chain(runs).collect();
        Merge { disk, cache, from, to, srcs }
    }

    fn next(&mut self) -> io::Result<Option<(Vec<u8>, Vec<Entry>)>> {
        // Refill only on demand so a page ending on a large value doesn't also read and
        // hold the next one or open the next SST.
        let mut min = None;
        for s in &mut self.srcs {
            if s.head.is_none() && !s.done {
                s.advance(self.disk, self.cache, self.from)?;
            }
            if let Some((k, _)) = &s.head
                && min.is_none_or(|m| k < m)
            {
                min = Some(k);
            }
        }
        let Some(key) = min.filter(|k| self.to.is_none_or(|to| k.as_slice() < to)).cloned() else {
            return Ok(None);
        };
        let mut chain = Vec::new();
        for s in &mut self.srcs {
            if s.head.as_ref().is_some_and(|h| h.0 == key) {
                chain.push(s.head.take().unwrap().1);
            }
        }
        Ok(Some((key, chain)))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/store_lsm.rs"]
mod tests;
