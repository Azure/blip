//! Generic ordered KV LSM (one instance per storage core). Knows nothing about k8s objects except
//! through the `merge` and `filter` hooks. CONTRACT: the public items below are used by other
//! modules; the implementation behind them may change freely.
//! `lsm` owns maintenance and recovery. Disk, WAL and SST formats live here.
//! Semantics: an entry is a base (`Put`/`Delete`) plus merge operands applied after it. Reads fold
//! the newest chain; compaction folds operands permanently and drops deletes/filtered values where
//! no deeper level may hold the key. Values are only filtered when no newer entry for the key exists.

mod lsm;

pub use disk::{Disk, RealDisk, SimDisk};
pub use lsm::Lsm;

/// Entry points for the on-disk decoder fuzz targets. Not part of the supported API.
#[doc(hidden)]
pub mod fuzz {
    pub use super::lsm::decode_manifest;
    pub use super::sst::{Base, Cache, Entry, SstIter, SstMeta, fuzz_decode_entries};
    pub use super::wal::Wal;
}

/// Folds merge operands (oldest first) onto an optional base value.
pub type MergeFn = fn(key: &[u8], base: Option<&[u8]>, operands: &[&[u8]]) -> Vec<u8>;
/// Compaction filter: return false to drop a fully merged value (e.g. tombstone below horizon).
pub type FilterFn = fn(key: &[u8], value: &[u8], horizon: u64) -> bool;

#[derive(Clone, Debug)]
pub enum Mutation {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    Merge(Vec<u8>, Vec<u8>),
}

#[derive(Clone)]
pub struct Options {
    pub merge: MergeFn,
    pub filter: FilterFn,
    /// Flush the memtable once it holds this many bytes (default 64 MiB).
    pub memtable_bytes: usize,
    /// Target size of one SST (default 16 MiB; also the compaction output split size).
    pub sst_bytes: usize,
    /// Target data block size (default 16 KiB).
    pub block_bytes: usize,
    /// Compact L0 into L1 once it has this many SSTs (default 4; L1's target is this many memtables).
    pub l0_files: usize,
    /// Bounded block cache size (default 64 MiB).
    pub cache_bytes: usize,
}

impl Options {
    pub fn new(merge: MergeFn, filter: FilterFn) -> Options {
        Options {
            merge,
            filter,
            memtable_bytes: 64 << 20,
            sst_bytes: 16 << 20,
            block_bytes: 16 << 10,
            l0_files: 4,
            cache_bytes: 64 << 20,
        }
    }
}

pub(crate) mod codec {
    pub fn put_u32(v: &mut Vec<u8>, n: u32) {
        v.extend_from_slice(&n.to_le_bytes());
    }

    pub fn put_u64(v: &mut Vec<u8>, n: u64) {
        v.extend_from_slice(&n.to_le_bytes());
    }

    pub fn put_bytes(v: &mut Vec<u8>, b: &[u8]) {
        put_u32(v, b.len() as u32);
        v.extend_from_slice(b);
    }

    pub fn get_u32(p: &mut &[u8]) -> Option<u32> {
        let b: [u8; 4] = p.get(..4)?.try_into().ok()?;
        *p = &p[4..];
        Some(u32::from_le_bytes(b))
    }

    pub fn get_u64(p: &mut &[u8]) -> Option<u64> {
        let b: [u8; 8] = p.get(..8)?.try_into().ok()?;
        *p = &p[8..];
        Some(u64::from_le_bytes(b))
    }

    pub fn get_bytes<'a>(p: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = get_u32(p)? as usize;
        let b = p.get(..n)?;
        *p = &p[n..];
        Some(b)
    }
}

pub mod disk {
    //! Minimal file abstraction: real files rooted at a directory, plus a deterministic in-memory disk
    //! that models crash durability (unsynced tails are lost, at most one is torn).

    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::fs::{self, File, OpenOptions, TryLockError};
    use std::io;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    pub trait Disk: Send {
        /// Create or truncate `name`.
        fn create(&self, name: &str) -> io::Result<()>;
        fn read_at(&self, name: &str, off: u64, len: usize) -> io::Result<Vec<u8>>;
        fn size(&self, name: &str) -> io::Result<u64>;
        fn write_at(&self, name: &str, off: u64, data: &[u8]) -> io::Result<()>;
        fn truncate(&self, name: &str, len: u64) -> io::Result<()>;
        /// Make writes to `name` durable.
        fn sync(&self, name: &str) -> io::Result<()>;
        fn rename(&self, from: &str, to: &str) -> io::Result<()>;
        fn remove(&self, name: &str) -> io::Result<()>;
        fn list(&self) -> io::Result<Vec<String>>;
        /// Make the namespace (creates/renames/removes) durable.
        fn sync_dir(&self) -> io::Result<()>;
        /// Another handle on the same files for another thread (`Lsm::background`), with handles of
        /// its own that close when it is dropped. None: this disk cannot be shared.
        fn fork(&self) -> Option<Box<dyn Disk>> {
            None
        }
    }

    fn not_found(name: &str) -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, name)
    }

    /// The data directory's lock file; not part of the store's namespace.
    const LOCK_FILE: &str = "LOCK";

    /// fsync a directory: its entries, or the directory's own entry when it is a parent.
    pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
        let dir = File::open(path)?;
        let t = std::time::Instant::now();
        let r = dir.sync_all();
        crate::stats::DIR_SYNC.since(t);
        r
    }

    /// Create `dir`, then fsync every new directory and its parent so the entries survive a crash.
    pub(crate) fn create_dir_durable(dir: &Path) -> io::Result<()> {
        let mut new = Vec::new();
        let mut p = dir;
        while !p.as_os_str().is_empty() && !p.exists() {
            new.push(p.to_path_buf());
            match p.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => p = parent,
                _ => break,
            }
        }
        fs::create_dir_all(dir)?;
        for d in new.iter().rev() {
            sync_dir(d)?;
            let parent = d.parent().filter(|p| !p.as_os_str().is_empty());
            sync_dir(parent.unwrap_or(Path::new(".")))?;
        }
        Ok(())
    }

    /// Take the data directory's exclusive lock, held until the returned file is dropped.
    pub(crate) fn lock_dir(dir: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE))?;
        file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} is locked by another tenon process", dir.display()),
            ),
            TryLockError::Error(e) => e,
        })?;
        Ok(file)
    }

    pub struct RealDisk {
        root: PathBuf,
        files: RefCell<HashMap<String, (File, bool)>>,
        /// `read_at`'s buffer, for reads up to `READ_BUF`.
        buf: RefCell<Vec<u8>>,
        /// Held for the disk's lifetime; a `fork` shares it.
        _lock: Arc<File>,
    }

    const READ_BUF: usize = 1 << 20;
    const OPEN_FILES: usize = 64;

    impl RealDisk {
        pub fn new(root: impl Into<PathBuf>) -> io::Result<RealDisk> {
            let root = root.into();
            create_dir_durable(&root)?;
            let lock = lock_dir(&root)?;
            Ok(RealDisk {
                root,
                files: RefCell::new(HashMap::new()),
                buf: RefCell::default(),
                _lock: Arc::new(lock),
            })
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        /// Bound descriptors even when recovery syncs every SST. Keep dirty handles through
        /// sync: reopening a file can lose a pending writeback error.
        fn cache(&self, name: &str, file: File, dirty: bool) {
            let mut files = self.files.borrow_mut();
            if files.len() >= OPEN_FILES {
                files.retain(|_, (_, dirty)| *dirty);
            }
            files.insert(name.to_string(), (file, dirty));
        }

        /// Run `f` with an open handle and its dirty bit, opening read+write on first use.
        fn with_file<R>(
            &self,
            name: &str,
            f: impl FnOnce(&File, &mut bool) -> io::Result<R>,
        ) -> io::Result<R> {
            if !self.files.borrow().contains_key(name) {
                let file = OpenOptions::new().read(true).write(true).open(self.path(name))?;
                self.cache(name, file, false);
            }
            let mut files = self.files.borrow_mut();
            let (file, dirty) = files.get_mut(name).unwrap();
            f(file, dirty)
        }
    }

    impl Disk for RealDisk {
        fn create(&self, name: &str) -> io::Result<()> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(self.path(name))?;
            self.cache(name, file, true);
            Ok(())
        }

        fn read_at(&self, name: &str, off: u64, len: usize) -> io::Result<Vec<u8>> {
            self.with_file(name, |f, _| {
                if len > READ_BUF {
                    let mut buf = vec![0; len];
                    f.read_exact_at(&mut buf, off)?;
                    return Ok(buf);
                }
                // Read into a reused buffer, then copy: a zeroed allocation of a block's size
                // (`vec![0; len]`) makes jemalloc purge pages to zero them, a TLB flush per read.
                let mut buf = self.buf.borrow_mut();
                let n = len.max(buf.len());
                buf.resize(n, 0);
                f.read_exact_at(&mut buf[..len], off)?;
                Ok(buf[..len].to_vec())
            })
        }

        fn size(&self, name: &str) -> io::Result<u64> {
            self.with_file(name, |f, _| Ok(f.metadata()?.len()))
        }

        fn write_at(&self, name: &str, off: u64, data: &[u8]) -> io::Result<()> {
            self.with_file(name, |f, dirty| {
                *dirty = true;
                f.write_all_at(data, off)
            })
        }

        fn truncate(&self, name: &str, len: u64) -> io::Result<()> {
            self.with_file(name, |f, dirty| {
                *dirty = true;
                f.set_len(len)
            })
        }

        fn sync(&self, name: &str) -> io::Result<()> {
            let wal = name.starts_with("wal.");
            if wal {
                crate::stats::WAL_STARTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let t = std::time::Instant::now();
            let r = self.with_file(name, |f, dirty| {
                f.sync_data()?;
                *dirty = false;
                Ok(())
            });
            let elapsed = t.elapsed();
            crate::stats::FSYNC.record(elapsed);
            if wal {
                crate::stats::WAL_SYNC.record(elapsed);
            } else if name.starts_with("sst.") {
                crate::stats::SST_SYNC.record(elapsed);
            } else if name == "MANIFEST.tmp" {
                crate::stats::MANIFEST_SYNC.record(elapsed);
            }
            r
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.files.borrow_mut().remove(from);
            self.files.borrow_mut().remove(to);
            fs::rename(self.path(from), self.path(to))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.files.borrow_mut().remove(name);
            match fs::remove_file(self.path(name)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }

        fn list(&self) -> io::Result<Vec<String>> {
            let mut names = Vec::new();
            for entry in fs::read_dir(&self.root)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let name = entry.file_name().into_string().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "non-utf8 file name")
                    })?;
                    if name != LOCK_FILE {
                        names.push(name);
                    }
                }
            }
            names.sort();
            Ok(names)
        }

        fn sync_dir(&self) -> io::Result<()> {
            sync_dir(&self.root)
        }

        fn fork(&self) -> Option<Box<dyn Disk>> {
            Some(Box::new(RealDisk {
                root: self.root.clone(),
                files: RefCell::default(),
                buf: RefCell::default(),
                _lock: self._lock.clone(),
            }))
        }
    }

    #[derive(Clone, Debug, Default)]
    struct SFile {
        data: Vec<u8>,
        synced: usize,
        /// Durable bytes that unsynced writes overwrote: `(offset, bytes)`, oldest first.
        old: Vec<(usize, Vec<u8>)>,
    }

    impl SFile {
        /// A WAL append into a reserved extent can tear without changing EOF.
        fn dirty(&self) -> std::ops::Range<usize> {
            let mut span = self.synced..self.data.len();
            for (off, bytes) in &self.old {
                if !bytes.is_empty() {
                    let end = off + bytes.len();
                    span = if span.is_empty() {
                        *off..end
                    } else {
                        span.start.min(*off)..span.end.max(end)
                    };
                }
            }
            span
        }

        /// Restore the synced image from `cut` onward, undoing overlapping writes newest first.
        fn revert(&mut self, cut: usize) {
            self.data.truncate(self.synced.max(cut));
            for (off, b) in self.old.drain(..).rev() {
                let start = off.max(cut);
                if start < off + b.len() {
                    self.data[start..off + b.len()].copy_from_slice(&b[start - off..]);
                }
            }
            self.synced = self.data.len();
        }
    }

    /// A namespace operation since the last `sync_dir`.
    #[derive(Clone, Debug)]
    enum Op {
        Create(String),
        Remove(String),
        Rename(String, String),
    }

    #[derive(Clone, Default)]
    struct State {
        files: BTreeMap<String, SFile>,
        /// Names that existed when the namespace was last made durable.
        durable: BTreeSet<String>,
        /// Files removed or renamed away since then, for crash rollback (first version wins).
        dead: Vec<(String, SFile)>,
        /// Namespace operations since the last `sync_dir`.
        ops: Vec<Op>,
        rng: u64,
        /// Injected error chance per mille of every call but size/list, and fsyncgate mode.
        fail: (u64, bool),
    }

    /// In-memory disk. Cheap to clone: clones share the same state.
    #[derive(Clone)]
    pub struct SimDisk {
        state: Arc<Mutex<State>>,
    }

    /// Files and what a crash may roll back (not the RNG): a fingerprint of the disk (`sim::explore`).
    impl std::fmt::Debug for SimDisk {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            let s = self.state.lock().unwrap();
            write!(f, "{:?}", (&s.files, &s.durable, &s.dead, &s.ops))
        }
    }

    impl SimDisk {
        pub fn new(seed: u64) -> SimDisk {
            SimDisk { state: Arc::new(Mutex::new(State { rng: seed | 1, ..Default::default() })) }
        }

        fn inject(state: &mut State) -> io::Result<()> {
            let rng = state.rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            state.rng = if state.fail.0 > 0 { rng } else { state.rng };
            match state.fail.0 > (rng >> 33) % 1000 {
                true => Err(io::Error::other("injected EIO")),
                false => Ok(()),
            }
        }

        fn file<R>(&self, name: &str, f: impl FnOnce(&mut SFile) -> R) -> io::Result<R> {
            let mut state = self.state.lock().unwrap();
            Ok(f(state.files.get_mut(name).ok_or_else(|| not_found(name))?))
        }

        /// Drop all unsynced data, roll the namespace back to the last `sync_dir`, and tear at most one
        /// unsynced tail at a random point.
        pub fn crash(&self) {
            self.crash_with(&mut |_| None)
        }

        /// `crash` with its choices made by `pick(n)` (in 0..n; `None`: random): whether each
        /// namespace op survives (1), which unsynced tail tears, and how many of its bytes stay.
        pub fn crash_with(&self, pick: &mut dyn FnMut(usize) -> Option<usize>) {
            let mut pick = |n: usize, r: u64| pick(n).unwrap_or(r as usize % n);
            let mut state = self.state.lock().unwrap();
            let State { files, durable, dead, ops, rng, .. } = &mut *state;
            let mut latest = files.clone();
            for (name, file) in dead.iter().rev() {
                latest.entry(name.clone()).or_insert_with(|| file.clone());
            }
            files.retain(|name, _| durable.contains(name));
            // Oldest version last, so it wins.
            for (name, mut file) in dead.drain(..).rev().filter(|(n, _)| durable.contains(n)) {
                file.revert(0);
                files.insert(name, file);
            }
            // Each namespace op since the last dir sync independently survives or rolls back.
            for op in ops.drain(..) {
                *rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                if pick(2, *rng >> 32) == 0 {
                    continue;
                }
                match op {
                    Op::Create(name) => {
                        let file = latest.get(&name).cloned().unwrap_or_default();
                        files.insert(name, file);
                    }
                    Op::Remove(name) => _ = files.remove(&name),
                    Op::Rename(from, to) => {
                        if let Some(file) = files.remove(&from) {
                            files.insert(to, file);
                        }
                    }
                }
            }
            let candidates = files.values().filter(|f| !f.dirty().is_empty()).count();
            let tear = (candidates > 0).then(|| pick(candidates, *rng));
            let mut seen = 0;
            for file in files.values_mut() {
                let span = file.dirty();
                let mut cut = 0;
                if !span.is_empty() {
                    if Some(seen) == tear {
                        cut = span.start + pick(span.len() + 1, *rng);
                    }
                    seen += 1;
                }
                file.revert(cut);
            }
            *durable = files.keys().cloned().collect();
            *rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        }
    }

    impl Disk for SimDisk {
        fn create(&self, name: &str) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            Self::inject(&mut state)?;
            if let Some(old) = state.files.insert(name.to_string(), SFile::default()) {
                state.dead.push((name.to_string(), old));
            }
            state.ops.push(Op::Create(name.to_string()));
            Ok(())
        }

        fn read_at(&self, name: &str, off: u64, len: usize) -> io::Result<Vec<u8>> {
            let (start, end) = (off as usize, off as usize + len);
            Self::inject(&mut self.state.lock().unwrap())?;
            self.file(name, |f| f.data.get(start..end).map(<[u8]>::to_vec))?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, name))
        }

        fn size(&self, name: &str) -> io::Result<u64> {
            self.file(name, |f| f.data.len() as u64)
        }

        fn write_at(&self, name: &str, off: u64, data: &[u8]) -> io::Result<()> {
            let (start, end) = (off as usize, off as usize + data.len());
            Self::inject(&mut self.state.lock().unwrap())?;
            self.file(name, |f| {
                if start < f.synced {
                    // Overwritten durable bytes come back if we crash before the next sync.
                    let durable = f.data[start..end.min(f.synced)].to_vec();
                    f.old.push((start, durable));
                }
                f.data.resize(f.data.len().max(end), 0);
                f.data[start..end].copy_from_slice(data);
            })
        }

        fn truncate(&self, name: &str, len: u64) -> io::Result<()> {
            let len = len as usize;
            Self::inject(&mut self.state.lock().unwrap())?;
            self.file(name, |f| {
                f.data.resize(len, 0);
                for (off, b) in &mut f.old {
                    b.truncate(len.saturating_sub(*off));
                }
                f.synced = f.synced.min(f.data.len());
            })
        }

        fn sync(&self, name: &str) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            let (r, gate) = (Self::inject(&mut state), state.fail.1);
            let f = state.files.get_mut(name).ok_or_else(|| not_found(name))?;
            match r {
                Ok(()) => (f.synced, f.old) = (f.data.len(), Vec::new()),
                Err(_) if gate => f.revert(0),
                Err(_) => {}
            }
            r
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            Self::inject(&mut state)?;
            let file = state.files.remove(from).ok_or_else(|| not_found(from))?;
            state.dead.push((from.to_string(), file.clone()));
            if let Some(old) = state.files.insert(to.to_string(), file) {
                state.dead.push((to.to_string(), old));
            }
            state.ops.push(Op::Rename(from.to_string(), to.to_string()));
            Ok(())
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            Self::inject(&mut state)?;
            if let Some(file) = state.files.remove(name) {
                state.dead.push((name.to_string(), file));
            }
            state.ops.push(Op::Remove(name.to_string()));
            Ok(())
        }

        fn list(&self) -> io::Result<Vec<String>> {
            Ok(self.state.lock().unwrap().files.keys().cloned().collect())
        }

        fn sync_dir(&self) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            Self::inject(&mut state)?;
            state.durable = state.files.keys().cloned().collect();
            state.dead.clear();
            state.ops.clear();
            Ok(())
        }

        fn fork(&self) -> Option<Box<dyn Disk>> {
            Some(Box::new(self.clone()))
        }
    }

    #[cfg(test)]
    include!("../../tests/unit/store_disk.rs");
}

mod sst {
    //! SST format: data blocks `[entries][crc32c]` (or `[lz4(entries)][crc32c]`, marked by `PACKED` in
    //! the block's index len), an index block
    //! `[bloom len: u32][bloom][(first key, off, len)...][crc32c]`; the index location is kept in the
    //! manifest (older files may carry trailing footer bytes, which are ignored). Only per-SST
    //! metadata (key range + index location) lives in RAM; blocks (and the bloom filter with the
    //! index) are read through a bounded cache.

    use crate::store::codec::{get_bytes, get_u32, get_u64, put_bytes, put_u32, put_u64};
    use crate::store::{Disk, Options};
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, VecDeque};
    use std::io;
    use std::sync::Arc;

    /// Set in a data block's index len if the block is LZ4-compressed (with its size prepended).
    const PACKED: u32 = 1 << 31;
    /// Most blocks a writer stores raw without trying LZ4 after a block it did not shrink (the skip
    /// doubles from 1 per failed attempt), so incompressible values cost an attempt per ~this many
    /// blocks, and a compressible key range that follows them is compressed again soon.
    const MAX_SKIP: u32 = 16;
    /// Bloom filter bits per key and probes: about 1% false positives.
    const BLOOM_BITS: usize = 10;
    const BLOOM_PROBES: u32 = 6;

    /// The bit positions of a key hashing to `h` in a filter of `bits` bits (double hashing).
    fn probes(h: u64, bits: u64) -> impl Iterator<Item = u64> {
        let delta = h.rotate_right(17) | 1;
        (0..BLOOM_PROBES as u64).map(move |i| h.wrapping_add(i.wrapping_mul(delta)) % bits)
    }

    fn bloom(hashes: &[u64]) -> Vec<u8> {
        let bits = (hashes.len() * BLOOM_BITS).max(64).div_ceil(8) * 8;
        let mut b = vec![0u8; bits / 8];
        for bit in hashes.iter().flat_map(|&h| probes(h, bits as u64)) {
            b[bit as usize / 8] |= 1 << (bit % 8);
        }
        b
    }

    /// False only if `key` is surely absent. An empty filter knows nothing.
    fn may_hold(bloom: &[u8], key: &[u8]) -> bool {
        let bits = bloom.len() as u64 * 8;
        let h = xxhash_rust::xxh3::xxh3_64(key);
        bits == 0 || probes(h, bits).all(|bit| bloom[bit as usize / 8] & (1 << (bit % 8)) != 0)
    }

    #[derive(Clone, Debug, Default)]
    pub enum Base {
        #[default]
        None,
        Put(Vec<u8>),
        Del,
    }

    /// One key's state in one LSM layer: an optional base followed by merge operands (oldest first).
    #[derive(Clone, Debug, Default)]
    pub struct Entry {
        pub base: Base,
        pub ops: Vec<Vec<u8>>,
    }

    impl From<Base> for Entry {
        fn from(base: Base) -> Entry {
            let ops = Vec::new();
            Entry { base, ops }
        }
    }

    /// Fold `newest_first` layers into the final value. Returns `None` for a tombstone.
    pub fn fold(opts: &Options, key: &[u8], newest_first: Vec<Entry>) -> Option<Vec<u8>> {
        let mut chunks = Vec::new();
        let mut base = None;
        for e in newest_first {
            chunks.push(e.ops);
            match e.base {
                Base::None => continue,
                Base::Put(v) => base = Some(v),
                Base::Del => {}
            }
            break;
        }
        let ops: Vec<&[u8]> = chunks.iter().rev().flatten().map(|o| o.as_slice()).collect();
        match (base, ops.is_empty()) {
            (base, true) => base,
            (base, false) => Some((opts.merge)(key, base.as_deref(), &ops)),
        }
    }

    fn encode_entry(v: &mut Vec<u8>, key: &[u8], e: &Entry) {
        put_bytes(v, key);
        match &e.base {
            Base::None => v.push(0),
            Base::Put(x) => {
                v.push(1);
                put_bytes(v, x);
            }
            Base::Del => v.push(2),
        }
        put_u32(v, e.ops.len() as u32);
        for op in &e.ops {
            put_bytes(v, op);
        }
    }

    fn decode_entry<'a>(p: &mut &'a [u8]) -> Option<(&'a [u8], Entry)> {
        let key = get_bytes(p)?;
        let (&tag, rest) = p.split_first()?;
        *p = rest;
        let base = match tag {
            0 => Base::None,
            1 => Base::Put(get_bytes(p)?.to_vec()),
            2 => Base::Del,
            _ => return None,
        };
        let n = get_u32(p)?;
        let ops = (0..n).map(|_| get_bytes(p).map(|o| o.to_vec())).collect::<Option<_>>()?;
        Some((key, Entry { base, ops }))
    }

    /// Steps over the entry at `p` without copying it; returns its key.
    fn skip_entry<'a>(p: &mut &'a [u8]) -> Option<&'a [u8]> {
        let key = get_bytes(p)?;
        let (&tag, rest) = p.split_first()?;
        *p = rest;
        match tag {
            0 | 2 => {}
            1 => {
                get_bytes(p)?;
            }
            _ => return None,
        }
        for _ in 0..get_u32(p)? {
            get_bytes(p)?;
        }
        Some(key)
    }

    /// Decode a whole data block (without its trailing CRC). Fuzzing entry point.
    #[doc(hidden)]
    pub fn fuzz_decode_entries(mut p: &[u8]) -> Option<Vec<(Vec<u8>, Entry)>> {
        let mut out = Vec::new();
        while !p.is_empty() {
            let (key, e) = decode_entry(&mut p)?;
            out.push((key.to_vec(), e));
        }
        Some(out)
    }

    #[derive(Clone, Debug, Default)]
    pub struct SstMeta {
        pub id: u64,
        pub min: Vec<u8>,
        pub max: Vec<u8>,
        pub index_off: u64,
        pub index_len: u32,
    }

    impl SstMeta {
        pub fn name(&self) -> String {
            format!("sst.{}", self.id)
        }

        pub fn contains(&self, key: &[u8]) -> bool {
            self.min.as_slice() <= key && key <= self.max.as_slice()
        }
    }

    /// An SST streamed to disk: each ~`STEP_BYTES` of finished blocks is written by `write_pending`
    /// and fsynced every `SYNC_BYTES`, so `finish` never has to make a 16 MiB file durable in one call.
    #[derive(Default)]
    pub struct SstWriter {
        meta: SstMeta,
        data: Vec<u8>,
        index: Vec<u8>,
        block: Vec<u8>,
        /// Key hashes for the bloom filter.
        hashes: Vec<u64>,
        /// Bytes already written to disk.
        base: u64,
        /// Bytes written since the last fsync.
        unsynced: u64,
        /// LZ4 output buffer, reused across blocks.
        packed: Vec<u8>,
        /// Blocks left to store raw untried, and the length of the last such skip (0 once a block
        /// compressed).
        skip: u32,
        backoff: u32,
    }

    const SYNC_BYTES: u64 = 64 << 10;

    impl SstWriter {
        pub fn new(disk: &dyn Disk, id: u64) -> io::Result<SstWriter> {
            disk.create(&format!("sst.{id}"))?;
            let meta = SstMeta { id, ..SstMeta::default() };
            Ok(SstWriter { meta, ..SstWriter::default() })
        }

        /// Returns the entry's size before compression.
        pub fn add(&mut self, key: &[u8], entry: &Entry, block_bytes: usize) -> usize {
            if self.block.len() >= block_bytes {
                self.flush_block();
            }
            if self.block.is_empty() {
                put_bytes(&mut self.index, key);
            }
            if self.hashes.is_empty() {
                self.meta.min = key.to_vec();
            }
            self.meta.max.clear();
            self.meta.max.extend_from_slice(key);
            self.hashes.push(xxhash_rust::xxh3::xxh3_64(key));
            let before = self.block.len();
            encode_entry(&mut self.block, key, entry);
            self.block.len() - before
        }

        /// Bytes added so far.
        pub fn size(&self) -> usize {
            self.base as usize + self.data.len() + self.block.len()
        }

        fn flush_block(&mut self) {
            let (block, flag) = match self.pack() {
                Some(len) => (&self.packed[..len], PACKED),
                None => (&self.block[..], 0),
            };
            put_u64(&mut self.index, self.base + self.data.len() as u64);
            put_u32(&mut self.index, block.len() as u32 | flag);
            self.data.extend_from_slice(block);
            put_u32(&mut self.data, crc32c::crc32c(block));
            self.block.clear();
        }

        /// LZ4-compresses the block into `packed` (size prepended); its length if that saves at
        /// least 1/8, else the block stays raw and the next 1, 2, 4, ... `MAX_SKIP` blocks are not
        /// tried. A block that compresses again ends the skipping.
        fn pack(&mut self) -> Option<usize> {
            if self.skip > 0 {
                self.skip -= 1;
                return None;
            }
            let n = self.block.len();
            let max = 4 + lz4_flex::block::get_maximum_output_size(n);
            if self.packed.len() < max {
                self.packed.resize(max, 0);
            }
            self.packed[..4].copy_from_slice(&(n as u32).to_le_bytes());
            let len = lz4_flex::block::compress_into(&self.block, &mut self.packed[4..]);
            match len.ok().map(|len| 4 + len).filter(|&len| len < n - n / 8) {
                Some(len) => {
                    self.backoff = 0;
                    Some(len)
                }
                None => {
                    self.backoff = (2 * self.backoff).clamp(1, MAX_SKIP);
                    self.skip = self.backoff;
                    None
                }
            }
        }

        /// Write the finished blocks; fsync once `SYNC_BYTES` are unsynced (`finish` syncs the rest),
        /// keeping each fsync short so a background SST sync does not stall WAL commits on the same disk.
        pub fn write_pending(&mut self, disk: &dyn Disk) -> io::Result<()> {
            if !self.data.is_empty() {
                disk.write_at(&self.meta.name(), self.base, &self.data)?;
                self.base += self.data.len() as u64;
                self.unsynced += self.data.len() as u64;
                self.data.clear();
            }
            if self.unsynced >= SYNC_BYTES {
                disk.sync(&self.meta.name())?;
                self.unsynced = 0;
            }
            Ok(())
        }

        pub fn finish(mut self, disk: &dyn Disk) -> io::Result<SstMeta> {
            self.flush_block();
            let bloom = bloom(&self.hashes);
            let mut index = Vec::with_capacity(4 + bloom.len() + self.index.len());
            put_bytes(&mut index, &bloom);
            index.extend_from_slice(&self.index);
            self.meta.index_off = self.base + self.data.len() as u64;
            self.meta.index_len = index.len() as u32;
            self.data.extend_from_slice(&index);
            put_u32(&mut self.data, crc32c::crc32c(&index));
            self.unsynced = SYNC_BYTES;
            self.write_pending(disk)?;
            Ok(self.meta)
        }
    }

    fn bad(msg: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    /// One cache entry. The reference bit stays outside the shared block so `Block` remains `Sync`.
    struct Slot {
        block: Arc<Block>,
        bytes: usize,
        referenced: Cell<bool>,
    }

    /// Bounded block cache with CLOCK (second-chance) eviction. `used` is the sum of cached block
    /// bytes (`data.len() + 4 * pos.len()`), not a strict heap/RSS bound; live `Arc<Block>` holders
    /// remain valid after eviction.
    pub struct Cache {
        cap: usize,
        used: usize,
        map: HashMap<(u64, u64), Slot>,
        clock: VecDeque<(u64, u64)>,
    }

    impl Cache {
        pub fn new(cap: usize) -> Cache {
            Cache { cap, used: 0, map: HashMap::new(), clock: VecDeque::new() }
        }

        /// Evict cold entries until `add` more bytes fit. Each ring entry is visited at most twice:
        /// the first visit clears its reference bit, the second evicts it. Keys enter and leave the
        /// map and ring together, so the ring has exactly one entry per cached key.
        fn make_room(&mut self, add: usize) {
            let mut hand = self.clock.len().saturating_mul(2);
            while self.used.checked_add(add).is_none_or(|used| used > self.cap) && hand > 0 {
                hand -= 1;
                let Some(key) = self.clock.pop_front() else {
                    break;
                };
                let referenced = self.map.get(&key).map(|slot| slot.referenced.get());
                match referenced {
                    Some(true) => {
                        self.map.get(&key).unwrap().referenced.set(false);
                        self.clock.push_back(key);
                    }
                    Some(false) => {
                        if let Some(slot) = self.map.remove(&key) {
                            self.used -= slot.bytes;
                        }
                    }
                    None => {}
                }
            }
        }
    }

    /// A verified block; for an index block also the start offset of every entry, so a seek can
    /// binary search instead of scanning (and comparing every key) from the front of the index.
    struct Block {
        data: Vec<u8>,
        pos: Vec<u32>,
    }

    /// Read (through the cache) and verify the block of SST `id` at `off`.
    fn block(
        disk: &dyn Disk,
        cache: &RefCell<Cache>,
        id: u64,
        (off, len): (u64, u32),
        index: bool,
    ) -> io::Result<Arc<Block>> {
        if let Some(slot) = cache.borrow().map.get(&(id, off)) {
            slot.referenced.set(true);
            return Ok(slot.block.clone());
        }
        let (len, packed) = (len & !PACKED, len & PACKED != 0);
        // Offsets and lengths come from the manifest/index, so a corrupt file can name any range.
        // Reject out-of-file ranges (with checked arithmetic) before allocating the read buffer.
        let name = format!("sst.{id}");
        if off.checked_add(len as u64 + 4).is_none_or(|end| end > disk.size(&name).unwrap_or(0)) {
            return Err(bad("sst block range"));
        }
        let mut data = disk.read_at(&name, off, len as usize + 4)?;
        let crc = data.split_off(len as usize);
        if crc32c::crc32c(&data) != u32::from_le_bytes(crc.try_into().unwrap()) {
            return Err(bad("sst block crc"));
        }
        if packed {
            // Bound the unverified size prefix by LZ4's maximum ratio before allocating.
            let n = data.get(..4).map_or(0, |n| u32::from_le_bytes(n.try_into().unwrap()));
            if n as usize > 255 * data.len() {
                return Err(bad("sst block size"));
            }
            data =
                lz4_flex::block::decompress_size_prepended(&data).map_err(|_| bad("sst block"))?;
        }
        let pos = match index {
            true => index_positions(&data).ok_or_else(|| bad("sst index"))?,
            false => Vec::new(),
        };
        let n = data.len() + 4 * pos.len();
        let b = Arc::new(Block { data, pos });
        let mut c = cache.borrow_mut();
        // An oversized (or empty) block is returned uncached without touching live entries.
        if n == 0 || n > c.cap {
            return Ok(b);
        }
        c.make_room(n);
        c.used += n;
        let key = (id, off);
        let old =
            c.map.insert(key, Slot { block: b.clone(), bytes: n, referenced: Cell::new(false) });
        if let Some(old) = old {
            c.used -= old.bytes;
        } else {
            c.clock.push_back(key);
        }
        Ok(b)
    }

    /// Sequential reader over one SST, starting at the block that may hold `from`.
    pub struct SstIter {
        id: u64,
        index: Arc<Block>,
        index_pos: usize,
        block: Option<Arc<Block>>,
        pos: usize,
    }

    fn index_entry(p: &mut &[u8]) -> Option<(u64, u32)> {
        get_bytes(p)?;
        Some((get_u64(p)?, get_u32(p)?))
    }

    /// The start of every index entry (after the bloom filter).
    fn index_positions(index: &[u8]) -> Option<Vec<u32>> {
        let mut pos = Vec::new();
        let mut p = index;
        get_bytes(&mut p)?;
        while !p.is_empty() {
            pos.push((index.len() - p.len()) as u32);
            index_entry(&mut p)?;
        }
        Some(pos)
    }

    impl SstIter {
        pub fn new(
            disk: &dyn Disk,
            cache: &RefCell<Cache>,
            meta: &SstMeta,
            from: &[u8],
        ) -> io::Result<SstIter> {
            let index = block(disk, cache, meta.id, (meta.index_off, meta.index_len), true)?;
            // The last block whose first key is <= `from` (block 0 if `from` precedes all keys).
            let pos = &index.pos;
            if pos.is_empty() {
                return Err(bad("sst index"));
            }
            let i = pos.partition_point(|&o| {
                let mut p = &index.data[o as usize..];
                get_bytes(&mut p).is_some_and(|k| k <= from)
            });
            let index_pos = pos[i.saturating_sub(1)] as usize;
            Ok(SstIter { id: meta.id, index, index_pos, block: None, pos: 0 })
        }

        pub fn next(
            &mut self,
            disk: &dyn Disk,
            cache: &RefCell<Cache>,
        ) -> io::Result<Option<(Vec<u8>, Entry)>> {
            if !self.load(disk, cache)? {
                return Ok(None);
            }
            let (key, e) = self.entry()?;
            Ok(Some((key.to_vec(), e)))
        }

        /// Read the loaded entry. Only scans need an owned key.
        fn entry(&mut self) -> io::Result<(&[u8], Entry)> {
            let data = &self.block.as_ref().unwrap().data;
            let mut p = &data[self.pos..];
            let e = decode_entry(&mut p).ok_or_else(|| bad("sst block"))?;
            self.pos = data.len() - p.len();
            Ok(e)
        }

        /// The entry of `key` (the `from` of `new`), if this SST has one. The bloom filter answers
        /// most misses without reading a data block.
        pub fn get(
            &mut self,
            disk: &dyn Disk,
            cache: &RefCell<Cache>,
            key: &[u8],
        ) -> io::Result<Option<Entry>> {
            if !self.may_hold(key) || !self.seek(disk, cache, key)? {
                return Ok(None);
            }
            Ok(Some(self.entry()?.1))
        }

        /// False only if the bloom filter says `key` is surely absent.
        pub fn may_hold(&self, key: &[u8]) -> bool {
            let mut p = &self.index.data[..];
            get_bytes(&mut p).is_none_or(|bloom| may_hold(bloom, key))
        }

        /// Steps over (without decoding) the entries before `key` (the `from` of `new`). Only the
        /// block `new` picked can hold them: every later block starts after `key`. Returns whether
        /// the next entry is `key`'s.
        pub fn seek(
            &mut self,
            disk: &dyn Disk,
            cache: &RefCell<Cache>,
            key: &[u8],
        ) -> io::Result<bool> {
            if !self.load(disk, cache)? {
                return Ok(false);
            }
            let data = &self.block.as_ref().unwrap().data;
            while self.pos < data.len() {
                let mut p = &data[self.pos..];
                let k = skip_entry(&mut p).ok_or_else(|| bad("sst block"))?;
                if k >= key {
                    return Ok(k == key);
                }
                self.pos = data.len() - p.len();
            }
            Ok(false)
        }

        /// Moves to the next block once this one is consumed; false at the end.
        fn load(&mut self, disk: &dyn Disk, cache: &RefCell<Cache>) -> io::Result<bool> {
            while self.block.as_ref().is_none_or(|b| self.pos >= b.data.len()) {
                let mut p = &self.index.data[self.index_pos..];
                if p.is_empty() {
                    return Ok(false);
                }
                let at = index_entry(&mut p).ok_or_else(|| bad("sst index"))?;
                self.index_pos = self.index.data.len() - p.len();
                self.block = Some(block(disk, cache, self.id, at, false)?);
                self.pos = 0;
            }
            Ok(true)
        }
    }

    #[cfg(test)]
    include!("../../tests/unit/store_sst.rs");
}

mod wal {
    //! Write-ahead log: `[len: u32][crc: u32][payload]` records, the crc32c seeded with the log's name
    //! to distinguish records from different logs. One record per batch, so batches are
    //! all-or-nothing after a crash. A seal (`len` 0) ends every log but the newest. Only the newest
    //! may have a torn tail; never replay across a gap (a missing batch could be a delete).
    //! A record holds memtable mutations plus WAL-only `log` puts (3 raw, 4 LZ4).

    use crate::store::codec::{get_bytes, get_u32, put_bytes, put_u32};
    use crate::store::{Disk, Mutation};
    use std::io;
    use std::sync::atomic::Ordering::Relaxed;

    /// Largest record replay accepts; bigger batches are rejected up front so they cannot be lost.
    pub const MAX_RECORD: u64 = 1 << 30;

    pub struct Wal {
        pub name: String,
        pub off: u64,
        buf: Vec<u8>,
        /// `buf` holds a record pushed as urgent (see `push`).
        pub urgent: bool,
    }

    /// Location of a verified record. Recovery can revisit just the batches containing one
    /// cell's log slots without keeping their values in RAM or rescanning every WAL per cell.
    pub(super) struct Record {
        start: u64,
        len: u32,
        crc: u32,
    }

    impl Record {
        pub(super) fn read(&self, disk: &dyn Disk, name: &str) -> io::Result<Option<Batch>> {
            let payload = disk.read_at(name, self.start, self.len as usize)?;
            if seeded(name, &payload) != self.crc {
                return Ok(None);
            }
            // A checksummed but malformed batch isn't a partial write.
            decode(&payload).map(Some).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt wal {name} at {}", self.start - 8),
                )
            })
        }
    }

    impl Wal {
        /// Start at a durable EOF. Never overwrite a dead log in place: the new tail can
        /// land inside an old value containing a valid record even for the new name.
        pub fn create(disk: &dyn Disk, name: String) -> io::Result<Wal> {
            disk.create(&name)?;
            disk.sync(&name)?;
            disk.sync_dir()?;
            let buf = Vec::new();
            let urgent = false;
            Ok(Wal { name, off: 0, buf, urgent })
        }

        /// Open (or create) the log, returning the batches that survived in it. A torn tail is
        /// truncated if `newest`; any other log was sealed and synced before the next one was
        /// created, so a cut there is corruption (replaying later logs past it would not yield a
        /// prefix).
        pub fn open(disk: &dyn Disk, name: String, newest: bool) -> io::Result<(Wal, Vec<Batch>)> {
            let mut batches = Vec::new();
            let wal = Self::replay(disk, name, newest, |_, b| batches.push(b))?;
            Ok((wal, batches))
        }

        /// `open`, handing each replayed batch to `f` instead of keeping it: a caller that only
        /// needs some of a batch does not hold the whole log.
        pub(super) fn replay(
            disk: &dyn Disk,
            name: String,
            newest: bool,
            mut f: impl FnMut(Record, Batch),
        ) -> io::Result<Wal> {
            let len = match disk.size(&name) {
                // Even before the first manifest, a newer WAL requires a sealed predecessor.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if newest {
                        return Wal::create(disk, name);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("missing {name}"),
                    ));
                }
                r => r?,
            };
            let (mut off, mut sealed) = (0, false);
            let corrupt = |off| {
                io::Error::new(io::ErrorKind::InvalidData, format!("corrupt wal {name} at {off}"))
            };
            while len - off >= 8 {
                let head = disk.read_at(&name, off, 8)?;
                let n = u32::from_le_bytes(head[..4].try_into().unwrap()) as u64;
                let crc = u32::from_le_bytes(head[4..].try_into().unwrap());
                if n == 0 && crc == seeded(&name, &[]) {
                    sealed = true;
                    break;
                }
                let start = off + 8;
                if n <= MAX_RECORD && n <= len - start && n != 0 {
                    let rec = Record { start, len: n as u32, crc };
                    if let Some(batch) = rec.read(disk, &name)? {
                        f(rec, batch);
                        off = start + n;
                        continue;
                    }
                }
                if newest && has_successor(disk, &name, start, n, len)? {
                    return Err(corrupt(off));
                }
                break;
            }
            if !newest && !sealed {
                return Err(corrupt(off));
            }
            if newest && off < len {
                disk.truncate(&name, off)?;
                disk.sync(&name)?;
            }
            let buf = Vec::new();
            let urgent = false;
            Ok(Wal { name, off, buf, urgent })
        }

        /// Buffer one batch (and WAL-only `log` puts); durable only after `sync`. A record that is
        /// not `urgent` may wait in the buffer for a later sync (the owner decides; see `urgent`).
        pub fn push(
            &mut self,
            batch: &[Mutation],
            log: &[(Vec<u8>, Vec<u8>)],
            urgent: bool,
        ) -> io::Result<()> {
            self.push_with(batch, log, urgent, None)
        }

        /// `batch` already has physical keys. Prefix the borrowed log keys while encoding,
        /// so multiplexing doesn't require cloning the log values.
        pub(super) fn push_with(
            &mut self,
            batch: &[Mutation],
            log: &[(Vec<u8>, Vec<u8>)],
            urgent: bool,
            cell: Option<u8>,
        ) -> io::Result<()> {
            if batch.is_empty() && log.is_empty() {
                return Ok(());
            }
            self.urgent |= urgent;
            let (payload, size) = encode(batch, log, cell.as_slice());
            if size > MAX_RECORD {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "batch too large"));
            }
            put_u32(&mut self.buf, payload.len() as u32);
            put_u32(&mut self.buf, seeded(&self.name, &payload));
            self.buf.extend_from_slice(&payload);
            Ok(())
        }

        /// Buffer the seal that ends the log (before the next one is created).
        pub fn seal(&mut self) {
            put_u32(&mut self.buf, 0);
            put_u32(&mut self.buf, seeded(&self.name, &[]));
        }

        pub fn pending(&self) -> usize {
            self.buf.len()
        }

        /// Write and fsync everything buffered so far (group commit).
        pub fn sync(&mut self, disk: &dyn Disk) -> io::Result<()> {
            if self.buf.is_empty() {
                return Ok(());
            }
            // Extending the file every few KiB forces a metadata commit on each
            // fdatasync. When small writes cross a boundary, zero the next extent
            // in the same write. Short logs and bulk writes don't need padding.
            // Only checksummed records advance `off`; recovery discards any slack.
            const EXTENT: u64 = 128 << 10;
            let bytes = self.buf.len() as u64;
            let end = self.off + bytes;
            if bytes < EXTENT && self.off / EXTENT != end / EXTENT {
                self.buf.resize((bytes + EXTENT - end % EXTENT) as usize, 0);
            }
            let written = self.buf.len() as u64;
            let write = disk.write_at(&self.name, self.off, &self.buf);
            self.buf.truncate(bytes as usize);
            write?;
            match disk.sync(&self.name) {
                Err(_) if crate::repl::bug(130) => {}
                r => r?,
            }
            self.off = end;
            crate::stats::STORE_BYTES[0].fetch_add(written, Relaxed);
            self.buf.clear();
            self.urgent = false;
            Ok(())
        }
    }

    /// A replayed record: memtable mutations and WAL-only log puts.
    pub type Batch = (Vec<Mutation>, Vec<(Vec<u8>, Vec<u8>)>);

    fn seeded(name: &str, payload: &[u8]) -> u32 {
        crc32c::crc32c_append(crc32c::crc32c(name.as_bytes()), payload)
    }

    /// Check only the declared boundary and the one implied by the batch itself (the length
    /// isn't checksummed). Scanning arbitrary offsets would reject torn values containing a
    /// valid frame. Damage that destroys both boundaries or the last record can still look torn.
    fn has_successor(
        disk: &dyn Disk,
        name: &str,
        start: u64,
        n: u64,
        len: u64,
    ) -> io::Result<bool> {
        const CHUNK: u64 = 64 << 10;
        let intact = |mut pos: u64| -> io::Result<bool> {
            if len - pos < 8 {
                return Ok(false);
            }
            let head = disk.read_at(name, pos, 8)?;
            let mut p = &head[..];
            let mut left = get_u32(&mut p).unwrap() as u64;
            let crc = get_u32(&mut p).unwrap();
            pos += 8;
            if left > MAX_RECORD || left > len - pos {
                return Ok(false);
            }
            let mut got = seeded(name, &[]);
            while left > 0 {
                let size = left.min(CHUNK);
                got = crc32c::crc32c_append(got, &disk.read_at(name, pos, size as usize)?);
                pos += size;
                left -= size;
            }
            Ok(got == crc) // Includes a seal.
        };
        if (9..=MAX_RECORD).contains(&n) && n <= len - start && intact(start + n)? {
            return Ok(true);
        }

        // Walk just the count, tags and field lengths. Skip values without allocating by size.
        let limit = (len - start).saturating_sub(8).min(MAX_RECORD);
        if limit < 9 {
            return Ok(false);
        }
        let mut base = 0;
        let mut buf = disk.read_at(name, start, limit.min(CHUNK) as usize)?;
        let count = get_u32(&mut &buf[..]).unwrap() as u64;
        let mut pos = 4;
        let mut field = |pos: &mut u64, key: bool| -> io::Result<Option<u8>> {
            let size = if key { 5 } else { 4 };
            if *pos + size > limit {
                return Ok(None);
            }
            if *pos - base + size > buf.len() as u64 {
                base = *pos;
                buf = disk.read_at(name, start + base, (limit - base).min(CHUNK) as usize)?;
            }
            let p = &buf[(*pos - base) as usize..];
            let tag = if key { p[0] } else { 0 };
            *pos += size + get_u32(&mut &p[key as usize..]).unwrap() as u64;
            Ok((tag <= 4).then_some(tag))
        };
        for _ in 0..count {
            let Some(tag) = field(&mut pos, true)? else { return Ok(false) };
            if tag != 1 && field(&mut pos, false)?.is_none() {
                return Ok(false);
            }
        }
        Ok(count != 0 && pos <= limit && pos != n && intact(start + pos)?)
    }

    fn encode(batch: &[Mutation], log: &[(Vec<u8>, Vec<u8>)], prefix: &[u8]) -> (Vec<u8>, u64) {
        let mut v = Vec::new();
        let mut saved = 0;
        put_u32(&mut v, (batch.len() + log.len()) as u32);
        for (k, val) in log {
            // Updates carry both sides of the watch event. Keep one copy of
            // their common bytes on disk without altering replication frames.
            let packed = (val.len() >= 512).then(|| lz4_flex::compress_prepend_size(val));
            let packed = packed.as_deref().filter(|v| v.len() <= val.len() * 7 / 8);
            let bytes = packed.unwrap_or(val);
            saved += val.len() - bytes.len();
            v.push(if packed.is_some() { 4 } else { 3 });
            put_u32(&mut v, (prefix.len() + k.len()) as u32);
            v.extend_from_slice(prefix);
            v.extend_from_slice(k);
            put_bytes(&mut v, bytes);
        }
        for m in batch {
            let (tag, k, val) = match m {
                Mutation::Put(k, val) => (0, k, Some(val)),
                Mutation::Delete(k) => (1, k, None),
                Mutation::Merge(k, val) => (2, k, Some(val)),
            };
            v.push(tag);
            put_bytes(&mut v, k);
            val.inspect(|val| put_bytes(&mut v, val));
        }
        let size = v.len() + saved;
        (v, size as u64)
    }

    fn decode(p: &[u8]) -> Option<Batch> {
        let mut uncompressed = p.len();
        let mut p = p;
        let n = get_u32(&mut p)? as usize;
        let (mut out, mut log) = (Vec::with_capacity(n.min(1024)), Vec::new());
        for _ in 0..n {
            let tag = *p.first()?;
            p = &p[1..];
            let key = get_bytes(&mut p)?.to_vec();
            out.push(match tag {
                0 => Mutation::Put(key, get_bytes(&mut p)?.to_vec()),
                1 => Mutation::Delete(key),
                2 => Mutation::Merge(key, get_bytes(&mut p)?.to_vec()),
                3 => {
                    log.push((key, get_bytes(&mut p)?.to_vec()));
                    continue;
                }
                4 => {
                    let bytes = get_bytes(&mut p)?;
                    let size = get_u32(&mut &bytes[..])? as usize;
                    uncompressed = uncompressed.checked_add(size.checked_sub(bytes.len())?)?;
                    if uncompressed > MAX_RECORD as usize {
                        return None;
                    }
                    let value = lz4_flex::decompress_size_prepended(bytes).ok()?;
                    if value.len() != size {
                        return None;
                    }
                    log.push((key, value));
                    continue;
                }
                _ => return None,
            });
        }
        if p.is_empty() { Some((out, log)) } else { None }
    }

    #[cfg(test)]
    include!("../../tests/unit/store_wal.rs");
}
