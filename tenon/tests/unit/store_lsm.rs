use super::*;
use crate::store::disk::{DiskOp, Hook, Hooked};
use crate::store::{RealDisk, SimDisk};
use std::collections::BTreeMap;

const MARK: u8 = 0xFF;

impl Lsm {
    /// Force one flush without starting any new compactions.
    fn flush_rows(&mut self, batch: Vec<Mutation>) -> io::Result<()> {
        self.write_lazy(vec![], batch)?;
        self.barrier()
    }

    /// Run the current jobs to completion (tests).
    fn run(&mut self) -> io::Result<()> {
        while self.working() {
            if self.worker.is_some() {
                self.hand_over()?;
                self.collect(Duration::MAX)?;
            } else {
                self.advance()?;
            }
        }
        Ok(())
    }

    /// Flush the memtable and compact until no level is over its target (tests).
    fn settle(&mut self) -> io::Result<()> {
        self.run()?;
        if !self.mem.is_empty() {
            self.start_flush()?;
        }
        self.run()?;
        while self.start_l0() | self.start_compact() {
            self.run()?;
        }
        Ok(())
    }
}

fn cat(_key: &[u8], base: Option<&[u8]>, ops: &[&[u8]]) -> Vec<u8> {
    let mut v = base.map(|b| b.to_vec()).unwrap_or_default();
    for op in ops {
        v.extend_from_slice(op);
    }
    v
}

fn keep(_key: &[u8], value: &[u8], horizon: u64) -> bool {
    !(horizon > 0 && value.first() == Some(&MARK))
}

fn small() -> Options {
    let mut opts = Options::new(cat, keep);
    opts.memtable_bytes = 64;
    opts.sst_bytes = 128;
    opts.block_bytes = 64;
    opts.l0_files = 2;
    opts.cache_bytes = 256;
    opts
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn key(n: usize) -> Vec<u8> {
    format!("k{n:03}").into_bytes()
}

fn visible(model: &BTreeMap<Vec<u8>, Vec<u8>>, horizon: u64) -> BTreeMap<Vec<u8>, Vec<u8>> {
    model.iter().filter(|(k, v)| keep(k, v, horizon)).map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn all(lsm: &Lsm) -> BTreeMap<Vec<u8>, Vec<u8>> {
    lsm.scan(b"", b"\xff", usize::MAX).unwrap().into_iter().collect()
}

#[test]
fn point_get_filters_only_after_newer_operands() -> io::Result<()> {
    for flushed in [false, true] {
        let opts = Options::new(cat, |_, v, h| h == 0 || v != [MARK]);
        let mut l = Lsm::open(Box::new(SimDisk::new(7)), opts)?;
        l.write(vec![Mutation::Put(key(0), vec![0]), Mutation::Put(key(1), vec![0])])?;
        l.settle()?;
        l.write(vec![Mutation::Put(key(0), vec![MARK]), Mutation::Delete(key(1))])?;
        if flushed {
            l.settle()?;
        }
        l.set_horizon(1);
        assert_eq!(l.get(&key(0))?, None);
        assert_eq!(l.get(&key(1))?, None);
        l.write(vec![Mutation::Merge(key(0), vec![1]), Mutation::Merge(key(1), vec![2])])?;
        assert_eq!(l.get(&key(0))?, Some(vec![MARK, 1]));
        assert_eq!(l.get(&key(1))?, Some(vec![2]));
    }
    Ok(())
}

/// A snapshot in cell 0 raises the filter horizon in the *next* WAL. A barrier
/// on cell 1 must not fold that unsynced decision into an earlier frozen table.
#[test]
fn barrier_only_filters_at_the_frozen_horizon() -> io::Result<()> {
    for bg in [false, true] {
        let disk = SimDisk::new(7);
        let open = || -> io::Result<_> {
            let mut opts = small();
            opts.filter = keep;
            let mut lsm = Lsm::open(Box::new(disk.clone()), opts)?;
            lsm.cells(2);
            Ok(lsm)
        };
        let mut lsm = open()?;
        if bg {
            lsm.background("barrier-test")?;
        }
        lsm.select(0);
        lsm.write(vec![Mutation::Put(b"marker".to_vec(), vec![MARK])])?;
        lsm.start_flush()?;
        lsm.write(vec![Mutation::Put(b"horizon".to_vec(), vec![1])])?;
        lsm.set_horizon(1);
        lsm.select(1);
        lsm.barrier()?;
        drop(lsm);
        disk.crash();
        let mut lsm = open()?;
        lsm.select(0);
        assert_eq!(lsm.get(b"horizon")?, None);
        assert_eq!(lsm.get(b"marker")?, Some(vec![MARK]));
    }
    Ok(())
}

/// Both cells use the same machine and replica keys. Compact while the lower-horizon cell
/// is selected, then reopen without restoring horizons: only the other marker was discarded.
#[test]
fn cell_keys_horizons_and_recovery() -> io::Result<()> {
    const ROW: &[u8] = b"\0\0\0\0d";
    const MARKER: &[u8] = b"\0\0\0\0r";
    const META: &[u8] = b"m\0\0\0\0";
    const APPLIED: &[u8] = b"a\0\0\0\0";
    for bg in [false, true] {
        let disk = SimDisk::new(7);
        let open = || -> io::Result<_> {
            let mut opts = small();
            opts.merge = |k, b, ops| {
                assert_eq!(k, ROW);
                cat(k, b, ops)
            };
            opts.filter = |k, v, h| {
                assert!([ROW, MARKER, META, APPLIED].contains(&k));
                keep(k, v, h)
            };
            let mut l = Lsm::open(Box::new(disk.clone()), opts)?;
            l.cells(2);
            if bg {
                l.background("cell-test")?;
            }
            Ok(l)
        };
        let mut l = open()?;
        for c in [0, 1] {
            l.select(c);
            assert_eq!(l.get_hot(ROW)?, None);
            l.write_split(
                vec![Mutation::Put(META.to_vec(), vec![c as u8])],
                &[],
                vec![
                    Mutation::Put(ROW.to_vec(), vec![c as u8]),
                    Mutation::Put(MARKER.to_vec(), vec![MARK]),
                    Mutation::Put(APPLIED.to_vec(), vec![c as u8]),
                ],
            )?;
            assert_eq!(l.get_hot(ROW)?, Some(vec![c as u8]));
            assert_eq!(l.get_hot(MARKER)?, Some(vec![MARK]));
        }
        l.settle()?;
        l.select(0);
        l.set_horizon(10);
        l.write(vec![Mutation::Delete(META.to_vec())])?;
        for c in [0, 1] {
            l.select(c);
            assert_eq!(l.horizon(), if c == 0 { 10 } else { 0 });
            assert_eq!(l.get_hot(MARKER)?, (c == 1).then_some(vec![MARK]));
            l.write_lazy(vec![], vec![Mutation::Merge(ROW.to_vec(), vec![2])])?;
            assert_eq!(l.get_hot(ROW)?, Some(vec![c as u8, 2]));
        }
        l.settle()?;
        assert!(l.clock > 0);
        for c in [0, 1] {
            l.select(c);
            l.write_lazy(
                vec![Mutation::Merge(ROW.to_vec(), vec![3])],
                vec![Mutation::Delete(APPLIED.to_vec())],
            )?;
        }
        l.sync()?;
        drop(l);
        disk.crash();
        let mut l = open()?;
        for c in [1, 0] {
            l.select(c);
            let value = vec![c as u8, 2, 3];
            let mut want =
                BTreeMap::from([(ROW.to_vec(), value.clone()), (APPLIED.to_vec(), vec![c as u8])]);
            if c == 1 {
                want.insert(MARKER.to_vec(), vec![MARK]);
                want.insert(META.to_vec(), vec![1]);
            }
            assert_eq!(all(&l), want);
            assert_eq!(l.scan(ROW, MARKER, 1)?, [(ROW.to_vec(), value.clone())]);
            assert_eq!(l.get(ROW)?, Some(value));
        }
    }
    Ok(())
}

#[test]
fn cell_log_recovery_and_pins() -> io::Result<()> {
    let disk = SimDisk::new(5);
    let open = || -> io::Result<_> {
        let mut l = Lsm::open(Box::new(disk.clone()), small())?;
        l.cells(256);
        Ok(l)
    };
    let slot = |i, v| (vec![b'l', i], vec![v]);
    let mut l = open()?;
    let old = l.cur_wal();
    for c in [0, 255] {
        l.select(c);
        l.retain = old;
        l.write_split(vec![], &[slot(0, c as u8)], vec![Mutation::Delete(key(0))])?;
    }
    l.barrier()?;
    let next = l.cur_wal();
    l.select(0);
    l.copy_log(&[slot(0, 0)])?;
    l.sync()?;
    l.retain = next;
    l.maintain()?;
    assert!(l.wal_size(old) > 0, "cell 255 still pins the original");
    for c in [0, 255] {
        l.select(c);
        l.write_split(vec![], &[slot(1, c as u8), slot(2, c as u8)], vec![])?;
    }
    l.sync()?;
    drop(l);
    disk.crash();

    let mut l = open()?;
    let read = |l: &mut Lsm| -> io::Result<Vec<_>> {
        let logs = l.take_log(|k| k[0] == b'l' && k[1] != 1)?;
        Ok(logs.into_iter().flat_map(|(id, puts)| puts.into_iter().map(move |p| (id, p))).collect())
    };
    l.select(0);
    assert_eq!(read(&mut l)?, [(next, slot(0, 0)), (next, slot(2, 0))]);
    assert!(read(&mut l)?.is_empty());
    l.retain = next;
    l.write_lazy(vec![], vec![Mutation::Delete(key(1))])?;
    l.barrier()?; // must keep even the not-yet-recovered cell's old WAL
    l.select(255);
    assert_eq!(read(&mut l)?, [(old, slot(0, 255)), (next, slot(2, 255))]);
    l.retain = u64::MAX;
    l.maintain()?;
    assert_eq!(l.wal_size(old), 0);
    assert!(l.wal_size(next) > 0);
    l.select(0);
    assert_eq!(l.retain, next);
    l.retain = u64::MAX;
    l.maintain()?;
    assert_eq!(l.wal_size(next), 0);
    Ok(())
}

#[test]
fn replay_rechecks_even_shadowed_log_records() -> io::Result<()> {
    let disk = SimDisk::new(7);
    let open = || Lsm::open(Box::new(disk.clone()), small());
    let mut l = open()?;
    let slot = |i, v| (key(i), vec![v]);
    l.write_split(vec![], &[slot(0, 1)], vec![])?;
    l.write_split(vec![], &[slot(0, 2), slot(1, 3), slot(0, 4)], vec![])?;
    l.sync()?;
    drop(l);
    disk.crash();
    let mut l = open()?;
    assert_eq!(l.take_log(|_| true)?, [(0, vec![slot(1, 3), slot(0, 4)])]);
    let mut l = open()?;
    // Damage the first batch after open verified it, before the cell reads its log.
    disk.write_at("wal.0", 8, &[0xff])?;
    assert_eq!(l.take_log(|_| true).unwrap_err().kind(), io::ErrorKind::InvalidData);
    Ok(())
}

fn random_value(rng: &mut Rng) -> Vec<u8> {
    let mut v: Vec<u8> = (0..rng.below(6)).map(|_| rng.next() as u8).collect();
    if rng.below(8) == 0 {
        v.insert(0, MARK);
    }
    v
}

/// Fails every disk mutation from call number `at` on, as if the process died right there.
fn fault_at(sim: SimDisk, at: usize) -> Hooked<impl Hook> {
    fault_reads(sim, at, Default::default())
}

fn fault_reads(sim: SimDisk, at: usize, reads: Arc<AtomicUsize>) -> Hooked<impl Hook> {
    let calls = Arc::new(AtomicUsize::new(0));
    Hooked::shared(sim, move |op, _| {
        if op == DiskOp::Read {
            reads.fetch_add(1, Relaxed);
        } else if matches!(op, DiskOp::Sync | DiskOp::Mutate) && calls.fetch_add(1, Relaxed) >= at {
            return Err(io::Error::other("crash"));
        }
        Ok(())
    })
}

/// A SimDisk whose forks (the background thread's handles) wait while the gate is shut.
#[derive(Clone)]
struct Gate<F> {
    disk: Hooked<F>,
    shut: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

impl<F> Gate<F> {
    fn shut(&self, shut: bool) {
        *self.shut.0.lock().unwrap() = shut;
        self.shut.1.notify_all();
    }
}

fn gate(sim: SimDisk) -> Gate<impl Hook> {
    let shut = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let hook_shut = shut.clone();
    let disk = Hooked::shared(sim, move |_op, forked| {
        let mut shut = hook_shut.0.lock().unwrap();
        while forked && *shut {
            shut = hook_shut.1.wait(shut).unwrap();
        }
        Ok(())
    });
    Gate { disk, shut }
}

/// Opens the gate when dropped: declared after the Lsm, a failing test does not hang joining
/// a background thread stuck at the gate.
struct Opener<F>(Gate<F>);

impl<F> Drop for Opener<F> {
    fn drop(&mut self) {
        self.0.shut(false);
    }
}

/// Opens `disk`, with the background thread if `bg`.
fn open(disk: Box<dyn Disk>, opts: Options, bg: bool) -> io::Result<Lsm> {
    let mut lsm = Lsm::open(disk, opts)?;
    if bg {
        lsm.background("lsm-test")?;
    }
    Ok(lsm)
}

type Versions = Vec<BTreeMap<Vec<u8>, Vec<u8>>>;

/// Runs a fixed workload starting from `model` until it finishes or the disk fails. Returns
/// the model after every batch, how many batches were synced, and whether it finished.
fn crash_workload(
    disk: Box<dyn Disk>,
    seed: u64,
    mut model: BTreeMap<Vec<u8>, Vec<u8>>,
    bg: bool,
) -> (Versions, usize, bool) {
    let mut versions = vec![model.clone()];
    let Ok(mut lsm) = open(disk, small(), bg) else {
        return (versions, 0, false);
    };
    let mut rng = Rng(seed);
    let mut durable = 0;
    for step in 0..120 {
        let mut batch = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let k = key(rng.below(12));
            match rng.below(6) {
                0 => {
                    model.remove(&k);
                    batch.push(Mutation::Delete(k));
                }
                1 | 2 => {
                    let op = vec![b'a' + rng.below(26) as u8];
                    let v = cat(&k, model.get(&k).map(|v| v.as_slice()), &[&op]);
                    model.insert(k.clone(), v);
                    batch.push(Mutation::Merge(k, op));
                }
                _ => {
                    let v = vec![b'A' + rng.below(26) as u8; 1 + rng.below(4)];
                    model.insert(k.clone(), v.clone());
                    batch.push(Mutation::Put(k, v));
                }
            }
        }
        lsm.write(batch).unwrap();
        versions.push(model.clone());
        if step % 3 == 0 {
            if lsm.sync().is_err() {
                return (versions, durable, false);
            }
            durable = versions.len() - 1;
        }
        if step % 2 == 0 && lsm.maintain().is_err() {
            return (versions, durable, false);
        }
    }
    (versions, durable, true)
}

fn check_prefix(
    sim: &SimDisk,
    versions: &Versions,
    durable: usize,
    ctx: &str,
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut lsm = Lsm::open(Box::new(sim.clone()), small()).unwrap();
    let state = all(&lsm);
    let p = (durable..versions.len())
        .rev()
        .find(|p| state == versions[*p])
        .unwrap_or_else(|| panic!("{ctx}: not a durable prefix: {state:?}"));
    for (k, v) in &versions[p] {
        assert_eq!(lsm.get(k).unwrap().as_ref(), Some(v), "{ctx}");
    }
    lsm.maintain().unwrap();
    assert_eq!(all(&lsm), state, "{ctx}: maintain after reopen");
    versions[p].clone()
}

/// The host's split write path (logwal) over crashes at random disk calls: log puts WAL-only
/// (`l`), the log length and gc logged (`z`, `g`), apply rows memtable-only (a Merge chain `m`
/// plus the applied index `a`), `dapplied` taken at freezes once installed, gc <= dapplied,
/// and WALs retained from the first holding a slot >= gc. After every crash: the log is
/// complete over gc..len and equal to what was written, applied >= gc, and `m` holds exactly
/// the first `applied` entries (no lost or double apply). Seeds: TENON_SIM_SEEDS (default 24).
#[test]
fn split_write_random_crashes() {
    for bg in [false, true] {
        split_write_crashes(bg);
    }
}

fn split_write_crashes(bg: bool) {
    let seeds = crate::sim::seeds(24);
    let runs = (seeds.end - seeds.start) as usize;
    let num = |l: &Lsm, k: &[u8]| {
        l.get(k).unwrap().map_or(0, |v| u64::from_le_bytes(v.try_into().unwrap()) as usize)
    };
    let n8 = |n: usize| (n as u64).to_le_bytes().to_vec();
    let (mut crashes, mut retained) = (0, 0);
    for seed in seeds {
        let sim = SimDisk::new(seed + 1);
        let mut rng = Rng(seed * 7919 + 5);
        let mut entries: Vec<u8> = vec![];
        for round in 0..12 {
            let at = if round == 11 { usize::MAX } else { 50 + rng.below(600) };
            let disk = fault_at(sim.clone(), at);
            let ctx = format!("seed {seed} round {round}");
            let Ok(mut l) = open(Box::new(disk), small(), bg) else {
                sim.crash();
                continue;
            };
            let (len, mut gc, mut applied) = (num(&l, b"z"), num(&l, b"g"), num(&l, b"a"));
            let mut wals: BTreeMap<u64, usize> = BTreeMap::new();
            let mut log = BTreeMap::new();
            for (id, puts) in l.take_log(|_| true).unwrap() {
                for (k, v) in puts {
                    let i = u64::from_le_bytes(k[1..].try_into().unwrap()) as usize;
                    let w = wals.entry(id).or_default();
                    *w = (*w).max(i + 1);
                    log.insert(i, v[0]);
                }
            }
            retained += wals.len();
            assert!(len <= entries.len(), "{ctx}: len {len} > written");
            entries.truncate(len);
            for (i, e) in entries.iter().enumerate().take(len).skip(gc) {
                assert_eq!(log.get(&i), Some(e), "{ctx}: slot {i} (gc {gc} len {len})");
            }
            assert!(gc <= applied && applied <= len, "{ctx}: gc {gc} applied {applied} len {len}");
            let m = l.get(b"m").unwrap().unwrap_or_default();
            assert_eq!(m, entries[..applied], "{ctx}: applied rows");
            l.retain = 0;
            let (mut synced, mut dapplied, mut seen) = (len, applied, l.freezes);
            let mut pend: Vec<(u64, usize)> = vec![];
            let ok = (|| -> io::Result<()> {
                for _ in 0..300 {
                    match rng.below(10) {
                        0..=2 => {
                            let i = entries.len();
                            let v = b'a' + rng.below(26) as u8;
                            let k = [&b"l"[..], &(i as u64).to_le_bytes()].concat();
                            l.write_split(
                                vec![Mutation::Put(b"z".to_vec(), n8(i + 1))],
                                &[(k, vec![v])],
                                vec![],
                            )?;
                            *wals.entry(l.cur_wal()).or_default() = i + 1;
                            entries.push(v);
                        }
                        3..=5 if applied < synced => {
                            let mem = vec![
                                Mutation::Merge(b"m".to_vec(), vec![entries[applied]]),
                                Mutation::Put(b"a".to_vec(), n8(applied + 1)),
                            ];
                            l.write_split(vec![], &[], mem)?;
                            applied += 1;
                        }
                        6 if dapplied > gc => {
                            gc += 1 + rng.below(dapplied - gc);
                            l.write(vec![Mutation::Put(b"g".to_vec(), n8(gc))])?;
                        }
                        _ => {
                            l.sync()?;
                            synced = entries.len();
                            wals.retain(|_, end| *end > gc);
                            l.retain =
                                wals.keys().next().map_or(l.cur_wal(), |&w| w.min(l.cur_wal()));
                            if l.freezes != seen {
                                pend.push((l.freezes, dapplied));
                            }
                            let f = l.freezes;
                            l.maintain()?;
                            if l.freezes != f {
                                pend.push((l.freezes, applied));
                            }
                            seen = l.freezes;
                            while pend.first().is_some_and(|p| p.0 <= l.installs) {
                                dapplied = dapplied.max(pend.remove(0).1);
                            }
                        }
                    }
                }
                Ok(())
            })();
            if ok.is_err() {
                crashes += 1;
            }
            drop(l);
            sim.crash();
        }
    }
    assert!(crashes > runs * 5 && retained > 0, "{crashes} crashes, {retained} retained");
}

/// Crash before every single disk mutation (which also covers "after" the previous one), with
/// torn tails; for some points, crash again at every point of recovery + follow-up work.
#[test]
fn crash_at_every_disk_call() {
    for bg in [false, true] {
        crash_at_every_call(bg);
    }
}

fn crash_at_every_call(bg: bool) {
    for seed in 1..4u64 {
        let mut at = 0;
        loop {
            let sim = SimDisk::new(seed * 31 + at as u64);
            let disk = fault_at(sim.clone(), at);
            let (versions, durable, done) =
                crash_workload(Box::new(disk), seed, BTreeMap::new(), bg);
            sim.crash();
            let ctx = format!("seed {seed} crash at {at}");
            let base = check_prefix(&sim, &versions, durable, &ctx);
            if at % 7 == 0 {
                for at2 in 0..40 {
                    let sim2 = sim.clone_state();
                    let disk = fault_at(sim2.clone(), at2);
                    let (v2, d2, _) = crash_workload(Box::new(disk), seed + 99, base.clone(), bg);
                    sim2.crash();
                    check_prefix(&sim2, &v2, d2, &format!("{ctx} then {at2}"));
                }
            }
            if done {
                break;
            }
            at += 1;
        }
        assert!(at > 100, "workload too small: {at}");
    }
}

/// Injected EIO on write/sync/rename/sync_dir (half the seeds in fsyncgate mode: a failed sync
/// drops the unsynced data) inside flushes, merges, manifest swaps, WAL rotation and recovery.
/// The caller fail-stops on the first error; after the crash every acked (synced) batch is
/// there. Returns the number of injected errors that hit the workload.
fn disk_errors(seeds: std::ops::Range<u64>, bg: bool) -> usize {
    let mut errors = 0;
    for seed in seeds {
        let sim = SimDisk::new(seed + 1);
        let mut model = BTreeMap::new();
        for round in 0..10 {
            sim.fail(5 + seed % 4 * 10, seed % 2 == 0);
            let (versions, durable, done) =
                crash_workload(Box::new(sim.clone()), seed * 100 + round, model, bg);
            errors += !done as usize;
            sim.crash();
            sim.fail(0, false);
            model = check_prefix(&sim, &versions, durable, &format!("seed {seed} {round}"));
        }
    }
    errors
}

#[test]
fn disk_errors_fail_stop() {
    let seeds = crate::sim::seeds(24);
    let runs = (seeds.end - seeds.start) as usize;
    for bg in [false, true] {
        assert!(disk_errors(seeds.clone(), bg) > runs * 3);
    }
}

/// Injected bug 130 (a failed WAL fsync is ignored and the batch acked) loses acked data.
#[test]
fn ignored_sync_error_is_caught() {
    crate::repl::BUG.with(|x| x.set(130));
    let r = std::panic::catch_unwind(|| disk_errors(0..24, false));
    crate::repl::BUG.with(|x| x.set(0));
    assert!(r.is_err(), "bug 130 not caught");
}

/// Random ops (puts, deletes, merge operands, horizon raises, many interleaved `maintain`
/// steps) against a BTreeMap model, crashing at random disk calls (inside flushes, L0 and tier
/// merges, installs, WAL rotation and recovery itself). Every reopen must recover a prefix
/// between the last acked sync and the last write. Seeds: TENON_SIM_SEEDS (default 24).
#[test]
fn model_random_crashes() {
    for bg in [false, true] {
        model_crashes(bg);
    }
}

fn model_crashes(bg: bool) {
    let (mut both, mut resumed) = (0, 0);
    for seed in crate::sim::seeds(24) {
        let sim = SimDisk::new(seed + 1);
        let mut rng = Rng(seed * 6_364_136_223 + 99);
        let opts: fn() -> Options = match seed % 2 {
            0 => small,
            _ => || {
                let mut o = small();
                o.memtable_bytes = 256;
                o.sst_bytes = 256;
                o.l0_files = 3;
                o
            },
        };
        let fault = |rng: &mut Rng| {
            fault_at(sim.clone(), if rng.below(3) == 0 { usize::MAX } else { rng.below(400) })
        };
        let mut lsm = open(Box::new(SimDisk::new(0)), opts(), bg).unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        // Only prefixes since the last successful sync can survive a crash.
        let mut versions = vec![model.clone()];
        let mut horizon = 0;
        for op in 0..4000 {
            let ok = op > 0
                && match rng.below(21) {
                    0..=9 => {
                        let mut batch = Vec::new();
                        for _ in 0..1 + rng.below(4) {
                            let k = key(rng.below(150));
                            match rng.below(10) {
                                0 | 1 => {
                                    model.remove(&k);
                                    batch.push(Mutation::Delete(k));
                                }
                                // After a crash, a filtered value and no value look alike, so the model
                                // may not know whether an operand lands on a filtered base.
                                2..=5
                                    if model
                                        .get(&k)
                                        .map_or(horizon == 0, |v| v.first() != Some(&MARK)) =>
                                {
                                    let op = vec![rng.next() as u8 & 0x7f; 1 + rng.below(2)];
                                    let v = cat(&k, model.get(&k).map(|v| v.as_slice()), &[&op]);
                                    model.insert(k.clone(), v);
                                    batch.push(Mutation::Merge(k, op));
                                }
                                _ => {
                                    let v = random_value(&mut rng);
                                    model.insert(k.clone(), v.clone());
                                    batch.push(Mutation::Put(k, v));
                                }
                            }
                        }
                        lsm.write(batch).unwrap();
                        versions.push(model.clone());
                        true
                    }
                    10 | 11 => {
                        let ok = lsm.sync().is_ok();
                        if ok {
                            versions.drain(..versions.len() - 1);
                        }
                        ok
                    }
                    12..=17 => {
                        (0..1 + rng.below(4)).all(|_| {
                            let ok = lsm.maintain().is_ok();
                            // (The background thread's progress is its own.)
                            let tier = if bg {
                                lsm.active(TIERED)
                            } else {
                                lsm.jobs[TIERED].as_ref().is_some_and(|j| j.last.is_some())
                            };
                            both += (lsm.active(L0) && tier) as usize;
                            ok
                        })
                    }
                    18 if op % 500 > 250 => {
                        horizon += 1;
                        lsm.set_horizon(horizon);
                        true
                    }
                    18 | 19 => {
                        let a = rng.below(150);
                        let b = a + rng.below(151 - a);
                        let (from, to) = (key(a), if b >= 150 { vec![0xff] } else { key(b) });
                        let limit = rng.below(16);
                        let got = lsm.scan(&from, &to, limit).unwrap();
                        let want: Vec<(Vec<u8>, Vec<u8>)> = visible(&model, horizon)
                            .range(from..to)
                            .take(limit)
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        assert_eq!(got, want, "seed {seed} op {op} scan");
                        true
                    }
                    _ => {
                        let k = key(rng.below(150));
                        let want = model.get(&k).filter(|v| keep(&k, v, horizon)).cloned();
                        assert_eq!(lsm.get(&k).unwrap(), want, "seed {seed} op {op}");
                        assert_eq!(lsm.get_hot(&k).unwrap(), want, "seed {seed} op {op} hot");
                        rng.below(8) != 0
                    }
                };
            if ok {
                if op % 50 == 0 {
                    assert_eq!(all(&lsm), visible(&model, horizon), "seed {seed} op {op}");
                }
                continue;
            }
            resumed += (lsm.active(TIERED) || lsm.active(L0)) as usize;
            drop(lsm);
            sim.crash();
            let mut tries = 0;
            lsm = loop {
                match open(Box::new(fault(&mut rng)), opts(), bg) {
                    Ok(l) => break l,
                    Err(e) => assert!(tries < 50, "seed {seed}: reopen fails: {e}"),
                }
                sim.crash();
                tries += 1;
            };
            lsm.set_horizon(horizon);
            let state = all(&lsm);
            model = versions
                .drain(..)
                .rev()
                .find(|v| state == visible(v, horizon))
                .unwrap_or_else(|| panic!("seed {seed} op {op}: not a durable prefix"));
            versions.push(model.clone());
        }
        assert_eq!(all(&lsm), visible(&model, horizon), "seed {seed} final");
    }
    assert!(both > 0 && resumed > 0, "coverage: both {both} crashed-mid-job {resumed}");
}

/// A byte-limited scan stops the merge itself, even with a much larger row limit.
#[test]
fn scan_page_charges_only_visible_accepted_rows() -> io::Result<()> {
    let reads = Arc::new(AtomicUsize::new(0));
    let disk = fault_reads(SimDisk::new(5), usize::MAX, reads.clone());
    let mut l = Lsm::open(Box::new(disk), small())?;
    l.cells(2);
    l.select(1);
    l.write((0..128).map(|i| Mutation::Put(key(i), vec![1; 64])).collect())?;
    l.settle()?;
    l.write(vec![
        Mutation::Delete(key(0)),
        Mutation::Put(key(1), vec![MARK]),
        Mutation::Put(key(2), vec![3; 128]),
        Mutation::Merge(key(3), vec![2; 64]),
    ])?;
    l.set_horizon(1);
    reads.store(0, Relaxed);
    let page = l.scan_page(b"", b"z", 128, 100, |k, _| k != key(2))?;
    assert_eq!(page, [(key(3), [vec![1; 64], vec![2; 64]].concat())]);
    // One index, then one block per key through key(3); no lookahead into key(4).
    assert_eq!(reads.load(Relaxed), 5);

    let from = [&page[0].0[..], &[0]].concat();
    let page = l.scan_page(&from, b"z", 128, 2 * (key(4).len() + 64), |_, _| true)?;
    assert_eq!(page, [(key(4), vec![1; 64]), (key(5), vec![1; 64])]);
    assert!(l.scan_page(b"", b"z", 0, 1, |_, _| true)?.is_empty());
    Ok(())
}

/// A short scan must touch O(1) files and blocks regardless of DB size.
#[test]
fn scan_reads_do_not_scale_with_db_size() {
    let reads: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let disk = fault_reads(SimDisk::new(5), usize::MAX, reads.clone());
    let mut opts = small();
    opts.cache_bytes = 0;
    let mut lsm = Lsm::open(Box::new(disk), opts).unwrap();
    for i in 0..2000 {
        lsm.write(vec![Mutation::Put(format!("k{i:05}").into_bytes(), vec![1; 8])]).unwrap();
        lsm.maintain().unwrap();
    }
    lsm.settle().unwrap();
    assert!(lsm.level_files().len() > 3 && lsm.levels.files().count() > 100);
    for (from, n, want) in [(&b""[..], 1, 1), (b"k01000", 3, 3), (b"k01999", 5, 1)] {
        let before = reads.load(std::sync::atomic::Ordering::Relaxed);
        let got = lsm.scan(from, b"\xff", n).unwrap();
        assert_eq!(got.len(), want);
        let used = reads.load(std::sync::atomic::Ordering::Relaxed) - before;
        assert!(
            used <= 2 * (lsm.levels.len() + lsm.levels.l0.len()) + 2,
            "scan from {from:?} did {used} reads"
        );
    }
}

#[test]
fn empty_key_survives_flush_and_recovery() {
    let disk = SimDisk::new(6);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small()).unwrap();
    // Explicit single-cell setup remains readable by the original API.
    lsm.cells(1);
    lsm.select(0);
    lsm.write(vec![Mutation::Put(vec![], vec![1]), Mutation::Put(key(1), vec![2])]).unwrap();
    lsm.settle().unwrap();
    drop(lsm);
    disk.crash();
    let lsm = Lsm::open(Box::new(disk), small()).unwrap();
    assert_eq!(lsm.get(b"").unwrap(), Some(vec![1]));
}

#[test]
fn discarded_deletes_yield_and_resume() {
    let mut lsm = Lsm::open(Box::new(SimDisk::new(6)), small()).unwrap();
    lsm.write((0..100).map(|i| Mutation::Delete(key(i))).collect()).unwrap();
    lsm.write(vec![Mutation::Put(key(100), vec![1])]).unwrap();
    lsm.start_flush().unwrap();
    lsm.advance().unwrap();
    assert!(lsm.working());
    lsm.run().unwrap();
    assert_eq!(lsm.get(&key(100)).unwrap(), Some(vec![1]));
}

/// Pause each merge after a step inline, or hold its completed worker result before install.
/// A flush appends to the frozen L0 prefix; two L0 merges then prepend runs above the same
/// tier merge. The operand chain, filter horizon and run clocks must all survive the overlap.
#[test]
fn frozen_merges_survive_flush_and_repeated_prepends() -> io::Result<()> {
    fn pause(l: &mut Lsm, slot: usize) -> io::Result<Option<Done>> {
        if l.worker.is_some() {
            l.hand_over()?;
            let done = l.worker.as_ref().unwrap().rx.recv().unwrap();
            assert_eq!(done.0, slot);
            Ok(Some(done))
        } else {
            l.advance()?;
            assert!(l.jobs[slot].is_some(), "merge should span several steps");
            Ok(None)
        }
    }
    for bg in [false, true] {
        let disk = SimDisk::new(6);
        let mut opts = small();
        opts.l0_files = 1;
        let mut l = open(Box::new(disk.clone()), opts.clone(), bg)?;
        l.flush_rows(vec![Mutation::Put(key(50), vec![1]), Mutation::Put(key(51), vec![MARK])])?;
        assert!(l.start_l0());
        l.run()?;
        let batch = |n| {
            (0..32)
                .map(|i| Mutation::Put(key(i), vec![n; 32]))
                .chain([Mutation::Merge(key(50), vec![n])])
                .collect()
        };
        l.flush_rows(batch(2))?;
        assert!(l.start_l0());
        l.run()?;
        let frozen = l.clock;
        assert!(l.start_compact());
        let tier = pause(&mut l, TIERED)?;
        l.set_horizon(1);
        l.flush_rows(batch(3))?;
        assert!(l.start_l0());
        let l0 = pause(&mut l, L0)?;
        l.flush_rows(vec![Mutation::Merge(key(50), vec![4])])?;
        if let Some(done) = l0 {
            l.install_done(done)?;
        } else {
            while l.jobs[L0].is_some() {
                l.advance()?;
            }
        }
        let first = l.clock;
        assert_eq!(l.level_files()[0], 1, "late flush consumed by the first merge");
        assert!(l.start_l0());
        if let Some(done) = tier {
            l.hand_over()?;
            l.collect(Duration::MAX)?;
            l.install_done(done)?;
        }
        l.run()?;
        assert_eq!(l.get(&key(50))?, Some(vec![1, 2, 3, 4]));
        assert_eq!(l.get(&key(51))?, None);
        let manifest = disk.read_at(MANIFEST, 0, disk.size(MANIFEST)? as usize)?;
        let (_, _, clock, clocks) = decode_manifest(&manifest).unwrap();
        assert!(clock > first && first > frozen);
        assert_eq!(clocks, [clock, first, frozen]);
        drop(l);
        disk.crash();
        let l = Lsm::open(Box::new(disk), opts)?;
        assert_eq!(l.get(&key(50))?, Some(vec![1, 2, 3, 4]));
        assert_eq!(l.get(&key(51))?, Some(vec![MARK]), "tier used a later horizon");
    }
    Ok(())
}

/// Both merges discard every key, even though a later flush covers the same keys. Neither
/// may probe that newer data as a reason to retain tombstones, or leave an empty tier behind.
#[test]
fn empty_merges_keep_older_suffix_and_newer_writes() -> io::Result<()> {
    let disk = SimDisk::new(9);
    let mut opts = small();
    opts.l0_files = 1;
    let mut l = Lsm::open(Box::new(disk.clone()), opts.clone())?;
    // A large, unrelated run whose clock period won't expire during these small merges.
    let mut rng = Rng(23);
    let cold: Vec<_> = (0..8192).map(|_| rng.next() as u8).collect();
    l.flush_rows(vec![Mutation::Put(key(900), cold.clone())])?;
    assert!(l.start_l0());
    l.run()?;
    let cold_clock = l.clock;
    for keys in [0..1, 1..64, 100..164] {
        let promote = keys.start < 100;
        l.flush_rows(keys.map(|i| Mutation::Put(key(i), vec![MARK])).collect())?;
        if promote {
            assert!(l.start_l0());
            l.run()?;
        }
    }
    l.set_horizon(1);
    assert!(l.start_compact());
    l.advance()?;
    assert!(l.active(TIERED), "discard-only tier merge did not yield");
    let before = l.clock;
    assert!(l.start_l0());
    l.advance()?;
    assert!(l.active(L0), "discard-only L0 merge did not yield");
    l.flush_rows(vec![Mutation::Put(key(55), vec![1]), Mutation::Put(key(155), vec![2])])?;
    while l.active(L0) {
        l.advance()?;
    }
    assert!(l.clock > before, "empty L0 output must advance the byte clock");
    assert_eq!(l.levels.runs.len(), 3);
    assert!(l.start_l0());
    l.run()?;
    assert_eq!(l.level_files(), [0, 1, 1]);
    assert_eq!(l.levels.runs[1].clock, cold_clock);
    drop(l);
    disk.crash();
    let l = Lsm::open(Box::new(disk), opts)?;
    assert_eq!(
        all(&l),
        BTreeMap::from([(key(55), vec![1]), (key(155), vec![2]), (key(900), cold)])
    );
    Ok(())
}

/// A compaction step resumes in the input file holding its last key: reopening the consumed
/// files every step would make a merge O(files²) in reads.
#[test]
fn compaction_reads_are_linear_in_input_files() {
    let reads: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let disk = fault_reads(SimDisk::new(6), usize::MAX, reads.clone());
    let mut opts = small();
    opts.cache_bytes = 0;
    let mut lsm = Lsm::open(Box::new(disk), opts).unwrap();
    for i in 0..2000 {
        let k = format!("k{i:05}").into_bytes();
        lsm.write(vec![Mutation::Put(k, vec![1; 8])]).unwrap();
        lsm.maintain().unwrap();
    }
    lsm.settle().unwrap();
    let (older, run) =
        lsm.levels.runs.iter().rev().enumerate().max_by_key(|(_, r)| r.files.len()).unwrap();
    let blocks = run.files.len() * (1 + 128 / 64 + 1);
    assert!(run.files.len() > 50, "{}", run.files.len());
    let input = Input::Tier { span: RunSpan { count: 1, older }, clock: run.clock };
    lsm.jobs[TIERED] = Some(Job::new(input, &lsm.horizons));
    let before = reads.load(std::sync::atomic::Ordering::Relaxed);
    lsm.run().unwrap();
    let used = reads.load(std::sync::atomic::Ordering::Relaxed) - before;
    assert!(used <= 2 * blocks, "rewrite did {used} reads for {blocks} blocks");
}

/// Clock compaction invariants: runs stay logarithmic, flushes and L0 merges interleave with
/// Clock compactions, and after settling no run is overdue on its clock period.
#[test]
fn tiers_stay_logarithmic() {
    let mut opts = small();
    opts.memtable_bytes = 1024;
    opts.sst_bytes = 512;
    let mut lsm = Lsm::open(Box::new(SimDisk::new(5)), opts).unwrap();
    let mut rng = Rng(3);
    let (mut overlapped, mut both) = (false, false);
    for i in 0..6_000 {
        let k = key(rng.below(2000));
        lsm.write(vec![Mutation::Put(k, vec![i as u8; 4])]).unwrap();
        let installs = lsm.installs;
        lsm.maintain().unwrap();
        overlapped |= lsm.active(TIERED) && lsm.installs > installs;
        if let Some(Job { input: Input::Tier { span, .. }, .. }) = &lsm.jobs[TIERED] {
            // New runs were prepended above the frozen tier inputs.
            both |= span.range(&lsm.levels).start > 0;
        }
        assert!(lsm.levels.l0.len() <= 2 * lsm.opts.l0_files);
        assert!(lsm.levels.len() <= MAX_RUNS + TIER, "{:?}", lsm.level_files());
    }
    assert!(overlapped, "overlapped");
    assert!(both, "both");
    lsm.settle().unwrap();
    let runs = &lsm.levels.runs;
    assert!(runs.windows(2).all(|w| w[0].clock >= w[1].clock));
    for (i, run) in runs.iter().enumerate() {
        let s = run.files.iter().map(|m| m.index_off).sum::<u64>();
        assert!(s > 0);
        let p = clock_period(s);
        assert_eq!(
            run.clock / p,
            lsm.clock / p,
            "run {i} (size={s}, rc={}, clock={}) left overdue",
            run.clock,
            lsm.clock
        );
    }
}

#[test]
fn huge_values_and_batches() {
    let disk = SimDisk::new(11);
    let mut opts = small();
    opts.block_bytes = 16 << 10;
    let mut lsm = Lsm::open(Box::new(disk.clone()), opts).unwrap();
    let mut want: Vec<u8> = (0..16 << 20).map(|i| (i * 7 + i / 4093) as u8).collect();
    lsm.write(vec![Mutation::Put(key(1), want.clone())]).unwrap();
    lsm.write(vec![Mutation::Merge(key(1), b"x".to_vec())]).unwrap();
    lsm.write(vec![Mutation::Put(key(0), b"a".to_vec())]).unwrap();
    lsm.write(vec![Mutation::Put(key(2), b"c".to_vec())]).unwrap();
    lsm.sync().unwrap();
    want.push(b'x');
    disk.crash();
    let mut lsm = Lsm::open(Box::new(disk), small()).unwrap();
    assert_eq!(lsm.get(&key(1)).unwrap().as_ref(), Some(&want));
    lsm.maintain().unwrap();
    lsm.write(vec![Mutation::Merge(key(1), b"y".to_vec())]).unwrap();
    lsm.settle().unwrap();
    want.push(b'y');
    assert_eq!(lsm.get(&key(1)).unwrap().as_ref(), Some(&want));
    let got = lsm.scan(&key(1), b"\xff", 2).unwrap();
    assert_eq!(got, vec![(key(1), want), (key(2), b"c".to_vec())]);
    assert_eq!(lsm.scan(&key(0), &key(1), 9).unwrap(), vec![(key(0), b"a".to_vec())]);
}

/// A cut in a WAL that is not the newest is corruption, not a torn tail: replaying the newer
/// WAL after it would apply later batches without earlier ones.
#[test]
fn corrupt_older_wal_is_an_error() {
    let disk = SimDisk::new(3);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small()).unwrap();
    for i in 0..2 {
        lsm.write(vec![Mutation::Put(key(i), b"v".to_vec())]).unwrap();
    }
    lsm.start_flush().unwrap();
    lsm.write(vec![Mutation::Put(key(2), b"v".to_vec())]).unwrap();
    lsm.sync().unwrap();
    disk.crash();
    let len = disk.size("wal.0").unwrap();
    disk.write_at("wal.0", len / 2, b"\xff").unwrap();
    assert!(Lsm::open(Box::new(disk), small()).is_err());
}

/// Legacy recycled WALs can still hold whole records seeded with the old name.
#[test]
fn recycled_wal_ignores_old_records() {
    let disk = SimDisk::new(5);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small()).unwrap();
    let mut stale = Vec::new();
    for v in [b"a", b"b", b"c", b"d"] {
        lsm.write(vec![Mutation::Put(key(0), v.to_vec())]).unwrap();
        lsm.sync().unwrap();
        if v == b"a" {
            stale = disk.read_at(&lsm.wal.name, 0, lsm.wal.off as usize).unwrap();
        }
        lsm.settle().unwrap();
    }
    disk.write_at(&lsm.wal.name, 0, &stale).unwrap();
    disk.sync(&lsm.wal.name).unwrap();
    drop(lsm);
    disk.crash();
    let lsm = Lsm::open(Box::new(disk), small()).unwrap();
    assert_eq!(lsm.get(&key(0)).unwrap(), Some(b"d".to_vec()));
}

/// A value is arbitrary bytes, including a valid record for a later WAL. A shorter
/// replacement batch can end exactly where that record begins in a recycled file.
#[test]
fn wal_reuse_does_not_replay_old_value_bytes() {
    let source = SimDisk::new(1);
    let mut record = Wal::create(&source, "wal.3".into()).unwrap();
    record.push(&[Mutation::Delete(key(0))], &[], true).unwrap();
    record.sync(&source).unwrap();
    let mut value = b"new".to_vec();
    value.extend(source.read_at(&record.name, 0, record.off as usize).unwrap());

    let disk = SimDisk::new(2);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small()).unwrap();
    lsm.write(vec![Mutation::Put(key(0), value)]).unwrap();
    lsm.settle().unwrap(); // wal.1, sst.2; wal.0 is now dead
    lsm.start_flush().unwrap();
    assert_eq!(lsm.cur_wal(), 3);
    lsm.write(vec![Mutation::Put(key(0), b"new".to_vec())]).unwrap();
    lsm.sync().unwrap();
    drop(lsm);
    disk.crash();
    let lsm = Lsm::open(Box::new(disk), small()).unwrap();
    assert_eq!(lsm.get(&key(0)).unwrap(), Some(b"new".to_vec()));
}

#[test]
fn wal_crash_and_corrupt_tail() {
    let disk = SimDisk::new(9);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small()).unwrap();
    lsm.write(vec![Mutation::Put(key(0), b"zero".to_vec())]).unwrap();
    lsm.write(vec![Mutation::Put(key(1), b"one".to_vec())]).unwrap();
    lsm.sync().unwrap();
    lsm.write(vec![Mutation::Merge(key(0), b"+".to_vec())]).unwrap();
    lsm.write(vec![Mutation::Delete(key(1))]).unwrap();
    let wal = lsm.wal.name.clone();
    disk.crash();
    drop(lsm);

    // Append a bogus record as if the last write was torn: a complete header claiming 32
    // payload bytes, followed by only 3 of them.
    let len = disk.size(&wal).unwrap();
    disk.write_at(&wal, len, &[0x20, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]).unwrap();
    disk.sync(&wal).unwrap();

    let mut lsm = Lsm::open(Box::new(disk), small()).unwrap();
    assert_eq!(lsm.get(&key(0)).unwrap(), Some(b"zero".to_vec()));
    assert_eq!(lsm.get(&key(1)).unwrap(), Some(b"one".to_vec()));
    lsm.write(vec![Mutation::Put(key(2), b"two".to_vec())]).unwrap();
    lsm.sync().unwrap();
    assert_eq!(lsm.get(&key(2)).unwrap(), Some(b"two".to_vec()));
}

#[test]
fn maintain_holds_hard_caps() {
    for bg in [false, true] {
        let mut opts = small();
        opts.memtable_bytes = 256;
        let mut lsm = open(Box::new(SimDisk::new(7)), opts, bg).unwrap();
        let mut busy = false;
        for i in 0..3000 {
            let puts = (0..4).map(|j| Mutation::Put(key(i * 4 + j), vec![1; 40]));
            lsm.write(puts.collect()).unwrap();
            lsm.maintain().unwrap();
            if bg {
                assert!(!lsm.hard(), "{} {}", lsm.mem_bytes, lsm.levels.len());
            } else {
                busy |= lsm.busy();
                assert!(lsm.mem_bytes < 4 * 256 + 4 * 64, "{}", lsm.mem_bytes);
                assert!(lsm.levels.len() < MAX_RUNS + 2 * TIER);
            }
            assert!(lsm.levels.l0.len() <= 2 * lsm.opts.l0_files);
        }
        assert!(bg || busy);
        lsm.settle().unwrap();
        for i in (0..12000).step_by(7) {
            assert_eq!(lsm.get(&key(i)).unwrap(), Some(vec![1; 40]));
        }
    }
}

/// While the background thread is stalled, writers see `busy` once the memtable reaches twice
/// its budget (the owner polls for the install), and at the hard cap `maintain` waits for the
/// thread instead of letting the memtable grow.
#[test]
fn background_stall_holds_writers() {
    let mut opts = small();
    opts.memtable_bytes = 256;
    let mut lsm = open(Box::new(SimDisk::new(3)), opts, true).unwrap();
    let mut i = 0;
    let mut put = |lsm: &mut Lsm| {
        i += 1;
        lsm.write(vec![Mutation::Put(key(i), vec![1; 40])])
    };
    while !lsm.busy() {
        put(&mut lsm).unwrap();
        // Freeze as usual, but withhold the handoff to simulate a stalled worker.
        lsm.start_jobs().unwrap();
    }
    assert!(lsm.active(FLUSH) && !lsm.hard(), "the flush stalls");
    assert_eq!(lsm.due(), Some(POLL));
    while !lsm.hard() {
        put(&mut lsm).unwrap();
    }
    // The first poll cannot find a completion: this call itself hands off the flush.
    // It must wait for and install it before it can freeze the second memtable.
    assert_eq!((lsm.freezes, lsm.installs), (1, 0));
    lsm.maintain().unwrap();
    assert_eq!((lsm.freezes, lsm.installs), (2, 1));
    assert!(!lsm.hard() && !lsm.busy());
    lsm.settle().unwrap();
    assert_eq!(lsm.due(), None);
    let all = all(&lsm);
    assert_eq!(all.len(), i);
    assert!(all.values().all(|v| *v == vec![1; 40]));
}

/// A stalled background L0 merge neither charges inline slowdown nor holds writers when a
/// full memtable queues behind it.
#[test]
fn background_merge_does_not_charge_inline_slowdown() {
    let gate = gate(SimDisk::new(4));
    let mut opts = small();
    opts.memtable_bytes = 1024;
    let mut lsm = open(Box::new(gate.disk.clone()), opts, true).unwrap();
    let _opener = Opener(gate.clone());
    let mut i = 0;
    let mut put = |lsm: &mut Lsm| {
        i += 1;
        lsm.write(vec![Mutation::Put(key(i), vec![1; 40])])
    };
    for _ in 0..2 {
        put(&mut lsm).unwrap();
        lsm.start_flush().unwrap();
        lsm.run().unwrap();
    }
    gate.shut(true);
    lsm.maintain().unwrap();
    assert!(lsm.active(L0), "the L0 merge stalls");
    for _ in 0..24 {
        put(&mut lsm).unwrap();
        lsm.maintain().unwrap();
    }
    assert!(lsm.active(FLUSH));
    assert_eq!(lsm.debt, 0);
    assert!(!lsm.busy());
    assert_eq!(lsm.due(), None);
    gate.shut(false);
    lsm.settle().unwrap();
    lsm.maintain().unwrap();
    assert_eq!(all(&lsm).len(), i);
}

/// L0 backlog alone does not hold writers: the flush gate and running merge bound the files
/// reads probe.
#[test]
fn l0_backlog_does_not_hold_writers() {
    let mut opts = small();
    opts.memtable_bytes = 1024;
    let mut lsm = Lsm::open(Box::new(SimDisk::new(1)), opts).unwrap();
    let l0 = vec![Files::from([SstMeta::default()]); 2 * lsm.opts.l0_files];
    lsm.levels = Arc::new(Levels { l0, runs: vec![] });
    lsm.write(vec![Mutation::Put(key(0), vec![1; 40])]).unwrap();
    assert!(lsm.debt > 0, "inline compaction still charges slowdown");
    assert!(!lsm.busy());
}

/// Runs piling up behind a long tier merge do not hold writers: they only drop when it
/// finishes.
#[test]
fn tier_backlog_does_not_hold_writers() {
    let mut lsm = Lsm::open(Box::new(SimDisk::new(1)), small()).unwrap();
    let run = Run::new(Files::from([SstMeta::default()]), 0);
    lsm.levels = Arc::new(Levels { l0: vec![], runs: vec![run; MAX_RUNS + TIER - 1] });
    assert!(lsm.start_compact());
    assert!(!lsm.busy());
}

/// A job handed over before an install retired files its snapshot names (here a flush whose
/// tombstone and operand probe the L0 files an L0 merge just replaced) still reads them; they
/// are deleted once it finishes. Reads see one consistent version throughout.
#[test]
fn background_job_reads_retired_files() {
    let sim = SimDisk::new(1);
    let gate = gate(sim.clone());
    let mut lsm = open(Box::new(gate.disk.clone()), small(), true).unwrap();
    let _opener = Opener(gate.clone());
    for f in 0..2 {
        let puts = (0..4).map(|i| Mutation::Put(key(f * 4 + i), b"v".to_vec()));
        lsm.write(puts.collect()).unwrap();
        lsm.start_flush().unwrap();
        lsm.run().unwrap();
    }
    let l0: Vec<String> = lsm.levels.l0.iter().map(|f| f[0].name()).collect();
    assert_eq!(l0.len(), 2);
    let mut want: BTreeMap<_, _> = (0..8).map(|i| (key(i), b"v".to_vec())).collect();
    // The L0 merge finishes on the thread; it is not installed yet.
    assert!(lsm.start_l0());
    lsm.hand_over().unwrap();
    let merge = lsm.worker.as_ref().unwrap().rx.recv().unwrap();
    assert_eq!(all(&lsm), want);
    lsm.write(vec![Mutation::Delete(key(0)), Mutation::Merge(key(5), b"+".to_vec())]).unwrap();
    want.remove(&key(0));
    want.insert(key(5), b"v+".to_vec());
    gate.shut(true);
    lsm.start_flush().unwrap();
    lsm.hand_over().unwrap();
    // Installs the merge while the flush (stalled at its first read) holds the old L0 files.
    lsm.install_done(merge).unwrap();
    assert!(lsm.levels.l0.is_empty() && lsm.active(FLUSH));
    assert_eq!(all(&lsm), want);
    let names = sim.list().unwrap();
    assert!(l0.iter().all(|n| names.contains(n)), "retired files are kept");
    gate.shut(false);
    lsm.run().unwrap();
    let names = sim.list().unwrap();
    assert!(l0.iter().all(|n| !names.contains(n)), "and deleted after the flush");
    assert!(lsm.worker.as_ref().unwrap().zombies.is_empty());
    assert_eq!(all(&lsm), want);
    drop(lsm);
    sim.crash();
    assert_eq!(all(&Lsm::open(Box::new(sim), small()).unwrap()), want);
}

/// A crash after the background thread wrote and synced a flush's SST but before the owner
/// installed it: the old WAL still holds the data and the SST is an orphan, removed on open.
#[test]
fn crash_between_background_write_and_install() {
    let sim = SimDisk::new(2);
    let mut lsm = open(Box::new(sim.clone()), small(), true).unwrap();
    let want: BTreeMap<_, _> = (0..8).map(|i| (key(i), vec![i as u8; 4])).collect();
    let puts = want.iter().map(|(k, v)| Mutation::Put(k.clone(), v.clone()));
    lsm.write(puts.collect()).unwrap();
    lsm.sync().unwrap();
    lsm.start_flush().unwrap();
    lsm.hand_over().unwrap();
    let (slot, flush) = lsm.worker.as_ref().unwrap().rx.recv().unwrap();
    assert_eq!(slot, FLUSH);
    flush.unwrap();
    drop(lsm);
    let ssts = || {
        let names = sim.list().unwrap().into_iter();
        names.filter(|n| n.starts_with("sst.")).count()
    };
    sim.crash();
    assert_eq!(ssts(), 1);
    assert!(!sim.list().unwrap().contains(&MANIFEST.to_string()));
    let lsm = open(Box::new(sim.clone()), small(), true).unwrap();
    assert_eq!(ssts(), 0);
    assert_eq!(all(&lsm), want);
}

/// A flush probes every L0 index for every key. Even when the bounded block cache cannot
/// hold them, each index is read once per job, not once per key.
#[test]
fn flush_reads_each_l0_index_once() {
    let reads: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let disk = fault_reads(SimDisk::new(11), usize::MAX, reads.clone());
    let mut opts = small();
    opts.cache_bytes = 256; // bounded cache: no index block stays cached
    let mut lsm = Lsm::open(Box::new(disk), opts).unwrap();
    for b in 0..3u8 {
        let puts = (0..50).map(|i| Mutation::Merge(key(i), vec![b; 8]));
        lsm.write(puts.collect()).unwrap();
        lsm.start_flush().unwrap();
        lsm.run().unwrap();
    }
    assert_eq!(lsm.levels.l0.len(), 3);
    let puts = (0..50).map(|i| Mutation::Merge(key(i), vec![9; 8]));
    lsm.write(puts.collect()).unwrap();
    lsm.start_flush().unwrap();
    let before = reads.load(std::sync::atomic::Ordering::Relaxed);
    lsm.run().unwrap();
    let used = reads.load(std::sync::atomic::Ordering::Relaxed) - before;
    assert!(used <= 3, "flush of 50 keys over 3 L0 files did {used} reads");
}

/// A flush probes one file per lower level for each operand-only key. Keys are visited in
/// sorted order, so the job reads each lower index once, not once per key.
#[test]
fn flush_reads_each_lower_index_once() {
    let reads: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let disk = fault_reads(SimDisk::new(11), usize::MAX, reads.clone());
    let mut opts = small();
    opts.cache_bytes = 256; // bounded cache: no index block stays cached
    let mut lsm = Lsm::open(Box::new(disk), opts).unwrap();
    for _ in 0..3 {
        for _ in 0..2 {
            let puts = (0..50).map(|i| Mutation::Put(key(2 * i), vec![1; 8]));
            lsm.write(puts.collect()).unwrap();
            lsm.start_flush().unwrap();
            lsm.run().unwrap();
        }
        assert!(lsm.start_l0());
        lsm.run().unwrap();
    }
    assert_eq!(lsm.levels.len(), 4, "three runs below L0");
    let indexes: usize = lsm.levels.runs.iter().map(|r| r.files.len()).sum();
    let puts = (0..49).map(|i| Mutation::Merge(key(2 * i + 1), vec![9; 8]));
    lsm.write(puts.collect()).unwrap();
    lsm.start_flush().unwrap();
    let before = reads.load(std::sync::atomic::Ordering::Relaxed);
    lsm.run().unwrap();
    let used = reads.load(std::sync::atomic::Ordering::Relaxed) - before;
    assert!(used <= indexes, "flush of 49 keys over {indexes} lower indexes did {used} reads");
}

/// Recovery must reject a missing live file before recreating anything or deleting orphans.
fn check_missing(disk: &SimDisk, name: &str) -> io::Result<()> {
    let d = disk.clone_state();
    d.size(name)?;
    d.remove(name)?;
    d.create("sst.orphan")?;
    d.sync_dir()?;
    d.crash();
    let before = d.list()?;
    let err = Lsm::open(Box::new(d.clone()), small()).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "missing {name}");
    assert_eq!(d.list()?, before, "recovery modified disk missing {name}");
    Ok(())
}

/// Repeated crashes between a freeze and its first install leave a chain of consecutive
/// WALs. Verify the intact chain first, then branch to lose each sealed predecessor.
fn interrupted_flushes(first: bool) -> io::Result<()> {
    for seed in 0..8 {
        let mut rng = Rng(seed + 3);
        let disk = SimDisk::new(rng.next());
        let mut want = BTreeMap::new();
        let freezes = usize::from(!first) + 1 + seed as usize;
        for i in 0..freezes {
            let mut lsm = Lsm::open(Box::new(disk.clone()), small())?;
            let v = vec![rng.next() as u8; 1 + rng.below(32)];
            want.insert(key(i), v.clone());
            lsm.write(vec![Mutation::Put(key(i), v)])?;
            lsm.start_flush()?;
            if first || (seed > 0 && rng.below(2) == 0) {
                lsm.write(vec![Mutation::Put(key(freezes), b"y".to_vec())])?;
                lsm.sync()?;
                want.insert(key(freezes), b"y".to_vec());
            }
            drop(lsm);
            disk.crash();
        }
        let intact = Lsm::open(Box::new(disk.clone_state()), small())?;
        assert_eq!(all(&intact), want, "seed {seed}");
        for id in if first { 0..1 } else { 1..freezes } {
            check_missing(&disk, &format!("wal.{id}"))?;
        }
    }
    Ok(())
}

#[test]
fn missing_middle_wal_before_manifest_is_error() -> io::Result<()> {
    interrupted_flushes(false)
}

#[test]
fn missing_first_wal_before_manifest_is_error() -> io::Result<()> {
    interrupted_flushes(true)
}

#[test]
fn missing_manifest_wal_is_error() -> io::Result<()> {
    let disk = SimDisk::new(3);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small())?;
    lsm.write(vec![Mutation::Put(key(0), b"x".to_vec())])?;
    lsm.settle()?;
    check_missing(&disk, &format!("wal.{}", lsm.wal_id))
}

#[test]
fn missing_manifest_sst_is_error() -> io::Result<()> {
    let disk = SimDisk::new(4);
    let mut lsm = Lsm::open(Box::new(disk.clone()), small())?;
    for i in 0..3 {
        lsm.write(vec![Mutation::Put(key(i), vec![i as u8; 64])])?;
        lsm.settle()?;
    }
    assert!(lsm.levels.len() > 1 && !lsm.levels.l0.is_empty());
    for (_, file) in lsm.levels.files() {
        check_missing(&disk, &file.name())?;
    }
    Ok(())
}

/// Forwards to a RealDisk and mirrors every op into a SimDisk (the POSIX crash model), checking
/// that real reads/sizes/listings match it, and snapshots the model at every durability point.
struct Rec {
    real: RealDisk,
    sim: SimDisk,
    snaps: std::sync::Arc<std::sync::Mutex<Vec<SimDisk>>>,
}

impl Rec {
    fn both<R: PartialEq + std::fmt::Debug>(
        &self,
        snap: bool,
        f: impl Fn(&dyn Disk) -> io::Result<R>,
    ) -> io::Result<R> {
        let (r, s) = (f(&self.real), f(&self.sim));
        assert_eq!(r.as_ref().ok(), s.as_ref().ok(), "real disk diverges from model");
        if snap {
            self.snaps.lock().unwrap().push(self.sim.snapshot_and_advance());
        }
        r
    }
}

impl Disk for Rec {
    fn create(&self, n: &str) -> io::Result<()> {
        self.both(true, |d| d.create(n))
    }
    fn read_at(&self, n: &str, off: u64, len: usize) -> io::Result<Vec<u8>> {
        self.both(false, |d| d.read_at(n, off, len))
    }
    fn size(&self, n: &str) -> io::Result<u64> {
        self.both(false, |d| d.size(n))
    }
    fn write_at(&self, n: &str, off: u64, data: &[u8]) -> io::Result<()> {
        self.both(off.is_multiple_of(3), |d| d.write_at(n, off, data))
    }
    fn truncate(&self, n: &str, len: u64) -> io::Result<()> {
        self.both(true, |d| d.truncate(n, len))
    }
    fn sync(&self, n: &str) -> io::Result<()> {
        self.both(true, |d| d.sync(n))
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.both(true, |d| d.rename(from, to))
    }
    fn remove(&self, n: &str) -> io::Result<()> {
        self.both(true, |d| d.remove(n))
    }
    fn list(&self) -> io::Result<Vec<String>> {
        self.both(false, |d| d.list())
    }
    fn sync_dir(&self) -> io::Result<()> {
        self.both(true, |d| d.sync_dir())
    }
}

/// Reopen a nonempty WAL, append through background freezes and compaction, then
/// sync a lazy tail before closing. Check file growth including both seals.
#[test]
fn real_wal_writes_across_restarts() -> io::Result<()> {
    let root = std::env::temp_dir().join(format!("tenon-wal-{}", std::process::id()));
    std::fs::create_dir(&root)?;
    let open = || Lsm::open(Box::new(RealDisk::new(&root)?), small());
    let mut l = open()?;
    let mut history = Vec::new();
    for round in 0..3 {
        l.background("wal-test")?;
        l.retain = l.cur_wal();
        let initial = l.wal_size(l.retain);
        let log = [(key(1), vec![round])];
        l.write_split(vec![Mutation::Put(key(0), vec![round; 64])], &log, vec![])?;
        let mut appended = l.wal.pending();
        l.sync()?;
        assert_eq!(l.wal_size(l.retain), initial + appended as u64);
        l.maintain()?;
        l.run()?;
        l.write_lazy(vec![Mutation::Delete(key(0))], vec![])?;
        appended += l.wal.pending();
        l.settle()?;
        assert!(l.clock > 0);
        l.write_lazy(vec![Mutation::Merge(key(2), vec![round])], vec![])?;
        appended += l.wal.pending();
        l.sync()?;
        let bytes: u64 =
            l.disk.list()?.iter().filter_map(|n| wal_num(n)).map(|id| l.wal_size(id)).sum();
        assert_eq!(bytes - initial, appended as u64 + 2 * 8);
        assert_eq!(l.wal_bytes, bytes - initial);
        let oldest = l.retain;
        let held = bytes - l.wal_size(l.cur_wal());
        assert_eq!(l.held_bytes(oldest), held);
        drop(l);
        l = open()?;
        assert_eq!(l.held_bytes(oldest), held);
        assert_eq!(l.get(&key(0))?, None);
        history.push(round);
        assert_eq!(l.get(&key(2))?, Some(history.clone()));
        let recovered: Vec<_> = l.take_log(|_| true)?.into_iter().flat_map(|(_, v)| v).collect();
        assert_eq!(recovered, log);
    }
    drop(l);
    std::fs::remove_dir_all(root)
}

/// Recover each distinct crash image on RealDisk. Even byte-identical images can have
/// different allowed prefixes, so check the recovered state at every snapshot.
#[test]
fn real_disk_crash_consistency() {
    let root = std::env::temp_dir().join(format!("tenon-rdisk-{}", std::process::id()));
    let seeds = crate::sim::seeds(8);
    assert!(!seeds.is_empty(), "empty real disk crash seed range: {seeds:?}");
    // Keep the live durability workload on the normal test filesystem. The model already
    // decided which bytes survived; use tmpfs where available for disposable recovery inputs.
    // Lsm::open syncs every file, otherwise tens of thousands of serial device flushes.
    let scratch =
        std::path::Path::new("/dev/shm").join(format!("tenon-recovery-{}", std::process::id()));
    let images = if std::fs::create_dir(&scratch).is_ok() { &scratch } else { &root };
    for seed in seeds {
        let _ = std::fs::remove_dir_all(&root);
        let snaps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (real, sim) = (RealDisk::new(root.join("live")).unwrap(), SimDisk::new(seed));
        let rec = Rec { real, sim, snaps: snaps.clone() };
        let mut lsm = Lsm::open(Box::new(rec), small()).unwrap();
        let (mut rng, mut model) = (Rng(seed * 7919 + 1), BTreeMap::new());
        let (mut versions, mut acks) = (vec![model.clone()], vec![(0, 0)]);
        let mut issued = vec![0; snaps.lock().unwrap().len()];
        for step in 0..150 {
            let k = key(rng.below(20));
            let v = vec![b'A' + rng.below(26) as u8; 1 + rng.below(6)];
            model.insert(k.clone(), v.clone());
            lsm.write(vec![Mutation::Put(k, v)]).unwrap();
            versions.push(model.clone());
            if rng.below(3) == 0 {
                lsm.sync().unwrap();
                acks.push((snaps.lock().unwrap().len(), versions.len() - 1));
            }
            if step % 2 == 0 {
                lsm.maintain().unwrap();
            }
            issued.resize(snaps.lock().unwrap().len(), versions.len() - 1);
        }
        drop(lsm);
        let mut recovered = BTreeMap::new();
        for (i, snap) in snaps.lock().unwrap().iter().enumerate() {
            let durable = acks.iter().rev().find(|a| a.0 <= i).unwrap().1;
            snap.crash();
            let mut image = Vec::new();
            for n in snap.list().unwrap() {
                let len = snap.size(&n).unwrap() as usize;
                let bytes = snap.read_at(&n, 0, len).unwrap();
                image.push((n, bytes));
            }
            let state = recovered.entry(image).or_insert_with_key(|files| {
                let dir = images.join(format!("img{i}"));
                // The fixture directory itself needn't survive a crash.
                std::fs::create_dir(&dir).unwrap();
                let real = RealDisk::new(&dir).unwrap();
                for (n, bytes) in files {
                    real.create(n).unwrap();
                    real.write_at(n, 0, bytes).unwrap();
                }
                let lsm = Lsm::open(Box::new(real), small())
                    .unwrap_or_else(|e| panic!("seed {seed} image {i}: {e}"));
                let state = all(&lsm);
                drop(lsm);
                std::fs::remove_dir_all(&dir).unwrap();
                state
            });
            assert!(
                versions[durable..=issued[i]].contains(state),
                "seed {seed} image {i}: expected prefix {durable}..={}",
                issued[i]
            );
        }
        eprintln!("seed {seed}: {} snapshots, {} distinct images", issued.len(), recovered.len());
        assert!(recovered.len() > 400, "seed {seed}: too few distinct crash images");
    }
    if images == &scratch {
        std::fs::remove_dir(&scratch).unwrap();
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A manifest naming one empty L0 SST with `id` (and no WAL, so the caller adds it).
fn manifest_with_sst_id(id: u64) -> Vec<u8> {
    let mut body = b"TNM3".to_vec();
    put_u64(&mut body, 0); // wal id
    put_u64(&mut body, 0); // clock
    body.push(0); // no runs below L0
    body.push(0); // L0
    put_u64(&mut body, id);
    put_u64(&mut body, 0); // index off
    put_u32(&mut body, 0); // index len
    put_bytes(&mut body, b""); // min
    put_bytes(&mut body, b""); // max
    let mut manifest = body.clone();
    put_u32(&mut manifest, crc32c::crc32c(&body));
    manifest
}

#[test]
fn manifest_open_checks_crc_and_id_bounds() {
    for id in [0, MAX_ID, MAX_ID + 1, u64::MAX] {
        let mut manifest = manifest_with_sst_id(id);
        for corrupt in [false, true] {
            if corrupt {
                *manifest.last_mut().unwrap() ^= 1;
            }
            let disk = SimDisk::new(1);
            disk.create(MANIFEST).unwrap();
            disk.create("wal.0").unwrap();
            disk.create(&format!("sst.{id}")).unwrap();
            disk.write_at(MANIFEST, 0, &manifest).unwrap();
            assert_eq!(
                Lsm::open(Box::new(disk), small()).is_ok(),
                !corrupt && id <= MAX_ID,
                "id={id}, corrupt={corrupt}"
            );
        }
    }
}

/// Every life of a node killed before its log puts reach the freeze threshold still counts
/// the WAL it replayed, so the WAL rotates and stays bounded.
#[test]
fn wal_bounded_across_crashes() {
    for b in [0, 128] {
        crate::repl::BUG.with(|x| x.set(b));
        let disk = SimDisk::new(2);
        for _ in 0..50 {
            let mut opts = small();
            opts.memtable_bytes = 1024;
            let mut lsm = Lsm::open(Box::new(disk.clone()), opts).unwrap();
            let log = [(b"l".to_vec(), vec![0; 100])];
            lsm.write_split(vec![Mutation::Put(b"m".to_vec(), vec![1])], &log, vec![]).unwrap();
            lsm.sync().unwrap();
            lsm.maintain().unwrap();
            disk.crash();
        }
        let wals = disk.list().unwrap().into_iter().filter(|n| wal_num(n).is_some());
        let bytes: u64 = wals.map(|n| disk.size(&n).unwrap()).sum();
        assert_eq!(bytes <= 2048, b == 0, "bug {b}: {bytes} WAL bytes");
    }
    crate::repl::BUG.with(|x| x.set(0));
}

#[test]
fn idle_maintenance_reclaims_released_wals() -> io::Result<()> {
    let disk = SimDisk::new(17);
    let mut l = Lsm::open(Box::new(disk.clone()), small())?;
    l.retain = 0;
    for i in 0..12 {
        l.write_split(vec![Mutation::Put(key(0), vec![i])], &[(vec![i], vec![i])], vec![])?;
        l.settle()?;
    }
    let pinned = *l.wal_offsets.keys().rev().nth(1).unwrap();
    l.retain = pinned;
    l.maintain()?;
    assert_eq!(l.wal_offsets.len(), 2);
    assert_eq!(disk.list()?.iter().filter_map(|n| wal_num(n)).count(), 2);
    drop(l);

    let mut l = Lsm::open(Box::new(disk), small())?;
    l.maintain()?; // Recovery has not consumed the sealed logs yet.
    let logs = l.take_log(|_| true)?;
    assert_eq!(logs[0], (pinned, vec![(vec![11], vec![11])]));
    l.retain = l.cur_wal();
    l.maintain()?;
    assert_eq!(l.installs, 0);
    assert_eq!(l.wal_size(pinned), 0);
    assert_eq!(l.wal_offsets.len(), 1);
    assert_eq!(l.get(&key(0))?, Some(vec![11]));
    Ok(())
}

#[test]
fn clock_period_properties() {
    assert_eq!(clock_period(0), 2);
    assert_eq!(clock_period(1), 2);
    assert_eq!(clock_period(4), 2);
    assert_eq!(clock_period(5), 8);
    assert_eq!(clock_period(16), 8);
    assert_eq!(clock_period(17), 32);
    let mut samples = Vec::new();
    for shift in 0..64 {
        for delta in [0u64, 1, 3, 7] {
            samples.push((1u64 << shift).saturating_add(delta));
        }
    }
    samples.push(u64::MAX);
    samples.sort_unstable();
    samples.dedup();
    let mut prev = 0u64;
    for s in samples {
        let p = clock_period(s);
        assert!(p >= prev, "not monotonic at s={s}: {p} < {prev}");
        assert!(p.is_power_of_two());
        // For F=4, R=2: s/2 <= period(s) <= 2*s (clamped at 2^63 near u64::MAX).
        assert!(p >= s / 2);
        if s <= (1u64 << 62) {
            assert!(p <= s.saturating_mul(2));
        }
        prev = p;
    }
    assert_eq!(clock_period(u64::MAX), 1u64 << 63);
}

/// Table shrinkage recovery (Clock compaction bound): deleting 95% of a large table and
/// churning the remaining 5% must eventually merge the oldest run and reclaim both the dead
/// values and their tombstones.
#[test]
fn shrinkage_reclaims_space_and_deletes() {
    let mut opts = small();
    opts.memtable_bytes = 512;
    opts.sst_bytes = 1024;
    let mut lsm = Lsm::open(Box::new(SimDisk::new(42)), opts).unwrap();

    let total = 2000usize;
    let live = 100usize;
    for i in 0..total {
        lsm.write(vec![Mutation::Put(key(i), vec![(i % 251) as u8; 40])]).unwrap();
        lsm.maintain().unwrap();
    }
    lsm.settle().unwrap();
    let peak_bytes: u64 = lsm.levels.files().map(|(_, m)| m.index_off).sum();
    assert!(peak_bytes > 20_000, "peak_bytes={peak_bytes}");

    // Delete 95% of keys.
    for i in live..total {
        lsm.write(vec![Mutation::Delete(key(i))]).unwrap();
        lsm.maintain().unwrap();
    }
    // Churn the remaining 5% live keys until ~3x peak bytes have flowed through L0.
    let mut round = 0u8;
    while lsm.clock < peak_bytes * 6 && round < 200 {
        round = round.wrapping_add(1);
        for i in 0..live {
            lsm.write(vec![Mutation::Put(key(i), vec![round; 40])]).unwrap();
            lsm.maintain().unwrap();
        }
    }
    lsm.settle().unwrap();

    let final_bytes: u64 = lsm.levels.files().map(|(_, m)| m.index_off).sum();
    assert!(
        final_bytes < peak_bytes / 4,
        "space was not reclaimed: peak={peak_bytes}, final={final_bytes}"
    );
    // Zero deleted keys or tombstones may remain in any SST.
    let mut m = Merge::new(
        &*lsm.disk,
        &lsm.cache,
        b"",
        None,
        Vec::new(),
        sources(&lsm.levels.l0, &lsm.levels.runs),
    );
    let mut sst_keys = 0usize;
    while let Some((k, chain)) = m.next().unwrap() {
        assert!(fold(&lsm.opts, &k, chain).is_some(), "stale tombstone left on disk for {k:?}");
        sst_keys += 1;
    }
    assert_eq!(sst_keys, live);
    for i in 0..live {
        assert_eq!(lsm.get(&key(i)).unwrap(), Some(vec![round; 40]));
    }
    for i in live..total {
        assert_eq!(lsm.get(&key(i)).unwrap(), None);
    }
}

/// MVCC / filter lag recovery: old permanent values (`filter == true`) shadowed by newer
/// filtered-out tombstones (`filter == false`) in `levels[last]` must be reclaimed once
/// writes advance the clock, unlike isolated single-SST rewrites which drop 0%.
#[test]
fn mvcc_shadowed_full_values_are_reclaimed() {
    let mut opts = small();
    opts.memtable_bytes = 512;
    opts.sst_bytes = 1024;
    let mut lsm = Lsm::open(Box::new(SimDisk::new(77)), opts).unwrap();

    let total = 1500usize;
    let live = 80usize;
    // Write permanent values (first byte != MARK so `filter` always returns true).
    for i in 0..total {
        lsm.write(vec![Mutation::Put(key(i), vec![1u8; 40])]).unwrap();
        lsm.maintain().unwrap();
    }
    lsm.settle().unwrap();
    let peak_bytes: u64 = lsm.levels.files().map(|(_, m)| m.index_off).sum();

    // Shadow 95% of keys with filterable MVCC tombstones at rev=5 and advance horizon.
    for i in live..total {
        lsm.write(vec![Mutation::Put(key(i), vec![MARK, 5])]).unwrap();
        lsm.maintain().unwrap();
    }
    lsm.set_horizon(10);

    // Churn only the live keys.
    let mut round = 2u8;
    while lsm.clock < peak_bytes * 6 && round < 200 {
        round = round.wrapping_add(1);
        if round == MARK {
            round += 1;
        }
        for i in 0..live {
            lsm.write(vec![Mutation::Put(key(i), vec![round; 40])]).unwrap();
            lsm.maintain().unwrap();
        }
    }
    lsm.settle().unwrap();

    let final_bytes: u64 = lsm.levels.files().map(|(_, m)| m.index_off).sum();
    assert!(
        final_bytes < peak_bytes / 4,
        "shadowed full values were not reclaimed: peak={peak_bytes}, final={final_bytes}"
    );
    let mut m = Merge::new(
        &*lsm.disk,
        &lsm.cache,
        b"",
        None,
        Vec::new(),
        sources(&lsm.levels.l0, &lsm.levels.runs),
    );
    let mut sst_keys = 0usize;
    while let Some((k, chain)) = m.next().unwrap() {
        let v = fold(&lsm.opts, &k, chain).expect("tombstone left on disk");
        assert!((lsm.opts.filter)(&k, &v, lsm.horizon()), "filtered value left on disk");
        sst_keys += 1;
    }
    assert_eq!(sst_keys, live);
}

/// TNM3 manifests persist exact `clock` and `run_clocks` across reopen, and corrupt TNM3 clock
/// metadata is rejected.
#[test]
fn manifest_v3_roundtrip() {
    let disk = SimDisk::new(9);
    let mut opts = small();
    opts.memtable_bytes = 256;
    let (saved_clock, saved_run_clocks) = {
        let mut lsm = Lsm::open(Box::new(disk.clone()), opts.clone()).unwrap();
        for i in 0..400 {
            lsm.write(vec![Mutation::Put(key(i), vec![i as u8; 20])]).unwrap();
            lsm.maintain().unwrap();
        }
        lsm.settle().unwrap();
        assert!(lsm.clock > 0);
        assert!(!lsm.levels.runs.is_empty());
        (lsm.clock, lsm.levels.runs.iter().map(|r| r.clock).collect::<Vec<_>>())
    };
    let lsm = Lsm::open(Box::new(disk), opts).unwrap();
    assert_eq!(lsm.clock, saved_clock);
    assert_eq!(lsm.levels.runs.iter().map(|r| r.clock).collect::<Vec<_>>(), saved_run_clocks);
    drop(lsm);

    // Corrupt TNM3: run_clock > clock must be rejected.
    let mut bad = b"TNM3".to_vec();
    put_u64(&mut bad, 0); // wal_id
    put_u64(&mut bad, 100); // clock
    bad.push(1); // 1 run
    put_u64(&mut bad, 101); // run_clock > clock!
    bad.push(1);
    put_u64(&mut bad, 1);
    put_u64(&mut bad, 50);
    put_u32(&mut bad, 10);
    put_bytes(&mut bad, b"a");
    put_bytes(&mut bad, b"z");
    let crc = crc32c::crc32c(&bad);
    put_u32(&mut bad, crc);
    assert!(decode_manifest(&bad).is_none());

    // Corrupt TNM3: non-monotonic run_clocks (newer < older) must be rejected.
    let mut bad2 = b"TNM3".to_vec();
    put_u64(&mut bad2, 0); // wal_id
    put_u64(&mut bad2, 200); // clock
    bad2.push(2); // 2 runs
    put_u64(&mut bad2, 100); // newer run clock
    put_u64(&mut bad2, 150); // older run clock > newer!
    for lvl in [1u8, 2u8] {
        bad2.push(lvl);
        put_u64(&mut bad2, lvl as u64);
        put_u64(&mut bad2, 50);
        put_u32(&mut bad2, 10);
        put_bytes(&mut bad2, b"a");
        put_bytes(&mut bad2, b"z");
    }
    let crc = crc32c::crc32c(&bad2);
    put_u32(&mut bad2, crc);
    assert!(decode_manifest(&bad2).is_none());
}
