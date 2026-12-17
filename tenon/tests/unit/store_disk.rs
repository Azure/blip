impl SimDisk {
    /// Independent deep copy (for branching crash scenarios).
    pub fn clone_state(&self) -> SimDisk {
        let state = Arc::new(Mutex::new(self.state.lock().unwrap().clone()));
        SimDisk { state }
    }

    /// Branch at the current RNG position, then advance the live disk one draw for the
    /// next snapshot. With injection off, ordinary disk calls don't consume draws.
    pub fn snapshot_and_advance(&self) -> SimDisk {
        let snap = self.clone_state();
        let mut state = self.state.lock().unwrap();
        state.rng = state.rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        snap
    }

    /// Make `permille` of later calls (all but size/list) fail (EIO, no effect). With
    /// `gate` a failed sync also drops the file's unsynced data (fsyncgate), so a later successful
    /// sync cannot make it durable.
    pub fn fail(&self, permille: u64, gate: bool) {
        self.state.lock().unwrap().fail = (permille, gate);
    }
}

/// The kind of operation a [`Hooked`] hook is about to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskOp {
    Read,
    Size,
    List,
    Sync,
    Mutate,
}

/// A test hook run before each disk operation; `forked` marks a handle from [`Disk::fork`].
pub trait Hook: Fn(DiskOp, bool) -> io::Result<()> + Clone + Send + 'static {}

impl<F> Hook for F where F: Fn(DiskOp, bool) -> io::Result<()> + Clone + Send + 'static {}

/// A [`SimDisk`] with a hook run before every operation, for fault-injection tests:
/// `(sim, hook, shared, forked)`. `shared` makes `fork` hand out handles on the same files with
/// the same hook (marked `forked`); otherwise `fork` keeps the default `None`.
#[derive(Clone)]
pub struct Hooked<H>(SimDisk, H, bool, bool);

impl<H: Hook> Hooked<H> {
    pub fn new(sim: SimDisk, hook: H) -> Self {
        Self(sim, hook, false, false)
    }

    /// A disk whose `fork`s share the same files and hook (background-thread handles).
    pub fn shared(sim: SimDisk, hook: H) -> Self {
        Self(sim, hook, true, false)
    }
}

macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $op:expr),* $(,)?) => {
        $(
            fn $name(&self, $($arg: $ty),*) -> io::Result<$ret> {
                (self.1)($op, self.3)?;
                self.0.$name($($arg),*)
            }
        )*
    };
}

impl<H: Hook> Disk for Hooked<H> {
    forward! {
        create(name: &str) -> () => DiskOp::Mutate,
        read_at(name: &str, off: u64, len: usize) -> Vec<u8> => DiskOp::Read,
        size(name: &str) -> u64 => DiskOp::Size,
        write_at(name: &str, off: u64, data: &[u8]) -> () => DiskOp::Mutate,
        truncate(name: &str, len: u64) -> () => DiskOp::Mutate,
        sync(name: &str) -> () => DiskOp::Sync,
        rename(from: &str, to: &str) -> () => DiskOp::Mutate,
        remove(name: &str) -> () => DiskOp::Mutate,
        list() -> Vec<String> => DiskOp::List,
        sync_dir() -> () => DiskOp::Mutate,
    }

    fn fork(&self) -> Option<Box<dyn Disk>> {
        if !self.2 {
            return None;
        }
        Some(Box::new(Self(self.0.clone(), self.1.clone(), true, true)))
    }
}

mod tests {
    use super::*;

    fn exists(disk: &SimDisk, name: &str) -> bool {
        disk.list().unwrap().iter().any(|n| n == name)
    }

    #[test]
    fn crash_cuts() {
        let disk = SimDisk::new(3);
        for name in ["a", "b", "c", "d"] {
            disk.create(name).unwrap();
            disk.write_at(name, 0, b"durable").unwrap();
            disk.sync(name).unwrap();
        }
        disk.sync_dir().unwrap();
        for name in ["a", "b"] {
            disk.write_at(name, 2, b"XXX").unwrap();
            disk.write_at(name, 0, b"YYY").unwrap();
            assert_eq!(disk.read_at(name, 0, 7).unwrap(), b"YYYXXle");
            disk.write_at(name, 7, b"0123456789").unwrap();
        }
        disk.create("new").unwrap();
        disk.rename("d", "moved").unwrap();
        disk.remove("c").unwrap();
        // Explore independent directory changes and every cut through overlapping writes and EOF.
        for mask in 0..8 {
            for tail in 0..2 {
                for keep in 0..=17 {
                    let copy = disk.clone_state();
                    let mut choices = [mask & 1, mask >> 1 & 1, mask >> 2, tail, keep].into_iter();
                    copy.crash_with(&mut |_| Some(choices.next().unwrap()));
                    assert_eq!(exists(&copy, "new"), mask & 1 != 0);
                    assert_eq!(exists(&copy, "d"), mask & 2 == 0);
                    assert_eq!(exists(&copy, "moved"), mask & 2 != 0);
                    assert_eq!(exists(&copy, "c"), mask & 4 == 0);
                    for (i, name) in ["a", "b"].into_iter().enumerate() {
                        let cut = if tail == i { keep } else { 0 };
                        let mut expected = b"YYYXXle0123456789"[..cut].to_vec();
                        expected.extend_from_slice(&b"durable"[cut.min(7)..]);
                        assert_eq!(copy.size(name).unwrap(), expected.len() as u64);
                        assert_eq!(copy.read_at(name, 0, expected.len()).unwrap(), expected);
                    }
                }
            }
        }
        disk.sync_dir().unwrap();
        disk.crash();
        assert!(!exists(&disk, "c") && exists(&disk, "moved") && exists(&disk, "new"));
        // Roll back repeated replacements to the oldest durable version.
        for v in [b"v2", b"v3"] {
            disk.create("moved").unwrap();
            disk.write_at("moved", 0, v).unwrap();
            disk.sync("moved").unwrap();
            disk.remove("moved").unwrap();
        }
        disk.crash_with(&mut |_| Some(0));
        assert_eq!(disk.read_at("moved", 0, 7).unwrap(), b"durable");
    }

    #[test]
    fn fsyncgate_failed_sync_loses_unsynced_data() {
        for gate in [false, true] {
            let disk = SimDisk::new(9);
            disk.create("a").unwrap();
            disk.write_at("a", 0, b"ok").unwrap();
            disk.sync("a").unwrap();
            disk.sync_dir().unwrap();
            disk.write_at("a", 2, b"lost").unwrap();
            disk.fail(1000, gate);
            assert!(disk.sync("a").is_err() && disk.sync_dir().is_err());
            assert!(disk.write_at("a", 0, b"x").is_err() && disk.rename("a", "b").is_err());
            assert!(disk.read_at("a", 0, 1).is_err() && disk.truncate("a", 0).is_err());
            assert!(disk.create("b").is_err() && disk.remove("a").is_err());
            disk.fail(0, false);
            disk.sync("a").unwrap();
            disk.crash();
            assert_eq!(disk.size("a").unwrap(), if gate { 2 } else { 6 });
        }
    }

    #[test]
    fn real_disk_bounds_open_files() {
        let dir = std::env::temp_dir().join(format!("tenon-files-{}", std::process::id()));
        let disk = RealDisk::new(&dir).unwrap();
        disk.create("pending").unwrap();
        for i in 0..256 {
            let name = format!("sst.{i}");
            disk.create(&name).unwrap();
            disk.write_at(&name, 0, &[i as u8]).unwrap();
            disk.sync(&name).unwrap();
        }
        assert!(disk.files.borrow().len() <= OPEN_FILES);
        for i in 0..256 {
            assert_eq!(disk.read_at(&format!("sst.{i}"), 0, 1).unwrap(), [i as u8]);
        }
        assert!(disk.files.borrow().len() <= OPEN_FILES);
        assert!(disk.files.borrow().contains_key("pending"));
        drop(disk);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn real_disk_lock_is_exclusive_until_drop() {
        let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
        let dir = std::env::temp_dir().join(format!("tenon-disk-lock-{}", unique.as_nanos()));
        let _ = std::fs::remove_dir_all(&dir);
        let disk = RealDisk::new(&dir).unwrap();
        let err = match RealDisk::new(&dir) {
            Err(e) => e,
            Ok(_) => panic!("a second RealDisk opened the same directory"),
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(err.to_string().contains("another tenon process"));
        drop(disk);
        drop(RealDisk::new(&dir).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
