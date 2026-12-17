use super::*;

#[test]
fn single_volume_cannot_race_a_layout_being_created() {
    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    fs::create_dir(&tmp).unwrap();
    let lock = File::open(&tmp).unwrap();
    lock.try_lock().unwrap();
    assert!(pin(std::slice::from_ref(&tmp), 2, 1).is_err());
    assert!(!tmp.join("cores").exists());
    fs::remove_dir(tmp).unwrap();
}

#[test]
fn finish_releases_the_layout_even_with_a_retained_file_description() {
    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    let dirs = [tmp.join("a"), tmp.join("b")];
    for fail in [true, false] {
        let layout = pin(&dirs, 2, 1).unwrap();
        let retained: Vec<_> = layout.locks.iter().map(|l| l.0.try_clone().unwrap()).collect();
        let other = dirs.each_ref().map(|d| File::open(d).unwrap());
        assert!(other.iter().all(|f| f.try_lock().is_err()));
        if fail {
            // Fail publication after both root locks are held.
            let marker = dirs[0].join("cores.tmp");
            fs::create_dir(&marker).unwrap();
            assert!(layout.finish().is_err());
            fs::remove_dir(marker).unwrap();
        } else {
            layout.finish().unwrap();
        }
        for f in other {
            f.try_lock().unwrap();
            f.unlock().unwrap();
        }
        drop(retained);
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn interrupted_marker_install_requires_the_original_staged_volumes() {
    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    let dirs = ["a", "b", "c"].map(|d| tmp.join(d));
    let start = || pin(&dirs, 4, 2);
    start().unwrap();
    let markers = dirs.each_ref().map(|d| fs::read(d.join("cores")).unwrap());
    for n in [1, 2] {
        // Interrupted after publishing the first n markers, before creating any core.
        for d in &dirs[n..] {
            fs::rename(d.join("cores"), d.join("cores.tmp")).unwrap();
        }
        let last = dirs[2].join("cores.tmp");
        fs::remove_file(&last).unwrap();
        assert!(start().is_err());
        fs::write(&last, &markers[1]).unwrap();
        assert!(start().is_err());
        fs::write(&last, &markers[2]).unwrap();
        let id = dirs[0].join("id");
        fs::write(&id, "1").unwrap();
        assert!(start().is_err());
        assert!(!dirs[n].join("cores").exists());
        fs::remove_file(id).unwrap();
        assert!(!start().unwrap().initialized_set());
        assert_eq!(dirs.each_ref().map(|d| fs::read(d.join("cores")).unwrap()), markers);
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn initializing_set_cannot_have_a_persisted_coordinator() {
    use crate::repl::register::Acceptor;

    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    let dirs = ["a", "b", "c"].map(|d| tmp.join(d));
    let start = || pin(&dirs, 3, 2);
    start().unwrap();
    for (k, d) in dirs.iter().enumerate() {
        drop(crate::store::RealDisk::new(d.join(format!("core-{k}"))).unwrap());
    }
    let coord = dirs[0].join("coordinator-1");
    fs::create_dir(&coord).unwrap();
    let vote = Acceptor { promise: (7, 1, 3), ..Acceptor::voter() };
    crate::coordinator::persist(&coord, &vote, &mut None).unwrap();
    assert!(start().is_err());
    fs::write(dirs[0].join("id"), "1").unwrap();
    assert!(start().is_err());
    assert_eq!(crate::coordinator::load(&coord).unwrap(), Some(vote));
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn interrupted_start_can_leave_locks_but_not_data_before_id() {
    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    let dirs = [tmp.join("a"), tmp.join("b")];
    let start = || pin(&dirs, 2, 1);
    start().unwrap();
    let a = dirs[0].join("core-0");
    let b = dirs[1].join("core-1");
    drop(crate::store::RealDisk::new(&a).unwrap());
    start().unwrap();
    drop(crate::store::RealDisk::new(&b).unwrap());
    fs::write(b.join("wal.0"), b"data").unwrap();
    assert!(start().is_err());
    fs::write(dirs[0].join("id"), "1").unwrap();
    start().unwrap();
    fs::remove_dir_all(&a).unwrap();
    assert!(start().is_err());
    std::os::unix::fs::symlink(&b, &a).unwrap();
    assert!(start().is_err());
    fs::remove_dir_all(tmp).unwrap();
}

#[tokio::test]
async fn striped_cores_can_be_empty_only_during_first_boot() {
    use crate::node::{Config, Store};
    use crate::store::{Lsm, Options, RealDisk};

    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    let dirs = ["a", "b", "c"].map(|d| tmp.join(d));
    let core = |k: usize| dirs[k % 3].join(format!("core-{k}"));
    let start = || {
        let cfg = Config {
            id: 1,
            data: dirs.to_vec(),
            retention: std::time::Duration::from_secs(3600),
            cores: 4,
            coords: vec![],
            disks: vec![],
        };
        Store::start_cells(cfg, None, 2, Some(2))
    };

    // Interrupted after pinning id: a synced nonce, a torn record, an
    // empty WAL and a LOCK alone. No router or core has served yet.
    {
        let _layout = pin(&dirs, 4, 2).unwrap();
        let disks = [0, 1, 2, 3].map(|k| RealDisk::new(core(k)).unwrap());
        crate::coordinator::pin_id(&dirs[0], "id", 1).unwrap();
        let [a, ..] = disks;
        let mut lsm = Lsm::open(Box::new(a), Options::new(obj::merge, obj::filter)).unwrap();
        lsm.cells(2);
        crate::repl::host::data_nonce(&mut lsm).unwrap();
        fs::write(core(1).join("wal.0"), b"torn").unwrap();
        fs::write(core(2).join("wal.0"), []).unwrap();
    }
    for store in start().unwrap() {
        store.shutdown().await;
    }

    // An installed flush can legitimately leave only an empty newest WAL.
    {
        let mut opts = Options::new(obj::merge, obj::filter);
        opts.memtable_bytes = 1;
        let mut lsm = Lsm::open(Box::new(RealDisk::new(core(3)).unwrap()), opts).unwrap();
        lsm.cells(2);
        lsm.maintain().unwrap();
        lsm.barrier().unwrap();
        assert!(!core(3).join("wal.0").exists());
        assert_eq!(lsm.wal_size(lsm.cur_wal()), 0);
    }
    for store in start().unwrap() {
        store.shutdown().await;
    }

    let wal = core(2).join("wal.0");
    let reject = || {
        let e = start().err().expect("accepted a lost core").to_string();
        assert!(e.contains("core 2"), "{e}");
    };
    fs::remove_file(&wal).unwrap();
    reject();
    assert!(!wal.exists());
    fs::remove_file(core(2).join("LOCK")).unwrap();
    reject();
    assert_eq!(fs::read_dir(core(2)).unwrap().count(), 0);
    fs::write(&wal, []).unwrap();
    reject();
    assert_eq!(fs::metadata(&wal).unwrap().len(), 0);
    fs::write(&wal, b"torn").unwrap();
    reject();
    reject(); // A failed restart must not have minted a replacement nonce.
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn a_volume_belongs_to_one_set_and_position() {
    let tmp = std::env::temp_dir().join(format!("tenon-layout-{}", obj::rand64()));
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|p| tmp.join(p));
    let pair = |x: &PathBuf, y: &PathBuf| pin(&[x.clone(), y.clone()], 4, 3);
    assert!(pair(&a, &a).is_err());
    pair(&a, &b).unwrap();
    pair(&c, &d).unwrap();
    assert!(pair(&b, &a).is_err());
    assert!(pair(&a, &d).is_err());
    assert!(pin(std::slice::from_ref(&a), 4, 3).is_err());
    assert!(pair(&a, &tmp.join("replacement")).is_err());
    assert!(pair(&tmp.join("replacement"), &b).is_err());
    assert!(!tmp.join("replacement/cores").exists());
    pair(&a, &b).unwrap();
    pair(&c, &d).unwrap();
    fs::remove_dir_all(tmp).unwrap();
}
