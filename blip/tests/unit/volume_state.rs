use super::*;
use std::fs;

const NAME: &str = "volume-v";
const META: &str = "volume-v.clone";

fn device(id: u32, info: &str) -> Dev {
    Dev {
        id,
        pool: "pool".into(),
        gib: 1,
        key: "-".into(),
        info: info.into(),
        ..Dev::default()
    }
}

#[test]
fn fresh_and_local_publish_only_after_creation() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    for info in ["", "parent grandparent", "stripe:abc"] {
        let d = device(7, info);
        fs::write(dir.path().join("volume-v.new"), local_record(NAME, &d)).unwrap();
        assert_eq!(load(&thin, NAME).unwrap(), State::Fresh);
        assert_eq!(capture(&thin, NAME).unwrap(), None);
        thin.rename("volume-v.new", NAME).unwrap();
        assert_eq!(capture(&thin, NAME).unwrap(), Some(d));
        fs::rename(dir.path().join(NAME), dir.path().join("volume-other")).unwrap();
        assert!(capture(&thin, "volume-other").is_err());
    }
}

#[test]
fn interrupted_clone_requires_sealed_unpublished_destination() {
    for source in ["stripe-abc", "snapshot-abc", "zeros"] {
        let dir = tempfile::tempdir().unwrap();
        let reopen = || Thin::open(dir.path().into()).unwrap();
        let new = dir.path().join("volume-v.new");
        let meta = dir.path().join(META);
        let d = device(7, "");
        let c = device(8, source);
        fs::write(&new, preparing(NAME, &device(0, source))(&d)).unwrap();
        assert_eq!(load(&reopen(), NAME).unwrap(), State::Fresh);
        fs::write(&meta, device(8, "other").record()).unwrap();
        assert!(load(&reopen(), NAME).is_err());
        fs::write(&meta, c.record()).unwrap();
        // Crash after metadata allocation, then after sealing before rename.
        for phase in ["preparing", "copying"] {
            if phase == "copying" {
                fs::write(&new, seal(NAME, phase, &d, &fingerprint(&c))).unwrap();
            }
            assert_eq!(load(&reopen(), NAME).unwrap(), State::Preparing(d.clone()));
            assert_eq!(capture(&reopen(), NAME).unwrap(), None);
        }
        publish_clone(&reopen(), NAME).unwrap();
        assert_eq!(
            load(&reopen(), NAME).unwrap(),
            State::Copying(d.clone(), c.clone())
        );
        fs::remove_file(dir.path().join(NAME)).unwrap();
        assert!(load(&reopen(), NAME).is_err());
        for phase in ["flushed", "complete"] {
            fs::write(&new, seal(NAME, phase, &d, &fingerprint(&c))).unwrap();
            assert!(load(&reopen(), NAME).is_err());
        }
    }
}

#[test]
fn recovered_clone_cannot_activate_or_flush_a_replaced_bitmap() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let c = device(8, "snapshot-source");
    fs::write(
        dir.path().join("volume-v.new"),
        preparing(NAME, &device(0, &c.info))(&device(7, "parent:source")),
    )
    .unwrap();
    fs::write(dir.path().join(META), c.record()).unwrap();
    publish_clone(&thin, NAME).unwrap();
    let State::Copying(d, c) = load(&thin, NAME).unwrap() else {
        panic!("missing clone")
    };
    fs::write(dir.path().join(META), device(9, &c.info).record()).unwrap();
    assert_eq!(
        thin.activate_checked("meta", META, &c).unwrap_err(),
        "device volume-v.clone changed"
    );
    assert!(flushed(&thin, NAME, &d, &c).is_err());
    assert!(capture(&thin, NAME).is_err());
}

#[test]
fn restart_at_each_clone_boundary_with_record_loss() {
    let dir = tempfile::tempdir().unwrap();
    let reopen = || Thin::open(dir.path().into()).unwrap();
    let dst = dir.path().join(NAME);
    let meta = dir.path().join(META);
    let (d, c) = (device(7, "stripe:abc"), device(8, "stripe-abc"));
    fs::write(&dst, d.record()).unwrap();
    // A legacy rewrite with its metadata lost looks just like an instant fork.
    assert!(capture(&reopen(), NAME).is_err());
    fs::rename(&dst, dir.path().join("volume-v.new")).unwrap();
    fs::write(&meta, c.record()).unwrap();
    assert!(load(&reopen(), NAME).is_err());
    fs::write(
        dir.path().join("volume-v.new"),
        preparing(NAME, &device(0, &c.info))(&d),
    )
    .unwrap();
    publish_clone(&reopen(), NAME).unwrap();
    assert!(complete(&reopen(), NAME, &d, &c).is_err());
    for phase in 0..3 {
        if phase == 1 {
            flushed(&reopen(), NAME, &d, &c).unwrap();
        }
        if phase == 2 {
            complete(&reopen(), NAME, &d, &c).unwrap();
        }
        assert_eq!(capture(&reopen(), NAME).unwrap(), None);
        for path in [&dst, &meta] {
            let good = fs::read(path).unwrap();
            for cut in 0..good.len() {
                fs::write(path, &good[..cut]).unwrap();
                assert!(capture(&reopen(), NAME).is_err(), "{phase} {path:?} {cut}");
            }
            fs::write(path, device(9, "stripe-abc").record()).unwrap();
            assert!(load(&reopen(), NAME).is_err());
            fs::remove_file(path).unwrap();
            fs::create_dir(path).unwrap();
            assert!(load(&reopen(), NAME).is_err());
            fs::remove_dir(path).unwrap();
            if path == &meta && phase == 2 {
                assert_eq!(capture(&reopen(), NAME).unwrap(), Some(d.clone()));
            } else {
                assert!(capture(&reopen(), NAME).is_err());
            }
            fs::write(path, good).unwrap();
        }
    }
}
