use super::*;

#[test]
fn deletion_alone_cannot_retire_or_follow_a_reused_name() {
    let mut pool = DiskPool::default();
    pool.metadata.uid = "lost".into();
    pool.metadata.labels.insert(NODE.into(), "a".into());
    pool.metadata.finalizers.push(FINALIZER.into());
    pool.metadata.deletion_timestamp = "now".into();
    assert!(authorize(&pool, "a", "lost").is_err());
    pool.metadata
        .annotations
        .insert(CONFIRM.into(), "lost".into());
    authorize(&pool, "a", "lost").unwrap();
    assert!(authorize(&pool, "b", "lost").is_err());
    pool.metadata.uid = "replacement".into();
    assert!(authorize(&pool, "a", "lost").is_err());
    assert!(authorize(&pool, "a", "replacement").is_err());
    pool.metadata.uid = "lost".into();
    pool.metadata.deletion_timestamp.clear();
    assert!(authorize(&pool, "a", "lost").is_err());
}

#[test]
fn workers_mappings_and_writable_disks_fence_retirement() -> Result<()> {
    // A parallel fork can hold the worker's flock until exec, past drop(worker).
    if !crate::thin::tests::fake_dm() {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let worker = Thin::open(dir.into())?;
    worker.lock()?;
    let thin = Thin::open(dir.into())?;
    assert!(thin.lock().is_err());
    drop(worker);
    thin.lock()?;
    let map = format!(
        "export/{}-stripe-full.map",
        stripe::export_id("s", "a", "shard")
    );
    fs::create_dir(dir.join("export"))?;
    fs::write(dir.join(&map), "stale")?;
    fs::write(dir.join("snapshot-s-shard.ready"), [1; 10])?;
    let cache = crate::cache::id("s", "a");
    for name in [
        "snapshot-s-shard",
        "volume-v",
        "volume-v.clone",
        &format!("snapshot-{cache}.cache-data"),
        &format!("snapshot-{cache}.cache-meta"),
    ] {
        fs::write(dir.join(name), "lost 1 1 - - ")?;
    }
    fs::write(dir.join("volume-alive"), "other 1 1 - - ")?;
    let retire = |v, s, live| quarantine(&thin, "a", "lost", v, s, live);
    let v = HashSet::from(["v".into()]);
    let s = HashSet::from(["s".into()]);
    assert!(retire(&v, &s, "other\n  blip-cache").is_err());
    let none = HashSet::new();
    assert!(retire(&v, &none, "").is_err());
    assert!(retire(&none, &s, "").is_err());
    assert!(!dir.join("retired-lost").exists());
    fs::write(dir.join("snapshot-s-seed"), "lost 2 1 - - ")?;
    assert!(retire(&v, &s, "").is_err());
    fs::remove_file(dir.join("snapshot-s-seed"))?;
    retire(&v, &s, "")?;
    assert!(!dir.join(&map).exists());
    assert!(thin.devices("lost")?.is_empty());
    assert_eq!(thin.devices("other")?, ["volume-alive"]);
    assert_eq!(fs::read_dir(dir.join("retired-lost"))?.count(), 7);
    retire(&v, &s, "")?; // interrupted before finalizer removal
    fs::rename(dir.join("retired-lost"), dir.join("saved"))?;
    fs::create_dir(dir.join("retired-lost"))?;
    assert!(retire(&v, &s, "").is_err());
    fs::write(dir.join("retired-lost/volume-v"), "other 1 1 - - ")?;
    assert!(retire(&v, &s, "").is_err());
    Ok(())
}
