use super::*;

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn file(url: impl Into<String>, sha: &str) -> File {
    File {
        url: url.into(),
        sha256: sha.into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_misses_share_one_download_and_inode() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, cache) = (tmp.path(), tmp.path().join("cache"));
    let (a, b) = (root.join("a"), root.join("b"));
    let f = file("https://a/kernel", ABC);
    let mirror = file("https://b/kernel", &ABC.to_uppercase());
    let (send, wait) = tokio::sync::oneshot::channel();
    let mut first = std::pin::pin!(fetch_in(&f, &cache, &a, root, async |_, path| {
        fs::write(path, "abc").unwrap();
        wait.await.unwrap();
        Ok(())
    }));
    assert!(futures_util::poll!(&mut first).is_pending());
    let mut next = std::pin::pin!(fetch_in(&mirror, &cache, &b, root, async |_, _| panic!(
        "duplicate download"
    )));
    assert!(futures_util::poll!(&mut next).is_pending());
    assert!(!cache.join(&f.sha256).exists());
    // An unrelated key can finish while the first download is stalled.
    let other = file("https://a/initrd", "");
    fetch_in(&other, &cache, &b, root, async |_, path| {
        fs::write(path, "initrd").unwrap();
        Ok(())
    })
    .await
    .unwrap();
    send.send(()).unwrap();
    let (one, two) = (first.await.unwrap(), next.await.unwrap());
    let winner = fs::metadata(cache.join(&f.sha256)).unwrap();
    assert_eq!(winner.nlink(), 3);
    for path in [one, two] {
        assert_eq!(fs::metadata(path).unwrap().ino(), winner.ino());
    }
}

#[tokio::test]
async fn cancelled_fill_yields_to_waiter_and_external_winner() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, cache) = (tmp.path(), tmp.path().join("cache"));
    let (a, b) = (root.join("a"), root.join("b"));
    let f = file("https://a/kernel", "");
    let cached = cache.join(hex(digest(&SHA256, f.url.as_bytes()).as_ref()));
    let mut first = Box::pin(fetch_in(&f, &cache, &a, root, async |_, path| {
        fs::write(path, "partial").unwrap();
        std::future::pending().await
    }));
    assert!(futures_util::poll!(&mut first).is_pending());
    let mut second = std::pin::pin!(fetch_in(&f, &cache, &b, root, async |_, path| {
        fs::write(path, "loser").unwrap();
        fs::write(&cached, "winner").unwrap();
        prune(&a, &cache, &[]);
        sweep(&cache).await;
        Ok(())
    }));
    assert!(futures_util::poll!(&mut second).is_pending());
    drop(first);
    assert_eq!(fs::read_dir(&a).unwrap().count(), 0);
    let path = second.await.unwrap();
    assert_eq!(fs::read_to_string(path).unwrap(), "winner");
    assert_eq!(fs::metadata(&cached).unwrap().nlink(), 2);
    assert_eq!(fs::read_dir(&b).unwrap().count(), 1);
}

#[tokio::test]
async fn prune_is_local_and_sweep_retries_busy_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    let (cache, vm) = (tmp.path().join("cache"), tmp.path().join("vm"));
    fs::create_dir(&cache).unwrap();
    fs::create_dir(&vm).unwrap();
    let cached = cache.join(ABC);
    let link = vm.join(format!("boot-{ABC}"));
    let orphan = cache.join("0".repeat(64));
    fs::write(&orphan, "orphan").unwrap();
    fs::write(&cached, "abc").unwrap();
    fs::hard_link(&cached, &link).unwrap();
    prune(&vm, &cache, &[link.to_str().unwrap().into()]);
    assert!(orphan.exists() && link.exists());

    // A concurrent fill may still need this cache name even though we've
    // released the last VM link. Neither cleanup path should wait for it.
    let busy = flight(&cached).lock_owned().await;
    prune(&vm, &cache, &[]);
    assert!(!link.exists() && cached.exists() && orphan.exists());
    sweep(&cache).await;
    assert!(cached.exists() && !orphan.exists());
    drop(busy);
    fs::hard_link(&cached, &link).unwrap();
    sweep(&cache).await;
    assert!(cached.exists());
    fs::remove_file(link).unwrap();
    sweep(&cache).await;
    assert!(!cached.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_pin_is_shared_only_with_current_waiters() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, cache) = (tmp.path(), tmp.path().join("cache"));
    let (a, b) = (root.join("a"), root.join("b"));
    let f = file("https://a/kernel", ABC);
    let (first, next) = tokio::join!(biased;
        fetch_in(&f, &cache, &a, root, async |_, path| {
            tokio::task::yield_now().await;
            fs::write(path, "broken").unwrap();
            Ok(())
        }),
        fetch_in(&f, &cache, &b, root, async |_, _| panic!("duplicate download"))
    );
    assert!(first.as_ref().unwrap_err().contains("sha256 is"));
    assert_eq!(first, next);
    for dir in [&a, &b, &cache] {
        assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    }
    // A non-linkable cache entry must not prevent a verified private copy.
    fs::create_dir(cache.join(&f.sha256)).unwrap();
    let got = fetch_in(&f, &cache, &a, root, async |_, path| {
        fs::write(path, "abc").unwrap();
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(got).unwrap(), "abc");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_pin_survives_until_the_last_guest_releases_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (cache, a, b) = (root.join("cache"), root.join("a"), root.join("b"));
    fs::create_dir(&cache).unwrap();
    fs::write(cache.join(ABC), "abc").unwrap();
    let get = async |dir: &Path, f: File| {
        fetch_in(&f, &cache, dir, root, async |_, _| Err("offline".into())).await
    };
    let k = "https://a/kernel";
    let nlink = |p: &str| fs::metadata(p).unwrap().nlink();

    let one = get(&a, file(k, &ABC.to_uppercase())).await.unwrap();
    assert_eq!(one, a.join(format!("boot-{ABC}")).to_string_lossy());
    assert_eq!(nlink(&one), 2);
    let two = get(&b, file(k, ABC)).await.unwrap();
    assert_eq!(nlink(&two), 3);
    // An unpinned request has a different cache key even at the same URL.
    let fail = async |f: File| get(&b, f).await.unwrap_err();
    assert_eq!(fail(file(k, "")).await, "offline");
    assert!(fail(file(k, "abc")).await.contains("64 hex digits"));
    for url in ["http://x/k", "/boot/vmlinuz"] {
        assert_eq!(fail(file(url, ABC)).await, "url must be https or file");
    }

    prune(&a, &cache, &[]);
    assert_eq!(nlink(&two), 2);
    prune(&b, &cache, std::slice::from_ref(&two));
    assert_eq!(nlink(&two), 2);
    prune(&b, &cache, &[]);
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_files_are_confined_and_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let tmp = tmp.path();
    let (root, cache, dir, outside) = (
        tmp.join("root"),
        tmp.join("cache"),
        tmp.join("vm"),
        tmp.join("outside"),
    );
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let staged = root.join("vmlinuz");
    fs::write(&staged, "abc").unwrap();
    let url = |p: &Path| format!("file://{}", p.display());

    // A pinned file staged under the root is copied from its canonical path.
    let get = async |f: File| {
        fetch_in(&f, &cache, &dir, &root, async |_, _| {
            panic!("local file download")
        })
        .await
    };
    fs::create_dir(&cache).unwrap();
    fs::write(cache.join(ABC), "bad pin").unwrap();
    let got = get(file(url(&staged), ABC)).await.unwrap();
    assert_eq!(fs::read_to_string(&got).unwrap(), "abc");
    assert_eq!(fs::metadata(&got).unwrap().nlink(), 2);

    // A cached pin still boots a VM after its staged asset goes away.
    fs::remove_file(&staged).unwrap();
    fs::remove_file(&got).unwrap();
    let again = get(file(url(&staged), ABC)).await.unwrap();
    assert_eq!(fs::read_to_string(&again).unwrap(), "abc");

    // Every way out of the root, or off the pinned-file contract, is refused.
    fs::write(outside.join("x"), "abc").unwrap();
    let fail = async |f: File| get(f).await.unwrap_err();
    assert_eq!(
        fail(file(url(&staged), "")).await,
        "file urls require sha256"
    );
    // An uncached pin, so the path is resolved and its confinement checked.
    let miss = "00".repeat(32);
    assert_eq!(
        fail(file("file://relative/vmlinuz", &miss)).await,
        "file url must be absolute"
    );
    assert!(
        fail(file(
            format!("file://{}/../outside/x", root.display()),
            &miss
        ))
        .await
        .contains("must name a file under")
    );
    let link = root.join("escape");
    std::os::unix::fs::symlink(outside.join("x"), &link).unwrap();
    assert!(
        fail(file(url(&link), &miss))
            .await
            .contains("must name a file under")
    );
    let sub = root.join("sub");
    fs::create_dir(&sub).unwrap();
    assert!(
        fail(file(url(&sub), &miss))
            .await
            .contains("must name a file under")
    );
}
