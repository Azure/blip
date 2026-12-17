use super::*;

#[tokio::test(start_paused = true)]
async fn a_kick_before_the_delete_watch_retries_only_unreleased_versions() {
    use crate::Object;
    let inf = Arc::new(Informer::new(false));
    inf.pending.send_replace(0);
    let (events, rx) = mpsc::unbounded_channel();
    let cache = Cached::new(inf.clone(), rx);
    let kick = cache.kick_key();
    let put = |name: &str, uid: &str, rv: &str| {
        let obj: Object = serde_json::from_value(json!({"metadata": {
            "name":name, "uid":uid, "resourceVersion":rv,
            "deletionTimestamp":"now", "finalizers":["host"]
        }}))
        .unwrap();
        let key = (String::new(), name.to_string());
        inf.cache
            .write()
            .unwrap()
            .insert(key.clone(), (None, Arc::new(obj)));
        key
    };
    let vm = put("vm", "a", "1017");
    let barrier = put("barrier", "other", "1");
    let (started, mut runs) = mpsc::unbounded_channel();
    let task = tokio::spawn(
        cache.run_finalizing(1, Duration::from_secs(60), vec![], move |o| {
            let (finish, wait) = tokio::sync::oneshot::channel();
            started.send((o.metadata.uid.clone(), finish)).unwrap();
            async move { wait.await.unwrap_or(false) }
        }),
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        events.send(vm.clone()).unwrap();
        let (_, failed) = runs.recv().await.unwrap();
        kick(&vm);
        failed.send(false).unwrap();
        let (uid, retry) = runs.recv().await.unwrap();
        assert_eq!(uid, "a");
        retry.send(true).unwrap();
        // One worker, FIFO kicks: the first barrier waits for the patch reply,
        // the second proves we passed the stale VM without running it again.
        kick(&barrier);
        assert_eq!(runs.recv().await.unwrap().0, "other");
        kick(&vm);
        kick(&barrier);
        assert_eq!(runs.recv().await.unwrap().0, "other");
        for uid in ["a", "b"] {
            events.send(put("vm", uid, "1018")).unwrap();
            let (ran, finish) = runs.recv().await.unwrap();
            assert_eq!(ran, uid);
            finish.send(true).unwrap();
        }
    })
    .await
    .unwrap();
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn dependency_change_during_reconcile_requeues_only_its_consumer() {
    use crate::Object;
    let inf = Arc::new(Informer::new(false));
    inf.pending.send_replace(0);
    let (events, rx) = mpsc::unbounded_channel();
    let mut cache = Cached::new(inf.clone(), rx);
    let changed = cache.kick_matching(|o: &Object, dep| o.rest["disk"] == dep.1);
    let disk = (String::new(), "root".to_string());
    let key = (String::new(), "guest".to_string());
    let (forward, mut forwarded) = mpsc::unbounded_channel();
    cache.on_change(move |k| forward.send(k.clone()).unwrap());
    // A dependency event before registration is covered by the primary event.
    changed(&disk);
    for (name, volume) in [
        ("guest", "root"),
        ("unrelated", "other"),
        ("barrier", "last"),
    ] {
        let mut obj = Object::default();
        obj.metadata.name = name.into();
        obj.rest.insert("disk".into(), json!(volume));
        inf.cache
            .write()
            .unwrap()
            .insert((String::new(), name.into()), (None, Arc::new(obj)));
    }
    events.send(key.clone()).unwrap();
    let (started, mut runs) = mpsc::unbounded_channel();
    let task = tokio::spawn(cache.run(2, Duration::from_secs(60), vec![], move |o| {
        let (finish, wait) = tokio::sync::oneshot::channel::<()>();
        started.send((o.metadata.name.clone(), finish)).unwrap();
        async move {
            let _ = wait.await;
        }
    }));
    tokio::time::timeout(Duration::from_secs(2), async {
        let (name, finish) = runs.recv().await.unwrap();
        assert_eq!(name, "guest");
        changed(&disk);
        // The next targeted key starts on worker two only after the queue has
        // processed the root event while the first guest run is still blocked.
        changed(&(String::new(), "last".into()));
        assert_eq!(runs.recv().await.unwrap().0, "barrier");
        finish.send(()).unwrap();
        assert_eq!(runs.recv().await.unwrap().0, "guest");
        assert_eq!(forwarded.recv().await.unwrap(), key);
        assert!(forwarded.try_recv().is_err());
        assert!(runs.try_recv().is_err());
    })
    .await
    .unwrap();
    task.abort();
}
