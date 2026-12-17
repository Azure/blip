use super::*;

#[tokio::test(start_paused = true)]
async fn subscription_precedes_reads_and_survives_a_yield() -> Result<()> {
    let (lua, _) = Script::sandbox("fleet", 1 << 20, Duration::from_secs(2)).unwrap();
    let changes = Arc::new(Changes::default());
    let queue = Arc::new(Queue::default());
    register(&lua, || install(&lua, queue.clone(), changes.clone()))?;
    lua.load("wait = subscribe('key'); assert(not coroutine and not get)")
        .exec()?;
    changes.wake("other");
    changes.wake("key");
    lua.load(
        r#"
        sleep(0)
        assert(wait(1))
        assert(not wait(0))
        assert(not coroutine)
        queue('again', 10)
        queue('again')
    "#,
    )
    .exec_async()
    .await?;
    let mut keys = queue.keys.lock().unwrap();
    assert_eq!(keys.pop().as_deref(), Some("again"));
    keys.finish("again", Ok(()));
    assert_eq!(keys.keys.deadline(), None);
    assert!(keys.snapshot().unwrap().is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn subscriptions_isolate_busy_uids_and_release_the_last_listener() -> Result<()> {
    let (lua, _) = Script::sandbox("fleet", 1 << 20, Duration::from_secs(2)).unwrap();
    let changes = Arc::new(Changes::default());
    register(&lua, || install(&lua, Arc::default(), changes.clone()))?;
    lua.load("a = subscribe('hot'); b = subscribe('hot'); c = subscribe('cold')")
        .exec()?;
    // More changes than would fit in the former shared broadcast ring.
    for _ in 0..2048 {
        changes.wake("hot");
    }
    lua.load("assert(not c(0) and a(0) and b(0) and not b(0)); a = nil")
        .exec_async()
        .await?;
    lua.gc_collect()?;
    changes.wake("hot");
    lua.load("assert(b(0)); b = nil; c = nil")
        .exec_async()
        .await?;
    lua.gc_collect()?;
    assert!(changes.0.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn long_poll_times_out_then_wakes_only_for_its_own_uid() -> Result<()> {
    let (lua, _) = Script::sandbox("fleet", 1 << 20, Duration::from_secs(2)).unwrap();
    let changes = Arc::new(Changes::default());
    register(&lua, || install(&lua, Arc::default(), changes.clone()))?;
    let poll = lua.load("local wait = subscribe('a'); assert(not wait(20)); assert(wait(20))");
    let events = async {
        sleep(Duration::from_secs(10)).await;
        changes.wake("b");
        sleep(Duration::from_secs(20)).await;
        changes.wake("a");
    };
    tokio::join!(poll.exec_async(), events).0
}

#[tokio::test(start_paused = true)]
async fn handoff_preserves_running_work_retries_and_earliest_timer() {
    let mut work = Work::default();
    work.push("key".into(), Duration::ZERO, 1000.);
    assert_eq!(work.snapshot().unwrap()["key"], 1000.);
    assert_eq!(work.snapshot(), None);
    assert_eq!(work.pop().unwrap(), "key");
    assert_eq!(work.snapshot().unwrap()["key"], 0.);
    work.push("key".into(), Duration::from_secs(30), 1000.);
    work.push("key".into(), Duration::from_secs(60), 1000.);
    time::advance(Duration::from_secs(29)).await;
    let in_flight = work.snapshot().unwrap();
    work.finish("key", Ok(()));
    assert_eq!(in_flight["key"], 0.);
    assert_eq!(work.snapshot().unwrap()["key"], 1030.);
    assert_eq!(work.pop(), None);
    assert_eq!(work.snapshot(), None);
    time::advance(Duration::from_secs(1)).await;
    assert_eq!(work.pop().as_deref(), Some("key"));
    work.finish("key", Ok(()));
    assert!(work.snapshot().unwrap().is_empty());
    work.push("failed".into(), Duration::ZERO, 1030.);
    assert_eq!(work.pop().unwrap(), "failed");
    work.finish("failed", Err("retry".into()));
    assert_eq!(work.snapshot().unwrap()["failed"], 0.);
}

#[test]
fn serving_repairs_replacements_stubs_and_absence_in_the_right_tenant() -> Result<()> {
    let lua = Lua::new();
    lua.set_app_data(Rows::default());
    let feed = Feed {
        index: 0,
        metadata_only: true,
        partition: None,
    };
    let mut input = Input {
        name: "boxes",
        cell: 0,
        feed: &feed,
        ids: Some(Identities::default()),
    };
    let deleted = std::cell::RefCell::new(Vec::new());
    let mut apply = |event| {
        input.apply(
            &lua,
            (0, aggregate::Cursor::default(), event),
            |t, obj, gone| {
                if gone {
                    deleted
                        .borrow_mut()
                        .push((t.to_owned(), obj.metadata.uid.clone()));
                }
                Ok(())
            },
        )
    };
    let row = |tenant: &str, uid: &str| {
        let metadata = Meta {
            name: "same".into(),
            uid: uid.into(),
            ..Meta::default()
        };
        Event::Change(
            tenant.into(),
            Object {
                metadata,
                ..Object::default()
            },
            uid.is_empty(),
        )
    };
    apply(row("a", "one"))?;
    apply(row("b", "two"))?;
    apply(Event::Resume)?;
    apply(row("a", "new"))?;
    apply(Event::Ready)?;
    apply(row("a", ""))?;
    apply(row("c", "prior"))?;
    apply(Event::Resume)?;
    apply(Event::Change(
        "c".into(),
        Object {
            metadata: Meta {
                name: "same".into(),
                uid: "last".into(),
                ..Meta::default()
            },
            ..Object::default()
        },
        true,
    ))?;
    apply(Event::Reset)?;
    apply(Event::Disconnected)?;
    assert_eq!(deleted.borrow().len(), 4);
    apply(Event::Reset)?;
    lua.app_data_mut::<Rows>().unwrap().clear();
    apply(row("b", "two"))?;
    apply(Event::Ready)?;
    assert_eq!(deleted.borrow().len(), 4);
    assert!(lua.app_data_ref::<Rows>().unwrap().is_empty());
    apply(Event::Reset)?;
    apply(Event::Ready)?;
    assert_eq!(
        deleted.into_inner(),
        [
            ("a".into(), "one".into()),
            ("a".into(), "new".into()),
            ("c".into(), "prior".into()),
            ("c".into(), "last".into()),
            ("b".into(), "two".into())
        ]
    );
    Ok(())
}
