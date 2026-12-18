use super::*;
use crate::lua::Script;

fn handler(script: &str) -> Result<Arc<Handler>> {
    let (lua, budget) = Script::sandbox("http", 1 << 20, Duration::from_secs(2))?;
    let wait = crate::fleet::register(&lua, || {
        lua.create_async_function(|_, ()| async {
            sleep(WAIT * 2).await;
            Ok(())
        })
    })?;
    lua.globals().set("wait", wait)?;
    Ok(Arc::new(Handler {
        request: lua.load(script).eval()?,
        lua,
        budget,
        permits: Arc::new(Semaphore::new(1)),
    }))
}

fn request(body: impl Into<Bytes>) -> Request<Full<Bytes>> {
    Request::new(Full::new(body.into()))
}

#[tokio::test(start_paused = true)]
async fn long_poll_holds_admission_after_body_limits_but_before_json() -> Result<()> {
    let handler = handler(
        r#"
        return function(req)
            assert(req.listener == 'worker' and req.peer == 'guest' and not req.send)
            wait()
            return 200, req.body.message
        end
    "#,
    )?;
    let mut poll = Box::pin(handle(
        handler.clone(),
        Some("guest".into()),
        request(r#"{"message":"awake"}"#),
    ));
    // The upload timeout doesn't limit a suspended handler.
    assert!(timeout(WAIT, &mut poll).await.is_err());
    let large = handle(handler.clone(), None, request(vec![0; LIMIT + 1])).await?;
    assert_eq!(large.status(), 413);
    let busy = handle(handler.clone(), None, request("bad JSON")).await?;
    assert_eq!(busy.status(), 503);
    assert!(busy.into_body().collect().await?.to_bytes().is_empty());
    let reply = poll.await?;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.into_body().collect().await?.to_bytes(), "awake");
    let invalid = handle(handler.clone(), None, request("bad JSON")).await?;
    assert_eq!(invalid.status(), 400);
    assert_eq!(handler.permits.available_permits(), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn same_poll_stream_drains_even_with_a_retained_sender() -> Result<()> {
    let handler = handler(
        r#"
        return function(req)
            req:start(206, 'application/x-ndjson')
            assert(not pcall(req.start, req, 200, 'text/plain'))
            retained = req
            assert(req:send('1\n') and req:send('2\n'))
        end
    "#,
    )?;
    let reply = handle(handler.clone(), None, request("")).await?;
    assert_eq!(reply.status(), 206);
    assert_eq!(reply.headers()["content-type"], "application/x-ndjson");
    assert_eq!(handler.permits.available_permits(), 1);
    let data = timeout(WAIT, reply.into_body().collect()).await??;
    assert_eq!(data.to_bytes(), "1\n2\n");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn only_body_polls_resume_a_full_stream_and_drop_cancels_a_read() -> Result<()> {
    let handler = handler(
        r#"
        return function(req)
            req:start(200, 'text/plain')
            retained = req
            for i = 1, 3 do
                assert(req:send(tostring(i)))
                sent = i
            end
            wait()
            req:send('late')
        end
    "#,
    )?;
    let mut body = handle(handler.clone(), None, request(""))
        .await?
        .into_body();
    assert_eq!(handler.lua.globals().get::<u32>("sent")?, 2);
    for expected in ["1", "2", "3"] {
        let frame = body.frame().await.unwrap()?.into_data().unwrap();
        assert_eq!(frame, expected);
        if expected == "1" {
            tokio::task::yield_now().await;
            assert_eq!(handler.lua.globals().get::<u32>("sent")?, 2);
        }
    }
    assert!(timeout(WAIT, body.frame()).await.is_err());
    assert_eq!(handler.permits.available_permits(), 0);
    drop(body);
    assert_eq!(handler.permits.available_permits(), 1);
    handler
        .lua
        .load("assert(not retained:send('late'))")
        .exec_async()
        .await?;
    Ok(())
}
