use super::*;

fn streams() -> [Stream; 2] {
    let (host, guest) = UnixStream::pair().unwrap();
    [host, guest].map(|s| Stream {
        socket: BufReader::new(s),
        line: vec![],
    })
}

#[tokio::test]
async fn every_connection_requires_this_boots_init_success() {
    use crate::guest::Status;
    let dir = tempfile::tempdir().unwrap();
    let mut guest = Guest {
        claim: "claim".into(),
        path: dir.path().join("vsock.sock"),
        workspace: false,
        init: true,
        iface: Arc::default(),
    };
    let live = Live::new(|| true);
    let (tx, mut rx) = watch::channel(Status::default());
    let boot = |exit| Status {
        userspace: true,
        exit,
    };
    let pending = std::os::unix::net::UnixListener::bind(&guest.path).unwrap();
    pending.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(pending.try_clone().unwrap()).unwrap();
    let probe = async || {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(&mut conn)
            .read_line(&mut line)
            .await
            .unwrap();
        assert_eq!(line, "CONNECT 29798\n");
        conn
    };

    timeout(Duration::from_secs(3), async {
        // Same VMM, same watch, multiple ACP sessions and boots.
        for reboot_during_probe in [false, true] {
            let mut wait = std::pin::pin!(Stream::wait_for_listener(&guest, &live, &mut rx));
            for denied in [Status::default(), boot(None), boot(Some(1))] {
                tx.send_replace(denied);
                assert!(futures_util::poll!(&mut wait).is_pending());
                assert_eq!(
                    pending.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
            tx.send_replace(boot(Some(0)));
            let serve = async {
                if reboot_during_probe {
                    let mut stale = probe().await;
                    tx.send_replace(Status::default());
                    stale.write_all(b"OK 1\n").await.unwrap();
                    assert_eq!(stale.read(&mut [0]).await.unwrap(), 0);
                    tx.send_replace(boot(Some(0)));
                }
                probe().await.write_all(b"OK 2\n").await.unwrap();
            };
            let (connected, ()) = tokio::join!(wait, serve);
            assert!(connected.is_some());
        }
        // Guests without init need not run a bootstrap helper at all.
        guest.init = false;
        tx.send_replace(Status::default());
        let (connected, ()) =
            tokio::join!(Stream::wait_for_listener(&guest, &live, &mut rx), async {
                probe().await.write_all(b"OK 3\n").await.unwrap()
            });
        assert!(connected.is_some());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reconnect_negotiates_session_and_http_independently() {
    let http = json!({"mcpCapabilities":{"http":true}});
    for (egress, caps, method, mcp) in [
        (Egress::Internet, json!({}), "session/new", false),
        (Egress::Internet, http.clone(), "session/new", true),
        (Egress::MeshOnly, http.clone(), "session/new", true),
        (Egress::Isolated, http.clone(), "session/new", false),
        (Egress::Peer, http, "session/new", false),
        (
            Egress::Internet,
            json!({"loadSession":true,"mcpCapabilities":{"sse":true}}),
            "session/load",
            false,
        ),
        (
            Egress::Peer,
            json!({"sessionCapabilities":{"resume":{}},"mcpCapabilities":{"http":true}}),
            "session/resume",
            false,
        ),
    ] {
        let [mut host, mut guest] = streams();
        // Force initialize to overlap the control round trip: hello won't
        // complete until the agent has received the greeting.
        let (sent, received) = tokio::sync::oneshot::channel();
        let connect = async {
            let hello = async {
                received.await?;
                Ok(json!({"session":"old"}))
            };
            let (hello, caps) = host.initialize(hello).await.unwrap().unwrap();
            let url = caps
                .allow_mcp(Some(egress))
                .then_some("http://router/tools");
            host.start(caps, hello["session"].as_str(), url)
                .await
                .unwrap()
        };
        let agent = async {
            let init = guest.receive().await.unwrap();
            assert_eq!(init["method"], "initialize");
            sent.send(()).unwrap();
            let result = json!({"protocolVersion":1,"agentCapabilities":caps});
            guest
                .send(&json!({"id":init["id"],"result":result}))
                .await
                .unwrap();
            let start = guest.receive().await.unwrap();
            assert_eq!(start["method"], method);
            let params = &start["params"];
            if mcp {
                assert_eq!(params["mcpServers"][0]["url"], "http://router/tools");
            } else {
                assert_eq!(params["mcpServers"], json!([]));
            }
            let (result, expected) = if method == "session/new" {
                assert!(params.get("sessionId").is_none());
                (json!({"sessionId":"fresh"}), "fresh")
            } else {
                assert_eq!(params["sessionId"], "old");
                (json!({}), "old")
            };
            guest
                .send(&json!({"id":start["id"],"result":result}))
                .await
                .unwrap();
            expected
        };
        // Even an HTTP-capable agent may never call tools/list.
        let run = async { tokio::join!(connect, agent) };
        let (id, expected) = timeout(Duration::from_secs(1), run).await.unwrap();
        assert_eq!(id, expected);
    }
}

#[tokio::test]
async fn denied_or_closing_hello_never_opens_a_session_or_waits_for_the_guest() {
    for closing in [true, false] {
        let [mut host, mut guest] = streams();
        let hello = async {
            if closing {
                Ok(json!({"closing":true, "session":"private"}))
            } else {
                Err("inactive".into())
            }
        };
        let result = timeout(Duration::from_secs(1), host.initialize(hello))
            .await
            .unwrap();
        if closing {
            assert!(matches!(result, Ok(None)));
        } else {
            assert!(result.is_err());
        }
        drop(host);
        assert_eq!(
            guest.receive().await.unwrap(),
            json!({"jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":1,"clientCapabilities":{}}})
        );
        assert_eq!(guest.socket.read(&mut [0]).await.unwrap(), 0);
    }
}

#[test]
fn bounded_completion_headers_preserve_utf8_and_leave_room_for_correlation() {
    let mut summary = Summary {
        text: "猫".repeat(2000),
        truncated: false,
    };
    summary.trim(4096);
    let h = summary.complete("end_turn");
    assert_eq!(h["truncated"], true);
    assert_eq!(h["result"], "猫".repeat(1365));
    summary.text = "\0".repeat(4096);
    let h = summary.complete("end_turn");
    assert!(h.to_string().len() < 14 * 1024);
    let h = summary.complete(&"猫".repeat(1000));
    assert!(h["stopReason"].as_str().unwrap().len() <= 128);
    assert_eq!(h["result"], h["stopReason"]);
}

#[test]
fn recover_report_dispatch_and_completion_from_tail_only() {
    let open = |tail: u64, headers: &Value| {
        Records::open(json!({"streamRef":{"uid":"stream"},"tail":tail,"headers":headers})).unwrap()
    };
    let reports = vec![
        json!({"type":"result","turn":8,"direction":"input","acp":{"method":"session/prompt"}}),
        json!({"type":"result","turn":1,"text":"second\nchild"}),
    ];
    let batch = open(0, &Value::Null)
        .batch(reports, 2, Value::Null, 4096)
        .unwrap();
    let rows = &batch["records"];
    assert_eq!(rows[0]["headers"]["dispatch"], true);
    let line = rows[1]["payload"].as_str().unwrap();
    assert!(line.ends_with('\n') && line.lines().count() == 1);
    let event: Value = serde_json::from_str(line).unwrap();
    assert_eq!((&event["seq"], &event["turn"]), (&json!(2), &json!(1)));

    // The child turn in the payload must never drive parent replay.
    let log = open(2, &rows[1]["headers"]);
    assert_eq!(log.turn(), 2);
    assert!(log.completed(2).is_none());
    let done = vec![json!({"type":"complete","turn":2})];
    let header = json!({"result":"done","stopReason":"end_turn","truncated":false});
    let batch = log.batch(done, 2, header, 4096).unwrap();
    assert_eq!(batch["expectedTail"], 2);
    let log = open(3, &batch["records"][0]["headers"]);
    assert_eq!(log.completed(2), Some("done"));
    assert_eq!(log.completed(3), None);
    let limit = log.last["bytes"].as_u64().unwrap();
    let err = log
        .batch(vec![json!({"type":"text"})], 3, Value::Null, limit)
        .unwrap_err();
    assert!(matches!(err.downcast_ref::<Failure>(), Some(Failure::Full)));
}
