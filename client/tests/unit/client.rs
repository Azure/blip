use super::*;
use crate::stream::{Append, Page, Record};

#[test]
fn retry_requires_a_matching_rejection_and_unambiguous_delay() {
    let status = hyper::StatusCode::SERVICE_UNAVAILABLE;
    let body = br#"{"kind":"Status","status":"Failure","code":503,"reason":"ServiceUnavailable"}"#;
    assert!(decode_error(status, body, false).1);
    let mut wire = Vec::new();
    ciborium::into_writer(
        &serde_json::from_slice::<serde_json::Value>(body).unwrap(),
        &mut wire,
    )
    .unwrap();
    assert!(decode_error(status, &wire, true).1);
    wire.push(0);
    assert!(!decode_error(status, &wire, true).1);
    assert!(
        decode_error(
            hyper::StatusCode::TOO_MANY_REQUESTS,
            br#"{"kind":"Status","status":"Failure","code":429,"reason":"TooManyRequests"}"#,
            false,
        )
        .1
    );
    for body in [
        r#"{"reason":"ServiceUnavailable"}"#,
        r#"{"kind":"Status","status":"Failure","code":504,"reason":"ServiceUnavailable"}"#,
        r#"{"kind":"Status","status":"Failure","code":503,"reason":"Timeout"}"#,
    ] {
        assert!(!decode_error(status, body.as_bytes(), false).1);
    }
    let mut headers = hyper::HeaderMap::new();
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("0"));
    assert_eq!(retry_after(&headers), Some(0));
    headers.append(header::RETRY_AFTER, HeaderValue::from_static("30"));
    assert_eq!(retry_after(&headers), None);
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("+0"));
    assert_eq!(retry_after(&headers), None);
}

#[test]
fn transient_retries_back_off_without_shortening_server_delays() {
    for hint in [None, Some(0)] {
        assert_eq!(retry_delay(503, hint, 1), Duration::from_millis(25));
        assert_eq!(retry_delay(503, hint, 2), Duration::from_millis(50));
        assert_eq!(retry_delay(503, hint, 100), Duration::from_millis(800));
        assert_eq!(retry_delay(429, hint, 1), Duration::from_secs(1));
    }
    for code in [429, 503] {
        for seconds in [1, 15, u64::MAX] {
            assert_eq!(
                retry_delay(code, Some(seconds), 1),
                Duration::from_secs(seconds)
            );
        }
    }
}

#[derive(Default)]
struct ByVersion(HashMap<String, Key>);

impl Index<Object> for ByVersion {
    fn update(&mut self, key: &Key, old: Option<&Object>, new: Option<&Object>) {
        if let Some(o) = old {
            assert_eq!(
                self.0.remove(&o.metadata.resource_version).as_ref(),
                Some(key)
            );
        }
        if let Some(o) = new {
            assert!(
                self.0
                    .insert(o.metadata.resource_version.clone(), key.clone())
                    .is_none()
            );
        }
    }
}

fn check_index(inf: &Informer<Object, ByVersion>) {
    let objects = inf.values();
    inf.lookup(|by_version, get| {
        assert_eq!(by_version.0.len(), objects.len());
        for o in objects {
            let key = &by_version.0[&o.metadata.resource_version];
            assert!(Arc::ptr_eq(&o, &get(key).unwrap()));
        }
    });
}

#[test]
fn informer_reconnects_at_every_combination_of_event_boundaries() {
    let meta = |name: &str, rv: &str| Meta {
        name: name.into(),
        namespace: "ns".into(),
        resource_version: rv.into(),
        ..Meta::default()
    };
    let object = |name, rv| Object {
        metadata: meta(name, rv),
        ..Object::default()
    };
    // Event, expected resume string and optional notification. Scan order is
    // unrelated to revision order; even a plain bookmark can't publish it.
    let trace = || {
        let mut end = meta("", "004");
        end.annotations
            .insert("k8s.io/initial-events-end".into(), "true".into());
        [
            (Event::Added(object("b", "2")), "", None),
            (Event::Added(object("a", "1")), "", None),
            (Event::Bookmark(meta("", "2")), "", None),
            (Event::Deleted(meta("b", "3")), "", None),
            (Event::Bookmark(end), "004", Some("a")),
            (Event::Modified(object("a", "005")), "005", Some("a")),
            (Event::Deleted(meta("a", "006")), "006", Some("a")),
            (Event::Deleted(meta("a", "007")), "007", None),
            (Event::Added(object("b", "008")), "008", Some("b")),
            (Event::Bookmark(meta("", "009")), "009", None),
        ]
    };
    for cuts in 0..1 << (trace().len() - 1) {
        let inf = Informer::new(false, ByVersion::default());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut cursor = Cursor::default();
        let mut fresh = Some(HashMap::new());
        for (i, (event, rv, notification)) in trace().into_iter().enumerate() {
            if i > 0 && cuts & (1 << (i - 1)) != 0 {
                // A disconnect discards staging. Redeliver the prefix on
                // reconnect, including already published changes on a resume.
                fresh = cursor.rv.is_empty().then(HashMap::new);
                for (duplicate, ..) in trace().into_iter().take(i) {
                    inf.apply(duplicate, &mut fresh, &mut cursor, &tx).unwrap();
                }
                assert!(rx.is_empty(), "cuts={cuts:b} before {i}");
            }
            inf.apply(event, &mut fresh, &mut cursor, &tx).unwrap();
            check_index(&inf);
            assert_eq!(cursor.rv, rv, "cuts={cuts:b} event={i}");
            assert_eq!(inf.revision(), rv.parse().unwrap_or(0));
            assert_eq!(*inf.pending.borrow(), usize::from(rv.is_empty()));
            if let Some(name) = notification {
                assert_eq!(rx.try_recv().unwrap(), ("ns".into(), name.into()));
            }
            assert!(rx.is_empty(), "cuts={cuts:b} event={i}");
            let cached = match rv {
                "004" => Some(("a", "1")),
                "005" => Some(("a", "005")),
                "008" | "009" => Some(("b", "008")),
                _ => None,
            };
            assert_eq!(inf.keys().len(), usize::from(cached.is_some()));
            if let Some((name, version)) = cached {
                let obj = inf.get(&("ns".into(), name.into())).unwrap();
                assert_eq!(
                    obj.metadata.resource_version, version,
                    "cuts={cuts:b} event={i}"
                );
            }
        }
    }
}

#[test]
fn reset_publishes_only_the_completed_replay() {
    let inf = Informer::new(false, ByVersion::default());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let key = (String::new(), "guest".to_string());
    let meta = |rv: &str| Meta {
        name: key.1.clone(),
        resource_version: rv.into(),
        ..Meta::default()
    };
    let guest = |rv, running: bool| {
        let mut o = Object {
            metadata: meta(rv),
            ..Object::default()
        };
        o.rest.insert("running".into(), running.into());
        Event::Added(o)
    };
    let end = |rv| {
        let mut m = meta(rv);
        m.annotations
            .insert("k8s.io/initial-events-end".into(), "true".into());
        Event::Bookmark(m)
    };
    let mut cursor = Cursor::default();
    let consume = |cursor: &mut Cursor, events: Vec<_>| {
        let mut fresh = cursor.rv.is_empty().then(HashMap::new);
        let result = events
            .into_iter()
            .try_for_each(|ev| inf.apply(ev, &mut fresh, cursor, &tx));
        check_index(&inf);
        result
    };
    consume(&mut cursor, vec![guest("8", true), end("10")]).unwrap();
    assert_eq!(rx.try_recv().unwrap(), key);
    cursor.rv.clear(); // 410
    consume(&mut cursor, vec![guest("11", false)]).unwrap();
    assert!(cursor.rv.is_empty());
    assert_eq!(inf.get(&key).unwrap().rest["running"], true);
    assert!(consume(&mut cursor, vec![end("9")]).is_none());
    assert!(cursor.rv.is_empty());
    assert!(inf.get(&key).is_some());
    assert!(rx.try_recv().is_err());
    consume(
        &mut cursor,
        vec![
            guest("11", false),
            Event::Deleted(meta("12")),
            guest("13", true),
            end("14"),
        ],
    )
    .unwrap();
    assert_eq!(rx.try_recv().unwrap(), key);
    consume(
        &mut cursor,
        vec![guest("11", false), Event::Deleted(meta("12"))],
    )
    .unwrap();
    assert_eq!(cursor.rv, "14");
    assert_eq!(inf.get(&key).unwrap().rest["running"], true);
    assert!(rx.try_recv().is_err());
    cursor.rv.clear();
    consume(&mut cursor, vec![end("15")]).unwrap();
    assert_eq!(rx.try_recv().unwrap(), key);
    assert!(inf.get(&key).is_none());
}

#[derive(Serialize, Deserialize)]
struct Obj {
    metadata: Meta,
    spec: u32,
}

#[test]
fn events() {
    let ev =
        br#"{"type":"MODIFIED","object":{"metadata":{"name":"a","resourceVersion":"7"},"spec":3}}"#;
    let Ok((None, Event::Modified(o))) = event::<Obj>(ev, false, false) else {
        panic!()
    };
    assert_eq!((o.metadata.name.as_str(), o.spec), ("a", 3));
    let ev = br#"{"type":"DELETED","object":{"metadata":{"name":"a","namespace":"n","resourceVersion":"8"}}}"#;
    let Ok((None, Event::Deleted(m))) = event::<Obj>(ev, false, false) else {
        panic!()
    };
    assert_eq!(
        (m.namespace.as_str(), m.resource_version.as_str()),
        ("n", "8")
    );
    let ev = br#"{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9","annotations":{"k8s.io/initial-events-end":"true"}}}}"#;
    assert!(event::<Obj>(ev, true, true).unwrap().1.initial_end());
    let ev = br#"{"type":"ERROR","object":{"kind":"Status","code":410,"reason":"Expired","message":"too old"}}"#;
    assert_eq!(event::<Obj>(ev, true, true).err().unwrap().code, 410);
}

#[test]
fn cell_events_require_a_uid_even_for_deletes() {
    let ev = br#"{"type":"DELETED","tenantUID":"a","object":{"metadata":{"name":"p"}}}"#;
    let (uid, Event::Deleted(m)) = event::<Obj>(ev, true, true).unwrap() else {
        panic!()
    };
    assert_eq!(uid.as_deref(), Some("a"));
    assert_eq!(m.namespace, "a:");
    for ev in [
        r#"{"type":"DELETED","object":{"metadata":{"name":"p"}}}"#,
        r#"{"type":"DELETED","tenantUID":":ns","object":{"metadata":{"name":"p"}}}"#,
        r#"{"type":"ADDED","tenantUID":"a","object":{"metadata":0}}"#,
    ] {
        assert_eq!(
            event::<Obj>(ev.as_bytes(), true, true)
                .err()
                .unwrap()
                .reason,
            "Decode"
        );
    }
}

#[test]
fn encode() {
    assert_eq!(enc("a=b,c in (d e)"), "a%3Db%2Cc%20in%20%28d%20e%29");
}

#[test]
fn partition_only_filters_opted_in_cell_watches() {
    let client = Client::new(&Config {
        servers: vec!["localhost:1".into()],
        ca: test_ca(),
        ..Default::default()
    })
    .unwrap();
    let api = |c: &Client| Api::<Object>::new(c, "example.org/v1", "widgets");
    let cell = api(&client.cell(2));
    let query = |p| cell.watch_query("team", "app=web", "", p).unwrap();
    let normal = query(None);
    assert_eq!(
        normal,
        "/apis/example.org/v1/namespaces/team/widgets?labelSelector=app%3Dweb\
         &watch=true&allowWatchBookmarks=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan"
    );
    let key = Some("example.org/owner-hash");
    let single = WatchPartition::new(0, 1, key).unwrap();
    assert_eq!(query(Some(&single)), normal);
    let uid = WatchPartition::new(1, 3, None).unwrap();
    assert_eq!(query(Some(&uid)), format!("{normal}&partition=1/3"));
    assert!(
        api(&client.platform())
            .watch_query("", "", "", Some(&uid))
            .is_err()
    );
    let by_key = WatchPartition::new(2, 3, key).unwrap();
    let resume = cell.watch_query("", "", "42", Some(&by_key)).unwrap();
    assert!(
        resume
            .ends_with("&resourceVersion=42&partition=2/3&partitionLabel=example.org%2Fowner-hash")
    );
}

#[test]
fn object_names_have_one_length_limit_and_no_path_separators() {
    assert!(valid_name("a-1.2b"));
    assert!(valid_name(&"a".repeat(253)));
    assert!(!valid_name(&"a".repeat(254)));
    for name in [
        "", ".a", "a.", "a..b", "a-.b", "a.-b", "A", "a_b", "a/b", "a:b",
    ] {
        assert!(!valid_name(name), "{name:?}");
    }
}

#[test]
fn partition_needs_a_valid_index_and_qualified_label() {
    assert!(WatchPartition::new(0, 0, None).is_err());
    assert!(WatchPartition::new(3, 3, None).is_err());
    assert!(WatchPartition::new(0, 2, Some("lab.example.org/Owner_1.hash")).is_ok());
    for key in [
        "hash",
        "/hash",
        "lab/",
        "lab/hash/extra",
        "lab..org/hash",
        "-lab/hash",
        "lab/_hash",
        "lab/hash.",
        "lab/hash&x=y",
        &format!("lab/{}", "a".repeat(64)),
        &format!("{}/hash", "a".repeat(254)),
    ] {
        assert!(WatchPartition::new(0, 1, Some(key)).is_err(), "{key}");
    }
}

#[tokio::test(start_paused = true)]
async fn lost_dns_reply_does_not_delay_every_slot() {
    let start = Instant::now();
    let calls = AtomicUsize::new(0);
    let answer = lookup(|| async {
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            return std::future::pending().await;
        }
        Ok(42)
    });
    assert_eq!(
        timeout(Duration::from_secs(2), answer)
            .await
            .unwrap()
            .unwrap(),
        42
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert!(start.elapsed() >= HEDGE);
}

#[test]
fn routes_follow_ready_pods_without_churning_the_pool() {
    let peers = |ports: std::ops::Range<u16>| {
        ports
            .map(|p| ("tenon-direct".into(), ([127, 0, 0, 1], p).into()))
            .collect()
    };
    let mut routes = Routes::default();
    let ports = |r: &Routes| {
        r.slots
            .iter()
            .map(|&i| r.peers[i].1.port())
            .collect::<Vec<_>>()
    };
    routes.update(peers(1..97), 96);
    assert_eq!(ports(&routes), (1..97).collect::<Vec<_>>());
    routes.update(peers(2..97), 96);
    let reduced = ports(&routes);
    assert_eq!(&reduced[1..], &(2..97).collect::<Vec<_>>());
    assert!((2..97).contains(&reduced[0]));
    routes.update(peers(2..98), 96);
    let mut restored = ports(&routes);
    assert_eq!(
        restored
            .iter()
            .zip(reduced)
            .filter(|(a, b)| **a != *b)
            .count(),
        1
    );
    restored.sort();
    assert_eq!(restored, (2..98).collect::<Vec<_>>());
}

#[test]
fn unary_balances_around_a_stall() {
    let pool = Pool::new(48);
    let mut healthy = std::collections::VecDeque::new();
    let mut stalled = Vec::new();
    for k in 0..768 {
        let r = pool.reserve(false, 0);
        assert_eq!(r.i, k % 48);
        if r.i == 0 {
            stalled.push(r);
        } else {
            healthy.push_back(r);
        }
    }
    // Healthy requests finish in order; slot zero never returns headers.
    let mut counts = [0; 48];
    let mut peak = 0;
    for _ in 0..48 * 47 * 10 {
        drop(healthy.pop_front().unwrap());
        let r = pool.reserve(false, 0);
        counts[r.i] += 1;
        peak = peak.max(r.slot.unary.load(Ordering::Relaxed));
        if r.i == 0 {
            stalled.push(r);
        } else {
            healthy.push_back(r);
        }
    }
    assert!(peak <= 20, "{peak}");
    assert!(
        counts[1..].iter().all(|&n| (470..=490).contains(&n)),
        "{counts:?}"
    );
    assert_eq!(pool.len(), 48);
    drop((stalled, healthy));
    assert!(
        pool.slots
            .read()
            .unwrap()
            .all
            .iter()
            .all(|s| s.unary.load(Ordering::Relaxed) == 0)
    );
}

#[tokio::test(start_paused = true)]
async fn queued_hedges_take_turns_without_reserving_streams() {
    let pool = Pool::new(90);
    let mut active = Vec::new();
    for i in 0..89 {
        active.push(timeout(Duration::ZERO, pool.hedge(i)).await.unwrap());
    }
    let oldest = pool.hedge(89);
    let newer = pool.hedge(89);
    tokio::pin!(oldest, newer);
    assert!(timeout(Duration::ZERO, &mut oldest).await.is_err());
    assert!(timeout(Duration::ZERO, &mut newer).await.is_err());
    // The last slot's neighbor is still free for ordinary requests.
    let primary = pool.reserve(false, 0);
    assert_eq!(primary.i, 0);
    assert_eq!(primary.slot.unary.load(Ordering::Relaxed), 1);

    drop(active.pop());
    assert!(timeout(Duration::ZERO, &mut newer).await.is_err());
    let admitted = timeout(Duration::ZERO, oldest).await.unwrap();
    assert_eq!(primary.slot.unary.load(Ordering::Relaxed), 2);
    drop(admitted);
    drop(timeout(Duration::ZERO, newer).await.unwrap());
    assert_eq!(primary.slot.unary.load(Ordering::Relaxed), 1);
}

#[test]
fn watches_leave_unary_headroom() {
    let pool = Pool::new(2);
    let mut open = Vec::new();
    for _ in 0..2 * WATCH_STREAMS {
        let slot = pool.reserve(true, 0);
        assert!(slot.i < 2);
        open.push(slot);
    }
    assert_eq!(pool.len(), 2);
    // Unary requests skip full connections and append one instead of queueing.
    assert_eq!(pool.reserve(false, 0).i, 2);
    assert_eq!(pool.len(), 3);
    // Further unary requests reuse the available slot without consuming watch capacity.
    for _ in 0..3 {
        assert_eq!(pool.reserve(false, 0).i, 2);
    }
    // Watches fill the new connection up to the cap, then append another.
    let slot = pool.reserve(true, 0);
    assert_eq!(slot.i, 2);
    open.push(slot);
    for _ in 0..WATCH_STREAMS {
        open.push(pool.reserve(true, 0));
    }
    assert_eq!(pool.len(), 4);
    drop(open);
    assert!(
        pool.slots
            .read()
            .unwrap()
            .all
            .iter()
            .all(|s| s.watches.load(Ordering::Relaxed) == 0)
    );
}

pub(super) fn test_ca() -> String {
    static CA: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let args = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null \
                    -subj /CN=ca -days 1";
        let ca = std::process::Command::new("openssl")
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(ca.status.success());
        String::from_utf8(ca.stdout).unwrap()
    });
    CA.clone()
}

#[test]
fn rejects_insecure_ca_urls() {
    let ca = Config {
        servers: vec!["localhost:1".into()],
        ca: "http://localhost:1/ca.crt".into(),
        ..Default::default()
    };
    let e = Client::new(&ca).err().unwrap();
    assert!(e.to_string().contains("curl"), "{e}");
}

#[tokio::test]
async fn connect_stops_at_the_retry_deadline() {
    // Accepts TCP but never answers TLS.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = Client::new(&Config {
        servers: vec![l.local_addr().unwrap().to_string()],
        connections: 2,
        ca: test_ca(),
        ..Default::default()
    })
    .unwrap();
    timeout(Duration::from_secs(5), async {
        // Cancelling during TLS setup must release the unary reservation.
        let _held = tokio::select! {
            tcp = l.accept() => tcp.unwrap(),
            _ = c.call::<Object>(Method::GET, "/", "", Bytes::new()) => panic!(),
        };
        let slots = c.0.pool.slots.read().unwrap().all.clone();
        assert!(slots.iter().all(|s| s.unary.load(Ordering::Relaxed) == 0));

        // The second slot can dial while the first is stalled. Both the
        // waiter and the new dial must respect their own shorter deadline.
        let same = Reservation::new(&slots, 0, false);
        let other = Reservation::new(&slots, 1, false);
        let deadline = Instant::now() + Duration::from_millis(100);
        let (wait, dial, tcp) = tokio::join!(
            c.conn(&same, deadline),
            c.conn(&other, deadline),
            l.accept(),
        );
        tcp.unwrap();
        for result in [wait, dial] {
            let Err((_, e)) = result else {
                panic!("connected to a server that never answered TLS")
            };
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        }
    })
    .await
    .unwrap();
}

#[test]
fn append_rejects_misspelled_preconditions_and_oversized_batches() {
    let s = r#"{"uid":"u","expected_tail":0,"records":[{}]}"#;
    assert!(serde_json::from_str::<Append>(s).is_err());
    let mut wire = b"\xa1\x67records\x9f".to_vec(); // indefinite-length array
    wire.extend(std::iter::repeat_n(0xa0, 65537));
    wire.push(0xff);
    assert!(ciborium::from_reader::<Append, _>(&wire[..]).is_err());
}

#[test]
fn payload_is_a_json_array_and_a_cbor_byte_string() {
    let json = serde_json::json!({"payload": [0, 255]});
    let record: Record = serde_json::from_value(json.clone()).unwrap();
    assert!(record.headers.is_null());
    assert_eq!(serde_json::to_value(&record).unwrap(), json);
    let mut wire = Vec::new();
    ciborium::into_writer(&record, &mut wire).unwrap();
    assert_eq!(wire, b"\xa1\x67payload\x42\x00\xff");
    let empty: Record = serde_json::from_str("{}").unwrap();
    assert!(empty.payload.is_empty());
    let page = serde_json::to_value(Page::default()).unwrap();
    assert_eq!(page["records"], serde_json::json!([]));
}

const KEY: &str = "/apis/example/v1/namespaces/ns/widgets/a";

// Deterministic in-memory HTTP/2 peers. Return the serving peer and
// whether it was asked for a hint, even when supplying an unsolicited hint.
async fn peers(affinity: bool, connections: usize) -> Client {
    let c = Client::new(&Config {
        affinity,
        connections,
        servers: vec!["localhost:1".into()],
        token: "test".into(),
        ca: test_ca(),
        ..Default::default()
    })
    .unwrap();
    let slots = c.0.pool.slots.read().unwrap().all.clone();
    let mut peers = Vec::new();
    for (id, slot) in (1u16..).zip(&slots) {
        let service = hyper::service::service_fn(move |r: Request<Incoming>| async move {
            assert_eq!(r.headers()[header::AUTHORIZATION], "Bearer test");
            let asked = r.headers().get(AFFINITY).is_some_and(|v| v == "1");
            let mut response = Response::builder();
            let mut body = format!("[{id},{asked}]");
            let mut tags = format!("{id}.3");
            match r.uri().query() {
                Some("move") => tags = format!("{id}.1"),
                Some("missing") => tags.clear(),
                Some("bad") => tags = "42.0".into(),
                Some("deny") => response = response.status(403),
                Some("slow") if asked => return std::future::pending().await,
                Some("reject") if asked => {
                    response = response.status(503).header("retry-after", "0");
                    body = r#"{"kind":"Status","status":"Failure","code":503,"reason":"ServiceUnavailable"}"#.into();
                }
                _ => (),
            }
            if !tags.is_empty() {
                response = response.header(AFFINITY, tags);
            }
            response.body(Full::new(Bytes::from(body)))
        });
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service),
        );
        let (tx, task) = http2::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(task);
        let authority = format!("localhost:{id}");
        let addr = ([127, 0, 0, 1], id).into();
        peers.push((authority.clone(), addr));
        slot.conn.lock().await.1 = Some(Connection {
            authority,
            addr,
            tx,
            draining: Arc::default(),
        });
    }
    let mut routes = c.0.routes.write().unwrap();
    routes.update(peers, slots.len());
    routes.checked = Some(Instant::now());
    drop(routes);
    c
}

async fn call(c: &Client, method: Method, path: &str) -> (u32, bool) {
    timeout(
        Duration::from_secs(2),
        c.call(method, path, "", Bytes::new()),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn repeated_requests_reach_the_leader() {
    assert!(!toml::from_str::<Config>("").unwrap().affinity);
    for (enabled, n, expected) in [(false, 3, 20), (true, 1, 0), (true, 0, 60)] {
        let c = peers(enabled, n).await;
        let active = enabled && n != 1;
        assert_eq!(c.0.affinity.is_some(), active);
        let mut local = 0;
        let methods = [Method::GET, Method::PUT, Method::PATCH, Method::DELETE];
        for i in 0..63 {
            let (peer, asked) = call(&c, methods[i % 4].clone(), KEY).await;
            assert_eq!(asked, active);
            if i >= 3 && peer == 3 {
                local += 1;
            }
        }
        assert_eq!(local, expected);
        assert_eq!(c.retry_stats().retries, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_known_leader_is_reachable_from_any_start_in_a_large_pool() {
    let c = peers(true, 192).await;
    // After learning peer 3, round-robin starts just past it. A scan of 128
    // consecutive slots would miss the leader for the next 64 requests.
    for expected in [1, 2, 3, 3] {
        assert_eq!(call(&c, Method::GET, KEY).await, (expected, true));
    }
}

#[tokio::test(start_paused = true)]
async fn affinity_is_scoped_and_drops_stale_hints() {
    let mut c = peers(true, 3).await;
    // Force every scope and path into the same bucket.
    Arc::get_mut(&mut c.0).unwrap().affinity = Some(Box::new([AtomicU64::default()]));
    let leader = |c: &Client, path| c.affinity(&Method::GET, path, false).unwrap().leader();
    for _ in 0..3 {
        call(&c, Method::GET, KEY).await;
    }
    assert_eq!(leader(&c, KEY), 3);
    assert_eq!(leader(&c.platform(), KEY), 0);
    assert_eq!(leader(&c.tenant("other"), KEY), 0);
    assert_eq!(leader(&c, "/apis/g/v/things/a"), 0);
    for path in [
        "/apis/g/v/things",
        "/apis/g/v/namespaces/n/things",
        "/tenon/cells",
        "/apis/g/v/things/x?watch=true",
        "/apis/g/v/things/x?%77atch=1",
    ] {
        assert!(!call(&c, Method::GET, path).await.1);
    }
    assert!(!call(&c, Method::POST, KEY).await.1);
    assert!(c.affinity(&Method::GET, KEY, true).is_none());
    assert_eq!(
        call(&c, Method::GET, &format!("{KEY}?move")).await,
        (3, true)
    );
    assert_eq!(leader(&c, KEY), 1);
    assert_eq!(call(&c, Method::PATCH, KEY).await, (1, true));
    let primary = c.0.pool.slots.read().unwrap().all[2].clone();
    for query in ["missing", "bad", "deny", "reject", "slow"] {
        let path = format!("{KEY}?{query}");
        let method = if query == "reject" {
            Method::PATCH
        } else {
            Method::GET
        };
        let result = c.call::<(u32, bool)>(method, &path, "", Bytes::new()).await;
        match query {
            "deny" => assert_eq!(result.unwrap_err().code, 403),
            "reject" | "slow" => assert!(matches!(result, Ok((1 | 2, false)))),
            _ => assert_eq!(result.unwrap(), (3, true)),
        }
        assert_eq!(leader(&c, KEY), 0, "{query}");
        assert_eq!(primary.issuer.load(Ordering::Relaxed), 3);
        call(&c, Method::GET, KEY).await;
    }
    assert_eq!(c.retry_stats().hedges, 1);
    assert_eq!(c.retry_stats().retries, 1);
    assert_eq!(c.retry_stats().wait_ms, 0);
}

#[tokio::test(start_paused = true)]
async fn affinity_spills_hot_keys_and_skips_unavailable_connections() {
    let c = peers(true, 3).await;
    let pool = &c.0.pool;
    for _ in 0..3 {
        call(&c, Method::GET, KEY).await;
    }
    let slots = pool.slots.read().unwrap().all.clone();
    let hot = &slots[2];
    // Multiple connections can reach one issuer. Use both, even on ties.
    let relabel = |issuer| {
        let _guard = slots[1].conn.try_lock().unwrap();
        pool.set_issuer(&Reservation::new(&slots, 1, false), issuer);
    };
    relabel(3);
    let used: BTreeSet<_> = (0..3).map(|_| pool.reserve(false, 3).i).collect();
    assert_eq!(used, [1, 2].into());
    relabel(2);
    let held: Vec<_> = (0..96).map(|_| pool.reserve(false, 3)).collect();
    assert!(hot.unary.load(Ordering::Relaxed) <= 40);
    drop(held);
    hot.watches.store(WATCH_STREAMS, Ordering::Relaxed);
    assert_ne!(pool.reserve(false, 3).i, 2);
    hot.watches.store(0, Ordering::Relaxed);
    let old = hot.conn.lock().await.1.clone().unwrap();
    old.draining.store(true, Ordering::Release);
    assert_ne!(pool.reserve(false, 3).i, 2);
    // Stop a reconnect at DNS and then deliver a late response from the old peer.
    let _lookup = c.0.lookup.lock().await;
    let reconnect = Reservation::new(&slots, 2, false);
    assert!(c.conn(&reconnect, Instant::now()).await.is_err());
    assert_eq!(hot.issuer.load(Ordering::Relaxed), 0);
    hot.conn.lock().await.1 = slots[0].conn.lock().await.1.clone();
    let mut headers = hyper::HeaderMap::new();
    headers.insert(AFFINITY, HeaderValue::from_static("3.3"));
    c.affinity(&Method::GET, KEY, false)
        .unwrap()
        .update(pool, &reconnect, &old, Some(&headers));
    assert_eq!(hot.issuer.load(Ordering::Relaxed), 0);
    assert!(!pool.slots.read().unwrap().by_issuer.contains_key(&3));
}

#[test]
fn reject_ambiguous_or_invalid_tags() {
    let mut headers = hyper::HeaderMap::new();
    for raw in [
        "",
        "1",
        ".1",
        "0.2",
        "1.0",
        "+1.2",
        "1.+2",
        "1.2.3",
        "1.4294967296",
        "a.2",
    ] {
        headers.insert(AFFINITY, HeaderValue::from_static(raw));
        assert_eq!(affinity_tags(&headers), None, "{raw}");
    }
    headers.insert(AFFINITY, HeaderValue::from_static("4294967295.1"));
    assert_eq!(affinity_tags(&headers), Some((u32::MAX, 1)));
    headers.append(AFFINITY, HeaderValue::from_static("1.2"));
    assert_eq!(affinity_tags(&headers), None);
}
