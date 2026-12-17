mod tls;

/// Give every child in this test binary a distinct port, even before it binds.
/// Stay below Linux's default ephemeral range so outgoing connections don't take it.
fn port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = 20000 + (std::process::id().wrapping_mul(97).wrapping_add(n) % 12000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}

mod cluster {
    //! Multi-process test: 1 coordinator + 3 `tenon node`s over real mTLS. Creates objects via one
    //! node (most writes forwarded) and reads them back from every node; a watch through node 3 (a
    //! follower / non-member of most groups) sees every event once, in rev order, with bookmarks,
    //! including across `kill -9` of a node that leads groups (or gets 410 / an end and relists).

    use crate::port;
    use crate::tls::{ca, cert, cert_with, dir};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct Kill(Vec<Child>);

    impl Drop for Kill {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    fn spawn(d: &Path, args: &[String]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_tenon"))
            .args(args)
            .current_dir(d)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(d.join(format!("{}.log", args[2]))).unwrap()))
            .spawn()
            .unwrap()
    }

    /// (status, body) of an HTTPS request as the admin client.
    fn curl(d: &Path, port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
        curl_as(d, port, "admin", method, path, body)
    }

    fn curl_as(
        d: &Path,
        port: u16,
        user: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, String) {
        request(d, port, user, method, path, body, "")
    }

    fn request(
        d: &Path,
        port: u16,
        user: &str,
        method: &str,
        path: &str,
        body: &str,
        scope: &str,
    ) -> (u16, String) {
        let out = Command::new("curl")
            .args(["-H", &format!("Tenon-Scope: {scope}")])
            .args([
                "-s",
                "--max-time",
                "40",
                "--cacert",
                "ca.crt",
                "--cert",
                &format!("{user}.crt"),
                "--key",
                &format!("{user}.key"),
            ])
            .args([
                "-X",
                method,
                "-H",
                if method == "PATCH" {
                    "Content-Type: application/merge-patch+json"
                } else {
                    "Content-Type: application/json"
                },
                "-w",
                "\n%{http_code}",
            ])
            .args(["--data-binary", body])
            .arg(format!("https://127.0.0.1:{port}{path}"))
            .current_dir(d)
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        let (b, code) = s.rsplit_once('\n').unwrap_or(("", "0"));
        (code.trim().parse().unwrap_or(0), b.to_string())
    }

    const NS: &str = "/apis/tenon.io/v1/tenonnamespaces";
    const STREAMS: &str = "/apis/tenon.io/v1/namespaces/demo/tenonstreams";

    /// `tenon node` args; `seeds`: optional `--node` flags (peers are learned from the state).
    fn node(i: usize, api: u16, peer: u16, coord: &str, seeds: &[String]) -> Vec<String> {
        let id = i.to_string();
        let mut a: Vec<String> =
            ["node", "--id", &id, "--listen", &format!("127.0.0.1:{api}")].map(String::from).into();
        for x in ["--cert", "srv.crt", "--key", "srv.key", "--client-ca", "ca.crt"] {
            a.push(x.into());
        }
        a.extend(["--data".into(), format!("data{id}"), "--cores".into(), "2".into()]);
        a.extend(["--bookmark-interval".into(), "1s".into()]);
        a.extend(["--peer-listen".into(), format!("127.0.0.1:{peer}")]);
        a.extend(["--peer-cert".into(), format!("n{id}.crt"), "--peer-key".into()]);
        a.extend([format!("n{id}.key"), "--peer-ca".into(), "peer-ca.crt".into()]);
        a.extend(["--coordinator".into(), coord.into()]);
        for n in seeds {
            a.extend(["--node".into(), n.clone()]);
        }
        a
    }

    /// Starts the coordinator and `n` nodes; returns their API ports and the --coordinator flag.
    fn start(d: &Path, n: usize, procs: &mut Kill, extra: &[&str]) -> (Vec<u16>, String) {
        let (ap, coord, args) = setup(d, n, extra);
        procs.0.extend(args.iter().map(|a| spawn(d, a)));
        serving(d, &ap, procs);
        (ap, coord)
    }

    /// Certificates and ports for the coordinator and `n` nodes; returns the nodes' API ports, the
    /// --coordinator flag and the process args (the coordinator's first).
    fn setup(d: &Path, n: usize, extra: &[&str]) -> (Vec<u16>, String, Vec<Vec<String>>) {
        ca(d, "ca");
        ca(d, "peer-ca");
        cert(d, "peer-ca", "c10", "tenon:coordinator:10");
        for i in 1..=n {
            cert(d, "peer-ca", &format!("n{i}"), &format!("tenon:node:{i}"));
        }
        let srv = "extendedKeyUsage=serverAuth\\nsubjectAltName=IP:127.0.0.1";
        cert_with(d, "ca", "srv", "/CN=localhost", srv);
        cert_with(d, "ca", "admin", "/CN=admin/O=system:masters", "extendedKeyUsage=clientAuth");
        let cp = port();
        let (pp, ap): (Vec<u16>, Vec<u16>) = (0..n).map(|_| (port(), port())).unzip();
        let s = |v: &str| v.to_string();
        let coord = format!("10=127.0.0.1:{cp}");
        let nodes: Vec<String> = (0..n).map(|i| format!("{}=127.0.0.1:{}", i + 1, pp[i])).collect();
        let mut c = vec![s("coordinator"), s("--id"), s("10"), s("--listen")];
        c.push(format!("127.0.0.1:{cp}"));
        for a in ["--cert", "c10.crt", "--key", "c10.key", "--ca", "peer-ca.crt", "--data", "coord"]
        {
            c.push(s(a));
        }
        c.extend(extra.iter().map(|a| s(a)));
        c.extend([s("--coordinator"), coord.clone()]);
        for n in &nodes {
            c.extend([s("--node"), n.clone()]);
        }
        let mut args = vec![c];
        args.extend((0..n).map(|i| node(i + 1, ap[i], pp[i], &coord, &nodes)));
        (ap, coord, args)
    }

    /// Waits until every node in `ap` serves a list (its merged stream is ready).
    fn serving(d: &Path, ap: &[u16], procs: &mut Kill) {
        let t = Instant::now();
        for &p in ap {
            while curl(d, p, "GET", NS, "").0 != 200 {
                assert!(t.elapsed() < Duration::from_secs(30), "cluster not ready");
                for c in &mut procs.0 {
                    assert!(c.try_wait().unwrap().is_none(), "a tenon process exited");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Creates `name` via node port `p`, retrying unavailability (a lost create shows up as 409).
    fn create(d: &Path, p: u16, name: &str) {
        let body = format!(r#"{{"metadata":{{"name":"{name}"}}}}"#);
        let t = Instant::now();
        loop {
            let (code, b) = curl(d, p, "POST", NS, &body);
            if code == 201 {
                return;
            }
            if code == 409 && b.contains("AlreadyExists") {
                // A lost create shows up as 409: confirm that it was really applied.
                let (code, b) = curl(d, p, "GET", &format!("{NS}/{name}"), "");
                assert_eq!(code, 200, "create {name}: 409 but not created: {b}");
                return;
            }
            assert!(
                [0, 500, 503, 504].contains(&code) && t.elapsed() < Duration::from_secs(60),
                "create {name}: {code} {b}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// A `curl -N` watch through node port `p` from `rv`, streaming into `file`.
    fn watch(d: &Path, p: u16, rv: u64, file: &str) -> Child {
        let url = format!(
            "https://127.0.0.1:{p}{NS}?watch=1&allowWatchBookmarks=true&resourceVersion={rv}&timeoutSeconds=60"
        );
        Command::new("curl")
            .args(["-sN", "--cacert", "ca.crt", "--cert", "admin.crt", "--key", "admin.key", &url])
            .current_dir(d)
            .stdout(std::fs::File::create(d.join(file)).unwrap())
            .spawn()
            .unwrap()
    }

    /// (names, rv) of a list.
    fn list(d: &Path, p: u16) -> (Vec<String>, u64) {
        let (code, b) = curl(d, p, "GET", NS, "");
        assert_eq!(code, 200, "{b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let names = v["items"].as_array().unwrap().iter();
        let names = names.map(|o| o["metadata"]["name"].as_str().unwrap().to_string());
        let rv = v["metadata"]["resourceVersion"].as_str().unwrap().parse().unwrap();
        (names.collect(), rv)
    }

    /// Follows watches through node port `p` until every name in `want` was seen; asserts each
    /// watch session delivers events in strictly increasing rev order without duplicates and with
    /// non-decreasing bookmarks; relists on 410 or when a session ends. Returns (bookmarks, relists).
    fn follow(
        d: &Path,
        p: u16,
        mut rv: u64,
        want: &[String],
        seen: &mut Vec<String>,
    ) -> (usize, usize) {
        let (mut bookmarks, mut relists, mut k) = (0, 0, 0);
        let t = Instant::now();
        'session: loop {
            k += 1;
            let file = format!("watch{k}.out");
            let mut w = watch(d, p, rv, &file);
            let mut done = 0;
            loop {
                assert!(
                    t.elapsed() < Duration::from_secs(60),
                    "watch: missing {:?}",
                    missing(want, seen)
                );
                let out = std::fs::read_to_string(d.join(&file)).unwrap_or_default();
                // curl appends frames as they arrive: the last line may still be partial.
                let out = &out[..out.rfind('\n').map_or(0, |i| i + 1)];
                let lines: Vec<&str> = out.lines().collect();
                for l in &lines[done..] {
                    let v: serde_json::Value = serde_json::from_str(l).unwrap();
                    let typ = v["type"].as_str().unwrap();
                    if typ == "ERROR" {
                        assert_eq!(v["object"]["code"], 410, "{l}");
                        let _ = w.kill();
                        let (names, r) = list(d, p);
                        (rv, relists) = (r, relists + 1);
                        seen.extend(
                            names.into_iter().filter(|n| !seen.contains(n)).collect::<Vec<_>>(),
                        );
                        continue 'session;
                    }
                    let r: u64 = v["object"]["metadata"]["resourceVersion"]
                        .as_str()
                        .unwrap()
                        .parse()
                        .unwrap();
                    if typ == "BOOKMARK" {
                        assert!(r >= rv, "bookmark {r} < {rv}");
                        bookmarks += 1;
                    } else {
                        assert!(r > rv, "{typ} rev {r} <= {rv}: out of order / dup");
                        let name = v["object"]["metadata"]["name"].as_str().unwrap().to_string();
                        assert!(!seen.contains(&name), "duplicate ADDED {name}");
                        seen.push(name);
                    }
                    rv = r;
                }
                done = lines.len();
                if missing(want, seen).is_empty() && bookmarks > 0 {
                    let _ = w.kill();
                    let _ = w.wait();
                    return (bookmarks, relists);
                }
                if w.try_wait().unwrap().is_some() {
                    // Session ended (node closed it): resume from the last rv like a reflector.
                    continue 'session;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    fn missing(want: &[String], seen: &[String]) -> Vec<String> {
        want.iter().filter(|n| !seen.contains(n)).cloned().collect()
    }

    /// Names delivered by a watch from 0 (initial scan) until every name in `want` was seen. Unlike
    /// `follow`, it only asserts completeness: the scan may race concurrent writes, so a key can
    /// legitimately be delivered more than once or out of order.
    fn watch_zero_until(d: &Path, p: u16, want: &[String]) -> usize {
        let file = format!("watch-zero-{p}.out");
        let url = format!("https://127.0.0.1:{p}{NS}?watch=1&resourceVersion=0&timeoutSeconds=30");
        let mut w = Command::new("curl")
            .args([
                "-sN",
                "--max-time",
                "40",
                "--cacert",
                "ca.crt",
                "--cert",
                "admin.crt",
                "--key",
                "admin.key",
                &url,
            ])
            .current_dir(d)
            .stdout(std::fs::File::create(d.join(&file)).unwrap())
            .spawn()
            .unwrap();
        let t = Instant::now();
        loop {
            let out = std::fs::read_to_string(d.join(&file)).unwrap_or_default();
            let names: Vec<String> = out
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter_map(|v| v["object"]["metadata"]["name"].as_str().map(String::from))
                .collect();
            let left = missing(want, &names);
            if left.is_empty() {
                let _ = w.kill();
                let _ = w.wait();
                return names.len();
            }
            assert!(t.elapsed() < Duration::from_secs(30), "watch from 0 missing {left:?}");
            assert!(w.try_wait().unwrap().is_none(), "watch from 0 ended: missing {left:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Lists through `p` while topology changes; a list that outlives an epoch change retries
    /// internally (Stale/NotLeader), so it must still return every object that exists by the end.
    fn list_during(d: &Path, p: u16, least: usize) -> usize {
        let t = Instant::now();
        loop {
            let (code, b) = curl(d, p, "GET", NS, "");
            if code == 200 {
                let v: serde_json::Value = serde_json::from_str(&b).unwrap();
                let n = v["items"].as_array().unwrap().len();
                assert!(n >= least, "list during split returned {n} < {least}");
                return n;
            }
            assert!(t.elapsed() < Duration::from_secs(10), "list during split: {code} {b}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn create_stream(d: &Path, p: u16, max: usize, policy: &str) -> tenon_client::Meta {
        let obj = serde_json::json!({
            "metadata":{"name":"log"},
            "spec":{"retention":{"maxBytes":max,"maxAge":"1h","whenFull":policy}}
        });
        let (code, body) = curl(d, p, "POST", STREAMS, &obj.to_string());
        assert_eq!(code, 201, "{body}");
        let stream: tenon_client::Object = serde_json::from_str(&body).unwrap();
        assert_eq!(stream.rest["kind"], "TenonStream");
        stream.metadata
    }

    #[tokio::test]
    async fn native_stream_concurrent_batches_survive_restart_split_and_failover() {
        use serde_json::json;
        use tenon::{node, obj, repl::coord::ClusterState};
        use tenon_client::stream::{Append, Read, Record};
        use tenon_client::{Api, Client, Config, Object};

        let d = dir("cluster-stream");
        let (ap, _, args) = setup(&d, 3, &["--groups", "12"]);
        let boot = || {
            let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
            serving(&d, &ap, &mut procs);
            procs
        };
        let api = |port| {
            let client = Client::new(&Config {
                servers: vec![format!("127.0.0.1:{port}")],
                ca: d.join("ca.crt").display().to_string(),
                cert: d.join("admin.crt").display().to_string(),
                key: d.join("admin.key").display().to_string(),
                ..Default::default()
            })
            .unwrap();
            Api::<Object>::new(&client, "tenon.io/v1", "tenonstreams")
        };
        let procs = boot();
        create(&d, ap[0], "demo");
        let stream = create_stream(&d, ap[0], 1 << 20, "Reject");
        let uid = stream.uid;
        let key = ("demo".into(), "log".into());
        let batch = |id: u8| Append {
            uid: uid.clone(),
            producer: Some(format!("writer-{id}")),
            sequence: Some(1),
            records: (0..2)
                .map(|i| Record {
                    headers: json!({"writer":id}),
                    payload: vec![id, i, 255],
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        // Race a batch large enough for a staged block with an inline batch on another node.
        let (mut a, b) = (batch(1), batch(2));
        a.records[0].payload.resize(80 << 10, 42);
        let (one, two) = (api(ap[0]), api(ap[1]));
        let (x, y) = tokio::join!(one.append(&key, &a), two.append(&key, &b));
        let (x, y) = (x.unwrap(), y.unwrap());
        let order = if x.first == 1 { [&a, &b] } else { [&b, &a] };
        let mut ranges = [(x.first, x.last), (y.first, y.last)];
        ranges.sort_unstable();
        assert_eq!(ranges, [(1, 2), (3, 4)]);
        drop(procs);

        let mut procs = boot();
        let log = api(ap[2]);
        let parent = log.get(&key.0, &key.1).await.unwrap();
        assert_eq!(parent.metadata.resource_version, stream.resource_version);

        // With 12 groups, demo/log falls in the half of group 3 that moves to group 12.
        repartition(&d, ap[0], &["split", "3"]);
        until(&d, ap[2], "stream split pruned", |s| {
            s["topo"].as_array().unwrap().len() == 1 && s["groups"].as_array().unwrap().len() == 13
        });
        let retry = log.append(&key, &a).await.unwrap();
        assert_eq!((retry.first, retry.last), (x.first, x.last));
        let mut changed = a.clone();
        changed.records[0].payload.push(42);
        assert_eq!(log.append(&key, &changed).await.unwrap_err().code, 409);

        // Lose the new owner's leader, then read and extend the log through a survivor.
        let (code, body) = curl(&d, ap[2], "GET", "/tenon/admin/nodes", "");
        assert_eq!(code, 200, "{body}");
        let state: ClusterState = serde_json::from_str(&body).unwrap();
        let group = node::route(&state, &obj::data_key(obj::STREAM_TYPE, &key.0, &key.1));
        assert_eq!(group, 12);
        let leader = state.groups[group as usize].leader as usize;
        procs.0[leader].kill().unwrap();
        procs.0[leader].wait().unwrap();
        let survivor = ap[leader % ap.len()];
        until(&d, survivor, "live leaders", |s| {
            s["groups"].as_array().unwrap().iter().all(|g| g["leader"] != leader)
        });
        let log = api(survivor);
        let mut read = Read { uid: uid.clone(), limit: 2, ..Default::default() };
        for expected in order {
            let page = log.records(&key, &read).await.unwrap();
            assert_eq!((page.earliest, page.latest, page.next), (1, 4, read.after + 2));
            assert_eq!(page.records.len(), 2);
            for (i, r) in page.records.iter().enumerate() {
                assert_eq!(r.position, read.after + i as u64 + 1);
                assert!(r.timestamp > 0);
                assert_eq!(r.headers, expected.records[i].headers);
                assert!(r.payload == expected.records[i].payload, "bad payload at {}", r.position);
            }
            read.after = page.next;
        }
        let mut next =
            Append { expected_tail: Some(3), uid, records: a.records, ..Default::default() };
        assert_eq!(log.append(&key, &next).await.unwrap_err().code, 409);
        next.expected_tail = Some(4);
        read.headers_only = true;
        read.follow = true;
        read.max_bytes = 128;
        let (page, receipt) = tokio::join!(log.records(&key, &read), log.append(&key, &next));
        assert_eq!(receipt.unwrap().first, 5);
        let page = page.unwrap();
        assert_eq!(page.next, 6);
        assert_eq!(page.records[0].headers, json!({"writer":1}));
        assert!(page.records[0].payload.is_empty());
        drop(procs);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn native_stream_records_rbac_retention_and_seal() {
        use serde_json::{Value, json};

        let d = dir("stream-rbac");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 1, &mut procs, &[]);
        let p = ap[0];
        create(&d, p, "demo");
        let uid = create_stream(&d, p, 8192, "Reject").uid;
        let log = format!("{STREAMS}/log");
        let records = format!("{log}/records");
        let read = format!("{records}?uid={uid}");
        let batch =
            |uid: &str| json!({"uid":uid,"records":[{"payload":vec![255; 5000]}]}).to_string();
        let post = batch(&uid);
        let call = |method: &str, path: &str, body: &str, want: u16| {
            let (code, b) = curl(&d, p, method, path, body);
            assert_eq!(code, want, "{method} {path}: {b}");
            serde_json::from_str::<Value>(&b).unwrap()
        };
        call("POST", STREAMS, r#"{"metadata":{"name":"no-retention"}}"#, 422);
        call("GET", &records, "", 400);
        call("POST", &records, r#"{"records":[{"payload":[0]}]}"#, 400);
        cert_with(&d, "ca", "bob", "/CN=bob", "extendedKeyUsage=clientAuth");
        let roles = "/apis/tenon.io/v1/tenonroles";
        let role = |resource: &str, verbs: &[&str]| {
            json!({"metadata":{"name":"bob"},"rules":[
                {"apiGroups":["tenon.io"],"resources":[resource],"verbs":verbs}
            ]})
            .to_string()
        };
        let binding = json!({"metadata":{"name":"bob"},"roleRef":{"name":"bob"},
            "subjects":[{"kind":"User","name":"bob"}]});
        call("POST", roles, &role("tenonstreams", &["get", "create"]), 201);
        call("POST", "/apis/tenon.io/v1/tenonrolebindings", &binding.to_string(), 201);
        let bob = |method, path: &str, body: &str| curl_as(&d, p, "bob", method, path, body).0;
        assert_eq!(bob("GET", &log, ""), 200);
        assert_eq!(bob("GET", &read, ""), 403);
        assert_eq!(bob("POST", &records, &post), 403);
        let grant = |verb: &str| {
            call("PATCH", &format!("{roles}/bob"), &role("tenonstreams/records", &[verb]), 200);
        };
        grant("create");
        assert_eq!(bob("POST", &records, &post), 201);
        assert_eq!(bob("GET", &read, ""), 403);
        grant("get");
        assert_eq!(bob("GET", &read, ""), 200);
        assert_eq!(bob("POST", &records, &post), 403);
        call("POST", &records, &post, 413);
        call("PATCH", &log, r#"{"spec":{"retention":{"maxBytes":9000}}}"#, 422);
        call("PATCH", &log, r#"{"spec":{"sealed":true}}"#, 200);
        call("PATCH", &log, r#"{"spec":{"sealed":false}}"#, 422);
        let small = json!({"uid":uid,"records":[{"payload":[0]}]});
        call("POST", &records, &small.to_string(), 409);
        let page = call("GET", &read, "", 200);
        assert_eq!(page["sealed"], true);
        assert_eq!(page["latest"], 1);
        assert_eq!(page["records"][0]["payload"], json!(vec![255; 5000]));

        call("DELETE", &log, "{}", 200);
        let new_uid = create_stream(&d, p, 8192, "ExpireOldest").uid;
        call("GET", &read, "", 409);
        call("POST", &records, &post, 409);
        let post = batch(&new_uid);
        for i in 1..=3 {
            assert_eq!(call("POST", &records, &post, 201)["last"], i);
        }
        let read = format!("{records}?uid={new_uid}");
        let gap = call("GET", &format!("{read}&after=1"), "", 410);
        assert_eq!(gap["details"]["earliest"], 3);
        let page = call("GET", &format!("{read}&after=2"), "", 200);
        assert_eq!(page["earliest"], 3);
        assert_eq!(page["records"][0]["position"], 3);
        drop(procs);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn cell_transactions_split_and_recovery() {
        use serde_json::{Value, json};
        const ADMIN: &str = "/tenon/admin/nodes";
        const TENANTS: &str = "/apis/tenon.io/v1/tenontenants";
        const TX: &str = "/apis/tenon.io/v1/transactions";
        let d = dir("cells");
        let (ap, _, mut args) = setup(&d, 3, &["--cells", "3", "--groups", "12"]);
        for a in &mut args[1..] {
            a.extend(["--cells".into(), "3".into()]);
        }
        let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        let call = |i: usize, scope: &str, method: &str, path: &str, body: Value, want: u16| {
            // Serving the platform doesn't wait for other cells to load their schemas.
            let start = Instant::now();
            loop {
                let (s, b) = request(&d, ap[i], "admin", method, path, &body.to_string(), scope);
                if s == 503
                    && b.contains("cell metadata is recovering")
                    && start.elapsed() < Duration::from_secs(20)
                {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                assert_eq!(s, want, "{i} {scope} {method} {path}: {b}");
                break serde_json::from_str::<Value>(&b).unwrap();
            }
        };
        let mut scopes = vec![];
        for cell in [1, 2] {
            let name = format!("cell-{cell}");
            let t = call(
                0,
                "",
                "POST",
                TENANTS,
                json!({"metadata":{"name":name},"spec":{"cell":cell}}),
                201,
            );
            let scope = format!("tenant/{}", t["metadata"]["uid"].as_str().unwrap());
            let writes: Vec<_> = (0..24)
                .map(|i| {
                    json!({
                        "verb":"create", "apiVersion":"tenon.io/v1", "resource":"tenonnamespaces",
                        "object":{"metadata":{"name":format!("n{i}"),"labels":{"source":name}}}
                    })
                })
                .collect();
            let read = json!({"apiVersion":"tenon.io/v1", "resource":"tenonnamespaces", "name":"n0", "platform":true});
            call(0, &scope, "POST", TX, json!({"reads":[read],"writes":writes}), 400);
            call(0, &scope, "POST", TX, json!({"writes":writes}), 200);
            scopes.push((scope, name));
        }
        let verify = |i| {
            for (scope, name) in &scopes {
                let l = call(i, scope, "GET", NS, Value::Null, 200);
                let rows = l["items"].as_array().unwrap();
                assert_eq!(rows.len(), 24);
                assert!(rows.iter().all(|o| o["metadata"]["labels"]["source"] == *name));
                let start = Instant::now();
                loop {
                    let (s, b) = request(&d, ap[i], "admin", "GET", "/tenon/usage", "", scope);
                    if s == 200 && serde_json::from_str::<Value>(&b).unwrap()["objects"] == 24 {
                        break;
                    }
                    assert!(start.elapsed() < Duration::from_secs(20), "{scope}: {s} {b}");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            assert!(list(&d, ap[i]).0.is_empty());
        };
        verify(0);
        let a = call(1, "", "POST", &format!("{ADMIN}?cell=1"), json!({"Split":0}), 200);
        assert_eq!(a["groups"].as_array().unwrap().len(), 5);
        let b = call(1, "", "GET", &format!("{ADMIN}?cell=2"), Value::Null, 200);
        assert_eq!(b["groups"].as_array().unwrap().len(), 4);
        verify(2);
        drop(procs);
        let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        verify(1);
        for (scope, name) in &scopes {
            let path = format!("{TENANTS}/{name}");
            call(1, "", "DELETE", &path, json!({}), 200);
            let start = Instant::now();
            while curl(&d, ap[1], "GET", &path, "").0 != 404 {
                assert!(
                    start.elapsed() < Duration::from_secs(30),
                    "{scope} did not finish deletion"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            call(1, scope, "GET", NS, Value::Null, 403);
        }
        drop(procs);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn three_nodes_forward_watch_and_failover() {
        let d = dir("cluster");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &[]);
        let (_, rv) = list(&d, ap[2]);
        let names: Vec<String> = (0..12).map(|i| format!("ns{i}")).collect();
        for (i, n) in names[..6].iter().enumerate() {
            create(&d, ap[i % 2], n);
        }
        for n in &names[..6] {
            for &p in &ap {
                let (code, b) = curl(&d, p, "GET", &format!("{NS}/{n}"), "");
                assert_eq!(code, 200, "get {n} from :{p}: {b}");
            }
        }
        // One watch through node 3 across `kill -9` of node 1 (it leads about a third of the
        // groups), issued once node 3's watch has delivered the first 6 events.
        let mut n1 = procs.0.remove(1);
        let (d2, p2, rest) = (d.clone(), ap[1], names[6..].to_vec());
        let killer = std::thread::spawn(move || {
            while !std::fs::read_to_string(d2.join("watch1.out"))
                .is_ok_and(|o| o.contains("\"ns5\""))
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = n1.kill();
            let _ = n1.wait();
            for n in &rest {
                create(&d2, p2, n);
            }
        });
        let (b, relists) = follow(&d, ap[2], rv, &names, &mut vec![]);
        killer.join().unwrap();
        assert!(b > 0, "no bookmarks");
        eprintln!("bookmarks {b}, relists after failover: {relists}");
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Transactions sent to every node, most forwarded to their groups' leaders (`Frame::Txn`), most
    /// across groups (two-phase commit): an absence condition and creates of two keys commit, and the
    /// same transaction again fails.
    #[test]
    fn forwarded_transactions() {
        let d = dir("cluster-txn");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &[]);
        for i in 0..9 {
            let k = |n: &str| {
                format!(r#""apiVersion":"tenon.io/v1","resource":"tenonnamespaces","name":"{n}""#)
            };
            let w = |n: &str| {
                format!(r#"{{{},"verb":"create","object":{{"metadata":{{"name":"{n}"}}}}}}"#, k(n))
            };
            let (t, u) = (format!("t{i}"), format!("u{i}"));
            let body = format!(r#"{{"reads":[{{{}}}],"writes":[{},{}]}}"#, k(&t), w(&t), w(&u));
            let (p, t0, mut retried) = (ap[i % 3], Instant::now(), false);
            loop {
                let (code, b) = curl(&d, p, "POST", "/apis/tenon.io/v1/transactions", &body);
                // A retried transaction that applied meanwhile fails its condition.
                if code == 200 || (retried && code == 409) {
                    break;
                }
                assert!(
                    [0, 429, 500, 503, 504].contains(&code)
                        && t0.elapsed() < Duration::from_secs(60),
                    "transaction t{i}: {code} {b}"
                );
                retried = true;
                std::thread::sleep(Duration::from_millis(100));
            }
            // (In another group than t's, u's create fails before t's group checks the condition.)
            let (code, b) = curl(&d, p, "POST", "/apis/tenon.io/v1/transactions", &body);
            let failed = b.contains("reads[0] changed") || b.contains("writes[1]: ");
            assert!(code == 409 && failed, "{code} {b}");
            for &q in &ap {
                for n in [&t, &u] {
                    let (code, b) = curl(&d, q, "GET", &format!("{NS}/{n}"), "");
                    assert_eq!(code, 200, "get {n} from :{q}: {b}");
                }
            }
        }
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `curl` until a reply other than unavailability or a type not known yet (a lost write's
    /// retry may answer 404 or 409).
    fn settled(d: &Path, p: u16, method: &str, path: &str, body: &str) -> (u16, String) {
        let t = Instant::now();
        loop {
            let (code, b) = curl(d, p, method, path, body);
            let unknown = code == 404 && b.contains(r#"resource \""#);
            if !unknown && ![0, 429, 500, 503, 504].contains(&code) {
                return (code, b);
            }
            assert!(t.elapsed() < Duration::from_secs(60), "{method} {path}: {code} {b}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The namespace controller's internal writes must carry the resource's version and indexes:
    /// a forwarded write gets them from `ctx_for`, while a local one would otherwise 404 or leave
    /// its index entries behind.
    #[test]
    fn namespace_delete_uses_resource_context() {
        let d = dir("cluster-nsdel");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &[]);
        create(&d, ap[1], "demo");
        let trd = r#"{"metadata":{"name":"gadgets.nsdel.tenon.io"},"spec":{"group":"nsdel.tenon.io",
        "scope":"Namespaced","names":{"plural":"gadgets","kind":"Gadget"},
        "versions":[{"name":"v1","served":true}],
        "indexes":[{"name":"address","fields":["spec.address"],"unique":true}]}}"#;
        let (code, b) = curl(&d, ap[0], "POST", "/apis/tenon.io/v1/tenonresourcedefinitions", trd);
        assert_eq!(code, 201, "{b}");
        let body = |i: usize, ns: &str| {
            format!(
                r#"{{"metadata":{{"name":"g{i}","namespace":"{ns}"}},"spec":{{"address":"10.0.0.{i}"}}}}"#
            )
        };
        let gadgets = |ns: &str| format!("/apis/nsdel.tenon.io/v1/namespaces/{ns}/gadgets");
        for i in 0..24 {
            let (code, b) = settled(&d, ap[i % 3], "POST", &gadgets("demo"), &body(i, "demo"));
            assert_eq!(code, 201, "g{i}: {b}");
        }
        let (code, b) = curl(&d, ap[2], "DELETE", &format!("{NS}/demo"), "");
        assert_eq!(code, 200, "{b}");
        for &p in &ap {
            let t = Instant::now();
            loop {
                let (code, b) = curl(&d, p, "GET", &format!("{NS}/demo"), "");
                if code == 404 {
                    break;
                }
                assert!(
                    t.elapsed() < Duration::from_secs(15),
                    "namespace still present on :{p}: {code} {b}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        // The deleted objects' unique index values must be reusable from every node.
        create(&d, ap[0], "other");
        for i in 0..24 {
            let (code, b) = settled(&d, ap[i % 3], "POST", &gadgets("other"), &body(i, "other"));
            assert_eq!(code, 201, "unique value 10.0.0.{i} still held: {b}");
        }
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Declared indexes across nodes: writes sent to every node, mostly forwarded to their keys'
    /// leaders, change index values in other groups (transactions planned by the sending node,
    /// `Frame::Txn`); a unique value is taken from every node, and lists and transaction index
    /// reads from every node see each value's members.
    #[test]
    fn forwarded_index_changes() {
        let d = dir("cluster-ix");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &[]);
        create(&d, ap[0], "demo");
        let trd = r#"{"metadata":{"name":"hosts.ix.tenon.io"},"spec":{"group":"ix.tenon.io",
        "scope":"Namespaced","names":{"plural":"hosts","kind":"Host"},
        "versions":[{"name":"v1","served":true}],"indexes":[
        {"name":"address","fields":["spec.address"],"unique":true},
        {"name":"owner","fields":["metadata.labels['ix.io/owner']"]}]}}"#;
        let (code, b) =
            settled(&d, ap[0], "POST", "/apis/tenon.io/v1/tenonresourcedefinitions", trd);
        assert_eq!(code, 201, "{b}");
        let hosts = "/apis/ix.tenon.io/v1/namespaces/demo/hosts";
        let host = |n: usize, addr: usize| {
            format!(
                r#"{{"metadata":{{"name":"h{n}","labels":{{"ix.io/owner":"o{}"}}}},"spec":{{"address":"10.0.0.{addr}"}}}}"#,
                n % 2
            )
        };
        for i in 0..12 {
            let (code, b) = settled(&d, ap[i % 3], "POST", hosts, &host(i, i));
            assert!(
                code == 201 || (code == 409 && b.contains("AlreadyExists")),
                "h{i}: {code} {b}"
            );
        }
        for i in 0..12 {
            let (code, b) = settled(&d, ap[i % 3], "POST", hosts, &host(i + 12, i));
            assert!(code == 409 && b.contains("unique index address"), "h{}: {code} {b}", i + 12);
        }
        let (code, b) = settled(&d, ap[1], "DELETE", &format!("{hosts}/h0"), "");
        assert!(code == 200 || code == 404, "{b}");
        let (code, b) = settled(&d, ap[2], "POST", hosts, &host(12, 0));
        assert_eq!(code, 201, "the freed value: {b}");
        let names = |b: &str| {
            let v: serde_json::Value = serde_json::from_str(b).unwrap();
            let items = v["items"].as_array().unwrap().iter();
            let mut n: Vec<String> =
                items.map(|o| o["metadata"]["name"].as_str().unwrap().to_string()).collect();
            n.sort();
            n
        };
        let owned = |o: usize| {
            let mut n: Vec<String> =
                (1..=12).filter(|i| i % 2 == o).map(|i| format!("h{i}")).collect();
            n.sort();
            n
        };
        for &p in &ap {
            for o in 0..2 {
                let path = format!("{hosts}?labelSelector=ix.io%2Fowner%3Do{o}");
                let (code, b) = settled(&d, p, "GET", &path, "");
                assert_eq!((code, names(&b)), (200, owned(o)), ":{p} {b}");
                let read = format!(
                    r#"{{"reads":[{{"apiVersion":"ix.tenon.io/v1","resource":"hosts","index":"owner","values":["o{o}"]}}]}}"#
                );
                let (code, b) = settled(&d, p, "POST", "/apis/tenon.io/v1/transactions", &read);
                let v: serde_json::Value = serde_json::from_str(&b).unwrap();
                let got = names(&v["reads"][0].to_string());
                assert_eq!((code, got), (200, owned(o)), ":{p} {b}");
            }
        }
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// All nodes can stop after their coordinator and return on the same disks.
    #[test]
    fn restart_without_coordinator() {
        let d = dir("cluster-term");
        let (ap, _, mut args) = setup(&d, 3, &[]);
        for a in &mut args[1..] {
            a.extend(["--shutdown-mode".into(), "restart".into()]);
        }
        let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        create(&d, ap[0], "before");
        procs.0[0].kill().unwrap();
        procs.0[0].wait().unwrap();
        terminate(&mut procs.0[1..]);
        procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        create(&d, ap[1], "after");
        for p in ap {
            let (names, _) = list(&d, p);
            for name in ["before", "after"] {
                assert!(names.iter().any(|n| n == name), "missing {name} on {p}");
            }
        }
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn terminate(children: &mut [Child]) {
        for c in children.iter() {
            assert!(
                Command::new("kill")
                    .args(["-TERM", &c.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        for c in children {
            while c.try_wait().unwrap().is_none() {
                assert!(Instant::now() < deadline, "process {} stuck on SIGTERM", c.id());
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(c.wait().unwrap().success());
        }
    }

    fn setup_three_coordinators(d: &Path) -> (Vec<u16>, Vec<Vec<String>>) {
        let (ap, _, mut args) = setup(d, 3, &[]);
        // Three persistent coordinators, each with the same seeds and its own register.
        for id in [11, 12] {
            let addr = format!("127.0.0.1:{}", port());
            cert(d, "peer-ca", &format!("c{id}"), &format!("tenon:coordinator:{id}"));
            for a in &mut args {
                a.extend(["--coordinator".into(), format!("{id}={addr}")]);
            }
            let mut c = args[0].clone();
            for (flag, value) in [
                ("--id", id.to_string()),
                ("--listen", addr),
                ("--cert", format!("c{id}.crt")),
                ("--key", format!("c{id}.key")),
                ("--data", format!("coord{id}")),
            ] {
                let i = c.iter().position(|a| a == flag).unwrap();
                c[i + 1] = value;
            }
            args.insert(1, c);
        }
        (ap, args)
    }

    /// Keep conditional writes flowing through node 2 while node 1 drains and rejoins.
    /// Each writer owns one key and chains the returned version without retrying failures.
    #[test]
    #[ignore = "sustained forwarded writes across six processes"]
    fn restart_under_forwarded_writes() {
        use std::sync::{Arc, mpsc};
        use tenon::{obj, repl::coord::ClusterState};

        let d = dir("cluster-handoff");
        let (ap, mut args) = setup_three_coordinators(&d);
        args[3].extend(
            ["--shutdown-mode", "restart", "--shutdown-delay-duration", "3s"].map(String::from),
        );
        let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        let (restarted, p) = (ap[0], ap[1]);
        let (code, b) = curl(&d, p, "GET", "/tenon/admin/nodes", "");
        assert_eq!(code, 200, "{b}");
        let state: ClusterState = serde_json::from_str(&b).unwrap();
        let keys = (0..1000).map(|i| format!("hot-{i}")).filter(|name| {
            let key = obj::data_key(obj::NAMESPACE_TYPE, "", name);
            state.groups[tenon::node::route(&state, &key) as usize].leader == 1
        });
        const WRITERS: usize = 12;
        let names: Vec<_> = keys.take(WRITERS).collect();
        assert_eq!(names.len(), WRITERS);
        for name in &names {
            create(&d, p, name);
        }
        let handoff = std::thread::scope(|scope| {
            let running = Arc::new(());
            let (tx, rx) = mpsc::channel();
            for name in names {
                let (dir, active, ready) = (&d, Arc::downgrade(&running), tx.clone());
                scope.spawn(move || {
                    let path = format!("{NS}/{name}");
                    let (code, b) = curl(dir, p, "GET", &path, "");
                    assert_eq!(code, 200, "{b}");
                    let mut obj: serde_json::Value = serde_json::from_str(&b).unwrap();
                    for n in 1.. {
                        let last = active.upgrade().is_none();
                        let patch = serde_json::json!({"metadata": {
                            "resourceVersion": obj["metadata"]["resourceVersion"].as_str().unwrap(),
                            "annotations": {"count": n.to_string()}
                        }});
                        let (code, b) = curl(dir, p, "PATCH", &path, &patch.to_string());
                        assert_eq!(code, 200, "PATCH {path} #{n}: {code} {b}");
                        obj = serde_json::from_str(&b).unwrap();
                        assert_eq!(obj["metadata"]["annotations"]["count"], n.to_string());
                        if n == 1 {
                            ready.send(()).unwrap();
                        }
                        if last {
                            let (code, b) = curl(dir, restarted, "GET", &path, "");
                            assert_eq!(code, 200, "{b}");
                            let got: serde_json::Value = serde_json::from_str(&b).unwrap();
                            assert_eq!(got["metadata"]["annotations"]["count"], n.to_string());
                            eprintln!("{name}: {n} checked writes");
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for _ in 0..WRITERS {
                rx.recv_timeout(Duration::from_secs(15)).unwrap();
            }
            // Distinguish a live handoff from election after the old process exits.
            let observer = scope.spawn(|| {
                until(&d, p, "survivors lead", |s| {
                    s["groups"].as_array().unwrap().iter().all(|g| g["leader"] != 1)
                });
                curl(&d, restarted, "GET", "/tenon/admin/nodes", "").0
            });
            terminate(&mut procs.0[3..4]);
            let status = observer.join().unwrap();
            procs.0[3] = spawn(&d, &args[3]);
            serving(&d, &ap, &mut procs);
            drop(running); // One more conditional write per key after rejoin.
            status
        });
        drop(procs);
        std::fs::remove_dir_all(d).unwrap();
        assert_eq!(handoff, 200, "leadership moved only after the old API stopped");
    }

    /// A cold backup starts an independent history. Even acknowledged writes after the cut
    /// disappear; clients must list again rather than carry a revision across the restore.
    #[test]
    fn cold_restore_rolls_back_after_quorum_loss() {
        use std::fs;
        let root = dir("cluster-cold");
        let live = root.join("live");
        let restored = root.join("restored");
        fs::create_dir_all(&live).unwrap();
        fs::create_dir(&restored).unwrap();
        // Ordinal 3 uses a retained generation rather than its bootstrap ID 1003.
        fs::create_dir_all(live.join("data3/host-21003")).unwrap();
        fs::write(live.join("data3/generation"), "21003").unwrap();
        let setup_backup = |d: &Path| {
            let (ap, mut args) = setup_three_coordinators(d);
            cert(d, "peer-ca", "n3", "tenon:node:21003");
            args[5][1] = "--ordinal".into();
            for a in &mut args {
                for pair in a[1..].chunks_exact_mut(2) {
                    if pair[0] == "--node" {
                        pair[1] = pair[1].replacen("3=", "21003=", 1);
                        if d == live {
                            pair[1] = pair[1].replace("127.0.0.1", "localhost");
                        }
                    }
                }
            }
            for a in &mut args[3..] {
                a.extend(["--shutdown-mode".into(), "restart".into()]);
            }
            (ap, args)
        };
        let (ap, args) = setup_backup(&live);
        let start = |d: &Path, ports: &[u16], args: &[Vec<String>]| {
            let mut procs = Kill(args.iter().map(|a| spawn(d, a)).collect());
            serving(d, ports, &mut procs);
            procs
        };
        let mut procs = start(&live, &ap, &args);
        let names: Vec<_> = (0..24).map(|i| format!("saved-{i}")).collect();
        for (i, name) in names.iter().enumerate() {
            create(&live, ap[i % 3], name);
        }
        terminate(&mut procs.0[3..]);
        terminate(&mut procs.0[..3]);
        // Copy only the six stopped data directories, never credentials or running files.
        for dir in ["coord", "coord11", "coord12", "data1", "data2", "data3"] {
            let status = Command::new("cp").arg("-R").arg(live.join(dir)).arg(&restored).status();
            assert!(status.unwrap().success());
        }
        let procs = start(&live, &ap, &args);
        create(&live, ap[0], "discarded");
        assert_eq!(curl(&live, ap[1], "GET", &format!("{NS}/discarded"), "").0, 200);
        drop(procs);
        fs::remove_dir_all(&live).unwrap();

        // A failed TLS handshake still contacts the old cluster. Catch even the first TCP dial.
        let old: Vec<_> = args[3..]
            .iter()
            .map(|a| {
                let addr = a.iter().position(|x| x == "--peer-listen").unwrap() + 1;
                let listener = std::net::TcpListener::bind(&a[addr]).unwrap();
                listener.set_nonblocking(true).unwrap();
                listener
            })
            .collect();

        // Fresh trust roots and ports, same durable peer IDs and core layouts.
        let (ap, mut args) = setup_backup(&restored);
        for a in &mut args[3..] {
            let addr = a.iter().position(|x| x == "--peer-listen").unwrap() + 1;
            a.extend(["--peer-advertise".into(), a[addr].clone()]);
        }
        let mut pinned = args.clone();
        for a in &mut pinned {
            a.extend(["--peer-seeds-only".into(), "true".into()]);
        }
        let mut procs = start(&restored, &ap, &pinned);
        let deadline = Instant::now() + Duration::from_secs(30);
        for &p in &ap {
            while curl(&restored, p, "GET", "/readyz", "").0 != 200 {
                assert!(Instant::now() < deadline, "new address not advertised on {p}");
                std::thread::sleep(Duration::from_millis(100));
            }
            let (got, _) = list(&restored, p);
            assert!(missing(&names, &got).is_empty());
            assert!(!got.iter().any(|n| n == "discarded"));
            watch_zero_until(&restored, p, &names);
        }
        create(&restored, ap[2], "new-history");
        terminate(&mut procs.0[3..]);
        terminate(&mut procs.0[..3]);
        drop(procs);
        // Dynamic discovery resumes with the newly advertised addresses.
        let procs = start(&restored, &ap, &args);
        for p in ap {
            let (got, _) = list(&restored, p);
            assert!(missing(&names, &got).is_empty());
            assert!(got.iter().any(|n| n == "new-history"));
            assert!(!got.iter().any(|n| n == "discarded"));
        }
        drop(procs);
        for listener in old {
            assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// Restart one node at a new address, then every node on its data, leaving the cluster idle: lists and
    /// watches are served again without any write (every group's stream watermark must reach the
    /// sequencer position, which no grant moves). First with the coordinators up, then restarted too.
    #[test]
    fn full_restart_serves_lists_and_watches_without_writes() {
        let d = dir("cluster-restart");
        let (ap, mut args) = setup_three_coordinators(&d);
        let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        assert!(matches!(
            std::fs::File::open(d.join("coord/LOCK")).unwrap().try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        let names: Vec<String> = (0..24).map(|i| format!("r{i}")).collect();
        for (i, n) in names.iter().enumerate() {
            create(&d, ap[i % 3], n);
        }
        let last = args.last_mut().unwrap();
        let i = last.iter().position(|a| a == "--peer-listen").unwrap();
        let moved = format!("127.0.0.1:{}", port());
        last[i + 1] = moved.clone();
        last.extend(["--peer-advertise".into(), moved]);
        for from in [5, 3, 0] {
            for c in &mut procs.0[from..] {
                let _ = c.kill();
                let _ = c.wait();
            }
            for (c, a) in procs.0[from..].iter_mut().zip(&args[from..]) {
                *c = spawn(&d, a);
            }
            serving(&d, &ap, &mut procs);
            for &p in &ap {
                let (got, _) = list(&d, p);
                assert!(missing(&names, &got).is_empty(), "{:?}", missing(&names, &got));
                watch_zero_until(&d, p, &names);
            }
        }
        create(&d, ap[2], "after-restart");
        assert!(list(&d, ap[0]).0.iter().any(|n| n == "after-restart"));
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `tenon admin node...` against node port `p` as `who`; (success, stdout).
    fn admin(d: &Path, p: u16, who: &str, op: &[&str]) -> (bool, String) {
        let server = format!("https://127.0.0.1:{p}");
        let out = Command::new(env!("CARGO_BIN_EXE_tenon"))
            .args(["admin", "node"])
            .args(op)
            .args(["--server", &server, "--ca", "ca.crt"])
            .args(["--cert", &format!("{who}.crt"), "--key", &format!("{who}.key")])
            .current_dir(d)
            .output()
            .unwrap();
        let o = String::from_utf8_lossy(&out.stdout).to_string();
        (out.status.success(), o + &String::from_utf8_lossy(&out.stderr))
    }

    /// Polls the cluster state via node port `p` until `ok` holds.
    fn until(d: &Path, p: u16, what: &str, ok: impl Fn(&serde_json::Value) -> bool) {
        let t = Instant::now();
        loop {
            let (code, b) = curl(d, p, "GET", "/tenon/admin/nodes", "");
            if code == 200 && ok(&serde_json::from_str(&b).unwrap()) {
                return;
            }
            assert!(t.elapsed() < Duration::from_secs(60), "{what}: {code} {b}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn wait_maintenance(d: &Path, p: u16, ready: bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let (code, b) = curl(d, p, "GET", "/tenon/admin/maintenance", "");
            if code == 200 {
                let v: serde_json::Value = serde_json::from_str(&b).unwrap();
                if v["ready"] == ready {
                    assert_eq!(v["blocker"].is_null(), ready);
                    return;
                }
            }
            assert!(Instant::now() < deadline, "maintenance ready={ready}: {code} {b}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn maintenance_waits_for_replica_restart_while_api_serves() {
        let d = dir("cluster-recovery");
        let (ap, _, args) = setup(&d, 3, &[]);
        let mut procs = Kill(args.iter().map(|a| spawn(&d, a)).collect());
        serving(&d, &ap, &mut procs);
        wait_maintenance(&d, ap[0], true);
        cert_with(&d, "ca", "bob", "/CN=bob", "extendedKeyUsage=clientAuth");
        let path = "/tenon/admin/maintenance";
        let check = || curl_as(&d, ap[0], "bob", "GET", path, "");
        assert_eq!(check().0, 403);
        for (res, body) in [
            (
                "tenonroles",
                r#"{"apiVersion":"tenon.io/v1","kind":"TenonRole","metadata":{"name":"roll"},"rules":[{"apiGroups":["tenon.io"],"resources":["maintenance"],"verbs":["get"]}]}"#,
            ),
            (
                "tenonrolebindings",
                r#"{"apiVersion":"tenon.io/v1","kind":"TenonRoleBinding","metadata":{"name":"roll"},"roleRef":{"name":"roll"},"subjects":[{"kind":"User","name":"bob"}]}"#,
            ),
        ] {
            let (status, msg) = curl(&d, ap[0], "POST", &format!("/apis/tenon.io/v1/{res}"), body);
            assert_eq!(status, 201, "{msg}");
        }
        let verdict = |ready: bool| {
            let (code, body) = check();
            assert_eq!(code, 200, "{body}");
            let actual: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(actual, serde_json::json!({"ready": ready}));
        };
        verdict(true);
        let members = "/tenon/admin/maintenance?members=true";
        assert_eq!(curl_as(&d, ap[0], "bob", "GET", members, "").0, 403);
        let (code, body) = curl(&d, ap[0], "GET", members, "");
        assert_eq!(code, 200, "{body}");
        let report: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(report["members"][0].as_array().unwrap().len(), 3);
        assert_eq!(curl_as(&d, ap[0], "bob", "GET", "/tenon/admin/nodes", "").0, 403);
        assert_eq!(curl_as(&d, ap[0], "bob", "POST", path, "{}").0, 403);
        procs.0[3].kill().unwrap();
        procs.0[3].wait().unwrap();
        wait_maintenance(&d, ap[0], false);
        create(&d, ap[0], "degraded");
        assert_eq!(curl(&d, ap[0], "GET", "/readyz", "").0, 200);
        wait_maintenance(&d, ap[0], false);
        verdict(false);
        procs.0[3] = spawn(&d, &args[3]);
        wait_maintenance(&d, ap[0], true);
        verdict(true);
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn maintenance_removal_requires_matching_address_and_three_survivors() {
        let d = dir("cluster-retirement");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 4, &mut procs, &[]);
        wait_maintenance(&d, ap[0], true);
        cert_with(&d, "ca", "bob", "/CN=bob", "extendedKeyUsage=clientAuth");
        let path = "/tenon/admin/nodes";
        let (_, body) = curl(&d, ap[0], "GET", path, "");
        let state: serde_json::Value = serde_json::from_str(&body).unwrap();
        let post = |id: &str, body: &str| {
            let addr = state["nodes"][id]["addr"].as_str().unwrap();
            curl_as(&d, ap[0], "bob", "POST", &format!("{path}?address={addr}"), body)
        };
        let remove = r#"{"Remove":4}"#;
        assert_eq!(post("4", remove).0, 403);
        for (res, body) in [
            (
                "tenonroles",
                r#"{"apiVersion":"tenon.io/v1","kind":"TenonRole","metadata":{"name":"retire"},"rules":[{"apiGroups":["tenon.io"],"resources":["maintenancemembers"],"verbs":["delete"]}]}"#,
            ),
            (
                "tenonrolebindings",
                r#"{"apiVersion":"tenon.io/v1","kind":"TenonRoleBinding","metadata":{"name":"retire"},"roleRef":{"name":"retire"},"subjects":[{"kind":"User","name":"bob"}]}"#,
            ),
        ] {
            let (code, msg) = curl(&d, ap[0], "POST", &format!("/apis/tenon.io/v1/{res}"), body);
            assert_eq!(code, 201, "{msg}");
        }
        assert_eq!(curl_as(&d, ap[0], "bob", "GET", path, "").0, 403);
        assert_eq!(curl_as(&d, ap[0], "bob", "POST", path, remove).0, 403);
        assert_eq!(post("4", r#"{"Split":0}"#).0, 403);
        assert_eq!(post("3", remove).0, 409);
        assert_eq!(post("4", remove), (200, "{}".into()));
        wait_maintenance(&d, ap[0], true);
        assert_eq!(post("4", remove).0, 200);
        assert_eq!(post("3", r#"{"Remove":3}"#).0, 409);
        drop(procs);
        let _ = std::fs::remove_dir_all(d);
    }

    /// A 4th node joins with only --coordinator, gets replicas and serves; node 3 is removed;
    /// non-masters get 403.
    #[test]
    fn add_and_remove_nodes() {
        let d = dir("cluster-members");
        let mut procs = Kill(vec![]);
        let (ap, coord) = start(&d, 3, &mut procs, &[]);
        for i in 0..10 {
            create(&d, ap[i % 3], &format!("a{i}"));
        }
        cert(&d, "peer-ca", "n4", "tenon:node:4");
        cert_with(&d, "ca", "bob", "/CN=bob", "extendedKeyUsage=clientAuth");
        let (p4, a4) = (port(), port());
        procs.0.push(spawn(&d, &node(4, a4, p4, &coord, &[])));
        let (ok, out) = admin(&d, ap[1], "bob", &["add", &format!("4=127.0.0.1:{p4}")]);
        assert!(!ok && out.contains("403"), "{out}");
        let (ok, out) = admin(&d, ap[1], "admin", &["add", &format!("4=127.0.0.1:{p4}")]);
        assert!(ok, "{out}");
        for bad in [
            r#"{"Add":[0,"127.0.0.1:1"]}"#,
            r#"{"Add":[2000000,"127.0.0.1:1"]}"#,
            r#"{"Add":[5,"not-an-address"]}"#,
        ] {
            let (code, b) = curl(&d, ap[1], "POST", "/tenon/admin/nodes", bad);
            assert_eq!(code, 400, "{bad}: {b}");
        }
        let (ok, out) = admin(&d, ap[1], "admin", &["remove", "99"]);
        assert!(!ok && out.contains("404"), "{out}");
        let member = |n: u64| {
            move |s: &serde_json::Value| {
                s["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g["members"].as_array().unwrap().contains(&n.into()))
            }
        };
        until(&d, ap[0], "node 4 gets replicas", member(4));
        for i in 0..10 {
            let (code, b) = curl(&d, a4, "GET", &format!("{NS}/a{i}"), "");
            assert_eq!(code, 200, "get a{i} from node 4: {b}");
        }
        create(&d, a4, "b4");
        wait_maintenance(&d, a4, true);
        let (ok, out) = admin(&d, a4, "admin", &["remove", "3"]);
        assert!(ok, "{out}");
        until(&d, a4, "node 3 drained", |s| !member(3)(s));
        wait_maintenance(&d, a4, true);
        create(&d, ap[0], "after");
        let (code, b) = curl(&d, a4, "GET", &format!("{NS}/after"), "");
        assert_eq!(code, 200, "{b}");
        // The removed node is still running but no longer a member: every API path (reads, list,
        // watch, writes) must fail fast, not hang.
        let watch = format!("{NS}?watch=true");
        for (method, path, body) in [
            ("GET", format!("{NS}/after"), ""),
            ("GET", NS.into(), ""),
            ("GET", watch, ""),
            ("POST", NS.into(), r#"{"metadata":{"name":"gone"}}"#),
        ] {
            let t = Instant::now();
            let (code, b) = curl(&d, ap[2], method, &path, body);
            assert_eq!(code, 503, "removed node {method} {path}: {b}");
            assert!(b.contains("node removed from cluster"), "{b}");
            assert!(
                t.elapsed() < Duration::from_secs(2),
                "removed node {method} {path} took {:?}",
                t.elapsed()
            );
        }
        // Ids are never reused: re-adding the removed node 3 is refused (its tombstone stays dead).
        let (ok, out) = admin(&d, a4, "admin", &["add", "3=127.0.0.1:1"]);
        assert!(!ok && out.contains("409") && out.contains("never reused"), "{out}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One ordinal certificate covers the initial join (1004), disk loss (2004) and regrowth (3004).
    #[test]
    fn self_join_and_renew_id() {
        let d = dir("cluster-join");
        let mut procs = Kill(vec![]);
        let (ap, coord) = start(&d, 3, &mut procs, &[]);
        for i in 0..10 {
            create(&d, ap[i % 3], &format!("a{i}"));
        }
        cert(&d, "peer-ca", "n4", "tenon:node:@4");
        let (p4, a4, h4) = (port(), port(), port());
        let mut args = node(4, a4, p4, &coord, &[]);
        args[1] = "--ordinal".into();
        args.extend(["--peer-advertise".into(), format!("localhost:{p4}")]);
        args.extend(["--health-listen".into(), format!("127.0.0.1:{h4}")]);
        let member = |n: u64| {
            move |s: &serde_json::Value| {
                (s["groups"].as_array().unwrap().iter())
                    .any(|g| g["members"].as_array().unwrap().contains(&n.into()))
            }
        };
        let reads = |port, what: &str| {
            for i in 0..10 {
                let (code, b) = curl(&d, port, "GET", &format!("{NS}/a{i}"), "");
                assert_eq!(code, 200, "get a{i} {what}: {b}");
            }
        };
        // At another peer address (a pod's new IP, `p`).
        let at = |p: u16| -> Vec<String> {
            let (old, new) = (format!(":{p4}"), format!(":{p}"));
            args.iter().map(|a| a.replace(&old, &new)).collect()
        };
        procs.0.push(spawn(&d, &args));
        until(&d, ap[0], "1004 joins and gets replicas", member(1004));
        assert_eq!(std::fs::read_to_string(d.join("data4/id")).unwrap(), "1004");
        reads(a4, "from 1004");
        let stop = |procs: &mut Kill| {
            let mut k = procs.0.pop().unwrap();
            k.kill().unwrap();
            k.wait().unwrap();
        };
        // Restarted elsewhere: it updates its entry.
        stop(&mut procs);
        let p5 = port();
        procs.0.push(spawn(&d, &at(p5)));
        until(&d, ap[0], "1004 moves", |s| s["nodes"]["1004"]["addr"] == format!("localhost:{p5}"));
        reads(a4, "from 1004 moved");
        // Restarted elsewhere without its data: it learns 1004 was retired and renews its id.
        stop(&mut procs);
        std::fs::remove_dir_all(d.join("data4")).unwrap();
        let p6 = port();
        let mut k = spawn(&d, &at(p6));
        let t = Instant::now();
        while k.try_wait().unwrap().is_none() {
            assert!(t.elapsed() < Duration::from_secs(30), "no renewal");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(std::fs::read_to_string(d.join("data4/id")).unwrap(), "2004");
        procs.0.push(spawn(&d, &at(p6)));
        until(&d, ap[0], "2004 replaces 1004", |s| {
            member(2004)(s) && !member(1004)(s) && s["nodes"]["1004"]["dead"] == true
        });
        reads(a4, "from 2004");
        // SIGTERM: it drains (its replicas move back to 1-3), is released and exits cleanly.
        let ready = |p| {
            use std::io::{Read, Write};
            let mut s = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
            s.write_all(b"GET /readyz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").unwrap();
            let mut r = String::new();
            s.read_to_string(&mut r).unwrap();
            r.starts_with("HTTP/1.1 200")
        };
        let t = Instant::now();
        while !ready(h4) {
            assert!(t.elapsed() < Duration::from_secs(30), "2004 not ready");
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut k = procs.0.pop().unwrap();
        let pid = k.id().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
        let t = Instant::now();
        let code = loop {
            if let Some(c) = k.try_wait().unwrap() {
                break c;
            }
            assert!(t.elapsed() < Duration::from_secs(60), "2004 not released");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(code.success(), "{code}");
        until(&d, ap[0], "2004 drained", |s| !member(2004)(s));
        reads(ap[0], "after the drain");

        // Scale down, then back up with the same volume. The old bootstrap id
        // is already dead too. Only the latest retired incarnation may switch.
        let (ok, out) = admin(&d, ap[0], "admin", &["remove", "2004"]);
        assert!(ok, "{out}");
        let p7 = port();
        procs.0.push(spawn(&d, &at(p7)));
        until(&d, ap[0], "retired node re-advertised", |s| {
            s["nodes"]["2004"]["addr"] == format!("localhost:{p7}")
        });
        let (_, b) = curl(&d, ap[0], "GET", "/tenon/admin/nodes", "");
        let state: serde_json::Value = serde_json::from_str(&b).unwrap();
        let request = d.join("data4/regrow");
        let pid = procs.0.last().unwrap().id().to_string();
        let send = |id: &str, nonce: &serde_json::Value| {
            std::fs::write(&request, format!("[{id},{nonce},{}]", state["version"])).unwrap();
            assert!(Command::new("kill").args(["-USR1", &pid]).status().unwrap().success());
            let t = Instant::now();
            while request.exists() {
                assert!(t.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        send("1004", &state["nodes"]["1004"]["nonce"]);
        send("2004", &state["nodes"]["1004"]["nonce"]);
        assert!(!d.join("data4/generation").exists());
        assert!(!ready(h4));
        send("2004", &state["nodes"]["2004"]["nonce"]);
        let t = Instant::now();
        while procs.0.last_mut().unwrap().try_wait().unwrap().is_none() {
            assert!(t.elapsed() < Duration::from_secs(10), "regrowth refused");
            std::thread::sleep(Duration::from_millis(50));
        }
        procs.0.push(spawn(&d, &at(p7)));
        until(&d, ap[0], "fresh generation joins", |s| {
            member(3004)(s) && s["nodes"]["2004"]["dead"] == true
        });
        assert_eq!(std::fs::read_to_string(d.join("data4/id")).unwrap(), "2004");
        assert_eq!(std::fs::read_to_string(d.join("data4/host-3004/id")).unwrap(), "3004");
        reads(a4, "from fresh generation");
        stop(&mut procs);
        let p8 = port();
        procs.0.push(spawn(&d, &at(p8)));
        until(&d, ap[0], "fresh generation restarts", |s| {
            s["nodes"]["3004"]["addr"] == format!("localhost:{p8}")
        });
        reads(a4, "after generation restart");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Real forwarding, disk and TLS during 3 -> 6 -> 3. One writer per object;
    /// never retry an ambiguous PATCH or let a later write hide a lost update.
    #[test]
    #[ignore = "sustained concurrent curl load across seven processes"]
    fn grow_and_remove_under_load() {
        use std::sync::Arc;
        let d = dir("cluster-grow");
        let mut procs = Kill(vec![]);
        let (ap, coord) = start(&d, 3, &mut procs, &["--groups", "24"]);
        for i in 4..=6 {
            cert(&d, "peer-ca", &format!("n{i}"), &format!("tenon:node:{i}"));
        }
        std::thread::scope(|scope| {
            let running = Arc::new(());
            for i in 0..12 {
                let (dir, active) = (&d, Arc::downgrade(&running));
                let p = ap[i % 3];
                create(dir, p, &format!("w{i}"));
                scope.spawn(move || {
                    let path = format!("{NS}/w{i}");
                    let mut n = 0u64;
                    loop {
                        let (code, b) = curl(dir, p, "GET", &path, "");
                        if code == 503 && active.upgrade().is_some() {
                            continue;
                        }
                        assert_eq!(code, 200, "GET {path}: {b}");
                        let obj: serde_json::Value = serde_json::from_str(&b).unwrap();
                        let meta = &obj["metadata"];
                        let seen = meta["annotations"]["count"].as_str().unwrap_or("0");
                        assert_eq!(seen, n.to_string());
                        if active.upgrade().is_none() {
                            assert!(n > 0);
                            return;
                        }
                        let patch = serde_json::json!({"metadata": {
                            "resourceVersion": meta["resourceVersion"].as_str().unwrap(),
                            "annotations": {"count": (n + 1).to_string()}
                        }});
                        let (code, b) = curl(dir, p, "PATCH", &path, &patch.to_string());
                        // A removed forward target can refuse before submitting. Verify
                        // the old value on the next GET before another conditional PATCH.
                        if code != 503 {
                            assert_eq!(code, 200, "PATCH {path} #{n}: {b}");
                            n += 1;
                        }
                    }
                });
            }
            for i in 4..=6 {
                let peer = port();
                procs.0.push(spawn(&d, &node(i, port(), peer, &coord, &[])));
                let add = format!("{i}=127.0.0.1:{peer}");
                let (ok, out) = admin(&d, ap[0], "admin", &["add", &add]);
                assert!(ok, "{out}");
            }
            until(&d, ap[0], "new nodes lead", |s| {
                (4..=6).all(|i| s["groups"].as_array().unwrap().iter().any(|g| g["leader"] == i))
            });
            for i in (4..=6).rev() {
                let (ok, out) = admin(&d, ap[0], "admin", &["remove", &i.to_string()]);
                assert!(ok, "{out}");
            }
            wait_maintenance(&d, ap[0], true);
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every replica moves to nodes 4-6 (added by snapshot), then nodes 1-3 are removed and
    /// stopped: every object written before must still be readable and listed.
    #[test]
    fn replace_all_members() {
        let d = dir("cluster-replace");
        let mut procs = Kill(vec![]);
        let (ap, coord) = start(&d, 3, &mut procs, &[]);
        let want: Vec<String> = (0..30).map(|i| format!("o{i}")).collect();
        for (i, n) in want.iter().enumerate() {
            create(&d, ap[i % 3], n);
        }
        let mut new = vec![];
        for i in 4..=6 {
            cert(&d, "peer-ca", &format!("n{i}"), &format!("tenon:node:{i}"));
            let (p, a) = (port(), port());
            procs.0.push(spawn(&d, &node(i, a, p, &coord, &[])));
            let (ok, out) = admin(&d, ap[0], "admin", &["add", &format!("{i}=127.0.0.1:{p}")]);
            assert!(ok, "{out}");
            new.push(a);
        }
        for i in 1..=3 {
            let (ok, out) = admin(&d, new[0], "admin", &["remove", &i.to_string()]);
            assert!(ok, "{out}");
        }
        let gone = |s: &serde_json::Value| {
            s["groups"].as_array().unwrap().iter().all(|g| {
                let m = |f: &str| g[f].as_array().unwrap().iter().all(|m| m.as_u64() > Some(3));
                m("members") && m("prev")
            })
        };
        until(&d, new[0], "nodes 1-3 drained", gone);
        for c in &mut procs.0[1..4] {
            let _ = c.kill();
            let _ = c.wait();
        }
        for &p in &new {
            for n in &want {
                let (code, b) = curl(&d, p, "GET", &format!("{NS}/{n}"), "");
                assert_eq!(code, 200, "get {n} via {p}: {b}");
            }
            let (names, _) = list(&d, p);
            assert!(missing(&want, &names).is_empty(), "{:?}", missing(&want, &names));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `tenon admin split|ranges...` via node port `p`.
    fn repartition(d: &Path, p: u16, op: &[&str]) {
        let server = format!("https://127.0.0.1:{p}");
        let out = Command::new(env!("CARGO_BIN_EXE_tenon"))
            .arg("admin")
            .args(op)
            .args(["--server", &server, "--ca", "ca.crt", "--cert", "admin.crt"])
            .args(["--key", "admin.key"])
            .current_dir(d)
            .output()
            .unwrap();
        assert!(out.status.success(), "{op:?}: {out:?}");
    }

    /// Split group 0 and merge it back while writing and reading through every node: every key is
    /// readable with its latest value, each epoch is pruned, and a watch started before the split
    /// sees every change once, in rev order.
    #[test]
    fn split_and_merge_back() {
        let d = dir("cluster-split");
        let mut procs = Kill(vec![]);
        let flags = ["--groups", "2"];
        let (ap, _) = start(&d, 3, &mut procs, &flags);
        let (_, rv) = list(&d, ap[2]);
        let names: Vec<String> = (0..90).map(|i| format!("s{i}")).collect();
        for (i, n) in names[..30].iter().enumerate() {
            create(&d, ap[i % 3], n);
        }
        let (d3, p3, all) = (d.clone(), ap[2], names.clone());
        let watcher = std::thread::spawn(move || follow(&d3, p3, rv, &all, &mut vec![]).1);
        let (d2, ap2, rest) = (d.clone(), ap.clone(), names[30..].to_vec());
        let writer = std::thread::spawn(move || {
            for (i, n) in rest.iter().enumerate() {
                create(&d2, ap2[i % 3], n);
                let (code, b) = curl(&d2, ap2[(i + 1) % 3], "GET", &format!("{NS}/{n}"), "");
                assert_eq!(code, 200, "get {n}: {b}");
            }
        });
        let state = || {
            let (_, b) = curl(&d, ap[0], "GET", "/tenon/admin/nodes", "");
            serde_json::from_str::<serde_json::Value>(&b).unwrap()
        };
        let ranges = state()["topo"][0]["ranges"].clone();
        let pruned = |s: &serde_json::Value| s["topo"].as_array().unwrap().len() == 1;
        // A watch from 0 and a list started just before the split: the scan can be routed by the
        // old topology epoch and must retry instead of returning a partial result.
        let (dz, pz, pre) = (d.clone(), ap[1], names[..30].to_vec());
        let zero = std::thread::spawn(move || watch_zero_until(&dz, pz, &pre));
        let (dl, pl) = (d.clone(), ap[2]);
        let during = std::thread::spawn(move || list_during(&dl, pl, 30));
        repartition(&d, ap[0], &["split", "0"]);
        until(&d, ap[1], "split pruned", |s| pruned(s) && s["topo"][0]["ranges"] != ranges);
        assert!(zero.join().unwrap() >= 30, "watch from 0 incomplete");
        assert!(during.join().unwrap() >= 30, "list during split incomplete");
        for n in &names[..30] {
            let (code, b) = curl(&d, ap[1], "GET", &format!("{NS}/{n}"), "");
            assert_eq!(code, 200, "get {n} after the split: {b}");
        }
        assert!(list(&d, ap[2]).0.len() >= 30);
        let back: Vec<String> =
            (ranges.as_array().unwrap().iter()).map(|r| format!("{}={}", r[0], r[1])).collect();
        repartition(&d, ap[1], &["ranges", &back.join(",")]);
        until(&d, ap[2], "merge pruned", |s| pruned(s) && s["topo"][0]["ranges"] == ranges);
        writer.join().unwrap();
        for n in &names {
            for &p in &ap {
                let (code, b) = curl(&d, p, "GET", &format!("{NS}/{n}"), "");
                assert_eq!(code, 200, "get {n} from :{p}: {b}");
            }
        }
        let (listed, _) = list(&d, ap[0]);
        assert_eq!(listed.len(), names.len(), "{listed:?}");
        assert_eq!(watcher.join().unwrap(), 0, "relists");
        // Two concurrent splits: one applies, the other is 409, and no retry splits later
        // Exercise enough groups to require multiple cores to drain their routing backlog.
        let n = state()["groups"].as_array().unwrap().len();
        let race: Vec<_> = [(0, "0"), (1, "1")]
            .map(|(i, g)| {
                let (d, p) = (d.clone(), ap[i]);
                let body = format!("{{\"Split\":{g}}}");
                std::thread::spawn(move || curl(&d, p, "POST", "/tenon/admin/nodes", &body))
            })
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        let mut codes: Vec<u16> = race.iter().map(|r| r.0).collect();
        codes.sort();
        assert_eq!(codes, vec![200, 409], "{race:?}");
        until(&d, ap[0], "split pruned", pruned);
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(state()["groups"].as_array().unwrap().len(), n + 1);
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A request routed by a topology epoch that a core has not
    /// adopted yet is answered `Stale` (code 1); the node pauses and re-routes instead of failing.
    /// Hammer GET/LIST/watch-from-0 through every node while group 0 is split and merged back.
    #[test]
    fn split_retries_stale_requests() {
        let d = dir("cluster-stale");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &[]);
        let names: Vec<String> = (0..120).map(|i| format!("q{i}")).collect();
        for (i, n) in names.iter().enumerate() {
            create(&d, ap[i % 3], n);
        }
        let ranges = {
            let (_, b) = curl(&d, ap[0], "GET", "/tenon/admin/nodes", "");
            serde_json::from_str::<serde_json::Value>(&b).unwrap()["topo"][0]["ranges"].clone()
        };
        let (stop, ok) = (
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let mut hs = vec![];
        for &p in &ap {
            let (d, stop, ok) = (d.clone(), stop.clone(), ok.clone());
            hs.push(std::thread::spawn(move || {
                let mut i = 0;
                // A dropped connection (code 0) is a request the node gave up on (a lost forward or
                // a panicking retry), never an acceptable answer; 503/504 are retried by clients.
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let n = format!("q{}", i % 120);
                    let get = curl(&d, p, "GET", &format!("{NS}/{n}"), "");
                    assert!([200, 503, 504].contains(&get.0), "get: {get:?}");
                    if get.0 == 200 {
                        ok.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    let list = curl(&d, p, "GET", NS, "");
                    assert!([200, 503, 504].contains(&list.0), "list: {list:?}");
                    let w = format!("{NS}?watch=1&resourceVersion=0&timeoutSeconds=0");
                    let watch = curl(&d, p, "GET", &w, "");
                    assert!([200, 503, 504].contains(&watch.0), "watch: {watch:?}");
                    let adds = watch.1.matches("\"type\":\"ADDED\"").count();
                    assert!(watch.0 != 200 || adds == 120, "watch truncated: {adds}");
                    i += 1;
                }
            }));
        }
        let pruned = |s: &serde_json::Value| s["topo"].as_array().unwrap().len() == 1;
        repartition(&d, ap[0], &["split", "0"]);
        until(&d, ap[1], "split pruned", |s| pruned(s) && s["topo"][0]["ranges"] != ranges);
        let back: Vec<String> =
            (ranges.as_array().unwrap().iter()).map(|r| format!("{}={}", r[0], r[1])).collect();
        repartition(&d, ap[1], &["ranges", &back.join(",")]);
        until(&d, ap[2], "merge pruned", |s| pruned(s) && s["topo"][0]["ranges"] == ranges);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in hs {
            h.join().unwrap();
        }
        assert!(ok.load(std::sync::atomic::Ordering::Relaxed), "no GET succeeded");
        let (listed, _) = list(&d, ap[0]);
        assert!(missing(&names, &listed).is_empty(), "{:?}", missing(&names, &listed));
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A LIST that spans an epoch change used to keep its per-group cursor across the new topology
    /// and missed or repeated the keys whose group changed (116 or 124 of 120 unchanged objects);
    /// it now restarts under the new topology.
    #[test]
    fn list_spanning_split_preserves_all_objects() {
        let d = dir("cluster-listbug");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &[]);
        let names: Vec<String> = (0..120).map(|i| format!("q{i}")).collect();
        for (i, n) in names.iter().enumerate() {
            create(&d, ap[i % 3], n);
        }
        let ranges = {
            let (_, b) = curl(&d, ap[0], "GET", "/tenon/admin/nodes", "");
            serde_json::from_str::<serde_json::Value>(&b).unwrap()["topo"][0]["ranges"].clone()
        };
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bad = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut hs = vec![];
        for &p in &ap {
            let (d, stop, bad, want) = (d.clone(), stop.clone(), bad.clone(), names.clone());
            hs.push(std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let (code, b) = curl(&d, p, "GET", NS, "");
                    if code != 200 {
                        continue;
                    }
                    let got: Vec<String> = serde_json::from_str::<serde_json::Value>(&b)
                        .ok()
                        .and_then(|v| v["items"].as_array().cloned())
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|o| o["metadata"]["name"].as_str().map(String::from))
                        .collect();
                    if got.len() != want.len() || !missing(&want, &got).is_empty() {
                        let mut b = bad.lock().unwrap();
                        if b.len() < 4 {
                            b.push(format!(
                                "{} items, missing {:?}",
                                got.len(),
                                missing(&want, &got)
                            ));
                        }
                    }
                }
            }));
        }
        let pruned = |s: &serde_json::Value| s["topo"].as_array().unwrap().len() == 1;
        let back: Vec<String> =
            (ranges.as_array().unwrap().iter()).map(|r| format!("{}={}", r[0], r[1])).collect();
        for _ in 0..2 {
            repartition(&d, ap[0], &["split", "0"]);
            until(&d, ap[1], "split pruned", |s| pruned(s) && s["topo"][0]["ranges"] != ranges);
            repartition(&d, ap[1], &["ranges", &back.join(",")]);
            until(&d, ap[2], "merge pruned", |s| pruned(s) && s["topo"][0]["ranges"] == ranges);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in hs {
            h.join().unwrap();
        }
        let bad = bad.lock().unwrap();
        assert!(bad.is_empty(), "LIST skipped or repeated keys: {bad:?}");
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every page of a list through node port `p` at `limit`: (names, page count). Each page but
    /// the last is full.
    fn paginate(d: &Path, p: u16, limit: usize) -> (Vec<String>, usize) {
        let (mut all, mut token, mut pages) = (vec![], String::new(), 0);
        loop {
            let mut path = format!("{NS}?limit={limit}");
            if !token.is_empty() {
                path += &format!("&continue={token}");
            }
            let (code, b) = curl(d, p, "GET", &path, "");
            assert_eq!(code, 200, "{path}: {b}");
            let v: serde_json::Value = serde_json::from_str(&b).unwrap();
            let page = v["items"].as_array().unwrap().iter();
            let page: Vec<String> =
                page.map(|o| o["metadata"]["name"].as_str().unwrap().to_string()).collect();
            token = v["metadata"]["continue"].as_str().unwrap_or("").into();
            assert!(page.len() == limit || (token.is_empty() && page.len() < limit));
            pages += 1;
            all.extend(page);
            if token.is_empty() {
                return (all, pages);
            }
        }
    }

    /// Lists through every node (most groups remote, some empty: 150 objects over 48 groups), at
    /// limits smaller and larger than a group and than the list: the pages concatenate to the
    /// unpaginated list, which is the same through every node. A token from before a split is 410;
    /// lists after it are complete again.
    #[test]
    fn paginated_lists_across_nodes() {
        let d = dir("cluster-pages");
        let mut procs = Kill(vec![]);
        let (ap, _) = start(&d, 3, &mut procs, &["--groups", "48"]);
        let names: Vec<String> = (0..150).map(|i| format!("p{i:03}")).collect();
        for (i, n) in names.iter().enumerate() {
            create(&d, ap[i % 3], n);
        }
        let (mut full, _) = list(&d, ap[0]);
        let left = missing(&names, &full);
        assert!(left.is_empty(), "{left:?}");
        let n = full.len();
        for (i, &p) in ap.iter().enumerate() {
            assert_eq!(list(&d, p).0, full, "list through node {}", i + 1);
            let mut limits = vec![2, 37, n - 1, n, n + 1, 1000];
            if i == 0 {
                limits.push(1);
            }
            for limit in limits {
                let (got, pages) = paginate(&d, p, limit);
                assert_eq!(got, full, "node {} limit {limit}", i + 1);
                assert_eq!(pages, n.div_ceil(limit), "node {} limit {limit}", i + 1);
            }
        }
        let (code, b) = curl(&d, ap[1], "GET", &format!("{NS}?limit=10"), "");
        assert_eq!(code, 200, "{b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let token = v["metadata"]["continue"].as_str().unwrap().to_string();
        let ranges = {
            let (_, b) = curl(&d, ap[0], "GET", "/tenon/admin/nodes", "");
            serde_json::from_str::<serde_json::Value>(&b).unwrap()["topo"][0]["ranges"].clone()
        };
        repartition(&d, ap[0], &["split", "0"]);
        until(&d, ap[1], "split pruned", |s| {
            s["topo"].as_array().unwrap().len() == 1 && s["topo"][0]["ranges"] != ranges
        });
        let path = format!("{NS}?limit=10&continue={token}");
        let (code, b) = curl(&d, ap[1], "GET", &path, "");
        assert_eq!(code, 410, "{b}");
        let (mut after, _) = list(&d, ap[2]);
        assert_eq!(paginate(&d, ap[2], 7).0, after);
        after.sort();
        full.sort();
        assert_eq!(after, full, "list after the split");
        drop(procs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// With no spare node, removing a dead node keeps it in `members`, but the
    /// two others are a majority: every group led by it must get another leader promptly.
    #[test]
    fn dead_leader_moves_without_spare() {
        let d = dir("cluster-c8");
        let mut procs = Kill(vec![]);
        let (ap, coord) = start(&d, 3, &mut procs, &[]);
        for i in 0..10 {
            create(&d, ap[i % 3], &format!("a{i}"));
        }
        // Node 4 replaces 3 everywhere (some groups led by 4), then is removed.
        cert(&d, "peer-ca", "n4", "tenon:node:4");
        let (p4, a4) = (port(), port());
        procs.0.push(spawn(&d, &node(4, a4, p4, &coord, &[])));
        let t = Instant::now();
        let (ok, out) = admin(&d, ap[0], "admin", &["add", &format!("4=127.0.0.1:{p4}")]);
        assert!(ok, "{out}");
        // `add` rebalances to an even replica count per node (24 groups x 3 over 4 nodes: 18
        // each, so 6 groups keep [1,2,3]).
        until(&d, ap[0], "balanced", |s| {
            let gs = s["groups"].as_array().unwrap();
            let n = |m: u64| {
                (gs.iter()).filter(move |g| g["members"].as_array().unwrap().contains(&m.into()))
            };
            let idle = |g: &&serde_json::Value| {
                g["prev"] == serde_json::json!([]) && g["new"] == serde_json::json!([])
            };
            gs.len() == 24 && (1..=4).all(|m| n(m).count() == 18) && gs.iter().all(|g| idle(&g))
        });
        eprintln!("balanced {:?} after add", t.elapsed());
        let (ok, out) = admin(&d, ap[0], "admin", &["remove", "3"]);
        assert!(ok, "{out}");
        let led = |n: u64| {
            move |s: &serde_json::Value| {
                let gs = s["groups"].as_array().unwrap();
                gs.iter().all(|g| {
                    g["members"].as_array().unwrap().len() == 3
                        && g["prev"] == serde_json::json!([])
                }) && gs.iter().all(|g| !g["members"].as_array().unwrap().contains(&3.into()))
                    && gs.iter().any(|g| g["leader"] == n)
            }
        };
        until(&d, ap[0], "node 4 leads", led(4));
        // As in the trial, the removed node keeps running (and heartbeating).
        let (ok, out) = admin(&d, ap[0], "admin", &["remove", "4"]);
        assert!(ok, "{out}");
        let t = Instant::now();
        for i in 0..10 {
            loop {
                let (code, b) = curl(&d, ap[i % 2], "GET", &format!("{NS}/a{i}"), "");
                if code == 200 {
                    break;
                }
                assert!(t.elapsed() < Duration::from_secs(15), "get a{i}: {b}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        create(&d, ap[1], "after");
        until(&d, ap[0], "live leaders", |s| {
            s["groups"].as_array().unwrap().iter().all(|g| g["leader"] != 4)
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A peer certificate names its own process: `--id 2` with node 1's cert (node or coordinator)
    /// must be refused before storage is opened, so a copy cannot tombstone the real node.
    #[test]
    fn peer_cert_cn_must_match_id() {
        let d = dir("cluster-cn");
        ca(&d, "ca");
        ca(&d, "peer-ca");
        cert(&d, "peer-ca", "n1", "tenon:node:1");
        cert_with(
            &d,
            "ca",
            "srv",
            "/CN=localhost",
            "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1",
        );
        let (l, p) = (format!("127.0.0.1:{}", port()), format!("127.0.0.1:{}", port()));
        let node: Vec<&str> = vec![
            "node",
            "--id",
            "2",
            "--listen",
            &l,
            "--cert",
            "srv.crt",
            "--key",
            "srv.key",
            "--client-ca",
            "ca.crt",
            "--data",
            "data2",
            "--peer-listen",
            &p,
            "--peer-cert",
            "n1.crt",
            "--peer-key",
            "n1.key",
            "--peer-ca",
            "peer-ca.crt",
            "--coordinator",
            "10=127.0.0.1:1",
        ];
        let out = Command::new("timeout")
            .arg("20")
            .arg(env!("CARGO_BIN_EXE_tenon"))
            .args(&node)
            .current_dir(&d)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("tenon:node:2"), "{err}");
        assert!(!d.join("data2").exists(), "storage was opened: {err}");
        let me = format!("10={l}");
        let coord: Vec<&str> = vec![
            "coordinator",
            "--id",
            "10",
            "--listen",
            &l,
            "--cert",
            "n1.crt",
            "--key",
            "n1.key",
            "--ca",
            "peer-ca.crt",
            "--data",
            "coord",
            "--coordinator",
            &me,
        ];
        let out = Command::new("timeout")
            .arg("20")
            .arg(env!("CARGO_BIN_EXE_tenon"))
            .args(&coord)
            .current_dir(&d)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("tenon:coordinator:10"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The same CA on both ports would let any client with a `tenon:node:N` certificate act as a
    /// node: `tenon node` must refuse to start, even if the peer CA is reformatted or bundled into the
    /// client CA file.
    #[test]
    fn same_peer_and_client_ca_is_refused() {
        let d = dir("cluster-sameca");
        for n in ["ca", "other"] {
            ca(&d, n);
        }
        // Same certificate, different bytes: CRLF line endings, after another CA.
        let ca = std::fs::read_to_string(d.join("ca.crt")).unwrap();
        let other = std::fs::read_to_string(d.join("other.crt")).unwrap();
        std::fs::write(d.join("bundle.pem"), other + &ca.replace('\n', "\r\n")).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_tenon"))
            .args(["node", "--cert", "srv.crt", "--key", "srv.key"])
            .args(["--client-ca", "bundle.pem", "--peer-ca", "ca.crt"])
            .current_dir(&d)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{out:?}");
        assert!(err.contains("--peer-ca and --client-ca must be different CAs"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

mod coordinator {
    //! Process-level test for `tenon coordinator`: three coordinators + one fake node over real mTLS.
    //! Covers initial state, grants, `kill -9` failover to a higher epoch, restart from disk and the
    //! SIGTERM handoff.

    use crate::port as free_port;
    use crate::tls::*;

    use bytes::Bytes;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    use tenon::net::{Auth, Net, Role, Tls};
    use tenon::repl::coord::{ClusterState, Msg, NO_OWNER};
    use tenon::repl::{decode, encode};
    use tokio::sync::mpsc;

    type Rx = mpsc::Receiver<(u32, Bytes)>;
    const COORDS: [u32; 3] = [10, 11, 12];
    const NODE: u32 = 100;

    fn p(d: &Path, f: &str) -> String {
        d.join(f).to_str().unwrap().to_string()
    }

    fn spawn(
        d: &Path,
        id: u32,
        port: u16,
        health: u16,
        coords: &[(u32, u16)],
        nodes: &[(u32, u16)],
    ) -> Child {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tenon"));
        c.arg("coordinator")
            .arg("--ordinal")
            .arg(coords.iter().position(|c| c.0 == id).unwrap().to_string())
            .arg("--health-listen")
            .arg(format!("127.0.0.1:{health}"))
            .arg("--listen")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--cert")
            .arg(p(d, &format!("c{id}.crt")))
            .arg("--key")
            .arg(p(d, &format!("c{id}.key")))
            .arg("--ca")
            .arg(p(d, "ca.crt"))
            .arg("--data")
            .arg(d.join(format!("data{id}")))
            .arg("--groups")
            .arg("3");
        for &(cid, cp) in coords {
            c.arg("--coordinator").arg(format!("{cid}=127.0.0.1:{cp}"));
        }
        for &(nid, np) in nodes {
            c.arg("--node").arg(format!("{nid}=127.0.0.1:{np}"));
        }
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap()
    }

    async fn fake_node(d: &Path, port: u16, coords: &[(u32, u16)]) -> (Net, Rx) {
        let peers: HashMap<_, _> = coords
            .iter()
            .map(|&(id, p)| (id, (Role::Coordinator, format!("127.0.0.1:{p}"))))
            .collect();
        let tls = Tls { cert: p(d, "n100.crt"), key: p(d, "n100.key"), ca: p(d, "ca.crt") };
        for _ in 0..100 {
            let a = SocketAddr::from(([127, 0, 0, 1], port));
            if let Ok(v) = Net::start(NODE, a, peers.clone(), Auth::Tls(tls.clone()), false).await {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("node could not bind :{port}");
    }

    fn send(net: &Net, to: u32, m: &Msg) {
        let _ = net.send(to, encode(m));
    }

    async fn collect(rx: &mut Rx, d: Duration) -> Vec<(u32, Msg)> {
        let end = Instant::now() + d;
        let mut out = vec![];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return out;
            }
            match tokio::time::timeout(left, rx.recv()).await {
                Ok(Some((from, f))) => {
                    if let Some(m) = decode::<Msg>(&f) {
                        out.push((from, m));
                    }
                }
                _ => return out,
            }
        }
    }

    fn best(b: &mut Option<ClusterState>, msgs: Vec<(u32, Msg)>) {
        for (_, m) in msgs {
            if let Msg::State(s) = m
                && b.as_ref().is_none_or(|o| s.version >= o.version)
            {
                *b = Some(s);
            }
        }
    }

    async fn wait_state(
        net: &Net,
        rx: &mut Rx,
        ids: &[u32],
        pred: impl Fn(&ClusterState) -> bool,
    ) -> ClusterState {
        let mut b = None;
        for _ in 0..250 {
            for &id in ids {
                send(net, id, &Msg::GetState);
            }
            best(&mut b, collect(rx, Duration::from_millis(40)).await);
            if let Some(s) = &b
                && pred(s)
            {
                return s.clone();
            }
        }
        panic!("no matching State; last = {b:?}");
    }

    struct Grant {
        req: u64,
        ep: u64,
        first: u64,
        n: u32,
    }

    fn grants(seen: &mut Vec<Grant>, msgs: Vec<(u32, Msg)>, req: Option<u64>, min_ep: u64) {
        for (_, m) in msgs {
            if let Msg::Grant { req: r, ep, first, n, .. } = m
                && req.is_none_or(|x| x == r)
                && ep >= min_ep
            {
                seen.push(Grant { req: r, ep, first, n });
            }
        }
    }

    async fn next(
        net: &Net,
        rx: &mut Rx,
        ids: &[u32],
        req: u64,
        min_ep: u64,
        seen: &mut Vec<Grant>,
    ) -> Grant {
        for _ in 0..1500 {
            for &id in ids {
                send(
                    net,
                    id,
                    &Msg::Next {
                        group: 0,
                        bal: 1,
                        req,
                        // From 2000 on: whole chunks, so each grant forces a reservation CAS.
                        n: if req >= 2000 { u32::MAX } else { 1 },
                    },
                );
            }
            grants(seen, collect(rx, Duration::from_millis(20)).await, Some(req), min_ep);
            if let Some(g) = seen.iter().find(|g| g.req == req && g.ep >= min_ep) {
                return Grant { req: g.req, ep: g.ep, first: g.first, n: g.n };
            }
        }
        panic!("no grant for req {req}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn coordinator_process_election_failover_restart() {
        let d = dir("main");
        ca(&d, "ca");
        for id in COORDS {
            cert(&d, "ca", &format!("c{id}"), &format!("tenon:coordinator:{id}"));
        }
        cert(&d, "ca", "n100", &format!("tenon:node:{NODE}"));
        let cp: Vec<u16> = (0..3).map(|_| free_port()).collect();
        let np = free_port();
        let coords: Vec<(u32, u16)> = COORDS.iter().copied().zip(cp.iter().copied()).collect();
        let nodes = [(NODE, np)];
        let health: HashMap<_, _> = COORDS.map(|id| (id, free_port())).into();
        let mut kids: HashMap<u32, Child> = coords
            .iter()
            .map(|&(id, port)| (id, spawn(&d, id, port, health[&id], &coords, &nodes)))
            .collect();
        let (net, mut rx) = fake_node(&d, np, &coords).await;
        let ids = COORDS;

        // (a) state exists, groups have members and a leader among them.
        let s0 = wait_state(&net, &mut rx, &ids, |_| true).await;
        assert!(!s0.groups.is_empty());
        for g in &s0.groups {
            assert!(g.members.contains(&g.leader), "leader not member: {g:?}");
        }

        // (b) only the sequencer grants; revisions increase.
        let s1 = wait_state(&net, &mut rx, &ids, |s| s.seq.owner != NO_OWNER).await;
        let owner = s1.seq.owner;
        for id in ids {
            crate::readiness::wait_health(health[&id], 200, "initial voter").await;
            assert_eq!(
                std::fs::read_to_string(d.join(format!("data{id}/coordinator-id"))).unwrap(),
                id.to_string()
            );
        }
        let mut seen = vec![];
        for req in 1..=4 {
            next(&net, &mut rx, &[owner], req, 0, &mut seen).await;
        }
        // Retries may grant a request more than once (the coordinator has no dedup); FIFO order
        // still means every rev of req n+1 is above every rev of req n.
        let mut prev = 0;
        for req in 1..=4 {
            let mine: Vec<&Grant> = seen.iter().filter(|g| g.req == req).collect();
            assert!(!mine.is_empty(), "no grant seen for req {req}");
            let lo = mine.iter().map(|g| g.first).min().unwrap();
            assert!(lo >= prev, "req {req} starts at {lo}, overlapping revs below {prev}");
            prev = mine.iter().map(|g| g.first + u64::from(g.n)).max().unwrap();
        }
        let old_ep = s1.seq.ep;
        let old_max = prev;

        // (c) SIGKILL the sequencer; a survivor takes over at a higher epoch and above old revs.
        kids.get_mut(&owner).unwrap().kill().unwrap();
        kids.get_mut(&owner).unwrap().wait().unwrap();
        let alive: Vec<u32> = ids.iter().copied().filter(|&i| i != owner).collect();
        let t0 = Instant::now();
        let g = next(&net, &mut rx, &alive, 1000, old_ep + 1, &mut seen).await;
        let failover = t0.elapsed();
        assert!(g.ep > old_ep, "epoch {} did not advance from {old_ep}", g.ep);
        assert!(g.first >= old_max, "new epoch rev {} below old end {old_max}", g.first);

        // (d) restart the killed coordinator from the same data dir; it rejoins and state advances.
        let port = coords.iter().find(|c| c.0 == owner).unwrap().1;
        let v0 = wait_state(&net, &mut rx, &alive, |_| true).await.version;
        kids.insert(owner, spawn(&d, owner, port, health[&owner], &coords, &nodes));
        // `Next`s that exhaust the reserved chunk and force a CAS write.
        for req in 2000..2006 {
            let _ = next(&net, &mut rx, &ids, req, g.ep, &mut seen).await;
        }
        let v1 = wait_state(&net, &mut rx, &ids, |s| s.version > v0).await.version;
        // The restarted coordinator first answers from its persisted (older) register.
        let rejoin = wait_state(&net, &mut rx, &[owner], |s| s.version >= v0).await;
        crate::readiness::wait_health(health[&owner], 200, "restarted voter").await;
        assert!(v1 > v0);
        for (id, k) in kids.iter_mut() {
            assert!(k.try_wait().unwrap().is_none(), "coordinator {id} exited");
        }

        // (e) SIGTERM the sequencer: it steps down and exits; a survivor takes over at once (no
        // lease wait).
        let owner = wait_state(&net, &mut rx, &ids, |s| s.seq.owner != NO_OWNER).await.seq.owner;
        let ep = wait_state(&net, &mut rx, &[owner], |s| s.seq.owner == owner).await.seq.ep;
        let k = kids.get_mut(&owner).unwrap();
        let t0 = Instant::now();
        let term = Command::new("kill").args(["-TERM", &k.id().to_string()]).status();
        assert!(term.unwrap().success());
        assert!(k.wait().unwrap().success(), "unclean exit on SIGTERM");
        let alive: Vec<u32> = ids.iter().copied().filter(|&i| i != owner).collect();
        let g = next(&net, &mut rx, &alive, 3000, ep + 1, &mut seen).await;
        let handoff = t0.elapsed();
        assert!(handoff < failover, "handoff {handoff:?}, failover {failover:?}");

        // Global revision uniqueness across all collected grants.
        let mut all = seen.iter().map(|g| (g.first, g.first + u64::from(g.n))).collect::<Vec<_>>();
        all.sort();
        for w in all.windows(2) {
            assert!(w[0].1 <= w[1].0, "revision granted twice: {w:?}");
        }
        eprintln!(
            "failover: {} ms, handoff {} ms (ep {}), grants {}, state v{} -> v{}",
            failover.as_millis(),
            handoff.as_millis(),
            g.ep,
            all.len(),
            s0.version,
            rejoin.version
        );
        for (_, k) in kids.iter_mut() {
            k.kill().ok();
            k.wait().ok();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_bad_flags() {
        let out = Command::new(env!("CARGO_BIN_EXE_tenon"))
            .args(["coordinator", "--id", "7", "--coordinator", "8=127.0.0.1:1"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--coordinator"));
        // Value and missing-flag errors name the flag (or the missing argument) and exit 2.
        for (args, msg) in [
            (vec!["coordinator", "--groups", "abc"], "--groups: invalid value \"abc\""),
            (vec!["node"], "--cert is required"),
            (
                vec!["node", "--oidc-issuer-url", "https://id.example"],
                "unknown flag --oidc-issuer-url",
            ),
            (vec!["node", "--cert", "cert", "--key", "key"], "--client-ca is required"),
            (vec!["admin", "node", "add"], "admin node add: missing ID=ADDR"),
            // The id must be a nonzero `--coordinator` entry; `--cert` is checked after it, so a
            // missing cert (checked here, not the listening socket) keeps these runs fast.
            (
                vec![
                    "coordinator",
                    "--id",
                    "7",
                    "--coordinator",
                    "8=127.0.0.1:1",
                    "--cert",
                    "/nonexistent",
                ],
                "--id must be a nonzero --coordinator entry",
            ),
            (
                vec![
                    "coordinator",
                    "--id",
                    "0",
                    "--coordinator",
                    "0=127.0.0.1:1",
                    "--cert",
                    "/nonexistent",
                ],
                "--id must be a nonzero --coordinator entry",
            ),
            // Every flag the usage names is accepted (a deleted `--dead-timeout-ms` arm would say
            // "unknown flag" instead of reaching the id check).
            (
                vec![
                    "coordinator",
                    "--dead-timeout-ms",
                    "5",
                    "--id",
                    "7",
                    "--coordinator",
                    "8=127.0.0.1:1",
                    "--cert",
                    "/nonexistent",
                ],
                "--id must be a nonzero --coordinator entry",
            ),
            (
                vec![
                    "coordinator",
                    "--id",
                    "7",
                    "--coordinator",
                    "7=127.0.0.1:1",
                    "--peer-allow",
                    "node:1=nodes",
                ],
                "expected one peer OIDC issuer",
            ),
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_tenon")).args(&args).output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
            assert!(String::from_utf8_lossy(&out.stderr).contains(msg), "{args:?}: {out:?}");
        }
    }
}

mod readiness {
    //! Node readiness is true only when the cluster lists this node *and* `Api::with_limits`
    //! (the metadata cache scan) has returned. The health listener starts before that scan, so a
    //! node blocked on metadata must remain observable and not ready. These are process-level tests:
    //! the real `tenon node` binary talks mTLS to an in-process fake coordinator (`Net`) and the
    //! readiness endpoint is read over plain loopback HTTP.

    use crate::port;
    use crate::tls;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tenon::coordinator::{health, health_by};
    use tenon::net::{Auth, Net, Role, Tls};
    use tenon::repl::{self, coord};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    const COORD: u32 = 1;
    const NODE: u32 = 1000;

    fn p(d: &Path, name: &str) -> String {
        d.join(name).to_str().unwrap().to_string()
    }

    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Self {
            Self(tls::dir(tag))
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Kill(Option<Child>);

    impl Kill {
        fn spawn(d: &Path, args: &[String], tag: &str) -> Self {
            let stderr = std::fs::File::create(d.join(format!("{tag}.log"))).unwrap();
            Self(Some(
                Command::new(env!("CARGO_BIN_EXE_tenon"))
                    .args(args)
                    .current_dir(d)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::from(stderr))
                    .spawn()
                    .unwrap(),
            ))
        }

        fn pid(&self) -> u32 {
            self.0.as_ref().unwrap().id()
        }

        fn term(&self) {
            let ok =
                Command::new("kill").args(["-TERM", &self.pid().to_string()]).status().unwrap();
            assert!(ok.success(), "SIGTERM failed");
        }

        fn alive(&mut self, what: &str) {
            let c = self.0.as_mut().unwrap();
            assert!(c.try_wait().unwrap().is_none(), "{what}: node exited");
        }
    }

    impl Drop for Kill {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    fn certs(d: &Path) {
        tls::ca(d, "ca");
        tls::ca(d, "peer-ca");
        tls::cert(d, "peer-ca", "n1000", "tenon:node:1000");
        tls::cert(d, "peer-ca", "c1", "tenon:coordinator:1");
        tls::cert(d, "ca", "srv", "localhost");
        tls::cert(d, "ca", "admin", "admin");
    }

    fn node_args(api: u16, peer: u16, coord: u16, health: u16) -> Vec<String> {
        let s = |v: String| v;
        vec![
            s("node".into()),
            s("--id".into()),
            s(NODE.to_string()),
            s("--listen".into()),
            s(format!("127.0.0.1:{api}")),
            s("--cert".into()),
            s("srv.crt".into()),
            s("--key".into()),
            s("srv.key".into()),
            s("--client-ca".into()),
            s("ca.crt".into()),
            s("--cores".into()),
            s("1".into()),
            s("--peer-listen".into()),
            s(format!("127.0.0.1:{peer}")),
            s("--peer-cert".into()),
            s("n1000.crt".into()),
            s("--peer-key".into()),
            s("n1000.key".into()),
            s("--peer-ca".into()),
            s("peer-ca.crt".into()),
            s("--coordinator".into()),
            s(format!("{COORD}=127.0.0.1:{coord}")),
            s("--health-listen".into()),
            s(format!("127.0.0.1:{health}")),
        ]
    }

    fn dev_args(api: u16, health: u16) -> Vec<String> {
        let mut a: Vec<String> = ["node", "--listen"].into_iter().map(String::from).collect();
        a.push(format!("127.0.0.1:{api}"));
        a.extend(
            ["--cert", "srv.crt", "--key", "srv.key", "--client-ca", "ca.crt"].map(String::from),
        );
        a.extend(["--health-listen"].map(String::from));
        a.push(format!("127.0.0.1:{health}"));
        a
    }

    fn local_state() -> coord::ClusterState {
        coord::Config {
            coords: vec![COORD],
            nodes: vec![NODE],
            addrs: vec![String::new()],
            groups: 8,
            chunk: coord::CHUNK,
            seq_lease: coord::SEQ_LEASE,
            dead_timeout: 600_000,
            split: 0,
        }
        .initial()
    }

    /// The node is listed, but metadata groups 3..7 are led by unreachable nodes 1001/1002:
    /// the cache's first scan cannot finish, so `Api::with_limits` never returns.
    fn blocked_state() -> coord::ClusterState {
        coord::Config {
            coords: vec![COORD],
            nodes: vec![NODE, 1001, 1002],
            addrs: vec![String::new(); 3],
            groups: 8,
            chunk: coord::CHUNK,
            seq_lease: coord::SEQ_LEASE,
            dead_timeout: 600_000,
            split: 0,
        }
        .initial()
    }

    async fn fake(d: &Path, node: u16) -> (u16, Net, mpsc::Receiver<(u32, bytes::Bytes)>) {
        // Another test binary can claim a probed port while we load the TLS keys.
        for _ in 0..8 {
            let coord = port();
            let tls = Tls { cert: p(d, "c1.crt"), key: p(d, "c1.key"), ca: p(d, "peer-ca.crt") };
            let peers = HashMap::from([(NODE, (Role::Node, format!("127.0.0.1:{node}")))]);
            let addr = SocketAddr::from(([127, 0, 0, 1], coord));
            match Net::start(COORD, addr, peers, Auth::Tls(tls), true).await {
                Ok((net, rx)) => return (coord, net, rx),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("fake coordinator: {e}"),
            }
        }
        panic!("could not bind a fake coordinator port")
    }

    fn handle(net: &Net, m: &coord::Msg) {
        // The group register phase is a linearizable read of the sequencer epoch. A real
        // coordinator answers it from the register; an epoch of 0 is enough for an empty group.
        if let coord::Msg::Epoch { req, .. } = m {
            let _ = net.send(NODE, repl::encode(&coord::Msg::Ep { req: *req, ep: 0 }));
        }
    }

    async fn frame_until(
        rx: &mut mpsc::Receiver<(u32, bytes::Bytes)>,
        net: &Net,
        mut want: impl FnMut(&coord::Msg) -> bool,
    ) -> coord::Msg {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let got = tokio::time::timeout(left, rx.recv()).await;
            let (from, b) = match got {
                Ok(Some(v)) => v,
                _ => panic!("node frame not received"),
            };
            if from != NODE {
                continue;
            }
            if let Some(m) = repl::decode::<coord::Msg>(&b[..]) {
                handle(net, &m);
                if want(&m) {
                    return m;
                }
            }
        }
    }

    async fn first_heartbeat(rx: &mut mpsc::Receiver<(u32, bytes::Bytes)>, net: &Net) -> u64 {
        match frame_until(rx, net, |m| matches!(m, coord::Msg::Heartbeat { .. })).await {
            coord::Msg::Heartbeat { nonce, .. } => nonce,
            _ => unreachable!(),
        }
    }

    async fn get(port: u16, path: &str) -> std::io::Result<u16> {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        let req = format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut r = String::new();
        s.read_to_string(&mut r).await?;
        Ok(r.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0))
    }

    pub(super) async fn wait_health(port: u16, want: u16, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(Ok(code)) =
                tokio::time::timeout(Duration::from_secs(1), get(port, "/readyz")).await
                && code == want
            {
                return;
            }
            assert!(Instant::now() < deadline, "{what}: /readyz never became {want}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Poll readiness while also serving the fake coordinator's frame exchange (register Epoch).
    async fn wait_ready(
        rx: &mut mpsc::Receiver<(u32, bytes::Bytes)>,
        net: &Net,
        health: u16,
        want: u16,
        what: &str,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(Ok(code)) =
                tokio::time::timeout(Duration::from_secs(1), get(health, "/readyz")).await
                && code == want
            {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = left.min(Duration::from_millis(20));
            if let Ok(Some((from, b))) = tokio::time::timeout(wait, rx.recv()).await
                && from == NODE
                && let Some(m) = repl::decode::<coord::Msg>(&b[..])
            {
                handle(net, &m);
            }
            assert!(Instant::now() < deadline, "{what}: /readyz never became {want}");
        }
    }

    fn curl_version(d: &Path, api: u16) {
        let out = Command::new("curl")
            .args([
                "-s",
                "--max-time",
                "10",
                "--cacert",
                "ca.crt",
                "--cert",
                "admin.crt",
                "--key",
                "admin.key",
                "--resolve",
                &format!("tenon:{api}:127.0.0.1"),
                &format!("https://tenon:{api}/version"),
            ])
            .current_dir(d)
            .output()
            .unwrap();
        let b = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "curl failed: {b}");
        assert!(b.contains("\"gitVersion\""), "not an API version response: {b}");
    }

    #[test]
    fn healthy_dev_node_reports_ready_and_serves_api() {
        let d = Temp::new("api-readiness-dev");
        certs(&d.0);
        let (api, health) = (port(), port());
        let mut child = Kill::spawn(&d.0, &dev_args(api, health), "dev");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let code = std::net::TcpStream::connect(("127.0.0.1", health)).is_ok();
            if code {
                break;
            }
            child.alive("dev node");
            assert!(Instant::now() < deadline, "health listener did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        loop {
            if std::net::TcpStream::connect(("127.0.0.1", health))
                .and_then(|mut s| {
                    use std::io::{Read, Write};
                    s.write_all(b"GET /readyz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")?;
                    let mut r = String::new();
                    s.read_to_string(&mut r)?;
                    Ok(r.starts_with("HTTP/1.1 200"))
                })
                .unwrap_or(false)
            {
                break;
            }
            child.alive("dev node");
            assert!(Instant::now() < deadline, "dev node never reported ready");
            std::thread::sleep(Duration::from_millis(50));
        }
        curl_version(&d.0, api);
    }

    const PER_IP: usize = 256;
    fn max_conns() -> usize {
        let s = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
        s.lines()
            .find(|l| l.starts_with("Max open files"))
            .and_then(|l| l.split_whitespace().nth(3)?.parse::<usize>().ok())
            .map_or(usize::MAX, |n| (n / 2).clamp(64, 16384))
    }
    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One source cannot take every API slot, and closing a connection returns its slot.
    #[test]
    fn per_source_ip_connection_cap() {
        let d = Temp::new("api-per-ip-conns");
        certs(&d.0);
        let (api, health) = (port(), port());
        let _child = Kill::spawn(&d.0, &dev_args(api, health), "per-ip");
        wait_for("node not ready", || health_code(health, "/readyz") == 200);
        let cap = PER_IP.min(max_conns());
        let mut held: Vec<_> =
            (0..cap).map(|_| std::net::TcpStream::connect(("127.0.0.1", api)).unwrap()).collect();
        let refused = || {
            use std::io::Read;
            let mut s = std::net::TcpStream::connect(("127.0.0.1", api)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            match s.read(&mut [0; 1]) {
                Ok(0) => true,
                Err(e) => !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                _ => false,
            }
        };
        wait_for("per-IP cap not enforced", &refused);
        held.pop();
        wait_for("slot not freed", || !refused());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listed_but_metadata_blocked_is_not_ready() {
        let d = Temp::new("api-readiness-blocked");
        certs(&d.0);
        let (api, peer, health) = (port(), port(), port());
        let (coord, net, mut rx) = fake(&d.0, peer).await;
        let mut args = node_args(api, peer, coord, health);
        args.extend(["--data", "data", "--shutdown-mode", "restart"].map(String::from));
        let mut child = Kill::spawn(&d.0, &args, "blocked");
        // The health listener is running before Api::with_limits; the old serving() result is false,
        // so every path (including /livez) is 503 meanwhile.
        wait_health(health, 503, "blocked node before state").await;
        let livez = tokio::time::timeout(Duration::from_secs(2), get(health, "/livez"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(livez, 503, "unlisted node must keep /livez at the old 503");

        // Wait until the fake coordinator knows the node, then make it listed. Heartbeat version 1
        // proves the cores applied the state (and therefore `Store::serving` is true). The state
        // records the node's data nonce, like the real primary does.
        let nonce = first_heartbeat(&mut rx, &net).await;
        let mut state = blocked_state();
        state.nodes.get_mut(&NODE).unwrap().nonce = nonce;
        assert!(net.send(NODE, repl::encode(&coord::Msg::State(state))));
        let _ = frame_until(
            &mut rx,
            &net,
            |m| matches!(m, coord::Msg::Heartbeat { version, .. } if *version >= 1),
        )
        .await;

        // The request line may arrive in separate TCP writes. The server must not classify the
        // partial path (which would keep the old serving-only 200) before the newline arrives.
        let mut split = tokio::net::TcpStream::connect(("127.0.0.1", health)).await.unwrap();
        split.write_all(b"GET /rea").await.unwrap();
        let mut buf = [0u8; 64];
        let early = tokio::time::timeout(Duration::from_millis(200), split.read(&mut buf)).await;
        assert!(early.is_err(), "health replied before the request line was complete");
        split.write_all(b"dyz HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut split_reply = String::new();
        split.read_to_string(&mut split_reply).await.unwrap();
        assert!(split_reply.starts_with("HTTP/1.1 503"), "fragmented /readyz: {split_reply:?}");

        // Old code (serving only) is 200 here; readiness must still wait for the metadata cache.
        let code = tokio::time::timeout(Duration::from_secs(2), get(health, "/readyz"))
            .await
            .unwrap()
            .unwrap();
        child.alive("blocked node");
        assert_eq!(code, 503, "listed node with metadata blocked must not be ready");
        // Every other path keeps the old serving() result (true after listing).
        for path in ["/livez", "/healthz", "/not-readyz"] {
            let code = tokio::time::timeout(Duration::from_secs(2), get(health, path))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(code, 200, "listed blocked node must preserve {path}");
        }
        // Neither the metadata scan nor a coordinator release can complete here.
        child.term();
        let deadline = Instant::now() + Duration::from_secs(10);
        let c = child.0.as_mut().unwrap();
        while c.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "SIGTERM stuck during cache startup");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(c.wait().unwrap().success());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readiness_waits_for_new_peer_address() {
        let d = Temp::new("api-readiness-move");
        certs(&d.0);
        let (api, peer, health) = (port(), port(), port());
        let (coord, net, mut rx) = fake(&d.0, peer).await;
        let addr = format!("127.0.0.1:{peer}");
        let mut args = node_args(api, peer, coord, health);
        args.extend(["--peer-advertise".into(), addr.clone()]);
        let _child = Kill::spawn(&d.0, &args, "move");
        let mut state = local_state();
        state.nodes.get_mut(&NODE).unwrap().nonce = first_heartbeat(&mut rx, &net).await;
        assert!(net.send(NODE, repl::encode(&coord::Msg::State(state.clone()))));
        // Serve epoch requests until the API is up, withholding the address change.
        let dir = d.0.clone();
        tokio::select! {
            r = tokio::task::spawn_blocking(move || curl_version(&dir, api)) => r.unwrap(),
            _ = frame_until(&mut rx, &net, |_| false) => unreachable!(),
        }
        assert_eq!(get(health, "/readyz").await.unwrap(), 503);
        state.version += 1;
        state.nodes.get_mut(&NODE).unwrap().addr = addr;
        assert!(net.send(NODE, repl::encode(&coord::Msg::State(state))));
        wait_ready(&mut rx, &net, health, 200, "updated address").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_gates_ready_after_successful_init() {
        let d = Temp::new("api-readiness-drain");
        certs(&d.0);
        let (api, peer, health) = (port(), port(), port());
        let (coord, net, mut rx) = fake(&d.0, peer).await;
        let mut child = Kill::spawn(&d.0, &node_args(api, peer, coord, health), "drain");
        let nonce = first_heartbeat(&mut rx, &net).await;
        let mut state = local_state();
        state.nodes.get_mut(&NODE).unwrap().nonce = nonce;
        assert!(net.send(NODE, repl::encode(&coord::Msg::State(state))));
        wait_ready(&mut rx, &net, health, 200, "drain node after init").await;
        curl_version(&d.0, api);
        let livez = tokio::time::timeout(Duration::from_secs(2), get(health, "/livez"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(livez, 200, "healthy serving node keeps /livez at old 200");

        child.term();
        let _ = frame_until(&mut rx, &net, |m| {
            matches!(m, coord::Msg::Heartbeat { leaving: true, .. })
        })
        .await;
        for path in ["/readyz", "/livez"] {
            let code = tokio::time::timeout(Duration::from_secs(2), get(health, path))
                .await
                .unwrap()
                .unwrap();
            child.alive("draining node");
            assert_eq!(code, 503, "draining node must keep {path} at old 503");
        }
    }

    /// The public zero-argument `health(addr, Fn() -> bool)` helper must keep its old
    /// "one predicate for every path" behavior; the node opts into the path-aware wrapper instead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn old_health_helper_ignores_the_request_path() {
        let port = port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let ready = Arc::new(AtomicBool::new(false));
        let r = ready.clone();
        health(addr, move || r.load(Ordering::Relaxed)).await.unwrap();
        for &want in &[false, true] {
            ready.store(want, Ordering::Relaxed);
            for path in ["/readyz", "/livez", "/healthz", "/other"] {
                let code = tokio::time::timeout(Duration::from_secs(2), get(port, path))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    code,
                    if want { 200 } else { 503 },
                    "old health helper changed {path} with ready={want}"
                );
            }
        }
    }

    /// The path-aware helper must wait for a complete request line rather than classify the first
    /// TCP packet. Incomplete, overlong or malformed lines fail closed (503) without consulting the
    /// predicate; query strings are stripped before classification.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_by_fragmented_request_waits_and_fails_closed() {
        let port = port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let ready = Arc::new(AtomicBool::new(false));
        let r = ready.clone();
        health_by(addr, move |path| path != "/readyz" || r.load(Ordering::Relaxed)).await.unwrap();

        // Split /readyz: no response before the newline; then the ready gate is applied.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /rea").await.unwrap();
        let mut b = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), s.read(&mut b)).await.is_err(),
            "health_by replied before a complete request line"
        );
        s.write_all(b"dyz HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 503"), "{reply:?}");

        // Split /livez: same wait, then the old serving-only path is 200.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /liv").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), s.read(&mut b)).await.is_err(),
            "health_by replied before a complete /livez request line"
        );
        s.write_all(b"ez HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply:?}");

        // URI paths exclude the query string: /readyz?x is still readiness, not a live path.
        assert_eq!(get(port, "/readyz?x=1").await.unwrap(), 503);
        assert_eq!(get(port, "/livez?x=1").await.unwrap(), 200);

        // Complete but malformed line (missing HTTP version): fail closed, never serving-only 200.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /livez\r\n").await.unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 503"), "malformed: {reply:?}");

        // Incomplete EOF: a partial /livez must fail closed, not become the empty/unknown path.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /livez").await.unwrap();
        s.shutdown().await.unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 503"), "incomplete: {reply:?}");

        // Overlong line: 1024 bytes without a newline is not a valid request line.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut overlong = b"GET /".to_vec();
        overlong.resize(1024, b'a');
        s.write_all(&overlong).await.unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 503"), "overlong: {reply:?}");

        // A complete /readyz still becomes ready when the predicate flips.
        ready.store(true, Ordering::Relaxed);
        assert_eq!(get(port, "/readyz").await.unwrap(), 200);
    }

    /// A probe that never finishes its request line must not hold a task/fd forever, and the
    /// listener must cap concurrent probes instead of spawning without bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_by_bounds_silent_and_concurrent_probes() {
        let port = port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        health_by(addr, |_| true).await.unwrap();

        // The whole exchange has a deadline: a silent client is closed, not answered.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut b = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_secs(1), s.read(&mut b)).await.is_err(),
            "silent probe was answered before the deadline"
        );
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut b))
            .await
            .expect("silent probe held its connection past the deadline")
            .unwrap();
        assert_eq!(n, 0, "silent probe should be closed, not answered");

        // Excess concurrent probes are dropped at accept (well before the deadline).
        let mut socks = Vec::new();
        for _ in 0..128 {
            socks.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        let mut closed = 0;
        let deadline = Instant::now() + Duration::from_secs(4);
        while closed == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            for s in &socks {
                if matches!(s.try_read(&mut b), Ok(0)) {
                    closed += 1;
                }
            }
        }
        assert!(closed > 0, "listener accepted every silent probe");
        drop(socks);
        // Dropped clients release their permits asynchronously; retry until the listener recovers.
        wait_health(port, 200, "probe listener did not recover").await;
    }

    /// A blocking health read for the non-async shutdown-delay test.
    fn health_code(port: u16, path: &str) -> u16 {
        use std::io::{Read, Write};
        std::net::TcpStream::connect(("127.0.0.1", port))
            .and_then(|mut s| {
                s.write_all(
                    format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
                        .as_bytes(),
                )?;
                let mut r = String::new();
                s.read_to_string(&mut r)?;
                Ok(r.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0))
            })
            .unwrap_or(0)
    }

    fn api_code(d: &Path, api: u16, path: &str) -> u16 {
        let out = Command::new("curl")
            .args([
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "5",
                "--cacert",
                "ca.crt",
                "--cert",
                "admin.crt",
                "--key",
                "admin.key",
                "--resolve",
                &format!("tenon:{api}:127.0.0.1"),
                &format!("https://tenon:{api}{path}"),
            ])
            .current_dir(d)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
    }

    /// SIGTERM with `--shutdown-delay-duration`: `/readyz` fails at once on both listeners while
    /// `/livez` and the API keep serving for the delay, then the node drains and exits.
    #[test]
    fn shutdown_delay_fails_ready_but_keeps_serving() {
        let d = Temp::new("api-readiness-shutdown-delay");
        certs(&d.0);
        let (api, health) = (port(), port());
        let mut args = dev_args(api, health);
        args.push("--shutdown-delay-duration".into());
        args.push("5s".into());
        let mut child = Kill::spawn(&d.0, &args, "shutdown-delay");
        let deadline = Instant::now() + Duration::from_secs(30);
        while health_code(health, "/readyz") != 200 {
            child.alive("node before shutdown");
            assert!(Instant::now() < deadline, "node never became ready");
            std::thread::sleep(Duration::from_millis(50));
        }

        child.term();
        let deadline = Instant::now() + Duration::from_secs(2);
        while health_code(health, "/readyz") != 503 {
            assert!(Instant::now() < deadline, "health /readyz did not fail on SIGTERM");
            std::thread::sleep(Duration::from_millis(20));
        }
        // Both listeners fail readiness, but the serving-only paths stay up during the delay.
        assert_eq!(api_code(&d.0, api, "/readyz"), 503, "API /readyz");
        assert_eq!(api_code(&d.0, api, "/livez"), 200, "API /livez");
        assert_eq!(health_code(health, "/livez"), 200, "health /livez");
        assert_eq!(health_code(health, "/healthz"), 200, "health /healthz");
        child.alive("node during shutdown delay");

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let c = child.0.as_mut().unwrap();
            if let Some(status) = c.try_wait().unwrap() {
                assert!(status.success(), "node exited with {status}");
                break;
            }
            assert!(Instant::now() < deadline, "node did not exit after the shutdown delay");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

mod transport;
