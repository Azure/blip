use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpListener;

#[test]
fn token_audiences_are_disjoint_and_the_guest_cannot_choose_the_subject() {
    for audience in ["mortise-runtime", "mortise-script"] {
        let req = json!({"uid":"other", "audience":audience, "tenant":"other"});
        assert_eq!(
            token_request("vm", &req, true),
            Some(json!({"uid":"vm", "audience":audience}))
        );
        assert_eq!(token_request("vm", &req, false), None);
    }
    let normal = json!({"uid":"vm", "audience":"payments"});
    assert_eq!(token_request("vm", &normal, false), Some(normal.clone()));
    for req in [
        normal,
        json!({}),
        json!({"audience":"mortise-runtime "}),
        json!({"audience":["mortise-script"]}),
    ] {
        assert_eq!(token_request("vm", &req, true), None);
    }
}

fn proxy(servers: Vec<String>) -> Proxy {
    let ca = std::process::Command::new("openssl")
            .args("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj /CN=ca -days 1".split_whitespace())
            .output().unwrap();
    let config = tenon_client::Config {
        servers,
        ca: String::from_utf8(ca.stdout).unwrap(),
        token: "host-only".into(),
        ..Default::default()
    };
    Proxy::new(Client::new(&config).unwrap(), None, config.servers)
}

// Two guests keep their UIDs across rebinds. Choose the next guest only at a
// protocol boundary, so task scheduling and wall time don't decide the outcome.
async fn lifecycle(proxy: &Proxy, seed: u64) {
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Park,
        Boot,
        Resync,
        Report,
        Invalid(&'static str),
        Displace,
        Disconnect,
        Isolate,
        Stop,
    }
    use Step::*;

    let root = tempfile::tempdir().unwrap();
    let ids = ["a", "b"];
    let dirs = ids.map(|uid| root.path().join(uid));
    for dir in &dirs {
        fs::create_dir(dir).unwrap();
    }
    let (wake, mut wakes) = tokio::sync::mpsc::unbounded_channel();
    let mut clients: [Option<UnixStream>; 2] = [None, None];
    let mut expected = [(false, None); 2];
    let mut active = ids.map(|_| Arc::new(AtomicBool::new(true)));
    // Only a's first boot may return a malformed or late result, or disconnect
    // before reporting. Guest b completes even if a loses its binding.
    let outcomes = [Report, Invalid("256\n"), Invalid("0"), Displace, Disconnect];
    let first = outcomes[seed as usize % outcomes.len()];
    let mut jobs = [first, Report].map(|result| {
        [
            Park, Boot, Resync, result, Boot, Report, Disconnect, Isolate, Park, Stop,
        ]
        .into_iter()
    });
    let mut state = seed;
    while jobs.iter().any(|job| job.len() > 0) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut i = (state >> 32) as usize % 2;
        if jobs[i].len() == 0 {
            i = 1 - i;
        }
        let step = jobs[i].next().unwrap();
        let (uid, dir) = (ids[i], &dirs[i]);
        let setup = dir.join(SOCKET);
        let api = dir.join(TENON);
        let name = format!("default/virtualmachines/{uid}");
        let workload = || {
            if i == 0 {
                Service::Agent(crate::agents::Guest {
                    path: dir.join("vsock.sock"),
                    claim: format!("claim-{uid}"),
                    workspace: false,
                    init: true,
                    iface: Arc::default(),
                })
            } else {
                Service::Workload
            }
        };
        match step {
            Park | Isolate | Resync => {
                let service = match step {
                    Park => Service::Parked,
                    Isolate => Service::Mortise,
                    _ => workload(),
                };
                proxy
                    .serve(uid, dir, name, Live::new(|| true), service, || {
                        panic!("unexpected setup on {step:?}")
                    })
                    .unwrap();
                assert!(dir.join(TOKEN).exists());
                assert_eq!(setup.exists(), matches!(step, Resync));
                assert_eq!(api.exists(), matches!(step, Isolate));
            }
            Boot => {
                // Invalidate the old binding before Blip observes the new claim.
                active[i].store(false, Ordering::Relaxed);
                active[i] = Arc::new(AtomicBool::new(true));
                let live = active[i].clone();
                let command = format!("setup {uid} {state}");
                let notify = wake.clone();
                proxy
                    .serve(
                        uid,
                        dir,
                        name,
                        Live::new(move || live.load(Ordering::Relaxed)),
                        workload(),
                        || Bootstrap {
                            command: Some(command.clone()),
                            network: i == 0,
                            wake: Box::new(move || notify.send(i).unwrap()),
                        },
                    )
                    .unwrap();
                if let Some(mut old) = clients[i].take() {
                    assert_eq!(old.read(&mut [0]).await.unwrap(), 0);
                }
                let fresh = proxy.guest(uid);
                assert!(!fresh.userspace && fresh.exit.is_none());
                assert!(dir.join(TOKEN).exists() && !api.exists());
                let mut conn = UnixStream::connect(&setup).await.unwrap();
                conn.write_all(b"BLIP/1\n").await.unwrap();
                let mut line = String::new();
                BufReader::new(&mut conn)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"init":command, "network":i == 0})
                );
                clients[i] = Some(conn);
                expected[i] = (true, None);
                assert_eq!(wakes.recv().await, Some(i));
            }
            Report => {
                let code = (state >> 40) as u8;
                let conn = clients[i].as_mut().unwrap();
                conn.write_all(format!("{code}\n").as_bytes())
                    .await
                    .unwrap();
                expected[i].1 = Some(code);
                assert_eq!(wakes.recv().await, Some(i));
            }
            Invalid(_) | Displace => {
                let report = if let Invalid(line) = step {
                    line
                } else {
                    active[i].store(false, Ordering::Relaxed);
                    "0\n"
                };
                let mut conn = clients[i].take().unwrap();
                conn.write_all(report.as_bytes()).await.unwrap();
                conn.shutdown().await.unwrap();
                assert_eq!(conn.read(&mut [0]).await.unwrap(), 0);
                expected[i] = (false, None);
                assert_eq!(wakes.recv().await, Some(i));
            }
            Disconnect => {
                drop(clients[i].take().unwrap());
                assert_eq!(wakes.recv().await, Some(i));
                expected[i] = (false, None);
            }
            Stop => {
                proxy.stop(uid);
                assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
            }
        }
        assert!(wakes.is_empty(), "extra wake after {step:?}");
        for (j, id) in ids.iter().enumerate() {
            let got = proxy.guest(id);
            assert_eq!(
                (got.userspace, got.exit),
                expected[j],
                "{uid} {step:?} affected {id}"
            );
        }
    }
}

#[tokio::test]
async fn setup_and_teardown_are_isolated_by_guest_and_binding() {
    let proxy = proxy(vec!["127.0.0.1:0".into()]);
    let seeds = std::env::var("GUEST_SEED").map_or(0..=31, |s| {
        let seed = s.parse::<u64>().unwrap();
        seed..=seed
    });
    for seed in seeds {
        eprintln!("GUEST_SEED={seed}");
        timeout(Duration::from_secs(5), lifecycle(&proxy, seed))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn guest_replays_setup_result_after_blip_restart_without_an_acp_relay() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = proxy(vec!["127.0.0.1:0".into()]);
    let path = dir.path().join(SOCKET);
    let command = "printf 'ran once' >> count\nexit 37";
    // Substitute only the vsock transport and whole-guest sync. Keep the
    // same per-boot state across service and host restarts.
    let script = r#"
import os, runpy, socket, sys
os.sync = lambda: None
with socket.socket(socket.AF_UNIX) as conn:
    conn.connect(sys.argv[1])
    runpy.run_path(sys.argv[2])['report'](conn, 'state')
"#;
    timeout(Duration::from_secs(10), async {
        for init in [None, Some(command), Some(command)] {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let boot = Bootstrap {
                command: init.map(String::from),
                network: false,
                wake: Box::new(move || tx.send(()).unwrap()),
            };
            proxy
                .serve(
                    "vm",
                    dir.path(),
                    "ns/virtualmachines/one".into(),
                    Live::new(|| true),
                    Service::Workload,
                    || boot,
                )
                .unwrap();
            assert!(!proxy.guest("vm").userspace);
            let mut child = tokio::process::Command::new("python3")
                .args(["-IS", "-c", script])
                .arg(&path)
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/deploy/agent/blip-init"
                ))
                .current_dir(dir.path())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            rx.recv().await.unwrap();
            assert!(proxy.guest("vm").userspace);
            if init.is_some() {
                rx.recv().await.unwrap();
            }
            assert_eq!(proxy.guest("vm").exit, init.map(|_| 37));
            proxy.stop("vm");
            assert!(!path.exists() && !proxy.guest("vm").userspace);
            assert!(child.wait().await.unwrap().success());
        }
    })
    .await
    .unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join("count")).unwrap(),
        "ran once"
    );
}

#[tokio::test]
async fn relay_is_raw_bounded_and_drops_idle_streams_with_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(vec![
        "127.0.0.1:0".into(),
        api.local_addr().unwrap().to_string(),
    ]);
    let active = Arc::new(AtomicBool::new(true));
    let serve = |service| {
        let flag = active.clone();
        proxy
            .serve(
                "vm",
                dir.path(),
                "default/virtualmachines/one".into(),
                Live::new(move || flag.load(Ordering::Relaxed)),
                service,
                || panic!("parked and isolated guests cannot run setup"),
            )
            .unwrap();
    };
    let (token, relay) = (dir.path().join(TOKEN), dir.path().join(TENON));
    serve(Service::Parked);
    assert!(token.exists() && !relay.exists());
    serve(Service::Mortise);
    for path in [&token, &relay] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    timeout(Duration::from_secs(5), async {
        let mut jwt = UnixStream::connect(&token).await.unwrap();
        jwt.write_all(b"{\"audience\":\"payments\"}\n")
            .await
            .unwrap();
        let mut reply = String::new();
        jwt.read_to_string(&mut reply).await.unwrap();
        assert!(reply.contains("audience denied"));

        let mut open = Vec::new();
        for _ in 0..CONNECTIONS {
            let mut guest = UnixStream::connect(&relay).await.unwrap();
            let (mut upstream, _) = api.accept().await.unwrap();
            let data = b"\x16\x03\x01\0\x12untrusted:1234";
            guest.write_all(data).await.unwrap();
            let mut buf = [0; 19];
            upstream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, data);
            upstream.write_all(b"\x16\x03").await.unwrap();
            assert_eq!(guest.read_u16().await.unwrap(), 0x1603);
            open.push((guest, upstream));
        }
        serve(Service::Mortise); // A resync must not reset the limit or the streams.
        let mut extra = UnixStream::connect(&relay).await.unwrap();
        assert_eq!(extra.read(&mut [0]).await.unwrap(), 0);
        active.store(false, Ordering::Relaxed);
        for (mut guest, mut upstream) in open {
            assert_eq!(guest.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        }
        assert!(UnixStream::connect(&relay).await.is_err());
    })
    .await
    .unwrap();
    proxy.stop("vm");
    assert!(!token.exists() && !relay.exists());
}
