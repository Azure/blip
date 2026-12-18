use super::*;

use std::process::Stdio;
use tenon_client::Meta;

#[test]
fn dual_backend_cannot_force_mshv() {
    assert!(mshv_only("Enabled features: [\"mshv\", \"io_uring\"]"));
    assert!(!mshv_only(
        "Enabled features: [\"io_uring\", \"kvm\", \"mshv\"]"
    ));
    assert!(!mshv_only("cloud-hypervisor v53.0-mshv"));
}

fn vm(spec: Value, annotations: Value) -> Vm {
    serde_json::from_value(json!({"metadata": {"annotations": annotations}, "spec": spec})).unwrap()
}

#[test]
fn only_a_bound_isolated_vm_gets_the_mortise_service() {
    let policy = serde_json::from_value(json!({
        "generation":"root", "host":{"name":"h", "uid":"host", "address":"10.1.0.1"},
        "peers":[], "managed":[[0x0a010001,0x0a0300ff]], "hosts":[[0x0a010001,0x0a010001]], "tenants":[
            {"networks":{"h":"10.2.0.0/24"}, "egress":"Internet"},
            {"networks":{"h":"10.3.0.0/24"}, "egress":"Isolated"}
        ]
    }))
    .unwrap();
    let mesh = crate::net::Mesh::new(&policy, true).unwrap();
    let iface = |ip| Device {
        source: Arc::new(
            serde_json::from_value::<Iface>(json!({
                "metadata":{"name":"one", "labels":{POOL:"pool"}},
                "spec":{"ip":ip, "prefixLength":24}
            }))
            .unwrap(),
        ),
        config: Value::Null,
    };
    let isolated = [iface("10.3.0.2")];
    let internet = [iface("10.2.0.2")];
    let service =
        |v: &Vm, nets: &[Device<Arc<Iface>>]| v.service(Some(&mesh), nets, Path::new("/vm"));
    let mut v = vm(json!({"networks":[{"interface":"one"}]}), json!({}));
    v.metadata.name = "one".into();
    v.metadata.namespace = "default".into();
    assert!(matches!(
        service(&v, &internet),
        Ok(Some(Service::Workload))
    ));
    v.metadata.labels.insert(POOL.into(), "pool".into());
    assert!(matches!(service(&v, &internet), Ok(Some(Service::Parked))));
    assert!(matches!(service(&v, &isolated), Ok(None)));
    v.metadata.labels.insert(CLAIM.into(), "claim".into());
    v.metadata
        .annotations
        .insert(OWNER.into(), "claim-uid".into());
    assert!(matches!(service(&v, &internet), Ok(Some(Service::Parked))));
    assert!(matches!(service(&v, &isolated), Ok(None)));
    v.spec.disks.push(Disk {
        serial: "root".into(),
        volume: "root".into(),
        ..Default::default()
    });
    assert!(matches!(service(&v, &isolated), Ok(Some(Service::Mortise))));
    assert!(matches!(
        service(&v, &internet),
        Ok(Some(Service::Agent(_)))
    ));
    assert!(service(&v, &[iface("10.2.0.2"), iface("10.3.0.2")]).is_err());
    assert!(service(&v, &[iface("10.4.0.2")]).is_err());
    for edit in [
        |m: &mut Meta| m.namespace = "other".into(),
        |m: &mut Meta| m.name = "other".into(),
        |m: &mut Meta| m.labels.get_mut(POOL).unwrap().push('2'),
        |m: &mut Meta| m.labels.get_mut(CLAIM).unwrap().clear(),
        |m: &mut Meta| m.annotations.clear(),
    ] {
        let mut unbound = v.clone();
        edit(&mut unbound.metadata);
        assert!(matches!(service(&unbound, &isolated), Ok(None)));
    }
    v.metadata.labels.remove(CLAIM);
    assert!(matches!(service(&v, &internet), Ok(Some(Service::Parked))));
    assert!(matches!(service(&v, &isolated), Ok(None)));
}

#[test]
fn a_guest_binding_survives_status_updates_but_not_a_handoff() {
    let mut guest = vm(
        json!({"running":true, "init":"setup", "networks":[{"interface":"one"}],
            "disks":[{"volume":"boot", "serial":"root"}]}),
        json!({OWNER:"claim-uid"}),
    );
    guest.metadata.uid = "original".into();
    guest.metadata.labels.insert(CLAIM.into(), "claim".into());
    let bound = guest.guest_binding();
    guest.status = json!({"phase":"Running", "userspace":true});
    guest.metadata.resource_version = "next".into();
    assert!(bound(&guest));
    for edit in [
        |v: &mut Vm| v.metadata.uid = "replacement".into(),
        |v: &mut Vm| v.metadata.deletion_timestamp = "now".into(),
        |v: &mut Vm| v.spec.running = false,
        |v: &mut Vm| v.metadata.labels.clear(),
        |v: &mut Vm| v.metadata.annotations.get_mut(OWNER).unwrap().push('2'),
        |v: &mut Vm| v.spec.networks.clear(),
        |v: &mut Vm| v.spec.disks[0].volume = "replacement".into(),
        |v: &mut Vm| v.spec.init = None,
    ] {
        let mut next = guest.clone();
        edit(&mut next);
        assert!(!bound(&next), "{next:?}");
    }
}

#[test]
fn rejoining_paused_vm_waits_without_replacing_it() {
    let want = json!({"vsock": {"cid": 3}});
    let mut info = json!({"state":"Paused", "config":{"memory":{"size":1024}}});
    assert_eq!(
        action(&info, Some(&want), &want, 1024),
        Action::WaitForResume
    );
    assert_eq!(action(&info, Some(&want), &want, 512), Action::Start);
    info["state"] = "Running".into();
    assert_eq!(action(&info, Some(&want), &want, 1024), Action::Update);
    assert_eq!(action(&info, Some(&json!({})), &want, 1024), Action::Start);
}

#[test]
fn pending_attachment_follows_uid_across_backfill_but_not_replacement_or_unplug() {
    let guest = vm(
        json!({"running": true, "disks": [{"volume": "root"}]}),
        json!({}),
    );
    let disks = [Device {
        source: "original".into(),
        config: Value::Null,
    }];
    let check = |latest: &Vm, uid: &str, phase: &str| {
        check_plan(&guest, Some(latest), &disks, |name| {
            assert_eq!(name, "root");
            let mut v = Volume::default();
            v.metadata.uid = uid.into();
            v.status = json!({"phase": phase});
            Some(Arc::new(v))
        })
    };
    for phase in ["Hydrating", "Copying", "Ready"] {
        check(&guest, "original", phase).unwrap();
        assert!(check(&guest, "replacement", phase).is_err());
    }
    assert!(check_plan(&guest, Some(&guest), &disks, |_| None).is_err());
    let mut latest = guest.clone();
    latest.metadata.uid = "same-name-replacement".into();
    assert!(check(&latest, "original", "Ready").is_err());
    let mut latest = guest.clone();
    latest.spec.disks.clear();
    assert!(check(&latest, "original", "Ready").is_err());
}

#[test]
fn dependency_kicks_follow_namespaced_device_references() {
    let mut guest = vm(
        json!({
            "disks": [{"volume":"boot"}, {"volume":"root"}],
            "networks": [{"interface":"tap"}]
        }),
        json!({}),
    );
    guest.metadata.namespace = "a".into();
    let root = ("a".into(), "root".into());
    let tap = ("a".into(), "tap".into());
    assert!(guest.uses_volume(&root));
    assert!(guest.uses_interface(&tap));
    assert!(!guest.uses_interface(&root));
    assert!(!guest.uses_volume(&tap));
    guest.metadata.namespace = "b".into();
    assert!(!guest.uses_volume(&root));
    assert!(!guest.uses_interface(&tap));
}

#[test]
fn acknowledges_only_the_requested_stop() {
    let mut vm = vm(
        json!({"running": false, "stopToken": "second",
        "disks": [{"volume":"work"}, {"volume":"root"}]}),
        json!({}),
    );
    assert_eq!(
        vm.status(),
        json!({
            "phase": "Stopped", "message": "", "volumes": [], "stoppedToken": "second",
            "userspace": false, "init": null
        })
    );
    vm.spec.running = true;
    assert_eq!(vm.status()["volumes"], json!(["work", "root"]));
    assert_eq!(vm.status().get("stoppedToken"), Some(&Value::Null));
    assert_eq!(
        Vm::default().status().get("stoppedToken"),
        Some(&Value::Null)
    );
}

async fn fake_vmm(dir: &Path, suffix: &str) -> tokio::process::Child {
    let mut child = tokio::process::Command::new("sh")
        .args(["-c", "printf R; read line", "vmm", "--api-socket"])
        .arg(format!("path={}/api.sock{suffix}", dir.display()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    // Don't sample /proc while the child is still in exec.
    assert_eq!(child.stdout.take().unwrap().read_u8().await.unwrap(), b'R');
    fs::write(dir.join("pid"), child.id().unwrap().to_string()).unwrap();
    child
}

#[tokio::test]
async fn rejoining_retries_inconclusive_info_without_replacing_the_guest() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let sock = dir.join("api.sock");
    let want = json!({"vsock": {"cid": 3}});
    let probe = || inspect(dir, &sock, &want, 1024);
    assert_eq!(probe().await.unwrap().0, Action::Start);

    let mut child = fake_vmm(dir, "").await;
    fs::write(dir.join("config.json"), want.to_string()).unwrap();
    // The socket is initially unavailable, then returns inconclusive replies.
    assert_eq!(probe().await.unwrap().0, Action::WaitForInfo);
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    for (status, body, expected) in [
        (
            "500 Internal Server Error",
            "unexpected 404 error",
            Action::WaitForInfo,
        ),
        ("200 OK", "{", Action::WaitForInfo),
        ("200 OK", "{}", Action::WaitForInfo),
        ("200 OK", r#"{"state":"Unknown"}"#, Action::WaitForInfo),
        ("200 OK", r#"{"state":"Running"}"#, Action::Update),
        ("200 OK", r#"{"state":"Paused"}"#, Action::WaitForResume),
        ("200 OK", r#"{"state":"Created"}"#, Action::Start),
        ("200 OK", r#"{"state":"Shutdown"}"#, Action::Start),
        ("404 Not Found", "VM is not created", Action::Start),
    ] {
        let (result, request) = tokio::join!(probe(), serve(&listener, status, body));
        assert!(request.starts_with("GET /api/v1/vm.info "));
        assert_eq!(result.unwrap().0, expected, "{status} {body}");
    }
    assert!(child.try_wait().unwrap().is_none());
    drop(listener);
    child.kill().await.unwrap();
    // A stale PID and socket after a crash must not prevent repair.
    assert_eq!(probe().await.unwrap().0, Action::Start);
}

#[tokio::test]
async fn save_stop_recovers_without_a_bootable_spec_or_runtime_state() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("runtime");
    let mut guest = vm(
        json!({"running": false, "stopToken": "save", "boot": {},
            "resources": {"cpus": 1, "memoryMiB": 512}, "disks": [{"volume": ""}]}),
        json!({}),
    );
    guest.status = json!({"phase": "Running", "volumes": ["root"]});
    guest.metadata.uid = "guest".into();
    let locks = tmp.path().join("state/vmm-locks");
    let request = || guest.stop_if_requested(&dir, &locks, Duration::ZERO);
    let stopped = json!({"phase": "Stopped", "message": "", "volumes": [], "stoppedToken": "save",
            "userspace": false, "init": null});
    // Only the VMM retains the lock. The new pod sees no runtime files.
    let mut orphan = tokio::process::Command::new("sleep")
        .arg("60")
        .stdin(vmm_lock(&locks, "guest").unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    assert!(
        request()
            .await
            .unwrap_err()
            .contains("confirming VMM guest exit")
    );
    assert!(vmm_lock(&locks, "other").is_ok());
    orphan.kill().await.unwrap();
    // Concurrent test processes can briefly inherit the parent's fd between
    // fork and exec. As in reconciliation, retry while the lock is busy.
    timeout(Duration::from_secs(2), async {
        while vmm_lock(&locks, "guest").is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(request().await.unwrap().unwrap(), stopped);

    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("pid"), "").unwrap();
    assert!(request().await.is_err());
    let mut child = fake_vmm(&dir, "").await;
    assert_eq!(request().await.unwrap().unwrap(), stopped);
    assert!(child.try_wait().unwrap().is_some());
}

#[tokio::test]
async fn shutdown_response_is_not_exit_and_timeout_preserves_records() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut child = fake_vmm(dir, "").await;
    let listener = tokio::net::UnixListener::bind(dir.join("api.sock")).unwrap();
    let server = tokio::spawn(async move {
        serve(&listener, "200 OK", r#"{"state":"Shutdown"}"#).await;
        serve(&listener, "204 No Content", "").await
    });
    fs::write(dir.join("config.json"), "{}").unwrap();
    fs::write(dir.join("vsock.sock"), "").unwrap();
    // The VMM acknowledges shutdown but stays alive through the exit deadline.
    let err = stop_vmm(dir, Duration::from_secs(1), Duration::ZERO)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        server
            .await
            .unwrap()
            .starts_with("PUT /api/v1/vmm.shutdown ")
    );
    assert!(child.try_wait().unwrap().is_none());
    for f in ["pid", "api.sock", "config.json", "vsock.sock"] {
        assert!(dir.join(f).exists());
    }
    let locks = tempfile::tempdir().unwrap();
    let stop = || stop(dir, Duration::ZERO, locks.path(), "guest");
    stop().await.unwrap();
    assert!(child.try_wait().unwrap().is_some());
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    stop().await.unwrap();
}

#[tokio::test]
async fn live_socket_blocks_cleanup_and_reused_pid_is_not_signalled() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let listener = tokio::net::UnixListener::bind(dir.join("api.sock")).unwrap();
    let locks = tempfile::tempdir().unwrap();
    let stop = || stop(dir, Duration::ZERO, locks.path(), "guest");
    assert!(stop().await.is_err());
    fs::write(dir.join("pid"), "-1").unwrap();
    assert!(stop().await.is_err());
    let mut unrelated = fake_vmm(dir, ".other").await;
    assert!(stop().await.is_err());
    assert!(dir.join("pid").exists());
    assert!(dir.join("api.sock").exists());
    drop(listener);
    fs::remove_file(dir.join("api.sock")).unwrap();
    stop().await.unwrap();
    assert!(unrelated.try_wait().unwrap().is_none());
    unrelated.kill().await.unwrap();
}

#[test]
fn renders_config() {
    let spec = json!({"running": true,
        "resources": {"cpus": 2, "memoryMiB": 512, "sharedMemory": true},
        "boot": {"kernel": {"url": "https://k", "sha256": "ab"}, "cmdline": "console=ttyS0"},
        "disks": [{"volume": "d", "readOnly": true}], "networks": [{"interface": "n"}]});
    let host = (8, 1 << 30);
    let files = [("kernel", "/run/blip/u/boot-ab".to_string())];
    let got = render(
        &vm(spec.clone(), json!({"other/x": "y"})),
        Path::new("/run/blip/u"),
        host,
        &files,
    )
    .unwrap();
    let want = json!({
        "vsock": {"cid": 3, "socket": "/run/blip/u/vsock.sock"},
        "cpus": {"boot_vcpus": 1, "max_vcpus": 8},
        "memory": {"size": 128 << 20, "hotplug_size": 1 << 30, "hugepages": false,
            "shared": true},
        "payload": {"kernel": "/run/blip/u/boot-ab", "cmdline": "console=ttyS0"},
        "serial": {"mode": "File", "file": "/run/blip/u/serial.log"},
        "console": {"mode": "Off"},
        "rng": {"src": "/dev/urandom"},
    });
    assert_eq!(got, want);

    let dir = Path::new("/d");
    let bad = |a| render(&vm(spec.clone(), a), dir, host, &files).unwrap_err();
    assert!(bad(json!({format!("{PARAM}nope"): "true"})).contains("unknown annotation"));
    let both = json!({"resources": {"cpus": 1, "memoryMiB": 1},
        "boot": {"kernel": {"url": "https://k"}, "firmware": {"url": "https://f"}}});
    assert!(render(&vm(both, json!({})), dir, host, &[]).is_err());
    let kernel = json!({"boot": {"kernel": {"url": "https://k"}}});
    assert!(render(&vm(kernel, json!({})), dir, host, &[]).is_err());
}

#[test]
fn finds_volume_disks() {
    assert_eq!(
        disk_uid(&json!({"path": "/dev/mapper/blip-abc"})),
        Some("abc")
    );
    assert_eq!(disk_uid(&json!({"path": "/dev/sda"})), None);
    assert_eq!(disk_uid(&json!({})), None);
}

#[tokio::test]
async fn hotplug_ignores_defaults_and_readds_changed_devices_in_spec_order() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("api.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let want = ["work", "data", "extra", "root"].map(|uid| Device {
        source: uid,
        config: json!({"path": volume::device(uid), "readonly": false}),
    });
    let live = json!([
        {"id":"keep", "path":volume::device("data"), "readonly":false, "sparse":true},
        {"id":"change", "path":volume::device("work"), "readonly":true}
    ]);
    let (add, request) = timeout(Duration::from_secs(2), async {
        tokio::join!(
            changes(&sock, &live, &want),
            serve(&listener, "204 No Content", "")
        )
    })
    .await
    .unwrap();
    assert!(request.starts_with("PUT /api/v1/vm.remove-device "));
    assert!(request.ends_with(r#"{"id":"change"}"#));
    let added: Vec<_> = add.unwrap().iter().map(|d| d.source).collect();
    assert_eq!(added, ["work", "extra", "root"]);
}

async fn serve(listener: &tokio::net::UnixListener, status: &str, body: &str) -> String {
    let (mut io, _) = listener.accept().await.unwrap();
    let mut buf = [0; 1024];
    let mut req = Vec::new();
    loop {
        let n = io.read(&mut buf).await.unwrap();
        assert!(n > 0, "client closed before sending its request");
        req.extend_from_slice(&buf[..n]);
        if let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&req[..end]);
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            if req.len() >= end + 4 + len {
                break;
            }
        }
    }
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    io.write_all(resp.as_bytes()).await.unwrap();
    String::from_utf8(req).unwrap()
}

#[tokio::test]
async fn ch_speaks_http_over_the_vmm_socket() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("api.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let server = tokio::spawn(async move {
        let get = serve(&listener, "204 No Content", "").await;
        let put = serve(&listener, "500 Internal Server Error", "boom").await;
        (get, put)
    });

    let ok = ch(&sock, Method::GET, "vm.info", None).await;
    let body = json!({"a": 1});
    let err = ch(&sock, Method::PUT, "vm.create", Some(&body)).await;
    let (get, put) = server.await.unwrap();

    assert!(ok.unwrap().is_empty());
    assert!(
        get.starts_with("GET /api/v1/vm.info HTTP/1.1\r\n"),
        "{get:?}"
    );
    assert!(get.contains("Host: localhost\r\n"), "{get:?}");
    assert!(get.contains("Accept: application/json\r\n"), "{get:?}");
    assert!(get.contains("Content-Length: 0\r\n"), "{get:?}");
    assert!(get.ends_with("Connection: close\r\n\r\n"), "{get:?}");
    assert_eq!(err.unwrap_err(), "cloud-hypervisor vm.create: 500 boom");
    assert!(
        put.starts_with("PUT /api/v1/vm.create HTTP/1.1\r\n"),
        "{put:?}"
    );
    assert!(put.ends_with("\r\n\r\n{\"a\":1}"), "{put:?}");
}

#[tokio::test]
async fn overlapping_attachments_wait_but_independent_ones_can_proceed() {
    let held = lock_disks(["a", "b", "a"].into_iter()).await;
    assert_eq!(held.len(), 2);
    let mut other = std::pin::pin!(lock_disks(["c"].into_iter()));
    let mut shared = std::pin::pin!(lock_disks(["c", "b"].into_iter()));
    assert!(futures_util::poll!(&mut other).is_ready());
    assert!(futures_util::poll!(&mut shared).is_pending());
    drop(held);
    shared.await;
}

#[test]
fn only_read_only_devices_can_be_shared() {
    assert!(check_open("1:L--r\n", true).is_ok());
    assert!(check_open("1:L--r", false).is_err());
    for ro in [false, true] {
        assert!(check_open("0:L--w\n", ro).is_ok());
        assert!(check_open("1:L--w", ro).is_err());
        assert!(check_open("0:L-sr", ro).is_err());
        assert!(check_open("", ro).is_err());
    }
}
