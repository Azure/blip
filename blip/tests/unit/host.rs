use super::*;

#[test]
fn only_local_registration_and_session_transitions_wake_workloads() {
    use std::cell::RefCell;

    let local = (String::new(), "here".into());
    let state = RefCell::new(None);
    let mut changed = session_changes(local.clone(), || state.borrow().clone());
    {
        // No cache lookup for anything but the local cluster-scoped host.
        let _locked = state.borrow_mut();
        assert!(!changed(&(String::new(), "peer".into())));
        assert!(!changed(&("ns".into(), "here".into())));
    }
    assert!(!changed(&local));
    for next in [
        Some(Value::Null),
        Some(json!("first")),
        Some(json!("next")),
        None,
    ] {
        state.replace(next);
        assert!(changed(&local));
        assert!(!changed(&local)); // heartbeat or network update
    }
}

#[tokio::test]
async fn stalled_inventory_withdraws_free_disks_and_survives_renewals() {
    let release = Arc::new(Notify::new());
    let wait = release.clone();
    let mut scan = tokio::spawn(async move {
        wait.notified().await;
        vec![
            json!({"usage":"unreadable"}),
            json!({"usage":"diskPool good"}),
        ]
    });
    let mut status = json!({"blockDevices":[{"free":true}]});
    for _ in 0..2 {
        assert!(!inventory(&mut scan, Instant::now(), &mut status).await);
        assert_eq!(status["blockDevices"], json!([]));
    }
    release.notify_one();
    assert!(
        inventory(
            &mut scan,
            Instant::now() + Duration::from_secs(2),
            &mut status
        )
        .await
    );
    assert_eq!(status["blockDevices"][1]["usage"], "diskPool good");
}

#[test]
fn startup_heartbeats_name_the_blocker_and_do_not_begin_a_ready_interval() {
    let mut lease = Obj::default();
    let mut renew = |seconds, waiting| {
        let t = Duration::from_secs(seconds);
        let stamp = timestamp(t);
        let state = lease_state("host", "owner", Some(&lease), t, &stamp, waiting);
        lease.spec = json!({"durationSeconds": 4, "renewTime": stamp, "state": state});
        state
    };
    let pending = renew(10, Some("diskpools"));
    assert_eq!(pending["startup"]["resource"], "diskpools");
    let blocked = renew(11, Some("networkinterfaces"));
    assert_eq!(blocked["hostUID"], "host");
    assert_eq!(blocked["agent"], "owner");
    assert_eq!(
        blocked["startup"],
        json!({"agent":"owner", "resource":"networkinterfaces"})
    );
    let ready = renew(12, None);
    assert_eq!(ready.get("startup"), Some(&Value::Null)); // remove by merge patch
    assert_ne!(ready["interval"], blocked["interval"]);
    assert_eq!(ready["interval"], renew(13, None)["interval"]);
}

#[test]
fn interval_expires_at_previous_lease_deadline() {
    let last = Duration::new(1_798_761_599, 123_456_789);
    let spec = json!({"renewTime": timestamp(last), "durationSeconds": 4,
        "state": {"interval": "first"}});
    let deadline = last + Duration::from_secs(4);
    assert_eq!(
        active_interval(&spec, deadline - Duration::from_nanos(1)),
        Some("first")
    );
    assert_eq!(active_interval(&spec, deadline), None);
}

#[test]
fn storage_requires_a_common_ipv4_underlay_and_mutual_rdma_opt_in() {
    let host = |entries: &[(&str, &str)]| {
        let mut h = Host::default();
        h.spec.underlays = entries
            .iter()
            .map(|&(name, endpoint)| Underlay {
                name: name.into(),
                endpoint: endpoint.into(),
                ..Default::default()
            })
            .collect();
        h
    };
    let a = host(&[
        ("v6", ""),
        ("bad", ""),
        ("lan", ""),
        ("rail", "10.1.0.1:51820"),
    ]);
    let mut b = host(&[
        ("rail", "10.1.0.2:51820"),
        ("v6", "[::1]:51820"),
        ("bad", "0.0.0.0:51820"),
        ("lan", "10.0.0.2:1234"),
    ]);
    let target = Ipv4Addr::new(10, 1, 0, 2);
    let mut paths = vec![
        StoragePath::Tcp {
            source: None,
            target: Ipv4Addr::new(10, 0, 0, 2),
        },
        StoragePath::Tcp {
            source: Some(Ipv4Addr::new(10, 1, 0, 1)),
            target,
        },
    ];
    assert_eq!(endpoint(&a, &b, "rail").unwrap(), paths);
    let same = host(&[("rail", "10.1.0.2:51820")]);
    assert_eq!(endpoint(&same, &b, "rail"), None);
    let local = host(&[("rail", "127.0.0.1:51820")]);
    assert_eq!(endpoint(&a, &local, ""), None);
    assert_eq!(
        endpoint(&local, &local, ""),
        Some(vec![StoragePath::Tcp {
            source: Some(Ipv4Addr::LOCALHOST),
            target: Ipv4Addr::LOCALHOST
        }])
    );
    b.status = json!({"storage": {"rdmaUnderlay": "rail"}});
    assert_eq!(endpoint(&a, &b, "").unwrap(), paths);
    paths.insert(
        0,
        StoragePath::Rdma {
            source: Ipv4Addr::new(10, 1, 0, 1),
            target,
        },
    );
    assert_eq!(endpoint(&a, &b, "rail").unwrap(), paths);
    // A stale self address must not hide a usable endpoint on the same rail.
    b.spec.underlays.insert(0, a.spec.underlays[3].clone());
    b.spec.underlays.push(b.spec.underlays[1].clone());
    assert_eq!(endpoint(&a, &b, "rail").unwrap(), paths);
    assert_eq!(
        endpoint(&host(&[("other", ""), ("v6", "")]), &b, "rail"),
        None
    );
}

#[test]
fn dedicated_storage_addresses_replace_wireguard_endpoints() {
    let host = |pod: &str, node: &str| -> Host {
        serde_json::from_value(json!({"spec": {"underlays": [{
            "name": "lan", "endpoint": pod, "storageAddress": node
        }]}}))
        .unwrap()
    };
    let mut a = host("10.0.0.1:51820", "192.0.2.1");
    let b = host("10.0.0.2:51820", "192.0.2.2");
    let path = |ip| StoragePath::Tcp {
        source: Some(Ipv4Addr::new(192, 0, 2, ip)),
        target: Ipv4Addr::new(192, 0, 2, 2),
    };
    assert_eq!(endpoint(&a, &b, ""), Some(vec![path(1)]));
    for address in ["", "bad", "0.0.0.0", "192.0.2.1"] {
        let peer = host("10.0.0.2:51820", address);
        assert_eq!(endpoint(&a, &peer, ""), None);
        assert_eq!(endpoint(&peer, &a, ""), None);
    }
    a.spec
        .underlays
        .extend(host("10.0.0.3:51820", "192.0.2.3").spec.underlays);
    a.spec.underlays.push(a.spec.underlays[0].clone());
    assert_eq!(endpoint(&a, &b, ""), Some(vec![path(1), path(3)]));
}

#[test]
fn formats_fixed_width_utc_nanoseconds() {
    assert_eq!(timestamp(Duration::ZERO), "1970-01-01T00:00:00.000000000Z");
    assert_eq!(
        timestamp(Duration::new(951_825_600, 1)),
        "2000-02-29T12:00:00.000000001Z"
    );
    assert_eq!(
        timestamp(Duration::new(1_798_761_599, 123_456_789)),
        "2026-12-31T23:59:59.123456789Z"
    );
}

#[test]
fn paused_reporter_cannot_reclaim_status_after_replacement() {
    let agent = Agent::new(Some("previous"), Some("previous"));
    agent.check(Some("previous"), None).unwrap(); // retry a conflicted takeover
    agent.check(Some(&agent.id), None).unwrap();
    assert_eq!(
        agent.check(Some("replacement"), None).unwrap_err().code,
        409
    );
    assert!(agent.check(None, None).is_err()); // both records deleted later
}

#[test]
fn surviving_lease_fences_a_paused_reporter_after_host_recreation() {
    let old = Agent::new(None, None);
    let active = Agent::new(Some(&old.id), Some(&old.id));
    assert_eq!(old.check(None, Some(&active.id)).unwrap_err().code, 409);
    active.check(None, Some(&active.id)).unwrap();
    active.check(Some(&active.id), None).unwrap();
}

#[test]
fn established_reporter_requires_a_surviving_ownership_marker() {
    let agent = Agent::new(Some("old"), Some("old"));
    agent.established.store(true, Ordering::Relaxed);
    agent.check(None, Some(&agent.id)).unwrap();
    agent.check(Some(&agent.id), None).unwrap();
    assert!(agent.check(None, None).is_err());
    assert!(agent.check(Some(&agent.id), None).is_err());

    let agent = Agent::new(Some("old"), Some("old"));
    agent.established.store(true, Ordering::Relaxed);
    assert!(agent.check(Some("old"), Some(&agent.id)).is_err());
}

#[test]
fn stale_host_cannot_reclaim_a_successors_lease() {
    for established in [false, true] {
        let agent = Agent::new(Some("old"), Some("old"));
        agent.check(Some(&agent.id), Some("old")).unwrap();
        agent.established.store(established, Ordering::Relaxed);
        assert_eq!(
            agent
                .check(Some(&agent.id), Some("successor"))
                .unwrap_err()
                .code,
            409
        );
        assert!(agent.check(Some(&agent.id), None).is_err());
    }
}

#[test]
fn recovery_requires_a_live_host_still_owned_after_commit() {
    let agent = Agent::new(None, None);
    let mut host = Obj {
        status: json!({"agent": agent.id}),
        ..Default::default()
    };
    assert!(agent.validate_recovery(None, &host).is_err());
    host.metadata.uid = "one".into();
    agent.validate_recovery(None, &host).unwrap();
    let previous = Some(&host);
    let mut changed = host.clone();
    changed.metadata.uid = "two".into();
    assert!(agent.validate_recovery(previous, &changed).is_err());
    changed = host.clone();
    changed.metadata.deletion_timestamp = now();
    assert!(agent.validate_recovery(previous, &changed).is_err());
    changed = host.clone();
    changed.status["agent"] = json!("successor");
    assert!(agent.validate_recovery(previous, &changed).is_err());
    assert!(agent.ensure_active().is_err());
}

#[test]
fn interrupted_takeover_can_retry_across_host_deletion() {
    let active = Agent::new(Some("interrupted"), Some("older"));
    active.check(Some(&active.id), Some("older")).unwrap();
    active.check(None, Some("older")).unwrap();
    // The surviving lease holder may win the create race.
    active.check(Some("older"), Some("older")).unwrap();
    active.check(None, Some("interrupted")).unwrap();
    active.check(Some(&active.id), Some(&active.id)).unwrap();
}

#[test]
fn ownership_and_lease_loss_withdraw_readiness_before_inventory_changes() {
    let agent = Agent::new(Some("old"), Some("old"));
    let mut host = json!({"agent":"old", "ready":true, "session":"old-session"});
    let disks = json!({"blockDevices":[], "capacity":null});
    let initial = agent.report_status(&Value::Null, &disks, false).unwrap();
    assert!(initial.get("capacity").is_none());
    let compute = json!({"capacity":{"cpus":4}});
    let clear = agent.report_status(&compute, &disks, false).unwrap();
    assert_eq!(clear.get("capacity"), Some(&Value::Null));
    let patch = agent.report_status(&host, &disks, false).unwrap();
    assert_eq!(patch["agent"], agent.id);
    assert_eq!(patch["ready"], false);
    assert!(patch["readyTime"].is_string());
    host["agent"] = json!(agent.id);
    let patch = agent.report_status(&host, &disks, false).unwrap();
    assert!(patch.get("ready").is_none());
    host["blockDevices"] = json!([]);
    assert!(agent.report_status(&host, &disks, false).is_none());
    assert_eq!(
        agent.report_status(&host, &disks, true).unwrap()["ready"],
        false
    );
}

#[test]
fn only_its_own_status_fields_count() {
    let status = json!({"capacity": {"cpus": 4}, "blockDevices": []});
    assert!(stale(&Value::Null, &status));
    assert!(stale(&json!({"capacity": {"cpus": 4}}), &status));
    let changed = json!({"capacity": {"cpus": 2}, "blockDevices": []});
    assert!(stale(&changed, &status));
    let theirs = json!({"capacity": {"cpus": 4}, "blockDevices": [], "ready": true});
    assert!(!stale(&theirs, &status));
}
