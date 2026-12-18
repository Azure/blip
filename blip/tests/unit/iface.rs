use super::*;

async fn cancelled(server: tokio::task::JoinHandle<()>) {
    let exit = tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap();
    assert!(exit.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn failed_tap_repair_and_rebind_revoke_attachment_but_keep_the_old_lease() {
    let mut ready = Ready::default();
    let mut i = Iface::default();
    i.metadata.uid = "abc".into();
    i.spec.ip = "10.1.0.5".into();
    i.spec.prefix_length = 24;
    let first = tokio::spawn(std::future::pending::<()>());
    let reuse = || panic!("unexpected DHCP restart");
    ready
        .configure(&i, |_| Ok(7), || Ok(first.abort_handle()))
        .unwrap();
    assert_eq!(ready.index(&i), Some(7));
    let failed = ready.configure(
        &i,
        |previous| {
            assert_eq!(previous, Some(7));
            Err("setup failed".into())
        },
        reuse,
    );
    assert!(failed.is_err());
    assert!(ready.index(&i).is_none());
    tokio::task::yield_now().await;
    assert!(!first.is_finished());

    let repair = |previous| {
        assert_eq!(previous, None);
        Ok(7)
    };
    ready.configure(&i, repair, reuse).unwrap();
    let mut change = i.clone();
    change.spec.mac = "52:54:00:12:34:56".into();
    ready.configure(&change, repair, reuse).unwrap();
    assert_eq!(ready.index(&change), Some(7));
    assert!(ready.index(&i).is_none());

    let mut dns = change.clone();
    dns.spec.dns.push("1.1.1.1".into());
    assert!(
        ready
            .configure(&dns, repair, || Err("bind failed".into()))
            .is_err()
    );
    assert!(ready.index(&change).is_none() && ready.index(&dns).is_none());
    tokio::task::yield_now().await;
    assert!(!first.is_finished());
    let second = tokio::spawn(std::future::pending::<()>());
    ready
        .configure(&dns, repair, || Ok(second.abort_handle()))
        .unwrap();
    cancelled(first).await;
    assert_eq!(ready.index(&dns), Some(7));

    // A recreated tap needs a new socket even with identical settings.
    let third = tokio::spawn(async {});
    ready
        .configure(&dns, |_| Ok(8), || Ok(third.abort_handle()))
        .unwrap();
    cancelled(second).await;
    third.await.unwrap();
    assert!(ready.index(&dns).is_none());
    let retry = tokio::spawn(std::future::pending::<()>());
    ready
        .configure(&dns, |_| Ok(8), || Ok(retry.abort_handle()))
        .unwrap();
    assert_eq!(ready.index(&dns), Some(8));
    drop(ready);
    cancelled(retry).await;
}

#[tokio::test]
async fn waiting_for_a_handoff_does_not_block_the_network_or_abort_dhcp() {
    let sys = tempfile::tempdir().unwrap();
    let net = sys.path();
    let links = Lock::new(Ready::default());
    let mut handoff = links.lock().await;
    let mut i = Iface::default();
    i.metadata.uid = "abc".into();
    let server = tokio::spawn(std::future::pending::<()>());
    handoff
        .configure(&i, |_| Ok(7), || Ok(server.abort_handle()))
        .unwrap();
    let mut finalize = std::pin::pin!(teardown(&links, &i.metadata.uid, net));
    assert!(futures_util::poll!(&mut finalize).is_pending());
    let network = net::TEARDOWN
        .try_lock()
        .expect("network blocked behind vm.boot");
    drop(handoff);
    assert!(futures_util::poll!(&mut finalize).is_pending());
    assert!(links.try_lock().is_err());
    drop(network);

    // Missing sysfs cannot confirm removal. Retry once absence is provable.
    assert!(finalize.await.is_err());
    assert!(links.lock().await.index(&i).is_none());
    tokio::task::yield_now().await;
    assert!(!server.is_finished());
    fs::create_dir(net.join("lo")).unwrap();
    fs::write(net.join("lo/ifindex"), "1\n").unwrap();
    teardown(&links, &i.metadata.uid, net).await.unwrap();
    cancelled(server).await;
}

#[test]
fn offers_and_acks_the_lease() {
    let guest = Cidr::parse("10.43.225.255/20").unwrap();
    let dns = [Ipv4Addr::new(1, 1, 1, 1)];
    let mut req = vec![0; 240];
    req[..4].copy_from_slice(&[1, 1, 6, 0]);
    req[4..8].copy_from_slice(&[1, 2, 3, 4]);
    req[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    req[236..240].copy_from_slice(&MAGIC);
    req.extend([0, 61, 2, 1, 2, 53, 1, 1, 255]);
    let r = reply(&req, guest, &dns).unwrap();
    assert_eq!(
        (r[0], &r[4..8], &r[16..20]),
        (2, &[1, 2, 3, 4][..], &[10, 43, 225, 255][..])
    );
    assert_eq!(&r[28..34], &[2, 0, 0, 0, 0, 9]);
    assert_eq!(&r[240..243], &[53, 1, 2]);
    let opts = &r[243..];
    assert!(opts.windows(6).any(|w| w == [1, 4, 255, 255, 240, 0]));
    assert!(opts.windows(6).any(|w| w == [3, 4, 10, 43, 224, 1]));
    assert!(opts.windows(6).any(|w| w == [6, 4, 1, 1, 1, 1]));
    assert!(opts.windows(4).any(|w| w == [26, 2, 5, 140]));
    req[247] = 3;
    assert_eq!(reply(&req, guest, &dns).unwrap()[242], 5);
    req[247] = 7;
    assert_eq!(reply(&req, guest, &dns), None);
    assert_eq!(reply(&req[..239], guest, &dns), None);
}

fn device(name: &str, index: u32) -> Value {
    json!({"ifname": name, "ifindex": index, "flags": ["NO-CARRIER", "UP"], "mtu": MTU,
        "addr_info": [{"family":"inet", "local":"10.1.0.1", "prefixlen":32,
            "scope":"global", "valid_life_time":u32::MAX, "preferred_life_time":u32::MAX}]})
}

#[test]
fn healthy_taps_share_one_dump_but_never_reuse_an_observation() {
    let router = Ipv4Addr::new(10, 1, 0, 1);
    let mut taps = Taps::default();
    let dump = json!([device("bta", 8), device("btb", 9), device("btc", 10)]);
    assert!(taps.configured("bta", 8, router, || Ok(dump.to_string())));
    assert!(taps.configured("btb", 9, router, || panic!("second dump")));
    assert!(!taps.configured("bta", 8, router, || panic!("second dump")));
    taps.sampled = Some(Instant::now() - Duration::from_secs(1));
    assert!(!taps.configured("btc", 10, router, || Err("dump failed".into())));
}

#[test]
fn link_or_router_drift_requires_repair() {
    let router = Ipv4Addr::new(10, 1, 0, 1);
    let check = |d| Taps::default().configured("bta", 8, router, || Ok(json!([d]).to_string()));
    for (path, value) in [
        ("/ifindex", json!(9)),
        ("/mtu", json!(1500)),
        ("/flags", json!(["LOWER_UP"])),
        ("/addr_info/0/local", json!("10.2.0.1")),
        ("/addr_info/0/prefixlen", json!(24)),
        ("/addr_info/0/valid_life_time", json!(30)),
        ("/addr_info", json!([])),
    ] {
        let mut d = device("bta", 8);
        *d.pointer_mut(path).unwrap() = value;
        assert!(!check(d), "{path}");
    }
}

#[test]
fn ready_does_not_authorize_a_stale_or_terminating_attachment() {
    let mut i = Iface::default();
    i.metadata.uid = "123".into();
    i.metadata.resource_version = "7".into();
    i.metadata.finalizers.push(FINALIZER.into());
    i.status = json!({"phase": "Ready", "tap": "bt123"});
    assert!(current(&i, &i));
    let mut live = i.clone();
    live.metadata.resource_version = "8".into();
    assert!(!current(&i, &live));
    live.metadata.deletion_timestamp = "2026-01-01T00:00:00Z".into();
    assert!(!current(&live, &live));
    i.status["tap"] = "bt456".into();
    assert!(!current(&i, &i));
}

#[test]
fn missing_attributes_and_read_errors_are_not_an_absent_or_idle_tap() {
    let dir = tempfile::tempdir().unwrap();
    let net = dir.path();
    assert!(present(net, "bt123").is_err());
    fs::create_dir(net.join("lo")).unwrap();
    fs::write(net.join("lo/ifindex"), "1\n").unwrap();
    assert!(!present(net, "bt123").unwrap());
    let sys = net.join("bt123");
    fs::create_dir(&sys).unwrap();
    fs::write(sys.join("ifindex"), "5\n").unwrap();
    fs::write(sys.join("tun_flags"), "0x1002\n").unwrap();
    fs::write(sys.join("carrier"), "0\n").unwrap();
    let check = || idle(net, "123");
    assert!(present(net, "bt123").unwrap());
    assert!(check().is_err());
    fs::write(sys.join("ifalias"), "blip:456\n").unwrap();
    assert!(check().is_err());
    fs::write(sys.join("ifalias"), "blip:123\n").unwrap();
    assert_eq!(check().unwrap(), 5);
    for value in ["1\n", "", "unknown"] {
        fs::write(sys.join("carrier"), value).unwrap();
        assert!(check().is_err());
    }
    fs::remove_file(sys.join("carrier")).unwrap();
    assert!(check().is_err());
    fs::create_dir(sys.join("carrier")).unwrap();
    assert!(check().is_err());
}

#[test]
fn deleting_tap_keeps_its_address_until_finalized() {
    let guest = Cidr::parse("10.1.0.5/24").unwrap();
    let mut old = Iface::default();
    old.metadata.uid = "1".into();
    old.metadata.name = "parked".into();
    old.status = json!({"phase": "Ready"});
    let mut new = Iface::default();
    new.metadata.uid = "2".into();
    new.metadata.name = "fresh".into();
    let check = |old: &Iface, available: bool| {
        // The informer can return keys in either order.
        for pair in [[old, &new], [&new, old]] {
            let mut addresses = Addresses::default();
            for i in pair {
                addresses.claim(guest, Some(Arc::new(i.clone())));
            }
            assert_eq!(addresses.check(guest, &new).is_ok(), available);
            if !available {
                assert!(addresses.check(guest, old).is_ok());
            }
        }
    };
    check(&old, true);
    old.metadata.deletion_timestamp = "2026-01-01T00:00:00Z".into();
    check(&old, false);
    old.status["phase"] = json!("Failed");
    check(&old, true);
}

#[test]
fn idle_rechecks_share_claims_until_either_watch_changes() {
    let mut addresses = Addresses::default();
    let guest = Cidr::parse("10.1.0.5/24").unwrap();
    let me = Iface::default();
    addresses.refresh(1, Some(1), |a| a.claim(guest, None));
    addresses.refresh(1, Some(1), |_| panic!("rescanned unchanged interfaces"));
    assert!(addresses.check(guest, &me).is_err());
    addresses.refresh(2, Some(1), |_| {});
    assert!(addresses.check(guest, &me).is_ok());
    addresses.refresh(2, Some(2), |a| a.hosts.extend([guest.addr]));
    assert!(addresses.check(guest, &me).is_err());
}

#[test]
fn first_claim_wins_across_namespaces_and_shared_prefixes() {
    let mut addresses = Addresses::default();
    let mut i = Iface::default();
    i.metadata.namespace = "z".into();
    i.metadata.name = "first".into();
    i.metadata.uid = "one".into();
    let guest = Cidr::parse("10.1.0.5/24").unwrap();
    addresses.claim(guest, Some(Arc::new(i.clone())));
    let mut other = i.clone();
    other.metadata.namespace = "a".into();
    other.metadata.name = "last".into();
    other.metadata.uid = "two".into();
    addresses.claim(guest, Some(Arc::new(other.clone())));
    assert!(addresses.check(guest, &other).is_ok());
    assert!(addresses.check(guest, &i).is_err());
    assert!(
        addresses
            .check(Cidr::parse("10.1.0.6/24").unwrap(), &i)
            .is_ok()
    );
    assert!(
        addresses
            .check(Cidr::parse("10.1.0.1/8").unwrap(), &i)
            .is_err()
    );
    addresses.claim(guest, None);
    assert!(addresses.check(guest, &other).is_err());
}

#[test]
fn names_taps_after_uids() {
    let tap = super::tap("0f8fad5b-d9cb-469f-a165-70867728950e");
    assert_eq!(tap, "bt0f8fad5bd9cb4");
    assert_eq!(tap.len(), 15);
    assert_eq!(super::tap("a\n xyz!\""), "bta");
}

#[test]
fn routes_through_the_first_address() {
    let router = super::router("10.1.0.77".parse().unwrap(), 24);
    assert_eq!(router, std::net::Ipv4Addr::new(10, 1, 0, 1));
}

#[test]
fn rejects_network_router_broadcast_and_host_addresses() {
    let mut addresses = Addresses::default();
    let me = Iface::default();
    for a in ["10.1.0.0/24", "10.1.0.1/24", "10.1.0.255/24"] {
        let guest = Cidr::parse(a).unwrap();
        assert!(addresses.check(guest, &me).is_err(), "{a}");
    }
    let guest = Cidr::parse("10.1.0.5/24").unwrap();
    assert!(addresses.check(guest, &me).is_ok());
    addresses.hosts.insert(guest.addr);
    assert!(addresses.check(guest, &me).is_err());
    addresses.hosts.clear();
    addresses.hosts.insert(guest.network().addr);
    assert!(addresses.check(guest, &me).is_err());
}

#[test]
fn invalid_guest_prefixes_cannot_claim_an_address() {
    let mut addresses = Addresses::default();
    let me = Iface::default();
    let guest = Cidr::parse("10.1.0.6/30").unwrap();
    for len in [0, 31, 32, 33] {
        let bad = Cidr { len, ..guest };
        assert!(addresses.check(bad, &me).is_err());
        addresses.claim(bad, None);
        assert!(addresses.check(guest, &me).is_ok());
    }
}

#[test]
fn rejects_another_interfaces_gateway() {
    let mut addresses = Addresses::default();
    let me = Iface::default();
    let cidr = |s| Cidr::parse(s).unwrap();
    addresses.claim(cidr("10.1.0.5/24"), None);
    assert!(addresses.check(cidr("10.1.0.5/24"), &me).is_err());
    // 10.1.0.1 is the victim prefix's router, though it is a host address in 10.0.0.0/8.
    assert!(addresses.check(cidr("10.1.0.1/8"), &me).is_err());
    // Nor may a prefix's router be another interface's address.
    assert!(addresses.check(cidr("10.1.0.6/30"), &me).is_err());
    assert!(addresses.check(cidr("10.1.0.6/24"), &me).is_ok());
}
