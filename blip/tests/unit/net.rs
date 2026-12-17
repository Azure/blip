use super::*;

fn key(name: &str) -> String {
    let mut k = [0u8; 32];
    for (i, b) in name.bytes().enumerate() {
        k[i % 32] = b;
    }
    crate::base64(&k)
}

fn host(name: &str, underlays: &[(&str, &str)], addrs: &[&str]) -> Arc<Host> {
    let underlays = underlays
        .iter()
        .map(|(n, e)| json!({"name": n, "endpoint": e}));
    Arc::new(
        serde_json::from_value(json!({
            "metadata": {"name": name},
            "spec": {"underlays": underlays.collect::<Vec<_>>()},
            "status": {"network": {"publicKey": key(name), "interfaces": addrs}},
        }))
        .unwrap(),
    )
}

fn local(a: &str, t: &str) -> (Cidr, String) {
    (Cidr::parse(a).unwrap(), t.into())
}

fn chain<'a>(nft: &'a str, name: &str) -> &'a str {
    let body = nft.split_once(&format!("chain {name} {{\n")).unwrap().1;
    &body[..body.find("\n}").unwrap()]
}

#[test]
fn parses_only_typed_values() {
    assert_eq!(
        Cidr::parse("10.1.2.3/16").unwrap().network(),
        Cidr::parse("10.1.0.0/16").unwrap()
    );
    assert_eq!(
        Cidr::parse("10.0.0.5/24").unwrap().to_string(),
        "10.0.0.5/24"
    );
    for bad in [
        "10.0.0.5\nroute add 0.0.0.0/0 via 1.2.3.4",
        "10.0.0.5/24\nroute add default via 1.2.3.4",
        "10.0.0.5/33",
        "10.0.0.5/0",
        "10.0.0.5",
        " 10.0.0.5/24",
        "10.0.0.5/24 ",
    ] {
        assert!(Cidr::parse(bad).is_none(), "{bad:?}");
    }
    assert!(
        "10.0.0.5\nroute add default via 1.2.3.4"
            .parse::<Ipv4Addr>()
            .is_err()
    );
    assert!("1.2.3.4:5\n[Peer]".parse::<SocketAddr>().is_err());
    let good = crate::base64(&[7u8; 32]);
    assert_eq!(wg_key(&good).as_deref(), Some(good.as_str()));
    for bad in [
        String::new(),
        "Kname".into(),
        crate::base64(&[0u8; 31]),
        format!("{good}\n[Peer]"),
        format!("{good}extra"),
    ] {
        assert!(wg_key(&bad).is_none(), "{bad:?}");
    }
}

#[test]
fn updates_only_changed_host_routes() {
    let base = u32::from(Ipv4Addr::new(10, 43, 224, 0));
    let routes: Vec<_> = (2..1026)
        .map(|n| (Ipv4Addr::from(base + n), WG.to_string()))
        .collect();
    let mut have: Vec<_> = routes
        .iter()
        .map(|(a, d)| json!({"dst": a, "dev": d}))
        .collect();
    assert!(route_batch(&routes, &[], &mesh::Taps::new(), &have).is_empty());
    have[0] = json!({"dst": "10.43.224.2/32", "dev": "bt0"});
    have[1] = json!({"dst": "10.43.239.254", "dev": WG});
    assert_eq!(
        route_batch(&routes, &[], &mesh::Taps::new(), &have),
        "route replace 10.43.224.2 dev blip-wg proto 177\n\
         route del 10.43.239.254 dev blip-wg proto 177\n\
         route add 10.43.224.3 dev blip-wg proto 177\n"
    );
}

#[test]
fn routes_through_gateways() {
    // a1 and b1 sit on different LANs; g1 and g2 also have public endpoints, and l1 is
    // behind NAT on the internet.
    let a1 = host("a1", &[("dc1", "")], &["10.1.0.11/24"]);
    let g1 = host(
        "g1",
        &[("dc1", "10.0.1.2:51820"), ("inet", "198.51.100.1:51820")],
        &[],
    );
    let g2 = host(
        "g2",
        &[("dc2", "10.0.2.2:51820"), ("inet", "198.51.100.2:51820")],
        &[],
    );
    let b1 = host("b1", &[("dc2", "")], &["10.1.0.21/24"]);
    let l1 = host("l1", &[("inet", "")], &["10.1.0.31/24"]);
    let all = [a1.clone(), b1.clone(), g1.clone(), g2.clone(), l1.clone()];
    let local = [local("10.1.0.11/24", "t0")];
    let (conf, routes) = plan(&all, "KEY", &local);
    assert_eq!(
        conf,
        format!(
            "[Interface]\nPrivateKey = KEY\nListenPort = 51820\n\n\
             [Peer]\nPublicKey = {}\nAllowedIPs = 10.1.0.21/32, 10.1.0.31/32\n\
             Endpoint = 10.0.1.2:51820\nPersistentKeepalive = 25\n",
            key("g1")
        )
    );
    assert_eq!(routes[0], ("10.1.0.11".parse().unwrap(), "t0".to_string()));
    assert_eq!(
        routes[1..],
        [
            ("10.1.0.21".parse().unwrap(), WG.to_string()),
            ("10.1.0.31".parse().unwrap(), WG.to_string())
        ]
    );
    // g1 relays: to l1 directly, which dials it, and to b1 through g2.
    let (conf, _) = plan(&[g1, a1, b1, g2, l1], "KEY", &[]);
    assert!(conf.contains(&format!(
        "PublicKey = {}\nAllowedIPs = 10.1.0.21/32\nEndpoint = 198.51.100.2:51820\n\n",
        key("g2")
    )));
    assert!(conf.ends_with(&format!(
        "PublicKey = {}\nAllowedIPs = 10.1.0.31/32\n",
        key("l1")
    )));
}

#[test]
fn paths_agree_both_ways() {
    // A ring of four: two paths of two hops each between h0 and h2, and both ends pick
    // the same middle host.
    let h: Vec<_> = (0..4)
        .map(|i| {
            let u = [format!("u{i}"), format!("u{}", (i + 3) % 4)];
            host(
                &format!("h{i}"),
                &[(&u[0], "192.0.2.1:51820"), (&u[1], "192.0.2.1:51820")],
                &[&format!("10.0.0.{i}/24")],
            )
        })
        .collect();
    let via = |from: usize, to: &str| {
        let mut all = h.clone();
        all.swap(0, from);
        let (conf, _) = plan(&all, "K", &[]);
        let peer = conf
            .split("\n\n")
            .find(|p| p.contains(to))
            .unwrap()
            .to_string();
        peer.lines().nth(1).unwrap().to_string()
    };
    let (a, b) = (via(0, "10.0.0.2/32"), via(2, "10.0.0.0/32"));
    assert_eq!(a, b);
    assert!(
        a == format!("PublicKey = {}", key("h1")) || a == format!("PublicKey = {}", key("h3")),
        "{a}"
    );
}

#[test]
fn skips_unparseable_peers() {
    let me = host("me", &[("u", "")], &[]);
    let good = host("good", &[("u", "192.0.2.1:51820")], &["10.1.0.5/24"]);
    let bad = Arc::new(
        serde_json::from_value::<Host>(json!({
            "metadata": {"name": "bad"},
            "spec": {
                "address": "10.255.0.2\nroute add default via 192.0.2.1",
                "underlays": [{"name": "u", "endpoint": "192.0.2.2:51820"}],
            },
            "status": {"network": {
                "publicKey": format!("{}\n[Peer]\nPublicKey = {}", key("bad"), key("evil")),
                "interfaces": ["10.1.0.6/24\nroute add default via 192.0.2.1"],
            }},
        }))
        .unwrap(),
    );
    let (conf, routes) = plan(&[me, good, bad], "KEY", &[]);
    assert!(conf.contains(&format!("PublicKey = {}", key("good"))));
    assert!(!conf.contains("route add"), "{conf}");
    assert!(!conf.contains("192.0.2.2"), "{conf}");
    assert_eq!(routes, [("10.1.0.5".parse().unwrap(), WG.to_string())]);

    let bad = host(
        "bad",
        &[("u", "192.0.2.2:51820\nEndpoint = 192.0.2.3:51820")],
        &[],
    );
    let me = host("me", &[("u", "")], &[]);
    assert!(link(&me, &bad).is_none());
}

#[test]
fn firewall_scales_with_taps() {
    let taps: Vec<_> = (0..=255)
        .map(|n| {
            let ip = Ipv4Addr::new(10, 43, 225, n);
            (Cidr::new(ip, 20).unwrap(), format!("bt{n:013x}"))
        })
        .collect();
    let small = firewall(&taps[..128]);
    let full = firewall(&taps);
    assert!(full.len() < 3 * small.len());
    assert!(chain(&full, "in_bt00000000000ff").contains("ip saddr != 10.43.225.255 drop"));
}

#[test]
fn firewall_keeps_taps_apart() {
    let local = [local("10.1.0.5/24", "t0")];
    let nft = firewall(&local);
    let fwd = chain(&nft, "forward");
    assert!(fwd.contains("iifname vmap { \"t0\" : jump in_t0 }\n"));
    assert!(fwd.contains("oifname vmap { \"t0\" : jump out_t0 }"));
    assert!(fwd.find("iifname vmap").unwrap() < fwd.find("oifname vmap").unwrap());
    let i = chain(&nft, "in_t0");
    assert!(i.contains("meta nfproto != ipv4 drop\n"));
    assert!(i.contains("ip saddr != 10.1.0.5 drop\n"));
    assert!(nft.contains("set overlay { type ifname; elements = { \"blip-wg\", \"t0\" }; }"));
    assert!(i.contains("ip daddr != 10.1.0.0/24 oifname @overlay drop"));
    let o = chain(&nft, "out_t0");
    assert!(o.contains("iifname @overlay ip saddr != 10.1.0.0/24 drop\n"));
    assert!(o.contains("iifname != @overlay ct state != { established, related } drop"));
    let empty = firewall(&[]);
    assert!(!empty.contains("vmap"));
    assert!(empty.contains(
        "chain input {\ntype filter hook input priority filter; policy accept;\n\
         iifname @overlay ct state { established, related } accept\n\
         iifname @overlay drop\n}"
    ));
}

#[test]
fn firewall_keeps_guests_off_the_underlay() {
    let local = [local("10.1.0.5/24", "t0")];
    let nft = firewall(&local);
    // Metadata and WireServer are unreachable, and private addresses only inside the
    // overlay; public internet egress is still masqueraded.
    let i = chain(&nft, "in_t0");
    assert!(i.contains("ip daddr { 169.254.0.0/16, 168.63.129.16/32 } drop\n"));
    assert!(i.contains(
        "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } \
         oifname != @overlay drop\n"
    ));
    assert!(nft.contains("ip saddr { 10.1.0.5 } oifname != @overlay masquerade"));
    // The host itself answers guests only for DHCP and ping.
    let input = chain(&nft, "input");
    assert!(input.contains("iifname { \"t0\" } udp dport 67 accept"));
    assert!(input.contains("iifname { \"t0\" } icmp type echo-request accept"));
    assert!(input.contains("iifname @overlay drop"));
}

fn with_address(mut h: Arc<Host>, address: &str) -> Arc<Host> {
    Arc::make_mut(&mut h).spec.address = address.into();
    h
}

#[test]
fn peer_restart_updates_endpoint_and_withdraws_only_stale_routes() {
    let me = host("a", &[("u", "192.0.2.1:51820")], &[]);
    let serving = host("c", &[("u", "192.0.2.3:51820")], &["10.1.0.3/24"]);
    let mut peer = with_address(
        host("b", &[("u", "192.0.2.2:51820")], &["10.1.0.2/24"]),
        "10.255.0.2",
    );
    let snapshot = |peer: &Arc<Host>| {
        let mut hosts = vec![me.clone()];
        if live_peer(peer, "a") {
            hosts.push(peer.clone());
        }
        hosts.push(serving.clone());
        plan(&hosts, "K", &[local("10.1.0.4/24", "bt0")])
    };
    let (before, routes) = snapshot(&peer);
    let have: Vec<_> = routes
        .iter()
        .map(|(a, d)| json!({"dst": a, "dev": d}))
        .collect();

    // A new Pod IP can arrive before lease expiry, with the same key and guests.
    Arc::make_mut(&mut peer).spec.underlays[0].endpoint = "192.0.2.9:51820".into();
    let (rotated, current) = snapshot(&peer);
    assert!(rotated.contains("Endpoint = 192.0.2.9:51820"));
    assert_eq!(
        rotated,
        before.replace("192.0.2.2:51820", "192.0.2.9:51820")
    );
    assert!(route_batch(&current, &[], &mesh::Taps::new(), &have).is_empty());

    Arc::make_mut(&mut peer).status["ready"] = json!(false);
    let (down, remaining) = snapshot(&peer);
    assert!(!down.contains(&key("b")));
    assert!(down.contains(&format!(
        "PublicKey = {}\nAllowedIPs = 10.1.0.3/32",
        key("c")
    )));
    assert_eq!(
        route_batch(&remaining, &[], &mesh::Taps::new(), &have),
        "route del 10.255.0.2 dev blip-wg proto 177\n\
         route del 10.1.0.2 dev blip-wg proto 177\n"
    );

    let status = &mut Arc::make_mut(&mut peer).status;
    status["ready"] = json!(true);
    status["network"]["interfaces"] = json!(["10.1.0.5/24"]);
    let (up, restored) = snapshot(&peer);
    assert_eq!(up, rotated.replace("10.1.0.2/32", "10.1.0.5/32"));
    assert_eq!(
        route_batch(&restored, &[], &mesh::Taps::new(), &have),
        "route del 10.1.0.2 dev blip-wg proto 177\n\
         route add 10.1.0.5 dev blip-wg proto 177\n"
    );
}

#[test]
fn mesh_repairs_missing_routes_during_endpoint_and_guest_churn() {
    let mut hosts: Vec<_> = (1..=24)
        .map(|n| {
            let mut h = with_address(
                host(
                    &format!("h{n:02}"),
                    &[("pods", &format!("192.0.2.{n}:51820"))],
                    &[],
                ),
                &format!("10.255.0.{n}"),
            );
            Arc::make_mut(&mut h).status["network"]["interfaces"] = json!(
                (2..66)
                    .map(|i| format!("10.1.{n}.{i}/16"))
                    .collect::<Vec<_>>()
            );
            h
        })
        .collect();
    let (before, routes) = plan(&hosts, "K", &[]);
    assert_eq!(routes.len(), 23 * 65);
    let have: Vec<_> = routes
        .iter()
        .filter(|(a, _)| *a != Ipv4Addr::new(10, 1, 24, 64))
        .map(|(a, d)| json!({"dst": a, "dev": d}))
        .collect();
    Arc::make_mut(&mut hosts[1]).spec.underlays[0].endpoint = "192.0.2.99:51820".into();
    for (n, h) in (2..=24).zip(&mut hosts[1..]) {
        Arc::make_mut(h).status["network"]["interfaces"][63] = json!(format!("10.1.{n}.99/16"));
    }
    let (after, desired) = plan(&hosts, "K", &[]);
    assert_eq!(
        after,
        before
            .replace("192.0.2.2:51820", "192.0.2.99:51820")
            .replace(".65/32", ".99/32")
    );
    let batch = route_batch(&desired, &[], &mesh::Taps::new(), &have);
    assert_eq!(batch.lines().count(), 2 * 23 + 1);
    assert!(batch.contains("route add 10.1.24.64 dev blip-wg proto 177\n"));
}

#[test]
fn missing_overlay_route_does_not_relay_to_the_default_device() {
    // Even a gateway without taps can receive packets while a destination is withdrawn.
    let nft = firewall(&[]);
    let fwd = chain(&nft, "forward");
    assert!(
        fwd.contains(
            "oifname \"blip-wg\" iifname != @overlay drop\n\
         iifname \"blip-wg\" oifname != @overlay drop"
        ),
        "{fwd}"
    );
}

#[test]
fn routes_host_addresses() {
    let a = with_address(host("a", &[("u", "192.0.2.1:51820")], &[]), "10.255.0.1");
    let b = with_address(
        host("b", &[("u", "192.0.2.2:51820")], &["10.1.0.2/24"]),
        "10.255.0.2",
    );
    let (conf, routes) = plan(&[a, b], "K", &[]);
    assert!(conf.contains("AllowedIPs = 10.255.0.2/32, 10.1.0.2/32\n"));
    let routes: Vec<_> = routes.iter().map(|(a, _)| *a).collect();
    assert_eq!(
        routes,
        [
            "10.255.0.2".parse::<Ipv4Addr>().unwrap(),
            "10.1.0.2".parse::<Ipv4Addr>().unwrap()
        ]
    );
}
