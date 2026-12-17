use super::*;

fn row() -> Network {
    serde_json::from_value(serde_json::json!({
        "metadata": {"name":"h", "uid":"projection", "resourceVersion":"4",
                     "labels":{"compute.tenon.io/node":"h"}},
        "spec": {"generation":"root", "host":{"name":"h","uid":"infra","address":"10.1.0.1"},
                 "peers":[], "tenants":[], "managed":[[0x0a010001,0x0a010001]], "hosts":[[0x0a010001,0x0a010001]]},
        "status": {"publicKey":"key", "keys":[]}
    }))
    .unwrap()
}

fn end(rv: u64) -> Event<Network> {
    Event::Bookmark(Meta {
        resource_version: rv.to_string(),
        annotations: [("k8s.io/initial-events-end".into(), "true".into())].into(),
        ..Default::default()
    })
}

#[test]
fn wait_for_a_complete_current_projection_and_pin_identity() {
    let mut pin = row();
    let (send, recv) = watch::channel(Projection {
        mesh: Arc::new(Mesh::new(&pin.spec, false).unwrap()),
        status: None,
    });
    let mut watermark = 5;
    let mut replay = Replay::default();
    let mut accept = |e| replay.accept(&mut pin, e, &mut watermark, &send, false);
    accept(Event::Added(row())).unwrap();
    assert!(recv.borrow().status.is_none());
    assert!(accept(end(4)).is_err());
    assert!(recv.borrow().status.is_none());
    accept(end(5)).unwrap();
    assert_eq!(recv.borrow().status.as_deref(), Some(&row().status));
    let mut next = row();
    next.metadata.resource_version = "6".into();
    next.status.public_key = "rotated".into();
    accept(Event::Modified(next)).unwrap();
    assert_eq!(recv.borrow().status.as_ref().unwrap().public_key, "rotated");
    let mut deleted = row().metadata;
    deleted.resource_version = "7".into();
    accept(Event::Deleted(deleted)).unwrap();
    assert!(recv.borrow().status.is_none());

    for edit in [
        |o: &mut Network| o.metadata.uid = "replacement".into(),
        |o: &mut Network| o.metadata.labels.clear(),
        |o: &mut Network| o.metadata.deletion_timestamp = "now".into(),
        |o: &mut Network| o.spec.generation.clear(),
        |o: &mut Network| o.spec.host.name = "other".into(),
        |o: &mut Network| o.status.keys.push("extra".into()),
    ] {
        let mut o = row();
        edit(&mut o);
        let mut replay = Replay::default();
        replay
            .accept(&mut pin, Event::Added(o), &mut watermark, &send, false)
            .unwrap();
        replay
            .accept(&mut pin, end(8), &mut watermark, &send, false)
            .unwrap();
        assert!(recv.borrow().status.is_none());
    }
}

#[test]
fn activate_a_new_host_and_local_pool_with_matching_keys_only() {
    let mut pin = row();
    let (send, recv) = watch::channel(Projection {
        mesh: Arc::new(Mesh::new(&pin.spec, true).unwrap()),
        status: None,
    });
    let mut replay = Replay::default();
    let mut watermark = 4;
    let mut accept = |e| replay.accept(&mut pin, e, &mut watermark, &send, true);
    let next = || {
        let mut o = row();
        o.metadata.resource_version = "5".into();
        o.spec.generation = "two".into();
        o.spec.hosts[0].1 += 1;
        o.spec.managed = vec![
            (0x0a010001, 0x0a010002),
            (0x0a020000, 0x0a0200ff),
            (0xc0000202, 0xc0000203),
        ];
        o.spec.peers.push(Remote {
            name: "new".into(),
            address: "10.1.0.2".parse().unwrap(),
            endpoint: "192.0.2.2:51820".parse().unwrap(),
        });
        o.spec.tenants.push(Tenant {
            networks: [("h".into(), "10.2.0.0/24".into())].into(),
            egress: Egress::Peer,
            peer: Some(Peer {
                public_key: crate::base64(&[3; 32]),
                endpoint: "192.0.2.3:51821".parse().unwrap(),
            }),
        });
        o.status.keys.push(crate::base64(&[2; 32]));
        o
    };
    let ip = crate::net::Cidr::parse("10.2.0.2/24").unwrap();
    assert!(!accept(Event::Added(next())).unwrap());
    assert_eq!(recv.borrow().mesh.egress(ip), None);
    assert!(accept(end(5)).unwrap());
    let current = recv.borrow().mesh.clone();
    assert_eq!(current.egress(ip), Some(Egress::Peer));
    assert_eq!(recv.borrow().status.as_deref(), Some(&next().status));

    let mut live = next();
    live.metadata.resource_version = "6".into();
    live.spec.generation = "three".into();
    live.spec.managed.push((0xcb007109, 0xcb007109));
    live.status.keys[0].clear();
    assert!(accept(Event::Modified(live)).unwrap());
    assert!(recv.borrow().status.as_ref().unwrap().keys[0].is_empty());
    for (n, edit) in [
        |o: &mut Network| o.spec.host.uid = "other".into(),
        |o: &mut Network| o.spec.peers[0].endpoint = "192.0.2.9:51820".parse().unwrap(),
        |o: &mut Network| o.spec.tenants.clear(),
        |o: &mut Network| {
            o.spec.tenants[0].peer.as_mut().unwrap().public_key = crate::base64(&[4; 32])
        },
        |o: &mut Network| o.spec.managed.clear(),
        |o: &mut Network| o.spec.generation = "three".into(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut invalid = next();
        invalid.metadata.resource_version = (7 + n).to_string();
        invalid.spec.generation = "four".into();
        invalid.spec.managed.push((0xcb007109, 0xcb00710a));
        edit(&mut invalid);
        assert!(!accept(Event::Modified(invalid)).unwrap());
        assert!(recv.borrow().status.is_none());
        assert_eq!(recv.borrow().mesh.egress(ip), Some(Egress::Peer));
    }
}
