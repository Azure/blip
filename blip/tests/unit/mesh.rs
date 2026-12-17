use super::*;
use crate::fabric::{Peer, Status};
use mlua::{Lua, LuaSerdeExt};
use serde::Serialize;

// Drive the actual controller through its transaction and cell callbacks.
// Only the test harness has both the inventory and the node-side network.
#[derive(Clone, Serialize)]
struct Fabric {
    hosts: Vec<InventoryHost>,
    tenants: Vec<Tenant>,
}

#[derive(Clone, Serialize)]
struct InventoryHost {
    name: String,
    uid: String,
    cell: u64,
    ring: String,
    address: String,
    endpoint: String,
}

#[derive(Clone, Serialize)]
struct Tenant {
    uid: String,
    class: String,
    pool: String,
    image: String,
    networks: BTreeMap<String, String>,
    egress: Egress,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer: Option<Peer>,
}

fn projector(f: &Fabric) -> Lua {
    let lua = Lua::new();
    let globals = lua.globals();
    globals.set("inventory", lua.to_value(f).unwrap()).unwrap();
    globals
        .set(
            "array",
            lua.create_function(|lua, t: mlua::Table| {
                t.set_metatable(Some(lua.array_metatable()))?;
                Ok(t)
            })
            .unwrap(),
        )
        .unwrap();
    globals
        .set(
            "base64_decode",
            lua.create_function(|lua, s: String| {
                crate::unbase64(&s)
                    .map(|b| lua.create_string(b))
                    .transpose()
            })
            .unwrap(),
        )
        .unwrap();
    globals
        .set(
            "json_encode",
            lua.create_function(|lua, t: mlua::Value| Ok(lua.from_value::<Value>(t)?.to_string()))
                .unwrap(),
        )
        .unwrap();
    lua.load(
        r#"
        function plain_find(s, p, i) return (string.find(s, p, i, true)) end
        function key(o) return o.metadata.name end
        dirty, records, commits = {}, {}, 0
        function queue(k) dirty[k] = true end
        deployment = {metadata={}, status={active={name="root", uid="one"}}}
        function begin(uid)
          assert(uid == "")
          local tx = {}
          function tx:get(r, name)
            if r == "sandboxdeployments" then return deployment end
            if r == "sandboxfabrics" then return {metadata={name=name,uid="one"},spec=inventory} end
            assert(r == "blipnodenetworks")
            return records[name]
          end
          function tx:create(r, o)
            assert(r == "blipnodenetworks" and o.kind == "BlipNodeNetwork")
            local name = o.metadata.name
            assert(not records[name] and o.metadata.labels["compute.tenon.io/node"] == name)
            records[name] = o
          end
          function tx:patch(r, name, patch)
            assert(r == "blipnodenetworks")
            for k,v in pairs(patch) do records[name][k] = v end
          end
          function tx:commit() commits = commits + 1; return true end
          return tx
        end
        function phase(cell, p) lifecycle("bliphosts", cell, p) end
        function report(i, k, deleted)
          local h = inventory.hosts[i]
          local obj = {metadata={name=h.name}, status={ready=true, network={publicKey=k}}}
          changed("bliphosts", h.cell, h.uid, obj, deleted)
        end
    "#,
    )
    .exec()
    .unwrap();
    lua.load(include_str!("../../controllers/lib/inventory.lua"))
        .exec()
        .unwrap();
    lua.load(include_str!("../../controllers/fabric.lua"))
        .exec()
        .unwrap();
    lua.load("init()").exec().unwrap();
    lua
}

fn project(lua: &Lua, node: &str) -> (Policy, Status) {
    let record: mlua::Table = lua
        .load("local n = ...; reconcile(n); return records[n]")
        .call(node)
        .unwrap();
    (
        lua.from_value(record.get("spec").unwrap()).unwrap(),
        lua.from_value(record.get("status").unwrap()).unwrap(),
    )
}

fn fabric(peer: String) -> Fabric {
    let hosts = [1, 2, 4].map(|cell| InventoryHost {
        name: format!("h{cell}"),
        uid: format!("infra-{cell}"),
        cell,
        ring: "r".into(),
        address: format!("10.255.0.{cell}"),
        endpoint: format!("192.0.2.{cell}:51820"),
    });
    let tenant = |n, egress| Tenant {
        uid: format!("tenant-{n}"),
        class: "standard".into(),
        pool: format!("pool-{n}"),
        image: "seed".into(),
        networks: hosts[..2]
            .iter()
            .map(|h| (h.name.clone(), format!("10.{n}.{}.0/24", h.cell)))
            .collect(),
        egress,
        peer: (egress == Egress::Peer).then(|| Peer {
            public_key: peer.clone(),
            endpoint: "192.0.2.3:51821".parse().unwrap(),
        }),
    };
    let tenants = vec![
        tenant(1, Egress::MeshOnly),
        tenant(2, Egress::Internet),
        tenant(3, Egress::Peer),
    ];
    Fabric {
        hosts: hosts.into(),
        tenants,
    }
}

fn mesh(f: Fabric, node: &str) -> Arc<Mesh> {
    let (spec, _) = project(&projector(&f), node);
    Arc::new(Mesh::new(&spec, false).unwrap())
}

fn shared(peer: String, node: &str) -> Arc<Mesh> {
    let mut f = fabric(peer);
    f.tenants.push(Tenant {
        uid: "service".into(),
        pool: "mortise-system".into(),
        image: "runtime".into(),
        class: "standard".into(),
        networks: [
            ("h1".into(), "10.4.1.0/24".into()),
            ("h2".into(), "10.4.2.0/24".into()),
        ]
        .into(),
        egress: Egress::Isolated,
        peer: None,
    });
    let (spec, _) = project(&projector(&f), node);
    Arc::new(Mesh::new(&spec, true).unwrap())
}

#[test]
fn isolated_taps_receive_only_dhcp_grants_on_an_agent_host() {
    let m = shared(crate::base64(&[3; 32]), "h1");
    let p = Arc::new(m.plan("private", "public", &[crate::base64(&[2; 32])]));
    assert!(p.conf.contains("10.2.2.0/24") && !p.conf.contains("10.4.2.0/24"));
    assert!(m.nft.contains("10.4.1.0-10.4.2.255"));
    assert!(m.nft.contains("tcp dport 29798") && !m.nft.contains("jump t3"));
    let taps = ["10.2.1.2/24", "10.4.1.2/24"]
        .into_iter()
        .enumerate()
        .map(|(n, s)| (Cidr::parse(s).unwrap(), format!("bt{n}"), n as u32 + 2));
    let web = p.with_taps(taps.clone().take(1));
    let both = p.with_taps(taps);
    let (_, add) = batches(&both, Some(&web));
    assert!(!add.contains("bound"));
    assert!(add.contains("inet blip renew { 3 . 10.4.1.2 }"));
    assert!(add.contains("arp blip renew { 3 . 10.4.1.2 . 10.4.1.1 }"));
    assert!(add.contains("inet blip dhcp { 3 . 10.4.1.1, 3 . 255.255.255.255 }"));
    assert_eq!(
        batches(&web, Some(&both)).1,
        add.replace("add element", "delete element")
    );
}

#[test]
fn peer_taps_have_one_gateway_and_no_mesh_or_mcp_grant() {
    let mut f = fabric(crate::base64(&[3; 32]));
    let (spec, _) = project(&projector(&f), "h1");
    assert_eq!(spec.tenants[2].networks.len(), 1);
    let m = Arc::new(Mesh::new(&spec, true).unwrap());
    let p = Arc::new(m.plan("private", "public", &[crate::base64(&[2; 32])]));
    assert!(!p.conf.contains("10.3.2.0/24"));
    assert!(m.nft.contains("10.3.1.0-10.3.2.255") && !m.nft.contains("jump t2"));
    let tap = (Cidr::parse("10.3.1.2/24").unwrap(), "bt32".into(), 42);
    let before = p.with_taps(std::iter::empty());
    let next = p.with_taps([tap].into_iter());
    let (_, add) = batches(&next, Some(&before));
    assert!(add.contains("arp blip gateway { 42 . 10.3.1.2 . 10.3.1.1 }"));
    assert!(add.contains("inet blip bound { 42 . 10.3.1.2 }"));
    assert!(!add.contains("arp blip bound") && !add.contains("mcp"));

    let mut first = f.tenants[2].clone();
    first.uid = "first".into();
    first.pool = "first".into();
    first.peer.as_mut().unwrap().public_key = crate::base64(&[5; 32]);
    first.networks = [("h1".into(), "10.5.1.0/24".into())].into();
    f.tenants.insert(0, first);
    let more = mesh(f, "h1");
    assert!(more.peers[1] == m.peers[0]);
    assert_ne!(more.peers[0].id, m.peers[0].id);
}

#[test]
fn activation_replays_keys_before_replacing_live_projections() {
    let lua = projector(&fabric(crate::base64(&[3; 32])));
    lua.globals().set("k", crate::base64(&[2; 32])).unwrap();
    lua.load(
        r#"
        assert(dirty['*'] and not dirty.h1)
        phase(1, 'reset'); phase(1, 'ready')
        phase(2, 'reset'); report(2, k); phase(2, 'ready')
        assert(not dirty.h1)
        phase(4, 'disconnected')
        assert(dirty.h1 and dirty.h2 and dirty.h4)
        reconcile('h1'); assert(records.h1.status.keys[1] == k)
        dirty = {}; reconcile('*'); assert(not next(dirty))
        phase(2, 'disconnected'); assert(dirty.h1)
        reconcile('h1'); assert(records.h1.status.keys[1] == '')
    "#,
    )
    .exec()
    .unwrap();
}

fn cells(sizes: &[usize]) -> Vec<InventoryHost> {
    let mut hosts = vec![];
    for (cell, &size) in sizes.iter().enumerate() {
        for _ in 0..size {
            let i = hosts.len();
            hosts.push(InventoryHost {
                name: format!("h{i:04}"),
                uid: format!("infra-{i}"),
                cell: cell as u64,
                ring: "r".into(),
                address: format!("10.255.{}.{}", i / 256, i % 256),
                endpoint: format!("192.168.{}.{}:51820", i / 256, i % 256),
            });
        }
    }
    hosts
}

#[test]
fn probes_cover_every_cell_pair_symmetrically_with_bounded_fanout() {
    const SIZES: [usize; 6] = [7, 1, 1007, 7, 1, 2];
    let hosts = cells(&SIZES);
    let mut shuffled = hosts.clone();
    shuffled.reverse();
    let graph_for = |hosts| {
        projector(&Fabric {
            hosts,
            tenants: vec![],
        })
    };
    let a = graph_for(shuffled);
    let b = graph_for(hosts.clone());
    let mut graph = HashMap::new();
    for h in &hosts {
        let spec = project(&a, &h.name).0;
        assert_eq!(spec, project(&b, &h.name).0);
        let peers: BTreeSet<_> = spec.peers.into_iter().map(|p| p.name).collect();
        graph.insert(h.name.clone(), (h.cell as usize, peers));
    }
    for cell in hosts.chunk_by(|a, b| a.cell == b.cell) {
        let mut degrees = BTreeSet::new();
        for (i, h) in cell.iter().enumerate() {
            let (here, peers) = &graph[h.name.as_str()];
            assert!(!peers.contains(h.name.as_str()));
            if cell.len() > 1 {
                assert!(peers.contains(cell[(i + 1) % cell.len()].name.as_str()));
            }
            let mut counts = [0; SIZES.len()];
            for peer in peers {
                let (other, back) = &graph[peer];
                assert!(back.contains(h.name.as_str()));
                counts[*other] += 1;
            }
            for (j, count) in counts.into_iter().enumerate() {
                assert!(count <= 2);
                if j != *here && cell.len() <= SIZES[j] {
                    assert_eq!(count, SIZES[j].min(2));
                }
            }
            degrees.insert(peers.len());
        }
        assert!(degrees.last().unwrap() - degrees.first().unwrap() <= 1);
    }
}

#[test]
fn sparse_probes_keep_direct_tenant_routes_and_global_guards() {
    let mut f = fabric(crate::base64(&[3; 32]));
    f.hosts = cells(&[512, 513]);
    f.tenants.truncate(1);
    f.tenants[0].networks = [
        ("h0000".into(), "10.1.0.0/24".into()),
        ("h0256".into(), "10.1.1.0/24".into()),
        ("h0768".into(), "10.1.2.0/24".into()),
    ]
    .into();
    let live = |f: &Fabric| {
        let lua = projector(f);
        let keys: Vec<_> = f
            .hosts
            .iter()
            .map(|h| {
                let mut key = [0; 32];
                key[..h.name.len()].copy_from_slice(h.name.as_bytes());
                crate::base64(&key)
            })
            .collect();
        lua.globals()
            .set("keys", lua.to_value(&keys).unwrap())
            .unwrap();
        lua.load(
            r#"
            phase(0, 'reset'); phase(1, 'reset')
            for i,k in ipairs(keys) do report(i,k) end
            phase(0, 'ready'); phase(1, 'ready')
        "#,
        )
        .exec()
        .unwrap();
        lua
    };
    let lua = live(&f);
    let (spec, grants) = project(&lua, "h0000");
    assert_eq!(spec.peers.len(), 6);
    assert_eq!(spec.hosts.len(), 1);
    assert_eq!(spec.managed.len(), 3);
    let m = Arc::new(Mesh::new(&spec, false).unwrap());
    let p = m.plan("private", "public", &grants.keys);
    assert_eq!(p.routes.len(), 6); // two ring, two other-cell probes, two extra tenant peers
    for (allowed, ip) in [
        ("10.1.1.0/24, ", "1.0"),
        ("", "2.0"),
        ("10.1.2.0/24, ", "3.0"),
    ] {
        assert!(p.conf.contains(&format!(
            "AllowedIPs = {allowed}10.255.{ip}/32\nEndpoint = 192.168.{ip}:51820"
        )));
    }
    assert!(!p.nft.contains("10.255.4.0"));
    assert!(m.hosts.contains("10.255.4.0"));
    assert!(
        m.nft
            .contains("10.255.0.0-10.255.4.0, 192.168.0.0-192.168.4.0")
    );

    // A non-neighbor publishing the tenant peer's key withdraws its grants.
    lua.load("dirty = {}; report(1025, keys[769]); assert(dirty.h0000 and not dirty.h0100)")
        .exec()
        .unwrap();
    let (same, grants) = project(&lua, "h0000");
    assert_eq!(same, spec);
    let down = m.plan("private", "public", &grants.keys);
    assert_eq!(down.routes.len(), 5);
    assert!(!down.conf.contains("10.1.2.0/24"));
    assert!(!down.nft.contains("10.255.3.0"));

    f.hosts.pop();
    let (spec, grants) = project(&live(&f), "h0000");
    let full = Arc::new(Mesh::new(&spec, false).unwrap()).plan("private", "public", &grants.keys);
    assert_eq!(full.routes.len(), 1023);
}

#[test]
fn trust_only_the_scoped_key_and_route_configured_slices() {
    let key = crate::base64(&[2; 32]);
    let lua = projector(&fabric(crate::base64(&[3; 32])));
    lua.globals().set("k", key.clone()).unwrap();
    lua.load(
        r#"
        phase(2, 'reset')
        obj = {metadata={name='h2'}, spec={address='10.99.1.2'},
               status={ready=true, network={publicKey=k, interfaces={'10.99.1.3/24'}}}}
        function event(cell, uid) changed('bliphosts',cell,uid,obj,false) end
        event(2, 'infra-2')
    "#,
    )
    .exec()
    .unwrap();
    let (spec, initial) = project(&lua, "h1");
    assert_eq!(spec.host.uid, "infra-1");
    assert_eq!(initial.keys, ["", ""]);
    let m = Arc::new(Mesh::new(&spec, false).unwrap());
    let build = |src: &str| {
        lua.load(src).exec().unwrap();
        m.plan("private", "public", &project(&lua, "h1").1.keys)
    };
    let p = build("phase(2, 'ready')");
    assert!(p.conf.contains(&format!(
        "PublicKey = {key}\nAllowedIPs = 10.1.2.0/24, 10.2.2.0/24, 10.255.0.2/32\n\
         Endpoint = 192.0.2.2:51820"
    )));
    assert!(!p.conf.contains("10.99."));
    assert_eq!(m.prefixes.len(), 2);
    let have = [
        json!({"dst": "10.2.2.0/24", "dev": WG}),
        json!({"dst":"10.1.2.4", "dev": WG}),
    ];
    assert_eq!(
        route_batch(&p.routes, &m.prefixes, &Taps::new(), &have),
        "route del 10.1.2.4 dev blip-wg proto 177\n\
         route add 10.1.2.0/24 dev blip-wg proto 177\n\
         route add 10.255.0.2 dev blip-wg proto 177\n"
    );
    let offline = build("phase(2, 'disconnected')");
    assert!(!offline.conf.contains("[Peer]"));
    assert!(offline.routes.is_empty());
    assert!(offline.nft.is_empty());
    let bad = build(
        r#"
        phase(2, 'reset'); phase(2, 'ready')
        event(2, ''); event(2, 'infra-1'); event(4, 'infra-2')
    "#,
    );
    assert!(bad.routes.is_empty());
    assert_eq!(build("event(2, 'infra-2')").conf, p.conf);
}

#[test]
fn guest_routes_merge_across_peers_but_skip_local_slices_and_holes() {
    let mut f = fabric(crate::base64(&[3; 32]));
    f.tenants[2].egress = Egress::MeshOnly;
    f.tenants[2].peer = None;
    // h1 owns .128/27; .224/28 is unassigned. The adjacent .160 and .192 aren't siblings.
    for (t, slices) in f.tenants.iter_mut().zip([
        ["10.0.0.128/27", "10.0.0.160/27", "10.0.0.32/27"],
        ["10.0.1.0/24", "10.0.0.240/28", "10.0.0.64/26"],
        ["10.0.2.0/24", "10.0.0.0/27", "10.0.0.192/27"],
    ]) {
        for (name, slice) in ["h1", "h2", "h4"].into_iter().zip(slices) {
            t.networks.insert(name.into(), slice.into());
        }
    }
    let m = mesh(f, "h1");
    let p = m.plan(
        "private",
        "public",
        &[crate::base64(&[2; 32]), String::new()],
    );
    let expected = ["0/25", "160/27", "192/27", "240/28"]
        .map(|s| Cidr::parse(&format!("10.0.0.{s}")).unwrap());
    assert_eq!(m.prefixes, expected);
    let allowed = "AllowedIPs = 10.0.0.160/27, 10.0.0.240/28, 10.0.0.0/27, 10.255.0.2/32";
    assert!(p.conf.contains(allowed));
}

#[test]
fn hosts_without_shared_tenants_get_only_verified_host_routes() {
    let customer = crate::base64(&[3; 32]);
    let lua = projector(&fabric(customer.clone()));
    let (spec, _) = project(&lua, "h4");
    assert!(spec.tenants.is_empty());
    let m = Arc::new(Mesh::new(&spec, false).unwrap());
    let key = crate::base64(&[1; 32]);
    lua.globals().set("k", key.clone()).unwrap();
    lua.globals().set("customer", customer.clone()).unwrap();
    let build = |src: &str| {
        lua.load(src).exec().unwrap();
        let (_, status) = project(&lua, "h4");
        assert_eq!(status.public_key, ""); // reserved local customer key
        m.plan("private", "public", &status.keys)
    };
    let p = build(
        r#"
        for _, cell in ipairs({1,2,4}) do phase(cell,'reset'); phase(cell,'ready') end
        report(1,k); report(2,customer); report(3,customer)
    "#,
    );
    assert_eq!(m.address, "10.255.0.4".parse::<Ipv4Addr>().unwrap());
    assert!(m.peers.is_empty() && m.prefixes.is_empty());
    assert_eq!(p.routes, [("10.255.0.1".parse().unwrap(), WG.into())]);
    assert!(p.conf.contains(&format!(
        "PublicKey = {key}\nAllowedIPs = 10.255.0.1/32\nEndpoint = 192.0.2.1:51820"
    )));
    assert!(!p.conf.contains(&customer));
    // A host with no tenants must still guard every slice and endpoint, and
    // cannot use a customer's key as either its own or another host's.
    let guard = m
        .nft
        .lines()
        .find(|s| s.starts_with("set managed "))
        .unwrap();
    assert!(guard.contains("10.1.1.0-10.1.2.255, 10.2.1.0-10.2.2.255, 10.3.1.0-10.3.2.255"));
    // The customer's gateway at .3 is protected even on h4, joining .1-.2 and .4.
    assert!(guard.contains("10.255.0.1-10.255.0.2, 10.255.0.4, 192.0.2.1-192.0.2.4"));
    assert!(!m.nft.contains("jump t0"));
    let duplicate = build("report(2,k)");
    assert!(duplicate.routes.is_empty());
    assert!(!duplicate.conf.contains("[Peer]"));
    // Removing one suppressed candidate must restore the other.
    let restored = build("report(2,nil,true)");
    assert_eq!(restored.conf, p.conf);
    assert_eq!(restored.nft, p.nft);
}

#[test]
fn only_peer_inputs_invalidate_the_plan_and_old_generations_cannot_write() {
    let lua = projector(&fabric(crate::base64(&[3; 32])));
    lua.globals().set("k", crate::base64(&[2; 32])).unwrap();
    lua.load(r#"
        phase(2,'reset'); phase(2,'ready'); report(2,k)
        reconcile('h1'); reconcile('h2')
        assert(records.h2.status.publicKey == k)
        dirty = {}
        local obj = {metadata={name='h2'}, status={ready=true,network={publicKey=k},readyTime='later'}}
        local function event()
          changed('bliphosts',2,'infra-2',obj,false)
          reconcile('h1')
          return records.h1.status.keys[1]
        end
        assert(event() == k and not next(dirty) and commits == 2)
        obj.status.ready = false; assert(event() == '')
        obj.status.ready = true; assert(event() == k)
        obj.status.storageOnly = true; assert(event() == '')
        obj.status.storageOnly = nil; assert(event() == k)
        obj.metadata.deletionTimestamp = 'now'; assert(event() == '')
        obj.metadata.deletionTimestamp = nil; assert(event() == k)
        obj.status.network.publicKey = 'invalid'; assert(event() == '')
        obj.status.network.publicKey = k:sub(1,42)..'B='; assert(event() == '')
        deployment.status.active.uid = 'new'
        obj.status.network.publicKey = k; assert(event() == '')
    "#).exec().unwrap();
}

#[test]
fn only_exact_local_slices_can_own_taps() {
    let m = mesh(fabric(crate::base64(&[3; 32])), "h1");
    let taps = [
        "10.1.1.2/24",
        "10.1.2.2/24",
        "10.1.1.3/16",
        "10.1.1.1/24",
        "10.4.1.2/24",
    ];
    let taps = taps.into_iter().enumerate().map(|(n, a)| {
        let a = Cidr::parse(a).unwrap();
        assert_eq!(m.egress(a), (n == 0).then_some(Egress::MeshOnly));
        (a, format!("bt{n}"), n as u32 + 2)
    });
    let p = Arc::new(m.plan("private", "public", &[]));
    let next = p.with_taps(taps);
    let old = p.with_taps(std::iter::empty());
    let route = "route add 10.1.1.2 dev bt0 proto 177\n";
    let (delta, nft) = batches(&next, Some(&old));
    assert_eq!(delta.as_deref(), Some(route));
    assert!(nft.starts_with("add element arp blip bound { 2 . 10.1.1.2 }"));
    // A forced resync or retry also needs every live tap, even if unchanged.
    let (delta, nft) = batches(&next, None);
    assert!(delta.is_none() && nft.starts_with(&m.nft));
    assert_eq!(route_batch(&[], &[], &next.taps, &[]), route);
}

#[test]
fn last_peer_withdrawal_preserves_taps_and_rejoins_with_a_new_tap() {
    let m = mesh(fabric(crate::base64(&[3; 32])), "h1");
    let up = Arc::new(m.plan(
        "private",
        "public",
        &[crate::base64(&[2; 32]), String::new()],
    ));
    let down = Arc::new(m.plan("private", "public", &[]));
    let taps = [("10.1.1.2/24", 2), ("10.1.1.3/24", 3)]
        .into_iter()
        .map(|(ip, n)| (Cidr::parse(ip).unwrap(), format!("bt{n}"), n));
    let before = up.with_taps(taps.clone().take(1));
    let withdrawn = down.with_taps(taps.clone().take(1));
    let flush = "flush set inet blip verified\n";
    assert_eq!(batches(&withdrawn, Some(&before)), (None, flush.into()));

    let restored = up.with_taps(taps);
    let (routes, nft) = batches(&restored, Some(&withdrawn));
    assert!(routes.is_none());
    let (_, add_tap) = batches(&restored, Some(&before));
    assert_eq!(nft, format!("{flush}{}{add_tap}", up.nft));
    assert!(nft.contains("10.255.0.2") && nft.contains("10.1.1.3"));
    assert!(!nft.contains("10.1.1.2"));
}

#[test]
fn ranges_preserve_holes_and_tenant_boundaries() {
    let tenants = [
        ["10.10.0.128/26", "10.2.0.0/25", "10.10.0.0/25"],
        ["10.10.1.0/24", "10.10.0.192/26", "10.2.0.128/26"],
    ]
    .map(|nets| nets.map(|s| Cidr::parse(s).unwrap()));
    // .192 is managed but belongs to neither tenant; .193 is a hole.
    let managed = guard(&[
        (0x0a020000, 0x0a0200c0),
        (0x0a0200c2, 0x0a0200c2),
        (0x0a0a0000, 0x0a0a01ff),
    ])
    .unwrap();
    let mut policy = filter::Policy::default();
    for (i, nets) in tenants.into_iter().enumerate() {
        policy.tenant(i, nets.into());
    }
    let nft = policy.render(None, "", &managed);
    assert!(nft.contains("elements = { 10.2.0.0-10.2.0.192, 10.2.0.194, 10.10.0.0-10.10.1.255 };"));
    assert!(nft.contains("chain t0 { ip daddr { 10.2.0.0/25, 10.10.0.0-10.10.0.191 } accept; }"));
    assert!(
        nft.contains("chain t1 { ip daddr { 10.2.0.128/26, 10.10.0.192-10.10.1.255 } accept; }")
    );
    assert!(nft.contains(
        "ip saddr vmap { 10.2.0.0/25 : jump t0, 10.2.0.128/26 : jump t1, \
         10.10.0.0-10.10.0.191 : jump t0, 10.10.0.192-10.10.1.255 : jump t1 }"
    ));
}

// Called by tests/mesh.sh only, inside an isolated host network namespace.
#[test]
#[ignore]
fn install() {
    let node = std::env::var("BLIP_TEST_NODE").unwrap();
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap()
    );
    let keys = |n: &str| key(Path::new(&format!("/run/{n}.key"))).unwrap();
    if node == "h5" {
        // The platform overlay replaces its old firewall directly, without
        // the fabric's startup quarantine clearing the previous rules first.
        let (private, _) = keys(&node);
        let local = [(Cidr::parse("10.5.5.2/24").unwrap(), "bt52".into())];
        let (conf, routes) = plan(&[Arc::new(Host::default())], &private, &local);
        let next = Applied {
            plan: Arc::new(Plan {
                conf,
                routes,
                nft: firewall(&local),
                mesh: None,
            }),
            taps: Taps::new(),
        };
        super::apply(&next, None, &private).unwrap();
        return;
    }
    isolate().unwrap();
    let (private, public) = keys(&node);
    let m = shared(keys("wan").1, &node);
    let grants: Vec<_> = ["h1", "h2", "h4"]
        .into_iter()
        .filter(|&n| n != node)
        .map(|n| keys(n).1)
        .collect();
    let taps = [(1, 2), (1, 3), (2, 2), (3, 2), (3, 3), (4, 2), (4, 3)]
        .into_iter()
        .filter_map(|(n, guest)| {
            let tap = format!("bt{n}{guest}");
            let index = fs::read_to_string(format!("/sys/class/net/{tap}/ifindex")).ok()?;
            let a = Cidr::parse(&format!("10.{n}.{}.{guest}/24", &node[1..])).unwrap();
            Some((a, tap, index.trim().parse().unwrap()))
        });
    let plan = Arc::new(m.plan(&private, &public, &grants));
    let apply = |next: &Applied, previous: Option<&Applied>| super::apply(next, previous, &private);
    let p = plan.with_taps(taps.clone());
    if node == "h1" {
        // Start with two hosts and no Internet or execution pool. Activate
        // the expanded fabric with the existing taps and tunnel still up.
        let mut f = fabric(keys("wan").1);
        f.hosts.pop();
        f.tenants.remove(1);
        let old = mesh(f, &node);
        let start = Arc::new(old.plan(&private, &public, &grants[..1])).with_taps(taps.clone());
        apply(&start, None).unwrap();
        let path = format!("/sys/class/net/{}/ifindex", old.peers[0].dev);
        let index = fs::read_to_string(&path).unwrap();
        apply(&p, Some(&start)).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), index);
    }
    apply(&p, None).unwrap();
    if node == "h1" {
        let one = plan.with_taps(taps.clone().take(1));
        let set = |family, name| run("nft", &["list", "set", family, "blip", name]).unwrap();
        // Withdrawing h2 removes its grants and /32, but its guest routes must
        // still point at WireGuard. The unrelated h4 remains verified.
        let down = m.plan(&private, &public, &[String::new(), grants[1].clone()]);
        let down = Arc::new(down).with_taps(taps.clone());
        apply(&down, Some(&p)).unwrap();
        let verified = set("inet", "verified");
        assert!(!verified.contains("10.255.0.2") && verified.contains("10.255.0.4"));
        let routes = run("ip", &["-4", "route", "show", "proto", PROTO]).unwrap();
        assert!(!routes.contains("10.255.0.2") && routes.contains("10.1.2.0/24 dev blip-wg"));
        apply(&p, Some(&down)).unwrap();
        assert!(set("inet", "verified").contains("10.255.0.2"));

        apply(&one, Some(&p)).unwrap();
        for (family, name) in [("arp", "bound"), ("inet", "bound"), ("inet", "dhcp")] {
            let members = set(family, name);
            assert!(members.contains("bt12") && !members.contains("bt13"));
        }
        // A foreign route fails one command in the middle of a multi-tap
        // update. Keep the route and quarantine even the old, live tap.
        let foreign = |op| run("ip", &["route", op, "10.2.1.2", "dev", "lo"]);
        foreign("add").unwrap();
        assert!(apply(&p, Some(&one)).is_err());
        assert!(!set("inet", "bound").contains("elements"));
        assert!(!set("arp", "bound").contains("elements"));
        assert!(!set("inet", "dhcp").contains("elements"));
        assert!(!set("inet", "verified").contains("elements"));
        assert!(set("inet", "hosts").contains("10.255.0.2"));
        foreign("del").unwrap();
        apply(&p, None).unwrap();

        // A missing element makes the delete transaction fail. The retry
        // must also find the missing route of the *unchanged* guest.
        run("nft", &["flush", "set", "inet", "blip", "dhcp"]).unwrap();
        run("ip", &["route", "del", "10.1.1.2"]).unwrap();
        apply(&one, Some(&p)).unwrap();
        assert!(set("inet", "dhcp").contains("bt12"));
        run("nft", &["add", "counter", "inet", "blip", "probe"]).unwrap();
        apply(&p, Some(&one)).unwrap();

        // Finalization can delete the link (and its route) before the next
        // notification. The stale ifindex must leave without a table rebuild.
        run("ip", &["link", "add", "bt99", "type", "dummy"]).unwrap();
        run("ip", &["link", "set", "bt99", "up"]).unwrap();
        let n = fs::read_to_string("/sys/class/net/bt99/ifindex").unwrap();
        let ip = Cidr::parse("10.2.1.99/24").unwrap();
        let more = taps.chain([(ip, "bt99".into(), n.trim().parse().unwrap())]);
        let extra = plan.with_taps(more);
        apply(&extra, Some(&p)).unwrap();
        run("ip", &["link", "del", "bt99"]).unwrap();
        apply(&p, Some(&extra)).unwrap();
        assert!(!set("inet", "bound").contains("10.2.1.99"));
        run("nft", &["list", "counter", "inet", "blip", "probe"]).unwrap();
    }
}

#[test]
fn withdrawing_a_peer_keeps_guest_routes_without_transferring_its_slices() {
    let key = |n| crate::base64(&[n; 32]);
    let mut f = fabric(key(3));
    // h1 shares t0 with both peers, t1 only with h2, and t2 with neither.
    f.tenants[2].networks.remove("h1");
    for i in [0, 2] {
        f.tenants[i].networks.insert("h4".into(), String::new());
    }

    let mut seed = 0x5eed_u64;
    for slots in [7, 32] {
        for _ in 0..8 {
            // Shuffle seven /29s into a dense run or a sparse /24.
            let mut free: Vec<_> = (0..slots).collect();
            let mut guests = vec![];
            for (i, t) in f.tenants.iter_mut().enumerate() {
                for (name, net) in &mut t.networks {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let slot = free.swap_remove((seed >> 32) as usize % free.len());
                    let first = Ipv4Addr::new(10, 0, 0, slot * 8);
                    *net = format!("{first}/29");
                    if i != 2 && name != "h1" {
                        guests.extend(u32::from(first)..u32::from(first) + 8);
                    }
                }
            }
            guests.sort_unstable();
            let m = mesh(f.clone(), "h1");
            let build = |down: &str| {
                let grants = [2, 4].map(|n| {
                    if down == format!("h{n}") {
                        String::new()
                    } else {
                        key(n)
                    }
                });
                let p = m.plan("private", &key(1), &grants);
                Arc::new(p).with_taps(std::iter::empty())
            };
            let up = build("");
            let shared = &f.tenants[0].networks;
            let both = format!("{}, {}", shared["h2"], f.tenants[1].networks["h2"]);
            for (down, survivor, allowed) in [("h2", 4, &shared["h4"]), ("h4", 2, &both)] {
                let next = build(down);
                let (delta, nft) = batches(&next, Some(&up));
                assert!(delta.is_none());
                let routes = &next.plan.mesh.as_ref().unwrap().prefixes;
                let ips = routes.iter().flat_map(|p| u32::from(p.addr)..=p.last());
                assert!(ips.eq(guests.iter().copied()), "{routes:?} vs {guests:?}");

                let addr = Ipv4Addr::new(10, 255, 0, survivor);
                let peer = format!(
                    "PublicKey = {}\nAllowedIPs = {allowed}, {addr}/32\n",
                    key(survivor)
                );
                assert!(up.plan.conf.contains(&peer));
                assert!(next.plan.conf.contains(&peer));
                assert_eq!(next.plan.conf.matches("[Peer]").count(), 1);
                assert_eq!(next.plan.routes, [(addr, WG.into())]);
                let add = format!("add element inet blip verified {{ {addr} }}");
                assert_eq!(nft, format!("flush set inet blip verified\n{add}\n"));
            }
        }
    }
}
