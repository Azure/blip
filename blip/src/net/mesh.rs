//! Apply a node's projected WireGuard peers, tap permissions and egress.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddrV4;

use super::*;
use crate::fabric::{Egress, Policy, covers};

mod filter;
#[cfg(test)]
#[path = "../../tests/unit/mesh.rs"]
mod tests;

#[derive(Eq, PartialEq)]
struct Tunnel {
    id: u32,
    dev: String,
    key: String,
    endpoint: SocketAddrV4,
}

/// Guest IP to (device, ifindex, DHCP router, policy). A recreated link with the same
/// name needs both a fresh route and fresh permissions.
pub(super) type Taps = BTreeMap<Ipv4Addr, (String, u32, Ipv4Addr, Egress)>;

// Only the keys vary between plans. Keep peers in the projection's order.
#[derive(Eq, PartialEq)]
pub struct Mesh {
    pub(super) address: Ipv4Addr,
    pub(super) hosts: String,
    pub(super) prefixes: Vec<Cidr>,
    remotes: Vec<(Ipv4Addr, String)>,
    slices: BTreeMap<Cidr, Egress>,
    peers: Vec<Tunnel>,
    nft: String,
}

fn guard(ranges: &[(u32, u32)]) -> Result<String, String> {
    if ranges.is_empty() || ranges.windows(2).any(|w| w[0].1 >= w[1].0) {
        return Err("missing or overlapping fabric exclusions".into());
    }
    let mut out = String::new();
    for &(first, last) in ranges {
        if first > last {
            return Err("invalid fabric exclusion".into());
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        write!(out, "{}", Ipv4Addr::from(first)).unwrap();
        if first != last {
            write!(out, "-{}", Ipv4Addr::from(last)).unwrap();
        }
    }
    Ok(out)
}

impl Mesh {
    pub fn egress(&self, a: Cidr) -> Option<Egress> {
        if !a.usable() {
            return None;
        }
        self.slices.get(&a.network()).copied()
    }

    pub fn new(f: &Policy, agent: bool) -> Result<Self, String> {
        let node = &f.host.name;
        let address = f.host.address;
        let hosts = guard(&f.hosts)?;
        let managed = guard(&f.managed)?;
        let host = |ip: Ipv4Addr| ip.is_private() && covers(&f.hosts, ip.into(), ip.into());
        if !host(address) {
            return Err("missing local fabric address".into());
        }
        let mut reserved = f.hosts.clone();
        let mut allowed = HashMap::new();
        let mut addresses = BTreeSet::from([address]);
        for h in &f.peers {
            if h.name == *node
                || h.endpoint.port() != PORT
                || !host(h.address)
                || !addresses.insert(h.address)
                || allowed.insert(&h.name, String::new()).is_some()
            {
                return Err("invalid or duplicate fabric neighbor".into());
            }
            let ip = u32::from(*h.endpoint.ip());
            reserved.push((ip, ip));
        }
        let mut policy = filter::Policy::default();
        policy.agent = agent;
        let mut slices = BTreeMap::new();
        let mut prefixes = vec![];
        let mut peers = vec![];
        let mut gateways = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (i, t) in f.tenants.iter().enumerate() {
            if t.peer.is_some() != (t.egress == Egress::Peer) {
                return Err("inconsistent fabric peer policy".into());
            }
            let mut here = None;
            let mut nets = Vec::with_capacity(t.networks.len());
            for (name, slice) in &t.networks {
                let p = Cidr::parse(slice)
                    .filter(|p| {
                        p.len <= 30
                            && p.addr.is_private()
                            && Ipv4Addr::from(p.last()).is_private()
                            && p.network() == *p
                    })
                    .ok_or("invalid fabric slice")?;
                reserved.push((p.addr.into(), p.last()));
                nets.push(p);
                if name == node {
                    if slices.insert(p, t.egress).is_some() {
                        return Err("duplicate local fabric slice".into());
                    }
                    here = Some(p);
                } else if matches!(t.egress, Egress::MeshOnly | Egress::Internet) {
                    prefixes.push(p);
                    let entry = allowed.get_mut(name).ok_or("missing fabric neighbor")?;
                    write!(entry, "{p}, ").unwrap();
                }
            }
            let here = here.ok_or("missing local fabric slice")?;
            match t.egress {
                Egress::Isolated => continue,
                Egress::MeshOnly => {}
                Egress::Internet => policy.internet.push(here.to_string()),
                Egress::Peer => {
                    let p = t.peer.as_ref().ok_or("missing fabric peer")?;
                    let key = wg_key(&p.public_key).ok_or("invalid fabric peer key")?;
                    if p.endpoint.port() == 0
                        || key == crate::base64(&[0; 32])
                        || !keys.insert(&p.public_key)
                    {
                        return Err("invalid or duplicate fabric peer".into());
                    }
                    let ip = u32::from(*p.endpoint.ip());
                    if gateways.insert(ip) {
                        reserved.push((ip, ip));
                    }
                    // A new tenant can sort before a live tunnel. Never retarget
                    // a device still authorized by the previous firewall. Every
                    // slice is /30 or larger, so the low two bits are always zero.
                    let id = u32::from(here.addr) >> 2;
                    let dev = format!("blip-p{id}");
                    policy.peer(&here.to_string(), &dev, id);
                    peers.push(Tunnel {
                        id,
                        dev,
                        key,
                        endpoint: p.endpoint,
                    });
                    continue;
                }
            }
            policy.tenant(i, nets);
        }

        reserved.sort_unstable();
        if reserved.windows(2).any(|w| w[0].1 >= w[1].0)
            || reserved.iter().any(|&(a, b)| !covers(&f.managed, a, b))
        {
            return Err("overlapping or unreserved fabric destinations".into());
        }
        let mut remotes = Vec::with_capacity(allowed.len());
        for h in &f.peers {
            let (addr, endpoint) = (h.address, h.endpoint);
            let nets = &allowed[&h.name];
            remotes.push((
                addr,
                format!("AllowedIPs = {nets}{addr}/32\nEndpoint = {endpoint}\n"),
            ));
        }
        let nft = policy.render(Some(address), &hosts, &managed);
        Ok(Self {
            address,
            hosts,
            prefixes: guest_routes(prefixes),
            remotes,
            slices,
            peers,
            nft,
        })
    }

    pub(super) fn plan(self: &Arc<Self>, private: &str, public: &str, keys: &[String]) -> Plan {
        let mut conf = format!("[Interface]\nPrivateKey = {private}\nListenPort = {PORT}\n");
        let mut routes = vec![];
        let mut verified = String::new();
        for ((addr, peer), key) in self.remotes.iter().zip(keys) {
            if key == public || wg_key(key).is_none() {
                continue;
            }
            if !verified.is_empty() {
                verified.push_str(", ");
            }
            write!(verified, "{addr}").unwrap();
            routes.push((*addr, WG.to_owned()));
            write!(conf, "\n[Peer]\nPublicKey = {key}\n{peer}").unwrap();
        }
        let nft = if verified.is_empty() {
            String::new()
        } else {
            format!("add element inet blip verified {{ {verified} }}\n")
        };
        Plan {
            conf,
            routes,
            nft,
            mesh: Some(self.clone()),
        }
    }

    pub(super) fn withdraw(&self) -> Result<(), String> {
        quarantine(Some(self.address), &self.hosts)?;
        clear_tunnels()
    }
}

impl Plan {
    pub(super) fn with_taps(
        self: &Arc<Self>,
        local: impl Iterator<Item = (Cidr, String, u32)>,
    ) -> Applied {
        let mut taps = Taps::new();
        for (a, tap, index) in local {
            if let Some(egress) = self.mesh.as_ref().and_then(|m| m.egress(a)) {
                taps.insert(a.addr, (tap, index, a.router(), egress));
            }
        }
        Applied {
            plan: self.clone(),
            taps,
        }
    }
}

// The kernel only needs the WG device; AllowedIPs still select the peer.
// Fabric slices are disjoint and aligned, so sorted siblings are adjacent.
fn guest_routes(mut slices: Vec<Cidr>) -> Vec<Cidr> {
    slices.sort_unstable();
    let mut routes = Vec::<Cidr>::new();
    for mut p in slices {
        while let Some(left) = routes.last()
            && left.len == p.len
            && let Some(parent) = Cidr::new(p.addr, p.len - 1).map(Cidr::network)
            && parent.addr == left.addr
        {
            routes.pop();
            p = parent;
        }
        routes.push(p);
    }
    routes
}

/// Commit verified peers and tap permissions in one nft transaction. Only
/// skip the live route dump when the last successful plan differs by taps alone.
pub(super) fn batches(next: &Applied, previous: Option<&Applied>) -> (Option<String>, String) {
    let mut routes = None;
    let mut nft = String::new();
    let empty = Taps::new();
    let old = match previous {
        Some(old) if Arc::ptr_eq(&old.plan, &next.plan) => {
            routes = Some(String::new());
            &old.taps
        }
        Some(old) if old.plan.mesh == next.plan.mesh && old.plan.nft == next.plan.nft => {
            if next.plan.mesh.is_some() && old.plan.conf == next.plan.conf {
                routes = Some(String::new());
            }
            &old.taps
        }
        Some(old) if next.plan.mesh.is_some() && old.plan.mesh == next.plan.mesh => {
            // The static policy and existing tap bindings survive even the last withdrawal.
            nft.push_str("flush set inet blip verified\n");
            nft.push_str(&next.plan.nft);
            &old.taps
        }
        _ => {
            if let Some(mesh) = &next.plan.mesh {
                nft.push_str(&mesh.nft);
            }
            nft.push_str(&next.plan.nft);
            &empty
        }
    };
    let new = &next.taps;
    for (op, from, to) in [("delete", old, new), ("add", new, old)] {
        let (mut bound, mut dhcp, mut mesh, mut gateway) = (vec![], vec![], vec![], vec![]);
        let (mut renew, mut arp) = (vec![], vec![]);
        for (ip, tap @ (dev, index, router, egress)) in from {
            if to.get(ip) == Some(tap) {
                continue;
            }
            // Linux removes a deleted link's routes along with it.
            if let Some(batch) = &mut routes
                && (op == "add" || Path::new("/sys/class/net").join(dev).exists())
            {
                *batch += &format!("route {op} {ip} dev {dev} proto {PROTO}\n");
            }
            // Never grant an isolated tap a bound address. Only the DHCP
            // server and ARP for renewing its lease are reachable on it.
            if *egress == Egress::Isolated {
                renew.push(format!("{index} . {ip}"));
                arp.push(format!("{index} . {ip} . {router}"));
            } else {
                bound.push(format!("{index} . {ip}"));
                if *egress == Egress::Peer {
                    gateway.push(format!("{index} . {ip} . {router}"));
                } else {
                    mesh.push(format!("{index} . {ip}"));
                }
            }
            dhcp.push(format!("{index} . {router}, {index} . 255.255.255.255"));
        }
        for (family, set, entries) in [
            ("arp", "bound", &mesh),
            ("arp", "gateway", &gateway),
            ("inet", "mcp", &mesh),
            ("inet", "bound", &bound),
            ("arp", "renew", &arp),
            ("inet", "renew", &renew),
            ("inet", "dhcp", &dhcp),
        ] {
            if !entries.is_empty() {
                writeln!(
                    nft,
                    "{op} element {family} blip {set} {{ {} }}",
                    entries.join(", ")
                )
                .unwrap();
            }
        }
    }
    (routes, nft)
}

// Keep the host-address guards even when no taps or peers are authorized.
pub(super) fn quarantine(address: Option<Ipv4Addr>, hosts: &str) -> Result<(), String> {
    let nft = filter::Policy::default().render(address, hosts, "");
    feed("nft", &["-f", "-"], &nft)?;
    Ok(())
}

/// Install before starting any controller. A restart, key generation failure or
/// stalled initial watch must not let a surviving or newly attached tap through.
pub fn isolate() -> Result<(), String> {
    quarantine(None, "")?;
    clear_tunnels()
}

// While quarantined, remove old keys and their routes, including customer
// tunnels. A new grant reconstructs the mesh from live kernel state.
fn clear_tunnels() -> Result<(), String> {
    run("ip", &["-4", "rule", "flush", "protocol", PROTO])?;
    for dev in run("wg", &["show", "interfaces"])?.split_whitespace() {
        if dev == WG || dev.starts_with("blip-p") {
            run("ip", &["link", "del", "dev", dev])?;
        }
    }
    Ok(())
}

pub(super) fn tunnels(mesh: &Mesh, private: &str) -> Result<(), String> {
    let cidr = format!("{}/32", mesh.address);
    let assign = |dev: &str| run("ip", &["addr", "replace", &cidr, "dev", dev]);
    assign(WG)?;
    if mesh.peers.is_empty() {
        return Ok(());
    }
    let rules: Vec<Value> = serde_json::from_str(&run("ip", &["-j", "-4", "rule", "show"])?)
        .map_err(|e| format!("ip rule: {e}"))?;
    let have: BTreeSet<_> = rules
        .iter()
        .filter(|r| r["protocol"] == PROTO && r["priority"] == 17700)
        .filter_map(|r| Some((r["fwmark"].as_str()?, r["table"].as_str()?)))
        .collect();
    for Tunnel {
        id,
        dev,
        key,
        endpoint,
    } in &mesh.peers
    {
        let conf = format!(
            "[Interface]\nPrivateKey = {private}\n\n[Peer]\nPublicKey = {key}\n\
             AllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n"
        );
        wireguard(dev, &conf)?;
        // The main route back to an external source points at the underlay.
        // Linux's loose rp_filter still rejects it on an unnumbered link.
        assign(dev)?;
        let rp = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
        fs::write(&rp, "2").map_err(|e| format!("{rp}: {e}"))?;
        let table = id.to_string();
        run(
            "ip",
            &[
                "-4", "route", "replace", "default", "dev", dev, "table", &table, "proto", PROTO,
            ],
        )?;
        if !have.contains(&(format!("{id:#x}").as_str(), table.as_str())) {
            run(
                "ip",
                &[
                    "-4", "rule", "add", "priority", "17700", "fwmark", &table, "table", &table,
                    "protocol", PROTO,
                ],
            )?;
        }
    }
    Ok(())
}
