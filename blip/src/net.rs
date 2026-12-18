//! In fabric mode `mesh` routes configured tenant slices directly. In the platform overlay,
//! hosts that share an underlay peer over WireGuard, and VM traffic takes
//! the fewest hops between hosts, relayed by the hosts in between. Each host routes the
//! addresses of every NetworkInterface and host, and a firewall keeps each interface to its own
//! address and to the addresses of its prefix.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tenon_client::{Api, Informer, MERGE_PATCH, Meta};
use tokio::sync::{Mutex, Notify};

use crate::host::Host;
use crate::iface::{self, Iface};
use crate::{feed, run};

mod mesh;
pub use mesh::{Mesh, isolate};

pub const WG: &str = "blip-wg";
/// Leaves room for WireGuard's 80 bytes of overhead on a 1500 byte underlay.
pub const MTU: u32 = 1420;
const PORT: u16 = 51820;
/// Marks Blip's routes, so stale ones can be found and removed.
const PROTO: &str = "177";
/// Destinations a guest must never reach: link-local (cloud metadata) and Azure WireServer.
const GUEST_DENY: &str = "{ 169.254.0.0/16, 168.63.129.16/32 }";
/// Private destinations a guest may reach only inside the overlay, which leaves through the
/// WireGuard device rather than the host's underlay.
const RFC1918: &str = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Cidr {
    pub fn new(addr: Ipv4Addr, len: u8) -> Option<Self> {
        (1..=32).contains(&len).then_some(Self { addr, len })
    }

    pub fn parse(s: &str) -> Option<Self> {
        let (addr, len) = s.split_once('/')?;
        Self::new(addr.parse().ok()?, len.parse().ok()?)
    }

    pub fn mask(self) -> u32 {
        u32::MAX << (32 - self.len)
    }

    pub fn network(self) -> Self {
        let addr = Ipv4Addr::from(u32::from(self.addr) & self.mask());
        Self { addr, ..self }
    }

    pub fn last(self) -> u32 {
        u32::from(self.addr) | !self.mask()
    }

    pub fn router(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network().addr) + 1)
    }

    /// Network, router and broadcast addresses for a valid guest prefix.
    pub fn reserved(self) -> Option<[Ipv4Addr; 3]> {
        (1..=30)
            .contains(&self.len)
            .then(|| [self.network().addr, self.router(), self.last().into()])
    }

    pub fn usable(self) -> bool {
        self.reserved().is_some_and(|r| !r.contains(&self.addr))
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A WireGuard key, if it is canonical base64 of 32 bytes.
fn wg_key(s: &str) -> Option<String> {
    let key = crate::unbase64(s)?;
    (key.len() == 32).then(|| s.to_string())
}

/// An interface name that is safe to embed in a command or an nftables rule.
fn interface(s: &str) -> Option<&str> {
    let ok = !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    ok.then_some(s)
}

/// The addresses a host's NetworkInterfaces publish, with their prefix lengths.
pub(crate) fn cidrs(h: &Host) -> impl Iterator<Item = (Ipv4Addr, u8)> {
    let all = h.status["network"]["interfaces"].as_array().into_iter();
    all.flatten()
        .filter_map(|a| Cidr::parse(a.as_str()?))
        .map(|c| (c.addr, c.len))
}

/// The addresses a host's NetworkInterfaces publish, without their prefix length.
fn addresses(h: &Host) -> impl Iterator<Item = Ipv4Addr> {
    cidrs(h).map(|(ip, _)| ip)
}

/// The host's own overlay address, if it has a valid one.
pub(crate) fn address(h: &Host) -> Option<Ipv4Addr> {
    h.spec.address.parse().ok()
}

#[derive(PartialEq)]
struct Applied {
    plan: Arc<Plan>,
    taps: mesh::Taps,
}

#[derive(Eq, PartialEq)]
struct Plan {
    conf: String,
    routes: Vec<(Ipv4Addr, String)>,
    // In fabric mode add verified hosts to the fixed table, then bind the taps.
    nft: String,
    mesh: Option<Arc<Mesh>>,
}

// On Linux 6.8, NETDEV_UNREGISTER takes nft's commit_mutex while holding RTNL,
// which even a VMM closing a persistent tap needs. Keep link deletions out of
// Blip's nft transactions and queue them here rather than behind RTNL. A
// finalizer locks its tap bucket first; never wait on a bucket under TEARDOWN.
pub static TEARDOWN: Mutex<()> = Mutex::const_new(());
pub static ROUTES: AtomicUsize = AtomicUsize::new(0);

pub enum Mode {
    Fabric(crate::fabric::Grants),
    Overlay,
}

impl Mode {
    async fn grants_changed(&mut self) -> bool {
        match self {
            Self::Fabric(grants) => grants.changed().await.is_ok(),
            Self::Overlay => false,
        }
    }
}

pub struct Net {
    pub mode: Mode,
    pub api: Api<Host>,
    pub node: String,
    pub state: PathBuf,
    pub hosts: Arc<Informer<Host>>,
    pub ifaces: Arc<Informer<Iface>>,
}

impl Net {
    /// Apply changes on host, interface or grant events. Every `resync`,
    /// reconcile against the live routes and rebuild the firewall to repair drift.
    pub async fn run(mut self, kick: Arc<Notify>, resync: Duration) {
        let key = loop {
            match tokio::task::block_in_place(|| key(&self.state.join("wireguard.key"))) {
                Ok(k) => break k,
                Err(e) => eprintln!("blip: network: {e}"),
            }
            tokio::time::sleep(resync).await;
        };
        let mut tick = tokio::time::interval(resync);
        let mut last = None;
        loop {
            // Process queued peer withdrawals before authorizing new taps.
            let (force, changed) = tokio::select! {
                biased;
                _ = tick.tick() => (true, true),
                true = self.mode.grants_changed() => (false, true),
                _ = kick.notified() => (false, false),
            };
            if crate::host::displaced() {
                return;
            }
            let start = std::time::Instant::now();
            let result = self.apply(&key, force, changed, &mut last).await;
            tenon_client::metrics::observe(
                "blip_network_apply_duration_seconds",
                "",
                start.elapsed(),
            );
            tenon_client::metrics::add(
                "blip_network_apply_errors_total",
                "",
                result.is_err().into(),
            );
            if let Err(e) = result {
                eprintln!("blip: network: {e}");
            }
        }
    }

    async fn apply(
        &self,
        (private, public): &(String, String),
        force: bool,
        changed: bool,
        last: &mut Option<Applied>,
    ) -> Result<(), String> {
        // Keep the taps we observe through route setup and firewall commit.
        let guard = TEARDOWN.lock().await;
        if crate::host::displaced() {
            return Ok(());
        }
        let (found, next, network) = match &self.mode {
            Mode::Fabric(grants) => {
                // Only the local key goes into host inventory. Publish it even
                // while quarantined so Mortise can check it against gateways.
                let network = json!({"publicKey": public, "interfaces": []});
                let found = self
                    .hosts
                    .get(&(String::new(), self.node.clone()))
                    .filter(|h| h.metadata.deletion_timestamp.is_empty());
                // A new grant may have arrived while waiting for TEARDOWN.
                let (mesh, status, changed) = {
                    let current = grants.borrow();
                    (
                        current.mesh.clone(),
                        current.status.clone(),
                        changed || current.has_changed(),
                    )
                };
                let next = if let Some(status) = status.filter(|s| s.public_key == *public) {
                    let plan = match last.as_ref().filter(|_| !changed) {
                        Some(old) => old.plan.clone(),
                        None => Arc::new(mesh.plan(private, public, &status.keys)),
                    };
                    let local = self.ifaces.keys().into_iter().filter_map(|k| {
                        let i = self.ifaces.get(&k)?;
                        let addr = i.address()?;
                        Some((addr, iface::tap(&i.metadata.uid), iface::ready_index(&i)?))
                    });
                    Some(plan.with_taps(local))
                } else {
                    if force || last.is_some() {
                        *last = None;
                        tokio::task::block_in_place(|| mesh.withdraw())?;
                    }
                    None
                };
                (found, next, network)
            }
            Mode::Overlay => {
                let (found, next, network) = self.overlay(private, public);
                (found, Some(next), network)
            }
        };
        if crate::host::displaced() {
            return Ok(());
        }
        if let Some(next) = next
            && (force || last.as_ref() != Some(&next))
        {
            // A failed apply may have changed some routes. Retry from live state.
            let previous = last.take().filter(|_| !force);
            tokio::task::block_in_place(|| apply(&next, previous.as_ref(), private))?;
            ROUTES.store(next.plan.routes.len(), Ordering::Relaxed);
            *last = Some(next);
        }
        drop(guard);
        if let Some(h) = found
            && !crate::controller::applied(&network, &h.status["network"])
            && !crate::host::displaced()
        {
            let patch = json!({"metadata": {"resourceVersion": h.metadata.resource_version}, "status": {"network": network}});
            let p = self.api.patch("", &self.node, MERGE_PATCH, &patch).await;
            p.map_err(|e| format!("publishing: {e}"))?;
        }
        Ok(())
    }

    fn overlay(&self, private: &str, public: &str) -> (Option<Arc<Host>>, Applied, Value) {
        let mut local = BTreeMap::new();
        for k in self.ifaces.keys() {
            let Some(i) = self.ifaces.get(&k) else {
                continue;
            };
            if i.status["phase"] == "Ready" {
                match i.address() {
                    Some(c) if c.usable() => {
                        // Ready can outlive the tap during finalization or a host restart.
                        let tap = iface::tap(&i.metadata.uid);
                        if Path::new("/sys/class/net").join(&tap).exists() {
                            local.insert(c, tap);
                        }
                    }
                    _ => eprintln!(
                        "blip: network: interface {}/{}: invalid address {:?}/{}",
                        i.metadata.namespace, i.metadata.name, i.spec.ip, i.spec.prefix_length
                    ),
                }
            }
        }
        let mut hosts: Vec<_> = self
            .hosts
            .keys()
            .iter()
            .filter_map(|k| self.hosts.get(k))
            .collect();
        hosts.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        let found = hosts.iter().find(|h| h.metadata.name == self.node).cloned();
        let me = found.clone().unwrap_or_else(|| {
            let metadata = Meta {
                name: self.node.clone(),
                ..Default::default()
            };
            Arc::new(Host {
                metadata,
                ..Default::default()
            })
        });
        hosts.retain(|h| {
            if !live_peer(h, &self.node) {
                return false;
            }
            let key = h.status["network"]["publicKey"]
                .as_str()
                .unwrap_or_default();
            if key.is_empty() {
                return false;
            }
            if wg_key(key).is_none() {
                eprintln!(
                    "blip: network: host {}: invalid public key",
                    h.metadata.name
                );
                return false;
            }
            if !h.spec.address.is_empty() && address(h).is_none() {
                eprintln!("blip: network: host {}: invalid address", h.metadata.name);
                return false;
            }
            if h.spec
                .underlays
                .iter()
                .any(|u| !u.endpoint.is_empty() && u.endpoint.parse::<SocketAddr>().is_err())
            {
                eprintln!("blip: network: host {}: invalid endpoint", h.metadata.name);
                return false;
            }
            let bad = h.status["network"]["interfaces"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|a| a.as_str().and_then(Cidr::parse).is_none());
            if bad {
                eprintln!(
                    "blip: network: host {}: invalid interface address",
                    h.metadata.name
                );
                return false;
            }
            true
        });
        hosts.insert(0, me);
        let local: Vec<_> = local.into_iter().collect();
        let (conf, routes) = plan(&hosts, private, &local);
        let network = json!({
            "publicKey": public,
            "interfaces": local.iter().map(|(a, _)| a.to_string()).collect::<Vec<_>>(),
        });
        let plan = Plan {
            conf,
            routes,
            nft: firewall(&local),
            mesh: None,
        };
        let next = Applied {
            plan: Arc::new(plan),
            taps: Default::default(),
        };
        (found, next, network)
    }
}

/// An expired Keepalive withdraws the peer's routes, even if its last network status remains.
fn live_peer(h: &Host, node: &str) -> bool {
    h.metadata.name != node && h.status["ready"] != false && h.status["storageOnly"] != true
}

/// How `a` reaches `b` directly: the endpoint to dial, if any, and whether `a` must keep the
/// link open because only it can dial. The first underlay in `a`'s list that they share wins.
fn link(a: &Host, b: &Host) -> Option<(Option<SocketAddr>, bool)> {
    a.spec.underlays.iter().find_map(|u| {
        let v = b.spec.underlays.iter().find(|v| v.name == u.name)?;
        let parse = |s: &str| {
            if s.is_empty() {
                Some(None)
            } else {
                s.parse().ok().map(Some)
            }
        };
        let (a, b) = (parse(&u.endpoint)?, parse(&v.endpoint)?);
        (a.is_some() || b.is_some()).then_some((b, a.is_none()))
    })
}

/// Breaks ties between paths of as many hops the same way on every host, so all agree on one
/// path between two hosts and use it both ways, as WireGuard's source checks need.
fn weight(a: &str, b: &str) -> u128 {
    let (a, b) = if a < b { (a, b) } else { (b, a) };
    let bytes = a.bytes().chain([0]).chain(b.bytes());
    crate::fnv1a(bytes) as u128
}

/// The WireGuard config and routes of `hosts[0]`, given the local interfaces as
/// (address/prefix, tap). Routes are (address, device), to the address of every interface and
/// host in the overlay.
fn plan(
    hosts: &[Arc<Host>],
    key: &str,
    local: &[(Cidr, String)],
) -> (String, Vec<(Ipv4Addr, String)>) {
    let n = hosts.len();
    // Shortest paths by (hops, weight) from hosts[0], and the first hop of each.
    let mut best: Vec<Option<(u32, u128)>> = vec![None; n];
    let (mut hop, mut done) = (vec![0; n], vec![false; n]);
    best[0] = Some((0, 0));
    while let Some(u) = (0..n)
        .filter(|&i| !done[i] && best[i].is_some())
        .min_by_key(|&i| best[i])
    {
        done[u] = true;
        let (h, w) = best[u].expect("reached");
        for v in 0..n {
            if done[v] || link(&hosts[u], &hosts[v]).is_none() {
                continue;
            }
            let c = (
                h + 1,
                w + weight(&hosts[u].metadata.name, &hosts[v].metadata.name),
            );
            if best[v].is_none_or(|b| c < b) {
                best[v] = Some(c);
                hop[v] = if u == 0 { v } else { hop[u] };
            }
        }
    }
    let mut routes: Vec<_> = local.iter().map(|(a, t)| (a.addr, t.clone())).collect();
    let mut taken: BTreeSet<Ipv4Addr> = routes.iter().map(|(a, _)| *a).collect();
    taken.extend(address(&hosts[0]));
    let mut allowed = vec![vec![]; n];
    // Hosts are sorted by name after this one, so the first to publish an address keeps it.
    for v in (1..n).filter(|&v| best[v].is_some()) {
        for a in address(&hosts[v]).into_iter().chain(addresses(&hosts[v])) {
            if taken.insert(a) {
                allowed[hop[v]].push(a);
                routes.push((a, WG.to_string()));
            }
        }
    }
    let mut conf = format!("[Interface]\nPrivateKey = {key}\nListenPort = {PORT}\n");
    for v in 1..n {
        let Some((endpoint, keepalive)) = link(&hosts[0], &hosts[v]) else {
            continue;
        };
        let Some(key) = hosts[v].status["network"]["publicKey"]
            .as_str()
            .and_then(wg_key)
        else {
            continue;
        };
        conf += &format!("\n[Peer]\nPublicKey = {key}\n");
        if !allowed[v].is_empty() {
            let allowed: Vec<_> = allowed[v].iter().map(|a| format!("{a}/32")).collect();
            conf += &format!("AllowedIPs = {}\n", allowed.join(", "));
        }
        if let Some(endpoint) = endpoint {
            conf += &format!("Endpoint = {endpoint}\n");
        }
        if keepalive {
            conf += "PersistentKeepalive = 25\n";
        }
    }
    (conf, routes)
}

/// An nftables table that keeps each tap to its own source address, lets it reach the overlay
/// only within its prefix, and masquerades the rest of its traffic out of the host. It drops
/// guests' traffic to link-local and WireServer, and to private addresses outside the overlay.
fn firewall(local: &[(Cidr, String)]) -> String {
    let taps: Vec<_> = local.iter().map(|(_, t)| format!("\"{t}\"")).collect();
    // Share one set across the per-tap chains instead of listing every tap in each rule.
    let devices = format!(
        "set overlay {{ type ifname; elements = {{ \"{WG}\"{} }}; }}",
        taps.iter().map(|t| format!(", {t}")).collect::<String>()
    );
    let overlay = "@overlay";
    // A withdrawn /32 can leave the default route as the next hop. Never
    // relay traffic between WireGuard and a non-overlay device.
    let mut fwd = format!(
        "oifname \"{WG}\" iifname != {overlay} drop\n\
         iifname \"{WG}\" oifname != {overlay} drop\n"
    );
    let (mut vi, mut vo, mut chains) = (vec![], vec![], String::new());
    for (a, t) in local {
        let p = a.network();
        let i = format!(
            "meta nfproto != ipv4 drop\n\
             ip saddr != {} drop\n\
             ip daddr {GUEST_DENY} drop\n\
             ip daddr {RFC1918} oifname != {overlay} drop\n\
             ip daddr {p} oifname != {overlay} drop\n\
             ip daddr != {p} oifname {overlay} drop\n",
            a.addr
        );
        let o = format!(
            "iifname {overlay} ip saddr != {p} drop\n\
             iifname != {overlay} ct state != {{ established, related }} drop\n"
        );
        vi.push(format!("\"{t}\" : jump in_{t}"));
        vo.push(format!("\"{t}\" : jump out_{t}"));
        chains += &format!("chain in_{t} {{\n{i}}}\nchain out_{t} {{\n{o}}}\n");
    }
    let mut input = String::new();
    let mut nat = String::new();
    if !local.is_empty() {
        fwd += &format!(
            "iifname vmap {{ {} }}\noifname vmap {{ {} }}\n",
            vi.join(", "),
            vo.join(", ")
        );
        let taps = format!("{{ {} }}", taps.join(", "));
        input = format!(
            "iifname {taps} udp dport 67 accept\n\
             iifname {taps} icmp type echo-request accept\n"
        );
        let addrs: Vec<_> = local.iter().map(|(a, _)| a.addr.to_string()).collect();
        nat = format!(
            "ip saddr {{ {} }} oifname != {overlay} masquerade\n",
            addrs.join(", ")
        );
    }
    input += &format!(
        "iifname {overlay} ct state {{ established, related }} accept\niifname {overlay} drop\n"
    );
    format!(
        "table inet blip {{}}\ndelete table inet blip\ntable inet blip {{\n{devices}\n\
         chain forward {{\ntype filter hook forward priority filter; policy accept;\n{fwd}}}\n\
         chain input {{\ntype filter hook input priority filter; policy accept;\n{input}}}\n\
         chain postrouting {{\ntype nat hook postrouting priority srcnat; policy accept;\n{nat}}}\n\
         {chains}}}\n"
    )
}

fn wireguard(dev: &str, conf: &str) -> Result<(), String> {
    if !Path::new("/sys/class/net").join(dev).exists() {
        run("ip", &["link", "add", dev, "type", "wireguard"])?;
    }
    let mtu = MTU.to_string();
    run("ip", &["link", "set", dev, "mtu", &mtu, "up"])?;
    feed("wg", &["syncconf", dev, "/dev/stdin"], conf)?;
    Ok(())
}

fn apply(next: &Applied, previous: Option<&Applied>, private: &str) -> Result<(), String> {
    match (configure(next, previous, private), &next.plan.mesh) {
        (Err(e), Some(mesh)) => {
            // A failed route batch or nft transaction may leave old grants in
            // place. Revoke them and retry from live state after a failed delta.
            mesh::quarantine(Some(mesh.address), &mesh.hosts)
                .map_err(|q| format!("{e}; quarantine: {q}"))?;
            if previous.is_some() {
                return configure(next, None, private);
            }
            Err(e)
        }
        (result, _) => result,
    }
}

fn configure(next: &Applied, previous: Option<&Applied>, private: &str) -> Result<(), String> {
    fs::write("/proc/sys/net/ipv4/ip_forward", "1").map_err(|e| format!("ip_forward: {e}"))?;
    let plan = &next.plan;
    let old = previous.map(|p| &p.plan);
    if old.is_none_or(|p| !Arc::ptr_eq(p, plan)) {
        if old.is_none_or(|p| p.conf != plan.conf) {
            wireguard(WG, &plan.conf)?;
        }
        if let Some(mesh) = &plan.mesh
            && old.is_none_or(|p| p.mesh != plan.mesh)
        {
            mesh::tunnels(mesh, private)?;
        }
    }
    let (delta, nft) = mesh::batches(next, previous);
    let batch = if let Some(batch) = delta {
        batch
    } else {
        let have: Vec<Value> =
            serde_json::from_str(&run("ip", &["-j", "-4", "route", "show", "proto", PROTO])?)
                .map_err(|e| format!("ip route: {e}"))?;
        let prefixes = plan.mesh.as_ref().map_or(&[][..], |m| &m.prefixes);
        route_batch(&plan.routes, prefixes, &next.taps, &have)
    };
    if !batch.is_empty() {
        feed("ip", &["-force", "-batch", "-"], &batch)?;
    }
    if !nft.is_empty() {
        feed("nft", &["-f", "-"], &nft)?;
    }
    Ok(())
}

/// Only replace routes we own. An unrelated host route must make an add fail instead.
fn route_batch(
    routes: &[(Ipv4Addr, String)],
    prefixes: &[Cidr],
    taps: &mesh::Taps,
    have: &[Value],
) -> String {
    let mut missing: BTreeMap<_, _> = routes
        .iter()
        .map(|(a, d)| (a.to_string(), d.as_str()))
        .collect();
    missing.extend(prefixes.iter().map(|p| (p.to_string(), WG)));
    missing.extend(taps.iter().map(|(a, (d, ..))| (a.to_string(), d.as_str())));
    let mut batch = String::new();
    for r in have {
        let (dst, dev) = (
            r["dst"].as_str().unwrap_or_default(),
            r["dev"].as_str().unwrap_or_default(),
        );
        let Some(dev) = interface(dev) else {
            continue;
        };
        let dst = dst.strip_suffix("/32").unwrap_or(dst);
        if dst.parse::<Ipv4Addr>().is_err() && Cidr::parse(dst).is_none() {
            continue;
        }
        match missing.remove(dst) {
            Some(d) if d == dev && r["gateway"].is_null() => {}
            Some(d) => batch += &format!("route replace {dst} dev {d} proto {PROTO}\n"),
            None => batch += &format!("route del {dst} dev {dev} proto {PROTO}\n"),
        }
    }
    for (a, d) in missing {
        batch += &format!("route add {a} dev {d} proto {PROTO}\n");
    }
    batch
}

/// The host's WireGuard private and public key, generating the private key once.
fn key(path: &Path) -> Result<(String, String), String> {
    if !path.exists() {
        let key = run("wg", &["genkey"])?;
        let tmp = path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(key.as_bytes()).and(f.sync_all()).map(|_| f));
        f.as_mut().map_err(|e| format!("{}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let key = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = key.trim();
    let key = wg_key(key).ok_or_else(|| format!("{}: invalid WireGuard key", path.display()))?;
    let public = feed("wg", &["pubkey"], &key)?;
    Ok((key, public))
}

#[cfg(test)]
#[path = "../tests/unit/net.rs"]
mod tests;
