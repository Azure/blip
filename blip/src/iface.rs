//! The NetworkInterface control loop: a tap device for a VM, whose guest gets the interface's
//! address over DHCP.
//! The network loop routes the address once the interface is Ready.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use tenon_client::{Api, Informer, Meta, Resource};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as Lock, MutexGuard};
use tokio::task::{AbortHandle, block_in_place};

use crate::controller::{FINALIZER, Reconciler};
use crate::host::Host;
use crate::net::{self, Cidr, MTU};
use crate::run;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Iface {
    api_version: String,
    kind: String,
    pub metadata: Meta,
    pub spec: Spec,
    pub status: Value,
}

impl Resource for Iface {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

impl Iface {
    pub fn address(&self) -> Option<Cidr> {
        Cidr::new(self.spec.ip.parse().ok()?, self.spec.prefix_length)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Spec {
    #[serde(rename = "type")]
    pub kind: String,
    /// The guest's address, like 10.1.0.5.
    pub ip: String,
    /// The length of its prefix, whose first address is the guest's router.
    pub prefix_length: u8,
    /// The guest's MAC address; cloud-hypervisor picks one if empty.
    pub mac: String,
    pub dns: Vec<String>,
}

/// The name of an interface's tap device, made from its uid to fit Linux's 15 characters.
pub fn tap(uid: &str) -> String {
    let hex: String = uid
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(13)
        .collect();
    format!("bt{hex}")
}

/// The first address of the prefix, which the host holds as the guest's router.
pub fn router(addr: Ipv4Addr, len: u8) -> Ipv4Addr {
    Cidr { addr, len }.router()
}

// Only the first claim at each address can block a live interface. A remote
// claim (None) always wins, then deleting Ready taps, then namespace/name.
type Claim = (Cidr, Option<Arc<Iface>>);

fn priority(i: &Iface) -> (bool, &str, &str) {
    let m = &i.metadata;
    (m.deletion_timestamp.is_empty(), &m.namespace, &m.name)
}

#[derive(Default)]
pub struct Addresses {
    revisions: (u64, Option<u64>),
    guests: HashMap<Ipv4Addr, Claim>,
    reserved: HashMap<Ipv4Addr, Claim>,
    hosts: HashSet<Ipv4Addr>,
}

impl Addresses {
    // Sample before scanning, so an update during the scan invalidates the
    // index on the next lookup. A zero revision can't certify a cache hit.
    fn refresh(&mut self, local: u64, hosts: Option<u64>, build: impl FnOnce(&mut Self)) {
        if local != 0 && hosts != Some(0) && self.revisions == (local, hosts) {
            return;
        }
        *self = Self {
            revisions: (local, hosts),
            ..Default::default()
        };
        build(self);
    }

    fn claim(&mut self, guest: Cidr, owner: Option<Arc<Iface>>) {
        let Some(reserved) = guest.reserved() else {
            return;
        };
        // A deleting VM can still hold its tap and route until finalization.
        if owner.as_ref().is_some_and(|i| {
            !i.metadata.deletion_timestamp.is_empty() && i.status["phase"] != "Ready"
        }) {
            return;
        }
        let insert = |map: &mut HashMap<_, Claim>, ip| {
            let first = map.entry(ip).or_insert_with(|| (guest, owner.clone()));
            if owner.as_deref().map(priority) < first.1.as_deref().map(priority) {
                *first = (guest, owner.clone());
            }
        };
        insert(&mut self.guests, guest.addr);
        for ip in reserved {
            insert(&mut self.reserved, ip);
        }
    }

    fn check(&self, guest: Cidr, me: &Iface) -> Result<(), String> {
        let ip = guest.addr;
        let mine = guest
            .reserved()
            .ok_or("spec.prefixLength must be 1 to 30")?;
        if mine.contains(&ip) {
            return Err(format!(
                "{guest} is its prefix's network, router or broadcast address"
            ));
        }
        // Prefixes may overlap. Check both directions: guest against reserved
        // addresses, and its own reserved addresses against other guests.
        let claims = self
            .guests
            .get(&ip)
            .into_iter()
            .chain(self.reserved.get(&ip))
            .chain(mine.iter().filter_map(|a| self.guests.get(a)));
        for (other, owner) in claims {
            if owner
                .as_ref()
                .is_none_or(|o| o.metadata.uid != me.metadata.uid && priority(o) < priority(me))
            {
                return Err(format!(
                    "{guest} conflicts with {other}'s network, router or broadcast address"
                ));
            }
        }
        if self.hosts.contains(&ip) || mine.iter().any(|a| self.hosts.contains(a)) {
            return Err(format!("{ip} conflicts with the address of a host"));
        }
        Ok(())
    }
}

const NET: &str = "/sys/class/net";

/// The running guest can still need its old lease after a failed repair or
/// teardown. Only a successful setup and bind authorize a new attachment.
struct Link {
    spec: Spec,
    index: u32,
    dhcp: AbortHandle,
    ready: bool,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.dhcp.abort();
    }
}

#[derive(Default)]
pub struct Ready(HashMap<String, Link>);

impl Ready {
    fn index(&self, i: &Iface) -> Option<u32> {
        let link = self.0.get(&i.metadata.uid)?;
        (link.ready && link.spec == i.spec && !link.dhcp.is_finished()).then_some(link.index)
    }

    fn invalidate(&mut self, uid: &str) {
        if let Some(link) = self.0.get_mut(uid) {
            link.ready = false;
        }
    }

    fn configure(
        &mut self,
        i: &Iface,
        setup: impl FnOnce(Option<u32>) -> Result<u32, String>,
        bind: impl FnOnce() -> Result<AbortHandle, String>,
    ) -> Result<(), String> {
        let uid = &i.metadata.uid;
        let previous = self.index(i);
        self.invalidate(uid);
        let index = setup(previous)?;
        if let Some(link) = self.0.get_mut(uid)
            && link.index == index
            && link.spec.ip == i.spec.ip
            && link.spec.prefix_length == i.spec.prefix_length
            && link.spec.dns == i.spec.dns
            && !link.dhcp.is_finished()
        {
            // MAC and tap type don't affect the lease.
            if link.spec != i.spec {
                link.spec.clone_from(&i.spec);
            }
            link.ready = true;
        } else {
            let dhcp = bind()?;
            self.0.insert(
                uid.clone(),
                Link {
                    spec: i.spec.clone(),
                    index,
                    dhcp,
                    ready: true,
                },
            );
        }
        Ok(())
    }
}

// A boot may wait for a VMM. Only serialize contenders for the same set of
// device names, including different UIDs with the same truncated tap name.
const BUCKETS: usize = 32;
fn bucket(uid: &str) -> usize {
    let mut h = DefaultHasher::new();
    tap(uid).hash(&mut h);
    h.finish() as usize % BUCKETS
}

pub struct Links {
    pub inf: Arc<Informer<Iface>>,
    pub api: Api<Iface>,
    pub ready: [Lock<Ready>; BUCKETS],
}

impl Links {
    /// Check before replacing a guest, while it may still hold the device.
    pub async fn prepared(&self, i: &Iface) -> bool {
        if !attachable(i) {
            return false;
        }
        let uid = &i.metadata.uid;
        let sys = Path::new(NET).join(tap(uid));
        let ready = self.ready[bucket(uid)].lock().await;
        !crate::host::displaced()
            && ready.index(i).is_some_and(|index| {
                number(&sys, "ifindex") == Ok(index) && owned(&sys, &format!("blip:{uid}")).is_ok()
            })
    }

    /// Hold through hotplug or boot so finalize cannot race the tap handoff.
    pub async fn attach(&self, links: &[Arc<Iface>]) -> Result<Vec<MutexGuard<'_, Ready>>, String> {
        // Lock once per bucket, in a common order even for a multihomed guest.
        let mut order: Vec<_> = links.iter().map(|i| bucket(&i.metadata.uid)).collect();
        order.sort_unstable();
        order.dedup();
        let mut guards = Vec::with_capacity(order.len());
        for &b in &order {
            guards.push(self.ready[b].lock().await);
        }
        for i in links {
            let m = &i.metadata;
            let ready = &guards[order.binary_search(&bucket(&m.uid)).unwrap()];
            let live = self
                .api
                .get(&m.namespace, &m.name)
                .await
                .map_err(|e| e.to_string())?;
            if crate::host::displaced() || !current(i, &live) {
                return Err(format!("network interface {} is no longer ready", m.name));
            }
            let index = block_in_place(|| idle(Path::new(NET), &m.uid))?;
            if ready.index(i) != Some(index) {
                return Err(format!(
                    "waiting for network interface {} reconciliation",
                    m.name
                ));
            }
        }
        Ok(guards)
    }
}

fn current(i: &Iface, live: &Iface) -> bool {
    live.metadata.uid == i.metadata.uid
        && live.metadata.resource_version == i.metadata.resource_version
        && attachable(live)
}

fn attachable(i: &Iface) -> bool {
    let m = &i.metadata;
    m.deletion_timestamp.is_empty()
        && m.finalizers.iter().any(|f| f == FINALIZER)
        && i.status["phase"] == "Ready"
        && i.status["tap"] == tap(&m.uid)
}

/// Bind fabric permissions to this incarnation, not just a reusable tap name.
pub(super) fn ready_index(i: &Iface) -> Option<u32> {
    let uid = &i.metadata.uid;
    let sys = Path::new(NET).join(tap(uid));
    if !attachable(i) || uid.is_empty() {
        return None;
    }
    let index = number(&sys, "ifindex").ok()?;
    owned(&sys, &format!("blip:{uid}")).ok()?;
    Some(index)
}

pub struct Ifaces {
    pub fabric: Option<crate::fabric::Grants>,
    pub node: String,
    pub hosts: Arc<Informer<Host>>,
    pub ifaces: Arc<Links>,
    pub addresses: Mutex<Addresses>,
    pub taps: Mutex<Taps>,
}

impl Ifaces {
    fn check_address(&self, guest: Cidr, me: &Iface) -> Result<(), String> {
        let mut addresses = self.addresses.lock().unwrap();
        // Fabric slices are disjoint by construction. Host status isn't an allocator.
        let hosts = self.fabric.is_none().then(|| self.hosts.revision());
        addresses.refresh(self.ifaces.inf.revision(), hosts, |next| {
            for key in self.ifaces.inf.keys() {
                if let Some(i) = self.ifaces.inf.get(&key)
                    && let Ok(addr) = i.spec.ip.parse()
                {
                    next.claim(
                        Cidr {
                            addr,
                            len: i.spec.prefix_length,
                        },
                        Some(i),
                    );
                }
            }
            if hosts.is_some() {
                for key in self.hosts.keys() {
                    let Some(h) = self.hosts.get(&key) else {
                        continue;
                    };
                    next.hosts.extend(net::address(&h));
                    if h.metadata.name < self.node {
                        for (addr, len) in net::cidrs(&h) {
                            next.claim(Cidr { addr, len }, None);
                        }
                    }
                }
            }
        });
        addresses.check(guest, me)
    }
}

impl Reconciler for Ifaces {
    type Obj = Iface;
    const LABEL: &'static str = "operation=\"interface\"";

    async fn reconcile(&self, i: &Iface) -> Result<Value, String> {
        let (tap, mac) = (&tap(&i.metadata.uid), &i.spec.mac);
        if !matches!(i.spec.kind.as_str(), "" | "tap") {
            return Err("spec.type must be tap".into());
        }
        let pairs: Vec<_> = mac.split(':').collect();
        let hex = |p: &&str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
        if !mac.is_empty() && (pairs.len() != 6 || !pairs.iter().all(hex)) {
            return Err("spec.mac must be like 52:54:00:12:34:56".into());
        }
        let (Ok(addr), len @ 1..=30) = (i.spec.ip.parse(), i.spec.prefix_length) else {
            return Err("spec.ip must be like 10.1.0.5, and spec.prefixLength 1 to 30".into());
        };
        let address = Cidr { addr, len };
        if let Some(f) = &self.fabric
            && f.borrow().mesh.egress(address).is_none()
        {
            return Err(format!("{address} is outside this host's fabric slices"));
        }
        self.check_address(address, i)?;
        let dns: Result<Vec<Ipv4Addr>, _> = i.spec.dns.iter().map(|d| d.parse()).collect();
        let dns = dns.map_err(|_| "spec.dns must hold IPv4 addresses".to_string())?;
        let alias = format!("blip:{}", i.metadata.uid);
        let mut ready = self.ifaces.ready[bucket(&i.metadata.uid)].lock().await;
        if crate::host::displaced() {
            return Err("displaced".into());
        }
        ready.configure(
            i,
            |previous| {
                block_in_place(|| setup(tap, &alias, address.router(), previous, &self.taps))
            },
            || {
                let sock = bind_dhcp(tap).map_err(|e| format!("dhcp on {tap}: {e}"))?;
                Ok(tokio::spawn(serve_dhcp(sock, address, dns)).abort_handle())
            },
        )?;
        Ok(json!({"phase": "Ready", "tap": tap, "message": ""}))
    }

    async fn finalize(&self, i: &Iface) -> Result<(), String> {
        let uid = &i.metadata.uid;
        teardown(&self.ifaces.ready[bucket(uid)], uid, Path::new(NET)).await
    }
}

async fn teardown(links: &Lock<Ready>, uid: &str, net: &Path) -> Result<(), String> {
    // A VMM can own the bucket through vm.boot. Never stall the entire
    // network loop while waiting for it; acquire TEARDOWN last.
    let mut ready = links.lock().await;
    ready.invalidate(uid);
    let _guard = net::TEARDOWN.lock().await;
    if crate::host::displaced() {
        return Err("displaced".into());
    }
    let tap = tap(uid);
    if present(net, &tap)? {
        block_in_place(|| idle(net, uid))?;
        block_in_place(|| run("ip", &["link", "del", "dev", &tap]))?;
        if present(net, &tap)? {
            return Err(format!("tap {tap} still exists"));
        }
    }
    ready.0.remove(uid);
    Ok(())
}

fn present(net: &Path, tap: &str) -> Result<bool, String> {
    match fs::symlink_metadata(net.join(tap)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Missing sysfs is not proof that the device is gone.
            number(&net.join("lo"), "ifindex")?;
            Ok(false)
        }
        Err(e) => Err(format!("{tap}: {e}")),
    }
}

fn attr(sys: &Path, key: &str) -> Result<String, String> {
    let path = sys.join(key);
    fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn number(sys: &Path, key: &str) -> Result<u32, String> {
    attr(sys, key)?
        .trim()
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("invalid {key} on {}", sys.display()))
}

fn owned(sys: &Path, alias: &str) -> Result<(), String> {
    if attr(sys, "ifalias")?.trim_end_matches('\n') != alias {
        return Err(format!("{} has another owner", sys.display()));
    }
    let matches =
        // IFF_TAP, not a layer-3 TUN device.
        attr(sys, "tun_flags")?
            .trim()
            .strip_prefix("0x")
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .is_some_and(|flags| flags & 3 == 2);
    if !matches {
        return Err("spec.type cannot change".into());
    }
    Ok(())
}

fn idle(net: &Path, uid: &str) -> Result<u32, String> {
    let tap = tap(uid);
    let sys = net.join(&tap);
    let index = number(&sys, "ifindex")?;
    owned(&sys, &format!("blip:{uid}"))?;
    if attr(&sys, "carrier")?.trim() != "0" || number(&sys, "ifindex")? != index {
        return Err(format!("tap {tap} is in use or changed"));
    }
    Ok(index)
}

// Share one kernel dump across a burst of resyncs. Consume each observation
// once, and expire the rest well before the shortest resync (one second).
#[derive(Default)]
pub struct Taps {
    sampled: Option<Instant>,
    devices: HashMap<String, Value>,
}

impl Taps {
    fn configured(
        &mut self,
        tap: &str,
        index: u32,
        router: Ipv4Addr,
        dump: impl FnOnce() -> Result<String, String>,
    ) -> bool {
        if self
            .sampled
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
        {
            self.devices.clear();
            // If observation fails, fall back to the normal repair path.
            if let Ok(raw) = dump()
                && let Ok(devices) = serde_json::from_str::<Vec<Value>>(&raw)
            {
                for d in devices {
                    if let Some(name) = d["ifname"].as_str().filter(|n| n.starts_with("bt")) {
                        self.devices.insert(name.into(), d);
                    }
                }
            }
            self.sampled = Some(Instant::now());
        }
        let Some(d) = self.devices.remove(tap) else {
            return false;
        };
        let router = router.to_string();
        d["ifindex"] == index
            && d["mtu"] == MTU
            && d["flags"]
                .as_array()
                .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
            && d["addr_info"].as_array().is_some_and(|addrs| {
                addrs.iter().any(|a| {
                    a["family"] == "inet"
                        && a["local"] == router
                        && a["prefixlen"] == 32
                        && a["scope"] == "global"
                        && a["peer"].is_null()
                        && a["valid_life_time"] == u32::MAX
                        && a["preferred_life_time"] == u32::MAX
                })
            })
    }
}

/// Creates the tap, marked as Blip's by its alias, and makes
/// the host the guest's router: it holds the router address and answers ARP for the rest of the
/// prefix.
fn setup(
    tap: &str,
    alias: &str,
    router: Ipv4Addr,
    previous: Option<u32>,
    taps: &Mutex<Taps>,
) -> Result<u32, String> {
    let net = Path::new(NET);
    let sys = net.join(tap);
    let proxy = format!("/proc/sys/net/ipv4/conf/{tap}/proxy_arp");
    let enable_proxy = || fs::write(&proxy, "1").map_err(|e| format!("{proxy}: {e}"));
    if present(net, tap)? {
        let index = number(&sys, "ifindex")?;
        let configured = previous == Some(index)
            && taps.lock().unwrap().configured(tap, index, router, || {
                run("ip", &["-j", "-4", "addr", "show"])
            });
        // The dump never certifies ownership or a replacement device.
        owned(&sys, alias)?;
        if number(&sys, "ifindex")? != index {
            return Err(format!("tap {tap} changed"));
        }
        if configured {
            if !fs::read_to_string(&proxy).is_ok_and(|s| s.trim() == "1") {
                enable_proxy()?;
            }
            return Ok(index);
        }
    } else {
        run("ip", &["tuntap", "add", "dev", tap, "mode", "tap"])?;
    }
    let mtu = MTU.to_string();
    run(
        "ip",
        &["link", "set", "dev", tap, "mtu", &mtu, "alias", alias, "up"],
    )?;
    run(
        "ip",
        &["addr", "replace", &format!("{router}/32"), "dev", tap],
    )?;
    enable_proxy()?;
    number(&sys, "ifindex")
}

// Each tap gets a stateless DHCP server that offers just its interface address.
const MAGIC: [u8; 4] = [99, 130, 83, 99];

/// A socket on port 67 that only sees and sends packets on `tap`.
fn bind_dhcp(tap: &str) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_broadcast(true)?;
    s.bind_device(Some(tap.as_bytes()))?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], 67)).into())?;
    UdpSocket::from_std(s.into())
}

async fn serve_dhcp(sock: UdpSocket, guest: Cidr, dns: Vec<Ipv4Addr>) {
    let mut buf = [0; 1500];
    loop {
        let n = match sock.recv(&mut buf).await {
            Ok(n) => n,
            Err(e) => return eprintln!("blip: dhcp {}: {e}", guest.addr),
        };
        if crate::host::displaced() {
            return;
        }
        // The guest has no address yet, so replies are broadcast on the tap.
        if let Some(r) = reply(&buf[..n], guest, &dns) {
            drop(sock.send_to(&r, (Ipv4Addr::BROADCAST, 68)).await);
        }
    }
}

/// Answers a DISCOVER with an OFFER and a REQUEST with an ACK.
fn reply(req: &[u8], guest: Cidr, dns: &[Ipv4Addr]) -> Option<Vec<u8>> {
    if req.len() < 240 || req[0] != 1 || req[236..240] != MAGIC {
        return None;
    }
    let (mut kind, mut o) = (0, &req[240..]);
    while let [code, rest @ ..] = o {
        match (code, rest) {
            (0, _) => o = rest,
            (255, _) | (_, []) => break,
            (_, [len, rest @ ..]) => {
                let v = rest.get(..*len as usize)?;
                if *code == 53 && v.len() == 1 {
                    kind = v[0];
                }
                o = &rest[v.len()..];
            }
        }
    }
    let kind = match kind {
        1 => 2,
        3 => 5,
        _ => return None,
    };
    let mut r = vec![0; 240];
    r[0] = 2;
    r[1..3].copy_from_slice(&req[1..3]);
    r[4..8].copy_from_slice(&req[4..8]);
    r[10..12].copy_from_slice(&req[10..12]);
    r[16..20].copy_from_slice(&guest.addr.octets());
    r[28..44].copy_from_slice(&req[28..44]);
    r[236..240].copy_from_slice(&MAGIC);
    let router = guest.router().octets();
    r.extend([53, 1, kind, 54, 4]);
    r.extend(router);
    r.extend([51, 4]);
    r.extend(86400u32.to_be_bytes());
    r.extend([1, 4]);
    r.extend(guest.mask().to_be_bytes());
    r.extend([3, 4]);
    r.extend(router);
    if !dns.is_empty() {
        r.extend([6, 4 * dns.len() as u8]);
        r.extend(dns.iter().flat_map(|d| d.octets()));
    }
    r.extend([26, 2]);
    r.extend((MTU as u16).to_be_bytes());
    r.push(255);
    r.resize(r.len().max(300), 0);
    Some(r)
}

#[cfg(test)]
#[path = "../tests/unit/iface.rs"]
mod tests;
