//! Only host pings, tap -> tap, tap <-> mesh and explicit egress (plus its replies).
//! Check the actual output device even after policy routing and conntrack.

use super::*;

#[derive(Default)]
pub(super) struct Policy {
    pub agent: bool,
    pub internet: Vec<String>,
    dispatch: BTreeMap<Ipv4Addr, String>,
    tenants: String,
    marks: Vec<String>,
    receive: String,
    send: String,
}

// Disjoint CIDRs in address order. Never bridge a hole.
fn ranges(nets: &[Cidr]) -> impl Iterator<Item = (Ipv4Addr, String)> {
    nets.chunk_by(|a, b| a.last().checked_add(1) == Some(b.addr.into()))
        .map(|run| {
            let first = run[0];
            let range = match run {
                [p] if p.len == 32 => p.addr.to_string(),
                [p] => p.to_string(),
                _ => format!(
                    "{}-{}",
                    first.addr,
                    Ipv4Addr::from(run[run.len() - 1].last())
                ),
            };
            (first.addr, range)
        })
}

impl Policy {
    // Coalesce within this tenant only, using the same runs for both directions.
    pub fn tenant(&mut self, i: usize, mut nets: Vec<Cidr>) {
        nets.sort_unstable();
        let mut destinations = vec![];
        for (ip, p) in ranges(&nets) {
            self.dispatch.insert(ip, format!("{p} : jump t{i}"));
            destinations.push(p);
        }
        self.tenants += &format!(
            "chain t{i} {{ ip daddr {{ {} }} accept; }}\n",
            destinations.join(", ")
        );
    }

    pub fn peer(&mut self, slice: &str, dev: &str, id: u32) {
        self.marks.push(format!("{slice} : {id}"));
        self.receive += &format!("iifname \"{dev}\" ip daddr {slice} accept\n");
        self.send += &format!("oifname \"{dev}\" ip saddr {slice} accept\n");
    }

    pub fn render(self, address: Option<Ipv4Addr>, hosts: &str, managed: &str) -> String {
        let elements = |v: &str| {
            if v.is_empty() {
                String::new()
            } else {
                format!("elements = {{ {v} }};")
            }
        };
        let managed = elements(managed);
        let hosts = elements(hosts);
        let me = elements(&address.map(|ip| ip.to_string()).unwrap_or_default());
        let echo = "icmp type { echo-request, echo-reply } icmp code 0";
        let from_host = format!("iifname \"{WG}\" ip daddr @me ip saddr @verified {echo}");
        let internet = elements(&self.internet.join(", "));
        let mut mark = String::new();
        if !self.marks.is_empty() {
            mark = format!(
                "iifname \"bt*\" ip daddr != @managed meta mark set ip saddr map {{ {} }}",
                self.marks.join(", ")
            );
        }
        let mut dispatch = String::new();
        if !self.dispatch.is_empty() {
            let jumps: Vec<_> = self.dispatch.into_values().collect();
            dispatch = format!("ip saddr vmap {{ {} }}", jumps.join(", "));
        }
        // Only mesh taps may use the MCP socket on their own DHCP router.
        let (mcp, response) = if self.agent {
            (
                r#"iifname "bt*" iif . ip saddr @mcp iif . ip daddr @dhcp ip daddr != 255.255.255.255 tcp dport 29798 accept"#,
                r#"oifname "bt*" oif . ip saddr @dhcp oif . ip daddr @mcp tcp sport 29798 ct direction reply accept"#,
            )
        } else {
            ("", "")
        };
        let (tenants, receive, send) = (&self.tenants, &self.receive, &self.send);
        format!(
            r#"table arp blip {{}}
delete table arp blip
table arp blip {{
 set bound {{ type iface_index . ipv4_addr; }}
 set gateway {{ type iface_index . ipv4_addr . ipv4_addr; }}
 set renew {{ type iface_index . ipv4_addr . ipv4_addr; }}
 chain input {{
  type filter hook input priority filter; policy accept;
  iifname "bt*" iif . arp saddr ip @bound accept
  iifname "bt*" iif . arp saddr ip . arp daddr ip @gateway accept
  iifname "bt*" arp operation request iif . arp saddr ip . arp daddr ip @renew accept
  iifname "bt*" drop
 }}
}}
table inet blip {{}}
delete table inet blip
table inet blip {{
set managed {{ type ipv4_addr; flags interval; {managed} }}
set hosts {{ type ipv4_addr; flags interval; {hosts} }}
set verified {{ type ipv4_addr; }}
set me {{ type ipv4_addr; {me} }}
set internet {{ type ipv4_addr; flags interval; {internet} }}
set bound {{ type iface_index . ipv4_addr; }}
set mcp {{ type iface_index . ipv4_addr; }}
set renew {{ type iface_index . ipv4_addr; }}
set dhcp {{ type iface_index . ipv4_addr; }}
{tenants}
chain mesh {{
 ct status snat drop
 {dispatch}
 drop
}}
chain from_peer {{
 ip saddr @managed drop
 ip saddr {GUEST_DENY} drop
 {receive} drop
}}
chain check {{
 meta nfproto != ipv4 drop
 ip hdrlength != 5 drop
 ip frag-off & 0x3fff != 0 drop
 iifname "bt*" ip saddr 0.0.0.0 ip daddr 255.255.255.255 iif . ip daddr @dhcp udp sport 68 udp dport 67 accept
 iifname "bt*" iif . ip saddr @renew iif . ip daddr @dhcp udp sport 68 udp dport 67 accept
 iifname "bt*" iif . ip saddr != @bound drop
 {mcp}
 iifname "bt*" iif . ip daddr @dhcp udp sport 68 udp dport 67 accept
 ip daddr {GUEST_DENY} drop
 ip daddr {{ 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3 }} drop
 {from_host} accept
 fib daddr type local drop
 iifname "blip-p*" jump from_peer
 {mark}
}}
chain prerouting {{
 type filter hook prerouting priority -450; policy accept;
 iifname "bt*" jump check
 iifname "blip-*" jump check
}}
chain input {{
 type filter hook input priority filter; policy accept;
 {mcp}
 iifname "bt*" iif . ip daddr @dhcp udp sport 68 udp dport 67 accept
 iifname "bt*" drop
 {from_host} ct status & (snat | dnat) == 0 accept
 iifname "blip-*" drop
 iifname != "lo" ip daddr @me drop
}}
chain output {{
 type filter hook output priority filter; policy accept;
 {response}
 oifname "bt*" oif . ip daddr @dhcp udp sport 67 udp dport 68 accept
 oifname "bt*" drop
 oifname "{WG}" ip saddr @me ip daddr @verified {echo} ct status & (snat | dnat) == 0 accept
 oifname "blip-*" drop
 oifname != "lo" ip saddr @me drop
 oifname != "lo" ip daddr @hosts drop
}}
chain external {{
 ip daddr @managed drop
 {send} oifname "blip-*" drop
 ip daddr {RFC1918} drop
 ip daddr 100.64.0.0/10 drop
 ip saddr @internet accept
 drop
}}
chain replies {{
 ct direction != reply drop
 ct state != established drop
 ip saddr @managed drop
 {receive} iifname "blip-*" drop
 ip daddr @internet ct status snat accept
 drop
}}
chain forward {{
 type filter hook forward priority filter; policy accept;
 oifname "bt*" meta nfproto != ipv4 drop
 oifname "bt*" oif . ip daddr != @bound drop
 iifname "bt*" iif . ip saddr != @bound drop
 iifname "bt*" ct status dnat drop
 iifname "blip-*" ct status snat,dnat drop
 iifname "bt*" oifname "bt*" jump mesh
 iifname "bt*" oifname "{WG}" jump mesh
 iifname "{WG}" oifname "bt*" jump mesh
 iifname "{WG}" drop
 oifname "{WG}" drop
 iifname "bt*" jump external
 oifname "bt*" jump replies
 iifname "blip-*" drop
 oifname "blip-*" drop
}}
chain postrouting {{
 type nat hook postrouting priority srcnat; policy accept;
 iifname "bt*" ip saddr @internet oifname != "bt*" oifname != "blip-*" ip daddr != @managed masquerade
}}
chain no_snat {{
 type filter hook postrouting priority srcnat + 1; policy accept;
 oifname "blip-*" ct status snat drop
}}
}}
"#
        )
    }
}
