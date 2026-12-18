#!/usr/bin/env bash
# Run from blip/: ./smoke.sh mesh. No cloud, API or VMM required.
set -euo pipefail
if (( !$# )); then
    bin=$(cargo test --locked -j "${CARGO_BUILD_JOBS:-3}" --manifest-path "$(dirname "$0")/../Cargo.toml" \
        --bin blip --no-run --message-format=json |
        jq -r 'select(.profile.test and .target.name == "blip" and .executable) | .executable')
    exec sudo -n unshare -mn -- bash "$0" "$bin"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
# The private /run holds both namespace handles and ephemeral test keys. All
# links, keys and namespaces disappear on exit, including on assertion failure.
mount -t tmpfs tmpfs /run
umask 077
ns() { ip netns exec "$@"; }
ip link add br0 type bridge
ip link set br0 up
for n in 1 2 3 4 5; do
    h=h$n
    if (( n == 3 )); then h=wan; fi
    wg genkey >"/run/$h.key"
    ip netns add "$h"
    ip link add "$h" type veth peer name lan netns "$h"
    ip link set "$h" master br0 up
    ip -n "$h" link set lo up
    ip -n "$h" link set lan up
    ip -n "$h" addr add "192.0.2.$n/24" dev lan
done
guest() { # namespace, tenant, host, address, optional tap name
    local g=$1 h=h$3 tap=${5:-bt$2$4} prefix=10.$2.$3
    ip netns add "$g"
    ip -n "$h" link add "$tap" type veth peer name eth0 netns "$g"
    ip -n "$h" link set "$tap" up
    ip -n "$h" addr add "$prefix.1/32" dev "$tap"
    ns "$h" sysctl -qw "net.ipv4.conf.$tap.proxy_arp=1"
    ip -n "$g" link set eth0 up
    ip -n "$g" addr add "$prefix.$4/24" dev eth0
    ip -n "$g" route add default via "$prefix.1"
}
guest a 1 1 2
guest b 1 1 3
guest c 1 2 2
guest web 2 1 2
guest vpn 3 1 2
guest localvpn 3 1 3
guest remote 3 2 2
guest iso 4 1 2
guest sibling 4 1 3
guest distant 4 2 2
ip -n wan link add vpn type wireguard
ns wan wg set vpn private-key /run/wan.key listen-port 51821
ip -n wan link set vpn up
for n in 1 2; do
    key=$(wg pubkey <"/run/h$n.key")
    ns wan wg set vpn peer "$key" allowed-ips "10.3.$n.0/24"
    ip -n wan route add "10.3.$n.0/24" dev vpn
done
# Upgrade a platform overlay host with both legacy port forwarding hooks.
# The first apply must remove them and still masquerade guest egress.
guest platform 5 5 2
ns h5 nft -f - <<'EOF'
table inet blip {
 chain prerouting {
  type nat hook prerouting priority dstnat;
  tcp dport 8080 dnat ip to 10.5.5.2:80
 }
 chain output {
  type nat hook output priority -100;
  tcp dport 8080 dnat ip to 10.5.5.2:80
 }
}
EOF
forwards() { ns h5 nft -j list table inet blip | jq '[.nftables[].rule.expr[]? | select(has("dnat"))] | length'; }
[[ $(forwards) == 2 ]]
for h in h1 h2 h4 h5; do
    ip -n "$h" route add default via 192.0.2.3
    ns "$h" env BLIP_TEST_NODE="$h" "$1" --ignored --exact net::mesh::tests::install
    if [[ $h == h1 || $h == h2 ]]; then [[ $(ip -n "$h" rule show | grep -c '^17700:') == 1 ]]; fi
done
[[ $(forwards) == 0 ]]
guest pending 2 1 99
table=$((0x0a030100 >> 2))
tunnel=blip-p$table
ip -n wan addr add 203.0.113.9/32 dev lo
ip -n wan addr add 10.99.0.9/32 dev lo
ip -n wan addr add 169.254.169.254/32 dev lo
ip -n wan addr add 168.63.129.16/32 dev lo
# Count before routing so even a single leaked packet without a return route fails.
ns wan nft -f - <<'EOF'
table inet test {
 chain pre {
  type filter hook prerouting priority raw;
  iifname "lan" ip protocol icmp ip saddr 192.0.2.1 ip daddr 203.0.113.9 counter accept
  iifname "lan" ip protocol icmp ip saddr 192.0.2.5 ip daddr 203.0.113.9 counter accept
  iifname "vpn" ip protocol icmp ip saddr 10.3.1.2 ip daddr 203.0.113.9 counter accept
  iifname "vpn" ip protocol icmp ip saddr 10.3.2.2 ip daddr 10.99.0.9 counter accept
  ip protocol icmp counter drop
 }
}
EOF
ok() { ns "$1" ping -nqc1 -W2 "$2" >/dev/null || { echo "unreachable: $*"; exit 1; }; }
blocked() {
    local g=$1; shift
    if ns "$g" ping -nqc1 -W0.2 "$@" >/dev/null; then echo "unexpected reachability: $g $*"; exit 1; fi
}
# h4 has no tenants and no customer tunnels.
ok h1 10.255.0.2
ok h4 10.255.0.1
ok h2 10.255.0.4
ok a 10.1.1.3
ok a 10.1.2.2
ok c 10.1.1.2
ok web 203.0.113.9
ok platform 203.0.113.9
ok vpn 203.0.113.9
ok remote 10.99.0.9
blocked web 10.99.0.9
blocked platform 10.99.0.9
# Count even one-way traffic after the source checks. Only a mesh tap can
# reach MCP on this agent host. Peer and isolated taps can both renew DHCP.
ns h1 nft -f - <<'EOF'
table inet isolation {
 chain pre {
  type filter hook prerouting priority raw;
  iifname "bt12" tcp dport 29798 counter
  iifname "bt32" udp sport 68 udp dport 67 counter accept
  iifname "bt32" tcp dport 29798 counter
  iifname "bt42" udp sport 68 udp dport 67 counter accept
  iifname "bt42" counter
 }
 chain forward {
  type filter hook forward priority filter + 1;
  iifname "bt32" counter
  oifname "bt32" counter
 }
}
EOF
for g in iso vpn; do
    router=$(ip -n "$g" route show default | awk '{print $3}')
    ns "$g" python3 - "$router" <<'PY'
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(('', 68))
    s.sendto(b'renew', (sys.argv[1], 67))
PY
done
for g in a iso vpn; do
    router=$(ip -n "$g" route show default | awk '{print $3}')
    ns "$g" timeout 1 bash -c "echo test >/dev/tcp/$router/29798" 2>/dev/null || true
done
# Force even local traffic through the DHCP router instead of depending on proxy ARP.
ip -n iso route add 10.4.1.3/32 via 10.4.1.1
ip -n vpn route add 10.3.1.3/32 via 10.3.1.1
blocked vpn 10.3.1.1
blocked vpn 10.3.1.3
blocked vpn 10.3.2.2
blocked remote 10.3.1.2
blocked vpn 10.2.1.2
blocked web 10.3.1.2
blocked vpn 192.0.2.1
blocked vpn 192.0.2.3
blocked vpn 169.254.169.254
ip -n vpn addr add 10.2.1.91/32 dev eth0
blocked vpn -I 10.2.1.91 203.0.113.9
blocked iso 10.4.1.1
blocked iso 10.4.1.3
blocked iso 10.4.2.2
blocked iso 10.2.1.2
blocked iso 203.0.113.9
blocked web 10.4.1.2
blocked distant 10.4.1.2
ip -n iso addr add 10.2.1.90/32 dev eth0
blocked iso -I 10.2.1.90 203.0.113.9
ns h1 nft -j list chain inet isolation pre | jq -e '
  [.nftables[].rule.expr[]? | .counter?.packets // empty] | .[0] > 0 and .[1:] == [1,0,1,0]'
[[ $(ns h1 nft list chain inet isolation forward | grep -c 'counter packets 0 bytes 0') == 2 ]]
# Catch one-way leaks as well as replies. Even a late SNAT must not reach WG.
ns h1 nft -f - <<'EOF'
table inet test {
 chain nat {
  type nat hook postrouting priority srcnat - 1;
  oifname "blip-wg" ip daddr 10.255.0.4 snat to 10.1.1.1
 }
 chain post {
  type filter hook postrouting priority srcnat + 2;
  oifname "blip-*" counter
 }
 chain input {
  type filter hook input priority filter + 1;
  iifname "blip-*" counter
 }
}
EOF
blocked h1 10.255.0.4
blocked h1 -I 10.1.1.1 10.255.0.2
blocked h1 10.1.2.2
blocked h1 -I "$tunnel" 203.0.113.9
ns h1 bash -c 'echo test >/dev/udp/10.255.0.2/1234' 2>/dev/null || true
blocked a 10.255.0.1
blocked web 10.255.0.2
blocked vpn 10.255.0.4
# The customer tunnel cannot claim a host address, even with the right pair.
ns wan wg set vpn peer "$(wg pubkey </run/h1.key)" allowed-ips 10.3.1.0/24,10.255.0.1/32
ip -n wan route add 10.255.0.1/32 dev vpn
ip -n wan addr add 10.255.0.4/32 dev lo
blocked wan -I 10.255.0.4 10.255.0.1
[[ $(ns h1 nft list table inet test | grep -c 'counter packets 0 bytes 0') == 2 ]]
ip -n h1 route del 10.255.0.2/32
blocked h1 10.255.0.2
blocked vpn 10.1.2.2
blocked a 10.2.1.2
blocked web 10.1.2.2
blocked a 203.0.113.9
blocked pending 203.0.113.9
blocked web 192.0.2.1
blocked web 192.0.2.2
blocked web 10.2.1.1
blocked web 169.254.169.254
blocked vpn 168.63.129.16
ip -n a addr add 10.2.1.88/32 dev eth0
blocked a -I 10.2.1.88 203.0.113.9
# Loss of the marked default, WG peer or device must never use the working
# host default, even for the same public destination as the NAT-enabled tap.
ip -n h1 route del default table "$table"
blocked vpn 203.0.113.9
ip -n h1 route add default dev "$tunnel" table "$table"
ns h1 wg set "$tunnel" peer "$(wg pubkey </run/wan.key)" remove
blocked vpn 203.0.113.9
ip -n h1 link del "$tunnel"
blocked vpn 203.0.113.9
blocked vpn 10.3.1.3
blocked vpn 10.3.2.2
ip -n h1 link del bt22
guest reused 2 1 2
ip -n h1 route add 10.2.1.2 dev bt22
blocked reused 203.0.113.9
ns wan nft -j list chain inet test pre | jq -e '
  [.nftables[].rule.expr[]? | .counter?.packets // empty] == [1,1,1,1,0]'
echo 'ok: cross-cell host pings, guest mesh, isolation, platform and fabric NAT, port forwarding removal, peer egress and route loss'
