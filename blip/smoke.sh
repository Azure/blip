#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./smoke.sh [suite]
       ./smoke.sh fabric [kvm|mshv]

  host       node registration, heartbeat and VM/Volume reconciliation (default)
  fabric-access  live enrollment and isolation with Mortise on three cells (no VMs)
  handoff    competing Mortise schedulers and cross-cell recovery (no VMs)
  agent-control  steering, guest long polls and transcript streams (no VMs)
  mshv, kvm  park a VM with Blip, verify its backend and hotplug a file-backed ext4 root
             KERNEL=/path/to/bzImage ./smoke.sh kvm  # requires static BusyBox
             KERNEL=/path/to/bzImage CH_MSHV=/path/to/cloud-hypervisor-mshv ./smoke.sh mshv

Privileged suites:
  mesh       WireGuard isolation and egress in network namespaces (no VMs)
  fabric     two-host sandbox lifecycle; see tests/fabric.sh for prerequisites
  vm         VM lifecycle, disks and snapshot replication
  pool       VM pools, claims and migration with Mortise
  net        overlay networking across six hosts in network namespaces
  storage    disk pools, Volumes and replication (RDMA_IPS='A B' requires RDMA)
  stripe     mirrored storage, kernel cache, failover, saves and repair
             BLIP_READ_MODE=complete tests fully local readers instead
  identity   VM workload JWTs over vsock (static BusyBox required)

Set KERNEL=/path/to/vmlinuz for vm, pool and net. See README.md for host requirements.
EOF
}

suite="${1-host}"
if (( $# > 1 )) && ! [[ $suite == fabric && $# == 2 && ( $2 == kvm || $2 == mshv ) ]]; then
  usage >&2; exit 2
fi
case "$suite" in
  -h|--help) usage; exit 0 ;;
  fabric-access|handoff|agent-control|mesh|fabric)
    shift
    cd "$(dirname "$0")"
    exec bash "tests/$suite.sh" "$@" ;;
  mshv|kvm)
    : "${KERNEL:?set KERNEL to a kernel image cloud-hypervisor can boot}"
    [[ -c /dev/$suite ]] || { echo "need /dev/$suite" >&2; exit 1; }
    KERNEL=$(realpath "$KERNEL")
    if [[ -n ${SHIM:-} ]]; then SHIM=$(realpath "$SHIM"); fi
    if [[ -n ${CH_MSHV:-} ]]; then CH_MSHV=$(realpath "$CH_MSHV"); fi ;;
  vm|pool|net) : "${KERNEL:?set KERNEL to a kernel image cloud-hypervisor can boot}" ;;
  host|identity|storage|stripe) ;;
  *) usage >&2; exit 2 ;;
esac

setup_network() {
  # Six Blips in network namespaces run guests that get their address over DHCP
  # and ping each other across the platform overlay.
  #
  #   dc1:  a1, and gateways g1 and g1b, which also have an endpoint on the internet
  #   dc2:  b1, and gateway g2, which also has an endpoint on the internet
  #   l1:   a laptop behind NAT on the internet, without an endpoint
  # The underlays: one switch namespace with a bridge for each network.
  ns() { sudo ip netns exec "bsk-$1" "${@:2}"; }
  for n in sw nat "${nodes[@]}"; do
    sudo ip netns add "bsk-$n"
    ns "$n" ip link set lo up
  done
  for b in dc1 dc2 inet; do
    ns sw ip link add "$b" type bridge
    ns sw ip link set "$b" up
  done
  ns sw ip addr add 198.51.100.254/24 dev inet # somewhere on the internet
  plug() { # namespace, interface, switch bridge, address
    sudo ip link add "$2" netns "bsk-$1" type veth peer name "$1-$2" netns bsk-sw
    ns "$1" ip addr add "$4" dev "$2"
    ns "$1" ip link set "$2" up
    ns sw ip link set "$1-$2" master "$3" up
  }
  plug a1 dc1 dc1 10.0.1.11/24
  plug g1 dc1 dc1 10.0.1.2/24
  plug g1 inet inet 198.51.100.1/24
  plug g1b dc1 dc1 10.0.1.3/24
  plug g1b inet inet 198.51.100.3/24
  plug b1 dc2 dc2 10.0.2.21/24
  plug g2 dc2 dc2 10.0.2.2/24
  plug g2 inet inet 198.51.100.2/24
  plug nat inet inet 198.51.100.100/24
  sudo ip link add lan netns bsk-nat type veth peer name wan netns bsk-l1
  ns nat ip addr add 192.168.0.1/24 dev lan
  ns nat ip link set lan up
  ns nat sysctl -qw net.ipv4.ip_forward=1
  ns nat nft -f - <<'EOF'
table ip nat {
  chain postrouting { type nat hook postrouting priority srcnat; oifname "inet" masquerade; }
}
EOF
  ns l1 ip addr add 192.168.0.2/24 dev wan
  ns l1 ip link set wan up
  ns l1 ip route add default via 192.168.0.1

  # Management: every host reaches Tenon on a bridge in the root namespace.
  sudo ip link add bsk-mgmt type bridge
  sudo ip addr add 10.250.0.1/24 dev bsk-mgmt
  sudo ip link set bsk-mgmt up
  i=10
  for h in "${nodes[@]}"; do
    i=$((i + 1))
    sudo ip link add mgmt netns "bsk-$h" type veth peer name "bsk-m-$h"
    sudo ip link set "bsk-m-$h" master bsk-mgmt up
    ns "$h" ip addr add "10.250.0.$i/24" dev mgmt
    ns "$h" ip link set mgmt up
  done

  addr="10.250.0.1:$port"
  tenon_certs "$tmp" IP:10.250.0.1
}

# shellcheck source=SCRIPTDIR/../tenon/scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../tenon/scripts/lib.sh"

cd "$(dirname "$0")"
case $suite in vm|pool|stripe) CRANE="${CRANE:-$(command -v crane)}" ;; esac

# Check ownership before installing any cleanup traps.
namespace=vms
attempts=600
case "$suite" in
  vm|pool|storage|stripe)
    nqn=nqn.2024-01.io.tenon.blip
    nvmet=/sys/kernel/config/nvmet
    if sudo dmsetup ls | grep -q '^blip-' || [ -e /sys/class/net/blip-wg ] ||
      compgen -G "$nvmet/subsystems/$nqn:*" >/dev/null || compgen -G "$nvmet/hosts/$nqn:*" >/dev/null; then
      echo "blip devices exist already" >&2
      exit 1
    fi
    ;;

  net)
    BUSYBOX="${BUSYBOX:-$(command -v busybox)}"
    if ip netns list | grep -q '^bsk-'; then
      echo "bsk-* network namespaces exist already" >&2
      exit 1
    fi
    ;;

  identity)
    namespace=apps
    KERNEL="${KERNEL:-/boot/vmlinuz-$(uname -r)}"
    MODULES="${MODULES:-/lib/modules/$(uname -r)}"
    if sudo dmsetup ls | grep -q '^blip-' || [ -e /sys/class/net/blip-wg ]; then
      echo "blip devices exist already" >&2
      exit 1
    fi
    ;;

esac
case "$suite" in pool|net|stripe) attempts=1200 ;; esac

tenon_args=()
case "$suite" in
  host|mshv|kvm|identity) nodes=(n1) ;;
  vm|storage) nodes=(n1 n2) ;;
  pool) nodes=(n1 n2 n3) ;;
  stripe) nodes=(n1 n2 n3 n4) ;;
  net) nodes=(a1 g1 g1b b1 g2 l1) ;;
esac

if [[ -z ${TENON_BIN:-} ]]; then
  cargo build --quiet --locked --manifest-path ../tenon/Cargo.toml --bin tenon
  TENON_BIN="${CARGO_TARGET_DIR:-$PWD/../tenon/target}/debug/tenon"
fi
BIN=${BLIP_BIN:-}
if [[ -z $BIN ]]; then
  cargo build --quiet --locked
  BIN="${CARGO_TARGET_DIR:-$PWD/target}/debug/blip"
fi
case "$suite" in
  pool|storage|stripe)
    MORTISE=${MORTISE_BIN:-}
    if [[ -z $MORTISE ]]; then
      cargo build --quiet --locked --manifest-path ../mortise/Cargo.toml
      MORTISE="${CARGO_TARGET_DIR:-$PWD/../mortise/target}/debug/mortise"
    fi
    ;;

esac

tmp="$(mktemp -d)"
run="$tmp/run"
port="$(tenon_ports 1)"
tenon="" registry="" web="" mortise=""
declare -A net_pid # Blip processes by network namespace
declare -A agents # node -> pid

stop() {
  sudo kill "${agents[$1]}" || true
  wait "${agents[$1]}" || true
  unset 'agents[$1]'
}

cleanup_nvme() {
  # Copies between the nodes: their connections, then the exports.
  for c in /sys/class/nvme/nvme*; do
    if grep -qs "^$nqn:" "$c/subsysnqn"; then echo 1 | sudo tee "$c/delete_controller" >/dev/null; fi
  done
  sudo find "$nvmet"/ports/*/subsystems -name "$nqn:*" -delete 2>/dev/null || true
  for sub in "$nvmet/subsystems/$nqn:"*; do
    if [ ! -e "$sub" ]; then continue; fi
    for ns in "$sub"/namespaces/*; do
      echo 0 | sudo tee "$ns/enable" >/dev/null
      sudo rmdir "$ns"
    done
    sudo rm -f "$sub"/allowed_hosts/*
    sudo rmdir "$sub"
  done
  sudo rmdir "$nvmet/hosts/$nqn:"* "$nvmet"/ports/442[01] 2>/dev/null || true
}

cleanup_devices() {
  local layers=$1
  # Remove devices top first, then pools, then what they are made of.
  for ((level=0; level<layers; level++)); do
    for dm in $(sudo dmsetup ls | awk '$1 ~ /^blip-/ {print $1}'); do
      sudo dmsetup remove "$dm" 2>/dev/null || true
    done
  done
  for loop in $(sudo losetup -nO NAME,BACK-FILE | awk -v t="$tmp/" 'index($2, t) == 1 {print $1}'); do
    sudo losetup -d "$loop"
  done
}

cleanup() {
  local rc=$?
  if [[ $suite == host || $suite == mshv || $suite == kvm ]]; then
    if (( rc )); then tail -n 30 "$tmp"/*.log "$run"/*/*.log >&2 || true; fi
    tenon_stop "${agents[@]}" "$tenon" ${web:+"$web"}
    for socket in "$run"/*/api.sock; do
      [[ -S $socket ]] || continue
      curl -fsS --max-time 5 --unix-socket "$socket" -X PUT http://localhost/api/v1/vmm.shutdown || true
    done
    rm -rf "$tmp"
    exit "$rc"
  fi
  if [ -n "${stalled:-}" ]; then sudo dmsetup resume "$stalled" || true; fi
  if [ "$rc" -ne 0 ]; then
    tail -n 30 "$tmp"/*.log || true
    if [ "$suite" = identity ]; then
      sudo sh -c "tail -n 20 $run/*/serial.log" || true
    fi
  fi
  if [ "$suite" = net ]; then
    if [ -n "$web" ]; then kill "$web" || true; fi
    for h in "${!net_pid[@]}"; do sudo kill "${net_pid[$h]}" 2>/dev/null || true; done
    for h in "${!net_pid[@]}"; do wait "${net_pid[$h]}" || true; done
    sudo pkill -KILL -f "path=$tmp/" || true
    for n in $(ip netns list | awk '$1 ~ /^bsk-/ {print $1}'); do sudo ip netns del "$n"; done
    sudo ip link del bsk-mgmt 2>/dev/null || true
  else
    # Mortise first, while Tenon is still there to let go of its shards.
    if [ -n "$mortise" ]; then kill "$mortise" || true; wait "$mortise" || true; fi
    for p in "${!agents[@]}"; do stop "$p"; done
    case "$suite" in
      stripe)
        for m in "$tmp"/mnt*; do sudo umount "$m" 2>/dev/null || true; done
        cleanup_nvme
        cleanup_devices 10
        links=()
        ;;
      storage)
        cleanup_nvme
        cleanup_devices 6
        ;;
      vm|pool)
        sudo pkill -KILL -f "[p]ath=$run/" || true
        sleep 0.5
        if [ "$suite" = vm ]; then sudo umount "$tmp/mnt" 2>/dev/null || true; fi
        cleanup_nvme
        cleanup_devices 6
        links=(/sys/class/net/bt*)
        ;;
      identity)
        sudo pkill -KILL -f "[p]ath=$run/" || true
        links=(/sys/class/net/bt*)
        ;;
    esac
    for p in "$registry" "$web"; do if [ -n "$p" ]; then kill "$p" || true; fi; done
    if [ "$suite" != storage ]; then
      sudo ip link del blip-wg 2>/dev/null || true
      for nic in "${links[@]}"; do
        if grep -qs '^blip:' "$nic/ifalias"; then sudo ip link del "${nic##*/}" || true; fi
      done
      sudo ip route flush proto 177 || true
      sudo nft delete table inet blip 2>/dev/null || true
    fi
  fi
  if [ -n "$tenon" ]; then tenon_stop "$tenon"; fi
  sudo rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT

wait_for() { # description, command...
  local attempt
  for ((attempt=0; attempt<attempts; attempt++)); do
    if "${@:2}" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "timed out waiting for $1" >&2
  return 1
}

wait_types() {
  local type
  for type in "$@"; do
    wait_for "the $type type" "${K[@]}" get "$type.compute.tenon.io" -n "$namespace"
  done
}

fails() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*" >&2; return 1; fi; }
obj() { "${K[@]}" get "$1.compute.tenon.io" "$2" -n "$namespace" -o jsonpath="$3"; } # kind, name, jsonpath
has() { [ "$(obj "$1" "$2" '{.status.phase}')" = "$3" ]; }
held() { [ "$(obj snapshots "$1" "{.status.hosts.$2.phase}")" = "$3" ]; } # snapshot, node, phase
gone() { ! "${K[@]}" get "$1.compute.tenon.io" "$2" -n "$namespace" >/dev/null 2>&1; }
dev() { echo "/dev/mapper/blip-$(obj "$1" "$2" '{.metadata.uid}')"; } # kind, name

start_registry() {
  reg="127.0.0.1:$(tenon_ports 1)"
  "$CRANE" registry serve --address "$reg" >"$tmp/registry.log" 2>&1 &
  registry=$!
  wait_for "registry" curl -fsS "http://$reg/v2/"
  if [ "$suite" = stripe ]; then
    tar -C "$tmp/www" -cf "$tmp/layer.tar" weights
    "$CRANE" append -f "$tmp/layer.tar" -t "$reg/fixture:v1" >/dev/null
    return
  fi
  "$CRANE" copy --platform linux/amd64 docker.io/library/busybox:1.37 "$reg/busybox:1.37" 2>/dev/null
}

serve_kernel() { # HTTPS base URL; serve the guest kernel, initramfs
  python3 - "$tmp" "$1" >"$tmp/web.log" 2>&1 <<'EOF' &
import functools, http.server, ssl, sys, urllib.parse
tmp, url = sys.argv[1], urllib.parse.urlsplit(sys.argv[2])
serve = functools.partial(http.server.SimpleHTTPRequestHandler, directory=tmp + "/www")
web = http.server.ThreadingHTTPServer((url.hostname, url.port), serve)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(tmp + "/server.crt", tmp + "/server.key")
web.socket = tls.wrap_socket(web.socket, server_side=True)
web.serve_forever()
EOF
  web=$!
  wait_for "the web server" curl -fsS --cacert "$tmp/ca.crt" -o /dev/null "$1/${2:-vmlinuz}"
}

blip() { # node, runtime directory, optional flags
  # shellcheck disable=SC2024 # the log stays the user's
  sudo CURL_CA_BUNDLE="$tmp/ca.crt" "$BIN" --config "$tmp/blip-$1.toml" --node "$1" \
    --runtime-dir "$2" --resync 1s --stop-timeout 1s \
    --state-dir "$tmp/state/$1" --crane "${CRANE:-crane}" "${@:3}" --heartbeat 1s >>"$tmp/blip-$1.log" 2>&1 &
  agents[$1]=$!
}

# The network suite binds Tenon to a management bridge reachable from every namespace.
addr="127.0.0.1:$port"
if [ "$suite" = net ]; then
  setup_network
else
  tenon_certs "$tmp"
fi

if [ "$suite" = identity ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$tmp/workload.key"
  tenon_args=(--workload-issuer "https://$addr" --workload-signing-key "$tmp/workload.key")
fi
case "$suite" in
  pool|storage|stripe)
    tenon_leaf "$tmp" m1 /CN=mortise:m1/O=mortise ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
    tenon_client_config "$tmp" "$addr" "$tmp/m1.toml" m1
    echo 'fleet = true' >>"$tmp/m1.toml"
    ;;
esac
tenon_kubeconfig "$tmp" "$addr" "$tmp/kubeconfig"
"$TENON_BIN" node --listen "$addr" --cert "$tmp/server.crt" --key "$tmp/server.key" \
  --client-ca "$tmp/ca.crt" "${tenon_args[@]}" --data "$tmp/data" >"$tmp/tenon.log" 2>&1 &
tenon=$!
tenon_wait "$tmp" "$addr" "$tenon"

K=(kubectl --kubeconfig "$tmp/kubeconfig")
manifests=(-f deploy/trd.yaml -f ../tenon/deploy/keepalive.yaml)
if [ -n "${MORTISE:-}" ]; then manifests+=(-f ../mortise/deploy/trd.yaml -f ../mortise/deploy/rbac.yaml); fi
"${K[@]}" create "${manifests[@]}" >/dev/null
for n in "${nodes[@]}"; do
  tenon_leaf "$tmp" "blip-$n" "/CN=blip:$n" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  tenon_client_config "$tmp" "$addr" "$tmp/blip-$n.toml" "blip-$n"
  sed "s/NODE/$n/g" deploy/rbac.yaml | "${K[@]}" create -f - >/dev/null
done
"${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: tenon.io/v1, kind: TenonNamespace, metadata: {name: $namespace}}
EOF

case "$suite" in
  mshv|kvm)
    # shellcheck source=SCRIPTDIR/tests/hypervisor.sh
    source tests/hypervisor.sh ;;
  host)
    # No host tools (modprobe, ip, nft, etc.) during the unprivileged test.
    start_host() {
      PATH="$tmp" "$BIN" --config "$tmp/blip-n1.toml" --node n1 --state-dir "$tmp/state" \
        --runtime-dir "$run" --heartbeat 1s "$@" >>"$tmp/blip.log" 2>&1 &
      agents[n1]=$!
    }
    start_host
    h=bliphosts.compute.tenon.io/n1
    registered() {
      "${K[@]}" get "$h" -o json | jq -e '.status.capacity.cpus > 0 and .status.storage.publicKey != null' >/dev/null &&
        "${K[@]}" get keepalives.coordination.tenon.io/n1 >/dev/null
    }
    wait_for 'combined host registration' registered
    # Lease renewals leave both the host revision and controller-owned fields untouched.
    rv=$("${K[@]}" patch "$h" --type merge -p '{"status":{"ready":true}}' -o jsonpath='{.metadata.resourceVersion}')
    renew=$("${K[@]}" get keepalives.coordination.tenon.io/n1 -o jsonpath='{.spec.renewTime}')
    renewed() { local t; t=$("${K[@]}" get keepalives.coordination.tenon.io/n1 -o jsonpath='{.spec.renewTime}') && [[ -n $t && $t != "$renew" ]]; }
    wait_for "a host heartbeat" renewed
    "${K[@]}" get "$h" -o json | jq -e --arg rv "$rv" '.metadata.resourceVersion == $rv and .status.ready' >/dev/null
    "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {name: guest, namespace: vms, labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n1}}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  boot: {kernel: {url: "https://127.0.0.1/vmlinuz"}}
  disks: [{volume: missing}]
EOF
    wait_for 'a VM waiting for its disk' has virtualmachines guest Pending
    obj virtualmachines guest '{.status.message}' | grep -q 'waiting for volume missing'
    "${K[@]}" delete virtualmachines.compute.tenon.io -n vms guest --timeout=15s >/dev/null
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: data, namespace: vms,
  labels: {compute.tenon.io/node: n1}}, spec: {sizeGiB: 1}}
EOF
    wait_for 'a Volume waiting for a disk pool' has volumes data Pending
    "${K[@]}" delete volumes.compute.tenon.io -n vms data --timeout=15s >/dev/null
    echo 'ok: Blip registers, renews and reconciles both VM and Volume'

    # Reusing state preserves storage identity, but replaces the process and
    # withdraws the old ready interval and compute capacity before renewal.
    before=$("${K[@]}" get "$h" -o json | jq -c '.status')
    tenon_stop "${agents[n1]}"
    start_host --storage-only
    replaced() {
      "${K[@]}" get "$h" keepalives.coordination.tenon.io/n1 -o json | jq -e --argjson old "$before" '
        .items[0].status as $h | .items[1].spec.state as $lease |
        $h.storageOnly and ($h.capacity == null) and ($h.ready == false) and
        ($h.storage.publicKey == $old.storage.publicKey) and
        ($h.agent != $old.agent) and ($h.agent == $lease.agent)' >/dev/null
    }
    wait_for 'storage-only restart' replaced
    echo 'ok: a storage-only restart keeps the key and replaces the node lease owner'
    ;;
  vm)
    # End-to-end smoke test: a Tenon node, Blip and real cloud-hypervisor VMs booting from
    # an image pulled from Docker Hub into a Snapshot on DiskPools of slab files and loop devices,
    # with a NetworkInterface. Blip joins this host to its overlay network while it runs. A second
    # Blip for another node on the same host copies Snapshots over NVMe/TCP, only what changed
    # since an ancestor both have, some of them encrypted and checked for integrity.
    VM=(virtualmachines.compute.tenon.io vm1 -n vms)
    get() { "${K[@]}" get "${VM[@]}" -o jsonpath="$1"; }
    phase() { [ "$(get '{.status.phase}')" = "$1" ]; }
    vmm() { cat "$run/$uid/pid"; }
    info() { sudo curl -fsS --unix-socket "$run/$uid/api.sock" http://localhost/api/v1/vm.info | jq -r "$1"; }
    is() { [ "$(info "$1")" = "$2" ]; }
    dead() { [ ! -e "/proc/$1" ]; }
    wait_types virtualmachines diskpools snapshots volumes networkinterfaces

    # $KERNEL over HTTPS, with the smoke test's server certificate.
    mkdir "$tmp/www"
    cp "$KERNEL" "$tmp/www/vmlinuz"
    sha="$(sha256sum "$KERNEL" | cut -d' ' -f1)" bad="$(printf %064d 0)"
    url="https://127.0.0.1:$(tenon_ports 1)"
    serve_kernel "$url"
    url+="/vmlinuz"

    # Disk pools of slab files and loop devices, one of them taken, and blank Volumes in one.
    on_n1="labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n1}"
    truncate -s 1G "$tmp/blank.img"
    truncate -s 64M "$tmp/ext4.img"
    /sbin/mkfs.ext4 -q "$tmp/ext4.img"
    blank="$(sudo losetup -f --show "$tmp/blank.img")"
    ext4="$(sudo losetup -f --show "$tmp/ext4.img")"
    pool() { # name, layout, devices
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: DiskPool, metadata: {name: $1, $on_n1},
  spec: {layout: $2, devices: $3}}
EOF
    }
    # Pin the root and its thin snapshots to the pool that stays assembled
    # across the later simulated reboot, even during a concurrent probe.
    pool linear Linear "[{sizeGiB: 8}, {sizeGiB: 1}, {path: $blank}]"
    pool taken Linear "[{path: $ext4}]"
    for name in scratch data; do
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume,
  metadata: {name: $name, namespace: vms, $on_n1}, spec: {sizeGiB: 1}}
EOF
    done
    "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata:
  name: vm1
  namespace: vms
  labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n1}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  boot: {kernel: {url: "$url", sha256: "$sha"}, cmdline: "console=ttyS0 panic=0"}
  disks: [{volume: scratch, readOnly: true}]
EOF
    # Neither another node's VM nor one for another provider is touched.
    for labels in "compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n2" \
      "compute.tenon.io/provider: other, compute.tenon.io/node: n1"; do
      "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {generateName: other-, namespace: vms, labels: {$labels}}
spec: {resources: {cpus: 1, memoryMiB: 256}, boot: {kernel: {url: "$url"}}}
EOF
    done
    uid="$(get '{.metadata.uid}')"
    [ "$(get '{.spec.running}')" = true ]

    blip n1 "$run"
    wait_for "linear pool Ready" has diskpools linear Ready
    [ "$(obj diskpools linear '{.status.sizeGiB}')" = 9 ]
    sudo test -f "$tmp/state/n1/slabs/$(obj diskpools linear '{.metadata.uid}')-1"
    wait_for "taken pool Failed" has diskpools taken Failed
    obj diskpools taken '{.status.message}' | grep -q "$ext4 is not blank"
    echo "ok: disk pools join slab files and devices, but not ones in use"

    wait_for "vm1 Running" phase Running
    is .state Running
    is .config.disks[0].readonly true
    wait_for "guest console output" test -s "$run/$uid/serial.log"
    is .config.payload.kernel "$run/$uid/boot-$sha"
    [ "$(find "$run" -mindepth 1 -maxdepth 1 -not -name boot | wc -l)" = 1 ]
    echo "ok: VM boots"

    H=(bliphosts.compute.tenon.io n1)
    host() { "${K[@]}" get "${H[@]}" -o json | jq -r "$1"; }
    reported() { [ "$(host .status.capacity.cpus)" = "$(nproc)" ]; }
    renewed() { [ "$("${K[@]}" get keepalives.coordination.tenon.io n1 -o jsonpath='{.spec.renewTime}')" != "$1" ]; }
    wait_for "the BlipHost" reported
    [ -n "$(host .status.info.cloudHypervisor)" ]
    mounted() { host '.status.blockDevices[] | select(.usage == "mounted") | .path' | grep -q '^/dev/'; }
    wait_for "mounted device inventory" mounted
    renewed ""
    renew="$("${K[@]}" get keepalives.coordination.tenon.io n1 -o jsonpath='{.spec.renewTime}')"
    wait_for "a renewed Keepalive" renewed "$renew"
    # Blip can concurrently update blockDevices when inventory changes.
    "${K[@]}" patch "${H[@]}" --type merge -p '{"status":{"ready":true}}' >/dev/null
    renew="$("${K[@]}" get keepalives.coordination.tenon.io n1 -o jsonpath='{.spec.renewTime}')"
    wait_for "a host heartbeat" renewed "$renew"
    [ "$(host .status.ready)" = true ]
    old="$(host .metadata.uid)"
    "${K[@]}" delete "${H[@]}" >/dev/null
    wait_for "the BlipHost again" reported
    [ "$(host .metadata.uid)" != "$old" ]
    echo "ok: the host reports its capacity and disks, and renews its Keepalive"

    pid="$(vmm)"
    stop n1
    [ -e "/proc/$pid" ]
    blip n1 "$run"
    sleep 2
    [ "$(vmm)" = "$pid" ]
    phase Running
    echo "ok: VM survives a Blip restart and is adopted"

    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"boot":{"cmdline":"console=ttyS0 panic=0 quiet"}}}' >/dev/null
    wait_for "vm1 restarted with a new cmdline" is .config.payload.cmdline "console=ttyS0 panic=0 quiet"
    phase Running
    [ "$(vmm)" != "$pid" ]
    dead "$pid"
    echo "ok: a boot change recreates the VM"

    pid="$(vmm)"
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"resources":{"cpus":2,"memoryMiB":512}}}' >/dev/null
    wait_for "vm1 resized" is .config.memory.size $((512 << 20))
    is .config.cpus.boot_vcpus 2
    [ "$(vmm)" = "$pid" ]
    phase Running
    echo "ok: CPUs and memory grow without a restart"
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"resources":{"cpus":1}}}' >/dev/null
    wait_for "vm1 lost a vCPU" is .config.cpus.boot_vcpus 1
    [ "$(vmm)" = "$pid" ]
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"resources":{"memoryMiB":256}}}' >/dev/null
    wait_for "vm1 restarted with less memory" is .config.memory.size $((256 << 20))
    [ "$(vmm)" != "$pid" ]
    dead "$pid"
    phase Running
    echo "ok: CPUs shrink without a restart, memory with one"

    pid="$(vmm)"
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"networks":[{"interface":"nic1"}]}}' >/dev/null
    wait_for "vm1 Pending" phase Pending
    get '{.status.message}' | grep -q "waiting for network interface nic1"
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: NetworkInterface,
  metadata: {name: nic1, namespace: vms, labels: {compute.tenon.io/node: n1}},
  spec: {ip: 10.123.0.5, prefixLength: 24, mac: "52:54:00:12:34:56"}}
EOF
    wait_for "nic1 Ready" has networkinterfaces nic1 Ready
    tap="$(obj networkinterfaces nic1 '{.status.tap}')"
    nic="$(obj networkinterfaces nic1 '{.metadata.uid}')"
    nic="${nic//-/}"
    [ "$tap" = "bt${nic:0:13}" ]
    wait_for "network hot-added" is '.config.net[0].tap' "$tap"
    is '.config.net[0].mac' 52:54:00:12:34:56
    wait_for "vm1 Running again" phase Running
    [ "$(vmm)" = "$pid" ]
    ip -br addr show "$tap" | grep -q '10.123.0.1/32'
    ip route show proto 177 | grep -q "10.123.0.5 dev $tap"
    sudo nft list table inet blip | grep -q "ip saddr != 10.123.0.5 drop"
    published() { [ "$(host '.status.network.interfaces[0]')" = "$1" ]; }
    wait_for "the interface published" published 10.123.0.5/24
    [ -n "$(host .status.network.publicKey)" ]
    fails "${K[@]}" create -f - <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: NetworkInterface,
  metadata: {name: nic2, namespace: vms, labels: {compute.tenon.io/node: n1}},
  spec: {ip: 10.123.0.5, prefixLength: 16}}
EOF
    echo "ok: a NetworkInterface makes a tap for a VM, routed and fenced, and keeps its address"
    "${K[@]}" delete networkinterfaces.compute.tenon.io nic1 -n vms --wait=false >/dev/null
    sleep 2
    [ -n "$(obj networkinterfaces nic1 '{.metadata.deletionTimestamp}')" ] && [ -e "/sys/class/net/$tap" ]
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"running":false}}' >/dev/null
    wait_for "nic1 removed" gone networkinterfaces nic1
    [ ! -e "/sys/class/net/$tap" ] && ! ip route show proto 177 | grep -q 10.123.0.5
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"running":true,"networks":[]}}' >/dev/null
    wait_for "vm1 Running without networks" is '.config.net | length' 0
    phase Running
    echo "ok: a NetworkInterface is removed once its VM lets go of the tap"

    pid="$(vmm)"
    disk='{"volume":"scratch","readOnly":true}'
    "${K[@]}" patch "${VM[@]}" --type=merge \
      -p "{\"spec\":{\"disks\":[$disk,{\"volume\":\"data\"}]}}" >/dev/null
    wait_for "data disk hot-added" is '.config.disks[1].path' "$(dev volumes data)"
    "${K[@]}" patch "${VM[@]}" --type=merge -p "{\"spec\":{\"disks\":[$disk]}}" >/dev/null
    wait_for "data disk hot-removed" is '.config.disks | length' 1
    is .config.disks[0].path "$(dev volumes scratch)"
    [ "$(vmm)" = "$pid" ]
    phase Running
    echo "ok: disks are hot-swapped without a restart"

    "${K[@]}" annotate "${VM[@]}" cloud-hypervisor.compute.tenon.io/bogus=true >/dev/null
    wait_for "vm1 Failed" phase Failed
    get '{.status.message}' | grep -q 'unknown annotation'
    "${K[@]}" annotate "${VM[@]}" cloud-hypervisor.compute.tenon.io/bogus- >/dev/null
    wait_for "vm1 Running again" phase Running
    echo "ok: unknown provider annotations are rejected"

    pid="$(vmm)"
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"resources":{"sharedMemory":true}}}' >/dev/null
    wait_for "vm1 restarted with shared memory" is .config.memory.shared true
    dead "$pid"
    phase Running
    echo "ok: sharedMemory recreates the VM"

    pid="$(vmm)"
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"running":false}}' >/dev/null
    wait_for "vm1 Stopped" phase Stopped
    dead "$pid"
    [ ! -e "$run/$uid/pid" ]
    "${K[@]}" patch "${VM[@]}" --type=merge -p '{"spec":{"running":true}}' >/dev/null
    wait_for "vm1 Running again" phase Running
    echo "ok: stop and start"

    pid="$(vmm)"
    sudo kill -KILL "$pid"
    wait_for "VMM restarted after a crash" is .state Running
    [ "$(vmm)" != "$pid" ]
    echo "ok: a crashed VMM is restarted"

    pid="$(vmm)"
    "${K[@]}" delete "${VM[@]}" >/dev/null
    wait_for "vm1 cleaned up" test ! -e "$run/$uid"
    dead "$pid"
    "${K[@]}" delete volumes.compute.tenon.io scratch data -n vms >/dev/null
    [ -z "$(sudo ls -A "$run/boot")" ]
    echo "ok: deleting the VM removes it"
    [ "$("${K[@]}" get virtualmachines.compute.tenon.io -n vms -o jsonpath='{.items[*].status.phase}')" = "" ]
    echo "ok: other VMs untouched"

    # Storage: an image pulled into a Snapshot, Volumes made from it, and a VM booting one.

    # vm2 downloads its kernel, at first pinned to the wrong sha256.
    "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {name: vm2, namespace: vms, $on_n1}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  boot: {kernel: {url: "$url", sha256: "$bad"}, cmdline: "console=ttyS0 root=/dev/vda rw panic=0"}
  disks: [{volume: root}]
EOF
    wait_for "vm2 Pending" has virtualmachines vm2 Pending
    obj virtualmachines vm2 '{.status.message}' | grep -q 'waiting for volume root'
    # A local registry serves busybox.
    start_registry
    objs="{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot,
  metadata: {name: busybox, namespace: vms, labels: {hosts.compute.tenon.io/n1: \"true\"}},
  spec: {image: $reg/busybox:1.37, sizeGiB: 1}}"
    for v in root copy1 copy2; do
      objs+="
---
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume,
  metadata: {name: $v, namespace: vms, $on_n1}, spec: {snapshot: busybox}}"
    done
    "${K[@]}" create -f - <<<"$objs" >/dev/null
    wait_for "busybox pulled" held busybox n1 Ready
    pool striped Striped "[{sizeGiB: 1}, {sizeGiB: 1}]"
    wait_for "striped pool Ready" has diskpools striped Ready
    striped="$(dev diskpools striped)"
    sudo dmsetup table "$striped-all" | grep -q ' striped 2 1024 '
    [ "$(obj snapshots busybox '{.status.origin}')" = n1 ]
    obj snapshots busybox '{.status.digest}' | grep -q '^sha256:'
    for v in root copy1 copy2; do wait_for "volume $v Ready" has volumes "$v" Ready; done
    mkdir "$tmp/mnt"
    sudo mount "$(dev volumes copy1)" "$tmp/mnt"
    [ -x "$tmp/mnt/bin/busybox" ]
    sudo touch "$tmp/mnt/marker"
    sudo umount "$tmp/mnt"
    sudo mount "$(dev volumes copy2)" "$tmp/mnt"
    [ -x "$tmp/mnt/bin/busybox" ] && [ ! -e "$tmp/mnt/marker" ]
    sudo umount "$tmp/mnt"
    echo "ok: an image is pulled into a Snapshot, and Volumes are copy-on-write snapshots of it"

    wait_for "vm2 Failed" has virtualmachines vm2 Failed
    obj virtualmachines vm2 '{.status.message}' | grep -q "boot.kernel: sha256 is $sha, not $bad"
    "${K[@]}" patch virtualmachines.compute.tenon.io vm2 -n vms --type=merge \
      -p "{\"spec\":{\"boot\":{\"kernel\":{\"sha256\":\"$sha\"}}}}" >/dev/null
    wait_for "vm2 Running" has virtualmachines vm2 Running
    uid="$(obj virtualmachines vm2 '{.metadata.uid}')"
    is .config.payload.kernel "$run/$uid/boot-$sha"
    wait_for "vm2 mounted its root volume" sudo grep -q 'EXT4-fs (vda): mounted' "$run/$uid/serial.log"
    echo "ok: a VM boots a downloaded kernel, once it has the pinned sha256, and the root of a volume"

    # A VM parked in the shim before it has a disk, handed a Volume while it runs.
    cp "$(shim/build.sh)" "$tmp/www/shim.cpio"
    shim="$(sha256sum "$tmp/www/shim.cpio" | cut -d' ' -f1)"
    "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {name: vm5, namespace: vms, $on_n1}
spec:
  gracePeriodSeconds: 3
  resources: {cpus: 1, memoryMiB: 256}
  boot:
    kernel: {url: "$url", sha256: "$sha"}
    initramfs: {url: "${url%/*}/shim.cpio", sha256: "$shim"}
    cmdline: "console=ttyS0 blip.root=root rw memhp_default_state=online panic=0"
EOF
    wait_for "vm5 Running" has virtualmachines vm5 Running
    uid="$(obj virtualmachines vm5 '{.metadata.uid}')"
    serial() { sudo grep -q "$1" "$run/$uid/serial.log"; }
    wait_for "vm5 parked" serial 'blip-shim: waiting for disk root'
    pid="$(vmm)"
    "${K[@]}" patch virtualmachines.compute.tenon.io vm5 -n vms --type=merge -p \
      '{"spec":{"resources":{"cpus":2,"memoryMiB":512},"disks":[{"volume":"pooled","serial":"root"}]}}' \
      >/dev/null
    wait_for "vm5 Pending" has virtualmachines vm5 Pending
    obj virtualmachines vm5 '{.status.message}' | grep -q 'waiting for volume pooled'
    start="$(date +%s%N)"
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume,
  metadata: {name: pooled, namespace: vms, $on_n1}, spec: {snapshot: busybox}}
EOF
    wait_for "vm5 on its root" serial 'blip-shim: root is vda'
    ms=$((($(date +%s%N) - start) / 1000000))
    wait_for "vm5's init" serial "can't run '/etc/init.d/rcS'"
    [ "$(vmm)" = "$pid" ]
    is .config.cpus.boot_vcpus 2
    wait_for "vm5 Running" has virtualmachines vm5 Running
    [ "$(obj virtualmachines vm5 '{.status.volumes[*]}')" = pooled ]
    # A restarted VM finds its root at once.
    sudo kill -KILL "$pid"
    wait_for "vm5 restarted" is .state Running
    [ "$(vmm)" != "$pid" ]
    wait_for "vm5 on its root again" serial 'blip-shim: root is vda'
    # busybox ignores the power button, so the VM gets its grace period, not --stop-timeout.
    start="$(date +%s)"
    "${K[@]}" delete virtualmachines.compute.tenon.io vm5 -n vms >/dev/null
    [ $(($(date +%s) - start)) -ge 3 ]
    "${K[@]}" delete volumes.compute.tenon.io pooled -n vms >/dev/null
    echo "ok: a parked VM goes on into a Volume plugged in when it is handed out (${ms} ms)"

    # Node n2, a second Blip on this host, copies Snapshots from n1 over NVMe/TCP to 127.0.0.1.
    "${K[@]}" delete virtualmachines.compute.tenon.io -n vms -l compute.tenon.io/node=n2 >/dev/null
    lo='{"spec":{"underlays":[{"name":"lo","endpoint":"127.0.0.1:51820"}]}}'
    "${K[@]}" patch bliphosts.compute.tenon.io n1 --type=merge -p "$lo" >/dev/null
    on_n2="labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n2}"
    on_both='labels: {hosts.compute.tenon.io/n1: "true", hosts.compute.tenon.io/n2: "true"}'
    "${K[@]}" create -f - >/dev/null <<EOT
apiVersion: compute.tenon.io/v1alpha1
kind: BlipHost
metadata: {name: n2, $on_n2}
spec: {underlays: [{name: lo, endpoint: "127.0.0.1:51820"}]}
---
apiVersion: compute.tenon.io/v1alpha1
kind: DiskPool
metadata: {name: n2pool, $on_n2}
spec: {devices: [{sizeGiB: 8}]}
EOT
    # Once n2 has published its storage key, it stops, and its request for busybox is made by hand.
    blip n2 "$run/n2"
    keyed() { [ -n "$(obj bliphosts n2 '{.status.storage.publicKey}')" ]; }
    wait_for "n2 published its storage key" keyed
    stop n2
    "${K[@]}" label snapshots.compute.tenon.io busybox -n vms hosts.compute.tenon.io/n2=true >/dev/null
    "${K[@]}" patch snapshots.compute.tenon.io busybox -n vms --type=merge \
      -p '{"status":{"hosts":{"n2":{"phase":"Pending","from":"n1","base":""}}}}' >/dev/null
    sub="$nqn:$(obj snapshots busybox '{.metadata.uid}'):n2"
    wait_for "busybox exported to n2" test -e "$nvmet/subsystems/$sub/allowed_hosts/$nqn:host:n2"
    [ "$(cat "$nvmet/subsystems/$sub/attr_allow_any_host")" = 0 ]
    [ "$(ls "$nvmet/subsystems/$sub/allowed_hosts")" = "$nqn:host:n2" ]
    key="$(sudo cat "$nvmet/hosts/$nqn:host:n2/dhchap_key")"
    ctrl="$(sudo cat "$nvmet/hosts/$nqn:host:n2/dhchap_ctrl_key")"
    [ "${key#DHHC-1:00:}" != "$key" ] && [ "$ctrl" != "$key" ]
    connect() { # options for /dev/nvme-fabrics, after the subsystem's address
      printf 'nqn=%s,transport=tcp,traddr=127.0.0.1,trsvcid=4420,hostid=%s,%s' "$sub" \
        "$(cat /proc/sys/kernel/random/uuid)" "$1" | sudo tee /dev/nvme-fabrics >/dev/null
    }
    fails connect "hostnqn=$nqn:host:intruder"
    fails connect "hostnqn=$nqn:host:n2"
    fails connect "hostnqn=$nqn:host:n2,dhchap_secret=$ctrl,dhchap_ctrl_secret=$key"
    if grep -qs "^$nqn:" /sys/class/nvme/nvme*/subsysnqn; then echo "an nvme controller connected" >&2; exit 1; fi
    echo "ok: only hosts that copy a snapshot may connect to it, with the secrets of their storage keys"

    # n2 copies all of busybox, then of snap1 only what copy1 changed.
    blip n2 "$run/n2"
    wait_for "busybox copied to n2" held busybox n2 Ready
    "${K[@]}" create -f - >/dev/null <<EOT
apiVersion: compute.tenon.io/v1alpha1
kind: Snapshot
metadata: {name: snap1, namespace: vms, $on_both}
spec: {volume: copy1}
EOT
    for n in n1 n2; do wait_for "snap1 on $n" held snap1 "$n" Ready; done
    [ "$(obj snapshots snap1 '{.status.origin} {.status.ancestors[*]}')" = "n1 busybox" ]
    [ "$(obj snapshots snap1 '{.status.hosts.n2.from} {.status.hosts.n2.base}')" = "n1 busybox" ]
    unexported() { [ -z "$(compgen -G "$nvmet/subsystems/$nqn:*")" ]; }
    wait_for "exports ended" unexported
    volume() { # name, node, snapshot
      "${K[@]}" create -f - >/dev/null <<EOT
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume,
  metadata: {name: $1, namespace: vms, labels: {compute.tenon.io/node: $2}}, spec: {snapshot: $3}}
EOT
    }
    volume twin1 n1 busybox && volume twin2 n2 busybox && volume far1 n1 snap1 && volume far2 n2 snap1
    for v in twin1 twin2 far1 far2; do wait_for "volume $v Ready" has volumes "$v" Ready; done
    sudo cmp "$(dev volumes twin1)" "$(dev volumes twin2)"
    sudo cmp "$(dev volumes far1)" "$(dev volumes far2)"
    [ "$(obj volumes far2 '{.status.ancestors[*]}')" = "snap1 busybox" ]
    sudo mount -o ro "$(dev volumes far2)" "$tmp/mnt"
    [ -e "$tmp/mnt/marker" ]
    sudo umount "$tmp/mnt"
    echo "ok: snapshots are copied to another host, only what changed since an ancestor both have"

    "${K[@]}" create -f - >/dev/null <<EOT
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {name: vm3, namespace: vms, $on_n2}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  disks: [{volume: far2}]
  boot: {kernel: {url: "$url", sha256: "$sha"}, cmdline: "console=ttyS0 root=/dev/vda rw panic=0"}
EOT
    wait_for "vm3 Running" has virtualmachines vm3 Running
    uid3="$(obj virtualmachines vm3 '{.metadata.uid}')"
    wait_for "vm3 mounted its root volume" sudo grep -q 'EXT4-fs (vda): mounted' "$run/n2/$uid3/serial.log"
    echo "ok: a VM on another host boots a Volume of the copy"

    # Encryption and integrity: Volumes rewritten from the plain busybox, one booted at once; a
    # Snapshot of it copied to n2 as stored, then opened with the same key there, or rewritten.
    "${K[@]}" create -f - >/dev/null <<EOT
apiVersion: compute.tenon.io/v1alpha1
kind: Volume
metadata: {name: sealed, namespace: vms, $on_n1}
spec: {snapshot: busybox, encrypted: true, integrity: Journal}
---
apiVersion: compute.tenon.io/v1alpha1
kind: Volume
metadata: {name: checked, namespace: vms, $on_n1}
spec: {snapshot: busybox, integrity: Direct}
---
apiVersion: compute.tenon.io/v1alpha1
kind: Volume
metadata: {name: zeros, namespace: vms, $on_n1}
spec: {sizeGiB: 1, encrypted: true, integrity: Direct}
---
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {name: vm4, namespace: vms, $on_n1}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  disks: [{volume: sealed}, {volume: zeros}]
  boot: {kernel: {url: "$url", sha256: "$sha"}, cmdline: "console=ttyS0 root=/dev/vda rw panic=0"}
EOT
    wait_for "vm4 Running" has virtualmachines vm4 Running
    [ "$(sudo stat -c %h "$run/boot/$sha")" = 3 ] # vm2's and vm4's links, and the cache's
    uid4="$(obj virtualmachines vm4 '{.metadata.uid}')"
    wait_for "vm4 mounted its encrypted root" sudo grep -q 'EXT4-fs (vda): mounted' "$run/$uid4/serial.log"
    sudo curl -fsS --unix-socket "$run/$uid4/api.sock" http://localhost/api/v1/vm.info |
      jq -e '.config.disks | map(.sparse) == [false, false]' >/dev/null
    wait_for "zeros written" has volumes zeros Ready
    sudo cmp -n 1073741824 "$(dev volumes zeros)" /dev/zero
    wait_for "sealed rewritten" has volumes sealed Ready
    [ "$(obj volumes sealed '{.status.encrypted} {.status.integrity}')" = "true Journal" ]
    sealed="$(dev volumes sealed)"
    sudo blkid -p "$sealed" | grep -q ext4
    [ "$(sudo blkid -p -o value -s TYPE "$sealed-raw")" != ext4 ]
    wait_for "checked rewritten" has volumes checked Ready
    checked="$(dev volumes checked)"
    sudo dd if="$checked" of=/dev/null bs=1M iflag=direct status=none
    "${K[@]}" patch volumes.compute.tenon.io checked -n vms --type=merge -p '{"spec":{"integrity":"Journal"}}' >/dev/null
    wait_for "format change refused" has volumes checked Failed
    obj volumes checked '{.status.message}' | grep -q 'format cannot change'
    "${K[@]}" patch volumes.compute.tenon.io checked -n vms --type=merge -p '{"spec":{"integrity":"Direct"}}' >/dev/null
    wait_for "checked Ready again" has volumes checked Ready
    sudo dd if=/dev/urandom of="$checked-raw" bs=1M count=1 seek=512 oflag=direct conv=notrunc status=none
    fails sudo dd if="$checked" of=/dev/null bs=1M iflag=direct status=none
    echo "ok: Volumes are rewritten encrypted or checked, and booted at once"

    "${K[@]}" create -f - >/dev/null <<EOT
apiVersion: compute.tenon.io/v1alpha1
kind: Snapshot
metadata: {name: vault, namespace: vms, $on_both}
spec: {volume: sealed}
---
apiVersion: compute.tenon.io/v1alpha1
kind: Volume
metadata: {name: opened, namespace: vms, $on_n2}
spec: {snapshot: vault, encrypted: true, integrity: Journal}
---
apiVersion: compute.tenon.io/v1alpha1
kind: Volume
metadata: {name: plain, namespace: vms, $on_n2}
spec: {snapshot: vault}
EOT
    wait_for "vault copied to n2" held vault n2 Ready
    for v in opened plain; do wait_for "volume $v Ready" has volumes "$v" Ready; done
    [ "$(obj snapshots vault '{.status.encrypted} {.status.integrity}')" = "true Journal" ]
    unkeyed() { [ -z "$(obj snapshots vault '{.status.hosts.n1.keys}')" ]; }
    wait_for "vault's sealed key dropped once copied" unkeyed
    key() { sudo awk '{print $5}' "$1/$2-$(obj "$2s" "$3" '{.metadata.uid}')"; } # state, kind, name
    [ "$(key "$tmp/state/n1" snapshot vault)" = "$(key "$tmp/state/n2" snapshot vault)" ]
    [ "$(key "$tmp/state/n2" snapshot vault)" = "$(key "$tmp/state/n2" volume opened)" ]
    [ "$(key "$tmp/state/n2" volume plain)" = - ]
    for v in opened plain; do
      sudo mount -o ro "$(dev volumes $v)" "$tmp/mnt"
      [ -x "$tmp/mnt/bin/busybox" ]
      sudo umount "$tmp/mnt"
    done
    sudo blkid -p "$(dev volumes plain)" | grep -q ext4
    opened="$(dev volumes opened)"
    [ "$(sudo blkid -p -o value -s TYPE "$opened-raw")" != ext4 ]
    sudo dd if=/dev/urandom of="$opened-raw" bs=1M count=1 seek=512 oflag=direct conv=notrunc status=none
    fails sudo dd if="$opened" of=/dev/null bs=1M iflag=direct status=none
    echo "ok: an encrypted Snapshot is copied as stored, and opened or rewritten on another host"

    # Volumes outlive the Snapshots they are made from.
    "${K[@]}" delete virtualmachines.compute.tenon.io vm3 vm4 -n vms >/dev/null
    "${K[@]}" delete volumes.compute.tenon.io twin1 twin2 far1 far2 opened plain sealed checked zeros \
      -n vms >/dev/null
    "${K[@]}" delete snapshots.compute.tenon.io snap1 vault busybox -n vms >/dev/null
    "${K[@]}" delete diskpools.compute.tenon.io n2pool >/dev/null
    wait_for "n2pool removed" gone diskpools n2pool
    if grep -qs "^$nqn:" /sys/class/nvme/nvme*/subsysnqn; then echo "nvme controllers are left" >&2; exit 1; fi
    [ -z "$(compgen -G "$nvmet/subsystems/$nqn:*")$(compgen -G "$nvmet/hosts/$nqn:*")" ]
    [ -z "$(sudo ls -A "$run/n2/boot")" ]
    [ -z "$(sudo find "$tmp/state/n2" -mindepth 1 \
  -not -path "$tmp/state/n2/wireguard.key" -not -path "$tmp/state/n2/vmm-locks" -not -path "$tmp/state/n2/storage.key" -not -path "$tmp/state/n2/slabs" \
  -not -path "$tmp/state/n2/export")" ]
    stop n2
    echo "ok: copies and their sources are removed, ending the connections"

    uid="$(obj virtualmachines vm2 '{.metadata.uid}')"
    pid="$(vmm)"
    stop n1
    # As after a reboot, the unused striped pool is gone.
    for dm in "$striped" "$striped-data" "$striped-meta" "$striped-all"; do sudo dmsetup remove "$dm"; done
    for i in 0 1; do
      slab="$tmp/state/n1/slabs/$(obj diskpools striped '{.metadata.uid}')-$i"
      sudo losetup -d "$(sudo losetup -nO NAME -j "$slab")"
    done
    blip n1 "$run"
    wait_for "striped pool put together again" test -e "$striped"
    [ "$(vmm)" = "$pid" ]
    has virtualmachines vm2 Running && has volumes root Ready
    echo "ok: pools outlive a reboot, and VMs a Blip restart"

    "${K[@]}" delete volumes.compute.tenon.io root -n vms --wait=false >/dev/null
    sleep 2
    [ -n "$(obj volumes root '{.metadata.deletionTimestamp}')" ] && [ -e "$(dev volumes root)" ]
    "${K[@]}" delete diskpools.compute.tenon.io linear --wait=false >/dev/null
    sleep 2
    [ -n "$(obj diskpools linear '{.metadata.deletionTimestamp}')" ] && [ -e "$(dev diskpools linear)" ]
    "${K[@]}" delete virtualmachines.compute.tenon.io vm2 -n vms >/dev/null
    "${K[@]}" delete volumes.compute.tenon.io copy1 copy2 -n vms >/dev/null
    for v in root copy1 copy2; do wait_for "volume $v removed" gone volumes "$v"; done
    dead "$pid"
    [ -z "$(sudo ls -A "$run/boot")" ]
    echo "ok: volumes are removed once unused, and VMs' shared kernel with the last of them"
    "${K[@]}" delete diskpools.compute.tenon.io striped taken >/dev/null
    wait_for "linear pool removed" gone diskpools linear
    [ -z "$(sudo find "$tmp/state/n1" -mindepth 1 -not -path "$tmp/state/n1/mnt" -not -path "$tmp/state/n1/slabs" \
  -not -path "$tmp/state/n1/export" \
  -not -path "$tmp/state/n1/wireguard.key" -not -path "$tmp/state/n1/vmm-locks" -not -path "$tmp/state/n1/storage.key")" ]
    [ -z "$(sudo dmsetup ls | awk '$1 ~ /^blip-/')" ]
    [ -z "$(sudo head -c 4096 "$blank" | tr -d '\0')" ]
    sudo blkid -p "$ext4" | grep -q ext4
    echo "ok: pools are removed once unused, freeing their devices"
    ;;

  pool)
    # End-to-end test of VM pools: two compute nodes, one storage-only node, and
    # Mortise running deploy/vm-pools.yaml. The pool parks VMs on n1 and n2. Claims get
    # them with their disks, from an image Snapshot or from Snapshots that earlier claims saved, and
    # save them again on deletion. All agents share one kernel here: keep one
    # exporter and one receiver per unstriped Snapshot (one configfs namespace).
    same() { [ "$("${@:2}")" = "$1" ]; } # expected output, command...
    serial() { # VM, node, text
      sudo grep -q "$3" "$run/$2/$(obj virtualmachines "$1" '{.metadata.uid}')/serial.log"
    }
    pooled() { # VMs of the pool small, by a further label selector, sorted
      "${K[@]}" get virtualmachines.compute.tenon.io -n vms -l "compute.tenon.io/pool=small$1" \
        -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort | xargs
    }
    parked() { [ "$(obj virtualmachinepools small '{.status.parked} {.status.claimed}')" = "$1" ]; }
    mark() { [ "$(sudo dd if="$1" bs=512 count=1 iflag=direct status=none | head -c 14)" = alice-was-here ]; }

    wait_for "the Controller type" "${K[@]}" get controllers.mortise.tenon.io
    "${K[@]}" create -f deploy/host-status.yaml -f deploy/vm-pools.yaml >/dev/null
    wait_types virtualmachinepools virtualmachineclaims snapshots

    # The kernel and the shim over HTTPS, and busybox from a local registry.
    mkdir "$tmp/www"
    cp "$KERNEL" "$tmp/www/vmlinuz"
    cp "$(shim/build.sh)" "$tmp/www/shim.cpio"
    sha="$(sha256sum "$KERNEL" | cut -d' ' -f1)"
    shim="$(sha256sum "$tmp/www/shim.cpio" | cut -d' ' -f1)"
    url="https://127.0.0.1:$(tenon_ports 1)"
    serve_kernel "$url"
    start_registry

    # The nodes, a disk pool on each, and busybox on n2 alone.
    objs=""
    for n in "${nodes[@]}"; do
      objs+="
---
{apiVersion: compute.tenon.io/v1alpha1, kind: BlipHost, metadata: {name: $n,
  labels: {compute.tenon.io/node: $n}}, spec: {underlays: [{name: lo, endpoint: \"127.0.0.1:51820\"}]}}
---
{apiVersion: compute.tenon.io/v1alpha1, kind: DiskPool, metadata: {name: p$n,
  labels: {compute.tenon.io/node: $n}}, spec: {devices: [{sizeGiB: 4}]}}"
    done
    "${K[@]}" create -f - >/dev/null <<EOF
$objs
---
{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot, metadata: {name: base, namespace: vms,
  labels: {hosts.compute.tenon.io/n2: "true"}}, spec: {image: $reg/busybox:1.37, sizeGiB: 1}}
EOF
    blip n3 "$run/n3" --storage-only
    blip n1 "$run/n1"
    blip n2 "$run/n2"
    "$MORTISE" --config "$tmp/m1.toml" --name m1 --heartbeat 2s >>"$tmp/m1.log" 2>&1 &
    mortise=$!
    wait_for "busybox pulled on n2" held base n2 Ready

    "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachinePool
metadata: {name: small, namespace: vms}
spec:
  parkedPerHost: 1
  copies: 2
  gracePeriodSeconds: 3
  network: {cidr: 10.42.0.0/24}
  resources: {cpus: 1, memoryMiB: 256}
  boot:
    kernel: {url: "$url/vmlinuz", sha256: "$sha"}
    initramfs: {url: "$url/shim.cpio", sha256: "$shim"}
    cmdline: "console=ttyS0 blip.root=root rw panic=0"
EOF
    wait_for "two parked VMs" parked "2 0"
    [ "$(pooled "")" = "small-n1-1 small-n2-1" ]
    for n in n1 n2; do wait_for "small-$n-1 in the shim" serial "small-$n-1" "$n" 'waiting for disk root'; done
    addresses="$("${K[@]}" get networkinterfaces.compute.tenon.io -n vms -o jsonpath='{.items[*].spec.ip}')"
    [ "$(tr ' ' '\n' <<<"$addresses" | sort | tr '\n' ' ')" = "10.42.0.2 10.42.0.3 " ]
    echo "ok: a pool parks a VM on each compute node, skipping the storage-only node"

    # alice boots busybox on n2, which has it, though n1 sorts first.
    start=$(date +%s%N)
    "${K[@]}" create -f - >/dev/null <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachineClaim
metadata: {name: alice, namespace: vms}
spec:
  pool: small
  disks:
  - {name: root, snapshot: base, save: alice-root-v1}
  - {name: data, sizeGiB: 1, save: alice-data-v1}
EOF
    wait_for "alice Ready" has virtualmachineclaims alice Ready
    ms=$((($(date +%s%N) - start) / 1000000))
    [ "$(obj virtualmachineclaims alice '{.status.virtualMachine} {.status.node}')" = "small-n2-1 n2" ]
    obj virtualmachineclaims alice '{.status.address}' | grep -q '^10\.42\.0\.[23]$'
    wait_for "alice on busybox" serial small-n2-1 n2 "can't run '/etc/init.d/rcS'"
    serial small-n2-1 n2 'blip-shim: root is vdb'
    wait_for "another VM parked on n2" parked "2 1"
    [ "$(pooled ',!compute.tenon.io/claim')" = "small-n1-1 small-n2-2" ]
    echo alice-was-here | sudo dd of="$(dev volumes alice-data)" bs=512 count=1 conv=sync oflag=direct status=none
    echo "ok: a claim gets the parked VM on the node with its root, ready in $ms ms, and the pool parks another"

    start=$(date +%s)
    "${K[@]}" delete virtualmachineclaims.compute.tenon.io alice -n vms --wait=false >/dev/null
    wait_for "alice releasing" has virtualmachineclaims alice Releasing
    wait_for "alice gone" gone virtualmachineclaims alice
    # busybox ignores the power button, so the VM gets its grace period.
    [ $(($(date +%s) - start)) -ge 3 ]
    for v in small-n2-1 alice-root alice-data; do
      wait_for "$v gone" eval "gone virtualmachines $v && gone volumes $v && gone networkinterfaces $v"
    done
    for s in alice-root-v1 alice-data-v1; do
      [ "$(obj snapshots "$s" '{.status.origin}')" = n2 ]
      wait_for "$s on n1" held "$s" n1 Ready
    done
    [ "$(obj snapshots alice-root-v1 '{.status.ancestors[*]}')" = base ]
    echo "ok: deleting the claim honors the grace period and replicates both saved disks"

    # bob starts from what alice saved: both nodes have it, and n1 sorts first.
    "${K[@]}" create -f - >/dev/null <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachineClaim
metadata: {name: bob, namespace: vms}
spec:
  pool: small
  disks:
  - {name: root, snapshot: alice-root-v1, save: bob-root-v2}
  - {name: data, snapshot: alice-data-v1}
EOF
    wait_for "bob Ready" has virtualmachineclaims bob Ready
    [ "$(obj virtualmachineclaims bob '{.status.virtualMachine} {.status.node}')" = "small-n1-1 n1" ]
    wait_for "bob on alice's root" serial small-n1-1 n1 "can't run '/etc/init.d/rcS'"
    mark "$(dev volumes bob-data)"
    echo "ok: a claim of saved Snapshots gets them on another node"

    # A new template replaces the parked VMs, but not bob's.
    bob="$(obj virtualmachines small-n1-1 '{.metadata.uid}')"
    old="$(pooled ',!compute.tenon.io/claim')"
    memory() {
      "${K[@]}" get virtualmachines.compute.tenon.io -n vms -l 'compute.tenon.io/pool=small,!compute.tenon.io/claim' \
        -o jsonpath='{.items[*].spec.resources.memoryMiB}'
    }
    "${K[@]}" patch virtualmachinepools.compute.tenon.io small -n vms --type=merge \
      -p '{"spec":{"resources":{"memoryMiB":320}}}' >/dev/null
    wait_for "VMs parked anew" same "320 320" memory
    wait_for "the new VMs running" parked "2 1"
    for v in $old; do gone virtualmachines "$v"; done
    [ "$(obj virtualmachines small-n1-1 '{.metadata.uid} {.status.phase}')" = "$bob Running" ]
    echo "ok: a new template parks VMs anew, and leaves claimed ones be"

    "${K[@]}" delete virtualmachineclaims.compute.tenon.io bob -n vms --wait=false >/dev/null
    wait_for "bob gone" gone virtualmachineclaims bob
    wait_for "bob-root-v2 on n2" held bob-root-v2 n2 Ready
    [ "$(obj snapshots bob-root-v2 '{.status.origin} {.status.ancestors[*]}')" = "n1 alice-root-v1 base" ]
    [ "$(obj snapshots bob-root-v2 '{.status.hosts.n2.from} {.status.hosts.n2.base}')" = "n1 alice-root-v1" ]
    echo "ok: saving again copies only what changed since the Snapshot the claim started from"

    "${K[@]}" label snapshots.compute.tenon.io base -n vms hosts.compute.tenon.io/n3=true >/dev/null
    wait_for "base on storage-only n3" held base n3 Ready
    echo "ok: the storage-only node takes a replica without parking a VM"

    "${K[@]}" delete virtualmachinepools.compute.tenon.io small -n vms >/dev/null
    wait_for "parked VMs gone" same "" pooled ""
    wait_for "interfaces gone" same "" "${K[@]}" get networkinterfaces.compute.tenon.io -n vms -o name
    "${K[@]}" delete snapshots.compute.tenon.io --all -n vms --wait=false >/dev/null
    "${K[@]}" delete diskpools.compute.tenon.io pn1 pn2 pn3 --wait=false >/dev/null
    for p in pn1 pn2 pn3; do wait_for "pool $p gone" gone diskpools "$p"; done
    errors="$("${K[@]}" get controllers.mortise.tenon.io vm-pools -o json | jq -c '.status.errors // {}')"
    if [ "$errors" != "{}" ]; then echo "vm-pools errors: $errors" >&2; exit 1; fi
    echo "ok: deleting the pool removes its parked VMs; Snapshots and disk pools go too"
    ;;

  net)
    # The guests' kernel and initramfs over HTTPS, with Tenon's server certificate.
    mkdir "$tmp/www"
    cp "$KERNEL" "$tmp/www/vmlinuz"
    www="https://10.250.0.1:$(tenon_ports 1)"
    serve_kernel "$www"
    wait_for "the BlipHost type" "${K[@]}" get bliphosts.compute.tenon.io
    host() { # name, overlay address, underlays
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: BlipHost,
  metadata: {name: $1, labels: {compute.tenon.io/node: $1}},
  spec: {address: $2, underlays: $3}}
EOF
    }
    host a1 10.255.0.11 "[{name: dc1}]"
    host g1 10.255.0.2 \
      "[{name: dc1, endpoint: '10.0.1.2:51820'}, {name: inet, endpoint: '198.51.100.1:51820'}]"
    host g1b 10.255.0.3 \
      "[{name: dc1, endpoint: '10.0.1.3:51820'}, {name: inet, endpoint: '198.51.100.3:51820'}]"
    host b1 10.255.0.21 "[{name: dc2}]"
    host g2 10.255.0.22 \
      "[{name: dc2, endpoint: '10.0.2.2:51820'}, {name: inet, endpoint: '198.51.100.2:51820'}]"
    host l1 10.255.0.31 "[{name: inet}]"
    start() { # host
      # shellcheck disable=SC2024 # the log stays the user's
      sudo CURL_CA_BUNDLE="$tmp/ca.crt" ip netns exec "bsk-$1" "$BIN" --config "$tmp/blip-$1.toml" \
        --node "$1" --runtime-dir "$tmp/run-$1" --state-dir "$tmp/state-$1" \
        --resync 1s --stop-timeout 1s --heartbeat 1s >>"$tmp/$1.log" 2>&1 &
      net_pid[$1]=$!
    }
    for h in "${nodes[@]}"; do start "$h"; done

    # Guests boot into busybox, configure their network over DHCP and log each
    # round of pings to the serial console.
    mkdir -p "$tmp/initrd/bin" "$tmp/initrd/dev" "$tmp/initrd/proc"
    cp "$BUSYBOX" "$tmp/initrd/bin/busybox"
    cat >"$tmp/initrd/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev
exec >/dev/console 2>&1
mount -t proc proc /proc
ip link set lo up
ip link set eth0 up
udhcpc -q -n -t 60 -T 1 -O mtu -i eth0 -s /dhcp.sh
targets="$(tr ' ' '\n' </proc/cmdline | sed -n 's/^ping=//p' | tr , ' ')"
r=0
while true; do
  r=$((r + 1))
  line="round $r:"
  for t in $targets; do
    if ping -c 1 -W 1 "$t" >/dev/null 2>&1; then line="$line $t=ok"; else line="$line $t=fail"; fi
  done
  echo "$line"
  sleep 1
done
EOF
    cat >"$tmp/initrd/dhcp.sh" <<'EOF'
#!/bin/sh
case "$1" in bound | renew)
  ip addr flush dev "$interface"
  ip addr add "$ip/$mask" dev "$interface"
  ip link set dev "$interface" mtu "$mtu"
  ip route add default via "$router" dev "$interface"
  echo "dhcp: $ip/$mask router $router mtu $mtu"
  ;;
esac
EOF
    chmod +x "$tmp/initrd/init" "$tmp/initrd/dhcp.sh"
    (cd "$tmp/initrd" && find . | cpio -o -H newc --quiet) >"$tmp/www/initrd.cpio"

    declare -A on
    guest() { # name, host, address/prefix length, addresses to ping
      on[$1]=$2
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: NetworkInterface,
  metadata: {name: $1, namespace: vms, labels: {compute.tenon.io/node: $2}},
  spec: {ip: ${3%/*}, prefixLength: ${3#*/}}}
---
{apiVersion: compute.tenon.io/v1alpha1, kind: VirtualMachine,
  metadata: {name: $1, namespace: vms,
    labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: $2}},
  spec: {resources: {cpus: 1, memoryMiB: 128}, networks: [{interface: $1}],
    boot: {kernel: {url: "$www/vmlinuz"}, initramfs: {url: "$www/initrd.cpio"},
      cmdline: "console=ttyS0 quiet ping=$4"}}}
EOF
    }
    guest va a1 10.1.0.11/24 10.1.0.1,10.1.0.12,10.1.0.13,10.1.0.21,10.1.0.31,10.2.0.11
    guest va2 a1 10.1.0.12/24 10.1.0.11
    guest vg g1 10.1.0.13/24 198.51.100.254
    guest vb b1 10.1.0.21/24 10.1.0.11
    guest vl l1 10.1.0.31/24 10.1.0.21
    guest vx a1 10.2.0.11/24 10.2.0.1,10.1.0.11

    last() { # guest: its latest round of pings
      local uid
      uid="$("${K[@]}" get virtualmachines.compute.tenon.io "$1" -n vms -o jsonpath='{.metadata.uid}')"
      sudo grep -a '^round' "$tmp/run-${on[$1]}/$uid/serial.log" | tail -n 1
    }
    reaches() { # guest, then address=ok or address=fail for each address it pings
      local line
      line="$(last "$1")"
      for r in "${@:2}"; do [[ "$line" == *" $r"* ]] || return 1; done
    }
    wait_for "va's pings" reaches va 10.1.0.1=ok 10.1.0.12=ok 10.1.0.13=ok
    echo "ok: guests get their address over DHCP and reach their router, the same host and underlay"
    wait_for "va to reach vb through two gateways" reaches va 10.1.0.21=ok
    wait_for "vb to reach va" reaches vb 10.1.0.11=ok
    echo "ok: guests on different underlays reach each other through gateways"
    wait_for "va to reach the laptop" reaches va 10.1.0.31=ok
    wait_for "the laptop to reach vb" reaches vl 10.1.0.21=ok
    ns g2 wg show blip-wg endpoints | grep -q '198.51.100.100:'
    echo "ok: a host behind NAT dials the gateways"
    wait_for "vx's pings" reaches vx 10.2.0.1=ok 10.1.0.11=fail
    reaches va 10.2.0.11=fail
    wait_for "vg to reach the internet" reaches vg 198.51.100.254=ok
    echo "ok: prefixes are kept apart, and traffic leaving the overlay is masqueraded"

    # Fail the gateway a1 uses to reach vb: traffic moves to the other one.
    via() { ns a1 wg show blip-wg allowed-ips | awk '/10\.1\.0\.21\/32/ {print $1}'; }
    key() { "${K[@]}" get bliphosts.compute.tenon.io "$1" -o jsonpath='{.status.network.publicKey}'; }
    if [ "$(via)" = "$(key g1)" ]; then down=g1 up=g1b; else down=g1b up=g1; fi
    [ "$(via)" = "$(key "$down")" ]
    sudo kill "${net_pid[$down]}"
    wait "${net_pid[$down]}" || true
    unset "net_pid[$down]"
    ns "$down" ip link del blip-wg
    "${K[@]}" patch bliphosts.compute.tenon.io "$down" --type merge -p '{"status":{"ready":false}}' >/dev/null
    moved() { [ "$(via)" = "$(key "$up")" ]; }
    wait_for "a1 to route through $up" moved
    round() { last va | sed -n 's/^round \([0-9]*\):.*/\1/p'; }
    r="$(round)"
    after() { [ "$(round)" -gt "$((r + 1))" ] && reaches va 10.1.0.21=ok 10.1.0.31=ok; }
    wait_for "va to reach vb and the laptop again" after
    echo "ok: traffic routes around a gateway that is down"
    ;;

  identity)
    if [[ -z ${TOKEN_BIN:-} ]]; then
      RUSTFLAGS="-C target-feature=+crt-static" cargo build --quiet --release --locked \
        --manifest-path ../client/Cargo.toml --example token --target x86_64-unknown-linux-gnu
      TOKEN_BIN="${CARGO_TARGET_DIR:-$PWD/../client/target}/x86_64-unknown-linux-gnu/release/examples/token"
    fi
    serial() { sudo grep -qF "$2" "$run/$1/serial.log"; }    # uid, text
    wait_types virtualmachines networkinterfaces volumes
    blip n1 "$run"
    mkdir -p "$tmp/initrd/"{bin,lib,dev} "$tmp/www"
    cp "$TOKEN_BIN" "$tmp/initrd/bin/token"
    cp "${BUSYBOX:-$(command -v busybox)}" "$tmp/initrd/bin/busybox"
    ln -s busybox "$tmp/initrd/bin/sh"

    for m in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
      ko="$MODULES/kernel/net/vmw_vsock/$m.ko"
      if [ -e "$ko.zst" ]; then zstd -qdc "$ko.zst" >"$tmp/initrd/lib/$m.ko"; fi
      if [ -e "$ko" ]; then cp "$ko" "$tmp/initrd/lib/$m.ko"; fi
    done
    cat >"$tmp/initrd/init" <<'EOF'
#!/bin/sh
export PATH=/bin
/bin/busybox --install -s /bin
mkdir -p /proc /sys
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
for m in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  if [ -e "/lib/$m.ko" ]; then insmod "/lib/$m.ko"; fi
done
# Print the claims only, never the bearer token.
token payments | cut -d. -f2 | tr '_-' '/+' | sed 's/$/==/' | base64 -d
echo
exec sleep 1000000
EOF
    chmod 755 "$tmp/initrd/init"
    (cd "$tmp/initrd" && find . | cpio --quiet --reproducible -o -H newc -R 0:0) >"$tmp/www/initrd"
    # shellcheck disable=SC2024 # only reading the kernel needs root
    sudo cat "$KERNEL" >"$tmp/www/vmlinuz"
    url="https://127.0.0.1:$(tenon_ports 1)"
    serve_kernel "$url"
    "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata:
  name: vm
  namespace: apps
  labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n1}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  boot:
    kernel: {url: "$url/vmlinuz", sha256: "$(sha256sum "$tmp/www/vmlinuz" | cut -d' ' -f1)"}
    initramfs: {url: "$url/initrd", sha256: "$(sha256sum "$tmp/www/initrd" | cut -d' ' -f1)"}
    cmdline: "console=ttyS0 panic=0"
EOF
    wait_for "vm Running" has virtualmachines vm Running
    vm="$(obj virtualmachines vm '{.metadata.uid}')"
    [ "$(sudo stat -c %a "$run/$vm/vsock.sock_29797")" = 600 ]
    wait_for "vm's identity" serial "$vm" "platform/virtualmachines/$vm"
    echo "ok: a VM gets its own JWT over vsock"

    "${K[@]}" patch virtualmachines.compute.tenon.io vm -n apps --type=merge \
      -p '{"spec":{"running":false}}' >/dev/null
    wait_for "vm Stopped" has virtualmachines vm Stopped
    [ ! -e "$run/$vm/vsock.sock_29797" ]
    "${K[@]}" delete virtualmachines.compute.tenon.io vm -n apps >/dev/null
    wait_for "vm deleted" gone virtualmachines vm
    [ ! -e "$run/$vm" ]
    echo "ok: stopped and deleted workloads lose their identity sockets"
    ;;
  storage)
    wait_types diskpools volumes snapshots bliphosts
    wait_for "the Controller type" "${K[@]}" get controllers.mortise.tenon.io
    "${K[@]}" create -f deploy/host-status.yaml >/dev/null
    "$MORTISE" --config "$tmp/m1.toml" --name m1 --heartbeat 2s >>"$tmp/m1.log" 2>&1 &
    mortise=$!
    storage_only() {
      [ "$(obj bliphosts "$1" '{.status.ready} {.status.storageOnly}')" = 'true true' ]
    }
    # Optional two-address test on a disposable kernel with RDMA configured.
    ip1=127.0.0.1 ip2=127.0.0.1 args=()
    if [[ -n ${RDMA_IPS:-} ]]; then
      read -r ip1 ip2 extra <<<"$RDMA_IPS"
      [[ $ip1 =~ ^[0-9.]+$ && $ip2 =~ ^[0-9.]+$ && $ip1 != "$ip2" && -z $extra ]]
      args=(--rdma-underlay test)
    fi
    for n in n1 n2; do
      if [[ $n == n1 ]]; then address=$ip1; else address=$ip2; fi
      blip "$n" "$run/$n" --storage-only "${args[@]}"
      wait_for "storage-only registration on $n" storage_only "$n"
      "${K[@]}" patch bliphosts.compute.tenon.io "$n" --type=merge \
        -p "{\"spec\":{\"underlays\":[{\"name\":\"test\",\"endpoint\":\"$address:51820\"}]}}" >/dev/null
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: DiskPool, metadata: {name: p$n,
  labels: {compute.tenon.io/node: $n}}, spec: {devices: [{sizeGiB: 2}]}}
EOF
    done
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: source, namespace: vms,
  labels: {compute.tenon.io/node: n1}}, spec: {sizeGiB: 1}}
EOF
    wait_for 'source Volume' has volumes source Ready
    src=$(dev volumes source)
    sudo dd if=/dev/urandom of="$src" bs=1M count=1 conv=fsync status=none
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot, metadata: {name: saved, namespace: vms,
  labels: {hosts.compute.tenon.io/n1: "true", hosts.compute.tenon.io/n2: "true"}}, spec: {volume: source}}
---
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: restored, namespace: vms,
  labels: {compute.tenon.io/node: n2}}, spec: {snapshot: saved}}
EOF
    wait_for 'replicated Snapshot' held saved n2 Ready
    wait_for 'restored Volume' has volumes restored Ready
    sudo cmp -n 1048576 "$src" "$(dev volumes restored)"
    if [[ -n ${RDMA_IPS:-} ]]; then grep 'connected via rdma ' "$tmp/blip-n2.log"; fi
    # Crash after suspending an origin. On restart its only reconciliation is
    # deletion, which must wait for the existing reader to drain.
    stop n1
    stalled=${src##*/}
    # shellcheck disable=SC2024 # keep the captured bytes owned by the test user
    sudo bash -ec 'exec 3<"$1"; dmsetup suspend "$1"; dd bs=1M count=1 iflag=direct,fullblock status=none <&3' \
      _ "$src" >"$tmp/through-restart" &
    reader=$!
    paused() { sudo dmsetup info -c --noheadings -o attr "$stalled" | grep -q 'L-sw'; }
    wait_for 'paused origin' paused
    "${K[@]}" delete volumes.compute.tenon.io -n vms source --wait=false >/dev/null
    blip n1 "$run/n1" --storage-only "${args[@]}"
    wait_for 'reader drain' gone volumes source
    wait "$reader"
    stalled=''
    sudo cmp -n 1048576 "$tmp/through-restart" "$(dev volumes restored)"
    echo 'ok: restart releases a suspended origin before deleting it'
    "${K[@]}" delete volumes.compute.tenon.io -n vms restored >/dev/null
    "${K[@]}" delete snapshots.compute.tenon.io -n vms saved >/dev/null
    "${K[@]}" delete diskpools.compute.tenon.io pn1 pn2 >/dev/null
    echo 'ok: two storage-only hosts register, provision and replicate'
    ;;

  stripe)
    args=()
    policy=OnDemand
    if [[ ${BLIP_READ_MODE:-} == complete ]]; then
      args=(--read-mode complete)
      policy=Hydrate
    fi
    wait_types snapshots volumes diskpools
    wait_for "the Controller type" "${K[@]}" get controllers.mortise.tenon.io
    "${K[@]}" create -f deploy/host-status.yaml -f deploy/stripes.yaml >/dev/null
    "$MORTISE" --config "$tmp/m1.toml" --name m1 --heartbeat 2s >>"$tmp/m1.log" 2>&1 &
    mortise=$!
    mkdir "$tmp/www" "$tmp/mnt"
    head -c 67108871 /dev/urandom >"$tmp/www/weights"
    storage() {
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: BlipHost, metadata: {name: $1,
  labels: {compute.tenon.io/node: $1}}, spec: {underlays: [{name: lo, endpoint: "127.0.0.1:51820"}]}}
---
{apiVersion: compute.tenon.io/v1alpha1, kind: DiskPool, metadata: {name: p$1,
  labels: {compute.tenon.io/node: $1}}, spec: {devices: [{sizeGiB: 3}]}}
EOF
      blip "$1" "$run/$1" --storage-only "${args[@]}"
    }
    striped() { [ "$(obj snapshots "$1" '{.status.striping.phase}')" = "$2" ]; }
    storage n1
    storage n2
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: source, namespace: vms,
  labels: {compute.tenon.io/node: n1}}, spec: {sizeGiB: 1}}
EOF
    wait_for 'source' has volumes source Ready
    sudo dd if="$tmp/www/weights" of="$(dev volumes source)" bs=1M count=64 conv=fsync status=none
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot, metadata: {name: data, namespace: vms,
  labels: {}}, spec: {volume: source, striping: {width: 3, cachePolicy: $policy}}}
EOF
    wait_for 'three storage hosts required' striped data Pending
    storage n3
    wait_for 'striped thin snapshot' striped data Ready
    uid=$(obj snapshots data '{.metadata.uid}')
    for n in n1 n2 n3; do wait_for "$n shard" held data "$n" Stored; done
    sudo python3 - "$tmp/state" "$uid" "$policy" "$(obj snapshots data '{.status.striping.slots[*].node}')" <<'PY'
import pathlib, sys
root, uid, policy, slots = sys.argv[1:]
assert sorted(slots.split()) == ['n1', 'n2', 'n3']
for slot, node in enumerate(slots.split()):
    marks = (pathlib.Path(root) / node / f'snapshot-{uid}-shard.ready').read_bytes()
    full = policy == 'OnDemand' and node == 'n1'
    assert marks == bytes(full or slot in (i % 3, (i + 1) % 3) for i in range(256)), node
PY
    echo 'ok: both durable owners per chunk and a full OnDemand origin'
    if [[ $policy == Hydrate ]]; then
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot, metadata: {name: lazy, namespace: vms,
  labels: {hosts.compute.tenon.io/n2: "true"}}, spec: {volume: source, striping: {width: 3, cachePolicy: OnDemand}}}
---
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: lazy, namespace: vms,
  labels: {compute.tenon.io/node: n2}}, spec: {snapshot: lazy}}
EOF
      wait_for 'OnDemand shard storage' striped lazy Ready
      wait_for 'storage without backfill' held lazy n2 Stored
      wait_for 'OnDemand rejection' has volumes lazy Failed
      obj volumes lazy '{.status.message}' | grep -q 'OnDemand striped readers require'
      "${K[@]}" delete volumes.compute.tenon.io -n vms lazy >/dev/null
      "${K[@]}" delete snapshots.compute.tenon.io -n vms lazy >/dev/null
      echo 'ok: complete hosts store OnDemand shards but refuse lazy mounts'
    fi
    storage n4
    "${K[@]}" label snapshots.compute.tenon.io -n vms data hosts.compute.tenon.io/n4=true >/dev/null
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: clone, namespace: vms,
  labels: {compute.tenon.io/node: n4}}, spec: {snapshot: data}}
EOF
    if [[ $policy == OnDemand ]]; then
      wait_for 'writable clone' has volumes clone Copying
      disk=$(dev volumes clone)
      read_dm=$(sudo dmsetup ls --target cache | awk -v id="$uid" 'index($1, id) {print $1}')
      [[ -n $read_dm ]]
      sudo dmsetup table "$read_dm" | grep -q '128 1 writethrough smq'
      # Repeat direct reads: the kernel should promote hot blocks without
      # publishing any of them as durable shard data.
      hot() {
        sudo dd if="$disk" iflag=direct bs=64K count=128 status=none | cmp -n $((8<<20)) "$tmp/www/weights" - || return 1
        sudo dmsetup status "$read_dm" | awk '$8 > 0 && $9 > 0 && $13 > 0 {ok=1} END {exit !ok}'
      }
      wait_for 'hot blocks promoted' hot
      sudo cmp -n 256 /dev/zero "$tmp/state/n4/snapshot-$uid-shard.ready"
      echo 'ok: dm-cache promotions, hits and misses without durable marks'
      stop n4
      sudo timeout 10 cmp -n $((8<<20)) -i $((8<<20)) "$tmp/www/weights" "$disk"
      # Force an actual I/O error on the primary. Its mirror must complete
      # the same cold read while the reader's agent is stopped.
      primary=$(obj snapshots data '{.status.striping.slots[0].node}')
      map=$(sudo find "$tmp/state/$primary/export" -name "stripe-$uid-*-shard-stripe-full.v2.map")
      map=${map##*/}
      wire=blip-${map%-stripe-full.v2.map}-wire
      original=$(sudo dmsetup table "$wire")
      sudo dmsetup load "$wire" --table '0 2097152 error'
      sudo dmsetup resume "$wire"
      sudo timeout 12 dd if="$disk" iflag=direct bs=64K skip=768 count=1 status=none |
        cmp -n 65536 -i $((48<<20)):0 "$tmp/www/weights" -
      sudo dmsetup load "$wire" --table "$original"
      sudo dmsetup resume "$wire"
      column=${read_dm%-read}-column-0
      sudo dmsetup status "$column" | grep -q ' F '
      echo 'ok: in-flight read retries on the second mirror'
      # With both paths failed, the table can look identical to a healthy
      # one. The next reconcile must reinstate the validated paths.
      mirror=$(sudo dmsetup table "$column" | awk '{print $(NF-1)}')
      sudo dmsetup message "$column" 0 "fail_path $mirror"
      sudo dmsetup status "$column" | grep -q ' F .* F '
      rc=0
      # shellcheck disable=SC2024 # keep the captured bytes owned by the test user
      sudo timeout 12 dd if="$disk" iflag=direct bs=64K skip=960 count=1 status=none >"$tmp/cold" 2>"$tmp/error" || rc=$?
      [[ $rc == 1 && ! -s $tmp/cold ]]
      grep -q 'Input/output error' "$tmp/error"
      blip n4 "$run/n4" --storage-only
      wait_for 'live cache after agent restart' held data n4 Hydrating
      restored() { sudo dmsetup status "$column" | grep -Eq '[0-9]+:[0-9]+ A .* [0-9]+:[0-9]+ A '; }
      wait_for 'both mirror paths restored' restored
      sudo timeout 12 dd if="$disk" iflag=direct bs=64K skip=960 count=1 status=none |
        cmp -n 65536 -i $((60<<20)):0 "$tmp/www/weights" -
      echo 'ok: agent restart restores failed paths and serves cold reads'
    else
      wait_for 'complete reader' held data n4 Ready
      wait_for 'fully local copy' has volumes clone Ready
      disk=$(dev volumes clone)
      if sudo dmsetup ls --target cache | grep -q '^blip-'; then exit 1; fi
      sudo cmp -n $((64<<20)) "$tmp/www/weights" "$disk"
      echo 'ok: fully local reader without a cache target'
    fi
    sudo dd if=/dev/zero of="$disk" bs=64K count=1 conv=fsync status=none
    # A recovered pool probe can advance the generation even without a
    # remap. Check the actual replacement against the last healthy layout.
    layout() { obj snapshots "$1" '{.status.striping.phase} {.status.striping.generation} {.status.striping.slots[*].node}'; }
    before_loss() { layout "$1" | grep -E '^Ready [0-9]+ (n[123] ){2}n[123]$' | grep -w n1; }
    wait_for 'healthy ring before loss' before_loss data
    before=$(before_loss data)
    rebuilt() {
      local phase generation slots _ old prior
      read -r _ old prior <<<"$2"
      read -r phase generation slots <<<"$(layout "$1")"
      [[ $phase == Ready && $generation -gt $old && $slots == "${prior/n1/n4}" ]]
    }
    stop n1
    wait_for 'replacement rebuilt' rebuilt data "$before"
    sudo timeout 15 cmp -n $((63<<20)) -i 1048576 "$tmp/www/weights" "$disk"
    echo 'ok: loss and repair of a live stripe owner'
    blip n1 "$run/n1" --storage-only "${args[@]}"
    wait_for 'host back' striped data Ready
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot, metadata: {name: saved, namespace: vms,
  labels: {hosts.compute.tenon.io/n2: "true"}}, spec: {volume: clone, striping: {}}}
EOF
    wait_for 'materialized clone' has volumes clone Ready
    wait_for 'hydrated saved disk' held saved n2 Ready
    sudo cmp -n 65536 /dev/zero "$disk"
    if [[ $policy == OnDemand ]]; then
      # Prove a remote stripe owner actually shares physical blocks with the
      # parent. Equal bytes or a small network transfer would not prove CoW.
      saved=$(obj snapshots saved '{.metadata.uid}')
      shared() {
        local dir=$tmp/state/$1 pool parent child delta
        read -r pool parent _ <<<"$(sudo cat "$dir/snapshot-$uid-shard")"
        read -r _ child _ <<<"$(sudo cat "$dir/$2")"
        [ -n "$parent" ] && [ -n "$child" ] || return 1
        sudo dmsetup message "blip-$pool" 0 reserve_metadata_snap || return 1
        delta=$(sudo thin_delta -m --snap1 "$parent" --snap2 "$child" "/dev/mapper/blip-$pool-meta") || delta=''
        sudo dmsetup message "blip-$pool" 0 release_metadata_snap || return 1
        grep -q '<same ' <<<"$delta"
      }
      wait_for 'shared parent blocks' shared n2 "snapshot-$saved-shard"
      echo 'ok: saved clone materializes on demand and shares unchanged blocks on a remote owner'
    fi

    # Each stripe owner must keep serving its durable shard when a new
    # reader changes its own set of peers during backfill.
    wait_for 'saved stripes healthy before concurrent backfill' striped saved Ready
    for host in n1 n2 n3 n4; do
      "${K[@]}" label --overwrite snapshots.compute.tenon.io -n vms saved "hosts.compute.tenon.io/$host=true" >/dev/null
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: fan-$host, namespace: vms,
  labels: {compute.tenon.io/node: $host}}, spec: {snapshot: saved}}
EOF
    done
    for host in n1 n2 n3 n4; do
      wait_for 'concurrent backfill' has volumes "fan-$host" Ready
      sudo timeout 15 cmp -n $((64<<20)) "$disk" "$(dev volumes "fan-$host")"
    done
    wait_for 'saved stripes healthy after concurrent backfill' striped saved Ready
    "${K[@]}" delete volumes.compute.tenon.io -n vms fan-n{1..4} >/dev/null
    echo 'ok: concurrent readers on all stripe owners and a spare'
    if [[ $policy == OnDemand ]]; then
      "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: draining, namespace: vms,
  labels: {compute.tenon.io/node: n4}}, spec: {snapshot: data}}
EOF
      wait_for 'attached clone' has volumes draining Copying
      # n4 now owns a partial shard. Its flushed chunks (including holes)
      # should already be hydrated, with physical blocks shared before I/O.
      marked=$(sudo od -An -v -tu1 "$tmp/state/n4/snapshot-$uid-shard.ready" |
        awk '{for (i=1; i<=NF; i++) n+=$i} END {print n}')
      [[ $marked -gt 0 && $marked -lt 256 ]]
      [[ $(obj volumes draining '{.status.copied}') == "$((marked * 100 / 256))" ]]
      wait_for 'shared clone blocks' shared n4 "volume-$(obj volumes draining '{.metadata.uid}')"
      "${K[@]}" delete snapshots.compute.tenon.io -n vms data --wait=false >/dev/null
      wait_for 'localized clone' has volumes draining Ready
      wait_for 'retired reader' gone snapshots data
      sudo cmp -n $((64<<20)) "$tmp/www/weights" "$(dev volumes draining)"
      "${K[@]}" delete volumes.compute.tenon.io -n vms draining >/dev/null
      echo 'ok: deletion localizes an attached clone before tearing down the reader'
    fi
    "${K[@]}" delete volumes.compute.tenon.io -n vms source clone >/dev/null
    "${K[@]}" delete snapshots.compute.tenon.io -n vms --ignore-not-found data saved >/dev/null

    start_registry
    "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: compute.tenon.io/v1alpha1, kind: Snapshot, metadata: {name: root, namespace: vms,
  labels: {hosts.compute.tenon.io/n3: "true"}}, spec: {sizeGiB: 1, image: "$reg/fixture:v1", encrypted: true, integrity: Journal, striping: {}}}
---
{apiVersion: compute.tenon.io/v1alpha1, kind: Volume, metadata: {name: root, namespace: vms,
  labels: {compute.tenon.io/node: n3}}, spec: {snapshot: root, encrypted: true, integrity: Journal}}
EOF
    wait_for 'local OCI image' held root n3 Ready
    wait_for 'independent root disk' has volumes root Ready
    sudo mount -t ext4 -o ro "$(dev volumes root)" "$tmp/mnt"
    cmp "$tmp/www/weights" "$tmp/mnt/weights"
    sudo umount "$tmp/mnt"
    "${K[@]}" delete volumes.compute.tenon.io -n vms root >/dev/null
    "${K[@]}" delete snapshots.compute.tenon.io -n vms root >/dev/null
    echo 'ok: background hydration of an authenticated OCI image and its writable clone'
    "${K[@]}" delete diskpools.compute.tenon.io pn1 pn2 pn3 pn4 >/dev/null
    if sudo dmsetup ls | grep -q '^blip-'; then exit 1; fi
    echo 'ok: striped Snapshot cleanup'
    ;;

esac
