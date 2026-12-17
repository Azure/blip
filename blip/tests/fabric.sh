#!/usr/bin/env bash
# Run from the checkout: [KERNEL=/path/to/bzImage] blip/smoke.sh fabric [mshv|kvm]
# Linux with MSHV or KVM, sudo -n, /run/netns, mounted /mnt/nvme{1,2}, smoke.sh pool/net tools,
# static BusyBox, Python 3 and a kernel with virtio-net, virtio-blk and ext4 built in, plus vsock.
# AGENTS=1 runs three-host striped CoW, pool recovery and source loss (requires stripe prerequisites).
# AGENTS=100 also exercises 100 concurrent agents before the storage tests.
# AGENT_HOSTS=2 AGENTS=32 runs just the concurrent test on two hosts with local images.
# BASE_IMAGE=tenon-base:test boots the Ubuntu guest built by blip/deploy/agent/build.sh IMAGE.
# TMPDIR=/mnt/nvme1 BASE_RUNS=20 checks p95 create-to-userspace latency with warm capacity.
# OPENCODE_IMAGE=tenon-agent:test boots the Ubuntu image against an in-guest model fixture.
# MORTISE_IMAGE=mortise:test boots an isolated Controller against a separate tenant.
set -euo pipefail
cd "$(dirname "$0")/../.."
nodes=(n1 n2)
striped=0
if [[ -n ${AGENTS:-} ]]; then
  [[ $AGENTS =~ ^[1-9][0-9]*$ ]] || exit 2
  case ${AGENT_HOSTS:-3} in
    2) ;;
    3) nodes+=(n3); striped=1 ;;
    *) echo 'AGENT_HOSTS must be 2 or 3' >&2; exit 2 ;;
  esac
fi

# Only remove the device trees above our own loop files and stripe exports.
remove_holders() {
  local dm name
  for dm in /sys/class/block/"$1"/holders/dm-*; do
    [[ -e $dm ]] || continue
    name=$(<"$dm/dm/name")
    [[ $name == blip-* ]] || continue
    remove_holders "${dm##*/}"
    sudo -n dmsetup remove --retry "$name" || rc=1
  done
}
cleanup_stripes() {
  local target=/sys/kernel/config/nvmet sub nqn dev ctrl link ns
  for sub in "$target"/subsystems/nqn.2024-01.io.tenon.blip:stripe-*; do
    # Namespace 2 is the block map in this run's private state directory.
    [[ -e $sub/namespaces/2/device_path ]] || continue
    [[ $(sudo -n cat "$sub/namespaces/2/device_path") == "$tmp"/state-*/export/* ]] || continue
    nqn=${sub##*/}
    for dev in /sys/block/nvme*n*; do
      [[ $(cat "$dev/device/subsysnqn" 2>/dev/null) == "$nqn" ]] || continue
      remove_holders "${dev##*/}"
    done
    for ctrl in /sys/class/nvme/nvme*; do
      [[ $(cat "$ctrl/subsysnqn" 2>/dev/null) == "$nqn" ]] || continue
      echo 1 | sudo -n tee "$ctrl/delete_controller" >/dev/null || rc=1
    done
    for link in "$target"/ports/1442{1,2,3}/subsystems/"$nqn"; do
      [[ -L $link ]] || continue
      sudo -n rm "$link" || rc=1
      sudo -n rmdir "${link%/subsystems/*}" 2>/dev/null || true
    done
    for link in "$sub"/allowed_hosts/*; do
      [[ -L $link ]] || continue
      sudo -n rm "$link" || rc=1
      sudo -n rmdir "$target/hosts/${link##*/}" || rc=1
    done
    for ns in "$sub"/namespaces/*; do
      echo 0 | sudo -n tee "$ns/enable" >/dev/null || rc=1
      sudo -n rmdir "$ns" || rc=1
    done
    sudo -n rmdir "$sub" || rc=1
  done
}
cleanup() {
  local rc=$? dir loop
  if (( rc )); then
    sudo -n tail -n 20 "$tmp"/*.log 2>/dev/null || true
    sudo -n find "$tmp" -name serial.log -exec tail -n 12 {} + || true
  fi
  if (( striped )); then cleanup_stripes; fi
  for dir in "${disks[@]}"; do
    for loop in $(sudo -n losetup -j "$dir/disk" -nO NAME); do
      remove_holders "${loop##*/}"
      sudo -n losetup -d "$loop" || rc=1
    done
    rm -rf "$dir"
  done
  sudo -n rm -rf "$tmp"
  exit "$rc"
}

if (( $# <= 1 )); then
  case ${1:-} in
    '') [[ -c /dev/mshv || -c /dev/kvm ]] || { echo 'need /dev/mshv or /dev/kvm' >&2; exit 1; } ;;
    mshv|kvm) [[ -c /dev/$1 ]] || { echo "need /dev/$1" >&2; exit 1; } ;;
    *) echo "usage: $0 [mshv|kvm]" >&2; exit 2 ;;
  esac
  sudo -n true
  if [[ -n ${AGENTS:-} ]]; then
    # Each lab host advertises the same CPU count and charges one CPU per VM.
    slots=$(( ${#nodes[@]} * $(nproc) ))
    if (( AGENTS > slots )); then
      echo "AGENTS=$AGENTS exceeds the $slots guest slots on ${#nodes[@]} lab hosts" >&2; exit 1
    fi
  fi
  if (( striped )); then
    if [[ -e /run/udev/control && ! -f /etc/udev/rules.d/59-blip.rules &&
          ! -f /run/udev/rules.d/59-blip.rules && ! -f /usr/lib/udev/rules.d/59-blip.rules ]]; then
      echo 'need the striped storage udev rules (deploy/59-blip.rules)' >&2; exit 1
    fi
    if ! mountpoint -q /sys/kernel/config || compgen -G '/sys/kernel/config/nvmet/ports/1442[123]' >/dev/null; then
      echo 'need configfs mounted with unused NVMe target port IDs 14421-14423' >&2; exit 1
    fi
  fi
  for i in 1 2; do
    mountpoint -q "/mnt/nvme$i" || { echo "need /mnt/nvme$i mounted" >&2; exit 1; }
  done
  export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
  profile=debug
  build=()
  if [[ -n ${BASE_IMAGE:-}${AGENTS:-} ]]; then profile=release; build=(--release); fi
  for bin in tenon mortise blip; do
    var=${bin^^}_BIN
    if [[ -z ${!var:-} ]]; then
      cargo build --quiet --locked "${build[@]}" --manifest-path "$bin/Cargo.toml" --bin "$bin"
      printf -v "$var" %s "${CARGO_TARGET_DIR:-$PWD/$bin/target}/$profile/$bin"
    fi
  done
  image=${MORTISE_IMAGE:-${OPENCODE_IMAGE:-${BASE_IMAGE:-}}}
  shim=${SHIM:-$(blip/shim/build.sh "${image:+--vsock}")}
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/bsk.XXXXXXXX")
  disks=()
  trap cleanup EXIT
  if [[ -n $image ]]; then
    [[ -z ${AGENTS:-} ]] || exit 2
    if [[ -n ${BASE_IMAGE:-} ]]; then
      [[ -z ${MORTISE_IMAGE:-}${OPENCODE_IMAGE:-} ]] || exit 2
      touch "$tmp/base-guest"
    fi
    if [[ -n ${MORTISE_IMAGE:-} ]]; then touch "$tmp/mortise-guest"; fi
    id=$(docker create "$image" /sbin/init)
    docker export "$id" >"$tmp/ubuntu.tar" || { docker rm "$id"; exit 1; }
    docker rm "$id"
  fi
  for i in "${!nodes[@]}"; do
    dir=$(mktemp -d "/mnt/nvme$((1+i%2))/bsk.XXXXXXXX")
    disks+=("$dir")
    truncate -s 12G "$dir/disk"
  done
  # PID 1 exiting also stops orphaned VMMs before the outer trap frees disks.
  sudo -n unshare --mount --propagation private --net --pid --fork --kill-child --mount-proc \
    env HOME="$tmp" TMPDIR="$tmp" BACKEND="${1:-}" AGENTS="${AGENTS:-}" AGENT_HOSTS="${#nodes[@]}" \
    BASE_RUNS="${BASE_RUNS:-2}" MODULES="${MODULES:-/lib/modules/$(uname -r)}" \
    TENON_BIN="$TENON_BIN" MORTISE_BIN="$MORTISE_BIN" BLIP_BIN="$BLIP_BIN" \
    bash blip/tests/fabric.sh --lab "${KERNEL:-/boot/vmlinuz-$(uname -r)}" "$shim" "${disks[@]}"
  exit
fi

[[ $1 == --lab && $$ == 1 ]] || exit 2
# shellcheck source=SCRIPTDIR/../../tenon/scripts/lib.sh
source tenon/scripts/lib.sh
tmp=$HOME
wait_for() {
  local end=$((SECONDS + 60))
  while (( SECONDS < end )); do
    if "${@:2}" 2>/dev/null; then return; fi
    sleep 0.1
  done
  echo "timed out waiting for $1" >&2
  return 1
}

# The control plane and local registry live in n1. Both ends of the veth,
# the names in /run/netns and the boot asset directory are private to this run.
mount -t tmpfs tmpfs /run/netns
ip netns attach n1 "$$"
ip link add lan type bridge
for h in "${nodes[@]:1}"; do
  ip netns add "$h"
  ip link add "to-$h" type veth peer name lan netns "$h"
  ip link set "to-$h" master lan up
done
for h in "${nodes[@]}"; do
  i=${h#n}
  ip -n "n$i" link set lo up
  ip -n "n$i" addr add "10.250.0.$i/24" dev lan
  ip -n "n$i" link set lan up
done
mount -t tmpfs tmpfs /var/lib
boot=/var/lib/blip/boot-assets
mkdir -p "$boot"
cp "$2" "$boot/vmlinuz"
cmdline='console=ttyS0 quiet blip.root=root rootfstype=ext4 rw panic=0'
cp "$3" "$boot/shim.cpio"
if [[ -f $tmp/ubuntu.tar && ! -f $tmp/mortise-guest ]]; then
  cmdline='console=ttyS0 quiet systemd.show_status=no root=/dev/disk/by-id/virtio-root rootflags=x-systemd.device-timeout=0 rootfstype=ext4 fsck.mode=skip rw panic=0'
fi

# Like smoke.sh net, but serve HTTP only after the shim has switched to the
# hotplugged root. Fabric blocks host-to-tap HTTP, so each guest reports
# its peer's response on the serial console.
mkdir -p "$tmp/root"/{bin,sbin,dev,proc,sys,www,lib}
cp "$(command -v busybox)" "$tmp/root/bin/busybox"
mkdir -p "$tmp/root"/{work,var/lib,usr/bin,usr/lib,tmp,run,etc}
py=$(/usr/bin/python3 -c 'import sys; print("python%d.%d" % sys.version_info[:2])')
cp -L /usr/bin/python3 "$tmp/root/usr/bin/python3"
cp -a /usr/lib/"$py" "$tmp/root/usr/lib/"
cp -L /sbin/mkfs.ext4 "$tmp/root/bin/mkfs.ext4"
cp /etc/mke2fs.conf "$tmp/root/etc/"
ldd /sbin/mkfs.ext4 /usr/bin/python3 /usr/lib/"$py"/lib-dynload/*.so | awk '$3 ~ /^\// {print $3} $1 ~ /^\// && $1 !~ /:$/ {print $1}' |
  sort -u | xargs cp -L --parents -t "$tmp/root"
install -m 755 blip/deploy/agent/blip-init "$tmp/root/bin/blip-init"
install -m 755 blip/tests/acp.py "$tmp/root/bin/opencode"
for m in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  ko="$MODULES/kernel/net/vmw_vsock/$m.ko"
  if [[ -e $ko.zst ]]; then zstd -qdc "$ko.zst" >"$tmp/root/lib/$m.ko"; fi
  if [[ -e $ko ]]; then cp "$ko" "$tmp/root/lib/$m.ko"; fi
done
cat >"$tmp/root/sbin/init" <<'EOF'
#!/bin/busybox sh
set -e
/bin/busybox --install -s /bin
for m in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  if [ -e "/lib/$m.ko" ]; then insmod "/lib/$m.ko"; fi
done
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts
ip link set lo up
export PATH=/bin:/usr/bin HOME=/
for disk in /sys/block/vd*; do
  [ "$(cat "$disk/serial")" = work ] || continue
  mkdir -p /dev/disk/by-id
  ln -s "/dev/${disk##*/}" /dev/disk/by-id/virtio-work
  mount -t tmpfs tmpfs /run
  blip-init &
done
opencode &
ip link set eth0 up
udhcpc -q -n -t 30 -T 1 -O mtu -i eth0 -s /dhcp
(
  me=$(cat /www/me)
  grep -Fxq "$me" /guests || exit 0
  peer=$(grep -Fxv "$me" /guests)
  until reply=$(wget -q -T 2 -O - "http://$peer:14603/me"); do sleep 0.1; done
  echo "$me fetched $reply over HTTP"
) &
exec httpd -f -p 14603 -h /www
EOF
cat >"$tmp/root/dhcp" <<'EOF'
#!/bin/sh
set -e
[ "$1" = bound ] || exit 0
ip addr add "$ip/$mask" dev "$interface"
ip link set dev "$interface" mtu "$mtu"
ip route add default via "$router" dev "$interface"
echo "$ip" >/www/me
echo "dhcp: $ip"
EOF
chmod +x "$tmp/root"/{sbin/init,dhcp}
reg=10.250.0.1:14602
crane registry serve --address "$reg" >"$tmp/registry.log" 2>&1 &
wait_for registry curl -fsS -o /dev/null "http://$reg/v2/"

addr=10.250.0.1:14601
tenon_certs "$tmp" IP:10.250.0.1,DNS:tenon-api.tenon.svc
tenon_kubeconfig "$tmp" "$addr" "$tmp/kubeconfig"
tenon_certs "$tmp/edge" IP:10.250.0.1
tenon_certs "$tmp/hosts" IP:10.250.0.1,IP:10.250.0.2
tenon_certs "$tmp/customer"
tenon_leaf "$tmp/customer" user /CN=alice ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
tls() { echo "{\"ca\":\"$tmp/$1/ca.crt\",\"cert\":\"$tmp/$1/$2.crt\",\"key\":\"$tmp/$1/$2.key\"}"; }
cat >"$tmp/tenon.json" <<EOF
{"tls":$(tls edge client),"routes":{
 "compute.tenon.io/v1alpha1/sandboxes/steer":{"address":"10.250.0.1:14604","verbs":["create"]},
 "compute.tenon.io/v1alpha1/transcripts/events":{"address":"10.250.0.1:14604","verbs":["get"]}}}
EOF
for h in "${nodes[@]}"; do
  tenon_leaf "$tmp/hosts" "$h" "/CN=$h" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  cat >"$tmp/host-$h.json" <<EOF
{"scheduler":"10.250.0.1:14605","tls":$(tls hosts "$h"),"transcript_bytes":1048576}
EOF
done
pin() { openssl x509 -in "$tmp/hosts/$1.crt" -outform der | sha256sum | cut -d' ' -f1; }
cat >"$tmp/mortise.json" <<EOF
{"listen":"10.250.0.1:14604","tls":$(tls edge server),"workers":"10.250.0.1:14605",
 "worker_tls":$(tls hosts server),
 "hosts":$(for h in "${nodes[@]}"; do echo "$h $(pin "$h")"; done | jq -Rn '[inputs|split(" ")|{key:.[0],value:{pin:.[1]}}]|from_entries')}
EOF
client_config() {
  tenon_leaf "$tmp" "$1" "$2" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  tenon_client_config "$tmp" "$addr" "$tmp/$1.toml" "$1"
  echo 'fleet = true' >>"$tmp/$1.toml"
}
client_config m1 /CN=mortise:m1/O=mortise
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/issuer.key"
"$TENON_BIN" node --cells 3 --cores 2 --groups 6 --listen "$addr" --cert "$tmp/server.crt" \
  --workload-issuer https://issuer.example.org --workload-signing-key "$tmp/issuer.key" \
  --extensions "$tmp/tenon.json" --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/data" >"$tmp/tenon.log" 2>&1 &
tenon_wait "$tmp" "$addr" "$!"
K=(kubectl --kubeconfig "$tmp/kubeconfig")
setup() { python3 -B blip/deploy/sandboxes.py --kubeconfig "$tmp/kubeconfig" "$@"; }
customer() { setup tenant customer "$@"; }
memory=256 size=1
if [[ -f $tmp/ubuntu.tar ]]; then size=4; memory=2048; fi
if [[ -f $tmp/mortise-guest ]]; then memory=512; fi
cat >"$tmp/pool.yaml" <<EOF
gracePeriodSeconds: 0
resources: {cpus: 1, memoryMiB: $memory}
boot:
  kernel: {url: 'file://$boot/vmlinuz', sha256: '$(sha256sum "$boot/vmlinuz" | cut -d' ' -f1)'}
  initramfs: {url: 'file://$boot/shim.cpio', sha256: '$(sha256sum "$boot/shim.cpio" | cut -d' ' -f1)'}
  cmdline: $cmdline
EOF
setup install --pool "$tmp/pool.yaml"
add_host() {
  local i=${1#n}
  setup add-host "$1" --endpoint "10.250.0.$i" --address "10.255.0.1$i" --cell "$((2-i%2))" "${@:2}"
}
vmm=()
if [[ $BACKEND == kvm ]]; then
  # Give the agent a release path without an MSHV-only sibling.
  ln -s "$(command -v cloud-hypervisor)" "$tmp/cloud-hypervisor"
  vmm=(--cloud-hypervisor "$tmp/cloud-hypervisor")
fi
declare -A hosts
start_host() {
  local h=$1
  local -a args=("${vmm[@]}")
  # Each TCP listener must belong to its own private network namespace.
  if (( striped )); then args+=(--nvmet-tcp-port-id "1442${h#n}"); fi
  # ip netns exec remounts sysfs, hiding configfs from the storage agent.
  # shellcheck disable=SC2016 # Forward arguments in the new mount namespace.
  ip netns exec "$h" bash -ec '
    if [[ $AGENT_HOSTS == 3 ]]; then mount -t configfs configfs /sys/kernel/config; fi
    exec "$@"
  ' bash "$BLIP_BIN" --config "$tmp/$h.toml" --node "$h" \
    --runtime-dir "$tmp/run-$h" --state-dir "$tmp/state-$h" --heartbeat 1s --resync 1s \
    --extensions "$tmp/host-$h.json" --stop-timeout 1s "${args[@]}" >>"$tmp/$h.log" 2>&1 &
  hosts[$h]=$!
}
# The first host must pick up both the new neighbors and its first local
# pool online. The cross-cell HTTP exchange below runs without restarting it.
add_host n1 --external-storage
setup activate
"$MORTISE_BIN" --config "$tmp/m1.toml" --name m1 --heartbeat 2s \
  --extensions "$tmp/mortise.json" >"$tmp/mortise.log" 2>&1 &
client_config n1 /CN=blip:n1
start_host n1
wait_for 'first host grant' ip -n n1 link show blip-wg
for h in "${nodes[@]:1}"; do add_host "$h" --external-storage; done
if [[ -f $tmp/mortise-guest ]]; then
  mkdir "$tmp/mortise-root"
  tar -C "$tmp/mortise-root" -xf "$tmp/ubuntu.tar"
  cp "$tmp/ca.crt" "$tmp/mortise-root/etc/mortise/ca.crt"
  sed -i '/^\[Service\]/a StandardOutput=journal+console' "$tmp/mortise-root/etc/systemd/system/mortise.service"
  tar -C "$tmp/mortise-root" -cf "$tmp/root.tar" .
  crane append -f "$tmp/root.tar" -t "$reg/guest:v1" >>"$tmp/image.log" 2>&1
  setup enable mortise-system --isolated --cell 0 --cidr 10.60.0.0/16 --snapshot mortise \
    --image "$reg/guest@$(crane digest "$reg/guest:v1")" --size "$size"
else
  snapshot=busybox
  if [[ -f $tmp/base-guest ]]; then snapshot=ubuntu; fi
  setup enable customer --cell 0 --cidr 10.60.0.0/16 --client-ca "$tmp/customer/ca.crt" --user alice \
    --snapshot "$snapshot" --image "$reg/guest:v1" --size "$size"
fi
"${K[@]}" get tenontenants -o json | jq -e '[.items[].spec.cell] | unique == [0,1,2]' >/dev/null
active=$("${K[@]}" get sandboxdeployment default -o jsonpath='{.status.active.uid}')
projected() {
  "${K[@]}" get blipnodenetworks.compute.tenon.io "${nodes[@]}" -o json |
    jq -e --arg uid "$active" 'all(.items[]; .spec.generation == $uid)' >/dev/null
}
wait_for 'active network projections' projected
for h in "${nodes[@]:1}"; do
  client_config "$h" "/CN=blip:$h"
  start_host "$h"
done

# Tell the guests their actual parked addresses before a DiskPool can import the image.
vmm_device() {
  local pid
  pid=$(cat "$tmp/run-$1"/*/pid) || return 1
  # File descriptors can close during enumeration.
  { readlink "/proc/$pid"/fd/* 2>/dev/null || true; } | grep -Ex '/dev/(mshv|kvm)' | sort -u
}
parked() {
  # Quiet systemd boot has no shim serial banner to synchronize on.
  [[ -f $tmp/ubuntu.tar ]] || grep -Fq 'blip-shim: waiting for disk root' "$tmp/run-$1"/*/serial.log || return 1
  device=$(vmm_device "$1")
}
for h in "${nodes[@]}"; do
  wait_for "a parked guest on $h" parked "$h"
  echo "$h: $device"
  [[ -z $BACKEND || $device == /dev/"$BACKEND" ]] || { echo "expected /dev/$BACKEND" >&2; exit 1; }
  setup host "$h" get networkinterfaces.compute.tenon.io -o json |
    jq -er '.items | select(length == 1) | .[0].spec.ip' >>"$tmp/root/guests"
done
if [[ -n $AGENTS ]]; then sed -i '/^($/,$d' "$tmp/root/sbin/init"; echo 'exec sleep infinity' >>"$tmp/root/sbin/init"; fi
if [[ -f $tmp/base-guest ]]; then
  # Boot the exported filesystem as-is, without the agent or its fixtures.
  mv "$tmp/ubuntu.tar" "$tmp/root.tar"
elif [[ -f $tmp/ubuntu.tar && ! -f $tmp/mortise-guest ]]; then
  mv "$tmp/root" "$tmp/busybox"
  mkdir "$tmp/root"
  tar -C "$tmp/root" -xf "$tmp/ubuntu.tar"
  cp blip/tests/opencode.py "$tmp/root/model.py"
  sed -i 's@https://gateway.example.com/v1@http://127.0.0.1:14606/v1@' "$tmp/root/root/.config/opencode/opencode.json"
  cat >"$tmp/root/etc/systemd/system/model.service" <<'EOF'
[Service]
ExecStart=/usr/bin/python3 /model.py
EOF
  ln -s ../model.service "$tmp/root/etc/systemd/system/multi-user.target.wants/model.service"
fi
if [[ ! -f $tmp/mortise-guest ]]; then
  [[ -f $tmp/root.tar ]] || tar -C "$tmp/root" -cf "$tmp/root.tar" .
  crane append -f "$tmp/root.tar" -t "$reg/guest:v1" >>"$tmp/image.log" 2>&1
fi
shift 3
for h in "${nodes[@]}"; do
  loop=$(losetup --find --show --direct-io=on "$1/disk")
  [[ $loop =~ ^/dev/loop[0-9]+$ ]]
  shift
  add_host "$h" --device "$loop"
done
if [[ -f $tmp/mortise-guest ]]; then
  uid=$("${K[@]}" create -o jsonpath='{.metadata.uid}' -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonTenant
metadata: {name: widgets}
spec: {cell: 2}
EOF
  )
  target() { "${K[@]}" --server="https://$addr/tenants/$uid" "$@"; }
  wait_for 'managed Controller definition' target get tenonresourcedefinition controllers.mortise.tenon.io
  target create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonNamespace
metadata: {name: example}
---
apiVersion: tenon.io/v1
kind: TenonStream
metadata: {namespace: example, name: marks}
spec: {retention: {maxBytes: 24, whenFull: ExpireOldest}}
EOF
  marks=$(target get tenonstream marks -n example -o jsonpath='{.metadata.uid}')
  for mark in no yes; do
    "${K[@]}" create --raw "/tenants/$uid/apis/tenon.io/v1/namespaces/example/tenonstreams/marks/records" -f - <<EOF
{"uid":"$marks","records":[{"headers":{"mark":"$mark"}}]}
EOF
  done
  target create -f - <<EOF
apiVersion: mortise.tenon.io/v1alpha1
kind: Controller
metadata: {name: mark}
spec:
  watches:
  - {name: spaces, apiVersion: tenon.io/v1, resource: tenonnamespaces, scope: all}
  - {name: logs, apiVersion: tenon.io/v1, resource: tenonstreams, passive: true}
  script: |
    function reconcile(key)
      local ns = get('spaces', key)
      if ns and ns.metadata.name == 'example' and not (ns.metadata.annotations or {}).done then
        local options = {uid='$marks', headersOnly=true}
        local gap = reads({'stream','logs','example/marks',options})
        assert(gap.code == 410 and gap.earliest == 2)
        options.after = gap.earliest - 1
        local page = reads({'stream','logs','example/marks',options})
        patch('spaces', key, {metadata={annotations={done=page.records[1].headers.mark}}})
      end
    end
EOF
  controller=$(target get controller mark -o jsonpath='{.metadata.uid}')
  # Let the guest start without the binding. Its existing watch must recover
  # when granted access, without any restart or change to the Controller.
  members() { target get keepalive -l "mr-$controller.tenon.io/keepalive=member" -o json; }
  # shellcheck disable=SC2317 # called by wait_for
  unbound() {
    members | jq -e 'any(.items[]; (.spec.state.error // "") | test("403|forbidden"; "i"))' >/dev/null
  }
  wait_for 'unbound Controller denied' unbound
  member=$(members | jq -er '.items[0].metadata.uid')
  [[ -z $(target get tenonnamespace example -o jsonpath='{.metadata.annotations.done}') ]]
  target create -f - <<EOF
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: mark}
rules:
- {apiGroups: [tenon.io], resources: [tenonnamespaces], verbs: [get, list, watch, patch]}
- {apiGroups: [tenon.io], resources: [tenonstreams, tenonstreams/records], verbs: [get]}
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: mark}
roleRef: {name: mark}
subjects: [{kind: User, name: 'controller:$controller'}]
EOF
  if ! target wait --timeout=120s '--for=jsonpath={.metadata.annotations.done}=yes' tenonnamespace/example; then
    target get controller,keepalive -o yaml
    setup tenant mortise-system get sandbox,sandboxplacement -o yaml
    for h in "${nodes[@]}"; do setup host "$h" get snapshot,virtualmachineclaim,virtualmachine -o yaml; done
    exit 1
  fi
  members | jq -e --arg uid "$member" '[.items[].metadata.uid] == [$uid]' >/dev/null
  target delete controller mark
  # shellcheck disable=SC2317 # called by wait_for
  replicas() { [[ $(setup tenant mortise-system get sandbox -o json | jq '.items | length') == "$1" ]]; }
  wait_for 'Mortise sandbox cleanup' replicas 0
  echo 'ok: isolated tenant Mortise reconciliation and cleanup'

  # Keep work ready across shards, without hammering Tenon. Bound this test
  # to two VMs and verify actual ownership, not just a requested replica count.
  "${K[@]}" patch controller mortise-replicas --type=merge -p '{"spec":{"settings":{"maxReplicas":2}}}'
  target create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonResourceDefinition
metadata: {name: widgets.example.org}
spec:
  group: example.org
  scope: Cluster
  names: {plural: widgets, kind: Widget}
  versions: [{name: v1, served: true}]
---
apiVersion: mortise.tenon.io/v1alpha1
kind: Controller
metadata: {name: work}
spec:
  watches: [{name: widgets, apiVersion: example.org/v1, resource: widgets}]
  script: |
    function reconcile(key)
      if not get('widgets', key) then return end
      local until_time = now() + 0.02
      repeat until now() >= until_time
      queue(key)
    end
---
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: work}
rules: [{apiGroups: [example.org], resources: [widgets], verbs: [get, list, watch]}]
EOF
  controller=$(target get controller work -o jsonpath='{.metadata.uid}')
  target create -f - <<EOF
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: work}
roleRef: {name: work}
subjects: [{kind: User, name: 'controller:$controller'}]
EOF
  jq -n '{apiVersion:"v1",kind:"List",items:[range(256)|{apiVersion:"example.org/v1",kind:"Widget",metadata:{name:"w\(.)"}}]}' |
    target create -f - >/dev/null
  if ! target wait --timeout=150s '--for=jsonpath={.status.readyReplicas}=2' controller/work; then
    target get controller,keepalive -o yaml
    exit 1
  fi
  # shellcheck disable=SC2317 # called by wait_for
  owners() {
    target get keepalive -l "mr-$controller.tenon.io/keepalive=shard" -o json |
      jq -e --argjson wanted "$1" '[.items[].spec.holder | select(. != null and . != "")] | length == 64 and (unique | length) == $wanted' >/dev/null
  }
  wait_for 'shards split between two VMs' owners 2
  target delete widgets --all >/dev/null
  target wait --timeout=240s '--for=jsonpath={.status.readyReplicas}=1' controller/work
  wait_for 'one VM holds all shards' owners 1
  wait_for 'drained Sandbox removed' replicas 1
  target wait --timeout=30s '--for=jsonpath={.status.desiredReplicas}=1' controller/work
  history=$("${K[@]}" get tenonstream mortise-scaling -n default -o jsonpath='{.metadata.uid}')
  "${K[@]}" get --raw "/apis/tenon.io/v1/namespaces/default/tenonstreams/mortise-scaling/records?uid=$history&headersOnly=true" |
    jq -e --arg uid "$controller" '[.records[].headers | select(.controllerUID == $uid)] |
      any(.reason == "pressure" and .desiredReplicas == 2) and any(.reason == "idle" and .desiredReplicas == 1)'
  target delete controller work
  wait_for 'replica cleanup' replicas 0
  echo 'ok: tenant Mortise split the 64 shards under load and returned to one VM'
  exit
fi
for h in "${nodes[@]}"; do
  phase="hosts.$h.phase"
  if (( striped )); then phase=striping.phase; fi
  setup host "$h" wait --timeout=90s "--for=jsonpath={.status.$phase}=Ready" "snapshots.compute.tenon.io/$snapshot"
  setup host "$h" wait --timeout=90s '--for=jsonpath={.status.parked}=1' virtualmachinepools.compute.tenon.io/customer
done

if [[ -f $tmp/base-guest ]]; then
  uid=$("${K[@]}" get tenontenant customer -o jsonpath='{.metadata.uid}')
  PYTHONPATH=tenon/scripts python3 -B - "$tmp" "$addr" "$uid" "$BASE_RUNS" <<'PY'
import http.client, math, ssl, subprocess, sys, time
from tenants import request

tmp, addr, uid, runs = sys.argv[1:]
runs = int(runs)
assert runs >= 2
tls = ssl.create_default_context(cafile=f'{tmp}/ca.crt')
tls.load_cert_chain(f'{tmp}/customer/user.crt', f'{tmp}/customer/user.key')
conn = http.client.HTTPSConnection(addr, context=tls, timeout=10)
boxes = f'/tenants/{uid}/apis/compute.tenon.io/v1alpha1/namespaces/default/sandboxes'
setup = ['python3', '-B', 'blip/deploy/sandboxes.py', '--kubeconfig', tmp + '/kubeconfig']
samples = []
for i in range(runs):
    code = 37 if i % 2 else 0
    name = f'base-{i}'
    command = f'''set -e
systemctl is-active --quiet systemd-networkd.service
install -D /etc/os-release /root/setup/os-release
grep -qx ID=ubuntu /root/setup/os-release
grep -q '^ADDRESS=' /run/systemd/netif/leases/*
exit {code}'''
    spec = {'class': 'standard', 'image': 'ubuntu', 'init': command}
    start = time.monotonic()
    request(conn, boxes, {'metadata': {'name': name}, 'spec': spec}, status=201)
    times = {}
    while True:
        s = request(conn, boxes + '/' + name).get('status', {})
        ms = (time.monotonic() - start) * 1000
        assert ms < 60000 and s.get('phase') != 'Failed', s
        if s.get('phase') == 'Ready':
            times.setdefault('Ready', ms)
        if 'userspace' in times:
            assert s.get('userspace'), ('lost setup channel', s)
        if s.get('userspace'):
            times.setdefault('userspace', ms)
        if 'init' in s:
            assert s['phase'] == 'Ready' and s['userspace'] and s['init']['exitCode'] == code, s
            sample = (times['Ready'], times['userspace'], ms)
            samples.append(sample)
            print(f'warm Ubuntu {name}: create to Ready %.1f ms, userspace %.1f ms, exit {code} at %.1f ms' % sample, flush=True)
            break
        time.sleep(.005)
    subprocess.run([*setup, 'tenant', 'customer', 'delete', 'sandbox', name, '--timeout=90s'],
                   check=True, stdout=subprocess.DEVNULL)
    if i + 1 < runs:
        for host in ('n1', 'n2'):
            subprocess.run([*setup, 'host', host, 'wait', '--timeout=90s', '--for=jsonpath={.status.parked}=1',
                            'virtualmachinepools.compute.tenon.io/customer'], check=True, stdout=subprocess.DEVNULL)
if runs >= 20:
    p95 = [sorted(col)[math.ceil(.95 * runs) - 1] for col in zip(*samples)]
    print(f'p95 n={runs} Ready %.1f ms, userspace %.1f ms, exit %.1f ms' % tuple(p95))
    assert p95[1] <= 300, p95
PY
  exit
fi

agent() { python3 blip/tests/agent.py "$tmp" "$addr" "$("${K[@]}" get tenontenant customer -o jsonpath='{.metadata.uid}')" "$1"; }
park() {
  setup host "$1" patch virtualmachinepool customer --type=merge -p "{\"spec\":{\"parkedPerHost\":$2}}"
  setup host "$1" wait --timeout=90s "--for=jsonpath={.status.parked}=$2" virtualmachinepool/customer
}
prepare_repo() {
  # Capture on n1. In the two-host lab the disk stays local to this host.
  local h
  for h in "${nodes[@]:1}"; do park "$h" 0; done
  customer create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: setup, namespace: default}
spec:
  image: busybox
  class: standard
  disks: [{name: work, sizeGiB: 1, save: repo}]
  init: |
    set -e
    mkfs.ext4 -q /dev/disk/by-id/virtio-work
    mount -t ext4 -o nodev,nosuid /dev/disk/by-id/virtio-work /work
    echo seed >/work/marker
    dd if=/dev/urandom of=/work/data bs=1M count=16
    sha256sum /work/data >/work/checksum
EOF
  customer wait --timeout=90s '--for=jsonpath={.status.init.exitCode}=0' sandbox/setup
  customer delete sandbox setup --timeout=90s
  customer wait --timeout=90s '--for=jsonpath={.status.phase}=Ready' snapshot/repo
}
if [[ -n $AGENTS ]]; then
  warm=$(( (AGENTS + ${#nodes[@]} - 1) / ${#nodes[@]} ))
  if (( warm > 1 )); then
    for h in "${nodes[@]}"; do park "$h" "$warm"; done
    # A Running VMM can still be booting its kernel. Start the warm burst
    # only when every fixture guest is waiting for its root disk.
    # shellcheck disable=SC2317 # called by wait_for
    in_shim() {
      [[ $(grep -Fl 'blip-shim: waiting for disk root' "$tmp/run-$1"/*/serial.log | wc -l) == "$warm" ]]
    }
    for h in "${nodes[@]}"; do wait_for "$warm parked guests on $h" in_shim "$h"; done
  fi
  agent load
  if (( ! striped )); then exit; fi
  if (( warm > 1 )); then park n1 1; fi
  prepare_repo
  park n1 0
  # shellcheck disable=SC2317 # called by wait_for
  resumed() { [[ $(dmsetup info -c --noheadings -o attr "$1") == L--w ]]; }
  # A finished dm-clone is also Ready, but sealed as complete, not local.
  # Check the actual disk held by the VMM that was parked before the request.
  check_fork() {
    local volume fd
    volume=$(setup host n1 get volume -o json | jq -er --arg uid "$1" '
      .items[] | select(.status.snapshotUID == $uid and .status.phase == "Ready" and
        .status.copied == 100 and (.status.demand | not)) | .metadata.uid')
    grep -q ' local::' "$tmp/state-n1/volume-$volume"
    dmsetup table "blip-$volume" | grep -q ' thin '
    # Model an interrupted snapshot with the disk still open in the guest.
    # Blip's normal resync must recognize the suspended table and resume it
    # before any subsequent capture or restart can mask a recovery failure.
    dmsetup suspend "blip-$volume"
    if ! wait_for 'Blip to resume the attached thin fork' resumed "blip-$volume"; then
      dmsetup resume "blip-$volume"
      return 1
    fi
    for fd in /proc/"$2"/fd/*; do
      if [[ $fd -ef /dev/mapper/blip-$volume ]]; then return 0; fi
    done
    echo "parked VMM $2 did not attach fork $volume" >&2
    return 1
  }
  restore_repo() {
    local h=$1 phase=$2 public=$3 marker=$4 save=${5:-} ip pid backing disk
    backing=$(customer get snapshot "$public" -o jsonpath='{.status.backingUID}')
    disk=$(setup host "$h" get snapshot -o json | jq -er --arg uid "$backing" '
      .items[] | select(.status.striping.uid == $uid and .spec.striping.cachePolicy == "OnDemand" and
        .status.striping.source == "n1" and
        ([.status.striping.slots[].node] | sort) == ["n1","n2","n3"]) | .metadata.name')
    setup host "$h" wait --timeout=90s "--for=jsonpath={.status.striping.phase}=$phase" "snapshot/$disk"
    setup host "$h" get snapshot "$disk" -o json | jq -e --arg uid "$backing" --arg phase "$phase" --arg h "$h" '
      (.metadata.uid == $uid) == ($h == "n1") and .status.hosts[$h].phase == "Stored" and
      (.status.striping | .uid == $uid and .phase == $phase and
        ($phase == "Ready" or (.peers.n1 == null and [.slots[] | select(.offline).node] == ["n1"])))' >/dev/null
    park "$h" 1
    if [[ $h == n1 ]]; then
      wait_for 'seed retirement' test ! -e "$tmp/state-n1/snapshot-$backing-seed"
      wait_for 'warm origin VM' parked n1
      pid=$(cat "$tmp/run-n1"/*/pid)
    fi
    # Cover all three 4 MiB stripe columns, including data missing from this host.
    customer create -f - <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: restore, namespace: default}
spec:
  image: busybox
  class: standard
  disks: [{name: work, snapshot: $public${save:+, save: $save}}]
  init: |
    set -e
    mount -t ext4 -o nodev,nosuid /dev/disk/by-id/virtio-work /work
    grep -qx $marker /work/marker
    sha256sum -c /work/checksum
    if [ -n '$save' ]; then
      dd if=/dev/zero of=/work/data bs=4096 seek=2048 count=1 conv=notrunc
      echo edited >/work/marker
      sha256sum /work/data >/work/checksum
    elif [ '$marker' = edited ]; then
      dd if=/work/data bs=4096 skip=2048 count=1 | cmp -n 4096 - /dev/zero
    fi
EOF
    customer wait --timeout=90s '--for=jsonpath={.status.init.exitCode}=0' sandbox/restore
    ip=$(customer get sandbox restore -o jsonpath='{.status.address}')
    ip -n "$h" route get "$ip" | grep -q 'dev bt'
    if [[ $h == n1 ]]; then check_fork "$backing" "$pid"; fi
    customer delete sandbox restore --timeout=90s
    park "$h" 0
    echo "ok: striped $public saved on n1, restored and verified on $h ($phase)"
  }
  restore_repo n1 Ready repo seed edits
  customer wait --timeout=90s '--for=jsonpath={.status.phase}=Ready' snapshot/edits
  parent=$(customer get snapshot repo -o jsonpath='{.status.backingUID}')
  child=$(customer get snapshot edits -o jsonpath='{.status.backingUID}')
  # A 4 KiB overwrite must leave reusable 64 KiB blocks even in the changed
  # 4 MiB chunk. Whole-chunk replication would report no mixed blocks.
  setup host n1 get snapshot -o json | jq -ce --arg p "$parent" --arg c "$child" '
    .items[] | select(.metadata.uid == $c) | .status |
    select(.parentUID == $p and .striping.parentUID == $p) |
    {n2: .hosts.n2.transfer, n3: .hosts.n3.transfer} |
    select(all(.reusedBlocks > 0) and any(.mixedBlocks > 0 and .replicatedBlocks > 0))'

  # Simulate a storage reboot: stop Blip, discard all live mappings on its
  # idle pool, and compare the two immutable disks using offline metadata.
  # shellcheck disable=SC2317 # called by wait_for
  idle() {
    setup host n1 get volume,snapshot -o json | jq -e '
      all(.items[]; .kind == "Snapshot" and .status.hosts.n1.phase == "Stored" and
        (.status.hosts.n1.exports | length) == 0)' >/dev/null
  }
  wait_for 'idle origin' idle
  wait_for 'child seed retirement' test ! -e "$tmp/state-n1/snapshot-$child-seed"
  kill "${hosts[n1]}"
  wait "${hosts[n1]}" || true
  read -r pool left _ <<<"$(cat "$tmp/state-n1/snapshot-$parent-shard")"
  read -r other right _ <<<"$(cat "$tmp/state-n1/snapshot-$child-shard")"
  [[ $pool == "$other" && $left != "$right" ]]
  dm=$(readlink -f "/dev/mapper/blip-$pool")
  remove_holders "${dm##*/}"
  dmsetup remove "blip-$pool"
  delta=$(thin_delta --snap1 "$left" --snap2 "$right" "/dev/mapper/blip-$pool-meta")
  grep -q '<same ' <<<"$delta"
  grep -q '<different ' <<<"$delta"
  for part in data meta all; do dmsetup remove "blip-$pool-$part"; done
  start_host n1
  wait_for 'reassembled origin pool' test -b "/dev/mapper/blip-$pool"
  restore_repo n1 Ready edits edited
  echo 'ok: warm thin forks, shared and changed blocks, peer deltas and cold pool recovery'
  restore_repo n2 Ready repo seed
  # n3 has never opened this disk. Its first read must use the surviving mirror.
  kill "${hosts[n1]}"
  wait "${hosts[n1]}" || true
  restore_repo n3 Degraded edits edited
  exit
fi
if [[ -f $tmp/ubuntu.tar ]]; then
  prepare_repo
  agent opencode
  exit
fi

start=$(date +%s%N)
customer create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: left, namespace: default}
spec: {image: busybox, class: standard}
---
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: right, namespace: default}
spec: {image: busybox, class: standard}
EOF
customer wait --timeout=90s '--for=jsonpath={.status.phase}=Ready' sandboxes.compute.tenon.io left right
echo "two warm Sandboxes: create to observed Ready $(( ($(date +%s%N) - start) / 1000000 )) ms"
ips=$(customer get sandboxes.compute.tenon.io -o json | jq -er '
  [.items[].status.address] | unique | select(length == 2 and all(startswith("10.60."))) | join(" ")')
read -r a b <<<"$ips"
peer() {
  ip -n "$1" route get "$2" | grep -q 'dev bt' &&
    ip -n "$1" route get "$3" | grep -q 'dev blip-wg' &&
    grep -Fq "$2 fetched $3 over HTTP" "$tmp/run-$1"/*/serial.log
}
exchange() {
  # Either placement order is valid, but we need a local tap on each host.
  if peer n1 "$a" "$b"; then
    peer n2 "$b" "$a"
  else
    peer n2 "$a" "$b" && peer n1 "$b" "$a"
  fi
}
wait_for "guest HTTP $a <-> $b across cells" exchange
for h in n1 n2; do
  ip netns exec "$h" wg show all transfer | awk -v host="$h" '
    $1 == "blip-wg" && $3 > 0 && $4 > 0 {print host, $1, "rx", $3, "tx", $4; ok=1} END {exit !ok}'
done
echo "ok: $a <-> $b, create to bidirectional guest HTTP $(( ($(date +%s%N) - start) / 1000000 )) ms"
customer delete sandboxes.compute.tenon.io left right --timeout=90s
prepare_repo
customer create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: first, namespace: default}
spec:
  image: busybox
  class: standard
  save: checkpoint
  disks: [{name: work, snapshot: repo, save: edits}]
EOF
agent start
customer delete sandboxes.compute.tenon.io first "$(cat "$tmp/child")" --timeout=90s
customer wait --timeout=90s '--for=jsonpath={.status.phase}=Ready' snapshots.compute.tenon.io checkpoint edits
agent offline
# Replay the same committed bytes with both Blip hosts offline.
for h in "${nodes[@]}"; do
  kill "${hosts[$h]}"
  wait "${hosts[$h]}" || true
done
agent offline
# Read the terminal results by receipt after a later turn replaced the Sandbox result.
uid=$("${K[@]}" get tenontenant customer -o jsonpath='{.metadata.uid}')
ref=$(customer get transcripts.compute.tenon.io "$(cat "$tmp/original")" -o jsonpath='{.status.streamRef}')
"${K[@]}" get --raw "/tenants/$uid/apis/tenon.io/v1/namespaces/default/tenonstreams/$(jq -r .name <<<"$ref")/records?uid=$(jq -r .uid <<<"$ref")&headersOnly=true" |
  jq -e '[.records[].headers | select(.type == "complete")] |
    any(.id == "start" and .revision == 1 and .stopReason == "end_turn") and
    [.[] | select(.id == "crash" and .revision == 6) | .stopReason] == ["interrupted"]'
for h in "${nodes[@]}"; do
  start_host "$h"
done
wait_for 'retained events after Blip restart' agent offline
child_uid=$(cat "$tmp/child_uid")
stream=$(customer get transcripts.compute.tenon.io "$child_uid" -o jsonpath='{.status.streamRef.name}')
[[ $(customer get tenonstreams.tenon.io "$stream" -o jsonpath='{.spec.sealed}') == true ]]
customer delete transcripts.compute.tenon.io "$child_uid" --timeout=30s
[[ -z $(customer get tenonstreams.tenon.io "$stream" --ignore-not-found -o name) ]]
customer create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: first, namespace: default}
spec:
  snapshot: checkpoint
  class: standard
  disks: [{name: work, snapshot: edits}]
EOF
customer wait --timeout=90s '--for=jsonpath={.status.phase}=Ready' sandboxes.compute.tenon.io first
agent restore
customer delete sandboxes.compute.tenon.io first --timeout=90s
if grep -E '403 Forbidden|401 Unauthorized' "$tmp"/{mortise,n1,n2}.log; then exit 1; fi

# A Blip agent can use only its own infrastructure tenant and network projection.
denied() {
  local code
  code=$(curl -sS --max-time 3 --cacert "$tmp/ca.crt" --cert "$tmp/$1.crt" --key "$tmp/$1.key" \
    -o /dev/null -w '%{http_code}' "https://$addr/$2")
  [[ $code == 403 ]] || { echo "$1: expected 403 for $2, got $code" >&2; exit 1; }
}
for h in n1 n2; do
  other=$("${K[@]}" get tenontenant "blip-host-n$((3-${h#n}))" -o jsonpath='{.metadata.uid}')
  denied "$h" "tenants/$other/apis/compute.tenon.io/v1alpha1/bliphosts"
done
denied m1 apis/tenon.io/v1/tenonroles
echo 'ok: scoped Blip and Mortise credentials'
