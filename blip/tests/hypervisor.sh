# shellcheck shell=bash
# Sourced by smoke.sh. Only expose curl and the two VMMs to the unprivileged agent.
ln -s "$(command -v curl)" "$tmp/curl"
CH=${CH:-$(command -v cloud-hypervisor || true)}
if [[ -n $CH ]]; then ln -s "$CH" "$tmp/cloud-hypervisor"; fi
if [[ $suite == mshv ]]; then
  CH_MSHV=${CH_MSHV:-$(command -v cloud-hypervisor-mshv || true)}
  ln -s "${CH_MSHV:?install cloud-hypervisor-mshv or set CH_MSHV}" "$tmp/cloud-hypervisor-mshv"
else
  : "${CH:?install cloud-hypervisor}"
fi
mkdir "$tmp/www"
ln -s "$KERNEL" "$tmp/www/vmlinuz"
ln -s "${SHIM:-$(shim/build.sh)}" "$tmp/www/shim.cpio"
base=https://127.0.0.1:$(tenon_ports 1)
serve_kernel "$base"
PATH="$tmp" CURL_CA_BUNDLE="$tmp/ca.crt" "$BIN" --config "$tmp/blip-n1.toml" --node n1 \
  --state-dir "$tmp/state" --runtime-dir "$run" >"$tmp/blip.log" 2>&1 &
agents["n1"]=$!
"${K[@]}" create -f - <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachine
metadata: {name: guest, namespace: vms, labels: {compute.tenon.io/provider: cloud-hypervisor, compute.tenon.io/node: n1}}
spec:
  resources: {cpus: 1, memoryMiB: 256}
  boot:
    kernel: {url: $base/vmlinuz}
    initramfs: {url: $base/shim.cpio}
    cmdline: 'console=ttyS0 blip.root=root rw panic=0'
EOF
dir=$run/$(obj virtualmachines guest '{.metadata.uid}')
wait_for 'parked guest' grep -Fq 'blip-shim: waiting for disk root' "$dir/serial.log"
readlink /proc/"$(<"$dir/pid")"/fd/* | grep -Fx "/dev/$suite"

# Leave the VMM running without reconciliation so we can attach a regular file.
tenon_stop "${agents["n1"]}"
unset 'agents[n1]'
mkdir -p "$tmp/root"/{bin,sbin,dev,proc,sys}
cp "${BUSYBOX:-$(command -v busybox)}" "$tmp/root/bin/busybox"
ln -s busybox "$tmp/root/bin/sh"
cat >"$tmp/root/sbin/init" <<EOF
#!/bin/sh
set -e
echo $suite > /proof
/bin/busybox sync
echo 'guest: root synced'
exec /bin/busybox sleep 300
EOF
chmod +x "$tmp/root/sbin/init"
truncate -s 32M "$tmp/disk"
mkfs.ext4 -Fq -d "$tmp/root" "$tmp/disk"
curl -fsS --max-time 10 --unix-socket "$dir/api.sock" -X PUT -o /dev/null -H 'Content-Type: application/json' \
  -d "{\"path\":\"$tmp/disk\",\"serial\":\"root\",\"image_type\":\"Raw\"}" http://localhost/api/v1/vm.add-disk
wait_for 'synced guest root' grep -Fq 'guest: root synced' "$dir/serial.log"
debugfs -R 'cat /proof' "$tmp/disk" 2>/dev/null | grep -Fx "$suite"
echo "ok: Blip parked on $suite, attached root and verified guest write"
