#!/bin/bash
# Run in Blip's mount namespace before it advertises storage capabilities.
set -euo pipefail
fail() { echo "storage preflight: $*" >&2; exit 1; }
required=(thin-pool clone flakey)
case ${BLIP_READ_MODE-demand} in
  demand)
    required+=(switch multipath cache)
    for module in dm_round_robin dm_cache_smq; do
      [[ -d /sys/module/$module ]] || fail "missing $module"
    done
    ;;
  complete) ;;
  *) fail 'Use BLIP_READ_MODE=demand or complete' ;;
esac
for tool in dmsetup thin_delta thin_dump losetup blkid blkdiscard udevadm modprobe nvme; do
  command -v "$tool" >/dev/null || fail "missing $tool"
done
[[ -S /run/udev/control ]] || fail 'missing host udev socket'
cmp /usr/local/share/59-blip.rules /etc/udev/rules.d/59-blip.rules || fail 'wrong host udev rule'
targets=$(dmsetup targets)
for target in "${required[@]}"; do
  grep -q "^$target " <<<"$targets" || fail "missing device-mapper target $target"
done
[[ -c /dev/nvme-fabrics && -d /sys/module/nvme_tcp && -d /sys/module/nvmet_tcp ]] || fail 'missing NVMe/TCP'
kernel=$(uname -r)
# Check the running kernel's config. The handshake still needs a second endpoint.
for config in "/boot/config-$kernel" "/lib/modules/$kernel/build/.config"; do
  [[ -r $config ]] || continue
  grep -qx 'CONFIG_NVME_HOST_AUTH=y' "$config" || fail 'kernel lacks NVMe host authentication'
  grep -qx 'CONFIG_NVME_TARGET_AUTH=y' "$config" || fail 'kernel lacks NVMe target authentication'
  break
done
findmnt -rn -M /sys/kernel/config -t configfs -O rw >/dev/null || fail 'need writable host configfs'
[[ -d /sys/kernel/config/nvmet/hosts ]] || fail 'missing nvmet configfs'
