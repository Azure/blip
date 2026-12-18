#!/bin/bash
# Host-local only. Use before deploying Blip on a dedicated node.
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
export BLIP_READ_MODE=${BLIP_READ_MODE-demand}
case $BLIP_READ_MODE in
  demand|complete) ;;
  *) die 'Use BLIP_READ_MODE=demand or complete' ;;
esac
kernel=$(uname -r)
[[ $# == 3 && $1 == install && $2 == "$(hostname)" && $3 == "$kernel" ]] ||
  die 'usage: host.sh install EXPECTED_HOSTNAME EXPECTED_KERNEL'
[[ $EUID == 0 && $(uname -m) =~ ^(x86_64|aarch64)$ ]] || die 'run as root on the intended amd64 or arm64 node'
[[ -S /run/udev/control && -d /lib/modules/$kernel ]] || die 'requires host udev and modules'
here=$(cd "$(dirname "$0")" && pwd)
case $(. /etc/os-release; echo "$ID:$VERSION_ID") in
  ubuntu:24.04)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    packages=(ca-certificates curl dmsetup thin-provisioning-tools util-linux kmod udev nvme-cli)
    if apt-cache show "linux-modules-extra-$kernel" >/dev/null 2>&1; then
      packages+=("linux-modules-extra-$kernel")
    fi
    apt-get install -y --no-install-recommends "${packages[@]}" ;;
  azurelinux:3.0)
    # The MSHV installer supplies thin tools and installs the RPMs before reboot.
    [[ -c /dev/mshv ]] || die 'requires the MSHV host image' ;;
  *) die 'requires Ubuntu 24.04 or Azure Linux 3' ;;
esac
modules=(loop dm-thin-pool dm-clone dm-flakey configfs nvmet-tcp nvme-tcp)
if [[ $BLIP_READ_MODE == demand ]]; then
  modules+=(dm-switch dm-multipath dm-round-robin dm-cache dm-cache-smq)
fi
install -Dm644 "$here/../59-blip.rules" /usr/local/share/59-blip.rules
install -Dm644 "$here/../59-blip.rules" /etc/udev/rules.d/59-blip.rules
udevadm control --reload-rules
for module in "${modules[@]}"; do modprobe "$module"; done
mountpoint -q /sys/kernel/config || mount -t configfs configfs /sys/kernel/config
printf '%s\n' "${modules[@]}" >/etc/modules-load.d/tenon-storage.conf
install -m755 "$here/check.sh" /usr/local/bin/tenon-storage-check
/usr/local/bin/tenon-storage-check
install -d /etc/systemd/system/blip.service.d
printf '[Service]\nEnvironment=BLIP_READ_MODE=%s\nExecStartPre=/usr/local/bin/tenon-storage-check\n' "$BLIP_READ_MODE" >/etc/systemd/system/blip.service.d/storage.conf
systemctl daemon-reload
