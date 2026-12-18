#!/usr/bin/env bash
# Rebuild the x64 Azure Linux 3 MSHV kernel with Blip's storage/network drivers.
# Only runtime files go into the content-addressed host bundle.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .local/mshv
cd .local/mshv
fetch() {
    if [[ ! -s $1 ]]; then
        curl -fsSL --retry 3 "$3" -o "$1.tmp"
        mv "$1.tmp" "$1"
    fi
    printf '%s  %s\n' "$2" "$1" | sha256sum -c -
}
spec=https://raw.githubusercontent.com/microsoft/azurelinux/3.0.20261207-3.0/SPECS/kernel-mshv
fetch config f9dfeb9cad5ec7ba3155e4374445d4b90ba1923810194bd623485b77654916a3 "$spec/config"
fetch kernel.tar.gz 9ca6843d02ebd5bf113c981cb53441565e9b7dedf571b54b15036d08418dad08 \
    https://github.com/microsoft/CBL-Mariner-Linux-Kernel/archive/rolling-lts/kata/6.18.58.mshv2.tar.gz
fetch init.patch 69d18ff2b72a3fada4816a22c586be15ae705f1295f5a667743cf87ae120083c \
    "$spec/0001-KVM-x86-Unconditionally-reset-MMU-context-when-emulating-INIT.patch"
docker run --rm -i -v "$PWD:/out" -e JOBS="${JOBS:-8}" docker.io/library/ubuntu:24.04 bash -eu <<'BUILD'
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
apt-get -qq install -y build-essential bc flex bison libelf-dev libssl-dev kmod cpio python3 zstd > /dev/null
mkdir /src /stage
cd /src
tar -xzf /out/kernel.tar.gz --strip-components=1
patch -p1 < /out/init.patch
cp /out/config .config
scripts/config -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_NONE -e SCHED_CORE \
    --set-str LOCALVERSION '-blip2.mshv.azl3' -e NVME_HOST_AUTH -e NVME_TARGET_AUTH -e NF_TABLES_ARP
mods='NVME_TCP NVME_TARGET_TCP DM_CLONE DM_CACHE DM_CACHE_SMQ DM_SWITCH DM_INTEGRITY NFT_FIB_IPV4 NFT_FIB_IPV6 NFT_FIB_INET'
for opt in $mods; do scripts/config -m "$opt"; done
make -s olddefconfig
for opt in MSHV_ROOT NVME_HOST_AUTH NVME_TARGET_AUTH NF_TABLES_ARP; do grep -qx "CONFIG_$opt=y" .config || { echo "missing $opt"; exit 1; }; done
for opt in $mods; do grep -qx "CONFIG_$opt=m" .config || { echo "missing $opt"; exit 1; }; done
make -s -j"$JOBS" bzImage modules
release=$(make -s kernelrelease)
make -s modules_install INSTALL_MOD_PATH=/stage INSTALL_MOD_STRIP=1
rm -f "/stage/lib/modules/$release/build" "/stage/lib/modules/$release/source"
install -Dm644 arch/x86/boot/bzImage "/stage/boot/vmlinuz-$release"
install -m644 .config "/stage/boot/config-$release"
install -m600 System.map "/stage/boot/System.map-$release"
echo "$release" >/stage/release
tar -C /stage -czf /out/kernel.tgz.tmp boot lib release
mv /out/kernel.tgz.tmp /out/kernel.tgz
echo "Built MSHV host $release"
BUILD
