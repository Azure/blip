#!/usr/bin/env bash
# The release tarball includes Cargo.lock and all vendored dependencies.
set -euo pipefail
out=${1:?output path for cloud-hypervisor}
backend=${2:-mshv}
case $backend in kvm|mshv) ;; *) echo 'expected kvm or mshv' >&2; exit 1 ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(
  cd "$work"
  curl -fsSL --retry 3 https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v53.0/cloud-hypervisor-v53.0.tar.xz -o ch.tar.xz
  echo '7d806fc1ee42dc4cf5af1293925ab0f741c676ccd29b7f1fa6cb798c01c51f1f  ch.tar.xz' | sha256sum -c -
  tar -xJf ch.tar.xz --strip-components=1
  CH_EXTRA_VERSION=$backend CARGO_TARGET_DIR=$PWD/target cargo build --frozen --release -j 5 \
    -p cloud-hypervisor --bin cloud-hypervisor --no-default-features --features "$backend"
  target/release/cloud-hypervisor -v --version | grep -Fx "Enabled features: [\"$backend\"]"
)
install -m 0755 "$work/target/release/cloud-hypervisor" "$out"
