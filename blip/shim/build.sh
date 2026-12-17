#!/usr/bin/env bash
# Build a parked VM's initramfs. Agent and controller guests use --vsock.
set -euo pipefail
modules=${MODULES:-/lib/modules/$(uname -r)}
if [[ $modules != /* ]]; then modules=$PWD/$modules; fi
cd "$(dirname "$0")"
cargo build --release --locked --quiet --target-dir target
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
cp target/release/blip-shim "$dir/init"
output=shim.cpio
if [[ ${1:-} == --vsock ]]; then
  output=guest.cpio
  # Load drivers in dependency order before handing off to the real root.
  mkdir "$dir/modules"
  touch "$dir/modules.load"
  for name in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
    ko="$modules/kernel/net/vmw_vsock/$name.ko"
    dst="$dir/modules/$name.ko"
    if [[ -f $ko.zst ]]; then zstd -qdc "$ko.zst" >"$dst"
    elif [[ -f $ko.xz ]]; then xz -dc "$ko.xz" >"$dst"
    elif [[ -f $ko ]]; then cp "$ko" "$dst"
    elif grep -q "/$name.ko$" "$modules/modules.builtin"; then continue
    else echo "missing $ko" >&2; exit 1; fi
    echo "modules/$name.ko" >>"$dir/modules.load"
  done
fi
(
  cd "$dir"
  find . -mindepth 1 -exec touch -d @0 {} +
  find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | cpio --quiet --reproducible -o -H newc -R 0:0
) >"target/$output"
echo "$PWD/target/$output"
