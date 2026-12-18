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
  bash vsock.sh "$modules" "$dir"
fi
(
  cd "$dir"
  find . -mindepth 1 -exec touch -d @0 {} +
  find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | cpio --quiet --reproducible -o -H newc -R 0:0
) >"target/$output"
echo "$PWD/target/$output"
