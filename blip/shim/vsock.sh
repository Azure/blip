#!/usr/bin/env bash
# Stage the guest drivers in dependency order. Built-ins need no insmod.
set -euo pipefail
modules=$1
root=$2
mkdir -p "$root/modules"
: >"$root/modules.load"
for name in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  ko="$modules/kernel/net/vmw_vsock/$name.ko"
  dst="$root/modules/$name.ko"
  if [[ -f $ko.zst ]]; then zstd -qdc "$ko.zst" >"$dst"
  elif [[ -f $ko.xz ]]; then xz -dc "$ko.xz" >"$dst"
  elif [[ -f $ko ]]; then cp "$ko" "$dst"
  elif grep -q "/$name.ko$" "$modules/modules.builtin"; then continue
  else echo "missing $ko" >&2; exit 1; fi
  echo "modules/$name.ko" >>"$root/modules.load"
done
