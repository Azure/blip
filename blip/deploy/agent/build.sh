#!/usr/bin/env bash
# Build the Ubuntu root, optionally with the OpenCode example.
set -euo pipefail
image=${1:?usage: build.sh IMAGE [OPENCODE.JSON]}
dir=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
target=guest
if [[ $# -gt 1 ]]; then
  target=agent
  install -m 755 "${OPENCODE_BIN:-$(command -v opencode)}" "$tmp/opencode"
  echo "${OPENCODE_SHA256:-7e23471f4ebe2313d78baacc9ac96fe9e197ce26d808de4b0fcc37efbe473dad}  $tmp/opencode" | sha256sum -c -
  cp "$2" "$tmp/opencode.json"
fi
cp -r "$dir"/{Dockerfile,blip-init,units,10-guest.network,90-root.rules} "$tmp/"
cc -Os -static -s -Wall -Wextra -o "$tmp/blip-boot" "$dir/boot.c"
docker build --target "$target" -t "$image" "$tmp"
