#!/usr/bin/env bash
# Build from a closed context. Only the public Tenon CA goes into the guest.
set -euo pipefail
image=${1:?usage: build.sh IMAGE CA.CRT}
ca=${2:?expected a PEM bundle of Tenon API server CAs}
dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if grep -q 'PRIVATE KEY' "$ca"; then echo 'expected a public CA bundle' >&2; exit 1; fi
openssl x509 -noout -in "$ca"
# The Azure deployer uses umask 077. The service runs as a dynamic user.
install -m 644 "$ca" "$tmp/ca.crt"
install -m 644 "$dir"/{Dockerfile,mortise.service} "$tmp/"
if [[ -z ${MORTISE_BIN:-} ]]; then
  cargo build --locked --release --manifest-path "$dir/../Cargo.toml"
  MORTISE_BIN=${CARGO_TARGET_DIR:-$dir/../../target}/release/mortise
fi
install -m 755 "$MORTISE_BIN" "$tmp/mortise"
strip "$tmp/mortise"
docker build -t "$image" "$tmp"
