#!/usr/bin/env bash
# Azure Linux 3 ships dmsetup but not the thin_dump/thin_delta multicall binary.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .local/mshv
cd .local/mshv
if [[ ! -s thin.tar.gz ]]; then
    curl -fsSL --retry 3 https://github.com/jthornber/thin-provisioning-tools/archive/refs/tags/v1.3.5.tar.gz -o thin.tar.gz
fi
echo 'd97c86d9815c3c2a5d6d37b6915e20b73c404f9ce90153bd0e662598f09e83e3  thin.tar.gz' | sha256sum -c -
docker run --rm -i -v "$PWD:/out" docker.io/library/rust:1.92-bookworm bash -eu <<'BUILD'
apt-get update -qq
apt-get install -qq -y libdevmapper-dev libudev-dev libclang-dev >/dev/null
mkdir /src
tar -xf /out/thin.tar.gz -C /src --strip-components=1
cd /src
cargo build -q --release --locked -j 4 --bin pdata_tools
strip target/release/pdata_tools
install -m755 target/release/pdata_tools /out/pdata_tools
BUILD
