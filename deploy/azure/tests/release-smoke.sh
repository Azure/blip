#!/usr/bin/env bash
# Exercise the publisher and actual kubectl dry runs against a disposable local API.
set -euo pipefail
# shellcheck source=SCRIPTDIR/../../../tenon/scripts/lib.sh
source "$(dirname "$0")/../../../tenon/scripts/lib.sh"
tenon_bins release tenon
export CARGO_TARGET_DIR="$TENON_TARGET"
cd "$TENON_REPO/deploy/azure"
tmp=$(mktemp -d)
trap 'tenon_stop ${TENON_PID:+"$TENON_PID"}; rm -rf "$tmp"' EXIT
addr=127.0.0.1:$(tenon_ports 1)
tenon_certs "$tmp"
tenon_start "$tmp" "$addr"
export KUBECONFIG="$tmp/kubeconfig"
tenon_kubeconfig "$tmp" "$addr" "$KUBECONFIG"
kubectl create --validate=false -f manifests/trd.yaml
.local/venv/bin/python3 -B - <<'PY'
import json
import os
from types import SimpleNamespace
from unittest.mock import patch
import tenon_azure as cli

api = cli.fabric
k, delegated = api.platform(os.environ['KUBECONFIG'])
sha = '1' * 64
assets = {name + '_sha': sha for name in ('kernel', 'initramfs', 'cloud-hypervisor', 'mortise-rootfs')}
old = json.loads(cli.resource('ComponentRelease', 'previous', tenon=sha, mortise=sha, blip=sha, azurevm=sha, assets=assets))
api.kubectl(k, 'create', objects=[old])
releases = api.listing(k, 'componentreleases')
plane = json.loads(cli.resource('AzureControlPlane', 'default', release='previous', blipCapacity=4))
plane['status'] = dict(phase='Ready', currentRelease='previous', currentUID=releases['previous']['metadata']['uid'])
api.kubectl(k, 'create', objects=[plane])
start = api.get(k, 'azurecontrolplane', 'default')
with patch.object(cli, 'az', side_effect=AssertionError('unexpected cloud access')):
    cli.rollout(k, delegated, SimpleNamespace(vault='local', dry_run=True))
assert api.listing(k, 'componentreleases') == releases
assert api.get(k, 'azurecontrolplane', 'default') == start
print('Release candidate and selection validated; both server dry runs left the fixture unchanged.')
PY
