#!/usr/bin/env bash
# Compare the documented API with discovery on a fresh, local Tenon node.
set -euo pipefail
# shellcheck source=SCRIPTDIR/tenon/scripts/lib.sh
source "$(dirname "$0")/tenon/scripts/lib.sh"
tenon_bins debug tenon
cd "$TENON_REPO"
tmp=$(mktemp -d)
TENON_PID=''
trap 'tenon_stop ${TENON_PID:+"$TENON_PID"}; rm -rf "$tmp"' EXIT
port=$(tenon_ports 1)
tenon_certs "$tmp"
tenon_start "$tmp" "127.0.0.1:$port"

python3 -B - "$tmp" "$port" <<'PY'
import runpy
import sys
from pathlib import Path
from tenon.scripts.tenants import connection, request, trds

docs = runpy.run_path('generate-api-docs.py')
admin = connection(Path(sys.argv[1]), sys.argv[2])
for _, doc in docs['trds']():
    request(admin, trds, doc)

expected = {(r.version, r.plural, r.kind, r.scope)
            for r in [*docs['builtins'](), *docs['definitions']()]}
actual = set()
for group in request(admin, '/apis')['groups']:
    for version in group['versions']:
        listing = request(admin, '/apis/' + version['groupVersion'])
        for r in listing['resources']:
            if '/' not in r['name']:  # Subresources share their parent's page.
                scope = 'Namespaced' if r['namespaced'] else 'Cluster'
                actual.add((listing['groupVersion'], r['name'], r['kind'], scope))
assert expected == actual, (sorted(expected - actual), sorted(actual - expected))
print(f'Discovery matches {len(actual)} documented resources')
PY
