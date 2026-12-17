#!/usr/bin/env bash
# Exercise the actual Lua runtime, RBAC, member reports and TenonStream cursor
# without Azure resources or a Prometheus listener.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=SCRIPTDIR/../../../tenon/scripts/lib.sh
source ../../tenon/scripts/lib.sh
for bin in tenon mortise; do
  cargo build --quiet --locked --manifest-path "../../$bin/Cargo.toml" --bin "$bin"
done
tmp=$(mktemp -d)
addr=127.0.0.1:$(tenon_ports 1)
pids=()
cleanup() {
  rc=$?
  if (( rc )); then tail -n 12 "$tmp"/*.log || true; fi
  tenon_stop "${pids[@]}"
  rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT
tenon_certs "$tmp"
export KUBECONFIG="$tmp/kubeconfig"
tenon_kubeconfig "$tmp" "$addr" "$KUBECONFIG"
"${CARGO_TARGET_DIR:-../../tenon/target}/debug/tenon" node --listen "$addr" --cert "$tmp/server.crt" \
  --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/data" >"$tmp/tenon.log" 2>&1 &
pids+=("$!")
tenon_wait "$tmp" "$addr" "${pids[0]}"
apply() { kubectl apply --validate=false "$@" >/dev/null; }
apply -f ../../tenon/deploy/keepalive.yaml -f ../../mortise/deploy/trd.yaml -f ../../mortise/deploy/rbac.yaml
sed -e 's/@SUBJECTS@/- {kind: User, name: admin}/' -e 's/@CONTROLLER@/executor/' manifests/platform.yaml | apply -f -
apply -f manifests/trd.yaml -f manifests/history.yaml -f manifests/capacity.yaml
apply -f - <<'EOF'
apiVersion: azure.tenon.io/v1alpha1
kind: AzureControlPlane
metadata: {name: default}
spec: {bootstrap: initial, release: initial, mortiseCapacity: 4}
status: {currentRelease: initial, phase: Ready}
---
apiVersion: azure.tenon.io/v1alpha1
kind: AzureVMPool
metadata: {name: mortise}
spec:
  role: mortise
  replicas: 0
  size: Standard_D4ds_v6
  autoscaling: {minReplicas: 0, maxReplicas: 4, targetUtilization: 0.7, observeOnly: true}
status: {phase: Ready, readyReplicas: 0}
EOF
for p in mortise-{0..2}; do
  tenon_leaf "$tmp" "$p" "/CN=mortise:$p/O=mortise" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  tenon_client_config "$tmp" "$addr" "$tmp/$p.toml" "$p"
  echo 'fleet = true' >>"$tmp/$p.toml"
  "${CARGO_TARGET_DIR:-../../mortise/target}/debug/mortise" --config "$tmp/$p.toml" --name "$p" --heartbeat 2s >"$tmp/$p.log" 2>&1 &
  pids+=("$!")
done
for _ in {1..35}; do
  kubectl get azurevmpool mortise -o json >"$tmp/pool.log"
  if jq -e '.status.autoscaling | .observation.coverage == 1 and .history.continuous and .history.cursor > 0' "$tmp/pool.log" >/dev/null; then
    echo 'Azure capacity: three live members, complete coverage and stream replay'
    exit 0
  fi
  sleep 2
done
exit 1
