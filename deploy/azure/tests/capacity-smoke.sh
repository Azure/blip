#!/usr/bin/env bash
# Exercise both controllers, RBAC, member reports and TenonStream replay.
# Simulate Azure inventory and scheduler load; stop at the first real Enroll.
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
sha=$(printf '%064d' 1)
apply -f - <<EOF
apiVersion: azure.tenon.io/v1alpha1
kind: AzureRelease
metadata: {name: initial}
spec: {tenon: '$sha', mortise: '$sha', blip: '$sha', azurevm: '$sha'}
EOF
apply -f - <<'EOF'
apiVersion: azure.tenon.io/v1alpha1
kind: AzureControlPlane
metadata: {name: default}
spec: {bootstrap: initial, release: initial, mortiseCapacity: 4, blipCapacity: 5, strategy: {maxParallel: 1}}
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
---
apiVersion: mortise.tenon.io/v1alpha1
kind: Controller
metadata: {name: blip-scheduler}
spec:
  fleet: true
  watches:
  - {name: pools, apiVersion: azure.tenon.io/v1alpha1, resource: azurevmpools, scope: all, passive: true}
  script: |
    function init() queue("inventory") end
    function reconcile(k)
      scheduler_sample({shards=1, synced=1, hosts=3, healthy=6, pools=6, parked=12, waiting=1}, {})
      queue(k, 1)
    end
EOF
for role in tenon blip; do
  apply -f - <<EOF
apiVersion: azure.tenon.io/v1alpha1
kind: AzureVMPool
metadata: {name: $role}
spec:
  role: $role
  replicas: 3
  size: Standard_D4ds_v6
  autoscaling: {minReplicas: 3, maxReplicas: 5, observeOnly: $([[ $role == tenon ]] && echo true || echo false)}
EOF
  owner=$(kubectl get azurevmpool "$role" -o jsonpath='{.metadata.uid}')
  for i in {0..2}; do
    apply -f - <<EOF
apiVersion: azure.tenon.io/v1alpha1
kind: AzureVM
metadata: {name: $role-$i}
spec: {pool: $role, poolUID: '$owner', role: $role, size: Standard_D4ds_v6, zone: '$((i+1))'}
status:
  phase: Ready
  machine: $role-$i
  vmID: $role-$i
  expires: $(($(date +%s)+7776000))
  cycle: ''
  replace: ''
  running: {coordinator: '$sha', azurevm: '$sha'}
EOF
  done
done
apply -f manifests/rollout.yaml
for p in mortise-{0..2}; do
  tenon_leaf "$tmp" "$p" "/CN=mortise:$p/O=mortise" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  tenon_client_config "$tmp" "$addr" "$tmp/$p.toml" "$p"
  echo 'fleet = true' >>"$tmp/$p.toml"
  "${CARGO_TARGET_DIR:-../../mortise/target}/debug/mortise" --config "$tmp/$p.toml" --name "$p" --heartbeat 2s >"$tmp/$p.log" 2>&1 &
  pids+=("$!")
done
for _ in {1..17}; do
  at=$(date +%s)
  sample=$(kubectl get --raw /tenon/admin/capacity)
  for i in {0..2}; do
    kubectl patch azurevm tenon-"$i" --type=merge -p "{\"status\":{
      \"executor\":{\"at\":$at,\"sha\":\"$sha\"},\"tenon\":{\"vmID\":\"tenon-$i\",\"at\":$at,\"values\":$sample}}}" >/dev/null
    kubectl patch azurevm blip-"$i" --type=merge -p "{\"status\":{\"blip\":{
      \"at\":$at,\"since\":$((at-100)),\"expires\":$((at+40)),\"vmID\":\"blip-$i\",\"hostUID\":\"host-$i\",
      \"tenantUID\":\"infra-$i\",\"poolUID\":\"disk-$i\",\"cpus\":4,\"memoryMiB\":8192,\"sizeGiB\":32,\"freeMiB\":30000}}}" >/dev/null
  done
  kubectl get azureoperation current --ignore-not-found -o json >"$tmp/op.log"
  if [[ -s $tmp/op.log ]] && jq -e '.spec.request.action == "Check" and .status.result == null' "$tmp/op.log" >/dev/null; then
    kubectl patch azureoperation current --type=merge -p '{"status":{"result":{"ok":true}}}' >/dev/null
  fi
  kubectl get azurevmpool mortise -o json >"$tmp/pool.log"
  kubectl get azurevmpool blip -o json >"$tmp/blip.log"
  kubectl get azurevmpool tenon -o json >"$tmp/storage.log"
  if [[ -s $tmp/op.log ]] && jq -e '.spec.request | .action == "Enroll" and .node == "blip-3"' "$tmp/op.log" >/dev/null; then
    jq -e '.spec.replicas == 4 and .status.autoscaling.lastDecision.reason == "WaitingForCapacity"' "$tmp/blip.log" >/dev/null
    jq -se 'all(.[]; .status.autoscaling | .observation.coverage == 1 and .history.continuous and .history.cursor > 0)' \
      "$tmp/pool.log" "$tmp/storage.log" >/dev/null
    echo 'Azure capacity: three live members, complete coverage, stream replay and Blip enrollment'
    exit 0
  fi
  sleep 6
done
exit 1
