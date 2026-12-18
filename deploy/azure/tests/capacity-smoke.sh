#!/usr/bin/env bash
# Exercise both controllers, RBAC, member reports and TenonStream replay.
# Simulate Azure, demand and one idle guest pool. Run real members, release
# transactions and capacity decisions, shortening only the stabilization times.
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
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=services -addext basicConstraints=critical,CA:TRUE \
  -keyout "$tmp/services.key" -out "$tmp/services.crt" 2>/dev/null
export KUBECONFIG="$tmp/kubeconfig"
tenon_kubeconfig "$tmp" "$addr" "$KUBECONFIG"
"${CARGO_TARGET_DIR:-../../tenon/target}/debug/tenon" node --listen "$addr" --cert "$tmp/server.crt" \
  --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --service-ca "$tmp/services.crt" --data "$tmp/data" >"$tmp/tenon.log" 2>&1 &
pids+=("$!")
tenon_wait "$tmp" "$addr" "${pids[0]}"
tenon_leaf "$tmp" rejected '/CN=mortise:mortise-0/O=system:masters' services 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
if curl -fsS --cacert "$tmp/ca.crt" --cert "$tmp/rejected.crt" --key "$tmp/rejected.key" \
    "https://$addr/tenon/admin/capacity" >/dev/null 2>&1; then
  echo 'Tenon accepted an administrator signed by the service CA' >&2
  exit 1
fi
apply() { kubectl apply --validate=false "$@" >/dev/null; }
apply -f ../../tenon/deploy/keepalive.yaml -f ../../mortise/deploy/trd.yaml -f ../../mortise/deploy/rbac.yaml
sed -e 's/@SUBJECTS@/- {kind: User, name: admin}/' -e 's/@CONTROLLER@/azurevm:executor/' manifests/platform.yaml | apply -f -
tenon_leaf "$tmp" executor '/CN=azurevm:executor' services 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
capacity() {
  curl -fsS --cacert "$tmp/ca.crt" --cert "$tmp/executor.crt" --key "$tmp/executor.key" "https://$addr/tenon/admin/capacity"
}
capacity >/dev/null
apply -f manifests/trd.yaml -f manifests/history.yaml
sed -E 's/grow = [0-9]+/grow = 15/g; s/shrink = [0-9]+/shrink = 15/g' manifests/capacity.yaml | apply -f -
sed '/^---/,$d' ../../blip/deploy/vm-pools.yaml | apply -f -
awk 'BEGIN { RS="---\n" } /name: snapshots.compute.tenon.io/ { print }' ../../blip/deploy/trd.yaml | apply -f -
apply -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: mock-pool-reader}
rules: [{apiGroups: [compute.tenon.io], resources: [virtualmachinepools, snapshots], verbs: [list]}]
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: mock-pool-reader}
roleRef: {name: mock-pool-reader}
subjects: [{kind: Group, name: mortise}]
---
apiVersion: compute.tenon.io/v1alpha1
kind: VirtualMachinePool
metadata: {name: guest, namespace: default}
spec:
  network: {cidr: 10.42.0.0/24}
  resources: {cpus: 1, memoryMiB: 512}
  boot:
    kernel: {url: https://example.org/vmlinuz}
    initramfs: {url: https://example.org/shim.cpio}
    cmdline: console=ttyS0
EOF
sha=$(printf '%064d' 1)
apply -f - <<EOF
apiVersion: deploy.tenon.io/v1alpha1
kind: ComponentRelease
metadata: {name: bootstrap}
spec: {tenon: '$sha', mortise: '$sha', azurevm: '$sha'}
---
apiVersion: deploy.tenon.io/v1alpha1
kind: ComponentRelease
metadata: {name: initial}
spec: {from: bootstrap, tenon: '$sha', mortise: '$sha', blip: '$sha', azurevm: '$sha'}
EOF
apply -f - <<'EOF'
apiVersion: azure.tenon.io/v1alpha1
kind: AzureControlPlane
metadata: {name: default}
spec: {release: bootstrap, blipCapacity: 6, strategy: {maxParallel: 12, minReadySeconds: 2}}

---
apiVersion: deploy.tenon.io/v1alpha1
kind: ComponentPool
metadata: {name: mortise}
spec:
  role: mortise
  replicas: 3
  size: Standard_D4ds_v6
  autoscaling: {minReplicas: 3, maxReplicas: 4, targetUtilization: 0.7, observeOnly: true}
status: {phase: Ready, readyReplicas: 3}
---
apiVersion: mortise.tenon.io/v1alpha1
kind: Controller
metadata: {name: blip-scheduler}
spec:
  fleet: true
  watches:
  - {name: pools, apiVersion: deploy.tenon.io/v1alpha1, resource: componentpools, scope: all, passive: true}
  script: |
    function init() queue("inventory") end
    function reconcile(k)
      local p = begin(""):get("pools", "blip")
      local hosts = p.spec.replicas
      scheduler_sample({shards=1, synced=1, hosts=hosts, healthy=6, pools=6, parked=12,
                        waiting=p.spec.autoscaling.maxReplicas==4 and 1 or 0}, {})
      queue(k, 1)
    end
---
apiVersion: mortise.tenon.io/v1alpha1
kind: Controller
metadata: {name: test-worker-auth}
spec:
  fleet: true
  serve: true
  watches:
  - {name: pools, apiVersion: deploy.tenon.io/v1alpha1, resource: componentpools, scope: all, passive: true}
  script: |
    function reconcile() end
    function request(req) return 200, req.peer end
EOF
for role in tenon blip; do
  apply -f - <<EOF
apiVersion: deploy.tenon.io/v1alpha1
kind: ComponentPool
metadata: {name: $role}
spec:
  role: $role
  replicas: 3
  size: Standard_D4ds_v6
  autoscaling: {minReplicas: 3, maxReplicas: 5, observeOnly: true}
EOF
done
apply -f manifests/rollout.yaml
read -r edge worker <<<"$(tenon_ports 2)"
tls="{\"ca\":\"$tmp/ca.crt\",\"cert\":\"$tmp/server.crt\",\"key\":\"$tmp/server.key\"}"
cat >"$tmp/extensions.json" <<EOF
{"listen":"127.0.0.1:$edge","tls":$tls,"workers":"127.0.0.1:$worker","worker_tls":$tls,
 "hosts":{"blip-0":{"uri":"urn:tenon:blip:blip-0"}}}
EOF
declare -A workers
start_member() {
  local p=$1 extensions=()
  if [[ $p == mortise-0 ]]; then extensions=(--extensions "$tmp/extensions.json"); fi
  tenon_leaf "$tmp" "$p" "/CN=mortise:$p/O=mortise" services 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  tenon_client_config "$tmp" "$addr" "$tmp/$p.toml" "$p"
  echo 'fleet = true' >>"$tmp/$p.toml"
  "${CARGO_TARGET_DIR:-../../mortise/target}/debug/mortise" --config "$tmp/$p.toml" --name "$p" --heartbeat 2s "${extensions[@]}" >"$tmp/$p.log" 2>&1 &
  pids+=("$!")
  workers[$p]=$!
}
for p in mortise-{0..2}; do start_member "$p"; done
kubectl wait --for=jsonpath='{.status.currentRelease}'=bootstrap --timeout=60s azurecontrolplane/default
# A replacement can rekey, but a different or ambiguous allocation is rejected
# even with a matching common name and a certificate from the trusted CA.
worker_request() {
  tenon_leaf "$tmp" agent '/CN=blip:blip-0' ca "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=$1\n"
  curl -sS --retry 10 --retry-connrefused --retry-delay 1 --cacert "$tmp/ca.crt" --cert "$tmp/agent.crt" \
    --key "$tmp/agent.key" -w ':%{http_code}' "https://127.0.0.1:$worker/"
}
for _ in 1 2; do test "$(worker_request URI:urn:tenon:blip:blip-0)" = blip-0:200; done
test "$(worker_request URI:urn:tenon:blip:blip-1)" = 'unknown worker:403'
test "$(worker_request URI:urn:tenon:blip:blip-0,URI:urn:tenon:blip:blip-1)" = 'unknown worker:403'
test "$(kubectl get componentinstances -o json | jq '.items|length')" = 0
pool=$(kubectl get componentpool tenon -o jsonpath='{.metadata.uid}')
revision=$(kubectl get componentrelease bootstrap -o jsonpath='{.metadata.uid}')
for i in {0..2}; do
  apply -f - <<EOF
apiVersion: deploy.tenon.io/v1alpha1
kind: ComponentInstance
metadata: {name: tenon-$i}
spec:
  role: tenon
  pool: tenon
  poolUID: $pool
  zone: '$((i+1))'
  temporary: true
  owner: seed-$i
  voter: $((i+1))
  revision: $revision
  template: {size: Standard_D4ds_v6, release: {tenon: '$sha', mortise: '$sha', azurevm: '$sha'}}
EOF
done
kubectl patch azurecontrolplane default --type=merge -p '{"spec":{"release":"initial"}}'
phase=bootstrap
for _ in {1..100}; do
  kubectl get azureoperations -o json >"$tmp/ops.log"
  while read -r name result; do
    if [[ $name == mortise-* ]]; then
      if [[ $result == *'"drained":'* ]]; then tenon_stop "${workers[$name]}"; fi
      if [[ ! -v workers[$name] ]]; then start_member "$name"; fi
    fi
    kubectl patch azureoperation "$name" --type=merge -p "$result" >/dev/null
  done < <(jq -r --arg sha "$sha" '.items[] | select(.status.result == null) | .spec.request |
    .node + " " + ({status:{result:(
      if .action == "Enroll" then {running:{node:$sha, coordinator:$sha, azurevm:$sha, blip:$sha, mortise:$sha},
        machine:.node,vmID:.uid,privateIP:"test",expires:((now|floor)+7776000)}
      elif .action == "Transfer" then {voter:.voter}
      elif .action == "Drain" then {drained:.vmID,resources:{nic:.uid}}
      elif .action == "Retire" then {retired:.vmID}
      elif .action == "Release" then {released:.vmID}
      else error(.action) end)}} | tojson)' "$tmp/ops.log")
  kubectl get azurevms -o json >"$tmp/vms.log"
  at=$(date +%s)
  kubectl patch virtualmachinepool guest --type=merge -p "{\"status\":{\"healthy\":true,\"claimed\":0,\"backlog\":0,\"heartbeat\":$at}}" >/dev/null
  sample=$(capacity | jq ' .tenon_disk_capacity_bytes=1000000 | .tenon_disk_available_bytes=950000 | .tenon_disk_reserve_bytes=1000')
  if [[ $phase == grow ]]; then sample=$(jq '.tenon_api_reads_running=.tenon_api_reads_limit' <<<"$sample"); fi
  while read -r name update; do
    kubectl patch azurevm "$name" --type=merge -p "$update" >/dev/null
  done < <(jq -r --arg sha "$sha" --argjson at "$at" --argjson sample "$sample" '
    .items[] | select(.status.vmID and (.status.phase == "Joining" or .status.phase == "Ready")) |
    .metadata.name + " " + ({metadata:{uid:.metadata.uid}, status:(
      if .spec.role == "mortise" then {executor:{at:$at,vmID:.status.vmID,sha:$sha}}
      elif .spec.role == "tenon" then {tenon:{ready:true,coordinator:(.status.voter != null),vmID:.status.vmID,at:$at,values:$sample}}
      else {blip:{at:$at,since:($at-100),expires:($at+40),vmID:.status.vmID,hostUID:.metadata.uid,
        tenantUID:"",poolUID:.metadata.uid,cpus:4,memoryMiB:8192,sizeGiB:32,freeMiB:30000}} end)} | tojson)' "$tmp/vms.log")
  kubectl get azurecontrolplane default -o json >"$tmp/plane.log"
  kubectl get componentinstances -o json >"$tmp/instances.log"
  if ! jq -e '.status.currentRelease == "initial"' "$tmp/plane.log" >/dev/null; then sleep 1; continue; fi
  jq -e 'all(.items[]; .spec.temporary != true)' "$tmp/instances.log" >/dev/null
  jq -e '[.items[].status.voter // empty] | sort == [1,2,3]' "$tmp/vms.log" >/dev/null
  kubectl get componentpools -o json | jq -c '.items[] | {role:.spec.role,replicas:.spec.replicas,ready:.status.readyReplicas,a:.status.autoscaling}' >"$tmp/pools.log"
  converged() {
    jq -se --argjson n "$1" 'length==3 and all(.[]; .replicas==$n and .ready==$n and .a.lastDecision.desiredReplicas==$n and
      .a.lastDecision.result=="Ready" and .a.observation.coverage==1 and .a.history.continuous and .a.history.cursor>0)' "$tmp/pools.log" >/dev/null
  }
  if [[ $phase == bootstrap ]]; then
    for role in tenon blip; do
      kubectl patch componentpool "$role" --type=merge -p '{"spec":{"autoscaling":{"observeOnly":false,"maxReplicas":4}}}'
    done
    kubectl patch componentpool mortise --type=merge -p '{"spec":{"autoscaling":{"observeOnly":false,"minReplicas":4}}}'
    phase=grow
  elif [[ $phase == grow ]] && converged 4; then
    jq -se 'any(.[]; .role=="blip" and .a.lastDecision.reason=="WaitingForCapacity")' "$tmp/pools.log" >/dev/null
    for role in tenon mortise blip; do
      kubectl patch componentpool "$role" --type=merge -p '{"spec":{"autoscaling":{"minReplicas":3,"maxReplicas":3}}}'
    done
    phase=shrink
  elif [[ $phase == shrink ]] && converged 3; then
    jq -e '.items | length == 9' "$tmp/instances.log" >/dev/null
    echo 'Azure controllers: bootstrap handoff, live Mortise turnover, stream replay and 3 -> 4 -> 3 for all components'
    exit 0
  fi
  sleep 6
done
exit 1
