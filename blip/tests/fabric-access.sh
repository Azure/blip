#!/usr/bin/env bash
# Direct customer onboarding on a three-cell dev node. No VM hosts required.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=SCRIPTDIR/../../tenon/scripts/lib.sh
source tenon/scripts/lib.sh
if [[ -z ${TENON_BIN:-} ]]; then
  cargo build -q --locked --manifest-path tenon/Cargo.toml --bin tenon
  TENON_BIN=${CARGO_TARGET_DIR:-tenon/target}/debug/tenon
fi
if [[ -z ${MORTISE_BIN:-} ]]; then
  cargo build -q --locked --manifest-path mortise/Cargo.toml --bin mortise
  MORTISE_BIN=${CARGO_TARGET_DIR:-mortise/target}/debug/mortise
fi

tmp=$(mktemp -d)
pid='' mortise=''
cleanup() {
  if [[ -n $mortise ]]; then tenon_stop "$mortise"; fi
  if [[ -n $pid ]]; then tenon_stop "$pid"; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
export HOME="$tmp"
read -r port edge workers <<<"$(tenon_ports 3)"
addr=127.0.0.1:$port
tenon_certs "$tmp"
tenon_certs "$tmp/edge"
tenon_certs "$tmp/workers"
tenon_kubeconfig "$tmp" "$addr" "$tmp/admin"
tenon_leaf "$tmp" m1 /CN=mortise:m1/O=mortise ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
tenon_client_config "$tmp" "$addr" "$tmp/m1.toml" m1
echo 'fleet = true' >>"$tmp/m1.toml"
tls() { echo "{\"ca\":\"$tmp/$1/ca.crt\",\"cert\":\"$tmp/$1/$2.crt\",\"key\":\"$tmp/$1/$2.key\"}"; }
cat >"$tmp/mortise.json" <<EOF
{"listen":"127.0.0.1:$edge","tls":$(tls edge server),"workers":"127.0.0.1:$workers",
 "worker_tls":$(tls workers server),"hosts":{}}
EOF
cat >"$tmp/extensions.json" <<EOF
{"tls":$(tls edge client),"routes":{
  "compute.tenon.io/v1alpha1/sandboxes/steer":{"address":"127.0.0.1:$edge","verbs":["create"]},
  "compute.tenon.io/v1alpha1/transcripts/events":{"address":"127.0.0.1:$edge","verbs":["get"]},
  "compute.tenon.io/v1alpha1/sandboxes/audit":{"address":"127.0.0.1:1","verbs":["get"]},
  "compute.tenon.io/v1alpha1/sandboxplacements/audit":{"address":"127.0.0.1:1","verbs":["get"]}
}}
EOF
"$TENON_BIN" node --cells 3 --cores 2 --groups 6 --listen "$addr" --cert "$tmp/server.crt" \
  --extensions "$tmp/extensions.json" --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/data" &
pid=$!
tenon_wait "$tmp" "$addr" "$pid"
admin() { kubectl --kubeconfig "$tmp/admin" "$@"; }
setup() { python3 -B blip/deploy/sandboxes.py --kubeconfig "$tmp/admin" "$@"; }
install_api() { setup install --scheduler-shards 2 --kernel https://example.org/vmlinuz --shim https://example.org/shim.cpio; }
add_host() { setup add-host node-a --address 10.255.0.4 --endpoint 10.0.0.4 --storage 20; }
install_api
add_host
setup host node-a get diskpool node-a -o json | jq -e '.spec.devices == [{sizeGiB:20}]'

# Enroll a User and a Group against independent CAs.
for name in acme beta; do
  tenon_roots "$tmp/$name" 1
  tenon_leaf "$tmp/$name" client "/CN=$name/O=$name-team" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
done
enable_acme() { setup enable acme --cidr 10.60.0.0/16 --image guest:v1 --client-ca "$tmp/acme/ca.crt" --user acme "$@"; }
enable_acme --stage
setup activate
"$MORTISE_BIN" --config "$tmp/m1.toml" --name m1 --heartbeat 2s --extensions "$tmp/mortise.json" &
mortise=$!

# Exercise both the scheduler and the extension listener before and after live
# activation. No host is running: placement waits and steering must reach the
# controller for this tenant, which rejects the instruction until a runner is ready.
cat >"$tmp/demo.yaml" <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: demo}
spec: {image: seed, class: standard}
EOF
declare -A scope
invalid_sandbox() {
  local result
  if result=$(sed "s/^spec:.*/spec: {class: standard$1}/" "$tmp/demo.yaml" |
      kubectl create --dry-run=server --validate=strict -f - 2>&1) || [[ $result != *"$2"* ]]; then
    echo "expected dry-run to reject '$1' with '$2': $result" >&2
    return 1
  fi
}
demo() {
  local name=$1 uid code end
  uid=$(admin get tenontenants "$name" -o jsonpath='{.metadata.uid}')
  scope[$name]="/tenants/$uid"
  export KUBECONFIG="$tmp/$name/kubeconfig"
  kubectl config set-cluster "$name" --server="https://$addr${scope[$name]}" --certificate-authority="$tmp/ca.crt"
  kubectl config set-credentials "$name" --client-certificate="$tmp/$name/client.crt" --client-key="$tmp/$name/client.key"
  kubectl config set-context "$name" --cluster="$name" --user="$name" --namespace=default
  kubectl config use-context "$name"
  # Exercise validation negotiation and printing through the customer's own scope.
  kubectl explain sandbox.spec.save >/dev/null
  invalid_sandbox '' 'exactly one'
  invalid_sandbox ', image: seed, snapshot: saved' 'exactly one'
  invalid_sandbox ', image: seed, saev: saved' 'spec.saev'
  invalid_sandbox ', image: seed, disks: [{name: work}]' 'exactly one'
  invalid_sandbox ', image: seed, disks: [{name: work, snapshot: data, sizeGiB: 2}]' 'exactly one'
  invalid_sandbox ', image: seed, disks: [{name: work, snapshot: data, mode: Write}]' 'mode'
  sed 's/^spec:.*/spec: {class: standard, image: seed, disks: [{name: work, sizeGiB: 2, save: repo-v1}, {name: docs, snapshot: data, mode: ReadOnly}]}/' "$tmp/demo.yaml" |
    kubectl create --dry-run=server --validate=strict -f - -o json |
    jq -e '.spec.disks[0].mode == "CopyOnWrite" and .spec.disks[1].mode == "ReadOnly"' >/dev/null
  kubectl create -f "$tmp/demo.yaml"
  kubectl wait --timeout=30s '--for=jsonpath={.status.phase}=Pending' sandbox/demo
  kubectl get sandbox demo | grep -F 'WaitingForCapacity'
  [[ $(kubectl get sandbox demo -o jsonpath='{.metadata.generation}') == 1 ]]
  uid=$(kubectl get sandbox demo -o jsonpath='{.metadata.uid}')
  end=$((SECONDS + 30))
  while (( SECONDS < end )); do
    code=$(curl -sS --max-time 3 --cacert "$tmp/ca.crt" --cert "$tmp/$name/client.crt" --key "$tmp/$name/client.key" \
      -o "$tmp/steer" -w '%{http_code}' --json "{\"uid\":\"$uid\",\"revision\":0,\"prompt\":\"hello\"}" \
      "https://$addr${scope[$name]}/apis/compute.tenon.io/v1alpha1/namespaces/default/sandboxes/demo/steer")
    if [[ $code == 409 ]]; then return; fi
    kill -0 "$mortise"
    sleep .2
  done
  echo "$name: expected 409 from agent control, got $code: $(cat "$tmp/steer")" >&2
  return 1
}
demo acme
before=$(admin get sandboxnetwork acme -o json)
setup add-host node-b --address 10.255.0.5 --endpoint 10.0.0.5 --storage 20 --cell 1
setup enable beta --cidr 10.61.0.0/16 --image guest:v1 --cell 2 --hosts node-b,node-a --client-ca "$tmp/beta/ca.crt" --group beta-team
[[ $(admin get sandboxnetwork acme -o json) == "$before" ]]
setup host node-b get virtualmachinepools -o json | jq -e '[.items[].spec.network.cidr] == ["10.61.128.0/17"]'
if result=$(setup enable dev --cidr 10.60.128.0/20 --image guest:v1 2>&1) || [[ $result != *'overlapping networks'* ]]; then
  echo "expected rejection of an overlapping allocation: $result" >&2
  exit 1
fi
[[ -z $(admin get sandboxnetwork dev --ignore-not-found) ]]
setup enable dev --hosts node-b --cidr 10.62.0.0/16 --image guest:v1
setup host node-b get virtualmachinepool dev -o json | jq -e --arg uid "$(admin get tenontenant dev -o jsonpath='{.metadata.uid}')" \
  '.spec.sandboxTenantUID == $uid and .spec.network.cidr == "10.62.0.0/16"'

execution() { setup enable mortise-system --cidr 10.63.0.0/16 --snapshot runtime --image "runtime@sha256:$(printf '%064d' 1)" --isolated "$@"; }
if result=$(execution --client-ca "$tmp/acme/ca.crt" --user acme 2>&1) || [[ $result != *'platform-only'* ]]; then
  echo "expected rejection of customer credentials for isolated VMs: $result" >&2
  exit 1
fi
execution
execution
admin get controller mortise-replicas -o json | jq -e --arg uid "$(admin get tenontenant mortise-system -o jsonpath='{.metadata.uid}')" \
  '.spec.settings.origin == $uid and .spec.settings.image == "runtime"'
admin get tenontenant mortise-system -o json | jq -e '.metadata.labels["mortise.tenon.io/execution"] == "true" and (.spec.clientCA == null)'
setup tenant mortise-system get tenonrolebindings -o json | jq -e '.items == []'
admin label tenontenant mortise-system mortise.tenon.io/execution-
if result=$(setup activate 2>&1) || [[ $result != *'incompatible execution tenant'* ]]; then
  echo "expected rejection of an unmarked execution tenant: $result" >&2
  exit 1
fi
admin label tenontenant mortise-system mortise.tenon.io/execution=true
setup tenant mortise-system create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: runtime}
spec: {image: runtime, class: standard}
EOF
setup tenant mortise-system wait --timeout=30s '--for=jsonpath={.status.phase}=Pending' sandbox/runtime

demo beta
active=$(admin get sandboxdeployment default -o jsonpath='{.status.active.uid}')
for host in node-a node-b; do
  admin wait --timeout=30s --for=create "blipnodenetwork/$host"
  admin wait --timeout=30s "--for=jsonpath={.spec.generation}=$active" "blipnodenetwork/$host"
  admin get blipnodenetwork "$host" -o json | jq -e --arg host "$host" \
    '[.spec.tenants[] | select(.egress == "Isolated") | .networks | keys] == [[$host]]'
done
tenon_leaf "$tmp" node-a /CN=blip:node-a ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
node_get() {
  local code
  code=$(curl -sS --max-time 3 --cacert "$tmp/ca.crt" --cert "$tmp/node-a.crt" --key "$tmp/node-a.key" \
    -o /dev/null -w '%{http_code}' "https://$addr/$2")
  [[ $code == "$1" ]] || { echo "node-a: expected $1 for $2, got $code" >&2; return 1; }
}
api=apis/compute.tenon.io/v1alpha1
node_get 200 "$api/blipnodenetworks/node-a"
node_get 403 "$api/blipnodenetworks/node-b"
node_get 403 "$api/sandboxdeployments/default"
node_get 403 "$api/sandboxfabrics/$(admin get sandboxdeployment default -o jsonpath='{.status.active.name}')"
node_get 403 tenon/cells
host_uid=$(admin get tenontenant blip-host-node-a -o jsonpath='{.metadata.uid}')
on_node='labelSelector=compute.tenon.io/node=node-a'
node_get 200 "tenants/$host_uid/$api/networkinterfaces?$on_node"
node_get 200 "tenants/$host_uid/$api/virtualmachines?$on_node,compute.tenon.io/provider=cloud-hypervisor"
echo 'ok: Mortise reloaded the deployment, Blip can read only its node projection'

# Customer workloads and their own grants must survive a bootstrap rerun.
acme() { admin --server="https://$addr${scope[acme]}" "$@"; }
acme create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonResourceDefinition
metadata: {name: widgets.demo.tenon.io}
spec:
  group: demo.tenon.io
  scope: Namespaced
  names: {plural: widgets, singular: widget, kind: Widget, listKind: WidgetList}
  versions: [{name: v1, served: true, storage: true}]
---
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: widget-reader}
rules: [{apiGroups: [demo.tenon.io], resources: [widgets], verbs: [list]}]
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: widget-readers}
roleRef: {name: widget-reader}
subjects: [{kind: User, name: 'mtls:acme'}]
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: project-launcher}
roleRef: {name: sandbox-launcher}
subjects: [{kind: User, name: 'controller:11111111-1111-4111-1111-111111111111'}]
EOF
# Rerunning setup leaves live throughput policy and allocations intact.
admin patch tenontenants acme --type=merge -p '{"spec":{"throughput":{"weight":8}}}'
admin patch tenontenants blip-host-node-a --type=merge -p '{"spec":{"throughput":{"maxQueued":128}}}'
published=$(admin get sandboxdeployment default -o json)
install_api
add_host
enable_acme
[[ $(admin get sandboxdeployment default -o json) == "$published" ]]
[[ $(admin get tenontenants acme -o jsonpath='{.spec.throughput.weight}') == 8 ]]
[[ $(admin get tenontenants blip-host-node-a -o jsonpath='{.spec.throughput.maxQueued}') == 128 ]]
kubectl --kubeconfig "$tmp/acme/kubeconfig" get widgets.demo.tenon.io
setup host node-a get virtualmachinepools acme beta

# Extra compute grants and alternate bindings to the managed role still block bootstrap.
reject_extra() {
  local kind=$1 result
  acme create -f -
  if result=$(enable_acme 2>&1) || [[ $result != *"$kind/extra"* ]]; then
    echo "expected bootstrap to reject $kind/extra: $result" >&2
    exit 1
  fi
  acme delete "$kind" extra
}
for group in compute.tenon.io '*'; do
  reject_extra TenonRole <<EOF
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: extra}
rules: [{apiGroups: ['$group'], resources: [sandboxes], verbs: [list]}]
EOF
done
reject_extra TenonRoleBinding <<'EOF'
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: extra}
roleRef: {name: sandbox-user}
subjects: [{kind: User, name: 'mtls:other'}]
EOF
reject_extra TenonRoleBinding <<'EOF'
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: extra}
roleRef: {name: sandbox-launcher}
subjects: [{kind: User, name: 'mtls:other'}]
EOF

forbidden() {
  local reason=$1 result
  shift
  if result=$(kubectl "$@" 2>&1) || [[ $result != *'(Forbidden)'*"$reason"* ]]; then
    echo "expected Forbidden ($reason) for $*: $result" >&2
    return 1
  fi
}
check_access() {
  local name=$1 other="https://$addr${scope[$2]}" uid
  admin get sandboxnetwork "$name" -o json | jq -e --arg pin "$(sha256sum "$tmp/$name/ca.crt" | cut -d' ' -f1)" \
    '.spec.clientCASha256 == $pin' >/dev/null
  export KUBECONFIG="$tmp/$name/kubeconfig"
  uid=$(kubectl get sandbox demo -o jsonpath='{.metadata.uid}')
  [[ -n $uid && $uid == "$(setup tenant "$name" get sandbox demo -o jsonpath='{.metadata.uid}')" ]]
  kubectl get sandboxes -o json | jq -e --arg uid "$uid" '[.items[].metadata.uid] == [$uid]' >/dev/null
  kubectl get snapshots -o json | jq -e '.items == []' >/dev/null
  forbidden '' create --raw "${scope[$name]}/apis/compute.tenon.io/v1alpha1/namespaces/default/snapshots" -f - \
    <<<'{"apiVersion":"compute.tenon.io/v1alpha1","kind":"Snapshot","metadata":{"name":"fake"},"status":{"phase":"Ready"}}'
  forbidden 'URL prefix' --server="$other" get sandbox demo
  forbidden 'URL prefix' --server="$other" create --validate=false -f "$tmp/demo.yaml"
  forbidden 'URL prefix' --server="$other" delete sandbox demo
  forbidden 'create or delete' patch sandbox demo --type=merge -p '{"status":{"phase":"Ready"}}'
  # Parent access doesn't grant an extension. Discovery respects parent policy.
  local gv="${scope[$name]}/apis/compute.tenon.io/v1alpha1"
  kubectl get --raw "$gv" | jq -e '
    any(.resources[]; .name == "sandboxes/steer" and .namespaced and .verbs == ["create"]) and
    any(.resources[]; .name == "transcripts/events" and .namespaced and .verbs == ["get"]) and
    all(.resources[]; .name != "sandboxplacements/audit")' >/dev/null
  forbidden 'subresource access' get --raw "$gv/namespaces/default/sandboxes/demo/audit"
  forbidden 'platform authority' get --raw "$gv/namespaces/default/sandboxplacements/demo/audit"
  forbidden 'URL prefix' get --raw "${scope[$2]}/apis/compute.tenon.io/v1alpha1/namespaces/default/sandboxes/demo/steer"
  forbidden 'URL prefix' get --raw "${scope[$2]}/apis/compute.tenon.io/v1alpha1/namespaces/default/transcripts/$uid/events"
  # Platform-only resources are hidden from discovery; --raw needs the full scoped path.
  forbidden 'platform authority' create --raw \
    "${scope[$name]}/apis/compute.tenon.io/v1alpha1/namespaces/default/sandboxplacements" -f - \
    <<<'{"apiVersion":"compute.tenon.io/v1alpha1","kind":"SandboxPlacement","metadata":{"name":"demo"}}'
}
check_access acme beta
check_access beta acme
for name in acme beta; do
  kubectl --kubeconfig "$tmp/$name/kubeconfig" delete sandbox demo --timeout=10s
done

# Even if a platform operator installs VM definitions and grants in a customer
# tenant, local credentials must not be able to launch guests or provision taps.
admin get tenonresourcedefinitions virtualmachines.compute.tenon.io networkinterfaces.compute.tenon.io -o json |
  jq '.items[].metadata |= {name}' | acme create --validate=false -f -
acme create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: compute}
rules: [{apiGroups: [compute.tenon.io], resources: ['*'], verbs: ['*']}]
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: compute}
roleRef: {name: compute}
subjects: [{kind: User, name: 'mtls:acme'}]
EOF
for resource in virtualmachines networkinterfaces; do
  forbidden 'platform authority' --kubeconfig "$tmp/acme/kubeconfig" create --raw \
    "${scope[acme]}/$api/namespaces/default/$resource" -f - <<<'{"metadata":{"name":"guest"}}'
done

# A PEM formatting change breaks the enrolled pin, even if supplied on a retry.
echo >>"$tmp/acme/ca.crt"
admin patch tenontenants acme --type=merge -p "$(jq -Rs '{spec:{clientCA:.}}' <"$tmp/acme/ca.crt")"
if result=$(setup tenant acme get sandboxes 2>&1) || [[ $result != *'clientCA differs'* ]]; then
  echo "expected tenant to reject changed enrollment: $result" >&2
  exit 1
fi
if result=$(enable_acme 2>&1) || [[ $result != *'clientCA differs'* ]]; then
  echo "expected bootstrap to reject changed enrollment: $result" >&2
  exit 1
fi
