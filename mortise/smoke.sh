#!/usr/bin/env bash
# End-to-end smoke test: a Tenon node and two Mortise processes sharing the shards of a Controller
# that fans Sets out into Pieces, counts them back in, and restyles them from a cluster-wide Knob.
# Kills and restarts processes, checking that every shard stays reconciled. Needs kubectl and jq.
set -euo pipefail
if (( $# )); then
  if [[ $# == 1 && ( $1 == -h || $1 == --help ) ]]; then
    echo 'Usage: ./smoke.sh  # Run two Mortise processes against Tenon and check failover.'
    exit 0
  fi
  echo 'Usage: ./smoke.sh' >&2
  exit 2
fi

# shellcheck source=SCRIPTDIR/../tenon/scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../tenon/scripts/lib.sh"

cd "$(dirname "$0")"
if [[ -z ${TENON_BIN:-} ]]; then
  cargo build --quiet --locked --manifest-path ../tenon/Cargo.toml --bin tenon
  TENON_BIN="${CARGO_TARGET_DIR:-$PWD/../tenon/target}/debug/tenon"
fi
cargo build --quiet --locked
BIN="${CARGO_TARGET_DIR:-$PWD/target}/debug/mortise"
tmp="$(mktemp -d)"
port="$(tenon_ports 1)"
tenon="" a="" b=""
cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then tail -n 30 "$tmp"/*.log; fi
  # shellcheck disable=SC2086 # the processes not running are empty
  tenon_stop $a $b $tenon
  rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT

tenon_certs "$tmp"
tenon_kubeconfig "$tmp" "127.0.0.1:$port" "$tmp/kubeconfig"
for p in a b; do
  tenon_leaf "$tmp" "$p" "/CN=mortise:$p/O=mortise" ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
  tenon_client_config "$tmp" "127.0.0.1:$port" "$tmp/$p.toml" "$p"
  echo 'fleet = true' >>"$tmp/$p.toml"
done
"$TENON_BIN" node --listen "127.0.0.1:$port" --cert "$tmp/server.crt" --key "$tmp/server.key" \
  --client-ca "$tmp/ca.crt" --cells 2 --data "$tmp/data" >"$tmp/tenon.log" 2>&1 &
tenon=$!
tenon_wait "$tmp" "127.0.0.1:$port" "$tenon"

K=(kubectl --kubeconfig "$tmp/kubeconfig")
"${K[@]}" create -f deploy/trd.yaml -f ../tenon/deploy/keepalive.yaml -f deploy/rbac.yaml >/dev/null
"${K[@]}" create -f - >/dev/null <<'EOF'
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: mortise-smoke}
rules:
- {apiGroups: [tenon.io], resources: [tenontenants], verbs: [aggregate]}
- {apiGroups: [smoke.tenon.io], resources: ["*"], verbs: [get, list, watch, create, patch, delete]}
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: mortise-smoke}
roleRef: {name: mortise-smoke}
subjects: [{kind: Group, name: mortise}]
---
apiVersion: tenon.io/v1
kind: TenonNamespace
metadata: {name: default}
EOF
for kind in Set Piece Knob Item; do
  plural="$(tr '[:upper:]' '[:lower:]' <<<"$kind")s"
  scope=Cluster managed=false
  if [ "$kind" = Item ]; then scope=Namespaced managed=true; fi
  indexes="[]"
  if [ "$kind" = Piece ]; then indexes="[{name: set, fields: [\"metadata.labels['smoke.tenon.io/set']\"], unique: false}]"; fi
  "${K[@]}" create -f - >/dev/null <<EOF
apiVersion: tenon.io/v1
kind: TenonResourceDefinition
metadata: {name: $plural.smoke.tenon.io}
spec:
  group: smoke.tenon.io
  scope: $scope
  managed: $managed
  names: {plural: $plural, kind: $kind}
  indexes: $indexes
  versions:
  - name: v1
    served: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec: {type: object, x-kubernetes-preserve-unknown-fields: true}
          status: {type: object, x-kubernetes-preserve-unknown-fields: true}
EOF
done

wait_for() { # description, command...
  for _ in {1..600}; do
    if "${@:2}" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "timed out waiting for $1" >&2
  return 1
}
start() { # process name
  "$BIN" --config "$tmp/$1.toml" --name "$1" --heartbeat 2s >>"$tmp/$1.log" 2>&1 &
  eval "$1=$!"
}
holders() { # the processes holding shards, as "a b"
  "${K[@]}" get keepalives.coordination.tenon.io -l mortise.tenon.io/keepalive=shard -o json |
    jq -r '[.items[].spec.holder] | if length == 64 then unique | join(" ") else "" end'
}
held_by() { [ "$(holders)" = "$1" ]; }
get() { "${K[@]}" get "$1.smoke.tenon.io" "${@:2}" -o json; }
set_() { "${K[@]}" create -f - >/dev/null <<<"{apiVersion: smoke.tenon.io/v1, kind: Set, metadata: {name: $1}, spec: {replicas: $2}}"; }
scale() { "${K[@]}" patch sets.smoke.tenon.io "$1" --type merge -p "{\"spec\":{\"replicas\":$2}}" >/dev/null; }
pieces() { [ "$(get pieces | jq -r "[.items[] | select(.spec.color == \"$2\") | .metadata.name] | sort | join(\" \")")" = "$1" ]; }
counted() { [ "$(get sets "$1" | jq .status.pieces)" = "$2" ]; }
errors() { "${K[@]}" get controllers.mortise.tenon.io "$1" -o json | jq -r '.status.errors // {} | to_entries[] | "\(.key) \(.value)"'; }

# Only one namespace is watched, but the script reads the other and a cluster-wide Knob.
for ns in other watched; do
  "${K[@]}" create -f - >/dev/null <<EOF
{apiVersion: tenon.io/v1, kind: TenonNamespace, metadata: {name: $ns}}
---
{apiVersion: smoke.tenon.io/v1, kind: Item, metadata: {namespace: $ns, name: sample}, spec: {value: $ns}}
EOF
done
observed() { [ "$(get items sample -n watched | jq -r .status.seen)" = "$1" ]; }
untouched() { get items sample -n other | jq -e '.status.seen == null' >/dev/null; }
patch_items() {
  for ns in other watched; do
    "${K[@]}" patch items.smoke.tenon.io sample -n "$ns" --type merge -p "{\"spec\":{\"value\":\"$ns-$1\"}}" >/dev/null
  done
}
update_items() {
  patch_items "$1"
  wait_for "$1 namespace events" observed "watched-$1:other-$1:$2"
  untouched
}
"${K[@]}" create -f deploy/smoke/items.yaml -f deploy/smoke/sets.yaml >/dev/null

start a
wait_for "a holding every shard" held_by a
wait_for "initial namespace replay" observed watched:other:none
untouched
update_items live none
start b
wait_for "the shards split between a and b" held_by "a b"
echo "ok: two processes split the shards"

"${K[@]}" create -f - >/dev/null <<<'{apiVersion: smoke.tenon.io/v1, kind: Knob, metadata: {name: color}, spec: {color: red}}'
all=""
for i in 0 1 2 3 4 5 6 7; do
  set_ "s$i" 3
  all+=" s$i-0 s$i-1 s$i-2"
done
all="$(tr ' ' '\n' <<<"$all" | sed '/^$/d' | sort | paste -sd ' ')"
wait_for "every Set fanned out" pieces "$all" red
for i in 0 1 2 3 4 5 6 7; do wait_for "s$i counted" counted "s$i" 3; done
get sets | jq -r '.items[] | "\(.metadata.name) \(.metadata.labels["tenon.io/shard"])"' | sort >"$tmp/shards"
get pieces | jq -r '.items[] | "\(.metadata.labels["smoke.tenon.io/set"]) \(.metadata.labels["tenon.io/shard"])"' |
  sort -u | diff - "$tmp/shards"
echo "ok: Sets fan out into Pieces in their shards, and count them back in"
saved() { # every claim keeps the cursors of the sets Controller's watches
  [ "$("${K[@]}" get keepalives.coordination.tenon.io -l mortise.tenon.io/keepalive=shard -o json |
    jq '[.items[] | .spec.state.sets.cursors // {} | select(.sets and .pieces and .knobs)] | length')" = 64 ]
}
wait_for "every claim saving the Controller's state" saved
singleton() {
  "${K[@]}" get keepalives.coordination.tenon.io -l mortise.tenon.io/keepalive=shard -o json |
    jq -e '[.items[] | select(.spec.state.items.cursors.items) | .metadata.name] == ["mortise.shard.17"]' >/dev/null
}
wait_for 'namespace controller on its own lease' singleton
curl -sS --cacert "$tmp/ca.crt" --cert "$tmp/client.crt" --key "$tmp/client.key" \
  -XPATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"homeShard":18}}' \
  "https://127.0.0.1:$port/apis/mortise.tenon.io/v1alpha1/controllers/items" |
  jq -e '.code == 422 and (.message | contains("immutable"))' >/dev/null
echo "ok: claims keep where each shard's watches are"

scale s0 1
"${K[@]}" delete sets.smoke.tenon.io s1 >/dev/null
all="$(tr ' ' '\n' <<<"$all" | grep -v -e '^s0-[12]$' -e '^s1-' | paste -sd ' ')"
wait_for "s0 scaled down and s1 cleaned up" pieces "$all" red
wait_for "s0 counted" counted s0 1
"${K[@]}" patch knobs.smoke.tenon.io color --type merge -p '{"spec":{"color":"blue"}}' >/dev/null
wait_for "every Piece restyled" pieces "$all" blue
wait_for "namespace resync from a cluster-wide change" observed watched-live:other-live:blue

# Share the items controller's lease, but copy between tenant-local Items in either cell.
"${K[@]}" create -f deploy/smoke/copies.yaml >/dev/null

# Register at runtime. All tenants use identical keys.
tenant_api() {
  local uid=$1 path=$2 media=application/json; shift 2
  if [[ ${2:-} == PATCH ]]; then media=application/merge-patch+json; fi
  curl -fsS --cacert "$tmp/ca.crt" --cert "$tmp/client.crt" --key "$tmp/client.key" \
    -H "Tenon-Scope: tenant/$uid" -H "Content-Type: $media" "https://127.0.0.1:$port/apis/$path" "$@"
}
source_path=smoke.tenon.io/v1/namespaces/watched/items/sample
targets=smoke.tenon.io/v1/namespaces/other/items
tenant_seen() {
  tenant_api "$1" "$source_path" | jq -e --arg s "$2" '.status.seen==$s' >/dev/null
}
copied() {
  tenant_api "${scopes[$1]}" "$targets/${3:-sample}" | jq -e --arg s "$2" '(.status.copy // "")==$s' >/dev/null
}
declare -A scopes
for t in alpha beta remote; do
  tenon_roots "$tmp/$t" 1
  scopes[$t]=$(jq -n --arg name "$t" --rawfile ca "$tmp/$t/ca.crt" '{apiVersion:"tenon.io/v1",kind:"TenonTenant",
    metadata:{name:$name},spec:{cell:(if $name=="remote" then 1 else 0 end),frontProxy:{caBundle:$ca,allowedNames:["front-proxy-client"]}}}' |
    "${K[@]}" create -f - -o jsonpath='{.metadata.uid}')
  "${K[@]}" get tenonresourcedefinitions items.smoke.tenon.io -o json | jq '{apiVersion,kind,metadata:{name:.metadata.name},spec}' |
    tenant_api "${scopes[$t]}" tenon.io/v1/tenonresourcedefinitions --data-binary @- >/dev/null
  for ns in other watched; do
    tenant_api "${scopes[$t]}" tenon.io/v1/tenonnamespaces -d "{\"metadata\":{\"name\":\"$ns\"}}" >/dev/null
    tenant_api "${scopes[$t]}" "smoke.tenon.io/v1/namespaces/$ns/items" \
      -d "{\"metadata\":{\"name\":\"sample\"},\"spec\":{\"value\":\"$ns-$t\"}}" >/dev/null
  done
done
# Platform workers never execute tenant definitions, even in an opted-in tenant.
wait_for 'automatic Controller provisioning' tenant_api "${scopes[alpha]}" mortise.tenon.io/v1alpha1/controllers >/dev/null
"${K[@]}" create --dry-run=client -f deploy/smoke/local.yaml -o json |
  tenant_api "${scopes[alpha]}" mortise.tenon.io/v1alpha1/controllers --data-binary @- >/dev/null
# A matching label cannot make the platform Knob part of a remote cell transaction.
"${K[@]}" label tenontenants remote smoke.tenon.io/items=true >/dev/null
wait_for "cell 1 replay" copied remote watched-remote
for t in alpha beta; do
  tenant_api "${scopes[$t]}" "$source_path" | jq -e '.status.seen==null' >/dev/null
  copied "$t" ""
  "${K[@]}" label tenontenants "$t" smoke.tenon.io/items=true >/dev/null
  wait_for "$t joining the cell 0 feed" copied "$t" "watched-$t"
  wait_for "$t scoped transactions" tenant_seen "${scopes[$t]}" "watched-$t:other-$t:blue"
done
for color in green blue; do
  "${K[@]}" patch knobs.smoke.tenon.io color --type merge -p "{\"spec\":{\"color\":\"$color\"}}" >/dev/null
  for t in alpha beta; do
    wait_for "$t shared inventory change" tenant_seen "${scopes[$t]}" "watched-$t:other-$t:$color"
  done
done
tenant_api "${scopes[remote]}" "$source_path" | jq -e '.status.seen==null' >/dev/null
tenant_api "${scopes[alpha]}" "$source_path" | jq -e '.status.ranLocal==null' >/dev/null
[[ -z $(errors items) ]]
echo 'ok: opt-in and cell-local Lua instances sharing platform inventory'
untouched
update_items split blue
echo "ok: scaling down, deleting, and a cluster-wide change"

"${K[@]}" patch sets.smoke.tenon.io s2 --type merge -p '{"spec":{"fail":true}}' >/dev/null
shard="$(get sets s2 | jq -r '.metadata.labels["tenon.io/shard"]')"
failing() { [ "$(errors sets)" = "$shard s2: sets:14: asked to fail" ]; }
wait_for "s2's failure reported" failing
"${K[@]}" patch sets.smoke.tenon.io s2 --type merge -p '{"spec":{"fail":null}}' >/dev/null
clean() { [ -z "$(errors sets)" ]; }
wait_for "s2's failure cleared" clean
# Introduce a syntax error on line one of a copy of the running controller.
"${K[@]}" get controllers.mortise.tenon.io sets -o json |
  jq '{apiVersion, kind, metadata: {name: "broken"}, spec} | .spec.script = (")" + .spec.script)' |
  "${K[@]}" create -f - >/dev/null
broken() { errors broken | grep -q 'broken:1:'; }
wait_for "the broken script reported" broken
"${K[@]}" delete controllers.mortise.tenon.io broken >/dev/null
echo "ok: failures are reported in the Controller's status"

"${K[@]}" create -f ../blip/deploy/trd.yaml -f ../blip/deploy/host-status.yaml >/dev/null
wait_for "the BlipHost type" "${K[@]}" get bliphosts.compute.tenon.io
stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
keepalive() { # node, renewTime
  local shard uid
  read -r shard uid < <("${K[@]}" get bliphosts.compute.tenon.io "$1" -o json |
    jq -r '[.metadata.labels["tenon.io/shard"], .metadata.uid] | @tsv')
  "${K[@]}" create -f - >/dev/null <<<"{apiVersion: coordination.tenon.io/v1alpha1, kind: Keepalive,
    metadata: {name: $1, labels: {compute.tenon.io/node: $1, tenon.io/shard: '$shard'}},
    spec: {holder: $1, renewTime: '$2', durationSeconds: 4,
      state: {agent: agent-$1, hostUID: '$uid', interval: '$2'}}}"
}
renew() {
  local t
  t=$(stamp)
  "${K[@]}" patch keepalives.coordination.tenon.io "$1" --type merge \
    -p "{\"spec\":{\"renewTime\":\"$t\",\"state\":{\"interval\":\"$t\"}}}" >/dev/null
}
ready() { # node, expected readiness; the agent's own fields stay
  [ "$("${K[@]}" get bliphosts.compute.tenon.io "$1" -o json |
    jq -c '[.status.ready, (.status.readyTime | type), .status.capacity.cpus]')" = "[$2,\"string\",4]" ]
}
for n in n1 n2 n3; do
  "${K[@]}" create -f - >/dev/null <<<"{apiVersion: compute.tenon.io/v1alpha1, kind: BlipHost,
    metadata: {name: $n, labels: {compute.tenon.io/node: $n}}, status: {agent: agent-$n, capacity: {cpus: 4}}}"
done
keepalive n1 "$(stamp)"
keepalive n2 2000-01-01T00:00:00Z
wait_for "n1 ready" ready n1 true
wait_for "n2, renewed long ago, not ready" ready n2 false
wait_for "n3, without a Keepalive, not ready" ready n3 false
wait_for "n1 not ready once its Keepalive expires" ready n1 false
renew n1
renew n2
wait_for "n1 ready again" ready n1 true
wait_for "n2 ready once renewed" ready n2 true
"${K[@]}" delete keepalives.coordination.tenon.io n1 >/dev/null
wait_for "n1 not ready without its lease" ready n1 false
[ -z "$(errors host-status)" ]
echo "ok: the host-status Controller tracks Blip's lease"

kill "$b"
wait "$b" || true
b=""
wait_for "a holding every shard again" held_by a
if "${K[@]}" get keepalives.coordination.tenon.io mortise.b >/dev/null 2>&1; then
  echo "b left its keepalive behind" >&2
  exit 1
fi
scale s3 4
all+=" s3-3"
wait_for "s3 scaled up by a alone" pieces "$(tr ' ' '\n' <<<"$all" | sort | paste -sd ' ')" blue
echo "ok: a stopped process hands its shards over"

start b
wait_for "the shards split again" held_by "a b"

# Put the source inside the secondary selector before the outage. Both targets
# read it, but only sample is queued by a change to watched/sample.
remote=${scopes[remote]}
source_rv=$(tenant_api "$remote" "$source_path" -X PATCH \
  -d '{"metadata":{"labels":{"live":"true"}},"spec":{"value":"selected"}}' | jq -er .metadata.resourceVersion)
wait_for "remote source entering the selector" copied remote selected
tenant_api "$remote" "$targets" -d '{"metadata":{"name":"idle"}}' >/dev/null
wait_for "second remote target" copied remote selected idle
"${K[@]}" create -f deploy/smoke/exits.yaml >/dev/null

# Wait for durable progress, including the targets' own status writes. Pending
# work or an unfinished resync could legitimately revisit an unchanged key.
copies_saved() {
  local rv
  rv=$(tenant_api "$remote" "$targets/$1" | jq -er .metadata.resourceVersion) || return 1
  "${K[@]}" get keepalives.coordination.tenon.io mortise.shard.17 -o json |
    jq -e --arg uid "$remote" --arg target "$rv" --arg source "$source_rv" '
      def reached($rv): [length, .] >= ($rv | [length, .]);
      .spec.state[$uid + "/copies"] | .cell == 1 and .pending == {} and .resync != true and
      .membership.targets != null and .membership.targets == .membership.sources and
      (.cursors.targets | reached($target)) and (.cursors.sources | reached($source))' >/dev/null
}
exits_saved() { # The only fleet controller here saves one small record per checkpoint.
  local path
  path=$("${K[@]}" get tenonstreams.tenon.io -n default -l mortise.tenon.io/checkpoint=fleet -o json |
    jq -er '.items | select(length == 1) | .[0].metadata | "\(.name)/records?uid=\(.uid)"') || return 1
  "${K[@]}" get --raw "/apis/tenon.io/v1/namespaces/default/tenonstreams/$path" |
    jq -e --arg uid "$remote" '.records[-1].payload | implode | fromjson |
      .work[$uid] != null and (.cursors | length == 2 and all(.[]; .rv > 0 and .membership != null))' >/dev/null
}
wait_for "tenant watch checkpoints" copies_saved idle
wait_for "elected aggregate checkpoint" exits_saved

# Only the singleton's home claim should carry its two watch cursors.
item_owner() {
  "${K[@]}" get keepalives.coordination.tenon.io -l mortise.tenon.io/keepalive=shard -o json |
    jq -er '[.items[] | select(.spec.state.items) | .spec] |
      select(length == 1) | .[0] | select(.state.items.cursors | .items and .knobs) | .holder'
}
owner="$(item_owner)"
case "$owner" in
  a) victim=$a; a=""; survivor=b ;;
  b) victim=$b; b=""; survivor=a ;;
  *) exit 1 ;;
esac
kill -KILL "$victim"
wait "$victim" 2>/dev/null || true
# A resume delivers a deletion for the selector exit. A fresh list would
# miss it on the secondary and revisit idle on the primary.
source_rv=$(tenant_api "$remote" "$source_path" -X PATCH \
  -d '{"metadata":{"labels":{"live":null}},"spec":{"value":"quiet"}}' | jq -er .metadata.resourceVersion)
patch_items handoff
wait_for "$survivor taking the shards of a killed process" held_by "$survivor"
wait_for "namespace events during handoff" observed watched-handoff:other-handoff:blue
wait_for "cell selector exit during handoff" copied remote quiet
wait_for "resumed tenant watch checkpoints" copies_saved sample
if ! copied remote selected idle; then
  echo "cell handoff revisited an unchanged target" >&2
  exit 1
fi
restored() { tenant_api "$remote" "$source_path" | jq -e '.status.restored == "selected"' >/dev/null; }
wait_for "elected aggregate restoring the pre-exit value and work" restored
"${K[@]}" delete controllers.mortise.tenon.io exits >/dev/null
echo "ok: tenant and elected aggregate watches resume from checkpoints across handoff"
for t in alpha beta; do
  tenant_api "${scopes[$t]}" "$source_path" -X PATCH \
    -d "{\"metadata\":{\"labels\":{\"live\":\"true\"}},\"spec\":{\"value\":\"after-$t\"}}" >/dev/null
done
for t in alpha beta; do
  wait_for "$t handoff" tenant_seen "${scopes[$t]}" "after-$t:other-$t:blue"
  wait_for "$t live secondary" copied "$t" "after-$t"
done
echo "ok: live secondary events stay tenant-local after handoff"
untouched
set_ s8 2
scale s4 0
all="$(tr ' ' '\n' <<<"$all s8-0 s8-1" | grep -v '^s4-' | sort | paste -sd ' ')"
wait_for "$survivor reconciling every shard" pieces "$all" blue
wait_for "s8 counted" counted s8 2
update_items resumed blue
echo "ok: namespace filtering across replay, live changes, resync and handoff"
echo "ok: a killed process's shards move once its keepalive expires"
