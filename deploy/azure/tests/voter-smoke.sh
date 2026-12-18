#!/usr/bin/env bash
# Recover every logical voter on an empty disk using only its surviving peers.
set -euo pipefail
cd "$(dirname "$0")/.."
source ../../tenon/scripts/lib.sh
cargo build --quiet --locked --manifest-path ../../tenon/Cargo.toml --bin tenon
bin=${CARGO_TARGET_DIR:-../../tenon/target}/debug/tenon
tmp=$(mktemp -d)
declare -a voters=() storage=() coords=() genesis=()
cleanup() {
  rc=$?
  if ((rc)); then tail -n 10 "$tmp"/*.log || true; fi
  tenon_stop "${voters[@]}" "${storage[@]}"
  rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT
export TOKIO_WORKER_THREADS=2
tenon_certs "$tmp"
read -r -a ports <<<"$(tenon_ports 16)"
members=3
tenon_peer "$tmp" n3 'tenon:node:@3'
for i in 0 1 2; do
  coords+=(--coordinator "$((i+1))=localhost:${ports[i]}")
  genesis+=(--node "$((1000+i))=127.0.0.1:${ports[i+3]}")
  tenon_peer "$tmp" "c$i" "tenon:coordinator:$((i+1))"
  tenon_peer "$tmp" "n$i" "tenon:node:@$i"
done
start() {
  local i=$1 generation=$2
  shift 2
  "$bin" coordinator --ordinal "$i" --listen "127.0.0.1:${ports[i]}" --data "$tmp/$generation-$i" \
    --cert "$tmp/c$i.crt" --key "$tmp/c$i.key" --ca "$tmp/peer-ca.crt" "${coords[@]}" "$@" \
    --cells 2 --groups 6 --racks 3 --placement-cores 1 --health-listen "127.0.0.1:${ports[i+9]}" \
    >"$tmp/$generation-$i.log" 2>&1 &
  voters[i]=$!
}
for i in 0 1 2; do start "$i" genesis "${genesis[@]}"; done
join() {
  local i=$1 generation=$2 peer=${ports[12]} api=${ports[13]}
  if ((i < 3)); then peer=${ports[i+3]}; api=${ports[i+6]}; fi
  "$bin" node --ordinal "$i" --listen "127.0.0.1:$api" --data "$tmp/$generation-node-$i" \
    --cert "$tmp/server.crt" --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --cells 2 --cores 1 \
    --peer-listen "127.0.0.1:$peer" --peer-advertise "127.0.0.1:$peer" \
    --peer-cert "$tmp/n$i.crt" --peer-key "$tmp/n$i.key" --peer-ca "$tmp/peer-ca.crt" "${coords[@]}" \
    >"$tmp/$generation-node-$i.log" 2>&1 &
  storage[i]=$!
}
for i in 0 1 2; do join "$i" genesis; done
export KUBECONFIG="$tmp/kubeconfig"
tenon_kubeconfig "$tmp" "127.0.0.1:${ports[6]}" "$KUBECONFIG"
healthy() {
  local i
  for i in 0 1 2; do curl -fs --max-time 2 "http://127.0.0.1:${ports[i+9]}/readyz" >/dev/null || return 1; done
  kubectl --request-timeout=3s get --raw '/tenon/admin/maintenance?members=true' | \
    jq -e --argjson count "$members" '.ready and (.members|length) == 2 and all(.members[]; length == $count)' >/dev/null
}
wait_ready() {
  for _ in {1..90}; do
    if healthy; then return; fi
    sleep 1
  done
  return 1
}
wait_ready
uid=$(kubectl create -f - -o jsonpath='{.metadata.uid}' <<'EOF'
apiVersion: tenon.io/v1
kind: TenonNamespace
metadata: {name: witness}
EOF
)
for i in 0 1 2; do
  tenon_stop "${voters[i]}"
  start "$i" replacement
  kubectl --request-timeout=10s annotate tenonnamespace witness "voter-$i=replaced" >/dev/null
  wait_ready
  test "$(kubectl get tenonnamespace witness -o jsonpath='{.metadata.uid}')" = "$uid"
done
echo 'Recovered all three voters, preserving membership and namespace identity across two cells'
# Exercise a full storage replacement and reuse a retired network allocation
# on an empty disk. Both the old and new processes must be able to serve while
# the data moves. Perform maintenance via another API replica.
tenon_kubeconfig "$tmp" "127.0.0.1:${ports[7]}" "$KUBECONFIG"
members=4
join 3 surge
wait_ready
kubectl create --raw "/tenon/admin/nodes?address=127.0.0.1:${ports[3]}" -f - <<<'{"Remove":1000}' >/dev/null
members=3
wait_ready
tenon_stop "${storage[0]}"
join 0 recycled
# Like the service's Restart=always, restart after the persisted generation
# advances. Do not hide crashes unrelated to a retired storage identity.
for _ in {1..60}; do
  if ! kill -0 "${storage[0]}" 2>/dev/null; then break; fi
  sleep 1
done
! kill -0 "${storage[0]}" 2>/dev/null || exit 1
grep -q 'restarting as 2000 (Ok' "$tmp/recycled-node-0.log"
test "$(cat "$tmp/recycled-node-0/id")" = 2000
join 0 recycled
members=4
wait_ready
test "$(kubectl get tenonnamespace witness -o jsonpath='{.metadata.uid}')" = "$uid"
echo 'Recovered storage on a fresh disk at a previously retired address'
