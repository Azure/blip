#!/usr/bin/env bash
# Jepsen-style black-box correctness harness for Tenon.
#   MODE=single|cluster DURATION=60 SEED=123 ./smoke.sh jepsen
# Single-node mode starts one `tenon node`, runs a mixed create/get/update-CAS/patch-test/delete
# workload with a kill -9 + restart + SIGSTOP/SIGCONT nemesis, and checks Porcupine
# linearizability, global resourceVersion monotonicity, and the watch contract. Cluster mode uses
# three coordinators and three storage nodes. MEMBERSHIP=1 (cluster) adds membership faults: add/remove a spare node, and kill -9 +
# wipe + rejoin of a serving node under a new id (`tenon admin node add/remove`).
# PARTITION=1 (cluster) starts tests/jepsen/proxy (jproxy), a TLS-terminating per-slot proxy on
# the peer mesh, and injects seeded one-way node cuts, node bridges, coordinator isolation, delay
# with jitter and connection resets for 5-20 s (log: $TMP/partition.log). Both modes also bind a second client cert
# (CN=jepsen-restricted) to a grp=a label-scoped TenonRole and check the restricted selector
# watchers + a 403 for an unselected LIST.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=SCRIPTDIR/../../scripts/lib.sh
source "$ROOT/scripts/lib.sh"

MODE="${MODE:-single}"
case "$MODE" in single|cluster) ;; *) echo "MODE must be single or cluster" >&2; exit 2 ;; esac
DURATION="${DURATION:-60}"
SEED="${SEED:-$RANDOM}"
KEYS="${KEYS:-16}"
CLIENTS="${CLIENTS:-8}"
MEMBERSHIP="${MEMBERSHIP:-0}"
SPLIT="${SPLIT:-0}" # cluster: split/merge nemesis (log: $TMP/split.log)
PARTITION="${PARTITION:-0}" # cluster: peer-mesh network partitions via the jproxy TLS proxy (log: $TMP/partition.log)
# Label pair the restricted identity is granted. The jepsen driver watches grp=a as that
# identity; set RBAC_SEL_GRP=b to prove the harness fails when the grant is too narrow.
RBAC_SEL_GRP="${RBAC_SEL_GRP:-a}"

tenon_go

# Each run owns a unique child, including when a parent is supplied.
DATA_BASE="$(tenon_tmp "${DATA_BASE:-${TMPDIR:-/tmp}}" tenon-jepsen-data)"
DATA_CLUSTER="$DATA_BASE/cluster"
DATA_SINGLE="$DATA_BASE/single"
TMP_BASE="${TMP_BASE:-${TMPDIR:-/tmp}}"
mkdir -p "$TMP_BASE"
TMP="$(tenon_tmp "$TMP_BASE" tenon-jepsen)"
if [ "$MODE" = cluster ]; then mkdir -p "$TMP" "$DATA_CLUSTER"; else mkdir -p "$TMP" "$DATA_SINGLE"; fi
LOG="$TMP/tenon.log"
EXITS="$TMP/exits.log"
: >"$LOG"
: >"$EXITS"
BIN="${TENON_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release/tenon}"

CATCHUP="${CATCHUP:-60s}"

echo "== jepsen: MODE=$MODE DURATION=${DURATION}s SEED=$SEED KEYS=$KEYS CLIENTS=$CLIENTS =="
echo "== artifacts: $TMP =="

if [[ -z ${TENON_BIN:-} ]]; then
  echo "== building tenon (release) =="
  (cd "$ROOT" && cargo build --release --quiet)
fi
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 2; }

echo "== building jepsen driver =="
(cd "$ROOT/tests/jepsen" && "$GO" test ./... && "$GO" build -o "$TMP/jepsen" .)
"$TMP/jepsen" -selftest
(cd "$ROOT/tests/jepsen" && "$GO" build -o "$TMP/jproxy" ./proxy)

read -r -a PORT <<<"$(tenon_ports 20)"

tenon_certs "$TMP"
tenon_leaf "$TMP" restricted /CN=jepsen-restricted ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
gen_peer() { tenon_peer "$TMP" "$1" "$2"; }

health() { # $1=addr
  curl -sf --max-time 2 --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
    "https://$1/healthz" >/dev/null 2>&1
}

wait_health() { # $1=addr $2=pidfile
  local addr="$1" pidf="$2"
  for _ in $(seq 1 300); do
    if health "$addr"; then return 0; fi
    if ! kill -0 "$(cat "$pidf" 2>/dev/null || echo 0)" 2>/dev/null; then return 1; fi
    sleep 0.1
  done
  return 1
}

api_ready() { # $1=addr: a GET that needs cluster state, unlike /healthz
  curl -sf --max-time 2 --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
    "https://$1/apis/tenon.io/v1/tenonnamespaces" >/dev/null 2>&1
}

wait_cluster_ready() {
  local i ok
  # Every node's API must route: the API server binds and answers /healthz well before the
  # coordinator register is usable, so probe all three before injecting any fault.
  for i in 0 1 2; do
    ok=0
    for _ in $(seq 1 600); do
      if api_ready "127.0.0.1:${NPORT[$i]}"; then ok=1; break; fi
      sleep 0.2
    done
    [ "$ok" = 1 ] || return 1
  done
}

post_json() { # $1=addr $2=path $3=body -> HTTP status on stdout
  curl -s -o /dev/null --max-time 20 -w '%{http_code}' \
    --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
    -H 'Content-Type: application/json' -X POST -d "$3" "https://$1$2"
}

widgets_ready() { # $1=addr
  curl -sf --max-time 5 --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
    "https://$1/apis/demo.tenon.io/v1/namespaces/jepsen/widgets" >/dev/null 2>&1
}

# Create the shared test namespace/type and verify that metadata survives a node restart.
bootstrap_cluster() {
  local i n f p ns trd
  ns='{"apiVersion":"tenon.io/v1","kind":"TenonNamespace","metadata":{"name":"jepsen"}}'
  trd='{"apiVersion":"tenon.io/v1","kind":"TenonResourceDefinition","metadata":{"name":"widgets.demo.tenon.io"},"spec":{"group":"demo.tenon.io","scope":"Namespaced","names":{"plural":"widgets","singular":"widget","kind":"Widget","listKind":"WidgetList"},"versions":[{"name":"v1","served":true,"storage":true}]}}'
  for _ in 1 2 3; do
    case "$(post_json "127.0.0.1:${NPORT[0]}" /apis/tenon.io/v1/tenonnamespaces "$ns")" in
      200|201|409) break ;;
    esac
    sleep 1
  done
  for _ in 1 2 3; do
    case "$(post_json "127.0.0.1:${NPORT[0]}" /apis/tenon.io/v1/tenonresourcedefinitions "$trd")" in
      200|201|409) break ;;
    esac
    sleep 1
  done
  for i in 0 1 2; do reload_node "$i" || return 1; done
}

# A second client identity (CN=jepsen-restricted, signed by the client CA) gets get/list/watch
# on widgets only through the grp=$RBAC_SEL_GRP label selector. The driver opens selector
# watchers as that identity and expects an unselected LIST to be 403. RBAC is cluster-scoped and
# applied by the admin identity created in gen_certs.
apply_rbac() {
  local role binding code
  role="{\"apiVersion\":\"tenon.io/v1\",\"kind\":\"TenonRole\",\"metadata\":{\"name\":\"jepsen-widgets-${RBAC_SEL_GRP}\"},\"rules\":[{\"apiGroups\":[\"demo.tenon.io\"],\"resources\":[\"widgets\"],\"verbs\":[\"get\",\"list\",\"watch\"],\"labelSelector\":{\"matchLabels\":{\"grp\":\"${RBAC_SEL_GRP}\"}}}]}"
  binding="{\"apiVersion\":\"tenon.io/v1\",\"kind\":\"TenonRoleBinding\",\"metadata\":{\"name\":\"jepsen-restricted-${RBAC_SEL_GRP}\"},\"roleRef\":{\"name\":\"jepsen-widgets-${RBAC_SEL_GRP}\"},\"subjects\":[{\"kind\":\"User\",\"name\":\"jepsen-restricted\"}]}"
  code=000
  for _ in $(seq 1 20); do
    code="$(post_json "$ADDR" /apis/tenon.io/v1/tenonroles "$role")"
    case "$code" in 200|201|409) break ;; esac
    sleep 0.5
  done
  case "$code" in 200|201|409) ;; *) echo "TenonRole create: HTTP $code" >&2; return 1 ;; esac
  code=000
  for _ in $(seq 1 20); do
    code="$(post_json "$ADDR" /apis/tenon.io/v1/tenonrolebindings "$binding")"
    case "$code" in 200|201|409) break ;; esac
    sleep 0.5
  done
  case "$code" in 200|201|409) ;; *) echo "TenonRoleBinding create: HTTP $code" >&2; return 1 ;; esac
  echo "== RBAC: jepsen-restricted -> get/list/watch widgets with grp=$RBAC_SEL_GRP =="
}

# kill -9 + restart slot $1 until it serves widgets (a fresh process loads the TRD at startup).
reload_node() {
  local i="$1" n f p ok=0 try
  n="$(sid "$i")"; f="$TMP/node-$n.pid"
  for try in 1 2 3 4 5; do
    p="$(cat "$f" 2>/dev/null || true)"
    if [ -n "$p" ]; then kill -9 "$p" 2>/dev/null || true; fi
    for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
    start_cluster_node "$i"
    wait_health "$(cat "$TMP/node-$i.addr")" "$f" || continue
    for _ in $(seq 1 200); do
      if widgets_ready "$(cat "$TMP/node-$i.addr")"; then ok=1; break; fi
      sleep 0.1
    done
    [ "$ok" = 1 ] && return 0
  done
  return 1
}

# Invoked by the EXIT trap, including after explicit exits.
# shellcheck disable=SC2317
cleanup() {
  rc=$?
  touch "$TMP/stop-nemesis" 2>/dev/null || true
  if [ -f "$TMP/nemesis.pid" ]; then kill "$(cat "$TMP/nemesis.pid")" 2>/dev/null || true; fi
  if [ -f "$TMP/node.pid" ]; then kill -CONT "$(cat "$TMP/node.pid")" 2>/dev/null || true; fi
  for f in "$TMP"/*.pid; do
    [ -f "$f" ] || continue
    p="$(cat "$f" 2>/dev/null || true)"
    [ -n "$p" ] || continue
    kill -CONT "$p" 2>/dev/null || true
    kill "$p" 2>/dev/null || true
  done
  sleep 0.2
  for f in "$TMP"/*.pid; do
    [ -f "$f" ] || continue
    p="$(cat "$f" 2>/dev/null || true)"
    [ -n "$p" ] || continue
    kill -9 "$p" 2>/dev/null || true
  done
  # Processes whose pid file a nemesis restart overwrote: every one we start names a $TMP file.
  pkill -CONT -f -- "$TMP/" 2>/dev/null || true
  pkill -9 -f -- "$TMP/" 2>/dev/null || true
  if [ "$rc" -eq 0 ]; then
    rm -rf -- "$DATA_BASE" || true
    if [ "$MODE" = cluster ]; then rm -rf -- "$DATA_CLUSTER" || true; fi
  else
    echo "--- tenon log (tail) ---"
    tail -n 80 "$LOG" 2>/dev/null || true
    echo "--- data kept: $DATA_BASE (artifacts: $TMP) ---"
    if [ "$MODE" = cluster ]; then echo "--- cluster data kept: $DATA_CLUSTER ---"; fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Launch a long-lived process in the background and record its exit status. The pid file holds the
# process's own pid (nemesis faults kill it directly); the waiting subshell only logs rc to
# $EXITS (137 = SIGKILL, 143 = SIGTERM) so a vanished node reports how it died.
spawn() { # $1=pidfile $2=tag, rest=command
  local pf="$1" tag="$2"; shift 2
  rm -f "$pf" # so the caller cannot read a stale pid before the new one is written
  ( "$@" >>"$LOG" 2>&1 & p=$!; echo "$p" >"$pf"
    echo "$(date -u +%FT%T) $tag start pid=$p" >>"$EXITS"
    rc=0; wait "$p" || rc=$?
    echo "$(date -u +%FT%T) $tag exit pid=$p rc=$rc" >>"$EXITS" ) &
  local i=0; while [ ! -s "$pf" ] && [ "$i" -lt 500 ]; do sleep 0.01; i=$((i + 1)); done
}

# ------------------------------------------------------------------ single-node topology
HTTP_PORT="${PORT[0]}"
ADDR="127.0.0.1:$HTTP_PORT"

start_single() {
  spawn "$TMP/node.pid" node-single "$BIN" node --listen "$ADDR" --cert "$TMP/server.crt" \
    --key "$TMP/server.key" \
    --client-ca "$TMP/ca.crt" --data "$DATA_SINGLE" --tombstone-retention 1h \
    --bookmark-interval 200ms --max-requests-inflight 2000 --max-mutating-requests-inflight 2000
  wait_health "$ADDR" "$TMP/node.pid"
}

nemesis_single() {
  RANDOM=$(( (SEED + 3) % 32768 )) # background subshells reseed RANDOM
  while [ ! -f "$TMP/stop-nemesis" ]; do
    sleep $((5 + RANDOM % 6))
    [ -f "$TMP/stop-nemesis" ] && break
    pid="$(cat "$TMP/node.pid" 2>/dev/null || true)"
    [ -n "$pid" ] || continue
    if [ $((RANDOM % 10)) -lt 7 ]; then
      echo "[nemesis $(date +%T)] kill -9 node $pid" >>"$LOG"
      kill -9 "$pid" 2>/dev/null || true
      for _ in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.05; done
      if ! start_single; then
        echo "[nemesis $(date +%T)] restart failed, retrying" >>"$LOG"
        sleep 1
        start_single || true
      fi
    else
      echo "[nemesis $(date +%T)] SIGSTOP node $pid" >>"$LOG"
      kill -STOP "$pid" 2>/dev/null || true
      sleep $((2 + RANDOM % 4))
      kill -CONT "$pid" 2>/dev/null || true
      echo "[nemesis $(date +%T)] SIGCONT node $pid" >>"$LOG"
    fi
  done
}

# ------------------------------------------------------------------ cluster topology


declare -a CIDS=(101 102 103) NIDS=(1 2 3)
declare -a CADDR NPORT CPORT PEERPORT CPPROXY NPROXY

gen_cluster_certs() {
  local i n c
  for i in 0 1 2; do
    n="${NIDS[$i]}"; c="${CIDS[$i]}"
    gen_peer "n$n" "tenon:node:$n"
    gen_peer "c$c" "tenon:coordinator:$c"
  done
}

set_cluster_ports() {
  local i
  for i in 0 1 2; do
    CPORT[i]="${PORT[$((i+1))]}"
    NPORT[i]="${PORT[$((i+4))]}"
    PEERPORT[i]="${PORT[$((i+7))]}"
    CPPROXY[i]="${PORT[$((i+10))]}"
    NPROXY[i]="${PORT[$((i+13))]}"
    CADDR[i]="127.0.0.1:${CPORT[$i]}"
  done
  NPROXY[3]="${PORT[16]}" # spare node slot
  PEERPORT[3]="${PORT[19]}"
}

# The address peers dial for a slot: the proxy listener when PARTITION=1, else the real port. The
# process itself always binds/node-$i.peer; only the advertised peer address goes through jproxy.
adv_peer_addr() {
  if [ "$PARTITION" = 1 ]; then echo "127.0.0.1:${NPROXY[$1]}"; else echo "127.0.0.1:${PEERPORT[$1]}"; fi
}
adv_coord_addr() {
  if [ "$PARTITION" = 1 ]; then echo "127.0.0.1:${CPPROXY[$1]}"; else echo "${CADDR[$1]}"; fi
}

# One TLS proxy listening port per peer slot (3 coordinators + 4 node slots incl. the membership
# spare). It learns the source from the mTLS cert, so cut rules are directional and per pair.
start_proxy() {
  local i n c id first=1
  {
    printf '{"ca":"%s/peer-ca.crt","control":"127.0.0.1:%s","slots":[' "$TMP" "${PORT[17]}"
    for i in 0 1 2; do
      c="${CIDS[$i]}"
      [ $first = 1 ] || printf ','
      printf '{"name":"c%s","role":"coordinator","id":%s,"listen":"127.0.0.1:%s","dial":"%s","cert":"%s/c%s.crt","key":"%s/c%s.key"}' \
        "$i" "$c" "${CPPROXY[$i]}" "${CADDR[$i]}" "$TMP" "$c" "$TMP" "$c"
      first=0
    done
    for i in 0 1 2 3; do
      [ $first = 1 ] || printf ','
      if [ "$i" = 3 ]; then id=0; else id="${NIDS[$i]}"; fi
      if [ "$id" = 0 ]; then
        printf '{"name":"n%s","role":"node","id":0,"listen":"127.0.0.1:%s","dial":"127.0.0.1:%s","cert":"","key":""}' \
          "$i" "${NPROXY[$i]}" "${PORT[19]}"
      else
        printf '{"name":"n%s","role":"node","id":%s,"listen":"127.0.0.1:%s","dial":"127.0.0.1:%s","cert":"%s/n%s.crt","key":"%s/n%s.key"}' \
          "$i" "$id" "${NPROXY[$i]}" "${PEERPORT[$i]}" "$TMP" "$id" "$TMP" "$id"
      fi
      first=0
    done
    printf ']}\n'
  } >"$TMP/proxy.json"
  echo "127.0.0.1:${PORT[17]}" >"$TMP/proxy.ctl"
  spawn "$TMP/proxy.pid" proxy "$TMP/jproxy" -config "$TMP/proxy.json"
  for _ in $(seq 1 200); do
    curl -sf --max-time 1 "http://$(cat "$TMP/proxy.ctl")/health" >/dev/null 2>&1 && return 0
    sleep 0.05
  done
  echo "proxy did not start" >&2
  return 1
}

start_cluster() {
  local i n c
  local coords=() nodes=()
  for i in 0 1 2; do
    coords+=(--coordinator "${CIDS[$i]}=$(adv_coord_addr "$i")")
    # --node is the peer mesh address (--peer-listen), not the HTTPS API port.
    nodes+=(--node "${NIDS[$i]}=$(adv_peer_addr "$i")")
  done
  for i in 0 1 2; do
    c="${CIDS[$i]}"
    spawn "$TMP/coord-$c.pid" "coord-$c" "$BIN" coordinator --id "$c" --listen "${CADDR[$i]}" \
      --cert "$TMP/c$c.crt" --key "$TMP/c$c.key" --ca "$TMP/peer-ca.crt" \
      --data "$DATA_CLUSTER/c$c" "${coords[@]}" "${nodes[@]}" --groups 24
  done
  sleep 1
  for i in 0 1 2; do
    n="${NIDS[$i]}"
    spawn "$TMP/node-$n.pid" "node-$n" "$BIN" node --id "$n" --listen "127.0.0.1:${NPORT[$i]}" \
      --cert "$TMP/server.crt" --key "$TMP/server.key" --client-ca "$TMP/ca.crt" \
      --data "$DATA_CLUSTER/n$n" \
      --peer-listen "127.0.0.1:${PEERPORT[$i]}" --peer-cert "$TMP/n$n.crt" \
      --peer-key "$TMP/n$n.key" --peer-ca "$TMP/peer-ca.crt" \
      --bookmark-interval 200ms --tombstone-retention 1h "${coords[@]}" "${nodes[@]}"
  done
  for i in 0 1 2; do
    wait_health "127.0.0.1:${NPORT[$i]}" "$TMP/node-${NIDS[$i]}.pid" || {
      echo "cluster node ${NIDS[$i]} did not become healthy" >&2
      return 1
    }
  done
  ADDR="127.0.0.1:${NPORT[0]}"
}

sid() { cat "$TMP/slot-$1.id"; } # current node id of slot $1 (0-2 serve the workload, 3 spare)

admin_node() { # $@: add ID=ADDR | remove ID, via a serving slot's API
  local j
  for j in 0 1 2; do
    [[ $1 == add && $(sid "$j") == "${2%%=*}" ]] && continue
    "$BIN" admin node "$@" --server "https://$(cat "$TMP/node-$j.addr")" --cert "$TMP/client.crt" \
      --key "$TMP/client.key" --ca "$TMP/ca.crt" >/dev/null 2>>"$LOG" && return 0
  done
  return 1
}

# The primary checks three serving replicas per group, no prev or pending snapshot.
# Match the slots and require the removal tombstone in that same report before wiping.
wait_stable() { # optional ID being retired
  local report slots good=0 end=$((SECONDS + 60))
  slots=$(cat "$TMP"/slot-*.id) || return 1
  while ((SECONDS < end)); do
    if report=$(admin_state maintenance) && python3 -c 'import json,sys
r = json.load(sys.stdin)
removed, slots = sys.argv[1:]
nodes = r["state"]["nodes"]
live = {i for i, n in nodes.items() if not n["dead"]}
sys.exit(not (r["ready"] is True and live == set(slots.split()) - {removed}
              and (not removed or nodes.get(removed, {}).get("dead") is True)))' "${1:-}" "$slots" <<<"$report"; then
      ((++good >= 3)) && return 0 # span the heartbeat timeout, as in scripts/remove.sh
    else
      good=0
    fi
    sleep 1
  done
  echo "[nemesis $(date +%T)] membership not stable after 60s (retiring ${1:-none})" >>"$LOG"
  return 1
}

# Membership faults, cycling: add a spare (new id), kill -9 + remove + wipe + rejoin a serving
# slot under a new id, remove the spare.
# Point a jproxy node slot at the id/cert/real port a membership step just created. The slot's
# listening (advertised) address is stable, so ClusterState and the proxy agree across replaces.
proxy_slot() { # $1=slot $2=id (0 clears)
  local ctl i="$1" id="$2"
  ctl="$(cat "$TMP/proxy.ctl" 2>/dev/null || true)"
  [ -n "$ctl" ] || return 0
  if [ "$id" = 0 ]; then
    curl -sf --max-time 5 -X POST -H 'Content-Type: application/json' \
      -d "{\"name\":\"n$i\",\"id\":0}" "http://$ctl/slot" >/dev/null || true
    return
  fi
  curl -sf --max-time 5 -X POST -H 'Content-Type: application/json' \
    -d "{\"name\":\"n$i\",\"id\":$id,\"dial\":\"127.0.0.1:$(cat "$TMP/node-$i.peer")\",\"cert\":\"$TMP/n$id.crt\",\"key\":\"$TMP/n$id.key\"}" \
    "http://$ctl/slot" >/dev/null || echo "[nemesis $(date +%T)] proxy slot n$i -> $id failed" >>"$LOG"
}

membership() { # $1=step
  local i n p new
  wait_stable || return 1
  [ ! -f "$TMP/stop-nemesis" ] || return 0
  new=$(( $(cat "$TMP/next.id") )); echo $((new + 1)) >"$TMP/next.id"
  case $(($1 % 3)) in
    0)
      echo "[nemesis $(date +%T)] add spare node $new" >>"$LOG"
      echo "$new" >"$TMP/slot-3.id"
      gen_peer "n$new" "tenon:node:$new"
      proxy_slot 3 "$new"
      start_cluster_node 3
      admin_node add "$new=$(cat "$TMP/node-3.paddr")" || return 1
      ;;
    1)
      i=$((RANDOM % 3)); n="$(sid "$i")"; p="$(cat "$TMP/node-$n.pid" 2>/dev/null || true)"
      echo "[nemesis $(date +%T)] kill -9, remove, wipe node $n; rejoin as $new" >>"$LOG"
      if [ -n "$p" ]; then kill -9 "$p" 2>/dev/null || true; fi
      for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
      rm -f "$TMP/node-$n.pid"
      admin_node remove "$n" && wait_stable "$n" || return 1
      rm -rf -- "${DATA_CLUSTER:?}/n$n"
      echo "$new" >"$TMP/slot-$i.id"
      gen_peer "n$new" "tenon:node:$new"
      proxy_slot "$i" "$new"
      start_cluster_node "$i"
      admin_node add "$new=$(cat "$TMP/node-$i.paddr")" || return 1
      reload_node "$i" || return 1
      ;;
    2)
      n="$(sid 3)"; p="$(cat "$TMP/node-$n.pid" 2>/dev/null || true)"
      echo "[nemesis $(date +%T)] remove spare node $n" >>"$LOG"
      admin_node remove "$n" && wait_stable "$n" || return 1
      if [ -n "$p" ]; then kill -9 "$p" 2>/dev/null || true; fi
      rm -f "$TMP/node-$n.pid" "$TMP/slot-3.id"
      rm -rf -- "${DATA_CLUSTER:?}/n$n"
      proxy_slot 3 0
      ;;
  esac
}

admin_state() { # nodes (default) or maintenance JSON from the first slot that answers
  local j
  for j in 0 1 2; do
    curl -sf --max-time 2 --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
      "https://$(cat "$TMP/node-$j.addr")/tenon/admin/${1:-nodes}" && return 0
  done
  return 1
}

# Repartition fault, alternating: split a random group of the newest epoch, then move every range
# back to the initial layout. Each action and the time until its epoch is pruned go to split.log.
# 409/503/504 (move in progress, no leader, not yet visible) are retried a few times.
repartition() { # $1=step
  local s arg out rc t0 try
  s="$(admin_state)" || { echo "[split $(date +%T)] no state" >>"$TMP/split.log"; return; }
  [ -f "$TMP/ranges0" ] || echo "$s" | python3 -c 'import json,sys
print(",".join("%d=%d" % (a, g) for a, g in json.load(sys.stdin)["topo"][0]["ranges"]))' >"$TMP/ranges0"
  if [ $(($1 % 2)) = 0 ]; then
    arg="split $(echo "$s" | python3 -c 'import json,sys,random
random.seed(int(sys.argv[1])); r=json.load(sys.stdin)["topo"][-1]["ranges"]
print(random.choice(sorted({g for _, g in r})))' "$RANDOM")"
  else
    arg="ranges $(cat "$TMP/ranges0")"
  fi
  t0=$(date +%s.%N)
  for try in 1 2 3 4 5; do
    # shellcheck disable=SC2086
    out="$("$BIN" admin $arg --server "https://$(cat "$TMP/node-$((RANDOM % 3)).addr")" \
  --cert "$TMP/client.crt" --key "$TMP/client.key" --ca "$TMP/ca.crt" 2>&1)"; rc=$?
    echo "[split $(date +%T)] admin $arg try $try rc=$rc: $(echo "$out" | tail -c 300 | tr '\n' ' ')" >>"$TMP/split.log"
    [ "$rc" = 0 ] && break
    case "$out" in *"ranges unchanged"*|*"in progress"*) break ;; esac
    sleep 2
  done
  [ "$rc" = 0 ] || return 0
  for _ in $(seq 1 600); do
    s="$(admin_state)" && [ "$(echo "$s" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["topo"]))')" = 1 ] && {
      echo "[split $(date +%T)] pruned after $(python3 -c "import time;print(round(time.time()-$t0,2))")s: $arg" >>"$TMP/split.log"
      return 0
    }
    [ -f "$TMP/stop-nemesis" ] && break
    sleep 0.1
  done
  echo "[split $(date +%T)] NOT pruned: $arg" >>"$TMP/split.log"
}

nemesis_split() {
  local r=0
  RANDOM=$(( (SEED + 7) % 32768 ))
  while [ ! -f "$TMP/stop-nemesis" ]; do
    for _ in $(seq $((10 + RANDOM % 11))); do [ -f "$TMP/stop-nemesis" ] || sleep 1; done
    [ -f "$TMP/stop-nemesis" ] && break
    repartition "$r"; r=$((r + 1))
  done
}

nemesis_cluster() {
  if [ "$SPLIT" = 1 ]; then nemesis_split & echo $! >"$TMP/nemesis-split.pid"; fi
  local n c f p i k m=0 classes=3
  RANDOM=$(( (SEED + 3) % 32768 )) # background subshells reseed RANDOM
  [ "$MEMBERSHIP" = 1 ] && classes=4
  # Cycle through all three fault classes (seed only picks the starting point and the targets);
  # a uniformly random pick can miss one class in a short run.
  k=$((RANDOM % 3))
  while [ ! -f "$TMP/stop-nemesis" ]; do
    sleep $((5 + RANDOM % 6))
    [ -f "$TMP/stop-nemesis" ] && break
    # Exactly one fault per interval:
    #   0: kill -9 a node and restart it (same id/data dir)
    #   1: kill -9 a coordinator and restart it (same id/data dir)
    #   2: SIGSTOP a node for 2-5 s, then SIGCONT
    case $((k % classes)) in
      3)
        membership "$m" || {
          echo "[nemesis] membership step $m failed" >>"$LOG"
          touch "$TMP/stop-nemesis"
          return 1
        }
        m=$((m + 1)) ;;
      0)
        i=$((RANDOM % 3)); n="$(sid "$i")"; f="$TMP/node-$n.pid"
        p="$(cat "$f" 2>/dev/null || true)"; [ -n "$p" ] || continue
        echo "[nemesis $(date +%T)] kill -9 node $n ($p)" >>"$LOG"
        kill -9 "$p" 2>/dev/null || true
        for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
        start_cluster_node "$i"
        ;;
      1)
        i=$((RANDOM % 3)); c="${CIDS[$i]}"; f="$TMP/coord-$c.pid"
        p="$(cat "$f" 2>/dev/null || true)"; [ -n "$p" ] || continue
        echo "[nemesis $(date +%T)] kill -9 coordinator $c ($p)" >>"$LOG"
        kill -9 "$p" 2>/dev/null || true
        for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
        start_cluster_coord "$f"
        ;;
      2)
        i=$((RANDOM % 3)); n="$(sid "$i")"; f="$TMP/node-$n.pid"
        p="$(cat "$f" 2>/dev/null || true)"; [ -n "$p" ] || continue
        echo "[nemesis $(date +%T)] SIGSTOP node $n ($p)" >>"$LOG"
        kill -STOP "$p" 2>/dev/null || true
        sleep $((2 + RANDOM % 4))
        kill -CONT "$p" 2>/dev/null || true
        echo "[nemesis $(date +%T)] SIGCONT node $n ($p)" >>"$LOG"
        ;;
    esac
    k=$((k + 1))
  done
}

# The arrays are not visible inside a backgrounded shell's nested function calls, so keep the
# port assignment in files written at startup.
# Restarts learn their peers from the coordinators' state (no --node seeds).
start_cluster_node() { # $1=slot
  local i="$1" n k; n="$(sid "$1")"
  local coords=()
  for k in 0 1 2; do
    coords+=(--coordinator "${CIDS[$k]}=$(cat "$TMP/coord-${CIDS[$k]}.paddr")")
  done
  spawn "$TMP/node-$n.pid" "node-$n" "$BIN" node --id "$n" --listen "$(cat "$TMP/node-$i.addr")" \
    --cert "$TMP/server.crt" --key "$TMP/server.key" --client-ca "$TMP/ca.crt" \
    --data "$DATA_CLUSTER/n$n" \
    --peer-listen "127.0.0.1:$(cat "$TMP/node-$i.peer")" --peer-cert "$TMP/n$n.crt" \
    --peer-key "$TMP/n$n.key" --peer-ca "$TMP/peer-ca.crt" \
    --bookmark-interval 200ms --tombstone-retention 1h "${coords[@]}"
}

start_cluster_coord() { # $1=pidfile e.g. .../coord-102.pid
  local f="$1" c k; c="$(basename "$f" | sed 's/^coord-//;s/\.pid$//')"
  local coords=() nodes=()
  for k in 0 1 2; do
    coords+=(--coordinator "${CIDS[$k]}=$(cat "$TMP/coord-${CIDS[$k]}.paddr")")
    nodes+=(--node "${NIDS[$k]}=$(cat "$TMP/node-$k.paddr")")
  done
  spawn "$f" "coord-$c" "$BIN" coordinator --id "$c" --listen "$(cat "$TMP/coord-$c.addr")" \
    --cert "$TMP/c$c.crt" --key "$TMP/c$c.key" --ca "$TMP/peer-ca.crt" \
    --data "$DATA_CLUSTER/c$c" "${coords[@]}" "${nodes[@]}" --groups 24
}

# ------------------------------------------------------------------ network partitions
# All partition faults go through jproxy. A pair "a:b" drops only a->b application traffic; the
# reverse direction is independent. Delay and reset apply to every link. Events and durations go
# to $TMP/partition.log.
proxy_apply_cuts() { # $@: "src:dst" pairs and delay_ms=N / jitter_ms=N / reset_permille=N; no args heals
  local ctl j
  ctl="$(cat "$TMP/proxy.ctl" 2>/dev/null || true)"
  [ -n "$ctl" ] || return 1
  j="$(python3 -c 'import json,sys
a=sys.argv[1:]; d={k: int(v) for k, v in (s.split("=") for s in a if "=" in s)}
d["cuts"]=[s.split(":",1) for s in a if "=" not in s]; print(json.dumps(d))' "$@")"
  curl -sf --max-time 5 -X POST -H 'Content-Type: application/json' \
    -d "$j" "http://$ctl/cuts" >/dev/null
}

partition_event() { # $@: description
  local n
  n=$(( $(cat "$TMP/partition.events" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$TMP/partition.events"
  echo "[partition $(date +%T)] #$n $*" >>"$TMP/partition.log"
}

nemesis_partition() {
  local k d src x o h1 h2 others pairs
  RANDOM=$(( (SEED + 11) % 32768 )) # background subshells reseed RANDOM
  k=$((RANDOM % 5))
  while [ ! -f "$TMP/stop-nemesis" ]; do
    pairs=()
    # Exactly one fault per interval, cycling so every class runs in a short test:
    #   0: one-way cut of a serving node to every other slot (it can still receive)
    #   1: bridge: node x reaches both halves, the two halves cannot reach each other
    #   2: full isolation (both directions) of a coordinator
    #   3: every link delays each chunk by 0-399 ms plus 0-399 ms of jitter
    #   4: every link resets (RST, mostly mid-frame) after 1-20 permille of its chunks
    case $((k % 5)) in
      0)
        src="n$((RANDOM % 3))"
        for o in n0 n1 n2 n3 c0 c1 c2; do [ "$o" = "$src" ] || pairs+=("$src:$o"); done
        ;;
      1)
        x="n$((RANDOM % 3))"; others=()
        for o in n0 n1 n2; do [ "$o" = "$x" ] || others+=("$o"); done
        h1="${others[0]}"; h2="${others[1]}"
        pairs=("$h1:$h2" "$h2:$h1")
        ;;
      2)
        src="c$((RANDOM % 3))"
        for o in n0 n1 n2 n3 c0 c1 c2; do [ "$o" = "$src" ] || pairs+=("$src:$o" "$o:$src"); done
        ;;
      3) pairs=("delay_ms=$((RANDOM % 400))" "jitter_ms=$((RANDOM % 400))") ;;
      4) pairs=("reset_permille=$((1 + RANDOM % 20))") ;;
    esac
    d=$((5 + RANDOM % 16)) # 5-20 s
    if proxy_apply_cuts "${pairs[@]}"; then
      partition_event "class=$((k % 5)) dur=${d}s ${pairs[*]}"
    else
      echo "[partition $(date +%T)] apply failed" >>"$TMP/partition.log"
    fi
    for _ in $(seq "$d"); do [ -f "$TMP/stop-nemesis" ] && break; sleep 1; done
    proxy_apply_cuts
    [ -f "$TMP/stop-nemesis" ] && break
    for _ in $(seq $((2 + RANDOM % 4))); do [ -f "$TMP/stop-nemesis" ] && break; sleep 1; done
    k=$((k + 1))
  done
  proxy_apply_cuts
}

# ------------------------------------------------------------------ launch
if [ "$MODE" = cluster ]; then
  set_cluster_ports
  gen_cluster_certs
  if [ "$PARTITION" = 1 ]; then
    echo "== starting jproxy (peer-mesh TLS proxy) on 127.0.0.1:${PORT[17]} =="
    start_proxy || { echo "proxy startup failed" >&2; exit 2; }
  fi
  echo "== starting cluster (3 coordinators, 3 nodes) =="
  start_cluster || { echo "cluster startup failed" >&2; exit 2; }
  # Persist addresses for the nemesis subshell.
  for i in 0 1 2; do
    n="${NIDS[$i]}"; c="${CIDS[$i]}"
    echo "${CADDR[$i]}" >"$TMP/coord-$c.addr"
    adv_coord_addr "$i" >"$TMP/coord-$c.paddr"
    echo "127.0.0.1:${NPORT[$i]}" >"$TMP/node-$i.addr"
    echo "${PEERPORT[$i]}" >"$TMP/node-$i.peer"
    adv_peer_addr "$i" >"$TMP/node-$i.paddr"
    echo "$n" >"$TMP/slot-$i.id"
  done
  echo "127.0.0.1:${PORT[18]}" >"$TMP/node-3.addr"
  echo "${PORT[19]}" >"$TMP/node-3.peer"
  adv_peer_addr 3 >"$TMP/node-3.paddr"
  echo 4 >"$TMP/next.id"
  SERVER="https://127.0.0.1:${NPORT[0]},https://127.0.0.1:${NPORT[1]},https://127.0.0.1:${NPORT[2]}"
else
  echo "== starting single node on $ADDR (data $DATA_SINGLE) =="
  start_single || { echo "single node startup failed" >&2; exit 2; }
  SERVER="https://$ADDR"
fi

# Seed bash's RNG from SEED so nemesis fault choice/timing is reproducible per seed.
if [ "$MODE" = cluster ]; then
  echo "== waiting for the cluster to serve API reads =="
  wait_cluster_ready || { echo "cluster did not become ready" >&2; exit 2; }
  echo "== cluster ready; bootstrapping namespace/TRD and reloading nodes =="
  bootstrap_cluster || { echo "cluster bootstrap failed" >&2; exit 2; }
  echo "== cluster bootstrapped =="
fi
apply_rbac || { echo "restricted RBAC setup failed" >&2; exit 2; }
RANDOM=$(( SEED % 32768 ))

echo "== running workload against $SERVER =="
rm -f "$TMP/workload-started"
set +e
# Porcupine keeps one history-length bitset per cache entry (~1.3 GB per key at 100k ops), so the
# driver checks 2 keys at a time (see tests/jepsen/main.go checkKeys) under a hard heap budget.
GOMEMLIMIT=9GiB "$TMP/jepsen" -server "$SERVER" -ca "$TMP/ca.crt" -cert "$TMP/client.crt" \
  -key "$TMP/client.key" -restricted-cert "$TMP/restricted.crt" -restricted-key "$TMP/restricted.key" \
  -ns jepsen -keys "$KEYS" -clients "$CLIENTS" \
  -duration "${DURATION}s" -seed "$SEED" -stop-file "$TMP/stop-nemesis" \
  -artifacts "$TMP" -ready-file "$TMP/workload-started" -check-timeout "${CHECK_TIMEOUT:-120s}$([[ ${CHECK_TIMEOUT:-} =~ ^[0-9]+$ ]] && echo s)" \
  -catchup-timeout "$CATCHUP" -v &
JPID=$!
echo "$JPID" >"$TMP/jepsen.pid"
# Do not inject faults until the driver has created its namespace/TRD and started clients:
# cluster formation itself takes seconds, and a kill in that window is not a useful test.
for _ in $(seq 1 1800); do
  [ -f "$TMP/workload-started" ] && break
  kill -0 "$JPID" 2>/dev/null || break
  sleep 0.1
done
if [ -f "$TMP/workload-started" ]; then
  if [ "$MODE" = cluster ]; then nemesis_cluster & else nemesis_single & fi
  echo $! >"$TMP/nemesis.pid"
  if [ "$MODE" = cluster ] && [ "$PARTITION" = 1 ]; then
    nemesis_partition &
    echo $! >"$TMP/nemesis-partition.pid"
  fi
else
  echo "workload exited before setup completed; no nemesis faults injected" >&2
fi
wait "$JPID"
rc=$?
set -e
touch "$TMP/stop-nemesis"
if [ -f "$TMP/nemesis.pid" ]; then wait "$(cat "$TMP/nemesis.pid")" || rc=1; fi
if [ -f "$TMP/nemesis-partition.pid" ]; then wait "$(cat "$TMP/nemesis-partition.pid")" 2>/dev/null || true; fi
if [ "$MODE" = cluster ] && [ "$PARTITION" = 1 ]; then
  stats="$(curl -sf --max-time 5 "http://$(cat "$TMP/proxy.ctl")/stats" 2>/dev/null || echo '{}')"
  echo "== partitions: $(cat "$TMP/partition.events" 2>/dev/null || echo 0) events; proxy stats $stats =="
  echo "== partitions: $(cat "$TMP/partition.events" 2>/dev/null || echo 0) events; proxy stats $stats ==" >>"$TMP/partition.log"
fi

if [ "$rc" -eq 0 ]; then
  echo "jepsen: PASS (MODE=$MODE SEED=$SEED duration=${DURATION}s)"
else
  echo "jepsen: FAIL (MODE=$MODE SEED=$SEED) artifacts in $TMP"
fi
exit "$rc"
