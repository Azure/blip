#!/usr/bin/env bash
# Power-loss harness: the real `tenon` binary on LazyFS (https://github.com/dsrhaslab/lazyfs).
# LazyFS keeps every write that was not fsync'd/fdatasync'd in its own cache; the fifo command
# `lazyfs::clear-cache` drops it, i.e. an OS crash / power cut. kill -9 alone never loses
# page-cache data, so ./smoke.sh jepsen and tests/process cannot catch a missing fsync.
#   MODE=single|cluster CYCLES=20 SEED=1 ./smoke.sh powerloss
# Each cycle: (re)start processes, run the writer (powerloss.py: widget creates + CAS
# updates, acked writes logged as "name rv v"), at a seeded random time kill -9 the victim(s) and
# clear their LazyFS cache, restart, and verify every write acked so far is present at >= the
# acked rv/v. Distinguish a process exit from a live process missing the recovery deadline.
# single: one `tenon node`. cluster: 3 nodes + 1 coordinator (4 processes; the box is shared),
# victim per cycle: one node, the coordinator, or everything (whole-cluster power loss).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=SCRIPTDIR/../../scripts/lib.sh
source "$ROOT/scripts/lib.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

MODE="${MODE:-single}"
case "$MODE" in single|cluster) ;; *) echo 'MODE must be single or cluster' >&2; exit 2 ;; esac
CYCLES="${CYCLES:-20}"
SEED="${SEED:-1}"
[[ $CYCLES =~ ^[1-9][0-9]*$ ]] || { echo 'CYCLES must be a positive integer' >&2; exit 2; }
[[ $SEED =~ ^(0|[1-9][0-9]*)$ ]] || { echo 'SEED must be a nonnegative decimal integer' >&2; exit 2; }
LAZYFS="${LAZYFS:?Set LAZYFS to the LazyFS executable}"
[[ -f $LAZYFS && -x $LAZYFS ]] || { echo "LazyFS not executable at $LAZYFS" >&2; exit 2; }
BASE="$(tenon_tmp "${BASE:-${TMPDIR:-/tmp}}" tenon-powerloss)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release/tenon"
TMP="$BASE/tmp"
LOG="$TMP/tenon.log"
mkdir -p "$TMP"
: >"$LOG"
RANDOM=$((SEED % 32768))
NICE=(nice -n 10)

(cd "$ROOT" && cargo build --release --quiet)
echo "== powerloss: MODE=$MODE CYCLES=$CYCLES SEED=$SEED base=$BASE =="

# --------------------------------------------------------------- LazyFS mounts (one per process)
MOUNTS=()
mount_lazyfs() { # $1=name -> $BASE/$1/mnt
  local d="$BASE/$1"
  mkdir -p "$d/mnt" "$d/root"
  cat >"$d/cfg.toml" <<EOF
[faults]
fifo_path="$d/fifo"
[cache]
apply_eviction=false
[cache.simple]
custom_size="2gb"
blocks_per_page=1
[filesystem]
log_all_operations=false
logfile=""
EOF
  "$LAZYFS" "$d/mnt" --config-path "$d/cfg.toml" -o modules=subdir -o subdir="$d/root" -f \
    >"$d/lazyfs.log" 2>&1 &
  echo $! >"$d/lazyfs.pid"
  for _ in $(seq 1 100); do mountpoint -q "$d/mnt" && [ -p "$d/fifo" ] && break; sleep 0.1; done
  mountpoint -q "$d/mnt" || { echo "LazyFS mount $1 failed" >&2; exit 2; }
  MOUNTS+=("$1")
}
clear_cache() { # $1=name: drop all unsynced data (power loss)
  local d="$BASE/$1" offset
  [[ -p $d/fifo ]] || fail "Missing LazyFS FIFO for $1"
  [[ -f $d/lazyfs.log && -r $d/lazyfs.log ]] || fail "Missing or unreadable LazyFS log for $1"
  # LazyFS keeps the log open. Look for this clear only in bytes appended past the saved EOF.
  offset=$(wc -c <"$d/lazyfs.log")
  timeout 5 tee "$d/fifo" >/dev/null <<<"lazyfs::clear-cache" || fail "Cannot send LazyFS cache clear to $1"
  for _ in {1..100}; do
    sleep 0.05
    if tail -c "+$((offset + 1))" "$d/lazyfs.log" | grep -F 'cache is cleared' >/dev/null; then return 0; fi
  done
  fail "Timed out waiting for LazyFS cache clear for $1 (cycle $c)"
}

cleanup() {
  rc=$?
  touch "$TMP/stop"
  for f in "$TMP"/*.pid; do
    if [ -f "$f" ]; then kill -9 "$(cat "$f")" 2>/dev/null || true; fi
  done
  sleep 0.3
  for m in "${MOUNTS[@]}"; do
    fusermount3 -u "$BASE/$m/mnt" 2>/dev/null || fusermount3 -uz "$BASE/$m/mnt" || true
    kill "$(cat "$BASE/$m/lazyfs.pid")" 2>/dev/null || true
  done
  if [ "$rc" -eq 0 ] && [ "${KEEP:-0}" = 0 ]; then rm -rf -- "$BASE"; else echo "artifacts kept: $BASE"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --------------------------------------------------------------- certs (as ./smoke.sh jepsen)
tenon_certs "$TMP"
leaf() { tenon_leaf "$TMP" "$@"; }
PEER_EXT='basicConstraints=CA:FALSE\nsubjectAltName=DNS:tenon,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n'
export CA="$TMP/ca.crt" CERT="$TMP/client.crt" KEY="$TMP/client.key"

read -r -a PORT <<<"$(tenon_ports 8)"

curlc() { curl -s --max-time 2 --cacert "$CA" --cert "$CERT" --key "$KEY" "$@"; }
spawn() { # $1=name, rest=command; pid in $TMP/$1.pid, rc appended to $TMP/exits.log
  local name="$1"; shift
  rm -f "$TMP/$name.pid"
  ( echo "=== $(date +%T) start $name" >>"$LOG"
    "${NICE[@]}" "$@" >>"$LOG" 2>&1 & p=$!; echo "$p" >"$TMP/$name.pid"
    rc=0; wait "$p" || rc=$?; echo "$(date +%T) $name exit rc=$rc" >>"$TMP/exits.log" ) 2>/dev/null &
  for _ in $(seq 1 500); do [ -s "$TMP/$name.pid" ] && break; sleep 0.01; done
}
kill9() { # $1=name
  local p; p="$(cat "$TMP/$1.pid" 2>/dev/null || echo)"
  [ -n "$p" ] || return 0
  kill -9 "$p" 2>/dev/null || true
  for _ in $(seq 1 200); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
}
alive() { kill -0 "$(cat "$TMP/$1.pid")" 2>/dev/null; }

# --------------------------------------------------------------- topology
NAMES=() # tenon processes (each on its own LazyFS mount)
if [ "$MODE" = single ]; then
  NAMES=(node)
  NODEADDRS=("127.0.0.1:${PORT[0]}")
  start() { # $1=name
    spawn node "$BIN" node --listen "${NODEADDRS[0]}" --cert "$TMP/server.crt" --key "$TMP/server.key" \
      --client-ca "$CA" --data "$BASE/node/mnt/data" --cores "${CORES:-2}" --tombstone-retention 1h --bookmark-interval 200ms
  }
else
  NAMES=(c101 n1 n2 n3)
  NODEADDRS=("127.0.0.1:${PORT[1]}" "127.0.0.1:${PORT[2]}" "127.0.0.1:${PORT[3]}")
  PEERS=("${PORT[4]}" "${PORT[5]}" "${PORT[6]}")
  COORD=(--coordinator "101=127.0.0.1:${PORT[0]}")
  SEEDS=()
  for i in 1 2 3; do SEEDS+=(--node "$i=127.0.0.1:${PEERS[$((i-1))]}"); done
  leaf c101 /CN=tenon:coordinator:101 peer-ca "$PEER_EXT"
  for i in 1 2 3; do leaf "n$i" "/CN=tenon:node:$i" peer-ca "$PEER_EXT"; done
  start() { # $1=name; restarts learn peers from the coordinator (as ./smoke.sh jepsen)
    local seeds=(); [ -f "$TMP/started-$1" ] || seeds=("${SEEDS[@]}")
    touch "$TMP/started-$1"
    if [ "$1" = c101 ]; then
      spawn c101 "$BIN" coordinator --id 101 --listen "127.0.0.1:${PORT[0]}" --cert "$TMP/c101.crt" \
        --key "$TMP/c101.key" --ca "$TMP/peer-ca.crt" --data "$BASE/c101/mnt/data" "${COORD[@]}" \
        "${SEEDS[@]}" --groups 12
      return
    fi
    local i="${1#n}"
    spawn "$1" "$BIN" node --id "$i" --listen "${NODEADDRS[$((i-1))]}" --cert "$TMP/server.crt" \
      --key "$TMP/server.key" --client-ca "$CA" --data "$BASE/$1/mnt/data" --cores "${CORES:-2}" \
      --peer-listen "127.0.0.1:${PEERS[$((i-1))]}" --peer-cert "$TMP/$1.crt" --peer-key "$TMP/$1.key" \
      --peer-ca "$TMP/peer-ca.crt" --bookmark-interval 200ms --tombstone-retention 1h "${COORD[@]}" \
      "${seeds[@]}"
  }
fi
SERVERS="$(printf 'https://%s,' "${NODEADDRS[@]}")"; SERVERS="${SERVERS%,}"

# Healthy = every node answers a widget list (needs the TRD loaded and its group routable).
ready() {
  local a
  for a in "${NODEADDRS[@]}"; do
    [ "$(curlc -o /dev/null -w '%{http_code}' "https://$a/apis/demo.tenon.io/v1/namespaces/powerloss/widgets?limit=1")" = 200 ] || return 1
  done
}
wait_ready() { # $1=timeout s; fails early if a process died (fail-stop)
  local end=$((SECONDS + $1)) n
  while [ "$SECONDS" -lt "$end" ]; do
    ready && return 0
    for n in "${NAMES[@]}"; do alive "$n" || { echo "$n exited during recovery" >&2; return 1; }; done
    sleep 0.2
  done
  # Capture thread wait channels before cleanup kills the processes and unmounts FUSE.
  for n in "${NAMES[@]}"; do
    ps -L -p "$(cat "$TMP/$n.pid"),$(cat "$BASE/$n/lazyfs.pid")" -o pid,tid,state,comm,wchan:40 \
      >"$TMP/$n.waits" || true
  done
  return 2
}
post() { curlc -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -X POST -d "$2" "https://${NODEADDRS[0]}$1"; }

for n in "${NAMES[@]}"; do mount_lazyfs "$n"; done
for n in "${NAMES[@]}"; do start "$n"; done
# Bootstrap namespace + TRD, then restart every node so its type cache loads the TRD.
for _ in $(seq 1 150); do
  case "$(post /apis/tenon.io/v1/tenonnamespaces '{"apiVersion":"tenon.io/v1","kind":"TenonNamespace","metadata":{"name":"powerloss"}}')" in 200|201|409) break ;; esac
  sleep 0.2
done
for _ in $(seq 1 50); do
  case "$(post /apis/tenon.io/v1/tenonresourcedefinitions '{"apiVersion":"tenon.io/v1","kind":"TenonResourceDefinition","metadata":{"name":"widgets.demo.tenon.io"},"spec":{"group":"demo.tenon.io","scope":"Namespaced","names":{"plural":"widgets","singular":"widget","kind":"Widget","listKind":"WidgetList"},"versions":[{"name":"v1","served":true,"storage":true}]}}')" in 200|201|409) break ;; esac
  sleep 0.2
done
for n in "${NAMES[@]}"; do [ "$n" = c101 ] || { kill9 "$n"; start "$n"; }; done
wait_ready 120 || { echo "initial startup failed" >&2; tail -40 "$LOG"; exit 2; }
echo "== ready =="

PASS=0; FAIL=0; FAILSTOP=0; TIMEOUT=0
for c in $(seq 1 "$CYCLES"); do
  rm -f "$TMP/stop"
  python3 "$ROOT/tests/powerloss/powerloss.py" write "$TMP/acks" "$((SEED * 1000 + c))" "$TMP/stop" "$SERVERS" &
  WP=$!
  sleep "$((1 + RANDOM % 4)).$((RANDOM % 10))"
  if [ "$MODE" = single ]; then victims=(node)
  else case $((RANDOM % 5)) in
    0|1|2) victims=("n$((1 + RANDOM % 3))") ;;
    3) victims=(c101) ;;
    *) victims=("${NAMES[@]}") ;;
  esac; fi
  for v in "${victims[@]}"; do kill9 "$v"; done
  for v in "${victims[@]}"; do clear_cache "$v"; done
  # The writer keeps going against the survivors for a moment, then stops.
  sleep 0.5; touch "$TMP/stop"; wait "$WP" || true
  for v in "${victims[@]}"; do start "$v"; done
  acks=$(wc -l <"$TMP/acks" 2>/dev/null || echo 0)
  wait_ready 120 || {
    if [ "$?" = 2 ]; then
      result=TIMEOUT; TIMEOUT=1
    else
      result=FAILSTOP; FAILSTOP=1
    fi
    echo "cycle $c: $result after power loss of ${victims[*]} (acks=$acks)"
    tail -n 300 "$LOG" | uniq -c | tail -n 8 | sed 's/^/    /'
    FAIL=1; break
  }
  if out="$(python3 "$ROOT/tests/powerloss/powerloss.py" verify "$TMP/acks" "$SERVERS")"; then
    echo "cycle $c: ok  power loss of ${victims[*]}; $(tail -1 <<<"$out") (acks=$acks)"
    PASS=$((PASS + 1))
  else
    echo "cycle $c: FAIL power loss of ${victims[*]} (acks=$acks)"; head -20 <<<"$out" | sed 's/^/    /'
    FAIL=$((FAIL + 1)); break
  fi
done
echo "powerloss: $([ "$FAIL" = 0 ] && echo PASS || echo FAIL) MODE=$MODE SEED=$SEED cycles_ok=$PASS failed=$FAIL failstop=$FAILSTOP timeout=$TIMEOUT"
[ "$FAIL" = 0 ]
