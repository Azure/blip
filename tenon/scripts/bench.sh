#!/usr/bin/env bash
# Portable API benchmark: dev, distributed cluster, or one API endpoint of that cluster.
# No affinity or privileged profiling. BENCH_DIR selects the parent of a unique run directory.
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
usage() {
  cat <<'EOF'
Usage: scripts/bench.sh [--only dev|cluster|one|all] [--runs N] [--nodes N]
                        [--concurrency N] [--size BYTES] [--quick] [--keep-data]
  dev      standalone node (default)
  cluster  distribute requests across all nodes in a local cluster
  one      send requests to one endpoint of a local cluster
  all      compare all three configurations

Default: 3 runs per configuration, 3 storage nodes, concurrency 4, 1024 bytes.
Use --quick for one short run or --keep-data to retain the node data.
EOF
}

RUNS=3; ONLY=dev; QUICK=0; KEEP=0; NODES=3
CONCURRENCY=4; SIZE=1024
while [ "$#" -gt 0 ]; do
  case "$1" in
    --runs) RUNS="${2:?}"; shift ;;
    --only) ONLY="${2:?}"; shift ;;
    --nodes) NODES="${2:?}"; shift ;;
    --concurrency) CONCURRENCY="${2:?}"; shift ;;
    --size) SIZE="${2:?}"; shift ;;
    --quick) QUICK=1 ;;
    --keep-data) KEEP=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
case "$ONLY" in
  dev|cluster|one) configs=("$ONLY") ;;
  all) configs=(dev cluster one) ;;
  *) usage >&2; exit 2 ;;
esac
if ! [[ "$NODES" =~ ^([3-9]|[1-9][0-9])$ && "$RUNS" =~ ^[1-9][0-9]*$ &&
        "$CONCURRENCY" =~ ^[1-9][0-9]*$ && "$SIZE" =~ ^[1-9][0-9]*$ ]]; then
  echo 'nodes must be 3..99; runs, concurrency and size must be positive' >&2; exit 2;
fi
if [ "$QUICK" = 1 ]; then RUNS=1; fi
WORK="$(tenon_tmp "${BENCH_DIR:-${TMPDIR:-/tmp}}" tenon-bench)"
RAW="$WORK/raw.txt"; LOG="$WORK/tenon.log"
PIDS=(); NODE_PIDS=()
cleanup() {
  local rc=$?
  tenon_stop "${PIDS[@]}"
  if [ "$rc" != 0 ]; then tail -n 60 "$LOG" >&2 || true; fi
  if [ "$KEEP" = 0 ]; then rm -rf -- "$WORK/data"; fi
  echo "benchmark output: $WORK"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
cargo build --release --locked --bin tenon --example loadgen --quiet
BIN="${TENON_BIN:-${CARGO_TARGET_DIR:-$ROOT/../target}/release/tenon}"
LG="${LOADGEN_BIN:-${CARGO_TARGET_DIR:-$ROOT/../target}/release/examples/loadgen}"
tenon_certs "$WORK"
read -r -a PORTS <<<"$(tenon_ports "$((3 + 2 * NODES))")"
coords=(); nodes=(); ADDRS=()
for i in 0 1 2; do
  tenon_peer "$WORK" "c$((101+i))" "tenon:coordinator:$((101+i))"
  coords+=(--coordinator "$((101+i))=127.0.0.1:${PORTS[$i]}")
done
for ((i=0; i<NODES; i++)); do
  tenon_peer "$WORK" "n$((i+1))" "tenon:node:$((i+1))"
  ADDRS+=("127.0.0.1:${PORTS[$((3+i))]}")
  nodes+=(--node "$((i+1))=127.0.0.1:${PORTS[$((3+NODES+i))]}")
done
start() { # configuration, fresh run directory
  local config="$1" data="$2" i
  PIDS=(); NODE_PIDS=()
  if [ "$config" != dev ]; then
    for i in 0 1 2; do
      TOKIO_WORKER_THREADS=2 "$BIN" coordinator --id "$((101+i))" \
        --listen "127.0.0.1:${PORTS[$i]}" --cert "$WORK/c$((101+i)).crt" \
        --key "$WORK/c$((101+i)).key" --ca "$WORK/peer-ca.crt" --data "$data/c$i" \
        --groups "${TENON_GROUPS:-24}" "${coords[@]}" "${nodes[@]}" >>"$LOG" 2>&1 &
      PIDS+=("$!")
    done
  fi
  local count="$NODES"
  if [ "$config" = dev ]; then count=1; fi
  for ((i=0; i<count; i++)); do
    local peer=()
    if [ "$config" != dev ]; then
      peer=(--id "$((i+1))" --peer-listen "127.0.0.1:${PORTS[$((3+NODES+i))]}"
        --peer-cert "$WORK/n$((i+1)).crt" --peer-key "$WORK/n$((i+1)).key"
        --peer-ca "$WORK/peer-ca.crt" "${coords[@]}" "${nodes[@]}")
    fi
    TOKIO_WORKER_THREADS="${CORES:-2}" "$BIN" node --listen "${ADDRS[$i]}" \
      --cert "$WORK/server.crt" --key "$WORK/server.key" --client-ca "$WORK/ca.crt" \
      --data "$data/n$i" --cores "${CORES:-2}" --bookmark-interval 200ms "${peer[@]}" >>"$LOG" 2>&1 &
    NODE_PIDS+=("$!"); PIDS+=("$!")
  done
  for ((i=0; i<count; i++)); do
    tenon_wait "$WORK" "${ADDRS[$i]}" "${NODE_PIDS[$i]}" /apis/tenon.io/v1/tenonnamespaces
  done
}
phase() { # label, loadgen flags
  local label="$1"; shift
  if [ -n "${PHASE:-}" ] && [[ " $PHASE " != *" $label "* ]]; then return; fi
  echo "### $config-$label" | tee -a "$RAW"
  "$LG" "${connection[@]}" --ca "$WORK/ca.crt" --cert "$WORK/client.crt" --key "$WORK/client.key" "$@" | tee -a "$RAW"
}
for config in "${configs[@]}"; do
  for ((run=1; run<=RUNS; run++)); do
    start "$config" "$WORK/data/$config-$run"
    connection=(--addr "${ADDRS[0]}")
    if [ "$config" = cluster ]; then
      connection=(--server "$(IFS=,; echo "${ADDRS[*]}")")
    fi
    connection+=(--server-pid "$(IFS=,; echo "${NODE_PIDS[*]}")")
    total=10000; objects=5000
    if [ "$QUICK" = 1 ]; then total=100; objects=100; fi
    for mode in create get update patch list watch; do
      n="$total"
      if [ "$mode" = list ]; then n=20; fi
      phase "$mode" --mode "$mode" --concurrency "$CONCURRENCY" --total "$n" --objects "$objects" --size "$SIZE"
    done
    tenon_stop "${PIDS[@]}"; PIDS=()
  done
done
python3 scripts/bench-summary.py "$RAW"
