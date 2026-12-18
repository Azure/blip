#!/usr/bin/env bash
# Sourced by smoke.sh and run by the Go drivers while their informers are live.
# The old node belongs to smoke.sh; its replacement belongs to the restart shell.
go_node_start() { # directory, address, optional data subdir, retention and bookmark interval
  local dir=$1 addr=$2 pid
  "$TENON_BIN" node --listen "$addr" --cert "$dir/server.crt" --key "$dir/server.key" \
    --client-ca "$dir/ca.crt" --data "$dir/${3:-data}" --tombstone-retention "${4:-1h}" \
    --bookmark-interval "${5:-200ms}" >>"$dir/node.log" 2>&1 &
  pid=$!
  echo "$pid" >"$dir/pid"
  tenon_wait "$dir" "$addr" "$pid"
}

go_node_gone() { # pid, number of 50 ms polls
  local i
  for ((i=0; i<$2; i++)); do
    kill -0 "$1" 2>/dev/null || return 0
    sleep 0.05
  done
  ! kill -0 "$1" 2>/dev/null
}

go_node_stop() { # directory, optional grace period in 50 ms polls
  local pid
  pid=$(<"$1/pid")
  kill "$pid" 2>/dev/null || true
  # A long fsync can outlive SIGTERM. The old node must not answer the new health check.
  if ! go_node_gone "$pid" "${2:-100}"; then
    kill -KILL "$pid" 2>/dev/null || true
    go_node_gone "$pid" 100 || { echo "tenon node $pid did not stop" >&2; return 1; }
  fi
  wait "$pid" 2>/dev/null || true # only the owning shell can reap it
  rm -f "$1/pid"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set -euo pipefail
  # shellcheck source=scripts/lib.sh
  source "$(dirname "$0")/lib.sh"
  TENON_BIN=$1
  go_node_stop "$2" 400
  go_node_start "$2" "$3"
fi
