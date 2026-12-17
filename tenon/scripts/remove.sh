#!/usr/bin/env bash
# Permanently retire storage IDs through a surviving Tenon node.
set -euo pipefail
[[ $# -ge 2 && -s $1 ]] || { echo "usage: $0 TENON_KUBECONFIG (--check | ID [ID ...])" >&2; exit 2; }
k=(kubectl --kubeconfig "$1" --request-timeout=30s)
shift
path=/tenon/admin/nodes

# Require consecutive primary reports spanning the heartbeat timeout. Recheck
# survivors from the same snapshot before each POST, even when retrying a run.
wait_stable() {
  local end=$((SECONDS + 600)) s good=0 last='' reason id=$1
  shift
  while ((SECONDS < end)); do
    s=$("${k[@]}" get --raw /tenon/admin/maintenance)
    if [[ -n $id || $# -gt 0 ]]; then
      jq -e --args '
        .state.nodes as $n | $ARGS.positional as $ids |
        all($ids[]; test("^[1-9][0-9]*$") and $n[.] != null) and
        ([$n | to_entries[] | select(.value.dead == false) | .key] - $ids | length >= 3)
      ' "$@" <<<"$s" >/dev/null || { echo 'Expected known IDs and at least three survivors' >&2; exit 1; }
    fi
    if jq -e --arg id "$id" '.ready == true and ($id == "" or .state.nodes[$id].dead == true)' <<<"$s" >/dev/null; then
      ((++good >= 3)) && return 0
    else
      good=0
      reason=$(jq -r '.blocker // "waiting for recovery"' <<<"$s")
      if [[ $reason != "$last" ]]; then echo "$reason" >&2; last=$reason; fi
    fi
    sleep 1
  done
  echo 'Timed out waiting for stable replicas; keep nodes running' >&2
  exit 1
}

if [[ $# == 1 && $1 == --check ]]; then
  wait_stable ''
  echo 'Replicas recovered'
  exit 0
fi
wait_stable '' "$@"
while (($#)); do
  id=$1
  shift
  echo "Removing $id"
  "${k[@]}" create --raw "$path" -f - <<<"{\"Remove\":$id}" >/dev/null
  wait_stable "$id" "$@"
done
