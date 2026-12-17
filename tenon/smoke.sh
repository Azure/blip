#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./smoke.sh [suite]
  kubectl   CRUD, watch, patch and RBAC against a local node (default)
  clientgo  client-go informers, watch-list, JSON and CBOR
  ctrlrt    controller-runtime reconciliation and failover
  diff      compare Tenon with kube-apiserver on kind
  kind      API aggregation and direct mutual TLS on kind
  tenants   Striped storage recovery, multi-cell isolation, proxies, direct mTLS, watches, quotas and GC
  jepsen    black-box fault injection (MODE=single or cluster)
  powerloss crash recovery on LazyFS (set LAZYFS to its executable)
EOF
}

if (( $# > 1 )); then usage >&2; exit 2; fi
suite="${1-kubectl}"
if [[ $suite == -h || $suite == --help ]]; then usage; exit 0; fi

ROOT="$(cd "$(dirname "$0")" && pwd)"
# Fault harnesses accept paths relative to the caller (e.g. LAZYFS, DATA_BASE).
case "$suite" in
  jepsen|powerloss) exec "$ROOT/tests/$suite/run.sh" ;;
esac
cd "$ROOT"
# shellcheck source=SCRIPTDIR/scripts/lib.sh
source "$ROOT/scripts/lib.sh"

say() { echo; echo "== $*"; }
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# The kind suites own only the cluster they created. Keep artifacts on request.
kind_delete() {
  for _ in 1 2 3; do
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

cleanup_kind() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$rc" -ne 0 ] && [ -f "$TMP/tenon.log" ]; then
    echo "--- tenon log (tail) ---" >&2
    tail -n 80 "$TMP/tenon.log" >&2 || true
  fi
  if [ -n "$TENON_PID" ]; then
    kill "$TENON_PID" 2>/dev/null || true
    wait "$TENON_PID" 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" != "1" ]; then
    if [ "$CREATED" = 1 ]; then kind_delete || true; fi
    rm -rf "$TMP"
  else
    echo "KEEP=1: cluster '$CLUSTER' and temp dir '$TMP' left in place" >&2
  fi
  exit "$rc"
}

init_kind() {
  CLUSTER="${CLUSTER:-tenon-$1-$$}"
  TMP="$(mktemp -d)"
  export KUBECONFIG="$TMP/kind.kubeconfig"
  TENON_PID="" CREATED=0
  trap cleanup_kind EXIT
  trap 'exit 130' INT TERM
}

create_cluster() {
  local clusters
  say "create kind cluster $CLUSTER"
  clusters="$(kind get clusters)"
  if grep -Fxq -- "$CLUSTER" <<<"$clusters"; then
    fail "cluster $CLUSTER already exists; choose an unused CLUSTER name"
  fi
  CREATED=1
  kind create cluster --name "$CLUSTER" >"$TMP/kind.log" 2>&1 || {
    cat "$TMP/kind.log" >&2
    fail "kind create cluster"
  }
  kind get kubeconfig --name "$CLUSTER" >"$KUBECONFIG"
  K=(kubectl --kubeconfig "$KUBECONFIG")
  "${K[@]}" version >/dev/null || fail "kind apiserver not reachable"
}

demo_namespace() {
  "${K[@]}" create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonNamespace
metadata:
  name: demo
EOF
}

define_widgets() {
  "${K[@]}" create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonResourceDefinition
metadata:
  name: widgets.demo.tenon.io
spec:
  group: demo.tenon.io
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
    listKind: WidgetList
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              size: {type: integer, description: Requested widget size.}
          status:
            type: object
            properties:
              phase: {type: string}
              address: {type: string}
              message: {type: string}
EOF
}

create_widget() {
  "${K[@]}" create -f - <<EOF
apiVersion: demo.tenon.io/v1
kind: Widget
metadata:
  name: $1
  namespace: demo
  labels:
    app: web
spec:
  size: 1
EOF
}

patch_widget() {
  "${K[@]}" patch widgets.demo.tenon.io w1 -n demo --type=merge -p '{"spec":{"size":2}}' >/dev/null
  [ "$("${K[@]}" get widgets.demo.tenon.io w1 -n demo -o jsonpath='{.spec.size}')" = "2" ] || fail "merge patch"
  "${K[@]}" patch widgets.demo.tenon.io w1 -n demo --type=json \
    -p '[{"op":"test","path":"/spec/size","value":2},{"op":"replace","path":"/spec/size","value":3}]' >/dev/null
  [ "$("${K[@]}" get widgets.demo.tenon.io w1 -n demo -o jsonpath='{.spec.size}')" = "3" ] || fail "json patch"
}

# Default validation exercises /openapi/v3 on both create and update.
apply_widget() {
  local size
  for size in 1 5; do
    "${K[@]}" apply -f - >/dev/null <<EOF
apiVersion: demo.tenon.io/v1
kind: Widget
metadata:
  name: w3
  namespace: demo
spec:
  size: $size
EOF
    [ "$("${K[@]}" get widgets.demo.tenon.io w3 -n demo -o jsonpath='{.spec.size}')" = "$size" ] || fail "apply size $size"
  done
}

if [[ ($suite == tenants || $suite == kubectl) && -z ${TENON_BIN:-} ]]; then
  cargo build --quiet --locked --bin tenon
  TENON_BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug/tenon"
fi

case "$suite" in
  tenants)
    tmp=$(mktemp -d)
    pids=()
    trap 'tenon_stop "${pids[@]}"; rm -rf "$tmp"' EXIT
    tenon_certs "$tmp"

    # No replicas can mask a lost stripe. One group per cell rotates home 0
    # over all four physical cores, including core 3 back on the first root.
    port=$(tenon_ports 1)
    addr="127.0.0.1:$port"
    node=("$TENON_BIN" node --listen "$addr" --cert "$tmp/server.crt" --key "$tmp/server.key"
          --client-ca "$tmp/ca.crt" --cells 4 --groups 4 --shutdown-mode restart)
    roots="$tmp/roots"
    start_striped() {
      local d="$roots/$1"
      shift
      "${node[@]}" --data "$d/a" --data "$d/b" --data "$d/c" "$@" &
      pids=($!)
      tenon_wait "$tmp" "$addr" "${pids[0]}"
    }
    stop_striped() { tenon_stop "${pids[0]}"; pids=(); }
    start_striped live --cores 4
    python3 scripts/tenants.py "$tmp" "$port" stripe-write >"$tmp/before"
    stop_striped
    for d in a b c; do [[ -s "$roots/live/$d/cores" ]] || fail "missing cores marker on $d"; done
    (cd "$roots/live" && printf '%s\n' */core-*/) | diff -u <(printf '%s\n' a/core-0/ a/core-3/ b/core-1/ c/core-2/) -

    # Same node id, root index and counts, but a different layout id.
    start_striped other --cores 4
    stop_striped
    mkdir "$roots/empty"
    cp -R "$roots" "$tmp/saved"
    reject_layout() {
      local args=() d rc=0
      for d; do args+=(--data "$roots/$d"); done
      timeout -k 2 10 "${node[@]}" --cores 4 "${args[@]}" >"$tmp/reject.log" 2>&1 || rc=$?
      [[ $rc == 1 || $rc == 2 ]] || { cat "$tmp/reject.log" >&2; fail "expected rejection of $* (exit $rc)"; }
      diff -r "$tmp/saved" "$roots" || fail "rejecting $* changed storage"
    }
    reject_layout live/a
    reject_layout live/a live/b
    reject_layout live/a live/c live/b
    reject_layout empty live/b live/c
    reject_layout live/a live/b other/c
    start_striped live  # infer --cores from disk
    python3 scripts/tenants.py "$tmp" "$port" stripe-read >"$tmp/after"
    diff -u "$tmp/before" "$tmp/after"
    stop_striped
    pass 'three-root placement, layout validation and recovery'

    for ca in alpha beta replacement; do
      tenon_roots "$tmp/$ca" 1
      tenon_leaf "$tmp/$ca" proxy /CN=front-proxy-client ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
    done
    tenon_leaf "$tmp/alpha" wrong /CN=other ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
    tenon_peer "$tmp" node 'tenon:node:*'
    tenon_peer "$tmp" coordinator 'tenon:coordinator:*'
    read -ra ports <<<"$(tenon_ports 9)"
    peers=(--cells 3)
    for i in 0 1 2; do
      peers+=(--coordinator "$((101+i))=127.0.0.1:${ports[i+6]}" --node "$((1+i))=127.0.0.1:${ports[i+3]}")
    done
    tenant_node() {
      local i=$1
      "$TENON_BIN" node --id "$((1+i))" --listen "127.0.0.1:${ports[i]}" --cert "$tmp/server.crt" \
        --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/n$i" --bookmark-interval 100ms \
        --peer-listen "127.0.0.1:${ports[i+3]}" --peer-cert "$tmp/node.crt" --peer-key "$tmp/node.key" \
        --peer-ca "$tmp/peer-ca.crt" "${peers[@]}" &
      pids[2*i+1]=$!
    }
    for i in 0 1 2; do
      "$TENON_BIN" coordinator --id "$((101+i))" --listen "127.0.0.1:${ports[i+6]}" --data "$tmp/c$i" \
        --cert "$tmp/coordinator.crt" --key "$tmp/coordinator.key" --ca "$tmp/peer-ca.crt" --groups 12 "${peers[@]}" &
      pids[2*i]=$!
      tenant_node "$i"
    done
    for i in 0 1 2; do tenon_wait "$tmp" "127.0.0.1:${ports[i]}" "${pids[2*i+1]}"; done
    python3 scripts/tenants.py "$tmp" "${ports[@]:0:3}"
    tenon_stop "${pids[1]}"
    tenant_node 0
    tenon_wait "$tmp" "127.0.0.1:${ports[0]}" "${pids[1]}"
    python3 scripts/tenants.py "$tmp" "${ports[0]}" restart
    pass 'tenant isolation, rotation and restart' ;;
  kubectl)
    tmp="$(mktemp -d)"
    port="$(tenon_ports 1)"
    pid="" wpid=""
    cleanup() {
      rc=$?
      if [ "$rc" -ne 0 ] && [ -f "$tmp/node.log" ]; then
        echo "--- tenon node log ---"
        cat "$tmp/node.log"
      fi
      if [ -n "$wpid" ]; then tenon_stop "$wpid"; fi
      if [ -n "$pid" ]; then tenon_stop "$pid"; fi
      rm -rf "$tmp"
      exit "$rc"
    }
    trap cleanup EXIT

    tenon_certs "$tmp"
    tenon_kubeconfig "$tmp" "127.0.0.1:$port" "$tmp/kubeconfig"

    "$TENON_BIN" node --listen "127.0.0.1:$port" --cert "$tmp/server.crt" --key "$tmp/server.key" \
      --client-ca "$tmp/ca.crt" --data "$tmp/data" --bookmark-interval 100ms >"$tmp/node.log" 2>&1 &
    pid=$!
    tenon_wait "$tmp" "127.0.0.1:$port" "$pid"

    K=(kubectl --kubeconfig "$tmp/kubeconfig")
    demo_namespace

    # Core v1 read-only namespace view: kubectl discovery + `get ns` (TenonNamespace alias).
    [ "$("${K[@]}" get ns demo -o name)" = "namespace/demo" ]
    "${K[@]}" get ns -o name | grep -qx "namespace/demo"
    "${K[@]}" get namespaces -l '!x' -o name | grep -qx "namespace/demo"

    define_widgets
    create_widget w1

    "${K[@]}" explain widget.spec | grep -q 'Requested widget size'
    "${K[@]}" explain widget.spec.size --output=plaintext-openapiv2 | grep -q 'Requested widget size'

    "${K[@]}" get widgets.demo.tenon.io w1 -n demo -o jsonpath='{.spec.size}' | grep -qx 1
    [ "$("${K[@]}" get widgets.demo.tenon.io -n demo -o name)" = "widget.demo.tenon.io/w1" ]
    [ "$("${K[@]}" get widgets.demo.tenon.io -n demo -l app=web -o name)" = "widget.demo.tenon.io/w1" ]

    # After a namespaced 404 kubectl probes /api/v1/namespaces/demo; it must succeed so the error
    # names the resource, not the missing core-v1 path.
    if out="$("${K[@]}" get widget nope -n demo 2>&1)"; then
      echo "expected missing widget to fail" >&2
      exit 1
    fi
    echo "$out" | grep -q 'widgets.*"nope" not found' || { echo "$out" >&2; exit 1; }

    apply_widget
    "${K[@]}" delete widgets.demo.tenon.io w3 -n demo >/dev/null
    patch_widget

    wait_watch() {
      for _ in {1..100}; do
        if grep -q "$1" "$tmp/watch.out"; then return; fi
        kill -0 "$wpid" 2>/dev/null || break
        sleep 0.1
      done
      cat "$tmp/watch.out" "$tmp/watch.err" >&2
      fail "watch did not print $1"
    }

    # Both the named GET and subsequent watch events should be printed as Tables.
    "${K[@]}" get widget w1 -n demo -w >"$tmp/watch.out" 2>"$tmp/watch.err" &
    wpid=$!
    wait_watch 'NAME.*PHASE.*ADDRESS.*MESSAGE.*AGE'
    "${K[@]}" patch widget w1 -n demo --type=merge \
      -p '{"status":{"phase":"Ready","address":"10.0.0.1","message":"started"}}' >/dev/null
    wait_watch 'w1.*Ready.*10.0.0.1.*started'
    tenon_stop "$wpid"
    wpid=""

    "${K[@]}" get widgets.demo.tenon.io -n demo --watch --output=name >"$tmp/watch.out" 2>"$tmp/watch.err" &
    wpid=$!
    wait_watch '/w1$'
    create_widget w2
    wait_watch '/w2$'
    tenon_stop "$wpid"
    wpid=""

    "${K[@]}" delete widgets.demo.tenon.io w1 -n demo >/dev/null
    if "${K[@]}" get widgets.demo.tenon.io w1 -n demo >/dev/null 2>&1; then
      echo "expected w1 to be gone" >&2
      exit 1
    fi

    echo "kubectl smoke test passed"
    ;;

  clientgo|ctrlrt)
    tenon_go

    echo "== building tenon (release) =="
    cargo build --release --quiet
    BIN="${TENON_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release/tenon}"

    echo "== building $suite test =="
    (cd "$ROOT/tests/$suite" && "$GO" build -o "$ROOT/target/$suite-e2e" .)

    tmp="$(mktemp -d)"
    port="$(tenon_ports 1)"
    pid=""
    log="$tmp/node.log"
    cleanup() {
      rc=$?
      if [ "$rc" -ne 0 ]; then
        echo "--- tenon node log (tail) ---"
        tail -n 60 "$log" 2>/dev/null || true
      fi
      if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
      if [ -f "$tmp/pid" ]; then kill "$(cat "$tmp/pid")" 2>/dev/null || true; fi
      wait 2>/dev/null || true
      rm -rf "$tmp"
      exit "$rc"
    }
    trap cleanup EXIT

    echo "== generating certs on 127.0.0.1:$port =="
    tenon_certs "$tmp"
    tenon_kubeconfig "$tmp" "127.0.0.1:$port" "$tmp/kubeconfig"

    curl_health() {
      curl -sf --max-time 5 --connect-timeout 2 --cacert "$tmp/ca.crt" \
        --cert "$tmp/client.crt" --key "$tmp/client.key" \
        "https://127.0.0.1:$port/healthz" >/dev/null 2>&1
    }

    start_tenon() { # $1 = data dir, $2 = retention, $3 = bookmark interval
      "$BIN" node --listen "127.0.0.1:$port" --cert "$tmp/server.crt" --key "$tmp/server.key" \
        --client-ca "$tmp/ca.crt" --data "$1" --tombstone-retention "$2" --bookmark-interval "$3" \
        >>"$log" 2>&1 &
      echo $! >"$tmp/pid"
      for _ in $(seq 1 600); do
        if curl_health; then return 0; fi
        if ! kill -0 "$(cat "$tmp/pid")" 2>/dev/null; then
          echo "tenon node exited during startup" >&2
          return 1
        fi
        sleep 0.1
      done
      echo "tenon did not become healthy" >&2
      return 1
    }

    stop_tenon() {
      local p
      p="$(cat "$tmp/pid" 2>/dev/null || true)"
      [ -n "$p" ] || return 0
      kill "$p" 2>/dev/null || true
      for _ in $(seq 1 100); do
        kill -0 "$p" 2>/dev/null || break
        sleep 0.05
      done
      wait "$p" 2>/dev/null || true
      rm -f "$tmp/pid"
    }

    # The Go program runs this while its informer is live: kill the node, wait for it to be gone, and
    # start it again on the same port/data dir.
    cat >"$tmp/restart-tenon.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
ROOT="$ROOT"
BIN="$BIN"
tmp="$tmp"
port=$port
log="$log"
PID="\$(cat "\$tmp/pid")"
kill "\$PID"
for _ in \$(seq 1 400); do
  kill -0 "\$PID" 2>/dev/null || break
  sleep 0.05
done
# A node blocked in a long fsync may outlive SIGTERM. Kill it before the new node binds the
# port, otherwise healthz is answered by the dying process and every later write goes to it.
if kill -0 "\$PID" 2>/dev/null; then kill -9 "\$PID"; fi
for _ in \$(seq 1 100); do
  kill -0 "\$PID" 2>/dev/null || break
  sleep 0.05
done
"\$BIN" node --listen "127.0.0.1:\$port" --cert "\$tmp/server.crt" --key "\$tmp/server.key" \\
  --client-ca "\$tmp/ca.crt" --data "\$tmp/data" --tombstone-retention 1h --bookmark-interval 200ms \\
  >>"\$log" 2>&1 &
echo \$! >"\$tmp/pid"
for _ in \$(seq 1 600); do
  if curl -sf --max-time 5 --connect-timeout 2 --cacert "\$tmp/ca.crt" \\
      --cert "\$tmp/client.crt" --key "\$tmp/client.key" \\
      "https://127.0.0.1:\$port/healthz" >/dev/null 2>&1; then exit 0; fi
  if ! kill -0 "\$(cat "\$tmp/pid")" 2>/dev/null; then
    echo "restarted tenon node exited" >&2
    exit 1
  fi
  sleep 0.1
done
echo "tenon did not come back after restart" >&2
exit 1
EOF
    chmod +x "$tmp/restart-tenon.sh"

    if [ "$suite" = ctrlrt ]; then
      start_tenon "$tmp/data" 1h 200ms
      extra=()
      if [ -n "${CTRLRT_DEBUG:-}" ]; then extra=(--tenon-debug); fi
      "$ROOT/target/ctrlrt-e2e" --tenon-kubeconfig "$tmp/kubeconfig" \
        --tenon-restart-cmd "$tmp/restart-tenon.sh" --tenon-timeout "${CTRLRT_TIMEOUT:-150s}" "${extra[@]}"
      echo 'controller-runtime e2e: PASSED'
      exit 0
    fi

    failed=0
    run_phase() { # $1 = phase, $2 = kubeconfig env prefix, rest = extra env
      local phase="$1"; shift
      echo
      echo "== client-go phase: $phase =="
      if ! "$ROOT/target/clientgo-e2e" --kubeconfig "$tmp/kubeconfig" --phase "$phase" \
          --timeout "${CG_TIMEOUT:-300s}" "$@"; then
        failed=1
      fi
    }

    phase_env() { # $1 = json|cbor, $2 = WatchListClient gate, $3 = phase, rest = flags
      local mode="$1" gate="$2" phase="$3"; shift 3
      if [ "$mode" = "cbor" ]; then
        KUBE_FEATURE_ClientsAllowCBOR=true KUBE_FEATURE_ClientsPreferCBOR=true \
          KUBE_FEATURE_WatchListClient="$gate" run_phase "$phase" "$@"
      else
        KUBE_FEATURE_WatchListClient="$gate" run_phase "$phase" "$@"
      fi
    }

    run_mode() { # $1 = json|cbor
      local mode="$1" extra=() start end
      [ "$mode" = "cbor" ] && extra=(--require-cbor)
      rm -rf "$tmp/data" "$tmp/data-small"
      start=$(date +%s%N)
      # phase 1: discovery, CRUD, watches, informers, restart (long retention). client-go v0.37
      # defaults WatchListClient to true; force the classic reflector path here so both list+watch
      # and watch-list are covered.
      start_tenon "$tmp/data" 1h 200ms
      phase_env "$mode" false main --restart-cmd "$tmp/restart-tenon.sh" "${extra[@]}"
      stop_tenon

      # phase 2: watch-list (same data dir, fresh node)
      start_tenon "$tmp/data" 1h 200ms
      phase_env "$mode" true watchlist "${extra[@]}"
      stop_tenon

      # phase 3: 410 Gone + reflector relist (tiny retention, fresh data dir, classic path)
      start_tenon "$tmp/data-small" 500ms 100ms
      phase_env "$mode" false expired "${extra[@]}"
      stop_tenon
      end=$(date +%s%N)
      echo "== $mode wire mode wall time: $(( (end - start) / 1000000 ))ms =="
    }

    case "${MODE:-both}" in
      json | cbor) run_mode "$MODE" ;;
      both) run_mode json; run_mode cbor ;;
      *) echo "MODE must be json, cbor or both" >&2; exit 2 ;;
    esac

    echo
    if [ "$failed" -ne 0 ]; then
      echo "client-go e2e: FAILED"
      exit 1
    fi
    echo "client-go e2e: PASSED"
    ;;

  diff)
    # Differential conformance e2e: identical raw HTTP request script against a real kube-apiserver
    # serving an equivalent CRD, and against `tenon node` serving the equivalent TRD.
    tenon_go
    init_kind diff
    say "build tenon + diff harness"
    cargo build --release --quiet
    (cd tests/diff && "$GO" build -o "$ROOT/target/diff-e2e" .)
    if [ ! -x "$ROOT/target/release/tenon" ] || [ ! -x "$ROOT/target/diff-e2e" ]; then fail "build"; fi
    pass "build"

    create_cluster
    pass "kind cluster up"

    # Keep the schemas identical on both servers.
    definitions() {
      cat <<EOF
apiVersion: $1
kind: $2
metadata:
  name: widgets.demo.tenon.io
spec:
  group: demo.tenon.io
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
    listKind: WidgetList
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            required: ["size"]
            properties:
              size: {type: integer}
              note: {type: string, default: hello}
              mode: {type: string, enum: ["aa", "bb"]}
              free: {type: object, x-kubernetes-preserve-unknown-fields: true}
          status:
            type: object
            properties:
              ready: {type: boolean}
---
apiVersion: $1
kind: $2
metadata:
  name: gadgets.demo.tenon.io
spec:
  group: demo.tenon.io
  scope: Cluster
  names:
    plural: gadgets
    singular: gadget
    kind: Gadget
    listKind: GadgetList
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            required: ["size"]
            properties:
              size: {type: integer}
              note: {type: string, default: hello}
EOF
    }

    say "create CRDs + namespace on kube-apiserver"
    definitions apiextensions.k8s.io/v1 CustomResourceDefinition | "${K[@]}" apply -f - >/dev/null
    "${K[@]}" create namespace demo >/dev/null
    "${K[@]}" wait --for=condition=Established crd/widgets.demo.tenon.io --timeout=60s >/dev/null
    "${K[@]}" wait --for=condition=Established crd/gadgets.demo.tenon.io --timeout=60s >/dev/null
    pass "CRDs established"

    server=$("${K[@]}" config view --raw -o jsonpath='{.clusters[0].cluster.server}')
    "${K[@]}" config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$TMP/kube-ca.crt"
    "${K[@]}" config view --raw -o jsonpath='{.users[0].user.client-certificate-data}' | base64 -d >"$TMP/kube.crt"
    "${K[@]}" config view --raw -o jsonpath='{.users[0].user.client-key-data}' | base64 -d >"$TMP/kube.key"
    "$ROOT/target/diff-e2e" record --base "$server" --cert "$TMP/kube.crt" --key "$TMP/kube.key" \
      --ca "$TMP/kube-ca.crt" --out "$TMP/kube.json"

    # ---------------------------------------------------------------- tenon side
    say "start tenon"
    tenon_certs "$TMP"
    PORT="$(tenon_ports 1)"

    "$ROOT/target/release/tenon" node --listen "127.0.0.1:$PORT" \
      --cert "$TMP/server.crt" --key "$TMP/server.key" --client-ca "$TMP/ca.crt" \
      --data "$TMP/data" >"$TMP/tenon.log" 2>&1 &
    TENON_PID=$!
    tenon_wait "$TMP" "127.0.0.1:$PORT" "$TENON_PID" || fail "tenon did not become healthy"
    tenon_kubeconfig "$TMP" "127.0.0.1:$PORT" "$TMP/direct.kubeconfig"
    K=(kubectl --kubeconfig "$TMP/direct.kubeconfig")
    demo_namespace >/dev/null
    definitions tenon.io/v1 TenonResourceDefinition | "${K[@]}" create -f - >/dev/null
    pass "tenon up, demo namespace + TRDs created"

    say "record tenon"
    "$ROOT/target/diff-e2e" record --base "https://127.0.0.1:$PORT" \
      --cert "$TMP/client.crt" --key "$TMP/client.key" --ca "$TMP/ca.crt" --out "$TMP/tenon.json"

    say "compare"
    if "$ROOT/target/diff-e2e" compare "$TMP/kube.json" "$TMP/tenon.json" \
      content_type/yaml routing/unknown_resource managed_fields/create \
      list/continue_changed_selector generation/status_change_no_subresource; then
      pass "no divergences"
    else
      fail "divergences (raw results in $TMP if KEEP=1)"
    fi
    ;;

  kind)
    # End-to-end test: API aggregation uses a tenant independent from direct mutual TLS.
    # Creates a kind cluster, runs `tenon node` on the docker gateway (host) with the
    # cluster's front-proxy CA, registers APIService objects pointing
    # at a selector-less Service + Endpoints, and exercises CRUD/watch/apply/RBAC through the
    # kind apiserver.
    init_kind e2e
    NS=tenon
    # The kind apiserver's aggregated discovery document lags a few seconds behind a new
    # APIService's per-group endpoint (it retries a transient 503): poll up to 30 s.
    wait_resources() {
      t0=$SECONDS
      until "${K[@]}" api-resources 2>/dev/null | grep -q "$1"; do
        [ $((SECONDS - t0)) -ge 30 ] && fail "kubectl api-resources does not show $2 after 30 s"
        sleep 1
      done
      echo "api-resources shows $2 after $((SECONDS - t0)) s"
    }

    # ---------------------------------------------------------------- build
    say "build tenon (release)"
    cargo build --release --quiet
    BIN="$ROOT/target/release/tenon"
    [ -x "$BIN" ] || fail "missing $BIN"
    pass "cargo build --release"

    # ---------------------------------------------------------------- cluster
    create_cluster
    PORT=$(tenon_ports 1)
    NODE_IMAGE=$(docker inspect -f '{{.Config.Image}}' "${CLUSTER}-control-plane")
    K8S_VERSION=$("${K[@]}" version -o json | jq -r '.serverVersion.gitVersion')
    pass "kind cluster up (node image $NODE_IMAGE, k8s $K8S_VERSION)"

    # Host address reachable from the kind control-plane container.
    GW=$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' \
      | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
    [ -n "$GW" ] || fail "could not find kind network IPv4 gateway"
    echo "tenon will listen on ${GW}:${PORT}"

    # ---------------------------------------------------------------- certs
    say "generate certs"
    tenon_certs "$TMP" "DNS:tenon-api.$NS.svc,DNS:tenon-api.$NS.svc.cluster.local,IP:$GW,IP:127.0.0.1"
    tenon_leaf "$TMP" reader /CN=k8s:system:serviceaccount:default:reader ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'

    pass "certs generated"

    # ---------------------------------------------------------------- front proxy CA
    say "extract front-proxy CA from control plane"
    docker exec "${CLUSTER}-control-plane" cat /etc/kubernetes/pki/front-proxy-ca.crt \
      >"$TMP/front-proxy-ca.crt" || fail "read front-proxy-ca.crt"
    grep -q "BEGIN CERTIFICATE" "$TMP/front-proxy-ca.crt" || fail "front-proxy CA empty"
    pass "front-proxy CA extracted"

    # ---------------------------------------------------------------- start tenon
    say "start tenon node"
    "$BIN" node \
      --listen "$GW:$PORT" \
      --cert "$TMP/server.crt" --key "$TMP/server.key" \
      --client-ca "$TMP/ca.crt" \
      --data "$TMP/data" --bookmark-interval 100ms >"$TMP/tenon.log" 2>&1 &
    TENON_PID=$!
    for _ in $(seq 1 150); do
      if curl -sf --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
          "https://$GW:$PORT/healthz" >/dev/null 2>&1; then break; fi
      kill -0 "$TENON_PID" 2>/dev/null || fail "tenon exited (see log)"
      sleep 0.1
    done
    curl -sf --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" \
      "https://$GW:$PORT/healthz" >/dev/null || fail "tenon healthz"
    pass "tenon node serving on https://$GW:$PORT"

    # ---------------------------------------------------------------- bootstrap RBAC
    say "bootstrap RBAC through a direct system:masters client cert"
    ADMIN_USER=$("${K[@]}" auth whoami -o jsonpath='{.status.userInfo.username}')
    ADMIN_GROUPS=$("${K[@]}" auth whoami -o json | jq -r '.status.userInfo.groups[]?')
    echo "kind admin identity: user=$ADMIN_USER groups=$(echo "$ADMIN_GROUPS" | tr '\n' ' ')"

    root="https://$GW:$PORT/apis/tenon.io/v1"
    post=(curl -fsS --cacert "$TMP/ca.crt" --cert "$TMP/client.crt" --key "$TMP/client.key" -H 'Content-Type: application/json' --data-binary @-)
    uid=$(jq -n --rawfile ca "$TMP/front-proxy-ca.crt" '{apiVersion:"tenon.io/v1", kind:"TenonTenant", metadata:{name:"kind"},
      spec:{frontProxy:{caBundle:$ca,allowedNames:["front-proxy-client"]}}}' | "${post[@]}" "$root/tenontenants" | jq -er .metadata.uid)
    post+=(-H "Tenon-Scope: tenant/$uid")
    jq -n '{apiVersion:"tenon.io/v1",kind:"TenonRole",metadata:{name:"tenant-admin"},rules:[{apiGroups:["*"],resources:["*"],verbs:["*"]}]}' |
      "${post[@]}" "$root/tenonroles" >/dev/null
    jq -n --arg user "$ADMIN_USER" --arg groups "$ADMIN_GROUPS" '{apiVersion:"tenon.io/v1",kind:"TenonRoleBinding",metadata:{name:"tenant-admin"},
      roleRef:{name:"tenant-admin"},subjects:([{kind:"User",name:("k8s:"+$user)}]+[$groups|split("\n")[]|select(. != "" and . != "system:authenticated" and . != "system:unauthenticated")|{kind:"Group",name:("k8s:"+.)}])}' |
      "${post[@]}" "$root/tenonrolebindings" >/dev/null

    # ---------------------------------------------------------------- service + endpoints
    say "create selector-less Service + Endpoints + EndpointSlice"
    cat >"$TMP/service.yaml" <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: $NS
---
apiVersion: v1
kind: Service
metadata:
  name: tenon-api
  namespace: $NS
spec:
  ports:
  - name: https
    port: 443
    targetPort: 443
    protocol: TCP
  selector: {}
---
apiVersion: v1
kind: Endpoints
metadata:
  name: tenon-api
  namespace: $NS
subsets:
- addresses:
  - ip: $GW
  ports:
  - name: https
    port: $PORT
    protocol: TCP
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: tenon-api-0
  namespace: $NS
  labels:
    kubernetes.io/service-name: tenon-api
addressType: IPv4
ports:
- name: https
  port: $PORT
  protocol: TCP
endpoints:
- addresses:
  - $GW
  conditions:
    ready: true
EOF
    "${K[@]}" apply -f "$TMP/service.yaml" >/dev/null
    pass "service $NS/tenon-api -> $GW:$PORT"

    # ---------------------------------------------------------------- APIService: tenon.io
    say "register APIService v1.tenon.io"
    CA_BUNDLE=$(base64 -w0 <"$TMP/ca.crt")
    cat >"$TMP/apiservice-tenon.yaml" <<EOF
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata:
  name: v1.tenon.io
spec:
  group: tenon.io
  version: v1
  groupPriorityMinimum: 1000
  versionPriority: 100
  service:
    namespace: $NS
    name: tenon-api
    port: 443
  caBundle: $CA_BUNDLE
EOF
    "${K[@]}" apply -f "$TMP/apiservice-tenon.yaml" >/dev/null
    "${K[@]}" wait --for=condition=Available apiservice/v1.tenon.io --timeout=120s >/dev/null \
      || { "${K[@]}" get apiservice v1.tenon.io -o yaml >&2; fail "APIService v1.tenon.io not Available"; }
    pass "APIService v1.tenon.io Available=True"

    say "discovery through the kind apiserver"
    wait_resources "tenonresourcedefinitions" "Tenon resources"
    "${K[@]}" get --raw /apis/tenon.io/v1 | grep -q '"kind":"APIResourceList"' \
      || fail "kubectl get --raw /apis/tenon.io/v1"
    "${K[@]}" get --raw /apis/tenon.io | grep -q '"name":"tenon.io"' \
      || fail "kubectl get --raw /apis/tenon.io"
    pass "aggregated discovery (api-resources, get --raw)"

    # ---------------------------------------------------------------- namespaces + TRD
    say "create TenonNamespace and a TenonResourceDefinition through the aggregator"
    demo_namespace >/dev/null
    define_widgets >/dev/null
    "${K[@]}" get tenonresourcedefinitions widgets.demo.tenon.io >/dev/null
    pass "TenonNamespace + TenonResourceDefinition created via kind apiserver"

    say "register APIService v1.demo.tenon.io"
    sed "s/name: v1.tenon.io/name: v1.demo.tenon.io/; s/group: tenon.io/group: demo.tenon.io/" \
      "$TMP/apiservice-tenon.yaml" >"$TMP/apiservice-demo.yaml"
    "${K[@]}" apply -f "$TMP/apiservice-demo.yaml" >/dev/null
    "${K[@]}" wait --for=condition=Available apiservice/v1.demo.tenon.io --timeout=120s >/dev/null \
      || { "${K[@]}" get apiservice v1.demo.tenon.io -o yaml >&2; fail "APIService v1.demo.tenon.io not Available"; }
    pass "APIService v1.demo.tenon.io Available=True"
    wait_resources "widgets.*demo.tenon.io" "widgets.demo.tenon.io"
    pass "custom group visible in aggregated discovery"

    # ---------------------------------------------------------------- CRUD via kind
    say "create/get/list custom objects through the aggregator"
    create_widget w1 >/dev/null
    [ "$("${K[@]}" get widgets.demo.tenon.io w1 -n demo -o jsonpath='{.spec.size}')" = "1" ] \
      || fail "get widget w1"
    [ "$("${K[@]}" get widgets.demo.tenon.io -n demo -l app=web -o name)" = "widget.demo.tenon.io/w1" ] \
      || fail "list widget w1"
    pass "create/get/list widget"

    say "patch (merge + json) through the aggregator"
    patch_widget
    pass "merge + json patch"

    say "apply (client-side create + update) through the aggregator"
    apply_widget
    pass "kubectl apply create + update"

    say "watch through the aggregator"
    "${K[@]}" get widgets.demo.tenon.io -n demo --watch --output=name \
      >"$TMP/watch.out" 2>"$TMP/watch.err" &
    WATCH_PID=$!
    sleep 1
    create_widget w2 >/dev/null
    sleep 1
    kill "$WATCH_PID" 2>/dev/null || true
    wait "$WATCH_PID" 2>/dev/null || true
    grep -q "w2" "$TMP/watch.out" || { cat "$TMP/watch.err" >&2; fail "watch did not deliver w2"; }
    pass "kubectl get -w received event"

    # ---------------------------------------------------------------- RBAC
    # kube-apiserver authorizes aggregated resource requests *before* proxying them, so alice needs
    # host-cluster RBAC to reach Tenon at all (the same is true for metrics-server & co). Tenon then
    # applies its own RBAC on the forwarded identity, named with the k8s: prefix.
    say "grant kind RBAC so alice's and service account reader's requests reach Tenon"
    cat <<'EOF' | "${K[@]}" apply -f - >/dev/null
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: tenon-widget-reader
rules:
- apiGroups: ["demo.tenon.io"]
  resources: ["widgets"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: alice-tenon-widget-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: tenon-widget-reader
subjects:
- kind: User
  name: alice
  apiGroup: rbac.authorization.k8s.io
- kind: ServiceAccount
  name: reader
  namespace: default
EOF
    "${K[@]}" create serviceaccount reader >/dev/null

    say "non-admin request is denied by Tenon RBAC"
    if "${K[@]}" --as=alice get widgets.demo.tenon.io w1 -n demo >"$TMP/alice.out" 2>"$TMP/alice.err"; then
      fail "alice should have been forbidden"
    fi
    # Tenon's message is lowercase `user "k8s:alice" cannot...`; kube-apiserver's RBAC says `User`.
    grep -q 'user "k8s:alice" cannot get resource "widgets"' "$TMP/alice.err" \
      || { cat "$TMP/alice.err" >&2; fail "expected Tenon Forbidden for alice"; }
    pass "alice got 403 from Tenon RBAC"

    say "direct client certificate with the same subject as the proxied service account"
    direct() {
      curl -s -o "$TMP/direct.out" -w '%{http_code}' --cacert "$TMP/ca.crt" \
        --cert "$TMP/reader.crt" --key "$TMP/reader.key" "https://$GW:$PORT/apis/demo.tenon.io/v1/namespaces/demo/widgets/w1"
    }
    [ "$(direct)" = 404 ] || { cat "$TMP/direct.out" >&2; fail "expected Tenon Forbidden for reader"; }
    pass "tenant definition absent from platform discovery"

    say "grant alice and reader access with TenonRole/TenonRoleBinding"
    cat <<'EOF' | "${K[@]}" apply -f - >/dev/null
apiVersion: tenon.io/v1
kind: TenonRole
metadata:
  name: widget-reader
rules:
- apiGroups: ["demo.tenon.io"]
  resources: ["widgets"]
  verbs: ["get", "list", "watch"]
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata:
  name: alice-widget-reader
roleRef:
  name: widget-reader
subjects:
- kind: User
  name: k8s:alice
- kind: User
  name: k8s:system:serviceaccount:default:reader
EOF
    [ "$("${K[@]}" --as=alice get widgets.demo.tenon.io w1 -n demo -o jsonpath='{.spec.size}')" = "3" ] \
      || fail "alice should be allowed after TenonRoleBinding"
    pass "alice allowed after TenonRoleBinding"
    [ "$(direct)" = 404 ] || fail "tenant binding escaped to the platform"
    [ "$("${K[@]}" --as=system:serviceaccount:default:reader get widgets.demo.tenon.io w1 -n demo \
  -o jsonpath='{.spec.size}')" = "3" ] || fail "reader should be allowed through the aggregator"
    pass "tenant binding admits reader only through the aggregator"

    say "delete through the aggregator"
    "${K[@]}" delete widgets.demo.tenon.io w3 -n demo >/dev/null
    if "${K[@]}" get widgets.demo.tenon.io w3 -n demo >/dev/null 2>&1; then
      fail "widget w3 still exists after delete"
    fi
    pass "delete"

    echo
    echo "kind aggregation e2e PASSED (node image $NODE_IMAGE, $K8S_VERSION)"
    ;;

  *) usage >&2; exit 2 ;;
esac
