#!/usr/bin/env bash
# Shared local-test plumbing. Source from a harness running with set -euo pipefail.

tenon_go() {
  GO="${GO:-go}"
  export GOFLAGS="${GOFLAGS:--mod=readonly}"
  "$GO" version >/dev/null || { echo 'Go not found; put go on PATH or set GO=/path/to/go' >&2; return 2; }
}

tenon_tmp() { # parent directory, optional name
  mkdir -p "$1"
  mktemp -d "$1/${2:-tenon}-XXXXXX"
}

tenon_ports() { # allocate distinct available ports (released before the caller starts servers)
  python3 - "$1" <<'PY'
import socket, sys
sockets = [socket.socket() for _ in range(int(sys.argv[1]))]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(" ".join(str(sock.getsockname()[1]) for sock in sockets))
PY
}

tenon_leaf() { # directory, stem, subject, CA stem, extensions
  local dir="$1" stem="$2" subject="$3" ca="$4"
  printf '%b' "$5" >"$dir/$stem.ext"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$dir/$stem.key" -out "$dir/$stem.csr" -subj "$subject" 2>/dev/null
  openssl x509 -req -in "$dir/$stem.csr" -CA "$dir/$ca.crt" -CAkey "$dir/$ca.key" \
    -CAcreateserial -out "$dir/$stem.crt" -days "${TENON_CERT_DAYS:-1}" -extfile "$dir/$stem.ext" 2>/dev/null
}

tenon_roots() { # directory, days; separate API and peer trust roots
  local dir="$1" ca
  mkdir -p "$dir"
  for ca in ca peer-ca; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout "$dir/$ca.key" -out "$dir/$ca.crt" -days "$2" -subj "/CN=tenon-$ca" \
      -addext basicConstraints=critical,CA:TRUE 2>/dev/null
  done
}

tenon_api_leaves() {
  local dir="$1" san="${2:-IP:127.0.0.1,DNS:localhost}"
  tenon_leaf "$dir" server /CN=localhost ca "basicConstraints=CA:FALSE\nsubjectAltName=$san\nextendedKeyUsage=serverAuth\n"
  tenon_leaf "$dir" client /CN=admin/O=system:masters ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
}

tenon_certs() { # directory, optional server SANs
  tenon_roots "$1" "${TENON_CERT_DAYS:-1}"
  tenon_api_leaves "$@"
}

tenon_peer() { # directory, stem, peer CN
  tenon_leaf "$1" "$2" "/CN=$3" peer-ca 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:tenon,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n'
}

tenon_kubeconfig() { # cert directory, address, output
  cat >"$3" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: tenon
  cluster:
    server: https://$2
    certificate-authority: $1/ca.crt
users:
- name: admin
  user:
    client-certificate: $1/client.crt
    client-key: $1/client.key
contexts:
- name: tenon
  context: {cluster: tenon, user: admin}
current-context: tenon
EOF
}

tenon_client_config() { # cert directory, address, output, optional client stem: tenon-client TOML
  local c="${4:-client}"
  printf 'servers = ["%s"]\nca = """\n%s\n"""\ncert = """\n%s\n"""\nkey = """\n%s\n"""\n' \
    "$2" "$(cat "$1/ca.crt")" "$(cat "$1/$c.crt")" "$(cat "$1/$c.key")" >"$3"
}

tenon_health() { # cert directory, address, optional path
  curl -fsS --max-time 2 --cacert "$1/ca.crt" --cert "$1/client.crt" \
    --key "$1/client.key" "https://$2${3:-/healthz}" >/dev/null 2>&1
}

tenon_wait() { # cert directory, address, pid, optional path
  for _ in {1..600}; do
    if tenon_health "$1" "$2" "${4:-/healthz}"; then return 0; fi
    kill -0 "$3" 2>/dev/null || return 1
    sleep 0.1
  done
  echo "Timed out waiting for $2${4:-/healthz}" >&2
  return 1
}

tenon_stop() { # child pids; always reap before reusing ports or deleting data
  local pid
  for pid in "$@"; do kill -CONT "$pid" 2>/dev/null || true; kill "$pid" 2>/dev/null || true; done
  for pid in "$@"; do
    for _ in {1..50}; do kill -0 "$pid" 2>/dev/null || break; sleep 0.02; done
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
}
