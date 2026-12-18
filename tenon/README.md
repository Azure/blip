# Tenon

Any Tenon storage node can serve the Kubernetes-style HTTPS API. Storage nodes
replicate objects on local disks. Coordinators order changes and track membership.

[Run locally](#run-a-local-node) · [Deploy on Azure](../deploy/azure) · [Tenants](#tenants-and-cells) ·
[API reference](../docs/api/README.md) · [Rust client](../client/README.md) ·
[Benchmarks](#benchmarks) · [Maintenance](#planned-storage-maintenance)

## Run a local node

On Linux, install Bash, Rust 1.89+, C/C++, make, OpenSSL, curl, kubectl and
Python 3. In `tenon/`, run [`./smoke.sh`](smoke.sh) for a quick test or start
a node in Bash with [one-day credentials](scripts/lib.sh):

```bash
cargo build --release --locked
source scripts/lib.sh
T="$(tenon_tmp "${TMPDIR:-/tmp}" tenon-dev)"
ADDR="127.0.0.1:$(tenon_ports 1)"
tenon_certs "$T/certs"
export KUBECONFIG="$T/kubeconfig"
tenon_kubeconfig "$T/certs" "$ADDR" "$KUBECONFIG"
tenon_client_config "$T/certs" "$ADDR" "$T/client.toml"
"${CARGO_TARGET_DIR:-../target}/release/tenon" node --listen "$ADDR" \
  --cert "$T/certs/server.crt" --key "$T/certs/server.key" \
  --client-ca "$T/certs/ca.crt" --data "$T/data" &
TENON_PID=$!
tenon_wait "$T/certs" "$ADDR" "$TENON_PID" /readyz
kubectl api-resources
kubectl apply -f deploy/keepalive.yaml
```

Install [definitions](deploy/keepalive.yaml) before creating their objects.
Namespaced objects need a `TenonNamespace`, separate from Kubernetes namespaces.
See [making requests](../docs/api/requests.md) for examples.

To run [Mortise](../mortise/README.md#running) for [multi-tenant sandboxes](../blip/deploy/fabric.md),
continue in the same shell:

```bash
cargo build --release --locked --manifest-path ../mortise/Cargo.toml
kubectl apply -f ../mortise/deploy/trd.yaml -f ../mortise/deploy/rbac.yaml
tenon_leaf "$T/certs" m1 /CN=mortise:m1/O=mortise ca \
  'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
tenon_client_config "$T/certs" "$ADDR" "$T/m1.toml" m1
echo 'fleet = true' >>"$T/m1.toml"
"${CARGO_TARGET_DIR:-../target}/release/mortise" --name m1 --config "$T/m1.toml"
```

Stop Mortise with Ctrl-C. To stop Tenon, run `kill "$TENON_PID"` then
`wait "$TENON_PID"`. Data stays in `$T/data`.

## Tenants and cells

A **tenant** has its own API, namespaces, roles and indexes. A **cell** orders
revisions and delivers watches for many tenants. Tenon hashes keys across
replication groups within a cell. Identify a group by `(cell, group)`.

Choose 1–256 cells at bootstrap (default 1) and at least one group per cell.
For 256 groups across 16 cells, pass `--cells 16` to every peer and `--groups 256`
to coordinators. On a standalone node, pass both flags to `tenon node`. Use
fresh directories and matching versions. Cell and core counts are fixed on disk.

Create a [TenonTenant](../docs/api/tenon.io/v1/TenonTenant.md) on the platform.
All `spec` fields are optional. Without login settings, access requires
[platform delegation](#platform-access).

```sh
kubectl create -f - <<'EOF'
apiVersion: tenon.io/v1
kind: TenonTenant
metadata: {name: acme}
spec:
  limits: {storageMB: 10000, objects: 10000000}
EOF
```

**Placement is permanent.** Omit `spec.cell` to let Tenon compare two nonzero
cells picked by the tenant UID. It prefers a ready cell with fresh usage data,
then fewer stored bytes, objects and open watches, in that order. If neither
is ready, it checks the other cells. Cell 0 hosts the platform. Use `cell: 0`
for delegated transactions that read platform inventory. A single-cell cluster
puts everyone in cell 0.

Cells share connections, cores, disks and the platform's authentication registry.
A stalled group can delay its cell's watches. A cell loading metadata returns 503.

### Direct kubectl

Use the tenant UID in the server URL to keep discovery caches separate. From
the platform context, set `ADDR` to the API host and port and use the serving
CA (`$T/certs/ca.crt` locally):

```sh
TENANT_UID=$(kubectl get tenontenant acme -o jsonpath='{.metadata.uid}')
kubectl config set-cluster acme --server="https://$ADDR/tenants/$TENANT_UID" \
  --certificate-authority=serving-ca.crt
```

Grant access with `TenonRole` and `TenonRoleBinding` in the tenant.

**OIDC:** Register a public client with your identity provider. Add the
[issuer](../docs/api/tenon.io/v1/TenonTenant.md#specoidc) to the tenant's `spec`:

```yaml
oidc:
  - issuerURL: https://id.example.com
    clientID: acme-kubectl
    groupsClaim: groups
```

Install [kubectl oidc-login](https://github.com/int128/kubelogin), then run:

```sh
kubectl config set-credentials acme-oidc --exec-command=kubectl \
  --exec-api-version=client.authentication.k8s.io/v1beta1 \
  --exec-arg=oidc-login --exec-arg=get-token \
  --exec-arg=--oidc-issuer-url=https://id.example.com \
  --exec-arg=--oidc-client-id=acme-kubectl
kubectl config set-context acme --cluster=acme --user=acme-oidc
kubectl --context acme api-resources
```

Bind `User` `oidc:alice` for `sub: alice` or `Group` `oidc:dev` for `groups: [dev]`.
For multiple issuers, set distinct prefixes (`prefix: corp` gives `oidc:corp:alice`).
Tenon checks issuer, audience and signature (RS256 or ES256). Use `caBundle`
for a private issuer CA. Watches close on token expiry or issuer changes.

**mTLS:** Put the tenant's own issuing CA in `spec.clientCA` as PEM. Bind
`mtls:alice` for `CN=alice` and prefix organization names with `mtls:` for
groups. A client certificate takes precedence over an OIDC token.

```sh
kubectl config set-credentials acme-alice --client-certificate=alice.crt --client-key=alice.key
kubectl config set-context acme --cluster=acme --user=acme-alice
kubectl --context acme api-resources
```

### Kubernetes aggregation

Use [Azure enrollment](../deploy/azure/access.md#kubernetes-aggregation) or
register one `APIService` per group/version. Set `APIService.spec.caBundle`
to Tenon's serving CA. In the tenant's `spec`, trust the Kubernetes API
server's proxy certificate:

```yaml
frontProxy:
  caBundle: |  # From --requestheader-client-ca-file, not --client-ca-file
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
  allowedNames: [front-proxy-client]
```

Give each cluster and tenant a separate proxy CA key, distinct from client,
platform and peer CA keys. To rotate, add the new CA, switch proxy credentials,
then remove the old CA. Affected clients and watches must reconnect.

Kubernetes authorizes the caller first. Tenon checks the proxy CA and CN,
then reads one `X-Remote-User` and repeated `X-Remote-Group` headers. Bind
`k8s:alice` or `k8s:system:serviceaccount:default:builder` in the tenant.
Tenon omits `system:authenticated`. Even `k8s:system:masters` needs a grant.
Bearer tokens and scope headers can't override the proxy identity.

### Managed resources

For fleet lists and watches, set `spec.managed: true` on the
[TenonResourceDefinition](../docs/api/tenon.io/v1/TenonResourceDefinition.md).
As a platform admin, install the same policy on the platform, then by
delegation in each tenant. Tenants can't create or edit managed definitions.
Drain and replace conflicting local definitions first.

Choose at most one immutable restriction. It applies to instances even with
wildcard grants or transactions:

- `platformOnly: true` blocks all tenant access. Private indexes stay separate.
  Namespace deletion waits for the platform to remove private children.
- `createOnly: true` permits only create, get, list, watch and individual delete,
  subject to RBAC. Tenant creates must omit `status`, `metadata.finalizers` and
  `metadata.ownerReferences`. Add a controller finalizer **before** allocating
  external resources. Remove it only after cleanup.

All served versions share objects and immutable indexes. Use `unique: true`
for local uniqueness. Adding `fleetUnique: true` reserves values across the
platform and participating tenants in cell 0 only.

### Platform access

Platform clients use mTLS (`--client-ca`, CN for user, O for groups). Requests
default to the platform. Other scopes require platform resource grants plus
these permissions on `tenon.io/tenontenants`:

- **`use` on the tenant UID:** send `Tenon-Scope: tenant/<uid>` or use
  `/tenants/<uid>` as the URL prefix. Never combine them or pass either
  through a front proxy. Delegated calls use platform RBAC.
- **`aggregate`:** discover cells with unscoped `GET /tenon/cells`. Send
  `Tenon-Scope: cell/<number>` to list or watch managed tenant objects.
  List platform objects separately. See [response formats](../docs/api/requests.md#tenants-and-cells).

For disposable workers, `--service-ca` accepts a separate issuer restricted to
`azurevm:executor`, `blip:blip-N` (no groups) and `mortise:mortise-N` (only
group `mortise`). These identities still need platform RBAC. Keep this issuer
separate from `--client-ca`, peer and tenant CAs.

**Drain workloads before deleting a tenant.** Deletion revokes access as it
propagates and can bypass object finalizers. The `tenon.io/tenant` finalizer
holds the name until cleanup ends. Reusing the name gives a new UID. Deleting
a namespace or definition waits for object finalizers. A deleting definition
keeps its indexes but rejects new instances.

### Lists, watches and writes

Follow `metadata.continue` even on empty pages. [Start watching](../docs/api/requests.md#list-and-watch)
from the first page's `resourceVersion`. Pages aren't a snapshot. Keep a cursor
per watch and relist on 410. For cell lists and watches, also relist if
`Tenon-Membership` changes between pages or on reconnect, even at the same
revision. [Fleet informers](../client/README.md#fleet-clients) do this for you.

To divide a cell watch among workers, set `partition=index/count` (zero-based).
Tenon takes unsigned FNV-1a-64 of the tenant UID, a zero byte and the object UID,
then routes by `hash % count`. For related objects, `partitionLabel=example.org/route`
reads a precomputed 16-digit hex hash from a controller-owned label. Missing or
invalid hashes go to every worker. Filtering saves network traffic, but each
initial scan still reads the index and records. A catch-up may send a deletion
stub by name for a key that left the partition. Keep one cursor per partition
and start fresh when changing the split.

Keep [transactions](../docs/api/requests.md#transactions) in one tenant. Only
delegated transactions in cell 0 can also read platform inventory. A small
request can hit the 48 MiB per-group log entry limit (413): index changes,
locks, transaction records and the full previous object on delete all count.

If the connection breaks during a write, the result can be unknown. Check
the object and retry with the original UID and `resourceVersion` preconditions.
While Tenon finishes an interrupted commit, an object or index lookup can
wait for the write to settle or return 429. Retry the read in that case.

Collection deletes check UID and version per object and can partially succeed.
Relist before retrying, including on 409.

## Stream records

A [TenonStream](../docs/api/tenon.io/v1/TenonStream.md#records) is an ordered
log with bounded retention. Append and follow `/records` by stream UID and
position. Appends don't change the object's `resourceVersion` or trigger object
watches. See the [Rust example](../client/README.md#stream-records).

The [stream's replication group](src/node/records.rs) assigns consecutive
positions and publishes each batch, retry receipt and new tail atomically.
Packed batches up to 64 KiB stay inline. Larger ones can first replicate as
immutable blocks in other groups. Readers seek by the batch's last position.
Retention expires whole batches and their receipts. Background cleanup reclaims
unused blocks and deleted streams.

`follow=true` waits up to 10 seconds. An append on the same API node wakes
caught-up readers. They also poll every 100 ms for remote appends and sealing.
Each call holds a read slot. See [stream benchmarks](#stream-throughput).

## Usage and overload

`GET /tenon/usage` with `Tenon-Scope: tenant/<uid>` returns `objects` and
`bytes`. `spec.limits` counts each live object's JSON once, including server
fields, roles, namespaces and definitions. Retained stream records count only
toward bytes. One MB is 1,000,000 bytes. Omit a limit for unlimited use.
Zero allows none. Bursts can exceed quotas between one-second samples.
Deletes, finalization and decided transactions can still finish.

- **403:** growth would exceed a reported quota. Reduce usage or raise the limit.
- **503:** a missing or five-second-old report blocks growth under a quota.
- **429:** follow `Retry-After` and check the named [scheduling limit](SCHEDULING.md#setting-a-tenants-throughput).

Compare `GET /tenon/admin/stats` samples from one process as `system:masters`,
or send `SIGUSR2` to log a sample. Check `cells` for [load and watch lag](SCHEDULING.md#diagnosing-overload).
For hot keys, try [client affinity](../client/README.md#frequently-accessed-keys).

`GET /tenon/admin/capacity` returns a smaller per-node JSON sample for autoscaling.
It requires `system:masters` or `get` on `nodecapacity`. Compare running reads and
writes with their limits, and available disk bytes with the reserved bytes. Use
changes in `shared_queue` and `tenon_disk_sample_errors_total` between samples
from the same process to detect queue saturation and disk sampling failures.

## Replica placement

Run three coordinators on separate machines. Bring up all voters together and
wait for all to be ready before relying on minority failure tolerance. Leases
and recovery require monotonic clocks within ±4% of real time. Restart a
coordinator rather than suspending its VM or restoring a running checkpoint.

- For storage `--ordinal N`, issue a peer certificate with CN `tenon:node:@N`
  (`0`–`999`, no leading zeros). It covers IDs ≥1000 with `ID % 1000 == N`,
  e.g. `@3` covers both `1003` and `2003` after regeneration.
- Set `--racks N` on all coordinators only if racks follow `(ID % 1000) % N`.
  Coordinators restore rack separation after outages. Match `--placement-cores`
  (default 8) to storage `--cores` to spread new replicas across cores.
- To stripe a node, repeat `--data` at creation. Core `k` keeps its WAL and
  tables on volume `k % volume_count`. The first volume holds the node ID.
  Mount all disks in the original order before startup. Tenon checks each
  core's identity. Any disk at its reserve puts the whole node under pressure.
  **Replace the whole node if a volume is lost.**
- For batches below 128 KiB, Tenon writes up to one extent ahead in the WAL
  to avoid extending the file on every sync. This trades extra writes for
  lower latency. Compare `store_bytes[0]` (WAL bytes including padding) with
  `wal_sync` in the node stats when sizing disks.
- Tenon compresses replication entries in the WAL when LZ4 saves at least
  one eighth. It still reads older logs, but **older binaries can't reopen a
  node after it writes compressed entries**. Keep a compatible recovery binary.
- If WAL syncs stay slow, the node asks healthy replicas to take over leadership.
  This drains the usual grants without moving data or changing quorum. Look for
  `yielding leadership for slow WAL syncs` in the log.

Inspect `GET /tenon/admin/nodes?cell=2` before `tenon admin split G --cell 2`
or `tenon admin ranges LO=G,... --cell 2` (default cell 0). A split keeps the
parent's cell and storage home. Ranges move only within a home. Check `seq.owner`
for the current sequencer after failover.

`tenon admin node add` and `node remove` commit independently in **every cell**.
After a timeout, retry the same operation and check every cell before moving on.
New replicas try to copy from a follower so the leader can keep applying writes.
Cells stagger routine copies on shared disks. With 16 cells, each waits at
least three seconds between routine moves. Repairs and explicit removals can
still run together, so check cluster health between batches.

## Planned storage maintenance

Point `$KUBECONFIG` at a surviving node as admin. Use [remove.sh](scripts/remove.sh)
with kubectl and jq. Run one operation at a time.

Run `scripts/remove.sh "$KUBECONFIG" --check` before stopping a node and again
after recovery. `/readyz` can pass before replicas recover. `--check` requires
three ready reports over two seconds across all cells. On failure, keep nodes
running and inspect `blocker` in `GET /tenon/admin/maintenance` as `system:masters`.

- **Upgrade:** start with coordinators, one at a time. Keep their disks, including
  `register.0` and `register.1` in each cell. A standalone coordinator needs both
  slots. A voter with an older disk waits for peers to confirm membership. Check
  every coordinator before replacing a disk. Upgrade all storage replicas before
  creating streams so group splits route stream data correctly in snapshots.
- **Restart:** start nodes with `--shutdown-mode restart` to reuse replicas on
  disk after SIGTERM. `--shutdown-delay-duration 5s` gives traffic and leadership
  time to move. The default `drain` has no timeout. If a drain overlaps a permanent
  loss, restore enough healthy targets for three replicas before continuing.
- **Retire:** run `scripts/remove.sh "$KUBECONFIG" ID [ID ...]` with all nodes
  running. Stop retired nodes only after success. Keep at least three survivors.

Cluster-wide `get` on `tenon.io/maintenance` grants `--check` with just `ready`.
With `get` on `tenon.io/maintenancemembers` too, `?members=true` returns active
storage peer addresses by cell.

## Cold backup and recovery after quorum loss

Restoring creates an independent cluster at the backup point. **You lose all
later writes, even acknowledged ones.** Never restore a backup over a voter in
a live cluster.

### Back up

1. Start with healthy groups and no splits or membership changes in progress.
   Stop clients and controllers. Disable automatic restarts. Stop all storage
   nodes with `--shutdown-mode restart` (no drain), then all coordinators.
2. Once every process exits, snapshot every data disk or copy every complete
   `--data` directory to independent storage. Record the version, active peer
   IDs, ordinals, cell and core counts and `--data` order. Verify and keep the
   copies together as one set.

### Restore

1. Stop the old cluster and isolate the restore network from old peers.
   Restore one complete set to empty volumes with the same version, IDs, layout,
   mount roots and ordinals. Use a new endpoint and fresh client and peer CAs.
2. On **every coordinator and node**, set `--peer-seeds-only true` and replace
   all `--coordinator ID=ADDR` and `--node ID=ADDR` entries with the new endpoints.
   Otherwise either role can dial stored addresses at startup. Use the active
   storage ID (e.g. `21003` for a renewed ordinal 3). Read `id` under `--data`,
   or `host-<generation>/id` if the root has a `generation` file.
3. Start coordinators, then nodes with `--shutdown-mode restart` and each node's
   new `--peer-advertise` address. Check active addresses in `GET /tenon/admin/nodes`
   and `/readyz` on every node. Run `scripts/remove.sh "$KUBECONFIG" --check`
   before and after each restart without `--peer-seeds-only` to resume discovery.
   Test lists, watches and a write.
4. Resource versions can repeat. Reject old credentials, clear cached objects,
   cursors, controller checkpoints and pending retries, then relist. Reconcile
   permissions and external resources before resuming. A restore can't undo
   external effects.

## Extension subresources

Pass `--extensions FILE` to each API node. For example:

```json
{
  "tls":{"ca":"server-ca.pem","cert":"client.pem","key":"client.key"},
  "routes":{"example.io/v1/jobs/log":{"address":"10.0.0.3:8443","verbs":["get"]}}
}
```

Tenon advertises the route in discovery. It checks scope, parent policy and
RBAC for `jobs/log` (`get` for GET, `create` for POST) against the stored Job,
including name and label constraints. Deleting parents reject new calls.

The backend receives the original query and body at
`/tenants/<uid>/objects/<parent-uid>/apis/example.io/v1/namespaces/<ns>/jobs/<name>/log`.
Cluster resources omit `namespaces/<ns>/`. Check both UIDs so a replacement
can't inherit access. Never trust query parameters for authorization.

Use HTTP/1.1 over mTLS with a dedicated Tenon client CA and a server certificate
covering the configured IP. Tenon forwards content negotiation headers and
streams the response. The 15-second deadline covers connection and response
headers. A POST timeout can leave the result unknown. See [Sandbox routes](../blip/deploy/agents.md#routes).

## Workload tokens

For [Blip workload identity](../client/IDENTITY.md), configure every API node
with the same reachable HTTPS `--workload-issuer` and P-256 PKCS#8 PEM
`--workload-signing-key`. Keep the issuer separate from API and peer login.
Only Tenon needs the signing key.

Use [platform RBAC and node selectors](../blip/deploy/rbac.yaml) to grant the
assigned host `create` on `virtualmachines/token`. Tenant grants can't issue
tokens. Tenon uses the tenant UID from the scope and the running VM's UID.
For [tenant Controllers](../mortise/README.md#tenant-controllers), it also checks
the host session, claim, placement, isolated pool and target tenant and Controller UIDs.

To rotate, publish the next DER public key with `--workload-public-key`, wait
for verifier caches to refresh, then switch signing keys. Publish the old
public key until the last tokens expire. Restart nodes to reload keys. Controller
credentials renew every minute and use only the active key, so keep nodes on
the same signing key during rotation.

## Testing

`cargo test --lib` runs the [deterministic simulations](tests/sim) and the
[Store tests](tests/unit/node.rs). The simulator schedules individual
transaction steps itself. To test what a client sees, drive a real Store
and pause `Finish` after the primary commits. Check the write response and
read the secondary objects and indexes **before** allowing recovery, then
check them again afterward. A correct final index can hide a stale read or
an early acknowledgment.

### Integration tests

Run `./smoke.sh --help` in `tenon/` for all suites. CI runs `./smoke.sh` and
`./smoke.sh tenants` (isolation, auth, quotas and cleanup). `clientgo`, `ctrlrt`
and `diff` need Go. `kind` and `diff` start a temporary kind cluster.

- [`./smoke.sh jepsen`](tests/jepsen/run.sh) checks reads, writes and watches
  across process failures. Requires Go. Set `MODE=cluster PARTITION=1` for
  network partitions.
- [`./smoke.sh powerloss`](tests/powerloss/run.sh) checks acknowledged writes
  after losing unsynced data. Set `LAZYFS` to the executable on a FUSE host.
  Both suites default to one node and accept `MODE=cluster` and `SEED`.

### Fuzzing

`make seeds` replays [checked-in inputs](tests/seeds) on stable Rust. With
nightly and `cargo-fuzz`, run `make fuzz` (20 seconds per format) or
`make fuzz FORMAT=cbor FUZZ_SECONDS=60`.

## Benchmarks

Run from `tenon/` on Linux. These scripts start temporary nodes. Use `--quick`
to check the setup and omit it for measurements.

```sh
./scripts/bench.sh --quick
./scripts/bench.sh --only all
python3 scripts/tenant_load.py --quick
```

[bench.sh](scripts/bench.sh) builds the release server and load generator.
It measures create, get, update, patch, list and watch. `--only all` compares
standalone (`dev`, the default), all cluster endpoints (`cluster`) and one
cluster endpoint (`one`). Use `--concurrency N` and `--size BYTES` to vary the
load (defaults: 4 concurrent requests, 1024 bytes).

The table shows medians across runs: successes/s, p50, p99 and p99.9 in µs,
the largest single node's peak RSS (MiB), CPU cores and bytes written per
success across **all storage nodes**. Watch rate counts
creates and latency measures event delivery. Errors and watch counts are totals.
Incomplete runs, failed requests or watchers, missing events and duplicates
fail the run. Check `raw.txt` for attempts (`ops_s`) vs successes (`ok_s`) and
`tenon.log` for server output.

For several drivers, sync their clocks and set `TENON_BENCH_START` to the same
Unix timestamp in seconds. `loadgen` and `streambench` wait until then, or fail
if setup ran late. Both print the actual `start_us` (Unix microseconds). Divide
total successes by the time from the first start to the last finish. Adding
driver rates overstates throughput if the runs don't line up.

To measure one tenant, give all drivers the same `loadgen --tenant UID`.
Each creates its own namespace and type. Use `--seconds 20` in place of
`--total` for a fixed-duration run (except watch). Increase concurrency
across drivers until successes/s stop growing or latency or errors exceed
your budget. `patch` changes a counter. `full-patch` also replaces `--size`
bytes of data on every request. `indexed-patch` moves the counter between
index values instead. For any patch mode, `--objects per-worker` gives each
writer its own key. After a clean run the driver reads back the last counter
and payload for each active writer, through the index for `indexed-patch`.
Verification is outside the timed interval. Check [per-node caps](SCHEDULING.md)
before interpreting a high rate of 429s as a storage limit.

To check a fixed arrival rate, add `--rate 80000 --seconds 120` on each of
three drivers for 240,000 operations/s total. `--concurrency` bounds requests
in flight. Latency starts at the scheduled arrival, so a backlog counts even
when all workers are busy. `ARRIVALS missed` counts arrivals no worker took
before the deadline. Workers finish their assigned requests and the drain
time counts toward throughput. Any miss or failed request fails the run.
Without `--rate`, each worker sends its next request on completion.

[tenant_load.py](scripts/tenant_load.py) uses the release server or `TENON_BIN`.
It measures idle memory and CPU, then compares tenants alone and under competing
load. `retained_qps` is loaded throughput divided by baseline. Compare it with
p99 and 429 counts [when tuning limits](SCHEDULING.md#checking-fairness).

For a cluster run, [tenantbench](examples/tenantbench.rs) uses a separate mTLS
identity and connection per tenant. Each API server accepts up to 256 open
connections per source IP. Spread drivers across IPs and leave room for watches.
`driver.toml` needs just the API `servers` and server `ca`. Only `seed` and
`clean` need admin access.

Start in `tenon/`. Set `WORKDIR` to a fresh directory containing both TOML files.
Use a different prefix on each driver. Keep the same keys when resuming a run.

```bash
set -euo pipefail
cargo build --release --example tenantbench
bench=${CARGO_TARGET_DIR:-$PWD/../target}/release/examples/tenantbench
source scripts/lib.sh
cd "${WORKDIR:?}"
for tenant in east-{0..999}; do
  tenon_roots "$tenant" 1
  tenon_leaf "$tenant" user /CN=load ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
done
"$bench" admin.toml seed east 1000 > tenants.jsonl
"$bench" driver.toml deny < tenants.jsonl
"$bench" driver.toml run 60 1 25 < tenants.jsonl > results.jsonl
# After recovery, before the next writer:
"$bench" driver.toml verify < results.jsonl
"$bench" admin.toml clean < tenants.jsonl
```

This schedules one request/s per tenant for 60 seconds, except every hundredth
tenant gets 25/s. Add a shared Unix start time after `25` to synchronize drivers.
Each sample is `[operation, due_us, start_lag_us, elapsed_from_due_us, ok]`;
operations 0–3 are conditional patch, indexed lookup, append and get. Each row
reports `ok_per_second` and `p99_us` for one tenant. Count failures and skipped
arrivals separately. `deny` swaps certificates. `verify` checks acknowledged
versions, both index slots and stream tails, then replays every record,
including its tenant ID and payload.

For synchronized runs, combine the drivers' rows by offered rate. The minimum
shows whether one tenant stalled while aggregate throughput stayed high.

```sh
jq -s 'group_by(.rate)[] | {rate: .[0].rate, tenants: length,
  ok_rps: (map(.ok_per_second) | add), min_tenant_rps: (map(.ok_per_second) | min),
  failed: (map(.failed) | add), skipped: (map(.skipped) | add)}' results-*.jsonl
```

### Stream throughput

Run [streambench](examples/streambench.rs) against a test node or cluster.
Use a platform client with create, delete, record access and delegation grants.
The [local setup](#run-a-local-node) writes `$T/client.toml`. For the four-cell
run, start the node with `--cells 4 --groups 16` on fresh data.

Arguments: config, writers, batches per writer, records per batch, payload
bytes and readers per replay. The first two runs each write 512 MiB:

```sh
cargo run --release --example streambench -- "$T/client.toml" 32 64 2048 128 16
cargo run --release --example streambench -- "$T/client.toml" 32 64 2048 128 16 --streams 256 --cells 4
cargo run --release --example streambench -- "$T/client.toml" 4 256 16 256 1 --fanout 8
cargo run --release --example streambench -- "$T/client.toml" 4 256 16 256 1 --streams 16 --retain 8
```

- Total batches must divide evenly among streams. `--cells N` creates a temporary
  platform namespace and a tenant in each cell 1 through N−1. Setup and cleanup
  are untimed.
- Readers share one replay during ingest. Use `0` for ingest alone or `--fanout N`
  for N full replays. `--retain K` replays only the last K batches per stream
  **after** ingest.
- `MB_s` counts decimal payload MB/s across all streams and copies. `p99_us`
  measures each append or read including waits. `lag_p99_us` measures time from
  append submission until the reader receives the batch's last record on the
  same client clock. Check retries and 429/503 counts.

The benchmark verifies receipt order, positions, payload hashes, exact retries
of the last append, retained ranges and 410 for expired cursors. A terminal
failure stops the run and exits nonzero.
