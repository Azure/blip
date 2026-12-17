# Request and storage scheduling

Tenon schedules requests on the API node and again on the storage leader
before replication. All users, connections and forwarding peers for one tenant
UID share a FIFO queue per class. The platform and fleet have separate queues.

Weighted round robin divides **turns** among eligible tenants. A GET, a multi-key
read, a scan page and a transaction step each take one turn, even when they
cost different amounts of CPU time or bandwidth.

## Setting a tenant's throughput

Patch [`spec.throughput`](../docs/api/tenon.io/v1/TenonTenant.md#specthroughput)
from a platform context. Changes take effect live on each node. For example,
give `acme` more turns and cap `batch` at 2,000 requests/s per node:

```sh
kubectl patch tenontenant acme --type merge -p '{"spec":{"throughput":{
  "weight":8, "maxReadsInFlight":350, "maxWritesInFlight":175, "storagePercent":60
}}}'
kubectl patch tenontenant batch --type merge -p '{"spec":{"throughput":{
  "requestsPerSecond":2000, "burst":400, "maxWritesInFlight":40
}}}'
```

Omitted fields keep their values. Set a field to `null` to reset it, or set
`throughput` to `null` to reset everything. Clear both `requestsPerSecond`
and `burst` to remove a rate cap.

| Field | Default | What it controls |
| --- | --- | --- |
| `requestsPerSecond` | Unlimited | Tokens added per second on each API node. |
| `burst` | Rate / 10, rounded up | Tokens the node can save. Requires a rate. |
| `weight` | 1 | Turns per visit to the API and storage queues (1–64). |
| `maxReadsInFlight`, `maxWritesInFlight` | Half the shared slots, rounded up | Concurrent requests per node, separately for reads and writes. |
| `maxQueued` | 64 | Waiting requests per node per class (1–1,024). |
| `maxWatches` | 4,096 | Open watch streams per node (1–4,096). |
| `storagePercent` | 25 | Maximum percentage of each core's read, scan and write budgets. |

**One busy tenant:** size each in-flight cap for requests/s × mean seconds in
flight on that node. Raise it to use idle slots, then check p99, client queue
time and 429s. Raise `storagePercent` only if the refusal names the tenant's
storage core budget.

For example, at 200,000 writes/s and 20 ms mean in flight, one tenant
needs about 4,000 concurrent requests. Across 36 evenly loaded API nodes
that's 112 active writes per node, above the default 100. Extra queue slots
only absorb bursts. Check the tenant's cell has enough replication groups
to distribute writes across the disks; one key still has one leader.

**Competing tenants:** with four weight-1 peers, `acme` gets 8 of 12 turns
while all five stay queued and below their caps. Weight can't reserve slots
or override limits. A new weight applies to queued API requests. Work already
admitted to storage keeps its old weight.

**Bursts:** raising `maxQueued` helps only if requests can start within 250 ms.
Lowering queue or watch limits leaves existing requests and watches in place.
One HTTP/2 connection can carry many watches.

Each tenant request costs one token, including delegation, discovery, watch
setup and transactions, even if later checks reject it. Watch events, internal
forwarding, replication, platform and fleet requests cost no tenant tokens.
Buckets start full on restart or when the rate or burst changes. Other edits
preserve the balance. Nodes don't share tokens: balanced across ten nodes,
`batch` can send 20,000 requests/s plus 4,000 initially.

### Tenant Controller budgets

Replicas of a [tenant Controller](../mortise/README.md#tenant-controllers)
share a script budget per API node. Round fractions down, with a minimum of one.

| Budget | All scripts in the tenant | One Controller |
| --- | --- | --- |
| Rate and burst | Half the tenant limit | A quarter of the tenant limit |
| Without a tenant rate | 1,000/s, burst 200 | 500/s, burst 100 |
| Watches | Half of `maxWatches`, up to 2,048 | A quarter, up to 512 |

A sharded watch can open 64 streams. A script rate refusal returns 429 before
spending a tenant token. Runtime leases use only the tenant budget.

## API limits

All cells on a node share [API slots and queues](src/api/fair.rs).

| Class | Flag | Default slots | Default per tenant |
| --- | --- | ---: | ---: |
| GET, HEAD, watch setup, transaction decode | `--max-requests-inflight` | 400 | 200 |
| Other methods, transactions with writes | `--max-mutating-requests-inflight` | 200 | 100 |

Each class queues up to 2,048 requests for at most 250 ms. Fleet requests get
the same default cap as a tenant. The platform can use all slots. Only unscoped
`system:masters` bypasses this check. A flag of `0` disables that class's
shared and default caps. Explicit tenant caps and other budgets still apply.

Transactions release their read slot before requesting a write slot. Watches
release theirs after setup. A [stream read](README.md#stream-records) with
`follow=true` holds a read slot for up to 10 seconds.

These budgets reject excess work immediately:

| In use per node | Shared | Per tenant or fleet |
| --- | ---: | ---: |
| Request bodies | 64 MiB | 32 MiB |
| Lists, index reads, stream pages and read-only transaction responses | 64 MiB | 32 MiB |
| Transaction items (reads + writes) | 8,000 | 4,000 |

Each body has a 30-second read deadline (408) and a 16 MiB limit (32 MiB for
a stream append). A transaction can contain up to 1,000 items. Oversize requests
return 413. A multi-group transaction keeps its item reservation through cleanup
even if the client disconnects.

Tenon counts request bytes until the handler finishes and response bytes until
the transport releases them. Stream reads reserve packed batches even with
`headersOnly`. Collection deletes charge the source list first. These budgets
measure payloads, not process memory.

For large HTTP/1.1 uploads, send `Expect: 100-continue` and wait before sending
the body. Otherwise a socket error can hide an early 429 when Tenon closes the
connection. Check state before retrying a write with an unknown outcome.

## Storage limits

All peers and cells share a pool of 1,024 forwarded reads per configured
storage core (`--cores`), with a floor of 4,096 and a ceiling of 16,384 per
receiving node. A full pool returns 429 immediately. A multi-key read uses
one slot here, but pays for every key at the core. Scans and writes have
separate pools.

Local and forwarded requests share these [per-core budgets](src/node/fair.rs):

| Class | Shared | Default per tenant | Minimum charge | Small requests per tenant |
| --- | ---: | ---: | ---: | ---: |
| Point or multi-key read | 64 MiB | 16 MiB | 8 KiB | 2,048 |
| Scan page | 32 MiB | 8 MiB | 32 KiB | 256 |
| Write or transaction step | 256 MiB | 64 MiB | 32 KiB | 2,048 |
| Transaction cleanup | 64 MiB | Shared | 16 KiB | 4,096 shared |

Tenon charges the larger of the minimum and estimated input size. Reads cost
key bytes plus 256 bytes per key. Scans count both bounds. Writes count the
key, identity, index changes and value tree. Transactions add 512 bytes per
item plus payloads and keys. The platform uses the shared limits. Cleanup has
its own pool, independent of `storagePercent`. Ordinary deletes count as writes.

When another request holds the tenant accounting lock, peers share a
512 KiB queue per core **within** the read budget. The core checks the tenant
limit before serving each read. A `deferred read` refusal means this queue
filled, so raising `storagePercent` won't help.

Each cell rotates between classes, then tenants. Reservations last until the
read result or write reply, including during quorum stalls. Compaction can
pause ordinary writes while reads, scans, cleanup and replication continue.
Each group reserves 64 of 4,096 pending write slots for cleanup. Scheduling
never reorders submitted replication entries.

## Lists and watches

After examining 16,384 rows or 8 MiB of live objects, a list can return a
continuation even if nothing matched. The last object can cross the byte
target. Each page takes a fresh turn. [Follow the cursor](../docs/api/requests.md#list-and-watch)
with the same scope and selectors until `metadata.continue` is empty.

After setup, the [watch hub](src/api/watch.rs) enforces separate limits:

| Resource | Shared | Per tenant |
| --- | ---: | ---: |
| Open streams | 16,384 per cell | 4,096 by default (`maxWatches`) |
| Concurrent catch-ups | 64 per cell | 16 |
| Concurrent peer group scans | 256 per process | 64 |
| Watch buffers | 512 MiB per cell | 128 MiB |

Each watch queues 1,024 batches. A lagging watch replays recent events or
scans revision indexes. Each subscriber pays for each frame plus 64 bytes
until the HTTP body releases it. Catch-up pages and retained keys share this
budget. If delivery stops, reconnect from the last **processed** revision.
On 410, relist only that stream.

## Diagnosing overload

Read the limit named in the 429 `Status`. Respect `Retry-After: 1` and spread
retries over time. For a [quota refusal](README.md#usage-and-overload) (403),
reduce usage or raise the quota.

As unscoped `system:masters`, compare `GET /tenon/admin/stats` samples from
the same process. For counters, subtract the first reading from the second.

- `admission_refused` counts rate limits (`rate`), watch limits (`watches`),
  full queues (`tenant_queue`, `shared_queue`) and waits over 250 ms (`expired`)
  across tenants and classes. Later 429s from response buffers, catch-up scans
  and storage don't appear here.
- `cells` shows `ready` and `stalled`, tenant and watch counts, `requests` and
  the revision `watermark`. `objects` and `storage_bytes` are null without a
  fresh usage report. `watch_lag_revisions` is the gap to the slowest active
  local watch shard with a watermark, or null if none has reported. It doesn't
  measure how fast clients consume events.
- For disk pressure, compare `disk_available_bytes` and `disk_reserve_bytes`.
  Check `disk_refused` for rejected work and `wal_sync` for sync latency.
- `peer_refused` counts peer budget refusals before storage admission. In
  `mesh`, check `handshake_full` (64 concurrent handshakes) and `dial_failures`
  (includes retries). `send_queue_full` and `send_bytes_full` count rejected
  batches at the per-peer limits of 16,384 entries and 64 MiB. `send_oversize`
  counts batches too large for an empty queue.
- `mesh.cell_full` counts frames dropped to avoid blocking other cells. Each
  coordinator buffers 1,024 frames per cell. Storage nodes allow two per group,
  clamped to 1,024–4,096 per cell. Replicas retry lost messages. Watches use
  watermarks to detect gaps and resubscribe.

## Checking fairness

From `tenon/`, build with `cargo build --release --locked`, then run:

```sh
python3 scripts/tenant_load.py --idle 10000 --mixed 6 --large 1 \
  --workers 12 --objects 5000 --seconds 30 --cells 3 --groups 12
```

[tenant_load.py](scripts/tenant_load.py) measures idle RSS and CPU, then runs
small GET/PATCH/LIST clients alone and alongside a busy tenant. Compare p99,
429s and `retained_qps` (loaded / baseline) in the busy cell and other cells.
Set pass criteria with `--min-retained` and `--max-p99-ms`. Vary `--inflight`
and `--page` separately.

These runs change only `large-0` between `noisy` and `tuned`:

```sh
# Raise the cap from two to four slots per class.
python3 scripts/tenant_load.py --quick --mixed 0 --large 1 --inflight 4 \
  --large-throughput '{"maxReadsInFlight":4,"maxWritesInFlight":4}'
# Compete for one slot per class at weights 2:1:1.
python3 scripts/tenant_load.py --quick --mixed 0 --large 3 --workers 4 --inflight 1 \
  --large-throughput '{"weight":2}'
```

Compare `qps`, `http_429_qps` and `p99_ms` per tenant. Load clients skip
backoff on 429 and exclude refusals from p99. To test a rate cap, use
`--seconds 10 --large-throughput '{"requestsPerSecond":100,"burst":20}'` in
the first run. Starting full allows about 102 successes/s over ten seconds.
