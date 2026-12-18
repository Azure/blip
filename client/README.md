# tenon-client

The Rust client talks to [Tenon](../tenon/README.md) over HTTPS. In `tenon.toml`:

```toml
servers = ["tenon.example.com:443"]
ca = "/etc/tenon/ca.crt"
cert = "/etc/widgets/client.crt"
key = "/etc/widgets/client.key"
```

For bearer auth, replace `cert` and `key` with `token` (value or path containing
`/`) or `token_command` (command and arguments as an array, token on stdout).
For tokens issued to Blip VMs, see [workload identity](IDENTITY.md).

## Conditional writes

Use `Api<Object>` for JSON or implement `Resource` for your type. Keys are
`(namespace, name)`. Leave the namespace empty for cluster-scoped objects.

```rust
use serde_json::json;
use tenon_client::{Api, Client, Config, Object};

let client = Client::new(&Config::load("tenon.toml")?)?;
let widgets = Api::<Object>::new(&client, "demo.tenon.io/v1", "widgets");
let key = ("demo".into(), "w1".into());
let mut tx = client.begin();
if tx.get(&widgets, &key).await?.is_some() {
    tx.patch(&widgets, &key, json!({"spec": {"size": 2}}))?;
}
tx.commit().await?;
```

Keep each [transaction](../docs/api/requests.md#transactions) on one client and
scope. Reads see live data, never buffered writes. Commit checks `get` results
(including absence) and indexed `list` results before applying writes together.
Read-only commits skip validation. On 409, reread and recompute.

### Retries

- **Unknown outcome:** after a disconnect or GOAWAY the client won't replay
  a possibly committed write. Check state before retrying.
- **429 or 503:** the client retries writes Tenon explicitly rejects with
  `Retry-After` (30-second budget). On 503 with zero delay it may switch nodes
  immediately, then backs off from 25 to 800 ms. GETs also back off on bare 503s.
- **Slow GET:** after 100 ms a bodyless, non-watch GET may race another server.
  The pool allows `max(2, connections - 1)` concurrent extra reads.
  `client.retry_stats().hedges` counts these separately.

### Frequently accessed keys

Across several nodes, try `affinity = true`. Named GET, PATCH, PUT and DELETE
requests use `Tenon-Affinity` hints to prefer an existing connection to the
leader for that scope and path. The client never dials a hint. Compare p99,
throughput and 429s: concentrating writes can hit a per-node cap.

## Fleet clients

`client.platform()` and `client.tenant(uid)` share the HTTP/2 pool. It refreshes
DNS every 30–44 seconds during traffic and retires `Tenon-Draining` connections.

- **Tenant:** use [tenant credentials](../tenon/README.md#direct-kubectl) or
  [delegation](../tenon/README.md#platform-access). Pass the raw UID. The client
  adds `/tenants/{uid}` even for `client.call`.
- **Cell:** with `aggregate` on `tenontenants`, use `client.cells().await?` and
  `client.cell(id)` to list or watch [managed resources](../tenon/README.md#managed-resources).
  `Watch::next_scoped()` returns the UID except on bookmarks. Keep a cursor per cell.
- **Fleet:** set `fleet = true` and build the workload `Api` with `client.workloads()`.
  `Informer::start` and `Controller::cached` watch the platform and all cells
  discovered at startup. `synced()` waits for all initial scans. Watches recover
  independently. There's no common revision, so `revision()` returns 0.

Pass fleet namespaces (`uid:namespace` or `:namespace` for the platform) unchanged
to `get`, `patch` and `delete`. For creates, transactions and custom calls, use
`client.workloads().resolve_namespace(ns)?` to get the scoped client and original
namespace. Keep inventory and elections on the platform.

## Stream records

With the client above and a [TenonStream](../docs/api/tenon.io/v1/TenonStream.md#example)
named `demo/events`, use the stream UID for both calls:

```rust
use tenon_client::{Key, stream::{Append, Read, Record}};

let streams = Api::<Object>::new(&client, "tenon.io/v1", "tenonstreams");
let key: Key = ("demo".into(), "events".into());
let uid = streams.get(&key.0, &key.1).await?.metadata.uid;
let batch = Append {
    uid: uid.clone(),
    producer: Some("worker".into()),
    sequence: Some(1),
    records: vec![Record { payload: b"hello".to_vec(), ..Default::default() }],
    ..Default::default()
};
let receipt = streams.append(&key, &batch).await?;
let page = streams.records(&key, &Read { uid, ..Default::default() }).await?;
```

`receipt.first..=receipt.last` covers the batch. Give each batch a unique
`(producer, sequence)`. An [exact retry](../docs/api/tenon.io/v1/TenonStream.md#append)
returns the same receipt only while Tenon retains the batch.

After processing a page, resume with `after: page.next`. Use `headers_only: true`
to skip payloads or `follow: true` to wait up to 10 seconds per call. Stop when
`page.sealed && page.next == page.latest`. On 410, resume at `earliest - 1`
from `error.details["earliest"]` only if you can skip missing records.

## Controllers

`Controller::new(&widgets)` queues changed keys in one scope. Read current
state, handle missing objects and buffer writes in the callback's transaction.
It commits on success and retries on error. Use deterministic names for replay.

To [share work](tests/e2e.rs), install [Keepalive](../tenon/deploy/keepalive.yaml)
on the platform and in participating tenants. Use one `Election` per process,
distinct members, the same group and `.distributed(&election, "widgets")`.

Each shard checkpoints up to 4,096 pending keys. For larger queues, the next
holder relists live objects and replays omitted deletes from watch history.
If explicit queue requests alone exceed the limit, it uses the last complete
checkpoint and may repeat work. Save work in Tenon if it must survive a
restart or expired history.

For [external work](../blip/src/controller.rs), use `Controller::cached` and wait
for caches to sync. Call `finalizer` first: wait on `Pending`, act on `Live`,
and on `Deleting` finish cleanup before `remove_finalizer`.

For [reverse lookups](../blip/src/dependencies.rs), pass an empty `Index` to
`Controller::indexed`. The informer publishes objects and index entries together,
including when a cell finishes relisting. Use `lookup` to copy out keys or shared
objects before doing I/O or querying another cache. Use `values` for a full scan.

Run `cargo test --locked` for unit tests. `make e2e` builds Tenon or uses the
binary at `TENON_BIN`.
