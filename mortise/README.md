# Mortise

Mortise runs Lua 5.4 scripts stored in Tenon as
[Controllers](../docs/api/mortise.tenon.io/v1alpha1/Controller.md). You name the
resources to watch and write `reconcile(k)` to bring one key up to date.

[Run a tenant Controller](#tenant-controllers) · [Read a stream](#reading-tenonstream-records) ·
[Steer an agent](#steering-a-sandbox-agent) · [Run Mortise](#running)

## Writing a controller

The first watch in `spec.watches` is the **primary**. Changes queue its key:
`namespace/name` for a namespaced object, `name` otherwise. Mortise combines
duplicate keys. Read the object again, even after a delete: it may be gone
or the name may already belong to a new UID.

Here the [primary watch](controllers/sets.yaml.in) is `sets`. When a Piece
changes, queue its Set and count the Pieces by their indexed owner label:

```lua
function changed(watch, meta)
  if watch == "pieces" then
    local owner = (meta.labels or {})["smoke.tenon.io/set"]
    if owner then queue(owner) end
  end
end

function reconcile(k)
  local set, pieces = reads({"get", "sets", k}, {"list", "pieces", "set", k})
  if not set or (set.status or {}).pieces == #pieces then return end
  patch("sets", k, {status = {pieces = #pieces}})
end
```

- `changed(watch, meta, exists)` runs synchronously for each active watch.
  `exists` is `true` for a live entry (check `meta.deletionTimestamp` for
  pending deletion), `false` for a delete and `nil` for a resync that may
  be older than the watch. Scripts can omit this last argument. Use
  `queue(k)` for one key or `resync()` for all matching primaries in this
  shard. Do reads and writes in `reconcile`.
- `get("sets", k)` returns an object or `nil`. `list("pieces", "set", k)`
  returns an array. `reads(...)` batches them and returns results in order.
  `key(obj)` builds a key from an object or its metadata.
- `create(watch, obj)`, `patch(watch, k, fields)` and `delete(watch, k)`
  buffer writes. Reads see only stored values. Use `null` to remove a field
  in a merge patch. Give new objects [stable names](controllers/sets.lua) so
  retries find them again.
- `queue(k, 5)` asks for another run in five seconds. An event can wake the
  key sooner. A `passive: true` secondary is read-only and sends no events;
  omit event filters and schedule a check if you need to notice changes.

### What happens on retry

When `reconcile` returns, Tenon commits the writes together if the objects
and index results you read still match, including missing objects. Use
`expect(watch, k, resourceVersion)` to check a version you already have.

A **409** reruns the key. `reads({"peek", "list", "pieces", "set", k})`
skips the index check at commit but can still conflict between pages.
On a busy index, refresh changed keys with `get`.

Reads yield to other keys and `changed`. Recheck cached assumptions when a
read returns. A failed read or Lua error stops the run before commit. Mortise
backs off and retries, but Lua table changes survive. A lost commit reply
also triggers a retry, even if the writes succeeded.

## Tenant Controllers

Each replica runs in its own VM in the [execution pool](../blip/deploy/fabric.md#mortise-execution-pool).
All replicas share the tenant-local User **`controller:<UID>`**. The script
starts with no data permissions, including on its watches.

With a tenant admin kubeconfig, create the Controller first, then bind its
UID. This one adds a `done` annotation to each Tenon namespace:

```sh
kubectl create -f - <<'EOF'
apiVersion: mortise.tenon.io/v1alpha1
kind: Controller
metadata: {name: mark}
spec:
  watches:
  - {name: spaces, apiVersion: tenon.io/v1, resource: tenonnamespaces, scope: all}
  script: |
    function reconcile(k)
      local ns = get("spaces", k)
      if ns and not (ns.metadata.annotations or {}).done then
        patch("spaces", k, {metadata = {annotations = {done = "yes"}}})
      end
    end
EOF
id=$(kubectl get controller mark -o jsonpath='{.metadata.uid}')
kubectl create -f - <<EOF
apiVersion: tenon.io/v1
kind: TenonRole
metadata: {name: mark}
rules:
- {apiGroups: [tenon.io], resources: [tenonnamespaces], verbs: [get, list, watch, patch]}
---
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: mark}
roleRef: {name: mark}
subjects: [{kind: User, name: 'controller:$id'}]
EOF
kubectl get controller mark -o yaml
kubectl get tenonnamespaces -w -o custom-columns=NAME:.metadata.name,DONE:.metadata.annotations.done
```

Watch for `yes` in the `DONE` column. If nothing happens, check `status.phase`
and `status.message`, then compare `readyReplicas` with `desiredReplicas`.

- **403:** compare the binding with `status.identity`. Tenon checks the verb,
  resource and namespace for each [transaction item](../docs/api/requests.md#transactions).
  Fix the grant and the script will retry.
- **429:** check the [request and watch budgets](../tenon/SCHEDULING.md#tenant-controller-budgets)
  shared by the replicas.
- **Bad script:** tenant Controllers are immutable. Delete the Controller and
  old binding, recreate the Controller and bind the new UID.

Each guest supports eight tenant-local watches, eight concurrent reconciles,
16 MiB of Lua memory, 200 ms per callback or resume and 2 MiB per transaction.
The runtime has a separate credential to fetch its Controller and maintain
Keepalives. Allow quota for one member per replica plus one checkpoint per shard.

## Shards

Replicas split 64 shards using Keepalive leases. For short bursts, set
`spec.minReplicas` on a tenant Controller to keep more than one guest warm.
The tenant quota and platform limits still apply. By default a watch follows
its shard and new objects inherit the current `tenon.io/shard` label. Keep
related objects together. `namespace` and `selector` filter events and
resyncs. They don't restrict `get` or `list`; use roles for that.

- `scope: all` on the primary puts all watches on one holder. Use it for
  unsharded resources like Tenon namespaces. `spec.homeShard` picks the lease
  (0–63) at creation; otherwise the instance name picks it.
- `scope: all` on a secondary shares a resource across shards. Each shard
  gets `changed`, so a settings change can trigger `resync()` on each one.

On handoff the next holder resumes watch cursors, pending keys and timers
from the shard checkpoint. A new spec or missing checkpoint starts with
current objects. An expired cursor forces a fresh scan; losing a secondary's
history can also resync the primaries. Clear Lua caches in `reset()`.

Checkpoints hold [up to 4,096 pending keys per shard](../client/README.md#controllers).
A scan can't recover a deleted object or a timer you kept only in memory.
Store deadlines on the object and use a [finalizer](../blip/controllers/vm-pools.lua)
when cleanup must finish before deletion.

## Reading TenonStream records

Mortise tracks watch cursors. **Your script tracks its position in a stream.**
Grant `get` on `tenonstreams` and `tenonstreams/records` and add this watch:

```yaml
- {name: streams, apiVersion: tenon.io/v1, resource: tenonstreams, passive: true}
```

This job counts errors in a stream in its namespace. `spec.stream` pins the
name and UID. Save the count and `page.next` together so a retry can't count
the same page twice.

```lua
function reconcile(k)
  local job = get("jobs", k)
  if not job or job.metadata.deletionTimestamp then return end
  local ref, s = job.spec.stream, job.status or {}
  if s.phase then return end  -- Done or Failed
  local stream = job.metadata.namespace .. "/" .. ref.name
  local page = reads({"stream", "streams", stream, {
    uid = ref.uid, after = s.cursor or 0, headersOnly = true
  }})
  if page.code == 410 then
    return patch("jobs", k, {status = {phase = "Failed", reason = "HistoryLost"}})
  end
  local errors = s.errors or 0
  for _, r in ipairs(page.records) do
    if (r.headers or {}).type == "error" then errors = errors + 1 end
  end
  local status = {cursor = page.next, errors = errors}
  if page.next < page.latest then queue(k)
  elseif page.sealed then status.phase = "Done"
  else queue(k, 1) end
  if #page.records > 0 or status.phase then patch("jobs", k, {status = status}) end
end
```

- `after` is exclusive. Drain pages while `next < latest`, even if `sealed`.
  At an open tail, poll later. Appends don't invalidate this transaction:
  it checks the stream object's version, not the tail.
- **410** has no `next`. If `earliest` is present, records expired. Resume
  at `after = earliest - 1` only if you can accept the gap. Otherwise rebuild
  or fail the job. A missing, deleting or replaced stream also returns 410.
  Never carry a cursor over to a new UID.
- `reads` takes one stream per call, without `peek`. Each
  [record](../docs/api/tenon.io/v1/TenonStream.md#records) has a position,
  timestamp in Unix milliseconds, optional headers and a binary `payload`
  string (empty with `headersOnly = true`).
- **413:** the first record won't fit. Try headers only or raise `maxBytes`.
  `limit` and `maxBytes` default to their caps: 100 records and 256 KiB.
  A `serve: true` handler can read one record up to 17 MiB with `limit = 1`
  and payloads enabled.

## Steering a Sandbox agent

`steer` sends a [Blip instruction](../blip/deploy/agents.md#start-and-steer)
immediately. A later patch can fail even if the agent has started working.
**Save the instruction and return.** Submit it on the next run, once per
ordinary `reconcile`, before any buffered writes or `expect` calls.

Declare a local `compute.tenon.io/v1alpha1` `sandboxes` watch named `boxes`
(`passive: true` works). Grant `get` on `sandboxes` and `create` on
`sandboxes/steer` for `reviewer` in `default`. Here the job pins its UID:

```lua
-- In reconcile, after loading the job and checking its deadline:
local s = job.status or {}
if s.receipt or s.phase then return end
local target = "default/reviewer"
if not s.intent then
  local box = get("boxes", target)
  if not box or box.metadata.uid ~= job.spec.uid or box.metadata.deletionTimestamp then
    return patch("jobs", k, {status = {phase = "Failed", reason = "SandboxGone"}})
  end
  local control = (box.status or {}).control or {}
  if not control.ready then return queue(k, 1) end
  local intent = {uid = job.spec.uid, revision = control.revision,
                  id = job.metadata.uid .. "/draft", prompt = "Summarize the README."}
  return patch("jobs", k, {status = {intent = intent}})
end
local receipt, code, message = steer("boxes", target, s.intent)
if receipt then return patch("jobs", k, {status = {receipt = receipt}}) end
if code == 408 or code == 429 or code >= 500 then return queue(k, 2) end
patch("jobs", k, {status = {phase = "Failed", reason = message}})
```

Use a unique `id` (1–128 bytes) and exactly one `prompt` (up to 32 KiB),
`cancel = turn` or `answer = {request = request.id, option = option.optionId}`.
Invalid arguments raise a Lua error. Other failures return `nil, code, message`.

- **Lost reply, 502 or 503:** retry the **same body** within a deadline.
  Only the last 16 receipts are kept. Timing out doesn't cancel a turn.
- **409:** inspect the Sandbox and transcript. Changing the UID, revision or
  ID to force a retry can start a second turn.
- **Receipt:** the instruction was accepted at the input revision plus one.
  For the result, `get` the Transcript named for the Sandbox UID. Pin its
  `status.streamRef` and [read headers](#reading-tenonstream-records) until
  `type == "complete"` and both `id` and `revision` match the prompt receipt.
  Answers and cancellations get separate receipts. Save the result and cursor
  together. Check for `interrupted`, `truncated` or a sealed tail with no match.

### Try two turns

[review.lua](examples/review.lua) asks for onboarding tips, then asks the same
agent to check them. Use a tenant admin kubeconfig with [agent routes](../blip/deploy/agents.md#routes)
enabled. Create a fresh `default/reviewer` with a workspace and leave it at
revision 0. Only trusted users should write AgentReviews: the script acts on
instructions saved in their status.

From `mortise/`, install the [definition, role and Controller](examples/review.yaml.in),
bind the Controller UID and start the job:

```sh
uid=$(kubectl -n default get sandbox reviewer -o jsonpath='{.metadata.uid}')
{
  sed "s/SANDBOX_UID/$uid/g" examples/review.yaml.in
  sed '/./s/^/    /' examples/review.lua
} | kubectl create -f -
id=$(kubectl get controller review -o jsonpath='{.metadata.uid}')
kubectl create -f - <<EOF
apiVersion: tenon.io/v1
kind: TenonRoleBinding
metadata: {name: review}
roleRef: {name: review}
subjects: [{kind: User, name: 'controller:$id'}]
---
apiVersion: example.org/v1
kind: AgentReview
metadata: {name: tips, namespace: default}
spec: {uid: '$uid'}
EOF
kubectl -n default get agentreview tips -o yaml -w
```

Look for `status.review.completion.result` on `Done` or `status.reason` on
`Failed`. The job has a ten-minute deadline and never approves requests.

## Running

Follow the [local Tenon example](../tenon/README.md#run-a-local-node) to run
Mortise with the [Controller definition](deploy/trd.yaml), [Keepalive](../tenon/deploy/keepalive.yaml)
and [service role](deploy/rbac.yaml). Give each replica a unique `--name`.
Platform scripts share the service's permissions. Grant the `mortise` group
the verbs each script uses and restrict platform Controller edits to admins.
Check `status.errors` for failures by shard or `tenantUID/shard`.

Set `fleet = true` in every platform replica's [client config](../client/README.md)
to discover tenants, install their managed Controller and Keepalive APIs and
run cross-cell scripts. For tenant-authored scripts, set up the
[execution pool](../blip/deploy/fabric.md#mortise-execution-pool) once.

The [replica manager](controllers/replicas.lua) keeps `spec.minReplicas` guests
warm (one by default), subject to tenant quota. It adds guests for busy shards
unless the controller reports errors or throttling.
A `scope: all` primary stays on one guest. Check the platform stream
`default/mortise-scaling` for [scaling decisions](controllers/lib/scale.lua).

### Per-tenant instances

To run a platform script independently in each matching tenant, add
`perTenant: true` and a `tenantSelector` to its spec. The platform instance
still runs. All labels must match; an empty selector selects no tenants.
Each instance has its own Lua state, work queue and transactions.

Use `platform: true` on a read-only secondary for platform inventory. That
limits tenant instances to cell 0 so tenant writes can check platform reads.
For managed, tenant-local watches with an `all` primary, `cellReplay: true`
shares feeds within a cell while keeping separate checkpoints. See
[VM pools](../blip/controllers/vm-pools.yaml.in).

## Cross-cell controllers

Use `spec.fleet: true` and `scope: all` on the first watch for one elected
script across cells, like the [Blip scheduler](../blip/controllers/scheduler.lua).
This changes the Lua API:

- `init()` runs before watches start. Read `spec.settings` as `settings`.
  If `init` returns a string, implement `generation()`; a change rebuilds the state.
- `changed(watch, cell, tenantUID, object, deleted)` runs synchronously.
  Queue your own keys with `queue(k[, seconds])`.
- In `reconcile`, `begin(tenantUID)` opens one transaction. Use `begin("")`
  for the platform. Call `tx:get`, `tx:list`, `tx:expect`, `tx:create`,
  `tx:patch` and `tx:delete` with the ordinary arguments. `tx:reads` takes
  `{watch, key}` pairs and at most one stream item. `tx:commit()` returns
  `true` or `false, code` and consumes the transaction. Record intent before
  crossing tenants: each commit stands on its own.
- A failed object read raises an error. After `pcall`, `request_status(err)`
  returns its HTTP code and reason, or `nil, nil` for a non-request error.
  Only `403, "TenantGone"` confirms a missing tenant registration. Retry an
  ambiguous failure rather than retiring resources based on its message.
- `append(tenantUID, watch, key, batch)` is a separate write. Use a passive
  stream watch and `create` on `tenonstreams/records`. Pass `uid`, `records`
  with raw string payloads and [retry fields](../docs/api/tenon.io/v1/TenonStream.md#append).
  It returns `{first, last}` or `nil, code, message`.

To split a feed, use `partition: uid` or a trusted hash label and check
ownership in Lua: missing or invalid hashes are broadcast. See
[scheduler shards](../blip/SCHEDULING.md#scheduler-shards).

### Recovering a feed

`lifecycle(watch, cell, phase)` reports `disconnected`, then `resume` for
catch-up or `reset` for a full scan, followed by `ready`. Wait for `ready`
before using restored inventory. Only a **completed full scan** tells you
that unseen objects disappeared. An expired cursor or membership change
requires a new scan of that feed.

Implement `restore(k, value)` and call `persist(k, value)` to checkpoint
compact JSON rows (`nil` removes a row). Mortise checkpoints applied cell
cursors, changed rows and changes to pending keys in a platform TenonStream.
Timers use absolute deadlines; interrupted work is due immediately. Only the
last chunk publishes a checkpoint. Periodic full snapshots bound replay. If
a snapshot exceeds 96 MiB, Mortise keeps the last complete checkpoint.

On handoff, `restore` runs in key order after `init`. A changed Controller
UID, spec, generation or cell set starts fresh. The v2 reader accepts v1
snapshots and can continue from them without rewriting the queue. Rolling
back to a v1 binary after a v2 checkpoint causes a fresh scan. Work can
repeat after any handoff.

### HTTP handlers

With `spec.serve: true`, every replica with `--extensions FILE` runs
`request(req)` and checkpoints by process name. Expect concurrent writers.
Return a status and body, or stream with `req:start(status, contentType)`
and `req:send(bytes)`. For long polls, call `subscribe(uid)` before reading,
then reread after the returned wait function wakes or times out. See
[agent control](../blip/controllers/agent-control.lua).

On the worker listener, `hosts` maps each peer name to either a `pin` (the
SHA-256 hex digest of the leaf certificate) or a `uri` (the exact URI SAN of
a certificate signed by the configured worker CA). URI matching requires a
single URI and lets a replacement worker generate a fresh key. See the
[Azure deployment](../deploy/azure/README.md#bootstrap-and-controller).
