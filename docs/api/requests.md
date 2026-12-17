# Making requests

[API reference](README.md) · [Object metadata](#object-metadata) · [Tenants and cells](#tenants-and-cells) · [List and watch](#list-and-watch) · [Transactions](#transactions) · [Stream records](tenon.io/v1/TenonStream.md#records) · [Other endpoints](#other-endpoints)

Use a kubeconfig for your [local node](../../tenon/README.md#run-a-local-node)
or [tenant](../../tenon/README.md#direct-kubectl). Check which APIs are installed
before copying a manifest from the reference. For example, with a
[customer kubeconfig](../../blip/deploy/fabric.md#customer-kubeconfig), save the
[Sandbox example](compute.tenon.io/v1alpha1/Sandbox.md#example) as `dev.yaml`
and set its image and class to ones your tenant can use.

```sh
kubectl api-resources
kubectl explain sandbox.spec
kubectl create --dry-run=server --validate=strict -f dev.yaml
kubectl create -f dev.yaml
kubectl get sandbox dev -n default -w
```

The watch shows phase, address, reason and message. `Ready` confirms the VM,
disks and IP; check guest services separately. If a previously Ready Sandbox
reports `PlacementLost`, contact an operator **before** deleting it. See
[Sandbox recovery](../../blip/SCHEDULING.md#sandbox-lifecycle-and-recovery).

Each resource page gives two HTTPS paths relative to your server URL. Use the
**collection** to address a set of objects and the **object** path for one name.
For example, `kubectl get --raw /apis/compute.tenon.io/v1alpha1/namespaces/default/sandboxes/dev`
returns the same Sandbox as JSON. For HTTP clients, send JSON with
`Content-Type: application/json`. Resource requests also support CBOR.

| Method and path | What to send or expect |
| --- | --- |
| `GET` collection | A list with `items` and `metadata`. Add `?watch=true` to stream changes. |
| `POST` collection | The object to create. The response includes its assigned UID and version. |
| `GET` object | The current object, including any reported `status`. |
| `PUT` object | A full replacement with the current `metadata.resourceVersion`. On `409 Conflict`, reread, reconcile changes and retry. |
| `PATCH` object | A merge patch (`application/merge-patch+json`) or JSON Patch operations (`application/json-patch+json`). |
| `DELETE` object | Optionally send `preconditions.uid` or `preconditions.resourceVersion` to avoid deleting a replacement or a newer version. |
| `DELETE` collection | Use selectors to restrict the set. If it spans multiple pages, specify `limit` and follow `continue`. Each delete checks the selected UID and version. A change or replacement returns `409`. Other deletes may already have succeeded; relist before retrying. |

Add `?dryRun=All` to a resource write to validate it without saving it. Permission
checks still apply. A successful write records the request; a controller may
need time to make the requested change. Check `status` for progress.

For creates, updates and patches of resources with a schema, add
`fieldValidation=Strict` to reject fields the server would otherwise discard.
For example, `?dryRun=All&fieldValidation=Strict` reports a misspelled
`spec.saev` instead of silently dropping the requested checkpoint name.

## Object metadata

Set `apiVersion` and `kind` as shown on the resource page. Put the following
fields under `metadata`. For most resources, `spec` describes what you want
and `status` describes what the controller has observed.

| Field | Meaning |
| --- | --- |
| `name` | Identifies the object within its resource and scope. A name can be reused after deletion. |
| `generateName` | On create, omit `name` and supply a prefix to have Tenon add five random characters. |
| `namespace` | For namespaced resources, use an existing [TenonNamespace](tenon.io/v1/TenonNamespace.md) matching the URL. Omit for cluster resources. |
| `labels` | String pairs for selection and placement. Quote values such as `"true"`. On TRD objects, Tenon assigns an immutable `tenon.io/shard` label from `0` to `63` if omitted. |
| `annotations` | String pairs for extra information used by clients and controllers. |
| `ownerReferences` | Array of references with `apiVersion`, `kind`, `name` and `uid` of each owner. |
| `finalizers` | Array of names. A controller removes its name after cleanup. Deletion waits for the last finalizer. |
| `uid` | Server-assigned identity for this lifetime of the object. Use it to distinguish objects that reused a name. |
| `resourceVersion` | Server-assigned string for concurrency checks and watch cursors. Copy it unchanged. |
| `generation` | Server-assigned revision of desired state. Changes outside `metadata` and `status` advance it, as does beginning deletion with finalizers. Status-only writes change `resourceVersion`, not `generation`. |
| `creationTimestamp`, `deletionTimestamp` | Server times for creation and the start of deletion. An object can still exist while cleanup runs. |

## Tenants and cells

A [TenonTenant](tenon.io/v1/TenonTenant.md) has its own namespaces, definitions
and permissions. **Cluster** scope means the whole current tenant or platform.
It does not span tenants. A **cell** groups tenants that share a revision sequence.

- **Tenant clients:** use the assigned server URL, including `/tenants/{uid}`
  for direct access. Use the tenant's UID, not its name. Kubernetes clients
  with an aggregated API use their Kubernetes server.
- **Platform clients:** requests default to the platform. With `use` on the
  tenant UID and the necessary platform grants, select one tenant with either
  `Tenon-Scope: tenant/{uid}` or the `/tenants/{uid}` URL prefix. Use only one.
- **Fleet clients:** `GET /tenon/cells` returns `cells` for callers with
  `aggregate`. Use `Tenon-Scope: cell/{number}` to list or watch managed
  tenant objects. Items contain `tenantUID` and `object`; events also carry
  `type`. List the platform separately. If `Tenon-Membership` changes between
  pages or on reconnect, relist the cell.

The platform installs [managed definitions](../../tenon/README.md#managed-resources)
in each participating tenant. `platformOnly` blocks tenant access to instances.
`createOnly` limits tenant permissions to create, get, list, watch and individual
delete. Omit `status`, `metadata.finalizers` and `metadata.ownerReferences` on
tenant creates. These limits apply even to wildcard grants.

## List and watch

1. `GET` the collection. Omit `namespaces/{namespace}/` to list across namespaces.
   Filter with `labelSelector` (for example `app=web`) or `fieldSelector`
   (`metadata.name` or `metadata.namespace`). URL-encode selector values.
   Lists and collection deletes can also filter on indexed fields.
2. Save the **first** page's `metadata.resourceVersion`. If `metadata.continue`
   is set, send it back as `continue` with the same scope and selectors, even
   when `items` is empty. Use `limit` to bound page size. Pages are not a frozen
   snapshot; the first version is where to start watching.
3. `GET` the same collection with `watch=true&resourceVersion={version}`.
   Process `ADDED`, `MODIFIED` and `DELETED` events. Each has a `type` and
   `object`. With `allowWatchBookmarks=true`, a `BOOKMARK` can advance the
   cursor without changing an object.
4. Resume each stream from its last processed version. On `410 Gone` or an
   expired watch reported in an `ERROR` event, discard that cursor and relist.

To start with current objects in the watch itself, use
`watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true`.
Specify `resourceVersion` to require a view at least that recent. The stream
still includes older matching objects. It ends the initial set with a bookmark,
or reports an `ERROR` event with code `504` if it cannot reach the requested
version. See also the [Rust client](../../client/README.md).

## Transactions

`POST /apis/tenon.io/v1/transactions` accepts up to 1,000 `reads` and `writes`
combined in a body of up to 16 MiB. Use one scope for the whole request.
Tenon checks permissions per item. Transactions do not support `dryRun`.

Even a small request can return `413` if the changes exceed the 48 MiB budget
for one replication log entry. For example, deleting five 10 MiB objects in
one group requires their previous contents for watch delivery. Split the work
into smaller transactions only if each batch can safely commit on its own.

For example, read a VM by name and find all VMs on the same host using the
[`node` index](compute.tenon.io/v1alpha1/VirtualMachine.md#indexes):

```json
{
  "reads": [
    {"apiVersion": "compute.tenon.io/v1alpha1", "resource": "virtualmachines",
     "namespace": "apps", "name": "web"},
    {"apiVersion": "compute.tenon.io/v1alpha1", "resource": "virtualmachines",
     "namespace": "apps", "index": "node", "values": ["host-a"]}
  ]
}
```

With reads alone, `TransactionResult.reads` follows request order. A named
read returns `object` and `resourceVersion`, or just `resourceVersion: "0"` if
absent. An index read takes one value per field in index order. It returns
`items` and the index value's `resourceVersion`. If it returns `continue`, pass
both `continue` and that version on the next read. Restart on `409`.

With writes, **reads become conditions**. Include the returned `resourceVersion`
in each read item. Use `"0"` to require absence. If a condition fails, Tenon
returns `409` and commits none of the writes. Otherwise `writes[].object`
contains the results in order. Each write uses `apiVersion`, the plural
`resource`, `namespace` when namespaced, and these fields:

| `verb` | Fields |
| --- | --- |
| `create` | `object` to create |
| `update` | `object` with its current `metadata.resourceVersion` |
| `patch` | `name` and a JSON merge `patch` |
| `delete` | `name` and optional `preconditions` |

Delegated transactions in cell 0 may set `platform: true` on a read to consult
platform inventory. All writes stay in the selected tenant. See the
[conditional write examples](../../client/README.md#conditional-writes).

## Other endpoints

### Compute subresources

Append the following paths to `/apis/compute.tenon.io/v1alpha1/namespaces/{namespace}`.
Agent calls require the [extension routes](../../blip/deploy/agents.md#routes).

| Request | Use |
| --- | --- |
| `POST /sandboxes/{name}/steer` | Once `status.control.ready` is true, send the Sandbox `uid`, current control `revision` and exactly one of `prompt` (text), `cancel` (turn number) or `answer` (`request` and `option`). An optional unique `id` identifies the instruction. Success returns the ID and next revision. Retry an uncertain request with the same body. |
| `GET /transcripts/{sandboxUID}/events` | Read newline-delimited JSON. To resume, use `?after=120&follow=true` with the last complete `seq` in place of `120`. See [history and recovery](../../blip/deploy/agents.md#history-and-recovery). |
| `POST /virtualmachines/{name}/token` | When the [workload issuer](../../tenon/README.md#workload-tokens) is configured, the assigned host sends the running VM's `uid` and a nonblank `audience` (up to 512 bytes). Requires platform `create` on `virtualmachines/token`. Returns `token` and `expirationTimestamp`. |

### Discovery and operations

| Request | Result |
| --- | --- |
| `GET /apis`, `/apis/{group}`, `/apis/{group}/{version}` | Available groups, versions and resources in the current scope, including configured [extensions](../../tenon/README.md#extension-subresources). |
| `GET /version`, `/api`, `/api/v1` | Kubernetes compatibility and discovery information. |
| `GET /openapi/v3`, `/openapi/v3/apis/{group}/{version}` | Index and per-version schemas for the current scope, used by `kubectl explain` and validation discovery. `/openapi/v2` serves the combined Swagger document. |
| `GET /api/v1/namespaces`, `/api/v1/namespaces/{name}` | Read-only Kubernetes view of Tenon namespaces. Use `tenonnamespaces` for writes. |
| `GET /.well-known/openid-configuration`, `/openid/v1/jwks` | Issuer metadata and public keys for [workload identity](../../client/IDENTITY.md), when configured. |
| `GET /healthz`, `/livez`, `/readyz` | Health and liveness return `ok`. Readiness returns `503` until serving and during shutdown. |
| `GET /tenon/usage` | With `Tenon-Scope: tenant/{uid}`, returns `objects` and `bytes`. See [quotas and overload responses](../../tenon/README.md#usage-and-overload). |
| `GET /tenon/admin/maintenance` | Requires `get` on `tenon.io` resource `maintenance`. Returns `ready`; administrators also see the blocker and state. See [maintenance](../../tenon/README.md#planned-storage-maintenance). |
| `GET /tenon/admin/stats` | Per-process counters for `system:masters`. |
| `GET /tenon/admin/nodes?cell=0` | Coordinator state for one cell (default 0), for `system:masters`. |
| `POST /tenon/admin/nodes?cell=0` | For `system:masters`: `Add` and `Remove` change membership across all cells. `Split` and `Ranges` change only the selected cell. See [replica placement](../../tenon/README.md#replica-placement). |
