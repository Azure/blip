# Joinery on Azure

Three Tenon seeds in separate zones run the coordinators, storage, API,
global Mortise and Azure executors. You can add storage nodes, Mortise
workers and Blip hosts independently. Tenant controllers run in Blip VMs.

For platform metrics, see [Managed Prometheus and Grafana](../../observability/README.md).
It covers new fleets and enrollment after a release.

## Deploy from the repo root

On Linux amd64, sign in with the Azure CLI and install `uv`, Python 3.11+,
Rust, a C toolchain, OpenSSL 3, kubectl, curl, xz, Docker, cpio and zstd.
Copy [`.deploy.env.example`](../../.deploy.env.example) to `.deploy.env` once.
Set the tenant and subscription UUIDs, region, dedicated resource group, unique
vault name and allowed IPv4 CIDR. Review the VM counts and sizes before running:

```sh
make deploy
```

The root `.deploy.env` is ignored by Git. Use literal `KEY=value` lines without
quotes or shell expansion. Blank lines and whole-line `#` comments are allowed.
Keys correspond to `up` flags in uppercase with underscores; use `true` or
`false` for `CREATE_GROUP` and `DEFER_GRANTS`, and comma-separated CIDRs or IDs
for `ALLOWED_CIDR` and `ADMIN`. The build supplies the kernel, initramfs,
hypervisor and `--skip-build` automatically. Keep credentials out of this file.

`make deploy` prepares the local Python environment and runs `tenon-azure deploy`.
On a fresh target it builds the release and guest assets, then bootstraps the
cluster. On interruption, rerun with the same file and artifacts. When the
tagged vault already contains the cluster connection, it refreshes the admin
kubeconfig and reports live state. Changing the file does not resize an existing
pool or roll out a new binary. See [manage pools](#manage-pools), [autoscaling](#autoscaling) and
[roll out a release](#roll-out-a-release) for those operations.

The final check waits for the pools and control plane to be Ready, then shows
the requested, ready and updated VM counts. Use `make deploy WAIT=45m` to change
the default 30-minute wait or `make deploy WAIT=` for an immediate report.

## Manual bootstrap

Use a dedicated resource group in a region with three zones. Pick a unique
Key Vault name. Without hyphens it must also be a free storage account name.
The caller needs permission to create resources and assign roles in the group.
For externally managed roles, see [grants](#grants).

Run from the repo root on Linux amd64 with Rust, Azure CLI, OpenSSL 3,
kubectl and Python 3.11+ with `asn1crypto`, `cryptography` and `PyYAML`.
For Blip, add Docker, cpio, Cloud Hypervisor and a [guest kernel](../../blip).
Set `MODULES` to the guest kernel's module directory if it differs from
`/lib/modules/$(uname -r)`. The deployer builds the initramfs. Use a VM size that
supports nested KVM. Replace the example CIDR with your public egress IP.

```sh
az account set --subscription "$SUBSCRIPTION"
tool=deploy/azure/tenon-azure
vault=joinery-example
rg=joinery-test
blip/deploy/agent/build.sh joinery:base
KUBECONFIG=$($tool up -g "$rg" --vault "$vault" --location canadacentral \
  --allowed-cidr 203.0.113.42/32 --cells 4 --mortise-replicas 1 \
  --blip-replicas 3 --blip-capacity 6 --blip-size Standard_D8ds_v6 \
  --guest-kernel "$KERNEL" --base-image joinery:base)
export KUBECONFIG
kubectl get azurevmpools,azurevms,azureoperations
```

Repeat `--allowed-cidr` for other operators and Kubernetes API servers.
Only TCP 6443 is public. Omit the Blip and guest flags for a storage-only
deployment. `--cells` fixes the number of cells at creation. `--groups`
defaults to 24. Bootstrap uploads private, digest-pinned binaries and root
images and enrolls the isolated `mortise-system` pool. VM provisioning
continues after `up` returns.

Size `--groups` for the busiest tenant. It's the **total across all cells**.
For example, `--cells 16 --groups 1152` starts each cell with 72 groups,
enough for two leaders per storage node on 36 nodes. The default automatic
split target of eight groups per node is also fleet-wide. Check the
[per-node request limits](../../tenon/SCHEDULING.md#setting-a-tenants-throughput)
before adding storage for a busy tenant.

If interrupted, repeat `up` with the same inputs. Keep the pending file in
`~/.local/state/tenon-azure` private: it contains bootstrap credentials and
the workload signing key. `up` removes it on success.

### Repeatable workstation setup

For a Linux amd64 workstation with `uv`, Rust, a C toolchain, curl, Docker,
cpio, zstd and the Azure CLI and kubectl prerequisites above, run from the repo root:

```sh
make -C deploy/azure venv build guest-assets
blip/deploy/agent/build.sh joinery:base
export PATH="$PWD/deploy/azure/.local/venv/bin:$PATH"
make -C deploy/azure check test  # also requires Lua 5.4
```

`guest-assets` downloads the Ubuntu 24.04 virtual kernel and matching modules
in a disposable container, builds the vsock initramfs and builds KVM Cloud
Hypervisor from the checksum-pinned source release. Keep the ignored `.local/`
cache, release binaries, initramfs and image intact for interrupted runs.

For direct CLI use, `deploy` defaults to the repo-root `.deploy.env` and
accepts `--config PATH` to select another file. The lower-level `up @FILE`
form accepts literal CLI arguments, one per line, rather than `KEY=value` settings.

`--expected-tenant` rejects a mismatched Azure CLI subscription before provisioning.
`--create-group` requires both IDs and creates a tagged group. On retry, the
group must have the matching location and `tenon-deploy` tag. Omit this flag
for a dedicated group you provisioned separately. `down` leaves the group intact by default.

```sh
KUBECONFIG=$(deploy/azure/tenon-azure deploy)
make -C deploy/azure status KUBECONFIG="$KUBECONFIG" WAIT=30m
```

Omit `WAIT` for an immediate report. Check that each pool's ready and updated counts reach the desired count.
The status target reads the control plane, pools, slots and operations without
starting the disruptive smoke workload.

### Storage

New pools use `spec.osDisk: LocalNVMe`. The [ephemeral OS disk](https://learn.microsoft.com/azure/virtual-machines/ephemeral-os-disks)
occupies local NVMe on each VM, with no managed OS or data disks. Tenon and
Mortise default to `Standard_D4ds_v6` (220 GiB); Blip defaults to
`Standard_D8ds_v6` (440 GiB). Blip's file-backed DiskPool uses `--blip-storage`
GiB of that disk. Leave at least 32 GiB for the system.

Replacing a VM starts it with an empty disk. The rollout controller replaces
one slot at a time and waits for Tenon membership, cell recovery and service
readiness before continuing. Keep a majority available. For Blip, it checks
the live [snapshot mirrors](../../blip/deploy/fabric.md), withdraws capacity
and waits for guests and volumes to drain. A single-copy snapshot blocks the
handoff. The successor initializes a new DiskPool UID and waits for the stripe
mirrors to recover before accepting work again.

To migrate existing managed disks while enabling monitoring, follow
[Connect the fleet](../../observability/README.md#connect-the-fleet). Each old
disk stays detached until its replacement passes recovery. The controller then
checks the disk's ownership, attachment state and unique ID before deleting it.
`make release` alone only updates software.

### Recover a blocked local NVMe attach

If an executor bug prevents an in-flight `Attach` from finishing, a normal
release cannot pass preflight. As a fleet administrator, first confirm the
operation is stuck, inspect the actual Azure VM and test the corrected executor.
Use an otherwise clean checkout with only the intended executor fixes. For a
local NVMe attach other than `tenon-0`, supply the **current operation UID**
and the **current release's `spec.azurevm` SHA-256**:

```sh
deploy/azure/tenon-azure recover-attach --subscription "$SUBSCRIPTION" \
  -g "$RG" --vault "$VAULT" --operation "$OPERATION_UID" --expected-executor "$OLD_SHA"
```

This publishes an executor-only release, selects it with a resource version
precondition, and uses Azure Run Command to stage a temporary worker on `tenon-0`.
The worker runs as `azurevm`, competes for normal operation leases, and leaves
health reporting and activation acknowledgements to the installed executors.
It exits when the release becomes current, is superseded or paused, and is
limited to 45 minutes. Monitor the original operation and subsequent rollout
with `make -C deploy/azure status KUBECONFIG="$KUBECONFIG"`.

## Get a fresh admin kubeconfig

```sh
KUBECONFIG=$($tool kubeconfig --vault "$vault")
export KUBECONFIG
```

This issues a one-hour client certificate for `entra:<caller object ID>`.
The bootstrap caller and any `--admin` IDs have the `tenon-admin` role.
Keep secret read access on `tenon-cluster` and signing access on `tenon-client`
with trusted admins. Signing permission grants full client CA authority.

## Add a tenant

```sh
image=$(az keyvault secret show --vault-name "$vault" -n tenon-base --query value -o tsv)
python3 blip/deploy/sandboxes.py enable acme --cidr 10.60.0.0/16 --image "$image" --internet
```

This creates the `seed` image and warm VM pools. `--internet` uses host NAT.
For isolated egress, use [a WireGuard peer](../../blip/deploy/fabric.md#tenant-routing).
Then [grant access](access.md) through Entra or Kubernetes aggregation.

## Manage pools

```sh
kubectl patch azurevmpool blip --type=merge -p '{"spec":{"replicas":4}}'
kubectl get azurevmpools -w
```

`tenon` counts the three seeds; `mortise` counts only additional global
workers. `--blip-capacity` reserves network slices and host identities for
scale-out. It doesn't start those VMs. Size the hosts for the parked guests
of each tenant plus active sandboxes. Use at least three active hosts for
striped storage.

After increasing `mortise`, run `$tool refresh -g "$rg" --vault "$vault"`.
It signs clients for the new slots. The pool waits for them and retries
automatically. With external RBAC, grant access to any new secret batches
printed by `refresh`.

Scale down through the pool so the controller can drain each slot. A busy
host may delay removal. Scaling a removed Blip slot back up creates an empty
file-backed DiskPool at the original `--blip-storage` size. The host accepts
work once Blip reports the new pool Ready. For a replacement that keeps the
slot's network identity, set a new `replace` token on the slot:

```sh
kubectl patch azurevm tenon-0 --type=merge -p '{"spec":{"replace":"repair-1"}}'
kubectl get azurecontrolplane default -o yaml
kubectl get azureoperations -o yaml
```

## Autoscaling

Opt in per [AzureVMPool](../../docs/api/azure.tenon.io/v1alpha1/AzureVMPool.md#specautoscaling).
For a new deployment, set both bounds around the starting count in `.deploy.env`.
For example, with the starting counts and `BLIP_CAPACITY=6` in the example file:

```ini
TENON_MIN_REPLICAS=3
TENON_MAX_REPLICAS=9
TENON_OBSERVE_ONLY=true
MORTISE_MIN_REPLICAS=0
MORTISE_MAX_REPLICAS=6
MORTISE_OBSERVE_ONLY=true
BLIP_MIN_REPLICAS=3
BLIP_MAX_REPLICAS=6
BLIP_TARGET_UTILIZATION=0.70
BLIP_OBSERVE_ONLY=true
```

The corresponding `up` flags are `--blip-min-replicas`, `--blip-max-replicas`,
`--blip-target-utilization` and `--blip-observe-only`, with the same options for
`tenon` and `mortise`. Each target defaults to 0.70 (range 0.10–0.95). With both
bounds set, omitting `observeOnly` enables resizing. Observation mode records
the same demand and recommendations while leaving `spec.replicas` under manual control.

For an existing fleet, [roll out the release](#roll-out-a-release), wait for
`Ready`, then install the schemas, controller scripts, grants and history stream:

```sh
$tool refresh -g "$rg" --vault "$vault" --update-controllers
kubectl patch azurevmpool blip --type=merge -p \
  '{"spec":{"autoscaling":{"minReplicas":3,"maxReplicas":6,"observeOnly":true}}}'
kubectl get azurevmpool blip -o yaml
```

Tenon always keeps the three seeds. Mortise counts **additional** global workers,
from zero to 61 (64 shards including the seeds). A new deployment can start with
zero and still create the autoscaled Mortise pool. If an older deployment omitted
that pool, create it with `role: mortise`, `replicas: 0`, a compatible `size`,
`osDisk: LocalNVMe` and the desired bounds. Bootstrap prepares Mortise clients
through the maximum. After adding or increasing the maximum on a live pool, run
`$tool refresh -g "$rg" --vault "$vault"` again and grant any externally managed
secret batches before enabling resizing. `UnpreparedCapacity` means the maximum
exceeds the prepared slots. Blip is limited to the immutable `spec.blipCapacity`
on `azurecontrolplane/default`. Keep at least three active hosts for striped
storage, or at least one for deployments with fewer than three enrolled slots.

Inspect `status.autoscaling.observation` for coverage, utilization and forecast,
`recommendation` for the next count, reason and stabilization progress, and
`lastDecision` for the last committed resize. To start resizing, or to return
to manual control at the current desired count:

```sh
kubectl patch azurevmpool blip --type=merge -p '{"spec":{"autoscaling":{"observeOnly":false}}}'
# Later, to resume manual control:
kubectl patch azurevmpool blip --type=merge -p '{"spec":{"autoscaling":null}}'
```

### How Mortise resizes a pool

The [capacity controller](controllers/capacity.lua) samples every 15 seconds.
It smooths demand, projects positive growth over the p90 time to ready of the
last 20 successful expansions (initially five minutes), and applies a bounded
correction for sustained pressure. Windows require fresh, complete observations.

| Pool | Demand | Sustained growth / maximum step | Sustained spare capacity |
| --- | --- | --- | --- |
| Tenon | Shared API admission, active reads/writes and storage above the disk reserve | 2 min / 3 VMs | 30 min |
| Mortise | Running and runnable work across busy shards, including seed workers | 1 min / 2 VMs | 15 min |
| Blip | Guests waiting for capacity, claimed slots, CPU, memory and disk across the fleet | 30 sec / 2 VMs | 15 min |

The [rollout controller](controllers/rollout.lua) changes one pool at a time
between operations, preferring growth. It waits for recovery before scaling
again. `spec.paused` on the control plane suspends new decisions; previously
committed operations still recover. Contraction removes one trailing slot at a
time. Tenon checks room in the retiring zone. Mortise defers on backpressure.
Blip checks the exact host and surviving capacity before withdrawal. A racing
claim or a stalled drain can cause a `Declined` result and restoration of the
desired count while the original DiskPool is still intact.

The `default/azure-capacity` TenonStream retains pool samples, decisions and
outcomes for up to seven days or 128 MiB, expiring the oldest records first.
A history gap restarts the scale-in window; fresh live reports can still drive
scale-out. [Prometheus and Grafana](../../observability/README.md) expose these
measurements and decisions when installed. Autoscaling also works with metrics
listeners disabled.

Run `bash deploy/azure/tests/capacity-smoke.sh` from the repository root with
`jq` and the build prerequisites to exercise both controllers against local
Tenon and three Mortise processes. It supplies simulated VM inventory and
scheduler pressure and checks the first Blip enrollment request.

## Roll out a release

Run `make release` at the repo root on a Linux amd64 machine with Rust, a C
toolchain, kubectl, Azure CLI, and Python 3.11+ with either `uv` or `venv` and
pip. Use the same ignored `.deploy.env` as `make deploy`. A release-only host
needs just `EXPECTED_TENANT`, `SUBSCRIPTION`, `RESOURCE_GROUP`, and `VAULT`.
The CLI must be signed in to that subscription (for a VM's system-assigned
identity, `az login --identity`). The existing vault and storage account are
selected by vault name; the storage account name drops the hyphens.

```sh
make release DRY_RUN=1  # build and server-dry-run Tenon writes; skip Blob uploads
make release            # publish and activate; WAIT=45m by default
```

Running the live command certifies that the working tree, including uncommitted
changes, is compatible with the currently running release. It builds Tenon,
Mortise and Blip with locked dependencies, packages the AzureVM executor,
uploads the four artifacts with Azure CLI `--auth-mode login` to the existing
`binaries` container and selects an immutable release named from the digests
and source release. It does not apply controller YAML or update guest images.
An identical current build needs no activation. A retry can reuse the exact
published release or follow its in-progress rollout. The command checks for
conflicting rollouts and waits until the requested release is both current
and `Ready`. Timing out stops the local wait, not the rollout.

Check that old and new versions can run together. Once Tenon writes a
[compressed WAL entry](../../tenon/README.md#replica-placement), older binaries without LZ4
WAL support can't reopen that disk. Use a recovery build that can read it.

For separate manual steps, the original `publish` command uses storage account
keys and requires additional ARM permissions. Publish, then select the release:

```sh
current=$(kubectl get azurecontrolplane default -o jsonpath='{.status.currentRelease}')
$tool publish -g "$rg" --vault "$vault" --release r2 --compatible-from "$current"
kubectl patch azurecontrolplane default --type=merge -p '{"spec":{"release":"r2"}}'
kubectl get azurecontrolplane default -w
```

[Mortise](controllers/rollout.lua) records each step in Tenon. Executors
stage binaries in parallel, then activate one service at a time and wait
for recovery. `status.currentRelease` changes after the last health check.
If progress stalls, inspect `status.message` and `journalctl -u azurevm`
on the operation holder. Set `spec.paused` to pause between operations.
After fixing a blocked activation, change `spec.retry` to a new string.

## Grants

### Release publisher

On a trusted admin workstation, with the target `.deploy.env`, provision a
managed identity by its **principal object ID** (not its application ID):

```sh
make -C deploy/azure venv
deploy/azure/.local/venv/bin/python3 -B deploy/azure/tenon-azure grant-release --principal "$PRINCIPAL_ID"
```

This one-time operation needs platform administration, access to the tagged
resources, and permission to define and assign Azure roles. The three custom
roles are assignable within the deployment group and assigned separately:

| Scope | Granted access |
| --- | --- |
| Storage container `binaries` | Write blobs (including overwrite), no list, read, delete or account keys |
| Vault secret `tenon-cluster` | Get secret value |
| Vault key `tenon-client` | Read public key and sign |
| Platform `azurereleases` | Get by name and create |
| Platform `azurecontrolplanes/default` | Get and patch the object, not just its release field |

Tenon accepts Entra OIDC for tenant URLs, not these platform resources. The
publisher uses the signed-in Azure identity to obtain a one-hour mTLS client
certificate for `entra:<principal-id>` and a temporary kubeconfig removed on
exit. It does not need a separate stored credential. **Signing with `tenon-client`
confers full client CA authority**: a signer can issue other identities. The
`azure-release-publisher` Tenon role limits the normal CLI flow, not the signer.
Only grant this to machines trusted as platform admins. Removing the binding
alone does not revoke signing authority; revoke the Azure grants as well.

### Bootstrap and controller

By default `up` creates an RBAC vault, assigns the caller Key Vault
Administrator and grants the controller identity its roles. For external RBAC:

1. Pre-create the vault with tag `tenon-deploy=<vault>`. Give the caller
   key create/get/sign and secret get/set. To provision grants ahead of time,
   create a user-assigned identity with the same name and tag.
2. Pass `--defer-grants` to `up`. It prints the controller principal and
   exact scopes. Use Virtual Machine Contributor on the dedicated group,
   Managed Identity Operator on the identity, Key Vault Crypto User on each
   listed service key and Key Vault Secrets User on each listed credential
   batch. The controller doesn't need `tenon-client`.

## Remove the deployment

```sh
$tool down -g "$rg" --vault "$vault" --yes
```

This deletes tagged resources, including disks, the vault and the identity,
even if pre-created. To also delete a group created with `--create-group`, add
`--subscription "$SUBSCRIPTION" --delete-empty-group`. This last step checks
the group's ID and deployment tag and refuses to delete a nonempty group.
For external RBAC, include
`--defer-grants` and remove the surviving group assignment separately.

Run `make -C deploy/azure test` for offline tests or the [Azure smoke test](../../smoke)
to exercise the whole workflow.
