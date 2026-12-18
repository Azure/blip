# Joinery on Azure

## Deploy from the repo root

Use a Linux amd64 build host with Rust, Python 3.11+, Make, OpenSSL, Azure CLI,
kubectl and the [project build prerequisites](../../README.md). For Blip, also
install Docker, cpio and zstd. Sign in to Azure. Copy [`.deploy.env.example`](../../.deploy.env.example)
to `.deploy.env` and set the tenant, subscription, resource group, region,
globally unique vault name and `ALLOWED_CIDR` for API access. The storage account
uses the vault name without hyphens. Set `CREATE_GROUP=false` for an existing group.
Settings are literal `KEY=value` lines. Separate multiple CIDRs or `ADMIN` object
IDs with commas. Use a region with three zones and quota for the temporary
machines, requested capacity and surge.

```sh
make bootstrap
make release
```

These targets prepare the Python environment and controller manifests and invoke
the corresponding [`tenon-azure`](tenon-azure) subcommand. Pass the same
`CONFIG=path/to/test.env` to both commands to use a different target. Rust
executables come from `release/` under `CARGO_TARGET_DIR` (default: the repo's
`target/`). `make release WAIT=60m` changes the
default 45-minute wait. `make release DRY_RUN=1` builds and validates publication
without uploading blobs or changing live state. It does not provision or test VMs.

* **Bootstrap once.** Create networking, the API load balancer, private DNS,
  storage, trust and the controller identity. Three temporary, zonally distributed
  machines start Tenon, Mortise and Azure executors. The script installs the
  control APIs and waits for Mortise to reconcile the bootstrap release. There
  are no production pools or Blip hosts yet. Retry on the same workstation with
  the same inputs. Keep `~/.local/state/tenon-azure` private; its pending file
  holds short-lived bootstrap credentials until setup completes. A pending
  retry checks the local artifacts against the upload checkpoint. Once setup
  completes, `make bootstrap` just refreshes the admin kubeconfig.
* **First release.** Run as the provisioning administrator. Initialize Blip
  fabric and guest assets if configured, and create pools once using the saved
  bootstrap settings. Guest uploads are checkpointed in the vault; retries
  reuse the pins and resume any selected first release without rebuilding it.
  The controllers grow the pools, move the three voters and
  retire the temporary machines. Readiness requires all temporary instances to
  be gone. The API address, workload issuer and signing keys survive replacement.
* **Subsequent releases.** Build the binaries and executor, publish immutable
  `ComponentRelease` digests and select a release by a resource-version-checked
  patch to `AzureControlPlane/default`. Changed controller definitions require
  platform admin access. Only changed instance templates roll. The live pool
  counts and policies control capacity. A timed-out client leaves reconciliation
  running; repeat the release to wait for it. Matching digests are a no-op.

The publisher hashes each executable and the reproducible Azure executor
bundle before uploading. It compares against the current `ComponentRelease`
and reuses an identical immutable candidate on retry. Only changed blobs are
uploaded. This needs no storage listing or blob reads. Ordinary releases reuse
the live guest pins, without reading the bootstrap configuration or rebuilding
images. Control-only clusters build just Tenon and Mortise. The executor bundle
contains the installers, including systemd templates, Blip storage scripts and
udev rules. The release records install digests separately from executable
hashes so the latter still match the running processes.

### Upgrading an existing fleet

Start from a Ready `AzureControlPlane/default` with `ComponentRelease`,
`ComponentPool` and `ComponentInstance` resources. These objects carry the
identities and operation sequence needed to resume a rollout. The earlier
`AzureRelease` / `AzureVMPool` model has no compatible in-place upgrade. Use
a fresh target for that generation and migrate workloads before retiring it.

For the first upgrade, use a platform administrator. The release refreshes
platform scripts, including each Blip scheduler shard, while retaining the
installed shard layout, execution tenant UID, guest image and replica limits.
Finish or recover an outstanding operation before selecting a release. A retry
after a partial update reuses the immutable candidate. During the upgrade,
read the provider lifecycle from `AzureVM.status.phase`. The instance records
the binding UID and continuous health window; the pool reports how many
instances have passed the readiness delay. Existing pool schemas remain usable:
the rollout controller also enforces the bounds below.

```sh
export PATH="$PWD/deploy/azure/.local/venv/bin:$PATH"
tool=deploy/azure/tenon-azure
vault=your-vault-name
rg=your-resource-group
export KUBECONFIG="$($tool kubeconfig --vault "$vault")"
make -C deploy/azure status
kubectl get componentinstances,azurevms,azureoperations -o yaml
```

## Storage

The default VM sizes use local NVMe for the OS and data. Tenon replicates
storage across three failure domains. Blip's `BLIP_STORAGE` is in GiB; leave
32 GiB for the OS. Use `make -C deploy/azure guest-assets` to prepare the
checksum-pinned Ubuntu kernel, modules, guest initramfs and hypervisor ahead
of the first release. A configured `BASE_IMAGE` is built locally. The first
release pins the exported images and boot assets for later enrollments.

For a 32-vCPU deployment set `NODE_SIZE`, `MORTISE_SIZE` and `BLIP_SIZE` to
`Standard_D32ds_v6`. The ephemeral OS uses **one** of four 440 GiB devices.
Tenon uses eight storage workers and eight placement cores on this size.

### Azure Linux 3 MSHV hosts

Set `BLIP_HYPERVISOR=mshv` before bootstrap. Only Blip uses the pinned Gen2
Azure Linux 3 MSHV image. Tenon and Mortise stay on Ubuntu. The default is
`kvm`. To prepare the MSHV assets ahead of first release:

```sh
make -C deploy/azure guest-assets HYPERVISOR=mshv
```

The stock MSHV kernel lacks NVMe/TCP authentication, dm-clone, integrity,
cache drivers and nftables ARP support. `build-mshv-kernel.sh` rebuilds the checksummed distribution
sources with those drivers; `build-thin-tools.sh` builds the missing thin
tools. The release pins both blobs and the MSHV-only Cloud Hypervisor.
The executor installs the host kernel before enrolling each new Blip VM,
selects it in the Dom0 boot entry, schedules a reboot and retries the same
enrollment. It checks the boot ID, running kernel, `/dev/mshv`, storage and
hypervisor features before starting Blip. A failed boot requires investigation;
the installer will not repeatedly reboot onto a bad kernel. The guest kernel,
initramfs and guest root images are independent of this host OS selection.

For subsequent host kernel upgrades on an MSHV fleet, update the build script,
including the local version suffix. Preview `make release REFRESH_MSHV_KERNEL=1 DRY_RUN=1`
then run `make release REFRESH_MSHV_KERNEL=1` with the same inputs. This updates
the host kernel pin while retaining guest assets and uses normal surge and drain
checks. Ordinary releases retain the current kernel pin.

For centralized scraping, follow [monitoring setup](../../observability/README.md)
**before** bootstrap. Budget two additional `Standard_D2ds_v6` collectors.

### Recover a blocked operation

If an executor bug prevents an in-flight operation from finishing, a normal
release cannot pass preflight. As a fleet administrator, first confirm the
operation is stuck, inspect the actual Azure VM and test the corrected executor.
Use an otherwise clean checkout with only the intended executor fixes. For a
failed operation, supply the **operation UID** and the **installed executor's
SHA-256** from the AzureVM heartbeat:

```sh
deploy/azure/.local/venv/bin/python3 -B deploy/azure/tenon-azure release --config .deploy.env \
  --recover-operation "$OPERATION_UID" --expected-executor "$OLD_SHA"
```

This verifies the binding and a live executor, then stages a temporary worker
there with Azure Run Command. It runs as `azurevm`, competes for the specified
lease only and leaves health reporting to the installed executors. It exits
when the operation finishes, the release changes, the rollout pauses or 45
minutes elapse. Check `make -C deploy/azure status KUBECONFIG="$KUBECONFIG"`
and run a normal release after convergence to roll out the fix.

## Get a fresh admin kubeconfig

```sh
KUBECONFIG=$($tool kubeconfig --vault "$vault")
export KUBECONFIG
```

This issues a one-hour client certificate for `entra:<caller object ID>`.
The bootstrap caller and any `ADMIN` IDs have the `tenon-admin` role.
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

Each [ComponentPool](../../docs/api/deploy.tenon.io/v1alpha1/ComponentPool.md)
counts **all** serving instances of one component. Use 3–996 Tenon nodes and
3–64 Mortise workers. Each Mortise instance runs an Azure executor. Blip requires
3–999 hosts for striped images; omit Blip and guest settings for a control-only
cluster. `BLIP_CAPACITY` reserves logical fabric allocations for later growth;
setup adds one more for replacement. Keep the desired count and autoscaling
maximum plus `maxSurge` within `AzureControlPlane.spec.blipCapacity`.
Allocations and tenant network slices can
outlive many physical machines.

```sh
kubectl patch componentpool blip --type=merge -p '{"spec":{"replicas":4}}'
kubectl get componentpools -w
```

Mortise creates a disposable `ComponentInstance` for each deficit or replacement.
One `AzureVM` binds its UID to a VM. An executor claims each `AzureOperation`
with a renewable lease. The result is consumed only for that instance, VM and
operation sequence. An instance becomes available after continuous fresh health
for `minReadySeconds` (15 by default, doubled for the first replacement).
New work starts as soon as space opens in the cluster-wide `strategy.maxParallel`
window (default 8). Each pool defaults to `maxSurge: 1`. Omit the obsolete
`maxUnavailable` field: withdrawals must preserve the desired serving count.
Surge requires spare quota. A full pool keeps serving while a new machine joins.

* Tenon serializes disruptive membership changes. Voter identities 1–3 are
  private DNS names. A voter moves within its zone only after checking all cells,
  fencing the former owner across reboots and verifying its successor. The
  executor checks recovery again before removing the old storage member.
* Mortise readiness requires both a live member lease past startup and a fresh
  executor heartbeat matching the VM and expected bundle.
* Blip requires a fresh host session, a ready disk and a healthy execution pool
  before counting replacement capacity. It stops admission and drains guests
  and claims on the outgoing instance. A replacement with mirrored
  data must restore the allocation on a new disk and verify replication before
  resuming. A single remaining copy blocks removal. Permanent scale-in requires
  an empty host. If a new claim or a source snapshot prevents a withdrawal,
  manual scale-in tries another host and automatic scale-in restores the
  previous count until the autoscaler can make a new decision.

Inspect `azurecontrolplane/default` and `azureoperations` for blocked work.
Set `spec.paused: true` to stop scheduling new replacements while existing
operations finish. Change `spec.cycle` to a new token to roll every component.

## Autoscaling

Set `TENON_MIN_REPLICAS` and `TENON_MAX_REPLICAS` (or the `MORTISE_` or
`BLIP_` equivalents) at bootstrap, or patch a live policy:

```sh
kubectl patch componentpool blip --type=merge -p \
  '{"spec":{"autoscaling":{"minReplicas":3,"maxReplicas":6,"targetUtilization":0.7,"observeOnly":true}}}'
kubectl get componentpool blip -o yaml
kubectl patch componentpool blip --type=merge -p '{"spec":{"autoscaling":{"observeOnly":false}}}'
# To resume manual control at the current count:
kubectl patch componentpool blip --type=merge -p '{"spec":{"autoscaling":null}}'
```

The capacity controller samples every 15 seconds, records history in the
`azure-capacity` stream and writes `spec.replicas` directly. Check
`status.autoscaling.observation`, `recommendation` and `lastDecision`.
Incomplete or stale observations prevent resizing. Growth stabilizes for
120/60/30 seconds for Tenon/Mortise/Blip respectively. Shrink requires continuous
history and a ready fleet for the decision, with 30 minutes of low demand for
Tenon or 15 minutes for the other pools. Tenon protects zone headroom and
voters, Mortise considers runnable shards, and Blip considers waiting guests
and idle hosts. Rollouts and resizes use the same reconciliation path.

## Local validation

```sh
make -C deploy/azure venv controllers workload-controllers
PATH="$PWD/deploy/azure/.local/venv/bin:$PATH" make -C deploy/azure check test
bash deploy/azure/tests/release-smoke.sh
bash deploy/azure/tests/rollout-smoke.sh
bash deploy/azure/tests/capacity-smoke.sh
bash deploy/azure/tests/voter-smoke.sh
```

The smoke scripts use local Tenon processes and require `jq`. The release
test builds the actual artifacts, validates both publication and selection
against a disposable API server, and checks that neither write persists. It
uses synthetic guest pins and requires no Azure account. The rollout test
starts Mortise with 2,059 simulated bindings at the pool limits and checks
that the first replacement fits in a Tenon transaction. The capacity
test runs Mortise with synthetic Azure inventory and demand, hands off the
bootstrap cluster and scales each pool from three to four and back to three
using shortened stabilization windows. The voter test uses real consensus
and storage recovery. See the [Azure smoke test](../../smoke)
for guest traffic and live pool changes.

For a live autoscaling check, use a dedicated, idle test deployment with all
three pools at 3 replicas, active autoscaling bounds of 3–4 and `BLIP_CAPACITY=4`.
After `make release`, run:

```sh
deploy/azure/.local/venv/bin/python deploy/azure/tests/azure-capacity.py --kubeconfig "$TEST_KUBECONFIG"
```

The test temporarily shortens the stabilization windows to 15 seconds, raises
each policy minimum to 4, then lowers it to 3. It checks the controller's
decisions, coverage, VM identities and voters, then restores the original windows.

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
| Platform `componentreleases` | Get by name and create |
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

By default `bootstrap` creates an RBAC vault, assigns the caller Key Vault
Administrator and grants the controller identity its roles. For external RBAC:

1. Pre-create the vault with tag `tenon-deploy=<vault>`. Give the caller
   key create/get/sign and secret get/set. To provision grants ahead of time,
   create a user-assigned identity with the same name and tag.
2. Set `DEFER_GRANTS=true` and run bootstrap. Give the publisher Storage Blob
   Data Contributor on the `binaries` container. Bootstrap prints the controller
   principal and scopes: Virtual Machine Contributor on the dedicated group,
   Managed Identity Operator on the identity, Private DNS Zone Contributor on
   the voter zone and Key Vault Crypto User on each listed service key.

Each Blip worker generates its own private key. The executor signs its CSR
with the dedicated worker issuer and fixes the URI SAN to the worker's
fabric allocation. Mortise verifies the certificate and matches that exact
URI against its registered hosts. The executor needs no vault secret reads.

## Remove the deployment

```sh
$tool down -g "$rg" --vault "$vault" --yes
```

This deletes tagged resources, including disks, the vault and the identity,
even if pre-created. To also delete a group created with `CREATE_GROUP=true`, add
`--subscription "$SUBSCRIPTION" --delete-empty-group`. This last step checks
the group's ID and deployment tag and refuses to delete a nonempty group.
For external RBAC, include
`--defer-grants` and remove the surviving group assignment separately.

Run `make -C deploy/azure test` for offline tests or the [Azure smoke test](../../smoke)
to exercise the whole workflow.
