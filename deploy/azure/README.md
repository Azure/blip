# Joinery on Azure

Three Tenon seeds in separate zones run the coordinators, storage, API,
global Mortise and Azure executors. You can add storage nodes, Mortise
workers and Blip hosts independently. Tenant controllers run in Blip VMs.

## Bootstrap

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
  --blip-replicas 3 --blip-capacity 6 --blip-size Standard_D8s_v5 \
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

### Storage

Tenon keeps its WAL and Blip keeps its file-backed DiskPool on the persistent
OS disk. On VM sizes with the `s` feature (including both defaults), new
storage hosts use [Premium SSD](https://learn.microsoft.com/azure/virtual-machines/disks-types#premium-ssd-size)
with a 256 GiB minimum. This costs at least the P15 rate per host. P15 provides
1,100 base IOPS and up to 3,500 with burst credits, versus up to 500 base and
600 burst on the equivalent Standard SSD. Larger Blip pools get the requested
`--blip-storage` plus 32 GiB for the system. The minimum never enlarges the pool.
Dedicated Mortise workers and sizes without `s` use Standard SSD.

Tenon and Blip use [read-only host caching](https://learn.microsoft.com/azure/virtual-machines/disks-performance#read-only-host-caching):
reads can hit the cache, but writes must reach the managed disk before completion.
Replacements apply this cache mode while retaining the disk's size, SKU and data.
Use a Premium SSD-capable size when resizing a pool with Premium disks. A release
rollout alone doesn't change existing disks or cache settings.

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
work once Blip reports the new pool Ready. For a replacement that keeps its
disk and network identity, set a new `replace` token on the slot:

```sh
kubectl patch azurevm tenon-0 --type=merge -p '{"spec":{"replace":"repair-1"}}'
kubectl get azurecontrolplane default -o yaml
kubectl get azureoperations -o yaml
```

## Roll out a release

Check that old and new versions can run together. Once Tenon writes a
[compressed WAL entry](../../tenon/README.md#replica-placement), older binaries without LZ4
WAL support can't reopen that disk. Use a recovery build that can read it.

Publish the artifacts, then select the release:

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
even if pre-created. The resource group stays. For external RBAC, include
`--defer-grants` and remove the surviving group assignment separately.

Run `make -C deploy/azure test` for offline tests or the [Azure smoke test](../../smoke)
to exercise the whole workflow.
