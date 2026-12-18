# Blip

Blip runs VMs, attaches disks and routes guest traffic on one Linux host.
[Mortise](../mortise) controllers [place Sandboxes](SCHEDULING.md) across
hosts and publish their status in [Tenon](../tenon). See [fleet setup](deploy/fabric.md)
and [running an ACP agent over vsock](deploy/agents.md).

## Build and save a Sandbox

Use a [tenant kubeconfig](deploy/fabric.md#customer-kubeconfig). This example
assumes `seed` is the [Ubuntu guest](deploy/agents.md#image) with `blip-init`.
`image` selects the tenant's approved image. `save` reserves a new Snapshot
name. **Deleting the Sandbox saves the disk.**

This example saves a Python program. For a root with an ACP agent and a
separate Git checkout, see the [smoke test's setup command](../smoke/build.sh).
The [driver](../smoke/run.py) fills in `@AGENT@` with [agent.py](../smoke/agent.py).

```sh
kubectl create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: prepare}
spec:
  class: standard
  image: seed
  save: toolchain-v1
  disks:
  - {name: work, sizeGiB: 2, save: repo-v1}
  init: |
    set -eu
    python3 --version >/etc/toolchain-version
    disk=/dev/disk/by-id/virtio-work
    blkid "$disk" || mkfs.ext4 -q "$disk"
    systemctl start work.mount
    echo 'print("hello")' >/work/main.py
EOF
kubectl wait --timeout=5m '--for=jsonpath={.status.init.exitCode}=0' sandbox/prepare
```

`Ready` confirms the VM, disks and IP. `status.userspace` means the guest
helper connected. [Check the status](SCHEDULING.md#sandbox-lifecycle-and-recovery)
if the wait times out. Once `init` exits with code 0, save both disks:

```sh
kubectl delete sandbox prepare
kubectl wait --timeout=10m '--for=jsonpath={.status.phase}=Ready' snapshot/toolchain-v1 snapshot/repo-v1
```

### Attach named disks

Use `snapshot` instead of `image` to boot a saved root. This Sandbox runs
the saved program and keeps only the updated workspace on deletion:

```sh
kubectl create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: run}
spec:
  class: standard
  snapshot: toolchain-v1
  disks:
  - {name: work, snapshot: repo-v1, save: repo-v2}
  - {name: reference, snapshot: repo-v1, mode: ReadOnly}
  - {name: scratch, sizeGiB: 1}
  init: |
    set -eu
    systemctl start work.mount
    python3 /work/main.py >/work/result
EOF
```

Each [Sandbox](../docs/api/compute.tenon.io/v1alpha1/Sandbox.md) can attach
up to 15 extra disks. The name is the guest's virtio serial; `root` is
reserved. Format blank disks and mount filesystems in the guest. The example
[agent service](deploy/agents.md) mounts an ext4 disk named `work` at `/work`.

`CopyOnWrite` is the default. Each writable clone is private. `ReadOnly`
requires a Snapshot and forbids `save`. Use Ready inputs in the same namespace
and a distinct, unused name for each output. Repeat the wait and delete steps
for `run` to publish `repo-v2`. Saves contain disk contents only.

## Host setup

Build Blip with `cargo build --release --locked` in `blip/`. Keep
`/var/lib/blip` private, persistent and unique to each host. It holds keys,
device records, slab files and VMM locks. Preserve it with the disks.

- Storage needs device-mapper thin provisioning, `dmsetup`, `udevadm`,
  `losetup`, `blkid` and `modprobe`. OCI imports also need `crane`,
  `mkfs.ext4`, `mount` and GNU tar. See [storage setup](deploy/storage/).
- VM hosts need `curl`, `ip`, `wg`, `nft` and [Cloud Hypervisor](https://www.cloudhypervisor.org/)
  with KVM or MSHV. `--storage-only` serves storage without VMs or the overlay.

If `BlipHost.status.ready` stays false at startup, check the host Keepalive's
`spec.state.startup.resource` for the watch still loading.

### Hypervisor

On an x86-64 Hyper-V parent, install an MSHV-only binary beside the release:

```sh
./build-mshv.sh ./cloud-hypervisor-mshv
sudo install -m 755 ./cloud-hypervisor-mshv /usr/local/bin/
```

If Blip can open `/dev/mshv`, it prefers the MSHV-only `<binary>-mshv`.
Otherwise it uses `cloud-hypervisor` or the path given by `--cloud-hypervisor`.
The dual-backend release prefers KVM when both devices exist.

## Snapshots and Volumes

Customers see their saved Snapshots in `default`. The platform manages the
backing disks in each host's infrastructure tenant. See the example manifests:

- A [DiskPool](../docs/api/compute.tenon.io/v1alpha1/DiskPool.md) uses slab
  files (`sizeGiB`) or blank devices (`path`). **Blip writes a header to each
  device.** Only administrators should create pools. Devices and layout are
  fixed. Placement checks free space without reserving it. Budget for full
  rewrites and integrity tags; a full pool can return I/O errors.
- A [Snapshot](../docs/api/compute.tenon.io/v1alpha1/Snapshot.md) is read-only.
  Import an OCI image as ext4 or capture a Volume with `spec.volume: web-root`
  on its host. Live captures are crash-consistent.
- A [Volume](../docs/api/compute.tenon.io/v1alpha1/Volume.md) is a local disk.
  Set `sizeGiB` instead of `snapshot` for a blank one.

Stop consumers first. Delete Volumes, then Snapshots, then pools. Keep assignment
labels and finalizers through cleanup. Deleting a Snapshot removes every copy.

### Replication

Install `thin_delta`, `nvme`, the Linux NVMe target and configfs. Restrict
NVMe/TCP **4420** to private host links. Peers authenticate but plain disks
travel unencrypted. At creation, `encrypted: true` encrypts the disk and
`integrity: Journal` checks blocks across crashes. Neither prevents rollback.

For full replicas within one tenant, set `hosts.compute.tenon.io/<node>: "true"`
per host. A common ancestor allows incremental transfers. NVMe uses the shared
underlay's endpoint IPs unless both hosts set `storageAddress` in
`BlipHost.spec.underlays`. For RDMA **4421**, install `nvme-rdma` and `nvmet-rdma`
and pass `--rdma-underlay NAME` on both ends. Connections can fall back to TCP;
live clones keep their transport.

Each host runs up to eight full replica transfers, eight stripe jobs and
`--pulls` image imports (default four) at once. The limits are independent so a
stalled registry or a backlog of replica transfers leaves room for stripe repair.

## Striped Snapshots

[Fleet setup](deploy/fabric.md#fabric-storage) distributes images and saves
across host tenants. In a single storage tenant, use [snapshot-stripes](deploy/stripes.yaml)
with [host-status](deploy/host-status.yaml) and set `spec.striping` at creation.
Install the [storage prerequisites](deploy/storage/host.sh) on every host,
including [59-blip.rules](deploy/59-blip.rules), before starting readers.

`width` selects at least three distinct storage hosts. By default placement
uses all eligible hosts, capped at the parent's width for incremental saves.
Leave spares for repair. Keep the source online through initial distribution.

Each 4 MiB chunk lives on two adjacent slots. Check `status.striping.phase`:
`Ready` means two copies of every chunk, `Degraded` means at least one, and
`Unavailable` means a chunk has lost both. For permanent disk loss, follow
[pool retirement](retire.md) before replacement. Mirrors protect published
Snapshots; unsaved Volume writes can be lost.

With `--read-mode demand` (default), reads can start once the reader reaches
one owner per chunk. The kernel retries on the mirror when available.
`spec.striping.cachePolicy` controls what stays local:

- `Hydrate` (default) copies the entire disk in the background, then switches
  to the durable local copy.
- `OnDemand` depends on the shards. The reader's 1 GiB cache holds hot 64 KiB
  blocks. It starts cold after reboot and never counts as a durable copy.
  Uncached reads can fail if both owners are lost.

Before a burst, an operator can annotate a host's private Snapshot with
`compute.tenon.io/prewarm=true`. Blip fills the local copy even on hosts without
a stripe, so new disks can fork locally. Wait for `status.hosts[host].phase: Ready`,
`copied: 100` and `reading: false`. This uses extra space but doesn't add mirrors.

`--read-mode complete` waits for a full local copy. Those hosts can store and
repair `OnDemand` shards but cannot mount them. Drain readers before changing modes.

Blip finishes copying writable on-demand clones before capture or parent
deletion. With matching parent data it can reuse unchanged chunks and transfer
only changed, allocated 64 KiB blocks. It copies any data it cannot verify.
Completed saves are independently readable.

## Snapshot retention

[Snapshot GC](deploy/snapshot-gc.yaml) keeps the latest 16 completed claim
saves in each linear chain, plus forks and the first save on each branch.
Automatic collection starts with the oldest save and requires a matching
`compute.tenon.io/save-uid` on the backing disk. It frees only unshared blocks.
Later transfers may need a full copy.

Use a platform admin credential in the **customer tenant**. To keep a save,
annotate the public Snapshot `compute.tenon.io/pin=true`; remove the annotation
to allow collection. To retire an unused save early, review its UID first:

```sh
kubectl -n default get snapshot point -o yaml
kubectl -n default annotate snapshot point compute.tenon.io/retire-snapshot-uid=PUBLIC_UID
kubectl -n default wait --for=delete snapshot/point --timeout=5m
```

Keep Mortise and Blip running. GC checks for users and transfers, blocks new
restores, then rechecks storage. It releases the public name after all copies
are gone. If stuck, check placements, claims, VMs, Volumes, mirror health and
controller errors. GC needs the `gc-*` indexes and stops if its checks exceed
Tenon's 1,000-item transaction limit. Preserve the mapping and finalizers.

## Warm VMs

The [pool controller](controllers/vm-pools.lua) boots `parkedPerHost` VMs per
eligible host. Each waits for disks. For an internal pool, a platform operator
can use this `VirtualMachineClaim.spec` in the pool's namespace:

```yaml
pool: small
disks:
- {name: root, snapshot: base, save: next-root}
- {name: data, snapshot: model, readOnly: true}
```

Mortise selects a parked VM and attaches the root last. Deleting a claim stops
and removes its VM before capture. Finish writes first: shutdown can time out.
Deletion waits for a local save or both stripe mirrors. Extra full `copies`
replicate asynchronously. Drain claims and delete pools before removing a host
namespace.

## Networking and trust

Mortise assigns each VM a `NetworkInterface`. Blip creates the tap, serves DHCP
and enforces the [tenant's routing policy](deploy/fabric.md#tenant-routing).
Keep host and VM resources platform-only and protect assignment labels.
[Workload tokens](../client/IDENTITY.md) require [Tenon issuance](../tenon/README.md#workload-tokens).
The [isolated Mortise pool](deploy/fabric.md#mortise-execution-pool) uses
restricted token audiences and a vsock relay to Tenon.

## Tests

From `blip/`, run `cargo test`, `make test-tools` and `make placement`.
Edit Lua and `.yaml.in` files in [controllers/](controllers/), run
`make controllers` and commit the generated manifests with their sources.

`./smoke.sh fabric-access` checks tenant access and `./smoke.sh handoff`
checks cross-cell recovery without VMs. On a disposable host, use
`./smoke.sh mesh` for routing and `./smoke.sh fabric kvm` or `mshv` for
[two-host VM tests](tests/fabric.sh). See `./smoke.sh --help` for prerequisites.
