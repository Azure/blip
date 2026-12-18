# Optional Blip storage host setup

On each standalone Ubuntu 24.04 amd64 or arm64 storage VM, run from a
trusted checkout **on the host** before starting Blip or creating caches.
Use the actual expected hostname and running kernel release, for example:

```sh
sudo bash blip/deploy/storage/host.sh install blip-0 6.8.0-1074-azure
sudo /usr/local/bin/tenon-storage-check
```

## Kernel requirements

Both read modes use the distribution kernel's device-mapper targets. Both
need thin provisioning, clone and flakey. The default `BLIP_READ_MODE=demand`
also needs switch, multipath with round-robin, and cache with SMQ. Use
`complete` to wait for a full local copy before reading a striped Snapshot.
The installer records the mode for Blip and its startup check:

```sh
sudo BLIP_READ_MODE=complete bash blip/deploy/storage/host.sh install blip-0 6.8.0-1074-azure
sudo BLIP_READ_MODE=complete /usr/local/bin/tenon-storage-check
```

The installer uses Ubuntu packages, reloads host udev rules, loads the
modules and mounts configfs. A systemd drop-in repeats preflight on Blip
starts. Drain existing readers before changing read mode.

For VM replication, verify NVMe host and target DH-HMAC-CHAP support and allow
TCP 4420 only between private host underlay addresses. The target listens on
all interfaces; authentication does not encrypt traffic. Preflight checks
local tools and drivers. Test a disposable copy to verify connectivity and
mutual authentication.

[Striped Snapshots](../../README.md#striped-snapshots) need at least three
distinct storage hosts. [Fabric storage](../fabric.md#fabric-storage) uses
separate host tenants. Standalone striping uses hosts in one storage tenant.
Striping a local DiskPool across devices is independent.

## Standalone Blip after Azure deallocation

Local NVMe contents are lost even if the device paths match. Managed disk
slabs survive deallocation on the original disk. Check the host's DiskPools,
platform objects and managed workloads in every cell before starting a
deallocated NVMe host or provisioning a replacement. Don't start the VM normally to clear
finalizers: Blip is enabled at boot. Fence scheduling and workloads,
keep the OS disk and keys, and **disable blip.service offline** before a
recovery-only cold boot. Keep it disabled across reboots.

Inspect the reported objects, including deleting ones. Never infer that a
Snapshot is disposable from its name. Check `spec.striping`: an existing
`default/seed` can still be local after the fleet grows to three hosts.
`--retire-pool` **refuses** non-striped records, even if deleting.
An empty inventory without a matching archive is also refused. Stop in these
cases; recover from backups or rebuild a confirmed disposable deployment.
Don't remove finalizers or move records to force retirement.

Only for eligible records, follow [Blip cold retirement](../../retire.md).
After verifying permanent loss, host assignment, the old UID and finalizer,
and handling lost writable Volumes as described there, use the admin kubeconfig
and the **verified** values (example pool `blip-0`). Stop on any conflict;
never substitute a new UID on retry.

```sh
pool=blip-0
old=OLD_UID
rv=VERIFIED_RESOURCE_VERSION
host_k() { python3 blip/deploy/sandboxes.py host "$pool" "$@"; }
tenant=$(kubectl get tenontenant "blip-host-$pool" -o json | jq -er '.metadata.uid') &&
host_k annotate diskpools "$pool" --resource-version="$rv" \
  compute.tenon.io/retire-pool-uid="$old" &&
printf '{"preconditions":{"uid":"%s"}}' "$old" |
  kubectl delete --raw "/tenants/$tenant/apis/compute.tenon.io/v1alpha1/diskpools/$pool" -f -
```

After Mortise confirms surviving coverage, on the fenced cold host with the
same `pool` and `old` values and `fleet = true` in the client config, run only:

```sh
sudo /opt/blip/current/blip --config /etc/blip/tenon.toml \
  --node "$pool" --state-dir /var/lib/blip --retire-pool "$pool=$old"
```

Verify the old UID is gone before replacement. If restoring covered stripes manually,
finish the linked replacement procedure and verify the new UID, recovered
copies and workloads before resuming scheduling.
