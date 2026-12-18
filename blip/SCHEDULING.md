# Sandbox placement

Two [Mortise](../mortise) controllers place each Sandbox, even when the
customer and host are in different [Tenon cells](../tenon/README.md#tenants-and-cells).

- The [scheduler](controllers/scheduler.lua) picks a host and records a
  `SandboxPlacement` in the customer tenant (origin).
- In the host tenant (destination), the scheduler creates a `SandboxAttempt`
  and claim. The [pool controller](controllers/vm-pools.lua) binds the claim
  to a parked VM.

## Sandbox lifecycle and recovery

**After the first `Ready`, the scheduler never replaces the VM or its writable
disks for that Sandbox UID.** Before then it can close a rejected attempt and
try another host. Use `status.phase` and `status.reason` for automation.

| Phase | What to do |
| --- | --- |
| `Pending` | Save reservation, capacity shortage or rejected attempt. Retries are automatic. |
| `Offered` | A host is starting the VM. `WaitingForRecovery` means the original claim lost readiness, for example after a host session change. |
| `Ready` | The VM is running with its disks and a verified `status.address`. Check the service, `status.init.exitCode` or `status.control.ready` separately. |
| `Failed` | Read `status.message`. For input errors, correct the request and create a new Sandbox. See other failures below. |
| `Closing` | Wait for shutdown, disk saves and release before reusing the name. |

- `SavePending`: a rejected attempt captured a disk before first `Ready`.
  Retries stop to protect that save. Delete the Sandbox to publish the captured
  disks, then wait for their Snapshots to become `Ready`.
- `PlacementLost`: the scheduler can no longer verify a previously Ready
  placement. It leaves the claim and writable Volumes in place until deletion.
  **Contact an operator before deleting if you need the data.** The VM may
  still be running, or the disks may be missing. Recover the original storage
  and verify ownership. Only disks with save names are captured on deletion.
- `RunnerLost`, `TranscriptFull` or `TranscriptUnavailable`: the registered
  [agent](deploy/agents.md#history-and-recovery) stops work. Mortise seals
  the transcript and drains the claim. It never replays the turn on another VM.

### Diagnose a stuck Sandbox

From the repository root, use a direct platform kubeconfig with `use` on both
tenants and `get` on the resources involved:

```sh
python3 blip/diagnose.py "$CUSTOMER_TENANT_UID" dev -n default
```

The script reads the placement, attempt, claim and pool, then rechecks the
origin. Its output includes private host details. Rerun if the placement
changed. A missing claim or unreachable host does not prove release. Keep
finalizers in place and repair the original destination. Drain placements
before deleting a tenant; administrative cleanup can bypass finalizers.

## Choosing a destination

[Enrollment](deploy/fabric.md#add-hosts-and-enable-a-tenant) fixes the host
UIDs, subnets, image and class available to a tenant. Each pool reports its
health, parked VMs, backlog, local images and heartbeat. A pool watch gap
withdraws that cell's capacity. A heartbeat expires within 30 seconds;
relisting the same heartbeat cannot renew it.

The [picker](controllers/lib/capacity.lua) compares spare parks across all
eligible cells and rings. It discounts backlog and estimates what other shards
may have spent since the last pool update. As capacity runs low, shards start
at different hosts to avoid racing for the same last parks. These preferences
never prevent one shard from borrowing spare capacity.

For comparable capacity, restores favor reported local disks, then the capture
host (which may have a complete copy-on-write shard), recent readers and nearby
storage rings. The picker checks up to 16 candidates plus the home cell and
known disk locations. A remotely readable pool image does not establish that
a saved disk is local. A previous rejected destination is the last fallback.

Each shard rotates among tenants, limits concurrent deliveries per destination
and subtracts outstanding offers from advertised slots. Once a claim reports
a bound VM, pool updates can account for that bind while its disks attach,
before the claim reaches `Ready`. These counts are hints.
Only the destination can allocate a VM. It rechecks the host session, capacity,
VM ownership and disks before binding. It attaches the root last.

## Durable handoff

The [handoff](controllers/lib/handoff.lua) uses separate transactions in the
two tenants. After a lost reply the scheduler retries the same attempt
`(origin tenant UID, Sandbox UID, attempt number)` at the recorded destination.

1. **Reserve.** The scheduler checks all inputs and reserves output names
   together. A new request can reuse recently read Ready inputs in the same
   tenant and namespace. The transaction checks their exact versions before
   pinning public Snapshot UIDs by disk in `status.sources`. A same-name
   replacement cannot redirect a retry or a delegated child.
2. **Offer.** The origin records the destination, attempt, disks and finalizer.
   The scheduler takes the destination pool version before confirming the
   exact `Offered` placement. A successful placement create after taking the
   watched pool version suffices; recovery rechecks the placement with a read.
   It creates the attempt and claim together only if that pool version still
   matches and both names are absent.
3. **Bind.** The pool controller binds the claim to one VM. The scheduler
   pins the claim UID on the attempt, then records `readyClaimUID` and public
   `Ready` together at the origin. The private placement stays `Offered`.
4. **Close.** Only a committed `Closing` placement authorizes claim deletion.
   That write competes with first `Ready`, so a delayed rejection cannot
   discard disks already in use. The scheduler drains the claim and retires
   the attempt before retrying or releasing the Sandbox.
5. **Publish saves.** The scheduler verifies the source Volume UID for each
   capture and waits for the local copy or both stripe mirrors. One origin
   transaction publishes the saved Snapshots and releases unused names.

After `Closing`, the scheduler reads the pool before checking the attempt and
claim. If only the attempt is visible, it verifies claim absence in the same
transaction that revokes the attempt. Retirement changes the pool's
`compute.tenon.io/sandbox-fence` and releases the attempt finalizer together.
This advances the pool version even on retry, so a delayed request cannot
recreate the claim. A deleted pool already invalidates the old version.

## Scheduler shards

[Setup](deploy/fabric.md#install-once) installs one `blip-scheduler` Controller
with 16 workers. Extra Mortise replicas provide lease failover. To divide
placement work, pass `--scheduler-shards N` (1–64) to `setup install`. Each
Controller has its own worker limit and [lease assignment](../mortise/README.md#shards).
Repeat the count on each install. To change it, stop and remove the old
scheduler Controllers before installing the new set.

Each shard watches Sandboxes, placements, claims and pools in every cell.
Tenon partitions Sandboxes by FNV-1a-64 of the origin UID, a zero byte and
the Sandbox UID, modulo the shard count. The scheduler puts the same hash in
`compute.tenon.io/placement-hash` on placements and claims. Every shard needs
all pool summaries and the host and tenant network inventory.

Size for bursts and replay. A new holder can resume from a [Mortise checkpoint](../mortise/README.md#cross-cell-controllers).
Cold starts, membership changes and expired cursors can require a scan.

`make -C blip scale` uses the Lua picker to place four million Sandboxes for
25,000 tenants on 100,000 simulated hosts. It disconnects one of 16 cells
for a million placements, then replays one of 64 scheduler shards. It checks
claim gaps, depleted pools, name reuse and recovery from a serialized
checkpoint. The size check includes scheduled work and 64 watch cursors
(four feeds across 16 cells). RPCs and time are simulated. The rate is
placements per CPU second, not VM boots per second.

The same target also fills one tenant's pools across all 100,000 hosts. It
checks that a disconnected cell contributes no capacity, that its slots come
back exactly once and that 25,000 other tenants can still place work after
the first tenant runs out of slots.

At that size the replay peaked at 515 MiB of sampled Lua heap. After 25,000
more offers the shard restored 358,192 rows and two scheduled keys from a
75.6 MiB checkpoint. Start
global Mortise with `--script-memory 768 --script-timeout 15s` for this shape;
the default 256 MiB heap is too small. Budget separately for each active shard,
checkpoint buffers and watches. The 96 MiB checkpoint limit includes work and
cursors, so check the size with your own names, backlog and pool layout.

[latency.sh](tests/latency.sh) measures submission to claim creation across
three cells, excluding VM binding and boot. Set `RESTORE=1` to clone a shared
root and data Snapshot per tenant. `WORKERS` is per shard.
