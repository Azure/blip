# Replace a permanently lost stripe pool

Use this only after confirming permanent loss. Keep the original host name,
assignment labels, storage key and state directory. Mirrors restore **published
striped Snapshots**; unsaved Volume writes are lost.

1. Fence the host, stop its workloads and prevent Blip from starting on boot.
   Detach the lost pool's members and cold boot. No `blip-*` mappings may
   remain. Keep the other storage hosts and Mortise running.
2. Verify the old DiskPool's name, node and UID. Request deletion of **only**
   the lost writable Volumes, keeping their finalizers. Annotate the old pool
   with `compute.tenon.io/retire-pool-uid: OLD_UID` and request its deletion
   with `preconditions.uid: OLD_UID`. Don't wait for deletion yet. Wait for
   Mortise to mark the slot offline or replace it, with every chunk covered
   (`Degraded` or `Ready`). Unpublished seeds and non-striped records block
   this procedure.
3. On the cold host run once using its usual configuration:

   ```sh
   blip --node host-a --state-dir /var/lib/blip --retire-pool local=OLD_UID
   ```

   The command moves matching records and shard marks/maps to private
   `retired-OLD_UID/` under the state directory, then releases Blip's pool
   finalizer. It writes no disks outside the state directory. If interrupted,
   retry with the same UID while the old object still has that finalizer.
4. After the old pool disappears, create a **new DiskPool** for the blank
   replacement and restart Blip. Wait for the new UID to be Ready and the
   Snapshots to regain both copies. Create new Volumes from those Snapshots.
   Keep archived records private and out of the active state directory's root.
