-- Fleet events are hints. Only read the infrastructure tenant pinned by
-- fabric setup, even when another tenant has a Keepalive with the same name.
local NODE = "compute.tenon.io/node"

function changed(_, _, uid, obj)
  local name = key(obj)
  if settings.hosts[name] == uid then queue(name) end
end

local function heartbeat(uid, name, instance)
  local host, lease, pool, guests = begin(uid):reads({"hosts", name}, {"leases", name}, {"pools", name},
                                                    {"guests", "default/mortise-system"})
  local status = host and host.status or {}
  local spec = lease and lease.spec or {}
  local state, at = spec.state or {}, time(spec.renewTime)
  local since = time(state.interval)
  -- Agent and disk health alone do not mean that the replacement can run
  -- work. Require a fresh projection of the common execution pool, including
  -- the local runtime image, from this host session before counting capacity.
  local g = guests and guests.status or {}
  if not host or host.metadata.deletionTimestamp or not status.ready or status.storageOnly
      or (host.metadata.labels or {})[NODE] ~= name or (host.metadata.annotations or {})["compute.tenon.io/drain"]
      or not pool or pool.metadata.deletionTimestamp or (pool.metadata.labels or {})[NODE] ~= name
      or (pool.status or {}).phase ~= "Ready"
      or not lease or lease.metadata.deletionTimestamp or spec.holder ~= name
      or (lease.metadata.labels or {})[NODE] ~= name
      or state.hostUID ~= host.metadata.uid or not status.agent or state.agent ~= status.agent
      or state.startup or not at or not since or since > at or at > now()
      or now() - at >= (spec.durationSeconds or 0)
      or not g.healthy or guests.metadata.deletionTimestamp or not g.heartbeat
      or g.heartbeat < since or g.heartbeat > now() or now() - g.heartbeat >= 30 then return end
  local cap = status.capacity or {}
  return {tenantUID = uid, hostUID = host.metadata.uid, poolUID = pool.metadata.uid,
          cpus = cap.cpus or 0, memoryMiB = cap.memoryMiB or 0,
          sizeGiB = pool.status.sizeGiB or 0, freeMiB = pool.status.freeMiB or 0,
          vmID = instance, at = math.min(at, g.heartbeat), since = since, expires = at + spec.durationSeconds}
end

function reconcile(name)
  local uid = settings.hosts[name]
  if not uid or uid == "" then return end
  -- Condition the platform write on the slot read before crossing cells.
  local tx = begin("")
  local vm = tx:get("slots", name)
  if not vm or vm.metadata.deletionTimestamp or vm.spec.role ~= "blip" or not (vm.status or {}).vmID then return end
  local beat = heartbeat(uid, name, vm.status.vmID)
  if not beat and not vm.status.blip then return end
  tx:patch("slots", name, {status = {blip = beat or null}})
  assert(tx:commit())
end
