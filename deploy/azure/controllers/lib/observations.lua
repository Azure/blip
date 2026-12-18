-- Only aggregate current identities. The watermark is the oldest source in
-- this round; polling a frozen report cannot advance a stabilization window.
local function fresh(o, at)
  if not at or at > now() + 2 or now() - at >= 30 then return false end
  o.watermark = math.min(o.watermark, at)
  return true
end

local function sample(pool)
  return {at = now(), watermark = now(), replicas = pool.spec.replicas,
          ready = (pool.status or {}).readyReplicas or 0, coverage = 0, utilization = 0}
end

local function nodes(pool, slots, o, visit)
  local n = 0
  for _, vm in ipairs(slots) do
    if vm.spec.poolUID == pool.metadata.uid then
      local st = vm.status or {}
      local b = st[pool.spec.role]
      if not vm.metadata.deletionTimestamp and st.phase == "Ready" and st.vmID and b and b.vmID == st.vmID
          and fresh(o, b.at) and visit(vm, b) then n = n + 1 end
    end
  end
  if o.replicas > 0 and n <= o.replicas then o.coverage = n / o.replicas end
end

local function tenon(pool, slots)
  local o, zones = sample(pool), {}
  o.reads, o.writes, o.readLimit, o.writeLimit = 0, 0, 0, 0
  o.storageBytes, o.usedBytes, o.queueFull, o.diskErrors = 0, 0, 0, 0
  o.hottestDisk, o.hottestAPI = 0, 0
  nodes(pool, slots, o, function(vm, b)
    local v = b.values
    if not v or not v.tenon_disk_capacity_bytes or not v.tenon_disk_reserve_bytes
        or not v.tenon_disk_available_bytes or not v.tenon_disk_sample_errors_total or not v.shared_queue
        or not v.tenon_api_reads_running or not v.tenon_api_writes_running
        or (v.tenon_api_reads_limit or 0) <= 0 or (v.tenon_api_writes_limit or 0) <= 0 then return end
    local space = v.tenon_disk_capacity_bytes - v.tenon_disk_reserve_bytes
    if space <= 0 then return end
    local used = math.max(0, v.tenon_disk_capacity_bytes - v.tenon_disk_available_bytes)
    local z = zones[vm.spec.zone] or {space = 0, used = 0, largest = 0, count = 0}
    zones[vm.spec.zone] = z
    z.count = z.count + 1
    z.space, z.used, z.largest = z.space + space, z.used + used, math.max(z.largest, space)
    o.reads, o.writes = o.reads + v.tenon_api_reads_running, o.writes + v.tenon_api_writes_running
    o.readLimit, o.writeLimit = o.readLimit + v.tenon_api_reads_limit, o.writeLimit + v.tenon_api_writes_limit
    o.storageBytes, o.usedBytes = o.storageBytes + space, o.usedBytes + used
    o.queueFull, o.diskErrors = o.queueFull + v.shared_queue, o.diskErrors + v.tenon_disk_sample_errors_total
    o.hottestDisk = math.max(o.hottestDisk, used / space)
    o.hottestAPI = math.max(o.hottestAPI, v.tenon_api_reads_running / v.tenon_api_reads_limit,
                           v.tenon_api_writes_running / v.tenon_api_writes_limit)
    return true
  end)
  if o.coverage == 1 then
    o.utilization = math.max(o.reads / o.readLimit, o.writes / o.writeLimit, o.usedBytes / o.storageBytes)
    -- Keep room to move the retiring replica within its failure domain.
    local largest = 0
    o.zoneRoom = false
    for _, vm in ipairs(slots) do
      if vm.spec.poolUID == pool.metadata.uid and (vm.status or {}).phase == "Ready" and not vm.status.voter then
        local z = zones[vm.spec.zone]
        if z and z.count > largest and z.space > z.largest and z.used <= (z.space - z.largest) * 0.7 then
          largest, o.zoneRoom, o.tailUID = z.count, true, vm.metadata.uid
        end
      end
    end
  end
  return o
end

local function members(slots)
  local reports, requests, names = {}, {}, {}
  for _, vm in ipairs(slots) do
    if vm.spec.role == "mortise" and not vm.metadata.deletionTimestamp and (vm.status or {}).phase == "Ready" then
      names[#names+1] = key(vm)
      requests[#requests+1] = {"leases", "mortise." .. key(vm)}
    end
  end
  local n = #names
  for start = 1, n, 64 do
    local last = math.min(n, start + 63)
    local leases = {begin(""):reads(table.unpack(requests, start, last))}
    for i = start, last do
      local member = leases[i-start+1]
      local s = member and member.spec or {}
      local at = time(s.renewTime)
      if s.holder == names[i] and not member.metadata.deletionTimestamp and at
          and now() - at < (s.durationSeconds or 0) and s.state and not s.state.startup then
        reports[#reports+1] = {at = at, holder = s.holder, state = s.state}
      end
    end
  end
  return reports
end

local function mortise(pool, reports)
  local o, mask, n = sample(pool), 0, 0
  o.running, o.limit, o.runnable, o.oldest, o.busyShards, o.errors, o.waitMs = 0, 0, 0, 0, 0, 0, 0
  for _, r in ipairs(reports) do
    local w = r.state.work
    if w and w.busy and w.busy[2] and w.running and w.ready and w.oldest and w.failures and w.waitMs
        and (w.limit or 0) > 0 and fresh(o, r.at - (w.age or 30)) then
      o.running, o.limit, o.runnable = o.running + w.running, o.limit + w.limit, o.runnable + w.ready
      o.errors, o.waitMs = o.errors + w.failures, o.waitMs + w.waitMs
      o.oldest = math.max(o.oldest, w.oldest)
      mask, n = mask | w.busy[1] | (w.busy[2] << 32), n + 1
    end
  end
  while mask ~= 0 do o.busyShards, mask = o.busyShards + 1, mask & (mask - 1) end
  -- As with the VM probes, an extra ready surge member makes this an
  -- incomplete sample of the desired population, not >100% coverage.
  if o.replicas > 0 and n <= o.replicas then o.coverage = n / o.replicas end
  if n > 0 then o.utilization = o.running / o.limit end
  return o
end

local function schedulers(o, reports)
  -- Several scheduler shards can share one Mortise home. Read each claim
  -- once, including absent ones; its holder must have a live member report.
  local requests, index = {}, {}
  for _, r in ipairs(reports) do
    for _, g in ipairs(r.state.schedulers or {}) do
      if g.synced == 1 and g.shard and g.home and not index[g.home] then
        if math.tointeger(g.home) ~= g.home or g.home < 0 or g.home >= 64 then return end
        requests[#requests+1] = {"leases", "mortise.shard." .. g.home}
        index[g.home] = #requests
      end
    end
  end
  if #requests == 0 then return end
  local claims = {begin(""):reads(table.unpack(requests))}
  local byShard, count = {}, nil
  for _, r in ipairs(reports) do
    for _, g in ipairs(r.state.schedulers or {}) do
      local claim = claims[index[g.home]]
      if g.synced == 1 and g.shard and claim and not claim.metadata.deletionTimestamp
          and (claim.spec or {}).holder == r.holder and fresh(o, g.at) and fresh(o, r.at) then
        if byShard[g.shard] or count and g.shards ~= count then return end
        byShard[g.shard], count = g, g.shards
      end
    end
  end
  local inv = byShard[0]
  if not inv or not count or count < 1 or count > 64 or inv.hosts ~= o.replicas
      or inv.healthy ~= inv.pools or inv.healthy < o.replicas then return end
  o.arrivals, o.departures, o.waiting = 0, 0, 0
  for i = 0, count-1 do
    local g = byShard[i]
    if not g or not g.waiting or not g.arrivals or not g.departures then return end
    o.arrivals, o.departures, o.waiting = o.arrivals + g.arrivals, o.departures + g.departures, o.waiting + g.waiting
  end
  return inv
end

local function idle(uid)
  local tx = begin(uid)
  local pools = tx:list("guests", "gc-virtualmachinepools", "default")
  if #pools == 0 then return false end
  for _, p in ipairs(pools) do
    local s = p.status or {}
    if p.metadata.deletionTimestamp or not s.healthy or s.claimed ~= 0 or s.backlog ~= 0
        or not s.heartbeat or s.heartbeat > now() + 2 or now() - s.heartbeat >= 30 then return false end
  end
  -- Stripe replicas can evacuate; a source snapshot (including the runtime
  -- image) or a single-copy volume would cause the drain to be declined.
  for _, snapshot in ipairs(tx:list("snapshots", "gc-snapshots", "default")) do
    if not (snapshot.metadata.labels or {})["blip.tenon.io/stripe-uid"] then return false end
  end
  return true
end

-- Walk in a stable order across restarts and changes in list order. Resume
-- after a miss, but recheck an idle binding first throughout stabilization.
-- A failed tenant read consumes the same budget as a busy host.
local function nominate(o, prev, candidates, counts, largest)
  local names, eligible = {}, {}
  for _, vm in ipairs(candidates) do
    local b = vm.status.blip
    if counts[vm.spec.zone] == largest and largest > 1 and (vm.status.retryAfter or 0) <= now()
        and o.claimedCPUs < o.cpus - b.cpus and o.claimedMemoryMiB < o.memoryMiB - b.memoryMiB
        and o.storageMiB - o.freeMiB < (o.storageMiB - 1024 * b.sizeGiB) * 0.7 then
      names[#names+1], eligible[key(vm)] = key(vm), vm
    end
  end
  table.sort(names)
  local i = #names
  while i > 0 and prev.idleAfter and names[i] >= prev.idleAfter
      and eligible[names[i]].metadata.uid ~= prev.tailUID do i = i - 1 end
  for _ = 1, math.min(8, #names) do
    if i == 0 then i = #names end
    local vm = eligible[names[i]]
    o.idleAfter = names[i]
    local ok, empty = pcall(idle, vm.status.blip.tenantUID)
    if ok and empty then
      o.tailIdle, o.tailUID = true, vm.metadata.uid
      return true
    end
    i = i - 1
  end
  return false
end

local function blip(pool, slots, reports)
  local o, candidates, counts, largest = sample(pool), {}, {}, 0
  local prev = ((pool.status or {}).autoscaling or {}).observation or {}
  o.tailIdle, o.idleAfter = false, prev.idleAfter
  o.cpus, o.memoryMiB, o.storageMiB, o.freeMiB = 0, 0, 0, 0
  nodes(pool, slots, o, function(vm, b)
    if not b.tenantUID or not b.hostUID or not b.poolUID or (b.expires or 0) <= now()
        or (b.cpus or 0) <= 0 or (b.memoryMiB or 0) <= 0 or (b.sizeGiB or 0) <= 0 or not b.freeMiB then return end
    o.cpus, o.memoryMiB = o.cpus + b.cpus, o.memoryMiB + b.memoryMiB
    o.storageMiB, o.freeMiB = o.storageMiB + b.sizeGiB * 1024, o.freeMiB + b.freeMiB
    local zone = vm.spec.zone
    counts[zone] = (counts[zone] or 0) + 1
    largest = math.max(largest, counts[zone])
    candidates[#candidates+1] = vm
    return true
  end)
  if o.coverage ~= 1 then return o end
  local inv = schedulers(o, reports)
  if not inv then o.coverage = 0; return o end
  o.parked, o.claimed, o.backlog = inv.parked, inv.claimed, inv.backlog
  o.claimedCPUs, o.claimedMemoryMiB = inv.claimed_cpus, inv.claimed_memory_mib
  o.utilization = math.max(o.claimedCPUs / o.cpus, o.claimedMemoryMiB / o.memoryMiB,
    1 - o.freeMiB / o.storageMiB, (o.claimed + o.waiting) / math.max(1, o.claimed + o.parked))
  -- Tenant discovery is only needed for a plausible shrink recommendation.
  return o, function() return nominate(o, prev, candidates, counts, largest) end
end

function observations(pools, slots)
  local out, findIdle = {}, nil
  if pools.tenon then out.tenon = tenon(pools.tenon, slots) end
  if pools.mortise or pools.blip then
    local reports = members(slots)
    if pools.mortise then out.mortise = mortise(pools.mortise, reports) end
    if pools.blip then out.blip, findIdle = blip(pools.blip, slots, reports) end
  end
  return out, findIdle
end
