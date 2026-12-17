-- All decisions, including transitions across VM deletion, live in Tenon. The
-- holder may lose its shard (or be the next machine to drain) at any commit.
local PLANE, ACTION = "default", "current"
local seeds = {"tenon-1", "tenon-2", "tenon-0"}
local seed = {["tenon-0"] = true, ["tenon-1"] = true, ["tenon-2"] = true}
local zones = {"1", "2", "3"}
local FINALIZER = "azure.tenon.io/pool"
local SLOT_LIMIT = 1000
-- Leave room in a transaction for operations, status writes and read conditions.
local BATCH = 160

function changed(watch, meta)
  -- Coalesce heartbeats rather than scan every slot for each worker renewal.
  local heartbeat = watch == "members" or watch == "slots"
  queue(PLANE, heartbeat and 1 or 0)
end

local function update(fields)
  patch("planes", PLANE, {status = fields})
end

local function wait(s, phase, message)
  queue(PLANE, 10)
  if s.phase ~= phase or s.message ~= message then update({phase = phase, message = message}) end
end

local function live(vms, after, seconds)
  for _, name in ipairs(seeds) do
    local vm = vms[name]
    if not vm or not (vm.status or {}).running then return false end
    local beat = vm.status.executor or {}
    if (beat.at or 0) < after or now() - (beat.at or 0) >= 40
        or beat.sha ~= vm.status.running.azurevm then return false end
  end
  local requests, names = {}, {}
  for name, vm in pairs(vms) do
    local st = vm.status or {}
    if st.machine and vm.spec.role == "blip" then
      -- azure-blip-health reads the lease in the host's infrastructure tenant.
      local beat = st.blip or {}
      if not beat.tenantUID or beat.vmID ~= st.vmID or not beat.at or beat.at < after
          or (beat.expires or 0) <= now() or not beat.since or now() - beat.since < (seconds or 0) then return false end
    elseif st.machine and (seed[name] or vm.spec.role == "mortise") then
      local holder = seed[name] and "mortise-" .. name:sub(7) or name
      local lease = "mortise." .. holder
      names[#names+1] = holder
      requests[#requests+1] = seed[name] and {"get", "members", lease} or {"peek", "get", "members", lease}
    end
  end
  for i = 1, #names, BATCH do
    local last = math.min(i+BATCH-1, #names)
    local leases = {reads(table.unpack(requests, i, last))}
    for j = i, last do
      local member = leases[j-i+1]
      local lease = member and member.spec or {}
      local stamp = time(lease.renewTime) or 0
      if lease.holder ~= names[j] or member.metadata.deletionTimestamp or (lease.state or {}).startup
          or stamp < after or now() - stamp >= (lease.durationSeconds or 0) then return false end
    end
  end
  return true
end

local function create_action(name, req, vm)
  if vm then
    local st = vm.status or {}
    req.node, req.uid, req.size = key(vm), vm.metadata.uid, vm.spec.size
    req.poolUID, req.zone = vm.spec.poolUID, vm.spec.zone
    req.vmID, req.machine, req.expected = st.vmID, st.machine, st.running
    patch("slots", key(vm), {status = {phase = req.action, message = ""}})
  end
  create("actions", {metadata = {name = name}, spec = {request = req}})
end

local function issue(s, req, vm)
  req.sequence = (s.sequence or 0) + 1
  create_action(ACTION, req, vm)
  update({sequence = req.sequence, phase = req.action, node = req.node or null,
    component = req.component or null, started = now(), message = "", pending = null})
  queue(PLANE, 10)
end

local function recheck(req)
  return {action = "Check", node = req.node, uid = req.uid, canary = req.canary,
          replace = req.replace, cycle = req.cycle, verify = req.verify, enrolled = req.enrolled,
          removed = req.removed, cleanup = req.cleanup}
end

local function observed(req, result)
  local st = {phase = "Ready", message = "", running = result.running}
  if req.action == "Enroll" or req.action == "Attach" then
    st.monitoring = result.monitoring or null
    st.osDisk = result.osDisk or null
    if result.osDisk then st.staged = null end
  end
  if req.action == "Stage" then
    st.staged = req.releaseUID
  elseif req.action == "Renew" then
    st.expires = result.expires
  else
    st.vmID, st.machine, st.privateIP = result.vmID, result.machine, result.privateIP
    st.expires = result.expires
    if req.action == "Enroll" then st.replace, st.cycle = req.replace, req.cycle end
  end
  return st
end

local function read_set(watch, keys)
  local requests, names = {}, {}
  for name in pairs(keys) do
    requests[#requests+1], names[#names+1] = {"get", watch, name}, name
  end
  local objects = {reads(table.unpack(requests))}
  local by_name = {}
  for i, name in ipairs(names) do by_name[name] = objects[i] end
  return by_name
end

local function finish(s, req, result, vm)
  local a, st = req.action, {phase = "Ready", message = ""}
  local change = {phase = "Reconciling", message = "", node = null, component = null,
                  started = null, waitingSince = null}
  local next_step
  if result.missing then
    -- Repair the last applied template, not a newer desired size or release.
    local missing = get("slots", result.missing)
    if not missing or missing.metadata.uid ~= result.uid then return wait(s, "Blocked", "Lost slot") end
    if missing.spec.role == "blip" and missing.status.osDisk then
      return wait(s, "Blocked", "Lost local Blip storage on " .. result.missing .. "; verify snapshot coverage")
    end
    next_step = {action = "Attach", node = result.missing, uid = result.uid, repair = true,
                 osDisk = missing.status.osDisk, monitoring = missing.status.monitoring}
    if a == "Check" and (req.node or req.enrolled or req.removed) and not s.resume then
      change.resume = recheck(req)
    end
  elseif a == "Check" then
    if req.enrolled then
      local members = read_set("slots", req.enrolled)
      for name, uid in pairs(req.enrolled) do
        if not members[name] or members[name].metadata.uid ~= uid or members[name].metadata.deletionTimestamp then
          return wait(s, "Blocked", "Lost enrollment slot " .. name)
        end
      end
      for name in pairs(req.enrolled) do patch("slots", name, {status = st}) end
    end
    change.checked, change.recovery = now(), null
    if req.verify then change.verified = req.verify end
    if vm then st.replace, st.cycle = req.replace, req.cycle end
    if req.cleanup then
      next_step = {action = "Cleanup", node = req.node, cleanup = req.cleanup}
    elseif s.resume then next_step, change.resume = s.resume, null end
  elseif a == "Cleanup" then
    if result.cleaned ~= req.cleanup.disk then return wait(s, "Blocked", "Unconfirmed old disk deletion") end
  elseif a == "Enroll" or a == "Attach" or a == "Stage" or a == "Renew" then
    change.verified = null
    st = observed(req, result)
    if a == "Attach" or a == "Renew" or result.provisioned then
      next_step = {action = "Check", node = req.node, replace = req.replace, cycle = req.cycle}
      if a == "Attach" and result.osDisk and req.resources and req.resources.disk then
        next_step.cleanup = {machine = req.machine, disk = req.resources.disk}
      end
    elseif a == "Enroll" then
      change.checked = null
    end
  elseif a == "Activate" then
    change.verified = null
    st.running = result.running
    next_step = {action = "Check", node = req.node, canary = req.canary}
    if result.restored then
      change.restored = {node = req.node, retry = req.retry or ""}
    else
      change.canaries = {[req.component] = req.releaseUID}
    end
  elseif a == "Drain" and result.declined then
    if not req.withdrawUntil or not req.remove or vm.spec.role ~= "blip" or result.declined ~= req.vmID then
      return wait(s, "Blocked", "Unexpected withdrawal refusal")
    end
    local pool = get("pools", vm.spec.pool)
    local d = pool and ((pool.status or {}).autoscaling or {}).lastDecision
    if pool and pool.metadata.uid == req.poolUID and d and d.started == req.decision then
      local restore = pool.spec.replicas == d.desiredReplicas and not pool.metadata.deletionTimestamp
      patch("pools", key(pool), {spec = restore and {replicas = d.previousReplicas} or nil,
        status = {autoscaling = {lastDecision = {result = "Declined", finished = now()}, recommendation = null}}})
    end
    change.checked = null
  elseif a == "Drain" or a == "Retire" then
    if (a == "Drain" and (result.drained ~= req.vmID or not result.resources))
        or (a == "Retire" and result.retired ~= req.vmID) then
      return wait(s, "Blocked", "Unconfirmed handoff for " .. req.node)
    end
    next_step = {action = a == "Drain" and "Retire" or (req.remove and "Release" or "Attach"),
                 node = req.node, replace = req.replace, cycle = req.cycle, newSize = req.newSize,
                 remove = req.remove, resources = result.resources or req.resources,
                 monitoring = req.monitoring, osDisk = req.osDisk}
  elseif a == "Release" then
    if seed[req.node] or not req.remove or result.released ~= req.vmID then
      return wait(s, "Blocked", "Invalid slot release")
    end
    delete("slots", req.node)
    vm, next_step, change.verified = nil, {action = "Check", removed = req.node}, null
  else
    error("unknown action " .. a)
  end
  if next_step then
    next_step.uid = next_step.uid or req.uid
    change.pending, change.recovery = next_step, now()
    st.phase = "Recovering"
  end
  if vm then
    patch("slots", key(vm), {status = st, spec = a == "Attach" and {size = req.newSize, osDisk = result.osDisk} or nil})
  end
  delete("actions", ACTION)
  update(change)
end

local function dispatch(s, spec, vms, req, vm)
  -- Pin the VM template in the operation. A retry on a different executor
  -- must finish that request even if the desired configuration has changed.
  if req.action == "Enroll" then
    req.monitoring, req.osDisk = spec.monitoring, vm.spec.osDisk
  elseif req.action == "Check" then
    req.seconds = (spec.strategy or {}).minReadySeconds or 30
    if req.canary then req.seconds = req.seconds * 2 end
    if not vm and not req.enrolled and not req.removed then req.seconds = 2 end
    req.count = 0
    for _, slot in pairs(vms) do
      if (slot.status or {}).machine then req.count = req.count + 1 end
    end
  end
  issue(s, req, vm)
end

local function parallelism(spec)
  return (spec.strategy or {}).maxParallel or 4
end

local function enrollment(pool)
  if not pool or pool.metadata.deletionTimestamp then return end
  local spec = pool.spec
  return table.concat({pool.metadata.uid, spec.replicas, spec.size, spec.osDisk or "", table.concat(spec.zones or zones)}, ":")
end

-- Only independent non-disruptive actions use slot-named operations. Keep a
-- durable sliding window: a slow ARM request occupies just its own lane. A
-- change of shard holder reconstructs the window from the same transaction.
local function parallel(s, spec, vms, batch)
  local active = batch.active or {}
  local outstanding, expired, message = 0, false, ""
  if next(active) then
    local ops = read_set("actions", active)
    local done = {}
    for name, entry in pairs(active) do
      local op, vm = ops[name], vms[name]
      local req = op and op.spec.request
      if not req or op.metadata.deletionTimestamp or req.sequence ~= entry.sequence or req.node ~= name
          or req.action ~= batch.action or req.uid ~= entry.uid or not vm or vm.metadata.uid ~= entry.uid then
        return wait(s, "Blocked", "Lost or replaced parallel operation or slot " .. name)
      end
      local report = op.status or {}
      if report.result then
        done[name] = op
      else
        outstanding = outstanding + 1
        if now() - entry.started > ((spec.strategy or {}).progressDeadlineSeconds or 900) then
          expired, message = true, name .. ": progress deadline exceeded"
        elseif message == "" and report.message and report.message ~= "" then
          message = name .. ": " .. report.message
        end
      end
    end
    if next(done) then
      local delta = {active = {}}
      for name, op in pairs(done) do
        local req, result = op.spec.request, op.status.result
        if result.missing then
          delta.repair = true -- settle the other lanes before inventory and repair
          patch("slots", name, {status = {phase = "Recovering"}})
        else
          local st = observed(req, result)
          if result.provisioned then
            st.phase = "Recovering"
            delta.enrolled = delta.enrolled or {}
            delta.enrolled[name] = req.uid
          end
          patch("slots", name, {status = st})
        end
        delete("actions", name)
        delta.active[name] = null
      end
      return update({parallel = delta, verified = null})
    end
  end

  local limit = parallelism(spec)
  -- A scale-in or template change stops admission immediately. Finish the
  -- claims already handed out, then plan again after their shared barrier.
  for name, pinned in pairs(batch.pools or {}) do
    if enrollment(get("pools", name)) ~= pinned then limit = 0 end
  end
  local sequence, added = s.sequence or 0, {}
  if not spec.paused and not batch.repair and limit > 1 then
    for _, entry in ipairs(batch.slots) do
      if outstanding >= limit then break end
      local name = entry.name
      local vm = vms[name]
      if vm and vm.metadata.uid == entry.uid and not vm.metadata.deletionTimestamp and not active[name] then
        local st, req = vm.status or {}, nil
        if batch.action == "Stage" and st.machine and st.staged ~= batch.releaseUID then
          req = {action = "Stage", release = batch.release, releaseUID = batch.releaseUID}
        elseif batch.action == "Enroll" and not seed[name] and not st.machine then
          req = {action = "Enroll", release = batch.release, cycle = spec.cycle or "", monitoring = spec.monitoring,
                 replace = vm.spec.replace or "", osDisk = vm.spec.osDisk}
        end
        if req then
          sequence, outstanding = sequence + 1, outstanding + 1
          req.sequence = sequence
          create_action(key(vm), req, vm)
          added[key(vm)] = {sequence = sequence, uid = vm.metadata.uid, started = now()}
        end
      end
    end
  end
  if next(added) then
    local delta = s.parallel and {} or batch
    delta.active = added
    return update({parallel = delta, sequence = sequence, phase = batch.action, message = message})
  end
  if outstanding > 0 then return wait(s, expired and "Blocked" or batch.action, message) end
  local change = {parallel = null, phase = "Reconciling", message = ""}
  if batch.action == "Enroll" then change.checked = null end
  if batch.enrolled or batch.repair then
    change.pending, change.recovery = {action = "Check", enrolled = batch.enrolled}, now()
  end
  update(change)
end

-- Snapshot the next bounded window, including the UID of every candidate.
local function start(s, spec, vms, order, action, release, id)
  local batch = {action = action, release = release, releaseUID = id, slots = {}}
  for _, name in ipairs(order) do
    local vm = vms[name]
    local st = vm.status or {}
    if (action == "Enroll" and not st.machine) or (action == "Stage" and st.staged ~= id) then
      if parallelism(spec) == 1 then
        local req = {action = action, release = release, releaseUID = id}
        if action == "Enroll" then req.cycle, req.replace = spec.cycle or "", vm.spec.replace or "" end
        return dispatch(s, spec, vms, req, vm)
      end
      if action == "Enroll" then
        local pool = vm.spec.pool
        batch.pools = batch.pools or {}
        batch.pools[pool] = batch.pools[pool] or enrollment(get("pools", pool))
      end
      batch.slots[#batch.slots+1] = {name = name, uid = vm.metadata.uid}
      if #batch.slots == BATCH then break end
    end
  end
  return parallel(s, spec, vms, batch)
end

local function configured(st, desired)
  local current = st.monitoring
  if not current or not desired then return current == desired end
  return current.identityID == desired.identityID and current.clientID == desired.clientID
      and current.writeURL == desired.writeURL
end

-- Only called at the quiescent edge of rollout, with all pool versions
-- conditioned. Consume one recommendation, preferring growth over contraction.
local function scale(spec, pools, vms)
  local candidate, desired, reason
  for _, role in ipairs({"tenon", "mortise", "blip"}) do
    local pool = pools[role]
    if pool and not pool.metadata.deletionTimestamp then
      local a = (pool.status or {}).autoscaling or {}
      local p, d, r, o = pool.spec.autoscaling, a.lastDecision, a.recommendation, a.observation
      local n = pool.spec.replicas
      if d and d.result == "Pending" then
        patch("pools", key(pool), {status = {autoscaling = {recommendation = null,
          lastDecision = {result = d.desiredReplicas == n and "Ready" or "Superseded", finished = now()}}}})
        return
      elseif not p and next(a) then
        patch("pools", key(pool), {status = {autoscaling = null}})
        return
      elseif p and not p.observeOnly and r and r.ready and o and o.coverage == 1 and o.ready == n
          and now() >= o.at and now() - o.at <= 25 and now() - o.watermark < 40
          and (not d or o.at > d.finished) then
        local stamp, invalid = capacity_policy(pool, spec)
        local grow = r.replicas > n
        local tail = vms["blip-" .. (n-1)]
        if not invalid and stamp == r.policy and (grow and r.replicas <= p.maxReplicas
            or r.replicas == n-1 and r.replicas >= p.minReplicas and (role ~= "blip"
              or o.tailIdle and tail and tail.metadata.uid == o.tailUID)) then
          if not candidate or grow and desired < candidate.spec.replicas then
            candidate, desired, reason = pool, r.replicas, r.reason
          end
        end
      end
    end
  end
  if candidate then
    local decision = {started = now(), previousReplicas = candidate.spec.replicas,
        desiredReplicas = desired, reason = reason, result = "Pending", finished = null}
    patch("pools", key(candidate), {spec = {replicas = desired},
      status = {autoscaling = {lastDecision = decision, recommendation = null}}})
  end
end

local function rollout(s, spec, vms, old, target, order, desired, remove, pools)
  local id, digests = target.metadata.uid, target.spec
  local coordinatorReady = true
  for _, name in ipairs(seeds) do
    if vms[name].status.running.coordinator ~= digests.tenon then coordinatorReady = false end
  end
  for _, name in ipairs(order) do
    if not (vms[name].status or {}).machine then
      return start(s, spec, vms, order, "Enroll", coordinatorReady and digests or old.spec)
    end
  end
  if not s.checked or now() - s.checked >= 60 then
    return dispatch(s, spec, vms, {action = "Check"})
  end
  if not live(vms, 0) then return wait(s, "Blocked", "Waiting for service heartbeats") end
  if s.restored then
    if s.restored.retry == (spec.retry or "") then
      return wait(s, "Blocked", "AzureVM restored on " .. s.restored.node .. "; change spec.retry to retry")
    end
    return update({restored = null, phase = "Reconciling", message = "", checked = null})
  end
  if remove then
    local req = {action = "Drain", remove = true}
    if remove.spec.role == "blip" then
      local pool = pools.blip
      local d = ((pool.status or {}).autoscaling or {}).lastDecision
      if d and d.result == "Pending" and d.desiredReplicas == pool.spec.replicas
          and d.previousReplicas == d.desiredReplicas + 1 and key(remove) == "blip-" .. d.desiredReplicas then
        req.withdrawUntil, req.decision = now() + 180, d.started
      end
    end
    return dispatch(s, spec, vms, req, remove)
  end
  for _, name in ipairs(order) do
    local vm = vms[name]
    if (vm.status.expires or 0) <= now() + 30 * 86400 then
      return dispatch(s, spec, vms, {action = "Renew"}, vm)
    end
  end
  if s.targetRelease then
    for _, name in ipairs(order) do
      if vms[name].status.staged ~= id then return start(s, spec, vms, order, "Stage", digests, id) end
    end
    for _, component in ipairs({"coordinator", "node", "mortise", "blip", "azurevm"}) do
      local sha = (component == "coordinator" or component == "node") and digests.tenon or digests[component]
      for _, name in ipairs(order) do
        local vm = vms[name]
        if vm.status.running[component] and vm.status.running[component] ~= sha then
          return dispatch(s, spec, vms, {action = "Activate", component = component, sha = sha,
            canary = (s.canaries or {})[component] ~= id, releaseUID = id, retry = spec.retry}, vm)
        end
      end
    end
    if s.verified ~= id then return dispatch(s, spec, vms, {action = "Check", verify = id}) end
    return update({phase = "Verified", currentRelease = s.targetRelease, currentUID = id,
      targetRelease = null, targetUID = null, verified = null})
  end
  for _, name in ipairs(order) do
    local vm = vms[name]
    if vm.spec.size ~= desired[name].size or vm.status.replace ~= (vm.spec.replace or "")
        or vm.status.cycle ~= (spec.cycle or "") or vm.status.osDisk ~= desired[name].osDisk
        or not configured(vm.status, spec.monitoring) then
      if not desired[name].osDisk and (vm.status.osDisk or not configured(vm.status, spec.monitoring)) then
        return wait(s, "Blocked", "Set LocalNVMe and a compatible size on pool " .. vm.spec.pool)
      end
      return dispatch(s, spec, vms, {action = "Drain", cycle = spec.cycle or "",
        osDisk = desired[name].osDisk, monitoring = spec.monitoring,
        replace = vm.spec.replace or "", newSize = desired[name].size}, vm)
    end
  end
  if s.phase ~= "Ready" or s.totalNodes ~= #order or s.cycle ~= (spec.cycle or "") or s.vmTemplateVersion ~= 1 then
    update({phase = "Ready", totalNodes = #order, cycle = spec.cycle or "", message = "", vmTemplateVersion = 1})
  elseif not pools.changed then
    scale(spec, pools, vms)
  end
  queue(PLANE, 60)
end

local function summary(pool, status)
  for field, value in pairs(status) do
    if (pool.status or {})[field] ~= value then
      patch("pools", key(pool), {status = status})
      return true
    end
  end
end

-- The first three storage ordinals and the co-located Mortise identities
-- belong to bootstrap. Tenon uses ordinal % 3 as its failure domain: select
-- matching ordinals even when a pool only uses a subset of the zones.
local function template(pool, i)
  local spec = pool.spec
  local z = spec.zones or zones
  local n, zone = i, z[i % #z + 1]
  if spec.role == "tenon" then
    if i < 3 then zone = zones[i+1]
    else
      zone = z[(i-3) % #z + 1]
      n = 3 + (i-3) // #z * 3 + tonumber(zone) - 1
    end
  end
  if n >= SLOT_LIMIT then return end
  if spec.role == "mortise" then n = n + #seeds end
  return spec.role .. "-" .. n, {role = spec.role, size = spec.size, zone = zone,
    pool = key(pool), poolUID = pool.metadata.uid, osDisk = spec.osDisk}
end

local function plan(s, vms, blipCapacity, monitoring)
  local pools, desired, order, counts = {}, {}, {}, {}
  for _, pool in ipairs(list("pools", "pools")) do
    -- The index pins membership, not changes to an existing pool's spec.
    expect("pools", key(pool), pool.metadata.resourceVersion)
    local role, used = pool.spec.role, {}
    local function invalid(reason)
      summary(pool, {phase = "Blocked", message = reason})
      return wait(s, "Blocked", key(pool) .. ": " .. reason)
    end
    if pools[role] then return invalid("Duplicate pool") end
    if pool.metadata.deletionTimestamp and role == "tenon" then return invalid("Cannot delete the seed pool") end
    if role == "tenon" and pool.spec.replicas < 3 then return invalid("Tenon requires three seeds") end
    for _, zone in ipairs(pool.spec.zones or zones) do
      if used[zone] then return invalid("Duplicate zone") end
      used[zone] = true
    end
    pools[role] = pool
    counts[role] = {replicas = 0, readyReplicas = 0, updatedReplicas = 0, message = ""}
    local replicas = pool.metadata.deletionTimestamp and 0 or pool.spec.replicas
    -- Bootstrap enrolls blip-0 through blip-(capacity-1). Reject the whole
    -- scale-out before creating slots or handing any of them to an executor.
    if role == "blip" and replicas > blipCapacity then
      return invalid("Blip replicas exceed enrolled capacity of " .. blipCapacity)
    end
    for i = 0, replicas-1 do
      local name, spec = template(pool, i)
      if not name then return invalid("Too many replicas for the selected zones") end
      desired[name] = spec
      if not seed[name] then order[#order+1] = name end
    end
  end
  if not pools.tenon then return wait(s, "Blocked", "Missing Tenon pool") end
  local remove, spare
  for name, vm in pairs(vms) do
    local role, n = name:match("^(%a+)%-(%d+)$")
    local pool, count = pools[role], counts[role]
    local first = role == "mortise" and #seeds or 0
    local limit = role == "blip" and blipCapacity or SLOT_LIMIT
    local ordinal = tonumber(n)
    if not pool or vm.spec.role ~= role or vm.spec.pool ~= key(pool) or vm.spec.poolUID ~= pool.metadata.uid
        or tostring(ordinal) ~= n or ordinal < first or ordinal >= first + limit or vm.metadata.deletionTimestamp then
      return wait(s, "Blocked", "Unowned, invalid or deleting slot " .. name)
    end
    count.replicas = count.replicas + 1
    local want, st = desired[name], vm.status or {}
    if st.phase == "Ready" then
      count.readyReplicas = count.readyReplicas + 1
      if want and vm.spec.size == want.size and vm.spec.zone == want.zone
          and st.osDisk == want.osDisk and configured(st, monitoring) then
        count.updatedReplicas = count.updatedReplicas + 1
      end
    end
    if not want or vm.spec.zone ~= want.zone then
      if seed[name] then return wait(s, "Blocked", "Cannot move seed " .. name) end
      if not st.machine then
        if st.vmID or st.phase then return wait(s, "Blocked", "Incomplete slot " .. name) end
        spare = vm
      elseif not remove or ordinal > tonumber(key(remove):match("%d+$")) then remove = vm end
    end
  end
  local changed
  for role, pool in pairs(pools) do
    local c = counts[role]
    local keep, held = {}, false
    for _, f in ipairs(pool.metadata.finalizers or {}) do
      if f == FINALIZER then held = true else keep[#keep+1] = f end
    end
    if pool.metadata.deletionTimestamp then
      if held and c.replicas == 0 then
        patch("pools", key(pool), {metadata = {finalizers = #keep > 0 and keep or null}})
        return
      end
      c.phase = "Draining"
    elseif not held then
      keep[#keep+1] = FINALIZER
      patch("pools", key(pool), {metadata = {finalizers = keep}})
      return
    else
      c.phase = (c.replicas == pool.spec.replicas and c.updatedReplicas == c.replicas) and "Ready" or "Reconciling"
    end
    changed = summary(pool, c) or changed
  end
  pools.changed = changed
  if spare then return delete("slots", key(spare)) end
  local added = 0
  for _, name in ipairs(seeds) do order[#order+1] = name end
  for _, name in ipairs(order) do
    if not vms[name] then
      if seed[name] and s.currentRelease then return wait(s, "Blocked", "Lost seed slot " .. name) end
      create("slots", {metadata = {name = name}, spec = desired[name]})
      added = added + 1
      if added == BATCH then return end
    end
  end
  if added == 0 then return order, desired, remove, pools end
end

function reconcile(k)
  if k ~= PLANE then return end
  local cp, op = get("planes", PLANE, "actions", ACTION)
  if not cp or cp.metadata.deletionTimestamp then return end
  local s, spec = cp.status or {}, cp.spec
  if s.parallel and (op or s.started or s.pending) then return wait(s, "Blocked", "Overlapping operations") end
  if op then
    local req, report = op.spec.request, op.status or {}
    if not s.started or req.sequence ~= s.sequence or op.metadata.deletionTimestamp then
      return wait(s, "Blocked", "Unexpected operation sequence")
    end
    if not report.result then
      local expired = now() - s.started > ((spec.strategy or {}).progressDeadlineSeconds or 900)
      return wait(s, expired and "Blocked" or req.action,
        report.message or (expired and "Progress deadline exceeded" or ""))
    end
    local vm = req.node and get("slots", req.node)
    if req.node and (not vm or vm.metadata.uid ~= req.uid or vm.metadata.deletionTimestamp) then
      return wait(s, "Blocked", "Slot replaced during operation")
    end
    if req.action == "Check" and not report.result.missing then
      local vms = {}
      for _, slot in ipairs(list("slots", "slots")) do vms[key(slot)] = slot end
      if live(vms, s.recovery or 0, req.seconds) then return finish(s, req, report.result, vm) end
      -- A replica can disappear between the executor's inventory and this
      -- commit. Never wait forever on an old success or reuse it after repair.
      local reason = "Waiting for fresh service heartbeats"
      if not s.waitingSince then
        queue(PLANE, 10)
        return update({waitingSince = now(), phase = "Blocked", message = reason})
      elseif now() - s.waitingSince >= 40 then
        delete("actions", ACTION)
        return update({pending = recheck(req), waitingSince = null, checked = null, started = null})
      end
      return wait(s, "Blocked", reason)
    end
    return finish(s, req, report.result, vm)
  end
  if s.started then return wait(s, "Blocked", "Missing in-flight operation") end
  local vms = {}
  for _, vm in ipairs(list("slots", "slots")) do vms[key(vm)] = vm end
  if s.parallel then return parallel(s, spec, vms, s.parallel) end
  if s.pending then
    local vm = vms[s.pending.node]
    if s.pending.node and (not vm or vm.metadata.uid ~= s.pending.uid or vm.metadata.deletionTimestamp) then
      return wait(s, "Blocked", "Lost recovery slot")
    end
    return dispatch(s, spec, vms, s.pending, vm)
  end
  if spec.paused then return wait(s, "Paused", "") end
  local order, desired, remove, pools = plan(s, vms, spec.blipCapacity or 0, spec.monitoring)
  if not order then return end
  local old = get("releases", s.currentRelease or spec.bootstrap)
  if not old or old.metadata.deletionTimestamp or (s.currentUID and old.metadata.uid ~= s.currentUID) then
    return wait(s, "Blocked", "Missing or replaced current release")
  end
  if not s.currentRelease then
    return update({currentRelease = spec.bootstrap, currentUID = old.metadata.uid, phase = "Initializing"})
  end
  for _, name in ipairs(seeds) do
    local vm = vms[name]
    if not (vm.status or {}).machine then
      return dispatch(s, spec, vms, {action = "Enroll", release = old.spec, cycle = "", replace = ""}, vm)
    end
  end
  local target = old
  if s.targetRelease or spec.release ~= s.currentRelease then
    target = get("releases", s.targetRelease or spec.release)
    if not target or target.metadata.deletionTimestamp or target.spec.from ~= s.currentRelease
        or (s.targetUID and target.metadata.uid ~= s.targetUID) then
      return wait(s, "Blocked", "Missing, replaced or incompatible target release")
    end
    if not s.targetRelease then
      return update({phase = "Preflight", targetRelease = spec.release, targetUID = target.metadata.uid,
        checked = null, message = ""})
    end
  end
  rollout(s, spec, vms, old, target, order, desired, remove, pools)
end
