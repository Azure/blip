-- A single Mortise transaction reserves every surge and withdrawal. The
-- executor can disappear at any time, including while replacing itself.
local PLANE = "default"
local roles = {"mortise", "tenon", "blip"}
local zones = {"1", "2", "3"}
local nextAction = {Withdrawing = "Drain", Drained = "Retire", Releasing = "Release"}
local retiring = {Transferring = true, Draining = true, Retiring = true, Retired = true}

function changed(watch)
  queue(PLANE, (watch == "slots" or watch == "members") and 1 or 0)
end

local function same(a, b)
  if a == b then return true end
  if type(a) ~= "table" or type(b) ~= "table" then return false end
  for k, v in pairs(a) do if not same(v, b[k]) then return false end end
  for k in pairs(b) do if a[k] == nil then return false end end
  return true
end

local function template(spec, release, plane)
  local role = spec.role
  local artifacts = {[role] = release[role]}
  if role == "mortise" then artifacts.azurevm = release.azurevm end
  if role == "blip" then artifacts.assets = release.assets end
  return {size = spec.size, osDisk = spec.osDisk, release = artifacts,
          monitoring = plane.monitoring, cycle = plane.cycle}
end

local function observe(ctx, pool, entry)
  local i, vm = entry.instance, entry.vm
  local status, st = i.status or {}, vm.status or {}
  local phase = status.phase or "Pending"
  entry.current = not i.spec.temporary and same(i.spec.template, pool.template) and pool.zones[i.spec.zone]
  local operation = get("actions", key(i))
  entry.retiring = retiring[phase] or nextAction[phase]
  if operation then
    local report = operation.status or {}
    if report.result then
      finish(entry, operation)
      ctx.refresh = true
    elseif now() - status.started > ctx.deadline then
      ctx.blocked = key(i) .. ": " .. (report.message or phase)
    end
    return
  end
  if nextAction[phase] or phase == "Pending" then
    issue(ctx, entry, nextAction[phase] or "Enroll")
    ctx.refresh = true
    return
  end
  assert(phase == "Available" or phase == "Joining" or phase == "Ready", "lost operation")
  local ok = healthy(entry)
  local since = ok and (status.availableSince or now())
  if ok and status.observed and now() - status.observed > 30 then since = now() end
  local delay = pool.seconds * (i.spec.canary and 2 or 1)
  local wanted = not ok and "Joining" or now() - since >= delay and "Available" or "Ready"
  if phase ~= wanted or ok and now() - (status.observed or 0) >= 10 then
    patch("instances", key(i), {status = {phase = wanted, availableSince = since or null, observed = now(),
      started = phase ~= wanted and now() or status.started}})
    if phase ~= wanted then
      patch("slots", key(vm), {status = {phase = wanted == "Available" and "Ready" or wanted}})
      ctx.refresh = true
    end
  end
  entry.available = wanted == "Available"
  entry.unhealthy = not ok and phase == "Joining" and now() - status.started > ctx.deadline
  entry.current = entry.current and (st.expires or 0) > now() + 14 * 86400 and not entry.unhealthy
  if entry.unhealthy then ctx.blocked = key(i) .. ": waiting for health" end
end

local function allocate(ctx, p, surplus)
  local role = p.spec.role
  local zone, count
  for _, z in ipairs(p.spec.zones or zones) do
    local n = p.distribution[z] or 0
    if not count or n < count then zone, count = z, n end
  end
  -- A single expiring voter needs a successor in its own failure domain.
  if role == "tenon" then
    for _, e in ipairs(p.entries) do
      local z = e.instance.spec.zone
      if not e.current and (e.vm.status or {}).voter and not p.successors[z] then
        zone, count, p.successors[z] = z, p.distribution[z] or 0, true
        break
      end
    end
  end
  local restore = (p.obj.status or {}).restore
  if restore and p.zones[restore.zone] then zone = restore.zone end
  local limit = role == "blip" and ctx.plane.blipCapacity or 1000
  if role == "blip" then
    -- The network projection fixes the stripe ring of each allocation. Use
    -- the least populated *free* ring, including when only surge is left.
    zone, count = nil, nil
    for n = 0, limit - 1 do
      local z, name = tostring(1+n%3), role .. "-" .. n
      local occupancy = p.distribution[z] or 0
      if p.zones[z] and not ctx.used[name] and (not restore or name == restore.name)
          and (not count or occupancy < count) then zone, count = z, occupancy end
    end
    if not zone then ctx.blocked = "blip: no free fabric allocation in the allowed zones"; return end
  end
  for n = 0, limit - 1 do
    local name = role .. "-" .. n
    if not ctx.used[name] and (not restore or name == restore.name) and (role == "mortise" or tostring(1+n%3) == zone) then
      create("instances", {metadata = {name = name}, spec = {role = role, pool = key(p.obj),
        poolUID = p.obj.metadata.uid, template = p.template, zone = zone, revision = ctx.revision,
        restore = restore, surge = role == "blip" and surplus and not restore or nil,
        canary = p.old > 0 and p.updated == 0}})
      if restore then patch("pools", key(p.obj), {status = {restore = null}}) end
      ctx.used[name] = true
      p.distribution[zone] = (p.distribution[zone] or 0) + 1
      return true
    end
  end
  ctx.blocked = role .. ": no free allocation in zone " .. zone
end

local function withdraw(ctx, p)
  local role = p.spec.role
  local decision = ((p.obj.status or {}).autoscaling or {}).lastDecision or {}
  local candidate = decision.result == "Pending" and decision.desiredReplicas == p.spec.replicas and decision.candidateUID
  if candidate and candidate == p.obj.status.declinedUID then return end
  local chosen, target
  for _, e in ipairs(p.entries) do
    local st = e.vm.status or {}
    -- If all candidates in the surplus ring have declined, wait for a retry.
    -- Taking the last host in another ring would strand striped images.
    local lastInRing = role == "blip" and p.old == 0 and p.distribution[e.vm.spec.zone] == 1
    if not e.retiring and (e.available or e.unhealthy) and now() >= (st.retryAfter or 0)
        and not lastInRing
        and (not candidate or candidate == e.vm.metadata.uid) and (not e.current or p.old == 0) then
      if not st.voter then
        -- When shrinking without a nominated binding, preserve the spread of
        -- the survivors. Reserve earlier withdrawals in this transaction too.
        local prefer = false
        if chosen and p.old == 0 then
          local count, best = p.distribution[e.vm.spec.zone], p.distribution[chosen.vm.spec.zone]
          -- On a manual downsize, undo a recent expansion before disturbing
          -- long-running guests. An autoscaler nomination already pins the UID.
          prefer = count > best or count == best and (e.instance.spec.surge or
            not chosen.instance.spec.surge and (st.joined or 0) > (chosen.vm.status.joined or 0))
        end
        if not chosen or chosen.vm.status.voter or e.unhealthy or prefer then
          chosen, target = e, nil
        end
      elseif not chosen then
        for _, t in ipairs(p.entries) do
          if t.current and t.available and not t.vm.status.voter and t.vm.spec.zone == e.vm.spec.zone then
            chosen, target = e, t
            break
          end
        end
      end
    end
  end
  if not chosen or p.available - (chosen.available and 1 or 0) < p.spec.replicas then return end
  chosen.automatic = candidate ~= nil and candidate ~= false
  chosen.replace = role == "blip" and not chosen.current and not chosen.automatic or nil
  issue(ctx, chosen, target and "Transfer" or "Drain", target)
  chosen.retiring = true
  local z = chosen.instance.spec.zone
  if chosen.current then p.distribution[z] = p.distribution[z] - 1 end
  p.available = p.available - (chosen.available and 1 or 0)
  return true
end

local function reconcile_pool(ctx, p)
  local desired, role = p.spec.replicas, p.spec.role
  local surge = p.spec.maxSurge or 1
  local n = #p.entries
  local status = p.obj.status or {}
  local done = not status.restore and p.updated == desired and n == desired
  local phase = done and "Ready" or "Reconciling"
  if status.phase ~= phase or status.replicas ~= n or status.readyReplicas ~= p.available
      or status.updatedReplicas ~= p.updated then
    patch("pools", key(p.obj), {status = {phase = phase, replicas = n,
      readyReplicas = p.available, updatedReplicas = p.updated}})
  end
  if done then return true end
  if ctx.plane.paused or ctx.busy >= ctx.limit or role ~= "mortise" and p.retiring > 0 then return end
  if status.restore then
    allocate(ctx, p, false)
    ctx.busy = ctx.busy + 1
    return
  end
  -- Replace a canary first. During an initial install fill deficits in parallel.
  local ceiling = math.min(desired + surge, desired + p.old)
  if p.old > 0 and p.updated == 0 then ceiling = math.min(ceiling, p.old + 1) end
  while n < ceiling and ctx.busy < ctx.limit do
    if not allocate(ctx, p, n >= desired) then break end
    n, ctx.busy = n + 1, ctx.busy + 1
  end
  -- Finish membership changes one at a time. No new enrollment while checking
  -- exact Tenon membership. The temporary workers are serving until Mortise is up.
  if role == "tenon" and (p.busy > 0 or n ~= #p.entries or not ctx.workers) then return end
  if role == "blip" and (not ctx.workers or p.busy > 0) then return end
  while ctx.busy < ctx.limit and n - p.retiring > desired and withdraw(ctx, p) do
    ctx.busy, p.retiring = ctx.busy + 1, p.retiring + 1
    if role ~= "mortise" then break end
  end
end

function reconcile()
  local plane = get("planes", PLANE)
  if not plane or plane.metadata.deletionTimestamp then return end
  local spec, s = plane.spec, plane.status or {}
  local strategy = spec.strategy or {}
  local release = get("releases", spec.release)
  local function state(phase, message, updates)
    local fields = updates or {}
    fields.phase, fields.message = phase, message or ""
    for k, v in pairs(fields) do
      if s[k] ~= v and not (s[k] == nil and v == null) then return patch("planes", PLANE, {status = fields}) end
    end
  end
  queue(PLANE, 5)
  if not release or release.metadata.deletionTimestamp or s.targetUID and release.metadata.uid ~= s.targetUID
      or s.currentRelease == spec.release and s.currentUID ~= release.metadata.uid
      or s.currentRelease and s.currentRelease ~= spec.release and release.spec.from ~= s.currentRelease then
    return state("Blocked", "Invalid or replaced release")
  end
  if not s.currentRelease then
    return state("Ready", "", {currentRelease = spec.release, currentUID = release.metadata.uid})
  end
  if spec.release == "bootstrap" then return end
  local ctx = {plane = spec, revision = release.metadata.uid, installer = release.spec.azurevm,
    used = {}, busy = 0, sequence = s.sequence or 0,
    limit = strategy.maxParallel or 8, deadline = strategy.progressDeadlineSeconds or 1200}
  local pools = {}
  for _, obj in ipairs(list("pools", "pools")) do
    local ps, allowed = obj.spec, {}
    for _, z in ipairs(ps.zones or zones) do allowed[z] = true end
    if obj.metadata.deletionTimestamp or ps.replicas < 3
        or ps.role ~= "mortise" and (not allowed["1"] or not allowed["2"] or not allowed["3"])
        or ps.role == "tenon" and ps.replicas > 996
        or ps.role == "blip" and ps.replicas + (ps.maxSurge or 1) > (spec.blipCapacity or 0) then
      return state("Blocked", "Invalid pool bounds or placement: " .. key(obj))
    end
    pools[ps.role] = {spec = ps, obj = obj, entries = {}, distribution = {}, successors = {}, zones = allowed,
      seconds = ps.minReadySeconds or strategy.minReadySeconds or 15, template = template(ps, release.spec, spec),
      available = 0, updated = 0, busy = 0, old = 0, retiring = 0}
  end
  if not pools.tenon or not pools.mortise then return state("Blocked", "Missing control pools") end
  for _, vm in ipairs(list("slots", "slots")) do ctx.used[key(vm)] = true end
  for _, i in ipairs(list("instances", "instances")) do
    local p = pools[i.spec.role]
    if not p or p.obj.metadata.uid ~= i.spec.poolUID or i.metadata.deletionTimestamp then
      return state("Blocked", "Invalid ownership: " .. key(i))
    end
    ctx.used[key(i)] = true
    local e = {instance = i, vm = binding(i)}
    if not e.vm then ctx.refresh = true else
      p.entries[#p.entries+1] = e
      observe(ctx, p, e)
      if e.retiring then p.retiring = p.retiring + 1 end
      if e.available then p.available = p.available + 1 end
      if e.current then
        local z = i.spec.zone
        if not e.retiring then p.distribution[z] = (p.distribution[z] or 0) + 1 end
        if not (e.vm.status or {}).voter then p.successors[z] = true end
        if e.available then p.updated = p.updated + 1 end
      else p.old = p.old + 1 end
      if not e.available and not e.unhealthy then p.busy, ctx.busy = p.busy + 1, ctx.busy + 1 end
    end
  end
  local done = not ctx.refresh
  if done then
    ctx.workers = pools.mortise.available >= pools.mortise.spec.replicas
    for _, role in ipairs(roles) do
      if pools[role] and not reconcile_pool(ctx, pools[role]) then done = false end
    end
  end
  if done then
    return state("Ready", "", {currentRelease = spec.release, currentUID = release.metadata.uid,
      targetRelease = null, targetUID = null, sequence = ctx.sequence})
  end
  local updating = spec.release ~= s.currentRelease
  state(ctx.blocked and "Blocked" or "Reconciling", ctx.blocked, {sequence = ctx.sequence,
    targetRelease = updating and spec.release or null, targetUID = updating and release.metadata.uid or null})
end
