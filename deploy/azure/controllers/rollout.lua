-- The plane reserves work; each instance owns its binding, operation and
-- renewable health window. Either reconcile can restart after any commit.
local PLANE = "default"
local roles = {"mortise", "tenon", "blip"}
local zones = {"1", "2", "3"}
local nextAction = {Withdrawing = "Drain", Drained = "Retire", Releasing = "Release"}
local retiring = {Transferring = true, Draining = true, Retiring = true, Retired = true}
local MAX_WORKERS, MAX_SURGE = 64, 16

function changed(watch, meta)
  if watch == "members" then
    local name = meta.name:match("^mortise%.(mortise%-%d+)$")
    if name then queue(name) end
  elseif watch == "instances" or watch == "slots" or watch == "actions" then
    queue(key(meta))
  else
    queue(PLANE)
  end
end

local function valid_release(plane, release)
  local spec, s = plane.spec, plane.status or {}
  return release and not release.metadata.deletionTimestamp
    and (not s.targetUID or release.metadata.uid == s.targetUID)
    and (not s.currentRelease or (s.currentRelease == spec.release and s.currentUID == release.metadata.uid)
         or (s.currentRelease ~= spec.release and release.spec.from == s.currentRelease))
end

function nomination(pool)
  local policy, status = pool.spec.autoscaling, pool.status or {}
  local d = (status.autoscaling or {}).lastDecision or {}
  if policy and not policy.observeOnly and d.result == "Pending" and d.desiredReplicas == pool.spec.replicas
      and d.previousReplicas == d.desiredReplicas + 1 then return d.candidateUID end
end

local function delay(i, pool, strategy)
  return (pool.spec.minReadySeconds or strategy.minReadySeconds or 15) * (i.spec.canary and 2 or 1)
end

local function since(i, vm, deadline)
  if not deadline then return end
  local s = i.status
  -- Accept a still-fresh observation from the previous controller on upgrade.
  local untilAt = s.validUntil or (s.observed or 0) + 30
  if untilAt <= now() or not s.availableSince
      or i.spec.role == "blip" and vm.status.blip.since > s.availableSince then return now() end
  return s.availableSince
end

local function observe(i, vm, pool, strategy)
  local s, st = i.status, vm.status
  local lease = i.spec.role == "mortise" and get("members", "mortise." .. key(i))
  local deadline = healthy_until(i, vm, lease)
  local start = since(i, vm, deadline)
  local due = start and start + delay(i, pool, strategy)
  -- VM consumers need instantaneous readiness. The rollout separately
  -- requires an uninterrupted interval through the join / canary delay.
  local phase = start and "Ready" or "Joining"
  local transition = phase ~= st.phase or s.availableSince ~= start
    or deadline and s.validUntil and deadline < s.validUntil
  if transition or s.phase or deadline ~= s.validUntil then
    patch("instances", key(i), {status = {phase = null, observed = null, availableSince = start or null,
      validUntil = deadline or null, started = transition and now() or s.started}})
    if phase ~= st.phase then patch("slots", key(vm), {status = {phase = phase}}) end
  end
  -- Wake on expiry even if the heartbeat producer disappears. A healthy
  -- renewal only extends this instance's grant, never the global read set.
  if deadline then queue(key(i), deadline - now()) end
  if transition and due then queue(PLANE, due - now()) end
  return transition
end

local function instance(name)
  local i, vm, op, plane = get("instances", name, "slots", name, "actions", name, "planes", PLANE)
  if not i or i.metadata.deletionTimestamp or not plane or plane.metadata.deletionTimestamp
      or not (plane.status or {}).currentRelease or plane.spec.release == "bootstrap" then return end
  local pool, release = get("pools", i.spec.pool, "releases", plane.spec.release)
  if not pool or pool.metadata.deletionTimestamp or pool.metadata.uid ~= i.spec.poolUID
      or pool.spec.role ~= i.spec.role or not valid_release(plane, release) then return end
  assert(binding(i, vm), "lost or foreign provider binding")
  local s = i.status or {}
  if not s.sequence then return queue(PLANE) end -- e.g. a seed awaiting its reservation
  if not vm then assert(not op); return bind(i) end
  local phase, entry = (vm.status or {}).phase, {instance = i, vm = vm}
  if op then
    if not (op.status or {}).result then return end
    finish(entry, op, pool)
  elseif not phase then
    issue(entry, "Enroll", s.sequence, release.spec.azurevm)
  elseif nextAction[phase] then
    -- Complete a reserved withdrawal even if the operator paused scheduling.
    local sequence = plane.status.sequence + 1
    issue(entry, nextAction[phase], sequence)
    patch("planes", PLANE, {status = {sequence = sequence}})
  else
    assert(phase == "Joining" or phase == "Ready", "lost operation")
    if not observe(i, vm, pool, plane.spec.strategy or {}) then return end
  end
  -- An index fences membership only. Advance a pool version atomically with
  -- every lifecycle / availability change. The plane pins that version BEFORE
  -- scanning inventory. An annotation also works on existing pool schemas.
  patch("pools", key(pool), {metadata = {annotations = {
    ["deploy.tenon.io/rollout-change"] = i.metadata.uid .. "/" .. i.metadata.resourceVersion}}})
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
  if role == "tenon" and release.assets then artifacts.tenonInstall = release.assets.tenonInstall end
  if role == "blip" and release.assets then
    local assets = {}
    for k, v in pairs(release.assets) do if k ~= "tenonInstall" then assets[k] = v end end
    if next(assets) then artifacts.assets = assets end
  end
  return {size = spec.size, osDisk = spec.osDisk, release = artifacts,
          monitoring = plane.monitoring, cycle = plane.cycle}
end

local function reserve(ctx)
  ctx.busy, ctx.sequence = ctx.busy + 1, ctx.sequence + 1
  return ctx.sequence
end

local function allocate(ctx, p, surplus)
  local role = p.spec.role
  local restore = (p.obj.status or {}).restore
  local limit = role == "blip" and ctx.plane.blipCapacity or 1000
  -- A Tenon ordinal fixes its rack, and a Blip allocation fixes its stripe
  -- ring. During a near-capacity roll the least populated *new* rack may
  -- still be full of old machines. Choose only among free failure domains.
  local free = {}
  for n = 0, limit - 1 do
    local name = role .. "-" .. n
    if not ctx.used[name] and (not restore or name == restore.name) then
      if role == "mortise" then
        for z in pairs(p.zones) do free[z] = name end
        break
      end
      local z = tostring(1+n%3)
      if not restore or restore.zone == z then free[z] = free[z] or name end
    end
  end
  local zone, count
  for _, z in ipairs(p.spec.zones or zones) do
    local n = p.distribution[z] or 0
    if free[z] and (not count or n < count) then zone, count = z, n end
  end
  if not zone then ctx.blocked = role .. ": no free allocation in the allowed zones"; return end
  -- A single expiring voter needs a successor in its own failure domain.
  if role == "tenon" then
    for _, e in ipairs(p.entries) do
      local z = e.instance.spec.zone
      if free[z] and not e.current and e.vm and (e.vm.status or {}).voter and not p.successors[z] then
        zone, p.successors[z] = z, true
        break
      end
    end
  end
  local name = free[zone]
  create("instances", {metadata = {name = name}, status = {sequence = reserve(ctx)}, spec = {role = role, pool = key(p.obj),
    poolUID = p.obj.metadata.uid, template = p.template, zone = zone, revision = ctx.revision,
    restore = restore, surge = role == "blip" and surplus and not restore or nil,
    canary = p.old > 0 and p.updated == 0}})
  if restore then patch("pools", key(p.obj), {status = {restore = null}}) end
  ctx.used[name] = true
  p.replicas = p.replicas + 1
  p.distribution[zone] = (p.distribution[zone] or 0) + 1
  return true
end

local function pin(entry)
  local name = key(entry.instance)
  expect("instances", name, entry.instance.metadata.resourceVersion)
  expect("slots", name, entry.vm.metadata.resourceVersion)
  expect("actions", name, 0)
end

local function withdraw(ctx, p)
  local role = p.spec.role
  local candidate = nomination(p.obj)
  if candidate and candidate == p.obj.status.declinedUID then return end
  local chosen, target, nominated, witness
  for _, e in ipairs(p.entries) do
    local st = e.vm and e.vm.status or {}
    if e.current and e.available and not e.retiring and not e.witnessed
        and (not witness or (st.joined or 0) > (witness.vm.status.joined or 0)) then witness = e end
    if candidate and e.vm and candidate == e.vm.metadata.uid then nominated = e end
    -- If all candidates in the surplus ring have declined, wait for a retry.
    -- Taking the last host in another ring would strand striped images.
    local lastInRing = role == "blip" and p.old == 0 and p.distribution[e.instance.spec.zone] == 1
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
          if t.current and t.available and not t.retiring and not t.vm.status.voter and t.vm.spec.zone == e.vm.spec.zone then
            chosen, target = e, t
            break
          end
        end
      end
    end
  end
  -- A live scale-in is authorized for exactly one binding. If it disappeared
  -- or is no longer eligible, let capacity roll back rather than drain a peer.
  if candidate and not chosen and (not nominated or not nominated.retiring) then
    patch("pools", key(p.obj), {status = {declinedUID = candidate}})
  end
  if not chosen or p.available - (chosen.available and 1 or 0) < p.spec.replicas then return end
  pin(chosen)
  if target then pin(target) end
  -- Pin a distinct replacement per withdrawal, newest first, even before a
  -- new probe reaches its keyed reconciler. Other grants are fenced by pool.
  if witness then pin(witness); witness.witnessed = true end
  chosen.replace = role == "blip" and not chosen.current and not candidate or nil
  issue(chosen, target and "Transfer" or "Drain", reserve(ctx), ctx.installer, target)
  chosen.retiring = true
  local z = chosen.instance.spec.zone
  if chosen.current then p.distribution[z] = p.distribution[z] - 1 end
  if chosen.current and chosen.available then p.updated = p.updated - 1 end
  p.available = p.available - (chosen.available and 1 or 0)
  return true
end

local function schedule(ctx, p)
  local desired, role = p.spec.replicas, p.spec.role
  local surge = p.spec.maxSurge or 1
  if ctx.plane.paused or ctx.busy >= ctx.limit or role ~= "mortise" and p.retiring > 0 then return end
  if (p.obj.status or {}).restore then
    allocate(ctx, p, false)
    return
  end
  -- Replace a canary first. During an initial install fill deficits in parallel.
  local ceiling = math.min(desired + surge, desired + p.old)
  if p.old > 0 and p.updated == 0 then ceiling = math.min(ceiling, p.old + 1) end
  while p.replicas < ceiling and ctx.busy < ctx.limit do
    if not allocate(ctx, p, p.replicas >= desired) then break end
  end
  -- Finish membership changes one at a time. No new enrollment while checking
  -- exact Tenon membership. The temporary workers are serving until Mortise is up.
  if role == "tenon" and (p.busy > 0 or p.replicas ~= #p.entries or not ctx.workers) then return end
  if role == "blip" and (not ctx.workers or p.busy > 0) then return end
  while ctx.busy < ctx.limit and p.replicas - p.retiring > desired and withdraw(ctx, p) do
    p.retiring = p.retiring + 1
    if role ~= "mortise" then break end
  end
end

local function reconcile_pool(ctx, p)
  local status, desired = p.obj.status or {}, p.spec.replicas
  p.replicas = #p.entries
  local done = not status.restore and p.updated == desired and p.replicas == desired
  if not done then schedule(ctx, p) end
  -- Publish the post-reservation inventory in the very same commit.
  local phase = done and "Ready" or "Reconciling"
  if status.phase ~= phase or status.replicas ~= p.replicas or status.readyReplicas ~= p.available
      or status.updatedReplicas ~= p.updated then
    patch("pools", key(p.obj), {status = {phase = phase, replicas = p.replicas,
      readyReplicas = p.available, updatedReplicas = p.updated}})
  end
  return done
end

local function count(ctx, p, i, vm, lease)
  local s, st = i.status or {}, vm and vm.status or {}
  local phase = st.phase
  local e = {instance = i, vm = vm, retiring = retiring[phase] or nextAction[phase]}
  p.entries[#p.entries+1] = e
  if phase == "Ready" or phase == "Joining" then
    local start = since(i, vm, healthy_until(i, vm, lease))
    e.available = phase == "Ready" and start and now() >= start + delay(i, p.obj, ctx.strategy)
    e.unhealthy = not start and not s.availableSince and phase == "Joining" and now() - s.started > ctx.deadline
    if e.unhealthy then ctx.blocked = key(i) .. ": waiting for health" end
    if s.phase or s.availableSince ~= start or (phase == "Ready") ~= (start ~= nil) then queue(key(i)) end
  elseif s.sequence and (not phase or nextAction[phase]) then
    -- A cold scan also recovers a lost binding/continuation wakeup.
    queue(key(i))
  end
  local z = i.spec.zone
  e.current = not i.spec.temporary and same(i.spec.template, p.template) and p.zones[z]
    and (not st.vmID or (st.expires or 0) > now() + 14 * 86400) and not e.unhealthy
  if e.retiring then p.retiring = p.retiring + 1 end
  if e.available then
    p.available = p.available + 1
    if i.spec.role == "mortise" and st.running.azurevm == ctx.installer then ctx.canInstall = true end
  end
  if e.current then
    if not e.retiring then p.distribution[z] = (p.distribution[z] or 0) + 1 end
    if not st.voter then p.successors[z] = true end
    if e.available then p.updated = p.updated + 1 end
  else p.old = p.old + 1 end
  if not s.sequence then
    ctx.pending[#ctx.pending+1] = i
  elseif not e.available and not e.unhealthy then
    p.busy, ctx.busy = p.busy + 1, ctx.busy + 1
  end
end

function reconcile(name)
  if name ~= PLANE then return instance(name) end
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
  if not valid_release(plane, release) then
    return state("Blocked", "Invalid or replaced release")
  end
  if not s.currentRelease then
    return state("Ready", "", {currentRelease = spec.release, currentUID = release.metadata.uid})
  end
  if spec.release == "bootstrap" then return end
  local ctx = {plane = spec, revision = release.metadata.uid, installer = release.spec.azurevm, strategy = strategy,
    used = {}, pending = {}, busy = 0, sequence = s.sequence or 0,
    limit = math.min(strategy.maxParallel or 8, 16), deadline = strategy.progressDeadlineSeconds or 1200}
  local pools = {}
  for _, obj in ipairs(list("pools", "pools")) do
    expect("pools", key(obj), obj.metadata.resourceVersion)
    local ps, allowed = obj.spec, {}
    for _, z in ipairs(ps.zones or zones) do allowed[z] = true end
    if obj.metadata.deletionTimestamp or ps.replicas < 3 or (ps.maxSurge or 1) > MAX_SURGE
        or ps.role ~= "mortise" and (not allowed["1"] or not allowed["2"] or not allowed["3"])
        or ps.role == "mortise" and ps.replicas > MAX_WORKERS
        or ps.role == "tenon" and ps.replicas > 996
        or ps.role == "blip" and ps.replicas + (ps.maxSurge or 1) > (spec.blipCapacity or 0) then
      return state("Blocked", "Invalid pool bounds or placement: " .. key(obj))
    end
    pools[ps.role] = {spec = ps, obj = obj, entries = {}, distribution = {}, successors = {}, zones = allowed,
      template = template(ps, release.spec, spec),
      available = 0, updated = 0, busy = 0, old = 0, retiring = 0}
  end
  if not pools.tenon or not pools.mortise then return state("Blocked", "Missing control pools") end
  local items, slots = reads({"list", "instances", "instances"}, {"list", "slots", "slots"})
  local byName, workers, checks = {}, {}, {}
  for _, vm in ipairs(slots) do byName[key(vm)], ctx.used[key(vm)] = vm, true end
  for _, i in ipairs(items) do
    local p = pools[i.spec.role]
    local vm, status = byName[key(i)], i.status or {}
    if not p or p.obj.metadata.uid ~= i.spec.poolUID or key(p.obj) ~= i.spec.pool or i.metadata.deletionTimestamp
        or not binding(i, vm) then
      return state("Blocked", "Invalid ownership: " .. key(i))
    end
    ctx.used[key(i)] = true
    local phase = vm and (vm.status or {}).phase
    if i.spec.role == "mortise" and (phase == "Joining" or phase == "Ready") then
      if #checks >= MAX_WORKERS + MAX_SURGE then return state("Blocked", "Too many Mortise workers") end
      checks[#checks+1] = {"get", "members", "mortise." .. key(i)}
      workers[key(i)] = #checks
    elseif not ctx.blocked and (retiring[phase] or phase == "Provisioning")
        and now() - status.started > ctx.deadline then
      local op = get("actions", key(i))
      ctx.blocked = key(i) .. ": " .. (op and (op.status or {}).message or phase)
      queue(key(i))
    end
  end
  -- Lease changes are independent of the instance lifecycle. Revalidate all
  -- serving workers (64 + at most 16 surge) after the paged inventory. No
  -- more yielding reads between checking the health deadlines and reserving.
  local leases = {reads(table.unpack(checks))}
  for _, i in ipairs(items) do count(ctx, pools[i.spec.role], i, byName[key(i)], leases[workers[key(i)]]) end
  local done = #ctx.pending == 0
  if done then
    ctx.workers = pools.mortise.available >= pools.mortise.spec.replicas
    for _, role in ipairs(roles) do
      if pools[role] and not reconcile_pool(ctx, pools[role]) then done = false end
    end
  elseif not spec.paused then
    -- Bootstrap seeds and pre-upgrade allocations have no reservation yet.
    -- Don't fill the window with work waiting for the first matching executor.
    local waiting
    for _, i in ipairs(ctx.pending) do
      if ctx.busy >= ctx.limit then break end
      if i.spec.temporary or i.spec.role == "mortise" or ctx.canInstall then
        expect("instances", key(i), i.metadata.resourceVersion)
        patch("instances", key(i), {status = {sequence = reserve(ctx)}})
      else waiting = true end
    end
    if waiting then reconcile_pool(ctx, pools.mortise) end
  end
  if done then
    return state("Ready", "", {currentRelease = spec.release, currentUID = release.metadata.uid,
      targetRelease = null, targetUID = null, sequence = ctx.sequence})
  end
  local updating = spec.release ~= s.currentRelease
  state(ctx.blocked and "Blocked" or "Reconciling", ctx.blocked, {sequence = ctx.sequence,
    targetRelease = updating and spec.release or null, targetUID = updating and release.metadata.uid or null})
end
