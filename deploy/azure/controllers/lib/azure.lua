-- A binding lasts for one ComponentInstance UID. Names are reusable network
-- allocations, never authority to adopt a VM or consume an old operation.
function binding(instance)
  local name, s = key(instance), instance.spec
  local vm = get("slots", name)
  if not vm then
    assert(not instance.status or not instance.status.bindingUID, "lost provider binding")
    create("slots", {metadata = {name = name}, spec = {instanceUID = instance.metadata.uid,
      role = s.role, pool = s.pool, poolUID = s.poolUID, zone = s.zone,
      size = s.template.size, osDisk = s.template.osDisk, owner = s.owner}})
    return
  end
  assert(vm.spec.instanceUID == instance.metadata.uid and not vm.metadata.deletionTimestamp
    and vm.spec.poolUID == s.poolUID and vm.spec.role == s.role and vm.spec.zone == s.zone
    and (not instance.status or not instance.status.bindingUID or instance.status.bindingUID == vm.metadata.uid),
    "foreign provider binding")
  return vm
end

function issue(ctx, entry, action, target)
  local i, vm = entry.instance, entry.vm
  local st, spec = vm.status or {}, vm.spec
  local t = i.spec.template
  ctx.sequence = ctx.sequence + 1
  local req = {action = action, sequence = ctx.sequence, node = key(vm), uid = vm.metadata.uid,
    instanceUID = i.metadata.uid, poolUID = spec.poolUID, size = spec.size, zone = spec.zone,
    osDisk = spec.osDisk, vmID = st.vmID, machine = st.machine, expected = st.running,
    resources = st.resources, remove = action ~= "Enroll", temporary = i.spec.temporary,
    restore = action == "Enroll" and i.spec.restore or nil, replace = entry.replace,
    voter = st.voter or action == "Enroll" and i.spec.voter or nil, monitoring = t.monitoring, release = t.release}
  if target then
    req.target = {name = key(target.vm), uid = target.vm.metadata.uid, vmID = target.vm.status.vmID}
  end
  -- An incumbent can install the first new executor, which in turn installs
  -- the other roles. Don't let an old installer win a race for a new template.
  if action == "Enroll" and not req.temporary and spec.role ~= "mortise" then req.installer = ctx.installer end
  -- Any permanent withdrawal can race admissions or discover an immovable
  -- snapshot. Allow the scheduler to try another host on a manual resize too.
  if action == "Drain" and spec.role == "blip" and not entry.replace then req.withdrawUntil = now() + 300 end
  create("actions", {metadata = {name = key(i)}, spec = {request = req}})
  local phase = ({Enroll = "Provisioning", Drain = "Draining", Transfer = "Transferring",
                  Retire = "Retiring", Release = "Retired"})[action]
  patch("instances", key(i), {status = {bindingUID = vm.metadata.uid, phase = phase,
    sequence = ctx.sequence, started = now(), availableSince = null}})
  patch("slots", key(vm), {status = {phase = phase}})
end

function finish(entry, operation)
  local req, result = operation.spec.request, operation.status.result
  local i, vm = entry.instance, entry.vm
  local st, name = vm.status or {}, key(i)
  assert(req.uid == vm.metadata.uid and req.instanceUID == i.metadata.uid and req.vmID == st.vmID
    and req.sequence == i.status.sequence and req.node == name, "stale operation")
  local phase, change
  if req.action == "Enroll" then
    assert(result.vmID and result.running and result.machine and result.privateIP)
    phase, change = "Joining", result
    change.voter, change.joined = req.voter, now()
  elseif req.action == "Transfer" then
    local target = get("slots", req.target.name)
    assert(target.metadata.uid == req.target.uid and target.status.vmID == req.target.vmID
      and result.voter == st.voter and not target.status.voter)
    patch("slots", key(target), {status = {voter = result.voter, running = {coordinator = target.status.running.node}}})
    phase, change = "Withdrawing", {voter = null, running = {coordinator = null}}
  elseif req.action == "Drain" then
    if result.declined == st.vmID then
      phase, change = "Joining", {retryAfter = now() + 60}
      local pool = get("pools", vm.spec.pool)
      local decision = ((pool.status or {}).autoscaling or {}).lastDecision or {}
      if decision.result == "Pending" and decision.candidateUID == vm.metadata.uid then
        patch("pools", vm.spec.pool, {status = {declinedUID = vm.metadata.uid}})
      end
    else
      assert(result.drained == st.vmID and result.resources)
      phase, change = "Drained", {resources = result.resources}
    end
  elseif req.action == "Retire" then
    assert(result.retired == st.vmID)
    phase, change = "Releasing", {}
  else
    assert(req.action == "Release" and result.released == st.vmID)
    if req.resources and req.resources.blip then
      patch("pools", vm.spec.pool, {status = {restore = {name = name, zone = vm.spec.zone,
        uid = vm.metadata.uid, vmID = st.vmID, blip = req.resources.blip}}})
    end
    delete("slots", name)
    delete("instances", name)
    delete("actions", name)
    return
  end
  change.phase = phase
  patch("slots", name, {status = change})
  patch("instances", name, {status = {phase = phase, vmID = change.vmID, started = now()}})
  delete("actions", name)
end

function healthy(entry)
  local i, vm = entry.instance, entry.vm
  local st, role = vm.status or {}, i.spec.role
  if not st.vmID or st.vmID ~= (i.status or {}).vmID or not st.running then return false end
  local expected = i.spec.template.release
  if st.running[role == "tenon" and "node" or role] ~= expected[role] then return false end
  local after = st.joined or 0
  local function fresh(at, ttl)
    return at and at >= after and at <= now() + 2 and now() - at < ttl
  end
  if role == "tenon" then
    local b = st.tenon or {}
    return b.vmID == st.vmID and b.ready and fresh(b.at, 30)
      and (not st.voter or st.running.coordinator == expected.tenon and b.coordinator)
  elseif role == "mortise" then
    local b = st.executor or {}
    local lease = get("members", "mortise." .. key(vm))
    local l = lease and lease.spec or {}
    return b.vmID == st.vmID and b.sha == expected.azurevm and st.running.azurevm == expected.azurevm
      and fresh(b.at, 35) and l.holder == key(vm) and not lease.metadata.deletionTimestamp
      and l.state and not l.state.startup and fresh(time(l.renewTime), l.durationSeconds or 0)
  else
    local b = st.blip or {}
    return b.vmID == st.vmID and b.tenantUID and b.hostUID and b.poolUID and b.since
      and b.expires > now() and fresh(b.at, 30)
  end
end
