-- A binding lasts for one ComponentInstance UID. Names are reusable network
-- allocations, never authority to adopt a VM or consume an old operation.
function binding(i, vm)
  local s, status = i.spec, i.status or {}
  if not vm then return not status.bindingUID and not status.vmID end
  local spec, st = vm.spec, vm.status or {}
  if st.phase then
    if not status.sequence or status.bindingUID ~= vm.metadata.uid or status.vmID ~= st.vmID then return false end
  elseif status.bindingUID or status.vmID or st.vmID then return false end
  return not vm.metadata.deletionTimestamp and spec.instanceUID == i.metadata.uid
    and spec.poolUID == s.poolUID and spec.pool == s.pool and spec.role == s.role and spec.zone == s.zone
    and spec.owner == s.owner and spec.size == s.template.size and spec.osDisk == s.template.osDisk
end

function bind(i)
  local s = i.spec
  create("slots", {metadata = {name = key(i)}, spec = {instanceUID = i.metadata.uid,
    role = s.role, pool = s.pool, poolUID = s.poolUID, zone = s.zone,
    size = s.template.size, osDisk = s.template.osDisk, owner = s.owner}})
end

local phases = {Enroll = "Provisioning", Drain = "Draining", Transfer = "Transferring",
                Retire = "Retiring", Release = "Retired"}

function issue(entry, action, sequence, installer, target)
  local i, vm = entry.instance, entry.vm
  local st, spec = vm.status or {}, vm.spec
  local req = {action = action, sequence = sequence, node = key(vm), uid = vm.metadata.uid,
    instanceUID = i.metadata.uid, poolUID = spec.poolUID, size = spec.size, zone = spec.zone,
    osDisk = spec.osDisk, vmID = st.vmID, machine = st.machine, temporary = i.spec.temporary}
  if action == "Enroll" then
    req.restore, req.voter = i.spec.restore, i.spec.voter
    req.monitoring, req.release = i.spec.template.monitoring, i.spec.template.release
    -- An incumbent can install the first new executor, which installs the other roles.
    if not req.temporary and spec.role ~= "mortise" then req.installer = installer end
  elseif target then
    -- Transfer installs the coordinator unit from the executor bundle too.
    req.voter, req.installer = st.voter, installer
    req.target = {name = key(target.vm), uid = target.vm.metadata.uid, vmID = target.vm.status.vmID}
  else
    req.remove, req.resources, req.replace = true, st.resources, entry.replace
    -- Even a manual scale-in can race admissions or discover an immovable snapshot.
    if action == "Drain" and spec.role == "blip" and not req.replace then req.withdrawUntil = now() + 300 end
  end
  create("actions", {metadata = {name = key(i)}, spec = {request = req}})
  patch("instances", key(i), {status = {bindingUID = vm.metadata.uid, sequence = sequence,
    started = now(), availableSince = null, validUntil = null, observed = null, phase = null}})
  patch("slots", key(vm), {status = {phase = phases[action]}})
end

function finish(entry, operation, pool)
  local req, result = operation.spec.request, operation.status.result
  local i, vm = entry.instance, entry.vm
  local st, name = vm.status or {}, key(i)
  assert(not operation.metadata.deletionTimestamp and req.uid == vm.metadata.uid and req.instanceUID == i.metadata.uid
    and req.vmID == st.vmID and req.machine == st.machine and req.poolUID == pool.metadata.uid
    and req.sequence == i.status.sequence and req.node == name and phases[req.action] == st.phase, "stale operation")
  local phase, change
  if req.action == "Enroll" then
    assert(result.vmID and result.running and result.machine and result.privateIP)
    phase, change = "Joining", result
    change.voter, change.joined = req.voter, math.floor(now())
  elseif req.action == "Transfer" then
    local target = get("slots", req.target.name)
    assert(not target.metadata.deletionTimestamp and target.metadata.uid == req.target.uid
      and target.status.vmID == req.target.vmID and target.spec.poolUID == req.poolUID
      and result.voter == req.voter and req.voter == st.voter and not target.status.voter)
    patch("slots", key(target), {status = {voter = result.voter, running = {coordinator = target.status.running.node}}})
    phase, change = "Withdrawing", {voter = null, running = {coordinator = null}}
  elseif req.action == "Drain" then
    if result.declined == st.vmID then
      phase, change = "Joining", {retryAfter = math.ceil(now()) + 60}
      if nomination(pool) == vm.metadata.uid then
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
  patch("instances", name, {status = {phase = null, vmID = change.vmID, started = now()}})
  delete("actions", name)
end

-- Return the end of the intersection of the health leases. A controller
-- restart or an old probe must never renew availability on its own.
function healthy_until(i, vm, lease)
  local st, role = vm.status or {}, i.spec.role
  if not st.vmID or st.vmID ~= (i.status or {}).vmID or not st.running then return end
  local expected = i.spec.template.release
  if st.running[role == "tenon" and "node" or role] ~= expected[role] then return end
  local after = st.joined or 0
  local function fresh(at, ttl)
    return at and at >= after and at <= now() + 2 and now() - at < ttl
  end
  if role == "tenon" then
    local b = st.tenon or {}
    if b.vmID == st.vmID and b.ready and fresh(b.at, 30)
        and (not st.voter or st.running.coordinator == expected.tenon and b.coordinator) then return b.at + 30 end
  elseif role == "mortise" then
    local b = st.executor or {}
    local l = lease and lease.spec or {}
    local at, ttl = time(l.renewTime), l.durationSeconds or 0
    if b.vmID == st.vmID and b.sha == expected.azurevm and st.running.azurevm == expected.azurevm
        and fresh(b.at, 35) and l.holder == key(vm) and not lease.metadata.deletionTimestamp
        and l.state and not l.state.startup and fresh(at, ttl) then return math.min(b.at + 35, at + ttl) end
  else
    local b = st.blip or {}
    if b.vmID == st.vmID and b.tenantUID and b.hostUID and b.poolUID and b.since
        and (b.expires or 0) > now() and fresh(b.at, 30) and b.since <= b.at then
      return math.min(b.at + 30, b.expires)
    end
  end
end
