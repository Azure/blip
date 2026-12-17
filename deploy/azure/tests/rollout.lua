-- Recreate the shard holder at every step, keeping only committed resources.
local db = {planes = {}, pools = {}, actions = {}, slots = {}, members = {}, releases = {}}
local clock = 1000
null = "<delete>"
function now() return clock end
function time(t) return t end
function key(obj) return obj.metadata.name end
function queue() end
function expect(w, k, version) assert(db[w][k].metadata.resourceVersion == version) end
local uid = 0
function create(w, obj)
  assert(not db[w][key(obj)])
  uid = uid + 1
  obj.metadata.resourceVersion = tostring(uid)
  obj.metadata.uid = obj.metadata.uid or key(obj) .. "-uid-" .. uid
  db[w][key(obj)] = obj
end
function list(w, index)
  assert(index == w)
  local out = {}
  for _, obj in pairs(db[w]) do out[#out+1] = obj end
  table.sort(out, function(a,b) return key(a) < key(b) end)
  return out
end
function delete(w, k) db[w][k] = nil end
function get(w, k, ...)
  if w then return db[w][k], get(...) end
end
function reads(...)
  local out = {}
  for i, r in ipairs({...}) do
    if r[1] == "peek" then table.remove(r, 1) end
    assert(r[1] == "get")
    if r[2] == "members" then assert(r[3]:match("^mortise%.mortise%-%d+$")) end
    out[i] = get(r[2], r[3])
  end
  return table.unpack(out, 1, select('#', ...))
end
local function merge(t, v)
  for k, f in pairs(v) do
    if f == null then t[k] = nil
    elseif type(f) == "table" then t[k] = merge(t[k] or {}, f)
    else t[k] = f end
  end
  return t
end
function patch(w, k, v) merge(assert(get(w, k)), v) end
local function add(w, name, spec)
  local obj = {metadata = {name = name, uid = name .. "-uid"}, spec = spec}
  create(w, obj)
  return obj
end
local cp = add("planes", "default", {bootstrap = "v1", release = "v1", blipCapacity = 1, strategy = {maxParallel = 1}})
add("releases", "v1", {tenon = "a", mortise = "b", azurevm = "c", blip = "d"})
local storage = add("pools", "storage", {size = "size", role = "tenon", replicas = 3})
for i = 0, 2 do
  add("members", "mortise.mortise-" .. i, {holder = "mortise-" .. i, durationSeconds = 40})
end
local refresh
local function step()
  clock = clock + 1
  if refresh then refresh() end
  for _, m in pairs(db.members) do m.spec.renewTime = clock end
  for _, vm in pairs(db.slots) do
    if vm.status and vm.status.running and vm.status.running.azurevm then
      local sha = vm.status.running.azurevm
      vm.status.executor = {at = clock, sha = sha}
    end
  end
  dofile("controllers/lib/policy.lua")
  dofile("controllers/rollout.lua")
  reconcile("default")
  return db.actions.current
end
local serial = 0
local function run(action, name, component, restored)
  local op
  for i = 1, 6 do op = step(); if op then break end end
  assert(op, cp.status.phase .. ": " .. (cp.status.message or ""))
  local r = op.spec.request
  assert(r.action == action and r.node == name and r.component == component,
    string.format("got %s %s %s, wanted %s %s %s", r.action, r.node, r.component, action, name, component))
  serial = serial + 1
  assert(r.sequence == serial and step() == op)
  local result = {ok = true, expires = clock + 90 * 86400}
  if action == "Enroll" or action == "Attach" then
    result.osDisk, result.monitoring = r.osDisk, r.monitoring
  end
  if action == "Enroll" then
    result.machine, result.vmID = name, name
    local role = db.slots[name].spec.role
    assert(r.zone == db.slots[name].spec.zone and r.poolUID == db.slots[name].spec.poolUID)
    result.running = {[role == "tenon" and "node" or role] = r.release[role]}
    if role == "tenon" and tonumber(name:sub(7)) < 3 then
      result.running.coordinator = r.release.tenon
      result.running.azurevm, result.running.mortise = r.release.azurevm, r.release.mortise
    else result.provisioned = true end
  elseif action == "Activate" then
    result.restored = restored
    result.running = restored and r.expected or {[component] = r.sha}
  elseif action == "Attach" then result.machine, result.vmID = name .. "-new", "new"
  elseif action == "Drain" then
    result.drained, result.resources = r.vmID, {disk = name .. "-disk", nic = name .. "-nic"}
    if db.slots[name].status.osDisk then result.resources.disk = nil end
  elseif action == "Retire" then result.retired = r.vmID
  elseif action == "Cleanup" then result.cleaned = r.cleanup.disk
  elseif action == "Release" then
    assert(r.remove and r.resources.disk == name .. "-disk")
    result.released = r.vmID
  end
  op.status = {result = result}
  assert(not step())
  return r
end
local order = {"tenon-1", "tenon-2", "tenon-0"}
for _, k in ipairs(order) do run("Enroll", k) end
run("Check")
step()
assert(cp.status.phase == "Ready" and storage.status.updatedReplicas == 3)
-- Only fresh matching recommendations can change spec. Completion is only
-- recorded once rollout has observed recovery and current pool counts.
do
  local p = {minReplicas = 3, maxReplicas = 6, observeOnly = true}
  storage.spec.autoscaling = p
  local o = {at = clock, watermark = clock, ready = 3, coverage = 1}
  local r = {ready = true, replicas = 4, reason = "Utilization", policy = capacity_policy(storage, cp.spec)}
  storage.status.autoscaling = {observation = o, recommendation = r}
  assert(not step() and storage.spec.replicas == 3)
  p.observeOnly = false
  assert(not step() and storage.spec.replicas == 3)
  r.policy, o.at = capacity_policy(storage, cp.spec), clock - 26
  assert(not step() and storage.spec.replicas == 3)
  cp.spec.paused, o.at = true, clock
  assert(not step() and storage.spec.replicas == 3)
  cp.spec.paused = false
  step()
  assert(not step() and storage.spec.replicas == 4)
  local d = storage.status.autoscaling.lastDecision
  assert(d.result == "Pending" and d.previousReplicas == 3)
  run("Enroll", "tenon-3")
  assert(d.result == "Pending")
  run("Check", "tenon-3")
  step()
  step()
  assert(d.result == "Ready" and d.finished > d.started)
  storage.spec.autoscaling, storage.spec.replicas = nil, 3
  for _, a in ipairs({"Drain", "Retire", "Release"}) do run(a, "tenon-3") end
  run("Check")
  step()
  assert(not step() and not storage.status.autoscaling)
end
cp.spec.release = "v2"
local target = add("releases", "v2", {tenon = "x", mortise = "y", azurevm = "z", blip = "d"})
step()
assert(cp.status.phase == "Blocked")
target.spec.from = "v1"
run("Check")
for _, k in ipairs(order) do run("Stage", k) end
for _, c in ipairs({"coordinator", "node", "mortise", "azurevm"}) do
  for i, k in ipairs(order) do
    if c == "azurevm" and i == 1 then
      local failed = run("Activate", k, c, true)
      assert(failed.canary)
      run("Check", k)
      assert(not step() and cp.status.phase == "Blocked" and cp.status.restored.node == k)
      assert(db.slots[k].status.running.azurevm == "c")
      cp.spec.retry = "second-attempt"
      run("Check")
    end
    run("Activate", k, c)
    if i == 3 and c == "coordinator" then storage.spec.replicas = 4 end
    assert(run("Check", k).seconds == (i == 1 and 60 or 30))
  end
  if c == "coordinator" then
    assert(run("Enroll", "tenon-3").release.tenon == "x")
    run("Check", "tenon-3")
    run("Stage", "tenon-3")
  end
end
assert(run("Check").verify == target.metadata.uid)
assert(cp.status.currentRelease == "v1")
step()
step()
assert(cp.status.currentRelease == "v2" and cp.status.totalNodes == 4)
cp.spec.cycle = "cycle-1"
for _, k in ipairs({"tenon-3", "tenon-1", "tenon-2", "tenon-0"}) do
  run("Drain", k)
  cp.spec.paused = true
  run("Retire", k)
  run("Attach", k)
  run("Check", k)
  step()
  assert(cp.status.phase == "Paused" and db.slots[k].status.cycle == cp.spec.cycle)
  cp.spec.paused = false
end
step()
assert(cp.status.phase == "Ready")
-- An old check must not prevent repair if a member disappears after it passed.
clock = clock + 61
local check = step()
assert(check.spec.request.action == "Check")
serial = serial + 1
check.status = {result = {samples = 3}}
local member = db.members["mortise.mortise-1"]
db.members["mortise.mortise-1"] = nil
assert(step() == check and cp.status.phase == "Blocked")
clock = clock + 41
assert(not step())
check = step()
assert(check.spec.request.action == "Check")
serial = serial + 1
check.status = {result = {missing = "tenon-1", uid = db.slots["tenon-1"].metadata.uid}}
assert(not step())
assert(run("Attach", "tenon-1").repair)
db.members["mortise.mortise-1"] = member
run("Check", "tenon-1")
step()
assert(cp.status.phase == "Ready")
db.slots["tenon-2"].spec.replace = "again"
for _, action in ipairs({"Drain", "Retire", "Attach", "Check"}) do run(action, "tenon-2") end
assert(db.slots["tenon-2"].status.replace == "again")
-- Restore the current release and recheck live membership after each renewal.
db.slots["tenon-0"].status.expires = clock + 29 * 86400
run("Renew", "tenon-0")
run("Check", "tenon-0")
assert(not step() and cp.status.phase == "Ready")
storage.spec.replicas = 2
assert(not step() and cp.status.phase == "Blocked" and storage.status.phase == "Blocked")
storage.spec.replicas = 4
storage.spec.zones = {"1", "1"}
assert(not step() and cp.status.phase == "Blocked")
storage.spec.zones = {"1", "2", "3"}
-- Demanding a different size retains storage, including on the three seeds.
storage.spec.size = "larger"
for _, k in ipairs({"tenon-3", "tenon-1", "tenon-2", "tenon-0"}) do
  assert(run("Drain", k).newSize == "larger")
  run("Retire", k)
  assert(run("Attach", k).newSize == "larger")
  assert(db.slots[k].spec.size == "larger")
  run("Check", k)
end
-- Replacing a pool with the same name is not authorization to retire its VMs.
local owner = storage.metadata.uid
storage.metadata.uid, storage.spec.replicas = "new", 3
assert(not step() and cp.status.phase == "Blocked")
storage.metadata.uid = owner
assert(run("Drain", "tenon-3").remove)
local old = db.slots["tenon-3"].metadata.uid
db.slots["tenon-3"].metadata.uid = "changed"
assert(not step() and cp.status.phase == "Blocked")
db.slots["tenon-3"].metadata.uid = old
cp.spec.paused = true
storage.spec.replicas = 4
run("Retire", "tenon-3")
run("Release", "tenon-3")
assert(not db.slots["tenon-3"] and run("Check").count == 3)
assert(not step() and cp.status.phase == "Paused")
cp.spec.paused = false
run("Enroll", "tenon-3")
assert(db.slots["tenon-3"].metadata.uid ~= old)
run("Check", "tenon-3")
-- Dedicated members join, roll only their own services, then depart cleanly.
local compute = add("pools", "compute", {role = "blip", size = "b", replicas = 2, zones = {"2"}})
assert(not step() and compute.status.phase == "Blocked" and compute.status.message:match("capacity"))
assert(cp.status.phase == "Blocked" and not db.slots["blip-0"] and not db.slots["blip-1"])
compute.spec.replicas = 1
add("slots", "blip-1", {role = "blip", zone = "2", pool = "compute", poolUID = compute.metadata.uid})
assert(not step() and cp.status.message:match("invalid.*blip%-1") and not db.slots["blip-0"])
delete("slots", "blip-1")
local managers = add("pools", "managers", {role = "mortise", size = "m", replicas = 1})
add("members", "mortise.mortise-3", {holder = "mortise-3", durationSeconds = 30})
assert(run("Enroll", "blip-0").zone == "2")
do
  local labels = {["compute.tenon.io/node"] = "blip-0"}
  local host = {metadata = {name = "blip-0", uid = "host", labels = labels}, status = {ready = true, agent = "process"}}
  local pool = {metadata = {name = "blip-0", uid = "pool", labels = labels}, status = {phase = "Ready"}}
  local state = {hostUID = "host", agent = "process", interval = clock - 60}
  local lease = {metadata = {name = "blip-0", labels = {["compute.tenon.io/node"] = "blip-0"}},
                 spec = {holder = "blip-0", state = state, durationSeconds = 40}}
  local queued
  local health = setmetatable({settings = {hosts = {["blip-0"] = "infra"}}}, {__index = _G})
  function health.queue(name) queued = name end
  function health.begin(uid)
    if uid == "" then
      return {get = function(_, ...) return get(...) end, patch = function(_, ...) patch(...) end,
              commit = function() return true end}
    end
    assert(uid == "infra")
    return {reads = function(_, h, k, p)
      assert(h[1] == "hosts" and k[1] == "leases" and h[2] == "blip-0" and k[2] == h[2])
      assert(p[1] == "pools" and p[2] == h[2])
      return host, lease, pool
    end}
  end
  assert(loadfile("controllers/blip-health.lua", "t", health))()
  local op, st = step(), db.slots["blip-0"].status
  assert(op.spec.request.action == "Check" and op.spec.request.node == "blip-0")
  serial = serial + 1
  op.status = {result = {samples = 3}}
  health.changed("leases", 1, "customer", lease)
  assert(not queued and step() == op and cp.status.phase == "Blocked")
  local function project(at)
    lease.spec.renewTime = at or clock
    health.changed("leases", 1, "infra", lease)
    health.reconcile(assert(queued))
    queued = nil
  end
  project(cp.status.recovery - 1)
  assert(st.blip.tenantUID == "infra" and st.blip.hostUID == "host" and st.blip.poolUID == "pool")
  assert(step() == op) -- predates recovery
  for _, change in ipairs({{lease.metadata, "deletionTimestamp", clock}, {lease.spec, "holder", "other"},
      {state, "startup", {agent = "process"}}, {state, "hostUID", "prior"}, {state, "agent", "prior"},
      {host.status, "ready", false}, {host.metadata, "annotations", {["compute.tenon.io/drain"] = "slot"}},
      {pool.metadata, "deletionTimestamp", clock}, {pool.metadata, "labels", {}}, {pool.status, "phase", "Failed"}}) do
    local obj, field, bad = table.unpack(change)
    local old = obj[field]
    obj[field] = bad
    project()
    assert(not st.blip and step() == op)
    obj[field] = old
  end
  local prior = pool
  pool = nil
  project()
  assert(not st.blip and step() == op)
  pool = prior
  project(clock-40)
  assert(not st.blip)
  state.interval = clock - 10
  project()
  assert(step() == op) -- a new process has not completed minReadySeconds
  clock = clock + 20
  project()
  st.blip.vmID = "predecessor"
  assert(step() == op)
  refresh = project
  assert(not step() and st.phase == "Ready")
end
run("Enroll", "mortise-3")
run("Check", "mortise-3")
assert(not step() and cp.status.totalNodes == 6 and managers.status.readyReplicas == 1)
-- An admission raced the idle observation. Return the slot to service,
-- without ever authorizing Retire or losing the original disk.
do
  local d = {started = clock, previousReplicas = 1, desiredReplicas = 0, result = "Pending"}
  compute.status.autoscaling, compute.spec.replicas = {lastDecision = d}, 0
  local op = step()
  local req = op.spec.request
  assert(req.action == "Drain" and req.remove and req.withdrawUntil > clock and req.decision == d.started)
  serial = serial + 1
  op.status = {result = {declined = req.vmID}}
  assert(not step() and d.result == "Declined" and compute.spec.replicas == 1)
  run("Check")
  assert(not step() and db.slots["blip-0"].status.phase == "Ready")
end
local renew = refresh
refresh = nil
clock = clock + 40
assert(not step() and cp.status.phase == "Blocked") -- disconnected projection expires
refresh = renew
assert(not step() and cp.status.phase == "Ready")
cp.spec.release = "v3"
add("releases", "v3", {from = "v2", tenon = "x", mortise = "m", azurevm = "z", blip = "h"})
run("Check")
for _, k in ipairs({"blip-0", "mortise-3", "tenon-3", "tenon-1", "tenon-2", "tenon-0"}) do run("Stage", k) end
for _, k in ipairs({"mortise-3", "tenon-1", "tenon-2", "tenon-0"}) do
  run("Activate", k, "mortise")
  run("Check", k)
end
run("Activate", "blip-0", "blip")
run("Check", "blip-0")
run("Check")
step()
for _, p in ipairs({{compute, "blip-0"}, {managers, "mortise-3"}}) do
  if p[1] == compute then p[1].spec.replicas = 0 else p[1].metadata.deletionTimestamp = clock end
  for _, a in ipairs({"Drain", "Retire", "Release"}) do assert(run(a, p[2]).remove) end
  run("Check")
  assert(not step())
  if p[1] == compute then refresh = nil; assert(compute.status.replicas == 0)
  else
    assert(not managers.metadata.finalizers)
    delete("pools", "managers")
  end
end

-- Change the desired destination after Drain, then pause: finish only the
-- pinned replacement and its recovery before disposing of the old disk.
local first = {clientID = "first", identityID = "identity", writeURL = "url"}
cp.spec.monitoring = first
storage.spec.size, storage.spec.osDisk = "Standard_D4ds_v6", "LocalNVMe"
local migrated = {"tenon-3", "tenon-1", "tenon-2", "tenon-0"}
for _, name in ipairs(migrated) do
  local r = run("Drain", name)
  assert(r.osDisk == "LocalNVMe" and r.monitoring.clientID == "first")
  cp.spec.paused, cp.spec.monitoring = true, {clientID = "second"}
  run("Retire", name)
  local attach = run("Attach", name)
  assert(attach.monitoring.clientID == "first" and attach.osDisk == "LocalNVMe")
  assert(run("Check", name).cleanup.disk == name .. "-disk")
  assert(run("Cleanup", name).cleanup.machine == r.machine)
  assert(not step() and cp.status.phase == "Paused")
  cp.spec.paused, cp.spec.monitoring = false, first
end
assert(not step() and cp.status.phase == "Ready" and storage.status.updatedReplicas == 4)
cp.spec.monitoring = {clientID = "second", identityID = "identity", writeURL = "url"}
for _, name in ipairs(migrated) do
  assert(run("Drain", name).monitoring.clientID == "second")
  run("Retire", name)
  run("Attach", name)
  assert(not run("Check", name).cleanup)
end
assert(not step() and cp.status.phase == "Ready")
cp.spec.strategy = {maxParallel = 2, minReadySeconds = 17}
storage.spec.replicas = 8
step()
local function complete(n)
  local name = "tenon-" .. n
  local op = assert(db.actions[name])
  local req = op.spec.request
  assert(req.node == name and req.sequence == cp.status.parallel.active[name].sequence)
  assert(req.action == "Enroll" and req.release.tenon == "x")
  assert(req.osDisk == "LocalNVMe" and req.monitoring.clientID == "second")
  op.status = {result = {vmID = name, machine = name, running = {node = "x"}, provisioned = true,
                         osDisk = req.osDisk, monitoring = req.monitoring,
                         expires = clock + 90 * 86400}}
end
assert(not step() and db.actions["tenon-4"] and db.actions["tenon-5"] and not db.actions["tenon-6"])
local slow = db.actions["tenon-4"]
slow.status = {message = "quota"}
complete(5)
step()
assert(not step() and db.actions["tenon-6"] and not db.actions["tenon-7"] and db.actions["tenon-4"] == slow)
assert(db.slots["tenon-5"].status.phase == "Recovering")
cp.spec.paused = true
complete(6)
step()
assert(not step() and not db.actions["tenon-7"] and cp.status.message:match("quota"))
complete(4)
step()
serial = cp.status.sequence
local barrier = run("Check")
assert(barrier.count == 7 and barrier.seconds == 17 and barrier.enrolled["tenon-4"])
for i = 4, 6 do assert(db.slots["tenon-" .. i].status.phase == "Ready") end
assert(not step() and cp.status.phase == "Paused")
cp.spec.paused = false
step()
complete(7)
step()
serial = cp.status.sequence
assert(run("Check").count == 8)

-- Reconstruct a full staging window, lower the limit, then lose one VM.
-- No other operation can bypass the outstanding stage or the repair barrier.
cp.spec.release = "v4"
cp.spec.strategy.maxParallel = nil
add("releases", "v4", {from = "v3", tenon = "t", mortise = "m", azurevm = "z", blip = "h"})
run("Check")
assert(not step() and db.actions["tenon-3"] and not db.actions["tenon-7"])
cp.spec.strategy.maxParallel = 2
for n = 3, 4 do
  local op = db.actions["tenon-" .. n]
  assert(op.spec.request.action == "Stage")
  assert(op.spec.request.expected.node == "x")
  op.status = {result = {running = db.slots["tenon-" .. n].status.running}}
end
step()
assert(not step() and not db.actions["tenon-7"])
local stage = db.actions["tenon-5"]
db.actions["tenon-5"] = nil
assert(not step() and cp.status.phase == "Blocked")
db.actions["tenon-5"] = stage
stage.status = {result = {missing = "tenon-5", uid = db.slots["tenon-5"].metadata.uid}}
step()
assert(not step() and not db.actions["tenon-7"])
db.actions["tenon-6"].status = {result = {running = {node = "x"}}}
step()
serial = cp.status.sequence
run("Check")
assert(not step() and db.actions["tenon-5"] and db.actions["tenon-7"])

-- Cross the old address and transaction boundaries with one slow lane.
for _ = 1, 12 do
  if not cp.status.parallel then break end
  for _, op in pairs(db.actions) do
    local vm = db.slots[op.spec.request.node]
    op.status = {result = {running = vm.status.running}}
  end
  assert(not step())
end
assert(not cp.status.parallel)
cp.spec.strategy.maxParallel = 16
storage.spec.replicas = 302
step()
step()
local remaining = 160
local laggard = "tenon-9"
while remaining > 0 do
  assert(not step())
  local width, before = 0, remaining
  for name in pairs(db.actions) do
    width = width + 1
    if name ~= laggard or before == 1 then
      complete(tonumber(name:sub(7)))
      remaining = remaining - 1
    end
  end
  assert(width == math.min(before, 16) and db.actions[laggard])
  assert(not step())
end
serial = cp.status.sequence
local full = run("Check")
assert(full.count == 168 and full.enrolled[laggard] and full.enrolled["tenon-167"])
for n = 0, 167 do assert(db.slots["tenon-" .. n].status.phase == "Ready") end
assert(not step() and db.actions["tenon-168"] and db.slots["tenon-301"].spec.zone == "2")
-- A concurrent reduction stops unclaimed work but never strands a joined node.
storage.spec.replicas = 168
for n = 168, 183 do complete(n) end
assert(not step())
serial = cp.status.sequence
assert(run("Check").count == 184 and not db.actions["tenon-184"])

-- Without a bootstrap reservation even the first Blip slot is unenrolled.
-- Tenon and dedicated Mortise each get 1000 slots, with different offsets.
db = {planes = {}, pools = {}, actions = {}, slots = {}, members = {}, releases = {}}
cp = add("planes", "default", {bootstrap = "v1", release = "v1"})
add("releases", "v1", {tenon = "a", mortise = "b", azurevm = "c", blip = "d"})
compute = add("pools", "compute", {role = "blip", size = "b", replicas = 1})
managers = add("pools", "managers", {role = "mortise", size = "m", replicas = 1000})
storage = add("pools", "storage", {role = "tenon", size = "t", replicas = 1000, zones = {"2"}})
assert(not step() and compute.status.phase == "Blocked" and not next(db.slots))
compute.spec.replicas = 0
assert(not step() and storage.status.phase == "Blocked" and not next(db.slots))
storage.spec.zones = nil
for _ = 1, 20 do if step() then break end end
assert(db.actions.current.spec.request.node == "tenon-1")
assert(#list("slots", "slots") == 2000 and db.slots["tenon-999"] and not db.slots["tenon-1000"])
assert(not db.slots["mortise-2"] and db.slots["mortise-3"] and db.slots["mortise-1002"])
