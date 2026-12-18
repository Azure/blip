-- Recreate the shard holder at every step, keeping only committed resources.
local db = {instances = {}, planes = {}, pools = {}, actions = {}, slots = {}, members = {}, releases = {}}
local clock = 1000
null = "<delete>"
function now() return clock end
function time(t) return t end
function key(obj) return (obj.metadata or obj).name end
local tx, uid, indexes, wakes = nil, 0, {}, {}
function queue(k, delay) wakes[k] = delay or 0 end
local function touch(obj)
  uid = uid + 1
  obj.metadata.resourceVersion = tostring(uid)
end
local function version(w, k)
  if not k then return indexes[w] or 0 end
  return db[w][k] and db[w][k].metadata.resourceVersion or "0"
end
function expect(w, k, rv)
  local id = w .. "/" .. (k or "")
  local condition = tx.conditions[id]
  if not condition then
    tx.items = tx.items + 1
    tx.conditions[id] = {w=w, k=k, rv=tostring(rv)}
  else assert(condition.rv == tostring(rv)) end
end
local function buffer(w, k, write)
  tx.items = tx.items + 1
  tx.writes[#tx.writes+1] = write
  tx.changed[w .. "/" .. k] = true
end
function create(w, obj)
  if tx then return buffer(w, key(obj), function() create(w, obj) end) end
  assert(not db[w][key(obj)])
  touch(obj)
  indexes[w] = uid
  obj.metadata.uid = obj.metadata.uid or key(obj) .. "-uid-" .. uid
  db[w][key(obj)] = obj
end
function list(w, index)
  assert(index == w)
  if tx then expect(w, nil, version(w)) end -- membership only
  local out = {}
  for _, obj in pairs(db[w]) do out[#out+1] = obj end
  table.sort(out, function(a,b) return key(a) < key(b) end)
  return out
end
function delete(w, k)
  if tx then return buffer(w, k, function() delete(w, k) end) end
  uid = uid + 1
  indexes[w], db[w][k] = uid, nil
end
function get(w, k, ...)
  if not w then return end
  if tx then expect(w, k, version(w, k)) end
  return db[w][k], get(...)
end
function reads(...)
  local result = {}
  for n, req in ipairs({...}) do
    local method, w, k = table.unpack(req)
    result[n] = (method == "list" and list or get)(w, k)
  end
  return table.unpack(result, 1, select("#", ...))
end
local function merge(t, v)
  for k, f in pairs(v) do
    if f == null then t[k] = nil
    elseif type(f) == "table" then t[k] = merge(t[k] or {}, f)
    else t[k] = f end
  end
  return t
end
function patch(w, k, v)
  if tx then return buffer(w, k, function() patch(w, k, v) end) end
  touch(merge(assert(get(w, k)), v))
end
-- Stop between the final read and the conditional commit to interleave a
-- competing reconcile, an executor response, or a lease change.
local function prepare(k)
  tx = {conditions={}, writes={}, changed={}, items=0}
  local ok, err = pcall(reconcile, k)
  local t = tx
  tx = nil
  assert(ok, err)
  assert(t.items <= (k == "default" and 256 or 16), k .. " used " .. t.items .. " transaction items")
  function t.commit()
    for _, c in pairs(t.conditions) do
      if tostring(version(c.w, c.k)) ~= c.rv then return false end
    end
    for _, write in ipairs(t.writes) do write() end
    return true
  end
  return t
end
local function run(k) assert(prepare(k).commit()) end
local function add(w, name, spec)
  local obj = {metadata = {name = name, uid = name .. "-uid"}, spec = spec}
  create(w, obj)
  return obj
end
local cp = add("planes", "default", {release = "bootstrap", blipCapacity = 7, strategy = {maxParallel = 6}})
local first = add("releases", "bootstrap", {tenon="a", mortise="b", azurevm="c"})
local function step()
  clock = clock + 5
  dofile("controllers/lib/azure.lua")
  dofile("controllers/rollout.lua")
  for _, i in ipairs(list("instances", "instances")) do run(key(i)) end
  run("default")
end
step()
assert(cp.status.phase == "Ready" and not next(db.instances))
for _, role in ipairs({"tenon", "mortise", "blip"}) do
  add("pools", role, {role=role, size="size", replicas=3, maxSurge=2})
end
for i = 0, 2 do
  add("instances", "tenon-"..i, {pool="tenon", poolUID=db.pools.tenon.metadata.uid, role="tenon",
    owner="seed-"..i, temporary=true, voter=i+1, revision=first.metadata.uid, zone=tostring(i+1),
    template={size="size",release=first.spec}})
end
local r = add("releases", "v1", {from="bootstrap", tenon="a", mortise="b", azurevm="c", blip="d"})
cp.spec.release = "v1"
local transfers, peak, restored = 0, 0, 0
local function complete(op)
  local req, result = op.spec.request, {}
  local vm = db.slots[req.node]
  assert(req.uid == vm.metadata.uid and req.instanceUID == db.instances[req.node].metadata.uid)
  assert(not req.expected and (req.action == "Enroll" or not req.release and not req.monitoring))
  if req.action == "Enroll" then
    if req.temporary or vm.spec.role == "mortise" then assert(not req.installer)
    else assert(req.installer == db.releases[cp.spec.release].spec.azurevm) end
    if vm.spec.role == "blip" then assert(req.zone == tostring(1 + tonumber(req.node:match("%d+$"))%3)) end
    if req.restore then
      assert(req.restore.name == req.node and req.restore.uid ~= req.uid and req.restore.blip.host == req.node)
      restored = restored + 1
    end
    local t = req.release
    result = {vmID=req.uid.."-vm", machine=req.node, privateIP=req.node, expires=clock+86400*90,
       running={node=t.tenon, coordinator=req.voter and t.tenon, mortise=t.mortise, azurevm=t.azurevm, blip=t.blip}}
  elseif req.action == "Transfer" then
    assert(req.installer == db.releases[cp.spec.release].spec.azurevm, "coordinator needs the selected installer")
    assert(req.voter == vm.status.voter and not db.slots[req.target.name].status.voter)
    assert(db.slots[req.target.name].status.phase == "Ready")
    assert(db.pools.mortise.status.readyReplicas >= 3)
    transfers, result.voter = transfers + 1, req.voter
  elseif req.action == "Drain" then
    assert(not vm.status.voter and not req.voter and req.remove)
    if vm.spec.role == "blip" then assert((req.withdrawUntil ~= nil) == (not req.replace)) end
    result.drained, result.resources = req.vmID, {nic=req.uid}
    if req.replace then result.resources.blip = {host=req.node} end
  elseif req.action == "Retire" then result.retired = req.vmID
  elseif req.action == "Release" then result.released = req.vmID
  else error(req.action) end
  op.status = {result=result}
  touch(op)
end
local function round(stale)
  local disruptive, installers = 0, {}
  for _, vm in pairs(db.slots) do
    local s, name = vm.status or {}, key(vm)
    if s.vmID then
      s.tenon = {vmID=s.vmID, at=clock, ready=true, coordinator=s.voter ~= nil}
      s.executor = {vmID=s.vmID, at=clock, sha=s.running.azurevm}
      if vm.spec.role == "mortise" and (s.phase == "Ready" or s.phase == "Joining") then
        installers[s.executor.sha] = true
      end
      s.blip = {vmID=stale == name and "prior" or s.vmID, at=clock, tenantUID=name, hostUID=name,
        poolUID=name, since=s.joined, expires=clock+30}
      local lease = {metadata={name="mortise."..name},spec={holder=name, renewTime=clock, durationSeconds=40, state={}}}
      touch(lease)
      touch(vm)
      db.members[key(lease)] = lease
    end
  end
  local ops = list("actions", "actions")
  peak = math.max(peak, #ops)
  for _, op in ipairs(ops) do
    if key(op):match("^tenon") and op.spec.request.action ~= "Enroll" then disruptive = disruptive+1 end
    -- Both generations of executor skip work pinned to another bundle.
    local installer = op.spec.request.installer
    if not installer or installers[installer] then complete(op) end
  end
  assert(disruptive <= 1)
  step()
end
local function settle()
  for _ = 1, 200 do
    round()
    if cp.status.phase == "Ready" and cp.status.currentRelease == cp.spec.release then return end
  end
  error(cp.status.message .. " / " .. cp.status.phase)
end
settle()
assert(transfers == 3 and peak >= 3 and peak <= 6)
local function inventory()
  local ids, voters, counts = {}, {}, {}
  for name, vm in pairs(db.slots) do
    assert(not vm.spec.owner and vm.status.phase == "Ready")
    assert(not db.instances[name].status.phase and db.instances[name].status.validUntil > clock)
    if vm.status.voter then
      assert(not voters[vm.status.voter] and tostring(vm.status.voter) == vm.spec.zone)
      voters[vm.status.voter] = name
    end
    ids[name] = vm.metadata.uid
    local role, z = vm.spec.role, tonumber(vm.spec.zone)
    counts[role] = counts[role] or {0,0,0}
    counts[role][z] = counts[role][z] + 1
  end
  assert(#voters == 3)
  for role, zones in pairs(counts) do
    assert(math.max(table.unpack(zones)) - math.min(table.unpack(zones)) <= 1, role .. ' lost zone spread')
  end
  return ids
end
local old = inventory()
for _, n in ipairs({5, 3}) do
  for _, p in pairs(db.pools) do p.spec.replicas = n end
  settle()
  assert(#list("slots", "slots") == n*3)
  inventory()
end
old = inventory()
-- The latest expansion is tried first. If a new claim prevents removal,
-- the manual target stays in force, and another host can be selected.
db.pools.blip.spec.replicas = 4
settle()
db.pools.blip.spec.replicas = 3
-- A nomination is only binding while the same automatic decision is live.
local blip = db.pools.blip
local decision = {result="Pending", previousReplicas=4, desiredReplicas=3, candidateUID="replaced-uid"}
blip.status.autoscaling = {lastDecision=decision}
blip.spec.autoscaling = {minReplicas=3, maxReplicas=5}
run("default")
assert(blip.status.declinedUID == decision.candidateUID and not next(db.actions))
blip.spec.autoscaling.observeOnly = true
assert(prepare("default").changed["actions/blip-3"])
blip.spec.autoscaling, blip.status.declinedUID = nil, nil
db.slots["blip-3"].status.retryAfter = clock + 10
db.slots["blip-0"].status.retryAfter = clock + 10
step()
assert(not next(db.actions), "must not drain the final host in a stripe ring")
round()
local refused = assert(db.actions["blip-3"])
refused.status = {result = {declined = refused.spec.request.vmID}}
step()
assert(not db.pools.blip.status.declinedUID and db.pools.blip.spec.replicas == 3)
settle()
assert(db.slots["blip-3"] and not db.slots["blip-0"])
old = inventory()
add("releases", "v2", {from="v1", tenon=r.spec.tenon, mortise="e", azurevm="c", blip="f"})
cp.spec.release = "v2"
round()
local stale
for name, i in pairs(db.instances) do
  if i.spec.role == "blip" and i.spec.revision == "v2-uid" then stale = name end
end
assert(stale)
for _ = 1, 20 do round(stale) end
assert(db.slots[stale].status.phase == "Joining" and cp.status.phase ~= "Ready")
for name, id in pairs(old) do if name:match("^blip") then assert(db.slots[name].metadata.uid == id) end end
settle()
for name, id in pairs(inventory()) do assert((old[name] == id) == (name:match("^tenon") ~= nil)) end
old = inventory()
cp.spec.cycle = "all"
settle()
assert(transfers == 6 and restored == 6)
for name, id in pairs(inventory()) do assert(old[name] ~= id) end
-- Only one certificate is expiring. Its voter must get a successor in
-- the same zone even when allocation would normally start in zone 1.
old = inventory()
local expiring
for name, vm in pairs(db.slots) do
  if vm.status.voter == 3 then expiring = name end
end
db.slots[expiring].status.expires = clock + 13 * 86400
cp.spec.paused = true
round()
assert(not next(db.actions) and #list("instances", "instances") == 9)
cp.spec.paused = false
settle()
local renewed = inventory()
assert(transfers == 7 and not renewed[expiring] and #list("slots", "slots") == 9)
for name, id in pairs(old) do if name ~= expiring then assert(renewed[name] == id) end end
-- Installer changes must roll the affected role even with identical binaries.
for _, role in ipairs({"tenon", "blip"}) do
  local name = role .. "-units"
  local assets = {tenonInstall = "new-unit"}
  if role == "blip" then assets.blipInstall = "new-storage-script" end
  old = inventory()
  add("releases", name, {from=cp.spec.release, tenon="a", mortise="e", azurevm="c", blip="f", assets=assets})
  cp.spec.release = name
  settle()
  for id, uid in pairs(inventory()) do
    assert((old[id] ~= uid) == (db.slots[id].spec.role == role), "unexpected replacement: " .. id)
  end
end
db.releases[cp.spec.release].metadata.uid = "replaced"
step()
assert(cp.status.phase == "Blocked" and not next(db.actions))

-- Large mixed inventories, including a complete cold start. All counts below
-- are transaction items (conditions + writes), not the number of list rows.
local function report(vm)
  local name, role, s = key(vm), vm.spec.role, vm.status
  if role == "tenon" then
    s.tenon = {at=clock, vmID=s.vmID, ready=true, coordinator=s.voter ~= nil}
  elseif role == "blip" then
    s.blip = {at=clock, vmID=s.vmID, since=s.joined, expires=clock+40, tenantUID=name, hostUID=name, poolUID=name}
  else
    s.executor = {at=clock, vmID=s.vmID, sha=s.running.azurevm}
    local member = db.members["mortise."..name]
    member.spec.renewTime = clock
    touch(member)
  end
  touch(vm)
end

local function fleet(tenon, mortise, hosts, ordinals)
  for w in pairs(db) do db[w] = {} end
  local release = add("releases", "live", {tenon="a", mortise="b", azurevm="c", blip="d"})
  cp = add("planes", "default", {release="live", blipCapacity=1000, strategy={maxParallel=16}})
  cp.status = {currentRelease="live", currentUID=release.metadata.uid, sequence=3000}
  for role, n in pairs({tenon=tenon, mortise=mortise, blip=hosts}) do
    local pool = add("pools", role, {role=role, replicas=n, size="size"})
    local artifacts = {[role]=release.spec[role], azurevm=role == "mortise" and "c" or nil}
    for offset = 0, n-1 do
      local id = role == "tenon" and ordinals and ordinals[offset] or offset
      local name, z = role.."-"..id, tostring(1+id%3)
      local i = add("instances", name, {pool=role, poolUID=pool.metadata.uid, role=role, zone=z,
        revision=release.metadata.uid, template={size="size", release=artifacts}})
      local vm = add("slots", name, {instanceUID=i.metadata.uid, poolUID=pool.metadata.uid, pool=role,
        zone=z, role=role, size="size"})
      i.status = {bindingUID=vm.metadata.uid, vmID=name, started=clock-120, sequence=id+1,
        availableSince=clock-120, validUntil=clock+30}
      vm.status = {phase="Ready", vmID=name, joined=clock-180, machine=name, expires=clock+86400*90,
        running={node="a", coordinator="a", mortise="b", azurevm="c", blip="d"}}
      if role == "tenon" and id < 3 then vm.status.voter = id+1 end
      if role == "mortise" then add("members", "mortise."..name, {holder=name, state={}, durationSeconds=40}) end
      report(vm)
    end
  end
  run("default")
  assert(cp.status.phase == "Ready" and #prepare("default").writes == 0)
end

local function renew_all()
  for name, vm in pairs(db.slots) do
    report(vm)
    local t = prepare(name)
    assert(t.items <= 8 and #t.writes == 1 and t.changed["instances/"..name])
    assert(t.commit())
  end
end

-- Existing controllers used instance.phase/observed and the Blip unit pin.
-- Installing the new script before selecting a release must leave them Ready.
for _, parallel in ipairs({1, 4}) do
  fleet(3, 3, 3)
  local prior = db.releases.live.spec
  prior.assets = {kernel_sha="guest", unit_sha="old-unit"}
  for _, i in pairs(db.instances) do
    if i.spec.role == "blip" then i.spec.template.release.assets = prior.assets end
    i.status.phase, i.status.observed, i.status.validUntil = "Available", clock, nil
  end
  step()
  assert(cp.status.phase == "Ready" and not next(db.actions))
  local before = inventory()
  local nextRelease = add("releases", "upgrade", {from="live", tenon="a", mortise="b", azurevm="new", blip="d",
    assets={kernel_sha="guest", tenonInstall="tenon-unit", blipInstall="storage"}})
  cp.spec.release, cp.spec.strategy.maxParallel = "upgrade", parallel
  if parallel == 1 then
    -- The previous planner copied all assets into a Blip allocation and left
    -- it unreserved. Taking the only permit would block its own installer.
    add("instances", "blip-3", {role="blip", pool="blip", poolUID=db.pools.blip.metadata.uid, zone="1",
      revision=nextRelease.metadata.uid, canary=true, surge=true,
      template={size="size",release={blip="d", assets=nextRelease.spec.assets}}})
    run("default")
    assert(db.instances["mortise-3"] and not db.instances["blip-3"].status)
  end
  settle()
  for name, id in pairs(inventory()) do
    assert(before[name] ~= id and db.instances[name].spec.revision == nextRelease.metadata.uid)
  end
end

-- Each parallel withdrawal relies on different replacement capacity. A
-- negative executor heartbeat may beat its keyed availability transition.
fleet(3, 5, 3)
local rolling = db.pools.mortise.spec
rolling.replicas, rolling.maxSurge, rolling.size = 3, 2, "larger"
for n = 3, 4 do
  local name = "mortise-"..n
  db.instances[name].spec.template.size = rolling.size
  db.slots[name].spec.size, db.slots[name].status.joined = rolling.size, clock-180+n
end
local wave = prepare("default")
assert(wave.changed["actions/mortise-0"] and wave.changed["actions/mortise-1"])
patch("slots", "mortise-3", {status={executor=null}})
assert(not wave.commit(), "two withdrawals cannot reuse the newest worker as their only witness")

wakes = {}
changed("members", {name="mortise.mortise-2"})
changed("members", {name="mortise.shard.3"})
changed("slots", {name="blip-12"})
changed("actions", {name="tenon-7"})
assert(wakes["mortise-2"] and wakes["blip-12"] and wakes["tenon-7"] and not wakes.default)
for _, counts in ipairs({{508,3,3}, {500,16,484}, {996,64,999}}) do
  fleet(table.unpack(counts))
  clock = clock + 5
  renew_all()
  assert(#prepare("default").writes == 0)
  for _, pool in pairs(db.pools) do assert(pool.status.readyReplicas == pool.spec.replicas) end
end

local workers = db.pools.mortise
for _, pool in pairs(db.pools) do
  pool.spec.replicas = pool.spec.replicas + 1
  run("default")
  assert(cp.status.phase == "Blocked" and not next(db.actions))
  pool.spec.replicas = pool.spec.replicas - 1
end

-- A gap longer than the last committed health grant restarts the join delay,
-- even when reporters all come back before the controller restarts.
clock = clock + 40
for _, vm in pairs(db.slots) do report(vm) end
local expired = prepare("default")
assert(#expired.writes == 4 and expired.commit())
for _, pool in pairs(db.pools) do assert(pool.status.readyReplicas == 0) end
for name in pairs(db.instances) do run(name) end
run("default")
assert(cp.status.phase ~= "Ready")
clock = clock + 15
run("default")
assert(cp.status.phase == "Ready")

-- Reserve one automatic withdrawal. Neither an unrelated availability loss,
-- a lease change, nor a replacement decision can slip past a stale planner.
blip = db.pools.blip
local chosen, peer = "blip-998", "blip-752"
blip.spec.replicas, blip.spec.autoscaling = 998, {minReplicas=3, maxReplicas=999}
blip.status.autoscaling = {lastDecision={previousReplicas=999, desiredReplicas=998, result="Pending",
  candidateUID=db.slots[chosen].metadata.uid}}
touch(blip)
local function plan()
  local t = prepare("default")
  assert(t.changed["actions/"..chosen] and not next(db.actions))
  return t
end
local prior = plan()
patch("pools", "blip", {spec={autoscaling={observeOnly=true}}})
assert(not prior.commit())
patch("pools", "blip", {spec={autoscaling={observeOnly=false}}})
prior = plan()
patch("members", "mortise.mortise-62", {spec={state={startup=true}}})
assert(not prior.commit() and not prepare("default").changed["actions/"..chosen])
patch("members", "mortise.mortise-62", {spec={state={startup=false}}})
prior = plan()
patch("slots", peer, {status={blip=null}})
assert(not prepare("default").changed["actions/"..chosen], "negative report before its keyed reconcile")
run(peer)
assert(not prior.commit() and not next(db.actions), "availability changed without changing membership")
report(db.slots[peer])
run(peer)
assert(not prepare("default").changed["actions/"..chosen])
clock = clock + 10
renew_all()
clock = clock + 5
prior = plan()
touch(db.slots[chosen])
assert(not prior.commit(), "the chosen VM version must be pinned")
prior = plan()
report(db.slots[peer])
run(peer)
assert(prior.commit(), "a healthy peer renewal must not invalidate the reservation")
assert(#list("actions", "actions") == 1 and db.actions[chosen].spec.request.withdrawUntil)

-- Results from a previous operation cannot advance this instance. Pausing
-- stops new reservations but does not abandon the reserved retirement.
local op = db.actions[chosen]
complete(op)
op.spec.request.sequence = op.spec.request.sequence - 1
assert(not pcall(prepare, chosen))
op.spec.request.sequence = op.spec.request.sequence + 1
prior = prepare(chosen)
touch(op)
assert(not prior.commit())
cp.spec.paused = true
run(chosen)
for _, action in ipairs({"Retire", "Release"}) do
  run(chosen)
  assert(db.actions[chosen].spec.request.action == action)
  complete(db.actions[chosen])
  run(chosen)
end
assert(not db.slots[chosen] and not db.instances[chosen] and not next(db.actions))
cp.spec.paused = false
run("default")
assert(cp.status.phase == "Ready")

-- Even the largest legal simultaneous manual shrink reserves only one
-- maxParallel window. A second planner cannot consume the same surplus.
workers.spec.replicas = 48
prior = prepare("default")
run("default")
assert(not prior.commit() and #list("actions", "actions") == 16)
assert(workers.status.readyReplicas == 48 and workers.status.updatedReplicas == 48)
run("default")
assert(workers.status.readyReplicas == 48 and #list("actions", "actions") == 16)

-- Legacy pending allocations can outnumber Tenon's entire transaction
-- budget. Bind and start only those with a committed reservation.
db.slots, db.actions = {}, {}
workers.spec.replicas = 64
for _, i in pairs(db.instances) do i.status = nil end
run("default")
for name in pairs(db.instances) do run(name) end
assert(#list("slots", "slots") == 16)
for name in pairs(db.slots) do run(name) end
run("default")
assert(#list("actions", "actions") == 16 and #list("slots", "slots") == 16)

-- An almost-full storage pool can have its first rack completely occupied
-- by old instances. Start just one canary in a free rack, and revalidate it
-- when it becomes the capacity that authorizes the first withdrawal.
fleet(996, 64, 999, {[4]=996, [5]=999})
local storage = db.pools.tenon
storage.spec.size = "larger"
run("default")
local canary = "tenon-4"
assert(db.instances[canary].spec.canary and db.instances[canary].spec.zone == "2" and storage.status.replicas == 997)
run(canary)
run(canary)
complete(db.actions[canary])
run(canary)
report(db.slots[canary])
run(canary)
clock = clock + 16
renew_all()
run("default")
assert(not next(db.actions) and storage.status.updatedReplicas == 0 and storage.status.replicas == 997)
clock = clock + 14
prior = prepare("default")
patch("slots", canary, {status={tenon={ready=false}}})
assert(not prior.commit())
run("default")
assert(not next(db.actions) and storage.status.readyReplicas == 996)
run(canary)
report(db.slots[canary])
run(canary)
clock = clock + 1
renew_all()
clock = clock + 15
renew_all()
run("default")
assert(not next(db.actions), "a lost health interval restarts the doubled canary delay")
clock = clock + 14
run("default")
assert(#list("actions", "actions") == 1 and storage.status.updatedReplicas == 1)
