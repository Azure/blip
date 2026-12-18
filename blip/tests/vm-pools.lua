-- lua blip/tests/vm-pools.lua: run the controller against in-memory watches.
local controllers = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
dofile(controllers .. "lib/naming.lua")
dofile(controllers .. "vm-pools.lua")

local NODE, HOST = "compute.tenon.io/node", "hosts.compute.tenon.io/"
local db, expected, queries, items, lists, queued, scans_by_pool
local uid = 0
null = {}
local clock, pool_delay, status_delay = 100
local replay
function resync() replay = true end
function now() return clock end
function queue(k, delay)
  if k == "pool:ns/p" then pool_delay = delay or 0 end
  if k == "poolstatus:ns/p" then status_delay = delay or 0 end
  if not delay then queued[#queued + 1] = k end
end
function key(o)
  local m = o.metadata or o
  return m.namespace and m.namespace .. "/" .. m.name or m.name
end
function copy(t)
  if type(t) ~= "table" then return t end
  local out = {}
  for k, v in pairs(t) do out[k] = copy(v) end
  return out
end
function get(w, k)
  queries[w] = (queries[w] or 0) + 1
  return copy(db[w][k])
end
function list(w, index, value, pool_name)
  local counter = index == "claim" and w..":claim" or w
  lists[counter] = (lists[counter] or 0) + 1
  if index == "pool" then scans_by_pool = scans_by_pool + 1 end
  local out = {}
  for _, o in pairs(db[w]) do
    if index == "all" or index == "address" and o.spec.ip == value
        or index == "node" and (o.metadata.labels or {})[NODE] == value
        or (index == "pool" or index == "claim") and o.metadata.namespace == value
          and (w == "claims" and o.spec.pool or (o.metadata.labels or {})["compute.tenon.io/"..index]) == pool_name then
      out[#out + 1] = copy(o)
    end
  end
  return out
end
function reads(...)
  local out = {}
  for i, q in ipairs({...}) do
    local j = q[1] == "peek" and 2 or 1
    if j == 1 then items = items + 1 end
    out[i] = _G[q[j]](table.unpack(q, j + 1))
  end
  return table.unpack(out, 1, select("#", ...))
end
function expect(w, k, rv)
  assert(db[w][k].metadata.resourceVersion == rv, "stale " .. w .. " " .. k)
  expected[w == "ifaces" and "iface:" .. k or k] = rv
end
function create(w, o)
  items = items + 1
  assert(not db[w][key(o)])
  db[w][key(o)] = copy(o)
  uid = uid + 1
  db[w][key(o)].metadata.uid = tostring(uid)
  db[w][key(o)].metadata.generation = 1
  db[w][key(o)].metadata.resourceVersion = "1"
end
function delete(w, k)
  items = items + 2 -- a peeked object's version and the delete
  if (w == "vms" or w == "volumes") and db[w][k].metadata.finalizers then
    db[w][k].metadata.deletionTimestamp = "now"
    return
  end
  db[w][k] = nil
end
local function merge(o, p)
  for k, v in pairs(p) do
    if v == null then o[k] = nil
    elseif type(v) == "table" and not v[1] and type(o[k]) == "table" then merge(o[k], v)
    else o[k] = copy(v) end
  end
end
function patch(w, k, p)
  local o = assert(db[w][k])
  if w == "vms" or w == "pools" then
    if p.spec then o.metadata.generation = (o.metadata.generation or 1) + 1 end
    o.metadata.resourceVersion = tostring(tonumber(o.metadata.resourceVersion) + 1)
  end
  merge(o, p)
end

local function stopped(vm)
  patch("vms", key(vm), {status={phase="Stopped", stoppedToken=assert(vm.spec.stopToken)}})
end

local function round()
  items = 0
  reconcile("pool:ns/p")
  assert(items <= 1000, "pool commit exceeds Tenon's limit: " .. items)
end

local function pool(count, cidr)
  reset()
  lists, queued, scans_by_pool = {}, {}, 0
  items = 0
  db, expected, queries = {claims={}, pools={}, hosts={}, vms={}, ifaces={}, volumes={}, snapshots={}}, {}, {}
  create("pools", {metadata={name="p", namespace="ns"}, spec={parkedPerHost=count, copies=2,
    gracePeriodSeconds=0, network={cidr=cidr or "10.0.0.0/16"}, boot={}, resources={}}})
  for _, node in ipairs({"a", "b"}) do
    create("hosts", {metadata={name=node}, status={ready=true, storage={striping=true}}})
  end
  round()
  for _, vm in pairs(db.vms) do vm.status = {phase="Running"} end
  for _, iface in pairs(db.ifaces) do iface.status = {phase="Ready"} end
  round()
end

local function claim(name, save)
  create("claims", {metadata={name=name, namespace="ns"},
    spec={pool="p", disks={{name="root", snapshot="base", save=save}}}})
  reconcile("ns/" .. name)
  local c = db.claims["ns/" .. name]
  changed("vms", db.vms["ns/" .. c.status.virtualMachine].metadata)
  return c.status.node
end

pool(3)
create("snapshots", {metadata={name="base", namespace="ns", labels={[HOST.."a"]="true"}},
  spec={}, status={hosts={a={phase="Copying", copied=80}, b={phase="Ready"}}}})
assert(claim("first") == "b")
assert(claim("warm") == "b")
assert(queries.snapshots == 1 and expected["ns/base"] == "1")
local s = db.snapshots["ns/base"]
s.status.hosts.b = {phase="Copying", copied=30}
s.metadata.resourceVersion = "2"
changed("snapshots", s.metadata)
assert(claim("updated") == "a" and expected["ns/base"] == "2")

-- The boot command travels with the disks. Userspace and command completion
-- follow VM readiness, and an old host report cannot supply either.
do
  pool(1)
  local k, init = "ns/setup", "set -e\nexit 37"
  create("claims", {metadata={name="setup", namespace="ns"}, spec={pool="p", init=init,
    disks={{name="root", sizeGiB=1}, {name="work", sizeGiB=1}}}})
  reconcile(k)
  local c = db.claims[k]
  local vm = db.vms["ns/"..c.status.virtualMachine]
  assert(not vm.spec.init and not vm.spec.disks)
  reconcile(k)
  assert(vm.spec.init == init and vm.spec.disks[2].serial == "root")
  vm.status.volumes = {"setup-root", "setup-work"}
  for _, v in pairs(db.volumes) do v.status = {phase="Ready"} end
  reconcile(k)
  assert(c.status.phase == "Ready" and not c.status.userspace and not c.status.init)
  vm.status.userspace = true
  reconcile(k)
  assert(c.status.userspace and not c.status.init)
  vm.status.init = {exitCode=37}
  reconcile(k)
  assert(c.status.phase == "Ready" and c.status.userspace and c.status.init.exitCode == 37)
  vm.status.session = "stale"
  reconcile(k)
  assert(c.status.phase == "Pending" and not c.status.userspace and not c.status.init)
  vm.status.session, vm.spec.init = nil, "other"
  reconcile(k)
  assert(c.status.phase == "Failed" and not c.status.init)
end

-- Attached disks remain bound when their host starts a new session.
do
  pool(1)
  create("snapshots", {metadata={name="weights", namespace="ns"},
    spec={image="example.org/model", sizeGiB=1}})
  create("claims", {metadata={name="reader", namespace="ns"}, spec={pool="p", disks={
    {name="root", sizeGiB=1}, {name="model", snapshot="weights"}}}})
  local c, sn = db.claims["ns/reader"], db.snapshots["ns/weights"]
  sn.status = {origin="c", encrypted=true, integrity="Journal", hosts={
    a={phase="Copying", copied=99}, b={phase="Ready"}}}
  sn.metadata.resourceVersion = "2"
  changed("snapshots", sn.metadata)
  reconcile("ns/reader")
  assert(c.status.node == "b" and expected["ns/weights"] == "2")
  reconcile("ns/reader")
  reconcile("ns/reader")
  local vm, v = db.vms["ns/"..c.status.virtualMachine], db.volumes["ns/reader-model"]
  assert(v.spec.encrypted and v.spec.integrity == "Journal" and v.spec.snapshot == "weights")
  assert(vm.spec.disks[1].volume == "reader-model")
  vm.status.volumes = {"reader-root", "reader-model"}
  db.volumes["ns/reader-root"].status = {phase="Copying"}
  v.status = {phase="Ready"}

  local h = db.hosts.b
  local function event(wake)
    changed("hosts", h.metadata)
    queued = {}
    reconcile("host:b")
    local found = false
    for _, k in ipairs(queued) do if k == "ns/reader" then found = true end end
    assert(found == wake)
  end
  local function phase(want)
    reconcile("ns/reader")
    assert(c.status.phase == want and c.status.node == "b")
    assert(vm == db.vms["ns/"..c.status.virtualMachine] and v == db.volumes["ns/reader-model"])
  end
  local probes, lists_before = queries.hosts, lists.hosts
  phase("Ready")
  assert(queries.hosts == probes and lists.hosts == lists_before)
  event(false)
  -- Userspace can arrive while an inventory-only host update is being
  -- checked. Only the matching, current check can release the report.
  changed("hosts", h.metadata)
  vm.status.userspace = true
  phase("Ready")
  assert(not c.status.userspace)
  changed("hosts", db.hosts.a.metadata)
  queued = {}
  reconcile("host:a")
  assert(#queued == 0)
  local read = reads
  function reads(...)
    local old = read(...)
    changed("hosts", h.metadata)
    return old
  end
  reconcile("host:b")
  reads = read
  assert(#queued == 1 and queued[1] == "host:b")
  queued = {}
  reconcile("host:b")
  assert(#queued == 1 and queued[1] == "ns/reader", "waited for a poll after host check")
  phase("Ready")
  assert(c.status.userspace)
  event(false)
  h.status.ready = false
  event(true)
  phase("Pending")
  h.status.ready, h.status.session = true, "next"
  event(true)
  phase("Pending")
  vm.status.session = "next"
  phase("Ready")
  -- The VM watch can deliver the new session before the host watch. No
  -- further VM event is due, so the host check must wake the Pending claim.
  h.status.session, vm.status.session = "again", "again"
  changed("vms", vm.metadata)
  phase("Pending")
  event(true)
  phase("Ready")
  event(false)
  h.status.session = "new" -- pool list wins the race with the host probe
  changed("hosts", h.metadata)
  queued = {}
  round()
  local woke = false
  for _, k in ipairs(queued) do if k == "ns/reader" then woke = true end end
  assert(woke)
  phase("Pending")
  reset()
  phase("Pending")
  vm.status.session = "new"
  phase("Ready")
  for _, vol in ipairs({v, db.volumes["ns/reader-root"]}) do
    local status = vol.status
    vol.status = {phase="Pending"}
    phase("Pending")
    vol.status = nil
    phase("Pending")
    vol.status = status
    phase("Ready")
  end
  h.status.storageOnly = true
  event(true)
  phase("Pending")
end

-- Hydrating alone isn't enough for an unstriped writable source. A local
pool(2)
create("snapshots", {metadata={name="base", namespace="ns"}, spec={},
  status={hosts={a={phase="Hydrating", copied=50}}}})
s = db.snapshots["ns/base"]
assert(claim("hydrate") == "a")
reconcile("ns/hydrate")
assert(not db.volumes["ns/hydrate-root"])
s.status.hosts.b = {phase="Ready"}
changed("snapshots", s.metadata)
assert(claim("complete") == "b")

local function striped()
  pool(2)
  create("snapshots", {metadata={name="base", namespace="ns", labels={[HOST.."a"]="true", [HOST.."b"]="true"}},
    spec={striping={cachePolicy="OnDemand"}}, status={encrypted=true, striping={phase="Degraded", slots={
      {node="a", generation=2}, {node="b", generation=1}, {node="c", generation=1}}},
      hosts={a={phase="Stored", shard=1, shardPool="pa"}, b={phase="Stored", shard=1, shardPool="pb"}}}})
  return db.snapshots["ns/base"]
end

-- A complete-only host can hold the best shard, but cannot mount a demand reader.
do
  local sn = striped()
  db.hosts.b.status.storage.completeOnly = true
  changed("hosts", db.hosts.b.metadata)
  round()
  assert(claim("demand") == "a")
  sn.spec = {striping={}}
  sn.metadata.resourceVersion = "5"
  changed("snapshots", sn.metadata)
  assert(claim("hydrate") == "b")
end

s = striped()
s.status.striping.phase = "Distributing"
s.status.striping.slots[1].node, s.status.striping.slots[2].node = "d", "e"
s.status.hosts = {d={phase="Copying", copied=10}}
claim("early")
reconcile("ns/early")
assert(not db.volumes["ns/early-root"])
s.status.origin = "d"
changed("snapshots", s.metadata)
reconcile("ns/early")
assert(not db.volumes["ns/early-root"])

-- Both readers are usable, but only b's completed shard is current. Its
-- progress report can lag the shard acknowledgement during a worker restart.
s = striped()
s.status.hosts.a.phase, s.status.hosts.a.copied = "Hydrating", 20
s.status.hosts.b.phase = "Hydrating"
assert(claim("reader-slot") == "b")

s = striped()
assert(claim("slot") == "b") -- a's shard belongs to an old assignment
s.status.hosts.a = {phase="Hydrating", copied=85}
changed("snapshots", s.metadata)
assert(claim("partial") == "a")
s = striped()
s.status.striping.slots[2].offline = true
s.status.hosts.a = {phase="Copying", copied=20}
assert(claim("offline") == "a")
s = striped()
s.status.hosts.a = {phase="Copying", copied=20}
s.status.striping.slots[2].session = "first"
db.hosts.b.status.session = "first"
changed("hosts", db.hosts.b.metadata)
reconcile("host:b")
round()
assert(claim("live-slot") == "b")
-- Storage can restart before the stripe controller has updated the Snapshot.
db.hosts.b.status.session = "second"
changed("hosts", db.hosts.b.metadata)
reconcile("host:b")
round()
assert(claim("retired-slot") == "a")
for _, field in ipairs({"shardPool", "phase"}) do
  s = striped()
  s.status.hosts.a = {phase="Copying", copied=20}
  s.status.hosts.b[field] = field == "phase" and "Pending" or nil
  assert(claim("incomplete") == "a")
end
s = striped()
db.hosts.b.status.storage.striping = false
changed("hosts", db.hosts.b.metadata)
round()
s.metadata.labels[HOST.."a"], s.status.hosts.a = nil, nil
s.spec.striping.width = 3
assert(claim("remote", "next") == "a")
reconcile("ns/remote")
assert(s.metadata.labels[HOST.."a"] == "true")
local vol = db.volumes["ns/remote-root"]
assert(vol.spec.snapshot == "base" and vol.spec.encrypted and vol.metadata.labels[NODE] == "a")

local function stop(name, phase)
  local k = "ns/" .. name
  local c = db.claims[k]
  local save = c.spec.disks[1].save
  local vm = db.vms["ns/" .. c.status.virtualMachine]
  db.volumes[k.."-root"].status = {phase=phase, demand=true}
  reconcile(k)
  vm.status = {phase="Stopped", stoppedToken="stale"}
  c.metadata.deletionTimestamp = "now"
  reconcile(k)
  assert(vm.spec.running == false and db.volumes[k.."-root"])
  local token, rv = vm.spec.stopToken, vm.metadata.resourceVersion
  assert(token and token ~= "" and token ~= "stale" and vm.status.stoppedToken == "stale")
  reconcile(k)
  assert(vm.metadata.resourceVersion == rv and vm.spec.stopToken == token, "stop request loop")
  patch("vms", key(vm), {status={phase="Running", stoppedToken=token}})
  reconcile(k)
  assert(vm.spec.stopToken == token and c.metadata.finalizers and db.volumes[k.."-root"])
  if save then assert(not db.snapshots["ns/"..save]) end
  stopped(vm)
  if save then
    -- A restart racing finalization must not overlap even the first freeze.
    vm.metadata.finalizers = {"blip"}
    reconcile(k)
    assert(vm.metadata.deletionTimestamp and not db.snapshots["ns/"..save])
    patch("vms", key(vm), {spec={running=true}})
    reconcile(k)
    assert(not db.snapshots["ns/"..save] and c.metadata.finalizers)
    vm.metadata.finalizers = nil
    delete("vms", key(vm))
  end
  reconcile(k)
  return vm, c
end
assert(vol.metadata.annotations["compute.tenon.io/snapshot-uid"] == s.metadata.uid)
db.snapshots["ns/base"] = nil
local vm, c = stop("remote", "Copying")
local child = db.snapshots["ns/next"]
assert(vm.spec.gracePeriodSeconds == 5 and child.spec.volume == "remote-root")
assert(child.metadata.annotations["compute.tenon.io/volume-uid"] == vol.metadata.uid)
assert(child.status.volumeSource.node == "a" and child.status.volumeSource.uid == vol.metadata.uid)
assert(not child.status.origin and not child.status.striping)
assert(child.spec.striping.cachePolicy == "OnDemand" and child.spec.striping.width == 3 and not child.metadata.labels)
vol.status.phase = "Ready"
child.status.striping, child.status.hosts = {phase="Distributing"}, {a={phase="Stored"}}
reconcile("ns/remote")
assert(c.metadata.finalizers and db.volumes["ns/remote-root"])
child.status.striping.phase = "Degraded"
reconcile("ns/remote")
assert(c.metadata.finalizers and db.volumes["ns/remote-root"])
child.status.striping.phase = "Ready"
child.spec.striping.cachePolicy = "Hydrate"
reconcile("ns/remote")
assert(c.metadata.finalizers and db.volumes["ns/remote-root"])
child.spec.striping.cachePolicy = "OnDemand"
child.spec.striping.width = 4
reconcile("ns/remote")
assert(c.metadata.finalizers and db.volumes["ns/remote-root"])
child.spec.striping.width = 3
-- A Ready report for another source cannot authorize deleting the Volume.
for _, field in ipairs({"node", "uid"}) do
  local pin = child.status.volumeSource
  local old = pin[field]
  pin[field] = "other"
  reconcile("ns/remote")
  assert(c.metadata.finalizers and db.volumes["ns/remote-root"] and not child.metadata.annotations["compute.tenon.io/save-uid"])
  pin[field] = old
end
reconcile("ns/remote")
assert(not c.metadata.finalizers and not db.volumes["ns/remote-root"])

-- The same claim and disk names do not make the previous generation's save ours.
local previousStop = vm.spec.stopToken
db.claims["ns/remote"] = nil
db.snapshots["ns/base"] = s
round()
claim("remote", "next")
reconcile("ns/remote")
reconcile("ns/remote")
c = db.claims["ns/remote"]
vm = db.vms["ns/"..c.status.virtualMachine]
c.metadata.deletionTimestamp = "now"
vm.status.phase = "Stopped"
db.volumes["ns/remote-root"].status = {phase="Ready"}
reconcile("ns/remote")
assert(vm.spec.stopToken ~= previousStop)
patch("vms", key(vm), {status={phase="Stopped", stoppedToken=previousStop}})
reset()
reconcile("ns/remote")
assert(c.status.message == "stopping the VM" and c.metadata.finalizers)
stopped(vm)
reconcile("ns/remote")
assert(not db.vms[key(vm)])
reconcile("ns/remote")
assert(c.status.message == "snapshot next is taken" and c.metadata.finalizers and db.volumes["ns/remote-root"])

-- Preserve the resolved automatic width and default policy across name reuse.
s = striped()
s.spec.striping = {}
for i = 4, 64 do s.status.striping.slots[i] = {node="storage"..i, generation=1} end
claim("pinned", "next")
reconcile("ns/pinned")
s.metadata.uid, s.spec.striping = "replacement", nil
s.status.striping = nil
vm, c = stop("pinned", "Ready")
child = db.snapshots["ns/next"]
assert(child.spec.striping.cachePolicy == "Hydrate" and child.spec.striping.width == 64 and not child.metadata.labels)
child.spec.striping, child.status = nil, {hosts={[c.status.node]={phase="Ready"}}}
reconcile("ns/pinned")
assert(c.metadata.finalizers and db.volumes["ns/pinned-root"])

-- Chain saves through a wide stripe. The last child, not the initial base,
-- supplies both the format and the clone UID for the second VM.
do
  local parent = striped()
  local slots = parent.status.striping.slots
  for i = 4, 48 do slots[i] = {node="storage"..i, generation=1} end
  for _, name in ipairs({"first", "second"}) do
    parent.status = {striping={phase="Ready", slots=slots}, encrypted=true, integrity="Journal",
      hosts={a={phase="Hydrating", copied=98}, b={phase="Ready"}}}
    changed("snapshots", parent.metadata)
    local k = "ns/"..name
    create("claims", {metadata={name=name, namespace="ns"}, spec={pool="p", disks={
      {name="root", snapshot=parent.metadata.name, save=name}}}})
    reconcile(k)
    reconcile(k)
    local root = assert(db.volumes[k.."-root"])
    assert(root.metadata.labels[NODE] == "b" and root.metadata.annotations["compute.tenon.io/snapshot-uid"] == parent.metadata.uid)
    assert(root.spec.snapshot == parent.metadata.name and root.spec.encrypted and root.spec.integrity == "Journal")
    root.status = {phase="Ready", snapshotUID="wrong-generation"}
    reconcile(k)
    assert(db.claims[k].status.phase == "Failed")
    root.status.snapshotUID = parent.metadata.uid
    local _, c = stop(name, "Ready")
    parent = assert(db.snapshots[k])
    assert(parent.spec.striping.width == 48 and parent.spec.striping.cachePolicy == "OnDemand")
    assert(parent.spec.volume == root.metadata.name and parent.metadata.annotations["compute.tenon.io/volume-uid"] == root.metadata.uid)
    parent.status = {striping={phase="Ready", slots=slots}}
    reconcile(k)
    assert(not c.metadata.finalizers and not db.volumes[k.."-root"])
  end
end

-- A failed clone never published to the VM has no guest writes to save.
striped()
claim("failed", "next")
c = db.claims["ns/failed"]
vm = db.vms["ns/"..c.status.virtualMachine]
vol = db.volumes["ns/failed-root"]
vol.status = {phase="Failed"}
reconcile("ns/failed")
assert(c.status.phase == "Failed" and not vm.spec.disks)
c.metadata.deletionTimestamp = "now"
reconcile("ns/failed")
stopped(vm)
reconcile("ns/failed")
assert(not c.metadata.finalizers and not db.volumes[key(vol)] and not db.snapshots["ns/next"])

-- After attachment neither lost VM state nor a same-name clone excuses a missing save.
striped()
claim("lost", "next")
reconcile("ns/lost")
reconcile("ns/lost")
c = db.claims["ns/lost"]
vm = db.vms["ns/"..c.status.virtualMachine]
vol = db.volumes["ns/lost-root"]
assert(vm.spec.disks and c.metadata.annotations["compute.tenon.io/claim-attached-1"] == vol.metadata.uid)
c.metadata.deletionTimestamp = "now"
db.vms[key(vm)], db.volumes[key(vol)] = nil, nil
reset()
reconcile("ns/lost")
assert(c.metadata.finalizers and c.status.message:find("missing"))
-- A replacement in the old slot can still have the saved disk plugged in.
db.volumes[key(vol)], vol.status = vol, {phase="Ready"}
vm.metadata.uid, vm.metadata.labels["compute.tenon.io/claim"] = "replacement", nil
db.vms[key(vm)] = vm
reconcile("ns/lost")
assert(vm.spec.running and c.metadata.finalizers and not db.snapshots["ns/next"])
db.vms[key(vm)] = nil
local original = vol.metadata.uid
vol.metadata.uid = "replacement"
db.volumes[key(vol)] = vol
reconcile("ns/lost")
assert(c.metadata.finalizers and c.status.message:find("replaced") and not db.snapshots["ns/next"])
vol.metadata.uid, vm.spec.disks, db.vms[key(vm)] = original, nil, vm
reconcile("ns/lost")
assert(db.snapshots["ns/next"] and db.vms[key(vm)] == vm and vm.spec.running)

pool(2)
create("snapshots", {metadata={name="base", namespace="ns", labels={[HOST.."a"]="true"}},
  spec={}, status={hosts={a={phase="Ready"}}}})
assert(claim("plain", "next") == "a")
reconcile("ns/plain")
do
  local read, conditioned = reads
  function reads(...)
    conditioned = false
    for _, q in ipairs({...}) do
      if q[1] == "get" and q[2] == "volumes" and q[3] == "ns/plain-root" then conditioned = true end
    end
    return read(...)
  end
  stop("plain", "Ready")
  reads = read
  assert(conditioned, "save must condition on its source Volume")
end
child = db.snapshots["ns/next"]
assert(child.status.volumeSource.node == "a" and child.status.volumeSource.uid == db.volumes["ns/plain-root"].metadata.uid)
assert(not child.status.origin)
assert(not child.spec.striping and child.metadata.labels[HOST.."a"] and child.metadata.labels[HOST.."b"])
assert(claim("temporary") == "a")
reconcile("ns/temporary")
local before = queries.snapshots
vm, c = stop("temporary", "Ready")
assert(vm.spec.gracePeriodSeconds == 0 and not c.metadata.finalizers and queries.snapshots == before)

-- Release a saved VM, reclaim its name and IP, then use its child as the next root.
-- An event from the old generation must not dispose of the replacement.
pool(1)
db.hosts.b.status.ready = false
round()
create("snapshots", {metadata={name="base", namespace="ns"}, spec={}, status={hosts={a={phase="Ready"}}}})
claim("cycle", "next")
reconcile("ns/cycle")
vm, c = stop("cycle", "Ready")
local slot = key(vm)
local ip = db.ifaces[slot].spec.ip
child = db.snapshots["ns/next"]
assert(child.spec.volume == "cycle-root" and db.volumes["ns/cycle-root"].spec.snapshot == "base")
child.status = {ancestors={"base"}, hosts={a={phase="Ready"}}}
changed("snapshots", child.metadata)
reconcile("ns/cycle")
assert(not db.vms[slot] and not c.metadata.finalizers and not db.volumes["ns/cycle-root"])
db.claims["ns/cycle"] = nil
-- Remove the orphaned interface before asking for another parked VM.
db.pools["ns/p"].spec.parkedPerHost = 0
round()
assert(not db.ifaces[slot])
db.pools["ns/p"].spec.parkedPerHost = 1
round()
local replacement = db.vms[slot]
assert(replacement.metadata.uid ~= vm.metadata.uid and db.ifaces[slot].spec.ip == ip)
replacement.status = {phase="Running"}
db.ifaces[slot].status = {phase="Ready"}
round()
create("claims", {metadata={name="again", namespace="ns"}, spec={pool="p", disks={{name="root", snapshot="next"}}}})
reconcile("ns/again")
changed("vms", vm.metadata)
reconcile("ns/cycle")
reconcile("ns/again")
assert(db.vms[slot] == replacement and db.volumes["ns/again-root"].spec.snapshot == "next")
assert(db.claims["ns/again"].status.address == ip)
assert(db.volumes["ns/again-root"].metadata.annotations["compute.tenon.io/snapshot-uid"] == child.metadata.uid)
reconcile("ns/again")
local again = db.claims["ns/again"]
again.metadata.deletionTimestamp = "now"
replacement.spec.running = false -- already stopped without our request
replacement.status = {phase="Stopped", stoppedToken=vm.spec.stopToken}
local beforeClaim, beforeVM = copy(again), copy(replacement)
reconcile("ns/again")
local request = assert(replacement.spec.stopToken)
assert(request ~= vm.spec.stopToken and again.metadata.finalizers)
-- Discard the whole commit, then replay the same input after a handoff.
again, replacement = beforeClaim, beforeVM
db.claims["ns/again"], db.vms[slot] = again, replacement
reset()
reconcile("ns/again")
assert(replacement.spec.stopToken == request)
stopped(replacement)
patch("vms", slot, {spec={running=true}}) -- restart races release
reconcile("ns/again")
assert(not replacement.spec.running and replacement.spec.stopToken ~= request)
reset()
reconcile("ns/again")
assert(again.metadata.finalizers and db.volumes["ns/again-root"])
stopped(replacement)
reconcile("ns/again")
assert(not again.metadata.finalizers and not db.volumes["ns/again-root"] and not db.vms[slot])

-- Reject aliases before either a warm bind/create or a split bind. The source
-- can appear on either side of the saving disk, or on the disk itself.
for _, warm in ipairs({true, false}) do
  for _, source in ipairs({1, 2, 3}) do
    local sn = striped()
    if not warm then sn.metadata.labels = {} end
    local disks = {{name="root", sizeGiB=1}, {name="data", sizeGiB=1, save="base"}, {name="log", sizeGiB=1}}
    disks[source].sizeGiB, disks[source].snapshot = nil, "base"
    create("claims", {metadata={name="alias", namespace="ns"}, spec={pool="p", disks=disks}})
    local c = db.claims["ns/alias"]
    reconcile("ns/alias")
    assert(c.status.phase == "Failed" and c.status.message:find("base") and c.status.message:find("save"))
    assert(c.status.virtualMachine == "" and not c.metadata.finalizers and not next(db.volumes))
    for _, vm in pairs(db.vms) do assert(not vm.metadata.labels["compute.tenon.io/claim"]) end
    c.spec.disks[2].save = "next"
    c.spec.disks[1].save = "next"
    reconcile("ns/alias")
    assert(c.status.message == "snapshot save names must be unique" and not c.metadata.finalizers)
    c.spec.disks[1].save = nil
    reconcile("ns/alias")
    assert(db.vms["ns/"..c.status.virtualMachine] and c.metadata.finalizers)
    assert((db.volumes["ns/alias-data"] ~= nil) == warm)
    c.spec.disks[2].save = "base"
    reconcile("ns/alias")
    assert(c.status.message == "restore the original claim binding and disks" and c.metadata.finalizers)
  end
end

-- A cached source is pinned in the bind/create commit. Only the next round
-- can pin the server-assigned Volume UID and publish the VM disk list.
striped()
claim("cold")
expected["ns/base"] = nil
claim("warm")
assert(queries.snapshots == 1 and expected["ns/base"] == "1", "clone must pin the cached source")
do
  local c, v = db.claims["ns/warm"], assert(db.volumes["ns/warm-root"])
  local vm = db.vms["ns/"..c.status.virtualMachine]
  assert(c.metadata.annotations["compute.tenon.io/claim-disks"] ==
    '{1={"name"="root","snapshot"="base","volume"="warm-root"}}')
  assert(not vm.spec.disks and v.metadata.annotations["compute.tenon.io/claim-uid"] == c.metadata.uid)
  reset()
  reconcile("ns/warm")
  assert(vm.spec.disks[1].volume == "warm-root" and c.metadata.annotations["compute.tenon.io/claim-attached-1"] == v.metadata.uid)
end
db.volumes["ns/cold-root"].metadata.annotations["compute.tenon.io/snapshot-uid"] = "replacement"
reconcile("ns/cold")
assert(db.claims["ns/cold"].status.phase == "Failed" and not db.vms["ns/"..db.claims["ns/cold"].status.virtualMachine].spec.disks)
-- A missing host request still splits bind and create.
s = striped()
s.metadata.labels = {}
claim("warm")
db.snapshots["ns/base"].metadata.uid = "replacement"
reset()
reconcile("ns/warm")
assert(db.claims["ns/warm"].status.message == "snapshot base was replaced" and not db.volumes["ns/warm-root"])

-- A replacement before its watch event conflicts at commit. Once notified,
-- the next attempt must compare the new UID against the original binding.
s = striped()
s.metadata.labels = {}
claim("race")
s.metadata.resourceVersion, s.metadata.uid = "2", "new-source"
assert(not pcall(reconcile, "ns/race") and not db.volumes["ns/race-root"])
changed("snapshots", s.metadata)
reconcile("ns/race")
assert(db.claims["ns/race"].status.message == "snapshot base was replaced" and not db.volumes["ns/race-root"])

s = striped()
s.metadata.labels = {}
claim("expired")
clock = clock + 16
s.metadata.resourceVersion, s.status.encrypted = "2", false
reconcile("ns/expired")
assert(queries.snapshots == 2 and db.volumes["ns/expired-root"].spec.encrypted == false)

-- A delayed data disk must use the bind-time identity even after a restart.
-- Missing pins cannot be reconstructed by name. Partial clones remain releasable.
do
  local origin = "compute.tenon.io/snapshot-uid"
  local base = striped()
  create("snapshots", {metadata={name="data", namespace="ns"}, spec={}, status={hosts={}}})
  create("claims", {metadata={name="split", namespace="ns"}, spec={pool="p", disks={
    {name="root", snapshot="base"}, {name="db", snapshot="data", save="next"}}}})
  local k = "ns/split"
  reconcile(k)
  local c, data = db.claims[k], db.snapshots["ns/data"]
  local vm = db.vms["ns/" .. c.status.virtualMachine]
  local a = c.metadata.annotations
  assert(a[origin.."-2"] == data.metadata.uid)
  reconcile(k)
  assert(db.volumes[k.."-root"].metadata.annotations[origin] == base.metadata.uid and not db.volumes[k.."-db"])
  reset()
  data.status.hosts[c.status.node] = {phase="Ready"}
  data.metadata.uid = "replacement"
  reconcile(k)
  assert(c.status.message == "snapshot data was replaced" and not db.volumes[k.."-db"])
  a[origin.."-2"] = nil
  reconcile(k)
  assert(c.status.phase == "Failed" and not db.volumes[k.."-db"] and not vm.spec.disks)
  c.metadata.deletionTimestamp = "now"
  reconcile(k)
  stopped(vm)
  reconcile(k)
  assert(not c.metadata.finalizers and not next(db.volumes) and not db.snapshots["ns/next"])
end

-- Root locality wins over all data copies. Do not publish disk names while a copy
-- is outstanding, or report Ready before Blip acknowledges the entire set.
pool(2)
create("snapshots", {metadata={name="base", namespace="ns"}, spec={},
  status={hosts={a={phase="Ready"}, b={phase="Copying", copied=99}}}})
create("snapshots", {metadata={name="data", namespace="ns"}, spec={}, status={hosts={b={phase="Ready"}}}})
create("claims", {metadata={name="multi", namespace="ns"}, spec={pool="p", disks={
  {name="root", snapshot="base"}, {name="db", snapshot="data"}, {name="tmp", sizeGiB=1}}}})
reconcile("ns/multi")
c = db.claims["ns/multi"]
local vk = "ns/" .. c.status.virtualMachine
vm = db.vms[vk]
assert(c.status.node == "a" and not vm.spec.disks)
reconcile("ns/multi")
local data = db.snapshots["ns/data"]
assert(data.metadata.labels[HOST.."a"] and not vm.spec.disks and not db.volumes["ns/multi-db"])
data.status.hosts.a = {phase="Ready"}
changed("snapshots", data.metadata)
reconcile("ns/multi")
reconcile("ns/multi")
assert(vm.spec.disks[3].serial == "root" and vm.spec.disks[1].volume == "multi-db")
assert(db.volumes["ns/multi-db"].metadata.annotations["compute.tenon.io/snapshot-uid"] == data.metadata.uid)
assert(not db.volumes["ns/multi-tmp"].metadata.annotations["compute.tenon.io/snapshot-uid"])
vm.status.volumes = {"multi-root", "multi-db"}
for _, disk in ipairs(vm.spec.disks) do db.volumes["ns/" .. disk.volume].status = {phase="Ready"} end
reconcile("ns/multi")
assert(c.status.phase == "Pending")
table.insert(vm.status.volumes, "multi-tmp")
reconcile("ns/multi")
assert(c.status.phase == "Ready" and c.status.address == db.ifaces[vk].spec.ip)

-- A hyphenated serial must not collide with another claim's root, in either order.
create("claims", {metadata={name="r", namespace="ns"}, spec={pool="p", disks={
  {name="root", sizeGiB=1}, {name="x-root", sizeGiB=1}}}})
reconcile("ns/r")
claim("r-x")
reconcile("ns/r-x")
reconcile("ns/r")
reconcile("ns/r")
local r = db.claims["ns/r"]
local dataKey = "ns/"..db.vms["ns/"..r.status.virtualMachine].spec.disks[1].volume
assert(dataKey ~= "ns/r-x-root" and db.volumes[dataKey] and db.volumes["ns/r-x-root"])
r.metadata.deletionTimestamp = "now"
reconcile("ns/r")
stopped(db.vms["ns/"..r.status.virtualMachine])
reconcile("ns/r")
assert(db.volumes["ns/r-x-root"] and not db.volumes[dataKey] and not r.metadata.finalizers)
db.claims["ns/r"] = nil
reconcile("ns/r")
assert(not lists["volumes:claim"] and not lists["vms:claim"], "normal release needs no orphan query")

pool(3)
create("snapshots", {metadata={name="base", namespace="ns"}, spec={},
  status={hosts={a={phase="Ready"}, b={phase="Ready"}}}})
assert(claim("one") ~= claim("two")) -- load changes before the next pool round
local one = db.claims["ns/one"]
local original = one.status.virtualMachine
one.status = nil
reset()
round()
reconcile("ns/one")
assert(one.status.virtualMachine == original)

-- An unrelated Volume with the generated name must never be plugged in or deleted.
create("volumes", {metadata={name="other-root", namespace="ns", labels={[NODE]="a"}}})
create("claims", {metadata={name="other", namespace="ns"}, spec={pool="p", disks={{name="root", sizeGiB=1}}}})
reconcile("ns/other")
local other = db.claims["ns/other"]
assert(other.status.virtualMachine == "" and other.status.message == "volume other-root is taken")
other.metadata.deletionTimestamp = "now"
reconcile("ns/other")
assert(not other.metadata.finalizers and db.volumes["ns/other-root"])

-- Lost status on delete after restart: stop the indexed VM, not its neighbour.
local other_vm = db.vms["ns/" .. db.claims["ns/two"].status.virtualMachine]
one.status = {virtualMachine=other_vm.metadata.name}
one.metadata.deletionTimestamp = "now"
reset()
round()
local scans = lists.vms
-- An obsolete event points at the neighbour too. The inventory still knows our VM.
local stale = copy(other_vm.metadata)
stale.labels["compute.tenon.io/claim"] = "one"
changed("vms", stale)
reconcile("ns/one")
assert(other_vm.spec.running and not db.vms["ns/" .. original].spec.running)
assert(one.status.virtualMachine == original and lists.vms == scans)
db.vms["ns/" .. original].metadata.deletionTimestamp = "now"
reconcile("ns/one")
assert(one.metadata.finalizers and db.volumes["ns/one-root"], "deleting does not mean stopped")

-- Secondary replay after a forced claim deletion is enough to find orphans. A key
-- already reassigned between notification and reconcile must survive.
reconcile("ns/two")
local orphan = db.volumes["ns/two-root"]
changed("volumes", orphan.metadata)
changed("vms", other_vm.metadata)
db.claims["ns/two"] = nil
other_vm.metadata.labels["compute.tenon.io/claim"] = "replacement"
reconcile("ns/two")
assert(db.vms[key(other_vm)] and not db.volumes[key(orphan)] and lists.vms == scans and not lists.volumes)
assert(lists["vms:claim"] == 1 and lists["volumes:claim"] == 1)

local OWNER, CLAIM, POOL = "compute.tenon.io/claim-uid", "compute.tenon.io/claim", "compute.tenon.io/pool"

-- Names and matching owner labels cannot restore lost binding or attachment pins.
do
  pool(1)
  local k = "ns/guard"
  create("claims", {metadata={namespace="ns", name="guard"}, spec={pool="p", disks={
    {name="root", sizeGiB=1, readOnly=false}, {name="a-b", sizeGiB=2, save="next"}}}})
  reconcile(k)
  reconcile(k)
  local c = db.claims[k]
  local vm = db.vms["ns/"..c.status.virtualMachine]
  local data = assert(db.volumes["ns/guard.disk-a-b-v.vol"])
  assert(vm.spec.disks[1].volume == data.metadata.name)
  -- Persist the original order, not the root-last plug order. An upgraded
  -- controller and lineage GC must recognize these exact v2 bindings.
  assert(c.metadata.annotations["compute.tenon.io/claim-disks"] ==
    '{1={"name"="root","readOnly"=false,"sizeGiB"=1,"volume"="guard-root"},' ..
    '2={"name"="a-b","save"="next","sizeGiB"=2,"volume"="guard.disk-a-b-v.vol"}}')
  assert(data.metadata.annotations["compute.tenon.io/claim-identity"] ==
    ('{1="ns/guard",2=%q,3="p",4=%q,5="guard.disk-a-b-v.vol"}'):format(c.metadata.uid, c.status.node))
  for _, fault in ipairs({{c, "volume-names", "v1"}, {c, "volume-names"}, {c, "claim-interface-uid"},
      {c, "claim-attached"}, {c, "claim-attached-2"}, {vm, "claim-identity"}, {data, "claim-identity"}}) do
    local a, field = fault[1].metadata.annotations, "compute.tenon.io/" .. fault[2]
    local original = assert(a[field])
    a[field], c.status = fault[3], nil
    reset()
    reconcile(k)
    assert(c.status.phase == "Failed" and a[field] == fault[3], field)
    c.metadata.deletionTimestamp = "now"
    reconcile(k)
    assert(c.metadata.finalizers and vm.spec.running and db.volumes[key(data)] == data, field)
    a[field], c.metadata.deletionTimestamp = original, nil
  end
end

-- Freeze even the interval between reserving a VM and publishing the disk list.
pool(2)
create("claims", {metadata={name="guard", namespace="ns"}, spec={pool="p", disks={{name="root", sizeGiB=1}}}})
reconcile("ns/guard")
c = db.claims["ns/guard"]
vm = db.vms["ns/"..c.status.virtualMachine]
c.spec.disks[1].sizeGiB = 2
reconcile("ns/guard")
assert(c.status.phase == "Failed" and not vm.spec.disks and db.volumes["ns/guard-root"].spec.sizeGiB == 1)
c.spec.disks[1].sizeGiB, c.spec.pool = 1, "q"
reconcile("ns/guard")
assert(c.status.phase == "Failed" and not vm.spec.disks and db.volumes["ns/guard-root"].spec.sizeGiB == 1)
c.spec.pool = "p"
local originalUID = vm.metadata.uid
vm.metadata.uid = "reused"
reconcile("ns/guard")
assert(c.status.phase == "Failed" and not vm.spec.disks)
vm.metadata.uid = originalUID
reconcile("ns/guard")
reconcile("ns/guard")
vol = db.volumes["ns/guard-root"]
local diskList = vm.spec.disks
vm.spec.disks = nil
reconcile("ns/guard")
assert(c.status.phase == "Failed" and not vm.spec.disks)
vm.spec.disks = diskList
c.metadata.deletionTimestamp = "now"
c.spec.disks[1].save = "redirect"
reconcile("ns/guard")
assert(c.status.phase == "Failed" and vm.spec.running and not db.snapshots["ns/redirect"])
c.spec.disks[1].save = nil
for _, field in ipairs({NODE, CLAIM, POOL}) do
  local old = vol.metadata.labels[field]
  vol.metadata.labels[field] = "other"
  reconcile("ns/guard")
  assert(c.status.phase == "Failed" and vm.spec.running and db.volumes[key(vol)] == vol)
  vol.metadata.labels[field] = old
end
vol.metadata.annotations[OWNER] = nil
reconcile("ns/guard")
assert(vm.spec.running and c.metadata.finalizers and db.volumes[key(vol)] == vol)
db.claims["ns/guard"] = nil
vol.metadata.annotations[OWNER] = "another-generation"
changed("volumes", vol.metadata)
reconcile("ns/guard")
assert(db.volumes[key(vol)] == vol and not db.vms[key(vm)])

-- A new claim with the same name must not inherit even a VM whose disks have
-- not been made yet. The pool inventory can remember it before watch replay.
pool(2)
local function reuse()
  create("claims", {metadata={name="reuse", namespace="ns"}, spec={pool="p", disks={{name="root", sizeGiB=1}}}})
  reconcile("ns/reuse")
  return db.claims["ns/reuse"]
end
local first = reuse()
db.volumes["ns/reuse-root"] = nil -- Only the VM survives.
vm = db.vms["ns/"..first.status.virtualMachine]
db.claims["ns/reuse"] = nil
reset()
round()
local second = reuse()
assert(first.metadata.uid ~= second.metadata.uid and second.status.phase == "Failed")
assert(second.status.virtualMachine == "" and vm.spec.running and not vm.spec.disks)

-- Inventory replay can finish while the recreated claim is reading its disks.
do
  db.claims["ns/reuse"] = nil
  reset()
  local read = reads
  function reads(...)
    local result = table.pack(read(...))
    reads = read
    round()
    return table.unpack(result, 1, result.n)
  end
  local replacement = reuse()
  assert(queued[#queued] == "ns/reuse" and not replacement.metadata.annotations["compute.tenon.io/claim-vm"])
  reconcile("ns/reuse")
  assert(replacement.status.phase == "Failed" and replacement.status.virtualMachine == "")
  assert(vm.metadata.annotations[OWNER] == first.metadata.uid and not next(db.volumes))
end

-- The label limit plus the longest serial still yields a legal, bounded name.
pool(1)
local longest = string.rep("a", 63)
for _, n in ipairs({longest, longest.."b"}) do
  create("claims", {metadata={name=n, namespace="ns"}, spec={pool="p", disks={
    {name="root", sizeGiB=1}, {name=string.rep("-", 20), sizeGiB=1}}}})
  reconcile("ns/"..n)
end
assert(db.claims["ns/"..longest.."b"].status.phase == "Failed")
reconcile("ns/"..longest)
reconcile("ns/"..longest)
local generated = db.vms["ns/"..db.claims["ns/"..longest].status.virtualMachine].spec.disks[1].volume
assert(#generated <= 95 and db.volumes["ns/"..generated])
for part in generated:gmatch("[^.]+") do assert(not part:match("^-") and not part:match("-$")) end

-- A terminating VM from the previous generation may be listed last. Even a stale
-- watch pointing at that VM must not hide the current one during release.
pool(1)
create("snapshots", {metadata={name="base", namespace="ns"}, spec={}})
claim("same")
c = db.claims["ns/same"]
vm = db.vms["ns/" .. c.status.virtualMachine]
local old = copy(vm)
old.metadata.name, old.metadata.deletionTimestamp = "previous", "now"
old.metadata.annotations["compute.tenon.io/claim-uid"] = "previous-uid"
create("vms", old)
c.status = nil
changed("vms", old.metadata)
reconcile("ns/same")
assert(c.status.virtualMachine == vm.metadata.name, "old event hid the new bind before inventory")
c.status, c.metadata.deletionTimestamp = nil, "now"
reset()
local list_all = list
function list(w, ...)
  local rows = list_all(w, ...)
  if w == "vms" then table.sort(rows, function(a, b) return key(a) < key(b) end) end
  return rows
end
round()
list = list_all
changed("vms", old.metadata)
reconcile("ns/same")
assert(c.metadata.finalizers and not vm.spec.running and db.vms[key(old)].spec.running)

-- Unbound claims can now release directly even after losing the pool and its inventory.
pool(0)
create("claims", {metadata={name="empty", namespace="ns"}, spec={pool="p", disks={{name="root", sizeGiB=1}}}})
reconcile("ns/empty")
c = db.claims["ns/empty"]
c.metadata.deletionTimestamp, db.pools["ns/p"] = "now", nil
reset()
reconcile("ns/empty")
assert(not c.metadata.finalizers)

-- Mortise can fail a read after the last batch was popped from a saved plan.
pool(100)
db.pools["ns/p"], db.vms = nil, {}
round()
local normal_reads = reads
function reads(q, ...)
  if q[1] == "get" and q[2] == "vms" then error("probe interrupted") end
  return normal_reads(q, ...)
end
local ok, err = pcall(round)
reads = normal_reads
assert(not ok and err:match("probe interrupted"))
round()
assert(not next(db.ifaces))

-- Pool status may change while the publisher is suspended on its get. A commit
-- conflict then retries just the publisher, without another inventory.
pool(1)
local normal_get = get
function get(w, k)
  if w == "pools" then coroutine.yield() end
  return normal_get(w, k)
end
local publisher = coroutine.create(reconcile)
assert(coroutine.resume(publisher, "poolstatus:ns/p"))
get = normal_get
db.vms["ns/p-a-1"].status.phase = "Starting"
changed("vms", db.vms["ns/p-a-1"].metadata)
round()
assert(coroutine.resume(publisher))
assert(db.pools["ns/p"].status.parked == 1)
db.pools["ns/p"].status = nil -- discard the conflicted write
local normal_now = now
function now() return clock + 2 end
reconcile("poolstatus:ns/p")
now = normal_now
assert(db.pools["ns/p"].status.parked == 1)

pool(260)
for i = 1, 2 do round() end
assert(lists.vms == 1, "filling four batches should take one inventory")
local seen, n = {}, 0
for k, iface in pairs(db.ifaces) do
  assert(db.vms[k] and not seen[iface.spec.ip])
  seen[iface.spec.ip], n = true, n + 1
end
assert(n == 520)
db.pools["ns/p"] = nil
for i = 1, 8 do round() end
assert(not next(db.vms) and not next(db.ifaces) and lists.vms == 3)

-- A different pool occupies more addresses than the spare transaction budget.
pool(0)
for i = 2, 401 do
  create("ifaces", {metadata={name="foreign"..i, namespace="ns", labels={["compute.tenon.io/pool"]="q"}},
    spec={ip=string.format("10.0.%d.%d", i // 256, i % 256)}})
end
db.pools["ns/p"].spec.parkedPerHost = 80
for i = 1, 4 do round() end
n = 0
for k in pairs(db.vms) do
  local ip = db.ifaces[k].spec.ip
  local a, b = ip:match("10.0.(%d+).(%d+)")
  assert(a * 256 + b > 401)
  n = n + 1
end
assert(n == 160 and lists.vms == 2)

local function blank(i)
  local n = "blank" .. i
  create("claims", {metadata={name=n, namespace="ns"}, spec={pool="p", disks={{name="root", sizeGiB=1}}}})
  reconcile("ns/" .. n)
  return db.claims["ns/" .. n].status
end

-- Even a zero-target pool checks its hosts halfway through an idle renewal.
pool(0)
reconcile("poolstatus:ns/p")
do
  local st, before, checks = db.pools["ns/p"].status, queries.pools, lists.hosts
  clock = clock + 5
  round()
  reconcile("poolstatus:ns/p")
  assert(lists.hosts == checks + 1 and queries.pools == before + 1 and pool_delay == 5)
  assert(st.heartbeat == clock - 5)
  clock = clock + 5
  round()
  reconcile("poolstatus:ns/p")
  assert(st.heartbeat == clock)
end

-- Both sandbox pools want more parks, but p holds the host's only slot.
do
  pool(0)
  db.hosts.b = nil
  local h, p = db.hosts.a, db.pools["ns/p"].spec
  h.status.session, h.status.capacity = "s1", {cpus=1, memoryMiB=512}
  p.sandboxImage, p.parkedPerHost, p.resources = "base", 2, copy(h.status.capacity)
  local q = copy(p)
  q.network.cidr = "10.1.0.0/24"
  create("pools", {metadata={name="q", namespace="ns"}, spec=q})
  round()
  reconcile("pool:ns/q") -- q sees the full host
  local scans = lists.vms
  changed("vms", db.vms["ns/p-a-1"].metadata)
  round()
  reconcile("pool:ns/q")
  assert(lists.vms == scans, "competing refills rescanned a full host after a watch echo")
  assert(not db.vms["ns/p-a-2"] and not db.vms["ns/q-a-1"])

  -- Without a watch event, the next poll must find the slot. Only q gets it.
  db.vms["ns/p-a-1"] = nil
  clock = clock + 5
  reconcile("pool:ns/q")
  round()
  assert(db.vms["ns/q-a-1"] and not db.vms["ns/q-a-2"] and not db.vms["ns/p-a-2"])
end

-- Two origins in one destination: disjoint addresses, shared host capacity.
do
  pool(0)
  db.hosts.b = nil
  local h, p = db.hosts.a, db.pools["ns/p"]
  h.status.session, h.status.capacity = "s1", {cpus=1002, memoryMiB=1002*512}
  p.spec.sandboxImage, p.spec.sandboxClass = "base", "small"
  p.spec.parkedPerHost, p.spec.resources = 1, {cpus=1, memoryMiB=512}
  -- More neighbors than a transaction can pin. All count against both pools.
  for i = 1, 1000 do
    create("vms", {metadata={name="vm"..i, namespace="foreign", labels={[NODE]="a"}},
      spec={resources=p.spec.resources}})
  end
  local q = copy(p.spec)
  q.network.cidr, q.parkedPerHost = "10.1.0.0/24", 2
  create("pools", {metadata={name="q", namespace="ns"}, spec=q})
  create("snapshots", {metadata={name="base", namespace="ns"},
    spec={}, status={hosts={a={phase="Copying", copied=99}, b={phase="Ready"}}}})
  round()
  reconcile("pool:ns/q")
  local vk, other, ck = "ns/p-a-1", "ns/q-a-1", "ns/attempt"
  local vm, sn = db.vms[vk], db.snapshots["ns/base"]
  assert(db.ifaces[vk].spec.ip == "10.0.0.2" and db.ifaces[other].spec.ip == "10.1.0.2")
  assert(not db.vms["ns/q-a-2"])
  vm.status, db.ifaces[vk].status = {phase="Running", session="old"}, {phase="Ready"}
  local function summary(seconds)
    clock = clock + seconds
    round()
    reconcile("poolstatus:ns/p")
    return p.status
  end
  local st = summary(1)
  assert(not st.healthy and st.parked == 0 and sn.metadata.labels[HOST.."a"] == "true")
  vm.status.session = "s1"
  local blip = "compute.tenon.io/blip"
  vm.metadata.finalizers = {"other", blip}
  changed("vms", vm.metadata)
  summary(1)
  -- Full stock, no claims: poll as usual but skip the unchanged write.
  sn.status.hosts.a.phase = "Ready"
  changed("snapshots", sn.metadata)
  local idle = summary(1).heartbeat
  assert(st.healthy and st.parked == 1 and st.backlog == 0)
  assert(summary(5).heartbeat == idle and pool_delay == 5)
  changed("pools", p.metadata, true)
  assert(summary(4).heartbeat == idle and pool_delay == 1)
  assert(summary(1).heartbeat == idle + 10)
  -- A retired offer with no surviving claim can still block a reoffer.
  for _, bit in ipairs({"1", "0", "1"}) do
    p.metadata.annotations = {["compute.tenon.io/sandbox-fence"]=bit}
    queued = {}
    changed("pools", p.metadata, true)
    assert(#queued == 1 and queued[1] == "pool:ns/p")
  end
  assert(summary(1).heartbeat == idle + 11)
  assert(summary(1).heartbeat == idle + 12)
  assert(summary(5).heartbeat == idle + 12)
  sn.status.hosts.a.phase = "Copying"
  changed("snapshots", sn.metadata)
  assert(not summary(1).healthy and st.parked == 0)
  assert(blank(1).phase == "Failed", "the root must match the pool image")
  local attempt = "compute.tenon.io/sandbox-attempt"
  create("claims", {metadata={name="attempt", namespace="ns", annotations={[attempt]="attempt"}},
    spec={pool="p", disks={{name="root", snapshot="base"}}}})
  local c = db.claims[ck]
  reconcile(ck)
  assert(not vm.metadata.labels[CLAIM] and not next(db.volumes))
  assert(summary(1).backlog == 1 and not st.healthy)
  -- One claim, two missing Snapshots, no FIFO ticket. Publish changes
  -- since the last inventory, including a deletion, without listing claims.
  create("claims", {metadata={name="cold", namespace="ns"}, spec={pool="p",
    disks={{name="root", snapshot="x"}, {name="data", snapshot="y"}}}})
  reconcile("ns/cold")
  reconcile("ns/cold")
  clock = clock + 1
  reconcile("poolstatus:ns/p")
  assert(st.backlog == 2 and not lists.claims)
  db.claims["ns/cold"].metadata.deletionTimestamp = "now"
  reconcile("ns/cold")
  assert(summary(1).backlog == 1)
  sn.status.hosts.a.phase, sn.metadata.resourceVersion = "Ready", "2"
  changed("snapshots", sn.metadata)
  assert(not summary(0).healthy, "coalesce subsecond updates")
  assert(summary(1).healthy and st.parked == 1 and st.localImages[1] == "base")
  local heartbeat = st.heartbeat
  assert(summary(4).heartbeat == heartbeat and pool_delay <= 1)
  assert(summary(1).heartbeat == heartbeat + 5)

  -- Hold the watch back: even a fresh-looking offer cannot authorize a bind.
  local stale = {ready=false, storageOnly=true, agent="successor", session="s2",
    capacity={cpus=1002, memoryMiB=1002*512-1}}
  for field, value in pairs(stale) do
    local old = h.status[field]
    h.status[field] = value
    reconcile(ck)
    assert(c.status.virtualMachine == "" and not next(db.volumes))
    h.status[field] = old
  end
  -- A fresh inventory that finds an overdrawn host must also refuse binds.
  db.vms[other].spec.resources.cpus = 2
  round()
  reconcile(ck)
  assert(c.status.virtualMachine == "" and not next(db.volumes))
  db.vms[other].spec.resources.cpus = 1
  round()
  p.spec.sandboxImage = "replacement"
  reconcile(ck)
  assert(not vm.metadata.labels[CLAIM])
  p.spec.sandboxImage = "base"
  -- A competing owner before the watch arrives conflicts on the selected VM.
  patch("vms", vk, {metadata={labels={[CLAIM]="other"}, annotations={[OWNER]="old"}}})
  local ok, err = pcall(reconcile, ck)
  assert(not ok and err:find("stale vms "..vk, 1, true))
  assert(vm.metadata.annotations[OWNER] == "old" and not next(db.volumes))
  patch("vms", vk, {metadata={labels={[CLAIM]=null}, annotations={[OWNER]=null}}})
  changed("vms", vm.metadata)
  round()
  -- The other pool binds while this claim's local checks are in flight.
  db.vms[other].status, db.ifaces[other].status = {phase="Running", session="s1"}, {phase="Ready"}
  reconcile("pool:ns/q")
  create("claims", {metadata={name="neighbor", namespace="ns"},
    spec={pool="q", disks={{name="root", snapshot="base"}}}})
  -- A status echo keeps the plan, including during the guarded read.
  changed("pools", p.metadata, true)
  local guards, scans = {}, lists.vms
  function reads(...)
    local result = table.pack(normal_reads(...))
    for _, r in ipairs({...}) do
      if r[1] ~= "peek" then guards[r[2]] = r[3] end
    end
    if guards.hosts then coroutine.yield() end
    return table.unpack(result, 1, result.n)
  end
  local job = coroutine.create(reconcile)
  assert(coroutine.resume(job, ck))
  reads = normal_reads
  assert(guards.hosts == "a" and guards.pools == "ns/p" and not guards.vms)
  changed("pools", p.metadata, true)
  reconcile("ns/neighbor")
  assert(db.vms[other].metadata.labels[CLAIM] == "neighbor")
  assert(not db.volumes["ns/neighbor-root"].metadata.finalizers)
  expected = {}
  assert(coroutine.resume(job))
  assert(lists.vms == scans and not expected[other] and not expected["foreign/vm1"])
  assert(expected[vk] and expected["iface:"..vk] and expected["ns/base"] == "2")
  local vol = assert(db.volumes[ck.."-root"])
  assert(#vol.metadata.finalizers == 1 and vol.metadata.finalizers[1] == blip)
  assert(vm.metadata.annotations[OWNER] == c.metadata.uid and vol.metadata.annotations[OWNER] == c.metadata.uid)
  assert(vol.metadata.annotations["compute.tenon.io/snapshot-uid"] == sn.metadata.uid)
  changed("vms", vm.metadata)
  assert(summary(1).parked == 0 and st.backlog == 0 and not db.vms["ns/p-a-2"])

  -- Another scheduler spent the same credit. Only its unbound offer can fail,
  -- even though the winner is also Pending until its disk is acknowledged.
  for _, name in ipairs({"excess", "manual"}) do
    create("claims", {metadata={name=name, namespace="ns", annotations={[attempt]="excess"}}, spec=c.spec})
    reconcile("ns/"..name)
  end
  local excess, manual = db.claims["ns/excess"], db.claims["ns/manual"]
  assert(summary(1).backlog == 2)
  reconcile("ns/excess")
  assert(excess.status.phase == "Pending")
  -- Moving out of the FIFO and back must not leave a second count.
  manual.spec.disks[2] = {name="data", snapshot="missing"}
  reconcile("ns/manual")
  assert(summary(1).backlog == 2)
  manual.spec.disks[2] = nil
  reconcile("ns/excess")
  reconcile("ns/manual")
  reconcile(ck)
  assert(excess.status.phase == "Failed" and excess.status.message:find("capacity"))
  assert(manual.status.phase == "Pending" and c.status.phase == "Pending" and vm.spec.disks)
  assert(summary(1).backlog == 1)

  -- A refill races Closing after a controller restart. The rejection is final.
  reset()
  h.status.capacity = {cpus=1003, memoryMiB=1003*512}
  round()
  reconcile("ns/excess")
  reconcile("ns/manual")
  reconcile("ns/manual")
  reconcile("poolstatus:ns/p")
  assert(st.backlog == 1, "only the live, unbound waiter counts after replay")
  local refill = "ns/p-a-2"
  db.vms[refill].status, db.ifaces[refill].status = {phase="Running", session="s1"}, {phase="Ready"}
  -- A ready replacement can reach the scheduler within the same heartbeat.
  local stamp = st.heartbeat
  assert(summary(0).parked == 0 and math.abs(status_delay - 0.20) < 1e-6)
  clock = clock + status_delay
  reconcile("poolstatus:ns/p")
  assert(st.parked == 1 and st.heartbeat == stamp)
  reconcile("ns/excess")
  reconcile("ns/manual")
  assert(excess.status.phase == "Failed" and not db.volumes["ns/excess-root"])
  assert(db.vms[refill].metadata.annotations[OWNER] == manual.metadata.uid)
  assert(summary(0.25).parked == 0 and st.heartbeat == stamp, "publish the matching bind too")
  clock = clock + 0.55
  excess.metadata.deletionTimestamp = "now"
  reconcile("ns/excess")
  assert(not excess.metadata.finalizers)
  -- The counts can be stable by the time the scheduler spends its credit.
  -- A Ready replay must not perpetuate the two accelerated renewals.
  local beat = summary(5).heartbeat
  assert(st.backlog == 0 and not lists.claims)
  vol.status, vm.status.volumes = {phase="Ready"}, {vol.metadata.name}
  reconcile(ck)
  assert(c.status.phase == "Ready" and summary(0).heartbeat == beat)
  assert(summary(1).heartbeat == beat + 1)
  reconcile(ck)
  assert(summary(1).heartbeat == beat + 2)
  assert(summary(4).heartbeat == beat + 2 and pool_delay <= 1)
  assert(summary(1).heartbeat == beat + 7)
  h.metadata.annotations = {["compute.tenon.io/drain"]="slot"}
  changed("hosts", h.metadata)
  reconcile("host:a")
  assert(not summary(1).healthy)
  reconcile(ck)
  assert(c.status.phase == "Ready" and db.vms[vk] == vm and vm.spec.running and not vm.spec.stopToken)
  -- The scheduler retains a once-Ready failed claim. Neither a volume
  -- failure nor replay of that claim may stop the VM or discard the clone.
  vol.status = {phase="Failed", message="storage error"}
  reconcile(ck)
  reset()
  round()
  reconcile(ck)
  assert(c.status.phase == "Failed" and c.metadata.finalizers and not vm.spec.stopToken)
  assert(db.vms[vk] == vm and db.volumes[ck.."-root"] == vol and not vol.metadata.deletionTimestamp)
  c.metadata.deletionTimestamp = "now"
  reconcile(ck)
  assert(c.metadata.finalizers and vm.spec.stopToken)
  stopped(vm)
  reconcile(ck)
  assert(not c.metadata.finalizers and vm.metadata.deletionTimestamp and vol.metadata.deletionTimestamp and db.vms[other])
end

-- A sandbox has one destination host. The claim can read all its local
-- inputs together, even on a Snapshot memo miss. Let every other claim
-- take a distinct slot while the first one's read is suspended.
do
  pool(0)
  db.hosts.b = nil
  local h, p = db.hosts.a, db.pools["ns/p"]
  h.status.session, h.status.capacity = "s1", {cpus=48, memoryMiB=48*512}
  p.spec.sandboxImage, p.spec.parkedPerHost, p.spec.resources = "base", 48, {cpus=1, memoryMiB=512}
  create("snapshots", {metadata={name="base", namespace="ns", labels={[HOST.."a"]="true"}},
    spec={}, status={hosts={a={phase="Ready"}}}})
  round()
  for k, vm in pairs(db.vms) do
    vm.status, db.ifaces[k].status = {phase="Running", session="s1"}, {phase="Ready"}
  end
  round()
  local batches, slots = 0, {}
  function reads(...)
    batches = batches + 1
    local result = table.pack(normal_reads(...))
    if batches == 1 then coroutine.yield() end
    return table.unpack(result, 1, result.n)
  end
  local function offer(i)
    local n = "offer" .. i
    create("claims", {metadata={name=n, namespace="ns", annotations={["compute.tenon.io/sandbox-attempt"]=n}},
      spec={pool="p", disks={{name="root", snapshot="base"}, {name="work", snapshot="base"}}}})
    reconcile("ns/" .. n)
    local vk = "ns/" .. db.claims["ns/" .. n].status.virtualMachine
    assert(not slots[vk] and db.vms[vk].metadata.labels[CLAIM] == n)
    assert(db.volumes["ns/"..n.."-root"] and db.volumes["ns/"..n.."-work"])
    assert(expected[vk] and expected["iface:"..vk] and expected["ns/base"])
    slots[vk] = true
  end
  local first = coroutine.create(offer)
  assert(coroutine.resume(first, 1))
  collectgarbage("collect") -- the suspended reader still owns its miss token
  for i = 2, 48 do offer(i) end
  assert(coroutine.resume(first))
  reads = normal_reads
  assert(coroutine.status(first) == "dead" and queries.claims == 48)
  assert(batches == 48, "serialized bind reads: " .. batches .. " batches for 48 claims")
  assert(queries.snapshots == 2, "missed shared snapshot memo or duplicated a source")
end

-- Neither a seed nor a restored root needs a complete local replica. A
-- private attempt can also attach several named disks from remote stripes.
for _, root in ipairs({"base", "save-abcdef"}) do
  pool(0)
  db.hosts.b = nil
  local h, p = db.hosts.a, db.pools["ns/p"]
  h.status.session, h.status.capacity = "session", {cpus=1, memoryMiB=512}
  p.spec.sandboxImage, p.spec.sandboxStriping = "base", true
  p.spec.parkedPerHost, p.spec.resources = 1, copy(h.status.capacity)
  for _, n in ipairs({"base", "save-abcdef", "save-123"}) do
    create("snapshots", {metadata={namespace="ns", name=n}, spec={striping={cachePolicy="OnDemand", width=4}},
      status={striping={phase="Degraded"}, hosts={b={phase="Stored"}}}})
  end
  local base = db.snapshots["ns/base"]
  local function publish()
    clock = clock + 2
    round()
    reconcile("poolstatus:ns/p")
    return p.status.healthy
  end
  h.status.storage.completeOnly = true
  assert(not publish())
  h.status.storage.completeOnly = false
  base.status.striping.phase, base.status.hosts.a = "Unavailable", {phase="Hydrating", copied=97}
  assert(not publish())
  base.status.striping.phase, base.status.hosts.a = "Ready", nil
  local vm = db.vms["ns/p-a-1"]
  vm.status = {phase="Running", session="session"}
  db.ifaces["ns/p-a-1"].status = {phase="Ready"}
  assert(publish() and p.status.localImages[1] == "base")
  assert(base.metadata.labels[HOST.."a"] == "true" and base.status.striping.automatic.a)
  if root == "base" then
    -- Even an ordinary seed must produce striped saves.
    base.spec.striping, base.status = nil, {hosts={a={phase="Ready"}}}
    changed("snapshots", base.metadata)
  end
  local ck = "ns/offer"
  create("claims", {metadata={name="offer", namespace="ns", annotations={["compute.tenon.io/sandbox-attempt"]="offer"}},
    spec={pool="p", disks={{name="root", snapshot=root, save="save-1"},
      {name="work", snapshot="save-123", save="save-2"}, {name="my-model", snapshot="save-123", readOnly=true},
      {name="scratch", sizeGiB=5, save="save-3"}}}})
  local c, remote = db.claims[ck], db.snapshots["ns/save-123"]
  remote.status.striping.phase = "Distributing"
  reconcile(ck)
  assert(c.status.virtualMachine == "" and not next(db.volumes))
  remote.status.striping.phase = "Degraded"
  changed("snapshots", remote.metadata)
  reconcile(ck)
  assert(c.status.virtualMachine == vm.metadata.name and expected["ns/"..root] and expected["ns/save-123"])
  reconcile(ck)
  reconcile(ck)
  local plugs = vm.spec.disks
  assert(#plugs == 4 and plugs[1].serial == "work" and not plugs[1].readOnly and plugs[4].serial == "root")
  assert(plugs[2].serial == "my-model" and plugs[2].readOnly and plugs[2].volume == "offer.disk-my-model-v.vol")
  assert(db.volumes["ns/offer-scratch"].spec.sizeGiB == 5)
  vm.status.volumes = {}
  for i, d in ipairs(plugs) do
    local v = db.volumes["ns/"..d.volume]
    vm.status.volumes[i] = d.volume
    v.status = v.spec.snapshot and {phase="Copying", demand=true, copied=0} or {phase="Ready"}
  end
  reconcile(ck)
  assert(c.status.phase == "Ready")
  c.spec.disks[3].readOnly = nil
  reconcile(ck)
  assert(c.status.phase == "Failed" and plugs[2].readOnly)
  c.spec.disks[3].readOnly = true
  p.spec.sandboxStriping = false
  reset()
  stop("offer", "Copying")
  for i = 1, 3 do
    local saved = assert(db.snapshots["ns/save-"..i])
    assert(not saved.metadata.labels and saved.spec.striping.cachePolicy == "OnDemand" and not saved.spec.striping.width)
    local vol = assert(db.volumes["ns/"..saved.spec.volume])
    assert(c.metadata.finalizers and saved.status.volumeSource.uid == vol.metadata.uid)
    assert(saved.status.volumeSource.node == vol.metadata.labels[NODE] and not saved.status.origin)
    saved.status.striping = {phase="Ready"}
    reconcile(ck)
    local a = saved.metadata.annotations
    assert(a["compute.tenon.io/save-uid"] == saved.metadata.uid)
    assert(a["compute.tenon.io/save-parent"] == ({root, "save-123"})[i])
  end
  assert(not c.metadata.finalizers and not next(db.volumes))
end

-- A warm sandbox plan is only a candidate. The metadata event could be a
-- real change, and a second event can supersede the claim's guarded reads.
for _, race in ipairs({"delete", "gone", "replace", "policy", "session", "expiry", "watch", "withdraw", "drain"}) do
  pool(0)
  db.hosts.b = nil
  local h, p = db.hosts.a, db.pools["ns/p"]
  h.status.session, h.status.capacity = "s1", {cpus=1, memoryMiB=512}
  p.spec.sandboxImage, p.spec.sandboxClass = "base", "small"
  p.spec.parkedPerHost, p.spec.resources = 1, {cpus=1, memoryMiB=512}
  create("snapshots", {metadata={name="base", namespace="ns", labels={[HOST.."a"]="true"}},
    spec={}, status={hosts={a={phase="Ready"}}}})
  round()
  local vm, tap = db.vms["ns/p-a-1"], db.ifaces["ns/p-a-1"]
  vm.status, tap.status = {phase="Running", session="s1"}, {phase="Ready"}
  round()
  create("claims", {metadata={name="offer", namespace="ns", annotations={["compute.tenon.io/sandbox-attempt"]="offer"}},
    spec={pool="p", disks={{name="root", snapshot="base"}}}})
  changed("pools", p.metadata, true)
  if race == "delete" then p.metadata.deletionTimestamp = "now"
  elseif race == "gone" then db.pools["ns/p"] = nil
  elseif race == "replace" then p.metadata.uid = "other"
  elseif race == "policy" then p.spec.sandboxClass = "large"
  elseif race == "session" then h.status.session = "new"
  elseif race == "drain" then h.metadata.annotations = {["compute.tenon.io/drain"]="slot"}
  elseif race == "expiry" then clock = clock + 16 end
  local guarded = false
  function reads(q, ...)
    local result = table.pack(normal_reads(q, ...))
    if q[1] == "get" and q[2] == "pools" then
      guarded = true
      if race == "watch" then
        patch("pools", "ns/p", {spec={hostSelector={zone="elsewhere"}}})
        changed("pools", p.metadata, true)
      elseif race == "withdraw" then
        changed("ifaces", tap.metadata)
      end
    end
    return table.unpack(result, 1, result.n)
  end
  reconcile("ns/offer")
  reads = normal_reads
  assert(guarded == (race ~= "expiry"), race)
  assert(not vm.metadata.labels[CLAIM] and not next(db.volumes), "bound despite "..race)
  if race == "drain" then
    changed("hosts", h.metadata)
    reconcile("host:a")
    round(); round()
    clock = clock + 1
    reconcile("poolstatus:ns/p")
    assert(not p.status.healthy and p.status.parked == 0 and not next(db.vms) and not next(db.ifaces))
    db.snapshots["ns/base"] = nil
    reconcile("ns/offer")
    assert(db.claims["ns/offer"].status.phase == "Failed")
    h.metadata.annotations = nil
    changed("hosts", h.metadata)
    reconcile("host:a")
    round()
    assert(next(db.vms) and next(db.ifaces))
  elseif race == "delete" or race == "gone" then
    round(); round()
    assert(not next(db.vms) and not next(db.ifaces), "deleted pool retained a park")
  end
end

-- A pool list can complete a pending host probe. It must wake the waiting
-- bind immediately and forget a cancelled peer, even on an unchanged host.
do
  pool(2)
  db.hosts.b.status.ready = false
  round()
  local h = db.hosts.a
  changed("hosts", h.metadata)
  for _, n in ipairs({"live", "gone"}) do
    create("claims", {metadata={name=n, namespace="ns"}, spec={pool="p", disks={{name="root", sizeGiB=1}}}})
    reconcile("ns/" .. n)
  end
  db.claims["ns/gone"] = nil
  reconcile("ns/gone")
  queued = {}
  round()
  assert(#queued == 1 and queued[1] == "ns/live" and not next(db.volumes))
  reconcile("ns/live")
  assert(db.volumes["ns/live-root"])
  changed("hosts", h.metadata)
  queued = {}
  reconcile("host:a")
  assert(#queued == 0)
end

-- A singleton may resume every watch without replaying a single child.
-- Simulate losing and regaining it, then drain the coalesced reset requests.
do
  pool(1)
  local lost = "ns/" .. blank(1).virtualMachine
  changed("vms", db.vms[lost].metadata)
  assert(blank(2).virtualMachine ~= "")
  assert(blank(3).virtualMachine == "" and blank(4).virtualMachine == "")
  for _, name in ipairs({"gone", "live"}) do
    create("claims", {metadata={name=name, namespace="ns"},
      spec={pool="p", disks={{name="root", snapshot="missing"}}}})
    reconcile("ns/" .. name)
  end
  queued = {}
  changed("snapshots", {namespace="ns", name="missing"})
  assert(#queued == 2)
  queued, replay = {}, false
  reset()
  local carried = #queued
  db.claims["ns/blank1"], db.claims["ns/blank3"], db.claims["ns/gone"] = nil, nil, nil
  replay = false
  reset()
  assert(replay and #queued == carried, "acquisition must replay without retaining the old indexes")
  local pending = {}
  for _, k in ipairs(queued) do pending[k] = true end
  assert(pending["pool:ns/p"] and pending["ns/blank1"] and pending["ns/blank2"])
  reconcile("ns/blank1")
  assert(not db.vms[lost] and not db.volumes["ns/blank1-root"])
  round()
  for k in pairs(db.claims) do reconcile(k) end
  queued = {}
  changed("snapshots", {namespace="ns", name="missing"})
  assert(#queued == 1 and queued[1] == "ns/live")
  for _, vm in pairs(db.vms) do vm.status = {phase="Running"} end
  for _, iface in pairs(db.ifaces) do iface.status = {phase="Ready"} end
  queued = {}
  round()
  assert(queued[1] == "ns/blank4" and not queued[2])
end

-- Reject malformed pool input before allocating even the first park.
for _, cidr in ipairs({"10.0.0.0.1/24", "10.0.0.0./24", "10.0.0.0/24x", "10.0.0.256/24",
    "256.0.0.0/24", "10.00.0.0/24", "10.0.0.0/31", "10.0.0.0/0"}) do
  local ok, msg = pcall(pool, 1, cidr)
  assert(not ok and msg:match("network.cidr") and not next(db.vms), cidr)
end
pool(0)
db.pools["ns/p"].spec.network.dns = {"10.0.0.1/24"}
assert(not pcall(round))

-- Avoid host addresses and the network, router and broadcast of a narrower
-- foreign prefix. A wider prefix can occupy our router and block every park.
pool(0, "10.0.1.0/24")
db.hosts.a.spec = {address="10.0.1.2"}
db.hosts.b.status.network = {interfaces={"10.0.1.6/30"}}
db.pools["ns/p"].spec.parkedPerHost = 1
round()
for _, iface in pairs(db.ifaces) do assert(iface.spec.ip == "10.0.1.3" or iface.spec.ip == "10.0.1.8") end
db.hosts.b.status.network.interfaces = {"10.0.1.1/16"}
round()
assert(not next(db.vms))
round()
assert(not pcall(round) and not next(db.vms))
db.hosts.b.status.network.interfaces = {}
round()
assert(next(db.vms))

-- Publishing refill taps cannot interrupt a warm burst. The same address
-- on a foreign prefix can reserve a parked address and must invalidate immediately.
do
  pool(3)
  local h = db.hosts.a
  local function advertise(interfaces)
    h.status.network = {interfaces=interfaces}
    changed("hosts", h.metadata)
    reconcile("host:a")
  end
  advertise({"10.0.0.2/16", "10.0.0.3/16"})
  assert(blank(1).virtualMachine ~= "")
  advertise({"10.0.0.3/16"})
  assert(blank(2).virtualMachine ~= "")
  advertise({"10.0.0.3/30"})
  assert(blank(3).virtualMachine == "")
end

-- Even a Running VM is unusable if its interface disappears or drifts.
for _, fault in ipairs({"missing", "deleting", "address", "prefix", "node", "host"}) do
  pool(1)
  local k = "ns/p-a-1"
  local i = db.ifaces[k]
  if fault == "missing" then db.ifaces[k] = nil
  elseif fault == "deleting" then i.metadata.deletionTimestamp = "now"
  elseif fault == "address" then i.spec.ip = "10.0.0.2.3"
  elseif fault == "prefix" then i.spec.prefixLength = 24
  elseif fault == "node" then i.metadata.labels[NODE] = "b"
  else db.hosts.b.spec = {address=i.spec.ip} end
  changed("ifaces", i.metadata)
  round()
  assert(not db.vms[k] and db.vms["ns/p-a-2"] and blank(1).node == "b", fault)
end

-- The template annotation survives VM edits. Only a single, same-name tap
-- belongs to this slot, even when both VM and interface still report healthy.
for _, nets in ipairs({{}, {{interface="p-b-1"}}, {{interface="p-a-1"}, {interface="extra"}}}) do
  pool(1)
  local k = "ns/p-a-1"
  db.vms[k].spec.networks = nets
  changed("vms", db.vms[k].metadata)
  round()
  assert(not db.vms[k] and db.vms["ns/p-a-2"] and blank(1).node == "b")
end

-- An interface name can be reused despite immutable IP and node. Never
-- plug root into a rewired VM, or retain Ready across loss of its tap.
do
  pool(1)
  local k, ck = "ns/" .. blank(1).virtualMachine, "ns/blank1"
  local vm, i, c = db.vms[k], db.ifaces[k], db.claims[ck]
  local uid = i.metadata.uid
  i.metadata.uid = "replacement"
  reconcile(ck)
  assert(c.status.phase == "Failed" and not vm.spec.disks)
  i.metadata.uid = uid
  vm.spec.networks[1].interface = "other"
  reconcile(ck)
  assert(not vm.spec.disks and c.status.phase ~= "Ready")
  vm.spec.networks[1].interface = vm.metadata.name
  reconcile(ck)
  vm.status.volumes = {vm.spec.disks[1].volume}
  db.volumes["ns/" .. vm.spec.disks[1].volume].status = {phase="Ready"}
  reconcile(ck)
  assert(c.status.phase == "Ready")
  queued = {}
  i.status.phase = "Failed"
  changed("ifaces", i.metadata)
  assert(queued[1] == ck or queued[2] == ck)
  reconcile(ck)
  assert(c.status.phase == "Pending" and c.status.address == "")
  queued = {}
  i.status.phase = "Ready"
  changed("ifaces", i.metadata)
  assert(queued[1] == ck or queued[2] == ck)
  reconcile(ck)
  assert(c.status.phase == "Ready" and c.status.address == i.spec.ip)
  i.metadata.uid = "replacement"
  reconcile(ck)
  assert(c.status.phase ~= "Ready" and c.status.address == "")
  db.ifaces[k] = nil
  c.metadata.deletionTimestamp = "now"
  reconcile(ck)
  stopped(vm)
  reconcile(ck)
  assert(not c.metadata.finalizers and not db.vms[k])
end

-- Withdraw immediately on interface changes. A transient setup failure can
-- recover, and a bind must condition on that exact interface version.
do
  pool(1)
  local k = "ns/p-a-1"
  local i = db.ifaces[k]
  i.status = {phase="Failed", message="temporary setup error"}
  changed("ifaces", i.metadata)
  assert(blank(1).node == "b" and blank(2).virtualMachine == "")
  round()
  reconcile("poolstatus:ns/p")
  assert(db.pools["ns/p"].status.parked == 0 and db.vms[k])
  i.status, i.metadata.resourceVersion = {phase="Ready"}, "3"
  changed("ifaces", i.metadata)
  round()
  reconcile("ns/blank2")
  assert(expected["iface:"..k] == "3")
  i.status = {phase="Failed", message="10.0.0.2 conflicts with the address of a host"}
  changed("ifaces", i.metadata)
  clock = clock + 1
  round()
  assert(db.vms[k].metadata.labels[CLAIM] == "blank2" and db.ifaces[k] == i)
end

-- Silent failures still expire. Repeated events cannot renew grace, and a
-- replacement that fails on the same host gets a longer retry interval.
for _, fault in ipairs({"vms", "ifaces"}) do
  pool(1)
  local k, other = "ns/p-a-1", "ns/p-b-1"
  local healthy, tap, scans = db.vms[other], db.ifaces[k], scans_by_pool
  db[fault][k].status = fault == "vms" and {phase="Failed"} or nil
  changed(fault, db[fault][k].metadata)
  round()
  clock = clock + 119
  changed(fault, db[fault][k].metadata)
  round()
  assert(db.vms[k] and not db.vms["ns/p-a-2"])
  clock = clock + 1
  round()
  assert(not db.vms[k] and db.ifaces[k] == tap and expected[k] and expected["iface:"..k])
  round()
  local nextKey = "ns/p-a-2"
  local replacement = assert(db.vms[nextKey])
  assert(not db.ifaces[k] and db.ifaces[nextKey].spec.ip ~= tap.spec.ip)
  round()
  clock = clock + 120
  round()
  assert(db.vms[nextKey] == replacement)
  clock = clock + 120
  round()
  assert(not db.vms[nextKey] and db.vms[other] == healthy and scans_by_pool == scans)
  assert(blank(1).virtualMachine == healthy.metadata.name)
end

-- A conflicting park no longer fills its slot. Keep its address and interface
-- until the VM has actually disappeared, including across host loss.
do
  pool(1)
  local k, replacement = "ns/p-a-1", "ns/p-a-2"
  local vm, i = db.vms[k], db.ifaces[k]
  vm.status.phase = "Pending"
  i.status = {phase="Failed", message=i.spec.ip.."/16 conflicts with 10.0.0.6/30's network"}
  changed("ifaces", i.metadata)
  local remove = delete
  function delete(w, name)
    if w == "vms" and name == k then vm.metadata.deletionTimestamp = "now" else remove(w, name) end
  end
  round()
  delete = remove
  assert(vm.metadata.deletionTimestamp and db.ifaces[replacement].spec.ip ~= i.spec.ip)
  db.hosts.a.status.ready = false
  round()
  assert(db.ifaces[k] == i and db.vms[replacement])
  db.vms[k] = nil
  changed("vms", vm.metadata)
  round()
  assert(not db.ifaces[k] and db.vms[replacement])
end

-- An exhausted prefix must still drain speculative writes and interface deletes.
-- Retrying it must not list the entire inventory each time.
pool(0)
db.pools["ns/p"].spec.network.cidr = "10.0.0.0/30"
db.pools["ns/p"].spec.parkedPerHost = 1
round()
local full_scans = scans_by_pool
for i = 1, 3 do
  local ok, msg = pcall(round)
  assert(not ok and msg:match("network .* is full"))
end
assert(scans_by_pool == full_scans, "full prefix forced an inventory rebuild")
local vk, vm = next(db.vms)
db.vms[vk] = nil
changed("vms", vm.metadata)
round()
assert(not next(db.ifaces))
round()
assert(next(db.vms) and scans_by_pool == full_scans)

-- Running stock on a partitioned host is counted for status, but cannot serve waiters.
pool(2)
db.hosts.a.status.ready, db.hosts.b.status.ready = false, false
round()
for i = 1, 10 do assert(blank(i).virtualMachine == "") end
queued = {}
round()
assert(#queued == 0, "unreachable VMs woke waiting claims")
db.hosts.a.status.ready = true
round()
assert(#queued == 2 and queued[1] == "ns/blank1" and queued[2] == "ns/blank2")
for i = 1, 10 do db.claims["ns/blank" .. i] = nil; reconcile("ns/blank" .. i) end

-- Removing one of two identical labels must not let a replacement claim bind
-- before secondary replay. The UID alone still protects the relabelled VM.
pool(2)
local left, right = db.vms["ns/p-a-1"], db.vms["ns/p-b-1"]
left.metadata.labels[CLAIM], right.metadata.labels[CLAIM] = "blank1", "blank1"
left.metadata.annotations[OWNER] = "old"
reset()
round()
local scans_before = scans_by_pool
left.metadata.labels[CLAIM] = nil
left.spec.running = false
changed("vms", left.metadata)
round()
assert(blank(1).phase == "Failed" and lists["vms:claim"] == 1)
assert(db.vms[key(left)] == left and scans_by_pool == scans_before)

-- VM notifications and early timer wakes during a burst must not start inventories.
pool(24)
local before_lists = lists.vms
local start, gets = clock, queries.pools
for i = 1, 40 do
  clock = start + (i - 1) / 8
  pool_delay = nil
  local st = blank(i)
  assert(pool_delay == math.min(0.25, start + 5 - clock))
  pool_delay = nil
  changed("vms", db.vms["ns/" .. st.virtualMachine].metadata)
  assert(not pool_delay)
  round()
  assert(pool_delay == math.min(0.25, start + 5 - clock))
  assert(queries.pools == gets and lists.vms == before_lists)
end
clock = start + 5
blank(41)
assert(pool_delay == 0)
round()
assert(queries.pools == gets + 1 and lists.vms == before_lists)
assert(not db.vms["ns/p-a-25"] and not db.vms["ns/p-b-25"], "poll started boots during warm demand")
assert(pool_delay == 0.25)
blank(42)
clock = clock + 0.25
round()
assert(queries.pools == gets + 2 and lists.vms == before_lists)
assert(db.vms["ns/p-a-25"] and db.vms["ns/p-b-25"], "quiet interval lost refill work")

-- Keep binding against a local root with idle stock elsewhere. Repeat with
-- more hosts than one trickle can cover joining just before the deadline.
for _, joins in ipairs({0, 18}) do
  pool(80)
  create("snapshots", {metadata={name="base", namespace="ns"}, spec={},
    status={hosts={a={phase="Ready"}}}})
  local start = clock
  for i = 1, 120 do
    clock = start + i / 8
    local node = claim("steady" .. i)
    if i <= 80 then assert(node == "a") else assert(node == "b") end
    if i == 79 then
      for j = 1, joins do
        local node = string.format("join%02d", j)
        create("hosts", {metadata={name=node}, status={ready=true}})
        changed("hosts", db.hosts[node].metadata)
        reconcile("host:" .. node)
      end
    end
    round()
    local boots = 0
    for _, vm in pairs(db.vms) do if not vm.status then boots = boots + 1 end end
    local target = 0
    if i >= 80 then target = joins == 0 and 1 or 16 end
    if i >= 120 then target = joins == 0 and 3 or 32 end
    assert(boots == target, "unexpected sustained refill at bind " .. i .. ": " .. boots)
  end
  assert(db.vms["ns/p-a-81"] and db.vms["ns/p-b-81"])
  for j = 1, joins do assert(db.vms[string.format("ns/p-join%02d-1", j)], "starved join " .. j) end
  assert(scans_by_pool == (joins == 0 and 2 or 4), "steady demand rebuilt placement outside the join")
end

-- A trickle boot finishes during steady turnover. Its local root should
-- beat remote stock immediately, even while further boots are deferred.
do
  pool(80)
  create("snapshots", {metadata={name="base", namespace="ns"}, spec={}, status={hosts={a={phase="Ready"}}}})
  for i = 1, 80 do
    clock = clock + 0.125
    local k = "ns/turn" .. i
    assert(claim("turn" .. i) == "a")
    db.claims[k].metadata.deletionTimestamp = "now"
    reconcile(k)
    stopped(db.vms["ns/" .. db.claims[k].status.virtualMachine])
    reconcile(k)
    round()
  end
  local boots = 0
  for k, vm in pairs(db.vms) do
    if not vm.status then
      boots = boots + 1
      vm.status, db.ifaces[k].status = {phase="Running"}, {phase="Ready"}
      changed("vms", vm.metadata)
      changed("ifaces", db.ifaces[k].metadata)
    end
  end
  assert(boots == 1)
  round()
  assert(claim("local-again") == "a", "deferred boots hid a ready local replacement")
end

-- Cleanup can consume the entire write batch on a refill deadline. Another
-- namespace can fill normally while the hot pool finishes its selected slots.
do
  pool(8)
  clock = clock + 5
  blank(1)
  blank(2)
  round()
  for i = 1, 160 do
    local iface = copy(db.ifaces["ns/p-a-1"])
    iface.metadata.name = "orphan" .. i
    create("ifaces", iface)
    changed("ifaces", iface.metadata)
  end
  clock = clock + 5
  blank(3)
  round() -- first 160 dirty names
  round()
  assert(not db.ifaces["ns/orphan1"] and not db.vms["ns/p-a-9"])
  local other = copy(db.pools["ns/p"])
  other.metadata.namespace = "other"
  other.spec.parkedPerHost, other.spec.network.cidr = 12, "10.1.0.0/16"
  create("pools", other)
  reconcile("pool:other/p")
  assert(db.vms["other/p-a-12"] and db.vms["other/p-b-12"])
  round()
  assert(db.vms["ns/p-a-9"] and db.vms["ns/p-b-9"], "cleanup consumed the refill budget")
  assert(not db.vms["ns/p-a-10"] and not db.vms["ns/p-b-10"])
end

-- A move reports only the new label. Withdraw the old stock before the next
-- bind and refill its slot without rebuilding the pool. The interface event
-- can arrive first and already have queued a read in the destination pool.
for _, move_iface in ipairs({false, true}) do
  pool(1)
  local other = copy(db.pools["ns/p"])
  other.metadata.name, other.spec.parkedPerHost = "q", 0
  create("pools", other)
  reconcile("pool:ns/q")
  local scans, vk = scans_by_pool, "ns/p-a-1"
  for _, w in ipairs(move_iface and {"ifaces", "vms"} or {"vms"}) do
    local meta = db[w][vk].metadata
    meta.labels["compute.tenon.io/pool"], meta.resourceVersion = "q", "2"
    changed(w, meta)
  end
  assert(blank(1).node == "b" and blank(2).virtualMachine == "")
  db.claims["ns/blank2"] = nil
  reconcile("ns/blank2")
  for i = 1, 5 do round() end -- reprobe occupied names and addresses
  local replacements = 0
  for k, vm in pairs(db.vms) do
    if k ~= vk and vm.metadata.labels[NODE] == "a" then replacements = replacements + 1 end
  end
  assert(replacements == 1 and db.ifaces[vk] and scans_by_pool == scans)
  assert(pool_delay == 5, "foreign VM caused an immediate orphan retry loop")
end

-- A selector change during the quiet interval invalidates even warm placement.
pool(3)
blank(1)
patch("pools", "ns/p", {spec={hostSelector={zone="new"}}})
changed("pools", db.pools["ns/p"].metadata, true)
assert(blank(2).virtualMachine == "", "bound through a stale pool selector")
db.hosts.a.metadata.labels = {zone="new"}
round()
reconcile("ns/blank2")
assert(db.claims["ns/blank2"].status.node == "a")

-- The last ready VM triggers immediate repair even before a waiter arrives.
pool(1)
before_lists = lists.vms
blank(1)
blank(2)
assert(pool_delay == 0)
round()
assert(lists.vms == before_lists and db.vms["ns/p-a-2"])

-- A striped claim cannot use the remaining stock. Its wait breaks the quiet interval.
striped()
db.hosts.b.status.storage.striping = false
round()
assert(claim("available") == "a" and claim("last") == "a")
assert(pool_delay == 0.25)
create("claims", {metadata={name="waiting", namespace="ns"},
  spec={pool="p", disks={{name="root", snapshot="base"}}}})
reconcile("ns/waiting")
assert(pool_delay == 0)
before_lists = lists.vms
round()
assert(lists.vms == before_lists and db.vms["ns/p-a-3"])

-- A new arrival can run before a woken waiter on every turnover. Only the
-- striped host is contested; the other host must still serve ordinary work.
do
  assert(blank(1).node == "b")
  local vm = db.vms["ns/p-a-3"]
  vm.status, db.ifaces[key(vm)].status = {phase="Running"}, {phase="Ready"}
  changed("vms", vm.metadata)
  changed("ifaces", db.ifaces[key(vm)].metadata)
  round()
  create("claims", {metadata={name="arrival", namespace="ns"},
    spec={pool="p", disks={{name="root", snapshot="base"}}}})
  reconcile("ns/arrival")
  -- Both striped waiters precede ordinary, but only one can use this stock.
  create("snapshots", {metadata={name="local", namespace="ns"}, spec={}, status={hosts={a={phase="Ready"}}}})
  create("claims", {metadata={name="ordinary", namespace="ns"},
    spec={pool="p", disks={{name="root", snapshot="local"}}}})
  reconcile("ns/ordinary")
  assert(db.claims["ns/ordinary"].status.node == "b", "reserved locality winner hid ordinary stock")
  queued = {}
  reconcile("ns/waiting")
  assert(db.claims["ns/waiting"].status.node == "a", "new arrival stole the waiter's refill")
  assert(db.claims["ns/arrival"].status.virtualMachine == "")
  assert(queued[1] == "ns/arrival")
end

-- Equal hosts under continuous refill. Let every replacement become ready before
-- the next burst, with tied creation timestamps and a restart mid-drain.
do
  pool(0)
  for i = 3, 12 do
    create("hosts", {metadata={name="host"..i}, status={ready=true, storage={striping=true}}})
  end
  db.pools["ns/p"].spec.parkedPerHost = 10
  reset()
  local original, served = {}, {}
  for wave = 0, 8 do
    clock = clock + 0.25
    round()
    local fresh = 0
    for k, vm in pairs(db.vms) do
      if not vm.status then
        fresh = fresh + 1
        if wave == 0 then original[k] = true end
        vm.status, db.ifaces[k].status = {phase="Running"}, {phase="Ready"}
        changed("vms", vm.metadata)
        changed("ifaces", db.ifaces[k].metadata)
      elseif original[k] and k:match("[137]$") then
        -- Withdraw and recheck arbitrary positions, including the oldest VM.
        changed("ifaces", db.ifaces[k].metadata)
      end
    end
    assert(fresh == (wave == 0 and 120 or 15))
    round()
    if wave == 5 then reset(); round() end
    for j = 1, 15 do
      local n = 15*wave + j
      local st = blank(n)
      local k = "ns/"..st.virtualMachine
      served[st.node] = (served[st.node] or 0) + 1
      assert(served[st.node] == math.ceil(n/12), "uneven bind load")
      if n <= 120 then assert(original[k], "bound a refill before draining initial stock") end
      original[k] = nil
      changed("vms", db.vms[k].metadata)
    end
  end
  assert(not next(original))
end

-- Locality wins even over older remote stock; a cancelled reservation
-- returns to its original position on recheck.
do
  pool(3)
  for k, vm in pairs(db.vms) do
    vm.metadata.annotations["compute.tenon.io/parked-at"] = nil
    local age = vm.metadata.labels[NODE] == "a" and 10 or 0
    vm.metadata.creationTimestamp = ("2026-01-01T00:00:%02dZ"):format(age + 4 - tonumber(k:match("%d+$")))
  end
  reset()
  round()
  create("snapshots", {metadata={name="base", namespace="ns"}, spec={}, status={hosts={a={phase="Ready"}}}})
  local old = copy(db.vms)
  assert(claim("discard") == "a" and db.claims["ns/discard"].status.virtualMachine == "p-a-3")
  db.vms = old
  clock = clock + 1
  round()
  assert(claim("next") == "a" and db.claims["ns/next"].status.virtualMachine == "p-a-2")
  db.claims["ns/discard"] = nil
  reconcile("ns/discard")
  clock = clock + 1
  round()
  assert(claim("again") == "a" and db.claims["ns/again"].status.virtualMachine == "p-a-3")
end

-- Two pending local binds still count toward load after reading parked versions.
-- Cancelling both restores the stock and removes their speculative load.
do
  pool(4)
  create("snapshots", {metadata={name="base", namespace="ns"}, spec={}, status={hosts={a={phase="Ready"}}}})
  local old = copy(db.vms)
  for i = 1, 2 do
    create("claims", {metadata={name="pending"..i, namespace="ns"},
      spec={pool="p", disks={{name="root", snapshot="base"}}}})
    reconcile("ns/pending"..i)
    assert(db.claims["ns/pending"..i].status.node == "a")
  end
  db.vms = old
  -- A replay from a previous owner cannot release an outstanding reservation.
  local stale = copy(old["ns/"..db.claims["ns/pending1"].status.virtualMachine].metadata)
  stale.labels[CLAIM] = "previous"
  changed("vms", stale)
  clock = clock + 1
  round()
  assert(blank(1).node == "b" and blank(2).node == "b", "lost pending load")
  for i = 1, 2 do
    db.claims["ns/pending"..i] = nil
    reconcile("ns/pending"..i)
  end
  clock = clock + 1
  round()
  assert(blank(3).node == "a" and blank(4).node == "a", "retained cancelled load")
end

-- A refresh racing 128 uncommitted binds must not put their old versions
-- back on the heaps. Discard the writes, then retry without any VM events.
do
  pool(64)
  local old = copy(db.vms)
  for i = 1, 128 do
    assert(blank(i).virtualMachine ~= "")
    local c = db.claims["ns/blank" .. i]
    c.metadata.annotations, c.metadata.finalizers, c.status = nil, nil, nil
  end
  db.vms, db.volumes = old, {}
  clock = clock + 1
  round()
  assert(blank(129).virtualMachine == "")
  for i = 1, 128 do reconcile("ns/blank" .. i) end
  queued = {}
  round()
  assert(queued[1] == "ns/blank129" and #queued == 128)
  local seen = {}
  for i = 1, 128 do
    local k = queued[i]
    reconcile(k)
    local vm = db.claims[k].status.virtualMachine
    assert(vm ~= "" and not seen[vm])
    seen[vm] = true
  end
  db.claims["ns/blank128"] = nil
  reconcile("ns/blank128")
end

-- During an inventory refresh the first waiter can be stalled on a read.
-- Even one VM short, the rest of the eligible prefix
-- can bind in reverse order without consuming the first waiter's reservation.
do
  pool(64)
  reset()
  for i = 1, 129 do assert(blank(i).virtualMachine == "") end
  round()
  reconcile("ns/blank129")
  assert(db.claims["ns/blank129"].status.virtualMachine == "", "tail jumped the eligible prefix")
  local seen = {}
  for i = 128, 2, -1 do
    local k = "ns/blank" .. i
    reconcile(k)
    local vm = db.claims[k].status.virtualMachine
    assert(vm ~= "" and not seen[vm], "surplus stock serialized behind a slow waiter")
    seen[vm] = true
  end
  assert(blank(130).virtualMachine == "", "a newcomer consumed the last reserved VM")
  reconcile("ns/blank1")
  local vm = db.claims["ns/blank1"].status.virtualMachine
  assert(vm ~= "" and not seen[vm])
end

-- Cold and exhausted claims share a single pool read. Polling preserves FIFO order.
pool(1)
reset()
before_lists = lists.vms
for i = 1, 100 do assert(blank(i).virtualMachine == "") end
reconcile("ns/blank1")
queued = {}
round()
assert(queued[1] == "ns/blank1" and queued[2] == "ns/blank2")
for i = 1, 100 do reconcile("ns/blank" .. i) end
assert(db.claims["ns/blank1"].status.node ~= db.claims["ns/blank2"].status.node)
assert(db.claims["ns/blank3"].status.virtualMachine == "" and lists.vms == before_lists + 1)

-- Repeated binds, replacements, host heartbeats and status updates need only
-- point reads, even after the initial placement would have expired.
pool(2)
local start_scans = scans_by_pool
for i = 1, 50 do
  local st = blank(i)
  local bound = db.vms["ns/" .. st.virtualMachine]
  changed("vms", bound.metadata)
  changed("hosts", db.hosts.a.metadata)
  reconcile("host:a")
  clock = clock + 0.25 -- heartbeat no longer cancels the refill delay
  round()
  for _, v in pairs(db.vms) do
    if not v.status then
      v.status = {phase="Running"}
      db.ifaces[key(v)].status = {phase="Ready"}
      changed("vms", v.metadata)
      changed("ifaces", db.ifaces[key(v)].metadata)
    end
  end
  round()
  clock = clock + 1
end
reconcile("poolstatus:ns/p")
local status = db.pools["ns/p"].status
assert(status.parked == 4 and status.claimed == 50 and scans_by_pool == start_scans)

-- The VM is gone but the interface still occupies its address. A failed
-- delete has no event, so the pool must check its own work before reusing it.
pool(1)
start_scans = scans_by_pool
local lost = db.vms["ns/p-a-1"]
local orphaned = db.ifaces[key(lost)]
db.vms[key(lost)] = nil
changed("vms", lost.metadata)
round()
assert(not db.ifaces[key(lost)] and db.ifaces["ns/p-a-2"].spec.ip ~= orphaned.spec.ip)
db.ifaces[key(lost)] = orphaned -- discard the whole conflicted commit
db.vms["ns/p-a-2"], db.ifaces["ns/p-a-2"] = nil, nil
round()
assert(not db.ifaces[key(lost)] and db.vms["ns/p-a-2"])
round()
assert(scans_by_pool == start_scans)

-- Catch-up after a disconnect can send a DELETED stub without any old labels.
pool(1)
start_scans = scans_by_pool
local stub = {namespace="ns", name="p-a-1", resourceVersion="2"}
db.vms[key(stub)] = nil
changed("vms", stub)
assert(blank(1).node == "b")
round()
assert(not db.ifaces[key(stub)] and db.vms["ns/p-a-2"])
changed("ifaces", stub)
round()
assert(scans_by_pool == start_scans)

local function pause_read(watch, k)
  function reads(q, ...)
    local result = table.pack(normal_reads(q, ...))
    if q[q[1] == "peek" and 3 or 2] == watch then coroutine.yield() end
    return table.unpack(result, 1, result.n)
  end
  local job = coroutine.create(k and reconcile or round)
  assert(coroutine.resume(job, k))
  reads = normal_reads
  assert(coroutine.status(job) == "suspended")
  return job
end

-- A catch-up delete may supersede the first read of a speculative park.
-- Neither half has an index entry yet, and the stub has no pool label.
for _, watch in ipairs({"vms", "ifaces"}) do
  pool(0)
  db.hosts.b.status.ready = false
  db.pools["ns/p"].spec.parkedPerHost = 1
  round()
  local k, scans = "ns/p-a-1", scans_by_pool
  db.vms[k].status, db.ifaces[k].status = {phase="Running"}, {phase="Ready"}
  local job = pause_read("vms")
  changed(watch, {namespace="ns", name="p-a-1"})
  db[watch][k].metadata.resourceVersion = "2"
  assert(coroutine.resume(job))
  assert(blank(1).virtualMachine == "", "published superseded " .. watch .. " read")
  round()
  reconcile("ns/blank1")
  assert(expected[watch == "vms" and k or "iface:"..k] == "2" and scans_by_pool == scans)
end

-- A pool event during the release batch must not leave an outdated grace
-- period cached for the next claim to stop.
do
  pool(1)
  local p = db.pools["ns/p"]
  blank(1)
  local second = db.vms["ns/"..blank(2).virtualMachine]
  for _, c in pairs(db.claims) do c.metadata.deletionTimestamp = "now" end
  changed("pools", p.metadata)
  local job = pause_read("pools", "ns/blank1")
  patch("pools", "ns/p", {spec={gracePeriodSeconds=12}})
  changed("pools", p.metadata, true)
  assert(coroutine.resume(job))
  reconcile("ns/blank2")
  assert(second.spec.running == false and second.spec.gracePeriodSeconds == 12)
end

-- The pool reads the old park before the bind commits, but resumes after the
-- owner's next reconcile. Its VM watch echo has not arrived yet.
for _, rebuild in ipairs({false, true}) do
  pool(1)
  db.hosts.b.status.ready = false
  round()
  local k = "ns/p-a-1"
  local old = copy(db.vms[k])
  assert(blank(1).virtualMachine == "p-a-1")
  local committed = db.vms[k]
  db.vms[k] = old
  if rebuild then db.hosts.a.status.storage.striping = false end
  local job = pause_read("vms")
  db.vms[k] = committed
  reconcile("ns/blank1")
  assert(coroutine.resume(job))
  assert(blank(2).virtualMachine == "", "republished a committed reservation")
  round()
  assert(db.vms["ns/p-a-2"], "missed refill without a bind echo")
  db.claims["ns/blank2"] = nil
  reconcile("ns/blank2")
end

-- A failed bind's retry can lag behind a same-name replacement. Its hold
-- must neither hide the new VM nor release the new owner's reservation.
do
  pool(1)
  db.hosts.b.status.ready = false
  round()
  local k = "ns/p-a-1"
  local replacement = copy(db.vms[k])
  assert(blank(1).virtualMachine == "p-a-1")
  replacement.metadata.uid, replacement.metadata.resourceVersion = "new", "10"
  db.vms[k], db.claims["ns/blank1"], db.volumes["ns/blank1-root"] = copy(replacement), nil, nil
  changed("vms", replacement.metadata)
  round()
  assert(blank(2).virtualMachine == "p-a-1", "old reservation hid a replacement")
  db.vms[k] = replacement
  reconcile("ns/blank1")
  round()
  assert(blank(3).virtualMachine == "", "old retry released the new reservation")
  db.claims["ns/blank3"] = nil
  reconcile("ns/blank3")
end

-- A live echo during refill neither queues more work nor withdraws warm
-- stock. Restored keys from the previous script must not look like claims.
do
  pool(3)
  blank(1)
  clock = clock + 1
  local job = pause_read("vms")
  local p = db.pools["ns/p"]
  local gets, claims, scans, hosts = queries.pools, queries.claims, scans_by_pool, lists.hosts
  queued = {}
  patch("pools", "ns/p", {status={heartbeat=clock}})
  changed("pools", p.metadata, true)
  reconcile("poolcheck:ns/p")
  assert(#queued == 0 and queries.claims == claims)
  assert(blank(2).virtualMachine ~= "")
  assert(queries.pools == gets and scans_by_pool == scans and lists.hosts == hosts)
  patch("pools", "ns/p", {spec={hostSelector={zone="elsewhere"}}})
  changed("pools", p.metadata, true)
  assert(blank(3).virtualMachine == "")
  assert(coroutine.resume(job))
  assert(blank(4).virtualMachine == "")
end

-- A hard delete can carry the same metadata as a live entry. A resync or
-- older runtime supplies no existence hint. A suspended read and a delayed
-- echo of the old object must not undo the invalidation.
for _, race in ipairs({"delete", "deleting", "replace", "generation", "no uid", "no generation", "unknown"}) do
  pool(1)
  local old = db.pools["ns/p"].metadata
  local m, exists = copy(old), true
  if race == "delete" then exists = false
  elseif race == "deleting" then m.deletionTimestamp = "now"
  elseif race == "replace" then m.uid = "new"
  elseif race == "generation" then m.generation = 2
  elseif race == "no uid" then m.uid = nil
  elseif race == "no generation" then m.generation = nil
  else exists = nil end
  local job = pause_read("pools")
  queued = {}
  changed("pools", m, exists)
  assert(#queued == 1 and queued[1] == "pool:ns/p", race)
  changed("pools", old, true)
  assert(coroutine.resume(job))
  assert(blank(1).virtualMachine == "", race)
  round()
  reconcile("ns/blank1")
  assert(db.claims["ns/blank1"].status.virtualMachine ~= "", race)
end

-- An echo cannot undo a host or park withdrawal during a pool read.
for _, watch in ipairs({"vms", "ifaces", "hosts"}) do
  pool(1)
  local scans, k = scans_by_pool, "ns/p-a-1"
  local job = pause_read("pools")
  if watch == "hosts" then
    db.hosts.a.status.ready = false
    changed(watch, db.hosts.a.metadata)
    reconcile("host:a")
  else
    db[watch][k].metadata.resourceVersion = "2"
    changed(watch, db[watch][k].metadata)
  end
  changed("pools", db.pools["ns/p"].metadata, true)
  if watch == "hosts" then
    assert(coroutine.resume(job))
    assert(blank(1).virtualMachine == "", "echo superseded a newer host observation")
  else
    assert(blank(1).node == "b" and blank(2).virtualMachine == "")
    assert(coroutine.resume(job))
  end
  assert(scans_by_pool == scans)
end

-- A status echo renews neither the repair deadline nor the age of placement.
do
  pool(2)
  local p, scans = db.pools["ns/p"], scans_by_pool
  clock = clock + 4.875
  changed("pools", p.metadata, true)
  changed("pools", {namespace="ns", name="other"})
  assert(blank(1).virtualMachine ~= "" and pool_delay == 0.125)
  clock = clock + 11
  assert(blank(2).virtualMachine == "")
  round()
  reconcile("ns/blank2")
  assert(db.claims["ns/blank2"].status.virtualMachine ~= "" and scans_by_pool == scans)
end

-- Completing a slow inventory does not renew its earlier host observation.
do
  pool(1)
  reset()
  local job = pause_read("vms")
  clock = clock + 16
  assert(coroutine.resume(job))
  local scans = scans_by_pool
  assert(blank(1).virtualMachine == "")
  round()
  reconcile("ns/blank1")
  assert(db.claims["ns/blank1"].status.virtualMachine ~= "" and scans_by_pool == scans)
end

-- The inventory must retain the host revision from before its lists yielded.
-- The point check already updated the host cache, so the next list agrees
-- with that cache but not with the placement used to build the inventory.
do
  pool(1)
  reset()
  local job = pause_read("vms")
  db.hosts.a.status.ready = false
  changed("hosts", db.hosts.a.metadata)
  reconcile("host:a")
  assert(coroutine.resume(job))
  round()
  assert(blank(1).node == "b" and blank(2).virtualMachine == "")
end

-- An unknown event can invalidate placement between probing addresses and
-- staging creates. Recheck the very same slot without paging the pool again:
-- concurrent claim arrivals keep changing that shared index value.
local function probe_race(race)
  pool(3)
  local scans = scans_by_pool
  local node = blank(1).node
  local k = "ns/p-" .. node .. "-4"
  clock = clock + 1
  function reads(q, ...)
    local result = table.pack(normal_reads(q, ...))
    if q[1] == "get" and q[3] == k then
      if race == "read error" then error("probe failed") end
      if race == "status" or race == "resync" then
        reconcile("poolstatus:ns/p")
        changed("pools", db.pools["ns/p"].metadata, race == "status" or nil)
      else
        changed("hosts", db.hosts[node].metadata)
      end
    end
    return table.unpack(result, 1, result.n)
  end
  local ok, err = pcall(round)
  reads = normal_reads
  if race == "read error" then assert(not ok and err:match("probe failed")) else assert(ok, err) end
  if race == "status" then
    assert(db.vms[k] and db.ifaces[k] and scans_by_pool == scans)
    return
  end
  assert(not db.vms[k] and not db.ifaces[k])
  if race == "unready" then db.hosts[node].status.ready = false end
  reconcile("host:" .. node)
  -- An unrelated interface took the probed address before the retry.
  create("ifaces", {metadata={namespace="elsewhere", name="foreign"}, spec={ip="10.0.0.8"}})
  round()
  assert(not db.ifaces[k])
  round()
  if race == "unready" then
    assert(not db.vms[k] and blank(2).node ~= node)
  else
    assert(db.ifaces["ns/p-" .. node .. "-5"].spec.ip == "10.0.0.9")
    assert(scans_by_pool == scans, race .. " forced an inventory rebuild")
    assert(blank(2).virtualMachine ~= "")
    clock = clock + 1
    round()
    local count = 0
    for _, vm in pairs(db.vms) do if not vm.metadata.labels[CLAIM] then count = count + 1 end end
    assert(count == 6, "surplus or missing refill after " .. race)
  end
end
for _, race in ipairs({"status", "resync", "heartbeat", "read error", "unready"}) do probe_race(race) end

-- A pool event can also interrupt the capacity check between two batches.
-- The unprobed tail already counts the last slot; planning it twice overfills.
do
  pool(0)
  db.hosts.b = nil
  local p, h = db.pools["ns/p"], db.hosts.a
  h.status.session, h.status.capacity = "s", {cpus=200, memoryMiB=200*512}
  p.spec.sandboxImage, p.spec.parkedPerHost, p.spec.resources = "base", 161, {cpus=1, memoryMiB=512}
  round()
  local scans = scans_by_pool
  local job = pause_read("vms")
  changed("pools", p.metadata)
  assert(coroutine.resume(job))
  assert(db.vms["ns/p-a-160"] and not db.vms["ns/p-a-161"])
  round()
  assert(db.vms["ns/p-a-161"] and not db.vms["ns/p-a-162"] and scans_by_pool == scans)
end

-- Losing the second request of a 160-park batch must neither duplicate the
-- popped slots nor forget the remaining 40. Retry even the successful probes.
do
  pool(100)
  round(); round()
  for _, vm in pairs(db.vms) do vm.status = {phase="Running"}; changed("vms", vm.metadata) end
  for _, iface in pairs(db.ifaces) do iface.status = {phase="Ready"}; changed("ifaces", iface.metadata) end
  round(); round()
  local scans = scans_by_pool
  for i = 1, 200 do assert(blank(i).virtualMachine ~= "") end
  round()
  local probes = 0
  function reads(...)
    for _, q in ipairs({...}) do
      if q[1] == "list" and q[3] == "address" then probes = probes + 1 end
    end
    if probes > 66 then error("second request failed") end
    return normal_reads(...)
  end
  local ok, err = pcall(round)
  reads = normal_reads
  assert(not ok and err:match("second request failed"))
  round()
  assert(items == 160 * 5)
  round()
  assert(items == 40 * 5)
  round(); round()
  assert(scans_by_pool == scans and items == 0)
  for _, node in ipairs({"a", "b"}) do
    assert(db.vms["ns/p-" .. node .. "-200"] and not db.vms["ns/p-" .. node .. "-201"])
  end
end

-- A failed absence check must leave its orphan queued for a fresh check.
do
  pool(1)
  local scans, k = scans_by_pool, "ns/p-a-1"
  changed("vms", db.vms[k].metadata)
  db.vms[k] = nil
  function reads(q, ...)
    if q[1] == "get" and q[3] == k then error("orphan check failed") end
    return normal_reads(q, ...)
  end
  local ok, err = pcall(round)
  reads = normal_reads
  assert(not ok and err:match("orphan check failed") and db.ifaces[k])
  round()
  assert(not db.ifaces[k] and db.vms["ns/p-a-2"] and scans_by_pool == scans)
end

-- Bootstrap 200 parks across two write and two read batches. Watch updates
-- during the first read push both names beyond the fixed prefix.
do
  pool(100)
  local scans = scans_by_pool
  local a, b = "ns/p-a-1", "ns/p-b-1"
  local job = pause_read("vms")
  changed("vms", db.vms[a].metadata)
  changed("ifaces", db.ifaces[b].metadata)
  assert(coroutine.resume(job))
  round() -- finish prefix and plan before either name is refreshed
  assert(not db.ifaces["ns/p-a-101"] and not db.ifaces["ns/p-b-101"], "surplus bootstrap park")
  db.vms[b], db.ifaces[b] = nil, nil -- the deferred refresh must release a missing slot
  local before = queries.vms
  round()
  assert(db.vms[b] and db.ifaces[b] and queries.vms == before + 3 and scans_by_pool == scans)
end

-- A recovery without a watch event wins at the deadline. Changes to either
-- half after the expiry read must invalidate the speculative delete.
for _, race in ipairs({"claim", "recovery"}) do
  pool(1)
  local k = "ns/p-a-1"
  local vm, tap = db.vms[k], db.ifaces[k]
  vm.status.phase = "Pending"
  changed("vms", vm.metadata)
  round()
  clock = clock + 120
  vm.status.phase = "Running"
  round()
  assert(db.vms[k] == vm and not expected[k])
  tap.status.phase = "Failed"
  changed("ifaces", tap.metadata)
  round()
  clock = clock + 120
  local job = pause_read("vms")
  if race == "claim" then
    patch("vms", k, {metadata={labels={[CLAIM]="winner"}, annotations={[OWNER]="winner-uid"}}})
  else
    tap.status.phase, tap.metadata.resourceVersion = "Ready", "2"
  end
  assert(not coroutine.resume(job), "delete must conflict with racing "..race)
  round()
  clock = clock + 600
  round()
  assert(db.vms[k] == vm and db.ifaces[k] == tap)
  assert((db.vms["ns/p-a-2"] ~= nil) == (race == "claim"))
end

-- A long dirty prefix and its refill span several batches. An unchanged
-- placement check should release waiters before the next batch's I/O.
do
  pool(260)
  round(); round()
  for _, vm in pairs(db.vms) do vm.status = {phase="Running"} end
  for _, iface in pairs(db.ifaces) do iface.status = {phase="Ready"} end
  reset()
  round()
  local scans = scans_by_pool
  for i = 1, 321 do assert(blank(i).virtualMachine ~= "") end
  clock = clock + 5
  round() -- first 160 dirty VMs
  clock = clock + 16
  assert(blank(322).virtualMachine == "")
  queued = {}
  local job = pause_read("vms")
  assert(queued[1] == "ns/blank322", "expired placement blocked behind dirty reads")
  reconcile(queued[1])
  assert(db.claims[queued[1]].status.virtualMachine ~= "")
  assert(coroutine.resume(job))
  round() -- finish prefix, start refill
  db.hosts.a.metadata.labels = {zone="new"}
  changed("hosts", db.hosts.a.metadata)
  reconcile("host:a")
  assert(blank(323).virtualMachine == "")
  queued = {}
  round() -- still writing replacements
  assert(queued[1] == "ns/blank323", "host relabel blocked behind refill")
  reconcile(queued[1])
  assert(db.claims[queued[1]].status.virtualMachine ~= "" and scans_by_pool == scans)
end

do
  -- Two binds, one coalesced interface change, then another interface
  -- changes while only its VM is being read. Count replacement probes too.
  pool(1)
  local one, two = "ns/" .. blank(1).virtualMachine, "ns/" .. blank(2).virtualMachine
  changed("ifaces", db.ifaces[one].metadata)
  changed("vms", db.vms[one].metadata)
  changed("vms", db.vms[two].metadata)
  local before = queries.ifaces
  local job = pause_read("vms")
  changed("ifaces", db.ifaces[two].metadata)
  assert(coroutine.resume(job))
  assert(queries.ifaces == before + 2, "expected one interface refresh and one replacement probe")
  round()
  assert(queries.ifaces == before + 5, "lost an interface change during the VM-only read")
end

-- Suspend after reading the old VM. A later event must win, and a different
-- candidate must remain available during the refresh.
pool(1)
local a = db.vms["ns/p-a-1"]
changed("vms", a.metadata)
local maintenance = pause_read("vms")
assert(blank(1).node == "b")
a.status.phase = "Starting"
a.metadata.resourceVersion = "2"
changed("vms", a.metadata)
assert(coroutine.resume(maintenance))
assert(blank(2).virtualMachine == "")
round()
a.status.phase = "Running"
a.metadata.uid = "replacement"
a.metadata.resourceVersion = "3"
changed("vms", a.metadata)
round()
reconcile("ns/blank2")
assert(expected[key(a)] == "3")
assert(db.claims["ns/blank2"].metadata.annotations["compute.tenon.io/claim-vm-uid"] == "replacement")

-- A reset while a list is outstanding must not republish the pre-handoff inventory.
pool(1)
reset()
maintenance = pause_read("vms")
reset()
assert(coroutine.resume(maintenance))
assert(blank(1).virtualMachine == "")
round()
reconcile("ns/blank1")
assert(db.claims["ns/blank1"].status.virtualMachine ~= "")

-- A read that completes after a watch invalidation cannot poison later binds.
pool(2)
create("snapshots", {metadata={name="base", namespace="ns"}, spec={}, status={hosts={a={phase="Ready"}}}})
create("claims", {metadata={name="racing", namespace="ns"},
  spec={pool="p", disks={{name="root", snapshot="base"}}}})
function reads(...)
  local result = table.pack(normal_reads(...))
  for _, q in ipairs({...}) do
    if q[3] == "snapshots" then
      local sn = db.snapshots["ns/base"]
      sn.status.hosts, sn.metadata.resourceVersion = {b={phase="Ready"}}, "2"
      changed("snapshots", sn.metadata)
    end
  end
  return table.unpack(result, 1, result.n)
end
reconcile("ns/racing")
reads = normal_reads
assert(queued[#queued] == "ns/racing")
assert(claim("fresh") == "b" and expected["ns/base"] == "2")

-- Keep the warm index alive across bursts. Only controller writes can lose
-- their watch echo; boot progress is external and always sends a notification.
for _, seed in ipairs({17, 71, 193}) do
  pool(1)
  local state, allocated = seed, {}
  local function boot(w)
    for _, o in pairs(db[w]) do
      if not o.status then
        o.status = {phase=w == "vms" and "Running" or "Ready"}
        changed(w, o.metadata)
      end
    end
  end
  local function release(k)
    local c = db.claims[k]
    c.metadata.deletionTimestamp = "now"
    reconcile(k)
    if c.metadata.finalizers then
      local vm = db.vms["ns/"..c.status.virtualMachine]
      assert(db.hosts[c.status.node].status.ready)
      stopped(vm)
      reconcile(k)
    end
    assert(not c.metadata.finalizers and not db.volumes[k.."-root"])
    db.claims[k] = nil
    reconcile(k)
  end
  for burst = 1, 8 do
    local trace = "seed "..seed..", burst "..burst
    local live = blank(3)
    local replay = copy(db.vms["ns/"..live.virtualMachine].metadata)
    changed("vms", replay)
    local h = db.hosts[live.node == "a" and "b" or "a"]
    local function toggle()
      h.status.ready = not h.status.ready
      changed("hosts", h.metadata)
      reconcile("host:"..h.metadata.name)
    end
    -- Lose the second bind's transaction. Its reservation can survive a
    -- refresh, but must disappear when the cancelled claim is reconciled.
    local old = copy(db.vms)
    assert(blank(0).node == h.metadata.name, trace)
    db.vms, db.claims["ns/blank0"], db.volumes["ns/blank0-root"] = old, nil, nil
    assert(blank(4).virtualMachine == "", trace)
    queued = {}
    local function request(i)
      local st = blank(i)
      if st.virtualMachine ~= "" then assert(db.hosts[st.node].status.ready, trace) end
    end
    local events = {toggle, toggle, round, round, round,
      function() boot("vms") end, function() boot("ifaces") end,
      function() changed("vms", replay) end, function() reconcile("ns/blank0") end,
      function() request(1) end, function() request(2) end,
      function() release("ns/blank3") end, function() release("ns/blank4") end}
    while #events > 0 do
      state = state * 48271 % 2147483647
      clock = clock + 0.125
      table.remove(events, 1 + state % #events)()
    end
    -- Drain actual wakeups, without polling around a lost waiter.
    for step = 1, 6 do
      clock = clock + 1
      boot("ifaces"); boot("vms"); round()
      for _, k in ipairs(queued) do
        if k == "ns/blank1" or k == "ns/blank2" then reconcile(k) end
      end
      queued = {}
    end
    reconcile("poolstatus:ns/p")
    assert(db.pools["ns/p"].status.claimed == 2, trace)
    for i = 1, 2 do
      local c = db.claims["ns/blank"..i]
      local vm = assert(db.vms["ns/"..c.status.virtualMachine], trace)
      assert(vm.metadata.annotations[OWNER] == c.metadata.uid and not allocated[vm.metadata.uid], trace)
      allocated[vm.metadata.uid] = true
      reconcile(key(c)) -- publish the root before release
      assert(db.volumes[key(c).."-root"], trace)
      release(key(c))
    end
    clock = clock + 1
    for step = 1, 3 do round() end
    reconcile("poolstatus:ns/p")
    local st, nodes, ips = db.pools["ns/p"].status, {}, {}
    assert(st.parked == 2 and st.claimed == 0 and not next(db.volumes), trace)
    for k, vm in pairs(db.vms) do
      local node, ip = vm.metadata.labels[NODE], db.ifaces[k].spec.ip
      assert(vm.status.phase == "Running" and db.ifaces[k].status.phase == "Ready", trace)
      assert(not vm.metadata.labels[CLAIM] and not nodes[node] and not ips[ip], trace)
      nodes[node], ips[ip] = true, true
    end
    assert(nodes.a and nodes.b, trace)
    for k in pairs(db.ifaces) do assert(db.vms[k], trace) end
  end
end

-- Exercise the actual placement index with compact watch objects. Bound Lua work, not wall
-- time: a per-bind scan of the parked set fails on the very first few claims.
pool(1, "10.0.0.0/8")
local owner = "compute.tenon.io/claim"
local template = db.vms["ns/p-a-1"].metadata.annotations
db.pools["ns/p"].spec.parkedPerHost = 250
local hosts, nodes = {"a", "b"}, {}
for i = 3, 400 do
  hosts[i] = "worker-" .. i
  create("hosts", {metadata={name=hosts[i]}, status={ready=true, storage={striping=true}}})
end
for _, node in ipairs(hosts) do nodes[node] = 0 end
for i = 3, 110000 do
  local node = hosts[(i - 1) % #hosts + 1]
  local labels = {[NODE]=node, ["compute.tenon.io/pool"]="p"}
  if i > 100000 then labels[owner] = "active" .. i end
  db.vms["ns/v"..i] = {metadata={namespace="ns", name="v"..i, uid="vm"..i, resourceVersion="1",
    labels=labels, annotations=template}, spec={networks={{interface="v"..i}}}, status={phase="Running"}}
  db.ifaces["ns/v"..i] = {metadata={namespace="ns", name="v"..i, uid="tap"..i, resourceVersion="1", labels=labels},
    spec={ip=string.format("10.%d.%d.%d", (i+1) >> 16, (i+1) >> 8 & 255, (i+1) & 255), prefixLength=8},
    status={phase="Ready"}}
end
round()
before_lists = lists.vms
local ticks, assigned = 0, {}
-- A periodic round still checks all 400 hosts without sorting and encoding
-- the full placement again when neither the hosts nor the pool spec changed.
changed("pools", db.pools["ns/p"].metadata, true)
local checks = lists.hosts
debug.sethook(function() ticks = ticks + 1 end, "", 1000)
round()
debug.sethook()
assert(lists.hosts == checks + 1 and ticks < 210, "excessive placement revalidation work")
ticks = 0
debug.sethook(function()
  ticks = ticks + 1
  assert(ticks < 10000, "warm binds exceed 100M Lua instructions")
end, "", 10000)
for i = 1, 10000 do
  local st = blank(i)
  local vk = "ns/" .. st.virtualMachine
  assert(not assigned[vk] and expected[vk] == "1")
  assert(db.volumes["ns/blank"..i.."-root"])
  assigned[vk] = true
  nodes[st.node] = nodes[st.node] + 1
end
debug.sethook()
for _, count in pairs(nodes) do assert(count == 25) end
assert(lists.vms == before_lists and not lists["vms:claim"])

-- Even a 10k backlog of changed names cannot turn a maintenance slice into
-- a full scan. Repeated events for one VM are coalesced with the bind itself.
start_scans = scans_by_pool
for vk in pairs(assigned) do changed("vms", db.vms[vk].metadata) end
clock = clock + 0.25
local initial = queries.vms or 0
local host_lists = lists.hosts
ticks = 0
debug.sethook(function()
  ticks = ticks + 1
  assert(ticks < 1000, "incremental maintenance exceeds 10M Lua instructions")
end, "", 10000)
for i = 1, 10 do
  round()
  assert(blank(10000 + i).virtualMachine ~= "")
end
debug.sethook()
assert(queries.vms - initial == 1600 and scans_by_pool == start_scans)
assert(lists.hosts == host_lists + 1, "relisted hosts inside a dirty prefix")
changed("hosts", db.hosts.a.metadata)
reconcile("host:a")
round()
assert(lists.hosts == host_lists + 1 and scans_by_pool == start_scans)
assert(blank(10011).virtualMachine ~= "", "heartbeat left binds waiting for the entire prefix")

-- Interleave warm profiles. Root beats aggregate data locality, data breaks
-- a root tie, and a newer version of the same source reverses the choice.
local function source(n, a, b)
  create("snapshots", {metadata={name=n, namespace="ns"}, spec={}, status={hosts={
    a={phase="Copying", copied=a}, b={phase="Copying", copied=b}}}})
end
source("base", 80, 79)
source("model", 1, 90)
source("tie", 80, 80)
local function place(i, root, data, node)
  local name = "local" .. i
  create("claims", {metadata={name=name, namespace="ns"}, spec={pool="p", disks={
    {name="root", snapshot=root}, {name="data", snapshot=data}}}})
  reconcile("ns/" .. name)
  assert(db.claims["ns/" .. name].status.node == node)
end
ticks = 0
debug.sethook(function()
  ticks = ticks + 1
  assert(ticks < 300, "warm Snapshot binds exceed 3M Lua instructions")
end, "", 10000)
for i = 1, 128 do
  place(2*i, "base", "model", "a")
  place(2*i+1, "tie", "model", "b")
end
debug.sethook()
assert(queries.snapshots == 3)
local model = db.snapshots["ns/model"]
model.metadata.resourceVersion, model.status.hosts.a.copied = "2", 99
changed("snapshots", model.metadata)
place(1, "tie", "model", "a")
assert(expected["ns/model"] == "2" and scans_by_pool == start_scans)

-- Cycle well beyond the tournament cache. Up to 64 hosts hold equal root shards;
-- partial data breaks the tie even though a remote host has the whole data disk.
for i = 1, 64 do
  local slots, shards = {}, {}
  local width = i % 4 == 0 and 64 or 8
  for j = 1, width do
    local node = hosts[i + j + 2]
    slots[j], shards[node] = {node=node, generation=1}, {phase="Stored", shard=1, shardPool="local"}
  end
  create("snapshots", {metadata={name="stripe"..i, namespace="ns"}, spec={striping={width=width}},
    status={striping={phase="Ready", slots=slots}, hosts=shards}})
  create("snapshots", {metadata={name="data"..i, namespace="ns"}, spec={}, status={hosts={
    [hosts[i+3]]={phase="Copying", copied=45}, a={phase="Ready"}}}})
end
ticks = 0
debug.sethook(function() ticks = ticks + 1 end, "", 10000)
for j = 1, 4096 do
  local i = (j-1) % 64 + 1
  place(1000+j, "stripe"..i, "data"..i, hosts[i+3])
end
debug.sethook()
assert(ticks < 5000, "mixed stripe binds exceed 50M Lua instructions")
assert(scans_by_pool == start_scans and expected["ns/stripe64"] == "1")

-- Move the preferred shard to the full data copy; the old shard is still reported.
local stripe = db.snapshots["ns/stripe64"]
stripe.status.striping.slots[1] = {node="a", generation=2}
  stripe.status.hosts.a = {phase="Stored", shard=2, shardPool="local"}
stripe.metadata.resourceVersion = "2"
changed("snapshots", stripe.metadata)
place(5100, "stripe64", "data64", "a")
local pins = db.claims["ns/local5100"].metadata.annotations
assert(expected["ns/stripe64"] == "2" and pins["compute.tenon.io/snapshot-uid-1"] == stripe.metadata.uid)
