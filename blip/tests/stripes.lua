-- lua blip/tests/stripes.lua
local controllers = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
dofile(controllers .. "lib/stripes.lua")
dofile(controllers .. "stripes.lua")

local parent = {metadata={uid="base"}, status={striping={slots={{node="c"}, {node="b"}, {node="a"}}}}}
local volume = {metadata={uid="root", labels={["compute.tenon.io/node"]="a"}},
  spec={snapshot="base"}, status={snapshotUID="base"}}
local child, hosts, result
local conditions, checked, stale, queued, rounds
local pools = {}
-- Reads are snapshots. Only a committed merge patch carries state to the next tick.
local function merge(dst, src)
  for k, v in pairs(src) do
    if type(v) == "table" then
      dst[k] = merge(v[1] and {} or dst[k] or {}, v)
    else
      dst[k] = v
    end
  end
  return dst
end
function get(w, k)
  rounds = rounds + 1
  conditions = conditions + 1
  if w == "hosts" then
    checked[k] = true
    for _, h in ipairs(hosts) do if key(h) == k then return h end end
    return nil
  end
  if w == "volumes" then return volume end
  if k == "ns/base" then return parent end
  assert(w == "snapshots" and k == "ns/child")
  return merge({}, child)
end
function key(h) return h.metadata.name end
local function lookup(w, index, node)
  if w == "hosts" and index == "all" then return hosts end
  assert(w == "pools" and index == "node")
  return pools[node] or {{metadata={uid=node}, status={phase="Ready", freeMiB=100}}}
end
function list(w, index, node)
  rounds = rounds + 1
  conditions = conditions + 1
  if node then checked["pool/" .. node] = true end
  if stale and node == stale then return {} end
  return lookup(w, index, node)
end
function reads(...)
  assert(select("#", ...) <= 1000, "read transaction too large")
  local out, before = {}, rounds
  for i, r in ipairs({...}) do
    if r[1] == "peek" and r[2] == "list" then out[i] = lookup(table.unpack(r, 3))
    elseif r[1] == "get" then out[i] = get(table.unpack(r, 2))
    elseif r[1] == "list" then out[i] = list(table.unpack(r, 2))
    else error(r[1]) end
  end
  rounds = before + 1
  return table.unpack(out, 1, select("#", ...))
end
function queue(k, delay)
  assert(k == "ns/child" and delay > 0)
  queued = true
end
function patch(w, k, p)
  assert(w == "snapshots" and k == "ns/child")
  assert(conditions + 1 <= 1000, "commit transaction too large")
  result = merge(child, p).status
end

local function tick()
  conditions, checked, result, queued, rounds = 0, {}, nil, false, 0
  reconcile("ns/child")
  assert(queued == (result.striping.phase ~= "Ready"))
  return result.striping
end

local function discover(nodes)
  hosts = {}
  for node in nodes:gmatch(".") do
    hosts[#hosts+1] = {metadata={name=node, uid=node}, status={ready=true, storage={striping=true}}}
  end
end

local function place(nodes, width, pin)
  discover(nodes)
  child = {metadata={namespace="ns"}, spec={volume="root", striping={width=width}}, status={volumeSource=pin}}
  tick()
  local order = ""
  for _, slot in ipairs(result.striping.slots or {}) do order = order .. slot.node end
  return order
end

assert(place("abcd") == "cba")
assert(place("acde") == "cda")
assert(place("abcd", 4) == "abcd")
assert(place("abc", 4) == "" and result.striping.phase == "Pending")
assert(place("ab") == "" and result.striping.phase == "Pending")
local pin = assert(result.volumeSource)
assert(place("abcd", nil, pin) == "cba")
volume.metadata.uid = "replacement"
assert(place("abcd", nil, pin) == "abcd")
parent.metadata.uid = "replacement"
assert(place("abcd") == "abcd")

-- Reverse discovery order, equal space, and more pool reads than one transaction.
hosts = {}
for i = 1201, 1, -1 do
  hosts[#hosts+1] = {metadata={name=("h%04d"):format(i)}, status={ready=true, storage={striping=true}}}
end
child = {metadata={}, spec={striping={width=3}}, status={hosts={}}}
stale = "h0002"
assert(tick().phase == "Pending") -- pool disappeared after discovery
stale = nil
local layout = tick()
assert(layout.source == "h0001" and #layout.slots == 3)
for i, slot in ipairs(layout.slots) do
  local node = "h000" .. i
  assert(slot.node == node and checked[node] and checked["pool/" .. node])
  child.status.hosts[node] = {phase="Stored", shard=1, shardPool=node}
end
child.status.origin = layout.source
assert(tick().phase == "Ready")
child.status.hosts.h0002.phase = "Failed"
stale = "h0004"
local degraded = tick()
assert(degraded.phase == "Degraded" and degraded.slots[2].offline)
stale = nil
local repair = tick()
assert(repair.slots[2].node == "h0004" and repair.slots[2].generation == 2)
assert(checked.h0004 and checked["pool/h0004"] and conditions < 12)

local function start(nodes, width, beforePlacement)
  discover(nodes)
  if beforePlacement then beforePlacement() end
  child = {metadata={labels={["hosts.compute.tenon.io/b"]="true"}},
    spec={striping={width=width or 3}}, status={hosts={}}}
  local initial = tick()
  assert(initial.phase == "Distributing" and initial.source == "a")
  assert(initial.automatic.a and not initial.automatic.b and initial.automatic.c)
  child.status.origin = "a"
  return child.status.hosts
end

-- A new save must skip a retiring host even if its pool is the emptiest.
-- During evacuation the old slot may still be its neighbour's sole mirror.
local drain = {["compute.tenon.io/drain"]="azurevm/remove/owner/vm"}
local reports = start("abcde", 3, function()
  hosts[4].metadata.annotations = drain
  pools.d = {{metadata={uid="d"}, status={phase="Ready", freeMiB=200}}}
end)
for _, node in ipairs({"a", "b", "c"}) do reports[node] = {phase="Stored", shardPool=node, shard=1} end
assert(tick().phase == "Ready")
hosts[2].metadata.annotations = drain
reports.c.shard = nil
local held = tick()
assert(held.phase == "Degraded" and held.slots[2].node == "b" and not held.slots[2].offline)
reports.c.shard = 1
local replacement = tick()
assert(replacement.phase == "Degraded" and replacement.slots[2].node == "e")
assert(not child.metadata.labels["hosts.compute.tenon.io/d"])
pools.d = nil

-- No spare: return on the original disk, then cold-replace it. Neither
-- a replayed acknowledgement nor a partial copy can finish either repair.
reports = start("abc")
for _, node in ipairs({"a", "b", "c"}) do
  reports[node] = {phase="Stored", shard=1, shardPool=node}
end
assert(tick().phase == "Ready")
hosts[1].status.ready = false
assert(tick().phase == "Degraded" and result.striping.slots[1].offline)
hosts[1].status.ready = true
assert(tick().phase == "Degraded" and result.striping.slots[1].generation == 2)
assert(tick().phase == "Degraded")
reports.a.shard = 2
assert(tick().phase == "Ready")
pools.a = {{metadata={uid="new"}, status={phase="Ready", freeMiB=100}}}
assert(tick().phase == "Degraded" and result.striping.slots[1].offline)
reports.a.shardPool = "new"
assert(tick().phase == "Degraded" and result.striping.slots[1].generation == 3)
assert(tick().phase == "Degraded")
reports.a = {phase="Copying", shardPool="new", copied=100}
hosts[3].status.ready = false
assert(tick().phase == "Unavailable") -- last-to-first pair has no acknowledged owner
reports.a.shard = 3
assert(tick().phase == "Degraded")
hosts[3].status.ready = true
assert(tick().phase == "Degraded" and result.striping.slots[3].generation == 4)
reports.c.shard = 4
assert(tick().phase == "Ready" and result.striping.slots[2].generation == 1)
pools.a = nil

-- A live host can report a lost seed. Don't evict another slot or grant
-- the spare access until the pinned source can supply the missing bytes.
reports = start("abcd")
hosts[3].status.ready = false
reports.a = {phase="Failed", message="striped Snapshot seed lost"}
assert(tick().phase == "Distributing" and result.striping.slots[3].node == "c")
assert(not child.metadata.labels["hosts.compute.tenon.io/d"])
reports.a.phase = "Copying"
assert(tick().phase == "Distributing" and result.striping.slots[3].node == "d")
assert(result.striping.source == "a" and result.striping.automatic.d)
assert(child.metadata.labels["hosts.compute.tenon.io/d"] == "true")
for _, slot in ipairs(result.striping.slots) do
  reports[slot.node] = {phase="Stored", shardPool=slot.node, shard=slot.generation}
end
assert(tick().phase == "Ready")

-- After publication the mirrors suffice even if the original seed is gone.
-- A returning source must not displace its replacement mid-copy.
hosts[3].status.ready = true
hosts[1].status.ready = false
reports.a.phase = "Failed"
assert(tick().phase == "Degraded" and result.striping.slots[1].node == "c")
local generation = result.striping.slots[1].generation
hosts[1].status.ready = true
reports.a.phase = "Stored"
reports.c = {phase="Stored", shardPool="c", shard=1}
assert(tick().phase == "Degraded" and result.striping.slots[1].node == "c")
reports.c.shard = generation
assert(tick().phase == "Ready" and result.striping.source == "a")

-- Run both controllers, letting host changes coalesce before stripes reads them.
local clock, lease = 100, nil
local env = setmetatable({
  now=function() return clock end, time=tonumber, rfc3339=tostring,
  key=function(meta) return meta.name end,
  queue=function(node, delay) assert(node == "a" and (not delay or delay > 0)) end,
  get=function(w, k, cw, ck)
    assert(w == "hosts" and k == "a" and cw == "keepalives" and ck == k)
    return hosts[1], lease
  end,
  patch=function(w, k, p)
    assert(w == "hosts" and k == "a")
    merge(hosts[1], p)
  end,
}, {__index=_G})
local restart = assert(loadfile(controllers .. "host-status.lua", "t", env))
restart()
local function heartbeat(uid, rv, stamp, interval)
  local h = hosts[1]
  h.status.agent = "agent"
  lease = {metadata={name="a", uid=uid, resourceVersion=rv, labels={["compute.tenon.io/node"]="a"}},
    spec={holder="a", renewTime=tostring(stamp), durationSeconds=4,
      state={hostUID=h.metadata.uid, agent=h.status.agent, interval=tostring(interval or stamp)}}}
  env.changed("keepalives", lease.metadata)
  env.reconcile("a")
  return hosts[1].status.ready
end
reports = start("abc", 3, function() assert(heartbeat("first", "10", clock)) end)
for _, node in ipairs({"a", "b", "c"}) do
  reports[node] = {phase="Stored", shard=1, shardPool=node}
end
assert(tick().phase == "Ready")
clock = 103
assert(heartbeat("first", "11", 50, 100)) -- holder's clock is behind
assert(tick().phase == "Ready")
clock = 107
assert(not heartbeat("first", "11", 50, 100)) -- replay at exact expiry
assert(heartbeat("first", "12", 54))
assert(tick().phase == "Degraded" and result.striping.slots[1].generation == 2)
reports.a.shard = 2
assert(tick().phase == "Ready")
hosts[1] = {metadata={name="a", uid="replacement"}, status={agent="agent", storage={striping=true}}}
env.reconcile("a")
assert(not hosts[1].status.ready)
assert(heartbeat("first", "13", clock))
assert(tick().phase == "Degraded" and result.striping.slots[1].generation == 3)
reports.a.shard = 3
assert(tick().phase == "Ready")
assert(not heartbeat("second", "14", 54)) -- recreated lease, no intervening absent read
assert(tick().phase == "Degraded" and result.striping.slots[1].offline)
assert(heartbeat("second", "15", clock))
assert(tick().phase == "Degraded" and result.striping.slots[1].generation == 4)
reports.a.shard = 4
assert(tick().phase == "Ready")
clock = 108
assert(heartbeat("second", "16", clock, 107))
restart()
assert(heartbeat("second", "16", clock, 107))
assert(tick().phase == "Ready" and result.striping.generation == 4)

-- A join alone leaves the ring intact. Losing the backing disk then moves
-- only its slot, even though the host still has another healthy pool.
hosts[4] = {metadata={name="d", uid="d"}, status={ready=true, storage={striping=true}, session="d1"}}
assert(tick().phase == "Ready" and result.striping.slots[1].node == "a")
pools.a = {{metadata={uid="a"}, status={phase="Failed"}},
  {metadata={uid="other"}, status={phase="Ready", freeMiB=200}}}
local moved = tick()
assert(moved.phase == "Degraded" and moved.slots[1].node == "d" and moved.slots[1].generation == 5)
assert(moved.slots[2].generation == 1 and moved.slots[3].generation == 1)
pools.a = nil
assert(tick().phase == "Degraded" and result.striping.slots[1].node == "d")
-- The spare restarts twice mid-repair. A late acknowledgement from the
-- first restart must not let us evict c, the last source for the wraparound pair.
reports.d = {phase="Copying", shardPool="d"}
hosts[4].status.session = "d2"
assert(tick().phase == "Degraded" and result.striping.slots[1].generation == 6)
hosts[4].status.session = "d3"
hosts[3].status.ready = false
reports.d = {phase="Stored", shardPool="d", shard=6}
assert(tick().phase == "Unavailable" and result.striping.slots[1].generation == 7)
assert(tick().phase == "Unavailable" and result.striping.slots[3].node == "c")
reports.d = {phase="Pending"} -- empty disk on rejoin
hosts[3].status.ready = true
assert(tick().phase == "Unavailable" and result.striping.slots[3].generation == 8)
reports.c.shard = 8
assert(tick().phase == "Degraded")
reports.d = {phase="Copying", shardPool="d"}
assert(tick().phase == "Degraded" and result.striping.slots[2].generation == 1)
reports.d = {phase="Stored", shardPool="d", shard=7}
assert(tick().phase == "Ready")

-- A mounted reader does not count as a completed mirror.
reports = start("abcdefg", 5)
child.status.integrity = ""
for _, node in ipairs({"a", "b", "c", "d", "e"}) do
  reports[node] = {phase="Stored", shardPool=node, shard=1}
end
reports.b = {phase="Hydrating", reading=true, shardPool="b", copied=100}
assert(tick().phase == "Distributing")
reports.b.shard = 1
assert(tick().phase == "Ready")

-- First session after a legacy assignment: a replacement host can arrive
-- without an observed outage. Its predecessor's report cannot cover c.
hosts[2] = {metadata={name="b", uid="new-b"},
  status={ready=true, storage={striping=true}, session="new-b/lease/1"}}
hosts[3].status.ready = false
hosts[5].status.ready = false
local loss = tick()
assert(loss.phase == "Unavailable" and loss.slots[2].generation == 2)
assert(loss.slots[3].node == "c" and loss.slots[5].node == "f")
assert(tick().phase == "Unavailable" and result.striping.slots[3].offline)
reports.b.shard = 2
local separated = tick()
assert(separated.phase == "Degraded" and separated.slots[3].node == "g")
reports.f = {phase="Ready", shardPool="f"} -- cache only
reports.g = {phase="Stored", shardPool="g", shard=separated.slots[3].generation}
hosts[3].status.ready, hosts[5].status.ready = true, true
assert(tick().phase == "Degraded")
reports.f.shard = separated.slots[5].generation
local balanced = tick()
assert(balanced.phase == "Ready" and balanced.slots[3].node == "g" and balanced.slots[5].node == "f")
assert(balanced.slots[1].generation == 1 and balanced.slots[4].generation == 1)

-- Ranking is speculative, but every selected host and pool must be checked
-- together, including the last slot after a missing host in a mixed batch.
for _, width in ipairs({32, 64, 96, 101}) do
  hosts, pools = {}, {}
  for i = 1, width + 1 do
    local node = ("storage-%03d"):format(i)
    hosts[i] = {metadata={name=node}, status={ready=true, storage={striping=true}, session=node.."/1"}}
    pools[node] = {{metadata={uid=node}, status={phase="Ready", freeMiB=i * 1024}}}
  end
  child = {metadata={}, spec={striping={width=width}}, status={hosts={}}}
  local ring = tick()
  local batches = math.ceil(width / 100)
  assert(#ring.slots == width and rounds == 3 + batches and conditions == 1 + 2 * width)
  child.status.origin = ring.source
  for i, slot in ipairs(ring.slots) do
    local node = key(hosts[width + 2 - i])
    assert(slot.node == node and checked[node] and checked["pool/"..node])
    child.status.hosts[node] = {phase="Stored", shardPool=node, shard=1}
  end
  assert(tick().phase == "Ready" and rounds == 1 + batches)
  table.remove(hosts) -- first slot vanishes, last slot restarts
  hosts[2].status.session = "replacement"
  local lost = tick()
  assert(lost.phase == "Unavailable" and lost.slots[1].offline and lost.slots[width].generation == 2)
  child.status.hosts[key(hosts[2])].shard = 2
  local repaired = tick()
  assert(repaired.phase == "Degraded" and repaired.slots[1].node == key(hosts[1]))
  child.status.hosts[key(hosts[1])] = {phase="Stored", shardPool=key(hosts[1]), shard=3}
  assert(tick().phase == "Ready")
end

dofile(controllers .. "../tests/fabric-stripes.lua")
