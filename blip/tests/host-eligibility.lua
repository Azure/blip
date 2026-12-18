-- lua blip/tests/host-eligibility.lua
local controllers = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
dofile(controllers .. "lib/naming.lua")
dofile(controllers .. "vm-pools.lua")

local hosts, queued, probes, lists, parks = {}, {}, 0, 0, {}
local function host(node, zone)
  hosts[node] = {metadata={name=node, uid=node, labels={zone=zone}},
    status={ready=true, storage={striping=true}}}
  return hosts[node]
end
local a = host("a", "east")
for i = 1, 1100 do host("worker" .. i, "west") end
local p, q = "pool:ns/p", "pool:ns/q"
function now() return 100 end
function queue(k, delay) if not delay then queued[k] = true end end
function create(w, o)
  if w == "vms" then parks[o.metadata.labels["compute.tenon.io/node"]] = true end
end
local pause, fail
function reads(...)
  assert(select("#", ...) <= 200)
  local out = {}
  for i, r in ipairs({...}) do
    if r[3] == "hosts" then
      assert(r[1] == "peek")
      if r[2] == "get" then
        probes = probes + 1
        if fail then error("probe failed") end
        out[i] = hosts[r[4]]
      else
        lists = lists + 1
        out[i] = {}
        for _, h in pairs(hosts) do table.insert(out[i], h) end
      end
      if pause == r[2] then pause = nil; coroutine.yield() end
    elseif r[3] == "pools" then
      out[i] = {metadata={name=r[4]:sub(-1), namespace="ns", uid=r[4]},
        spec={hostSelector={zone="east"}, network={cidr="10.0.0.0/16"}}}
    elseif r[2] == "list" or r[1] == "list" then out[i] = {} end
  end
  return table.unpack(out, 1, select("#", ...))
end
local function event(node)
  changed("hosts", {name=node})
  assert(queued["host:" .. node])
end
local function check(node)
  event(node)
  reconcile("host:" .. node)
  assert(queued[p] and queued[q], "missed placement change on " .. node)
  queued = {}
end
local function suspend(k, op)
  pause = op
  local job = coroutine.create(reconcile)
  assert(coroutine.resume(job, k))
  assert(coroutine.status(job) == "suspended")
  return function() assert(coroutine.resume(job)) end
end

reconcile(p)
reconcile(q)
assert(parks.a and not parks.worker1)
queued = {}
for node, h in pairs(hosts) do
  h.metadata.resourceVersion, h.status.heartbeat = "2", 1234
  event(node)
  event(node)
  reconcile("host:" .. node)
  reconcile("host:" .. node)
end
assert(probes == 1101 and lists == 2 and not queued[p] and not queued[q])

a.status.storage.striping = false; check("a")
a.status.storageOnly = true; check("a")
parks = {}; reconcile(p); assert(not parks.a)
a.status.ready = false; check("a")
hosts.worker1.spec = {address="10.0.0.2"}; check("worker1")
hosts.worker1.status.network = {interfaces={"10.0.0.3/24"}}; check("worker1")
hosts.worker1.metadata.labels.zone = "east"; check("worker1")
host("joined", "east"); check("joined")
hosts.joined.metadata.deletionTimestamp = "now"; check("joined")
parks = {}
reconcile(p)
assert(parks.worker1 and not parks.a and not parks.joined)
queued = {}
hosts.joined = nil; check("joined")

-- A failed or superseded probe cannot consume the event or bless stale data.
event("a")
fail = true
assert(not pcall(reconcile, "host:a"))
fail = false
local resume = suspend("host:a", "get")
hosts.a = nil
event("a")
resume()
assert(not queued[p])
reconcile("host:a")
assert(queued[p] and queued[q])

-- A pool list saw a short-lived join. The later check saw the original
-- absence. Resuming the list must not park on the vanished host.
queued, parks = {}, {}
host("transient", "east")
resume = suspend(p, "list")
hosts.transient = nil
event("transient")
reconcile("host:transient")
resume()
assert(queued[p] and not parks.transient)
