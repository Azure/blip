-- Restart the fleet controller every sample, replaying only committed state.
local clock, stream, records = 1000, "first", {}
local cp = {metadata = {}, spec = {blipCapacity = 9, release = "v1"},
            status = {phase = "Ready", currentRelease = "v1"}}
local pools, slots, leases = {}, {}, {}
function now() return clock end
function time(t) return t end
function key(t) return t.metadata.name end
function array(t) return t end
function queue(k, seconds) assert(k == "sample" and (not seconds or seconds == 15)) end
local function pool(role, n, lo, hi)
  local p = {metadata = {name = role, uid = role .. "-uid", resourceVersion = "1"},
    spec = {role = role, size = "size", replicas = n, autoscaling = {minReplicas = lo, maxReplicas = hi, observeOnly = true}},
    status = {phase = "Ready", readyReplicas = n}}
  pools[#pools+1] = p
  return p
end
local t, m, b = pool("tenon", 3, 3, 9), pool("mortise", 3, 3, 5), pool("blip", 4, 3, 8)
local function slot(pool, n, beat)
  local name = key(pool) .. "-" .. n
  beat.vmID = name
  slots[#slots+1] = {metadata = {name = name, uid = name},
    spec = {role = key(pool), poolUID = pool.metadata.uid, zone = tostring(1+n%3)},
    status = {phase = "Ready", vmID = name, [key(pool)] = beat}}
end
local v = {tenon_api_reads_limit = 100, tenon_api_reads_running = 90,
  tenon_api_writes_limit = 100, tenon_api_writes_running = 0, tenon_disk_capacity_bytes = 100,
  tenon_disk_available_bytes = 90, tenon_disk_reserve_bytes = 10, shared_queue = 0, tenon_disk_sample_errors_total = 0}
local w = {limit = 10, running = 10, ready = 4, oldest = 5, failures = 0, waitMs = 0, age = 1, busy = {31,0}}
local inv = {shard = 0, shards = 2, home = 4, synced = 1, waiting = 1, arrivals = 10, departures = 2,
  hosts = 4, healthy = 8, pools = 8, claimed = 0, parked = 16, backlog = 0, claimed_cpus = 0, claimed_memory_mib = 0}
local other = {shard = 1, shards = 2, home = 5, synced = 1, waiting = 2, arrivals = 12, departures = 3}
for i = 0, 2 do
  slot(t, i, {values = v})
  slots[#slots].status.voter = i+1
  slot(m, i, {})
  local name = "mortise-" .. i
  leases["mortise." .. name] = {metadata = {}, spec = {holder = name, durationSeconds = 40,
    state = {work = w, schedulers = i == 0 and {inv} or i == 1 and {other} or {}}}}
  leases["mortise.shard." .. (i+4)] = {metadata = {}, spec = {holder = name}}
end
for i = 0, 3 do
  slot(b, i, {tenantUID = "infra" .. i, hostUID = "host", poolUID = "disk", cpus = 4,
              memoryMiB = 4096, sizeGiB = 32, freeMiB = 30000})
end
local busyHost, sourceHost, claimed, outage, gap, freeze, lose = nil, nil, 0, false, false, false
function begin(uid)
  local tx = {}
  function tx:list(w, index, ns)
    if w == "snapshots" then
      assert(index == "gc-snapshots" and ns == "default")
      return {{metadata = {labels = uid == sourceHost and {} or {["blip.tenon.io/stripe-uid"] = "mirror"}}}}
    end
    if w == "guests" then
      assert((uid == "infra3" or uid == "infra0") and ns == "default")
      return {{metadata = {}, status = {heartbeat = clock, healthy = true, claimed = uid == busyHost and 1 or claimed, backlog = 0}}}
    end
    assert(uid == "" and index == w)
    return w == "pools" and pools or slots
  end
  function tx:get(w, name)
    if w == "planes" then return cp end
    if w == "streams" then
      if outage then error("unavailable") end
      return {metadata = {uid = stream}}
    end
    return leases[name]
  end
  function tx:reads(item, ...)
    if item[1] == "stream" then
      local after = item[4].after
      assert(after <= #records and item[4].uid == stream)
      if gap then return {code = 410, earliest = #records+1} end
      return {records = {table.unpack(records, after+1)}, next = #records, latest = #records}
    end
    if ... then return leases[item[2]], self:reads(...) end
    return leases[item[2]]
  end
  function tx:expect(_, _, version) assert(version == "1") end
  function tx:patch(watch, k, patch)
    assert(watch == "pools")
    for _, p in ipairs(pools) do
      if key(p) == k then
        local state = p.status.autoscaling or {}
        if patch.spec then
          assert(not p.spec.autoscaling.observeOnly)
          p.spec.replicas = patch.spec.replicas
        end
        for name, value in pairs(patch.status.autoscaling) do
          if name == "lastDecision" and not value.started then
            for k, v in pairs(value) do state[name][k] = v end
          else state[name] = value end
        end
        p.status.autoscaling = state
      end
    end
  end
  function tx:commit() return true end
  return tx
end
function append(uid, watch, name, batch)
  assert(uid == "" and watch == "streams" and name == "default/azure-capacity" and batch.uid == stream)
  if lose == "write" then error("not committed") end
  for _, row in ipairs(batch.records) do records[#records+1] = row end
  if lose == "response" then error("response lost") end
end
local function round(n)
  for _ = 1, n or 1 do
    clock = clock + 15
    if not freeze then
      inv.at, other.at = clock, clock
      for _, vm in ipairs(slots) do
        local beat = vm.status[vm.spec.role]
        beat.at, beat.expires = clock, clock + 35
      end
      for _, r in pairs(leases) do r.spec.renewTime = clock end
    end
    for _, name in ipairs({"lib/policy", "lib/observations", "lib/scaling", "capacity"}) do
      dofile("controllers/" .. name .. ".lua")
    end
    init()
    reconcile("sample")
  end
end
local function rec(p) return p.status.autoscaling.recommendation end
round(2)
assert(not rec(b).ready and b.status.autoscaling.observation.waiting == 3 and #records == 6)
round()
assert(rec(b).ready and rec(b).replicas == 5 and not rec(m).ready)
round(2)
assert(rec(m).ready and rec(m).replicas == 5 and not rec(t).ready)
round(4)
assert(rec(t).ready and rec(t).replicas == 4)
freeze = true
round()
assert(not rec(t).ready and rec(t).reason == "Stale")
round()
assert(rec(t).reason == "Incomplete" and not rec(b).ready)
freeze = false
leases["mortise.shard.5"].spec.holder = "old"
w.busy = {1,0}
round(6)
assert(rec(b).reason == "Incomplete" and rec(m).reason == "ShardLimited")
leases["mortise.shard.5"].spec.holder = "mortise-1"
w.busy, w.waitMs = {31,0}, 10
round()
assert(rec(m).reason == "Backpressure")
cp.spec.paused = true
round(4)
assert(not rec(b).ready and rec(b).reason == "RolloutBusy")
cp.spec.paused, outage = false, true
round(3)
assert(rec(b).ready and rec(b).replicas == 5)
outage, stream, records = false, "second", {}
inv.waiting, other.waiting = 0, 0
b.status.autoscaling.lastDecision = {started = clock - 210, finished = clock, previousReplicas = 3,
  desiredReplicas = 4, reason = "WaitingForCapacity", result = "Ready"}
lose = "write"
round()
assert(#records == 0)
lose = "response"
round()
lose = nil
round()
assert(#records == 8 and b.status.autoscaling.observation.provisioningP90Seconds == 210)
round(58)
assert(not rec(b).ready)
gap = true
round()
assert(rec(b).reason == "HistoryGap" and not rec(b).ready)
gap, claimed = false, 1
round(62)
assert(rec(b).reason == "TailBusy")
claimed, busyHost = 0, "infra3"
round(61)
assert(rec(b).ready and rec(b).replicas == 3)
assert(b.status.autoscaling.observation.tailUID == "blip-0")
busyHost, sourceHost = nil, "infra3"
round()
assert(b.status.autoscaling.observation.tailUID == "blip-0")
sourceHost = nil
b.spec.autoscaling.maxReplicas = 9
t.spec.autoscaling.minReplicas = 2
round()
assert(rec(b).reason == "UnpreparedCapacity" and rec(t).reason == "InvalidBounds")

-- The extra worker and storage slot eventually become removable.
slot(m, 3, {})
leases["mortise.mortise-3"] = {metadata = {}, spec = {holder = "mortise-3", durationSeconds = 40, state = {work = w}}}
round()
assert(m.status.autoscaling.observation.coverage == 0 and rec(m).reason == "Incomplete")
t.spec.autoscaling.minReplicas, t.spec.replicas, t.status.readyReplicas = 3, 4, 4
slot(t, 3, {values = v})
m.spec.replicas, m.status.readyReplicas = 4, 4
v.tenon_api_reads_running, w.running, w.ready, w.oldest = 0, 0, 0, 0
round(61)
assert(not rec(t).ready and rec(m).ready and rec(m).replicas == 3)
round(60)
assert(rec(t).ready and rec(t).replicas == 3)
v.tenon_disk_sample_errors_total = 1
round()
assert(not rec(t).ready and rec(t).reason == "DiskSampleError")
w.waitMs = 11
round()
assert(not rec(m).ready and rec(m).reason == "Backpressure")

-- Rising demand can exhaust headroom before the next VM is usable. A cold
-- controller recovers its estimates, but must earn a fresh stability window.
v.tenon_api_reads_running = 65
round()
assert(rec(t).reason == "Forecast" and rec(t).replicas > 4)
t.status.autoscaling = nil
round()
assert(rec(t).reason == "Forecast" and rec(t).since == clock and not rec(t).ready)

-- Commit both directions, without a rollout controller present.
b.spec.autoscaling.maxReplicas = 8
for _, p in ipairs(pools) do p.spec.autoscaling.observeOnly = false end
v.tenon_api_reads_running = 0
round(150)
for _, p in ipairs(pools) do
  assert(p.spec.replicas == 3 and p.status.autoscaling.lastDecision.result == "Pending", key(p))
  p.status.readyReplicas = 3
end
for j = #slots, 1, -1 do if key(slots[j]):match("%-3$") then table.remove(slots, j) end end
inv.hosts, inv.waiting, v.tenon_api_reads_running, w.running = 3, 1, 95, 10
round(12)
for _, p in ipairs(pools) do
  assert(p.spec.replicas > 3 and p.status.autoscaling.lastDecision.previousReplicas == 3, key(p))
end
