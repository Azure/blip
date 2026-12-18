-- Restart the fleet controller every sample, replaying only committed state.
local clock, stream, records = 1000, "first", {}
local cp = {metadata = {}, spec = {blipCapacity = 9, release = "v1"},
            status = {phase = "Ready", currentRelease = "v1"}}
local pools, slots, leases = {}, {}, {}
local calls, conflict, frozenShard
null = "<delete>"
function now() return clock end
function time(t) return t end
function key(t) return t.metadata.name end
function array(t) return t end
function queue(k, seconds) assert(k == "sample" and (not seconds or seconds == (conflict and 1 or 15))) end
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
local function host(i)
  slot(b, i, {tenantUID = "infra" .. i, hostUID = "host", poolUID = "disk", cpus = 4,
              memoryMiB = 4096, sizeGiB = 32, freeMiB = 30000})
end
for i = 0, 3 do host(i) end
local busyHost, sourceHost, claimed, outage, gap, freeze, lose = nil, nil, 0, false, false, false
local onlyIdle, unreachable
local function merge(t, patch)
  for name, v in pairs(patch) do
    if v == null then t[name] = nil
    elseif type(v) == "table" and name ~= "durations" then t[name] = merge(t[name] or {}, v)
    else t[name] = v end
  end
  return t
end
function begin(uid)
  local tx, changes, expected = {}, {}, {}
  calls.transactions = calls.transactions + 1
  function tx:list(w, index, ns)
    calls.reads = calls.reads + 1
    if w == "snapshots" then
      assert(index == "gc-snapshots" and ns == "default")
      local pinned = uid == sourceHost or onlyIdle and uid ~= onlyIdle
      return {{metadata = {labels = pinned and {} or {["blip.tenon.io/stripe-uid"] = "mirror"}}}}
    end
    if w == "guests" then
      calls.guests[#calls.guests+1] = uid
      assert((onlyIdle or uid == "infra3" or uid == "infra0") and index == "gc-virtualmachinepools" and ns == "default")
      if uid == unreachable then error("unavailable") end
      return {{metadata = {}, status = {heartbeat = clock, healthy = true, claimed = uid == busyHost and 1 or claimed, backlog = 0}}}
    end
    assert(uid == "" and index == w)
    return w == "pools" and pools or slots
  end
  function tx:get(w, name)
    calls.reads = calls.reads + 1
    if w == "planes" then return cp end
    if w == "streams" then
      if outage then error("unavailable") end
      return {metadata = {uid = stream}}
    end
    error("unexpected individual get: " .. w)
  end
  function tx:reads(item, ...)
    calls.reads = calls.reads + 1
    if item[1] == "stream" then
      local after = item[4].after
      assert(after <= #records and item[4].uid == stream)
      if gap then return {code = 410, earliest = #records+1} end
      return {records = {table.unpack(records, after+1)}, next = #records, latest = #records}
    end
    local requests, results, seen = {item, ...}, {}, {}
    assert(#requests <= 64)
    calls.batches[#calls.batches+1] = #requests
    for i, q in ipairs(requests) do
      assert(q[1] == "leases" and not seen[q[2]])
      results[i], seen[q[2]] = leases[q[2]], true
    end
    return table.unpack(results, 1, #requests)
  end
  function tx:expect(w, k, version)
    assert(w == "pools" and version == "1")
    expected[k] = true
  end
  function tx:patch(watch, k, patch)
    assert(watch == "pools" and expected[k] and not changes[k])
    changes[k] = patch
    calls.patches = calls.patches + 1
  end
  function tx:commit()
    if conflict then return false, 409 end
    for _, p in ipairs(pools) do
      local patch = changes[key(p)]
      if patch then
        if patch.spec then assert(not p.spec.autoscaling.observeOnly) end
        merge(p, patch)
      end
    end
    calls.committed = true
    return true
  end
  return tx
end
function append(uid, watch, name, batch)
  calls.appends = calls.appends + 1
  assert(calls.committed)
  assert(uid == "" and watch == "streams" and name == "default/azure-capacity" and batch.uid == stream)
  if lose == "write" then error("not committed") end
  for _, row in ipairs(batch.records) do records[#records+1] = row end
  if lose == "response" then error("response lost") end
end
local function round(n)
  for _ = 1, n or 1 do
    clock = clock + 15
    calls = {transactions = 0, reads = 0, batches = {}, guests = {}, patches = 0, appends = 0}
    if not freeze then
      for _, vm in ipairs(slots) do
        local beat = vm.status[vm.spec.role]
        beat.at, beat.expires = clock, clock + 35
      end
      for _, r in pairs(leases) do
        r.spec.renewTime = clock
        for _, g in ipairs((r.spec.state or {}).schedulers or {}) do
          if g ~= frozenShard then g.at = clock end
        end
      end
    end
    for _, name in ipairs({"lib/policy", "lib/observations", "lib/scaling", "capacity"}) do
      dofile("controllers/" .. name .. ".lua")
    end
    init()
    reconcile("sample")
    assert(calls.appends <= 1 and (calls.committed or calls.appends == 0))
  end
end
local function rec(p) return p.status.autoscaling.recommendation end
round(2)
assert(not rec(b).ready and b.status.autoscaling.observation.waiting == 3 and #records == 6)
assert(#calls.guests == 0 and #calls.batches == 2 and calls.batches[2] == 2)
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
assert(rec(b).reason == "HistoryGap" and not rec(b).ready and #calls.guests == 0)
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
busyHost = "infra0"
round()
assert(rec(b).reason == "TailBusy" and not b.status.autoscaling.observation.tailUID)
busyHost, sourceHost = nil, nil
round()
assert(rec(b).tracking and rec(b).since == clock)
frozenShard = other
round()
assert(rec(b).reason == "Stale" and not rec(b).tracking and #calls.guests == 0)
assert(b.status.autoscaling.observation.watermark == other.at and other.at < inv.at)
frozenShard, lose = nil, "write"
round()
assert(rec(b).tracking and rec(b).since == clock)
lose = nil
round()
assert(rec(b).reason == "HistoryGap" and not rec(b).tracking and #calls.guests == 0)
round()
assert(rec(b).tracking and rec(b).since == clock and not rec(b).ready)
b.spec.autoscaling.maxReplicas = 9
t.spec.autoscaling.minReplicas = 2
round()
assert(rec(b).reason == "UnpreparedCapacity" and rec(t).reason == "InvalidBounds" and #calls.guests == 0)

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

-- A decline reverses only the still-current automatic request. An operator
-- can supersede it even while the control plane has no status.
local function pending()
  b.spec.replicas, b.status.declinedUID = 3, "blip-0"
  b.status.autoscaling.lastDecision = {started = clock, result = "Pending", candidateUID = "blip-0",
    previousReplicas = 4, desiredReplicas = 3, reason = "ExcessCapacity"}
end
local function resolved(result, count)
  round()
  local d = b.status.autoscaling.lastDecision
  assert(b.spec.replicas == count and not b.status.declinedUID and not d.candidateUID)
  assert(d.result == result and d.finished == clock)
end
pending()
resolved("Declined", 4)
pending()
b.spec.maxSurge = 6
resolved("Superseded", 3)
b.spec.maxSurge = 1
pending()
b.spec.replicas = 5
resolved("Superseded", 5)
pending()
b.spec.autoscaling.observeOnly = true
resolved("Superseded", 3)
pending()
b.spec.autoscaling.observeOnly, cp.status, b.spec.replicas = false, nil, 6
resolved("Superseded", 6)
pending()
for _, p in ipairs(pools) do p.spec.autoscaling = nil end
round()
assert(b.spec.replicas == 3 and not b.status.declinedUID and not b.status.autoscaling)
assert(calls.patches == 3 and calls.appends == 0 and calls.reads == 1)
round()
assert(calls.patches == 0)

-- Full-size fleet: 1,000 Blip allocations including surge, 64 scheduler
-- homes, and all storage ordinals except the reserved replacement space.
cp.status, cp.spec.blipCapacity = {phase = "Ready"}, 1000
pools, slots, leases, stream, records = {}, {}, {}, "large", {}
t, m, b = pool("tenon", 996, 3, 996), pool("mortise", 64, 3, 64), pool("blip", 999, 3, 999)
for _, p in ipairs(pools) do
  local policy = p.spec.autoscaling
  assert(not select(2, capacity_policy(p, cp.spec)))
  policy.minReplicas = 2
  assert(select(2, capacity_policy(p, cp.spec)) == "InvalidBounds")
  policy.minReplicas, policy.maxReplicas = 3, p.spec.replicas + 1
  assert(select(2, capacity_policy(p, cp.spec)) == "UnpreparedCapacity")
  policy.maxReplicas = p.spec.replicas
end
b.spec.maxSurge = 2
assert(select(2, capacity_policy(b, cp.spec)) == "UnpreparedCapacity")
b.spec.maxSurge, b.spec.autoscaling.observeOnly = 1, false
for i = 0, 995 do
  slot(t, i, {values = v})
  if i < 3 then slots[#slots].status.voter = i + 1 end
end
inv.shard, inv.shards, inv.home, inv.waiting = 0, 64, 0, 0
inv.hosts, inv.healthy, inv.pools = 999, 1998, 1998
for i = 0, 63 do
  slot(m, i, {})
  local name = "mortise-" .. i
  local g = i == 0 and inv or {shard = i, shards = 64, home = i, synced = 1, waiting = 0, arrivals = 1, departures = 0}
  leases["mortise." .. name] = {metadata = {}, spec = {holder = name, durationSeconds = 40,
    state = {work = w, schedulers = {g}}}}
  leases["mortise.shard." .. i] = {metadata = {}, spec = {holder = name}}
end
for i = 0, 999 do
  host(i)
  if i == 0 then slots[#slots].metadata.uid = "fresh-binding" end
end
local function skip(reason)
  round()
  assert(rec(b).reason == reason, rec(b).reason)
  assert(#calls.guests == 0 and calls.transactions <= 6 and calls.reads <= 11)
end
skip("Incomplete") -- extra ready surge host
table.remove(slots)
local claim = leases["mortise.shard.31"]
leases["mortise.shard.31"] = nil
skip("Incomplete")
leases["mortise.shard.31"] = claim
local reports = leases["mortise.mortise-31"].spec.state.schedulers
reports[2] = reports[1]
skip("Incomplete") -- duplicate scheduler report, one read per home
reports[2] = nil
cp.spec.paused = true
skip("RolloutBusy")
cp.spec.paused, cp.status.phase = false, "Reconciling"
skip("RolloutBusy")
cp.status.phase, inv.backlog = "Ready", 1
skip("TailBusy")
inv.backlog, b.spec.autoscaling.minReplicas = 0, 999
skip("AtMinimum")
b.spec.autoscaling.minReplicas, inv.claimed_cpus = 3, 2500
skip("Stable") -- below target, but not low enough for a drain
inv.claimed_cpus, freeze = 0, true
skip("Stale")
freeze = false

-- Only the last binding in the scan is idle. Every other tenant either
-- fails to answer or forces both a guest and a snapshot list. Reverse the
-- input on every pass and restart the controller to exercise the cursor.
onlyIdle, unreachable = "infra0", "infra998"
local function bounded()
  for i = 1, #slots // 2 do
    local j = #slots - i + 1
    slots[i], slots[j] = slots[j], slots[i]
  end
  round()
  assert(#calls.batches == 2 and calls.batches[1] == 64 and calls.batches[2] == 64)
  assert(#calls.guests <= 8 and calls.transactions <= 14 and calls.reads <= 27)
end
local seen = {}
for i = 1, 125 do
  bounded()
  for _, uid in ipairs(calls.guests) do
    assert(not seen[uid], "skipped a candidate before wraparound")
    seen[uid] = true
  end
  if i < 125 then assert(rec(b).reason == "TailBusy" and not rec(b).tracking) end
end
for i = 0, 998 do assert(seen["infra" .. i]) end
assert(rec(b).tracking and rec(b).since == clock and not rec(b).ready)
assert(b.status.autoscaling.observation.tailUID == "fresh-binding")
for _ = 1, 59 do
  bounded()
  assert(#calls.guests == 1 and calls.guests[1] == onlyIdle and not rec(b).ready)
end
-- A conflicting commit must not append the sample or advance the decision.
local before = #records
conflict = true
bounded()
assert(#records == before and b.spec.replicas == 999 and not b.status.autoscaling.lastDecision)
conflict, lose = false, "write"
bounded()
assert(#records == before and b.spec.replicas == 998)
local d = b.status.autoscaling.lastDecision
assert(d.result == "Pending" and d.candidateUID == "fresh-binding")
local started = d.started
lose = nil
skip("Incomplete")
assert(not b.status.autoscaling.history.continuous and b.spec.replicas == 998 and #calls.guests == 0)
assert(b.status.autoscaling.lastDecision.started == started)
