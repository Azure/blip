-- From blip/: lua5.4 tests/scale.lua [sandboxes [shards [tenants [hosts [shard]]]]]
-- Place a live population, then recover one shard from its partition of the
-- resulting inventory. Virtual time and mock RPCs exclude I/O latency.
local boxes, count = tonumber(arg[1] or 4000000), tonumber(arg[2] or 64)
local nt, nh = tonumber(arg[3] or 25000), tonumber(arg[4] or 100000)
settings = {shard = tonumber(arg[5] or 0), count = count, workers = 16}
assert(boxes > 0 and nt >= 2 and nt <= 65536 and nh >= 16 and nh <= 262144)
assert(settings.shard >= 0 and settings.shard < count and count <= 64)
local BOX, PLACEMENT = "sandboxes", "sandboxplacements"
local CLAIM, POOL = "virtualmachineclaims", "virtualmachinepools"
local dir = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
dofile(dir .. "lib/inventory.lua")
dofile(dir .. "lib/capacity.lua")
dofile(dir .. "scheduler.lua")
math.randomseed(0x5eed)
collectgarbage("generational", 5) -- Mortise's minor multiplier
local start, wall = os.clock(), os.time()
local last, peak = start, 0
local function sample() peak = math.max(peak, collectgarbage("count") / 1024) end
local function report(label, n)
  sample()
  local t = os.clock()
  print(("%-20s %8d  %7.3fs CPU  heap %6.1f MiB  sampled peak %6.1f MiB"):format(
    label, n, t - last, collectgarbage("count") / 1024, peak))
  last = t
end

function fnv1a(s)
  local h = 0xcbf29ce484222325
  for i = 1, #s do h = (h ~ s:byte(i)) * 0x100000001b3 end
  return h
end
local function owns(t, uid)
  -- Independent unsigned remainder via the high and low 32-bit words.
  local h = fnv1a(t.uid .. "\0" .. uid)
  return (((h >> 32) % count) * 0x100000000 + (h & 0xffffffff)) % count == settings.shard
end
local function uuid()
  local a, b = math.random(0), math.random(0)
  return ("%08x-%04x-4%03x-8%03x-%012x"):format(a >> 32, a >> 16 & 65535,
    a & 4095, b >> 48 & 4095, b & 0xffffffffffff)
end
local function object(name, uid)
  return {metadata = {namespace = "default", name = name, uid = uid}}
end
function key(o) return o.metadata.namespace .. "/" .. o.metadata.name end
function log(msg) error(msg) end -- surface assertions caught by the scheduler's pcall

-- Immediate worker/dispatch keys already coalesce in the scheduler. Visit
-- delayed keys only on clock advances, never scan the timers per dispatch.
local clock, fifo, timers, calls = 0, {}, {}, 0
function now() return 1000 + clock end
function monotonic() return clock end
function queue(k, delay)
  if delay then timers[k] = math.min(timers[k] or math.huge, clock + delay)
  else fifo[#fifo + 1] = k end
end
local function drain(want, delta)
  if delta then
    clock = clock + delta
    for k, at in pairs(timers) do
      if at <= clock then timers[k] = nil; queue(k) end
    end
  end
  calls = 0
  local limit = #fifo + 3 * want + 1
  for i, k in ipairs(fifo) do
    assert(i <= limit, "queue did not quiesce")
    reconcile(k)
    if i % 128 == 0 then sample() end
  end
  sample()
  fifo = {}
  assert(calls == want, ("expected %d handoffs, got %d"):format(want, calls))
end
local function all(resource, phase)
  for n = 1, 16 do lifecycle(resource, n, phase) end
end

-- Random UUIDs, four hosts per tenant, disjoint /26 slices.
local hosts, tenants = {}, {}
local function host(i, j) return hosts[1 + ((i-1)*4 + j) % nh] end
local function cell(i) return 1 + (i-1) % 16 end
for i = 1, nh do
  local suffix = (".%d.%d"):format(((i-1) >> 8) & 255, (i-1) & 255)
  local subnet = (i-1) >> 16
  hosts[i] = {name = "node-" .. i, uid = uuid(), ring = "r" .. i // 1024,
    cell = cell(i), address = "172." .. (16 + subnet) .. suffix,
    endpoint = "172." .. (20 + subnet) .. suffix .. ":51820"}
end
for i = 1, nt do
  local t = {uid = uuid(), image = "linux", class = "small", egress = "MeshOnly", networks = {}}
  tenants[i], t.pool = t, "pool-" .. t.uid
  for j = 0, 3 do
    local ip = ((i-1)*4 + j) * 64
    t.networks[host(i, j).name] = ("10.%d.%d.%d/26"):format(ip >> 16, ip >> 8 & 255, ip & 255)
  end
end
local root = {name = "scale", uid = uuid()}
-- Exercise the same generation-pinned reads as a fabric too large for one
-- Tenon object. The routing rows themselves are shared with the fixture.
local parts, chunks = {}, {}
for i = 1, math.max(nh, nt), 16384 do
  local ref = i == 1 and root or {name = "scale-" .. (#parts + 1), uid = root.uid .. "-" .. i}
  if ref ~= root then parts[#parts + 1] = ref end
  chunks[ref.name] = {metadata = ref, spec = {
    hosts = table.move(hosts, i, math.min(i + 16383, nh), 1, {}),
    tenants = table.move(tenants, i, math.min(i + 16383, nt), 1, {})}}
end
chunks[root.name].spec.parts = parts
function array(t) return t end
function plain_find(s, text, i) return s:find(text, i, true) end
function begin()
  return {get = function(_, resource, name)
    if resource == "sandboxdeployments" then return {metadata = {}, status = {active = root}} end
    assert(resource == "sandboxfabrics")
    return assert(chunks[name])
  end}
end
print(("seed=0x5eed shard=%d/%d hosts=%d cells=16 tenants=%d sandboxes=%d"):format(
  settings.shard, count, nh, nt, boxes))
report("fabric rows", nh + nt)
local function pool(i, j, slots, picker)
  local h, t = host(i, j), tenants[i]
  local p = object(t.pool, uuid())
  p.metadata.resourceVersion = tostring(10000000 + i*4 + j + slots)
  p.spec = {sandboxTenantUID = t.uid, sandboxImage = t.image, sandboxClass = t.class,
    network = {cidr = t.networks[h.name]}}
  p.status = {healthy = true, parked = slots, heartbeat = now(), backlog = 0, localImages = {t.image}}
  if picker then picker:pool(h.uid, p) else changed(POOL, h.cell, h.uid, p, false) end
end
local slots = math.ceil(boxes / (4 * nt)) + 4
assert(slots <= 60, "increase tenants to fit the /26 slices")

-- Use the production picker with one serialized view of credits. Pull one
-- cell halfway through intake, keep its existing guests and restore it before
-- the final quarter. Each byte in the ledger is a live guest's slice number.
local function populate()
  local fabric = load_fabric()
  local c = new_capacity(fabric, 0, 1, function() end)
  local capacity = math.min(60, math.ceil(boxes / (3 * nt)) + 4)
  local used, live, ledger, row = {}, {}, {}, {}
  for i = 1, nt do
    used[i] = {[0]=0, 0, 0, 0}
    for j = 0, 3 do pool(i, j, capacity, c) end
  end
  report("picker pools", nt * 4)
  local begin, down, diverted = os.clock(), false, 0
  for k = 1, boxes do
    if k == boxes // 2 then c:disconnect(1, true); down = true end
    if k == boxes * 3 // 4 then c:sync(1); down = false end
    local i = 1 + (k-1) % nt
    local t = tenants[i]
    local w = {origin=t.uid, cell=cell(i), uid=k}
    local dest, version = c:place(w, t)
    local h = assert(fabric.hosts[dest], "no eligible host")
    assert(version and t.networks[h.name] and c:acquire(dest, w))
    assert(not down or h.cell ~= 1, "used disconnected inventory")
    if down and cell(i) == 1 then diverted = diverted + 1 end
    local j = 0
    while host(i, j) ~= h do j = j+1; assert(j < 4) end
    used[i][j] = used[i][j] + 1
    assert(used[i][j] <= capacity, "slice overbooked")
    live[dest] = (live[dest] or 0) + 1
    row[i] = string.char(j)
    if i == nt or k == boxes then ledger[#ledger+1] = table.concat(row, "", 1, i) end
    c:finish(dest)
    assert(c:release(w, true))
    if k % 4096 == 0 then sample() end
  end
  local seconds = os.clock() - begin
  local active, total, low, high = 0, 0, math.huge, 0
  for _, n in pairs(live) do
    active, total = active+1, total+n
    low, high = math.min(low, n), math.max(high, n)
  end
  assert(total == boxes)
  if nh <= nt*4 and boxes >= 8*nt then assert(active == nh and diverted > 0) end
  report("placed", boxes)
  print(("%.0f placements/CPU-s, %d hosts used, %d..%d live/host, %d home-cell requests during outage"):format(
      boxes / seconds, active, low, high, diverted))
  return ledger
end
local ledger = populate()
collectgarbage("collect")
peak = 0
assert(init() == root.uid)
report("shard init slices", 4 * nt)
all(POOL, "reset")
for i = 1, nt do
  for j = 0, 3 do pool(i, j, i == 1 and 0 or slots) end
  if i % 64 == 0 then sample() end
end
all(POOL, "ready")
report("pools", 4 * nt)

local function claim_name(uid) return "sb-" .. uid:gsub("-", "") .. "0000000000000001" end
local function claim(h, uid, phase)
  local obj = object(claim_name(uid), uuid())
  obj.status = {phase = phase}
  changed(CLAIM, h.cell, h.uid, obj, false)
end
local function offer(i, name, uid, h)
  local t, p = tenants[i], object(name, uuid())
  p.spec = {phase = "Offered", offer = {origin = t.uid, sandbox = uid, name = name, attempt = 1,
    destination = h.uid, pool = t.pool, image = t.image, class = t.class}}
  changed(PLACEMENT, cell(i), t.uid, p, false)
end

-- Withhold workers through the closing bookmarks: two origin observations
-- per owned UID, well past the 16,384 active slots at default scale.
local expected, waiting, gap = {}, {}, {}
local settled
local owned, asleep, lost = 0, 0, 0
for _, r in ipairs({BOX, PLACEMENT, CLAIM}) do all(r, "reset") end
for k = 1, boxes do
  local i, uid = 1 + (k-1) % nt, uuid()
  local t = tenants[i]
  if owns(t, uid) then
    local h = host(i, ledger[1 + (k-1) // nt]:byte(i))
    local box = object(("sandbox-%012d"):format(k), uid)
    local pending = k % 97 == 0
    box.status = {phase = pending and "Pending" or "Ready"}
    box.metadata.finalizers = {"compute.tenon.io/sandbox"}
    expected[uid], owned = h, owned + 1
    if pending then asleep, waiting[uid] = asleep + 1, h end
    if h.cell == 1 then gap[uid], lost = "gone", lost + 1 end
    changed(BOX, cell(i), t.uid, box, false)
    offer(i, box.metadata.name, uid, h)
    claim(h, uid, box.status.phase)
  end
  if k % 128 == 0 then sample() end
end
for _, r in ipairs({BOX, PLACEMENT, CLAIM}) do all(r, "ready") end
ledger = nil
report("shard replay changes", 3 * owned)
-- The mock store only needs the recorded host (or a new/deleted marker).
local opened, submitted = {}, {}
function place(w, f, cap)
  local h = assert(expected[w.uid], "foreign or duplicate handoff")
  expected[w.uid], calls = nil, calls + 1
  if h == "gone" then cap:retire(w, true); return "done" end
  local fresh, t = h == "new", f.tenants[w.origin]
  if fresh then
    w.initial = nil
    local dest, rv = cap:place(w, t)
    if not dest then assert(t == tenants[1]); return "pending" end
    h = assert(rv and f.hosts[dest])
    opened[w.uid] = h
  end
  assert(t.networks[h.name] and not w.initial)
  assert(cap:acquire(h.uid, w))
  track_claim(w, h.uid, claim_name(w.uid), h.cell, fresh)
  cap:finish(h.uid)
  if fresh or waiting[w.uid] then return "watch" end
  local released = cap:release(w, true)
  if w.uid == settled then assert(not released, "charged a Ready route twice")
  else assert(released, "missing offer debit") end
  return "ready"
end
drain(owned)
report("owned handoffs", owned)
for uid, h in pairs(waiting) do
  expected[uid] = h
  claim(h, uid, "Ready")
end
waiting = {}
drain(asleep)
report("claim wakes", asleep)

-- A cell loses its claims during a gap. No delete events reach the script.
lifecycle(CLAIM, 1, "disconnected")
lifecycle(CLAIM, 1, "reset")
drain(0)
lifecycle(CLAIM, 1, "ready")
expected = gap
drain(lost)
report("gap repairs", lost)

-- One new request per tenant on this shard. Tenant 1 has no credit; the
-- others must open before its retry timer, then a single pool wakes it.
for i, t in ipairs(tenants) do
  local uid
  repeat uid = uuid() until owns(t, uid)
  submitted[i], expected[uid] = uid, "new"
  local obj = object("new", uid)
  obj.metadata.resourceVersion, obj.spec = "30000001", {image = t.image, class = t.class}
  changed(BOX, cell(i), t.uid, obj, false)
  if i % 64 == 0 then sample() end
end
drain(nt)
local first = submitted[1]
assert(not opened[first])
expected[first] = "new"
pool(1, 0, slots)
drain(1)
assert(opened[first] and not next(expected))
report("new offers", nt)
for i, uid in ipairs(submitted) do
  local h = assert(opened[uid])
  expected[uid] = h
  offer(i, "new", uid, h)
  if i ~= 1 then claim(h, uid, "Ready") end
  if i % 64 == 0 then sample() end
end
drain(nt-1)
assert(expected[first])
drain(1, 31) -- missed Ready, repaired by the watch timer; no idle polling
report("new Ready", nt)

-- A replacement on another shard and a later placement tombstone must each
-- repair the old UID. A late notification must not find its retired route.
local replacement = first
if count > 1 then repeat replacement = uuid() until not owns(tenants[1], replacement) end
expected[first] = "gone"
changed(BOX, 1, tenants[1].uid, object("new", replacement), count == 1)
drain(1)
expected[first] = "gone"
changed(PLACEMENT, 1, tenants[1].uid, object("new"), true)
drain(1)
claim(opened[first], first, "Failed")
drain(0)
settled = submitted[2]
local dest = opened[settled]
-- Leave one unresolved offer with its claim watch and retry timer pending.
local pending, target
if resume then
  repeat pending = uuid() until owns(tenants[2], pending)
  target = host(2, 1)
  local box = object("pending", pending)
  box.status = {phase = "Pending"}
  expected[pending], waiting[pending] = target, target
  changed(BOX, cell(2), tenants[2].uid, box, false)
  offer(2, "pending", pending, target)
  drain(1)
end
submitted, opened, expected, gap = nil, nil, nil, nil
collectgarbage("collect")
report("retained (routes)", owned + nt - lost - 1)

-- The Rust harness supplies the serialized checkpoint. Replace the shard,
-- resume without a scan, then check a claim still wakes exactly its owner.
if resume then
  assert(#fifo == 0)
  local work = timers
  for k, at in pairs(work) do work[k] = now() + at - clock end
  fifo, timers, expected = {}, {}, {}
  dofile(dir .. "scheduler.lua")
  collectgarbage("collect")
  assert(init() == root.uid)
  for _, r in ipairs({POOL, BOX, PLACEMENT, CLAIM}) do all(r, "disconnected") end
  local rows = resume(restore, work)
  for k, at in pairs(work) do queue(k, at - now()) end
  for _, r in ipairs({POOL, BOX, PLACEMENT, CLAIM}) do all(r, "resume"); all(r, "ready") end
  drain(0)
  waiting[pending], expected[pending] = nil, target
  claim(target, pending, "Ready")
  drain(1)
  expected[settled] = dest
  claim(dest, settled, "Failed")
  drain(1)
  assert(not next(expected))
  report("restored checkpoint", rows)
end
print(("scale: ok (%.3fs CPU, %ds elapsed)"):format(os.clock() - start, os.time() - wall))
