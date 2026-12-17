-- lua5.4 blip/tests/capacity.lua [--bench]
local wall, clock = 1000, 0
function now() return wall end
function monotonic() return clock end
function fnv1a(str)
  local hash = 0xcbf29ce484222325
  for i = 1, #str do hash = (hash ~ str:byte(i)) * 0x100000001b3 end
  return hash
end
math.randomseed(0x5eed)
dofile((arg[0]:match("^(.*/)") or "") .. "../controllers/lib/capacity.lua")

local function host(uid, cell, ring)
  return {uid=uid, name="node-" .. uid, cell=cell or 1, ring=ring or "r"}
end

local function tenant(uid, hosts)
  local t = {uid=uid, pool="pool-" .. uid, image="gold", class="small", networks={}}
  for _, h in ipairs(hosts) do t.networks[h.name] = "10.1.0.0/24" end
  return t
end

local function work(i, origin, cell)
  local uid = tostring(i)
  return {origin=origin or "p", cell=cell or 1, name=uid, uid=uid, namespace="default", key="default/" .. uid}
end

local function pool(parked, beat, claimed, t, cidr)
  return {metadata={namespace="default", name=t and t.pool or "pool-p"},
    spec={sandboxTenantUID=t and t.uid or "p", sandboxImage="gold", sandboxClass="small",
      network={cidr=cidr or "10.1.0.0/24"}},
    status={healthy=true, parked=parked, heartbeat=beat or wall, claimed=claimed,
      backlog=0, localImages={"gold"}}}
end

local function setup(hosts, shard, count, q)
  wall, clock = 1000, 0
  hosts = hosts or {host("a")}
  local t = tenant("p", hosts)
  local f, wakes = {hosts={}, tenants={p=t, q=q}}, {}
  for _, h in ipairs(hosts) do f.hosts[h.uid] = h end
  local c = new_capacity(f, shard or 0, count or 1, function(uid, n)
    assert(n > 0)
    wakes[uid] = (wakes[uid] or 0) + n
  end)
  return c, t, wakes
end

-- Only a complete, live, exact match can supply inventory. A malformed
-- replacement invalidates the previous sample, too.
do
  local c, t = setup()
  for _, change in ipairs({
    function(p) p.spec.sandboxTenantUID = "other" end,
    function(p) p.spec.sandboxImage = "other" end,
    function(p) p.spec.sandboxClass = "large" end,
    function(p) p.spec.network.cidr = "10.2.0.0/24" end,
    function(p) p.spec.network = false end,
    function(p) p.spec = nil end,
    function(p) p.metadata.deletionTimestamp = "now" end,
    function(p) p.status.healthy = false end,
    function(p) p.status = nil end,
    function(p) p.status.heartbeat = "1000" end,
    function(p) p.status.parked = -1 end,
    function(p) p.status.claimed = 0.5 end,
    function(p) p.status.backlog = nil end,
    function(p) p.status.localImages = "gold" end,
    function(p) p.status.localImages = {image="gold"} end,
  }) do
    local p = pool(1)
    c:pool("a", p)
    change(p)
    c:pool("a", p)
    assert(not c:place(work(1), t))
  end
  local p = pool(1)
  c:pool("unknown", p)
  p.metadata.namespace = "other"
  c:pool("a", p)
  assert(not c:place(work(1), t))
  p.metadata.namespace, p.metadata.uid, p.metadata.resourceVersion = "default", "pool-id", "99"
  c:pool("a", p)
  c:pool("a", {metadata={namespace="default", name=t.pool, resourceVersion="100"}}, true)
  c:pool("a", p) -- late add
  assert(not c:place(work(1), t))
  p.metadata.uid, p.metadata.resourceVersion = "new-id", "101"
  c:pool("a", p)
  c:pool("a", {metadata={namespace="default", name=t.pool, uid="pool-id"}}, true)
  assert(c:place(work(1), t) == "a")
end

-- A peer got the original park. Our claim can bind its replacement before
-- the report advertising that replacement reaches this shard.
do
  local c, t, wakes = setup()
  c:pool("a", pool(1, 998))
  assert(c:place(work(1), t))
  c:pool("a", pool(0, 999, 1))
  assert(c:release(work(1), true))
  c:pool("a", pool(1, 1000, 1))
  c:pool("a", pool(1, 1000, 1))
  assert(not c:place(work(2), t) and wakes.p == 1)
  c:pool("a", pool(0, 1000, 2))
  c:pool("a", pool(1, 1000, 2))
  assert(c:place(work(2), t) and wakes.p == 2)
end

-- Replaying a stamp cannot extend its monotonic deadline, even over a gap,
-- suspend or wall-clock rollback. Future stamps need publisher correction.
do
  local c, t = setup()
  c:pool("a", pool(1, 101))
  assert(not c:place(work(1), t))
  c:pool("a", pool(1, 995))
  assert(c:place(work(1), t) == "a" and c:release(work(1), false))
  c:disconnect(1)
  clock, wall = 25, 990
  c:pool("a", pool(1, 995))
  assert(not c:place(work(2), t))
  wall = 1000
  c:pool("a", pool(1, 1060))
  wall = 1055
  c:pool("a", pool(1, 1060))
  assert(not c:place(work(2), t))
  c:pool("a", pool(1))
  assert(c:place(work(2), t) and c:release(work(2), false))
  wall = 1085
  c:pool("a", pool(1, 1055))
  wall = 1055
  c:pool("a", pool(1))
  assert(not c:place(work(3), t))
end

-- The watch may fail partway through its initial rows. Only the completed
-- replay may become live, independently of other cells or recovery traffic.
do
  settings = {workers=3}
  local c, t, wakes = setup({host("a"), host("b", 2), host("c")})
  settings = nil
  c:pool("b", pool(1))
  c:reset(1)
  c:pool("a", pool(10))
  assert(c:place(work(1), t, nil, {base="a"}) == "b")
  assert(c:acquire("a") and not c:acquire("a"))
  c:disconnect(1)
  c:reset(1)
  local hint = pool(1)
  hint.metadata.resourceVersion = "18446744073709551610"
  c:pool("c", hint)
  assert(not c:place(work(2), t))
  assert(wakes.p == 1)
  c:sync(1)
  local dest, rv = c:place(work(2), t)
  assert(wakes.p == 2 and dest == "c" and rv == hint.metadata.resourceVersion and not c:place(work(3), t))
  c:pool("c", pool(3))
  assert(wakes.p == 4)
end

-- A bound debit can outlive one renewal. A replay, fence edit or idle
-- heartbeat should not wake a waiter. Clip new credit to the shared limit.
do
  local c, t, wakes = setup()
  c:pool("a", pool(1))
  assert(c:place(work(1), t) and not c:place(work(1), t))
  assert(c:release(work(1), true) and not c:release(work(1), true))
  c:pool("a", pool(1, 1001))
  c:pool("a", pool(1, 1001))
  assert(wakes.p == 1 and not c:place(work(2), t))
  c:pool("a", pool(1, 1002))
  c:pool("a", pool(1, 1003))
  assert(wakes.p == 2 and c:place(work(2), t))
  c:pool("a", pool(5, 1003))
  assert(wakes.p == 6)
  c:pool("a", pool(0, 1003))
  c:pool("a", pool(1000, 1003))
  c:pool("a", pool(2000, 1003))
  assert(wakes.p == 6 + 255)
end

-- A fall in parked and rise in claimed can reflect the same bind. Pay the
-- oldest debit first, without aging the others on same-heartbeat edits.
do
  local c, t = setup()
  local function bind(i) assert(c:place(work(i), t) and c:release(work(i), true)) end
  c:pool("a", pool(4))
  bind(1); bind(2)
  c:pool("a", pool(4, 1001))
  bind(3); bind(4)
  c:pool("a", pool(3, 1001, 1))
  c:pool("a", pool(3, 1001, 1))
  assert(not c:place(work(5), t))
  c:pool("a", pool(4, 1001))
  assert(c:place(work(5), t) and not c:place(work(6), t))
  c:pool("a", pool(4, 1002))
  assert(c:place(work(6), t) and not c:place(work(7), t))
  c:pool("a", pool(3, 1002))
  c:pool("a", pool(3, 1002, 1))
  assert(c:place(work(7), t) and not c:place(work(8), t))
end

-- Same-beat bind evidence requires consecutive live samples. A drained
-- deletion can recycle only its own last bind; rejection needs new inventory.
do
  local c, t = setup()
  c:pool("a", pool(1))
  assert(c:place(work(1), t) and c:release(work(1), true))
  c:disconnect(1)
  c:pool("a", pool(1, 1000, 1))
  assert(not c:place(work(2), t) and c:retire(work(1), true))
  assert(c:place(work(2), t) and c:release(work(2), true))
  local down = pool(0)
  down.status.healthy = false
  c:pool("a", down)
  c:pool("a", pool(1, 1000, 1))
  assert(not c:retire(work(1), true) and not c:place(work(3), t))
  assert(c:retire(work(2), true) and c:place(work(3), t))
  assert(not c:retire(work(3), false) and not c:retire(work(3), true))
  c:pool("a", pool(1))
  assert(not c:place(work(3), t))
  c:pool("a", pool(1, 1001))
  assert(c:place(work(3), t))
end

-- A recorded offer can arrive before its pool;
-- both it and concurrency permits survive losing only that host's cell.
do
  local c, t = setup({host("a"), host("b", 2)})
  c:restore(work(1), "b")
  c:restore(work(1), "b")
  c:pool("b", pool(3))
  c:pool("a", pool(2))
  assert(not c:place(work(1), t))
  assert(c:place(work(2, "p", 2), t) == "b")
  assert(c:place(work(3, "p", 2), t, nil, {base="b"}) == "a")
  c:disconnect(2)
  assert(c:place(work(4), t) == "a" and not c:acquire("unknown"))
  for _ = 1, 4 do assert(c:acquire("b")) end
  assert(not c:acquire("b") and c:acquire("a"))
  c:finish("b")
  assert(c:acquire("b") and not c:acquire("b"))
  assert(c:release(work(1), false) and not c:place(work(5), t))
  c:pool("b", pool(2))
  assert(c:place(work(5), t) == "b")
end

-- Local copies of several inputs beat their capture-site hints on otherwise
-- equally loaded hosts. Neither a failed attempt nor a stale hint pins a VM.
do
  local c, t = setup({host("a"), host("b"), host("c")})
  local b, d = pool(1), pool(1)
  b.status.localImages = {"gold", "base", "data"}
  d.status.localImages = {"gold", "base"}
  c:pool("a", pool(1)); c:pool("b", b); c:pool("c", d)
  local sources = {base="a", data="a", work="a"}
  assert(c:place(work(1), t, nil, sources) == "b")
  assert(c:place(work(2), t, nil, sources) == "a")
  assert(c:release(work(1), false))
  assert(c:place(work(3), t, "b", sources) == "c")
  assert(c:place(work(4), t, nil, {base="missing"}) == "b")
end

-- Prefer an eligible COW origin with comparable headroom, then a nearby
-- ring peer. No hint may pin a restore to a saturated or depleted host.
do
  settings = {workers=4}
  local c, t = setup({host("home", 1, "a"), host("near", 2, "b"), host("save", 3, "b")}, 0, 4)
  settings = nil
  local sources = {root="save", repo="save"}
  local function check(i, want, previous)
    assert(c:place(work(i), t, previous, sources) == want)
    assert(c:release(work(i), false))
  end
  c:pool("home", pool(21)); c:pool("near", pool(21)); c:pool("save", pool(20))
  check(1, "save")
  check(2, "near", "save")
  c:pool("save", pool(19))
  check(3, "near")
  assert(c:acquire("near"))
  check(4, "home")
  c:pool("home", pool(0)); c:pool("save", pool(0))
  check(5, "near")
end

-- The fleet winner and exact cache probes cannot depend on a sample hit.
-- Replacing a pool must also invalidate its reverse disk hint.
do
  local hosts = {}
  for i = 1, 64 do hosts[i] = host(tostring(i), i) end
  local c, t = setup(hosts)
  for i = 1, 64 do c:pool(tostring(i), pool(10)) end
  local sources = {root="64", repo="64"}
  local cached = pool(10)
  cached.status.localImages = {"gold", "root", "repo"}
  c:pool("63", cached)
  assert(c:place(work(1), t, nil, sources) == "63" and c:release(work(1), false))
  c:pool("63", pool(10))
  assert(c:place(work(2), t, nil, sources) == "64")
  c:pool("62", pool(20))
  assert(c:place(work(3), t, nil, sources) == "62")
  c:disconnect(62); c:disconnect(64)
  c:observe(work(1), "61", {spec={pool=t.pool, disks={{snapshot="repo"}}},
    status={phase="Ready", node="node-61", virtualMachine="vm"}})
  assert(c:place(work(4), t, nil, sources) == "61")
  c:disconnect(61)
  assert(c:place(work(5), t, nil, sources) == "1")
end

-- Four independent schedulers see the same inventory for the entire burst.
-- No claim, pool update or cross-shard counter can help them spread it.
for _, split in ipairs({{25,25,25,25}, {28,27,24,21}, {23,31,26,20}, {26,26,26,22}}) do
  local hosts, used = {}, {0,0,0,0,0}
  for i = 1, 5 do hosts[i] = host(tostring(i), i, "zone-" .. (i % 3)) end
  for shard, requests in ipairs(split) do
    local c, t = setup(hosts, shard - 1, 4)
    for i = 1, 5 do c:pool(hosts[1 + (i + shard) % 5].uid, pool(21)) end
    for i = 1, requests do
      local uid = assert(c:place(work(i, "p", 0), t, nil, {root="1", repo="1"}))
      local n = tonumber(uid)
      used[n] = used[n] + 1
    end
  end
  assert(math.max(table.unpack(used)) <= 21, table.concat(used, ","))
end

-- All shards see the same delayed inventory. A small lead between updates
-- must not send an entire wave to the same pool and exhaust its parks.
for _, count in ipairs({12, 32}) do
  for seed = 1, 64 do
    local hosts, used, shards = {}, {}, {}
    for i = 1, 15 do hosts[i], used[i] = host(tostring(i), i), 0 end
    for i = 1, count do shards[i] = {setup(hosts, i - 1, count)} end
    math.randomseed(seed)
    local lag = math.random(4, 32)
    for i = 1, 100 do
      if (i - 1) % lag == 0 then
        wall = wall + 1
        for _, row in ipairs(shards) do
          for j, h in ipairs(hosts) do row[1]:pool(h.uid, pool(15 - used[j], wall, used[j])) end
        end
      end
      local c, t = table.unpack(shards[math.random(count)])
      local w = work(i, "p", 0)
      local n = tonumber(c:place(w, t))
      used[n] = used[n] + 1
      assert(used[n] < 15, ("seed %d: %s"):format(seed, table.concat(used, ",")))
      c:release(w, true)
    end
  end
end

-- Ready can overtake the first placement event, including at startup when
-- there was never a local pick. A late replay must not strand a credit.
do
  local c, t = setup()
  c:pool("a", pool(3))
  for i = 1, 2 do assert(c:place(work(i), t) and c:release(work(i), true)) end
  assert(not c:release(work(3), true))
  for i = 1, 3 do
    c:restore(work(i), "a")
  end
  c:pool("a", pool(3, 1001, 2))
  for i = 4, 6 do assert(c:place(work(i), t)) end
  for i = 1, 3 do assert(not c:release(work(i), false)) end
  c:restore(work(1), "a")
  assert(c:release(work(1), false))
end

-- Immediate capacity beats the home cell. A backlog can consume all of a
-- pool's parks, but it and a previous destination are still fallbacks.
do
  local c, t = setup({host("a"), host("b"), host("c"), host("d", 2)})
  local a, b, other = pool(4), pool(3), pool(3)
  a.status.backlog, b.status.localImages = 100, nil
  c:pool("a", a); c:pool("b", b); c:pool("c", other); c:pool("d", pool(4))
  assert(c:place(work(1), t) == "d")
  assert(c:place(work(2), t) == "c")
  assert(c:place(work(3), t, "d") == "b")
  c:pool("b", b, true); c:pool("c", other, true)
  assert(c:place(work(4), t, "a") == "d")
  c:disconnect(2)
  assert(c:place(work(5), t) == "a" and c:place(work(6), t, "a") == "a")
end

-- Stripe the static tenant slices, including singleton rings. A shard can
-- still borrow every remaining slot after a disconnect.
do
  local hosts = {host("a"), host("b", 2), host("c"), host("d", 2)}
  for shard = 0, 1 do
    local c, t = setup(hosts, shard, 2)
    for i = 4, 1, -1 do c:pool(hosts[i].uid, pool(1)) end
    assert(c:place(work(1), t) == hosts[1+2*shard].uid)
    assert(c:place(work(2), t) == hosts[2+2*shard].uid)
    c:disconnect(2)
    assert(c:place(work(3), t) == hosts[3-2*shard].uid)
  end
  local c, t = setup({hosts[1], hosts[2], hosts[4]}, 1, 3)
  for _, uid in ipairs({"d", "a", "b"}) do c:pool(uid, pool(2)) end
  assert(c:place(work(1), t) == "b" and c:place(work(2), t, "a") == "d")
end

-- Compare a full drain to unsigned rendezvous ordering, including changes
-- of the first ready ring and the first nonempty remote cell.
do
  local hosts = {}
  for cell = 1, 12 do
    for i = 1, 16 do hosts[#hosts+1] = host(tostring(#hosts), cell, "ring" .. i) end
  end
  local c, t = setup(hosts)
  for _, h in ipairs(hosts) do c:pool(h.uid, pool(1)) end
  table.sort(hosts, function(a, b)
    if a.cell == b.cell then return math.ult(fnv1a(a.ring .. "p"), fnv1a(b.ring .. "p")) end
    if a.cell == 1 or b.cell == 1 then return a.cell == 1 end
    return math.ult(fnv1a(string.pack(">I8", a.cell) .. "p"), fnv1a(string.pack(">I8", b.cell) .. "p"))
  end)
  for i, h in ipairs(hosts) do assert(c:place(work(i), t) == h.uid) end
  assert(not c:place(work(0), t))
  for i = #hosts, 1, -1 do assert(c:release(work(i), false)) end
  for i, h in ipairs(hosts) do assert(c:place(work(i), t) == h.uid) end
end

-- Periodic expiry and lazy expiry both find the last live host immediately.
for _, periodic in ipairs({false, true}) do
  local hosts = {}
  for i = 1, 100 do hosts[i] = host(tostring(i)) end
  local c, t = setup(hosts)
  for _, h in ipairs(hosts) do c:pool(h.uid, pool(1, 980 + math.random(20))) end
  clock, wall = 15, 1015
  c:pool("55", pool(1))
  clock = 30
  if periodic then c:expire() end
  assert(c:place(work(1), t) == "55" and not c:place(work(2), t))
  c:expire()
  clock = 45
  c:expire()
  assert(c:release(work(1), false) and not c:place(work(2), t))
end

-- A destination's limit is shared across origins; the origin limit spans
-- cells. Releasing one offer should make the other tenant eligible again.
do
  local hosts = {host("a"), host("b", 2), host("c", 3)}
  local q = tenant("q", {hosts[1]})
  local c, t = setup(hosts, 0, 1, q)
  for _, h in ipairs(hosts) do c:pool(h.uid, pool(h.uid == "a" and 2000 or 1000)) end
  c:pool("a", pool(1, nil, nil, q))
  for i = 1, 512 do assert((assert(c:place(work(i), t)) == "a") == (i <= 256)) end
  assert(not c:place(work(513), t) and not c:place(work(1, "q"), q))
  assert(c:release(work(1), false) and c:place(work(1, "q"), q) == "a")
end

-- A partitioned cell can pin at most 480 credits if another cell exists.
for _, remote in ipairs({false, true}) do
  local hosts = {host("a", 1, "r1"), host("b", 1, "r2"), host("c", 1, "r3")}
  if remote then hosts[4] = host("d", 2) end
  local c, t = setup(hosts)
  for _, uid in ipairs({"a", "b", "c"}) do c:pool(uid, pool(1000)) end
  for i = 1, remote and 480 or 512 do assert(c:place(work(i), t)) end
  assert(not c:place(work(513), t))
  if remote then
    c:disconnect(1)
    c:pool("d", pool(1000))
    for i = 481, 512 do assert(c:place(work(i), t) == "d") end
    c:pool("a", pool(1000)); c:pool("b", pool(1000))
    assert(not c:place(work(513), t))
    assert(c:release(work(481), false) and c:place(work(481), t, "d") == "d")
    assert(c:release(work(1), false) and assert(c:place(work(513), t, "d")) ~= "d")
  end
end
print("capacity: ok")

if arg[1] ~= "--bench" then return end
collectgarbage("generational", 5)
local HOSTS, SPARSE, RUNS = 100000, 25000, 1000000
local seed = 0x5eed
local function random(n)
  seed = seed * 6364136223846793005 + 1
  return (seed >> 32) % n
end
local hosts, f = {}, {hosts={}, tenants={}}
for i = 0, HOSTS - 1 do
  local h = host("h" .. i, 1 + (i // 64) % 16, "r" .. i // 1024)
  hosts[i+1], f.hosts[h.uid] = h, h
end
f.tenants.wide = tenant("wide", hosts)
for i = 1, SPARSE do
  local start, slice = random(HOSTS), {}
  for j = 0, 3 do slice[j+1] = hosts[1 + (start + 307*j) % HOSTS] end
  f.tenants["t" .. i] = tenant("t" .. i, slice)
end
local slices = 0
for _, t in pairs(f.tenants) do
  for name in pairs(t.networks) do
    local ip = slices * 64
    t.networks[name] = ("10.%d.%d.%d/26"):format(ip >> 16, ip >> 8 & 255, ip & 255)
    slices = slices + 1
  end
end
assert(slices == HOSTS + 4*SPARSE)
collectgarbage("collect")
local start, base = os.clock(), collectgarbage("count")
local c = new_capacity(f, 0, 1, function() end)
print(("seed=0x5eed, %d hosts, %d sparse + 1 wide tenant, %d slices: build %.3fs"):format(
  HOSTS, SPARSE, slices, os.clock() - start))
start = os.clock()
local parks, available, offline = {}, 0, 0
for _, t in pairs(f.tenants) do
  for name, cidr in pairs(t.networks) do
    local uid = name:sub(6)
    local n = 16 + fnv1a(t.uid .. name) % 32
    local p = pool(n, wall, nil, t, cidr)
    p.metadata.uid, p.metadata.resourceVersion = t.uid .. name, "1"
    c:pool(uid, p)
    if t == f.tenants.wide then
      parks[uid], available = n, available + n
      if f.hosts[uid].cell == 1 then offline = offline + n end
    end
  end
end

local elapsed = os.clock() - start
collectgarbage("collect")
print(("publish including fixture creation %.3fs, picker %.1f MiB"):format(elapsed,
  (collectgarbage("count") - base) / 1024))
for _, label in ipairs({"sparse", "wide"}) do
  start = os.clock()
  for i = 1, RUNS do
    local w = work(i, label == "wide" and "wide" or "t" .. (1+random(SPARSE)))
    local t = f.tenants[w.origin]
    local dest = assert(c:place(w, t))
    assert(t.networks[f.hosts[dest].name])
    assert(c:release(w, false))
  end
  print(("%s: %d picks + releases, %.2f us/pair"):format(label, RUNS, (os.clock() - start)*1e6/RUNS))
end

-- Saturate the wide tenant without refreshing any pool. A disconnected
-- cell must withdraw exactly its own slots; a neighbour can still bind.
local function fill(first, last, cell_up)
  for i = first, last do
    local w = work(i, "wide")
    local d = assert(c:place(w, f.tenants.wide))
    assert((f.hosts[d].cell == 1) == cell_up and parks[d] > 0)
    parks[d] = parks[d] - 1
    assert(c:release(w, true))
  end
  assert(not c:place(work(last + 1, "wide"), f.tenants.wide))
end
start = os.clock()
c:disconnect(1, true)
fill(1, available - offline, false)
c:sync(1)
fill(available - offline + 1, available, true)
for _, n in pairs(parks) do assert(n == 0) end
for i = 1, SPARSE do
  local w = work(i, "t" .. i)
  assert(c:place(w, f.tenants[w.origin]) and c:release(w, true))
end
print(("%d wide placements (%d after reconnect), %d neighbours, %.2fs CPU"):format(
  available, offline, SPARSE, os.clock() - start))
