-- lua tests/scheduler.lua, from blip/. Drive the actual capacity picker and
-- scheduler with Mortise-style coalescing timers and suspendable handoffs.
local dir = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
local BOX, PLACEMENT = "sandboxes", "sandboxplacements"
local CLAIM, POOL = "virtualmachineclaims", "virtualmachinepools"
local function fnv1a(s)
  local h = 0xcbf29ce484222325
  for i = 1, #s do h = (h ~ s:byte(i)) * 0x100000001b3 end
  return h
end

local function object(name, uid)
  return {metadata = {namespace = "default", name = name, uid = uid}}
end

local function placement(name, uid, attempt, phase)
  local p = object(name, "placement-id")
  p.spec = {phase = phase or "Offered", offer = {origin = "a", sandbox = uid, destination = "west",
    attempt = attempt or 1, pool = "pool-a", class = "small", image = "linux",
    disks = {{name = "root", snapshot = "linux"}}}}
  return p
end

local function pool(slots)
  local p = object("pool-a", "pool-id")
  p.spec = {sandboxTenantUID = "a", sandboxImage = "linux", sandboxClass = "small",
    network = {cidr = "10.0.0.0/24"}}
  p.status = {healthy = true, parked = slots, backlog = 0, heartbeat = 100}
  return p
end

local function start(settings, single, projection)
  local f = {generation = "active", hosts = {}, tenants = {}}
  f.hosts.west = {uid = "west", name = "west", cell = 1, ring = "local"}
  if not single then f.hosts.east = {uid = "east", name = "east", cell = 2, ring = "local"} end
  for _, id in ipairs({"a", "b", "c"}) do
    f.tenants[id] = {uid = id, pool = "pool-" .. id, class = "small", image = "linux",
      networks = {west = "10.0.0.0/24"}}
  end
  if not single then f.tenants.a.networks.east = "10.0.0.0/24" end
  local time, seq, queued, running, calls = 0, 0, {}, {}, {}
  local e = setmetatable({settings = settings, fnv1a = fnv1a, errors = {}, fabric = f,
    monotonic = function() return time end, now = function() return 100 + time end,
    load_fabric = function() return f end,
    key = function(o) return o.metadata.namespace .. "/" .. o.metadata.name end,
  }, {__index = _G})
  function e.log(msg) e.errors[#e.errors + 1] = msg end
  if projection then
    function e.persist(k, v) projection[k] = v end
    function e.plain_find(s, p) return s:find(p, 1, true) end
  end
  function e.queue(k, delay)
    local at = time + (delay or 0)
    if not queued[k] or at < queued[k].at then
      seq = seq + 1
      queued[k] = {at = at, order = seq}
    end
  end
  local function resume(co, ...)
    local ok, uid = coroutine.resume(co, ...)
    assert(ok, uid)
    if coroutine.status(co) ~= "dead" then
      assert(not running[uid], "concurrent work for " .. uid)
      running[uid] = co
    end
  end
  function e.finish(uid, step)
    local co = assert(running[uid], uid)
    running[uid] = nil
    resume(co, step)
  end
  function e.run(delta)
    time = time + (delta or 0)
    for _ = 1, 100000 do
      local nextkey, first
      for k, row in pairs(queued) do
        if row.at <= time and (not first or row.at < first.at
            or row.at == first.at and row.order < first.order) then
          nextkey, first = k, row
        end
      end
      if not first then
        local out = table.concat(calls, ",")
        calls = {}
        return out
      end
      queued[nextkey] = nil
      resume(coroutine.create(e.reconcile), nextkey)
    end
    error("queue did not quiesce")
  end
  function e.box(uid, origin, n, name)
    e.changed(BOX, n or 1, origin or "a", object(name or uid, uid), false)
  end
  function e.claim(name, phase, deleted, dest, n)
    local obj = object(name)
    obj.status = {phase = phase}
    e.changed(CLAIM, n or 1, dest or "west", obj, deleted or false)
  end
  function e.place(work, fabric, cap)
    assert(fabric == f and cap == e.cap and work.key == work.namespace .. "/" .. work.name)
    calls[#calls + 1] = work.uid
    e.last = work
    if e.step then return e.step(work) end
    return "done"
  end
  assert(loadfile(dir .. "lib/capacity.lua", "t", e))()
  local new = e.new_capacity
  function e.new_capacity(fabric, shard, count, wake, available)
    e.cap, e.wake = new(fabric, shard, count, wake, available), wake
    return e.cap
  end
  assert(loadfile(dir .. "scheduler.lua", "t", e))()
  assert(e.init() == f.generation)
  return e
end

assert(not pcall(start, {workers = 0}))
assert(not pcall(start, {shard = 2, count = 2}))
do
  local e, events = start({workers=4}, true), {}
  function e.scheduler_event(event, seconds)
    if event == "attempt" then return end
    assert(events[event] == nil, "duplicate " .. event)
    events[event] = seconds or true
  end
  local phases
  function e.scheduler_sample(_, cells) phases = cells[1] end
  e.lifecycle(BOX, 1, "reset")
  e.box("existing")
  e.lifecycle(BOX, 1, "ready")
  assert(not events.requested)
  e.box("new")
  local o = object("new", "new")
  e.run(0.025)
  o.status = {phase="Offered"}
  e.changed(BOX, 1, "a", o, false)
  e.run(0.25)
  o.status = {phase="Ready", userspace=true, control={ready=true}}
  e.changed(BOX, 1, "a", o, false)
  e.changed(BOX, 1, "a", o, false)
  e.run(1)
  assert(events.requested and events.allocation == 0.025 and events.acp == 0.275 and events.userspace == events.acp)
  assert(phases.Ready == 1 and phases.Offered == 0 and phases.Pending == 1)
  events = {}
  e.box("gap")
  e.lifecycle(BOX, 1, "disconnected")
  e.lifecycle(BOX, 1, "ready")
  o.metadata = object("gap", "gap").metadata
  e.changed(BOX, 1, "a", o, false)
  assert(events.requested and not events.allocation and not events.acp)
end
do
  -- Transfer idle routes, exact deleted UIDs, pending work and pool expiry.
  -- A resume has no replacement set: unchanged Sandboxes must not run again.
  local rows = {}
  local e = start({workers=4}, true, rows)
  e.changed(POOL, 1, "west", pool(1), false)
  e.step = function(w)
    if w.uid == "ready" then e.track_claim(w, "west", "live", 1, false); return "ready" end
    if w.uid == "delayed" then return "wait" end
    if w.uid == "running" then return coroutine.yield(w.uid) end
    return "done"
  end
  e.box("ready"); e.box("quiet"); e.box("running")
  e.changed(BOX, 1, "a", object("gone", "delayed"), true)
  assert(e.run() == "ready,quiet,running,delayed")
  local next = start({workers=4}, true, rows)
  next.lifecycle(POOL, 1, "disconnected")
  local keys = {}
  for k in pairs(rows) do keys[#keys+1] = k end
  table.sort(keys)
  for _, k in ipairs(keys) do next.restore(k, rows[k]) end
  local function pick() return next.cap:place({origin="a",uid="probe",cell=1}, next.fabric.tenants.a) end
  assert(not pick())
  for _, r in ipairs({BOX, PLACEMENT, POOL, CLAIM}) do
    next.lifecycle(r, 1, "resume"); next.lifecycle(r, 1, "ready")
  end
  assert(pick() == "west")
  assert(next.run() == "running")
  assert(next.run(0.19) == "" and next.run(0.02) == "delayed")
  next.claim("live", nil, true)
  assert(next.run() == "ready")
  next.changed(BOX, 1, "a", object("quiet"), true)
  assert(next.run() == "quiet")
  next.lifecycle(BOX, 1, "reset"); next.lifecycle(BOX, 1, "ready")
  local repaired = next.run()
  assert(repaired == "ready,running" or repaired == "running,ready")
end
do
  -- Only the owner caches the first clean create. A deletion, replacement,
  -- placement or reconnect racing dispatch forces an authoritative read.
  local e = start({shard = 2, count = 3})
  local box = object("name", "a")
  box.metadata.resourceVersion, box.metadata.annotations = "37", {note = "large"}
  box.spec = {image = "linux", class = "small"}
  e.changed(BOX, 1, "a", box, false)
  assert(e.run() == "a" and e.last.initial.metadata.resourceVersion == "37")
  assert(not e.last.initial.metadata.annotations)
  e.changed(BOX, 1, "a", box, true)
  assert(e.run() == "a" and not e.last.initial)
  box.spec.image, box.spec.snapshot = nil, "tools"
  box.spec.disks = {{name = "work", snapshot = "repo", mode = "ReadOnly"}, {name = "scratch", sizeGiB = 2}}
  e.changed(BOX, 1, "a", box, false)
  assert(e.run() == "a" and e.last.initial.spec.snapshot == "tools")
  local disks = e.last.initial.spec.disks
  assert(disks[1].snapshot == "repo" and disks[1].mode == "ReadOnly" and disks[2].sizeGiB == 2)
  e.changed(BOX, 1, "a", box, true)
  e.run()
  box.spec.init = "echo starting"
  e.changed(BOX, 1, "a", box, false)
  assert(e.run() == "a" and not e.last.initial)
  e.changed(BOX, 1, "a", box, true)
  e.run()
  box.spec.init = nil
  e.changed(BOX, 1, "a", box, false)
  e.box("new", "a", 1, "name")
  assert(e.run() == "a" and not e.last.initial)
  e.lifecycle(BOX, 1, "reset")
  e.changed(BOX, 1, "a", box, false)
  e.lifecycle(BOX, 1, "ready")
  assert(e.run() == "a" and not e.last.initial)
  e.changed(BOX, 1, "a", box, true)
  e.run()
  e.changed(BOX, 1, "a", box, false)
  e.changed(PLACEMENT, 1, "a", placement("name", "a"), false)
  assert(e.run() == "a" and not e.last.initial)
end

do
  -- A conflicting watched input gets one immediate read, then normal backoff.
  local e = start()
  local box = object("restore", "r")
  box.metadata.resourceVersion, box.spec = "38", {snapshot = "tools", class = "small"}
  e.changed(BOX, 1, "a", box, false)
  e.step = function(w) w.initial = nil; return "conflict" end
  assert(e.run() == "r,r")
  e.step = nil
  assert(e.run(0.024) == "" and e.run(0.002) == "r" and not next(e.errors))
end

do
  -- Use the real handoff for the two warm commits. Only an origin CAS
  -- conflict refunds the last park before the authoritative reread.
  local function warm(fail, code)
    local e = start({workers = 1}, true)
    assert(loadfile(dir .. "lib/naming.lua", "t", e))()
    assert(loadfile(dir .. "lib/handoff.lua", "t", e))()
    local steps, commits, conditions, creates = {}, {}, {}, {}
    local probe = {origin = "a", uid = "probe", cell = 1}
    local reread
    function e.sha256() return ("1"):rep(64) end
    function e.scheduler_event(event, _, step)
      if event == "attempt" then steps[#steps + 1] = step end
    end
    function e.begin(tenant)
      local tx = {}
      function tx:expect(r, k, rv)
        assert(not conditions[r])
        conditions[r] = rv
      end
      function tx:reads(box, placement)
        assert(tenant == "a" and box[1] == BOX and placement[1] == PLACEMENT and not reread)
        reread = true
        local free = e.cap:place(probe, e.fabric.tenants.a)
        assert((free == "west") == (fail == "a" and code == 409))
        if free then e.cap:release(probe, false) end
        return nil, nil -- both names gone on repair
      end
      function tx:create(r, obj) creates[r] = obj end
      function tx:patch(r, k, patch) assert(r == BOX and patch.status.phase == "Offered") end
      function tx:commit()
        if reread then return true end
        commits[#commits + 1] = tenant
        if tenant == "a" then
          assert(conditions[POOL] == "25" and conditions[BOX] == "38" and conditions[PLACEMENT] == "0")
          assert(creates[PLACEMENT].spec.offer.destination == "west" and not creates[CLAIM])
        else
          assert(conditions.sandboxattempts == "0" and conditions[CLAIM] == "0")
          assert(creates.sandboxattempts.metadata.name == creates[CLAIM].metadata.name)
        end
        if tenant == fail then return false, code end
        return true
      end
      return tx
    end
    local p, box = pool(1), object("box", "id")
    p.metadata.resourceVersion = "25"
    box.metadata.resourceVersion, box.spec = "38", {image = "linux", class = "small"}
    e.changed(POOL, 1, "west", p, false)
    e.changed(BOX, 1, "a", box, false)
    e.run()
    assert(table.concat(commits, ",") == (fail == "a" and "a" or "a,west"))
    if not fail then
      assert(table.concat(steps) == "watch" and not reread and not next(e.errors))
    elseif code == 409 then
      assert(table.concat(steps, ",") == "now,done" and reread and not next(e.errors))
    else
      assert(table.concat(steps) == "wait" and not reread and #e.errors == 1)
      e.run(0.199)
      assert(not reread)
      e.run(0.002)
      assert(reread and steps[2] == "done" and #e.errors == 1)
    end
  end
  warm()
  warm("a", 409)
  warm("west", 409)
  warm("a", "409") -- even the same rendered error is not proof of a conflict
  warm("a", 504)
  warm("west", 504)
end

do
  -- Pending with a VM is a bind, not a Ready notification. Inventory may
  -- report it long before disk attach completes. Charge the park only once.
  local e = start()
  local function pick(w, sources) return e.cap:place(w, e.fabric.tenants.a, nil, sources) end
  e.changed(POOL, 2, "east", pool(2), false)
  e.step = function(w)
    assert(pick(w) == "east")
    e.track_claim(w, "east", "live", 2, true)
    return "watch"
  end
  e.box("reader")
  assert(e.run() == "reader")
  local claim = object("live", "claim-id")
  claim.metadata.annotations = {["compute.tenon.io/sandbox-attempt"] = "live"}
  claim.spec = {pool = "pool-a", disks = {{snapshot = "root"}, {snapshot = "repo"}}}
  claim.status = {phase = "Pending", node = "east", virtualMachine = "bound"}
  for _ = 1, 2 do e.changed(CLAIM, 2, "east", claim, false) end
  assert(e.run() == "")
  local p = pool(1)
  p.status.claimed = 1
  e.changed(POOL, 2, "east", p, false)
  local probe = {origin = "a", uid = "probe", cell = 1}
  assert(pick(probe) == "east" and e.cap:release(probe, false))
  e.step = function(w) assert(e.cap:release(w, true)); return "ready" end
  claim.status.phase = "Ready"
  e.changed(CLAIM, 2, "east", claim, false)
  assert(e.run() == "reader" and not next(e.errors))
  -- The recent reader beats an equally free home host for the same inputs
  -- only. One TTL later a heartbeat refreshes capacity but not disk warmth.
  local disks = {root = "gone", repo = "gone"}
  e.changed(POOL, 1, "west", pool(1), false)
  assert(pick(probe, disks) == "east" and e.cap:release(probe, false))
  assert(pick(probe, {other = "gone"}) == "west" and e.cap:release(probe, false))
  assert(e.run(31) == "")
  p.status.heartbeat = 131
  e.changed(POOL, 1, "west", p, false)
  e.changed(POOL, 2, "east", p, false)
  assert(pick(probe, disks) == "west")
end

do
  -- A delivery completing should wake exactly the oldest waiter on this
  -- destination, without spending a pool credit or waiting for retry.
  local e = start({workers = 4})
  assert(e.cap:acquire("west") and e.cap:acquire("east"))
  e.step = function(w)
    if not e.cap:acquire("west", w) then return "wait" end
    return "done"
  end
  e.box("a"); e.box("b")
  assert(e.run() == "a,b")
  e.cap:finish("east")
  assert(e.run() == "")
  e.cap:finish("west")
  assert(e.run() == "a")
  e.cap:finish("west")
  assert(e.run() == "b" and e.run(1) == "" and not next(e.errors))
end
do
  -- The signed FNV value of a\0a is negative; u64 % 3 is 2, i64 % 3 is 1.
  local e = start({shard = 2, count = 3})
  e.box("a", "unknown")
  e.box("b")
  e.box("a", "a", 1, "box")
  e.box("a", "a", 1, "box")
  assert(e.run() == "a" and e.last.key == "default/box")
  e.box("new", "a", 1, "box") -- name reuse on another shard
  assert(e.run() == "a" and not next(e.errors))
end

do
  local e = start({workers = 4})
  e.step = function(w) return coroutine.yield(w.uid) end
  for i = 1, 4 do e.box("a" .. i); e.box("b" .. i, "b") end
  assert(e.run() == "a1,b1,a2") -- one worker left for a different cell
  e.box("c1", "c", 2)
  e.box("a1"); e.box("a1")
  assert(e.run() == "c1")
  e.finish("a1", "done")
  assert(e.run() == "b2") -- parked b before requeued a
  e.step = nil
  for _, id in ipairs({"a2", "b1", "b2", "c1"}) do e.finish(id, "done") end
  assert(e.run() == "a3,b3,a4,b4,a1")
  assert(not next(e.errors))

  e = start({workers = 4}, true)
  e.step = function(w) return coroutine.yield(w.uid) end
  for i = 1, 4 do e.box("a" .. i); e.box("b" .. i, "b") end
  assert(e.run() == "a1,b1,a2,b2") -- all workers available in a single cell
end

do
  local e = start({workers = 1})
  e.step = function(w)
    e.track_claim(w, "west", "claim", 1, true)
    return coroutine.yield(w.uid)
  end
  e.box("a")
  assert(e.run() == "a")
  e.claim("claim", "Ready") -- races the Open reply
  e.claim("claim", "Ready")
  assert(e.run() == "")
  e.finish("a", "watch")
  e.step = function(w)
    e.track_claim(w, "west", "claim", 1, false)
    return "idle"
  end
  assert(e.run() == "a")
  e.claim("claim", "Ready", false, "east", 2)
  e.claim("other", "Ready")
  e.lifecycle(CLAIM, 2, "reset"); e.lifecycle(CLAIM, 2, "ready")
  assert(e.run(31) == "") -- Ready routes outlive tickets; no polling
  e.claim("claim", "Pending")
  assert(e.run() == "a") -- regression
  e.lifecycle(CLAIM, 1, "disconnected")
  e.lifecycle(CLAIM, 1, "reset")
  assert(e.run() == "")
  e.lifecycle(CLAIM, 1, "ready") -- a missing delete
  assert(e.run() == "a")
  -- The placement could even have appeared and vanished entirely in a gap.
  e.lifecycle(PLACEMENT, 1, "reset")
  e.lifecycle(PLACEMENT, 1, "ready")
  assert(e.run() == "a")
  e.step = nil
  e.claim("claim", nil, true)
  assert(e.run() == "a")
  e.claim("claim", "Failed")
  assert(e.run() == "" and not next(e.errors))
end

do
  local e = start({workers = 1})
  e.step = function(w)
    e.track_claim(w, "west", "collision", 1, true)
    return "watch"
  end
  e.box("first"); e.box("second")
  assert(e.run() == "first,second")
  e.claim("collision", "Pending") -- no wake on ordinary binding progress
  assert(e.run(0.199) == "")
  e.step = nil
  assert(e.run(0.002) == "second") -- no route: keep a short retry
  assert(e.run(29.8) == "first") -- slow watch repair
end

do
  -- No earned credit can bypass tenant rotation or be spent on a watch.
  local e = start({workers = 1})
  e.step = function(w)
    if w.uid == "watch" then e.track_claim(w, "west", "busy", 1, true); return "watch" end
    return "pending"
  end
  e.box("watch"); e.box("old"); e.box("new"); e.box("last")
  assert(e.run() == "watch,old,new,last")
  e.wake("a", 1)
  assert(e.run() == "old")
  e.box("other", "b"); e.wake("a", 1)
  assert(e.run() == "other,old") -- oldest ticket, not earliest deadline
  e.step = function(w)
    if w.uid == "watch" then return "ready" end
    if w.uid == "old" then e.step = nil; return "recycled" end
    return "done"
  end
  e.claim("busy", "Ready")
  assert(e.run() == "watch,old,new,old")
  e.step = function() return "idle" end
  e.claim("busy", "Ready")
  assert(e.run() == "watch") -- no second wake for a replayed Ready claim
  e.step = nil
  e.changed(POOL, 1, "west", pool(1), false)
  assert(e.run() == "last")
  assert(e.run(0.21) == "other" and not next(e.errors))
end

do
  local e = start({workers = 1})
  e.step = function() return "pending" end
  e.box("old")
  for _ = 1, 6 do assert(e.run() == "old"); e.wake("a", 1) end
  e.step = function() return "conflict" end
  assert(e.run() == "old")
  for _, ms in ipairs({25, 50, 100, 200, 400, 800, 1600, 3200, 6400, 6400}) do
    assert(e.run((ms - 1)/1000) == "")
    assert(e.run(0.0011) == "old")
  end
  assert(not next(e.errors))
  local read_error = {}
  function e.request_status(err) if err == read_error then return 409 end end
  e.step = function() error(read_error) end
  e.box("read", "b")
  assert(e.run() == "read" and e.run(0.024) == "" and not next(e.errors))
  e.step = nil
  assert(e.run(0.002) == "read")
  e.step = function() error("lost reply for request 409") end
  e.box("next", "b")
  assert(e.run() == "next" and #e.errors == 1)
  e.step = nil
  assert(e.run(0.199) == "" and e.run(0.002) == "next")
  e.changed(BOX, 1, "a", object("old"), true)
  assert(e.run() == "old" and e.run(10) == "") -- deletion preempts backoff
end

do
  -- Never run two handoffs for one UID, even if a commit outlives the
  -- deadline. A late reply causes one authoritative reread, not a new offer.
  local e = start({workers = 2})
  e.step = function(w) return coroutine.yield(w.uid) end
  e.box("late")
  assert(e.run() == "late" and e.run(8.1) == "")
  e.finish("late", "done")
  e.step = nil
  assert(e.run(0.19) == "" and e.run(0.02) == "late")
end

do
  local e = start()
  local w = {origin = "a", uid = "new", cell = 1}
  local function pick() return e.cap:place(w, e.fabric.tenants.a) end
  e.lifecycle(POOL, 1, "reset")
  e.changed(POOL, 1, "west", pool(1), false)
  assert(not pick())
  e.lifecycle(POOL, 1, "disconnected")
  e.lifecycle(POOL, 1, "reset"); e.lifecycle(POOL, 1, "ready")
  e.changed(POOL, 2, "west", pool(1), false)
  assert(not pick()) -- neither a partial replay nor a host in the wrong cell
  e.lifecycle(POOL, 1, "reset")
  e.changed(POOL, 1, "west", pool(1), false)
  e.lifecycle(POOL, 1, "ready")
  assert(pick() == "west" and e.cap:release(w, false))
  e.lifecycle(PLACEMENT, 1, "reset")
  e.changed(PLACEMENT, 1, "a", placement("name", "orphan"), false)
  e.lifecycle(PLACEMENT, 1, "ready")
  assert(e.run() == "orphan" and not pick()) -- restore debit before admitting new work
  e.changed(BOX, 1, "a", object("name"), true)
  assert(e.run() == "orphan") -- stub with only the placement index available
  e.lifecycle(PLACEMENT, 1, "reset")
  e.changed(PLACEMENT, 1, "a", placement("name", "orphan"), false)
  e.lifecycle(PLACEMENT, 1, "disconnected")
  assert(e.run() == "orphan" and not pick())
  e.lifecycle(PLACEMENT, 1, "reset"); e.lifecycle(PLACEMENT, 1, "ready")
  assert(e.run() == "orphan" and pick() == "west" and e.cap:release(w, false))
  e.lifecycle(POOL, 1, "disconnected")
  assert(not pick())
end

do
  local e = start()
  local box = object("box", "one")
  box.metadata.finalizers = {"compute.tenon.io/sandbox"}
  e.changed(BOX, 1, "a", box, false)
  assert(e.run() == "one")
  e.changed(BOX, 1, "a", box, false)
  assert(e.run() == "") -- status-only write
  e.lifecycle(BOX, 1, "reset")
  e.changed(BOX, 1, "a", box, false)
  e.lifecycle(BOX, 1, "ready")
  assert(e.run() == "one")
  e.lifecycle(BOX, 1, "reset"); e.lifecycle(BOX, 1, "ready")
  assert(e.run() == "one") -- Sandbox missing after a gap
  e.changed(PLACEMENT, 1, "a", placement("box", "one", 3, "Closing"), false)
  assert(e.run() == "one")
  e.changed(PLACEMENT, 1, "a", object("box", "placement-id"), true)
  assert(e.run() == "one" and not next(e.errors))
end

do
  -- More than a full active queue from one stalled cell still leaves a slot
  -- and a worker. The retry shed under pressure repairs without another event.
  local e = start({workers = 2})
  e.step = function(w) return coroutine.yield(w.uid) end
  for i = 1, 16390 do e.box(tostring(i)) end
  assert(e.run() == "1")
  e.box("healthy", "b", 2)
  assert(e.run() == "healthy")
  e.finish("healthy", "done"); e.finish("1", "wait")
  e.step = nil
  local burst = e.run()
  assert(burst:match("^2,3,") and burst:match(",16390$"))
  assert(e.run(29.99) == "" and e.run(0.02) == "1" and not next(e.errors))
end
