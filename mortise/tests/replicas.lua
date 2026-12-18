-- Run the fleet script against coalescing timers and conditional transactions.
-- Writes may be observed before their reply, after it or only on replay.
local dir = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
local BOX, CTRL, KA, STREAM = "sandboxes", "controllers", "keepalives", "tenonstreams"
local OWNER, TENANT, NAME = "mortise.tenon.io/controller", "mortise.tenon.io/tenant", "mortise.tenon.io/name"
local function metrics(n)
  return {ready = n, oldestReadyMs = 5000, busyShards = math.min(8, n), utilization = n > 0 and 1 or 0,
    throttled = false, running = true, error = ""}
end

do
  dofile(dir .. "lib/scale.lua")
  local hot, cold = metrics(100), metrics(0)
  local function round(s, at, count, limit, ...)
    local rows = {...}
    for _, r in ipairs(rows) do r.at = at end
    return scale(s, at, count, limit, rows)
  end
  for k, v in pairs({busyShards = 1, ready = 0, oldestReadyMs = 100, throttled = true,
      error = "retry", utilization = 0.4, running = false}) do
    local s, bad = nil, metrics(100)
    bad[k] = v
    for i = 0, 100, 10 do s = round(s, i, 1, 64, bad) end
    assert(s.want == 1, k)
  end
  local s = round(nil, 0, 1, 4, hot)
  assert(scale(s, 35, 1, 4, {hot}).want == 1) -- old sample
  assert(round(s, 60, 1, 4, hot).want == 1) -- gap
  for i = 10, 30, 10 do s = round(s, i, 1, 4, hot) end
  assert(s.want == 2)
  for i = 40, 80, 10 do s = round(s, i, 2, 4, hot, hot) end
  assert(s.want == 2) -- cooldown
  assert(round(s, 90, 2, 4, hot, hot).want == 4)
  s = round(s, 90, 2, 4, hot) -- an absent member resets the window
  for i = 100, 210, 10 do s = round(s, i, 2, 4, cold, cold) end
  assert(s.want == 2)
  assert(round(s, 220, 2, 4, cold, cold).want == 1)
  s = nil
  for at = 0, 120, 10 do
    cold.at = at
    s = scale(s, at, 4, 8, {cold, cold, cold, cold}, 3)
  end
  assert(s.want == 3)
end

local function key(r, o)
  return ((r == BOX or r == STREAM) and "default/" or "") .. o.metadata.name
end

local function start(limit, quota, projection)
  local clock, rv, queued, seq, db = 0, 0, {}, 0, {}
  local sandbox = {}
  local e = setmetatable({settings = {origin = "svc", image = "mortise", class = "small",
    maxReplicas = limit, tenantReplicas = quota}, writes = {}, errors = {}, reads = 0,
    monotonic = function() return clock end, now = function() return clock end, time = tonumber,
    plain_find = function(s, p) return s:find(p, 1, true) end}, {__index = _G})
  function e.log(_, _, err) e.errors[#e.errors + 1] = tostring(err) end
  function e.request_status(err)
    if type(err) == "table" then return err.code, err.reason end
  end
  if projection then
    -- Journal rows are values, restored in key order into a new Lua heap.
    local function copy(v)
      if type(v) ~= "table" then return v end
      local row = {}
      for k, field in pairs(v) do row[k] = copy(field) end
      return row
    end
    function e.persist(k, v) projection[k] = copy(v) end
    function e.resume()
      e.phase("disconnected")
      local keys = {}
      for k in pairs(projection) do keys[#keys + 1] = k end
      table.sort(keys)
      for _, k in ipairs(keys) do e.restore(k, copy(projection[k])) end
      e.phase("resume")
      e.phase("ready")
    end
  end
  function e.queue(k, delay)
    local at = clock + (delay or 0)
    if not queued[k] or queued[k].at > at then
      seq = seq + 1
      queued[k] = {at = at, seq = seq}
    end
  end
  function e.run(delta)
    clock = clock + (delta or 0)
    for _ = 1, 10000 do
      local first, order, n = nil, math.huge, 0
      for k, q in pairs(queued) do
        n = n + 1
        if q.at <= clock and q.seq < order then first, order = k, q.seq end
      end
      assert(n <= 33, "unbounded fleet queue")
      if not first then return end
      queued[first] = nil
      e.reconcile(first)
    end
    error("queue failed to quiesce")
  end
  local function rows(t, r)
    db[t] = db[t] or {}
    db[t][r] = db[t][r] or {}
    return db[t][r]
  end
  function e.get(t, r, k) return rows(t, r)[k] end
  function e.seed(t, r, o)
    rows(t, r)[key(r, o)] = o
    rv = math.max(rv, tonumber(o.metadata.resourceVersion))
  end
  function e.emit(t, r, o, deleted)
    e.changed(r, t == "svc" and 0 or 1, t, o, deleted)
  end
  function e.put(t, r, o, silent)
    rv = rv + 1
    o.metadata.resourceVersion = tostring(rv)
    o.metadata.uid = o.metadata.uid or "uid-" .. rv
    rows(t, r)[key(r, o)] = o
    if not silent then e.emit(t, r, o) end
    return o
  end
  function e.remove(t, r, k, silent)
    local o = assert(e.get(t, r, k))
    rows(t, r)[k] = nil
    if not silent then e.emit(t, r, {metadata = {name = o.metadata.name, namespace = o.metadata.namespace}}, true) end
  end
  function e.begin(t)
    local tx, conditions, writes = {}, {}, {}
    function tx:get(r, k)
      e.reads = e.reads + 1
      if e.read then e.read(t, r, k) end
      return e.get(t, r, k)
    end
    function tx:expect(r, k, version) conditions[k] = {r, version} end
    function tx:create(r, o)
      assert(r == BOX and t == "svc" and o.metadata.namespace == "default")
      writes[#writes + 1] = {r, key(r, o), o}
    end
    function tx:patch(r, k, patch)
      assert(t ~= "svc" and not patch.spec and (r == CTRL and patch.status or
        r == KA and patch.metadata.annotations["coordination.tenon.io/drain"]))
      writes[#writes + 1] = {r, k, patch}
    end
    function tx:delete(r, k)
      assert(r == BOX and t == "svc" or r == KA and t ~= "svc")
      assert(conditions[k], "unconditional delete")
      writes[#writes + 1] = {r, k}
    end
    function tx:commit()
      if e.before then e.before(t, writes[1]) end
      for k, condition in pairs(conditions) do
        local o = e.get(t, condition[1], k)
        if (o and o.metadata.resourceVersion or "0") ~= condition[2] then return false, 409 end
      end
      for _, w in ipairs(writes) do
        local r, k, v = table.unpack(w)
        e.writes[#e.writes + 1] = t .. ":" .. k
        if not v then e.remove(t, r, k)
        elseif r == KA then
          local old = e.get(t, r, k)
          old.metadata.annotations = v.metadata.annotations
          e.put(t, r, old)
        elseif r == CTRL then
          local old = e.get(t, r, k)
          e.put(t, r, {metadata = old.metadata, spec = old.spec, status = v.status})
        else
          assert(not e.get(t, r, k))
          e.put(t, r, v, e.lag)
        end
      end
      if e.lost and t == "svc" then e.lost = false; return false, 504 end
      return true
    end
    return tx
  end
  function e.controller(t, name, uid, scope, minimum)
    return e.put(t, CTRL, {metadata = {name = name, uid = uid, labels = {[TENANT] = "forged"}},
      spec = {script = "error('never run me')", watches = {{scope = scope}}, minReplicas = minimum,
        settings = {origin = "evil", image = "evil", tenantReplicas = 1000}}})
  end
  function e.box(t, i) return e.get("svc", BOX, "default/mr-" .. t .. "-" .. (i or 1)) end
  function e.bind(b, vm)
    sandbox[vm] = b.metadata.uid
    b.status = {phase = "Ready"}
    e.put("svc", BOX, b)
  end
  function e.beat(t, uid, vm, state, silent)
    local prefix = "mr-" .. uid .. "."
    if state then state.sandbox = sandbox[vm] end
    local old = e.get(t, KA, prefix .. vm)
    return e.put(t, KA, {metadata = {uid = "lease-" .. vm, name = prefix .. vm, annotations = old and old.metadata.annotations,
      labels = {[OWNER] = uid, [prefix .. "tenon.io/keepalive"] = state and "member" or "shard"}},
      spec = {holder = vm, state = state, renewTime = tostring(clock)}}, silent)
  end
  function e.phase(phase)
    for _, r in ipairs({CTRL, BOX, KA}) do
      for i = 0, 1 do e.lifecycle(r, i, phase) end
    end
  end
  assert(loadfile(dir .. "lib/scale.lua", "t", e))()
  assert(loadfile(dir .. "replicas.lua", "t", e))()
  e.init()
  e.phase("reset")
  return e
end

assert(not pcall(start, 0))
assert(not pcall(start, 64, 1000))
do
  local e = start(4, 3)
  e.controller("a", "batch", "batch", "shard", 4)
  e.phase("ready")
  e.run()
  assert(e.box("a", 3) and not e.box("a", 4))
  -- A burst reservation cannot starve a new controller or multiply a singleton.
  e.controller("a", "one", "one", "all", 4)
  for _ = 1, 3 do e.run(10) end
  assert(e.box("a", 3).metadata.labels[OWNER] == "one")
  assert(e.get("a", CTRL, "batch").status.desiredReplicas == 2)
  assert(e.get("a", CTRL, "one").status.desiredReplicas == 1)
end
do
  local rows = {}
  local e = start(2, 3, rows)
  e.controller("a", "one", "uid")
  e.phase("ready")
  e.run()
  assert(e.box("a"))
  local saved = rows[CTRL .. "/1/a/one"].row
  assert(not saved.spec and not saved.group and not saved.seen)
  local fresh = start(2, 3, rows)
  fresh.seed("a", CTRL, e.get("a", CTRL, "one"))
  fresh.seed("svc", BOX, e.box("a"))
  fresh.resume()
  fresh.reconcile("1") -- an interrupted worker, not a durable assignment
  fresh.run()
  assert(#fresh.writes == 0 and fresh.box("a"))
  fresh.remove("a", CTRL, "one") -- name-only tombstone after a handoff
  fresh.run()
  assert(not fresh.box("a") and not rows[CTRL .. "/1/a/one"] and not rows[BOX .. "/0/svc/mr-a-1"])
end
do
  -- The first warm guest was created just before handoff. Its delayed watch
  -- event must not bypass the retry timer or cause the slot to be spent twice.
  local rows = {}
  local e = start(3, 3, rows)
  e.controller("a", "batch", "x", "shard", 3)
  e.lag, e.lost = true, true
  e.phase("ready")
  e.run()
  local first = assert(e.box("a"))
  assert(#e.errors == 1 and rows["work/a/x"] == 10 and not e.box("a", 2))
  local fresh = start(3, 3, rows)
  fresh.seed("a", CTRL, e.get("a", CTRL, "batch"))
  fresh.seed("svc", BOX, first)
  fresh.resume()
  fresh.emit("svc", BOX, first)
  fresh.run(9)
  assert(#fresh.writes == 0)
  fresh.run(1)
  assert(fresh.box("a") == first and fresh.box("a", 2) and fresh.box("a", 3))
  assert(fresh.get("a", CTRL, "batch").status.desiredReplicas == 3)
  assert(not next(fresh.errors) and not rows["work/a/x"])
end
do
  local e = start(2, 3)
  e.controller("a", "one", "uid")
  e.controller("b", "two", "id", "all")
  e.emit("", CTRL, {metadata = {name = "platform", uid = "other"}})
  e.run(10)
  assert(#e.writes == 0)
  e.phase("ready")
  e.run()
  local b = assert(e.box("a"))
  assert(b.metadata.labels["mortise.tenon.io/guest"] == "true")
  assert(b.spec.image == "mortise" and b.spec.class == "small" and b.metadata.labels[TENANT] == "a"
    and b.metadata.labels[OWNER] == "uid" and b.metadata.annotations[NAME] == "one")
  assert(e.get("a", CTRL, "one").status.identity == "controller:uid")
  e.emit("evil", BOX, b, true)
  e.emit("svc", BOX, {metadata = {namespace = "other", name = b.metadata.name}}, true)
  e.bind(b, "vm")
  e.bind(e.box("b"), "vm2")
  e.beat("a", "uid", "old", metrics(100))
  e.beat("b", "uid", "vm", metrics(100))
  e.run()
  assert(e.get("a", CTRL, "one").status.readyReplicas == 0)
  for _ = 1, 10 do
    e.beat("a", "uid", "vm", metrics(100))
    e.beat("b", "id", "vm2", metrics(100))
    e.run(10)
  end
  assert(e.box("a", 2) and not e.box("a", 3) and not e.box("b", 2))
  assert(not e.get("a", KA, "mr-uid.old"))
  e.bind(e.box("a", 2), "second")
  local shard = e.beat("a", "uid", "shard.1")
  shard.spec.holder = "second"
  e.put("a", KA, shard)
  local drained = false
  for _ = 1, 30 do
    e.beat("a", "uid", "vm", metrics(0))
    e.beat("a", "uid", "second", metrics(0))
    e.beat("b", "id", "vm2", metrics(100))
    e.run(10)
    local lease = e.get("a", KA, "mr-uid.second")
    if not drained and lease and lease.metadata.annotations then
      assert(e.box("a", 2), "retired before checkpoint release")
      shard.spec.holder = "vm"
      e.put("a", KA, shard)
      e.run(10)
      assert(not e.box("a", 2), "did not retire after checkpoint release")
      drained = true
    end
  end
  assert(drained and e.box("a") == b and not e.box("a", 2))
  assert(e.get("a", CTRL, "one").status.phase == "Ready" and not next(e.errors))
  local writes = #e.writes
  for _ = 1, 500 do e.beat("a", "uid", "vm", metrics(0)) end
  e.run()
  assert(#e.writes == writes, "heartbeat status loop")
end

do
  -- A status conflict defers the decision record, preserving the original
  -- complete round. Neither an append rejection nor an exception stalls scaling.
  local e, history, reads = start(2), {}, 0
  e.array = function(t) return t end
  e.read = function(_, r) if r == STREAM then reads = reads + 1 end end
  function e.append(t, r, k, batch)
    assert(t == "" and r == STREAM and k == "default/mortise-scaling" and #batch.records == 1)
    assert(batch.uid == e.get(t, r, k).metadata.uid)
    local d = batch.records[1].headers
    assert(e.get("a", CTRL, "one").status.desiredReplicas == d.desiredReplicas)
    history[#history + 1] = d
    if #history == 2 then return nil, 503, "busy" end
    if #history == 3 then error("stream unavailable") end
    return {first = 1, last = 1}
  end
  e.put("", STREAM, {metadata = {namespace = "default", name = "mortise-scaling"}}, true)
  e.controller("a", "one", "x")
  e.phase("ready")
  e.run()
  assert(#history == 1 and history[1].reason == "initial" and history[1].desiredReplicas == 1)
  e.bind(e.box("a"), "vm")
  e.before = function(t, w)
    if t == "a" and w[3].status.desiredReplicas == 2 then
      e.before = nil
      e.put(t, CTRL, e.get(t, CTRL, "one"))
    end
  end
  for _ = 1, 5 do e.beat("a", "x", "vm", metrics(100)); e.run(10) end
  assert(#e.errors == 1 and reads == 1 and #history == 1 and not e.box("a", 2))
  e.put("", STREAM, {metadata = {namespace = "default", name = "mortise-scaling"}}, true)
  e.beat("a", "x", "vm", metrics(0))
  e.run(10)
  local d = assert(history[2])
  assert(d.tenantUID == "a" and d.controllerUID == "x" and d.timeMs == 50000 and d.reason == "pressure")
  assert(d.replicas == 1 and d.readyReplicas == 1 and d.previousReplicas == 1 and d.desiredReplicas == 2 and d.limit == 2)
  assert(d.agedReady == 64 and d.busyShards == 8 and d.utilization == 1 and d.windowSeconds == 30)
  e.bind(e.box("a", 2), "second")
  for _ = 1, 22 do
    e.beat("a", "x", "vm", metrics(0))
    e.beat("a", "x", "second", metrics(0))
    e.run(10)
  end
  assert(not e.box("a", 2) and #e.errors == 1 and #history == 3 and reads == 3)
  assert(history[3].reason == "idle" and history[3].desiredReplicas == 1 and history[3].windowSeconds == 120)
end

do
  -- Even if the chosen slot is empty, an unseen creation in another slot
  -- must prevent a second replica of a singleton.
  local e = start(1, 3)
  e.controller("a", "one", "x", "all")
  e.before = function(t, write)
    if t == "svc" then
      e.before = nil
      local o = write[3]
      e.put(t, BOX, {metadata = {name = "mr-a-2", namespace = "default", labels = o.metadata.labels,
        annotations = o.metadata.annotations}, spec = o.spec}, true)
    end
  end
  e.phase("ready")
  e.run()
  assert(#e.errors == 1 and e.box("a", 2) and not e.box("a"))
  e.emit("svc", BOX, e.box("a", 2))
  e.run(10)
  assert(not e.box("a"))
end

do
  -- The new Controller's floor takes precedence over an older sibling's
  -- second replica. Fresh guest errors are visible but don't cause VM churn.
  local e = start(2, 2)
  e.controller("a", "one", "x")
  e.phase("ready")
  e.run()
  local b = e.box("a")
  e.bind(b, "vm")
  for _ = 1, 5 do e.beat("a", "x", "vm", metrics(8)); e.run(10) end
  assert(e.box("a", 2))
  e.controller("a", "two", "y")
  local bad = metrics(20)
  bad.error, bad.running = "invalid script", false
  for _ = 1, 10 do e.beat("a", "x", "vm", bad); e.run(10) end
  assert(e.box("a") == b and e.box("a", 2).metadata.labels[OWNER] == "y")
  local s = e.get("a", CTRL, "one").status
  assert(s.phase == "Error" and s.message == bad.error and s.readyReplicas == 0 and s.desiredReplicas == 1)
  assert(not next(e.errors))
end

do
  -- A successful create whose reply and event are both lost still occupies
  -- the only slot. A different Controller can't spend the same credit.
  local e = start(1, 1)
  e.lag, e.lost = true, true
  e.controller("a", "one", "x")
  e.controller("a", "two", "y")
  e.phase("ready")
  e.run()
  local b = assert(e.box("a"))
  assert(#e.errors == 2 and not e.box("a", 2))
  e.lag = false
  e.lifecycle(BOX, 0, "disconnected")
  e.lifecycle(BOX, 0, "reset")
  e.emit("svc", BOX, b)
  e.run(60)
  assert(e.box("a") == b)
  e.lifecycle(BOX, 0, "ready")
  e.run()
  assert(e.get("a", CTRL, "two").status.message == "Tenant replica limit reached")
  e.beat("a", "x", "shard.0")
  e.remove("a", CTRL, "one")
  e.run(10)
  e.run(10)
  assert(e.box("a").metadata.labels[OWNER] == "y" and not e.get("a", KA, "mr-x.shard.0"))
end

do
  local e = start()
  e.controller("a", "one", "x")
  e.phase("ready")
  e.run()
  local b = e.box("a")
  e.bind(b, "vm")
  e.beat("a", "x", "shard.1")
  e.run()
  e.run(80)
  assert(e.box("a") == b)
  e.run(10)
  local replacement = e.box("a")
  assert(replacement ~= b and replacement.metadata.name == b.metadata.name)
  e.bind(replacement, "new")
  e.beat("a", "x", "new", metrics(0))
  e.run()
  e.run(30)
  local next_lease = e.beat("a", "x", "new", metrics(1), true)
  e.run(10)
  assert(e.box("a") == replacement, "renewal before watch delivery")
  e.emit("a", KA, next_lease)
  e.run()
  e.run(40)
  assert(e.box("a") ~= replacement and e.get("a", KA, "mr-x.shard.1"))
  assert(not next(e.errors))
end

do
  -- A partial replay can see a row deleted before the next complete scan.
  local e = start()
  local c = e.controller("a", "one", "x")
  e.phase("ready")
  e.run()
  e.lifecycle(CTRL, 1, "disconnected")
  e.lifecycle(CTRL, 1, "reset")
  e.emit("a", CTRL, c)
  e.remove("a", CTRL, "one", true)
  e.lifecycle(CTRL, 1, "disconnected")
  e.lifecycle(CTRL, 1, "reset")
  e.run(120)
  assert(e.box("a"))
  e.read = function() error("403 Forbidden: no rule") end
  e.lifecycle(CTRL, 1, "ready")
  e.run()
  assert(e.box("a"))
  e.read = function() error("403 Forbidden: unknown tenant") end
  e.run(10)
  assert(e.box("a") and #e.errors >= 2)
  e.read = function() error({code = 403, reason = "TenantGone"}) end
  e.run(60)
  assert(not e.box("a"))
end

do
  -- Controller replacement while crossing tenants; no work can be committed
  -- from the old incarnation. Exercise the worker cap on the same replay.
  local e = start()
  e.controller("a", "one", "x")
  for i = 1, 100 do e.controller("t" .. i, "name", "uid" .. i) end
  e.read = function(t, r)
    if t == "a" and r == CTRL then
      e.read = nil
      e.controller("a", "one", "y")
    end
  end
  e.phase("ready")
  e.run()
  assert(e.box("a").metadata.labels[OWNER] == "y" and not next(e.errors))
  for i = 1, 100 do assert(e.box("t" .. i)) end
end
