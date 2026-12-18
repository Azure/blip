-- Each shard checkpoints queued inputs, reverse routes and inventory.
-- The handoff validates watched versions before making them authoritative.
local BOX, PLACEMENT = "sandboxes", "sandboxplacements"
local CLAIM, POOL = "virtualmachineclaims", "virtualmachinepools"
local LIMIT = 16384
local fabric, capacity, shard, count, workers, parallel
local cells, lanes, tickets = {}, {}, {}
local idle, assigned, turns, inputs = {}, {}, {}, {}
local active, deferred, sleepers, serial, cell_count = 0, 0, 0, 0, 0
local dispatching
local waiting, arrivals, departures = 0, 0, 0
local save = persist or function() end

local function cell(n)
  if not cells[n] then
    cells[n] = {active = 0, running = 0, parked = {}, intake = {}, claims = {},
      sandboxes = {}, sandboxplacements = {}, replay = {}, routes = {}, phases = {}}
    cell_count = cell_count + 1
  end
  return cells[n]
end

-- Intrusive FIFOs. A ticket is either in intake, runnable, asleep or running;
-- a lane has at most one turn, including when parked behind a cell limit.
local function append(q, item)
  if q.tail then q.tail.next = item else q.head = item end
  q.tail = item
end

local function pop(q)
  local item = q.head
  q.head, item.next = item.next, nil
  if not q.head then q.tail = nil end
  return item
end

local function kick()
  if turns.head and #idle > 0 and not dispatching then
    dispatching = true
    queue("dispatch")
  end
end

local function turn(lane)
  if lane.head and not lane.queued and lane.running < parallel then
    lane.queued = true
    append(turns, lane)
    kick()
  end
end

-- Capacity is awarded in original ticket order, even after a failed wake
-- doubles the oldest waiter's backoff. Keep independent indexed heaps for
-- tenants waiting for credit and destinations waiting for an RPC slot.
local function pending(t, h)
  local i = t.index
  if h then
    t.heap = h
    i = #h + 1
  elseif i then
    h, t.heap, t.index = t.heap, nil, nil
    t = table.remove(h)
    if i > #h then return end
  else
    return
  end
  while i > 1 and h[i//2].order > t.order do
    local p = h[i//2]
    h[i], p.index, i = p, i, i//2
  end
  while h[2*i] do
    local j = 2*i
    if h[j+1] and h[j+1].order < h[j].order then j = j+1 end
    if h[j].order >= t.order then break end
    h[i], h[j].index, i = h[j], i, j
  end
  h[i], t.index = t, i
end

local function runnable(t)
  pending(t)
  if t.due then sleepers = sleepers - 1; save(t.work.id, true) end
  t.due = nil
  append(t.lane, t)
  turn(t.lane)
end

-- changed() cannot block its stream. At saturation keep one deduplicated
-- hint per key, rotate the blocked inputs, and reserve the last active slot
-- for another origin cell. Deferred tickets never need readmission on wake.
local function admit()
  local blocked
  while inputs.head and active < LIMIT and inputs.head ~= blocked do
    local c = pop(inputs)
    if cell_count == 1 or c.active < LIMIT - 1 then
      local t = pop(c.intake)
      active, c.active = active + 1, c.active + 1
      t.lane.size = t.lane.size + 1
      runnable(t)
    else
      blocked = blocked or c
    end
    if c.intake.head then append(inputs, c) end
  end
end

local function intake(t)
  local c = t.cell
  if not c.intake.head then append(inputs, c) end
  append(c.intake, t)
  admit()
end

local function push(w, deadline)
  local t = tickets[w.id]
  if not t then
    local lane = lanes[w.origin] or {running = 0, size = 0, pending = {}}
    lanes[w.origin] = lane
    serial = serial + 1
    t = {work = w, cell = cells[w.cell], lane = lane, order = serial}
    tickets[w.id] = t
    if deadline and deadline > now() then
      local delay = math.max(0, math.min(30, deadline - now()))
      t.shed, t.due = true, monotonic() + delay
      queue(w.id, delay)
      return
    end
    save(w.id, true)
    intake(t)
  elseif t.running then
    t.dirty = true
  elseif t.due then
    if t.shed then
      t.shed, t.due = nil, nil
      save(w.id, true)
      intake(t)
    else
      runnable(t)
    end
  end
end

local function wake(origin, slots)
  local lane = lanes[origin]
  if not lane then return end
  for _ = 1, slots do
    local waiter = lane.pending[1]
    if not waiter then break end
    runnable(waiter)
  end
end

local function dispatch()
  local limit = cell_count > 1 and math.max(1, workers - 1) or workers
  while #idle > 0 and turns.head do
    local lane = pop(turns)
    local c = lane.head.cell
    if c.running >= limit then
      append(c.parked, lane)
    else
      local t, k = pop(lane), table.remove(idle)
      c.running, lane.running = c.running + 1, lane.running + 1
      lane.queued, t.running, assigned[k] = nil, true, t
      turn(lane)
      queue(k)
    end
  end
  dispatching = false
end

-- Only the handoff can register a reverse route, before its first destination
-- read. A claim (even a deletion stub) can wake it but cannot supply an origin.
local function forget(w)
  local routes = cells[w.cell].routes
  local r = routes[w.id]
  if r then
    r.claims[r.key], routes[w.id] = nil, nil
    save("route:" .. w.id, nil)
  end
end

function track_claim(w, dest, name, n, fresh)
  forget(w)
  local claims, k = cell(n).claims, dest .. "/" .. name
  if claims[k] then return end
  local r = {claims = claims, key = k, work = w, ready = not fresh}
  claims[k], cells[w.cell].routes[w.id] = r, r
  save("route:" .. w.id, {cell = n, key = k})
end

local function backoff(old, floor)
  return math.min(6.4, math.max(floor, (old or 0) * 2))
end

local function finish(k, t, step)
  local w, lane, c = t.work, t.lane, t.cell
  local busy = w.busy
  w.busy = nil
  assigned[k], idle[#idle + 1], t.running = nil, k, nil
  c.running, lane.running = c.running - 1, lane.running - 1
  -- Restore parked turns before an immediate retry or an in-flight change.
  while c.parked.head do append(turns, pop(c.parked)) end
  turn(lane)
  if step == "watch" or step == "ready" or step == "idle" then
    -- A collision must not let a second attempt sleep without a route.
    if not c.routes[w.id] then step = step == "watch" and "wait" or "watch" end
  else
    forget(w)
  end
  if step == "ready" or step == "recycled" then wake(w.origin, 1) end
  if not t.deferred and deferred < LIMIT and (step == "pending" or step == "watch") then
    t.deferred, deferred = true, deferred + 1
    active, c.active = active - 1, c.active - 1
  end
  local done = step == "done" or step == "ready" or step == "idle"
  -- Let a tenant's only ticket retry a brief race without a full repair,
  -- but not so many of them that a burst of stalled tenants fills every slot.
  local room = active < LIMIT//2 or (lane.size == 1 and sleepers < LIMIT//4
    and (step == "wait" or step == "conflict"))
  local delay
  if t.dirty or step == "now" or step == "recycled" then
    t.dirty, t.capacity_delay, t.retry = nil, nil, nil
    runnable(t)
  elseif done or (not t.deferred and not room) then
    lane.size = lane.size - 1
    if t.deferred then deferred = deferred - 1
    else active, c.active = active - 1, c.active - 1 end
    if done then
      tickets[w.id] = nil
      save(w.id, nil)
    else
      -- Mortise cannot request a relist. Keep the exact UID to repair a shed
      -- retry, even if both origin objects disappear before that timer fires.
      t.shed, delay = true, 30
    end
  elseif step == "watch" then
    t.capacity_delay, t.retry, delay = nil, nil, 30
  elseif step == "pending" then
    t.retry, t.capacity_delay = nil, backoff(t.capacity_delay, 0.2)
    delay = t.capacity_delay
    pending(t, lane.pending)
  else
    if busy and step == "wait" then pending(t, busy) end
    t.retry = backoff(t.retry, step == "conflict" and 0.025 or 0.2)
    delay = t.retry
  end
  if delay then
    if not t.shed then sleepers = sleepers + 1 end
    t.due = monotonic() + delay
    save(w.id, now() + delay)
    queue(w.id, delay)
  end
  admit()
  kick()
end

function init()
  local s = settings or {}
  shard, count, workers = s.shard or 0, s.count or 1, s.workers or 16
  assert(math.type(shard) == "integer" and math.type(count) == "integer" and shard >= 0
    and shard < count and math.type(workers) == "integer" and workers >= 1 and workers <= 1024,
    "scheduler requires a shard in 0..count and 1..1024 workers")
  parallel = math.min(16, (workers + 1)//2)
  for i = workers, 1, -1 do idle[#idle + 1] = "worker:" .. i end
  fabric = load_fabric()
  for _, host in pairs(fabric.hosts) do cell(host.cell) end
  capacity = new_capacity(fabric, shard, count, wake, function(heap) runnable(heap[1]) end)
  queue("expire", 1)
  return fabric.generation
end

function reconcile(k)
  if k == "dispatch" then return dispatch() end
  if k == "expire" then
    capacity:expire()
    if scheduler_sample then
      local g = {active = active, deferred = deferred, sleepers = sleepers,
        running = workers - #idle, workers = workers, shards = count, waiting = waiting,
        arrivals = arrivals, departures = departures, synced = cell_count > 0 and 1 or 0}
      if shard == 0 then capacity:inventory(g) end
      local phases = {}
      for n, c in pairs(cells) do
        if c.live then phases[n] = c.phases end
        if not c.live or not c.pool_live then g.synced = 0 end
      end
      scheduler_sample(g, phases)
    end
    queue(k, 1)
    return
  end
  local t = assigned[k]
  if t then
    -- An ambiguous commit must retry the same origin, retaining its credit.
    local started, initial = monotonic(), t.work.initial ~= nil
    local ok, step = pcall(place, t.work, fabric, capacity)
    local elapsed = monotonic() - started
    if elapsed >= 8 then
      -- A suspended scoped RPC cannot be cancelled by another Lua callback.
      -- Keep the ticket serialized until it returns, then reread the origin.
      step = "wait"
    elseif not ok and request_status and request_status(step) == 409 then
      -- Reads raise a typed request error; commits return a queue action.
      step = "conflict"
    elseif not ok then
      log(t.work.uid .. ": " .. tostring(step))
      step = "wait"
    end
    if step == "conflict" and initial then
      -- place consumed the optimistic input. Repair it with a read now;
      -- repeated contention takes the normal conflict backoff.
      step = "now"
    end
    if scheduler_event then scheduler_event("attempt", elapsed, step) end
    finish(k, t, step)
  else
    -- A change can preempt a timer and start another retry before the old
    -- timer fires. Mortise coalesces to the earliest deadline for this key.
    t = tickets[k]
    if t and t.due then
      local left = t.due - monotonic()
      if left > 0 then queue(k, left) else push(t.work) end
    end
  end
end

local function owns(origin, uid)
  if count == 1 then return true end
  -- fnv1a returns an i64. Take the remainder of the unsigned bit pattern.
  local h = fnv1a(origin .. "\0" .. uid)
  local half = (h >> 1) % count
  local twice = half >= count - half and half - (count - half) or 2 * half
  return (twice + (h & 1)) % count == shard
end

local function claim_changed(c, dest, obj, deleted)
  if c.replay[CLAIM] then return end
  local m = obj.metadata
  local r = c.claims[dest .. "/" .. m.name]
  if not r then return end
  local phase, was_ready = type(obj.status) == "table" and obj.status.phase, r.ready
  r.ready = phase == "Ready"
  -- The bind can precede Ready by the entire disk attach. Use it only as
  -- a capacity hint on an established route; handoff validates the attempt.
  if (phase == "Pending" or r.ready) and not deleted and (m.deletionTimestamp or "") == ""
      and (m.annotations or {})["compute.tenon.io/sandbox-attempt"] == m.name then
    capacity:observe(r.work, dest, obj)
  end
  if deleted or was_ready or r.ready or phase == "Failed" or phase == "Releasing"
      or (m.deletionTimestamp or "") ~= "" then push(r.work) end
end

local known = {Pending=true, Offered=true, Ready=true, Failed=true, Closing=true, Unknown=true}
local function phase(c, row, next, blocked)
  -- Count distinct UIDs, not attempts, watch retries, or requests awaiting a save.
  if row.waiting then waiting = waiting - 1 end
  row.waiting = blocked or nil
  if row.waiting then waiting = waiting + 1 end
  if row.phase == next then return end
  if row.phase then c.phases[row.phase] = c.phases[row.phase] - 1 end
  if next then c.phases[next] = (c.phases[next] or 0) + 1 end
  row.phase = next
end

-- The live token is unique to a continuous stream. A gap invalidates every clock in O(1).
local function observe(c, row, obj, deleting)
  local st = type(obj.status) == "table" and obj.status or {}
  local p = st.phase or "Pending"
  if not known[p] then p = "Unknown" end
  if c.live then
    local at = monotonic()
    if not row.phase and not deleting and p == "Pending" then
      row.start, row.token = at, c.live
      arrivals = arrivals + 1
      scheduler_event("requested")
    end
    if p == "Failed" and row.phase ~= p then
      scheduler_event("failed", 0, type(st.reason) == "string" and st.reason or nil)
    end
    if row.start and row.token == c.live then
      local elapsed = at - row.start
      if not row.allocated and (p == "Offered" or p == "Ready") then
        scheduler_event("allocation", elapsed); row.allocated = true
      end
      if not row.userspace and st.userspace == true then
        scheduler_event("userspace", elapsed); row.userspace = true
      end
      if type(st.control) == "table" and st.control.ready == true then
        scheduler_event("acp", elapsed); row.start = nil
      elseif p == "Failed" or deleting or p == "Closing" then
        scheduler_event("incomplete"); row.start = nil
      end
    end
    if (deleting or p == "Closing") and not row.closing then
      row.start, row.closing, row.token = nil, at, c.live
    end
  end
  phase(c, row, p, not deleting and p == "Pending" and st.reason == "WaitingForCapacity")
end

local function removed(resource, old)
  if resource == BOX and scheduler_event then
    local c = cell(old.work.cell)
    if c.live then departures = departures + 1 end
    phase(c, old, nil)
    if c.live and old.token == c.live then
      if old.closing then scheduler_event("shutdown", monotonic() - old.closing) end
      if old.start then scheduler_event("incomplete") end
    end
  end
  old.work.initial = nil
  save(resource .. ":" .. old.work.cell .. "/" .. old.work.origin .. "/" .. old.work.key, nil)
  if resource == PLACEMENT then capacity:release(old.work, false) end
  push(old.work)
end

local function work(c, n, origin, slot, ns, name, uid)
  local box, placement = c[BOX][slot], c[PLACEMENT][slot]
  if box and box.work.uid == uid then return box.work end
  if placement and placement.work.uid == uid then return placement.work end
  local id = "retry:" .. n .. "/" .. slot .. "/" .. uid
  local prior = tickets[id] or c.routes[id]
  return prior and prior.work or {origin = origin, name = name, uid = uid, namespace = ns,
    key = ns .. "/" .. name, cell = n, id = id}
end

local function origin_changed(c, n, resource, origin, obj, deleted)
  local m, k = obj.metadata, key(obj)
  local slot = origin .. "/" .. k
  local index = c[resource]
  local old, replay = index[slot], c.replay[resource]
  local spec = type(obj.spec) == "table" and obj.spec or {}
  local offer = spec.offer
  local uid = m.uid
  if resource == PLACEMENT then uid = type(offer) == "table" and offer.sandbox end
  local sibling = c[resource == BOX and PLACEMENT or BOX][slot]
  if type(uid) ~= "string" or uid == "" then
    -- A placement UID is not the Sandbox UID. A delete stub may have neither.
    if not deleted then return end
    if old then
      if m.uid and m.uid ~= "" and old.uid and old.uid ~= m.uid then return end
      index[slot] = nil
      removed(resource, old)
    elseif sibling then
      push(sibling.work)
    end
    return
  end
  if old and old.work.uid ~= uid then
    -- A replacement can be on a different shard. Repair the previous UID
    -- even when this shard is not responsible for the replacement.
    if not deleted then index[slot] = nil; removed(resource, old) end
    old = nil
  end
  if not owns(origin, uid) then return end
  local w = work(c, n, origin, slot, m.namespace, m.name, uid)
  w.initial = nil
  if deleted then
    if old then index[slot] = nil; removed(resource, old); return end
    if resource == PLACEMENT then capacity:release(w, false) end
    push(w)
    return
  end
  local row = old or {work = w}
  index[slot], row.seen, row.uid = row, replay, m.uid
  local deleting = (m.deletionTimestamp or "") ~= ""
  if resource == BOX then
    local previous, blocked = row.phase, row.waiting
    if scheduler_event then observe(c, row, obj, deleting) end
    if not old or previous ~= row.phase or blocked ~= row.waiting then
      save(resource .. ":" .. n .. "/" .. slot, row.phase and {uid = uid, phase = row.phase, waiting = row.waiting} or uid)
    end
  end
  if resource == PLACEMENT then
    if c.missing then c.missing[w.id] = nil end
    if spec.phase == "Offered" then
      -- Only charge an offer belonging to this origin and pool. The
      -- checkpoint is fenced by the fabric generation, so it needs just
      -- the validated destination, not another copy of both identities.
      local dest = offer.origin == origin and offer.pool == fabric.tenants[origin].pool
        and offer.destination or nil
      if row.attempt ~= offer.attempt or row.dest ~= dest then
        if row.attempt then capacity:release(w, false) end
        row.attempt, row.dest = offer.attempt, dest
        if dest then capacity:restore(w, dest) end
      end
    elseif spec.phase == "Closed" then
      row.attempt, row.dest = nil, nil
      capacity:release(w, false)
    end
    save(resource .. ":" .. n .. "/" .. slot, {sandbox = uid, uid = m.uid, attempt = row.attempt, dest = row.dest})
    -- A live offer is driven by the Sandbox ticket. Replays must also
    -- recover orphans whose Sandbox disappeared during a gap.
    if spec.phase == "Offered" and not replay and not deleting and (tickets[w.id] or c.routes[w.id]) then return end
  elseif not old and not sibling and not replay and not deleting and active < LIMIT - 1
      and not m.finalizers and not obj.status and m.resourceVersion and m.resourceVersion ~= "0"
      and (not spec.image or spec.image == fabric.tenants[origin].image) and spec.class == fabric.tenants[origin].class
      and not spec.init and not spec.save and (not spec.disks or active < LIMIT//16) then
    -- A request can have 16 disks. Leave wide requests on the read path
    -- under pressure and never retain annotations or an init script.
    -- Replays, updates and retries use reads. The offer CAS checks this
    -- exact Sandbox version, placement absence and every source version.
    w.initial = {metadata = {uid = uid, resourceVersion = m.resourceVersion},
      spec = {image = spec.image, class = spec.class, snapshot = spec.snapshot, disks = spec.disks}}
  elseif old and not replay and not deleting then
    -- The request is create-only. Ignore our own status publications.
    for _, f in ipairs(m.finalizers or {}) do
      if f == "compute.tenon.io/sandbox" then return end
    end
  end
  push(w)
end

local function split(path, delimiter)
  local i = assert(plain_find(path, delimiter or "/"))
  return path:sub(1, i - 1), path:sub(i + 1)
end

-- Mortise restores compact rows in key order. A worker number or dispatch
-- token is not work: the exact origin UID survives even after both watched
-- objects are gone. Never restore an optimistic first read or an RPC permit.
function restore(k, value)
  local kind, path = split(k, ":")
  if kind == "pool" then
    local dest, name = split(path)
    return capacity:load(dest, name, value)
  end
  if kind == "route" then path = path:sub(7) end -- retry:
  local n, rest = split(path)
  local origin, key = split(rest)
  local ns, name = split(key)
  local uid
  if kind == BOX then uid = type(value) == "table" and value.uid or value
  elseif kind == PLACEMENT then uid = value.sandbox
  else name, uid = split(name) end
  n = tonumber(n)
  local c, slot = cell(n), origin .. "/" .. ns .. "/" .. name
  local w = work(c, n, origin, slot, ns, name, uid)
  if kind == BOX then
    c[BOX][slot] = {work = w, uid = uid}
    if scheduler_event then phase(c, c[BOX][slot], type(value) == "table" and value.phase or "Unknown",
      type(value) == "table" and value.waiting) end
  elseif kind == PLACEMENT then
    local row = {work = w, uid = value.uid, attempt = value.attempt, dest = value.dest}
    c[PLACEMENT][slot] = row
    if row.attempt and row.dest and tickets[w.id] then capacity:restore(w, row.dest) end
  elseif kind == "route" then
    local dest, claim = split(value.key)
    -- Conservatively wake a restored route on its first claim change.
    track_claim(w, dest, claim, value.cell, false)
  elseif kind == "retry" then
    push(w, type(value) == "number" and value)
  end
end

function changed(resource, n, tenant, obj, deleted)
  local m = obj.metadata
  if not m or not m.name or not m.namespace or m.namespace == "" then return end
  local c = cell(n)
  if resource == POOL or resource == CLAIM then
    local host = fabric.hosts[tenant]
    if not host or host.cell ~= n or m.namespace ~= "default" then return end
    if resource == CLAIM then
      claim_changed(c, tenant, obj, deleted)
    else
      capacity:pool(tenant, obj, deleted)
    end
  elseif (resource == BOX or resource == PLACEMENT) and fabric.tenants[tenant] then
    origin_changed(c, n, resource, tenant, obj, deleted)
  end
end

function lifecycle(resource, n, phase)
  local c = cell(n)
  if resource == BOX then c.live = phase == "ready" and {} or nil end
  if resource == POOL then c.pool_live = phase == "ready" end
  if phase ~= "ready" then
    -- A new token invalidates even a partial replay that disconnected before
    -- the closing bookmark. Retain the previous UID index until then.
    c.replay[resource] = phase == "reset" and {} or nil
    if resource == POOL then
      if phase == "reset" then capacity:reset(n)
      elseif phase == "disconnected" then capacity:disconnect(n, true) end
    elseif resource == PLACEMENT and phase == "reset" then
      -- A Ready claim can outlive both origin objects without this stream
      -- ever seeing the placement. Snapshot routes before consuming the replay.
      c.missing = {}
      for id, r in pairs(c.routes) do c.missing[id] = r.work end
    end
    return
  end
  local replay = c.replay[resource]
  c.replay[resource] = nil
  if resource == POOL then
    capacity:sync(n)
  elseif not replay then
    return -- resume delivered deltas, including tombstones, not a replacement set
  elseif resource == CLAIM then
    -- The gap could hide a deletion, including for a Ready claim with no ticket.
    for _, r in pairs(c.claims) do push(r.work) end
  elseif resource == PLACEMENT or resource == BOX then
    for slot, row in pairs(c[resource]) do
      if row.seen ~= replay then
        c[resource][slot] = nil
        removed(resource, row)
      end
    end
    if resource == PLACEMENT and c.missing then
      for _, w in pairs(c.missing) do push(w) end
      c.missing = nil
    elseif resource == BOX then
      -- A Sandbox may have vanished before this watch's first complete scan.
      for slot, p in pairs(c.sandboxplacements) do
        local box = c.sandboxes[slot]
        if not box or box.work.uid ~= p.work.uid then push(p.work) end
      end
    end
  end
end
