local CONTROLLER, TENANT, NAME = "mortise.tenon.io/controller", "mortise.tenon.io/tenant", "mortise.tenon.io/name"
local BOX, CTRL, KA = "sandboxes", "controllers", "keepalives"
local STREAM, HISTORY = "tenonstreams", "default/mortise-scaling"
local DRAIN = "coordination.tenon.io/drain"
local origin = settings.origin
local maximum, quota = settings.maxReplicas or 64, settings.tenantReplicas or 64
local tenants, feeds, turns, idle, assigned = {}, {}, {}, {}, {}
local origin_cell, loading = nil, 0
local save = persist or function() end

local function text(s) return type(s) == "string" and s ~= "" end
local function uint(n) return math.type(n) == "integer" and n >= 0 end
local function live(o) return o and not text(o.metadata.deletionTimestamp) end

function init()
  assert(text(origin) and text(settings.image) and text(settings.class), "set origin, image and class")
  assert(uint(maximum) and maximum > 0 and maximum <= 64, "invalid maxReplicas")
  -- Each create checks the complete slot set in one Tenon transaction.
  assert(uint(quota) and quota > 0 and quota < 1000, "invalid tenantReplicas")
  for i = 1, 32 do idle[i] = tostring(i) end
  queue("tick", 10)
end

-- Only 32 runnable keys. Rotate tenants after one Controller, never running
-- two admissions for one tenant. Both FIFOs link the inventory itself.
local function enqueue(q, item)
  if q.tail then q.tail.next = item else q.head = item end
  q.tail = item
end

local function pop(q)
  local item = q.head
  q.head, item.next = item.next, nil
  if not q.head then q.tail = nil end
  return item
end

local function dispatch()
  while turns.head and #idle > 0 do
    local k = table.remove(idle)
    assigned[k] = pop(turns)
    queue(k)
  end
end

local function synced(t)
  -- Once a UID is located, an unrelated cell outage cannot stall its work.
  -- Until then wait for all known feeds; creates still condition every slot.
  if not origin_cell or not t.cell then return loading == 0 end
  return origin_cell[BOX].ready and t.cell[CTRL].ready and t.cell[KA].ready
end

local function turn(t)
  if t.head and not t.busy and synced(t) then
    t.busy = true
    enqueue(turns, t)
    dispatch()
  end
end

local function push(g)
  if not g.queued and not g.retry then
    enqueue(g.tenant, g)
    g.queued = true
    save(g.key, true)
  end
  turn(g.tenant)
end

local function group(tenant, uid)
  local t = tenants[tenant]
  if not t then
    t = {uid = tenant, groups = {}, slots = {}, count = 0, waiting = 0}
    tenants[tenant] = t
  end
  local g = t.groups[uid]
  if not g then
    g = {tenant = t, uid = uid, key = "work/" .. tenant .. "/" .. uid, boxes = {}, leases = {}}
    t.groups[uid] = g
  end
  return g
end

local function slot_name(t, i) return "mr-" .. t.uid .. "-" .. i end

local function remove(watch, row)
  local g = row.group
  local t = g.tenant
  if watch == CTRL then
    if not next(g.boxes) then t.waiting = t.waiting - 1 end
    g.controller, g.removed = nil, true
  elseif watch == KA then
    g.leases[row.name] = nil
  else
    t.slots[row.slot], g.boxes[row.slot], t.count = nil, nil, t.count - 1
    if g.controller and not next(g.boxes) then t.waiting = t.waiting + 1 end
  end
  push(g)
end

-- Retain only the metrics we understand, never the shard checkpoint, tenant
-- script, settings or arbitrary metadata. A replay isn't a new heartbeat.
local function report(state, at)
  if type(state) ~= "table" or not uint(state.ready)
      or type(state.oldestReadyMs) ~= "number" or state.oldestReadyMs < 0
      or not uint(state.busyShards) or state.busyShards > 64
      or type(state.utilization) ~= "number" or state.utilization < 0 or state.utilization > 1
      or type(state.throttled) ~= "boolean" or type(state.running) ~= "boolean"
      or type(state.error) ~= "string" then return end
  local err = #state.error <= 1024 and state.error or "Guest error (message too long)"
  return {at = at, ready = state.ready, oldestReadyMs = state.oldestReadyMs, busyShards = state.busyShards,
    utilization = state.utilization, throttled = state.throttled, running = state.running, error = err}
end

local function observe(watch, tenant, o, old)
  local m, s = o.metadata, type(o.spec) == "table" and o.spec or {}
  local labels = m.labels or {}
  local r = {uid = m.uid, name = m.name, rv = m.resourceVersion}
  if watch == CTRL then
    if not live(o) then return end
    local first = type(s.watches) == "table" and s.watches[1]
    r.limit = type(first) == "table" and first.scope == "all" and 1 or maximum
    r.minimum = uint(s.minReplicas) and math.max(1, s.minReplicas) or 1
    local status = type(o.status) == "table" and o.status or {}
    r.group = group(tenant, m.uid)
    r.status = {identity = status.identity, readyReplicas = status.readyReplicas,
      desiredReplicas = status.desiredReplicas, phase = status.phase, message = status.message}
  elseif watch == KA then
    local uid = labels[CONTROLLER]
    if not text(uid) or not live(o) then return end
    local prefix = "mr-" .. uid .. "."
    local role = labels[prefix .. "tenon.io/keepalive"]
    if role == "member" and text(s.holder) and m.name == prefix .. s.holder then
      local stamp = type(s.renewTime) == "string" and time(s.renewTime)
      r.holder, r.stamp = s.holder, stamp
      r.sandbox = type(s.state) == "table" and text(s.state.sandbox) and s.state.sandbox
      r.drain = (m.annotations or {})[DRAIN]
      if old and old.uid == m.uid then
        r.at = old.stamp == stamp and old.at or monotonic()
      else r.at = monotonic() - math.max(0, now() - (stamp or now())) end
      if stamp then r.report = report(s.state, r.at) end
    elseif role == "shard" then
      local i = tonumber(m.name:match("%.shard%.(%d+)$"))
      if not uint(i) or i >= 64 or m.name ~= prefix .. "shard." .. i then return end
      r.owner = s.holder
    else return end
    r.group = group(tenant, uid)
  else
    local uid, target, name = labels[CONTROLLER], labels[TENANT], (m.annotations or {})[NAME]
    local i = tonumber(m.name:match("%-(%d+)$"))
    if not text(uid) or not text(target) or not text(name) or not uint(i) or i == 0
        or m.name ~= "mr-" .. target .. "-" .. i then return end
    r.group, r.slot, r.owner = group(target, uid), i, name
    r.phase, r.deleting = type(o.status) == "table" and o.status.phase, not live(o)
    r.pinned = s.image == settings.image and s.class == settings.class
    if old and old.uid == r.uid and old.phase == r.phase then
      r.since = old.since
    else r.since = monotonic() end
  end
  return r
end

local function install(watch, cell, k, r, restoring)
  if watch == BOX then origin_cell = feeds[cell] end
  local f = feeds[cell][watch]
  local old = f.rows[k]
  if old and (not r or old.group ~= r.group) then remove(watch, old); old = nil end
  f.rows[k] = r
  if not r then return end
  r.seen = f.replay
  local g, t = r.group, r.group.tenant
  if watch ~= BOX then t.cell = feeds[cell] end
  if watch == CTRL then
    if not old and not next(g.boxes) then t.waiting = t.waiting + 1 end
    g.controller, g.removed, g.orphan = r, nil, nil
  elseif watch == KA then
    g.leases[r.name] = r
    if not r.holder and g.controller then return end
  else
    if g.controller and not next(g.boxes) then t.waiting = t.waiting - 1 end
    if not old then t.count = t.count + 1 end
    t.slots[r.slot], g.boxes[r.slot] = r, r
  end
  if not restoring then push(g) end
end

function changed(watch, cell, tenant, o, deleted)
  local m = o.metadata
  if not text(tenant) or watch == BOX and (tenant ~= origin or m.namespace ~= "default") then return end
  local k = tenant .. "/" .. m.name
  local old = feeds[cell][watch].rows[k]
  if old and deleted and text(m.uid) and old.uid ~= m.uid then return end
  local r
  if not deleted and text(m.uid) then r = observe(watch, tenant, o, old) end
  local id = watch .. "/" .. cell .. "/" .. k
  if r then
    -- Copy just the filtered row. Group links, replay tokens and local
    -- monotonic times cannot cross a handoff.
    local row = {}
    for field, v in pairs(r) do if field ~= "group" then row[field] = v end end
    if r.since then row.since = now() + r.since - monotonic() end
    save(id, {row = row, tenant = r.group.tenant.uid, controller = r.group.uid})
  elseif old then save(id, nil) end
  install(watch, cell, k, r)
end

function restore(key, value)
  local p = plain_find(key, "/")
  local watch, rest = key:sub(1, p - 1), key:sub(p + 1)
  p = plain_find(rest, "/")
  local scope, name = rest:sub(1, p - 1), rest:sub(p + 1)
  if watch == "work" then
    local g = group(scope, name)
    if type(value) == "number" and value > now() then g.retry = monotonic() + value - now()
    else push(g) end
    return
  end
  local r = value.row
  r.group = group(value.tenant, value.controller)
  if r.since then r.since = monotonic() - math.max(0, now() - r.since) end
  if r.holder then
    r.at = monotonic() - math.max(0, now() - (r.stamp or now()))
    if r.report then r.report.at = r.at end
  end
  install(watch, tonumber(scope), name, r, true)
end

-- Reset tokens distinguish even two incomplete replays. Membership changes
-- close the streams: the absent rows at the next bookmark include removed
-- tenants. No reconcile may carry an assumption across that gap.
function lifecycle(watch, cell, phase)
  if not feeds[cell] then
    feeds[cell] = {[CTRL] = {rows = {}}, [KA] = {rows = {}}, [BOX] = {rows = {}}}
    loading = loading + 3
  end
  local f = feeds[cell][watch]
  if phase ~= "ready" then
    if f.ready then loading = loading + 1 end
    f.ready, f.replay = nil, phase == "reset" and {} or nil
    return
  end
  if f.replay then
    for k, row in pairs(f.rows) do
      if row.seen ~= f.replay then
        remove(watch, row)
        f.rows[k] = nil
        save(watch .. "/" .. cell .. "/" .. k, nil)
      end
    end
  end
  f.ready, f.replay, loading = f.replay or {}, nil, loading - 1
  for _, t in pairs(tenants) do turn(t) end
end

local function commit(tx)
  local ok, code = tx:commit()
  if not ok then error("replica commit: " .. code) end
end

local function drop(tx, resource, k, row)
  tx:expect(resource, k, row.rv)
  tx:delete(resource, k)
end

-- Only the definitive revocation response is equivalent to absence. Other
-- failures (including RBAC or overload) must never destroy a live replica.
local function gone(tenant, b)
  local tx = begin(tenant)
  local ok, c = pcall(tx.get, tx, CTRL, b.owner)
  if ok then return not live(c) or c.metadata.uid ~= b.group.uid end
  if not request_status then error(c) end -- previous Mortise during a rolling update
  local code, reason = request_status(c)
  if code == 403 and reason == "TenantGone" then return true end
  error(c)
end

local function collect(g, orphan, at)
  local tx, n = nil, 0
  for name, r in pairs(g.leases) do
    -- Shard leases contain checkpoints for the next holder, not heartbeats.
    if orphan or r.holder and at - r.at >= 60 then
      tx = tx or begin(g.tenant.uid)
      drop(tx, KA, name, r)
      n = n + 1
      if n == 64 then break end
    end
  end
  if n > 0 then commit(tx) end
end

local function status(g, c, ready, want, message)
  local phase = message and "Error" or ready == want and "Ready" or "Pending"
  local update = {identity = "controller:" .. g.uid, readyReplicas = ready, desiredReplicas = want,
    phase = phase, message = message or ""}
  for k, v in pairs(update) do
    if c.status[k] ~= v then
      local tx = begin(g.tenant.uid)
      tx:expect(CTRL, c.name, c.rv)
      tx:patch(CTRL, c.name, {status = update})
      commit(tx)
      return c.status.desiredReplicas ~= want
    end
  end
end

local function record(decision)
  local stream = begin(""):get(STREAM, HISTORY)
  if live(stream) then
    append("", STREAM, HISTORY, {uid = stream.metadata.uid, records = array({{headers = decision}})})
  end
end

local function create(g, c)
  local t = g.tenant
  if t.count >= quota or next(g.boxes) and t.count + t.waiting >= quota then return end
  local tx, free = begin(origin)
  -- Slot names enforce the tenant quota. Conditioning *every* slot protects
  -- the per-controller limit even after a lost reply, handoff or delayed feed.
  for i = 1, quota do
    local b = t.slots[i]
    if not b and not free then free = i end
    tx:expect(BOX, "default/" .. slot_name(t, i), b and b.rv or "0")
  end
  tx:create(BOX, {apiVersion = "compute.tenon.io/v1alpha1", kind = "Sandbox",
    metadata = {namespace = "default", name = slot_name(t, free),
      labels = {[TENANT] = t.uid, [CONTROLLER] = g.uid, ["mortise.tenon.io/guest"] = "true"}, annotations = {[NAME] = c.name}},
    spec = {class = settings.class, image = settings.image}})
  commit(tx)
end

local function retire(b)
  local tx = begin(origin)
  drop(tx, BOX, "default/" .. b.name, b)
  commit(tx)
end

local function sync(g)
  local t, c = g.tenant, g.controller
  local boxes = origin_cell and origin_cell[BOX].ready
  local leases = t.cell and t.cell[KA].ready
  local function current()
    return synced(t) and c == g.controller and not g.queued and boxes == (origin_cell and origin_cell[BOX].ready)
      and leases == (t.cell and t.cell[KA].ready)
  end
  if not c then
    for _, b in pairs(g.boxes) do
      -- On cold start the service tenant's replay can precede the cell that
      -- owns the Controller. Confirm absence by name and UID before cleanup.
      if not b.deleting then
        if gone(t.uid, b) and current() then g.removed = true; retire(b) end
        return
      end
    end
    -- A new member can beat both other streams. Give an unknown group time
    -- to acquire its owner before sweeping a checkpoint on a cold start.
    g.orphan = g.orphan or monotonic()
    if not next(g.boxes) and (g.removed or monotonic() - g.orphan >= 60) then collect(g, true) end
    return
  end

  local reports, count, ready, victim, missing, last, draining, message = {}, 0, 0
  local at = monotonic()
  -- The guest reports the Sandbox UID from its signed assignment. Match it
  -- only inside its own protected Controller group, never across tenants.
  local members, held = {}, {}
  for _, r in pairs(g.leases) do
    if text(r.sandbox) then
      local old = members[r.sandbox]
      if not old or old.at < r.at then members[r.sandbox] = r end
    elseif text(r.owner) then held[r.owner] = true end
  end
  for i, b in pairs(g.boxes) do
    count = count + 1
    if not last or i > last.slot then last = b end
    if b.deleting then
      draining = true
    elseif i > quota or not b.pinned or b.owner ~= c.name then
      victim = b
    elseif b.phase == "Failed" then
      message = "Sandbox failed"
      if at - b.since >= 60 then victim = b end
    elseif b.phase == "Ready" then
      local r = members[b.uid]
      if r and at - r.at < 40 then
        local s = r.report
        if r.drain then victim = b end
        if s and s.running and not r.drain then ready = ready + 1 end
        if s then reports[#reports + 1] = s end
        if s and s.error ~= "" and (not message or s.error < message) then message = s.error end
      elseif r or at - b.since >= 90 then
        missing, message = b, "Missing replica heartbeat"
      end
    end
  end
  -- Reserve idle floors first. If a newly arrived Controller needs a slot,
  -- only the owner of the highest spare slot drains, one replica at a time.
  local spare = quota - t.count - t.waiting
  local limit = math.min(c.limit, math.max(1, count + math.max(0, spare)))
  if spare < 0 and count > 1 then
    local donor
    for i, b in pairs(t.slots) do
      if b.deleting or not b.group.controller then donor = nil; break end
      local first = next(b.group.boxes)
      if next(b.group.boxes, first) and (not donor or i > donor.slot) then donor = b end
    end
    if donor and donor.group == g then limit = math.min(limit, count - 1) end
  end
  if not g.scale or g.epoch ~= leases or g.box_epoch ~= boxes then
    local prior = c.status.identity == "controller:" .. g.uid and c.status.desiredReplicas
    g.scale = {want = uint(prior) and prior > 0 and prior or nil, cooldown = g.scale and g.scale.cooldown}
    g.epoch, g.box_epoch, g.decision = leases, boxes, nil
  end
  local previous, decision = g.scale.want
  g.scale, decision = scale(g.scale, at, count, limit, reports, c.minimum)
  local want = g.scale.want
  if replica_sample then
    local throttled, queued = 0, 0
    for _, r in ipairs(reports) do
      if r.throttled then throttled = throttled + 1 end
      queued = queued + r.ready
    end
    g.sample = {want, ready, throttled, queued}
  end
  -- Keep the deciding round across a status conflict. Only a committed change
  -- gets one best-effort append, independent of readiness and Sandbox churn.
  if previous ~= want then
    decision = decision or {reason = previous and "limit" or "initial"}
    decision.tenantUID, decision.controllerUID, decision.timeMs = t.uid, g.uid, math.floor(now() * 1000)
    decision.replicas, decision.readyReplicas, decision.limit = count, ready, limit
    decision.previousReplicas, decision.desiredReplicas = c.status.desiredReplicas or 0, want
    g.decision = decision
  end
  if count < want and t.count >= quota then message = "Tenant replica limit reached" end
  if status(g, c, ready, want, message) and g.decision then pcall(record, g.decision) end
  g.decision = nil
  if not current() then return end
  if not draining then
    if count < want and t.count < quota then
      local owner = begin(t.uid):get(CTRL, c.name)
      if current() and live(owner) and owner.metadata.uid == g.uid then return create(g, c) end
      return
    elseif victim or missing or count > want then
      local b = victim or missing or last
      local r = members[b.uid]
      if b == missing and r then
        local lease = begin(t.uid):get(KA, r.name)
        if live(lease) and r.rv ~= lease.metadata.resourceVersion then return end
      elseif r and held[r.holder] and count > 1 then
        -- A member stops acquiring shards and checkpoints its work before
        -- release. Never block a retirement indefinitely on a stuck guest.
        if not r.drain then
          local tx = begin(t.uid)
          tx:expect(KA, r.name, r.rv)
          tx:patch(KA, r.name, {metadata = {annotations = {[DRAIN] = tostring(now())}}})
          return commit(tx)
        end
        if now() - (tonumber(r.drain) or 0) < 40 then return end
      end
      if current() then return retire(b) end
    end
  end
  collect(g, false, at)
end

function reconcile(k)
  if k == "tick" then
    queue(k, 10)
    local at = monotonic()
    local total = {0, 0, 0, 0}
    for _, t in pairs(tenants) do
      for _, g in pairs(t.groups) do
        if g.sample and g.controller and synced(t) then
          for i, n in ipairs(g.sample) do total[i] = total[i] + n end
        end
        if g.retry and at >= g.retry then g.retry = nil end
        push(g)
      end
    end
    if replica_sample then replica_sample(total, loading == 0) end
    return
  end
  local t = assigned[k]
  if not t then return end -- a previous heap's worker, reassigned by group on restore
  assigned[k] = nil
  if not synced(t) then t.busy, idle[#idle + 1] = nil, k; dispatch(); return end
  local g = pop(t)
  g.queued = nil
  local ok, err = true
  if not g.retry then ok, err = pcall(sync, g) end
  if not ok then
    log(t.uid, g.uid, err)
    g.backoff = math.min(60, (g.backoff or 5) * 2)
    g.retry = monotonic() + g.backoff
  elseif not g.retry then g.backoff = nil end
  if not g.controller and not g.queued and not next(g.leases) and not next(g.boxes) then
    t.groups[g.uid] = nil
    if not next(t.groups) then tenants[t.uid] = nil end
    save(g.key, nil)
  elseif g.retry then
    save(g.key, now() + g.retry - monotonic())
  elseif not g.queued then
    save(g.key, nil)
  end
  t.busy, idle[#idle + 1] = nil, k
  turn(t)
  dispatch()
end
