-- A handoff keeps its storage; only permanent removal evacuates slots.
function stripe_removing(h)
  local drain = h and (h.metadata.annotations or {})["compute.tenon.io/drain"]
  return type(drain) == "string" and drain:match("^azurevm/remove/.") ~= nil
end

-- The same ring, coverage and repair protocol runs in a single Tenon tenant
-- and across the fabric. Only the source of the placement observations differs.
function stripe_layout(s, get, inspect, discover, image_source)
  local st = s.status or {}
  local layout = st.striping or {}
  local slots, used, up, session = layout.slots or {}, {}, {}, {}
  local removing = {}
  local published = layout.phase == "Ready" or layout.phase == "Degraded" or layout.phase == "Unavailable"
  local function ready(h)
    local status = h and h.status or {}
    return status.ready and (status.storage or {}).striping and not h.metadata.deletionTimestamp
  end
  local function observe(node, h)
    up[node] = ready(h) or false
    removing[node] = stripe_removing(h)
    if up[node] then session[node] = h.status.session end
  end
  local function online(node)
    if not node then return false end
    if up[node] == nil then observe(node, get("hosts", node)) end
    return up[node]
  end
  -- A second healthy pool on the same host cannot vouch for this device.
  local function space(node, pools)
    local uid = ((st.hosts or {})[node] or {}).shardPool
    local free
    for _, p in ipairs(pools) do
      local ps = p.status or {}
      if (not uid or uid == p.metadata.uid) and ps.phase == "Ready" and not p.metadata.deletionTimestamp then
        free = math.max(free or 0, ps.freeMiB or 0)
      end
    end
    return free
  end
  local capacity = {}
  local function validate(nodes, count)
    inspect(nodes, count, function(node, h, pools)
      observe(node, h)
      capacity[node] = space(node, pools)
    end)
  end
  local change, stored = {}, {}
  -- The fabric compares the plan with the original read. Detach the ring
  -- only on the first change and replace (never edit) individual slots.
  local function replace(i, slot)
    if not change.slots then
      slots = table.move(slots, 1, #slots, 1, {})
      change.slots = slots
    end
    slots[i] = slot
  end
  local function renew(i, node)
    change.generation = (change.generation or layout.generation) + 1
    replace(i, {node = node, generation = change.generation, session = session[node]})
  end
  local nodes = {}
  for i, slot in ipairs(slots) do nodes[i] = slot.node end
  validate(nodes, #slots)
  local valid = #slots >= 3 and st.origin == layout.source and st.origin ~= nil
  for i, slot in ipairs(slots) do
    local node = slot.node
    local e = (st.hosts or {})[node] or {}
    if used[node] then valid = false end
    used[node] = true
    if not up[node] or e.phase == "Failed" or not capacity[node] then
      if not slot.offline then
        local offline = {}
        for k, v in pairs(slot) do offline[k] = v end
        offline.offline = true
        replace(i, offline)
      end
    elseif slot.offline or slot.session ~= session[node] then
      -- Even the first observed session may follow a missed replacement.
      renew(i, node)
    else
      if e.shardPool and e.shard == slot.generation and
          (e.phase == "Stored" or e.phase == "Ready" or e.phase == "Hydrating" or e.phase == "Copying") then
        stored[i] = true
      end
    end
  end
  -- Each primary has exactly one mirror, including the last-to-first pair.
  local complete, covered = valid, valid
  for i = 1, #slots do
    if not stored[i] then
      complete = false
      if not stored[i % #slots + 1] then covered = false end
    end
  end
  change.phase = complete and "Ready" or not published and "Distributing" or
    covered and "Degraded" or "Unavailable"
  -- Host readiness alone doesn't mean this Snapshot's seed survived.
  -- The source can be outside the ring for a Volume capture.
  local seeded = not published and valid and online(st.origin) and
    ((st.hosts or {})[st.origin] or {}).phase ~= "Failed"
  local missing
  for i, slot in ipairs(slots) do
    -- Don't evict a returning mirror while its neighbour is half rebuilt.
    local mirrors = published and stored[(i-2) % #slots + 1] and stored[i % #slots + 1]
    if mirrors or (seeded and slot.node ~= st.origin) then
      -- Repair failures first. A live departing owner can still be the
      -- only source for a neighbour; keep serving until a spare is bound.
      if slot.offline then missing = i; break end
      if removing[slot.node] then missing = missing or i end
    end
  end
  local labels, pin = {}, nil
  local volumeUID = "compute.tenon.io/volume-uid"
  local function assign(node)
    local label = "hosts.compute.tenon.io/" .. node
    if (s.metadata.labels or {})[label] ~= "true" then
      labels[label] = "true"
      change.automatic = change.automatic or {}
      change.automatic[node] = true
    end
  end
  if #slots == 0 or missing then
    local candidates, free = {}, {}
    discover(function(h)
      local node = key(h)
      local e = (st.hosts or {})[node] or {}
      return ready(h) and not stripe_removing(h) and not used[node] and e.phase ~= "Failed"
    end, function(node, pools)
      free[node] = space(node, pools) or 0
      if free[node] > 0 then candidates[#candidates + 1] = node end
    end)
    local function eligible(node)
      return up[node] and not removing[node] and (capacity[node] or 0) > 0
    end
    table.sort(candidates, function(a, b)
      if free[a] == free[b] then return a < b end
      return free[a] > free[b]
    end)
    if #slots == 0 then
      local width = s.spec.striping.width or #candidates
      local source = image_source or candidates[1]
      if s.spec.volume then
        local v = get("volumes", s.metadata.namespace .. "/" .. s.spec.volume)
        local uid = st.volumeSource and st.volumeSource.uid or (s.metadata.annotations or {})[volumeUID]
        if v and uid and uid ~= v.metadata.uid then v = nil end
        source = st.volumeSource and st.volumeSource.node or v and (v.metadata.labels or {})["compute.tenon.io/node"]
        -- Bind the UID in the transaction that reads the Volume, even
        -- if we still need more hosts before assigning the first slots.
        if source and not st.volumeSource then pin = {node = source, uid = v.metadata.uid} end
        -- Preserve both mirrors when only free-space ordering changed.
        -- This is a placement hint; blip verifies each local chunk.
        local name = v and source and (v.spec or {}).snapshot
        local parent = name and get("snapshots", s.metadata.namespace .. "/" .. name)
        if parent and parent.metadata.uid == (v.status or {}).snapshotUID then
          local old = ((parent.status or {}).striping or {}).slots or {}
          if not s.spec.striping.width and #old >= 3 then width = math.min(#old, #candidates) end
          if #old == width and #candidates >= width then
            local order, seen = {}, {}
            for i, slot in ipairs(old) do
              if (free[slot.node] or 0) > 0 and not seen[slot.node] then
                order[i], seen[slot.node] = slot.node, true
              end
            end
            local nextHost = 1
            for i = 1, width do
              if not order[i] then
                while seen[candidates[nextHost]] do nextHost = nextHost + 1 end
                order[i] = candidates[nextHost]
                nextHost = nextHost + 1
              end
            end
            candidates = order
          end
        end
      end
      local place = width >= 3 and #candidates >= width and source ~= nil
      if place then
        validate(candidates, width)
        place = online(source)
      end
      if place then
        for i = 1, width do
          if not eligible(candidates[i]) then place = false; break end
        end
      end
      if not place then
        change.phase = "Pending"
      else
        change.source, change.generation = source, 1
        assign(source)
        for i = 1, width do
          local node = candidates[i]
          replace(i, {node = node, generation = 1, session = session[node]})
          assign(node)
        end
      end
    elseif candidates[1] then
      validate(candidates, 1)
      if eligible(candidates[1]) then
        renew(missing, candidates[1])
        assign(candidates[1])
        -- Coverage above counted the old owner, not its replacement.
        if complete then change.phase = published and "Degraded" or "Distributing" end
      end
    end
  end
  local meta = next(labels) and {labels = labels} or {}
  if pin then meta.annotations = {[volumeUID] = pin.uid} end
  return {metadata = next(meta) and meta, status = {striping = change, volumeSource = pin}}
end
