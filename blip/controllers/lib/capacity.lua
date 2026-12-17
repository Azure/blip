-- Cell-local hints. A credit bounds speculative offers; only the destination's
-- pool transaction can actually allocate a VM.
function new_capacity(fabric, shard, count, wake, available)
  local TTL, ORIGIN, DESTINATION, CELL = 30, 512, 256, 480
  local tail = -2.0 * count -- two more rounds of offers across the shards
  -- Leave workers for other destinations during a partition. These permits
  -- bound concurrent deliveries, independently of the outstanding offer cap.
  local parallel = math.min(8, math.ceil((settings and settings.workers or 16) / 4))
  local capacity, origins, destinations, cells, expiry = {}, {}, {}, {}, {}
  -- Direct probes supplement the bounded heap sample on wide fabrics.
  -- Collisions and withdrawals are harmless: recheck the slice and name.
  local copies, readers = {}, {}
  local function copy_slot(name) return fnv1a(name) % 2048 end

  -- Each tenant has a heap of cells, each cell a heap of slices. Its best
  -- price is always at the root, even for a tenant spanning the whole fleet.
  -- A slice can also be in the expiry heap. Neither heap keeps old entries.
  local function before(a, b, key)
    return a[key] < b[key] or a[key] == b[key] and a.rank < b.rank
  end

  local function index(heap, v, priority)
    local key, slot = "priority", "slot"
    if heap == expiry then key, slot = "expires", "pos" end
    if v[key] == priority then return end
    local i = v[slot] or #heap + 1
    v[key] = priority
    if not priority then
      v[slot] = nil
      v = table.remove(heap)
      if i > #heap then return end
    end
    while i > 1 and before(v, heap[i >> 1], key) do
      local parent = heap[i >> 1]
      heap[i], parent[slot] = parent, i
      i = i >> 1
    end
    while heap[2*i] do
      local child = 2*i
      if heap[child+1] and before(heap[child+1], heap[child], key) then child = child+1 end
      if not before(heap[child], v, key) then break end
      heap[i], heap[child][slot] = heap[child], i
      i = child
    end
    heap[i], v[slot] = v, i
  end

  -- Join only actual network slices. For an unsharded scheduler break ties
  -- by unsigned rendezvous rank (flip the sign bit for Lua comparisons).
  local by_name = {}
  for uid, h in pairs(fabric.hosts) do
    local d = {host=h, pools={}, offered=0, active=0}
    by_name[h.name], destinations[uid] = d, d
    cells[h.cell] = cells[h.cell] or {}
  end
  local function by_host(a, b) return a.dest.host.name < b.dest.host.name end
  for uid, t in pairs(fabric.tenants) do
    local o = {tenant=t, cells={}, holds={}, used=0}
    origins[uid] = o
    local members, size = {}, 0
    for name, cidr in pairs(t.networks) do
      local d = by_name[name]
      local h = d.host
      local b = o.cells[h.cell]
      if not b then
        b = {left=CELL, rank=math.maxinteger}
        if count == 1 then b.rank = fnv1a(string.pack(">I8", h.cell) .. uid) ~ math.mininteger end
        o.cells[h.cell], size = b, size + 1
      end
      local s = {origin=o, dest=d, budget=b, cidr=cidr, heartbeat=0, claimed=0,
        outstanding=0, spent=0, carried=0}
      if count == 1 then s.rank = fnv1a((h.ring or "") .. uid) ~ math.mininteger end
      members[#members+1] = s
      d.pools[t.pool] = s
      local slices = cells[h.cell]
      slices[#slices+1] = s
    end
    -- Reserve 32 offers for another cell only if this origin has one.
    if size == 1 then members[1].budget.left = ORIGIN end
    if count > 1 then
      -- Stripe the tenant, not each (often singleton) ring. Watch order,
      -- outages and refills must not reshuffle the shards' starting points.
      table.sort(members, by_host)
      local start = #members > count and shard * #members // count or shard
      for i, s in ipairs(members) do
        s.rank = (i - 1 - start) % #members
        s.bias = s.rank * math.min(1, count / #members)
        s.budget.rank = math.min(s.budget.rank, s.rank)
      end
    end
  end

  local function free(s, at)
    if not s.parked or s.deadline <= at then return 0 end
    return math.max(0, s.parked - s.outstanding - s.spent)
  end

  local function refresh(s, at, skip)
    local b, slots = s.budget, free(s, at)
    local price
    if slots > 0 and not skip and not cells[s.dest.host.cell].replaying and s.dest.offered < DESTINATION then
      -- Watch updates lag a burst. Budget as if each peer issued as many
      -- unseen offers as we did. This affects order only: an uneven shard
      -- can borrow every real credit when it runs out of its share. A queue
      -- that already covers the parks is a last resort even then.
      price = slots <= s.backlog and math.huge or
        s.backlog - slots + (count - 1.0) * (s.outstanding + s.spent)
      -- A few newly reported parks can attract every shard at once. Stagger
      -- the last two rounds by stripe, by less than one round of offers.
      if count > 1 and price >= tail then price = price + s.bias end
    end
    index(b, s, price)
    index(s.origin, b, b.left > 0 and b[1] and b[1].priority or nil)
  end

  local function unsigned(n)
    return type(n) == "number" and n >= 0 and math.tointeger(n) ~= nil
  end

  local function update(s, obj, at)
    local previous, st = s.parked, obj.status
    s.parked = nil
    if type(st) ~= "table" or type(st.healthy) ~= "boolean" or not unsigned(st.heartbeat)
        or not unsigned(st.parked) or not unsigned(st.backlog)
        or st.claimed ~= nil and not unsigned(st.claimed) then return end
    local t, cached, local_disks = s.origin.tenant, false
    if st.localImages ~= nil then
      if type(st.localImages) ~= "table" then return end
      for i, image in pairs(st.localImages) do
        if math.type(i) ~= "integer" or i < 1 or i > #st.localImages or type(image) ~= "string" then return end
        if image == t.image then cached = true
        elseif i <= 32 and #image <= 253 then
          local_disks = local_disks or {}
          local_disks[image] = true
        end
      end
    end
    local beat, wall = st.heartbeat, math.floor(now())
    if beat == 0 or beat < s.heartbeat or beat == s.future then return end
    if beat > wall + 5 then
      -- A relist must not age this stamp into eligibility. Allow correction.
      s.future = beat
      return
    end
    local spec, deleting = obj.spec, obj.metadata.deletionTimestamp
    local eligible = st.healthy and (not deleting or deleting == "") and type(spec) == "table"
      and spec.sandboxTenantUID == t.uid and spec.sandboxImage == t.image and spec.sandboxClass == t.class
      and type(spec.network) == "table" and spec.network.cidr == s.cidr
    -- A parked drop and a claimed rise may describe the same binds.
    local claimed = st.claimed or 0
    local matched = math.max(0, (previous or 0) - st.parked, claimed - s.claimed)
    local deadline = at + math.max(0, TTL - math.max(0, wall - beat))
    if beat > s.heartbeat then
      s.heartbeat, s.future, s.deadline = beat, nil, deadline
      -- The next inventory can predate some binds. Carry unmatched debits
      -- through one renewal only: releases and refills can mask a bind.
      s.spent = math.max(0, s.spent - math.max(matched, s.carried))
      s.carried = s.spent
    else
      -- Even across a disconnect or a clock step, a replay cannot renew TTL.
      s.deadline = math.min(s.deadline, deadline)
      if previous and eligible and s.deadline > at and matched > 0 then
        s.spent = math.max(0, s.spent - matched)
        s.carried = math.max(0, s.carried - matched)
      end
    end
    s.claimed = claimed
    if eligible then
      local resources = spec.resources or {}
      s.cpus, s.memory = resources.cpus, resources.memoryMiB
      s.parked, s.backlog, s.cached, s.local_disks = st.parked, st.backlog, cached, local_disks
      if local_disks then
        for name in pairs(local_disks) do copies[copy_slot(name)] = s end
      end
    end
  end

  -- Every scheduler sees the same pools. Only shard zero reports their inventory.
  function capacity:inventory(g)
    local at = monotonic()
    g.parked, g.claimed, g.backlog, g.healthy = 0, 0, 0, 0
    g.claimed_cpus, g.claimed_memory_mib, g.hosts, g.pools = 0, 0, 0, 0
    for _, d in pairs(destinations) do
      local active, pools = false, 0
      for _, s in pairs(d.pools) do
        pools = pools + 1
        if s.parked and s.deadline > at then
          active = true
          g.claimed_cpus = g.claimed_cpus + s.claimed * (s.cpus or 0)
          g.claimed_memory_mib = g.claimed_memory_mib + s.claimed * (s.memory or 0)
          g.parked, g.claimed = g.parked + s.parked, g.claimed + s.claimed
          g.backlog, g.healthy = g.backlog + s.backlog, g.healthy + 1
        end
      end
      if active then g.hosts, g.pools = g.hosts + 1, g.pools + pools end
    end
  end

  function capacity:pool(uid, obj, deleted)
    local d, m = destinations[uid], obj.metadata or obj
    local s = d and m.namespace == "default" and d.pools[m.name]
    if not s or deleted and m.uid and s.uid and m.uid ~= s.uid then return end
    -- Tenon RVs are decimal u64s. An equal version can be replayed after a
    -- gap, but a delayed add must not resurrect a deleted pool.
    local rv = m.resourceVersion and tostring(m.resourceVersion)
    if rv and s.rv and (#rv < #s.rv or #rv == #s.rv and rv < s.rv or rv == s.rv and s.deleted) then return end
    s.rv, s.deleted, s.saved = rv or s.rv, deleted, nil
    local at = monotonic()
    local before = free(s, at)
    if deleted then
      s.parked = nil
    else
      if m.uid ~= s.uid then s.parked, s.uid, s.reader = nil, m.uid, nil end
      update(s, obj, at)
    end
    if not s.parked then s.local_disks, s.reader = nil, nil end
    if persist then
      persist("pool:" .. uid .. "/" .. m.name, {uid = s.uid, rv = s.rv, deleted = deleted,
        parked = s.parked, claimed = s.claimed, backlog = s.backlog, cached = s.cached, cpus = s.cpus, memory = s.memory,
        heartbeat = s.heartbeat, future = s.future, expires = s.deadline and now() + s.deadline - at})
    end
    index(expiry, s, s.parked and s.deadline > at and s.deadline or nil)
    refresh(s, at)
    if s.slot then
      local o = s.origin
      local added = math.min(free(s, at), s.budget.left, ORIGIN - o.used, DESTINATION - d.offered) - before
      if added > 0 then wake(o.tenant.uid, added) end
    end
  end

  -- Saved hints remain quarantined through a resume, including across another
  -- disconnect. Do not treat a new sample after a gap as a consecutive one.
  function capacity:load(uid, name, row)
    local s = destinations[uid].pools[name]
    s.uid, s.rv, s.deleted = row.uid, row.rv, row.deleted
    s.saved, s.claimed, s.backlog, s.cached = row.parked, row.claimed, row.backlog, row.cached
    s.cpus, s.memory = row.cpus, row.memory
    s.heartbeat, s.future = row.heartbeat, row.future
    s.deadline = row.expires and monotonic() + math.min(TTL, row.expires - now())
  end

  function capacity:disconnect(cell, pause)
    local slices = cells[cell]
    if not slices then return end
    if pause then slices.replaying = true end
    local at = monotonic()
    for _, s in ipairs(slices) do
      if pause then s.saved = s.parked or s.saved
      else
        s.saved = nil
        if persist then persist("pool:" .. s.dest.host.uid .. "/" .. s.origin.tenant.pool, nil) end
      end
      s.parked, s.reader = nil, nil
      if not pause then s.local_disks = nil end
      index(expiry, s, nil)
      refresh(s, at)
    end
  end

  -- For streaming watch replays, bracket the pool calls with reset(cell)
  -- and sync(cell). No partial inventory is eligible or wakes waiters.
  function capacity:reset(cell)
    if not cells[cell] then return end
    self:disconnect(cell)
    cells[cell].replaying = true
  end

  function capacity:sync(cell)
    local slices = cells[cell]
    if not slices or not slices.replaying then return end
    slices.replaying = nil
    local at = monotonic()
    for _, s in ipairs(slices) do
      if s.saved then
        s.parked, s.saved = s.saved, nil
        index(expiry, s, s.deadline > at and s.deadline or nil)
      end
      refresh(s, at)
      if s.slot then
        local slots = math.min(free(s, at), s.budget.left, ORIGIN - s.origin.used, DESTINATION - s.dest.offered)
        if slots > 0 then wake(s.origin.tenant.uid, slots) end
      end
    end
  end

  function capacity:expire()
    local at = monotonic()
    while expiry[1] and expiry[1].deadline <= at do
      local s = expiry[1]
      index(expiry, s, nil)
      refresh(s, at)
    end
  end

  -- A budget crossing hides a whole cell at once. Only a destination limit
  -- crossing changes the readiness of other tenants' pools on this host.
  local function charge(s, delta, at, bound)
    local o, d, b = s.origin, s.dest, s.budget
    o.used, d.offered = o.used + delta, d.offered + delta
    b.left = b.left - delta
    if not bound then s.outstanding = s.outstanding + delta end
    if d.offered == (delta == 1 and DESTINATION or DESTINATION - 1) then
      for _, other in pairs(d.pools) do refresh(other, at) end
    else
      refresh(s, at)
    end
  end

  local function spend(o, work, s)
    s.spent = s.spent + 1
    o.last, o.last_uid = s.spent == 1 and s or nil, work.uid
  end

  function capacity:observe(work, uid, claim)
    local d, o = destinations[uid], origins[work.origin]
    local s = d and o and d.pools[o.tenant.pool]
    local spec, st = claim.spec, claim.status
    if not s or type(spec) ~= "table" or spec.pool ~= o.tenant.pool or type(st) ~= "table" or st.node ~= d.host.name
        or type(st.virtualMachine) ~= "string" or st.virtualMachine == "" then return end
    -- The VM is already off the parked list while its disks attach. Let the
    -- next inventory pay this debit without waiting for Ready. The exchange
    -- changes neither free slots nor offer limits and is idempotent on replay.
    if o.holds[work.uid] == s then
      o.holds[work.uid] = {bound=s}
      s.outstanding = s.outstanding - 1
      spend(o, work, s)
    end
    -- A Ready reader can leave hot OnDemand blocks, not necessarily a full
    -- disk. Keep at most 2048 such hints and only the last set per slice.
    if st.phase ~= "Ready" or not s.parked or type(spec.disks) ~= "table" or #spec.disks > 16 then return end
    local slot = fnv1a(uid .. "\0" .. spec.pool) % 2048
    if readers[slot] then readers[slot].reader = nil end
    local reader = {monotonic() + TTL}
    for _, disk in ipairs(spec.disks) do
      local name = type(disk) == "table" and disk.snapshot
      if type(name) == "string" and #name <= 253 then
        reader[name] = true
        if name ~= o.tenant.image then
          local i = copy_slot(name)
          local copy = copies[i]
          if not (copy and copy.local_disks and copy.local_disks[name]) then copies[i] = s end
        end
      end
    end
    readers[slot], s.reader = s, reader
  end

  -- A pool's configured root may be remotely readable. For restores use
  -- only exact backing names. An eligible capture host can fork the complete
  -- COW origin shard; a neighbour in its storage ring is a weaker hint.
  local function locality(s, sources, at)
    local h, reader = s.dest.host, s.reader
    if reader and reader[1] <= at then s.reader, reader = nil, nil end
    if not sources then
      return reader and reader[s.origin.tenant.image] and 2 or s.cached and 1 or 0, 0
    end
    local score, near = 0, 0
    for name, origin in pairs(sources) do
      local source = fabric.hosts[origin]
      if s.local_disks and s.local_disks[name] then score = score + 4
      elseif h.uid == origin then score = score + 2
      elseif reader and reader[name] then score = score + 1 end
      if source then
        if h.ring and h.ring ~= "" and h.ring == source.ring then near = near + 2 end
        if h.cell == source.cell then near = near + 1 end
      end
    end
    return score, near
  end

  local function better(s, best, home, at, sources)
    if not s or s == best or not s.slot or not s.budget.slot or s.deadline <= at then return false end
    -- Do not queue behind a saturated delivery permit or an advertised
    -- backlog while another host can take an immediate bind.
    local ready = s.priority < math.huge and s.dest.active < parallel
    if ready ~= (best.priority < math.huge and best.dest.active < parallel) then return ready end
    -- With room for another two full rounds, a warm restore is worth one
    -- park of skew. Never pay this premium for proximity alone.
    if s.priority ~= best.priority then
      if sources and s.priority < tail and best.priority < tail and math.abs(s.priority - best.priority) <= 1 then
        local warm = s.backlog == 0 and locality(s, sources, at) > 0
        if warm ~= (best.backlog == 0 and locality(best, sources, at) > 0) then return warm end
      end
      return s.priority < best.priority
    end
    if s.priority == math.huge then
      local a, b = free(s, at) - s.backlog, free(best, at) - best.backlog
      if a ~= b then return a > b end
    end
    if s.backlog ~= best.backlog then return s.backlog < best.backlog end
    -- Stagger the partial rounds at the end of a burst. Otherwise every
    -- shard can take the same last warm park before any pool watch catches up.
    if count > 1 and s.priority >= tail then return s.rank < best.rank end
    local score, near = locality(s, sources, at)
    local other, far = locality(best, sources, at)
    if score ~= other then return score > other end
    if near ~= far then return near > far end
    if s.budget ~= best.budget then
      if home == s.budget or home == best.budget then return home == s.budget end
      if count == 1 then return s.budget.rank < best.budget.rank end
    end
    return s.rank < best.rank
  end

  local function choose(o, home, at, sources)
    -- Expiry is also lazy: keep withdrawing stale winners until the best
    -- live price is visible. Inspect all small fleets, a bounded prefix on
    -- larger ones, and probe the home cell and disk locations directly.
    while o[1] and o[1][1].deadline <= at do refresh(o[1][1], at) end
    if not o[1] then return end
    local best, left = o[1][1], 16
    for _, b in ipairs(o) do
      local n = math.min(left, #b)
      for i = 1, n do
        if better(b[i], best, home, at, sources) then best = b[i] end
      end
      left = left - n
      if left == 0 then break end
    end
    if left == 0 then
      if home and better(home[1], best, home, at, sources) then best = home[1] end
      if sources then
        for name, origin in pairs(sources) do
          local d = destinations[origin]
          local s = d and d.pools[o.tenant.pool]
          if better(s, best, home, at, sources) then best = s end
          s = copies[copy_slot(name)]
          if s and s.origin == o and (s.local_disks and s.local_disks[name]
              or s.reader and s.reader[1] > at and s.reader[name])
              and better(s, best, home, at, sources) then best = s end
        end
      end
    end
    return best
  end

  function capacity:place(work, tenant, previous, sources)
    local o = origins[work.origin]
    if not o or tenant.uid ~= work.origin or o.used >= ORIGIN or o.holds[work.uid] then return nil end
    -- The previous destination is a fallback only, even across cells.
    local d, at = destinations[previous], monotonic()
    local old = d and d.pools[o.tenant.pool]
    if old then refresh(old, at, true) end
    local s = choose(o, o.cells[work.cell], at, sources)
    if old then
      refresh(old, at)
      if not s and old.slot and old.budget.left > 0 then s = old end
    end
    if not s then return nil end
    o.holds[work.uid] = s
    charge(s, 1, at)
    -- The eligibility checks above belong to this exact pool version. Open
    -- can condition on it instead of doing a second cross-cell read.
    return s.dest.host.uid, s.rv
  end

  -- Replay unresolved Offered placements independently of live inventory and
  -- limits. These holds survive expiry/disconnect until handoff resolves them.
  function capacity:restore(work, dest)
    local o, d = origins[work.origin], destinations[dest]
    local s = o and d and d.pools[o.tenant.pool]
    if not s or o.holds[work.uid] ~= nil then return end
    o.holds[work.uid] = s
    charge(s, 1, monotonic())
  end

  -- Pool deltas wake directly. The handoff queue uses the return values of
  -- release(work, true) and retire to wake one waiter on Ready or recycle.
  function capacity:release(work, spent)
    local o = origins[work.origin]
    if not o then return false end
    local hold = o.holds[work.uid]
    -- Ready can beat even the first Offered watch event. Until retirement or
    -- a Closed/absent placement, false fences a late restore without a charge.
    if spent then o.holds[work.uid] = false else o.holds[work.uid] = nil end
    if not hold then return false end
    if spent and not hold.bound then spend(o, work, hold) end
    charge(hold.bound or hold, -1, monotonic(), hold.bound)
    return true
  end

  function capacity:retire(work, gone)
    local o = origins[work.origin]
    if not o then return false end
    local s = o.holds[work.uid]
    if s then
      if not gone and not s.bound then
        -- A rejection consumes the stale hint until the next inventory.
        o.last = nil
        s.spent, s.carried = s.spent + 1, s.carried + 1
      end
      self:release(work, false)
      return false
    end
    o.holds[work.uid] = nil
    -- Only a deleted Sandbox can cancel its own unmatched serial bind.
    if not o.last or o.last_uid ~= work.uid then return false end
    s, o.last = o.last, nil
    if not gone or s.spent ~= 1 then return false end
    local waiting = not s.slot
    s.spent, s.carried = 0, 0
    refresh(s, monotonic())
    return waiting and s.slot ~= nil
  end

  -- Recovery targets the recorded UID even while its cell is disconnected.
  function capacity:acquire(uid, work)
    local d = destinations[uid]
    if not d then return false end
    if d.active >= parallel then
      if work then
        d.waiters = d.waiters or {}
        work.busy = d.waiters
      end
      return false
    end
    d.active = d.active + 1
    return true
  end

  function capacity:finish(uid)
    local d = destinations[uid]
    if d and d.active > 0 then
      d.active = d.active - 1
      if d.waiters and d.waiters[1] then available(d.waiters) end
    end
  end

  return capacity
end
