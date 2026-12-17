-- A public name is the admission gate. Fence it in the same origin
-- transaction that proves there is no outstanding offer. Keep the mapping
-- until the storage transaction and Blip's finalizers have finished.
local SNAP, NS = "snapshots", "default"
local HOLD, PIN = "compute.tenon.io/snapshot-gc", "compute.tenon.io/backing-pin"
local ATTEMPT, PARENT = "compute.tenon.io/save-attempt", "compute.tenon.io/save-parent"
local INPUT, SAVE = "compute.tenon.io/snapshot-uid", "compute.tenon.io/save-uid"
local REPLICA, BRIDGE = "blip.tenon.io/stripe-uid", "blip.tenon.io/stripes"
local HOST = "hosts.compute.tenon.io/"
local fabric

function init()
  fabric = load_fabric()
  return fabric.generation
end

function changed(_, _, origin, obj)
  if fabric.tenants[origin] and obj.metadata.namespace == NS then queue(origin, 1) end
end

local function commit(tx, origin)
  local ok, code = tx:commit()
  if not ok then error("snapshot GC commit failed: " .. tostring(code)) end
  queue(origin, 1)
end

local function backing(origin, uid) return "save-" .. sha256(origin .. "/" .. uid):sub(1, 48) end
local function key_of(o) return NS .. "/" .. o.metadata.name end

local function finalizers(p)
  local other, held = {}, false
  for _, f in ipairs(p.metadata.finalizers or {}) do
    if f == HOLD then held = true else other[#other + 1] = f end
  end
  return other, held
end

-- Handoff publishes the attempt with the Ready mapping. Check the exact
-- claim and serial independently of the public UID-derived backing name.
local function writer_volume(origin, p)
  local st, spec = p.status or {}, p.spec or {}
  local disk, attempt = st.disk, (p.metadata.annotations or {})[ATTEMPT]
  if st.phase ~= "Ready" or not st.backingUID or st.backingUID == "" or (st.sizeGiB or 0) <= 0
      or not spec.volume or spec.volume == "" or spec.image or spec.striping
      or not disk or #disk > 20 or not disk:match("^[a-z0-9][a-z0-9-]*$")
      or not attempt or #attempt > 19 or not attempt:match("^[1-9]%d*$")
      or math.type(tonumber(attempt)) ~= "integer" then return end
  local suffix = disk:match("%-") and ".disk-" .. disk .. "-v.vol" or "-" .. disk
  return "sb-" .. sha256(origin .. "/" .. spec.volume .. "/" .. attempt):sub(1, 48) .. suffix
end

local function matches(disk, host, st, volume)
  local m, a = disk.metadata, disk.metadata.annotations or {}
  if a[INPUT] or a[PARENT] then
    if not a[INPUT] or a[INPUT] == "" or not a[PARENT] or a[PARENT] == "" then return false end
  end
  return m.uid == st.backingUID and a[SAVE] == m.uid and not (m.labels or {})[REPLICA]
    and lineage.captured(disk) and disk.spec.volume == volume and disk.status.origin == host.name
    and disk.status.sizeGiB == st.sizeGiB and a[INPUT] == disk.status.parentUID
end

-- Retain a check on the public mapping even after a lost DELETE reply left
-- no backing to compare. Keep the Volume and local parent identities private.
local function seal(origin, p, disk)
  local st = p.status
  local public = sha256(table.concat({origin, p.metadata.name, p.metadata.uid,
    p.spec.volume, p.metadata.annotations[ATTEMPT], st.disk, st.origin, st.backingUID, st.sizeGiB}, "/"))
  if not disk then return public end
  return public .. sha256(table.concat({disk.metadata.uid, disk.spec.volume, disk.status.volumeSource.uid,
    disk.status.parentUID or "", disk.metadata.annotations[PARENT] or ""}, "/"))
end

local function uses(spec, name)
  for _, d in ipairs(spec.disks or {}) do
    if d.snapshot == name or d.save == name then return true end
  end
  return false
end

local function offers(read, resource, p, name)
  for _, row in ipairs(read(resource)) do
    local o = assert(row.spec.offer)
    if o.sandbox == p.spec.volume or o.image == name or uses(o, name) then return true end
    for _, save in pairs(row.spec.saves or {}) do if save == p.metadata.name then return true end end
  end
end

local function referenced(read, p, name)
  local public = p.metadata.name
  for _, box in ipairs(read("sandboxes")) do
    if box.metadata.uid == p.spec.volume or box.spec.snapshot == public or box.spec.save == public
        or uses(box.spec, public) then return true end
    for _, uid in pairs((box.status or {}).sources or {}) do if uid == p.metadata.uid then return true end end
  end
  return offers(read, "sandboxplacements", p, name)
end

local function storage(host)
  local tx = begin(host)
  local read, names, ids = lineage.reader(tx, NS), {}, {}
  for _, s in ipairs(read(SNAP)) do
    local m = s.metadata
    assert(not names[m.name] and not ids[m.uid], "duplicate Snapshot")
    names[m.name], ids[m.uid] = s, true
  end
  return {tx = tx, read = read, names = names, ids = ids}
end

local function replica(r, s)
  return s.spec.striping and (r.metadata.labels or {})[REPLICA] == s.metadata.uid
    and ((r.status or {}).striping or {}).uid == s.metadata.uid
end

-- Both the Volume and Blip pin the local parent, not the wire UID. Cross
-- tenants only through the live replica of the exact mapped backing.
local function parent(v, nodes)
  local a, uid = v.disk.metadata.annotations, v.disk.status.parentUID
  local name = a[PARENT]
  local p, r = nodes[name], v.store.names[name]
  if p and r and uid == r.metadata.uid and (r == p.disk or replica(r, p.disk)) then return name end
end

local function has(m, finalizer)
  for _, f in ipairs(m.finalizers or {}) do if f == finalizer then return true end end
end

-- Check every tenant, including storage-only hosts and spares. A remote
-- assignment is attested by its local row, never another host's echo.
local function assignments(s, store, parent_name)
  local st, name, assigned = s.status, s.metadata.name, {}
  local layout = st.striping
  if layout.uid ~= s.metadata.uid or not layout.specHash or layout.specHash == "" then return end
  local spec, slots = json_encode(s.spec), json_encode(layout.slots)
  local automatic = layout.automatic or {}
  local function check(node, names)
    local r, e = names[name], st.hosts[node]
    if not r then
      -- The bridge withdraws a departing host only after its projection
      -- drains. A missing row during normal fan-out is still a conflict.
      return automatic[node] == nil and not (layout.peers or {})[node] and not e
    end
    if r.metadata.deletionTimestamp or lineage.pinned(r)
        or r ~= s and not replica(r, s) then return end
    local m, status, label = r.metadata, r.status, HOST .. node
    local h, ring = (status.hosts or {})[node], status.striping
    -- Reuse can leave a translated parentUID on a projection. When present
    -- it must still identify this tenant's copy of the same parent.
    if parent_name and status.parentUID and (not names[parent_name]
        or names[parent_name].metadata.uid ~= status.parentUID) then return end
    if (m.labels or {})[label] ~= "true" or not has(m, BRIDGE)
        or not (ring.automatic or {})[node] or not automatic[node]
        or status.origin ~= st.origin or status.sizeGiB ~= st.sizeGiB
        or (status.volumeSource or {}).uid ~= st.volumeSource.uid or status.volumeSource.node ~= st.origin
        or ring.source ~= st.origin or ring.phase ~= "Ready" or ring.reuse or ring.ranges
        or ring.generation ~= layout.generation or ring.specHash ~= layout.specHash
        or json_encode(ring.slots) ~= slots or json_encode(r.spec) ~= spec then return end
    -- The source and every slot already require reports in lineage.settled.
    -- Only an untouched automatic projection can lack both report and claim.
    if e then
      if not has(m, label) or not h or h.phase ~= e.phase or h.reading ~= e.reading or h.copied ~= e.copied
          or h.shard ~= e.shard or h.shardPool ~= e.shardPool then return end
      assigned[node] = true
    elseif h or has(m, label) then return end
    for peer, entry in pairs(status.hosts or {}) do
      if not st.hosts[peer] or entry.reading or next(entry.exports or {}) then return end
    end
    return true
  end
  for _, host in ipairs(fabric.ordered_hosts) do
    if not check(host.name, store(host.uid).names) then return end
  end
  return assigned
end

-- The source Blip can finish before the last remote Blip. Keep the public
-- fence until every local finalizer has drained and the rows are absent.
local function gone(name)
  for _, host in ipairs(fabric.ordered_hosts) do
    if begin(host.uid):get(SNAP, NS .. "/" .. name) then return false end
  end
  return true
end

function reconcile(origin)
  local tx, stores, nodes = begin(origin), {}, {}
  local read = lineage.reader(tx, NS)
  local function store(uid)
    stores[uid] = stores[uid] or storage(uid)
    return stores[uid]
  end
  local changed, retry = false, false
  for _, p in ipairs(read(SNAP)) do
    local m, st = p.metadata, p.status or {}
    local host = fabric.hosts[st.origin]
    local volume = host and fabric.tenants[origin].networks[host.name] and writer_volume(origin, p)
    if volume then
      local name = backing(origin, m.uid)
      local owner = store(host.uid)
      local disk = owner.names[name]
      local other, held = finalizers(p)
      local pin = (m.annotations or {})[PIN]
      if not disk then
        if m.deletionTimestamp and held and pin and #pin == 128 and pin:sub(1, 64) == seal(origin, p)
            and not lineage.pinned(p) and not referenced(read, p, name) and gone(name) then
          tx:patch(SNAP, key_of(p), {metadata = {finalizers = #other > 0 and other or null}})
          changed = true
        else retry = true end
      elseif matches(disk, host, st, volume) then
        local signature = seal(origin, p, disk)
        if not pin and not held and not m.deletionTimestamp and not disk.metadata.deletionTimestamp then
          other[#other + 1] = HOLD
          tx:patch(SNAP, key_of(p), {metadata = {finalizers = other, annotations = {[PIN] = signature}}})
          changed = true
        elseif pin == signature and held then
          nodes[name] = {disk = disk, public = p, store = owner}
        end
      elseif disk.metadata.uid == st.backingUID then
        -- A lagging host read may not yet include the final save-uid patch.
        retry = true
      end
    end
  end
  if changed then return commit(tx, origin) end
  for _, v in pairs(nodes) do
    v.parent = parent(v, nodes)
    if not v.parent and nodes[v.disk.metadata.annotations[PARENT]] then
      -- A broken local pin must not make this child look like a new root.
      v.complete, retry = false, true
    end
  end
  -- Projections have no capture annotations. Resolve each one through its
  -- immutable owner, validating the entire distributed save once per pass.
  local function peers(s) return assignments(s, store, nodes[s.metadata.name].parent) end
  local function settled(s)
    local v = nodes[s.metadata.name]
    if not v or s ~= v.disk and not replica(s, v.disk) then return false end
    if v.complete == nil then v.complete = lineage.settled(v.disk, peers) end
    return v.complete
  end
  local function idle(v, name)
    local children = {}
    local function unused(site)
      -- settled validates withdrawals. Even without a local UID, scan the
      -- tenant for the backing name, source Volume and outstanding offers.
      local local_disk = site.names[name]
      return not offers(site.read, "sandboxattempts", v.public, name)
        and lineage.unused(site.read, local_disk or v.disk, settled, children, not local_disk and site.ids)
    end
    if not unused(v.store) then return false end
    if v.disk.spec.striping then
      for _, host in ipairs(fabric.ordered_hosts) do
        if host.uid ~= v.public.status.origin and not unused(store(host.uid)) then return false end
      end
    end
    return true
  end
  retry = lineage.compact(nodes, settled) or retry
  for name, v in pairs(nodes) do
    local p, d = v.public, v.disk
    local closing = p.metadata.deletionTimestamp
    if closing or v.auto or lineage.requested(p) then
      retry = true
      if not v.fork and not lineage.pinned(p) and not d.metadata.deletionTimestamp
          and not referenced(read, p, name) and idle(v, name) then
        if not closing then
          -- This conflicts with every racing admission. Handoff refuses a
          -- deleting Snapshot even though its Ready mapping remains intact.
          tx:delete(SNAP, key_of(p))
          return commit(tx, origin)
        end
        -- The fence is durable. Recheck its version after the host reads;
        -- the host transaction pins the disk, transfers and local consumers.
        local current = begin(origin):get(SNAP, key_of(p))
        if current and current.metadata.uid == p.metadata.uid and current.metadata.deletionTimestamp
            and current.metadata.resourceVersion == p.metadata.resourceVersion then
          v.store.tx:delete(SNAP, key_of(d))
          return commit(v.store.tx, origin)
        end
      end
    end
  end
  if retry then queue(origin, 10) end
end
