-- dm-thin snapshots own their mappings. Only completed captures, never
-- ancestor names (delta hints), prove that a generation is independent.
lineage = {}
local HOST = "hosts.compute.tenon.io/"
local PIN, RETIRE = "compute.tenon.io/pin", "compute.tenon.io/retire-snapshot-uid"
local SAVE, SOURCE = "compute.tenon.io/save-uid", "compute.tenon.io/volume-uid"
local INPUT, ATTACHED = "compute.tenon.io/snapshot-uid", "compute.tenon.io/claim-attached-"
local PARENT = "compute.tenon.io/save-parent"
local KEEP = 16

local function annotations(o) return o.metadata.annotations or {} end

-- list guards membership (including absent readers), not edits to members.
-- Condition the same commit on their versions too. Never truncate a scan.
-- Share each indexed read across candidates in this transaction only.
function lineage.reader(tx, ns)
  local cache = {}
  return function(resource)
    if cache[resource] then return cache[resource] end
    local index = "gc-" .. resource
    local rows = tx:list(resource, index, ns)
    for _, o in ipairs(rows) do
      local m = o.metadata
      assert(m.namespace == ns and m.uid and m.uid ~= "" and m.resourceVersion
        and m.resourceVersion ~= "" and m.resourceVersion ~= "0")
      local k = ns .. "/" .. m.name
      tx:expect(resource, k, m.resourceVersion)
    end
    cache[resource] = rows
    return rows
  end
end

function lineage.pinned(s)
  return annotations(s)[PIN] ~= nil
end

function lineage.requested(s)
  return annotations(s)[RETIRE] == s.metadata.uid
end

function lineage.captured(s)
  local m, spec, st = s.metadata, s.spec or {}, s.status or {}
  local src, a = st.volumeSource or {}, annotations(s)
  return spec.volume and spec.volume ~= "" and not spec.image and (st.sizeGiB or 0) > 0
    and src.node and src.node == st.origin and src.uid and src.uid ~= "" and src.uid == a[SOURCE]
    and (not a[SAVE] or a[SAVE] == m.uid) and (not a[INPUT] or a[INPUT] == st.parentUID)
end

function lineage.settled(s, peers)
  local m, st = s.metadata, s.status or {}
  if m.deletionTimestamp or not lineage.captured(s) then return false end
  local hosts, layout, owners = st.hosts or {}, st.striping, {}
  local labels, assigned = m.labels or {}, {}
  for _, f in ipairs(m.finalizers or {}) do
    if f:sub(1, #HOST) == HOST then
      if labels[f] ~= "true" then return false end
      assigned[f:sub(#HOST + 1)] = true
    end
  end
  if not assigned[st.origin] then return false end
  local automatic = layout and layout.automatic or {}
  for k, v in pairs(labels) do
    if k:sub(1, #HOST) == HOST and v == "true" then
      -- An automatic label alone requests no reader. The source has a
      -- finalizer above and every slot must independently prove storage below.
      local node = k:sub(#HOST + 1)
      if not hosts[node] and (assigned[node] or not automatic[node]) then return false end
    end
  end
  if s.spec.striping then
    local slots, generation = layout and layout.slots or {}, 0
    if #slots < 3 or (s.spec.striping.width or #slots) ~= #slots or layout.phase ~= "Ready"
        or layout.source ~= st.origin or layout.reuse or layout.ranges then return false end
    for _, slot in ipairs(slots) do
      local e = hosts[slot.node]
      if owners[slot.node] or slot.offline or not e or (slot.generation or 0) <= 0
          or e.shard ~= slot.generation or not e.shardPool or e.shardPool == "" then return false end
      owners[slot.node] = true
      generation = math.max(generation, slot.generation)
    end
    if layout.generation ~= generation then return false end
    -- Each fabric report needs an assignment in its own infrastructure tenant.
    if peers then
      assigned = peers(s)
      if not assigned then return false end
    end
  elseif layout then return false end
  for node, e in pairs(hosts) do
    if not assigned[node] or e.reading or next(e.exports or {}) then return false end
    -- An automatic reader outside the ring releases its device after use.
    local released = not owners[node] and automatic[node]
      and e.phase == "Pending" and e.reading == false and not e.shard and not e.shardPool
    if not (e.phase == "Ready" and (e.copied or 100) == 100
        or owners[node] and e.phase == "Stored" or released) then return false end
  end
  return true
end

-- Nodes are keyed by immutable identity. Keep the most recent KEEP captures
-- in each linear run. Preserve a fork and its first child on every branch:
-- deleting that edge could make a fork look linear after a restart. Only
-- retire the oldest member of each run; an explicit pin starts a new run.
function lineage.compact(nodes, settled)
  settled = settled or lineage.settled
  local retry = false
  for _, v in pairs(nodes) do
    local p = nodes[v.parent]
    if p then p.fork, p.child = p.child ~= nil, v end
  end
  for _, v in pairs(nodes) do
    local s = v.disk
    v.owned = s and annotations(s)[SAVE] == s.metadata.uid and not lineage.pinned(s)
      and not (v.public and lineage.pinned(v.public)) and not v.fork
      and not (nodes[v.parent] or {}).fork
  end
  for _, v in pairs(nodes) do
    if v.owned and not (nodes[v.parent] or {}).owned then
      local current, seen = v, {}
      for i = 0, KEEP do
        if not current or not current.owned or seen[current] then break end
        seen[current] = true
        if i == KEEP then
          -- Avoid reading every replica of a run still within retention.
          v.auto = true
          for member in pairs(seen) do
            if not settled(member.disk) then v.auto, retry = false, true; break end
          end
        end
        current = current.child
      end
    end
  end
  return retry
end

local function contains(s, name)
  return s and plain_find(s, string.format("%q", name)) ~= nil
end

local function references(o, name, reads_uid, volume, source)
  local a, spec, st = annotations(o), o.spec or {}, o.status or {}
  local binding = a["compute.tenon.io/claim-disks"]
  if spec.snapshot == name or spec.sandboxImage == name or reads_uid(st.snapshotUID)
      or o.metadata.uid == source or o.metadata.name == volume or reads_uid(a[INPUT]) or a[SOURCE] == source
      or contains(binding, name) or contains(binding, volume) then return true end
  for k, v in pairs(a) do
    if k:sub(1, #INPUT + 1) == INPUT .. "-" and reads_uid(v)
        or v == source and k:sub(1, #ATTACHED) == ATTACHED then return true end
  end
  for _, d in ipairs(spec.disks or {}) do
    if d.snapshot == name or d.save == name or d.volume == volume then return true end
  end
  for _, n in ipairs(st.volumes or {}) do if n == volume then return true end end
  return false
end

-- Even a deleting object can still be using a device. Check the original
-- binding as well as the current spec. Never infer safety from watch silence.
function lineage.unused(read, disk, settled, children, remaining_ids)
  settled, children = settled or lineage.settled, children or {}
  if lineage.pinned(disk) or not settled(disk) then return false end
  local name, uid = disk.metadata.name, disk.metadata.uid
  -- After evacuation the old local UID is unknown. A reader or reuse pin
  -- must then resolve to another live Snapshot. Historical parentUIDs may
  -- outlive their parents and are not reader pins.
  local function reads_uid(id)
    return id == uid or remaining_ids and id and not remaining_ids[id]
  end
  for _, s in ipairs(read("snapshots")) do
    local st, a = s.status or {}, annotations(s)
    if reads_uid(((st.striping or {}).reuse or {}).uid) then return false end
    for _, h in pairs(st.hosts or {}) do
      if h.phase ~= "Ready" and h.base == name then return false end
      for _, e in ipairs(h.exports or {}) do if e.base == name then return false end end
    end
    local child = st.parentUID == uid or a[INPUT] == uid or a[PARENT] == name
    if child then
      -- Count a projected child only once, but include branches on other
      -- hosts and unpublished captures. A name alone never proves an edge.
      if st.parentUID ~= uid or a[PARENT] and a[PARENT] ~= name
          or next(children) and not children[s.metadata.name] then return false end
      children[s.metadata.name] = true
    end
    for _, n in ipairs(st.ancestors or {}) do if n == name then child = true end end
    if child and not settled(s) then return false end
  end
  for _, r in ipairs({"volumes", "virtualmachineclaims", "virtualmachines", "virtualmachinepools"}) do
    for _, o in ipairs(read(r)) do
      if references(o, name, reads_uid, disk.spec.volume, disk.status.volumeSource.uid) then return false end
    end
  end
  return true
end
