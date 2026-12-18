-- The original Snapshot owns placement, the seed and the freeze of its Volume.
-- Every other object is a projection pinned to that Snapshot's UID. Never
-- accept a second-hand acknowledgement, reader request or storage key.
local REPLICA = "blip.tenon.io/stripe-uid"
local SEED = "blip.tenon.io/stripe-seed"
local FINAL = "blip.tenon.io/stripes"
local HOST = "hosts.compute.tenon.io/"
local NODE = "compute.tenon.io/node"
local VOLUME = "compute.tenon.io/volume-uid"
local INPUT = "compute.tenon.io/snapshot-uid"
local PARENT = "compute.tenon.io/save-parent"
local fabric, disks, inventory = nil, {}, {}

function init()
  fabric = load_fabric()
  return fabric.generation
end

local function wake()
  for k in pairs(disks) do queue(k) end
end

-- Feeds are invalidations only. Re-read each authoritative row, including
-- absences, so a partial replay can neither publish a disk nor retire a slot.
function changed(w, cell, uid, obj, deleted)
  local h = fabric.hosts[uid]
  if not h or h.cell ~= cell or #fabric.ordered_hosts < 3 then return end
  local m, st = obj.metadata, obj.status or {}
  local labels = m.labels or {}
  if w == "snapshots" then
    if m.namespace == "default" and (disks[key(obj)] or labels[SEED] or labels[REPLICA] or m.name:match("^save%-%x+$")) then
      queue(key(obj))
    end
    return
  end
  if w == "hosts" and m.name ~= h.name or w == "pools" and not deleted and labels[NODE] ~= h.name then return end
  -- Capacity fluctuations affect new placement, not an established ring.
  local id = uid .. "/" .. w .. "/" .. m.name
  local version = not deleted and json_encode({uid=m.uid, deleting=m.deletionTimestamp,
    phase=st.phase, ready=st.ready, session=st.session, storage=st.storage, removing=w == "hosts" and stripe_removing(obj)})
  if inventory[id] ~= version then inventory[id] = version; wake() end
end

function lifecycle(w, cell, phase)
  if phase == "ready" then wake() end -- a delete may have been missed
end

local function commit(tx, k)
  local ok, code = tx:commit()
  if not ok then error("committing stripe " .. k .. ": " .. code) end
end

local function replica(s) return (s.metadata.labels or {})[REPLICA] end
local function identity(s)
  local uid = replica(s) or s.metadata.uid
  if ((s.status or {}).striping or {}).uid == uid then return uid end
end

local function has(m, finalizer)
  for _, f in ipairs(m.finalizers or {}) do if f == finalizer then return true end end
end

local function shallow(t)
  local out = {}
  for field, value in pairs(t or {}) do out[field] = value end
  return out
end

-- JSON merge patch must explicitly withdraw stale keys, exports, offline
-- peers and temporary reuse records. Arrays are replaced as a unit.
local function diff(old, new)
  if old == new then return end
  if new == nil then return null end
  if type(new) ~= "table" or type(old) ~= "table" then return new end
  if #old > 0 or #new > 0 or not next(old) and not next(new) then
    if json_encode(old) ~= json_encode(new) then return new end
    return
  end
  local patch
  for k, v in pairs(new) do
    local field = diff(old[k], v)
    if field ~= nil then
      patch = patch or {}
      patch[k] = field
    end
  end
  for k in pairs(old) do
    if new[k] == nil then
      patch = patch or {}
      patch[k] = null
    end
  end
  return patch
end

local function read(k)
  local rows, root, keys = {}, nil, {}
  for _, h in ipairs(fabric.ordered_hosts) do
    local tx = begin(h.uid)
    local s, host = tx:reads({"snapshots", k}, {"hosts", h.name})
    local row = {tx=tx, name=h.name, snapshot=s, removing=stripe_removing(host)}
    rows[h.name] = row
    if s and not replica(s) and (s.spec or {}).striping and
        (s.spec.volume and s.metadata.name:match("^save%-%x+$") and (s.metadata.annotations or {})[VOLUME]
          or s.spec.image and (s.metadata.labels or {})[SEED] == "true") then
      assert(not root, "multiple sources for " .. k)
      root = row
    end
    local st = host and host.status or {}
    local storage = st.storage or {}
    local public = storage.publicKey
    if st.ready and st.session and storage.striping and not host.metadata.deletionTimestamp
        and (host.metadata.labels or {})[NODE] == h.name and public and #public == 64
        and public:match("^[0-9a-f]+$") and not public:match("^0+$") then
      -- Two node aliases with one storage identity cannot be mirrors.
      keys[public] = (keys[public] or 0) + 1
      row.host, row.peer = host, {endpoint=h.endpoint, publicKey=public, rdmaUnderlay=storage.rdmaUnderlay}
    end
  end
  if not root then disks[k] = nil; return end
  disks[k] = true
  local source = root.snapshot
  local spec = json_encode(source.spec)
  local hosts, peers, automatic = {}, {}, {}
  for node, row in pairs(rows) do
    local s = row.snapshot
    if s then
      assert(row == root or replica(s) == source.metadata.uid and ((s.status or {}).striping or {}).uid == source.metadata.uid
        and json_encode(s.spec) == spec,
        "conflicting Snapshot " .. k .. " on " .. node)
      if has(s.metadata, HOST .. node) then hosts[node] = ((s.status or {}).hosts or {})[node] end
    end
    -- Keep existing readers connected and automatic until Blip finalizes
    -- them. Never assign a terminating projection, even after a resume.
    if s or not row.removing then
      automatic[node] = true
      if row.peer and keys[row.peer.publicKey] == 1 then peers[node] = row.peer end
    end
    if not peers[node] or s and s.metadata.deletionTimestamp then row.host = nil end
  end
  return root, rows, hosts, peers, automatic
end

local function plan(root, rows, st)
  local s = root.snapshot
  local function get(w, k)
    if w == "hosts" then return rows[k] and rows[k].host end
    return root.tx:get(w, k)
  end
  local function pools(node)
    local row = assert(rows[node], "unknown stripe host " .. node)
    row.pools = row.pools or row.tx:list("pools", "node", node)
    return row.pools
  end
  local function inspect(nodes, count, visit)
    for i = 1, count do
      local node = nodes[i]
      visit(node, get("hosts", node), pools(node))
    end
  end
  local function discover(eligible, visit)
    for node, row in pairs(rows) do
      if row.host and eligible(row.host) then visit(node, pools(node)) end
    end
  end
  local change = stripe_layout({metadata=s.metadata, spec=s.spec, status=st}, get, inspect, discover, root.name)
  -- Even a non-owner needs its local name before a save can close. A retry
  -- after a partial fan-out may already have every required shard.
  if st.striping.phase == "Distributing" and change.status.striping.phase == "Ready" then
    for _, row in pairs(rows) do
      if not row.snapshot and not row.removing then change.status.striping.phase = "Distributing"; break end
    end
  end
  st.volumeSource = st.volumeSource or change.status.volumeSource
  for field, value in pairs(change.status.striping) do st.striping[field] = value end
  assert((not st.volumeSource or st.volumeSource.node == root.name) and
    (not st.striping.source or st.striping.source == root.name), "wrong stripe source")
end

-- Pin the distributed parent independently of the short-lived comparison.
-- The claim's captured input survives Volume deletion and name reuse.
local function parent(root, st)
  if not st.parentUID or not st.volumeSource then return end
  local a = root.snapshot.metadata.annotations or {}
  if a[INPUT] and a[INPUT] ~= st.parentUID then return end
  local name = a[INPUT] and a[PARENT]
  if not name then
    local v = root.tx:get("volumes", "default/" .. root.snapshot.spec.volume)
    if not v or v.metadata.uid ~= st.volumeSource.uid or not v.spec.snapshot then return end
    name = v.spec.snapshot
  end
  local k = "default/" .. name
  local proof, uid = st.striping.reuse, st.striping.parentUID
  if not uid or proof then
    local p = root.tx:get("snapshots", k)
    if not p or p.metadata.uid ~= st.parentUID or p.metadata.deletionTimestamp then return end
    local shared = identity(p)
    if not shared or uid and uid ~= shared then return end
    uid, st.striping.parentUID = shared, shared
  end
  -- Only current shard owners can use the comparison during distribution.
  -- Readers and spares still need the local parent pin for lineage and GC.
  local proofs = {}
  if proof and proof.uid == st.parentUID then
    for _, slot in ipairs(st.striping.slots or {}) do proofs[slot.node] = proof end
  end
  return {key=k, uid=uid, proofs=proofs}
end

local function projection(row, status, base)
  local s = row.snapshot
  local uid = s and s.status.parentUID
  local hint = base and not (s and s.metadata.deletionTimestamp) and base.proofs[row.name]
  local proof
  if base and (hint or not uid) then
    local p = row.tx:get("snapshots", base.key)
    if p and not p.metadata.deletionTimestamp and identity(p) == base.uid then
      uid = p.metadata.uid
      if hint then
        proof = shallow(hint)
        proof.uid = uid
      end
    end
  end
  -- All reports, peers, slots and proof strings are read-only. Detach only
  -- the maps that carry a tenant-local UID or need to drop the source proof.
  if uid == status.parentUID and not status.striping.reuse then return status end
  local out = shallow(status)
  out.parentUID = uid
  if status.striping.reuse then
    out.striping = shallow(status.striping)
    out.striping.reuse = proof
  end
  return out
end

local function project(k, root, row, status, base, release)
  local tx, s = row.tx, row.snapshot
  local labels = {[HOST .. row.name] = "true"}
  if row ~= root then status = projection(row, status, base) end
  if not s then
    labels[REPLICA] = root.snapshot.metadata.uid
    tx:create("snapshots", {apiVersion="compute.tenon.io/v1alpha1", kind="Snapshot",
      metadata={name=root.snapshot.metadata.name, namespace="default", labels=labels, finalizers={FINAL}},
      spec=root.snapshot.spec, status=status})
  else
    local meta, m = {}, s.metadata
    if not m.deletionTimestamp then
      -- Evacuation waits for readers. Don't keep fetching an idle cache.
      if row.removing and (m.annotations or {})["compute.tenon.io/prewarm"] then
        meta.annotations = {["compute.tenon.io/prewarm"]=null}
      end
      if (m.labels or {})[HOST .. row.name] ~= "true" then meta.labels = labels end
      if not has(m, FINAL) then
        meta.finalizers = copy(m.finalizers or {})
        table.insert(meta.finalizers, FINAL)
      end
    elseif release and has(m, FINAL) then
      local rest = array({})
      for _, f in ipairs(m.finalizers) do if f ~= FINAL then rest[#rest+1] = f end end
      meta.finalizers = rest
    end
    local change = diff(s.status or {}, status)
    if not change and not next(meta) then return end
    tx:patch("snapshots", k, {metadata=next(meta) and meta, status=change})
  end
  commit(tx, k)
end

-- Require a freshly verified full ring elsewhere and publish it locally
-- before starting deletion. Only this projection's paths need to drain.
local function evacuated(row, st)
  local old, layout = row.snapshot.status.striping, st.striping
  if layout.phase ~= "Ready" or old.phase ~= "Ready" or old.generation ~= layout.generation
      or not has(row.snapshot.metadata, FINAL) then return false end
  for _, slot in ipairs(layout.slots) do if slot.node == row.name then return false end end
  local e = st.hosts[row.name] or {}
  if e.reading or next(e.exports or {}) then return false end
  for _, peer in pairs(st.hosts) do
    for _, export in ipairs(peer.exports or {}) do if export.host == row.name then return false end end
  end
  return true
end

function reconcile(k)
  local root, rows, hosts, peers, automatic = read(k)
  if not root then return end
  local s = root.snapshot
  local st = shallow(s.status)
  st.hosts, st.striping = hosts, shallow(st.striping)
  local deleting = s.metadata.deletionTimestamp
  if deleting then
    if not has(s.metadata, FINAL) then disks[k] = nil; return end
    -- Start every local drain before allowing *any* exporter to disappear.
    local started = false
    for _, row in pairs(rows) do
      if row.snapshot and not row.snapshot.metadata.deletionTimestamp then
        row.tx:delete("snapshots", k)
        commit(row.tx, k)
        started = true
      end
    end
    if started then queue(k); return end
  else
    plan(root, rows, st)
  end
  st.striping.uid, st.striping.peers, st.striping.automatic = s.metadata.uid, peers, automatic
  local base = not deleting and parent(root, st)
  local release = deleting
  for _, e in pairs(hosts) do if e.reading then release = false end end
  local retry = deleting or st.striping.phase ~= "Ready"
  -- Commit placement and the source finalizer before crossing tenants. A
  -- retry after any partial fan-out always resumes from this durable layout.
  if not deleting then project(k, root, root, st) end
  for _, row in pairs(rows) do
    if row ~= root and (row.snapshot or not deleting and not row.removing) then
      local closing = row.snapshot and row.snapshot.metadata.deletionTimestamp
      local leaving = not deleting and (row.removing or closing)
      local safe = leaving and evacuated(row, st)
      if leaving then retry = true end -- a spare may gain space without an inventory change
      if safe and not closing then
        row.tx:delete("snapshots", k)
        commit(row.tx, k)
      else
        project(k, root, row, st, base, release or safe)
      end
    end
  end
  if deleting then project(k, root, root, st, nil, release) end
  if retry then queue(k, 10) end
end
