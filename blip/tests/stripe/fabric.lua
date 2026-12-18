-- Independent object stores. Only commits transfer changes between ticks.
local fabric = {generation="active", hosts={}, ordered_hosts={}}
local uid = "11111111-1111-4111-8111-111111111111"
local owner = "blip.tenon.io/stripe-uid"
local node = "compute.tenon.io/node"
local device = "compute.tenon.io/volume-uid"
local host = "hosts.compute.tenon.io/"
local barrier = "blip.tenon.io/stripes"
local name = "save-" .. string.rep("a", 48)
local parent_name = "save-" .. string.rep("b", 48)
local k = "default/" .. name
function key(o) return o.metadata.namespace and o.metadata.namespace .. "/" .. o.metadata.name or o.metadata.name end
function load_fabric() return fabric end
function queue(x) assert(x == k); queued = true end
function copy(t)
  if type(t) ~= "table" then return t end
  local out = {}
  for key, v in pairs(t) do out[key] = copy(v) end
  return out
end
local function merge(dst, patch)
  for key, v in pairs(patch) do
    if v == null then dst[key] = nil
    elseif type(v) == "table" and #v == 0 then dst[key] = merge(dst[key] or {}, v)
    else dst[key] = copy(v) end
  end
  return dst
end

rows = {}
local function join(n)
  local i = #fabric.ordered_hosts + 1
  local h = {name=n, uid="tenant-" .. n, cell=i, endpoint="10.1.0." .. i .. ":51820"}
  fabric.hosts[h.uid], fabric.ordered_hosts[i] = h, h
  rows[n] = {
    host={metadata={name=n, labels={[node]=n}}, status={session=n, ready=true,
      storage={striping=true, publicKey=string.rep(n, 64)}}},
    pool={metadata={uid=n}, status={phase="Ready", freeMiB=100}},
    parent={metadata={uid="parent-" .. n, labels={[owner]="parent-uid"}}, status={striping={uid="parent-uid"}}}
  }
end
for _, n in ipairs({"a", "b", "c", "d"}) do join(n) end
-- The previous save came from a. Its projection at d was the clone input.
rows.a.parent.metadata = {uid="parent-uid"}
rows.d.volume = {metadata={uid="frozen", labels={[node]="d"}}, spec={snapshot=parent_name}}
rows.d.snapshot = {metadata={uid=uid, namespace="default", name=name, annotations={[device]="frozen"}},
  spec={volume="root", striping={cachePolicy="OnDemand", width=3}}}
local commits, conflict = 0, "c"
function begin(tenant)
  local n = assert(fabric.hosts[tenant]).name
  local row, tx = rows[n], {}
  function tx:reads(disk, machine)
    assert(disk[1] == "snapshots" and disk[2] == k and machine[1] == "hosts" and machine[2] == n)
    return copy(row.snapshot), copy(row.host)
  end
  function tx:get(w, key)
    if w == "snapshots" and key == "default/" .. parent_name then
      row.parentReads = (row.parentReads or 0) + 1
      return copy(row.parent)
    end
    assert(w == "volumes" and key == "default/" .. rows.d.snapshot.spec.volume and n == "d")
    return copy(row.volume)
  end
  function tx:list(w, index, v)
    assert(w == "pools" and index == "node" and v == n)
    return {copy(row.pool)}
  end
  function tx:create(w, obj)
    assert(not row.snapshot and w == "snapshots" and key(obj) == k and obj.metadata.labels[owner] == uid)
    obj.metadata.uid = "projection-" .. n
    self.value = obj
  end
  function tx:patch(w, key, patch)
    assert(w == "snapshots" and key == k)
    self.patch = patch.status -- retain the submitted references across the entire fan-out
    self.value = merge(copy(row.snapshot), patch)
  end
  function tx:delete(w, key)
    assert(w == "snapshots" and key == k and row.snapshot.metadata.labels[owner] == uid)
    self.value = copy(row.snapshot)
    self.value.metadata.deletionTimestamp = "now"
  end
  function tx:commit()
    if conflict == n then conflict = nil; return false, 409 end
    row.snapshot, row.patch = copy(self.value), self.patch
    commits = commits + 1
    return true
  end
  return tx
end

function start(volume)
  rows.d.snapshot.spec.volume = volume
  init()
  changed("snapshots", 4, "customer", rows.d.snapshot, false)
  changed("snapshots", 1, "tenant-d", rows.d.snapshot, false)
  assert(not queued)
  changed("snapshots", 4, "tenant-d", rows.d.snapshot, false)
  assert(queued)
  -- A mid-fanout conflict leaves the source pin and placement durable.
  assert(not pcall(reconcile, k))
  assert(rows.d.snapshot.status.volumeSource.uid == "frozen")
  rows.d.volume.metadata.uid = "new"
  reconcile(k)
  rows.a.snapshot.metadata.labels[owner] = "stale"
  assert(not pcall(reconcile, k), "must not adopt a previous same-name replica")
  rows.a.snapshot.metadata.labels[owner] = uid
  for n, row in pairs(rows) do
    local m = row.snapshot.metadata
    assert(m.labels[host .. n] == "true" and m.finalizers[1] == barrier)
    m.finalizers[2] = host .. n
    assert(row.snapshot.status.striping.source == "d" and row.snapshot.status.striping.automatic[n])
  end
  rows.d.volume.metadata.uid = "frozen"
  local st = rows.d.snapshot.status
  st.origin, st.sizeGiB, st.parentUID = "d", 1, "parent-d"
  st.striping.specHash = "frozen-spec"
  rows.b.parent.metadata.labels[owner] = "replacement"
  -- This stale echo cannot complete a slot on behalf of a.
  st.hosts.a = {phase="Stored", shardPool="a", shard=1}
  reconcile(k)
  assert(not st.hosts.d and not rows.d.snapshot.status.hosts.a)
  -- Captured identity is independent of having any reusable blocks.
  assert(rows.a.snapshot.status.parentUID == "parent-uid")
  assert(rows.c.snapshot.status.parentUID == "parent-c")
  assert(not rows.b.snapshot.status.parentUID)
  local a = rows.d.snapshot.metadata.annotations
  a["compute.tenon.io/snapshot-uid"], a["compute.tenon.io/save-parent"] = "parent-d", parent_name
  rows.d.snapshot.status.striping.reuse = {uid="parent-d", full="01", partial="01000000feffffffffffffff"}
  reconcile(k)
  assert(rows.a.snapshot.status.striping.reuse.uid == "parent-uid")
  assert(rows.c.snapshot.status.striping.reuse.uid == "parent-c")
  assert(rows.a.patch.striping.reuse.uid == "parent-uid" and rows.c.patch.striping.reuse.uid == "parent-c")
  assert(rows.d.snapshot.status.striping.reuse.uid == "parent-d")
  assert(not rows.b.snapshot.status.striping.reuse)
  rows.b.parent.metadata.labels[owner] = "parent-uid"
  rows.b.parent.status.striping.uid = "replacement"
  reconcile(k)
  assert(not rows.b.snapshot.status.striping.reuse)
  rows.b.parent.status.striping.uid = "parent-uid"
end

function release_seed()
  rows.d.volume = nil
  rows.d.snapshot.status.striping.reuse = nil
  rows.c.snapshot.status.parentUID = nil -- late projection after release
  reconcile(k)
  for n, row in pairs(rows) do
    local st = row.snapshot.status
    assert(not st.striping.reuse and st.striping.parentUID == "parent-uid")
    assert(st.parentUID == row.parent.metadata.uid)
    assert(st.hosts.a.transfer.replicatedBlocks == 1)
  end
end

function tick(n, phase)
  reconcile(k)
  for _, r in pairs(rows) do assert(r.snapshot.status.striping.phase == phase) end
  local before = commits
  reconcile(k)
  assert(before == commits, "projection must quiesce")
  return rows[n].snapshot
end

function redistribute()
  join("e")
  rows.e.pool.status.freeMiB = 200
  local hashes = string.rep("ff", 1024 * 1024)
  rows.d.snapshot.status.striping.reuse.hashes = hashes
  local spare = tick("e", "Distributing")
  assert(spare.status.parentUID == "parent-e" and not spare.status.striping.reuse)
  assert(rows.e.parentReads == 1, "a spare only needs to pin its parent once")
  spare.metadata.finalizers[2] = host .. "e"
  for _, n in ipairs({"a", "b", "c", "d"}) do
    local st = rows[n].snapshot.status
    assert(st.striping.reuse.hashes == hashes and st.striping.reuse.uid == rows[n].parent.metadata.uid)
  end

  -- The replacement must not see the proof or the slot before the source commits.
  rows.b.host.status.ready, conflict = false, "d"
  assert(not pcall(reconcile, k))
  assert(rows.b.snapshot.status.striping.reuse and not rows.e.snapshot.status.striping.reuse)
  local layout = tick("d", "Distributing").status.striping
  assert(layout.slots[2].node == "e" and layout.slots[2].generation == 2)
  local proof = rows.e.snapshot.status.striping.reuse
  assert(proof.uid == "parent-e" and proof.hashes == hashes)
  assert(rows.b.snapshot.status.parentUID == "parent-b" and not rows.b.snapshot.status.striping.reuse)

  -- A stale acknowledgement can't close the save, nor can a missing local
  -- name on a non-owner after an interrupted fan-out.
  for _, n in ipairs({"a", "e", "c"}) do
    rows[n].snapshot.status.hosts[n] = {phase="Stored", shardPool=n, shard=1}
  end
  tick("d", "Distributing")
  rows.e.snapshot.status.hosts.e.shard, rows.b.snapshot = 2, nil
  reconcile(k)
  local late = rows.b.snapshot.status
  assert(late.striping.phase == "Distributing" and late.parentUID == "parent-b" and not late.striping.reuse)
  tick("d", "Ready")
  rows.d.snapshot.status.striping.reuse = nil
  tick("d", "Ready")
  for _, row in pairs(rows) do
    local st = row.snapshot.status
    assert(not st.striping.reuse and st.parentUID == row.parent.metadata.uid)
  end
end

function evacuate()
  local remove = "azurevm/remove/owner/vm"
  local function mark(n, value)
    local h = fabric.hosts["tenant-" .. n]
    changed("hosts", h.cell, h.uid, rows[n].host, false)
    queued = false
    rows[n].host.metadata.annotations = {["compute.tenon.io/drain"]=value}
    changed("hosts", h.cell, h.uid, rows[n].host, false)
    if value == remove or not value then assert(queued, "removal or resume must wake the disk") end
  end
  local function step()
    reconcile(k)
    return rows.d.snapshot.status.striping
  end
  -- A departed reader is neither a missing name nor a new projection.
  join("e")
  mark("e", remove)
  for _, n in ipairs({"a", "b", "c"}) do
    rows[n].snapshot.status.hosts[n] = {phase="Stored", shardPool=n, shard=1}
  end
  local layout = step()
  assert(layout.phase == "Ready" and not rows.e.snapshot and not layout.automatic.e and not layout.peers.e)
  mark("e", nil)
  layout = step()
  assert(layout.automatic.e and layout.peers.e and rows.e.snapshot.metadata.labels[owner] == uid)
  rows.e.snapshot.metadata.finalizers[2] = host .. "e"
  rows.e.snapshot.metadata.annotations = {["compute.tenon.io/prewarm"]="true"}
  rows.e.snapshot.status.hosts.e = {phase="Hydrating", reading=true, shardPool="e"}
  mark("e", remove)
  assert(step().peers.e and not rows.e.snapshot.metadata.deletionTimestamp)
  assert(not rows.e.snapshot.metadata.annotations["compute.tenon.io/prewarm"])
  assert(rows.a.snapshot.status.hosts.e.reading)
  rows.e.snapshot.status.hosts.e = {phase="Pending", reading=false}
  rows.a.snapshot.status.hosts.a.exports = {{host="e"}}
  step()
  assert(not rows.e.snapshot.metadata.deletionTimestamp)
  rows.a.snapshot.status.hosts.a.exports = nil
  rows.b.snapshot.status.hosts.b.reading = true -- unrelated reader
  step()
  assert(rows.e.snapshot.metadata.deletionTimestamp and rows.e.snapshot.metadata.finalizers[1] == barrier)
  step()
  assert(rows.e.snapshot.metadata.finalizers[1] == host .. "e")
  rows.e.snapshot = nil -- Blip finished its own finalizer
  rows.b.snapshot.status.hosts.b.reading = false
  layout = step()
  assert(not rows.e.snapshot and not layout.automatic.e and not layout.peers.e and not rows.d.snapshot.status.hosts.e)

  -- The root, even outside the ring, must block removal. Neither it nor
  -- the departed cache is a spare. A handoff keeps the existing slot.
  mark("b", "azurevm/handoff/owner/vm")
  assert(step().slots[2].node == "b")
  mark("d", remove)
  mark("b", remove)
  layout = step()
  assert(layout.slots[2].node == "b" and not layout.slots[2].offline and not rows.b.snapshot.metadata.deletionTimestamp)
  assert(rows.d.snapshot.metadata.uid == uid and not rows.d.snapshot.metadata.deletionTimestamp)
  mark("d", nil)
  conflict = "d"
  assert(not pcall(step) and rows.b.snapshot.status.striping.slots[2].node == "b")
  layout = step()
  assert(layout.phase == "Degraded" and layout.slots[2].node == "d" and layout.slots[2].generation == 2)
  rows.d.snapshot.status.hosts.d = {phase="Stored", shardPool="d", shard=1}
  assert(step().phase == "Degraded" and not rows.b.snapshot.metadata.deletionTimestamp)
  rows.d.snapshot.status.hosts.d.shard = 2
  assert(step().phase == "Ready" and not rows.b.snapshot.metadata.deletionTimestamp)
  step()
  assert(rows.b.snapshot.metadata.deletionTimestamp and rows.b.snapshot.metadata.finalizers[1] == barrier)

  -- Resume can race finalization. Don't allocate the terminating copy or
  -- release the bridge while a neighbour is missing its acknowledgement.
  mark("b", nil)
  rows.c.host.status.ready = false
  assert(step().slots[3].node == "c" and rows.b.snapshot.metadata.finalizers[1] == barrier)
  rows.c.host.status.ready = true
  layout = step()
  rows.c.snapshot.status.hosts.c.shard = layout.slots[3].generation
  step(); step()
  assert(rows.b.snapshot.metadata.finalizers[1] == host .. "b")
  rows.b.snapshot = nil
  layout = step()
  assert(rows.b.snapshot.metadata.labels[owner] == uid and layout.automatic.b and layout.slots[2].node == "d")
end

function finish()
  -- Reader handshake, withdrawal and finalizer ordering across tenants.
  rows.b.snapshot.status.hosts.b.reading = true
  reconcile(k)
  assert(rows.a.snapshot.status.hosts.b.reading)
  rows.a.snapshot.status.hosts.a.exports = {{host="b"}}
  reconcile(k)
  assert(rows.b.snapshot.status.hosts.a.exports[1].host == "b")
  rows.a.snapshot.status.hosts.a.exports = nil
  rows.a.host.status.storage.publicKey = rows.b.host.status.storage.publicKey
  reconcile(k)
  assert(rows.d.snapshot.status.striping.phase == "Unavailable")
  assert(not next(rows.d.snapshot.status.striping.peers))
  rows.d.snapshot.metadata.deletionTimestamp = "now"
  reconcile(k); reconcile(k)
  assert(not rows.b.snapshot.status.hosts.a.exports)
  for _, row in pairs(rows) do
    assert(row.snapshot.metadata.deletionTimestamp and row.snapshot.metadata.finalizers[1] == barrier)
  end
  rows.b.snapshot.status.hosts.b.reading = false
  reconcile(k)
  for n, row in pairs(rows) do assert(row.snapshot.metadata.finalizers[1] == host .. n) end
end
