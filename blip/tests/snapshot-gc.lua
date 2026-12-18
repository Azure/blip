-- Exercise GC against indexed reads with separate membership
-- and object versions. Watch delivery is optional, including after a crash.
local dir = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
local SNAP, SOURCE, ORIGIN = "snapshots", "compute.tenon.io/volume-uid", "compute.tenon.io/snapshot-uid"
local SAVE, PIN = "compute.tenon.io/save-uid", "compute.tenon.io/pin"
local RETIRE, HOST = "compute.tenon.io/retire-snapshot-uid", "hosts.compute.tenon.io/"
local HOLD = "compute.tenon.io/snapshot-gc"
local ATTEMPT, PARENT = "compute.tenon.io/save-attempt", "compute.tenon.io/save-parent"
local REPLICA, BRIDGE = "blip.tenon.io/stripe-uid", "blip.tenon.io/stripes"
local NODE = "compute.tenon.io/node"
local db, rev, race, lost, queued = {}, 0
local full_pool, removing = "d"
null = {}
function queue(k) queued = k end
function plain_find(s, text) return s:find(text, 1, true) end
local function clone(t)
  if type(t) ~= "table" or t == null then return t end
  local c = {}
  for k, v in pairs(t) do c[k] = clone(v) end
  return c
end
-- The scripts only use JSON encoding for equality here.
function json_encode(t)
  if type(t) ~= "table" then return string.format("%q", t) end
  local parts = {}
  for k, v in pairs(t) do parts[#parts+1] = string.format("%q=%s", k, json_encode(v)) end
  table.sort(parts)
  return "{"..table.concat(parts, ",").."}"
end
local function merge(o, patch)
  for k, v in pairs(patch) do
    if v == null then o[k] = nil
    elseif type(v) == "table" and #v == 0 and k ~= "finalizers" then
      o[k] = o[k] or {}
      merge(o[k], v)
    else o[k] = clone(v) end
  end
end
local function bump(o)
  rev = rev + 1
  o.metadata.resourceVersion = tostring(rev)
  return o
end
local function uuid() return string.format("11111111-1111-4111-8111-%012x", rev+1) end
local function row(name, uid)
  return bump({metadata={namespace="default", name=name, uid=uid or name.."-uid", annotations={}}, spec={}})
end
local function records(tenant, resource)
  db[tenant] = db[tenant] or {}
  local t = db[tenant]
  t[resource] = t[resource] or {}
  return t[resource]
end
local function put(tenant, resource, o)
  records(tenant, resource)["default/"..o.metadata.name] = o
  return o
end
local function disk(name, parent, node)
  local s = row(name)
  local a, id = s.metadata.annotations, s.metadata.uid
  node = node or "a"
  s.metadata.labels, s.metadata.finalizers = {[HOST..node]="true"}, {HOST..node}
  a[SOURCE], a[SAVE] = id.."-src", id
  s.spec.volume = name.."-vol"
  s.status = {sizeGiB=1, origin=node, volumeSource={node=node, uid=a[SOURCE]},
    parentUID=parent and parent.metadata.uid, hosts={[node]={phase="Ready", copied=100}}}
  return s
end
local function stripe(s)
  s.spec.striping = {cachePolicy="OnDemand"}
  local slots = {}
  s.status.striping = {source=s.status.origin, phase="Ready", generation=3, slots=slots, automatic={}}
  s.metadata.finalizers = {}
  for i, node in ipairs({"a", "b", "c"}) do
    slots[i] = {node=node, generation=i}
    s.metadata.labels[HOST..node], s.metadata.finalizers[i] = "true", HOST..node
    s.status.hosts[node] = {phase="Stored", shard=i, shardPool="pool-"..node}
  end
end
local function check_key(k) assert(k:match("^default/[^/]+$")) end
local function membership(rows)
  local keys = {}
  for k in pairs(rows) do keys[#keys+1] = k end
  table.sort(keys)
  return table.concat(keys, ",")
end
function begin(tenant)
  local tx, checks, writes, listed = {}, {}, {}, {}
  function tx:list(r, ix, ns)
    if r == "pools" then
      assert(ix == "node" and ns == load_fabric().hosts[tenant].name)
      return {{metadata={uid="pool-"..ns}, status={phase="Ready", freeMiB=ns == full_pool and 0 or 100}}}
    end
    assert(ix == "gc-"..r and ns == "default")
    assert(not listed[r], "duplicate indexed read: "..r)
    listed[r] = true
    local rows, list = records(tenant, r), {}
    local before = membership(rows)
    checks[#checks+1] = function() return membership(rows) == before end
    for _, o in pairs(rows) do list[#list+1] = clone(o) end
    return list
  end
  function tx:expect(r, k, rv)
    check_key(k)
    checks[#checks+1] = function()
      local o = records(tenant, r)[k]
      return o and o.metadata.resourceVersion == rv
    end
  end
  function tx:get(r, k)
    if r == "hosts" then
      assert(k == load_fabric().hosts[tenant].name)
      if k == "f" then return nil end -- enrolled before its first VM boot
      local drain = k == removing and {["compute.tenon.io/drain"]="azurevm/remove/owner/vm"} or nil
      return {metadata={name=k, labels={[NODE]=k}, annotations=drain}, status={session=k, ready=true,
        storage={striping=true, publicKey=string.rep(k, 64)}}}
    end
    check_key(k)
    local o = records(tenant, r)[k]
    if o then self:expect(r, k, o.metadata.resourceVersion) end
    return clone(o)
  end
  function tx:reads(...)
    local result = {}
    for i, req in ipairs({...}) do result[i] = self:get(table.unpack(req)) end
    return table.unpack(result, 1, select("#", ...))
  end
  function tx:create(r, o)
    assert(r == SNAP and o.metadata.labels[REPLICA])
    writes[#writes+1] = function()
      assert(not records(tenant, r)["default/"..o.metadata.name])
      o.metadata.uid = uuid()
      put(tenant, r, bump(clone(o)))
    end
  end
  function tx:patch(r, k, patch)
    assert(r == SNAP or r == "sandboxplacements")
    writes[#writes+1] = function()
      local o = bump(records(tenant, r)[k])
      merge(o, patch)
      if o.metadata.deletionTimestamp and #(o.metadata.finalizers or {}) == 0 then records(tenant, r)[k] = nil end
    end
  end
  function tx:delete(r, k)
    assert(r == SNAP or r == "sandboxplacements")
    writes[#writes+1] = function()
      local o = bump(records(tenant, r)[k])
      assert(not o.metadata.deletionTimestamp and #o.metadata.finalizers > 0)
      o.metadata.deletionTimestamp = "now"
    end
  end
  function tx:commit()
    if race then local fn = race; race = nil; fn(tenant) end
    for _, check in ipairs(checks) do if not check() then return false, 409 end end
    for _, write in ipairs(writes) do write() end
    if lost then lost = nil; return false, 503 end
    return true
  end
  return tx
end

dofile(dir.."lib/lineage.lua")
-- Exercise lineage guards in one transaction before testing cross-host GC.
local function standalone()
  local tx = begin("platform")
  local read, nodes = lineage.reader(tx, "default"), {}
  for _, s in ipairs(read(SNAP)) do
    nodes[s.metadata.uid] = {disk=s, parent=s.status.parentUID}
  end
  lineage.compact(nodes)
  for _, v in pairs(nodes) do
    local s = v.disk
    if not v.fork and (v.auto or lineage.requested(s)) and lineage.unused(read, s) then
      tx:delete(SNAP, "default/"..s.metadata.name)
      break
    end
  end
  return tx:commit()
end
local function chain(n)
  db = {}
  local rows = {}
  for i = 1, n do rows[i] = put("platform", SNAP, disk("save-"..i, rows[i-1])) end
  return rows
end
local function live(s) return not s.metadata.deletionTimestamp end
local chain16 = chain(16)
assert(standalone() and live(chain16[1]))
local first, second = chain16[1], chain16[2]
local tip = put("platform", SNAP, disk("next", chain16[16]))
first.metadata.annotations[PIN] = "true"
assert(standalone() and live(first))
first.metadata.annotations[PIN] = nil
-- A name hint cannot bridge a missing UID, a cycle or a replacement.
second.status.ancestors = {first.metadata.name}
second.status.parentUID = "someone-else"
assert(standalone() and live(first))
second.status.parentUID, first.status.parentUID = first.metadata.uid, tip.metadata.uid
assert(standalone() and live(first))
first.status.parentUID = nil
tip.metadata.annotations[SAVE] = "previous"
assert(standalone() and live(first))
tip.metadata.annotations[SAVE] = tip.metadata.uid
stripe(tip)
local layout, e = tip.status.striping, tip.status.hosts.b
for _, change in ipairs({{layout, "phase", "Degraded"}, {layout, "reuse", {uid=first.metadata.uid}},
    {layout.slots[1], "offline", true}, {layout.slots[2], "node", "a"}, {e, "shard", 1},
    {e, "reading", true}, {e, "exports", {{host="x"}}}, {e, "phase", "Copying"},
    {tip.metadata, "finalizers", {HOST.."a"}}}) do
  local obj, field, value = table.unpack(change)
  local old = obj[field]
  obj[field] = value
  assert(standalone() and live(first), field)
  obj[field] = old
end
-- An automatic label alone doesn't activate an off-ring reader. Once Blip
-- claims it, both its finalizer and a settled report are required.
tip.metadata.labels[HOST.."d"] = "true"
assert(not lineage.settled(tip))
layout.automatic.d = true
assert(lineage.settled(tip))
layout.slots[4] = {node="d", generation=3}
assert(not lineage.settled(tip), "an automatic slot still needs a shard")
layout.slots[4] = nil
tip.metadata.finalizers[4] = HOST.."d"
assert(not lineage.settled(tip))
tip.status.hosts.d = {phase="Pending", reading=false}
layout.automatic.d = nil
assert(standalone() and live(first))
layout.automatic.d = true
local unrelated = put("platform", SNAP, disk("unrelated"))
local replica = unrelated.status.hosts.a
replica.phase, replica.base = "Pending", first.metadata.name
assert(standalone() and live(first))
replica.phase, replica.exports = "Ready", {{base=first.metadata.name}}
assert(standalone() and live(first))
replica.exports = nil
-- Both new readers and edits to previously unrelated objects conflict.
race = function(t) put(t, "volumes", row("reader")) end
assert(not standalone() and live(first))
race = function(t)
  local v = bump(records(t, "volumes")["default/reader"])
  v.spec.snapshot = first.metadata.name
end
assert(not standalone() and live(first))
assert(standalone() and live(first))
records("platform", "volumes")["default/reader"] = nil
assert(standalone() and not live(first) and live(second))
records("platform", SNAP)["default/save-1"] = nil
assert(standalone() and live(second))
put("platform", SNAP, disk("next-again", tip))
assert(standalone() and not live(second))

-- Both edges of a fork survive multiple collection passes; a long branch
-- can still shed old intermediates without making its sibling look linear.
local branch = chain(20)
local sibling = put("platform", SNAP, disk("sibling", branch[1]))
assert(standalone() and live(branch[1]) and live(branch[2]) and live(sibling) and not live(branch[3]))
records("platform", SNAP)["default/save-3"] = nil
assert(standalone() and live(branch[1]) and live(sibling) and not live(branch[4]))

local pinned = chain(18)
pinned[1].metadata.annotations[PIN] = "true"
assert(standalone() and live(pinned[1]) and not live(pinned[2]))

-- UID-addressed retirement works even when there is no long lineage.
local old = chain(1)[1]
old.metadata.annotations[RETIRE] = "old-uid"
assert(standalone() and live(old))
old.metadata.annotations[RETIRE] = old.metadata.uid
local name, uid, volume = old.metadata.name, old.metadata.uid, old.spec.volume
local CLAIM, VM = "virtualmachineclaims", "virtualmachines"
for _, edge in ipairs({{"volumes", {snapshot=name}}, {"volumes", {}, {[ORIGIN]=uid}},
    {"volumes", {}, {}, {snapshotUID=uid}}, {CLAIM, {disks={{save=name}}}},
    {CLAIM, {}, {[ORIGIN.."-2"]=uid}}, {CLAIM, {}, {["compute.tenon.io/claim-disks"]='"snapshot"="save-1"'}},
    {CLAIM, {}, {["compute.tenon.io/claim-attached-1"]=old.status.volumeSource.uid}},
    {VM, {disks={{volume=volume}}}}, {VM, {}, {}, {volumes={volume}}},
    {"virtualmachinepools", {sandboxImage=name}}}) do
  local ref = put("platform", edge[1], row("ref"))
  ref.spec, ref.metadata.annotations, ref.status = edge[2], edge[3], edge[4]
  assert(standalone() and live(old), edge[1])
  records("platform", edge[1])["default/ref"] = nil
end
assert(standalone() and not live(old))

-- Fixed SHA-256 inputs and digests keep the wire names independent of the
-- synthetic hashes below. See unit/claim.rs, placement.rs and stripe/dst.rs.
dofile(dir.."lib/naming.lua")
do
  local digests = {
    ["origin/sandbox/7"] = "68c0abdba31d36a15416e46343f578ae562d9bcd8082e3d851283705792d06c6",
    ["origin-a/uid-1/9223372036854775807"] = "ca61c2c27c5d5eb1ec6ce0a6ce50064aa9dd457f4cf853c8ad6884451f7b5dcb",
    ["origin-a/origin-a-tools"] = "d191419b689ac11d7480d45d17f9b3295bd7735df70efaafad851fbfa966face",
  }
  function sha256(input) return assert(digests[input], input) end
  assert(naming.claim("origin", "sandbox", 7) == "sb-68c0abdba31d36a15416e46343f578ae562d9bcd8082e3d8")
  local last = "sb-ca61c2c27c5d5eb1ec6ce0a6ce50064aa9dd457f4cf853c8"
  assert(naming.claim("origin-a", "uid-1", math.maxinteger) == last)
  assert(naming.claim("origin-a", "uid-1", tostring(math.maxinteger)) == last)
  assert(naming.backing("origin-a", "origin-a-tools") == "save-d191419b689ac11d7480d45d17f9b3295bd7735df70efaaf")
  assert(naming.volume("sb-box", "root") == "sb-box-root")
  assert(naming.volume("sb-box", "app-data") == "sb-box.disk-app-data-v.vol")
  assert(naming.volume("sb-box-app", "data") == "sb-box-app-data")
  assert(naming.volume("sb-box", "-data-") == "sb-box.disk--data--v.vol")
end

-- Deterministic test identities; exercise the real name derivation, pin,
-- cross-tenant admission fence, conflict handling and finalizer ordering.
local hashes, serial = {}, 0
function sha256(value)
  if not hashes[value] then
    serial = serial + 1
    hashes[value] = string.format("%048x%016x", serial, serial)
  end
  return hashes[value]
end
local fabric = {generation="fleet", hosts={}, by_name={}, ordered_hosts={},
  tenants={customer={networks={a=true, b=true}, class="small", image="gold", pool="small"}}}
for i, uid in ipairs({"west", "east", "storage", "spare", "mirror", "cold"}) do
  local h = {uid=uid, name=string.char(96+i), cell=i, endpoint="10.0.1."..i..":51820"}
  fabric.hosts[uid], fabric.by_name[h.name], fabric.ordered_hosts[i] = h, h, h
end
function load_fabric() return fabric end
local function start()
  dofile(dir.."snapshot-gc.lua")
  assert(init() == "fleet")
end
local function backing(p) return naming.backing("customer", p.metadata.uid) end
local function run() reconcile("customer") end
db, queued = {}, nil
start()
local p = put("customer", SNAP, row("public"))
local d = put("west", SNAP, disk(backing(p)))
p.spec.volume, p.metadata.annotations[ATTEMPT] = "writer", "70000"
p.status = {phase="Ready", origin="west", sizeGiB=1, disk="my-data", backingUID=d.metadata.uid}
changed(SNAP, 1, "west", d)
assert(not queued)
changed(SNAP, 0, "customer", p)
assert(queued == "customer")
p.metadata.annotations[RETIRE] = p.metadata.uid
-- A name match cannot make a noncanonical or overflowing attempt valid.
for _, attempt in ipairs({"0", "070000", "+70000", "9223372036854775808"}) do
  p.metadata.annotations[ATTEMPT] = attempt
  d.spec.volume = naming.volume(naming.claim("customer", "writer", attempt), "my-data")
  run()
  assert(not p.metadata.finalizers and live(d), attempt)
end
p.metadata.annotations[ATTEMPT] = "70000"
d.spec.volume = naming.volume(naming.claim("customer", "writer", 70000), "my-data")
for _, change in ipairs({{d.status.volumeSource, "uid", "unproven"}, {p.status, "backingUID", "replacement"},
    {p.status, "disk", "root"}, {p.metadata.annotations, ATTEMPT}, {p.metadata.annotations, ATTEMPT, "2"},
    {d.metadata.labels, REPLICA, d.metadata.uid}, {d.metadata.annotations, SAVE},
    {d.metadata.annotations, SAVE, "previous"}}) do
  local obj, field, value = table.unpack(change)
  local old = obj[field]
  obj[field] = value
  run()
  assert(not p.metadata.finalizers and live(d), field)
  obj[field] = old
end
run()
assert(p.metadata.finalizers[1] == HOLD and live(p) and live(d))
local private = d.metadata.name
for _, edge in ipairs({{"customer", "sandboxes", {snapshot=p.metadata.name}},
    {"customer", "sandboxes", {disks={{snapshot=p.metadata.name}}}},
    {"customer", "sandboxes", {}, {sources={root=p.metadata.uid}}},
    {"customer", "sandboxplacements", {offer={disks={{save=private}}}}},
    {"customer", "sandboxplacements", {offer={}, saves={root=p.metadata.name}}},
    {"west", "sandboxattempts", {offer={disks={{snapshot=private}}}}},
    {"west", "volumes", {snapshot=private}}}) do
  local ref = put(edge[1], edge[2], row("ref"))
  ref.spec, ref.status = edge[3], edge[4]
  run()
  assert(live(p) and live(d), edge[2])
  records(edge[1], edge[2])["default/ref"] = nil
end
race = function(t)
  assert(t == "customer")
  put(t, "sandboxes", row("late")).spec.save = p.metadata.name
end
assert(not pcall(run) and live(p) and live(d))
records("customer", "sandboxes")["default/late"] = nil
run()
assert(not live(p) and live(d) and p.status.origin == "west")
start()
local uid = d.metadata.uid
d.metadata.uid, d.metadata.annotations[SAVE] = "replacement", "replacement"
run()
assert(live(d))
d.metadata.uid, d.metadata.annotations[SAVE] = uid, uid
put("west", CLAIM, row("late")).metadata.annotations[ORIGIN.."-1"] = uid
run()
assert(live(d))
records("west", CLAIM)["default/late"] = nil
race = function(t)
  assert(t == "west")
  bump(d).status.hosts.a.reading = true
end
assert(not pcall(run) and live(d))
d.status.hosts.a.reading = false
lost = true
assert(not pcall(run) and not live(d))
start()
run()
local pk = "default/"..p.metadata.name
assert(records("customer", SNAP)[pk] and p.metadata.finalizers[1] == HOLD)
records("west", SNAP)["default/"..private] = nil
p.status.backingUID = "replacement"
run()
assert(records("customer", SNAP)[pk])
p.status.backingUID = uid
run()
assert(not records("customer", SNAP)[pk])

-- Drive the actual bridge, Closed handoff and GC against six independent
-- infra stores. a and b alternate as writers, c and e only store shards,
-- d is a released reader, and f has never run Blip.
db = {}
local function key(o) return o.metadata.namespace and o.metadata.namespace.."/"..o.metadata.name or o.metadata.name end
local bridge = setmetatable({key=key, copy=clone, array=function(t) return t end, queue=function() end}, {__index=_G})
for _, path in ipairs({"lib/stripes.lua", "fabric-stripes.lua"}) do assert(loadfile(dir..path, "t", bridge))() end
assert(bridge.init() == "fleet")
dofile(dir.."lib/handoff.lua")
local function local_copy(tenant, name) return records(tenant, SNAP)["default/"..name] end
local function capture(host, claim, input, output, serial)
  local parent = input and assert(local_copy(host.uid, input))
  local volume = naming.volume(claim, serial)
  local vol = put(host.uid, "volumes", row(volume, uuid()))
  vol.metadata.labels = {[NODE]=host.name}
  vol.spec.snapshot = input
  vol.status = {phase="Ready", snapshotUID=parent and parent.metadata.uid}
  local s = put(host.uid, SNAP, row(output, uuid()))
  s.metadata.annotations = {[SOURCE]=vol.metadata.uid, [ORIGIN]=vol.status.snapshotUID, [PARENT]=input}
  s.spec = {volume=volume, striping={cachePolicy="OnDemand"}}
  local k = key(s)
  bridge.reconcile(k)
  local st = s.status
  assert(st.volumeSource.uid == vol.metadata.uid and #st.striping.slots == 4)
  st.origin, st.sizeGiB, st.parentUID = host.name, serial == "root" and 2 or 1, vol.status.snapshotUID
  st.striping.specHash = sha256(json_encode(s.spec))
  if parent and parent.spec.striping then
    assert(parent.metadata.labels[REPLICA] and parent.metadata.uid ~= parent.metadata.labels[REPLICA])
    -- Exercise both translated reuse and a full copy without a reuse proof.
    if serial == "root" then st.striping.reuse = {uid=st.parentUID, full="01"} end
  end
  for _, h in ipairs(fabric.ordered_hosts) do
    local r = assert(local_copy(h.uid, output))
    assert(r.metadata.finalizers[1] == BRIDGE and r.metadata.labels[HOST..h.name] == "true")
    if h.name ~= "f" then
      r.metadata.finalizers[2] = HOST..h.name
      r.status.hosts[h.name] = h.name == "d" and {phase="Pending", reading=false}
        or {phase="Stored", shard=1, shardPool="pool-"..h.name, reading=false, copied=50, exports={}}
    end
  end
  bridge.reconcile(k)
  assert(st.striping.phase == "Ready")
  if st.striping.reuse then
    local remote = local_copy("storage", output)
    assert(remote.status.striping.reuse.uid == local_copy("storage", input).metadata.uid)
    st.striping.reuse = nil
    bridge.reconcile(k)
    assert(not remote.status.striping.reuse)
    assert(not (remote.metadata.annotations or {})[SAVE] and remote.metadata.labels[REPLICA] == s.metadata.uid)
  end
  -- The bridge translates the parent pin even when there are no reusable blocks.
  local base = parent and parent.spec.striping and assert(local_copy("storage", input))
  assert(local_copy("storage", output).status.parentUID == (base and base.metadata.uid))
  s.metadata.annotations[SAVE] = s.metadata.uid
  records(host.uid, "volumes")[key(vol)] = nil
  return s
end

put("west", SNAP, row("gold")).spec.image = "seed"
local saves = {}
local function generation(i)
  local host = fabric.ordered_hosts[1+(i-1)%2]
  local box, writer, attempt = "box-"..i, "writer-"..i, i+1
  local placement = put("customer", "sandboxplacements", row(box))
  placement.metadata.finalizers = {"compute.tenon.io/sandbox"}
  local offer = {origin="customer", sandbox=writer, name=box, attempt=attempt, destination=host.uid,
    pool="small", class="small", image="gold", disks={}}
  placement.spec = {phase="Closed", offer=offer, saves={}, readyClaimUID="served-"..i}
  local claim = naming.claim("customer", writer, attempt)
  saves[i] = {}
  for j, serial in ipairs({"root", "my-data"}) do
    local p = put("customer", SNAP, row(serial.."-"..i, uuid()))
    p.spec.volume, p.status = writer, {phase="Pending", disk=serial}
    placement.spec.saves[serial] = p.metadata.name
    local input = i > 1 and saves[i-1][j].name or j == 1 and "gold" or nil
    local name = backing(p)
    offer.disks[j] = {name=serial, snapshot=input, sizeGiB=not input and 1 or nil, save=name}
    saves[i][j] = {public=p, name=name, source=capture(host, claim, input, name, serial)}
  end
  local work = {origin="customer", uid=writer, name=box, namespace="default", key=key(placement)}
  local cap = {release=function() end}
  assert(place(work, fabric, cap) == "now" and place(work, fabric, cap) == "done")
  for _, pair in ipairs(saves[i]) do
    local p, s = pair.public, pair.source
    assert(p.status.phase == "Ready" and p.status.origin == host.uid and p.status.backingUID == s.metadata.uid)
    assert(p.metadata.annotations[ATTEMPT] == tostring(attempt) and p.status.sizeGiB == s.status.sizeGiB)
  end
  run() -- adopt the two captures
end

for i = 1, 16 do generation(i) end
run()
local root, data = table.unpack(saves[1])
assert(live(root.public) and live(data.public) and live(root.source) and live(data.source))
data.public.metadata.annotations[PIN] = "true"
generation(17)
local east, shard = local_copy("east", root.name), local_copy("storage", root.name)
local spare = local_copy("spare", saves[17][1].name)
local cold = local_copy("cold", root.name)
assert(cold.status.striping.automatic.f and not cold.status.striping.peers.f
  and not cold.status.hosts.f and #cold.metadata.finalizers == 1 and cold.metadata.finalizers[1] == BRIDGE)
local child = saves[2][1].source
assert(child.status.parentUID == east.metadata.uid and east.metadata.uid ~= root.source.metadata.uid)
local function blocked(reason)
  run()
  assert(live(root.public) and live(root.source) and live(data.public), reason)
end
for _, change in ipairs({{east.metadata, "uid", "replaced"}, {east.metadata.labels, REPLICA, "replaced"},
    {east.status.striping, "uid", "replaced"}, {east.status.striping, "specHash", "stale"},
    {east.spec, "volume", "another"}, {shard.metadata.labels, HOST.."c", "false"},
    {shard.metadata, "finalizers", {BRIDGE}}, {root.source.metadata, "finalizers", {HOST.."a", "other"}},
    {shard.status.hosts.c, "shardPool", "replaced"}, {shard.status.hosts.c, "exports", {{host="b"}}},
    {spare.status.hosts.d, "reading", true}, {spare.status.striping, "reuse", {uid="busy"}},
    {spare.status.striping.automatic, "d", false}, {spare.status, "parentUID", "replaced"},
    {records("cold", SNAP), key(cold)}, {cold.metadata, "deletionTimestamp", "now"},
    {cold.metadata, "annotations", {[PIN]="true"}}, {cold.metadata.labels, REPLICA, "other"},
    {cold.metadata, "finalizers", {}}, {cold.metadata, "finalizers", {BRIDGE, HOST.."f"}},
    {cold.status.striping.automatic, "f", false}, {cold.status.striping, "specHash", "other"},
    {cold.status.hosts, "f", {phase="Pending", reading=false}},
    {root.source.status.hosts, "f", {phase="Pending", reading=false}},
    {cold.status.hosts.b, "reading", true}, {cold.status.hosts.a, "exports", {{host="f"}}},
    {child.metadata.annotations, ORIGIN}, {child.metadata.annotations, PARENT, "other"},
    {child.status, "parentUID", root.source.metadata.uid}, {child.metadata.annotations, SAVE, "previous"}}) do
  local obj, field, value = table.unpack(change)
  local old = obj[field]
  queued, obj[field] = nil, value
  blocked(field)
  if field == "reading" then assert(queued == "customer", "must retry a passive reader") end
  obj[field] = old
end
for _, edge in ipairs({{"east", "sandboxattempts", {offer={disks={{name="root", snapshot=root.name}}}}},
    {"east", CLAIM, {disks={{snapshot=root.name}}}}, {"east", CLAIM, {}, {[ORIGIN.."-1"]=east.metadata.uid}},
    {"east", "volumes", {}, {[ORIGIN]=east.metadata.uid}},
    {"storage", "volumes", {}, {}, {snapshotUID=shard.metadata.uid}},
    {"cold", "volumes", {}, {}, {snapshotUID=cold.metadata.uid}},
    {"cold", "sandboxattempts", {offer={image=root.name}}},
    {"spare", SNAP, {}, {}, {striping={reuse={uid=local_copy("spare", root.name).metadata.uid}}}},
    {"storage", SNAP, {}, {[ORIGIN]=shard.metadata.uid}, {parentUID=shard.metadata.uid}}}) do
  local ref = put(edge[1], edge[2], row("draining"))
  ref.spec, ref.metadata.annotations, ref.status = edge[3], edge[4], edge[5]
  ref.metadata.deletionTimestamp = "now"
  blocked(edge[2])
  records(edge[1], edge[2])[key(ref)] = nil
end

local function drain(pair, hold_spare)
  local s = pair.source
  assert(not live(pair.public) and not live(s))
  bridge.reconcile(key(s))
  bridge.reconcile(key(s))
  for _, h in ipairs(fabric.ordered_hosts) do
    local r = local_copy(h.uid, pair.name)
    if h.name == "f" or h.name == removing then
      assert(not r, "no local Blip to finalize")
    else
      assert(not live(r) and #r.metadata.finalizers == 1 and r.metadata.finalizers[1] == HOST..h.name)
      if not hold_spare or h.name ~= "d" then records(h.uid, SNAP)[key(s)] = nil end
    end
  end
end
local function retire(pair)
  local p, s = pair.public, pair.source
  run()
  assert(not live(p) and live(s) and p.metadata.finalizers[1] == HOLD)
  start() -- no watch or in-memory state needed to resume
  local late = put("east", "volumes", row("late"))
  late.status = {snapshotUID=local_copy("east", pair.name).metadata.uid}
  run()
  assert(live(s))
  records("east", "volumes")[key(late)] = nil
  run()
  drain(pair, true)
  run()
  assert(local_copy("customer", p.metadata.name), "waiting for remote Blip")
  records("spare", SNAP)[key(s)] = nil
  run()
  assert(not local_copy("customer", p.metadata.name))
end
retire(root)
assert(live(data.public))
data.public.metadata.annotations[PIN] = nil
retire(data)
local function retained()
  for i, disks in ipairs(saves) do
    for _, pair in ipairs(disks) do
      local function check(s)
        if i <= #saves-16 then assert(not s) else assert(s and live(s)) end
      end
      check(local_copy("customer", pair.public.metadata.name))
      for _, h in ipairs(fabric.ordered_hosts) do check(local_copy(h.uid, pair.name)) end
    end
  end
end
retained()
-- Both runs advance together with no pins, explicit requests or watch events.
generation(18)
for _ = 1, 8 do
  queued = nil
  run()
  for _, pair in ipairs(saves[2]) do
    if not live(pair.source) and local_copy("east", pair.name) then drain(pair) end
  end
  if not queued then break end
end
assert(not queued)
retained()

-- Explicit retirement races c's evacuation. Moving its slot to d requires a
-- fresh acknowledgement before the bridge can withdraw c's assignment.
local last = saves[18][1]
local s, p = last.source, last.public
local leaving, replacement = local_copy("storage", last.name), local_copy("spare", last.name)
local function waiting(reason)
  run()
  assert(live(p) and live(s), reason)
end
full_pool, removing = nil, "c"
p.metadata.annotations[RETIRE] = p.metadata.uid
bridge.reconcile(key(s))
local ring = s.status.striping
assert(ring.phase == "Degraded" and ring.slots[3].node == "d")
waiting("incomplete replacement")
replacement.status.hosts.d = {phase="Stored", shard=ring.slots[3].generation, shardPool="pool-d", reading=false}
bridge.reconcile(key(s))
assert(ring.phase == "Ready")
bridge.reconcile(key(s))
assert(not live(leaving))
waiting("terminating projection")
bridge.reconcile(key(s))
assert(#leaving.metadata.finalizers == 1 and leaving.metadata.finalizers[1] == HOST.."c")
records("storage", SNAP)[key(s)] = nil
waiting("bridge still advertises c")
bridge.reconcile(key(s))
assert(not ring.automatic.c and not ring.peers.c and not s.status.hosts.c)

-- Even without a local Snapshot, attempts, pinned names and transfers in
-- that tenant still count, including readers seen after the public fence.
for _, edge in ipairs({{"sandboxattempts", {offer={disks={{snapshot=last.name}}}}},
    {CLAIM, {disks={{snapshot=last.name}}}}, {CLAIM, {}, nil, {[ORIGIN.."-1"]=leaving.metadata.uid}},
    {SNAP, {}, {striping={reuse={uid=leaving.metadata.uid}}}},
    {SNAP, {}, {hosts={c={phase="Copying", base=last.name}}}}}) do
  local ref = put("storage", edge[1], row("draining"))
  ref.spec, ref.status, ref.metadata.annotations = edge[2], edge[3], edge[4]
  waiting(edge[1])
  records("storage", edge[1])[key(ref)] = nil
end
run()
assert(not live(p) and live(s))
local late = put("storage", "volumes", row("late"))
late.spec.snapshot = last.name
run()
assert(live(s))
-- An edit to the spec cannot erase the original binding. A pin to another
-- extant local Snapshot, on the other hand, is unambiguous.
late.spec.snapshot = saves[18][2].name
late.status = {snapshotUID=leaving.metadata.uid}
run()
assert(live(s))
late.status.snapshotUID = local_copy("storage", late.spec.snapshot).metadata.uid
run()
drain(last)
run()
assert(not local_copy("customer", p.metadata.name))
