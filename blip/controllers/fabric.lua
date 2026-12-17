-- Only the platform sees the inventory and the cell streams. A node gets
-- routing policy for its own slices and a matching vector of keys.
local NODE, RESOURCE = "compute.tenon.io/node", "blipnodenetworks"
local fabric, managed, hosts, full
local nodes, cells, customers, owners = {}, {}, {}, {}
local waiting = {}

-- The loader has already checked syntax, alignment and disjointness. Send
-- exact inclusive runs, with no ownership information for unrelated ranges.
local function address(s)
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)")
  return (tonumber(a) << 24) | (tonumber(b) << 16) | (tonumber(c) << 8) | tonumber(d)
end

local function compact(ends)
  local starts, runs = {}, array({})
  for ip in pairs(ends) do starts[#starts+1] = ip end
  table.sort(starts)
  for _, ip in ipairs(starts) do
    local last = runs[#runs]
    if last and last[2]+1 == ip then last[2] = ends[ip]
    else runs[#runs+1] = {ip, ends[ip]} end
  end
  return runs
end

-- Each peer costs a kernel task. Above 1024 hosts use a ring in each cell
-- and two direct links per host into each larger cell. Count slots across
-- cells so the reverse edges are spread evenly even for tiny source cells.
local function probes()
  full = #fabric.ordered_hosts <= 1024
  if full then return end
  local function link(a, b)
    if a ~= b then nodes[a].probes[b], nodes[b].probes[a] = true, true end
  end
  local ordered = {}
  for _, cell in pairs(cells) do
    table.sort(cell.names)
    ordered[#ordered+1] = cell
  end
  table.sort(ordered, function(a, b)
    if #a.names == #b.names then return a.id < b.id end
    return #a.names < #b.names
  end)
  local slot = 0
  for i, cell in ipairs(ordered) do
    for j, name in ipairs(cell.names) do
      link(name, cell.names[j % #cell.names + 1])
      for k = i+1, #ordered do
        local other = ordered[k].names
        link(name, other[slot % #other + 1])
        link(name, other[(slot+1) % #other + 1])
      end
      slot = slot + 2
    end
  end
end

function init()
  fabric = load_fabric()
  local reserved, overlay = {}, {}
  for _, h in ipairs(fabric.ordered_hosts) do
    local ip, endpoint = address(h.address), address(h.endpoint)
    overlay[ip], reserved[ip], reserved[endpoint] = ip, ip, endpoint
    nodes[h.name] = {probes = {}, tenants = array({})}
    waiting[h.cell] = true
    local cell = cells[h.cell] or {id = h.cell, names = {}, candidates = {}}
    cells[h.cell], cell.names[#cell.names+1] = cell, h.name
  end
  probes()
  -- Index just the actual slices, sharing each network map among its nodes.
  for _, t in ipairs(fabric.ordered_tenants) do
    if t.peer then
      customers[t.peer.publicKey] = true
      local ip = address(t.peer.endpoint)
      reserved[ip] = ip
    end
    local policy = {networks = t.networks, egress = t.egress, peer = t.peer}
    for name, cidr in pairs(t.networks) do
      local tenants = nodes[name].tenants
      -- Reserve every slice globally. Only mesh tenants get guest routes or neighbor edges.
      if t.egress == "MeshOnly" or t.egress == "Internet" then
        tenants[#tenants+1] = policy
      else
        tenants[#tenants+1] = {networks = {[name] = cidr}, egress = t.egress, peer = t.peer}
      end
      local ip, len = address(cidr), tonumber(cidr:match("(%d+)$"))
      reserved[ip] = ip + (1 << (32-len)) - 1
    end
  end
  managed, hosts = compact(reserved), compact(overlay)
  -- A fresh controller starts with no keys. Let the first replays finish
  -- before replacing live projections. Bound the wait for a stalled cell.
  queue("*", 5)
  return fabric.generation
end

local function bootstrap()
  if not waiting then return end
  waiting = nil
  for name in pairs(nodes) do queue(name) end
end

-- Probe and tenant links are symmetric, so this also computes exactly the
-- recipients of a changed key. Never materialize a fleet-wide tenant clique.
local function neighbors(name, out)
  if full then
    for peer in pairs(nodes) do out[peer] = true end
  else
    for peer in pairs(nodes[name].probes) do out[peer] = true end
    for _, t in ipairs(nodes[name].tenants) do
      for peer in pairs(t.networks) do out[peer] = true end
    end
  end
end

local function wake(changes)
  if waiting then return end
  local dirty = {}
  for name in pairs(changes) do
    dirty[name] = true
    neighbors(name, dirty)
    if full then break end
  end
  for name in pairs(dirty) do queue(name) end
end

-- Remember suppressed candidates too: either owner changing can restore the
-- other, even when they share neither a probe edge nor a tenant.
local function unique(set)
  local first = next(set)
  if first and not next(set, first) then return first end
end

local function update(name, key, changes)
  local old = nodes[name].key
  if old == key then return end
  if old then
    local set = owners[old]
    set[name] = nil
    if not next(set) then owners[old] = nil
    else
      local other = unique(set)
      if other then changes[other] = true end
    end
  end
  if key then
    local set = owners[key] or {}
    local other = unique(set)
    if other then changes[other] = true end
    owners[key], set[name] = set, true
  end
  nodes[name].key, changes[name] = key, true
end

local zero = string.pack("c32", "")
local function candidate(obj, deleted)
  local status = obj.status or {}
  if deleted or (obj.metadata.deletionTimestamp or "") ~= "" or status.ready ~= true
      or status.storageOnly == true then return end
  local k = (status.network or {}).publicKey
  local raw = type(k) == "string" and #k == 44 and base64_decode(k)
  if raw and #raw == 32 and raw ~= zero and not customers[k] then return k end
end

function changed(resource, cell, uid, obj, deleted)
  local h = fabric.hosts[uid]
  if resource ~= "bliphosts" or not h or h.cell ~= cell or key(obj) ~= h.name then return end
  local c, k = cells[cell], candidate(obj, deleted)
  if c.candidates[h.name] == k then return end
  c.candidates[h.name] = k
  if persist then persist(h.name, k) end
  if c.ready then
    local changes = {}
    update(h.name, k, changes)
    wake(changes)
  end
end

-- Restore only candidates, never grants. The watch must certify them again.
function restore(name, k)
  cells[fabric.by_name[name].cell].candidates[name] = k
end

function lifecycle(resource, cell, phase)
  local c = cells[cell]
  if resource ~= "bliphosts" or not c then return end
  -- No grants from a partial replay, or from an earlier connection.
  local changes = {}
  if phase == "ready" then
    for _, name in ipairs(c.names) do update(name, c.candidates[name], changes) end
    c.ready = true
  else
    if c.ready then
      for _, name in ipairs(c.names) do update(name, nil, changes) end
    end
    c.ready = false
    if phase == "reset" then
      if persist then for name in pairs(c.candidates) do persist(name, nil) end end
      c.candidates = {}
    end
  end
  if waiting and phase ~= "reset" then
    waiting[cell] = nil
    if not next(waiting) then bootstrap() end
  else
    wake(changes)
  end
end

local function project(name)
  local h, set, names = fabric.by_name[name], {}, {}
  neighbors(name, set)
  set[name] = nil
  for peer in pairs(set) do names[#names+1] = peer end
  table.sort(names)
  local peers, keys = array({}), array({})
  for i, peer in ipairs(names) do
    local remote, k = fabric.by_name[peer], nodes[peer].key
    peers[i] = {name = peer, address = remote.address, endpoint = remote.endpoint}
    keys[i] = k and unique(owners[k]) and k or ""
  end
  -- Echo the checked local key instead of distributing every customer's
  -- gateway key to every node. A new local key starts in quarantine.
  return {generation = fabric.generation, host = {name = name, uid = h.uid, address = h.address},
          peers = peers, tenants = nodes[name].tenants, managed = managed, hosts = hosts},
         {publicKey = nodes[name].key or "", keys = keys}
end

function reconcile(name)
  if name == "*" then return bootstrap() end
  local tx = begin("")
  -- Fence an in-flight writer from an earlier deployment at commit, too.
  local deployment = tx:get("sandboxdeployments", "default")
  if not deployment or deployment.metadata.deletionTimestamp
      or ((deployment.status or {}).active or {}).uid ~= fabric.generation then return end
  local old = tx:get(RESOURCE, name)
  local spec, status = project(name)
  if not old then
    tx:create(RESOURCE, {apiVersion = "compute.tenon.io/v1alpha1", kind = "BlipNodeNetwork",
      metadata = {name = name, labels = {[NODE] = name}}, spec = spec, status = status})
  else
    assert(not old.metadata.deletionTimestamp and (old.metadata.labels or {})[NODE] == name,
      "invalid or deleting network projection: " .. name)
    local patch = {}
    if json_encode(old.spec) ~= json_encode(spec) then patch.spec = spec end
    if json_encode(old.status) ~= json_encode(status) then patch.status = status end
    if not next(patch) then return end
    tx:patch(RESOURCE, name, patch)
  end
  local ok, code = tx:commit()
  if not ok then error("committing network for " .. name .. ": " .. code) end
end
