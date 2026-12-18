-- Each claim is reconciled by its own key, and each pool by its own. A claim owns the objects 1:1
-- with it: its VM (named in its binding), its Volumes (named for its disks), and the Snapshots it
-- starts from or saves to; its round reads and commits only those. A pool owns the parked VMs,
-- the interfaces, the addresses and its status, and is reconciled when one of them changes, or
-- when a claim binds or releases a VM. A sandbox pool also gates binds on its current policy,
-- host session and capacity. Pool status is published under a key of its own.
local VERSION = "compute.tenon.io/v1alpha1"
local POOL, CLAIM = "compute.tenon.io/pool", "compute.tenon.io/claim"
local NODE, PROVIDER = "compute.tenon.io/node", "compute.tenon.io/provider"
local HOSTS, TEMPLATE = "hosts.compute.tenon.io/", "compute.tenon.io/template"
local PARKED_AT = "compute.tenon.io/parked-at"
local FINALIZER = "compute.tenon.io/pool"
local BLIP = "compute.tenon.io/blip"
local OWNER, SOURCE = "compute.tenon.io/claim-uid", "compute.tenon.io/volume-uid"
local ATTEMPT, FENCE = "compute.tenon.io/sandbox-attempt", "compute.tenon.io/sandbox-fence"
local VM, VMUID = "compute.tenon.io/claim-vm", "compute.tenon.io/claim-vm-uid"
local IFUID = "compute.tenon.io/claim-interface-uid"
local DISKS, NAMES = "compute.tenon.io/claim-disks", "compute.tenon.io/volume-names"
local IDENTITY = "compute.tenon.io/claim-identity"
local ATTACHED = "compute.tenon.io/claim-attached"
local STOP = "compute.tenon.io/claim-stop-token"
local ORIGIN, POLICY = "compute.tenon.io/snapshot-uid", "compute.tenon.io/snapshot-striping"
local WIDTH = "compute.tenon.io/stripe-width"
local STRIPING = "compute.tenon.io/sandbox-striping"
local SAVE_UID = "compute.tenon.io/save-uid"
-- A pool's reconcile key, which cannot clash with a claim's namespace/name, and the key that
-- publishes its status, apart so that a pool object that changes often cannot hold up parking.
local PREFIX, STATUS, CHECK = "pool:", "poolstatus:", "poolcheck:"
-- Seconds a claim that saves a disk gets to shut down when its pool's grace is explicitly 0.
local SAVE_GRACE = 5
-- Reads per `reads` call: Tenon takes a limited number of items in a transaction.
local READ_MAX = 200
-- A park costs three read conditions and two creates in the same 1000-item commit.
-- Bound the whole round, leaving room to probe alternate names and addresses.
local POOL_BATCH = 160
-- How long a claim that waits for another object queues itself again, in case the event it waits
-- for is missed, as after a restart.
local POLL = 5
-- Renew an unchanged idle summary three times per scheduler TTL (30 s).
-- Still check placement, capacity and boot failures every POLL.
local IDLE_RENEW = 10
-- Give a competing bind or refill time to settle before declining a sandbox offer.
local OFFER_GRACE = 2
-- Allow two minutes for a park to boot and wire up. Repeated failures on
-- the same host get longer between replacements, up to eight minutes.
local BOOT_GRACE, BOOT_MAX = 120, 480
-- Keep repair polls independent of the quiet interval for replacement boots.
local QUIET, BURST_BOOTS = 0.25, 16
-- Seconds a cached hint or Snapshot version is trusted, so that one left behind by a shard
-- hand-off cannot outlive the event that would have cleared it.
local HINT_AGE = 15

-- This Controller is unsharded, so one Lua state holds it all. These make an event on an object
-- queue the claims that wait for it: claims by the pool they wait for a VM of, in a FIFO, by
-- the Snapshot or host check they need, and the pools known, for host changes. The reverse
-- maps let a claim that leaves forget only its own entries.
local waiters, waits, needs, wants, pools = {}, {}, {}, {}, {}
-- Child seen (true), normal release awaiting deletion (false), or unknown.
local secondary = {}
-- Interface events must reach bound claims even during an inventory rebuild.
local iface_claim = {}
-- A VM a claim is about to bind, so that claims reconciled in this one state pick different
-- parked VMs instead of colliding on the same one and retrying.
local reserved, holds = {}, {}
-- How often a claim has polled while it waits, since it last made progress: one stuck on a
-- missing object polls less and less, while an event still queues it at once.
local polls = {}
-- Each pool's object as its last reconcile read it: claims read the pool's spec, copies and grace
-- from here, not from Tenon, so that a change to the pool object (its status above all) is not a
-- condition of every claim's commit. A claim that finds none reads it once.
local pool_obj = {}
-- Only the pool lists all its VMs. Claims share its per-host heaps and condition their binds on
-- both versions popped. A cold start or an empty pool must not fan out into one list per claim.
local hint, plans, revision = {}, {}, {}
-- Snapshots a read has found, by key, with the version read and when: binds and clones
-- need not read them again, but still condition their commits on that version. A
-- Snapshot's change forgets it, a read that finds it absent forgets it, and one older than
-- HINT_AGE is ignored.
local function snapshot_cache()
  -- Only suspended readers keep a miss token alive. A failed batch or a
  -- cancelled coroutine must not leave an entry for an absent name.
  return {}, setmetatable({}, {__mode = "v"})
end
local snap_ok, snap_reads = snapshot_cache()
local snapshot_id = 0
local known -- host fingerprints from the most recent placement check
-- The pool status a pool's last reconcile found, by pool key, waiting for its own key to publish
-- it, and when it last did.
local status_want, status_at = {}, {}
-- The reconciles, declared together so each can queue or call the others.
local bind, bound, claim, release, forget, pool

local function labels(o) return o.metadata.labels or {} end
local function name(k) return k:match("[^/]*$") end

-- A Snapshot key's remembered version, if recent.
local function memo(k)
  local s = snap_ok[k]
  if s and s.at and now() - s.at <= HINT_AGE then return s end
end

-- Concurrent readers share a token. A watch event or reset removes it, so a
-- suspended read cannot put an invalidated version back into circulation.
local function token(k)
  if snap_ok[k] then return snap_ok[k] end
  local t = snap_reads[k] or {}
  snap_reads[k] = t
  return t
end

local function published(sn)
  local phase = ((sn.status or {}).striping or {}).phase
  return (sn.spec or {}).striping and (phase == "Ready" or phase == "Degraded")
end

-- Labels request copies; only status says how much is local. Each completed slot holds
-- two of every N chunks. Hydration progress includes those chunks, so don't add them twice.
local function locality(sn, hosts)
  local st, percent, ready = sn.status or {}, {}, {}
  local slots = (st.striping or {}).slots or {}
  for node, e in pairs(st.hosts or {}) do
    if e.phase == "Ready" or (e.phase == "Hydrating" and published(sn)) then ready[node] = true end
    if e.phase == "Ready" then percent[node] = 100
    elseif e.phase == "Hydrating" or e.phase == "Copying" then
      percent[node] = math.min(e.copied or 0, 99)
    end
  end
  for _, slot in ipairs(slots) do
    local e = (st.hosts or {})[slot.node]
    local h = hosts and hosts[slot.node]
    local state = h and h.status or (not hosts and known and known[slot.node])
    if not slot.offline and e and e.shardPool and e.shard and e.shard == slot.generation
        and (e.phase == "Stored" or e.phase == "Hydrating" or e.phase == "Copying")
        and (not slot.session or state and state.session == slot.session) then
      percent[slot.node] = math.max(percent[slot.node] or 0, 200 / #slots)
    end
  end
  -- Rank usable readers above unfinished copies, but compare their local
  -- chunks only after accounting for shards ahead of reported progress.
  for node in pairs(ready) do
    if percent[node] < 100 then percent[node] = 99.5 + percent[node] / 200 end
  end
  return percent, ready
end

local function policy(spec)
  if not spec.striping then return "None" end
  return spec.striping.cachePolicy or "Hydrate"
end

-- Placement and clone inputs from one version, without exports or keys.
local function describe(sn)
  local spec, st = sn.spec or {}, sn.status or {}
  local percent, ready = locality(sn)
  local requested = {}
  for label, value in pairs(labels(sn)) do
    if value == "true" and label:sub(1, #HOSTS) == HOSTS then requested[label:sub(#HOSTS + 1)] = true end
  end
  -- An automatic width is resolved by the parent's layout. Keep its modulo
  -- even if the parent disappears or the eligible fleet changes before save.
  local slots = #((st.striping or {}).slots or {})
  return {rv = sn.metadata.resourceVersion, uid = sn.metadata.uid, percent = percent,
    striped = spec.striping ~= nil,
    requested = requested, ready = ready, encrypted = st.encrypted, integrity = st.integrity,
    policy = policy(spec), width = spec.striping and (spec.striping.width or (slots >= 3 and slots)),
    remote = published(sn)}
end

local function remember(k, sn)
  snap_reads[k] = nil
  if not sn or sn.metadata.deletionTimestamp then snap_ok[k] = nil; return end
  local rv = sn.metadata.resourceVersion
  local old = snap_ok[k]
  if rv and old and old.rv == rv and old.uid == sn.metadata.uid then
    old.at = now()
    return old
  end
  local s = describe(sn)
  snapshot_id = snapshot_id + 1
  s.id, s.at = snapshot_id, now()
  snap_ok[k] = rv and rv ~= "" and s or nil
  return s
end

-- The values of these reads, a chunk of them per request: Tenon limits the items in one
-- transaction, and one reconcile may need many address checks.
local function fetch(items)
  local out = {}
  for i = 1, #items, READ_MAX do
    local last = math.min(i + READ_MAX - 1, #items)
    local part = {reads(table.unpack(items, i, last))}
    -- By the count read, not `#part`: a `get` of an absent object returns nil.
    for j = 1, last - i + 1 do out[i + j - 1] = part[j] end
  end
  return out
end

local function has(list, x)
  for _, y in ipairs(list or {}) do if y == x then return true end end
  return false
end

-- Canonical text of a value, to tell VMs parked from an older template.
local function encode(v)
  if type(v) ~= "table" then return string.format("%q", v) end
  local ks, out = {}, {}
  for k in pairs(v) do ks[#ks + 1] = k end
  table.sort(ks, function(a, b) return tostring(a) < tostring(b) end)
  for _, k in ipairs(ks) do out[#out + 1] = string.format("%q=%s", k, encode(v[k])) end
  return "{" .. table.concat(out, ",") .. "}"
end

local function ip(s)
  if not s or #s > 15 then return end
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if a <= 255 and b <= 255 and c <= 255 and d <= 255 and s == string.format("%d.%d.%d.%d", a, b, c, d) then
    return ((a * 256 + b) * 256 + c) * 256 + d
  end
end

local function prefix(cidr)
  if #cidr > 18 then return end
  local base, len = cidr:match("^([%d.]+)/(%d%d?)$")
  local a = ip(base)
  if not a or not len or len:sub(1, 1) == "0" or tonumber(len) > 30 then return end
  len = tonumber(len)
  local size = 1 << (32 - len)
  local first = a & ~(size - 1)
  return a, first, first + size - 1, len
end

-- Match Blip's check_address in both directions. Only retain reservations
-- that affect this pool: publishing our own parks must not rebuild inventory.
local function network(spec, hosts)
  local _, first, last, len = prefix(spec.cidr)
  if not first then error("network.cidr must be like 10.42.0.0/24") end
  for _, dns in ipairs(spec.dns or {}) do
    if not ip(dns) then error("network.dns must hold IPv4 addresses") end
  end
  local net = {first = first, last = last, len = len, blocked = {}}
  local function block(a)
    if a and a > first + 1 and a < last then net.blocked[a] = true end
  end
  local function occupant(a)
    if a == first or a == first + 1 or a == last then net.conflict = true end
    block(a)
  end
  for _, h in ipairs(hosts) do
    occupant(ip((h.spec or {}).address))
    for _, cidr in ipairs(((h.status or {}).network or {}).interfaces or {}) do
      local a, lo, hi = prefix(cidr)
      if a and (lo ~= first or hi ~= last) then
        occupant(a)
        block(lo)
        block(lo + 1)
        block(hi)
      end
    end
  end
  return net
end

local function address(net, used)
  if net.conflict then return end
  for a = math.max(used.next or 0, net.first + 2), net.last - 1 do
    if not used[a] and not net.blocked[a] then
      used.next = a + 1
      return string.format("%d.%d.%d.%d", a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255), net.len
    end
  end
  used.next = net.last + 1
end

-- Withdraw compute only. Keep the agent, network, session and storage up for
-- bound claims (including saves) until their normal release has finished.
local function draining(h)
  return (h.metadata.annotations or {})["compute.tenon.io/drain"]
end

local function selected(pool, h)
  if h.metadata.deletionTimestamp or draining(h) then return false end
  for k, v in pairs(pool.spec.hostSelector or {}) do
    if labels(h)[k] ~= v then return false end
  end
  return true
end

local function usable(pool, h)
  return selected(pool, h) and h.status and h.status.ready and not h.status.storageOnly
end

-- Charge CPU and memory when parking, across every pool and namespace.
-- The node index conditions concurrent refills on the same membership.
local function room(pool, host, stock)
  local cap, r = host.status.capacity or {}, pool.spec.resources
  local cpu, mem = cap.cpus or 0, cap.memoryMiB or 0
  if math.type(r.cpus) ~= "integer" or math.type(r.memoryMiB) ~= "integer"
      or r.cpus < 1 or r.memoryMiB < 1
      or cpu < r.cpus or mem < r.memoryMiB then return -1 end
  for _, vm in ipairs(stock) do
    local used = (vm.spec or {}).resources
    if not used or cpu < used.cpus or mem < used.memoryMiB then return -1 end
    cpu, mem = cpu - used.cpus, mem - used.memoryMiB
  end
  return math.min(cpu // r.cpus, mem // r.memoryMiB)
end

-- Sandbox pools share one host. A recent zero can suppress speculative
-- refills, never grant a park, declare an overdraw or turn away a waiter.
local FULL_TTL, full = 2
local function capacity(obj, h, t, pk)
  local start = now()
  -- Collect changes even during the first list. No reader waits for another
  -- reconcile or owns a lock that cancellation would have to release.
  if not full or start < full.at or start - full.at >= FULL_TTL then
    full = {at = start, dirty = {}, changes = 0}
  end
  local f, changes = full, full.changes
  if f.resources == t.resources and not t.phase and not waiters[pk] then
    -- Metadata alone can't distinguish a resize from disk or status churn.
    local checks = {}
    for k in pairs(f.dirty) do checks[#checks + 1] = {"peek", "get", "vms", k} end
    local rows = fetch(checks)
    for i, q in ipairs(checks) do
      local vm, old = rows[i], f.used[q[4]]
      local r = vm and vm.spec and vm.spec.resources
      if not old or not r or labels(vm)[NODE] ~= t.node or r.cpus ~= old.cpus or r.memoryMiB ~= old.memoryMiB then
        if full == f then full = nil end
        break
      end
    end
    local at = now()
    if full == f and changes == f.changes and at >= f.at and at - f.at < FULL_TTL
        and not waiters[pk] and (not t.refill_at or at < t.refill_at) then
      f.dirty = {}
      return 0, true
    end
  end
  local stock = reads({"list", "vms", "node", t.node})
  local n = room(obj, h, stock)
  if full == f and t.host_revision == revision then
    if n ~= 0 then full = nil; return n end
    if f.used then return n end
    local used = {}
    for _, vm in ipairs(stock) do
      if not labels(vm)[POOL] then full = nil; return n end -- outside the VM watch
      used[key(vm)] = vm.spec.resources
    end
    f.resources, f.used = t.resources, used
  end
  return n
end

-- Host watches carry metadata only. Check one host, coalescing heartbeats by
-- name. Include network reservations even for hosts outside a selector.
local HOST = "host:"
local checking, serial, completed = {}, 0, 0
-- Track every otherwise-ready VM: its new session report may arrive
-- before the host event, leaving no further VM event to wake the claim.
local serving, served_by = {}, {}
local function track(k, node)
  local old = served_by[k]
  if old == node then return end
  if old then
    serving[old][k] = nil
    if not next(serving[old]) then serving[old] = nil end
  end
  served_by[k] = node
  if node then
    serving[node] = serving[node] or {}
    serving[node][k] = true
  end
end

local function health_change(node, old, new)
  if serving[node] and (not old or not new or old.up ~= new.up
      or old.session ~= new.session) then
    for k in pairs(serving[node]) do queue(k) end
  end
end

local function fingerprint(h)
  if not h then return end
  local m, s = h.metadata, h.status or {}
  -- Synthetic inventories have neither agents nor sessions.
  local up = s.ready and not s.storageOnly and not m.deletionTimestamp
    and (not s.agent or s.session ~= nil)
  return {interfaces = (s.network or {}).interfaces or {}, session = s.session, up = up,
    placement = encode({uid = m.uid, agent = s.agent, deleting = m.deletionTimestamp, drain = draining(h), labels = labels(h),
      address = (h.spec or {}).address, ready = s.ready, storageOnly = s.storageOnly, capacity = s.capacity,
      striping = (s.storage or {}).striping, completeOnly = (s.storage or {}).completeOnly})}
end

-- Blip advertises new taps during refill. Like network(), ignore a
-- same-prefix tap only if it is irrelevant to every active inventory.
-- Compare both sides: removing a foreign address also changes placement.
local function host_changed(old, new, strict)
  if not old or not new then return old ~= new end
  if old.placement ~= new.placement or old.session ~= new.session or old.up ~= new.up then return true end
  local a, b = old.interfaces, new.interfaces
  local i = 1
  while a[i] and a[i] == b[i] do i = i + 1 end
  if not a[i] and not b[i] then return false end
  if strict then return true end
  local delta = {}
  for j = i, #a do delta[a[j]] = (delta[a[j]] or 0) - 1 end
  for j = i, #b do delta[b[j]] = (delta[b[j]] or 0) + 1 end
  for cidr, n in pairs(delta) do
    if n ~= 0 then
      local _, lo, hi = prefix(cidr)
      for _, t in pairs(plans) do
        if t.net and (lo ~= t.net.first or hi ~= t.net.last) then return true end
      end
    end
  end
  return false
end

local function invalidate(except)
  -- Cached slot credit is valid only for the same host sessions.
  full = nil
  revision, hint = {}, {}
  snap_ok, snap_reads = snapshot_cache()
  for k in pairs(pools) do if k ~= except then queue(k) end end
end

local function wake_claims(k)
  local set = needs[k]
  if set then for ck in pairs(set.claims) do queue(ck) end end
end

-- Even an unchanged heartbeat releases claims that reached their bind or
-- readiness check while the probe was in flight. A newer event keeps them
-- waiting for its own probe (or a pool list that covers it).
local function checked(node)
  completed = completed + 1
  checking[node] = nil
  wake_claims(HOST .. node)
end

local function check_host(node)
  local token = checking[node]
  if not token then return end
  local value = fingerprint(reads({"peek", "get", "hosts", node}))
  if checking[node] ~= token then return end
  checked(node)
  health_change(node, known and known[node], value)
  if known then
    if host_changed(known[node], value) then invalidate() end
    known[node] = value
  end
end

-- A pool list can observe a change before the point read, including a
-- short-lived change that has already reverted when the watch catches up.
local function observe(list, start, before, pk)
  local current, different = {}, false
  for _, h in ipairs(list) do
    local node = h.metadata.name
    current[node] = fingerprint(h)
    if known and host_changed(known[node], current[node], before ~= completed) then different = true end
  end
  for node in pairs(known or {}) do
    if not current[node] then different = true; break end
  end
  -- An older list must not supersede a completed check, even when that
  -- check saw the original value and so did not advance revision.
  if (not known or different) and before ~= completed then return false end
  if not known or different then
    for node in pairs(serving) do health_change(node, known and known[node], current[node]) end
  end
  if different then invalidate(pk) end
  known = current
  for node, token in pairs(checking) do
    if token <= start then checked(node) end
  end
  return true
end

local function wired(vm)
  local nets = vm.spec and vm.spec.networks
  return nets and #nets == 1 and nets[1].interface == vm.metadata.name
end

local function parked(vm, template)
  return not labels(vm)[CLAIM] and not vm.metadata.deletionTimestamp
    and wired(vm) and vm.spec.running ~= false and not next(vm.spec.disks or {})
    and (vm.metadata.annotations or {})[TEMPLATE] == template
end

local function check(disks)
  local seen, saves = {}, {}
  for _, d in ipairs(disks) do
    local n = d.name or ""
    if not n:match("^[a-z0-9-]+$") or #n > 20 or seen[n] then
      return "disk names must be unique, and at most 20 lowercase letters, digits or -"
    end
    seen[n] = true
    if d.save and saves[d.save] then return "snapshot save names must be unique" end
    if d.save then saves[d.save] = n end
    if (d.snapshot == nil) == (d.sizeGiB == nil) then
      return "disk " .. n .. " needs exactly one of snapshot and sizeGiB"
    end
  end
  if not seen.root then return "spec needs a disk named root" end
  return nil, saves
end

-- The hosts to keep a saved Snapshot on: the VM's, then those that hold the disk's own
-- Snapshot, then any by name.
local function placement(pool, hosts, node, ns, source, found)
  local l, others = node and {[HOSTS .. node] = "true"} or {}, {}
  local sn = source and found[ns .. "/" .. source]
  local held = sn and locality(sn, hosts) or {}
  for hk, h in pairs(hosts) do
    if hk ~= node and pool and selected(pool, h) and (h.status or {}).ready then
      others[#others + 1] = {hk, held[hk] or 0}
    end
  end
  table.sort(others, function(a, b)
    if a[2] ~= b[2] then return a[2] > b[2] end
    return a[1] < b[1]
  end)
  for i = 1, math.min((pool and pool.spec.copies or 1) - 1, #others) do
    l[HOSTS .. others[i][1]] = "true"
  end
  return l
end

-- A tournament per recent combination of Snapshot versions. Locality stays fixed
-- for its lifetime; load and eligibility change only along one leaf-to-root path.
-- Prefer root locality, then data, then least load, rotating ties by last use.
local function winner(t, a, b)
  if not a then return b end
  if not b then return a end
  if a.root ~= b.root then return a.root > b.root and a or b end
  if a.data ~= b.data then return a.data > b.data and a or b end
  local x, y = t.load[a.node] or 0, t.load[b.node] or 0
  if x ~= y then return x < y and a or b end
  return (t.turn[a.node] or 0) <= (t.turn[b.node] or 0) and a or b
end

local function refresh(t, node)
  local leaf = t.leaf[node]
  if not leaf then return end
  for _, tree in ipairs(t.trees) do
    local i = leaf
    tree[i] = t.free[node] and tree.score[node]
    while i > 1 do
      i = i >> 1
      tree[i] = winner(t, tree[2*i], tree[2*i+1])
    end
  end
end

local function adjust_load(t, node, delta)
  t.load[node] = (t.load[node] or 0) + delta
  if t.free[node] then refresh(t, node) end
end

-- A rotating set of sparse stripes can miss the tournament cache on every bind.
-- Any positive locality beats all remote hosts. Bound the scan for dense profiles.
local function sparse_stripe(t, snaps)
  local scores, left = {}, 128 -- two 64-host rings
  for n, sn in pairs(snaps) do
    for node, p in pairs(sn.percent) do
      if left == 0 then return nil, false end
      left = left - 1
      if p > 0 and t.free[node] and t.striping[node] then
        local s = scores[node] or {node = node, root = 0, data = 0}
        if n == "root" then s.root = p else s.data = s.data + p end
        scores[node] = s
      end
    end
  end
  local best
  for _, s in pairs(scores) do best = winner(t, best, s) end
  return best, true
end

local function complete_mount(snaps)
  for _, sn in pairs(snaps) do
    if sn.policy == "OnDemand" then return false end
  end
  return true
end

local function placement_best(t, profile, snaps, striped, ordinary_only)
  if ordinary_only then profile = "ordinary:" .. profile end
  for i, tree in ipairs(t.trees) do
    if tree.profile == profile then
      if i > 1 then table.insert(t.trees, 1, table.remove(t.trees, i)) end
      return tree[1]
    end
  end
  -- The shared remote tournament cannot express per-snapshot origin exceptions.
  if striped and not t.mountHosts and next(snaps) then
    local best, complete = sparse_stripe(t, snaps)
    if best then return best end
    -- No local stock: share one load tournament across all remote stripes.
    if complete then return placement_best(t, "striped", {}, true) end
  end
  local tree = {profile = profile, score = {}}
  for node, i in pairs(t.leaf) do
    if (not striped or t.striping[node]) and (not ordinary_only or not t.striping[node])
        and (not t.mountHosts or not t.mountHosts[node].completeOnly or complete_mount(snaps)) then
      local s = {node = node, root = 0, data = 0}
      for n, sn in pairs(snaps) do
        local p = sn.percent[node] or 0
        if n == "root" then s.root = p else s.data = s.data + p end
      end
      tree.score[node] = s
      if t.free[node] then tree[i] = s end
    end
  end
  for i = t.hosts - 1, 1, -1 do tree[i] = winner(t, tree[2*i], tree[2*i+1]) end
  -- Bound both memory and update cost even when every claim has different disks.
  if #t.trees == 8 then table.remove(t.trees) end
  table.insert(t.trees, 1, tree)
  return tree[1]
end

-- Queues a claim that waits, at once on the event it waits for and otherwise after a poll that
-- backs off while it stays stuck: 5 s, then 30, then 60.
local function later(ck)
  local n = (polls[ck] or 0) + 1
  polls[ck] = n
  queue(ck, n == 1 and POLL or (n == 2 and 30 or 60))
end

-- Numeric entries in each queue form a reverse Fenwick tree of live
-- tickets. Updating toward zero lets the ticket range grow without a
-- rebuild. Subtract the suffix starting at a ticket to count its seniors.
local function ticket(q, i, delta)
  q.count = q.count + delta
  while i > 0 do
    local n = (q[i] or 0) + delta
    q[i] = n > 0 and n or nil
    i = i & (i - 1)
  end
end

local function ahead(q, order, last)
  local n = q.count
  while order <= last do
    n = n - (q[order] or 0)
    order = order + (order & -order)
  end
  return n
end

-- Keep FIFO priority through wakeup, until the claim actually takes a VM.
-- Separate heads let ordinary claims use hosts that cannot serve stripes.
local function unwait(ck)
  local w = waits[ck]
  if not w then return end
  local pool = waiters[w.pk]
  local q = pool[w.class]
  ticket(q, w.order, -1)
  if w.prev then waits[w.prev].next = w.next else q.first = w.next end
  if w.next then waits[w.next].prev = w.prev else q.last = w.prev end
  if not pool[1].first and not pool[2].first then waiters[w.pk] = nil end
  waits[ck] = nil
  for _, head in ipairs(pool) do
    local pending = waits[head.first]
    if pending and pending.blocked then pending.blocked = nil; queue(head.first) end
  end
end

local function wait(ck, pk, class, attempt)
  if attempt then queue(ck, OFFER_GRACE) else later(ck) end
  if waits[ck] then return end
  local pool = waiters[pk]
  if not pool then pool = {{count = 0}, {count = 0}, serial = 0}; waiters[pk] = pool end
  local q = pool[class]
  pool.serial = pool.serial + 1
  ticket(q, pool.serial, 1)
  waits[ck] = {pk = pk, prev = q.last, class = class, order = pool.serial}
  if attempt then waits[ck].uid, waits[ck].since = attempt, now() end
  if q.last then waits[q.last].next = ck else q.first = ck end
  q.last = ck
end

local function depend(ck, sk)
  local set = needs[sk]
  if not set then set = {claims = {}, count = 0}; needs[sk] = set end
  if not set.claims[ck] then
    set.claims[ck] = true
    set.count = set.count + 1
  end
  wants[ck] = wants[ck] or {}
  wants[ck][sk] = true
end

-- Queues the claim when the Snapshot `sk` changes, as when its copy finishes.
local function want(ck, sk)
  depend(ck, sk)
  later(ck)
end

local function await_host(ck, node)
  depend(ck, HOST .. node)
  queue(ck, 1) -- fallback if the probe fails
end

-- A claim registers what it still needs each round.
local function unwant(ck)
  for sk in pairs(wants[ck] or {}) do
    local set = needs[sk]
    if set then
      set.claims[ck] = nil
      set.count = set.count - 1
      if set.count == 0 then needs[sk] = nil end
    end
  end
  wants[ck] = nil
end

local function report(c, phase, message, vk, node, address, watch_host, guest)
  local ck = key(c)
  track(ck, watch_host and node or nil)
  -- Count an unbound claim outside the VM FIFOs once per pool, even if it
  -- needs several Snapshots. Pool keys cannot collide with Snapshot keys.
  if phase == "Pending" and not vk and not waits[ck] then
    depend(ck, PREFIX .. c.metadata.namespace .. "/" .. c.spec.pool)
  end
  patch("claims", ck, {status = {phase = phase, message = message,
    userspace = guest and guest.userspace or false, init = guest and guest.init or null,
    virtualMachine = vk and name(vk) or "", node = node or "", address = address or ""}})
end

-- Within the winning host, drain old parks before refills. Tenon's creationTimestamp
-- has second precision; persist the finer park time for ties. Neither list order
-- after a restart nor a readiness recheck should change a VM's priority.
local function older(a, b)
  if a.created ~= b.created then return a.created < b.created end
  if a.at ~= b.at then return a.at < b.at end
  return a.key < b.key
end

-- Indexed min-heap: fill a hole on insertion or arbitrary withdrawal in O(log n).
local function place(heap, i, v)
  if i > 1 and older(v, heap[i >> 1]) then
    repeat
      local parent = heap[i >> 1]
      heap[i], parent.pos = parent, i
      i = i >> 1
    until i == 1 or not older(v, heap[i >> 1])
  else
    while 2*i <= #heap do
      local child = 2*i
      if heap[child+1] and older(heap[child+1], heap[child]) then child = child+1 end
      if not older(heap[child], v) then break end
      heap[i], heap[child].pos = heap[child], i
      i = child
    end
  end
  heap[i], v.pos = v, i
end

local function withdraw(t, k)
  local v = t and t.vms[k]
  if not v or not v.pos then return end
  local heap = t.free[v.node]
  local last = table.remove(heap)
  if last ~= v then place(heap, v.pos, last) end
  t.available = t.available - 1
  if t.striping[v.node] then t.striped_free = t.striped_free - 1 end
  if #heap == 0 then
    t.free[v.node] = nil
    refresh(t, v.node)
  end
  v.pos = nil
end

-- A name covers both halves of a park. Watch notifications (including deletes and
-- replay) say only which name to reread. Also check our own speculative writes:
-- a failed commit has no event. A change during a read needs another turn.
local function dirty(pkey, k, vm_only)
  local t = plans[pkey]
  if not t then return end
  -- Defer replacement boots, not reports that a boot has finished.
  if t.parking[k] or t.starting[k] then t.boot_changed = true end
  -- A bind only changes the VM. An interface event or speculative park
  -- always wins when coalescing, even if it races an in-flight read.
  if not vm_only then t.vm_only[k] = nil
  elseif not t.pending[k] and t.ifaces[k] then t.vm_only[k] = true end
  if (t.pending[k] or 0) > t.reading then return end
  t.last = t.last + 1
  t.dirty[t.last], t.pending[k] = k, t.last
end

-- A refresh can observe the old parked version before a bind commits. Keep
-- that VM off the heap until the owner retries, even across a rebuild.
local function unreserve(ck)
  local hold = holds[ck]
  holds[ck] = nil
  if not hold or reserved[hold.vm] ~= hold then return end
  reserved[hold.vm] = nil
  -- A suspended list or point read may still return the pre-commit VM
  -- after this hold disappears. Supersede it just like a watch event.
  local pkey = hold.skipped or hold.pkey
  local t = plans[pkey]
  if t and (hold.skipped or t.phase == "rebuild" or (t.pending[hold.vm] or math.huge) <= t.reading) then
    dirty(pkey, hold.vm)
    queue(PREFIX .. pkey)
  end
end

-- A relabel or catch-up delete may omit the old pool. Only probe other
-- inventories for names not already indexed or being parked here.
local function previous_pool(watch, ns, current, k)
  local known = plans[current]
  if known and (known[watch][k] or known.parking[k]) then return end
  for pkey, t in pairs(plans) do
    local v = t.vms[k]
    if pkey ~= current and pkey:sub(1, #ns + 1) == ns .. "/" and (v or t.ifaces[k] or not t.at) then
      withdraw(t, k)
      if hint[pkey] ~= t then withdraw(hint[pkey], k) end
      if watch == "vms" and v and v.claim then queue(ns .. "/" .. v.claim) end
      dirty(pkey, k)
      queue(PREFIX .. pkey)
    end
  end
end

function changed(watch, meta)
  local m, ns = meta.labels or {}, meta.namespace or ""
  local pool, claim = m[POOL], m[CLAIM]
  local pkey = pool and ns .. "/" .. pool
  local pk = pkey and PREFIX .. pkey
  if watch == "claims" then
    if pk and plans[pkey] and plans[pkey].image then queue(STATUS .. pkey, 0) end
  elseif watch == "pools" then
    -- A new selector or deleted pool must not serve binds during refill delay.
    local k = key(meta)
    revision[k], hint[k], pool_obj[k] = {}, nil, nil
    local t, fence = plans[k], (meta.annotations or {})[FENCE]
    -- A retired offer can leave a scheduler debit even without a claim.
    -- Notice each fence flip here, before pool reads can coalesce them.
    if t and t.image and fence and t.fence ~= fence then
      t.fence, t.renew = fence, {after = now(), left = 2}
    end
    if t and t.available > 0 then queue(CHECK .. k) end
    pk = PREFIX .. k
    pools[pk] = true
    queue(pk)
  elseif watch == "vms" then
    local vk = key(meta)
    if full then
      full.changes = full.changes + 1
      if pk and full.changes <= READ_MAX then full.dirty[vk] = true else full = nil end
    end
    previous_pool(watch, ns, pkey, vk)
    if pk then
      local index = hint[pkey]
      withdraw(index, vk)
      if index ~= plans[pkey] then withdraw(plans[pkey], vk) end
      dirty(pkey, vk, claim and not meta.deletionTimestamp)
      pools[pk] = true
      -- A local bind already scheduled refill. Its status updates only wake the claim.
      if not claim or meta.deletionTimestamp or not (index and index.last_bind) then queue(pk) end
    end
    if claim then
      local ck = ns .. "/" .. claim
      -- A replay may name an old owner. Only the reserving claim releases its hold.
      if not meta.deletionTimestamp then secondary[ck] = true end
      queue(ck)
    end
  elseif watch == "volumes" then
    if claim then
      local ck = ns .. "/" .. claim
      if not meta.deletionTimestamp then secondary[ck] = true end
      queue(ck)
    end
  elseif watch == "ifaces" then
    local ik = key(meta)
    if iface_claim[ik] then queue(iface_claim[ik]); iface_claim[ik] = nil end
    previous_pool(watch, ns, pkey, ik)
    if pk then
      withdraw(hint[pkey], ik)
      if hint[pkey] ~= plans[pkey] then withdraw(plans[pkey], ik) end
      dirty(pkey, ik)
      pools[pk] = true
      queue(pk)
    end
  elseif watch == "snapshots" then
    local sk = ns .. "/" .. meta.name
    snap_ok[sk], snap_reads[sk] = nil, nil
    wake_claims(sk)
    for k, t in pairs(plans) do
      if t.image == meta.name and k:sub(1, #ns + 1) == ns .. "/" then queue(STATUS .. k, 0) end
    end
  elseif watch == "hosts" then
    serial = serial + 1
    checking[meta.name] = serial
    queue(HOST .. meta.name)
  end
end

-- The Snapshots these disks start from, without repeats.
local function sources(disks)
  local out, seen = {}, {}
  for _, d in ipairs(disks) do
    if d.snapshot and not seen[d.snapshot] then
      seen[d.snapshot] = true
      out[#out + 1] = d.snapshot
    end
  end
  return out
end

-- Fold uncached sources into the binding reads. Always return those rows,
-- even if a watch invalidated a Snapshot while the batch was in flight.
local function snapshots(ns, disks, cloning, r)
  local srcs = sources(disks)
  local snaps, slot = {}, {}
  for _, sn in ipairs(srcs) do
    local k = ns .. "/" .. sn
    snaps[sn] = memo(k)
    if not snaps[sn] then
      snaps[sn] = token(k)
      r[#r + 1] = cloning and {"get", "snapshots", k} or {"peek", "get", "snapshots", k}
      slot[sn] = #r
    end
  end
  -- At most 16 disks, their sources, one index and the two local guards.
  local v = {reads(table.unpack(r))}
  for _, sn in ipairs(srcs) do
    local k, i = ns .. "/" .. sn, slot[sn]
    if snaps[sn] ~= (snap_ok[k] or snap_reads[k]) then
      -- A different source's read may have yielded even on a cache hit.
      if cloning and i then return nil, v end -- the get pins the old version, even absence
      snaps[sn] = memo(k)
      if not snaps[sn] and (not i or v[i]) then return nil, v end
    elseif i then
      snaps[sn] = remember(k, v[i])
    end
    -- Pin cached clone inputs just as a get would, including copy requests.
    if cloning and not i then expect("snapshots", k, snaps[sn].rv) end
  end
  return snaps, v
end

-- The last dash separates simple names. The dotted suffix is disjoint from those
-- (serials cannot contain dots), including serials starting or ending with a dash.
-- Claim labels are at most 63 bytes and serials 20: at most 95 of Tenon's 253 bytes.
local function disk_names(c)
  local disks, prefix = copy(c.spec.disks), c.metadata.name
  for _, d in ipairs(disks) do
    if d.name:match("%-") then
      d.volume = prefix .. ".disk-" .. d.name .. "-v.vol"
    else
      d.volume = prefix .. "-" .. d.name
    end
  end
  return disks
end

local function plugs(disks)
  local out, root = {}
  for _, d in ipairs(disks) do
    local plug = {volume = d.volume, serial = d.name, readOnly = d.readOnly}
    if d.name == "root" then root = plug else out[#out + 1] = plug end
  end
  out[#out + 1] = root
  return out
end

-- A missing claim cannot attest to its former labels. Keep the original tuple on
-- children so relabelling a key cannot make it eligible for orphan cleanup.
local function identity(k, uid, pool, node, resource)
  return encode({k, uid, pool, node, resource})
end

local function belongs(o, c, node)
  local a, l = o.metadata.annotations or {}, labels(o)
  return node and node ~= "" and o.metadata.namespace == c.metadata.namespace
    and l[CLAIM] == c.metadata.name and l[POOL] == c.spec.pool and l[NODE] == node
    and a[OWNER] == c.metadata.uid
    and a[IDENTITY] == identity(key(c), c.metadata.uid, c.spec.pool, node, o.metadata.name)
end

-- The read-ahead cursor isn't part of disk identity. Strip it from a shallow copy.
local function disk_id(disks)
  local fixed = {}
  for i, d in ipairs(disks) do
    fixed[i] = {name = d.name, volume = d.volume, sizeGiB = d.sizeGiB, snapshot = d.snapshot,
      readOnly = d.readOnly, save = d.save}
  end
  return encode(fixed)
end

-- Keep the assignment through finalization, but let the Volume's lifetime
-- drive an OnDemand reader. An explicit reader would keep exporting forever.
local function request(sk, node, sn)
  local status = sn.policy == "OnDemand" and {striping = {automatic = {[node] = true}}} or nil
  patch("snapshots", sk, {metadata = {labels = {[HOSTS .. node] = "true"}}, status = status})
end

-- Only create missing Volumes. A different node is a conflict, never a move.
local function volumes(k, ns, cname, pname, node, disks, vols, snaps, uid, blip)
  local waiting
  for i, d in ipairs(disks) do
    if not vols[i] then
      local spec
      if d.sizeGiB then
        spec = {sizeGiB = d.sizeGiB}
      else
        local sn = snaps[d.snapshot]
        -- Request cold copies after binding. Shared Snapshot edits would
        -- otherwise make unrelated claims contend in the bind transaction.
        if sn and not sn.requested[node] then
          request(ns .. "/" .. d.snapshot, node, sn)
        end
        if sn and (sn.ready[node] or sn.remote) then
          spec = {snapshot = d.snapshot, encrypted = sn.encrypted, integrity = sn.integrity}
        else
          waiting = waiting or "waiting for snapshot " .. d.snapshot .. " on host " .. node
          want(k, ns .. "/" .. d.snapshot)
        end
      end
      if spec then
        local a = {[OWNER] = uid, [IDENTITY] = identity(k, uid, pname, node, d.volume)}
        if d.snapshot then
          local sn = snaps[d.snapshot]
          a[ORIGIN], a[POLICY] = sn.uid, sn.policy
          if sn.width then a[WIDTH] = tostring(sn.width) end
        end
        create("volumes", {apiVersion = VERSION, kind = "Volume", metadata = {name = d.volume,
          namespace = ns, annotations = a, finalizers = blip and {BLIP} or nil,
          labels = {[NODE] = node, [POOL] = pname, [CLAIM] = cname}}, spec = spec})
      end
    end
  end
  return waiting
end

local function refill_delay(pk, index, boots)
  if index and index.last_bind and index.available > 0 and not waiters[pk] then
    local until_at = math.min(index.last_bind + QUIET, index.refill_at or math.huge)
    if not boots then until_at = math.min(until_at, index.at + POLL) end
    local delay = until_at - now()
    if delay > 0 then return delay end
  end
end

-- A pool metadata event withdraws the hint even for our own status write.
-- Only a warm sandbox can use the old plan before check_pool runs: its
-- bind reads the pool and host transactionally. Never infer exhaustion
-- from a withdrawn plan or publish it to other callers.
local function bind_index(k)
  if hint[k] then return hint[k] end
  local t = plans[k]
  if t and t.image and t.checked and t.host_revision == revision
      and t.available > 0 and t.room and t.room >= 0 then
    return t
  end
end

-- A bind transfers an already charged park without resizing it. Pin the
-- current policy and the eligible host/session and capacity checked by room.
-- The VM and tap versions below fence the slot independently of its peers.
local function sandbox(k, c, t, node, ns, disks, objects)
  local p, h = objects.guard.pool, objects.guard.host
  if not p or p.metadata.deletionTimestamp
      or t.config ~= encode({uid = p.metadata.uid, spec = p.spec})
      or t.room < 0 or host_changed(t.host, fingerprint(h)) then
    unwait(k)
    queue(PREFIX .. t.pkey)
    queue(k, POLL)
    report(c, "Pending", "waiting for local capacity")
    return false
  end
  for _, d in ipairs(disks) do
    local restore = (c.metadata.annotations or {})[ATTEMPT] == c.metadata.name
      and d.snapshot and d.snapshot:match("^save%-%x+$")
    if d.name == "root" and d.snapshot ~= t.image and not restore then
      unwait(k)
      report(c, "Failed", "root must use sandbox image " .. t.image)
      return false
    end
    local sn = objects.snaps[d.snapshot]
    if sn and (not sn.rv or not (sn.remote or sn.ready[node])) then
      if sn.rv and not sn.requested[node] then
        local sk = ns .. "/" .. d.snapshot
        expect("snapshots", sk, sn.rv)
        request(sk, node, sn)
      end
      unwait(k)
      want(k, ns .. "/" .. d.snapshot)
      report(c, "Pending", "waiting for snapshot " .. d.snapshot)
      return false
    end
  end
  return true
end

-- Bind to a parked VM and create warm disks in the same commit.
function bind(k, c, pk, ns, cname, disks, okey, objects)
  local attempt = (c.metadata.annotations or {})[ATTEMPT] == cname and c.metadata.uid
  -- Failed tells the scheduler to close this attempt. Never bind it on a later refill,
  -- even after a reset. The claim get fences this decision against a racing bind.
  if attempt and (c.status or {}).phase == "Failed" then return unwait(k) end
  -- An offer can arrive after withdrawal, even with missing input images.
  -- Only reject unbound offers. The scheduler closes and fences the attempt.
  local node = attempt and plans[okey] and plans[okey].draining
  if node then
    local h = get("hosts", node)
    if h and draining(h) then
      unwait(k)
      return report(c, "Failed", "sandbox host is draining")
    end
  end
  local snaps = objects.snaps
  if not snaps then return queue(k) end
  -- A claim cannot bind before every Snapshot it starts from exists; else it would take a VM
  -- out of the pool and only then wait for the Snapshot there.
  local missing, by_disk, striped, profile = nil, {}, false, {}
  for _, d in ipairs(disks) do
    if d.snapshot then
      local sn = snaps[d.snapshot]
      by_disk[d.name] = sn
      if sn then profile[#profile + 1] = (d.name == "root" and "r" or "d") .. sn.id end
      if sn and sn.striped then striped = true end
      if not sn or not sn.uid or sn.uid == "" then
        want(k, ns .. "/" .. d.snapshot)
        missing = missing or d.snapshot
      end
    end
  end
  if missing then unwait(k); return report(c, "Pending", "waiting for snapshot " .. missing) end
  local class = striped and 2 or 1
  local w = waits[k]
  if w and (w.pk ~= pk or w.class ~= class or attempt and w.uid ~= attempt) then unwait(k) end
  local cached = bind_index(okey)
  local guard = objects.guard
  if guard and (guard.plan ~= cached or plans[okey] ~= cached or cached.host_revision ~= revision
      or guard.rev ~= (revision[okey] or revision)) then return queue(k) end
  if not cached or now() - cached.checked > HINT_AGE then
    queue(pk)
    wait(k, pk, class, attempt)
    return report(c, "Pending", "waiting for pool " .. c.spec.pool)
  end
  -- Replay can reveal an older owner while the disk or Snapshot reads yield.
  if not objects.indexed and (secondary[k] or cached.claimed[cname]) then return queue(k) end
  -- Credits are per scheduler. Require a local capacity check since this offer began
  -- waiting. A host with zero room can still serve a parked or booting VM.
  if attempt and cached.image and cached.room and
      (cached.room < 0 or cached.room == 0 and cached.on[cached.node] == 0) then
    local since = waits[k] and waits[k].since
    if not since or cached.at < since or cached.room_hint then
      queue(pk)
    elseif now() - since >= OFFER_GRACE then
      unwait(k)
      return report(c, "Failed", "no local sandbox capacity")
    end
    wait(k, pk, class, attempt)
    return report(c, "Pending", "waiting for local capacity")
  end
  local pool, blocked, ordinary_only = waiters[pk]
  if pool and cached.available > 0 and (not striped or cached.striped_free > 0) then
    local order = waits[k] and waits[k].order or pool.serial + 1
    local ordinary = ahead(pool[1], order, pool.serial)
    local stripes = ahead(pool[2], order, pool.serial)
    -- Protect the feasible older prefix, not the tail. Excess stripe
    -- demand cannot reserve ordinary hosts. Filter before scoring so
    -- locality never makes a reserved host hide usable alternatives.
    ordinary_only = cached.striped_free > 0 and cached.striped_free <= stripes
    blocked = cached.available <= ordinary + math.min(stripes, cached.striped_free)
      or (striped and ordinary_only)
  end
  local candidate = not blocked and placement_best(cached, table.concat(profile), by_disk, striped, ordinary_only)
  if not candidate then
    if cached.last_bind and not waiters[pk] then queue(pk) end
    -- An incompatible waiter must not reserve the last park against Hydrate.
    if cached.mountHosts and not blocked and (striped and cached.striped_free or cached.available) > 0 then
      unwait(k)
      later(k)
    else
      wait(k, pk, class, attempt)
      waits[k].blocked = blocked
    end
    return report(c, "Pending", "waiting for a parked VM")
  end
  local node = candidate.node
  if cached.image then
    if not guard or node ~= cached.node then return queue(k) end
    if not sandbox(k, c, cached, node, ns, disks, objects) then return end
  end
  -- Never pop a VM from a host whose readiness is still unknown.
  if checking[node] then return await_host(k, node) end
  local entry = cached.free[node][1]
  local best = entry.key
  withdraw(cached, best)
  dirty(okey, best, true)
  entry.binding = true
  cached.serial = cached.serial + 1
  cached.turn[node] = cached.serial
  adjust_load(cached, node, 1)
  expect("vms", best, entry.rv)
  expect("ifaces", best, cached.ifaces[best].rv)
  -- The Snapshot a disk starts from may be a memo older than the event that would have
  -- forgotten it: condition the bind on the version a read found.
  local b = {[VM] = name(best), [VMUID] = entry.uid, [NODE] = node, [DISKS] = disk_id(disks),
    [IFUID] = cached.ifaces[best].uid}
  if cached.sandboxStriping then b[STRIPING] = "true" end
  local warm = true
  for i, d in ipairs(disks) do
    local sn = by_disk[d.name]
    local rv = sn and sn.rv
    if sn then b[ORIGIN .. "-" .. i] = sn.uid end
    if rv then expect("snapshots", ns .. "/" .. d.snapshot, rv) end
    -- Keep shared copy requests out of the bind transaction.
    if sn and (not rv or rv == "" or not sn.requested[node] or not (sn.ready[node] or sn.remote)) then
      warm = false
    end
  end
  unwait(k)
  polls[k] = nil
  local hold = {vm = best, pkey = okey, uid = entry.uid}
  reserved[best], holds[k] = hold, hold
  patch("claims", k, {metadata = {annotations = b}})
  patch("vms", best, {metadata = {labels = {[CLAIM] = cname}, annotations = {[OWNER] = c.metadata.uid,
    [IDENTITY] = identity(k, c.metadata.uid, c.spec.pool, node, name(best))}}})
  -- resources rejected occupied names; create guards against a concurrent winner.
  if warm then volumes(k, ns, cname, c.spec.pool, node, disks, {}, snaps, c.metadata.uid, entry.blip) end
  -- The pool parks a VM in its place; the VM's change queues this claim to report on it.
  cached.last_bind = now()
  queue(pk, refill_delay(pk, cached))
  later(k)
  report(c, "Pending", "", best, node)
end

-- Makes the Volumes a bound claim is missing and reports whether its VM has them all.
function bound(k, c, ns, cname, disks, vm, vols, iface)
  local node = labels(vm)[NODE]
  if not node then return report(c, "Failed", "its VM has no node label", key(vm)) end
  -- Immutable fields only hold for one interface lifetime. Check the actual
  -- VM wiring and tap before handing over disks or advertising its address.
  iface_claim[key(vm)] = k
  if iface and c.metadata.annotations[IFUID] ~= iface.metadata.uid then
    return report(c, "Failed", "bound network interface was replaced", key(vm), node)
  end
  if not wired(vm) or not iface or iface.metadata.deletionTimestamp
      or ((iface.spec or {}).type or "tap") ~= "tap"
      or (iface.status or {}).phase ~= "Ready" or not ip((iface.spec or {}).ip) then
    later(k)
    return report(c, "Pending", "waiting for the bound network interface", key(vm), node)
  end
  local address = iface.spec.ip
  local vs, plugged = vm.status or {}, {}
  for _, v in ipairs(vs.volumes or {}) do plugged[v] = true end
  local ready = vs.phase == "Running" and not vm.metadata.deletionTimestamp
  local missing = false
  for i, d in ipairs(disks) do
    local v = vols[i]
    local st = v and v.status or {}
    if not v then
      missing = true
    elseif st.phase == "Failed" then
      return report(c, "Failed", st.message or ("volume " .. v.metadata.name .. " failed"),
        key(vm), node, address)
    end
    ready = ready and plugged[d.volume] and (st.phase == "Ready" or st.phase == "Copying")
  end
  local waiting
  local attached = next((vm.spec or {}).disks or {})
  if missing then
    if attached then
      return report(c, "Failed", "attached volume is missing", key(vm), node, address)
    end
    local snaps = snapshots(ns, disks, true, {})
    if not snaps then return queue(k) end
    for i, d in ipairs(disks) do
      local sn, uid = snaps[d.snapshot], (c.metadata.annotations or {})[ORIGIN .. "-" .. i]
      if not vols[i] and sn and sn.uid ~= uid then
        return report(c, "Failed", "snapshot " .. d.snapshot .. " was replaced", key(vm), node, address)
      end
    end
    waiting = volumes(k, ns, cname, c.spec.pool, node, disks, vols, snaps, c.metadata.uid)
  elseif not attached then
    -- Pin the server-assigned UIDs atomically with the VM disk list.
    local a = {[ATTACHED] = "uids"}
    for i = 1, #disks do
      local v = vols[i]
      expect("volumes", key(v), v.metadata.resourceVersion)
      a[ATTACHED .. "-" .. i] = v.metadata.uid
    end
    patch("vms", key(vm), {spec = {disks = plugs(disks), init = c.spec.init or null}})
    patch("claims", k, {metadata = {annotations = a}})
  end
  local watch_host = ready
  if ready then
    -- Reuse the fenced placement observation, including for large bursts.
    -- Bound claims can replay before the first pool list after a reset.
    local h = known and known[node]
    if not known then
      local before = completed
      h = fingerprint(reads({"peek", "get", "hosts", node}))
      if known or before ~= completed then return queue(k) end
    end
    if checking[node] then return await_host(k, node) end
    if not h or not h.up then
      ready, waiting = false, "waiting for the bound host and storage"
    elseif h.session ~= vs.session then
      ready, waiting = false, "waiting for a current VM report"
    end
  end
  if ready then
    polls[k] = nil
    -- A quick refill and release can leave both published counts unchanged.
    -- The scheduler carries an unmatched debit through one newer inventory.
    if (c.status or {}).phase ~= "Ready" and (c.metadata.annotations or {})[ATTEMPT] == cname then
      local pkey = ns .. "/" .. c.spec.pool
      local t = plans[pkey]
      if t and t.image then
        t.renew = {after = now(), left = 2}
        queue(PREFIX .. pkey, 1)
      end
    end
    report(c, "Ready", "", key(vm), node, address, true, vs)
  else
    later(k)
    report(c, "Pending", waiting or vs.message or "", key(vm), node, address, watch_host)
  end
end

-- Each name and address is considered at most once per pool round.
local function parked_name(pool, ns, node, have, taken)
  local p, i = pool.metadata.name, taken[node] or 0
  while true do
    i = i + 1
    local n = p .. "-" .. node .. "-" .. i
    local k = ns .. "/" .. n
    if not have.vms[k] and not have.ifaces[k] and not have.parking[k] then
      taken[node] = i
      return n
    end
  end
end

-- Parks a VM on a host, with a NetworkInterface of the same name at `ip`. The caller has
-- probed the name and the address, so a create here is unlikely to find one taken.
local function park(pool, ns, node, template, n, ip, len)
  local p = pool.metadata.name
  create("ifaces", {apiVersion = VERSION, kind = "NetworkInterface", metadata = {name = n,
    namespace = ns, labels = {[NODE] = node, [POOL] = p}},
    spec = {ip = ip, prefixLength = len, dns = pool.spec.network.dns}})
  create("vms", {apiVersion = VERSION, kind = "VirtualMachine", metadata = {name = n,
    namespace = ns, labels = {[PROVIDER] = "cloud-hypervisor", [NODE] = node, [POOL] = p},
    annotations = {[TEMPLATE] = template, [PARKED_AT] = string.format("%.6f", now())}},
    spec = {running = true, gracePeriodSeconds = pool.spec.gracePeriodSeconds,
      resources = pool.spec.resources, boot = pool.spec.boot, networks = {{interface = n}}}})
end

-- Append the binding reads to the caller's batch. Status is never an ownership input.
-- Only an unexpected child of an unbound claim needs the claim index.
local function resources(c, disks, r)
  local a, ns = c.metadata.annotations or {}, c.metadata.namespace
  local releasing = c.metadata.deletionTimestamp
  local cached = bind_index(ns .. "/" .. c.spec.pool)
  local indexed = not a[VM] and (secondary[key(c)] or cached and cached.claimed[c.metadata.name])
  local vk = a[VM] and ns .. "/" .. a[VM]
  -- A sandbox inventory has exactly one eligible host. Read its policy and
  -- session transactionally alongside the disk probes, then pick a free VM
  -- only after the batch returns. A newly eligible plan needs its own reads.
  local guard
  if not vk and not releasing and cached and cached.image and cached.available > 0
      and now() - cached.checked <= HINT_AGE then
    guard = {plan = cached, rev = revision[cached.pkey] or revision}
    r[1], r[2] = {"get", "pools", cached.pkey}, {"get", "hosts", cached.node}
  end
  local start = #r
  for i, d in ipairs(disks) do
    local dk = ns .. "/" .. d.volume
    r[start + i] = releasing and {"get", "volumes", dk} or {"peek", "get", "volumes", dk}
  end
  local vm_at, iface_at = #r + 1
  if indexed then
    r[vm_at] = {"list", "vms", "claim", ns, c.metadata.name}
  elseif vk then
    r[vm_at] = {"get", "vms", vk}
    if not releasing then
      iface_at = vm_at + 1
      r[iface_at] = {"get", "ifaces", vk}
    end
  end
  local v, snaps
  if vk or releasing then v = {reads(table.unpack(r))}
  else snaps, v = snapshots(ns, disks, false, r) end
  if guard then guard.pool, guard.host = v[1], v[2] end
  if indexed and #v[vm_at] > 0 then return nil, "conflicting claim VM" end
  local vm, node = vk and v[vm_at], a[NODE]
  if vk and (not vm or vm.metadata.uid ~= a[VMUID]) then
    if not releasing or (vm and labels(vm)[CLAIM] == c.metadata.name) then
      return nil, "bound VM is missing or replaced"
    end
    -- A reused pool slot is harmless only if it no longer references our disks.
    for _, plug in ipairs(vm and (vm.spec or {}).disks or {}) do
      for _, d in ipairs(disks) do
        if plug.volume == d.volume then
          later(key(c)) -- The replacement's events may wake a different claim.
          return nil, "replacement VM still references volume " .. d.volume
        end
      end
    end
    vm = nil -- The original is gone; never stop a replacement at its key.
  end
  -- Attachment and the UID pins commit together and outlive the VM during release.
  local attached = a[ATTACHED] == "uids"
  if a[ATTACHED] and not attached then return nil, "invalid volume attachment" end
  if vm then
    if not belongs(vm, c, node) or (vm.metadata.deletionTimestamp and not releasing) then
      return nil, "conflicting VM ownership"
    end
    local actual = (vm.spec or {}).disks or {}
    if (not attached and next(actual)) or (attached and encode(actual) ~= encode(plugs(disks))) then
      return nil, "VM disks differ from the binding"
    end
    if attached and not releasing and vm.spec.init ~= c.spec.init then
      return nil, "VM init differs from the claim"
    end
  end
  local vols = {}
  for i, d in ipairs(disks) do
    local vol = v[start + i]
    if vol then
      local spec = vol.spec or {}
      if belongs(vol, c, node) and vol.metadata.uid and not vol.metadata.deletionTimestamp
        and spec.snapshot == d.snapshot and spec.sizeGiB == d.sizeGiB then
        vols[i] = vol
      elseif not releasing or (vm and attached) or (vol.metadata.annotations or {})[OWNER] == c.metadata.uid then
        return nil, "volume " .. d.volume .. " is taken"
      end
    end
    local uid = a[ATTACHED .. "-" .. i]
    if attached ~= (uid ~= nil) then return nil, "incomplete volume attachment for " .. d.volume end
    if vols[i] and attached and uid ~= vol.metadata.uid then
      return nil, "attached volume " .. d.volume .. " was replaced"
    end
    local origin = d.snapshot and a[ORIGIN .. "-" .. i]
    -- Never infer a missing bind-time UID from a same-name Snapshot on retry.
    if (attached or vm and not releasing) and d.snapshot and (not origin or origin == "") then
      return nil, "missing bound snapshot UID for " .. d.volume
    end
    local actual = vols[i] and (vol.status or {}).snapshotUID
    if vols[i] and origin and (vol.metadata.annotations[ORIGIN] ~= origin or actual and actual ~= origin) then
      return nil, "volume " .. d.volume .. " has a different snapshot UID"
    end
    if not vols[i] and d.save and attached then
      return nil, "attached save volume " .. d.volume .. " is missing"
    end
  end
  local iface = iface_at and v[iface_at]
  if iface and (labels(iface)[NODE] ~= node or labels(iface)[POOL] ~= c.spec.pool) then iface = nil end
  return {vm = vm, node = node, vols = vols, iface = iface, extra = releasing and v, indexed = indexed, attached = attached,
    guard = guard, snaps = snaps}
end

-- A claim: bind it to a parked VM and report on it, or stop and remove it when deleting.
function claim(k)
  local ns, cname = k:match("^(.-)/(.*)$")
  local c = get("claims", k)
  if not c or c.metadata.deletionTimestamp then track(k, nil) end
  if not c then return forget(k) end
  if not c.metadata.deletionTimestamp and secondary[k] == false then secondary[k] = nil end
  unwant(k)
  local spec, status, a = c.spec or {}, c.status or {}, c.metadata.annotations or {}
  local pname = spec.pool
  unreserve(k)
  local function fail(msg)
    unwait(k)
    return report(c, "Failed", msg, a[VM], a[NODE], status.address)
  end
  if not c.metadata.uid or c.metadata.uid == "" or #cname > 63 then return fail("invalid claim UID or name") end
  if not pname or pname == "" or #pname > 63 or (a[POOL] or labels(c)[POOL] or pname) ~= pname then
    return fail("claim pool must be a valid, immutable label")
  end
  local err, saves = check(spec.disks or {})
  if err then return fail(err) end
  local pk, okey = PREFIX .. ns .. "/" .. pname, ns .. "/" .. pname
  local finalized = has(c.metadata.finalizers, FINALIZER)
  if (finalized or a[NAMES]) and a[NAMES] ~= "v2" then return fail("unknown volume naming version") end
  local disks = disk_names(c)
  if a[VM] or a[VMUID] or a[IFUID] or a[DISKS] or a[NODE] or a[ATTACHED] then
    if not a[VM] or not a[VMUID] or not a[IFUID] or not a[NODE] or not a[NAMES] or a[DISKS] ~= disk_id(disks) then
      return fail("restore the original claim binding and disks")
    end
  end
  pools[pk] = true
  if c.metadata.deletionTimestamp then
    if a[VM] and iface_claim[ns .. "/" .. a[VM]] == k then iface_claim[ns .. "/" .. a[VM]] = nil end
    unwait(k)
    if finalized then return release(k, c, pk, okey, ns, disks) end
    return
  end
  if next(saves) then
    for _, d in ipairs(disks) do
      local writer = saves[d.snapshot]
      if writer then
        return fail("disk " .. writer .. " cannot save to input snapshot " .. d.snapshot .. "; choose another save name")
      end
    end
  end
  local objects, conflict = resources(c, disks, {})
  if conflict then later(k); return fail(conflict) end
  if not finalized then
    local f = copy(c.metadata.finalizers or {})
    f[#f + 1] = FINALIZER
    patch("claims", k, {metadata = {finalizers = f, labels = {[POOL] = pname},
      annotations = {[POOL] = pname, [NAMES] = "v2"}}})
  end
  if objects.vm then
    unwait(k)
    return bound(k, c, ns, cname, disks, objects.vm, objects.vols, objects.iface)
  end
  bind(k, c, pk, ns, cname, disks, okey, objects)
end

-- A deleted claim: retire its VM, save its disks, then release Volumes and finalizer.
function release(k, c, pk, okey, ns, disks)
  local pool = pool_obj[okey]
  local r = {}
  if not pool then r[#r + 1] = {"peek", "get", "pools", okey} end
  local names, seen, saves = {}, {}, {}
  for _, d in ipairs(disks) do
    if d.save and d.snapshot and not seen[d.snapshot] then
      seen[d.snapshot] = true
      names[#names + 1] = d.snapshot
    end
    if d.save then
      saves[d.save] = true
      if not seen[d.save] then
        seen[d.save] = true
        names[#names + 1] = d.save
      end
    end
  end
  -- Placement and progress are hints; unrelated hydration and host heartbeats must not
  -- conflict with stopping the VM. Throwaway claims need neither read.
  for _, sn in ipairs(names) do
    local sk = ns .. "/" .. sn
    r[#r + 1] = saves[sn] and {"get", "snapshots", sk} or {"peek", "get", "snapshots", sk}
  end
  local hosts = next(saves) and (not pool or (pool.spec.copies or 1) > 1)
  if hosts then
    r[#r + 1] = {"peek", "list", "hosts", "all"}
  end
  local objects, conflict = resources(c, disks, r)
  if conflict then return report(c, "Failed", conflict) end
  local v, vm, vols, node = objects.extra, objects.vm, objects.vols, objects.node
  local n = 1
  if not pool then
    pool = v[1]
    if pool and pool.metadata.deletionTimestamp then pool = nil end
    pool_obj[okey] = pool
    n = 2
  end
  local vk, found = vm and key(vm), {}
  for i, sn in ipairs(names) do found[ns .. "/" .. sn] = v[n + i - 1] end
  local hmap = {}
  for _, h in ipairs(hosts and v[n + #names] or {}) do hmap[h.metadata.name] = h end
  if vm then
    local spec, st = vm.spec or {}, vm.status or {}
    local stop = (c.metadata.annotations or {})[STOP]
    if vm.metadata.deletionTimestamp then
      -- The agent finalizes instead of publishing status. Wait for disappearance.
      later(k)
      return report(c, "Releasing", "stopping the VM", vk, node)
    end
    if spec.running ~= false or not stop or stop == "" or spec.stopToken ~= stop then
      -- Pin the request atomically with the stop. Use the pre-stop version only
      -- when issuing it: retries survive status writes, a restart needs a new ack.
      stop = c.metadata.uid .. ":" .. vm.metadata.uid .. ":" .. vm.metadata.resourceVersion
      if stop == st.stoppedToken then stop = stop .. ":new" end
      -- A disk saved on delete needs the guest to flush, so a pool whose grace is 0, which
      -- kills at once, gives this VM a short positive grace instead. The patch also carries a
      -- changed pool grace to the VM.
      local grace = pool and pool.spec.gracePeriodSeconds
      if next(saves) and (grace == nil or grace == 0) then grace = SAVE_GRACE end
      patch("claims", k, {metadata = {annotations = {[STOP] = stop}}})
      patch("vms", vk, {spec = {running = false, stopToken = stop, gracePeriodSeconds = grace}})
      later(k)
      return report(c, "Releasing", "stopping the VM", vk, node)
    end
    if st.phase ~= "Stopped" or st.stoppedToken ~= stop then
      later(k)
      return report(c, "Releasing", "stopping the VM", vk, node)
    end
    -- A stop ack can be followed by a running=true patch. Wait for finalization
    -- before the first save so the guest cannot write after the disk is frozen.
    if objects.attached and next(saves) then
      dirty(okey, vk)
      delete("vms", vk)
      later(k)
      return report(c, "Releasing", "waiting for VM removal", vk, node)
    end
  end
  for i, d in ipairs(objects.attached and disks or {}) do
    local vol = vols[i]
    local phase = vol and (vol.status or {}).phase
    if d.save and vol and phase ~= "Ready" and not (phase == "Copying" and vol.status.demand) then
      later(k)
      return report(c, "Releasing", "waiting for volume " .. vol.metadata.name, vk, node)
    elseif d.save and (phase == "Ready" or phase == "Copying") then
      local at = labels(vol)[NODE]
      if not at then
        return report(c, "Failed", "volume " .. vol.metadata.name .. " has no node label", vk, node)
      end
      local sn = found[ns .. "/" .. d.save]
      local st = sn and sn.status or {}
      local source = st.volumeSource
      want(k, ns .. "/" .. d.save)
      local a = vol.metadata.annotations
      local mode = d.snapshot and a[POLICY] or "None"
      local width = tonumber(a[WIDTH])
      if d.snapshot and (not a[ORIGIN] or not a[POLICY] or
          (mode ~= "None" and mode ~= "Hydrate" and mode ~= "OnDemand")) then
        return report(c, "Failed", "missing or invalid source policy for " .. d.volume, vk, node)
      end
      -- The bind pins the pool policy even for a blank disk or unstriped seed.
      if c.metadata.annotations[STRIPING] == "true" then mode, width = "OnDemand", nil end
      if not sn then
        local parent = d.snapshot and found[ns .. "/" .. d.snapshot]
        local striping = mode ~= "None" and {cachePolicy = mode, width = width} or nil
        -- Let snapshot-stripes assign storage labels. Explicit labels would also ask each
        -- storage host to hydrate a full reader, even for an on-demand disk.
        local targets
        if not striping then
          local original = parent and parent.metadata.uid == a[ORIGIN] and d.snapshot
          targets = placement(pool, hmap, at, ns, original, found)
        end
        -- The release batch conditions this create on the attached Volume.
        -- Pin its identity now; only Blip can publish origin after capture.
        create("snapshots", {apiVersion = VERSION, kind = "Snapshot", metadata = {name = d.save,
          namespace = ns, labels = targets, annotations = {[SOURCE] = vol.metadata.uid,
            [ORIGIN] = a[ORIGIN], ["compute.tenon.io/save-parent"] = d.snapshot}},
          spec = {volume = vol.metadata.name, striping = striping},
          status = {volumeSource = {node = at, uid = vol.metadata.uid}}})
      elseif (sn.spec or {}).volume ~= vol.metadata.name or sn.metadata.deletionTimestamp
          or (sn.metadata.annotations or {})[SOURCE] ~= vol.metadata.uid
          or source and (source.node ~= at or source.uid ~= vol.metadata.uid)
          or policy(sn.spec) ~= mode
          or (sn.spec.striping or {}).width ~= width then
        later(k)
        return report(c, "Releasing", "snapshot " .. d.save .. " is taken", vk, node)
      end
      -- A striped origin may only ever reach Stored. Keep the Volume until distribution
      -- finishes, including while an on-demand clone is being materialized for the save.
      local striped = mode ~= "None"
      if not (striped and (st.striping or {}).phase == "Ready" or not striped and ((st.hosts or {})[at] or {}).phase == "Ready") then
        return report(c, "Releasing", "saving snapshot " .. d.save, vk, node)
      end
      -- Only completed claim saves participate in automatic retention. A
      -- replacement carrying the old annotations must not inherit ownership.
      local pin = sn.metadata.annotations[SAVE_UID]
      if pin and pin ~= sn.metadata.uid then return report(c, "Failed", "saved snapshot was replaced", vk, node) end
      if not pin then patch("snapshots", key(sn), {metadata = {annotations = {[SAVE_UID] = sn.metadata.uid}}}) end
    end
  end
  if vk then
    dirty(okey, vk)
    delete("vms", vk)
  end
  for i = 1, #disks do
    if vols[i] then delete("volumes", key(vols[i])) end
  end
  local rest = {}
  for _, f in ipairs(c.metadata.finalizers or {}) do
    if f ~= FINALIZER then rest[#rest + 1] = f end
  end
  patch("claims", k, {metadata = {finalizers = #rest > 0 and rest or null}})
  -- The next absence after a normal release needs no orphan lookup.
  secondary[k] = false
  unwait(k)
  polls[k] = nil
  queue(pk)
end

-- The absent claim get conditions cleanup against recreation. A handed-off
-- deletion can arrive without any child event in this Lua state.
function forget(k)
  unreserve(k)
  unwait(k)
  unwant(k)
  polls[k] = nil
  if secondary[k] == false then secondary[k] = nil; return end
  local ns, cname = k:match("^(.-)/(.*)$")
  local vms, vols = reads({"list", "vms", "claim", ns, cname}, {"list", "volumes", "claim", ns, cname})
  local function remove(w, objects)
    for _, v in ipairs(objects) do
      local a, l = v.metadata.annotations or {}, labels(v)
      if a[OWNER] and a[OWNER] ~= "" and l[POOL] and l[NODE] and not v.metadata.deletionTimestamp
        and a[IDENTITY] == identity(k, a[OWNER], l[POOL], l[NODE], v.metadata.name) then
        if w == "vms" then dirty(ns .. "/" .. l[POOL], key(v)) end
        delete(w, key(v))
        queue(PREFIX .. ns .. "/" .. l[POOL])
      end
    end
  end
  remove("vms", vms)
  remove("volumes", vols)
  if #vms + #vols == 0 then secondary[k] = nil end
end

local function interface(t, k, iface)
  local old = t.ifaces[k]
  local a = iface and ip((iface.spec or {}).ip) or 0
  if old then
    local prev = old.address
    t.used[prev] = t.used[prev] - 1
    if t.used[prev] == 0 then
      t.used[prev] = nil
      -- Try later addresses before revisiting a reported conflict on exhaustion.
      if prev ~= a and not old.conflict and t.used.next then t.used.next = math.min(t.used.next, prev) end
    end
  end
  t.ifaces[k] = nil
  if iface then
    t.used[a] = (t.used[a] or 0) + 1
    local spec, st = iface.spec or {}, iface.status or {}
    local failed = st.phase == "Failed"
    t.ifaces[k] = {address = a, uid = iface.metadata.uid, rv = not iface.metadata.deletionTimestamp and iface.metadata.resourceVersion,
      node = labels(iface)[NODE], len = spec.prefixLength, tap = (spec.type or "tap") == "tap", ready = st.phase == "Ready",
      conflict = failed and (st.message or ""):sub(1, 4096):match("conflicts with")}
  end
end

local function unindex(t, k)
  local v = t.vms[k]
  if not v then return end
  local node = v.node
  if v.claim then
    local n = t.claimed[v.claim] - 1
    t.claimed[v.claim] = n > 0 and n or nil
  end
  if v.owned or v.binding then adjust_load(t, node, -1) end
  if v.owned then t.count = t.count - 1 end
  if v.parked then t.on[node] = t.on[node] - 1 end
  if v.uid then t.running = t.running - 1 end
  withdraw(t, k)
  t.vms[k] = nil
end

-- A replacement can reuse the slot before the previous bind retries.
local function reservation(k, uid)
  local hold = reserved[k]
  if hold and hold.uid == uid then return hold end
end

local function starting(t, k, node, uid, iface, prior)
  local at, retry = now(), t.retry[node]
  if not prior or prior.uid ~= uid or prior.iface ~= iface.uid then
    local grace = retry and at < retry.expires and retry.grace or BOOT_GRACE
    prior = {uid = uid, iface = iface.uid, due = at + grace, grace = grace}
  elseif at >= prior.due and not reservation(k, uid) then
    -- Keep counting the slot until the delete is confirmed. A racing
    -- recovery or claim must not leave surplus stock to trim at random.
    t.vms[k].failed = iface.rv
    table.insert(t.remove, k)
    local grace = math.min(BOOT_MAX, prior.grace * 2)
    t.retry[node] = {grace = grace, expires = at + grace}
    return
  end
  t.starting[k] = prior
  t.check = math.min(t.check or prior.due, prior.due)
end

local function index_vm(t, k, vm, prior)
  local node, claim = labels(vm)[NODE] or "", labels(vm)[CLAIM]
  local v = {node = node, rv = vm.metadata.resourceVersion}
  t.vms[k] = v
  -- Either ownership marker protects a VM. Count duplicate labels so that
  -- losing one generation cannot hide another from the claim-index check.
  if claim or (vm.metadata.annotations or {})[OWNER] then
    v.owned, v.claim = true, claim
    if claim then t.claimed[claim] = (t.claimed[claim] or 0) + 1 end
    adjust_load(t, node, 1)
    t.count = t.count + 1
  elseif not vm.metadata.deletionTimestamp then
    local i, net = t.ifaces[k], t.net
    if not t.on[node] or t.on[node] >= t.want or not parked(vm, t.template)
      or not i or not i.rv or i.node ~= node or not i.tap or i.conflict or i.len ~= net.len
      or net.conflict or net.blocked[i.address] or i.address <= net.first + 1 or i.address >= net.last then
      table.insert(t.remove, k)
      return
    end
    v.parked = true
    t.on[node] = t.on[node] + 1
    -- Transient setup failures can recover in place, but cannot serve a claim.
    if i.ready and i.uid and (vm.status or {}).phase == "Running" and vm.metadata.uid
        and (not t.image or vm.status.session == t.session
          and encode(vm.spec.resources) == t.resources) then
      v.uid = vm.metadata.uid
      -- The same Blip owns a sandbox VM and its local disks. Include its
      -- finalizer in the bind so provisioning needn't wait for a patch and
      -- watch, or race the Volume version check when pinning disk UIDs.
      v.blip = t.image and has(vm.metadata.finalizers, BLIP)
      t.running = t.running + 1
      local hold = reservation(k, v.uid)
      if hold then
        hold.skipped = t.pkey
        v.binding = true
        adjust_load(t, node, 1)
      elseif t.ready[node] and not t.pending[k] then
        local heap = t.free[node] or {}
        t.free[node] = heap
        v.key, v.created = k, vm.metadata.creationTimestamp or ""
        v.at = tonumber(vm.metadata.annotations[PARKED_AT]) or 0
        local empty = #heap == 0
        place(heap, #heap + 1, v)
        t.available = t.available + 1
        if t.striping[node] then t.striped_free = t.striped_free + 1 end
        if empty then refresh(t, node) end
      end
    elseif t.ready[node] then
      starting(t, k, node, vm.metadata.uid, i, prior)
    end
  end
end

local function inventory(pkey, ns, pname, obj, template, spec, hosts, net, config)
  local t = {pkey = pkey, spec = spec, net = net, template = template, want = obj and (obj.spec.parkedPerHost or 1),
    vms = {}, ifaces = {}, used = {}, taken = {}, spare = {}, remove = {}, orphans = {}, fill = {},
    starting = {}, retry = {},
    on = {}, ready = {}, striping = {}, free = {}, claimed = {}, load = {}, count = 0, running = 0,
    available = 0, striped_free = 0, trees = {}, leaf = {}, hosts = 0, turn = {}, serial = 0,
    dirty = {}, pending = {}, vm_only = {}, parking = {}, reading = 0, first = 1, last = 0, phase = "rebuild"}
  -- Membership changes rebuild placement, not the pool's burst budget.
  local prior = plans[pkey]
  t.config = config
  t.image = obj and obj.spec.sandboxImage
  t.sandboxStriping = t.image and obj.spec.sandboxStriping
  if t.image then t.resources = encode(obj.spec.resources) end
  if config and prior and prior.config == config then
    t.last_bind, t.refill_at, t.cursor = prior.last_bind, prior.refill_at, prior.cursor
    t.renew, t.fence = prior.renew, prior.fence
  elseif t.image then
    t.fence = (obj.metadata.annotations or {})[FENCE]
  end
  plans[pkey] = t -- collect events while listing; publish only after both lists succeed
  for node, h in pairs(hosts) do
    if h.selected then t.on[node] = 0 end
    if t.image and h.draining then t.draining = node end
    if t.image and h.ready then t.node, t.session = node, h.session end
    t.ready[node], t.striping[node] = h.ready, h.striping
    if h.ready and h.completeOnly then t.mountHosts = hosts end
    if h.ready then t.hosts = t.hosts + 1 end
  end
  local i = t.hosts
  for node, ready in pairs(t.ready) do
    if ready then t.leaf[node], i = i, i + 1 end
  end
  for _, i in ipairs(reads({"peek", "list", "ifaces", "pool", ns, pname})) do interface(t, key(i), i) end
  for _, vm in ipairs(reads({"peek", "list", "vms", "pool", ns, pname})) do index_vm(t, key(vm), vm) end
  for k, i in pairs(t.ifaces) do
    if i.rv and not t.vms[k] then table.insert(t.orphans, k) end
  end
  return t
end

-- Drain a fixed prefix, so continuous traffic cannot postpone replenishment.
-- Advance only after a successful read. Events racing the read append a new
-- entry; the older result must not overwrite a more recent bind.
local function update(t, pname)
  if not t.finish then t.boot_changed = nil end
  -- Even a silent boot gets a fresh read of both halves before eviction.
  if not t.finish and t.check and now() >= t.check then
    local at = now()
    t.check = nil
    for k, boot in pairs(t.starting) do
      if boot.due <= at then dirty(t.pkey, k)
      else t.check = math.min(t.check or boot.due, boot.due) end
    end
  end
  t.finish = t.finish or t.last
  local last = math.min(t.finish, t.first + POOL_BATCH - 1)
  t.reading = last
  local r, iface_at = {}, {}
  for i = t.first, last do
    r[#r + 1] = {"peek", "get", "vms", t.dirty[i]}
  end
  for i = t.first, last do
    local k = t.dirty[i]
    if not t.vm_only[k] then
      iface_at[k] = #r + 1
      r[#r + 1] = {"peek", "get", "ifaces", k}
    end
  end
  local rows = fetch(r)
  for i = t.first, last do
    local k = t.dirty[i]
    if t.pending[k] == i then
      local node = t.parking[k]
      if node then t.on[node] = t.on[node] - 1 end
      unindex(t, k)
    end
  end
  for i = t.first, last do
    local k = t.dirty[i]
    t.dirty[i] = nil
    if t.pending[k] == i then
      t.pending[k], t.parking[k], t.vm_only[k] = nil, nil, nil
      local vm, iface = rows[i - t.first + 1], rows[iface_at[k]]
      if iface_at[k] then interface(t, k, iface and labels(iface)[POOL] == pname and iface or nil) end
      local prior = t.starting[k]
      t.starting[k] = nil
      if vm and labels(vm)[POOL] == pname then index_vm(t, k, vm, prior) end
      -- A VM relabelled into another pool still occupies its interface.
      if not vm and t.ifaces[k] and t.ifaces[k].rv then table.insert(t.orphans, k) end
      if not vm and iface_at[k] and not iface then
        local node, n = name(k):sub(#pname + 2):match("^(.+)%-(%d+)$")
        if node and t.taken[node] then t.taken[node] = math.min(t.taken[node], tonumber(n) - 1) end
      end
    end
  end
  t.first = last + 1
  if last < t.finish then return false end
  t.finish = nil
  return true
end

local function wake(pk, available)
  local pool = waiters[pk]
  if not pool then return end
  for _, q in ipairs(pool) do
    local ck = q.first
    for _ = 1, available do
      if not ck then break end
      queue(ck)
      ck = waits[ck].next
    end
  end
end

-- A status echo can arrive while the pool key is committing a refill. Check
-- the spec on a separate key so warm claims need not wait for that commit.
-- Only restore a still-current inventory; leave its repair and age clocks alone.
local function check_pool(k)
  local have, rev = plans[k], revision[k]
  if hint[k] or not have or not have.checked or have.host_revision ~= revision then return end
  local obj = reads({"peek", "get", "pools", k})
  if hint[k] or plans[k] ~= have or rev ~= revision[k] or have.host_revision ~= revision
      or now() - have.checked > HINT_AGE or not obj or obj.metadata.deletionTimestamp
      or have.config ~= encode({uid = obj.metadata.uid, spec = obj.spec}) then return end
  hint[k] = have
  wake(PREFIX .. k, have.available)
end

-- A scheduling hint rebuilt by claim replay. Sample it after yielding reads.
local function pending(pk, image)
  local q, other = waiters[pk], image and needs[pk]
  return (q and q[1].count + q[2].count or 0) + (other and other.count or 0)
end

local function plan(pkey, obj, have)
  local pk = PREFIX .. pkey
  have.at = now()
  have.checked = have.at
  hint[pkey] = have
  if not obj then
    pools[pk] = nil
    status_want[pk] = nil
    return
  end
  for node, ready in pairs(have.ready) do
    if ready and have.on[node] < have.want then
      table.insert(have.fill, {node = node, count = have.want - have.on[node]})
    end
  end
  wake(pk, have.available)
  local st = obj.status or {}
  -- Count only observed renewals, never a speculative or conflicted patch.
  if have.renew and (st.heartbeat or 0) > have.renew.after then
    have.renew.after = st.heartbeat
    have.renew.left = have.renew.left - 1
    if have.renew.left == 0 then have.renew = nil end
  end
  local parked = have.image and have.available or have.running
  local backlog = pending(pk, have.image)
  local healthy = have.hosts > 0 and have.want > 0 and not have.net.conflict and (have.room or 0) >= 0
  local idle = have.hosts > 0 and have.available == have.want * have.hosts and (st.healthy or have.want == 0)
    and have.count == 0 and backlog == 0 and st.backlog == 0
  have.interval = have.renew and 1 or (idle and IDLE_RENEW or POLL)
  if have.image or st.parked ~= parked or st.claimed ~= have.count or st.healthy ~= healthy
      or st.backlog ~= backlog or have.at - (st.heartbeat or 0) >= have.interval then
    status_want[pk] = {config = have.config, at = have.at, node = have.node, host_rv = have.host_rv, interval = have.interval,
      striping = have.striping[have.node], completeOnly = have.mountHosts ~= nil,
      active = have.image and healthy and st.healthy and (parked ~= st.parked or have.count ~= st.claimed),
      healthy = healthy, parked = parked, claimed = have.count}
    queue(STATUS .. pkey, 0)
  else
    status_want[pk] = nil
  end
end

-- During sustained demand, seed one slot per deficient host, rotating
-- across polls so a busy prefix cannot starve a newly joined host.
local function trickle(have)
  local fill, cursor = have.fill, have.cursor or ""
  table.sort(fill, function(a, b) return a.node < b.node end)
  local i = 1
  while fill[i] and fill[i].node <= cursor do i = i + 1 end
  have.fill = {}
  for j = 1, math.min(#fill, BURST_BOOTS) do
    local f = fill[(i + j - 2) % #fill + 1]
    f.count, have.cursor = 1, f.node
    have.fill[j] = f
  end
end

function pool(pkey)
  local ns, pname = pkey:match("^(.-)/(.*)$")
  local pk = PREFIX .. pkey
  local have = plans[pkey]
  -- Coalesce new bursts, never the continuation of a bounded batch.
  if have and not (have.phase or have.finish or have.boot_changed) then
    local delay = refill_delay(pk, hint[pkey])
    if delay then return queue(pk, delay) end
  end
  -- The middle of a dirty prefix only refreshes names. Avoid listing and
  -- encoding all hosts per batch. A placement change clears the hint;
  -- always recheck on the last batch before planning or writing anything.
  if have and have.finish and hint[pkey] == have and now() - have.checked < POLL
      and have.first + POOL_BATCH <= have.finish then
    update(have, pname)
    return queue(pk)
  end
  local rev, start, before = revision[pkey] or revision, serial, completed
  local obj, list = reads({"peek", "get", "pools", pkey}, {"peek", "list", "hosts", "all"})
  if rev ~= (revision[pkey] or revision) then return queue(pk) end
  if not observe(list, start, before, pk) then return queue(pk) end
  rev = revision[pkey] or revision
  if obj and obj.metadata.deletionTimestamp then obj = nil end
  pool_obj[pkey] = obj
  -- observe and check_host replace the revision table on any host change.
  -- A pool status echo only changes its entry. Avoid deriving and sorting
  -- the entire placement again on every refill batch with the same inputs.
  local host_revision = revision
  local config = obj and encode({uid = obj.metadata.uid, spec = obj.spec})
  local template, net, hosts, spec
  if have and have.phase ~= "rebuild" and have.host_revision == host_revision and have.config == config then
    template, spec = have.template, have.spec
  else
    template = obj and encode({resources = obj.spec.resources, boot = obj.spec.boot,
      grace = obj.spec.gracePeriodSeconds or false, network = obj.spec.network})
    net = obj and network(obj.spec.network, list)
    hosts = {}
    for _, h in ipairs(list) do
      local storage = (h.status or {}).storage or {}
      local ready = obj and usable(obj, h)
      local session = obj and obj.spec.sandboxImage and (h.status or {}).session
      if obj and obj.spec.sandboxImage then
        ready = ready and #list == 1 and session and session ~= ""
          and (not obj.spec.sandboxStriping or storage.striping and not storage.completeOnly)
      end
      hosts[h.metadata.name] = {selected = obj and selected(obj, h), draining = #list == 1 and draining(h),
        ready = ready, session = session, striping = storage.striping, completeOnly = storage.completeOnly}
    end
    spec = obj and encode({config = config, hosts = hosts, net = net})
  end
  -- A host change may have withdrawn a still valid hint. Restore it before
  -- yielding; a changed template or host selection needs a fresh index.
  if hint[pkey] and hint[pkey].spec ~= spec then hint[pkey] = nil end
  if not have or have.spec ~= spec or have.phase == "rebuild" then
    pools[pk] = true
    have = inventory(pkey, ns, pname, obj, template, spec, hosts, net, config)
  else
    -- Placement is valid again even if draining or refilling takes many
    -- rounds. Binds still expect both versions. Keep the repair
    -- deadline (at) independent of these placement checks.
    if have.at then
      local checked = now()
      local stale = not hint[pkey] or checked - have.checked > HINT_AGE
      hint[pkey], have.checked = have, checked
      if stale then wake(pk, have.available) end
    end
    if not have.phase and not update(have, pname) then return queue(pk) end
  end
  have.host_revision, have.config = host_revision, config
  if have.node then
    local h = list[1]
    have.host_rv = h.metadata.resourceVersion
    expect("hosts", have.node, have.host_rv)
    expect("pools", pkey, obj.metadata.resourceVersion)
    have.room, have.room_hint = capacity(obj, h, have, pk)
    have.host = fingerprint(h)
  end
  if rev ~= (revision[pkey] or revision) then
    -- Recheck the spec before publishing the completed inventory.
    have.phase = "plan"
    return queue(pk)
  end
  local waiting = waiters[pk]
  if have.phase ~= "write" then plan(pkey, obj, have) end
  local due = false
  -- Defer the first repair's replacements, but never slide the deadline
  -- on another bind. Only discard unprobed counts; plan recomputes them.
  if waiting or have.available == 0 or not have.last_bind or now() >= have.last_bind + QUIET then
    have.last_bind, have.refill_at = nil, nil
  elseif #have.fill > 0 and not have.probes then
    have.refill_at = have.refill_at or now() + POLL
    local delay = refill_delay(pk, have, true)
    if delay then
      have.fill = {}
      if #have.remove + #have.orphans == 0 then
        have.phase = nil
        return queue(pk, delay)
      end
    else
      due = true
    end
  elseif #have.fill == 0 and have.phase ~= "write" then
    have.refill_at = nil
  end
  -- Keep the inventory through probe failures and watch invalidations. Even a
  -- pool status echo can interrupt a probe, and a paged rebuild can conflict
  -- indefinitely with new claims sharing the same pool index value. The next
  -- round rechecks placement above before resuming any unfinished writes.
  have.phase = "write"
  -- Skip known stale work. Every delete still checks its version and every
  -- create probes its keys. Recheck attempted writes even on a commit conflict.
  local left = POOL_BATCH
  while left > 0 and #have.remove > 0 do
    local vk = table.remove(have.remove)
    if not have.pending[vk] then
      dirty(pkey, vk)
      expect("vms", vk, have.vms[vk].rv)
      if have.vms[vk].failed then expect("ifaces", vk, have.vms[vk].failed) end
      delete("vms", vk)
    end
    left = left - 1
  end
  local checks = {}
  for i = #have.orphans, math.max(1, #have.orphans - left + 1), -1 do
    table.insert(checks, {"get", "vms", have.orphans[i]})
    left = left - 1
  end
  local got = fetch(checks)
  for i, q in ipairs(checks) do
    table.remove(have.orphans)
    local pending = have.pending[q[3]]
    dirty(pkey, q[3])
    if not got[i] and not pending then
      expect("ifaces", q[3], have.ifaces[q[3]].rv)
      delete("ifaces", q[3])
    end
  end
  if due then
    -- Spend the deadline and advance the cursor only when cleanup
    -- leaves room to probe the entire selection in this batch.
    if left < math.min(#have.fill, BURST_BOOTS) then return queue(pk) end
    trickle(have)
    have.refill_at = now() + POLL
  end
  -- Retain the popped slots, names and addresses, never the probe results.
  -- A retry must condition its own transaction on all three reads again.
  local parks, taken = have.probes or {}, have.taken
  -- A concurrent pool can use the remaining capacity between batches.
  local limit = math.max(0, have.room or math.huge)
  while #parks > limit do table.insert(have.spare, table.remove(parks)) end
  left = left - #parks
  while left > 0 and #have.fill > 0 and #parks < limit do
    local f = have.fill[#have.fill]
    local a, len
    local spare = table.remove(have.spare)
    if spare then a, len = spare[3], spare[4] else a, len = address(have.net, have.used) end
    if not a then
      -- Drain dirty names before planning more parks: this batch may free an IP.
      have.fill = {}
      if left == POOL_BATCH then
        -- No work popped: keep the inventory on retry.
        -- Reprobe addresses skipped for foreign interfaces or failed creates.
        have.phase, have.used.next = nil, nil
        error("network " .. obj.spec.network.cidr .. " is full")
      end
      break
    end
    local n = parked_name(obj, ns, f.node, have, taken)
    parks[#parks + 1] = {f.node, n, a, len}
    f.count = f.count - 1
    if f.count == 0 then table.remove(have.fill) end
    left = left - 1
  end
  if #parks == limit then have.fill, have.probes = {}, nil end
  if #parks > 0 then
    have.probes = parks
    -- Probe each name (a VM or interface of it may exist outside the pool's index) and
    -- check that no other pool's interface holds an address, all in one read.
    local qs = {}
    for _, p in ipairs(parks) do
      qs[#qs + 1] = {"get", "vms", ns .. "/" .. p[2]}
      qs[#qs + 1] = {"get", "ifaces", ns .. "/" .. p[2]}
      qs[#qs + 1] = {"list", "ifaces", "address", p[3]}
    end
    local probed = fetch(qs)
    if rev ~= (revision[pkey] or revision) then return queue(pk) end
    for _, p in ipairs(parks) do
      if checking[p[1]] then return queue(pk) end
    end
    have.probes = nil
    for i, p in ipairs(parks) do
      -- Retry collisions in the next bounded batch. Even a long occupied prefix must
      -- not add unbounded read conditions to this commit.
      local free = #probed[3 * i] == 0
      if not free or probed[3 * i - 2] or probed[3 * i - 1] then
        table.insert(have.fill, {node = p[1], count = 1})
        if free then table.insert(have.spare, p) end
      else
        local k = ns .. "/" .. p[2]
        -- Reserve the slot until a current read confirms or rolls back the
        -- create. A racing watch can defer that read past the next plan.
        dirty(pkey, k)
        have.parking[k] = p[1]
        have.on[p[1]] = have.on[p[1]] + 1
        park(obj, ns, p[1], template, p[2], p[3], p[4])
      end
    end
  end
  have.phase = (#have.remove + #have.orphans + #have.fill > 0) and "write" or nil
  if not obj and not have.phase then plans[pkey] = nil end
  if left < POOL_BATCH or have.first <= have.last then queue(pk)
  elseif obj then
    -- A watch wakeup just before renewal must not push it out another POLL.
    local due = ((obj.status or {}).heartbeat or 0) + have.interval - now()
    queue(pk, have.renew and 1 or (due > 0 and math.min(due, POLL) or POLL))
  end
end

-- Coalesce changes on a separate key. Never stamp an old inventory onto a replacement pool.
local function publish(pkey)
  local k = PREFIX .. pkey
  if not status_want[k] then return end
  -- Show both consumption and refill within a heartbeat; hiding the drop
  -- makes a completed cycle indistinguishable from an unchanged pool.
  local t = now()
  local due = (status_at[pkey] or 0) + (status_want[k].active and 0.20 or 1)
  if t < due then
    queue(STATUS .. pkey, due - t)
    return
  end
  local obj = get("pools", pkey)
  -- A newer inventory may have superseded the count while get yielded. Keep the desired
  -- value until inventory confirms it: Mortise retries a conflicted commit by key.
  local w = status_want[k]
  if not w or not obj or obj.metadata.deletionTimestamp
      or w.config ~= encode({uid = obj.metadata.uid, spec = obj.spec}) then return end
  local image, ns = obj.spec.sandboxImage, obj.metadata.namespace
  local healthy, local_image = w.healthy
  if image then
    local sk = ns .. "/" .. image
    local sn = reads({"peek", "get", "snapshots", sk})
    if w ~= status_want[k] then return end
    if healthy and sn and sn.metadata.uid and not sn.metadata.deletionTimestamp then
      local source = describe(sn)
      if not source.striped or w.striping and not (w.completeOnly and source.policy == "OnDemand") then
        if not source.requested[w.node] then
          expect("hosts", w.node, w.host_rv)
          expect("snapshots", sk, source.rv)
          request(sk, w.node, source)
        end
        if source.remote or source.ready[w.node] then local_image = image end
      end
    end
    healthy = local_image ~= nil
  end
  local st = obj.status or {}
  local parked = image and not healthy and 0 or w.parked
  local backlog = pending(k, image)
  if st.healthy ~= healthy or st.parked ~= parked or st.claimed ~= w.claimed or st.backlog ~= backlog
      or (st.localImages or {})[1] ~= local_image or w.at - (st.heartbeat or 0) >= w.interval then
    -- A null merge patch restores the TRD's [] default (Lua {} is a JSON object).
    patch("pools", pkey, {status = {healthy = healthy, parked = parked, claimed = w.claimed,
      backlog = backlog, localImages = local_image and {local_image} or null, heartbeat = math.floor(w.at)}})
  end
  status_at[pkey], w.active = t, nil
end

-- This singleton can resume watches at saved cursors. Replay live claims to
-- rebuild their waits, and revisit known owners even if the claim vanished
-- while away. Mortise drains these requests on the next active callback.
function reset()
  resync()
  for pk in pairs(pools) do queue(pk) end
  for ck in pairs(holds) do secondary[ck] = true end
  for _, ck in pairs(iface_claim) do secondary[ck] = true end
  for ck in pairs(served_by) do secondary[ck] = true end
  for ck, owned in pairs(secondary) do if owned then queue(ck) end end
  waiters, waits, needs, wants, pools, polls = {}, {}, {}, {}, {}, {}
  serving, served_by = {}, {}
  known, checking = nil, {}
  full = nil
  snap_ok, snap_reads = snapshot_cache()
  hint, pool_obj, plans, revision = {}, {}, {}, {}
  reserved, holds, secondary, iface_claim = {}, {}, {}, {}
  status_want, status_at = {}, {}
end

function reconcile(k)
  if k:sub(1, #HOST) == HOST then return check_host(k:sub(#HOST + 1)) end
  if k:sub(1, #CHECK) == CHECK then return check_pool(k:sub(#CHECK + 1)) end
  if k:sub(1, #STATUS) == STATUS then return publish(k:sub(#STATUS + 1)) end
  if k:sub(1, #PREFIX) == PREFIX then return pool(k:sub(#PREFIX + 1)) end
  return claim(k)
end
