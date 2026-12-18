-- One placement step for a Sandbox UID. Only the origin may choose an offer;
-- only its recorded destination may bind or retire it. Watches are hints.
do
  local VERSION = "compute.tenon.io/v1alpha1"
  local FINALIZER, OWNER = "compute.tenon.io/sandbox", "compute.tenon.io/sandbox-attempt"
  local FENCE = "compute.tenon.io/sandbox-fence"
  local PLACEMENT_HASH = "compute.tenon.io/placement-hash"
  local BOX, PLACEMENT, ATTEMPT = "sandboxes", "sandboxplacements", "sandboxattempts"
  local POOL, CLAIM = "virtualmachinepools", "virtualmachineclaims"

  local function text(v) return type(v) == "string" and v or nil end
  local function uint(v) return math.type(v) == "integer" and v >= 0 end
  local function deleting(o) return o.metadata.deletionTimestamp ~= nil end
  local function live(o) return o and (not deleting(o) or o.metadata.deletionTimestamp == "") end

  local function held(o)
    for _, f in ipairs(o.metadata.finalizers or {}) do if f == FINALIZER then return true end end
    return false
  end

  local function finalizers(o, hold)
    local list = {}
    for _, f in ipairs(o.metadata.finalizers or {}) do
      if f ~= FINALIZER then list[#list + 1] = f end
    end
    if hold then list[#list + 1] = FINALIZER end
    return #list > 0 and list or null
  end

  local function record(kind, namespace, name, spec)
    return {apiVersion = VERSION, kind = kind, spec = spec,
      metadata = {namespace = namespace, name = name, finalizers = {FINALIZER}}}
  end

  -- Route both private watches like the origin Sandbox, even on a different host.
  local function placement_hash(offer)
    return string.format("%016x", fnv1a(offer.origin .. "\0" .. offer.sandbox))
  end

  -- Only a numeric CAS conflict proves the write did not land. A lost
  -- reply must take the error path, retaining any credit until a reread.
  local function commit(tx, scope)
    local ok, code = tx:commit()
    if ok then return true end
    if code == 409 then return false end
    error(scope .. " commit failed: " .. tostring(code))
  end

  -- Only these explanations cross the tenant boundary. Claim messages can
  -- contain host names, storage paths and errors from the infrastructure.
  local messages = {
    ClassUnavailable = "Choose a hardware class offered to this tenant.",
    ImageUnavailable = "Choose an image approved for this tenant.",
    InvalidSource = "Specify exactly one image or valid Snapshot name.",
    InvalidDisk = "Choose unique disk names other than root and one Snapshot or size per disk. "
      .. "ReadOnly disks need a Snapshot and cannot be saved.",
    SnapshotNotFound = "The requested Snapshot was not found in this namespace or is being deleted.",
    SnapshotNotReady = "Wait for the requested Snapshot to be Ready before creating a new Sandbox.",
    SnapshotReplaced = "A pinned Snapshot has been replaced. Create a new Sandbox to use the replacement.",
    InvalidSaveName = "Choose distinct valid save names different from all input Snapshots.",
    SaveNameTaken = "The save name is already in use. Choose a new Snapshot name.",
    ReservingSave = "Reserving Snapshot names for saving disks on deletion.",
    WaitingForCapacity = "Waiting for capacity for this request. Placement will retry automatically.",
    RetryingPlacement = "The offer could not be used. Waiting for it to close before retrying.",
    SavePending = "Startup failed after disk capture. Delete this Sandbox to finish saving. "
      .. "Wait for the Snapshots to become Ready before restoring them.",
    WaitingForRecovery = "Waiting for the original VM and disks to become ready again.",
    PlacementLost = "The original VM is unavailable. It will not be recreated automatically. "
      .. "Contact an operator before deleting this Sandbox if you need its data.",
    RunnerLost = "The agent runner was lost. Its work will not be replayed.",
    TranscriptFull = "TranscriptFull",
    TranscriptUnavailable = "TranscriptUnavailable",
  }

  local function project(sandbox, phase, address, hold, reason)
    local status = {phase = phase, address = address or null, reason = reason or null,
      message = reason and assert(messages[reason]) or null}
    for k in pairs(sandbox.status or {}) do
      if status[k] == nil and k ~= "sources" and k ~= "control" and k ~= "parent" then
        status[k] = null
      end
    end
    local patch = {status = status}
    if hold ~= held(sandbox) then patch.metadata = {finalizers = finalizers(sandbox, hold)} end
    return patch
  end

  -- Rebuild the wire value for exact comparison with the destination and
  -- with a fresh read at the origin. Only claim fields cross to the host.
  local function read_offer(o)
    assert(type(o) == "table" and text(o.origin) and text(o.sandbox) and uint(o.attempt)
      and text(o.destination) and text(o.pool) and text(o.class) and text(o.image)
      and text(o.name) and type(o.disks) == "table" and (o.disks[1] or {}).name == "root"
      and text(o.disks[1].snapshot), "invalid placement offer")
    local disks = {}
    for i, d in ipairs(o.disks) do
      disks[i] = {name = d.name, snapshot = d.snapshot, sizeGiB = d.sizeGiB, readOnly = d.readOnly, save = d.save}
    end
    return {origin = o.origin, sandbox = o.sandbox, name = o.name, attempt = o.attempt,
      destination = o.destination, pool = o.pool, class = o.class, image = o.image, disks = disks, init = o.init}
  end

  local function claim_spec(o)
    return {pool = o.pool, disks = o.disks, init = o.init}
  end

  -- These names become transaction keys, including during deletion. Host disk
  -- names are always derived from UIDs, never from the public Snapshot spec.
  local function snapshot_name(s)
    if not text(s) or #s > 253 or not s:match("^[a-z0-9.-]+$") then return false end
    local parts = "." .. s .. "."
    return not parts:match("%.[.-]") and not parts:match("[.-]%.")
  end

  -- All names are public until resolution. Validate the whole request before
  -- reserving anything; several disks may clone the same input independently.
  local function request_disks(spec)
    if (spec.snapshot == nil) == (spec.image == nil) then return nil, "InvalidSource" end
    local disks = {{name = "root", snapshot = spec.snapshot, save = spec.save}}
    local names, inputs, outputs = {root = true}, {}, {}
    for i, d in ipairs(spec.disks or {}) do
      local n = text(d.name)
      if i > 15 or not n or #n > 20 or not n:match("^[a-z0-9][a-z0-9-]*$") or names[n]
          or (d.snapshot == nil) == (d.sizeGiB == nil)
          or (d.sizeGiB ~= nil and (not uint(d.sizeGiB) or d.sizeGiB == 0))
          or (d.mode and d.mode ~= "CopyOnWrite" and d.mode ~= "ReadOnly")
          or (d.mode == "ReadOnly" and (not d.snapshot or d.save)) then return nil, "InvalidDisk" end
      names[n] = true
      disks[i + 1] = {name = n, snapshot = d.snapshot, save = d.save, sizeGiB = d.sizeGiB,
        readOnly = d.mode == "ReadOnly" or nil}
    end
    for _, d in ipairs(disks) do
      if d.snapshot then
        if not snapshot_name(d.snapshot) then return nil, "InvalidSource" end
        inputs[d.snapshot] = true
      end
    end
    for _, d in ipairs(disks) do
      if d.save then
        if not snapshot_name(d.save) or inputs[d.save] or outputs[d.save] then return nil, "InvalidSaveName" end
        outputs[d.save] = true
      end
    end
    return disks
  end

  -- A single conditional read per distinct name, including absent outputs.
  local function snapshots(tx, namespace, disks, saving, cached)
    local reads, index = {}, {}
    local function add(name)
      if not name or index[name] then return end
      reads[#reads + 1] = {"snapshots", namespace .. "/" .. name}
      index[name] = #reads
    end
    for _, d in ipairs(disks) do
      if not saving and not (cached and cached[d.snapshot]) then add(d.snapshot) end
      add(d.save)
    end
    if #reads == 0 then return {} end
    local rows, found = {tx:reads(table.unpack(reads))}, {}
    for name, i in pairs(index) do found[name] = rows[i] end
    return found
  end

  -- A burst of restores often shares the same public inputs. Keep only
  -- verified Ready mappings in a fixed number of slots. A hash collision is
  -- a miss, and a hit is still a read condition on the origin transaction.
  local recent = {}
  local function source_key(work, name)
    local id = work.origin .. "\0" .. work.namespace .. "/" .. name
    return fnv1a(id) % 1024, id
  end

  local function resolve(tx, req, work, pinned, initial)
    local cached = {}
    if initial then
      for _, d in ipairs(req.disks) do
        local name = d.snapshot
        if name and not cached[name] then
          local slot, id = source_key(work, name)
          local s = recent[slot]
          if s and s.id == id then
            tx:expect("snapshots", work.namespace .. "/" .. name, s.rv)
            cached[name] = s
          end
        end
      end
    end
    local found = snapshots(tx, work.namespace, req.disks, false, cached)
    for _, d in ipairs(req.disks) do
      if d.snapshot then
        local src = cached[d.snapshot]
        if not src then
          local slot, id = source_key(work, d.snapshot)
          recent[slot] = nil
          local s = found[d.snapshot]
          if not live(s) then return found, "SnapshotNotFound" end
          local st, uid = s.status or {}, s.metadata.uid
          if st.phase ~= "Ready" or not text(st.origin) or not text(st.backingUID)
              or not text((s.spec or {}).volume) or not text(uid) then return found, "SnapshotNotReady" end
          src = {id = id, uid = uid, origin = st.origin, rv = s.metadata.resourceVersion}
          cached[d.snapshot] = src
          if src.rv and src.rv ~= "0" then recent[slot] = src end
        end
        if pinned and pinned[d.name] ~= src.uid then return found, "SnapshotReplaced" end
        req.sources, req.locality = req.sources or {}, req.locality or {}
        req.sources[d.name] = src.uid
        d.snapshot = naming.backing(work.origin, src.uid)
        req.locality[d.snapshot] = src.origin
      end
    end
    return found
  end

  -- Check the capture belongs to this exact attempt and disk. A striped
  -- origin can stop at Stored; only the completed layout certifies the save.
  local function finish_save(tx, k, saved, previous, disk)
    local spec, st = saved.spec or {}, saved.status or {}
    local source, node = st.volumeSource or {}, st.origin
    local claim = naming.claim(previous.origin, previous.sandbox, previous.attempt)
    if not live(saved) or spec.volume ~= naming.volume(claim, disk) or not text(saved.metadata.uid)
        or not text(node) or source.node ~= node or not text(source.uid)
        or source.uid ~= (saved.metadata.annotations or {})["compute.tenon.io/volume-uid"]
        or not uint(st.sizeGiB) or st.sizeGiB == 0 then return false end
    if spec.striping or st.striping then
      if (st.striping or {}).phase ~= "Ready" then return false end
    elseif ((st.hosts or {})[node] or {}).phase ~= "Ready" then return false end
    -- The placement disappears on close. Keep the exact attempt so GC can
    -- independently verify the writer and disk without guessing claim names.
    tx:patch("snapshots", k, {
      metadata = {annotations = {["compute.tenon.io/save-attempt"] = tostring(previous.attempt)}},
      status = {origin = previous.destination, phase = "Ready", sizeGiB = st.sizeGiB, backingUID = saved.metadata.uid}})
    return true
  end

  local function policy(spec, tenant)
    if spec.class ~= tenant.class then return "ClassUnavailable" end
    if spec.image and spec.image ~= tenant.image then return "ImageUnavailable" end
  end

  -- Reserve all outputs and pin the input UIDs together before offering.
  local function reserve(o, disks, sources)
    local tx, work = o.tx, o.work
    for _, d in ipairs(disks) do
      tx:create("snapshots", {apiVersion = VERSION, kind = "Snapshot",
        metadata = {namespace = work.namespace, name = d.save}, spec = {volume = work.uid},
        status = {phase = "Pending", disk = d.name}})
    end
    local patch = project(o.sandbox, "Pending", nil, true, "ReservingSave")
    patch.status.sources = sources
    tx:patch(BOX, work.key, patch)
    return commit(tx, "origin") and "now" or "conflict"
  end

  -- The public names stay at the origin. After Closed even an unserved
  -- attempt may have captured disks: never issue those backing names again.
  local function prepare(o)
    local tx, work, placement, gone = o.tx, o.work, o.placement, o.gone
    local spec = o.sandbox and o.sandbox.spec or {}
    local req = {failure = policy(spec, o.tenant)}
    local previous = placement and placement.spec.offer
    if gone and previous then
      -- A forced removal can leave only the private placement to finish GC.
      req.disks = {}
      for i, d in ipairs(previous.disks) do
        req.disks[i] = {name = d.name, save = (placement.spec.saves or {})[d.name]}
      end
    else
      if req.failure and not gone then return req end
      req.disks, req.failure = request_disks(spec)
      if not req.disks then return req end
    end
    local found
    if gone then
      found = snapshots(tx, work.namespace, req.disks, true)
    else
      found, req.failure = resolve(tx, req, work, o.status.sources, o.initial)
      if spec.image then req.disks[1].snapshot = spec.image end
    end
    local captures, missing = nil, {}
    for i, d in ipairs(req.disks) do
      if d.save then
        local name = d.save
        local k, s = work.namespace .. "/" .. name, found[name]
        local old = previous and previous.disks[i]
        local st = s and s.status or {}
        local id = s and naming.backing(work.origin, s.metadata.uid)
        if not s and not previous then
          missing[#missing + 1] = d
        elseif live(s) and (s.spec or {}).volume == work.uid and st.phase == "Pending"
            and st.disk == d.name and not st.origin and (not previous or old and old.name == d.name and old.save == id) then
          if previous and not captures then
            captures = snapshots(begin(previous.destination), "default", previous.disks, true)
          end
          local saved = captures and captures[id]
          if gone then
            if saved then
              if not finish_save(tx, k, saved, previous, d.name) then return nil, "wait" end
            elseif placement and placement.spec.readyClaimUID then
              -- Never erase a served disk's reservation on a missing read.
              return nil, "wait"
            else
              tx:delete("snapshots", k)
            end
          elseif saved then
            req.failure = "SavePending"
          else
            req.saves = req.saves or {}
            req.saves[d.name], d.save = name, id
          end
        elseif not gone then
          req.failure = req.failure or "SaveNameTaken"
        end
      end
    end
    if gone or req.failure then return req end
    if previous and json_encode(previous.disks) ~= json_encode(req.disks) then
      req.failure = "SnapshotReplaced"
    elseif #missing > 0 then
      return nil, reserve(o, missing, req.sources)
    end
    return req
  end

  local function ipv4(s)
    if not text(s) or #s > 15 then return end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a <= 255 and b <= 255 and c <= 255 and d <= 255 and s == string.format("%d.%d.%d.%d", a, b, c, d) then
      return ((a * 256 + b) * 256 + c) * 256 + d
    end
  end

  -- Only a network-aligned slice, excluding network, router and broadcast.
  local function in_slice(address, cidr)
    if not cidr then return false end
    local base, len = cidr:match("^([%d.]+)/(%+?%d+)$")
    local ip = ipv4(address)
    base, len = ipv4(base), tonumber(len)
    if not ip or not base or not len or len < 1 or len > 30 then return false end
    local size = 1 << (32 - len)
    return base % size == 0 and ip > base + 1 and ip < base + size - 1
  end

  local function matches(pool, offer, cidr)
    local s = pool and pool.spec
    return s and live(pool) and cidr and s.sandboxTenantUID == offer.origin
      and s.sandboxImage == offer.image and s.sandboxClass == offer.class and (s.network or {}).cidr == cidr
  end

  -- A hash hit is never proof of identity. In particular, do not adopt a
  -- replacement claim, even when the intent is to delete it.
  local function decide(offer, name, closing, attempt, claim, pinned)
    if not attempt then
      if claim then return nil, "claim without attempt" end
      return closing and "Retire" or "Open"
    end
    local s = attempt.spec or {}
    if not held(attempt) or not s.offer or json_encode(s.offer) ~= json_encode(offer) then
      return nil, "attempt identity mismatch"
    end
    if s.phase ~= "Offered" and s.phase ~= "Closing" then return nil, "invalid attempt state" end
    if pinned ~= nil and s.claimUID ~= pinned then return nil, "claim identity mismatch" end
    if not claim then
      if not closing then return "Revoke" end
      return deleting(attempt) and "Retire" or "Delete"
    end
    local m, phase = claim.metadata, (claim.status or {}).phase
    if (m.annotations or {})[OWNER] ~= name or not text(m.uid) or m.uid == ""
        or (s.claimUID ~= nil and s.claimUID ~= m.uid)
        or not claim.spec or json_encode(claim.spec) ~= json_encode(claim_spec(offer)) then
      return nil, "claim identity mismatch"
    end
    if closing or deleting(attempt) or deleting(claim) or s.phase == "Closing"
        or phase == "Failed" or phase == "Releasing" then return "Stop" end
    return "Observe"
  end

  local function open_attempt(tx, o, offer, name, cidr, warm)
    local k = "default/" .. name
    if not warm and not matches(tx:get(POOL, "default/" .. offer.pool), offer, cidr) then
      -- An earlier Open may have landed just before pool withdrawal.
      local a, c = begin(offer.destination):reads({ATTEMPT, k}, {CLAIM, k})
      if a or c then return nil, "now" end
      return "Closing", "now"
    end
    -- Absence can recur after retirement. The exact offer must be witnessed
    -- *after* taking the pool RV. Our successful create is such a witness;
    -- recovery, a late pool read or a merge patch still needs a fresh GET.
    if not warm or o.placement then
      local p = begin(offer.origin):get(PLACEMENT, o.work.key)
      if not p or not held(p) or deleting(p) or (p.spec or {}).phase ~= "Offered" or p.spec.readyClaimUID
          or not p.spec.offer or json_encode(p.spec.offer) ~= json_encode(offer) then return nil, "now" end
    end
    tx:create(ATTEMPT, record("SandboxAttempt", "default", name, {offer = offer, phase = "Offered"}))
    tx:create(CLAIM, {apiVersion = VERSION, kind = "VirtualMachineClaim", spec = claim_spec(offer),
      metadata = {namespace = "default", name = name, annotations = {[OWNER] = name},
        labels = {[PLACEMENT_HASH] = placement_hash(offer)}}})
    -- A stale watched pool needs an immediate authoritative read.
    if not commit(tx, "destination") then return nil, warm and "now" or "conflict" end
    return "Offered", "watch"
  end

  local function retire_attempt(tx, pk, pool, k, attempt)
    -- Force a version change even on retry with both rows absent. Every
    -- suspended Open carries an older pool version and must now conflict.
    if pool then
      local bit = (pool.metadata.annotations or {})[FENCE] == "1" and "0" or "1"
      tx:patch(POOL, pk, {metadata = {annotations = {[FENCE] = bit}}})
    end
    if attempt then tx:patch(ATTEMPT, k, {metadata = {finalizers = finalizers(attempt, false)}}) end
    if not commit(tx, "destination") then return nil, "now" end
    return "Closed", "now"
  end

  -- A nil phase means reread without publishing anything at the origin.
  local function deliver(o, host, offer, mode, warm)
    local name = naming.claim(offer.origin, offer.sandbox, offer.attempt)
    local k, pk = "default/" .. name, "default/" .. offer.pool
    -- Register before the first read so an event racing a commit reply wakes us.
    if track_claim then track_claim(o.work, offer.destination, name, host.cell, mode == "Open") end
    local tx = warm or begin(offer.destination)
    local pool, attempt, claim
    -- Durable Closing precedes this read. Even when the pool disappeared an
    -- Open may have won just beforehand, so read both rows *after* the pool.
    if mode == "Close" then pool = tx:get(POOL, pk) end
    if mode == "Open" then
      tx:expect(ATTEMPT, k, "0")
      tx:expect(CLAIM, k, "0")
    else
      attempt, claim = tx:reads({ATTEMPT, k}, {CLAIM, k})
    end
    local action, err = decide(offer, name, mode == "Close", attempt, claim, o.pinned)
    -- Once Ready, even an empty destination is a loss, never permission to
    -- open again. Only the pinned claim can still be observed.
    -- Revoke still needs the conditional absence check below: the claim's
    -- storage group may lag the attempt, even after another worker saw both.
    if mode == "Observe" and action ~= "Revoke" and action ~= "Observe" then
      return "Closing", "now"
    end
    assert(action, err)
    local cidr = o.tenant.networks[host.name]
    if action == "Open" then
      return open_attempt(tx, o, offer, name, cidr, warm)
    elseif action == "Retire" then
      return retire_attempt(tx, pk, pool, k, attempt)
    elseif action == "Revoke" then
      -- Seeing only the attempt can be a partial read of a successful Open.
      -- A conditional write must validate claim absence before revocation.
      if not deleting(attempt) and attempt.spec.phase == "Offered" then
        tx:patch(ATTEMPT, k, {spec = {phase = "Closing"}})
      end
    elseif action == "Delete" then
      tx:delete(ATTEMPT, k)
    else
      -- A stale Recover may have read the origin before a concurrent Ready
      -- publication. Only a *committed* origin Closing authorizes deletion.
      tx:patch(ATTEMPT, k, {spec = {claimUID = claim.metadata.uid,
        phase = mode == "Close" and "Closing" or nil}})
      if mode == "Close" then tx:delete(CLAIM, k) end
    end
    if not commit(tx, "destination") then return nil, "conflict" end
    if action == "Observe" then
      local status = claim.status or {}
      if status.phase ~= "Ready" then return "Offered", "watch" end
      if (not text(status.node) or status.node == host.name) and in_slice(status.address, cidr) then
        return "Ready", "now", claim
      end
    end
    return "Closing", mode == "Close" and claim and "watch" or "now"
  end

  local function destination(o, offer, mode, warm)
    local uid, capacity = offer.destination, o.capacity
    local host = o.fabric.hosts[uid]
    if not host or not capacity:acquire(uid, o.work) then return nil, "wait" end
    local ok, phase, step, claim = pcall(deliver, o, host, offer, mode, warm)
    capacity:finish(uid)
    if not ok then error(phase, 0) end
    return phase, step, claim
  end

  -- A queued child alone does not establish a runner.
  local function runner_loss(control)
    local failure = text(control.failure)
    if failure == "TranscriptFull" or failure == "TranscriptUnavailable" then return failure end
    if failure or (text(control.runner) and control.runner ~= "") then return "RunnerLost" end
  end

  -- One origin transaction per step. Never carry the observed state across
  -- retries, even when the ticket remains queued on the same worker.
  local function read_origin(work, fabric, capacity)
    local tenant = assert(fabric.tenants[work.origin], "unknown origin")
    local tx, k = begin(work.origin), work.key
    local sandbox, placement = work.initial
    local initial = sandbox ~= nil
    work.initial = nil
    if sandbox then
      -- A watch can lag deletion, name reuse, or a concurrent offer. Consume
      -- it just once; any conflict or ambiguous reply takes the read path.
      tx:expect(BOX, k, sandbox.metadata.resourceVersion)
      tx:expect(PLACEMENT, k, "0")
    else
      sandbox, placement = tx:reads({BOX, k}, {PLACEMENT, k})
    end
    if sandbox and sandbox.metadata.uid ~= work.uid then sandbox = nil end
    local previous, state = nil, "Closed"
    if placement then
      previous = read_offer((placement.spec or {}).offer)
      assert(previous.origin == work.origin and held(placement), "invalid private placement")
      if previous.sandbox ~= work.uid then
        -- The old UID has its own ticket, possibly on another shard.
        capacity:release(work, false)
        return nil, sandbox and "wait" or "done"
      end
      state = assert(text(placement.spec.phase), "missing placement phase")
    end
    local gone = not sandbox or deleting(sandbox)
    local status = sandbox and sandbox.status or {}
    local pinned = placement and placement.spec.readyClaimUID
    local agent = runner_loss(status.control or {})
    -- Even a queued child already occupies a slot on the parent.
    local hold = placement ~= nil or type(status.parent) == "table" or sandbox and held(sandbox)
    return {tx = tx, work = work, tenant = tenant, fabric = fabric, capacity = capacity,
      initial = initial, sandbox = sandbox, status = status, gone = gone, hold = hold,
      placement = placement, previous = previous, state = state, draining = placement and deleting(placement),
      agent = agent, pinned = pinned, retain = pinned and not gone and not agent}
  end

  -- Publish the public projection together with the private transition.
  -- Only a verified Ready claim can supply guest fields.
  local function publish(o, phase, step, reason, claim)
    local tx, work, sandbox = o.tx, o.work, o.sandbox
    if sandbox then
      local vm = claim and claim.status
      local patch = project(sandbox, phase, vm and vm.address, o.hold and (not o.gone or held(sandbox)), reason)
      patch.status.sources = o.sources
      if vm then
        if vm.userspace then patch.status.userspace = true end
        if o.previous.init and vm.init and math.type(vm.init.exitCode) == "integer" then
          patch.status.init = {exitCode = vm.init.exitCode}
        end
      end
      if type(o.status.control) == "table" and (o.state == "Offered" or o.state == "Closed")
          and (phase == "Closing" or phase == "Failed") then
        -- Report interrupted child work and seal transcripts in the same
        -- transaction that revokes the offer. Never replay it on a new root.
        retire_agent(tx, sandbox)
        patch.status.control = {ready = false, active = null, pending = null, pendingReceipt = null,
          requests = array({}), answers = array({}), reports = array({}), cancel = null}
      end
      tx:patch(BOX, work.key, patch)
    elseif o.state == "Offered" and phase == "Closing" then
      -- An orphaned offer can outlive the runner's Sandbox.
      transcript_seal(tx, work.uid, "Interrupted")
    end
    return commit(tx, "origin") and step or "conflict"
  end

  -- Ready and its private pin commit together. A lost pin or placement
  -- must never turn a live Sandbox back into an unserved request.
  local function lost_pin(o)
    if o.state == "Failed" or (o.retain and o.state ~= "Offered") then return true end
    local status = o.status
    if not o.pinned and (o.placement or held(o.sandbox))
        and (status.phase == "Ready" or status.reason == "WaitingForRecovery") then return true end
    return not o.placement and held(o.sandbox) and (status.phase == "Offered" or status.reason == "PlacementLost")
  end

  local function lost(o)
    -- Keep both finalizers and the offer. Only Sandbox deletion may move
    -- this placement into Closing, even if the policy later changes back.
    if o.placement and o.state ~= "Failed" then o.tx:patch(PLACEMENT, o.work.key, {spec = {phase = "Failed"}}) end
    local step = publish(o, "Failed", "done", "PlacementLost")
    if step == "done" then o.capacity:release(o.work, o.placement ~= nil) end
    return step
  end

  local function offer(o, req)
    local work, tenant, previous = o.work, o.tenant, o.previous
    local uid, pool_rv = o.capacity:place(work, tenant, previous and previous.destination, req.locality)
    if not uid then return publish(o, "Pending", "pending", "WaitingForCapacity") end
    local attempt = previous and previous.attempt or 0
    assert(attempt < math.maxinteger, "attempt overflow")
    local fresh = {origin = work.origin, sandbox = work.uid, name = work.name, attempt = attempt + 1,
      destination = uid, pool = tenant.pool, image = tenant.image, class = tenant.class, init = o.sandbox.spec.init,
      disks = req.disks}
    -- Freeze the watched pool fence before committing the origin. No
    -- destination RPC until that commit succeeds. Retirement must now
    -- invalidate this version even if both destination names are free.
    local warm
    if pool_rv and pool_rv ~= "0" then
      warm = begin(uid)
      warm:expect(POOL, "default/" .. fresh.pool, pool_rv)
    end
    local spec = {offer = fresh, saves = req.saves, phase = "Offered"}
    if o.placement then
      o.tx:patch(PLACEMENT, work.key, {spec = spec})
    else
      local ticket = record("SandboxPlacement", work.namespace, work.name, spec)
      ticket.metadata.labels = {[PLACEMENT_HASH] = placement_hash(fresh)}
      o.tx:create(PLACEMENT, ticket)
    end
    o.hold = true
    if publish(o, "Offered", "now") == "conflict" then
      o.capacity:release(work, false)
      return "conflict"
    end
    -- Start delivery before yielding this worker to the rest of the burst.
    local _, step = destination(o, fresh, "Open", warm)
    return step
  end

  local function closed(o)
    local req, step = prepare(o)
    if not req then return step end
    if not req.failure then o.sources = req.sources end
    o.capacity:release(o.work, false)
    if o.gone or o.draining then
      -- Preserve the attempt counter until the Sandbox is going away too.
      if o.placement and not o.draining then
        o.tx:delete(PLACEMENT, o.work.key)
      elseif o.placement and o.gone then
        o.tx:patch(PLACEMENT, o.work.key, {metadata = {finalizers = finalizers(o.placement, false)}})
      end
      o.hold = o.placement ~= nil and not o.draining
      return publish(o, o.gone and "Closing" or "Pending", o.hold and "now" or "done")
    end
    if o.agent or req.failure then return publish(o, "Failed", "done", o.agent or req.failure) end
    return offer(o, req)
  end

  local function close(o, phase, step)
    if o.retain then return lost(o) end
    if phase == "Closed" then step = o.capacity:retire(o.work, o.gone) and "recycled" or "now" end
    if phase ~= o.state then o.tx:patch(PLACEMENT, o.work.key, {spec = {phase = phase}}) end
    if o.gone then return publish(o, "Closing", step) end
    if o.agent then return publish(o, "Failed", step, o.agent) end
    return publish(o, "Pending", step, "RetryingPlacement")
  end

  local function eligible(o)
    local previous, tenant = o.previous, o.tenant
    local dest = o.fabric.hosts[previous.destination]
    return not policy(o.sandbox.spec or {}, tenant) and not text((o.status.control or {}).failure)
      and previous.pool == tenant.pool and previous.image == tenant.image and previous.class == tenant.class
      and dest and tenant.networks[dest.name] ~= nil
  end

  local function recover(o)
    -- Publish deletion even during a rejection drain or an outage. The
    -- destination close must wait for durable revocation at the origin.
    if o.state == "Failed" or (o.gone and o.sandbox and o.status.phase ~= "Closing")
        or (o.state == "Offered" and (o.gone or o.draining or not eligible(o))) then
      return close(o, "Closing", "now")
    end
    if o.state == "Offered" and not o.pinned and not held(o.sandbox) then return publish(o, "Offered", "now") end
    local mode = o.state == "Closing" and "Close" or o.pinned and "Observe" or "Recover"
    local phase, step, claim = destination(o, o.previous, mode)
    if not phase then return step end
    if phase == "Closing" or phase == "Closed" then return close(o, phase, step) end
    if phase == "Ready" then
      -- A competing pre-Ready rejection must lose the same origin CAS.
      if not o.pinned then o.tx:patch(PLACEMENT, o.work.key, {spec = {readyClaimUID = claim.metadata.uid}}) end
      local released = o.capacity:release(o.work, true)
      return publish(o, "Ready", released and "ready" or "idle", nil, claim)
    end
    if o.pinned then o.capacity:release(o.work, true) end
    return publish(o, "Offered", step, o.pinned and "WaitingForRecovery" or nil)
  end

  -- Return a queue action for this exact origin UID. A conflict is a known
  -- rejection; errors, including ambiguous commits, require a normal retry.
  function place(work, fabric, capacity)
    local o, step = read_origin(work, fabric, capacity)
    if not o then return step end
    if not o.gone and lost_pin(o) then return lost(o) end
    if o.state == "Closed" then return closed(o) end
    assert(o.state == "Offered" or o.state == "Closing" or o.state == "Failed", "invalid placement phase")
    -- Bound the wait for a live runner, including when its writer is offline.
    local control = o.status.control or {}
    if o.gone and o.state == "Offered" and control.ready == true then
      local t = math.floor(now())
      if not uint(control.drainUntil) then
        o.tx:patch(BOX, work.key, {status = {control = {drainUntil = t + 20}}})
        return commit(o.tx, "origin") and "wait" or "conflict"
      end
      if t < control.drainUntil then return "wait" end
    end
    return recover(o)
  end
end
