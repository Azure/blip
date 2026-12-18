-- Stateless singleton. All watches are passive: one bounded sample per round,
-- even when thousands of leases renew or the control plane is rolling.
local STREAM = "default/azure-capacity"

function init() queue("sample") end

local function replay(pool, prior)
  local tx = begin("")
  local stream = tx:get("streams", STREAM)
  if not stream or stream.metadata.deletionTimestamp then return end
  local uid = stream.metadata.uid
  local function read(cursor)
    return tx:reads({"stream", "streams", STREAM, {uid = uid, after = cursor, headersOnly = true}})
  end
  local same = prior.uid == uid
  local h = {uid = uid, durations = same and prior.durations or array({}), continuous = same,
    decision = same and prior.decision or 0, outcome = same and prior.outcome or 0,
    blocked = same and prior.blocked or 0}
  local page = read(same and prior.cursor or 0)
  if page.code == 410 and page.earliest then
    h.continuous, h.durations = false, array({})
    page = read(page.earliest - 1)
  end
  if page.code or page.sealed then return end
  -- Seek to the recent window after an extended outage. Samples carry a
  -- bounded copy of the duration distribution for cold-start reconstruction.
  if page.next < page.latest then
    h.continuous = false
    page = read(math.max(page.earliest - 1, page.latest - 90))
    if page.code then return end
  end
  local recovered, seen
  for _, row in ipairs(page.records) do
    local r = row.headers or {}
    if r.poolUID == pool.metadata.uid then
      if r.type == "decision" then
        h.decision = r.at
      elseif r.type == "outcome" and r.result == "Blocked" then
        h.blocked = r.started
      elseif r.type == "outcome" and r.started ~= h.outcome then
        h.outcome = r.started
        if r.result == "Ready" and r.desiredReplicas > r.previousReplicas then
          h.durations[#h.durations+1] = r.at - r.started
          if #h.durations > 20 then table.remove(h.durations, 1) end
        end
      elseif r.type == "sample" then
        if not h.continuous and r.durations then h.durations = r.durations end
        recovered, seen = r, r.at
      end
    end
  end
  h.cursor = page.next
  local last = ((pool.status or {}).autoscaling or {}).observation
  h.continuous = h.continuous and seen ~= nil and last ~= nil and seen == last.at and now() - seen <= 35
  return h, recovered
end

local function publish(tx, pool, cp, o, batches)
  local prev = (pool.status or {}).autoscaling or {}
  local ok, h, recovered = pcall(replay, pool, prev.history or {})
  if not ok or not h then
    h = {uid = "", cursor = 0, continuous = false, durations = array({})}
    recovered = nil
  end
  local rec = recommend(pool, cp, o, h, recovered)
  local state = {observation = o, recommendation = rec, history = h}
  if h.uid ~= "" then
    local batch = batches[h.uid] or array({})
    batches[h.uid] = batch
    local function add(row)
      row.role, row.poolUID = pool.spec.role, pool.metadata.uid
      batch[#batch+1] = {headers = row}
    end
    -- Only replay acknowledges an append. Retry a lost write; a lost response
    -- is recognized by its pool + decision timestamp on the following round.
    local d = prev.lastDecision
    if d and h.decision ~= d.started then
      add({type = "decision", at = d.started, previousReplicas = d.previousReplicas,
           desiredReplicas = d.desiredReplicas, reason = d.reason})
    end
    add({type = "sample", at = o.at, observation = o, durations = h.durations,
         policy = rec.policy, recommendation = rec.replicas, reason = rec.reason})
    if d and d.result == "Pending" and cp.status.phase == "Blocked" and h.blocked ~= d.started then
      add({type = "outcome", at = o.at, started = d.started, result = "Blocked",
           previousReplicas = d.previousReplicas, desiredReplicas = d.desiredReplicas})
    elseif d and d.result ~= "Pending" and h.outcome ~= d.started then
      add({type = "outcome", at = d.finished, started = d.started, result = d.result,
           previousReplicas = d.previousReplicas, desiredReplicas = d.desiredReplicas})
    end
  end
  local change = {status = {autoscaling = state}}
  local d = prev.lastDecision
  if pool.status and pool.status.declinedUID then change.status.declinedUID = null end
  if d and d.result == "Pending" then
    if d.candidateUID and d.candidateUID == pool.status.declinedUID and pool.spec.replicas == d.desiredReplicas then
      change.spec = {replicas = d.previousReplicas}
      state.lastDecision = {result = "Declined", finished = o.at}
    elseif pool.spec.replicas ~= d.desiredReplicas or (pool.status.phase == "Ready" and o.ready == d.desiredReplicas) then
      state.lastDecision = {result = pool.spec.replicas == d.desiredReplicas and "Ready" or "Superseded", finished = o.at}
    end
  elseif rec.ready and not pool.spec.autoscaling.observeOnly then
    change.spec = {replicas = rec.replicas}
    state.lastDecision = {started = o.at, previousReplicas = pool.spec.replicas,
      desiredReplicas = rec.replicas, reason = rec.reason, result = "Pending", finished = null,
      candidateUID = rec.replicas < pool.spec.replicas and o.tailUID or null}
  end
  tx:expect("pools", key(pool), pool.metadata.resourceVersion)
  tx:patch("pools", key(pool), change)
end

function reconcile(k)
  local tx, pools, batches = begin(""), {}, {}
  for _, pool in ipairs(tx:list("pools", "pools")) do
    if pool.spec.autoscaling and not pool.metadata.deletionTimestamp then pools[pool.spec.role] = pool end
  end
  local cp = next(pools) and tx:get("planes", "default")
  if cp and cp.status and not cp.metadata.deletionTimestamp then
    local samples = observations(pools, tx:list("slots", "slots"))
    for role, pool in pairs(pools) do publish(tx, pool, cp, samples[role], batches) end
    local ok, code = tx:commit()
    if not ok and code == 409 then return queue(k, 1) end
    assert(ok, code)
    -- The object transaction owns the estimates and cursor. One best-effort
    -- append after commit; a lost reply never repeats a scale operation.
    for uid, rows in pairs(batches) do pcall(append, "", "streams", STREAM, {uid = uid, records = rows}) end
  end
  queue(k, 15)
end
