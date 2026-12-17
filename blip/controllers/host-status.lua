local seen = {}

function changed(watch, meta)
  queue(watch == "keepalives" and meta.labels["compute.tenon.io/node"] or key(meta))
end

local function ready(k, host, agent, lease)
  local meta, spec = lease and lease.metadata, lease and lease.spec or {}
  local state, stamp = spec.state or {}, time(spec.renewTime)
  if not meta or meta.deletionTimestamp or host.deletionTimestamp or not stamp
      or (meta.labels or {})["compute.tenon.io/node"] ~= k or spec.holder ~= k
      or type(agent) ~= "string" or agent == "" or state.agent ~= agent or state.hostUID ~= host.uid
      or type(state.interval) ~= "string" or state.interval == "" then
    seen[k] = nil
    return false
  end
  -- A watch event can be a replay, a metadata edit or for an older object.
  -- Time only the actual heartbeat read in the transaction.
  local prev, t = seen[k], now()
  if not prev or prev.uid ~= meta.uid or prev.agent ~= agent then
    prev = {uid = meta.uid, agent = agent, stamp = spec.renewTime, at = math.min(t, stamp)}
    seen[k] = prev
  elseif prev.stamp ~= spec.renewTime then
    -- An observed expiry still fences the session if its patch conflicted.
    if prev.expired then prev.rejoined = meta.resourceVersion end
    prev.stamp, prev.at = spec.renewTime, t
  end
  local left = prev.at + (spec.durationSeconds or 0) - t
  prev.expired = left <= 0
  if left > 0 then queue(k, left) end
  -- A live agent can still be waiting for its initial watches.
  return left > 0 and state.startup == nil, prev
end

function reconcile(k)
  local host, lease = get("hosts", k, "keepalives", k)
  if not host then seen[k] = nil; return end
  local status, change = host.status or {}, {}
  local up, interval = ready(k, host.metadata, status.agent, lease)
  if status.ready ~= up then change.ready, change.readyTime = up, rfc3339(now()) end
  -- Claims and stripes may see only the final ready state after a rejoin.
  -- Keep the first renewal of this interval stable across controller restarts.
  if up then
    local prefix = host.metadata.uid .. "/" .. interval.uid .. "/" .. interval.agent .. "/"
      .. lease.spec.state.interval .. "/"
    if interval.rejoined or not status.ready or (status.session or ""):sub(1, #prefix) ~= prefix then
      local value = prefix .. (interval.rejoined or lease.metadata.resourceVersion)
      if value ~= status.session then change.session = value end
    end
  end
  if next(change) then patch("hosts", k, {status = change}) end
end
