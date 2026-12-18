-- Hard serving limits apply to both new decisions and decline rollbacks.
function capacity_limit(s, plane)
  if s.role == "tenon" then
    return 996 -- reserve a free storage ordinal in every rack
  elseif s.role == "mortise" then
    return 64 -- one global shard per worker at saturation
  end
  return (plane.blipCapacity or 0) - (s.maxSurge or 1)
end

-- Recheck the envelope in the same transaction as the desired-count write.
function capacity_policy(pool, plane)
  local s, p = pool.spec, pool.spec.autoscaling
  local hi = capacity_limit(s, plane)
  local zones = s.zones or {"1", "2", "3"}
  local stamp = table.concat({s.replicas, s.size, s.osDisk or "", table.concat(zones), p.minReplicas,
    p.maxReplicas, p.targetUtilization or 0.70, tostring(p.observeOnly or false), hi}, ":")
  if p.minReplicas < 3 or p.minReplicas > p.maxReplicas then return stamp, "InvalidBounds" end
  if p.maxReplicas > hi then return stamp, "UnpreparedCapacity" end
  return stamp
end
