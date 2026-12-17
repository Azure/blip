-- Recheck the envelope in the same transaction as the desired-count write.
function capacity_policy(pool, plane)
  local s, p = pool.spec, pool.spec.autoscaling
  local lo, hi = 0, 1000
  local zones = s.zones or {"1", "2", "3"}
  if s.role == "tenon" then
    lo, hi = 3, 3 + 332 * #zones
    if zones[1] == "1" then hi = hi + 1 end -- ordinal 999 is in zone one
  elseif s.role == "blip" then
    hi = plane.blipCapacity or 0
    lo = hi >= 3 and 3 or 1
  else
    hi = math.min(61, plane.mortiseCapacity or 0) -- 64 global shards, including seed workers
  end
  local stamp = table.concat({s.replicas, s.size, s.osDisk or "", table.concat(zones), p.minReplicas,
    p.maxReplicas, p.targetUtilization or 0.70, tostring(p.observeOnly or false), hi}, ":")
  if p.minReplicas < lo or p.minReplicas > p.maxReplicas then return stamp, "InvalidBounds" end
  if p.maxReplicas > hi then return stamp, "UnpreparedCapacity" end
  return stamp
end
