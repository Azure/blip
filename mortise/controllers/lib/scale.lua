-- Only new, complete rounds of member reports advance a window. A timer,
-- a shard checkpoint or one chatty member can't sustain pressure by itself.
function scale(previous, at, count, limit, reports, minimum)
  local old = previous or {}
  local floor = math.min(limit, minimum or 1)
  local want = math.min(limit, math.max(floor, old.want or count))
  local decision = {want = want, cooldown = old.cooldown}
  if want ~= count or count == 0 or #reports ~= count then return decision end

  local sample, work, shards, load, idle = at, 0, 0, 0, true
  for _, r in ipairs(reports) do
    if r.throttled or r.error ~= "" or not r.running then return decision end
    sample = math.min(sample, r.at)
    load = load + r.utilization
    if r.ready > 0 or r.utilization > 0.25 then idle = false end
    if r.ready > 0 and r.oldestReadyMs >= 2000 then
      work = work + math.min(r.ready, 64)
      shards = shards + r.busyShards
    end
  end
  if old.cooldown and sample < old.cooldown then return decision end
  local continuous = old.sample and sample - old.sample <= 20
  decision.sample = sample
  if count < limit and load >= 0.8 * count and work > count and shards > count then
    decision.hot = continuous and old.hot or at
    if sample >= decision.hot + 30 then decision.want = math.min(limit, count * 2, work, shards) end
  elseif count > floor and idle then
    decision.idle = continuous and old.idle or at
    if sample >= decision.idle + 120 then decision.want = math.max(floor, (count + 1) // 2) end
  end
  if decision.want ~= count then
    return {want = decision.want, cooldown = at + 30}, {
      reason = decision.hot and "pressure" or "idle", windowSeconds = sample - (decision.hot or decision.idle),
      utilization = load / count, agedReady = work, busyShards = shards}
  end
  return decision
end
