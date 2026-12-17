local settings = {
  tenon   = {grow = 120, shrink = 1800, step = 3},
  mortise = {grow = 60,  shrink = 900,  step = 2},
  blip    = {grow = 30,  shrink = 900,  step = 2},
}

local function horizon(durations)
  local values = {}
  for i, v in ipairs(durations) do values[i] = v end
  table.sort(values)
  return math.min(900, math.max(30, values[math.ceil(#values * 0.9)] or 300))
end

-- Demand is measured in equivalents of a fully utilized VM. Never integrate
-- against an unavailable actuator, nor extrapolate a negative slope into a drain.
local function predict(o, last, n, target, integrate)
  local dt = last and o.at - last.at or 0
  o.demand = o.utilization * n
  o.mean, o.trend, o.integral = o.demand, 0, 0
  if dt > 0 and last.mean then
    local a = 1 - math.exp(-dt / 60)
    o.mean = last.mean + a * (o.demand - last.mean)
    o.trend = last.trend + a * ((o.mean - last.mean) / dt - last.trend)
    if integrate then
      local error = o.mean - n * target
      o.integral = math.min(0.5, math.max(0, last.integral + error * dt / 300))
    end
  end
  o.forecast = o.mean + math.max(0, o.trend) * o.provisioningP90Seconds
  o.runway = o.trend > 0 and math.max(0, (n - o.mean) / o.trend) or -1
  return math.ceil((o.forecast + o.integral) / target)
end

local function pressure(role, o, last, n, want, target)
  local idle = o.utilization <= target * 0.6 and o.mean <= target * (n-1)
  local reason = o.mean > target * n and "Utilization" or "Forecast"
  if role == "tenon" then
    if last and o.diskErrors ~= last.diskErrors then return n, "DiskSampleError" end
    if last and o.queueFull > last.queueFull and o.utilization >= target * 0.5 then
      return math.max(want, n+1), "SharedAdmission"
    end
    if want < n and (not o.zoneRoom or o.hottestDisk >= target or o.hottestAPI >= target) then
      return n, "InsufficientHeadroom"
    end
  elseif role == "mortise" then
    if o.errors > 0 or last and o.waitMs ~= last.waitMs then return n, "Backpressure" end
    if o.runnable > n and o.oldest >= 2 then want, reason = math.max(want, n+1), "RunnableWork" end
    if want > n then
      if o.busyShards <= n then return n, "ShardLimited" end
      want = math.min(want, o.busyShards)
    end
    idle = idle and o.runnable == 0
  else
    if o.waiting > 0 then return math.max(want, n+1), "WaitingForCapacity" end
    if want < n and not o.tailIdle then return n, "TailBusy" end
  end
  if want < n then
    if not idle then return n, "Stable" end
    reason = "ExcessCapacity"
  end
  return want, want == n and "Stable" or reason
end

function recommend(pool, cp, o, history, recovered)
  local spec, prev = pool.spec, (pool.status or {}).autoscaling or {}
  local p, role, r = spec.autoscaling, spec.role, spec.replicas
  local tuning, offset = settings[role], role == "mortise" and 3 or 0
  local stamp, invalid = capacity_policy(pool, cp.spec)
  local target = p.targetUtilization or 0.70
  local rec = {policy = stamp, replicas = r, ready = false, tracking = false, reason = invalid or "Incomplete", since = o.at}
  o.target, o.provisioningP90Seconds = target, horizon(history.durations)
  o.demand, o.mean, o.trend, o.integral, o.forecast, o.runway = 0, 0, 0, 0, 0, -1
  if invalid or o.coverage ~= 1 or o.ready ~= r or (pool.status or {}).phase ~= "Ready" then return rec end
  local old, last = prev.recommendation or {}, prev.observation
  if old.policy ~= stamp then last = nil end
  if last and (last.coverage ~= 1 or last.ready ~= r or o.at - last.at > 35 or o.at <= last.at
      or old.reason == "Incomplete" or old.reason == "Stale") then last = nil end
  if prev.observation and o.watermark <= prev.observation.watermark then rec.reason = "Stale"; return rec end
  if not prev.observation and recovered and recovered.policy == stamp and recovered.observation
      and recovered.observation.coverage == 1 and recovered.reason ~= "Incomplete" and recovered.reason ~= "Stale"
      and o.at > recovered.at and o.at - recovered.at <= 35 then last = recovered.observation end
  local active = not cp.spec.paused and not cp.status.targetRelease and cp.spec.release == cp.status.currentRelease
      and (cp.status.phase == "Ready" or (cp.status.phase == "Check" or cp.status.phase == "Reconciling")
        and not cp.status.recovery and not cp.status.parallel and not cp.status.pending)
  local n = r + offset
  local want = predict(o, last, n, target, active and r < p.maxReplicas and not p.observeOnly)
  local need, reason = pressure(role, o, last, n, want, target)
  local desired = math.min(p.maxReplicas, math.max(p.minReplicas, need - offset))
  if r < p.minReplicas then reason = "BelowMinimum"
  elseif r > p.maxReplicas then
    if need >= n then rec.reason = "AboveMaximum"; return rec end
    reason = "AboveMaximum"
  elseif desired == r and need > n then reason = "AtMaximum"
  elseif desired == r and need < n then reason = "AtMinimum" end
  rec.reason, rec.replicas = reason, math.min(r + tuning.step, math.max(r - 1, desired))
  if desired == r then return rec end
  if not active then rec.reason = "RolloutBusy"; return rec end
  if desired < r and not history.continuous then rec.reason = "HistoryGap"; return rec end
  local growing = desired > r
  if last and last == prev.observation and old.tracking and (old.replicas - r) * (desired - r) > 0 then
    rec.since = old.since
  end
  rec.tracking = true
  rec.ready = o.at - rec.since >= (growing and tuning.grow or tuning.shrink)
  return rec
end
