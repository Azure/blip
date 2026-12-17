-- lua tests/host-status.lua, from blip/
local clock, discard = 100, false
local status = {agent="b1"}
local host = {metadata={uid="h1"}, status=status}
local function lease(agent)
  return {metadata={uid=agent, resourceVersion="1", labels={["compute.tenon.io/node"]="a"}},
    spec={holder="a", renewTime=tostring(clock), durationSeconds=4,
      state={hostUID="h1", agent=agent, interval=tostring(clock)}}}
end
local heartbeat = lease("b1")
local env = setmetatable({
  now=function() return clock end, time=tonumber, rfc3339=tostring,
  get=function() return host, heartbeat end,
  queue=function(k, delay) assert(k == "a" and (not delay or delay > 0)) end,
  patch=function(_, _, p)
    if not discard then for k,v in pairs(p.status) do status[k] = v end end
  end,
}, {__index=_G})
local controllers = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
local restart = assert(loadfile(controllers .. "host-status.lua", "t", env))
restart()
local function check(up)
  env.reconcile("a")
  assert(status.ready == up)
  return status.session
end
local first = check(true)
assert(first)
-- Neither a metadata edit nor a delayed watch callback extends a dead process's lease.
clock = 103
heartbeat.metadata.resourceVersion = "2"
env.changed("keepalives", heartbeat.metadata)
assert(check(true) == first)
clock = 104
-- Blip rejoined before expiry was reconciled. A failed commit must retry the new session.
heartbeat.metadata.resourceVersion, heartbeat.spec.renewTime = "3", "104"
heartbeat.spec.state.interval = "104"
discard = true
env.reconcile("a")
discard = false
local second = check(true)
assert(second ~= first and status.readyTime == "100")
restart()
assert(check(true) == second)
-- A replacement with the same host and Keepalive UIDs must inspect its shards again.
status.agent = "d2"
check(false)
heartbeat.spec.state.agent, heartbeat.metadata.resourceVersion = "d2", "4"
local third = check(true)
assert(third ~= second)
-- The same reporter lost the lease and withdrew readiness. Mortise may see
-- only the recreated lease, even after a restart.
status.ready = false
heartbeat.metadata.uid, heartbeat.metadata.resourceVersion = "replacement", "5"
restart()
local fourth = check(true)
assert(fourth ~= third)
clock = 105
heartbeat.metadata.resourceVersion, heartbeat.spec.renewTime = "6", "105"
assert(check(true) == fourth)
heartbeat.spec.holder = "other"
check(false)
assert(status.readyTime == "105")
heartbeat.spec.holder = "a"
heartbeat.metadata.resourceVersion, heartbeat.spec.state.interval = "7", "104"
check(true)
local resumed = assert(status.session)
assert(resumed ~= fourth)
restart()
check(true)
assert(status.session == resumed)
heartbeat.spec.state.interval, heartbeat.metadata.resourceVersion = "105", "8"
heartbeat.spec.renewTime = "105"
check(true)
assert(status.session ~= resumed)

-- Mortise missed both the expiry and the first renewal after the gap.
clock = 111
heartbeat.spec.state.interval = "109"
heartbeat.spec.renewTime, heartbeat.metadata.resourceVersion = "111", "9"
restart()
local after = check(true)
assert(after ~= resumed)
-- Missing several ordinary renewals in the same interval is harmless.
clock = 116
heartbeat.spec.renewTime, heartbeat.metadata.resourceVersion = "116", "14"
assert(check(true) == after)
restart()
assert(check(true) == after)

host.metadata.uid = "h2"
check(false)
heartbeat.spec.state.hostUID, heartbeat.spec.renewTime = "h2", "116"
check(true)
host.metadata.deletionTimestamp = "116"
check(false)

-- A healthy lease isn't a ready interval until every required watch syncs.
host.metadata.deletionTimestamp, host.metadata.uid = nil, "h1"
status.agent = "starting"
heartbeat = lease(status.agent)
local state = heartbeat.spec.state
state.startup = {agent=status.agent, resource="networkinterfaces"}
local old = status.session
for i = 1, 6 do
  clock = clock + 1
  heartbeat.spec.renewTime, heartbeat.metadata.resourceVersion = tostring(clock), tostring(i)
  if i == 3 then restart() end
  assert(check(false) == old)
end
state.startup, state.interval, heartbeat.metadata.resourceVersion = nil, tostring(clock), "7"
local synced = check(true)
assert(synced ~= old)
restart()
assert(check(true) == synced)
-- A successor must clear the startup marker and publish a complete binding.
state.startup = {agent="starting", resource="networkinterfaces"}
status.agent = "next"
check(false)
state.agent = status.agent
check(false)
state.startup = nil
assert(check(true) ~= synced)
for _, field in ipairs({"agent", "hostUID", "interval"}) do
  local value = state[field]
  state[field] = nil
  check(false)
  state[field] = value
  check(true)
end
status.agent, state.agent, state.hostUID = nil, nil, nil
check(false)
