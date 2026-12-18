-- Reuse one fabric allocation. A healthy reply from the previous execution
-- pool must not make the new provider binding eligible to replace capacity.
local name, tenant = "blip-4", "tenant-uid"
settings = {hosts = {[name] = tenant}}
null = {}
function now() return 100 end
function time(t) return t end
local vm = {metadata = {}, spec = {role = "blip"}, status = {vmID = "new"}}
local function meta(uid)
  return {uid = uid, labels = {["compute.tenon.io/node"] = name}}
end
local guest = {metadata = {}, status = {healthy = true, heartbeat = 88}}
local data = {
  hosts = {[name] = {metadata = meta("host"), status = {agent = "session", ready = true}}},
  leases = {[name] = {metadata = meta("lease"), spec = {holder = name, renewTime = 99, durationSeconds = 20,
    state = {interval = 90, hostUID = "host", agent = "session"}}}},
  pools = {[name] = {metadata = meta("disk"), status = {phase = "Ready"}}},
  guests = {["default/mortise-system"] = guest},
}
function begin(uid)
  if uid == "" then
    return {get = function() return vm end, commit = function() return true end,
      patch = function(_, _, _, p) vm.status.blip = p.status.blip end}
  end
  assert(uid == tenant)
  return {reads = function(_, ...)
    local out = {}
    for i, r in ipairs({...}) do out[i] = data[r[1]][r[2]] end
    return table.unpack(out)
  end}
end
dofile("controllers/blip-health.lua")
reconcile(name)
assert(not vm.status.blip)
guest.status.heartbeat = 98
reconcile(name)
assert(vm.status.blip.vmID == "new" and vm.status.blip.poolUID == "disk" and vm.status.blip.at == 98)
guest.status.healthy = false
reconcile(name)
assert(vm.status.blip == null)
guest.status.healthy = true
data.leases[name].spec.state.agent = "previous"
reconcile(name)
assert(vm.status.blip == null)
