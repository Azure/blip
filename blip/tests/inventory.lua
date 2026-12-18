-- lua5.4 blip/tests/inventory.lua
local controllers = (arg[0]:match("^(.*/)") or "") .. "../controllers/"
dofile(controllers .. "lib/inventory.lua")

local zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
local key1 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
local key2 = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
local decoded = {[zero] = string.rep("\0", 32), [key1] = "\1" .. string.rep("\0", 31),
  [key2] = "\2" .. string.rep("\0", 31), ["AQ=="] = "\1"}
function base64_decode(s) return decoded[s] end
function array(t) return t end
function plain_find(s, text, i) return (string.find(s, text, i, true)) end

local deployment, objects, reads, on_read
function begin(tenant)
  assert(tenant == "")
  return {get = function(_, resource, name)
    reads[#reads + 1] = name
    if resource == "sandboxdeployments" then
      assert(name == "default")
      return deployment
    end
    assert(resource == "sandboxfabrics")
    if on_read then on_read(name) end
    return objects[name]
  end}
end

local root, one, two, host, tenant, other
local function reset()
  reads, on_read = {}, nil
  deployment = {metadata = {}, status = {active = {name = "west", uid = "root"}}}
  host = {name = "z", uid = "ih", cell = 0, ring = "east", address = "10.255.0.1", endpoint = "10.1.0.1:51820"}
  local second = {name = "a", uid = "ia", cell = 0xffffffff, ring = "", address = "192.168.0.1",
    endpoint = "198.51.100.5:51820"}
  tenant = {uid = "t2", pool = "p2", image = "os", class = "s", egress = "MeshOnly",
    networks = {z = "10.2.0.0/24", a = "172.16.0.0/30"}, clientCASha256 = string.rep("f", 64)}
  other = {uid = "t1", pool = "p1", image = "os", class = "s", egress = "Internet",
    networks = {z = "10.2.1.0/24"}}
  root = {metadata = {name = "west", uid = "root"}, spec = {hosts = {host}, tenants = {tenant},
    parts = {{name = "west-1", uid = "one"}, {name = "west-2", uid = "two"}}}}
  one = {metadata = {name = "west-1", uid = "one"}, spec = {hosts = {second}, tenants = {}}}
  two = {metadata = {name = "west-2", uid = "two"}, spec = {hosts = {}, tenants = {other}}}
  objects = {west = root, ["west-1"] = one, ["west-2"] = two}
end

local function reject(reason)
  local ok, err = pcall(load_fabric)
  assert(not ok and plain_find(err, reason, 1), "expected " .. reason .. ", got " .. tostring(err))
  reset()
end

-- Changing the pointer mid-load cannot mix generations. A tenant in the
-- root may have a slice on a host defined in a later part.
reset()
on_read = function(name)
  if name == "west-1" then deployment.status.active = {name = "east", uid = "next"} end
end
local f = load_fabric()
assert(not f.managed and not f.overlay)
assert(table.concat(reads, ",") == "default,west,west-1,west-2")
assert(generation() == "next" and f.generation == "root")
assert(#f.ordered_hosts == 2 and f.ordered_hosts[1] == f.hosts.ih and f.ordered_hosts[2] == f.by_name.a)
assert(f.by_name.z == f.hosts.ih and f.hosts.ia == f.by_name.a and f.hosts.ia.cell == 0xffffffff)
assert(#f.ordered_tenants == 2 and f.ordered_tenants[1] == f.tenants.t2 and f.ordered_tenants[2] == f.tenants.t1)
assert(f.tenants.t2.networks.a == "172.16.0.0/30" and f.tenants.t2.clientCASha256 == tenant.clientCASha256)
assert(#root.spec.hosts == 1 and #root.spec.tenants == 1 and #root.spec.parts == 2)
reject("SandboxFabric east")

deployment = nil
assert(generation() == "")
reject("active sandbox deployment")
deployment.status = nil
assert(generation() == "")
reject("active sandbox deployment")
deployment.metadata.deletionTimestamp = "now"
assert(generation() == "")
reject("active sandbox deployment")
deployment.status.active.uid = ""
assert(generation() == "")
reject("active sandbox deployment")
deployment.status.active.uid = "old"
reject("stale")
for _, name in ipairs({"west", "west-1"}) do
  objects[name] = nil
  reject("missing")
  objects[name].metadata.name = "elsewhere"
  reject("stale")
  objects[name].metadata.uid = "replacement"
  reject("stale")
  objects[name].metadata.deletionTimestamp = "now"
  reject("deleting")
  objects[name].spec = nil
  reject("spec")
  objects[name].spec.tenants = nil
  reject("array")
end
root.spec.hosts = {}
reject("root has no hosts")
one.spec.parts = {}
reject("nested")
root.spec.parts[1].name = "west-2"
reject("invalid or duplicate SandboxFabric part")
for _, uid in ipairs({"", "root", "one"}) do
  root.spec.parts[2].uid = uid
  reject("invalid or duplicate SandboxFabric part")
end
root.spec.parts[1] = nil
reject("array")
two.spec.tenants = {t1 = other}
reject("array")

root.spec.parts, root.spec.tenants = nil, {}
assert(#load_fabric().ordered_tenants == 0)
root.spec.parts = {}
for i = 1, 128 do
  local ref = {name = "west-" .. i, uid = "part-" .. i}
  root.spec.parts[i] = ref
  objects[ref.name] = {metadata = ref, spec = {hosts = {}, tenants = {}}}
  if i == 127 then assert(load_fabric().generation == "root") end
end
reject("too many")

for field, values in pairs({name = {"", "a"}, uid = {"", "ia"}, ring = {false},
    cell = {-1, 1.5, "1", 0x100000000}, endpoint = {"10.1.0.1:51821"},
    address = {"172.15.255.255", "172.32.0.1", "192.169.0.1", "100.64.0.1"}}) do
  for _, value in ipairs(values) do
    host[field] = value
    reject("fabric host")
  end
end
for _, address in ipairs({"10.0.1", "10.0.0.1.2", "10..0.1", "10.256.0.1", "10.01.0.1", "10.0.0.1 "}) do
  host.address = address
  reject("IPv4")
end
for _, ip in ipairs({"0.1.0.1", "127.1.2.3", "169.254.0.1", "224.0.0.1", "255.255.255.255"}) do
  host.endpoint = ip .. ":51820"
  reject("endpoint")
end
for field, values in pairs({uid = {"", "ih", "t1"}, pool = {"", "p1"}, class = {""}, image = {""},
    networks = {{}, false}, egress = {"Peer", "Unknown", "Isolated"}, peer = {{}, false}}) do
  for _, value in ipairs(values) do
    tenant[field] = value
    reject("fabric tenant")
  end
end
other.networks = {ih = "10.2.1.0/24"}
reject("unknown fabric host")
for _, cidr in ipairs({"10.2.1.0/0", "10.2.1.0/31", "10.2.1.0/32", "10.2.1.0/24/8", "10.2.1.0/2e1"}) do
  other.networks.z = cidr
  reject("prefix")
end
for _, cidr in ipairs({"10.2.1.3/24", "172.16.0.0/11", "192.168.0.0/15", "192.0.2.0/24"}) do
  other.networks.z = cidr
  reject("private network")
end
for _, cidr in ipairs({"10.2.0.128/25", "10.2.0.0/16", "10.1.0.0/24", "10.255.0.0/24", "172.16.0.0/30"}) do
  other.networks.z = cidr
  reject("overlapping")
end
host.endpoint = "192.168.0.1:51820"
reject("overlapping")

local function peer(t, key, endpoint)
  t.egress = "Peer"
  t.peer = {publicKey = key, endpoint = endpoint}
end
for _, key in ipairs({"invalid", "AQ==", zero}) do
  peer(other, key, "10.42.0.21:51821")
  reject("peer public key")
end
for _, port in ipairs({"", "0", "65536", "-1", "1.5", " 80", "80:81"}) do
  peer(other, key1, "10.42.0.21:" .. port)
  reject("endpoint")
end
for _, ip in ipairs({"10.2.0.40", "172.16.0.3", "10.255.0.1", "198.51.100.5"}) do
  peer(other, key1, ip .. ":51821")
  reject("overlapping")
end
peer(tenant, key1, "10.42.0.21:1")
peer(other, key1, "10.42.0.22:65535")
reject("shared peer public key")
peer(tenant, key1, "10.42.0.21:1")
peer(other, key2, "10.42.0.21:65535")
assert(load_fabric().tenants.t1.peer.publicKey == key2)

-- Adjacent guest slices, hosts and an endpoint share a managed run. Only
-- host addresses enter the overlay, and the shared gateway appears once.
tenant.networks.z = "10.2.0.0/+24"
host.address, one.spec.hosts[1].address = "10.2.2.0", "10.2.2.1"
host.endpoint = "10.2.2.2:51820"
local routes = load_fabric(true)
assert(#routes.overlay == 1 and routes.overlay[1][1] == 0x0a020200 and routes.overlay[1][2] == 0x0a020201)
assert(#routes.managed == 4 and routes.managed[1][1] == 0x0a020000 and routes.managed[1][2] == 0x0a020202)
assert(routes.managed[2][1] == 0x0a2a0015 and routes.managed[2][2] == 0x0a2a0015)

-- Restored keys stay quarantined through incremental catch-up. A reset,
-- unlike a disconnect, replaces the candidate set even when it is empty.
do
  reset()
  local status, rows = nil, {}
  local e = setmetatable({queue = function() end, key = function(o) return o.metadata.name end,
    persist = function(name, k) rows[name] = k end}, {__index = _G})
  function e.begin()
    return {get = function(_, r) if r == "sandboxdeployments" then return deployment end end,
      create = function(_, _, obj) status = obj.status end, commit = function() return true end}
  end
  assert(loadfile(controllers .. "fabric.lua", "t", e))()
  e.init()
  local function phase(p) e.lifecycle("bliphosts", 0, p) end
  local function published() e.reconcile("z"); return status.publicKey end
  phase("disconnected"); e.restore("z", key1); phase("resume")
  assert(published() == "")
  phase("ready"); assert(published() == key1)
  phase("disconnected"); assert(published() == "")
  phase("resume")
  e.changed("bliphosts", 0, "ih", {metadata={name="z"}, status={ready=true,network={publicKey=key2}}}, false)
  assert(published() == "" and rows.z == key2)
  phase("ready"); assert(published() == key2)
  phase("disconnected"); phase("reset"); phase("ready")
  assert(published() == "" and not rows.z)
end
