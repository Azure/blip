-- Exercise the cross-tenant storage simulation without the Rust disk workers.
local dir = arg[0]:match("^(.*/)") or ""
local function encode(t)
  if type(t) ~= "table" then return string.format("%q", t) end
  local fields = {}
  for k, v in pairs(t) do fields[#fields+1] = string.format("%q=%s", k, encode(v)) end
  table.sort(fields)
  return "{" .. table.concat(fields, ",") .. "}"
end

local function simulation()
  local env = setmetatable({json_encode=encode, null={}, array=function(t) return t end}, {__index=_G})
  for _, path in ipairs({"stripe/fabric.lua", "../controllers/lib/stripes.lua", "../controllers/fabric-stripes.lua"}) do
    assert(loadfile(dir .. path, "t", env))()
  end
  env.start("sb-box-root")
  return env
end

simulation().redistribute()
simulation().evacuate()

local sim = simulation()
for _, n in ipairs({"a", "b", "c"}) do
  sim.rows[n].snapshot.status.hosts[n] = {phase="Stored", shardPool=n, shard=1}
end
sim.tick("d", "Ready")
sim.rows.d.host.status.ready, sim.rows.c.host.status.ready = false, false
sim.tick("a", "Degraded")
sim.finish()
