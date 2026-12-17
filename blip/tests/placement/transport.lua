local fabric, array_mt = ...

-- No wall time elapses while a schedule's transport is paused.
function now() return 1700000000 end
function array(t) return setmetatable(t or {}, array_mt) end
function fnv1a(s)
  local h = 0xcbf29ce484222325
  for i = 1, #s do h = (h ~ s:byte(i)) * 0x100000001b3 end
  return h
end
function key(o)
  local m = o.metadata or o
  if not m.namespace or m.namespace == "" then return m.name end
  return m.namespace .. "/" .. m.name
end
function copy(t)
  if type(t) ~= "table" then return t end
  local c = {}
  for k, v in pairs(t) do c[k] = copy(v) end
  local mt = getmetatable(t)
  return setmetatable(c, mt == false and array_mt or mt)
end

-- Yield after each individual read, including within a batch. Groups can
-- answer in either order, but missing results retain their original slots.
transport = {}
function transport:get(resource, k)
  local row = self:read(resource, k)
  coroutine.yield()
  return row
end
function transport:reads(...)
  local rows, n, reverse = {}, select("#", ...), self:reverse()
  for i = 1, n do
    local at = reverse and n + 1 - i or i
    local pair = select(at, ...)
    rows[at] = self:get(pair[1], pair[2])
  end
  return table.unpack(rows, 1, n)
end
function transport:commit()
  if self:dirty() then coroutine.yield() end
  return self:send()
end

-- Each worker sees a different sole eligible pool. Even a restarted worker
-- with no knowledge of a previous reservation must use the recorded UID.
local hints = {}
hints.__index = hints
function hints:place(work, tenant, previous, sources)
  assert(not sources or type(sources) == "table")
  local uid = self.prefer
  if fabric.hosts[uid] then return uid, self.rv end
end
function hints:release(work, spent) return false end
function hints:retire(work, gone) return false end
function hints:acquire(uid) return fabric.hosts[uid] ~= nil end
function hints:finish(uid) end

function track_claim(work, uid, name, cell, fresh)
  assert(fabric.hosts[uid].cell == cell)
end

return function(origin, uid, prefer, initial, rv)
  local work = {origin = origin, uid = uid, cell = 0, namespace = "default", name = "same", key = "default/same", initial = initial}
  local capacity = setmetatable({prefer = prefer, rv = rv}, hints)
  return coroutine.create(function() return place(work, fabric, capacity) end)
end
