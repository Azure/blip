-- Drive the same child from a guest finish through scheduler retirement.
local tests = arg[0]:match("^(.*/)") or ""
local dir = tests .. "../controllers/"
local mt = {}
assert(loadfile(tests .. "placement/transport.lua"))({}, mt)
dofile(dir .. "lib/retire.lua")
dofile(dir .. "agent-control.lua")

null = {}
function plain_find(s, p, i) return s:find(p, i, true) end
function json_encode(v) return getmetatable(v) == mt and "[]" or "{}" end
fabric = {tenants = {tenant = {uid = "tenant", networks = {host = true}}}, by_name = {host = {name = "host", uid = "dest"}}}
local child = {metadata = {name = "worker", uid = "child-id"}, status = {phase = "Ready",
  parent = {name = "parent", uid = "parent-id"}, control = {runner = "runner", ready = true,
    turn = 3, active = {turn = 3}, pending = "next"}}}
local parent = {metadata = {uid = "parent-id"}, status = {control = {
  children = array({{name = "worker", busy = true, reported = 2}}),
  reports = array({{child = "worker", turn = 2}, {child = "other", turn = 1}})}}}
local placement = {spec = {phase = "Offered", offer = {origin = "tenant", destination = "dest",
  sandbox = "child-id", attempt = 1}}}
local tx = {}
function begin(origin) assert(origin == "tenant"); return tx end
function tx:reads() return child, placement end
function tx:get(resource, k)
  assert(resource == "sandboxes" and k == "default/parent")
  self.read = true
  return parent
end
function tx:patch(resource, k, patch)
  assert(resource == "sandboxes" and self.read)
  assert(not self[k])
  self[k] = patch.status.control
end
function tx:commit() return true end

local status = request({listener = "worker", method = "POST", peer = "host", path = "/guest/tenant/worker/child-id",
  body = {attempt = 1, input = {op = "finish", runner = "runner", turn = 3, text = "finished"}}})
assert(status == 200 and tx["default/worker"].active == null)
local pc = tx["default/parent"]
assert(pc.children[1].busy and pc.children[1].reported == 3) -- queued prompt still owns a slot
assert(#pc.reports == 2 and pc.reports[1].child == "other" and pc.reports[2].text == "finished")
assert(parent.status.control.children[1].reported == 2) -- the read itself stays immutable
parent.status.control, child.status.control.active = pc, nil

local function interrupt()
  tx.read, tx["default/parent"] = nil, nil
  retire_agent(tx, child)
  return tx["default/parent"]
end
parent.metadata.uid = "replacement"
assert(not interrupt())
parent.metadata.uid, parent.metadata.deletionTimestamp = "parent-id", "now"
assert(not interrupt())
parent.metadata.deletionTimestamp = nil
local interrupted = interrupt()
assert(pc.children[1].busy and not interrupted.children[1].busy and interrupted.children[1].reported == 4)
local report = interrupted.reports[2]
assert(#interrupted.reports == 2 and interrupted.reports[1].child == "other")
assert(report.child == "worker" and report.uid == "child-id" and report.turn == 4 and report.text == "Sandbox interrupted")
parent.status.control = interrupted
assert(not interrupt()) -- replay cannot report the same interruption twice
child.status.control.pending = nil
assert(not interrupt() and not tx.read) -- no more work, no parent condition
