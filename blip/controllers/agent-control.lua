-- Only steering instructions advance the control revision. Turn boundaries, the
-- parent's busy slots and transcript lifetime are fenced by the same reads.
local MAX_CHILDREN, MAX_BUSY, MAX_DEPTH = 16, 8, 3

local function unsigned(n)
  return math.type(n) == "integer" and n >= 0
end

local function is_array(v)
  return type(v) == "table" and (#v > 0 or (not next(v) and json_encode(v) == "[]"))
end

-- Limits are bytes. Match str::trim's Unicode whitespace test without
-- trimming the value itself: prompts and IDs are hashed verbatim.
local function short(s, limit)
  if type(s) ~= "string" or #s > limit then return end
  for _, cp in utf8.codes(s) do
    if not ((cp >= 9 and cp <= 13) or cp == 32 or cp == 0x85 or cp == 0xa0 or cp == 0x1680
        or (cp >= 0x2000 and cp <= 0x200a) or cp == 0x2028 or cp == 0x2029
        or cp == 0x202f or cp == 0x205f or cp == 0x3000) then return s end
  end
end

local defaults = {revision = 0, ready = false, runner = "", host = "", turn = 0, transcript = false}
local strings = {"session", "failure", "pending", "result"}
local lists = {"requests", "answers", "receipts", "children", "reports"}
local function control(s)
  local c = (s.status or {}).control
  if c == nil then c = {} end
  assert(type(c) == "table" and not is_array(c), "invalid sandbox control")
  c = copy(c)
  for k, v in pairs(defaults) do
    if c[k] == nil then c[k] = v end
    assert(type(c[k]) == type(v), "invalid control field: " .. k)
  end
  assert(unsigned(c.revision) and unsigned(c.turn) and (c.cancel == nil or unsigned(c.cancel)),
    "invalid control counter")
  for _, k in ipairs(strings) do
    assert(c[k] == nil or type(c[k]) == "string", "invalid control field: " .. k)
  end
  for _, k in ipairs(lists) do
    if c[k] == nil then c[k] = array({}) else assert(is_array(c[k]), "invalid control list: " .. k) end
  end
  return c
end

local function save(tx, k, c)
  -- These fields can be consumed. Omitting them from a merge patch would
  -- resurrect a finished turn or dispatch a queued prompt twice.
  c.active, c.pending, c.cancel = c.active or null, c.pending or null, c.cancel or null
  c.pendingReceipt = c.pendingReceipt or null
  tx:patch("sandboxes", k, {status = {control = c}})
end

-- Only a transaction conflict asks the caller to reread and retry. A 409
-- returned by validation is a definitive reply to this request.
local function commit(tx, out)
  local ok, code = tx:commit()
  if ok then return 200, out end
  if code ~= 409 then return 503, "backend unavailable" end
end

local function find(rows, field, value)
  for _, row in ipairs(rows) do
    if type(row) == "table" and row[field] == value then return row end
  end
end

local function offered(requests, answer)
  for _, r in ipairs(requests) do
    if type(r) == "table" and r.id == answer.request and is_array(r.options)
        and find(r.options, "optionId", answer.option) then return true end
  end
  return false
end

local fields = {uid = 0, revision = 0, id = 0, prompt = 1, cancel = 1, answer = 1}
local function instruction(c, input)
  if type(input) ~= "table" or is_array(input) then return 400, "expected instruction" end
  local count = 0
  for k in pairs(input) do
    if fields[k] == nil then return 400, "expected revision and one instruction" end
    count = count + fields[k]
  end
  if count ~= 1 or not unsigned(input.revision) then return 400, "expected revision and one instruction" end

  -- Hash the complete canonical instruction, including an explicit ID. A
  -- retry must still succeed after the revision or runner has moved on.
  local digest = sha256(json_encode(input))
  local id = input.id
  if id == nil then id = digest elseif not short(id, 128) then return 400, "invalid id" end
  local old = find(c.receipts, "id", id)
  if old then
    if old.hash ~= digest then return 409, "id reused" end
    return 200, {revision = old.revision, id = id}
  end
  if input.revision ~= c.revision or not c.ready then return 409, "stale revision or runner not ready" end

  if input.prompt ~= nil then
    if not short(input.prompt, 32768) then return 400, "invalid prompt" end
    if c.pending then return 409, "next turn occupied" end
    c.pending = input.prompt
    c.pendingReceipt = {id = id, revision = c.revision + 1}
  elseif input.cancel ~= nil then
    if not c.active or not unsigned(input.cancel) or input.cancel ~= c.turn or c.cancel then
      return 409, "turn is not active"
    end
    c.cancel = c.turn
  else
    local a = input.answer
    if type(a) ~= "table" or type(a.request) ~= "string" or type(a.option) ~= "string" then
      return 400, "expected request and option"
    end
    for k in pairs(a) do
      if k ~= "request" and k ~= "option" then return 400, "expected request and option" end
    end
    if not offered(c.requests, a) or find(c.answers, "request", a.request) then
      return 409, "unknown request or option"
    end
    c.answers[#c.answers + 1] = a
  end
  assert(c.revision < math.maxinteger, "control revision overflow")
  c.revision = c.revision + 1
  c.receipts[#c.receipts + 1] = {id = id, hash = digest, revision = c.revision}
  if #c.receipts > 16 then table.remove(c.receipts, 1) end
  return 200, {revision = c.revision, id = id}
end

local function parent(tx, s)
  local ref = (s.status or {}).parent
  if type(ref) ~= "table" or type(ref.name) ~= "string" then return end
  local k = "default/" .. ref.name
  local p = tx:get("sandboxes", k)
  if p and p.metadata.uid == ref.uid and not p.metadata.deletionTimestamp then return control(p), k end
end

local function full(c)
  local busy = 0
  for _, row in ipairs(c.children) do
    if type(row) == "table" and row.busy == true then busy = busy + 1 end
  end
  return busy >= MAX_BUSY
end

local function reserve(c, name)
  local row = find(c.children, "name", name)
  if not row or (row.busy ~= true and full(c)) then return false end
  row.busy = true
  return true
end

local function report(tx, s, c)
  local pc, pk = parent(tx, s)
  if not pc then return end
  local name = s.metadata.name
  local row = find(pc.children, "name", name)
  if not row or (unsigned(row.reported) and row.reported >= c.turn) then return end
  row.reported, row.busy = c.turn, c.pending ~= nil or #c.reports > 0
  -- At most one unread summary per child; the transcript holds full turns.
  local reports = array({})
  for _, r in ipairs(pc.reports) do
    if type(r) ~= "table" or r.child ~= name then reports[#reports + 1] = r end
  end
  reports[#reports + 1] = {child = name, uid = s.metadata.uid, turn = c.turn, text = c.result}
  pc.reports = reports
  save(tx, pk, pc)
end

local function steer(origin, name, uid, input)
  local k = "default/" .. name
  for _ = 1, 5 do
    local tx = begin(origin)
    local s = tx:get("sandboxes", k)
    if not s then return 404, "sandbox gone" end
    if input.uid ~= uid or s.metadata.uid ~= uid or s.metadata.deletionTimestamp then return 409, "stale sandbox" end
    local c = control(s)
    local old = c.revision
    local status, receipt = instruction(c, input)
    if status ~= 200 or c.revision == old then return status, receipt end
    if input.prompt then
      local pc, pk = parent(tx, s)
      if pc then
        if not reserve(pc, name) then return 429, "fan-out limit" end
        save(tx, pk, pc)
      end
    end
    if not c.transcript then
      transcript_open(tx, s)
      c.transcript = true
    end
    save(tx, k, c)
    local code, out = commit(tx, receipt)
    if code then return code, out end
  end
  return 409, "concurrent steering"
end

local function spawn(tx, s, c, input)
  local id, prompt = short(input.key, 128), short(input.prompt, 32768)
  if not id or not prompt then return 400, "expected key and prompt" end
  local uid, name = s.metadata.uid, s.metadata.name
  local child = "worker-" .. sha256(uid .. "/" .. id):sub(1, 32)
  local fingerprint = sha256(prompt)
  local row = find(c.children, "name", child)
  if row then
    if row.hash ~= fingerprint then return 409, "key reused" end
    return 200, {name = child}
  end
  local depth = (s.status.parent or {}).depth
  if not unsigned(depth) then depth = 0 end
  if depth >= MAX_DEPTH or #c.children >= MAX_CHILDREN or full(c) then return 429, "fan-out limit" end
  -- Children start from exactly the same immutable inputs, never the live
  -- writable devices, parent session or its reserved output names.
  local spec = copy(s.spec)
  spec.save = nil
  for _, d in ipairs(spec.disks or {}) do d.save = nil end
  tx:create("sandboxes", {apiVersion = "compute.tenon.io/v1alpha1", kind = "Sandbox",
    metadata = {name = child, namespace = "default", finalizers = {"compute.tenon.io/sandbox"}},
    spec = spec,
    status = {parent = {name = name, uid = uid, depth = depth + 1},
      control = {pending = prompt, pendingReceipt = {id = id, revision = 0}}, sources = s.status.sources}})
  c.children[#c.children + 1] = {name = child, key = id, hash = fingerprint, busy = true}
  save(tx, "default/" .. name, c)
  return commit(tx, {name = child})
end

local function child_request(tx, k, uid, c, input)
  local name = input.name
  if type(name) ~= "string" or not find(c.children, "name", name) then return 403, "not a child" end
  local ck = "default/" .. name
  local child = tx:get("sandboxes", ck)
  if not child then return 404, "child gone" end
  if ((child.status or {}).parent or {}).uid ~= uid then return 409, "child replaced" end
  local child_uid = child.metadata.uid
  assert(type(child_uid) == "string", "missing UID")
  local sc = control(child)
  if input.op == "inspect" then
    return 200, {uid = child_uid, phase = child.status.phase or null, revision = sc.revision, turn = sc.turn,
      busy = sc.active ~= nil or sc.pending ~= nil, requests = sc.requests, result = sc.result or null}
  end
  local args = input.instruction
  if type(args) ~= "table" or args.uid ~= child_uid or child.metadata.deletionTimestamp then return 409, "stale child" end
  local old = sc.revision
  local status, receipt = instruction(sc, args)
  if status ~= 200 then return status, receipt end
  if old ~= sc.revision and args.prompt then
    if not reserve(c, name) then return 429, "fan-out limit" end
    save(tx, k, c)
  end
  save(tx, ck, sc)
  return commit(tx, receipt)
end

local function guest(tenant, destination, name, uid, attempt, input)
  local k = "default/" .. name
  local tx = begin(tenant.uid)
  local s, p = tx:reads({"sandboxes", k}, {"sandboxplacements", k})
  if not s or not p then return 409, "placement gone" end
  local spec = p.spec or {}
  local offer = spec.offer or {}
  if offer.origin ~= tenant.uid or offer.destination ~= destination or offer.sandbox ~= uid
      or not unsigned(attempt) or offer.attempt ~= attempt or s.metadata.uid ~= uid
      or spec.phase ~= "Offered" or (s.status or {}).phase ~= "Ready" then return 409, "stale placement" end

  local op, closing = input.op, s.metadata.deletionTimestamp ~= nil
  local c = control(s)
  if c.failure then return 409, "terminal sandbox failure" end
  if op == "hello" then return 200, {session = c.session or null, closing = closing} end
  local runner = short(input.runner, 64)
  if not runner then return 400, "missing runner" end
  if c.runner ~= "" and c.runner ~= runner then return 409, "runner replaced" end
  if op == "ready" and not closing then
    local session = short(input.session, 256)
    if not session then return 503, "backend unavailable" end
    c.runner, c.host, c.session, c.ready = runner, destination, session, true
    -- Permission IDs belong to the old ACP connection.
    c.requests, c.answers = array({}), array({})
    if not c.transcript and c.pending then
      transcript_open(tx, s)
      c.transcript = true
    end
  elseif not c.ready then return 409, "runner not ready" end
  if closing and op ~= "fail" and op ~= "close" and op ~= "finish" and op ~= "append" then
    return 200, {closing = true}
  end

  local out = {}
  local overflow
  if c.transcript and (op == "cursor" or op == "append") then
    if c.host ~= destination then return 409, "stale host" end
    local code, reply, record = transcript_storage(tx, tenant.uid, uid, input, c.active)
    if code ~= 413 then return code, reply end
    -- Persist exhaustion even if the writer dies before it receives the 413.
    overflow, op = record, "fail"
  end
  if op == "ready" or op == "poll" then
    -- A poll already in flight when finish commits must not start another
    -- turn before the runner receives the finish acknowledgement.
    if op == "poll" and unsigned(input.turn) and not c.active then return 200, out end
    local start = not c.active and (c.pending ~= nil or #c.reports > 0)
    if start then
      assert(c.turn < math.maxinteger, "control turn overflow")
      c.turn = c.turn + 1
      local receipt = c.pendingReceipt or {}
      c.active = {turn = c.turn, prompt = c.pending or null, reports = c.reports,
        id = receipt.id, revision = receipt.revision}
      c.pending, c.pendingReceipt, c.reports = nil, nil, array({})
    end
    -- Blip serializes its idle Option<turn> as JSON null.
    local turn = input.turn
    if turn == null then turn = nil end
    if op == "poll" and turn == (c.active or {}).turn then
      local cancelled = unsigned(input.cancelled) and input.cancelled == c.turn
      if #c.answers == 0 and (not c.cancel or cancelled) then return 204, "" end
      return 200, {cancel = c.cancel or null, answers = c.answers}
    end
    out = {active = c.active or null, cancel = c.cancel or null, answers = c.answers}
    if op == "poll" and not start then return 200, out end
  elseif op == "fail" then
    -- Wake placement reconciliation even if this worker dies before its ack.
    tx:patch("sandboxplacements", k, {spec = {phase = "Closing"}})
    c.ready = false
    c.failure = (overflow or input.reason == "TranscriptFull") and "TranscriptFull" or "TranscriptUnavailable"
    transcript_seal(tx, uid, "Interrupted", overflow)
  elseif op == "requests" then
    if not is_array(input.requests) then return 400, "expected requests" end
    if #input.requests > 32 or #json_encode(input) > 65536 then return 413, "too many requests" end
    c.requests = input.requests
    local answers = array({})
    for _, a in ipairs(c.answers) do
      if find(c.requests, "id", a.request) then answers[#answers + 1] = a end
    end
    c.answers = answers
  elseif op == "finish" then
    if not unsigned(input.turn) or input.turn ~= c.turn then return 409, "stale turn" end
    if not c.active then return 200, out end
    c.active, c.cancel, c.requests, c.answers = nil, nil, array({}), array({})
    c.result = short(input.text, 4096) or "Turn ended"
    report(tx, s, c)
  elseif op == "close" then
    if not closing then return 409, "sandbox is live" end
    c.ready = false
    if c.transcript then transcript_seal(tx, uid, c.active and "Interrupted" or "Closed") end
  elseif op == "spawn" then
    return spawn(tx, s, c, input)
  elseif op == "inspect" or op == "steer" then
    return child_request(tx, k, uid, c, input)
  else
    return 400, "unknown operation"
  end
  save(tx, k, c)
  local code, reply = commit(tx, out)
  if overflow and code == 200 then return 413, "TranscriptFull" end
  return code, reply
end

local function route(req)
  local parts, start = {}, 2
  if req.path:sub(1, 1) ~= "/" then return end
  while true do
    if #parts == 12 then return end
    local stop = plain_find(req.path, "/", start) or #req.path + 1
    if stop == start then return end
    parts[#parts + 1] = req.path:sub(start, stop - 1)
    if stop > #req.path then break end
    start = stop + 1
  end
  if req.listener == "edge" and #parts == 12
      and parts[1] == "tenants" and parts[3] == "objects" and parts[5] == "apis"
      and parts[6] == "compute.tenon.io" and parts[7] == "v1alpha1"
      and parts[8] == "namespaces" and parts[9] == "default" then
    local origin, uid, resource, name, op = parts[2], parts[4], parts[10], parts[11], parts[12]
    if (req.method == "POST" and resource == "sandboxes" and op == "steer")
        or (req.method == "GET" and resource == "transcripts" and op == "events") then
      return origin, name, uid
    end
  elseif req.listener == "worker" and req.method == "POST" and #parts == 4 and parts[1] == "guest" then
    return parts[2], parts[3], parts[4]
  end
end

function request(req)
  local origin, name, uid = route(req)
  if not origin then return 404, "unknown route" end
  local tenant = fabric.tenants[origin]
  if not tenant or tenant.egress == "Isolated" then return 404, "unknown tenant" end
  if req.method == "GET" then return transcript_read(req, origin, name, uid) end
  local body = req.body
  if type(body) ~= "table" then return 400, "expected JSON" end
  if req.listener == "edge" then
    if #json_encode(body) > 512 * 1024 then return 413, "request too large" end
    return steer(origin, name, uid, body)
  end

  local host = fabric.by_name[req.peer]
  if not host then return 403, "unknown worker" end
  if not tenant.networks[host.name] then return 403, "wrong host" end
  local input = type(body.input) == "table" and body.input or {}
  -- Mortise bounds the pinned worker listener at 32 MiB. Avoid making a
  -- second encoded copy of a batch of ACP lines in the shared Lua heap.
  if input.op ~= "append" and #json_encode(body) > 512 * 1024 then return 413, "request too large" end
  -- Subscribe before reading. Notifications are hints; even on timeout
  -- recheck the placement, runner and turn in a fresh transaction.
  local wait = input.op == "poll" and subscribe(uid)
  for _ = 1, 8 do
    local status, out = guest(tenant, host.uid, name, uid, body.attempt, input)
    if status == 204 then
      if not wait then return 200, {} end
      wait(5)
      wait = nil
    elseif status then
      return status, out
    end
  end
  return 409, "concurrent update"
end
