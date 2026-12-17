-- Drop the Lua state after every run. A lost POST reply and a lost checkpoint
-- both replay an intent; neither may start a new turn.
local script = (arg[0]:match("^(.*/)") or "") .. "../examples/review.lua"
local key = "default/task"
local function merge(dst, src)
  for k, v in pairs(src) do
    if type(v) == "table" and dst[k] then merge(dst[k], v) else dst[k] = v end
  end
end

local function workflow()
  local status, control = {}, {ready = true, revision = 0}
  local e = {clock = 0, calls = 0, time = tonumber}
  function e.now() return e.clock end
  function e.get(w, k)
    if w == "jobs" and k == key then
      return {metadata={uid="j", creationTimestamp=0}, spec={uid="u"}, status=status}
    elseif w == "boxes" and k == "default/reviewer" then
      return {metadata={uid="u"}, status={control=control}}
    elseif w == "logs" and k == "default/u" then
      return {metadata={}, status={streamRef={name="log-u", uid="log"}}}
    end
    error(k)
  end
  function e.queue(k, delay) assert(k == key); e.delay = delay or 0 end
  function e.patch(w, k, p)
    assert(w == "jobs" and k == key and not e.delta)
    e.delta = p.status
  end
  function e.steer(w, k, intent)
    assert(w == "boxes" and k == "default/reviewer" and not e.delta)
    local step = status.review and "review" or "draft"
    assert(intent == status[step].intent and intent.uid == "u" and intent.id == "j/" .. step)
    assert(intent.revision == (step == "draft" and 0 or 1))
    e.calls = e.calls + 1
    if e.conflict then return nil, 409 end
    control.revision = intent.revision + 1
    if e.calls == 1 then return nil, 504 end
    return {id=intent.id, revision=control.revision}
  end
  function e.reads(r)
    assert(r[1] == "stream" and r[2] == "streams" and r[3] == "default/log-u")
    assert(r[4].uid == "log" and r[4].after == (status.cursor or 0) and r[4].headersOnly)
    return assert(e.page)
  end
  function e.run(drop)
    e.delta, e.delay = nil, nil
    local env = setmetatable({}, {__index = setmetatable(e, {__index = _G})})
    assert(loadfile(script, "t", env))()
    env.reconcile(key)
    if e.delta and not drop then merge(status, e.delta) end
    return status
  end
  e.run() -- intent
  assert(e.calls == 0 and status.draft.intent)
  e.run() -- accepted, reply lost
  assert(e.delay > 0 and not status.draft.receipt)
  e.run(true) -- receipt patch conflicted
  assert(not status.draft.receipt)
  e.run() -- same receipt
  e.run() -- pin stream
  assert(e.calls == 3 and status.streamRef.uid == "log")
  return e
end

local function completion(step, rev, reason)
  return {headers={type="complete", id="j/" .. step, revision=rev, stopReason=reason, result=step}}
end

local w = workflow()
w.page = {records={completion("other", 1), completion("draft", 2)}, next=2, latest=3}
assert(w.run().cursor == 2 and not w.delta.draft)
w.page = {records={completion("draft", 1, "end_turn")}, next=3, latest=3}
assert(w.run(true).cursor == 2 and w.delta.draft.completion.result == "draft")
assert(w.run().draft.completion.result == "draft" and w.delta.cursor == 3)
w.run()
w.run()
w.page = {records={completion("review", 2, "end_turn")}, next=4, latest=4}
local result = w.run()
assert(result.phase == "Done" and result.cursor == 4 and result.review.completion.result == "review")
w.run()
assert(w.calls == 4 and not w.delta and not w.delay)

for reason, page in pairs({
  HistoryLost = {code=410, earliest=10},
  MissingCompletion = {records={}, next=0, latest=0, sealed=true},
  interrupted = {records={completion("draft", 1, "interrupted")}, next=1, latest=1}
}) do
  local x = workflow()
  x.page = page
  local s = x.run()
  assert(s.phase == "Failed" and s.reason == reason and x.calls == 3)
  if reason == "interrupted" then assert(s.cursor == 1 and s.draft.completion) end
end
local expired = workflow()
expired.clock = 600
assert(expired.run().reason == "DeadlineExceeded")
local conflict = workflow()
conflict.page = {records={completion("draft", 1, "end_turn")}, next=1, latest=1}
conflict.run()
conflict.run()
conflict.conflict = true
assert(conflict.run().reason == "Steer409")
conflict.run()
assert(conflict.calls == 4)
