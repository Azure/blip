-- Two turns in one fresh session. The Review, not this Lua state, owns progress.
local box = "default/reviewer"
local prompts = {
  draft = "Read the workspace README and draft three onboarding tips. Do not edit files.",
  review = "Check your tips against the README. Return only the corrected tips."
}

function reconcile(k)
  local job = get("jobs", k)
  if not job or job.metadata.deletionTimestamp then return end
  local s = job.status or {}
  if s.phase then return end -- terminal
  local function save(delta)
    patch("jobs", k, {status = delta})
    if not delta.phase then queue(k) end
  end
  local function fail(reason) save({phase = "Failed", reason = reason}) end
  if now() >= time(job.metadata.creationTimestamp) + 600 then return fail("DeadlineExceeded") end

  local step = s.draft and s.draft.completion and "review" or "draft"
  local t = s[step] or {}
  if not t.intent then
    local b = get("boxes", box)
    if not b or b.metadata.uid ~= job.spec.uid or b.metadata.deletionTimestamp then
      return fail("SandboxGone")
    end
    local c = (b.status or {}).control or {}
    if c.failure or (b.status or {}).phase == "Failed" then return fail("SandboxFailed") end
    if not c.ready or c.active or c.pending then return queue(k, 1) end
    local expected = step == "draft" and 0 or s.draft.receipt.revision
    if c.revision ~= expected then return fail("UnexpectedRevision") end
    -- Return so the intent commits, conditioned on this Sandbox and job, BEFORE the POST.
    return save({[step] = {intent = {uid = job.spec.uid, revision = expected,
      id = job.metadata.uid .. "/" .. step, prompt = prompts[step]}}})
  end
  if not t.receipt then
    local receipt, code = steer("boxes", box, t.intent)
    if receipt then return save({[step] = {receipt = receipt}}) end
    if code == 408 or code == 429 or code >= 500 then return queue(k, 2) end
    return fail("Steer" .. code) -- including 409; never rebase an uncertain prompt
  end

  if not s.streamRef then
    local log = get("logs", "default/" .. job.spec.uid)
    if not log or log.metadata.deletionTimestamp then return fail("TranscriptGone") end
    local st = log.status
    if st.streamRef then return save({streamRef = st.streamRef}) end
    if st.phase ~= "Open" then return fail("NoStream") end
    return queue(k, 1)
  end
  local ref = s.streamRef
  local page = reads({"stream", "streams", "default/" .. ref.name,
    {uid = ref.uid, after = s.cursor or 0, headersOnly = true}})
  if page.code == 410 then return fail("HistoryLost") end
  for _, record in ipairs(page.records) do
    local h = record.headers or {}
    if h.type == "complete" and h.id == t.receipt.id and h.revision == t.receipt.revision then
      local delta = {cursor = page.next, [step] = {completion = h}}
      if h.stopReason ~= "end_turn" or h.truncated then
        delta.phase, delta.reason = "Failed", h.truncated and "Truncated" or h.stopReason
      elseif step == "review" then
        delta.phase = "Done"
      end
      return save(delta) -- result and cursor commit together, even on interruption
    end
  end
  if page.sealed and page.next == page.latest then return fail("MissingCompletion") end
  if #page.records > 0 then return save({cursor = page.next}) end
  queue(k, 1)
end
