-- The Transcript and its managed TenonStream live in the Sandbox tenant.
do
  local VERSION = "compute.tenon.io/v1alpha1"
  local FINALIZER, LABEL = "compute.tenon.io/events", "compute.tenon.io/transcript"

  function transcript_open(tx, sandbox)
    local m, parent = sandbox.metadata, (sandbox.status or {}).parent or {}
    local spec = {sandbox = {name = m.name, uid = m.uid}}
    if type(parent.uid) == "string" then spec.parent = parent.uid end
    tx:create("transcripts", {apiVersion = VERSION, kind = "Transcript",
      metadata = {name = m.uid, namespace = "default", finalizers = {FINALIZER}}, spec = spec,
      status = {phase = "Open", startedAt = rfc3339(now())}})
    tx:create("streams", {apiVersion = "tenon.io/v1", kind = "TenonStream",
      metadata = {name = "log-" .. m.uid, namespace = "default", labels = {[LABEL] = "true"}},
      spec = {managed = true, retention = {maxBytes = 1073741824, whenFull = "Reject"}, sealed = false}})
  end

  local function page(origin, ref, after, headers, limit)
    return begin(origin):reads({"stream", "streams", "default/" .. ref.name,
      {uid = ref.uid, after = after, limit = limit or 1, headersOnly = headers}})
  end

  -- Read only the last header, even for a long session. Never combine a
  -- newer position with an older dispatch marker.
  local function stream_cursor(origin, ref)
    local p = page(origin, ref, 0, true)
    if p.code or p.sealed then return 410, "stream unavailable" end
    local tail = p.latest
    if tail > 1 then p = page(origin, ref, tail - 1, true) end
    if p.code or p.sealed then return 410, "stream unavailable" end
    if p.latest ~= tail then return 409, "stream advanced" end
    local last = p.records[1]
    if tail > 0 and (not last or last.position ~= tail or not last.headers) then
      return 503, "missing transcript cursor"
    end
    return 200, {streamRef = ref, tail = tail, headers = last and last.headers}
  end

  function transcript_storage(tx, origin, uid, input, active)
    local k = "default/" .. uid
    local record = tx:get("transcripts", k)
    local st = record and record.status or {}
    if st.phase ~= "Open" or record.metadata.deletionTimestamp then return 410, "transcript closed" end
    local ref = st.streamRef
    if input.op == "cursor" then
      if not ref then
        ref = transcript_stream(tx, record)
        if not ref then return 410, "stream unavailable" end
        tx:patch("transcripts", k, {status = {streamRef = ref}})
        local ok, code = tx:commit()
        if not ok then
          if code == 409 then return nil end
          return 503, "backend unavailable"
        end
      end
      return stream_cursor(origin, ref)
    end
    if not ref or ref.uid ~= input.uid then return 409, "stale stream" end
    if math.type(input.expectedTail) ~= "integer" or input.expectedTail < 0
        or type(input.records) ~= "table" or #input.records == 0 then return 400, "invalid batch" end
    for _, r in ipairs(input.records) do
      local h = type(r) == "table" and r.headers
      if type(h) ~= "table" or type(h.type) ~= "string" or type(r.payload) ~= "string"
          or plain_find(r.payload, "\n") ~= #r.payload then
        return 400, "invalid record"
      end
      if active then
        if h.turn ~= active.turn then return 409, "stale turn" end
        h.id, h.revision = active.id, active.revision
      elseif h.turn ~= 0 or h.dispatch then return 409, "no active turn" end
    end
    local receipt, code, message = append(origin, "streams", "default/" .. ref.name,
      {uid = ref.uid, expectedTail = input.expectedTail, records = input.records})
    if receipt then return 200, receipt end
    return code, message, record
  end

  -- Check the unsigned range before conversion: Lua integers are signed.
  local function cursor(s)
    if s:sub(1, 1) == "+" then s = s:sub(2) end
    if #s > 4096 or not s:match("^%d+$") then return end
    local start = 1
    while s:byte(start) == 48 do start = start + 1 end
    s = s:sub(start)
    if #s > 20 or (#s == 20 and s > "18446744073709551615") then return end
    return math.min(tonumber(s) or 0, math.maxinteger)
  end

  local function events(req, origin, ref, after, follow, started)
    while true do
      -- A single large ACP frame can exceed the normal multi-record page.
      local ok, p = pcall(page, origin, ref, after, false, 100)
      if not ok then p = page(origin, ref, after, false) end
      if p.code then return p.code, "stream unavailable" end
      if not started then
        if req:start(200, "application/x-ndjson") == false then return end
        started = true
      end
      for _, r in ipairs(p.records) do
        if req:send(r.payload) == false then return end
        after = r.position
      end
      if after >= p.latest then
        if not follow or p.sealed then return end
        sleep(0.25)
      end
    end
  end

  function transcript_read(req, origin, name, uid)
    local after, follow = 0, false
    for k, v in pairs(req.query or {}) do
      local n = k == "after" and cursor(v)
      if n then
        after = n
      elseif k == "follow" and (v == "true" or v == "false") then
        follow = v == "true"
      else
        return 400, "expected after=N and follow=true|false"
      end
    end

    local k = "default/" .. name
    local record = begin(origin):get("transcripts", k)
    if not record then return 503, "backend unavailable" end
    if record.metadata.uid ~= uid or record.metadata.deletionTimestamp then
      return 409, "stale transcript"
    end
    -- A reader can arrive before the first writer pins the stream UID.
    local started = false
    if not record.status.streamRef then
      if req:start(200, "application/x-ndjson") == false then return end
      started = true
      repeat
        if not follow or record.status.phase ~= "Open" then return end
        sleep(0.25)
        record = begin(origin):get("transcripts", k)
        if not record or record.metadata.uid ~= uid or record.metadata.deletionTimestamp then return end
      until record.status.streamRef
    end
    return events(req, origin, record.status.streamRef, after, follow, started)
  end

  local function commit(tx)
    local ok, code = tx:commit()
    if not ok then error("transcript reconciliation: " .. code) end
  end

  function transcript_reconcile(origin, k)
    if not fabric.tenants[origin] or not k:match("^default/") then return end
    local tx = begin(origin)
    local record = tx:get("transcripts", k)
    if not record then return end
    local m, st = record.metadata, record.status or {}
    local deleting, keep = false, {}
    if m.deletionTimestamp then
      for _, f in ipairs(m.finalizers or {}) do
        if f == FINALIZER then deleting = true else keep[#keep + 1] = f end
      end
    end

    if st.phase == "Open" then
      local sk = "default/" .. record.spec.sandbox.name
      local s = tx:get("sandboxes", sk)
      if deleting or not s or s.metadata.uid ~= m.name then
        if deleting and s and s.metadata.uid == m.name and ((s.status or {}).control or {}).ready then
          local p = tx:get("sandboxplacements", sk)
          local spec = p and p.spec or {}
          if (spec.offer or {}).sandbox == m.name and spec.phase == "Offered" then
            tx:patch("sandboxplacements", sk, {spec = {phase = "Closing"}})
          end
          tx:patch("sandboxes", sk, {status = {control = {failure = "TranscriptDeleted", ready = false}}})
        end
        transcript_seal(tx, m.name, "Interrupted", record)
        return commit(tx)
      elseif not st.streamRef then
        local ref = transcript_stream(tx, record)
        if ref then tx:patch("transcripts", k, {status = {streamRef = ref}}) end
        return commit(tx)
      end
    end
    if not deleting then return end
    if st.streamRef then
      local ref = transcript_stream(tx, record)
      if ref then tx:delete("streams", "default/" .. ref.name) end
    end
    tx:patch("transcripts", k, {metadata = {finalizers = array(keep)}})
    commit(tx)
  end
end
