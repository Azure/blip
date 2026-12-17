-- One Run owns one Sandbox. A build publishes disks; an agent gets two turns.
function changed(_, meta)
  queue(key(meta))
end

function reconcile(k)
  -- Only pin the Sandbox for writes that depend on its current version.
  -- Measuring a boot shouldn't conflict with the next readiness update.
  local run, box = reads({'get', 'runs', k}, {'peek', 'get', 'boxes', k})
  if not run then return end
  local s, spec = run.status or {}, run.spec
  if s.error or s.finished or (s.completed or 0) >= spec.turns then return end
  local function save(fields) patch('runs', k, {status=fields}) end
  if not s.started then
    create('boxes', {apiVersion='compute.tenon.io/v1alpha1', kind='Sandbox',
      metadata={namespace='default', name=run.metadata.name}, spec=spec.sandbox})
    return save({started=now()})
  end

  -- The intent pins the UID and revision. The POST itself changes the box.
  if s.intent and (s.receipt or {}).id ~= s.intent.id then
    local receipt, code = steer('boxes', k, s.intent)
    if receipt then return save({receipt=receipt}) end
    if code == 408 or code == 429 or code >= 500 then return queue(k, 1) end
    return save({error='steer '..code})
  end

  if not box or box.metadata.deletionTimestamp or (s.uid and box.metadata.uid ~= s.uid) then
    return save({error='lost sandbox'})
  end
  local b = box.status or {}
  local control = b.control or {}
  if b.phase == 'Failed' or control.failure then return save({error=control.failure or b.reason or 'failed'}) end
  local ms = math.ceil((now() - s.started) * 1000)
  local observed = {}
  if not s.allocated and (b.phase == 'Offered' or b.phase == 'Ready') then observed.allocated = ms end
  if not s.userspace and b.userspace then observed.userspace = ms end
  if not s.acp and control.ready then observed.acp = ms end
  if not s.uid then observed.uid = box.metadata.uid end
  local step = (s.completed or 0) + 1
  if spec.sandbox.init and b.init then
    expect('boxes', k, box.metadata.resourceVersion)
    if b.init.exitCode ~= 0 then return save({error='init exit '..b.init.exitCode}) end
    delete('boxes', k)
    observed.finished = true
  elseif not spec.sandbox.init and s.step ~= step and control.ready then
    expect('boxes', k, box.metadata.resourceVersion)
    observed.step = step
    observed.intent = {uid=box.metadata.uid, id=run.metadata.uid..'-'..step,
      revision=control.revision, prompt=(step == 1 and 'build ' or 'verify ')..run.metadata.name}
  end
  if next(observed) then return save(observed) end
  if spec.sandbox.init or s.step ~= step then return end

  local transcript = get('logs', 'default/'..s.uid)
  if not transcript or transcript.metadata.deletionTimestamp then return save({error='lost transcript'}) end
  local ref = transcript.status.streamRef
  if not ref and transcript.status.phase ~= 'Open' then return save({error='missing stream'}) end
  if not ref then return queue(k, 0.2) end
  if s.stream and s.stream ~= ref.uid then return save({error='replaced stream'}) end
  local page = reads({'stream', 'streams', 'default/'..ref.name, {
    uid=ref.uid, after=s.cursor or 0, limit=100, headersOnly=true}})
  if page.code == 410 then return save({error='lost history'}) end
  for _, row in ipairs(page.records) do
    local h = row.headers or {}
    if h.type == 'complete' and h.id == s.receipt.id and h.revision == s.receipt.revision then
      if h.truncated then return save({error='truncated result'}) end
      if h.stopReason ~= 'end_turn' then return save({error=h.stopReason or 'missing stop reason'}) end
      if type(h.result) ~= 'string' then return save({error='missing result'}) end
      return save({cursor=page.next, stream=ref.uid, completed=step, result=h.result})
    end
  end
  if not s.stream or page.next > (s.cursor or 0) then return save({cursor=page.next, stream=ref.uid}) end
  if page.sealed then return save({error='closed before completion'}) end
  queue(k, 0.2)
end
