-- Only a platform writer can create a managed stream. Check that before
-- pinning the server-assigned UID; a tenant can copy names and labels.
function transcript_stream(tx, record)
  local st, uid = record.status, record.metadata.name
  local name = "log-" .. uid
  local stream = tx:get("streams", "default/" .. name)
  if not stream or not stream.spec.managed or stream.metadata.deletionTimestamp
      or (stream.metadata.labels or {})["compute.tenon.io/transcript"] ~= "true" then return end
  local ref = st.streamRef
  if ref and (ref.name ~= name or ref.uid ~= stream.metadata.uid) then return end
  return {name = name, uid = stream.metadata.uid}
end

-- Fence in-flight appends in the same transaction that revokes the offer.
function transcript_seal(tx, uid, phase, record)
  local k = "default/" .. uid
  record = record or tx:get("transcripts", k)
  if not record or (record.status or {}).phase ~= "Open" then return end
  local ref = transcript_stream(tx, record)
  if ref then tx:patch("streams", "default/" .. ref.name, {spec = {sealed = true}}) end
  tx:patch("transcripts", k, {status = {phase = phase, streamRef = ref}})
end
