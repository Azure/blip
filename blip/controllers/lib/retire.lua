-- Steering, completion and interruption all condition their writes on the
-- same live parent UID. A replacement at the old name has no child slot.
function agent_parent(tx, sandbox)
  local ref = (sandbox.status or {}).parent
  if type(ref) ~= "table" or type(ref.name) ~= "string" then return end
  local k = "default/" .. ref.name
  local parent = tx:get("sandboxes", k)
  if parent and parent.metadata.uid == ref.uid and not parent.metadata.deletionTimestamp then return parent, k end
end

-- Update a private copy of the parent's control. Keep one unread summary
-- per child, and never let a late report clear a newer busy slot.
function report_child(pc, meta, turn, text, busy)
  for _, row in ipairs(pc.children) do
    if type(row) == "table" and row.name == meta.name then
      if math.type(row.reported) == "integer" and row.reported >= turn then return end
      row.reported, row.busy = turn, busy
      local reports = array({})
      for _, r in ipairs(pc.reports or {}) do
        if type(r) ~= "table" or r.child ~= meta.name then reports[#reports + 1] = r end
      end
      reports[#reports + 1] = {child = meta.name, uid = meta.uid, turn = turn, text = text}
      pc.reports = reports
      return true
    end
  end
end

-- Called in the transaction that revokes the offer and clears runner state.
function retire_agent(tx, sandbox)
  local c, meta = (sandbox.status or {}).control or {}, sandbox.metadata
  if c.transcript then transcript_seal(tx, meta.uid, "Interrupted") end
  if c.active == nil and not c.pending and #(c.reports or {}) == 0 then return end
  local parent, k = agent_parent(tx, sandbox)
  if not parent then return end

  -- Use the next turn so a summary already delivered for the last completed
  -- turn cannot hide an interruption of queued work.
  local pc, turn = (parent.status or {}).control or {}, c.turn or 0
  assert(math.type(turn) == "integer" and turn >= 0 and turn < math.maxinteger, "invalid control turn")
  local patch = {children = copy(pc.children or {}), reports = pc.reports}
  if report_child(patch, meta, turn + 1, "Sandbox interrupted", false) then
    tx:patch("sandboxes", k, {status = {control = patch}})
  end
end
