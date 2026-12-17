-- Called in the transaction that revokes the offer and clears runner state.
function retire_agent(tx, sandbox)
  local status, meta = sandbox.status or {}, sandbox.metadata
  local c = status.control or {}
  if c.transcript then transcript_seal(tx, meta.uid, "Interrupted") end

  local ref = status.parent
  if type(ref) ~= "table" or type(ref.name) ~= "string" then return end
  if c.active == nil and not c.pending and #(c.reports or {}) == 0 then return end
  local k = "default/" .. ref.name
  local parent = tx:get("sandboxes", k)
  if not parent or parent.metadata.uid ~= ref.uid or parent.metadata.deletionTimestamp then return end

  -- Use the next turn so a summary already delivered for the last completed
  -- turn cannot hide an interruption of queued work. Keep one unread summary.
  local pc = (parent.status or {}).control or {}
  local children, turn = copy(pc.children or {}), c.turn or 0
  assert(math.type(turn) == "integer" and turn >= 0 and turn < math.maxinteger, "invalid control turn")
  turn = turn + 1
  for _, row in ipairs(children) do
    if type(row) == "table" and row.name == meta.name then
      if math.type(row.reported) == "integer" and row.reported >= turn then return end
      row.reported, row.busy = turn, false
      local reports = array({})
      for _, r in ipairs(pc.reports or {}) do
        if type(r) ~= "table" or r.child ~= meta.name then reports[#reports + 1] = r end
      end
      reports[#reports + 1] = {child = meta.name, uid = meta.uid, turn = turn, text = "Sandbox interrupted"}
      tx:patch("sandboxes", k, {status = {control = {children = children, reports = reports}}})
      return
    end
  end
end
