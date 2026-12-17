function changed(w, meta)
  if w == "hosts" or w == "pools" then resync() end
end

-- Condition the commit on both the host session and its pools in one
-- round trip per 100 slots. A deleted host leaves a nil in the results.
local function inspect(nodes, count, visit)
  for first = 1, count, 100 do
    local requests, last = {}, math.min(first + 99, count)
    for i = first, last do
      requests[#requests + 1] = {"get", "hosts", nodes[i]}
      requests[#requests + 1] = {"list", "pools", "node", nodes[i]}
    end
    local batch = {reads(table.unpack(requests))}
    for i = first, last do
      local j = 2 * (i - first) + 1
      visit(nodes[i], batch[j], batch[j + 1])
    end
  end
end

-- Ranking is a hint. Batch pool discovery without conditioning the
-- commit on the fleet, then validate the actual assignments above.
local function discover(eligible, visit)
  local requests = {}
  for _, h in ipairs(reads({"peek", "list", "hosts", "all"})) do
    if eligible(h) then requests[#requests + 1] = {"peek", "list", "pools", "node", key(h)} end
  end
  for first = 1, #requests, 200 do
    local batch = {reads(table.unpack(requests, first, math.min(first + 199, #requests)))}
    for j, pools in ipairs(batch) do visit(requests[first + j - 1][5], pools) end
  end
end

function reconcile(k)
  local s = get("snapshots", k)
  if not s or s.metadata.deletionTimestamp or not (s.spec or {}).striping then return end
  -- Fleet disks have one writer for the entire ring, not one per tenant.
  local labels = s.metadata.labels or {}
  if labels["blip.tenon.io/stripe-uid"] or labels["blip.tenon.io/stripe-seed"] or
    ((s.status or {}).striping or {}).uid then return end
  local change = stripe_layout(s, get, inspect, discover)
  if change.status.striping.phase ~= "Ready" then queue(k, 10) end
  patch("snapshots", k, change)
end
