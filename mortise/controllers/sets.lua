local SET = "smoke.tenon.io/set"

function changed(watch, meta)
  if watch == "pieces" then
    local set = (meta.labels or {})[SET]
    if set then queue(set) end
  elseif watch == "knobs" then
    resync()
  end
end

function reconcile(k)
  local set, knob = get("sets", k, "knobs", "color")
  if set and set.spec.fail then error("asked to fail") end
  local want = set and set.spec.replicas or 0
  local color = knob and knob.spec.color or "none"
  local have, kept = 0, {}
  for _, p in ipairs(list("pieces", "set", k)) do
    local name = p.metadata.name
    local i = tonumber(string.sub(name, #k + 2))
    if not i or i >= want then
      delete("pieces", name)
    else
      have, kept[name] = have + 1, true
      if p.spec.color ~= color then patch("pieces", name, {spec = {color = color}}) end
    end
  end
  for i = 0, want - 1 do
    local name = k .. "-" .. i
    if not kept[name] then
      create("pieces", {metadata = {name = name, labels = {[SET] = k}}, spec = {color = color}})
    end
  end
  if set and (set.status or {}).pieces ~= have then
    patch("sets", k, {status = {pieces = have}})
  end
end
