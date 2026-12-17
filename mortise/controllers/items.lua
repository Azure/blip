function changed(watch, meta)
  if watch == "knobs" then resync() end
end
function reconcile(k)
  local item, other, knob = get("items", k, "items", "other/sample", "knobs", "color")
  local seen = item.spec.value .. ":" .. other.spec.value .. ":" .. (knob and knob.spec.color or "none")
  if (item.status or {}).seen ~= seen then patch("items", k, {status = {seen = seen}}) end
end
