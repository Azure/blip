function changed(watch, meta)
  if watch == "sources" then queue("other/" .. meta.name) end
end
function reconcile(k)
  local target, source = get("targets", k, "sources", "watched/sample")
  if (target.status or {}).copy ~= source.spec.value then
    patch("targets", k, {status = {copy = source.spec.value}})
  end
end
