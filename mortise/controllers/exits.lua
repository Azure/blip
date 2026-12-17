-- Only the checkpoint supplies the old value and the work. Only a resumed
-- watch reports the selector exit that happened while the holder was down.
local restored, exited, ready = {}, {}, {}
function restore(tenant, value)
  restored[tenant] = value
end
function lifecycle(_, cell, phase)
  ready[cell] = phase == "ready"
end
function changed(_, cell, tenant, item, deleted)
  if deleted then
    exited[tenant] = cell
  else
    persist(tenant, item.spec.value)
    queue(tenant)
  end
end
function reconcile(tenant)
  if not ready[exited[tenant]] then queue(tenant, 1); return end
  local tx = begin(tenant)
  tx:patch("items", "watched/sample", {status = {restored = assert(restored[tenant])}})
  assert(tx:commit())
  persist(tenant, nil)
end
