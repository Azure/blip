-- The runtime wakes long polls by object UID. Recheck open transcripts
-- on replay and on sandbox deletion, including after a missed delete.
function init()
  fabric = load_fabric()
  return fabric.generation
end

function changed(resource, cell, tenant, obj, deleted)
  if resource == 'transcripts' and not deleted and
      (obj.metadata.deletionTimestamp or (obj.status or {}).phase == 'Open') then
    queue(tenant .. '/' .. key(obj))
  elseif resource == 'sandboxes' and deleted and (obj.metadata.uid or '') ~= '' then
    queue(tenant .. '/default/' .. obj.metadata.uid)
  end
end

function reconcile(k)
  local tenant, name = k:match('^([^/]+)/(.+)$')
  transcript_reconcile(tenant, name)
end
