-- Example tenant Controller: projects is your app's primary watch in default,
-- snapshots is passive, sandboxes is an active secondary in default.
local function ready(ref)
  local s = get("snapshots", "default/" .. ref.name)
  return s and s.metadata.uid == ref.uid and not s.metadata.deletionTimestamp
    and (s.status or {}).phase == "Ready"
end

function reconcile(k)
  local project = get("projects", k)
  if not project or project.metadata.deletionTimestamp then return end
  local spec, status = project.spec, project.status or {}
  local next_ref, current = spec.promote, status.current
  if next_ref and (not current or current.name ~= next_ref.name or current.uid ~= next_ref.uid) then
    if ready(next_ref) then
      patch("projects", k, {status = {current = {name = next_ref.name, uid = next_ref.uid}}})
      return -- launch from the committed alias on the next reconcile
    end
    queue(k, 5) -- the previous published version remains usable
  end

  if not spec.run or spec.run == status.launched or not current or not ready(current) then return end
  -- Record the launch with the create. A promotion racing this transaction
  -- causes a reread; it can never redirect a previously created Sandbox.
  create("sandboxes", {apiVersion = "compute.tenon.io/v1alpha1", kind = "Sandbox",
    metadata = {namespace = "default", name = spec.run},
    spec = {class = spec.class, image = spec.image, disks = {{name = "work", snapshot = current.name}}}})
  patch("projects", k, {status = {launched = spec.run}})
end
