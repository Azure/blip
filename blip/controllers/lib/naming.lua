-- Private keys shared by placement, capture and GC. Callers validate the
-- identities first; a matching name alone never proves ownership.
naming = {}

-- Match Offer::claim_name in src/agents/claim.rs (24 bytes, lowercase hex).
function naming.claim(origin, sandbox, attempt)
  return "sb-" .. sha256(origin .. "/" .. sandbox .. "/" .. attempt):sub(1, 48)
end

function naming.backing(origin, uid)
  return "save-" .. sha256(origin .. "/" .. uid):sub(1, 48)
end

-- The last dash separates simple serials. The dotted suffix is disjoint
-- because serials cannot contain dots, even when they start or end in '-'.
function naming.volume(claim, serial)
  if serial:match("%-") then return claim .. ".disk-" .. serial .. "-v.vol" end
  return claim .. "-" .. serial
end
