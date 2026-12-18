-- The deployment selects one immutable root. Only generation() follows a
-- subsequent activation; a load never substitutes another root or part.
do
  local function nonempty(s)
    return type(s) == "string" and s ~= ""
  end

  local function live(obj)
    local deleted = obj and obj.metadata and obj.metadata.deletionTimestamp
    return obj and (deleted == nil or deleted == "")
  end

  local function active()
    local deployment = begin(""):get("sandboxdeployments", "default")
    if live(deployment) and type(deployment.status) == "table" then
      local ref = deployment.status.active
      if type(ref) == "table" and nonempty(ref.uid) then return ref end
    end
  end

  function generation()
    local ref = active()
    return ref and ref.uid or ""
  end

  local function chunk(ref)
    local obj = begin(""):get("sandboxfabrics", ref.name)
    local m = obj and obj.metadata
    assert(m and m.name == ref.name and m.uid == ref.uid and live(obj),
      "missing, stale or deleting SandboxFabric " .. ref.name)
    assert(type(obj.spec) == "table", "invalid SandboxFabric spec: " .. ref.name)
    return obj.spec
  end

  -- ipairs alone would silently drop rows after a hole or in a map.
  local function row_count(rows)
    assert(type(rows) == "table", "expected SandboxFabric array")
    local n = 0
    for _ in pairs(rows) do n = n + 1 end
    for i = 1, n do
      assert(type(rows[i]) == "table", "invalid SandboxFabric array")
    end
    return n
  end

  local function decimal(s, first, last, limit)
    if first > last then return nil end
    local n = 0
    for i = first, last do
      local digit = s:byte(i) - 48
      if digit < 0 or digit > 9 then return nil end
      n = n * 10 + digit
      if n > limit then return nil end
    end
    return n
  end

  local function ipv4(s)
    assert(type(s) == "string" and #s <= 15, "invalid IPv4 address")
    local ip, start = 0, 1
    for i = 1, 4 do
      local stop = i == 4 and #s + 1 or plain_find(s, ".", start)
      local octet = stop and decimal(s, start, stop - 1, 255)
      assert(octet and (stop == start + 1 or s:byte(start) ~= 48), "invalid IPv4 address: " .. s)
      ip = (ip << 8) | octet
      start = stop + 1
    end
    return ip
  end

  local function private(ip)
    local a, b = ip >> 24, (ip >> 16) & 255
    return a == 10 or (a == 172 and b >= 16 and b <= 31) or (a == 192 and b == 168)
  end

  local function endpoint(s)
    local colon = type(s) == "string" and plain_find(s, ":", 1)
    local port = colon and decimal(s, colon + 1, #s, 65535)
    assert(port and port > 0, "invalid WireGuard endpoint")
    local ip = ipv4(s:sub(1, colon - 1))
    local a = ip >> 24
    assert(a > 0 and a < 224 and a ~= 127 and ip >> 16 ~= 0xa9fe, "invalid WireGuard endpoint: " .. s)
    return ip, port
  end

  local function network(cidr)
    local slash = type(cidr) == "string" and plain_find(cidr, "/", 1)
    assert(slash, "invalid CIDR")
    -- Like Rust's unsigned prefix parser, allow an explicit plus sign.
    local start = slash + 1
    if cidr:sub(start, start) == "+" then start = start + 1 end
    local len = decimal(cidr, start, #cidr, 30)
    assert(len and len > 0, "invalid fabric prefix: " .. cidr)
    local ip = ipv4(cidr:sub(1, slash - 1))
    local size = 1 << (32 - len)
    local last = ip + size - 1
    assert(ip % size == 0 and private(ip) and private(last), "expected a private network address: " .. cidr)
    return ip, last
  end

  local function extend(runs, first, last)
    local previous = runs[#runs]
    if previous and previous[2] + 1 == first then previous[2] = last
    else runs[#runs + 1] = {first, last} end
  end

  local function validate(f, ranges)
    -- Sort just the numeric starts, reserving both ends of every guest
    -- network and a single address for each host, endpoint and gateway.
    local starts, ends = {}, {}
    local overlay = ranges and {}
    local overlap = "overlapping fabric networks or host addresses"
    local function reserve(first, last)
      assert(not ends[first], overlap)
      starts[#starts + 1], ends[first] = first, last or first
    end

    for _, h in ipairs(f.ordered_hosts) do
      local ip = ipv4(h.address)
      local addr, port = endpoint(h.endpoint)
      assert(nonempty(h.name) and nonempty(h.uid) and not f.by_name[h.name] and not f.hosts[h.uid]
        and type(h.ring) == "string" and math.type(h.cell) == "integer" and h.cell >= 0 and h.cell <= 0xffffffff
        and port == 51820 and private(ip), "invalid or duplicate fabric host: " .. tostring(h.name))
      f.by_name[h.name], f.hosts[h.uid] = h, h
      if overlay then overlay[ip] = true end
      reserve(ip)
      reserve(addr)
    end

    local pools, gateways, keys = {}, {}, {}
    local zero_key = string.pack("c32", "")
    for _, t in ipairs(f.ordered_tenants) do
      assert(nonempty(t.uid) and not f.hosts[t.uid] and not f.tenants[t.uid]
        and nonempty(t.pool) and not pools[t.pool] and nonempty(t.image) and nonempty(t.class)
        and type(t.networks) == "table" and next(t.networks)
        and (t.egress == "MeshOnly" or t.egress == "Internet" or t.egress == "Peer"
          or (t.egress == "Isolated" and not t.clientCASha256))
        and (t.egress == "Peer") == (t.peer ~= nil), "invalid or duplicate fabric tenant: " .. tostring(t.uid))
      f.tenants[t.uid], pools[t.pool] = t, true
      if t.egress == "Peer" then
        local p = t.peer
        assert(type(p) == "table" and nonempty(p.publicKey), "invalid fabric peer")
        local ip = endpoint(p.endpoint)
        -- Peers may share an outer destination IP, but never a public key.
        if not gateways[ip] then
          reserve(ip)
          gateways[ip] = true
        end
        local key = base64_decode(p.publicKey)
        assert(key and #key == 32 and key ~= zero_key and not keys[key], "invalid or shared peer public key")
        keys[key] = true
      end
      for host, cidr in pairs(t.networks) do
        assert(f.by_name[host], "unknown fabric host: " .. tostring(host))
        reserve(network(cidr))
      end
    end
    table.sort(starts)
    for i = 2, #starts do assert(ends[starts[i - 1]] < starts[i], overlap) end
    -- Only the network projector needs inclusive runs. Reuse the validated
    -- order; schedulers retain neither the ranges nor a per-host address map.
    if overlay then
      f.managed, f.overlay = array({}), array({})
      for _, ip in ipairs(starts) do
        extend(f.managed, ip, ends[ip])
        if overlay[ip] then extend(f.overlay, ip, ip) end
      end
    end
  end

  function load_fabric(ranges)
    local ref = active()
    assert(ref and nonempty(ref.name), "missing active sandbox deployment reference")
    local root = chunk(ref)
    local hosts, tenants = array({}), array({})
    local function append(spec)
      table.move(spec.hosts, 1, row_count(spec.hosts), #hosts + 1, hosts)
      table.move(spec.tenants, 1, row_count(spec.tenants), #tenants + 1, tenants)
    end
    append(root)
    assert(#hosts > 0, "SandboxFabric root has no hosts")
    if root.parts ~= nil then
      assert(row_count(root.parts) <= 127, "too many SandboxFabric parts")
      local seen = {[ref.uid] = true}
      for i, part in ipairs(root.parts) do
        assert(part.name == ref.name .. "-" .. i and nonempty(part.uid) and not seen[part.uid],
          "invalid or duplicate SandboxFabric part: " .. tostring(part.name))
        seen[part.uid] = true
      end
      for _, part in ipairs(root.parts) do
        local spec = chunk(part)
        assert(spec.parts == nil, "nested SandboxFabric parts in " .. part.name)
        append(spec)
      end
    end
    local f = {hosts = {}, by_name = {}, tenants = {}, ordered_hosts = hosts,
      ordered_tenants = tenants, generation = ref.uid}
    validate(f, ranges)
    return f
  end
end
