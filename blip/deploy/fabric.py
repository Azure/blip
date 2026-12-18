"""Tenon provisioning primitives and the private, immutable Blip routing snapshot."""

import base64
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
import re
import subprocess


COMPUTE = 'compute.tenon.io/v1alpha1'
NODE = 'compute.tenon.io/node'
HOST = 'hosts.compute.tenon.io/'
SEED = 'blip.tenon.io/stripe-seed'
REPLICA = 'blip.tenon.io/stripe-uid'
INFRA = 'blip.tenon.io/infrastructure'
EXECUTION = 'mortise.tenon.io/execution'
OWNER = 'blip.tenon.io/fabric'
HOST_PREFIX = 'blip-host-'
DEPLOYMENT = 'sandboxdeployments.compute.tenon.io'
NETWORK = 'sandboxnetworks.compute.tenon.io'
FABRIC = 'sandboxfabrics.compute.tenon.io'
CHUNK_BYTES = 12 << 20
MAX_CHUNKS = 128
PRIVATE = tuple(map(IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def name(s):
    require(isinstance(s, str) and len(s) <= 63 and re.fullmatch(r'[a-z0-9]+(?:(?:\.|-+)[a-z0-9]+)*', s),
            f'invalid name: {s!r}')
    return s


def ip(s):
    a = IPv4Address(s)
    require(str(a) == s and 0 < a.packed[0] < 224 and not (a.is_loopback or a.is_link_local),
            f'invalid IPv4 address: {s}')
    return a


def endpoint(s, mesh=False):
    match = re.fullmatch(r'([0-9.]+):([1-9][0-9]{0,4})', s)
    require(match and int(match[2]) <= 65535 and (not mesh or match[2] == '51820'), f'invalid endpoint: {s}')
    return ip(match[1])


def network(cidr):
    net = IPv4Network(cidr)
    require(str(net) == cidr and any(net.subnet_of(p) for p in PRIVATE), f'expected RFC1918 network: {cidr}')
    return net


def compact(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True)


def kubectl(k, *args, objects=None):
    stdin = None
    if objects is not None:
        args += ('--validate=false', '-f', '-')
        stdin = ''.join('---\n' + compact(doc) + '\n' for doc in objects)
    return subprocess.check_output([*k, *args], text=True, input=stdin).strip()


def platform(kubeconfig):
    k = ['kubectl', '--kubeconfig', kubeconfig]
    server = kubectl(k, 'config', 'view', '--minify', '-o', 'jsonpath={.clusters[0].cluster.server}').rstrip('/')
    require(re.fullmatch(r'https://[^/?#]+', server), 'expected platform https://HOST[:PORT] kubeconfig')
    return k, lambda uid: [*k, '--server', f'{server}/tenants/{uid}', '-n', 'default']


def get(k, resource, key):
    value = kubectl(k, 'get', resource, key, '--ignore-not-found', '-o', 'json')
    if value:
        obj = json.loads(value)
        require(not obj['metadata'].get('deletionTimestamp'), f'{resource}/{key} is deleting')
        return obj


def listing(k, *args):
    return {o['metadata']['name']: o for o in json.loads(kubectl(k, 'get', *args, '-o', 'json'))['items']}


def resource(kind, key, **fields):
    return {'apiVersion': 'tenon.io/v1' if kind.startswith('Tenon') else COMPUTE,
            'kind': kind, 'metadata': {'name': key}, **fields}


def check(old, obj):
    meta = old['metadata']
    assigned = {k: v for k, v in meta.get('labels', {}).items() if k in (NODE, SEED, REPLICA) or k.startswith(HOST)}
    require(not meta.get('deletionTimestamp') and assigned == obj['metadata'].get('labels', {})
            and {k: v for k, v in old.items() if k not in ('metadata', 'status')}
            == {k: v for k, v in obj.items() if k != 'metadata'},
            f"{obj['kind']}/{meta['name']}: refusing to change existing configuration")


def named(k, keys):
    # Only read named objects. A busy host can also have thousands of saved disks.
    live = {}
    for start in range(0, len(keys), 100):
        out = kubectl(k, 'get', *keys[start:start + 100], '--ignore-not-found', '-o', 'json')
        result = json.loads(out) if out else {'items': []}
        for o in result.get('items', [result]):
            live[o['kind'], o['metadata']['name']] = o
    return live


def ensure(k, objects, *, create=True, known=None):
    # An inventory entry can also record a confirmed absence. Always read
    # newly created objects back from the server, without this inventory.
    known = known or {}
    for start in range(0, len(objects), 100):
        batch = objects[start:start + 100]
        keys = [(o['kind'], o['metadata']['name']) for o in batch]
        live = named(k, [f'{kind}/{name}' for kind, name in keys if (kind, name) not in known])
        missing = []
        for key, obj in zip(keys, batch):
            old = known.get(key, live.get(key))
            if (old and obj['kind'] == 'VirtualMachinePool' and obj['spec'].get('sandboxStriping')
                    and not old['spec'].get('sandboxStriping')):
                # Crossing three hosts changes only future save policy. Check
                # all other fields and fence a concurrent configuration edit.
                change = {'sandboxStriping': True}
                check(dict(old, spec=dict(old['spec'], **change)), obj)
                patch = {'metadata': {'resourceVersion': old['metadata']['resourceVersion']}, 'spec': change}
                updated = kubectl(k, 'patch', 'virtualmachinepool', obj['metadata']['name'],
                                  '--type=merge', '-p', compact(patch), '-o', 'json')
                check(json.loads(updated), obj)
            elif old:
                check(old, obj)
            else:
                require(create, f"missing {obj['kind']}/{obj['metadata']['name']}")
                missing.append(obj)
        if missing:
            try:
                kubectl(k, 'create', objects=missing)
            except subprocess.CalledProcessError:
                # Fleet Mortise may seed the host's Keepalive API concurrently.
                if not any(o['metadata']['name'] == 'keepalives.coordination.tenon.io' for o in missing):
                    raise
            ensure(k, missing, create=False)  # Check actual server defaults and pruning.


def registration(obj, role, key):
    require(obj, f'missing {role} {key}')
    meta, spec = obj['metadata'], obj['spec']
    allowed = {'cell', 'limits', 'throughput'}
    labels = meta.get('labels', {})
    if role == 'tenant' and EXECUTION not in labels and key != 'mortise-system':
        allowed.update(('clientCA', 'frontProxy', 'oidc'))
    require(not meta.get('deletionTimestamp') and meta.get('uid') and set(spec) <= allowed
            and meta.get('annotations', {}).get(OWNER) == f'default/{role}/{key}'
            and (EXECUTION not in labels if role == 'host' else INFRA not in labels and not key.startswith(HOST_PREFIX)),
            f'{key}: incompatible Tenon registration')
    return meta['uid']


def host(obj, node):
    uid = registration(obj, 'host', node)
    meta = obj['metadata']
    a = meta['annotations']
    require(meta.get('labels', {}).get(INFRA) == 'true' and a.get('blip.tenon.io/uid') == uid,
            f'{node}: incomplete or replaced host')
    return dict(name=name(node), uid=uid, cell=obj['spec']['cell'], ring=name(a['blip.tenon.io/ring']),
                address=a['blip.tenon.io/address'], endpoint=a['blip.tenon.io/endpoint'])


def customer(obj, key, policy):
    uid = registration(obj, 'tenant', key)
    require(uid == policy['tenantUID'], f'{key}: replaced Tenon registration')
    ca = obj['spec'].get('clientCA')
    isolated = policy.get('egress') == 'Isolated'
    require((obj['metadata'].get('labels', {}).get(EXECUTION) == 'true') == isolated,
            f'{key}: incompatible execution tenant registration')
    require(policy.get('clientCASha256') == (sha256(ca.encode()).hexdigest() if ca else None),
            f'{key}: clientCA differs from enrollment')
    return uid


def user_binding(role, user):
    # One binding per grant, independent of the mTLS subjects pinned by enable.
    key = role + '-' + sha256(user.encode()).hexdigest()[:32]
    return resource('TenonRoleBinding', key, roleRef={'name': role}, subjects=[{'kind': 'User', 'name': user}])


def grant_azure_drain(k, node, uid, principal):
    # Delegation checks the registration UID, not its name or labels. Never
    # give the Azure executor an unqualified `use` grant (customer tenants).
    require(re.fullmatch(r'blip-(0|[1-9][0-9]{0,2})', node) and uid, 'expected an Azure Blip slot')
    controller = get(k, 'tenonrolebindings', 'azurevm-controller')
    subjects = [dict(kind='User', name=principal)]
    require(controller and controller['roleRef']['name'] == 'azurevm-controller' and controller['subjects'] == subjects,
            'unexpected Azure controller binding')
    key = 'azure-drain-' + node
    local = dict(apiGroups=['compute.tenon.io'], resourceNames=[node], labelSelector={'matchLabels': {NODE: node}})
    rules = [dict(apiGroups=['tenon.io'], resources=['tenontenants'], verbs=['get'], resourceNames=[HOST_PREFIX + node]),
             dict(apiGroups=['tenon.io'], resources=['tenontenants'], verbs=['use'], resourceNames=[uid]),
             dict(local, resources=['blipnodenetworks'], verbs=['get']),
             dict(local, resources=['bliphosts'], verbs=['get', 'patch']),
             dict(local, resources=['diskpools'], verbs=['get', 'create', 'delete'])]
    ensure(k, [resource('TenonRole', key, rules=rules),
               resource('TenonRoleBinding', key, roleRef={'name': key}, subjects=subjects)])


def enrollment(k, key):
    obj = get(k, NETWORK, name(key))
    require(obj, f'{key}: not enrolled')
    uid = customer(get(k, 'tenontenants', key), key, obj['spec'])
    return uid, obj['spec']['slices']


def execution_image(isolated, image):
    require(isolated and re.fullmatch(r'.+@sha256:[0-9a-f]{64}', image),
            'mortise-system requires --isolated and a digest-pinned image')


def routes(registrations, networks, parked):
    hosts, tenants, images, ranges = {}, {}, {}, []
    gateways, peer_keys = set(), set()
    for key, obj in sorted(registrations.items()):
        if obj['metadata'].get('labels', {}).get(INFRA) != 'true' or not key.startswith(HOST_PREFIX):
            continue
        h = host(obj, key[len(HOST_PREFIX):])
        address = ip(h['address'])
        require(any(address in p for p in PRIVATE), f'{key}: expected RFC1918 address')
        for a in (address, endpoint(h['endpoint'], mesh=True)):
            ranges.append((a, a, key))
        hosts[h['uid']] = h
    for key, obj in sorted(networks.items()):
        require(not obj['metadata'].get('deletionTimestamp'), f'{key}: network is deleting')
        s = obj['spec']
        uid = customer(registrations.get(key), key, s)
        if key == 'mortise-system':
            execution_image(s['egress'] == 'Isolated', s['source']['image'])
        net = network(s['cidr'])
        ranges.append((net.network_address, net.broadcast_address, key))
        slices = {}
        ends = []
        for dest, cidr in s['slices'].items():
            require(dest in hosts, f'{key}: missing or replaced host {dest}')
            scope = None if len(hosts) >= 3 else dest
            require(images.setdefault((scope, s['image']), s['source']) == s['source'],
                    f"{key}: conflicting Snapshot {s['image']} on {hosts[dest]['name']}; select another --snapshot")
            subnet = network(cidr)
            require(subnet.subnet_of(net) and subnet.num_addresses - 3 >= parked, f'{key}: invalid slice {cidr}')
            ends.append((subnet.network_address, subnet.broadcast_address, key))
            slices[hosts[dest]['name']] = cidr
        disjoint(ends)
        require(slices and (s['egress'] == 'Peer') == ('peer' in s), f'{key}: invalid network or peer')
        if 'peer' in s:
            gateways.add(endpoint(s['peer']['endpoint']))
            encoded = s['peer']['publicKey']
            raw = base64.b64decode(encoded, validate=True)
            require(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == encoded and raw not in peer_keys,
                    f'{key}: invalid or shared WireGuard peer key')
            peer_keys.add(raw)
        name(s['image'])
        name(s['class'])
        tenants[key] = dict(uid=uid, pool=name(key), networks=slices,
                            **{f: s[f] for f in ('class', 'image', 'egress', 'peer', 'clientCASha256') if f in s})
    disjoint(ranges + [(a, a, 'peer endpoint') for a in gateways])
    require(hosts, 'need at least one host')
    return {h['name']: h for h in hosts.values()}, tenants


def disjoint(ranges):
    ranges.sort()
    for (_, end, left), (start, _, right) in zip(ranges, ranges[1:]):
        require(start > end, f'{left} and {right}: overlapping networks or host addresses at {start}')


def chunks(hosts, tenants):
    parts = [{'hosts': [], 'tenants': []}]
    used = 128 * MAX_CHUNKS  # Leave room for every possible name/UID reference.
    for field, rows in [('hosts', hosts), ('tenants', tenants)]:
        for row in rows.values():
            size = len(compact(row)) + 1
            if used + size > CHUNK_BYTES:
                require(len(parts) < MAX_CHUNKS, 'routing snapshot exceeds 128 parts')
                parts.append({'hosts': [], 'tenants': []})
                used = len(compact(parts[-1]))
            require(used + size <= CHUNK_BYTES, 'routing row exceeds 12 MiB')
            parts[-1][field].append(row)
            used += size
    return parts


def previous(k, active, hosts, tenants):
    # A partial LIST, deletion or same-name recreation must not strand existing handoffs.
    if not active:
        return set()
    seen = set()
    count = 0
    refs = [active]
    for i, ref in enumerate(refs):
        key = active['name'] + (f'-{i}' if i else '')
        obj = get(k, FABRIC, key)
        require(obj and ref['name'] == key and obj['metadata']['uid'] == ref['uid'], f'stale routing snapshot {key}')
        spec = obj['spec']
        if not i:
            refs.extend(spec.get('parts', []))
        for h in spec['hosts']:
            count += 1
            require(hosts.get(h['name']) == h, f"{h['name']}: cannot replace active host")
        for t in spec['tenants']:
            require(tenants.get(t['pool']) == t, f"{t['pool']}: cannot replace active enrollment")
            seen.add(t['pool'])
    return set() if count < 3 <= len(hosts) else seen


def publish(k, parts):
    key = 'routes-' + sha256(compact(parts).encode()).hexdigest()[:32]

    def stage(key, spec):
        obj = get(k, FABRIC, key)
        if not obj:
            obj = json.loads(kubectl(k, 'create', '-o', 'json', objects=[resource('SandboxFabric', key, spec=spec)]))
        require(obj['spec'] == spec, f'{key}: stored routing snapshot differs')
        return {'name': key, 'uid': obj['metadata']['uid']}

    root, *rest = parts
    if rest:
        root['parts'] = [stage(f'{key}-{i}', part) for i, part in enumerate(rest, 1)]
    return stage(key, root)


def stripe_seed(key, sources, live):
    # routes() requires one source across a striped fleet. Existing local
    # imports may have running clones; keep making local copies for that name.
    source = next(iter(sources.values()))
    present = {node: rows['Snapshot', key] for node, rows in live.items() if ('Snapshot', key) in rows}
    if present and all(s['spec'] == source and not s['metadata'].get('deletionTimestamp')
                       and REPLICA not in s['metadata'].get('labels', {}) for s in present.values()):
        return sources

    # Keep the first import's UID even if activation is retried before the
    # controller starts, or a newly enrolled host sorts before its source.
    spec = dict(source, striping={'cachePolicy': 'OnDemand'})
    roots = [node for node, s in present.items() if s['metadata'].get('labels', {}).get(SEED) == 'true']
    require(not present or len(roots) == 1, f'{key}: conflicting or missing stripe source')
    owner = roots[0] if roots else min(sources)
    for node, s in present.items():
        m = s['metadata']
        require(s['spec'] == spec and not m.get('deletionTimestamp') and
                (node == owner or m.get('labels', {}).get(REPLICA) == present[owner]['metadata']['uid']),
                f'{key}: conflicting Snapshot on {node}')
    return {owner: spec}


def provision(delegated, hosts, tenants, networks, pool, skip):
    # Index only requested pools and distinct image destinations. Below the
    # striping threshold the same name can mean different images on two hosts.
    pools, images = {}, {}
    striped = len(hosts) >= 3
    for key, t in tenants.items():
        if key in skip:
            continue
        sources = images.setdefault(t['image'], {})
        for node in t['networks']:
            sources[node] = networks[key]['spec']['source']
            pools.setdefault(node, []).append(key)
    if not images:
        return

    def inspect(node):
        return node, named(delegated(hosts[node]['uid']), keys)

    def seed(node):
        objects, known = [], {}
        for key, spec in seeds.get(node, {}).items():
            labels = {HOST + node: 'true'}
            if 'striping' in spec:
                labels[SEED] = 'true'
            snap = resource('Snapshot', key, spec=spec)
            snap['metadata'].update(namespace='default', labels=labels)
            objects.append(snap)
            if striped:
                known['Snapshot', key] = live[node].get(('Snapshot', key))
        for key in pools.get(node, ()):
            t = tenants[key]
            net = {**pool.get('network', {}), 'cidr': t['networks'][node]}
            if t['egress'] == 'Isolated':
                net.pop('dns', None)
            spec = dict(pool, network=net, hostSelector={NODE: node}, sandboxTenantUID=t['uid'],
                        sandboxClass=t['class'], sandboxImage=t['image'])
            if striped:
                spec['sandboxStriping'] = True
            obj = resource('VirtualMachinePool', key, spec=spec)
            obj['metadata']['namespace'] = 'default'
            objects.append(obj)
        ensure(delegated(hosts[node]['uid']), objects, known=known)

    with ThreadPoolExecutor(max_workers=4) as workers:
        if striped:
            keys = ['Snapshot/' + key for key in images]
            live = dict(workers.map(inspect, hosts))
        seeds = {}
        for image, sources in images.items():
            if striped:
                sources = stripe_seed(image, sources, live)
            for node, spec in sources.items():
                seeds.setdefault(node, {})[image] = spec
        list(workers.map(seed, pools.keys() | seeds.keys()))


def activate(k, delegated, candidate=None):
    deployment = get(k, DEPLOYMENT, 'default')
    pool = deployment['spec']['pool']
    active = deployment.get('status', {}).get('active')
    networks = listing(k, NETWORK)
    if candidate:
        key = candidate['metadata']['name']
        networks.setdefault(key, candidate)
    registrations = listing(k, 'tenontenants')
    hosts, tenants = routes(registrations, networks, pool['parkedPerHost'])
    existing = previous(k, active, hosts, tenants)
    parts = chunks(hosts, tenants)
    # Validate the whole allocation before committing an immutable network. A
    # failed host write can then resume from the same UIDs and address slices.
    if candidate:
        ensure(k, [candidate])
    provision(delegated, hosts, tenants, networks, pool, existing - {key} if candidate else set())
    # Fence re-registration, credential changes and host opt-out during cross-cell setup.
    current = listing(k, NETWORK)
    require({n: o['spec'] for n, o in current.items()} == {n: o['spec'] for n, o in networks.items()}
            and routes(listing(k, 'tenontenants'), current, pool['parkedPerHost']) == (hosts, tenants),
            'registrations or allocations changed during activation; retry')
    ref = publish(k, parts)
    if ref != active:
        deployment['status'] = {'active': ref}
        kubectl(k, 'replace', objects=[deployment])
        print(f"Sandbox deployment activated. Blip watches BlipNodeNetwork spec.generation={ref['uid']}. "
              'Start Blip on new hosts once their projection is available.')
    return tenants
