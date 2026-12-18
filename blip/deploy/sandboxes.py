"""Set up sandboxes on a Tenon platform."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

import yaml

if __package__:
    from . import fabric
else:
    import fabric


HERE = Path(__file__).resolve().parent
HOST_TYPES = 'bliphosts diskpools networkinterfaces sandboxattempts snapshots virtualmachineclaims virtualmachinepools virtualmachines volumes'
CUSTOMER_TYPES = 'sandboxes sandboxplacements snapshots transcripts'
HOST_CONTROLLERS = ('host-status.yaml', 'vm-pools.yaml')
FLEET_CONTROLLERS = ('fabric.yaml', 'fabric-stripes.yaml', 'agent-control.yaml', 'snapshot-gc.yaml')
SCHEDULER = 'scheduler.yaml'
REPLICAS = '../../mortise/deploy/replicas.yaml'


def manifests(*paths):
    return [doc for path in paths for doc in yaml.safe_load_all((HERE / path).read_text()) if doc]


def schedulers(count):
    fabric.require(1 <= count <= 64, '--scheduler-shards must be in 1..64')
    template, = manifests(SCHEDULER)
    for shard in range(count):
        obj = deepcopy(template)
        # Keep the first name so ensure() also rejects a changed shard count.
        if shard:
            obj['metadata']['name'] += f'-{shard}'
        if count > 1:
            # Spread over different leases, leaving 0..3 for other controllers first.
            obj['spec']['homeShard'] = (shard + 4) % 64
        obj['spec']['settings'].update(shard=shard, count=count)
        yield obj


def install(k, pool, scheduler_shards=1):
    sched = list(schedulers(scheduler_shards))
    pool = dict(parkedPerHost=1, resources={'cpus': 1, 'memoryMiB': 512}) | pool
    fabric.require(set(pool) <= {'boot', 'resources', 'parkedPerHost', 'network', 'gracePeriodSeconds', 'sandboxStriping'}
                   and type(pool.get('sandboxStriping', False)) is bool
                   and set(pool.get('network', {})) <= {'dns'}, 'unexpected pool setting')
    for key in ('cpus', 'memoryMiB'):
        fabric.require(type(pool['resources'][key]) is int and pool['resources'][key] > 0, f'invalid {key}')
    for dns in pool.get('network', {}).get('dns', []):
        fabric.ip(dns)
    fabric.require(type(pool['parkedPerHost']) is int and pool['parkedPerHost'] > 0, 'invalid parkedPerHost')
    boot = pool['boot']
    fabric.require(bool(boot.get('kernel', {}).get('url')) != bool(boot.get('firmware', {}).get('url')),
                   'pool boot needs a kernel or firmware')
    pool['copies'] = 1
    fabric.ensure(k, manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                               '../../mortise/deploy/rbac.yaml', 'trd.yaml'))
    # Fleet controllers checkpoint their watches in platform TenonStreams.
    fabric.ensure(k, [fabric.resource('TenonNamespace', 'default')])
    fabric.ensure(k, manifests('sandboxes.yaml', *HOST_CONTROLLERS))
    fabric.ensure(k, [fabric.resource('SandboxDeployment', 'default', spec={'pool': pool})])
    fleet = manifests(*FLEET_CONTROLLERS) + sched
    # Match the Controller TRD's default before comparing the stored specs.
    for obj in fleet:
        if obj['kind'] == 'Controller':
            for watch in obj['spec']['watches']:
                watch.setdefault('scope', 'shard')
    fabric.ensure(k, fleet)


def register(k, key, role, cell, ca=None, isolated=False):
    tenant = fabric.HOST_PREFIX + key if role == 'host' else key
    obj = fabric.get(k, 'tenontenants', tenant)
    if not obj:
        spec = {} if cell is None else {'cell': cell}
        if ca:
            spec['clientCA'] = ca
        obj = fabric.resource('TenonTenant', tenant, spec=spec)
        obj['metadata']['annotations'] = {fabric.OWNER: f'default/{role}/{key}'}
        if isolated:
            obj['metadata']['labels'] = {fabric.EXECUTION: 'true'}
        obj = json.loads(fabric.kubectl(k, 'create', '-o', 'json', objects=[obj]))
    fabric.registration(obj, role, key)
    fabric.require((obj['metadata'].get('labels', {}).get(fabric.EXECUTION) == 'true') == isolated,
                   f'{key}: cannot change execution tenant registration')
    fabric.require((cell is None or obj['spec']['cell'] == cell) and obj['spec'].get('clientCA') == ca,
                   f'{key}: changed cell or credentials')
    return obj


def definitions(k, role, defs):
    if defs is None:
        defs = fabric.listing(k, 'tenonresourcedefinitions')
    types = HOST_TYPES if role == 'host' else CUSTOMER_TYPES
    names = [t + '.compute.tenon.io' for t in types.split()]
    if role == 'host':
        names.append('keepalives.coordination.tenon.io')
    objects = [fabric.resource('TenonNamespace', 'default')]
    for n in names:
        fabric.require(n in defs, f'{n}: missing definition')
        spec = defs[n]['spec']
        fabric.require(not defs[n]['metadata'].get('deletionTimestamp') and spec.get('managed')
                       and not any(i.get('fleetUnique') for i in spec.get('indexes', [])), f'{n}: incompatible definition')
        objects.append(fabric.resource('TenonResourceDefinition', n, spec=spec))
    return objects


@dataclass(frozen=True)
class Host:
    name: str
    address: str
    endpoint: str
    cell: int | None = None
    ring: str = 'default'
    storage: int | None = None
    device: tuple[str, ...] = ()
    external_storage: bool = False


def add_hosts(k, delegated, hosts, *, defs=None, grant=None):
    """Prepare only the supplied hosts, returning their checked infrastructure UIDs."""
    hosts = list(hosts)
    fabric.require(len({fabric.name(h.name) for h in hosts}) == len(hosts), 'duplicate host')
    for h in hosts:
        address = fabric.ip(h.address)
        fabric.require(any(address in p for p in fabric.PRIVATE), 'expected RFC1918 overlay address')
        fabric.require(address != fabric.ip(h.endpoint), 'overlay address equals endpoint')
        fabric.name(h.ring)
        fabric.require(sum((h.storage is not None, bool(h.device), h.external_storage)) == 1, 'expected one storage mode')
        if h.storage is not None:
            fabric.require(type(h.storage) is int and h.storage > 0, 'expected positive storage size in GiB')
    schema = definitions(k, 'host', defs)
    rbac = json.dumps(manifests('rbac.yaml'))

    def prepare(h):
        obj = register(k, h.name, 'host', h.cell)
        meta = obj['metadata']
        uid = meta['uid']
        wire = h.endpoint + ':51820'
        config = {'blip.tenon.io/uid': uid, 'blip.tenon.io/ring': h.ring,
                  'blip.tenon.io/address': h.address, 'blip.tenon.io/endpoint': wire}
        if meta.get('labels', {}).get(fabric.INFRA) == 'true' or 'blip.tenon.io/uid' in meta['annotations']:
            fabric.require(config.items() <= meta['annotations'].items(), f'{h.name}: host configuration changed')
        target = delegated(uid)
        fabric.ensure(target, schema)
        machine = dict(address=h.address, underlays=[dict(name='mesh', endpoint=wire)])
        objects = [fabric.resource('BlipHost', h.name, spec=machine)]
        if not h.external_storage:
            devices = [{'sizeGiB': h.storage}] if h.storage else [{'path': p} for p in h.device]
            objects.append(fabric.resource('DiskPool', h.name, spec=dict(layout='Linear', devices=devices)))
        for item in objects:
            item['metadata']['labels'] = {fabric.NODE: h.name}
        fabric.ensure(target, objects)
        return obj, config

    def commit(h, prepared):
        obj, config = prepared
        meta = obj['metadata']
        if meta.get('labels', {}).get(fabric.INFRA) != 'true':
            # Opt into Mortise only after seeding, using the checked resourceVersion.
            meta['annotations'].update(config)
            meta.setdefault('labels', {})[fabric.INFRA] = 'true'
            obj = json.loads(fabric.kubectl(k, 'replace', '-o', 'json', objects=[obj]))
        uid = fabric.host(obj, h.name)['uid']
        fabric.require(config.items() <= obj['metadata']['annotations'].items(), f'{h.name}: host configuration changed')
        if grant:
            grant(h.name, uid)
        return h.name, uid

    with ThreadPoolExecutor(max_workers=4) as workers:
        prepared = list(workers.map(prepare, hosts))
        # Batch platform RBAC separately from the per-tenant writes.
        roles = []
        for h, (obj, _) in zip(hosts, prepared):
            roles.extend(json.loads(rbac.replace('NODE', h.name).replace('HOST_UID', obj['metadata']['uid'])))
        fabric.ensure(k, roles)
        return dict(workers.map(commit, hosts, prepared))


def access(target, subjects, spec, admin_group=None):
    objects = manifests('sandbox-user.yaml', 'sandbox-launcher.yaml')
    if subjects:
        objects.append(fabric.resource('TenonRoleBinding', 'sandbox-users', roleRef={'name': 'sandbox-user'}, subjects=subjects))
    # Unrelated apps and their grants may coexist. Check the shared customer
    # roles and only accept individual sandbox grants for enrolled logins.
    defs = fabric.listing(target, 'tenonresourcedefinitions')
    groups = {o['spec']['group'] for o in defs.values()} - {'*', 'tenon.io', 'compute.tenon.io'}
    for key, obj in defs.items():
        fabric.require(obj['spec']['group'] in groups or key in {t + '.compute.tenon.io' for t in CUSTOMER_TYPES.split()},
                       f'unexpected TenonResourceDefinition/{key}')
    roles = fabric.listing(target, 'tenonroles')
    bindings = fabric.listing(target, 'tenonrolebindings')
    roles.pop('sandbox-user', None)
    shared = {o['metadata']['name']: o for o in manifests('../../tenon/deploy/tenant.yaml') if o['kind'] == 'TenonRole'}
    if admin_group:
        # Acknowledge an existing grant only. Never install or broaden tenant admin access.
        grants = [b['subjects'] for b in bindings.values() if b['roleRef']['name'] == 'tenant-user']
        fabric.require('tenant-user' in roles and grants == [[{'kind': 'Group', 'name': admin_group}]] and any(
            o.get('groupsClaim') and o.get('prefix') and admin_group.startswith(f"oidc:{o['prefix']}:")
            for o in spec.get('oidc', [])), 'expected tenant-user bound only to the specified OIDC group')
        shared['tenant-user']['rules'] = [dict(apiGroups=['*'], resources=['*'], verbs=['*'])]
    roles.pop('sandbox-launcher', None)
    for key, obj in roles.items():
        if key in shared:
            fabric.check(obj, shared[key])
            continue
        fabric.require(not obj.get('labelRules') and all(set(r['apiGroups']) <= groups for r in obj['rules']),
                       f'unexpected TenonRole/{key}')
    for key, obj in bindings.items():
        if obj['roleRef']['name'] == 'sandbox-user' and key != 'sandbox-users':
            user = obj['subjects'][0]['name']
            known = (user.startswith('k8s:') and spec.get('frontProxy')) or any(
                user.startswith(f"oidc:{o['prefix']}:") for o in spec.get('oidc', []) if 'prefix' in o)
            fabric.require(known, f'unexpected TenonRoleBinding/{key}')
            grant = fabric.user_binding('sandbox-user', user)
            fabric.require(key == grant['metadata']['name'], f'unexpected TenonRoleBinding/{key}')
            fabric.check(obj, grant)
            continue
        role = obj['roleRef']['name']
        launcher = role == 'sandbox-launcher' and all(
            s['kind'] == 'User' and s['name'].startswith('controller:') for s in obj['subjects'])
        fabric.require((key == 'sandbox-users' and subjects) or role in roles or launcher,
                       f'unexpected TenonRoleBinding/{key}')
    fabric.ensure(target, objects)


def activate(k, delegated, allocation=None):
    execution = fabric.activate(k, delegated, allocation).get('mortise-system')
    if execution:
        fabric.ensure([*k, '-n', 'default'], manifests('../../mortise/deploy/scaling.yaml'))
        manager, = manifests(REPLICAS)
        spec = manager['spec']
        spec['settings'].update({'origin': execution['uid'], 'image': execution['image'], 'class': execution['class']})
        # An operator may tune compute ceilings between fabric activations.
        current = fabric.get(k, 'controllers.mortise.tenon.io', manager['metadata']['name'])
        if current:
            limits = current['spec'].get('settings', {})
            for key in ('maxReplicas', 'tenantReplicas'):
                if key in limits:
                    spec['settings'][key] = limits[key]
        for watch in spec['watches']:
            watch.setdefault('scope', 'shard')
        fabric.ensure(k, [manager])


def enable(k, delegated, name, *, cidr, image, snapshot='seed', size=4, vm_class='standard', cell=None,
           hosts=None, client_ca=None, user=(), group=(), tenant_admin_group=None, stage=False,
           isolated=False, internet=False, peer=None, defs=None):
    """Allocate a tenant on a pinned name -> UID mapping, or all hosts at first enrollment."""
    key = fabric.name(name)
    cidr = fabric.network(cidr)
    fabric.require(size > 0 and image, 'expected image and positive size in GiB')
    fabric.require(sum((isolated, internet, bool(peer))) <= 1, 'conflicting egress settings')
    fabric.require(not isolated or not (client_ca or user or group),
                   '--isolated requires a platform-only tenant without customer credentials')
    if key == 'mortise-system':
        fabric.execution_image(isolated, image)
    ca = client_ca.read_bytes().decode() if client_ca else None
    subjects = [{'kind': kind, 'name': 'mtls:' + value} for kind, values in [('User', user), ('Group', group)]
                for value in values]
    fabric.require(bool(subjects) == bool(ca) and (not ca or 'PRIVATE KEY' not in ca),
                   'direct access needs --client-ca and at least one --user or --group')
    old = fabric.get(k, fabric.NETWORK, key)
    if old:
        fabric.customer(fabric.get(k, 'tenontenants', key), key, old['spec'])
    if old and hosts is None:
        slices = old['spec']['slices']
    else:
        if hosts is None:
            rows = fabric.listing(k, 'tenontenants', '-l', fabric.INFRA + '=true')
            hosts = {n.removeprefix(fabric.HOST_PREFIX): fabric.host(obj, n.removeprefix(fabric.HOST_PREFIX))['uid']
                     for n, obj in rows.items() if n.startswith(fabric.HOST_PREFIX)}
        uids = [hosts[n] for n in sorted(hosts)]
        fabric.require(uids, 'add a host first')
        fabric.require(len(uids) == len(set(uids)), 'duplicate host')
        prefix = cidr.prefixlen + (len(uids) - 1).bit_length()
        parked = fabric.get(k, fabric.DEPLOYMENT, 'default')['spec']['pool']['parkedPerHost']
        fabric.require(prefix <= 30 and parked <= (1 << (32 - prefix)) - 3, f'{cidr}: not enough guest addresses')
        slices = dict(zip(uids, map(str, cidr.subnets(new_prefix=prefix))))
    schema = definitions(k, 'tenant', defs)
    obj = register(k, key, 'tenant', cell, ca, isolated)
    target = delegated(obj['metadata']['uid'])
    fabric.ensure(target, schema)
    spec = {'tenantUID': obj['metadata']['uid'], 'cidr': str(cidr), 'slices': slices,
            'image': fabric.name(snapshot), 'source': dict(image=image, sizeGiB=size),
            'class': fabric.name(vm_class), 'egress': 'Isolated' if isolated else 'MeshOnly'}
    if internet:
        spec['egress'] = 'Internet'
    if peer:
        spec.update(egress='Peer', peer=dict(endpoint=peer[0], publicKey=peer[1]))
    if ca:
        spec['clientCASha256'] = sha256(ca.encode()).hexdigest()
    fabric.require(not old or old['spec'] == spec, f'{key}: cannot change existing allocation')
    if isolated:
        fabric.require(not fabric.listing(target, 'tenonrolebindings'), f'{key}: unexpected execution tenant grants')
    else:
        access(target, subjects, obj['spec'], tenant_admin_group)
    allocation = fabric.resource('SandboxNetwork', key, spec=spec)
    if stage:
        fabric.ensure(k, [allocation])
    else:
        activate(k, delegated, allocation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kubeconfig', default=os.environ.get('KUBECONFIG'), help='platform admin kubeconfig')
    commands = parser.add_subparsers(dest='command', required=True)
    setup = commands.add_parser('install', help='install APIs, controllers and VM defaults')
    boot = setup.add_mutually_exclusive_group(required=True)
    boot.add_argument('--kernel')
    boot.add_argument('--pool', type=Path, help='custom VM pool settings (YAML)')
    setup.add_argument('--shim')
    setup.add_argument('--scheduler-shards', type=int, default=1, help='placement partitions (1..64)')
    node = commands.add_parser('add-host', help='prepare a compute host', argument_default=argparse.SUPPRESS)
    node.add_argument('--address', required=True, help='overlay IPv4 address')
    node.add_argument('--endpoint', required=True, help='underlay IPv4 address')
    node.add_argument('--ring')
    disks = node.add_mutually_exclusive_group(required=True)
    disks.add_argument('--storage', type=int, metavar='GiB')
    disks.add_argument('--device', action='append', metavar='PATH')
    disks.add_argument('--external-storage', action='store_true', help='manage DiskPools separately')
    tenant = commands.add_parser('enable', help='allocate a customer network and provision warm pools',
                                 argument_default=argparse.SUPPRESS)
    for cmd in (node, tenant):
        cmd.add_argument('name')
        cmd.add_argument('--cell', type=int)
    tenant.add_argument('--cidr', required=True)
    tenant.add_argument('--image', required=True, help='bootable OCI reference')
    tenant.add_argument('--snapshot')
    tenant.add_argument('--size', type=int, metavar='GiB')
    tenant.add_argument('--class', dest='vm_class')
    tenant.add_argument('--hosts', help='comma-separated host names (default: all at enrollment)')
    tenant.add_argument('--client-ca', type=Path)
    tenant.add_argument('--user', action='append', metavar='CN')
    tenant.add_argument('--group', action='append', metavar='O')
    tenant.add_argument('--tenant-admin-group', help='accept an existing wildcard tenant-user role bound only to this OIDC group')
    tenant.add_argument('--stage', action='store_true', help='batch enrollments; run activate once at the end')
    egress = tenant.add_mutually_exclusive_group()
    egress.add_argument('--isolated', action='store_true', help='platform-only Mortise execution tenant; DHCP only')
    egress.add_argument('--internet', action='store_true')
    egress.add_argument('--peer', nargs=2, metavar=('IP:PORT', 'PUBLIC_KEY'))
    commands.add_parser('activate', help='verify and provision staged enrollments')
    for role in ('host', 'tenant'):
        cmd = commands.add_parser(role, help=f'run kubectl in one {role} tenant')
        cmd.add_argument('name')
        cmd.add_argument('args', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    fabric.require(args.kubeconfig, 'set KUBECONFIG or pass --kubeconfig')
    k, delegated = fabric.platform(args.kubeconfig)
    command = args.command
    del args.kubeconfig, args.command
    if command == 'install':
        if args.pool:
            pool = yaml.safe_load(args.pool.read_text())
        else:
            fabric.require(args.shim, '--kernel requires --shim')
            pool = dict(boot=dict(kernel={'url': args.kernel}, initramfs={'url': args.shim},
                                  cmdline='console=ttyS0 blip.root=root rw ip=dhcp'))
        install(k, pool, args.scheduler_shards)
    elif command == 'add-host':
        add_hosts(k, delegated, [Host(**vars(args))])
    elif command == 'enable':
        if hasattr(args, 'hosts'):
            nodes = [fabric.name(n) for n in args.hosts.split(',')]
            fabric.require(len(nodes) == len(set(nodes)), 'duplicate host')
            args.hosts = {n: fabric.host(fabric.get(k, 'tenontenants', fabric.HOST_PREFIX + n), n)['uid'] for n in nodes}
        enable(k, delegated, **vars(args))
    elif command == 'activate':
        activate(k, delegated)
    else:
        key = fabric.name(args.name)
        if command == 'host':
            uid = fabric.host(fabric.get(k, 'tenontenants', fabric.HOST_PREFIX + key), key)['uid']
        else:
            uid = fabric.enrollment(k, key)[0]
        os.execvp('kubectl', [*delegated(uid), *args.args])


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, KeyError, AttributeError, OSError, yaml.YAMLError, subprocess.CalledProcessError) as exc:
        sys.exit(f'sandboxes: {exc}')
