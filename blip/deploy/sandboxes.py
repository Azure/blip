"""Set up sandboxes on a Tenon platform."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

import yaml

from fabric import (DEPLOYMENT, EXECUTION, HOST_PREFIX, INFRA, NETWORK, NODE, OWNER, PRIVATE, activate as publish, check, customer,
                    endpoint, enrollment, ensure, execution_image, get, host, ip, kubectl, listing, name, network,
                    platform, registration, require, resource, user_binding)


HERE = Path(__file__).resolve().parent
HOST_TYPES = 'bliphosts diskpools networkinterfaces sandboxattempts snapshots virtualmachineclaims virtualmachinepools virtualmachines volumes'
CUSTOMER_TYPES = 'sandboxes sandboxplacements snapshots transcripts'


def manifests(*paths):
    return [doc for path in paths for doc in yaml.safe_load_all((HERE / path).read_text()) if doc]


def schedulers(count):
    require(1 <= count <= 64, '--scheduler-shards must be in 1..64')
    template, = manifests('scheduler.yaml')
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


def install(k, args):
    sched = list(schedulers(args.scheduler_shards))
    pool = dict(parkedPerHost=1, resources={'cpus': 1, 'memoryMiB': 512})
    if args.pool:
        pool.update(yaml.safe_load(args.pool.read_text()))
    else:
        require(args.shim, '--kernel requires --shim')
        pool['boot'] = dict(kernel={'url': args.kernel}, initramfs={'url': args.shim},
                            cmdline='console=ttyS0 blip.root=root rw ip=dhcp')
    require(set(pool) <= {'boot', 'resources', 'parkedPerHost', 'network', 'gracePeriodSeconds', 'sandboxStriping'}
            and type(pool.get('sandboxStriping', False)) is bool
            and set(pool.get('network', {})) <= {'dns'}, 'unexpected pool setting')
    for key in ('cpus', 'memoryMiB'):
        require(type(pool['resources'][key]) is int and pool['resources'][key] > 0, f'invalid {key}')
    for dns in pool.get('network', {}).get('dns', []):
        ip(dns)
    require(type(pool['parkedPerHost']) is int and pool['parkedPerHost'] > 0, 'invalid parkedPerHost')
    boot = pool['boot']
    require(bool(boot.get('kernel', {}).get('url')) != bool(boot.get('firmware', {}).get('url')),
            'pool boot needs a kernel or firmware')
    pool['copies'] = 1
    ensure(k, manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                        '../../mortise/deploy/rbac.yaml', 'trd.yaml'))
    # Fleet controllers checkpoint their watches in platform TenonStreams.
    ensure(k, [resource('TenonNamespace', 'default')])
    ensure(k, manifests('sandboxes.yaml', 'host-status.yaml', 'vm-pools.yaml'))
    ensure(k, [resource('SandboxDeployment', 'default', spec={'pool': pool})])
    fleet = manifests('fabric.yaml', 'fabric-stripes.yaml', 'agent-control.yaml', 'snapshot-gc.yaml') + sched
    # Match the Controller TRD's default before comparing the stored specs.
    for obj in fleet:
        if obj['kind'] == 'Controller':
            for watch in obj['spec']['watches']:
                watch.setdefault('scope', 'shard')
    ensure(k, fleet)


def register(k, delegated, args, role, ca=None):
    key = name(args.name)
    tenant = HOST_PREFIX + key if role == 'host' else key
    isolated = role == 'tenant' and args.isolated
    obj = get(k, 'tenontenants', tenant)
    if not obj:
        spec = {} if args.cell is None else {'cell': args.cell}
        if ca:
            spec['clientCA'] = ca
        obj = resource('TenonTenant', tenant, spec=spec)
        obj['metadata']['annotations'] = {OWNER: f'default/{role}/{key}'}
        if isolated:
            obj['metadata']['labels'] = {EXECUTION: 'true'}
        obj = json.loads(kubectl(k, 'create', '-o', 'json', objects=[obj]))
    uid = registration(obj, role, key)
    require((obj['metadata'].get('labels', {}).get(EXECUTION) == 'true') == isolated,
            f'{key}: cannot change execution tenant registration')
    require((args.cell is None or obj['spec']['cell'] == args.cell) and obj['spec'].get('clientCA') == ca,
            f'{key}: changed cell or credentials')
    types = HOST_TYPES if role == 'host' else CUSTOMER_TYPES
    names = [t + '.compute.tenon.io' for t in types.split()]
    if role == 'host':
        names.append('keepalives.coordination.tenon.io')
    defs = listing(k, 'tenonresourcedefinitions')
    objects = [resource('TenonNamespace', 'default')]
    for n in names:
        spec = defs[n]['spec']
        require(not defs[n]['metadata'].get('deletionTimestamp') and spec.get('managed')
                and not any(i.get('fleetUnique') for i in spec.get('indexes', [])), f'{n}: incompatible definition')
        objects.append(resource('TenonResourceDefinition', n, spec=spec))
    target = delegated(uid)
    ensure(target, objects)
    return obj, target


def add_host(k, delegated, args):
    node = name(args.name)
    address = ip(args.address)
    require(any(address in p for p in PRIVATE), 'expected RFC1918 overlay address')
    wire = f'{ip(args.endpoint)}:51820'
    require(address != endpoint(wire, mesh=True), 'overlay address equals endpoint')
    if args.storage is not None:
        require(args.storage > 0, 'expected positive storage size in GiB')
    obj, target = register(k, delegated, args, 'host')
    meta = obj['metadata']
    uid = meta['uid']
    config = {'blip.tenon.io/uid': uid, 'blip.tenon.io/ring': name(args.ring),
              'blip.tenon.io/address': str(address), 'blip.tenon.io/endpoint': wire}
    ready = meta.get('labels', {}).get(INFRA) == 'true'
    require(not ready or config.items() <= meta['annotations'].items(), f'{node}: host configuration changed')
    machine = resource('BlipHost', node, spec=dict(address=str(address), underlays=[dict(name='mesh', endpoint=wire)]))
    machine['metadata']['labels'] = {NODE: node}
    objects = [machine]
    if args.storage or args.device:
        devices = [{'sizeGiB': args.storage}] if args.storage else [{'path': p} for p in args.device]
        disk = resource('DiskPool', node, spec=dict(layout='Linear', devices=devices))
        disk['metadata']['labels'] = {NODE: node}
        objects.append(disk)
    ensure(target, objects)
    rbac = json.dumps(manifests('rbac.yaml')).replace('NODE', node).replace('HOST_UID', uid)
    ensure(k, json.loads(rbac))
    if not ready:
        # Commit the admin-owned host identity and opt into Mortise only after seeding.
        meta['annotations'].update(config)
        meta.setdefault('labels', {})[INFRA] = 'true'
        kubectl(k, 'replace', objects=[obj])


def access(target, subjects, spec, admin_group=None):
    objects = manifests('sandbox-user.yaml', 'sandbox-launcher.yaml')
    if subjects:
        objects.append(resource('TenonRoleBinding', 'sandbox-users', roleRef={'name': 'sandbox-user'}, subjects=subjects))
    # Unrelated apps and their grants may coexist. Check the shared customer
    # roles and only accept individual sandbox grants for enrolled logins.
    defs = listing(target, 'tenonresourcedefinitions')
    groups = {o['spec']['group'] for o in defs.values()} - {'*', 'tenon.io', 'compute.tenon.io'}
    for key, obj in defs.items():
        require(obj['spec']['group'] in groups or key in {t + '.compute.tenon.io' for t in CUSTOMER_TYPES.split()},
                f'unexpected TenonResourceDefinition/{key}')
    roles = listing(target, 'tenonroles')
    bindings = listing(target, 'tenonrolebindings')
    roles.pop('sandbox-user', None)
    shared = {o['metadata']['name']: o for o in manifests('../../tenon/deploy/tenant.yaml') if o['kind'] == 'TenonRole'}
    if admin_group:
        # Acknowledge an existing grant only. Never install or broaden tenant admin access.
        grants = [b['subjects'] for b in bindings.values() if b['roleRef']['name'] == 'tenant-user']
        require('tenant-user' in roles and grants == [[{'kind': 'Group', 'name': admin_group}]] and any(
            o.get('groupsClaim') and o.get('prefix') and admin_group.startswith(f"oidc:{o['prefix']}:")
            for o in spec.get('oidc', [])), 'expected tenant-user bound only to the specified OIDC group')
        shared['tenant-user']['rules'] = [dict(apiGroups=['*'], resources=['*'], verbs=['*'])]
    roles.pop('sandbox-launcher', None)
    for key, obj in roles.items():
        if key in shared:
            check(obj, shared[key])
            continue
        require(not obj.get('labelRules') and all(set(r['apiGroups']) <= groups for r in obj['rules']),
                f'unexpected TenonRole/{key}')
    for key, obj in bindings.items():
        if obj['roleRef']['name'] == 'sandbox-user' and key != 'sandbox-users':
            user = obj['subjects'][0]['name']
            require((user.startswith('k8s:') and spec.get('frontProxy')) or any(
                user.startswith(f"oidc:{o['prefix']}:") for o in spec.get('oidc', []) if 'prefix' in o),
                f'unexpected TenonRoleBinding/{key}')
            grant = user_binding('sandbox-user', user)
            require(key == grant['metadata']['name'], f'unexpected TenonRoleBinding/{key}')
            check(obj, grant)
            continue
        role = obj['roleRef']['name']
        launcher = role == 'sandbox-launcher' and all(
            s['kind'] == 'User' and s['name'].startswith('controller:') for s in obj['subjects'])
        require((key == 'sandbox-users' and subjects) or role in roles or launcher,
                f'unexpected TenonRoleBinding/{key}')
    ensure(target, objects)


def activate(k, delegated, allocation=None):
    execution = publish(k, delegated, allocation).get('mortise-system')
    if execution:
        ensure([*k, '-n', 'default'], manifests('../../mortise/deploy/scaling.yaml'))
        manager, = manifests('../../mortise/deploy/replicas.yaml')
        spec = manager['spec']
        spec['settings'].update({'origin': execution['uid'], 'image': execution['image'], 'class': execution['class']})
        # An operator may tune compute ceilings between fabric activations.
        current = get(k, 'controllers.mortise.tenon.io', manager['metadata']['name'])
        if current:
            limits = current['spec'].get('settings', {})
            for key in ('maxReplicas', 'tenantReplicas'):
                if key in limits:
                    spec['settings'][key] = limits[key]
        for watch in spec['watches']:
            watch.setdefault('scope', 'shard')
        ensure(k, [manager])


def enable(k, delegated, args):
    key = name(args.name)
    cidr = network(args.cidr)
    require(args.size > 0 and args.image, 'expected image and positive size in GiB')
    require(not args.isolated or not (args.client_ca or args.user or args.group),
            '--isolated requires a platform-only tenant without customer credentials')
    if key == 'mortise-system':
        execution_image(args.isolated, args.image)
    ca = args.client_ca.read_bytes().decode() if args.client_ca else None
    subjects = [{'kind': kind, 'name': 'mtls:' + value} for kind, values in [('User', args.user), ('Group', args.group)]
                for value in values]
    require(bool(subjects) == bool(ca) and (not ca or 'PRIVATE KEY' not in ca),
            'direct access needs --client-ca and at least one --user or --group')
    old = get(k, NETWORK, key)
    if old:
        customer(get(k, 'tenontenants', key), key, old['spec'])
    if old and not args.hosts:
        slices = old['spec']['slices']
    else:
        if args.hosts:
            nodes = sorted(name(n) for n in args.hosts.split(','))
            require(len(nodes) == len(set(nodes)), 'duplicate host')
            uids = [host(get(k, 'tenontenants', HOST_PREFIX + n), n)['uid'] for n in nodes]
        else:
            rows = listing(k, 'tenontenants', '-l', INFRA + '=true')
            uids = [host(obj, n[len(HOST_PREFIX):])['uid'] for n, obj in sorted(rows.items()) if n.startswith(HOST_PREFIX)]
        require(uids, 'add a host first')
        prefix = cidr.prefixlen + (len(uids) - 1).bit_length()
        parked = get(k, DEPLOYMENT, 'default')['spec']['pool']['parkedPerHost']
        require(prefix <= 30 and parked <= (1 << (32 - prefix)) - 3, f'{cidr}: not enough guest addresses')
        slices = dict(zip(uids, map(str, cidr.subnets(new_prefix=prefix))))
    obj, target = register(k, delegated, args, 'tenant', ca)
    spec = {'tenantUID': obj['metadata']['uid'], 'cidr': str(cidr), 'slices': slices,
            'image': name(args.snapshot), 'source': dict(image=args.image, sizeGiB=args.size),
            'class': name(args.vm_class), 'egress': 'Isolated' if args.isolated else 'MeshOnly'}
    if args.internet:
        spec['egress'] = 'Internet'
    if args.peer:
        spec.update(egress='Peer', peer=dict(endpoint=args.peer[0], publicKey=args.peer[1]))
    if ca:
        spec['clientCASha256'] = sha256(ca.encode()).hexdigest()
    require(not old or old['spec'] == spec, f'{key}: cannot change existing allocation')
    if args.isolated:
        require(not listing(target, 'tenonrolebindings'), f'{key}: unexpected execution tenant grants')
    else:
        access(target, subjects, obj['spec'], args.tenant_admin_group)
    allocation = resource('SandboxNetwork', key, spec=spec)
    if args.stage:
        ensure(k, [allocation])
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
    node = commands.add_parser('add-host', help='prepare a compute host')
    node.add_argument('--address', required=True, help='overlay IPv4 address')
    node.add_argument('--endpoint', required=True, help='underlay IPv4 address')
    node.add_argument('--ring', default='default')
    disks = node.add_mutually_exclusive_group(required=True)
    disks.add_argument('--storage', type=int, metavar='GiB')
    disks.add_argument('--device', action='append', metavar='PATH')
    disks.add_argument('--external-storage', action='store_true', help='manage DiskPools separately')
    tenant = commands.add_parser('enable', help='allocate a customer network and provision warm pools')
    for cmd in (node, tenant):
        cmd.add_argument('name')
        cmd.add_argument('--cell', type=int)
    tenant.add_argument('--cidr', required=True)
    tenant.add_argument('--image', required=True, help='bootable OCI reference')
    tenant.add_argument('--snapshot', default='seed')
    tenant.add_argument('--size', type=int, default=4, metavar='GiB')
    tenant.add_argument('--class', dest='vm_class', default='standard')
    tenant.add_argument('--hosts', help='comma-separated host names (default: all at enrollment)')
    tenant.add_argument('--client-ca', type=Path)
    tenant.add_argument('--user', action='append', default=[], metavar='CN')
    tenant.add_argument('--group', action='append', default=[], metavar='O')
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
    require(args.kubeconfig, 'set KUBECONFIG or pass --kubeconfig')
    k, delegated = platform(args.kubeconfig)
    if args.command == 'install':
        install(k, args)
    elif args.command == 'add-host':
        add_host(k, delegated, args)
    elif args.command == 'enable':
        enable(k, delegated, args)
    elif args.command == 'activate':
        activate(k, delegated)
    else:
        key = name(args.name)
        uid = host(get(k, 'tenontenants', HOST_PREFIX + key), key)['uid'] if args.command == 'host' else enrollment(k, key)[0]
        os.execvp('kubectl', [*delegated(uid), *args.args])


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, KeyError, AttributeError, OSError, yaml.YAMLError, subprocess.CalledProcessError) as exc:
        sys.exit(f'sandboxes: {exc}')
