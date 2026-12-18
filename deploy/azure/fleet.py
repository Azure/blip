"""Workstation-side setup for an Azure Blip fleet and the Mortise guest pool."""

from contextlib import redirect_stdout
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import admin
from azurevm import node, operations
from azurevm.node import SLOT_LIMIT
from blip.deploy import fabric, sandboxes


REPO = Path(__file__).resolve().parents[2]
BLIP = REPO / 'blip/deploy'


def arguments(create):
    hosts = create.add_argument_group('VM pools')
    hosts.add_argument('--tenon-replicas', type=int, default=3, help='total serving storage/API instances')
    hosts.add_argument('--mortise-replicas', type=int, default=3, help='total Mortise instances')
    hosts.add_argument('--mortise-size', default='Standard_D4ds_v6')
    hosts.add_argument('--blip-replicas', type=int, default=0, help='compute hosts; enables sandbox installation')
    hosts.add_argument('--blip-capacity', type=int, help='pre-enroll this many hosts for future scale-out')
    hosts.add_argument('--blip-size', default='Standard_D8ds_v6', help='size supporting nested KVM and local NVMe')
    hosts.add_argument('--blip-storage', type=int, default=40, metavar='GiB', help='file-backed DiskPool per host')
    for role in ('tenon', 'mortise', 'blip'):
        hosts.add_argument(f'--{role}-min-replicas', type=int, help='set both bounds to enable autoscaling')
        hosts.add_argument(f'--{role}-max-replicas', type=int)
        hosts.add_argument(f'--{role}-target-utilization', type=float, help='fraction of usable capacity (default 0.70)')
        hosts.add_argument(f'--{role}-observe-only', action='store_true', help='record recommendations without resizing')
    guest = create.add_argument_group('sandbox installation (--blip-replicas > 0)')
    guest.add_argument('--guest-kernel', type=Path, help='local x86_64 guest kernel')
    guest.add_argument('--guest-initramfs', type=Path, help='local initramfs (default: build the Blip shim)')
    guest.add_argument('--guest-cmdline', default='console=ttyS0 quiet blip.root=root rootfstype=ext4 rw panic=0')
    guest.add_argument('--guest-cpus', type=int, default=1)
    guest.add_argument('--guest-memory-mib', type=int, default=512)
    guest.add_argument('--parked-per-host', type=int, default=1)
    guest.add_argument('--scheduler-shards', type=int, default=1)
    guest.add_argument('--cloud-hypervisor', type=Path, help='Linux amd64 cloud-hypervisor binary (default: PATH)')
    guest.add_argument('--crane', type=Path, help='Linux amd64 crane binary (default: PATH)')
    guest.add_argument('--mortise-image', metavar='REGISTRY/REPO:TAG', help='push Mortise instead of staging its rootfs privately')
    guest.add_argument('--base-image', metavar='LOCALDOCKERTAG', help='stage a local Docker image; read its pin from Key Vault secret tenon-base')
    guest.add_argument('--mortise-cidr', type=ipaddress.IPv4Network, default='10.70.0.0/16')


def configure(args):
    pools = {}
    for role, replicas, size in [('tenon', args.tenon_replicas, args.node_size),
                                 ('mortise', args.mortise_replicas, args.mortise_size),
                                 ('blip', args.blip_replicas, args.blip_size)]:
        minimum = 0 if role == 'blip' else 3
        limit = {'tenon': 996, 'mortise': 64, 'blip': SLOT_LIMIT - 1}[role]
        if not minimum <= replicas <= limit:
            raise ValueError(f'--{role}-replicas must be in {minimum}..{limit}')
        if not operations.valid_size(size):
            raise ValueError(f'invalid {role} VM size')
        spec = dict(replicas=replicas, size=size, osDisk=node.LOCAL, zones=['1', '2', '3'])
        low, high, target, observe = (getattr(args, f'{role}_{k}') for k in
                                      ('min_replicas', 'max_replicas', 'target_utilization', 'observe_only'))
        if low is not None or high is not None or target is not None or observe:
            maximum = limit
            if role == 'blip':
                maximum = args.blip_capacity if args.blip_capacity is not None else replicas
                minimum = 3 if maximum >= 3 else 1
            if low is None or high is None or not minimum <= low <= replicas <= high <= maximum or high < 1:
                raise ValueError(f'expected {minimum} <= --{role}-min-replicas <= initial replicas '
                                 f'<= --{role}-max-replicas <= {maximum} with a positive maximum')
            if target is not None and not 0.1 <= target <= 0.95:
                raise ValueError(f'--{role}-target-utilization must be in 0.1..0.95')
            spec['autoscaling'] = dict(minReplicas=low, maxReplicas=high, observeOnly=observe,
                                       targetUtilization=0.70 if target is None else target)
        if replicas or 'autoscaling' in spec:
            pools[role] = spec
    if not args.blip_replicas:
        if any([args.guest_kernel, args.guest_initramfs, args.mortise_image, args.base_image, args.cloud_hypervisor, args.crane,
                args.blip_capacity]):
            raise ValueError('guest assets require --blip-replicas')
        return dict(pools=pools)
    if not args.guest_kernel:
        raise ValueError('--blip-replicas requires --guest-kernel')
    capacity = args.blip_replicas if args.blip_capacity is None else args.blip_capacity
    if args.blip_replicas < 3:
        raise ValueError('striped images require at least three active Blip hosts')
    if not args.blip_replicas <= capacity < SLOT_LIMIT:
        raise ValueError('--blip-capacity must cover the initial pool and be at most 999')
    capacity += 1  # reserved for surge, outside the autoscaling range
    if args.mortise_image is not None and not re.fullmatch(
            r'(?!local/)[a-z0-9][a-z0-9.:-]*/[a-z0-9_./-]+:[a-zA-Z0-9_][a-zA-Z0-9_.-]*', args.mortise_image):
        raise ValueError('--mortise-image must be REGISTRY/REPO:TAG')
    if args.base_image is not None and not re.fullmatch(r'[a-z0-9][a-zA-Z0-9._:/-]*', args.base_image):
        raise ValueError('--base-image must be a local Docker tag')
    if (not 1 <= args.scheduler_shards <= 64 or not node.valid_storage(args.blip_storage)
            or min(args.guest_cpus, args.guest_memory_mib, args.parked_per_host) <= 0):
        raise ValueError('expected 1..64 scheduler shards, 8..4063 GiB storage and positive guest sizes/counts')
    cidr = args.mortise_cidr
    if (not any(cidr.subnet_of(ipaddress.ip_network(n)) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
            or any(cidr.overlaps(ipaddress.ip_network(n)) for n in ('10.42.0.0/20', '10.255.0.0/22'))
            or cidr.num_addresses >> (capacity - 1).bit_length() < args.parked_per_host + 3):
        raise ValueError('--mortise-cidr must fit all guests and be private and disjoint from host networks')
    guest = dict(tag=args.mortise_image, cidr=str(cidr), shards=args.scheduler_shards,
                 parked=args.parked_per_host, cmdline=args.guest_cmdline,
                 resources=dict(cpus=args.guest_cpus, memoryMiB=args.guest_memory_mib))
    if args.base_image:
        guest['base'] = args.base_image
    return dict(pools=pools, capacity=capacity, storage_gib=args.blip_storage, guest=guest,
                udev=(BLIP / '59-blip.rules').read_text())


def assets(args):
    if not args.blip_replicas:
        return {}
    paths = {'kernel': args.guest_kernel, 'initramfs': args.guest_initramfs,
             'cloud-hypervisor': args.cloud_hypervisor, 'crane': args.crane}
    for name in ('cloud-hypervisor', 'crane'):
        path = paths[name] or shutil.which(name)
        if not path:
            if name == 'crane' and not args.mortise_image:
                del paths[name]
                continue
            raise ValueError(f'pass --{name} PATH or put {name} on PATH')
        paths[name] = Path(path).resolve()
    if not paths['initramfs']:
        if getattr(args, 'skip_build', False):
            paths['initramfs'] = Path(__file__).with_name('.local') / 'guest.cpio'
        else:
            built = subprocess.check_output([REPO / 'blip/shim/build.sh', '--vsock'], text=True)
            paths['initramfs'] = Path(built.strip())
    for name, path in paths.items():
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f'missing {name} file: {path}')
    return paths


def rootfs(tag, name, upload):
    with tempfile.NamedTemporaryFile() as tar:
        container = subprocess.check_output(['docker', 'create', '--pull=never', '--entrypoint=/bin/true', tag],
                                            text=True).strip()
        try:
            subprocess.run(['docker', 'export', container], check=True, stdout=tar)
        finally:
            subprocess.run(['docker', 'rm', '-v', container], check=True, stdout=sys.stderr)
        return f'local/{name}@sha256:' + upload(name + '-rootfs', Path(tar.name))


def image(config, crane, upload):
    tag = config['guest']['tag'] or 'tenon-mortise:' + config['vault']
    with tempfile.TemporaryDirectory() as temp:
        ca = Path(temp) / 'ca.crt'
        ca.write_text(config['server_ca'])
        target = REPO / (os.environ.get('CARGO_TARGET_DIR') or 'target')
        env = dict(os.environ, MORTISE_BIN=str(target / 'release/mortise'))
        subprocess.run([REPO / 'mortise/deploy/build.sh', tag, ca], env=env, check=True, stdout=sys.stderr)
    if not config['guest']['tag']:
        return rootfs(tag, 'mortise', upload)
    subprocess.run(['docker', 'push', tag], check=True, stdout=sys.stderr)
    digest = subprocess.check_output([crane, 'digest', tag], text=True).strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('expected the published Mortise image digest')
    return tag.rsplit(':', 1)[0] + '@' + digest


def install(config, kube):
    k, delegated = fabric.platform(str(kube))
    guest = config['guest']
    boot = {k: dict(url=f'file://{node.BOOT_DIR}/{k}', sha256=config['assets'][k + '_sha'])
            for k in ('kernel', 'initramfs')}
    boot['cmdline'] = guest['cmdline']
    pool = dict(boot=boot, parkedPerHost=guest['parked'], resources=guest['resources'],
                network={'dns': ['1.1.1.1', '8.8.8.8']})
    sandboxes.install(k, pool, guest['shards'])
    defs = fabric.listing(k, 'tenonresourcedefinitions')
    slots = []
    for n in range(config['capacity']):
        name = f'blip-{n}'
        # Cell zero hosts the platform. Spread infrastructure tenants over the others.
        cell = 1 + n % (config['cells'] - 1) if config['cells'] > 1 else 0
        address = ipaddress.IPv4Address('10.255.0.11') + n
        slots.append(sandboxes.Host(name, str(address), node.private_ip(name), ring=f'zone-{n % 3 + 1}',
                                    cell=cell, storage=config['storage_gib']))

    def grant(name, uid):
        fabric.grant_azure_drain(k, name, uid, 'azurevm:executor')

    # Pin both the grants and the isolated allocation to this deployment's slots.
    hosts = sandboxes.add_hosts(k, delegated, slots, defs=defs, grant=grant)
    with redirect_stdout(sys.stderr):
        sandboxes.enable(k, delegated, 'mortise-system', isolated=True, cell=0, cidr=guest['cidr'],
                         snapshot='runtime', image=config['execution_image'], hosts=hosts, defs=defs)
    # Blip pins its projection on startup. Finish activation before the VM pool is published.
    wait_for_network(k, hosts)
    install_health(kube, hosts)


def wait_for_network(k, hosts):
    def active():
        deployment = fabric.get(k, fabric.DEPLOYMENT, 'default') or {}
        return deployment.get('status', {}).get('active', {}).get('uid')

    generation = active()
    if not generation:
        raise RuntimeError('missing active Blip network generation')
    for _ in range(60):
        items = fabric.listing(k, 'blipnodenetworks')
        projected = {name: o['spec']['host']['uid'] for name, o in items.items()
                     if o['spec']['generation'] == generation and not o['metadata'].get('deletionTimestamp')
                     and o['metadata'].get('labels', {}).get(fabric.NODE) == name and o['spec']['host']['name'] == name}
        if hosts.items() <= projected.items():
            if active() != generation:
                raise RuntimeError('Blip network generation changed during projection; retry')
            return
        time.sleep(3)
    raise RuntimeError('timed out waiting for Blip network projections; inspect controller/blip-fabric')


def health_controller(hosts):
    # Mortise already reads host leases and pools across cells. Pin the same
    # infrastructure UIDs as Blip and the per-slot AzureVM drain grants.
    watches = [dict(name='leases', apiVersion='coordination.tenon.io/v1alpha1', resource='keepalives',
                    scope='all', metadataOnly=True, selector='compute.tenon.io/node'),
               dict(name='hosts', apiVersion='compute.tenon.io/v1alpha1', resource='bliphosts', metadataOnly=True),
                dict(name='pools', apiVersion='compute.tenon.io/v1alpha1', resource='diskpools', metadataOnly=True),
                dict(name='guests', apiVersion='compute.tenon.io/v1alpha1', resource='virtualmachinepools', passive=True),
               dict(name='slots', apiVersion='azure.tenon.io/v1alpha1', resource='azurevms', passive=True)]
    script = (Path(__file__).with_name('controllers') / 'blip-health.lua').read_text()
    return dict(apiVersion='mortise.tenon.io/v1alpha1', kind='Controller',
                metadata=dict(name='azure-blip-health'),
                spec=dict(fleet=True, settings=dict(hosts=hosts), watches=watches, script=script))


def install_health(kube, hosts):
    controller = health_controller(hosts)
    admin._kubectl(kube, 'apply', '--validate=false', '-f', '-', stdin=json.dumps(controller))


def workload_controllers(shards=1):
    manifests = sandboxes.manifests(*sandboxes.HOST_CONTROLLERS, *sandboxes.FLEET_CONTROLLERS, sandboxes.REPLICAS)
    manifests.extend(sandboxes.schedulers(shards))
    return {m['metadata']['name']: m['spec'] for m in manifests if m['kind'] == 'Controller'}


def update_workload_scripts(k):
    # The shard layout and guest identity come from the original installation.
    # Preflight all contracts before replacing just the scripts, with UID and RV.
    scheduler = fabric.get(k, 'controller', 'blip-scheduler')
    fabric.require(scheduler, 'missing Controller/blip-scheduler')
    desired = workload_controllers(scheduler['spec']['settings']['count'])
    live = fabric.named(k, ['Controller/' + name for name in desired])
    changes = []
    for name, spec in desired.items():
        current = live.get(('Controller', name))
        fabric.require(current and not current['metadata'].get('deletionTimestamp'), f'missing Controller/{name}')
        old = current['spec']
        for watch in spec['watches']:
            watch.setdefault('scope', 'shard')
        settings = old.get('settings', {})
        if 'shard' in spec.get('settings', {}):
            for key in ('shard', 'count'):
                fabric.require(settings.get(key) == spec['settings'][key], f'changed partition on Controller/{name}')
        if 'settings' in spec:
            spec['settings'] = settings
        fabric.require(dict(old, script=spec['script']) == spec, f'incompatible Controller/{name}')
        if old['script'] != spec['script']:
            changes.append(dict(current, spec=spec))
    if changes:
        fabric.kubectl(k, 'replace', objects=changes)
