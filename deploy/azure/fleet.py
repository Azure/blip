"""Workstation-side setup for an Azure Blip fleet and the Mortise guest pool."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from admin import REPO
from azurevm import node
from azurevm.node import SLOT_LIMIT
from blip.deploy import fabric, sandboxes
from deployment_config import flag


BLIP = REPO / 'blip/deploy'


def configure(settings, node_size):
    """Consume the pool settings and reserve one extra Blip slot for upgrades."""
    pools = {}
    blip = int(settings.pop('blip_replicas', 0))
    capacity = int(settings.pop('blip_capacity', blip))
    storage = int(settings.pop('blip_storage', 40))
    if blip and blip < 3:
        raise ValueError('striped images require at least three active Blip hosts')
    if not blip <= capacity < SLOT_LIMIT or (not blip and capacity):
        raise ValueError('BLIP_CAPACITY must cover the initial Blip pool and be at most 999')
    for role, replicas, size, limit in [
            ('tenon', int(settings.pop('tenon_replicas', 3)), node_size, 996),
            ('mortise', int(settings.pop('mortise_replicas', 3)), settings.pop('mortise_size', 'Standard_D4ds_v6'), 64),
            ('blip', blip, settings.pop('blip_size', 'Standard_D8ds_v6'), capacity)]:
        minimum = 0 if role == 'blip' else 3
        if not minimum <= replicas <= limit:
            raise ValueError(f'{role.upper()}_REPLICAS must be in {minimum}..{limit}')
        spec = dict(replicas=replicas, size=size, osDisk=node.LOCAL, zones=['1', '2', '3'])
        observe = flag(settings, role + '_observe_only')
        if observe or any(role + suffix in settings for suffix in ('_min_replicas', '_max_replicas', '_target_utilization')):
            low = int(settings.pop(role + '_min_replicas', 0))
            high = int(settings.pop(role + '_max_replicas', 0))
            target = float(settings.pop(role + '_target_utilization', 0.70))
            if not 3 <= low <= replicas <= high <= limit:
                raise ValueError(f'{role}: expected 3 <= min replicas <= initial replicas <= max replicas <= {limit}')
            if not 0.1 <= target <= 0.95:
                raise ValueError(f'{role.upper()}_TARGET_UTILIZATION must be in 0.1..0.95')
            spec['autoscaling'] = dict(minReplicas=low, maxReplicas=high, observeOnly=observe, targetUtilization=target)
        if replicas:
            node.local_size(size, storage if role == 'blip' else 0)
            pools[role] = spec
    if not blip:
        return dict(pools=pools)
    capacity += 1
    tag = settings.pop('mortise_image', None)
    base = settings.pop('base_image', None)
    if tag and not re.fullmatch(r'(?!local/)[a-z0-9][a-z0-9.:-]*/[a-z0-9_./-]+:[a-zA-Z0-9_][a-zA-Z0-9_.-]*', tag):
        raise ValueError('MORTISE_IMAGE must be REGISTRY/REPO:TAG')
    if base and not re.fullmatch(r'[a-z0-9][a-zA-Z0-9._:/-]*', base):
        raise ValueError('BASE_IMAGE must be a local Docker tag')
    shards = int(settings.pop('scheduler_shards', 1))
    cpus = int(settings.pop('guest_cpus', 1))
    memory = int(settings.pop('guest_memory_mib', 512))
    parked = int(settings.pop('parked_per_host', 1))
    if not 1 <= shards <= 64 or not node.valid_storage(storage) or min(cpus, memory, parked) <= 0:
        raise ValueError('expected 1..64 scheduler shards, 8..4063 GiB storage and positive guest sizes/counts')
    cidr = ipaddress.IPv4Network(settings.pop('mortise_cidr', '10.70.0.0/16'))
    if (not any(cidr.subnet_of(ipaddress.ip_network(n)) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
            or any(cidr.overlaps(ipaddress.ip_network(n)) for n in ('10.42.0.0/20', '10.255.0.0/22'))
            or cidr.num_addresses >> (capacity - 1).bit_length() < parked + 3):
        raise ValueError('MORTISE_CIDR must fit all guests and be private and disjoint from host networks')
    cmdline = settings.pop('guest_cmdline', 'console=ttyS0 quiet blip.root=root rootfstype=ext4 rw panic=0')
    hypervisor = settings.pop('blip_hypervisor', 'kvm')
    if hypervisor not in ('kvm', 'mshv'):
        raise ValueError('BLIP_HYPERVISOR must be kvm or mshv')
    guest = dict(tag=tag, cidr=str(cidr), shards=shards, parked=parked, cmdline=cmdline, hypervisor=hypervisor,
                 resources=dict(cpus=cpus, memoryMiB=memory))
    if base:
        guest['base'] = base
    return dict(pools=pools, capacity=capacity, storage_gib=storage, guest=guest,
                udev=(BLIP / '59-blip.rules').read_text())


def assets(local, tag, hypervisor='kvm'):
    paths = {'kernel': local / 'kernel/vmlinuz', 'initramfs': local / 'guest.cpio',
             'cloud-hypervisor': local / 'cloud-hypervisor'}
    if hypervisor == 'mshv':
        paths.update({'cloud-hypervisor': local / 'cloud-hypervisor-mshv',
                      'mshv-kernel': local / 'mshv/kernel.tgz', 'pdata_tools': local / 'mshv/pdata_tools'})
    crane = shutil.which('crane')
    if crane:
        paths['crane'] = Path(crane).resolve()
    elif tag:
        raise ValueError('MORTISE_IMAGE requires crane on PATH')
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


def grant_drain(k, hosts):
    if not hosts:
        return
    # Delegation checks the registration UID, not its name or labels. Never
    # give the Azure executor an unqualified `use` grant (customer tenants).
    fabric.require(len(set(hosts.values())) == len(hosts), 'duplicate Azure Blip host UID')
    subjects = [dict(kind='User', name='azurevm:executor')]
    tenants = dict(apiGroups=['tenon.io'], resources=['tenontenants'])
    grants = []
    for name, uid in hosts.items():
        fabric.require(node.slot_id(name)[0] == 'blip' and uid, 'expected an Azure Blip slot')
        key = 'azure-drain-' + name
        local = dict(apiGroups=['compute.tenon.io'], resourceNames=[name],
                     labelSelector={'matchLabels': {fabric.NODE: name}})
        rules = [dict(tenants, verbs=['get'], resourceNames=[fabric.HOST_PREFIX + name]),
                 dict(tenants, verbs=['use'], resourceNames=[uid]),
                 dict(local, resources=['blipnodenetworks'], verbs=['get']),
                 dict(local, resources=['bliphosts'], verbs=['get', 'patch']),
                 dict(local, resources=['diskpools'], verbs=['get', 'create', 'delete'])]
        grants.append(fabric.resource('TenonRole', key, rules=rules))
        grants.append(fabric.resource('TenonRoleBinding', key, roleRef={'name': key}, subjects=subjects))

    # Spread small fleets over all four workers. kubectl throttles named
    # reads beyond ten per resource; each host needs a role and a binding.
    batch = 2 * min(10, (len(hosts) + 3) // 4)

    def grant(start):
        controller = fabric.get(k, 'tenonrolebindings', 'azurevm-controller')
        fabric.require(controller and controller['roleRef']['name'] == 'azurevm-controller'
                       and controller['subjects'] == subjects, 'unexpected Azure controller binding')
        fabric.ensure(k, grants[start:start + batch])

    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(grant, range(0, len(grants), batch)))


def install(k, delegated, config):
    guest = config['guest']
    boot = {name: dict(url=f'file://{node.BOOT_DIR}/{name}', sha256=config['assets'][name + '_sha'])
            for name in ('kernel', 'initramfs')}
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

    # Pin both the grants and the isolated allocation to this deployment's slots.
    hosts = sandboxes.add_hosts(k, delegated, slots, defs=defs)
    grant_drain(k, hosts)
    with redirect_stdout(sys.stderr):
        sandboxes.enable(k, delegated, 'mortise-system', isolated=True, cell=0, cidr=guest['cidr'],
                         snapshot='runtime', image=config['execution_image'], hosts=hosts, defs=defs)
    # Blip pins its projection on startup. Finish activation before the VM pool is published.
    wait_for_network(k, hosts)
    install_health(k, hosts)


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


def install_health(k, hosts):
    fabric.kubectl(k, 'apply', objects=[health_controller(hosts)])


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
