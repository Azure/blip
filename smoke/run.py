#!/usr/bin/env python3
"""Exercise Joinery on a dedicated Azure test deployment. See README.md for prerequisites."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from uuid import UUID, uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / 'blip/deploy'))
from fabric import COMPUTE, HOST_PREFIX, INFRA, get, kubectl, listing, named, require, resource

REPLICAS = 4
WARM_SLOTS = 100
WARM_CONTROLLER = 'smoke.joinery.io/warm-controller'
BURST = 'smoke.joinery.io/burst'
BATCH = 10


def wait(description, check, seconds=600):
    print(description, flush=True)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(2)
    raise TimeoutError(description)


def patch(k, kind, *names, fields):
    kubectl(k, 'patch', kind, *names, '--type=merge', '-p', json.dumps(fields))


def ready_controller(tenant):
    status = get(tenant, 'controllers', 'build').get('status', {})
    require(status.get('phase') != 'Error', str(status))
    return status.get('readyReplicas', 0) >= REPLICAS


def install(admin, tenant, user, proxy):
    group = 'smoke.joinery.io'
    trd = resource('TenonResourceDefinition', 'runs.' + group, spec=dict(
        group=group, scope='Namespaced', names=dict(plural='runs', singular='run', kind='Run', listKind='RunList'),
        versions=[dict(name='v1', served=True, storage=True)]))
    kubectl(admin, 'create', objects=[trd, resource('TenonRole', 'builder', rules=[
        dict(apiGroups=['mortise.tenon.io'], resources=['controllers'], verbs=['get', 'create']),
        dict(apiGroups=[group], resources=['runs'], verbs=['get', 'list', 'create', 'patch'])]),
        resource('TenonRoleBinding', 'builder', roleRef=dict(name='builder'),
                 subjects=[dict(kind='User', name=user)])])
    if proxy:
        service = get(tenant, 'apiservices', 'v1.tenon.io')
        kubectl(tenant, 'create', objects=[dict(apiVersion=service['apiVersion'], kind='APIService',
            metadata=dict(name='v1.' + group), spec=dict(service['spec'], group=group))])
        kubectl(tenant, 'wait', 'apiservice/v1.' + group, '--for=condition=Available', '--timeout=2m')
    watches = [dict(name='runs', resource='runs', apiVersion=group + '/v1', namespace='default'),
               dict(name='boxes', resource='sandboxes', apiVersion=COMPUTE, namespace='default'),
               dict(name='logs', resource='transcripts', apiVersion=COMPUTE, passive=True),
               dict(name='streams', resource='tenonstreams', apiVersion='tenon.io/v1', passive=True)]
    controller = dict(apiVersion='mortise.tenon.io/v1alpha1', kind='Controller', metadata=dict(name='build'),
                      spec=dict(minReplicas=REPLICAS, watches=watches, script=(HERE / 'workflow.lua').read_text()))
    uid = json.loads(kubectl(tenant, 'create', '-o', 'json', objects=[controller]))['metadata']['uid']
    rules = [dict(apiGroups=[group], resources=['runs'], verbs=['get', 'list', 'watch', 'patch']),
             dict(apiGroups=['compute.tenon.io'], resources=['sandboxes'],
                  verbs=['get', 'list', 'watch', 'create', 'delete']),
             dict(apiGroups=['compute.tenon.io'], resources=['sandboxes/steer'], verbs=['create']),
             dict(apiGroups=['compute.tenon.io'], resources=['transcripts'], verbs=['get']),
             dict(apiGroups=['tenon.io'], resources=['tenonstreams', 'tenonstreams/records'], verbs=['get'])]
    kubectl(admin, 'create', objects=[
        resource('TenonRole', 'build', rules=rules),
        resource('TenonRoleBinding', 'build', roleRef=dict(name='build'),
                 subjects=[dict(kind='User', name='controller:' + uid)])])
    wait('Waiting for the tenant controller', lambda: ready_controller(tenant))
    return uid


def run(name, **spec):
    return dict(apiVersion='smoke.joinery.io/v1', kind='Run', metadata=dict(name=name),
                spec=dict(sandbox={'class': 'standard', **spec}, turns=1))


def status(job):
    state = job.get('status', {})
    if 'error' in state:
        raise ValueError(f"{job['metadata']['name']}: {state}")
    return state


def publish(k, version, reuse=False):
    root, repo = f'tools-{version}', f'repo-{version}'
    if version == 1:
        init = (HERE / 'build.sh').read_text().replace('@AGENT@', (HERE / 'agent.py').read_text())
        spec = dict(image='seed', disks=[dict(name='work', sizeGiB=2, save=repo)])
    elif version == 2:
        init = '''set -eu
echo v2 >/version
apt-get install -y --no-install-recommends make
systemctl start work.mount
cd /work
sed -i s/v1/v2/ main.c
python3 -c 'import random; open("data", "r+b").write(random.Random(2).randbytes(65536))'
git -c user.name=Smoke -c user.email=smoke@example.org commit -qam update
sync'''
        spec = dict(snapshot='tools-1', disks=[dict(name='work', snapshot='repo-1', save=repo, mode='CopyOnWrite')])
    else:
        init = f'echo v{version} >/version && sync'
        spec = dict(snapshot=f'tools-{version-1}')
    name = f'publish-{version}'
    job = run(name, init=init, save=root, **spec)
    if not reuse:
        kubectl(k, 'create', objects=[job])

    def finished():
        existing = get(k, 'runs', name)
        require(existing and existing['spec'] == job['spec'], f'{name}: expected the same smoke build')
        return status(existing).get('finished')

    wait(f'Checking generation {version} build', finished, 1200)
    keys = [root, repo] if version <= 2 else [root]

    def ready():
        snapshots = named(k, ['snapshots/' + key for key in keys])
        result = []
        for key in keys:
            snapshot = snapshots.get(('Snapshot', key), {})
            state = snapshot.get('status', {})
            require(state.get('phase') != 'Failed' and not snapshot.get('metadata', {}).get('deletionTimestamp'),
                    f'{key}: {state}')
            if state.get('phase') != 'Ready':
                return
            result.append(snapshot)
        return result

    return wait(f'Waiting for generation {version} replicas', ready, 1200)


class Burst:
    def __init__(self, version, count):
        self.version = version
        self.repo = min(version, 2)
        self.id = uuid4().hex
        self.names = [f'agent-{version}-{self.id}-{i}' for i in range(count)]

    def batches(self, submit):
        # Amortize kubectl discovery and login without serializing the burst.
        chunks = (self.names[i:i + BATCH] for i in range(0, len(self.names), BATCH))
        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(submit, chunks))

    def launch(self, k):
        def submit(names):
            disk = dict(name='work', mode='CopyOnWrite', snapshot=f'repo-{self.repo}')
            jobs = [run(name, snapshot=f'tools-{self.version}', disks=[disk]) for name in names]
            for job in jobs:
                job['metadata']['labels'] = {BURST: self.id}
            kubectl(k, 'create', objects=jobs)

        print(f'Launching {len(self.names)} agents: {BURST}={self.id}', flush=True)
        self.batches(submit)
        return self.completed(k, 1)

    def completed(self, k, turn):
        def ready():
            live = listing(k, 'runs', '-l', f'{BURST}={self.id}')
            states = {name: status(live[name]) for name in self.names if name in live}
            if len(states) == len(self.names) and all(s.get('completed') == turn for s in states.values()):
                return states

        states = wait(f'Waiting for {len(self.names)} agents to finish turn {turn}', ready)
        for name, state in states.items():
            require(state['result'] == f'{name}:v{self.version}:v{self.repo}' and state['cursor'] > 0, f'{name}: {state}')
            require(state['receipt']['revision'] == turn, f'{name}: unexpected steering revision')
        require(len({s['stream'] for s in states.values()}) == len(self.names), 'agents shared a transcript')
        return states

    def recover(self, k, first):
        self.batches(lambda names: patch(k, 'runs', *names, fields={'spec': {'turns': 2}}))
        for name, s in self.completed(k, 2).items():
            old = first[name]
            require(s['uid'] == old['uid'] and s['stream'] == old['stream'] and s['cursor'] > old['cursor'],
                    f'{name}: lost progress')


def check_boot(states):
    missed = []
    for stage, limit in [('allocated', 50), ('userspace', 500), ('acp', 1000)]:
        samples = [s.get(stage) for s in states.values()]
        if not samples or any(type(ms) not in (int, float) or not math.isfinite(ms) or ms < 0 for ms in samples):
            missed.append(f'{stage}: missing or invalid boot time')
            continue
        samples.sort()
        ms = {p: samples[math.ceil(len(samples) * p / 100) - 1] for p in [50, 95, 99]}
        print(f'{stage} ms: {ms}', flush=True)
        if ms[95] > limit:
            missed.append(f'{stage}: {ms} outside p95 budget of {limit} ms')
    return missed


def private_snapshot(delegated, uid, public):
    name = 'save-' + sha256((uid + '/' + public['metadata']['uid']).encode()).hexdigest()[:48]
    s = public['status']
    disk = get(delegated(s['origin']), 'snapshots', name)
    require(disk['metadata']['uid'] == s['backingUID'], f'{name}: wrong backing disk')
    layout = disk['status']['striping']
    nodes = {slot['node'] for slot in layout['slots']}
    require(layout['phase'] == 'Ready' and len(nodes) == len(layout['slots']) >= 3, str(layout))
    return disk


def prewarm(delegated, hosts, disks):
    # Read just the pool and its two parents in one kubectl call per host.
    names = [disk['metadata']['name'] for disk in disks]
    keys = ['virtualmachinepools/builders', *('snapshots/' + name for name in names)]
    annotation = 'compute.tenon.io/prewarm'

    def slots(node):
        k = delegated(hosts[node])
        rows = named(k, keys)
        pool = rows.get(('VirtualMachinePool', 'builders'), {}).get('status', {})
        if not pool.get('healthy'):
            return 0  # Spare slots have no running host.
        pending = []
        warm = True
        for name in names:
            disk = rows.get(('Snapshot', name), {})
            if disk and disk['metadata'].get('annotations', {}).get(annotation) != 'true':
                pending.append(name)
            entry = disk.get('status', {}).get('hosts', {}).get(node, {})
            if entry.get('phase') != 'Ready' or entry.get('copied') != 100 or entry.get('reading'):
                warm = False
        if pending:
            patch(k, 'snapshots', *pending, fields={'metadata': {'annotations': {annotation: 'true'}}})
        if warm:
            return pool.get('parked', 0)

    def ready():
        capacity = list(workers.map(slots, hosts))
        return None not in capacity and sum(capacity) >= WARM_SLOTS

    with ThreadPoolExecutor(max_workers=8) as workers:
        wait(f'Warming local CoW parents and waiting for {WARM_SLOTS} parked VMs', ready, 1200)


def restart(execution, tenant, controller):
    selector = 'mortise.tenon.io/controller=' + controller

    def replicas():
        return {b['metadata']['uid'] for b in listing(execution, 'sandboxes', '-l', selector).values()
                if b.get('status', {}).get('phase') == 'Ready' and not b['metadata'].get('deletionTimestamp')}

    old = replicas()
    require(len(old) >= REPLICAS, 'missing controller VMs')
    kubectl(execution, 'delete', 'sandboxes', '-l', selector, '--wait=false')
    wait('Replacing controller VMs', lambda: len(replicas() - old) >= REPLICAS and ready_controller(tenant))


def lose_host(args, admin, delegated, execution, hosts, disk, k):
    # Don't confuse the loss of a controller guest with a storage failure.
    occupied = {o['spec']['offer']['destination'] for o in listing(execution, 'sandboxplacements').values()}
    node = next(s['node'] for s in disk['status']['striping']['slots'] if hosts[s['node']] not in occupied)
    machine = get(admin, 'azurevms', node)['status']['machine']
    scope = ['-g', args.resource_group, '-n', machine]
    tag = subprocess.check_output(['az', 'vm', 'show', *scope, '--query', 'tags."tenon-deploy"', '-o', 'tsv'],
                                  text=True, timeout=60)
    require(tag.strip() == args.vault, f'{machine} is not part of this deployment')

    def offline():
        return not get(delegated(hosts[node]), 'bliphosts', node).get('status', {}).get('ready')

    try:
        subprocess.run(['az', 'vm', 'stop', *scope, '--skip-shutdown'], check=True, timeout=600)
        wait(f'Waiting for {node} to go offline', offline)
        agents = Burst(3, 1)
        agents.launch(k)
        require(offline(), 'host returned before the mirror read')
        kubectl(k, 'delete', 'sandboxes', *agents.names, '--wait=false')
    finally:
        subprocess.run(['az', 'vm', 'start', *scope], check=True, timeout=600)
    wait(f'Waiting for {node} to rejoin', lambda: not offline())


def ready_pools(admin, target):
    rows = listing(admin, 'componentpools')
    for name, count in target.items():
        status = rows[name].get('status', {})
        require(status.get('phase') != 'Failed', f'{name}: {status}')
        if status.get('phase') != 'Ready' or status.get('updatedReplicas') != count:
            return False
    return True


def scale(admin, observer):
    obj = get(observer, 'tenonnamespaces', 'default')
    uid = obj['metadata']['uid']

    def converged():
        # Make a real request to a different tenant during each pool transition.
        other = get(observer, 'tenonnamespaces', 'default')
        require(other['metadata']['uid'] == uid, 'observer lost its namespace')
        return ready_pools(admin, target)

    pools = listing(admin, 'componentpools')
    initial = {n: pools[n]['spec']['replicas'] for n in ('tenon', 'mortise', 'blip')}
    for delta in (1, 0):
        target = {name: count + delta for name, count in initial.items()}
        for name, count in target.items():
            patch(admin, 'componentpools', name, fields={'spec': {'replicas': count}})
        wait(f'Scaling pools to {target}', converged, 1800)


def scenario(args, admin, delegated, tenant, uid, controller, refresh, reuse):
    hosts = {n[len(HOST_PREFIX):]: o['metadata']['uid']
             for n, o in listing(admin, 'tenontenants', '-l', INFRA + '=true').items() if n.startswith(HOST_PREFIX)}

    def published(version):
        snapshots = publish(tenant, version, reuse=reuse and version == 1)
        refresh()
        return [private_snapshot(delegated, uid, s) for s in snapshots]

    root, repo = published(1)
    if args.warm_burst_only and not reuse:
        patch(admin, 'tenontenants', 'builders', fields={'metadata': {'annotations': {WARM_CONTROLLER: controller}}})
    prewarm(delegated, hosts, [root, repo])
    agents = Burst(1, WARM_SLOTS)
    try:
        first = agents.launch(tenant)
        missed = check_boot(first)
    finally:
        if args.warm_burst_only:
            # Stop any pending Runs before removing their boxes, even on partial submission.
            refresh()
            kubectl(delegated(uid), 'delete', 'runs', '-l', f'{BURST}={agents.id}', '--ignore-not-found', '--wait=false')
            kubectl(tenant, 'delete', 'sandboxes', *agents.names, '--ignore-not-found', '--wait=false')
    if args.warm_burst_only:
        require(not missed, '; '.join(missed))
        return

    execution = delegated(get(admin, 'tenontenants', 'mortise-system')['metadata']['uid'])
    new_root, new_repo = published(2)
    for before, after in ((root, new_root), (repo, new_repo)):
        st = after['status']
        require(st['striping'].get('parentUID') == before['metadata']['uid'], 'wrong CoW parent')
        transfers = [h['transfer'] for h in st['hosts'].values() if 'transfer' in h]
        copied = sum(t['replicatedBlocks'] for t in transfers)
        reused = sum(t['reusedBlocks'] for t in transfers)
        print(f"{after['metadata']['name']}: {copied} remote, {reused} reused (64 KiB blocks)")
        require(copied and reused and any(t['mixedBlocks'] for t in transfers), 'no verified incremental copy')
    latest = Burst(2, 2)
    latest.launch(tenant)
    restart(execution, tenant, controller)
    agents.recover(tenant, first)
    kubectl(tenant, 'delete', 'sandboxes', *agents.names, *latest.names, '--wait=false')
    third, = published(3)
    lose_host(args, admin, delegated, execution, hosts, third, tenant)
    for version in range(4, 18):
        published(version)
    wait('Reclaiming generation one', lambda: not named(tenant, ['snapshots/tools-1']) and all(
        not named(delegated(host), ['snapshots/' + root['metadata']['name']]) for host in hosts.values()))
    last = Burst(17, 1)
    last.launch(tenant)
    kubectl(tenant, 'delete', 'sandboxes', *last.names, '--wait=false')
    refresh(force=True)
    observer = resource('TenonTenant', 'observer', spec={})
    observer_uid = json.loads(kubectl(admin, 'create', '-o', 'json', objects=[observer]))['metadata']['uid']
    other = delegated(observer_uid)
    kubectl(other, 'create', objects=[resource('TenonNamespace', 'default')])
    scale(admin, other)
    require(not missed, '; '.join(missed))


def builders(args, admin, config, azure):
    current = get(admin, 'tenontenants', 'builders')
    if current:
        meta = current['metadata']
        controller = meta.get('annotations', {}).get(WARM_CONTROLLER)
        require(args.warm_burst_only and controller, 'expected a fresh deployment or a previous --warm-burst-only setup')
        return meta['uid'], controller

    image = subprocess.check_output(['az', 'keyvault', 'secret', 'show', '--vault-name', args.vault,
                                     '--name', 'tenon-base', '--query', 'value', '-o', 'tsv'], text=True, timeout=60).strip()
    subprocess.run([sys.executable, ROOT / 'blip/deploy/sandboxes.py', '--kubeconfig', config,
                    'enable', 'builders', '--cidr', '10.60.0.0/16', '--image', image, '--internet'],
                   check=True, timeout=600)
    patch(admin, 'tenontenants', 'builders', fields={'spec': {'throughput': {'requestsPerSecond': 20000, 'burst': 4000}}})
    enroll = ['--directory', args.directory, '--client-id', args.client_id] if args.directory else []
    azure('tenant', 'add', 'builders', *enroll, *(['--kubeconfig', args.proxy] if args.proxy else []))
    return get(admin, 'tenontenants', 'builders')['metadata']['uid'], None


def client(config, *options):
    # Bound the entire kubectl process (including exec login and multi-object commands).
    return ['timeout', '-k', '10s', '180s', 'kubectl', '--kubeconfig', config, '--request-timeout=150s', *options]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault', required=True)
    parser.add_argument('-g', '--resource-group', help='required for full validation (storage host stop/start)')
    parser.add_argument('--warm-burst-only', action='store_true',
                        help='run the 100-agent warm p95 check and keep the setup for another burst')
    parser.add_argument('--directory', type=UUID)
    parser.add_argument('--client-id', type=UUID)
    parser.add_argument('--user', type=UUID)
    parser.add_argument('--proxy', help='use Kubernetes aggregation with this kubeconfig')
    args = parser.parse_args()
    if not args.warm_burst_only and not args.resource_group:
        parser.error('full validation requires --resource-group')
    entra = args.directory and args.client_id and args.user
    if not entra and (not args.proxy or any([args.directory, args.client_id, args.user])):
        parser.error('provide --directory, --client-id and --user, or --proxy')

    def azure(*command):
        return subprocess.check_output([sys.executable, ROOT / 'deploy/azure/tenon-azure', *map(str, command),
                                        '--vault', args.vault], text=True, timeout=300).strip()

    config = azure('kubeconfig')
    # tenon-azure writes one cluster as JSON. Avoid another kubectl config process.
    cluster, = json.loads(Path(config).read_text())['clusters']
    server = cluster['cluster']['server'].rstrip('/')
    require(re.fullmatch(r'https://[^/?#]+', server), 'expected platform https://HOST[:PORT] kubeconfig')
    admin = client(config)

    def delegated(uid):
        return client(config, '--server', f'{server}/tenants/{uid}', '-n', 'default')

    def refresh(force=False):
        # Operator credentials last an hour. kubectl reopens the file on each call.
        if force or time.time() - Path(config).stat().st_mtime > 20 * 60:
            azure('kubeconfig')

    pools = listing(admin, 'componentpools')
    target = {name: pools[name]['spec']['replicas'] for name in ('tenon', 'mortise', 'blip')}
    wait('Waiting for all pools to be ready', lambda: ready_pools(admin, target), 1800)
    refresh()
    uid, previous = builders(args, admin, config, azure)
    with tempfile.NamedTemporaryFile('w') as login:
        if entra:
            login.write(azure('tenant', 'grant', 'builders', '--directory', args.directory, '--user', args.user))
            login.flush()
            if args.proxy:
                kubectl(client(login.name), 'get', 'tenonnamespaces', 'default')
        else:
            print('SKIP: Entra user grant and login (aggregation only)', flush=True)
        tenant = client(args.proxy or login.name, '-n', 'default')
        if args.proxy:
            user = 'k8s:' + json.loads(kubectl(tenant, 'auth', 'whoami', '-o', 'json'))['status']['userInfo']['username']
        else:
            user = f'oidc:entra-{args.directory}:{args.user}'
        kubectl(tenant, 'get', 'tenonnamespaces', 'default')
        if previous:
            obj = get(tenant, 'controllers', 'build')
            require(obj and obj['metadata']['uid'] == previous and obj['spec']['script'] == (HERE / 'workflow.lua').read_text(),
                    'expected the same smoke controller')
            wait('Waiting for the tenant controller', lambda: ready_controller(tenant))
            controller = previous
        else:
            controller = install(delegated(uid), tenant, user, args.proxy)
        scenario(args, admin, delegated, tenant, uid, controller, refresh, reuse=bool(previous))
    print('Warm burst passed' if args.warm_burst_only else 'Joinery smoke test passed')


if __name__ == '__main__':
    main()
