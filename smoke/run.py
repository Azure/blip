#!/usr/bin/env python3
"""Exercise Joinery on a new Azure deployment. See README.md for prerequisites."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / 'blip/deploy'))
from fabric import COMPUTE, HOST_PREFIX, get, kubectl, listing, platform, require, resource

REPLICAS = 4


def wait(description, check, seconds=600):
    print(description, flush=True)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(2)
    raise TimeoutError(description)


def patch(k, kind, name, fields):
    kubectl(k, 'patch', kind, name, '--type=merge', '-p', json.dumps(fields))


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


def runs(k, names, field, value):
    live = listing(k, 'runs')
    result = {}
    for name in names:
        s = live[name].get('status', {})
        require('error' not in s, f'{name}: {s}')
        if s.get(field) == value:
            result[name] = s
    if len(result) == len(names):
        return result


def publish(k, version):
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
    kubectl(k, 'create', objects=[run(name, init=init, save=root, **spec)])
    wait(f'Building generation {version}', lambda: runs(k, [name], 'finished', True), 1200)

    def ready():
        snapshots = listing(k, 'snapshots')
        result = []
        for key in ([root, repo] if version <= 2 else [root]):
            status = snapshots.get(key, {}).get('status', {})
            require(status.get('phase') != 'Failed', f'{key}: {status}')
            if status.get('phase') != 'Ready':
                return
            result.append(snapshots[key])
        return result

    return wait(f'Waiting for generation {version} replicas', ready, 1200)


def launch(k, version, count):
    names = [f'agent-{version}-{i}' for i in range(count)]
    jobs = [run(n, snapshot=f'tools-{version}', disks=[dict(name='work', mode='CopyOnWrite',
                                                           snapshot=f'repo-{min(version, 2)}')]) for n in names]
    with ThreadPoolExecutor(20) as pool:
        list(pool.map(lambda job: kubectl(k, 'create', objects=[job]), jobs))
    return names


def completed(k, names, turn, version):
    states = wait(f'Waiting for {len(names)} agents to finish turn {turn}', lambda: runs(k, names, 'completed', turn))
    repo = min(version, 2)
    for name, state in states.items():
        require(state['result'] == f'{name}:v{version}:v{repo}' and state['cursor'] > 0, f'{name}: {state}')
        require(state['receipt']['revision'] == turn, f'{name}: unexpected steering revision')
    require(len({s['stream'] for s in states.values()}) == len(names), 'agents shared a transcript')
    return states


def check_boot(states):
    missed = []
    for stage, limit in [('allocated', 50), ('userspace', 500), ('acp', 1000)]:
        samples = sorted(s[stage] for s in states.values())
        ms = {p: samples[math.ceil(len(samples) * p / 100) - 1] for p in [50, 95, 99]}
        print(f'{stage} ms: {ms}')
        if samples[0] < 0 or ms[95] > limit:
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
    # Warm the two shared disks once per host, before starting the timer.
    targets = []
    for node, uid in hosts.items():
        k = delegated(uid)
        pool = get(k, 'virtualmachinepools', 'builders')
        if not (pool or {}).get('status', {}).get('healthy'):
            continue  # Spare slots have no running host.
        for disk in disks:
            name = disk['metadata']['name']
            patch(k, 'snapshots', name, {'metadata': {'annotations': {'compute.tenon.io/prewarm': 'true'}}})
            targets.append((k, name, node))

    def ready():
        for k, name, node in targets:
            entry = get(k, 'snapshots', name)['status']['hosts'][node]
            if entry.get('phase') != 'Ready' or entry.get('copied') != 100 or entry.get('reading'):
                return False
        return True

    wait('Warming local CoW parents', ready, 1200)


def restart(execution, tenant, controller):
    selector = 'mortise.tenon.io/controller=' + controller

    def replicas():
        return {b['metadata']['uid'] for b in listing(execution, 'sandboxes', '-l', selector).values()
                if b.get('status', {}).get('phase') == 'Ready' and not b['metadata'].get('deletionTimestamp')}

    old = replicas()
    require(len(old) >= REPLICAS, 'missing controller VMs')
    kubectl(execution, 'delete', 'sandboxes', '-l', selector, '--wait=false')
    wait('Replacing controller VMs', lambda: len(replicas() - old) >= REPLICAS and ready_controller(tenant))


def recover(k, first):
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda n: patch(k, 'runs', n, {'spec': {'turns': 2}}), first))
    for name, s in completed(k, first, 2, 1).items():
        old = first[name]
        require(s['uid'] == old['uid'] and s['stream'] == old['stream'] and s['cursor'] > old['cursor'],
                f'{name}: lost progress')


def lose_host(args, admin, delegated, execution, hosts, disk, k):
    # Don't confuse the loss of a controller guest with a storage failure.
    occupied = {o['spec']['offer']['destination'] for o in listing(execution, 'sandboxplacements').values()}
    node = next(s['node'] for s in disk['status']['striping']['slots'] if hosts[s['node']] not in occupied)
    machine = get(admin, 'azurevms', node)['status']['machine']
    scope = ['-g', args.resource_group, '-n', machine]
    tag = subprocess.check_output(['az', 'vm', 'show', *scope, '--query', 'tags."tenon-deploy"', '-o', 'tsv'], text=True)
    require(tag.strip() == args.vault, f'{machine} is not part of this deployment')

    def offline():
        return not get(delegated(hosts[node]), 'bliphosts', node).get('status', {}).get('ready')

    try:
        subprocess.run(['az', 'vm', 'stop', *scope, '--skip-shutdown'], check=True)
        wait(f'Waiting for {node} to go offline', offline)
        names = launch(k, 3, 1)
        completed(k, names, 1, 3)
        require(offline(), 'host returned before the mirror read')
        kubectl(k, 'delete', 'sandboxes', *names, '--wait=false')
    finally:
        subprocess.run(['az', 'vm', 'start', *scope], check=True)
    wait(f'Waiting for {node} to rejoin', lambda: not offline())


def ready_pools(admin, target):
    rows = listing(admin, 'azurevmpools')
    for name, count in target.items():
        status = rows[name].get('status', {})
        require(status.get('phase') != 'Failed', f'{name}: {status}')
        if status.get('phase') != 'Ready' or status.get('updatedReplicas') != count:
            return False
    return True


def scale(admin, observer, stage_clients):
    obj = get(observer, 'tenonnamespaces', 'default')
    uid = obj['metadata']['uid']

    def converged():
        # Make a real request to a different tenant during each pool transition.
        other = get(observer, 'tenonnamespaces', 'default')
        require(other['metadata']['uid'] == uid, 'observer lost its namespace')
        return ready_pools(admin, target)

    initial = {n: get(admin, 'azurevmpools', n)['spec']['replicas'] for n in ['tenon', 'mortise', 'blip']}
    for delta in (1, 0):
        target = {name: count + delta for name, count in initial.items()}
        for name, count in target.items():
            patch(admin, 'azurevmpools', name, {'spec': {'replicas': count}})
        if delta:
            stage_clients()
        wait(f'Scaling pools to {target}', converged, 1800)


def scenario(args, config, tenant, user, azure):
    admin, delegated = platform(config)
    tenants = {name: o['metadata']['uid'] for name, o in listing(admin, 'tenontenants').items()}
    hosts = {n[len(HOST_PREFIX):]: v for n, v in tenants.items() if n.startswith(HOST_PREFIX)}
    uid = tenants['builders']
    execution = delegated(tenants['mortise-system'])
    controller = install(delegated(uid), tenant, user, args.proxy)

    def published(version):
        snapshots = publish(tenant, version)
        # Operator credentials last an hour. kubectl reopens the file on each call.
        if time.time() - Path(config).stat().st_mtime > 20 * 60:
            azure('kubeconfig')
        return [private_snapshot(delegated, uid, s) for s in snapshots]

    root, repo = published(1)
    prewarm(delegated, hosts, [root, repo])

    def warm():
        capacity = 0
        for host in hosts.values():
            pool = get(delegated(host), 'virtualmachinepools', 'builders')
            status = (pool or {}).get('status', {})
            if status.get('healthy'):
                capacity += status.get('parked', 0)
        return capacity >= 100

    wait('Waiting for 100 warm slots', warm, 1200)
    names = launch(tenant, 1, 100)
    first = completed(tenant, names, 1, 1)
    missed = check_boot(first)
    new_root, new_repo = published(2)
    for before, after in ((root, new_root), (repo, new_repo)):
        st = after['status']
        require(st['striping'].get('parentUID') == before['metadata']['uid'], 'wrong CoW parent')
        transfers = [h['transfer'] for h in st['hosts'].values() if 'transfer' in h]
        copied = sum(t['replicatedBlocks'] for t in transfers)
        reused = sum(t['reusedBlocks'] for t in transfers)
        print(f"{after['metadata']['name']}: {copied} remote, {reused} reused (64 KiB blocks)")
        require(copied and reused and any(t['mixedBlocks'] for t in transfers), 'no verified incremental copy')
    latest = launch(tenant, 2, 2)
    completed(tenant, latest, 1, 2)
    restart(execution, tenant, controller)
    recover(tenant, first)
    kubectl(tenant, 'delete', 'sandboxes', *names, *latest, '--wait=false')
    third, = published(3)
    lose_host(args, admin, delegated, execution, hosts, third, tenant)
    for version in range(4, 18):
        published(version)
    wait('Reclaiming generation one', lambda: 'tools-1' not in listing(tenant, 'snapshots') and all(
        root['metadata']['name'] not in listing(delegated(host), 'snapshots') for host in hosts.values()))
    names = launch(tenant, 17, 1)
    completed(tenant, names, 1, 17)
    kubectl(tenant, 'delete', 'sandboxes', *names, '--wait=false')
    azure('kubeconfig')
    scale(admin, delegated(tenants['observer']), lambda: azure('refresh', '-g', args.resource_group))
    require(not missed, '; '.join(missed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault', required=True)
    parser.add_argument('-g', '--resource-group', required=True)
    parser.add_argument('--directory', type=UUID)
    parser.add_argument('--client-id', type=UUID)
    parser.add_argument('--user', type=UUID)
    parser.add_argument('--proxy', help='use Kubernetes aggregation with this kubeconfig')
    parser.add_argument('--existing', action='store_true', help='use an already bootstrapped, empty installation')
    parser.add_argument('up', nargs=argparse.REMAINDER, help='-- followed by tenon-azure up flags')
    args = parser.parse_args()
    entra = args.directory and args.client_id and args.user
    if not entra and (not args.proxy or any([args.directory, args.client_id, args.user])):
        parser.error('provide --directory, --client-id and --user, or --proxy')
    if not args.existing and args.up[:1] != ['--']:
        parser.error('supply tenon-azure up flags after --')

    def azure(*command):
        return subprocess.check_output([sys.executable, ROOT / 'deploy/azure/tenon-azure', *map(str, command),
                                        '--vault', args.vault], text=True).strip()

    config = azure('kubeconfig') if args.existing else azure('up', '-g', args.resource_group, *args.up[1:])
    admin, delegated = platform(config)
    pools = listing(admin, 'azurevmpools')
    target = {name: pools[name]['spec']['replicas'] for name in ('tenon', 'mortise', 'blip')}
    wait('Bringing all hosts online before image import', lambda: ready_pools(admin, target), 1800)

    image = subprocess.check_output(['az', 'keyvault', 'secret', 'show', '--vault-name', args.vault,
                                     '--name', 'tenon-base', '--query', 'value', '-o', 'tsv'], text=True).strip()
    subprocess.run([sys.executable, ROOT / 'blip/deploy/sandboxes.py', '--kubeconfig', config,
                    'enable', 'builders', '--cidr', '10.60.0.0/16', '--image', image, '--internet'], check=True)
    patch(admin, 'tenontenants', 'builders', {'spec': {'throughput': {'requestsPerSecond': 20000, 'burst': 4000}}})
    enroll = ['--directory', args.directory, '--client-id', args.client_id] if entra else []
    observer = resource('TenonTenant', 'observer', spec={})
    uid = json.loads(kubectl(admin, 'create', '-o', 'json', objects=[observer]))['metadata']['uid']
    azure('tenant', 'add', 'builders', *enroll, *(['--kubeconfig', args.proxy] if args.proxy else []))
    kubectl(delegated(uid), 'create', objects=[resource('TenonNamespace', 'default')])
    with tempfile.NamedTemporaryFile('w') as login:
        if entra:
            login.write(azure('tenant', 'grant', 'builders', '--directory', args.directory, '--user', args.user))
            login.flush()
            kubectl(['kubectl', '--kubeconfig', login.name], 'get', 'tenonnamespaces', 'default')
        else:
            print('SKIP: Entra user grant and login (aggregation only)', flush=True)
        tenant = ['kubectl', '--kubeconfig', args.proxy or login.name, '-n', 'default']
        if args.proxy:
            user = 'k8s:' + json.loads(kubectl(tenant, 'auth', 'whoami', '-o', 'json'))['status']['userInfo']['username']
        else:
            user = f'oidc:entra-{args.directory}:{args.user}'
        kubectl(tenant, 'get', 'tenonnamespaces')
        scenario(args, config, tenant, user, azure)
    print('Joinery smoke test passed')


if __name__ == '__main__':
    main()
