#!/usr/bin/env bash
# Cross-cell Mortise scheduler recovery without VMs. Requires Python 3 + PyYAML.
set -euo pipefail
cd "$(dirname "$0")/.."
source ../tenon/scripts/lib.sh
if [[ -z ${TENON_BIN:-} ]]; then
  cargo build -q --locked --manifest-path ../tenon/Cargo.toml --bin tenon
  TENON_BIN=${CARGO_TARGET_DIR:-../tenon/target}/debug/tenon
fi
if [[ -z ${MORTISE_BIN:-} ]]; then
  cargo build -q --locked --manifest-path ../mortise/Cargo.toml --bin mortise
  MORTISE_BIN=${CARGO_TARGET_DIR:-../mortise/target}/debug/mortise
fi

pid=''
tmp=$(mktemp -d)
trap 'if [[ -n $pid ]]; then tenon_stop "$pid"; fi; rm -rf "$tmp"' EXIT
tenon_certs "$tmp"
port=$(tenon_ports 1)
addr=127.0.0.1:$port
tenon_leaf "$tmp" m1 /CN=mortise:m1/O=mortise ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
tenon_client_config "$tmp" "$addr" "$tmp/m1.toml" m1
echo 'fleet = true' >>"$tmp/m1.toml"
"$TENON_BIN" node --listen "$addr" --cells 3 --cores 2 --bookmark-interval 100ms --cert "$tmp/server.crt" \
  --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/data" &
pid=$!
tenon_wait "$tmp" "$addr" "$pid"

PYTHONPATH=deploy:../tenon/scripts python3 -B - "$tmp" "$port" "$MORTISE_BIN" <<'PY'
from contextlib import contextmanager
from pathlib import Path
import json, os, subprocess, sys, time
from urllib.request import urlopen
from sandboxes import CUSTOMER_TYPES, HOST_TYPES, manifests
from tenants import connection, events, namespaces, registration, request, scope, tenants, transactions, trds

tmp, port, binary = sys.argv[1:]
admin = connection(Path(tmp), port)
request(admin, namespaces, {'metadata': {'name': 'default'}})  # fleet checkpoints
api = '/apis/compute.tenon.io/v1alpha1/'
ns = api + 'namespaces/default/'
definitions = {}
controllers = '/apis/mortise.tenon.io/v1alpha1/controllers'
# Publish the normal managed types, but drive pool inventory and claim status by hand.
# Installing vm-pools itself would race the fixture for those writes.
pool_types = [o for o in manifests('vm-pools.yaml') if o['kind'] == 'TenonResourceDefinition']
for obj in pool_types + manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                                  '../../mortise/deploy/rbac.yaml', 'trd.yaml', 'sandboxes.yaml'):
    if obj['kind'] == 'TenonResourceDefinition':
        definitions[obj['spec']['names']['plural']] = obj
        request(admin, trds, obj)
    else:
        request(admin, '/apis/tenon.io/v1/' + obj['kind'].lower() + 's', obj)

# Two Mortise members would share a single Controller's leases. Give two
# independent Controllers the same work instead, including on cold replay.
scheduler, = manifests('scheduler.yaml')
request(admin, controllers, scheduler)
request(admin, controllers, dict(scheduler, metadata={'name': 'blip-scheduler-race'}))

def tenant(name, cell, *resources):
    uid = request(admin, tenants, registration(name, cell=cell))['metadata']['uid']
    request(admin, namespaces, {'metadata': {'name': 'default'}}, h=scope(uid))
    for r in resources:
        request(admin, trds, definitions[r], h=scope(uid))
    return uid

origin = tenant('customer', 0, *CUSTOMER_TYPES.split())
profile = {'image': 'linux', 'class': 'small'}
customer = dict(profile, uid=origin, pool='small', networks={}, egress='MeshOnly')
hosts = []
for i, name in enumerate(('east', 'west'), 1):
    uid = tenant(name, i, *HOST_TYPES.split())
    hosts.append(dict(name=name, uid=uid, cell=i, ring='zone', address=f'10.254.0.{i}',
                      endpoint=f'192.0.2.{i}:51820'))
    customer['networks'][name] = cidr = f'10.60.{i}.0/24'
    request(admin, ns + 'virtualmachinepools', {'metadata': {'name': 'small'}, 'spec': {
        'network': {'cidr': cidr}, 'resources': {}, 'boot': {}, 'sandboxImage': 'linux',
        'sandboxTenantUID': origin, 'sandboxClass': 'small'}}, h=scope(uid))
part = request(admin, api + 'sandboxfabrics', {'metadata': {'name': 'default-1'},
               'spec': {'hosts': [], 'tenants': [customer]}})
root = request(admin, api + 'sandboxfabrics', {'metadata': {'name': 'default'},
        'spec': {'hosts': hosts, 'tenants': [],
                  'parts': [{'name': 'default-1', 'uid': part['metadata']['uid']}]}})
request(admin, api + 'sandboxdeployments', {'metadata': {'name': 'default'}, 'spec': {'pool': {}},
        'status': {'active': {'name': 'default', 'uid': root['metadata']['uid']}}})
east, west = [h['uid'] for h in hosts]
box = {'metadata': {'name': 'one'}, 'spec': dict(profile, init='exit 7')}

def call(uid, resource, body=None, method=None):
    return request(admin, ns + resource, body, method=method, h=scope(uid))

def limit_east(objects):
    request(admin, tenants + '/east', {'spec': {'limits': {'objects': objects}}}, method='PATCH')

def pool_rv(dest):
    return call(dest, 'virtualmachinepools/small')['metadata']['resourceVersion']

def duplicate_open(dest, name):
    # Reconstruct the create packet without Tenon's assigned metadata or the later UID pin.
    local = dict(apiVersion='compute.tenon.io/v1alpha1', namespace='default')
    reads = [dict(local, resource='virtualmachinepools', name='small', resourceVersion=pool_rv(dest))]
    writes = []
    for resource in ('sandboxattempts', 'virtualmachineclaims'):
        obj = call(dest, resource + '/' + name)
        obj['metadata'] = {k: v for k, v in obj['metadata'].items()
                           if k in ('name', 'namespace', 'annotations', 'finalizers')}
        obj['spec'].pop('claimUID', None)
        item = dict(local, resource=resource, name=name)
        reads.append(dict(item, resourceVersion='0'))
        writes.append(dict(item, verb='create', object=obj))
    return dict(reads=reads, writes=writes)

def prefer(uid):
    # The stale publisher would win on capacity, including on a cold relist.
    for dest in (east, west):
        status = dict(healthy=True, backlog=0, localImages=['linux'], parked=10 if dest == uid else 1000,
                      heartbeat=int(time.time()) if dest == uid else 1)
        pool = call(dest, 'virtualmachinepools/small', {'status': status}, 'PATCH')
        assert pool['status']['heartbeat'] == status['heartbeat'], pool

# Observe even short-lived duplicate claims between polls. Drain each watch through
# its own cell's final list revision after both controllers stop.
streams = {}
for dest in (east, west):
    c = connection(Path(tmp), port)
    c.request('GET', ns + 'virtualmachineclaims?watch=true&allowWatchBookmarks=true&timeoutSeconds=90',
              headers=scope(dest))
    streams[dest] = c.getresponse()
    assert streams[dest].status == 200 and not list(events(streams[dest]))

metrics = os.environ.get('HANDOFF_METRICS_PORT')

@contextmanager
def racing(instrument=False):
    env = dict(os.environ, BLIP_METRICS_PORT=metrics) if instrument and metrics else None
    worker = subprocess.Popen([binary, '--name', 'm1', '--heartbeat', '2s', '--config', tmp + '/m1.toml'], env=env)
    try:
        yield
        assert worker.poll() is None, 'Mortise exited'
    finally:
        worker.kill()
        worker.wait()

def wait(phase, dest=None):
    deadline = time.monotonic() + 15
    while True:
        boxes = call(origin, 'sandboxes')['items']
        claims = [(d, c['metadata']) for d in (east, west)
                  for c in call(d, 'virtualmachineclaims')['items']]
        assert len(claims) <= 1, claims
        current = boxes[0].get('status', {}).get('phase') if boxes else 'Gone'
        if current == phase and (claims or dest is None):
            assert not boxes or boxes[0]['metadata']['finalizers'], boxes
            if dest is None:
                assert not claims, claims
                return
            (host, claim), = claims
            assert host == dest, claims
            if phase != 'Closing' or claim.get('deletionTimestamp'):
                return claim
        assert time.monotonic() < deadline, (phase, boxes, claims)
        time.sleep(.05)

# Deny creates at the chosen destination to stop precisely between offer and claim.
prefer(east)
limit_east(0)
with racing():
    old = call(origin, 'sandboxes', box)
    wait('Offered')

# Cold workers must finish the recorded offer even though only west is fresh.
prefer(west)
limit_east(None)
with racing():
    first = wait('Offered', east)
    delayed = duplicate_open(east, first['name'])
    path = 'virtualmachineclaims/' + first['name']
    existing = first.get('finalizers', [])
    call(east, path, {'metadata': {'finalizers': existing + ['test.io/hold']}}, 'PATCH')
    call(origin, 'sandboxes/one', method='DELETE')
    assert wait('Closing', east)['uid'] == first['uid']
    assert pool_rv(east) == delayed['reads'][0]['resourceVersion']
    request(admin, ns + 'sandboxes', box, h=scope(origin), status=409)
    call(east, path, {'metadata': {'finalizers': existing}}, 'PATCH')
    wait('Gone')
    assert not call(east, 'sandboxattempts')['items']

    new = call(origin, 'sandboxes', box)
    assert new['metadata']['uid'] != old['metadata']['uid']
    second = wait('Offered', west)
    assert second['name'] != first['name']
    # Both names are absent again. Only the pool version can reject this packet.
    for _ in range(2):
        conflict = request(admin, transactions, delayed, h=scope(east), status=409)
        assert 'reads[0] changed' in conflict['message'], conflict

# A rejected offer needs a private close fence, but the customer is still
# waiting for capacity. Block release to observe both states simultaneously.
prefer(east)
path = 'virtualmachineclaims/' + second['name']
existing = second.get('finalizers', [])
call(west, path, {'metadata': {'finalizers': existing + ['test.io/hold']},
                  'status': {'phase': 'Failed'}}, 'PATCH')
with racing():
    assert wait('Pending', west)['uid'] == second['uid']
    assert call(origin, 'sandboxes/one')['status']['reason'] == 'RetryingPlacement'
    assert call(origin, 'sandboxplacements/one')['spec']['phase'] == 'Closing'
    call(west, path, {'metadata': {'finalizers': existing}}, 'PATCH')
    third = wait('Offered', east)
    assert not call(west, 'sandboxattempts')['items']

# The destination finished while both workers were down. Recover the same claim.
address = '10.60.1.10'
path = 'virtualmachineclaims/' + third['name']
call(east, path, {'status': {
     'phase': 'Ready', 'address': address, 'node': 'east', 'virtualMachine': 'vm',
     'userspace': True, 'init': {'exitCode': 7}}}, 'PATCH')
with racing():
    assert wait('Ready', east)['uid'] == third['uid']
    assert call(east, path)['spec']['init'] == 'exit 7'
    assert call(origin, 'sandboxes/one')['status'] == {
        'phase': 'Ready', 'address': address, 'userspace': True, 'init': {'exitCode': 7}}
    assert call(origin, 'sandboxplacements/one')['spec']['readyClaimUID'] == third['uid']
    call(east, path, {'status': {'phase': 'Failed', 'message': 'private storage detail'}}, 'PATCH')
    assert wait('Failed', east)['uid'] == third['uid']
    loss = call(origin, 'sandboxes/one')['status']
    assert loss['reason'] == 'PlacementLost' and 'address' not in loss and 'private' not in loss['message'], loss

# A recovered destination and new capacity cannot replace a once-Ready Sandbox.
call(east, path, {'status': {'phase': 'Ready'}}, 'PATCH')
prefer(east)
with racing(instrument=True):
    assert wait('Failed', east)['uid'] == third['uid']
    assert call(origin, 'sandboxes/one')['status'] == loss
    call(origin, 'sandboxes/one', method='DELETE')
    wait('Gone')
    assert not call(east, 'sandboxattempts')['items']

    if metrics:
        def observed(sample):
            deadline = time.monotonic() + 10
            while True:
                with urlopen('http://127.0.0.1:' + metrics + '/metrics') as r:
                    text = r.read().decode()
                if sample in text.splitlines():
                    return
                assert time.monotonic() < deadline, (sample, text)
                time.sleep(.1)
        observed('blip_scheduler_parked{shard="0"} 10')
        observed('blip_sandbox_requests_total{} 0')  # no starts from cold replay
        time.sleep(2)  # scrape the baseline

    # A pre-Ready failure can release attached disks. Simulate the pool
    # saving both before removing the claim. Neither backing may be reused.
    call(origin, 'sandboxes', dict(box, spec=dict(profile, save='saved',
         disks=[dict(name='work', sizeGiB=2, save='repo-v1')])))
    captured = wait('Offered', east)
    path = 'virtualmachineclaims/' + captured['name']
    root_disk, work_disk = call(east, path)['spec']['disks']
    assert work_disk['sizeGiB'] == 2 and work_disk['save'] != root_disk['save']
    def capture(disk):
        volume = captured['name'] + '-' + disk['name']
        st = dict(origin='east', hosts={'east': {'phase': 'Ready'}}, sizeGiB=2,
                  volumeSource=dict(node='east', uid=volume))
        meta = dict(name=disk['save'], annotations={'compute.tenon.io/volume-uid': volume})
        return call(east, 'snapshots', dict(metadata=meta, spec=dict(volume=volume), status=st))['metadata']['uid']
    boot, repo = capture(root_disk), capture(work_disk)
    prefer(west)
    call(east, path, {'status': {'phase': 'Failed'}}, 'PATCH')
    wait('Failed')
    assert call(origin, 'sandboxes/one')['status']['reason'] == 'SavePending'
    assert call(origin, 'snapshots/saved')['status']['phase'] == 'Pending'
    call(origin, 'sandboxes/one', method='DELETE')
    wait('Gone')
    for name, uid, serial in [('saved', boot, 'root'), ('repo-v1', repo, 'work')]:
        assert call(origin, 'snapshots/' + name)['status'] == dict(phase='Ready', origin=east, sizeGiB=2,
                                                                  disk=serial, backingUID=uid)
    # The original site is only a locality hint. Restore both inputs on west.
    call(origin, 'sandboxes', dict(box, spec={'class': 'small', 'snapshot': 'saved',
         'disks': [dict(name='work', snapshot='repo-v1')]}))
    restored = wait('Offered', west)
    assert call(west, 'virtualmachineclaims/' + restored['name'])['spec']['disks'] == [
        dict(name=d['name'], snapshot=d['save']) for d in (root_disk, work_disk)]
    if metrics:
        call(west, 'virtualmachineclaims/' + restored['name'], {'status': dict(
            phase='Ready', address='10.60.2.10', node='west', virtualMachine='vm', userspace=True)}, 'PATCH')
        wait('Ready', west)
        call(origin, 'sandboxes/one', {'status': {'control': {'ready': True}}}, 'PATCH')
        observed('blip_sandbox_startup_duration_seconds_count{stage="acp"} 1')
        observed('blip_sandbox_startup_duration_seconds_count{stage="userspace"} 1')
        observed('blip_sandbox_startup_duration_seconds_count{stage="allocation"} 2')
        time.sleep(2)
        call(origin, 'sandboxes/one', {'status': {'control': None}}, 'PATCH')
    call(origin, 'sandboxes/one', method='DELETE')
    wait('Gone')
    for name, disk in [('saved', root_disk), ('repo-v1', work_disk)]:
        call(origin, 'snapshots/' + name, method='DELETE')
        call(east, 'snapshots/' + disk['save'], method='DELETE')
    prefer(east)

    # Crash with another offer outstanding. Even a never-seen claim needs a fence.
    limit_east(0)
    call(origin, 'sandboxes', box)
    wait('Offered')
call(origin, 'sandboxes/one', method='DELETE')
limit_east(None)
# Resume the durable state after a lost retirement reply. The bit is already set
# and there is no attempt; a replay still needs a real conditional write.
assert not call(east, 'sandboxattempts')['items']
call(origin, 'sandboxplacements/one', {'spec': {'phase': 'Closing'}}, 'PATCH')
call(east, 'virtualmachinepools/small', {'metadata': {'annotations': {
    'compute.tenon.io/sandbox-fence': '1'}}}, 'PATCH')
before = pool_rv(east)
with racing():
    wait('Gone')
    assert pool_rv(east) != before and not call(east, 'sandboxattempts')['items']

    limit_east(0)
    call(origin, 'sandboxes', box)
    wait('Offered')

# No attempt was opened. Retire the private pool as the platform so the
# destination namespace can disappear entirely. The origin namespace waits
# for the scheduler to remove its private placement.
call(east, 'virtualmachinepools/small', method='DELETE')
for uid in (east, origin):
    request(admin, namespaces + '/default', h=scope(uid), method='DELETE')
deadline = time.monotonic() + 15
while (call(east, 'virtualmachinepools')['items'] or
       not call(origin, 'sandboxes/one')['metadata'].get('deletionTimestamp')):
    assert time.monotonic() < deadline, 'namespace cleanup stalled'
    time.sleep(.05)
with racing():
    wait('Gone')
    assert not call(origin, 'sandboxplacements')['items']
    assert not call(east, 'sandboxattempts')['items']

for dest, claims in ((east, [first, third, captured]), (west, [second, restored])):
    through = int(call(dest, 'virtualmachineclaims')['metadata']['resourceVersion'])
    history = []
    for line in streams[dest]:
        event = json.loads(line)
        meta = event['object']['metadata']
        if event['type'] == 'BOOKMARK':
            if int(meta['resourceVersion']) >= through:
                break
        elif event['type'] != 'MODIFIED':
            history.append((event['type'], meta['uid']))
    else:
        raise AssertionError('claim watch expired')
    assert history == [(kind, c['uid']) for c in claims for kind in ('ADDED', 'DELETED')], history
print('ok: duplicate schedulers, offer recovery, fenced replay, name reuse and namespace cleanup')
PY
