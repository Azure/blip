#!/usr/bin/env bash
# Live Mortise agent control without VMs. Requires Python 3 + PyYAML.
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
read -r port edge workers <<<"$(tenon_ports 3)"
addr=127.0.0.1:$port
tenon_certs "$tmp"
for ca in edge hosts; do tenon_certs "$tmp/$ca"; done
tenon_roots "$tmp/customer" 1
client='basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
tenon_leaf "$tmp/customer" user /CN=alice ca "$client"
tenon_leaf "$tmp/hosts" n1 /CN=n1 ca "$client"
tenon_leaf "$tmp" m1 /CN=mortise:m1/O=mortise ca "$client"
tenon_client_config "$tmp" "$addr" "$tmp/m1.toml" m1
echo 'fleet = true' >>"$tmp/m1.toml"
pin=$(openssl x509 -in "$tmp/hosts/n1.crt" -outform der | sha256sum | cut -d' ' -f1)
tls() { echo "{\"ca\":\"$tmp/$1/ca.crt\",\"cert\":\"$tmp/$1/$2.crt\",\"key\":\"$tmp/$1/$2.key\"}"; }
cat >"$tmp/tenon.json" <<EOF
{"tls":$(tls edge client),"routes":{
 "compute.tenon.io/v1alpha1/sandboxes/steer":{"address":"127.0.0.1:$edge","verbs":["create"]},
 "compute.tenon.io/v1alpha1/transcripts/events":{"address":"127.0.0.1:$edge","verbs":["get"]}}}
EOF
cat >"$tmp/mortise.json" <<EOF
{"listen":"127.0.0.1:$edge","tls":$(tls edge server),"workers":"127.0.0.1:$workers",
 "worker_tls":$(tls hosts server),"hosts":{"n1":{"pin":"$pin"}}}
EOF
"$TENON_BIN" node --listen "$addr" --cells 2 --cores 2 --bookmark-interval 100ms --cert "$tmp/server.crt" \
  --extensions "$tmp/tenon.json" --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/data" &
pid=$!
tenon_wait "$tmp" "$addr" "$pid"

PYTHONPATH=deploy:../tenon/scripts python3 -B - "$tmp" "$port" "$workers" "$MORTISE_BIN" <<'PY'
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json, subprocess, sys, time
from sandboxes import manifests
from tenants import connection, default_namespace, exchange, registration, request, scope, tenants, trds

tmp, port, workers, binary = sys.argv[1:]
tmp = Path(tmp)
admin = connection(tmp, port)
default_namespace(admin)  # Mortise checkpoint streams
api = '/apis/compute.tenon.io/v1alpha1/'
ns = api + 'namespaces/default/'
definitions = {}
for obj in manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                     '../../mortise/deploy/rbac.yaml', 'trd.yaml', 'sandboxes.yaml'):
    if obj['kind'] == 'TenonResourceDefinition':
        definitions[obj['spec']['names']['plural']] = obj
        request(admin, trds, obj)
    else:
        request(admin, '/apis/tenon.io/v1/' + obj['kind'].lower() + 's', obj)

def tenant(name, cell, *resources, **spec):
    uid = request(admin, tenants, registration(name, cell=cell, **spec))['metadata']['uid']
    default_namespace(admin, uid)
    for r in resources:
        request(admin, trds, definitions[r], h=scope(uid))
    return uid

origin = tenant('customer', 0, 'sandboxes', 'sandboxplacements', 'transcripts',
                clientCA=(tmp / 'customer/ca.crt').read_text())
host = tenant('n1', 1, 'sandboxattempts')
role, = manifests('sandbox-user.yaml')
request(admin, '/apis/tenon.io/v1/tenonroles', role, h=scope(origin))
request(admin, '/apis/tenon.io/v1/tenonrolebindings', {'metadata': {'name': 'users'},
        'roleRef': role['metadata'], 'subjects': [{'kind': 'User', 'name': 'mtls:alice'}]}, h=scope(origin))
profile = {'image': 'linux', 'class': 'small'}
node = dict(name='n1', uid=host, cell=1, ring='zone', address='10.254.0.1', endpoint='192.0.2.1:51820')
customer = dict(profile, uid=origin, pool='small', networks={'n1': '10.60.1.0/24'}, egress='MeshOnly')
isolated = dict(profile, uid='execution', pool='runtime', networks={'n1': '10.61.1.0/24'}, egress='Isolated')
root = request(admin, api + 'sandboxfabrics', {'metadata': {'name': 'default'},
               'spec': {'hosts': [node], 'tenants': [customer, isolated]}})
request(admin, api + 'sandboxdeployments', {'metadata': {'name': 'default'}, 'spec': {'pool': {}},
        'status': {'active': {'name': 'default', 'uid': root['metadata']['uid']}}})

# Seed the scheduler's offer on both sides. Only agent-control runs in this test.
def seed(name, spec=profile, sources=None, **control):
    meta = {'name': name, 'finalizers': ['compute.tenon.io/sandbox']}
    status = {'phase': 'Ready', 'address': '10.60.1.10', 'control': control}
    if sources:
        status['sources'] = sources
    sandbox = request(admin, ns + 'sandboxes', {'metadata': meta, 'spec': spec, 'status': status}, h=scope(origin))
    uid = sandbox['metadata']['uid']
    offer = dict(profile, name=name, origin=origin, destination=host, sandbox=uid, pool='small', attempt=1)
    spec = dict(phase='Offered', offer=offer)
    attempt = 'sb-' + sha256(f'{origin}/{uid}/1'.encode()).hexdigest()[:48]
    request(admin, ns + 'sandboxplacements', dict(metadata=meta, spec=spec), h=scope(origin))
    request(admin, ns + 'sandboxattempts', dict(metadata=dict(meta, name=attempt), spec=spec), h=scope(host))
    return uid, f'/tenants/{origin}{ns}sandboxes/{name}', f'/tenants/{origin}{ns}transcripts/{uid}'

uid, box, log = seed('one')
controller, = manifests('agent-control.yaml')
request(admin, '/apis/mortise.tenon.io/v1alpha1/controllers', controller)

user = connection(tmp, port, 'customer/user')
streams = '/apis/tenon.io/v1/namespaces/default/tenonstreams'

def post(conn, path, body, status=200):
    code, data = exchange(conn, path, body)
    assert code == status, (path, str(body)[:300], code, data[:300])
    if code == 200:
        return json.loads(data)

def guest(op, attempt=1, status=200, cert='n1', **args):
    name = box.rsplit('/', 1)[1]
    return post(connection(tmp / 'hosts', workers, cert), f'/guest/{origin}/{name}/{uid}',
                dict(attempt=attempt, input=dict(op=op, runner='vm', **args)), status)

def cleanup():
    request(user, log, method='DELETE')
    deadline = time.monotonic() + 10
    while exchange(user, log)[0] != 404:
        assert time.monotonic() < deadline, 'transcript cleanup stalled'
        time.sleep(.05)

worker = subprocess.Popen([binary, '--name', 'm1', '--heartbeat', '2s', '--config', tmp / 'm1.toml',
                           '--extensions', tmp / 'mortise.json'])
try:
    deadline = time.monotonic() + 15
    while True:
        try:
            assert guest('hello') == {'closing': False, 'session': None}
            break
        except ConnectionRefusedError:
            assert worker.poll() is None and time.monotonic() < deadline, 'Mortise did not start'
            time.sleep(.05)
    guest('hello', cert='client', status=403)  # Signed by the host CA, but not pinned.
    post(connection(tmp / 'hosts', workers, 'n1'), f'/guest/execution/one/{uid}',
         dict(attempt=1, input=dict(op='hello', runner='vm')), 404)
    guest('ready', attempt=2, session='s', status=409)
    assert guest('ready', session='s') == dict(active=None, cancel=None, answers=[])
    request(user, log, status=404)
    steer = box + '/steer'
    start = dict(uid=uid, revision=0, id='start', prompt='hello')
    post(user, steer, dict(start, uid='old'), 409)
    with ThreadPoolExecutor(1) as pool:
        poll = pool.submit(guest, 'poll', turn=None, cancelled=None)
        time.sleep(.1)
        receipt = post(user, steer, start)
        out = poll.result(timeout=3)
    assert receipt == dict(id='start', revision=1), receipt
    assert out['active'] == dict(turn=1, prompt='hello', reports=[], **receipt), out
    post(user, steer, dict(start, revision=1, prompt='changed'), 409)
    post(user, steer, dict(start, id='stale'), 409)
    assert exchange(user, log + '/events') == (200, b'')
    cursor = guest('cursor')
    ref = cursor['streamRef']
    status = request(user, log)['status']
    assert status['streamRef'] == ref and cursor['tail'] == 0
    path = streams + '/' + ref['name']
    backing = request(admin, path, h=scope(origin))
    assert backing['metadata']['uid'] == ref['uid']
    assert backing['spec'] == dict(managed=True, retention=dict(maxBytes=1 << 30, whenFull='Reject'), sealed=False)
    request(user, f'/tenants/{origin}{path}', status=403)
    # A tenant-wide grant permits reading the log but not manufacturing completions.
    role['rules'].append(dict(apiGroups=['tenon.io'], resources=['tenonstreams', 'tenonstreams/records'],
                              verbs=['get', 'create', 'patch', 'delete']))
    request(admin, '/apis/tenon.io/v1/tenonroles/' + role['metadata']['name'], {'rules': role['rules']},
            method='PATCH', h=scope(origin))
    owned = f'/tenants/{origin}{path}'
    request(user, owned + '/records?uid=' + ref['uid'])
    request(user, owned + '/records', dict(uid=ref['uid'], records=[{}]), status=403)
    request(user, owned, dict(spec=dict(sealed=True)), method='PATCH', status=403)
    request(user, owned, method='DELETE', status=403)
    request(user, f'/tenants/{origin}{streams}', dict(metadata=dict(name='copy'), spec=backing['spec']), status=403)
    line = json.dumps(dict(seq=2, type='text', text='x' * (600 << 10))) + '\n'
    guest('hello', extra=line, status=413)
    records = [dict(headers=dict(type='prompt', turn=1, dispatch=True), payload='{"seq":1,"type":"prompt"}\n'),
               dict(headers=dict(type='text', turn=1), payload=line)]
    batch = dict(uid=ref['uid'], expectedTail=0, records=records)
    guest('append', **dict(batch, uid='wrong'), status=409)
    assert guest('append', **batch) == dict(first=1, last=2)
    guest('append', **batch, status=409)
    assert guest('cursor')['headers'] == dict(type='text', turn=1, **receipt)
    guest('requests', requests=[dict(id='permission', options=[dict(optionId='yes')])])
    answer = dict(request='permission', option='yes')
    # The watch must wake an active turn before the five-second poll timeout.
    with ThreadPoolExecutor(1) as pool:
        poll = pool.submit(guest, 'poll', turn=1, cancelled=None)
        time.sleep(.1)
        assert post(user, steer, dict(uid=uid, revision=1, answer=answer))['revision'] == 2
        assert poll.result(timeout=3) == dict(answers=[answer], cancel=None)
    follower = connection(tmp, port, 'customer/user')
    follower.request('GET', log + '/events?after=1&follow=true')
    stream = follower.getresponse()
    assert stream.status == 200 and stream.getheader('Content-Type') == 'application/x-ndjson'
    assert stream.readline() == line.encode()
    tail = '{"seq":3,"type":"complete"}\n'
    headers = dict(type='complete', turn=1, stopReason='end_turn', result='done', truncated=False)
    guest('append', uid=ref['uid'], expectedTail=2, records=[dict(headers=headers, payload=tail)])
    # Crash after committing the boundary but before finish. Even a fresh ACP
    # session sees the active turn and original receipt on the same runner.
    assert guest('ready', session='fresh')['active'] == out['active']
    assert guest('hello')['session'] == 'fresh'
    recovered = guest('cursor')
    assert recovered['tail'] == 3 and recovered['headers'] == dict(headers, **receipt)
    guest('finish', turn=1, text=recovered['headers']['result'])
    assert post(user, steer, start) == receipt
    control = request(user, box)['status']['control']
    assert control['revision'] == 2 and control['result'] == 'done' and not control.get('pending'), control
    request(user, box, method='DELETE')
    guest('close')
    assert stream.read() == tail.encode()
    assert request(user, log)['status']['phase'] == 'Closed'
    assert request(admin, path, h=scope(origin))['spec']['sealed']
    assert exchange(user, log + '/events') == (200, (records[0]['payload'] + line + tail).encode())
    cleanup()
    request(admin, path, h=scope(origin), status=404)

    # Exercise a storage 413 without filling a GiB or relying on a host fail RPC.
    uid, box, log = seed('overflow')
    guest('ready', session='s')
    post(user, box + '/steer', dict(start, uid=uid))
    guest('poll', turn=None)
    ref = guest('cursor')['streamRef']
    guest('append', uid=ref['uid'], expectedTail=0, records=records[:1])
    big = dict(headers=dict(type='text', turn=1, padding='x' * 16384), payload=line)
    guest('append', uid=ref['uid'], expectedTail=1, records=[big], status=413)
    assert request(user, box)['status']['control']['failure'] == 'TranscriptFull'
    assert request(user, log)['status']['phase'] == 'Interrupted'
    assert exchange(user, log + '/events?follow=true') == (200, records[0]['payload'].encode())
    cleanup()

    # A replacement, even with copied labels, cannot become our stream.
    uid, box, log = seed('replaced')
    guest('ready', session='s')
    post(user, box + '/steer', dict(start, uid=uid))
    guest('poll', turn=None)
    ref = guest('cursor')['streamRef']
    path = streams + '/' + ref['name']
    old = request(admin, path, h=scope(origin))
    request(admin, path, method='DELETE', h=scope(origin))
    request(admin, streams, dict(metadata=dict(name=ref['name'], labels=old['metadata']['labels']),
                                  spec=old['spec']), h=scope(origin))
    guest('cursor', status=410)
    assert exchange(user, log + '/events')[0] == 410
    cleanup()
    assert not request(admin, path, h=scope(origin))['spec']['sealed']
    assert request(user, box)['status']['control']['failure'] == 'TranscriptDeleted'

    pins = dict(root='root-uid', work='work-uid', ref='ref-uid')
    parent = {'class': 'small', 'snapshot': 'root-v1', 'save': 'root-v2', 'disks': [
        dict(name='work', snapshot='work-v1', save='work-v2'), dict(name='ref', snapshot='ref', mode='ReadOnly'),
        dict(name='empty', sizeGiB=2, save='new')]}
    uid, box, log = seed('parent', parent, pins)
    guest('ready', session='parent-session')
    child = guest('spawn', key='job', prompt='inspect')
    obj = request(user, box.rsplit('/', 1)[0] + '/' + child['name'])
    assert obj['status']['sources'] == pins and obj['status']['parent']['uid'] == uid, obj
    assert 'session' not in obj['status']['control'] and obj['status']['control']['pending'] == 'inspect'
    assert obj['spec'] == {'class': 'small', 'snapshot': 'root-v1', 'disks': [
        dict(name='work', snapshot='work-v1', mode='CopyOnWrite'), dict(name='ref', snapshot='ref', mode='ReadOnly'),
        dict(name='empty', sizeGiB=2, mode='CopyOnWrite')]}, obj
    print('ok: guest poll, receipts, permission, stream fencing, recovery, cleanup and child disks')
finally:
    worker.kill()
    worker.wait()
PY
