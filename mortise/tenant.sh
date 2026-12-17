#!/usr/bin/env bash
# Cross-cell tenant control plane, real signatures, RBAC and watches. Drive the
# Blip host reports by hand so this test needs neither KVM nor network devices.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=SCRIPTDIR/../tenon/scripts/lib.sh
source ../tenon/scripts/lib.sh
if [[ -z ${TENON_BIN:-} ]]; then
  cargo build -q --locked --manifest-path ../tenon/Cargo.toml --bin tenon
  TENON_BIN=${CARGO_TARGET_DIR:-../tenon/target}/debug/tenon
fi
if [[ -z ${MORTISE_BIN:-} ]]; then
  cargo build -q --locked --bin mortise
  MORTISE_BIN=${CARGO_TARGET_DIR:-target}/debug/mortise
fi
tmp=$(mktemp -d)
trap 'tenon_stop "${pid:-}"; rm -rf "$tmp"' EXIT
tenon_certs "$tmp"
port=$(tenon_ports 1)
addr=127.0.0.1:$port
tenon_leaf "$tmp" m1 /CN=mortise:m1/O=mortise ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
tenon_client_config "$tmp" "$addr" "$tmp/m1.toml" m1
echo 'fleet = true' >>"$tmp/m1.toml"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/issuer.key"
"$TENON_BIN" node --listen "$addr" --cells 3 --cores 2 --bookmark-interval 100ms --cert "$tmp/server.crt" \
  --key "$tmp/server.key" --client-ca "$tmp/ca.crt" --data "$tmp/data" \
  --workload-issuer https://issuer.example.org --workload-signing-key "$tmp/issuer.key" &
pid=$!
tenon_wait "$tmp" "$addr" "$pid"
PYTHONPATH=../blip/deploy:../tenon/scripts python3 -B - "$tmp" "$port" "$MORTISE_BIN" <<'PY'
from pathlib import Path
import hashlib, http.client, ssl, subprocess, sys, time
from sandboxes import CUSTOMER_TYPES, HOST_TYPES, manifests
from tenants import (api, connection, default_namespace, definition, disconnected, events, exchange,
                     registration, request, scope, tenants, trds, watch, widgets)

tmp, port, binary = sys.argv[1:]
admin = connection(Path(tmp), port)
default_namespace(admin)  # Mortise checkpoint streams
compute = '/apis/compute.tenon.io/v1alpha1/'
ns = compute + 'namespaces/default/'
controllers = '/apis/mortise.tenon.io/v1alpha1/controllers'
keep = '/apis/coordination.tenon.io/v1alpha1/keepalives'
definitions = {}
for obj in manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                     '../../mortise/deploy/rbac.yaml', 'trd.yaml', 'vm-pools.yaml', 'sandboxes.yaml'):
    if obj['kind'] == 'Controller':
        continue
    if obj['kind'] == 'TenonResourceDefinition':
        definitions[obj['spec']['names']['plural']] = obj
    request(admin, api + obj['kind'].lower() + 's', obj)

def tenant(name, cell, resources='', **metadata):
    obj = registration(name, cell=cell)
    obj['metadata'].update(metadata)
    uid = request(admin, tenants, obj)['metadata']['uid']
    default_namespace(admin, uid)
    for r in resources.split():
        request(admin, trds, definitions[r], h=scope(uid))
    return uid

def wait(fn):
    until = time.monotonic() + 20
    while not (value := fn()):
        assert worker.poll() is None and time.monotonic() < until, 'timed out waiting for reconciliation'
        time.sleep(.1)
    return value

host = tenant('blip-host-east', 1, HOST_TYPES, labels={'blip.tenon.io/infrastructure': 'true'})
origin = tenant('mortise-system', 0, CUSTOMER_TYPES,
                annotations={'blip.tenon.io/fabric': 'default/tenant/mortise-system'},
                labels={'mortise.tenon.io/execution': 'true'})
profile = {'image': 'mortise', 'class': 'small'}
request(admin, compute + 'sandboxnetworks', {'metadata': {'name': 'mortise-system'}, 'spec': dict(
    profile, egress='Isolated', tenantUID=origin, cidr='10.0.0.0/24', slices={host: '10.0.0.0/24'},
    source={'sizeGiB': 2, 'image': 'example.org/mortise@sha256:' + 'a'*64})})
manager, = manifests('../../mortise/deploy/replicas.yaml')
manager['spec']['settings'].update(origin=origin, **profile)
request(admin, controllers, manager)
worker = subprocess.Popen([binary, '--name', 'm1', '--heartbeat', '2s', '--config', tmp+'/m1.toml'])
try:
    target = tenant('widgets', 2)
    h = scope(target)
    wait(lambda: exchange(admin, controllers, h=h)[0] == 200)
    wait(lambda: exchange(admin, keep, h=h)[0] == 200)
    request(admin, trds, definition('widgets', 'Widget'), h=h)
    script = '''function reconcile(key)
      local w = get("widgets", key)
      if w and not w.status then patch("widgets", key, {status={done=true}}) end
    end'''
    spec = dict(script=script, watches=[dict(name='widgets', apiVersion='example.org/v1', resource='widgets')])
    body = {'metadata': {'name': 'copy'}, 'spec': spec}
    uid = request(admin, controllers, body, h=h)['metadata']['uid']
    def boxes():
        return request(admin, ns+'sandboxes', h=scope(origin))['items']
    box, = wait(boxes)
    m = box['metadata']
    assert m['labels']['mortise.tenon.io/guest'] == 'true'
    assert m['labels']['mortise.tenon.io/controller'] == uid and m['labels']['mortise.tenon.io/tenant'] == target
    sandbox = m['name']
    offer = dict(profile, name=sandbox, origin=origin, destination=host, pool='small', sandbox=m['uid'], attempt=1)
    claim = 'sb-' + hashlib.sha256(f"{origin}/{m['uid']}/1".encode()).hexdigest()[:48]
    def create(resource, name, spec, *, labels=None, annotations=None, status=None):
        meta = dict(name=name, labels=labels or {}, annotations=annotations or {})
        obj = dict(metadata=meta, spec=spec)
        if status:
            obj['status'] = status
        return request(admin, ns+resource, obj, h=scope(host))['metadata']['uid']

    request(admin, compute+'bliphosts', dict(metadata=dict(name='east'), status=dict(ready=True, session='s1')), h=scope(host))
    cid = create('virtualmachineclaims', claim, dict(pool='small', disks=[dict(name='root', snapshot='mortise')]),
                 annotations={'compute.tenon.io/sandbox-attempt': claim}, status=dict(phase='Ready', virtualMachine='vm'))
    create('sandboxattempts', claim, dict(phase='Offered', offer=offer, claimUID=cid))
    vm = create('virtualmachines', 'vm', dict(boot={}, resources=dict(cpus=1, memoryMiB=512)),
                labels={'compute.tenon.io/node': 'east', 'compute.tenon.io/claim': claim, 'compute.tenon.io/pool': 'small'},
                annotations={'compute.tenon.io/claim-uid': cid}, status=dict(phase='Running', session='s1'))
    request(admin, ns+'virtualmachineclaims/'+claim, {'metadata': {'annotations': {'compute.tenon.io/claim-vm-uid': vm}}},
            method='PATCH', h=scope(host))
    mint = ns+'virtualmachines/vm/token'
    proof = dict(uid=vm, audience='mortise-script')
    request(admin, mint, proof, status=401, h=scope(host))
    request(admin, ns+'sandboxplacements', dict(metadata=dict(name=sandbox), spec=dict(
        phase='Offered', offer=offer, readyClaimUID=cid)), h=scope(origin))
    request(admin, ns+'sandboxes/'+sandbox, dict(status=dict(phase='Ready')), method='PATCH', h=scope(origin))
    def bearer(audience):
        token = request(admin, mint, dict(proof, audience=audience), h=scope(host))['token']
        assert token.startswith('mr1.')
        return {'Authorization': 'Bearer '+token}

    script_id, runtime = bearer('mortise-script'), bearer('mortise-runtime')
    tls = ssl.create_default_context(cafile=tmp+'/ca.crt')
    guest = http.client.HTTPSConnection('127.0.0.1', int(port), context=tls, timeout=10)
    prefix = '/tenants/'+target
    request(guest, prefix+controllers+'/copy', h=runtime)
    group = 'mr-'+uid
    labels = {'mortise.tenon.io/controller': uid, 'mortise.tenon.io/guest': 'true',
              group+'.tenon.io/keepalive': 'shard'}
    lease = dict(metadata=dict(name=group+'.shard.42', labels=labels), spec=dict(holder=vm))
    request(guest, prefix+keep, lease, h=runtime)
    request(guest, prefix+keep+'/'+group+'.shard.42', method='DELETE', h=runtime, status=403)
    request(guest, prefix+widgets, h=script_id, status=403)
    request(guest, prefix+widgets, h=runtime, status=403)
    request(guest, '/tenants/'+host+widgets, h=script_id, status=401)
    request(guest, prefix+controllers+'/copy', h=script_id, status=403)
    request(admin, api+'tenonroles', dict(metadata=dict(name='read'), rules=[dict(
        apiGroups=['example.org'], resources=['widgets'], verbs=['get','list','watch','patch'])]), h=h)
    grant = dict(metadata=dict(name='read'), roleRef=dict(name='read'),
                 subjects=[dict(kind='User', name='controller:'+uid)])
    bindings = api+'tenonrolebindings'
    request(admin, bindings, grant, h=h)
    request(admin, widgets, dict(metadata=dict(name='w')), h=h)
    assert len(request(guest, prefix+widgets, h=script_id)['items']) == 1
    stream = watch(guest, script_id, prefix)
    assert len(list(events(stream))) == 1
    request(admin, bindings+'/read', method='DELETE', h=h)
    disconnected(stream)
    request(guest, prefix+widgets, h=script_id, status=403)
    request(admin, bindings, grant, h=h)
    stream = watch(guest, script_id, prefix)
    assert len(list(events(stream))) == 1
    # Even while the Controller and grant remain, withdrawing the live host
    # session must close the stream and stop both credentials.
    node = compute+'bliphosts/east'
    request(admin, node, dict(status=dict(ready=False)), method='PATCH', h=scope(host))
    disconnected(stream)
    request(guest, prefix+widgets, h=script_id, status=401)
    request(guest, prefix+controllers+'/copy', h=runtime, status=401)
    request(admin, node, dict(status=dict(ready=True)), method='PATCH', h=scope(host))
    stream = watch(guest, script_id, prefix)
    assert len(list(events(stream))) == 1
    request(admin, controllers+'/copy', method='DELETE', h=h)
    disconnected(stream)
    wait(lambda: not boxes())
    wait(lambda: not request(admin, keep, h=h)['items'])
    assert request(admin, controllers, body, h=h)['metadata']['uid'] != uid
    request(guest, prefix+widgets, h=script_id, status=401)
    wait(boxes)
    request(admin, tenants+'/widgets', method='DELETE')
    wait(lambda: not boxes())
    print('tenant Mortise: provisioning, identity, RBAC, revocation and cleanup passed')
finally:
    worker.terminate()
    worker.wait(timeout=15)
PY
