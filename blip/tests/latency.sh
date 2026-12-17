#!/usr/bin/env bash
# SHARDS=2 blip/tests/latency.sh — Sandbox POST to first claim, without VM binding.
# WORKERS=8 SHARDS=2 keeps the same total workers as one default scheduler.
# TENANTS=128 SHARDS=32 exercises 128 tenants with 32 burst submissions each.
# RESTORE=1 launches from two shared Snapshots per tenant, like the warm agent burst.
# Add VERIFY_PARTITIONS=1 with SHARDS>1 to check live and replayed aggregate watches.
# Requires release binaries, Python 3 and PyYAML. Set TMPDIR=/dev/shm to factor out disk latency.
set -euo pipefail
cd "$(dirname "$0")/.."
source ../tenon/scripts/lib.sh
TENON_BIN=${TENON_BIN:-${CARGO_TARGET_DIR:-../tenon/target}/release/tenon}
MORTISE_BIN=${MORTISE_BIN:-${CARGO_TARGET_DIR:-../mortise/target}/release/mortise}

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

PYTHONPATH=deploy:../tenon/scripts python3 -B - "$tmp" "$port" "$MORTISE_BIN" "${SHARDS:-1}" <<'PY'
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from queue import Queue
from threading import Thread
import json, math, os, subprocess, sys, time
from sandboxes import CUSTOMER_TYPES, HOST_TYPES, manifests, schedulers
from tenants import connection, events, namespaces, registration, request, scope, tenants, trds

tmp, port, binary, shards = sys.argv[1:]
tmp, shards = Path(tmp), int(shards)
assert 1 <= shards <= 64, 'SHARDS must be in 1..64'
origins = int(os.environ.get('TENANTS', 4))
assert 2 <= origins <= 256, 'TENANTS must be in 2..256'
controllers = list(schedulers(shards))
workers = int(os.environ.get('WORKERS', controllers[0]['spec']['settings']['workers']))
assert 1 <= workers <= 1024, 'WORKERS must be in 1..1024 per shard'
admin = connection(tmp, port)
request(admin, namespaces, {'metadata': {'name': 'default'}})  # fleet checkpoints
api = '/apis/compute.tenon.io/v1alpha1/'
ns = api + 'namespaces/default/'
claims = ns + 'virtualmachineclaims'
definitions = {}
# Install the managed types without running the VM pool controller.
pool_types = [o for o in manifests('vm-pools.yaml') if o['kind'] == 'TenonResourceDefinition']
for obj in pool_types + manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                                  '../../mortise/deploy/rbac.yaml', 'trd.yaml', 'sandboxes.yaml'):
    if obj['kind'] == 'TenonResourceDefinition':
        definitions[obj['spec']['names']['plural']] = obj
        request(admin, trds, obj)
    else:
        request(admin, '/apis/tenon.io/v1/' + obj['kind'].lower() + 's', obj)

def tenant(name, cell, types):
    uid = request(admin, tenants, registration(name, cell=cell))['metadata']['uid']
    request(admin, namespaces, {'metadata': {'name': 'default'}}, h=scope(uid))
    for r in types.split():
        request(admin, trds, definitions[r], h=scope(uid))
    return uid

# Keep the cross-cell load split fixed across runs, independent of random tenant UIDs.
hosts = [dict(name=name, uid=tenant(name, i, HOST_TYPES), cell=i, ring='zone',
              address=f'10.254.0.{i}', endpoint=f'192.0.2.{i}:51820')
         for i, name in enumerate(('east', 'west'), 1)]
profile = {'image': 'linux', 'class': 'small'}
customers = []
# Bound HTTP/1 sockets by writer count, not by the number of enrolled tenants.
clients = [connection(tmp, port) for _ in range(min(32, origins))]
# Finish setup before the first pool's 30-second heartbeat starts aging.
uids = [tenant(f'customer-{i}', 0, CUSTOMER_TYPES) for i in range(origins)]
launch = profile
if os.environ.get('RESTORE') == '1':
    launch = {'class': 'small', 'snapshot': 'tools', 'disks': [{'name': 'work', 'snapshot': 'repo'}]}
    for i, uid in enumerate(uids):
        for name in ('tools', 'repo'):
            status = dict(phase='Ready', origin=hosts[i % 2]['uid'], backingUID='physical')
            request(admin, ns + 'snapshots', dict(metadata={'name': name}, spec={'volume': 'saved'}, status=status),
                    h=scope(uid))
for i, origin in enumerate(uids):
    host = hosts[i % 2]
    pool, cidr = f'small-{i}', f'10.60.{i}.0/24'
    customers.append(dict(profile, uid=origin, pool=pool, networks={host['name']: cidr}, egress='MeshOnly'))
    spec = dict(network={'cidr': cidr}, resources={}, boot={}, sandboxImage='linux',
                sandboxTenantUID=origin, sandboxClass='small')
    status = dict(healthy=True, parked=128, backlog=0, localImages=['linux'], heartbeat=int(time.time()))
    request(admin, ns + 'virtualmachinepools', dict(metadata={'name': pool}, spec=spec, status=status),
            h=scope(host['uid']))
root = request(admin, api + 'sandboxfabrics', {'metadata': {'name': 'default'},
               'spec': {'hosts': hosts, 'tenants': customers}})
request(admin, api + 'sandboxdeployments', {'metadata': {'name': 'default'}, 'spec': {'pool': {}},
        'status': {'active': {'name': 'default', 'uid': root['metadata']['uid']}}})
for scheduler in controllers:
    scheduler['spec']['settings']['workers'] = workers
    request(admin, '/apis/mortise.tenon.io/v1alpha1/controllers', scheduler)
admin.close()

partitions, expected = {}, {}
if shards > 1 and os.environ.get('VERIFY_PARTITIONS') == '1':
    assert shards <= 32, 'partition verifier uses four HTTP/1 watches per shard; use SHARDS<=32'
    route = 'compute.tenon.io/placement-hash'
    def partition_watch(cell, resource, index):
        query = ('?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan'
                 f'&allowWatchBookmarks=true&timeoutSeconds=120&partition={index}/{shards}')
        if resource != 'sandboxes':
            query += '&partitionLabel=' + route
        conn = connection(tmp, port)
        conn.request('GET', ns + resource + query, headers={'Tenon-Scope': f'cell/{cell}'})
        stream = conn.getresponse()
        assert stream.status == 200, stream.read()
        return stream

    for cell, resource in [(0, 'sandboxes'), (0, 'sandboxplacements'),
                           *((h['cell'], 'virtualmachineclaims') for h in hosts)]:
        for index in range(shards):
            stream = partition_watch(cell, resource, index)
            assert not list(events(stream))
            partitions[cell, resource, index] = stream
            expected[cell, resource, index] = {}

# Read both watches continuously, including while the POSTs are still in flight.
arrivals = Queue()
def watch(dest, stream):
    for line in stream:
        stamp = time.monotonic()
        event = json.loads(line)
        if event['type'] != 'BOOKMARK':
            arrivals.put((stamp, dest, event))

for host in hosts:
    conn = connection(tmp, port)
    conn.request('GET', claims + '?watch=true&allowWatchBookmarks=true&timeoutSeconds=120', headers=scope(host['uid']))
    stream = conn.getresponse()
    assert stream.status == 200 and not list(events(stream))
    Thread(target=watch, args=(host['uid'], stream), daemon=True).start()

def submit(i, name):
    origin = customers[i]['uid']
    box = {'metadata': {'name': name}, 'spec': launch}
    start = time.monotonic()
    uid = request(clients[i % len(clients)], ns + 'sandboxes', box, h=scope(origin))['metadata']['uid']
    claim = 'sb-' + sha256(f'{origin}/{uid}/1'.encode()).hexdigest()[:48]
    if partitions:
        h = 0xcbf29ce484222325
        for byte in f'{origin}\0{uid}'.encode():
            h = ((h ^ byte) * 0x100000001b3) & 0xffffffffffffffff
        index, host = h % shards, hosts[i % 2]
        expected[0, 'sandboxes', index][origin, name] = uid
        expected[0, 'sandboxplacements', index][origin, name] = f'{h:016x}'
        expected[host['cell'], 'virtualmachineclaims', index][host['uid'], claim] = f'{h:016x}'
    return (hosts[i % 2]['uid'], claim), start

seen = set()
def collect(requests):
    pending = dict(requests)
    assert len(pending) == len(requests)
    while pending:
        end, dest, event = arrivals.get(timeout=60)
        key = dest, event['object']['metadata']['name']
        assert event['type'] == 'ADDED' and key in pending and key not in seen, event
        seen.add(key)
        yield pending.pop(key), end

def isolated(label, count):
    for n in range(count):
        yield from collect([submit(n % origins, f'{label}-{n}')])

def burst(writer):
    return [submit(i, f'burst-{n}') for i in range(writer, origins, len(clients)) for n in range(32)]

def report(label, samples):
    ms = sorted((end - start) * 1000 for start, end in samples)
    wall = max(end for _, end in samples) - min(start for start, _ in samples)
    n = len(ms)
    print(f'shards={shards} workers_per_shard={workers} total_workers={workers*shards} '
          f'tenants={origins} {label} n={n} p50={ms[math.ceil(.50*n)-1]:.2f}ms '
          f'p95={ms[math.ceil(.95*n)-1]:.2f}ms wall={wall:.3f}s rate={n/wall:.1f}/s', flush=True)

worker = subprocess.Popen([binary, '--name', 'm1', '--heartbeat', '2s', '--config', tmp / 'm1.toml'])
try:
    list(isolated('warmup', 12))  # Exclude controller startup, replay and client TLS handshakes.
    report('isolated', list(isolated('isolated', 40)))
    with ThreadPoolExecutor(len(clients)) as writers:
        requests = [item for batch in writers.map(burst, range(len(clients))) for item in batch]
    report('burst', list(collect(requests)))
    assert worker.poll() is None, 'Mortise exited'
finally:
    worker.kill()
    worker.wait()

live = [(h['uid'], c['metadata']['name']) for h in hosts
        for c in request(admin, claims, h=scope(h['uid']))['items']]
assert sorted(live) == sorted(seen), (len(live), len(seen), set(live) ^ seen)
print(f'ok: exactly one claim per Sandbox ({len(seen)} including warmup)')

def check_partition(part, stream, through=0):
    added = set()
    for event in map(json.loads, stream):
        if event['type'] == 'BOOKMARK':
            rv = int(event['object']['metadata']['resourceVersion'])
            if rv >= through:
                assert added == expected[part].keys(), (part, expected[part].keys() - added)
                return rv
            continue
        assert event['type'] == 'ADDED' or (through and event['type'] == 'MODIFIED'), (part, event)
        meta = event['object']['metadata']
        key = event['tenantUID'], meta['name']
        value = meta['uid'] if part[1] == 'sandboxes' else meta['labels'][route].lower()
        assert expected[part].get(key) == value, (part, event)
        assert (event['type'] == 'MODIFIED') == (key in added), (part, event)
        added.add(key)
    raise AssertionError(('early watch EOF', part, through))

if partitions:
    for part, stream in partitions.items():
        # Drain even empty shards through the replay bookmark to catch stray live events.
        with stream, partition_watch(*part) as replay:
            rv = check_partition(part, replay)
            check_partition(part, stream, rv)
    print(f'ok: disjoint live and replay watches for Sandboxes, placements and claims ({shards} shards)')
PY
