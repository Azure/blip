"""HA AzureOperation executor. Mortise, not the execution lease, owns progress."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import logging
from pathlib import Path
import ssl
from threading import Event, Thread
import time
from uuid import uuid4
from urllib.parse import urlencode

from . import cloud, drain, metrics, node, operations


VMS = '/apis/azure.tenon.io/v1alpha1/azurevms'
ACTIONS = '/apis/azure.tenon.io/v1alpha1/azureoperations'
LEASE = 60
WORKERS = 8
_endpoints = ()


class Conflict(RuntimeError):
    pass


def request(tls, path, body=None, *, method=None):
    # A write can have committed before the socket closed. All patches include
    # uid/resourceVersion; on conflict the next reconcile reads the winner.
    # Keep a successful failover for the rest of the handoff. Otherwise each
    # lease renewal and Azure write pays a full timeout for the absent VM.
    global _endpoints
    endpoints = _endpoints
    for i, host in enumerate(endpoints):
        try:
            result = exchange(tls, host, path, body, method or ('GET' if body is None else 'PATCH'))
        except (OSError, HTTPException, json.JSONDecodeError):
            if i == len(endpoints) - 1:
                raise
            continue
        if i:
            _endpoints = endpoints[i:] + endpoints[:i]
        return result


def exchange(tls, host, path, body, method):
    with closing(HTTPSConnection(host, 6443, context=tls, timeout=5)) as conn:
        if body is None:
            conn.request(method, path)
        else:
            content = 'application/merge-patch+json' if method == 'PATCH' else 'application/json'
            conn.request(method, path, json.dumps(body), {'Content-Type': content})
        with conn.getresponse() as response:
            if response.status >= 500 or response.status == 429:
                raise HTTPException(f'Tenon HTTP {response.status} {response.reason}')
            if response.status == 404 and method == 'GET':
                return None
            if response.status == 409:
                raise Conflict('Tenon HTTP 409')
            if response.status != 200:
                raise RuntimeError(f'Tenon HTTP {response.status} {response.reason}')
            return json.load(response)


def status(tls, path, obj, **fields):
    meta = obj['metadata']
    preconditions = {'uid': meta['uid'], 'resourceVersion': meta['resourceVersion']}
    return request(tls, path, {'metadata': preconditions, 'status': fields})


def ready(ip, port=8080):
    try:
        with closing(HTTPConnection(ip, port, timeout=2)) as conn:
            conn.request('GET', '/readyz')
            with conn.getresponse() as response:
                return response.status == 200
    except (OSError, HTTPException):
        return False


def items(tls, collection):
    path = collection
    while True:
        page = request(tls, path)
        if page is None:
            # The temporary executors start before bootstrap registers these
            # two collections. Never interpret a missing drain collection or
            # a lost continuation page as an empty inventory.
            if path == collection and collection in (VMS, ACTIONS):
                return
            raise RuntimeError('missing inventory: ' + collection)
        yield from page['items']
        token = page['metadata'].get('continue')
        if not token:
            return
        path = collection + '?' + urlencode({'continue': token})


def heartbeat(tls, local, instance, sha, stop, fleet=None):
    path = VMS + '/' + local
    while not stop.is_set():
        try:
            vm = request(tls, path)
            if vm and (vm.get('status') or {}).get('vmID') == instance:
                beat = dict(sha=sha, vmID=instance, at=int(time.time()), metrics=bool(fleet and fleet.available()))
                status(tls, path, vm, executor=beat)
                metrics.heartbeat = beat['at']
        except Exception:
            logging.exception('AzureVM heartbeat failed')
        stop.wait(10)


def sample_node(tls, vm):
    # Never fail over a node-local sample, nor target an address supplied by status.
    name = vm['metadata']['name']
    st = vm.get('status') or {}
    ip = node.private_ip(name)
    if not st.get('vmID') or st.get('privateIP') != ip:
        return
    at = int(time.time())
    sample = exchange(tls, ip, '/tenon/admin/capacity', None, 'GET')
    if sample:
        path = VMS + '/' + name
        report = dict(at=at, vmID=st['vmID'], values=sample, ready=ready(ip),
                      coordinator=bool(st.get('voter')) and ready(ip, 8081))
        try:
            status(tls, path, vm, tenon=report)
        except Conflict:
            # A concurrent status update may win this race. Retry once on the
            # same instance, without replacing a newer report or a new slot.
            current = request(tls, path)
            live = (current or {}).get('status') or {}
            if (current and current['metadata']['uid'] == vm['metadata']['uid']
                    and live.get('vmID') == st['vmID'] and live.get('privateIP') == st['privateIP']
                    and (live.get('tenon') or {}).get('at', 0) < at):
                status(tls, path, current, tenon=report)


def probe(tls, local, instance, workers, fleet):
    at = time.time()
    vms = list(items(tls, VMS))
    now = time.time()
    peers = {}
    for vm in vms:
        meta, st = vm['metadata'], vm.get('status') or {}
        beat = st.get('executor') or {}
        if (not meta.get('deletionTimestamp') and st.get('vmID') and beat.get('vmID') == st['vmID']
                and now - 25 < beat.get('at', 0) <= now + 2):
            peers[meta['name']] = beat
    live = local in peers and peers[local]['vmID'] == instance
    if fleet:
        fleet.observe(at, vms, local if live else None, peers)
    if not live:
        return
    executors = sorted(peers)
    probes = [workers.submit(sample_node, tls, vm) for vm in vms if vm['spec']['role'] == 'tenon'
              and executors[node.slot_id(vm['metadata']['name'])[1] % len(executors)] == local]
    for future in probes:
        try:
            future.result()
        except Conflict:
            pass  # slot changed, discard this measurement
        except Exception:
            logging.exception('Tenon capacity probe failed')


def measurements(tls, local, instance, fleet):
    # Continuously probe readiness, even with autoscaling disabled. A failed
    # executor drops out of the sharding set after its heartbeat expires.
    with ThreadPoolExecutor(8) as workers:
        while True:
            try:
                probe(tls, local, instance, workers, fleet)
            except Exception:
                logging.exception('Capacity inventory failed')
            time.sleep(10)


def sync(tls, config, pool, active, fleet=None):
    for name, job in list(active.items()):
        if job.done():
            del active[name]
            try:
                job.result()
            except Exception:
                logging.exception('AzureOperation %s failed', name)
    if len(active) >= WORKERS:
        return
    at, pending = time.time(), 0
    for op in items(tls, ACTIONS):
        name = op['metadata']['name']
        report = op.get('status') or {}
        if report.get('result'):
            continue
        pending += 1
        if (name in active or op['metadata'].get('deletionTimestamp')
                or report.get('until', 0) > time.time()):
            continue
        req = op['spec']['request']
        if name != req['node'] or name == config['local']:
            continue
        if req.get('installer') and req['installer'] != config['executor_sha']:
            continue
        active[name] = pool.submit(execute, tls, config, op)
        if len(active) >= WORKERS:
            if fleet:
                fleet.pending = None, None  # A partial listing cannot supply the fleet pending count.
            return
    if fleet:
        fleet.pending = at, pending


def bindings(tls, name, action):
    # Only voter handoff and storage removal must compare every cell with
    # the full membership. Never authorize either from a probe snapshot.
    if action in ('Transfer', 'Drain') and name.startswith('tenon-'):
        return list(items(tls, VMS))
    slot = request(tls, VMS + '/' + name)
    if not slot or slot['metadata']['name'] != name:
        raise RuntimeError('missing AzureVM binding')
    return [slot]


def execute(tls, config, op):
    name = op['metadata']['name']
    uid = op['metadata']['uid']
    path = ACTIONS + '/' + name
    local = config['local']
    req = op['spec']['request']
    action = req['action']
    if name != req['node'] or name == local:
        raise ValueError('invalid AzureOperation target')
    claim = uuid4().hex

    def claimed(fresh):
        meta = (fresh or {}).get('metadata') or {}
        report = (fresh or {}).get('status') or {}
        if (meta.get('uid') != uid or meta.get('name') != name or meta.get('deletionTimestamp')
                or report.get('claim') != claim or report.get('holder') != local or report.get('result')
                or report.get('until', 0) <= time.time()):
            raise RuntimeError('lost AzureOperation claim')
        return fresh

    try:
        op = claimed(status(tls, path, op, claim=claim, holder=local, until=int(time.time()) + LEASE))
    except Conflict:
        return  # Another replica claimed it first.

    def current():
        return claimed(request(tls, path))

    def remove(member, address):
        current()
        request(tls, '/tenon/admin/nodes?' + urlencode({'address': address}), {'Remove': member}, method='POST')

    stop = Event()

    def renew():
        while not stop.wait(15):
            try:
                status(tls, path, current(), until=int(time.time()) + LEASE)
            except Exception:
                logging.exception('AzureOperation renewal failed')

    lease = Thread(target=renew, daemon=True)
    lease.start()
    token = cloud.before_write.set(current)
    started = time.monotonic()
    try:
        slots = bindings(tls, name, action)
        result = operations.execute(config, op, slots, ready,
                                    lambda: request(tls, '/tenon/admin/maintenance?members=true'),
                                    lambda **fields: status(tls, path, current(), authorized=True, **fields), remove,
                                    drain.Blip(partial(request, tls), partial(items, tls), current,
                                               config.get('storage_gib')))
        fields = dict(result=result, message='', until=0)
    except Exception as error:
        logging.exception('Executing %s (%s) failed', action, name)
        reason = error.controller_message() if isinstance(error, cloud.AzureError) else type(error).__name__
        if type(error) is RuntimeError:
            reason = str(error)
        fields = dict(message=f'{action}: {reason}; retrying', until=int(time.time()) + 10)
    finally:
        cloud.before_write.reset(token)
        stop.set()
        lease.join()
    metrics.record(action, 'result' in fields, time.monotonic() - started)
    status(tls, path, current(), **fields)


def main(recovery=None):
    with open('/etc/azurevm/config.json') as f:
        config = json.load(f)
    global _endpoints
    _endpoints = node.voters(config)
    cloud.CLIENT_ID = config['client_id']
    tls = ssl.create_default_context(cafile='/etc/azurevm/ca.crt')
    tls.load_cert_chain('/etc/azurevm/client.crt', '/etc/azurevm/client.key')
    if not recovery:
        local = config['local']
        if config.get('central'):
            fleet = metrics.serve(partial(items, tls), address=node.private_ip(local))
        else:
            fleet = metrics.serve(partial(items, tls), Path('/etc/blip-metrics/agent.yml').exists)
        config['executor_sha'] = node.bundle()[0]
        identity = tls, local, config['vmID']
        Thread(target=heartbeat, args=(*identity, config['executor_sha'], Event(), fleet), daemon=True).start()
        Thread(target=measurements, args=(*identity, fleet), daemon=True).start()
    active = {}
    with ThreadPoolExecutor(WORKERS) as pool:
        while True:
            try:
                if recovery:
                    # A transient worker can compete only for the pinned operation.
                    # It must not report a heartbeat for the installed binary.
                    release, name, uid = recovery
                    plane, = items(tls, metrics.API + 'azurecontrolplanes')
                    op = request(tls, ACTIONS + '/' + name)
                    if (plane['spec']['release'] != release or plane['spec'].get('paused') or not op
                            or op['metadata']['uid'] != uid or op['metadata'].get('deletionTimestamp')
                            or op.get('status', {}).get('result') or name == config['local']):
                        return
                    if op.get('status', {}).get('until', 0) <= time.time():
                        execute(tls, config, op)
                else:
                    sync(tls, config, pool, active, fleet)
            except Exception:
                logging.exception('AzureVM sync failed')
            time.sleep(1 if recovery else 3)


if __name__ == '__main__':
    main()
