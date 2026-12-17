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

from . import cloud, drain, guest, metrics, node, operations


VMS = '/apis/azure.tenon.io/v1alpha1/azurevms'
ACTIONS = '/apis/azure.tenon.io/v1alpha1/azureoperations'
LEASE = 60
WORKERS = 8
_endpoints = node.SEEDS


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
        yield from page['items']
        token = page['metadata'].get('continue')
        if not token:
            return
        path = collection + '?' + urlencode({'continue': token})


def heartbeat(tls, local, sha, stop):
    path = VMS + '/' + local
    while not stop.is_set():
        try:
            vm = request(tls, path)
            if vm:
                status(tls, path, vm, executor={'sha': sha, 'at': int(time.time())})
                metrics.heartbeat = int(time.time())
                pending = Path('/opt/tenon/pending')
                if pending.exists():
                    op, _, target = pending.read_text().split()
                    if sha == target:
                        Path('/var/lib/azurevm/ack').write_text(f'{op} {sha}\n')
        except Exception:
            logging.exception('AzureVM heartbeat failed')
        stop.wait(10)


def sample_node(tls, vm):
    # Never fail over a node-local sample, nor target an address supplied by status.
    name = vm['metadata']['name']
    st = vm.get('status') or {}
    if not st.get('vmID') or st.get('privateIP') != node.private_ip(name):
        return
    at = int(time.time())
    sample = exchange(tls, node.private_ip(name), '/tenon/admin/capacity', None, 'GET')
    if sample:
        path = VMS + '/' + name
        report = dict(at=at, vmID=st['vmID'], values=sample)
        try:
            status(tls, path, vm, tenon=report)
        except Conflict:
            # The seed heartbeat runs at the same cadence. Retry once on the
            # same instance, without replacing a newer report or a new slot.
            current = request(tls, path)
            live = (current or {}).get('status') or {}
            if (current and current['metadata']['uid'] == vm['metadata']['uid']
                    and live.get('vmID') == st['vmID'] and live.get('privateIP') == st['privateIP']
                    and (live.get('tenon') or {}).get('at', 0) < at):
                status(tls, path, current, tenon=report)


def measurements(tls, ordinal):
    # Stripe the read-only probes over the permanent seeds. A gap is observable;
    # never turn probe failures into zero load or consume an operation worker.
    with ThreadPoolExecutor(8) as workers:
        while True:
            try:
                if any(p['spec']['role'] == 'tenon' and p['spec'].get('autoscaling')
                       for p in items(tls, metrics.API + 'azurevmpools')):
                    probes = [workers.submit(sample_node, tls, vm) for vm in items(tls, VMS)
                              if vm['spec']['role'] == 'tenon' and node.slot_id(vm['metadata']['name'])[1]
                              % len(node.SEEDS) == ordinal]
                    for probe in probes:
                        try:
                            probe.result()
                        except Conflict:
                            pass  # slot changed, discard this measurement
                        except Exception:
                            logging.exception('Tenon capacity probe failed')
            except Exception:
                logging.exception('Capacity inventory failed')
            time.sleep(10)


def sync(tls, config, pool, active):
    for name, job in list(active.items()):
        if job.done():
            del active[name]
            try:
                job.result()
            except Exception:
                logging.exception('AzureOperation %s failed', name)
    if len(active) >= WORKERS:
        return
    for op in items(tls, ACTIONS):
        name = op['metadata']['name']
        report = op.get('status') or {}
        if (name in active or op['metadata'].get('deletionTimestamp') or report.get('result')
                or report.get('until', 0) > time.time()):
            continue
        req = op['spec']['request']
        if name != 'current':
            # Only non-disruptive work may occupy per-slot lanes.
            if name != req.get('node') or req['action'] not in ('Stage', 'Enroll'):
                continue
            if name in guest.SEEDS and req['action'] == 'Enroll':
                continue
        if req.get('node') == f"tenon-{config['ordinal']}" and req['action'] != 'Check':
            continue
        active[name] = pool.submit(execute, tls, config, op)
        if len(active) >= WORKERS:
            break


def execute(tls, config, op):
    name = op['metadata']['name']
    path = ACTIONS + '/' + name
    local = f"tenon-{config['ordinal']}"
    req = op['spec']['request']
    claim = uuid4().hex
    try:
        op = status(tls, path, op, claim=claim, holder=local, until=int(time.time()) + LEASE)
    except Conflict:
        return  # Another replica claimed it first.

    def current():
        fresh = request(tls, path)
        if (not fresh or fresh['metadata']['uid'] != op['metadata']['uid'] or fresh['metadata'].get('deletionTimestamp')
                or fresh['status']['claim'] != claim or fresh['status']['until'] <= time.time()
                or fresh['status'].get('result')):
            raise RuntimeError('lost AzureOperation claim')
        return fresh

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
        if req['action'] in ('Stage', 'Enroll'):
            slots = [request(tls, VMS + '/' + req['node'])]
        else:
            slots = list(items(tls, VMS))
        result = operations.execute(config, op, slots, ready,
                                    lambda: request(tls, '/tenon/admin/maintenance?members=true'),
                                    lambda **fields: status(tls, path, current(), authorized=True, **fields), remove,
                                    drain.Blip(partial(request, tls), partial(items, tls), current,
                                               config.get('storage_gib')))
        fields = dict(result=result, message='', until=0)
    except Exception as error:
        logging.exception('Executing %s (%s) failed', req['action'], name)
        reason = error.controller_message() if isinstance(error, cloud.AzureError) else type(error).__name__
        if type(error) is RuntimeError:
            reason = str(error)
        fields = dict(message=f"{req['action']}: {reason}; retrying", until=int(time.time()) + 10)
    finally:
        cloud.before_write.reset(token)
        stop.set()
        lease.join()
    metrics.record(req['action'], 'result' in fields, time.monotonic() - started)
    status(tls, path, current(), **fields)


def main(recovery_release=None):
    with open('/etc/azurevm/config.json') as f:
        config = json.load(f)
    cloud.CLIENT_ID = config['client_id']
    tls = ssl.create_default_context(cafile='/etc/azurevm/ca.crt')
    tls.load_cert_chain('/etc/azurevm/client.crt', '/etc/azurevm/client.key')
    if not recovery_release:
        metrics.serve(partial(items, tls), Path('/etc/blip-metrics/agent.yml').exists)
        local = f"tenon-{config['ordinal']}"
        Thread(target=heartbeat, args=(tls, local, node.bundle()[0], Event()), daemon=True).start()
        Thread(target=measurements, args=(tls, config['ordinal']), daemon=True).start()
    active = {}
    with ThreadPoolExecutor(WORKERS) as pool:
        while True:
            try:
                if recovery_release:
                    # Compete for normal leases, but never advertise a temporary
                    # worker as the active binary or acknowledge activation.
                    plane, = items(tls, metrics.API + 'azurecontrolplanes')
                    if (plane['spec']['release'] != recovery_release or plane['spec'].get('paused')
                            or plane['status']['currentRelease'] == recovery_release):
                        return
                sync(tls, config, pool, active)
            except Exception:
                logging.exception('AzureVM sync failed')
            time.sleep(1 if recovery_release else 3)


if __name__ == '__main__':
    main()
