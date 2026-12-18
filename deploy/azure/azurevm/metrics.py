"""Local executor metrics and redundant publication of completed fleet samples."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
import math
import os
import re
from threading import Event, Lock, Thread
import time

from . import guest, monitoring


API = '/apis/azure.tenon.io/v1alpha1/'
PUBLISHERS = 2
FRESH_FOR = 30
BOUNDS = (0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600, 1200, 3600, float('inf'))
OPERATIONS = ('Enroll', 'Transfer', 'Drain', 'Retire', 'Release', 'Other')
lock = Lock()
attempts = {(op, result): 0 for op in OPERATIONS for result in ('ok', 'retry')}
bins = {op: [0] * len(BOUNDS) for op in OPERATIONS}
seconds = dict.fromkeys(OPERATIONS, 0.)
heartbeat = 0


def record(op, ok, duration):
    if op not in OPERATIONS:
        op = 'Other'
    with lock:
        attempts[op, 'ok' if ok else 'retry'] += 1
        seconds[op] += duration
        for i, bound in enumerate(BOUNDS):
            if duration <= bound:
                bins[op][i] += 1


def capacity(role, policy, state):
    """Export Mortise's committed measurements, including observation-only pools."""
    def gauge(name, value, labels=''):
        return f'blip_azure_pool_{name}{{pool="{role}"{labels}}} {value}'

    yield gauge('autoscaling_enabled', int(not policy.get('observeOnly')))
    obs = state.get('observation') or {}
    rec = state.get('recommendation') or {}
    decision = state.get('lastDecision') or {}
    fields = {
        'min_replicas': policy['minReplicas'], 'max_replicas': policy['maxReplicas'],
        'recommended_replicas': rec.get('replicas'), 'target_utilization': obs.get('target'),
        'observation_timestamp_seconds': obs.get('at'), 'coverage': obs.get('coverage'),
        'provisioning_p90_seconds': obs.get('provisioningP90Seconds'),
        'last_decision_timestamp_seconds': decision.get('started'),
    }
    if obs.get('coverage') == 1 and rec.get('reason') not in ('Stale', 'Incomplete'):
        fields.update(utilization=obs.get('utilization'), demand=obs.get('demand'), forecast=obs.get('forecast'))
        if obs.get('runway') != -1:
            fields['capacity_exhaustion_seconds'] = obs.get('runway')
    for name, value in fields.items():
        if type(value) in (int, float) and math.isfinite(value):
            yield gauge(name, value)
    if rec:
        yield gauge('recommendation_ready', int(bool(rec.get('ready'))))
        reason = rec.get('reason')
        if isinstance(reason, str) and re.fullmatch('[A-Za-z]{1,40}', reason):
            yield gauge('recommendation_info', 1, f',reason="{reason}"')
    if 'history' in state:
        yield gauge('history_continuous', int(bool(state['history'].get('continuous'))))


def targets(vms):
    """Prometheus HTTP SD. Derive IPs and ports; never follow an arbitrary status address."""
    for vm in vms:
        meta, status = vm['metadata'], vm.get('status') or {}
        slot, zone = meta['name'], vm['spec']['zone']
        if meta.get('deletionTimestamp') or not status.get('vmID') or zone not in ('1', '2', '3'):
            continue
        address = guest.node.private_ip(slot)
        if status.get('privateIP') != address:
            continue
        services = {'host': 9100}
        for c in status.get('running') or guest.components(slot):
            if c in guest.UNITS:
                services[guest.UNITS[c]] = monitoring.PORTS[c]
        for job, port in services.items():
            yield dict(targets=[f'{address}:{port}'], labels=dict(instance=slot, job=job, zone=zone,
                                                                   role=slot.split('-')[0]))


def inventory(items, *, vms=None, at=None, pending=None, central=False):
    if at is None:
        at = time.time()
    lines = []
    for pool in items('/apis/deploy.tenon.io/v1alpha1/componentpools'):
        spec, status = pool['spec'], pool.get('status') or {}
        role = spec['role']  # unique and enum-constrained by the resource definition
        for name, value in [('desired', spec['replicas']), ('ready', status.get('readyReplicas', 0)),
                            ('updated', status.get('updatedReplicas', 0))]:
            lines.append(f'blip_azure_pool_{name}_replicas{{pool="{role}"}} {int(value)}')
        if spec.get('autoscaling'):
            lines.extend(capacity(role, spec['autoscaling'], status.get('autoscaling') or {}))
    if vms is None:
        vms = items(API + 'azurevms')
    for vm in vms:
        slot = vm['metadata']['name']
        role, _, ordinal = slot.partition('-')
        if not ordinal.isdigit() or role not in ('tenon', 'mortise', 'blip'):
            continue
        status = vm.get('status') or {}
        running = status.get('running') or guest.components(slot)
        services = ['host'] if central else ['host', 'agent']
        for service in [*services, *(guest.UNITS[c] for c in running if c in guest.UNITS)]:
            lines.append(f'blip_azure_expected_target{{slot="{slot}",service="{service}"}} 1')
        machine = status.get('machine', '')
        if machine and re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', machine):
            lines.append(f'blip_azure_machine_info{{slot="{slot}",machine="{machine}"}} 1')
        if status.get('expires'):
            lines.append(f'blip_azure_certificate_expiry_timestamp_seconds{{slot="{slot}"}} {int(status["expires"])}')
    if pending is None:
        pending = sum(1 for op in items(API + 'azureoperations') if not (op.get('status') or {}).get('result'))
    lines.append(f'blip_azure_operations_pending {pending}')
    for plane in items(API + 'azurecontrolplanes'):
        status = plane.get('status') or {}
        lines.append(f'blip_azure_rollout_ready {int(status.get("phase") == "Ready")}')
    lines.append(f'blip_azure_inventory_timestamp_seconds {int(at)}')
    return '\n'.join(lines) + '\n'


def fresh(at, seconds=FRESH_FOR):
    return at is not None and -2 <= time.time() - at < seconds


class Fleet:
    """One latest probe sample, never a queue of full inventories.

    The probe thread hands off only completed lists. A slow metrics read must
    not delay readiness probes, executor heartbeats or a scrape.
    """
    def __init__(self, items, enrolled, central=False):
        self.items, self.enrolled = items, enrolled
        self.central = central
        self.discovery = None, []
        self.changed = Event()
        self.sample = None, None
        self.pending = None, None
        self.report = None, ''
        self.retry = 0

    def observe(self, at, vms, local, peers):
        if self.central:
            self.discovery = at, vms
        # Use the same live, instance-pinned peer set as the probes. Only
        # enrolled executors with a working collector advertise availability.
        candidates = sorted(name for name, beat in peers.items() if beat.get('metrics'))
        self.sample = at, vms if local in candidates[:PUBLISHERS] else None
        self.changed.set()

    def available(self):
        return fresh(self.report[0])

    def snapshot(self):
        at, text = self.report
        return text if self.sample[1] is not None and fresh(at) else ''

    def collect(self):
        at, vms = self.sample
        if not fresh(at) or at < self.retry or not self.enrolled():
            return None, ''
        if vms is None:
            return at, ''  # healthy standby, no fleet reads or series
        # The work loop can stop mid-page when all workers are busy. Use
        # only its complete counts; fall back to a list when saturated.
        counted, pending = self.pending
        if fresh(counted, 10):
            at = min(at, counted)
        else:
            pending = None
        return at, inventory(self.items, vms=vms, at=at, pending=pending, central=self.central)

    def refresh(self):
        try:
            self.report = self.collect()
        except Exception:
            self.report = None, ''
            # Let a standby take over even if our heartbeat still works.
            self.retry = time.time() + FRESH_FOR
            logging.exception('Fleet metrics refresh failed')

    def run(self):
        while True:
            self.changed.wait()
            self.changed.clear()
            self.refresh()


def render(fleet=None):
    lines = [f'blip_azure_executor_heartbeat_timestamp_seconds {heartbeat}',
             '# TYPE blip_azure_operations_total counter']
    with lock:
        for (op, result), count in attempts.items():
            lines.append(f'blip_azure_operations_total{{operation="{op}",result="{result}"}} {count}')
        name = 'blip_azure_operation_duration_seconds'
        lines.append(f'# TYPE {name} histogram')
        for op, counts in bins.items():
            for bound, count in zip(BOUNDS, counts):
                le = '+Inf' if bound == float('inf') else str(bound)
                lines.append(f'{name}_bucket{{operation="{op}",le="{le}"}} {count}')
            lines.append(f'{name}_sum{{operation="{op}"}} {seconds[op]}')
            lines.append(f'{name}_count{{operation="{op}"}} {counts[-1]}')
    return '\n'.join(lines) + '\n' + (fleet.snapshot() if fleet else '')


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def log_request(self, *args):
        pass

    def do_GET(self):
        fleet = self.server.fleet
        if self.path == '/targets' and fleet.central:
            at, vms = fleet.discovery
            if not fresh(at):
                self.send_error(503)
                return
            data = json.dumps(list(targets(vms))).encode()
            content = 'application/json'
        elif self.path == '/metrics':
            data = render(fleet).encode()
            content = 'text/plain; version=0.0.4'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', content)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(items, enrolled=lambda: True, *, address='127.0.0.1'):
    port = int(os.environ.get('BLIP_METRICS_PORT', monitoring.PORTS['azurevm']))
    try:
        server = HTTPServer((address, port), Handler)
    except OSError:
        logging.exception('Cannot listen for metrics on port %d', port)
        return
    server.fleet = Fleet(items, enrolled, central=address != '127.0.0.1')
    Thread(target=server.fleet.run, daemon=True).start()
    Thread(target=server.serve_forever, daemon=True).start()
    return server.fleet
