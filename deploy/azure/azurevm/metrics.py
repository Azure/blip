"""Operation attempts are local; each executor also caches a complete fleet snapshot."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import logging
import math
import os
import re
from threading import Lock, Thread
import time

from . import guest, monitoring


API = '/apis/azure.tenon.io/v1alpha1/'
BOUNDS = (0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600, 1200, 3600, float('inf'))
OPERATIONS = ('Enroll', 'Transfer', 'Drain', 'Retire', 'Release', 'Other')
lock = Lock()
attempts = {(op, result): 0 for op in OPERATIONS for result in ('ok', 'retry')}
bins = {op: [0] * len(BOUNDS) for op in OPERATIONS}
seconds = dict.fromkeys(OPERATIONS, 0.)
heartbeat = 0
snapshot = ''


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


def inventory(items):
    lines = []
    for pool in items('/apis/deploy.tenon.io/v1alpha1/componentpools'):
        spec, status = pool['spec'], pool.get('status') or {}
        role = spec['role']  # unique and enum-constrained by the resource definition
        for name, value in [('desired', spec['replicas']), ('ready', status.get('readyReplicas', 0)),
                            ('updated', status.get('updatedReplicas', 0))]:
            lines.append(f'blip_azure_pool_{name}_replicas{{pool="{role}"}} {int(value)}')
        if spec.get('autoscaling'):
            lines.extend(capacity(role, spec['autoscaling'], status.get('autoscaling') or {}))
    for vm in items(API + 'azurevms'):
        slot = vm['metadata']['name']
        if not slot.partition('-')[2].isdigit() or slot.partition('-')[0] not in ('tenon', 'mortise', 'blip'):
            continue
        status = vm.get('status') or {}
        running = status.get('running') or guest.components(slot)
        for service in ['host', 'agent', *(guest.UNITS[c] for c in running if c in guest.UNITS)]:
            lines.append(f'blip_azure_expected_target{{slot="{slot}",service="{service}"}} 1')
        machine = status.get('machine', '')
        if machine and re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', machine):
            lines.append(f'blip_azure_machine_info{{slot="{slot}",machine="{machine}"}} 1')
        if status.get('expires'):
            lines.append(f'blip_azure_certificate_expiry_timestamp_seconds{{slot="{slot}"}} {int(status["expires"])}')
    pending = sum(1 for op in items(API + 'azureoperations') if not (op.get('status') or {}).get('result'))
    lines.append(f'blip_azure_operations_pending {pending}')
    for plane in items(API + 'azurecontrolplanes'):
        status = plane.get('status') or {}
        lines.append(f'blip_azure_rollout_ready {int(status.get("phase") == "Ready")}')
    lines.append(f'blip_azure_inventory_timestamp_seconds {int(time.time())}')
    return '\n'.join(lines) + '\n'


def render():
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
    return '\n'.join(lines) + '\n' + snapshot


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def log_request(self, *args):
        pass

    def do_GET(self):
        if self.path != '/metrics':
            self.send_error(404)
            return
        data = render().encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; version=0.0.4')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(items, enrolled=lambda: True):
    def refresh():
        global snapshot
        while True:
            try:
                snapshot = inventory(items) if enrolled() else ''
            except Exception:
                snapshot = ''
                logging.exception('Fleet metrics refresh failed')
            time.sleep(15)

    port = int(os.environ.get('BLIP_METRICS_PORT', monitoring.PORTS['azurevm']))
    try:
        server = HTTPServer(('127.0.0.1', port), Handler)
    except OSError:
        logging.exception('Cannot listen for metrics on port %d', port)
        return
    Thread(target=refresh, daemon=True).start()
    Thread(target=server.serve_forever, daemon=True).start()
