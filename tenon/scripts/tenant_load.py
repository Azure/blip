#!/usr/bin/env python3
"""Noisy-neighbor benchmark on a temporary local Tenon dev node. Emits JSON lines.

  TENON_BIN=../target/debug/tenon python3 scripts/tenant_load.py --quick
  python3 scripts/tenant_load.py --idle 10000 --mixed 12 --large 2 --objects 5000 --seconds 15
  python3 scripts/tenant_load.py --mixed-workers 8 --large-throughput '{"requestsPerSecond":100,"burst":20}'

After the mixed GET/PATCH/LIST baseline, add noisy LIST/PATCH tenants in the
last cell. With --large-throughput, patch large-0 and repeat the noisy phase
on the same UIDs (tuned). Use --large 2 for an equally busy, untuned peer.
Clients use per-tenant mTLS and issue requests back-to-back, even after 429s.
offered_qps counts starts; qps and latency count successful replies within
the shared measurement window. Fairness thresholds apply to the final phase.
Set a tenant count to zero to omit that population, e.g. --mixed 0 --large 0
for idle footprint alone. RSS and CPU samples use Linux /proc when available.
"""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

from tenants import connection, definition, exchange, grant, registration, request, scope, tenants, transactions, trds


root = Path(__file__).resolve().parents[1]
lib = root / 'scripts/lib.sh'


def throughput(value):
    policy = json.loads(value)
    if not isinstance(policy, dict):
        raise argparse.ArgumentTypeError('expected a JSON object')
    return policy


def options():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    binary = Path(os.environ.get('CARGO_TARGET_DIR', root.parent / 'target')) / 'release/tenon'
    parser.add_argument('--bin', default=os.environ.get('TENON_BIN', str(binary)), help='prebuilt node (default: TENON_BIN or release/tenon)')
    parser.add_argument('--quick', action='store_true', help='small fixture and one second per phase')
    parser.add_argument('--idle', type=int, help='registration-only tenants (default 1000)')
    parser.add_argument('--mixed', type=int, help='small active tenants (default 4)')
    parser.add_argument('--mixed-workers', type=int, default=1, help='clients per mixed tenant (default 1)')
    parser.add_argument('--large', type=int, default=1, help='noisy tenants (default 1)')
    parser.add_argument('--large-throughput', type=throughput, metavar='JSON', help='patch spec.throughput on large-0 after the noisy phase')
    parser.add_argument('--workers', type=int, default=12, help='clients per noisy tenant (default 12)')
    parser.add_argument('--objects', type=int, help='objects per noisy tenant (default 1000)')
    parser.add_argument('--size', type=int, default=1024, help='padding bytes per noisy object (default 1024)')
    parser.add_argument('--page', type=int, default=64, help='LIST page size (default 64)')
    parser.add_argument('--seconds', type=float, help='seconds per phase (default 5)')
    parser.add_argument('--inflight', type=int, default=4, help='node request slots per class, read and write (default 4)')
    parser.add_argument('--cores', type=int, default=2)
    parser.add_argument('--cells', type=int, default=3)
    parser.add_argument('--groups', type=int, default=12)
    parser.add_argument('--max-p99-ms', type=float, help='fail if a mixed tenant exceeds this loaded p99')
    parser.add_argument('--min-retained', type=float, help='fail below this fraction of baseline QPS for any mixed tenant')
    args = parser.parse_args()
    for name, normal, quick in [('idle', 1000, 10), ('mixed', 4, 2), ('objects', 1000, 100), ('seconds', 5, 1)]:
        if getattr(args, name) is None:
            setattr(args, name, quick if args.quick else normal)
    if min(args.idle, args.mixed, args.large, args.size) < 0:
        parser.error('tenant counts and size must be non-negative')
    positive = (args.workers, args.mixed_workers, args.objects, args.page, args.inflight, args.cores, args.seconds)
    if min(positive) <= 0 or not math.isfinite(args.seconds):
        parser.error('workers, mixed-workers, objects, page, inflight, cores and seconds must be positive')
    if not 1 <= args.cells <= min(args.groups, 256):
        parser.error('need 1..256 cells and at least one group per cell')
    if args.mixed * args.mixed_workers + args.large * args.workers > 255:
        parser.error('at most 255 workers on a single IP')
    if args.large_throughput is not None and not args.large:
        parser.error('--large-throughput requires at least one large tenant')
    if args.min_retained is not None and not 0 <= args.min_retained <= 1:
        parser.error('--min-retained must be between 0 and 1')
    if args.max_p99_ms is not None and not 0 < args.max_p99_ms < math.inf:
        parser.error('--max-p99-ms must be positive and finite')
    if (args.min_retained is not None or args.max_p99_ms is not None) and not (args.mixed and args.large):
        parser.error('fairness thresholds require both mixed and large tenants')
    return args


def report(**fields):
    print(json.dumps(fields), flush=True)


def rss_kib(pid):
    try:
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith('VmRSS:'):
                return int(line.split()[1])
    except OSError:
        return None


def cpu_seconds(pid):
    try:
        # After the parenthesized command, fields 14 and 15 are user and system time.
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
    except OSError:
        return None


def seed(admin, count, size=0, name=None, h=None):
    # Bound setup round trips even for thousands of tenants; stay below the body limit.
    batch = min(128, max(1, (4 << 20) // (size + 512)))
    pad = 'x' * size
    for start in range(0, count, batch):
        writes = []
        for i in range(start, min(start + batch, count)):
            if h is None:
                obj = registration(f'idle-{i}')
                version, resource = 'tenon.io/v1', 'tenontenants'
            else:
                obj = {'metadata': {'name': f'w{i}'}, 'spec': {'owner': name, 'pad': pad}}
                version, resource = 'example.org/v1', 'widgets'
            writes.append({'verb': 'create', 'apiVersion': version, 'resource': resource, 'object': obj})
        result = request(admin, transactions, {'writes': writes}, h=h)
        if len(result['writes']) != len(writes):
            raise RuntimeError('incomplete seed transaction')


@dataclass(frozen=True)
class Tenant:
    name: str
    uid: str
    cell: int
    count: int
    workers: int


def populate(admin, directory, name, cell, count, size, workers):
    subprocess.run(['bash', '-euc', r'''
        source "$1"
        tenon_roots "$2" 1
        tenon_leaf "$2" user /CN=load ca 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
    ''', 'tenant', lib, directory / name], check=True)
    ca = (directory / name / 'ca.crt').read_text()
    obj = request(admin, tenants, registration(name, cell=cell, clientCA=ca))
    uid = obj['metadata']['uid']
    grant(admin, uid, 'mtls:load')
    request(admin, trds, definition('widgets', 'Widget', scope='Cluster'), h=scope(uid))
    seed(admin, count, size, name, scope(uid))
    return Tenant(name, uid, cell, count, workers)


def worker(conn, tenant, index, until, args):
    path = f'/tenants/{tenant.uid}/apis/example.org/v1/widgets'
    ops = ('LIST', 'PATCH') if tenant.name.startswith('large-') else ('GET', 'PATCH', 'GET', 'LIST')
    latencies, throttled = defaultdict(list), Counter()
    cursor, i = '', 0
    while True:
        op = ops[(i + index) % len(ops)]
        key = (i // len(ops) + index) % tenant.count
        url = f'{path}/w{key}'
        if op == 'LIST':
            url = f'{path}?limit={args.page}' + ('&continue=' + cursor if cursor else '')
        body = {'spec': {'value': f'{index}-{i}'}} if op == 'PATCH' else None
        before = time.monotonic()
        if before >= until:
            break
        i += 1
        code, data = exchange(conn, url, body, method='PATCH' if body else 'GET')
        finished = time.monotonic()
        if code not in (200, 429):
            raise RuntimeError((tenant.name, op, code, data[:500]))
        if finished > until:
            break
        if code == 429:
            throttled[op] += 1
            continue
        result = json.loads(data)
        if op == 'LIST':
            cursor = result['metadata'].get('continue', '')
            rows = result['items']
        else:
            rows = [result]
        if not rows or any(row['spec']['owner'] != tenant.name for row in rows):
            raise RuntimeError(f'{tenant.name}: unexpected data in {op}')
        latencies[op].append((finished - before) * 1000)
    return latencies, throttled, i


def phase(directory, port, args, label, active):
    samples = {t: defaultdict(list) for t in active}
    throttled = {t: Counter() for t in active}
    offered = Counter()
    workers = sum(t.workers for t in active)
    until = None

    def begin():
        nonlocal until
        until = time.monotonic() + args.seconds

    start = threading.Barrier(workers, action=begin)

    def run(t, i):
        try:
            with closing(connection(directory, port, t.name + '/user')) as conn:
                conn.connect()  # exclude TLS setup and wait for all clients before measuring
                start.wait(timeout=30)
                return worker(conn, t, i, until, args)
        except Exception:
            start.abort()
            raise

    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [(t, pool.submit(run, t, i)) for t in active for i in range(t.workers)]
        for t, job in jobs:
            times, rejected, attempts = job.result()
            for op, values in times.items():
                samples[t][op].extend(values)
            throttled[t].update(rejected)
            offered[t] += attempts

    results = {}
    for t, times in samples.items():
        values = sorted(v for group in times.values() for v in group)
        # A deliberately low cap may admit only one class, or no successful requests.
        tuned = label == 'tuned' and t.name == 'large-0'
        if not tuned and (not times.get('PATCH') or not (times.get('GET') or times.get('LIST'))):
            raise RuntimeError(f'{label}: {t.name} starved, 429s: {throttled[t]}')
        stats = {f'p{p}_ms': round(values[math.ceil(len(values) * p / 100) - 1], 3) if values else None
                 for p in (50, 95, 99)}
        stats['qps'] = round(len(values) / args.seconds, 2)
        stats['http_429_qps'] = round(sum(throttled[t].values()) / args.seconds, 2)
        stats['offered_qps'] = round(offered[t] / args.seconds, 2)
        report(phase=label, tenant=t.name, cell=t.cell, clients=t.workers,
               completed={op: len(v) for op, v in times.items()}, http_429=throttled[t], **stats)
        results[t] = stats
    return results


def benchmark(directory, port, pid, args):
    report(phase='config', **vars(args))
    with closing(connection(directory, port)) as admin:
        assert request(admin, '/tenon/cells')['cells'] == list(range(args.cells))
        before = rss_kib(pid)
        start = time.monotonic()
        seed(admin, args.idle)
        setup = time.monotonic() - start
    cpu = cpu_seconds(pid)
    time.sleep(args.seconds)
    after = cpu_seconds(pid)
    report(phase='idle', tenants=args.idle, setup_s=round(setup, 3), initial_rss_kib=before,
           rss_kib=rss_kib(pid), cpu_s=round(after - cpu, 3) if None not in (cpu, after) else None)
    if not (args.mixed or args.large):
        return
    with closing(connection(directory, port)) as admin:
        hot = args.cells - 1
        mixed = [populate(admin, directory, f'mixed-{i}', hot - i % max(1, hot), 16, 64, args.mixed_workers)
                 for i in range(args.mixed)]
        large = [populate(admin, directory, f'large-{i}', hot, args.objects, args.size, args.workers)
                 for i in range(args.large)]
    baseline = phase(directory, port, args, 'mixed', mixed) if mixed else {}
    if not large:
        return
    labels = ['noisy'] if args.large_throughput is None else ['noisy', 'tuned']
    for label in labels:
        if label == 'tuned':
            with closing(connection(directory, port)) as admin:
                patch = {'spec': {'throughput': args.large_throughput}}
                request(admin, tenants + '/' + large[0].name, patch, method='PATCH')
        loaded = phase(directory, port, args, label, mixed + large)
        if mixed:
            by_cell = defaultdict(float)
            for t in mixed:
                by_cell[t.cell] = max(by_cell[t.cell], loaded[t]['p99_ms'])
            worst = max(by_cell.values())
            retained = {t.name: round(loaded[t]['qps'] / baseline[t]['qps'], 3) for t in mixed}
            report(phase='comparison', loaded_phase=label, rss_kib=rss_kib(pid), worst_mixed_p99_ms=worst,
                   worst_mixed_p99_ms_by_cell=by_cell, retained_qps=retained)
    if not mixed:
        return
    if args.max_p99_ms is not None and worst > args.max_p99_ms:
        raise SystemExit(f'loaded mixed p99 {worst}ms exceeds {args.max_p99_ms}ms')
    if args.min_retained is not None and min(retained.values()) < args.min_retained:
        raise SystemExit(f'worst retained QPS {min(retained.values())} below {args.min_retained}')


def main():
    args = options()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(prefix='tenon-tenants-') as tmp:
        directory = Path(tmp)
        port = subprocess.check_output(['bash', '-euc', '''
            source "$1"
            tenon_certs "$2"
            tenon_ports 1
        ''', 'setup', lib, tmp], text=True).strip()
        addr = '127.0.0.1:' + port
        cmd = [args.bin, 'node', '--listen', addr, '--cert', directory / 'server.crt', '--key', directory / 'server.key',
               '--client-ca', directory / 'ca.crt', '--data', directory / 'data', '--cores', str(args.cores),
               '--cells', str(args.cells), '--groups', str(args.groups), '--max-requests-inflight', str(args.inflight),
               '--max-mutating-requests-inflight', str(args.inflight)]
        node = subprocess.Popen(cmd, stdout=sys.stderr)
        try:
            subprocess.run(['bash', '-euc', '''
                source "$1"
                tenon_wait "$2" "$3" "$4" /apis/tenon.io/v1/tenontenants
            ''', 'wait', lib, tmp, addr, str(node.pid)], check=True)
            benchmark(directory, port, node.pid, args)
            if node.poll() is not None:
                raise RuntimeError(f'node exited during benchmark: {node.returncode}')
        finally:
            node.terminate()
            try:
                node.wait(timeout=10)
            except subprocess.TimeoutExpired:
                node.kill()
                node.wait()


if __name__ == '__main__':
    main()
