"""Render, publish and query the Blip dashboards. Uses the signed-in Azure CLI user."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboards


def api(config, path, body=None):
    req = Request(config['grafana'].rstrip('/') + '/api/' + path,
                  None if body is None else json.dumps(body).encode(),
                  {'Content-Type': 'application/json', **config.get('headers', {})})
    try:
        with urlopen(req, timeout=60) as response:
            return json.load(response)
    except HTTPError as e:
        raise RuntimeError(f'{path}: {e.code} {e.read().decode()[:500]}') from e


def connect(config):
    if not config['grafana'].startswith(('http://127.0.0.1:', 'http://localhost:')):
        if not re.fullmatch(r'https://[\w.-]+\.grafana\.azure\.com/?', config['grafana']):
            raise ValueError('Expected an Azure Managed Grafana endpoint')
        command = ['az', 'account', 'get-access-token', '--resource', 'ce34e7e5-485f-4d76-964f-b3d2b16d1e4f',
                   '--query', 'accessToken', '-o', 'tsv']
        if config.get('subscription'):
            command.extend(['--subscription', config['subscription']])
        token = subprocess.check_output(command, text=True).strip()
        config['headers'] = {'Authorization': 'Bearer ' + token}
    sources = api(config, 'datasources')
    for key, kind in [('prom_uid', 'prometheus'), ('azure_uid', 'grafana-azure-monitor-datasource')]:
        if key == 'azure_uid' and not config.get('subscription'):
            continue
        candidates = [s for s in sources if s['type'] == kind]
        if config.get(key):
            candidates = [s for s in candidates if s['uid'] == config[key]]
        elif key == 'prom_uid':
            candidates = [s for s in candidates if s['url'].rstrip('/') == config['prometheus'].rstrip('/')]
        if len(candidates) != 1:
            raise ValueError(f'Expected one {kind} data source; check integration or specify {key} in config')
        config[key] = candidates[0]['uid']


def publish(config):
    # Grafana 12 returns 403 to editors for a folder UID that doesn't exist yet.
    if not any(f['uid'] == 'blip' for f in api(config, 'search?type=dash-folder&query=Blip')):
        api(config, 'folders', dict(uid='blip', title='Blip'))
    for key in dashboards.TITLES:
        board = dashboards.make(key, config)
        result = api(config, 'dashboards/db', dict(folderUid='blip', dashboard=board, overwrite=True))
        print(board['title'], result['url'])


def frames(config, target, start, end):
    body = {'from': str(start), 'to': str(end), 'queries': [dict(target, intervalMs=15000, maxDataPoints=1200)]}
    result = api(config, 'ds/query', body)['results'][target['refId']]
    if result.get('error'):
        raise ValueError(result['error'])
    return result.get('frames', [])


def query(config, target, start, end):
    for frame in frames(config, target, start, end):
        for field, values in zip(frame['schema']['fields'], frame['data']['values']):
            if field['type'] == 'number':
                yield field.get('labels', {}), [v for v in values if v is not None]


def verify(config, deployment, minutes, workload=False, local=False, kubeconfig=None):
    if not re.fullmatch('[a-z0-9-]+', deployment):
        raise ValueError('Expected deployment vault name')
    end = int(time.time()) * 1000
    start = end - minutes * 60000
    values = dict(deployment=deployment, role='.*', zone='.*', instance='.*', cell='.*', pool='.*',
                  __rate_interval='1m')
    failures = []

    def instant(expr):
        t = dict(refId='A', datasource=dict(type='prometheus', uid=config['prom_uid']),
                 expr=expr.replace('$deployment', deployment), instant=True, range=False, format='time_series')
        return [(labels, data[-1]) for labels, data in query(config, t, start, end) if data]

    checks = {'reporting targets': 'count(up{deployment="$deployment"} == 1)',
              'API traffic': 'sum(increase(tenon_api_requests_total{deployment="$deployment"}[%dm]))' % minutes,
              'ready cells': 'sum(tenon_cell_ready{deployment="$deployment"})',
              'host CPU': 'count(node_cpu_seconds_total{deployment="$deployment"})',
              'published samples': 'sum(prometheus_remote_storage_samples_total{deployment="$deployment"})'}
    if not local:
        checks.update({'fresh inventory': 'count(time() - blip_azure_inventory_timestamp_seconds{deployment="$deployment"} < 60)',
                       'fresh executor': 'count(time() - blip_azure_executor_heartbeat_timestamp_seconds{deployment="$deployment"} < 60)',
                       'expected targets': 'count(blip_azure_expected_target{deployment="$deployment"})',
                       'coordinators': 'sum(tenon_coordinator_ready{deployment="$deployment"})',
                       'controllers': 'sum(mortise_controller_groups{deployment="$deployment"})'})
    if workload:
        checks.update({'running Blip hosts': 'sum(blip_host_ready{deployment="$deployment"})',
                       'ready pools': 'sum(blip_diskpools_ready{deployment="$deployment"})',
                       'ready interfaces': 'max(max_over_time(blip_interfaces_ready{deployment="$deployment"}[%dm]))' % minutes,
                       'snapshot replicas': 'max(max_over_time(blip_snapshot_replicas_ready{deployment="$deployment"}[%dm]))' % minutes,
                       'scheduler shards': 'count(time() - blip_scheduler_sample_timestamp_seconds{deployment="$deployment"} < 60)',
                       'VM boots': 'sum(increase(blip_vm_boot_duration_seconds_count{deployment="$deployment"}[%dm]))' % minutes})
        for stage in dashboards.BUDGETS:
            where = dashboards.deployment(f'stage="{stage}"')
            checks[stage] = f'sum(increase({dashboards.START}_count{where}[{minutes}m]))'
            duration = dashboards.latency(dashboards.START, where)
            checks[stage + ' p95 seconds'] = duration.replace('$__rate_interval', f'{minutes}m')
    for title, expr in checks.items():
        data = instant(expr)
        print(title, data)
        if not data or data[0][1] <= 0:
            failures.append(title)
    if not local:
        missing = instant(dashboards.MISSING)
        if missing:
            failures.append(f'Missing targets: {missing}')
    if kubeconfig:
        def items(resource):
            return json.loads(subprocess.check_output(['kubectl', '--kubeconfig', str(kubeconfig), 'get', resource,
                                                       '-o', 'json', '--request-timeout=30s']))['items']
        pools = items('componentpools')
        for field in ('desired', 'ready', 'updated'):
            expected = {p['spec']['role']: p['spec']['replicas'] if field == 'desired'
                        else p.get('status', {}).get(field + 'Replicas', 0) for p in pools}
            rows = instant('max by (pool) (blip_azure_pool_' + field + '_replicas{deployment="$deployment"})')
            actual = {labels['pool']: value for labels, value in rows}
            if expected != actual:
                failures.append(f'{field} replicas: Tenon {expected}, Grafana {actual}')
        slots = {vm['metadata']['name'] for vm in items('azurevms')}
        reporting = {labels['instance'] for labels, _ in instant('up{deployment="$deployment",job="host"} == 1')}
        if slots != reporting:
            failures.append(f'VM inventory vs hosts: missing {slots - reporting}, unexpected {reporting - slots}')
        if config.get('central'):
            active = instant('time() - timestamp(up{deployment="$deployment",job="agent",role="collector"} == 1) < 45')
            if len(active) != 1:
                failures.append(f'expected one active collector, got {len(active)}')
    for key in dashboards.TITLES:
        board = api(config, 'dashboards/uid/blip-' + key)['dashboard']
        expected = dashboards.make(key, config)
        if ([p['targets'] for p in board['panels']] != [p['targets'] for p in expected['panels']]
                or board['templating'] != expected['templating']):
            failures.append(key + ': stale dashboard, reapply')
        for variable in board['templating']['list']:
            target = variable['query']
            if 'azureResourceGraph' not in target:
                continue
            name = variable['name']
            graph = target['azureResourceGraph']
            graph['query'] = graph['query'].replace('$deployment', deployment)
            options = [v for f in frames(config, target, start, end) for v in f['data']['values'][0]]
            if not options or name == 'deployment' and deployment not in options:
                raise ValueError(f'No matching Azure {name} for {deployment}')
            values.setdefault(name, options[0])
            print(f'Azure {name}: {len(options)} choices, checking {values[name]}')
        count = 0
        empty = []
        for panel in board['panels']:
            for target in panel['targets']:
                label = panel['title'] + ':' + target['refId']
                if 'expr' in target:
                    target['expr'] = re.sub(r'\$(\w+)', lambda m: values.get(m[1], m[0]), target['expr'])
                else:
                    obj = target['azureMonitor']['resources'][0]
                    obj['resourceName'] = values[obj['resourceName'][1:]]
                count += 1
                try:
                    data = list(query(config, target, start, end))
                    if not any(series for _, series in data):
                        empty.append(label)
                        if ('azureMonitor' in target and target['azureMonitor']['metricName']
                                not in ('UsedSnatPorts', 'AllocatedSnatPorts')):
                            failures.append(f'{key} {label}: no native Azure Monitor samples')
                except (ValueError, RuntimeError, KeyError) as error:
                    failures.append(f'{key} {label}: {error}')
        print(f'{key}: {count} queries, {len(empty)} without samples', ', '.join(empty))
        if len(empty) == count and (workload or not local and key in ('api', 'replication', 'fleet', 'mortise', 'infrastructure', 'monitoring')):
            failures.append(key + ': empty dashboard')
    if failures:
        sys.exit('Verification failed:\n' + '\n'.join(failures))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['render', 'apply', 'verify'])
    p.add_argument('config', type=Path)
    p.add_argument('--directory', type=Path, default=Path('dashboards'))
    p.add_argument('--deployment', help='Blip vault name')
    p.add_argument('--minutes', type=int, default=30)
    p.add_argument('--workload', action='store_true', help='require sandbox and Blip traffic during verification')
    p.add_argument('--kubeconfig', type=Path, help='compare against current Tenon fleet inventory')
    args = p.parse_args()
    config = json.loads(args.config.read_text())
    if args.action == 'render':
        config.setdefault('prom_uid', 'prometheus')
        if config.get('subscription'):
            config.setdefault('azure_uid', 'azure-monitor')
        args.directory.mkdir(parents=True, exist_ok=True)
        for key in dashboards.TITLES:
            (args.directory / (key + '.json')).write_text(json.dumps(dashboards.make(key, config), indent=2) + '\n')
        return
    connect(config)
    if args.action == 'apply':
        publish(config)
    else:
        if not args.deployment or args.minutes < 1:
            p.error('verify requires --deployment and positive --minutes')
        verify(config, args.deployment, args.minutes, args.workload, kubeconfig=args.kubeconfig)


if __name__ == '__main__':
    main()
