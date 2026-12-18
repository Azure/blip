"""Blip's dashboard source. Render Grafana JSON with grafana.py; no generated files to maintain."""


def deployment(*extra):
    return '{' + ','.join(('deployment="$deployment"', *extra)) + '}'


def host(*extra):
    return deployment('role=~"$role"', 'zone=~"$zone"', 'instance=~"$instance"', *extra)


TITLES = {
    'overview': 'Platform Overview', 'sandboxes': 'Sandbox Lifecycle', 'scheduling': 'Scheduling & Capacity',
    'compute': 'Blip Compute', 'storage': 'Blip Storage', 'network': 'Blip Networking',
    'mortise': 'Mortise Controllers', 'api': 'Tenon API', 'replication': 'Tenon Storage & Replication',
    'fleet': 'Azure Fleet & Rollouts', 'infrastructure': 'Azure Infrastructure', 'monitoring': 'Monitoring Health',
    'autoscaling': 'Azure Pool Autoscaling',
}
START = 'blip_sandbox_startup_duration_seconds'
BUDGETS = {'allocation': 0.05, 'userspace': 0.5, 'acp': 1}
DEPLOY = deployment()
HOST = host()
CELL = host('cell=~"$cell"')
POOL = deployment('pool=~"$pool"')
# Inventory and targets have the same scope, even on a single-instance drill-down.
EXPECTED = f'max by (slot,service) (blip_azure_expected_target{DEPLOY})'
REPORTING = (f'label_replace(label_replace((up{DEPLOY} == 1) and (time() - timestamp(up{DEPLOY}) < 90), '
             '"slot", "$1", "instance", "(.+)"), "service", "$1", "job", "(.+)")')
MISSING = f'{EXPECTED} unless on (slot,service) {REPORTING}'


def rate(name, where, by=''):
    group = f' by ({by})' if by else ''
    return f'sum{group} (rate({name}{where}[$__rate_interval]))'


def latency(name, where, by='', q=95):
    buckets = rate(name + '_bucket', where, 'le,' + by if by else 'le')
    return f'histogram_quantile({q / 100}, {buckets})'


def pool(field):
    return f'max by (pool) (blip_azure_pool_{field}{POOL})'


def link(key):
    return dict(title=TITLES[key], type='link', url='/d/blip-' + key, includeVars=True, keepTime=True)


def make(key, config):
    prom = dict(type='prometheus', uid=config['prom_uid'])
    azure = dict(type='grafana-azure-monitor-datasource', uid=config.get('azure_uid', ''))
    panels, variables = [], []
    fleet = key in ('fleet', 'autoscaling')

    def variable(name, query, single=False):
        v = dict(name=name, label=name.title(), type='query', datasource=prom, refresh=1, sort=3,
                 definition=query, query=dict(query=query, refId='var-' + name), multi=not single,
                 includeAll=not single, options=[])
        if not single:
            v.update(allValue='.*', current=dict(text='All', value='$__all'))
        variables.append(v)

    def resource(name, kind, where):
        query = (f"Resources | where resourceGroup =~ '{config['group']}' and type =~ '{kind}' "
                 "| extend deployment = tostring(tags['tenon-deploy']) "
                 f"| where {where} | project name | order by name asc")
        target = dict(refId='var-' + name, queryType='Azure Resource Graph', subscriptions=[config['subscription']],
                      datasource=azure, azureResourceGraph=dict(query=query, resultFormat='table'))
        variables.append(dict(name=name, label=name.title(), type='query', datasource=azure, refresh=1,
                              query=target, definition=query, multi=False, includeAll=False, options=[]))

    if key == 'infrastructure' and azure['uid']:
        # Keep the native panels available even when no agent is reporting.
        resource('deployment', 'microsoft.network/loadbalancers', 'name == deployment')
        resource('account', 'microsoft.storage/storageaccounts', "deployment == '$deployment'")
        resource('machine', 'microsoft.compute/virtualmachines', "deployment == '$deployment'")
    else:
        variable('deployment', 'label_values(up{job="host"},deployment)', True)
    if not fleet and key not in ('overview', 'sandboxes', 'scheduling'):
        variable('role', f'label_values(up{DEPLOY},role)')
        variable('zone', f'label_values(up{DEPLOY},zone)')
        instances = deployment('role=~"$role"', 'zone=~"$zone"')
        variable('instance', f'label_values(up{instances},instance)')
    if key in ('api', 'replication', 'sandboxes'):
        variable('cell', f'label_values(tenon_cell_ready{DEPLOY},cell)')
    if fleet:
        variable('pool', f'label_values(blip_azure_pool_desired_replicas{DEPLOY},pool)')

    y = 0
    x = 0

    def panel(title, expr, unit='short', legend='', *, dest=None, limit=None, note='', kind='timeseries', full=False):
        nonlocal x, y
        width = 24 if full else 12
        if x and full:
            x, y = 0, y + 8
        i = len(panels) + 1
        pos = dict(x=x, y=y, w=width, h=8)
        x += width
        if x == 24:
            x, y = 0, y + 8
        defaults = dict(unit=unit, noValue='No samples', color=dict(mode='palette-classic'))
        options = dict(legend=dict(displayMode='list', placement='bottom'), tooltip=dict(mode='multi', sort='desc'))
        if limit is not None:
            defaults.update(thresholds=dict(mode='absolute', steps=[dict(value=None, color='green'),
                                                                    dict(value=limit, color='red')]),
                            custom=dict(thresholdsStyle=dict(mode='line')))
        if dest:
            defaults['links'] = [dict(title=TITLES[dest], url='/d/blip-' + dest + '?${__url_time_range}&${__all_variables}')]
        if kind == 'heatmap':
            options = dict(calculate=False, yAxis=dict(unit=unit), color=dict(mode='scheme', scheme='Oranges'))
        if isinstance(expr, dict):
            source, targets = azure, [expr]
        else:
            source, targets = prom, []
            for n, (alias, query) in enumerate(expr if isinstance(expr, list) else [(legend, expr)]):
                targets.append(dict(refId=chr(65 + n), datasource=prom, expr=query,
                                    legendFormat=alias or '__auto', range=True, instant=False, interval='15s',
                                    format='heatmap' if kind == 'heatmap' else 'time_series'))
        panels.append(dict(id=i, type=kind, title=title, description=note, gridPos=pos, datasource=source,
                           targets=targets, fieldConfig=dict(defaults=defaults, overrides=[]), options=options))

    def times(title, name, where, by='', dest=None):
        panel(title + ' · p95', latency(name, where, by), 's', '{{' + by + '}}' if by else 'p95', dest=dest)

    def stages():
        for stage, budget in BUDGETS.items():
            match = f'stage="{stage}"'
            where = deployment(match)
            panel(stage.upper() + ' · observed startup', [(f'p{q}', latency(START, where, q=q))
                                                         for q in (50, 90, 95, 99)], 's', limit=budget,
                  note='Live scheduler watch from Pending, all starts. Line: warm client smoke reference, not an SLO.')
            bound = '1(\\\\.0)?' if budget == 1 else str(budget).replace('.', '\\\\.')
            good = rate(START + '_bucket', deployment(match, f'le=~"{bound}"'))
            panel(f'{stage.upper()} · within {int(budget * 1000)} ms', good + ' / ' + rate(START + '_count', where),
                  'percentunit', 'of observed completions')
            panel(stage.upper() + ' · distribution', rate(START + '_bucket', where, 'le'), 's', '{{le}}',
                  kind='heatmap', full=True)

    def hosts(names, unit='short'):
        for title, name in names:
            panel(title, name + HOST, unit, '{{instance}}')

    def cloud(title, namespace, resource, metric, aggregation, unit):
        obj = dict(subscription=config['subscription'], resourceGroup=config['group'], region=config['region'],
                   metricNamespace=namespace, resourceName=resource)
        query = dict(resources=[obj], metricNamespace=namespace, metricName=metric, region=config['region'],
                     aggregation=aggregation, timeGrain='auto', dimensionFilters=[])
        panel(title, dict(refId='A', datasource=azure, queryType='Azure Monitor', subscription=config['subscription'],
                          azureMonitor=query), unit, note='Native Azure Monitor metric. Uses the Azure resource selectors.')

    if key == 'overview':
        panel('Ready / desired Azure VMs', [(s, f'sum(max by (pool) (blip_azure_pool_{s}_replicas{DEPLOY}))')
                                           for s in ('ready', 'desired')], dest='fleet')
        panel('Healthy / expected scrape targets', [('healthy', f'count({EXPECTED} and on(slot,service) {REPORTING}) or 0 * count({EXPECTED})'),
                                                    ('expected', f'count({EXPECTED})')], dest='monitoring')
        panel('Observed sandbox requests', rate('blip_sandbox_requests_total', DEPLOY), 'reqps', 'requests', dest='sandboxes')
        times('Startup by milestone', START, DEPLOY, 'stage', 'sandboxes')
        panel('Sandbox state', f'sum by (phase) (max by (cell,shard,phase) (blip_sandbox_phase_count{DEPLOY}))',
              legend='{{phase}}', dest='sandboxes')
        panel('Pool capacity', [(s, f'max(blip_scheduler_{s}{DEPLOY})') for s in ('parked', 'claimed', 'backlog')], dest='scheduling')
        panel('API responses', rate('tenon_api_requests_total', DEPLOY, 'class'), 'reqps', '{{class}}', dest='api')
        panel('Tenon cells', [('stalled replicas', f'sum(tenon_cell_stalled{DEPLOY})'),
                              ('unready replicas', f'sum(1 - tenon_cell_ready{DEPLOY})'),
                              ('recovering groups', f'sum(max by (cell) (tenon_replication_recovering_groups{DEPLOY}))')], dest='replication')
        panel('Failing controller keys', f'sum(mortise_failing_keys{DEPLOY})', legend='keys', dest='mortise')
        panel('Running guests', f'sum(blip_vm_running{DEPLOY})', legend='guests', dest='compute')
        panel('Rollout ready', f'min(blip_azure_rollout_ready{DEPLOY})', legend='ready', dest='fleet')
        panel('Sandbox failures', rate('blip_sandbox_failures_total', DEPLOY, 'reason'), 'ops', '{{reason}}', dest='sandboxes')
        panel('DiskPool space', [(s, f'sum(blip_diskpool_{s}_bytes{DEPLOY})') for s in ('available', 'capacity')], 'bytes', dest='storage')
        panel('Latest fleet inventory age', f'time() - max(blip_azure_inventory_timestamp_seconds{DEPLOY})', 's', 'age', limit=60, dest='monitoring')
    elif key == 'sandboxes':
        by_cell = deployment('cell=~"$cell"')
        panel('Lifecycle by cell', f'sum by (cell,phase) (max by (cell,shard,phase) (blip_sandbox_phase_count{by_cell}))', legend='{{cell}} · {{phase}}')
        requests = rate('blip_sandbox_requests_total', DEPLOY)
        panel('Requests and incomplete starts', [('requested', requests),
                                                 ('incomplete', rate('blip_sandbox_incomplete_total', DEPLOY))], 'ops')
        panel('Failures', rate('blip_sandbox_failures_total', DEPLOY, 'reason'), 'ops', '{{reason}}')
        times('Closing to removal', 'blip_sandbox_shutdown_duration_seconds', DEPLOY)
        panel('Observed milestones', rate(START + '_count', DEPLOY, 'stage'), 'ops', '{{stage}}')
        panel('ACP completions / requests', rate(START + '_count', deployment('stage="acp"')) + ' / ' + requests,
              'percentunit', 'flow ratio', note='Windowed flows, not matched cohorts. Can exceed 100% as backlog clears.')
        stages()
    elif key == 'scheduling':
        panel('Fresh healthy pools', f'max(blip_scheduler_healthy{DEPLOY})', legend='pools')
        panel('Inventory on fresh pools', [(s, f'max(blip_scheduler_{s}{DEPLOY})') for s in ('parked', 'claimed', 'backlog')])
        panel('Placement outcomes', rate('blip_scheduler_attempts_total', DEPLOY, 'result'), 'ops', '{{result}}')
        times('Placement attempts', 'blip_scheduler_placement_duration_seconds', DEPLOY)
        for s in ('active', 'deferred', 'sleepers'):
            panel(s.title() + ' by shard', f'max by (shard) (blip_scheduler_{s}{DEPLOY})', legend='shard {{shard}}')
        panel('Worker utilization', f'max by (shard) (blip_scheduler_running{DEPLOY} / blip_scheduler_workers{DEPLOY})',
              'percentunit', 'shard {{shard}}')
        stamp = 'blip_scheduler_sample_timestamp_seconds' + DEPLOY
        panel('Shards reporting / configured', [('reporting', f'count(count by (shard) ({stamp}))'),
                                                 ('configured', f'max(blip_scheduler_shards{DEPLOY})')])
        panel('Sample age', f'time() - max by (shard) ({stamp})', 's', 'shard {{shard}}', limit=30)
    elif key == 'compute':
        hosts([('Host ready', 'blip_host_ready'), ('Running guests', 'blip_vm_running'), ('Allocated vCPUs', 'blip_vm_allocated_cpus')])
        hosts([('Allocated guest memory', 'blip_vm_allocated_memory_bytes')], 'bytes')
        times('VM boot', 'blip_vm_boot_duration_seconds', HOST, 'instance')
        panel('Boot errors', rate('blip_vm_boot_errors_total', HOST, 'instance'), 'ops', '{{instance}}')
        panel('Successful boots', rate('blip_vm_boot_duration_seconds_count', HOST, 'instance'), 'ops', '{{instance}}')
        panel('Guest stops', rate('blip_vm_stops_total', HOST, 'result'), 'ops', '{{result}}')
        panel('Stop timeouts', rate('blip_vm_stop_timeouts_total', HOST, 'instance'), 'ops', '{{instance}}')
        panel('Boot cache', rate('blip_boot_cache_requests_total', HOST, 'result'), 'ops', '{{result}}')
        panel('Host reconciliation errors', rate('blip_reconcile_errors_total', HOST, 'operation'), 'ops', '{{operation}}')
        times('Host reconcile', 'blip_reconcile_duration_seconds', HOST, 'operation')
    elif key == 'storage':
        hosts([('DiskPool capacity', 'blip_diskpool_capacity_bytes'), ('DiskPool available', 'blip_diskpool_available_bytes')], 'bytes')
        panel('DiskPools not ready', f'blip_diskpools{HOST} - blip_diskpools_ready{HOST}', legend='{{instance}}')
        hosts([('Volumes ready', 'blip_volumes_ready')])
        panel('Volumes not ready', f'blip_volumes{HOST} - blip_volumes_ready{HOST}', legend='{{instance}}')
        hosts([('Ready snapshot replicas', 'blip_snapshot_replicas_ready'),
               ('Hydrating replicas', 'blip_snapshot_replicas_hydrating'), ('Failed replicas', 'blip_snapshot_replicas_failed')])
        panel('Stripe data published', rate('blip_stripe_published_bytes_total', HOST, 'instance'), 'Bps', '{{instance}}')
        panel('Stripe blocks copied', rate('blip_stripe_copied_bytes_total', HOST, 'source'), 'Bps', '{{source}}')
        times('Reconcile', 'blip_reconcile_duration_seconds', HOST, 'operation')
        hosts([('Copying replicas', 'blip_snapshot_replicas_copying'), ('Degraded stripe layouts seen locally', 'blip_stripes_degraded'),
               ('Unavailable stripe layouts seen locally', 'blip_stripes_unavailable')])
        times('Local volume hydration step', 'blip_volume_hydrate_duration_seconds', HOST, 'instance')
        times('Local snapshot capture', 'blip_snapshot_capture_duration_seconds', HOST, 'instance')
    elif key == 'network':
        hosts([('Interfaces ready', 'blip_interfaces_ready')])
        panel('Interfaces not ready', f'blip_interfaces{HOST} - blip_interfaces_ready{HOST}', legend='{{instance}}')
        hosts([('Applied routes', 'blip_network_routes')])
        panel('Peer stripe reads', rate('blip_stripe_copied_bytes_total', host('source="peer"'), 'instance'), 'Bps', '{{instance}}')
        for direction in ('receive', 'transmit'):
            for counter, unit in [('bytes', 'Bps'), ('drop', 'pps')]:
                panel(f'Host {direction} · {counter}', rate(f'node_network_{direction}_{counter}_total', HOST, 'instance'), unit, '{{instance}}')
        times('Network apply', 'blip_network_apply_duration_seconds', HOST, 'instance')
        panel('Network apply failures', rate('blip_network_apply_errors_total', HOST, 'instance'), 'ops', '{{instance}}')
        panel('NVMe connection attempts', rate('blip_nvme_connections_total', HOST, 'transport'), 'ops', '{{transport}}')
        panel('NVMe fallback and failure', [(s, rate(f'blip_nvme_{s}_total', HOST)) for s in ('fallbacks', 'failures')], 'ops')
    elif key == 'mortise':
        panel('Reconciles', rate('mortise_reconciles_total', HOST, 'mode,result'), 'ops', '{{mode}} · {{result}}')
        times('Reconcile', 'mortise_reconcile_duration_seconds', HOST, 'mode')
        hosts([('Queue depth', 'mortise_queue_depth'), ('Active reconciles', 'mortise_active_reconciles'),
               ('Failing keys', 'mortise_failing_keys'), ('Controller groups', 'mortise_controller_groups'),
               ('Controller shards', 'mortise_controller_shards')])
        hosts([('Oldest overdue work', 'mortise_queue_oldest_age_seconds')], 's')
        times('Lua resume', 'mortise_lua_execution_duration_seconds', HOST, 'instance')
        times('Read wait', 'mortise_read_wait_duration_seconds', HOST, 'instance')
        panel('Watch errors', rate('mortise_watch_errors_total', HOST, 'mode'), 'ops', '{{mode}}')
        panel('Reporting processes', 'sum(up' + host('job="mortise"') + ')', legend='Mortise')
        panel('Tenant controller replicas', [(s, f'max(mortise_guest_replicas_{s}{HOST})') for s in ('desired', 'ready', 'throttled')])
        panel('Tenant controllers · ready keys', f'max(mortise_guest_ready_keys{HOST})', legend='keys')
    elif key == 'api':
        panel('Responses by HTTP class', rate('tenon_api_requests_total', HOST, 'class'), 'reqps', '{{class}}')
        failures = rate('tenon_api_requests_total', host('class="5xx"'))
        panel('5xx ratio', failures + ' / ' + rate('tenon_api_requests_total', HOST), 'percentunit', '5xx')
        panel('Time to response headers', [(f'p{q}', latency('tenon_api_request_duration_seconds', HOST, q=q)) for q in (50, 95, 99)], 's')
        panel('Admission refused', rate('tenon_api_admission_refused_total', HOST, 'reason'), 'ops', '{{reason}}')
        hosts([('In flight', 'tenon_api_inflight_requests')])
        panel('Cell request rate', rate('tenon_cell_requests_total', CELL, 'cell'), 'reqps', '{{cell}}')
        for name, agg, unit in [('api_watches', 'sum', 'short'), ('api_watch_lag_revisions', 'max', 'short'),
                                ('cell_objects', 'max', 'short'), ('cell_storage_bytes', 'max', 'bytes')]:
            panel(name.replace('_', ' ').title(), f'{agg} by (cell) (tenon_{name}{CELL})', unit, 'cell {{cell}}')
    elif key == 'replication':
        for title, metric in [('Coordinator ready', 'coordinator_ready'), ('Cell ready', 'cell_ready'), ('Stalled', 'cell_stalled'),
                              ('Leaders', 'replication_leaders'), ('Replication groups', 'replication_groups'),
                              ('Skipped groups', 'replication_skipped_groups'), ('Groups in transition', 'replication_recovering_groups')]:
            panel(title, 'tenon_' + metric + CELL, legend='{{instance}} · cell {{cell}}')
        watermark = 'tenon_cell_watermark' + CELL
        panel('Replica watermark spread', f'max by (cell) ({watermark}) - min by (cell) ({watermark})',
              legend='cell {{cell}}', note='Observed revision difference, including scrape skew.')
        for op in ('wal_sync', 'fsync', 'compaction', 'core_loop', 'core_flush', 'next_grant', 'maintenance', 'manifest_sync', 'dir_sync', 'sst_sync'):
            times(op.replace('_', ' ').title(), 'tenon_' + op + '_duration_seconds', HOST, 'instance')
        panel('Writes', rate('tenon_storage_written_bytes_total', HOST, 'operation'), 'Bps', '{{operation}}')
        panel('Updates changing leadership', rate('tenon_leader_updates_total', HOST, 'instance'), 'ops', '{{instance}}')
        panel('Mesh frames', [(s, rate('tenon_' + s + '_frames_total', HOST)) for s in ('router', 'direct')], 'ops')
        panel('Disk headroom above reserve', f'tenon_disk_available_bytes{HOST} - tenon_disk_reserve_bytes{HOST}', 'bytes', '{{instance}}', limit=0)
        panel('Peer refusal', rate('tenon_peer_refused_total', HOST, 'reason'), 'ops', '{{reason}}')
        panel('Disk and peer errors', [(s, rate(f'tenon_{s}_total', HOST)) for s in ('disk_refused', 'disk_sample_errors', 'peer_dial_failures')], 'ops')
    elif key == 'fleet':
        for s in ('desired', 'ready', 'updated'):
            panel(s.title() + ' replicas', pool(s + '_replicas'), legend='{{pool}}')
        panel('Control plane ready', f'min(blip_azure_rollout_ready{DEPLOY})', legend='ready')
        panel('Pending operations', f'max(blip_azure_operations_pending{DEPLOY})', legend='pending')
        panel('Execution attempts', rate('blip_azure_operations_total', DEPLOY, 'operation,result'), 'ops', '{{operation}} · {{result}}')
        times('Operation attempt', 'blip_azure_operation_duration_seconds', DEPLOY, 'operation')
        panel('Executor heartbeat age', 'time() - blip_azure_executor_heartbeat_timestamp_seconds' + DEPLOY, 's', '{{instance}}', limit=45)
        panel('Certificate lifetime remaining', f'min by (slot) (blip_azure_certificate_expiry_timestamp_seconds{DEPLOY}) - time()', 's', '{{slot}}')
        panel('Updated / desired', pool('updated_replicas') + ' / ' + pool('desired_replicas'), 'percentunit', '{{pool}}')
    elif key == 'autoscaling':
        def series(*fields):
            return [('{{pool}} · ' + name.replace('_', ' '), pool(name)) for name in fields]

        panel('Recommended, desired and ready VMs', series('recommended_replicas', 'desired_replicas', 'ready_replicas'),
              dest='fleet', note='Counts are totals for each component pool. Desired and ready include manually sized pools.')
        panel('Scaling bounds', series('min_replicas', 'max_replicas'))
        panel('Utilization vs target', series('utilization', 'target_utilization'), 'percentunit')
        panel('Demand vs forecast · VM equivalents', series('demand', 'forecast'))
        panel('Provisioning horizon and capacity runway', series('provisioning_p90_seconds', 'capacity_exhaustion_seconds'), 's',
              note='Runway is only defined for rising demand. The initial horizon is five minutes.')
        panel('Recommendation reason', f'max by (pool,reason) (blip_azure_pool_recommendation_info{POOL})', legend='{{pool}} · {{reason}}')
        panel('Automatic changes enabled vs stabilized', series('autoscaling_enabled', 'recommendation_ready'),
              note='Observation-only pools have enabled = 0. A stabilized recommendation still requires an idle rollout.')
        panel('Time since last resize request', 'time() - ' + pool('last_decision_timestamp_seconds'), 's', '{{pool}}')
        panel('Measurement coverage and history', series('coverage', 'history_continuous'), 'percentunit')
        panel('Observation age', 'time() - ' + pool('observation_timestamp_seconds'), 's', '{{pool}}', limit=45)
    elif key == 'infrastructure':
        idle = host('mode="idle"')
        panel('CPU busy', f'1 - avg by (instance) (rate(node_cpu_seconds_total{idle}[$__rate_interval]))', 'percentunit', '{{instance}}')
        panel('Memory in use', f'1 - node_memory_MemAvailable_bytes{HOST} / node_memory_MemTotal_bytes{HOST}', 'percentunit', '{{instance}}')
        panel('Root filesystem available', 'node_filesystem_avail_bytes' + host('mountpoint="/"'), 'bytes', '{{instance}}')
        panel('Reporting hosts by zone', 'sum by (zone) (up' + host('job="host"') + ')', legend='zone {{zone}}')
        for op, plural, past in [('read', 'reads', 'read'), ('write', 'writes', 'written')]:
            ops = rate(f'node_disk_{plural}_completed_total', HOST, 'instance')
            panel(op.title() + ' IOPS', ops, 'iops', '{{instance}}')
            panel(op.title() + ' throughput', rate(f'node_disk_{past}_bytes_total', HOST, 'instance'), 'Bps', '{{instance}}')
            panel(op.title() + ' mean latency', rate(f'node_disk_{op}_time_seconds_total', HOST, 'instance') + ' / ' + ops, 's', '{{instance}}')
        if azure['uid']:
            for name in ('OS Disk IOPS Consumed Percentage', 'OS Disk Bandwidth Consumed Percentage'):
                cloud(name, 'Microsoft.Compute/virtualMachines', '$machine', name, 'Average', 'percent')
            for name, metric, agg, unit in [('LB probe status', 'DipAvailability', 'Average', 'percent'),
                                            ('LB data path', 'VipAvailability', 'Average', 'percent'),
                                            ('SNAT ports in use', 'UsedSnatPorts', 'Average', 'short'),
                                            ('SNAT ports allocated', 'AllocatedSnatPorts', 'Average', 'short')]:
                cloud(name, 'Microsoft.Network/loadBalancers', '$deployment', metric, agg, unit)
            for name in ('Ingress', 'Egress'):
                cloud('Artifact storage · ' + name, 'Microsoft.Storage/storageAccounts', '$account', name, 'Total', 'bytes')
    elif key == 'monitoring':
        panel('Missing or down · fleet', MISSING, legend='{{slot}} · {{service}}',
              note='Expected services with no successful scrape in 90s. Empty is normal only with fresh inventory.')
        panel('Inventory freshness · fleet', 'time() - blip_azure_inventory_timestamp_seconds' + DEPLOY, 's', '{{instance}}', limit=60)
        panel('Target up', 'up' + HOST, legend='{{instance}} · {{job}}')
        panel('Scrape age', f'time() - timestamp(up{HOST})', 's', '{{instance}} · {{job}}', limit=90)
        panel('Scrape duration', 'scrape_duration_seconds' + HOST, 's', '{{instance}} · {{job}}')
        panel('Samples per scrape', f'sum by (job) (scrape_samples_post_metric_relabeling{HOST})', legend='{{job}}')
        collector = deployment('job="agent"')
        panel('Active series per collector', 'prometheus_agent_active_series' + collector, legend='{{instance}}',
              note='Series tracked in the collector WAL, including recently inactive targets.')
        panel('Remote write backlog', 'prometheus_remote_storage_samples_pending' + collector, legend='{{instance}}')
        for s in ('samples_total', 'samples_failed_total', 'samples_dropped_total', 'samples_retried_total'):
            panel('Write · ' + s.replace('_total', '').replace('_', ' '), rate('prometheus_remote_storage_' + s, collector, 'instance'), 'ops', '{{instance}}')
        panel('Collector memory', 'process_resident_memory_bytes' + collector, 'bytes', '{{instance}}')
        panel('Collector CPU cores', rate('process_cpu_seconds_total', collector, 'instance'), 'short', '{{instance}}')
    return dict(uid='blip-' + key, title=f'{list(TITLES).index(key)+1:02} · {TITLES[key]}', tags=['blip'],
                schemaVersion=39, timezone='browser', time={'from': 'now-1h', 'to': 'now'}, refresh='30s',
                templating=dict(list=variables), links=[link(k) for k in TITLES if k != key], panels=panels)
