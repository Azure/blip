"""Prometheus targets and private listeners, with legacy per-VM publishing."""

import json
import re
from uuid import UUID

from . import guest


PORTS = {'node': 9411, 'coordinator': 9412, 'mortise': 9413, 'blip': 9414, 'azurevm': 9415}
BINARIES = {
    'prometheus': ('3.5.1', 'cd6aea0ab214b05838470668dfcee7d01a7d91913509a227b00401ca872423f0'),
    'node_exporter': ('1.10.2', 'c46e5b6f53948477ff3a19d97c58307394a29fe64a01905646f026ddc32cb65b'),
}


def settings(path):
    data = json.loads(path.read_text())
    result = validate(data)
    if data.get('central') is True:
        result.update(central=True, principal_id=str(UUID(data['principal_id'])))
    return result


def desired(config):
    data = config['monitoring']
    return dict(identityID=data['identity_id'], clientID=data['client_id'], writeURL=data['write_url'])


def validate(data):
    if not re.fullmatch(r'/subscriptions/[0-9a-f-]+/resourceGroups/[\w.-]+/providers/'
                        r'Microsoft.ManagedIdentity/userAssignedIdentities/[\w-]+', data['identity_id'], re.I):
        raise ValueError('expected monitoring identity resource ID')
    if not re.fullmatch(r'https://[a-z0-9.-]+\.metrics\.ingest\.monitor\.azure\.com/dataCollectionRules/'
                        r'dcr-[0-9a-f]+/streams/Microsoft-PrometheusMetrics/api/v1/write\?api-version=[\d-]+',
                        data['write_url'], re.I):
        raise ValueError('expected an Azure Monitor Prometheus ingestion URL')
    return dict(identity_id=data['identity_id'], client_id=str(UUID(data['client_id'])), write_url=data['write_url'])


def agent(config, slot):
    role, _, ordinal = slot.partition('-')
    labels = dict(deployment=config['vault'], role=role, region=config['location'], instance=slot,
                  zone=config.get('zone', str(1 + int(ordinal) % 3)))
    targets = {guest.UNITS[c]: PORTS[c] for c in guest.components(slot, config.get('genesis'), config.get('voter'))}
    targets.update(host=9100, agent=9095)
    jobs = []
    for job, port in targets.items():
        target = dict(targets=[f'127.0.0.1:{port}'], labels=labels)
        scrape = dict(job_name=job, static_configs=[target])
        if job == 'agent':
            target['labels'] = dict(labels, account=config['vault'].replace('-', ''))
            keep = ('prometheus_remote_storage_.*|prometheus_agent_.*|prometheus_target_scrapes_.*|'
                    'process_(resident_memory_bytes|cpu_seconds_total|start_time_seconds)')
            scrape['metric_relabel_configs'] = [dict(source_labels=['__name__'], regex=keep, action='keep')]
        jobs.append(scrape)
    monitor = config['monitoring']
    write = dict(url=monitor['write_url'], azuread=dict(managed_identity=dict(client_id=monitor['client_id'])),
                 queue_config=dict(retry_on_http_429=True))
    # JSON is also valid YAML. Target labels apply to up and scrape_* as well as exported series.
    return json.dumps({'global': dict(scrape_interval='15s', scrape_timeout='8s'),
                       'scrape_configs': jobs, 'remote_write': [write]}, indent=2)


def download(*names):
    script = '''set +x
install -d -m 0755 /opt/tenon/metrics /etc/blip-metrics
cd /opt/tenon/metrics
'''
    for binary in names:
        version, digest = BINARIES[binary]
        path = f'{binary}-{version}.linux-amd64'
        script += f'''if [ ! -x {binary}-{version} ]; then
    curl --proto '=https' -fsSL --retry 3 https://github.com/prometheus/{binary}/releases/download/v{version}/{path}.tar.gz -o {binary}.tgz
    echo '{digest}  {binary}.tgz' | sha256sum -c -
    tar -xzf {binary}.tgz {path}/{binary}
    mv {path}/{binary} {binary}-{version}
    rm {binary}.tgz
    rmdir {path}
fi
ln -sfn {binary}-{version} {binary}
'''
    return script


def install(config, slot):
    # Keep the same ports across release activations.
    if 'monitoring' not in config:
        return ''
    central = config.get('central')
    address = guest.node.private_ip(slot) if central else '127.0.0.1'
    script = download('node_exporter') if central else download(*BINARIES)
    for component in guest.components(slot, config.get('genesis'), config.get('voter')):
        folder = f'/etc/systemd/system/{guest.UNITS[component]}.service.d'
        script += f'''mkdir -p {folder}
cat > {folder}/metrics.conf <<'EOF'
[Service]
Environment=BLIP_METRICS_PORT={PORTS[component]}
Environment=BLIP_METRICS_ADDRESS={address}
EOF
'''
    if not central:
        script += f'''cat > /etc/blip-metrics/agent.yml <<'EOF'
{agent(config, slot)}
EOF
chmod 644 /etc/blip-metrics/agent.yml
'''
    for name, command in {
        'host': (f'node_exporter --web.listen-address={address}:9100 --collector.disable-defaults '
                 '--collector.cpu --collector.meminfo --collector.diskstats --collector.loadavg '
                 '--collector.netdev --collector.filesystem --collector.stat --collector.time '
                 '--collector.netdev.device-include=^eth[0-9]+$ '
                 '--collector.filesystem.mount-points-exclude= --collector.filesystem.mount-points-include=^/$ '
                 '--collector.diskstats.device-exclude= --collector.diskstats.device-include=^(sd[a-z]+|nvme[0-9]+n[0-9]+)$'),
        'agent': ('prometheus --agent --config.file=/etc/blip-metrics/agent.yml --web.listen-address=127.0.0.1:9095 '
                  '--storage.agent.path=/var/lib/blip-agent --storage.agent.retention.max-time=2h'),
    }.items():
        if central and name == 'agent':
            continue
        script += f'''cat > /etc/systemd/system/blip-{name}.service <<'EOF'
[Unit]
Description=Blip metrics {name}
After=network-online.target
[Service]
DynamicUser=yes
StateDirectory=blip-{name}
ExecStart=/opt/tenon/metrics/{command}
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
'''
    units = 'blip-host' if central else 'blip-host blip-agent'
    script += f'''systemctl daemon-reload
systemctl enable {units}
systemctl restart {units}
curl --retry 10 --retry-connrefused --retry-delay 1 -fsS http://{address}:9100/metrics >/dev/null
'''
    if not central:
        script += 'curl --retry 10 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:9095/-/ready >/dev/null\n'
    return script + 'cd /\n'
