"""Bootstrap a zonal pair of private, lease-elected fleet scrapers."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

from azurevm import cloud, monitoring, node


ADDRESSES = ['10.42.0.6', '10.42.0.7']  # Outside all slot allocations.


def rules():
    ports = ['9100', '9411-9415']
    for i, (name, source, dest) in enumerate([
        ('scrape', {'sourceAddressPrefixes': ADDRESSES}, ports),
        ('discovery-probe', {'sourceAddressPrefix': 'AzureLoadBalancer'}, ['9415']),
        ('deny-other-scrapes', {'sourceAddressPrefix': '*'}, ports),
    ]):
        yield dict(name=name, properties=dict(direction='Inbound', priority=1010+i, protocol='Tcp',
                   access='Deny' if i == 2 else 'Allow', sourcePortRange='*', destinationAddressPrefix='*',
                   destinationPortRanges=dest, **source))


def agent(config, name, zone):
    # Inherit the existing remote-write settings and bounded self-metric set.
    spec = json.loads(monitoring.agent(config, 'mortise-0'))
    self_job = next(job for job in spec['scrape_configs'] if job['job_name'] == 'agent')
    self_job['static_configs'][0]['labels'].update(role='collector', instance=name, zone=zone)
    spec['global']['external_labels'] = dict(deployment=config['vault'], region=config['location'])
    url = f"http://{node.EXTENSION_IP}:{monitoring.PORTS['azurevm']}/targets"
    spec['scrape_configs'] = [self_job, dict(job_name='fleet', http_sd_configs=[dict(url=url, refresh_interval='15s')])]
    return json.dumps(spec, indent=2)


def install(config, name, zone, instance):
    account = config['storage_id'].split('/')[-1]
    url = f'https://{account}.blob.core.windows.net/collector-election?restype=container&comp=lease'
    client = config['monitoring']['client_id']
    leader = Path(__file__).with_name('leader.py').read_text()
    return f'''test "$(curl -fsS -H Metadata:true --noproxy '*' 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text')" = {instance}
{monitoring.download('prometheus')}
cat >leader.py <<'PYTHON'
{leader}
PYTHON
cat >/etc/blip-metrics/agent.yml <<'CONFIG'
{agent(config, name, zone)}
CONFIG
cat >/etc/systemd/system/blip-collector.service <<'UNIT'
[Unit]
Description=Blip fleet metrics collector
After=network-online.target
Wants=network-online.target
[Service]
DynamicUser=yes
StateDirectory=blip-agent
ExecStart=/usr/bin/python3 -I /opt/tenon/metrics/leader.py {url} {client} /opt/tenon/metrics/prometheus --agent --config.file=/etc/blip-metrics/agent.yml --web.listen-address=127.0.0.1:9095 --storage.agent.path=/var/lib/blip-agent --storage.agent.retention.max-time=2h
Restart=always
RestartSec=5
TimeoutStopSec=10
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now blip-collector
systemctl is-active --quiet blip-collector
'''


def provision(config):
    mon = config['monitoring']
    scope = config['storage_id'] + '/blobServices/default/containers/collector-election'
    if not cloud.arm('GET', scope, cloud.STORAGE):
        cloud.arm('PUT', scope, cloud.STORAGE, {'properties': {'publicAccess': 'None'}})
    cloud.grant(config, scope, mon['principal_id'], 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')

    def create(pair):
        i, address = pair
        name, zone = f'metrics-{i}', str(i + 1)
        tags = {'tenon-deploy': config['vault'], 'tenon-collector': name}
        base = config['rg_id'] + '/providers/Microsoft.'
        nic = base + 'Network/networkInterfaces/' + name + '-nic'
        vm = base + 'Compute/virtualMachines/' + name
        if not cloud.get_resource(nic, cloud.NETWORK, tags, optional=True):
            ip = dict(privateIPAllocationMethod='Static', privateIPAddress=address, subnet=dict(id=config['subnet']),
                      loadBalancerBackendAddressPools=[dict(id=config['egress_pool'])])
            cloud.arm('PUT', nic, cloud.NETWORK, dict(location=config['location'], tags=tags,
                      properties=dict(enableAcceleratedNetworking=True, ipConfigurations=[dict(name='ip', properties=ip)])))
        interface = cloud.get_resource(nic, cloud.NETWORK, tags)
        ip = interface['properties']['ipConfigurations'][0]['properties']
        if ip['privateIPAddress'] != address or ip['subnet']['id'].lower() != config['subnet'].lower():
            raise RuntimeError('unexpected collector interface')
        identity = dict(type='UserAssigned', userAssignedIdentities={mon['identity_id']: {}})
        if not cloud.get_resource(vm, cloud.COMPUTE, tags, optional=True):
            body = node.machine(config, name, 'Standard_D2ds_v6', tags, nic, 'collector', zone, identity, config['image'])
            cloud.arm('PUT', vm, cloud.COMPUTE, body)
        obj = cloud.get_resource(vm, cloud.COMPUTE, tags)
        node.check_attachments(obj, None, nic)
        if not node.has_identity(mon, obj):
            raise RuntimeError('missing collector publisher identity')
        cloud.run_command(vm, install(config, name, zone, obj['properties']['vmId']))

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(create, enumerate(ADDRESSES)))
