"""Provision the monitoring group or connect existing, linked resources. Run as the Azure deployer."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def az(*args):
    return json.loads(subprocess.check_output(['az', *args, '--only-show-errors', '-o', 'json']) or b'null')


def get(resource, version):
    return az('rest', '--method', 'get', '--url', f'https://management.azure.com{resource}?api-version={version}')


def grant(scope, role, principal, kind='ServicePrincipal'):
    print(f'{role}: {scope}', file=sys.stderr)
    az('role', 'assignment', 'create', '--scope', scope, '--role', role,
       '--assignee-object-id', principal, '--assignee-principal-type', kind)


def destination(workspace, identity, read=get):
    ingestion = workspace['properties']['defaultIngestionSettings']
    dcr = read(ingestion['dataCollectionRuleResourceId'], '2023-03-11')
    dce = read(ingestion['dataCollectionEndpointResourceId'], '2023-03-11')
    endpoint = dce['properties']['metricsIngestion']['endpoint'].rstrip('/')
    stream = f"{endpoint}/dataCollectionRules/{dcr['properties']['immutableId']}/streams/Microsoft-PrometheusMetrics"
    return dict(identity_id=identity['id'], client_id=identity['properties']['clientId'],
                write_url=stream + '/api/v1/write?api-version=2023-04-24')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--group', required=True, help='existing monitoring resource group')
    p.add_argument('--name', required=True, help='workspace and Grafana name')
    p.add_argument('--fleet-group', required=True, help='existing Blip resource group')
    p.add_argument('--location', required=True)
    p.add_argument('--admin', required=True, help='object ID of the Grafana provisioning user')
    p.add_argument('--viewers', help='object ID of the platform operators group')
    p.add_argument('--existing', action='store_true', help='reuse workspace, Grafana and publisher without ARM deployment')
    p.add_argument('--grafana', help='existing Grafana name if different from workspace')
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    base = az('group', 'show', '-n', args.group)['id'] + '/providers/'
    fleet = az('group', 'show', '-n', args.fleet_group)['id']
    if not args.existing:
        if args.grafana:
            p.error('--grafana requires --existing')
        az('deployment', 'group', 'create', '-g', args.group, '--name', 'blip-monitoring',
           '--template-file', str(Path(__file__).with_name('main.bicep')), '--parameters',
           'name=' + args.name, 'location=' + args.location)
    amw = get(base + 'Microsoft.Monitor/accounts/' + args.name, '2023-04-03')
    grafana = get(base + 'Microsoft.Dashboard/grafana/' + (args.grafana or args.name), '2025-08-01')
    identity = get(base + 'Microsoft.ManagedIdentity/userAssignedIdentities/' + args.name + '-metrics', '2023-01-31')
    config = destination(amw, identity)
    principal = grafana['identity']['principalId']
    grant(amw['properties']['defaultIngestionSettings']['dataCollectionRuleResourceId'],
          'Monitoring Metrics Publisher', identity['properties']['principalId'])
    grant(amw['id'], 'Monitoring Data Reader', principal)
    grant(fleet, 'Monitoring Reader', principal)
    grant(grafana['id'], 'Grafana Admin', args.admin, 'User')
    if args.viewers:
        grant(grafana['id'], 'Grafana Viewer', args.viewers, 'Group')
    config.update(grafana=grafana['properties']['endpoint'], prometheus=amw['properties']['metrics']['prometheusQueryEndpoint'],
                  subscription=fleet.split('/')[2], group=args.fleet_group, region=args.location)
    args.output.write_text(json.dumps(config, indent=2) + '\n')
    print(config['grafana'])


if __name__ == '__main__':
    main()
