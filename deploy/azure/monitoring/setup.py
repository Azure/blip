"""Provision the monitoring group or connect existing, linked resources. Run as the Azure deployer."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from deployment_config import deployment_settings


def deploy(group, name, location, az):
    if not az('group', 'exists', '-n', group):
        print(f'Creating {group} in {location}', file=sys.stderr)
        az('group', 'create', '-n', group, '-l', location)
    arguments = ['-g', group, '--name', 'blip-monitoring', '--template-file', str(HERE / 'main.bicep'),
                 '--parameters', 'name=' + name, 'location=' + location]
    preview = az('deployment', 'group', 'what-if', *arguments, '--no-pretty-print', '--result-format', 'ResourceIdOnly')
    if preview.get('status') != 'Succeeded':
        raise ValueError(f'monitoring what-if failed: {preview.get("error")}')
    for change in preview['changes']:
        print(f"{change['changeType']}: {change['resourceId']}", file=sys.stderr)
        if change['changeType'] == 'Delete':
            raise ValueError('refusing a monitoring deployment with deletions')
    az('deployment', 'group', 'create', *arguments)


def destination(workspace, identity, read):
    ingestion = workspace['properties']['defaultIngestionSettings']
    dcr = read(ingestion['dataCollectionRuleResourceId'], '2023-03-11')
    dce = read(ingestion['dataCollectionEndpointResourceId'], '2023-03-11')
    endpoint = dce['properties']['metricsIngestion']['endpoint'].rstrip('/')
    stream = f"{endpoint}/dataCollectionRules/{dcr['properties']['immutableId']}/streams/Microsoft-PrometheusMetrics"
    return dict(identity_id=identity['id'], client_id=identity['properties']['clientId'],
                write_url=stream + '/api/v1/write?api-version=2023-04-24')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', type=Path, default=HERE.parents[2] / '.deploy.env', help='default: repo-root .deploy.env')
    p.add_argument('--group', help='monitoring resource group (defaults to MON_RG or the fleet group)')
    p.add_argument('--central', action='store_true', help='configure private VNet scraping by two dedicated collectors at bootstrap')
    p.add_argument('--name', help='workspace and Grafana name (MON_NAME)')
    p.add_argument('--fleet-group', help='existing Blip resource group (RESOURCE_GROUP)')
    p.add_argument('--location', help='Azure region (LOCATION)')
    p.add_argument('--admin', help='Grafana admin object ID (default: signed-in user in EXPECTED_TENANT)')
    p.add_argument('--viewers', help='object ID of the platform operators group')
    p.add_argument('--existing', action='store_true', help='reuse workspace, Grafana and publisher without ARM deployment')
    p.add_argument('--grafana', help='existing Grafana name if different from workspace')
    p.add_argument('--output', type=Path, default=Path.home() / 'blip-monitoring.json')
    args = p.parse_args()
    settings = deployment_settings(args.config)
    subscription = settings['SUBSCRIPTION']
    for field, key in [('name', 'MON_NAME'), ('fleet_group', 'RESOURCE_GROUP'), ('location', 'LOCATION')]:
        value = getattr(args, field) or settings.get(key)
        if not value:
            p.error(f'set {key} in {args.config} or pass --{field.replace("_", "-")}')
        setattr(args, field, value)
    if args.grafana and not args.existing:
        p.error('--grafana requires --existing')
    args.group = args.group or settings.get('MON_RG') or args.fleet_group

    def az(*command):
        raw = subprocess.check_output(['az', *command, '--subscription', subscription, '--only-show-errors', '-o', 'json'])
        return json.loads(raw.strip() or b'null')

    def check_scope(resource):
        if not resource.lower().startswith(f'/subscriptions/{subscription}/resourcegroups/'):
            raise ValueError(f'resource outside configured subscription: {resource}')

    def get(resource, version):
        check_scope(resource)
        return az('rest', '--method', 'get', '--url', f'https://management.azure.com{resource}?api-version={version}')

    def grant(scope, role, principal, kind='ServicePrincipal'):
        check_scope(scope)
        print(f'{role}: {scope}', file=sys.stderr)
        az('role', 'assignment', 'create', '--scope', scope, '--role', role,
           '--assignee-object-id', principal, '--assignee-principal-type', kind)

    account = az('account', 'show')
    if account['id'].lower() != subscription or account['tenantId'].lower() != settings['EXPECTED_TENANT']:
        p.error('Azure account does not match SUBSCRIPTION and EXPECTED_TENANT')
    print(f"Target: {account['name']} ({subscription}) / {args.location}", file=sys.stderr)
    if not args.admin:
        if account['user']['type'] != 'user':
            p.error('pass --admin USER_OBJECT_ID when using a service principal')
        args.admin = az('rest', '--method', 'get', '--url', 'https://graph.microsoft.com/v1.0/me?$select=id')['id']
    args.admin = str(UUID(args.admin))
    if args.viewers:
        args.viewers = str(UUID(args.viewers))
    fleet = az('group', 'show', '-n', args.fleet_group)['id']
    check_scope(fleet)
    if not args.existing:
        deploy(args.group, args.name, args.location, az)
    base = az('group', 'show', '-n', args.group)['id'] + '/providers/'
    amw = get(base + 'Microsoft.Monitor/accounts/' + args.name, '2023-04-03')
    grafana = get(base + 'Microsoft.Dashboard/grafana/' + (args.grafana or args.name), '2025-08-01')
    identity = get(base + 'Microsoft.ManagedIdentity/userAssignedIdentities/' + args.name + '-metrics', '2023-01-31')
    config = destination(amw, identity, get)
    if args.central:
        config.update(central=True, principal_id=identity['properties']['principalId'])
    principal = grafana['identity']['principalId']
    grant(amw['properties']['defaultIngestionSettings']['dataCollectionRuleResourceId'],
          'Monitoring Metrics Publisher', identity['properties']['principalId'])
    grant(amw['id'], 'Monitoring Data Reader', principal)
    grant(fleet, 'Monitoring Reader', principal)
    grant(grafana['id'], 'Grafana Admin', args.admin, 'User')
    if args.viewers:
        grant(grafana['id'], 'Grafana Viewer', args.viewers, 'Group')
    config.update(grafana=grafana['properties']['endpoint'], prometheus=amw['properties']['metrics']['prometheusQueryEndpoint'],
                  subscription=subscription, group=args.fleet_group, region=args.location)
    args.output.write_text(json.dumps(config, indent=2) + '\n')
    print(config['grafana'])


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f'monitoring setup: {error}')
