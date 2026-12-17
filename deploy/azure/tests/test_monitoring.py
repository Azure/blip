"""Collection on new, replacement and enrolled VMs, without a cloud account."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from azurevm import cloud, metrics, monitoring, node
from monitoring import setup
from tests.test_fleet import cli


class MonitoringTest(unittest.TestCase):
    def test_setup_pins_subscription_and_rejects_wrong_tenant_before_writes(self):
        subscription = str(uuid4())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.deploy.env'
            path.write_text(f'EXPECTED_TENANT={uuid4()}\nSUBSCRIPTION={subscription}\nRESOURCE_GROUP=stable\n'
                            'LOCATION=canadacentral\nMON_RG=monitoring\nMON_NAME=metrics\n')
            self.assertFalse(any(a.startswith('--mon-') for a in cli.deployment_args(path)))
            other = json.dumps({'id': subscription, 'tenantId': str(uuid4())}).encode()
            with patch.object(setup.sys, 'argv', ['setup.py', '--config', str(path)]), \
                    patch.object(subprocess, 'check_output', return_value=other) as run, \
                    patch.object(setup.sys, 'stderr'), self.assertRaises(SystemExit) as exc:
                setup.main()
            self.assertEqual(exc.exception.code, 2)
            run.assert_called_once_with(['az', 'account', 'show', '--subscription', subscription, '--only-show-errors', '-o', 'json'])

    def test_monitoring_preview_refuses_deletion(self):
        az = Mock(side_effect=[True, {'status': 'Succeeded', 'changes': [{'changeType': 'Delete', 'resourceId': 'old'}]}])
        with self.assertRaisesRegex(ValueError, 'deletions'):
            setup.deploy('monitoring', 'metrics', 'canadacentral', az)
        self.assertEqual(az.call_args.args[:3], ('deployment', 'group', 'what-if'))

    def setUp(self):
        self.group = f'/subscriptions/{uuid4()}/resourceGroups/demo'
        self.publisher = self.group + '/providers/Microsoft.ManagedIdentity/userAssignedIdentities/mon-metrics'
        self.monitor = dict(identity_id=self.publisher, client_id=str(uuid4()),
                            write_url='https://test.metrics.ingest.monitor.azure.com/dataCollectionRules/'
                                      'dcr-01234567/streams/Microsoft-PrometheusMetrics/api/v1/write?api-version=2023-04-24')
        self.config = dict(vault='demo-kv', rg_id=self.group, identity_id='controller', replicas=3, location='eastus',
                           image='publisher:offer:sku:latest', ssh='test', storage_gib=128, monitoring=self.monitor)

    def test_coverage_matches_installed_services_and_identity_on_replacement(self):
        for slot, services in [('tenon-0', {'tenon-node', 'tenon-coordinator', 'mortise', 'azurevm'}),
                               ('tenon-3', {'tenon-node'}), ('mortise-3', {'mortise'}), ('blip-2', {'blip'})]:
            with self.subTest(slot=slot):
                config = dict(self.config, zone='2')
                for disk in (None, 'retained'):
                    vm = node.vm_body(config, slot, slot, 'Standard_D4s_v5', {}, 'nic', disk_id=disk)
                    identity = vm['identity']
                    self.assertEqual(identity['userAssignedIdentities'], {self.publisher: {}, 'controller': {}}
                                     if slot == 'tenon-0' else {self.publisher: {}})
                    self.assertEqual('SystemAssigned' in identity['type'], slot != 'tenon-0')
                agent = json.loads(monitoring.agent(config, slot))
                self.assertEqual({j['job_name'] for j in agent['scrape_configs']}, services | {'agent', 'host'})
                snapshot = metrics.inventory(lambda path: [{'metadata': {'name': slot}}] if path.endswith('/azurevms') else [])
                script = monitoring.install(config, slot)
                subprocess.run(['bash', '-n'], check=True, text=True, input=script)
                for job in agent['scrape_configs']:
                    target, = job['static_configs']
                    self.assertEqual(target['labels']['zone'], vm['zones'][0])
                    self.assertEqual(target['labels']['instance'], slot)
                    self.assertIn(f'slot="{slot}",service="{job["job_name"]}"', snapshot)
                    if job['job_name'] in services:
                        self.assertIn(f"{job['job_name']}.service.d/metrics.conf", script)
                        self.assertIn('BLIP_METRICS_PORT=' + target['targets'][0].split(':')[1], script)
                self.assertEqual(agent['remote_write'][0]['azuread']['managed_identity']['client_id'], self.monitor['client_id'])

    def test_existing_fleet_stages_once_per_slot_and_rejects_replacement(self):
        instance = str(uuid4())
        vm = dict(identity={'type': 'SystemAssigned'}, zones=['3'], properties={'vmId': instance})
        slots = [dict(metadata=dict(name='blip-0', uid='uid'), status=dict(machine='blip-0', vmID=instance))]
        controllers = [dict(metadata=dict(name=n, resourceVersion='12'), spec={'script': 'old'})
                       for n in ('blip-scheduler-1', 'mortise-replicas', 'other')]
        changes = []

        def kubectl(k, verb, resource, *args, stdin=None):
            if verb == 'apply':
                self.assertIn('azurevmpools', stdin)
                self.assertIn('azurecontrolplanes', stdin)
            elif verb == 'get':
                return json.dumps({'items': slots if resource == 'azurevms' else controllers})
            elif verb == 'patch':
                change = json.loads(stdin)
                self.assertEqual(change['metadata']['resourceVersion'], '12')
                self.assertEqual(set(change['spec']), {'script'})
                changes.append(args[0])

        def arm(verb, resource, version, body=None):
            if verb == 'GET':
                return {'tags': {'tenon-deploy': 'demo-kv'}, 'properties': {'principalId': 'controller'}}
            self.assertEqual(verb, 'PATCH')
            vm.update(body)

        with tempfile.TemporaryDirectory() as d, patch.object(cli, 'existing', return_value=(self.config, 'kube')), \
                patch.object(cli.admin, '_kubectl', kubectl), patch.object(cloud, 'grant'), \
                patch.object(cloud, 'get_resource', return_value=vm), patch.object(cloud, 'arm', side_effect=arm) as azure, \
                patch.object(cloud, 'run_command') as run:
            path = Path(d) / 'test.json'
            path.write_text(json.dumps(self.monitor))
            args = Mock(vault='demo-kv', rg_id=self.group, monitoring=path, defer_grants=False, update_controllers=True)
            cli.monitor(args)
            self.assertEqual(changes, ['blip-scheduler-1', 'mortise-replicas'])
            self.assertIn(instance, run.call_args.args[1])
            self.assertIn('"zone": "3"', run.call_args.args[1])
            self.assertEqual(vm['identity']['type'], 'SystemAssigned, UserAssigned')
            self.assertIn(self.publisher, vm['identity']['userAssignedIdentities'])
            args.update_controllers = False
            cli.monitor(args)
            self.assertEqual([c.args[0] for c in azure.call_args_list], ['GET', 'PATCH', 'GET'])
            vm['properties']['vmId'] = str(uuid4())
            with self.assertRaisesRegex(ValueError, 'replaced'):
                cli.monitor(args)
            self.assertEqual(run.call_count, 2)
