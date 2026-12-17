"""Collection on new, replacement and enrolled VMs, without a cloud account."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from azurevm import cloud, metrics, monitoring, node
from tests.test_fleet import cli


class MonitoringTest(unittest.TestCase):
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
        machine = 'blip-0-' + uuid4().hex
        vm = dict(identity={'type': 'SystemAssigned'}, location='canadacentral', zones=['3'], properties={'vmId': instance})
        slots = [dict(metadata=dict(name='blip-0', uid='uid'), status=dict(machine=machine, vmID=instance))]
        role = dict(metadata=dict(resourceVersion='7'), rules=[dict(apiGroups=['other.io'], resources=['other'], verbs=['get'])])
        controllers = [dict(metadata=dict(name=n, resourceVersion='12'), spec={'script': 'old'})
                       for n in ('blip-scheduler-1', 'mortise-replicas', 'other')]
        changes = []

        def kubectl(k, verb, resource, *args, stdin=None):
            self.assertEqual(k, 'kube')
            if resource == 'tenonroles':
                if verb == 'get':
                    return json.dumps(role)
                change = json.loads(stdin)
                self.assertEqual(change['metadata']['resourceVersion'], '7')
                self.assertEqual(change['rules'][0], role['rules'][0])
                self.assertEqual(change['rules'][1]['resources'], ['azurevmpools', 'azurecontrolplanes'])
                role.update(change)
            elif verb == 'get':
                return json.dumps({'items': slots if resource == 'azurevms' else controllers})
            elif verb == 'patch':
                change = json.loads(stdin)
                self.assertEqual(change['metadata']['resourceVersion'], '12')
                self.assertEqual(set(change['spec']), {'script'})
                changes.append(args[0])

        def arm(verb, resource, version, body=None):
            if verb == 'GET':
                if resource.endswith('accounts/mon'):
                    return {'properties': {'defaultIngestionSettings': dict(dataCollectionRuleResourceId='rule',
                                                                            dataCollectionEndpointResourceId='endpoint')}}
                if resource.endswith('/mon-metrics'):
                    return {'id': self.publisher, 'properties': {'clientId': self.monitor['client_id']}}
                if resource == 'rule':
                    return {'properties': {'immutableId': 'dcr-01234567'}}
                if resource == 'endpoint':
                    return {'properties': {'metricsIngestion': {'endpoint': 'https://test.metrics.ingest.monitor.azure.com'}}}
                return {'tags': {'tenon-deploy': 'demo-kv'}, 'properties': {'principalId': 'controller'}}
            self.assertEqual(verb, 'PATCH')
            self.assertTrue(resource.endswith('/' + machine))
            vm.update(body)

        with tempfile.TemporaryDirectory() as d, patch.object(cli, 'existing', side_effect=AssertionError), \
                patch.object(cli.admin, '_kubectl', kubectl), patch.object(cloud, 'grant'), \
                patch.object(cloud, 'get_resource', return_value=vm), patch.object(cloud, 'arm', side_effect=arm) as azure, \
                patch.object(cloud, 'run_command') as run:
            path = Path(d) / 'test.json'
            path.write_text(json.dumps(self.monitor))
            args = Mock(vault='demo-kv', rg_id=self.group, kubeconfig='kube', workspace=['demo', 'mon'], monitoring=None,
                        defer_grants=False, update_controllers=True)
            cli.monitor(args)
            self.assertEqual(changes, ['blip-scheduler-1', 'mortise-replicas'])
            self.assertTrue(run.call_args.args[0].endswith('/' + machine))
            self.assertIn(self.monitor['write_url'], run.call_args.args[1])
            self.assertIn(instance, run.call_args.args[1])
            self.assertIn('"region": "canadacentral"', run.call_args.args[1])
            self.assertIn('"zone": "3"', run.call_args.args[1])
            self.assertEqual(vm['identity']['type'], 'SystemAssigned, UserAssigned')
            self.assertIn(self.publisher, vm['identity']['userAssignedIdentities'])
            args.update_controllers = False
            args.workspace, args.monitoring = None, path
            cli.monitor(args)
            self.assertEqual(sum(c.args[0] == 'PATCH' for c in azure.call_args_list), 1)
            self.assertEqual(len(role['rules']), 2)
            vm['properties']['vmId'] = str(uuid4())
            with self.assertRaisesRegex(ValueError, 'replaced'):
                cli.monitor(args)
            self.assertEqual(run.call_count, 2)
