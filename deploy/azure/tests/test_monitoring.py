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

    def test_capacity_exports_mortise_estimates_and_omits_missing_demand(self):
        policy = dict(minReplicas=3, maxReplicas=8, observeOnly=True)
        obs = dict(coverage=1, utilization=.81, forecast=5.5, at=1000, runway=-1)
        rec = dict(replicas=7, ready=True, reason='Forecast')
        state = dict(observation=obs, recommendation=rec)
        pool = dict(spec=dict(role='tenon', replicas=6, autoscaling=policy), status=dict(autoscaling=state))
        def render():
            return metrics.inventory(lambda path: [pool] if path.endswith('/azurevmpools') else [])
        snapshot = render()
        self.assertIn('blip_azure_pool_autoscaling_enabled{pool="tenon"} 0', snapshot)
        self.assertIn('blip_azure_pool_forecast{pool="tenon"} 5.5', snapshot)
        self.assertIn('blip_azure_pool_recommendation_info{pool="tenon",reason="Forecast"} 1', snapshot)
        self.assertNotIn('capacity_exhaustion', snapshot)
        obs['coverage'] = .5
        self.assertNotIn('blip_azure_pool_forecast', render())
        del pool['spec']['autoscaling']
        self.assertNotIn('blip_azure_pool_recommended', render())

    def test_ephemeral_vm_has_no_managed_attachments(self):
        for slot, size in [('tenon-1', 'Standard_D4ds_v6'), ('mortise-3', 'Standard_D4ds_v6'), ('blip-0', 'Standard_D8ds_v6')]:
            config = dict(self.config, osDisk=node.LOCAL)
            vm = node.vm_body(config, slot + '-new', slot, size, {}, 'nic')
            node.check_detach(vm)
            node.check_attachments(vm, None, 'nic')
            storage = vm['properties']['storageProfile']
            self.assertEqual(storage['osDisk']['diffDiskSettings'], {'option': 'Local', 'placement': 'NvmeDisk'})
            self.assertEqual(vm['properties']['osProfile']['computerName'], slot)
            self.assertEqual(storage['diskControllerType'], 'NVMe')
            with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
                node.check_attachments(vm, 'old', 'nic')
        with self.assertRaisesRegex(ValueError, 'room for'):
            node.local_size('Standard_D4ds_v6', 200)

    def test_azure_local_nvme_with_synthetic_disk_id(self):
        config = dict(self.config, osDisk=node.LOCAL)
        vm = node.vm_body(config, 'blip-0-new', 'blip-0', 'Standard_D8ds_v6', {}, 'nic')
        compute = self.group + '/providers/Microsoft.Compute'
        vm['id'] = compute + '/virtualMachines/blip-0-new'
        disk = vm['properties']['storageProfile']['osDisk']
        disk['name'] = 'blip-0-new_OS__1_abc'
        disk['managedDisk']['id'] = (compute + '/disks/' + disk['name']).upper()
        node.check_attachments(vm, None, 'nic')
        with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
            node.check_attachments(vm, None, 'other-nic')
        with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
            node.check_attachments(vm, disk['managedDisk']['id'], 'nic')
        vm['id'] = compute + '/virtualMachines/mortise-3-' + 'a' * 32
        disk['name'] = 'mortise-3-' + 'a' * 31 + 'OS__1_' + 'b' * 32
        disk['managedDisk']['id'] = compute + '/disks/' + disk['name']
        node.check_attachments(vm, None, 'nic')
        disk['managedDisk']['id'] = compute.replace('/demo/', '/other/') + '/disks/' + disk['name']
        with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
            node.check_attachments(vm, None, 'nic')
        disk['managedDisk']['id'] = compute + '/disks/blip-0-osdisk'
        with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
            node.check_attachments(vm, None, 'nic')

    def test_recovery_preserves_release_pins_and_rechecks_operation(self):
        args = Mock(operation=uuid4(), expected_executor='1' * 64, rg_id=self.group, vault='demo-kv')
        plane = dict(metadata=dict(uid='cp', resourceVersion='3'), spec=dict(release='old'),
                     status=dict(currentUID='rel', currentRelease='old', sequence=20))
        op = dict(metadata=dict(uid=str(args.operation)), spec=dict(request=dict(
            node='blip-0', action='Attach', osDisk=node.LOCAL, sequence=20)))
        old = dict(metadata=dict(uid='rel'), spec=dict(tenon='a'*64, blip='b'*64, mortise='c'*64, azurevm=args.expected_executor))
        seed = dict(metadata=dict(uid='seed'), status=dict(machine='tenon-0', vmID=str(uuid4()),
                    running=dict(azurevm=args.expected_executor), executor=dict(sha=args.expected_executor)))
        self.enterContext(patch.object(cli, 'existing', return_value=(self.config, 'kube')))
        self.enterContext(patch.object(cloud, 'get_resource'))
        self.enterContext(patch.object(cli.operations, 'check_instance'))
        self.enterContext(patch.object(cloud, 'storage_key', return_value='test'))
        self.enterContext(patch.object(cli, 'az'))
        self.enterContext(patch.object(cloud, 'binary_url', return_value='https://example.org'))
        create = self.enterContext(patch.object(cli.fabric, 'ensure'))
        run = self.enterContext(patch.object(cloud, 'run_command'))
        kube = self.enterContext(patch.object(cli.admin, '_kubectl'))
        reads = [json.dumps(x) for x in [plane, op, old, seed, plane]]
        kube.side_effect = reads + [json.dumps(dict(op, metadata=dict(uid=str(uuid4()))))]
        with self.assertRaisesRegex(ValueError, 'pending local NVMe Attach'):
            cli.recover_attach(args)
        run.assert_not_called()
        kube.side_effect = reads + [json.dumps(op), 'patched']
        cli.recover_attach(args)
        script = run.call_args.args[1]
        subprocess.run(['bash', '-n'], input=script, text=True, check=True)
        release = create.call_args.args[1][0]
        self.assertEqual(release['spec'], {**old['spec'], 'azurevm': node.bundle()[0], 'from': 'old'})
        self.assertEqual(json.loads(kube.call_args.args[-1]), dict(metadata=dict(resourceVersion='3'),
                                                                   spec=dict(release=release['metadata']['name'])))
        self.assertIn('systemd-run --collect --uid=azurevm', script)
        self.assertNotIn('systemctl restart', script)

    def test_live_templates_commit_together_without_touching_machines(self):
        plane = dict(metadata=dict(name='default', uid='cp', resourceVersion='10'), spec=dict(release='current'),
                     status=dict(currentRelease='current', currentUID='release', vmTemplateVersion=1, phase='Ready'))
        release = dict(metadata=dict(uid='release'), spec=dict(azurevm=node.bundle()[0]))
        pools = [dict(metadata=dict(name='storage', uid='uid', resourceVersion='17'),
                      spec=dict(role='tenon', size='Standard_D4ds_v5', replicas=7, zones=['3', '1']))]
        role = dict(metadata=dict(resourceVersion='7'), rules=[dict(apiGroups=['other.io'], resources=['other'], verbs=['get'])])
        roles = {name: dict(role) for name in ('azurevm-controller', 'azure-rollout')}
        controllers = [dict(metadata=dict(name=n, resourceVersion='12'), spec={'script': 'old'})
                       for n in ('blip-scheduler-1', 'mortise-replicas', 'other', 'azure-rollout', 'azure-blip-health')]
        changes, schemas, transactions = [], [], []

        def kubectl(k, verb, resource, *args, stdin=None):
            self.assertEqual(k, 'kube')
            if verb == 'apply':
                schemas.append(stdin)
            elif verb == 'create':
                self.assertEqual(args[0], '/apis/tenon.io/v1/transactions')
                writes = json.loads(stdin)['writes']
                transactions.append(writes)
                for w, obj in zip(writes, [*pools, plane], strict=True):
                    self.assertEqual(w['name'], obj['metadata']['name'])
                    self.assertEqual(w['patch']['metadata']['resourceVersion'], obj['metadata']['resourceVersion'])
                    obj['spec'].update(w['patch']['spec'])
            elif resource == 'tenonroles':
                if verb == 'get':
                    return json.dumps(roles[args[0]])
                change = json.loads(stdin)
                self.assertEqual(change['metadata']['resourceVersion'], '7')
                self.assertEqual(change['rules'][0], role['rules'][0])
                roles[args[0]].update(change)
            elif verb == 'get':
                return json.dumps({'azurecontrolplane': plane, 'azurerelease': release, 'azurevmpools': {'items': pools},
                                   'controllers.mortise.tenon.io': {'items': controllers}}[resource])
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
            self.fail('unexpected ARM write')

        with tempfile.TemporaryDirectory() as d, patch.object(cli, 'existing', side_effect=AssertionError), \
                patch.object(cli.admin, '_kubectl', kubectl), patch.object(cloud, 'grant'), \
                patch.object(cloud, 'arm', side_effect=arm), \
                patch.object(cloud, 'run_command') as run:
            path = Path(d) / 'test.json'
            path.write_text(json.dumps(self.monitor))
            args = Mock(vault='demo-kv', rg_id=self.group, kubeconfig='kube', workspace=['demo', 'mon'], monitoring=None,
                        defer_grants=False, update_controllers=True, local_nvme=True)
            cli.monitor(args)
            self.assertEqual(changes, ['blip-scheduler-1', 'mortise-replicas', 'azure-rollout', 'azure-blip-health'])
            self.assertEqual(len(schemas), 5)
            self.assertIn('kind: TenonStream', schemas[3])
            self.assertIn('name: azure-capacity', schemas[4])
            self.assertIn('tenonstreams/records', roles['azure-rollout']['rules'][2]['resources'])
            self.assertEqual(transactions[0][0]['patch']['spec'], dict(size='Standard_D4ds_v6', osDisk=node.LOCAL))
            self.assertEqual(plane['spec']['monitoring'], monitoring.desired(self.config))
            args.update_controllers = False
            args.workspace, args.monitoring = None, path
            cli.monitor(args)
            self.assertEqual(len(transactions), 1)
            self.assertEqual(len(roles['azurevm-controller']['rules']), 3)
            self.assertIn('nodecapacity', roles['azurevm-controller']['rules'][2]['resources'])
            release['spec']['azurevm'] = 'old'
            with self.assertRaisesRegex(ValueError, 'make release'):
                cli.monitor(args)
            run.assert_not_called()
