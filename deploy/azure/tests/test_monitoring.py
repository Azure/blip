"""Collection on new, replacement and enrolled VMs, without a cloud account."""

import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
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
        for slot, services in [('tenon-0', {'tenon-node'}),
                               ('tenon-3', {'tenon-node'}), ('mortise-3', {'mortise', 'azurevm'}), ('blip-2', {'blip'})]:
            with self.subTest(slot=slot):
                config = dict(self.config, zone='2')
                vm = node.vm_body(config, slot, 'Standard_D4s_v5', {}, 'nic')
                identity = vm['identity']
                self.assertEqual(identity['userAssignedIdentities'], {self.publisher: {}, 'controller': {}}
                                 if slot == 'mortise-3' else {self.publisher: {}})
                self.assertEqual('SystemAssigned' in identity['type'], slot != 'mortise-3')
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
            return metrics.inventory(lambda path: [pool] if path.endswith('/componentpools') else [])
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
            vm = node.vm_body(config, slot, size, {}, 'nic')
            node.check_detach(vm)
            node.check_attachments(vm, None, 'nic')
            storage = vm['properties']['storageProfile']
            self.assertEqual(storage['osDisk']['diffDiskSettings'], {'option': 'Local', 'placement': 'NvmeDisk'})
            self.assertEqual(vm['properties']['osProfile']['computerName'], slot)
            self.assertEqual(storage['diskControllerType'], 'NVMe')
            vm['id'] = f'/group/providers/Microsoft.Compute/virtualMachines/{slot}'
            disk = storage['osDisk']
            disk['name'] = slot + '_OsDisk_1_0000'
            disk['managedDisk']['id'] = '/group/providers/Microsoft.Compute/disks/' + disk['name']
            node.check_attachments(vm, None, 'nic')
            disk['managedDisk']['id'] += '-other'
            with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
                node.check_attachments(vm, None, 'nic')
            with self.assertRaisesRegex(RuntimeError, 'unexpected disk'):
                node.check_attachments(vm, 'old', 'nic')
        with self.assertRaisesRegex(ValueError, 'room for'):
            node.local_size('Standard_D4ds_v6', 200)

    def test_azure_local_nvme_with_synthetic_disk_id(self):
        config = dict(self.config, osDisk=node.LOCAL)
        vm = node.vm_body(config, 'blip-0', 'Standard_D8ds_v6', {}, 'nic')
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

    def test_recovery_pins_one_failed_operation_and_rechecks_before_run(self):
        args = Mock(operation=uuid4(), expected_executor='1'*64, rg_id=self.group, vault='demo-kv')
        plane = dict(metadata=dict(uid='cp'), spec=dict(release='release'))
        op = dict(metadata=dict(name='blip-0', uid=str(args.operation)), status=dict(message='retrying'),
                  spec=dict(request=dict(node='blip-0', uid='slot', instanceUID='instance')))
        target = dict(metadata=dict(uid='slot'), spec=dict(instanceUID='instance'))
        instance = str(uuid4())
        worker = dict(metadata=dict(name='mortise-7', uid='m'), spec=dict(osDisk=node.LOCAL),
                      status=dict(vmID=instance, phase='Ready', running=dict(azurevm=args.expected_executor),
                                  executor=dict(at=time.time(), vmID=instance, sha=args.expected_executor)))
        self.enterContext(patch.object(cloud, 'get_resource'))
        self.enterContext(patch.object(cli.operations, 'check_instance'))
        self.enterContext(patch.object(cli, 'az'))
        self.enterContext(patch.object(cloud, 'binary_url', return_value='https://example.org'))
        run = self.enterContext(patch.object(cloud, 'run_command'))
        kube = self.enterContext(patch.object(cli.fabric, 'kubectl'))
        reads = list(map(json.dumps, [plane, dict(items=[op]), target]))
        initial = reads + [json.dumps(dict(items=[worker]))]
        kube.side_effect = initial + [json.dumps(plane), json.dumps(dict(items=[]))]
        with self.assertRaisesRegex(ValueError, 'specified failed operation'):
            cli.recover_operation([], args)
        run.assert_not_called()
        kube.side_effect = initial + reads
        cli.recover_operation([], args)
        rid, script = run.call_args.args
        self.assertTrue(rid.endswith('/mortise-7'))
        subprocess.run(['bash', '-n'], input=script, text=True, check=True)
        self.assertIn(f'controller.main(["release", "blip-0", "{args.operation}"])', script)
        self.assertNotIn('systemctl restart', script)
        self.assertTrue(all(call.args[1] == 'get' for call in kube.call_args_list))
