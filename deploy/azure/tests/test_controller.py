"""AzureOperation claims, replica failover and recovery gates, without live Azure."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Barrier
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from azurevm import cloud, controller, guest, node, operations
from tests.test_provision import CONFIG


class FailoverTest(unittest.TestCase):
    def test_measurement_retry_is_pinned_to_instance(self):
        vm = slot(0)
        fresh = deepcopy(vm)
        fresh['metadata']['resourceVersion'] = '2'
        with patch.object(controller, 'exchange', return_value={'tenon_api_reads_running': 5}) as probe:
            with patch.object(controller, 'request', side_effect=[controller.Conflict(), fresh, {}]) as api:
                controller.sample_node(None, vm)
                self.assertEqual(probe.call_args.args[1:3], (node.private_ip('tenon-0'), '/tenon/admin/capacity'))
                patch_body = api.call_args.args[2]
                self.assertEqual(patch_body['metadata']['resourceVersion'], '2')
                self.assertEqual(patch_body['status']['tenon']['vmID'], vm['status']['vmID'])
            fresh['status']['vmID'] = 'replacement'
            with patch.object(controller, 'request', side_effect=[controller.Conflict(), fresh]) as api:
                controller.sample_node(None, vm)
                self.assertEqual(api.call_count, 2)

    def test_retry_transport_or_unavailable_but_not_precondition(self):
        self.enterContext(patch.object(controller, '_endpoints', node.SEEDS))
        with patch.object(controller, 'exchange', side_effect=[TimeoutError(), controller.HTTPException(),
                                                               {'ready': True}]) as exchange:
            self.assertEqual(controller.request(None, '/test'), {'ready': True})
            self.assertEqual([c.args[1] for c in exchange.call_args_list], list(node.SEEDS))
        with patch.object(controller, 'exchange', side_effect=RuntimeError('409')) as exchange:
            with self.assertRaisesRegex(RuntimeError, '409'):
                controller.request(None, '/test', {})
            self.assertEqual(exchange.call_count, 1)
            self.assertEqual(exchange.call_args.args[1], node.SEEDS[2])
        with patch.object(controller, 'exchange', side_effect=[TimeoutError(), None]) as exchange:
            self.assertIsNone(controller.request(None, '/test'))
            self.assertEqual([c.args[1] for c in exchange.call_args_list], [node.SEEDS[2], node.SEEDS[0]])


def slot(n, role='tenon'):
    name = f'{role}-{n}'
    return {'metadata': {'name': name, 'uid': str(uuid4()), 'resourceVersion': '1'},
            'spec': {'role': role, 'size': 'Standard_D2s_v5', 'pool': role, 'poolUID': role + '-uid',
                     'zone': str(n % 3 + 1)},
            'status': {'machine': name, 'vmID': str(uuid4()), 'privateIP': node.private_ip(name)}}


def operation(vm, action, **fields):
    req = dict(action=action, sequence=12, uid=vm['metadata']['uid'], node=vm['metadata']['name'],
               **vm['spec'], **vm['status'], **fields)
    return {'metadata': {'name': 'current', 'uid': str(uuid4()), 'resourceVersion': '1'},
            'spec': {'request': req}, 'status': {}}


class ControllerTest(unittest.TestCase):
    def setUp(self):
        self.vm = slot(1)
        self.op = operation(self.vm, 'Drain')
        self.execute = self.enterContext(patch.object(operations, 'execute', return_value={'ok': True}))
        self.enterContext(patch.object(controller, 'request', side_effect=self.api))
        self.pool = self.enterContext(ThreadPoolExecutor(3))

    def sync(self, n):
        jobs = {}
        controller.sync(None, {'ordinal': n}, self.pool, jobs)
        for job in jobs.values():
            job.result(timeout=5)

    def api(self, tls, path, body=None):
        if path == controller.ACTIONS:
            return {'metadata': {}, 'items': [deepcopy(self.op)]}
        if path == controller.VMS + '/' + self.vm['metadata']['name']:
            return self.vm
        if path == controller.VMS:
            return {'metadata': {'continue': 'next'}, 'items': []}
        if path == controller.VMS + '?continue=next':
            return {'metadata': {}, 'items': [self.vm]}
        self.assertEqual(path, controller.ACTIONS + '/current')
        if body:
            self.assertEqual(body['metadata'], {k: self.op['metadata'][k] for k in ('uid', 'resourceVersion')})
            self.op['metadata']['resourceVersion'] = str(int(body['metadata']['resourceVersion']) + 1)
            self.op.setdefault('status', {}).update(body['status'])
        return deepcopy(self.op)

    def test_target_exclusion_lease_and_takeover(self):
        self.sync(1)
        self.execute.assert_not_called()
        self.op['status'] = {'holder': 'tenon-2', 'until': time.time() + 10}
        self.sync(0)
        self.execute.assert_not_called()
        self.op['status']['until'] = 0
        self.sync(0)
        self.assertEqual(self.execute.call_args.args[2], [self.vm])
        self.assertEqual(self.op['status']['holder'], 'tenon-0')
        self.assertTrue(self.op['status']['result']['ok'])
        self.sync(2)
        self.execute.assert_called_once()

    def test_fenced_before_azure_write_and_result(self):
        def replaced(*args):
            self.op['metadata']['uid'] = str(uuid4())
            cloud.before_write.get()()

        self.execute.side_effect = replaced
        with self.assertLogs(level='ERROR'), self.assertRaisesRegex(RuntimeError, 'lost AzureOperation'):
            self.sync(0)
        self.assertIsNone(cloud.before_write.get())
        self.assertNotIn('result', self.op['status'])

    def test_lost_claim_fences_storage_removal(self):
        def replaced(config, op, slots, ready, maintenance, authorize, remove, blip):
            authorize(storageID=2003)
            self.op['status']['claim'] = 'another-owner'
            remove(2003, '10.42.0.14:7000')

        self.execute.side_effect = replaced
        with self.assertLogs(level='ERROR'), self.assertRaisesRegex(RuntimeError, 'lost AzureOperation'):
            self.sync(0)
        self.assertEqual(self.op['status']['storageID'], 2003)

    def test_denied_operation_reports_controller_grant_and_retries(self):
        for code, path, grant in (
                ('Forbidden', '/keys/tenon-peer/version/sign', 'Key Vault Crypto User on tenon-peer'),
                ('Forbidden', '/keys/tenon-worker/version/sign', 'Key Vault Crypto User on tenon-worker'),
                ('Forbidden', '/keys/tenon-edge/version/sign', 'Key Vault Crypto User on tenon-edge'),
                ('Forbidden', '/secrets/tenon-replica-2', 'Key Vault Secrets User on tenon-replica-2'),
                ('Forbidden', '/secrets/tenon-blip-1', 'Key Vault Secrets User on tenon-blip-1'),
                ('Forbidden', '/secrets/tenon-mortise-0', 'Key Vault Secrets User on tenon-mortise-0'),
                ('AuthorizationFailed', '/subscriptions/sub/virtualMachines', 'Virtual Machine Contributor'),
                ('LinkedAuthorizationFailed', '/subscriptions/sub/virtualMachines/tenon-0', 'Managed Identity Operator')):
            self.op = operation(self.vm, 'Enroll')
            self.execute.side_effect = cloud.AzureError(403, code, path)
            with self.subTest(path=path), self.assertLogs(level='ERROR'):
                self.sync(0)
                status = self.op['status']
                self.assertIn(grant, status['message'])
                self.assertNotIn(path, status['message'])
                self.assertNotIn('result', status)
                self.assertGreater(status['until'], time.time())

    def test_concurrent_claims_are_independent_and_only_for_safe_actions(self):
        slots = {f'tenon-{n}': slot(n) for n in range(1, 7)}
        ops = {}
        for name, action in zip(slots, ('Enroll', 'Stage', 'Stage', 'Enroll', 'Activate', 'Drain')):
            op = ops[name] = operation(slots[name], action)
            op['metadata']['name'] = name
        ops['tenon-2']['spec']['request']['node'] = 'tenon-3'

        def api(tls, path, body=None):
            if path == controller.ACTIONS:
                return {'metadata': {}, 'items': deepcopy(list(ops.values()))}
            parent, name = path.rsplit('/', 1)
            if parent == controller.VMS:
                return slots[name]
            self.assertEqual(parent, controller.ACTIONS)
            op = ops[name]
            if body:
                op.setdefault('status', {}).update(body['status'])
            return deepcopy(op)

        rendezvous = Barrier(2, timeout=3)

        def work(cfg, op, vms, *args):
            name = op['metadata']['name']
            self.assertEqual(vms, [slots[name]])
            if name == 'tenon-3':
                ops[name]['status']['claim'] = 'new-owner'
            rendezvous.wait()
            cloud.before_write.get()()
            return {'machine': name}

        jobs = {}
        self.execute.side_effect = work
        with patch.object(controller, 'request', side_effect=api), self.assertLogs(level='ERROR'):
            controller.sync(None, {'ordinal': 0}, self.pool, jobs)
            self.assertEqual(set(jobs), {'tenon-3', 'tenon-4'})
            with self.assertRaisesRegex(RuntimeError, 'lost AzureOperation'):
                jobs['tenon-3'].result(timeout=5)
            jobs['tenon-4'].result(timeout=5)
        self.assertNotIn('result', ops['tenon-3']['status'])
        self.assertEqual(ops['tenon-4']['status']['result'], {'machine': 'tenon-4'})


class OperationTest(unittest.TestCase):
    def setUp(self):
        self.config = dict(CONFIG, cells=2)
        self.slots = [slot(n) for n in range(4)] + [slot(3, 'mortise'), slot(0, 'blip')]
        st = self.slots[-1]['status']
        at = int(time.time())
        st['blip'] = dict(tenantUID='infra', vmID=st['vmID'], at=at, since=at - 60, expires=at + 40)
        self.inventory = {}
        for vm in self.slots:
            name = vm['metadata']['name']
            tags, _, disk, nic = operations.ownership(CONFIG, name, vm['metadata']['uid'])
            tags['tenon-installed'] = vm['status']['vmID']
            az = node.vm_body(dict(CONFIG, zone=vm['spec']['zone']), name, name, vm['spec']['size'], tags, nic)
            az['properties']['vmId'] = tags['tenon-installed']
            az['properties']['storageProfile']['osDisk']['managedDisk']['id'] = disk
            self.inventory[vm['status']['machine']] = az
        self.ready = Mock(return_value=True)
        self.blip = Mock()
        addresses = [node.private_ip(f'tenon-{n}') + ':7000' for n in range(4)]
        self.maintenance = Mock(return_value={'ready': True, 'members': [addresses, addresses[:]]})
        self.enterContext(patch.object(operations, 'inventory', side_effect=lambda _: self.inventory.copy()))
        self.enterContext(patch.object(time, 'sleep'))
        self.enterContext(patch.object(time, 'monotonic', side_effect=range(100)))

    def check(self):
        return operations.check(self.config, self.slots, self.ready, self.maintenance, 2, 6)

    def execute(self, op, authorize=None, remove=None):
        return operations.execute(self.config, op, self.slots, self.ready, self.maintenance, authorize, remove, self.blip)

    def test_recovery_checks_all_nodes_voters_and_cells(self):
        self.assertEqual(self.check(), {'samples': 3})
        self.assertEqual(self.ready.call_count, 21)
        self.maintenance.return_value['members'][1].pop()
        with self.assertRaisesRegex(RuntimeError, 'membership'):
            self.check()
        self.maintenance.return_value = {'ready': True}
        with self.assertRaisesRegex(RuntimeError, 'membership'):
            self.check()
        self.maintenance.return_value = {'ready': False}
        with self.assertRaisesRegex(RuntimeError, 'recover'):
            self.check()

    def test_missing_replica_identity_blocks_disruption(self):
        del self.inventory['tenon-2']['identity']
        with self.assertRaisesRegex(RuntimeError, 'controller identity'):
            self.check()
        self.ready.assert_not_called()

    def test_blip_lease_fences_disruption_and_allows_authorized_drain_replay(self):
        vm = self.slots[-1]
        op = operation(vm, 'Drain')
        authorize = Mock()
        beat = vm['status']['blip']
        with patch.object(operations, 'check_handoff', return_value={'disk': 'd', 'nic': 'n'}), patch.object(
                cloud, 'get_resource', return_value=self.inventory['blip-0']), patch.object(cloud, 'run_command') as run:
            for invalid in ({'vmID': 'prior'}, {'tenantUID': ''}, {'expires': time.time()}, {'at': beat['since'] - 1}):
                with patch.dict(beat, invalid), self.assertRaisesRegex(RuntimeError, 'Blip readiness'):
                    self.execute(op, authorize)
            del vm['status']['blip']
            with self.assertRaisesRegex(RuntimeError, 'Blip readiness'):
                self.check()
            authorize.assert_not_called()
            self.blip.drain.assert_not_called()
            run.assert_not_called()
            op['status']['authorized'] = True
            self.assertEqual(self.execute(op, authorize)['drained'], vm['status']['vmID'])
            self.blip.drain.assert_called_once()

    def test_takeover_refreshes_authorization_unless_finishing_a_drain(self):
        vm = self.slots[1]
        op = operation(vm, 'Drain')
        op['status'] = {'authorized': True}
        authorize = Mock()
        self.maintenance.return_value = {'ready': False}
        with patch.object(operations, 'check_handoff', return_value={'disk': 'd', 'nic': 'n'}), patch.object(
                cloud, 'get_resource', return_value=self.inventory['tenon-1']), patch.object(
                cloud, 'run_command') as run:
            with self.assertRaisesRegex(RuntimeError, 'recover'):
                self.execute(op, authorize)
            run.assert_not_called()
            self.ready.return_value = False
            result = self.execute(op, authorize)
            self.assertEqual(result['drained'], vm['status']['vmID'])
            run.assert_called_once()
            authorize.assert_not_called()

    def test_drain_requires_owned_persistent_resources(self):
        vm = self.slots[0]
        op = operation(vm, 'Drain')
        op['status'] = {}
        authorize = Mock()
        for bad in ('disks/', 'networkInterfaces/'):
            def lookup(rid, api, tags, **kwargs):
                if bad in rid:
                    raise RuntimeError('ownership mismatch')
                return self.inventory['tenon-0']

            with patch.object(cloud, 'get_resource', side_effect=lookup), patch.object(cloud, 'run_command') as run:
                with self.assertRaisesRegex(RuntimeError, 'ownership'):
                    self.execute(op, authorize)
                run.assert_not_called()
                authorize.assert_not_called()

    def test_resize_checks_retained_disk_before_drain(self):
        vm = self.slots[1]
        _, rid, disk, nic = operations.ownership(self.config, 'tenon-1', vm['metadata']['uid'])
        resources = {rid: self.inventory['tenon-1'],
                     disk: {'managedBy': rid, 'sku': {'name': 'Premium_LRS'}, 'properties': {'uniqueId': 'os'}},
                     nic: {'properties': {'virtualMachine': {'id': rid}, 'resourceGuid': 'interface'}}}
        authorize = Mock()
        with patch.object(cloud, 'get_resource', side_effect=lambda i, *a, **k: resources[i]), patch.object(
                cloud, 'run_command') as run:
            with self.assertRaisesRegex(RuntimeError, 'Premium SSD'):
                self.execute(operation(vm, 'Drain', newSize='Standard_D8_v5'), authorize)
            authorize.assert_not_called()
            run.assert_not_called()
            for sku, size in [('Premium_LRS', 'Standard_D4ds_v5'), ('Premium_LRS', 'Standard_DS3_v2'),
                              ('StandardSSD_LRS', 'Standard_D8_v5')]:
                resources[disk]['sku']['name'] = sku
                result = self.execute(operation(vm, 'Drain', newSize=size), authorize)
                self.assertEqual(result['resources']['disk'], 'os')

    def test_retire_storage_replays_exact_id_then_waits_for_every_cell(self):
        vm = self.slots[3]
        op = operation(vm, 'Drain', remove=True)
        tags, rid, disk, nic = operations.ownership(self.config, 'tenon-3', vm['metadata']['uid'])
        resources = {rid: self.inventory['tenon-3'],
                     disk: {'managedBy': rid, 'properties': {'uniqueId': 'os'}},
                     nic: {'properties': {'virtualMachine': {'id': rid}, 'resourceGuid': 'interface'}}}
        addresses = self.maintenance.return_value['members']

        def authorize(**fields):
            op['status'].update(authorized=True, **fields)

        def partial(member, address):
            withdraw.assert_called_once_with(self.config | {'zone': vm['spec']['zone']}, nic, tags, 'tenon-3', withdrawing=True)
            self.assertEqual(member, 2003)
            self.assertEqual(address, node.private_ip('tenon-3') + ':7000')
            self.assertEqual(op['status']['storageID'], member)
            addresses[0].remove(address)
            raise TimeoutError('interrupted after first cell')

        with patch.object(cloud, 'get_resource', side_effect=lambda i, *a, **k: resources[i]), patch.object(
                cloud, 'run_command', return_value='2003') as run, patch.object(node, 'ensure_nic') as withdraw:
            with self.assertRaises(TimeoutError):
                self.execute(op, authorize, partial)
            retry = Mock()
            with self.assertRaisesRegex(RuntimeError, 'membership'):
                self.execute(op, None, retry)
            # So far the guest has only been asked for its storage ID.
            run.assert_called_once()
            self.assertNotIn('systemctl stop', run.call_args.args[1])
            addresses[1].pop()
            result = self.execute(op, None, retry)
            self.assertEqual(result['resources'], {'disk': 'os', 'nic': 'interface'})
            self.assertIn('systemctl stop tenon-node', run.call_args.args[1])
            self.assertEqual([c.args[0] for c in retry.call_args_list], [2003, 2003])

    def test_release_requires_detach_and_resource_identity_and_survives_partial_cleanup(self):
        vm = self.slots[-1]
        op = operation(vm, 'Release', remove=True, resources={'disk': 'd', 'nic': 'n'})
        tags, rid, disk, nic = operations.ownership(self.config, 'blip-0', vm['metadata']['uid'])
        resources = {disk: {'tags': tags, 'properties': {'uniqueId': 'd', 'provisioningState': 'Succeeded'}},
                     nic: {'tags': tags, 'properties': {'resourceGuid': 'n', 'provisioningState': 'Succeeded'}}}
        deleted = []

        def arm(method, path, api):
            if method == 'GET':
                return resources.get(path)
            self.assertEqual(method, 'DELETE')
            del resources[path]
            deleted.append(path)
            if len(deleted) == 1:
                raise TimeoutError()

        with patch.object(cloud, 'arm', side_effect=arm):
            for changed, fields in [(resources, {rid: self.inventory['blip-0']}),
                                    (resources[disk], {'tags': {}}),
                                    (resources[disk], {'managedBy': 'another VM'}),
                                    (resources[nic]['properties'], {'virtualMachine': {'id': 'other'}}),
                                    (resources[disk]['properties'], {'uniqueId': 'replacement'})]:
                with patch.dict(changed, fields), self.assertRaises(RuntimeError):
                    self.execute(op)
                self.assertFalse(deleted)
            with self.assertRaises(TimeoutError):
                self.execute(op)
            for _ in range(2):
                self.assertEqual(self.execute(op)['released'], vm['status']['vmID'])
            self.assertEqual(deleted, [nic, disk])

    def test_role_specific_activation_and_enrollment(self):
        vm, tag = self.slots[-1], 'blip-0'
        actual = self.inventory[tag]
        release = dict(tenon='1'*64, mortise='2'*64, azurevm='3'*64, blip='4'*64)
        report = 'expires 4102444800\nblip ' + release['blip']
        with patch.object(cloud, 'get_resource', return_value=actual), patch.object(
                cloud, 'run_command', return_value=report) as run, patch.object(
                node, 'ensure_node', return_value=vm['status']['vmID']) as provision:
            with self.assertRaisesRegex(ValueError, 'component'):
                self.execute(operation(vm, 'Activate', component='coordinator'))
            run.assert_not_called()
            vm['status'] = {}
            result = self.execute(operation(vm, 'Enroll', release=release))
            self.assertEqual(result['running'], {'blip': release['blip']})
            self.assertEqual(provision.call_args.args[1], tag)
            self.assertEqual(provision.call_args.args[0]['zone'], vm['spec']['zone'])
            self.assertEqual(provision.call_args.args[0]['blip_sha'], release['blip'])
            self.assertNotIn('tenon-node', run.call_args.args[1])
            self.assertEqual(guest.services('mortise-3'), ['mortise'])
            run.return_value = 'expires 4102444800\nblip ' + release['mortise']
            with self.assertRaisesRegex(RuntimeError, 'enrollment release'):
                self.execute(operation(vm, 'Enroll', release=release))

    def test_seed_bootstrap_and_staging_verify_each_running_service(self):
        vm = self.slots[0]
        release = dict(tenon='1'*64, mortise='2'*64, azurevm='3'*64, blip='4'*64)
        running = dict(node=release['tenon'], coordinator=release['tenon'],
                       mortise=release['mortise'], azurevm=release['azurevm'])
        report = 'expires 4102444800\n' + '\n'.join(f'{unit} {sha}' for unit, sha in running.items())
        wrong = report.replace('coordinator ' + release['tenon'], 'coordinator ' + release['blip'])
        status, vm['status'] = vm['status'], {}
        with patch.object(cloud, 'get_resource', return_value=self.inventory['tenon-0']), patch.object(
                cloud, 'run_command', side_effect=[wrong, report, report, wrong]), patch.object(guest, 'stage', return_value=''):
            op = operation(vm, 'Enroll', release=release)
            with self.assertRaisesRegex(RuntimeError, 'enrollment release'):
                self.execute(op)
            self.assertEqual(self.execute(op)['running'], running)
            vm['status'] = status
            op = operation(vm, 'Stage', expected=running, release=dict(release, tenon='5'*64))
            self.assertEqual(self.execute(op)['running'], running)
            with self.assertRaisesRegex(RuntimeError, 'unexpected running'):
                self.execute(op)

    def test_dedicated_slots_stage_and_activate_only_their_release_binary(self):
        release = dict(tenon='1'*64, mortise='2'*64, azurevm='3'*64, blip='4'*64)
        for vm, component in zip(self.slots[3:], ['node', 'mortise', 'blip']):
            name, role = vm['metadata']['name'], vm['spec']['role']
            old, new = '0' * 64, release[role]
            report = f'expires 4102444800\n{component} '
            with self.subTest(name=name), patch.object(cloud, 'get_resource', return_value=self.inventory[name]), \
                    patch.object(cloud, 'binary_url', return_value='https://example.invalid') as download, \
                    patch.object(cloud, 'run_command', side_effect=[report + old, report + old, report + new]) as run:
                staged = self.execute(operation(vm, 'Stage', expected={component: old}, release=release))
                self.assertEqual(staged['running'], {component: old})
                download.assert_called_once()
                self.assertEqual(download.call_args.args[1], role)
                action = operation(vm, 'Activate', component=component, expected=staged['running'], sha=new)
                with self.assertRaisesRegex(RuntimeError, 'unexpected running'):
                    self.execute(action, Mock())
                self.assertEqual(self.execute(action, Mock())['running'], {component: new})
                script = run.call_args.args[1]
                self.assertIn(f'releases/{new}/{role}', script)
                self.assertIn(f'systemctl restart {guest.UNITS[component]}\n', script)

    def test_only_confirmed_rollback_can_report_old_executor(self):
        vm = self.slots[1]
        expected = dict(node='1' * 64, coordinator='1' * 64, azurevm='2' * 64, mortise='3' * 64)
        op = operation(vm, 'Activate', component='azurevm', sha='4' * 64, expected=expected)
        op['status'] = {}
        restored = 'restored ' + op['metadata']['uid'].replace('-', '') + '\n'
        report = 'expires 4102444800\n' + '\n'.join(f'{unit} {sha}' for unit, sha in expected.items())
        with patch.object(cloud, 'get_resource', return_value=self.inventory['tenon-1']), patch.object(
                cloud, 'run_command', side_effect=[report, restored + report, restored + report.replace('3', '5')]):
            def execute():
                return self.execute(op, Mock())

            with self.assertRaisesRegex(RuntimeError, 'unexpected running'):
                execute()
            self.assertEqual(execute(), {'running': expected, 'restored': True, 'expires': 4102444800})
            with self.assertRaisesRegex(RuntimeError, 'unexpected running'):
                execute()

    def test_inventory_excludes_foreign_or_missing_slots(self):
        self.slots[3]['metadata']['uid'] = str(uuid4())
        with self.assertRaisesRegex(RuntimeError, 'identity'):
            self.check()
        self.slots.pop(3)
        with self.assertRaisesRegex(RuntimeError, 'inventories'):
            self.check()
        self.inventory.pop('tenon-3')
        self.inventory.pop('tenon-0')
        with patch.object(cloud, 'arm', return_value=None):
            result = operations.check(self.config, self.slots, self.ready, self.maintenance, 2)
        self.assertEqual(result, {'missing': 'tenon-0', 'uid': self.slots[0]['metadata']['uid']})

    def test_lagging_inventory_after_handoff_does_not_trigger_another_repair(self):
        actual = self.inventory.pop('tenon-2')
        name = self.slots[2]['status']['machine'] = 'tenon-2-' + uuid4().hex
        with patch.object(cloud, 'arm', return_value=actual) as arm:
            with self.assertRaisesRegex(RuntimeError, 'inventory to converge'):
                self.check()
            self.assertEqual(arm.call_args.args[1].split('/')[-1], name)
        self.ready.assert_not_called()

    def test_invalid_slot_fails_before_arm(self):
        vm = self.slots[3]
        with patch.object(cloud, 'arm') as arm:
            for name in ['tenon-03', 'tenon-1000', 'mortise-2', 'mortise-1003', 'blip-01', 'blip-1000', 'other-3']:
                with self.assertRaises(ValueError):
                    operations.ordinal(name)
            for size in ['', 'unknown', 'Standard_D', 'Standard_D2s_v5\n', 'Standard_D2;cmd', 'Standard_D٢s']:
                vm['spec']['size'] = size
                with self.assertRaises(ValueError):
                    self.execute(operation(vm, 'Retire'))
            for action in ('Drain', 'Release'):
                with self.assertRaises(ValueError):
                    self.execute(operation(self.slots[0], action, remove=True))
            arm.assert_not_called()

    def test_retire_preserves_disk_and_nic_and_retries_after_lost_reply(self):
        vm, actual = self.slots[1], self.inventory['tenon-1']
        op = operation(vm, 'Retire', resources={'disk': 'd', 'nic': 'n'})
        os_disk = actual['properties']['storageProfile']['osDisk']
        with patch.object(cloud, 'arm', return_value=actual) as arm:
            os_disk['deleteOption'] = 'Delete'
            with self.assertRaisesRegex(RuntimeError, 'survive'):
                self.execute(op)
            self.assertEqual(arm.call_count, 1)
            os_disk['deleteOption'] = 'Detach'
            actual['properties']['provisioningState'] = 'Succeeded'
            arm.side_effect = [actual, {}, None, None]
            with patch.object(operations, 'check_handoff', return_value={'disk': 'd', 'nic': 'n'}):
                for _ in range(2):
                    result = self.execute(op)
                    self.assertEqual(result['retired'], vm['status']['vmID'])
            deletes = [c.args[1] for c in arm.call_args_list if c.args[0] == 'DELETE']
            self.assertEqual(deletes, [node.resources(CONFIG, 'tenon-1', 'seed-1')[1]])

    def test_replace_seed_from_pinned_release_then_delete_only_the_old_disk(self):
        vm = self.slots[1]
        name, size = 'tenon-1', 'Standard_D4ds_v6'
        tags, rid, disk, nic = operations.ownership(self.config, name, vm['metadata']['uid'])
        running = dict(node='a' * 64, coordinator='a' * 64, mortise='b' * 64, azurevm='c' * 64)
        op = operation(vm, 'Attach', osDisk=node.LOCAL, newSize=size, expected=running, resources=dict(disk='old', nic='stable'))
        suffix = op['metadata']['uid'].replace('-', '')
        instance = str(uuid4())
        actual = node.vm_body(dict(self.config, osDisk=node.LOCAL), name + '-' + suffix, name, size,
                              dict(tags, **{'tenon-installed': instance}), nic)
        actual['properties']['vmId'] = instance
        output = 'expires 1234\n' + '\n'.join(f'{c} {sha}' for c, sha in running.items())
        with patch.object(cloud, 'arm', return_value=None) as arm, patch.object(node, 'ensure_node', return_value=instance) as ensure, \
                patch.object(cloud, 'get_resource', return_value=actual), patch.object(cloud, 'run_command', return_value=output):
            result = self.execute(op)
            arm.assert_called_once_with('GET', rid, cloud.COMPUTE)
            self.assertEqual(result['machine'], name + '-' + suffix)
            self.assertEqual(result['osDisk'], node.LOCAL)
            self.assertEqual(result['running'], running)
            self.assertEqual(ensure.call_args.args[0]['azurevm_sha'], running['azurevm'])
            self.assertEqual(ensure.call_args.kwargs['operation'], suffix)
            vm['status'].update(result)
            vm['spec']['size'] = size
            cleanup = operation(vm, 'Cleanup', cleanup=dict(disk='old', machine=name))
            drive = dict(tags=tags, properties=dict(provisioningState='Succeeded', uniqueId='other'))
            arm.side_effect = [None, drive]
            with self.assertRaisesRegex(RuntimeError, 'replaced'):
                self.execute(cleanup)
            drive['properties']['uniqueId'] = 'old'
            arm.side_effect = [None, drive, drive, {}, None, None, None]
            self.assertEqual(self.execute(cleanup), {'cleaned': 'old'})
            self.assertEqual(self.execute(cleanup), {'cleaned': 'old'})
            self.assertEqual([c.args[1] for c in arm.call_args_list if c.args[0] == 'DELETE'], [disk])

    def test_attach_uses_specialized_disk_and_stable_operation_name(self):
        config = dict(CONFIG, zone='2')
        tags, rid, disk, nic = operations.ownership(config, 'tenon-1', 'uid')
        op = uuid4().hex
        actual = self.inventory['tenon-1']
        actual['tags']['tenon-operation'] = op
        with patch.object(cloud, 'arm', return_value=None) as arm, patch.object(
                cloud, 'get_resource', side_effect=[None, {}, {'properties': {}}, actual, actual]):
            result = operations.attach(config, 'tenon-1', 'Standard_D2s_v5', tags, rid, disk, nic, op)
            self.assertEqual(operations.attach(config, 'tenon-1', 'Standard_D2s_v5', tags, rid, disk, nic, op), result)
            puts = [c.args for c in arm.call_args_list if c.args[0] == 'PUT']
            self.assertEqual(len(puts), 1)
            self.assertEqual(puts[0][1], rid + '-' + op)
            props = puts[0][3]['properties']
            self.assertNotIn('osProfile', props)
            self.assertEqual(props['storageProfile'], {'osDisk': {
                'osType': 'Linux', 'createOption': 'Attach', 'managedDisk': {'id': disk},
                'caching': 'ReadOnly', 'deleteOption': 'Detach'}})
            self.assertTrue(node.has_identity(CONFIG, puts[0][3]))
