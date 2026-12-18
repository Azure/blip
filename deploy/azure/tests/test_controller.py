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
    def test_only_initial_bootstrap_inventory_can_be_absent(self):
        with patch.object(controller, 'request', return_value=None):
            self.assertEqual(list(controller.items(None, controller.ACTIONS)), [])
            with self.assertRaisesRegex(RuntimeError, 'missing inventory'):
                list(controller.items(None, '/diskpools'))
        page = {'items': [slot(0)], 'metadata': {'continue': 'next'}}
        with patch.object(controller, 'request', side_effect=[page, None]):
            with self.assertRaisesRegex(RuntimeError, 'missing inventory'):
                list(controller.items(None, controller.VMS))

    def test_measurement_retry_is_pinned_to_instance(self):
        vm = slot(0)
        fresh = deepcopy(vm)
        fresh['metadata']['resourceVersion'] = '2'
        self.enterContext(patch.object(controller, 'ready', return_value=True))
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
        self.enterContext(patch.object(controller, '_endpoints', node.voters(CONFIG)))
        with patch.object(controller, 'exchange', side_effect=[TimeoutError(), controller.HTTPException(),
                                                               {'ready': True}]) as exchange:
            self.assertEqual(controller.request(None, '/test'), {'ready': True})
            self.assertEqual([c.args[1] for c in exchange.call_args_list], list(node.voters(CONFIG)))
        with patch.object(controller, 'exchange', side_effect=RuntimeError('409')) as exchange:
            with self.assertRaisesRegex(RuntimeError, '409'):
                controller.request(None, '/test', {})
            self.assertEqual(exchange.call_count, 1)
            self.assertEqual(exchange.call_args.args[1], node.voters(CONFIG)[2])
        with patch.object(controller, 'exchange', side_effect=[TimeoutError(), None]) as exchange:
            self.assertIsNone(controller.request(None, '/test'))
            self.assertEqual([c.args[1] for c in exchange.call_args_list], [node.voters(CONFIG)[2], node.voters(CONFIG)[0]])


def slot(n, role='tenon'):
    name = f'{role}-{n}'
    return {'metadata': {'name': name, 'uid': str(uuid4()), 'resourceVersion': '1'},
            'spec': {'role': role, 'size': 'Standard_D2s_v5', 'pool': role, 'poolUID': role + '-uid',
                     'instanceUID': str(uuid4()), 'zone': str(n % 3 + 1)},
            'status': {'machine': name, 'vmID': str(uuid4()), 'privateIP': node.private_ip(name)}}


def operation(vm, action, **fields):
    req = dict(action=action, sequence=12, uid=vm['metadata']['uid'], node=vm['metadata']['name'],
               **vm['spec'], **vm['status'])
    req.update({'remove': action != 'Enroll', **fields})
    return {'metadata': {'name': req['node'], 'uid': str(uuid4()), 'resourceVersion': '1'},
            'spec': {'request': req}, 'status': {}}


class ControllerTest(unittest.TestCase):
    def setUp(self):
        self.vm = slot(1)
        self.op = operation(self.vm, 'Drain')
        self.execute = self.enterContext(patch.object(operations, 'execute', return_value={'ok': True}))
        self.request = self.enterContext(patch.object(controller, 'request', side_effect=self.api))
        self.pool = self.enterContext(ThreadPoolExecutor(3))

    def sync(self, n, sha='old'):
        jobs = {}
        controller.sync(None, {'local': f'tenon-{n}', 'executor_sha': sha}, self.pool, jobs)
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
        self.assertEqual(path, controller.ACTIONS + '/' + self.op['metadata']['name'])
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

    def test_only_selected_installer_can_claim_a_new_template(self):
        self.op = operation(self.vm, 'Enroll', installer='new')
        self.sync(0)
        self.assertEqual(self.op['status'], {})
        self.sync(0, 'new')
        self.execute.assert_called_once()

    def test_only_disruptive_storage_actions_read_complete_fresh_inventory(self):
        for role in ('blip', 'mortise', 'tenon'):
            self.vm = slot(1, role)
            for action in ('Enroll', 'Drain', 'Retire', 'Release', 'Transfer'):
                if action == 'Transfer' and role != 'tenon':
                    continue
                with self.subTest(role=role, action=action):
                    self.op = operation(self.vm, action)
                    self.request.reset_mock()
                    self.sync(0)
                    reads = [c.args[1] for c in self.request.call_args_list if c.args[1].startswith(controller.VMS)]
                    if role == 'tenon' and action in ('Drain', 'Transfer'):
                        self.assertEqual(reads, [controller.VMS, controller.VMS + '?continue=next'])
                    else:
                        self.assertEqual(reads, [controller.VMS + '/' + self.vm['metadata']['name']])
                    self.assertTrue(self.op['status']['result']['ok'])

    def test_missing_point_binding_never_falls_back_to_a_list(self):
        self.op = operation(self.vm, 'Retire')
        def missing(tls, path, body=None):
            if path.startswith(controller.VMS):
                return None
            return self.api(tls, path, body)

        self.request.side_effect = missing
        with self.assertLogs(level='ERROR'):
            self.sync(0)
        self.execute.assert_not_called()
        self.assertIn('missing AzureVM binding', self.op['status']['message'])
        self.assertNotIn(controller.VMS, [c.args[1] for c in self.request.call_args_list])

    def test_claim_response_must_match_the_original_uid_and_live_lease(self):
        for field, value in [('uid', 'replacement'), ('holder', 'mortise-2'), ('until', 0)]:
            with self.subTest(field=field):
                self.op = operation(self.vm, 'Drain')
                def replaced(tls, path, body=None):
                    response = self.api(tls, path, body)
                    if body:
                        response['metadata' if field == 'uid' else 'status'][field] = value
                    return response

                self.request.side_effect = replaced
                with self.assertRaisesRegex(RuntimeError, 'lost AzureOperation'):
                    self.sync(0)
                self.execute.assert_not_called()
                self.assertNotIn('result', self.op['status'])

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
                ('Forbidden', '/keys/tenon-service/version/sign', 'Key Vault Crypto User on tenon-service'),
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
        slots = {f'tenon-{n}': slot(n) for n in range(1, 5)}
        ops = {}
        for name, action in zip(slots, ('Enroll', 'Enroll', 'Enroll', 'Enroll')):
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
            controller.sync(None, {'local': 'tenon-1'}, self.pool, jobs)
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
            tags, _, disk, nic = operations.ownership(CONFIG, vm)
            tags['tenon-installed'] = vm['status']['vmID']
            az = node.vm_body(dict(CONFIG, zone=vm['spec']['zone']), name, vm['spec']['size'], tags, nic)
            az['properties']['vmId'] = tags['tenon-installed']
            az['properties']['storageProfile']['osDisk']['managedDisk']['id'] = disk
            self.inventory[vm['status']['machine']] = az
        self.ready = Mock(return_value=True)
        self.blip = Mock()
        addresses = [node.private_ip(f'tenon-{n}') + ':7000' for n in range(4)]
        self.maintenance = Mock(return_value={'ready': True, 'members': [addresses, addresses[:]]})
        for i in range(3):
            self.slots[i]['status']['voter'] = i + 1
        self.enterContext(patch.object(time, 'sleep'))
        self.enterContext(patch.object(time, 'monotonic', side_effect=range(100)))

    def check(self):
        return operations.check(self.config, self.slots, self.ready, self.maintenance, 2)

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

    def test_missing_voter_blocks_disruption(self):
        del self.slots[1]['status']['voter']
        with self.assertRaisesRegex(RuntimeError, 'incomplete voter'):
            self.check()
        self.ready.assert_not_called()

    def test_transfer_fences_before_discovery_and_recovery(self):
        src, dst = self.slots[0], self.slots[3]
        dst['status']['running'] = {'node': 'a'*64}
        op = operation(src, 'Transfer', target=dict(name='tenon-3', uid=dst['metadata']['uid'],
                                                    vmID=dst['status']['vmID']))
        events = []
        with patch.object(cloud, 'get_resource', side_effect=lambda rid, *_: self.inventory[rid.split('/')[-1]]), \
                patch.object(cloud, 'run_command', side_effect=lambda *_: events.append('fence')), \
                patch.object(node, 'point_voter', side_effect=lambda *_: events.append('dns')), \
                patch.object(node, 'start_voter', side_effect=lambda *_: events.append('start')):
            with patch.dict(dst['metadata'], uid='other'), self.assertRaisesRegex(RuntimeError, 'target changed'):
                self.execute(op)
            with patch.dict(dst['metadata'], deletionTimestamp='now'), self.assertRaisesRegex(RuntimeError, 'target changed'):
                self.execute(op)
            self.assertEqual(events, [])
            result = self.execute(op, lambda: events.append('authorized'))
            self.assertEqual(events, ['authorized', 'fence', 'dns', 'start'])
            self.assertEqual(result, {'voter': 1})
            self.assertEqual(self.maintenance.call_count, 6)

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
                self.execute(op, authorize)
            authorize.assert_not_called()
            self.blip.drain.assert_not_called()
            run.assert_not_called()
            op['status']['authorized'] = True
            self.assertEqual(self.execute(op, authorize)['drained'], vm['status']['vmID'])
            self.blip.drain.assert_called_once()

    def test_drain_requires_owned_persistent_resources(self):
        vm = self.slots[3]
        op = operation(vm, 'Drain')
        op['status'] = {}
        authorize = Mock()
        for bad in ('disks/', 'networkInterfaces/'):
            def lookup(rid, api, tags, **kwargs):
                if bad in rid:
                    raise RuntimeError('ownership mismatch')
                return self.inventory['tenon-3']

            with patch.object(cloud, 'get_resource', side_effect=lookup), patch.object(cloud, 'run_command') as run:
                with self.assertRaisesRegex(RuntimeError, 'ownership'):
                    self.execute(op, authorize)
                run.assert_not_called()
                authorize.assert_not_called()

    def test_retire_storage_replays_exact_id_then_waits_for_every_cell(self):
        vm = self.slots[3]
        op = operation(vm, 'Drain', remove=True)
        tags, rid, disk, nic = operations.ownership(self.config, vm)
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
        tags, rid, disk, nic = operations.ownership(self.config, vm)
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

    def test_invalid_slot_fails_before_arm(self):
        vm = self.slots[3]
        with patch.object(cloud, 'arm') as arm:
            for name in ['tenon-03', 'tenon-1000', 'mortise-1000', 'blip-01', 'blip-1000', 'other-3']:
                with patch.dict(vm['metadata'], name=name), self.assertRaisesRegex(ValueError, 'slot name'):
                    self.execute(operation(vm, 'Retire'))
            for size in ['', 'unknown', 'Standard_D', 'Standard_D2s_v5\n', 'Standard_D2;cmd', 'Standard_D٢s']:
                vm['spec']['size'] = size
                with self.assertRaises(ValueError):
                    self.execute(operation(vm, 'Retire'))
            for action in ('Drain', 'Release'):
                with self.assertRaises(ValueError):
                    self.execute(operation(self.slots[0], action, remove=True))
            arm.assert_not_called()

    def test_invalid_operation_or_replaced_binding_fails_before_resource_reads(self):
        vm = self.slots[-1]
        with patch.object(cloud, 'get_resource') as resource, patch.object(cloud, 'arm') as arm:
            for action in ('Unexpected', 'Transfer'):
                with self.assertRaisesRegex(ValueError, 'unknown Azure operation'):
                    self.execute(operation(vm, action))
            for field in ('uid', 'instanceUID', 'poolUID', 'vmID', 'machine', 'zone', 'size', 'osDisk'):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'slot identity'):
                    self.execute(operation(vm, 'Release', **{field: 'replaced'}))
            resource.assert_not_called()
            arm.assert_not_called()

    def test_mismatched_install_inputs_fail_before_provisioning(self):
        vm = self.slots[1]
        vm['status'] = {}
        op = operation(vm, 'Enroll', release={'tenon': '1'*64, 'tenonInstall': '2'*64})
        with patch.object(node, 'ensure_node') as provision, self.assertRaisesRegex(RuntimeError, 'installer files'):
            self.execute(op)
        provision.assert_not_called()

    def test_seed_enrollment_verifies_and_observes_one_owned_vm(self):
        vm = self.slots[1]
        vm['spec']['owner'] = 'seed-1'
        physical = self.inventory['tenon-1']
        physical['tags']['tenon-uid'] = 'seed-1'
        instance = vm.pop('status')['vmID']
        vm['status'] = {}
        release = dict(tenon='1'*64, mortise='2'*64, azurevm='3'*64)
        op = operation(vm, 'Enroll', release=release, temporary=True)
        services = {c: release[guest.artifact(c)] for c in guest.components('tenon-1', True)}
        output = 'expires 4102444800\n' + '\n'.join(f'{k} {v}' for k, v in services.items())
        with patch.object(cloud, 'get_resource', return_value=physical) as read, \
                patch.object(cloud, 'run_command', return_value=output) as run:
            result = self.execute(op)
        read.assert_called_once()
        self.assertEqual(result['vmID'], instance)
        self.assertEqual(result['running'], services)
        self.assertIn(instance, run.call_args.args[1])
        self.assertIn(op['metadata']['uid'].replace('-', ''), run.call_args.args[1])

    def test_retire_preserves_disk_and_nic_and_retries_after_lost_reply(self):
        vm, actual = self.slots[3], self.inventory['tenon-3']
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
            self.assertEqual(deletes, [operations.ownership(CONFIG, vm)[1]])
