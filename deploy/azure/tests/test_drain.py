"""Replay Azure Blip drains and enrollments against a local, conditional Tenon API."""

from copy import deepcopy
from pathlib import Path
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import yaml

import fleet
from azurevm import cloud, controller, drain, node, operations
from blip.deploy import fabric
from tests.test_controller import operation


NAME = 'blip-7'
ROLE = 'azurevm-controller'
AZURE = Path(__file__).resolve().parents[1]
GIB = 48


def meta(name=NAME):
    return dict(name=name, uid=str(uuid4()), resourceVersion='1', labels={drain.NODE: name})


class DrainTest(unittest.TestCase):
    def setUp(self):
        self.instance = str(uuid4())
        ip = node.private_ip(NAME)
        self.config = dict(local='mortise-0', storage_gib=GIB)
        self.slot = dict(metadata=meta(), spec=dict(instanceUID=str(uuid4()), role='blip', size='Standard_D4s_v5', zone='2', poolUID='pool'),
                         status=dict(privateIP=ip, vmID=self.instance, machine=NAME))
        self.op = operation(self.slot, 'Drain', remove=True)
        tenant = meta('blip-host-' + NAME)
        uid, address = tenant['uid'], '10.43.0.7'
        tenant.update(labels={'blip.tenon.io/infrastructure': 'true'}, annotations={
            'blip.tenon.io/uid': uid, 'blip.tenon.io/address': address, 'blip.tenon.io/fabric': 'default/host/' + NAME})
        self.base = '/tenants/' + uid + drain.COMPUTE
        self.host = dict(metadata=meta(), spec=dict(address=address))
        self.projection = dict(metadata=meta(), spec=dict(host=dict(name=NAME, uid=uid, address=address)))
        self.pool = dict(metadata=dict(meta(), finalizers=['compute.tenon.io/blip']),
                         spec=dict(layout='Linear', devices=[dict(sizeGiB=GIB)]),
                         status=dict(phase='Ready', sizeGiB=GIB - 1, freeMiB=49000))
        self.slot['status']['blip'] = dict(tenantUID=uid, hostUID=self.host['metadata']['uid'],
                                          poolUID=self.pool['metadata']['uid'], vmID=self.instance,
                                          since=1, at=int(time.time()), expires=4102444800)
        self.capacity = dict(status=dict(healthy=True, parked=1, claimed=0), spec=dict(sandboxStriping=True))
        self.objects = {controller.ACTIONS + '/' + NAME: self.op,
                        controller.VMS + '/' + NAME: self.slot,
                        drain.TENANTS + tenant['name']: dict(metadata=tenant, spec=dict(cell=1)),
                        drain.COMPUTE + 'blipnodenetworks/' + NAME: self.projection,
                        self.base + 'bliphosts/' + NAME: self.host}
        self.collections = {k: [] for k in ('sandboxattempts', 'virtualmachineclaims', 'virtualmachines',
                                              'networkinterfaces', 'volumes', 'snapshots')}
        self.collections.update(diskpools=[self.pool], virtualmachinepools=[self.capacity])
        self.writes = []
        self.before_commit = Mock()
        self.enterContext(patch.object(controller, 'request', side_effect=self.api))
        self.enterContext(patch.object(operations, 'ownership', return_value=({}, '/vm/' + NAME, 'os', 'nic')))
        self.enterContext(patch.object(cloud, 'get_resource', return_value={}))
        self.enterContext(patch.object(operations, 'check_instance'))
        self.enterContext(patch.object(operations, 'check_shape'))
        self.enterContext(patch.object(operations, 'check_handoff', return_value={'disk': 'd', 'nic': 'n'}))
        self.check = self.enterContext(patch.object(operations, 'check', return_value={'samples': 3}))
        self.run = self.enterContext(patch.object(cloud, 'run_command'))

    def api(self, tls, path, body=None, *, method=None):
        if path == controller.VMS:
            return dict(metadata={}, items=[self.slot])
        if path == self.base.removesuffix(drain.COMPUTE) + '/apis/tenon.io/v1/transactions':
            self.assertEqual(method, 'POST')
            condition, = body['reads']
            write, = body['writes']
            self.before_commit()
            kind = condition['resource']
            self.assertEqual(condition, dict(apiVersion=drain.API, resource=kind, name=NAME,
                                             resourceVersion=condition['resourceVersion']))
            target = self.host if kind == 'bliphosts' else self.collections[kind][0]
            if condition['resourceVersion'] != target['metadata']['resourceVersion']:
                raise controller.Conflict('changed')
            if write['verb'] == 'delete':
                self.assertEqual(kind, 'bliphosts')
                disk = self.pool['metadata']
                self.assertEqual(write, dict(apiVersion=drain.API, resource='diskpools', verb='delete', name=NAME,
                                             preconditions=drain.preconditions(disk)))
                self.writes.append('diskpools/' + NAME)
                disk['deletionTimestamp'] = 'now'
            elif write['verb'] == 'create':
                self.assertEqual(kind, 'bliphosts')
                self.assertEqual(write, dict(apiVersion=drain.API, resource='diskpools', verb='create', object=write['object']))
                self.assertFalse(self.collections['diskpools'])
                created = deepcopy(write['object'])
                created['metadata'].update(uid=str(uuid4()), resourceVersion='1')
                self.collections['diskpools'].append(created)
                self.writes.append('create')
            else:
                self.assertEqual(kind, 'diskpools')
                self.assertEqual(write, dict(apiVersion=drain.API, resource='bliphosts', name=NAME,
                                             verb='patch', patch=write['patch']))
                self.api(tls, self.base + 'bliphosts/' + NAME, write['patch'])
            return {}
        if path in self.objects:
            obj = self.objects[path]
            if body:
                m = obj['metadata']
                self.assertEqual(drain.preconditions(body['metadata']), drain.preconditions(m))
                m['resourceVersion'] = str(int(m['resourceVersion']) + 1)
                if obj is self.op:
                    obj['status'].update(body['status'])
                else:
                    self.assertIs(obj, self.host)
                    self.writes.append(path)
                    m.setdefault('annotations', {}).update(body['metadata']['annotations'])
            return deepcopy(obj)
        self.assertTrue(path.startswith(self.base))
        key = path[len(self.base):]
        self.assertIsNone(body)
        # Exercise continuation on an empty first page as well.
        if key == 'snapshots':
            return {'metadata': {'continue': 'a+b'}, 'items': []}
        if key == 'snapshots?continue=a%2Bb':
            key = 'snapshots'
        return dict(metadata={}, items=deepcopy(self.collections[key]))

    def attempt(self, wait=None):
        if wait:
            with self.assertLogs(level='ERROR'):
                controller.execute(None, self.config, deepcopy(self.op))
            self.assertNotIn('result', self.op['status'])
            self.assertIn(wait, self.op['status']['message'])
        else:
            controller.execute(None, dict(self.config, local='mortise-1'), deepcopy(self.op))
            if self.op['spec']['request']['action'] == 'Drain':
                self.assertEqual(self.op['status']['result'], dict(drained=self.instance, resources={'disk': 'd', 'nic': 'n'}))
            else:
                self.assertIn('vmID', self.op['status']['result'])

    def test_automatic_withdrawal_race_and_takeover(self):
        self.op['spec']['request']['withdrawUntil'] = 4102444800
        self.cordon()
        self.collections['virtualmachineclaims'].append({'metadata': meta()})
        self.before_commit.side_effect = controller.Conflict('lost lease')
        self.attempt('Conflict')
        self.assertTrue(self.op['status']['declined'])
        self.before_commit.side_effect = None
        self.collections['virtualmachineclaims'].clear()
        controller.execute(None, dict(self.config, local='mortise-1'), deepcopy(self.op))
        self.assertEqual(self.op['status']['result'], {'declined': self.instance})
        self.assertIsNone(self.host['metadata']['annotations'][drain.DRAIN])
        self.assertNotIn('deletionTimestamp', self.pool['metadata'])
        self.run.assert_not_called()

    def test_automatic_withdrawal_deadline(self):
        self.op['spec']['request']['withdrawUntil'] = 1
        controller.execute(None, self.config, deepcopy(self.op))
        self.assertEqual(self.op['status']['result'], {'declined': self.instance})
        self.assertFalse(self.writes)

    def test_automatic_withdrawal_waits_for_stripe_evacuation(self):
        self.op['spec']['request']['withdrawUntil'] = 4102444800
        snapshot = dict(metadata=meta('replica'), spec={'striping': {}})
        snapshot['metadata']['labels'] = {'blip.tenon.io/stripe-uid': str(uuid4())}
        self.collections['snapshots'] = [snapshot]
        self.cordon()
        self.attempt('snapshots')
        self.run.assert_not_called()
        self.collections['snapshots'].clear()
        self.attempt('finalization')

    def cordon(self):
        self.attempt('admissions')
        self.assertIn(self.instance, self.host['metadata']['annotations'][drain.DRAIN])
        self.assertEqual(self.writes, [self.base + 'bliphosts/' + NAME])
        del self.slot['status']['blip']  # the health projection withdraws on cordon
        self.attempt('capacity')
        self.check.assert_not_called()  # independent of Tenon storage replacement
        self.capacity['status'].update(healthy=False, parked=0)

    def test_withdraw_wait_finalize_and_replay(self):
        self.cordon()
        for kind in ('sandboxattempts', 'virtualmachineclaims', 'virtualmachines', 'networkinterfaces', 'volumes', 'snapshots'):
            with self.subTest(kind=kind):
                self.collections[kind] = [dict(metadata=dict(meta(), deletionTimestamp='now'), spec={'striping': {}})]
                self.attempt(kind)
                self.collections[kind] = []
        self.run.assert_not_called()
        self.assertEqual(len(self.writes), 1)
        self.attempt('finalization')
        self.assertIn(self.pool['metadata']['uid'], self.run.call_args.args[1])
        self.assertNotIn('systemctl stop', self.run.call_args.args[1])
        self.assertEqual(self.writes[-1], 'diskpools/' + NAME)
        self.attempt('finalization')  # the Blip finalizer still has work
        self.assertEqual(len(self.writes), 2)
        self.run.assert_called_once()
        self.collections['diskpools'] = []
        self.attempt()
        self.assertIn('systemctl stop blip', self.run.call_args.args[1])
        self.assertIn(self.instance, self.run.call_args.args[1])

    def test_local_replacement_waits_for_mirrors_on_live_disks(self):
        self.op['spec']['request'].update(replace=True)
        snapshot = dict(metadata=meta('save'), spec={})
        self.collections['snapshots'] = [snapshot]
        self.attempt('single-copy')
        self.assertFalse(self.writes)
        snapshot['spec']['striping'] = {}
        origin = 'blip-1'
        layout = dict(phase='Ready', uid=snapshot['metadata']['uid'], source=origin, slots=[])
        hosts = {}
        snapshot['status'] = dict(origin=origin, striping=layout, hosts=hosts)
        for name in (NAME, origin, 'blip-2'):
            layout['slots'].append(dict(node=name, generation=2, session='live'))
            host, pool = self.host, self.pool
            if name != NAME:
                host, pool = deepcopy(host), deepcopy(pool)
                host['metadata'] = meta(name)
                pool['metadata'].update(meta(name))
                tenant = deepcopy(self.objects[drain.TENANTS + 'blip-host-' + NAME])
                m = tenant['metadata']
                m.update(name='blip-host-' + name, uid=str(uuid4()))
                m['annotations'].update({'blip.tenon.io/uid': m['uid'], 'blip.tenon.io/fabric': 'default/host/' + name})
                self.objects[drain.TENANTS + m['name']] = tenant
                dest = dict(name=name, uid=m['uid'], address=host['spec']['address'])
                self.objects[drain.COMPUTE + 'blipnodenetworks/' + name] = dict(metadata=meta(name), spec=dict(host=dest))
                base = '/tenants/' + m['uid'] + drain.COMPUTE
                self.objects[base + 'bliphosts/' + name] = host
                self.objects[base + 'diskpools'] = dict(metadata={}, items=[pool])
            host['status'] = dict(ready=True, session='live', storage=dict(striping=True))
            hosts[name] = dict(phase='Stored', shard=2, shardPool=pool['metadata']['uid'])
        hosts[origin]['shard'] = 1
        self.attempt('waiting for snapshot')
        self.assertFalse(self.writes)
        hosts[origin]['shard'] = 2
        self.cordon()
        old = hosts[origin]['shardPool']
        hosts[origin]['shardPool'] = 'stale'
        self.attempt('waiting for snapshot')
        self.run.assert_not_called()
        hosts[origin]['shardPool'] = old
        controller.execute(None, self.config, deepcopy(self.op))
        self.assertIn('systemctl stop blip', self.run.call_args.args[1])
        result = self.op['status']['result']
        req = dict(self.op['spec']['request'], action='Retire', resources=result['resources'])
        request = Mock(side_effect=lambda *a, **kw: self.api(None, *a, **kw))
        blip = drain.Blip(request, lambda path: controller.items(None, path), lambda: None, GIB)
        layout['phase'] = 'Degraded'
        layout['slots'][0]['offline'] = True
        blip.retiring(req)
        reads = [c.args[0] for c in request.call_args_list if '/bliphosts/' in c.args[0]]
        self.assertCountEqual([path.rsplit('/', 1)[1] for path in reads], [NAME, origin, 'blip-2'])
        peer = self.objects[next(path for path in reads if path.endswith('/' + origin))]
        with patch.dict(peer['metadata'], deletionTimestamp='now'), self.assertRaisesRegex(RuntimeError, 'deleting'):
            blip.retiring(req)
        with patch.dict(peer['status'], session='restarted'), self.assertRaisesRegex(RuntimeError, 'waiting for snapshot'):
            blip.retiring(req)
        layout['slots'][1]['offline'] = True
        with self.assertRaisesRegex(RuntimeError, 'waiting for snapshot'):
            blip.retiring(req)
        del layout['slots'][1]['offline']
        prior = dict(name=NAME, uid=req['uid'], vmID=self.instance, blip=result['resources']['blip'])
        req = dict(node=NAME, action='Enroll', uid=str(uuid4()), restore=prior)
        with patch.dict(prior, vmID=str(uuid4())), self.assertRaisesRegex(RuntimeError, 'owner'):
            blip.resume(req)
        with self.assertRaisesRegex(RuntimeError, 'finalization'):
            blip.resume(req)
        self.collections['diskpools'].clear()
        with self.assertRaisesRegex(RuntimeError, 'regrown'):
            blip.resume(req)
        new = self.collections['diskpools'][0]
        new['metadata']['finalizers'] = ['compute.tenon.io/blip']
        new['status'] = {'phase': 'Ready'}
        layout['phase'] = 'Ready'
        del layout['slots'][0]['offline']
        with self.assertRaisesRegex(RuntimeError, 'waiting for snapshot'):
            blip.resume(req)
        self.assertTrue(self.host['metadata']['annotations'][drain.DRAIN])
        hosts[NAME]['shardPool'] = new['metadata']['uid']
        blip.resume(req)
        blip.resume(req)  # reply lost after uncordon
        self.assertIsNone(self.host['metadata']['annotations'][drain.DRAIN])

    def test_replaced_or_foreign_objects_never_grant_retirement(self):
        with patch.dict(self.slot['status']['blip'], at=1):
            self.attempt('fresh Blip readiness')
        self.projection['spec']['host']['uid'] = str(uuid4())
        self.attempt('tenant')
        self.assertFalse(self.writes)
        self.projection['spec']['host']['uid'] = self.base.split('/')[2]
        for key in ('tenantUID', 'hostUID', 'poolUID'):
            with patch.dict(self.slot['status']['blip'], {key: str(uuid4())}):
                self.attempt('health projection')
        with patch.dict(self.config, storage_gib=GIB + 1):
            self.attempt('pinned size')
        self.assertFalse(self.writes)
        self.assertNotIn('authorized', self.op['status'])
        self.cordon()
        for obj, replacement, reason in [
                (self.host['metadata'], dict(uid=str(uuid4())), 'target changed'),
                (self.pool['metadata'], dict(uid=str(uuid4())), 'target changed'),
                (self.pool['metadata'], dict(labels={drain.NODE: 'other'}), 'managed'),
                (self.pool['metadata'], dict(finalizers=[]), 'managed'),
                (self.pool['spec'], dict(devices=[dict(path='/dev/sda')]), 'slab'),
                (self.pool['status'], dict(phase='Failed'), 'managed')]:
            with self.subTest(reason=reason), patch.dict(obj, replacement):
                self.attempt(reason)
        self.run.assert_not_called()
        self.assertEqual(len(self.writes), 1)

    def test_guest_or_api_race_blocks_delete_and_success(self):
        self.cordon()
        self.run.side_effect = RuntimeError('local device')
        self.attempt('local device')
        self.run.side_effect = lambda *_: self.collections['volumes'].append({'metadata': meta()})
        self.attempt('volumes')
        self.assertEqual(len(self.writes), 1)
        self.collections.update(volumes=[], diskpools=[])
        self.attempt('volumes')  # late write while the service was stopping

    def test_claim_lost_during_probe_fences_delete(self):
        self.cordon()
        self.run.side_effect = lambda *_: self.op['status'].update(claim='new-owner')
        with self.assertLogs(level='ERROR'), self.assertRaisesRegex(RuntimeError, 'lost AzureOperation'):
            controller.execute(None, self.config, deepcopy(self.op))
        self.assertEqual(len(self.writes), 1)

    def regrow(self):
        self.cordon()
        self.attempt('finalization')
        self.collections['diskpools'] = []
        self.attempt()
        self.slot['metadata'] = meta()
        self.slot['status'] = {}
        release = dict(assets={}, tenon='1'*64, mortise='2'*64, blip='3'*64, azurevm='4'*64)
        self.op = operation(self.slot, 'Enroll', release=release)
        self.op['metadata']['name'] = NAME
        self.objects[controller.ACTIONS + '/' + NAME] = self.op
        self.objects[controller.VMS + '/' + NAME] = self.slot
        self.run.return_value = 'expires 4102444800\nblip ' + release['blip']
        self.enterContext(patch.object(node, 'ensure_node', return_value=str(uuid4())))
        self.writes.clear()

    def test_regrown_ordinal_waits_for_its_new_pool_after_enrollment(self):
        self.regrow()
        with patch.object(cloud, 'run_command', return_value='expires 4102444800\nblip ' + '0'*64):
            self.attempt('enrollment release')
        with patch.dict(self.config, storage_gib=None):
            self.attempt('invalid pinned Blip storage size')
        self.assertFalse(self.writes)
        self.attempt('readiness')
        pool, = self.collections['diskpools']
        self.assertEqual(pool['kind'], 'DiskPool')
        self.assertEqual(pool['apiVersion'], 'compute.tenon.io/v1alpha1')
        self.assertEqual(pool['spec'], self.pool['spec'])
        self.assertEqual(pool['metadata']['name'], NAME)
        self.assertEqual(pool['metadata']['labels'], {drain.NODE: NAME})
        self.assertNotEqual(pool['metadata']['uid'], self.pool['metadata']['uid'])
        self.assertNotIn('status', pool)
        self.assertNotIn('finalizers', pool['metadata'])
        self.attempt('readiness')  # a replay cannot create a second pool
        pool['status'] = dict(phase='Failed')
        pool['metadata']['finalizers'] = ['compute.tenon.io/blip']
        self.attempt('readiness')
        pool['status']['phase'] = 'Ready'
        self.before_commit.side_effect = lambda: pool['metadata'].update(resourceVersion='2')
        self.attempt('Conflict')
        self.assertEqual(self.writes, ['create'])
        self.assertIn(self.instance, self.host['metadata']['annotations'][drain.DRAIN])
        self.attempt()
        self.assertEqual(self.writes, ['create', self.base + 'bliphosts/' + NAME])
        self.assertIsNone(self.host['metadata']['annotations'][drain.DRAIN])

    def test_only_a_regrown_slot_can_take_over_a_removal_mark(self):
        self.regrow()
        annotations = self.host['metadata']['annotations']
        uid = self.slot['metadata']['uid']
        for mark in (f'azurevm/remove/{uid}/{self.instance}', f'azurevm/handoff/{uuid4()}/{self.instance}', 'operator'):
            with patch.dict(annotations, {drain.DRAIN: mark}):
                self.attempt('owner')
        self.assertFalse(self.writes)
        with patch.dict(annotations, {drain.DRAIN: None}):
            self.attempt()  # ordinary enrollment never builds storage from scratch
        self.assertFalse(self.writes)

    def test_regrowth_cannot_adopt_a_foreign_or_mismatched_pool(self):
        self.regrow()
        self.before_commit.side_effect = lambda: self.host['metadata'].update(resourceVersion='99')
        self.attempt('Conflict')
        self.assertFalse(self.collections['diskpools'])
        self.collections['diskpools'] = [self.pool]
        del self.pool['metadata']['deletionTimestamp']
        self.attempt('owner')
        self.pool['metadata']['annotations'] = {drain.SLOT: self.slot['metadata']['uid']}
        for spec in (dict(devices=[dict(sizeGiB=GIB + 1)]), dict(devices=[dict(path='/dev/sda')]),
                     dict(layout='Striped')):
            with patch.dict(self.pool['spec'], spec):
                self.attempt('managed')
        with patch.dict(self.pool['metadata'], deletionTimestamp='now'):
            self.attempt('readiness')
        self.collections['diskpools'].append(dict(metadata=meta('other')))
        self.attempt('managed')
        self.assertFalse(self.writes)
        self.assertIn(self.instance, self.host['metadata']['annotations'][drain.DRAIN])

    def test_delegation_is_uid_scoped_and_only_the_local_pool_can_be_recreated(self):
        text = (AZURE / 'manifests/platform.yaml').read_text()
        installed = {obj['kind']: obj for obj in yaml.safe_load_all(text)
                     if obj['metadata']['name'] == ROLE}
        binding = installed['TenonRoleBinding']
        with patch.object(fabric, 'get', return_value=binding), patch.object(fabric, 'ensure') as ensure:
            with self.assertRaises(ValueError):
                fleet.grant_drain([], {'other': 'customer'})
            with patch.dict(binding, subjects=[dict(kind='User', name='other')]), self.assertRaises(ValueError):
                fleet.grant_drain([], {NAME: 'infra'})
            ensure.assert_not_called()
            fleet.grant_drain([], {NAME: 'infra'})
        role, grant = ensure.call_args.args[1]
        self.assertEqual(grant['subjects'], binding['subjects'])
        scope, = [r for r in role['rules'] if 'use' in r['verbs']]
        self.assertEqual(scope['resourceNames'], ['infra'])
        disk, = [r for r in role['rules'] if set(r['verbs']) & {'create', 'delete'}]
        self.assertEqual(disk['resources'], ['diskpools'])
        self.assertCountEqual(disk['verbs'], ['get', 'create', 'delete'])
        self.assertEqual(disk['resourceNames'], [NAME])
        self.assertEqual(disk['labelSelector']['matchLabels'], {drain.NODE: NAME})
        for rule in installed['TenonRole']['rules']:
            self.assertNotIn('use', rule['verbs'])
            if 'compute.tenon.io' in rule['apiGroups']:
                self.assertEqual(rule['verbs'], ['list'])
