import json
import unittest
from unittest.mock import patch

from deploy import fabric


class FabricStorage(unittest.TestCase):
    def setUp(self):
        self.live = {}
        self.reads = []
        self.writes = []
        mock = patch.object(fabric, 'kubectl', self.kubectl)
        mock.start()
        self.addCleanup(mock.stop)

    def kubectl(self, node, verb, *args, objects=None):
        live = self.live.setdefault(node, {})
        if verb == 'get':
            assert args[-3:] == ('--ignore-not-found', '-o', 'json') and 0 < len(args) - 3 <= 100
            self.reads.extend((node, key) for key in args[:-3])
            return json.dumps({'items': [live[k] for k in args if k in live]})
        if verb == 'patch':
            obj = live['VirtualMachinePool/' + args[1]]
            change = json.loads(args[4])
            assert change['metadata']['resourceVersion'] == obj['metadata']['resourceVersion']
            obj['spec'].update(change['spec'])
            self.writes.append((node, verb))
            return json.dumps(obj)
        assert verb == 'create' and 0 < len(objects) <= 100
        for obj in objects:
            k = obj['kind'] + '/' + obj['metadata']['name']
            assert k not in live
            obj['metadata'].update(uid=node + '-' + k, resourceVersion='1')
            live[k] = obj
            self.writes.append((node, verb))

    def provision(self, nodes, requests=None, skip=()):
        hosts = {n: {'uid': 'infra-' + n} for n in nodes}
        delegated = {h['uid']: n for n, h in hosts.items()}
        tenants, networks = {}, {}
        for key, (image, targets, ref) in (requests or {'seed': ('seed', 'b', 'guest:v1')}).items():
            tenants[key] = {'image': image, 'class': 'small', 'uid': 'tenant-' + key, 'egress': 'MeshOnly',
                            'networks': {n: '10.1.0.0/24' for n in targets}}
            networks[key] = {'spec': {'source': {'image': ref, 'sizeGiB': 2}}}
        fabric.provision(delegated.__getitem__, hosts, tenants, networks, {}, skip)

    def test_single_import_and_retry_with_a_foreign_replacement(self):
        self.provision('abc')
        source = self.live['b']['Snapshot/seed']
        self.assertEqual(source['spec']['striping'], {'cachePolicy': 'OnDemand'})
        self.assertEqual(source['metadata']['labels'][fabric.SEED], 'true')
        self.assertTrue(self.live['b']['VirtualMachinePool/seed']['spec']['sandboxStriping'])
        self.assertFalse(self.live['a'] or self.live['c'])
        shadow = {'metadata': {'name': 'seed', 'labels': {fabric.REPLICA: source['metadata']['uid']}},
                  'kind': 'Snapshot', 'spec': source['spec']}
        self.live['a']['Snapshot/seed'] = shadow
        # A new enrollment can request only an earlier-sorting projection.
        self.reads.clear()
        self.provision('abcd', {'other': ('seed', 'a', 'guest:v1')})
        self.assertCountEqual([r for r in self.reads if r[1] == 'Snapshot/seed'],
                              [(n, 'Snapshot/seed') for n in 'abcd'])
        self.assertIs(self.live['b']['Snapshot/seed'], source)
        self.assertIs(self.live['a']['Snapshot/seed'], shadow)
        self.writes.clear()
        self.provision('abcd')
        shadow['metadata']['labels'][fabric.REPLICA] = 'replaced'
        with self.assertRaisesRegex(ValueError, 'conflicting Snapshot'):
            self.provision('abcd')
        self.assertFalse(self.writes)

    def test_third_host_enables_saves_without_replacing_live_seeds(self):
        self.provision('ab')
        self.writes.clear()
        self.provision('abc')
        self.assertEqual(self.writes, [('b', 'patch')])
        self.assertNotIn('striping', self.live['b']['Snapshot/seed']['spec'])
        self.assertTrue(self.live['b']['VirtualMachinePool/seed']['spec']['sandboxStriping'])
        self.provision('abc', {'next': ('next', 'b', 'guest:v2')})
        self.assertIn('striping', self.live['b']['Snapshot/next']['spec'])

    def test_shared_images_resolve_before_building_work(self):
        self.provision('ab')  # The one local seed is outside its new compute destinations.
        self.reads.clear()
        requests = {'one': ('seed', 'ac', 'guest:v1'), 'two': ('seed', 'c', 'guest:v1'),
                    'three': ('new', 'dc', 'guest:v2'), 'four': ('new', 'bd', 'guest:v2'),
                    'skipped': ('unused', 'a', 'unused:v1')}
        with patch.object(fabric, 'resource', wraps=fabric.resource) as build:
            self.provision('abcd', requests, {'skipped'})
        self.assertCountEqual([c.args[1] for c in build.call_args_list if c.args[0] == 'Snapshot'],
                              ['seed', 'seed', 'new'])
        # One inventory pass, then exactly one read-back for each actual import.
        reads = [(n, 'Snapshot/' + key) for n in 'abcd' for key in ('seed', 'new')]
        reads += [('a', 'Snapshot/seed'), ('c', 'Snapshot/seed'), ('b', 'Snapshot/new')]
        self.assertCountEqual([r for r in self.reads if r[1].startswith('Snapshot/')], reads)
        for n in 'abc':
            self.assertNotIn('striping', self.live[n]['Snapshot/seed']['spec'])
        self.assertEqual(self.live['b']['Snapshot/new']['metadata']['labels'],
                         {fabric.SEED: 'true', fabric.HOST + 'b': 'true'})
        for key, (image, nodes, _) in requests.items():
            if key != 'skipped':
                for n in nodes:
                    spec = self.live[n]['VirtualMachinePool/' + key]['spec']
                    self.assertEqual(spec['sandboxImage'], image)
                    self.assertTrue(spec['sandboxStriping'])
        self.reads.clear()
        self.provision('abcd', requests, set(requests))
        self.assertFalse(self.reads)

    def test_small_fleet_keeps_image_names_host_local(self):
        self.provision('ab', {'one': ('seed', 'a', 'guest:v1'), 'two': ('seed', 'b', 'guest:v2')})
        for n, image in [('a', 'guest:v1'), ('b', 'guest:v2')]:
            self.assertEqual(self.live[n]['Snapshot/seed']['spec'], {'image': image, 'sizeGiB': 2})

    def test_inventory_and_verification_span_multiple_batches(self):
        requests = {f't{i}': (f'image{i}', 'ba', 'guest:v1') for i in range(101)}
        self.provision('abcde', requests)
        self.assertEqual(len(self.live['a']), 202)
        self.assertEqual(len(self.live['b']), 101)
        self.reads.clear()
        self.writes.clear()
        self.provision('abcde', requests)
        self.assertEqual(len(self.reads), 101 * (5 + 2))
        self.assertEqual(len(set(self.reads)), len(self.reads))
        self.assertFalse(self.writes)

    def test_orphan_replica_blocks_all_work(self):
        self.provision('abc')
        source = self.live['b'].pop('Snapshot/seed')
        source['metadata']['labels'] = {fabric.REPLICA: 'missing'}
        self.live['c']['Snapshot/seed'] = source
        self.writes.clear()
        with self.assertRaisesRegex(ValueError, 'missing stripe source'):
            self.provision('abc', {'new': ('next', 'ac', 'guest:v2'), 'old': ('seed', 'b', 'guest:v1')})
        self.assertFalse(self.writes)
