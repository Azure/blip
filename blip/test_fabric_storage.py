import json
import unittest
from unittest.mock import patch

from deploy import fabric


class FabricStorage(unittest.TestCase):
    def setUp(self):
        self.live = {}
        self.writes = []
        mock = patch.object(fabric, 'kubectl', self.kubectl)
        mock.start()
        self.addCleanup(mock.stop)

    def kubectl(self, node, verb, *args, objects=None):
        live = self.live.setdefault(node, {})
        if verb == 'get':
            return json.dumps({'items': [live[k] for k in args if k in live]})
        if verb == 'patch':
            obj = live['VirtualMachinePool/' + args[1]]
            change = json.loads(args[4])
            assert change['metadata']['resourceVersion'] == obj['metadata']['resourceVersion']
            obj['spec'].update(change['spec'])
            self.writes.append((node, verb))
            return json.dumps(obj)
        assert verb == 'create'
        for obj in objects:
            k = obj['kind'] + '/' + obj['metadata']['name']
            assert k not in live
            obj['metadata'].update(uid=node + '-' + k, resourceVersion='1')
            live[k] = obj
            self.writes.append((node, verb))

    def provision(self, nodes, image='seed'):
        hosts = {n: {'uid': n} for n in nodes}
        t = {'image': image, 'class': 'small', 'uid': 'tenant', 'networks': {'b': '10.1.0.0/24'}, 'egress': 'MeshOnly'}
        network = {'spec': {'source': {'image': 'guest:v1', 'sizeGiB': 2}}}
        fabric.provision(str, hosts, {image: t}, {image: network}, {}, set())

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
        self.provision('abc', 'next')
        self.assertIn('striping', self.live['b']['Snapshot/next']['spec'])
