"""Exercise the importable enrollment API and its single-host CLI offline."""

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys
from threading import Barrier, get_ident
import unittest
from unittest.mock import Mock, patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[3]), *sys.path]):
    from blip.deploy import fabric, sandboxes


class EnrollmentTest(unittest.TestCase):
    def setUp(self):
        self.hosts = [sandboxes.Host(f'host-{n}', f'10.255.0.{n}', f'10.42.0.{n}', cell=n % 3, storage=40)
                      for n in range(1, 9)]
        self.tenants = {}
        self.objects = {}
        self.defs = {t + '.compute.tenon.io': dict(metadata={}, spec={'managed': True})
                     for t in sandboxes.HOST_TYPES.split()}
        self.defs['keepalives.coordination.tenon.io'] = dict(metadata={}, spec={'managed': True})
        self.listing = self.enterContext(patch.object(fabric, 'listing', return_value=self.defs))
        self.enterContext(patch.object(fabric, 'get', side_effect=self.get))
        self.write = self.enterContext(patch.object(fabric, 'kubectl', side_effect=self.write_tenant))
        self.ensure = self.enterContext(patch.object(fabric, 'ensure', side_effect=self.seed))

    def get(self, k, resource, key):
        self.assertEqual(resource, 'tenontenants')
        return deepcopy(self.tenants.get(key))

    def write_tenant(self, k, verb, *flags, objects):
        obj, = objects
        meta = obj['metadata']
        key = meta['name']
        if verb == 'create':
            self.assertNotIn(key, self.tenants)
            meta.update(uid='uid-' + key, resourceVersion='1')
            self.assertNotIn(fabric.INFRA, meta.get('labels', {}))
        else:
            self.assertEqual(verb, 'replace')
            self.assertEqual(meta['resourceVersion'], self.tenants[key]['metadata']['resourceVersion'])
            name = key.removeprefix(fabric.HOST_PREFIX)
            self.assertIn((meta['uid'], 'BlipHost', name), self.objects)
            role = self.objects[k, 'TenonRole', 'blip-' + name]
            self.assertEqual(role['rules'][0]['resourceNames'], [meta['uid']])
            meta['resourceVersion'] = '2'
        self.tenants[key] = deepcopy(obj)
        return json.dumps(obj)

    def seed(self, k, objects):
        for obj in objects:
            key = k, obj['kind'], obj['metadata']['name']
            if key in self.objects:
                fabric.check(self.objects[key], obj)
            else:
                self.objects[key] = deepcopy(obj)

    def test_batch_reuses_schema_and_gates_grants_on_ready_registrations(self):
        barrier = Barrier(4, timeout=5)
        threads = set()

        def delegated(uid):
            threads.add(get_ident())
            barrier.wait()
            return uid

        def grant(name, uid):
            tenant = self.tenants[fabric.HOST_PREFIX + name]
            self.assertEqual(uid, fabric.host(tenant, name)['uid'])

        callback = Mock(side_effect=grant)
        live = sandboxes.add_hosts('platform', delegated, self.hosts, grant=callback)
        self.assertEqual(len(threads), 4)
        self.listing.assert_called_once_with('platform', 'tenonresourcedefinitions')
        self.assertEqual(live, {h.name: 'uid-' + fabric.HOST_PREFIX + h.name for h in self.hosts})
        self.assertCountEqual([c.args for c in callback.call_args_list], live.items())
        for name, uid in live.items():
            self.assertEqual(self.objects[uid, 'DiskPool', name]['spec']['devices'], [{'sizeGiB': 40}])
        self.write.reset_mock()
        self.assertEqual(sandboxes.add_hosts('platform', str, self.hosts), live)
        self.write.assert_not_called()

    def test_retry_partial_seeding_and_reject_replacement_or_storage_drift(self):
        def interrupted(k, objects):
            if objects[0]['kind'] == 'BlipHost' and objects[0]['metadata']['name'] == 'host-2':
                raise RuntimeError('interrupted')
            self.seed(k, objects)

        grant = Mock()
        self.ensure.side_effect = interrupted
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            sandboxes.add_hosts('platform', str, self.hosts[:2], grant=grant)
        grant.assert_not_called()
        first = self.tenants[fabric.HOST_PREFIX + 'host-1']['metadata']
        self.assertNotIn(fabric.INFRA, first.get('labels', {}))
        self.ensure.side_effect = self.seed
        live = sandboxes.add_hosts('platform', str, self.hosts[:2])
        self.assertEqual(live['host-1'], first['uid'])
        for changed in [dict(storage=41), dict(ring='other'), dict(cell=0)]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                sandboxes.add_hosts('platform', str, [replace(self.hosts[0], **changed)], grant=grant)
        meta = self.tenants[fabric.HOST_PREFIX + 'host-1']['metadata']
        meta['uid'] = 'replacement'
        meta.pop('labels')
        with self.assertRaisesRegex(ValueError, 'host configuration changed'):
            sandboxes.add_hosts('platform', str, self.hosts[:1], grant=grant)
        grant.assert_not_called()

    def test_duplicate_hosts_and_incompatible_definitions_fail_before_registration(self):
        with self.assertRaisesRegex(ValueError, 'duplicate host'):
            sandboxes.add_hosts('platform', str, self.hosts * 2)
        self.defs['diskpools.compute.tenon.io']['spec']['indexes'] = [{'fleetUnique': True}]
        with self.assertRaisesRegex(ValueError, 'incompatible definition'):
            sandboxes.add_hosts('platform', str, self.hosts)
        self.write.assert_not_called()

    def test_cli_storage_modes_and_selected_hosts(self):
        self.enterContext(patch.object(fabric, 'platform', return_value=('platform', str)))

        def command(*args):
            with patch.object(sys, 'argv', ['sandboxes.py', '--kubeconfig', 'offline', *args]):
                sandboxes.main()

        command('add-host', 'a', '--address', '10.1.0.1', '--endpoint', '10.2.0.1', '--cell', '0',
                '--device', '/dev/sda', '--device', '/dev/sdb')
        command('add-host', 'b', '--address', '10.1.0.2', '--endpoint', '10.2.0.2', '--cell', '1', '--external-storage')
        a, b = 'uid-blip-host-a', 'uid-blip-host-b'
        self.assertEqual(self.objects[a, 'DiskPool', 'a']['spec']['devices'], [{'path': '/dev/sda'}, {'path': '/dev/sdb'}])
        self.assertNotIn((b, 'DiskPool', 'b'), self.objects)
        with patch.object(sandboxes, 'enable') as enable:
            command('enable', 'acme', '--cidr', '10.70.0.0/16', '--image', 'image:v1', '--hosts', 'b,a', '--stage')
            enable.assert_called_once_with('platform', str, name='acme', cidr='10.70.0.0/16', image='image:v1',
                                           hosts={'a': a, 'b': b}, stage=True)
