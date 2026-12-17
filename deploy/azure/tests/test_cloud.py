"""Azure permissions and Linux Run Command behavior without cloud credentials."""

from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from azurevm import certs, cloud


GROUP = '/subscriptions/sub/resourceGroups/test'
VAULT = GROUP + '/providers/Microsoft.KeyVault/vaults/test'
IDENTITY = GROUP + '/providers/Microsoft.ManagedIdentity/userAssignedIdentities/test'
TAGS = {'tenon-deploy': 'test'}


class GrantTest(unittest.TestCase):
    def test_retry_and_remove_keep_client_signing_off_the_seed(self):
        config = dict(rg_id=GROUP, vault_id=VAULT, defer_grants=False, identity_id=IDENTITY, replicas=3)
        assignments = {}

        def arm(method, path, version, body=None):
            if method == 'GET':
                return assignments.get(path)
            if method == 'DELETE':
                return assignments.pop(path)
            self.assertEqual(method, 'PUT')
            self.assertEqual(body['properties']['principalId'], 'seed')
            assignments[path] = body

        with patch.object(cloud, 'arm', arm):
            for _ in range(2):
                cloud.grant_controller(config, 'seed')
            scopes = [path.split('/providers/Microsoft.Authorization/')[0] for path in assignments]
            self.assertCountEqual(scopes, [GROUP, IDENTITY, VAULT + '/keys/tenon-server', VAULT + '/keys/tenon-peer',
                                           *(VAULT + f'/secrets/tenon-replica-{i}' for i in range(3))])
            cloud.grant_controller(config, 'seed', remove=True)
            remaining = [p.split('/providers/Microsoft.Authorization/')[0] for p in assignments]
            self.assertCountEqual(remaining, [s for s in scopes if s != GROUP])

    def test_only_teardown_defers_a_denied_role_assignment(self):
        config = dict(rg_id=GROUP, vault_id=VAULT, defer_grants=False, identity_id=IDENTITY, replicas=3)
        denied = cloud.AzureError(403, 'AuthorizationFailed', '/roleAssignments/test')
        with patch.object(cloud, 'arm', side_effect=[denied, {'id': 'role'}, denied,
                                                    cloud.AzureError(500, 'InternalError', '/roleAssignments/test')]):
            with self.assertRaises(cloud.AzureError):
                cloud.grant_controller(config, 'seed')
            with redirect_stderr(StringIO()) as err:
                cloud.grant_controller(config, 'seed', remove=True)
            self.assertIn(f'remove Virtual Machine Contributor for seed on {GROUP} externally', err.getvalue())
            with self.assertRaises(cloud.AzureError):
                cloud.grant_controller(config, 'seed', remove=True)


class DeferredTest(unittest.TestCase):
    def setUp(self):
        self.cli = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tenon-azure'))
        self.resources = {VAULT: dict(tags=TAGS, properties=dict(provisioningState='Succeeded')),
                          IDENTITY: dict(tags=TAGS, properties=dict(clientId='client', principalId='principal'))}
        self.config = dict(rg_id=GROUP, vault='test', vault_id=VAULT, defer_grants=True, client_ca='ca', pools={})
        self.err = self.enterContext(redirect_stderr(StringIO()))

        def read(method, rid, version):
            self.assertEqual(method, 'GET')
            return self.resources[rid]  # No role assignment requests, even reads.

        self.enterContext(patch.object(cloud, 'arm', read))

    def test_tagged_vault_and_identity_need_no_role_assignment_access(self):
        with patch.object(cloud, 'request', side_effect=cloud.AzureError(404, 'SecretNotFound', '/secrets/tenon-cluster')):
            self.assertIsNone(self.cli['vault'](self.config, 'caller', {}))
        with patch.object(cloud, 'signer'), patch.object(certs, 'verify_ca'), patch.object(
                cloud, 'request', return_value=({'value': 'issued'}, {})):
            self.cli['identity'](self.config)
        self.assertEqual(self.config['client_id'], 'client')
        output = self.err.getvalue()
        self.assertIn('Controller identity principal', output)
        self.assertIn('Virtual Machine Contributor: ' + GROUP, output)
        self.assertIn('Managed Identity Operator: ' + IDENTITY, output)
        for domain in ('server', 'peer'):
            self.assertIn(f'Key Vault Crypto User: {VAULT}/keys/tenon-{domain}', output)
        for n in range(3):
            self.assertIn(f'Key Vault Secrets User: {VAULT}/secrets/tenon-replica-{n}', output)
        self.assertNotIn('tenon-client', output)

    def test_missing_or_unowned_resources(self):
        self.resources[VAULT] = None
        with self.assertRaisesRegex(ValueError, 'pre-created'):
            self.cli['vault'](self.config, 'caller', {})
        self.resources[VAULT] = self.resources[IDENTITY] = {'tags': {}}
        with self.assertRaisesRegex(RuntimeError, 'ownership'):
            self.cli['vault'](self.config, 'caller', {})
        with self.assertRaisesRegex(ValueError, 'unowned'):
            self.cli['identity'](self.config)

    def test_down_deletes_tagged_resources_without_touching_roles(self):
        resources = [dict(id=rid, type=rid.split('/providers/')[1].rsplit('/', 1)[0], name='test', tags=TAGS)
                     for rid in self.resources]
        resources.append(dict(id='foreign', tags={'tenon-deploy': 'other'}))
        deleted = []

        def az(argv):
            if argv[:3] == ['az', 'account', 'show']:
                return json.dumps({'id': 'sub'})
            if argv[:3] == ['az', 'resource', 'list']:
                return json.dumps(resources)
            self.assertEqual(argv[:4], ['az', 'resource', 'delete', '--ids'])
            deleted.append(argv[4])
            return ''

        args = ['tenon-azure', 'down', '-g', 'test', '--vault', 'test', '--yes', '--defer-grants']
        with tempfile.TemporaryDirectory() as home, patch.dict('os.environ', HOME=home), patch('os.umask'), \
                patch('sys.argv', args), patch.object(cloud, 'CLI'), patch.object(subprocess, 'check_output', az):
            self.cli['main']()
        self.assertCountEqual(deleted, [IDENTITY, VAULT])
        self.assertIn('Controller identity principal: remove externally', self.err.getvalue())
        self.assertIn('Virtual Machine Contributor: ' + GROUP, self.err.getvalue())

    def test_down_stops_successor_seeds_then_every_pool_before_network(self):
        objects = {}

        def add(name, kind, uid=''):
            objects[name] = dict(id=name, name=name, type=kind, tags={**TAGS, 'tenon-uid': uid})

        add('tenon-2-successor', 'microsoft.compute/virtualmachines', 'seed-2')
        for role in ('tenon', 'mortise', 'blip'):
            add(role, 'Microsoft.Compute/virtualMachines', 'worker')
            add(role + '-nic', 'Microsoft.Network/networkInterfaces')
            add(role + '-disk', 'Microsoft.Compute/disks')
        add('api', 'Microsoft.Network/loadBalancers')
        add('extensions', 'MICROSOFT.NETWORK/LOADBALANCERS')
        add('vnet', 'Microsoft.Network/virtualNetworks')
        add('other', 'Another.Provider/disks')
        deleted = []

        def az(argv):
            if argv[2] == 'list':
                return json.dumps(list(objects.values()))
            self.assertEqual(argv[2:4], ['delete', '--ids'])
            deleted.append(objects.pop(argv[4])['name'])
            return ''

        with tempfile.TemporaryDirectory() as d, patch.object(subprocess, 'check_output', az):
            args = SimpleNamespace(vault='test', rg_id=GROUP, resource_group='test', pending=Path(d) / 'pending',
                                   defer_grants=True, monitoring=None)
            self.cli['down'](args)
        self.assertEqual(deleted[0], 'tenon-2-successor')
        self.assertCountEqual(deleted[1:4], ['tenon', 'mortise', 'blip'])
        self.assertCountEqual(deleted[-3:-1], ['api', 'extensions'])
        self.assertEqual(deleted[-1], 'vnet')
        self.assertEqual(list(objects), ['other'])


class RunCommandTest(unittest.TestCase):
    def arm(self, resource, method, url, body=None):
        if method == 'POST':
            with tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / 'script.sh'
                script.write_text('\n'.join(body['script']))
                result = subprocess.run(['/bin/sh', script], text=True, capture_output=True)
                self.assertFalse(script.exists())
            self.message = f'Enable succeeded: \n[stdout]\n{result.stdout}\n[stderr]\n{result.stderr}'
            return {}, {'Location': cloud.ARM + '/operation'}
        self.assertEqual(url, cloud.ARM + '/operation')
        return {'value': [{'code': 'ProvisioningState/succeeded', 'message': self.message}]}, {}

    @patch('time.sleep')
    def test_linux_output(self, sleep):
        with patch.object(cloud, 'request', self.arm):
            self.assertEqual(cloud.run_command('/vm', 'echo csr; echo warning >&2'), 'csr')
            with self.assertRaisesRegex(RuntimeError, r'^guest command failed on /vm \(exit 1\)$'):
                cloud.run_command('/vm', 'echo private >&2\nfalse | true\necho done')
