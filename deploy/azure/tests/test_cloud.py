"""Azure permissions and Linux Run Command behavior without cloud credentials."""

from base64 import b64encode
from contextlib import redirect_stderr
import hashlib
import hmac
from io import StringIO
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from azurevm import certs, cloud


GROUP = '/subscriptions/sub/resourceGroups/test'
VAULT = GROUP + '/providers/Microsoft.KeyVault/vaults/test'
IDENTITY = GROUP + '/providers/Microsoft.ManagedIdentity/userAssignedIdentities/test'
TAGS = {'tenon-deploy': 'test'}


class GrantTest(unittest.TestCase):
    def test_retry_and_remove_keep_client_signing_off_the_seed(self):
        config = dict(dns='zone', rg_id=GROUP, vault_id=VAULT, defer_grants=False, identity_id=IDENTITY, replicas=3)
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
                                           'zone', VAULT + '/keys/tenon-service'])
            cloud.grant_controller(config, 'seed', remove=True)
            remaining = [p.split('/providers/Microsoft.Authorization/')[0] for p in assignments]
            self.assertCountEqual(remaining, [s for s in scopes if s != GROUP])

    def test_only_teardown_defers_a_denied_role_assignment(self):
        config = dict(dns='zone', rg_id=GROUP, vault_id=VAULT, defer_grants=False, identity_id=IDENTITY, replicas=3)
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
        self.config = dict(dns='zone', rg_id=GROUP, vault='test', vault_id=VAULT, defer_grants=True, client_ca='ca', pools={})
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
        for domain in ('server', 'peer', 'service'):
            self.assertIn(f'Key Vault Crypto User: {VAULT}/keys/tenon-{domain}', output)
        self.assertIn('Private DNS Zone Contributor: zone', output)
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

    def test_down_stops_controllers_before_other_vms_and_network(self):
        objects = {}

        def add(name, kind, uid=''):
            objects[name] = dict(id=name, name=name, type=kind, tags={**TAGS, 'tenon-uid': uid})

        add('tenon-2', 'microsoft.compute/virtualmachines', 'seed-2')
        for role in ('tenon-7', 'mortise-8', 'blip-3'):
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
        self.assertCountEqual(deleted[:3], ['tenon-2', 'tenon-7', 'mortise-8'])
        self.assertEqual(deleted[3], 'blip-3')
        self.assertCountEqual(deleted[-3:-1], ['api', 'extensions'])
        self.assertEqual(deleted[-1], 'vnet')
        self.assertEqual(list(objects), ['other'])


class RunCommandTest(unittest.TestCase):
    def test_one_storage_request_per_command_with_individual_blob_grants(self):
        key = b64encode(b'local-key-for-testing').decode()
        config = dict(storage_id=GROUP + '/storageAccounts/demo', blip_sha='a' * 64)
        assets = dict(config, kernel_sha='b' * 64)
        read = self.enterContext(patch.object(cloud, 'arm', return_value={'keys': [{'value': key}]}))
        self.enterContext(patch.object(cloud, 'request', return_value=({'value': [{'message': '__TENON_RC=0'}]}, {})))
        self.addCleanup(cloud._blob_signing_key.reset, cloud._blob_signing_key.set(None))
        for cfg, service in ((config, 'blip'), (assets, 'kernel')):
            url = cloud.binary_url(cfg, service)
            self.assertNotIn(key, url + json.dumps(cfg))
            parts = urlsplit(url)
            self.assertEqual(parts.scheme, 'https')
            self.assertEqual(parts.netloc, 'demo.blob.core.windows.net')
            self.assertEqual(parts.path, f"/binaries/{service}-{cfg[service + '_sha']}")
            query = parse_qs(parts.query)
            expiry, = query['se']
            fields = ['r', '', expiry, '/blob/demo' + parts.path, '', '', 'https', '2022-11-02', 'b'] + [''] * 7
            mac = hmac.digest(b'local-key-for-testing', '\n'.join(fields).encode(), hashlib.sha256)
            self.assertEqual(query, dict(sp=['r'], se=[expiry], spr=['https'], sv=['2022-11-02'], sr=['b'],
                                         sig=[b64encode(mac).decode()]))
        read.assert_called_once_with('POST', config['storage_id'] + '/listKeys', cloud.STORAGE)
        cloud.run_command('/vm', 'true')
        cloud.binary_url(config, 'blip')
        self.assertEqual(read.call_count, 2)

    def test_interrupted_command_never_reuses_key_across_claims_accounts_or_rotation(self):
        config = dict(storage_id=GROUP + '/storageAccounts/demo', tenon_sha='a' * 64)
        second = dict(config, storage_id=GROUP + '/storageAccounts/other')
        self.addCleanup(cloud._blob_signing_key.reset, cloud._blob_signing_key.set(None))
        self.addCleanup(cloud.before_write.reset, cloud.before_write.set(lambda: None))
        now = self.enterContext(patch.object(cloud.time, 'monotonic', return_value=1))
        keys = self.enterContext(patch.object(cloud, 'storage_key', return_value=b64encode(b'key')))
        cloud.binary_url(config, 'tenon')
        cloud.before_write.set(lambda: None)
        cloud.binary_url(config, 'tenon')
        cloud.binary_url(second, 'tenon')
        now.return_value = 62
        cloud.binary_url(second, 'tenon')
        self.assertEqual([call.args[0] for call in keys.call_args_list], [config, config, second, second])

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
