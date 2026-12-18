"""Offline admin and tenant enrollment tests. Stand in for Key Vault and kubectl."""

from base64 import b64decode, urlsafe_b64encode
import datetime as dt
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

import admin
from azurevm import certs, cloud


KID = 'https://example.vault.azure.net/keys/client/' + 'a' * 32
IP = '192.0.2.42'
DIRECTORY = 'fbfacfea-8ea1-466d-b438-0a8bc30fdac4'
APP = '82585e4c-afaf-47a5-a0b1-ea305c626209'
USER = 'dba1975d-1967-4652-a230-93d8ec37abad'


def encode(value):
    return urlsafe_b64encode(value).decode().rstrip('=')


class AdminTest(unittest.TestCase):
    def token(self, resource):
        self.assertEqual(resource, cloud.ARM)
        return 'header.' + encode(json.dumps({'oid': self.oid}).encode()) + '.signature'

    def request(self, resource, method, url, body=None):
        self.assertEqual(resource, cloud.VAULT)
        url = url.split('?')[0]
        if method == 'GET' and url == 'https://example.vault.azure.net/secrets/tenon-cluster':
            return {'value': json.dumps(self.cluster)}, {}
        if method == 'GET' and url == KID:
            n = self.key.public_key().public_numbers().n
            return {'key': {'kty': 'RSA', 'e': 'AQAB', 'n': encode(n.to_bytes(256, 'big'))}}, {}
        self.assertEqual(method, 'POST')
        self.assertEqual(url, KID + '/sign')
        self.assertEqual(body['alg'], 'RS256')
        sig = self.key.sign(cloud.decode(body['value']), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        return {'value': encode(sig)}, {}

    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict('os.environ', HOME=home))
        self.enterContext(patch.object(cloud, 'token', self.token))
        self.enterContext(patch.object(cloud, 'request', self.request))
        self.key = rsa.generate_private_key(65537, 2048)
        vault = cloud.Signer(KID)
        self.oid = '01234567-89AB-CDEF-0123-456789ABCDEF'
        self.cluster = {'public_ip': IP, 'client_key_id': KID,
                        'client_ca': certs.issue(vault, vault.public(), 'client').decode(),
                        'server_ca': certs.issue(vault, vault.public(), 'server').decode()}

    def test_fresh_credentials(self):
        path = admin.kubeconfig('example')
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        data = json.loads(path.read_text())
        self.assertEqual([p for p in Path.home().rglob('*') if p.is_file()], [path])
        cluster = data['clusters'][0]['cluster']
        self.assertEqual(cluster['server'], f'https://{IP}:6443')
        self.assertEqual(cluster['tls-server-name'], 'tenon-api.tenon.svc')
        self.assertEqual(b64decode(cluster['certificate-authority-data']).decode(), self.cluster['server_ca'])
        user = data['users'][0]['user']
        self.assertEqual(set(user), {'client-certificate-data', 'client-key-data'})
        cert = x509.load_pem_x509_certificate(b64decode(user['client-certificate-data']))
        key = serialization.load_pem_private_key(b64decode(user['client-key-data']), None)
        self.assertIsInstance(key.curve, ec.SECP256R1)
        self.assertEqual(key.public_key().public_numbers(), cert.public_key().public_numbers())
        cert.verify_directly_issued_by(x509.load_pem_x509_certificate(self.cluster['client_ca'].encode()))
        self.assertEqual(cert.subject.rfc4514_string(), 'CN=entra:' + self.oid.lower())
        self.assertEqual(cert.not_valid_after - cert.not_valid_before, dt.timedelta(hours=1))
        self.assertEqual(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value),
                         [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])

        self.oid = '12345678-1234-1234-1234-123456789abc'
        with path.open() as previous:
            self.assertEqual(admin.kubeconfig('example'), path)
            self.assertEqual(json.load(previous), data)  # replacement, not an in-place edit
        latest = json.loads(path.read_text())['users'][0]['user']
        self.assertNotEqual(latest['client-key-data'], user['client-key-data'])
        cert = x509.load_pem_x509_certificate(b64decode(latest['client-certificate-data']))
        self.assertEqual(cert.subject.rfc4514_string(), 'CN=entra:' + self.oid)

    def test_reject_bad_identity_or_cluster(self):
        path = admin.kubeconfig('example')
        saved = path.read_bytes()
        for changes in [{'client_key_id': KID.rsplit('/', 1)[0]}, {'client_ca': self.cluster['server_ca']},
                        {'server_ca': 'not a CA'}, {'public_ip': '192.0.2.42/path'}]:
            with patch.dict(self.cluster, changes), self.assertRaises(ValueError):
                admin.kubeconfig('example')
        self.oid = 'not-a-uuid'
        self.assertRaises(ValueError, admin.kubeconfig, 'example')
        self.assertEqual(path.read_bytes(), saved)

    def test_operator_session_uses_issued_endpoint_and_cleans_up_on_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            with admin.operator('example', '--request-timeout=30s') as (k, cluster):
                path = Path(k[2])
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(path.read_text())['clusters'][0]['cluster'], cluster)
                delegated = admin.fabric.delegated(k, cluster['server'])
                self.assertEqual(delegated('tenant'), ['kubectl', '--kubeconfig', str(path), '--request-timeout=30s',
                                                      '--server', f'https://{IP}:6443/tenants/tenant', '-n', 'default'])
                raise RuntimeError('interrupted')
        self.assertFalse(path.exists())


class TenantTest(unittest.TestCase):
    def setUp(self):
        self.target = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'target'
        self.target.write_text('target cluster')
        self.auth = {'requestheader-username-headers': '["X-Remote-User"]',
                     'requestheader-group-headers': '["x-remote-group"]',
                     'requestheader-allowed-names': '["proxy"]', 'requestheader-client-ca-file': 'proxy CA'}
        self.proxy = {'caBundle': 'proxy CA', 'allowedNames': ['proxy']}
        self.tenant = None
        self.user = 'alice "admin"'
        self.resources = [{'name': 'tenonnamespaces'}]
        self.network = None
        self.roles = {}
        self.bindings = {}
        self.config = admin.config(IP, 'serving CA', 'admin cert', 'admin key')
        self.issue = self.enterContext(patch('admin._credentials', return_value=self.config))
        self.enterContext(patch('subprocess.check_output', self.kubectl))
        self.enterContext(patch('admin.fabric.ensure', self.ensure))

    def ensure(self, target, objects, *, create=True):
        self.assertEqual(target[-2:], ['--server', f'https://{IP}:6443/tenants/uid-1'])
        for obj in objects:
            key = obj['metadata']['name']
            if create:
                self.roles[key] = obj
            else:
                self.assertEqual(self.roles[key], obj)

    def kubectl(self, argv, input, text):
        self.assertEqual(argv[:2], ['kubectl', '--kubeconfig'])
        path, args = Path(argv[2]), argv[3:]
        if path == self.target:
            if args[:2] == ['auth', 'whoami']:
                return json.dumps({'status': {'userInfo': {'username': self.user}}})
            if args[:5] == ['-n', 'kube-system', 'get', 'configmap', 'extension-apiserver-authentication']:
                return json.dumps({'data': self.auth})
            if args[0] == 'apply':
                self.aggregation = input
                return ''
            if args[0] == 'wait':
                self.assertIn('apiservice/v1.tenon.io', args)
                self.assertIn('apiservice/v1alpha1.mortise.tenon.io', args)
                self.assertIn('--for=condition=Available', args)
                self.waited = args
                return ''
            self.assertEqual(args[:2], ['get', '--raw'])
            _, _, group, version = args[2].split('/')
            self.assertIn(f'apiservice/{version}.{group}', self.waited)
            return json.dumps({'groupVersion': f'{group}/{version}', 'resources': self.resources})

        self.assertEqual(json.loads(path.read_text()), self.config)
        if args[:3] == ['get', 'tenontenants', 'acme']:
            self.operator = path
            return json.dumps(self.tenant) if self.tenant else ''
        self.assertEqual(path, self.operator)
        if args[:3] == ['get', 'tenonresourcedefinitions', admin.fabric.NETWORK]:
            return '{"metadata":{}}' if self.network else ''
        if args[:3] == ['get', admin.fabric.NETWORK, 'acme']:
            return json.dumps({'metadata': {}, 'spec': self.network})
        if args[0] == '--server':
            self.assertEqual(args[1:4], [f'https://{IP}:6443/tenants/uid-1', 'get', 'tenonrolebindings'])
            return json.dumps(self.bindings[args[4]]) if args[4] in self.bindings else ''
        if args[:2] == ['create', '--raw']:
            self.assertEqual(args[2], '/tenants/uid-1/apis/tenon.io/v1/transactions')
            for item in json.loads(input)['writes']:
                self.assertEqual(item['resource'], 'tenonrolebindings')
                if item['verb'] == 'create':
                    obj = item['object']
                    key = obj['metadata']['name']
                    self.assertNotIn(key, self.bindings)
                    obj['metadata'].update(uid='binding-' + key, resourceVersion='7')
                    self.bindings[key] = obj
                else:
                    self.assertEqual(item['verb'], 'delete')
                    self.assertEqual(item['preconditions'], {'uid': 'binding-' + item['name'], 'resourceVersion': '7'})
                    del self.bindings[item['name']]
            return ''
        if args[0] in ('create', 'replace'):
            self.assertEqual(args[0], 'replace' if self.tenant else 'create')
            self.tenant = yaml.safe_load(input)
            if args[0] == 'replace':
                self.assertEqual(self.tenant['metadata']['resourceVersion'], '42')
            else:
                self.tenant['metadata'].update(uid='uid-1', resourceVersion='42')
                self.tenant['spec'].setdefault('cell', 1)
            return json.dumps(self.tenant)
        self.fail(args)

    def enroll(self, **options):
        admin.tenant_add('example', 'acme', self.target, **options)

    def grants(self):
        return {(obj['roleRef']['name'], obj['subjects'][0]['name']) for obj in self.bindings.values()}

    def test_enrollment_and_repeat(self):
        self.enroll(storage_mb=128, objects=1000)
        self.assertFalse(self.operator.exists())
        self.assertEqual(self.grants(), {('tenant-operator', 'k8s:' + self.user)})
        self.assertEqual(self.roles['default']['kind'], 'TenonNamespace')
        self.assertIn('ip: ' + IP, self.aggregation)
        ca = self.config['clusters'][0]['cluster']['certificate-authority-data']
        self.assertIn('caBundle: ' + ca, self.aggregation)
        self.assertNotIn('compute.tenon.io', self.aggregation)
        del self.tenant['metadata']['annotations']  # standalone proxy registration
        self.assertRaises(ValueError, admin.tenant_add, 'example', 'acme', directory=DIRECTORY, client_id=APP)
        self.user = 'bob'
        self.enroll(objects=0)
        self.assertIn(('tenant-operator', 'k8s:bob'), self.grants())
        self.assertEqual(self.tenant['spec'], {'frontProxy': self.proxy, 'cell': 1,
                                              'limits': {'storageMB': 128, 'objects': 0}})
        self.assertEqual(self.tenant['metadata']['annotations'][admin.fabric.OWNER], 'default/tenant/acme')
        self.assertEqual(self.issue.call_count, 3)
        self.assertEqual(self.target.read_text(), 'target cluster')

    def test_direct_grants_are_explicit_and_directory_scoped(self):
        def add(d):
            admin.tenant_add('example', 'acme', directory=d, client_id=APP)

        def access(d, **kw):
            return admin.tenant_access('example', 'acme', d, USER.upper(), **kw)

        add(DIRECTORY.upper())
        add(DIRECTORY)
        self.assertEqual(self.bindings, {})
        self.assertEqual(len(self.tenant['spec']['oidc']), 1)
        issuer = f'https://login.microsoftonline.com/{DIRECTORY}/v2.0'
        self.assertEqual(self.tenant['spec']['oidc'][0], dict(issuerURL=issuer, clientID=APP, usernameClaim='oid',
                                                            prefix='entra-' + DIRECTORY))
        other = 'e6808957-4aed-48bf-bc53-0a26377377b0'
        self.assertRaises(ValueError, access, other)
        self.assertRaises(ValueError, admin.tenant_add, 'example', 'acme', directory=other, client_id=USER)
        add(other)
        login = access(DIRECTORY)
        self.assertEqual(login, access(DIRECTORY))
        self.assertEqual(login['clusters'][0]['cluster'], dict(self.config['clusters'][0]['cluster'],
                                                               server=f'https://{IP}:6443/tenants/uid-1'))
        auth = login['users'][0]['user']
        self.assertEqual(set(auth), {'exec'})
        self.assertEqual(auth['exec']['command'], 'kubectl')
        args = auth['exec']['args']
        self.assertEqual(args[:2], ['oidc-login', 'get-token'])
        self.assertIn('--oidc-client-id=' + APP, args)
        self.assertIn('--oidc-issuer-url=' + issuer, args)
        self.assertNotIn('admin key', json.dumps(login))
        access(other)
        self.assertEqual(len(self.bindings), 2)
        access(DIRECTORY, revoke=True)
        access(DIRECTORY, revoke=True)
        self.assertEqual(self.grants(), {('tenant-user', f'oidc:entra-{other}:{USER}')})

    def test_fabric_preserves_ca_and_grants_compute_to_both_logins(self):
        self.tenant = {'metadata': {'name': 'acme', 'uid': 'uid-1', 'resourceVersion': '42',
                                    'annotations': {admin.fabric.OWNER: 'default/tenant/acme'}},
                       'spec': {'cell': 2, 'clientCA': 'customer CA', 'throughput': {'weight': 8}}}
        self.network = {'tenantUID': 'uid-1', 'egress': 'MeshOnly',
                        'clientCASha256': sha256(b'customer CA').hexdigest()}
        self.roles['sandbox-user'] = yaml.safe_load((admin.REPO / 'blip/deploy/sandbox-user.yaml').read_text())
        self.enroll(directory=DIRECTORY, client_id=APP)
        self.assertIn('apiservice/v1alpha1.compute.tenon.io', self.waited)
        self.assertIn('group: compute.tenon.io', self.aggregation)
        self.assertEqual(self.tenant['spec']['clientCA'], 'customer CA')
        self.assertEqual(self.tenant['spec']['throughput'], {'weight': 8})
        self.assertEqual(self.tenant['spec']['frontProxy'], self.proxy)
        access = ('example', 'acme', DIRECTORY, USER)
        admin.tenant_access(*access)
        self.assertIn(('sandbox-user', 'k8s:' + self.user), self.grants())
        self.assertIn(('sandbox-user', f'oidc:entra-{DIRECTORY}:{USER}'), self.grants())
        self.assertEqual(len(self.bindings), 4)
        admin.tenant_access(*access, revoke=True)
        self.assertEqual(len(self.bindings), 2)
        for changes in [{'egress': 'Isolated'}, {'tenantUID': 'replaced'}, {'clientCASha256': 'stale'}]:
            with patch.dict(self.network, changes):
                self.assertRaises(ValueError, self.enroll)
                self.assertRaises(ValueError, admin.tenant_access, *access)

    def test_protected_tenants_and_immutable_settings(self):
        self.enroll(cell=0)
        self.assertEqual(self.tenant['spec']['cell'], 0)
        for meta, spec in [({'labels': {'blip.tenon.io/infrastructure': 'true'}}, {}),
                           ({'labels': {'mortise.tenon.io/execution': 'true'}}, {}),
                           ({'annotations': {'blip.tenon.io/fabric': 'default/host/acme'}}, {}),
                           ({'deletionTimestamp': 'now'}, {}), ({'resourceVersion': ''}, {}),
                           ({}, {'frontProxy': None}), ({}, {'frontProxy': dict(self.proxy, caBundle='other')}),
                           ({}, {'frontProxy': dict(self.proxy, allowedNames=['other'])}), ({}, {'cell': 1})]:
            with patch.dict(self.tenant['metadata'], meta), patch.dict(self.tenant['spec'], spec):
                self.assertRaises(ValueError, self.enroll, cell=0, storage_mb=1)
                self.assertNotIn('limits', self.tenant['spec'])
        for name in ('blip-host-node', 'mortise-system'):
            self.assertRaises(ValueError, admin.tenant_add, 'example', name, directory=DIRECTORY, client_id=APP)

    def test_invalid_inputs(self):
        for options in [{'cell': -1}, {'cell': 2**32}, {'storage_mb': -1}, {'objects': -1}]:
            self.assertRaises(ValueError, self.enroll, **options)
        for options in [{}, {'directory': DIRECTORY}, {'directory': 'common', 'client_id': APP}]:
            self.assertRaises(ValueError, admin.tenant_add, 'example', 'acme', **options)
        for field in ('username-headers', 'group-headers', 'allowed-names'):
            with patch.dict(self.auth, {'requestheader-' + field: '[]'}):
                self.assertRaises(ValueError, self.enroll)
        self.issue.assert_not_called()

    def test_empty_discovery(self):
        self.resources = []
        self.assertRaisesRegex(ValueError, 'discovery failed', self.enroll)
