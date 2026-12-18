"""Operator credentials, tenant enrollment and tenant-local user grants."""

import base64
from contextlib import contextmanager
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from azurevm import certs, cloud


MANIFESTS = Path(__file__).with_name('manifests')
REPO = MANIFESTS.parents[2]
sys.path.insert(0, str(REPO))
from blip.deploy import fabric


def caller_oid() -> str:
    token = cloud.token(cloud.ARM)
    try:
        _, payload, _ = token.split('.')
        return str(uuid.UUID(json.loads(cloud.decode(payload))['oid']))
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("could not determine the caller's oid from the ARM token") from None


def _config(name, cluster, user):
    return {'apiVersion': 'v1', 'kind': 'Config', 'current-context': name,
            'clusters': [{'name': name, 'cluster': cluster}], 'users': [{'name': name, 'user': user}],
            'contexts': [{'name': name, 'context': {'cluster': name, 'user': name}}]}


def config(public_ip, server_ca, cert, key) -> dict:
    def encode(data):
        return base64.b64encode(data.encode()).decode()

    cluster = {'server': f'https://{IPv4Address(public_ip)}:6443', 'tls-server-name': certs.API_DNS,
               'certificate-authority-data': encode(server_ca)}
    user = {'client-certificate-data': encode(cert), 'client-key-data': encode(key)}
    return _config('tenon', cluster, user)


def _credentials(vault):
    if not re.fullmatch(r'[a-zA-Z0-9-]+', vault):
        raise ValueError('expected a Key Vault name')
    oid = caller_oid()
    url = f'https://{vault}.vault.azure.net/secrets/tenon-cluster?api-version=7.4'
    cluster = json.loads(cloud.request(cloud.VAULT, 'GET', url)[0]['value'])
    x509.load_pem_x509_certificate(cluster['server_ca'].encode())
    signer = cloud.signer(cluster, 'client')
    root = signer.public()
    certs.verify_ca(root, 'client', cluster['client_ca'].encode())
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
    cert = certs.issue(signer, root, 'client', csr, ('entra:' + oid,), admin=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return config(cluster['public_ip'], cluster['server_ca'], cert.decode(), pem.decode())


def kubeconfig(vault) -> Path:
    data = _credentials(vault)
    path = Path.home() / '.kube' / f'tenon-{vault}.kubeconfig'
    path.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / path.name
        staged.write_text(json.dumps(data))
        staged.chmod(0o600)
        staged.replace(path)
    return path


def _kubectl(path, *args, stdin=None):
    return subprocess.check_output(['kubectl', '--kubeconfig', str(path), *args], input=stdin, text=True).strip()


def _front_proxy(target):
    auth = _kubectl(target, '-n', 'kube-system', 'get', 'configmap', 'extension-apiserver-authentication', '-o', 'json')
    data = json.loads(auth)['data']
    for key, expected in [('username', 'x-remote-user'), ('group', 'x-remote-group')]:
        headers = json.loads(data[f'requestheader-{key}-headers'])
        if not isinstance(headers, list) or not headers or str(headers[0]).lower() != expected:
            raise ValueError('standard Kubernetes request headers required')
    names = json.loads(data['requestheader-allowed-names'])
    ca = data['requestheader-client-ca-file']
    if not ca or not isinstance(names, list) or not names or not all(isinstance(n, str) and n.strip() for n in names):
        raise ValueError('a front proxy CA and explicit allowed names are required')
    return {'caBundle': ca, 'allowedNames': names}


def _issuer(directory, client_id):
    directory = str(uuid.UUID(str(directory)))
    return {'issuerURL': f'https://login.microsoftonline.com/{directory}/v2.0',
            'clientID': str(uuid.UUID(str(client_id))), 'usernameClaim': 'oid', 'prefix': f'entra-{directory}'}


def _login(cluster, uid, issuer):
    # Only the public connection data goes to the user. kubelogin obtains an ID
    # token for the shared public client using the directory-specific authority.
    args = ['oidc-login', 'get-token', '--oidc-issuer-url=' + issuer['issuerURL'],
            '--oidc-client-id=' + issuer['clientID'], '--oidc-extra-scope=profile',
            '--oidc-extra-scope=offline_access', '--oidc-pkce-method=S256']
    plugin = {'apiVersion': 'client.authentication.k8s.io/v1', 'command': 'kubectl', 'args': args,
              'interactiveMode': 'IfAvailable'}
    endpoint = dict(cluster, server=f"{cluster['server']}/tenants/{uid}")
    return _config(f"joinery-{uid}-{issuer['prefix']}", endpoint, {'exec': plugin})


@contextmanager
def session(data, *options):
    with tempfile.NamedTemporaryFile('w') as operator:
        json.dump(data, operator)
        operator.flush()
        yield ['kubectl', '--kubeconfig', operator.name, *options], data['clusters'][0]['cluster']


def operator(vault, *options):
    return session(_credentials(vault), *options)


def _customer(k, name, *, create=False, proxy=None):
    fabric.name(name)
    if name == 'mortise-system' or name.startswith(fabric.HOST_PREFIX):
        raise ValueError('reserved tenant name')
    obj = fabric.get(k, 'tenontenants', name)
    # A customer may be registered before Blip is installed. If allocated,
    # check the immutable network's UID, CA pin and isolation policy as well.
    network = None
    if fabric.get(k, 'tenonresourcedefinitions', fabric.NETWORK):
        network = fabric.get(k, fabric.NETWORK, name)
    if network:
        fabric.customer(obj, name, network['spec'])
        if network['spec']['egress'] == 'Isolated':
            raise ValueError('execution tenants are platform-only')
    owner = f'default/tenant/{name}'
    if not obj and create:
        obj = fabric.resource('TenonTenant', name, spec={})
        obj['metadata']['annotations'] = {fabric.OWNER: owner}
    else:
        # A standalone proxy registration can join the fabric only when the
        # same cluster enrolls again. Never claim an arbitrary tenant by name.
        if obj and proxy and obj['spec'].get('frontProxy') == proxy:
            obj['metadata'].setdefault('annotations', {}).setdefault(fabric.OWNER, owner)
        fabric.registration(obj, 'tenant', name)
        meta = obj['metadata']
        if fabric.EXECUTION in meta.get('labels', {}) or not meta.get('resourceVersion'):
            raise ValueError('expected a live customer registration')
    return obj, bool(network)


def _enroll(k, obj, proxy, issuer, cell, storage_mb, objects):
    spec = obj['spec']
    for key, value in [('cell', cell), ('frontProxy', proxy)]:
        if value is not None and spec.setdefault(key, value) != value:
            raise ValueError(f'cannot change tenant {key}')
    if issuer:
        providers = spec.setdefault('oidc', [])
        for old in providers:
            if not old.get('prefix') or (old['prefix'].startswith('entra-') and old['clientID'] != issuer['clientID']):
                raise ValueError('expected prefixed issuers and one shared Joinery client ID')
            if old != issuer and (old['issuerURL'] == issuer['issuerURL'] or old['prefix'] == issuer['prefix']):
                raise ValueError('cannot change an existing issuer or reuse its prefix')
        if issuer not in providers:
            providers.append(issuer)
    for key, value in [('storageMB', storage_mb), ('objects', objects)]:
        if value is not None:
            spec.setdefault('limits', {})[key] = value
    # Replace the checked resourceVersion; never patch a replacement tenant.
    verb = 'replace' if obj['metadata'].get('uid') else 'create'
    return json.loads(fabric.kubectl(k, verb, '-o', 'json', objects=[obj]))


def _seed(target, compute):
    import yaml
    objects = list(yaml.safe_load_all((REPO / 'tenon/deploy/tenant.yaml').read_text()))
    deadline = time.monotonic() + 60
    while True:
        try:
            fabric.ensure(target, objects)
            break
        except subprocess.CalledProcessError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
    if compute:
        fabric.ensure(target, [yaml.safe_load((REPO / 'blip/deploy/sandbox-user.yaml').read_text())], create=False)


def _bindings(k, target, uid, user, compute, *, revoke=False):
    roles = ['tenant-operator' if user.startswith('k8s:') else 'tenant-user']
    if compute or revoke:
        roles.append('sandbox-user')
    writes = []
    for role in roles:
        grant = fabric.user_binding(role, user)
        key = grant['metadata']['name']
        current = fabric.get(target, 'tenonrolebindings', key)
        item = {'apiVersion': 'tenon.io/v1', 'resource': 'tenonrolebindings'}
        if current:
            fabric.check(current, grant)
            if revoke:
                pre = {f: current['metadata'][f] for f in ('uid', 'resourceVersion')}
                writes.append(dict(item, verb='delete', name=key, preconditions=pre))
        elif not revoke:
            writes.append(dict(item, verb='create', object=grant))
    if writes:
        path = f'/tenants/{uid}/apis/tenon.io/v1/transactions'
        subprocess.check_output([*k, 'create', '--raw', path, '-f', '-'], text=True, input=json.dumps({'writes': writes}))


def tenant_access(vault, name, directory, user, *, revoke=False):
    directory, user = str(uuid.UUID(str(directory))), str(uuid.UUID(str(user)))
    with operator(vault) as (k, cluster):
        obj, compute = _customer(k, name)
        uid = obj['metadata']['uid']
        target = [*k, '--server', f"{cluster['server']}/tenants/{uid}"]
        identity = f'oidc:entra-{directory}:{user}'
        if not revoke:
            issuer = next((o for o in obj['spec'].get('oidc', []) if o.get('prefix') == 'entra-' + directory), None)
            if not issuer or issuer != _issuer(directory, issuer['clientID']):
                raise ValueError('enroll this directory with tenant add first')
            _seed(target, compute)
        _bindings(k, target, uid, identity, compute, revoke=revoke)
        if not revoke:
            return _login(cluster, uid, issuer)


def _aggregate(target, cluster, compute):
    import yaml

    groups = ['tenon.io/v1', 'mortise.tenon.io/v1alpha1']
    if compute:
        groups.append(fabric.COMPUTE)
    manifest = {obj['kind']: obj for obj in yaml.safe_load_all((MANIFESTS / 'aggregation.yaml').read_text())}
    ip = urlsplit(cluster['server']).hostname
    manifest['Endpoints']['subsets'][0]['addresses'] = [{'ip': ip}]
    manifest['EndpointSlice']['endpoints'][0]['addresses'] = [ip]
    template = manifest.pop('APIService')
    services = []
    for gv in groups:
        group, version = gv.split('/')
        name = f'{version}.{group}'
        spec = dict(template['spec'], group=group, version=version, caBundle=cluster['certificate-authority-data'])
        manifest[name] = dict(template, metadata={'name': name}, spec=spec)
        services.append('apiservice/' + name)
    _kubectl(target, 'apply', '-f', '-', stdin=yaml.safe_dump_all(manifest.values(), sort_keys=False))
    _kubectl(target, 'wait', '--for=condition=Available', '--timeout=120s', *services)
    for gv in groups:
        discovery = json.loads(_kubectl(target, 'get', '--raw', '/apis/' + gv))
        if discovery.get('groupVersion') != gv or not discovery.get('resources'):
            raise ValueError(f'{gv} discovery failed')


def tenant_add(vault, name, kubeconfig=None, cell=None, storage_mb=None, objects=None, *, directory=None, client_id=None):
    if bool(directory) != bool(client_id) or not (directory or kubeconfig):
        raise ValueError('pass --directory and --client-id, --kubeconfig, or both')
    issuer = _issuer(directory, client_id) if directory else None
    if cell is not None and (type(cell) is not int or not 0 <= cell < 256):
        raise ValueError('--cell must be in 0..255')
    for flag, value in [('--storage-mb', storage_mb), ('--objects', objects)]:
        if value is not None and (type(value) is not int or not 0 <= value < 2**64):
            raise ValueError(f'{flag} must be a nonnegative integer')

    proxy = None
    if kubeconfig:
        kubeconfig = Path(kubeconfig)
        if not kubeconfig.is_file() or not kubeconfig.stat().st_size:
            raise ValueError('pass --kubeconfig PATH for the Kubernetes cluster')
        user = json.loads(_kubectl(kubeconfig, 'auth', 'whoami', '-o', 'json'))['status']['userInfo']['username']
        if not isinstance(user, str) or not user:
            raise ValueError('expected a Kubernetes username')
        proxy = _front_proxy(kubeconfig)
    with operator(vault) as (k, cluster):
        obj, compute = _customer(k, name, create=True, proxy=proxy)
        tenant = _enroll(k, obj, proxy, issuer, cell, storage_mb, objects)
        uid = tenant['metadata']['uid']
        target = [*k, '--server', f"{cluster['server']}/tenants/{uid}"]
        _seed(target, compute)
        if proxy:
            _bindings(k, target, uid, 'k8s:' + user, compute)
            _aggregate(kubeconfig, cluster, compute)
    print(f"enrolled {name} ({uid}) in cell {tenant['spec']['cell']}", file=sys.stderr)
