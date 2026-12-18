"""Bootstrap the control loops, publish a component release or administer a cluster."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import admin
import fleet
from azurevm import certs, cloud, monitoring, node, operations
from blip.deploy import fabric
from deployment_config import deployment_settings, flag
from monitoring import collectors


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
KEYVAULT = '2023-07-01'


def log(message):
    print(message, file=sys.stderr, flush=True)


def az(*args, **kwargs):
    raw = subprocess.check_output(['az', *args, '--subscription', cloud.CLI, '--only-show-errors', '-o', 'json'],
                                  **kwargs)
    return json.loads(raw) if raw.strip() else None


def ensure_resource(config, resource_id, version, **body):
    tags = {'tenon-deploy': config['vault']}
    obj = cloud.get_resource(resource_id, version, tags, optional=True)
    if obj is not None:
        return obj
    cloud.arm('PUT', resource_id, version, dict(location=config['location'], tags=tags, **body))
    return cloud.get_resource(resource_id, version, tags)


def network(config, cidrs):
    base = config['rg_id'] + '/providers/Microsoft.Network/'
    name = config['vault']
    nsg = base + 'networkSecurityGroups/' + name
    vnet = base + 'virtualNetworks/' + name
    pip = base + 'publicIPAddresses/' + name
    lb = base + 'loadBalancers/' + name
    config['pool'] = lb + '/backendAddressPools/api'
    config['egress_pool'] = lb + '/backendAddressPools/egress'
    config['subnet'] = vnet + '/subnets/tenon'
    rules = [{'name': 'api', 'properties': {
        'direction': 'Inbound', 'access': 'Allow', 'priority': 1000, 'protocol': 'Tcp',
        'sourceAddressPrefixes': cidrs, 'sourcePortRange': '*', 'destinationAddressPrefix': '*',
        'destinationPortRange': '6443'}}]
    if config.get('central'):
        rules.extend(collectors.rules())
    ensure_resource(config, nsg, cloud.NETWORK, properties={'securityRules': rules})
    ensure_resource(config, vnet, cloud.NETWORK, properties={
        'addressSpace': {'addressPrefixes': ['10.42.0.0/20']}, 'subnets': [{'name': 'tenon', 'properties': {
            'addressPrefix': '10.42.0.0/20', 'networkSecurityGroup': {'id': nsg}}}]})
    config['dns'] = base + 'privateDnsZones/' + name + '.internal'
    global_config = dict(config, location='global')
    ensure_resource(global_config, config['dns'], node.DNS_API, properties={})
    ensure_resource(global_config, config['dns'] + '/virtualNetworkLinks/cluster', node.DNS_API,
                    properties={'virtualNetwork': {'id': vnet}, 'registrationEnabled': False})
    for voter in node.VOTERS:
        node.point_voter(config, voter, node.private_ip(voter - 1))
    ip = ensure_resource(config, pip, cloud.NETWORK, sku={'name': 'Standard'},
                         properties={'publicIPAllocationMethod': 'Static', 'publicIPAddressVersion': 'IPv4'})
    config['public_ip'] = ip['properties']['ipAddress']
    frontend = {'id': lb + '/frontendIPConfigurations/public'}
    pool = {'id': config['pool']}
    ensure_resource(config, lb, cloud.NETWORK, sku={'name': 'Standard'}, properties={
        'frontendIPConfigurations': [{'name': 'public', 'properties': {'publicIPAddress': {'id': pip}}}],
        'backendAddressPools': [{'name': 'api'}, {'name': 'egress'}],
        'probes': [{'name': 'ready', 'properties': {'protocol': 'Http', 'port': 8080, 'requestPath': '/readyz',
                                                   'intervalInSeconds': 5, 'numberOfProbes': 2}}],
        'loadBalancingRules': [{'name': 'api', 'properties': {
            'frontendIPConfiguration': frontend, 'backendAddressPool': pool, 'probe': {'id': lb + '/probes/ready'},
            'protocol': 'Tcp', 'frontendPort': 6443, 'backendPort': 6443, 'idleTimeoutInMinutes': 30,
            'enableTcpReset': True, 'disableOutboundSnat': True}}],
        'outboundRules': [{'name': 'egress', 'properties': {
            'frontendIPConfigurations': [frontend], 'backendAddressPool': {'id': config['egress_pool']},
            'protocol': 'All', 'allocatedOutboundPorts': 0}}]})
    log(f"API endpoint https://{config['public_ip']}:6443")
    if 'guest' in config or config.get('central'):
        internal = lb + '-extensions'
        ports, pools = {}, []
        if 'guest' in config:
            config['extension_pool'] = internal + '/backendAddressPools/mortise'
            pools.append({'name': 'mortise'})
            ports.update(edge=14604, workers=14605)
        if config.get('central'):
            config['discovery_pool'] = internal + '/backendAddressPools/discovery'
            pools.append({'name': 'discovery'})
            ports['discovery'] = monitoring.PORTS['azurevm']
        ensure_resource(config, internal, cloud.NETWORK, sku={'name': 'Standard'}, properties={
            'frontendIPConfigurations': [{'name': 'private', 'properties': {
                'privateIPAllocationMethod': 'Static', 'privateIPAddress': node.EXTENSION_IP,
                'subnet': {'id': config['subnet']}}}],
            'backendAddressPools': pools,
            'probes': [{'name': k, 'properties': {'protocol': 'Tcp', 'port': p, 'intervalInSeconds': 5,
                                                  'numberOfProbes': 2}} for k, p in ports.items()],
            'loadBalancingRules': [{'name': k, 'properties': {
                'frontendIPConfiguration': {'id': internal + '/frontendIPConfigurations/private'},
                'backendAddressPool': {'id': config['discovery_pool' if k == 'discovery' else 'extension_pool']},
                'probe': {'id': internal + '/probes/' + k},
                'protocol': 'Tcp', 'frontendPort': p, 'backendPort': p, 'idleTimeoutInMinutes': 30,
                'enableTcpReset': True}} for k, p in ports.items()]})


def artifacts(config, pending):
    storage = config['rg_id'] + '/providers/Microsoft.Storage/storageAccounts/' + config['vault'].replace('-', '')
    ensure_resource(config, storage, cloud.STORAGE, kind='StorageV2', sku={'name': 'Standard_LRS'}, properties={
        'allowBlobPublicAccess': False, 'minimumTlsVersion': 'TLS1_2', 'supportsHttpsTrafficOnly': True})
    files = binaries(False)
    digests = artifact_digests(files)
    pins = {'storage_id': storage, **{name + '_sha': sha for name, sha in digests.items()}}
    if pending.exists():
        # trust() checkpoints only after every blob is committed. Verify the
        # local inputs before resuming, without rewriting pinned blobs.
        saved = json.loads(pending.read_text())['target']
        if not pins.items() <= saved.items():
            raise ValueError(f'bootstrap artifacts differ from {pending}')
        return pins
    env = dict(storage_env(), AZURE_STORAGE_ACCOUNT=storage.split('/')[-1],
               AZURE_STORAGE_KEY=cloud.storage_key(pins), AZURE_STORAGE_AUTH_MODE='key')
    az('storage', 'container', 'create', '-n', 'binaries', env=env)
    upload_artifacts(files, digests, {}, env)
    return pins


def storage_env():
    return {k: v for k, v in os.environ.items() if not k.startswith('AZURE_STORAGE_')}


def file_digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def binaries(blip):
    target = REPO / (os.environ.get('CARGO_TARGET_DIR') or 'target') / 'release'
    names = ('tenon', 'mortise', 'blip') if blip else ('tenon', 'mortise')
    return {name: target / name for name in names}


def artifact_digests(files):
    digests = {name: file_digest(path) for name, path in files.items()}
    digests['azurevm'] = node.bundle()[0]
    return digests


def upload_blob(name, sha, path, env, *options):
    log(f'Uploading {name} ({sha[:12]})')
    az('storage', 'blob', 'upload', '-c', 'binaries', '-n', name + '-' + sha, '--file', str(path),
       '--overwrite', 'true', '--no-progress', *options, env=env)


def upload_workspace_blob(name, source, env, *options, expected=None):
    # Another build can replace workspace outputs even while the CLI reads
    # them. Hash and upload the same private copy under the content address.
    with tempfile.NamedTemporaryFile() as f:
        path = Path(f.name)
        shutil.copyfile(source, path)
        sha = file_digest(path)
        if expected is not None and expected != sha:
            raise RuntimeError(f'{name} changed during publication')
        upload_blob(name, sha, path, env, *options)
        return sha


def upload_bundle(sha, bundle, env, *options):
    with tempfile.NamedTemporaryFile() as f:
        f.write(bundle)
        f.flush()
        upload_blob('azurevm', sha, Path(f.name), env, *options)


def upload_artifacts(files, digests, previous, env, *options, dry_run=False):
    # Guest preparation can be lengthy. Recheck the installer inputs even
    # when the executor itself won't need an upload.
    executor, bundle = node.bundle()
    if executor != digests['azurevm']:
        raise RuntimeError('installer inputs changed during publication')
    for name, sha in digests.items():
        if previous.get(name) == sha:
            continue
        if dry_run:
            log(f'Would upload {name} ({sha[:12]})')
        elif name == 'azurevm':
            upload_bundle(sha, bundle, env, *options)
        else:
            upload_workspace_blob(name, files[name], env, *options, expected=sha)


def guest_images(config, crane, upload):
    # Docker exports need not be reproducible. Pin each *after* upload, separately
    # from the pending trust target: building Mortise requires its server CA.
    def pin(key, repo, build):
        path = 'secrets/tenon-' + key
        saved = vault_request(config, path)
        ref = saved['value'] if saved else build()
        if not ref.startswith(repo + '@sha256:'):
            raise ValueError(f'unexpected {key} image reference')
        sha = node.digest(ref.split('@sha256:', 1)[1])
        if repo.startswith('local/'):
            config['assets'][repo[6:] + '-rootfs_sha'] = sha
        if not saved:
            vault_request(config, path, {'value': ref})
        return ref

    guest = config['guest']
    repo = guest['tag'].rsplit(':', 1)[0] if guest['tag'] else 'local/mortise'
    config['execution_image'] = pin('execution', repo, lambda: fleet.image(config, crane, upload))
    if 'base' in guest:
        base = pin('base', 'local/base', lambda: fleet.rootfs(guest['base'], 'base', upload))
        log('Base image: ' + base)


def vault_request(config, path, body=None):
    url = f"https://{config['vault']}.vault.azure.net/{path}?api-version=7.4"
    try:
        return cloud.request(cloud.VAULT, 'PUT' if body else 'GET', url, body)[0]
    except cloud.AzureError as exc:
        if body is None and exc.code in ('SecretNotFound', 'KeyNotFound'):
            return None
        raise


def vault(config, caller, account):
    vid = config['vault_id']
    if config['defer_grants']:
        if not cloud.get_resource(vid, KEYVAULT, {'tenon-deploy': config['vault']}, optional=True):
            raise ValueError('DEFER_GRANTS=true requires a pre-created, tagged Key Vault')
    else:
        obj = ensure_resource(config, vid, KEYVAULT, properties={
            'tenantId': account['tenantId'], 'sku': {'family': 'A', 'name': 'standard'},
            'enableRbacAuthorization': True, 'accessPolicies': []})
        if not obj['properties'].get('enableRbacAuthorization'):
            raise ValueError('controller grants require an RBAC-enabled Key Vault')
        kind = 'User' if account['user']['type'] == 'user' else 'ServicePrincipal'
        cloud.grant(config, vid, caller, '00482a5a-887f-4fb3-b363-3b7fe8e74483', kind)  # Key Vault Administrator
    for i in range(31):  # Wait for the new vault and RBAC propagation.
        try:
            return vault_request(config, 'secrets/tenon-cluster')
        except cloud.AzureError as exc:
            if exc.status != 403 or i == 30 or config['defer_grants']:
                raise
            time.sleep(5)


def trust(config, pending):
    # Only an interrupted bootstrap needs a local checkpoint. Never place the temporary
    # system:masters private key on a seed, in the vault or in a permanent kubeconfig.
    controllers = controller_digest(False)
    if pending.exists():
        saved = json.loads(pending.read_text())
        # The immutable bootstrap release may already have been applied.
        if saved['target'] != config or saved.get('controllers', controllers) != controllers:
            raise ValueError(f'bootstrap settings differ from {pending}')
        config.update(saved['trust'])
        return saved['bootstrap']

    target = config.copy()
    domains = ['server', 'client', 'peer', 'service']
    if 'guest' in config:
        domains.extend(['edge', 'worker'])
    for domain in domains:
        path = f'keys/tenon-{domain}'
        key = vault_request(config, path)
        if not key:
            url = f"https://{config['vault']}.vault.azure.net/{path}/create?api-version=7.4"
            key, _ = cloud.request(cloud.VAULT, 'POST', url, {
                'kty': 'RSA', 'key_size': 2048, 'key_ops': ['sign', 'verify']})
        config[domain + '_key_id'] = key['key']['kid']
        signer = cloud.signer(config, domain)
        config[domain + '_ca'] = certs.issue(signer, signer.public(), domain).decode()
    config['ssh'] = rsa.generate_private_key(65537, 2048).public_key().public_bytes(
        pem.Encoding.OpenSSH, pem.PublicFormat.OpenSSH).decode()
    config['workload_key'] = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()).decode()
    with tempfile.TemporaryDirectory() as temp:
        def openssl(*argv):
            subprocess.run(['openssl', *argv], cwd=temp, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)

        openssl('req', '-new', '-x509', '-nodes', '-newkey', 'rsa:2048', '-keyout', 'ca.key', '-days', '1',
                '-subj', '/CN=tenon-bootstrap', '-addext', 'basicConstraints=critical,CA:TRUE', '-out', 'ca.crt')
        openssl('req', '-new', '-nodes', '-newkey', 'rsa:2048', '-keyout', 'boot.key', '-out', 'boot.csr',
                '-subj', '/CN=bootstrap/O=system:masters', '-addext', 'extendedKeyUsage=clientAuth')
        openssl('x509', '-req', '-in', 'boot.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-days', '1',
                '-copy_extensions', 'copy', '-out', 'boot.crt')
        config['bootstrap_ca'] = (Path(temp) / 'ca.crt').read_text()
        boot = [(Path(temp) / name).read_text() for name in ('boot.crt', 'boot.key')]
    pending.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Never expose a partial credential file or overwrite another bootstrap.
    with tempfile.NamedTemporaryFile('w', dir=pending.parent) as f:
        json.dump(dict(target=target, trust={k: v for k, v in config.items() if k not in target},
                       controllers=controllers, bootstrap=boot), f)
        f.flush()
        os.link(f.name, pending)
    return boot


def identity(config):
    rid = config['rg_id'] + '/providers/Microsoft.ManagedIdentity/userAssignedIdentities/' + config['vault']
    obj = cloud.arm('GET', rid, cloud.IDENTITY)
    if not obj:
        obj = cloud.arm('PUT', rid, cloud.IDENTITY, {'location': config['location'],
                        'tags': {'tenon-deploy': config['vault']}})
    if not obj or (obj.get('tags') or {}).get('tenon-deploy') != config['vault']:
        raise ValueError('unowned managed identity')
    config.update(identity_id=rid, client_id=obj['properties']['clientId'], principal=obj['properties']['principalId'])
    cloud.grant_controller(config, config['principal'])


def resource(kind, name, **spec):
    group = 'deploy.tenon.io' if kind.startswith('Component') else 'azure.tenon.io'
    return {'apiVersion': group + '/v1alpha1', 'kind': kind, 'metadata': {'name': name}, 'spec': spec}


CONTROLLERS = ('capacity.yaml', 'rollout.yaml')


def controller_digest(blip):
    digest = hashlib.sha256(b''.join((HERE / 'manifests' / f).read_bytes() for f in CONTROLLERS))
    if blip:
        digest.update(fabric.compact(fleet.health_controller({})).encode())
        # One template per controller. Live shard placement, image bindings
        # and operator limits are installation settings, not release inputs.
        templates = {name: {k: v for k, v in spec.items() if k != 'settings'}
                     for name, spec in fleet.workload_controllers().items()}
        digest.update(fabric.compact(templates).encode())
    return digest.hexdigest()


def release_spec(digests, assets=None):
    # Mortise already pins the complete, self-hashed executor. Other roles
    # need separate install inputs without changing executable SHA-256s.
    assets = dict(assets or {})
    controllers = controller_digest(bool(assets))
    if assets:
        assets.update(blipInstall=node.install_digest('blip'), workerIdentity='uri')
    assets['tenonInstall'] = node.install_digest('tenon')
    return dict(digests, assets=assets, controllers=controllers)


def rollout_api(config, apply):
    for path in ('trd.yaml', 'history.yaml', *CONTROLLERS):
        apply((HERE / 'manifests' / path).read_text())
    digests = {name: config[name + '_sha'] for name in ('tenon', 'mortise', 'azurevm')}
    apply(resource('ComponentRelease', 'bootstrap', **release_spec(digests)))
    settings = dict(monitoring=monitoring.desired(config)) if 'monitoring' in config else {}
    apply(resource('AzureControlPlane', 'default', release='bootstrap', blipCapacity=config.get('capacity', 0), **settings))


def install_api(config, boot, admins):
    data = admin.config(config['public_ip'], config['server_ca'], *boot)
    with admin.session(data, '--request-timeout=10s') as (kubectl, _):
        for _ in range(60):
            if not subprocess.run([*kubectl, 'get', '--raw', '/apis'], capture_output=True).returncode:
                break
            time.sleep(3)
        else:
            raise RuntimeError('Tenon API unreachable; check ALLOWED_CIDR and seed health')

        def apply(manifest):
            text = manifest if isinstance(manifest, str) else json.dumps(manifest)
            subprocess.run([*kubectl, 'apply', '--validate=false', '-f', '-'], input=text, text=True,
                           stdout=sys.stderr, check=True)

        platform = (HERE / 'manifests/platform.yaml').read_text()
        binding = fabric.resource('TenonRoleBinding', 'tenon-admin', roleRef={'name': 'tenon-admin'},
                                  subjects=[dict(kind='User', name='entra:' + oid) for oid in sorted(admins)])
        apply(platform + '\n---\n' + json.dumps(binding))
        for path in ('tenon/deploy/keepalive.yaml', 'mortise/deploy/trd.yaml', 'mortise/deploy/rbac.yaml'):
            apply((REPO / path).read_text())
        rollout_api(config, apply)
        subprocess.run([*kubectl, 'wait', '--for=jsonpath={.status.phase}=Ready', '--timeout=5m',
                        'azurecontrolplane/default'], check=True, stdout=sys.stderr)


def ensure_group(config, name):
    if az('group', 'exists', '--name', name):
        group = az('group', 'show', '--name', name)
    else:
        log(f'Creating resource group {name} in {config["location"]}')
        group = az('group', 'create', '--name', name, '--location', config['location'],
                   '--tags', 'tenon-deploy=' + config['vault'])
    if (group['id'].lower() != config['rg_id'].lower() or group['location'] != config['location']
            or (group.get('tags') or {}).get('tenon-deploy') != config['vault']):
        raise ValueError('resource group does not match the requested deployment')


def cluster_connection(config):
    return {k: config[k] for k in ('public_ip', 'server_ca', 'client_ca', 'client_key_id')}


def up(args, account):
    caller = admin.caller_oid()
    config = dict(rg_id=args.rg_id, vault=args.vault, location=args.location, defer_grants=args.defer_grants,
                  vault_id=args.rg_id + '/providers/Microsoft.KeyVault/vaults/' + args.vault,
                  image='Canonical:ubuntu-24_04-lts:server:latest', groups=args.groups, cells=args.cells,
                  cores=8 if args.node_size == 'Standard_D32ds_v6' else 1,
                  size=args.node_size, osDisk=node.LOCAL, cidrs=args.allowed_cidr, **args.fleet)
    if args.monitoring:
        config['monitoring'] = monitoring.settings(args.monitoring)
        if config['monitoring'].get('central'):
            config['central'] = True
    if args.create_group:
        ensure_group(config, args.resource_group)
    if vault(config, caller, account):
        raise ValueError('this cluster is already bootstrapped; run kubeconfig or edit ComponentPool objects')
    seed = args.rg_id + '/providers/Microsoft.Compute/virtualMachines/tenon-0'
    if not args.pending.exists() and cloud.arm('GET', seed, cloud.COMPUTE):
        raise ValueError('seed already exists; resume with the original pending bootstrap state')
    with ThreadPoolExecutor(2) as pool:
        pins = pool.submit(artifacts, config, args.pending)
        network(config, args.allowed_cidr)
        config.update(pins.result())
    if not args.defer_grants:
        # Future releases upload via Entra, including the first full release.
        container = config['storage_id'] + '/blobServices/default/containers/binaries'
        kind = 'User' if account['user']['type'] == 'user' else 'ServicePrincipal'
        cloud.grant(config, container, caller, 'ba92f5b4-2d11-453d-a403-e96b0029c9fe', kind)
    boot = trust(config, args.pending)
    identity(config)
    if config.get('central'):
        collectors.provision(config)
    log('Starting temporary control plane')
    with ThreadPoolExecutor(len(node.VOTERS)) as pool:
        futures = [pool.submit(node.ensure_node, dict(config, genesis=True), n, args.node_size, f'seed-{n}') for n in range(len(node.VOTERS))]
        for n, future in enumerate(futures):
            log(f'tenon-{n}: {future.result()}')
    install_api(config, boot, {caller, *args.admin})
    config.pop('bootstrap_ca', None)
    vault_request(config, 'secrets/tenon-config', {'value': json.dumps(config)})
    vault_request(config, 'secrets/tenon-cluster', {'value': json.dumps(cluster_connection(config))})
    args.pending.unlink()
    path = admin.kubeconfig(args.vault)
    print(path)


def release_role(name, group, actions):
    # Define at the deployment group; assignments below are per object. Never
    # reuse an unrelated or expanded custom role just because the name matches.
    roles = [r for r in az('role', 'definition', 'list', '--scope', group, '--custom-role-only')
             if r['roleName'] == name]
    if not roles:
        definition = dict(Name=name, Description='Tenon release publisher: ' + name, IsCustom=True,
                          Actions=[], NotActions=[], DataActions=actions, NotDataActions=[], AssignableScopes=[group])
        log('Creating role ' + name)
        roles = [az('role', 'definition', 'create', '--role-definition', json.dumps(definition))]
    role, = roles
    permissions, = role['permissions']
    if (role['roleType'] != 'CustomRole' or role['roleName'] != name or permissions.get('actions')
            or set(permissions['dataActions']) != set(actions) or permissions.get('notDataActions')
            or [s.lower() for s in role['assignableScopes']] != [group.lower()]):
        raise ValueError(f'unexpected permissions or scope for {name}')
    return role['name']


def grant_release(args):
    principal = str(args.principal)
    group = args.rg_id
    vault = group + '/providers/Microsoft.KeyVault/vaults/' + args.vault
    storage = group + '/providers/Microsoft.Storage/storageAccounts/' + args.vault.replace('-', '')
    tags = {'tenon-deploy': args.vault}
    cloud.get_resource(vault, KEYVAULT, tags)
    cloud.get_resource(storage, cloud.STORAGE, tags)
    with admin.operator(args.vault) as (k, _):
        role = 'azure-release-publisher'
        rules = [dict(apiGroups=['deploy.tenon.io'], resources=['componentreleases'], verbs=['get', 'create']),
                 dict(apiGroups=['azure.tenon.io'], resources=['azurecontrolplanes'], resourceNames=['default'],
                      verbs=['get', 'patch'])]
        fabric.ensure(k, [fabric.resource('TenonRole', role, rules=rules)])
        fabric.ensure(k, [fabric.resource('TenonRoleBinding', role + '-' + principal,
                                          roleRef={'name': role}, subjects=[{'kind': 'User', 'name': 'entra:' + principal}])])
    log('Configured Tenon release access for ' + principal)
    for suffix, scope, actions in [
        ('blob writer', storage + '/blobServices/default/containers/binaries',
         ['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write']),
        ('cluster reader', vault + '/secrets/tenon-cluster', ['Microsoft.KeyVault/vaults/secrets/getSecret/action']),
        ('client signer', vault + '/keys/tenon-client',
         ['Microsoft.KeyVault/vaults/keys/read', 'Microsoft.KeyVault/vaults/keys/sign/action']),
    ]:
        role_id = release_role(f'Tenon {args.vault} {suffix}', group, actions)
        log(f'Granting {suffix} to {principal} on {scope}')
        cloud.grant({'rg_id': group}, scope, principal, role_id)


def timeout_seconds(value):
    match = re.fullmatch(r'([1-9][0-9]*)([smh]?)', value)
    if not match:
        raise argparse.ArgumentTypeError('expected a timeout such as 45m')
    return int(match[1]) * {'': 1, 's': 1, 'm': 60, 'h': 3600}[match[2]]


def first_pools(k, config, old):
    # Create-only: never reset a replica count changed by the autoscaler.
    def ensure(kind, name, **spec):
        obj = fabric.get(k, kind.lower(), name)
        if not obj:
            fabric.kubectl(k, 'create', objects=[resource(kind, name, **spec)])
            obj = fabric.get(k, kind.lower(), name)
        if not obj or obj['spec'] != spec:
            raise RuntimeError('conflicting initial resource: ' + name)
        return obj['metadata']['uid']

    pools = {role: ensure('ComponentPool', role, role=role, **spec) for role, spec in config['pools'].items()}
    template = dict(size=config['size'], osDisk=config['osDisk'], release=old['spec'])
    if 'monitoring' in config:
        template['monitoring'] = monitoring.desired(config)
    for voter in node.VOTERS:
        n = voter - 1
        ensure('ComponentInstance', f'tenon-{n}', role='tenon', pool='tenon', poolUID=pools['tenon'],
               temporary=True, owner=f'seed-{n}', zone=str(voter), voter=voter,
               revision=old['metadata']['uid'], template=template)


def release_inputs(args, plane, previous):
    if plane['status']['currentRelease'] == 'bootstrap':
        if plane['status']['phase'] != 'Ready' or plane['status'].get('targetRelease'):
            raise RuntimeError('bootstrap control plane is not Ready')
        config = node.secret({'vault': args.vault}, 'config').copy()
        if config['rg_id'].lower() != args.rg_id.lower() or config['vault'] != args.vault:
            raise RuntimeError('bootstrap config does not match deployment')
        capacity = plane['spec'].get('blipCapacity', 0)
        if capacity != config.get('capacity', 0) or bool(capacity) != ('guest' in config):
            raise RuntimeError('bootstrap guest settings do not match the control plane')
        if 'guest' in config:
            config['assets'] = dict(config.get('assets') or {})
        return config

    # Older publishers included an unused Blip binary on control-only
    # deployments. The immutable network capacity identifies the fleet.
    assets = dict(previous.get('assets') or {})
    assets.pop('tenonInstall', None)
    assets.pop('unit_sha', None)
    if not plane['spec'].get('blipCapacity', assets):
        return {}
    check_guest_pins(assets)
    return {'assets': assets}


def check_guest_pins(assets):
    # ComponentRelease.assets is unstructured. Check the inputs consumed by
    # node.blip_assets before selecting a release that workers cannot install.
    if not {'kernel_sha', 'initramfs_sha', 'cloud-hypervisor_sha'} <= assets.keys() or not (
            'mortise-rootfs_sha' in assets or 'crane_sha' in assets):
        raise RuntimeError('missing current Blip guest assets')
    if ('mshv-kernel_sha' in assets) != ('pdata_tools_sha' in assets):
        raise RuntimeError('incomplete Azure Linux MSHV host assets')
    for key, value in assets.items():
        if key.endswith('_sha'):
            node.digest(value)


def prepare_guests(config, env, options, dry_run):
    """First release only. Checkpoint blobs before publishing the fabric that references them."""
    guest = config['guest']
    if config.get('execution_image'):
        check_guest_pins(config['assets'])
        return
    hypervisor = guest.get('hypervisor', 'kvm')
    subprocess.run(['make', '-C', HERE, 'HYPERVISOR=' + hypervisor, 'guest-assets'], check=True)
    paths = fleet.assets(HERE / '.local', guest['tag'], hypervisor)
    assets = config.setdefault('assets', {})

    def upload(name, path):
        if not dry_run and name in paths:
            return upload_workspace_blob(name, path, env, *options)
        # Docker exports are already private temporary files.
        sha = file_digest(path)
        if dry_run:
            log(f'Would upload {name} ({sha[:12]})')
        else:
            upload_blob(name, sha, path, env, *options)
        return sha

    for name, path in paths.items():
        key = name + '_sha'
        # An interrupted export must not replace a previously committed pin,
        # even if the same sources produce a different archive on retry.
        if key not in assets:
            assets[key] = upload(name, path)
            if not dry_run:
                vault_request(config, 'secrets/tenon-config', {'value': json.dumps(config)})
    if dry_run:
        return
    if 'base' in guest and not vault_request(config, 'secrets/tenon-base'):
        subprocess.run([REPO / 'blip/deploy/agent/build.sh', guest['base']], check=True)
    guest_images(config, paths.get('crane'), upload)
    check_guest_pins(assets)
    vault_request(config, 'secrets/tenon-config', {'value': json.dumps(config)})


def prepare_platform(k, delegated, config, old, spec, initial):
    if old['spec'].get('controllers') != spec['controllers']:
        if controller_digest(bool(config.get('assets'))) != spec['controllers']:
            raise RuntimeError('controller inputs changed during publication')
        if not initial and config.get('assets'):
            health = fabric.get(k, 'controller', 'azure-blip-health')
            if not health:
                raise RuntimeError('missing controller azure-blip-health')
            fleet.update_workload_scripts(k)
            fleet.install_health(k, health['spec']['settings']['hosts'])
        for filename in CONTROLLERS:
            fabric.kubectl(k, 'apply', '--validate=false', '-f', str(HERE / 'manifests' / filename))
    if initial:
        if 'guest' in config:
            fleet.install(k, delegated, config)
        first_pools(k, config, old)


def control_plane(k):
    obj = fabric.get(k, 'azurecontrolplane', 'default')
    if not obj or not obj.get('status', {}).get('currentRelease'):
        raise RuntimeError('missing or uninitialized AzureControlPlane/default')
    if obj['spec'].get('paused'):
        raise RuntimeError('control plane is paused')
    return obj


def unchanged_plane(k, start):
    latest = control_plane(k)
    current = start['status']['currentRelease']
    status = latest['status']
    if (latest['metadata']['uid'] != start['metadata']['uid'] or latest['spec']['release'] != current
            or status['currentRelease'] != current or status['currentUID'] != start['status']['currentUID']
            or status.get('targetRelease') or status['phase'] != 'Ready'):
        raise RuntimeError('control plane changed during publication; release not selected')
    return latest


def mshv_kernel():
    subprocess.run(['make', '-C', HERE, '.local/mshv/kernel.tgz'], check=True)
    return HERE / '.local/mshv/kernel.tgz'


def rollout(k, delegated, args):
    # Point reads only: the release role doesn't need list/watch on platform resources.
    start = control_plane(k)
    uid = start['metadata']['uid']
    current = start['status']['currentRelease']
    old = fabric.get(k, 'componentrelease', current)
    if not old or old['metadata']['uid'] != start['status']['currentUID']:
        raise RuntimeError('missing or replaced current release')
    log(f"{args.vault}: current release {current}")
    initial = current == 'bootstrap'
    active = start['spec']['release']
    refresh_kernel = args.refresh_mshv_kernel
    if refresh_kernel and (initial or 'mshv-kernel_sha' not in old['spec'].get('assets', {})):
        raise ValueError('--refresh-mshv-kernel requires an existing MSHV release')
    if initial and active != current:
        selected = fabric.get(k, 'componentrelease', active)
        if (not selected or selected['spec'].get('from') != current
                or start['status'].get('targetRelease') not in (None, active)
                or start['status'].get('targetUID') not in (None, selected['metadata']['uid'])):
            raise RuntimeError('missing or replaced initial release')
        log(f'Resuming first release {active}')
        if not args.dry_run:
            wait_release(k, uid, active, selected['metadata']['uid'], args.timeout)
        return

    config = release_inputs(args, start, old['spec'])
    blip = 'guest' in config or 'assets' in config
    subprocess.run(['make', '-C', HERE, 'build' if blip else 'build-control'], check=True)
    files = binaries(blip)
    digests = artifact_digests(files)
    env = storage_env()
    options = ('--auth-mode', 'login', '--account-name', args.vault.replace('-', ''))
    # Guest checkpoints must never advertise candidate binaries whose upload
    # is still pending. Leave the bootstrap executable pins in the secret.
    if 'guest' in config:
        prepare_guests(config, env, options, args.dry_run)
    if refresh_kernel:
        # Host kernel maintenance must not rebuild or change tenant guest pins.
        kernel = mshv_kernel()
        config['assets']['mshv-kernel_sha'] = file_digest(kernel)

    inputs = release_spec(digests, config.get('assets'))
    # Include the compatibility edge: the same bits may be rolled back to from a different source.
    spec = inputs | {'from': current}
    name = 'r-' + hashlib.sha256(fabric.compact(spec).encode()).hexdigest()[:24]
    if active != current and active != name:
        raise RuntimeError(f'another release is already selected: {active}')
    if start['status'].get('targetRelease') not in (None, name):
        raise RuntimeError('another release is in progress')
    if active == current and not initial and not args.dry_run and inputs.items() <= old['spec'].items():
        log('Artifact digests already match the current release')
        return wait_release(k, uid, current, old['metadata']['uid'], args.timeout)
    if active == current and start['status']['phase'] != 'Ready':
        raise RuntimeError('control plane is not Ready; check its status before releasing')

    dry = ['--dry-run=server'] if args.dry_run else []
    existing = fabric.get(k, 'componentrelease', name)
    if existing:
        release_uid = existing['metadata']['uid']
        if existing['spec'] != spec or start['status'].get('targetUID') not in (None, release_uid):
            raise RuntimeError(f'conflicting immutable release {name}')
    else:
        if active != current or start['status'].get('targetUID'):
            raise RuntimeError(f'missing selected release {name}')
        if refresh_kernel and inputs['assets']['mshv-kernel_sha'] != old['spec']['assets']['mshv-kernel_sha']:
            sha = inputs['assets']['mshv-kernel_sha']
            if args.dry_run:
                log(f'Would upload mshv-kernel ({sha[:12]})')
            else:
                upload_workspace_blob('mshv-kernel', kernel, env, *options, expected=sha)
        upload_artifacts(files, digests, old['spec'], env, *options, dry_run=args.dry_run)
        log(f'Publishing {name} compatible from {current}')
        candidate = resource('ComponentRelease', name, **spec)
        created = fabric.kubectl(k, 'create', '-o', 'json', *dry, objects=[candidate])
        release_uid = None if args.dry_run else json.loads(created)['metadata']['uid']

    if active == current and name != current:
        # Check for a concurrent selection before admin writes as well as
        # fencing the final patch after a potentially long fabric install.
        if not args.dry_run and (initial or old['spec'].get('controllers') != spec['controllers']):
            unchanged_plane(k, start)
            prepare_platform(k, delegated, config, old, spec, initial)
        latest = unchanged_plane(k, start)
        if not args.dry_run:
            live = fabric.get(k, 'componentrelease', name)
            if not live or live['spec'] != spec or release_uid != live['metadata']['uid']:
                raise RuntimeError(f'missing or replaced release {name}')
        patch = {'metadata': {'resourceVersion': latest['metadata']['resourceVersion']}, 'spec': {'release': name}}
        log(f'Selecting {name}')
        fabric.kubectl(k, 'patch', 'azurecontrolplane', 'default', '--type=merge', '-p', fabric.compact(patch), *dry)
    if args.dry_run:
        log('Dry run complete; no blobs uploaded or release activated')
        return

    wait_release(k, uid, name, release_uid, args.timeout)


def wait_release(k, uid, name, release_uid, timeout):
    deadline = time.monotonic() + timeout
    previous = None
    while True:
        obj = control_plane(k)
        if obj['metadata']['uid'] != uid or obj['spec']['release'] != name:
            raise RuntimeError(f'control plane replaced or {name} superseded')
        status = obj['status']
        if (status.get('targetRelease') not in (None, name) or status.get('targetUID') not in (None, release_uid)
                or status['currentRelease'] == name and status['currentUID'] != release_uid):
            raise RuntimeError(f'{name} replaced during rollout')
        progress = ' '.join(str(status.get(key) or '') for key in ('phase', 'node', 'component', 'message')).strip()
        if progress != previous:
            log(progress)
            previous = progress
        if status['currentRelease'] == name and status['phase'] == 'Ready' and not status.get('targetRelease'):
            log(f'{name} is current and Ready')
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f'timed out waiting for {name}: {progress}; rollout continues on the platform')
        time.sleep(5)


def recover_operation(k, args):
    """Run the corrected executor on one stalled lease without changing any release pins."""
    def read(kind, *names):
        return json.loads(fabric.kubectl(k, 'get', kind, *names, '-o', 'json'))

    def checked():
        plane = read('azurecontrolplane', 'default')
        op = next((o for o in read('azureoperations')['items'] if o['metadata']['uid'] == str(args.operation)), None)
        if (not op or op['metadata'].get('deletionTimestamp') or op.get('status', {}).get('result')
                or not op.get('status', {}).get('message') or plane['spec'].get('paused')
                or plane['metadata'].get('deletionTimestamp')):
            raise ValueError('expected the specified failed operation on an active control plane')
        req = op['spec']['request']
        node.slot_id(req['node'])
        target = read('azurevm', req['node'])
        if (target['metadata']['uid'] != req['uid'] or target['spec']['instanceUID'] != req['instanceUID']
                or op['metadata']['name'] != req['node'] or target['metadata'].get('deletionTimestamp')):
            raise ValueError('operation has a stale binding')
        return plane['metadata']['uid'], plane['spec']['release'], req['node']

    start = checked()
    _, release_name, target = start
    sha, bundle = node.bundle()
    if sha == args.expected_executor:
        raise ValueError('unchanged executor')
    for vm in read('azurevms')['items']:
        st = vm.get('status', {})
        beat = st.get('executor', {})
        if (vm['metadata']['name'] != target and not vm['metadata'].get('deletionTimestamp')
                and st.get('phase') == 'Ready' and st.get('running', {}).get('azurevm') == args.expected_executor
                and beat.get('sha') == args.expected_executor and beat.get('vmID') == st.get('vmID')
                and 0 <= time.time() - beat.get('at', 0) < 35):
            break
    else:
        raise ValueError('no healthy executor matching --expected-executor')
    config = dict(rg_id=args.rg_id, vault=args.vault, azurevm_sha=sha,
                  storage_id=args.rg_id + '/providers/Microsoft.Storage/storageAccounts/' + args.vault.replace('-', ''))
    tags, rid, disk, nic = operations.ownership(config, vm)
    machine = cloud.get_resource(rid, cloud.COMPUTE, tags)
    operations.check_instance(machine, tags, None if vm['spec'].get('osDisk') == node.LOCAL else disk, nic, st['vmID'])
    cloud.get_resource(config['storage_id'], cloud.STORAGE, {'tenon-deploy': args.vault})
    upload_bundle(sha, bundle, storage_env(), '--auth-mode', 'login', '--account-name', args.vault.replace('-', ''))
    if checked() != start:
        raise ValueError('control plane changed during recovery')
    if not re.fullmatch(r'[a-z0-9-]+', release_name):
        raise ValueError('invalid release name')
    worker = json.dumps([release_name, target, str(args.operation)])
    script = f'''test "$(curl -fsS -H Metadata:true --noproxy '*' 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text')" = {uuid.UUID(st['vmID'])}
cd /opt/tenon
exec 9>lock
flock -x 9
test "$(readlink -f active/azurevm)" = /opt/tenon/releases/{node.digest(args.expected_executor)}/controller
''' + node.binary(config, 'azurevm') + node.extract_controller(sha) + f'''
systemd-run --collect --uid=azurevm --unit=azurevm-recovery-{args.operation} --property=RuntimeMaxSec=45min \\
  --working-directory=/opt/tenon/releases/{sha}/controller /usr/bin/python3 -B -c 'from azurevm import controller; controller.main({worker})'
'''
    cloud.run_command(rid, script)
    log(f"Started temporary worker on {vm['metadata']['name']} for {args.operation}")


def delete_empty_group(args):
    group = az('group', 'show', '--name', args.resource_group)
    if (group['id'].lower() != args.rg_id.lower()
            or (group.get('tags') or {}).get('tenon-deploy') != args.vault):
        raise ValueError('refusing to delete an unowned resource group')
    if az('resource', 'list', '-g', args.resource_group) != []:
        raise ValueError('refusing to delete a nonempty resource group')
    log('Deleting empty resource group ' + args.resource_group)
    az('group', 'delete', '--name', args.resource_group, '--yes')


def down(args):
    config = dict(rg_id=args.rg_id, defer_grants=args.defer_grants)
    if args.monitoring:
        config['monitoring'] = monitoring.settings(args.monitoring)

    def resources():
        # Match the full case-insensitive ARM type, including its provider.
        return [dict(r, type=r['type'].lower()) for r in az('resource', 'list', '-g', args.resource_group)
                if (r.get('tags') or {}).get('tenon-deploy') == args.vault]

    def delete(obj):
        log('Deleting ' + obj['name'])
        az('resource', 'delete', '--ids', obj['id'])

    # Both the temporary control plane and dedicated Mortise workers can
    # create more VMs. Stop them before taking the final teardown inventory.
    initial = resources()
    identity_type = 'microsoft.managedidentity/userassignedidentities'
    vm_type = 'microsoft.compute/virtualmachines'
    for obj in initial:
        if obj['type'] == identity_type:
            identity = cloud.arm('GET', obj['id'], cloud.IDENTITY)
            if identity:
                cloud.grant_controller(config, identity['properties']['principalId'], remove=True)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(delete, [r for r in initial if r['type'] == vm_type
                               and r['name'].startswith(('mortise-', 'tenon-'))]))
        list(pool.map(delete, [r for r in resources() if r['type'] == vm_type]))
        remaining = resources()
        for kinds in (['microsoft.network/networkinterfaces', 'microsoft.compute/disks'],
                      ['microsoft.network/loadbalancers'], ['microsoft.network/privatednszones/virtualnetworklinks'],
                      ['microsoft.network/privatednszones'], ['microsoft.network/virtualnetworks'],
                      ['microsoft.network/publicipaddresses', 'microsoft.network/networksecuritygroups',
                       'microsoft.storage/storageaccounts', 'microsoft.keyvault/vaults', identity_type]):
            list(pool.map(delete, [r for r in remaining if r['type'] in kinds]))
    if args.pending.exists() and json.loads(args.pending.read_text())['target']['rg_id'].lower() == args.rg_id.lower():
        args.pending.unlink()


def deployment_args(path):
    return {k.lower(): v for k, v in deployment_settings(path).items() if k not in ('MON_RG', 'MON_NAME')}


def bootstrap_settings(settings):
    settings = settings.copy()
    required = ('subscription', 'expected_tenant', 'resource_group', 'vault', 'location', 'allowed_cidr')
    for key in required:
        if key not in settings:
            raise ValueError(f'{key.upper()} is required')
    args = argparse.Namespace(command='bootstrap', **{key: settings.pop(key) for key in required})
    args.allowed_cidr = [str(ipaddress.IPv4Network(cidr.strip())) for cidr in args.allowed_cidr.split(',')]
    args.admin = [str(uuid.UUID(oid.strip())) for oid in settings.pop('admin').split(',')] if 'admin' in settings else []
    args.node_size = settings.pop('node_size', 'Standard_D4ds_v6')
    args.groups = int(settings.pop('groups', 24))
    args.monitoring = Path(settings.pop('monitoring')) if 'monitoring' in settings else None
    args.defer_grants = flag(settings, 'defer_grants')
    args.create_group = flag(settings, 'create_group')
    args.fleet = fleet.configure(settings, args.node_size)
    args.cells = int(settings.pop('cells', 3 if 'guest' in args.fleet else 1))
    if settings:
        raise ValueError('unknown bootstrap setting: ' + next(iter(settings)).upper())
    if not 1 <= args.cells <= min(args.groups, 256) or args.groups >= 2**24:
        raise ValueError('expected 1..256 cells and at least that many groups (< 2^24)')
    return args


def deploy(args, account):
    vault_id = args.rg_id + '/providers/Microsoft.KeyVault/vaults/' + args.vault
    obj = cloud.get_resource(vault_id, KEYVAULT, {'tenon-deploy': args.vault}, optional=True)
    if obj:
        if obj['location'] != args.location:
            raise ValueError('existing vault is in a different region')
        try:
            connection = vault_request({'vault': args.vault}, 'secrets/tenon-cluster')
        except cloud.AzureError as exc:
            # A first attempt can stop between vault creation and assigning
            # the operator. Restore that grant before probing for cluster state.
            if exc.status != 403 or args.defer_grants:
                raise
            config = dict(vault_id=vault_id, vault=args.vault, location=args.location,
                          rg_id=args.rg_id, defer_grants=False)
            connection = vault(config, admin.caller_oid(), account)
        if connection:
            # A lost response to the last vault write can strand the temporary
            # credentials. Only discard the checkpoint for this exact cluster.
            if args.pending.exists():
                saved = json.loads(args.pending.read_text())
                target = saved['target']
                if (target['rg_id'].lower() == args.rg_id.lower() and target['vault'] == args.vault
                        and cluster_connection(target | saved['trust']) == json.loads(connection['value'])):
                    args.pending.unlink()
            log(f'{args.vault} already bootstrapped; refreshing admin access and checking live state')
            print(admin.kubeconfig(args.vault))
            return

    # A pending bootstrap pins the exact binary and executor digests.
    if not args.pending.exists():
        subprocess.run(['make', '-C', HERE, 'build-control'], check=True, stdout=sys.stderr)
    up(args, account)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    automatic = commands.add_parser('bootstrap', help='prepare and bootstrap or reconnect using the repo-root .deploy.env')
    ship = commands.add_parser('release', help='build, publish and roll out a compatible release')
    ship.add_argument('--timeout', type=timeout_seconds, default='45m')
    ship.add_argument('--dry-run', action='store_true', help='build and validate Tenon writes without uploading or activating')
    ship.add_argument('--refresh-mshv-kernel', action='store_true', help='roll a rebuilt Azure Linux host kernel on MSHV fleets')
    ship.add_argument('--recover-operation', dest='operation', type=uuid.UUID, help='run a temporary worker for a failed operation UID')
    ship.add_argument('--expected-executor', type=node.digest, help='installed executor SHA-256 for recovery')
    grant_release_cmd = commands.add_parser('grant-release', help='grant a trusted managed identity release and client CA signing access')
    grant_release_cmd.add_argument('--principal', type=uuid.UUID, required=True, help='managed identity principal object ID')
    for command in (automatic, ship, grant_release_cmd):
        command.add_argument('--config', type=Path, default=REPO / '.deploy.env')
    kube = commands.add_parser('kubeconfig', help='write a fresh one-hour admin kubeconfig and print its path')
    tenant = commands.add_parser('tenant', help='manage tenant access').add_subparsers(dest='action', required=True)
    add = tenant.add_parser('add', help='enroll an Entra directory or Kubernetes front proxy')
    add.add_argument('--kubeconfig', type=Path, help='target Kubernetes cluster admin kubeconfig')
    add.add_argument('--client-id', type=uuid.UUID, help='shared Joinery public application ID')
    add.add_argument('--cell', type=int)
    add.add_argument('--storage-mb', type=int)
    add.add_argument('--objects', type=int)
    grant = tenant.add_parser('grant', help='grant a user access and print their exec kubeconfig')
    revoke = tenant.add_parser('revoke', help='remove the user grants in one tenant')
    for command in (add, grant, revoke):
        command.add_argument('name')
        command.add_argument('--directory', type=uuid.UUID, required=command != add, help='Entra directory ID')
        if command != add:
            command.add_argument('--user', type=uuid.UUID, required=True, help='user object ID in this directory')
    destroy = commands.add_parser('down', help='delete the tagged deployment, including all disks')
    destroy.add_argument('--monitoring', type=Path, help='remove the controller grant on this monitoring identity')
    destroy.add_argument('--yes', action='store_true', required=True)
    destroy.add_argument('--delete-empty-group', action='store_true', help='also delete the matching tagged group once empty')
    destroy.add_argument('--defer-grants', action='store_true', help='remove Azure roles externally')
    for command in (destroy, kube, add, grant, revoke):
        command.add_argument('--vault', required=True, help='Key Vault name identifying this deployment')
        command.add_argument('--subscription', help='Azure subscription (defaults to current)')
    destroy.add_argument('--resource-group', '-g', required=True)
    args = parser.parse_args()
    if args.command == 'bootstrap':
        args = bootstrap_settings(deployment_args(args.config))
    elif args.command in ('release', 'grant-release'):
        settings = deployment_args(args.config)
        args.expected_tenant = settings['expected_tenant']
        args.subscription = settings['subscription']
        args.resource_group = settings.get('resource_group', '')
        args.vault = settings.get('vault', '')
    if hasattr(args, 'resource_group') and not re.fullmatch(r'[\w.()-]{1,90}', args.resource_group):
        parser.error('expected a resource group name')
    if args.command == 'down' and args.delete_empty_group and not args.subscription:
        parser.error('--delete-empty-group requires --subscription')
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,22}[a-z0-9]', args.vault) or '--' in args.vault:
        parser.error('expected a lowercase Key Vault name')
    if args.command == 'release' and (args.operation or args.expected_executor):
        if not args.operation or not args.expected_executor or args.dry_run or args.refresh_mshv_kernel:
            parser.error('recovery requires --recover-operation and --expected-executor, without --dry-run')
    return args


def main():
    args = parse_args()

    account = ['az', 'account', 'show', '--only-show-errors', '-o', 'json']
    if args.subscription:
        account += ['--subscription', args.subscription]
    account = json.loads(subprocess.check_output(account))
    if getattr(args, 'expected_tenant', None):
        if account.get('tenantId', '').lower() != args.expected_tenant:
            raise ValueError('subscription is not in the expected Azure tenant')
        if account['id'].lower() != args.subscription:
            raise ValueError('unexpected Azure subscription')
    cloud.CLI = account['id']
    if hasattr(args, 'resource_group'):
        args.rg_id = f'/subscriptions/{cloud.CLI}/resourceGroups/{args.resource_group}'
    if args.command == 'grant-release':
        return grant_release(args)
    if args.command == 'release':
        with admin.operator(args.vault, '--request-timeout=30s') as (k, cluster):
            if args.operation:
                return recover_operation(k, args)
            return rollout(k, fabric.delegated(k, cluster['server']), args)
    if args.command in ('bootstrap', 'down'):
        os.umask(0o077)
        args.pending = Path.home() / '.local/state/tenon-azure' / (args.vault + '.pending')
        if args.command == 'bootstrap':
            deploy(args, account)
        else:
            down(args)
            if args.delete_empty_group:
                delete_empty_group(args)
    elif args.command == 'kubeconfig':
        print(admin.kubeconfig(args.vault))
    elif args.action == 'add':
        admin.tenant_add(args.vault, args.name, args.kubeconfig, args.cell, args.storage_mb, args.objects,
                         directory=args.directory, client_id=args.client_id)
    else:
        login = admin.tenant_access(args.vault, args.name, args.directory, args.user, revoke=args.action == 'revoke')
        if login:
            print(json.dumps(login, indent=2))
