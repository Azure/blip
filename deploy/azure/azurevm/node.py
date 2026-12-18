"""Create and enroll a platform VM, both at bootstrap and during scale-out."""

from base64 import b64decode, b64encode
from hashlib import sha256
from io import BytesIO
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import tarfile

from cryptography import x509

from . import certs, cloud, monitoring


HERE = Path(__file__).resolve().parent
# On a seed these are part of the controller release, including for self-hashing.
STORAGE = HERE / 'storage'
UDEV = STORAGE / '59-blip.rules'
if not STORAGE.is_dir():
    STORAGE = HERE.parents[2] / 'blip/deploy/storage'
    UDEV = STORAGE.parent / '59-blip.rules'
STORAGE_SCRIPTS = ('host.sh', 'check.sh')
UNITS = {'tenon': ('tenon-node', 'tenon-coordinator'), 'mortise': ('mortise', 'azurevm'), 'blip': ('blip',)}
DISK_API = '2023-10-02'
# Each role has its own /22. A network allocation can be reused after retirement.
SLOT_LIMIT = 1000
VOTERS = range(1, 4)
DNS_API = '2020-06-01'
ROOT = '/opt/tenon'
EXTENSION_IP = '10.42.0.5'
BOOT_DIR = '/var/lib/blip/boot-assets'
# Two P-256 keys and certificate chains per host fit in a 25 KiB Key Vault secret.
LOCAL = 'LocalNVMe'
# The ephemeral OS occupies one device, not the aggregate of all four on D32.
NVME_GIB = {'Standard_D2ds_v6': 110, 'Standard_D4ds_v6': 220, 'Standard_D8ds_v6': 440, 'Standard_D32ds_v6': 440}
MSHV_IMAGE = 'MicrosoftCBLMariner:azure-linux-3:azure-linux-3-kernel-mshv:3.20261207.01'


def local_size(size, storage_gib=0):
    if size not in NVME_GIB or storage_gib + 32 > NVME_GIB[size]:
        raise ValueError(f'{size} needs a supported local NVMe disk with room for {storage_gib} GiB and the OS')
    return NVME_GIB[size]


def slot_id(slot):
    name = f'tenon-{slot}' if type(slot) is int else slot
    match = re.fullmatch(r'(tenon|mortise|blip)-(0|[1-9][0-9]{0,3})', name)
    if not match:
        raise ValueError('invalid AzureVM slot name')
    role, ordinal = match[1], int(match[2])
    if ordinal >= SLOT_LIMIT:
        raise ValueError('invalid AzureVM slot name')
    return role, ordinal


def private_ip(slot):
    role, ordinal = slot_id(slot)
    subnet = {'tenon': 0, 'mortise': 4, 'blip': 8}[role]
    return str(IPv4Address(f'10.42.{subnet}.11') + ordinal)


def voters(config):
    zone = config['dns'].rsplit('/', 1)[1]
    return tuple(f'voter-{i}.{zone}' for i in VOTERS)


def point_voter(config, voter, address, previous=None):
    if voter not in VOTERS:
        raise ValueError('invalid voter')
    rid = f"{config['dns']}/A/voter-{voter}"
    record = cloud.arm('GET', rid, DNS_API)
    addresses = (record or {}).get('properties', {}).get('aRecords', [])
    old = [a['ipv4Address'] for a in addresses]
    if old == [address]:
        return
    if old != ([previous] if previous else []):
        raise RuntimeError('voter record changed')
    # A delayed writer must never redirect a subsequently transferred voter.
    guard = {'If-Match': record['etag']} if record else {'If-None-Match': '*'}
    cloud.request(cloud.ARM, 'PUT', f'{cloud.ARM}{rid}?api-version={DNS_API}',
                  {'properties': {'ttl': 5, 'aRecords': [{'ipv4Address': address}]}}, conditions=guard)


def valid_storage(gib):
    # The largest Azure OS disk is 4095 GiB. Keep 32 GiB for the system.
    return type(gib) is int and 8 <= gib <= 4063


def ensure_nic(config, nic_id, tags, slot, *, withdrawing=False):
    role, ordinal = slot_id(slot)
    ip = private_ip(slot)
    backends = [config['pool']] if role == 'tenon' and not withdrawing else []
    if 'egress_pool' in config:
        backends.append(config['egress_pool'])
    serves_extensions = role == 'mortise'
    if not withdrawing and config.get('extension_pool') and serves_extensions:
        backends.append(config['extension_pool'])
    if not withdrawing and config.get('central') and (serves_extensions or config.get('genesis')):
        backends.append(config['discovery_pool'])

    def configured(nic):
        if config.get('osDisk') == LOCAL and not nic['properties'].get('enableAcceleratedNetworking'):
            return False
        for entry in nic['properties'].get('ipConfigurations', []):
            props = entry['properties']
            pools = props.get('loadBalancerBackendAddressPools', [])
            if (props.get('privateIPAddress') == ip and props.get('privateIPAllocationMethod') == 'Static'
                    and props['subnet']['id'].lower() == config['subnet'].lower()
                    and {p['id'].lower() for p in pools} == {p.lower() for p in backends}):
                return True
        return False

    nic = cloud.get_resource(nic_id, cloud.NETWORK, tags, optional=not withdrawing)
    if nic is None or not configured(nic):
        settings = {
            'privateIPAllocationMethod': 'Static', 'privateIPAddress': ip,
            'subnet': {'id': config['subnet']}, 'loadBalancerBackendAddressPools': [{'id': p} for p in backends],
        }
        accelerated = config.get('osDisk') == LOCAL or bool(nic and nic['properties'].get('enableAcceleratedNetworking'))
        cloud.arm('PUT', nic_id, cloud.NETWORK, {
            'location': config['location'], 'tags': nic['tags'] if nic else tags,
            'properties': {'enableAcceleratedNetworking': accelerated,
                           'ipConfigurations': [{'name': 'ipconfig1', 'properties': settings}]},
        })
        cloud.get_resource(nic_id, cloud.NETWORK, tags, ready=configured)


def premium_size(size):
    # Azure marks Premium SSD support with 's' (D4ds_v5 or older DS3_v2).
    return 's' in size.split('_')[1].lower()


def vm_body(config, name, size, tags, nic_id):
    role, ordinal = slot_id(name)
    identity = {'type': 'SystemAssigned'}
    if role == 'mortise' or config.get('genesis'):
        identity = {'type': 'UserAssigned', 'userAssignedIdentities': {config['identity_id']: {}}}
    if 'monitoring' in config and not config.get('central'):
        if 'userAssignedIdentities' not in identity:
            identity['type'] = 'SystemAssigned, UserAssigned'
        identity.setdefault('userAssignedIdentities', {})[config['monitoring']['identity_id']] = {}
    image = MSHV_IMAGE if role == 'blip' and 'mshv-kernel_sha' in config.get('assets', {}) else config['image']
    return machine(config, name, size, tags, nic_id, role, config.get('zone', str(ordinal % 3 + 1)), identity, image)


def machine(config, name, size, tags, nic_id, role, zone, identity, image):
    # The OS disk also holds the WAL or the file-backed DiskPool. Cache reads
    # without leaving dirty host-cache writes for each group commit to drain.
    disk = {'deleteOption': 'Detach', 'caching': 'ReadWrite' if role == 'mortise' else 'ReadOnly'}
    # Leave securityProfile unset (standard security) for nested virtualization.
    vm = {
        'location': config['location'], 'zones': [zone], 'tags': tags,
        'identity': identity,
        'properties': {
            'hardwareProfile': {'vmSize': size},
            'storageProfile': {'osDisk': disk},
            'networkProfile': {'networkInterfaces': [
                {'id': nic_id, 'properties': {'primary': True, 'deleteOption': 'Detach'}},
            ]},
        },
    }
    if config.get('osDisk') == LOCAL:
        gib = local_size(size, config['storage_gib'] if role == 'blip' else 0)
        disk.update(createOption='FromImage', deleteOption='Delete', caching='ReadOnly', diskSizeGB=gib,
                    diffDiskSettings={'option': 'Local', 'placement': 'NvmeDisk'},
                    managedDisk={'storageAccountType': 'Standard_LRS'})
        vm['properties']['storageProfile']['diskControllerType'] = 'NVMe'
    else:
        premium = role != 'mortise' and premium_size(size)
        disk.update(name=name + '-osdisk', createOption='FromImage',
                    managedDisk={'storageAccountType': 'Premium_LRS' if premium else 'StandardSSD_LRS'})
        if role == 'blip':
            disk['diskSizeGB'] = config['storage_gib'] + 32
        if premium:
            disk['diskSizeGB'] = max(256, disk.get('diskSizeGB', 0))
    publisher, offer, sku, version = image.split(':')
    props = vm['properties']
    props['storageProfile']['imageReference'] = dict(publisher=publisher, offer=offer, sku=sku, version=version)
    props['osProfile'] = {
        'computerName': name, 'adminUsername': 'azureuser',
        'linuxConfiguration': {
            'disablePasswordAuthentication': True, 'provisionVMAgent': True,
            'ssh': {'publicKeys': [{'path': '/home/azureuser/.ssh/authorized_keys', 'keyData': config['ssh']}]},
        },
    }
    return vm


def tag_disk(disk_id, vm_id, tags, installed):
    # FromImage does not accept disk tags. Only tag the implicit disk of the verified VM.
    disk = cloud.get_resource(disk_id, DISK_API, {})
    if (disk.get('managedBy') or '').lower() != vm_id.lower():
        raise RuntimeError(f'{disk_id} is not managed by {vm_id}')
    current = disk.get('tags') or {}
    if tags.items() <= current.items():
        return
    if installed or tags.keys() & current.keys():
        raise RuntimeError(f'refusing to adopt {disk_id}: ownership tags do not match')
    cloud.arm('PATCH', disk_id, DISK_API, {'tags': {**current, **tags}})
    cloud.get_resource(disk_id, DISK_API, {}, ready=lambda d: tags.items() <= (d.get('tags') or {}).items())


def ensure_node(config, slot, size, uid, *, fence=None) -> str:
    role, ordinal = slot_id(slot)
    if not uid or not config['vault']:
        raise ValueError('expected uid and vault')
    name = f'{role}-{ordinal}'
    if role == 'blip' and ordinal >= config.get('capacity', 0):
        raise RuntimeError(f'{name} was not enrolled in the sandbox fabric')
    tags, vm_id, disk_id, nic_id = resources(config, name, uid)
    local = config.get('osDisk') == LOCAL

    def identified(vm):
        return vm['properties'].get('vmId')

    vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags, optional=True, ready=identified)
    if vm is None and cloud.arm('GET', disk_id, DISK_API) is not None:
        raise RuntimeError(f'refusing to reuse existing disk {disk_id}')
    ensure_nic(config, nic_id, tags, name)
    if vm is None:
        cloud.arm('PUT', vm_id, cloud.COMPUTE, vm_body(config, name, size, tags, nic_id))
        vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags, ready=identified)

    props = vm['properties']
    if (role == 'mortise' or config.get('genesis')) and not has_identity(config, vm):
        raise RuntimeError(f'missing controller identity on {vm_id}')
    check_attachments(vm, None if local else disk_id, nic_id)
    check_detach(vm)
    if 'monitoring' in config and not config.get('central') and not has_identity(config['monitoring'], vm):
        raise RuntimeError('missing monitoring identity')
    instance = props['vmId']
    installed = vm['tags'].get('tenon-installed') == instance
    if not local:
        tag_disk(disk_id, vm_id, tags, installed)
    if not installed:
        # A late Run Command from scale-out must not overwrite a newer
        # activation. Bootstrap has no AzureOperation sequence yet.
        prefix = fence(instance) if fence else ''

        def run(script):
            return cloud.run_command(vm_id, prefix + script)

        if role == 'blip' and 'mshv-kernel_sha' in config.get('assets', {}):
            install_mshv(config, run)
        if 'monitoring' in config:
            run(monitoring.install(config, name))
        if role == 'tenon':
            install(config, ordinal, run, instance)
        else:
            install_service(config, role, ordinal, run, instance)
        # A replacement can reuse the ARM name while the installer runs.
        vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags)
        if vm['properties']['vmId'] != instance:
            raise RuntimeError(f'{vm_id} was replaced during installation')
        cloud.arm('PATCH', vm_id, cloud.COMPUTE, {'tags': {**vm['tags'], 'tenon-installed': instance}})
        cloud.get_resource(vm_id, cloud.COMPUTE, tags, ready=lambda v: v['tags'].get('tenon-installed') == instance)
    return instance


def has_identity(config, vm):
    assigned = (vm.get('identity') or {}).get('userAssignedIdentities') or {}
    return config['identity_id'].lower() in {key.lower() for key in assigned}


def resources(config, slot, uid):
    base = config['rg_id'] + '/providers/Microsoft.'
    role, ordinal = slot_id(slot)
    name = f'{role}-{ordinal}'
    return ({'tenon-deploy': config['vault'], 'tenon-uid': uid},
            base + 'Compute/virtualMachines/' + name,
            base + 'Compute/disks/' + name + '-osdisk',
            base + 'Network/networkInterfaces/' + name + '-nic')


def check_attachments(vm, disk, nic):
    props = vm['properties']
    storage = props['storageProfile']
    os_disk = storage['osDisk']
    placement = os_disk.get('diffDiskSettings') or {}
    managed = (os_disk.get('managedDisk') or {}).get('id')
    if disk:
        matches = not placement and managed and managed.lower() == disk.lower()
    else:
        # ARM can return a synthetic managedDisk.id even for ephemeral OS
        # disks. It must identify the image disk on this VM, never an attachment.
        matches = (placement.get('option') == 'Local' and placement.get('placement') == 'NvmeDisk'
                   and storage.get('diskControllerType') == 'NVMe' and os_disk.get('createOption') == 'FromImage')
        if managed:
            vm_id = vm.get('id', '').lower()
            disk_name = os_disk.get('name', '').lower()
            # Azure truncates the VM prefix for long names. Compare the
            # returned disk name and parent resource path instead of guessing it.
            matches = (matches and '/virtualmachines/' in vm_id and disk_name and '/' not in disk_name
                       and managed.lower() == vm_id.rsplit('/', 2)[0] + '/disks/' + disk_name)
    if (not matches or storage.get('dataDisks')
            or [n['id'].lower() for n in props['networkProfile']['networkInterfaces']] != [nic.lower()]):
        raise RuntimeError('unexpected disk or NIC on Tenon VM')


def check_detach(vm):
    props = vm['properties']
    disk = props['storageProfile']['osDisk']
    if (disk.get('deleteOption') != ('Delete' if disk.get('diffDiskSettings') else 'Detach')
            or props['networkProfile']['networkInterfaces'][0]['properties'].get('deleteOption') != 'Detach'):
        raise RuntimeError('NIC and managed OS disk must survive retirement; local OS disk must be deleted')


def enrollment_certificates(config, slot, run):
    """Request every leaf for this VM in one invocation of its fenced runner."""
    role, ordinal = slot_id(slot)
    bootstrap = config.get('genesis')
    if bootstrap and (role != 'tenon' or ordinal + 1 not in VOTERS):
        raise ValueError('expected a bootstrap voter slot')
    roles = {}
    if role == 'tenon':
        roles['tenon/server'] = ('server', [config['public_ip'], private_ip(ordinal), *voters(config)])
        roles['tenon/node'] = ('peer', [f'tenon:node:@{ordinal}'])
        if bootstrap:
            roles['tenon/coordinator'] = ('peer', [f'tenon:coordinator:{ordinal + 1}'])
        elif 'extension_pool' in config:
            roles['tenon/edge'] = ('edge', ['tenon'])
    if bootstrap or role == 'mortise':
        member = f'mortise-{1000 + ordinal}' if bootstrap else slot
        roles['azurevm/client'] = ('service', ['azurevm:executor'])
        roles['mortise/client'] = ('service', ['mortise:' + member])
        if not bootstrap and 'extension_pool' in config:
            for domain in ('edge', 'worker'):
                roles[f'mortise/{domain}'] = (domain, [private_ip(slot), EXTENSION_IP])
    elif role == 'blip':
        roles['blip/worker'] = ('worker', ['blip:' + slot])
        roles['blip/client'] = ('service', ['blip:' + slot])
    return certificates(config, roles, run)


def certificates(config, roles, run):
    # Labelled DER requests fit in the Run Command reply.
    output = run('set +x\nset -o pipefail\numask 077\nfor name in ' + ' '.join(roles) + r'''; do
    user=${name%/*}
    id -u "$user" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
    install -d -o root -g "$user" -m 0750 "/etc/$user"
    key=/etc/$name.key
    if [ ! -s "$key" ]; then
        # Azure Linux's SymCrypt provider emits a compact EC key without
        # the public point. ring requires it in the PKCS#8 private key.
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 |
            openssl ec -conv_form uncompressed 2>/dev/null |
            openssl pkcs8 -topk8 -nocrypt -out "$key.tmp"
        mv -f "$key.tmp" "$key"
    fi
    chown root:"$user" "$key"
    chmod 0640 "$key"
    printf '%s ' "$name"
    openssl req -new -key "$key" -subj / -outform DER | base64 -w0
    echo
done
''')
    requests = [row.split() for row in output.strip().splitlines()]
    if [name for name, _ in requests] != list(roles):
        raise ValueError('unexpected guest CSR response')
    files = {}
    for name, encoded in requests:
        domain, args = roles[name]
        csr = x509.load_der_x509_csr(b64decode(encoded, validate=True))
        root = x509.load_pem_x509_certificate(config[domain + '_ca'].encode()).public_key()
        files[f'etc/{name}.crt'] = certs.issue(cloud.signer(config, domain), root, domain, csr, args).decode()
    return files


def unpack(files, run):
    # Set ownership by group name: guest UIDs/GIDs are allocated by useradd.
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as archive:
        for path, text in files.items():
            entry = tarfile.TarInfo(path)
            if path.startswith('etc/') and not path.startswith(('etc/systemd/', 'etc/udev/')):
                entry.gname = path.split('/')[1]
                entry.mode = 0o640
            data = text.encode()
            entry.size = len(data)
            archive.addfile(entry, BytesIO(data))

    # Keep large controller bundles out of a single command. Overwrite, never append on retry.
    encoded = b64encode(buf.getvalue()).decode()
    parts = []
    while len(encoded) > 32000:
        path = f'/run/tenon-install.{len(parts)}'
        run(f'set +x\numask 077\nprintf %s {encoded[:32000]} > {path}\n')
        parts.append(path)
        encoded = encoded[32000:]
    return f'''cat {' '.join(parts)} - <<'BUNDLE' | base64 -d | tar -xz -C /
{encoded}
BUNDLE
rm -f {' '.join(parts)}
'''


def install_files(role):
    files = {f'systemd/{unit}.service.in': HERE / f'systemd/{unit}.service.in' for unit in UNITS[role]}
    if role == 'blip':
        files.update({'storage/' + name: STORAGE / name for name in STORAGE_SCRIPTS})
        files['storage/59-blip.rules'] = UDEV
    return files


def install_digest(role):
    # The bundle pins the executor on Mortise. Other pools also need to notice
    # changes to their own installed files when their executable hasn't changed.
    files = {name: sha256(path.read_bytes()).hexdigest() for name, path in install_files(role).items()}
    return sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def bundle():
    """Reproducible controller release, including both seed and worker installers."""
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as archive:
        paths = {p.name: p for p in HERE.glob('*.py')}
        for role in UNITS:
            paths.update(install_files(role))
        for name, path in sorted(paths.items()):
            entry = tarfile.TarInfo('azurevm/' + name)
            data = path.read_bytes()
            entry.size = len(data)
            archive.addfile(entry, BytesIO(data))
    data = buf.getvalue()
    return sha256(data).hexdigest(), data


def digest(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('invalid release SHA-256')
    return value


def binary(config, name, *, boot=False):
    sha = digest(config[name + '_sha'])
    if boot:
        dst = f'{BOOT_DIR}/' + (sha if name.endswith('-rootfs') else name)
        setup, mode, test = '', '0600', '-f'
    else:
        dst = f'{ROOT}/releases/{sha}/{name}'
        setup = f'install -d -m 0755 {ROOT}/releases/{sha} {ROOT}/active\n'
        mode, test = '0755', '-x'
    # Pass the temporary URL on stdin, not in curl's argument list.
    return setup + f'''dst={dst}
if [ ! {test} "$dst" ] || ! echo "{sha}  $dst" | sha256sum --check --status; then
    curl -qfsS --proto '=https' --retry 3 -o "$dst.tmp" --config - <<'CURL'
url = {json.dumps(cloud.binary_url(config, name))}
CURL
    echo "{sha}  $dst.tmp" | sha256sum --check --status
    chmod {mode} "$dst.tmp"
    mv -f "$dst.tmp" "$dst"
fi
'''


def link(unit, sha):
    name = 'tenon' if unit.startswith('tenon-') else unit
    target = f'../releases/{digest(sha)}/{name}'
    if name == 'azurevm':
        target = f'../releases/{sha}/controller'
    return f'''ln -sfn {target} {ROOT}/active/{unit}.tmp
mv -Tf {ROOT}/active/{unit}.tmp {ROOT}/active/{unit}
'''


def extract_controller(sha):
    return f'''dir={ROOT}/releases/{digest(sha)}
if [ ! -d "$dir/controller" ]; then
    tmp=$(mktemp -d "$dir/unpack.XXXXXX")
    tar -xf "$dir/azurevm" -C "$tmp"
    chmod 0755 "$tmp"
    mv -T "$tmp" "$dir/controller"
fi
'''


def controller_config(config):
    # Only what a worker install needs. No bootstrap or client signing credentials.
    return {k: config[k] for k in (
        'rg_id', 'location', 'vault', 'subnet', 'pool', 'egress_pool', 'image', 'ssh', 'storage_id', 'size',
        'central', 'discovery_pool',
        'identity_id', 'client_id', 'dns', 'service_ca', 'service_key_id', 'storage_gib', 'udev', 'extension_pool', 'capacity',
        'public_ip', 'groups', 'cells', 'cores', 'workload_key', 'server_ca', 'server_key_id',
        'peer_ca', 'peer_key_id', 'client_ca', 'edge_ca', 'edge_key_id', 'worker_ca', 'worker_key_id') if k in config}


def service_client(config, files, user):
    files[f'etc/{user}/ca.crt'] = config['server_ca']
    if user != 'azurevm':
        files[f'etc/{user}/tenon.toml'] = f'''fleet = true
servers = {json.dumps([host + ':6443' for host in voters(config)])}
ca = "/etc/{user}/ca.crt"
cert = "/etc/{user}/client.crt"
key = "/etc/{user}/client.key"
'''


def extensions(config, files, user, ip):
    if 'extension_pool' not in config or config.get('genesis'):
        return ''

    def tls(domain):
        base = f'/etc/{user}/{domain}'
        files[base[1:] + '-ca.crt'] = config[domain + '_ca']
        return dict(ca=base + '-ca.crt', cert=base + '.crt', key=base + '.key')

    if user == 'tenon':
        address = f'{EXTENSION_IP}:14604'
        spec = dict(tls=tls('edge'), routes={
            'compute.tenon.io/v1alpha1/sandboxes/steer': dict(address=address, verbs=['create']),
            'compute.tenon.io/v1alpha1/transcripts/events': dict(address=address, verbs=['get'])})
    elif user == 'mortise':
        spec = dict(listen=f'{ip}:14604', tls=tls('edge'), workers=f'{ip}:14605',
                     worker_tls=tls('worker'), hosts={f'blip-{i}': {'uri': f'urn:tenon:blip:blip-{i}'}
                                                      for i in range(config['capacity'])})
    else:
        spec = dict(scheduler=f'{EXTENSION_IP}:14605', tls=tls('worker'))
    files[f'etc/{user}/extensions.json'] = json.dumps(spec)
    return f' --extensions /etc/{user}/extensions.json'


def service_unit(files, unit, **settings):
    template = (HERE / f'systemd/{unit}.service.in').read_text()
    files[f'etc/systemd/system/{unit}.service'] = template.format(**settings)


def secret(config, name):
    url = f"https://{config['vault']}.vault.azure.net/secrets/tenon-{name}?api-version=7.4"
    return json.loads(cloud.request(cloud.VAULT, 'GET', url)[0]['value'])


def install(config, ordinal, run, instance):
    # With --racks 3 Tenon maps ordinals to the same zones as Azure (1 + ordinal % 3).
    ip = private_ip(ordinal)
    units = ['tenon-node']
    client_ca = config['client_ca']
    if config.get('genesis'):
        units.append('tenon-coordinator')
        if config.get('bootstrap_ca'):
            client_ca = client_ca.rstrip() + '\n' + config['bootstrap_ca']

    files = enrollment_certificates(config, ordinal, run)
    files['etc/tenon/client-ca.crt'] = client_ca
    files['etc/tenon/service-ca.crt'] = config['service_ca']
    files['etc/tenon/peer-ca.crt'] = config['peer_ca']
    files['etc/tenon/workload.key'] = config['workload_key']
    api_cores = max(4, config['cores'])
    flags = extensions(config, files, 'tenon', ip)
    for unit in units:
        service_unit(
            files, unit, extensions=flags,
            ordinal=ordinal, ip=ip, public_ip=config['public_ip'], groups=config['groups'],
            cells=config['cells'], cores=config['cores'], max_read=100 * api_cores, max_write=50 * api_cores,
            coordinators=coordinators(config),
            nodes=' '.join(f'--node {999 + i}={private_ip(i-1)}:7000' for i in VOTERS) if config.get('genesis') else '')

    script = 'set +x\nset -o pipefail\n' + binary(config, 'tenon')
    for unit in units:
        script += link(unit, config['tenon_sha'])
    if config.get('genesis'):
        script += replica(config, f'tenon-{ordinal}', f'mortise-{1000+ordinal}', files, instance)
        units.extend(['mortise', 'azurevm'])
    start(run, script + unpack(files, run), units, f"{ordinal} {config['tenon_sha']}")


def coordinators(config):
    return ' '.join(f'--coordinator {i}={host}:7001' for i, host in enumerate(voters(config), 1))


def start_voter(config, voter, sha, run):
    # The other voters supply the current register, never a bootstrap membership list.
    files = certificates(config, {'tenon/coordinator': ('peer', [f'tenon:coordinator:{voter}'])}, run)
    service_unit(files, 'tenon-coordinator', ordinal=voter-1, groups=config['groups'], cells=config['cells'],
                 cores=config['cores'], coordinators=coordinators(config), nodes='')
    run(unpack(files, run) + link('tenon-coordinator', sha) + '''systemctl daemon-reload
systemctl enable --now tenon-coordinator
test "$(running tenon-coordinator)" = ''' + digest(sha) + '\n')


def replica(config, local, member, files, instance):
    service_client(config, files, 'azurevm')
    service_client(config, files, 'mortise')
    files['etc/azurevm/config.json'] = json.dumps(dict(controller_config(config), local=local, vmID=instance))
    flags = extensions(config, files, 'mortise', private_ip(local))
    sha = config['azurevm_sha']
    script = binary(config, 'mortise') + binary(config, 'azurevm') + extract_controller(sha)
    script += link('mortise', config['mortise_sha']) + link('azurevm', sha)
    # Seeds, recovery workers and incumbent executors can all have different
    # local templates. Render both units from the verified target on the VM.
    return script + f'''python3 -I - <<'UNITS'
from pathlib import Path
source = Path('{ROOT}/releases/{sha}/controller/azurevm/systemd')
for unit in ('mortise', 'azurevm'):
    template = (source / (unit + '.service.in')).read_text()
    text = template.format(name={member!r}, extensions={flags!r})
    (Path('/etc/systemd/system') / (unit + '.service')).write_text(text)
UNITS
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null
apt-get -qq install -y python3-asn1crypto python3-cryptography >/dev/null
'''


def mshv_network(central):
    # Azure Linux's iptables-nft INPUT and FORWARD default to DROP. Keep
    # those defaults; Blip's separate inet table enforces per-tap policy.
    rules = '''#!/bin/bash
set -euo pipefail
allow() {
    iptables -w 10 -C "$@" 2>/dev/null || iptables -w 10 -A "$@"
}
allow INPUT -i eth0 -s 10.42.8.0/22 -p tcp --dport 4420 -j ACCEPT
allow INPUT -i eth0 -s 10.42.8.0/22 -p udp --dport 51820 -j ACCEPT
allow INPUT -i blip-wg -s 10.255.0.0/22 -p icmp --icmp-type echo-request -j ACCEPT
allow INPUT -i bt+ -p udp --sport 68 --dport 67 -j ACCEPT
allow FORWARD -i bt+ -j ACCEPT
allow FORWARD -o bt+ -j ACCEPT
'''
    if central:
        for port in (9100, monitoring.PORTS['blip']):
            rules += f'allow INPUT -i eth0 -s 10.42.0.6/31 -p tcp --dport {port} -j ACCEPT\n'
    return f'''install -d -m755 /etc/systemd/system/blip.service.d /opt/tenon
cat >/opt/tenon/blip-network <<'RULES'
{rules}RULES
chmod 755 /opt/tenon/blip-network
cat >/etc/systemd/system/blip.service.d/firewall.conf <<'UNIT'
[Unit]
After=iptables.service
[Service]
ExecStartPre=/opt/tenon/blip-network
UNIT
systemctl daemon-reload
/opt/tenon/blip-network
'''


def install_mshv(config, run):
    # Run Command can lose its response across a reboot. Record the boot ID
    # before scheduling it and fail closed if the new kernel did not start.
    assets = dict(config, **config['assets'])
    sha = digest(assets['mshv-kernel_sha'])
    script = binary(assets, 'mshv-kernel') + rf'''
test "$(. /etc/os-release; echo "$ID:$VERSION_ID")" = azurelinux:3.0
test -c /dev/mshv
dir={ROOT}/releases/{sha}
boot=$(cat /proc/sys/kernel/random/boot_id)
if ! test -f "$dir/release"; then
    # Azure Linux package transactions may regenerate grub.cfg. Install the
    # userspace tools first so the final Dom0 selection is authoritative.
    tdnf install -y --exclude='kernel*' nvme-cli e2fsprogs util-linux tar iproute wireguard-tools nftables diffutils >/dev/null
    mkdir -p "$dir/stage"
    tar -xzf "$dir/mshv-kernel" -C "$dir/stage"
    release=$(cat "$dir/stage/release")
    cp -a "$dir/stage/lib/modules/$release" /lib/modules/
    cp -a "$dir/stage/boot/." /boot/
    depmod -a "$release"
    dracut -f "/boot/initramfs-$release.img" "$release"
    # The Azure Linux Dom0 generator picks the highest version, which need
    # not be our pinned build. Keep the stock boot entries for recovery.
    grub2-mkconfig -o /boot/grub2/grub.cfg.blip
    sed -i '/^menuentry "Dom0"/,/^}}/ {{
        s|/vmlinuz-[^ ]*|/vmlinuz-'"$release"'|
        s|/initramfs-[^ ]*\.img|/initramfs-'"$release"'.img|
    }}' /boot/grub2/grub.cfg.blip
    sed -n '/^menuentry "Dom0"/,/^}}/p' /boot/grub2/grub.cfg.blip | grep -F "vmlinuz-$release " >/dev/null
    grub2-script-check /boot/grub2/grub.cfg.blip
    mv -f /boot/grub2/grub.cfg.blip /boot/grub2/grub.cfg
    echo "$boot" > "$dir/original-boot"
    mv "$dir/stage/release" "$dir/release"
fi
if [ "$(uname -r)" = "$(cat "$dir/release")" ]; then
    nft -c 'table arp blip {{}}'
    echo ready
else
    test "$(cat "$dir/original-boot")" = "$boot"
    if ! systemctl is-active --quiet blip-kernel-reboot.timer; then
        systemd-run --on-active=45s --unit=blip-kernel-reboot systemctl reboot
    fi
    echo reboot
fi
'''
    if run(script).splitlines()[-1] != 'ready':
        raise RuntimeError('waiting for Azure Linux MSHV host kernel reboot')
    run(binary(assets, 'pdata_tools') + '''
install -m755 "$dst" /usr/local/bin/pdata_tools
for tool in thin_delta thin_dump; do ln -sfn pdata_tools "/usr/local/bin/$tool"; done
thin_dump --version
''' + mshv_network(config.get('central')))


def install_service(config, role, ordinal, run, instance):
    slot = f'{role}-{ordinal}'
    files = enrollment_certificates(config, slot, run)
    if role == 'mortise':
        script = replica(config, slot, slot, files, instance)
        return start(run, script + unpack(files, run), ['mortise', 'azurevm'], f"{slot} {config['mortise_sha']}")
    service_client(config, files, role)
    flags = extensions(config, files, role, private_ip(slot))
    sha = config[role + '_sha']
    script = binary(config, role) + link(role, sha)
    # Earlier templates pin these rules in the bootstrap config. New ones
    # select the same copy as their storage scripts via the executor bundle.
    files['opt/tenon/59-blip.rules'] = UDEV.read_text() if 'blipInstall' in config['assets'] else config['udev']
    for name in STORAGE_SCRIPTS:
        files[f'opt/tenon/storage/{name}'] = (STORAGE / name).read_text()
    backend = 'mshv' if 'mshv-kernel_sha' in config['assets'] else 'kvm'
    service_unit(files, role, name=slot, extensions=flags, hypervisor=backend)
    script += unpack(files, run)
    script += f'BLIP_READ_MODE=demand bash {ROOT}/storage/host.sh install {slot} "$(uname -r)" >/dev/null\n'
    script += blip_assets(config)
    start(run, script, [role], f'{slot} {sha}')


def blip_assets(config):
    script = '' if 'mshv-kernel_sha' in config['assets'] else '''export DEBIAN_FRONTEND=noninteractive
apt-get -qq install -y --no-install-recommends e2fsprogs mount tar iproute2 wireguard-tools nftables >/dev/null
'''
    script += f'install -d -m 0700 /var/lib/blip {BOOT_DIR}\n'
    assets = dict(config, **config['assets'])
    for name in ('kernel', 'initramfs', 'mortise-rootfs', 'base-rootfs', 'cloud-hypervisor', 'crane'):
        if name in ('mortise-rootfs', 'base-rootfs', 'crane') and name + '_sha' not in config['assets']:
            continue
        executable = name in ('cloud-hypervisor', 'crane')
        script += binary(assets, name, boot=not executable)
        if executable:
            script += link(name, assets[name + '_sha'])
    if 'mshv-kernel_sha' in config['assets']:
        script += f'''{ROOT}/active/cloud-hypervisor -v --version | grep -Fx 'Enabled features: ["mshv"]'
ln -sfn cloud-hypervisor {ROOT}/active/cloud-hypervisor-mshv
'''
    return script


def start(run, script, units, enrollment):
    services = ' '.join(unit + '.service' for unit in units)
    # A successful installation can lose its ARM response before the VM
    # is tagged. Replaying the same enrollment must not restart a live node.
    run(f'''if [ -e /opt/tenon/installed ]; then
    grep -Fxq '{enrollment}' /opt/tenon/installed
    exit 0
fi
{script}systemctl daemon-reload
systemctl enable {services}
systemctl restart {services}
for service in {services}; do systemctl is-active --quiet "$service"; done
echo '{enrollment}' > /opt/tenon/installed.tmp
mv /opt/tenon/installed.tmp /opt/tenon/installed
''')
