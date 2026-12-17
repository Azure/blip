"""Create and enroll a platform VM, both at bootstrap and during scale-out."""

from base64 import b64decode, b64encode
import datetime as dt
from hashlib import sha256
from io import BytesIO
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import tarfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from . import certs, cloud, monitoring


HERE = Path(__file__).resolve().parent
# On a seed these are part of the controller release, including for self-hashing.
STORAGE = HERE / 'storage'
if not STORAGE.is_dir():
    STORAGE = HERE.parents[2] / 'blip/deploy/storage'
STORAGE_SCRIPTS = ('host.sh', 'check.sh')
DISK_API = '2023-10-02'
# Each role has its own /22. Tenon reserves ordinals 0..999 across storage
# generations; dedicated Mortise slots start after the co-located members.
SLOT_LIMIT = 1000
SEED_COUNT = 3
ROOT = '/opt/tenon'
EXTENSION_IP = '10.42.0.5'
BOOT_DIR = '/var/lib/blip/boot-assets'
# Two P-256 keys and certificate chains per host fit in a 25 KiB Key Vault secret.
SLOTS_PER_SECRET = 8
LOCAL = 'LocalNVMe'
# Gen2 Ddsv6 sizes with a single local NVMe device. Reject a bad template
# before draining a healthy VM, not after discarding its local disk.
NVME_GIB = {'Standard_D4ds_v6': 220, 'Standard_D8ds_v6': 440}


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
    first = SEED_COUNT if role == 'mortise' else 0
    if not first <= ordinal < first + SLOT_LIMIT:
        raise ValueError('invalid AzureVM slot name')
    return role, ordinal


def private_ip(slot):
    role, ordinal = slot_id(slot)
    subnet = {'tenon': 0, 'mortise': 4, 'blip': 8}[role]
    return str(IPv4Address(f'10.42.{subnet}.11') + ordinal)


SEEDS = tuple(private_ip(n) for n in range(SEED_COUNT))


def valid_storage(gib):
    # The largest Azure OS disk is 4095 GiB. Keep 32 GiB for the system.
    return type(gib) is int and 8 <= gib <= 4063


def ensure_nic(config, nic_id, tags, slot, *, withdrawing=False):
    role, ordinal = slot_id(slot)
    ip = private_ip(slot)
    backends = [config['pool']] if role == 'tenon' and not withdrawing else []
    if 'egress_pool' in config:
        backends.append(config['egress_pool'])
    serves_extensions = role == 'mortise' or (role == 'tenon' and ordinal < len(SEEDS))
    if not withdrawing and config.get('extension_pool') and serves_extensions:
        backends.append(config['extension_pool'])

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


def vm_body(config, name, slot, size, tags, nic_id, *, disk_id=None):
    role, ordinal = slot_id(slot)
    identity = {'type': 'SystemAssigned'}
    if role == 'tenon' and ordinal < config['replicas']:
        identity = {'type': 'UserAssigned', 'userAssignedIdentities': {config['identity_id']: {}}}
    if 'monitoring' in config:
        if role != 'tenon' or ordinal >= config['replicas']:
            identity['type'] = 'SystemAssigned, UserAssigned'
        identity.setdefault('userAssignedIdentities', {})[config['monitoring']['identity_id']] = {}
    # The OS disk also holds the WAL or the file-backed DiskPool. Cache reads
    # without leaving dirty host-cache writes for each group commit to drain.
    disk = {'deleteOption': 'Detach', 'caching': 'ReadWrite' if role == 'mortise' else 'ReadOnly'}
    # Leave securityProfile unset (standard security) for nested virtualization.
    vm = {
        'location': config['location'], 'zones': [config.get('zone', str(ordinal % 3 + 1))], 'tags': tags,
        'identity': identity,
        'properties': {
            'hardwareProfile': {'vmSize': size},
            'storageProfile': {'osDisk': disk},
            'networkProfile': {'networkInterfaces': [
                {'id': nic_id, 'properties': {'primary': True, 'deleteOption': 'Detach'}},
            ]},
        },
    }
    if disk_id is not None:
        # Handoff retains the exact disk, including legacy SKUs and sizes.
        disk.update(osType='Linux', createOption='Attach', managedDisk={'id': disk_id})
        return vm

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
    publisher, offer, sku, version = config['image'].split(':')
    props = vm['properties']
    props['storageProfile']['imageReference'] = dict(publisher=publisher, offer=offer, sku=sku, version=version)
    props['osProfile'] = {
        'computerName': slot, 'adminUsername': 'azureuser',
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


def ensure_node(config, slot, size, uid, *, fence=None, operation=None, handoff=None) -> str:
    role, ordinal = slot_id(slot)
    if not uid or not config['vault']:
        raise ValueError('expected uid and vault')
    name = f'{role}-{ordinal}'
    if role == 'blip' and name not in config.get('hosts', {}):
        raise RuntimeError(f'{name} was not enrolled in the sandbox fabric')
    tags, vm_id, disk_id, nic_id = resources(config, name, uid)
    local = config.get('osDisk') == LOCAL
    if operation:
        if not local:
            raise ValueError('fresh replacement requires local NVMe')
        vm_id += '-' + operation
        interface = cloud.get_resource(nic_id, cloud.NETWORK, tags)
        if handoff and interface['properties']['resourceGuid'] != handoff['nic']:
            raise RuntimeError('NIC changed during handoff')
        attached = (interface['properties'].get('virtualMachine') or {}).get('id')
        if attached and attached.lower() != vm_id.lower():
            raise RuntimeError('waiting for NIC detach')
    vm_tags = dict(tags, **{'tenon-operation': operation}) if operation else tags

    def identified(vm):
        return vm['properties'].get('vmId')

    vm = cloud.get_resource(vm_id, cloud.COMPUTE, vm_tags, optional=True, ready=identified)
    if vm is None and not operation and cloud.arm('GET', disk_id, DISK_API) is not None:
        raise RuntimeError(f'refusing to reuse existing disk {disk_id}')
    ensure_nic(config, nic_id, tags, name)
    if vm is None:
        cloud.arm('PUT', vm_id, cloud.COMPUTE, vm_body(config, vm_id.rsplit('/', 1)[1], name, size, vm_tags, nic_id))
        vm = cloud.get_resource(vm_id, cloud.COMPUTE, vm_tags, ready=identified)

    props = vm['properties']
    if role == 'tenon' and ordinal < config['replicas'] and not has_identity(config, vm):
        raise RuntimeError(f'missing controller identity on {vm_id}')
    check_attachments(vm, None if local else disk_id, nic_id)
    check_detach(vm)
    if 'monitoring' in config and not has_identity(config['monitoring'], vm):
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

        if 'monitoring' in config:
            run(monitoring.install(config, name))
        if role == 'tenon':
            install(config, ordinal, run)
        else:
            install_service(config, role, ordinal, run)
        # A replacement can reuse the ARM name while the installer runs.
        vm = cloud.get_resource(vm_id, cloud.COMPUTE, vm_tags)
        if vm['properties']['vmId'] != instance:
            raise RuntimeError(f'{vm_id} was replaced during installation')
        cloud.arm('PATCH', vm_id, cloud.COMPUTE, {'tags': {**vm['tags'], 'tenon-installed': instance}})
        cloud.get_resource(vm_id, cloud.COMPUTE, vm_tags, ready=lambda v: v['tags'].get('tenon-installed') == instance)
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


def client_cert(pem, expected):
    cert = x509.load_pem_x509_certificate(pem.encode())
    names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if len(names) != 1 or names[0].value != expected:
        raise RuntimeError(f'wrong client credential for {expected}')
    expiry = (cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc')
              else cert.not_valid_after.replace(tzinfo=dt.timezone.utc))
    if expiry <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30):
        raise RuntimeError('run tenon-azure refresh to stage fresh service credentials')
    return cert


def certificates(config, roles, run):
    # Renew receives the installed API roles and atomically renames each
    # returned leaf. Add the corresponding extension leaves to that set too.
    clients = {}
    if 'azurevm/client' in roles:
        n = int(roles['tenon/node'][1][0].split('@')[1])
        clients = secret(config, f'replica-{n}')
    elif 'mortise/client' in roles or 'blip/client' in roles:
        role = 'mortise' if 'mortise/client' in roles else 'blip'
        slot = roles[role + '/client'][1][0].split(':')[1]
        clients[role] = slot_credentials(config, *slot_id(slot))['client']
    if 'extension_pool' in config:
        if 'tenon/server' in roles:
            roles['tenon/edge'] = ('edge', ['tenon'])
        if 'mortise/client' in roles:
            ip = roles['tenon/server'][1][1] if 'tenon/server' in roles else private_ip(slot)
            roles.update(mortise_roles(ip))
    # Labelled DER requests fit in the Run Command reply.
    output = run('set +x\nset -o pipefail\numask 077\nfor name in ' + ' '.join(roles) + r'''; do
    user=${name%/*}
    id -u "$user" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
    install -d -o root -g "$user" -m 0750 "/etc/$user"
    key=/etc/$name.key
    if [ ! -s "$key" ]; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$key.tmp"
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
        if domain == 'client':
            # Only the administrator can sign API clients. Pick up the next
            # leaf only if it matches this VM's existing private key.
            pem = clients[name.split('/')[0]]['crt']
            cert = client_cert(pem, args[0])
            if not csr.is_signature_valid or cert.public_key().public_numbers() != csr.public_key().public_numbers():
                raise RuntimeError(f'wrong client credential for {name}')
            files[f'etc/{name}.crt'] = pem
            continue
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


def bundle():
    """Reproducible controller release, including both seed and worker installers."""
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as archive:
        paths = {str(p.relative_to(HERE)): p for p in [*HERE.glob('*.py'), *HERE.glob('systemd/*')]}
        paths.update({'storage/' + name: STORAGE / name for name in STORAGE_SCRIPTS})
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
        'identity_id', 'client_id', 'controller_id', 'replicas', 'storage_gib', 'assets', 'udev', 'extension_pool', 'hosts',
        'public_ip', 'groups', 'cells', 'cores', 'workload_key', 'server_ca', 'server_key_id',
        'peer_ca', 'peer_key_id', 'client_ca', 'edge_ca', 'edge_key_id', 'worker_ca', 'worker_key_id') if k in config}


def service_user(user):
    return f'''id -u {user} >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin {user}
install -d -o root -g {user} -m 0750 /etc/{user}
'''


def service_client(config, files, user, credentials):
    for suffix in ('key', 'crt'):
        files[f'etc/{user}/client.{suffix}'] = credentials[suffix]
    files[f'etc/{user}/ca.crt'] = config['server_ca']
    if user != 'azurevm':
        files[f'etc/{user}/tenon.toml'] = f'''fleet = true
servers = {json.dumps([host + ':6443' for host in SEEDS])}
ca = "/etc/{user}/ca.crt"
cert = "/etc/{user}/client.crt"
key = "/etc/{user}/client.key"
'''


def mortise_roles(ip):
    return {f'mortise/{d}': (d, [ip, EXTENSION_IP]) for d in ('edge', 'worker')}


def extensions(config, files, user, ip, run):
    if 'extension_pool' not in config:
        return ''

    def tls(domain):
        base = f'/etc/{user}/{domain}'
        files[base[1:] + '-ca.crt'] = config[domain + '_ca']
        return dict(ca=base + '-ca.crt', cert=base + '.crt', key=base + '.key')

    if user == 'tenon':
        # A backend cannot hairpin through an Azure internal LB to itself.
        address = f'{ip if ip in SEEDS else EXTENSION_IP}:14604'
        spec = dict(tls=tls('edge'), routes={
            'compute.tenon.io/v1alpha1/sandboxes/steer': dict(address=address, verbs=['create']),
            'compute.tenon.io/v1alpha1/transcripts/events': dict(address=address, verbs=['get'])})
    elif user == 'mortise':
        files.update(certificates(config, mortise_roles(ip), run))
        spec = dict(listen=f'{ip}:14604', tls=tls('edge'), workers=f'{ip}:14605',
                    worker_tls=tls('worker'), hosts=config['hosts'])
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


def tenon_roles(config, ordinal):
    ip = private_ip(ordinal)
    roles = {'tenon/server': ('server', [config['public_ip'], ip]),
             'tenon/node': ('peer', [f'tenon:node:@{ordinal}'])}
    if ordinal < len(SEEDS):
        roles['tenon/coordinator'] = ('peer', [f'tenon:coordinator:{ordinal + 1}'])
    return roles


def install(config, ordinal, run):
    # With --racks 3 Tenon maps ordinals to the same zones as Azure (1 + ordinal % 3).
    ip = private_ip(ordinal)
    units = ['tenon-node']
    client_ca = config['client_ca']
    if ordinal < len(SEEDS):
        units.append('tenon-coordinator')
        if config.get('bootstrap_ca'):
            client_ca = client_ca.rstrip() + '\n' + config['bootstrap_ca']

    files = certificates(config, tenon_roles(config, ordinal), run)
    files['etc/tenon/client-ca.crt'] = client_ca
    files['etc/tenon/peer-ca.crt'] = config['peer_ca']
    files['etc/tenon/workload.key'] = config['workload_key']
    api_cores = max(4, config['cores'])
    flags = extensions(config, files, 'tenon', ip, run)
    for unit in units:
        service_unit(
            files, unit, extensions=flags,
            ordinal=ordinal, ip=ip, public_ip=config['public_ip'], groups=config['groups'],
            cells=config['cells'], cores=config['cores'], max_read=100 * api_cores, max_write=50 * api_cores,
            coordinators=' '.join(f'--coordinator {i + 1}={host}:7001' for i, host in enumerate(SEEDS)),
            nodes=' '.join(f'--node {1000 + i}={host}:7000' for i, host in enumerate(SEEDS)))

    script = 'set +x\nset -o pipefail\n' + binary(config, 'tenon')
    for unit in units:
        script += link(unit, config['tenon_sha'])
    if ordinal < config['replicas']:
        script += replica(config, ordinal, files, run)
        units.extend(['mortise', 'azurevm'])
    start(run, script + unpack(files, run), units, f"{ordinal} {config['tenon_sha']}")


def replica(config, ordinal, files, run):
    # Only pre-issued service leaves are available to a replacement installer.
    credentials = secret(config, f'replica-{ordinal}')
    for user in ('azurevm', 'mortise'):
        service_client(config, files, user, credentials[user])
    files['etc/azurevm/config.json'] = json.dumps(dict(controller_config(config), ordinal=ordinal))
    flags = extensions(config, files, 'mortise', private_ip(ordinal), run)
    service_unit(files, 'mortise', name=f'mortise-{ordinal}', extensions=flags)
    service_unit(files, 'azurevm')
    service_unit(files, 'azurevm-activate')
    files['opt/tenon/activate'] = (HERE / 'systemd/activate').read_text()
    script = service_user('mortise') + service_user('azurevm')
    script += binary(config, 'mortise') + binary(config, 'azurevm') + extract_controller(config['azurevm_sha'])
    script += link('mortise', config['mortise_sha']) + link('azurevm', config['azurevm_sha'])
    script += '''export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null
apt-get -qq install -y python3-asn1crypto python3-cryptography >/dev/null
'''
    return script


def slot_credentials(config, role, ordinal):
    slot = f'{role}-{ordinal}'
    try:
        batch = secret(config, f'{role}-{ordinal // SLOTS_PER_SECRET}')
    except cloud.AzureError as exc:
        if exc.status not in (403, 404):
            raise
        raise RuntimeError(f'{exc.controller_message()}; run tenon-azure refresh for {slot}') from exc
    try:
        return batch[slot]
    except KeyError as exc:
        raise RuntimeError(f'missing credentials for {slot}; run tenon-azure refresh') from exc


def install_service(config, role, ordinal, run):
    slot = f'{role}-{ordinal}'
    credentials = slot_credentials(config, role, ordinal)
    # An unused slot can outlive its staged client. Recovery needs a live
    # service before it can renew, so validate the credentials before install.
    client_cert(credentials['client']['crt'], f'{role}:{slot}')
    if role == 'blip':
        worker = x509.load_pem_x509_certificate(credentials['worker']['crt'].encode())
        if worker.fingerprint(hashes.SHA256()).hex() != config['hosts'][slot]['pin']:
            raise RuntimeError(f'worker identity does not match the pinned host {slot}')
    files = {}
    service_client(config, files, role, credentials['client'])
    flags = extensions(config, files, role, private_ip(slot), run)
    sha = config[role + '_sha']
    script = service_user(role) + binary(config, role) + link(role, sha)
    if role == 'mortise':
        service_unit(files, role, name=slot, extensions=flags)
    else:
        for suffix in ('key', 'crt'):
            files[f'etc/blip/worker.{suffix}'] = credentials['worker'][suffix]
        files['opt/tenon/59-blip.rules'] = config['udev']
        for name in STORAGE_SCRIPTS:
            files[f'opt/tenon/storage/{name}'] = (STORAGE / name).read_text()
        service_unit(files, role, name=slot, extensions=flags)
    script += unpack(files, run)
    if role == 'blip':
        # Use the same kernel-specific packages, persistent modules, udev and
        # per-start storage preflight as a standalone demand reader.
        script += f'BLIP_READ_MODE=demand bash {ROOT}/storage/host.sh install {slot} "$(uname -r)" >/dev/null\n'
        script += blip_assets(config)
    start(run, script, [role], f'{slot} {sha}')


def blip_assets(config):
    script = f'''export DEBIAN_FRONTEND=noninteractive
apt-get -qq install -y --no-install-recommends e2fsprogs mount tar iproute2 wireguard-tools nftables >/dev/null
install -d -m 0700 /var/lib/blip {BOOT_DIR}
'''
    assets = dict(config, **config['assets'])
    for name in ('kernel', 'initramfs', 'mortise-rootfs', 'base-rootfs', 'cloud-hypervisor', 'crane'):
        if name in ('mortise-rootfs', 'base-rootfs', 'crane') and name + '_sha' not in config['assets']:
            continue
        executable = name in ('cloud-hypervisor', 'crane')
        script += binary(assets, name, boot=not executable)
        if executable:
            script += link(name, assets[name + '_sha'])
    return script


def start(run, script, units, enrollment):
    services = ' '.join(unit + '.service' for unit in units)
    if 'azurevm' in units:
        script += 'systemctl enable azurevm-activate.service\n'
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
