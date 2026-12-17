"""Run the guest scripts in a temporary filesystem with local signers and no Azure."""

from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from azurevm import certs, guest, node


class Signer:
    def __init__(self):
        self.key = rsa.generate_private_key(65537, 2048)

    def sign(self, data):
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())


class InstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signers = {domain: Signer() for domain in ('client', 'server', 'peer')}
        cls.cas = {domain + '_ca': certs.issue(s, s.key.public_key(), domain).decode()
                   for domain, s in cls.signers.items()}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for path in ('usr/local/bin', 'etc/systemd/system', 'run'):
            (self.root / path).mkdir(parents=True)
        self.config = dict(self.cas, public_ip='192.0.2.1', groups=24, cores=1, cells=2,
                           bootstrap_ca='BOOTSTRAP\n', workload_key='PRIVATE KEY',
                           admin_id='ADMIN', client_key_id='CLIENT', peer_key_id='PEER', server_key_id='SERVER',
                           rg_id='rg', location='canadacentral', vault='vault', subnet='subnet', pool='pool',
                           image='image', ssh='ssh', storage_id='storage', replicas=3, size='Standard_D2s_v5',
                           identity_id='identity', client_id='client', azurevm_sha=node.bundle()[0],
                           controller_id='bbbb1111-2222-3333-4444-555555555555',
                           tenon_sha=sha256(b'tenon').hexdigest(), mortise_sha=sha256(b'mortise').hexdigest())
        cloud = Mock()
        cloud.signer.side_effect = lambda config, domain: self.signers[domain]
        cloud.binary_url.side_effect = lambda config, name: f'https://example.org/{name}?sig=SECRET'
        self.clients = [certs.clients(self.signers['client'], self.signers['client'].key.public_key(), n,
                                     self.config['controller_id']) for n in range(3)]
        cloud.request.side_effect = lambda _, method, url: ({'value': json.dumps(self.clients[int(url.split('?')[0][-1])])}, {})
        (self.root / 'bundle.tar').write_bytes(node.bundle()[1])
        self.enterContext(patch.object(node, 'cloud', cloud))

    def run_guest(self, script):
        self.assertLess(len(script), 40000)
        for prefix in ('/etc/', '/usr/local/bin/', '/opt/', '/run/'):
            script = script.replace(prefix, '.' + prefix)
        script = script.replace('tar -xz -C /', 'tar -xzp --no-same-owner -C .')
        stubs = r'''
id() { grep -Fxq "$2" users; }
useradd() { echo "${!#}" >> users; }
chown() { :; }
install() { if [[ $2 == -o ]]; then shift 5; command install -d "$@"; else command install "$@"; fi; }
systemctl() { echo "$*" >> services; }
apt-get() { echo "$*" >> packages; }
curl() {
    while [[ $1 != -o ]]; do shift; done
    url=$(cat)
    name=${url##*/}
    name=${name%%\?*}
    [[ $url == "url = \"https://example.org/$name?sig=SECRET\"" ]]
    if [[ $name == azurevm ]]; then cp bundle.tar "$2"; else printf %s "$name" > "$2"; fi
}
'''
        result = subprocess.run(['bash', '-e'], input=stubs + script, cwd=self.root,
                                text=True, capture_output=True, check=True)
        self.assertLess(len(result.stdout), 3500)
        self.assertNotIn('PRIVATE KEY', result.stdout)
        self.assertNotIn('SECRET', result.stdout)
        return result.stdout

    def check_cert(self, path, domain, cn, group=None):
        key = self.root / f'etc/{path}.key'
        self.assertEqual(key.stat().st_mode & 0o777, 0o640)
        public = serialization.load_pem_private_key(key.read_bytes(), None).public_key()
        cert = x509.load_pem_x509_certificate((self.root / f'etc/{path}.crt').read_bytes())
        self.assertEqual(cert.public_key().public_numbers(), public.public_numbers())
        self.assertEqual(cert.subject.rfc4514_string(), 'CN=' + cn + (',O=' + group if group else ''))
        self.signers[domain].key.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                                     padding.PKCS1v15(), hashes.SHA256())
        return cert

    def test_seed_zero_and_retry(self):
        # Include a large controller to exercise multi-command delivery.
        src = shutil.copytree(node.HERE, self.root / 'src')
        with (src / 'controller.py').open('a') as f:
            f.write('\n#' + os.urandom(24000).hex())
        units = ('tenon-node', 'tenon-coordinator', 'mortise', 'azurevm')
        self.config['infrastructure'] = [{'location': 'canadacentral', 'adminKey': 'secret'}]
        with patch.object(node, 'HERE', src):
            node.install(self.config, 0, self.run_guest)
            keys = {p: p.read_bytes() for p in self.root.glob('etc/*/*.key') if p.name != 'workload.key'}
            self.assertEqual(len(set(keys.values())), 5)
            services = (self.root / 'services').read_text()
            node.install(self.config, 0, self.run_guest)
            self.assertEqual((self.root / 'services').read_text(), services)
            for p, data in keys.items():
                self.assertEqual(p.read_bytes(), data)
        self.check_cert('tenon/coordinator', 'peer', 'tenon:coordinator:1')
        self.check_cert('mortise/client', 'client', 'mortise:mortise-0', 'mortise')
        self.check_cert('azurevm/client', 'client', 'entra:' + self.config['controller_id'])
        for name in ('mortise', 'azurevm'):
            self.assertEqual((self.root / f'etc/{name}/ca.crt').read_text(), self.cas['server_ca'])
        config = self.root / 'etc/azurevm/config.json'
        self.assertEqual(config.stat().st_mode & 0o777, 0o640)
        worker = json.loads(config.read_text())
        self.assertEqual(worker['controller_id'], self.config['controller_id'])
        for key in ('client_key_id', 'admin_id', 'bootstrap_ca', 'infrastructure'):
            self.assertNotIn(key, worker)
        # The isolated seed needs to import the controller and provision workers from its own bundle.
        bundle = self.root / 'opt/tenon/active/azurevm/azurevm'
        sha = subprocess.check_output([sys.executable, '-EB', '-c',
                                      'from azurevm import controller; print(controller.node.bundle()[0])'],
                                      cwd=bundle.parent, text=True)
        self.assertEqual(sha.strip(), self.config['azurevm_sha'])
        self.assertFalse(list((self.root / 'run').iterdir()))
        self.assertIn('python3-asn1crypto python3-cryptography', (self.root / 'packages').read_text())
        self.assertCountEqual((self.root / 'users').read_text().splitlines(), ['tenon', 'mortise', 'azurevm'])
        for unit in units:
            self.assertIn(f'is-active --quiet {unit}.service', (self.root / 'services').read_text())
        self.root = self.root / 'worker'
        (self.root / 'run').mkdir(parents=True)
        with patch.object(node, 'HERE', bundle):
            node.install(dict(worker, tenon_sha=self.config['tenon_sha']), 3, self.run_guest)
        self.check_cert('tenon/node', 'peer', 'tenon:node:@3')

    def test_other_seed(self):
        node.install(self.config, 2, self.run_guest)
        self.check_cert('tenon/coordinator', 'peer', 'tenon:coordinator:3')
        self.assertEqual((self.root / 'etc/tenon/client-ca.crt').read_text(), self.cas['client_ca'] + 'BOOTSTRAP\n')
        units = self.root / 'etc/systemd/system'
        self.check_cert('mortise/client', 'client', 'mortise:mortise-2', 'mortise')
        self.assertIn('--name mortise-2 ', (units / 'mortise.service').read_text())
        coordinator = (units / 'tenon-coordinator.service').read_text()
        self.assertEqual(coordinator.count('--node '), 3)
        self.assertIn('--node 1002=10.42.0.13:7000', coordinator)
        self.assertIn('--max-requests-inflight 400 --max-mutating-requests-inflight 200',
                      (units / 'tenon-node.service').read_text())

    def test_fleet_services_routes_and_pinned_worker(self):
        signers = {**self.signers, 'edge': Signer(), 'worker': Signer()}
        self.signers = signers
        names = ('cloud-hypervisor', 'crane', 'kernel', 'initramfs', 'mortise-rootfs', 'base-rootfs')
        assets = {k + '_sha': sha256(k.encode()).hexdigest() for k in names}
        self.config.update(extension_pool='private', assets=assets, udev='rules', blip_sha=sha256(b'blip').hexdigest())
        for d in ('edge', 'worker'):
            self.config[d + '_ca'] = certs.issue(signers[d], signers[d].key.public_key(), d).decode()

        def client(name, domain='client'):
            s = signers[domain]
            return certs.client(s, s.key.public_key(), name, domain)

        worker = client('blip:blip-0', 'worker')
        pin = x509.load_pem_x509_certificate(worker['crt'].encode()).fingerprint(hashes.SHA256()).hex()
        self.config['hosts'] = {'blip-0': {'pin': pin}}
        secrets = {'replica-0': self.clients[0], 'mortise-0': {'mortise-3': {'client': client('mortise:mortise-3')}},
                   'blip-0': {'blip-0': {'client': client('blip:blip-0'), 'worker': worker}}}
        self.enterContext(patch.object(node, 'secret', side_effect=lambda _, k: secrets[k]))

        def read(user):
            self.assertIn(f'--extensions /etc/{user}/extensions.json',
                          (self.root / f'etc/systemd/system/{"tenon-node" if user == "tenon" else user}.service').read_text())
            return json.loads((self.root / f'etc/{user}/extensions.json').read_text())

        node.install(self.config, 0, self.run_guest)
        self.assertEqual(read('tenon')['routes']['compute.tenon.io/v1alpha1/sandboxes/steer'],
                         {'verbs': ['create'], 'address': node.SEEDS[0] + ':14604'})
        self.check_cert('tenon/edge', 'edge', 'tenon')
        self.assertEqual(read('mortise')['hosts'], {'blip-0': {'pin': pin}})
        config = json.loads((self.root / 'etc/azurevm/config.json').read_text())
        config.update(blip_sha=self.config['blip_sha'], mortise_sha=self.config['mortise_sha'])
        self.assertNotIn(worker['key'], str(config))
        renew = {**node.tenon_roles(config, 0), 'azurevm/client': ('client', ['entra:' + config['controller_id']]),
                 'mortise/client': ('client', ['mortise:mortise-0'])}
        files = node.certificates(config, renew, self.run_guest)
        self.assertEqual(len(files), 8)
        self.assertEqual(files['etc/mortise/client.crt'], self.clients[0]['mortise']['crt'])
        base = self.root
        self.root = base / 'controller'
        self.root.mkdir()
        node.install_service(config, 'mortise', 3, self.run_guest)
        self.check_cert('mortise/client', 'client', 'mortise:mortise-3', 'mortise')
        service = read('mortise')
        self.assertEqual(set(service), {'listen', 'tls', 'workers', 'worker_tls', 'hosts'})
        self.assertEqual(service['workers'], node.private_ip('mortise-3') + ':14605')
        for d in ('edge', 'worker'):
            cert = self.check_cert('mortise/' + d, d, 'mortise-' + d)
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertIn(node.EXTENSION_IP, map(str, san.get_values_for_type(x509.IPAddress)))
        self.root = base / 'compute'
        self.root.mkdir()

        def run(script):
            # Check the actual bundled storage scripts without running host setup.
            self.run_guest('''bash() {
    [[ $BLIP_READ_MODE == demand && $* == "/opt/tenon/storage/host.sh install blip-0 $(uname -r)" ]]
    command bash -n "$1"
    command bash -n "$(dirname "$1")/check.sh"
    test -s "$(dirname "$1")/../59-blip.rules"
    touch storage-checked
}
''' + script.replace('/var/lib/', './var/lib/'))

        bundle = base / 'opt/tenon/active/azurevm/azurevm'
        with patch.object(node, 'STORAGE', bundle / 'storage'):
            node.install_service(config, 'blip', 0, run)
        self.check_cert('blip/client', 'client', 'blip:blip-0')
        worker = self.check_cert('blip/worker', 'worker', 'blip:blip-0')
        self.assertEqual(worker.fingerprint(hashes.SHA256()).hex(), service['hosts']['blip-0']['pin'])
        client = tomllib.loads((self.root / 'etc/blip/tenon.toml').read_text())
        self.assertTrue(client['fleet'])
        self.assertEqual(client['servers'], [ip + ':6443' for ip in node.SEEDS])
        self.assertEqual(set(read('blip')), {'tls', 'scheduler'})
        self.assertEqual(read('blip')['scheduler'], node.EXTENSION_IP + ':14605')
        self.assertTrue((self.root / 'storage-checked').exists())
        self.assertEqual((self.root / 'opt/tenon/59-blip.rules').read_text(), 'rules')
        self.assertFalse((self.root / 'etc/azurevm').exists())
        for name in ('kernel', 'initramfs'):
            self.assertEqual((self.root / node.BOOT_DIR[1:] / name).read_text(), name)
        for name in ('mortise-rootfs', 'base-rootfs'):
            tar = self.root / node.BOOT_DIR[1:] / assets[name + '_sha']
            self.assertEqual(tar.read_text(), name)
            self.assertEqual(tar.stat().st_mode & 0o777, 0o600)

    def test_worker_and_bad_download(self):
        node.install(dict(self.config, cores=8), 9, self.run_guest)
        self.check_cert('tenon/node', 'peer', 'tenon:node:@9')
        server = self.check_cert('tenon/server', 'server', 'tenon-api.tenon.svc')
        names = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(list(map(str, names.get_values_for_type(x509.IPAddress))), ['192.0.2.1', '10.42.0.20'])
        self.assertEqual((self.root / 'etc/tenon/client-ca.crt').read_text(), self.cas['client_ca'])
        units = self.root / 'etc/systemd/system'
        self.assertEqual([p.name for p in units.iterdir()], ['tenon-node.service'])
        service = (units / 'tenon-node.service').read_text()
        self.assertIn('--peer-advertise 10.42.0.20:7000', service)
        self.assertIn('--max-requests-inflight 800 --max-mutating-requests-inflight 400', service)
        binary = self.root / 'opt/tenon/active/tenon-node'
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_guest(guest.stage(dict(self.config, tenon_sha='0' * 64), 'tenon-9'))
        self.assertEqual(binary.read_text(), 'tenon')

    def test_reboot_guard_covers_all_units_until_successor_start(self):
        # Simulate a guest losing contact after its first successful stop.
        stub = '''systemctl() {
    case "$1" in
        stop) test -f drained; echo "$2" >> stopped ;;
        show) if [[ $3 == Result ]]; then echo success; else echo inactive; fi ;;
        start) test ! -f drained; echo "$*" >> started ;;
    esac
}
sync() { :; }
'''
        script = guest.drain('tenon-0', 'abc')
        self.run_guest(stub + script.split('systemctl stop azurevm')[0])
        self.assertTrue((self.root / 'drained').exists())
        for unit in guest.services('tenon-0'):
            conf = self.root / f'etc/systemd/system/{unit}.service.d/tenon-handoff.conf'
            self.assertIn('ConditionPathExists=!./opt/tenon/drained', conf.read_text())
        self.run_guest(stub + script)
        self.assertEqual((self.root / 'stopped').read_text().splitlines(),
                         ['mortise', 'mortise', 'azurevm', 'tenon-node', 'tenon-coordinator'])
        self.run_guest(stub + guest.resume('tenon-0'))
        self.assertFalse((self.root / 'drained').exists())
        self.assertCountEqual((self.root / 'started').read_text().split()[1:], guest.services('tenon-0'))

    def test_worker_renewal_keeps_keys_and_restarts_once(self):
        with patch.object(node, 'private_ip', return_value='10.42.1.55'):
            first = guest.renew(self.config, 'tenon-300', 'a', self.run_guest)
            self.run_guest(first)
            cert = self.check_cert('tenon/node', 'peer', 'tenon:node:@300')
            second = guest.renew(self.config, 'tenon-300', 'b', self.run_guest)
            self.run_guest(second)
            renewed = self.check_cert('tenon/node', 'peer', 'tenon:node:@300')
            self.assertNotEqual(cert.serial_number, renewed.serial_number)
            self.assertEqual(cert.public_key().public_numbers(), renewed.public_key().public_numbers())
            self.run_guest(second)
        self.assertEqual((self.root / 'services').read_text().splitlines(), ['restart tenon-node'] * 2)
        sha = self.config['tenon_sha']
        output = self.run_guest(f'running() {{ echo {sha}; }}\n' + guest.observe('tenon-300'))
        running, expires = guest.parse(output, 'tenon-300')
        self.assertEqual(running, {'node': sha})
        self.assertGreater(expires, 0)

    def blip_guest(self, script, on_stop=':'):
        script = script.replace('/var/lib/', './var/lib/').replace("'/proc'", "'./proc'")
        return self.run_guest('''export PATH="$PWD:$PATH"
systemctl() {
    case "$1" in
        stop) test -f drained; ''' + on_stop + ''' ;;
        show) if [[ $3 == Result ]]; then echo success; else echo inactive; fi ;;
        start) test ! -f drained; echo "$*" >> started ;;
    esac
}
sync() { :; }
''' + script)

    def blip_state(self):
        (self.root / 'proc/1').mkdir(parents=True)
        state = self.root / 'var/lib/blip'
        state.mkdir(parents=True)
        (state / 'storage.key').write_text('0' * 64)
        (state / 'slabs').mkdir()
        (state / 'vmm-locks').mkdir()
        dm = self.root / 'dmsetup'
        dm.write_text('#!/bin/sh\ncat "dm-$1"\n')
        dm.chmod(0o755)
        (self.root / 'dm-info').touch()
        return state

    def test_blip_drain_does_not_discard_local_data(self):
        state = self.blip_state()
        script = guest.drain('blip-0', 'abc', True)
        for name in ('volume-test', 'volume-test.clone.new', 'snapshot-s-shard', 'snapshot-reader.cache-data',
                     'image-unknown', 'retired-old', 'slabs/unknown-0'):
            with self.subTest(name=name):
                disk = state / name
                disk.touch()
                with self.assertRaises(subprocess.CalledProcessError):
                    self.blip_guest(script)
                self.assertFalse((self.root / 'drained').exists())
                disk.unlink()
        with (state / 'vmm-locks/vm').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(subprocess.CalledProcessError):
                self.blip_guest(script)
        exe = self.root / 'proc/1/exe'
        exe.symlink_to('/usr/bin/cloud-hypervisor-mshv')
        with self.assertRaises(subprocess.CalledProcessError):
            self.blip_guest(script)
        exe.unlink()
        (self.root / 'dm-info').write_text('blip-orphan\n')
        with self.assertRaises(subprocess.CalledProcessError):
            self.blip_guest(script)
        (self.root / 'dm-info').write_text('')
        with self.assertRaises(subprocess.CalledProcessError):
            self.blip_guest(script, 'touch var/lib/blip/snapshot-late')
        self.assertTrue((state / 'snapshot-late').exists())
        self.assertFalse((self.root / 'drained').exists())
        self.assertEqual((self.root / 'started').read_text(), 'start blip\n')
        (state / 'snapshot-late').unlink()
        self.blip_guest(script)
        self.assertTrue((self.root / 'drained').exists())

    def test_only_verified_empty_slab_can_go_to_the_blip_finalizer(self):
        state = self.blip_state()
        uid = str(uuid4())
        script = guest.empty_pool(dict(metadata=dict(uid=uid), spec=dict(devices=[dict(sizeGiB=1)])))
        slab = state / 'slabs' / (uid + '-0')
        with slab.open('wb') as f:
            f.truncate(1 << 30)
        (self.root / 'dm-info').write_text(''.join('blip-' + uid + s + '\n' for s in ('', '-all', '-data', '-meta')))
        status = self.root / 'dm-status'
        loop = self.root / 'losetup'
        loop.write_text('#!/bin/sh\necho 7:1\n')
        loop.chmod(0o755)
        (self.root / 'dm-table').write_text('0 2095104 linear 7:1 2048')
        for usage in ('1/32 - rw', '0/32 - ro', '0/32 - rw needs_check', 'Fail'):
            status.write_text('0 4096 thin-pool 0 1/16 ' + usage)
            with self.assertRaises(subprocess.CalledProcessError):
                self.blip_guest(script)
        status.write_text('0 4096 thin-pool 0 1/16 0/32 - rw')
        self.blip_guest(script)
        self.assertTrue(slab.exists())
        (self.root / 'dm-table').write_text('0 2095104 linear 7:2 2048')
        with self.assertRaises(subprocess.CalledProcessError):
            self.blip_guest(script)
        with self.assertRaises(subprocess.CalledProcessError):
            self.blip_guest(guest.drain('blip-0', 'abc', True))
        self.blip_guest(guest.drain('blip-0', 'abc'))  # retained disk handoff

    def test_late_worker_install_cannot_cross_an_activation_or_instance_change(self):
        def submit(instance, seq, op):
            self.run_guest('curl() { echo worker; }\n' + guest.fence(instance, seq, op) + 'echo ok >> writes\n')

        submit('worker', 1, 'install')
        submit('worker', 1, 'install')
        submit('worker', 2, 'activate')
        for args in [('worker', 1, 'install'), ('worker', 2, 'other'), ('prior', 3, 'install')]:
            with self.assertRaises(subprocess.CalledProcessError):
                submit(*args)
        self.assertEqual((self.root / 'opt/tenon/writes').read_text().splitlines(), ['ok'] * 3)

    def test_executor_ack_timeout_restore_and_reboot(self):
        base = self.root / 'opt/tenon'
        (base / 'active').mkdir(parents=True)
        old, new, op = '1' * 64, '2' * 64, '3' * 32
        helper = (node.HERE / 'systemd/activate').read_text().replace('/var/lib/azurevm/ack', 'ack')
        stubs = '''sleep() { :; }
systemctl() {
    if [[ $1 == restart ]]; then readlink active/azurevm >> starts; fi
}
'''
        def activate():
            (base / 'pending').write_text(f'{op} {old} {new}\n')
            self.run_guest(stubs + helper)
            self.assertFalse((base / 'pending').exists())
            return (base / 'active/azurevm').readlink().parts[-2]

        # An acknowledgement for another operation must not be accepted.
        (base / 'ack').write_text(f'{"0" * 32} {new}\n')
        self.assertEqual(activate(), old)
        self.assertTrue((base / f'failed-{op}').exists())
        # Replay a boot interrupted just after the failed marker was persisted.
        self.assertEqual(activate(), old)
        self.assertEqual((base / 'starts').read_text().count(new), 1)
        op = '4' * 32
        (base / 'ack').write_text(f'{op} {new}\n')
        self.assertEqual(activate(), new)
        self.assertFalse((base / f'failed-{op}').exists())
