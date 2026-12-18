"""Exercise ARM provisioning and interruption recovery without Azure credentials."""

from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from azurevm import cloud, node


RG = '/subscriptions/sub/resourceGroups/rg'
COMPUTE = RG + '/providers/Microsoft.Compute/'
NETWORK = RG + '/providers/Microsoft.Network/'
CONFIG = dict(dns='/zones/cluster.internal', rg_id=RG, location='canadacentral', vault='cluster', ssh='ssh-ed25519 public',
              replicas=3, identity_id='identity', storage_gib=40,
              image='Canonical:ubuntu-24_04-lts:server:latest', subnet=NETWORK + 'virtualNetworks/v/subnets/s',
              pool=NETWORK + 'loadBalancers/lb/backendAddressPools/nodes')
TAGS = {'tenon-deploy': 'cluster', 'tenon-uid': 'node-uid'}
VM = COMPUTE + 'virtualMachines/tenon-0'
NIC = NETWORK + 'networkInterfaces/tenon-0-nic'
DISK = COMPUTE + 'disks/tenon-0-osdisk'


class InstallerTest(unittest.TestCase):
    def test_seed_recovery_and_live_executors_use_target_units(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        units = directory / 'systemd'
        units.mkdir()
        (directory / 'active').mkdir()
        config = dict(azurevm_sha='1' * 64, mortise_sha='2' * 64)
        target = directory / 'releases' / config['azurevm_sha'] / 'controller/azurevm/systemd'
        target.mkdir(parents=True)
        (target / 'mortise.service.in').write_text('successor {name}{extensions}')
        (target / 'azurevm.service.in').write_text('new executor')
        self.enterContext(patch.object(node, 'ROOT', str(directory)))
        self.enterContext(patch.object(node, 'service_client'))
        self.enterContext(patch.object(node, 'binary', return_value=''))
        for local, member, settings in [('tenon-0', 'mortise-1000', {'genesis': True}),
                                        ('mortise-1', 'mortise-1', {}),
                                        ('mortise-2', 'mortise-2', {'executor_sha': '0' * 64}),
                                        ('mortise-3', 'mortise-3', {'executor_sha': config['azurevm_sha']})]:
            with self.subTest(local=local):
                files = {}
                script = node.replica(config | settings, local, member, files, 'instance')
                self.assertFalse(any(name.startswith('etc/systemd/') for name in files))
                script = script.replace('/etc/systemd/system', str(units))
                subprocess.run(['bash', '-e'], input='apt-get() { :; }\n' + script, text=True, check=True)
                self.assertEqual((units / 'mortise.service').read_text(), 'successor ' + member)
                self.assertEqual((units / 'azurevm.service').read_text(), 'new executor')

    def test_role_inputs_are_the_files_shipped_in_the_self_hashed_bundle(self):
        sha, data = node.bundle()
        self.assertEqual(sha, sha256(data).hexdigest())
        roles = ('tenon', 'mortise', 'blip')
        expected = {role: node.install_digest(role) for role in roles}
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with tarfile.open(fileobj=BytesIO(data)) as bundle:
            bundle.extractall(directory, filter='data')
        root = directory / 'azurevm'
        storage = root / 'storage'
        self.enterContext(patch.multiple(node, HERE=root, STORAGE=storage, UDEV=storage / '59-blip.rules'))
        self.assertEqual(node.bundle(), (sha, data))
        for role, files in {
            'tenon': ('systemd/tenon-node.service.in', 'systemd/tenon-coordinator.service.in'),
            'mortise': ('systemd/mortise.service.in', 'systemd/azurevm.service.in'),
            'blip': ('systemd/blip.service.in', 'storage/host.sh', 'storage/check.sh', 'storage/59-blip.rules'),
        }.items():
            for name in files:
                with self.subTest(name=name):
                    path = root / name
                    original = path.read_bytes()
                    path.write_bytes(original + b'\n# changed\n')
                    self.assertNotEqual(node.bundle()[0], sha)
                    self.assertEqual([r for r in roles if node.install_digest(r) != expected[r]], [role])
                    path.write_bytes(original)
        (root / 'controller.py').write_text('# executor only')
        self.assertNotEqual(node.bundle()[0], sha)
        self.assertEqual({r: node.install_digest(r) for r in roles}, expected)


class ProvisionTest(unittest.TestCase):
    def setUp(self):
        self.resources = {}
        self.writes = []
        self.enterContext(patch.object(cloud, 'arm', self.arm))
        self.enterContext(patch('time.sleep'))
        self.enterContext(patch('time.monotonic', side_effect=range(0, 10000, 5)))
        self.grant = self.enterContext(patch.object(cloud, 'grant_controller'))
        self.run_command = self.enterContext(patch.object(cloud, 'run_command'))
        self.install = self.enterContext(patch.object(node, 'install'))

    def arm(self, method, rid, version, body=None):
        if method == 'GET':
            resource = self.resources.get(rid)
            result = deepcopy(resource)
            if resource and resource['properties']['provisioningState'] in ('Creating', 'Updating'):
                resource['properties']['provisioningState'] = 'Succeeded'
            return result

        self.writes.append((method, rid))
        if method == 'PATCH':
            self.resources[rid].update(deepcopy(body))
            self.resources[rid]['properties']['provisioningState'] = 'Updating'
            return
        self.assertEqual(method, 'PUT')
        resource = self.resources[rid] = deepcopy(body)
        props = resource['properties']
        props['provisioningState'] = 'Creating'
        if '/virtualMachines/' in rid:
            nic = props['networkProfile']['networkInterfaces'][0]['id']
            self.assertEqual(self.resources[nic]['properties']['provisioningState'], 'Succeeded')
            props['vmId'] = 'azure-id'
            resource['identity']['principalId'] = 'principal'
            os_disk = props['storageProfile']['osDisk']
            disk = COMPUTE + 'disks/' + os_disk['name']
            os_disk['managedDisk']['id'] = disk.upper()
            self.resources[disk] = {'managedBy': rid.upper(), 'properties': {'provisioningState': 'Succeeded'}}

    def ensure(self, ordinal=0):
        return node.ensure_node(dict(CONFIG, genesis=ordinal == 0), ordinal, 'Standard_D2s_v5', 'node-uid')

    def test_bootstrap_and_repeat(self):
        def install(config, ordinal, run, instance):
            self.assertEqual(ordinal, 0)
            self.grant.assert_not_called()
            self.assertNotIn('tenon-installed', self.resources[VM]['tags'])
            self.assertEqual(run('get csr'), 'csr\n')

        self.install.side_effect = install
        self.run_command.return_value = 'csr\n'
        self.assertEqual(self.ensure(), 'azure-id')
        self.assertEqual(self.ensure(), 'azure-id')
        self.assertEqual(self.writes, [('PUT', NIC), ('PUT', VM), ('PATCH', DISK), ('PATCH', VM)])
        self.run_command.assert_called_once_with(VM, 'get csr')
        self.install.assert_called_once()
        self.assertEqual(self.resources[DISK]['tags'], TAGS)
        self.assertEqual(self.resources[NIC]['tags'], TAGS)
        self.assertEqual(self.resources[VM]['tags'], {**TAGS, 'tenon-installed': 'azure-id'})
        vm = self.resources[VM]
        self.assertEqual(vm['zones'], ['1'])
        self.assertTrue(node.has_identity(CONFIG, vm))
        props = vm['properties']
        self.assertEqual(props['hardwareProfile']['vmSize'], 'Standard_D2s_v5')
        storage = props['storageProfile']
        self.assertEqual(storage['imageReference'], dict(publisher='Canonical', offer='ubuntu-24_04-lts',
                                                         sku='server', version='latest'))
        self.assertEqual(storage['osDisk']['managedDisk']['storageAccountType'], 'Premium_LRS')
        self.assertEqual(storage['osDisk']['diskSizeGB'], 256)
        self.assertEqual(storage['osDisk']['caching'], 'ReadOnly')
        node.check_detach(vm)
        linux = props['osProfile']['linuxConfiguration']
        self.assertTrue(linux['disablePasswordAuthentication'])
        self.assertEqual(linux['ssh']['publicKeys'][0]['keyData'], CONFIG['ssh'])

    def test_controller_and_pool_repair(self):
        self.ensure(95)
        vm = COMPUTE + 'virtualMachines/tenon-95'
        nic = NETWORK + 'networkInterfaces/tenon-95-nic'
        self.assertEqual(self.resources[vm]['zones'], ['3'])
        self.grant.assert_not_called()
        ip = self.resources[nic]['properties']['ipConfigurations'][0]['properties']
        self.assertEqual(ip['privateIPAddress'], '10.42.0.106')
        self.assertEqual(ip['privateIPAllocationMethod'], 'Static')
        self.assertEqual(ip['subnet'], {'id': CONFIG['subnet']})
        del ip['loadBalancerBackendAddressPools']
        self.writes.clear()
        self.ensure(95)
        self.assertEqual(self.writes, [('PUT', nic)])
        ip = self.resources[nic]['properties']['ipConfigurations'][0]['properties']
        self.assertEqual(ip['loadBalancerBackendAddressPools'], [{'id': CONFIG['pool']}])
        self.install.assert_called_once()

    def test_non_tenon_pools_keep_service_and_network_boundaries(self):
        cfg = dict(CONFIG, egress_pool='out', extension_pool='private', zone='2', storage_gib=48,
                   capacity=1)
        with patch.object(node, 'install_service') as service:
            for slot in ('tenon-0', 'tenon-300', 'mortise-3', 'blip-0'):
                node.ensure_node(cfg, slot, 'Standard_D8s_v5', slot)
            self.assertEqual([(c.args[1], c.args[2]) for c in service.call_args_list], [('mortise', 3), ('blip', 0)])
        self.assertEqual(self.install.call_count, 2)
        for slot, pools in [('tenon-0', [cfg['pool'], 'out']), ('tenon-300', [cfg['pool'], 'out']),
                            ('mortise-3', ['out', 'private']), ('blip-0', ['out'])]:
            tags, vm, _, nic = node.resources(cfg, slot, slot)
            props = self.resources[nic]['properties']['ipConfigurations'][0]['properties']
            self.assertEqual(props['privateIPAddress'], node.private_ip(slot))
            self.assertCountEqual(props['loadBalancerBackendAddressPools'], [{'id': p} for p in pools])
            if slot in ('tenon-300', 'mortise-3'):
                self.writes.clear()
                for _ in range(2):
                    node.ensure_nic(cfg, nic, tags, slot, withdrawing=True)
                self.assertEqual(self.writes, [('PUT', nic)])
                props = self.resources[nic]['properties']['ipConfigurations'][0]['properties']
                self.assertEqual(props['loadBalancerBackendAddressPools'], [{'id': 'out'}])
            self.assertEqual(node.has_identity(cfg, self.resources[vm]), slot == 'mortise-3')
            self.assertEqual(self.resources[vm]['zones'], ['2'])
            disk = self.resources[vm]['properties']['storageProfile']['osDisk']
            if slot == 'mortise-3':
                self.assertEqual(disk['managedDisk']['storageAccountType'], 'StandardSSD_LRS')
                self.assertNotIn('diskSizeGB', disk)
                self.assertEqual(disk['caching'], 'ReadWrite')
            else:
                self.assertEqual(disk['managedDisk']['storageAccountType'], 'Premium_LRS')
                self.assertEqual(disk['diskSizeGB'], 256)
                self.assertEqual(disk['caching'], 'ReadOnly')
        self.assertEqual(len({node.private_ip(f'{r}-{i}') for r in ('tenon', 'mortise', 'blip')
                              for i in range(1000)}), 3000)
        self.writes.clear()
        with self.assertRaisesRegex(RuntimeError, 'not enrolled'):
            node.ensure_node(cfg, 'blip-1', 'Standard_D8s_v5', 'x')
        self.assertFalse(self.writes)

    def test_pool_size_is_independent_of_os_disk_tier(self):
        for n, (size, pool, sku, capacity) in enumerate([
                ('Standard_D48s_v5', 128, 'Premium_LRS', 256),
                ('Standard_D48s_v5', 4063, 'Premium_LRS', 4095),
                ('Standard_D48_v5', 128, 'StandardSSD_LRS', 160)]):
            slot = f'blip-{n}'
            cfg = dict(CONFIG, storage_gib=pool, capacity=3)
            with patch.object(node, 'install_service') as install:
                node.ensure_node(cfg, slot, size, slot)
                self.assertEqual(install.call_args.args[0]['storage_gib'], pool)
            vm = self.resources[COMPUTE + 'virtualMachines/' + slot]
            disk = vm['properties']['storageProfile']['osDisk']
            self.assertEqual(disk['managedDisk']['storageAccountType'], sku)
            self.assertEqual(disk['diskSizeGB'], capacity)
            node.check_detach(vm)

    def test_interrupted_install(self):
        self.install.side_effect = [RuntimeError('install failed'), None]
        with self.assertRaisesRegex(RuntimeError, 'install failed'):
            self.ensure()
        self.assertEqual(self.resources[VM]['tags'], TAGS)
        self.resources[VM]['properties']['provisioningState'] = 'Updating'
        self.resources[VM]['tags']['extra'] = 'keep'
        self.writes.clear()
        self.assertEqual(self.ensure(), 'azure-id')
        self.assertEqual(self.writes, [('PATCH', VM)])
        self.assertEqual(self.resources[VM]['tags']['extra'], 'keep')
        self.assertEqual(self.install.call_count, 2)

    def test_interrupted_disk_tag(self):
        self.ensure()
        del self.resources[VM]['tags']['tenon-installed']
        del self.resources[DISK]['tags']
        self.resources[DISK]['managedBy'] = 'another-vm'
        self.writes.clear()
        with self.assertRaises(RuntimeError):
            self.ensure()
        self.assertFalse(self.writes)
        self.resources[DISK]['managedBy'] = VM
        self.ensure()
        self.assertEqual(self.writes, [('PATCH', DISK), ('PATCH', VM)])

    def test_replaced_during_install(self):
        def replace(config, ordinal, run, instance):
            self.resources[VM]['properties']['vmId'] = 'replacement'

        self.install.side_effect = replace
        with self.assertRaisesRegex(RuntimeError, 'replaced'):
            self.ensure()
        self.assertNotIn('tenon-installed', self.resources[VM]['tags'])

    def test_ownership_conflicts(self):
        self.ensure()
        self.writes.clear()
        for rid in (VM, NIC, DISK):
            for tags in ({}, {**TAGS, 'tenon-deploy': 'other'}, {**TAGS, 'tenon-uid': 'other'}):
                with self.subTest(rid=rid, tags=tags), patch.dict(self.resources[rid], tags=tags):
                    with self.assertRaisesRegex(RuntimeError, 'refusing'):
                        self.ensure()
        del self.resources[VM]
        with self.assertRaisesRegex(RuntimeError, 'refusing'):
            self.ensure()
        self.assertFalse(self.writes)
        self.install.assert_called_once()

    def test_terminal_state(self):
        self.resources[NIC] = {'tags': TAGS, 'properties': {'provisioningState': 'Failed'}}
        with self.assertRaisesRegex(RuntimeError, 'Failed'):
            self.ensure()
        self.assertFalse(self.writes)
        self.install.assert_not_called()
