"""Release publication against named in-memory objects and a write-only blob sink."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import tenon_azure as cli
from azurevm import node


class PublicationTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(cli.os.environ, CARGO_TARGET_DIR=str(root), AZURE_STORAGE_KEY='ignored'))
        self.bin = root / 'release'
        self.bin.mkdir()
        for name in ('tenon', 'mortise', 'blip'):
            (self.bin / name).write_bytes(name.encode())
        self.config = {name + '_sha': sha256(name.encode()).hexdigest() for name in ('tenon', 'mortise')}
        self.config['azurevm_sha'] = node.bundle()[0]
        self.args = SimpleNamespace(vault='demo-kv', rg_id='/subscriptions/sub/resourceGroups/demo', dry_run=False,
                                     timeout=1, refresh_mshv_kernel=False)
        self.plane = {'metadata': {'uid': 'plane', 'resourceVersion': '8'},
                      'spec': {'release': 'old', 'blipCapacity': 0},
                      'status': {'currentRelease': 'old', 'currentUID': 'old-uid', 'phase': 'Ready'}}
        self.releases = {}
        self.controllers = {'azure-blip-health': cli.fleet.health_controller({'blip-0': 'fixed'})}
        self.uploaded = []
        self.writes = []
        self.kube = self.enterContext(patch.object(cli.fabric, 'kubectl', side_effect=self.kubectl))
        self.enterContext(patch.object(cli, 'az', side_effect=self.az))
        self.enterContext(patch.object(cli, 'log'))
        self.build = self.enterContext(patch.object(cli.subprocess, 'run'))
        self.secret = self.enterContext(patch.object(node, 'secret', side_effect=AssertionError('admin secret read')))
        self.vault = self.enterContext(patch.object(cli, 'vault_request', side_effect=AssertionError('vault write')))
        self.install = self.enterContext(patch.object(cli.fleet, 'install'))
        self.k = ['kubectl', '--kubeconfig', 'operator', '--request-timeout=30s']
        self.delegated = cli.fabric.delegated(self.k, 'https://platform:6443')
        self.apply = Mock()
        self.pools = self.enterContext(patch.object(cli, 'first_pools'))
        self.current()

    def workloads(self):
        for name, spec in cli.fleet.workload_controllers(2).items():
            for watch in spec['watches']:
                watch.setdefault('scope', 'shard')
            meta = dict(name=name, uid='uid-' + name, resourceVersion='17')
            self.controllers[name] = dict(kind='Controller', metadata=meta, spec=spec)
        self.controllers['mortise-replicas']['spec']['settings'].update(origin='tenant-uid', image='runtime',
                                                                        maxReplicas=7)

    def current(self, name='old', *, blip=False):
        self.plane['spec'].update(release=name, blipCapacity=4 if blip else 0)
        self.plane['status'].update(currentRelease=name, currentUID=name + '-uid')
        if blip:
            self.config.update(blip_sha=sha256(b'blip').hexdigest(), assets=dict(kernel_sha='1' * 64,
                               initramfs_sha='2' * 64, **{'cloud-hypervisor_sha': '3' * 64, 'mortise-rootfs_sha': '4' * 64}))
        digests = {k.removesuffix('_sha'): v for k, v in self.config.items() if k.endswith('_sha')}
        release = cli.resource('ComponentRelease', name, **cli.release_spec(digests, self.config.get('assets')))
        release['metadata']['uid'] = name + '-uid'
        self.releases[name] = release
        return release['spec']

    def az(self, *cmd, env):
        self.assertEqual(cmd[-4:], ('--auth-mode', 'login', '--account-name', 'demokv'))
        self.assertFalse(any(k.startswith('AZURE_STORAGE_') for k in env))
        self.verify_blob(cmd)

    def verify_blob(self, cmd):
        self.assertEqual(cmd[:3], ('storage', 'blob', 'upload'))
        data = Path(cmd[cmd.index('--file') + 1]).read_bytes()
        name, sha = cmd[cmd.index('-n') + 1].rsplit('-', 1)
        self.assertEqual(sha, sha256(data).hexdigest())
        self.uploaded.append(name)

    def kubectl(self, k, verb, *args, objects=None):
        self.assertEqual(k, self.k)
        if verb == 'apply':
            return self.apply(k, *args, objects=objects)
        dry = '--dry-run=server' in args
        if verb == 'get':
            kind, name = args[:2]
            if kind.startswith('Controller/'):
                return json.dumps({'items': [self.controllers[key.split('/')[1]] for key in args
                                             if key.startswith('Controller/')]})
            if kind == 'azurecontrolplane':
                self.assertEqual(name, 'default')
                return json.dumps(self.plane)
            if kind == 'controller':
                return json.dumps(self.controllers[name]) if name in self.controllers else ''
            self.assertEqual(kind, 'componentrelease')
            return json.dumps(self.releases[name]) if name in self.releases else ''
        self.writes.append((verb, dry))
        if verb == 'create':
            obj, = objects
            if not dry:
                name = obj['metadata']['name']
                self.assertNotIn(name, self.releases)
                obj['metadata']['uid'] = name + '-uid'
                self.releases[name] = obj
            return json.dumps(obj)
        elif verb == 'replace':
            for item in objects:
                name = item['metadata']['name']
                old = self.controllers[name]
                self.assertNotEqual(item['spec']['script'], old['spec']['script'])
                self.assertEqual(dict(item, spec=dict(item['spec'], script=old['spec']['script'])), old)
                if not dry:
                    self.controllers[name] = item
        else:
            self.assertEqual((verb, *args[:2]), ('patch', 'azurecontrolplane', 'default'))
            change = json.loads(args[args.index('-p') + 1])
            self.assertEqual(change['metadata']['resourceVersion'], self.plane['metadata']['resourceVersion'])
            if not dry:
                name = change['spec']['release']
                self.plane['spec']['release'] = name
                self.plane['status'].update(currentRelease=name, currentUID=self.releases[name]['metadata']['uid'])

    def publish(self):
        cli.rollout(self.k, self.delegated, self.args)
        return self.releases[self.plane['spec']['release']]['spec']

    def test_control_only_ignores_legacy_blip_binary_and_skips_identical_blobs(self):
        self.releases['old']['spec']['blip'] = '0' * 64
        (self.bin / 'blip').unlink()
        self.publish()
        self.assertEqual(self.build.call_args.args[0][-1], 'build-control')
        self.assertEqual((self.uploaded, self.writes), ([], []))
        (self.bin / 'tenon').write_bytes(b'tenon upgrade')
        spec = self.publish()
        self.assertNotIn('blip', spec)
        self.assertEqual(spec['from'], 'old')
        self.assertEqual(self.uploaded, ['tenon'])
        self.assertEqual(self.writes, [('create', False), ('patch', False)])
        self.apply.assert_not_called()
        self.pools.assert_not_called()

    def test_ordinary_blip_release_keeps_guest_pins_and_no_admin_writes(self):
        old = self.current(blip=True)
        (self.bin / 'blip').write_bytes(b'new blip')
        spec = self.publish()
        self.assertEqual(self.build.call_args.args[0][-1], 'build')
        self.assertEqual(spec['assets'], old['assets'])
        self.assertEqual(self.publish(), spec)
        self.assertEqual(self.uploaded, ['blip'])
        self.assertEqual(self.writes, [('create', False), ('patch', False)])
        self.install.assert_not_called()
        self.apply.assert_not_called()
        self.pools.assert_not_called()

    def test_mshv_refresh_only_changes_the_host_kernel_pin(self):
        self.args.refresh_mshv_kernel = True
        old = self.current(blip=True)
        with self.assertRaisesRegex(ValueError, 'existing MSHV'):
            self.publish()
        old['assets'].update({'mshv-kernel_sha': '1'*64, 'pdata_tools_sha': '2'*64})
        pins = old['assets'].copy()
        kernel = self.bin / 'kernel.tgz'
        kernel.write_bytes(b'new host kernel')
        self.enterContext(patch.object(cli, 'mshv_kernel', return_value=kernel))
        self.args.dry_run = True
        self.publish()
        self.assertFalse(self.uploaded)
        self.args.dry_run = False
        spec = self.publish()
        self.assertEqual(spec['assets'], pins | {'mshv-kernel_sha': cli.file_digest(kernel)})
        self.assertEqual(self.uploaded, ['mshv-kernel'])
        self.assertEqual(old['assets'], pins)

    def test_upgrade_67dba3f_preserves_guest_and_executable_pins_and_updates_workloads_once(self):
        self.workloads()
        changed = {'blip-scheduler', 'blip-scheduler-1', 'vm-pools', 'mortise-replicas', 'blip-agent-control',
                   'snapshot-gc', 'blip-fabric-stripes'}
        for name in changed:
            self.controllers[name]['spec']['script'] = 'previous'
        old = self.current(blip=True)
        pins = dict(self.config['assets'], crane_sha='5' * 64, **{'base-rootfs_sha': '6' * 64})
        # Actual executor, controller and unit hashes from the pre-workspace publisher.
        old.update(azurevm='d230c192de72224fdac4e2ccf5ff3497238205a27dfcd0fb869bb1e609856bd8',
                   controllers='95017b90988b69fa1917a6eea4d7cf81987fa14ab14b4516e746c4a22e4f4f8a',
                   assets=dict(pins, workerIdentity='uri',
                               unit_sha='2cc17c5a2bfe2fee0c9e7fccf90c2f8c331eb8118ec3879aa87435efbbb247b3'))
        before = deepcopy((self.plane, self.releases, self.controllers))
        self.args.dry_run = True
        self.publish()
        self.assertEqual((self.plane, self.releases, self.controllers), before)
        self.assertEqual(self.writes, [('create', True), ('patch', True)])
        self.assertFalse(self.uploaded)
        self.apply.assert_not_called()
        self.args.dry_run = False
        self.writes.clear()
        spec = self.publish()
        self.assertEqual(spec['from'], 'old')
        for binary in ('tenon', 'mortise', 'blip'):
            self.assertEqual(spec[binary], old[binary])
        self.assertEqual(spec['assets'], dict(pins, workerIdentity='uri', tenonInstall=node.install_digest('tenon'),
                                              blipInstall=node.install_digest('blip')))
        self.assertEqual(spec['azurevm'], node.bundle()[0])
        self.assertEqual(self.releases['old'], before[1]['old'])
        self.assertEqual({n for n in self.controllers if self.controllers[n] != before[2][n]}, changed)
        self.assertEqual(self.publish(), spec)
        self.assertEqual(self.uploaded, ['azurevm'])
        self.assertEqual(self.writes, [('create', False), ('replace', False), ('patch', False)])
        self.install.assert_not_called()
        self.pools.assert_not_called()

    def test_only_workload_script_changed_requires_admin_but_no_reenrollment(self):
        old = self.current(blip=True)
        self.workloads()
        templates = cli.fleet.workload_controllers

        def changed(shards=1):
            result = templates(shards)
            result['vm-pools']['script'] += '\n-- upgrade\n'
            return result

        with patch.object(cli.fleet, 'workload_controllers', changed):
            spec = self.publish()
        self.assertNotEqual(spec['controllers'], old['controllers'])
        self.assertEqual(spec['assets'], old['assets'])
        self.assertTrue(self.controllers['vm-pools']['spec']['script'].endswith('-- upgrade\n'))
        self.assertFalse(self.uploaded)
        self.assertEqual(self.writes, [('create', False), ('replace', False), ('patch', False)])
        self.install.assert_not_called()

    def test_missing_or_invalid_guest_pins_stop_publication_before_build(self):
        old = self.current(blip=True)
        del old['assets']['kernel_sha']
        with self.assertRaisesRegex(RuntimeError, 'missing current Blip'):
            self.publish()
        old['assets']['kernel_sha'] = 'unverified'
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.publish()
        self.build.assert_not_called()
        self.assertEqual((self.uploaded, self.writes), ([], []))

    def test_only_install_inputs_changed_reuses_binaries_and_guest_blobs(self):
        old = self.current(blip=True)
        old['assets']['blipInstall'] = '0' * 64
        old['azurevm'] = '1' * 64
        spec = self.publish()
        self.assertEqual(spec['assets']['tenonInstall'], node.install_digest('tenon'))
        self.assertEqual(spec['assets']['blipInstall'], node.install_digest('blip'))
        self.assertEqual(self.uploaded, ['azurevm'])
        self.assertEqual(self.writes, [('create', False), ('patch', False)])
        self.apply.assert_not_called()

    def test_retry_after_controller_failure_reuses_release_and_host_bindings(self):
        self.current(blip=True)['controllers'] = '0' * 64
        self.workloads()
        self.controllers['vm-pools']['spec']['script'] = 'previous'
        (self.bin / 'mortise').write_bytes(b'mortise upgrade')
        self.apply.side_effect = RuntimeError('failed applying controller')
        with patch.object(cli.fleet, 'install_health') as health:
            with self.assertRaisesRegex(RuntimeError, 'failed applying'):
                self.publish()
            self.assertEqual(self.writes, [('create', False), ('replace', False)])
            self.apply.side_effect = None
            self.apply.reset_mock()
            self.publish()
            health.assert_called_with(self.k, {'blip-0': 'fixed'})
        self.assertEqual({Path(c.args[-1]).name for c in self.apply.call_args_list}, set(cli.CONTROLLERS))
        self.assertEqual(self.uploaded, ['mortise'])
        self.assertEqual(self.writes, [('create', False), ('replace', False), ('patch', False)])
        self.install.assert_not_called()
        self.pools.assert_not_called()

    def test_conflict_detected_before_any_blob_or_platform_write(self):
        (self.bin / 'tenon').write_bytes(b'different')
        self.plane['spec']['release'] = 'other'
        with self.assertRaisesRegex(RuntimeError, 'already selected'):
            self.publish()
        self.assertEqual((self.uploaded, self.writes), ([], []))

    def test_workspace_rebuild_cannot_overwrite_blob_under_planned_sha(self):
        binary = self.bin / 'tenon'
        binary.write_bytes(b'first build')

        def race(k, verb, *args, **kwargs):
            if verb == 'get' and args[0] == 'componentrelease' and args[1] != 'old':
                binary.write_bytes(b'concurrent build')
            return self.kubectl(k, verb, *args, **kwargs)

        self.kube.side_effect = race
        with self.assertRaisesRegex(RuntimeError, 'tenon changed'):
            self.publish()
        self.assertEqual((self.uploaded, self.writes), ([], []))

    def test_guest_build_cannot_publish_install_inputs_from_a_different_bundle(self):
        self.guest_setup()
        rules = self.bin / '59-blip.rules'
        rules.write_bytes(node.UDEV.read_bytes())
        self.enterContext(patch.object(node, 'UDEV', rules))

        def build(cmd, **kwargs):
            if cmd[-1] == 'guest-assets':
                rules.write_text('concurrent change')

        self.build.side_effect = build
        self.args.dry_run = True
        with self.assertRaisesRegex(RuntimeError, 'installer inputs changed'):
            self.publish()
        self.assertEqual((self.uploaded, self.writes), ([], []))

    def test_concurrent_selection_before_admin_updates_leaves_controllers_alone(self):
        self.releases['old']['spec']['controllers'] = '0' * 64

        def race(k, verb, *args, **kwargs):
            result = self.kubectl(k, verb, *args, **kwargs)
            if verb == 'create':
                self.plane['spec']['release'] = 'other'
            return result

        self.kube.side_effect = race
        with self.assertRaisesRegex(RuntimeError, 'control plane changed'):
            self.publish()
        self.assertEqual(self.writes, [('create', False)])
        self.apply.assert_not_called()

    def test_replaced_release_never_counts_as_ready(self):
        (self.bin / 'mortise').write_bytes(b'new build')

        def race(k, verb, *args, **kwargs):
            result = self.kubectl(k, verb, *args, **kwargs)
            if verb == 'patch':
                self.plane['status']['currentUID'] = 'replacement'
            return result

        self.kube.side_effect = race
        with self.assertRaisesRegex(RuntimeError, 'replaced during rollout'):
            self.publish()

    def test_replaced_candidate_is_not_selected_even_with_identical_spec(self):
        (self.bin / 'mortise').write_bytes(b'new build')

        def race(k, verb, *args, **kwargs):
            result = self.kubectl(k, verb, *args, **kwargs)
            if verb == 'create':
                name = json.loads(result)['metadata']['name']
                self.releases[name]['metadata']['uid'] = 'replacement'
            return result

        self.kube.side_effect = race
        with self.assertRaisesRegex(RuntimeError, 'missing or replaced release'):
            self.publish()
        self.assertEqual(self.writes, [('create', False)])

    def test_selection_uses_fresh_version_and_waits_for_exact_release(self):
        (self.bin / 'tenon').write_bytes(b'upgrade')
        ready = self.plane['status'].copy()

        def delay(k, verb, *args, **kwargs):
            result = self.kubectl(k, verb, *args, **kwargs)
            if verb == 'create':
                self.plane['metadata']['resourceVersion'] = '9'
            if verb == 'patch':
                # The old Ready status can outlive the patch selecting a new release.
                self.plane['status'] = ready.copy()
            return result

        def complete(_):
            name = self.plane['spec']['release']
            self.plane['status'].update(currentRelease=name, currentUID=self.releases[name]['metadata']['uid'])

        self.kube.side_effect = delay
        with patch.object(cli.time, 'sleep', side_effect=complete) as sleep:
            self.assertEqual(self.publish(), self.publish())
            sleep.assert_called_once_with(5)
        self.assertEqual(self.uploaded, ['tenon'])
        self.assertEqual(self.writes, [('create', False), ('patch', False)])

    def test_selection_changed_during_install_blocks_patch(self):
        self.current('bootstrap')
        self.secret.side_effect = None
        self.secret.return_value = dict(vault=self.args.vault, rg_id=self.args.rg_id)
        self.pools.side_effect = lambda *args: self.plane['spec'].update(release='other')
        with self.assertRaisesRegex(RuntimeError, 'control plane changed'):
            self.publish()
        self.assertEqual(self.writes, [('create', False)])

    def test_first_control_only_release_always_hands_off_even_with_identical_bits(self):
        self.current('bootstrap')
        self.secret.side_effect = None
        self.secret.return_value = dict(vault=self.args.vault, rg_id=self.args.rg_id)
        spec = self.publish()
        self.assertEqual(spec['from'], 'bootstrap')
        self.assertNotIn('blip', spec)
        self.assertFalse(self.uploaded)
        self.pools.assert_called_once()
        self.install.assert_not_called()
        self.publish()
        self.secret.assert_called_once()
        self.pools.assert_called_once()

    def guest_setup(self):
        self.current('bootstrap')
        self.plane['spec']['blipCapacity'] = 4
        self.secret.side_effect = None
        self.secret.return_value = dict(self.config, vault=self.args.vault, rg_id=self.args.rg_id, capacity=4,
                                        pools={'blip': {'replicas': 3}}, guest={'tag': None})
        assets = {'kernel': self.bin / 'tenon', 'initramfs': self.bin / 'blip', 'cloud-hypervisor': self.bin / 'mortise'}
        self.enterContext(patch.object(cli.fleet, 'assets', return_value=assets))

    def test_first_dry_run_uses_only_server_dry_writes(self):
        self.guest_setup()
        self.args.dry_run = True
        self.secret.return_value['assets'] = {'kernel_sha': '0' * 64}
        before = deepcopy((self.plane, self.releases, self.secret.return_value))
        with patch.object(cli, 'guest_images') as images:
            self.publish()
            images.assert_not_called()
        self.assertEqual((self.plane, self.releases, self.secret.return_value), before)
        self.assertEqual(self.writes, [('create', True), ('patch', True)])
        self.assertFalse(self.uploaded)
        self.install.assert_not_called()
        self.apply.assert_not_called()
        self.pools.assert_not_called()

    def test_guest_checkpoint_survives_failed_export_and_failed_fabric_install(self):
        self.guest_setup()
        saved = {}

        def vault(config, key, body=None):
            if body:
                saved[key] = body
            return saved.get(key)

        self.vault.side_effect = vault
        image = 'local/mortise@sha256:' + 'a' * 64
        with patch.object(cli.fleet, 'image', side_effect=[RuntimeError('interrupted'), image]) as export:
            with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                self.publish()
            self.secret.return_value = json.loads(saved['secrets/tenon-config']['value'])
            self.assertNotIn('blip_sha', self.secret.return_value)
            self.assertEqual(self.writes, [])
            self.install.side_effect = RuntimeError('fabric not ready')
            with self.assertRaisesRegex(RuntimeError, 'fabric not ready'):
                self.publish()
            self.secret.return_value = json.loads(saved['secrets/tenon-config']['value'])
            self.install.side_effect = None
            spec = self.publish()
            self.assertEqual(export.call_count, 2)
        self.assertEqual(spec['assets']['mortise-rootfs_sha'], 'a' * 64)
        self.assertEqual(self.uploaded, ['kernel', 'initramfs', 'cloud-hypervisor', 'blip'])
        self.assertEqual(self.writes, [('create', False), ('patch', False)])
        self.pools.assert_called_once()

    def test_bootstrap_resume_validates_checkpoint_before_upload(self):
        pending = self.bin / 'pending'
        config = dict(rg_id=self.args.rg_id, vault=self.args.vault)
        target = dict(self.config, storage_id=config['rg_id'] + '/providers/Microsoft.Storage/storageAccounts/demokv')

        def bootstrap(*cmd, env):
            self.assertEqual(env['AZURE_STORAGE_ACCOUNT'], 'demokv')
            self.assertEqual(env['AZURE_STORAGE_AUTH_MODE'], 'key')
            self.assertEqual(env['AZURE_STORAGE_KEY'], 'temporary')
            if cmd[:3] == ('storage', 'container', 'create'):
                self.assertEqual(cmd, ('storage', 'container', 'create', '-n', 'binaries'))
            else:
                self.verify_blob(cmd)

        with patch.object(cli, 'ensure_resource'), patch.object(cli.cloud, 'storage_key', return_value='temporary') as key, \
                patch.object(cli, 'az', side_effect=bootstrap) as az:
            pins = cli.artifacts(config, pending)
            self.assertEqual(pins, target)
            self.assertEqual(self.uploaded, ['tenon', 'mortise', 'azurevm'])
            pending.write_text(json.dumps({'target': pins}))
            key.reset_mock()
            az.reset_mock()
            self.assertEqual(cli.artifacts(config, pending), target)
            (self.bin / 'tenon').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'artifacts differ'):
                cli.artifacts(config, pending)
            key.assert_not_called()
            az.assert_not_called()

    def test_bootstrap_resume_checks_immutable_controller_pin(self):
        pending = self.bin / 'pending'
        saved = dict(target=self.config, trust={'server_ca': 'ca'}, bootstrap=['cert', 'key'],
                     controllers=cli.controller_digest(False))
        pending.write_text(json.dumps(saved))
        self.assertEqual(cli.trust(self.config.copy(), pending), saved['bootstrap'])
        with patch.object(cli, 'controller_digest', return_value='0' * 64):
            with self.assertRaisesRegex(ValueError, 'bootstrap settings differ'):
                cli.trust(self.config.copy(), pending)

    def test_bootstrap_lost_final_vault_response_removes_only_matching_checkpoint(self):
        self.args.location = 'eastus'
        self.args.pending = self.bin / 'pending'
        target = dict(vault=self.args.vault, rg_id=self.args.rg_id, public_ip='192.0.2.1')
        trust = dict(server_ca='server', client_ca='client', client_key_id='key')
        self.args.pending.write_text(json.dumps(dict(target=target, trust=trust, bootstrap=['cert', 'private'])))
        self.enterContext(patch.object(cli.cloud, 'get_resource', return_value={'location': self.args.location}))
        self.enterContext(patch.object(cli.admin, 'kubeconfig', return_value='admin'))
        self.enterContext(patch('builtins.print'))
        self.vault.side_effect = None
        for ca in ('different', 'server'):
            connection = dict(trust, server_ca=ca, public_ip=target['public_ip'])
            self.vault.return_value = {'value': json.dumps(connection)}
            cli.deploy(self.args, {})
            self.assertEqual(self.args.pending.exists(), ca == 'different')
        self.build.assert_not_called()
        self.assertFalse(self.uploaded)


class SettingsTest(unittest.TestCase):
    def test_literal_settings_types_and_defaults(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'config'
        admin = str(uuid4())
        path.write_text(f'EXPECTED_TENANT={uuid4()}\nSUBSCRIPTION={uuid4()}\nADMIN={admin}, {uuid4()}\n'
                        'RESOURCE_GROUP=demo\nVAULT=demo-kv\nLOCATION=eastus\nCREATE_GROUP=false\n'
                        'ALLOWED_CIDR=192.0.2.0/24, 198.51.100.1/32\nBLIP_REPLICAS=3\nMON_NAME=ignored\n'
                        'TENON_MIN_REPLICAS=3\nTENON_MAX_REPLICAS=5\nTENON_OBSERVE_ONLY=true\n'
                        'GUEST_CMDLINE=--flag=$HOME # not a comment\n')
        settings = cli.deployment_args(path)
        args = cli.bootstrap_settings(settings)
        self.assertEqual(args.admin[0], admin)
        self.assertFalse(args.create_group)
        self.assertEqual(args.allowed_cidr, ['192.0.2.0/24', '198.51.100.1/32'])
        self.assertEqual(args.cells, 3)
        self.assertTrue(args.fleet['pools']['tenon']['autoscaling']['observeOnly'])
        self.assertEqual(args.fleet['guest']['cmdline'], '--flag=$HOME # not a comment')
        for key, value in [('create_group', 'TRUE'), ('foo', 'bar'), ('allowed_cidr', '192.0.2.42/24'), ('cells', '25')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                cli.bootstrap_settings(settings | {key: value})
