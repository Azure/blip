"""Fresh deployment contracts, with local issuers and no cloud or cluster."""

import datetime as dt
from hashlib import sha256
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes

import admin
import fleet
from azurevm import cloud, node


loader = SourceFileLoader('cli', str(Path(__file__).resolve().parents[1] / 'tenon-azure'))
cli = module_from_spec(spec_from_loader('cli', loader))
loader.exec_module(cli)


class FleetTest(unittest.TestCase):
    def test_resume_selected_first_release_without_rebuilding_or_republishing(self):
        live = {'metadata': {'uid': 'plane'}, 'spec': {'release': 'first'},
                'status': {'currentRelease': 'bootstrap', 'currentUID': 'boot', 'targetUID': 'one'}}
        replies = [live, {'metadata': {'uid': 'boot'}}, {'metadata': {'uid': 'one'}, 'spec': {'from': 'bootstrap'}},
                   dict(live, status={'phase': 'Ready', 'currentRelease': 'first', 'currentUID': 'one'})]
        with patch.object(cli.fabric, 'kubectl', side_effect=map(json.dumps, replies)) as run:
            cli.rollout([], Mock(vault='demo', dry_run=False, timeout=1))
        self.assertEqual([call.args[1] for call in run.call_args_list], ['get'] * 4)

    def test_release_waits_for_exact_version_and_reuses_immutable_release(self):
        args = Mock(vault='demo-kv', dry_run=False, timeout=60)
        live = {'metadata': {'uid': 'plane', 'resourceVersion': '1'}, 'spec': {'release': 'previous'},
                'status': {'currentRelease': 'previous', 'currentUID': 'old', 'phase': 'Ready'}}
        releases = {'previous': {'metadata': {'uid': 'old'}, 'spec': {'controllers': json.loads(cli.release({}, 'previous'))['spec']['controllers']}}}
        patches = []

        def kubectl(k, verb, kind=None, name=None, *flags, objects=None):
            if verb == 'get':
                if kind == 'azurecontrolplane':
                    return json.dumps(live)
                return json.dumps(releases.get(name))
            if verb == 'create':
                item, = objects
                self.assertEqual(item['spec']['from'], 'previous')
                ref = item['metadata']['name']
                self.assertNotIn(ref, releases)
                item['metadata']['uid'] = 'new'
                releases[ref] = item
                # A status write during publication must not invalidate a fresh precondition.
                live['metadata']['resourceVersion'] = '2'
            else:
                self.assertEqual(verb, 'patch')
                change = json.loads(flags[flags.index('-p') + 1])
                self.assertEqual(change['metadata']['resourceVersion'], '2')
                patches.append(change)
                live['spec'].update(change['spec'])

        def complete(_):
            # Old phase still says Ready immediately after patching the desired release.
            self.assertIn(live['spec']['release'], releases)
            live['status'].update(currentRelease=live['spec']['release'], currentUID='new')

        def upload(config, skip, assets, env, *flags, dry_run):
            self.assertEqual(flags, ('--auth-mode', 'login', '--account-name', 'demokv'))
            self.assertNotIn('AZURE_STORAGE_KEY', env)
            config.update({k + '_sha': 'a' * 64 for k in ('tenon', 'mortise', 'blip', 'azurevm')})

        with patch.dict(cli.os.environ, AZURE_STORAGE_KEY='unused'), patch.object(cli.fabric, 'kubectl', kubectl), \
                patch.object(cli, 'upload_artifacts', upload), patch.object(cli.time, 'sleep', side_effect=complete) as sleep:
            cli.rollout([], args)
            cli.rollout([], args)
            sleep.assert_called_once()
            self.assertEqual(len(patches), 1)
            self.assertEqual(len(releases), 2)

    def test_rollout_does_not_override_a_concurrent_selection(self):
        current = {'metadata': {'uid': 'plane'}, 'spec': {'release': 'previous'},
                   'status': {'currentRelease': 'previous', 'currentUID': 'old', 'phase': 'Ready'}}
        old = {'metadata': {'uid': 'old'}, 'spec': {'controllers': json.loads(cli.release({}, 'previous'))['spec']['controllers']}}
        other = dict(current, spec={'release': 'other'})
        def upload(config, *args, **kwargs):
            config.update({k + '_sha': 'a' * 64 for k in ('tenon', 'mortise', 'blip', 'azurevm')})
        answers = [json.dumps(current), json.dumps(old), '', 'created', json.dumps(other)]
        with patch.object(cli.fabric, 'kubectl', side_effect=answers) as run, patch.object(cli, 'upload_artifacts', upload):
            with self.assertRaisesRegex(RuntimeError, 'control plane changed'):
                cli.rollout([], Mock(vault='demo', dry_run=False))
            self.assertNotIn('patch', [c.args[1] for c in run.call_args_list])

    def test_release_rejects_wider_custom_role(self):
        group = '/subscriptions/sub/resourceGroups/rg'
        existing = dict(roleType='CustomRole', roleName='writer', assignableScopes=[group],
                        permissions=[dict(actions=[], dataActions=['write', 'delete'])])
        with patch.object(cli, 'az', return_value=[existing]):
            with self.assertRaisesRegex(ValueError, 'unexpected permissions'):
                cli.release_role('writer', group, ['write'])

    def test_deploy_uses_config_and_reconnects_without_building_or_writing(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        tenant = 'fbfacfea-8ea1-466d-b438-0a8bc30fdac4'
        sub = '82585e4c-afaf-47a5-a0b1-ea305c626209'
        path = temp / '.deploy.env'
        example = (cli.REPO / '.deploy.env.example').read_text()
        path.write_text(example.replace('replace-with-tenant-uuid', tenant).replace('replace-with-subscription-uuid', sub))
        self.enterContext(patch.object(cli, 'REPO', temp))
        self.enterContext(patch.object(sys, 'argv', ['tenon-azure', 'bootstrap']))
        self.enterContext(patch.object(cloud, 'CLI', None))
        self.enterContext(patch.object(cli.os, 'umask'))
        account = self.enterContext(patch.object(cli.subprocess, 'check_output', return_value=json.dumps({'id': sub, 'tenantId': tenant})))
        vault = self.enterContext(patch.object(cloud, 'get_resource', return_value={'location': 'canadacentral'}))
        self.enterContext(patch.object(cli, 'vault_request', return_value={'value': 'configured'}))
        kube = self.enterContext(patch.object(admin, 'kubeconfig', return_value='admin.conf'))
        build = self.enterContext(patch.object(cli.subprocess, 'run'))
        up = self.enterContext(patch.object(cli, 'up'))
        cli.main()
        self.assertEqual(account.call_args.args[0][-2:], ['--subscription', sub])
        self.assertEqual(vault.call_args.args[0], f'/subscriptions/{sub}/resourceGroups/rg-blip-stable-canadacentral/providers/Microsoft.KeyVault/vaults/replace-with-unique-name')
        kube.assert_called_once_with('replace-with-unique-name')
        build.assert_not_called()
        up.assert_not_called()
        vault.return_value = {'location': 'westus'}
        with self.assertRaisesRegex(ValueError, 'different region'):
            cli.main()
        up.assert_not_called()

    def test_deploy_builds_once_and_preserves_pending_artifacts(self):
        args = self.parse('--blip-replicas', '3', '--guest-kernel', 'kernel', '--base-image', 'joinery:base')
        args.pending = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'pending'
        with patch.object(cloud, 'get_resource', return_value=None), patch.object(cli.subprocess, 'run') as build, \
                patch.object(cli, 'up') as up:
            cli.deploy(args, {})
            build.assert_called_once_with(['make', '-C', cli.HERE, 'build-control'], check=True, stdout=sys.stderr)
            args.pending.touch()
            build.reset_mock()
            cli.deploy(args, {})
            build.assert_not_called()
            self.assertEqual(up.call_count, 2)

    def parse(self, *args):
        flags = ['--location', 'eastus', '--vault', 'demo', '-g', 'rg', '--allowed-cidr', '192.0.2.23/32', *args]
        with patch.object(sys, 'argv', ['tenon-azure', 'bootstrap']), patch.object(cli, 'deployment_args', return_value=flags), \
                patch.object(cli, 'deploy') as up, patch.object(cli.os, 'umask'), \
                patch.object(cloud, 'CLI', None), patch.object(cli.subprocess, 'check_output', return_value='{"id":"s"}'):
            cli.main()
            return up.call_args.args[0]

    def test_target_file_rejects_wrong_tenant_before_bootstrap(self):
        tenant = 'fbfacfea-8ea1-466d-b438-0a8bc30fdac4'
        args = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'target.args'
        args.write_text(f'CREATE_GROUP=true\nSUBSCRIPTION={tenant}\nEXPECTED_TENANT={tenant}\n'
                        'RESOURCE_GROUP=rg\nVAULT=demo\nLOCATION=eastus\nALLOWED_CIDR=192.0.2.23/32\n')
        with patch.object(sys, 'argv', ['tenon-azure', 'bootstrap', '--config', str(args)]), \
                patch.object(cli.subprocess, 'check_output', return_value=b'{"id":"sub","tenantId":"other"}'), \
                patch.object(cli, 'up') as up:
            with self.assertRaisesRegex(ValueError, 'expected Azure tenant'):
                cli.main()
            up.assert_not_called()

    def test_create_group_only_resumes_owned_group(self):
        config = dict(rg_id='/subscriptions/sub/resourceGroups/rg', location='eastus', vault='demo')
        group = dict(id=config['rg_id'], location='eastus', tags={'tenon-deploy': 'demo'})
        with patch.object(cli, 'az', side_effect=[False, group]) as az:
            cli.ensure_group(config, 'rg')
            az.assert_called_with('group', 'create', '--name', 'rg', '--location', 'eastus', '--tags', 'tenon-deploy=demo')
        for change in [{}, {'tags': None}, {'location': 'westus'}, {'id': '/other'}]:
            with patch.object(cli, 'az', side_effect=[True, group | change]) as az:
                if change:
                    with self.assertRaisesRegex(ValueError, 'resource group'):
                        cli.ensure_group(config, 'rg')
                else:
                    cli.ensure_group(config, 'rg')
                az.assert_called_with('group', 'show', '--name', 'rg')

    def test_group_deletion_checks_ownership_and_unfiltered_inventory(self):
        args = Mock(resource_group='rg', rg_id='/subscriptions/sub/resourceGroups/rg', vault='demo')
        group = dict(id=args.rg_id, tags={'tenon-deploy': 'demo'})
        for info, items in [(group | {'tags': {}}, []), (group | {'id': '/other'}, []),
                            (group, [{'name': 'unrelated'}]), (group, None)]:
            with patch.object(cli, 'az', side_effect=[info, items]) as az:
                with self.assertRaisesRegex(ValueError, 'refusing to delete'):
                    cli.delete_empty_group(args)
                self.assertFalse(any('delete' in call.args for call in az.call_args_list))
        with patch.object(cli, 'az', side_effect=[group, [], None]) as az:
            cli.delete_empty_group(args)
            az.assert_called_with('group', 'delete', '--name', 'rg', '--yes')

    def test_minimal_and_full_rollout(self):
        for flags, capacity in [([], 0), (['--tenon-replicas', '5', '--mortise-replicas', '4',
                '--blip-replicas', '3', '--blip-capacity', '5', '--guest-kernel', 'k'], 6)]:
            args = self.parse(*flags)
            config = dict(args.fleet, size=args.node_size, osDisk=node.LOCAL,
                          **{k + '_sha': k * 4 for k in ('tenon', 'mortise', 'azurevm')})
            written = []
            cli.rollout_api(config, written.append)
            self.assertIn('name: azure-capacity', written[2])
            release, plane = map(json.loads, written[4:])
            self.assertNotIn('blip', release['spec'])
            self.assertEqual(plane['spec']['release'], 'bootstrap')
            self.assertEqual(plane['spec']['blipCapacity'], capacity)
            release['metadata']['uid'] = 'genesis'
            db = {}
            def create(k, verb, objects):
                obj, = objects
                name = obj['metadata']['name']
                self.assertNotIn(name, db)
                obj['metadata']['uid'] = name + '-uid'
                db[name] = obj
            with patch.object(cli.fabric, 'kubectl', create):
                for _ in range(2):
                    cli.first_pools([], lambda _, name: db.get(name), config, release)
            self.assertEqual(len(db), len(config['pools']) + 3)
            self.assertEqual(db['tenon-0']['spec']['poolUID'], db['tenon']['metadata']['uid'])
            self.assertEqual(db['mortise']['spec']['replicas'], args.mortise_replicas)

    def test_autoscaling_bootstrap_and_bounds(self):
        args = self.parse('--tenon-min-replicas', '3', '--tenon-max-replicas', '6',
                          '--mortise-min-replicas', '3', '--mortise-max-replicas', '7', '--mortise-observe-only',
                          '--blip-replicas', '3', '--blip-capacity', '5', '--guest-kernel', 'k',
                          '--blip-min-replicas', '3', '--blip-max-replicas', '5', '--blip-target-utilization', '.55')
        pools = args.fleet['pools']
        self.assertEqual(pools['mortise']['replicas'], 3)
        self.assertTrue(pools['mortise']['autoscaling']['observeOnly'])
        self.assertEqual(pools['mortise']['autoscaling']['maxReplicas'], 7)
        self.assertEqual(pools['blip']['autoscaling']['targetUtilization'], 0.55)
        self.assertEqual(pools['tenon']['autoscaling']['targetUtilization'], 0.70)
        for flags in ['--tenon-min-replicas 2 --tenon-max-replicas 5', '--tenon-observe-only',
                      '--mortise-min-replicas 0 --mortise-max-replicas 62', '--mortise-max-replicas 3',
                      '--tenon-min-replicas 3 --tenon-max-replicas 4 --tenon-target-utilization nan',
                      '--blip-replicas 3 --guest-kernel k --blip-min-replicas 3 --blip-max-replicas 4',
                      '--blip-replicas 3 --guest-kernel k --blip-min-replicas 1 --blip-max-replicas 3']:
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                self.parse(*flags.split())

    def test_invalid_inputs(self):
        for flags in [['--tenon-replicas', '2'], ['--blip-replicas', '1'], ['--mortise-replicas', '1001'],
                      ['--base-image', 'demo:v1'], ['--blip-replicas', '1', '--guest-kernel', 'k', '--base-image', '/tmp/x'],
                      ['--blip-replicas', '2', '--guest-kernel', 'k', '--mortise-image', 'x.io/a:b',
                       '--mortise-cidr', '10.42.0.0/16']]:
            with self.assertRaises(ValueError):
                self.parse(*flags)

    def test_private_images_resume_after_partial_export(self):
        args = self.parse('--blip-replicas', '3', '--guest-kernel', __file__, '--guest-initramfs', __file__,
                          '--cloud-hypervisor', __file__, '--base-image', 'demo:v1')
        with patch.object(fleet.shutil, 'which', return_value=None):
            self.assertNotIn('crane', fleet.assets(args))
        pending = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'pending'
        target = dict(args.fleet, vault='demo', assets={'kernel_sha': 'a' * 64})
        trust = dict(server_ca='server', client_ca='client')
        pending.write_text(json.dumps(dict(target=target, trust=trust, bootstrap=['crt', 'key'])))
        stored, removed, uploads = {}, [], {}

        def vault(_, path, body=None):
            if body:
                stored[path] = body
            return stored.get(path)

        def run(cmd, *, stdout, **kwargs):
            if cmd[0] == fleet.REPO / 'mortise/deploy/build.sh':
                self.assertEqual(cmd[2].read_text(), 'server')
            elif cmd[:2] == ['docker', 'export']:
                if cmd[2] == 'broken':
                    raise RuntimeError('interrupted')
                stdout.write(cmd[2].encode())
                stdout.flush()
            else:
                self.assertEqual(cmd[:3], ['docker', 'rm', '-v'])
                removed.append(cmd[3])

        def upload(name, tar):
            uploads[name] = tar.read_bytes()
            return sha256(uploads[name]).hexdigest()

        def resume():
            config = dict(target, assets=target['assets'].copy())
            self.assertEqual(cli.trust(config, pending), ['crt', 'key'])
            cli.guest_images(config, None, upload)
            return config

        self.enterContext(patch.object(cli, 'vault_request', vault))
        self.enterContext(patch.object(fleet.subprocess, 'run', run))
        create = self.enterContext(patch.object(fleet.subprocess, 'check_output', side_effect=['runtime', 'broken', 'base']))
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            resume()
        self.assertEqual(set(stored), {'secrets/tenon-execution'})
        config = resume()
        self.assertEqual(resume(), config)
        self.assertEqual(removed, ['runtime', 'broken', 'base'])
        self.assertEqual([c.args[0][-1] for c in create.call_args_list], ['tenon-mortise:demo', 'demo:v1', 'demo:v1'])
        self.assertEqual(uploads, {'mortise-rootfs': b'runtime', 'base-rootfs': b'base'})
        for name, data in uploads.items():
            self.assertEqual(config['assets'][name + '_sha'], sha256(data).hexdigest())
        self.assertEqual(config['execution_image'], 'local/mortise@sha256:' + sha256(b'runtime').hexdigest())
        self.assertEqual(stored['secrets/tenon-base']['value'], 'local/base@sha256:' + sha256(b'base').hexdigest())

    def test_install_before_pool_launch(self):
        with self.assertRaisesRegex(ValueError, 'three active'):
            self.parse('--blip-replicas', '2', '--blip-capacity', '3', '--guest-kernel', 'k')
        args = self.parse('--blip-replicas', '3', '--blip-capacity', '3', '--guest-kernel', 'k',
                          '--mortise-image', 'r.example/mortise:test', '--scheduler-shards', '4',
                          '--parked-per-host', '2', '--guest-memory-mib', '2048')
        config = dict(args.fleet, cells=args.cells, controller_id='executor',
                      assets={'kernel_sha': 'a' * 64, 'initramfs_sha': 'b' * 64},
                      execution_image='r.example/mortise@sha256:' + 'c' * 64)
        calls = []

        def setup(cmd, **kwargs):
            self.assertEqual(cmd[3:5], ['--kubeconfig', 'admin'])
            self.assertTrue(kwargs['check'])
            self.assertIs(kwargs['stdout'], sys.stderr)
            calls.append(cmd[5:])
            if cmd[5] == 'install':
                pool = json.loads(Path(cmd[7]).read_text())
                self.assertEqual(pool['resources']['memoryMiB'], 2048)
                self.assertEqual(pool['parkedPerHost'], 2)
                self.assertEqual(pool['boot']['kernel'], {'url': f'file://{node.BOOT_DIR}/kernel', 'sha256': 'a' * 64})

        hosts = [{'metadata': {'name': f'blip-{n}'}, 'spec': {'host': {'uid': str(n)}, 'generation': 'current'}}
                 for n in range(4)]
        def registration(k, resource, key):
            self.assertEqual(resource, 'tenontenants')
            name = key.removeprefix('blip-host-')
            uid = name.split('-')[1]
            return dict(metadata=dict(name=key, uid=uid, labels={'blip.tenon.io/infrastructure': 'true'}, annotations={
                'blip.tenon.io/fabric': 'default/host/' + name, 'blip.tenon.io/uid': uid, 'blip.tenon.io/ring': 'zone',
                'blip.tenon.io/address': '10.255.0.11', 'blip.tenon.io/endpoint': node.private_ip(name) + ':51820'}),
                spec=dict(cell=1))

        replies = ['current', '{"items":[]}', json.dumps({'items': hosts}), 'configured']
        with patch.object(admin, '_kubectl', side_effect=replies) as kubectl, patch.object(fleet.subprocess, 'run', setup), \
                patch.object(fleet.time, 'sleep') as sleep, patch.object(fleet.fabric, 'get', side_effect=registration), \
                patch.object(fleet.fabric, 'grant_azure_drain') as grant:
            fleet.install(config, 'admin')
        self.assertEqual([c.args for c in grant.call_args_list], [
            (['kubectl', '--kubeconfig', 'admin'], f'blip-{n}', str(n), 'azurevm:executor') for n in range(4)])
        sleep.assert_called_once()
        controller = json.loads(kubectl.call_args.kwargs['stdin'])
        self.assertEqual(controller['kind'], 'Controller')
        self.assertTrue(controller['spec']['fleet'])
        self.assertEqual(controller['spec']['settings']['hosts'], {f'blip-{n}': str(n) for n in range(4)})
        self.assertEqual({w['name']: w['resource'] for w in controller['spec']['watches']},
                         {'hosts': 'bliphosts', 'leases': 'keepalives', 'slots': 'azurevms', 'pools': 'diskpools',
                          'guests': 'virtualmachinepools'})
        self.assertEqual([c[0] for c in calls], ['install', 'add-host', 'add-host', 'add-host', 'add-host', 'enable'])
        self.assertEqual([c[c.index('--cell') + 1] for c in calls[1:-1]], ['1', '2', '1', '2'])
        for n, cmd in enumerate(calls[1:-1]):
            self.assertEqual(cmd[3], node.private_ip(f'blip-{n}'))
            self.assertEqual(cmd[-2:], ['--storage', '40'])
        self.assertEqual(calls[-1], ['enable', 'mortise-system', '--isolated', '--cell', '0', '--cidr',
                                     '10.70.0.0/16', '--snapshot', 'runtime', '--image', config['execution_image']])

    def test_controller_can_install_workers_without_reading_secrets(self):
        config = dict(rg_id='rg', vault_id='vault', dns='zone', worker_ca='worker', identity_id='identity',
                      defer_grants=False)
        with patch.object(cloud, 'grant') as grant:
            cloud.grant_controller(config, 'id')
        scopes = {call.args[1] for call in grant.call_args_list}
        self.assertIn('vault/keys/tenon-worker', scopes)
        self.assertNotIn('vault/keys/tenon-client', scopes)
        self.assertFalse(any('/secrets/' in scope for scope in scopes))
