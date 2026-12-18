"""Fresh deployment contracts, with local issuers and no cloud or cluster."""

from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import admin
import fleet
import tenon_azure as cli
from azurevm import cloud, node
from blip.deploy import fabric, sandboxes


class FleetTest(unittest.TestCase):
    def test_update_scripts_preserves_incarnations_and_validates_all_partitions_before_writing(self):
        live = {}
        for name, spec in fleet.workload_controllers(3).items():
            for watch in spec['watches']:
                watch.setdefault('scope', 'shard')
            meta = dict(name=name, uid='uid-' + name, resourceVersion='13')
            live['Controller', name] = dict(metadata=meta, spec=spec)
        first = live['Controller', 'blip-scheduler']
        last = live['Controller', 'blip-scheduler-2']['spec']
        manager = live['Controller', 'mortise-replicas']['spec']
        manager['settings'].update(origin='pin', maxReplicas=9)
        first['spec']['settings']['workers'] = 8
        manager['script'] = first['spec']['script'] = last['script'] = 'previous'
        self.enterContext(patch.object(fabric, 'get', return_value=first))
        self.enterContext(patch.object(fabric, 'named', return_value=live))
        replace = self.enterContext(patch.object(fabric, 'kubectl'))
        last['settings']['shard'] = 1
        with self.assertRaisesRegex(ValueError, 'changed partition'):
            fleet.update_workload_scripts([])
        replace.assert_not_called()
        last['settings']['shard'] = 2
        fleet.update_workload_scripts([])
        self.assertEqual(replace.call_args.args, ([], 'replace'))
        changes = {o['metadata']['name']: o for o in replace.call_args.kwargs['objects']}
        self.assertEqual(set(changes), {'blip-scheduler', 'blip-scheduler-2', 'mortise-replicas'})
        for name, new in changes.items():
            previous = live['Controller', name]
            self.assertEqual(new['metadata'], previous['metadata'])
            self.assertNotEqual(new['spec']['script'], 'previous')
            self.assertEqual(dict(new['spec'], script='previous'), previous['spec'])
            live['Controller', name] = new
        replace.reset_mock()
        fleet.update_workload_scripts([])
        replace.assert_not_called()

    def test_resume_selected_first_release_without_rebuilding_or_republishing(self):
        live = {'metadata': {'uid': 'plane'}, 'spec': {'release': 'first'},
                'status': {'currentRelease': 'bootstrap', 'currentUID': 'boot', 'targetUID': 'one'}}
        replies = [live, {'metadata': {'uid': 'boot'}}, {'metadata': {'uid': 'one'}, 'spec': {'from': 'bootstrap'}},
                   dict(live, status={'phase': 'Ready', 'currentRelease': 'first', 'currentUID': 'one'})]
        with patch.object(cli.fabric, 'kubectl', side_effect=map(json.dumps, replies)) as run:
            cli.rollout([], None, Mock(vault='demo', dry_run=False, timeout=1))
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
            cli.rollout([], None, args)
            cli.rollout([], None, args)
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
                cli.rollout([], None, Mock(vault='demo', dry_run=False))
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
        path = temp / 'test.conf'
        example = (cli.REPO / '.deploy.env.example').read_text()
        path.write_text(example.replace('replace-with-tenant-uuid', tenant).replace('replace-with-subscription-uuid', sub))
        self.enterContext(patch.object(cli, 'REPO', temp))
        self.enterContext(patch.object(sys, 'argv', ['tenon-azure', 'bootstrap', '--config', str(path)]))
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
        args = self.parse(blip_replicas=3, base_image='joinery:base')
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

    def test_bootstrap_sizes_local_disks_before_provisioning(self):
        settings = dict(blip_replicas=3, blip_size='Standard_D4ds_v6')
        with self.assertRaisesRegex(ValueError, '189 GiB'):
            self.parse(**settings, blip_storage=189)
        args = self.parse(**settings, blip_storage=188)
        with patch.object(admin, 'caller_oid', return_value='operator'), patch.object(cli, 'vault', return_value=True) as vault:
            with self.assertRaisesRegex(ValueError, 'already bootstrapped'):
                cli.up(args, {})
        self.assertEqual(vault.call_args.args[0]['storage_gib'], 188)

    def parse(self, **settings):
        config = dict(location='eastus', vault='demo', resource_group='rg', allowed_cidr='192.0.2.23/32',
                      subscription='sub', expected_tenant='tenant')
        args = cli.bootstrap_settings(config | {k: str(v) for k, v in settings.items()})
        args.rg_id = '/subscriptions/sub/resourceGroups/rg'
        return args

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
        full = dict(tenon_replicas=5, mortise_replicas=4, blip_replicas=3, blip_capacity=5)
        for settings, capacity in [({}, 0), (full, 6)]:
            args = self.parse(**settings)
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
            self.assertEqual(db['mortise']['spec']['replicas'], settings.get('mortise_replicas', 3))

    def test_autoscaling_bootstrap_and_bounds(self):
        args = self.parse(tenon_min_replicas=3, tenon_max_replicas=6,
                          mortise_min_replicas=3, mortise_max_replicas=7, mortise_observe_only='true',
                          blip_replicas=3, blip_capacity=5, blip_min_replicas=3, blip_max_replicas=5,
                          blip_target_utilization='.55')
        pools = args.fleet['pools']
        self.assertEqual(pools['mortise']['replicas'], 3)
        self.assertTrue(pools['mortise']['autoscaling']['observeOnly'])
        self.assertEqual(pools['mortise']['autoscaling']['maxReplicas'], 7)
        self.assertEqual(pools['blip']['autoscaling']['targetUtilization'], 0.55)
        self.assertEqual(pools['tenon']['autoscaling']['targetUtilization'], 0.70)
        for settings in [dict(tenon_min_replicas=2, tenon_max_replicas=5), dict(tenon_observe_only='true'),
                         dict(mortise_min_replicas=0, mortise_max_replicas=62), dict(mortise_max_replicas=3),
                         dict(tenon_min_replicas=3, tenon_max_replicas=4, tenon_target_utilization='nan'),
                         dict(blip_replicas=3, blip_min_replicas=3, blip_max_replicas=4),
                         dict(blip_replicas=3, blip_min_replicas=1, blip_max_replicas=3)]:
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                self.parse(**settings)

    def test_invalid_inputs(self):
        for settings in [dict(tenon_replicas=2), dict(blip_replicas=1), dict(mortise_replicas=1001),
                         dict(base_image='demo:v1'), dict(blip_replicas=3, base_image='/tmp/x'),
                         dict(blip_replicas=3, mortise_image='x.io/a:b', mortise_cidr='10.42.0.0/16')]:
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                self.parse(**settings)

    def test_build_uses_staged_guest_assets_and_workspace_mortise_binary(self):
        args = self.parse(blip_replicas=3)
        local = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (local / 'kernel').mkdir()
        for name in ('kernel/vmlinuz', 'guest.cpio', 'cloud-hypervisor'):
            (local / name).write_bytes(b'artifact')
        with patch.object(fleet.shutil, 'which', return_value=None):
            paths = fleet.assets(local, None)
            self.assertEqual(paths, {'kernel': local / 'kernel/vmlinuz', 'initramfs': local / 'guest.cpio',
                                     'cloud-hypervisor': local / 'cloud-hypervisor'})
            with self.assertRaisesRegex(ValueError, 'crane'):
                fleet.assets(local, 'registry/image:tag')
        (local / 'guest.cpio').unlink()
        with self.assertRaisesRegex(ValueError, 'initramfs'):
            fleet.assets(local, None)
        with patch.dict(fleet.os.environ, CARGO_TARGET_DIR=''), patch.object(fleet.subprocess, 'run') as build, \
                patch.object(fleet, 'rootfs'):
            fleet.image(dict(args.fleet, vault='demo', server_ca='ca'), None, Mock())
            self.assertEqual(build.call_args.kwargs['env']['MORTISE_BIN'], str(fleet.REPO / 'target/release/mortise'))

    def test_private_images_resume_after_partial_export(self):
        args = self.parse(blip_replicas=3, base_image='demo:v1')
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
                self.assertEqual(kwargs['env']['MORTISE_BIN'], str(fleet.REPO / 'output/release/mortise'))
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
        self.enterContext(patch.dict(fleet.os.environ, CARGO_TARGET_DIR='output'))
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

    def test_drain_grant_batches_read_back_and_retry_partial_writes(self):
        binding = dict(metadata={}, roleRef={'name': 'azurevm-controller'}, subjects=[dict(kind='User', name='azurevm:executor')])
        live = {}
        interrupt = False

        def kubectl(k, verb, *args, objects=None):
            if verb == 'get':
                if args[:2] == ('tenonrolebindings', 'azurevm-controller'):
                    return json.dumps(binding)
                return json.dumps({'items': [live[key] for key in args if key in live]})
            self.assertEqual(verb, 'create')
            self.assertLessEqual(len(objects), 100)
            for obj in objects:
                key = obj['kind'] + '/' + obj['metadata']['name']
                self.assertNotIn(key, live)
                live[key] = obj
                if interrupt and len(live) == 101:
                    raise RuntimeError('interrupted')

        run = self.enterContext(patch.object(fabric, 'kubectl', side_effect=kubectl))
        for count, batches in [(1, 1), (100, 2), (1000, 20)]:
            with self.subTest(count=count):
                hosts = {f'blip-{n}': f'uid-{n}' for n in range(count)}
                live.clear()
                run.reset_mock()
                fleet.grant_drain([], hosts)
                self.assertEqual(len(live), 2 * count)
                # Controller check + inventory per batch, create + readback for missing grants.
                self.assertEqual(run.call_count, 4 * batches)
                for name, uid in hosts.items():
                    role = live['TenonRole/azure-drain-' + name]
                    self.assertEqual([r['resourceNames'] for r in role['rules'] if 'use' in r['verbs']], [[uid]])
                run.reset_mock()
                fleet.grant_drain([], hosts)
                self.assertEqual(run.call_count, 2 * batches)
                with self.assertRaisesRegex(ValueError, 'refusing to change'):
                    fleet.grant_drain([], {name: 'replacement'})
        live.clear()
        interrupt = True
        hosts = {f'blip-{n}': f'uid-{n}' for n in range(100)}
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            fleet.grant_drain([], hosts)
        self.assertEqual(len(live), 101)
        run.reset_mock()
        fleet.grant_drain([], hosts)
        self.assertEqual(len(live), 200)
        self.assertEqual(run.call_count, 6)

    def test_drain_grants_stop_on_controller_change(self):
        hosts = {f'blip-{n}': f'uid-{n}' for n in range(100)}
        binding = dict(roleRef={'name': 'azurevm-controller'}, subjects=[dict(kind='User', name='azurevm:executor')])
        with patch.object(fabric, 'get', side_effect=[binding, dict(binding, subjects=[])]), patch.object(fabric, 'ensure') as ensure:
            with self.assertRaisesRegex(ValueError, 'controller binding'):
                fleet.grant_drain([], hosts)
            ensure.assert_called_once()
            self.assertEqual(len(ensure.call_args.args[1]), 100)

    def test_install_before_pool_launch(self):
        with self.assertRaisesRegex(ValueError, 'three active'):
            self.parse(blip_replicas=2, blip_capacity=3)
        args = self.parse(blip_replicas=3, blip_capacity=3, mortise_image='r.example/mortise:test',
                          scheduler_shards=4, parked_per_host=2, guest_memory_mib=2048)
        config = dict(args.fleet, cells=args.cells, controller_id='executor',
                      assets={'kernel_sha': 'a' * 64, 'initramfs_sha': 'b' * 64},
                      execution_image='r.example/mortise@sha256:' + 'c' * 64)
        k = ['kubectl', '--kubeconfig', 'admin', '--request-timeout=30s']
        delegated = fabric.delegated(k, 'https://platform:6443/')
        hosts = {f'blip-{n}': f'uid-{n}' for n in range(4)}
        defs = {t + '.compute.tenon.io': dict(metadata={}, spec={'managed': True})
                for t in (sandboxes.HOST_TYPES + ' ' + sandboxes.CUSTOMER_TYPES).split()}
        defs['keepalives.coordination.tenon.io'] = dict(metadata={}, spec={'managed': True})
        registered = {}
        applied = []

        def tenant(argv, verb, *flags, objects):
            self.assertEqual(argv, k)
            obj, = objects
            if verb == 'apply':
                applied.append(obj)
                return
            meta = obj['metadata']
            name = meta['name'].removeprefix(fabric.HOST_PREFIX)
            if verb == 'create':
                meta.update(uid=hosts.get(name, 'execution'), resourceVersion='1')
            else:
                self.assertEqual(verb, 'replace')
                self.assertEqual(meta['resourceVersion'], '1')
            registered[name] = obj
            return json.dumps(obj)

        def get(_, resource, key):
            if resource == fabric.DEPLOYMENT:
                return dict(spec=dict(pool=dict(parkedPerHost=2)), status=dict(active=dict(uid='current')))

        projections = {name: dict(metadata=dict(name=name, labels={fabric.NODE: name}),
                                  spec=dict(generation='current', host=dict(uid=uid, name=name)))
                       for name, uid in hosts.items()}
        projections['blip-42'] = dict(metadata={'name': 'blip-42'}, spec=dict(generation='old'))
        late = projections['blip-3']
        replies = [defs, {}, projections | {'blip-3': dict(late, spec=dict(late['spec'], generation='old'))},
                   projections | {'blip-3': dict(late, metadata=dict(late['metadata'], deletionTimestamp='now'))},
                   projections | {'blip-3': dict(late, spec=dict(generation='current', host=dict(name='blip-3', uid='old')))},
                   projections]
        self.enterContext(patch.object(fabric, 'get', get))
        self.enterContext(patch.object(fabric, 'kubectl', tenant))
        ensure = self.enterContext(patch.object(fabric, 'ensure'))
        listing = self.enterContext(patch.object(fabric, 'listing', side_effect=replies))
        grant = self.enterContext(patch.object(fleet, 'grant_drain'))
        setup = self.enterContext(patch.object(sandboxes, 'install'))
        activate = self.enterContext(patch.object(fabric, 'activate', return_value={}))
        sleep = self.enterContext(patch.object(fleet.time, 'sleep'))
        with patch.object(fleet.subprocess, 'run', side_effect=AssertionError('unexpected CLI invocation')):
            fleet.install(k, delegated, config)
        targets = {tuple(c.args[0]) for c in ensure.call_args_list if c.args[0] != k}
        self.assertEqual(targets, {(*k, '--server', f'https://platform:6443/tenants/{uid}', '-n', 'default')
                                   for uid in [*hosts.values(), 'execution']})
        self.assertEqual([c.args[1] for c in listing.call_args_list],
                         ['tenonresourcedefinitions', 'tenonrolebindings'] + ['blipnodenetworks'] * 4)
        _, pool, shards = setup.call_args.args
        self.assertEqual(shards, 4)
        self.assertEqual(pool['resources']['memoryMiB'], 2048)
        self.assertEqual(pool['parkedPerHost'], 2)
        self.assertEqual(pool['boot']['kernel'], {'url': f'file://{node.BOOT_DIR}/kernel', 'sha256': 'a' * 64})
        grant.assert_called_once_with(k, hosts)
        for n, name in enumerate(hosts):
            host = fabric.host(registered[name], name)
            self.assertEqual(host, dict(name=name, uid=hosts[name], cell=1 + n % 2, ring=f'zone-{1 + n % 3}',
                                        address=f'10.255.0.{11 + n}', endpoint=node.private_ip(name) + ':51820'))
        self.assertEqual(registered['mortise-system']['spec'], {'cell': 0})
        self.assertEqual(registered['mortise-system']['metadata']['labels'], {fabric.EXECUTION: 'true'})
        activate.assert_called_once()
        self.assertEqual(activate.call_args.args[2]['spec'], {
            'tenantUID': 'execution', 'cidr': '10.70.0.0/16', 'image': 'runtime', 'class': 'standard',
            'source': {'image': config['execution_image'], 'sizeGiB': 4}, 'egress': 'Isolated',
            'slices': {f'uid-{n}': f'10.70.{64 * n}.0/18' for n in range(4)}})
        self.assertEqual(sleep.call_count, 3)
        controller, = applied
        self.assertEqual(controller['kind'], 'Controller')
        self.assertTrue(controller['spec']['fleet'])
        self.assertEqual(controller['spec']['settings']['hosts'], hosts)
        self.assertEqual({w['name']: w['resource'] for w in controller['spec']['watches']},
                         {'hosts': 'bliphosts', 'leases': 'keepalives', 'slots': 'azurevms', 'pools': 'diskpools',
                          'guests': 'virtualmachinepools'})
        applied.clear()
        listing.side_effect = [defs, {}] + [{}] * 60
        with self.assertRaisesRegex(RuntimeError, 'network projections'):
            fleet.install(k, delegated, config)
        self.assertFalse(applied)
        listing.side_effect = [defs]
        grant.side_effect = RuntimeError('partial grants')
        with patch.object(sandboxes, 'enable') as enable, self.assertRaisesRegex(RuntimeError, 'partial grants'):
            fleet.install(k, delegated, config)
        enable.assert_not_called()

    def test_controller_can_install_workers_without_reading_secrets(self):
        config = dict(rg_id='rg', vault_id='vault', dns='zone', worker_ca='worker', identity_id='identity',
                      defer_grants=False)
        with patch.object(cloud, 'grant') as grant:
            cloud.grant_controller(config, 'id')
        scopes = {call.args[1] for call in grant.call_args_list}
        self.assertIn('vault/keys/tenon-worker', scopes)
        self.assertNotIn('vault/keys/tenon-client', scopes)
        self.assertFalse(any('/secrets/' in scope for scope in scopes))
