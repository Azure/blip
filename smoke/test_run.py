"""Offline tests for the smoke driver. No processes or credentials required."""
import json
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import run


def results(burst, turn=1):
    return {name: dict(uid=name, stream='log-' + name, cursor=turn, completed=turn, receipt=dict(revision=turn),
                       result=f'{name}:v1:v1', allocated=50, userspace=500, acp=1000) for name in burst.names}


class SmokeTest(unittest.TestCase):
    def setUp(self):
        self.output = self.enterContext(patch.object(run.subprocess, 'check_output', side_effect=AssertionError))
        self.command = self.enterContext(patch.object(run.subprocess, 'run', side_effect=AssertionError))
        self.enterContext(patch.object(run.time, 'sleep', side_effect=AssertionError('unexpected poll')))
        self.enterContext(patch('builtins.print'))

    def stub(self, name, **options):
        return self.enterContext(patch.object(run, name, **options))

    def test_nearest_rank_per_stage_and_incomplete_samples(self):
        samples = results(run.Burst(1, 100))
        rows = list(samples.values())
        for row in rows[:5]:
            row.update(allocated=51, userspace=501, acp=1001)
        self.assertEqual(run.check_boot(samples), [])
        rows[-1]['userspace'] = 501
        miss, = run.check_boot(samples)
        self.assertIn('userspace', miss)
        del rows[5]['allocated']
        rows[6]['acp'] = -1
        self.assertEqual(len(run.check_boot(samples)), 3)

    def test_batched_launch_and_recovery_select_only_this_burst(self):
        burst = run.Burst(1, 100)
        first, second = results(burst), results(burst, 2)
        second[burst.names[-1]]['cursor'] = 1
        calls = self.stub('kubectl')
        listing = self.stub('listing', side_effect=[{n: dict(metadata=dict(name=n), status=s) for n, s in states.items()}
                                                   for states in (first, second)])
        observed = burst.launch('tenant')
        self.assertEqual(observed, first)
        self.assertEqual(calls.call_count, 10)
        created = [o['metadata'] for c in calls.call_args_list for o in c.kwargs['objects']]
        self.assertCountEqual([m['name'] for m in created], burst.names)
        self.assertTrue(all(m['labels'][run.BURST] == burst.id for m in created))
        calls.reset_mock()
        with self.assertRaisesRegex(ValueError, 'lost progress'):
            burst.recover('tenant', observed)
        self.assertEqual(calls.call_count, 10)
        self.assertCountEqual([n for c in calls.call_args_list for n in c.args[3:-3]], burst.names)
        for c in listing.call_args_list:
            self.assertEqual(c.args, ('tenant', 'runs', '-l', f'{run.BURST}={burst.id}'))

    def test_only_warm_healthy_capacity_counts(self):
        keys = ['virtualmachinepools/builders', 'snapshots/root', 'snapshots/work']
        disks = [dict(metadata=dict(name=n)) for n in ('root', 'work')]
        pool = dict(healthy=True, parked=99)
        copy = dict(phase='Ready', copied=100, reading=True)

        def named(host, selected):
            self.assertEqual(selected, keys)
            if host == 'spare':
                return {('VirtualMachinePool', 'builders'): dict(status=dict(healthy=False, parked=100))}
            return {('VirtualMachinePool', 'builders'): dict(status=pool),
                    ('Snapshot', 'root'): dict(metadata={}, status=dict(hosts=dict(node=copy))),
                    ('Snapshot', 'work'): dict(metadata={}, status=dict(hosts=dict(node=dict(phase='Ready', copied=100))))}

        def check_wait(_, check, seconds):
            self.assertFalse(check())
            pool['parked'] = 100
            self.assertFalse(check())
            copy['reading'] = False
            self.assertTrue(check())

        self.stub('named', side_effect=named)
        self.stub('wait', side_effect=check_wait)
        patch_disk = self.stub('patch')
        run.prewarm(str, {'node': 'local', 'empty': 'spare'}, disks)
        for c in patch_disk.call_args_list:
            self.assertEqual(c.args, ('local', 'snapshots', 'root', 'work'))

    def test_repeat_warm_only_after_miss_reuses_build_and_cleans_own_agents(self):
        config = self.enterContext(tempfile.NamedTemporaryFile('w'))
        json.dump({'clusters': [{'cluster': {'server': 'https://test.invalid:6443'}}]}, config)
        config.flush()
        self.stub('install', return_value='controller')
        self.stub('prewarm')
        self.stub('private_snapshot', side_effect=lambda _, uid, snapshot: snapshot)
        self.stub('named', return_value={('Snapshot', k): dict(status=dict(phase='Ready')) for k in ('tools-1', 'repo-1')})
        pools = {key: dict(spec=dict(replicas=3), status=dict(phase='Ready', updatedReplicas=3))
                 for key in ('tenon', 'mortise', 'blip')}
        self.stub('listing', side_effect=lambda _, kind, *opts: {'componentpools': pools, 'tenontenants': {}}[kind])
        current = {}
        controller = dict(metadata=dict(uid='controller'), spec=dict(script=(run.HERE / 'workflow.lua').read_text()),
                          status=dict(readyReplicas=4))
        self.stub('get', side_effect=lambda _, kind, name: current.get((kind, name)))
        bursts, removed = [], []

        def kubectl(client, verb, *args, objects=None):
            self.assertEqual(client[0], 'timeout')
            if verb == 'auth':
                return json.dumps(dict(status=dict(userInfo=dict(username='user'))))
            if verb == 'patch':
                fields = json.loads(args[-1])
                tenant = current.setdefault(('tenontenants', 'builders'), dict(metadata=dict(uid='uid')))
                tenant['metadata'].update(fields.get('metadata', {}))
            if verb == 'create':
                job, = objects
                self.assertEqual(job['metadata']['name'], 'publish-1')
                self.assertNotIn(('runs', 'publish-1'), current)
                current['runs', 'publish-1'] = dict(job, status=dict(finished=True))
            if verb == 'delete':
                removed.append(args)

        def launch(burst, tenant):
            bursts.append(burst)
            states = results(burst)
            if len(bursts) == 1:
                for s in states.values():
                    s['allocated'] += 1
            return states

        self.stub('kubectl', side_effect=kubectl)
        self.enterContext(patch.object(run.Burst, 'launch', launch))
        self.enterContext(patch.object(run.sys, 'argv', ['run.py', '--warm-burst-only', '--vault', 'test', '--proxy', 'test']))
        self.output.side_effect = lambda *a, **kw: config.name
        self.command.side_effect = None
        with self.assertRaisesRegex(ValueError, 'allocated'):
            run.main()
        current['controllers', 'build'] = controller
        run.main()
        self.command.assert_called_once()  # enable only on the first invocation
        self.assertTrue(set(bursts[0].names).isdisjoint(bursts[1].names))
        self.assertEqual(len(removed), 4)
        for i, burst in enumerate(bursts):
            self.assertEqual(removed[2*i][:3], ('runs', '-l', f'{run.BURST}={burst.id}'))
            self.assertEqual(removed[2*i + 1][:-2], ('sandboxes', *burst.names))

    def test_full_validation_reports_miss_after_recovery_and_scaling(self):
        def publish(_, version, reuse):
            transfer = dict(replicatedBlocks=1, reusedBlocks=1, mixedBlocks=1)
            disk = dict(metadata=dict(name='root', uid='disk'),
                        status=dict(striping=dict(parentUID='disk'), hosts=dict(node=dict(transfer=transfer))))
            return [disk, disk] if version < 3 else [disk]

        self.stub('listing', return_value={})
        self.stub('get', return_value=dict(metadata=dict(uid='execution')))
        self.stub('kubectl', return_value='{"metadata":{"uid":"observer"}}')
        self.stub('named', return_value={})
        builds = self.stub('publish', side_effect=publish)
        self.stub('private_snapshot', side_effect=lambda _, uid, snapshot: snapshot)
        self.stub('prewarm')
        self.stub('check_boot', return_value=['p95 missed'])
        self.enterContext(patch.object(run.Burst, 'launch'))
        recover = self.enterContext(patch.object(run.Burst, 'recover'))
        restart, lose, scale = (self.stub(name) for name in ('restart', 'lose_host', 'scale'))
        with self.assertRaisesRegex(ValueError, 'p95 missed'):
            run.scenario(SimpleNamespace(warm_burst_only=False), 'admin', str, 'tenant', 'uid', 'build', Mock(), False)
        self.assertEqual([c.args[1] for c in builds.call_args_list], list(range(1, 18)))
        for step in (restart, recover, lose, scale):
            step.assert_called_once()

    def test_mirror_error_still_restarts_the_host(self):
        self.stub('listing', return_value={})
        self.stub('get', return_value=dict(status=dict(machine='vm', ready=False)))
        self.output.side_effect = None
        self.output.return_value = 'test'
        self.command.side_effect = None
        self.enterContext(patch.object(run.Burst, 'launch', side_effect=ValueError('mirror')))
        args = SimpleNamespace(resource_group='rg', vault='test')
        disk = dict(status=dict(striping=dict(slots=[dict(node='node')])))
        with self.assertRaisesRegex(ValueError, 'mirror'):
            run.lose_host(args, 'admin', str, 'execution', {'node': 'host'}, disk, 'tenant')
        self.assertEqual([c.args[0][2] for c in self.command.call_args_list], ['stop', 'start'])
