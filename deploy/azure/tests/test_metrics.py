"""Fleet publication, probe sharding and local metrics without Azure or Tenon."""

from collections import Counter
from functools import partial
import unittest
from unittest.mock import Mock, patch

from azurevm import controller, metrics
from tests.test_controller import operation, slot


POOLS = '/apis/deploy.tenon.io/v1alpha1/componentpools'
PLANES = metrics.API + 'azurecontrolplanes'
NEXT = controller.VMS + '?continue=page2'


class FleetTest(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(metrics.time, 'time', return_value=1000))
        self.enterContext(patch.object(metrics, 'heartbeat', 999))
        self.calls = Counter()
        self.workers = Mock()
        self.nodes = [slot(i) for i in range(6)]
        self.nodes[0]['status'].update(running={'node': 'a', 'coordinator': 'b'}, expires=2000)
        self.operations = [dict(metadata=dict(name='a'), status=dict(until=1100)),
                           dict(metadata=dict(name='b'), status=dict(result={'done': True}))]
        self.enterContext(patch.object(controller, 'request', side_effect=self.api))
        self.replicas(4)

    def replicas(self, count):
        self.executors = [slot(i, 'mortise') for i in range(count)]
        self.collectors = []
        for vm in self.executors:
            st = vm['status']
            st['executor'] = dict(vmID=st['vmID'], at=1000, metrics=True)
            self.collectors.append(metrics.Fleet(partial(controller.items, None), lambda: True))

    def api(self, tls, path):
        self.calls[path] += 1
        if path == controller.VMS:
            return {'items': list(reversed(self.executors)), 'metadata': {'continue': 'page2'}}
        if path == NEXT:
            return dict(items=self.nodes, metadata={})
        if path == controller.ACTIONS:
            return dict(items=self.operations, metadata={})
        if path == POOLS:
            pool = dict(spec=dict(role='tenon', replicas=6), status=dict(readyReplicas=4, updatedReplicas=5))
            return dict(items=[pool], metadata={})
        if path == PLANES:
            return dict(items=[dict(status=dict(phase='Ready'))], metadata={})
        self.fail('unexpected inventory read: ' + path)

    def sample(self, i, *, instance=None):
        vm = self.executors[i]
        controller.probe(None, vm['metadata']['name'], instance or vm['status']['vmID'], self.workers, self.collectors[i])

    def collect(self):
        for i, fleet in enumerate(self.collectors):
            self.sample(i)
            fleet.refresh()
        return [i for i, fleet in enumerate(self.collectors) if fleet.snapshot()]

    def test_only_two_fleet_copies_as_executor_and_slot_counts_grow(self):
        self.nodes.extend(slot(i, 'blip') for i in range(1000))
        for count in (1, 3, 64):
            with self.subTest(count=count):
                self.replicas(count)
                self.calls.clear()
                self.workers.reset_mock()
                for fleet in self.collectors:
                    controller.sync(None, {}, self.workers, {}, fleet)
                copies = min(count, 2)
                self.assertEqual(self.collect(), list(range(copies)))
                self.assertEqual(self.workers.submit.call_count, 6)  # all Tenon probes still sharded
                for i, fleet in enumerate(self.collectors):
                    text = metrics.render(fleet)
                    self.assertIn('blip_azure_executor_heartbeat_timestamp_seconds 999', text)
                    self.assertIn('blip_azure_operations_total{operation="Drain",result="retry"}', text)
                    self.assertIn('blip_azure_operation_duration_seconds_bucket{operation="Drain",le="+Inf"}', text)
                    if i >= copies:
                        self.assertEqual(text, metrics.render())
                        continue
                    self.assertIn('blip_azure_expected_target{slot="tenon-0",service="tenon-coordinator"} 1', text)
                    self.assertIn('blip_azure_machine_info{slot="blip-999",machine="blip-999"} 1', text)
                    self.assertIn('blip_azure_certificate_expiry_timestamp_seconds{slot="tenon-0"} 2000', text)
                    self.assertIn('blip_azure_pool_ready_replicas{pool="tenon"} 4', text)
                    self.assertIn('blip_azure_operations_pending 1', text)
                    self.assertIn('blip_azure_rollout_ready 1', text)
                self.assertEqual(self.calls, {controller.VMS: count, NEXT: count, controller.ACTIONS: count,
                                              POOLS: copies, PLANES: copies})

    def test_takeover_after_peer_loss_and_return(self):
        self.assertEqual(self.collect(), [0, 1])
        self.clock.return_value = 1025
        for vm in self.executors[1:]:
            vm['status']['executor']['at'] = 1025
        self.assertEqual(self.collect(), [1, 2])
        self.executors[0]['status']['executor']['at'] = 1025
        self.assertEqual(self.collect(), [0, 1])
        self.executors[0]['status']['executor']['metrics'] = False
        self.executors[1]['status']['executor']['vmID'] = 'old-vm'
        self.assertEqual(self.collect(), [2, 3])
        self.executors[2]['metadata']['deletionTimestamp'] = 'now'
        self.executors[3]['status']['executor']['at'] = 1030
        self.assertEqual(self.collect(), [])

    def test_reused_local_slot_cannot_probe_or_publish_as_its_replacement(self):
        self.sample(0, instance='old-vm')
        self.collectors[0].refresh()
        self.workers.submit.assert_not_called()
        self.assertFalse(self.collectors[0].snapshot())

    def test_partial_or_delayed_inventory_cannot_retimestamp_stale_series(self):
        fleet = self.collectors[0]
        self.sample(0)
        self.clock.return_value = 1015
        fleet.refresh()
        self.assertIn('blip_azure_inventory_timestamp_seconds 1000', fleet.snapshot())
        with patch.object(controller, 'request', side_effect=[self.api(None, controller.VMS), None]):
            with self.assertRaisesRegex(RuntimeError, 'missing inventory'):
                self.sample(0)
        self.assertIn('blip_azure_inventory_timestamp_seconds 1000', fleet.snapshot())
        self.clock.return_value = 1030
        self.assertFalse(fleet.available())
        self.assertEqual(metrics.render(fleet), metrics.render())
        fleet.refresh()
        self.assertFalse(fleet.snapshot())
        self.assertEqual(self.calls[POOLS], 1)

    def test_partial_action_scan_requires_a_complete_count(self):
        fleet = self.collectors[0]
        controller.sync(None, {}, self.workers, {}, fleet)
        self.operations = [operation(vm, 'Drain') for vm in self.nodes]
        with patch.object(controller, 'WORKERS', 1):
            controller.sync(None, {'local': 'mortise-0'}, self.workers, {}, fleet)
        self.sample(0)
        fleet.refresh()
        self.assertIn('blip_azure_operations_pending 6', fleet.snapshot())
        self.assertEqual(self.calls[controller.ACTIONS], 3)

    def test_failed_collector_yields_even_while_executor_keeps_probing(self):
        self.assertEqual(self.collect(), [0, 1])
        fleet = self.collectors[0]
        with patch.object(fleet, 'items', side_effect=TimeoutError()), self.assertLogs(level='ERROR'):
            fleet.refresh()
        self.assertFalse(fleet.snapshot())
        self.assertFalse(fleet.available())
        for now in (1010, 1020, 1030):
            self.clock.return_value = now
            for vm, peer in zip(self.executors, self.collectors):
                vm['status']['executor'].update(at=now, metrics=peer.available())
            self.assertEqual(self.collect(), [1, 2])
        self.assertTrue(fleet.available())

    def test_nonpublisher_preserves_local_attempts_and_histogram(self):
        self.collect()
        standby = self.collectors[-1]
        count = metrics.attempts['Drain', 'retry']
        observed = metrics.bins['Drain'][-1]
        metrics.record('Drain', False, 1.5)
        text = metrics.render(standby)
        self.assertNotIn('blip_azure_pool_', text)
        self.assertIn(f'blip_azure_operations_total{{operation="Drain",result="retry"}} {count + 1}\n', text)
        self.assertIn(f'blip_azure_operation_duration_seconds_count{{operation="Drain"}} {observed + 1}\n', text)

    def test_unenrolled_and_stalled_collectors_yield_their_place_via_heartbeat(self):
        vm, fleet = self.executors[0], self.collectors[0]
        def heartbeat():
            stop = Mock()
            stop.is_set.side_effect = [False, True]
            with patch.object(controller, 'request', return_value=vm), patch.object(controller, 'status') as write:
                controller.heartbeat(None, 'mortise-0', vm['status']['vmID'], 'sha', stop, fleet)
            vm['status']['executor'] = write.call_args.kwargs['executor']
            return vm['status']['executor']['metrics']

        self.assertFalse(heartbeat())
        self.assertEqual(self.collect(), [1, 2])
        self.assertTrue(heartbeat())
        self.assertEqual(self.collect(), [0, 1])
        fleet.enrolled = lambda: False
        fleet.refresh()
        self.assertFalse(heartbeat())
        self.assertEqual(self.collect(), [1, 2])
        fleet.enrolled = lambda: True
        fleet.refresh()
        self.assertTrue(heartbeat())
        self.clock.return_value = 1031
        self.assertFalse(heartbeat())
