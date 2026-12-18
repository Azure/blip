"""Offline checks for rendered PromQL and Grafana variables."""
import re
import unittest
from unittest.mock import patch

import dashboards
import grafana


def panels(key):
    board = dashboards.make(key, dict(prom_uid='local'))
    return {p['title']: [t['expr'] for t in p['targets']] for p in board['panels']}


class DashboardTest(unittest.TestCase):
    def test_targets_use_declared_variables(self):
        config = dict(prom_uid='local', azure_uid='native', subscription='sub', group='rg', region='here')
        for key in dashboards.TITLES:
            board = dashboards.make(key, config)
            variables = {v['name'] for v in board['templating']['list']}
            for panel in board['panels']:
                for target in panel['targets']:
                    with self.subTest(key=key, panel=panel['title'], target=target['refId']):
                        if 'azureMonitor' in target:
                            resource, = target['azureMonitor']['resources']
                            self.assertIn(resource['resourceName'][1:], variables)
                            continue
                        expr = target['expr']
                        self.assertIn('{deployment="$deployment"', expr)
                        self.assertLessEqual(set(re.findall(r'\$([a-z_]\w*)', expr)), variables | {'__rate_interval'})

    def test_missing_includes_never_scraped_and_stale_services_across_fleet(self):
        health = panels('monitoring')
        missing, = health['Missing or down · fleet']
        self.assertEqual(missing, 'max by (slot,service) (blip_azure_expected_target{deployment="$deployment"}) '
                         'unless on (slot,service) label_replace(label_replace((up{deployment="$deployment"} == 1) '
                         'and (time() - timestamp(up{deployment="$deployment"}) < 90), "slot", "$1", "instance", "(.+)"), '
                         '"service", "$1", "job", "(.+)")')
        self.assertEqual(health['Inventory freshness · fleet'],
                         ['time() - blip_azure_inventory_timestamp_seconds{deployment="$deployment"}'])
        self.assertIn('instance=~"$instance"', health['Scrape age'][0])
        healthy, expected = panels('overview')['Healthy / expected scrape targets']
        self.assertIn(' or 0 * ' + expected, healthy)
        self.assertIn('timestamp(up{deployment="$deployment"}) < 90', healthy)

    def test_cell_filters_follow_the_series(self):
        api = panels('api')
        self.assertIn('instance=~"$instance",cell=~"$cell"', api['Api Watches'][0])
        ratio, = api['5xx ratio']
        self.assertEqual(ratio.count('instance=~"$instance"'), 2)
        self.assertIn('class="5xx"', ratio)
        self.assertNotIn('$cell', ratio)
        boxes = panels('sandboxes')
        self.assertIn('{deployment="$deployment",cell=~"$cell"}', boxes['Lifecycle by cell'][0])
        within, = boxes['ACP · within 1000 ms']
        self.assertIn(r'stage="acp",le=~"1(\\.0)?"', within)
        self.assertIn('_count{deployment="$deployment",stage="acp"}', within)
        self.assertNotIn('$cell', within)

    def test_pool_filter_excludes_executor_metrics(self):
        fleet = panels('fleet')
        self.assertEqual(fleet['Updated / desired'][0].count('pool=~"$pool"'), 2)
        self.assertNotIn('$pool', fleet['Executor heartbeat age'][0])
        self.assertEqual(panels('autoscaling')['Recommendation reason'], [
            'max by (pool,reason) (blip_azure_pool_recommendation_info{deployment="$deployment",pool=~"$pool"})'])


class VerificationTest(unittest.TestCase):
    def verify(self, *, missing=False, empty_metric=None, local=False):
        config = dict(prom_uid='local', azure_uid='native', subscription='sub', group='rg', region='here')

        def board(config, path):
            dashboard = dashboards.make(path.removeprefix('dashboards/uid/blip-'), config)
            for panel in dashboard['panels']:
                # Misleading titles must neither suppress nor trigger a check.
                metric = panel['targets'][0].get('azureMonitor', {}).get('metricName')
                panel['title'] = 'SNAT renamed' if metric == 'DipAvailability' else 'Renamed'
            return {'dashboard': dashboard}

        def frames(config, target, start, end):
            if 'azureResourceGraph' in target:
                return [{'data': {'values': [['demo']]}}]
            if 'azureMonitor' in target:
                if target['azureMonitor']['metricName'] in ('UsedSnatPorts', 'AllocatedSnatPorts', empty_metric):
                    return []
            if not missing and target.get('instant') and target['expr'] == dashboards.MISSING.replace('$deployment', 'demo'):
                return []
            return [{'schema': {'fields': [{'type': 'number'}]}, 'data': {'values': [[1]]}}]

        with patch.object(grafana, 'api', board), patch.object(grafana, 'frames', frames), patch('builtins.print'):
            grafana.verify(config, 'demo', 30, local=local)

    def test_missing_targets_fail_only_for_fleet_verification(self):
        self.verify(missing=True, local=True)
        with self.assertRaisesRegex(SystemExit, 'Missing targets'):
            self.verify(missing=True)

    def test_only_snat_metrics_may_be_empty(self):
        self.verify()
        with self.assertRaisesRegex(SystemExit, 'no native Azure Monitor samples'):
            self.verify(empty_metric='DipAvailability')
