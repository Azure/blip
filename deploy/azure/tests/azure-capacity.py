"""Exercise the real autoscalers on a dedicated, idle Azure test cluster."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import time

import yaml


ROLES = ('tenon', 'mortise', 'blip')
MANIFEST = Path(__file__).resolve().parents[1] / 'manifests/capacity.yaml'


def exercise(kubeconfig):
    def kubectl(*args):
        return subprocess.check_output(['kubectl', '--kubeconfig', kubeconfig, '--request-timeout=20s', *args], text=True)

    def get(*args):
        return json.loads(kubectl('get', *args, '-o', 'json'))

    def patch(obj, spec):
        meta = obj['metadata']
        change = {'metadata': {'uid': meta['uid'], 'resourceVersion': meta['resourceVersion']}, 'spec': spec}
        kubectl('patch', obj['kind'], meta['name'], '--type=merge', '-p', json.dumps(change))

    def pools():
        return {p['spec']['role']: p for p in get('componentpools')['items']}

    initial = pools()
    for role in ROLES:
        policy = initial[role]['spec']['autoscaling']
        if policy.get('observeOnly') or (policy['minReplicas'], policy['maxReplicas']) != (3, 4):
            raise ValueError(f'{role}: expected active autoscaling with bounds 3..4')
    release = get('azurecontrolplane', 'default')['status']['currentRelease']

    def lower_bound(n):
        for role in ROLES:
            # Status updates race spec patches. Re-read on conflict and pin the original pool UID.
            for attempt in range(5):
                obj = get('componentpool', role)
                if obj['metadata']['uid'] != initial[role]['metadata']['uid']:
                    raise RuntimeError(f'{role}: pool replaced')
                if obj['spec']['autoscaling']['minReplicas'] == n:
                    break
                try:
                    patch(obj, {'autoscaling': {'minReplicas': n}})
                    break
                except subprocess.CalledProcessError:
                    if attempt == 4:
                        raise
                    time.sleep(1)

    def wait(n, previous=None):
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            plane = get('azurecontrolplane', 'default')
            if release == 'bootstrap' or plane['spec']['release'] != release or plane['spec'].get('paused'):
                raise RuntimeError('expected a released, unpaused test cluster')
            ready = plane['status']['phase'] == 'Ready'
            rows = pools()
            for role in ROLES:
                p = rows[role]
                s = p['status']
                a = s.get('autoscaling', {})
                d = a.get('lastDecision', {})
                ready &= (p['spec']['replicas'] == s['readyReplicas'] == s['updatedReplicas'] == s['replicas'] == n
                          and s['phase'] == 'Ready' and a.get('observation', {}).get('coverage') == 1)
                if previous:
                    ready &= (d.get('previousReplicas') == previous and d.get('desiredReplicas') == n
                              and d.get('result') == 'Ready')
                print(role, p['spec']['replicas'], s['readyReplicas'], a.get('recommendation', {}).get('reason'),
                      d.get('result'), flush=True)
            if ready:
                vms = get('azurevms')['items']
                instances = get('componentinstances')['items']
                uids = {i['metadata']['uid'] for i in instances if not i['spec'].get('temporary')}
                assert len(vms) == len(instances) == len(uids) == 3 * n
                assert uids == {v['spec']['instanceUID'] for v in vms}
                assert len({v['status']['vmID'] for v in vms if v['status']['phase'] == 'Ready'}) == len(vms)
                assert sorted(v['status']['voter'] for v in vms if v['status'].get('voter')) == [1, 2, 3]
                assert not get('azureoperations')['items']
                expected = {v['status']['privateIP'] + ':7000' for v in vms if v['spec']['role'] == 'tenon'}
                cells = json.loads(kubectl('get', '--raw', '/tenon/admin/maintenance?members=true'))
                assert len(expected) == n and cells['ready'] and cells['members']
                assert all(len(cell) == n and set(cell) == expected for cell in cells['members'])
                print(f'Verified {n} instances per pool', flush=True)
                return
            time.sleep(10)
        raise TimeoutError(f'waiting for {n} instances per pool')

    wait(3)
    controller = get('controller', 'azure-capacity')
    original = controller['spec']['script']
    if original != yaml.safe_load(MANIFEST.read_text())['spec']['script']:
        raise ValueError('expected the local capacity controller on the test cluster')
    # Change the stabilization intervals only. The autoscaler owns all three replica counts.
    short, count = re.subn(r'(grow|shrink) = [0-9]+', r'\1 = 15', original)
    if count != 6 or short == original:
        raise ValueError('unexpected stabilization settings')
    patch(controller, {'script': short})
    try:
        lower_bound(4)
        wait(4, 3)
        lower_bound(3)
        wait(3, 4)
    finally:
        try:
            lower_bound(3)
        finally:
            current = get('controller', 'azure-capacity')
            if current['metadata']['uid'] != controller['metadata']['uid'] or current['spec']['script'] != short:
                raise RuntimeError('test controller changed concurrently')
            patch(current, {'script': original})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kubeconfig', type=Path, required=True)
    exercise(parser.parse_args().kubeconfig)
