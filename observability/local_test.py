"""Test a real Tenon request through Prometheus Agent, remote write and Grafana using temporary data."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
from urllib.request import urlopen

import grafana

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy/azure'))
from azurevm import metrics, monitoring


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return str(s.getsockname()[1])


def wait(process, check):
    for _ in range(300):
        if process.poll() is not None:
            raise RuntimeError(f'{process.args[0]} exited with {process.returncode}')
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError('Timed out waiting for ' + process.args[0])


def run(tmp, stack):
    def start(*cmd, **env):
        p = subprocess.Popen(cmd, cwd=tmp, env={**os.environ, **env}, stdout=log, stderr=log)
        stack.callback(p.wait)
        stack.callback(p.terminate)
        return p

    log = stack.enter_context((tmp / 'test.log').open('wb'))
    grafana_home = Path(os.environ['GRAFANA_HOME']).resolve()
    config = dict(grafana='http://127.0.0.1:' + port(), prometheus='http://127.0.0.1:' + port())
    (tmp / 'server.yml').write_text('{}')
    prom = start('prometheus', '--web.enable-remote-write-receiver', '--config.file=server.yml',
                 '--web.listen-address=' + config['prometheus'][7:])
    wait(prom, lambda: urlopen(config['prometheus'] + '/-/ready').read())
    graf = start(grafana_home / 'bin/grafana', 'server', '--homepath', grafana_home,
                 GF_PATHS_DATA=str(tmp / 'grafana'), GF_PATHS_LOGS=str(tmp), GF_SERVER_HTTP_ADDR='127.0.0.1',
                 GF_SERVER_HTTP_PORT=config['grafana'].split(':')[-1], GF_AUTH_ANONYMOUS_ENABLED='true',
                 GF_AUTH_ANONYMOUS_ORG_ROLE='Admin', GF_ANALYTICS_REPORTING_ENABLED='false',
                 GF_ANALYTICS_CHECK_FOR_UPDATES='false', GF_PLUGINS_PREINSTALL_DISABLED='true')
    wait(graf, lambda: grafana.api(config, 'health'))
    grafana.api(config, 'datasources', dict(name='Local', type='prometheus', access='proxy', url=config['prometheus']))
    grafana.connect(config)
    grafana.publish(config)
    grafana.publish(config)  # updates must preserve UIDs and links
    azure = dict(vault='test', location='local', monitoring=dict(write_url=config['prometheus'] + '/api/v1/write', client_id='local'))
    slot = 'tenon-3'
    agent = json.loads(monitoring.agent(azure, slot))
    del agent['remote_write'][0]['azuread']
    # Exercise the real executor with a small control plane snapshot. The
    # second slot has never reported, so up == 0 alone would miss it.
    worker = json.loads(monitoring.agent(azure, 'mortise-4'))
    agent['scrape_configs'].extend(j for j in worker['scrape_configs'] if j['job_name'] in ('azurevm', 'mortise'))
    agent['global'] = dict(scrape_interval='1s', scrape_timeout='1s')
    addresses = {}
    for job in agent['scrape_configs']:
        address = '127.0.0.1:' + port()
        addresses[job['job_name']] = address
        job['static_configs'][0]['targets'] = [address]
    (tmp / 'agent.yml').write_text(json.dumps(agent))
    inventory = dict(azurevms=[dict(metadata=dict(name=name)) for name in (slot, 'blip-0')],
                     componentpools=[dict(spec=dict(role='tenon', replicas=4, autoscaling=dict(minReplicas=3, maxReplicas=8)),
                                        status=dict(readyReplicas=3, autoscaling=dict(recommendation=dict(replicas=5))))],
                     azureoperations=[], azurecontrolplanes=[dict(status=dict(phase='Ready'))])
    os.environ['BLIP_METRICS_PORT'] = addresses['azurevm'].split(':')[1]
    fleet = metrics.serve(lambda path: inventory[path.rsplit('/', 1)[1]])
    del os.environ['BLIP_METRICS_PORT']
    # Feed the collector completed probe rounds, just like the live executor.
    done = Event()
    stack.callback(done.set)
    def probe():
        while not done.is_set():
            fleet.observe(time.time(), inventory['azurevms'], 'mortise-4', {'mortise-4': {'metrics': True}})
            done.wait(10)
    Thread(target=probe, daemon=True).start()
    for line in monitoring.install(azure, slot).splitlines():
        if line.startswith('ExecStart='):
            cmd, *args = shlex.split(line[10:])
            args = [a.replace('127.0.0.1:9100', addresses['host']).replace('127.0.0.1:9095', addresses['agent'])
                    .replace('/etc/blip-metrics/', '').replace('/var/lib/blip-agent', 'wal-agent') for a in args]
            p = start(Path(cmd).name, *args)
            wait(p, lambda: urlopen('http://' + addresses['agent' if cmd.endswith('/prometheus') else 'host'] + '/metrics').read())
            if cmd.endswith('/prometheus'):
                writer = p
    subprocess.run(['bash', '-ec', 'source "$1"\ntenon_certs certs', 'bash', ROOT / 'tenon/scripts/lib.sh'], cwd=tmp, check=True)
    certs = tmp / 'certs'
    address = '127.0.0.1:' + port()
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target'))
    binary = os.environ.get('TENON_BIN') or os.environ.get('TENON') or target / 'debug/tenon'
    node = start(Path(binary).resolve(), 'node', '--listen', address,
                 '--cert', 'certs/server.crt', '--key', 'certs/server.key', '--client-ca', 'certs/ca.crt', '--data', 'tenon',
                 BLIP_METRICS_PORT=addresses['tenon-node'].split(':')[1])
    tls = ssl.create_default_context(cafile=certs / 'ca.crt')
    tls.load_cert_chain(certs / 'client.crt', certs / 'client.key')
    wait(node, lambda: urlopen('https://' + address + '/readyz', context=tls).status == 200)

    def successes():
        q = 'tenon_api_requests_total%7Bclass%3D%222xx%22%7D'
        data = json.load(urlopen(config['prometheus'] + '/api/v1/query?query=' + q))['data']['result']
        return data and int(data[0]['value'][1])

    wait(writer, successes)
    before = successes()
    metrics.record('Enroll', True, 1.75)
    for _ in range(7):
        urlopen('https://' + address + '/version', context=tls).read()
    wait(writer, lambda: successes() == before + 7)
    subprocess.run(['bash', 'tests/handoff.sh'], cwd=ROOT / 'blip', check=True, stdout=log, stderr=log,
                   env=dict(os.environ, HANDOFF_METRICS_PORT=addresses['mortise'].split(':')[1]))
    # Grafana's range query aligns timestamps to the 15-second dashboard step.
    time.sleep(16)
    grafana.verify(config, 'test', 2, local=True)
    end = int(time.time() * 1000)
    def samples(key, title):
        board = grafana.api(config, 'dashboards/uid/blip-' + key)['dashboard']
        target = next(p for p in board['panels'] if p['title'].startswith(title))['targets'][0]
        expr = target['expr'].replace('$deployment', 'test').replace('$pool', '.*').replace('$__rate_interval', '2m')
        target.update(expr=expr, instant=True, range=False)
        return list(grafana.query(config, target, end - 120000, end))
    assert samples('fleet', 'Ready replicas') == [({'pool': 'tenon'}, [3])]
    assert samples('autoscaling', 'Recommended, desired') == [({'pool': 'tenon'}, [5])]
    rates = {labels['stage']: data[-1] for labels, data in samples('sandboxes', 'Observed milestones') if data}
    assert rates['allocation'] == 2 * rates['userspace'] == 2 * rates['acp'] > 0, rates
    missing = {(labels['slot'], labels['service']) for labels, data in samples('monitoring', 'Missing or down') if data}
    assert missing == {('blip-0', job) for job in ('host', 'agent', 'blip')}, missing
    print('Verified request delta, scheduler milestones, inventory and detection of an unmonitored host.')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as work:
        try:
            with ExitStack() as stack:
                run(Path(work), stack)
        except BaseException:
            print((Path(work) / 'test.log').read_text()[-3000:], file=sys.stderr)
            raise
