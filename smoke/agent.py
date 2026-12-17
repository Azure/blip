#!/usr/bin/python3
"""An ACP peer that builds the checkout, then checks both private disks."""

import json
import os
from pathlib import Path
import subprocess
import sys


def emit(**message):
    print(json.dumps(dict(jsonrpc='2.0', **message)), flush=True)


def work(prompt):
    action, name = prompt.split()
    os.chdir('/work')
    assert Path('.git/HEAD').exists()
    if action == 'build':
        for path in ('/owner', 'owner'):
            with open(path, 'x') as f:
                f.write(name)
        subprocess.run(['cc', 'main.c', '-o', 'test'], check=True)
    assert Path('/owner').read_text() == name == Path('owner').read_text()
    return ':'.join([name, Path('/version').read_text().strip(),
                     subprocess.check_output(['./test'], text=True).strip()])


for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get('method')
    if method == 'initialize':
        result = dict(protocolVersion=1, agentCapabilities={})
    elif method == 'session/new':
        result = dict(sessionId='smoke')
    elif method == 'session/prompt':
        text = work(msg['params']['prompt'][0]['text'])
        emit(method='session/update', params=dict(sessionId='smoke', update=dict(
            sessionUpdate='agent_message_chunk', content=dict(type='text', text=text))))
        result = dict(stopReason='end_turn')
    else:
        continue
    emit(id=msg['id'], result=result)
