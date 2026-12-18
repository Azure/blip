"""Run one Prometheus agent while holding a renewable Azure container lease."""
import json
import logging
import subprocess
import sys
import time
from email.utils import formatdate
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4


def lease(url, client, action, identifier):
    query = urlencode({'api-version': '2018-02-01', 'client_id': client, 'resource': 'https://storage.azure.com/'})
    imds = 'http://169.254.169.254/metadata/identity/oauth2/token?' + query
    with urlopen(Request(imds, headers={'Metadata': 'true'}), timeout=3) as response:
        token = json.load(response)['access_token']
    headers = {'Authorization': 'Bearer ' + token, 'x-ms-date': formatdate(usegmt=True),
               'x-ms-version': '2023-11-03', 'x-ms-lease-action': action}
    if action == 'acquire':
        headers.update({'x-ms-proposed-lease-id': identifier, 'x-ms-lease-duration': '60'})
    else:
        headers['x-ms-lease-id'] = identifier
    with urlopen(Request(url, method='PUT', data=b'', headers=headers), timeout=4) as response:
        if response.headers['x-ms-lease-id'] != identifier:
            raise RuntimeError('unexpected lease response')


def supervise(url, client, command):
    while True:
        lease_id = str(uuid4())
        proc = None
        try:
            # Leave a safety margin for stopping the writer before lease expiry.
            start = time.monotonic()
            lease(url, client, 'acquire', lease_id)
            proc = subprocess.Popen(command)
            while True:
                try:
                    raise RuntimeError(f'Prometheus exited {proc.wait(timeout=12)}')
                except subprocess.TimeoutExpired:
                    pass
                if time.monotonic() - start > 30:
                    raise RuntimeError('lease renewal window missed')
                start = time.monotonic()
                lease(url, client, 'renew', lease_id)
        except HTTPError as error:
            if proc is not None or error.code != 409:
                logging.exception('lease error')
        except (OSError, ValueError, RuntimeError):
            logging.exception('collector error')
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        time.sleep(5)


if __name__ == '__main__':
    supervise(sys.argv[1], sys.argv[2], sys.argv[3:])
