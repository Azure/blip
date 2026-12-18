"""Azure operations shared by bootstrap and the AzureVM replicas."""

import base64
from contextvars import ContextVar
import datetime as dt
import hashlib
import hmac
import json
import re
import subprocess
import sys
from threading import Lock
import time
import uuid
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric import rsa


ARM = 'https://management.azure.com'
VAULT = 'https://vault.azure.net'
COMPUTE = '2024-07-01'
NETWORK = '2024-05-01'
STORAGE = '2023-05-01'
CLI = None  # Set only in the bootstrap process. Guests always use managed identity.
CLIENT_ID = None
IDENTITY = '2023-01-31'
_tokens = {}
_refresh = Lock()
# A worker may be reused, but a claim is valid for only one AzureOperation.
before_write = ContextVar('before_write', default=None)
# Local to one installer while composing a guest command, never part of config.
_blob_signing_key = ContextVar('blob_signing_key', default=None)


def token(resource):
    value, expires = _tokens.get(resource, (None, 0))
    if time.time() + 120 < expires:
        return value
    # Avoid a burst of simultaneous IMDS refreshes at startup and expiry.
    with _refresh:
        value, expires = _tokens.get(resource, (None, 0))
        if time.time() + 120 < expires:
            return value
        if CLI:
            obj = json.loads(subprocess.check_output([
                'az', 'account', 'get-access-token', '--subscription', CLI, '--resource', resource,
                '--only-show-errors', '-o', 'json']))
            value, expires = obj['accessToken'], int(obj['expires_on'])
        else:
            query = urlencode({'api-version': '2018-02-01', 'resource': resource, 'client_id': CLIENT_ID})
            url = 'http://169.254.169.254/metadata/identity/oauth2/token?' + query
            with urlopen(Request(url, headers={'Metadata': 'true'}), timeout=10) as response:
                obj = json.load(response)
            value, expires = obj['access_token'], int(obj['expires_on'])
        _tokens[resource] = value, expires
    return value


class AzureError(RuntimeError):
    def __init__(self, status, code, path):
        self.status, self.code, self.path = status, code, path
        super().__init__(f'Azure {status} {code}: {path}')

    def controller_message(self):
        # Give the operator a scope to check without publishing Azure's error body.
        if self.status != 403:
            return self.code
        if match := re.match(r'/keys/(tenon-(?:server|peer|edge|worker|service))/', self.path):
            role = 'Key Vault Crypto User on ' + match[1]
        elif '/privateDnsZones/' in self.path:
            role = 'Private DNS Zone Contributor on the voter zone'
        elif self.path.startswith('/subscriptions/'):
            role = 'Virtual Machine Contributor on the resource group'
            if self.code == 'LinkedAuthorizationFailed' and '/virtualMachines/' in self.path:
                role += ' and Managed Identity Operator on the controller identity'
        else:
            return self.code
        return f'{self.code}; check controller grants: {role}'


def request(resource, method, url, body=None, *, conditions=None):
    headers = {'Authorization': 'Bearer ' + token(resource), 'Content-Type': 'application/json'}
    headers.update(conditions or {})
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(5):
        try:
            guard = before_write.get()
            if guard and method != 'GET':
                guard()
            with urlopen(Request(url, data, headers, method=method), timeout=90) as response:
                return json.loads(response.read() or b'{}'), response.headers
        except HTTPError as exc:
            if exc.code in (429, 502, 503, 504) and attempt < 4:
                time.sleep(int(exc.headers.get('Retry-After', 2 ** attempt)))
                continue
            # Azure error messages can echo request bodies, including Run Command input.
            try:
                code = json.load(exc)['error']['code']
            except (ValueError, KeyError, TypeError):
                code = exc.reason
            raise AzureError(exc.code, code, urlsplit(url).path) from None


def arm(method, resource_id, version, body=None):
    try:
        return request(ARM, method, f'{ARM}{resource_id}?api-version={version}', body)[0]
    except AzureError as exc:
        if method == 'GET' and exc.status == 404:
            return None
        raise


def get_resource(resource_id, version, tags, *, optional=False, ready=None):
    """Wait for an owned resource to finish provisioning, including after an interrupted write."""
    deadline = time.monotonic() + 1800
    while True:
        obj = arm('GET', resource_id, version)
        if obj is None:
            if optional:
                return None
        else:
            optional = False
            if not tags.items() <= (obj.get('tags') or {}).items():
                raise RuntimeError(f'refusing to adopt {resource_id}: ownership tags do not match')
            state = obj['properties'].get('provisioningState')
            if state in ('Failed', 'Canceled', 'Cancelled', 'Deleting'):
                raise RuntimeError(f'{resource_id}: provisioning {state}')
            if state == 'Succeeded' and (ready is None or ready(obj)):
                return obj
        if time.monotonic() >= deadline:
            raise RuntimeError(f'timed out provisioning {resource_id}')
        time.sleep(5)


def decode(value):
    return base64.urlsafe_b64decode(value + '===')


class Signer:
    def __init__(self, kid):
        if not re.fullmatch(r'https://[a-zA-Z0-9-]+\.vault\.azure\.net/keys/[a-zA-Z0-9-]+/[a-fA-F0-9]{32}', kid):
            raise ValueError('expected a versioned Azure Key Vault key URL')
        self.kid = kid

    def request(self, path='', body=None):
        return request(VAULT, 'POST' if body else 'GET', self.kid + path + '?api-version=7.4', body)[0]

    def public(self):
        key = self.request()['key']
        if key['kty'] not in ('RSA', 'RSA-HSM'):
            raise ValueError('expected RSA signing key')
        return rsa.RSAPublicNumbers(int.from_bytes(decode(key['e']), 'big'),
                                    int.from_bytes(decode(key['n']), 'big')).public_key()

    def sign(self, tbs):
        digest = base64.urlsafe_b64encode(hashlib.sha256(tbs).digest()).rstrip(b'=').decode()
        return decode(self.request('/sign', {'alg': 'RS256', 'value': digest})['value'])


def signer(config, domain):
    return Signer(config[domain + '_key_id'])


def run_command(vm_id, script):
    _blob_signing_key.set(None)
    # The extension runs /bin/sh, and a successful ARM action doesn't imply a successful script.
    wrapper = """trap 'rc=$?; rm -f -- "$0"; echo; echo __TENON_RC=$rc' EXIT
/bin/bash -euo pipefail <<'TENON_SCRIPT'
""" + script + '\nTENON_SCRIPT\n'
    url = f'{ARM}{vm_id}/runCommand?api-version={COMPUTE}'
    for attempt in range(12):
        try:
            result, headers = request(ARM, 'POST', url, {'commandId': 'RunShellScript',
                                                          'script': wrapper.splitlines()})
            break
        except AzureError as exc:
            if attempt == 11 or exc.code not in ('Conflict', 'OperationNotAllowed', 'VMExtensionProvisioningError'):
                raise
            time.sleep(10)
    location = headers.get('Location')
    if location and not location.startswith(ARM + '/'):
        raise RuntimeError('unexpected Run Command polling endpoint')
    deadline = time.monotonic() + 900
    while location and 'value' not in result:
        if time.monotonic() > deadline or result.get('status') in ('Failed', 'Canceled'):
            raise RuntimeError(f'Run Command failed on {vm_id}')
        time.sleep(5)
        result, _ = request(ARM, 'GET', location)
    # Linux RunShellScript wraps both streams in the first component status.
    out = result['value'][0]['message'].replace('\r', '')
    if '[stdout]\n' in out:
        out = out.partition('[stdout]\n')[2].partition('[stderr]')[0]
    text, marker, rc = out.rstrip().rpartition('__TENON_RC=')
    if not marker or rc != '0':
        raise RuntimeError(f'guest command failed on {vm_id} (exit {rc if rc.isdigit() else "unknown"})')
    return text.rstrip()


def storage_key(config):
    return arm('POST', config['storage_id'] + '/listKeys', STORAGE)['keys'][0]['value']


def binary_url(config, service):
    """One HTTPS-only blob read, valid for one hour. No account key goes into the guest script."""
    # A Blip installer uses several blobs (including a copy of config with
    # asset digests). Fetch listKeys once for the command, scoped to this claim.
    scope = (config['storage_id'], CLI, CLIENT_ID, before_write.get())
    cached = _blob_signing_key.get()
    if not cached or cached[0] != scope or cached[1] <= time.monotonic():
        cached = scope, time.monotonic() + 60, base64.b64decode(storage_key(config))
        _blob_signing_key.set(cached)
    name = config['storage_id'].split('/')[-1]
    blob = f"binaries/{service}-{config[service + '_sha']}"
    expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
    version = '2022-11-02'
    fields = ['r', '', expiry, f'/blob/{name}/{blob}', '', '', 'https', version, 'b', '', '', '', '', '', '', '']
    mac = hmac.digest(cached[2], '\n'.join(fields).encode(), hashlib.sha256)
    query = urlencode(dict(sp='r', se=expiry, spr='https', sv=version, sr='b', sig=base64.b64encode(mac)))
    return f'https://{name}.blob.core.windows.net/{blob}?{query}'


def grant(config, scope, principal, role, principal_type='ServicePrincipal', *, remove=False):
    key = uuid.uuid5(uuid.NAMESPACE_URL, f'{scope.lower()}/{principal}/{role}')
    auth = '/providers/Microsoft.Authorization'
    sub = config['rg_id'].split('/resourceGroups/')[0]
    rid = f'{scope}{auth}/roleAssignments/{key}'
    if remove:
        if arm('GET', rid, '2022-04-01'):
            arm('DELETE', rid, '2022-04-01')
        return
    arm('PUT', rid, '2022-04-01', {
        'properties': {'roleDefinitionId': f'{sub}{auth}/roleDefinitions/{role}',
                       'principalId': principal, 'principalType': principal_type}})


def grant_controller(config, principal, *, remove=False):
    # VM Contributor includes NICs, subnet/LB pool joins and storage account listKeys.
    roles = [(config['rg_id'], 'Virtual Machine Contributor', '9980e02c-c2be-4d73-94e8-173b1dc7cf3c')]
    # The group and the external metrics identity survive teardown.
    if 'monitoring' in config and not config['monitoring'].get('central'):
        roles.append((config['monitoring']['identity_id'], 'Managed Identity Operator', 'f1a07417-d97a-45cb-824c-7a7467783830'))
    if not remove:
        roles.append((config['identity_id'], 'Managed Identity Operator', 'f1a07417-d97a-45cb-824c-7a7467783830'))
        roles.append((config['dns'], 'Private DNS Zone Contributor', 'b12aa53e-6015-4669-85d0-8515ebb3ae7f'))
        domains = ['server', 'peer', 'service']
        if 'worker_ca' in config or 'extension_pool' in config:
            domains.extend(['edge', 'worker'])
        roles.extend((f"{config['vault_id']}/keys/tenon-{domain}", 'Key Vault Crypto User',
                      '12338af0-0e69-4776-bea7-57ae8d297424') for domain in domains)
    if config['defer_grants']:
        action = 'remove' if remove else 'assign'
        print(f'Controller identity {principal}: {action} externally:', file=sys.stderr)
        for scope, name, _ in roles:
            print(f'  {name}: {scope}', file=sys.stderr)
        return
    for scope, name, role in roles:
        try:
            grant(config, scope, principal, role, remove=remove)
        except AzureError as exc:
            if not remove or exc.status != 403:
                raise
            print(f'{exc}; remove {name} for {principal} on {scope} externally', file=sys.stderr)
