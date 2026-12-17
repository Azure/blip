#!/usr/bin/env python3
"""Trace a Sandbox placement with a platform kubeconfig (read-only)."""

import argparse
import hashlib
import json
import re
import subprocess
import sys


def read(tenant, namespace, *keys):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', tenant):
        sys.exit('Expected a tenant UID')
    path = f'/tenants/{tenant}/apis/tenon.io/v1/transactions'
    reads = [dict(apiVersion='compute.tenon.io/v1alpha1', namespace=namespace,
                  resource=resource, name=name) for resource, name in keys]
    # kubectl's raw POST is called create. There are no writes in this transaction.
    result = subprocess.run(['kubectl', '--request-timeout=15s', 'create', '--raw', path, '-f', '-'],
                            input=json.dumps({'reads': reads}), text=True, stdout=subprocess.PIPE)
    if result.returncode:
        sys.exit(f'Could not read {tenant}/{namespace}; check platform use and get permissions')
    return [row.get('object') for row in json.loads(result.stdout)['reads']]


def show(kind, obj):
    if not obj:
        print(kind, 'absent')
        return
    meta = obj['metadata']
    fields = {k: meta[k] for k in ('name', 'uid', 'resourceVersion', 'deletionTimestamp', 'finalizers') if k in meta}
    status = obj.get('status') or {}
    for key in ('phase', 'reason', 'message', 'virtualMachine', 'node', 'address',
                'healthy', 'heartbeat', 'parked', 'backlog'):
        if key in status:
            fields[key] = status[key]
    if kind in ('SandboxPlacement', 'SandboxAttempt'):
        fields['phase'] = obj['spec'].get('phase')
        for pin in ('readyClaimUID', 'claimUID'):
            if pin in obj['spec']:
                fields[pin] = obj['spec'][pin]
    print(kind, json.dumps(fields))


def diagnose(origin, namespace, name):
    keys = [('sandboxes', name), ('sandboxplacements', name)]
    box, placement = read(origin, namespace, *keys)
    show('Sandbox', box)
    show('SandboxPlacement', placement)
    if not placement:
        if not box:
            sys.exit('No Sandbox or placement found')
        print('No offer recorded. Check Sandbox reason, scheduler ownership and eligible pool capacity.')
        return
    offer = placement['spec']['offer']
    uid, number, dest = offer['sandbox'], offer['attempt'], offer['destination']
    if offer['origin'] != origin or (box and uid != box['metadata']['uid']):
        sys.exit('Placement belongs to another Sandbox lifetime; retry after cleanup')
    digest = hashlib.sha256(f'{origin}/{uid}/{number}'.encode()).hexdigest()
    key = 'sb-' + digest[:48]
    print(f'Attempt {number} in {dest}/default: {key}')
    attempt, claim, pool = read(dest, 'default', ('sandboxattempts', key),
                                ('virtualmachineclaims', key), ('virtualmachinepools', offer['pool']))
    if read(origin, namespace, *keys) != [box, placement]:
        sys.exit('Origin changed during inspection; rerun for current placement')
    if attempt and attempt['spec'].get('offer') != offer:
        sys.exit('Attempt does not match the offer; check scheduler logs')
    pinned = placement['spec'].get('readyClaimUID')
    if pinned and attempt and attempt['spec'].get('claimUID') != pinned:
        sys.exit('Attempt does not match the original Ready claim; check scheduler logs')
    if claim:
        meta = claim['metadata']
        if (not attempt or meta.get('annotations', {}).get('compute.tenon.io/sandbox-attempt') != key
                or attempt['spec'].get('claimUID', meta['uid']) != meta['uid']):
            sys.exit('Claim identity mismatch; check scheduler logs')
    show('SandboxAttempt', attempt)
    show('VirtualMachineClaim', claim)
    show('VirtualMachinePool', pool)
    if placement['spec']['phase'] == 'Failed':
        print('Placement lost. Recover the original storage before deleting this Sandbox.')
    elif placement['spec']['phase'] in ('Closing', 'Closed'):
        print('Closing offer. Check claim release, save progress and finalizers before retirement.')
    elif not claim:
        print('No claim observed. Check destination pool, quota and scheduler delivery logs.')
    elif (claim.get('status') or {}).get('phase') != 'Ready':
        print('Claim not Ready. Check the claim message and pool controller on the destination.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tenant_uid')
    parser.add_argument('sandbox')
    parser.add_argument('-n', '--namespace', default='default')
    args = parser.parse_args()
    diagnose(args.tenant_uid, args.namespace, args.sandbox)
