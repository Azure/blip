"""Black-box tenant tests for ./smoke.sh tenants.

    tenants.py CERT_DIR PORT [AGGREGATE_PORT PROXY_PORT]
    tenants.py CERT_DIR PORT restart   # same data and certificates
    tenants.py CERT_DIR PORT stripe-write|stripe-read   # four-cell dev node

The extra ports exercise watches on other nodes. Omit both for a dev node.
"""

import http.client
import json
from pathlib import Path
import ssl
import subprocess
import sys
import time


api = '/apis/tenon.io/v1/'
tenants = api + 'tenontenants'
trds = api + 'tenonresourcedefinitions'
transactions = api + 'transactions'
namespaces = api + 'tenonnamespaces'
widgets = '/apis/example.org/v1/namespaces/default/widgets'
headers = {'X-Remote-User': 'alice', 'X-Remote-Group': 'system:masters'}
cell = {'Tenon-Scope': 'cell/2'}


def connection(directory, port, name='client'):
    ctx = ssl.create_default_context(cafile=directory / 'ca.crt')
    ctx.load_cert_chain(directory / (name + '.crt'), directory / (name + '.key'))
    return http.client.HTTPSConnection('127.0.0.1', int(port), context=ctx, timeout=10)


def exchange(conn, path, body=None, *, h=None, method=None):
    method = method or ('POST' if body is not None else 'GET')
    media = 'application/merge-patch+json' if method == 'PATCH' else 'application/json'
    conn.request(method, path, json.dumps(body) if body is not None else None,
                 {'Content-Type': media, **(h or {})})
    response = conn.getresponse()
    if response.status == 429:
        assert response.getheader('Retry-After') == '1', response.headers
    return response.status, response.read()


def request(conn, path, body=None, *, h=None, status=None, method=None):
    code, data = exchange(conn, path, body, h=h, method=method)
    ok = code == status if status else 200 <= code < 300
    assert ok, (method or ('GET' if body is None else 'POST'), path, code, data[:1000])
    return json.loads(data) if data else None


def scope(uid):
    return {'Tenon-Scope': 'tenant/' + uid}


def default_namespace(admin, uid=None):
    # Registration can commit before the local routing cache sees the new UID.
    h = scope(uid) if uid else None
    deadline = time.monotonic() + 5
    while True:
        code, data = exchange(admin, namespaces, {'metadata': {'name': 'default'}}, h=h)
        if code == 201:
            return
        assert uid and code == 403 and json.loads(data)['message'] == 'unknown tenant' and time.monotonic() < deadline, (code, data)
        time.sleep(.05)


def registration(name, bundle=None, **spec):
    if bundle:
        spec['frontProxy'] = {'caBundle': bundle, 'allowedNames': ['front-proxy-client']}
    obj = {'apiVersion': 'tenon.io/v1', 'kind': 'TenonTenant', 'metadata': {'name': name}}
    if spec:
        obj['spec'] = spec
    return obj


def definition(plural, kind, **spec):
    return {'apiVersion': 'tenon.io/v1', 'kind': 'TenonResourceDefinition',
            'metadata': {'name': plural + '.example.org'},
            'spec': {'group': 'example.org', 'scope': 'Namespaced',
                     'names': {'plural': plural, 'kind': kind},
                     'versions': [{'name': 'v1', 'served': True}], **spec}}


def watch(conn, h=None, prefix=''):
    query = '?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&timeoutSeconds=30'
    conn.request('GET', prefix + widgets + query, headers=h or {})
    stream = conn.getresponse()
    assert stream.status == 200, stream.read()
    return stream


def events(stream):
    while True:
        ev = json.loads(stream.readline())
        if ev['type'] == 'BOOKMARK':
            return
        assert ev['type'] == 'ADDED', ev
        yield ev


def live(stream):
    while True:
        ev = json.loads(stream.readline())
        if ev['type'] != 'BOOKMARK':
            return ev


def disconnected(stream):
    # Revocation must interrupt an open connection well before timeoutSeconds.
    until = time.monotonic() + 5
    try:
        while stream.readline():
            assert time.monotonic() < until, 'revoked watch still open'
    except (http.client.IncompleteRead, ConnectionError, ssl.SSLError):
        pass
    assert time.monotonic() < until, 'watch ended only at timeout'


def delete_tenant(admin, name):
    path = tenants + '/' + name
    obj = request(admin, path, method='DELETE')
    assert obj['metadata']['deletionTimestamp'], obj
    until = time.monotonic() + 30
    while True:
        code, data = exchange(admin, path)
        if code == 404:
            return
        assert code == 200 and time.monotonic() < until, (path, code, data)
        time.sleep(0.1)


def usage(admin, h, objects):
    until = time.monotonic() + 15
    while True:
        code, data = exchange(admin, '/tenon/usage', h=h)
        if code == 200 and json.loads(data)['objects'] == objects:
            return json.loads(data)['bytes']
        assert code in (200, 503) and time.monotonic() < until, (objects, code, data)
        time.sleep(0.1)


def quotas(admin):
    # No spec or credentials: placement is automatic and only delegation is needed.
    obj = request(admin, tenants, registration('bare'))
    assert obj['spec']['cell'] in (1, 2), obj
    h = scope(obj['metadata']['uid'])
    request(admin, tenants + '/bare', {'spec': {'cell': 0}}, method='PATCH', status=422)
    assert usage(admin, h, 0) == 0
    path = '/apis/example.org/v1/blobs'
    request(admin, trds, definition('blobs', 'Blob', scope='Cluster'), h=h)
    blob = {'metadata': {'name': 'one'}, 'spec': {'data': 'x' * 1024}}
    request(admin, path, blob, h=h)
    request(admin, tenants + '/bare', {'spec': {'limits': {'objects': 2, 'storageMB': 1}}}, method='PATCH')
    size = usage(admin, h, 2)
    assert size > 1024, size

    # Leaders sample independently. Undo a successful probe while the limit propagates.
    until = time.monotonic() + 15
    while True:
        code, data = exchange(admin, path, {'metadata': {'name': 'extra'}}, h=h)
        if code == 403:
            assert 'objects' in json.loads(data)['message'], data
            break
        assert code in (201, 503) and time.monotonic() < until, (code, data)
        if code == 201:
            request(admin, path + '/extra', h=h, method='DELETE')
        time.sleep(0.2)
    # This key's leader may still have a fresh report from before the create.
    # Make the *growth* alone exceed one MB, even if that report says zero.
    patch = {'spec': {'data': blob['spec']['data'] + 'x' * 1_000_001}}
    until = time.monotonic() + 15
    while True:
        code, data = exchange(admin, path + '/one', patch, h=h, method='PATCH')
        if code == 403:
            assert 'storageMB' in json.loads(data)['message'], data
            break
        assert code == 503 and time.monotonic() < until, (code, data[:500])
        time.sleep(0.2)
    assert request(admin, path + '/one', h=h)['spec'] == blob['spec']
    request(admin, path + '/one', h=h, method='DELETE')
    assert 0 < usage(admin, h, 1) < size
    delete_tenant(admin, 'bare')


def watch_limits(admin, ids, direct, connect):
    def limit(n):
        policy = {'maxWatches': n} if n else None
        request(admin, tenants + '/alpha', {'spec': {'throughput': policy}}, method='PATCH')

    prefix = '/tenants/' + ids['alpha']
    h = scope(ids['alpha'])
    probe = widgets + '?watch=true&timeoutSeconds=1'
    with watch(connect('direct/user'), prefix=prefix) as mtls:
        assert len(list(events(mtls))) == 2
        # Delegation shares the direct watch's slot for alpha, but not for beta.
        limit(1)
        request(admin, probe, h=h, status=429)
        with watch(connect(), scope(ids['beta'])) as peer:
            assert len(list(events(peer))) == 2
        limit(2)
        with watch(connect(), h) as delegated:
            assert len(list(events(delegated))) == 2
            request(direct, prefix + probe, status=429)
            limit(1)
            request(direct, prefix + widgets + '/two', {'spec': {'watched': True}}, method='PATCH')
            for stream in (mtls, delegated):
                assert live(stream)['object']['spec']['watched']
    limit(None)


def throughput(admin, uid, direct, clients, connect, mtls):
    path = tenants + '/alpha'
    prefix = '/tenants/' + uid
    policy = {'weight': 8, 'maxReadsInFlight': 950, 'maxWritesInFlight': 300, 'maxQueued': 1024,
              'requestsPerSecond': 1, 'burst': 5, 'storagePercent': 70}
    patch = {'spec': {'throughput': policy}}
    request(admin, path, {'spec': {'throughput': {'unknown': 8}}}, method='PATCH', status=422)
    write = {'apiVersion': 'tenon.io/v1', 'resource': 'tenontenants', 'verb': 'patch',
             'name': 'alpha', 'patch': {'spec': {'throughput': {'burst': 4}}}}
    request(admin, transactions, {'writes': [write]}, status=422)
    # Even the tenant's wildcard role cannot change its platform registration.
    request(clients['alpha'], transactions, {'writes': [dict(write, patch=patch)]}, h=headers, status=404)

    uploader = connect('direct/user')
    sock = direct.sock
    obj = request(admin, path, patch, method='PATCH')
    assert obj['spec']['throughput'] == policy, obj
    # Five admissions: two transactions, watch setup, a miss and a GET. Switching
    # to write admission and delivering watch events cost no extra tokens.
    reads = [{'apiVersion': 'example.org/v1', 'resource': 'widgets', 'namespace': 'default',
              'name': name} for name in ('one', 'two')]
    update = dict(reads[1], verb='patch', patch={'spec': {'rated': True}})
    refill = time.monotonic() + 1
    request(uploader, prefix + transactions, {'reads': reads})
    with watch(connect(), scope(uid)) as stream:
        assert len(list(events(stream))) == 2
        request(uploader, prefix + transactions, {'writes': [update]})
        assert live(mtls)['object']['spec']['rated']
    request(clients['alpha'], widgets + '/missing', h=headers, status=404)
    request(direct, prefix + widgets)

    # A slow run may span a refill. Allow at most one extra success per elapsed second.
    until = time.monotonic() + 5
    for conn, target, h, body in ((admin, widgets, scope(uid), None), (direct, prefix + widgets, {}, None),
                                  (clients['alpha'], widgets, headers, None),
                                  (uploader, prefix + transactions, {}, {'reads': reads})):
        while True:
            code, data = exchange(conn, target, body, h=h)
            if code == 429:
                break
            assert code == 200 and refill <= time.monotonic() < until, (target, h, code, data)
            refill += 1
        if conn is admin:
            # Republish the registration while the bucket is empty. Neither
            # metadata nor an unrelated queue limit should grant a new burst.
            request(admin, path, {'metadata': {'labels': {'updated': 'yes'}},
                                  'spec': {'throughput': {'maxQueued': 64}}}, method='PATCH')
    # An early HTTP/1.1 refusal with a body must tell the client to reconnect.
    assert uploader.sock is None and direct.sock is sock
    request(clients['beta'], widgets, h=headers)

    # Changing only the burst refills the bucket: retry the refused transaction.
    request(admin, path, {'spec': {'throughput': {'burst': 1}}}, method='PATCH')
    retry = request(uploader, prefix + transactions, {'reads': reads})
    assert retry['reads'][1]['object']['spec']['rated']
    request(admin, path, {'spec': {'throughput': None}}, method='PATCH')
    request(direct, prefix + widgets)
    assert direct.sock is sock


def fleet(admin, nonzero, proxy):
    # Fleet reservations and platform inventory transactions belong to cell zero.
    addresses = '/apis/example.org/v1/addresses'
    managed = definition('addresses', 'Address', scope='Cluster', managed=True, indexes=[
        {'name': 'ip', 'fields': ['spec.ip'], 'unique': True, 'fleetUnique': True}])
    request(proxy, trds, managed, h=headers, status=403)
    request(admin, trds, managed, h=nonzero, status=422)
    request(admin, trds, managed)
    a, b = [scope(request(admin, tenants, registration(n, cell=0))['metadata']['uid'])
            for n in ('pool-a', 'pool-b')]
    for h in (a, b):
        request(admin, trds, managed, h=h)
    read = {'apiVersion': 'tenon.io/v1', 'resource': 'tenontenants', 'name': 'pool-a', 'platform': True}
    txn = request(admin, transactions, {'reads': [read]}, h=a)
    assert scope(txn['reads'][0]['object']['metadata']['uid']) == a, txn
    write = {'apiVersion': 'example.org/v1', 'resource': 'widgets', 'namespace': 'default',
             'verb': 'patch', 'name': 'one', 'patch': {'spec': {'unexpected': True}}}
    err = request(admin, transactions, {'reads': [read], 'writes': [write]}, h=nonzero, status=400)
    assert 'cross cells' in err['message'], err
    assert 'unexpected' not in request(admin, widgets + '/one', h=nonzero)['spec']

    guest = {'metadata': {'name': 'guest'}, 'spec': {'ip': '10.0.0.1'}}
    request(admin, addresses, guest, h=a)
    request(admin, addresses, guest, h=b, status=409)
    assert not request(admin, addresses + '?fieldSelector=spec.ip%3D10.0.0.1', h=b)['items']
    request(admin, addresses + '/guest', h=a, method='DELETE')
    request(admin, addresses, guest, h=b)
    request(admin, addresses, guest, h=a, status=409)
    delete_tenant(admin, 'pool-b')  # leave the address for GC, then reuse the IP
    request(admin, addresses, guest, h=a)
    delete_tenant(admin, 'pool-a')
    request(admin, trds + '/addresses.example.org', method='DELETE')


def grant(admin, uid, user):
    h = scope(uid)
    request(admin, api + 'tenonroles', {'apiVersion': 'tenon.io/v1', 'kind': 'TenonRole',
            'metadata': {'name': 'admin'}, 'rules': [{'apiGroups': ['*'], 'resources': ['*'], 'verbs': ['*']}]}, h=h)
    request(admin, api + 'tenonrolebindings', {'apiVersion': 'tenon.io/v1', 'kind': 'TenonRoleBinding',
            'metadata': {'name': 'admin'}, 'roleRef': {'name': 'admin'},
            'subjects': [{'kind': 'User', 'name': user}]}, h=h)


def managed_widgets(admin, name, uid, client, managed):
    h = scope(uid)
    request(client, api[:-1], status=401)
    request(client, tenants, h=headers, status=404)
    request(client, api + 'tenonroles', h=headers, status=403)
    request(client, api[:-1], h={**headers, **h}, status=403)
    grant(admin, uid, 'k8s:alice')
    request(client, api + 'tenonroles', h={'X-Remote-User': 'bob'}, status=403)
    request(client, '/tenon/usage', h=headers, status=403)
    request(client, '/tenon/cells', h=headers, status=403)
    request(client, namespaces, {'metadata': {'name': 'default'}}, h=headers)
    request(client, trds, managed, h=headers, status=403)
    request(admin, trds, managed, h=h)
    path = trds + '/widgets.example.org'
    request(client, path, {'spec': {'managed': False}}, h=headers, method='PATCH', status=403)
    request(client, path, h=headers, method='DELETE', status=403)
    for item in ('one', 'two'):
        request(client, widgets, {'apiVersion': 'example.org/v1', 'kind': 'Widget', 'metadata': {'name': item},
                'spec': {'owner': name, 'tag': item}}, h=headers)
    read = {'apiVersion': 'example.org/v1', 'resource': 'widgets', 'namespace': 'default', 'index': 'tag', 'values': ['one']}
    txn = request(client, transactions, {'reads': [read]}, h=headers)
    assert [o['spec']['owner'] for o in txn['reads'][0]['items']] == [name], txn
    request(client, transactions, {'reads': [dict(read, platform=True)]}, h=headers, status=400)
    request(admin, transactions, {'reads': [dict(read, cell=0)]}, h=h, status=400)


def private_widgets(admin, uid, direct):
    # A tenant-defined, incompatible schema at exactly the managed GVR and key.
    prefix = '/tenants/' + uid
    grant(admin, uid, 'mtls:alice')
    request(direct, prefix + namespaces, {'metadata': {'name': 'default'}})
    local = definition('widgets', 'LocalWidget')
    schema = {'type': 'object', 'properties': {'spec': {'type': 'object', 'properties': {
        'tag': {'type': 'integer'}, 'owner': {'type': 'string'}}}}}
    local['spec']['versions'][0]['schema'] = {'openAPIV3Schema': schema}
    request(direct, prefix + trds, local)
    obj = {'metadata': {'name': 'one'}, 'spec': {'owner': 'private', 'tag': 'one'}}
    request(direct, prefix + widgets, obj, status=422)
    obj['spec']['tag'] = 1
    request(direct, prefix + widgets, obj)
    res = request(direct, prefix + widgets + '/one')
    assert res['kind'] == 'LocalWidget' and res['spec'] == obj['spec'], res


def check_scoped(items, ids):
    actual = [(e['tenantUID'], e['object']['spec']['owner'], e['object']['metadata']['name']) for e in items]
    expected = [(uid, name, key) for name, uid in ids.items() for key in ('one', 'two')]
    assert sorted(actual) == sorted(expected), items


def pagination(admin, a, b, ids):
    first = request(a, widgets + '?limit=1', h=headers)
    path = widgets + '?continue=' + first['metadata']['continue']
    request(b, path, h=headers, status=400)
    request(admin, path, h=cell, status=400)
    second = request(a, path, h=headers)
    assert sorted(o['metadata']['name'] for o in first['items'] + second['items']) == ['one', 'two']
    first = request(admin, widgets + '?limit=2', h=cell)
    assert first['kind'] == 'ScopedList' and len(first['items']) == 2, first
    path = widgets + '?limit=2&continue=' + first['metadata']['continue']
    request(admin, path, h={'Tenon-Scope': 'cell/1'}, status=400)
    request(admin, path, h=scope(ids['alpha']), status=400)
    second = request(admin, path, h=cell)
    assert first['metadata']['resourceVersion'] == second['metadata']['resourceVersion']
    assert not second['metadata'].get('continue'), second
    check_scoped(first['items'] + second['items'], ids)


def fixtures(directory):
    # All CAs have identical subjects. Use the smoke harness's cert helpers on a dev node too.
    subprocess.run(['bash', '-euc', r'''
        source "$1"
        ext='basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n'
        if [[ ! -f "$2/alpha/proxy.crt" ]]; then
            for ca in alpha beta replacement; do
                tenon_roots "$2/$ca" 1
                tenon_leaf "$2/$ca" proxy /CN=front-proxy-client ca "$ext"
            done
            tenon_leaf "$2/alpha" wrong /CN=other ca "$ext"
        fi
        for ca in direct rotated private; do
            tenon_roots "$2/$ca" 1
            tenon_leaf "$2/$ca" user /CN=alice/O=system:masters ca "$ext"
        done
        tenon_leaf "$2" reader /CN=reader ca "$ext"
    ''', 'fixtures', Path(__file__).with_name('lib.sh'), directory], check=True)


def main(directory, port, aggregate_port=None, proxy_port=None):
    def connect(name='client', on=port):
        return connection(directory, on, name)

    def rejected(name):
        try:
            request(connect(name), api[:-1], h=headers)
        except (ConnectionError, ssl.SSLError):
            return
        raise AssertionError('unexpectedly trusted ' + name)

    def ca(name):
        return (directory / name / 'ca.crt').read_text()

    admin = connect()
    if aggregate_port in ('stripe-write', 'stripe-read'):
        write = aggregate_port == 'stripe-write'
        for n in range(4):
            name = f'stripe-{n}'
            if write:
                request(admin, tenants, registration(name, cell=n))
            tenant = request(admin, tenants + '/' + name)
            assert tenant['spec']['cell'] == n, tenant
            h = scope(tenant['metadata']['uid'])
            usage(admin, h, 0 if write else 1)  # wait for this cell's recovery
            if write:
                request(admin, namespaces, {'metadata': {'name': name}}, h=h)
            obj = request(admin, namespaces + '/' + name, h=h)
            print(json.dumps([tenant, obj], sort_keys=True))
        return

    assert request(admin, '/tenon/cells') == {'cells': [0, 1, 2]}
    if aggregate_port == 'restart':
        # Rebuild the registry, private and managed schemas and watches from storage.
        # Platform readiness precedes independent tenant cache recovery.
        for n in (1, 2):
            until = time.monotonic() + 30
            while True:
                code, data = exchange(admin, widgets, h={'Tenon-Scope': f'cell/{n}'})
                if code == 200:
                    break
                assert (code == 503 and b'cell metadata is recovering' in data
                        and time.monotonic() < until), (n, code, data[:1000])
                time.sleep(.1)
        alpha = request(admin, tenants + '/alpha')
        uid = alpha['metadata']['uid']
        assert alpha['spec']['cell'] == 2, alpha
        rejected('alpha/proxy')
        rejected('direct/user')
        request(connect('beta/proxy'), widgets, h=headers, status=404)
        restored = request(connect('replacement/proxy'), widgets + '/one', h=headers)
        assert restored['spec'] == {'changed': True, 'tag': 'one', 'owner': 'alpha'}, restored
        assert request(connect('rotated/user'), '/tenants/' + uid + widgets + '/one') == restored
        private = request(admin, tenants + '/private')['metadata']['uid']
        assert request(admin, widgets + '/one', h=scope(private))['kind'] == 'LocalWidget'
        check_scoped(request(admin, widgets, h=cell)['items'], {'alpha': uid})
        check_scoped(list(events(watch(connect(), cell))), {'alpha': uid})
        for name in ('alpha', 'beta', 'private', 'other'):
            delete_tenant(admin, name)
        request(admin, trds + '/widgets.example.org', method='DELETE')
        assert not request(admin, tenants)['items']
        return

    fixtures(directory)
    request(admin, tenants, registration('bad-cell', cell=3), status=422)
    request(admin, tenants, registration('bad-limit', limits={'objects': -1}), status=422)
    for bad in ({'weight': 65}, {'maxReadsInFlight': 0}, {'maxWritesInFlight': 2**32},
                {'maxQueued': 0}, {'maxQueued': 1025}, {'maxQueued': 1.5},
                {'maxWatches': 0}, {'maxWatches': 4097}, {'maxWatches': 1.5},
                {'storagePercent': 101}, {'requestsPerSecond': 0}, {'requestsPerSecond': 1, 'burst': 1_000_000_001}):
        request(admin, tenants, registration('bad-throughput', throughput=bad), status=422)
    request(admin, tenants, registration('shared', ca('alpha'), clientCA=ca('alpha')), status=422)
    request(admin, tenants, registration('reserved', ca('.')), status=422)
    quotas(admin)

    ids, clients = {}, {}
    managed = definition('widgets', 'Widget', managed=True, indexes=[{'name': 'tag', 'fields': ['spec.tag'], 'unique': True}])
    rejected('direct/user')
    for name in ('alpha', 'beta'):
        rejected(name + '/proxy')
        extra = {'clientCA': ca('direct')} if name == 'alpha' else {}
        obj = request(admin, tenants, registration(name, ca(name), cell=2, **extra))
        ids[name] = obj['metadata']['uid']
        clients[name] = connect(name + '/proxy')
        managed_widgets(admin, name, ids[name], clients[name], managed)
    rejected('alpha/wrong')
    request(admin, tenants, registration('duplicate', ca('beta')), status=409)
    request(admin, tenants, registration('duplicate', clientCA=ca('alpha')), status=409)
    fleet(admin, scope(ids['alpha']), clients['alpha'])

    # Neither an O=system:masters cert nor proxy headers grant a direct client k8s:alice's role.
    prefix = '/tenants/' + ids['alpha']
    direct = connect('direct/user')
    request(direct, widgets, status=403)
    request(direct, '/tenants/' + ids['beta'] + widgets, status=403)
    request(direct, prefix + widgets, h=headers, status=403)
    request(admin, api + 'tenonrolebindings', {'metadata': {'name': 'direct'}, 'roleRef': {'name': 'admin'},
            'subjects': [{'kind': 'User', 'name': 'mtls:alice'}]}, h=scope(ids['alpha']))
    # A locality hint can identify peers only on a successful, explicitly requested point read.
    for target, opt_in, status in [(prefix + widgets + '/one', True, 200),
                                   (prefix + widgets + '/one', False, 200),
                                   (prefix + widgets, True, 200),
                                   (prefix + widgets + '/missing', True, 404),
                                   ('/tenants/' + ids['beta'] + widgets + '/one', True, 403)]:
        direct.request('GET', target, headers={'Tenon-Affinity': '1'} if opt_in else {})
        r = direct.getresponse()
        assert r.status == status, r.read()
        r.read()
        tags = r.getheader('Tenon-Affinity')
        if opt_in and status == 200 and target.endswith('/one'):
            assert tags and len(tags.split('.')) == 2 and all(0 < int(n) < 2**32 for n in tags.split('.')), tags
        else:
            assert tags is None, tags
    for path in ('/api', '/api/v1/namespaces', '/apis', '/version', '/openapi/v3'):
        request(direct, prefix + path)
        request(direct, path, status=403)
    for path in (prefix + '2/apis', prefix + '?x=/apis', prefix + prefix + '/apis'):
        request(direct, path, status=403)
    for client in (direct, admin):
        assert request(client, prefix + widgets + '/one')['spec']['owner'] == 'alpha'
        selected = request(client, prefix + widgets + '?fieldSelector=metadata.name%3Done')
        assert [(o['metadata']['name'], o['spec']['owner']) for o in selected['items']] == [('one', 'alpha')]
        for h in (cell, scope(ids['alpha']), scope(ids['beta'])):
            request(client, prefix + widgets, h=h, status=403)
    request(admin, '/tenants/*' + widgets, status=403)
    request(admin, widgets, h={**scope(ids['alpha']), 'tenon-scope': 'platform'}, status=403)
    reader = connect('reader')
    request(reader, '/tenon/cells', status=403)
    request(reader, widgets, h=cell, status=403)
    request(reader, prefix + '/apis', status=403)
    request(clients['alpha'], prefix + widgets, h=headers, status=403)

    # Both sides need a managed definition. Another cell sees only its own tenants.
    request(admin, widgets, status=404)
    request(admin, widgets, h=cell, status=404)
    request(admin, trds, definition('widgets', 'Widget'))
    request(admin, widgets, h=cell, status=404)
    request(admin, trds + '/widgets.example.org', method='DELETE')
    request(admin, trds, managed)
    request(admin, trds, h=cell, status=404)
    request(admin, widgets + '/one', h=cell, status=400)
    # The server rejects the scope before consuming this HTTP/1 request body.
    request(connect(), widgets, {}, h=cell, status=400)
    request(admin, widgets, h={'Tenon-Scope': 'cell/3'}, status=400)
    assert not request(admin, widgets)['items']
    private = request(admin, tenants, registration('private', clientCA=ca('private'), cell=2))['metadata']['uid']
    private_widgets(admin, private, connect('private/user'))
    other = request(admin, tenants, registration('other', cell=1))['metadata']['uid']
    request(admin, namespaces, {'metadata': {'name': 'default'}}, h=scope(other))
    request(admin, trds, managed, h=scope(other))
    request(admin, widgets, {'metadata': {'name': 'one'}, 'spec': {'owner': 'other', 'tag': 'one'}}, h=scope(other))
    items = request(admin, widgets, h={'Tenon-Scope': 'cell/1'})['items']
    assert [o['tenantUID'] for o in items] == [other], items
    pagination(admin, clients['alpha'], clients['beta'], ids)
    before = request(admin, '/tenon/admin/stats')['admission_refused']
    watch_limits(admin, ids, direct, connect)

    agg = watch(connect(on=aggregate_port or port), cell)
    check_scoped(list(events(agg)), ids)
    one = watch(connect('alpha/proxy', proxy_port or port), headers)
    initial = list(events(one))
    assert len(initial) == 2 and all('tenantUID' not in e and e['object']['spec']['owner'] == 'alpha' for e in initial)
    request(admin, widgets + '/one', {'spec': {'tag': 2}}, h=scope(private), method='PATCH')
    for name in ('beta', 'alpha'):
        request(clients[name], widgets + '/one', {'spec': {'changed': True}}, h=headers, method='PATCH')
        e = live(agg)
        assert e['type'] == 'MODIFIED' and e['tenantUID'] == ids[name] and e['object']['spec']['owner'] == name, e
    e = live(one)
    assert e['object']['spec']['owner'] == 'alpha' and 'tenantUID' not in e, e
    agg.close()

    # The direct watch must survive throughput changes and front-proxy rotation.
    mtls = watch(connect('direct/user'), prefix=prefix)
    assert len(list(events(mtls))) == 2
    throughput(admin, ids['alpha'], direct, clients, connect, mtls)
    after = request(admin, '/tenon/admin/stats')['admission_refused']
    assert after == {**before, 'watches': before['watches'] + 2, 'rate': before['rate'] + 4}, (before, after)
    for bundle in (ca('alpha') + ca('replacement'), ca('replacement')):
        request(admin, tenants + '/alpha', {'spec': {'frontProxy': {'caBundle': bundle}}}, method='PATCH')
        if ca('alpha') in bundle:
            request(connect('alpha/proxy'), widgets, h=headers)
        assert request(connect('replacement/proxy'), widgets + '/one', h=headers)['spec']['owner'] == 'alpha'
    rejected('alpha/proxy')
    disconnected(one)
    request(direct, prefix + widgets + '/two', {'spec': {'changed': True}}, method='PATCH')
    assert live(mtls)['object']['metadata']['name'] == 'two'
    for bundle in (ca('direct') + ca('rotated'), ca('rotated')):
        request(admin, tenants + '/alpha', {'spec': {'clientCA': bundle}}, method='PATCH')
        if ca('direct') in bundle:
            request(connect('direct/user'), prefix + widgets)
        assert request(connect('rotated/user'), prefix + widgets + '/one')['spec']['owner'] == 'alpha'
    rejected('direct/user')
    disconnected(mtls)

    agg = watch(connect(), cell)
    check_scoped(list(events(agg)), ids)
    delegated = watch(connect(), scope(ids['beta']))
    assert len(list(events(delegated))) == 2
    delete_tenant(admin, 'beta')
    for stream in (delegated, agg):
        expired = live(stream)
        assert expired['type'] == 'ERROR' and expired['object']['code'] == 410, expired
    rejected('beta/proxy')
    request(admin, widgets, h=scope(ids['beta']), status=403)
    check_scoped(request(admin, widgets, h=cell)['items'], {'alpha': ids['alpha']})
    fresh = request(admin, tenants, registration('beta', ca('beta'), cell=2))['metadata']['uid']
    assert fresh != ids['beta']
    request(connect('beta/proxy'), widgets, h=headers, status=404)
    request(connect('beta/proxy'), api + 'tenonroles', h=headers, status=403)
    assert usage(admin, scope(fresh), 0) == 0


if __name__ == '__main__':
    main(Path(sys.argv[1]), *sys.argv[2:])
