"""Withdraw one fabric destination while Blip and Mortise still serve its owners."""

import time
from uuid import UUID

from . import guest, node


TENANTS = '/apis/tenon.io/v1/tenontenants/'
API = 'compute.tenon.io/v1alpha1'
COMPUTE = '/apis/' + API + '/'
NODE = 'compute.tenon.io/node'
DRAIN = 'compute.tenon.io/drain'
SLOT = 'azure.tenon.io/slot'


def preconditions(meta):
    if not meta.get('uid') or not meta.get('resourceVersion'):
        raise RuntimeError('missing Blip object identity')
    return {k: meta[k] for k in ('uid', 'resourceVersion')}


def live(obj, name):
    m = (obj or {}).get('metadata') or {}
    if m.get('name') != name or m.get('deletionTimestamp') or not m.get('uid'):
        raise RuntimeError(f'missing or deleting Blip registration: {name}')
    return m


def ready(pool):
    return ('compute.tenon.io/blip' in pool['metadata'].get('finalizers', [])
            and (pool.get('status') or {}).get('phase') == 'Ready')


class Blip:
    def __init__(self, request, items, current, storage_gib):
        self.request, self.items, self.current = request, items, current
        self.storage_gib = storage_gib

    def host(self, name):
        key = 'blip-host-' + name
        tenant = self.request(TENANTS + key)
        m = live(tenant, key)
        uid, a = m['uid'], m.get('annotations') or {}
        projection = self.request(COMPUTE + 'blipnodenetworks/' + name)
        projection_meta = live(projection, name)
        dest = projection['spec']['host']
        labels = m.get('labels') or {}
        if (str(UUID(uid)) != uid or a.get('blip.tenon.io/uid') != uid
                or a.get('blip.tenon.io/fabric') != 'default/host/' + name
                or labels.get('blip.tenon.io/infrastructure') != 'true' or 'mortise.tenon.io/execution' in labels
                or set(tenant['spec']) - {'cell', 'limits', 'throughput'}
                or projection_meta.get('labels', {}).get(NODE) != name
                or dest['name'] != name or dest['uid'] != uid):
            raise RuntimeError('unexpected Blip infrastructure tenant or network projection')
        base = '/tenants/' + uid + COMPUTE
        host = self.request(base + 'bliphosts/' + name)
        meta = live(host, name)
        if (meta.get('labels', {}).get(NODE) != name or host['spec']['address'] != dest['address']
                or dest['address'] != a.get('blip.tenon.io/address')):
            raise RuntimeError('unexpected Blip host identity')
        return base, meta

    def conditional(self, base, resource, meta, write):
        # The pool and drain mark share one infrastructure tenant. Bind the
        # write to the exact version of the other object, even on HTTP replay.
        read = dict(apiVersion=API, resource=resource, name=meta['name'],
                    resourceVersion=preconditions(meta)['resourceVersion'])
        self.current()
        self.request(base.removesuffix(COMPUTE) + '/apis/tenon.io/v1/transactions',
                     dict(reads=[read], writes=[dict(apiVersion=API, **write)]), method='POST')

    def mark(self, base, meta, value, disk=None):
        patch = {'metadata': dict(preconditions(meta), annotations={DRAIN: value})}
        if disk:
            self.conditional(base, 'diskpools', disk,
                             dict(resource='bliphosts', name=meta['name'], verb='patch', patch=patch))
        else:
            self.current()
            self.request(base + 'bliphosts/' + meta['name'], patch)

    def pool(self, base, req):
        # The deployment pins --blip-storage in every executor's config and
        # uses it to size the OS disk. Status reports *usable* capacity only.
        if not node.valid_storage(self.storage_gib):
            raise RuntimeError('invalid pinned Blip storage size')
        pools = list(self.items(base + 'diskpools'))
        if not pools:
            return None
        name = req['node']
        pool = pools[0]
        m, spec = pool['metadata'], pool.get('spec') or {}
        if (len(pools) != 1 or m['name'] != name or m.get('labels', {}).get(NODE) != name
                or spec.get('layout', 'Linear') != 'Linear' or spec.get('devices') != [{'sizeGiB': self.storage_gib}]):
            raise RuntimeError('expected a single managed Blip slab of the pinned size')
        # The initial add-host pool predates the slot. A new slot may only
        # finish its own creation, including after a lost transaction reply.
        owner = m.get('annotations', {}).get(SLOT)
        prior = req.get('restore')
        if prior and m['uid'] == prior['blip']['pool'] and owner in (None, prior['uid']):
            return pool
        if owner != req['uid'] and (req['action'] == 'Enroll' or owner is not None):
            raise RuntimeError('unexpected Blip DiskPool owner')
        return pool

    def mirrored(self, base, *, stopped=None):
        # The fabric controller projects the same UID-pinned ring in each
        # infrastructure tenant. A Ready phase can lag a peer restart or a
        # replacement slab, so match every acknowledgement to its live owner.
        peers = {}
        for snapshot in self.items(base + 'snapshots'):
            meta, status = snapshot['metadata'], snapshot.get('status') or {}
            layout = status.get('striping') or {}
            slots = layout.get('slots') or []
            uid = meta.get('labels', {}).get('blip.tenon.io/stripe-uid', meta.get('uid'))
            name = meta['name']
            if (snapshot.get('spec') or {}).get('striping') is None:
                raise RuntimeError(f'cannot discard single-copy Blip snapshot {name}')
            if (not uid or layout.get('uid') != uid or not status.get('origin')
                    or status['origin'] != layout.get('source') or len(slots) < 3
                    or len({s['node'] for s in slots}) != len(slots)
                    or layout.get('phase') not in (('Ready', 'Degraded') if stopped else ('Ready',))):
                raise RuntimeError(f'waiting for mirrored Blip snapshot {name}')
            for slot in slots:
                host = slot['node']
                if host == stopped:
                    continue  # its two neighbours must still serve both mirrors
                if host not in peers:
                    target, h = self.host(host)
                    obj = self.request(target + 'bliphosts/' + host)
                    st = obj.get('status') or {}
                    pools = list(self.items(target + 'diskpools'))
                    if (obj['metadata']['uid'] != h['uid'] or not st.get('ready') or not st.get('session')
                            or not (st.get('storage') or {}).get('striping') or len(pools) != 1 or not ready(pools[0])):
                        raise RuntimeError(f'waiting for stripe host {host}')
                    peers[host] = st['session'], live(pools[0], host)['uid']
                session, pool = peers[host]
                ack = (status.get('hosts') or {}).get(host) or {}
                if (slot.get('offline') or slot.get('session') != session or not slot.get('generation')
                        or ack.get('shard') != slot['generation'] or ack.get('shardPool') != pool
                        or ack.get('phase') not in ('Stored', 'Ready', 'Hydrating', 'Copying')):
                    raise RuntimeError(f'waiting for snapshot {name} on {host}')

    def retiring(self, req):
        pin = req['resources']['blip']
        base, meta = self.host(req['node'])
        mark = f"azurevm/handoff/{req['uid']}/{req['vmID']}"
        if (base != pin['base'] or meta['uid'] != pin['host'] or meta.get('annotations', {}).get(DRAIN) != mark
                or self.pool(base, req)['metadata']['uid'] != pin['pool']):
            raise RuntimeError('Blip drain target changed before retirement')
        self.empty(base, False)
        self.mirrored(base, stopped=req['node'])

    def restore(self, base, meta, req):
        name = meta['name']
        pool = self.pool(base, req)
        if not pool:
            # Create only. Blip must initialize a fresh UID; never reuse the
            # retired UID, or publish capacity on the agent's behalf.
            obj = dict(apiVersion=API, kind='DiskPool',
                       metadata=dict(name=name, labels={NODE: name}, annotations={SLOT: req['uid']}),
                       spec=dict(layout='Linear', devices=[dict(sizeGiB=self.storage_gib)]))
            self.conditional(base, 'bliphosts', meta, dict(resource='diskpools', verb='create', object=obj))
        else:
            disk = pool['metadata']
            if req.get('restore'):
                # A blank disk cannot reuse an established UID. The successor
                # finalizes the old pool, then initializes a new one normally.
                if disk['uid'] == req['restore']['blip']['pool']:
                    if not disk.get('deletionTimestamp'):
                        self.conditional(base, 'bliphosts', meta,
                                         dict(resource='diskpools', verb='delete', name=name, preconditions=preconditions(disk)))
                    raise RuntimeError('waiting for old Blip DiskPool finalization')
                if disk.get('annotations', {}).get(SLOT) != req['uid']:
                    raise RuntimeError('unexpected replacement Blip DiskPool')
                if ready(pool):
                    self.mirrored(base)
            if not disk.get('deletionTimestamp') and ready(pool):
                return self.mark(base, meta, None, disk)
        raise RuntimeError('waiting for regrown Blip DiskPool readiness')

    def resume(self, req):
        # Only after the successor passed its fenced service inventory. A
        # repair may also be taking over an interrupted removal of this VM.
        base, meta = self.host(req['node'])
        mark = meta.get('annotations', {}).get(DRAIN)
        prior = req.get('restore')
        if prior:
            pin = prior['blip']
            if (prior['name'] != req['node'] or base != pin['base'] or meta['uid'] != pin['host']
                    or req['uid'] == prior['uid']):
                raise RuntimeError('unexpected Blip replacement target')
            if mark is None:
                # A lost reply after uncordon requires proof of the new disk.
                disk = self.pool(base, req)
                if not disk or disk['metadata']['uid'] == pin['pool'] or not ready(disk):
                    raise RuntimeError('missing replacement Blip DiskPool')
                return self.mirrored(base)
            ours = mark == f"azurevm/handoff/{prior['uid']}/{prior['vmID']}"
        elif mark is None:
            return
        else:
            parts = mark.split('/')
            ours = (len(parts) == 4 and parts[:2] == ['azurevm', 'remove'] and parts[2] != req['uid']
                    and all(str(UUID(value)) == value for value in parts[2:]))
        if not ours:
            raise RuntimeError('unexpected Blip drain owner')
        return self.restore(base, meta, req)

    def empty(self, base, remove):
        # One infrastructure tenant per host. Include every namespace and
        # terminating objects; do not infer teardown from a capacity summary.
        for pool in self.items(base + 'virtualmachinepools'):
            st = pool.get('status') or {}
            if st.get('healthy') is not False or st.get('parked') != 0 or st.get('claimed') != 0:
                raise RuntimeError('waiting for Blip pool capacity withdrawal')
        kinds = ['sandboxattempts', 'virtualmachineclaims', 'virtualmachines', 'networkinterfaces', 'volumes']
        if remove:
            # Includes image imports, captures, stripe sources and shards.
            # Only their owner/GC can decide they are no longer required.
            kinds.append('snapshots')
        for kind in kinds:
            for _ in self.items(base + kind):
                raise RuntimeError(f'waiting for Blip {kind} to drain')

    def drain(self, req, report, authorize, run, op, beat):
        name, remove = req['node'], not req.get('replace')
        base, meta = self.host(name)
        mark = f"azurevm/{'remove' if remove else 'handoff'}/{req['uid']}/{req['vmID']}"
        owner = meta.get('annotations', {}).get(DRAIN)
        if owner is not None and owner != mark:
            raise RuntimeError('unexpected Blip drain owner')
        pool = self.pool(base, req)
        disk = pool['metadata'] if pool else None
        # Persist the exact destination before any writes. A lost DELETE
        # response must never turn into permission to retire another pool.
        prior = report.get('blip') or {}
        pin = dict(base=base, host=meta['uid'], pool=disk['uid'] if disk else prior.get('pool', ''))
        if prior and pin != prior:
            raise RuntimeError('Blip drain target changed')
        if not prior:
            if (not beat or base != '/tenants/' + beat['tenantUID'] + COMPUTE or beat.get('hostUID') != pin['host']
                    or not disk or beat.get('poolUID') != pin['pool']):
                raise RuntimeError('Blip drain target differs from health projection')
            if not remove:
                self.mirrored(base)
            authorize(blip=pin)
        # Mortise grants an automatic withdrawal a bounded window. A claim can
        # race its sample. Undo our own mark only while the exact original disk
        # is still live; persist the refusal first so a takeover cannot retire it.
        if remove and 'withdrawUntil' in req and disk and not disk.get('deletionTimestamp'):
            if (report.get('declined') or time.time() >= req['withdrawUntil']
                    or any(self.items(base + 'virtualmachineclaims'))
                    or any(self.items(base + 'sandboxattempts'))
                    or any((p.get('status') or {}).get('claimed') for p in self.items(base + 'virtualmachinepools'))
                    # The stripe controller evacuates projected mirrors only
                    # after seeing our removal mark. The source is not movable.
                    or any((s.get('spec') or {}).get('striping') is None
                           or not s['metadata'].get('labels', {}).get('blip.tenon.io/stripe-uid')
                           for s in self.items(base + 'snapshots'))):
                if not report.get('declined'):
                    authorize(declined=True)
                if owner:
                    self.mark(base, meta, None, disk)
                return False
        if report.get('declined'):
            raise RuntimeError('Blip withdrawal target changed after refusal')
        if not owner:
            self.mark(base, meta, mark, disk)
            raise RuntimeError('waiting for Blip admissions to stop')

        def recheck():
            self.empty(base, remove)
            target, fresh = self.host(name)
            if (target != base or fresh['uid'] != meta['uid'] or fresh.get('annotations', {}).get(DRAIN) != mark):
                raise RuntimeError('Blip drain target changed during guest command')
            return fresh

        self.empty(base, remove)
        if not remove:
            if not disk or disk.get('deletionTimestamp') or not ready(pool):
                raise RuntimeError('expected healthy Blip DiskPool before replacement')
            # After a lost stop reply the departing shard can be offline.
            # Persist success before the stop; still check every survivor.
            self.mirrored(base, stopped=name if report.get('mirrored') else None)
            if not report.get('mirrored'):
                authorize(mirrored=True)
        elif disk:
            if disk.get('deletionTimestamp'):
                raise RuntimeError('waiting for Blip DiskPool finalization')
            if not ready(pool):
                raise RuntimeError('expected the managed, healthy Blip DiskPool')
            run(guest.empty_pool(pool))
            fresh = recheck()
            # Blip serializes finalization with allocation and refuses to
            # dismantle a pool with any durable thin device reservation.
            self.conditional(base, 'bliphosts', fresh,
                             dict(resource='diskpools', verb='delete', name=name, preconditions=preconditions(disk)))
            raise RuntimeError('waiting for Blip DiskPool finalization')
        run(guest.drain(name, op, remove))
        recheck()
        if remove and list(self.items(base + 'diskpools')):
            raise RuntimeError('Blip DiskPool appeared during stop')
        if not remove:
            return pin
