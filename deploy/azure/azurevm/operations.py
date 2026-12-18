"""Execute one immutable AzureOperation. No local rollout state or scheduling."""

from concurrent.futures import ThreadPoolExecutor
import re
import time
from uuid import UUID

from . import cloud, guest, monitoring, node


SIZE = r'Standard_[A-Z][A-Za-z]*[0-9][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*'


def monitor(settings):
    return monitoring.validate(dict(identity_id=settings['identityID'], client_id=settings['clientID'],
                                    write_url=settings['writeURL']))


def ownership(config, vm):
    meta = vm['metadata']
    return node.resources(config, meta['name'], vm['spec'].get('owner', meta['uid']))


def check_instance(vm, tags, disk, nic, instance):
    if (not tags.items() <= (vm.get('tags') or {}).items() or not instance
            or vm['properties']['vmId'] != instance or vm['tags'].get('tenon-installed') != instance):
        raise RuntimeError('unexpected VM identity or ownership')
    node.check_attachments(vm, disk, nic)
    node.check_detach(vm)


def check_shape(config, name, vm, size, zone):
    if name.startswith('mortise-') and not node.has_identity(config, vm):
        raise RuntimeError('missing controller identity')
    if vm['zones'] != [zone] or vm['properties']['hardwareProfile']['vmSize'] != size:
        raise RuntimeError('unexpected Azure VM size or zone')


def check(config, slots, ready, maintenance, seconds, *, leaving=None):
    storage, voters = [], {}
    for slot in slots:
        if slot['spec']['role'] != 'tenon':
            continue
        st = slot['status']
        name = slot['metadata']['name']
        if slot['metadata'].get('deletionTimestamp') or st.get('privateIP') != node.private_ip(name):
            raise RuntimeError('invalid storage binding')
        if st.get('voter'):
            voter = st['voter']
            if voter in voters or name == leaving or str(voter) != slot['spec']['zone']:
                raise RuntimeError('invalid voter ownership')
            voters[voter] = st['privateIP']
        if name != leaving:
            storage.append(st['privateIP'])
    if set(voters) != set(node.VOTERS) or len(set(storage)) != len(storage):
        raise RuntimeError('incomplete voter or storage inventory')
    expected = sorted(ip + ':7000' for ip in storage)
    probes = [(ip, 8080) for ip in storage] + [(ip, 8081) for ip in voters.values()]
    samples, first = 0, None
    with ThreadPoolExecutor(max_workers=24) as pool:
        while True:
            if not all(pool.map(lambda p: ready(*p), probes)):
                raise RuntimeError('waiting for node and coordinator readiness')
            report = maintenance()
            if not report['ready']:
                raise RuntimeError('waiting for all cells to recover')
            if len(report.get('members', [])) != config['cells'] or any(
                    sorted(cell) != expected for cell in report['members']):
                raise RuntimeError('Tenon membership does not match AzureVM slots')
            samples += 1
            now = time.monotonic()
            if first is None:
                first = now
            if samples >= 3 and now - first >= max(2, seconds):
                return {'samples': samples}
            time.sleep(1)


def check_handoff(tags, disk, nic, vm_id):
    drive = cloud.get_resource(disk, node.DISK_API, tags) if disk else None
    interface = cloud.get_resource(nic, cloud.NETWORK, tags)
    if interface['properties']['virtualMachine']['id'].lower() != vm_id.lower():
        raise RuntimeError('NIC belongs to a different VM')
    if not disk:
        return {'nic': interface['properties']['resourceGuid']}
    if (drive.get('managedBy') or '').lower() != vm_id.lower():
        raise RuntimeError('disk belongs to a different VM')
    return {'disk': drive['properties']['uniqueId'], 'nic': interface['properties']['resourceGuid']}


def retire(vm_id, tags, disk, nic, instance, resources):
    # A retried retirement must match the instance and attachments captured at drain.
    vm = cloud.arm('GET', vm_id, cloud.COMPUTE)
    if vm is not None:
        check_instance(vm, tags, disk, nic, instance)
        if vm['properties']['provisioningState'] != 'Deleting':
            if check_handoff(tags, disk, nic, vm_id) != resources:
                raise RuntimeError('attachments changed after drain')
            cloud.arm('DELETE', vm_id, cloud.COMPUTE)
        wait_deleted(vm_id, cloud.COMPUTE)
    return {'retired': instance}


def wait_deleted(rid, api):
    for _ in range(180):
        if cloud.arm('GET', rid, api) is None:
            return
        time.sleep(5)
    raise TimeoutError(f'waiting for deletion of {rid}')


def release(vm_id, tags, disk, nic, resources):
    if cloud.arm('GET', vm_id, cloud.COMPUTE) is not None:
        raise RuntimeError('retired VM still exists')
    # Validate both before deleting either. Azure names can be reused: pin
    # each resource by its provider-assigned identity as well as our tags.
    def state(key, rid, api, field):
        obj = cloud.arm('GET', rid, api)
        if obj is None:
            return None  # A prior attempt already disposed of this resource.
        props = obj['properties']
        if (not tags.items() <= (obj.get('tags') or {}).items() or not resources.get(key)
                or props[field] != resources[key] or obj.get('managedBy') or obj.get('managedByExtended')
                or props.get('virtualMachine') or props.get('privateEndpoint')):
            raise RuntimeError(f'refusing to release replaced or attached {key}')
        return props['provisioningState']

    targets = []
    if nic:
        targets.append(('nic', nic, cloud.NETWORK, 'resourceGuid'))
    if disk:
        targets.append(('disk', disk, node.DISK_API, 'uniqueId'))
    pending = [target for target in targets if state(*target)]
    for target in pending:
        # The other delete may have taken minutes. Refresh ownership immediately
        # before submission; the Azure client revalidates the operation claim.
        _, rid, api, _ = target
        current = state(*target)
        if current is None:
            continue
        if current != 'Deleting':
            cloud.arm('DELETE', rid, api)
        wait_deleted(rid, api)


def valid_size(size):
    return len(size) <= 64 and re.fullmatch(SIZE, size)


def retire_member(slot, n, report, run, recovered, authorize, withdraw, remove):
    name, ip = slot['metadata']['name'], slot['status']['privateIP']
    member = report.get('storageID')
    if not report.get('authorized'):
        recovered()
        member = int(run(guest.storage_id(n)))
    # A retry after partial fan-out must target exactly the same ID, even if
    # the guest no longer serves. Do not stop it until every cell has recovered.
    if not member or member < 1000 or member % 1000 != n:
        raise RuntimeError('invalid storage retirement authorization')
    if not report.get('authorized'):
        authorize(storageID=member)
    # A removed node immediately rejects API requests, before the next LB
    # health probe. Stop sending it new connections while it still serves.
    withdraw()
    remove(member, ip + ':7000')
    recovered(leaving=name)


def transfer(config, slots, source, req, report, run, fence, recovered, authorize):
    voter, target = req['voter'], req['target']
    dest = next((vm for vm in slots if vm['metadata']['name'] == target['name']), None)
    if not dest or dest['metadata'].get('deletionTimestamp'):
        raise RuntimeError('voter target changed')
    st = dest['status']
    if (voter not in node.VOTERS or source['status'].get('voter') != voter or st.get('voter')
            or dest['metadata']['uid'] != target['uid'] or st['vmID'] != target['vmID'] or st['machine'] != target['name']
            or dest['spec']['poolUID'] != req['poolUID'] or dest['spec']['zone'] != str(voter)
            or dest['spec']['role'] != 'tenon' or st['privateIP'] != node.private_ip(target['name'])):
        raise RuntimeError('voter target changed')
    tags, rid, disk, nic = ownership(config, dest)
    vm = cloud.get_resource(rid, cloud.COMPUTE, tags)
    check_instance(vm, tags, None if st.get('osDisk') == node.LOCAL else disk, nic, st['vmID'])
    prefix = fence(st['vmID'])
    def start(command):
        return cloud.run_command(rid, prefix + command)
    if not report.get('authorized'):
        if st.get('monitoring'):
            cfg = monitor(st['monitoring'])
            start(monitoring.install(dict(config, voter=True, monitoring=cfg), target['name']))
        recovered()
        authorize()
    # DNS discovery is not a fence. The old process must be durably stopped
    # before even issuing credentials for a new owner of this Paxos identity.
    run(guest.stop_voter())
    node.point_voter(config, voter, st['privateIP'], source['status']['privateIP'])
    node.start_voter(config, voter, st['running']['node'], start)
    source['status'].pop('voter')
    st['voter'] = voter
    recovered()
    return {'voter': voter}


def binding(req, slots):
    name, uid, size = req['node'], req['uid'], req['size']
    role, n = node.slot_id(name)
    action = req['action']
    if action not in ('Enroll', 'Drain', 'Retire', 'Release') and not (action == 'Transfer' and role == 'tenon'):
        raise ValueError('unknown Azure operation')
    temporary = bool(req.get('temporary'))
    slot = next((vm for vm in slots if vm['metadata']['name'] == name), None)
    if not slot:
        raise ValueError('missing AzureVM binding')
    meta, status = slot['metadata'], slot.get('status') or {}
    spec = slot['spec']
    if (not uid or meta['uid'] != uid or meta.get('deletionTimestamp') or spec['role'] != role
            or not req.get('poolUID') or req['poolUID'] != spec['poolUID'] or req['zone'] != spec['zone']
            or (role == 'tenon' and req['zone'] != str(1 + n % 3))
            or size != spec['size'] or not valid_size(size) or req.get('osDisk') != spec.get('osDisk')
            or req['instanceUID'] != spec['instanceUID'] or temporary != bool(spec.get('owner'))
            or (temporary and (role != 'tenon' or spec['owner'] != f'seed-{n}'))
            or (action not in ('Transfer', 'Enroll') and (not req.get('remove') or status.get('voter')))
            or req.get('vmID') != status.get('vmID') or req.get('machine') != status.get('machine')):
        raise ValueError('stale or invalid slot identity')
    if req.get('osDisk') and req['osDisk'] != node.LOCAL:
        raise ValueError('unknown OS disk placement')
    if action == 'Enroll':
        if status.get('vmID'):
            raise RuntimeError('already enrolled')
    elif not status.get('vmID') or req['machine'] != name or status['privateIP'] != node.private_ip(name):
        raise ValueError('missing instance or unexpected address')
    return slot, role, n


def enroll(config, req, role, resources, fence, blip):
    name, size = req['node'], req['size']
    temporary = bool(req.get('temporary'))
    tags, vm_id, disk, nic = resources
    if req.get('monitoring'):
        config['monitoring'] = monitor(req['monitoring'])
    release = req['release']
    pinned = {c: node.digest(release[guest.artifact(c)]) for c in guest.components(name, temporary)}
    if not temporary:
        inputs = release['assets'] if role == 'blip' else release
        expected = inputs.get(role + 'Install')
        if expected is not None and expected != node.install_digest(role):
            raise RuntimeError('installer files do not match enrollment release')
        config.update({guest.artifact(c) + '_sha': sha for c, sha in pinned.items()})
        if role == 'blip':
            config['assets'] = release['assets']
        instance = node.ensure_node(config, name, size, req['uid'], fence=fence)
    vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags)
    if temporary:
        instance = vm['properties']['vmId']
    check_instance(vm, tags, disk, nic, instance)
    check_shape(config, name, vm, size, req['zone'])
    result = dict(vmID=instance, machine=vm_id.split('/')[-1], privateIP=node.private_ip(name))
    if req.get('osDisk') == node.LOCAL:
        result['osDisk'] = node.LOCAL
    if req.get('monitoring'):
        if not config.get('central') and not node.has_identity(config['monitoring'], vm):
            raise RuntimeError('missing monitoring identity')
        result['monitoring'] = req['monitoring']
    output = cloud.run_command(vm_id, fence(instance) + guest.observe(name, temporary))
    running, expires = guest.parse(output, name, temporary)
    if running != pinned:
        raise RuntimeError('running components do not match enrollment release')
    if role == 'blip':
        blip.resume(req)
    return dict(result, running=running, expires=expires)


def execute(config, operation, slots, ready, maintenance, authorize, remove, blip):
    req = operation['spec']['request']
    name, action = req['node'], req['action']
    if operation['metadata']['name'] != name:
        raise ValueError('invalid AzureOperation target')
    op = UUID(operation['metadata']['uid']).hex
    sequence = int(req['sequence'])
    slot, role, n = binding(req, slots)
    config = dict(config, zone=req['zone'])
    local = req.get('osDisk') == node.LOCAL
    if local:
        node.local_size(req['size'], config['storage_gib'] if role == 'blip' else 0)
        config['osDisk'] = node.LOCAL
    tags, vm_id, disk, nic = ownership(config, slot)
    status = slot.get('status') or {}
    if status.get('osDisk') == node.LOCAL or (action == 'Enroll' and local):
        disk = None

    def fence(instance):
        return guest.fence(str(UUID(instance)), sequence, op)

    if action == 'Enroll':
        return enroll(config, req, role, (tags, vm_id, disk, nic), fence, blip)

    instance = status['vmID']
    if action == 'Retire':
        resources = req['resources']
        if role == 'blip' and resources.get('blip'):
            blip.retiring(req)
        return retire(vm_id, tags, disk, nic, instance, {k: resources[k] for k in ('disk', 'nic') if k in resources})
    if action == 'Release':
        release(vm_id, tags, disk, nic, req['resources'])
        return {'released': instance}
    vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags)
    check_instance(vm, tags, disk, nic, instance)
    check_shape(config, name, vm, req['size'], req['zone'])
    prefix = fence(instance)

    def run(command):
        return cloud.run_command(vm_id, prefix + command)

    def recovered(*, leaving=None):
        return check(config, slots, ready, maintenance, 2, leaving=leaving)

    report = operation['status']
    if action == 'Transfer':
        return transfer(config, slots, slot, req, report, run, fence, recovered, authorize)
    resources = check_handoff(tags, disk, nic, vm_id)
    if role == 'blip':
        beat = status.get('blip') or {}
        now = time.time()
        if not report.get('authorized') and (beat.get('vmID') != instance or not beat.get('tenantUID')
                or not beat.get('since') or not beat['since'] <= beat.get('at', 0) <= now + 2
                or beat['at'] <= now - 30 or beat.get('expires', 0) <= now):
            raise RuntimeError('missing fresh Blip readiness')
        pin = blip.drain(req, report, authorize, run, op, beat)
        if pin is False:
            return {'declined': instance}
        if pin:
            resources['blip'] = pin
    else:
        def withdraw():
            node.ensure_nic(config, nic, tags, name, withdrawing=True)

        if role == 'tenon':
            retire_member(slot, n, report, run, recovered, authorize, withdraw, remove)
        else:
            withdraw()
        run(guest.drain(name, op, True, temporary=bool(req.get('temporary'))))
    return {'drained': instance, 'resources': resources}
