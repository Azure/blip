"""Execute one immutable AzureOperation. No local rollout state or scheduling."""

from concurrent.futures import ThreadPoolExecutor
import re
import time
from uuid import UUID

from . import cloud, guest, monitoring, node


SIZE = r'Standard_[A-Z][A-Za-z]*[0-9][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*'


def ordinal(name):
    return node.slot_id(name)[1]


def ownership(config, name, uid):
    n = ordinal(name)
    return node.resources(config, name, f'seed-{n}' if name in guest.SEEDS else uid)


def physical_id(vm_id, name):
    parent, slot = vm_id.rsplit('/', 1)
    if not re.fullmatch(slot + r'(?:-[0-9a-f]{32})?', name):
        raise ValueError('unexpected physical VM name')
    return parent + '/' + name


def inventory(config):
    url = f"{cloud.ARM}{config['rg_id']}/providers/Microsoft.Compute/virtualMachines?api-version={cloud.COMPUTE}"
    result = {}
    while url:
        if not url.startswith(cloud.ARM + '/'):
            raise ValueError('invalid inventory continuation')
        page, _ = cloud.request(cloud.ARM, 'GET', url)
        for vm in page['value']:
            if (vm.get('tags') or {}).get('tenon-deploy') == config['vault']:
                result[vm['name']] = vm
        url = page.get('nextLink')
    return result


def check_instance(vm, tags, disk, nic, instance):
    if (not tags.items() <= (vm.get('tags') or {}).items() or not instance
            or vm['properties']['vmId'] != instance or vm['tags'].get('tenon-installed') != instance):
        raise RuntimeError('unexpected VM identity or ownership')
    node.check_attachments(vm, disk, nic)
    node.check_detach(vm)


def check_shape(config, name, vm, size, zone):
    if name in guest.SEEDS and not node.has_identity(config, vm):
        raise RuntimeError('missing controller identity')
    if vm['zones'] != [zone] or vm['properties']['hardwareProfile']['vmSize'] != size:
        raise RuntimeError('unexpected Azure VM size or zone')


def check(config, slots, ready, maintenance, seconds, count=None, *, leaving=None):
    actual = inventory(config)
    nodes, blips = {}, {}
    missing = []
    for slot in slots:
        st = slot.get('status') or {}
        if not st.get('machine'):
            continue
        meta = slot['metadata']
        name = meta['name']
        if meta.get('deletionTimestamp') or slot['spec']['role'] != name.partition('-')[0]:
            raise RuntimeError('invalid or deleting slot')
        tags, vm_id, disk, nic = ownership(config, name, meta['uid'])
        if st.get('osDisk') == node.LOCAL:
            disk = None
        rid = physical_id(vm_id, st['machine'])
        vm = actual.pop(st['machine'], None)
        if vm is None:
            # A paged list can lag a recent create or tag write. An Attach
            # intent is durable: do not issue one for a still-existing VM.
            if cloud.arm('GET', rid, cloud.COMPUTE) is not None:
                raise RuntimeError('waiting for Azure inventory to converge')
            missing.append(meta)
        else:
            check_instance(vm, tags, disk, nic, st['vmID'])
            check_shape(config, name, vm, slot['spec']['size'], slot['spec']['zone'])
            if st.get('monitoring') and not node.has_identity({'identity_id': st['monitoring']['identityID']}, vm):
                raise RuntimeError('missing monitoring identity on ' + name)
        if st['privateIP'] != node.private_ip(name):
            raise RuntimeError('unexpected AzureVM address')
        nodes[name] = st['privateIP']
        if slot['spec']['role'] == 'blip' and name != leaving:
            blips[name] = st
    if (actual or not set(guest.SEEDS) <= nodes.keys() or (count is not None and len(nodes) != count)
            or len(set(nodes.values())) != len(nodes)):
        raise RuntimeError('Azure and Tenon slot inventories disagree')
    if missing:
        return {'missing': missing[0]['name'], 'uid': missing[0]['uid']}

    # Check the snapshot on admission. Mortise checks the latest projection
    # again at the end of recovery, which can outlast several renewals.
    sample = time.time()
    for name, st in blips.items():
        beat = st.get('blip') or {}
        if (not beat.get('tenantUID') or beat.get('vmID') != st['vmID']
                or not 0 < beat.get('since', 0) <= beat.get('at', 0) <= sample < beat.get('expires', 0)):
            raise RuntimeError(f'waiting for Blip readiness on {name}')

    storage = [ip for name, ip in nodes.items() if name.startswith('tenon-') and name != leaving]
    expected = sorted(ip + ':7000' for ip in storage)
    probes = [(ip, 8080) for ip in storage] + [(ip, 8081) for ip in node.SEEDS]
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


def check_handoff(tags, disk, nic, vm_id, *, resize=None):
    drive = cloud.get_resource(disk, node.DISK_API, tags) if disk else None
    interface = cloud.get_resource(nic, cloud.NETWORK, tags)
    if interface['properties']['virtualMachine']['id'].lower() != vm_id.lower():
        raise RuntimeError('NIC belongs to a different VM')
    if not disk:
        return {'nic': interface['properties']['resourceGuid']}
    if (drive.get('managedBy') or '').lower() != vm_id.lower():
        raise RuntimeError('disk belongs to a different VM')
    if resize and not node.premium_size(resize) and drive['sku']['name'] == 'Premium_LRS':
        raise RuntimeError(f'{resize} does not advertise Premium SSD support for the retained OS disk')
    return {'disk': drive['properties']['uniqueId'], 'nic': interface['properties']['resourceGuid']}


def retire(vm_id, tags, disk, nic, instance, resources):
    # Handoffs use a distinct physical VM name. A retried retirement must
    # still match the old instance and both attachments captured at drain.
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


def attach(config, slot, size, tags, vm_id, disk, nic, op, resources=None):
    if cloud.arm('GET', vm_id, cloud.COMPUTE) is not None:
        raise RuntimeError('previous VM still exists')
    name = f'{slot}-{op}'
    rid = vm_id.rsplit('/', 1)[0] + '/' + name
    tags = dict(tags, **{'tenon-operation': op})
    owned = {k: tags[k] for k in ('tenon-deploy', 'tenon-uid')}
    vm = cloud.get_resource(rid, cloud.COMPUTE, tags, optional=True)
    if vm is None:
        drive = cloud.get_resource(disk, node.DISK_API, owned)
        interface = cloud.get_resource(nic, cloud.NETWORK, owned)
        if drive.get('managedBy') or interface['properties'].get('virtualMachine'):
            raise RuntimeError('waiting for disk and NIC detach')
        if resources and (resources['disk'] != drive['properties']['uniqueId'] or
                          resources['nic'] != interface['properties']['resourceGuid']):
            raise RuntimeError('attachments changed during handoff')
        body = node.vm_body(config, name, slot, size, tags, nic, disk_id=disk)
        cloud.arm('PUT', rid, cloud.COMPUTE, body)
        vm = cloud.get_resource(rid, cloud.COMPUTE, tags)
    node.check_attachments(vm, disk, nic)
    node.check_detach(vm)
    check_shape(config, slot, vm, size, config['zone'])
    instance = vm['properties']['vmId']
    if vm['tags'].get('tenon-installed') != instance:
        cloud.arm('PATCH', rid, cloud.COMPUTE, {'tags': {**vm['tags'], 'tenon-installed': instance}})
        vm = cloud.get_resource(rid, cloud.COMPUTE, tags)
    check_instance(vm, tags, disk, nic, instance)
    return rid, instance


def valid_size(size):
    return len(size) <= 64 and re.fullmatch(SIZE, size)


def retire_member(config, slots, ready, maintenance, authorize, remove, report, slot, run):
    name, ip = slot['metadata']['name'], slot['status']['privateIP']
    n = ordinal(name)
    member = report.get('storageID')
    if not report.get('authorized'):
        verdict = check(config, slots, ready, maintenance, 2)
        if verdict.get('missing'):
            return verdict
        member = int(run(guest.storage_id(n)))
    # A retry after partial fan-out must target exactly the same ID, even if
    # the guest no longer serves. Do not stop it until every cell has recovered.
    if not member or member < 1000 or member % 1000 != n:
        raise RuntimeError('invalid storage retirement authorization')
    if not report.get('authorized'):
        authorize(storageID=member)
    # A removed node immediately rejects API requests, before the next LB
    # health probe. Stop sending it new connections while it still serves.
    tags, _, _, nic = ownership(config, name, slot['metadata']['uid'])
    node.ensure_nic(config, nic, tags, name, withdrawing=True)
    remove(member, ip + ':7000')
    if check(config, slots, ready, maintenance, 2, leaving=name).get('missing'):
        raise RuntimeError('missing VM during storage retirement')


def execute(config, operation, slots, ready, maintenance, authorize, remove, blip):
    req = operation['spec']['request']
    action = req['action']
    op = UUID(operation['metadata']['uid']).hex
    sequence = int(req['sequence'])
    if action == 'Check':
        return check(config, slots, ready, maintenance, req['seconds'], req['count'])
    name, uid, size = req['node'], req['uid'], req['size']
    n = ordinal(name)
    role = name.partition('-')[0]
    seed = name in guest.SEEDS
    slot = next(vm for vm in slots if vm['metadata']['name'] == name)
    meta, status = slot['metadata'], slot.get('status') or {}
    spec = slot['spec']
    if (not uid or meta['uid'] != uid or meta.get('deletionTimestamp') or spec['role'] != role
            or not req.get('poolUID') or req['poolUID'] != spec['poolUID'] or req['zone'] != spec['zone']
            or (role == 'tenon' and req['zone'] != str(1 + n % 3))
            or size != spec['size'] or not valid_size(size) or not valid_size(req.get('newSize', size))
            or (seed and req.get('remove')) or (action == 'Release' and not req.get('remove'))
            or req.get('vmID') != status.get('vmID') or req.get('machine') != status.get('machine')):
        raise ValueError('stale or invalid slot identity')
    config = dict(config, zone=req['zone'])
    local = req.get('osDisk') == node.LOCAL
    if req.get('osDisk') and not local:
        raise ValueError('unknown OS disk placement')
    if local:
        config['osDisk'] = node.LOCAL
        node.local_size(req.get('newSize', size), config['storage_gib'] if role == 'blip' else 0)
    if req.get('monitoring'):
        m = req['monitoring']
        config['monitoring'] = monitoring.validate(dict(identity_id=m['identityID'], client_id=m['clientID'],
                                                       write_url=m['writeURL']))
    tags, vm_id, disk, nic = ownership(config, name, uid)
    base = vm_id
    if status.get('osDisk') == node.LOCAL or (action == 'Enroll' and local):
        disk = None
    instance = status.get('vmID')
    if action != 'Enroll':
        if not instance or status['privateIP'] != node.private_ip(name):
            raise ValueError('missing instance or unexpected address')
        vm_id = physical_id(vm_id, req['machine'])
    if action == 'Cleanup':
        old = req['cleanup']
        previous = physical_id(base, old['machine'])
        if disk or previous == vm_id or not old.get('disk'):
            raise ValueError('invalid old disk cleanup')
        # Only the operation following a successful recovery barrier may
        # dispose of the pinned managed disk. The NIC is already in use.
        current = cloud.get_resource(vm_id, cloud.COMPUTE, tags)
        check_instance(current, tags, None, nic, instance)
        release(previous, tags, ownership(config, name, uid)[2], None, old)
        return {'cleaned': old['disk']}
    if action == 'Retire':
        resources = req['resources']
        if local and role == 'blip':
            blip.retiring(req)
        return retire(vm_id, tags, disk, nic, instance, {k: resources[k] for k in ('disk', 'nic') if k in resources})
    if action == 'Release':
        release(vm_id, tags, disk, nic, req['resources'])
        return {'released': instance}
    result = {}
    script = ''
    if action in ('Stage', 'Enroll'):
        pinned = {c: node.digest(req['release'][guest.artifact(c)]) for c in guest.components(name)}
        config.update({guest.artifact(c) + '_sha': sha for c, sha in pinned.items()})
    if action == 'Attach' and local:
        if role == 'blip' and not (req.get('resources') or {}).get('blip'):
            raise RuntimeError('cannot replace Blip without a verified snapshot handoff')
        if cloud.arm('GET', vm_id, cloud.COMPUTE) is not None:
            raise RuntimeError('previous VM still exists')
        for component in guest.components(name):
            config[guest.artifact(component) + '_sha'] = node.digest(req['expected'][component])
        instance = node.ensure_node(config, name, req.get('newSize', size), tags['tenon-uid'],
                                    operation=op, handoff=req.get('resources'),
                                    fence=lambda vm: guest.fence(str(UUID(vm)), sequence, op))
        vm_id = base + '-' + op
        vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags)
        check_instance(vm, tags, None, nic, instance)
        check_shape(config, name, vm, req.get('newSize', size), req['zone'])
    elif action == 'Attach':
        if not disk:
            raise ValueError('cannot reattach local NVMe')
        vm_id, instance = attach(config, name, req.get('newSize', size), tags, vm_id, disk, nic, op,
                                 req.get('resources'))
        script = guest.resume(name)
    else:
        vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags, optional=True)
        if action == 'Enroll':
            if instance or status.get('machine'):
                raise RuntimeError('refusing to re-enroll an existing slot')
            if seed:
                if not vm:
                    raise RuntimeError('missing bootstrap seed')
                instance = vm['properties']['vmId']
            else:
                instance = node.ensure_node(config, name, size, uid,
                                            fence=lambda vm: guest.fence(str(UUID(vm)), sequence, op))
                vm = cloud.get_resource(vm_id, cloud.COMPUTE, tags)
            result['provisioned'] = not seed
        elif vm is None:
            return {'missing': name, 'uid': uid}
        check_instance(vm, tags, disk, nic, instance)
        check_shape(config, name, vm, size, req['zone'])

    prefix = guest.fence(str(UUID(instance)), sequence, op)

    def run(command):
        return cloud.run_command(vm_id, prefix + command)

    if action in ('Enroll', 'Attach'):
        result.update(vmID=instance, machine=vm_id.split('/')[-1], privateIP=node.private_ip(name))
        if local:
            result['osDisk'] = node.LOCAL
        if req.get('monitoring'):
            if not node.has_identity(config['monitoring'], vm):
                raise RuntimeError('missing monitoring identity')
            script += 'systemctl is-active --quiet blip-host\nsystemctl is-active --quiet blip-agent\n'
            result['monitoring'] = req['monitoring']
    elif action == 'Stage':
        script = guest.stage(config, name)
    elif action in ('Activate', 'Drain', 'Renew'):
        if action == 'Activate' and req['component'] not in guest.components(name):
            raise ValueError('invalid component for slot')
        report = operation['status']
        if action == 'Drain':
            target = req.get('newSize', size)
            if not disk and not local and not req.get('remove'):
                raise ValueError('cannot reattach local NVMe')
            if local and seed and req['expected']['node'] != req['expected']['coordinator']:
                raise RuntimeError('finish the Tenon release before replacement')
            resources = check_handoff(tags, disk, nic, vm_id, resize=target if not local and target != size else None)
        if action == 'Drain' and req.get('remove') and role == 'tenon':
            missing = retire_member(config, slots, ready, maintenance, authorize, remove, report, slot, run)
            if missing:
                return missing
        # Recheck on takeover if the target still serves. Once its data path is
        # down the same operation must be able to finish, even without readiness.
        elif (not report.get('authorized') or role != 'tenon' or
              (ready(status['privateIP'], 8080) and (not seed or ready(status['privateIP'], 8081)))):
            # An already authorized retry may be resuming a stopped Blip.
            stopped = name if role == 'blip' and report.get('authorized') else None
            verdict = check(config, slots, ready, maintenance, 2, leaving=stopped)
            if verdict.get('missing'):
                return verdict
            if action != 'Drain' or role != 'blip':
                authorize()
        if action == 'Drain':
            if role == 'blip':
                pin = blip.drain(req, report, authorize, run, op, status.get('blip'))
                if pin is False:
                    return {'declined': instance}
                if local:
                    resources['blip'] = pin
            else:
                if role == 'mortise' and req.get('remove'):
                    # Stop routing ACP requests here before stopping the worker.
                    node.ensure_nic(config, nic, tags, name, withdrawing=True)
                run(guest.drain(name, op, req.get('remove')))
            return {'drained': instance, 'resources': resources}
        if action == 'Renew':
            script = guest.renew(config, name, op, run)
        else:
            component = req['component']
            script = guest.activate(component, req['expected'][component], req['sha'], op)
    else:
        raise ValueError('unknown Azure operation')
    output = run(script + guest.observe(name))
    running, expires = guest.parse(output, name)
    if action == 'Enroll' and running != pinned:
        raise RuntimeError('running components do not match enrollment release')
    if action == 'Renew' and expires <= time.time() + 30 * 86400:
        raise RuntimeError('service certificates were not renewed')
    if action == 'Activate' and running != {**req['expected'], component: req['sha']}:
        if (component != 'azurevm' or running != req['expected'] or
                f'restored {op}' not in output.splitlines()):
            raise RuntimeError('unexpected running component digest')
        result['restored'] = True
    if (action in ('Renew', 'Stage') or (action == 'Attach' and (local or not req.get('repair')))) and running != req['expected']:
        raise RuntimeError('unexpected running component after maintenance')
    if role == 'blip' and action in ('Attach', 'Enroll'):
        blip.resume(req)
    result.update(running=running, expires=expires)
    return result
