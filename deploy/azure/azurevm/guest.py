"""Idempotent, per-instance guest actions. Ordering and recovery are owned by Mortise."""

from pathlib import Path
from uuid import UUID

from . import node


UNITS = {'node': 'tenon-node', 'coordinator': 'tenon-coordinator', 'mortise': 'mortise',
         'azurevm': 'azurevm', 'blip': 'blip'}


def components(name, temporary=False, voter=False):
    if temporary:
        return ('mortise', 'azurevm', 'node', 'coordinator')
    if voter:
        return ('node', 'coordinator')
    return {'tenon': ('node',), 'mortise': ('mortise', 'azurevm'), 'blip': ('blip',)}[node.slot_id(name)[0]]


def artifact(component):
    return 'tenon' if component in ('node', 'coordinator') else component


def enrollment_certificates(config, slot, run):
    """Request every leaf for this VM in one invocation of its fenced runner."""
    role, ordinal = node.slot_id(slot)
    bootstrap = config.get('genesis')
    if bootstrap and (role != 'tenon' or ordinal + 1 not in node.VOTERS):
        raise ValueError('expected a bootstrap voter slot')
    roles = node.tenon_roles(config, ordinal) if role == 'tenon' else {}
    if bootstrap or role == 'mortise':
        member = f'mortise-{1000 + ordinal}' if bootstrap else slot
        roles['azurevm/client'] = ('service', ['azurevm:executor'])
        roles['mortise/client'] = ('service', ['mortise:' + member])
        if not bootstrap and 'extension_pool' in config:
            roles.update(node.mortise_roles(node.private_ip(slot)))
    elif role == 'blip':
        roles['blip/worker'] = ('worker', ['blip:' + slot])
        roles['blip/client'] = ('service', ['blip:' + slot])
    return node.certificates(config, roles, run)


def fence(instance, sequence, op):
    # Run Command may be delivered after the submitter has lost its lease.
    # Check both the physical VM and the monotonically increasing slot journal.
    return f'''set +x
test "$(curl -fsS -H Metadata:true --noproxy '*' 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text')" = {instance}
install -d -m 0755 /opt/tenon
cd /opt/tenon
exec 9>lock
flock -x 9
if [ -f sequence ]; then
    read -r seq uid < sequence
    [[ $seq -lt {sequence} || ( $seq -eq {sequence} && $uid = {op} ) ]]
fi
echo '{sequence} {op}' > sequence.tmp
mv -f sequence.tmp sequence
running() {{
    local pid
    pid=$(systemctl show -p MainPID --value "$1")
    [ "$pid" -gt 0 ] || return 1
    if [[ $1 = azurevm ]]; then
        sha256sum "/proc/$pid/cwd/../azurevm" | cut -d' ' -f1
    else
        sha256sum "/proc/$pid/exe" | cut -d' ' -f1
    fi
}}
'''


def observe(name, temporary=False):
    leaves = []
    script = ''
    for component in components(name, temporary):
        unit = UNITS[component]
        script += f'systemctl is-active --quiet {unit}\nsha=$(running {unit})\necho {component} "$sha"\n'
        if component == 'node':
            leaves.extend(['tenon/node', 'tenon/server'])
        elif component == 'coordinator':
            leaves.append('tenon/coordinator')
        else:
            leaves.append(component + '/client')
    # Record the actual minimum expiry even after a lost installation response.
    return f'''expires=9223372036854775807
for leaf in {' '.join(leaves)}; do
    end=$(openssl x509 -noout -enddate -in "/etc/$leaf.crt")
    stamp=$(date -u -d "${{end#notAfter=}}" +%s)
    if ((stamp < expires)); then expires=$stamp; fi
done
echo expires "$expires"
''' + script


def parse(output, name, temporary=False):
    keys = set(components(name, temporary))
    rows = output.splitlines()[-len(keys)-1:]
    label, expires = rows[0].split()
    digests = {key: node.digest(value) for key, value in (line.split() for line in rows[1:])}
    if label != 'expires' or digests.keys() != keys:
        raise RuntimeError('incomplete guest inventory')
    return digests, int(expires)


def storage_id(ordinal):
    # A regrown or rejoined ordinal has a new ID. Never tombstone by ordinal.
    return f'''dir=/var/lib/tenon-node
id={1000 + ordinal}
if [ -e "$dir/generation" ]; then
    id=$(cat "$dir/generation")
    [[ $id =~ ^[0-9]+$ ]]
    dir=$dir/host-$id
fi
test -d "$dir"
if [ -e "$dir/id" ]; then id=$(cat "$dir/id"); fi
echo "$id"
'''


def services(name, temporary=False):
    return [UNITS[c] for c in components(name, temporary) if c != 'coordinator']


def stop_voter():
    # The persistent guard precedes the stop, including after power loss.
    return """dir=/etc/systemd/system/tenon-coordinator.service.d
mkdir -p "$dir"
printf '%s\n' '[Unit]' 'ConditionPathExists=!/opt/tenon/voter-fenced' > "$dir/fence.conf"
touch voter-fenced
sync
systemctl daemon-reload
systemctl disable --now tenon-coordinator
test "$(systemctl show -p ActiveState --value tenon-coordinator)" = inactive
test "$(systemctl show -p MainPID --value tenon-coordinator)" = 0
"""


def blip_guard(args):
    code = Path(__file__).with_name('blip_guard.py').read_text()
    return f"python3 -I - {args} <<'BLIP_GUARD'\n{code}\nBLIP_GUARD\n"


def empty_pool(pool):
    devices = pool['spec']['devices']
    if (len(devices) != 1 or set(devices[0]) != {'sizeGiB'}
            or type(devices[0]['sizeGiB']) is not int or devices[0]['sizeGiB'] < 1):
        raise RuntimeError('expected a single managed Blip slab')
    return blip_guard(f"running remove {UUID(pool['metadata']['uid'])} {devices[0]['sizeGiB']}")


def drain(name, op, remove=False, *, temporary=False):
    # A reboot between Drain and Retire must not put the old VM back in
    # service. Persist the boot guard before sending any stop requests.
    units = services(name, temporary)
    guard = f'''for unit in {' '.join(units)}; do
    dir=/etc/systemd/system/$unit.service.d
    mkdir -p "$dir"
    printf '%s\\n' '[Unit]' 'ConditionPathExists=!/opt/tenon/drained' > "$dir/tenon-handoff.conf"
done
systemctl daemon-reload
echo {op} > drained
sync
'''
    # A co-located voter is already fenced by the preceding transfer.
    stop = ''.join(f'''systemctl stop {unit}
test "$(systemctl show -p ActiveState --value {unit})" = inactive
test "$(systemctl show -p Result --value {unit})" = success
''' for unit in units)
    if 'blip' in units:
        # VMMs outlive the agent. Check again with admissions stopped, and
        # restore the agent if a guest or a disk appeared during the stop.
        empty = 'empty() {\n' + blip_guard('"$1" ' + ('remove' if remove else 'handoff')) + '}\n'
        return empty + 'empty running\n' + guard + stop + 'if ! empty stopped; then\n' + resume(name) + 'exit 1\nfi\nsync\n'
    return guard + stop + 'sync\n'


def resume(name):
    # Only run behind the successor's IMDS and operation fence. An interrupted
    # start is replayable, including on externally detached disks without a guard.
    return f'''rm -f drained
systemctl start {' '.join(reversed(services(name)))}
'''
