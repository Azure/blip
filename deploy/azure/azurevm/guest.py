"""Idempotent, per-instance guest actions. Ordering and recovery are owned by Mortise."""

from pathlib import Path
from uuid import UUID

from . import node


UNITS = {'node': 'tenon-node', 'coordinator': 'tenon-coordinator', 'mortise': 'mortise',
         'azurevm': 'azurevm', 'blip': 'blip'}
SEEDS = ('tenon-0', 'tenon-1', 'tenon-2')


def components(name):
    if name in SEEDS:
        return ('mortise', 'azurevm', 'node', 'coordinator')
    role = name.partition('-')[0]
    return ('node' if role == 'tenon' else role,)


def artifact(component):
    return 'tenon' if component in ('node', 'coordinator') else component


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


def observe(name):
    leaves = []
    script = ''
    for component in components(name):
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


def parse(output, name):
    keys = set(components(name))
    rows = output.splitlines()[-len(keys)-1:]
    label, expires = rows[0].split()
    digests = {key: node.digest(value) for key, value in (line.split() for line in rows[1:])}
    if label != 'expires' or digests.keys() != keys:
        raise RuntimeError('incomplete guest inventory')
    return digests, int(expires)


def stage(config, name):
    script = node.binary(config, name.partition('-')[0])
    if name in SEEDS:
        script += node.binary(config, 'mortise') + node.binary(config, 'azurevm')
        script += node.extract_controller(config['azurevm_sha'])
    return script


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


def activate(component, old, new, op):
    unit = UNITS[component]
    binary = artifact(component)
    script = f'''echo '{node.digest(new)}  releases/{new}/{binary}' | sha256sum --check --status
before=$(running {unit} || true)
[[ -z "$before" || "$before" = {node.digest(old)} || "$before" = {new} ]]
'''
    if component == 'azurevm':
        # The helper owns pending across power loss and restores the old bundle
        # if its replacement can't acknowledge a successful Tenon heartbeat.
        return script + f'''if [ "$before" != {new} ] && [ ! -f pending ] && [ ! -e failed-{op} ]; then
    echo '{op} {old} {new}' > pending.tmp
    mv pending.tmp pending
fi
if [ -f pending ]; then systemctl start azurevm-activate; fi
test ! -f pending
if [ -e failed-{op} ]; then echo 'restored {op}'; fi
'''
    return script + node.link(unit, new) + f'''if [ "$before" != {new} ]; then
    systemctl restart {unit}
fi
'''


def services(name):
    return [UNITS[c] for c in components(name)]


def renew(config, name, op, run):
    # Reuse the guest's private keys. Install complete leaves with rename, and
    # journal a successful reload so replaying the operation can't restart
    # services again after Azure lost the result.
    role, _, ordinal = name.partition('-')
    leaves = {}
    if role == 'tenon':
        leaves['tenon/server'] = ('server', [config['public_ip'], node.private_ip(name)])
        leaves['tenon/node'] = ('peer', ['tenon:node:@' + ordinal])
        if name in SEEDS:
            leaves['tenon/coordinator'] = ('peer', [f'tenon:coordinator:{int(ordinal) + 1}'])
            leaves['azurevm/client'] = ('client', ['entra:' + config['controller_id']])
            leaves['mortise/client'] = ('client', ['mortise:mortise-' + ordinal])
    else:
        leaves[role + '/client'] = ('client', [role + ':' + name])
    files = node.certificates(config, leaves, run)
    stage = {path + '.new': data for path, data in files.items()}
    return f'''if ! grep -Fxq {op} renewed 2>/dev/null; then
{node.unpack(stage, run)}for leaf in {' '.join(leaves)}; do
    mv -f "/etc/$leaf.crt.new" "/etc/$leaf.crt"
done
systemctl restart {' '.join(reversed(services(name)))}
echo {op} > renewed.tmp
mv -f renewed.tmp renewed
fi
'''


def blip_guard(args):
    code = Path(__file__).with_name('blip_guard.py').read_text()
    return f"python3 -I - {args} <<'BLIP_GUARD'\n{code}\nBLIP_GUARD\n"


def empty_pool(pool):
    devices = pool['spec']['devices']
    if (len(devices) != 1 or set(devices[0]) != {'sizeGiB'}
            or type(devices[0]['sizeGiB']) is not int or devices[0]['sizeGiB'] < 1):
        raise RuntimeError('expected a single managed Blip slab')
    return blip_guard(f"running remove {UUID(pool['metadata']['uid'])} {devices[0]['sizeGiB']}")


def drain(name, op, remove=False):
    # A reboot between Drain and Retire must not put the old VM back in
    # service. Persist the boot guard before sending any stop requests.
    units = services(name)
    guard = f'''for unit in {' '.join(units)}; do
    dir=/etc/systemd/system/$unit.service.d
    mkdir -p "$dir"
    printf '%s\\n' '[Unit]' 'ConditionPathExists=!/opt/tenon/drained' > "$dir/tenon-handoff.conf"
done
systemctl daemon-reload
echo {op} > drained
sync
'''
    # Release Mortise claims, withdraw from the LB and yield storage leadership
    # before stopping the co-located voter.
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
