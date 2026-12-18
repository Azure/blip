#!/usr/bin/env bash
# Force paged inventories and a real reservation over more than 1,000 bindings.
set -euo pipefail
# shellcheck source=SCRIPTDIR/../../../tenon/scripts/lib.sh
source "$(dirname "$0")/../../../tenon/scripts/lib.sh"
tenon_bins release tenon mortise
cd "$TENON_REPO/deploy/azure"
tmp=$(mktemp -d)
trap 'tenon_stop ${mpid:+"$mpid"} ${TENON_PID:+"$TENON_PID"}; rm -rf "$tmp"' EXIT
port=$(tenon_ports 1)
tenon_fleet_node "$tmp" "$port" 1
export KUBECONFIG="$tmp/kubeconfig"
tenon_kubeconfig "$tmp" "127.0.0.1:$port" "$KUBECONFIG"
kubectl create --validate=false -f ../../tenon/deploy/keepalive.yaml -f ../../mortise/deploy/trd.yaml \
  -f ../../mortise/deploy/rbac.yaml -f manifests/trd.yaml
sed -e 's/@SUBJECTS@/- {kind: User, name: admin}/' -e 's/@CONTROLLER@/azurevm:executor/' \
  manifests/platform.yaml | kubectl create --validate=false -f -
kubectl create --validate=false -f manifests/rollout.yaml

# Model the first observation after a controller restart on a full, healthy fleet.
tenon_fleet_python "$tmp" "$port" <<'PY'
import sys, time
from pathlib import Path
from tenants import connection, request, transactions

c = connection(Path(sys.argv[1]), sys.argv[2])
azure = 'azure.tenon.io/v1alpha1'
deploy = 'deploy.tenon.io/v1alpha1'
sha = '1' * 64
size = 'Standard_D4ds_v6'

def create(api, kind, name, spec, **fields):
    obj = dict(apiVersion=api, kind=kind, metadata=dict(name=name), spec=spec, **fields)
    return dict(apiVersion=api, resource=kind.lower() + 's', verb='create', object=obj)

def send(writes):
    rows = []
    for i in range(0, len(writes), 200):
        reply = request(c, transactions, dict(writes=writes[i:i+200]))
        rows.extend(w.get('object') for w in reply['writes'])
    return rows

release, = send([create(deploy, 'ComponentRelease', 'live', dict(tenon=sha, mortise=sha, blip=sha, azurevm=sha))])
revision = release['metadata']['uid']
send([create(azure, 'AzureControlPlane', 'default', dict(blipCapacity=1000, release='live'),
             status=dict(sequence=3000, currentRelease='live', currentUID=revision, phase='Reconciling'))])
pools = send([create(deploy, 'ComponentPool', role, dict(role=role, replicas=n, size=size))
              for role, n in [('tenon', 996), ('mortise', 64), ('blip', 999)]])
now = int(time.time())
instances, slots, members = [], [], []
for pool in pools:
    role = pool['spec']['role']
    artifacts = {role: sha}
    if role == 'mortise':
        artifacts['azurevm'] = sha
    for j in range(pool['spec']['replicas']):
        name = f'{role}-{j}'
        spec = dict(role=role, zone=str(1 + j % 3), pool=role, poolUID=pool['metadata']['uid'],
                    revision=revision, template=dict(size=size, release=artifacts))
        status = dict(availableSince=now-60, validUntil=now+30, started=now-90, vmID=name, sequence=len(instances)+1)
        instances.append(create(deploy, 'ComponentInstance', name, spec, status=status))
for instance in send(instances):
    name = instance['metadata']['name']
    spec = {k: instance['spec'][k] for k in ('role', 'pool', 'poolUID', 'zone')}
    spec.update(instanceUID=instance['metadata']['uid'], size=size)
    status = dict(phase='Ready', vmID=name, machine=name, expires=now+7776000, joined=now-120,
                  running=dict(node=sha, blip=sha, azurevm=sha, coordinator=sha, mortise=sha))
    if spec['role'] == 'tenon':
        if name in ('tenon-0', 'tenon-1', 'tenon-2'):
            status['voter'] = int(name[-1]) + 1
        status['tenon'] = dict(ready=True, vmID=name, at=now, coordinator=True,
                               values={f'sample_{j}': 1234 for j in range(38)})
    elif spec['role'] == 'blip':
        status['blip'] = dict(since=now-120, expires=now+40, at=now, vmID=name, hostUID=name, tenantUID=name, poolUID=name)
    else:
        status['executor'] = dict(vmID=name, sha=sha, at=now)
        lease = dict(renewTime=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now)), durationSeconds=50,
                     holder=name, state=dict(startup=False))
        members.append(create('coordination.tenon.io/v1alpha1', 'Keepalive', 'mortise.' + name, lease))
    slots.append(create(azure, 'AzureVM', name, spec, status=status))
send(members)
send([dict(apiVersion=deploy, resource='componentinstances', name=vm['metadata']['name'], verb='patch',
           patch=dict(status=dict(bindingUID=vm['metadata']['uid']))) for vm in send(slots)])
PY

"$MORTISE_BIN" --config "$tmp/m1.toml" --name m1 --heartbeat 2s &
mpid=$!
kubectl wait --for=jsonpath='{.status.phase}'=Ready --timeout=20s azurecontrolplane/default
kubectl get componentpools -o json | jq -e '
  (.items | map(.status.readyReplicas) | sort) == [64,996,999] and all(.items[]; .status.readyReplicas == .spec.replicas)'
kubectl patch componentpool tenon --type=merge -p '{"spec":{"size":"Standard_D8ds_v6"}}'
kubectl wait --for=create --timeout=15s azureoperation/tenon-996
kubectl get azureoperations -o json | jq -e '
  (.items | length) == 1 and (.items[0].spec.request | .action == "Enroll" and .node == "tenon-996" and .sequence == 3001)'
echo 'Azure rollout: 2,059 ready bindings and one replacement reservation'
