# Run sandboxes

Start Tenon [locally](../../tenon/README.md#run-a-local-node) or
[on Azure](../../deploy/azure/) and prepare the [Blip hosts](../README.md#host-setup).
Run the setup commands from the repository root with Python 3, PyYAML,
`kubectl` and a direct platform admin kubeconfig.

## Install once

For a guest that boots with the [Blip shim](../shim/build.sh), supply URLs
for the kernel and shim initramfs:

```sh
export KUBECONFIG=./admin
setup() { python3 blip/deploy/sandboxes.py "$@"; }
setup install --kernel "$KERNEL_URL" --shim "$SHIM_URL"
```

This installs the APIs, platform controllers and pool defaults (one parked
VM per host, 1 CPU, 512 MiB). For the [Ubuntu guest and ACP example](agents.md#image),
use `setup install --pool pool.yaml` instead. The pool file supplies boot
settings, resources, `parkedPerHost` and optional `network.dns`. Use
`--scheduler-shards N` to [partition placement](../SCHEDULING.md#scheduler-shards).
Restrict edits to administrators: the controllers use Mortise's fleet access.

## Add hosts and enable a tenant

Use a reachable IPv4 endpoint and a separate private overlay address per host,
and a disjoint RFC 1918 subnet per tenant. For [distributed storage](#fabric-storage),
add at least three hosts before `enable`. Set `IMAGE` to a bootable OCI image
with `/sbin/init`, such as the [Ubuntu base](agents.md#image).

```sh
setup add-host node-a --endpoint 10.0.0.4 --address 10.255.0.4 --storage 40
setup enable acme --cidr 10.60.0.0/16 --image "$IMAGE" \
  --client-ca acme-ca.crt --user alice
```

- `add-host` creates an infrastructure tenant. `--storage 40` creates a 40 GiB
  file-backed pool. For blank disks, repeat `--device /dev/disk/by-id/…`
  instead. Use `--external-storage` if you manage DiskPools separately.
  Tenon picks the cell unless you pass `--cell`. `--ring` groups nearby hosts.
- `enable` creates the customer tenant and a warm pool on every eligible host.
  `--hosts node-a,node-b` limits compute placement; the default is all hosts
  at enrollment. Defaults: `--snapshot seed`, `--size 4` (GiB), `--class standard`
  and [mesh-only routing](#tenant-routing).
- For direct access, supply a dedicated client CA on the **first** `enable`.
  Repeat `--user CN` or `--group O` for other subjects. For platform-only
  access, omit the CA and subjects and use `setup tenant acme …` as admin.
- If an existing tenant intentionally uses a wildcard `tenant-user` role,
  pass `--tenant-admin-group oidc:<issuer-prefix>:<group>` on each `enable`.
  It checks that this is the only binding and subject for that role and the
  issuer maps groups. It does not create or modify the admin grant.

## Start Mortise and Blip

Set `fleet = true` in the [Tenon client config](../../client/) for Mortise
and Blip. For ACP, also configure [extension routes](agents.md#routes).
Start each Mortise replica with a unique name and a matching certificate
(`CN=mortise:m1`, `O=mortise` for this example):

```sh
mortise --name m1 --config /etc/mortise/tenon.toml
```

In the admin shell, check that each `BlipNodeNetwork` lists the active
generation UID and the correct host tenant UID. Peer keys can be empty
until Blip starts.

```sh
kubectl get sandboxdeployment default -o jsonpath='{.status.active.uid}{"\n"}'
kubectl get blipnodenetworks -o custom-columns='NODE:.metadata.name,GENERATION:.spec.generation,HOST:.spec.host.uid'
kubectl get tenontenant blip-host-node-a -o jsonpath='{.metadata.uid}{"\n"}'
```

Start one Blip per host with its own certificate (`CN=blip:node-a` here):

```sh
sudo blip --node node-a --config /etc/blip/tenon.toml
```

Check the seed and parked VM in the host tenant. For a striped seed use
`.status.striping.phase` instead of `.status.hosts.node-a.phase`.

```sh
setup host node-a wait --timeout=5m '--for=jsonpath={.status.hosts.node-a.phase}=Ready' snapshot/seed
setup host node-a wait --timeout=5m '--for=jsonpath={.status.parked}=1' virtualmachinepool/acme
```

## Customer kubeconfig

As admin, give Alice Tenon's **serving** CA and the tenant URL printed here:

```sh
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
uid=$(kubectl get tenontenant acme -o jsonpath='{.metadata.uid}')
echo "${server%/}/tenants/$uid"
```

In a separate shell, Alice sets `URL` to that value and uses a certificate
from the enrolled **client** CA:

```sh
export KUBECONFIG=./acme.kubeconfig
kubectl config set-cluster acme --server="$URL" --certificate-authority=serving-ca.crt
kubectl config set-credentials alice --client-certificate=alice.crt --client-key=alice.key
kubectl config set-context acme --cluster=acme --user=alice --namespace=default
kubectl config use-context acme
kubectl create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: demo}
spec: {image: seed, class: standard}
EOF
kubectl get sandbox demo -w -o custom-columns='PHASE:.status.phase,IP:.status.address,ERROR:.status.message'
```

Stop watching with Ctrl-C. `Ready` confirms the VM, disks and address. Check
the guest service separately. `kubectl delete sandbox demo` releases the VM
and discards its writes. To keep changes, [name the disks to save at creation](../README.md#build-and-save-a-sandbox).

The [sandbox-user role](sandbox-user.yaml) allows creating, reading and
deleting Sandboxes in `default`, reading Snapshots and using [agent sessions](agents.md).
To change a request, delete it and create a new one. See [failure recovery](../SCHEDULING.md#sandbox-lifecycle-and-recovery).

## Fabric storage

With fewer than three hosts, seeds and saves use local disks. At three
registered hosts, activation sets `sandboxStriping: true` on the pools. New
seed imports and saves, including blank disk saves, use `OnDemand` striping.
Existing local seeds stay local. Choose a fresh `--snapshot` name for a new
import. One seed name must identify the same image and size across the fleet.

`--hosts` limits where a tenant's VMs run. Storage can use the whole fleet.
Install the [striping prerequisites](../README.md#striped-snapshots) on each
host. VM hosts need `--read-mode demand` (the default). Allow NVMe/TCP **4420**
between endpoint addresses, plus **4421** for `--rdma-underlay mesh`.

Keep the source online until `Ready`. [Mortise](../controllers/fabric-stripes.lua)
projects the Snapshot into every host tenant. Each projection has a local
UID; `status.striping.uid` identifies the original disk. Inspect any host:

```sh
setup host node-a get snapshot seed -o jsonpath='{.status.striping.phase}{"\n"}{.status.striping.slots}{"\n"}'
```

`Pending` needs a ready source and three distinct stripe-capable hosts with
free pool space. `Stored` acknowledges one host's shard; `Ready` on the layout
confirms both copies of every chunk. Leave replicas and labels in place. Use
[Snapshot retention](../README.md#snapshot-retention) to retire customer saves.

## Changes and retries

Rerun the same command to finish interrupted setup. `kubectl get sandboxnetwork acme -o yaml`
shows the host UIDs and subnets pinned at enrollment. Setup rejects changes
to existing allocations, including the exact client CA PEM. Adding a host
does not expand existing tenants' compute pools.

Run **one activation at a time**. `enable` activates by default. To batch
enrollments, use `enable … --stage` for each and run `setup activate` once.
Also run `setup activate` after `add-host` if no enrollment follows.

Activation verifies registrations, provisions pools and points `status.active`
on `SandboxDeployment/default` to an immutable `SandboxFabric`. Controllers and
hosts reload it online. [Check the projection](#start-mortise-and-blip)
before starting a new host. If stale, inspect Controller `status.errors`.
Drain workloads before retiring tenants or reusing addresses.

## Tenant routing

Mortise publishes each host's routes, WireGuard peers and excluded destinations
in its `BlipNodeNetwork`. Blip watches only its own projection. It isolates taps
at startup and withholds network access after a watch disconnect until replay
passes validation. Allow UDP **51820** between host endpoints. Hosts sharing
a mesh tenant connect directly; traffic never needs a relay.

Blip checks guest source IPs and blocks other tenants, cloud metadata and
host services except DHCP and the optional MCP listener below. The DHCP router
uses the first usable address; leases start at the second. Use MTU 1420 on a
1500-byte underlay. Blip supports unfragmented IPv4 without options.

| `setup enable` | Guest connectivity |
| --- | --- |
| Default (`MeshOnly`) | Same-tenant guests, locally and across cells. |
| `--internet` (`Internet`) | Mesh plus host NAT for outbound public traffic. Private, fabric and metadata destinations are excluded from NAT. |
| `--peer IP:PORT PUBLIC_KEY` (`Peer`) | Outbound connections only through the customer's WireGuard gateway, preserving guest source IPs. No mesh or host NAT fallback. |
| `--isolated` (`Isolated`) | DHCP and lease-related ARP only. No guest-to-guest traffic, Internet, ACP or MCP. Reserved for platform use. |

[ACP](agents.md) uses private vsock in `MeshOnly`, `Internet` and `Peer`.
Only `MeshOnly` and `Internet` can use the optional MCP listener on the VM's
own tap at the DHCP router, TCP **29798**.

For `Peer`, use a distinct customer key and an endpoint outside guest networks
and host addresses. Give the gateway operator each eligible host's public key
and return subnet:

```sh
setup host node-a get bliphost node-a -o jsonpath='{.status.network.publicKey}{"\n"}'
setup host node-a get virtualmachinepool acme -o jsonpath='{.spec.network.cidr}{"\n"}'
```

On the gateway, add a WireGuard `[Peer]` per host with that `PublicKey` and
only its subnet in `AllowedIPs`. Route the subnet back through the tunnel.
Configure forwarding, DNS and any Internet NAT there. Blip initiates the tunnel
and accepts established replies. Loss of the tunnel stops egress.

Use dedicated hosts without competing routes or NAT. Reserve `bt*`, `blip-*`,
the `inet blip` and `arp blip` nftables tables, protocol 177 and policy priority
17700. Each Peer mark and route table ID is the subnet's IPv4 network number
divided by four. Drain before reassigning subnets and reboot before changing
host networking modes.

## Mortise execution pool

Use the platform-only `mortise-system` tenant to host Sandboxes for
[tenant Controllers](../../mortise/README.md#tenant-controllers). Configure Tenon's
workload issuer and signing key. Use the same `blip/shim/build.sh --vsock`
initramfs as [agent guests](agents.md#image). Build the guest with the public CA.
Use a separate image name, a digest-pinned OCI reference and a disjoint subnet:

```sh
image=registry.example.org/tenon/mortise
mortise/deploy/build.sh "$image:v1" serving-ca.crt
docker push "$image:v1"
setup enable mortise-system --isolated --cidr 10.70.0.0/16 --snapshot runtime \
  --image "$image@$(crane digest "$image:v1")"
```

Setup rejects customer credentials here. Activation configures `mortise-replicas`.
Only the platform may assign these Sandboxes. After a claim gets its root disk,
Blip offers two services on host vsock CID 2:

- `29797`: [workload tokens](../../client/IDENTITY.md) for `mortise-runtime`
  and `mortise-script`. Tenon checks the assignment.
- `29798`: up to eight streams per VM to Tenon's configured API servers.
  Start TLS immediately and verify `tenon-api.tenon.svc` against the serving
  CA. The guest cannot choose the destination. The relay supplies no credentials.

## Promote a saved disk

Keep a mutable default on your own resource. The [example controller](promote.lua)
checks a candidate Snapshot's name, UID and readiness before publishing it as
`Project.status.current`. Each new `spec.run` launches a Sandbox with that
Snapshot as `work`. Existing Sandboxes keep their inputs.

Watch `projects` as primary, `sandboxes` as active secondary and `snapshots`
as passive in `default`. Grant the `controller:<UID>` subject `get`, `list`,
`watch` and `patch` on Projects and bind [sandbox-launcher](sandbox-launcher.yaml).
Set `spec.image`, `spec.class`, `spec.promote: {name: repo-v1, uid: …}` and
a fresh Sandbox name in `spec.run`.
