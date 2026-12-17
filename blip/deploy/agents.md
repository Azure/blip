# ACP sandboxes

Blip connects to one [Agent Client Protocol](https://agentclientprotocol.com/)
agent inside a Sandbox over private virtio-vsock. You can send a prompt,
disconnect and read the result later. Mortise handles instructions and stores
the transcript in the customer's tenant. The agent needs no Tenon credentials.

## Start and steer

Use your [tenant kubeconfig](../../deploy/azure/access.md) or a
[client certificate](fabric.md#customer-kubeconfig). The operator needs to
enable [routes](#routes). This example uses two [saved disks](../README.md#build-and-save-a-sandbox):
`toolchain-v1` with an [ACP service](#guest-protocol) installed, and `repo-v1`
with an ext4 workspace. If the approved image already includes the agent,
replace `snapshot: toolchain-v1` with `image: seed`.

```sh
kubectl create -f - <<'EOF'
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: reviewer}
spec:
  class: standard
  snapshot: toolchain-v1
  disks: [{name: work, snapshot: repo-v1, save: reviewed}]
EOF
kubectl wait --timeout=5m '--for=jsonpath={.status.control.ready}=true' sandbox/reviewer
```

`status.control.ready` means the ACP session is open. To send the first
instruction and follow the transcript:

```sh
uid=$(kubectl get sandbox reviewer -o jsonpath='{.metadata.uid}')
# --raw takes an absolute path. Direct access includes /tenants/<uid>.
prefix=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}' | sed 's|https://[^/]*||;s|/$||')
api=$prefix/apis/compute.tenon.io/v1alpha1/namespaces/default
kubectl create --raw "$api/sandboxes/reviewer/steer" -f - <<EOF
{"uid":"$uid","revision":0,"id":"review","prompt":"Review the files in /work."}
EOF
kubectl get --raw "$api/transcripts/$uid/events?follow=true" | jq --unbuffered -c .
```

For later instructions, read `kubectl get sandbox reviewer -o json | jq .status.control`.
POST the Sandbox `uid`, current `revision` and one instruction:

| Instruction | Effect |
| --- | --- |
| `"prompt":"Run the tests"` | Start a turn or queue one behind the active turn. |
| `"cancel":3` | Interrupt active turn 3. The queued prompt stays queued. |
| `"answer":{"request":"…","option":"…"}` | Choose a pending permission request's `id` and one of its `options[].optionId` values. |

The receipt returns the accepted `id` and new revision. Supply a unique `id`
or let Mortise hash the request. **Retry an uncertain POST with the same body.**
Mortise keeps the last 16 receipts. On HTTP 409, reread the Sandbox and check
the UID, revision, active turn, permission requests and pending slot.

## History and recovery

The first instruction opens a Transcript named after the Sandbox UID. Each
line from `/transcripts/$uid/events` is a JSON event. Save the last complete
`seq` and reconnect with `?after=120&follow=true` to resume after event 120.
Ctrl-C stops the reader. It leaves the agent running.

Events include prompts, text, tools, permissions, child results and turn
boundaries. ACP events carry `direction` and the JSON-RPC message in `acp`.
[Controllers](../../mortise/README.md#steering-a-sandbox-agent) can read the
managed TenonStream at `status.streamRef` and match a `complete` header's
`id` and `revision` to a prompt receipt. Check `stopReason`, `result` and
`truncated`.

Blip records dispatch before sending a prompt. On reconnect it uses
`session/load` or `session/resume` if supported. Otherwise it starts a fresh
session. It recovers completed turns from the stream. A dispatched turn
without a recorded completion is interrupted and never sent again.

The stream holds up to 1 GiB. `TranscriptFull` stops work and preserves the
events already written. `Closed` means recording finished; `Interrupted`
means the tail may be missing. Deleting an open Transcript can terminate the
Sandbox. Finish work and delete the Sandbox first:

```sh
kubectl delete sandbox reviewer
kubectl wait --timeout=10m '--for=jsonpath={.status.phase}=Ready' snapshot/reviewed
kubectl get --raw "$api/transcripts/$uid/events" >review.jsonl
kubectl delete transcript "$uid"    # reclaims the stream
```

A new Sandbox gets a new session, transcript and revision even when it
[restores the same disks](../README.md#attach-named-disks).

## Guest protocol

Expose ACP v1 as newline-delimited JSON-RPC on a guest vsock listener. A
socket-activated service can pass the connection to the agent's stdin and
stdout. Keep logs on stderr. Blip sends `initialize`, then `session/new` with
`cwd: /work` for a new session. The disk list selects the guest port:

| Guest port | Guest setup |
| --- | --- |
| `29798` | No disk named `work`. Provide `/work` on the root filesystem. |
| `29799` | A disk named `work` is attached. Mount it at `/work` before starting the agent. |

The Ubuntu base already includes [both listeners](agent/units/). Install an
executable at `/usr/local/bin/acp-agent` and run `systemctl enable acp.socket
acp-work.socket` before saving the root. The [smoke test](../../smoke/build.sh)
only enables the second one. Its `work.mount` expects ext4, so
[format blank disks](../README.md#build-and-save-a-sandbox) before use.

### Guest setup command

With `spec.init`, Blip waits for exit code 0 before connecting to ACP.
[blip-init](agent/blip-init) runs the command as root with `/bin/sh -c`,
syncs the disks and reports the exit code. Output stays in the guest journal.
Keep secrets out of the command. A guest reboot runs it again.

The helper connects to host vsock `2:29796`, sends `BLIP/1` and reads one JSON
line with `init` (string or null) and `network` (boolean). For a command it
returns one decimal exit code line. It keeps the connection open and reuses
the result from `/run` after a Blip restart. Interrupted setup reports 125
on helper restart. Without a helper, the guest reports neither `userspace`
nor an exit code.

### Optional delegation

Steering, permissions and history work without MCP. For `MeshOnly` and
`Internet`, agents advertising `agentCapabilities.mcpCapabilities.http: true`
can receive a per-connection MCP URL on their own tap at the DHCP router,
TCP 29798. `Peer` uses vsock with `mcpServers: []`. `Isolated` has no ACP.

- `spawn(key,prompt)` starts a child. Retry with the same key and prompt to
  get the same child name. Use a new key for a different prompt.
- `inspect(name)` and `steer(name,instruction)` address direct children only.

Children inherit the pinned inputs, disk modes and `init` command. They get
private clones and fresh blank disks, without the parent's edits or save names.
The latest unread report from each child goes into the parent's next turn,
starting one if idle. Limits are 8 busy children and 16 keys per parent, with
3 levels below the root. Delete children separately; see `status.control.children`.

## Image

Build the Ubuntu guest from the repository root. Set `MODULES` to the guest
kernel's modules directory if it differs from `/lib/modules/$(uname -r)`.
The kernel needs built-in virtio PCI, block, networking and ext4 support.

```sh
IMAGE=registry.example.org/acme/base:v1
blip/deploy/agent/build.sh "$IMAGE"
docker push "$IMAGE"
cp "$(blip/shim/build.sh --vsock)" initrd
sha256sum vmlinuz initrd
```

The shim loads vsock while parked. After it switches to the writable root,
[PID 1](agent/boot.c) opens the setup channel, then starts systemd.
`blip-init` runs `spec.init` and reports the exit code. Install your agent, enable
its socket and [save the root](../README.md#build-and-save-a-sandbox).

To include the OpenCode example at build time, pass a copy of
[opencode.json](agent/opencode.json) as the second argument to `build.sh`.
Set the model and gateway URL. Keep provider credentials at the gateway.
The script verifies the standalone binary from `PATH`; use `OPENCODE_BIN`
and `OPENCODE_SHA256` for another build.

Publish the kernel and initrd. Put their URLs and SHA-256 digests in `pool.yaml`
and run [setup install](fabric.md#install-once) with `--pool pool.yaml`:

```yaml
resources: {cpus: 2, memoryMiB: 4096}
parkedPerHost: 1
boot:
  kernel: {url: 'https://example.com/vmlinuz', sha256: '…'}
  initramfs: {url: 'https://example.com/initrd', sha256: '…'}
  cmdline: console=ttyS0 quiet blip.root=root rootfstype=ext4 rw panic=0
```

Use `--image "$IMAGE" --size 8` on [tenant enrollment](fabric.md#add-hosts-and-enable-a-tenant).
Set `network.dns` in the pool and choose a [routing policy](fabric.md#tenant-routing)
that lets the guest reach its model gateway and package repositories.

## Routes

Setup installs [blip-agent-control](agent-control.yaml). Pass `--extensions FILE`
to each Tenon node, serving Mortise replica and participating Blip host. Use
separate CAs for Tenon and worker connections. Server certificates must cover
the listener IP. See [fabric.sh](../tests/fabric.sh) for a working example.

Tenon forwards [authorized requests](../../tenon/README.md#extension-subresources)
to Mortise's `listen` address:

```json
{"tls":{"ca":"edge-ca.pem","cert":"tenon.pem","key":"tenon.key"},"routes":{
  "compute.tenon.io/v1alpha1/sandboxes/steer":{"address":"10.0.0.3:14604","verbs":["create"]},
  "compute.tenon.io/v1alpha1/transcripts/events":{"address":"10.0.0.3:14604","verbs":["get"]}}}
```

Mortise accepts Blip connections on `workers`. For each host, set `pin` to
the 64 hex digits from `openssl x509 -in node-a.pem -outform der | sha256sum`.

```json
{"listen":"10.0.0.3:14604","tls":{"ca":"edge-ca.pem","cert":"edge.pem","key":"edge.key"},
 "workers":"10.0.0.3:14605","worker_tls":{"ca":"host-ca.pem","cert":"workers.pem","key":"workers.key"},
 "hosts":{"node-a":{"pin":"SHA256_OF_NODE_A_CERT"}}}
```

Blip's `scheduler` points to that worker listener. Blip checks the live VM
and claim; Mortise checks the host and placement.

```json
{"scheduler":"10.0.0.3:14605","tls":{"ca":"host-ca.pem","cert":"node-a.pem","key":"node-a.key"}}
```
