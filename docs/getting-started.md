# Get started with Joinery

Cache a Git checkout, run two builds on private copies, then let an agent
start its own workers. The [smoke test's agent](../smoke/agent.py) runs the
builds without a model or API key.

Run the commands in one shell from the repository root with `kubectl`, `jq`
and a [tenant kubeconfig](../deploy/azure/access.md) for namespace `default`.
Use the [Azure](../deploy/azure) or [Blip fleet](../blip/deploy/fabric.md)
setup with class `standard`, the Ubuntu image `seed`, Internet access for
`apt` and [agent routes](../blip/deploy/agents.md#routes). For optional step 3,
include the [OpenCode example](../blip/deploy/agents.md#image) or another
delegating agent in `seed` and configure its model gateway.

## 1. Create a sandbox and cache the checkout

The [setup script](../smoke/build.sh) installs the compiler and smoke agent
on a private copy of `seed`. It mounts a blank disk at `/work` and commits
`main.c` to a new Git repository there. Both `save` names must be unused.

```sh
init=$(jq -Rs --rawfile agent smoke/agent.py 'sub("@AGENT@"; $agent)' smoke/build.sh)
kubectl create -f - <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: prepare}
spec:
  class: standard
  image: seed
  save: toolchain-v1
  disks: [{name: work, sizeGiB: 2, save: repo-v1}]
  init: $init
EOF
kubectl wait --timeout=10m '--for=jsonpath={.status.init.exitCode}=0' sandbox/prepare
```

After the wait succeeds, **delete the sandbox to publish both snapshots**.
The two `save` names let you update the checkout independently of the tools.

```sh
kubectl delete sandbox prepare
kubectl wait --timeout=10m '--for=jsonpath={.status.phase}=Ready' \
  snapshot/toolchain-v1 snapshot/repo-v1
```

To cache your own repository, replace the `git init` through `git commit`
lines in the script with `rmdir lost+found` and `git clone --depth 1 <url> .`
before creating `prepare`. The smoke agent expects `main.c` at the repo root.

## 2. Run two builds in parallel

Each sandbox boots from the saved root and mounts its own writable copy of
`repo-v1`. Neither agent needs to install packages or fetch the repository.

```sh
start() {
  kubectl create -f - <<EOF
apiVersion: compute.tenon.io/v1alpha1
kind: Sandbox
metadata: {name: $1}
spec:
  class: standard
  $2
  disks: [{name: work, snapshot: repo-v1, mode: CopyOnWrite}]
EOF
}
start build-a 'snapshot: toolchain-v1'
start build-b 'snapshot: toolchain-v1'
```

The `steer` endpoint accepts a prompt with the sandbox UID and current session
revision. It returns a receipt right away, so the builds can run in parallel.

```sh
prefix=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}' |
  sed 's|https://[^/]*||;s|/$||')
api=$prefix/apis/compute.tenon.io/v1alpha1/namespaces/default
steer() {
  kubectl wait --timeout=5m '--for=jsonpath={.status.control.ready}=true' \
    "sandbox/$1" || return
  kubectl get sandbox "$1" -o json |
    jq --arg text "$2" '{uid: .metadata.uid, revision: .status.control.revision, prompt: $text}' |
    kubectl create --raw "$api/sandboxes/$1/steer" -f -
}
results() {
  cols='NAME:.metadata.name,PARENT:.status.parent.name,TURN:.status.control.turn'
  kubectl get sandboxes -w \
    -o custom-columns="$cols,ACTIVE:.status.control.active.turn,RESULT:.status.control.result"
}
steer build-a 'build build-a'
steer build-b 'build build-b'
results
```

Look for `build-a:v1:v1` and `build-b:v1:v1`, then press Ctrl-C. Each agent
wrote its name to both disks and reported the toolchain and program versions.
Ask the first agent to check its files again and rerun its binary:

```sh
steer build-a 'verify build-a'
results
```

When turn `2` shows `ACTIVE` as `<none>` and the same result, press Ctrl-C.
Run `kubectl delete sandbox build-a build-b` to release both VMs and keep the
snapshots.

## 3. Let an agent start more sandboxes (optional)

Boot `lead` from the original `seed` with an agent that supports
[delegation over HTTP MCP](../blip/deploy/agents.md#optional-delegation).
Each call to `spawn` with a new key creates a child sandbox.

```sh
start lead 'image: seed'
steer lead 'Use the Tenon spawn tool twice: key "source" to explain main.c,
key "history" to summarize git log -1. End your turn, then summarize both reports.'
results
```

Look for two workers with `lead` as their parent. Each gets a fresh copy of
`repo-v1` and reports back to `lead`. See [agent sessions](../blip/deploy/agents.md)
for permissions and transcripts. After the summary appears, press Ctrl-C and
delete the workers and `lead` by name:

```sh
kubectl delete sandbox \
  $(kubectl get sandbox lead -o jsonpath='{.status.control.children[*].name}') lead
```

The [full smoke test](../smoke) uses a [Mortise controller](../smoke/workflow.lua)
to run 100 builds, publish new snapshots and verify the original agents' files.
