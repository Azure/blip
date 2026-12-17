# Azure smoke test

Use an empty, dedicated resource group. This test creates VMs, powers off a
storage host, restarts it and scales all three pools. It leaves the deployment
up for inspection. Follow the [Azure setup](../deploy/azure) for prerequisites,
kernel selection and permissions.

```sh
blip/deploy/agent/build.sh joinery:base
python3 smoke/run.py -g "$RG" --vault "$VAULT" \
  --directory "$DIRECTORY" --client-id "$JOINERY_CLIENT_ID" --user "$USER_OID" -- \
  --location canadacentral --allowed-cidr "$MY_CIDR" --cells 4 --mortise-replicas 1 \
  --blip-replicas 5 --blip-capacity 6 --blip-size Standard_D48s_v5 --blip-storage 128 \
  --parked-per-host 21 --scheduler-shards 4 --guest-kernel "$KERNEL" \
  --base-image joinery:base
```

Sign in as the [granted user](../deploy/azure/access.md). For aggregation,
replace the three Entra flags with `--proxy PATH` to a disposable Kubernetes
cluster's admin kubeconfig. Its API server needs access to Tenon. To use a
fresh deployment made with the same `up` flags, replace `--` and everything
after it with `--existing`.

[A tenant controller](workflow.lua) installs a compiler and a small [ACP
agent](agent.py), then publishes a root and a separate Git checkout. The test
gives the tenant a budget of 20,000 requests/s, starts four controller replicas,
warms both snapshots on each host and waits for 100 parked VMs. Each agent
compiles the checkout and writes to both private disks. The test
updates the images, starts new agents, restarts the controller and asks the
original agents to verify their files. It also tests mirrored reads during
host loss, compaction, reclamation and access from another tenant during scaling.

Times include the controller observing each stage. The driver prints p50,
p95 and p99, then checks the warm p95 budgets: 50 ms to allocation, 500 ms
to userspace and 1 s to ACP readiness. It reports misses after the functional
checks.

When you're done, remove the deployment. If you used `--defer-grants`,
include it here too and [remove the group role](../deploy/azure/README.md#remove-the-deployment).

```sh
deploy/azure/tenon-azure down -g "$RG" --vault "$VAULT" --yes
```
