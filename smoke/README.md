# Azure smoke test

Start with an empty, dedicated test deployment. By default the test creates VMs,
powers off a storage host, restarts it and scales all three pools. It leaves the
deployment up for inspection. Follow the [Azure setup](../deploy/azure) for
prerequisites, kernel selection and permissions. Use the deployment Python
environment and GNU `timeout` (coreutils) on the driver host.

Set `BLIP_REPLICAS=5`, `BLIP_CAPACITY=6`, `BLIP_STORAGE=128`, `PARKED_PER_HOST=21`,
`SCHEDULER_SHARDS=4`, `BASE_IMAGE=joinery:base` and choose a supported Blip
size with room for the parked guests. Leave autoscaling disabled for this manual
resize test. Use the same resource group and vault for setup and testing.

```sh
make bootstrap CONFIG="$TEST_CONFIG"
make release CONFIG="$TEST_CONFIG"
export PATH="$PWD/deploy/azure/.local/venv/bin:$PATH"
python3 smoke/run.py -g "$RG" --vault "$VAULT" \
  --directory "$DIRECTORY" --client-id "$JOINERY_CLIENT_ID" --user "$USER_OID"
```

Sign in as the [granted user](../deploy/azure/access.md). For aggregation,
replace the three Entra flags with `--proxy PATH` to a disposable Kubernetes
cluster's admin kubeconfig. Its API server needs access to Tenon.

[A tenant controller](workflow.lua) installs a compiler and a small [ACP
agent](agent.py), then publishes a root and a separate Git checkout. The test
gives the tenant a budget of 20,000 requests/s, starts four controller replicas,
warms both snapshots on each host and waits for 100 parked VMs. Each agent
compiles the checkout and writes to both private disks. The test
updates the images, starts new agents, restarts the controller and asks the
original agents to verify their files. It also tests mirrored reads during
host loss, compaction, reclamation and access from another tenant during scaling.

## Repeat the warm burst

For startup measurements, use this command **instead of the full test** after
the first release. Run it again on the same deployment with the same login and
checkout for another independent sample:

```sh
python3 smoke/run.py --warm-burst-only --vault "$VAULT" \
  --directory "$DIRECTORY" --client-id "$JOINERY_CLIENT_ID" --user "$USER_OID"
```

The first invocation prepares `builders`, its controller and the two generation-one
snapshots. Later invocations check the controller UID, workflow and build spec,
then recheck the local disk copies and parked capacity. Each burst submits 100
fresh agents in batches of ten, polls only its labeled Runs and verifies the
build results and distinct transcripts. It removes those Runs and sandboxes
even on a budget miss and exits before image updates, controller replacement,
host loss or resizing. Run one burst at a time. Full validation needs a fresh
deployment because it exercises setup and reclaims generation one.

In both modes [the tenant controller](workflow.lua) records each agent's elapsed
time from sandbox creation to its first observation of each stage. The driver
prints p50, p95 and p99 for each stage independently of polling and scheduler
metrics. The warm p95 budgets are 50 ms to allocation, 500 ms to userspace and
1 s to ACP readiness. Full validation reports misses after the recovery checks.

Run `python3 -m unittest discover -s smoke` for offline driver checks.

## Cleanup

When you're done, remove the deployment. If you set `DEFER_GRANTS=true` at
bootstrap, pass `--defer-grants` to `down` and
[remove the group role](../deploy/azure/README.md#remove-the-deployment).

```sh
deploy/azure/tenon-azure down -g "$RG" --vault "$VAULT" --yes
```
