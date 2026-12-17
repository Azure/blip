# Blip operator dashboards

Start at **Blip / 01 · Platform Overview**. Follow a panel link to inspect
the same time window in one of the twelve detail dashboards. **12 · Monitoring
Health** compares the expected services from Tenon with the latest successful
scrapes. Check inventory age first: if the executors stop publishing, an empty
missing-targets panel is inconclusive.

**13 · Azure Pool Autoscaling** shows the [Mortise controller's estimates](../deploy/azure/README.md#autoscaling),
including observation-only pools. Start with coverage and observation age, then
compare demand, forecast and recommendation to the requested and ready VM counts.
Only the desired and ready counts are present for manually sized pools.

See [metric definitions and aggregation](metrics.md) for timing boundaries,
replica deduplication and the meaning of missing series.

## Set up Azure

Run from the repository root with the [Azure prerequisites](../deploy/azure/README.md)
and Azure CLI Bicep support. Use the fleet's repo-root `.deploy.env` with
`EXPECTED_TENANT`, `SUBSCRIPTION`, `RESOURCE_GROUP`, `LOCATION` and `VAULT`.
Add a separate monitoring group (`MON_RG`) and available workspace/Grafana
name (`MON_NAME`). The fleet group must exist.
Use an account that can deploy resources and assign roles in both groups and
on the workspace's default data collection rule.

```sh
cfg="$HOME/blip-monitoring.json"
python3 deploy/azure/monitoring/setup.py
```

Setup checks the tenant before making changes, passes the configured subscription
to every Azure CLI call, creates the monitoring group if absent, previews the
Bicep deployment and then provisions it. The CLI default subscription is unchanged.
Grafana Admin defaults to the signed-in user in that directory. Pass `--admin
USER_OBJECT_ID` for another user or when deploying with a service principal.
Use `--config PATH` for another env file, `--output PATH` to change `cfg`,
or `--group`, `--name`, `--location` and `--fleet-group` to override settings.

Add `--viewers GROUP_OBJECT_ID` for the platform operators' Entra group. The
[template](../deploy/azure/monitoring/main.bicep) links Azure Managed Grafana
Standard to an Azure Monitor workspace. The setup command assigns:

| Principal | Role | Scope |
| --- | --- | --- |
| `<name>-metrics` managed identity | Monitoring Metrics Publisher | Workspace default DCR |
| Grafana managed identity | Monitoring Data Reader | Monitor workspace |
| Grafana managed identity | Monitoring Reader | Fleet resource group |
| Provisioning user / operators | Grafana Admin / Grafana Viewer | Grafana instance |

For an existing linked workspace, Grafana, and `<name>-metrics` identity in
the monitoring group, pass `--existing` and optionally `--grafana NAME`.
This still assigns roles. The output JSON contains resource IDs, endpoints
and data source settings. No credentials are required in the file.

## Connect the fleet

Set `SUBSCRIPTION`, `RG`, `VAULT`, `MON_RG` and `MON_NAME` below to the
`SUBSCRIPTION`, `RESOURCE_GROUP`, `VAULT`, `MON_RG` and `MON_NAME` values from
`.deploy.env`. For an **existing deployment**, first roll out the instrumented
binaries and Azure executor with `make release`. Once the rollout is Ready, run:

```sh
make -C deploy/azure venv
export PATH="$PWD/deploy/azure/.local/venv/bin:$PATH"
deploy/azure/tenon-azure monitor --subscription "$SUBSCRIPTION" -g "$RG" --vault "$VAULT" \
  --workspace "$MON_RG" "$MON_NAME" --update-controllers --local-nvme
export KUBECONFIG="$(deploy/azure/tenon-azure kubeconfig --subscription "$SUBSCRIPTION" --vault "$VAULT")"
kubectl get azurecontrolplane,azurevmpools,azureoperations
```

Run as a fleet administrator. This starts a **rolling VM replacement**.
The command reads the live AzureControlPlane, release and pools from Tenon.
The vault name identifies the deployment and provides a platform connection;
pass `--kubeconfig PATH` to use an existing connection. There is no dependency
on `.deploy.env`, bootstrap pool counts or physical VM names.

`--workspace` reads the workspace, its default ingestion rule and endpoint,
and the `<name>-metrics` identity in the specified subscription. The rule
and endpoint live in Azure's managed resource group. If the operator cannot
read that group, use `--monitoring "$cfg"` instead for the destination.

The command updates the executor's inventory access and grants the fleet identity
Managed Identity Operator on the publisher. For externally managed assignments,
use `--defer-grants` and grant the role separately. `--update-controllers` updates
the VM schemas and rollout, scheduler and replica scripts, preserving live shard
and runtime settings. It waits for the new rollout controller to report Ready.

One Tenon transaction sets `AzureControlPlane.spec.monitoring` and, with
`--local-nvme`, migrates the existing pool templates to [local NVMe](../deploy/azure/README.md#storage).
It maps D4ds_v5 to D4ds_v6 and D8s_v5 to D8ds_v6, preserving replica counts
and zones. The controller attaches the publisher identity and installs the
collectors when provisioning each VM. Wait for the control plane to report
Ready and every pool's updated and ready counts to match its desired count.
Inspect `kubectl get azureoperations -o yaml` for any blocked handoff.
Reapplying identical settings leaves running VMs in place.

For a **new deployment**, add `MONITORING=/absolute/path/to/config.json` to
`.deploy.env` before `make deploy`, or pass `--monitoring "$cfg"` to `up`.
Omit `CREATE_GROUP=true` for a pre-created fleet group. Subsequent VM creation
uses the template in Tenon. Pass `--monitoring "$cfg"` to `down` to
remove the fleet identity's publisher grant during teardown. The monitoring
group has its own lifecycle.

Each host downloads checksum-pinned Prometheus and Node Exporter Linux amd64
releases from GitHub. `blip-agent` scrapes IPv4 loopback every 15 seconds and
writes to Azure over HTTPS using the publisher identity. Its WAL lives in
`/var/lib/blip-agent` with a two-hour maximum retention. `blip-host` collects
host metrics. The [installer](../deploy/azure/azurevm/monitoring.py) selects
the services for each slot. The only exported telemetry is metrics.

| Local endpoint | Port |
| --- | ---: |
| Tenon node / coordinator | 9411 / 9412 |
| Mortise / Blip / Azure executor | 9413 / 9414 / 9415 |
| Node Exporter / Prometheus Agent | 9100 / 9095 |

## Publish and check

Sign in with Grafana Editor or Admin access. Allow time for role assignments and
the workspace integration to propagate. Run:

```sh
python3 observability/grafana.py apply "$cfg"
export KUBECONFIG="$(deploy/azure/tenon-azure kubeconfig --subscription "$SUBSCRIPTION" --vault "$VAULT")"
python3 observability/grafana.py verify "$cfg" --deployment "$VAULT" \
  --kubeconfig "$KUBECONFIG" --minutes 30
```

`apply` discovers the Prometheus endpoint and Azure Monitor data source, then
upserts dashboards by UID in the Blip folder. If ambiguous, set `prom_uid` or
`azure_uid` in the JSON. [dashboards.py](dashboards.py) is the editable source.
Use `render "$cfg" --directory PATH` instead of `apply "$cfg"` for offline JSON
with the configured UIDs or placeholder UIDs.

`verify` reads the stored targets and sends each query through Grafana. The
infrastructure dashboard uses Azure Resource Graph to discover the deployment,
VM and storage account from live tags, independently of agent availability.
Verification also checks fresh reporting, missing services, native Azure metrics and, with
`--kubeconfig`, VM slots and replica counts against Tenon. Choose a stable
fleet for the comparison. It lists empty series separately: optional operations,
faults and SNAT metrics may have no observations. To check VM boots, interfaces,
snapshot replicas and all three startup milestones, use `--workload` with a
window spanning the workload. The [Azure smoke test](../smoke/README.md)
exercises these on a dedicated test deployment and deliberately disrupts hosts.

For a local integration run, put `prometheus` 3.5.1 and `node_exporter` 1.10.2
on `PATH`, set `GRAFANA_HOME` to an unpacked Grafana distribution, and build
debug `tenon` and `mortise` binaries. Run `python3 observability/local_test.py`.
This exercises remote write to a local receiver, Grafana queries, scheduler
handoff and missing-target detection. Azure identity, native Azure metrics and
Blip VM workloads require live verification.
