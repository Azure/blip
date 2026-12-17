# Blip operator dashboards

Start at **Blip / 01 · Platform Overview**. Follow a panel link to inspect
the same time window in one of the eleven detail dashboards. **12 · Monitoring
Health** compares the expected services from Tenon with the latest successful
scrapes. Check inventory age first: if the executors stop publishing, an empty
missing-targets panel is inconclusive.

See [metric definitions and aggregation](metrics.md) for timing boundaries,
replica deduplication and the meaning of missing series.

## Set up Azure

Run from the repository root with the [Azure prerequisites](../deploy/azure/README.md)
and Azure CLI Bicep support. Use the fleet's subscription, region, resource
group (`RG`) and vault (`VAULT`). Choose a separate monitoring group (`MON_RG`)
and available workspace/Grafana name (`MON_NAME`). The fleet group must exist.
Use an account that can deploy resources and assign roles in both groups and
on the workspace's default data collection rule.

```sh
az account set --subscription "$SUBSCRIPTION"
az group create -n "$MON_RG" -l "$LOCATION"
cfg="$HOME/$VAULT-monitoring.json"
python3 deploy/azure/monitoring/setup.py --group "$MON_RG" --name "$MON_NAME" \
  --location "$LOCATION" --fleet-group "$RG" --output "$cfg" \
  --admin "$(az ad signed-in-user show --query id -o tsv)"
```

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

For an **existing deployment**, first roll out the instrumented binaries and
Azure executor with `make release`. Once the rollout is Ready, run:

```sh
export PATH="$PWD/deploy/azure/.local/venv/bin:$PATH"
deploy/azure/tenon-azure monitor -g "$RG" --vault "$VAULT" \
  --workspace "$MON_RG" "$MON_NAME" --update-controllers
```

Run as a current fleet operator. Enrollment reads Tenon's `AzureVM` objects,
resolves the physical machine from `status.machine`, and checks ownership
and `status.vmID` against Azure. It uses the VM's current region and zone.
The vault name identifies the deployment and lets the command obtain a
platform connection. Pass `--kubeconfig PATH` to use an existing connection.
Neither `.deploy.env` nor the original pool counts or VM names are needed.

`--workspace` reads the workspace, its default ingestion rule and endpoint,
and the `<name>-metrics` identity in the Azure CLI subscription. The rule
and endpoint live in Azure's managed resource group. If the operator cannot
read that group, use `--monitoring "$cfg"` instead for the destination.

The command updates the executor's inventory access, grants the fleet identity
Managed Identity Operator on the publisher and attaches the publisher alongside
each VM's existing identities. `--update-controllers` also updates the installed
scheduler and replica controller scripts, preserving shard and runtime settings.
For externally managed role assignments, use `--defer-grants` and assign the
operator role separately. Rerun enrollment to refresh collector configuration.

For a **new deployment**, add `MONITORING=/absolute/path/to/config.json` to
`.deploy.env` before `make deploy`, or pass `--monitoring "$cfg"` to `up`.
Omit `CREATE_GROUP=true` for a pre-created fleet group. Subsequent VM creation
uses the settings on the seeds. Pass `--monitoring "$cfg"` to `down` to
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
export KUBECONFIG="$(deploy/azure/tenon-azure kubeconfig --vault "$VAULT")"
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
