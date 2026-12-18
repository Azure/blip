# Blip operator dashboards

Start at **Blip / 01 · Platform Overview**. Follow a panel link to inspect
the same time window in one of the twelve detail dashboards. **12 · Monitoring
Health** compares the expected services from Tenon with the latest successful
scrapes. Check inventory age first: if the executors stop publishing, an empty
missing-targets panel is inconclusive.

**13 · Azure Pool Autoscaling** shows the [Mortise controller's estimates](../deploy/azure/README.md#autoscaling),
including observation-only pools. Start with coverage and observation age, then
compare demand, forecast and recommendation to the requested and ready VM counts.
All counts are pool totals, including Mortise. Only the desired and ready
counts are present here for manually sized pools.

See [metric definitions and aggregation](metrics.md) for timing boundaries,
replica deduplication and the meaning of missing series.

## Set up Azure

Run from the repository root with the [Azure prerequisites](../deploy/azure/README.md)
and Azure CLI Bicep support. Use the fleet's repo-root `.deploy.env` with
`EXPECTED_TENANT`, `SUBSCRIPTION`, `RESOURCE_GROUP`, `LOCATION` and `VAULT`.
Set an available workspace/Grafana name (`MON_NAME`, up to 23 characters).
`MON_RG` defaults to the fleet group. The fleet group must exist; if using
`CREATE_GROUP=true`, create it with the `tenon-deploy=<vault>` group tag.
Use an account that can deploy resources and assign roles in both groups and
on the workspace's default data collection rule.

```sh
cfg="$HOME/blip-monitoring.json"
python3 deploy/azure/monitoring/setup.py --central --output "$cfg"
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

### Centralized collection for new fleets

Use `--central` above and set `MONITORING` to the absolute JSON path before
`make bootstrap`. Two dedicated, private Ubuntu collector VMs in zones 1 and 2
share a publisher identity. A renewable 60-second lease on the dedicated
`collector-election` container elects one writer. If renewal fails it stops
Prometheus. The standby retries every five seconds. Each has its own bounded
WAL. Check `systemctl status blip-collector` on both VMs; only the active one
has a Prometheus process. The `agent` job reports the active collector.

The executor serves Prometheus HTTP service discovery at the internal load
balancer `10.42.0.5:9415/targets`. It uses fresh Tenon inventories, including
voter transfers, and derives the target IP from the allocated slot. Components
and Node Exporter bind only their private host IP. NSG rules allow only the
two collectors (`10.42.0.6` and `.7`) to scrape, plus Azure health probes on
9415. No public metrics ports or per-host Prometheus agent are required.
A stale inventory returns 503 instead of withdrawing all targets.

The collectors are fleet resources and are removed with `down`. The workspace,
Grafana and publisher have their own lifecycle, even in a shared group. Leave
their resources free of the `tenon-deploy` tag. Azure manages the workspace's
ingestion rule and endpoint in a provider-managed resource group.

### Legacy per-host collection

Omit `--central` for loopback collection with a local agent per VM.
For a new deployment, set `MONITORING=/absolute/path/to/config.json` in
`.deploy.env` before `make bootstrap`. Setup grants the executor identity
Managed Identity Operator on the publisher. For an existing deployment grant
that role on the publisher to the cluster identity first, then set the live
template as a platform administrator:

```sh
export KUBECONFIG="$(deploy/azure/.local/venv/bin/python3 deploy/azure/tenon-azure kubeconfig --subscription "$SUBSCRIPTION" --vault "$VAULT")"
kubectl patch azurecontrolplane default --type=merge -p "$(jq -c \
  '{spec:{monitoring:{identityID:.identity_id,clientID:.client_id,writeURL:.write_url}}}' "$cfg")"
kubectl get azurecontrolplane,componentpools,azureoperations
```

The controller attaches the publisher and installs collectors as it replaces
instances. Wait for all pools to converge. Pass `--monitoring "$cfg"` to
`down` to remove the external publisher grant. The monitoring group has its
own lifecycle.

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

Run `python3 -m unittest discover -s observability` to check the rendered
queries and selectors offline. For a local integration run, put `prometheus`
3.5.1 and `node_exporter` 1.10.2
on `PATH`, set `GRAFANA_HOME` to an unpacked Grafana distribution, and build
debug `tenon` and `mortise` binaries. Run `python3 observability/local_test.py`.
This exercises remote write to a local receiver, Grafana queries, scheduler
handoff and missing-target detection. Azure identity, native Azure metrics and
Blip VM workloads require live verification.
