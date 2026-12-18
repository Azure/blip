# Reading the metrics

The collector adds `deployment` (vault), `region`, `zone`, `role` (slot pool),
`instance` (logical slot) and `job` (service). Each Mortise worker runs
both `job="mortise"` and `job="azurevm"`. Filter by job to include processes
on temporary bootstrap machines. `machine` identifies a physical Azure VM only on the fleet
mapping metric. Sandbox, tenant, user, disk and request identifiers are not
dimensions. Filters apply where the dimension exists, e.g. `cell` filters
sandbox state but startup histograms cover all cells.

`_total` counts events or cumulative work since process start. Apply `rate`
or `increase` before summing across instances. `_duration_seconds` histograms
have cumulative `le` buckets, `_sum` in seconds and `_count` observations.
Aggregate bucket rates by `le` and any desired dimension before computing
quantiles. Tenon's internal exclusive microsecond bins use inclusive upper
bounds in Prometheus. A timestamp is Unix time in seconds; subtract it from
`time()` for age. A missing event series can mean the event has never occurred.
Check `up` and inventory freshness before interpreting gaps.

## Application signals

| Prefix and source | Meaning and aggregation |
| --- | --- |
| `tenon_api_` ([server](../tenon/src/main.rs)) | Responses by HTTP `class`, elapsed time to response headers, in-flight requests, admission refusals by `reason`. Watch lifetime is separate from response latency. |
| `tenon_cell_`, `tenon_api_watch*` ([cells](../tenon/src/api/mod.rs)) | Per-replica readiness, stalled state, requests, open watches, worst watch lag in revisions, watermark, live objects and bytes. Sum traffic and watches; take the max of replicated inventory per cell. |
| `tenon_replication_`, `tenon_coordinator_ready` | Group count, leaders, skipped and recovering groups by replica and cell; coordinator lease readiness. Watermark spread includes scrape skew. `tenon_leader_updates_total` counts state updates that change one or more leaders on that node. |
| `tenon_*_duration_seconds`, `tenon_storage_`, `tenon_disk_`, `tenon_peer_` ([stats](../tenon/src/lib.rs)) | WAL, sync, compaction and execution costs; bytes written by operation; available and reserved bytes; refusals, sample and dial errors. Check disk headroom per node. Router and direct counters count frames. |
| `mortise_` ([runtime](../client/src/runtime.rs), [fleet](../mortise/src/fleet.rs)) | Reconcile outcomes and durations by execution mode, Lua resume and read wait durations, watch errors. Per-process gauges sum queues, running and failing keys and shard ownership across current controller groups, and report the oldest overdue work. |
| `mortise_guest_` ([replicas](../mortise/controllers/replicas.lua)) | Aggregate desired, ready and throttled replicas and queued ready keys for guest controllers. Use the elected controller's snapshot, not a sum across observers. |
| `blip_sandbox_`, `blip_scheduler_` ([scheduler](../blip/controllers/scheduler.lua)) | Elected shard's phase counts by cell, events and timings below. Deduplicate by shard, cell and phase before summing. Shard gauges track workers, active, deferred and sleeping work. Only shard zero reports fresh healthy pool capacity, parked, claimed and backlog. |
| `blip_vm_`, `blip_host_`, `blip_boot_`, `blip_reconcile_` ([host](../blip/src/main.rs)) | Host readiness, running VMs and their requested vCPUs and memory, boot time and errors, boot cache outcomes, stops, timeouts and reconcile latency/errors by operation. Use Node Exporter for actual utilization. |
| `blip_diskpool*`, `blip_volume*`, `blip_snapshot*`, `blip_stripe*` | Local capacity and free bytes, pool and volume readiness, replica phases, degraded or unavailable stripe layouts, capture and hydration steps. Layouts may be visible on several hosts. Published and copied bytes measure block work, including local reuse distinguished by `source`. |
| `blip_interfaces*`, `blip_network_`, `blip_nvme_` | Local readiness counts, installed routes, network apply cost and errors, transport connection attempts, fallbacks and failures. `node_network_*` measures physical interface bytes and drops. |
| `blip_azure_` ([executor](../deploy/azure/azurevm/metrics.py)) | Operation attempts by `operation` and `result`, elapsed time per attempt and last executor heartbeat. Each executor caches the same pool counts, pending operations, rollout readiness, certificate expiry, machine mapping and expected targets. Deduplicate snapshots by `pool` or `slot,service`; sum local attempt rates. |

## Azure pool autoscaling

The executor exports `blip_azure_pool_` gauges from the pool spec and status.
Use `max by (pool)` across executors, retaining `reason` for `recommendation_info`.
`autoscaling_enabled` is zero for observation-only and absent for manual pools.
Subtract `observation_timestamp_seconds` and `last_decision_timestamp_seconds`
from `time()` for age. `coverage` is the fraction of fresh sources;
`history_continuous` indicates whether recent stream samples were recovered.
`utilization` and `target_utilization` are ratios, `demand` and `forecast` are
full-VM equivalents for the whole component pool. Missing
measurements do not count as idle. `capacity_exhaustion_seconds` appears only
for rising demand. `provisioning_p90_seconds` is the bounded horizon used in
the forecast. `recommended_replicas` is step-limited; `recommendation_ready`
signals completion of stabilization, before rollout admission. `min_replicas`
and `max_replicas`, like recommended, desired and ready replicas, are total
counts for each pool, including Mortise. No Prometheus query participates in
a scaling decision.

## Startup and coverage

The live scheduler starts a monotonic clock on a newly observed pending
sandbox. It records each first milestone once: `allocation` on Offered or
Ready, `userspace` on guest userspace, `acp` on control readiness. Replay and
watch gaps do not supply elapsed times. Shutdown measures observed closing to
removal. Attempts measure individual placement decisions, including retries.
The startup distribution includes all observed starts. The 50, 500 and 1,000 ms
lines are warm client smoke references. The smoke driver observes independently;
its p95 values need not match the scheduler's histogram estimates. Within-budget
fractions use completed observations for that stage. ACP completions divided by
requests is a flow ratio and can exceed one as a backlog clears.

`blip_azure_expected_target` enumerates every service expected on a slot,
including the host exporter. Central collection reports one active writer with
`role="collector",job="agent"`; only legacy slots expect their own agent.
Monitoring Health compares this fleet
view with successful `up` samples newer than 90 seconds. Both sides ignore
host filters. Check inventory age first: missing or stale inventory (60 seconds
or older) can leave the missing-target panel empty even during an outage. Scrape duration,
post-filter sample count by job, active series per agent, agent CPU and memory, remote
write backlog and failed, retried or dropped sample rates help isolate gaps.
The native Azure panels use the selected VM, deployment load balancer and
storage account in the configured resource group.
