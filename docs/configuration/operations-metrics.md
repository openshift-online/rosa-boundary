# Boundary operations metrics and dashboard

The dashboard covers task and investigation lifecycle, close finalization,
Lambda health, Bedrock usage, and regional account costs. It queries the native
**AWS rosa-boundary-stage** CloudWatch datasource, UID
`rosa-boundary-stage-cloudwatch`, provisioned by
[app-interface !221924](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924).
That identity has `cloudwatch:ListMetrics` and `cloudwatch:GetMetricData` in
`us-east-1` only. Dashboard queries do not depend on exporter onboarding or
Prometheus ingestion. The [exporter handoff](../../dashboards/cloudwatch-exporter-metrics.yaml)
and Prometheus alert rules remain a separate delivery path.
Close panels depend on the emitting code from
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758).

The [Lambda handler](../../lambda/create-investigation/handler.py) and
[metric tests](../../lambda/create-investigation/test_handler.py) define what is
emitted. The [dashboard JSON](../../dashboards/rosa-boundary.json) defines what
Grafana queries and displays; the [manifest generator](../../scripts/generate_dashboard_manifest.py)
packages it for deployment.

## View the dashboard

Open [ROSA Boundary in Grafana stage](https://grafana.stage.devshift.net/d/rosa-boundary).
The dashboard uses **AWS rosa-boundary-stage**, type **CloudWatch**, fixed to
staging in `us-east-1`. There is no environment or region selector that can
request an unprovisioned account/region. Production and other operational
regions require separately provisioned datasources and permissions.

**Lambda function** filters the native Lambda panels. **ECS cluster** filters
Boundary lifecycle and close metrics. Both lists are restricted to the existing
`rosa-boundary-` naming prefix; All expands their discovered values.
**Bedrock model** filters model usage/latency, while regional errors and throttles
include all models. Variables use CloudWatch `dimensionValues` queries rather
than Prometheus labels. CloudWatch discovery normally lists metrics published
within the last two weeks; an empty selector can mean no recent metric identity.

**Billing region** and **AWS cost service** select charged-region costs. The
optional cost collector runs in `us-east-1` but publishes charges for all billing
regions. Billing panels use a separate 26-hour window for relative dashboard
ranges, so a short operational selection still shows six-hourly snapshots.
Grafana keeps explicitly selected absolute ranges. The last successful collection
stat displays the latest published timestamp in that panel range relative to
current time; it measures collector freshness, not AWS billing completeness.

## Task-creation contract

The create-investigation Lambda emits `TaskCreationRequests` in CloudWatch
namespace `ROSABoundary`, with unit `Count` and standard (60-second) resolution.
Every completed, authorized task-creation attempt emits a value of `1` with
exactly two dimensions:

| Dimension | Values |
|-----------|--------|
| `ECSCluster` | Deployment's configured `ECS_CLUSTER`, not the requested ROSA cluster ID |
| `Outcome` | `success`, `failure`, or `blocked` |

`success` means `create_investigation_task` returned after access-point setup,
task-definition registration, ECS RunTask, and task tagging. It does not mean
the task reached RUNNING, became ready for ECS Exec, or completed audit sync.
`failure` means that workflow raised an exception, including AWS errors during
handover, setup, launch, or tagging. `blocked` means handover was rejected with
HTTP 409, for example because the caller already owns a task or an existing task has an active session.

Configuration discovery (`get_config`), requests rejected before creation
(including invalid input, authentication, authorization, or configuration), and
`skip_task` investigation-only requests emit no task-creation metric. Calls to
the internal helper outside the Lambda handler are not instrumented. Counts
represent attempts, including caller retries, rather than unique tasks or
investigations. A Lambda timeout or process crash can prevent outcome emission.

The EMF event also includes an optional `ActorUUID` structured log property,
taken from the verified OIDC token's
`https://aws.amazon.com/tags.principal_tags.uuid` claim (EmployeeIDP's corporate
`rhatUUID`). A UUID string or single-element UUID string array is accepted and
normalized to the lowercase, hyphenated UUID form. Missing, malformed, or
multi-valued claims omit this property without changing task creation. OIDC
`sub`, username, and request-supplied identity fields are never substituted.

`ActorUUID` is **not a metric dimension**: it is searchable in CloudWatch Logs
Insights under the Lambda log group's access controls, but is not exposed by
the metrics exporter or available as a Prometheus label. For example, select the
intended Lambda log group and time range and query:

```text
filter ispresent(TaskCreationRequests) and ispresent(ActorUUID)
| stats sum(TaskCreationRequests) as Attempts by ActorUUID, Outcome
```

This reports logged attempts within the selected range, not an exact audit
count. The event contains no username, OIDC subject, token, request ID,
investigation ID, requested cluster ID, task ARN, or error text. AWS account and
region are selected by the CloudWatch reader and can be attached as scrape labels.

## Publication and cost

The handler writes one standalone JSON event to stdout using CloudWatch
[Embedded Metric Format (EMF)](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_Embedded_Metric_Format_Specification.html).
CloudWatch Logs extracts the metric asynchronously from the Lambda log stream.
The JSON must reach Logs unchanged, without a logging prefix or an outer JSON
wrapper. Keep this requirement when changing runtime logging configuration.
This uses existing Lambda logging permissions; no `cloudwatch:PutMetricData`
permission, new AWS client, or package dependency is required. An emission error
is logged with a fixed message and does not change the creation response.

TaskCreationRequests has at most three custom metric identities per ECS cluster,
account and region, plus one small log event per completed attempt. No additional dimension
rollups are emitted. Custom metric storage, Logs ingestion, and metric queries
still incur charges that require review. EMF delivery can duplicate samples and
is not an exact accounting or audit source.

## Read the charts

Queries use CloudWatch `GetMetricData` directly, without a ten-minute offset or
exporter sampling. Grafana selects the CloudWatch bucket period based on the
time range and retention; the period grows for longer ranges. Sum panels show
observed events per bucket, while averages and maxima use the named statistic.
The two Lambda summary stats show each function's last non-null bucket in the
selected range. Those values can be from different times and do not prove
current activity. Buckets at selection boundaries can extend beyond the exact
chosen instants, and the newest buckets can still be incomplete or arrive late.
A metric API response does not prove every producer event reached CloudWatch. Missing data remains unknown, not zero or a healthy workflow.

Use the panel query inspector to check the metric, exact dimension set,
statistic and returned period. The dashboard deliberately keeps Bedrock
`ModelId` series separate from dimensionless regional totals. Native Lambda
errors count failed invocations, not every handled application error.

Cost panels request `Maximum` in 60-second buckets over their separate window.
They show actual sparse snapshots without filling gaps, interpolating values,
or carrying old snapshots forward. Negative billing adjustments are valid.
The collection timestamp is converted from Unix seconds to milliseconds for
Grafana's relative-time formatter and reduced to its last non-null value; it is
not a dollar amount or proof that billing data is complete.

## Optional exporter and Prometheus semantics

The [exporter handoff](../../dashboards/cloudwatch-exporter-metrics.yaml) supports
separately deployed Prometheus alerting. For example, `TaskCreationRequests`
requires namespace `ROSABoundary`, dimensions exactly `ECSCluster` and `Outcome`,
and statistic `Sum`. Preserve the original CloudWatch timestamps and verify the
actual Prometheus metric/label names for the deployed exporter version.

That separate exporter requests 60-second buckets, with a ten-minute delay,
and is scraped every 120 seconds. It can miss or repeat buckets. Its queries
need the corresponding `offset 10m`; these settings do not apply to the direct
CloudWatch dashboard. These are period gauges, not process-lifetime counters:
never apply `rate()` or `increase()`, or sum repeated scrapes as event totals.

A candidate workflow-success ratio is `success / (success + failure)`, excluding
`blocked`. Report blocked attempts separately. An absent outcome series may mean
that outcome has never occurred. Only treat absent failures as zero when other
samples and collector health establish that data is available. Idle periods,
zero denominators, and missing telemetry must not become 100% availability.
This ratio excludes pre-creation failures and timeouts and is not an end-to-end
availability SLI.

## Reaper invocation errors

For external alerting, export the native `AWS/Lambda` `Errors` metric (`Sum`)
for each reaper separately. Use the `FunctionName` dimension for
`<project>-<stage>-reap-tasks` and `<project>-<stage>-reap-investigations`
in each deployment account and region. Regional Terraform does not configure
reaper alarms or notifications.

The task reaper also handles ECS lifecycle observations. Its native invocation,
error and duration metrics include both event-driven observation and scheduled
reaping; check the log event type before attributing an error to cleanup.
Invocation activity alone cannot prove the scheduled reaper ran. Use the
scheduled rule's delivery metrics and the reaper summary logs for that check.

A failed invocation contributes one error; asynchronous retries can contribute
more than one for the same scheduled event. A healthy no-op or a handled
per-resource error does not increment `Errors`. For those outcomes, inspect
the invocation logs and work counters. To diagnose a missed run, check
`Invocations` for the same function and `AWS/Events` `FailedInvocations` for
target-delivery failures. A native error datapoint proves neither downstream
ingestion nor notification delivery; verify those in the receiving system.

## Task and investigation lifecycle

`InvestigationCreations` (`Sum`, dimensions exactly `ECSCluster`) is emitted when
EFS `CreateAccessPoint` succeeds, including `skip_task`. Workspace reuse and
`AccessPointAlreadyExists` do not increment it. It measures successful creation
API responses, before EFS readiness or task launch; later failures do not erase
it. Retries, crashes and EMF delivery mean this is not an exact inventory.
This signal covers the human create-investigation entrypoint; the PagerDuty
creator does not attach this observer. It is not an inventory of all workspaces.
The event includes `ActorUsername` from the authenticated creation path,
`ClusterID`, `InvestigationID` and `AccessPointID` as log properties only.

An EventBridge rule sends this deployment's ECS RUNNING/STOPPED state-change
events to the task reaper's read-only observation route. That route describes
the task and emits `TaskLifecycleEvents` (`Sum`) with exactly `ECSCluster`,
`State`, `StopCode`. It never lists tasks, stops a task or runs the scheduled
reaping path. It covers manual stop, handover, reaping, container exit and failed
startup, rather than counting only successful StopTask API requests.
`StopCode` is a bounded ECS classification, with `none` on RUNNING and `unknown`
for unrecognized codes. Maintenance tasks without the investigation/owner tag
pair are excluded. Missing task metadata/tags raises an invocation error for
retry; metadata can still expire before successful processing.

`TaskRuntimeSeconds` (`Average`, `Maximum`, same dimensions) is emitted for
STOPPED observations with valid `startedAt` and `stoppedAt`, using their
difference. It excludes startup time, is not ECS Exec attachment time or billed
duration, and is omitted for failed startup or missing timestamps.

Events can be replayed, delivered late/out of order, or contain more than one
observation of the same task state. These graphs show delivered observations,
not unique task starts/stops. `EventID`, `TaskID`, `TaskVersion`, `EventTime`,
`ClusterID` and `InvestigationID` remain log properties. `OwnerUUID` is parsed
from the task's UUID tag; `OwnerUsername` is included when a username tag exists.
Neither is a metric label. These identify the tagged task owner, who may differ
from the person or service that stopped the task. Do not substitute OIDC `sub`
for a corporate UUID.

Successful close mutations also log `close_action_accepted` with verified
`ActorUsername`, `Action`, investigation/cluster IDs and the returned
`RequestToken`. Status polling emits no such event. Accepted requests may reuse
an existing request and do not prove task stop or investigation closure.

### Find who opened or closed an investigation

Use CloudWatch Logs Insights under the existing Lambda log access controls.
For the create-investigation log group:

```text
filter event in ["investigation_created", "close_action_accepted"]
| fields @timestamp, event, ActorUsername, Action, ClusterID, InvestigationID, RequestToken
| sort @timestamp desc
```

For task ownership, select the task-reaper log group:

```text
filter event = "task_lifecycle_observed"
| fields @timestamp, EventTime, State, StopCode, OwnerUUID, OwnerUsername, ClusterID, InvestigationID, TaskID, EventID, TaskVersion
| sort @timestamp desc
```

Add filters for a known username, UUID or investigation. To analyze unique
observed deliveries, deduplicate on `EventID`; this still is not an exact audit
count. Correlate `RequestToken` with #758's `request_token` in the investigation
reaper logs and the service-only S3 close request, status and receipt records.
Those records include the requester identity and recorded disposition. A
completed close can retain the directory. For stops outside the authenticated
close workflow, use CloudTrail StopTask caller evidence; the task owner and
`UserInitiated` stop code do not establish who issued the stop.

The provisioned CloudWatch datasource has metrics-only permissions. It cannot
query these log fields or attach them as series labels; direct metric access
does not grant CloudWatch Logs Insights access. Use the restricted log reader
for the attribution queries above.

## Investigation close graphs (PR #758)

The close panels consume the contract from merged
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758).
They remain empty until the producer
is deployed and publishes the metrics in the datasource's account/region.
Every close metric uses exactly
`ECSCluster`, `Outcome`, `Phase`, `ReasonClass`, `Retryable` as dimensions. The
last four are bounded by the producer; correlation IDs remain in restricted logs.

| Metric | Statistic / interpretation |
|---|---|
| `InvestigationCloseFailedRequests` | Sum; first observed persisted retained/cleanup_incomplete request, best-effort deduplicated by a service-only S3 marker |
| `InvestigationClosePasses` | Sum; actual reaper passes, including waits and completion |
| `InvestigationCloseRetryAttempts` | Sum; subset of passes retrying previously observed failures or recovering verified checkpoints |
| `InvestigationCloseRecoveryFailures` | Sum; unsuccessful verified cleanup, including repeated checkpoint rejection without a new transition |
| `InvestigationCloseStatusTransitions` | Sum; persisted status/phase changes; the lifecycle chart selects `Outcome=completed` for closure |
| `InvestigationClosePassErrors` | Sum; passes with a failed stage |
| `InvestigationCloseIntentCancellations` | Sum; cancelled unactivated intents, not failed closures |
| `InvestigationCloseAccountingGap` | Sum; detected failure/skipped telemetry accounting; does not detect every crash |
| `InvestigationCloseRetryAgeSeconds` | Maximum; age since the first observed failure on a retryable retained pass |
| `InvestigationCloseVerifiedCleanupAgeSeconds` | Maximum; age of the original verified attempt on unsuccessful cleanup, omitted if that timestamp is unknown |

Passes, transitions and retries are not unique-request totals. First-failure
classification does not track later changes in cause. Expected waits and
completed closure with retained directories are not failures. Ages are per-pass
observations, not current backlog gauges: the default reaper cadence is eight
hours, and no sample does not establish zero backlog. Marker deduplication does
not guarantee exactly-once CloudWatch delivery; crashes can miss observations.
Investigate status/receipts and preserved checkpoints before retrying cleanup.

The reaper conditionally creates a zero-byte object under the existing
service-only `_boundary-close/telemetry/failed/` audit prefix for each first
observed failure. This prevents re-emission by later passes, including after
cold starts. The object is subject to audit-bucket retention and is never read
by the close workflow. This is best-effort operational telemetry, not exactly-once
CloudWatch delivery: a crash between the status write, marker creation, and
EMF publication can miss a sample; Logs delivery can also duplicate samples.
There is no historical backfill. A gap event reports detected failures, not
crashes in that window. The metric producer does not configure notification delivery.

### Inspect an unsuccessful close

1. Run `rosa-boundary investigation close <cluster-id> <investigation-id> --status`
   to read the recorded outcome without submitting another request.
2. In restricted reaper logs, filter on `request_token` and check the latest
   `close_pass_finished` entries. For verified cleanup, correlate the original
   `attempt_id`, failed stages, and recorded disposition with the verification
   evidence and receipt. A task-definition failure can leave partial changes
   even if the recorded count is zero. A missing access point alone is not proof
   of completion or directory removal.
3. Respect manual holds; obtain fresh consent after handover. For other
   non-retryable outcomes, investigate identity, storage, or record integrity
   before requesting close again. For retryable failures, compare age and
   repeated passes with the reaper cadence. If verified recovery keeps failing,
   inspect the stage without replacing the checkpoint or manually deleting data.

## Bedrock usage and alerts

The dashboard consumes native `AWS/Bedrock` `Sum` for `Invocations`,
`InputTokenCount`, `OutputTokenCount`, `CacheReadInputTokenCount` and
`CacheWriteInputTokenCount`, plus `Average`/`Maximum` for `InvocationLatency`
(milliseconds), with exactly the `ModelId` dimension.

Query `InvocationClientErrors`, `InvocationServerErrors` and
`InvocationThrottles` with **no dimensions** and `matchExact=true` for regional
totals. Those panels deliberately ignore the model filter. The optional exporter
also collects dimensionless `Invocations`; its alert rules select `model_id=""`:
AWS publishes some errors before resolving a model ID. Never add model rollups
to dimensionless totals, which would double-count. Throttled requests are not
included in Invocations/client/server errors. Quota rejections can appear as
client errors; inspect both signals. See the
[AWS metric reference](https://docs.aws.amazon.com/bedrock/latest/userguide/monitoring-runtime-metrics.html).

These are account-wide regional metrics, including callers outside Boundary.
Cross-region inference can differ from the charged region. Token pricing varies
by model, caching, service tier and inference mode; the dashboard does not turn
tokens into speculative dollar costs.

[Prometheus alert rules](../../dashboards/alerts/rosa-boundary.rules.yaml) are a
handoff for App-SRE, not automatically deployed notifications. They cover
observed Bedrock throttles/server errors and a stale optional billing collector.
They use period gauges with `max_over_time`, not `rate` or `increase`, and allow
for the existing ten-minute collection delay. Scraping 60-second buckets every
120 seconds can still miss errors; these are not complete error accounting.
Agree recipients, routing and severity with App-SRE, then test a synthetic
notification in the receiving system. Collector absence needs an explicit
per-account rule at onboarding; a stale-series rule alone cannot detect a
collector that has never published or whose series is older than 26h.

Dollar alerts already exist in the account root's
[Bedrock monthly budget](../../deploy/account/bedrock-budget.tf): actual-spend
email notifications at 50%, 80% and 100% of its configured limit. They are
account-wide, delayed billing notifications, not regional alerts or inference
limits. Verify the effective limit and destination through the owning Git/HCP
configuration before relying on notification delivery. Regional spend thresholds
and any additional cost-service/provider names need explicit operating limits;
no arbitrary dollar threshold or new email destination is introduced here.

## Regional cost export

The optional [collector](../../lambda/cost-metrics/handler.py) reads AWS Cost
Explorer in `us-east-1` and emits the following `ROSABoundary` snapshots:

| Metric | Dimensions / meaning |
|---|---|
| `RegionalCostMonthToDateUSD` | `BillingRegion`, `Service`; unblended account cost for the current UTC month through yesterday, excluding today |
| `RegionalCostLastCompleteDayUSD` | `BillingRegion`, `Service`; unblended cost for the previous UTC calendar day |
| `CostCollectionTimestampSeconds` | No dimensions; Unix time of the last fully queried and published collection |

Read all three with `Maximum` and original CloudWatch timestamps. Costs are
snapshots, not counters; negative adjustments are valid. The collector filters
`LINKED_ACCOUNT` to its own account even if its identity has payer access,
paginates both queries before publication, and normalizes an empty AWS billing
region to `global`. It also queries the prior month so previously active
region/service series reset to zero when inactive or at month rollover. There
are no date, request, actor or resource dimensions. Financial data remains
subject to AWS estimation, delayed arrival and revision; a successful query does
not establish a complete bill. `CostDataThrough` in logs is the exclusive end
date; `BillingMonth` identifies the MTD period.

One collector runs four times daily in `legacy_policy_region` and exports **all**
charged regions/services. Dashboard billing queries stay in the singleton's
hosting region, `us-east-1`; use **Billing region** for charged-region selection.
The dashboard shows the original sparse datapoints in a separate 26-hour window
for relative selections, without carrying snapshots forward. Check the last
successful collection stat alongside those points: a snapshot observed in the
window can be old, and no snapshot does not mean zero spend. For the separate
exporter-based alert path, the freshness rule uses
`last_over_time(...[26h] offset 10m)`; it does not affect the dashboard. Billing
data can lag a day or more, so use native usage metrics for operational response
and budget notifications for delayed dollar thresholds.

The Bedrock-specific cost panel selects the exact `Amazon Bedrock` service name,
matching the current budget. Inspect **AWS cost service** for provider or
Marketplace charges under other names; neither panel claims resource-tag-based
Boundary-only attribution or a complete Bedrock invoice across those services.

### Enable collection and ingestion

1. Through reviewed Git configuration, set account
   `enable_cost_metrics_role=true` and apply the account identity first. It has
   Lambda trust only, with no regional permissions or static credentials.
2. In a separate change, set `enable_cost_metrics=true` only in the designated
   `legacy_policy_region` regional workspace. Other regions reject activation.
   The regional root owns the Lambda, log group, schedule and inline grants:
   `ce:GetCostAndUsage` (AWS requires resource `*`) and log writes only to its
   own log group. It does not reuse a task, reaper or external-reader identity.
3. Use the staging Git/PR/HCP delivery path, inspect the owning
   [workspace declarations](../../hcp-terraform/rosa-boundary/main.tf), add the
   new input variables there when activating, and review downstream plans and
   effective apply gates. Do not edit live workspace variables directly or use
   a local dev apply against staging. This change leaves collection disabled.
4. Cost Explorer must be enabled and accessible for the account. Review API
   charges, pagination and custom-metric cardinality before activation: two
   queries per run (eight requests/day before pagination), two metric identities
   per observed region/service pair, plus one freshness identity. API calls,
   custom metrics, logs, Lambda, exporter polling and query costs are additional.
5. Query the metrics directly through **AWS rosa-boundary-stage** in `us-east-1`.
   The optional exporter is not needed to populate this dashboard. For the
   separate Prometheus alert path, merge the
   [exporter metric fragment](../../dashboards/cloudwatch-exporter-metrics.yaml)
   into App-SRE's configuration, preserving its existing identity and metric
   rules. Collect costs from the singleton's hosting region; do not create
   another collector per charged region.
6. Verify actual CloudWatch dimension sets and a known billing snapshot. Test
   missing data and the last-collection stat separately from billing delay,
   then enable separately routed alert rules. No local test or dashboard import
   proves live billing permissions or notification delivery.

## Update the dashboard

Edit [rosa-boundary.json](../../dashboards/rosa-boundary.json), then regenerate
its [deployment ConfigMap](../../dashboards/manifests/grafana-dashboard-rosa-boundary.configmap.yaml):

```sh
python3 scripts/generate_dashboard_manifest.py
```

Commit both files. CI can check that the manifest matches the JSON with:

```sh
python3 scripts/generate_dashboard_manifest.py --check
```

The check also runs through pre-commit when dashboard files or the generator
change. To preview changes, import the JSON into Grafana stage. Keep changes in
Git; provisioned dashboards can overwrite UI edits.

## Delivery and ownership

Boundary maintains the dashboard JSON, generated ConfigMap, and dashboard SaaS
targets. App-SRE maintains Grafana, datasources, and optional exporter collection.
App-interface deploys `/dashboards/manifests` into the `ROSA Boundary` folder.
Its configuration lives in:

| Configuration | app-interface file |
|---------------|--------------------|
| Dashboard deployment | [saas-rosa-boundary-dashboards.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/data/services/osd-operators/cicd/saas/saas-rosa-boundary-dashboards.yaml) |
| Grafana folder provisioning | [grafana-dashboards.configmap.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/resources/observability/grafana/grafana-dashboards.configmap.yaml) |
| CloudWatch datasource | [datasource provisioning (!221924)](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924) |
| Optional staging exporter | [cloudwatch-exporter-config.configmap.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/resources/observability/cloudwatch-exporter/rosa-boundary-stage/cloudwatch-exporter-config.configmap.yaml) |

## Stage validation evidence

After an approved deployment:

- Record the deployed revision/artifact, staging account, `us-east-1`, ECS
  cluster, datasource UID and query timestamps.
- For an approved task-creation attempt, verify the standalone EMF log and
  CloudWatch `TaskCreationRequests` Sum with the expected dimensions.
- Query a native Lambda metric and a custom `ROSABoundary` metric through
  **AWS rosa-boundary-stage**, UID `rosa-boundary-stage-cloudwatch`. Confirm
  query errors and no-data behavior without treating gaps as zero. Check that
  no actor/request dimensions are queried.
- In Grafana stage, confirm the provisioned dashboard, native dimension filters,
  original bucket timestamps and automatically selected periods. Inspect a
  known activity window; local JSON checks cannot prove query rendering.
- Follow an approved task's RUNNING/STOPPED observations through the task-reaper
  log group and CloudWatch. Verify owner fields stay out of metric dimensions
  and stopped tasks without a start timestamp omit runtime. A STOPPED event
  alone does not prove successful audit sync.
- After #758 is deployed, compare known failed requests, retries and completed
  transitions with close status/receipt records; check age gaps against the
  actual reaper cadence, without claiming the charts inventory the backlog.
- When billing is enabled, compare a snapshot with Cost Explorer for the same
  linked account, dates, charged region and service. Check sparse snapshots and
  last-collection display separately from billing delay. Verify notification
  routing with App-SRE; a passing rule syntax check does not prove delivery.
- Create and clean up resources only through the approved staging workflow.
  Local unit tests and manifest checks cannot establish this live evidence.
