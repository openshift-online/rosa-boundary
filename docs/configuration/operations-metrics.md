# Boundary operations metrics and dashboard

The dashboard covers task and investigation lifecycle, close finalization,
Lambda health, Bedrock usage, and regional account costs. Exporter onboarding and
Grafana delivery are separate from metric emission; a CloudWatch datapoint does not prove
Prometheus ingestion. New signals require the
[exporter handoff](../../dashboards/cloudwatch-exporter-metrics.yaml) as well as
the emitting code. Close panels depend on
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758), which was
still open when these panels were added (reviewed head `316ea311`).

The [Lambda handler](../../lambda/create-investigation/handler.py) and
[metric tests](../../lambda/create-investigation/test_handler.py) define what is
emitted. The [dashboard JSON](../../dashboards/rosa-boundary.json) defines what
Grafana queries and displays; the [manifest generator](../../scripts/generate_dashboard_manifest.py)
packages it for deployment.

## View the dashboard

Open [ROSA Boundary in Grafana stage](https://grafana.stage.devshift.net/d/rosa-boundary).
Choose `aws-resources-exporter-stage` or `aws-resources-exporter-production` in
**Datasource** to select an environment. **Region** and **Lambda function** refresh
with the datasource and default to All. Function filters apply to Lambda panels.
Production metrics require production exporter onboarding. **ECS cluster** filters
Boundary custom metrics; **Bedrock model** filters model usage/latency.
**Billing region** and **AWS cost service** select charged-region costs independently
of **Region**, which selects operational telemetry. The cost collector runs in
one region but exports charges for all billing regions.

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
rollups are emitted. Custom metric storage, Logs ingestion, and exporter polling
costs still require review. EMF delivery can duplicate samples and is not an
exact accounting or audit source.

## Read the charts

CloudWatch panels use `offset 10m` for collection delay: at 12:10 the query
looks back to 12:00 and shows the latest available sample as of that time, not
necessarily the 12:00 bucket itself. Exporter health panels are not offset: they
show current scrape and collection status. A healthy scrape and zero reported
collection errors do not prove that datapoints are present or complete.

The exporter requests 60-second buckets and is scraped every 120 seconds, so
buckets can be missed or repeated. Charts show sampled bucket values, not totals
for the selected range; gaps are not zeros. Read task-creation panels as
[attempts, not readiness](#task-creation-contract). Lambda errors count failed
invocations, not every handled application error.

## Exporter and dashboard semantics

Configure the exporter to read namespace `ROSABoundary`, metric
`TaskCreationRequests`, dimensions **exactly** `ECSCluster` and `Outcome`, and
statistic `Sum`. Select the intended ECS cluster and region explicitly. Confirm
the actual exported Prometheus name and dimension labels for the chosen exporter
version before writing dashboard queries.

The metric is published at standard 60-second resolution, which is its storage
granularity, not a required request period. Match the requested period to the
scrape interval: exporters commonly publish only the **most recent** datapoint
of the requested window, so a 60-second period scraped every 300 seconds
silently discards four of every five minutes. Either request a 300-second
period, or enable the exporter's export-all-datapoints behaviour and confirm the
metrics store accepts out-of-order timestamps. Add a delay so the requested
window is closed; CloudWatch publication lags, and the newest bucket is
incomplete.

This is a CloudWatch period count, not a process-lifetime Prometheus counter;
do not apply `rate()` or `increase()` to it. Summing repeated scrapes of the same
CloudWatch period will also overcount. Choose timestamp, lookback, delay, and
scrape settings together and verify them against known attempts.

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

The provisioned Grafana dashboard uses a Prometheus datasource. It cannot query
these log fields or attach them as series labels; no CloudWatch Logs datasource
or expanded log-reader permissions are provisioned by this change.

## Investigation close graphs (PR #758)

The close panels consume the contract from
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758) without
copying its implementation into this branch. They remain empty until that code
is deployed and the exporter rules are applied. Every close metric uses exactly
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

## Bedrock usage and alerts

The dashboard consumes native `AWS/Bedrock` `Sum` for `Invocations`,
`InputTokenCount`, `OutputTokenCount`, `CacheReadInputTokenCount` and
`CacheWriteInputTokenCount`, plus `Average`/`Maximum` for `InvocationLatency`
(milliseconds), with exactly the `ModelId` dimension.

Export `InvocationClientErrors`, `InvocationServerErrors`, `InvocationThrottles`
and `Invocations` **also without dimensions**. Regional error/throttle panels
and rules select `model_id=""` and deliberately ignore the model filter:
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

Export all three with `Maximum` and original CloudWatch timestamps. Costs are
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
charged regions/services. Billing panels intentionally do not filter on the
collector's scrape `region`; use **Billing region** instead. The dashboard uses
`last_over_time(...[26h] offset 10m)` to retain sparse snapshots between runs and
shows collector age separately. It may show yesterday's snapshot during an
outage; stale collection is not a flat cost trend. No snapshot does not mean
zero spend. Billing data can lag a day or more, so use native usage metrics for
operational response and budget notifications for delayed dollar thresholds.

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
5. Merge the [exporter metric fragment](../../dashboards/cloudwatch-exporter-metrics.yaml)
   into App-SRE's configuration, preserving the existing identity, account/region
   labels and metric rules. Collect costs from the singleton's hosting region;
   do not create another collector per charged region. The fragment is not a
   deployed exporter config. Keep its ten-minute delay, 60-second buckets and
   original timestamps aligned with the existing scraper, or update queries
   and bucket descriptions together.
6. Verify actual metric/label names, query a known billing snapshot, test missing
   and stale data, then enable the separately routed alert rules. No local test
   or dashboard import proves live billing permissions or notification delivery.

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
targets. App-SRE maintains Grafana, datasources, and metric collection.
App-interface deploys `/dashboards/manifests` into the `ROSA Boundary` folder.
Its configuration lives in:

| Configuration | app-interface file |
|---------------|--------------------|
| Dashboard deployment | [saas-rosa-boundary-dashboards.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/data/services/osd-operators/cicd/saas/saas-rosa-boundary-dashboards.yaml) |
| Grafana folder provisioning | [grafana-dashboards.configmap.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/resources/observability/grafana/grafana-dashboards.configmap.yaml) |
| Staging metric collection | [cloudwatch-exporter-config.configmap.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/resources/observability/cloudwatch-exporter/rosa-boundary-stage/cloudwatch-exporter-config.configmap.yaml) |

## Stage validation evidence

After an approved deployment:

- Record the deployed revision/artifact, account, region, ECS cluster, exporter
  configuration and owner, and query timestamps.
- For an approved task-creation attempt, verify the standalone EMF log and
  CloudWatch `TaskCreationRequests` Sum with the expected dimensions.
- Follow a native Lambda metric and the custom metric through the exporter and
  `aws-resources-exporter-stage`. Record actual series names and account/region
  labels; confirm no request or actor labels are exported.
- In Grafana stage, confirm the provisioned dashboard and datasource selection,
  region and function filters, the ten-minute offset on CloudWatch panels, and
  unshifted exporter health. Compare against the known attempt and capture
  missing-data behavior without treating gaps as zero or scrapes as totals.
- Follow an approved task's RUNNING/STOPPED observations through the task-reaper
  log group, CloudWatch and exporter. Verify owner fields stay out of metric
  dimensions and that stopped tasks without a start timestamp omit runtime.
  A STOPPED event alone does not prove successful audit sync.
- After #758 is deployed, compare known failed requests, retries and completed
  transitions with close status/receipt records; check age gaps against the
  actual reaper cadence, without claiming the charts inventory the backlog.
- When billing is enabled, compare a snapshot with Cost Explorer for the same
  linked account, dates, charged region and service. Check sparse snapshots and
  stale-collector behavior separately from billing delay. Verify notification
  routing with App-SRE; a passing rule syntax check does not prove delivery.
- Create and clean up resources only through the approved staging workflow.
  Local unit tests and manifest checks cannot establish this live evidence.
