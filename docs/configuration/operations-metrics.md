# Boundary operations metrics and dashboard

The dashboard covers task and investigation lifecycle, close finalization,
Lambda health, Bedrock usage, and native AWS estimated charges. Its **AWS account**
selector defaults to the **AWS rosa-boundary-stage** CloudWatch datasource, UID
`rosa-boundary-stage-cloudwatch`, provisioned by
[app-interface !221924](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924).
That identity has `cloudwatch:ListMetrics` and `cloudwatch:GetMetricData` in
`us-east-1` only.
Close panels depend on the emitting code from
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758).

Three producers publish the custom metrics. The create handler records human
workspace creations and task-launch outcomes, the task reaper observes ECS
state changes, and the investigation reaper records close finalization.
[Create handler](../../lambda/create-investigation/handler.py) ·
[Creation metric tests](../../lambda/create-investigation/test_handler.py) ·
[Task observer](../../lambda/reap-tasks/task_observability.py) ·
[Close observer](../../lambda/reap-investigations/close_observability.py)

The dashboard JSON defines the Grafana queries and the generator packages it
for deployment. [Dashboard JSON](../../dashboards/rosa-boundary.json) ·
[Manifest generator](../../scripts/generate_dashboard_manifest.py)

## View the dashboard

Open [ROSA Boundary in Grafana stage](https://grafana.stage.devshift.net/d/rosa-boundary).
Use **AWS account** to select a provisioned CloudWatch datasource whose name
starts with `AWS rosa-boundary-`. Staging is the default. When the production
datasource is provisioned in the same Grafana instance with this naming prefix,
it appears in the selector without changing the dashboard JSON; its UID need
not follow a naming convention. Every panel and dimension selector uses the
selected datasource, including billing. Switching accounts refreshes the
dimension lists for that account. Only one datasource is selected at a time.

Queries remain in `us-east-1`, matching the existing datasource permissions.
Production requires its own datasource and metrics-read permissions in that
region. Other operational regions require a separate dashboard change and
appropriate datasource access.

**Lambda function** filters the native Lambda panels. **ECS cluster** filters
Boundary lifecycle, close and running-task metrics. Grafana discovers each
deployment from the `AWS/Lambda` `Invocations` series for its scheduled
`<cluster>-reap-tasks` function and removes the suffix to get the ECS cluster
name. A deployment with only workspace creations or close activity appears
after its first reaper invocation becomes discoverable. Both selectors use the
`rosa-boundary-` prefix. **All** expands to their discovered values.
**Bedrock model** filters model usage/latency, while regional errors and throttles
include all models. Variables use CloudWatch `dimensionValues` queries.
CloudWatch discovery normally lists metrics published within the last two weeks;
an empty selector can mean no recent metric identity.

In metric queries, keep a variable dimension as a scalar string, for example
`"FunctionName": "$function"`. Grafana's CloudWatch plugin expands that string
into the selected values. An array such as `["$function"]` is treated as literal
dimension values by Grafana 11.6 and silently returns no matching samples.

The close-pass overview names each stack segment in its metric-math query.
The close diagnostic panels use Grafana field display-name overrides to show
dimensions such as phase and reason. Keep the underlying CloudWatch search
labels static. Grafana appends dimension expressions to them, and repeating all
close dimensions there exceeds AWS's limit of six dynamic label expressions.

**AWS cost service** filters the native estimated service charges. The account
total ignores this filter. Costs cover worldwide charges visible to the
datasource account; `us-east-1` is where AWS publishes billing metrics, not a
charged-region filter. Billing panels use a separate seven-day window for
relative dashboard ranges so short operational views can still show billing
updates. Grafana keeps explicitly selected absolute ranges.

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
`blocked` means the creation workflow returned HTTP 409. This includes active
session or ownership conflicts during handover, an existing durable close
record, and conflicting EFS access-point metadata. The response gives the
specific reason. Other exceptions during this workflow count as `failure`,
including AWS errors during setup, launch, or tagging.

The task-creation panel shows **requests per minute**, separately for each ECS
cluster and outcome. It divides each CloudWatch `Sum` by the automatically
selected bucket duration in seconds and multiplies by 60. For example, 15
attempts in a five-minute bucket display as 3 requests/minute. This is a bucket
average rate, not the derivative of a counter or a cumulative request total.
The rate keeps the same units when the dashboard time range changes. The query
uses `60 * FILL(metric_a, 0) / $__period_auto`, where `metric_a` is the hidden
`Sum` query with period `auto`; Grafana expands the macro to the same duration
used for that query. Dynamic labels preserve the ECS cluster and outcome.
Missing buckets within discovered outcome series are filled with zero so the
line shows idle intervals and isolated traffic spikes. Entirely absent outcome
series remain absent. Zero means no reported attempts in that bucket; it cannot
distinguish idle traffic from missing telemetry or establish service health.

`blocked` is a protective rejection and can occur during normal use; there is
no defined expected count or target percentage. Increased blocked traffic can
indicate duplicate creation requests or contention for an active investigation.
The outcome rate is not an end-to-end availability measure.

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
Insights under the Lambda log group's access controls, but is not exposed as
a CloudWatch metric dimension or dashboard series label. For example, select the
intended Lambda log group and time range and query:

```text
filter ispresent(TaskCreationRequests) and ispresent(ActorUUID)
| stats sum(TaskCreationRequests) as Attempts by ActorUUID, Outcome
```

This reports logged attempts within the selected range, not an exact audit
count. The event contains no username, OIDC subject, token, request ID,
investigation ID, requested cluster ID, task ARN, or error text. AWS account and
region are selected by the CloudWatch reader.

## Publication and cost

The handler writes one standalone JSON event to stdout using CloudWatch
[Embedded Metric Format (EMF)](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_Embedded_Metric_Format_Specification.html).
CloudWatch Logs extracts the metric asynchronously from the Lambda log stream.
The JSON must reach Logs unchanged, without a logging prefix or an outer JSON
wrapper. Keep this requirement when changing runtime logging configuration.
This uses existing Lambda logging permissions; no `cloudwatch:PutMetricData`
permission or new AWS client is required. The shared helper uses the pinned Powertools layer and writes one standalone EMF document per emission. Single samples remain scalar properties for Logs Insights. An emission error
is logged with a fixed message and does not change the creation response.

TaskCreationRequests has at most three custom metric identities per ECS cluster,
account and region, plus one small log event per completed attempt. No additional dimension
rollups are emitted. Custom metric storage, Logs ingestion, and metric queries
still incur charges that require review. EMF delivery can duplicate samples and
is not an exact accounting or audit source.

## Read the charts

The opening view follows the selected time range (24 hours by default). Read
the four trends together, then expand the relevant diagnostic row.

| Signal | How to interpret it |
|---|---|
| Task launches | Compare successful, failed and blocked attempts per minute. A blocked launch is an HTTP 409 from the creation workflow. A successful launch records the API workflow returning. Check the ECS signal for tasks actually running. |
| Running ECS tasks | Container Insights publishes `TaskCount` with the `ClusterName` dimension. Each point is the highest concurrent task count observed in that cluster during the interval, including maintenance tasks. An idle cluster can stop reporting even while its scheduled reaper keeps it visible in the selector. |
| Close passes | Each interval with reported passes has two stacked bars of equal height for the selected clusters. The left bar shows retries or recoveries and other passes. The right shows passes with and without a reported stage error. A pass can both retry and fail. Either bar gives the total volume. Hover for the two percentages. Use **Close diagnostics** to check the oldest observed failure against the reaper cadence. |
| Lambda execution time | CloudWatch computes p95 and p99 from duration samples for each function in each interval. In a quiet interval a single invocation can set both values. Compare a spike with that function's traffic and error percentage in **Lambda diagnostics**. |

The cluster gauge uses the [Container Insights metrics for ECS](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Container-Insights-metrics-ECS.html).
Regional Terraform enables Container Insights on the Boundary ECS cluster.
Lifecycle deliveries can be duplicated or arrive out of order, so subtracting
observed stops from starts cannot establish concurrency.

Grafana chooses the CloudWatch interval according to the time range and metric
retention. Throughput divides a bucket's `Sum` by its duration, scaled to
minutes for Lambda and Bedrock, or hours for ECS lifecycle deliveries.
For example, 1,500 output tokens in five minutes appears as 300 tokens/min.
The drill-downs keep counts per interval for rare events such as first failed
closes and stops by cause. Use the query inspector to see the returned period,
dimensions and statistic.

**Lambda diagnostics** shows a percentage panel for each selected function.
The execution error percentage is `100 × Errors / Invocations`. The throttle
percentage is `100 × Throttles / (Invocations + Throttles)` because Lambda
excludes throttles from invocations. With ten executions, one error and two
throttles, the two percentages are 10% and 16.7%. A zero denominator leaves
a gap. Handled application failures can return successfully at the Lambda level.

Look for the timestamp of the last observation. Recent intervals can be partial.
A blank chart can mean idle traffic, delayed publication or a missing producer.
Only the task-launch chart explicitly fills missing intervals in discovered
outcome series. Percentiles describe samples in individual intervals. Compare
the corresponding traffic or stop volume before interpreting a tail in sparse
data.

Cost panels request native `AWS/Billing` `EstimatedCharges` with `Maximum`
in six-hour buckets. Each point is a month-to-date estimate at that time,
not spend during the bucket. Values reset monthly and can be revised.
The dashboard shows six-hour billing estimates as bars. Service bars stack the
selected services to show their contributions at each timestamp. Each bar is a
month-to-date estimate, not six-hour spend. Explicit null samples remain gaps;
estimates from different timestamps are neither summed nor filled with zero.

## ECS-on-EC2 session pool

The optional session pool publishes EMF into the same `ROSABoundary`
namespace: `ReadySlots`, `PromotionBlocked` and `OverdueHosts` from each
reconcile, and one terminal canary result per run (`CanaryCompleted`,
`CanaryFailure`, `CanaryDurationSeconds`, `CanaryMountReadSeconds`).
Dimensions are only `Environment`, `Region` and, for canary metrics,
`RunType` (`baseline` or `candidate`); run IDs, AMI IDs, launch-template
versions and container digests are structured log fields rather than
dimensions. Host memory (`mem_used_percent`) is published separately by the
CloudWatch agent into `ROSABoundary/SessionPool`. Baseline freshness is
evaluated on the `baseline` series alone, so a candidate result cannot
satisfy it. These series exist only where `enable_ec2_session_pool` is set.
See the [session pool runbook](../runbooks/ec2-session-pool.md) for alarms
and response steps.

## Reaper invocation errors

Inspect the native `AWS/Lambda` `Errors` metric (`Sum`)
for each reaper separately. Use the `FunctionName` dimension for
`<project>-<stage>-reap-tasks` and `<project>-<stage>-reap-investigations`
in each deployment account and region. Regional Terraform does not configure
reaper alarms or notifications.

The task reaper also handles ECS lifecycle observations. Its native invocation,
error and duration metrics include both event-driven observation and scheduled
reaping; check the log event type before attributing an error to cleanup.
Invocation activity alone cannot prove the scheduled reaper ran. In Logs Insights select the task-reaper group and filter structured logs with `filter message like /^Reaper summary:/`; select `function_request_id` to correlate related messages. Use the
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
for unrecognized codes. A task with both `investigation_id` and `oidc_sub` is
counted, including older sessions. If either tag is missing, the observer
retries a task marked `BoundaryResource=session` or carrying the launcher's
36-character hexadecimal `startedBy` identifier. A missing task description
also triggers a retry. Standalone tasks without these session markers are
skipped, including untagged maintenance tasks.

`TaskRuntimeSeconds` measures elapsed time from `startedAt` to `stoppedAt`
for observed STOPPED events. The panel shows native p50 and p95 by cluster and
stop code. A stop still counts when either timestamp is missing or invalid, or
the difference is negative. In those cases it contributes no runtime sample.
Runtime excludes startup time. ECS Exec attachment time and billed duration
are separate measurements.

Events can be replayed, delivered late/out of order, or contain more than one
observation of the same task state. The observer timestamps the metric when it
emits it and preserves the original ECS event time in the log. Each delivery
can contribute to the plotted rate. `EventID`, `TaskID`, `TaskVersion`, `EventTime`,
`ClusterID` and `InvestigationID` remain log properties. `OwnerUUID` is parsed
from the task's UUID tag; `OwnerUsername` is included when a username tag exists.
Neither is a metric label. These identify the tagged task owner, who may differ
from the person or service that stopped the task. Do not substitute OIDC `sub`
for a corporate UUID.

The creator logs `close_action_accepted` for each successfully handled close
action except status polls. It records the verified actor, action, deployment,
cluster and investigation. Read the result fields to determine what happened.

| Action | Result fields |
|---|---|
| `request_close` | `RequestToken`, `Status` and `Duplicate`. A duplicate returns the previously recorded token. |
| `close_session` | `TaskID` and `Status=stop_requested`. Check for the subsequent ECS STOPPED observation. |
| `register_auto_close` | `TaskID` and `Registered=true` identify the recorded intent. |
| `cancel_auto_close` | `TaskID` and `Cancelled`. False means no matching intent existed. True means the handler wrote the cancellation. |

### Find who opened or closed an investigation

Use CloudWatch Logs Insights under the existing Lambda log access controls.
For the create-investigation log group, query the top-level `event` field, not the human-readable `message`. The same query covers `investigation_created` EMF and the structured `close_action_accepted` log:

```text
filter event in ["investigation_created", "close_action_accepted"]
| fields @timestamp, event, ActorUsername, Action, ClusterID, InvestigationID, TaskID, RequestToken, Status, Duplicate, Registered, Cancelled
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

## Bedrock usage and existing budget notifications

The dashboard consumes native `AWS/Bedrock` `Sum` for `Invocations`,
`InputTokenCount`, `OutputTokenCount`, `CacheReadInputTokenCount` and
`CacheWriteInputTokenCount`. The dashboard shows these as invocations or tokens
per minute, using exactly the `ModelId` dimension. Native p95 and p99
`InvocationLatency` measure time to the last token in milliseconds. Compare an
increase with output token throughput and request volume for the same model.

Query `InvocationClientErrors`, `InvocationServerErrors` and
`InvocationThrottles` with **no dimensions** and `matchExact=true` for regional
totals. Those panels deliberately ignore the model filter.
AWS publishes some errors before resolving a model ID. Never add model rollups
to dimensionless totals, which would double-count. Throttled requests are not
included in Invocations/client/server errors. Quota rejections can appear as
client errors; inspect both signals. See the
[AWS metric reference](https://docs.aws.amazon.com/bedrock/latest/userguide/monitoring-runtime-metrics.html).

These are account-wide regional metrics, including callers outside Boundary.
Cross-region inference can differ from the charged region. Token pricing varies
by model, caching, service tier and inference mode; the dashboard does not turn
tokens into speculative dollar costs.

This dashboard change adds no alarms or notification routing. Future alarms
can use CloudWatch metrics directly, with SNS-based delivery configured in
a separate change when recipients, thresholds and ownership are agreed.

Dollar alerts already exist in the account root's
[Bedrock monthly budget](../../deploy/account/bedrock-budget.tf): actual-spend
email notifications at 50%, 80% and 100% of its configured limit. They are
account-wide, delayed billing notifications, not regional alerts or inference
limits. Verify the effective limit and destination through the owning Git/HCP
configuration before relying on notification delivery. Regional spend thresholds
and any additional cost-service/provider names need explicit operating limits;
no arbitrary dollar threshold or new email destination is introduced here.

## Native estimated charges

The dashboard reads the existing AWS metric `AWS/Billing` / `EstimatedCharges`
from `us-east-1` through the selected account datasource.

| Panel | Exact dimensions | Statistic |
|---|---|---|
| Account charges | `Currency=USD` | Maximum, six-hour buckets |
| Service charges | `Currency=USD`, `ServiceName` from **AWS cost service** | Maximum, six-hour buckets |

These are estimated month-to-date charges, updated several times daily, for
worldwide usage visible to the queried account. They are not Cost Explorer API
results, regional costs, daily spend or a final invoice. The dashboard reads
these native metrics without a collector Lambda, extra IAM role, custom billing
metrics or Cost Explorer API calls. It does not infer dollar costs from tokens.

Billing metrics require the **Receive CloudWatch Billing Alerts** preference.
Under consolidated billing, the management/payer account must enable it for
linked-account metrics to be captured. Cost Explorer being enabled alone does
not enable this CloudWatch metric. This PR does not change billing preferences;
check them through the account's normal administration process if the panels
are empty. See [AWS's billing-metric documentation](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/monitor_estimated_charges_with_cloudwatch.html).

The service selector discovers published `ServiceName` values. Select the
Bedrock service where present; provider or Marketplace charges can use other
service names. The account total always includes all services. Exact dimension
matching keeps account totals separate from service and linked-account rollups.
Check the account scope of the returned series before interpreting a total,
especially with consolidated billing. No data does not establish zero spend.

Use Cost Explorer separately when investigating daily spend, charged regions
or other billing dimensions. A custom exporter for those dimensions can be
considered in a separate change if the native metrics prove insufficient.

## Update the dashboard

Edit [rosa-boundary.json](../../dashboards/rosa-boundary.json), then regenerate
its [deployment ConfigMap](../../dashboards/manifests/grafana-dashboard-rosa-boundary.configmap.yaml):

```sh
python3 scripts/generate_dashboard_manifest.py
```

Commit both files. From the repository root, check the generated manifests and
run the dashboard query and panel tests (no AWS credentials required).

```sh
python3 scripts/generate_dashboard_manifest.py --check
uv run --group localstack pytest -q tests/unit/test_operations_dashboard.py tests/unit/test_trusted_actions_dashboard.py
```

The generator also packages the
[Trusted Actions dashboard](../../dashboards/rosa-trusted-actions.json); see the
[dashboards README](../../dashboards/README.md).

The manifest check also runs through pre-commit when dashboard files or the
generator change. To preview changes, import the JSON into Grafana stage. Keep changes in
Git; provisioned dashboards can overwrite UI edits.

## Delivery and ownership

Boundary maintains the dashboard JSON, generated ConfigMap, and dashboard SaaS
targets. App-SRE maintains Grafana and its datasources.
App-interface deploys `/dashboards/manifests` into the `ROSA Boundary` folder.
Its configuration lives in:

| Configuration | app-interface file |
|---------------|--------------------|
| Dashboard deployment | [saas-rosa-boundary-dashboards.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/data/services/osd-operators/cicd/saas/saas-rosa-boundary-dashboards.yaml) |
| Grafana folder provisioning | [grafana-dashboards.configmap.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/resources/observability/grafana/grafana-dashboards.configmap.yaml) |
| CloudWatch datasource | [datasource provisioning (!221924)](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924) |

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
- When both datasources are provisioned, switch **AWS account** between staging
  and production. Confirm every panel and dimension list uses the selected
  account, the displayed datasource name changes, and no staging query remains
  after selecting production.
- Follow an approved task's RUNNING/STOPPED observations through the task-reaper
  log group and CloudWatch. Verify owner fields stay out of metric dimensions
  and stopped tasks without a start timestamp omit runtime. A STOPPED event
  alone does not prove successful audit sync.
- After #758 is deployed, compare known failed requests, retries and completed
  transitions with close status/receipt records; check age gaps against the
  actual reaper cadence, without claiming the charts inventory the backlog.
- Verify `AWS/Billing` `EstimatedCharges` in CloudWatch and Grafana for the
  same account, currency, service, time window and six-hour Maximum statistic.
  Check billing preferences, account scope, monthly resets and no-data behavior.
  These estimates cover worldwide usage and can lag Cost Explorer or invoices.
- Create and clean up resources only through the approved staging workflow.
  Local unit tests and manifest checks cannot establish this live evidence.
