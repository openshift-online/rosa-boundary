# Boundary operations metrics and dashboard

The first metric for [ROSAENG-68823](https://redhat.atlassian.net/browse/ROSAENG-68823)
measures task-creation workflow outcomes. Exporter onboarding and Grafana delivery
are separate from metric emission; a CloudWatch datapoint does not prove
Prometheus ingestion. The [dashboard](#view-the-dashboard) shows task-creation
outcomes, Lambda invocations, errors and duration, and exporter health.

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
Production metrics require production exporter onboarding.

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

There are at most three custom metric identities per ECS cluster, account, and
region, plus one small log event per completed attempt. No additional dimension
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

A failed invocation contributes one error; asynchronous retries can contribute
more than one for the same scheduled event. A healthy no-op or a handled
per-resource error does not increment `Errors`. For those outcomes, inspect
the invocation logs and work counters. To diagnose a missed run, check
`Invocations` for the same function and `AWS/Events` `FailedInvocations` for
target-delivery failures. A native error datapoint proves neither downstream
ingestion nor notification delivery; verify those in the receiving system.

## Investigation close outcomes

The investigation reaper emits standalone JSON/CloudWatch EMF in `ROSABoundary`.
The only dimensions are the deployment `ECSCluster`, `Outcome`, `Phase`,
`ReasonClass`, and `Retryable`. The last four have bounded values; `unknown`
means there was no classified observation. Request token, pass ID, and backup
attempt ID are correlation fields in the reaper log group, not dimensions.
The new events do not include user identities, tokens used for authentication,
workspace contents, or raw errors.

| Metric | Interpretation |
|---|---|
| `InvestigationCloseFailedRequests` | First observed, persisted `retained` or `cleanup_incomplete` for a distinct request, classified at that first failure. Sum for observed first failures in a period. Later retries and changes in reason do not increment it. |
| `InvestigationCloseRetryAttempts` | Subsequent reaper passes for a previously observed failed request, or verified-checkpoint recovery passes. A retry may wait, fail again or succeed. This is not a count of failed requests. |
| `InvestigationCloseRetryAgeSeconds` | Age since the first observed failure for a request still reporting retryable `retained`. Uses the durable marker time, not a mutable status timestamp. |
| `InvestigationCloseRecoveryFailures` | Passes reporting incomplete verified cleanup or failing while preserving a verified checkpoint. Repeated rejections can increment this without a transition or a new failed request. |
| `InvestigationCloseVerifiedCleanupAgeSeconds` | Age of the original verified attempt on an unsuccessful cleanup pass, from authenticated verification evidence or the original verified checkpoint timestamp. Omitted when that anchor is unavailable. |
| `InvestigationCloseStatusTransitions`, `InvestigationClosePasses`, `InvestigationClosePassErrors`, `InvestigationCloseIntentCancellations` | Transition, actual pass, failed stage, and unactivated-intent cancellation signals. These are not unique-request counts. |
| `InvestigationCloseAccountingGap` | An attempted telemetry accounting operation failed or was skipped near the runtime reserve. |

Use `Maximum` for the age metrics. These are per-pass observations, not a
backlog inventory: no sample does not mean zero, and the reaper's configured
schedule (eight hours by default) limits freshness. Expected waits and normal
completion (including directory retention) are not failure events. CLI refusal,
poll errors, timeout, and disconnect are not reaper outcomes.

The reaper conditionally creates a zero-byte object under the existing
service-only `_boundary-close/telemetry/failed/` audit prefix for each first
observed failure. This prevents re-emission by later passes, including after
cold starts. The object is subject to audit-bucket retention and is never read
by the close workflow. This is best-effort operational telemetry, not exactly-once
CloudWatch delivery: a crash between the status write, marker creation, and
EMF publication can miss a sample; Logs delivery can also duplicate samples.
There is no historical backfill. A gap event reports detected failures, not
crashes in that window. No dashboard or alert actions are provisioned here.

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

## Remaining dashboard signals

| Requested signal | Current evidence / remaining work |
|------------------|-----------------------------------|
| Lambda health | Native `AWS/Lambda` Invocations, Errors, Duration, and Throttles, using the deployed function's `FunctionName` dimension; handled HTTP error responses return normally and are not necessarily Lambda Errors |
| Task-creation outcomes | Included in the merged App-SRE exporter config; live Prometheus/Grafana validation remains to be recorded |
| ECS launch failures | This metric includes broader setup/handover failures; add a separate launch-specific signal and account for asynchronous ECS startup failures |
| Task lifetime | Needs actual lifecycle timestamps and coverage of all stop paths; configured timeout is not observed lifetime |
| Investigation creation | Needs a signal at newly created access points; access-point reuse and `skip_task` must be distinguished |
| Task-creation availability | Define the SLI boundary and timeout/missing-data treatment before presenting an availability claim |
| Actor-level views | `ActorUUID` supports Logs Insights queries under existing log access controls; Grafana log-source access/delivery needs separate agreement; no identity metric labels |

The create-investigation Lambda does not emit separate custom metrics for token
validation failures, group denials, shared-role selection, or ECS launch failures.
Use the [Lambda troubleshooting log guidance](../runbooks/troubleshooting.md#3-lambda-function-issues)
for per-invocation messages. `TaskCreationRequests` counts authorized workflow
outcomes and is not a substitute for those log details or an exact audit count.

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
| Dashboard deployment | [saas-rosa-boundary-dashboards.yaml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/data/services/observability/cicd/saas/saas-rosa-boundary-dashboards.yaml) |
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
- Create and clean up resources only through the approved staging workflow.
  Local unit tests and manifest checks cannot establish this live evidence.
