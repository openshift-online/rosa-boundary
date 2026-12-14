# Proposal: ROSA Boundary operational SLOs

Evaluate each objective independently, per production deployment region, over a
rolling 30-day window. These are proposed starting targets, not current
commitments.

| SLO | Objective | Counts as good |
| --- | --- | --- |
| Investigation creation | **99.9%** | An eligible request for a new investigation gets a ready workspace within **5 minutes**. |
| Boundary session readiness | **99.9%** | An eligible session-start request gets a `RUNNING` ECS task with a `RUNNING` Exec agent in the Boundary container within **5 minutes**. |
| Boundary lifecycle cleanup | **99.9%** | Eligible sessions stop within **two task-reaper intervals**; eligible investigations finish verified cleanup within **two investigation-reaper intervals**. Judge task expiry, requested investigation close, and stale investigation reaping separately, not as a pooled rate. |
| Trusted Actions execution | **99.9%** | An eligible action request gets a persisted successful result within **5 minutes**, including queue time. |

Use only service-owned measurements. Correct policy denials are not failures.
Session readiness does not promise successful shell attachment. Verified backup
is a condition of successful investigation cleanup, not a separate SLO.

---

## SLIs and instrumentation

A service level indicator (SLI) is the measured percentage we compare with the
SLO target. Each SLI below defines two counts:

- **Denominator — what counts:** All eligible attempts or resources whose
  deadline has passed, including failures and those still unfinished.
- **Numerator — what went well:** The subset of those same attempts or
  resources that met the success criteria by their deadline.

Divide the numerator by the denominator to get the measured success rate.
For example, if 1,000 eligible session starts had five minutes to become ready
and 999 did so, the SLI is 999 ÷ 1,000 = 99.9%. Group attempts by when the
request started or the resource became eligible, not when it completed. Late
success is useful for diagnosis but does not undo a miss.

Use service-generated request IDs and AWS resource IDs to correlate records;
deduplicate event redelivery and internal retries, not independent user
attempts. Record IDs only in restricted records or logs, never as metric
dimensions. Keep the eligible and good counts separately and publish them to
CloudWatch with bounded dimensions (workflow, path, outcome; deployment and
region). Use structured records to reconcile missing outcomes rather than
counting only completion events. Show sample counts with percentages; zero
eligible units is **no data**. Monitor collector heartbeats and source errors
separately so an instrumentation outage cannot look like healthy idle traffic.

### 1. Investigation creation

- **Denominator:** Valid, authorized requests that need a new managed EFS
  access point. Track human and PagerDuty creation separately where enabled.
  Include the new-workspace portion of a combined create-and-launch request;
  exclude reuse, duplicate incident deliveries, and expected name conflicts.
- **Numerator:** Within five minutes of server receipt, EFS reports the intended
  access point `available` for the correct workspace and the service has
  accepted it for use. No task launch is required. A failed creation or an
  access point that never becomes available is a miss.
- **Instrument:** Add structured start and outcome records to the
  [human](../../lambda/create-investigation/handler.py) and
  [PagerDuty](../../lambda/pagerduty-create-investigation/handler.py) creators.
  Record the server receipt time, path, and access-point ID when known. Have a
  read-only observer reconcile unresolved attempts using `DescribeAccessPoints`.
  The existing `InvestigationCreations` CloudWatch metric counts successful EFS
  create responses, not readiness, and does not cover the PagerDuty creator.

### 2. Boundary session readiness

- **Denominator:** Valid, authorized session-start requests, including eligible
  attempts that fail or time out before returning a task ARN. Exclude
  investigation-only requests and intentional protective rejections. Start the
  clock at server receipt, not at `RunTask`.
- **Numerator:** Within five minutes, the same task is observed in ECS `RUNNING`
  with `enableExecuteCommand` set and the Boundary container’s
  `ExecuteCommandAgent` in `RUNNING`. A task that stops before readiness, a
  missing task after a failed launch, or an agent that never becomes ready
  misses the deadline.
- **Instrument:** Have the create Lambda record the attempt before provisioning
  and correlate the task ARN when known. Extend the read-only
  [ECS task observer](../../lambda/reap-tasks/task_observability.py) to use the
  existing ECS state-change event as a trigger, then do bounded `DescribeTasks`
  follow-up while the agent is starting. Reconcile open attempts even if no ECS
  event arrives. Publish request-to-task and request-to-agent times separately.
  The existing `TaskCreationRequests` success means the launch workflow
  returned, not that the agent was ready. AWS-side `ExecuteCommand` errors can
  aid diagnosis, but neither a client signal nor a join attempt is required by
  this SLI.

### 3. Boundary lifecycle cleanup

- **Task expiry:** Count each unique task that becomes eligible under the
  [timeout policy](../architecture/session-lifecycle.md). Start the deadline
  when the task becomes eligible, not when the reaper first notices it. Before
  the hard limit, the configured timeout and confirmed shell absence both
  matter; at the hard limit, shell presence no longer defers eligibility.
  Count success from the ECS `STOPPED` timestamp, not a successful `StopTask`
  call. Instrument the [task reaper](../../lambda/reap-tasks/handler.py) to
  record eligibility inputs and correlate with ECS lifecycle events. Reconcile
  against running-task inventory and the hard deadline independently of the
  reaper so a missed sweep or a task that never stops remains visible.
- **Investigation cleanup:** Count each distinct eligible investigation close,
  split by requested close and stale sweep. Use accepted close records and
  managed access-point inventory as the denominator, not completed reaper
  passes. Start the clock once policy permits finalization; an active shell,
  manual hold, or missing stop consent can defer it. For stale investigations,
  use the policy expiry/idle estimate, not the first sweep that notices them.
  Count success only when the matching [verified close receipt](../architecture/investigation-close.md#receipts)
  reports cleanup complete. Normal close can intentionally retain the EFS
  directory; stale cleanup must honor the configured reclamation policy.
  Reuse the investigation reaper’s close records and observer for evidence.
  Verification failure after eligibility is a miss at the deadline, not
  permission to delete anything.
- Where eligibility depends on shell observations, record the observation time
  and uncertainty. Do not invent an exact detach timestamp or treat failed SSM
  lookups as proof of an active or absent shell. Track overdue or unknown state
  and missed schedules separately; reaper invocation counts are diagnostics,
  not the SLI.

### 4. Trusted Actions execution

- **Denominator:** Valid, authorized, ready-to-run execution requests received
  by the API, including requests that fail to persist. Exclude deliberate
  policy denials and time legitimately waiting for approval, if applicable.
  Start at API receipt for immediately runnable actions, not when a worker
  claims the job.
- **Numerator:** The execution store has a `succeeded` result available to the
  runs API within five minutes. A correctly returned negative finding is a good
  result; `202 Accepted`, timeouts, infrastructure failures, and stale pending
  or running records are not.
- **Instrument:** Emit structured request-start and admission-outcome records
  from the [API handler](../../components/trusted-actions/internal/handlers/api.go),
  including eligible attempts that fail before an execution ID is returned.
  Reconcile accepted attempts against the execution store using submission and
  persisted completion timestamps. The [worker](../../components/trusted-actions/internal/worker/pool.go)
  should expose queue wait and execution time separately for diagnosis; a
  result computed by a worker but not persisted is not success. Publish new
  Trusted Actions SLI counts from the server-side collector to CloudWatch
  through the existing ECS logging path, rather than adding a public metrics
  endpoint. Use load-balancer 5xx and target health as companion signals for
  failures before the handler can classify a request.

Before alerting on the objectives, validate the signals in each region:
normal success, intentional denial, timeout without completion, duplicate
delivery, and missing telemetry. Document any failures before a service can
classify request eligibility; do not silently treat them as valid successes.
