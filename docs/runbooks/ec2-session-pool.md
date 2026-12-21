# ECS-on-EC2 session pool

Operating guide for the regional EC2 session pool, its fleet controller and
its AMI canary (ROSAENG-77370).

**Read this first.** The pool is disabled by default, and **sessions do not run
on it**. `create-investigation` refuses the EC2 backend even when the pool is
enabled, because one-session-per-host admission is not implemented. See
[Why EC2 sessions are refused](#why-ec2-sessions-are-refused). Everything else
in this runbook — provisioning, scaling, AMI rotation, the canary, retirement
— is real and reviewable, and the pool can be stood up in a disposable
environment to exercise it.

Sessions run on Fargate. Nothing in this work changes the Fargate path,
authorization, audit, Trusted Actions or the customer-access policy.

## Scope and current state

| Capability | State |
|---|---|
| Private x86_64 host pool, IMDSv2, encrypted disposable disks, no SSH, no public IP | Implemented, off by default |
| Independent CPU and memory scale-out, scale-in protection | Implemented, off by default |
| Fleet controller: AMI validation, numbered-version promotion, retirement | Implemented, off by default |
| Unattended hourly S3 Files canary gating promotion | Implemented, off by default |
| EC2-compatible base task definition | Registered for review and canary reference |
| **Routing sessions to EC2** | **Refused. Not implemented.** |

## Why EC2 sessions are refused

Fargate gives per-task isolation for free. ECS on EC2 does not: AWS documents
that [tasks on EC2 do not get per-task instance
isolation](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html).
Boundary therefore needs two separate guarantees before a session may run on a
host:

1. **one investigation per host at a time**, and
2. **no second investigation ever on a host that has already carried one.**

The mechanisms available do not establish the second one:

- **ECS resource reservation** — sizing the task to consume the whole
  instance stops ECS placing a *concurrent* second task, and that exclusion is
  atomic because it happens inside the scheduler's own placement decision. But
  the reservation is released the instant the task reaches `STOPPED`. The host
  becomes a valid placement target again immediately, while retirement is
  asynchronous. A stopped session leaves a reusable host behind for a window
  that is unbounded if the controller is throttled, failing, or simply not due
  to run.
- **ECS container-instance attributes and EC2 tags** — a "consumed" marker
  written into either would have to be applied exactly once and be visible to
  the very next placement decision. Neither API documents compare-and-set or
  read-after-write semantics, so under concurrent launches, retries or a stale
  read two callers can both believe they claimed the same free host.
- **Terminating a host after `STOPPED`** — this is a liveness property. It
  cannot deliver a safety property, because a host whose termination is
  delayed or fails must *still* never be reused.

Shipping a mechanism that looks safe and is not would be worse than shipping
none, so neither the claim mechanism nor the IAM it would need exists. The
`create-investigation` handler refuses the EC2 backend with a retryable 503
before it creates an access point, registers a task definition or launches
anything — see `require_supported_session_backend` in
`lambda/create-investigation/handler.py`, and the negative IAM assertions in
`deploy/regional/tests/ec2-session-pool.tftest.hcl`.

**What would unblock it:** a fail-closed, exactly-once host consumption record
with documented semantics, surviving concurrency, retries, task stop, and
stale or missed events, without a new coordination datastore. That design is
not settled and is deliberately not guessed at here.

## Architecture must stay x86_64

The published session image is **x86_64 only**. `.tekton/rosa-boundary-push.yaml`
pins `build-platforms` to `linux/x86_64`, and the `kube-proxy` sidecar reuses
`var.container_image`, so there is no arm64 variant to run. The Containerfile
and the root Makefile both *support* arm64, which makes this easy to get
wrong: architecture evidence comes from `.tekton/`, not from either of those.

Three places enforce it, and all three must agree:

- `ec2_pool_instance_type` (default `m7i.large`) and the x86_64 SSM AMI path
  in `deploy/regional/ecs-ec2.tf`;
- `runtime_platform.cpu_architecture = "X86_64"` on the EC2 base task
  definition — Fargate applies that default implicitly, EC2 does not;
- `validate_ami` in the fleet controller, which refuses to promote an AMI
  whose architecture is not `x86_64`.

## Sizing

Defaults are derived from the current session footprint (`container_cpu`
1024, `container_memory` 2048, sidecar `cpu` 2) with headroom for the ECS
agent, the CloudWatch agent and interactive tooling:

| Knob | Default | Why |
|---|---|---|
| `ec2_pool_instance_type` | `m7i.large` | Smallest current-generation x86_64 general-purpose size that comfortably exceeds the session footprint; Nitro and EBS-optimized for the encrypted root volume |
| `ec2_session_task_cpu` | `2048` | Whole-instance CPU so ECS cannot pack a second task |
| `ec2_session_task_memory_mib` | `7168` | Below the instance's ECS-registered memory so the task can be placed, high enough that a second cannot fit |
| `ec2_pool_root_volume_gib` | `100` | Session image plus task scratch; `ephemeral_storage` is Fargate-only and does not apply |

**Changing `ec2_pool_instance_type` requires re-deriving both task sizing
values.** They are not cosmetic: whole-instance sizing is what prevents
concurrent co-tenancy. The exact ECS-registered capacity of `m7i.large` has
not been measured on a real instance; do that before relying on the numbers.

## Scaling

Two independent target-tracking policies, either of which can add capacity:

- CPU: `ASGAverageCPUUtilization`, target `ec2_pool_cpu_target`.
- Memory: CloudWatch agent `mem_used_percent`, rolled up by
  `AutoScalingGroupName`, target `ec2_pool_memory_target`. This series exists
  only because `ec2-bootstrap.sh.tftpl` installs and configures the agent; if
  the agent is silent the policy is blind, which is why its alarm treats
  missing data as breaching.

**Neither policy scales in** (`disable_scale_in = true`), and the group sets
`protect_from_scale_in`. Capacity is only ever removed by the fleet
controller, which is the only component that can see whether a host carries a
session. No ECS managed-scaling capacity provider is attached: two
controllers writing desired capacity fight.

`desired_capacity` is shared between Terraform and the controller, so the
group carries `ignore_changes = [desired_capacity]`.

Note the cost shape: because a host would be consumed per session under the
eventual design, steady-state demand means roughly one instance launch per
session, and `ReadySlots` rather than CPU or memory becomes the practical
scaling signal. Model cost on that basis, not on average utilisation.

`ReadySlots` and `OverdueHosts` are published by a **fast capacity loop**
(`ec2_capacity_reconcile_schedule`, default `rate(1 minute)`) that also handles
scale-out and retirement of already-draining hosts. It is deliberately separate
from the 6-hourly AMI reconcile: the `-no-ready-slots` alarm evaluates a short
window with missing data treated as breaching, so the metric must be emitted at
least as often as the alarm period or the alarm fires on the emission gap rather
than on real saturation. If you lengthen this schedule, widen the alarm period
to match. AMI discovery, the candidate canary and promotion stay on the slow
`ec2_ami_refresh_schedule`.

Reserved concurrency is one, so a capacity run landing during a canary or AMI
reconcile is throttled; its scheduler retries, and a gap only long enough to
empty two consecutive alarm periods means the controller is genuinely stuck,
which is worth the alarm.

> **Enabling session placement:** this fast cadence is what makes the
> `-no-ready-slots` (and a future session-start-latency) alarm meaningful. The
> ticket also calls for *pool saturation* and *excessive session-start latency*
> alarms; confirm those are wired before flipping `SESSION_PLACEMENT_ENABLED`.

## AMI rotation

AWS publishes new ECS-optimized AL2023 AMIs through SSM public parameters. A
new AMI does not touch a running self-managed host, so rotation is this
implementation's job.

Flow, driven by EventBridge Scheduler (`ec2_ami_refresh_schedule`):

1. Read the x86_64 recommended AMI from SSM.
2. `validate_ami`: available, architecture `x86_64`, owner alias `amazon`,
   exactly one match. Anything else aborts — no canary, no promotion.
3. Create (or reuse) a **numbered** launch-template version pinned to that AMI
   ID. It is not made default.
4. Run a **candidate canary** against that exact version.
5. Promote only on a pass. The previous version stays available as the last
   known-good target; versions are never deleted.
6. Replacement capacity launches before retirement; hosts retire in batches of
   `ec2_pool_rollout_batch`.

A failed, timed-out or unverified candidate leaves the promoted version
active and raises `-promotion-blocked`. Terraform cannot undo a promotion:
the launch template carries `ignore_changes` on `image_id` and
`default_version`.

## The S3 Files canary

Whether native `s3filesVolumeConfiguration` volumes work on the EC2 launch
type is **unproven**. The canary exists to prove it per AMI, and it gates
promotion.

- **Baseline:** hourly, every enabled region, against the currently promoted
  AMI even when unchanged.
- **Candidate:** queued on AMI discovery, against the exact numbered version.
- **Isolation:** the canary host registers with a **dedicated canary ECS
  cluster**, so it can never receive an investigation session. It boots the
  **same bootstrap script a session host boots** — Terraform renders
  `ec2-bootstrap.sh.tftpl` a second time with the canary cluster and
  `boundary.pool=canary`, and ships the result inside the fleet controller's
  ZIP. That matters: `dnf install amazon-cloudwatch-agent` and the ECS
  hardening flags are the steps most likely to break on an AMI bump, and a
  canary that skipped them could pass while every real host failed. The AMI,
  block devices, metadata options, instance profile and security group come
  from the template version under test unchanged; only the subnet is
  specified explicitly, because the template leaves it to the autoscaling
  group. The canary container logs to its own group, because on the EC2
  launch type the `awslogs` driver authenticates as the container instance
  role rather than the task execution role.
- **Identity:** a dedicated canary task role that can mount exactly one file
  system and nothing else. No SRE login, no investigation image, no customer
  access, and deliberately **no** `s3:GetObject` — an S3 API read would not
  prove the mount works.
- **Image:** AWS's official `public.ecr.aws/amazonlinux/amazonlinux:2023`,
  resolved to a digest at the start of each run and reused for every retry, so
  a mid-run republish cannot change what was tested.
- **Pass condition:** mount the dedicated canary file system read-only, read
  the fixture through the mount path, and byte-compare it before the deadline.
- **Teardown:** on every outcome. Leftovers are reaped on the next reconcile.

### Reading canary metrics

One terminal result per logical run, EMF into `ROSABoundary`, dimensioned
**only** by `Environment`, `Region` and `RunType`. Run IDs, AMI IDs, template
versions, digests and host/task IDs are structured log fields, never
dimensions.

| Metric | Meaning |
|---|---|
| `CanaryCompleted` | A terminal result was produced. Absence is the freshness signal. |
| `CanaryFailure` | 1 on any non-pass, including cleanup failure. |
| `CanaryDurationSeconds` | End to end. |
| `CanaryMountReadSeconds` | Container start **plus** mount and read. ECS does not expose the mount separately, so this is a combined measurement — the log field `MountReadTimingIsCombined` records that. |

`FailureStage` in the log is one of `image_resolution`, `host_launch`,
`task_start`, `mount_read`, `fixture_mismatch`, `timeout`, `cleanup`, `none`.

### Alarms and response

| Alarm | Means | Do |
|---|---|---|
| `-baseline-failing` | Two consecutive baseline failures | S3 Files mounts are not working on the promoted AMI. Promotion is blocked. Check `FailureStage`; if `fixture_mismatch`, treat as a data-integrity problem, not a flake. |
| `-baseline-stale` | No baseline result for 75 minutes | The controller is not running or not reporting. A candidate result does **not** satisfy this alarm. Check the Lambda's errors and throttles. |
| `-promotion-blocked` | Candidate retries exhausted | Hosts are not rotating. The last known-good version is active. Investigate before overriding. |
| `-memory-telemetry-missing` | No `mem_used_percent` | Memory scale-out is blind. Check the CloudWatch agent on hosts. |
| `-launches-stalled` | Instances pending 15 min | Quota, subnet addresses, or an AMI that cannot boot. |
| `-no-ready-slots` | Pool saturated | New EC2 sessions would be refused with a retryable capacity error. |
| `-hosts-overdue` | Hosts past `ec2_pool_max_host_age_days` | Rotation is not completing; start from the canary alarms. |

Owner: the Boundary on-call rotation that owns the regional workspace.

## Retirement and drain

**[ECS draining does not stop or migrate standalone
tasks](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-draining.html).**
Setting a container instance to `DRAINING` only stops *new* placement. The
controller therefore drains, then waits.

Order, in `retire_instance`:

1. Set the container instance `DRAINING` so nothing new is scheduled onto it.
2. If any running **or pending** task remains, stop and look again next
   reconcile. **No stop is ever issued to a session.**
3. Only once idle: remove scale-in protection, then terminate.

The retirement signal is the ECS task reaching `STOPPED`. Existing auditing is
unchanged — no new audit probe, signal, bucket, prefix or retention.

The ASG lifecycle hook is a backstop for terminations the controller did not
start. The controller heartbeats while work remains and completes the action
only once the host is idle. Because EventBridge delivers the terminate event
**once**, every reconcile re-heartbeats any instance still in
`Terminating:Wait` that is carrying work; an unreadable cluster state is
treated as busy and heartbeated rather than left to expire.

**Known limitation, stated plainly:** for
`autoscaling:EC2_INSTANCE_TERMINATING`, AWS treats **both** `CONTINUE` and
`ABANDON` as permission to terminate — `ABANDON` only skips the remaining
hooks. A lifecycle hook therefore *delays* a termination; it cannot veto one.
If the heartbeat budget is exhausted the host is terminated regardless of
what is running on it. This is one of the reasons session placement on EC2
stays disabled, and it must be resolved before sessions run here.

### Rollback

Promotion is reversible without touching Terraform: move the launch template
default back to the last known-good version. Existing hosts are unaffected
until they are replaced. Pause rotation by disabling the reconcile schedule.
To stop the whole pool, set `enable_ec2_session_pool = false` in a reviewed
plan; the Fargate path is unaffected throughout.

## IAM and endpoint review

Four roles, all distinct. Identities are account-owned
(`deploy/account/modules/shared-iam/ec2-session-pool.tf`, gated by
`enable_ec2_session_pool_roles`); their permissions are regional grants in
`deploy/regional/iam.tf`. **The account root must be applied before the
regional root** — the regional lookups are by name and fail with
`NoSuchEntity` otherwise. The instance profile lives in the account root
because an instance profile is account-global and two regions creating the
same name would collide.

| Role | Holds | Explicitly does not hold |
|---|---|---|
| `-ec2-node` | ECS agent registration (scoped to these two clusters), ECR pull, the session and canary log groups, `ec2:DescribeTags` for the autoscaling dimension, namespace-scoped `PutMetricData` | EFS, S3 Files, `iam:PassRole`, any session permission |
| `-ec2-fleet-lambda` | SSM AMI read, AMI/template/ASG management, canary task lifecycle in the canary cluster, cluster observation. `ec2:CreateTags` is conditioned on `ec2:CreateAction = RunInstances`, so it cannot tag an existing instance into scope of its own terminate condition; IAM cannot scope `ecs:DeregisterTaskDefinition` to a family; the controller limits those calls to canary families | `ecs:PutAttributes`, any RunTask/StopTask outside the canary cluster, unconditioned tagging, investigation data |
| `-ec2-canary-task` | Mount exactly its own canary file system, write its own logs | Content file systems, EFS, `s3:GetObject`, anything investigation-related |
| `-task` / `-execution` | Unchanged from the Fargate path | — |

A host is never a data-plane principal: the EFS file-system policy and the S3
Files file-system policies deny anything that is not the task role (and, for
EFS, the reaper), independently of these grants.

**No new human or AI access to customer resources is created by this work**,
and the customer-access policy is untouched.

**Endpoints.** This VPC has only an S3 gateway endpoint and a bedrock-runtime
interface endpoint. ECS agent registration, ECS Exec (SSM messaging), the
CloudWatch agent and ECR pulls all egress via **NAT**. That works, but
budget for it: per-AZ NAT throughput and cost scale with host churn. Also
watch subnet IP and ENI budgets — `awsvpc` consumes one ENI per task *plus*
one per instance.

## Patch cadence

- Rotation attempts run on `ec2_ami_refresh_schedule` (default every 6 hours).
- Each reconcile drains up to `ec2_pool_rollout_batch` hosts that are running
  an AMI other than the promoted one, or that are older than
  `ec2_pool_max_host_age_days`. Draining stops new placement only; the host is
  terminated on a later reconcile once its task has reached `STOPPED`.
- A host older than `ec2_pool_max_host_age_days` (default 30) also raises
  `-hosts-overdue`.
- There is **no forced-stop path**. A host carrying a task is never terminated
  by the controller. If a host must be retired before its session ends, that
  is a deliberate human action: confirm with the session owner, stop the
  session through the normal CLI close path so audit completes, then let the
  controller retire the host.

## Verification status

Not established by any check in this repository, and requiring live
verification before enablement:

- whether native S3 Files volumes work at all on the EC2 launch type (this is
  what the canary exists to answer);
- the real ECS-registered CPU and memory of `m7i.large`, which the task sizing
  defaults depend on;
- ASG scaling behaviour, AMI rotation and drain under load;
- LocalStack's support for the ECS EC2 launch type — if absent, integration
  coverage would skip, and a skip is not a pass;
- whether a lifecycle hook can be made to actually protect a busy host, given
  that `ABANDON` does not veto a termination (see above).

The alarms carry no `alarm_actions`: this repository has no SNS topic
convention, so routing them is a follow-up before enablement. Until then
nobody is paged by them automatically.

Terraform plans and mocked unit tests prove configuration and decision logic
only. Neither proves AWS behaviour.
