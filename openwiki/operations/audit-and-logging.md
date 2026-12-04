---
type: operational-reference
title: ROSA Boundary auditing and logging flows
description: Inventories the evidence produced by ROSA Boundary, explains its contents, access paths, retention and protection controls — including the Git-managed log_retention_days workspace variable — and identifies audit-coverage boundaries.
tags: [audit, logging, operations, cloudwatch, s3, cloudtrail, bedrock]
sources:
  - id: openwiki-source-20a8df8ec754179859478d6e
    resource: repo://components/trusted-actions/internal/audit/audit.go
  - id: openwiki-source-822962ecabbb3b7359bc985b
    resource: repo://components/trusted-actions/terraform/regional/audit_logs.tf
  - id: openwiki-source-6b03d2d17a5b9eb3f358798b
    resource: repo://deploy/account/modules/shared-iam/bedrock-logging.tf
  - id: openwiki-source-45393b666c4d8ce854ed025b
    resource: repo://deploy/account/README.md
  - id: openwiki-source-43a5f7fe8e3da821d41a4dba
    resource: repo://deploy/regional/bedrock-large-payloads.tf
  - id: openwiki-source-86eaa81471e45a1fc5290cf1
    resource: repo://deploy/regional/bedrock-logging.tf
  - id: openwiki-source-f1bd1e0a9201f149b775a09c
    resource: repo://deploy/regional/ecs.tf
  - id: openwiki-source-84177eee21b0f3eb77df526a
    resource: repo://deploy/regional/iam.tf
  - id: openwiki-source-d176128a85129af793772942
    resource: repo://deploy/regional/lambda-create-investigation.tf
  - id: openwiki-source-81b84da9542934c33f2e42d7
    resource: repo://deploy/regional/lambda-reap-investigations.tf
  - id: openwiki-source-a7f1ddde1efa89d5bfad2d5c
    resource: repo://deploy/regional/lambda-reap-tasks.tf
  - id: openwiki-source-a467cf2af07b3f58e60a50ab
    resource: repo://deploy/regional/main.tf
  - id: openwiki-source-dcec1f4680246d4606ff71f8
    resource: repo://deploy/regional/s3.tf
  - id: openwiki-source-a055ff9a3fcbd2c0a0fc4ee2
    resource: repo://deploy/regional/variables.tf
  - id: openwiki-source-327add65ab0a535ca004da6a
    resource: repo://docs/configuration/operations-metrics.md
  - id: openwiki-source-96d2d2466918222634b57b14
    resource: repo://docs/runbooks/audit-log-access.md
  - id: openwiki-source-e9906b078522ed0a08c64ff1
    resource: repo://entrypoint.sh
  - id: openwiki-source-81722021d767635aca673ab8
    resource: repo://hcp-terraform/rosa-boundary/main.tf
  - id: openwiki-source-253b57ec87256e726a724093
    resource: repo://lambda/create-investigation/handler.py
  - id: openwiki-source-dee88de5f65c3f85b9074174
    resource: repo://lambda/create-investigation/test_handler.py
  - id: openwiki-source-695b5bbccdfdc4ce5aa3154a
    resource: repo://lambda/reap-investigations/boundary_close_records.py
  - id: openwiki-source-53ded000b5419d48efde6aba
    resource: repo://lambda/reap-investigations/close_finalization.py
  - id: openwiki-source-d796a031add13f67891a2f24
    resource: repo://lambda/reap-investigations/handler.py
  - id: openwiki-source-13a9df7e50feb98129809599
    resource: repo://lambda/reap-investigations/test_close_finalization.py
  - id: openwiki-source-6e447421bb9d1456afb165d9
    resource: repo://lambda/reap-tasks/handler.py
  - id: openwiki-source-11b94eb82fd3f4795e9f0e3b
    resource: repo://tests/localstack/integration/test_s3_audit.py
  - id: openwiki-source-b696734e098932f3853bbb51
    resource: repo://tests/shell/entrypoint.bats
generated: { by: "pi", at: "2026-12-02T16:51:57.013Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-02T16:51:57.013Z
---

# ROSA Boundary auditing and logging flows

ROSA Boundary does not produce one complete audit record. Evidence is split between CloudWatch Logs, an S3 workspace escrow copy, AWS control-plane records, task tags, and (when Claude Code uses Bedrock) model-invocation payload logs. The streams have different contents, retention, and access paths. Use the AWS account and Region where the Boundary regional stack is deployed; substitute its actual project/stage names and configured retention overrides for the `rosa-boundary-dev` examples below.

**This page covers only the Boundary ECS/Lambda/Bedrock pipeline described above** — per-task session transcripts, container output, Lambda logs, S3 workspace snapshots, Bedrock payload capture, and CloudTrail control-plane coverage for the `deploy/regional`/`deploy/account` stack. The separately deployed `components/trusted-actions` service has its **own, differently shaped** audit model: every trusted-action API call is logged as a single structured `audit record` (caller, action, target, allow/deny decision, outcome) via its own `CloudWatch Logs subscription filter → Kinesis Data Firehose → S3` pipeline, independent of Boundary's buckets, log groups, and retention settings. Do not conflate the two; see [Trusted Actions audit log and pipeline](trusted-actions-audit.md) for that model.

Staging declares separate `us-east-1` and `us-west-2` regional workspaces. Log-group names such as `/ecs/rosa-boundary-stage/ssm-sessions` do not encode the Region and can be the same in both; select the correct AWS Region when querying. Audit-bucket names include the account and Region (`<account>-<project>-<stage>-<region>`). The [audit log access runbook](../../docs/runbooks/audit-log-access.md) provides the approved access-request and SAML-login procedure; it does not establish that a deployment or trail is live.

## Evidence inventory

| Evidence source | What it records | Where to find it |
|---|---|---|
| ECS Exec session transcript | Session input and output for interactive ECS Exec sessions. It can contain commands, terminal output, cluster/customer identifiers, and accidental secrets. | CloudWatch log group `/ecs/<project>-<stage>/ssm-sessions`; streams are created by ECS Exec. |
| Container and sidecar output | `stdout`/`stderr` emitted by the main container (entrypoint warnings/status and workload output) and optional `kube-proxy` sidecar. This is not a filesystem snapshot. | CloudWatch log group `/ecs/<project>-<stage>`; stream prefixes are `rosa-boundary` and `kube-proxy`. |
| Create-investigation Lambda | Request-header keys/values after redaction of `Authorization` and `X-OIDC-Token`, OIDC validation and group authorization outcomes, user/subject and investigation identifiers, resource/task lifecycle messages, and errors. The handler does not log the raw request body or OIDC token in its normal messages. | `/aws/lambda/<project>-<stage>-create-investigation`. |
| Task-timeout reaper Lambda (reap-tasks) | Scheduled checks, running-task counts, expired task IDs/deadlines, stop outcomes, skipped tasks, and errors; its result also summarizes checked/stopped/skipped/error counts. | `/aws/lambda/<project>-<stage>-reap-tasks`. |
| Investigation S3 escrow (shutdown sync) | A best-effort, explicitly **unverified** copy of eligible `/home/sre` files written under a per-attempt UUID path on container shutdown, plus a small `report.json` describing the attempt (`schema_version`, `investigation_id`, `task_id`, `attempt_id`, `workspace_uri`, `transfer_rc`, `status: "unverified"`). It is a point-in-time shutdown sync, not a live filesystem journal, and the object is never treated as authoritative proof that an investigation closed. | The investigation audit bucket, under `<cluster-id>/<investigation-id>/<YYYYMMDD>/<task-id>/attempts/<attempt-uuid>/`. |
| Bedrock invocation payloads | Text model request/response payloads for Bedrock Runtime callers in the AWS account and Region—not only Boundary tasks. CloudWatch receives text payloads up to 100 KB; larger payloads go to a separate S3 bucket. Image, embedding, and video delivery are disabled by this configuration. | CloudWatch `/aws/bedrock/<project>-<stage>/model-invocations` and the separate `<audit-bucket>-bedrock-invocations` bucket under `large-data/`. |
| AWS control-plane activity | AWS API management events such as role assumptions, Lambda invocations, ECS task operations, and ECS Exec can be available through CloudTrail. S3 object-level reads/writes require data-event recording to be enabled for the relevant bucket. | AWS CloudTrail Event history or the organization/account's configured trail or CloudTrail Lake. The regional Terraform here does not establish that account-level CloudTrail configuration. |
| ECS task tags | Task metadata such as OIDC subject, ABAC identity, cluster/investigation IDs, selected `oc_version`, access-point ID, creation time, timeout, and deadline. Tags help correlate records; they are not a durable log stream. | `aws ecs describe-tasks ... --include TAGS` while ECS retains the task details; task tags are also part of relevant CloudTrail API event records when captured. |

## How to retrieve the records

CloudWatch access requires IAM permissions such as `logs:DescribeLogStreams` and `logs:GetLogEvents`/`logs:FilterLogEvents`; use an approved read role rather than broadening the task role. For example:

```bash
REGION=us-east-2
STAGE=dev

# Recent ECS Exec transcript streams
aws logs describe-log-streams \
  --log-group-name "/ecs/rosa-boundary-${STAGE}/ssm-sessions" \
  --order-by LastEventTime --descending --max-items 20 --region "${REGION}"

# Follow session records or inspect the container output
aws logs tail "/ecs/rosa-boundary-${STAGE}/ssm-sessions" --follow --region "${REGION}"
aws logs tail "/ecs/rosa-boundary-${STAGE}" --follow --region "${REGION}"

# Inspect a Lambda's logs (replace with the deployed function name)
aws logs tail "/aws/lambda/rosa-boundary-${STAGE}-create-investigation" \
  --since 1h --region "${REGION}"
```

The actual Lambda group name includes the configured `project` and `stage`. CloudWatch log streams can also be inspected in **CloudWatch → Logs → Log groups**. Treat session transcripts and Bedrock payload logs as sensitive content; access should be limited to operational/compliance readers with a need to investigate.

To inspect the S3 workspace snapshot, use a separate approved read-only compliance role and list the investigation prefix (the deployed bucket name is defined by the regional Terraform configuration):

```bash
aws s3 ls "s3://<audit-bucket>/<cluster-id>/<investigation-id>/" \
  --recursive --region "${REGION}"
aws s3 cp "s3://<audit-bucket>/<cluster-id>/<investigation-id>/<date>/<task-id>/attempts/<attempt-uuid>/workspace/<key>" - \
  --region "${REGION}"
```

The task role is scoped for audit-bucket **writes** (`PutObject` to most of the bucket, plus `ListBucket`); it is explicitly **denied** `PutObject` to `_boundary-close/*` (the service-owned close prefix) and to `*/*/reaper-final-backup/*` (the reaper's own backup prefix), so a task cannot forge a close receipt or overwrite a reaper backup with its own evidence. The task role is not a reader role for any of this. The [access runbook](../../docs/runbooks/audit-log-access.md#access-model) describes a separately managed `rosa-boundary-audit-reader` role for read-only S3 access, requested through an app-interface user-role assignment and used through SAML login. It warns not to use `--assume-uid` with the scoped role. The same runbook's [external policy and reader guidance](../../docs/runbooks/audit-log-access.md#external-policy-reader-permissions-and-verification) explains that the SRE ECS Exec grant is not an audit-reader grant. CloudWatch transcripts and workspace artifacts need separately authorized access to their respective services and applicable KMS keys. Separately, the operator/SRE exec identity is granted narrow `s3:GetObject` read access to `_boundary-close/fsap-*/*.json` only, so it can read back a close receipt it (or another operator) wrote — this is unrelated to bulk workspace-artifact retrieval. Do not broaden the investigation task role or use administrator credentials merely to read artifacts.

CloudTrail Event history can be searched by event name, user, and time; availability and S3 data-event coverage depend on the account/organization trail configuration. The runbook's access procedure and general CloudTrail wording are not evidence that object-level reads or writes are being captured in the selected account.

For Bedrock text payloads, query the dedicated CloudWatch log group with the same CloudWatch Logs tools above. Retrieve larger objects from the separate Bedrock payload bucket only through restricted read access. This bucket is distinct from the investigation escrow bucket and does not inherit the investigation bucket's Object Lock configuration.

Bedrock delivery also depends on shared account-role trust. Account Terraform retains `aws:SourceAccount` and permits only the `bedrock_logging_source_regions` list in `aws:SourceArn`; staging explicitly lists east and west. Each regional stack still defines its own encrypted CloudWatch destination, large-payload bucket and inline logging grant. A shared role does not combine regional logs, and adding a region to trust is not proof of successful delivery. Check the configured source Region and both destination types when investigating gaps.

The `rosa-boundary-prod-account` HCP Terraform workspace (`deploy/account`) sets `bedrock_logging_source_regions = ["us-east-1", "us-west-2"]`, pre-authorizing both production source Regions in the shared Bedrock logging role's trust policy. The HCP Terraform configuration also defines `rosa-boundary-prod-aws-creds`, and — for each of two production Regions — a network workspace and a regional stack: `rosa-boundary-prod-network-us-east-1` / `rosa-boundary-prod-regional-us-east-1` (`deploy/regional`, `aws_region = us-east-1`, `log_retention_days = 90`), and `rosa-boundary-prod-network-us-west-2` / `rosa-boundary-prod-regional-us-west-2` (`deploy/regional`, `aws_region = us-west-2`, `log_retention_days = 90`). The `us-west-2` regional workspace follows the same pattern as its `us-east-1` sibling — its own `claude_default_model`, Bedrock model-agreement validation inputs, and (via the shared `deploy/regional` module) its own encrypted CloudWatch Bedrock-invocation destination and large-payload bucket — so the account workspace's pre-authorized trust for both Regions now corresponds to a registered regional pipeline on each side, not just an advance grant for an undeployed Region. `rosa-boundary-prod-account`, both prod network workspaces, and both prod regional workspaces set `execution_mode = "remote"` with `auto_apply = true` and `auto_apply_run_trigger = true`, so once a change merges to the tracked branch, HCP Terraform applies it automatically — the same auto-apply behavior as the staging workspaces. Only `rosa-boundary-prod-aws-creds`, the one-time AWS OIDC/IAM bootstrap workspace, still sets `auto_apply = false`; that manual-trigger-and-confirm requirement applies to that credentials bootstrap workspace alone, not to the account, network, or regional stacks. Automatic apply on merge is not the same as a confirmed successful apply: still check each workspace's latest run status in HCP Terraform before treating a given prod Region's ECS/Lambda/Bedrock audit pipeline as live and capturing data.

## Collection, retention, and protection

- ECS Exec logging is set to `OVERRIDE` at the cluster, sends transcripts to the dedicated session group, and enables CloudWatch encryption with the ECS Exec KMS key. That group uses `retention_days` (default 90 days). Its access is security-sensitive because session content can include anything typed or printed in the terminal.
- Container and Lambda log groups — including create-investigation, reap-tasks, and reap-investigations — use `log_retention_days`; the reap-investigations group is provisioned the same way as the other two Lambda groups and is not given any longer-lived override. Workspace escrow and Bedrock payload logging use the separate `retention_days` variable (default 90 days). HCP Terraform/workspace values can override `log_retention_days`; confirm the deployed value before relying on a retention period.
- `deploy/regional/variables.tf` defines `log_retention_days` with a Terraform-level default of **7 days**, independent of the 90-day default on `retention_days`. That 7-day default only governs a deployment if no HCP Terraform workspace overrides it. For the regional workspaces defined in this HCP Terraform configuration, it does not: the Git-managed configuration sets `log_retention_days = 90` for both staging regional workspaces — `rosa-boundary-stage-regional` (`us-east-1`) and `rosa-boundary-stage-regional-us-west-2` (`us-west-2`) — and for both production regional workspaces, `rosa-boundary-prod-regional-us-east-1` and `rosa-boundary-prod-regional-us-west-2`, so the `/ecs/<project>-<stage>` container group, the create-investigation Lambda group, and the reap-tasks Lambda group all retain 90 days of logs wherever those workspaces are actually applied — matching, not diverging from, the 90-day `retention_days` default used by the ECS Exec session group, the Bedrock invocation group, and the S3 Object Lock retention. Treat the workspace variable, not the Terraform variable default, as authoritative for any deployment driven by this HCP Terraform configuration; for a deployment without such an override (e.g. a bare `terraform apply` with no workspace variable set), the 7-day variable default governs instead. Both production regional workspaces set `execution_mode = "remote"` with `auto_apply = true` and `auto_apply_run_trigger = true`, so a merged change to either workspace's 90-day override applies automatically on the next run rather than waiting for a manually approved apply — but a queued or failed run still means the override has not taken effect yet, so check each workspace's last-applied run before assuming prod `us-east-1` or prod `us-west-2` logs already retain 90 days.
- The investigation S3 bucket has versioning, default compliance-mode Object Lock retention, public-access blocking, AES-256 server-side encryption, and a bucket policy denying non-TLS requests. Optional cross-account replication is controlled by Terraform inputs. The task IAM role's own S3 statement grants only `PutObject`/`ListBucket` on the bucket and then explicitly *denies* `PutObject` on the operator's `_boundary-close/*` receipt prefix and the reaper's `*/*/reaper-final-backup/*` prefix, so a task cannot write a fake close receipt or clobber a reaper backup with its own data. The Bedrock large-payload bucket is separate: it blocks public access, uses AES-256 encryption, denies non-TLS requests, and has lifecycle expiration, but does not configure versioning or Object Lock.
- **Shutdown sync watchdog budget.** `entrypoint.sh` defines four timing constants that together bound the whole shutdown path inside the ECS task's 120-second `stopTimeout`: `SHUTDOWN_SECONDS=105` is the outer watchdog around "await writers, then sync" as a whole; `KILL_GRACE_SECONDS=2` is how long `timeout --kill-after` waits after the outer deadline before SIGKILL; `MAX_SYNC_SECONDS=85` caps the `aws s3 sync` step itself (an operator-supplied `SYNC_TIMEOUT` can only shorten it, never extend it past 85s); and `METADATA_SECONDS=3` bounds the ECS task-metadata lookup used both for Region auto-detection at startup and for recovering the task ID at shutdown. `105 + 2` seconds of outer watchdog plus kill grace leaves roughly 10–13 seconds of margin inside the 120-second `stopTimeout` for everything else PID 1 does around the sync.
- **Correlation is mandatory, not best-effort.** Before attempting any upload, `sync_to_s3` requires both a 32-character lowercase-hex ECS task ID (parsed from the task metadata endpoint's `TaskARN`) and an `INVESTIGATION_ID` matching `^[a-zA-Z0-9_-]+$`. If either is missing or malformed, the function logs `audit_sync result=unverified reason=missing_correlation ...` and returns without calling `aws s3 sync` at all — there is no untagged or best-guess upload path.
- **Every outcome is explicitly "unverified."** Each sync attempt gets a fresh UUID (`attempt_id`) and writes workspace files under `.../attempts/<attempt_id>/workspace/`, then writes a sibling `report.json` with `status: "unverified"` regardless of whether the transfer succeeded, because other tasks and ECS Exec sessions can still be writing to the same EFS directory throughout the transfer. No S3 object the task itself can write is treated as authoritative proof that an investigation closed; that distinction belongs to the separately issued operator close receipt under `_boundary-close/<access-point-id>/<seal>.json`, which the task role cannot write (see [investigation lifecycle](../workflows/investigation-lifecycle.md)).
- On normal process exit or trapped `SIGTERM`/`SIGINT`/`SIGHUP`, `main()`'s `trap cleanup TERM INT HUP` / `trap 'cleanup $?' EXIT` route both paths into the same `cleanup()` function, which first sends `SIGTERM` to the workload's child process and to the optional background skill reconciler (`stop_skill_reconciler`), then runs the whole await-and-sync sequence under the `SHUTDOWN_SECONDS`/`KILL_GRACE_SECONDS` watchdog described above. A missing configuration, a failed transfer, a stalled sync hitting its timeout, or a failed `report.json` write all produce an `audit_sync result=unverified ...` warning rather than blocking the container indefinitely; the workload's own exit code is still honored over the sync's result when both are non-zero. The sync is therefore best-effort and explicitly non-authoritative, never a guaranteed or verified finalization transaction.
- `stop_skill_reconciler` only signals the optional reconciler (`BOUNDARY_SKILLS_ENABLED`, default on); the actual wait happens inside the watchdog-wrapped subshell, where `await_writers` polls for up to ~3 seconds until both the workload's child PID and the reconciler PID have exited before `sync_to_s3` runs. This ordering improves the shutdown sync's point-in-time fidelity by stopping the one process still likely to be writing into `/home/sre`; it does not turn the sync into a transactional or continuously consistent capture, since other ECS Exec sessions or other tasks sharing the EFS directory are not fenced at all.
- The sync excludes `.config/ocm/*` and `.kube/*` and uses `--no-follow-symlinks`, so credential-bearing OCM/kubeconfig trees and symlink targets are not copied into workspace escrow. Those directories are also task-scoped mounts that disappear with the task (`verify_credential_mounts` fails closed at startup if `/home/sre/.config/ocm` or `/home/sre/.kube` is not a non-NFS task-scoped mount). This exclusion does not remove those credentials from an interactive transcript or Bedrock payload if a user/tool prints or submits them there; avoid entering secrets into logged sessions and model prompts.

## Coverage boundaries and operating cautions

- EFS is persistent investigation workspace storage, not an audit log or file-change journal. ECS task tags are useful correlation metadata but are not a substitute for retained CloudWatch/CloudTrail records.
- This repository provisions CloudWatch groups for ECS, Lambda, and Bedrock, but does not provision an AWS CloudTrail trail/event data store. Confirm account-level CloudTrail coverage with the AWS account owner rather than assuming every API call or S3 object access is recorded.
- Boundary configures trust in an external identity provider; it does not deploy Keycloak. Personal development uses an approved existing instance, while staging and production use Red Hat EmployeeIDP. This AWS logging stack does not configure a central Keycloak authentication-event export, so it does not provide end-user login history.
- The Go CLI's OIDC token cache is operational credential state, not an audit trail. Similarly, Container Insights provides ECS telemetry/metrics and should not be mistaken for terminal or API audit records.
- Shell (`bats`) and LocalStack integration tests exercise the shutdown-sync watchdog, correlation checks, and the S3 audit bucket's sync exclusion behavior — not real ECS Exec transcript delivery, production CloudTrail configuration, or Bedrock account-wide payload capture; those require deployed-environment checks.
- The `rosa-boundary-prod-account` workspace pre-authorizes `us-east-1` and `us-west-2` as Bedrock logging source Regions, and both `rosa-boundary-prod-regional-us-east-1` and `rosa-boundary-prod-regional-us-west-2` workspaces now exist for the `deploy/regional` stack, each with its own CloudWatch/KMS Bedrock-invocation destination and large-payload bucket. All prod account, network, and regional workspaces set `execution_mode = "remote"` with `auto_apply = true` and `auto_apply_run_trigger = true` — only the one-time `rosa-boundary-prod-aws-creds` bootstrap workspace still requires a manually triggered and approved run. Treat auto-apply as "applies automatically once merged," not as "already applied": confirm each workspace's latest HCP Terraform run status before relying on either prod Region's ECS/Lambda/Bedrock audit pipeline as live.
- The [task-creation metric contract](../../docs/configuration/operations-metrics.md#task-creation-contract) describes `ROSABoundary`/`TaskCreationRequests`, an EMF count of authorized workflow attempts by `ECSCluster` and `Outcome`, not a readiness or closure signal. The optional `ActorUUID` is a log property, not a metric dimension or Prometheus label. The event has no OIDC subject, request ID, investigation ID, requested ROSA cluster ID, task ARN, or error text, and a Lambda timeout or crash can suppress emission. Use the Lambda's audit-relevant log messages in the evidence inventory for investigations, not metric counts. The same guide explains [how to read the sampled Grafana charts](../../docs/configuration/operations-metrics.md#read-the-charts).

## Reading close evidence

The three Lambda functions have separate retention-controlled log groups. Task reaper logs distinguish stops from deferrals; the investigation sweep logs discovery errors and summary counts. These logs help diagnose retries, but do not establish successful verification.

Verified close is separate from the best-effort shutdown sync. The finalizer writes an attempt-specific manifest, copies the measured workspace to that attempt's S3 prefix, independently verifies the copy, then rechecks task idleness and workspace contents before cleanup. It publishes a service receipt only for a verified attempt; the receipt references its manifest and verification evidence and records directory retention, access-point deletion, task-definition removal, and cleanup completion separately. Its assurance is `observed-quiescence`, not a guarantee that writes after the final observation were excluded.

Terraform sets `INVESTIGATION_EXPIRY_HOURS` from `investigation_grace_period_hours`; both defaults are 168 hours. Sweep eligibility distinguishes idle from expired investigations: missing `CreatedAt` means expired, while an invalid timestamp is logged as an error.

Trusted Actions emits its own structured audit records through CloudWatch and Firehose to its audit bucket, separate from Boundary transcripts and workspace evidence. `TaskCreationRequests` measures outcomes by ECS cluster. The optional `ActorUUID` is a log property, not a metric dimension or proof of investigation closure.

## Related pages

- [Trusted Actions audit log and pipeline](trusted-actions-audit.md) — the separate per-API-call audit record and `CloudWatch → Firehose → S3` pipeline for the Trusted Actions service; do not merge it with this page's Boundary CloudWatch/S3/Bedrock/CloudTrail model.
- [Investigation lifecycle](../workflows/investigation-lifecycle.md) — the create/GC lifecycle, the reaper's eligibility and final-backup behavior, and the service close/seal workflow that produces the authoritative close receipt referenced above.
- [Container image and entrypoint](../runtime/container-image.md) — the broader entrypoint responsibilities (credential-mount verification, skill reconciler, startup sequencing) that the shutdown-sync watchdog described here is part of.
- [HCP Terraform workspaces](../infrastructure/hcp-terraform-workspaces.md) — the full staging/production workspace topology, execution modes, and apply behavior behind the `deploy/account`, `deploy/network`, and `deploy/regional` stacks referenced above.
- [Credential lifecycle](../security/credential-lifecycle.md) — how the OIDC tokens, task roles, and scoped reader roles referenced in the access procedures above are issued, rotated, and scoped.
