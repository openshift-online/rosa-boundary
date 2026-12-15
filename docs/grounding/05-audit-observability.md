# Grounding 05 — Audit evidence and observability (Boundary)

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = working tree.
- **Date:** 2026-12-13.
- **Sources read (authoritative):** `deploy/regional/{s3,kms,ecs,bedrock-logging,bedrock-large-payloads,iam,account-iam,lambda-create-investigation,lambda-reap-investigations,lambda-reap-tasks,outputs,variables,main,efs}.tf`; `deploy/regional/tests/{audit-retention,iam-ownership,operations-metrics}.tftest.hcl`; `deploy/account/modules/shared-iam/{iam,bedrock-logging,metrics-read,lambda-*}.tf`; `hcp-terraform/rosa-boundary/main.tf` (retention values only); `entrypoint.sh`; `internal/cmd/audit*.go`, `internal/cmd/{cli,close_investigation,stop_session,start_session,join_session,credentials_ocm,session_upload}.go`; `internal/aws/{close_receipt,sts,ecs,session}.go`; `internal/lambda/client.go`; `lambda/reap-investigations/{boundary_close_records,close_finalization,close_observability,workspace_verification,handler}.py`; `lambda/reap-tasks/{handler,task_observability}.py`; `lambda/create-investigation/{handler,close_requests}.py`; `lambda/common/investigation_store.py`; `lambda/pagerduty-create-investigation/handler.py`; `dashboards/`; `scripts/generate_dashboard_manifest.py`; tests `tests/unit/{test_close_records_contract,test_operations_dashboard}.py`, `tests/shell/entrypoint.bats`, `internal/cmd/audit*_test.go`, `lambda/reap-investigations/test_close_finalization.py`, `lambda/reap-tasks/test_task_observability.py`.
- **Hints read (not authoritative):** `docs/architecture/domain-taxonomy.md`, `docs/architecture/overview.md`, `docs/runbooks/audit-log-access.md`, `docs/configuration/operations-metrics.md`, `dashboards/README.md`, `openwiki/operations/audit-and-logging.md`, `openwiki/workflows/verified-closure.md`.
- **Old grounding used as checklist only:** `old/10-au.md` (OQ-AU-1..10), `old/00-parent.md` (maintainer review 2026-11-09).

---

## 1. Scope

**In:** every record Boundary produces that can later show who did what — CloudWatch log groups (container, ECS Exec transcript, Lambda, Bedrock invocation), their KMS keys and retention; the regional S3 audit bucket (layout, writers/readers, Object Lock, versioning, lifecycle, bucket policy, replication); the in-container shutdown transfer as an evidence junction; the reaper's close evidence (status, source manifest, verification, receipt) as evidence objects; the CLI `audit` command family; EMF metrics, dashboard and its manifest generator; the audit-reader identity; an attribution matrix.

**Out / owned elsewhere:**

| Adjacent topic | Owner |
|---|---|
| Close request/intent/status **state machine**, authorization of close, drain/seal semantics | domain 03 (investigation/session lifecycle). This file records only the evidence properties of the records. |
| OIDC token contents, STS trust, ABAC conditions, group gate | identity domain (01/02). Cited here only where an identifier lands in a record. |
| Container image, entrypoint startup, credential mounts, OCM/Backplane credential flow | runtime/credentials domain (04). Cited here only for the shutdown transfer. |
| Trusted Actions audit (request audit, execution audit, Firehose) | domain 06. |
| Terraform root/workspace inventory, content bucket (`s3-content.tf`), EFS | infrastructure-inventory domains. |

---

## 2. Vocabulary

Terms follow `docs/architecture/domain-taxonomy.md` (investigation → session → shell); legacy names are listed as synonyms.

| Term | Meaning in source | Synonyms / legacy | Defining cite |
|---|---|---|---|
| **Audit bucket** | Regional S3 bucket `<account>-<project>-<stage>-<region>` | "investigation escrow bucket", `S3_AUDIT_BUCKET`, `bucket_name` output | `deploy/regional/main.tf:L74`, `deploy/regional/s3.tf:L2-L5` |
| **Task escrow attempt** | One shutdown transfer of `/home/sre` by the task: prefix `…/attempts/<uuid>/` holding `workspace/` and `report.json`; always `status:"unverified"` | "audit sync", "S3 sync", "task upload"; legacy flat layout directly under the task prefix | `entrypoint.sh:L40-L51` |
| **attempt (two meanings — FLAG)** | (a) task escrow attempt, UUID from `uuid.uuid4()` in the container; (b) **close attempt**, UUID minted by the reaper under `_boundary-close/evidence/<ap>/attempts/<uuid>/`. Different layouts, different writers, never conflated by the comparator | — | (a) `entrypoint.sh:L24`, (b) `lambda/reap-investigations/close_finalization.py:L636-L637`, `lambda/reap-investigations/workspace_verification.py:L6-L12` |
| **Control prefix** | `_boundary-close/` in the audit bucket; service-only | "service-only prefix" | `lambda/reap-investigations/boundary_close_records.py:L36` |
| **Close control record** | `close_request` or `auto_close_intent` JSON under `_boundary-close/requests/` or `/intents/` | "request", "intent" | `lambda/reap-investigations/boundary_close_records.py:L46-L48` |
| **Close status record** | `close_status` JSON at `_boundary-close/status/<cluster>/<investigation>.json`; progress/disposition, not proof of backup | "status" | `lambda/reap-investigations/boundary_close_records.py:L191-L193`, `lambda/reap-investigations/boundary_close_records.py:L340-L381` |
| **Close evidence** | Reaper-written `source-manifest.json`, `verification.json` and `workspace/` copy under one close attempt | "attempt evidence" | `lambda/reap-investigations/boundary_close_records.py:L202-L230` |
| **Close receipt** | JSON at `_boundary-close/<fsap-id>/<seal>.json`, schema v2, `assurance:"observed-quiescence"`, `status:"verified"` | v1 = legacy "operator-verified" receipt | `lambda/reap-investigations/boundary_close_records.py:L41-L44`, `lambda/reap-investigations/boundary_close_records.py:L233-L237` |
| **Seal** | UUIDv4 in access-point tag `AuditCloseSeal`; names the receipt object | "close marker", "managed seal" (when `AuditCloseManagedBy=rosa-boundary-reaper`) | `lambda/reap-investigations/boundary_close_records.py:L53-L58` |
| **Observed quiescence** | Assurance level: copy matched what the reaper observed; later writes not excluded | — | `lambda/reap-investigations/close_finalization.py:L1033-L1039` |
| **Shell transcript** | ECS Exec session log stream in `/ecs/<project>-<stage>/ssm-sessions` | "SSM session log", "session log" (FLAG: AWS "session" = Boundary **shell**; Boundary "session" = ECS task) | `deploy/regional/ecs.tf:L11-L19`, `deploy/regional/ecs.tf:L34-L40` |
| **session ID (two meanings — FLAG)** | (a) CLI `--session-id` on `audit logs` = ECS Exec connection ID `ecs-execute-command-…`; (b) everywhere else in the CLI = ECS task ID | — | (a) `internal/cmd/audit.go:L34`, `internal/cmd/audit.go:L55`; (b) `internal/cmd/stop_session.go:L26` |
| **Container log** | awslogs stream of the task's stdout/stderr in `/ecs/<project>-<stage>` | — | `deploy/regional/ecs.tf:L26-L31`, `deploy/regional/ecs.tf:L202-L209` |
| **Deployment** | String `rosa-boundary-<stage>`; equals ECS cluster name; used by the audit CLI to derive log group and bucket names | `ECSCluster` dimension | `internal/cmd/audit.go:L112`, `deploy/regional/ecs.tf:L3` |
| **EMF event** | JSON line printed to Lambda stdout with `_aws.CloudWatchMetrics`, namespace `ROSABoundary` | "metric event" | `lambda/create-investigation/handler.py:L350-L370` |
| **Pass** | One reaper finalization pass for one request; telemetry object | — | `lambda/reap-investigations/close_observability.py:L61-L75` |
| **Cutoff manifest** | Operator-supplied JSON array `{key,length,sha256}` used by `audit artifacts --manifest` to compare one task escrow attempt | "private source cutoff manifest" | `internal/cmd/audit.go:L48`, `internal/cmd/audit_manifest.go:L79-L101` |
| **Audit reader** | AWS identity (ambient credential chain) that runs `rosa-boundary audit`; not defined in this repo | `rosa-boundary-audit-reader` (docs only) | `internal/cmd/audit.go:L39`, `internal/cmd/audit.go:L88` |

---

## 3. Actors and principals

| Actor | Identity / credential | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| Investigation task (container PID 1, root) | ECS **task role** `<prefix>-task-role` | ECS task-role credentials (trust `ecs-tasks.amazonaws.com`) | task lifetime | `deploy/account/modules/shared-iam/iam.tf:L23-L30`, `deploy/regional/ecs.tf:L69` |
| ECS Exec agent in the task (writes shell transcripts) | same task role | same | task lifetime | `deploy/regional/iam.tf:L155-L174` |
| ECS agent/awslogs driver (container log) | **execution role** `<prefix>-execution-role` with `AmazonECSTaskExecutionRolePolicy` | ECS | task lifetime | `deploy/account/modules/shared-iam/iam.tf:L11-L22`, `deploy/regional/ecs.tf:L68` |
| create-investigation Lambda (writes requests/intents, reads status; emits EMF + logs) | role `<prefix>-create-investigation-lambda` | Lambda execution role | invocation | `deploy/regional/iam.tf:L321-L356`, `deploy/regional/lambda-create-investigation.tf:L77-L82` |
| Investigation reaper / finalizer (sole writer of status, evidence, receipts) | role `<prefix>-reap-investigations-lambda` | Lambda execution role; `reserved_concurrent_executions = 1` | invocation (timeout 300 s) | `deploy/regional/lambda-reap-investigations.tf:L125-L157`, `deploy/regional/lambda-reap-investigations.tf:L248-L264` |
| Task reaper / lifecycle observer | role `<prefix>-reap-tasks-lambda` | Lambda execution role | invocation (timeout 120 s) | `deploy/regional/lambda-reap-tasks.tf:L56-L65` |
| SRE (CLI) for exec/stop/receipt read | shared role `<prefix>-sre-shared` via `AssumeRoleWithWebIdentity`; session name `rosa-boundary-session` or `rosa-boundary-<owner>` | OIDC ID token | 900–3600 s | `internal/aws/sts.go:L48-L67`, `internal/cmd/cli.go:L117-L119`, `internal/cmd/start_session.go:L127-L130` |
| SRE (CLI) for Lambda invocation | role `<prefix>-lambda-invoker`; session name `rosa-boundary-invoker` | OIDC ID token | invoker STS duration | `internal/cmd/cli.go:L121-L123`, `internal/cmd/close_investigation.go:L196` |
| Audit reader (CLI `audit …`) | ambient AWS credential chain (`LoadDefaultConfig`); no Boundary login, no OIDC | outside repo | outside repo | `internal/cmd/cli.go:L99-L101`, `internal/cmd/audit.go:L88` |
| PagerDuty creator Lambda (reads close state by listing only) | module role; `s3:ListBucket` on the audit bucket limited to prefixes `_boundary-close/requests/*/pd-*/` and `_boundary-close/status/*/pd-*.json`; no object read/write | Lambda execution role | invocation | `deploy/modules/pagerduty-create-investigation/main.tf:L91-L100` |
| Bedrock service (invocation log delivery) | role `<prefix>-bedrock-invocation-logging`, trust `bedrock.amazonaws.com` conditioned on `aws:SourceAccount` and `aws:SourceArn` | service assume-role | per delivery | `deploy/account/modules/shared-iam/bedrock-logging.tf:L12-L28`, `deploy/regional/iam.tf:L416-L427` |
| Bedrock service (large payloads) | service principal `bedrock.amazonaws.com` via bucket policy | — | — | `deploy/regional/bedrock-large-payloads.tf:L72-L82` |
| CloudWatch Logs service (KMS use) | `logs.<region>.<dns_suffix>` in key policies, scoped by encryption-context log-group ARN | — | — | `deploy/regional/kms.tf:L19-L39`, `deploy/regional/bedrock-logging.tf:L19-L36` |
| S3 replication (optional) | role `<prefix>-s3-replication-role` (created only if `enable_s3_replication_role`) | S3 service | — | `deploy/account/modules/shared-iam/iam.tf:L2-L10`, `deploy/regional/iam.tf:L50-L77` |
| External metrics collector (optional) | role `<prefix>-metrics-read`, trust = explicit list `metrics_read_trusted_principal_arns` | `sts:AssumeRole` | `metrics_read_session_duration` | `deploy/account/modules/shared-iam/metrics-read.tf:L18-L38`, `deploy/regional/iam.tf:L22-L48` |

---

## 4. Entities and identifiers

| Entity / identifier | Format | Minted by | Consumed by | Cardinality / relationships | Cite |
|---|---|---|---|---|---|
| Audit bucket name | `<account_id>-<project>-<stage>-<region>` | Terraform local | Lambdas via `S3_AUDIT_BUCKET`; audit CLI recomputes as `account + "-" + deployment + "-" + region` | one per regional root | `deploy/regional/main.tf:L74`, `internal/cmd/audit_artifacts.go:L115` |
| Bedrock payload bucket | `<audit bucket>-bedrock-invocations` | Terraform | Bedrock | one per regional root | `deploy/regional/bedrock-large-payloads.tf:L3-L6` |
| Task escrow base | `s3://<S3_AUDIT_BUCKET>/<CLUSTER_ID>/<INVESTIGATION_ID>/<YYYYMMDD UTC>/<task id>` (or `S3_AUDIT_ESCROW` if set) | entrypoint at shutdown; date is the **upload** day | audit CLI | many tasks per investigation; date can differ from launch day | `entrypoint.sh:L33-L35`, `internal/cmd/audit_artifacts.go:L56` |
| Escrow attempt ID | UUID (`uuid.uuid4()`); CLI regex `^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$` | entrypoint per `sync_to_s3` call | audit CLI | many attempts per task possible (fresh UUID each call) | `entrypoint.sh:L24`, `internal/cmd/audit_artifacts.go:L23` |
| Escrow object keys | `<base>/attempts/<uuid>/workspace/<rel path>` and `<base>/attempts/<uuid>/report.json` | entrypoint | audit CLI path filter | CLI accepts only `<8 digits>/<32 hex>/attempts/<uuid>/(report.json\|workspace/…)` | `entrypoint.sh:L40`, `entrypoint.sh:L47`, `internal/cmd/audit_artifacts.go:L35-L49` |
| ECS task ID | `^[a-f0-9]{32}$` (entrypoint, audit CLI); reaper contract also accepts 8-4-4-4-12 | ECS | escrow key, container log stream, intent key | — | `entrypoint.sh:L29`, `internal/cmd/audit.go:L33`, `lambda/reap-investigations/boundary_close_records.py:L98-L99` |
| Investigation / cluster ID (as key segments) | entrypoint `^[a-zA-Z0-9_-]+$`; audit CLI `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`; close records `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` (three different patterns) | caller | keys | cannot equal `_boundary-close` (leading `_` rejected by records pattern) | `entrypoint.sh:L29`, `internal/cmd/audit.go:L32`, `lambda/reap-investigations/boundary_close_records.py:L96`, `tests/unit/test_close_records_contract.py:L151-L154` |
| Close request key | `_boundary-close/requests/<cluster>/<investigation>/<YYYYMMDDTHHMMSSZ>-<uuidv4>.json` | create Lambda (`request_close`), reaper (stale sweep, activated intent) | reaper | many per investigation; never deleted | `lambda/reap-investigations/boundary_close_records.py:L138-L164` |
| Request token | lowercase UUIDv4 | `uuid.uuid4()` in create Lambda or reaper | status, receipt, evidence, AP tag `AuditCloseRequest`, telemetry | one per request | `lambda/create-investigation/close_requests.py:L608`, `lambda/reap-investigations/boundary_close_records.py:L94-L95` |
| Intent key | `_boundary-close/intents/<cluster>/<investigation>/<task id>.json` | create Lambda | reaper | one key per task; updates are new object versions | `lambda/reap-investigations/boundary_close_records.py:L185-L188`, `lambda/reap-investigations/boundary_close_records.py:L23-L25` |
| Status key | `_boundary-close/status/<cluster>/<investigation>.json` | reaper only | create Lambda (`close_status`), audit CLI | one key per investigation; each write a new version | `lambda/reap-investigations/boundary_close_records.py:L191-L193` |
| Close attempt prefix | `_boundary-close/evidence/<fsap-…>/attempts/<uuid>/` | reaper | reaper, audit CLI | many attempts per access point | `lambda/reap-investigations/boundary_close_records.py:L214-L217` |
| Evidence documents | `source-manifest.json`, `verification.json` (only these two names) + `delete-ap.json` checkpoint | reaper | reaper, audit CLI (first two) | per attempt | `lambda/reap-investigations/boundary_close_records.py:L224-L230`, `lambda/reap-investigations/close_finalization.py:L840-L847` |
| Receipt key | `_boundary-close/<fsap-…>/<seal uuidv4>.json` | reaper | SRE CLI (`investigation close`), audit CLI | one per (access point, seal) | `lambda/reap-investigations/boundary_close_records.py:L233-L237`, `internal/aws/close_receipt.go:L28` |
| Access point ID | `^fsap-[0-9a-f]{8,}$` | EFS | keys | — | `lambda/reap-investigations/boundary_close_records.py:L97`, `internal/cmd/audit_close_evidence.go:L20` |
| Telemetry marker key | `_boundary-close/telemetry/failed/<sha256 of [cluster,investigation,request_token]>` (zero-byte) | reaper | reaper | one per failed request | `lambda/reap-investigations/close_observability.py:L77-L84`, `lambda/reap-investigations/close_observability.py:L102` |
| Container log stream | `rosa-boundary/rosa-boundary/<task id>`, `kube-proxy/kube-proxy/<task id>` (as assumed by the CLI) | awslogs driver (prefix declared in Terraform) | audit CLI | one per container per task | `deploy/regional/ecs.tf:L207`, `deploy/regional/ecs.tf:L258`, `internal/cmd/audit_logs.go:L25` |
| Shell transcript stream | `^ecs-execute-command-[A-Za-z0-9-]{1,128}$` (CLI validation only) | AWS (not declared in repo) | audit CLI | one per ECS Exec connection (AWS behaviour, see Q-AU-1) | `internal/cmd/audit.go:L34` |
| Lambda log groups | `/aws/lambda/<project>-<stage>-{create-investigation,reap-tasks,reap-investigations}` | Terraform | audit CLI discovers by prefix `/aws/lambda/<deployment>-` (so it also reaches the PagerDuty Lambda groups, §9) | — | `deploy/regional/lambda-create-investigation.tf:L4-L9`, `deploy/regional/lambda-reap-tasks.tf:L4-L9`, `deploy/regional/lambda-reap-investigations.tf:L4-L9`, `internal/cmd/audit_logs.go:L104-L105` |
| Bedrock log stream | `aws/bedrock/modelinvocations` in `/aws/bedrock/<project>-<stage>/model-invocations` | Bedrock | — | single stream | `deploy/regional/iam.tf:L424`, `deploy/regional/bedrock-logging.tf:L49` |
| Bedrock large-payload keys | `large-data/AWSLogs/<account>/BedrockModelInvocationLogs/*` | Bedrock | — | — | `deploy/regional/bedrock-logging.tf:L71-L74`, `deploy/regional/bedrock-large-payloads.tf:L77` |
| KMS aliases | `alias/<project>-<stage>-exec-session`, `alias/<project>-<stage>-bedrock-invocations` | Terraform | — | — | `deploy/regional/kms.tf:L60-L63`, `deploy/regional/bedrock-logging.tf:L43-L46` |
| Person identifiers in records | `oidc_sub` (OIDC `sub`), ABAC tag (key `ABAC_TAG_KEY`, default `uuid`), `username` (`preferred_username`, fallback `email`), role session name | token claims | see §6.9 matrix | `uuid` and `sub` are distinct values | `lambda/create-investigation/handler.py:L211-L215`, `lambda/create-investigation/handler.py:L89`, `lambda/create-investigation/handler.py:L270-L279` |

---

## 5. States and transitions

Only evidence-bearing state is listed; the close state machine is domain 03's.

### 5.1 Task escrow attempt (per `sync_to_s3` call)

| State | Transition | Trigger / actor | Guard | Evidence left | Cite |
|---|---|---|---|---|---|
| (none) → not attempted | return 1 | entrypoint | task ID not 32 hex or investigation ID fails `^[a-zA-Z0-9_-]+$` | container log line `audit_sync result=unverified reason=missing_correlation` | `entrypoint.sh:L29-L32` |
| (none) → not attempted | return 1 | entrypoint | destination not `s3://?*` | log `reason=missing_destination` | `entrypoint.sh:L36-L39` |
| started | `audit_sync event=start` | entrypoint | — | container log line with attempt, destination | `entrypoint.sh:L41` |
| transferred (rc any) | `aws s3 sync` under `timeout --kill-after=2 <1..85 s>` | entrypoint | — | objects under `workspace/`; log `result=unverified transfer_rc=<n>` | `entrypoint.sh:L42-L46` |
| reported | `aws s3 cp - report.json` under 6 s timeout | entrypoint | — | `report.json` `{schema_version:1,…,transfer_rc,status:"unverified"}` | `entrypoint.sh:L47-L51` |
| report failed | return 1 | entrypoint | `aws s3 cp` fails/times out | log `reason=report_failed`; no `report.json` | `entrypoint.sh:L52-L54` |

There is no "verified" state for a task escrow attempt in source: the only `status` value written is the literal `"unverified"` `entrypoint.sh:L50`, and the audit CLI treats any report whose `status != "unverified"` as `invalid` `internal/cmd/audit_artifacts.go:L349-L351`.

### 5.2 Close evidence for one request (evidence view of the finalizer)

| Evidence state | Written when | Object(s) | Cite |
|---|---|---|---|
| status `accepted` / phase `sealed` | after managed seal applied | status record | `lambda/reap-investigations/close_finalization.py:L596-L601` |
| status `verifying` / phase `measuring` | after two quiet observations | status record | `lambda/reap-investigations/close_finalization.py:L605-L610` |
| source manifest published | after measuring EFS directly | `source-manifest.json` (kind `close_source_manifest`) | `lambda/reap-investigations/close_finalization.py:L641-L659` |
| workspace copied + compared | copy then independent compare | `workspace/*` objects; S3 version IDs captured | `lambda/reap-investigations/close_finalization.py:L665-L667`, `lambda/reap-investigations/workspace_verification.py:L120-L141` |
| verification published | after final task + source recheck | `verification.json` (kind `close_verification`) | `lambda/reap-investigations/close_finalization.py:L669-L716` |
| status `verifying` / phase `verified` + `verification_sha256` | before any destructive step | status record | `lambda/reap-investigations/close_finalization.py:L718-L727` |
| delete checkpoint | before `DeleteAccessPoint` | `delete-ap.json` (kind `delete_ap`) | `lambda/reap-investigations/close_finalization.py:L840-L847`, `lambda/reap-investigations/close_finalization.py:L913-L919` |
| receipt published | after cleanup ran | receipt v2 | `lambda/reap-investigations/close_finalization.py:L853-L856`, `lambda/reap-investigations/close_finalization.py:L1041-L1048` |
| status `completed` or `cleanup_incomplete` / phase `finished` | last | status record with `receipt_key`, dispositions, three observations | `lambda/reap-investigations/close_finalization.py:L857-L871` |
| status `retained` (any failure) | on `Retained` / `AttemptInvalid` / `ValueError` / AWS-or-OS error | status record with reason; no receipt | `lambda/reap-investigations/close_finalization.py:L505-L534` |

Terminal statuses per the service: `completed`, `retained` `lambda/reap-investigations/boundary_close_records.py:L92`; the CLI waiter additionally stops at `cleanup_incomplete` `internal/lambda/client.go:L110-L117`.

### 5.3 Audit download (CLI, local)

| State | Transition | Guard | Cite |
|---|---|---|---|
| planned | list objects, hash plan (bucket, prefix, task, attempt, manifest digest, each rel/size/ETag) | every listed object must have size and ETag | `internal/cmd/audit_artifacts.go:L181-L194` |
| approved | `--yes` or interactive `y`/`yes` | else error `download not approved` | `internal/cmd/audit_transfer.go:L24-L46` |
| in progress | `.boundary-download/{plan,lock,<n>.part,<n>.part.version}` in a 0700 dir | lock is `O_EXCL`; resume requires identical plan hash | `internal/cmd/audit_transfer.go:L48-L93` |
| interrupted | SIGINT/SIGTERM keeps directory; message says use `--resume` | — | `internal/cmd/audit_artifacts.go:L200-L219` |
| finished | `.boundary-download` removed | — | `internal/cmd/audit_artifacts.go:L299-L303` |

---

## 6. Data-flow traces

### 6.1 Shell transcript (ECS Exec)

1. Cluster `execute_command_configuration` sets `logging = "OVERRIDE"`, `kms_key_id = exec_session key`, log group `/ecs/<project>-<stage>/ssm-sessions`, `cloud_watch_encryption_enabled = true`. `deploy/regional/ecs.tf:L10-L20` `[IAM-enforced]` in the sense that the setting is cluster-level and unconditional in Terraform (no variable gates it).
2. SRE CLI calls `ecs:ExecuteCommand` with the shared SRE role; the response carries the SSM `sessionId`. `internal/aws/ecs.go:L263-L272`, `internal/aws/ecs.go:L302-L316`
3. The in-task agent writes the stream using the **task role**: `logs:CreateLogStream`, `logs:PutLogEvents`, `logs:DescribeLogStreams` on the ssm-sessions group and all its streams; `kms:Decrypt`, `kms:GenerateDataKey` on the exec key. `deploy/regional/iam.tf:L167-L171`, `deploy/regional/iam.tf:L176-L187`
4. Log group retention = `var.retention_days` (default 90). `deploy/regional/ecs.tf:L34-L40`, `deploy/regional/variables.tf:L127-L131`
5. Stream name is not declared in the repo; the audit CLI requires a caller-supplied name matching `^ecs-execute-command-[A-Za-z0-9-]{1,128}$`. `internal/cmd/audit.go:L34`, `internal/cmd/audit_logs.go:L39-L41`
6. Every CLI-initiated exec is a separate `ExecuteCommand`: interactive join, OCM token transfer, OCM clear, Backplane login, file upload. `internal/cmd/credentials_ocm.go:L235`, `internal/cmd/credentials_ocm.go:L398`, `internal/cmd/credentials_ocm.go:L511`, `internal/cmd/session_upload.go:L47-L50`

### 6.2 Container log

1. Task definition `logConfiguration`: driver `awslogs`, group `/ecs/<project>-<stage>`, stream prefix `rosa-boundary` (main) / `kube-proxy` (sidecar when `enable_kube_proxy`). `deploy/regional/ecs.tf:L202-L209`, `deploy/regional/ecs.tf:L253-L260`
2. Retention = `var.log_retention_days` (default 7); no `kms_key_id` on this group. `deploy/regional/ecs.tf:L26-L31`, `deploy/regional/variables.tf:L230-L233`
3. Entrypoint writes the `audit_sync …` lines to stdout/stderr, hence to this group. `entrypoint.sh:L30`, `entrypoint.sh:L41`, `entrypoint.sh:L46`, `entrypoint.sh:L69`

### 6.3 Task shutdown transfer (evidence junction)

1. Trigger: `TERM`/`INT`/`HUP` trap or `EXIT` trap → `cleanup`; also workload exit → `cleanup "$rc"`. Before credential mounts are verified a signal exits 1 with `reason=interrupted_mount_setup` and no upload. `entrypoint.sh:L195-L202`, `entrypoint.sh:L248-L253`
2. `cleanup` ignores further TERM/INT/HUP, clears the EXIT trap, sends TERM to the workload and skill reconciler. `entrypoint.sh:L58-L65`
3. Runs `await_writers` (≤ 30 × 0.1 s) then `sync_to_s3` in a subshell under `timeout --kill-after=2 105`. `entrypoint.sh:L66-L67`, `entrypoint.sh:L77-L83`
4. `sync_to_s3`: mint attempt UUID; read task ID from `${ECS_CONTAINER_METADATA_URI_V4}/task` (curl `--max-time 3`); validate; build destination; `aws s3 sync /home/sre <dest> --exclude ".config/ocm/*" --exclude ".kube/*" --no-follow-symlinks --quiet` under `timeout --foreground --kill-after=2 <budget>`. `entrypoint.sh:L21-L43`
5. Budget = `SYNC_TIMEOUT` only if it matches `^[1-9][0-9]?$` and ≤ 85, else 85. `entrypoint.sh:L12-L19`
6. Write `report.json` (6 s timeout). `entrypoint.sh:L47-L51`
7. Exit code: workload rc if non-zero, else transfer rc. `entrypoint.sh:L71-L72`
8. Environment source: `CLUSTER_ID`, `INVESTIGATION_ID`, `S3_AUDIT_BUCKET` are set by the create Lambda in the per-investigation task definition; nothing in source sets `S3_AUDIT_ESCROW` or `SYNC_TIMEOUT`. `lambda/create-investigation/handler.py:L642-L647`
9. Authorization: task role `s3:PutObject` on `<bucket>/*` and `s3:ListBucket` on the bucket, with explicit Deny on `_boundary-close/*` and `*/*/reaper-final-backup/*`. `deploy/regional/iam.tf:L92-L105`
10. Arithmetic stated in source: 105 s watchdog + 2 s kill grace + ≤ 3 s startup metadata = 110 s, inside the task definition's `stopTimeout = 120`. `entrypoint.sh:L3-L10`, `deploy/regional/ecs.tf:L127`

### 6.4 Close request / intent recording (evidence part)

1. CLI invokes the create Lambda with action in `('close_session','request_close','close_status','register_auto_close','cancel_auto_close')`. `lambda/create-investigation/close_requests.py:L97`, `lambda/create-investigation/handler.py:L266-L268`
2. Identity passed to handlers is `{'sub': user_sub, 'username': username}` from validated claims, never from the body. `lambda/create-investigation/handler.py:L379-L394`
3. `request_close` writes a `close_request` with `requester_sub`, `requester_username`, `original_creator_sub`, `observed_holder_sub`, `authorization_basis`, observation (incl. `task_owner_subs`), `stop_scope`, `stop_task_ids`, `trigger`, `requested_at`, `deployment`. `lambda/create-investigation/close_requests.py:L612-L647`
4. `register_auto_close` writes an `auto_close_intent` with `requester_sub`, `requester_username`; `cancel_auto_close` rewrites it with `cancelled`, `cancelled_at` (only the recording `sub` may cancel). `lambda/create-investigation/close_requests.py:L684-L701`, `lambda/create-investigation/close_requests.py:L725-L731`
5. Put is a plain `put_object` with `ContentType: application/json` and `ExpectedBucketOwner` when configured (no `IfNoneMatch`). `lambda/create-investigation/close_requests.py:L358-L368`
6. For every non-status action that succeeds, the Lambda prints a JSON log event `close_action_accepted` with `Action`, `ActorUsername`, `ECSCluster`, `ClusterID`, `InvestigationID` and, when present, `RequestToken`, `TaskID`, `Status`, `Duplicate`, `Registered`, `Cancelled`. It carries no `sub`/`uuid`. `lambda/create-investigation/handler.py:L395-L412`
7. IAM: create Lambda may `GetObject`/`PutObject` only under `_boundary-close/requests/*` and `/intents/*`, `GetObject` under `/status/*`, `ListBucket` on those three prefixes. `deploy/regional/iam.tf:L321-L356`

### 6.5 Close finalization evidence (reaper)

1. Reaper-originated requests: stale sweep writes a request with `requester_sub: ''`, `trigger: 'stale_reconciliation'`; activated intent writes a request copying `requester_sub`/`requester_username` from the intent with `trigger: 'auto_close'`, `activated_from_intent`. `lambda/reap-investigations/handler.py:L712-L729`, `lambda/reap-investigations/handler.py:L610-L631`
2. Seal: `efs:TagResource` sets `AuditCloseSeal=<uuid4>`, `AuditCloseManagedBy=rosa-boundary-reaper`, `AuditCloseRequest=<request_token>`, `AuditCloseBucket=<bucket>`. `lambda/reap-investigations/close_finalization.py:L376-L384`
3. Measure: `os.walk(followlinks=False)`; excluded trees `.kube`, `.config/ocm`; non-regular files recorded as skipped by `key_sha256`; regular files opened `O_NOFOLLOW`, SHA-256 + length; size change invalidates. `lambda/reap-investigations/close_finalization.py:L50-L52`, `lambda/reap-investigations/close_finalization.py:L125-L162`
4. `source-manifest.json`: `schema_version 2`, `kind`, `attempt_id`, `access_point_id`, `cluster_id`, `investigation_id`, `seal`, `request_token`, `workspace_present`, `file_count`, `skipped`, `manifest_sha256`, `entries`, `observed_at`. `lambda/reap-investigations/close_finalization.py:L641-L659`
5. Copy: `put_object` (< 8 MiB) or serial multipart with CRC32 (part ≤ 32 MiB, ≤ 10 000 parts) into `…/attempts/<uuid>/workspace/`. `lambda/reap-investigations/close_finalization.py:L58-L62`, `lambda/reap-investigations/close_finalization.py:L211-L253`
6. Compare: list destination; exact key set; each object read back, must have a non-null `VersionId`, exact length and SHA-256; returns `manifest_sha256`, `workspace_uri_sha256`, `version_ids_in_manifest_order`. `lambda/reap-investigations/workspace_verification.py:L104-L141`
7. Recheck tasks and source; then `verification.json` with `deployment`, `filesystem`, `path`, `mode`, `reclaim`, `source_sha256`, `assurance`, IDs, `destination_uri_sha256`, `manifest_sha256`, version IDs, three observation summaries (`state`, `active_sessions`, `nonterminal_tasks`, `task_owner_subs`, `observed_at`), `verified_at`. `lambda/reap-investigations/close_finalization.py:L672-L716`, `lambda/reap-investigations/close_finalization.py:L1051-L1058`
8. Status `verifying/verified` records `verification_sha256` = SHA-256 of the encoded verification document. `lambda/reap-investigations/close_finalization.py:L721-L726`
9. Cleanup, then receipt: fields `schema_version 2`, `assurance`, `cluster_id`, `investigation_id`, `access_point_id`, `file_system_id`, `access_point_path`, `deployment`, `seal`, `request_token`, `attempt_id`, `status:'verified'`, `manifest_ref`, `verification_ref`, `manifest_sha256`, `workspace_uri_sha256`, `object_versions`, `directory_retained`, `access_point_deleted`, `cleanup_complete`, `limitations[3]`, `issued_at`. Rewritten only if it differs from the existing object ignoring `issued_at`. `lambda/reap-investigations/close_finalization.py:L1008-L1048`
10. The receipt carries **no person identifier**; the person is reachable only through `request_token` → request record. `lambda/reap-investigations/close_finalization.py:L1008-L1040`
11. IAM: reaper may `ListBucket` with prefix `_boundary-close/*`, `GetObject`/`PutObject` on `_boundary-close/*`, `AbortMultipartUpload` on `_boundary-close/evidence/fsap-*/attempts/*/workspace/*`. `deploy/regional/lambda-reap-investigations.tf:L125-L157`

### 6.6 SRE-side receipt check (`investigation close`)

1. CLI builds `CloseReceiptReader` with the SRE-role credentials and the profile's `AccountID` as `ExpectedBucketOwner`. `internal/cmd/close_investigation.go:L94-L98`, `internal/aws/close_receipt.go:L24-L28`
2. Reads `_boundary-close/<ap>/<seal>.json` (≤ 16 KiB) from the bucket named in tag `AuditCloseBucket`, only when no tasks remain. `internal/aws/close_receipt.go:L28-L45`, `internal/cmd/close_investigation.go:L448-L463`
3. Checks: cluster, investigation, access point, seal equal the plan and `status == "verified"`; v1 needs `AuditCloseVerified == AuditCloseSeal` and a manifest ref; v2 needs `assurance == "observed-quiescence"`, a UUID `request_token`, a 64-hex `manifest_sha256`, and both refs under `s3://<bucket>/_boundary-close/evidence/<ap>/attempts/<attempt>/` and distinct; other versions refused. `internal/cmd/close_investigation.go:L482-L523`, `internal/cmd/close_investigation.go:L533-L550`
4. Output: `receipt_sha256` = SHA-256 of the receipt bytes, plus assurance text. `internal/cmd/close_investigation.go:L525`, `internal/cmd/close_investigation.go:L575-L576`
5. IAM: SRE role `s3:GetObject` only on `<bucket>/_boundary-close/fsap-*/*.json`. `deploy/regional/iam.tf:L275-L280`

### 6.7 `rosa-boundary audit` family

Common: no Boundary login (`isAuditCommand` short-circuits auth) `internal/cmd/cli.go:L99-L101`; credentials from the AWS default chain in the profile's region or `--region` `internal/cmd/audit.go:L72-L91`; `sts:GetCallerIdentity` when the account is needed, stage is omitted, or the profile names an account, and the caller's account must equal the profile's `account_id` `internal/cmd/audit.go:L93-L105`; stage from `--stage` (`dev|stage|prod`) or discovered by `s3:ListBuckets` with prefix `<account>-rosa-boundary-` in the region, failing on zero or multiple matches `internal/cmd/audit.go:L119-L149`. All S3 calls pass `ExpectedBucketOwner` `internal/cmd/audit_artifacts.go:L118`, `internal/cmd/audit_close_evidence.go:L188`.

**`audit artifacts` (default = close evidence)** — selected when none of `--task-escrow`, `--task-id`, `--attempt-id`, `--manifest` is given `internal/cmd/audit_artifacts.go:L84-L89`:
1. `GetObject _boundary-close/status/<cluster>/<investigation>.json` (≤ 16 KiB). `NoSuchKey` → `close_status: unknown`, `close_evidence: not_published`; access denied → `close_evidence: access_denied`. `internal/cmd/audit_close_evidence.go:L48-L59`
2. Status must be `schema_version 1`, `kind close_status`, matching IDs, non-empty `status`. `internal/cmd/audit_close_evidence.go:L72-L75`
3. If `receipt_key` set: receipt key must be `_boundary-close/<ap>/<uuid>.json` derived locally; receipt must be v2, `observed-quiescence`, `verified`, same attempt/AP/request token, same `deployment`, exact `manifest_ref`/`verification_ref`; `cleanup_complete` must equal `status == "completed"` and dispositions must equal the status record's. `internal/cmd/audit_close_evidence.go:L111-L156`
4. `verification.json` SHA-256 must equal status `verification_sha256`; its `manifest_sha256` must equal the receipt's; `source-manifest.json` SHA-256 must equal verification `source_sha256`. `internal/cmd/audit_close_evidence.go:L157-L177`
5. Writes `close-status.json`, `close-receipt.json`, `source-manifest.json`, `verification.json` (0600) to a new `boundary-audit-*` directory under `--out`. `internal/cmd/audit_close_evidence.go:L77-L100`, `internal/cmd/audit.go:L201-L210`
6. It does not read the `workspace/` copy: note text "This command does not recheck backup bytes." `internal/cmd/audit_close_evidence.go:L48`

**`audit artifacts --task-escrow`**:
1. `ListObjectsV2` under `<cluster>/<investigation>/`; with `--task-id`, first list day prefixes (delimiter `/`) then narrow to `<day>/<task>/attempts/`. `internal/cmd/audit_artifacts.go:L51-L73`, `internal/cmd/audit_artifacts.go:L116-L126`
2. Keep only keys of the attempt layout; legacy flat-layout objects are skipped. `internal/cmd/audit_artifacts.go:L35-L49`, `internal/cmd/audit_artifacts.go:L155-L159`
3. Size approval, then `GetObject` with `IfMatch: <listed ETag>`, ranged resume, response must match planned length/ETag/version. `internal/cmd/audit_artifacts.go:L195-L199`, `internal/cmd/audit_artifacts.go:L243-L245`, `internal/cmd/audit_transfer.go:L170-L179`
4. `report.json` parsed (≤ 16 KiB): `report_status` ∈ `unverified` / `invalid` / `unreadable` / `missing`, `transfer_rc`. `internal/cmd/audit_artifacts.go:L338-L353`, `internal/cmd/audit_artifacts.go:L165`
5. With `--manifest` (exactly one attempt required): SHA-256 + length of each downloaded workspace file compared to the manifest → `workspace-comparison.json` with `missing`/`extra`/`changed`, `verification: matched|mismatch`, S3 version IDs. `internal/cmd/audit_artifacts.go:L173-L180`, `internal/cmd/audit_artifacts.go:L287-L295`, `internal/cmd/audit_manifest.go:L105-L141`
6. Output always carries the note "A workspace match is not investigation closure; authoritative close receipts are under _boundary-close/." `internal/cmd/audit_artifacts.go:L25`, `internal/cmd/audit_artifacts.go:L125`

**`audit logs`** (`logs:FilterLogEvents`, `logs:DescribeLogGroups`):
1. Requires `--investigation-id` or `--task-id`; `--group` ∈ `sessions|container|lambda|all`. `internal/cmd/audit_logs.go:L29-L38`
2. `sessions`: group `/ecs/<deployment>/ssm-sessions`, exactly the one stream named by `--session-id`; requires `--task-id` too (the task ID is validated but not used to select the stream). `internal/cmd/audit_logs.go:L20-L24`, `internal/cmd/audit_logs.go:L39-L41`
3. `container`: group `/ecs/<deployment>`, streams `rosa-boundary/rosa-boundary/<task>` and `kube-proxy/kube-proxy/<task>`. `internal/cmd/audit_logs.go:L25`, `internal/cmd/audit_logs.go:L92-L100`
4. `lambda`: every group with prefix `/aws/lambda/<deployment>-`; filter pattern = quoted selector (investigation ID, else task ID); client-side regex requires the selector delimited by non-`[A-Za-z0-9_-]`. Yields matching messages only, not whole invocations. `internal/cmd/audit_logs.go:L103-L128`
5. Writes one `.jsonl` per source (0600, `O_EXCL`); access denied / not found become a per-source status, not an error. `internal/cmd/audit_logs.go:L148-L184`
6. Bedrock invocation log group is not a selectable source. `internal/cmd/audit_logs.go:L34-L38`

**`audit metrics`** (`cloudwatch:GetMetricData`): namespaces `ROSABoundary` (`TaskCreationRequests` by `ECSCluster`,`Outcome` ∈ success/failure/blocked), `AWS/Lambda` (`Invocations`,`Errors` for three functions), `ECS/ContainerInsights` (5 metrics by `ClusterName`). Period 60 s, 300 s if start ≥ 15 d ago, 3600 s if ≥ 63 d. It does not query the `InvestigationClose*`, `TaskLifecycleEvents`, `TaskRuntimeSeconds` or `InvestigationCreations` metrics. `internal/cmd/audit_metrics.go:L23-L39`, `internal/cmd/audit_metrics.go:L53-L58`, `internal/cmd/audit_metrics.go:L70`

### 6.8 Bedrock invocation logging

1. `aws_bedrock_model_invocation_logging_configuration`: text delivery on; image/embedding/video off; CloudWatch group `/aws/bedrock/<project>-<stage>/model-invocations`; large data to `<audit bucket>-bedrock-invocations` prefix `large-data`. `deploy/regional/bedrock-logging.tf:L60-L76`
2. The setting is account/Region-wide: it captures every Bedrock Runtime caller, not only Boundary tasks (stated in source comments). `deploy/regional/bedrock-logging.tf:L1-L3`, `deploy/regional/bedrock-logging.tf:L56-L59`
3. Delivery role may `logs:CreateLogStream`/`PutLogEvents` only on stream `aws/bedrock/modelinvocations`. `deploy/regional/iam.tf:L416-L427`
4. Callers inside Boundary: the task role (`bedrock:InvokeModel`, `InvokeModelWithResponseStream`, …). `deploy/regional/iam.tf:L107-L140`

### 6.9 EMF metrics and structured events

| Emitter | Event / metric | Dimensions | Log-only properties | Cite |
|---|---|---|---|---|
| create Lambda | `TaskCreationRequests` (Count, 60 s resolution) | `ECSCluster`, `Outcome` (`success`/`failure`/`blocked`) | `ActorUUID` (only if `principal_tags.uuid` parses as a UUID) | `lambda/create-investigation/handler.py:L347-L370`, `lambda/create-investigation/handler.py:L270-L279` |
| create Lambda | `InvestigationCreations` (Count), event `investigation_created` | `ECSCluster` | `ActorUsername`, `ClusterID`, `InvestigationID`, `AccessPointID` | `lambda/create-investigation/handler.py:L536-L546` |
| create Lambda | event `close_action_accepted` (no metric) | — | `Action`, `ActorUsername`, IDs, `RequestToken`, … | `lambda/create-investigation/handler.py:L397-L410` |
| task reaper (EventBridge route) | `TaskLifecycleEvents` (Count), `TaskRuntimeSeconds` (Seconds, STOPPED only), event `task_lifecycle_observed` | `ECSCluster`, `State` (`RUNNING`/`STOPPED`), `StopCode` (6 known codes, `none`, `unknown`) | `EventID`, `TaskID`, `TaskVersion`, `EventTime`, `InvestigationID`, `ClusterID`, `OwnerUsername` (if tag `username`), `OwnerUUID` (if tag `uuid` parses) | `lambda/reap-tasks/task_observability.py:L11-L12`, `lambda/reap-tasks/task_observability.py:L59-L93` |
| investigation reaper | `InvestigationClosePasses`, `…RetryAttempts`, `…PassErrors`, `…RecoveryFailures`, `…VerifiedCleanupAgeSeconds`; event `close_pass_finished` | `ECSCluster`, `Outcome`, `Phase`, `ReasonClass`, `Retryable` (bounded label sets; anything else → `unknown`) | `request_token`, `pass_id`, `attempt_id`, `failed_stages`, `status_written`, `checkpoint_preserved`, `recorded_disposition` | `lambda/reap-investigations/close_observability.py:L18-L32`, `lambda/reap-investigations/close_observability.py:L42-L51`, `lambda/reap-investigations/close_observability.py:L149-L186` |
| investigation reaper | `InvestigationCloseStatusTransitions`; event `close_status_transition` | same | `previous_outcome` | `lambda/reap-investigations/close_observability.py:L143-L148` |
| investigation reaper | `InvestigationCloseFailedRequests`, `…AccountingGap`, `…RetryAgeSeconds`; event `close_request_accounting` | same | — | `lambda/reap-investigations/close_observability.py:L86-L126`, `lambda/reap-investigations/close_observability.py:L139-L140` |
| investigation reaper | `InvestigationCloseIntentCancellations`; event `close_intent_cancelled` | same (fixed `cancelled`/`intent`/`request_superseded`/`false`) | — | `lambda/reap-investigations/close_observability.py:L240-L246` |

Task lifecycle events reach the task reaper through EventBridge rule `<project>-<stage>-task-lifecycle` (source `aws.ecs`, detail-type `ECS Task State Change`, this cluster, `lastStatus` RUNNING/STOPPED) and are dispatched before any listing/stopping. `deploy/regional/lambda-reap-tasks.tf:L27-L53`, `lambda/reap-tasks/handler.py:L157-L159`

Dashboard: `dashboards/rosa-boundary.json` is the source; the ConfigMap is generated byte-for-byte by `scripts/generate_dashboard_manifest.py` (`--check` fails if stale). `scripts/generate_dashboard_manifest.py:L10-L24`, `scripts/generate_dashboard_manifest.py:L38-L49`. The dashboard's allowed queries are pinned by test to the namespaces `ROSABoundary`, `AWS/Lambda`, `ECS/ContainerInsights`, `AWS/Bedrock`, `AWS/Billing`, region `us-east-1`, `queryMode: Metrics`. `tests/unit/test_operations_dashboard.py:L27-L71`

### 6.10 Attribution matrix (which record carries which person identifier)

"—" = the record type exists but source writes no person identifier into it. Gaps are stated as facts.

| Action | Acting AWS principal | Record written by Boundary | `sub` | `uuid` / ABAC tag | `username` | Role session name | Cite |
|---|---|---|---|---|---|---|---|
| Create investigation (access point) | create Lambda role | EFS access-point tags `oidc_sub`, `username` (permanent on the AP) | yes (tag) | no | yes (tag) | n/a | `lambda/create-investigation/handler.py:L548-L550`, `lambda/common/investigation_store.py:L182-L190` |
| 〃 | 〃 | Lambda log event `investigation_created` | no | no | `ActorUsername` | n/a | `lambda/create-investigation/handler.py:L537-L546` |
| 〃 (PagerDuty creator) | PagerDuty creator Lambda | AP tag `PagerDutyIncidentID` in place of person tags | no | no | no | n/a | `lambda/pagerduty-create-investigation/handler.py:L67` |
| Start session (RunTask) | create Lambda role | ECS task tags `oidc_sub`, `<ABAC_TAG_KEY>` (default `uuid`), `investigation_id`, `cluster_id`, `access_point_id`, `created_at` | yes (tag) | yes (tag) | only when `ABAC_TAG_KEY == 'username'` | n/a | `lambda/create-investigation/handler.py:L932-L941`, `lambda/create-investigation/handler.py:L1022` |
| 〃 | 〃 | Lambda log line `Token validated for user: <username> (sub: …, <key>: …)`; separate later line with the task ARN (no shared field joins them) | yes | yes | yes | n/a | `lambda/create-investigation/handler.py:L251`, `lambda/create-investigation/handler.py:L314` |
| 〃 | 〃 | EMF `TaskCreationRequests` | no | `ActorUUID` (optional) | no | n/a | `lambda/create-investigation/handler.py:L363-L368` |
| Assume SRE role after start | SRE shared role | none written by Boundary (STS/CloudTrail is external) | — | session tag from token (identity domain) | embedded in session name `rosa-boundary-<sanitized owner>`, where `owner` = Lambda-returned `username` | `rosa-boundary-<owner>` or `rosa-boundary-sre` | `internal/cmd/start_session.go:L127-L130`, `lambda/create-investigation/handler.py:L326` |
| Exec / join shell | SRE shared role, session name `rosa-boundary-session` (constant for non-create commands) | shell transcript stream; contents written by the **task role**; no Boundary-written identifier field in the stream | — | — | — | constant | `internal/cmd/cli.go:L117-L119`, `internal/cmd/join_session.go:L64`, `deploy/regional/iam.tf:L167-L171` |
| OCM token transfer / clear / Backplane login | SRE shared role (`rosa-boundary-session`) | a separate ECS Exec connection each (transcript stream); no Boundary record naming the person | — | — | — | constant | `internal/cmd/credentials_ocm.go:L205`, `internal/cmd/credentials_ocm.go:L235`, `internal/cmd/credentials_ocm.go:L398`, `internal/cmd/credentials_ocm.go:L511` |
| File upload into session | SRE shared role | one ECS Exec connection; receiver runs `stty raw -echo` before reading stdin | — | — | — | constant | `internal/cmd/session_upload.go:L47-L50`, `internal/cmd/session_upload.go:L245` |
| Stop own session (CLI) | SRE shared role, `ecs:StopTask` (ABAC) | ECS `stoppedReason` = `--reason` text (default `Investigation complete`); no identifier | — | — | — | constant | `internal/cmd/stop_session.go:L99-L101`, `internal/cmd/cli.go:L499`, `internal/aws/ecs.go:L200-L205` |
| Cross-user idle stop (`close_session`) | create Lambda role | ECS stop reason `Idle session close requested by <sub>`; Lambda event `close_action_accepted` with `ActorUsername`, `TaskID` | yes (stop reason) | no | yes (log) | n/a | `lambda/create-investigation/close_requests.py:L554-L555`, `lambda/create-investigation/handler.py:L397-L410` |
| Task state change (any stopper) | task reaper role (observer) | `task_lifecycle_observed` with `OwnerUUID`/`OwnerUsername` = **task creator**, not the stopper (stated in source) | no | owner's | owner's (if tag) | n/a | `lambda/reap-tasks/task_observability.py:L86-L92` |
| Reap task (timeout / 8 h cap) | task reaper role | ECS stop reason text; Lambda log `Stopped task <id>: <reason>`; no person | — | — | — | n/a | `lambda/reap-tasks/handler.py:L109`, `lambda/reap-tasks/handler.py:L119`, `lambda/reap-tasks/handler.py:L227-L233` |
| Request close | create Lambda role | `close_request` object: `requester_sub`, `requester_username`, `original_creator_sub`, `observed_holder_sub`, `observation.task_owner_subs` | yes | no | yes | n/a | `lambda/create-investigation/close_requests.py:L623-L637` |
| Register / cancel auto-close | create Lambda role | `auto_close_intent` object: `requester_sub`, `requester_username` | yes | no | yes | n/a | `lambda/create-investigation/close_requests.py:L684-L698` |
| Stale-sweep close | investigation reaper role | `close_request` with `requester_sub: ''`, `trigger: stale_reconciliation` | empty by design | no | no | n/a | `lambda/reap-investigations/handler.py:L712-L725` |
| Finalizer stops consented tasks | investigation reaper role | ECS stop reason `Investigation close requested` (constant) | no | no | no | n/a | `lambda/reap-investigations/close_finalization.py:L420-L423` |
| Finalize close | investigation reaper role | status record (`request_token`, observations with `task_owner_subs`); verification (`task_owner_subs` in observations); receipt (`request_token` only) | indirect via `request_token`; `task_owner_subs` direct | no | no | n/a | `lambda/reap-investigations/close_finalization.py:L870-L871`, `lambda/reap-investigations/close_finalization.py:L1051-L1058`, `lambda/reap-investigations/close_finalization.py:L1008-L1040` |
| Shutdown transfer (task escrow) | task role | objects + `report.json` with `investigation_id`, `task_id`, `attempt_id` | no | no | no | n/a | `entrypoint.sh:L48-L50` |
| Any in-container AWS call (S3, Bedrock) | task role (shared by all sessions) | Bedrock invocation log / S3 object; no Boundary-written person field | — | — | — | AWS-assigned (UNVERIFIED, Q-AU-3) | `deploy/regional/iam.tf:L92-L140` |
| Audit read (`rosa-boundary audit`) | audit reader (ambient creds) | none written by Boundary | — | — | — | external | `internal/cmd/audit.go:L88` |

Join keys available in source: task ID → task tags (while ECS retains the stopped task) or `task_lifecycle_observed` log event (`TaskID` + `OwnerUUID`) `lambda/reap-tasks/task_observability.py:L77-L92`; `request_token` → request object → `requester_sub` `lambda/create-investigation/close_requests.py:L615-L628`.

---

## 7. Resource lifecycle

| Resource | Created | Mutated by | Destroyed | Survives | Cite |
|---|---|---|---|---|---|
| Audit bucket + versioning + Object Lock config | Terraform regional root | bucket default retention rule present unless `disable_audit_default_retention` (dev only) | no destroy logic in source | — | `deploy/regional/s3.tf:L2-L55` |
| Task escrow objects | task at shutdown | new object versions on overwrite (versioned bucket) | lifecycle rule removes only expired delete markers and incomplete multipart uploads (7 d); **no object expiration rule** | versions persist; COMPLIANCE default retention applies at PUT | `deploy/regional/s3.tf:L148-L166`, `deploy/regional/s3.tf:L31-L40` |
| Close request / intent / status / evidence / receipt / telemetry marker | create Lambda or reaper | status and intents rewritten as new versions | never deleted by source ("Records are never deleted") | all versions | `lambda/reap-investigations/boundary_close_records.py:L23-L25`, `lambda/reap-investigations/boundary_close_records.py:L157-L159` |
| Incomplete multipart uploads (close copy) | reaper | — | explicit `AbortMultipartUpload`, else lifecycle after 7 d | — | `lambda/reap-investigations/close_finalization.py:L254-L267`, `deploy/regional/s3.tf:L160-L164` |
| ssm-sessions log group | Terraform | task role writes streams | events expire after `retention_days` | KMS key deletion window 7 d | `deploy/regional/ecs.tf:L34-L40`, `deploy/regional/kms.tf:L2-L5` |
| Container + 3 Lambda log groups | Terraform | awslogs / Lambda | events expire after `log_retention_days` | — | `deploy/regional/ecs.tf:L26-L31`, `deploy/regional/lambda-reap-tasks.tf:L4-L9` |
| Bedrock log group | Terraform | Bedrock delivery role | events expire after `retention_days` | KMS key deletion window 30 d | `deploy/regional/bedrock-logging.tf:L48-L54`, `deploy/regional/bedrock-logging.tf:L4-L7` |
| Bedrock large-payload objects | Bedrock | — | lifecycle expiration after `retention_days`; no versioning/Object Lock resource declared for this bucket | — | `deploy/regional/bedrock-large-payloads.tf:L35-L51` |
| ECS task tags (identity) | create Lambda at RunTask + `TagResource` | — | with the task record (ECS retention of stopped tasks is AWS-side) | `task_lifecycle_observed` log events (for `log_retention_days`) | `lambda/create-investigation/handler.py:L1019-L1023`, `lambda/reap-tasks/task_observability.py:L73-L93` |
| Access-point tags (creator, seal) | create Lambda; reaper (seal tags) | — | with `DeleteAccessPoint` at close cleanup | status record keeps `access_point_id`, `access_point_path`; request record keeps `original_creator_sub` | `lambda/reap-investigations/close_finalization.py:L917-L920`, `lambda/reap-investigations/boundary_close_records.py:L365-L368`, `lambda/create-investigation/close_requests.py:L623` |
| Local audit download dir | CLI `MkdirTemp(parent, "boundary-audit-")`, parent `MkdirAll 0700` | — | removed on failure unless interrupted or resuming | on success, kept | `internal/cmd/audit.go:L201-L210`, `internal/cmd/audit_artifacts.go:L209-L219` |

---

## 8. Junction assertions

| ID | Assertion | Class | Enforced where | Test evidence |
|---|---|---|---|---|
| A-AU-1 | The task role cannot `PutObject` under `_boundary-close/*` or `*/*/reaper-final-backup/*`. | `[IAM-enforced]` | `deploy/regional/iam.tf:L102` | `deploy/regional/tests/iam-ownership.tftest.hcl:L155-L169` |
| A-AU-2 | The task role can `PutObject` to any other key in the audit bucket, including other investigations' prefixes; the `s3-audit-access` policy grants no `s3:GetObject`, and no other regional `.tf` file references the audit bucket for the task role. | `[IAM-enforced]` (grant) / isolation between investigations `[convention-only]` | `deploy/regional/iam.tf:L98-L99` | `deploy/regional/tests/iam-ownership.tftest.hcl:L156-L162` |
| A-AU-3 | No cluster or investigation ID accepted by the close contract can name the control prefix. | `[code-enforced]` | `lambda/reap-investigations/boundary_close_records.py:L96`, `lambda/reap-investigations/boundary_close_records.py:L131-L135` | `tests/unit/test_close_records_contract.py:L151-L154` |
| A-AU-4 | Only the investigation reaper role can write status, evidence and receipts; the create Lambda can write only requests and intents. | `[IAM-enforced]` | `deploy/regional/iam.tf:L341-L353`, `deploy/regional/lambda-reap-investigations.tf:L142-L149` | `deploy/regional/tests/iam-ownership.tftest.hcl:L305-L316`, `deploy/regional/tests/iam-ownership.tftest.hcl:L280-L287` |
| A-AU-5 | The SRE role can read only `_boundary-close/fsap-*/*.json` in the audit bucket (receipts and anything else matching that pattern); workspace copies are under `evidence/` precisely to stay outside this grant. | `[IAM-enforced]` | `deploy/regional/iam.tf:L275-L280`, `lambda/reap-investigations/boundary_close_records.py:L208-L212` | `lambda/reap-investigations/test_close_finalization.py:L1258`, `deploy/regional/tests/iam-ownership.tftest.hcl:L211` |
| A-AU-6 | Audit bucket: versioning Enabled; Object Lock default retention COMPLIANCE for `retention_days` unless `disable_audit_default_retention`, which is rejected unless `stage == "dev"` (variable validation + resource precondition). | `[IAM-enforced]` once applied (S3 Object Lock); the opt-out guard is `[code-enforced]` (Terraform) | `deploy/regional/s3.tf:L8-L14`, `deploy/regional/s3.tf:L31-L50`, `deploy/regional/variables.tf:L139-L152` | `deploy/regional/tests/audit-retention.tftest.hcl:L46-L119`, `deploy/regional/tests/audit-retention.tftest.hcl:L146-L189` |
| A-AU-7 | Audit bucket policy has exactly one statement: deny `s3:*` when `aws:SecureTransport` is false. It names no principal allow/deny for readers or writers. | `[IAM-enforced]` | `deploy/regional/s3.tf:L79-L98` | none found |
| A-AU-8 | A task escrow attempt is never recorded as verified: report `status` is the constant `unverified`, also when `transfer_rc` is 0. | `[code-enforced]` | `entrypoint.sh:L44-L50` | `tests/shell/entrypoint.bats:L178-L204`, `tests/shell/entrypoint.bats:L232-L247` |
| A-AU-9 | The shutdown transfer does not start without a 32-hex task ID and a valid investigation ID. | `[code-enforced]` | `entrypoint.sh:L29-L32` | `tests/shell/entrypoint.bats:L206-L213` |
| A-AU-10 | The transfer budget cannot be disabled or raised above 85 s by `SYNC_TIMEOUT`; whole shutdown is bounded at 105 s + 2 s. | `[code-enforced]` | `entrypoint.sh:L7-L19`, `entrypoint.sh:L66-L67` | `tests/shell/entrypoint.bats:L215-L230`, `tests/shell/entrypoint.bats:L276` |
| A-AU-11 | The shutdown budget (≤ 110 s) fits inside `stopTimeout = 120`. | `[convention-only]` (two constants in two files; nothing checks them against each other) | `entrypoint.sh:L3-L10`, `deploy/regional/ecs.tf:L127` | none found asserting `stopTimeout` |
| A-AU-12 | Credential trees `.config/ocm`, `.kube` are excluded from task escrow, from close evidence, and from both manifest parsers. | `[code-enforced]` | `entrypoint.sh:L43`, `lambda/reap-investigations/close_finalization.py:L50-L52`, `lambda/reap-investigations/workspace_verification.py:L31`, `internal/cmd/audit_manifest.go:L63` | `tests/shell/entrypoint.bats:L199`, `lambda/reap-investigations/test_close_finalization.py:L268` |
| A-AU-13 | A receipt is published only after verification evidence is recorded and cleanup ran; a failed/partial copy yields `retained`, never a receipt. | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L718-L734`, `lambda/reap-investigations/close_finalization.py:L853-L856`, `lambda/reap-investigations/close_finalization.py:L511-L516` | `lambda/reap-investigations/test_close_finalization.py:L618`, `lambda/reap-investigations/test_close_finalization.py:L1031` |
| A-AU-14 | Close comparison requires every destination object to have a real S3 version ID. | `[code-enforced]` | `lambda/reap-investigations/workspace_verification.py:L124-L126` | `lambda/reap-investigations/test_close_finalization.py:L633` |
| A-AU-15 | Request and reaper sides of the record contract (constants, key builders, patterns, encoding) are identical although packaged separately. | `[code-enforced]` by test only | `lambda/reap-investigations/boundary_close_records.py:L10-L14` | `tests/unit/test_close_records_contract.py:L72-L103` |
| A-AU-16 | `stale_reconciliation` cannot be submitted by a client. | `[code-enforced]` | `lambda/reap-investigations/boundary_close_records.py:L70-L73` | `tests/unit/test_close_records_contract.py:L146-L148` |
| A-AU-17 | `audit artifacts` (close evidence) follows no location from a record: every key is derived locally and checked against the record's value. | `[code-enforced]` | `internal/cmd/audit_close_evidence.go:L117-L123`, `internal/cmd/audit_close_evidence.go:L143-L151` | `internal/cmd/audit_close_evidence_test.go:L16` |
| A-AU-18 | Audit S3 reads are pinned to the caller's own account (`ExpectedBucketOwner`), and the caller's account must match the selected profile's account when one is configured. | `[code-enforced]` (client) + S3 `[IAM-enforced]` for the owner check | `internal/cmd/audit.go:L102-L104`, `internal/cmd/audit_artifacts.go:L118` | `internal/cmd/audit_test.go:L106` |
| A-AU-19 | A shell transcript can be fetched only with an explicit ECS Exec connection ID; the task ID alone is refused. | `[code-enforced]` | `internal/cmd/audit_logs.go:L39-L41` | `internal/cmd/audit_test.go:L234` |
| A-AU-20 | The task role may create streams and put events anywhere in the ssm-sessions group. | `[IAM-enforced]` (grant); transcript integrity against an in-container actor `[convention-only]` | `deploy/regional/iam.tf:L167-L171` | `deploy/regional/tests/iam-ownership.tftest.hcl:L173-L174` |
| A-AU-21 | exec-session key policy allows `ecs-tasks.amazonaws.com` `kms:Decrypt`/`GenerateDataKey` without condition, CloudWatch Logs only for the ssm-sessions log-group ARN, and account root `kms:*`. | `[IAM-enforced]` | `deploy/regional/kms.tf:L10-L51` | none found for the key policy |
| A-AU-22 | Bedrock log key is usable by CloudWatch Logs only with encryption context equal to the Bedrock log-group ARN. | `[IAM-enforced]` | `deploy/regional/bedrock-logging.tf:L19-L36` | none found |
| A-AU-23 | Bedrock large-payload bucket accepts `PutObject` from `bedrock.amazonaws.com` only under `large-data/AWSLogs/<account>/BedrockModelInvocationLogs/*` with `aws:SourceAccount` and `aws:SourceArn` conditions; non-TLS denied. | `[IAM-enforced]` | `deploy/regional/bedrock-large-payloads.tf:L59-L82` | none found |
| A-AU-24 | Telemetry never decides lifecycle: a telemetry failure is logged and swallowed. | `[code-enforced]` | `lambda/reap-investigations/close_observability.py:L196-L200`, `lambda/reap-investigations/close_observability.py:L1` | `lambda/reap-investigations/test_close_finalization.py:L933` |
| A-AU-25 | Metric dimensions never carry a person identifier; person fields are log properties only. | `[code-enforced]` | `lambda/create-investigation/handler.py:L355`, `lambda/create-investigation/handler.py:L367-L368`, `lambda/reap-tasks/task_observability.py:L76` | `lambda/reap-tasks/test_task_observability.py:L41`, `tests/unit/test_operations_dashboard.py:L34-L37` |
| A-AU-26 | Lifecycle observation is read-only: the EventBridge route returns before listing or stopping tasks. | `[code-enforced]` | `lambda/reap-tasks/handler.py:L157-L159` | `lambda/reap-tasks/test_task_observability.py:L122` |
| A-AU-27 | Finalization is serialized to one concurrent invocation per deployment. | `[IAM-enforced]`-equivalent (Lambda service setting) | `deploy/regional/lambda-reap-investigations.tf:L259-L264` | `deploy/regional/tests/iam-ownership.tftest.hcl:L317-L320` |
| A-AU-28 | CloudTrail records Boundary API calls. | `[documented-not-enforced]` — no CloudTrail resource exists in the repo's Terraform or code | (absence) `docs/architecture/overview.md:L102` | none |
| A-AU-29 | An audit-reader role exists with read access to buckets and logs. | `[documented-not-enforced]` — not defined in this repo | `docs/runbooks/audit-log-access.md:L9-L13` | none |

---

## 9. Artifacts and evidence

| Artifact | Location / name | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Shell transcript | CW `/ecs/<p>-<s>/ssm-sessions`, stream `ecs-execute-command-…` | task role (ECS Exec agent) | audit reader (`audit logs --group sessions`) | `retention_days` (default 90); KMS exec-session key (rotation on, 7-day deletion window) | `deploy/regional/ecs.tf:L34-L40`, `deploy/regional/kms.tf:L2-L5` |
| Container log | CW `/ecs/<p>-<s>`, streams `rosa-boundary/…`, `kube-proxy/…` | execution role / awslogs | audit reader | `log_retention_days` (default 7; the workspace definition sets 90 for the staging and production regional workspaces); no CMK | `deploy/regional/ecs.tf:L26-L31`, `hcp-terraform/rosa-boundary/main.tf:L506-L507`, `hcp-terraform/rosa-boundary/main.tf:L1098-L1099` |
| create-investigation Lambda log | CW `/aws/lambda/<p>-<s>-create-investigation` | Lambda role | audit reader | `log_retention_days` | `deploy/regional/lambda-create-investigation.tf:L4-L9` |
| reap-tasks Lambda log | CW `/aws/lambda/<p>-<s>-reap-tasks` | Lambda role | audit reader | `log_retention_days` | `deploy/regional/lambda-reap-tasks.tf:L4-L9` |
| reap-investigations Lambda log | CW `/aws/lambda/<p>-<s>-reap-investigations` | Lambda role | audit reader | `log_retention_days` | `deploy/regional/lambda-reap-investigations.tf:L4-L9` |
| PagerDuty creator Lambda log | CW `/aws/lambda/<p>-<s>-pagerduty-create-investigation` (always declared) | creator role (inline `logs:CreateLogStream`/`PutLogEvents`) | audit reader (matches the CLI's `/aws/lambda/<deployment>-` prefix discovery) | `log_retention_days` | `deploy/regional/pagerduty-create-investigation.tf:L4-L8`, `deploy/modules/pagerduty-create-investigation/main.tf:L53-L57`, `deploy/modules/pagerduty-create-investigation/main.tf:L101-L106` |
| PagerDuty intake Lambda log | CW `/aws/lambda/<p>-<s>-pagerduty-intake` (only when `var.pagerduty_intake != null`) | intake role | same prefix discovery | `log_retention_days` | `deploy/regional/pagerduty-intake.tf:L32-L44`, `deploy/modules/pagerduty-intake/main.tf:L98-L101` |
| Bedrock invocation log | CW `/aws/bedrock/<p>-<s>/model-invocations`, stream `aws/bedrock/modelinvocations` | Bedrock delivery role | not reachable via the audit CLI | `retention_days`; dedicated KMS key (rotation on, 30-day window) | `deploy/regional/bedrock-logging.tf:L4-L7`, `deploy/regional/bedrock-logging.tf:L48-L54` |
| Bedrock large payloads | `s3://<audit bucket>-bedrock-invocations/large-data/AWSLogs/<acct>/BedrockModelInvocationLogs/…` | Bedrock service | none granted in repo | expire after `retention_days`; SSE AES256; BucketOwnerEnforced; no Object Lock | `deploy/regional/bedrock-large-payloads.tf:L17-L51` |
| Task escrow workspace | `s3://<audit>/<cluster>/<inv>/<YYYYMMDD>/<task>/attempts/<uuid>/workspace/…` | task role | audit reader | versioned; Object Lock COMPLIANCE default `retention_days`; SSE AES256 + bucket key | `entrypoint.sh:L33-L43`, `deploy/regional/s3.tf:L31-L40`, `deploy/regional/s3.tf:L68-L77` |
| Task escrow report | `…/attempts/<uuid>/report.json` | task role | audit reader | same | `entrypoint.sh:L47-L51` |
| Close request | `_boundary-close/requests/<c>/<i>/<stamp>-<token>.json` | create Lambda; reaper | reaper; create Lambda | same bucket properties | `lambda/reap-investigations/boundary_close_records.py:L151-L164` |
| Auto-close intent | `_boundary-close/intents/<c>/<i>/<task>.json` | create Lambda; reaper (activation/cancel marks) | reaper | same | `lambda/reap-investigations/handler.py:L630-L631` |
| Close status | `_boundary-close/status/<c>/<i>.json` | reaper | create Lambda, audit reader | same; ≤ 16 KiB | `lambda/reap-investigations/boundary_close_records.py:L101-L102`, `lambda/reap-investigations/boundary_close_records.py:L191-L193` |
| Source manifest / verification | `_boundary-close/evidence/<ap>/attempts/<uuid>/{source-manifest,verification}.json` | reaper | reaper (resume), audit reader | same; ≤ 8 MiB each | `lambda/reap-investigations/boundary_close_records.py:L103-L107`, `lambda/reap-investigations/boundary_close_records.py:L224-L230` |
| Close workspace copy | `_boundary-close/evidence/<ap>/attempts/<uuid>/workspace/…` | reaper | reaper (compare); not downloaded by the audit CLI | same | `lambda/reap-investigations/boundary_close_records.py:L220-L221` |
| Delete checkpoint | `…/attempts/<uuid>/delete-ap.json` | reaper | reaper | same | `lambda/reap-investigations/close_finalization.py:L840-L847` |
| Close receipt | `_boundary-close/<ap>/<seal>.json` | reaper | SRE role (CLI close), audit reader | same; ≤ 16 KiB | `lambda/reap-investigations/close_finalization.py:L1041-L1048`, `internal/aws/close_receipt.go:L39-L45` |
| Telemetry failure marker | `_boundary-close/telemetry/failed/<sha256>` (0 bytes, `IfNoneMatch: *`) | reaper | reaper | same | `lambda/reap-investigations/close_observability.py:L102` |
| Replica of audit bucket | `var.audit_replication_bucket_arn` in `var.audit_replication_account_id` (optional; delete markers and replica modifications replicated; owner → destination) | S3 replication role | outside repo | destination config outside repo | `deploy/regional/s3.tf:L106-L145` |
| Seal tags | AP tags `AuditCloseSeal`, `AuditCloseManagedBy`, `AuditCloseRequest`, `AuditCloseBucket` | reaper | SRE CLI, Lambdas | until AP deletion | `lambda/reap-investigations/close_finalization.py:L377-L384` |
| ECS task tags | on the task | create Lambda | task reaper observer, CLI | ECS-side | `lambda/create-investigation/handler.py:L932-L946` |
| EMF/structured events | Lambda log groups (above) → CloudWatch metrics namespace `ROSABoundary` | 3 Lambdas | dashboard datasource (metrics only), audit reader (logs) | log retention; metric retention is CloudWatch-side | §6.9 |
| Local export (close evidence) | `<out>/boundary-audit-*/{close-status,close-receipt,source-manifest,verification}.json` (0600) | audit CLI | operator | local | `internal/cmd/audit_close_evidence.go:L77-L100` |
| Local comparison | `<dir>/workspace-comparison.json` (0600) | audit CLI | operator | local | `internal/cmd/audit_manifest.go:L103`, `internal/cmd/audit_manifest.go:L137` |
| Dashboard | `dashboards/rosa-boundary.json`; generated `dashboards/manifests/grafana-dashboard-rosa-boundary.configmap.yaml` | repo / generator | Grafana (external) | git | `scripts/generate_dashboard_manifest.py:L11-L12` |

---

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-AU-1 | Signal arrives before credential mounts are verified/initialized | exit 1; no upload; container log `reason=interrupted_mount_setup` | none | `entrypoint.sh:L194-L195` |
| F-AU-2 | Task metadata unavailable or task ID malformed at shutdown | no upload, no report; log `reason=missing_correlation` | none | `entrypoint.sh:L25-L32` |
| F-AU-3 | `aws s3 sync` exceeds budget | partial `workspace/` objects; report with `transfer_rc` 124 (or 137 after kill) | none for that task; investigation-level evidence comes from the reaper's close copy | `entrypoint.sh:L42-L46`, `tests/shell/entrypoint.bats:L232-L247` |
| F-AU-4 | Outer 105 s watchdog fires / container hard-killed during transfer | partial objects, **no `report.json`** for the attempt; CLI shows `report_status: missing` | none | `entrypoint.sh:L66-L70`, `tests/shell/entrypoint.bats:L276`, `tests/shell/entrypoint.bats:L289`, `internal/cmd/audit_artifacts.go:L165` |
| F-AU-5 | Report write fails | objects without report; log `reason=report_failed` | none | `entrypoint.sh:L52-L54` |
| F-AU-6 | Other tasks or shells write to the shared EFS directory during transfer | attempt contents not a consistent snapshot (stated in source) | reaper close copy with re-measure | `entrypoint.sh:L44-L45`, `entrypoint.sh:L75-L76` |
| F-AU-7 | Source changes, late task, inconclusive observation, version missing, digest mismatch during close | status `retained` (retryable), phase `verify`; evidence objects of the invalid attempt remain in S3; no receipt | next scheduled pass makes a new attempt | `lambda/reap-investigations/close_finalization.py:L511-L516`, `lambda/reap-investigations/close_finalization.py:L672-L690` |
| F-AU-8 | Failure after verification but before disposition is known | existing `verifying/verified` status preserved (not overwritten); telemetry `checkpoint_preserved` | `resume_verified` on a later pass | `lambda/reap-investigations/close_finalization.py:L538-L542`, `lambda/reap-investigations/close_finalization.py:L736` |
| F-AU-9 | Cleanup partially fails (directory, task definitions, access point) | receipt with `cleanup_complete: false`; status `cleanup_incomplete`, retryable | later pass | `lambda/reap-investigations/close_finalization.py:L857-L865`, `lambda/reap-investigations/close_finalization.py:L896-L931` |
| F-AU-10 | Receipt or final status cannot be written after cleanup ran | status `cleanup_incomplete` with reason suffixed `cleanup had already run` and the real dispositions | later pass | `lambda/reap-investigations/close_finalization.py:L543-L557` |
| F-AU-11 | Evidence document > 8 MiB (very large workspace) or control record > 16 KiB | `retained`, reason class `record_oversized` | none automatic beyond retry | `lambda/reap-investigations/boundary_close_records.py:L252-L263`, `lambda/reap-investigations/close_finalization.py:L517-L526` |
| F-AU-12 | Workspace file needs multipart part > 32 MiB (file > ~320 GiB) | attempt invalid, `workspace_unsupported` | none | `lambda/reap-investigations/close_finalization.py:L233-L236` |
| F-AU-13 | Multipart abort fails / Lambda hard-terminated mid-upload | orphaned upload parts | bucket lifecycle abort after 7 days | `lambda/reap-investigations/close_finalization.py:L259-L267`, `deploy/regional/s3.tf:L160-L164` |
| F-AU-14 | Telemetry marker/EMF cannot be published or runtime < 8 s | `InvestigationCloseAccountingGap` or silently missing sample; lifecycle unaffected | none (best effort, no backfill) | `lambda/reap-investigations/close_observability.py:L91-L93`, `lambda/reap-investigations/close_observability.py:L124-L125` |
| F-AU-15 | ECS lifecycle event arrives before task tags are readable | `RuntimeError` → Lambda/EventBridge retry; non-Boundary tasks ignored | retry | `lambda/reap-tasks/task_observability.py:L51-L57` |
| F-AU-16 | Audit reader lacks a permission | per-source status `not checked: access denied` (not an empty result); stage discovery asks for `--stage` | pass `--stage`; obtain access | `internal/cmd/audit.go:L127-L129`, `internal/cmd/audit_logs.go:L161-L162`, `internal/cmd/audit_metrics.go:L77-L79` |
| F-AU-17 | Close status and receipt read mid-update | error "out of sync; retry the export" | retry | `internal/cmd/audit_close_evidence.go:L153-L156` |
| F-AU-18 | Escrow object changes between listing and download | `GetObject IfMatch` fails / response mismatch → error; resume refuses a changed plan | start a new `--out` download | `internal/cmd/audit_transfer.go:L84-L87`, `internal/cmd/audit_transfer.go:L176-L179` |
| F-AU-19 | Process killed during escrow download | stale `.boundary-download/lock` blocks resume | manual removal (stated in a source comment) | `internal/cmd/audit_transfer.go:L77-L82` |
| F-AU-20 | exec-session KMS key scheduled for deletion | transcripts unreadable after the 7-day window | none in source | `deploy/regional/kms.tf:L4` |
| F-AU-21 | `retention_days` lowered | new audit objects get the shorter default lock; existing versions keep theirs (stated in source); CW group retention changes | none | `deploy/regional/s3.tf:L20-L24`, `deploy/regional/ecs.tf:L36` |
| F-AU-22 | Legacy flat-layout escrow objects (older images) | ignored by `audit artifacts --task-escrow` path filter | manual `aws s3` (runbook) | `internal/cmd/audit_artifacts.go:L40-L47` |

---

## 11. Configuration conditionals

| Variable / flag / env | Default | Effect | Cite |
|---|---|---|---|
| `retention_days` (TF) | 90; must be a CloudWatch-valid value | Audit bucket Object Lock default days; ssm-sessions and Bedrock log retention; Bedrock payload expiration | `deploy/regional/variables.tf:L127-L136`, `deploy/regional/s3.tf:L37`, `deploy/regional/ecs.tf:L36`, `deploy/regional/bedrock-logging.tf:L50`, `deploy/regional/bedrock-large-payloads.tf:L43-L45` |
| `log_retention_days` (TF) | 7 (workspace definition sets 90 for staging/production regional workspaces) | Container log group + three Lambda log groups | `deploy/regional/variables.tf:L230-L233`, `hcp-terraform/rosa-boundary/main.tf:L506-L507`, `hcp-terraform/rosa-boundary/main.tf:L681-L682`, `hcp-terraform/rosa-boundary/main.tf:L1098-L1099`, `hcp-terraform/rosa-boundary/main.tf:L1337-L1338` |
| `disable_audit_default_retention` (TF) | false; only valid when `stage == "dev"` | Omits the bucket default retention rule (Object Lock stays enabled) | `deploy/regional/variables.tf:L139-L152`, `deploy/regional/s3.tf:L31-L50` |
| `audit_replication_bucket_arn` / `audit_replication_account_id` (TF) | `""` / `""` | Non-empty ARN creates the replication configuration and role policy; account ID then required | `deploy/regional/variables.tf:L352-L361`, `deploy/regional/s3.tf:L107-L116`, `deploy/regional/iam.tf:L50-L52` |
| `enable_s3_replication_role` (account TF) | workspace definition sets `false` in the staging and production account workspaces | Whether the replication role exists | `deploy/account/modules/shared-iam/iam.tf:L2-L4`, `hcp-terraform/rosa-boundary/main.tf:L321-L322`, `hcp-terraform/rosa-boundary/main.tf:L848-L849` |
| `enable_metrics_read_grant` (TF) | false; only in `legacy_policy_region` | Inline `metrics-read` policy (CloudWatch metric reads + `tag:GetResources`, no logs) on the externally-assumed role | `deploy/regional/variables.tf:L338-L347`, `deploy/regional/iam.tf:L22-L48` |
| `enable_metrics_read_role`, `metrics_read_trusted_principal_arns` (account TF) | off | Creates the role and its explicit trust list | `deploy/account/modules/shared-iam/metrics-read.tf:L18-L38` |
| `bedrock_logging_source_regions` (account TF) | list of regions | Which regions' Bedrock may assume the logging role | `deploy/account/modules/shared-iam/bedrock-logging.tf:L3-L10` |
| `enable_kube_proxy` (TF) | (see inventory domain) | Adds a second awslogs stream prefix `kube-proxy` | `deploy/regional/ecs.tf:L216-L260` |
| `abac_tag_key` / `ABAC_TAG_KEY` | `uuid` | Which key names the ABAC task tag; whether a `username` tag exists on the task | `deploy/regional/variables.tf:L270-L273`, `lambda/create-investigation/handler.py:L89`, `lambda/create-investigation/handler.py:L935` |
| `stopTimeout` | hard-coded 120 | SIGTERM→SIGKILL window for the main container | `deploy/regional/ecs.tf:L127` |
| `SYNC_TIMEOUT` (container env) | unset → 85 | 1–85 accepted; anything else → 85 | `entrypoint.sh:L12-L19` |
| `S3_AUDIT_ESCROW` (container env) | unset | Overrides the generated escrow base URI; not set by any source | `entrypoint.sh:L23`, `entrypoint.sh:L33-L35` |
| `S3_AUDIT_BUCKET`, `CLUSTER_ID`, `INVESTIGATION_ID` (container env) | set by create Lambda | Generated escrow base; missing → startup warning and no upload | `entrypoint.sh:L231-L235`, `lambda/create-investigation/handler.py:L642-L647` |
| `S3_AUDIT_BUCKET`, `AWS_ACCOUNT_ID` (Lambda env) | from Terraform | Bucket for control records; `ExpectedBucketOwner` applied only when the account ID is non-empty | `deploy/regional/lambda-reap-investigations.tf:L271-L272`, `lambda/reap-investigations/close_finalization.py:L190-L193` |
| `CLOSE_QUIET_SECONDS` | 15 (TF 1–120) | Interval between the two quiet observations recorded in evidence | `deploy/regional/variables.tf:L411-L417`, `lambda/reap-investigations/handler.py:L85` |
| `CLOSE_STALE_RECLAIM` | true | Whether the stale route removes the EFS directory; recorded as `reclaim` in verification | `lambda/reap-investigations/handler.py:L87`, `lambda/reap-investigations/close_finalization.py:L699` |
| `investigation_reaper_schedule_hours` | 8 | Cadence of finalization (and therefore of receipts and close metrics) | `deploy/regional/variables.tf:L389-L392`, `deploy/regional/lambda-reap-investigations.tf:L303-L306` |
| `audit --stage` | discovered | `dev`/`stage`/`prod` → deployment `rosa-boundary-<stage>` | `internal/cmd/audit.go:L40`, `internal/cmd/audit.go:L115-L117` |
| `audit --region` / `--profile` | profile region | Region for all reads; profile account pin | `internal/cmd/audit.go:L73-L86` |
| `audit artifacts --task-escrow` / `--task-id` / `--attempt-id` / `--manifest` | off | Any of them switches from close evidence to task escrow | `internal/cmd/audit_artifacts.go:L84-L89` |
| `audit artifacts --out` / `--resume` / `--yes` | — | `--out` xor `--resume` for escrow; `--resume`/`--yes` rejected for close evidence | `internal/cmd/audit_artifacts.go:L85-L93` |
| `audit logs --group` | `all` | `sessions`, `container`, `lambda`, `all` | `internal/cmd/audit.go:L56` |
| `audit logs/metrics --since/--until` | 1 h before until / now | RFC3339 or non-negative duration ago | `internal/cmd/audit.go:L151-L174` |
| `pagerduty_intake` (TF) | `null` | When set, an additional Lambda log group `/aws/lambda/<p>-<s>-pagerduty-intake` exists | `deploy/regional/pagerduty-intake.tf:L3-L12`, `deploy/regional/pagerduty-intake.tf:L32-L36` |
| `containerInsights` (cluster setting) | `enabled` (hard-coded) | Source of `ECS/ContainerInsights` metrics | `deploy/regional/ecs.tf:L5-L8` |

---

## 12. Drift

| # | Doc claim | Doc cite | Source |
|---|---|---|---|
| D-AU-1 | "CloudTrail — All AWS API calls: ECS, IAM, Lambda, EFS, STS" listed as an audit-trail source | `docs/architecture/overview.md:L102` | No CloudTrail trail, event data store or data-event selector is declared anywhere in the repo's Terraform; the audit bucket policy and log groups are the only audit resources in `deploy/regional/s3.tf:L79-L98`. (The runbook and OpenWiki already qualify this: `docs/runbooks/audit-log-access.md:L205`.) |
| D-AU-2 | S3 audit bucket holds a "Full `/home/sre` sync on container exit" | `docs/architecture/overview.md:L103` | Transfer excludes `.config/ocm/*` and `.kube/*`, does not follow symlinks, is time-bounded and labelled unverified. `entrypoint.sh:L42-L46` |
| D-AU-3 | ECS task tags include "selected `oc_version`" | `openwiki/operations/audit-and-logging.md:L86` | Task tag set is `BoundaryResource`, `oidc_sub`, ABAC key, `investigation_id`, `cluster_id`, `access_point_id`, `task_timeout`, `created_at`, optional `deadline`; no `oc_version`. `lambda/create-investigation/handler.py:L932-L946` |
| D-AU-4 | `*/*/reaper-final-backup/*` described as "the reaper's own backup prefix" | `openwiki/operations/audit-and-logging.md:L121` | The prefix is historical and no longer written; the reaper has no grant on it. `deploy/regional/lambda-reap-investigations.tf:L122-L124`, `deploy/regional/lambda-reap-investigations.tf:L148` |
| D-AU-5 | Audit-reader role "provides" S3 and (after rollout) CloudWatch read access; account IDs and role name given | `docs/runbooks/audit-log-access.md:L9-L17` | No such role, policy or trust exists in this repository (see A-AU-29); the doc itself says the CLI does not grant access. `[documented-not-enforced]` |
| D-AU-6 | Taxonomy: "when ECS Exec logging is enabled" (phrased as conditional) | `docs/architecture/domain-taxonomy.md:L54` | In source the cluster setting is unconditional (`logging = "OVERRIDE"`, no variable). `deploy/regional/ecs.tf:L11-L19`. Wording nuance only, not a contradiction. |

**`docs/architecture/domain-taxonomy.md` claims in this domain — verified against source:**

| Taxonomy claim | Verdict | Source cite |
|---|---|---|
| Shell transcript is a CloudWatch stream per shell connection keyed by its ECS Exec connection ID (`docs/architecture/domain-taxonomy.md:L54`) | Confirmed for destination and for the CLI's key (`ecs-execute-command-…`); one-stream-per-connection is AWS behaviour not declared in repo (Q-AU-1) | `deploy/regional/ecs.tf:L11-L19`, `internal/cmd/audit.go:L34` |
| Task escrow attempt: own `workspace/` prefix and `report.json`, grouped by cluster, investigation, date, task, attempt ID; unverified even at rc 0 (`docs/architecture/domain-taxonomy.md:L55`) | Confirmed (report may be absent after a hard kill, F-AU-4) | `entrypoint.sh:L33-L51` |
| Close evidence under `_boundary-close/`; the task cannot write these records (`docs/architecture/domain-taxonomy.md:L56`) | Confirmed | `deploy/regional/iam.tf:L102` |
| Receipt identifies the verified attempt, links manifest and verification, states cleanup/retention (`docs/architecture/domain-taxonomy.md:L56`) | Confirmed | `lambda/reap-investigations/close_finalization.py:L1008-L1040` |
| Verification sequence: quiet interval, measure on EFS (path, length, SHA-256), credential dirs excluded, symlinks not followed, fresh attempt prefix, exact set/length/digest compare, S3 versions recorded, re-check, invalidation; "observed quiescence" (`docs/architecture/domain-taxonomy.md:L58`) | Confirmed | `lambda/reap-investigations/close_finalization.py:L605-L716`, `lambda/reap-investigations/close_finalization.py:L125-L162`, `lambda/reap-investigations/workspace_verification.py:L104-L141` |
| `audit logs --group sessions` needs `--task-id` and `--session-id`; `audit artifacts` defaults to close evidence; `--task-escrow` for uploads; download does not re-verify bytes (`docs/architecture/domain-taxonomy.md:L60`) | Confirmed | `internal/cmd/audit_logs.go:L39-L41`, `internal/cmd/audit_artifacts.go:L84-L89`, `internal/cmd/audit_close_evidence.go:L48` |
| Audit bucket versions objects and uses Object Lock; replication separately configured; Bedrock logs are not investigation escrow (`docs/architecture/domain-taxonomy.md:L62`) | Confirmed | `deploy/regional/s3.tf:L8-L40`, `deploy/regional/s3.tf:L106-L107`, `deploy/regional/bedrock-large-payloads.tf:L1-L2` |
| Service terminal statuses `completed`, `retained`; CLI waiter also stops on `cleanup_incomplete` (`docs/architecture/domain-taxonomy.md:L46`) | Confirmed | `lambda/reap-investigations/boundary_close_records.py:L92`, `internal/lambda/client.go:L110-L117` |
| "separately authorized audit-reader identity" (`docs/architecture/domain-taxonomy.md:L60`) | Consistent with source: the audit CLI uses ambient AWS credentials and no such identity is defined in repo | `internal/cmd/audit.go:L88` |

No taxonomy claim in this domain contradicts source.

---

## 13. Disposition of previous open questions

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-AU-1 | `stopTimeout` 120 s vs `SYNC_TIMEOUT` 300 s (sync cannot finish inside stop window) | **Changed / Resolved-in-source.** Sync is capped at 85 s, whole shutdown at 105 s + 2 s; `SYNC_TIMEOUT` cannot exceed the cap. The two constants are still not cross-checked (A-AU-11). | `entrypoint.sh:L3-L19`, `deploy/regional/ecs.tf:L127`, `tests/shell/entrypoint.bats:L215-L230` |
| OQ-AU-2 | No sync completion marker / manifest | **Changed.** Each attempt now writes `report.json` with `transfer_rc`, but it is deliberately `status:"unverified"` and is not a completeness assertion; the positive assertion moved to the reaper's close receipt. No task-side manifest exists. | `entrypoint.sh:L44-L51`, `lambda/reap-investigations/close_finalization.py:L1008-L1048` |
| OQ-AU-3 | ECS Exec session log stream naming undocumented/contradictory | **Changed, still Not-re-verifiable-from-source for the AWS side.** Source now commits to `ecs-execute-command-<id>` via CLI validation; the old conflicting doc (`aws-iam-policies.md` stream pattern) no longer contains it. Actual AWS naming is not declared in repo (Q-AU-1). | `internal/cmd/audit.go:L34`, `internal/cmd/audit_logs.go:L20-L24` |
| OQ-AU-4 | CloudTrail not in repo; S3 data events? | **Still-true.** No CloudTrail resource in repo; one doc still lists it as a source (D-AU-1); runbook now says to confirm data-event coverage. | `docs/architecture/overview.md:L102`, `docs/runbooks/audit-log-access.md:L205` |
| OQ-AU-5 | Identity correlation gap: do Lambda logs persist `uuid`/`sub` next to the task ARN | **Changed (partly resolved).** New durable joins exist: `task_lifecycle_observed` log event carries `TaskID` + `OwnerUUID`/`OwnerUsername`; create Lambda logs username+sub+ABAC value at INFO (separate line from the task ARN); close requests carry `requester_sub`. In-container AWS calls still run as the shared task role with no person field (matrix §6.10). | `lambda/reap-tasks/task_observability.py:L73-L93`, `lambda/create-investigation/handler.py:L251`, `lambda/create-investigation/handler.py:L314`, `lambda/create-investigation/close_requests.py:L627-L628` |
| OQ-AU-6 | Does the OCM payload appear in the shell transcript | **Not-re-verifiable-from-source.** OCM transfer is its own ECS Exec connection; what the transcript captures of stdin is AWS behaviour. Only the file-upload receiver visibly runs `stty raw -echo`. (OCM helper internals are domain 04's.) | `internal/cmd/credentials_ocm.go:L398`, `internal/cmd/session_upload.go:L245` |
| OQ-AU-7 | Task role can `PutLogEvents` into the ssm-sessions group | **Still-true.** `[maintainer-stated 2026-11-09]` in-container privilege is to be tightened; no design in source. | `deploy/regional/iam.tf:L167-L171` |
| OQ-AU-8 | Audit-reader role: who may assume, what it reads | **Still-true (external).** Not defined in repo; `[maintainer-stated 2026-11-09]` the role is created outside this repository. Changed around it: a CLI `audit` family now exists that assumes such an identity, and the runbook now says CloudWatch reads are part of a pending policy expansion (doc, not source). | `internal/cmd/audit.go:L39`, `internal/cmd/audit.go:L88`, `docs/runbooks/audit-log-access.md:L5-L13` |
| OQ-AU-9 | `investigation close` makes no backup; directory orphaned; reaper AP-driven | **Changed.** Close is now a request finalized by the reaper, which always copies and verifies the workspace before cleanup; normal close retains the directory and records `directory_retained` plus `access_point_path` in status so it stays findable; the stale route may reclaim. This contradicts the 2026-11-09 maintainer statement that close "deliberately makes no backup" — source wins. `reaper-final-backup/` is no longer written. | `lambda/reap-investigations/close_finalization.py:L873-L902`, `lambda/reap-investigations/boundary_close_records.py:L365-L368`, `deploy/regional/lambda-reap-investigations.tf:L122-L124` |
| OQ-AU-10 | Untested areas (sync timing, stopTimeout, Object Lock, exec config) | **Changed.** Now tested: sync bounds/timeouts/kill and report semantics (bats); Object Lock rule and opt-out guard, task S3 policy, reaper/create S3 scopes, lifecycle abort rule (tftest, mocked plans). Still no test found asserting `stopTimeout`, `execute_command_configuration`, awslogs options, either KMS key policy, the audit bucket policy, or the Bedrock bucket policy. Mocked plans "prove nothing about AWS enforcement" (stated in the test). | `tests/shell/entrypoint.bats:L215-L289`, `deploy/regional/tests/audit-retention.tftest.hcl:L3-L9`, `deploy/regional/tests/iam-ownership.tftest.hcl:L155-L169` |

Maintainer statements carried forward where source does not contradict them: every action must be attributable to the person who performed it — requirement, `[maintainer-stated 2026-11-09]`; source at this commit still has the gaps listed in §6.10 (shared task role, constant role session name for exec/stop, no identifier in stop reasons for owner stops). The audit-reader role and the organization SCP are external preconditions `[maintainer-stated 2026-11-09]` — consistent with source (absent from repo).

---

## 14. Open questions

| ID | Question | What would settle it |
|---|---|---|
| Q-AU-1 | Actual ECS Exec transcript stream naming and granularity (one stream per connection named `ecs-execute-command-<sessionId>`?). The CLI assumes it `internal/cmd/audit.go:L34`; nothing in Terraform declares it. UNVERIFIED. | `logs:DescribeLogStreams` on the ssm-sessions group in a personal dev deployment after two joins of one task. |
| Q-AU-2 | Does the audit bucket have Object Lock enabled at the bucket level? `aws_s3_bucket.audit` sets no `object_lock_enabled`; only the separate `aws_s3_bucket_object_lock_configuration` resource exists `deploy/regional/s3.tf:L2-L5`, `deploy/regional/s3.tf:L17-L18`, with a comment that it "will fail if the bucket already exists without object lock" `deploy/regional/s3.tf:L52-L54`. UNVERIFIED how the provider applies this on first create. | `s3:GetObjectLockConfiguration` on a deployed bucket, or a non-mocked apply. |
| Q-AU-3 | Which identity appears in Bedrock invocation log records and S3 server-side metadata for in-container calls (task-role session name = task ID?). Not declared in repo. UNVERIFIED. | Inspect one invocation log event's `identity.arn` in a dev deployment. |
| Q-AU-4 | Whether any CloudTrail trail / S3 data events cover these accounts, and whether STS session tags or role session names are recorded for `ExecuteCommand`/`StopTask`. Outside repo. | Account owner / CloudTrail configuration. |
| Q-AU-5 | Audit-reader role: trust, exact policy, whether it includes `kms:Decrypt` on the exec-session key (needed to read ssm-sessions events; the key policy delegates to account IAM via the root statement `deploy/regional/kms.tf:L10-L18`), and whether it can read the Bedrock log group. Outside repo. | The `app-interface` role definition. |
| Q-AU-6 | Whether ECS Exec transcripts capture stdin of non-interactive transfers (OCM token, uploads) — see OQ-AU-6. | Live transcript inspection in personal dev. |
| Q-AU-7 | Source-internal inconsistency: three different identifier patterns gate the same investigation/cluster ID at different junctions (entrypoint has no leading-char rule and no `.`; audit CLI caps at 128 and disallows `.`; close records allow `.`). An ID containing `.` is accepted by the close contract `lambda/reap-investigations/boundary_close_records.py:L96` but makes the entrypoint skip the upload `entrypoint.sh:L29` and is rejected by `audit artifacts` `internal/cmd/audit.go:L32`. Whether the create path can admit such an ID is domain 03's validation. | Domain 03's create-time identifier validation. |
| Q-AU-8 | The `ReadCloseReceipt` grant pattern `_boundary-close/fsap-*/*.json` uses IAM wildcards where `*` matches `/`; whether any key the reaper can write besides receipts matches it. By construction receipts are the only keys written directly under `_boundary-close/fsap-…/` `lambda/reap-investigations/boundary_close_records.py:L233-L237`, evidence is under `_boundary-close/evidence/…`; a test asserts the separation `lambda/reap-investigations/test_close_finalization.py:L1258`. Residual: IAM-level proof needs a policy simulation. | IAM policy simulation against a deployed role. |
