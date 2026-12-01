---
type: operational-reference
title: Trusted Actions audit and logging
description: Explains Trusted Actions' two audit mechanisms — the per-request AuditEntry row written by middleware.NewAuditLogger into whichever store.Store backend (SQLite, password-DSN Postgres, or IAM-token Postgres) is configured, and the per-execution audit.Record the executor logs through the regional CloudWatch-to-Firehose-to-S3 pipeline — and how each is actually persisted, distinct from ROSA Boundary's own audit flows.
tags: [audit, logging, operations, trusted-actions, cloudwatch, firehose, s3]
sources:
  - id: openwiki-source-1907132ec84c53dc704aba84
    resource: repo://components/trusted-actions/ARCHITECTURE.md
  - id: openwiki-source-11418ec52755ac005ca19730
    resource: repo://components/trusted-actions/cmd/server/main.go
  - id: openwiki-source-20a8df8ec754179859478d6e
    resource: repo://components/trusted-actions/internal/audit/audit.go
  - id: openwiki-source-841d8327bed5ef33a6f00f10
    resource: repo://components/trusted-actions/internal/audit/mock.go
  - id: openwiki-source-25960f1da7fae36f9a10e870
    resource: repo://components/trusted-actions/internal/config/config.go
  - id: openwiki-source-65433781c88c8141f580330f
    resource: repo://components/trusted-actions/internal/executor/executor.go
  - id: openwiki-source-f827e8cc9159566a8bea7544
    resource: repo://components/trusted-actions/internal/middleware/audit.go
  - id: openwiki-source-1e2f8d8e30514257b103cd4f
    resource: repo://components/trusted-actions/internal/middleware/logging.go
  - id: openwiki-source-fa9f309e7fc236ae68cbe6fa
    resource: repo://components/trusted-actions/internal/models/audit.go
  - id: openwiki-source-291900d792f9d852cf898b49
    resource: repo://components/trusted-actions/internal/store/postgres_iam.go
  - id: openwiki-source-57d2b1361ea439c3a9d8828b
    resource: repo://components/trusted-actions/internal/store/shared.go
  - id: openwiki-source-0a4dbcd3f9f3b6e51a1a5f7a
    resource: repo://components/trusted-actions/internal/store/sqlite.go
  - id: openwiki-source-1c3bf184f6289c69968a14d7
    resource: repo://components/trusted-actions/internal/store/store.go
  - id: openwiki-source-4f6d0f20d8e4f1405213641f
    resource: repo://components/trusted-actions/terraform/global/iam.tf
  - id: openwiki-source-822962ecabbb3b7359bc985b
    resource: repo://components/trusted-actions/terraform/regional/audit_logs.tf
  - id: openwiki-source-a2ef330aa545eede74337926
    resource: repo://components/trusted-actions/terraform/regional/cloudwatch.tf
  - id: openwiki-source-6955d983b4d48fea403e850a
    resource: repo://components/trusted-actions/terraform/regional/ecs.tf
generated: { by: "pi", at: "2026-12-01T22:35:53.152Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-01T23:21:35.323Z
---

# Trusted Actions audit and logging

`components/trusted-actions` is a separate service from ROSA Boundary, deployed into its own AWS footprint, and it produces its own single-shaped audit record rather than Boundary's set of session transcripts, S3 snapshots, Bedrock payload logs, and CloudTrail events. **Do not treat the two as one unified audit pipeline.** See [ROSA Boundary auditing and logging flows](audit-and-logging.md) for Boundary's model; this page covers only Trusted Actions.

Trusted Actions layers two audit mechanisms:

- An HTTP middleware that writes one `models.AuditEntry` row per API request to the service's own database-backed store.
- An `audit.Record` that the executor logs for every attempted action execution, regardless of how that execution turns out.

Their persistence paths differ: `AuditEntry` rows are stored in the configured database and exposed through the API's `/audit` endpoint; they are not forwarded by Firehose. The per-execution `audit.Record` is emitted as a structured log line, and the regional CloudWatch subscription forwards only lines matching `msg == "audit record"` through Firehose to S3.

## The `audit.Record` shape

When the cluster-region gate runs, the executor includes the resolved region in the audit record. A region mismatch is denied/skipped; a resolution error is a failure.

`internal/audit/audit.go` defines the canonical per-execution audit record:

```go
type Record struct {
    Timestamp time.Time
    CallerID  string
    Action    string
    Target     actions.Target // concrete type determines the serialized payload shape
    ClusterID  string
    Decision   Decision        // "allowed" | "denied"
    DenyReason string          // set when Decision is "denied"
    Outcome    Outcome         // "success" | "failure" | "skipped"
    Error      string          // set when Outcome is "failure"
}
```

- `Decision` is `allowed` or `denied` — whether the request passed the scope's `Authorize` check.
- `Outcome` is `success`, `failure`, or `skipped` — what happened once execution was (or was not) attempted. `skipped` covers both "no execution scope configured for this action" and "denied by authorization," since in neither case did the action actually run.
- `DenyReason` is populated only alongside a `denied` decision.
- `Error` carries the underlying cause string, stripped of any caller-facing framing a `Scope.Failure` added (see below), and is populated only on `failure`.

Records are written through the `audit.Logger` interface (`Log(record Record)`), which the executor is constructed with and which middleware wires up as a per-request audit sink.

(repo://components/trusted-actions/internal/audit/audit.go)

## Injection and emission: middleware and the executor

`internal/middleware/audit.go`'s `NewAuditLogger` middleware runs on every API request. It attaches an empty `*AuditContext` to the request context before calling the next handler, letting downstream handlers enrich it (execution ID, Jira reference, approval state, target cluster) via `SetAuditContext`/`GetAuditContext`. After the handler returns, the middleware builds a `models.AuditEntry` — method, path, caller username (from the authenticated identity), status code, and whatever `AuditContext` fields handlers set — and persists it with `store.CreateAuditEntry`, using a detached 5-second-timeout context so the write is not lost just because the inbound request's context is already cancelled. A failed write is logged but does not fail the response.

This `AuditEntry` model (`internal/models/audit.go`) is a separate, broader "one row per HTTP request" audit trail, independent of the narrower `audit.Record` described above, and is exposed to API clients via `AuditEntry.ToOpenAPI()`.

A third, unrelated piece of logging sits alongside both of these: `internal/middleware/logging.go`'s `NewLogger` is registered as a global chi middleware (`router.Use(middleware.NewLogger(logger))`), ahead of the `/api/v0/trusted-actions` route group, so it wraps every request the process serves, including `/health`. It logs one structured line per request — method, URI, status, byte count, duration, user agent, remote address, request ID — tagged with the message `"Request completed"`, not `"audit record"`. Because the CloudWatch subscription filter driving the Firehose pipeline (below) matches only lines with `msg == "audit record"`, these general request-completion lines share the same `/ecs/${var.app_name}` CloudWatch log group as `audit.Record` lines but are never forwarded to Firehose or S3 — they stay in CloudWatch under the group's own 30-day retention. `NewLogger` is a general-purpose HTTP access log, not part of either audit trail.

The `audit.Record` itself is emitted by `internal/executor.Executor.Execute`, which is invoked once per action attempt. It builds the record at the top of the call and defers logging it immediately:

```go
rec := audit.Record{Timestamp: time.Now(), CallerID: req.CallerID, Action: req.Action.Name(), ClusterID: req.ClusterID}
defer func() { e.auditor.Log(rec) }()
```

Because the `Log` call is deferred, every exit path through `Execute` — no scope configured, target derivation failure, authorization denial, scope execution failure, or success — fills in `rec`'s remaining fields and then logs exactly one record on the way out. There is no path through `Execute` that skips the audit write.

```mermaid
flowchart TD
    Start["Execute(ctx, req) called"] --> Defer["defer: auditor.Log(rec)"]
    Defer --> ScopeCheck{"scope found for action?"}
    ScopeCheck -- no --> Denied1["Decision=denied, Outcome=skipped\nreturn not allowed"]
    ScopeCheck -- yes --> TargetCheck{"req.Target present?"}
    TargetCheck -- "no, DeriveTarget fails" --> Fail1["Outcome=failure, Error=cause\nreturn error"]
    TargetCheck -- "yes or derived" --> Authorize{"scope.Authorize allows?"}
    Authorize -- no --> Denied2["Decision=denied, DenyReason set\nOutcome=skipped"]
    Authorize -- yes --> Run["Decision=allowed\nscope.Run executes action"]
    Run --> RunResult{"scope.Run error?"}
    RunResult -- yes --> Fail2["Outcome=failure, Error=cause"]
    RunResult -- no --> Success["Outcome=success"]
    Denied1 --> LogExit["deferred Log(rec) fires on return"]
    Fail1 --> LogExit
    Denied2 --> LogExit
    Fail2 --> LogExit
    Success --> LogExit
```
*Every return path out of `Executor.Execute` fills in the audit record before the deferred `Log` call fires.*

A `Scope.Run` failure is wrapped in `executor.Failure`, which separates the caller-facing `Message` from the underlying `Cause`; `auditedCause` unwraps a `*Failure` so the audit trail records the real cause rather than the pipeline's user-facing wording.

`NewAuditLogger` is wired into the request chain in `cmd/server/main.go`, inside the `router.Route("/api/v0/trusted-actions", …)` group — chi applies `authnMiddleware.AuthenticateAccountJWT`, then `middleware.NewAuditLogger(dataStore, logger)`, then `authzMiddleware.AuthorizeAPI`, before reaching any handler. Because the audit middleware wraps the authorization step and the handler, its deferred `CreateAuditEntry` write captures the final response status (including a `403` from `AuthorizeAPI` denying the call) and whatever username authentication already resolved, for every request under that route group. `actionAuditor`, the `audit.Logger` the executor logs through, is a second, independent piece of wiring: `main.go` constructs it as `audit.NewMockLogger(logger)` — the codebase's only production `audit.Logger` implementation is named `MockLogger` and keeps its records only in an in-process slice for tests; durability for `audit.Record` therefore depends entirely on its `logrus` line (tagged `"audit record"`) reaching the CloudWatch → Firehose → S3 pipeline below, not on any database write. A comment at this point in `main.go` flags this as known technical debt: `internal/audit.Logger` (per-action decision/outcome) and the request-level `AuditEntry` store predate each other — one is a holdover from a pre-HTTP-server CLI tool — and were never unified into one persisted trail.

(repo://components/trusted-actions/internal/executor/executor.go, repo://components/trusted-actions/internal/middleware/audit.go, repo://components/trusted-actions/internal/middleware/logging.go, repo://components/trusted-actions/internal/models/audit.go, repo://components/trusted-actions/cmd/server/main.go#L204-L220, repo://components/trusted-actions/cmd/server/main.go#L364-L369, repo://components/trusted-actions/cmd/server/main.go#L392-L400, repo://components/trusted-actions/internal/audit/mock.go)

## From request to persisted record: the database behind `AuditEntry`

The per-request `AuditEntry` rows written by `NewAuditLogger` land in whichever `store.Store` implementation `cmd/server/main.go` opens at startup via `store.NewWithIAM(ctx, cfg.DatabaseURL, store.IAMDBConfig{...}, store.PostgresConfig{...}, logger)`. `Config` (`internal/config/config.go`) carries two parallel database contracts that `NewWithIAM` chooses between:

- **Legacy password-DSN path** — `DatabaseURL` (env `DATABASE_URL`), a `postgres://`/`postgresql://` URL with embedded credentials, or a SQLite file path. This is the original, still-supported contract.
- **IAM-token path** — `DBHost`, `DBPort`, `DBName`, `DBUser` (env `ROSA_TA_DB_HOST`/`ROSA_TA_DB_PORT`/`ROSA_TA_DB_NAME`/`ROSA_TA_DB_USER`), plus `DBSSLMode` (env `ROSA_TA_DB_SSLMODE`, defaulting to `verify-full`). No password field exists here: the server mints a short-lived RDS IAM authentication token per physical connection from ambient AWS credentials instead of storing a credential.
- **Pool tuning**, shared by both paths — `DBMaxOpenConns`, `DBMaxIdleConns`, `DBConnMaxLifetime` (env `ROSA_TA_DB_MAX_OPEN_CONNS` / `ROSA_TA_DB_MAX_IDLE_CONNS` / `ROSA_TA_DB_CONN_MAX_LIFETIME`, defaulting to 10/5/5m), passed through as `store.PostgresConfig`.

`store.NewWithIAM` (`internal/store/store.go`) resolves these into one of three backends, in priority order:

1. **IAM-Postgres** — if any of `DBHost`/`DBPort`/`DBName`/`DBUser` is non-empty, `newIAMPostgresStore` (`internal/store/postgres_iam.go`) runs. It requires the *full* contract (host, port, name, user, and `AWS_REGION`) and fails loudly on a partial one, rather than silently falling back to the password path — a truncated or mistyped `ROSA_TA_DB_*` environment must not quietly point the server at the wrong database. It opens a `database/sql` pool through a custom `tokenConnector` that mints a fresh RDS IAM token (via `rds/auth.BuildAuthToken`) for every new physical connection, and caps `ConnMaxLifetime` at 10 minutes so no connection can outlive its token's ~15-minute validity.
2. **Password-DSN Postgres** — if the IAM contract is entirely empty and `DatabaseURL` starts with `postgres://`/`postgresql://`, `NewPostgresStore` opens a pool against that DSN directly.
3. **SQLite** — the fallback when neither of the above matches (including an empty `DatabaseURL`), via `NewSQLiteStore`. Its own doc comment calls it "intended for local development and testing" and recommends Postgres "for production deployments."

Despite returning different concrete backends, `newIAMPostgresStore` and `NewPostgresStore` both hand back the exact same `*PostgresStore` type, differing only in how the underlying `*sql.DB` authenticates its connections; both run the same `runMigrations(ctx, db, "postgres")` schema. **The store backend choice changes only how (and whether) a password reaches the database — it does not change the shape of persisted audit data.** All three backends implement the identical `store.Store` interface (`CreateAuditEntry`, `ListAuditEntries`, …) against the identical `audit_entries` column set defined once in `internal/store/shared.go`'s `auditColumns`/`buildAuditWhere`, and `models.AuditEntry` is serialized the same way regardless of backend. Likewise, the backend choice has no bearing on the separate `audit.Record` / CloudWatch → Firehose → S3 execution-log path described below: that path never touches the application database at all.

The checked-in `terraform/regional/ecs.tf` `container_environment` sets the database selector `DATABASE_URL` to `/data/trusted_actions.db` (a file path, not a `postgres://` DSN) and declares no `ROSA_TA_DB_*` variables. A task started with those repository-declared values selects the **SQLite** branch via `store.NewWithIAM`; this describes the checked-in configuration, not confirmed live HCP inputs or a running deployment. The task definition binds a `sqlite-data` volume to host path `/mnt/ecs-data` and mounts it at `/data`; the ECS service declares `launch_type = "EC2"` and `desired_count = 1`. If applied, this means:

- The `audit_entries` table (written by `NewAuditLogger`) and the `executions` table share one SQLite file on the local disk of the EC2 instance running the single desired task. This Terraform does not configure a managed database, replication, or backup for that file.
- `SQLiteStore` forces a single open connection (`db.SetMaxOpenConns(1)`) to avoid "database is locked" errors, so audit-entry and execution writes on that task are serialized through one connection.
- Losing the host volume, or rescheduling the task to a different host without restoring `/mnt/ecs-data`, can lose the `AuditEntry` history and `Execution` rows. The separate CloudWatch → Firehose → S3 path for `audit.Record` does not depend on the SQLite file, so the two audit layers have independent durability paths.

The same `container_environment` block also sets `ROSA_TA_S3_BUCKET` (to the region's own `aws_s3_bucket.app`) and `ROSA_TA_S3_KEY_PREFIX` (`"trusted-actions"`), which populate `config.Config.S3Bucket`/`S3KeyPrefix`. No other application code path reads those two config fields back out — they are not where `AuditEntry` or `audit.Record` data is persisted. The bucket they name is, however, the same bucket the Firehose pipeline below writes audit log lines into (under `audit-logs/`) and that Terraform itself uses to distribute `config.yaml` (under `config/`) — one physical S3 bucket serves three unrelated purposes (an unused app-level storage slot, the Firehose audit-log sink, and Terraform's config object), reached through entirely different code paths.

(repo://components/trusted-actions/internal/store/store.go#L57-L69, repo://components/trusted-actions/internal/store/postgres_iam.go#L19-L153, repo://components/trusted-actions/internal/store/postgres.go#L30-L35, repo://components/trusted-actions/internal/store/sqlite.go#L24-L57, repo://components/trusted-actions/internal/store/shared.go#L1-L13, repo://components/trusted-actions/internal/store/shared.go#L64-L92, repo://components/trusted-actions/internal/config/config.go#L63-L81, repo://components/trusted-actions/internal/config/config.go#L270-L278, repo://components/trusted-actions/cmd/server/main.go#L99-L117, repo://components/trusted-actions/terraform/regional/ecs.tf#L21-L34, repo://components/trusted-actions/terraform/regional/ecs.tf#L78-L145, repo://components/trusted-actions/terraform/regional/ecs.tf#L151-L163, repo://components/trusted-actions/terraform/regional/audit_logs.tf#L31-L51)

## Regional CloudWatch → Firehose → S3 pipeline

Trusted Actions' structured audit records reach durable storage through a per-region Terraform-managed pipeline, kept separate from Boundary's own CloudWatch groups and S3 buckets.

1. **CloudWatch log group.** `terraform/regional/cloudwatch.tf` creates `/ecs/${var.app_name}` (`aws_cloudwatch_log_group.app`), the ECS task's application log group, retained 30 days.
2. **Subscription filter → Firehose.** `terraform/regional/audit_logs.tf` attaches `aws_cloudwatch_log_subscription_filter.audit` to that log group with filter pattern `{ $.msg = "audit record" }`, forwarding only lines logged with that marker to a Kinesis Data Firehose delivery stream (`aws_kinesis_firehose_delivery_stream.audit_logs`). The filter assumes `local.global.iam_role_cwl_to_firehose_arn`, a role defined in the global IAM workspace.
3. **Firehose → S3.** The Firehose stream's `extended_s3_configuration` writes to the region's own app S3 bucket (`aws_s3_bucket.app`) under the `audit-logs/` prefix, buffering up to 5 MB or 300 seconds and compressing with GZIP. It assumes `local.global.iam_role_firehose_audit_logs_arn`. Delivery failures land under `audit-logs-errors/!{firehose:error-output-type}/` in the same bucket, and the stream's own operational errors are logged to a dedicated Firehose CloudWatch log group/stream (`/aws/kinesisfirehose/${var.app_name}-audit-logs`). The delivery stream explicitly depends on `aws_s3_bucket_object_lock_configuration.app` so Firehose never writes before the bucket's WORM retention is in place.

```mermaid
flowchart LR
    App["ECS task\n(audit record log lines)"] --> LG["CloudWatch log group\n/ecs/APP_NAME"]
    LG -- "subscription filter\nmsg == audit record" --> FH["Kinesis Data Firehose\nAPP_NAME-audit-logs"]
    FH -- "extended_s3_configuration" --> S3["Region's own S3 bucket\naudit-logs/ prefix"]
    FH -. "delivery errors" .-> S3Err["Same bucket\naudit-logs-errors/ prefix"]
    FH -. "operational errors" .-> FHLogs["/aws/kinesisfirehose/APP_NAME-audit-logs"]
```
*Regional audit pipeline: each region's ECS log group feeds Firehose, which writes into that same region's own S3 bucket.*

### Per-region scoping and the global wildcard IAM policy

Each AWS region that runs a Trusted Actions regional workspace gets its own log group, Firehose stream, and S3 bucket — there is no cross-region aggregation. IAM for the Firehose roles is defined once in the account-global `terraform/global/iam.tf` workspace and shared across every region by using **wildcarded ARNs** rather than per-region resource references:

- `cwl_to_firehose`'s policy allows `firehose:PutRecord`/`PutRecordBatch` against `arn:aws:firehose:*:ACCOUNT:deliverystream/APP_NAME-audit-logs` — region-wildcarded, since every region deploys a Firehose stream with that same predictable name.
- `firehose_audit_logs`'s policy allows `s3:PutObject`/`PutObjectRetention`/`AbortMultipartUpload` against `local.s3_bucket_arn_pattern` (`arn:aws:s3:::ACCOUNT-ENVIRONMENT-SUFFIX-*`), where the trailing `*` stands in for the region segment of the per-region bucket name built by `terraform/regional/s3.tf`. The same pattern (plus a `GetBucketLocation`/`ListBucket`/`GetBucketObjectLockConfiguration` statement) lets one global role work against any region's bucket without the global workspace needing to enumerate which regions exist, scoped further with an `aws:ResourceAccount` condition.
- The same policy also wildcards `logs:PutLogEvents` across `arn:aws:logs:*:ACCOUNT:log-group:/aws/kinesisfirehose/APP_NAME-audit-logs:*` for the Firehose error log group, for the same cross-region reuse reason.

The global IAM comment documents a known, accepted limitation: AWS ARN wildcards are not path-aware, so a crafted S3 key embedding a prefix like `audit-logs/` deeper in its path could in principle slip past the suffix-anchored statements. The risk is treated as low because only the Trusted Actions task role (which already has broad `GetObject`/`ListBucket` on the whole bucket) could craft such a key, and closing the gap would require enumerating concrete per-region bucket ARNs — defeating the purpose of keeping the global workspace region-count-agnostic.

(repo://components/trusted-actions/terraform/regional/cloudwatch.tf, repo://components/trusted-actions/terraform/regional/audit_logs.tf, repo://components/trusted-actions/terraform/global/iam.tf#L1-L41, repo://components/trusted-actions/terraform/global/iam.tf#L219-L263)

## Audit logging as one of two security controls

Trusted Actions' `ARCHITECTURE.md` lists exactly two controls under its Security section: account allowlisting and audit logging of all API calls with caller identity. In practice:

- `ROSA_TA_ALLOWED_ACCOUNTS` is loaded into configuration, but loading it is not an account authorization check. The executor instead enforces its configured cluster-region and scope policies.
- **Audit logging** is the two-layer mechanism described above: the per-request `AuditEntry` store (persisted through whichever `store.Store` backend is configured; the checked-in regional ECS configuration selects SQLite if applied with those values, but does not prove the live backend) and the per-execution `audit.Record` / CloudWatch → Firehose → S3 pipeline. See [From request to persisted record](#from-request-to-persisted-record-the-database-behind-auditentry).

The two controls are complementary, not interchangeable: allowlisting is a preventive control decided before a request is authorized, while the audit record set is a detective control recording what was attempted and its outcome — including attempts an allowlisted but unauthorized caller made and that were denied or skipped.

(repo://components/trusted-actions/ARCHITECTURE.md#L179-L182, repo://components/trusted-actions/internal/config/config.go#L53-L53, repo://components/trusted-actions/internal/config/config.go#L257-L257, repo://components/trusted-actions/terraform/regional/ecs.tf#L21-L34)

## Relationship to other pages

- [Trusted Actions deployment](../infrastructure/trusted-actions-deployment.md) covers the full regional/global Terraform layout that this audit pipeline is part of (VPC, ALB, ECS, S3 bucket, IAM roles) and where `audit_logs.tf`/`cloudwatch.tf` sit within it.
- [Trusted Actions execution workflow](../workflows/trusted-actions-execution.md) covers the request lifecycle (authentication, authorization, worker-based execution) in which `Executor.Execute` and the audit middleware run.
- [ROSA Boundary auditing and logging flows](audit-and-logging.md) documents Boundary's unrelated CloudWatch/S3/Bedrock/CloudTrail audit surface. The two services' audit data never mix: different AWS footprint, different buckets, different retention and Object Lock configuration, different record shape.
