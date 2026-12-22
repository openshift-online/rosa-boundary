# db-bootstrap-orchestrator

An AWS Lambda function that applies the Trusted Actions database bootstrap on
behalf of Terraform. Terraform's only synchronous, error-propagating call into
the account is `aws_lambda_invocation` — so the bootstrap SQL runs inside a
Lambda the apply invokes, in-account, with a least-privilege role. (Terraform
has no native "run this one-off job and fail the apply if it fails" resource,
and an apply machine cannot be assumed to have the AWS CLI.)

## What it does

1. Acquires a single-run lock (conditional DynamoDB `PutItem`).
2. Fetches the cluster's RDS-managed master secret with the AWS SDK
   (`secretsmanager:GetSecretValue`, scoped by IAM to exactly that ARN).
3. Composes the master DSN in Go (`internal/masterdsn` — pgx keyword
   arguments, so RDS-generated passwords with quotes, backslashes, or spaces
   survive) and connects to Aurora through the function's VPC attachment
   (`sslmode=verify-full` against the bundled RDS CA).
4. Applies the idempotent bootstrap SQL (`internal/store.BootstrapDatabase`):
   create the `trusted_actions_app` role, grant it `rds_iam` and `CREATEDB`,
   transfer database and schema ownership, and assert the post-conditions.

Any failure — secret fetch error, DSN error, connection failure, SQL failure,
timeout — returns an invocation error, which fails the `aws_lambda_invocation`
and therefore the Terraform apply.

The master secret exists only in the function's runtime memory: fetched per
invocation by the function's own role, used for one connection, never logged,
never persisted, never returned. The invocation payload carries only
identifiers and coordinates — cluster name, master-secret ARN, connection
coordinates, CA path, lock table name.

## Concurrency and recovery

The lock is one DynamoDB item keyed by cluster name in
`APP_NAME-db-bootstrap-locks-REGION`, with a 1-hour TTL as a backstop. A
second invocation while the item exists fails with "another bootstrap run
holds the lock".

- **Confirmed outcomes** (the SQL succeeded, or failed with a definite
  error): the lock is released automatically.
- **Uncertain outcome** (the invocation timed out mid-run, or the Lambda
  itself died): the lock stays held deliberately, so the next apply fails
  loudly instead of running a concurrent bootstrap. The SQL is idempotent,
  so the re-run is safe once resolved.

### Operator runbook: resolving a held lock

1. Check the function's own logs for the last invocation's outcome:
   ```bash
   aws logs get-log-events \
     --log-group-name /aws/lambda/APP_NAME-db-bootstrap-orchestrator-REGION \
     --log-stream-name <newest stream>
   ```
   "database bootstrap ... complete" means the database is bootstrapped.
2. Delete the lock item — re-running the bootstrap is safe either way, the
   SQL is idempotent:
   ```bash
   aws dynamodb delete-item \
     --table-name APP_NAME-db-bootstrap-locks-REGION \
     --key '{"cluster_name": {"S": "APP_NAME"}}'
   ```
3. Re-apply. If the logs showed a failure, find its cause there before
   re-applying.

## Build and deploy

The function is packaged as a container image
(`cmd/db-bootstrap-orchestrator/Containerfile`) and published by the Konflux
pipeline (`.tekton/rosa-trusted-actions-lambda-*.yaml`) to
`quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions-lambda`.
Delivery continues through an approved Konflux release into the account's
ECR repository (`rosa-trusted-actions/rosa-trusted-actions-lambda`, created
by `terraform/global/ecr-lambda.tf` and replicated to other regions by the
Boundary account root's registry-wide replication configuration). Lambda can
pull only from ECR in its own account and region. Pin the Lambda image by its
immutable `@sha256` digest; never use a mutable tag or a Quay URI.

Konflux pull-request images use `image-expires-after: 5d`; do not deploy an
`on-pr-*` image. Use the approved ECR image promptly, verify it exists in the
target region, and refresh the pin from a new approved release if the image
expires.

The `db_bootstrap_lambda_image` variable is required in **every** apply, not
just the bootstrap one: Terraform manages the function even with
`db_bootstrap_enabled = false`, and an empty image fails mid-apply.

## Tests

```bash
cd components/trusted-actions
go test ./cmd/db-bootstrap-orchestrator/ ./internal/masterdsn/
```
