# db-bootstrap-orchestrator

An AWS Lambda function that runs the Trusted Actions database bootstrap task
on behalf of Terraform. It replaces the former `null_resource` / `local-exec`
driver in `terraform/regional/bootstrap.tf`, which required the AWS CLI on
whatever machine ran the apply — impossible for HCP Terraform.

## What it does

1. Acquires a single-run lock (conditional DynamoDB `PutItem`).
2. `RunTask` the `APP_NAME-db-bootstrap` task definition on the regional ECS
   cluster (Fargate, private subnets, no public IP, no ECS Exec).
3. Polls `DescribeTasks` until the task is `STOPPED` (bounded by a 15-minute
   invocation timeout).
4. Verifies the essential container exited `0` and returns the task ARN.

Any failure — launch error, launch failure, timeout, non-zero or missing exit
code — returns an invocation error, which fails the `aws_lambda_invocation`
and therefore the Terraform apply.

The master secret never passes through this function. ECS injects it into the
bootstrap task's environment from the RDS-managed secret; the invocation
payload carries only cluster name, task-definition ARN, subnets, security
groups, and the lock table name.

## Concurrency and recovery

The lock is one DynamoDB item keyed by cluster name in
`APP_NAME-db-bootstrap-locks-REGION`, with a 1-hour TTL as a backstop. A
second invocation while the item exists fails with "another bootstrap run
holds the lock".

- **Clean outcomes** (task exited 0, or ECS confirmed it STOPPED with a bad
  exit code, or it never launched): the lock is released automatically.
- **Uncertain outcome** (invocation timed out while the task was still
  RUNNING, or the Lambda itself died mid-run): the lock stays held
  deliberately, so the next apply fails loudly instead of launching a
  concurrent bootstrap.

### Operator runbook: resolving a held lock

1. Confirm no bootstrap task is still running:
   ```bash
   aws ecs list-tasks --cluster APP_NAME \
     --family APP_NAME-db-bootstrap --desired-status RUNNING
   ```
   If a task is still running, wait for it to stop (its logs land in the
   application CloudWatch log group under the `ecs-db-bootstrap` prefix) or
   stop it explicitly with `aws ecs stop-task`.
2. Confirm its exit code (0 means the database is bootstrapped):
   ```bash
   aws ecs describe-tasks --cluster APP_NAME --tasks <task-arn> \
     --query 'tasks[0].containers[0].exitCode'
   ```
3. Delete the lock item — re-running the bootstrap is safe either way, the
   SQL is idempotent:
   ```bash
   aws dynamodb delete-item \
     --table-name APP_NAME-db-bootstrap-locks-REGION \
     --key '{"cluster_name": {"S": "APP_NAME"}}'
   ```
4. Re-apply. If step 2 showed a non-zero exit code, find the failure in the
   task's CloudWatch logs before re-applying.

## Build and deploy

The function is packaged as a container image
(`cmd/db-bootstrap-orchestrator/Containerfile`) and published by the Konflux
pipeline (`.tekton/rosa-trusted-actions-lambda-*.yaml`) to
`quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions-db-bootstrap-orchestrator`.
The regional Terraform root creates the Lambda from the image digest — the
`db_bootstrap_lambda_image` variable — so every deployment runs an immutable,
provenance-verified artifact.

## Tests

```bash
cd components/trusted-actions
go test ./cmd/db-bootstrap-orchestrator/
```
