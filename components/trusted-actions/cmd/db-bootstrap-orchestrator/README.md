# db-bootstrap-orchestrator

An AWS Lambda function that applies the Trusted Actions database bootstrap on
behalf of Terraform. It runs on AWS's managed Python 3.13 runtime. Terraform
packages the handler, canonical SQL, pinned pure-Python PostgreSQL driver, and
RDS CA bundle into a ZIP and uploads that package to Lambda.

## What it does

1. Acquires the per-cluster DynamoDB lock (conditional `PutItem`, one-hour TTL).
2. Fetches the RDS-managed master secret at runtime and opens a verified TLS
   PostgreSQL connection through the Lambda's VPC attachment.
3. Applies the canonical bootstrap SQL in its original phase order and verifies
   that `trusted_actions_app` can log in, holds `rds_iam` and `CREATEDB`, and
   owns the database.
4. Releases the lock on a confirmed success or error. A hard Lambda termination
   leaves the lock for TTL expiry and operator recovery.

The master password exists only in function memory. It is not part of Terraform
state, the invocation payload, Lambda logs, or the function response. The
function role can read only this cluster's master-secret ARN and can modify
only its bootstrap lock table. It uses the existing task security group to
reach Aurora on port 5432 and needs the Lambda VPC ENI policy.

The invocation event carries identifiers and connection coordinates only:
cluster name, master-secret ARN, lock table, database host/port, and database
name. No password or DSN is passed through Terraform or the event.

## Python dependencies and package

`requirements.txt` pins pg8000 and its pure-Python dependencies.
`package-lambda.sh` creates the dependency directory and ZIP under the regional
root's ignored `.terraform/` directory. Terraform runs it during apply when the
package inputs change; the generated dependencies and archive are not committed.
The HCP Terraform apply worker therefore needs Python 3, pip, and PyPI egress
when the Lambda is first created or its package inputs change. A no-op apply
does not rebuild the package.

The ZIP includes the current RDS global CA bundle fetched from AWS's published
truststore when Terraform rebuilds the package. The apply worker needs HTTPS
egress to `https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem`;
the fetched PEM is validated and stays in the ignored `.terraform/` build
directory rather than in the source tree.

The AWS-managed runtime supplies boto3. No container image, ECR image push, or
cross-region image replication is needed for this Lambda.

## Tests

From this directory, run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v`.
The tests mock the PostgreSQL driver and AWS clients; they make no AWS calls or
need to install the deployment dependencies.

## Concurrency and recovery

The lock is one DynamoDB item keyed by cluster name in
`APP_NAME-db-bootstrap-locks-REGION`, with a one-hour TTL as a backstop. A
second invocation while the item has an unexpired lease fails with "another
bootstrap run holds an unexpired lock". Once the lease expires, the next
invocation can replace it even if DynamoDB's asynchronous TTL deletion has not
removed the old item yet.

- **Confirmed outcomes** (the SQL succeeded or returned an error) release the
  lock automatically. The SQL is idempotent, so a deliberate rerun is safe.
- **Uncertain outcomes** (the Lambda timed out or terminated before returning)
  leave the lock held until its one-hour lease expires, so a later apply fails
  rather than racing another bootstrap. After expiry, a subsequent invocation
  can safely replace the stale item.

### Operator runbook: resolving a held lock

1. Check the function's CloudWatch logs for the last invocation's outcome:
   ```bash
   aws logs get-log-events \
     --log-group-name /aws/lambda/APP_NAME-db-bootstrap-orchestrator-REGION \
     --log-stream-name <newest stream>
   ```
2. Delete the lock item after confirming the outcome:
   ```bash
   aws dynamodb delete-item \
     --table-name APP_NAME-db-bootstrap-locks-REGION \
     --key '{"cluster_name": {"S": "APP_NAME"}}'
   ```
3. Re-apply. If logs show a failure, resolve its cause first.

## Deployment

The regional Terraform root builds the ZIP from pinned requirements when
creating or updating the function package. The function uses Python 3.13, is
VPC-attached, and has no RDS Data API or `rds-db:connect` permissions. Its
PostgreSQL driver is included in the ZIP; no database instance-class change is
required.
