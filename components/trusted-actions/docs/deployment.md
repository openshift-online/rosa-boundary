# Deployment

## Overview

Infrastructure is split into two Terraform roots that must be applied in order:

| Root         | Path                  | Scope                                                                                                      | Apply cadence    |
|--------------|-----------------------|------------------------------------------------------------------------------------------------------------|------------------|
| **global**   | `terraform/global/`   | Account-wide: IAM (task execution role, audit-log roles), Secrets Manager app secret, ACM validation CNAME | Once per account |
| **regional** | `terraform/regional/` | One deployment per AWS region: VPC, ALB, ECS Fargate, Aurora PostgreSQL, application/audit and config S3 buckets, CloudWatch, Route 53 PHZ, regional ACM certificate | Once per region  |

The regional root reads IAM ARNs, the Secrets Manager ARN, and the public
hosted zone ID directly from the global workspace's Terraform state via
`terraform_remote_state`. No values need to be copied by hand. It creates two
S3 buckets in each regional workspace: the application/audit bucket
(`ACCOUNT-ENVIRONMENT-SUFFIX-REGION`) and a separate configuration bucket
(`ACCOUNT-ENVIRONMENT-config-SUFFIX-REGION`). `s3_bucket_name_suffix` must
match the global workspace. The `enable_worm` setting applies only to the
application/audit bucket; the config bucket always has Object Lock disabled.

For an existing regional state, the previous config object is detached without
deleting it. Terraform's `removed` block records that state-only change. If
the plan hits a cycle between this forget action and task-definition
`create_before_destroy`, run `terraform state rm aws_s3_object.config` against
that regional state before the full plan. This command removes only the state
entry; it leaves the S3 object in the application/audit bucket. Keep
`create_before_destroy` on the task definition for Aurora cutovers.

### Resource ownership and multi-region fan-out

```mermaid
flowchart LR
    subgraph GLOBAL["terraform/global — apply ONCE per AWS account"]
        direction TB
        IAM["IAM roles & policies<br/>task_execution, cwl_to_firehose,<br/>firehose_audit_logs<br/><i>(read_secrets: app secret only;<br/>firehose writes to ACCOUNT-ENV-SUFFIX-*;<br/>task_app config reads use ACCOUNT-ENV-config-SUFFIX-*/config/*)</i>"]
        SECRETS["Secrets Manager app secret<br/>ocm_client_secret, ocm_token,<br/>backplane_client_secret"]
        DNSG["ACM validation CNAME<br/>(public hosted zone, optional)"]
    end
    style GLOBAL fill:#e8f0fe,stroke:#4285f4

    subgraph R1["terraform/regional — workspace #1 (us-east-1)"]
        direction TB
        NET1["VPC, subnets, IGW, NAT,<br/>route tables, security groups"]
        ALB1["ALB + listeners + target group"]
        ECS1["ECS cluster, Fargate task + service,<br/>regional task role (rds-db:connect),<br/>Aurora cluster"]
        S31["Application/audit bucket<br/>ACCOUNT-ENV-SUFFIX-us-east-1<br/>Config bucket (Object Lock disabled)<br/>ACCOUNT-ENV-config-SUFFIX-us-east-1"]
        AUDIT1["CloudWatch log group → Firehose<br/>→ S3 (audit-logs/)"]
        DNS1["Private Hosted Zone +<br/>regional ACM certificate"]
    end
    style R1 fill:#e6f4ea,stroke:#34a853

    subgraph R2["terraform/regional — workspace #2 (eu-central-1)<br/>same code, new HCP workspace + tfvars"]
        direction TB
        NET2["VPC, subnets, IGW, NAT,<br/>route tables, security groups"]
        ALB2["ALB + listeners + target group"]
        ECS2["ECS cluster, Fargate task + service,<br/>regional task role (rds-db:connect),<br/>Aurora cluster"]
        S32["Application/audit bucket<br/>ACCOUNT-ENV-SUFFIX-eu-central-1<br/>Config bucket (Object Lock disabled)<br/>ACCOUNT-ENV-config-SUFFIX-eu-central-1"]
        AUDIT2["CloudWatch log group → Firehose<br/>→ S3 (audit-logs/)"]
        DNS2["Private Hosted Zone +<br/>regional ACM certificate"]
    end
    style R2 fill:#e6f4ea,stroke:#34a853

    R3["workspace #N …<br/>new region = new tfvars + HCP workspace,<br/>no global re-apply needed"]
    style R3 fill:#fef7e0,stroke:#f9ab00

    GLOBAL -. "terraform_remote_state<br/>(IAM ARNs, secret ARN)" .-> R1
    GLOBAL -. "terraform_remote_state<br/>(IAM ARNs, secret ARN)" .-> R2
    GLOBAL -. "terraform_remote_state" .-> R3
    IAM -. "separate regional bucket patterns<br/>for app data and config reads" .-> S31
    IAM -. "separate regional bucket patterns<br/>for app data and config reads" .-> S32
```

- **Blue (global)** — created once, shared by every region: the task
  execution role, audit-log roles/policies, the app secret, and (optionally)
  the ACM validation CNAME.
- **Green (regional)** — created per region: networking, ALB, ECS Fargate
  compute, the region's Aurora cluster and task role, two S3 buckets (application/
  audit data and mutable configuration), the Firehose audit-log pipeline, and
  DNS/TLS.
- **Yellow** — adding region N+1 only touches `terraform/regional`: a new
  tfvars file / HCP Terraform workspace. `global` is never re-applied — the
  IAM naming patterns cover the region's application/audit and config buckets,
  and each region creates its own task role and Aurora cluster.

## Private DNS and certificate ownership

With `internal_fqdn` configured, each regional root associates its own Route 53 private hosted zone with its VPC. The same FQDN can resolve through the VPC resolver to a different internal ALB in each region. The zones have distinct IDs; there is no latency routing, cross-region DNS routing, or failover. Check VPC DNS support and hostnames when reusing a VPC. HTTPS terminates on the internal ALB; the private alias, not public DNS, directs callers to it.

In the managed TLS path, public DNS proves domain ownership via the ACM-generated validation CNAME; it does not publish the service's A record or allow public access. Standard TLS clients can use the public ACM certificate without a private CA. Regional certificates disable Certificate Transparency logging. The [global root](../terraform/global/dns.tf) uses either an existing `public_zone_id` or a new `public_zone`, not both. Its validation-anchor certificate is never attached to an ALB: it only supplies the DNS validation record, which the global workspace alone owns.

The [regional root](../terraform/regional/acm.tf) reads the zone ID from global state, checks that its `internal_fqdn` matches global, and waits for its own certificate to become `ISSUED`. ALBs need a certificate in their own region, but the same FQDN in the same AWS account can reuse the global validation CNAME across regions. If not using managed DNS validation, supply a regional `alb_certificate_arn` for HTTPS; an explicit ARN does not override the managed path when enabled.

1. **Roll out global first:** verify that the public zone is delegated and the validation CNAME resolves publicly. Then apply and verify regional workspaces in any order or in parallel; they do not write the shared CNAME.
2. **Tear down all affected regions first:** destroy global last. Keep the CNAME resolvable while any regional certificate depends on it for renewal. Monitor ACM renewal and expiry rather than assuming successful issuance proves future renewal.

See [generated deployment reference](../../../openwiki/infrastructure/trusted-actions-deployment.md#private-networking-and-dns) for the implementation.

---

## Table of Contents

1. [HCP Terraform (CI/CD)](#hcp-terraform-cicd)
2. [Database (Aurora + IAM authentication)](#database-aurora--iam-authentication)
3. [Local Testing](#local-testing)
4. [Verification](#verification)
5. [Adding a New Region](#adding-a-new-region)

---

## HCP Terraform (CI/CD)

The workspace definitions live in the Boundary repository's
[`hcp-terraform/rosa-trusted-actions/`](../../../hcp-terraform/rosa-trusted-actions/):
[`main.tf`](../../../hcp-terraform/rosa-trusted-actions/main.tf) declares the `rosa_trusted_actions` module and merges the
per-environment workspace maps from
[`stage.tf`](../../../hcp-terraform/rosa-trusted-actions/stage.tf) and
[`prod.tf`](../../../hcp-terraform/rosa-trusted-actions/prod.tf), which hold
the actual workspace entries (split so the Konflux nudge gate can scope to
the stage image pins alone). Together they declare **six** workspaces in two
AWS accounts (see [Workspace summary](#workspace-summary)). The stage HCP
workspaces were rebound in place from the archived Trusted Actions
repository; the prod workspaces were added later (`76971e8`). Inspect the
current Git-managed settings **and live HCP runs/settings** before planning
or approving changes: the original cutover temporarily set `auto_apply` and
`auto_apply_run_trigger` to `false`, then
[restored both to `true`](https://github.com/openshift-online/rosa-boundary/pull/517)
for stage after successful workspace runs — prod intentionally stays on
`auto_apply = false` / `auto_apply_run_trigger = false` until its DNS and
credentials are confirmed (`hcp-terraform/rosa-trusted-actions/prod.tf:14-15,86-87,379-380`).
Do not assume an old runbook describes today's apply gate; the first meta
cutover run auto-applied unexpectedly.

### Workspace summary

| Workspace                              | Working directory                               | Account                            | Auto-apply                                      | Declares as source / state consumer                                                                                               |
|----------------------------------------|-------------------------------------------------|------------------------------------|-------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `rosa-trusted-actions-global`          | `components/trusted-actions/terraform/global`   | stage `150100906299`               | `true`                                          | `remote_state_consumer_workspaces = ["…-stage", "…-stage-us-west-2"]`                                                             |
| `rosa-trusted-actions-stage`           | `components/trusted-actions/terraform/regional` | stage `150100906299` (`us-east-1`) | `true`                                          | `source_workspaces = ["…-global"]`, reads stage global via `global_workspace_name = "rosa-trusted-actions-global"` (default)      |
| `rosa-trusted-actions-stage-us-west-2` | `components/trusted-actions/terraform/regional` | stage `150100906299` (`us-west-2`) | `true`                                          | `source_workspaces = ["…-global"]`, same default `global_workspace_name`                                                          |
| `rosa-trusted-actions-prod-global`     | `components/trusted-actions/terraform/global`   | prod `514903006123` (`us-east-1`)  | `false` (gated until DNS/credentials confirmed) | `remote_state_consumer_workspaces` includes both prod regional workspaces                                                        |
| `rosa-trusted-actions-prod-us-east-1`  | `components/trusted-actions/terraform/regional` | prod `514903006123` (`us-east-1`) | `false` (same gate)                             | `source_workspaces = ["…-prod-global"]`, `global_workspace_name = "rosa-trusted-actions-prod-global"`                             |
| `rosa-trusted-actions-prod-us-west-2`  | `components/trusted-actions/terraform/regional` | prod `514903006123` (`us-west-2`) | `false` (same gate)                             | `source_workspaces = ["…-prod-global"]`, shares prod global state and Boundary prod west network                                  |

Both gated prod regional workspaces use the prod variable set
`rosa-trusted-actions-rosa-boundary-prod-rosa-trusted-actions-aws-dynamic-creds`.
They reuse Boundary's production VPCs: `vpc-0f7b78f35f6edd98b` in
`us-east-1` and `vpc-0090f03fd69c0d808` in `us-west-2`. The stage stack
uses `rosa-trusted-actions-rosa-boundary-stage-…` and the two stage VPCs
declared in the HCP workspace definitions.

### Apply order (per account)

Apply the matching global workspace once per AWS account/environment, then its
regional workspace(s):

```
stage: rosa-trusted-actions-global → rosa-trusted-actions-stage
prod:  rosa-trusted-actions-prod-global → rosa-trusted-actions-prod-us-east-1
       rosa-trusted-actions-prod-global → rosa-trusted-actions-prod-us-west-2

The matching `source_workspaces` setting queues regional runs after a
successful global apply. Whether each queued run applies automatically
depends on its current `auto_apply_run_trigger` setting and effective HCP
configuration. The global workspace permits its regional workspaces to read
remote state via `remote_state_consumer_workspaces`. Review the global and
each regional plan separately; the meta plan alone does not establish whether
AWS resources will change.
For a new prod `us-west-2` Aurora deployment, the first regional apply must
set `db_bootstrap_enabled = true` and use a digest verified in that region's
ECR repository. Keep the existing manual apply gate. After bootstrap succeeds,
set the flag to `false` in a separate reviewed change and apply.

### Workspace variables

The workspace definitions in
[`stage.tf`](../../../hcp-terraform/rosa-trusted-actions/stage.tf) and
[`prod.tf`](../../../hcp-terraform/rosa-trusted-actions/prod.tf)
are the source of truth for Git-managed regional variables. Stage and
production supply the complete `app_config` file rather than only individual
Backplane/OCM settings. Both have AWS dynamic credential attachments; each
regional workspace reads IAM ARNs and the Secrets Manager ARN from its own
account's global state. Keep sensitive credentials in approved sensitive
variables/variable sets; never commit them or edit Git-managed workspace
variables directly in HCP. Each region owns an application/audit bucket and a separate config bucket; the config bucket never uses Object Lock.

**Rotating credentials:** In the target global workspace, update the sensitive
credential inputs and increment the nonsecret `credential_revision` (initially
`1`) before queuing the run. Keep those inputs unchanged between plan and
apply: Terraform needs them in both phases but does not save them in the plan.
Changing only a credential does **not** publish a new Secrets Manager version.
Confirm both regional services are using the new version before revoking the
old credentials at their issuers. This does not sanitize historical plans or state.

Stage and prod use **separate OCM service accounts and Backplane clients**.
The meta root declares only the non-secret client IDs, one pair per
environment — `ocm_client_id_stage`/`backplane_client_id_stage` and the `_prod`
equivalents — because each regional workspace's committed `app_config` embeds
them. They have no defaults, so a plan fails rather than reusing the other
environment's identity. Supply them at plan/apply time as
`TF_VAR_<name>` environment variables or with a var-file stored outside the
repository.

The client **secrets** are set as sensitive workspace variables directly on the
`*-global` workspaces, which write them to Secrets Manager; regional ECS task
definitions consume each JSON key by ARN and pin it to the current secret
version ID from global state. A changed global version therefore changes the
regional task definition and rolls the service after the global apply queues
its regional runs. Terraform passes no secret values across state; the
regional plan does not read the secret value. This keeps secret values out
of the meta root's Terraform state and repository. Never put them in committed
`terraform.auto.tfvars`.

---

## Database (Aurora + IAM authentication)

Each regional root provisions an Aurora PostgreSQL cluster
(`terraform/regional/rds.tf`) with IAM database authentication enabled. The
service runs on Fargate and connects as the `trusted_actions_app` database
user, authenticating with a 15-minute RDS IAM token minted per connection —
**no database password exists anywhere in the application's runtime**. TLS is
mandatory (`sslmode=verify-full`) and verifies the Aurora certificate against
the RDS CA bundle baked into the image at `/etc/ssl/certs/rds-global-bundle.pem`.

### Roles and secrets

| Principal | What it holds |
|---|---|
| `APP_NAME-task-REGION` (regional task role) | Runtime grants (application/audit S3 data, read-only access to the regional config object, CloudWatch, ECS Exec) plus an inline `rds-db:connect` policy scoped to `dbuser:<this cluster's resource ID>/trusted_actions_app` only — structural cross-region isolation |
| `APP_NAME-db-bootstrap-orchestrator-REGION` (Lambda role) | Runtime grants (logs, VPC networking) plus the sole read of this cluster's exact master-secret ARN and the bootstrap lock table; nothing else |
| `trusted_actions` (Aurora master user) | Password fully RDS-managed (`manage_master_user_password = true`): RDS creates the secret, rotates it every 7 days, and deletes it with the cluster. Reserved for bootstrap and break-glass |
| `trusted_actions_app` (application user) | Created by the bootstrap; owns the database and schema, holds `rds_iam` and `CREATEDB` |

The master password never enters Terraform state, any task definition or
function configuration, or any
log: its only runtime consumer is the db-bootstrap-orchestrator Lambda, which
fetches it per invocation into memory, uses it for one connection, and never
logs or returns it.

**Never create `aws_secretsmanager_secret_rotation` with `rotation_enabled =
false`** for the master secret. The documented disable path is a parking
resource with a known gotcha: if it is ever introduced, it must
`depends_on` the cluster *instance* or AWS silently re-enables rotation after
the instance provisions. RDS-managed rotation is the design; there is nothing
to park.

### `rds:ModifyDBCluster` caveat

Anyone holding `rds:ModifyDBCluster` (plus `secretsmanager:RotateSecret`) can
force an immediate master-secret rotation out of band. That is harmless to
the service — it never uses the master secret — but it rotates the credential
break-glass would use. Watch CloudTrail for `ModifyDBCluster` events touching
`APP_NAME` clusters outside planned applies if that matters to your threat
model.

### `db_*` variables

`db_engine_version`, `db_instance_class`, `db_instance_count`, `db_username`,
`db_name`, `db_backup_retention_period`, `db_preferred_backup_window`,
`db_deletion_protection`, `db_skip_final_snapshot`,
`db_performance_insights_enabled`, `db_kms_key_id` configure the cluster
(defaults in `terraform/regional/variables.tf`; the stage workspace sets
`db_engine_version`, `db_instance_class`, and `db_bootstrap_enabled`). There
is deliberately **no `db_password` variable**.

### `db_bootstrap_enabled` and the bootstrap gate

For a new PostgreSQL region or an SQLite-to-PostgreSQL cutover, set
`enable_aurora = true`, pin `db_engine_version` and `db_instance_class`, and
provide `db_bootstrap_lambda_image` from that account and region's ECR
repository. Production should also set `db_deletion_protection = true` and
`db_skip_final_snapshot = false`. Set `hcp_apply_role_arn` to the regional
workspace's dynamic-credential apply role so HCP can invoke the bootstrap
Lambda. Keep `db_bootstrap_desired_count` at the steady-state service count
(currently 2) unless intentionally holding a new service at zero.

The **first apply must have `db_bootstrap_enabled = true`**: it creates the
application database role and transfers schema ownership before the service
starts. Keep the gate enabled until that invocation succeeds; disabling it is
a separate follow-up change and apply. Then set it to `false` so the
one-shot invocation is removed while the Lambda, lock table, and database
remain. The bootstrap SQL is idempotent, so a deliberate rerun is safe.

An Aurora enablement is not a SQLite data migration. The regional root removes
the EC2/EBS SQLite resources and creates a new Aurora cluster; Terraform does
not copy SQLite records. Review the regional plan and arrange any required
data export/import and service cutover before applying.

### Lambda image delivery: quay → ECR

AWS Lambda can pull container images only from ECR in the function's own
account and region. The Konflux pipeline
(`.tekton/rosa-trusted-actions-lambda-push.yaml`) publishes to
`quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions-lambda`; an
approved release pushes the image into the account's ECR:

- **us-east-1:** stage release destination is
  `150100906299.dkr.ecr.us-east-1.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda`;
  production uses the corresponding repository in account `514903006123`.
- **Other regions:** images arrive through ECR cross-region replication. The
  regional repository and replication rule must exist before the release;
  replication is asynchronous and does not backfill earlier images.

Pin `db_bootstrap_lambda_image` to an ECR image by its immutable `@sha256`
digest. Do not use a tag, a Quay URI, or a temporary pull-request image.
Verify the exact digest in the function's account and region before planning:

```bash
aws ecr describe-images \
  --repository-name rosa-trusted-actions/rosa-trusted-actions-lambda \
  --image-ids imageDigest=sha256:<digest> \
  --region <region>
```

Konflux pull-request images are configured to expire after **5 days**
(`image-expires-after: 5d` in
`.tekton/rosa-trusted-actions-lambda-pull-request.yaml`). Do not build a
production apply around an `on-pr-*` image. Treat any supplied time-limited
ECR image as urgent: merge and apply promptly; if it expires, use a newly
approved release and update the Git-managed pin before applying. ECR's
repository lifecycle policy retains a bounded number of tagged images; it is
not a guarantee that a particular time-limited tag will remain available.

The bootstrap (`terraform/regional/bootstrap.tf`) applies the idempotent
bootstrap SQL directly from the **db-bootstrap-orchestrator Lambda**
(`cmd/db-bootstrap-orchestrator`), invoked from Terraform through
`aws_lambda_invocation`: it creates `trusted_actions_app`, grants it
`rds_iam` and `CREATEDB`, and transfers database/schema ownership. The SQL
is idempotent — re-running is a no-op. The SQL runs inside the Lambda
because Terraform's only synchronous, error-propagating call into the
account is `aws_lambda_invocation` (there is no native one-off-job
resource, and an apply machine cannot be assumed to have the AWS CLI);
the function runs in-account with a least-privilege role. It fetches the
RDS-managed master secret itself (the sole reader of that exact ARN),
composes the master DSN in Go, and connects
to Aurora through its VPC attachment with `sslmode=verify-full`. The secret
never passes through Terraform, the invocation payload, or any log: it
exists only in the function's memory for one connection.

The gate is off by default (`db_bootstrap_enabled = false`). Two applies
are the normal workflow:

1. **Bootstrap apply.** Set `db_bootstrap_enabled = true` (and
   `db_bootstrap_lambda_image` to the pipeline-published orchestrator
   digest). The apply invokes the Lambda, which applies the bootstrap SQL
   and fails loudly on any error. While the gate is on, the ECS
   service's desired count is `db_bootstrap_desired_count` and the service
   depends on the successful invocation — a fresh deployment can hold at
   zero tasks until the bootstrap is verified by setting that variable to
   0.
2. **Steady state.** Set `db_bootstrap_enabled = false`. The service
   returns to `service_desired_count` and no invocation resource exists.

The invocation's triggers (cluster resource ID, username, db name, image)
deliberately exclude the master-secret ARN so RDS's 7-day rotation never
re-triggers a bootstrap run. A post-rotation bootstrap run succeeds anyway
— the function reads the current secret value and every statement is
idempotent. A **rebuilt database** produces a new cluster resource ID,
which changes the trigger and re-runs the bootstrap before the service can
start against the rebuilt cluster.

**Migration for an existing deployment:** the defaults preserve a running
service. `db_bootstrap_desired_count` defaults to the steady-state count,
so flipping `db_bootstrap_enabled` to `true` does not stop the service; the
bootstrap simply runs during the apply. Only set
`db_bootstrap_desired_count = 0` when you want a fresh deployment held at
zero until the bootstrap is verified.

**Concurrency and recovery.** The Lambda holds a single-run lock (a
conditional DynamoDB `PutItem` in `APP_NAME-db-bootstrap-locks-REGION`,
TTL 1 hour) so retried or interrupted applies cannot run overlapping
bootstraps. Confirmed outcomes release the lock automatically. An
uncertain outcome — the invocation timed out mid-run, or the Lambda
itself died — leaves the lock held so the next apply fails loudly instead
of running concurrently. Resolve it with the operator runbook in
`cmd/db-bootstrap-orchestrator/README.md`: check the function's logs,
delete the lock item, re-apply.

**Rollback.** To roll back the gate itself, set `db_bootstrap_enabled =
false` and apply: the invocation resource is destroyed (the lock table and
Lambda remain — they are inert without an invocation) and the service
returns to `service_desired_count`. The database keeps whatever the last
successful bootstrap applied; there is nothing to undo, the SQL is
idempotent. Rolling back the orchestrator code means setting
`db_bootstrap_lambda_image` back to the previous immutable ECR reference.

**HCP Terraform.** Git-managed `db_bootstrap_enabled`,
`db_bootstrap_lambda_image`, and `db_bootstrap_desired_count` are set on each
regional workspace through a PR, never the HCP UI. The image is required in
every apply while `enable_aurora = true`, even when the gate is off, because
Terraform always manages the Lambda function. HCP applies need
`lambda:InvokeFunction` permission; set `hcp_apply_role_arn` to that regional
workspace's dynamic-credential role. Keep the first PostgreSQL apply gated on
the bootstrap, then make disabling it a separate follow-up after success.

### Break-glass runbook

When the application user path is broken and master-level database access is
needed, fetch the master secret and connect with `psql`. The secret is
readable only by the db-bootstrap-orchestrator Lambda role's policy — an
admin with `secretsmanager:GetSecretValue` on the ARN, or an assume-role
into it:

```bash
# 1. Fetch the master secret. Get the exact ARN from the cluster:
SECRET_ARN="$(aws rds describe-db-clusters --db-cluster-identifier rosa-trusted-actions \
  --query 'DBClusters[0].MasterUserSecret[0].SecretArn' --output text)"
SECRET="$(aws secretsmanager get-secret-value --secret-id "$SECRET_ARN" \
  --query SecretString --output text)"
MASTER_USER="$(echo "$SECRET" | jq -r .username)"
MASTER_PASSWORD="$(echo "$SECRET" | jq -r .password)"

# 2. Connect with verify-full and the image's CA bundle (adjust host from
#    describe-db-clusters Endpoint):
psql "postgres://${MASTER_USER}:${MASTER_PASSWORD}@<cluster-endpoint>:5432/trusted_actions?sslmode=verify-full&sslrootcert=/etc/ssl/certs/rds-global-bundle.pem"
```

The `psql` client is not part of the deployed image; run it from an operator
environment with VPC reachability to the cluster endpoint (the Aurora SG
admits 5432 from the Fargate task SG only, so this requires a bastion, SSM
session, or a temporary SG rule — an audited, deliberate act). The master
user is *not* a permanent member of `trusted_actions_app`: the bootstrap
grants that membership only for its own ownership transfers and revokes it
at the end, because RDS forces IAM-token authentication on every `rds_iam`
member (directly or through a role chain) and a lasting membership would
break the master's password login. If break-glass needs the application
role's privileges, grant it for the session and revoke it afterwards
(`GRANT trusted_actions_app TO trusted_actions; SET ROLE …; …; REVOKE`).

---

## Local Testing

For testing against an AWS account directly (without HCP Terraform), each root
is applied with the Terraform CLI using a local state backend. The only
complication is that `terraform/regional/remote_state.tf` points to the HCP
Terraform remote backend by default — and, for prod, to a different global
workspace name (`components/trusted-actions/terraform/regional/variables.tf:6-10`
defines `global_workspace_name`, default `rosa-trusted-actions-global`; prod
sets it to `rosa-trusted-actions-prod-global` and the prod regional passes
that name at `hcp-terraform/rosa-trusted-actions/prod.tf:112-116`). Terraform's
**override file** feature solves both without touching any source file: a
gitignored `local_override.tf` placed in `terraform/regional/` replaces the
remote backend with a local one that reads from the global state file on disk.

Caveat for local testing: `jwk_cert_url` must point at a URL the task can
fetch without credentials. A presigned S3 URL works for a one-off probe but
embeds the signing session's token and expires within days — after that,
every new task logs `Can't load keys from URL` and all authenticated
requests return 401. For anything longer-lived, publish the JWKS at a
stable unauthenticated endpoint (the default is the IdP's
`openid-connect/certs` URL, which needs no signing at all).

### Step 1 — apply global

```bash
cd terraform/global

terraform init

terraform apply \
  -var="aws_region=us-east-1" \
  -var="environment=stage" \
  -var="s3_bucket_name_suffix=rosa-trusted-actions" \
  -var="internal_fqdn=rosa-trusted-actions.internal.company.com" \
  -var="backplane_client_secret=$BACKPLANE_CLIENT_SECRET" \
  -var="ocm_client_secret=$OCM_CLIENT_SECRET" \
  -var="ocm_token=$OCM_TOKEN"
```

Or use a var-file (never commit secrets):

```hcl
# terraform/global/terraform.tfvars  (gitignored)
aws_region            = "us-east-1"
environment           = "stage"
s3_bucket_name_suffix = "rosa-trusted-actions"
internal_fqdn         = "rosa-trusted-actions.internal.company.com"
```

```hcl
# $HOME/.config/rosa-ta/secrets.tfvars  (outside the repo)
backplane_client_secret = "..."
ocm_client_secret       = "..."
ocm_token               = "..."
```

```bash
terraform apply \
  -var-file=terraform.tfvars \
  -var-file=$HOME/.config/rosa-ta/secrets.tfvars
```

### Step 2 — create the regional override file

Create this file **once** on your machine. It is gitignored and never
committed. It overrides the `data "terraform_remote_state" "global"` block in
`remote_state.tf` to use the local state file produced by Step 1 instead of
the HCP Terraform remote backend.

```hcl
# terraform/regional/local_override.tf — LOCAL TESTING ONLY. Gitignored.
data "terraform_remote_state" "global" {
  backend = "local"
  config = {
    path = "../global/terraform.tfstate"
  }
}
```

### Step 3 — apply regional

```bash
cd ../regional

terraform init

terraform apply \
  -var="aws_region=us-east-1" \
  -var="environment=stage" \
  -var="s3_bucket_name_suffix=rosa-trusted-actions" \
  -var="vpc_id=vpc-008ef33919b443f10" \
  -var='private_subnet_ids=["subnet-0042826174855e520","subnet-0f9392e3159168d6f"]' \
  -var="container_image=quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:<digest>" \
  -var="internal_fqdn=rosa-trusted-actions.internal.company.com" \
  -var='app_config=actions:
  allowed_namespaces: []
  ocm:
    base_url: https://api.stage.openshift.com
    client_id: <ocm_client_id>
  backplane:
    base_url: https://api.stage.backplane.openshift.com
    client_id: <backplane_client_id>
  roles:
    - id: SREP
      amsResource: BackplaneOsdSrepResource
'
```

Or with var-files:

```hcl
# terraform/regional/terraform.tfvars  (gitignored)
aws_region            = "us-east-1"
environment           = "stage"
s3_bucket_name_suffix = "rosa-trusted-actions"
vpc_id                = "vpc-008ef33919b443f10"
private_subnet_ids    = ["subnet-0042826174855e520", "subnet-0f9392e3159168d6f"]
container_image       = "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:<digest>"
internal_fqdn         = "rosa-trusted-actions.internal.company.com"
# When reproducing the prod regional locally, also set its remote-state source:
# global_workspace_name = "rosa-trusted-actions-prod-global"
app_config            = <<-YAML
  actions:
    allowed_namespaces: []
  ocm:
    base_url: https://api.stage.openshift.com
    client_id: <ocm_client_id>
  backplane:
    base_url: https://api.stage.backplane.openshift.com
    client_id: <backplane_client_id>
  roles:
    - id: SREP
      amsResource: BackplaneOsdSrepResource
YAML
```



```bash
terraform apply -var-file=terraform.tfvars
```

### How the override works

Terraform processes files ending in `_override.tf` after all other files in
the directory and merges their blocks on top. A `data` block with the same
type and name as one in a regular file **completely replaces** it. The source
file `remote_state.tf` is never modified — the override exists only in the
local working copy and is gitignored.

```
remote_state.tf          →  data "terraform_remote_state" "global" { backend = "remote" ... }
local_override.tf        →  data "terraform_remote_state" "global" { backend = "local"  ... }
                                                                      ↑ wins at apply time
```

### Teardown

Destroy regional before global. In addition to the [shared certificate validation record](#private-dns-and-certificate-ownership), global owns IAM roles that regional ECS tasks depend on at runtime.

```bash
cd terraform/regional && terraform destroy -var-file=terraform.tfvars
cd ../global          && terraform destroy \
  -var-file=terraform.tfvars \
  -var-file=$HOME/.config/rosa-ta/secrets.tfvars
```

---

## Verification

```bash
# From terraform/regional/ after apply
cd terraform/regional

# Tasks running
aws ecs list-tasks \
  --cluster rosa-trusted-actions \
  --region us-east-1 \
  --query 'taskArns'

# Health check — must be run from inside the VPC (bastion, SSM session, or ECS exec)
curl $(terraform output -raw internal_fqdn)/health
# {"status":"healthy","version":"..."}

# CloudWatch metrics — the server writes them to stdout in Embedded Metric
# Format (EMF); CloudWatch extracts them from the container log stream. Every
# metric carries an Environment dimension: the workspace's `environment`
# variable (e.g. stage), unless app_config sets metrics.environment. Outside
# Terraform it is ROSA_TA_METRICS_ENVIRONMENT, default "local".
aws cloudwatch list-metrics \
  --namespace ROSA/TrustedActions \
  --region us-east-1
# Dimensions Action, Status, Environment — "Status" is the HTTP response code;
# final execution outcome is polled from /runs/{id}:
#   ActionRequests          (Count, one per POST /{action}/run)
#   ActionRequestDuration   (Seconds; percentiles available)
# Dimension Environment — read from the database every 15s, so values can lag
# by up to one interval. Every task reports the same database-wide value: read
# the values with the Maximum statistic, never Sum. Counts are only emitted after
# a successful refresh, so missing datapoints mean the counts are stale, and the
# SampleCount of ExecutionQueueDepth counts successful refreshes across tasks:
#   ExecutionQueueDepth            (Count)
#   ExecutionsRunning              (Count; includes rows stranded by a killed task)
#   ExecutionCountRefreshFailures  (Count, one per failed refresh)
# Grafana: "ROSA Trusted Actions — operations" (dashboards/rosa-trusted-actions.json)

# Container logs
aws logs filter-log-events \
  --log-group-name "$(terraform output -raw cloudwatch_log_group)" \
  --region us-east-1 \
  --filter-pattern "started"
```

---

### Stage API verification

Run inside the associated stage VPC (for example through an approved bastion, SSM session or ECS Exec session). Get the current endpoint from the regional `internal_fqdn` output rather than hardcoding a hostname or VPC ID. Unlike mock auth, a real action requires a live OCM JWT, an entitled caller and, for a run, an approved target and a nonblank audit reference (such as an incident URL or ticket key). Prefer the [CLI quickstart](../README.md#quick-start) for a read-only action. For HTTP clients, discover parameters from the action catalog, then use the [OpenAPI contract](../openapi/openapi.yaml) and [generated API reference](../../../openwiki/integrations/trusted-actions-api.md) for the accepted run, polling and terminal output workflow. A successful submission is not proof the action completed; verify the final status and fetch the output separately.

For a read-only pod list, send `resource=pods`, `namespace=openshift-monitoring`, and `version=v1`. The CLI supplies `v1` for core resources for `get`, `patch`, and `delete`; raw HTTP clients must send the version explicitly. A named API group needs its actual version. OCM can resolve the target by internal ID, external ID, or display name; prefer the internal ID to identify the intended cluster unambiguously.

1. Reuse the global workspace for the same AWS account/environment. Use
   `rosa-trusted-actions-global` for stage and
   `rosa-trusted-actions-prod-global` for production. Never let a regional
   workspace read another environment's global state.

2. Add a regional workspace in
   `hcp-terraform/rosa-trusted-actions/stage.tf` or `prod.tf` (matching the
   target environment), following the existing regional block. Set its
   working directory to
   `components/trusted-actions/terraform/regional`, the correct account,
   region, VPC/subnets, private FQDN, and complete `app_config`. Pin
   `container_image` to an approved PostgreSQL-capable application image.

3. Grant the new regional workspace access to the matching global state by
   adding its exact workspace name to the global workspace's
   `remote_state_consumer_workspaces`; set the regional `source_workspaces`
   to that same global workspace.

4. For PostgreSQL, set `enable_aurora = true`, a region-supported pinned
   `db_engine_version`, `db_instance_class`, and an ECR digest in
   `db_bootstrap_lambda_image` using `@sha256:<digest>` syntax. Set
   `hcp_apply_role_arn` to the HCP dynamic-credential role for that workspace.
   Set the bootstrap gate to `true` for its first apply and disable it only in
   a later PR after the invocation succeeds. For production, also enable
   deletion protection and require a final snapshot.

5. Lambda ECR images must be present in the **same account and region** as
   the function. For a non-source region, set
   `lambda_ecr_destination_source_region = "us-east-1"` and ensure the
   account's replication rule includes that destination before releasing the
   image. The regional root creates or adopts the destination repository;
   replication is asynchronous and does not backfill, so repeat the release
   if it ran before the destination was ready. Pin the image from the target
   Pull-request images expire after five days; do not use an `on-pr-*` image.
   Coordinate release and apply within five days of image availability; if
   that window passes, pin a fresh approved ECR image.

6. Review deletion approvals for the target workspace state, check that they
   are unexpired, and inspect the regional plan for the EC2/EBS-to-Fargate/
   Aurora replacement and data-retention impact. Terraform does not migrate
   SQLite records into Aurora. Confirm HCP apply settings with deployment
   owners; production workspaces should retain the manual apply gate until
   their plan and image are approved.

For local testing of the new region, follow the [Local Testing](#local-testing)
steps with that region's `aws_region`, `vpc_id`, and subnet variables. The
same `local_override.tf` works unchanged because it points to the shared
global state file.

A deployment can also be confined to the clusters of particular regions,
through `actions.allowed_cluster_regions` in `app_config` (or
`ROSA_TA_ALLOWED_CLUSTER_REGIONS`). The target cluster's own OCM region is
judged against that list before authorization, for both Kubernetes and AWS
actions. It is a list rather than a single region so one deployment can serve
a group of them:

```yaml
actions:
  allowed_cluster_regions: [us-east-1, us-east-2]
```

**Every deployment leaves it unset**, including the regional roots and the HCP
workspace definitions, so actions reach clusters in every region — the way
they behaved before the setting existed. Confining a deployment is a decision
to take deliberately, not a default to inherit: the boundary applies to
Kubernetes actions as well, and those have never been region-bounded, so
turning it on denies cross-region `get`, `describe-nodes` and the rest along
with the AWS reads.

This replaced `actions.aws_allowed_regions` / `ROSA_TA_AWS_ALLOWED_REGIONS`,
which asked the same question of the same value — an AWS action's region is
always its target cluster's own — but only for AWS actions, and refused to
start when unset. A deployment that still sets the old key will start and
ignore it. Note the net effect for AWS: the old key pinned each region's
deployment to its own region, and leaving the new one unset lifts that, so a
deployment that wants the old AWS behaviour has to say
`allowed_cluster_regions: [<its region>]` and accept that Kubernetes actions
are confined too. `actions.aws_allowed_operations` is unchanged and still the
gate on AWS writes.
