# Grounding 08 — Trusted Actions infrastructure inventory and the monorepo boundary

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = the working tree.
- **Date:** 2026-12-13.
- **Sources read (in full unless noted):**
  - `components/trusted-actions/terraform/global/` (all 8 files) and `components/trusted-actions/terraform/regional/` (all 21 `.tf`/`.tfvars` files, `templates/userdata.sh.tpl`, `tests/*.tftest.hcl`).
  - `hcp-terraform/rosa-trusted-actions/{main.tf,variables.tf,terraform.auto.tfvars,OWNERS}`; `hcp-terraform/aws-creds/rosa-boundary-{stage,prod}/main.tf` and the stage `terraform.auto.tfvars`; the `rta_server_url` parts of `hcp-terraform/rosa-boundary/main.tf`.
  - `.tekton/rosa-trusted-actions-*.yaml` and `.tekton/rosa-boundary-*.yaml` (metadata, params, service account; the inlined pipeline spec was not traced), `.tekton/OWNERS`, `OWNERS`, `components/trusted-actions/OWNERS`.
  - Root `Containerfile` (rta stages), `.containerignore`, `renovate.json`, `.pre-commit-config.yaml` (TA hooks), `.github/workflows/konflux-nudge-gate.yml` (header and trigger).
  - TA Go source, only to name consumers of declarations: `cmd/db-bootstrap-orchestrator/{main.go,lock.go,Containerfile}`, `cmd/server/main.go` (store and audit wiring), `internal/config/config.go` (env reads), `internal/store/{store.go,bootstrap.go,postgres_iam.go}`, `internal/audit/mock.go`, `go.mod`, `Containerfile`.
  - Boundary-side junctions: `deploy/account/ecr-lambda.tf`, `deploy/regional/{ecs.tf,variables.tf}` (`rta_server_url`), `tests/unit/test_rta_server_workspace.py`.
  - Docs used as hints and checked for drift: `docs/architecture/domain-taxonomy.md`, `docs/trusted-actions-monorepo-migration.md`, `components/trusted-actions/docs/deployment.md`, `openwiki/architecture/monorepo-and-trusted-actions.md`, `openwiki/infrastructure/trusted-actions-deployment.md`, `openwiki/infrastructure/hcp-terraform-workspaces.md`.
- **Not done:** no `terraform`, AWS, HCP or Konflux command was run. Nothing here asserts live state.

Name shorthand used below: `APP` = `var.app_name` (default `rosa-trusted-actions` in both roots: `components/trusted-actions/terraform/global/variables.tf:L19-L23`, `components/trusted-actions/terraform/regional/variables.tf:L50-L54`); `ENV` = `var.environment`; `REGION` = `var.aws_region`; `ACCT` = caller account ID; `AUR` = `var.enable_aurora` (default `false`, `components/trusted-actions/terraform/regional/variables.tf:L251-L255`).

---

## 1. Scope

**In scope:** every resource and data source declared in the two TA Terraform roots; every variable and committed tfvars value; the HCP workspace definitions for TA and the AWS dynamic-credential role groups that name TA workspaces; the four TA Tekton PipelineRuns and their relation to the two Boundary PipelineRuns; OWNERS files; the build-time and deploy-time junctions between Boundary and TA (the `rta` binary in the Boundary image, `RTA_SERVER`, shared VPC by ID, the ECR replication singleton); what is and is not shared between the components.

**Out of scope (owned elsewhere):**
- TA runtime behaviour (authentication, authorization, execution, store semantics, the request-level audit trail): domain 06. This file names the runtime actor that uses each declaration and stops there.
- Boundary Terraform roots (`deploy/account`, `deploy/network`, `deploy/regional`) and Boundary HCP workspaces: the Boundary infrastructure inventory domain. Only the points where they touch TA are recorded here.
- What an operator does with `rta` inside a Boundary shell: domain 06 and the Boundary runtime domain.

---

## 2. Vocabulary

Aligned with `docs/architecture/domain-taxonomy.md` (catalog → action → run; product → deployment; *global* = once per AWS account). Terms the taxonomy defines are marked (T).

| Term | Meaning in source | Synonyms / legacy names | Defining cite |
|---|---|---|---|
| **global root** (T) | Terraform root applied once per AWS account: IAM roles, the app secret, the ACM validation anchor, the Lambda ECR source repository. The provider still takes a region. | "account-wide"; "global workspace" | `components/trusted-actions/terraform/global/versions.tf:L12-L17`, `docs/architecture/domain-taxonomy.md:L87` |
| **regional root** | Terraform root applied once per region: network (optional), ALB, ECS, data store, bucket, log pipeline, private zone, regional certificate, bootstrap Lambda. | "regional workspace"; "stage" in the workspace name `rosa-trusted-actions-stage` | `components/trusted-actions/terraform/regional/variables.tf:L14-L18` |
| **workspace** (T) | An HCP Terraform workspace: one state for one root in one account/region. Not an investigation workspace. | "L3 workspace" (openwiki) | `hcp-terraform/rosa-trusted-actions/main.tf:L34-L46` |
| **meta-workspace** | The Terraform root `hcp-terraform/rosa-trusted-actions/` that declares the five TA workspaces through the `workspaces/tfe` module. | "meta root", "L2" | `hcp-terraform/rosa-trusted-actions/main.tf:L15-L22` |
| **stage / prod** (T: staging / production) | Values of `environment` and the two AWS accounts the workspaces name. | — | `hcp-terraform/rosa-trusted-actions/main.tf:L59-L61`, `hcp-terraform/rosa-trusted-actions/main.tf:L671-L673` |
| **SQLite/EC2 path** | Deployment shape when `enable_aurora = false`: one EC2 ECS host, bridge networking, an EBS volume mounted for a SQLite file. | "SQLite mode" | `components/trusted-actions/terraform/regional/variables.tf:L249-L255` |
| **Aurora/Fargate path** | Deployment shape when `enable_aurora = true`: Fargate `awsvpc` tasks, Aurora PostgreSQL with IAM database authentication. | "Aurora mode", "iam-db-auth cutover" | `components/trusted-actions/terraform/regional/ecs.tf:L92-L97` |
| **app secret** | The Secrets Manager secret `APP/ta` holding three keys. Distinct from the **master secret**. | "application secret" | `components/trusted-actions/terraform/global/secrets.tf:L1-L14` |
| **master secret** | The RDS-managed Secrets Manager secret for the Aurora master user. Never authored by Terraform. | "RDS-managed master secret" | `components/trusted-actions/terraform/regional/rds.tf:L31-L33`, `components/trusted-actions/terraform/regional/rds.tf:L72-L74` |
| **task role** — two meanings | (a) global `APP-task`, used on the SQLite/EC2 path; (b) regional `APP-task-REGION`, used on the Aurora/Fargate path. | — | `components/trusted-actions/terraform/global/iam.tf:L122-L125`, `components/trusted-actions/terraform/regional/iam.tf:L20-L24` |
| **role** — four meanings | IAM role; PostgreSQL role `trusted_actions_app`; TA catalog role in `app_config.roles` (T: "a TA catalog role is not an AWS IAM role"); HCP dynamic-credential plan/apply role. | — | `components/trusted-actions/terraform/regional/rds.tf:L76-L81`, `components/trusted-actions/terraform/regional/variables.tf:L151-L157`, `docs/architecture/domain-taxonomy.md:L78` |
| **cluster** — three meanings | ECS cluster `APP`; Aurora cluster `APP`; the target ROSA cluster (T). The bootstrap lock key `cluster_name` carries the **ECS** cluster name. | — | `components/trusted-actions/terraform/regional/ecs.tf:L1-L2`, `components/trusted-actions/terraform/regional/rds.tf:L23-L25`, `components/trusted-actions/terraform/regional/bootstrap.tf:L178-L179` |
| **bootstrap** — two meanings in scope | (a) database bootstrap: the Lambda that creates `trusted_actions_app`; (b) the `rosa-trusted-actions-server bootstrap` subcommand that does the same from a DSN. (HCP "tenant bootstrap" is a third, external meaning.) | "db-bootstrap-orchestrator" | `components/trusted-actions/terraform/regional/bootstrap.tf:L1-L7`, `components/trusted-actions/cmd/server/bootstrap.go:L22-L23` |
| **bootstrap gate** | `db_bootstrap_enabled`: when true an `aws_lambda_invocation` exists and the service count is `db_bootstrap_desired_count`. | "the gate" | `components/trusted-actions/terraform/regional/variables.tf:L348-L352` |
| **audit logs** — two meanings | (a) here: log lines with `msg = "audit record"` forwarded from the container log group to S3 by Firehose; (b) domain 06: persisted audit entries in the store (T: "audit entry"). | "audit record" | `components/trusted-actions/terraform/regional/audit_logs.tf:L1-L2`, `components/trusted-actions/cmd/server/main.go:L243-L252` |
| **validation anchor** | A global ACM certificate that exists only so ACM emits the DNS validation CNAME; never attached to a load balancer. | — | `components/trusted-actions/terraform/global/dns.tf:L50-L53` |
| **Lambda** | In TA scope, only the `db-bootstrap-orchestrator` function. Unrelated to Boundary's `lambda/` applications. | "rosa-trusted-actions-lambda" (image/component name) | `components/trusted-actions/terraform/regional/bootstrap.tf:L116-L119` |
| **rta** | The TA client CLI, compiled from `components/trusted-actions/cmd/rta` and shipped inside the Boundary image. | — | `Containerfile:L445-L446` |
| **catalog / action / run** (T) | Defined by the taxonomy; no Terraform, HCP or Tekton declaration in scope refers to them except the `actions:` allowlists and `roles:` list inside `app_config`. | run = execution | `docs/architecture/domain-taxonomy.md:L64-L74`, `components/trusted-actions/terraform/regional/variables.tf:L147-L162` |

---

## 3. Actors and principals

| Actor | Identity / credential | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| TA server task, SQLite/EC2 path | IAM role `APP-task` (global) | ECS assumes it for the task (`ecs-tasks.amazonaws.com` trust) | per task | `components/trusted-actions/terraform/global/iam.tf:L79-L87`, `components/trusted-actions/terraform/global/iam.tf:L122-L125`, `components/trusted-actions/terraform/regional/ecs.tf:L92` |
| TA server task, Aurora/Fargate path | IAM role `APP-task-REGION` (regional) | same trust | per task | `components/trusted-actions/terraform/regional/iam.tf:L10-L24`, `components/trusted-actions/terraform/regional/ecs.tf:L92` |
| `config-init` sidecar | Same task role as the server (it is a container in the same task definition); image `public.ecr.aws/aws-cli/aws-cli:latest` | task role | until `s3 cp` exits | `components/trusted-actions/terraform/regional/ecs.tf:L111-L117` |
| ECS agent (image pull, log driver, secret injection) | IAM role `APP-task-execution`: `AmazonECSTaskExecutionRolePolicy` + `APP-read-secrets` (`secretsmanager:GetSecretValue` on the app secret only) | `ecs-tasks.amazonaws.com` trust | per task launch | `components/trusted-actions/terraform/global/iam.tf:L89-L114` |
| EC2 ECS host (SQLite/EC2 path only) | Instance profile `APP-ecs-instance` → role `APP-ecs-instance` with `AmazonEC2ContainerServiceforEC2Role` and `AmazonSSMManagedInstanceCore` | `ec2.amazonaws.com` trust | instance lifetime | `components/trusted-actions/terraform/global/iam.tf:L47-L75`, `components/trusted-actions/terraform/regional/ec2.tf:L20` |
| ALB | No IAM identity; security group `APP-alb` | — | — | `components/trusted-actions/terraform/regional/alb.tf:L1-L5` |
| CloudWatch Logs (subscription filter) | IAM role `APP-cwl-to-firehose`: `firehose:PutRecord`, `firehose:PutRecordBatch` on `deliverystream/APP-audit-logs` in any region | `logs.amazonaws.com` trust, conditions `aws:SourceAccount` = ACCT and `aws:SourceArn` like `arn:aws:logs:*:ACCT:*` | service-assumed | `components/trusted-actions/terraform/global/iam.tf:L165-L207` |
| Firehose | IAM role `APP-firehose-audit-logs` | `firehose.amazonaws.com` trust, condition `sts:ExternalId` = ACCT | service-assumed | `components/trusted-actions/terraform/global/iam.tf:L211-L229` |
| db-bootstrap-orchestrator Lambda (Aurora path only) | IAM role `APP-db-bootstrap-orchestrator-REGION` | `lambda.amazonaws.com` trust | per invocation | `components/trusted-actions/terraform/regional/bootstrap.tf:L33-L48` |
| HCP Terraform run (plan / apply) | Per-account dynamic-credential roles for role group `rosa-trusted-actions`: plan = `ReadOnlyAccess` + `rosa-trusted-actions-plan-read-secret`; apply = module default (comment: `AdministratorAccess`) | module `aws-dynamic-creds/tfe` v0.0.15 (external); attached to workspaces through `variable_set_names` | per run (module-defined) | `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L48-L67`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L75-L87`, `hcp-terraform/rosa-trusted-actions/main.tf:L46` |
| RDS (master password owner) | RDS service manages and rotates the master secret | `manage_master_user_password = true` | secret lives with the cluster | `components/trusted-actions/terraform/regional/rds.tf:L8-L11`, `components/trusted-actions/terraform/regional/rds.tf:L33` |
| Aurora application user | PostgreSQL role `trusted_actions_app`, authenticated by an RDS IAM token | token built by the server with the task role (`auth.BuildAuthToken`) | per connection (token validity is an AWS property; the comment says 15 minutes) | `components/trusted-actions/internal/store/postgres_iam.go:L48`, `components/trusted-actions/terraform/regional/rds.tf:L3-L6` |
| Konflux build (TA server image) | Service account `build-pipeline-rosa-trusted-actions`, namespace `rosa-tenant` | Konflux Component (external) | per PipelineRun | `.tekton/rosa-trusted-actions-push.yaml:L19`, `.tekton/rosa-trusted-actions-push.yaml:L585` |
| Konflux build (TA Lambda image) | Service account `build-pipeline-rosa-trusted-actions-lambda` | Konflux Component (external) | per PipelineRun | `.tekton/rosa-trusted-actions-lambda-push.yaml:L10-L13`, `.tekton/rosa-trusted-actions-lambda-push.yaml:L599` |
| Konflux build (Boundary image, which compiles `rta`) | Service account `build-pipeline-rosa-boundary` | Konflux Component (external) | per PipelineRun | `.tekton/rosa-boundary-push.yaml:L607` |
| API callers | Reach the service only through the internal ALB from inside the VPC CIDR. Their identity is domain 06. | — | — | `components/trusted-actions/terraform/regional/security_groups.tf:L1-L19`, `components/trusted-actions/terraform/regional/alb.tf:L3` |

---

## 4. Entities and identifiers

### 4.1 Global root — `components/trusted-actions/terraform/global/`

Provider `aws` with `region = var.aws_region`, `default_tags`, `ignore_tags`; no `allowed_account_ids` (`components/trusted-actions/terraform/global/versions.tf:L16-L28`). All resources below are unconditional unless a condition is given.

| Address | AWS kind | Name pattern | `count` / `for_each` | Runtime actor / consumer | Cite |
|---|---|---|---|---|---|
| `data.aws_caller_identity.current` | data | — | — | builds ARNs and conditions | `components/trusted-actions/terraform/global/iam.tf:L23` |
| `aws_secretsmanager_secret.app` | Secrets Manager secret | `APP/ta`; `recovery_window_in_days = 0` | — | ECS agent injects three keys into the server container | `components/trusted-actions/terraform/global/secrets.tf:L1-L5` |
| `aws_secretsmanager_secret_version.app` | secret version | JSON keys `ocm_client_secret`, `ocm_token`, `backplane_client_secret` from the three sensitive variables | — | as above; value also lands in this root's Terraform state | `components/trusted-actions/terraform/global/secrets.tf:L7-L14` |
| `aws_route53_zone.main` | public hosted zone | `var.public_zone` | `count = var.public_zone != "" ? 1 : 0` (default `""`) | ACM DNS validation only | `components/trusted-actions/terraform/global/dns.tf:L16-L19` |
| `aws_acm_certificate.validation_anchor` | ACM certificate | domain `var.internal_fqdn`; CT logging `DISABLED`; tag `Purpose=validation-anchor` | `count = var.internal_fqdn != "" && local.has_public_zone ? 1 : 0` | none (never attached) | `components/trusted-actions/terraform/global/dns.tf:L53-L64` |
| `aws_route53_record.cert_validation` | Route 53 record (CNAME from ACM), TTL 60 | ACM-derived | `for_each` over the anchor's `domain_validation_options`, same condition | ACM, for the anchor and every regional certificate | `components/trusted-actions/terraform/global/dns.tf:L34-L48` |
| `aws_ecr_repository.lambda_source` | ECR repository | `APP/rosa-trusted-actions-lambda`; `IMMUTABLE` tags; `force_delete = false`; AES256; scan on push | — | Lambda service pulls the bootstrap image; a Konflux release pushes (external) | `components/trusted-actions/terraform/global/ecr-lambda.tf:L35-L52` |
| `aws_ecr_lifecycle_policy.lambda_source` | ECR lifecycle policy | expire tagged images beyond the newest 25 | — | ECR | `components/trusted-actions/terraform/global/ecr-lambda.tf:L55-L70` |
| `data.aws_iam_policy_document.ec2_assume` | data | — | — | trust for the instance role | `components/trusted-actions/terraform/global/iam.tf:L47-L55` |
| `aws_iam_role.ecs_instance` | IAM role | `APP-ecs-instance` | — | EC2 ECS host (SQLite/EC2 path) | `components/trusted-actions/terraform/global/iam.tf:L57-L60` |
| `aws_iam_role_policy_attachment.ecs_instance_core` | attachment | `AmazonEC2ContainerServiceforEC2Role` | — | ECS agent on the host | `components/trusted-actions/terraform/global/iam.tf:L62-L65` |
| `aws_iam_role_policy_attachment.ecs_instance_ssm` | attachment | `AmazonSSMManagedInstanceCore` | — | SSM agent on the host | `components/trusted-actions/terraform/global/iam.tf:L67-L70` |
| `aws_iam_instance_profile.ecs_instance` | instance profile | `APP-ecs-instance` | — | EC2 ECS host | `components/trusted-actions/terraform/global/iam.tf:L72-L75` |
| `data.aws_iam_policy_document.ecs_assume` | data | — | — | trust for both task roles in this root | `components/trusted-actions/terraform/global/iam.tf:L79-L87` |
| `aws_iam_role.task_execution` | IAM role | `APP-task-execution` | — | ECS agent, both paths | `components/trusted-actions/terraform/global/iam.tf:L89-L92` |
| `aws_iam_role_policy_attachment.task_execution_core` | attachment | `AmazonECSTaskExecutionRolePolicy` | — | ECS agent | `components/trusted-actions/terraform/global/iam.tf:L94-L97` |
| `aws_iam_policy.read_secrets` + `aws_iam_role_policy_attachment.task_execution_secrets` | managed policy + attachment | `APP-read-secrets`: `secretsmanager:GetSecretValue` on the app secret ARN | — | ECS agent | `components/trusted-actions/terraform/global/iam.tf:L99-L114` |
| `aws_iam_role.task` | IAM role | `APP-task` | — | TA server task and `config-init`, SQLite/EC2 path only | `components/trusted-actions/terraform/global/iam.tf:L116-L125` |
| `aws_iam_policy.task_app` + `aws_iam_role_policy_attachment.task_app` | managed policy + attachment | `APP-task-app`: `s3:GetObject`,`s3:ListBucket` on `arn:aws:s3:::ACCT-ENV-SUFFIX-*` and `/*`; `s3:PutObject` on `.../trusted-actions/*`; `cloudwatch:PutMetricData` on `*`; S3 statements conditioned on `aws:ResourceAccount` | — | see 8 (A-TI-9) for which grants have a consumer | `components/trusted-actions/terraform/global/iam.tf:L127-L156` |
| `data.aws_iam_policy_document.cwl_assume`, `aws_iam_role.cwl_to_firehose`, `aws_iam_policy.cwl_to_firehose`, attachment | role + managed policy | `APP-cwl-to-firehose` | — | CloudWatch Logs subscription filter | `components/trusted-actions/terraform/global/iam.tf:L165-L207` |
| `data.aws_iam_policy_document.firehose_assume`, `aws_iam_role.firehose_audit_logs`, `aws_iam_policy.firehose_audit_logs`, attachment | role + managed policy | `APP-firehose-audit-logs`: `s3:PutObject`,`s3:PutObjectRetention`,`s3:AbortMultipartUpload` on `.../audit-logs/*` and `.../audit-logs-errors/*`; bucket-level `s3:GetBucketLocation`,`s3:ListBucket`,`s3:ListBucketMultipartUploads`,`s3:GetBucketObjectLockConfiguration`; `logs:PutLogEvents` on `/aws/kinesisfirehose/APP-audit-logs` in any region | — | Firehose | `components/trusted-actions/terraform/global/iam.tf:L211-L270` |

Locals: `s3_bucket_arn_pattern = arn:aws:s3:::ACCT-ENV-SUFFIX-*` (`components/trusted-actions/terraform/global/iam.tf:L39`); the comment records that the wildcard is not path-aware (`components/trusted-actions/terraform/global/iam.tf:L29-L38`). `public_zone_id` = the created zone or `var.public_zone_id`; `has_public_zone` = either variable non-empty (`components/trusted-actions/terraform/global/dns.tf:L21-L32`).

Outputs (read by regional roots through remote state): `secretsmanager_secret_arn`, `iam_role_task_arn`, `iam_role_task_execution_arn`, `iam_instance_profile_name`, `iam_role_cwl_to_firehose_arn`, `iam_role_firehose_audit_logs_arn`, `internal_fqdn`, `public_zone_name_servers`, `public_zone_id` (`components/trusted-actions/terraform/global/outputs.tf:L1-L43`).

### 4.2 Regional root — `components/trusted-actions/terraform/regional/`

Providers `aws` (~> 6.0) and `random` (~> 3.6, declared; no `random_*` resource exists in the root) (`components/trusted-actions/terraform/regional/versions.tf:L4-L13`).

**remote_state.tf / audit_logs.tf data**

| Address | Kind | Detail | Condition | Consumer | Cite |
|---|---|---|---|---|---|
| `data.terraform_remote_state.global` | remote state | backend `remote`, organization `hp-platform-engineering`, workspace `var.global_workspace_name`; aliased `local.global` | — | every reference to global IAM/secret/zone outputs | `components/trusted-actions/terraform/regional/remote_state.tf:L12-L25` |
| `data.aws_caller_identity.current` | data | — | — | bucket name, `rds-db` ARN | `components/trusted-actions/terraform/regional/audit_logs.tf:L4` |

**vpc.tf** — `local.create_vpc = var.vpc_id == ""` (`components/trusted-actions/terraform/regional/vpc.tf:L3`). Every `aws_*` resource in this file has `count = local.create_vpc ? 1 : 0`.

| Address | Kind | Name / shape | Consumer | Cite |
|---|---|---|---|---|
| `data.aws_availability_zones.available` | data | `state = "available"` | subnet AZs | `components/trusted-actions/terraform/regional/vpc.tf:L25-L27` |
| `data.aws_vpc.current` | data | `id = local.vpc_id`; postcondition requires `enable_dns_support` and `enable_dns_hostnames` | ALB SG CIDR; guards PHZ resolution | `components/trusted-actions/terraform/regional/vpc.tf:L33-L42` |
| `aws_vpc.main` | VPC | `10.0.0.0/16`, tag `APP-vpc` | all | `components/trusted-actions/terraform/regional/vpc.tf:L44-L50` |
| `aws_internet_gateway.main` | IGW | `APP-igw` | public route | `components/trusted-actions/terraform/regional/vpc.tf:L52-L56` |
| `aws_subnet.public_a`, `.public_b` | subnets | `10.0.0.0/24`, `10.0.1.0/24`, public IP on launch | NAT gateway (the ALB uses the private subnets, see alb.tf) | `components/trusted-actions/terraform/regional/vpc.tf:L59-L75` |
| `aws_subnet.private_a`, `.private_b` | subnets | `10.0.10.0/24`, `10.0.11.0/24` | ALB, tasks, Aurora, Lambda ENIs, EC2 host | `components/trusted-actions/terraform/regional/vpc.tf:L78-L93` |
| `aws_eip.nat`, `aws_nat_gateway.main` | EIP + NAT | `APP-nat-eip`, `APP-nat` in `public_a` | outbound from private subnets | `components/trusted-actions/terraform/regional/vpc.tf:L95-L107` |
| `aws_route_table.public`, `.private` and four `aws_route_table_association` | routing | default routes to IGW / NAT | — | `components/trusted-actions/terraform/regional/vpc.tf:L109-L151` |

When `vpc_id` is supplied, `private_subnet_ids[0]` and `[1]` are used; with a single supplied subnet `private_subnet_b` falls back to subnet `[0]` (`components/trusted-actions/terraform/regional/vpc.tf:L8-L22`), although the variable validation requires zero or at least two (`components/trusted-actions/terraform/regional/variables.tf:L42-L45`).

**security_groups.tf**

| Address | Kind | Rules | Condition | Attached to | Cite |
|---|---|---|---|---|---|
| `aws_security_group.alb` | SG `APP-alb` | ingress TCP 80 and 443 from the VPC CIDR; no inline egress | always | ALB | `components/trusted-actions/terraform/regional/security_groups.tf:L1-L19` |
| `aws_security_group.ec2` | SG `APP-ec2` | egress all | `count = AUR ? 0 : 1` | EC2 ECS host | `components/trusted-actions/terraform/regional/security_groups.tf:L21-L35` |
| `aws_vpc_security_group_egress_rule.alb_to_ec2` | rule | ALB → `ec2` SG, TCP 8080 | `AUR ? 0 : 1` | — | `components/trusted-actions/terraform/regional/security_groups.tf:L37-L44` |
| `aws_vpc_security_group_ingress_rule.ec2_from_alb` | rule | `ec2` SG ← ALB, TCP 8080 | `AUR ? 0 : 1` | — | `components/trusted-actions/terraform/regional/security_groups.tf:L46-L53` |
| `aws_security_group_rule.alb_egress_tasks` | rule | ALB → `ecs_task` SG, TCP 8080 | always | — | `components/trusted-actions/terraform/regional/security_groups.tf:L61-L68` |
| `aws_security_group.ecs_task` | SG `APP-ecs-task` | ingress TCP 8080 from the ALB SG; egress all | **always** | Fargate service and bootstrap Lambda ENIs, both only when `AUR` is true; nothing references it when `AUR` is false | `components/trusted-actions/terraform/regional/security_groups.tf:L71-L90`, `components/trusted-actions/terraform/regional/ecs.tf:L210-L217`, `components/trusted-actions/terraform/regional/bootstrap.tf:L142-L145` |
| `aws_security_group.aurora` | SG `APP-aurora` | ingress TCP 5432 from the `ecs_task` SG; no egress | `count = AUR ? 1 : 0` | Aurora cluster | `components/trusted-actions/terraform/regional/security_groups.tf:L92-L106`, `components/trusted-actions/terraform/regional/rds.tf:L38` |

**alb.tf / acm.tf / route53-private.tf**

| Address | Kind | Name / shape | Condition | Actor | Cite |
|---|---|---|---|---|---|
| `aws_lb.main` | ALB | name `APP`; `internal = true`; subnets = the two private subnets; `drop_invalid_header_fields = true` | always | callers inside the VPC | `components/trusted-actions/terraform/regional/alb.tf:L1-L12` |
| `aws_lb_target_group.app` | target group | name `APP-<first 6 hex of sha256("ip" or "instance")>`; port 8080 HTTP; `target_type = AUR ? "ip" : "instance"`; health check `GET /health`, matcher 200, interval 30 s, timeout 5 s, healthy 2, unhealthy 3; `create_before_destroy` | always | ALB → server container | `components/trusted-actions/terraform/regional/alb.tf:L14-L44` |
| `aws_lb_listener.http` | listener :80 | redirect to 443 (`HTTP_301`) when `local.https_enabled`, else forward to the target group | always | ALB | `components/trusted-actions/terraform/regional/alb.tf:L46-L72` |
| `aws_lb_listener.https` | listener :443 | policy `ELBSecurityPolicy-TLS13-1-2-2021-06`, certificate `local.certificate_arn` | `count = local.https_enabled ? 1 : 0` | ALB | `components/trusted-actions/terraform/regional/alb.tf:L74-L86` |
| `aws_acm_certificate.app` | ACM certificate | domain `var.internal_fqdn`; CT logging disabled; precondition `var.internal_fqdn == local.global.internal_fqdn` | `count = var.internal_fqdn != "" && local.global.public_zone_id != "" ? 1 : 0` | HTTPS listener | `components/trusted-actions/terraform/regional/acm.tf:L9-L27` |
| `aws_acm_certificate_validation.app` | validation waiter | waits on the CNAME owned by the global root | same | — | `components/trusted-actions/terraform/regional/acm.tf:L29-L39` |
| `aws_route53_zone.private` | private hosted zone | zone name = `var.internal_fqdn`, associated with `local.vpc_id` in `var.aws_region` | `count = var.internal_fqdn != "" ? 1 : 0` | VPC resolver | `components/trusted-actions/terraform/regional/route53-private.tf:L15-L32` |
| `aws_route53_record.private_app` | alias A at the zone apex → the ALB, `evaluate_target_health = true` | same | VPC-internal clients | `components/trusted-actions/terraform/regional/route53-private.tf:L36-L47` |

`local.https_enabled = (internal_fqdn != "" && global.public_zone_id != "") || alb_certificate_arn != ""`; `local.certificate_arn` is the validated regional certificate in the first case, else `var.alb_certificate_arn` (`components/trusted-actions/terraform/regional/acm.tf:L41-L52`).

**ec2.tf / ebs.tf / templates/userdata.sh.tpl** — SQLite/EC2 path only.

| Address | Kind | Shape | Condition | Actor | Cite |
|---|---|---|---|---|---|
| `data.aws_ssm_parameter.ecs_ami` | data | `/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id` | `AUR ? 0 : 1` | AMI for the host | `components/trusted-actions/terraform/regional/ec2.tf:L1-L4` |
| `data.aws_subnet.private_a` | data | AZ of the supplied subnet `[0]` | `AUR ? 0 : (create_vpc ? 0 : 1)` | EBS AZ | `components/trusted-actions/terraform/regional/ec2.tf:L9-L12` |
| `aws_instance.ecs_host` | EC2 instance | `var.instance_type` (default `t3.micro`), private subnet A, SG `ec2`, instance profile from global, IMDSv2 required, 30 GiB gp3 encrypted root, tag `APP-ecs-host`; `ignore_changes = [ami, user_data]` | `AUR ? 0 : 1` | ECS agent, the task | `components/trusted-actions/terraform/regional/ec2.tf:L14-L42` |
| `aws_ebs_volume.sqlite` | EBS volume | 20 GiB gp3 encrypted, tag `APP-sqlite`, AZ of private subnet A | `AUR ? 0 : 1` | SQLite file store | `components/trusted-actions/terraform/regional/ebs.tf:L1-L9` |
| `aws_volume_attachment.sqlite` | attachment | device `/dev/sdf`, `force_detach = false` | `AUR ? 0 : 1` | host | `components/trusted-actions/terraform/regional/ec2.tf:L44-L50` |
| user data template | shell | writes `ECS_CLUSTER` and `ECS_ENABLE_CONTAINER_METADATA=true` to `/etc/ecs/ecs.config`; waits up to 20 × 3 s for `/dev/nvme1n1`, `/dev/sdf` or `/dev/xvdf`; `mkfs.ext4 -L ecs-data` only when `blkid` finds no filesystem; mounts at `/mnt/ecs-data`; adds an fstab line; `chmod 777 /mnt/ecs-data` | rendered only with the instance | host boot | `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L8-L11`, `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L20-L39`, `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L44-L59` |

**ecs.tf**

| Address | Kind | Shape | Condition | Actor | Cite |
|---|---|---|---|---|---|
| `aws_ecs_cluster.main` | ECS cluster | name `APP`, `containerInsights = enabled` | always | ECS | `components/trusted-actions/terraform/regional/ecs.tf:L1-L8` |
| `aws_s3_object.config` | S3 object | key `config/REGION/config.yaml`, body `local.app_config_effective`, `application/yaml` | always | `config-init` container | `components/trusted-actions/terraform/regional/ecs.tf:L81-L88` |
| `aws_ecs_task_definition.app` | task definition | family `APP`; `task_role_arn = AUR ? regional task role : global task role`; execution role from global; `network_mode = AUR ? "awsvpc" : "bridge"`; `requires_compatibilities = AUR ? ["FARGATE"] : null`; task cpu/memory only when `AUR`; volume `sqlite-data` (host path `/mnt/ecs-data`) only when not `AUR`; volume `config-data`; `create_before_destroy` | always | ECS agent | `components/trusted-actions/terraform/regional/ecs.tf:L90-L109`, `components/trusted-actions/terraform/regional/ecs.tf:L191-L193` |
| container `config-init` | container | `public.ecr.aws/aws-cli/aws-cli:latest`, non-essential, runs `s3 cp s3://<bucket>/config/REGION/config.yaml /config/config.yaml`, log stream prefix `ecs-config-init`, non-blocking log mode | — | task role | `components/trusted-actions/terraform/regional/ecs.tf:L112-L134` |
| container `APP` | container | image `var.container_image`; command `--config-file /config/config.yaml`; depends on `config-init` `SUCCESS`; port 8080; mounts `/config` read-only and, when not `AUR`, `/data`; env and secrets from locals; `awslogs` stream prefix `ecs`, `mode = blocking`; cpu 512, memory 512 | — | TA server | `components/trusted-actions/terraform/regional/ecs.tf:L135-L176` |
| `aws_ecs_service.app` | ECS service | name `APP`; `desired_count = AUR ? (db_bootstrap_enabled ? db_bootstrap_desired_count : service_desired_count) : 1`; `launch_type = AUR ? "FARGATE" : "EC2"`; `force_new_deployment = true`; `network_configuration` (private subnets, `ecs_task` SG, no public IP) only when `AUR`; min healthy `AUR ? 100 : 0`, max `AUR ? 200 : 100`; grace 60 s and `enable_execute_command = true` only when `AUR`; binpack on cpu only when not `AUR`; `depends_on` the HTTP listener and the bootstrap invocation | always | ECS | `components/trusted-actions/terraform/regional/ecs.tf:L196-L248` |

Environment set on the server container (`components/trusted-actions/terraform/regional/ecs.tf:L21-L46`): `ROSA_TA_LISTEN_ADDR=:8080`, `ROSA_TA_LOG_JSON=true`, `ROSA_TA_LOG_LEVEL=info`, `ROSA_TA_ENABLE_AUTH=true`, `ROSA_TA_S3_BUCKET=<bucket>`, `ROSA_TA_S3_KEY_PREFIX=trusted-actions`, `ROSA_TA_JWK_CERT_URL`, `ROSA_TA_ALLOWED_ACCOUNTS`, `AWS_REGION`, `ROSA_TA_CONFIG_HASH=sha256(app_config_effective)`, `ROSA_TA_METRICS_ENVIRONMENT`; then either the six `ROSA_TA_DB_*` values (`HOST`, `PORT`, `NAME`, `USER=trusted_actions_app`, `SSLMODE=verify-full`, `SSLROOTCERT=/etc/ssl/certs/rds-global-bundle.pem`) or `DATABASE_URL=/data/trusted_actions.db`; then the non-empty `compat_env` entries (`components/trusted-actions/terraform/regional/ecs.tf:L63-L72`). Secrets injected from the app secret: `ROSA_TA_OCM_CLIENT_SECRET`, `ROSA_TA_OCM_TOKEN`, `ROSA_TA_BACKPLANE_CLIENT_SECRET` (`components/trusted-actions/terraform/regional/ecs.tf:L74-L78`).

**iam.tf (regional)** — all `count = AUR ? 1 : 0`.

| Address | Kind | Shape | Actor | Cite |
|---|---|---|---|---|
| `data.aws_iam_policy_document.ecs_assume` | data (unconditional) | trust `ecs-tasks.amazonaws.com` | — | `components/trusted-actions/terraform/regional/iam.tf:L10-L18` |
| `aws_iam_role.task` | IAM role `APP-task-REGION` | — | TA server task, `config-init` | `components/trusted-actions/terraform/regional/iam.tf:L20-L24` |
| `aws_iam_role_policy.task_app` | inline policy `APP-task-app` | `s3:GetObject`,`s3:ListBucket` on this region's bucket and objects; `s3:PutObject` on `<bucket>/trusted-actions/*`; `cloudwatch:PutMetricData` on `*`; four `ssmmessages:*` channel actions on `*` | task; ECS Exec agent | `components/trusted-actions/terraform/regional/iam.tf:L28-L64` |
| `aws_iam_role_policy.task_db_connect` | inline policy `APP-rds-db-connect` | `rds-db:connect` on `arn:aws:rds-db:REGION:ACCT:dbuser:<cluster resource id>/trusted_actions_app` | TA server (IAM token) | `components/trusted-actions/terraform/regional/iam.tf:L71-L84` |

**rds.tf** — all `count` gated on `AUR`.

| Address | Kind | Shape | Actor | Cite |
|---|---|---|---|---|
| `aws_db_subnet_group.main` | DB subnet group `APP` | two private subnets | Aurora | `components/trusted-actions/terraform/regional/rds.tf:L16-L21` |
| `aws_rds_cluster.main` | Aurora PostgreSQL cluster `APP` | engine version `var.db_engine_version`; database `var.db_name`; master `var.db_username`; `manage_master_user_password = true`; `iam_database_authentication_enabled = true`; SG `aurora`; encrypted; optional KMS key; backup retention/window, deletion protection, final snapshot from variables | TA server; bootstrap Lambda | `components/trusted-actions/terraform/regional/rds.tf:L23-L49` |
| `aws_rds_cluster_instance.main` | cluster instances `APP-<index>` | `count = AUR ? var.db_instance_count : 0`; class `var.db_instance_class`; Performance Insights from variable | Aurora | `components/trusted-actions/terraform/regional/rds.tf:L51-L62` |

Locals: `db_cluster_resource_id`, `db_master_secret_arn` (empty strings when not `AUR`), `db_app_username = "trusted_actions_app"` with the note that it must match `appRoleName` in the Go source (`components/trusted-actions/terraform/regional/rds.tf:L64-L82`, `components/trusted-actions/internal/store/bootstrap.go:L22`).

**bootstrap.tf** — all `count` gated on `AUR`; the invocation also on the gate.

| Address | Kind | Shape | Condition | Actor | Cite |
|---|---|---|---|---|---|
| `data.aws_iam_policy_document.lambda_assume` | data | trust `lambda.amazonaws.com` | `AUR` | — | `components/trusted-actions/terraform/regional/bootstrap.tf:L33-L42` |
| `aws_iam_role.db_bootstrap_orchestrator` | IAM role `APP-db-bootstrap-orchestrator-REGION` | — | `AUR` | Lambda | `components/trusted-actions/terraform/regional/bootstrap.tf:L44-L48` |
| `aws_iam_role_policy_attachment.db_bootstrap_orchestrator_logs` | attachment | `AWSLambdaBasicExecutionRole` | `AUR` | Lambda | `components/trusted-actions/terraform/regional/bootstrap.tf:L51-L55` |
| `aws_iam_role_policy_attachment.db_bootstrap_orchestrator_vpc` | attachment | `AWSLambdaVPCAccessExecutionRole` | `AUR` | Lambda | `components/trusted-actions/terraform/regional/bootstrap.tf:L156-L160` |
| `aws_iam_role_policy.db_bootstrap_orchestrator_run` | inline policy `APP-db-bootstrap-orchestrator-run` | `secretsmanager:GetSecretValue` on the master secret ARN; `dynamodb:PutItem`,`dynamodb:DeleteItem` on the lock table | `AUR` | Lambda | `components/trusted-actions/terraform/regional/bootstrap.tf:L60-L80` |
| `aws_lambda_permission.db_bootstrap_orchestrator_hcp` | resource policy statement `AllowExecutionFromHCPApplyRole` | `lambda:InvokeFunction` for principal `var.hcp_apply_role_arn` | `AUR && hcp_apply_role_arn != ""` | HCP apply | `components/trusted-actions/terraform/regional/bootstrap.tf:L86-L93` |
| `aws_dynamodb_table.db_bootstrap_locks` | DynamoDB table `APP-db-bootstrap-locks-REGION` | on-demand; hash key `cluster_name` (S); TTL attribute `expires_at` | `AUR` | Lambda | `components/trusted-actions/terraform/regional/bootstrap.tf:L97-L114` |
| `aws_lambda_function.db_bootstrap_orchestrator` | Lambda function `APP-db-bootstrap-orchestrator-REGION` | `package_type = Image`, `image_uri = var.db_bootstrap_lambda_image`, `x86_64`, timeout 900 s, VPC config = private subnets + `ecs_task` SG | `AUR` | invoked by Terraform | `components/trusted-actions/terraform/regional/bootstrap.tf:L116-L151` |
| `aws_lambda_invocation.db_bootstrap` | invocation | triggers `cluster_resource_id`, `master_username`, `db_name`, `bootstrap_image`; input = identifiers only | `AUR && var.db_bootstrap_enabled` | Terraform apply | `components/trusted-actions/terraform/regional/bootstrap.tf:L177-L209` |

**cloudwatch.tf / audit_logs.tf / s3.tf / ecr-lambda-destination.tf** — unconditional unless stated.

| Address | Kind | Shape | Condition | Actor | Cite |
|---|---|---|---|---|---|
| `aws_cloudwatch_log_group.app` | log group `/ecs/APP` | retention 30 days | always | `awslogs` driver of both containers | `components/trusted-actions/terraform/regional/cloudwatch.tf:L1-L5` |
| `aws_cloudwatch_log_subscription_filter.audit` | subscription filter `APP-audit-to-firehose` | pattern `{ $.msg = "audit record" }`, destination the Firehose stream, role from global | always | CloudWatch Logs | `components/trusted-actions/terraform/regional/audit_logs.tf:L8-L16` |
| `aws_cloudwatch_log_group.firehose_audit_logs` | log group `/aws/kinesisfirehose/APP-audit-logs` | retention 90 days | always | Firehose error logging | `components/trusted-actions/terraform/regional/audit_logs.tf:L20-L24` |
| `aws_cloudwatch_log_stream.firehose_audit_logs` | log stream `S3Delivery` | — | always | Firehose | `components/trusted-actions/terraform/regional/audit_logs.tf:L26-L29` |
| `aws_kinesis_firehose_delivery_stream.audit_logs` | Firehose stream `APP-audit-logs` | `extended_s3`; prefix `audit-logs/`; error prefix `audit-logs-errors/!{firehose:error-output-type}/`; buffer 5 MB / 300 s; GZIP; depends on the object-lock configuration | always | Firehose | `components/trusted-actions/terraform/regional/audit_logs.tf:L33-L58` |
| `aws_s3_bucket.app` | S3 bucket | name `ACCT-ENV-SUFFIX-REGION`; `object_lock_enabled = true` | always | `config-init` (read), Firehose (write) | `components/trusted-actions/terraform/regional/s3.tf:L8-L20` |
| `aws_s3_bucket_versioning.app` | versioning `Enabled` | — | always | — | `components/trusted-actions/terraform/regional/s3.tf:L22-L28` |
| `aws_s3_bucket_object_lock_configuration.app` | default retention `COMPLIANCE`, `var.retention_days` days | `count = var.enable_worm ? 1 : 0` (default `false`) | — | `components/trusted-actions/terraform/regional/s3.tf:L32-L44` |
| `aws_s3_bucket_public_access_block.app` | all four blocks true | always | — | `components/trusted-actions/terraform/regional/s3.tf:L46-L52` |
| `aws_s3_bucket_server_side_encryption_configuration.app` | AES256, bucket key enabled | always | — | `components/trusted-actions/terraform/regional/s3.tf:L54-L63` |
| `aws_s3_bucket_policy.app` | statement `DenyNonTLS` (deny `s3:*` when `aws:SecureTransport` is false) | always | — | `components/trusted-actions/terraform/regional/s3.tf:L65-L84` |
| `aws_s3_bucket_lifecycle_configuration.audit_logs` | rule `audit-logs-transition` on prefix `audit-logs/`: STANDARD_IA at 30 days, GLACIER at 90 days, remove expired delete markers, abort incomplete uploads after 7 days. No expiration of current or noncurrent versions. | always | S3 | `components/trusted-actions/terraform/regional/s3.tf:L86-L115` |
| `aws_ecr_repository.lambda_destination` (+ `import` block) | ECR repository `APP/rosa-trusted-actions-lambda`, same settings as the source; precondition `aws_region != lambda_ecr_destination_source_region`; imported by ID when the opt-in is set | `count = var.lambda_ecr_destination_source_region != "" ? 1 : 0` (default `""`) | Lambda service in a replica region | `components/trusted-actions/terraform/regional/ecr-lambda-destination.tf:L6-L41` |
| `aws_ecr_lifecycle_policy.lambda_destination` | keep newest 25 tagged images | same | ECR | `components/trusted-actions/terraform/regional/ecr-lambda-destination.tf:L43-L60` |

Outputs: `internal_fqdn` (URL form), `alb_dns_name`, `ecs_cluster_name`, `cloudwatch_log_group`, `private_hosted_zone_id` (`components/trusted-actions/terraform/regional/outputs.tf:L1-L24`).

**Tests** — `tests/db-bootstrap.tftest.hcl` and `tests/db-bootstrap-rebuilt.tftest.hcl` use mocked `aws` and `terraform` providers; they state that they prove rendered configuration only (`components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L3-L8`). All runs set `enable_aurora = true` (`components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L95`); no test renders the SQLite/EC2 path. Both files set `public_subnet_ids`, which the root does not declare (`components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L92`). No Makefile target, GitHub workflow or pre-commit hook that runs these tests was found (the only TA pre-commit hook is a Go build: `.pre-commit-config.yaml:L55-L59`).

### 4.3 Identifiers

| Identifier | Format | Minted by | Consumed by | Relationship enforced | Cite |
|---|---|---|---|---|---|
| Bucket name | `ACCT-ENV-SUFFIX-REGION` | regional root | global IAM wildcard `ACCT-ENV-SUFFIX-*`; server env `ROSA_TA_S3_BUCKET`; `config-init` | match depends on equal `environment` and `s3_bucket_name_suffix` in both roots; nothing checks it | `components/trusted-actions/terraform/regional/s3.tf:L10`, `components/trusted-actions/terraform/global/iam.tf:L39` |
| Config object key | `config/REGION/config.yaml` | regional root | `config-init` | one per regional workspace | `components/trusted-actions/terraform/regional/ecs.tf:L83` |
| App secret | `APP/ta` | global root | execution role; plan role (`...:secret:rosa-trusted-actions/ta-??????` hard-coded in the credential stacks) | plan-role ARN assumes `APP` is the default name and region `us-east-1` | `components/trusted-actions/terraform/global/secrets.tf:L2`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L84` |
| Internal FQDN | DNS name; committed: `rosa-trusted-actions.dev0.rosav1.devshift.net` (stage), `rosa-trusted-actions.rosav1.devshift.net` (prod) | workspace variable | global anchor; regional certificate, private zone, record; Boundary `rta_server_url` | regional precondition: must equal the global output | `components/trusted-actions/terraform/regional/acm.tf:L21-L24`, `hcp-terraform/rosa-trusted-actions/main.tf:L75-L76`, `hcp-terraform/rosa-trusted-actions/main.tf:L687-L688` |
| Aurora cluster resource ID | AWS-assigned | RDS | `rds-db:connect` ARN; invocation trigger | one task role ↔ one cluster ↔ one DB user | `components/trusted-actions/terraform/regional/rds.tf:L65-L70`, `components/trusted-actions/terraform/regional/iam.tf:L81` |
| DB application user | `trusted_actions_app` | bootstrap SQL | `ROSA_TA_DB_USER`; `rds-db:connect` ARN | literal repeated in three places | `components/trusted-actions/terraform/regional/rds.tf:L81`, `components/trusted-actions/terraform/regional/iam.tf:L81`, `components/trusted-actions/internal/store/bootstrap.go:L22` |
| Lock item | key `cluster_name` = ECS cluster name; attribute `expires_at` = now + 1 h (epoch seconds) | Lambda | Lambda | at most one item per cluster (conditional put) | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L39-L43`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L60-L74` |
| Lambda image reference | `^[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com/.+@sha256:[0-9a-f]{64}$` | Konflux release (external) → ECR | `aws_lambda_function.image_uri` | validated whenever `AUR` is true | `components/trusted-actions/terraform/regional/variables.tf:L359-L362` |
| Server image reference | `quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:…` in the stage workspaces; tags `{{revision}}` / `on-pr-{{revision}}` at build | Konflux | task definition | no format validation on `container_image` | `hcp-terraform/rosa-trusted-actions/main.tf:L169-L171`, `.tekton/rosa-trusted-actions-push.yaml:L26-L27`, `components/trusted-actions/terraform/regional/variables.tf:L88-L91` |
| HCP workspace names | `rosa-trusted-actions-global`, `-stage`, `-stage-us-west-2`, `-prod-global`, `-prod-us-east-1` | meta-workspace | remote-state default; credential role groups | name list repeated in the credential stacks | `hcp-terraform/rosa-trusted-actions/main.tf:L39`, `hcp-terraform/rosa-trusted-actions/main.tf:L127`, `hcp-terraform/rosa-trusted-actions/main.tf:L395`, `hcp-terraform/rosa-trusted-actions/main.tf:L652`, `hcp-terraform/rosa-trusted-actions/main.tf:L724`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L60-L64`, `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L57-L60` |
| Go module paths | `github.com/openshift-online/rosa-trusted-actions` (component) vs `github.com/openshift-online/rosa-boundary` (root) | `go.mod` | Go toolchain; `-ldflags -X` in the Boundary image build | two modules, one repository | `components/trusted-actions/go.mod:L1`, `go.mod:L1`, `Containerfile:L381` |

---

## 5. States and transitions

Terraform-declared configuration states only; applies are not traced.

| Stateful thing | States | Transition | Trigger / actor | Guard | Cite |
|---|---|---|---|---|---|
| Regional deployment shape | SQLite/EC2 ↔ Aurora/Fargate | flip `enable_aurora` | workspace variable change, then apply | task definition is `create_before_destroy`; target group is replaced under a new generated name; the committed `_deletion_approvals` list names the legacy addresses with expiry `2026-12-18T00:00:00Z` | `components/trusted-actions/terraform/regional/ecs.tf:L183-L193`, `components/trusted-actions/terraform/regional/alb.tf:L15-L23`, `components/trusted-actions/terraform/regional/terraform.auto.tfvars:L7-L11` |
| Bootstrap gate | off (no invocation; service at `service_desired_count`) ↔ on (invocation exists; service at `db_bootstrap_desired_count`) | flip `db_bootstrap_enabled` | workspace variable change | only meaningful when `AUR` | `components/trusted-actions/terraform/regional/bootstrap.tf:L189-L190`, `components/trusted-actions/terraform/regional/ecs.tf:L206` |
| Bootstrap invocation | not run → run → re-run | re-run when any trigger changes: cluster resource ID, master username, DB name, Lambda image | Terraform apply | master-secret rotation is deliberately not a trigger | `components/trusted-actions/terraform/regional/bootstrap.tf:L166-L170`, `components/trusted-actions/terraform/regional/bootstrap.tf:L194-L199` |
| Bootstrap lock item | absent → held → absent | conditional `PutItem` on entry; `DeleteItem` after success and after an observed bootstrap error | Lambda | `attribute_not_exists(cluster_name)`; an existing item is a hard error | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L69-L79`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L90-L106` |
| Bootstrap lock item (uncertain outcome) | held → expired | DynamoDB TTL on `expires_at` (1 h) | DynamoDB | TTL is described as a backstop | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L31-L37`, `components/trusted-actions/terraform/regional/bootstrap.tf:L108-L111` |
| HTTPS on the ALB | HTTP-forward ↔ HTTP-redirect + HTTPS | `local.https_enabled` | variables `internal_fqdn`, `alb_certificate_arn`; global `public_zone_id` | — | `components/trusted-actions/terraform/regional/alb.tf:L51-L71`, `components/trusted-actions/terraform/regional/acm.tf:L45` |
| Bucket retention | Object Lock enabled, no default retention ↔ COMPLIANCE default retention | `enable_worm` | workspace variable | Object Lock itself is fixed at bucket creation | `components/trusted-actions/terraform/regional/s3.tf:L13-L18`, `components/trusted-actions/terraform/regional/s3.tf:L32-L41` |
| Workspace apply gate (declared) | auto-apply (stage: three workspaces) / manual (prod: two workspaces) | edit `auto_apply`, `auto_apply_run_trigger` | PR to the meta-workspace | effective HCP setting is not in source | `hcp-terraform/rosa-trusted-actions/main.tf:L41-L42`, `hcp-terraform/rosa-trusted-actions/main.tf:L654-L657`, `hcp-terraform/rosa-trusted-actions/main.tf:L726-L728` |

---

## 6. Data-flow traces

### 6.1 Configuration reaches the server (declared wiring)

1. The regional workspace variable `app_config` (YAML) is validated for a non-empty top-level map and a `roles` source (`components/trusted-actions/terraform/regional/variables.tf:L131-L137`).
2. `local.app_config_effective` merges deprecated `var.roles` only when the YAML has no `roles` key (`components/trusted-actions/terraform/regional/ecs.tf:L53-L56`).
3. Terraform writes it to `s3://<bucket>/config/REGION/config.yaml` (`components/trusted-actions/terraform/regional/ecs.tf:L81-L85`).
4. At task start `config-init` copies the object into the `config-data` volume using the task role (`components/trusted-actions/terraform/regional/ecs.tf:L117-L119`).
5. The server container starts only after `config-init` reports `SUCCESS` and reads `/config/config.yaml` (`components/trusted-actions/terraform/regional/ecs.tf:L139-L141`).
6. `ROSA_TA_CONFIG_HASH` changes with the file content, so a config change produces a new task-definition revision (`components/trusted-actions/terraform/regional/ecs.tf:L32`). The Go source does not read this variable (no match for `CONFIG_HASH` outside Terraform).
7. `compat_env` re-exports eight settings from the file as environment variables (`components/trusted-actions/terraform/regional/ecs.tf:L63-L72`); the comment states the Go loader gives environment precedence over the file (`components/trusted-actions/terraform/regional/ecs.tf:L13-L20`).

### 6.2 Secrets reach the server

1. A person sets `ocm_client_secret`, `ocm_token`, `backplane_client_secret` as sensitive variables on the global workspace; they are not inputs of the meta-workspace (`hcp-terraform/rosa-trusted-actions/variables.tf:L17-L23`, `components/trusted-actions/terraform/global/variables.tf:L59-L78`).
2. The global root writes them as one JSON secret version (`components/trusted-actions/terraform/global/secrets.tf:L7-L14`).
3. The regional task definition references `<secret ARN>:<key>::` for each of three environment names (`components/trusted-actions/terraform/regional/ecs.tf:L74-L78`).
4. The ECS agent resolves them with the execution role's `APP-read-secrets` policy (`components/trusted-actions/terraform/global/iam.tf:L99-L114`).
5. The server reads the three environment variables (`components/trusted-actions/internal/config/config.go:L281-L282`, `components/trusted-actions/internal/config/config.go:L306`).

### 6.3 Audit-record log pipeline (as declared)

1. The server's per-action auditor is `audit.NewMockLogger`, which emits a log line with message `audit record` (`components/trusted-actions/cmd/server/main.go:L255`, `components/trusted-actions/internal/audit/mock.go:L28`).
2. The `awslogs` driver writes container output to `/ecs/APP` in blocking mode (`components/trusted-actions/terraform/regional/ecs.tf:L153-L171`).
3. The subscription filter selects JSON events whose `msg` equals `audit record` and sends them to Firehose with the `APP-cwl-to-firehose` role (`components/trusted-actions/terraform/regional/audit_logs.tf:L8-L14`).
4. Firehose buffers (5 MB or 300 s), compresses with GZIP and writes under `audit-logs/` in the regional bucket with the `APP-firehose-audit-logs` role; failures go under `audit-logs-errors/<type>/` and to the `S3Delivery` log stream (`components/trusted-actions/terraform/regional/audit_logs.tf:L41-L56`).
5. Objects transition to STANDARD_IA at 30 days and GLACIER at 90 days (`components/trusted-actions/terraform/regional/s3.tf:L97-L105`); with `enable_worm` each object version receives COMPLIANCE retention of `retention_days` (`components/trusted-actions/terraform/regional/s3.tf:L36-L41`).

### 6.4 Database bootstrap (Aurora path, gate on)

1. Terraform builds the input JSON: ECS cluster name, master-secret ARN, lock table name, DB host, port, name, CA path (`components/trusted-actions/terraform/regional/bootstrap.tf:L178-L186`); the test asserts this exact shape (`components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L143-L154`).
2. `aws_lambda_invocation.db_bootstrap` calls the function after the cluster instances, the ECS cluster, the function and the `rds-db:connect` policy exist (`components/trusted-actions/terraform/regional/bootstrap.tf:L203-L208`). From HCP the caller is the apply role named in `hcp_apply_role_arn` (`components/trusted-actions/terraform/regional/bootstrap.tf:L86-L93`).
3. The handler validates the six required fields (`components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L47-L67`), then takes the lock (`components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L90-L93`).
4. It fetches the master secret by ARN, builds a `verify-full` DSN and calls `store.BootstrapDatabase` (`components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L113-L131`).
5. On success or on an observed error it releases the lock; an error fails the invocation and therefore the apply (`components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L95-L106`).
6. The response carries only the cluster and database names (`components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L69-L74`).
7. The ECS service depends on the invocation, so it is created or updated after it (`components/trusted-actions/terraform/regional/ecs.tf:L238-L247`).

### 6.5 Image delivery (declared parts only)

1. A push to `main` that changes `components/trusted-actions/***` triggers `rosa-trusted-actions-on-push`, which builds `components/trusted-actions/Containerfile` for `linux/x86_64` and pushes `quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions:{{revision}}` (`.tekton/rosa-trusted-actions-push.yaml:L11-L13`, `.tekton/rosa-trusted-actions-push.yaml:L26-L34`).
2. The stage workspaces pin that image by digest in `container_image` (`hcp-terraform/rosa-trusted-actions/main.tf:L169-L171`, `hcp-terraform/rosa-trusted-actions/main.tf:L434-L436`). A GitHub workflow runs on pull requests that change this file and checks the pinned image; its header says Tide enforces the two required contexts through configuration outside this repository (`.github/workflows/konflux-nudge-gate.yml:L3-L23`, `.github/workflows/konflux-nudge-gate.yml:L28-L33`).
3. The Lambda image is built by `rosa-trusted-actions-lambda-on-push` to `quay.io/.../rosa-trusted-actions-lambda:{{revision}}` (`.tekton/rosa-trusted-actions-lambda-push.yaml:L40-L48`). How it reaches ECR is outside the repository (the Terraform comment names an "approved Konflux release" and cross-region replication: `components/trusted-actions/terraform/regional/bootstrap.tf:L124-L127`). UNVERIFIED from source: settled by the Konflux release configuration in `konflux-release-data`.
4. Replication of the prefix `rosa-trusted-actions/rosa-trusted-actions-lambda` to other regions is declared in **Boundary's** account root (`deploy/account/ecr-lambda.tf:L58-L61`).

### 6.6 `rta` into the Boundary image (build-time junction)

1. `.containerignore` excludes `components/**` and re-admits only `go.mod`, `go.sum`, `VERSION`, `cmd/rta/*.go` and `internal/**` of the TA component (`.containerignore:L34-L46`).
2. Stage `rta-builder` copies those paths, runs `go mod download`, and builds `./cmd/rta` with `CGO_ENABLED=0`, `-mod=readonly`, `-trimpath`, and version/commit ldflags (`Containerfile:L358-L382`).
3. The final stage copies `/out/rta` to `/usr/local/bin/rta` (`Containerfile:L445-L446`).
4. Boundary's regional root sets `RTA_SERVER` on the investigation container only when `rta_server_url` is non-empty (`deploy/regional/ecs.tf:L169-L176`); the Boundary meta-workspace passes one shared value to every regional workspace (`hcp-terraform/rosa-boundary/main.tf:L19`).

---

## 7. Resource lifecycle

"Created/destroyed" means declared with that condition; the actor is a Terraform apply of the named workspace unless stated.

| Resource kind | Created by / when | Mutated by | Destroyed by / when | What survives | Cite |
|---|---|---|---|---|---|
| App secret `APP/ta` | global apply | new version whenever a sensitive variable changes | global destroy; `recovery_window_in_days = 0` means immediate deletion | nothing | `components/trusted-actions/terraform/global/secrets.tf:L1-L5` |
| Global IAM roles and policies | global apply | global apply | global destroy. The instance role/profile and `APP-task` stay declared even where every region uses Aurora (comment: kept for prod on SQLite) | — | `components/trusted-actions/terraform/global/terraform.auto.tfvars:L1-L4` |
| Public zone, anchor certificate, validation CNAME | global apply when `public_zone` / `internal_fqdn` set | certificate is `create_before_destroy` | unset the variables | — | `components/trusted-actions/terraform/global/dns.tf:L16-L19`, `components/trusted-actions/terraform/global/dns.tf:L62` |
| Lambda ECR source repository | global apply | lifecycle policy expires tagged images past 25 | `force_delete = false`: a populated repository cannot be destroyed by Terraform | images | `components/trusted-actions/terraform/global/ecr-lambda.tf:L40-L41`, `components/trusted-actions/terraform/global/ecr-lambda.tf:L60-L65` |
| Lambda ECR destination repository | regional apply when the opt-in is set; imported if replication created it first | converged to managed settings | `force_delete = false` | images | `components/trusted-actions/terraform/regional/ecr-lambda-destination.tf:L31-L41` |
| VPC and its parts | regional apply when `vpc_id == ""` | — | regional destroy | — | `components/trusted-actions/terraform/regional/vpc.tf:L44-L46` |
| ALB, HTTP listener, ALB SG, `ecs_task` SG | regional apply, always | — | regional destroy | — | `components/trusted-actions/terraform/regional/alb.tf:L1-L5`, `components/trusted-actions/terraform/regional/security_groups.tf:L71-L74` |
| Target group | regional apply | replaced (new name) when `enable_aurora` flips; `create_before_destroy` | old one removed after replacement | — | `components/trusted-actions/terraform/regional/alb.tf:L23-L27`, `components/trusted-actions/terraform/regional/alb.tf:L41-L43` |
| Private zone + alias record; regional certificate | regional apply when `internal_fqdn` set (certificate also needs a global public zone) | — | unset; `prevent_destroy` is commented out | — | `components/trusted-actions/terraform/regional/route53-private.tf:L27-L31` |
| EC2 host | regional apply when not `AUR` | AMI and user-data changes ignored | when `AUR` becomes true or on destroy; root volume deleted on termination | the separate EBS volume while it stays in state | `components/trusted-actions/terraform/regional/ec2.tf:L30-L41` |
| SQLite EBS volume + attachment | regional apply when not `AUR`; formatted on first boot only | server writes `/data/trusted_actions.db` | when `AUR` becomes true (approval entries exist for these addresses) or on destroy; no snapshot or `prevent_destroy` is declared | nothing declared | `components/trusted-actions/terraform/regional/ebs.tf:L1-L9`, `components/trusted-actions/terraform/regional/terraform.auto.tfvars:L16-L19`, `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L44-L50` |
| ECS cluster, service | regional apply | every apply forces a new deployment | regional destroy | — | `components/trusted-actions/terraform/regional/ecs.tf:L208` |
| Task definition revisions | regional apply on any change of image, env, config hash or shape | immutable; new revision first | prior revision deregistered after | — | `components/trusted-actions/terraform/regional/ecs.tf:L183-L193` |
| Config object | regional apply | overwritten when `app_config` changes; bucket versioning keeps earlier versions | regional destroy | prior versions (subject to Object Lock when enabled) | `components/trusted-actions/terraform/regional/ecs.tf:L81-L85`, `components/trusted-actions/terraform/regional/s3.tf:L22-L28` |
| Aurora cluster + instances | regional apply when `AUR` | engine version, class, count by variable | when `AUR` becomes false or on destroy; `deletion_protection` default false; `skip_final_snapshot` default true (else snapshot `APP-final`) | automated backups per retention (default 7 days); final snapshot only if configured | `components/trusted-actions/terraform/regional/rds.tf:L42-L46`, `components/trusted-actions/terraform/regional/variables.tf:L324-L334` |
| Master secret | RDS at cluster creation | RDS rotation (comment: 7-day default) | with the cluster | — | `components/trusted-actions/terraform/regional/rds.tf:L8-L11` |
| Regional task role and policies | regional apply when `AUR` | — | when `AUR` becomes false | — | `components/trusted-actions/terraform/regional/iam.tf:L20-L22` |
| Bootstrap Lambda, its role, lock table | regional apply when `AUR` (independent of the gate) | image digest change updates the function | when `AUR` becomes false | — | `components/trusted-actions/terraform/regional/bootstrap.tf:L116-L118`, `components/trusted-actions/terraform/regional/variables.tf:L355` |
| Bootstrap invocation record | regional apply when gate on | re-invoked on trigger change | removed from state when the gate is turned off; the function is not invoked on removal | database objects created by the SQL | `components/trusted-actions/terraform/regional/bootstrap.tf:L189-L199`, `components/trusted-actions/terraform/regional/terraform.auto.tfvars:L72-L76` |
| Lock item | Lambda at start of an invocation | — | Lambda at end; else DynamoDB TTL after 1 h | — | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L42`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L89-L99` |
| Log group `/ecs/APP` | regional apply | container output | events after 30 days | — | `components/trusted-actions/terraform/regional/cloudwatch.tf:L1-L5` |
| Firehose error log group | regional apply | Firehose | events after 90 days | — | `components/trusted-actions/terraform/regional/audit_logs.tf:L20-L24` |
| Bucket | regional apply | config object; Firehose objects | regional destroy (no `force_destroy` is set, so a non-empty bucket blocks it) | versioned objects | `components/trusted-actions/terraform/regional/s3.tf:L15-L20` |
| `audit-logs/` objects | Firehose | storage-class transitions only | no expiration rule | indefinitely as declared | `components/trusted-actions/terraform/regional/s3.tf:L89-L114` |
| HCP workspaces, variables, run triggers, state sharing | apply of the meta-workspace | PR to `hcp-terraform/rosa-trusted-actions/main.tf` | removal from the map, subject to `_deletion_approvals` | — | `hcp-terraform/rosa-trusted-actions/main.tf:L34`, `hcp-terraform/rosa-trusted-actions/terraform.auto.tfvars:L1-L5` |
| Quay images | Konflux PipelineRun | — | PR images: `image-expires-after: 5d`; push images: no expiry parameter set | — | `.tekton/rosa-trusted-actions-pull-request.yaml:L27-L30`, `.tekton/rosa-trusted-actions-push.yaml:L26-L28` |

---

## 8. Junction assertions

| ID | Assertion | Enforcement class | Enforced where | Test evidence |
|---|---|---|---|---|
| A-TI-1 | The data store is selected by one variable, `enable_aurora` (default `false`): false → `DATABASE_URL=/data/trusted_actions.db` on an EBS-backed host path; true → six `ROSA_TA_DB_*` variables for Aurora. The two are mutually exclusive in a rendered task definition. | [code-enforced] (Terraform conditional) | `components/trusted-actions/terraform/regional/ecs.tf:L37-L44` | Aurora side only: `components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L95`; SQLite side: none found |
| A-TI-2 | The server picks the IAM-token PostgreSQL store when any of host, port, name or user is set, before looking at `DATABASE_URL`; otherwise a `postgres://` URL, otherwise SQLite. | [code-enforced] | `components/trusted-actions/internal/store/store.go:L75-L83` | domain 06 |
| A-TI-3 | Committed workspace definitions set `enable_aurora = "true"` for both stage regional workspaces and do not set it for the prod regional workspace, which therefore takes the SQLite/EC2 default. | [convention-only] (workspace variables as written) | `hcp-terraform/rosa-trusted-actions/main.tf:L357-L358`, `hcp-terraform/rosa-trusted-actions/main.tf:L616-L617`, `hcp-terraform/rosa-trusted-actions/main.tf:L734-L955` | none found |
| A-TI-4 | Compute model follows the same variable: Fargate `awsvpc` with `desired_count` 2 by default, or one EC2 host with bridge networking and `desired_count` 1. | [code-enforced] | `components/trusted-actions/terraform/regional/ecs.tf:L94-L97`, `components/trusted-actions/terraform/regional/ecs.tf:L206-L207`, `components/trusted-actions/terraform/regional/variables.tf:L365-L369` | `components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L110-L113` |
| A-TI-5 | The API is reachable only through an internal ALB whose security group admits TCP 80/443 from the VPC CIDR. No public listener, public record or public subnet placement of the ALB is declared. | [IAM-enforced] (network controls at the AWS API: SG + `internal = true`) | `components/trusted-actions/terraform/regional/alb.tf:L3-L9`, `components/trusted-actions/terraform/regional/security_groups.tf:L6-L17` | none found |
| A-TI-6 | Any workload with a route to the ALB from inside the same VPC CIDR is admitted at the network layer; the security group does not name a source group. In a VPC shared with Boundary this includes Boundary tasks. | [convention-only] (who shares the VPC is a workspace value) | `components/trusted-actions/terraform/regional/security_groups.tf:L10`, `components/trusted-actions/terraform/regional/security_groups.tf:L16`, `hcp-terraform/rosa-trusted-actions/main.tf:L390-L394` | none found |
| A-TI-7 | The regional task role can obtain a database token only for user `trusted_actions_app` on its own region's cluster. | [IAM-enforced] | `components/trusted-actions/terraform/regional/iam.tf:L76-L83` | none found |
| A-TI-8 | Only the bootstrap Lambda role is granted `GetSecretValue` on the master secret by this Terraform; the task roles have no Secrets Manager grant, and the execution role's grant names the app secret only. | [IAM-enforced] (within the roles this repository declares; account administrators are outside it) | `components/trusted-actions/terraform/regional/bootstrap.tf:L68-L72`, `components/trusted-actions/terraform/global/iam.tf:L103-L107` | `components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L234-L240` |
| A-TI-9 | Declared on both task roles but with no caller in the server's Go source: `s3:PutObject` on `trusted-actions/*`, `cloudwatch:PutMetricData`, and `s3:ListBucket`. The TA module requires no S3 or CloudWatch SDK client (direct requirements are cloudtrail, dynamodb, ec2, elasticloadbalancing(v2), route53, secretsmanager, rds/auth); metrics are written as EMF log lines. `s3:GetObject` has one consumer: the `config-init` container. | [convention-only] | grants: `components/trusted-actions/terraform/global/iam.tf:L131-L149`, `components/trusted-actions/terraform/regional/iam.tf:L35-L50`; module requirements: `components/trusted-actions/go.mod:L6-L17`; EMF: `components/trusted-actions/cmd/server/main.go:L115-L118`; consumer: `components/trusted-actions/terraform/regional/ecs.tf:L117` | none found |
| A-TI-10 | Set on the task definition and parsed into the config struct, but read by no other Go code: `ROSA_TA_S3_BUCKET`, `ROSA_TA_S3_KEY_PREFIX`, `ROSA_TA_ALLOWED_ACCOUNTS` (the only non-test references to `S3Bucket`, `S3KeyPrefix`, `AllowedAccounts` are the struct fields and their assignment). `ROSA_TA_CONFIG_HASH` is not read by Go at all. | [convention-only] | `components/trusted-actions/terraform/regional/ecs.tf:L26-L32`, `components/trusted-actions/internal/config/config.go:L54-L58`, `components/trusted-actions/internal/config/config.go:L267-L271` | none found |
| A-TI-11 | The global IAM wildcard covers a regional bucket only when `environment` and `s3_bucket_name_suffix` are equal in the global and regional workspaces. | [convention-only] | `components/trusted-actions/terraform/global/iam.tf:L39`, `components/trusted-actions/terraform/regional/s3.tf:L10` | none found |
| A-TI-12 | The regional `internal_fqdn` must equal the global workspace's value when a regional certificate is created. | [code-enforced] (Terraform precondition) | `components/trusted-actions/terraform/regional/acm.tf:L21-L24` | none found |
| A-TI-13 | A VPC used by the regional root must have DNS support and DNS hostnames enabled. | [code-enforced] (data-source postcondition) | `components/trusted-actions/terraform/regional/vpc.tf:L36-L41` | none found |
| A-TI-14 | Whenever `enable_aurora` is true, the Lambda image must be an ECR digest reference in a 12-digit account; quay references, tags and an empty value are rejected at plan. | [code-enforced] | `components/trusted-actions/terraform/regional/variables.tf:L359-L362` | `components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L189-L222` |
| A-TI-15 | The bootstrap invocation input never carries a secret value; triggers exclude the master-secret ARN. | [code-enforced] | `components/trusted-actions/terraform/regional/bootstrap.tf:L178-L199` | `components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L143-L166` |
| A-TI-16 | At most one bootstrap runs per ECS cluster name at a time. | [code-enforced] (DynamoDB conditional put) | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L69-L79` | Go unit tests exist in `components/trusted-actions/cmd/db-bootstrap-orchestrator/main_test.go` (not read line by line) |
| A-TI-17 | The server's log driver mode is `blocking`, set explicitly; the `config-init` container's is `non-blocking`. | [code-enforced] (declared option) | `components/trusted-actions/terraform/regional/ecs.tf:L128`, `components/trusted-actions/terraform/regional/ecs.tf:L159-L170` | none found |
| A-TI-18 | Objects in the regional bucket cannot be deleted or overwritten for `retention_days` only when `enable_worm = true`; the committed prod regional workspace sets `enable_worm = "true"` and `retention_days = "90"`; the stage workspaces set neither (defaults `false`, 1). | [IAM-enforced] when enabled (S3 Object Lock COMPLIANCE); otherwise none | `components/trusted-actions/terraform/regional/s3.tf:L32-L41`, `hcp-terraform/rosa-trusted-actions/main.tf:L915-L922`, `components/trusted-actions/terraform/regional/variables.tf:L70-L79` | none found |
| A-TI-19 | Requests to the bucket over plain HTTP are denied. | [IAM-enforced] (bucket policy) | `components/trusted-actions/terraform/regional/s3.tf:L70-L82` | none found |
| A-TI-20 | CloudWatch Logs can assume the forwarding role only for log resources of this account; Firehose only with `sts:ExternalId` equal to the account ID. | [IAM-enforced] | `components/trusted-actions/terraform/global/iam.tf:L172-L181`, `components/trusted-actions/terraform/global/iam.tf:L218-L222` | none found |
| A-TI-21 | TA and Boundary have separate Terraform roots and separate HCP workspace maps; no TA resource is declared in `deploy/`, and no Boundary root reads TA state. | [convention-only] (repository layout) | `hcp-terraform/rosa-trusted-actions/main.tf:L15-L20`, `hcp-terraform/rosa-boundary/cloud.tf:L1-L8` | none found |
| A-TI-22 | Exceptions to A-TI-21 that are declared in source: (a) TA regional workspaces are given VPC and subnet IDs that comments attribute to Boundary's network; (b) the registry-wide ECR replication rule lives in Boundary's account root and lists the TA Lambda repository prefix; (c) the TA plan/apply role groups and the `rosa-trusted-actions-plan-read-secret` policy are declared in Boundary's `aws-creds` stacks; (d) both components use the same two AWS accounts. | [convention-only] | (a) `hcp-terraform/rosa-trusted-actions/main.tf:L393-L394`, `hcp-terraform/rosa-trusted-actions/main.tf:L721-L722`; (b) `deploy/account/ecr-lambda.tf:L52-L61`; (c) `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L53-L87`, `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L50-L78`; (d) `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L18`, `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L19` | (b) `deploy/account/tests/ecr-lambda.tftest.hcl:L67-L70` |
| A-TI-23 | The TA root must not manage `aws_ecr_replication_configuration`; it has no such resource. | [convention-only] (comment + absence) | `components/trusted-actions/terraform/global/ecr-lambda.tf:L24-L28` | none found |
| A-TI-24 | TA pipelines run only for changes under `components/trusted-actions/` (server image) or the narrower Lambda path set, plus each pipeline's own file. A Boundary-only change cannot trigger them. | [code-enforced] (CEL expression evaluated by Pipelines-as-Code) | `.tekton/rosa-trusted-actions-push.yaml:L11-L13`, `.tekton/rosa-trusted-actions-pull-request.yaml:L12-L14`, `.tekton/rosa-trusted-actions-lambda-push.yaml:L20-L27`, `.tekton/rosa-trusted-actions-lambda-pull-request.yaml:L21-L28` | none found |
| A-TI-25 | The reverse does not hold: Boundary image pipelines also trigger on `components/trusted-actions/(cmd/rta/|internal/|go.mod|go.sum|VERSION)`. A TA-only change to those paths rebuilds the Boundary image. | [code-enforced] | `.tekton/rosa-boundary-push.yaml:L18-L29`, `.tekton/rosa-boundary-pull-request.yaml:L19-L30` | none found |
| A-TI-26 | The Boundary image contains only the `rta` executable from TA; the build context excludes every other TA path. | [code-enforced] (ignore file + explicit `COPY`) | `.containerignore:L34-L46`, `Containerfile:L368-L372`, `Containerfile:L446` | `Makefile:L85` runs `build/test_rta_context.py` (not read) |
| A-TI-27 | Every Boundary regional workspace receives the same `rta_server_url`, and it equals `https://` + the TA **stage** `internal_fqdn`. | [code-enforced] (unit test over the HCL text) | `hcp-terraform/rosa-boundary/main.tf:L19` | `tests/unit/test_rta_server_workspace.py:L17-L41` |
| A-TI-28 | Root OWNERS approvers apply to every path; component OWNERS files add approvers and the `component/trusted-actions` label; none sets `no_parent_owners`. | [service-enforced] (Prow/Tide, outside the repository) | `OWNERS:L4-L15`, `components/trusted-actions/OWNERS:L1-L15`, `components/trusted-actions/OWNERS:L46-L47`, `.tekton/OWNERS:L24-L46`, `hcp-terraform/rosa-trusted-actions/OWNERS:L1-L10` | none in repository |
| A-TI-29 | Renovate does not automerge anything under `components/trusted-actions/**`, TA Tekton files, or `hcp-terraform/rosa-trusted-actions/main.tf`. | [code-enforced] (Renovate configuration; evaluated by the Renovate service) | `renovate.json:L230-L234`, `renovate.json:L250-L255`, `renovate.json:L266-L272` | none found |

---

## 9. Artifacts and evidence

| Artifact | Location / name pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Container logs (server and `config-init`) | log group `/ecs/APP`, stream prefixes `ecs` and `ecs-config-init` | `awslogs` driver | CloudWatch; subscription filter | 30 days | `components/trusted-actions/terraform/regional/cloudwatch.tf:L1-L5`, `components/trusted-actions/terraform/regional/ecs.tf:L126`, `components/trusted-actions/terraform/regional/ecs.tf:L158` |
| "audit record" objects | `s3://ACCT-ENV-SUFFIX-REGION/audit-logs/…` (GZIP) | Firehose | none declared in this repository | no expiry; IA at 30 days, Glacier at 90 days; COMPLIANCE lock only with `enable_worm` | `components/trusted-actions/terraform/regional/audit_logs.tf:L44-L50`, `components/trusted-actions/terraform/regional/s3.tf:L97-L105` |
| Firehose delivery failures | `…/audit-logs-errors/<error-output-type>/` and log group `/aws/kinesisfirehose/APP-audit-logs`, stream `S3Delivery` | Firehose | — | bucket: no lifecycle rule for this prefix; log group 90 days | `components/trusted-actions/terraform/regional/audit_logs.tf:L20-L29`, `components/trusted-actions/terraform/regional/audit_logs.tf:L46` |
| Effective config file | `s3://…/config/REGION/config.yaml` | Terraform | `config-init` | versioned | `components/trusted-actions/terraform/regional/ecs.tf:L81-L85` |
| EMF metrics | lines in `/ecs/APP`; `Environment` dimension from `ROSA_TA_METRICS_ENVIRONMENT` | server | CloudWatch metric extraction | as the log group | `components/trusted-actions/terraform/regional/ecs.tf:L33-L35`, `components/trusted-actions/cmd/server/main.go:L115` |
| Bootstrap Lambda logs | default Lambda log group (not declared in Terraform; granted through `AWSLambdaBasicExecutionRole`) | Lambda | operator | not declared | `components/trusted-actions/terraform/regional/bootstrap.tf:L50-L55` |
| Bootstrap invocation result | Terraform state of the regional workspace: cluster and database names | Terraform | — | state history | `components/trusted-actions/terraform/regional/bootstrap.tf:L172-L175` |
| SQLite database file | `/mnt/ecs-data/trusted_actions.db` on the EBS volume (container path `/data/trusted_actions.db`) | server (SQLite/EC2 path) | server | lives with the volume; no backup declared | `components/trusted-actions/terraform/regional/ecs.tf:L44`, `components/trusted-actions/terraform/regional/ecs.tf:L99-L104` |
| Aurora backups | automated backups | RDS | — | `db_backup_retention_period` (default 7 days) | `components/trusted-actions/terraform/regional/variables.tf:L312-L316` |
| Host boot trace | `/var/log/userdata-debug.log` on the EC2 host | user data | operator with host access | instance lifetime | `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L5` |
| Server image | `quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions:{{revision}}` | Konflux | ECS agent (by digest) | PR tags expire after 5 days | `.tekton/rosa-trusted-actions-push.yaml:L26-L27`, `.tekton/rosa-trusted-actions-pull-request.yaml:L27-L30` |
| Lambda image | quay `…/rosa-trusted-actions-lambda:{{revision}}`; ECR `APP/rosa-trusted-actions-lambda` (immutable tags, newest 25 kept) | Konflux; release (external) | Lambda service | as stated | `.tekton/rosa-trusted-actions-lambda-push.yaml:L40-L41`, `components/trusted-actions/terraform/global/ecr-lambda.tf:L39-L41` |

---

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-TI-1 | `config-init` cannot read the config object (missing object, missing `s3:GetObject`, wrong bucket) | the server container never starts, because it depends on `config-init` reaching `SUCCESS` | none declared; ECS service retries task placement | `components/trusted-actions/terraform/regional/ecs.tf:L141` |
| F-TI-2 | CloudWatch Logs backpressure | every server log write blocks, including request logs and audit-record lines; health checks can fail and the task be replaced | documented in a comment as an accepted cost; none in code | `components/trusted-actions/terraform/regional/ecs.tf:L159-L169` |
| F-TI-3 | Bootstrap SQL or connection error | Lambda releases the lock and returns an error; the apply fails before the service is created or updated | re-apply (SQL is idempotent) | `components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L95-L102` |
| F-TI-4 | Lambda times out or dies mid-run | lock item stays; the next invocation fails with "another bootstrap run holds the lock" until the item is deleted or its TTL passes | operator runbook named in comments (`cmd/db-bootstrap-orchestrator/README.md`, not read); TTL backstop 1 h | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L31-L37`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L76-L79` |
| F-TI-5 | Lock `DeleteItem` fails | warning logged; invocation result unchanged; item expires by TTL | TTL | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L100-L102` |
| F-TI-6 | EC2 host boots without the data volume visible within 60 s | user data exits 1 after `ecs.config` was already written; the mount is absent | none in the script | `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L9-L11`, `components/trusted-actions/terraform/regional/templates/userdata.sh.tpl:L33-L39` |
| F-TI-7 | `enable_aurora` flipped from false to true | host, EBS volume and attachment are destroyed; no migration of SQLite data to Aurora is declared | none | `components/trusted-actions/terraform/regional/ebs.tf:L2`, `components/trusted-actions/terraform/regional/terraform.auto.tfvars:L1-L6` |
| F-TI-8 | `environment` or `s3_bucket_name_suffix` differs between global and regional | bucket exists but the global-role grants (SQLite-path task role, Firehose role) do not match it; nothing fails at plan | none | `components/trusted-actions/terraform/global/iam.tf:L26-L28`, `components/trusted-actions/terraform/regional/s3.tf:L3-L6` |
| F-TI-9 | Global workspace not yet applied or state sharing absent | regional plan fails on the remote-state read | apply global first; share state | `components/trusted-actions/terraform/regional/remote_state.tf:L3-L7` |
| F-TI-10 | Global has no public zone and no `alb_certificate_arn` given | ALB serves plain HTTP on port 80 and forwards to the service; no HTTPS listener | set either input | `components/trusted-actions/terraform/regional/acm.tf:L45`, `components/trusted-actions/terraform/regional/alb.tf:L63-L70` |
| F-TI-11 | SQLite/EC2 path during a deployment | minimum healthy percent 0 and one task on one host: the service is down while the task is replaced | none | `components/trusted-actions/terraform/regional/ecs.tf:L206`, `components/trusted-actions/terraform/regional/ecs.tf:L225-L226` |
| F-TI-12 | Prod regional workspace as committed | `container_image` has no default and is not in the workspace variable list; a plan needs the value from elsewhere | comment: manual apply gate "until … container_image digest is pinned" | `components/trusted-actions/terraform/regional/variables.tf:L88-L91`, `hcp-terraform/rosa-trusted-actions/main.tf:L726-L728` |
| F-TI-13 | Firehose cannot write to S3 | records go to the error prefix / error log stream; the container log line still exists for 30 days | none declared | `components/trusted-actions/terraform/regional/audit_logs.tf:L46`, `components/trusted-actions/terraform/regional/audit_logs.tf:L52-L56` |
| F-TI-14 | Secret deleted | `recovery_window_in_days = 0`: no recovery window | re-apply global with the sensitive variables | `components/trusted-actions/terraform/global/secrets.tf:L4` |

---

## 11. Configuration conditionals

### 11.1 Global root variables

| Variable | Default | Effect | Committed value (workspace definition) | Cite |
|---|---|---|---|---|
| `aws_region` | `us-east-1` | provider region only | stage and prod global: `us-east-1` | `components/trusted-actions/terraform/global/variables.tf:L1-L5`, `hcp-terraform/rosa-trusted-actions/main.tf:L53-L54`, `hcp-terraform/rosa-trusted-actions/main.tf:L665-L666` |
| `default_tags`, `ignored_tag_keys` | `{}`, `[]` | provider tagging | stage: six tags, ignore `app`,`organization`; prod: two tags, five ignored keys | `components/trusted-actions/terraform/global/variables.tf:L7-L17`, `hcp-terraform/rosa-trusted-actions/main.tf:L81-L104`, `hcp-terraform/rosa-trusted-actions/main.tf:L693-L716` |
| `app_name` | `rosa-trusted-actions` | prefix of every name | not set | `components/trusted-actions/terraform/global/variables.tf:L19-L23` |
| `environment` | `prod` | bucket ARN pattern; tag | `stage` / `prod` | `components/trusted-actions/terraform/global/variables.tf:L25-L29`, `hcp-terraform/rosa-trusted-actions/main.tf:L59-L60`, `hcp-terraform/rosa-trusted-actions/main.tf:L671-L672` |
| `s3_bucket_name_suffix` | `rosa-trusted-actions` | bucket ARN pattern | `rosa-trusted-actions` | `components/trusted-actions/terraform/global/variables.tf:L31-L35`, `hcp-terraform/rosa-trusted-actions/main.tf:L64-L65` |
| `internal_fqdn` | `""` | creates the anchor certificate and CNAME when a public zone exists | stage `rosa-trusted-actions.dev0.rosav1.devshift.net`; prod `rosa-trusted-actions.rosav1.devshift.net` | `components/trusted-actions/terraform/global/variables.tf:L37-L41`, `hcp-terraform/rosa-trusted-actions/main.tf:L75-L76`, `hcp-terraform/rosa-trusted-actions/main.tf:L687-L688` |
| `public_zone_id` | `""` | use an existing zone | not set (commented example) | `components/trusted-actions/terraform/global/variables.tf:L43-L47`, `hcp-terraform/rosa-trusted-actions/main.tf:L112-L117` |
| `public_zone` | `""`; validation: not together with `public_zone_id` | create a public zone | stage `dev0.rosav1.devshift.net`; prod `rosav1.devshift.net` | `components/trusted-actions/terraform/global/variables.tf:L49-L57`, `hcp-terraform/rosa-trusted-actions/main.tf:L69-L70`, `hcp-terraform/rosa-trusted-actions/main.tf:L681-L682` |
| `ocm_client_secret`, `ocm_token` | `""` (sensitive) | keys of the app secret | not in Git | `components/trusted-actions/terraform/global/variables.tf:L60-L72` |
| `backplane_client_secret` | none (required, sensitive) | key of the app secret | not in Git | `components/trusted-actions/terraform/global/variables.tf:L74-L78` |
| `_deletion_approvals` | `[]` | read by an external policy, not by resources | `[]` | `components/trusted-actions/terraform/global/variables.tf:L80-L89`, `components/trusted-actions/terraform/global/terraform.auto.tfvars:L4` |
| (undeclared) `db_bootstrap_lambda_image` | — | **set on the stage global workspace but not declared by the global root**; no global resource uses it | ECR digest reference | `hcp-terraform/rosa-trusted-actions/main.tf:L106-L111`, `components/trusted-actions/terraform/global/variables.tf:L1-L89` |

### 11.2 Regional root variables

| Variable | Default | Effect | Committed value | Cite |
|---|---|---|---|---|
| `global_workspace_name` | `rosa-trusted-actions-global` | which state supplies IAM/secret/zone outputs | prod regional: `rosa-trusted-actions-prod-global`; stage: default | `components/trusted-actions/terraform/regional/variables.tf:L6-L10`, `hcp-terraform/rosa-trusted-actions/main.tf:L753-L754` |
| `aws_region` | `us-east-1` | region; names; config key | stage: `var.aws_region` of the meta root (default `us-east-1`); west: `us-west-2`; prod: `us-east-1` | `components/trusted-actions/terraform/regional/variables.tf:L14-L18`, `hcp-terraform/rosa-trusted-actions/main.tf:L141-L142`, `hcp-terraform/rosa-trusted-actions/variables.tf:L59-L63`, `hcp-terraform/rosa-trusted-actions/main.tf:L406-L407`, `hcp-terraform/rosa-trusted-actions/main.tf:L736-L737` |
| `vpc_id` | `""` | empty → create a VPC; set → use the given one | all three regional workspaces set a VPC ID | `components/trusted-actions/terraform/regional/variables.tf:L32-L36`, `hcp-terraform/rosa-trusted-actions/main.tf:L158-L159`, `hcp-terraform/rosa-trusted-actions/main.tf:L423-L424`, `hcp-terraform/rosa-trusted-actions/main.tf:L759-L760` |
| `private_subnet_ids` | `[]`; 0 or ≥ 2 | subnets for ALB, tasks, Aurora, Lambda, host | two subnet IDs each | `components/trusted-actions/terraform/regional/variables.tf:L38-L46`, `hcp-terraform/rosa-trusted-actions/main.tf:L163-L164` |
| `app_name`, `environment`, `s3_bucket_name_suffix` | `rosa-trusted-actions`, `prod`, `rosa-trusted-actions` | names; bucket name | `environment` = `stage`/`prod`; suffix as default | `components/trusted-actions/terraform/regional/variables.tf:L50-L68`, `hcp-terraform/rosa-trusted-actions/main.tf:L147-L153` |
| `enable_worm` / `retention_days` | `false` / `1` | default COMPLIANCE retention | prod: `true` / `90`; stage: unset | `components/trusted-actions/terraform/regional/variables.tf:L70-L84`, `hcp-terraform/rosa-trusted-actions/main.tf:L915-L922` |
| `container_image` | none (required) | server image | stage east and west: the same quay digest; prod: not set | `components/trusted-actions/terraform/regional/variables.tf:L88-L91`, `hcp-terraform/rosa-trusted-actions/main.tf:L169-L170`, `hcp-terraform/rosa-trusted-actions/main.tf:L434-L435` |
| `task_cpu` / `task_memory` | 1024 / 2048 | Fargate task size (Aurora path only) | unset | `components/trusted-actions/terraform/regional/variables.tf:L93-L103` |
| `internal_fqdn` | `""` | private zone, alias, regional certificate | as global, per environment | `components/trusted-actions/terraform/regional/variables.tf:L107-L111`, `hcp-terraform/rosa-trusted-actions/main.tf:L313-L314`, `hcp-terraform/rosa-trusted-actions/main.tf:L909-L910` |
| `alb_certificate_arn` | `""` | externally managed certificate for HTTPS | unset | `components/trusted-actions/terraform/regional/variables.tf:L113-L117` |
| `app_config` | YAML with empty namespace and Secret read/write policies, three roles, worker settings | the complete server config file | each regional workspace supplies a full file: 108-entry namespace allowlist, empty Secret write list, one exact read Secret (`openshift-config/pull-secret`), OCM and Backplane base URLs (stage `api.stage.*`; prod `api.openshift.com`, `api.backplane.openshift.com`), client IDs interpolated from meta-root variables, three roles, workers 4 / 5s / 2m | `components/trusted-actions/terraform/regional/variables.tf:L121-L164`, `hcp-terraform/rosa-trusted-actions/main.tf:L174-L308`, `hcp-terraform/rosa-trusted-actions/main.tf:L886-L903` |
| `worker_concurrency`, `worker_poll_interval`, `worker_execution_timeout`, `allowed_namespaces`, `read_secrets`, `write_secrets`, `backplane_url`, `backplane_client_id`, `ocm_base_url` | `null` (deprecated) | when set, override the same key from the file in `compat_env` | unset | `components/trusted-actions/terraform/regional/variables.tf:L165-L242`, `components/trusted-actions/terraform/regional/ecs.tf:L63-L73` |
| `roles` | `null` (deprecated) | merged into the file only when the file has no `roles` key | unset | `components/trusted-actions/terraform/regional/variables.tf:L196-L203` |
| `jwk_cert_url` | `https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/certs` | `ROSA_TA_JWK_CERT_URL` | unset | `components/trusted-actions/terraform/regional/variables.tf:L237-L241` |
| `allowed_accounts` | `""` | `ROSA_TA_ALLOWED_ACCOUNTS` (see A-TI-10) | unset | `components/trusted-actions/terraform/regional/variables.tf:L243-L247` |
| `enable_aurora` | `false` | selects the whole deployment shape (4.2) | stage east and west: `"true"`; prod: unset | `components/trusted-actions/terraform/regional/variables.tf:L251-L255`, `hcp-terraform/rosa-trusted-actions/main.tf:L357-L358`, `hcp-terraform/rosa-trusted-actions/main.tf:L616-L617` |
| `instance_type` | `t3.micro` | EC2 host type (SQLite path) | unset | `components/trusted-actions/terraform/regional/variables.tf:L264-L268` |
| `db_username` / `db_name` | `trusted_actions` / `trusted_actions` | master user and database name | unset | `components/trusted-actions/terraform/regional/variables.tf:L269-L279` |
| `lambda_ecr_destination_source_region` | `""`; region-shaped regex | creates/imports the destination ECR repository | west: `us-east-1`; others unset | `components/trusted-actions/terraform/regional/variables.tf:L283-L292`, `hcp-terraform/rosa-trusted-actions/main.tf:L610-L611` |
| `db_instance_class` / `db_instance_count` / `db_engine_version` | `db.t4g.medium` / 2 / `16.15` | Aurora shape | stage east sets class and version to the defaults; west sets neither | `components/trusted-actions/terraform/regional/variables.tf:L294-L310`, `hcp-terraform/rosa-trusted-actions/main.tf:L345-L352` |
| `db_backup_retention_period`, `db_preferred_backup_window`, `db_deletion_protection`, `db_skip_final_snapshot`, `db_performance_insights_enabled`, `db_kms_key_id` | 7, `03:00-04:00`, `false`, `true`, `true`, `""` | Aurora protection settings | unset in every workspace | `components/trusted-actions/terraform/regional/variables.tf:L312-L346` |
| `db_bootstrap_enabled` | `false` | creates the invocation; switches service count | stage east and west: `"false"` | `components/trusted-actions/terraform/regional/variables.tf:L348-L352`, `hcp-terraform/rosa-trusted-actions/main.tf:L363-L364`, `hcp-terraform/rosa-trusted-actions/main.tf:L622-L623` |
| `db_bootstrap_lambda_image` | `""` | Lambda image; required format when Aurora | stage east: ECR us-east-1 digest; west: same digest in ECR us-west-2; prod: `""` | `components/trusted-actions/terraform/regional/variables.tf:L354-L363`, `hcp-terraform/rosa-trusted-actions/main.tf:L369-L370`, `hcp-terraform/rosa-trusted-actions/main.tf:L628-L629`, `hcp-terraform/rosa-trusted-actions/main.tf:L950-L951` |
| `service_desired_count` / `db_bootstrap_desired_count` | 2 / 2 | service count with gate off / on (Aurora path) | stage sets the latter to `"2"` | `components/trusted-actions/terraform/regional/variables.tf:L365-L375`, `hcp-terraform/rosa-trusted-actions/main.tf:L375-L376` |
| `hcp_apply_role_arn` | `""` | adds the Lambda resource permission | stage east and west: one role ARN in the stage account | `components/trusted-actions/terraform/regional/variables.tf:L377-L381`, `hcp-terraform/rosa-trusted-actions/main.tf:L381-L382`, `hcp-terraform/rosa-trusted-actions/main.tf:L640-L641` |
| `_deletion_approvals` | `[]` | external policy input | 17 addresses expiring `2026-12-18T00:00:00Z` | `components/trusted-actions/terraform/regional/variables.tf:L383-L392`, `components/trusted-actions/terraform/regional/terraform.auto.tfvars:L7-L77` |

### 11.3 HCP workspace definitions (`hcp-terraform/rosa-trusted-actions/`)

Module `app.terraform.io/hp-platform-engineering/workspaces/tfe` version `0.0.23`; `project_name = "rosa-trusted-actions"`, `meta_project_name = "meta-rosa"`; notifications on five triggers (`hcp-terraform/rosa-trusted-actions/main.tf:L15-L32`). The directory contains no `cloud` or `backend` block (files: `main.tf`, `variables.tf`, `terraform.auto.tfvars`, `OWNERS`), unlike `hcp-terraform/rosa-boundary/cloud.tf:L1-L8`.

| Workspace | Working directory | Repo binding | Terraform | `auto_apply` / `auto_apply_run_trigger` | Run trigger source | State consumers | Variable set | Cite |
|---|---|---|---|---|---|---|---|---|
| `rosa-trusted-actions-global` | `components/trusted-actions/terraform/global` | `openshift-online/rosa-boundary` | `1.17.1` | `true` / `true` | — | `rosa-trusted-actions-stage`, `rosa-trusted-actions-stage-us-west-2` | `rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds` | `hcp-terraform/rosa-trusted-actions/main.tf:L39-L50` |
| `rosa-trusted-actions-stage` | `…/terraform/regional` | same | `1.17.1` | `true` / `true` | `rosa-trusted-actions-global` | — | stage set | `hcp-terraform/rosa-trusted-actions/main.tf:L127-L138` |
| `rosa-trusted-actions-stage-us-west-2` | `…/terraform/regional` | same | `1.17.1` | `true` / `true` | `rosa-trusted-actions-global` | — | stage set | `hcp-terraform/rosa-trusted-actions/main.tf:L395-L403` |
| `rosa-trusted-actions-prod-global` | `…/terraform/global` | same | `1.17.1` | `false` / `false` | — | `rosa-trusted-actions-prod-us-east-1` | `rosa-trusted-actions-rosa-boundary-prod-rosa-trusted-actions-aws-dynamic-creds` | `hcp-terraform/rosa-trusted-actions/main.tf:L652-L662` |
| `rosa-trusted-actions-prod-us-east-1` | `…/terraform/regional` | same | `1.17.1` | `false` / `false` | `rosa-trusted-actions-prod-global` | — | prod set | `hcp-terraform/rosa-trusted-actions/main.tf:L724-L733` |

No branch is named in any workspace entry; the branch is whatever the module or HCP defaults to. UNVERIFIED from source: settled by the module source or the live workspace.

Meta-root variables: `notification_url` (sensitive, default null); `ocm_client_id_stage`, `backplane_client_id_stage`, `ocm_client_id_prod`, `backplane_client_id_prod` (sensitive, no default, interpolated into `app_config`); `aws_region` (default `us-east-1`); `_deletion_approvals` (`hcp-terraform/rosa-trusted-actions/variables.tf:L1-L72`). The committed tfvars holds eleven `_deletion_approvals` entries for workspace variables being removed (`public_subnet_ids`; `ocm_client_secret` and `backplane_client_secret` on the regional workspaces) (`hcp-terraform/rosa-trusted-actions/terraform.auto.tfvars:L1-L49`).

### 11.4 Tekton pipelines

All six PipelineRuns are in namespace `rosa-tenant`, point `build.appstudio.openshift.io/repo` at `openshift-online/rosa-boundary`, target branch `main`, build `linux/x86_64` only, and keep 3 runs.

| PipelineRun | Event | Path filter | Context / Containerfile | Output image | Application / component | Service account | Cite |
|---|---|---|---|---|---|---|---|
| `rosa-trusted-actions-on-pull-request` | `pull_request` | `components/trusted-actions/***` or its own file | `components/trusted-actions` / `Containerfile` | `…/rosa-trusted-actions:on-pr-{{revision}}`, expires 5d | `rosa-trusted-actions` / `rosa-trusted-actions` | `build-pipeline-rosa-trusted-actions` | `.tekton/rosa-trusted-actions-pull-request.yaml:L12-L37`, `.tekton/rosa-trusted-actions-pull-request.yaml:L564` |
| `rosa-trusted-actions-on-push` | `push` | same, own file | same | `…/rosa-trusted-actions:{{revision}}` | same | same | `.tekton/rosa-trusted-actions-push.yaml:L11-L34`, `.tekton/rosa-trusted-actions-push.yaml:L585` |
| `rosa-trusted-actions-lambda-on-pull-request` | `pull_request` | `cmd/db-bootstrap-orchestrator/***`, `internal/masterdsn/***`, `internal/store/***`, `go.mod`, `go.sum` (all under the component) or its own file | `components/trusted-actions` / `cmd/db-bootstrap-orchestrator/Containerfile` | `…/rosa-trusted-actions-lambda:on-pr-{{revision}}`, expires 5d | `rosa-trusted-actions` / `rosa-trusted-actions-lambda` | `build-pipeline-rosa-trusted-actions-lambda` | `.tekton/rosa-trusted-actions-lambda-pull-request.yaml:L21-L51`, `.tekton/rosa-trusted-actions-lambda-pull-request.yaml:L578` |
| `rosa-trusted-actions-lambda-on-push` | `push` | same, own file | same | `…/rosa-trusted-actions-lambda:{{revision}}` | same | same | `.tekton/rosa-trusted-actions-lambda-push.yaml:L20-L48`, `.tekton/rosa-trusted-actions-lambda-push.yaml:L599` |
| `rosa-boundary-on-pull-request` / `-on-push` | `pull_request` / `push` | `Containerfile`, `entrypoint.sh`, `.containerignore`, `build/`, `skel/`, four `utils/` files, **`components/trusted-actions/(cmd/rta/|internal/|go.(mod|sum)|VERSION)`**, `.tekton/rosa-boundary-` | `.` / `Containerfile` | `…/rosa-boundary:…` | `rosa-boundary` / `rosa-boundary` | `build-pipeline-rosa-boundary` | `.tekton/rosa-boundary-pull-request.yaml:L19-L35`, `.tekton/rosa-boundary-push.yaml:L18-L50`, `.tekton/rosa-boundary-push.yaml:L607` |

Cross-effects: a change limited to `components/trusted-actions/internal/store/` matches the TA server pipeline, the TA Lambda pipeline **and** the Boundary image pipeline; a change limited to Boundary paths matches no TA pipeline; a change to `components/trusted-actions/terraform/` or `docs/` matches only the TA server image pipeline (it is under `components/trusted-actions/***`).

### 11.5 Monorepo boundary facts

| Fact | Cite |
|---|---|
| Two Go modules with different module paths; both `go 1.27.4`. | `components/trusted-actions/go.mod:L1-L3`, `go.mod:L1-L3` |
| Root pre-commit excludes the component from one hook, scopes another to it, and adds `trusted-actions-go-build` (`cd components/trusted-actions && go build ./...`). | `.pre-commit-config.yaml:L39`, `.pre-commit-config.yaml:L45`, `.pre-commit-config.yaml:L55-L59` |
| Root `OWNERS`: catch-all filter `'.*'` with nine approvers; a second filter only adds label `component/boundary` for `cmd/rosa-boundary/`, `internal/`, `lambda/`, `deploy/regional/`, `hcp-terraform/rosa-boundary/`. | `OWNERS:L4-L15`, `OWNERS:L28-L30` |
| `components/trusted-actions/OWNERS`: 14 approvers, label `component/trusted-actions`. | `components/trusted-actions/OWNERS:L1-L15`, `components/trusted-actions/OWNERS:L46-L47` |
| `hcp-terraform/rosa-trusted-actions/OWNERS`: 9 approvers (a subset of the component list), same label. | `hcp-terraform/rosa-trusted-actions/OWNERS:L1-L10`, `hcp-terraform/rosa-trusted-actions/OWNERS:L31-L32` |
| `.tekton/OWNERS`: filter `^rosa-boundary-.*\.yaml$|^OWNERS$` (7 approvers, no label) and filter `^rosa-trusted-actions-.*\.yaml$` (9 approvers, label `component/trusted-actions`). | `.tekton/OWNERS:L7-L15`, `.tekton/OWNERS:L24-L46` |
| Renovate: Tekton manager is limited to `rosa-trusted-actions-*.yaml`; Dockerfile manager covers the TA `Containerfile` and the root `Containerfile` (not `cmd/db-bootstrap-orchestrator/Containerfile`). | `renovate.json:L14-L19` |
| No Renovate rule pins or updates an `rta` or "rosa-trusted-actions" image digest for the Boundary image; `rta` is compiled from the same checkout. | `Containerfile:L354-L356`, `Containerfile:L445-L446` |

---

## 12. Drift

| # | Doc | Doc says | Source says |
|---|---|---|---|
| D-1 | `openwiki/infrastructure/trusted-actions-deployment.md:L428-L434` | "Current regional Terraform deploys SQLite, not either Postgres path"; the task definition hardcodes `DATABASE_URL` and sets no `ROSA_TA_DB_*`. | Both paths are declared and selected by `enable_aurora`; the stage workspaces set it true (`components/trusted-actions/terraform/regional/ecs.tf:L37-L44`, `hcp-terraform/rosa-trusted-actions/main.tf:L357-L358`). |
| D-2 | `openwiki/infrastructure/trusted-actions-deployment.md:L440-L446` | The `ecs_task` and `aurora` security groups are referenced by nothing; no `aws_rds_cluster` exists. | `aws_rds_cluster.main` exists and uses the `aurora` group; the Fargate service and the Lambda use `ecs_task` (`components/trusted-actions/terraform/regional/rds.tf:L23-L38`, `components/trusted-actions/terraform/regional/ecs.tf:L214`, `components/trusted-actions/terraform/regional/bootstrap.tf:L144`). |
| D-3 | `openwiki/infrastructure/trusted-actions-deployment.md:L447-L449` | Target group is `target_type = "instance"`. | Conditional: `ip` when Aurora (`components/trusted-actions/terraform/regional/alb.tf:L27`). |
| D-4 | `openwiki/infrastructure/hcp-terraform-workspaces.md:L172-L176` | The TA map "declares three workspace entries" and all three set auto-apply true; its line references (L120-L126, L249-L255) point at the old layout. | Five entries; the two prod entries set both flags false (`hcp-terraform/rosa-trusted-actions/main.tf:L652-L657`, `hcp-terraform/rosa-trusted-actions/main.tf:L724-L728`). |
| D-5 | `openwiki/architecture/monorepo-and-trusted-actions.md:L327-L329` | `main.tf` configures global, stage and stage-us-west-2. | Also `rosa-trusted-actions-prod-global` and `rosa-trusted-actions-prod-us-east-1` (cites as D-4). |
| D-6 | `openwiki/architecture/monorepo-and-trusted-actions.md:L166-L168` | `rta-builder` base is `hi/go:1.27.4@sha256:63e19…`. | `hi/go:1.27.5@sha256:f7b33…` (`Containerfile:L358`). |
| D-7 | `openwiki/architecture/monorepo-and-trusted-actions.md:L215-L218` | Root `OWNERS` lists `jhjaggars`. | Root `OWNERS` does not; he appears only in `.tekton/OWNERS` (`OWNERS:L6-L15`, `.tekton/OWNERS:L10`). |
| D-8 | `openwiki/architecture/monorepo-and-trusted-actions.md:L231-L233` | The Boundary filter in `.tekton/OWNERS` covers `create-investigation-lambda-*.yaml`. | The filter is `^rosa-boundary-.*\.yaml$|^OWNERS$`; no such pipeline file exists in `.tekton/` (`.tekton/OWNERS:L7`). |
| D-9 | `openwiki/architecture/monorepo-and-trusted-actions.md:L300-L303` | The Lambda image uses a Hummingbird base that is "not the component's main Containerfile's base image". | Both pin the same `hi/core-runtime` digest (`components/trusted-actions/Containerfile:L12`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile:L40`). |
| D-10 | `components/trusted-actions/docs/deployment.md:L170-L173` | `db_bootstrap_lambda_image` must be pinned on every workspace that owns the orchestrator, "including `rosa-trusted-actions-global`". | The global root declares no such variable and no Lambda function; the workspace definition nevertheless sets it (`components/trusted-actions/terraform/global/variables.tf:L1-L89`, `hcp-terraform/rosa-trusted-actions/main.tf:L106-L111`). |
| D-11 | `components/trusted-actions/docs/deployment.md:L9-L10` | Global root = "task execution role, audit-log roles"; regional root = "ECS Fargate, Aurora PostgreSQL". | Global also declares the EC2 instance role/profile, the SQLite-path task role and an ECR repository; the regional shape is conditional (`components/trusted-actions/terraform/global/iam.tf:L57-L75`, `components/trusted-actions/terraform/global/iam.tf:L122-L125`, `components/trusted-actions/terraform/global/ecr-lambda.tf:L35-L39`). |
| D-12 | `docs/trusted-actions-monorepo-migration.md:L19` | Konflux pipelines are `.tekton/rosa-trusted-actions-{pull-request,push}.yaml`. | Two more exist: `rosa-trusted-actions-lambda-{pull-request,push}.yaml` (`.tekton/rosa-trusted-actions-lambda-push.yaml:L32`). The document declares itself a 2026-11-11 snapshot. |
| D-13 | Source comment `components/trusted-actions/terraform/global/ecr-lambda.tf:L6-L9` | Names `.tekton/create-investigation-lambda-push.yaml`. | That file does not exist; `.tekton/` holds six files, none for create-investigation. |
| D-14 | Source comment `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L71-L74` | Refers to `lifecycle.ignore_changes` on `aws_secretsmanager_secret_version.app`. | The resource has no `lifecycle` block (`components/trusted-actions/terraform/global/secrets.tf:L7-L14`). |
| D-15 | Source comment `components/trusted-actions/terraform/regional/rds.tf:L72-L73` | The bootstrap execution role is in `iam.tf`. | It is in `bootstrap.tf` (`components/trusted-actions/terraform/regional/bootstrap.tf:L44-L48`). |
| D-16 | Source comments `components/trusted-actions/terraform/regional/vpc.tf:L58` and variable description `components/trusted-actions/terraform/regional/variables.tf:L93-L96` | "Public subnets — ALB"; `task_cpu` described without condition. | The ALB is internal and placed in the private subnets (`components/trusted-actions/terraform/regional/alb.tf:L3-L9`). |
| D-17 | `hcp-terraform/rosa-trusted-actions/main.tf:L108-L110` and `:L370-L372` descriptions | "Replace the placeholder with a valid @sha256 digest before applying." | The committed value is already a full digest reference. |
| D-18 | `docs/architecture/domain-taxonomy.md:L87` | *Global* is "not shared resources or Terraform state". | Confirmed in the sense intended (TA roots share no state with Boundary roots: A-TI-21). Wording caveat: within TA, the global workspace's state **is** read by regional workspaces (`components/trusted-actions/terraform/regional/remote_state.tf:L12-L21`, `hcp-terraform/rosa-trusted-actions/main.tf:L47-L50`), and global IAM roles are used by every region. |

**Taxonomy claims in this domain that source confirms:** "TA's global and regional roots belong to TA" (`hcp-terraform/rosa-trusted-actions/main.tf:L43`, `hcp-terraform/rosa-trusted-actions/main.tf:L131`); "Separate Konflux pipelines build component images" (11.4), with the caveat in A-TI-25; "An operator can invoke `rta` from a Boundary shell" (`Containerfile:L446`, `deploy/regional/ecs.tf:L169-L176`); the execution request schema has `target_cluster`, `audit_reference_link`, `params`, `force`, `dry_run` and no Boundary identifier (`components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L1-L32`).

---

## 13. Disposition of previous open questions

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-IN-2 / OQ-TA-9 | Task role's `s3:PutObject` and `cloudwatch:PutMetricData` (and S3 settings) have no caller; reserved for a real audit logger? | **Still-true** for the facts: grants are now declared twice (global and regional task roles) and still have no Go caller; `ROSA_TA_S3_BUCKET`/`ROSA_TA_S3_KEY_PREFIX` are parsed and unused. One correction: `s3:GetObject` is used by `config-init`. The intent ("reserved for the real audit logger") remains **Not-re-verifiable-from-source**; carried as [maintainer-stated 2026-11-09] conjecture. | `components/trusted-actions/terraform/regional/iam.tf:L35-L50`, `components/trusted-actions/go.mod:L6-L17`, `components/trusted-actions/internal/config/config.go:L267-L268`, `components/trusted-actions/terraform/regional/ecs.tf:L117` |
| OQ-IN-4 | Placeholder security groups (`ecs_task`, `aurora`) referenced by nothing | **Changed.** `aurora` is now conditional and attached to the Aurora cluster. `ecs_task` is unconditional: attached to the Fargate service and the Lambda when `enable_aurora` is true, attached to nothing when false (the prod default as committed). | `components/trusted-actions/terraform/regional/security_groups.tf:L71-L74`, `components/trusted-actions/terraform/regional/security_groups.tf:L92-L93`, `components/trusted-actions/terraform/regional/rds.tf:L38`, `components/trusted-actions/terraform/regional/ecs.tf:L210-L215` |
| OQ-IN-6 | TA workspace bindings and co-location in the Boundary staging VPC | **Resolved-in-source** for declarations: five workspaces bound to `openshift-online/rosa-boundary` and the component roots; each regional workspace is given a VPC ID and two subnet IDs, attributed to Boundary's network by comments. Whether those IDs are Boundary's VPCs and what is live is **Not-re-verifiable-from-source**. | `hcp-terraform/rosa-trusted-actions/main.tf:L43-L45`, `hcp-terraform/rosa-trusted-actions/main.tf:L158-L164`, `hcp-terraform/rosa-trusted-actions/main.tf:L390-L394`, `hcp-terraform/rosa-trusted-actions/main.tf:L721-L722` |
| OQ-IN-7 | Mock audit logger in production | **Still-true.** The server constructs `audit.NewMockLogger`; the TODO for a persistent per-action audit backend remains; the Terraform comment repeats that per-action audit records exist only as log lines. "A real logger is intended and not yet written" carried as [maintainer-stated 2026-11-09]; source does not contradict it. | `components/trusted-actions/cmd/server/main.go:L243-L255`, `components/trusted-actions/terraform/regional/ecs.tf:L159-L161` |
| (old inventory A.4/A.5 claims) | TA regional is EC2 + SQLite only; three workspaces; renovate-pinned TA digests | **Changed**: dual-path root, five workspaces, two more pipelines, Lambda + DynamoDB + ECR + Aurora added; see 4 and 11. | `components/trusted-actions/terraform/regional/variables.tf:L249-L255` |

---

## 14. Open questions

| ID | Question | Why source cannot settle it |
|---|---|---|
| Q-TI-1 | Boundary **prod** regional workspaces receive `rta_server_url = https://rosa-trusted-actions.dev0.rosav1.devshift.net` (the stage name), while the TA prod workspaces declare `internal_fqdn = rosa-trusted-actions.rosav1.devshift.net` and create a private zone of that name. Is the prod `RTA_SERVER` meant to be the stage hostname? | Source-internal inconsistency: `hcp-terraform/rosa-boundary/main.tf:L19` (one shared local, asserted by `tests/unit/test_rta_server_workspace.py:L17-L29`) versus `hcp-terraform/rosa-trusted-actions/main.tf:L909-L910`. The test checks only the stage names (`tests/unit/test_rta_server_workspace.py:L37`). |
| Q-TI-2 | Which data store and compute model is live in each environment? Committed definitions say Aurora/Fargate for stage and SQLite/EC2 (by default) for prod, with prod on manual apply and no `container_image`. | Live HCP variables and runs are outside the repository (`hcp-terraform/rosa-trusted-actions/main.tf:L654-L657`, `hcp-terraform/rosa-trusted-actions/main.tf:L726`). |
| Q-TI-3 | Are the VPC and subnet IDs given to TA regional workspaces outputs of Boundary's `deploy/network` workspaces, and does anything keep them in step? | Hard-coded literals; no remote-state or data lookup links them (`hcp-terraform/rosa-trusted-actions/main.tf:L158-L164`, `hcp-terraform/rosa-trusted-actions/main.tf:L423-L429`, `hcp-terraform/rosa-trusted-actions/main.tf:L759-L765`). |
| Q-TI-4 | Why does the stage global workspace set `db_bootstrap_lambda_image` when the global root does not declare it? Is a declaration missing, or is the variable stray? | `hcp-terraform/rosa-trusted-actions/main.tf:L106-L111` versus `components/trusted-actions/terraform/global/variables.tf:L1-L89`; `components/trusted-actions/docs/deployment.md:L170-L173` treats it as required. |
| Q-TI-5 | What are the unused task-role grants and the unused `ROSA_TA_S3_*` / `ROSA_TA_ALLOWED_ACCOUNTS` settings for (A-TI-9, A-TI-10)? | No consumer in source; intent only as maintainer conjecture. |
| Q-TI-6 | Where is the TA meta-workspace's own state and which branch do the workspaces track? | No `cloud`/`backend` block in `hcp-terraform/rosa-trusted-actions/`; no branch attribute in any workspace entry (`hcp-terraform/rosa-trusted-actions/main.tf:L1-L13`, `hcp-terraform/rosa-trusted-actions/main.tf:L39-L46`). Settled by the external module and tenant bootstrap. |
| Q-TI-7 | What does the apply role `hcp-tf-rosa-trusted-actions-apply` actually hold? The workspace description says `AdministratorAccess` (module default) and calls the Lambda permission "documentation-of-intent more than a gate". | The role is created by the external `aws-dynamic-creds/tfe` module (`hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L25-L27`, `hcp-terraform/rosa-trusted-actions/main.tf:L381-L384`). |
| Q-TI-8 | How does the Lambda image get from quay to ECR, and is a prod path defined? The Terraform names an "approved Konflux release" to `us-east-1` and replication to `us-west-2`; the prod workspace leaves the image empty. | Release configuration is in `konflux-release-data` (`components/trusted-actions/terraform/regional/bootstrap.tf:L124-L127`, `hcp-terraform/rosa-trusted-actions/main.tf:L950-L953`). |
| Q-TI-9 | Who reads the `audit-logs/` objects, and is indefinite retention with Glacier transition (no expiration rule) intended in stage where `enable_worm` is unset? | No reader role, replication or expiration is declared (`components/trusted-actions/terraform/regional/s3.tf:L86-L115`). |
| Q-TI-10 | Is the SQLite/EC2 path still exercised anywhere? No Terraform test renders it, and the regional tfvars carries deletion approvals for its legacy unindexed addresses. | `components/trusted-actions/terraform/regional/tests/db-bootstrap.tftest.hcl:L95`, `components/trusted-actions/terraform/regional/terraform.auto.tfvars:L16-L31`, `components/trusted-actions/terraform/global/terraform.auto.tfvars:L1-L3`. |
| Q-TI-11 | Do Prow/Tide treat the nested `OWNERS` files as additive, and are the `konflux-nudge-gate` contexts actually required? | Enforcement lives in `openshift/release` (`.github/workflows/konflux-nudge-gate.yml:L17-L23`). |
