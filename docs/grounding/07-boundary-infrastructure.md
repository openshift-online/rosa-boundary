# Grounding 07 — Boundary infrastructure inventory (declared resources and their runtime actors)

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = the working tree.
- **Date:** 2026-12-13.
- **Sources read (in full unless noted):** `deploy/account/*.tf`, `deploy/account/modules/shared-iam/*.tf`, `deploy/network/*.tf`, `deploy/regional/*.tf` (IAM statement bodies in `iam.tf`, `iam-content.tf`, `iam-content-files.tf`, `s3-content.tf` skimmed: headers, names, conditions on resources), `deploy/regional/terraform.auto.tfvars`, `deploy/regional/Makefile`, `deploy/modules/pagerduty-intake/*.tf`, `deploy/modules/pagerduty-create-investigation/*.tf`, test names in `deploy/**/tests/*.tftest.hcl`, `hcp-terraform/rosa-boundary/*`, `hcp-terraform/aws-creds/*/*`, `.tekton/rosa-boundary-*.yaml` (headers and task list), `.tekton/rosa-trusted-actions-*.yaml` (headers only), `.github/workflows/*.yml`, `dashboards/README.md`; for the runtime-only table: `lambda/common/investigation_store.py`, `lambda/create-investigation/handler.py` (selected ranges), `entrypoint.sh` (S3 path lines), `internal/config/profiles.go`, `internal/lambda/client.go`. Hints only: `deploy/regional/README.md`, `docs/staging-deployment.md`, `docs/architecture/overview.md`, `docs/architecture/domain-taxonomy.md`, `openwiki/infrastructure/{regional-runtime,hcp-terraform-workspaces}.md`.
- Old grounding used only as an open-question checklist (`old/00-parent.md`, `old/03-id2.md`; `old/14-in1.md` and `old/16-in3.md` carry no OQ text of their own).

## 1. Scope

**In:** every `resource`/`data`/`module`/`removed`/`moved`/`import` block in the Boundary Terraform roots `deploy/account/`, `deploy/network/`, `deploy/regional/` and modules `deploy/account/modules/shared-iam`, `deploy/modules/pagerduty-intake`, `deploy/modules/pagerduty-create-investigation`; root variables and outputs; cross-root handoffs; HCP Terraform workspace definitions for Boundary and the AWS dynamic-credentials roots; named accounts/regions/environments; schedules; Lambda packaging; ECR; Boundary build pipelines and GitHub workflows (summary); dashboards; resource kinds created only at runtime.

**Out (owner domain):** IAM statement semantics — 01 human roles (`sre-shared`, `lambda-invoker`, OIDC trust), 02 create-investigation Lambda, 03 reapers (reap-tasks, reap-investigations/finalizer), 04 task/execution roles and published content, 05 audit bucket, KMS and S3 policies. Trusted Actions Terraform (`components/trusted-actions/terraform/*`, `hcp-terraform/rosa-trusted-actions/`) is owned by the TA inventory domain; it appears here only where a Boundary root names it.

This file asserts no live state: workspace values are "the workspace definition sets X".

## 2. Vocabulary

Aligned with `docs/architecture/domain-taxonomy.md` (a doc; source cites given).

| Term | Meaning in source | Synonyms / legacy names | Defining cite |
|---|---|---|---|
| account root | Terraform root for account-global identities, OIDC providers, budget, model agreements, Lambda ECR source + registry replication | "account-wide", "account workspace"; taxonomy: "account-wide trust" | `deploy/account/main.tf:L12-L13`, `deploy/account/main.tf:L40-L43` |
| network root | Terraform root for one VPC per region | "Network A/B", "Region A/B network" | `deploy/network/vpc.tf:L1-L9` |
| regional root | Terraform root for one region's runtime (ECS, EFS, Lambdas, S3, KMS, logs) plus inline grants on account-owned roles | "regional workspace", "regional stack" | `deploy/regional/account-iam.tf:L1-L2`, `deploy/regional/iam.tf:L1-L3` |
| `stage` (variable) | Environment name embedded in every resource name; allowed `dev`, `stage`, `prod` | taxonomy prose: "staging"/"production"; CLI config key `environment` | `deploy/regional/variables.tf:L116-L125`, `internal/config/profiles.go:L332` |
| `project` | Name prefix, default `rosa-boundary` | — | `deploy/regional/variables.tf:L110-L114` |
| legacy policy region | The one region whose inline policy names carry no `-<region>` suffix | "Region A", "legacy owner" | `deploy/regional/account-iam.tf:L5-L7` |
| role name prefix | Prefix of all account-owned role names; empty → `<project>-<stage>` | `account_role_name_prefix` (regional), `role_name_prefix` (account) | `deploy/account/main.tf:L36-L38`, `deploy/regional/account-iam.tf:L4` |
| ECS cluster | `aws_ecs_cluster.main`, hosts session tasks. Not the **target cluster** (`cluster_id`, the ROSA cluster) | env `ECS_CLUSTER`, CLI `ecs_cluster_name` | `deploy/regional/ecs.tf:L2-L3`, `deploy/regional/lambda-create-investigation.tf:L39` |
| session (ECS task) | One Fargate task; Terraform uses "task" in names (`task_definition`, `reap-tasks`), descriptions use "session" | "task" (legacy/AWS), taxonomy "Session (ECS task)" | `deploy/regional/lambda-reap-tasks.tf:L59`, `deploy/regional/lambda-create-investigation.tf:L81` |
| base task definition | Terraform-declared family `<project>-<stage>`; per-session families are derived from it at runtime | "task definition" | `deploy/regional/ecs.tf:L62-L63`, `lambda/create-investigation/handler.py:L590` |
| shell | ECS Exec connection; in Terraform visible only as the `ssm-sessions` log group and `execute_command_configuration` | AWS "SSM session" (**two meanings of "session"**: Boundary session = ECS task; SSM session = shell) | `deploy/regional/ecs.tf:L11-L19`, `deploy/regional/ecs.tf:L34-L35` |
| task reaper | Lambda `<project>-<stage>-reap-tasks` | "reaper" (**two meanings**: outputs `reaper_lambda_function_*` mean reap-tasks; `aws_efs_access_point.reaper` and `aws_security_group.reaper_lambda` belong to reap-investigations) | `deploy/regional/outputs.tf:L131-L138`, `deploy/regional/lambda-reap-investigations.tf:L185-L211` |
| investigation reaper / finalizer | Lambda `<project>-<stage>-reap-investigations` | "reaper", "finalizer" | `deploy/regional/lambda-reap-investigations.tf:L248-L251` |
| audit bucket | `aws_s3_bucket.audit`, Object-Lock bucket | env `S3_AUDIT_BUCKET`, output `bucket_name` | `deploy/regional/s3.tf:L1-L5`, `deploy/regional/outputs.tf:L1-L3` |
| content bucket | `aws_s3_bucket.content`, published SRE content, separate from audit | "published content" | `deploy/regional/s3-content.tf:L1-L6`, `deploy/regional/s3-content.tf:L62-L63` |
| "keycloak" (identifier) | Name of the primary external OIDC provider resource/variables; no Keycloak server is declared | "OIDC provider", "EmployeeIDP" (workspace value) | `deploy/account/oidc.tf:L2-L4`, `hcp-terraform/rosa-boundary/main.tf:L279-L281` |
| meta workspace (L2) | HCP workspace `meta-rosa-rosa-boundary` that declares the workload workspaces | "L2 map" (openwiki) | `hcp-terraform/rosa-boundary/cloud.tf:L1-L8` |
| workload workspace (L3) | One HCP workspace per (account, root, region) | "L3" (openwiki) | `hcp-terraform/rosa-boundary/main.tf:L58-L66` |
| Boundary deployment | Taxonomy term for an installed instance in an account, environment and region; in source = one regional root state + its account/network roots | — | `docs/architecture/domain-taxonomy.md:L86`, `deploy/regional/main.tf:L73-L82` |
| profile | CLI-side named settings selecting a deployment (`account_id`, `environment`, `aws_region`, `lambda_function_name`, role ARNs, …) | — | `internal/config/profiles.go:L330-L345` |

## 3. Actors and principals

Only principals that Terraform declares or that touch declared resources. Statement semantics → owner domains.

| Actor | Identity / credential | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| CLI user (SRE) as **lambda-invoker** | role `<prefix>-lambda-invoker` | `sts:AssumeRoleWithWebIdentity` via external OIDC provider | `max_session_duration = 3600` | `deploy/account/modules/shared-iam/lambda-invoker.tf:L9-L24` |
| CLI user (SRE) as **sre-shared** | role `<prefix>-sre-shared` with session tags | `sts:AssumeRoleWithWebIdentity` + `sts:TagSession` | `max_session_duration = var.oidc_session_duration` (default 3600; module bound 3600–43200) | `deploy/account/modules/shared-iam/oidc.tf:L19-L36`, `deploy/account/modules/shared-iam/variables.tf:L13-L19` |
| create-investigation Lambda | role `<prefix>-create-investigation-lambda` | Lambda service assume | function timeout 300 s | `deploy/account/modules/shared-iam/lambda-create-investigation.tf:L2-L9`, `deploy/regional/lambda-create-investigation.tf:L82-L89` |
| reap-tasks Lambda | role `<prefix>-reap-tasks-lambda` | Lambda service assume | timeout 120 s | `deploy/account/modules/shared-iam/lambda-reap-tasks.tf:L2-L9`, `deploy/regional/lambda-reap-tasks.tf:L60-L64` |
| reap-investigations Lambda (finalizer) | role `<prefix>-reap-investigations-lambda` | Lambda service assume | timeout 300 s, reserved concurrency 1 | `deploy/account/modules/shared-iam/lambda-reap-investigations.tf:L2-L9`, `deploy/regional/lambda-reap-investigations.tf:L252-L264` |
| PagerDuty creator Lambda | role `<name[0:32]>-<sha256(name)[0:8]>-<region>` | Lambda service assume | timeout 30 s, reserved concurrency 1 | `deploy/modules/pagerduty-create-investigation/main.tf:L39-L49`, `deploy/modules/pagerduty-create-investigation/main.tf:L135-L141` |
| PagerDuty intake Lambda | role, same naming scheme | Lambda service assume | timeout `var.timeout_seconds` (90) | `deploy/modules/pagerduty-intake/main.tf:L103-L113`, `deploy/modules/pagerduty-intake/variables.tf:L60-L63` |
| ECS task (session workload) | role `<prefix>-task-role` | `ecs-tasks.amazonaws.com` assume | task lifetime | `deploy/account/modules/shared-iam/iam.tf:L23-L30`, `deploy/regional/ecs.tf:L69` |
| ECS agent / Fargate | role `<prefix>-execution-role` + `AmazonECSTaskExecutionRolePolicy` | `ecs-tasks.amazonaws.com` assume | task start | `deploy/account/modules/shared-iam/iam.tf:L11-L22`, `deploy/regional/ecs.tf:L68` |
| EventBridge scheduler/rules | service principal `events.amazonaws.com` scoped by `source_arn` | resource-based Lambda permission / SQS queue policy | n/a | `deploy/regional/lambda-reap-tasks.tf:L98-L104`, `deploy/modules/pagerduty-intake/main.tf:L65-L70` |
| Bedrock logging service | role `<prefix>-bedrock-invocation-logging` | `bedrock.amazonaws.com` with `aws:SourceAccount` + `aws:SourceArn` | n/a | `deploy/account/modules/shared-iam/bedrock-logging.tf:L12-L25` |
| S3 replication (audit) | role `<prefix>-s3-replication-role` (optional) | `s3.amazonaws.com` | n/a | `deploy/account/modules/shared-iam/iam.tf:L2-L10` |
| S3 replication (content) | role `<prefix>-content-replication-role` | `s3.amazonaws.com` | n/a | `deploy/account/modules/shared-iam/content-publishing.tf:L78-L84` |
| S3 Files service | role `<project>-<stage>-content-files-<region>` | `elasticfilesystem.amazonaws.com` with source account/ARN conditions | n/a | `deploy/regional/iam-content-files.tf:L3-L18` |
| External content publisher (GitHub Actions in another repository) | role `<prefix>-publisher-<key>` | `sts:AssumeRoleWithWebIdentity` via GitHub OIDC provider; `aud = sts.amazonaws.com`, `sub = repo:<repository>:ref:refs/heads/<branch>` | `max_session_duration` default 3600 | `deploy/account/modules/shared-iam/content-publishing.tf:L38-L57`, `deploy/account/github-oidc.tf:L31` |
| External metrics collector | role `<prefix>-metrics-read` (optional) | `sts:AssumeRole` from allow-listed role ARNs | default 3600 | `deploy/account/modules/shared-iam/metrics-read.tf:L18-L31` |
| HCP Terraform workspace run | plan/apply IAM roles from private module `aws-dynamic-creds/tfe` v0.0.15 (roles not declared in this repo) | HCP dynamic credentials (variable set) | per run | `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L25-L46`, `hcp-terraform/rosa-boundary/main.tf:L66` |
| Konflux build | Kubernetes service account `build-pipeline-rosa-boundary` in namespace `rosa-tenant` | Pipelines-as-Code | per PipelineRun | `.tekton/rosa-boundary-push.yaml:L35`, `.tekton/rosa-boundary-push.yaml:L607` |
| PagerDuty (external service) | EventBridge partner event source `aws.partner/pagerduty.com/...` | partner bus | n/a | `deploy/regional/pagerduty-intake.tf:L14`, `deploy/regional/pagerduty-intake.tf:L19-L22` |

## 4. Entities and identifiers (declared-resource inventory)

Column "Runtime actor" = who reads / writes / assumes the resource once it exists. `[TF]` = only Terraform touches it. Name patterns use `P` = `var.project`, `S` = `var.stage`, `R` = region, `A` = account ID, `PFX` = role name prefix.

### 4.1 `deploy/account/` root

| Address | Kind | Name pattern | Condition (variable, default) | Runtime actor | Cite |
|---|---|---|---|---|---|
| `aws_iam_openid_connect_provider.keycloak` | IAM OIDC provider | url `var.keycloak_issuer_url`; tag Name `P-S-keycloak-oidc`; `client_id_list = [oidc_client_id]` | always | STS validates CLI users' web-identity tokens; referenced as `Federated` principal of `sre-shared` and `lambda-invoker`; ARN passed to create-investigation as `OIDC_PROVIDER_ARN` | `deploy/account/oidc.tf:L2-L11`, `deploy/regional/lambda-create-investigation.tf:L38` |
| `aws_iam_openid_connect_provider.stage_keycloak[0]` | IAM OIDC provider | tag Name `P-S-stage-oidc` | `stage_keycloak_issuer_url != ""` (default `""`) | as above (extra trust statement) | `deploy/account/oidc.tf:L13-L31` |
| `aws_iam_openid_connect_provider.prod_keycloak[0]` | IAM OIDC provider | tag Name `P-S-prod-oidc` | `prod_keycloak_issuer_url != ""` (default `""`) | as above | `deploy/account/oidc.tf:L33-L51` |
| `aws_iam_openid_connect_provider.github_actions[0]` | IAM OIDC provider | url `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`, tag Name `P-S-github-actions-oidc` | `create_github_actions_oidc_provider` (default `true`) | STS validates GitHub Actions tokens for publisher roles | `deploy/account/github-oidc.tf:L48-L55`, `deploy/account/github-oidc.tf:L22` |
| `data.aws_iam_openid_connect_provider.github_actions[0]` | data lookup | by issuer URL | `!create_github_actions_oidc_provider` | [TF] | `deploy/account/github-oidc.tf:L60-L63` |
| `import` → `github_actions[0]` | import block | id `arn:<partition>:iam::A:oidc-provider/token.actions.githubusercontent.com` | `create_github_actions_oidc_provider && adopt_existing_resources` (default `false`) | [TF] | `deploy/account/github-oidc.tf:L68-L72` |
| `aws_ecr_repository.create_investigation_lambda_source[0]` | ECR repo | `P/create-investigation-lambda`, `IMMUTABLE`, AES256, scan-on-push, `force_delete=false` | `enable_lambda_ecr_source` (default `false`) | No declared reader: the create-investigation function is `package_type = "Zip"`; openwiki describes it as rollback-image storage (hint) | `deploy/account/ecr-lambda.tf:L4-L20`, `deploy/regional/lambda-create-investigation.tf:L78` |
| `aws_ecr_lifecycle_policy.create_investigation_lambda_source[0]` | ECR lifecycle | expire tagged images > 90 days since push | same | ECR service | `deploy/account/ecr-lambda.tf:L23-L40` |
| `aws_ecr_replication_configuration.create_investigation_lambda[0]` | ECR registry replication (registry singleton) | destinations = `replication.destinations` keys (or legacy `lambda_ecr_replication_regions`); `PREFIX_MATCH` filters `P/create-investigation-lambda` and `rosa-trusted-actions/rosa-trusted-actions-lambda` | `length(local.replication_regions) > 0`; precondition `enable_lambda_ecr_source` | ECR service; also replicates the TA Lambda repo (cross-component) | `deploy/account/ecr-lambda.tf:L46-L62`, `deploy/account/ecr-lambda.tf:L64-L95` |
| `aws_budgets_budget.bedrock` | Budget | `P-S-bedrock-monthly`, COST, monthly, filter Service = `Amazon Bedrock`, notifications at 50/80/100 % ACTUAL to one email | always | AWS Budgets → email subscriber; "notifications do not limit or stop inference" | `deploy/account/bedrock-budget.tf:L2-L4`, `deploy/account/bedrock-budget.tf:L5-L30` |
| `data.aws_bedrock_foundation_model_agreement_offers.approved[model]` | data | `offer_type = "PUBLIC"` | `for_each = bedrock_model_agreements` (default `{}`) | [TF] | `deploy/account/bedrock-model-agreements.tf:L7-L11` |
| `aws_bedrock_foundation_model_agreement.approved[model]` | Bedrock model agreement | key = foundation model ID, value = offer ID | same | Enables task-role Bedrock invocation of those models (account-wide entitlement) | `deploy/account/bedrock-model-agreements.tf:L19-L40` |
| `import` → `approved[model]` | import block | id = model ID | `adopt_existing_resources` | [TF] | `deploy/account/bedrock-model-agreements.tf:L13-L17` |
| `module.shared_iam` | module | see 4.2 | always | — | `deploy/account/main.tf:L42-L77` |
| `data.aws_partition.current` | data | — | always | [TF] | `deploy/account/main.tf:L25` |

### 4.2 `deploy/account/modules/shared-iam` (identities and trust only; no permissions except three AWS-managed attachments)

| Address | Role name | Trusted principal | Condition | One-line purpose | Owner domain | Cite |
|---|---|---|---|---|---|---|
| `aws_iam_role.sre_shared` | `PFX-sre-shared` | external OIDC provider(s), `aud` = client ID; optional `aws:RequestTag/uuid` allowlist (`enable_uuid_allowlist`, default `false`) and `aws:RequestTag/roles` = `required_oidc_role` (`enable_oidc_group_enforcement`, default `true`, role default `ai-sd-sre`) | always | Shared SRE role for ECS Exec/stop via ABAC | 01 | `deploy/account/modules/shared-iam/oidc.tf:L19-L50`, `deploy/account/variables.tf:L199-L214` |
| `aws_iam_role.lambda_invoker` | `PFX-lambda-invoker` | same federated trust and conditions | always | Invoke create-investigation | 01 | `deploy/account/modules/shared-iam/lambda-invoker.tf:L9-L38` |
| `aws_iam_role.create_investigation_lambda` + attachment `AWSLambdaBasicExecutionRole` | `PFX-create-investigation-lambda` | `lambda.amazonaws.com` | always | Execution role of create-investigation | 02 | `deploy/account/modules/shared-iam/lambda-create-investigation.tf:L2-L13` |
| `aws_iam_role.reap_tasks_lambda` + `AWSLambdaBasicExecutionRole` | `PFX-reap-tasks-lambda` | `lambda.amazonaws.com` | always | Execution role of reap-tasks | 03 | `deploy/account/modules/shared-iam/lambda-reap-tasks.tf:L2-L13` |
| `aws_iam_role.reap_investigations_lambda` + `AWSLambdaBasicExecutionRole` + `AWSLambdaVPCAccessExecutionRole` | `PFX-reap-investigations-lambda` | `lambda.amazonaws.com` | always | Execution role of the finalizer (VPC-attached) | 03 | `deploy/account/modules/shared-iam/lambda-reap-investigations.tf:L2-L19` |
| `aws_iam_role.execution` + `AmazonECSTaskExecutionRolePolicy` | `PFX-execution-role` | `ecs-tasks.amazonaws.com` | always | ECS agent: image pull, log driver, secret injection | 04 | `deploy/account/modules/shared-iam/iam.tf:L11-L22` |
| `aws_iam_role.task` | `PFX-task-role` | `ecs-tasks.amazonaws.com` | always | Session workload identity | 04 | `deploy/account/modules/shared-iam/iam.tf:L23-L30` |
| `aws_iam_role.s3_replication[0]` | `PFX-s3-replication-role` | `s3.amazonaws.com` (no condition) | `enable_s3_replication_role` (default `false`) | Audit bucket cross-account replication | 05 | `deploy/account/modules/shared-iam/iam.tf:L2-L10` |
| `aws_iam_role.bedrock_invocation_logging` | `PFX-bedrock-invocation-logging` | `bedrock.amazonaws.com`; `aws:SourceArn` list from `bedrock_logging_source_regions` (empty → `[legacy_role_tag_region]`) | always | Bedrock writes invocation logs | 05 | `deploy/account/modules/shared-iam/bedrock-logging.tf:L3-L25`, `deploy/account/main.tf:L48` |
| `aws_iam_role.metrics_read[0]` | `PFX-metrics-read` | allow-listed external role ARNs; precondition non-empty | `enable_metrics_read_role` (default `false`) | External CloudWatch metrics collector | 05 (observability) | `deploy/account/modules/shared-iam/metrics-read.tf:L18-L38` |
| `aws_iam_role.content_publisher[key]` | `PFX-publisher-<key>` | GitHub OIDC provider, `StringEquals` aud + exact `sub` | `for_each = content_publisher_sources` (default 3 sources: `ops-sop`, `managed-notifications`, `rosa-claude-plugins`) | External repo workflow publishes content | 04 | `deploy/account/modules/shared-iam/content-publishing.tf:L38-L57`, `deploy/account/variables.tf:L176-L187` |
| `aws_iam_role.content_replication` | `PFX-content-replication-role` | `s3.amazonaws.com` (no condition) | always | Content bucket replication | 04 | `deploy/account/modules/shared-iam/content-publishing.tf:L78-L89` |
| `data.aws_caller_identity.current`, `data.aws_partition.current` | data | — | always | [TF] | — | `deploy/account/modules/shared-iam/main.tf:L11-L12` |

All module roles are tagged `Project`, `Stage`, `Region = legacy_role_tag_region`, `ManagedBy = Terraform` (`deploy/account/modules/shared-iam/main.tf:L14-L20`).

### 4.3 `deploy/network/` root

| Address | Kind | Name pattern | Count | Runtime actor | Cite |
|---|---|---|---|---|---|
| `aws_vpc.main` | VPC | `P-S-vpc`, CIDR `var.vpc_cidr`, DNS support + hostnames | 1 | Fargate ENIs, EFS/S3 Files mount targets, Bedrock endpoint, finalizer Lambda ENIs (via `vpc_id` handed to regional) | `deploy/network/vpc.tf:L1-L9` |
| `aws_internet_gateway.main` | IGW | `P-S-igw` | 1 | NAT egress | `deploy/network/vpc.tf:L11-L17` |
| `aws_subnet.public[i]` | subnet | `P-S-public-<az>`, tag `Tier=public`, no public IP on launch | `length(availability_zones)` (default 2) | NAT gateways only | `deploy/network/vpc.tf:L21-L33` |
| `aws_route_table.public`, `aws_route.public_internet`, `aws_route_table_association.public[i]` | routing | `P-S-public-rt`, `0.0.0.0/0` → IGW | 1 / 1 / per AZ | — | `deploy/network/vpc.tf:L35-L54` |
| `aws_eip.nat[i]`, `aws_nat_gateway.main[i]` | EIP, NAT | `P-S-nat-eip[-<az>]`, `P-S-nat[-<az>]` | `nat_strategy == "one_per_az"` ? AZ count : 1 (default `single`) | Outbound path for tasks and finalizer Lambda (image pull from Quay, AWS APIs other than S3-gateway/Bedrock-runtime) | `deploy/network/main.tf:L31`, `deploy/network/vpc.tf:L58-L81` |
| `aws_subnet.private[i]` | subnet | `P-S-private-<az>`, `Tier=private` | per AZ | Session tasks, EFS mount targets, S3 Files mount targets, Bedrock endpoint ENIs, finalizer Lambda | `deploy/network/vpc.tf:L85-L97`, `deploy/network/outputs.tf:L21-L24` |
| `aws_route_table.private[i]`, `aws_route.private_nat[i]`, `aws_route_table_association.private[i]` | routing | `P-S-private-rt-<az>`, `0.0.0.0/0` → NAT | per AZ | — | `deploy/network/vpc.tf:L99-L122` |
| `aws_vpc_endpoint.s3` | Gateway endpoint | `P-S-s3-endpoint`, on private route tables | 1 | S3 traffic from tasks / finalizer | `deploy/network/vpc.tf:L126-L135` |
| `data.aws_region.current` | data | — | 1 | [TF] | `deploy/network/main.tf:L26` |

### 4.4 `deploy/regional/` root — lookups of account-owned objects

| Address | Looks up | Condition | Cite |
|---|---|---|---|
| `data.aws_iam_role.{execution,task,sre_shared,lambda_invoker,create_investigation_lambda,reap_tasks_lambda,reap_investigations_lambda,bedrock_invocation_logging}` | `<account_role_name_prefix>-<suffix>` by name | always | `deploy/regional/account-iam.tf:L10-L33` |
| `data.aws_iam_role.s3_replication[0]` | `…-s3-replication-role` | `audit_replication_bucket_arn != ""` (default `""`) | `deploy/regional/account-iam.tf:L34-L37` |
| `data.aws_iam_role.metrics_read[0]` | `…-metrics-read` | `enable_metrics_read_grant` (default `false`) | `deploy/regional/account-iam.tf:L40-L43` |
| `data.aws_iam_openid_connect_provider.keycloak` (+ `stage_keycloak[0]`, `prod_keycloak[0]`) | provider by issuer URL | always (+ URL non-empty) | `deploy/regional/account-iam.tf:L45-L55` |
| `data.aws_caller_identity.current`, `data.aws_region.current`, `data.aws_partition.current` | — | always | `deploy/regional/main.tf:L28-L30` |
| `data.aws_route_table.main`, `data.aws_route_tables.subnet[i]`, `data.aws_route_table.subnet[i]` + `check "subnet_outbound_routing"` | route tables of `subnet_ids`; check asserts a `0.0.0.0/0` route via NAT or IGW | per subnet | `deploy/regional/main.tf:L35-L70` |
| `data.aws_subnet.bedrock_runtime[id]` | each `subnet_ids` entry (reused for S3 Files AZ grouping) | `for_each = toset(subnet_ids)` | `deploy/regional/bedrock-endpoint.tf:L4-L7`, `deploy/regional/s3-files.tf:L24-L27` |
| `data.aws_kms_alias.content_s3` | `alias/aws/s3` (after bootstrap object) | always | `deploy/regional/s3-content.tf:L241-L245` |

### 4.5 `deploy/regional/` root — runtime resources

| Address | Kind | Name pattern | Condition | Runtime actor (read / write / assume) | Cite |
|---|---|---|---|---|---|
| `aws_ecs_cluster.main` | ECS cluster | `P-S`; Container Insights enabled; exec config `logging = "OVERRIDE"`, KMS key, encrypted CW log group | always | create-investigation `RunTask`/`StopTask`/`ListTasks`; reapers list/describe/stop; CLI as sre-shared `ExecuteCommand`/`StopTask`; EventBridge rule filters on its ARN | `deploy/regional/ecs.tf:L2-L23`, `deploy/regional/lambda-reap-tasks.tf:L35` |
| `aws_cloudwatch_log_group.rosa_boundary` | log group | `/ecs/P-S`, retention `log_retention_days` (default 7) | always | Written by ECS agent (awslogs, execution role); stream prefixes `rosa-boundary`, `kube-proxy`; read by CLI audit commands | `deploy/regional/ecs.tf:L26-L31`, `deploy/regional/ecs.tf:L202-L208` |
| `aws_cloudwatch_log_group.ssm_sessions` | log group | `/ecs/P-S/ssm-sessions`, retention `retention_days` (default 90), KMS `exec_session` | always | Written by SSM agent in task (task role); shell transcripts | `deploy/regional/ecs.tf:L34-L40`, `deploy/regional/iam.tf:L155-L174` |
| `aws_security_group.fargate` | SG | `P-S-fargate-sg`, no ingress, all egress | always | Attached to session tasks by create-investigation (`SECURITY_GROUP` env) | `deploy/regional/ecs.tf:L43-L59`, `deploy/regional/lambda-create-investigation.tf:L44` |
| `aws_ecs_task_definition.rosa_boundary` | task definition (base) | family `P-S`, FARGATE/awsvpc, cpu `container_cpu` (1024), memory `container_memory` (2048), ephemeral `task_ephemeral_storage_gib` (21); volumes `content-<key>` (S3 Files), `sre-home` (EFS via `aws_efs_access_point.sre`, IAM auth, transit encryption), `ocm-config`, `kubeconfig`, optional `proxy-tmp` | always; sidecar `kube-proxy` iff `enable_kube_proxy` (default `false`) | Read by create-investigation (`TASK_DEFINITION` = family) as the template for per-session families; family name read by finalizer (`TASK_DEFINITION_FAMILY`) | `deploy/regional/ecs.tf:L62-L117`, `deploy/regional/lambda-create-investigation.tf:L40`, `deploy/regional/lambda-reap-investigations.tf:L273` |
| `aws_kms_key.exec_session` + `aws_kms_alias.exec_session` | KMS | `alias/P-S-exec-session`, rotation on, 7-day deletion window | always | ECS Exec session encryption (task role, sre-shared), CloudWatch Logs for `ssm-sessions` | `deploy/regional/kms.tf:L2-L6`, `deploy/regional/kms.tf:L60-L63` |
| `aws_efs_file_system.sre_home` | EFS | tag Name `P-S-sre-home`, encrypted, bursting, IA after 30 days | always | Mounted by session tasks through per-investigation access points; mounted by finalizer at `/mnt/efs`; access points created on it by create-investigation and PagerDuty creator | `deploy/regional/efs.tf:L2-L14`, `deploy/regional/lambda-reap-investigations.tf:L287-L290` |
| `aws_security_group.efs` | SG | `P-S-efs-sg`, NFS 2049 from `fargate` SG and `reaper_lambda` SG | always | — | `deploy/regional/efs.tf:L17-L41` |
| `aws_efs_mount_target.sre_home[i]` | mount target | one per `subnet_ids` entry | `length(subnet_ids)` (≥ 2) | tasks, finalizer | `deploy/regional/efs.tf:L44-L50` |
| `aws_efs_access_point.sre` | EFS access point | `P-S-sre-access-point`, uid/gid 1000, path `/home/sre` | always | Referenced only by the base task definition's `sre-home` volume | `deploy/regional/efs.tf:L53-L74`, `deploy/regional/ecs.tf:L94-L97` |
| `aws_efs_access_point.reaper` | EFS access point | `P-S-reaper-access-point`, uid/gid 0, path `/` | always | Finalizer Lambda only (file-system policy denies the task role on it) | `deploy/regional/lambda-reap-investigations.tf:L185-L207`, `deploy/regional/efs.tf:L132-L148` |
| `aws_efs_file_system_policy.sre_home` | EFS resource policy | 3 statements (task via any AP; reaper via its AP; deny task on reaper AP) | always | → domains 03/04 | `deploy/regional/efs.tf:L76-L151` |
| `aws_security_group.reaper_lambda` | SG | `P-S-reaper-lambda-sg`, all egress | always | Finalizer Lambda ENIs | `deploy/regional/lambda-reap-investigations.tf:L210-L228` |
| `aws_cloudwatch_log_group.create_investigation_lambda` | log group | `/aws/lambda/P-S-create-investigation`, retention `log_retention_days` | always | Lambda runtime | `deploy/regional/lambda-create-investigation.tf:L4-L9` |
| `data.archive_file.create_investigation_lambda` | ZIP | `handler.py`, `investigation_store.py` (from `lambda/common/`), `close_requests.py` | always | [TF] | `deploy/regional/lambda-create-investigation.tf:L12-L30` |
| `aws_lambda_function.create_investigation` | Lambda (**ZIP**) | `P-S-create-investigation`, `python3.14`, `x86_64`, timeout 300, memory 256, Powertools layer `AWSLambdaPowertoolsPythonV3-python314-x86_64:<rev>` | always; precondition `powertools_layer_revision != null` and region ∈ {`us-east-1`,`us-west-2`} | Invoked by CLI as lambda-invoker (`lambda:InvokeFunction`) | `deploy/regional/lambda-create-investigation.tf:L77-L110`, `deploy/regional/iam.tf:L285-L293` |
| `aws_lambda_function_url.create_investigation` | Function URL | auth `AWS_IAM`; CORS `allow_origins = ["*"]`, methods `POST`, headers `content-type`, `x-oidc-token` | always | lambda-invoker (SigV4) | `deploy/regional/lambda-create-investigation.tf:L113-L131` |
| `aws_lambda_permission.create_investigation_url` | resource permission | `AllowFunctionURLInvoke`, `lambda:InvokeFunctionUrl`, principal = lambda-invoker role ARN | always | → 01 | `deploy/regional/lambda-create-investigation.tf:L134-L144` |
| `moved` ×2 | state moves | `create_investigation_image[0]` → `create_investigation_zip[0]` → `create_investigation` | — | [TF] | `deploy/regional/lambda-create-investigation.tf:L67-L75` |
| `aws_cloudwatch_log_group.reap_tasks_lambda` | log group | `/aws/lambda/P-S-reap-tasks` | always | Lambda runtime | `deploy/regional/lambda-reap-tasks.tf:L4-L9` |
| `data.archive_file.reap_tasks_lambda` | ZIP | `handler.py`, `task_observability.py` | always | [TF] | `deploy/regional/lambda-reap-tasks.tf:L12-L25` |
| `aws_lambda_function.reap_tasks` | Lambda (ZIP) | `P-S-reap-tasks`, `python3.14`, timeout 120, memory 128, env `ECS_CLUSTER`; not VPC-attached | always | EventBridge (two rules) | `deploy/regional/lambda-reap-tasks.tf:L56-L79` |
| `aws_cloudwatch_event_rule.task_lifecycle` + target + `aws_lambda_permission.task_lifecycle` | EventBridge rule (pattern) | `P-S-task-lifecycle`; `source=aws.ecs`, `detail-type=ECS Task State Change`, `clusterArn` = this cluster, `lastStatus` ∈ {`RUNNING`,`STOPPED`} | always | EventBridge → reap-tasks | `deploy/regional/lambda-reap-tasks.tf:L29-L53` |
| `aws_cloudwatch_event_rule.reap_tasks_schedule` + target `ReapTasksLambda` + `aws_lambda_permission.reap_tasks_eventbridge` | EventBridge schedule | `P-S-reap-tasks`, `rate(<reaper_schedule_minutes> minutes)` (default 15) | always | EventBridge → reap-tasks | `deploy/regional/lambda-reap-tasks.tf:L82-L104` |
| `aws_cloudwatch_log_group.reap_investigations_lambda` | log group | `/aws/lambda/P-S-reap-investigations` | always | Lambda runtime | `deploy/regional/lambda-reap-investigations.tf:L4-L9` |
| `data.archive_file.reap_investigations_lambda` | ZIP | whole `lambda/reap-investigations/` dir minus tests and caches | always | [TF] | `deploy/regional/lambda-reap-investigations.tf:L234-L245` |
| `aws_lambda_function.reap_investigations` | Lambda (ZIP) | `P-S-reap-investigations`, `python3.14`, timeout 300, memory 256, `reserved_concurrent_executions = 1`, VPC (`subnet_ids`, `reaper_lambda` SG), EFS mount `/mnt/efs` via `aws_efs_access_point.reaper` | always | EventBridge schedule | `deploy/regional/lambda-reap-investigations.tf:L248-L300` |
| `aws_cloudwatch_event_rule.reap_investigations_schedule` + target `ReapInvestigationsLambda` + permission | EventBridge schedule | `P-S-reap-investigations`, `rate(<investigation_reaper_schedule_hours> hours)` (default 8, min 2) | always | EventBridge → finalizer | `deploy/regional/lambda-reap-investigations.tf:L303-L325`, `deploy/regional/variables.tf:L389-L398` |
| `aws_s3_bucket.audit` (+ versioning, object-lock config, public-access block, SSE AES256 + bucket key, bucket policy `DenyNonTLS`, lifecycle `cleanup-old-versions`) | S3 | `A-P-S-R` | always; default-retention rule omitted iff `disable_audit_default_retention` (default `false`, only legal when `stage == "dev"`) | Written by session task (escrow), create-investigation (`_boundary-close/requests|intents`), finalizer (`_boundary-close/*`); listed by PagerDuty creator; read by sre-shared (close receipt) and audit readers → 05 | `deploy/regional/main.tf:L74`, `deploy/regional/s3.tf:L2-L98`, `deploy/regional/s3.tf:L148-L166` |
| `aws_s3_bucket_replication_configuration.audit[0]` | S3 replication | rule `replicate-to-audit-account`, delete-marker replication on, owner → Destination | `audit_replication_bucket_arn != ""` (default `""`); precondition `audit_replication_account_id != ""` | S3 as `s3-replication-role` | `deploy/regional/s3.tf:L106-L145` |
| `aws_s3_bucket.bedrock_large_payloads` (+ public-access block, ownership `BucketOwnerEnforced`, SSE AES256, lifecycle expire after `retention_days`, policy `DenyNonTLS` + `AllowBedrockLargePayloadDelivery`) | S3 | `A-P-S-R-bedrock-invocations` | always | Written by Bedrock service (prefix `large-data/AWSLogs/A/BedrockModelInvocationLogs/`) | `deploy/regional/bedrock-large-payloads.tf:L3-L87` |
| `aws_kms_key.bedrock_invocations` + alias | KMS | `alias/P-S-bedrock-invocations`, 30-day window | always | CloudWatch Logs for the invocation log group | `deploy/regional/bedrock-logging.tf:L4-L46` |
| `aws_cloudwatch_log_group.bedrock_invocations` | log group | `/aws/bedrock/P-S/model-invocations`, retention `retention_days` | always | Written by Bedrock as `bedrock-invocation-logging` role (stream `aws/bedrock/modelinvocations`) | `deploy/regional/bedrock-logging.tf:L48-L54`, `deploy/regional/iam.tf:L416-L427` |
| `aws_bedrock_model_invocation_logging_configuration.boundary` | Bedrock account/Region logging config | text delivery on; image/embedding/video off; large data → S3 prefix `large-data` | always | Applies to every Bedrock Runtime caller in the account/Region | `deploy/regional/bedrock-logging.tf:L56-L85` |
| `aws_security_group.bedrock_runtime` + `aws_vpc_security_group_ingress_rule.bedrock_runtime_from_tasks` | SG | `P-S-bedrock-runtime-sg`, 443 from `fargate` SG only | always | — | `deploy/regional/bedrock-endpoint.tf:L9-L28` |
| `aws_vpc_endpoint.bedrock_runtime` | Interface endpoint | `com.amazonaws.R.bedrock-runtime`, private DNS, endpoint policy principal = task role | always; preconditions: subnets in `vpc_id`, one subnet per AZ | Session task (Claude Code / Codex) → Bedrock | `deploy/regional/bedrock-endpoint.tf:L30-L81` |
| `aws_s3_bucket.content` (+ versioning, public-access block, SSE `aws:kms` (aws/s3), bucket policy, lifecycle noncurrent expiry `content_noncurrent_version_days` (30), `aws_s3_bucket_notification.content` `eventbridge = true`) | S3 | `A-P-S-R-content`; `force_destroy = content_bucket_force_destroy` (default `false`) | always | Written by publisher roles (source region only); read by task role and S3 Files service role; replicated by content-replication role → 04 | `deploy/regional/s3-content.tf:L18-L19`, `deploy/regional/s3-content.tf:L62-L112`, `deploy/regional/iam-content-files.tf:L108-L111` |
| `aws_s3_object.key_bootstrap` | S3 object | key `_bootstrap/key-init`, empty, SSE `aws:kms` | always | "nothing reads it" | `deploy/regional/s3-content.tf:L21-L23`, `deploy/regional/s3-content.tf:L222-L237` |
| `aws_s3_bucket_replication_configuration.content[0]` | S3 replication | rule id `replicate-<key>-to-<region>` per (destination, prefix) | `local.content_replication_enabled`: `replication != null`, a destination has non-null `content`, and `aws_region == replication.primary_region` | S3 as content-replication role | `deploy/regional/s3-content.tf:L30-L36`, `deploy/regional/s3-content.tf:L251-L335` |
| `aws_s3files_file_system.content[key]` | S3 Files file system | tag Name `P-S-content-<key>`, bucket prefix = `content_prefixes[key]` | `for_each = content_prefixes` (default 3 keys) | Mounted read-only by session tasks at `/opt/rosa-content/<prefix>`; synchronised by S3 Files service role | `deploy/regional/s3-files.tf:L3-L19`, `deploy/regional/ecs.tf:L178-L183` |
| `aws_s3files_mount_target.content["<key>/<az-id>"]` | S3 Files mount target | one per (prefix, AZ) | product of prefixes × AZs | session tasks | `deploy/regional/s3-files.tf:L28-L34`, `deploy/regional/s3-files.tf:L57-L68` |
| `aws_s3files_file_system_policy.content[key]` | resource policy | `DenyWriteAndRoot`, `AllowTaskMount`, `DenyOtherPrincipals`, `DenyInsecureTransport` | per file system | → 04 | `deploy/regional/s3-files.tf:L75-L118` |
| `aws_security_group.content_files` + ingress rule | SG | `P-S-content-files-sg`, 2049 from `fargate` SG | always | — | `deploy/regional/s3-files.tf:L37-L55` |
| `aws_iam_role.content_files` + `aws_iam_role_policy.content_files` (`content-files-service`) | IAM role (regional-owned) | `P-S-content-files-R` | always | Assumed by `elasticfilesystem.amazonaws.com` (S3 Files) → 04 | `deploy/regional/iam-content-files.tf:L3-L28` |
| `aws_ecr_repository.create_investigation_lambda_destination[0]` + lifecycle policy | ECR repo (replica) | `P/create-investigation-lambda`, IMMUTABLE | `lambda_ecr_destination_source_region != ""` (default `""`); precondition `aws_region != source region` | ECR replication target; no declared reader | `deploy/regional/ecr-lambda-destination.tf:L4-L47` |
| `module.pagerduty_investigation_creator` | module (4.6) | `P-S-pagerduty-create-investigation` | **always** (no opt-in) | — | `deploy/regional/pagerduty-create-investigation.tf:L1-L11` |
| `aws_cloudwatch_event_bus.pagerduty[0]` | partner event bus | name = `pagerduty_intake.partner_source` | `pagerduty_intake != null` (default `null`); precondition `aws_region == "us-east-1"` | PagerDuty (partner source) → EventBridge | `deploy/regional/pagerduty-intake.tf:L19-L30` |
| `module.pagerduty_intake[0]` | module (4.7) | `P-S-pagerduty-intake` | `pagerduty_intake != null` | — | `deploy/regional/pagerduty-intake.tf:L32-L50` |
| `removed` ×16 (`destroy = false`) | state release | roles `s3_replication`, `execution`, `task`, `sre_shared`, `lambda_invoker`, `create_investigation_lambda`, `reap_tasks_lambda`, `bedrock_invocation_logging`; attachments `execution_managed`, `create_investigation_lambda_basic`, `reap_tasks_lambda_basic`; OIDC providers `keycloak`, `stage_keycloak`, `prod_keycloak`; `aws_budgets_budget.bedrock`; `aws_bedrock_foundation_model_agreement.approved` | — | [TF] | `deploy/regional/account-handoff.tf:L1-L66` |

### 4.6 Regional inline policies on account-owned roles (pointer list)

Policy name = `<base><regional_policy_suffix>`; suffix is `""` in `legacy_policy_region`, else `-<aws_region>` (`deploy/regional/account-iam.tf:L7`).

| Address | Policy base name | Role | One-line purpose | Condition | Owner | Cite |
|---|---|---|---|---|---|---|
| `aws_iam_role_policy.sre_shared_ecs_exec` | `ecs-exec-abac` | sre-shared | ECS Exec/stop on owned tasks, describe/list, EFS AP read/delete, SSM, KMS, read close receipt | always | 01 | `deploy/regional/iam.tf:L189-L191` |
| `aws_iam_role_policy.lambda_invoker` | `invoke-create-investigation` | lambda-invoker | `lambda:InvokeFunction` on the function | always | 01 | `deploy/regional/iam.tf:L285-L293` |
| `aws_iam_role_policy.create_investigation_lambda_ecs` | `ecs-task-management` | create-investigation | Run/stop/list/describe tasks, register/deregister task definitions, tag, `iam:PassRole` (task, execution), `ssm:DescribeSessions` | always | 02 | `deploy/regional/iam.tf:L295-L315` |
| `aws_iam_role_policy.create_investigation_lambda_close_requests` | `s3-close-requests` | create-investigation | Write `_boundary-close/requests|intents`, read status | always | 02 | `deploy/regional/iam.tf:L321-L323` |
| `aws_iam_role_policy.create_investigation_lambda_efs` | `efs-access-point-management` | create-investigation | Create/delete/describe/tag access points on the file system | always | 02 | `deploy/regional/iam.tf:L358-L369` |
| `aws_iam_role_policy.reap_tasks_lambda_ecs` | `ecs-task-reaping` | reap-tasks | List/describe/stop tasks (tag-conditioned), `ssm:DescribeSessions` | always | 03 | `deploy/regional/iam.tf:L371-L414` |
| `aws_iam_role_policy.reap_investigations_lambda_ecs` | `ecs-investigation-reaping` | reap-investigations | List/describe tasks, list/describe/deregister task definitions | always | 03 | `deploy/regional/lambda-reap-investigations.tf:L12-L44` |
| `aws_iam_role_policy.reap_investigations_lambda_efs` | `efs-investigation-cleanup` | reap-investigations | Describe, seal (tag), delete managed access points; mount via reaper AP | always | 03 | `deploy/regional/lambda-reap-investigations.tf:L47-L116` |
| `aws_iam_role_policy.reap_investigations_lambda_s3` | `s3-audit-backup` | reap-investigations | List/get/put under `_boundary-close/` | always | 03/05 | `deploy/regional/lambda-reap-investigations.tf:L125-L157` |
| `aws_iam_role_policy.reap_investigations_lambda_sessions` | `close-session-observation` | reap-investigations | `ecs:StopTask` on cluster tasks, `ssm:DescribeSessions` | always | 03 | `deploy/regional/lambda-reap-investigations.tf:L160-L182` |
| `aws_iam_role_policy.execution_secrets` | `secrets-manager-access` | execution | Read Secrets Manager `secret:P/*` | always | 04 | `deploy/regional/iam.tf:L79-L90` |
| `aws_iam_role_policy.task_s3` | `s3-audit-access` | task | Put/list audit bucket; deny `_boundary-close/*` and `*/*/reaper-final-backup/*` | always | 04/05 | `deploy/regional/iam.tf:L92-L105` |
| `aws_iam_role_policy.task_bedrock` | `bedrock-access` | task | Bedrock model invocation | always | 04 | `deploy/regional/iam.tf:L107-L109` |
| `aws_iam_role_policy.task_ecs_exec` | `ecs-exec-access` | task | `ssmmessages:*Channel` | always | 04 | `deploy/regional/iam.tf:L142-L153` |
| `aws_iam_role_policy.task_ssm_logging` | `ssm-session-logging` | task | Write shell transcript streams | always | 04/05 | `deploy/regional/iam.tf:L155-L174` |
| `aws_iam_role_policy.task_kms` | `kms-exec-session` | task | Decrypt/GenerateDataKey on exec-session key | always | 04/05 | `deploy/regional/iam.tf:L176-L187` |
| `aws_iam_role_policy.task_content` | `s3-content-read` | task | List/read/decrypt published prefixes | always | 04 | `deploy/regional/iam-content.tf:L147-L149` |
| `aws_iam_role_policy.task_content_files` | `s3-content-files-read` | task | Mount S3 Files; deny writes and direct content mutation | always | 04 | `deploy/regional/iam-content-files.tf:L78-L80` |
| `aws_iam_role_policy.content_publisher[key]` | `content-publish-<key>` | publisher-`<key>` | List/publish own prefix, use regional aws/s3 key | `for_each = content_publisher_role_arns` (default `{}`); preconditions: primary region, key ∈ `content_prefixes`, ARN = expected role | 04 | `deploy/regional/iam-content.tf:L69-L90` |
| `aws_iam_role_policy.content_replication[0]` | `content-replication` | content-replication | Replicate content source → destinations | `local.content_replication_enabled` | 04 | `deploy/regional/iam-content.tf:L192-L196` |
| `aws_iam_role_policy.s3_replication[0]` | `s3-replication-policy` | s3-replication | Audit bucket replication | `audit_replication_bucket_arn != ""` | 05 | `deploy/regional/iam.tf:L50-L77` |
| `aws_iam_role_policy.bedrock_invocation_logging` | `write-model-invocations` | bedrock-invocation-logging | Write the model-invocation log stream | always | 05 | `deploy/regional/iam.tf:L416-L427` |
| `aws_iam_role_policy.metrics_read[0]` | `metrics-read` | metrics-read | `cloudwatch:ListMetrics/GetMetricData/GetMetricStatistics`, `tag:GetResources` on `*` | `enable_metrics_read_grant` (default `false`); precondition `aws_region == legacy_policy_region` | 05 | `deploy/regional/iam.tf:L22-L48` |

### 4.7 Module `deploy/modules/pagerduty-create-investigation` (instantiated unconditionally per region)

| Address | Kind | Name | Runtime actor | Cite |
|---|---|---|---|---|
| `aws_iam_role.creator` + `aws_iam_role_policy.creator` (`pagerduty-create-investigation`) | IAM (regional-owned) | `<name[0:32]>-<sha256[0:8]>-<region>` | Assumed by the creator Lambda; grants describe/create/tag access point (request-tag conditioned: `BoundaryResource=investigation`, `ManagedBy=rosa-boundary-lambda`, `InvestigationID` like `pd-*`, `PagerDutyIncidentID` present, closed tag-key set), list `_boundary-close/requests/*/pd-*/` and `status/*/pd-*.json`, write own logs → 02 | `deploy/modules/pagerduty-create-investigation/main.tf:L23-L36`, `deploy/modules/pagerduty-create-investigation/main.tf:L39-L109` |
| `aws_cloudwatch_log_group.creator` | log group | `/aws/lambda/<name>`; retention = regional `log_retention_days` | Lambda runtime | `deploy/modules/pagerduty-create-investigation/main.tf:L53-L57` |
| `data.archive_file.creator` | ZIP | `handler.py` (`lambda/pagerduty-create-investigation/`), `investigation_store.py` (`lambda/common/`) | [TF] | `deploy/modules/pagerduty-create-investigation/main.tf:L111-L125` |
| `aws_lambda_function.creator` | Lambda (ZIP) | `P-S-pagerduty-create-investigation`, `python3.14`, timeout 30, reserved concurrency 1; env `EFS_FILESYSTEM_ID`, `S3_AUDIT_BUCKET`, `AWS_ACCOUNT_ID`, `INVESTIGATION_EXPIRY_HOURS` | Invoked by the intake Lambda (identity policy `lambda:InvokeFunction`); no resource-based permission and no trigger is declared for it | `deploy/modules/pagerduty-create-investigation/main.tf:L127-L154`, `deploy/modules/pagerduty-intake/main.tf:L135-L139` |

### 4.8 Module `deploy/modules/pagerduty-intake` (count = 1 only when `pagerduty_intake != null`)

| Address | Kind | Name | Runtime actor | Cite |
|---|---|---|---|---|
| `aws_cloudwatch_event_rule.triggers` | EventBridge rule on partner bus | `<name>`; `detail-type = PagerDuty Webhook`, `detail.event = incident.trigger`, `incident.service.id` ∈ `service_ids` | EventBridge | `deploy/modules/pagerduty-intake/main.tf:L22-L33` |
| `aws_sqs_queue.intake`, `aws_sqs_queue.dlq`, `aws_sqs_queue_redrive_allow_policy.dlq`, `aws_sqs_queue_policy.eventbridge["intake"|"dlq"]` | SQS | `<name>`, `<name>-dlq`; visibility 6 × timeout; `maxReceiveCount = 5`; DLQ retention 1209600 s; SSE-SQS | EventBridge rule writes (only principal allowed by queue policy); intake Lambda consumes | `deploy/modules/pagerduty-intake/main.tf:L35-L86` |
| `aws_cloudwatch_event_target.intake` | target | rule → intake queue, DLQ on delivery failure | EventBridge | `deploy/modules/pagerduty-intake/main.tf:L88-L96` |
| `aws_cloudwatch_log_group.intake` | log group | `/aws/lambda/<name>` | Lambda runtime | `deploy/modules/pagerduty-intake/main.tf:L98-L101` |
| `aws_iam_role.intake` + `aws_iam_role_policy.intake` | IAM | hashed name scheme | Intake Lambda: logs, SQS receive/delete, `ssm:GetParameter` on `token_parameter_name`, `lambda:InvokeFunction` on `routes` values | `deploy/modules/pagerduty-intake/main.tf:L103-L142` |
| `data.archive_file.intake`, `aws_lambda_function.intake` | Lambda (ZIP) | `P-S-pagerduty-intake`, **`python3.11`**, memory 256; env `EVENT_SOURCE`, `SERVICE_IDS`, `API_BASE_URL` (`https://api.pagerduty.com`), `TOKEN_PARAMETER`, `ROUTES` | SQS event source mapping | `deploy/modules/pagerduty-intake/main.tf:L144-L168`, `deploy/regional/pagerduty-intake.tf:L42` |
| `aws_lambda_event_source_mapping.intake` | SQS → Lambda | batch size 1, `enabled = !paused`, `ReportBatchItemFailures`, max concurrency 5 | Lambda poller | `deploy/modules/pagerduty-intake/main.tf:L191-L200` |

Routes: `cluster_regions` map → `arn:<partition>:lambda:<region>:<account>:function:P-S-pagerduty-create-investigation` (`deploy/regional/pagerduty-intake.tf:L46-L49`). The SSM parameter itself is "populated outside Terraform" (`deploy/modules/pagerduty-intake/variables.tf:L37-L39`).

### 4.9 Cross-root handoffs

| Handoff | Producer | Consumer | Mechanism | Cite |
|---|---|---|---|---|
| Role identities | account `module.shared_iam` | regional `data.aws_iam_role.*` | **name convention** `<prefix>-<suffix>` (no remote state) | `deploy/account/outputs.tf:L1-L4`, `deploy/regional/account-iam.tf:L1-L33` |
| `regional_iam_contract` (`account_role_name_prefix`, `legacy_policy_region`) | account output | regional variables of the same names — "Copy these two inputs to every regional root" | manual copy into workspace variables | `deploy/account/outputs.tf:L6-L12`, `deploy/regional/variables.tf:L1-L14` |
| OIDC provider | account `aws_iam_openid_connect_provider.keycloak` | regional data lookup by `keycloak_issuer_url` | same URL configured in both roots | `deploy/account/oidc.tf:L2-L4`, `deploy/regional/account-iam.tf:L45-L47` |
| Publisher role ARNs | account output `content_publisher_role_arns` | regional `content_publisher_role_arns` | literal ARNs in workspace variables | `deploy/account/outputs.tf:L29-L32`, `hcp-terraform/rosa-boundary/main.tf:L385-L390` |
| Content replication role ARN | account output `content_replication_role_arn` | regional `content_replication_role_arn` | workspace variable (not set by any workspace definition at the pin) | `deploy/account/outputs.tf:L34-L37`, `deploy/regional/variables.tf:L513-L517` |
| Replication topology | `local.replication_topology` in the meta workspace | account `replication` and regional `replication` | one `jsonencode` value passed to both | `hcp-terraform/rosa-boundary/main.tf:L21-L36`, `hcp-terraform/rosa-boundary/main.tf:L200-L203`, `hcp-terraform/rosa-boundary/main.tf:L377-L380` |
| ECR source ↔ destination | account repo + registry rule | regional destination repo of the same name | `lambda_ecr_destination_source_region` | `deploy/account/ecr-lambda.tf:L64-L95`, `deploy/regional/ecr-lambda-destination.tf:L4-L7` |
| Bedrock model manifest | account `bedrock_model_agreements` (creates agreements) | regional `bedrock_model_agreements` (validation of `claude_default_model` only) | duplicated workspace variable | `deploy/account/bedrock-model-agreements.tf:L19-L22`, `deploy/regional/variables.tf:L87-L96` |
| Metrics-read role | account `enable_metrics_read_role` | regional `enable_metrics_read_grant` (lookup by name) | two separately applied flags | `deploy/account/variables.tf:L152-L156`, `deploy/regional/account-iam.tf:L38-L43` |
| VPC / subnets | network outputs `vpc_id`, `private_subnet_ids` | regional `vpc_id`, `subnet_ids` | literal IDs in workspace variables | `deploy/network/outputs.tf:L1-L4`, `deploy/network/outputs.tf:L21-L24`, `hcp-terraform/rosa-boundary/main.tf:L443-L452` |
| State release | regional `removed { destroy = false }` | account root (imports are procedural; only model agreements and the GitHub provider have `import` blocks) | `removed` blocks | `deploy/regional/account-handoff.tf:L1-L6`, `deploy/account/bedrock-model-agreements.tf:L13-L17` |
| Regional outputs → CLI | create-investigation env (`INVOKER_ROLE_ARN`, `SHARED_ROLE_ARN`, `EFS_FILESYSTEM_ID`, `ECS_CLUSTER`, `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`) | CLI `get_config` action → profile fields `invoker_role_arn`, `sre_role_arn`, `efs_filesystem_id`, `ecs_cluster_name`, `aws_region`, `keycloak_url`, `keycloak_realm`, `oidc_client_id`, `lambda_function_name` | Lambda response, not Terraform outputs | `deploy/regional/lambda-create-investigation.tf:L34-L47`, `lambda/create-investigation/handler.py:L1079-L1092`, `internal/lambda/client.go:L20-L31` |
| PagerDuty route | intake module (primary region) | creator Lambda in each mapped region | ARN built from naming convention | `deploy/regional/pagerduty-intake.tf:L46-L49` |

No `terraform_remote_state` data source exists in any Boundary root (`[convention-only]`: all cross-root links are names or copied values).

### 4.10 Outputs

| Root | Outputs | Cite |
|---|---|---|
| account | `shared_roles`, `regional_iam_contract`, `oidc_provider_arn`, `bedrock_budget_name`, `content_publisher_roles`, `content_publisher_role_arns`, `content_replication_role_arn`, `github_actions_oidc_provider_arn` | `deploy/account/outputs.tf:L1-L42` |
| network | `vpc_id`, `vpc_cidr_block`, `availability_zones`, `public_subnet_ids`, `private_subnet_ids`, `public_route_table_ids`, `private_route_table_ids`, `internet_gateway_id`, `nat_gateway_ids`, `s3_vpc_endpoint_id` | `deploy/network/outputs.tf:L1-L49` |
| regional | `bucket_name`, `bucket_arn`, `ecs_cluster_name`, `ecs_cluster_arn`, `task_definition_arn`, `task_definition_family`, `task_role_arn`, `execution_role_arn`, `efs_filesystem_id`, `efs_access_point_id`, `security_group_id`, `efs_security_group_id`, `bedrock_runtime_endpoint_id`, `bedrock_runtime_endpoint_dns_entries`, `bedrock_runtime_endpoint_network_interface_ids`, `cloudwatch_log_group`, `subnet_ids`, `kms_key_id`, `kms_key_arn`, `ssm_session_log_group`, `oidc_provider_arn`, `sre_shared_role_arn`, `lambda_function_url`, `lambda_function_name`, `lambda_function_arn`, `lambda_role_arn`, `reaper_lambda_function_name`, `reaper_lambda_function_arn` (= reap-tasks), `audit_replication_role_arn`, `lambda_invoker_role_arn`, `content_bucket_name`, `content_bucket_arn`, `content_bucket_region`, `content_bucket_kms_key_arn`, `content_prefixes`, `content_replication_rule_ids`; plus `pagerduty_investigation_function_arn` declared outside `outputs.tf` | `deploy/regional/outputs.tf:L1-L181`, `deploy/regional/pagerduty-create-investigation.tf:L13-L16` |
| pagerduty-intake module | `intake_queue_url`, `dlq_url`, `function_name` (not re-exported by the regional root) | `deploy/modules/pagerduty-intake/outputs.tf:L1-L11` |

No output of the reap-investigations function name/ARN exists (`deploy/regional/outputs.tf:L131-L138` covers reap-tasks only).

### 4.11 HCP Terraform workspace definitions

Meta workspace: organization `hp-platform-engineering`, workspace `meta-rosa-rosa-boundary`; private module `app.terraform.io/hp-platform-engineering/workspaces/tfe` v`0.0.23`, `project_name = "rosa-boundary"`, `meta_project_name = "meta-rosa"`; notification triggers `run:needs_attention`, `run:errored`, `assessment:check_failure`, `assessment:drifted`, `assessment:failed` (`hcp-terraform/rosa-boundary/cloud.tf:L1-L8`, `hcp-terraform/rosa-boundary/main.tf:L39-L56`). Every workspace: `terraform_version = "1.16.0"`, `github_repo_org = "openshift-online"`, `github_repo_name = "rosa-boundary"`. **No branch, trigger path, or run-trigger source is written in this file**; those are inside the private module (UNVERIFIED — settle by reading the module source in `openshift-online/infra-platform` or the live workspace).

| Workspace | Working dir | Account (as written) | Region (as written) | `auto_apply` / `auto_apply_run_trigger` | `execution_mode` | Variable sets | Cite |
|---|---|---|---|---|---|---|---|
| `rosa-boundary-stage-network` | `deploy/network` | root default `150100906299` | root default `us-east-1` | false / false | not set | `…-stage-default-aws-dynamic-creds` | `hcp-terraform/rosa-boundary/main.tf:L59-L66`, `deploy/network/variables.tf:L1-L15` |
| `rosa-boundary-stage-network-us-west-2` | `deploy/network` | root default | `us-west-2` | true / true | not set | same | `hcp-terraform/rosa-boundary/main.tf:L97-L109` |
| `rosa-boundary-stage-aws-creds` | `hcp-terraform/aws-creds/rosa-boundary-stage` | `150100906299` (provider guard) | `us-east-1` | false / false | not set | `rosa-boundary-tfe-creds` + stage creds | `hcp-terraform/rosa-boundary/main.tf:L168-L180`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L16-L19` |
| `rosa-boundary-stage-account` | `deploy/account` | `150100906299` | `us-east-1` (topology primary) | true / true | not set | stage creds | `hcp-terraform/rosa-boundary/main.tf:L182-L213` |
| `rosa-boundary-stage-regional` | `deploy/regional` | `150100906299` | `us-east-1` | false / false | not set | stage creds | `hcp-terraform/rosa-boundary/main.tf:L360-L367`, `hcp-terraform/rosa-boundary/main.tf:L407-L414` |
| `rosa-boundary-stage-regional-us-west-2` | `deploy/regional` | `150100906299` | `us-west-2` | false / false | not set | stage creds | `hcp-terraform/rosa-boundary/main.tf:L537-L544`, `hcp-terraform/rosa-boundary/main.tf:L580-L586` |
| `rosa-boundary-prod-aws-creds` | `hcp-terraform/aws-creds/rosa-boundary-prod` | `514903006123` (provider guard) | `us-east-1` | false / false | `remote` | tfe-creds + prod creds | `hcp-terraform/rosa-boundary/main.tf:L689-L702`, `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L17-L20` |
| `rosa-boundary-prod-account` | `deploy/account` | `514903006123` | `us-east-1` | true / true | `remote` | prod creds | `hcp-terraform/rosa-boundary/main.tf:L706-L738` |
| `rosa-boundary-prod-network-us-east-1` | `deploy/network` | `514903006123` | `us-east-1` | true / true | `remote` | prod creds | `hcp-terraform/rosa-boundary/main.tf:L889-L907` |
| `rosa-boundary-prod-regional-us-east-1` | `deploy/regional` | `514903006123` | `us-east-1` | false / false | `remote` | prod creds | `hcp-terraform/rosa-boundary/main.tf:L945-L953`, `hcp-terraform/rosa-boundary/main.tf:L995-L1001` |
| `rosa-boundary-prod-network-us-west-2` | `deploy/network` | `514903006123` | `us-west-2` | true / true | `remote` | prod creds | `hcp-terraform/rosa-boundary/main.tf:L1107-L1125` |
| `rosa-boundary-prod-regional-us-west-2` | `deploy/regional` | `514903006123` | `us-west-2` | false / false | `remote` | prod creds | `hcp-terraform/rosa-boundary/main.tf:L1190-L1198`, `hcp-terraform/rosa-boundary/main.tf:L1233-L1239` |

Non-secret variable values as written (S = both stage regionals, P = both prod regionals unless noted):

| Root | Variable | Stage value | Prod value | Cite |
|---|---|---|---|---|
| account | `enable_lambda_ecr_source` | `true` | `true` | `hcp-terraform/rosa-boundary/main.tf:L193-L194`, `hcp-terraform/rosa-boundary/main.tf:L719-L720` |
| account | `replication` | `{primary_region = "us-east-1", destinations = {us-west-2 = {content = null}}}` | same | `hcp-terraform/rosa-boundary/main.tf:L23-L36` |
| account | `stage`, `role_name_prefix` | `stage`, `rosa-boundary-stage` | `prod`, `rosa-boundary-prod` | `hcp-terraform/rosa-boundary/main.tf:L216-L223`, `hcp-terraform/rosa-boundary/main.tf:L742-L748` |
| account | `legacy_policy_region`, `legacy_role_tag_region`, `bedrock_budget_tag_region` | `us-east-1` ×3 | `us-east-1` ×3 | `hcp-terraform/rosa-boundary/main.tf:L228-L248`, `hcp-terraform/rosa-boundary/main.tf:L754-L773` |
| account | `bedrock_logging_source_regions` | `["us-east-1","us-west-2"]` | same | `hcp-terraform/rosa-boundary/main.tf:L240-L241`, `hcp-terraform/rosa-boundary/main.tf:L766-L767` |
| account | `bedrock_monthly_budget_usd` | `2500` | `2500` (comment "UNRESOLVED: carried from staging") | `hcp-terraform/rosa-boundary/main.tf:L252-L253`, `hcp-terraform/rosa-boundary/main.tf:L777-L779` |
| account | `bedrock_model_agreements` | 7 entries (`anthropic.claude-sonnet-5`, `…opus-4-6-v1`, `…opus-4-8`, `…opus-5`, `…haiku-4-5-20251001-v1:0`, `openai.gpt-6-sol`, `openai.gpt-6-luna`) | same | `hcp-terraform/rosa-boundary/main.tf:L263-L274`, `hcp-terraform/rosa-boundary/main.tf:L790-L799` |
| account | `keycloak_issuer_url`, `oidc_client_id`, `oidc_session_duration` | `https://auth.redhat.com/auth/realms/EmployeeIDP`, `rosa-boundary-sre`, `3600` | same | `hcp-terraform/rosa-boundary/main.tf:L279-L297`, `hcp-terraform/rosa-boundary/main.tf:L806-L823` |
| account | `enable_uuid_allowlist`, `allowed_uuids` | `false`, 4 UUIDs (inert while disabled) | same | `hcp-terraform/rosa-boundary/main.tf:L300-L306`, `hcp-terraform/rosa-boundary/main.tf:L827-L833` |
| account | `enable_oidc_group_enforcement`, `required_oidc_role` | `true`, `ai-sd-sre` | same | `hcp-terraform/rosa-boundary/main.tf:L311-L317`, `hcp-terraform/rosa-boundary/main.tf:L838-L844` |
| account | `enable_s3_replication_role`, `adopt_existing_resources` | `false`, `false` | `false`, `false` | `hcp-terraform/rosa-boundary/main.tf:L321-L327`, `hcp-terraform/rosa-boundary/main.tf:L848-L855` |
| network | `vpc_cidr`, AZs, subnets, `nat_strategy` | east: root defaults (`10.80.0.0/20`, `us-east-1a/b`, `single`); west: `10.81.0.0/20`, `us-west-2a/b`, `single` | same pattern | `deploy/network/variables.tf:L45-L62`, `hcp-terraform/rosa-boundary/main.tf:L107-L137`, `hcp-terraform/rosa-boundary/main.tf:L1134-L1158` |
| regional | `powertools_layer_revision` | `44` | `44` | `hcp-terraform/rosa-boundary/main.tf:L371-L372`, `hcp-terraform/rosa-boundary/main.tf:L957-L958` |
| regional | `account_role_name_prefix`, `legacy_policy_region` | `rosa-boundary-stage`, `us-east-1` | `rosa-boundary-prod`, `us-east-1` | `hcp-terraform/rosa-boundary/main.tf:L396-L403`, `hcp-terraform/rosa-boundary/main.tf:L982-L991` |
| regional | `content_publisher_role_arns` | set only in `us-east-1` (3 ARNs) | set only in `us-east-1` | `hcp-terraform/rosa-boundary/main.tf:L385-L390`, `hcp-terraform/rosa-boundary/main.tf:L971-L976` |
| regional | `lambda_ecr_destination_source_region` | set only in `us-west-2` (= `us-east-1`) | set only in `us-west-2` | `hcp-terraform/rosa-boundary/main.tf:L560-L561`, `hcp-terraform/rosa-boundary/main.tf:L1215-L1216` |
| regional | `claude_default_model` | `us.anthropic.claude-sonnet-5` | same | `hcp-terraform/rosa-boundary/main.tf:L433-L434`, `hcp-terraform/rosa-boundary/main.tf:L1023-L1024` |
| regional | `rta_server_url` | `https://rosa-trusted-actions.dev0.rosav1.devshift.net` (all four regionals) | same | `hcp-terraform/rosa-boundary/main.tf:L19`, `hcp-terraform/rosa-boundary/main.tf:L1047-L1048` |
| regional | `container_image` | `quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:0bfe53fb…` | `…:5b4fe743…` | `hcp-terraform/rosa-boundary/main.tf:L459-L460`, `hcp-terraform/rosa-boundary/main.tf:L1052-L1053` |
| regional | `keycloak_issuer_url`, `required_groups`, `abac_tag_key`, `log_retention_days` | EmployeeIDP URL, `["ai-sd-sre"]`, `uuid`, `90` | same | `hcp-terraform/rosa-boundary/main.tf:L464-L476`, `hcp-terraform/rosa-boundary/main.tf:L506-L507`, `hcp-terraform/rosa-boundary/main.tf:L1057-L1069` |
| regional | `vpc_id`, `subnet_ids` | literal IDs per region | literal IDs per region | `hcp-terraform/rosa-boundary/main.tf:L443-L449`, `hcp-terraform/rosa-boundary/main.tf:L1035-L1042` |
| regional | `_deletion_approvals` (stage `us-east-1` only) | 3 entries, latest expiry `2026-11-17T23:59:59Z` | — | `hcp-terraform/rosa-boundary/main.tf:L511-L527` |

Not set by any workspace definition (root defaults apply): `retention_days` (90), `task_timeout_default` (28800), `task_timeout_minimum` (30), `reaper_schedule_minutes` (15), `investigation_reaper_schedule_hours` (8), `investigation_grace_period_hours` (168), `enable_kube_proxy` (false), `codex_default_model` (`""`), `pagerduty_intake` (null), `audit_replication_bucket_arn` (`""`), `enable_metrics_read_role`/`enable_metrics_read_grant` (false), `stage_keycloak_issuer_url`/`prod_keycloak_issuer_url` (`""`), `content_replication_role_arn` (`""`) — verified by absence of these keys in `hcp-terraform/rosa-boundary/main.tf:L58-L1342`.

`hcp-terraform/aws-creds/`:

| Root | Declares | Cite |
|---|---|---|
| `rosa-boundary-stage` | workspace `rosa-boundary-stage-aws-creds`; module `aws-dynamic-creds/tfe` v`0.0.15`, `aws_account_name = "rosa-boundary-stage"`; role group `default` → project `rosa-boundary` with the 6 stage workspaces; role group `rosa-trusted-actions` → 3 TA workspaces with plan policies `ReadOnlyAccess` + `rosa-trusted-actions-plan-read-secret`; `aws_iam_policy.rosa_trusted_actions_plan_secrets` | `hcp-terraform/aws-creds/rosa-boundary-stage/cloud.tf:L1-L8`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L25-L87` |
| `rosa-boundary-prod` | workspace `rosa-boundary-prod-aws-creds`; same module; `default` group lists the 6 prod workspaces; `rosa-trusted-actions` group lists `rosa-trusted-actions-prod-global`, `rosa-trusted-actions-prod-us-east-1` | `hcp-terraform/aws-creds/rosa-boundary-prod/cloud.tf:L1-L8`, `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L26-L78` |

The comment in the stage root says the apply role "keeps the module default (AdministratorAccess)" (`hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L48-L52`); the role itself is inside the private module (UNVERIFIED).

### 4.12 Accounts, regions, environments as named in the repo

| Name as written | Value | Where | Cite |
|---|---|---|---|
| staging account (`aws_account_name = "rosa-boundary-stage"`) | `150100906299` | provider guard, workspace variables, network root default | `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L18`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L30`, `deploy/network/variables.tf:L4` |
| production account (`rosa-boundary-prod`) | `514903006123` | provider guard, workspace variables | `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L19`, `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L31` |
| Powertools layer publisher account | `017000801446` | Lambda layer ARN | `deploy/regional/lambda-create-investigation.tf:L87` |
| Regions | `us-east-1` (primary, "Region A"), `us-west-2` ("Region B") | topology locals; create-investigation precondition admits only these two | `hcp-terraform/rosa-boundary/main.tf:L23-L36`, `deploy/regional/lambda-create-investigation.tf:L94` |
| Environments (`stage` variable) | `dev` (root default in account and regional), `stage` (network root default), `prod` | validation lists | `deploy/account/variables.tf:L76-L83`, `deploy/network/variables.tf:L34-L43`, `deploy/regional/variables.tf:L116-L125` |
| HCP organization / projects | `hp-platform-engineering`; projects `rosa-boundary`, `rosa-trusted-actions`, meta project `meta-rosa` | — | `hcp-terraform/rosa-boundary/main.tf:L43-L45`, `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L35-L59` |
| Konflux tenant | namespace `rosa-tenant`, application/component `rosa-boundary` | — | `.tekton/rosa-boundary-push.yaml:L31-L35` |

### 4.13 Lambda packaging, ECR, schedules (summary)

| Function | Packaging | Runtime | Trigger | Cite |
|---|---|---|---|---|
| `P-S-create-investigation` | ZIP (`package_type = "Zip"`), + Powertools layer | `python3.14`, `x86_64` | direct `Invoke` / Function URL (AWS_IAM) | `deploy/regional/lambda-create-investigation.tf:L77-L87` |
| `P-S-reap-tasks` | ZIP (default package type) | `python3.14` | `rate(15 minutes)` default + ECS Task State Change (RUNNING/STOPPED) | `deploy/regional/lambda-reap-tasks.tf:L56-L63`, `deploy/regional/lambda-reap-tasks.tf:L82-L85` |
| `P-S-reap-investigations` | ZIP | `python3.14` | `rate(8 hours)` default | `deploy/regional/lambda-reap-investigations.tf:L248-L255`, `deploy/regional/lambda-reap-investigations.tf:L303-L306` |
| `P-S-pagerduty-create-investigation` | ZIP | `python3.14` | invoked by intake Lambda | `deploy/modules/pagerduty-create-investigation/main.tf:L127-L135` |
| `P-S-pagerduty-intake` | ZIP | `python3.11` | SQS event source mapping | `deploy/modules/pagerduty-intake/main.tf:L150-L157` |

No Boundary Lambda is image-packaged at the pin. ECR: one optional source repository (account root), one optional destination repository per regional root, one registry-wide replication rule owned by the account root (4.1, 4.5). No ECR repository or pull-through-cache rule for the session container image is declared in any Boundary root (no `aws_ecr_pull_through_cache_rule` in `deploy/`); the workspace definitions pin `container_image` to `quay.io/...` (`hcp-terraform/rosa-boundary/main.tf:L459-L460`).

### 4.14 Build pipelines and GitHub workflows (summary)

| File | Builds / gates | Trigger | Identity | Cite |
|---|---|---|---|---|
| `.tekton/rosa-boundary-pull-request.yaml` | Session image from `Containerfile`, `linux/x86_64`, to `quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:on-pr-{{revision}}` (expires 5d); tasks include `sast-snyk-check`, `sast-shell-check`, `sast-unicode-check`, `rpms-signature-scan` | PR to `main` touching `Containerfile`, `entrypoint.sh`, `.containerignore`, `build/`, `skel/`, listed `utils/` files, `components/trusted-actions/(cmd/rta/|internal/|go.mod|go.sum|VERSION)`, `.tekton/rosa-boundary-` | SA `build-pipeline-rosa-boundary` | `.tekton/rosa-boundary-pull-request.yaml:L19-L30`, `.tekton/rosa-boundary-pull-request.yaml:L43-L53`, `.tekton/rosa-boundary-pull-request.yaml:L586` |
| `.tekton/rosa-boundary-push.yaml` | Same image to `…/rosa-boundary:{{revision}}`; adds `sast-crypto-scan` | push to `main`, same path filter | same SA | `.tekton/rosa-boundary-push.yaml:L18-L29`, `.tekton/rosa-boundary-push.yaml:L42-L50`, `.tekton/rosa-boundary-push.yaml:L607` |
| `.tekton/rosa-trusted-actions-{pull-request,push}.yaml`, `.tekton/rosa-trusted-actions-lambda-{pull-request,push}.yaml` | TA images `rosa-trusted-actions`, `rosa-trusted-actions-lambda` (TA domain) | PR / push to `main` | SAs `build-pipeline-rosa-trusted-actions`, `build-pipeline-rosa-trusted-actions-lambda` | `.tekton/rosa-trusted-actions-push.yaml:L585`, `.tekton/rosa-trusted-actions-lambda-push.yaml:L599` |
| `.github/workflows/konflux-nudge-gate.yml` | Verifies/smoke-tests the **TA** image pin in `hcp-terraform/rosa-trusted-actions/main.tf`; provenance comment | PRs touching that file, the script, or the workflow | `GITHUB_TOKEN` (`contents: read`; `pull-requests: write` for the provenance job); no AWS identity | `.github/workflows/konflux-nudge-gate.yml:L28-L40`, `.github/workflows/konflux-nudge-gate.yml:L88-L90` |
| `.github/workflows/pr-lifecycle.yml` | Marks PRs stale after 14 days, closes after 7 more | cron `0 6 * * 1-5`, manual | `GITHUB_TOKEN` (`actions: write`, `issues: read`, `pull-requests: write`) | `.github/workflows/pr-lifecycle.yml:L3-L25` |

No workflow in this repository assumes an AWS role: the GitHub OIDC provider in `deploy/account/github-oidc.tf` serves the publisher roles, whose trusted subjects are other repositories (`openshift/ops-sop`, `openshift/managed-notifications`, `openshift-online/rosa-claude-plugins`) (`deploy/account/variables.tf:L182-L186`). No GitHub workflow or Tekton pipeline in this repo builds the Boundary CLI, runs Terraform, or deploys; Prow CI is defined outside the repo (hint: `openwiki/infrastructure/hcp-terraform-workspaces.md:L191`).

### 4.15 Dashboards and Keycloak

- Dashboards: `dashboards/rosa-boundary.json` plus a generated Grafana ConfigMap `dashboards/manifests/grafana-dashboard-rosa-boundary.configmap.yaml`; no `aws_cloudwatch_dashboard` or other dashboard resource is declared in `deploy/`. The README states the datasource is provisioned by an external repository (`dashboards/README.md:L1-L16`). The only Terraform hook is the optional `metrics-read` role/grant (4.2, 4.6).
- `deploy/keycloak/` does not exist in the working tree. No Keycloak server, realm or client resource is declared anywhere under `deploy/`. Remaining Keycloak-named objects are identifiers only: resource names `aws_iam_openid_connect_provider.{keycloak,stage_keycloak,prod_keycloak}` (`deploy/account/oidc.tf:L2-L34`), variables `keycloak_issuer_url`, `keycloak_thumbprint`, `stage_keycloak_*`, `prod_keycloak_*` (`deploy/account/variables.tf:L245-L287`), Lambda env `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID` (`deploy/regional/lambda-create-investigation.tf:L35-L37`), tag `P-S-keycloak-oidc` (`deploy/account/oidc.tf:L9`). Docs still present: `docs/configuration/keycloak-realm-setup.md`, `openwiki/integrations/keycloak-deployment.md` (not verified here).

## 5. States and transitions

Declared configuration states (no runtime entity state machine belongs to this domain; investigation/session/close states → domains 02/03).

| Thing | States | Transition / trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| Ownership of shared identities | regional-owned → released (`removed`, `destroy=false`) → account-owned | apply of regional root, then import/create in account root | Terraform operator | "under a freeze"; `adopt_existing_resources` gates the two declarative imports | `deploy/regional/account-handoff.tf:L1-L2`, `deploy/account/variables.tf:L101-L105` |
| create-investigation package | `create_investigation_image[0]` → `create_investigation_zip[0]` → `create_investigation` (ZIP only) | `moved` blocks; URL and permission `replace_triggered_by` package type | Terraform | precondition Powertools revision + region | `deploy/regional/lambda-create-investigation.tf:L65-L75`, `deploy/regional/lambda-create-investigation.tf:L92-L97`, `deploy/regional/lambda-create-investigation.tf:L125-L127` |
| ECR replication input | legacy `lambda_ecr_replication_regions` → generic `replication` | workspace variable rename (`moved` in meta workspace) | Terraform | if both supplied, destination sets must match | `deploy/account/variables.tf:L21-L41`, `hcp-terraform/rosa-boundary/moved.tf:L1-L13` |
| Content replication | inactive (`destinations.<r>.content = null`) → active (content metadata populated, in primary region, role ARN supplied) | workspace variable change | Terraform | 5 preconditions on the replication config | `deploy/regional/s3-content.tf:L30-L36`, `deploy/regional/s3-content.tf:L256-L290` |
| Metrics-read | absent → role only (account flag) → role + grant (regional flag in legacy region) | two separate applies | Terraform | regional validation + precondition; lookup fails if role absent | `deploy/account/modules/shared-iam/metrics-read.tf:L15-L17`, `deploy/regional/variables.tf:L346-L349` |
| GitHub OIDC provider | create / reference / adopt | `create_github_actions_oidc_provider`, `adopt_existing_resources` | Terraform | one provider per issuer per account (AWS) | `deploy/account/github-oidc.tf:L6-L20` |
| PagerDuty intake | absent (`null`) → enabled → paused (`paused = true` disables the event source mapping, queue retained) | workspace variable | Terraform | primary region only | `deploy/regional/pagerduty-intake.tf:L3-L12`, `deploy/modules/pagerduty-intake/main.tf:L195` |
| Audit default retention | rule present (COMPLIANCE, `retention_days`) ↔ rule omitted | `disable_audit_default_retention` | Terraform | `stage == "dev"` (validation + resource precondition) | `deploy/regional/s3.tf:L31-L50` |
| kube-proxy sidecar | absent ↔ present in base task definition | `enable_kube_proxy` | Terraform | none | `deploy/regional/ecs.tf:L216-L266` |

## 6. Data-flow traces (wiring as declared)

**T1 — scheduled task reaping.** (1) EventBridge rule `P-S-reap-tasks` fires on `rate(<reaper_schedule_minutes> minutes)` `deploy/regional/lambda-reap-tasks.tf:L82-L85`. (2) Target `ReapTasksLambda` → function `P-S-reap-tasks`, allowed by permission `AllowExecutionFromEventBridge` with `source_arn` = the rule `deploy/regional/lambda-reap-tasks.tf:L91-L104`. (3) Function receives env `ECS_CLUSTER` only `deploy/regional/lambda-reap-tasks.tf:L67-L71`. Behaviour → domain 03.

**T2 — ECS lifecycle events.** (1) Rule `P-S-task-lifecycle` matches `aws.ecs` / `ECS Task State Change` for this cluster ARN with `lastStatus` RUNNING or STOPPED `deploy/regional/lambda-reap-tasks.tf:L29-L40`. (2) Target is the same reap-tasks function; permission `AllowTaskLifecycleEvents` `deploy/regional/lambda-reap-tasks.tf:L42-L53`. Test: `deploy/regional/tests/operations-metrics.tftest.hcl:L35`.

**T3 — scheduled finalization.** (1) Rule `P-S-reap-investigations`, `rate(<investigation_reaper_schedule_hours> hours)` `deploy/regional/lambda-reap-investigations.tf:L303-L306`. (2) Target `ReapInvestigationsLambda`; permission scoped to the rule `deploy/regional/lambda-reap-investigations.tf:L312-L325`. (3) Function runs in `subnet_ids` with SG `reaper_lambda`, mounts EFS through `aws_efs_access_point.reaper` at `/mnt/efs`, at most one concurrent execution `deploy/regional/lambda-reap-investigations.tf:L264-L290`. (4) Env: `ECS_CLUSTER`, `EFS_FILESYSTEM_ID`, `INVESTIGATION_EXPIRY_HOURS`, `S3_AUDIT_BUCKET`, `AWS_ACCOUNT_ID`, `TASK_DEFINITION_FAMILY`, `CLOSE_QUIET_SECONDS`, `CLOSE_REQUESTS_PER_RUN`, `CLOSE_STALE_RECLAIM` `deploy/regional/lambda-reap-investigations.tf:L266-L278`.

**T4 — CLI → create-investigation.** (1) CLI assumes `PFX-lambda-invoker` (web identity) `deploy/account/modules/shared-iam/lambda-invoker.tf:L13-L24`. (2) Role may `lambda:InvokeFunction` on the function ARN ("Direct SDK invocation") `deploy/regional/iam.tf:L285-L293`; a Function URL with `AWS_IAM` auth and a resource permission for the same role also exists `deploy/regional/lambda-create-investigation.tf:L113-L139`. (3) Function env carries cluster, task-definition family, role ARNs, subnets, SG, EFS ID, audit bucket, `REQUIRED_GROUPS`, `ABAC_TAG_KEY`, timeouts, `INVESTIGATION_EXPIRY_HOURS` `deploy/regional/lambda-create-investigation.tf:L34-L61`. (4) `get_config` returns a subset to the CLI `lambda/create-investigation/handler.py:L1079-L1092`.

**T5 — PagerDuty → investigation.** (1) Partner source → event bus named after the source `deploy/regional/pagerduty-intake.tf:L19-L22`. (2) Rule filters `incident.trigger` for configured service IDs `deploy/modules/pagerduty-intake/main.tf:L25-L32`. (3) Target = SQS intake queue; delivery failures → DLQ `deploy/modules/pagerduty-intake/main.tf:L88-L94`. (4) Event source mapping, batch 1, max concurrency 5 → intake Lambda `deploy/modules/pagerduty-intake/main.tf:L191-L199`. (5) Intake Lambda reads SSM parameter `TOKEN_PARAMETER`, and may invoke only the ARNs in `ROUTES` `deploy/modules/pagerduty-intake/main.tf:L130-L139`. (6) Regional creator Lambda (reserved concurrency 1) creates the access point under the tag conditions `deploy/modules/pagerduty-create-investigation/main.tf:L71-L77`, `deploy/modules/pagerduty-create-investigation/main.tf:L141`. Handler behaviour → domain 02.

**T6 — session task → Bedrock.** (1) Task env `CLAUDE_CODE_USE_BEDROCK=1`, `ANTHROPIC_MODEL`, `BOUNDARY_CODEX_BEDROCK_MODEL`, `AWS_REGION` `deploy/regional/ecs.tf:L136-L154`. (2) Private DNS routes `bedrock-runtime` to the interface endpoint; SG admits 443 from the `fargate` SG only `deploy/regional/bedrock-endpoint.tf:L21-L36`. (3) Endpoint policy admits only the task role `deploy/regional/bedrock-endpoint.tf:L41-L63`. (4) Account/Region logging config delivers text to the invocation log group via the logging role; bodies > 100 KB to S3 prefix `large-data` `deploy/regional/bedrock-logging.tf:L56-L76`.

**T7 — published content → session mount.** (1) External workflow assumes `PFX-publisher-<key>` `deploy/account/modules/shared-iam/content-publishing.tf:L45-L57`. (2) Regional grant (source region only) allows writes under its prefix `deploy/regional/iam-content.tf:L69-L90`. (3) Bucket notification `eventbridge = true` feeds S3 Files' service-managed rules `deploy/regional/iam-content-files.tf:L106-L111`. (4) One S3 Files file system per prefix; mount targets per AZ `deploy/regional/s3-files.tf:L3-L8`, `deploy/regional/s3-files.tf:L57-L62`. (5) Task definition mounts each at `/opt/rosa-content/<prefix>` read-only `deploy/regional/ecs.tf:L76-L85`, `deploy/regional/ecs.tf:L178-L183`.

**T8 — HCP workspace → AWS.** (1) Meta workspace declares workload workspaces with a dynamic-credentials variable set `hcp-terraform/rosa-boundary/main.tf:L58-L66`. (2) The aws-creds root authorises workspace names per role group `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L32-L46`. (3) Each root's provider is guarded by `allowed_account_ids = [var.aws_account_id]` `deploy/regional/main.tf:L13-L15`, `deploy/account/main.tf:L14-L16`, `deploy/network/main.tf:L12-L14`.

**T9 — session container wiring.** Base task definition: container `rosa-boundary`, `stopTimeout = 120`, `initProcessEnabled`, env `TASK_TIMEOUT`, `KUBE_PROXY_PORT`, optional `RTA_SERVER` (when `rta_server_url != ""`), awslogs to `/ecs/P-S` `deploy/regional/ecs.tf:L119-L214`. Per-session values (`INVESTIGATION_ID`, `S3_AUDIT_BUCKET`, `TASK_TIMEOUT`, access point) are added by create-investigation when it registers a derived family `lambda/create-investigation/handler.py:L587-L590`, `lambda/create-investigation/handler.py:L716` (→ domain 02).

## 7. Resource lifecycle

### 7.1 Terraform-declared kinds

| Resource kind | Created by / when | Mutated by | Destroyed by / when | What survives | Cite |
|---|---|---|---|---|---|
| Account identities (roles, OIDC providers) | account root apply | account root (trust); regional roots (inline policies only) | account root; regional `removed` blocks never destroy | Roles survive regional destroy | `deploy/account/main.tf:L40-L41`, `deploy/regional/account-handoff.tf:L3-L6` |
| Inline role policies | regional root apply (one owner per (role, policy name)) | regional root | regional root | Other regions' suffixed policies | `deploy/regional/iam.tf:L1-L3` |
| ECS cluster, base task definition, SGs, log groups | regional apply | regional apply (new task-definition revision on change) | regional destroy | — | `deploy/regional/ecs.tf:L2-L3`, `deploy/regional/ecs.tf:L269-L276` |
| EFS file system, mount targets, `sre` and `reaper` access points | regional apply | — | regional destroy | Runtime-created access points are not in state (7.2) | `deploy/regional/efs.tf:L2-L14` |
| Audit bucket | regional apply | Object Lock config in place | Not `force_destroy`; Object Lock COMPLIANCE versions cannot be deleted before retention | Locked versions for `retention_days` | `deploy/regional/s3.tf:L2-L5`, `deploy/regional/s3.tf:L31-L40` |
| Content bucket | regional apply | publishers; lifecycle expires noncurrent versions | destroy fails if non-empty unless `content_bucket_force_destroy` | — | `deploy/regional/s3-content.tf:L62-L64`, `deploy/regional/s3-content.tf:L196-L209` |
| Bedrock large-payload bucket | regional apply | Bedrock service | objects expire after `retention_days` | — | `deploy/regional/bedrock-large-payloads.tf:L35-L51` |
| KMS keys | regional apply | rotation | scheduled deletion: 7 days (`exec_session`), 30 days (`bedrock_invocations`) | — | `deploy/regional/kms.tf:L4-L5`, `deploy/regional/bedrock-logging.tf:L6-L7` |
| Lambda functions | regional apply; code hash from archive | apply on source change | regional destroy | log groups until retention | `deploy/regional/lambda-reap-tasks.tf:L57-L62` |
| ECR repos | account / regional apply | images expire 90 days after push | `force_delete = false` | — | `deploy/account/ecr-lambda.tf:L7-L9`, `deploy/account/ecr-lambda.tf:L26-L39` |
| VPC and network | network apply | — | network destroy | — | `deploy/network/vpc.tf:L1-L9` |
| HCP workspaces and variables | meta workspace apply | meta workspace | deletions gated by `_deletion_approvals` entries evaluated by an external OPA policy `rosa-deletion-protection` (policy not in repo) | — | `hcp-terraform/rosa-boundary/variables.tf:L7-L16`, `hcp-terraform/rosa-boundary/terraform.auto.tfvars:L1-L7` |

### 7.2 Resource kinds that exist only at runtime (created by code or services, not Terraform)

| Kind | Creator | Name / tag pattern | Destroyed by | Cite |
|---|---|---|---|---|
| Per-investigation EFS access point | create-investigation Lambda and PagerDuty creator Lambda (shared `lambda/common/investigation_store.py`) | root dir `/<cluster_id>/<investigation_id>`, uid/gid 1000; tags `Name=<cluster_id>-<investigation_id>`, `BoundaryResource=investigation`, `ClusterID`, `InvestigationID`, provenance tags, `ManagedBy=rosa-boundary-lambda`, `CreatedAt`; client token = SHA-256 of `[fs, cluster, investigation]` | finalizer (`DeleteAccessPoint`); sre-shared and create-investigation also hold delete grants (→ 01/02/03) | `lambda/common/investigation_store.py:L165-L190`, `deploy/regional/lambda-reap-investigations.tf:L59-L72` |
| Investigation directory on EFS | EFS, on first use of the access point (`CreationInfo`) | `/<cluster_id>/<investigation_id>`, mode `0755` | finalizer via `/mnt/efs`, conditional on `CLOSE_STALE_RECLAIM` (→ 03) | `lambda/common/investigation_store.py:L174-L181`, `deploy/regional/lambda-reap-investigations.tf:L276` |
| Per-session ECS task definition family | create-investigation Lambda (`RegisterTaskDefinition`) | `<base family>-<cluster_id>-<investigation_id>-<YYYYMMDDTHHMMSS>` | create-investigation (`DeregisterTaskDefinition`), finalizer (`deregister_task_definitions`) | `lambda/create-investigation/handler.py:L589-L590`, `lambda/create-investigation/handler.py:L716`, `deploy/regional/lambda-reap-investigations.tf:L37-L41` |
| ECS task (session) | create-investigation Lambda (`RunTask`) | tags `BoundaryResource=session`, `oidc_sub`, `<abac_tag_key>`, `investigation_id`, `cluster_id`, `access_point_id`, `task_timeout`, `created_at`, optional `deadline` | sre-shared (owner), reap-tasks, finalizer, create-investigation (`StopTask`) | `lambda/create-investigation/handler.py:L932-L946`, `lambda/create-investigation/handler.py:L976` |
| Shell (SSM session for ECS Exec) + its log stream | CLI as sre-shared via ECS Exec; SSM agent writes the stream | log group `/ecs/P-S/ssm-sessions` | ends with the connection; stream retained `retention_days` | `deploy/regional/ecs.tf:L11-L19`, `deploy/regional/ecs.tf:L34-L37` |
| Container log streams | ECS agent (awslogs) | prefixes `rosa-boundary/…`, `kube-proxy/…` in `/ecs/P-S` | retention `log_retention_days` | `deploy/regional/ecs.tf:L202-L208`, `deploy/regional/ecs.tf:L253-L259` |
| Task escrow objects | session container on shutdown | `s3://<audit bucket>/<cluster_id>/<investigation>/<YYYYMMDD>/<task>/…` | never by Boundary; Object Lock retention | `entrypoint.sh:L34`, `entrypoint.sh:L42` |
| Close control records and evidence | create-investigation (`requests/`, `intents/`), finalizer (status, evidence, receipts) | `_boundary-close/requests/*`, `_boundary-close/intents/*`, `_boundary-close/status/*`, `_boundary-close/evidence/fsap-*/attempts/*/workspace/*` | never; Object Lock | `deploy/regional/iam.tf:L333-L353`, `deploy/regional/lambda-reap-investigations.tf:L148-L153` |
| IAM role sessions (STS) | STS on `AssumeRoleWithWebIdentity` | sre-shared / lambda-invoker with session tags | expiry (≤ `max_session_duration`) | `deploy/account/modules/shared-iam/oidc.tf:L20-L36` |
| CloudWatch metrics | Lambdas via embedded metric format | namespace `ROSABoundary` | CloudWatch retention | `lambda/reap-tasks/task_observability.py:L75`, `lambda/create-investigation/handler.py:L354` |
| S3 Files synchronisation EventBridge rules | S3 Files service using `content_files` role | `DO-NOT-DELETE-S3-Files*`, `events:ManagedBy = elasticfilesystem.amazonaws.com` | S3 Files service | `deploy/regional/iam-content-files.tf:L59-L65` |
| Bedrock invocation log stream / large-data objects | Bedrock service | stream `aws/bedrock/modelinvocations`; S3 `large-data/AWSLogs/<account>/BedrockModelInvocationLogs/*` | retention `retention_days` | `deploy/regional/iam.tf:L424`, `deploy/regional/bedrock-large-payloads.tf:L77` |
| PagerDuty token SSM SecureString | "populated outside Terraform" (issuer not in repo) | path = `pagerduty_intake.token_parameter_name` | external | `deploy/modules/pagerduty-intake/variables.tf:L37-L39` |
| Cluster kubeconfig secret | **no creator in repo**; only referenced | `arn:aws:secretsmanager:<region>:<account>:secret:rosa-boundary/clusters/<cluster_id>/kubeconfig` (literal `rosa-boundary`, not `PROJECT_NAME`) | — | `lambda/create-investigation/handler.py:L649-L653`, `lambda/create-investigation/handler.py:L694-L701` |
| Lambda container images in ECR | none declared (no pipeline in repo pushes to these repositories) | repository `P/create-investigation-lambda` | lifecycle 90 days | `deploy/account/ecr-lambda.tf:L4-L8` |
| HCP plan/apply IAM roles and `app.terraform.io` OIDC provider | private module `aws-dynamic-creds/tfe` (Terraform, but not declared in this repo) | UNVERIFIED | — | `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L25-L30` |

## 8. Junction assertions

| ID | Assertion | Class | Enforced where | Test evidence |
|---|---|---|---|---|
| A-IN-1 | Regional roots never create the shared roles; they resolve them by name `<prefix>-<suffix>` and attach inline policies only. | `[convention-only]` (name match; a wrong prefix fails the data lookup at plan) | `deploy/regional/account-iam.tf:L10-L33` | `deploy/regional/tests/iam-ownership.tftest.hcl:L105`, `deploy/account/tests/baseline.tftest.hcl:L38` |
| A-IN-2 | Exactly one region uses unsuffixed inline policy names; all others append `-<aws_region>`. Agreement of `legacy_policy_region` across workspaces is not checked by Terraform. | `[convention-only]` | `deploy/regional/account-iam.tf:L5-L7`, `deploy/regional/variables.tf:L7-L14` | `deploy/regional/tests/iam-ownership.tftest.hcl:L337`, `deploy/regional/tests/iam-ownership.tftest.hcl:L382` |
| A-IN-3 | Every Terraform root refuses to run against an account other than `var.aws_account_id`. | `[code-enforced]` (provider `allowed_account_ids`) | `deploy/account/main.tf:L16`, `deploy/network/main.tf:L14`, `deploy/regional/main.tf:L15` | none found |
| A-IN-4 | create-investigation is ZIP-packaged and cannot be planned without an explicit Powertools layer revision, and only in `us-east-1` or `us-west-2`. | `[code-enforced]` (resource precondition) | `deploy/regional/lambda-create-investigation.tf:L78`, `deploy/regional/lambda-create-investigation.tf:L92-L97` | `deploy/regional/tests/create-investigation-package.tftest.hcl:L21`, `deploy/regional/tests/create-investigation-package.tftest.hcl:L56`, `deploy/regional/tests/create-investigation-package.tftest.hcl:L68` |
| A-IN-5 | Only the lambda-invoker role may call the Function URL; URL auth is `AWS_IAM`. | `[IAM-enforced]` | `deploy/regional/lambda-create-investigation.tf:L115`, `deploy/regional/lambda-create-investigation.tf:L134-L139` | `deploy/regional/tests/iam-ownership.tftest.hcl:L217-L218`, `deploy/regional/tests/create-investigation-package.tftest.hcl:L96-L97` (auth type only; principal not asserted) |
| A-IN-6 | Only the two declared EventBridge rules may invoke reap-tasks via `events.amazonaws.com`; only the schedule rule may invoke reap-investigations. | `[IAM-enforced]` (`source_arn`) | `deploy/regional/lambda-reap-tasks.tf:L47-L53`, `deploy/regional/lambda-reap-tasks.tf:L98-L104`, `deploy/regional/lambda-reap-investigations.tf:L319-L325` | `deploy/regional/tests/operations-metrics.tftest.hcl:L35` |
| A-IN-7 | At most one reap-investigations execution runs at a time per deployment. | `[IAM-enforced]`-equivalent: enforced by the Lambda service setting `reserved_concurrent_executions = 1`, not by code or an IAM policy | `deploy/regional/lambda-reap-investigations.tf:L259-L264` | none found in tftests |
| A-IN-8 | At most one PagerDuty creator execution per region. | same mechanism | `deploy/modules/pagerduty-create-investigation/main.tf:L137-L141` | none found (no tftest asserts `reserved_concurrent_executions`) |
| A-IN-9 | The audit bucket's default COMPLIANCE retention can be omitted only when `stage == "dev"`. | `[code-enforced]` (variable validation + resource precondition) | `deploy/regional/variables.tf:L148-L151`, `deploy/regional/s3.tf:L45-L50` | `deploy/regional/tests/audit-retention.tftest.hcl:L46`, `deploy/regional/tests/audit-retention.tftest.hcl:L60`, `deploy/regional/tests/audit-retention.tftest.hcl:L146` |
| A-IN-10 | Audit and content data never share a bucket; names differ by the `-content` suffix. | `[convention-only]` (separate resources) | `deploy/regional/s3-content.tf:L3-L6`, `deploy/regional/s3-content.tf:L19` | `deploy/regional/tests/content-storage.tftest.hcl:L105` |
| A-IN-11 | The Bedrock Runtime interface endpoint accepts traffic only from the session-task SG and only the task role as principal. | `[IAM-enforced]` (SG rule + endpoint policy) | `deploy/regional/bedrock-endpoint.tf:L21-L28`, `deploy/regional/bedrock-endpoint.tf:L43-L62` | none found for the endpoint specifically |
| A-IN-12 | The task role cannot use the finalizer's root access point. | `[IAM-enforced]` (EFS file-system policy Deny) | `deploy/regional/efs.tf:L132-L148` | none found in tftests (→ 03/04) |
| A-IN-13 | Each publisher role trusts exactly one `repo:<repository>:ref:refs/heads/<branch>` subject and the single audience `sts.amazonaws.com`. | `[IAM-enforced]` (trust `StringEquals`); input syntax `[code-enforced]` | `deploy/account/modules/shared-iam/content-publishing.tf:L51-L56`, `deploy/account/modules/shared-iam/variables.tf:L91-L100` | `deploy/account/tests/content-publishing.tftest.hcl:L64`, `deploy/account/tests/content-publishing.tftest.hcl:L162` |
| A-IN-14 | Publisher grants and content replication are attached only in `replication.primary_region`. | `[code-enforced]` (precondition, local filter) | `deploy/regional/iam-content.tf:L76-L79`, `deploy/regional/s3-content.tf:L30-L34` | `deploy/regional/tests/content-storage.tftest.hcl:L1064`, `deploy/regional/tests/content-storage.tftest.hcl:L1017` |
| A-IN-15 | ECR registry replication has a single owner (account root) and covers both Boundary and TA Lambda repositories. | `[convention-only]` (AWS registry singleton; nothing prevents a second declarer) | `deploy/account/ecr-lambda.tf:L52-L61` | `deploy/account/tests/ecr-lambda.tftest.hcl:L55`, `deploy/account/tests/ecr-lambda.tftest.hcl:L82` |
| A-IN-16 | The metrics-read grant can exist only in the legacy policy region and only after the account role exists. | `[code-enforced]` (validation, precondition, failing lookup) | `deploy/regional/variables.tf:L346-L349`, `deploy/regional/iam.tf:L42-L47`, `deploy/regional/account-iam.tf:L38-L43` | `deploy/regional/tests/iam-ownership.tftest.hcl:L462`, `deploy/account/tests/shared-iam.tftest.hcl:L139` |
| A-IN-17 | The PagerDuty intake (bus, queue, intake Lambda) can be declared only in `us-east-1`; the per-region creator Lambda is always declared. | `[code-enforced]` (precondition) / unconditional module | `deploy/regional/pagerduty-intake.tf:L24-L29`, `deploy/regional/pagerduty-create-investigation.tf:L1-L11` | `deploy/regional/tests/pagerduty.tftest.hcl:L50`, `deploy/regional/tests/pagerduty-creator.tftest.hcl:L15` |
| A-IN-18 | Only the intake rule (and SQS dead-lettering on the DLQ) can send to the PagerDuty queues, regardless of identity grants. | `[IAM-enforced]` (queue policy Deny) | `deploy/modules/pagerduty-intake/main.tf:L71-L84` | `deploy/modules/pagerduty-intake/tests/intake.tftest.hcl:L43`, `deploy/modules/pagerduty-intake/tests/intake.tftest.hcl:L64` |
| A-IN-19 | `claude_default_model` must be a key of the pinned inference-profile map and, when agreements are declared, resolve to an approved foundation model; US/EU profiles must match the region geography. | `[code-enforced]` (variable validation) | `deploy/regional/variables.tf:L70-L96`, `deploy/regional/main.tf:L91-L98` | `deploy/regional/tests/claude_default_model.tftest.hcl:L199`, `deploy/regional/tests/claude_default_model.tftest.hcl:L213` |
| A-IN-20 | `task_timeout_default` ≤ 28800 s. | `[code-enforced]` (validation) | `deploy/regional/variables.tf:L315-L324` | `deploy/regional/tests/session-timeout.tftest.hcl:L34` |
| A-IN-21 | Session tasks reach ECR/Quay and AWS APIs only if each `subnet_ids` entry has a default route via NAT/IGW. | `[documented-not-enforced]` at apply (a `check` block warns, it does not block) | `deploy/regional/main.tf:L58-L70` | none found |
| A-IN-22 | Human apply gate on regional workspaces: both auto-apply flags are declared `false` for all four regional workspaces. | `[convention-only]` (declared desired setting; effective HCP state not asserted) | `hcp-terraform/rosa-boundary/main.tf:L365-L366`, `hcp-terraform/rosa-boundary/main.tf:L542-L543`, `hcp-terraform/rosa-boundary/main.tf:L951-L952`, `hcp-terraform/rosa-boundary/main.tf:L1196-L1197` | none found |
| A-IN-23 | Workspace AWS access is limited to workspaces named in the aws-creds role group. | `[IAM-enforced]` per the private module's trust (UNVERIFIED: module source not in repo) | `hcp-terraform/aws-creds/rosa-boundary-prod/main.tf:L33-L48` | none found |
| A-IN-24 | `RTA_SERVER` reaches only the main container and is HTTPS-origin-only. | `[code-enforced]` (validation; conditional env) | `deploy/regional/variables.tf:L37-L43`, `deploy/regional/ecs.tf:L169-L176` | `deploy/regional/tests/rta-server.tftest.hcl:L103`, `deploy/regional/tests/rta-server.tftest.hcl:L183` |

## 9. Artifacts and evidence

| Artifact | Location / name pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Container logs | `/ecs/P-S`, streams `rosa-boundary/…`, `kube-proxy/…` | ECS agent | CLI audit commands, operators | `log_retention_days` (default 7; workspaces set 90) | `deploy/regional/ecs.tf:L26-L31`, `hcp-terraform/rosa-boundary/main.tf:L506-L507` |
| Shell transcripts | `/ecs/P-S/ssm-sessions` | SSM agent in task | audit readers | `retention_days` (90), KMS-encrypted | `deploy/regional/ecs.tf:L34-L40` |
| Lambda logs | `/aws/lambda/P-S-{create-investigation,reap-tasks,reap-investigations,pagerduty-create-investigation,pagerduty-intake}` | Lambda runtime | operators | `log_retention_days` (intake/creator modules default 30; regional passes its value) | `deploy/regional/lambda-create-investigation.tf:L4-L7`, `deploy/regional/pagerduty-create-investigation.tf:L8` |
| Audit objects | bucket `A-P-S-R` | task, create-investigation, finalizer | audit readers, sre-shared (receipt) | Versioned; Object Lock COMPLIANCE `retention_days` by default; incomplete multipart aborted after 7 days | `deploy/regional/s3.tf:L8-L40`, `deploy/regional/s3.tf:L160-L164` |
| Audit replica | `audit_replication_bucket_arn` (external account) | S3 replication | external | declared here only as destination | `deploy/regional/s3.tf:L100-L107` |
| Bedrock invocation logs | `/aws/bedrock/P-S/model-invocations`; bucket `A-P-S-R-bedrock-invocations` | Bedrock | restricted readers | `retention_days`; S3 expiration `retention_days` | `deploy/regional/bedrock-logging.tf:L48-L52`, `deploy/regional/bedrock-large-payloads.tf:L43-L45` |
| Published content | bucket `A-P-S-R-content`, prefixes `ops-sop/`, `rosa-claude-plugins/`, `managed-notifications/` | publishers | tasks (S3 Files, S3) | versioned; noncurrent versions expire after 30 days; no current-object expiry | `deploy/regional/variables.tf:L448-L452`, `deploy/regional/s3-content.tf:L190-L204` |
| PagerDuty DLQ | SQS `P-S-pagerduty-intake-dlq` | EventBridge / SQS redrive | operators | 14 days | `deploy/modules/pagerduty-intake/main.tf:L35-L39` |
| Terraform test evidence | `deploy/*/tests/*.tftest.hcl`, `deploy/account/tests/test_replication_topology.py` | — | CI / contributors | — | `deploy/account/tests/test_replication_topology.py:L1-L11` |
| Deletion approvals | `_deletion_approvals` tfvars entries | PR authors | external OPA policy | time-boxed by `expires_at` | `deploy/regional/terraform.auto.tfvars:L1-L9` |

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-IN-1 | Regional root planned before the account root created the roles, or with a different `account_role_name_prefix` | data lookups fail; nothing applied | none (ordering is documentary) | `deploy/regional/account-iam.tf:L10-L33` |
| F-IN-2 | `enable_metrics_read_grant` set before the account role exists | plan fails with NoSuchEntity | apply account flag first | `deploy/regional/account-iam.tf:L38-L43` |
| F-IN-3 | Two regional workspaces both use the unsuffixed policy names (same `aws_region == legacy_policy_region` misconfiguration, or mismatched `legacy_policy_region`) | each apply overwrites the other's inline policy on the shared role | none; "Never independently designate a second legacy owner" | `deploy/regional/variables.tf:L8`, `deploy/regional/account-iam.tf:L5-L7` |
| F-IN-4 | `enable_kube_proxy = true` (the regional Makefile's default for local dev) and no kubeconfig secret exists for the target cluster | derived task definition references `secret:rosa-boundary/clusters/<cluster_id>/kubeconfig`; main container `dependsOn` kube-proxy `HEALTHY`; no resource creates the secret | none in source | `deploy/regional/Makefile:L28`, `deploy/regional/ecs.tf:L129-L134`, `lambda/create-investigation/handler.py:L649-L653` |
| F-IN-5 | A subnet lacks a NAT/IGW default route | `check` reports; apply proceeds; tasks cannot pull the image | fix routing | `deploy/regional/main.tf:L58-L70` |
| F-IN-6 | Content replication enabled without role ARN / with mismatched prefix map, wrong bucket name or key region | plan fails (preconditions) | correct inputs | `deploy/regional/s3-content.tf:L256-L290` |
| F-IN-7 | ECR replication requested without the source repo | plan fails (precondition) | enable `enable_lambda_ecr_source` | `deploy/account/ecr-lambda.tf:L87-L92` |
| F-IN-8 | Regional destroy while runtime-created access points / derived task definitions exist | not addressed by Terraform (those objects are outside state) | none in source; UNVERIFIED how AWS responds to deleting the file system with access points (settle with a live test) | `deploy/regional/efs.tf:L2-L14`, `lambda/common/investigation_store.py:L167` |
| F-IN-9 | PagerDuty intake message fails 5 receives, or EventBridge cannot deliver | message in DLQ, retained 14 days | manual redrive (allowed `byQueue`) | `deploy/modules/pagerduty-intake/main.tf:L45-L57`, `deploy/modules/pagerduty-intake/main.tf:L92-L94` |
| F-IN-10 | `_deletion_approvals` entries past `expires_at` remain in tfvars (regional entry expired 2026-11-17; meta-workspace entries expired 2026-12-07 and 2026-12-10; stage aws-creds entries 2026-10-31) | inert approvals; effect depends on external policy | none | `deploy/regional/terraform.auto.tfvars:L5-L6`, `hcp-terraform/rosa-boundary/terraform.auto.tfvars:L5`, `hcp-terraform/rosa-boundary/terraform.auto.tfvars:L47`, `hcp-terraform/aws-creds/rosa-boundary-stage/terraform.auto.tfvars:L4` |
| F-IN-11 | A targeted plan prunes variable validation for `disable_audit_default_retention` | resource precondition still rejects | built-in backstop | `deploy/regional/s3.tf:L42-L50` |

## 11. Configuration conditionals

### 11.1 `deploy/regional/variables.tf` (complete)

| Variable | Default | Runtime effect | Cite |
|---|---|---|---|
| `account_role_name_prefix` | `""` → `P-S` | which shared roles this region binds to | `deploy/regional/variables.tf:L1-L5` |
| `legacy_policy_region` | required | policy-name suffix; gate for metrics grant | `deploy/regional/variables.tf:L7-L14` |
| `aws_account_id`, `aws_region` | required | provider guard; region in ARNs, env `AWS_REGION`, endpoint service name | `deploy/regional/variables.tf:L16-L29` |
| `rta_server_url` | `""` | sets task env `RTA_SERVER` when non-empty | `deploy/regional/variables.tf:L31-L35` |
| `bedrock_model_agreements` | `{}` | validation input only in this root | `deploy/regional/variables.tf:L54-L58` |
| `claude_default_model` | `us.anthropic.claude-sonnet-5-5` | task env `ANTHROPIC_MODEL` | `deploy/regional/variables.tf:L60-L63` |
| `codex_default_model` | `""` | task env `BOUNDARY_CODEX_BEDROCK_MODEL`; empty "skips Codex initialization" | `deploy/regional/variables.tf:L99-L102` |
| `project`, `stage` | `rosa-boundary`, `dev` | all names | `deploy/regional/variables.tf:L110-L119` |
| `retention_days` | 90 | Object Lock default days; `ssm-sessions` and Bedrock log retention; Bedrock payload expiry | `deploy/regional/variables.tf:L127-L130` |
| `disable_audit_default_retention` | `false` | omits Object Lock default rule (dev only) | `deploy/regional/variables.tf:L139-L142` |
| `container_image` | required | session and kube-proxy container image | `deploy/regional/variables.tf:L154-L157` |
| `powertools_layer_revision` | `null` | create-investigation layer; null fails the plan | `deploy/regional/variables.tf:L159-L162` |
| `lambda_ecr_destination_source_region` | `""` | creates the replica ECR repo | `deploy/regional/variables.tf:L170-L173` |
| `container_cpu`, `container_memory` | 1024, 2048 | task size | `deploy/regional/variables.tf:L181-L195` |
| `kube_proxy_port` | 8001 | env `KUBE_PROXY_PORT`; sidecar listen port | `deploy/regional/variables.tf:L203-L207` |
| `enable_kube_proxy` | `false` | adds `kube-proxy` sidecar, `proxy-tmp` volume, `dependsOn` | `deploy/regional/variables.tf:L209-L213` |
| `vpc_id`, `subnet_ids` | required (≥ 2 subnets) | task/Lambda/mount-target placement; `SUBNETS` env | `deploy/regional/variables.tf:L215-L228` |
| `log_retention_days` | 7 | container and Lambda log retention | `deploy/regional/variables.tf:L230-L233` |
| `default_tags`, `ignored_tag_keys`, `tags` | `{}`, `[]`, `{}` | tagging only | `deploy/regional/variables.tf:L241-L257` |
| `keycloak_issuer_url` | required | Lambda env `KEYCLOAK_URL`/`KEYCLOAK_REALM` (regex split on `/realms/`); provider lookup | `deploy/regional/variables.tf:L259-L262`, `deploy/regional/lambda-create-investigation.tf:L35-L36` |
| `oidc_client_id` | `rosa-boundary-sre` | env `KEYCLOAK_CLIENT_ID` | `deploy/regional/variables.tf:L264-L268` |
| `abac_tag_key` | `uuid` | env `ABAC_TAG_KEY`; tag key in sre-shared policy | `deploy/regional/variables.tf:L270-L274` |
| `stage_keycloak_issuer_url`, `stage_oidc_client_id`, `prod_keycloak_issuer_url`, `prod_oidc_client_id` | `""` | extra issuer env vars; provider lookups | `deploy/regional/variables.tf:L276-L298`, `deploy/regional/lambda-create-investigation.tf:L55-L58` |
| `required_groups` | required, non-empty | env `REQUIRED_GROUPS` | `deploy/regional/variables.tf:L300-L313` |
| `task_timeout_default`, `task_timeout_minimum` | 28800, 30 | env `TASK_TIMEOUT`, `TASK_TIMEOUT_DEFAULT`, `TASK_TIMEOUT_MINIMUM` | `deploy/regional/variables.tf:L315-L330`, `deploy/regional/lambda-create-investigation.tf:L53-L54` |
| `enable_metrics_read_grant` | `false` | attaches metrics-read policy | `deploy/regional/variables.tf:L338-L341` |
| `audit_replication_bucket_arn`, `audit_replication_account_id` | `""` | audit replication config + policy | `deploy/regional/variables.tf:L352-L361` |
| `_deletion_approvals` | `[]` | **referenced by no resource** (consumed by an external OPA policy) | `deploy/regional/variables.tf:L367-L376` |
| `reaper_schedule_minutes` | 15 | reap-tasks schedule | `deploy/regional/variables.tf:L378-L381` |
| `investigation_reaper_schedule_hours` | 8 | finalizer schedule | `deploy/regional/variables.tf:L389-L392` |
| `investigation_grace_period_hours` | 168 | env `INVESTIGATION_EXPIRY_HOURS` in create-investigation, finalizer and PagerDuty creator | `deploy/regional/variables.tf:L400-L403`, `deploy/regional/lambda-create-investigation.tf:L60` |
| `investigation_close_quiet_seconds` | 15 | env `CLOSE_QUIET_SECONDS` | `deploy/regional/variables.tf:L411-L414` |
| `investigation_close_requests_per_run` | 3 | env `CLOSE_REQUESTS_PER_RUN` | `deploy/regional/variables.tf:L422-L425` |
| `investigation_stale_reclaim_directories` | `true` | env `CLOSE_STALE_RECLAIM` | `deploy/regional/variables.tf:L433-L436` |
| `content_prefixes` | 3 prefixes | S3 Files file systems, mounts, grants | `deploy/regional/variables.tf:L445-L452` |
| `content_publisher_role_arns` | `{}` | publisher grants | `deploy/regional/variables.tf:L502-L505` |
| `content_replication_role_arn` | `""` | replication role | `deploy/regional/variables.tf:L513-L516` |
| `replication` | `null` | content replication (ECR part is consumed by the account root) | `deploy/regional/variables.tf:L524-L537` |
| `content_noncurrent_version_days` | 30 | content lifecycle | `deploy/regional/variables.tf:L569-L572` |
| `content_bucket_force_destroy` | `false` | content bucket destroy behaviour | `deploy/regional/variables.tf:L580-L583` |
| `task_ephemeral_storage_gib` | 21 | task ephemeral storage | `deploy/regional/variables.tf:L586-L589` |
| `pagerduty_intake` (declared in `pagerduty-intake.tf`) | `null` | partner bus + intake module | `deploy/regional/pagerduty-intake.tf:L3-L12` |

### 11.2 `deploy/account/variables.tf` (complete)

| Variable | Default | Effect | Cite |
|---|---|---|---|
| `aws_account_id`, `aws_region` | required | provider guard, import IDs, ECR `registry_id` | `deploy/account/variables.tf:L1-L13` |
| `enable_lambda_ecr_source` | `false` | ECR source repo | `deploy/account/variables.tf:L15-L19` |
| `lambda_ecr_replication_regions` | `[]` | deprecated fallback for replication destinations | `deploy/account/variables.tf:L24-L27` |
| `replication` | `null` | ECR destinations (keys); must have `primary_region == aws_region` | `deploy/account/variables.tf:L43-L69` |
| `project`, `stage` | `rosa-boundary`, `dev` | names | `deploy/account/variables.tf:L71-L78` |
| `tags`, `default_tags`, `ignored_tag_keys` | `{}`, `{}`, `[]` | tagging | `deploy/account/variables.tf:L85-L99` |
| `adopt_existing_resources` | `false` | enables `import` blocks | `deploy/account/variables.tf:L101-L105` |
| `role_name_prefix` | `""` | role names (≤ 36 chars) | `deploy/account/variables.tf:L107-L115` |
| `legacy_policy_region` | required | **output-only** (`regional_iam_contract`); no resource reads it | `deploy/account/variables.tf:L117-L124`, `deploy/account/outputs.tf:L8-L11` |
| `legacy_role_tag_region` | required | `Region` tag on roles; default Bedrock logging source region | `deploy/account/variables.tf:L126-L133` |
| `bedrock_logging_source_regions` | `[]` | Bedrock logging trust `aws:SourceArn` list | `deploy/account/variables.tf:L135-L143` |
| `enable_s3_replication_role` | `false` | audit replication role | `deploy/account/variables.tf:L145-L149` |
| `enable_metrics_read_role`, `metrics_read_trusted_principal_arns`, `metrics_read_session_duration` | `false`, `[]`, 3600 | metrics-read role | `deploy/account/variables.tf:L152-L168` |
| `create_github_actions_oidc_provider` | `true` | provider create vs lookup | `deploy/account/variables.tf:L170-L174` |
| `content_publisher_sources`, `content_publisher_session_duration` | 3 sources, 3600 | publisher roles | `deploy/account/variables.tf:L176-L193` |
| `oidc_session_duration` | 3600 | sre-shared `max_session_duration` | `deploy/account/variables.tf:L195-L198` |
| `enable_uuid_allowlist`, `allowed_uuids` | `false`, `[]` | trust condition `aws:RequestTag/uuid` | `deploy/account/variables.tf:L199-L206` |
| `enable_oidc_group_enforcement`, `required_oidc_role` | `true`, `ai-sd-sre` | trust condition `aws:RequestTag/roles` | `deploy/account/variables.tf:L207-L214` |
| `bedrock_budget_tag_region` | required | budget `Region` tag | `deploy/account/variables.tf:L216-L219` |
| `bedrock_model_agreements` | `{}` | model agreements | `deploy/account/variables.tf:L221-L225` |
| `bedrock_monthly_budget_usd`, `bedrock_budget_notification_email` | required | budget | `deploy/account/variables.tf:L227-L243` |
| `keycloak_issuer_url`, `keycloak_thumbprint` (sensitive), `oidc_client_id` | required, required, `rosa-boundary-sre` | primary OIDC provider | `deploy/account/variables.tf:L245-L257` |
| `stage_keycloak_*`, `prod_keycloak_*` (issuer, thumbprint, client ID) | `""` | optional OIDC providers and trust statements | `deploy/account/variables.tf:L259-L287` |

### 11.3 `deploy/network/variables.tf` (complete)

| Variable | Default | Effect | Cite |
|---|---|---|---|
| `aws_account_id` | `150100906299` | provider guard | `deploy/network/variables.tf:L1-L4` |
| `aws_region` | `us-east-1` | region | `deploy/network/variables.tf:L12-L15` |
| `project`, `stage` | `rosa-boundary`, `stage` | names | `deploy/network/variables.tf:L23-L37` |
| `vpc_cidr` | `10.80.0.0/20` | VPC | `deploy/network/variables.tf:L45-L48` |
| `availability_zones` | `us-east-1a`, `us-east-1b` | subnet count | `deploy/network/variables.tf:L56-L62` |
| `public_subnet_cidrs`, `private_subnet_cidrs` | `10.80.0.0/24`,`10.80.1.0/24`; `10.80.8.0/24`,`10.80.9.0/24` | subnets | `deploy/network/variables.tf:L85-L110` |
| `nat_strategy` | `single` | NAT count | `deploy/network/variables.tf:L132-L135` |
| `default_tags`, `ignored_tag_keys`, `additional_tags` | `{}`, `[]`, `{}` | tagging | `deploy/network/variables.tf:L143-L159` |
| `_deletion_approvals` | `[]` | **referenced by no resource** | `deploy/network/variables.tf:L161-L170` |

### 11.4 Variables declared but referenced by no resource

Method: for every `variable` block, searched `var.<name>` in the same directory's `.tf` files, excluding validation lines.

| Root / module | Variable | Finding | Cite |
|---|---|---|---|
| regional | `_deletion_approvals` | zero references; tagged `tflint-ignore: terraform_unused_declarations` | `deploy/regional/variables.tf:L367-L368` |
| network | `_deletion_approvals` | zero references | `deploy/network/variables.tf:L161-L162` |
| account | `legacy_policy_region` | only an output reads it | `deploy/account/outputs.tf:L10` |
| regional | `bedrock_model_agreements` | only a variable validation reads it | `deploy/regional/variables.tf:L88-L93` |
| module pagerduty-intake | `event_bus_arn` | only a precondition reads it | `deploy/modules/pagerduty-intake/main.tf:L179` |
| hcp meta / aws-creds | `_deletion_approvals` | zero references | `hcp-terraform/rosa-boundary/variables.tf:L7-L8` |

Every other regional and account variable is referenced by at least one resource, local, provider or module argument.

### 11.5 Local-dev overrides in `deploy/regional/Makefile`

| Env → variable | Default in Makefile | Note | Cite |
|---|---|---|---|
| `KEYCLOAK_ISSUER_URL` → `TF_VAR_keycloak_issuer_url` | from `.env` | — | `deploy/regional/Makefile:L22` |
| `STAGE_KEYCLOAK_ISSUER_URL`, `STAGE_OIDC_CLIENT_ID` | from `.env` | — | `deploy/regional/Makefile:L23-L24` |
| `TF_VAR_abac_tag_key` | `uuid` | — | `deploy/regional/Makefile:L27` |
| `TF_VAR_enable_kube_proxy` | **`true`** | differs from the variable default `false` | `deploy/regional/Makefile:L28`, `deploy/regional/variables.tf:L212` |
| target `lambda` | `-target` create-investigation function, URL, permission, `-auto-approve` | — | `deploy/regional/Makefile:L96-L105` |

## 12. Drift

| # | Doc | Doc says | Source says | Cites |
|---|---|---|---|---|
| D-IN-1 | `openwiki/infrastructure/hcp-terraform-workspaces.md` | `auto_apply = false` on three entries (staging credentials, staging east network, production credentials), `true` on the other nine | seven entries declare `false`/`false` (adds the four regional workspaces); five declare `true`/`true` | `openwiki/infrastructure/hcp-terraform-workspaces.md:L92`, `hcp-terraform/rosa-boundary/main.tf:L365-L366`, `hcp-terraform/rosa-boundary/main.tf:L542-L543`, `hcp-terraform/rosa-boundary/main.tf:L951-L952`, `hcp-terraform/rosa-boundary/main.tf:L1196-L1197` |
| D-IN-2 | same | "Git declares auto-apply for both" staging regional and both production regional workspaces; "only `rosa-boundary-prod-aws-creds` declares `auto_apply = false`"; line anchors (`L579-L580`, `L771`, `L1028-L1029`, `L1301-L1302`) | all four regional workspaces declare `false`; the cited line numbers no longer hold those settings | `openwiki/infrastructure/hcp-terraform-workspaces.md:L103`, `openwiki/infrastructure/hcp-terraform-workspaces.md:L107`, `openwiki/infrastructure/hcp-terraform-workspaces.md:L136`, `hcp-terraform/rosa-boundary/main.tf:L694-L696` |
| D-IN-3 | `openwiki/infrastructure/regional-runtime.md` | "the Quay pull-through cache the ECS task image uses" | no pull-through-cache rule is declared in any Boundary root; the only trace is an expired deletion approval for `aws_ecr_pull_through_cache_rule.quay[0]`; workspaces pin `container_image` directly to `quay.io/...` | `openwiki/infrastructure/regional-runtime.md:L99`, `deploy/regional/terraform.auto.tfvars:L5`, `hcp-terraform/rosa-boundary/main.tf:L459-L460` |
| D-IN-4 | `docs/architecture/overview.md` | "ECR — Stores the `rosa-boundary` container image (multi-arch manifest)" | no ECR repository for the session image is declared; Konflux builds `linux/x86_64` only and pushes to Quay | `docs/architecture/overview.md:L170`, `.tekton/rosa-boundary-push.yaml:L42-L46` |
| D-IN-5 | `hcp-terraform/rosa-boundary/main.tf` comment (source-internal) | prod account: "Lambda still uses the existing Quay cache until a separate cutover" | the create-investigation function is ZIP-only | `hcp-terraform/rosa-boundary/main.tf:L717-L718`, `deploy/regional/lambda-create-investigation.tf:L78` |
| D-IN-6 | `deploy/regional/lambda-create-investigation.tf` header comment | "per-user IAM roles and ECS tasks" | no per-user IAM role exists; all SREs share `sre-shared` | `deploy/regional/lambda-create-investigation.tf:L1`, `deploy/account/modules/shared-iam/oidc.tf:L9-L11` |
| D-IN-7 | `docs/staging-deployment.md` | stage regional workspace "Deploys … Lambda functions (create-investigation, reap-tasks)" | the root also declares reap-investigations and the PagerDuty creator unconditionally | `docs/staging-deployment.md:L177`, `deploy/regional/lambda-reap-investigations.tf:L248-L250`, `deploy/regional/pagerduty-create-investigation.tf:L1-L4` |

`docs/architecture/domain-taxonomy.md` claims in this domain (the doc pins itself to commit `bf656e1`, `docs/architecture/domain-taxonomy.md:L10`):

| Claim | Verdict | Cite |
|---|---|---|
| Boundary separates account-wide trust, networking and regional workloads | Confirmed: three roots, three states | `deploy/account/main.tf:L12-L13`, `deploy/network/vpc.tf:L1`, `deploy/regional/account-iam.tf:L1-L2` |
| "An HCP Terraform workspace manages infrastructure state" | Confirmed as declared (12 workload workspaces) | `hcp-terraform/rosa-boundary/main.tf:L58-L63` |
| Separate Konflux pipelines build component images | Confirmed | `.tekton/rosa-boundary-push.yaml:L31-L34`, `.tekton/rosa-trusted-actions-push.yaml:L18` |
| An ECS task definition describes how to launch the session containers | Confirmed, with nuance: the Terraform definition is a base; each session runs a runtime-registered derived family | `deploy/regional/ecs.tf:L62-L63`, `lambda/create-investigation/handler.py:L590` |
| The regional create-investigation Lambda ZIP is a different artifact | Confirmed | `deploy/regional/lambda-create-investigation.tf:L77-L79` |
| `stage` and `prod` in config; personal dev "not a fourth tier" | Nuance: Terraform's `stage` variable has a third legal value `dev`, which is the default in the account and regional roots and unlocks the audit-retention opt-out | `deploy/regional/variables.tf:L119-L124`, `deploy/regional/s3.tf:L47` |
| Audit bucket versions objects and uses Object Lock; replication to an audit account is separately configured | Confirmed (default retention rule omittable for `stage = dev`) | `deploy/regional/s3.tf:L8-L14`, `deploy/regional/s3.tf:L17-L40`, `deploy/regional/s3.tf:L106-L107` |
| Published content and Bedrock invocation logs are not investigation escrow | Confirmed: separate buckets and log group | `deploy/regional/s3-content.tf:L3-L6`, `deploy/regional/bedrock-large-payloads.tf:L1-L5` |
| Tag keys `ClusterID`/`InvestigationID` on EFS, `cluster_id`/`investigation_id` on ECS | Confirmed | `lambda/common/investigation_store.py:L185-L186`, `lambda/create-investigation/handler.py:L936-L937` |
| Task reaper enforces task lifetime; investigation reaper is the finalizer | Confirmed by function descriptions | `deploy/regional/lambda-reap-tasks.tf:L59`, `deploy/regional/lambda-reap-investigations.tf:L251` |
| Shell transcript in CloudWatch "when ECS Exec logging is enabled" | Declared always on: `logging = "OVERRIDE"` with an encrypted log group | `deploy/regional/ecs.tf:L11-L19` |
| A named profile selects settings | Confirmed | `internal/config/profiles.go:L330-L345` |

## 13. Disposition of previous open questions

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-IN-1 | Kubeconfig secret has no creator (kube-proxy dormant) | Still-true: the secret is referenced at runtime and readable by the execution role, and no resource or code creates it; `enable_kube_proxy` defaults `false` and no workspace sets it `[maintainer-stated 2026-11-09]` "kept, dormant" is not contradicted. New detail: the regional Makefile defaults it to `true` for local dev | `lambda/create-investigation/handler.py:L649-L653`, `deploy/regional/iam.tf:L79-L90`, `deploy/regional/variables.tf:L209-L213`, `deploy/regional/Makefile:L28` |
| OQ-IN-3 / OQ-ID-12 | Ten `deploy/regional` variables set by workspaces but used by no regional resource | Resolved-in-source: `enable_uuid_allowlist`, `allowed_uuids`, `enable_oidc_group_enforcement`, `required_oidc_role`, `keycloak_thumbprint`, `stage_keycloak_thumbprint`, `prod_keycloak_thumbprint`, `oidc_session_duration`, `bedrock_monthly_budget_usd`, `bedrock_budget_notification_email` are no longer declared in the regional root; they are account-root variables wired to resources; the meta workspace carries deletion approvals for the obsolete regional workspace variables (ROSAENG-75937) | `deploy/account/main.tf:L60-L64`, `deploy/account/bedrock-budget.tf:L8-L25`, `deploy/account/oidc.tf:L7`, `hcp-terraform/rosa-boundary/terraform.auto.tfvars:L44-L49` |
| OQ-IN-5 | Orphan Keycloak overlay files (`deploy/keycloak/`) | Obsolete (subject removed): directory absent; only Keycloak-named identifiers and two docs remain (4.15) | `deploy/account/oidc.tf:L2-L4` |
| OQ-IN-2, OQ-IN-4, OQ-IN-6, OQ-IN-7 | Trusted Actions grants, placeholder SGs, TA workspace bindings, mock audit logger | Not re-verified here (TA inventory domain). Boundary-side facts: TA workspaces are authorised by a separate `rosa-trusted-actions` role group in the Boundary aws-creds roots, and the account root's ECR replication rule includes the TA Lambda repository prefix | `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L53-L66`, `deploy/account/ecr-lambda.tf:L58-L61` |

## 14. Open questions

| ID | Question | Why source cannot settle it |
|---|---|---|
| Q-IN-1 | Which VCS branch, trigger paths and run triggers do the workload workspaces use? | Not written in `hcp-terraform/rosa-boundary/main.tf` (`hcp-terraform/rosa-boundary/main.tf:L59-L66`); defined by the private module `workspaces/tfe` v0.0.23 (`hcp-terraform/rosa-boundary/main.tf:L40-L41`). |
| Q-IN-2 | What are the plan/apply IAM role names, trust and policies for Boundary workspaces? | Inside private module `aws-dynamic-creds/tfe` v0.0.15; only a comment mentions AdministratorAccess for apply (`hcp-terraform/aws-creds/rosa-boundary-stage/main.tf:L48-L52`). |
| Q-IN-3 | The stage regional `_deletion_approvals` entry for `aws_iam_role_policy_attachment.reap_investigations_lambda_vpc` says "removed block with destroy=false", but `account-handoff.tf` has no `removed` block for that attachment, nor for `aws_iam_role.reap_investigations_lambda` or its basic attachment, although the regional root now only looks the role up. How was that role's ownership moved? | Source-internal gap: `hcp-terraform/rosa-boundary/main.tf:L520-L522` vs `deploy/regional/account-handoff.tf:L1-L66` and `deploy/regional/account-iam.tf:L28-L30`. Would be settled by workspace state history. |
| Q-IN-4 | Who or what pushes images to the `P/create-investigation-lambda` ECR repositories, and does anything read them now that the function is ZIP-only? | No pusher or consumer in the repo (`deploy/account/ecr-lambda.tf:L1-L8`, `deploy/regional/lambda-create-investigation.tf:L78`); workspaces still enable source, destinations and replication (`hcp-terraform/rosa-boundary/main.tf:L193-L203`). |
| Q-IN-5 | `rta_server_url` is `https://rosa-trusted-actions.dev0.rosav1.devshift.net` for all four regional workspaces including production. Is one hostname intended for stage and prod? | The comment says "Regional private DNS/networking determines which TA endpoint it reaches" (`hcp-terraform/rosa-boundary/main.tf:L17-L19`); DNS is not declared in Boundary roots. |
| Q-IN-6 | Is the Function URL used by any client? The CLI path is `lambda:InvokeFunction`; the URL and its permission remain, with CORS `allow_origins = ["*"]` and a comment "restrict in production". | `deploy/regional/iam.tf:L288-L291` vs `deploy/regional/lambda-create-investigation.tf:L113-L123`; settle with domain 01's CLI trace. |
| Q-IN-7 | Who issues and rotates the PagerDuty OAuth token in the SSM parameter, and who populates `pagerduty_intake`? | "populated outside Terraform" (`deploy/modules/pagerduty-intake/variables.tf:L39`); no workspace sets `pagerduty_intake`. |
| Q-IN-8 | Is the unconditional PagerDuty creator Lambda (declared in every region, including where no intake exists) intended to exist before intake is enabled? | Declared without opt-in (`deploy/regional/pagerduty-create-investigation.tf:L1-L11`); a test asserts presence without opt-in (`deploy/regional/tests/pagerduty-creator.tftest.hcl:L15`) but no rationale is given in source. |
| Q-IN-9 | `aws_efs_access_point.sre` (`/home/sre`) is mounted only by the base task definition, which is never run directly by the Lambda path. Is it used by any runtime flow (e.g. `deploy/regional/examples/*.sh`)? | `deploy/regional/efs.tf:L53-L74`, `deploy/regional/ecs.tf:L94-L97`; needs domain 02's trace of the derived task definition's volume override. |
| Q-IN-10 | The intake Lambda runs `python3.11` while every other Boundary Lambda runs `python3.14`. Intentional? | `deploy/modules/pagerduty-intake/main.tf:L155` vs `deploy/modules/pagerduty-create-investigation/main.tf:L132`. |
