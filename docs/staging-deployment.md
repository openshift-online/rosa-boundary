# Staging Deployment via HCP Terraform

The staging deployment of rosa-boundary runs in a dedicated AWS account (`rosa-boundary-stage`, `150100906299`) managed through [HCP Terraform](https://app.terraform.io/app/hp-platform-engineering) (Terraform Cloud). Git changes are proposed and reviewed through PRs; whether a resulting HCP run auto-applies or waits for approval depends on the effective live workspace settings. Check HCP settings and run history rather than treating this document or the Git-managed declarations as proof of deployed state.

This document covers the HCP Terraform integration, how changes flow from code to infrastructure, how users gain access, and the workspace layout.

## Table of Contents

- [Three-Layer Workspace Architecture](#three-layer-workspace-architecture)
- [How a Code Change Becomes Live](#how-a-code-change-becomes-live)
- [Workspaces](#workspaces)
- [AWS Dynamic Credentials](#aws-dynamic-credentials)
- [User Access](#user-access)
- [Workspace Variables](#workspace-variables)
- [Externally Managed Tags and Settings](#externally-managed-tags-and-settings)
- [Deletion Protection](#deletion-protection)
- [Two-PR Pattern for New Workspaces](#two-pr-pattern-for-new-workspaces)
- [Key Differences from Local Development](#key-differences-from-local-development)
- [References](#references)

---

## Three-Layer Workspace Architecture

The staging deployment follows the three-layer architecture defined by the [infra-platform](https://github.com/openshift-online/infra-platform) repository. Each layer manages the layer below it through HCP Terraform's API:

```
Layer 1 (Bootstrap)                    Layer 2 (Meta-workspace)              Layer 3 (Workloads)
infra-platform repo                    rosa-boundary repo                    rosa-boundary repo

┌──────────────────────┐               ┌──────────────────────┐
│   rosa-bootstrap     │──run trigger──│ meta-rosa-rosa-      │──run trigger──┐
│                      │               │ boundary             │               │
│ hcp-terraform/       │               │                      │               │
│  tenants/rosa/       │               │ hcp-terraform/       │               │
│                      │               │  rosa-boundary/      │               │
│ Creates:             │               │                      │               │
│  - rosa-boundary     │               │ Creates:             │               │
│    project           │               │                      │               │
│  - meta-rosa project │               │                      │               │
│  - ai-sd-sre team    │               │                      │               │
│  - deletion policy   │               │                      │               │
└──────────────────────┘               └──────────┬───────────┘               │
                                                  │                           │
                                   ┌──────────────┼──────────────┐            │
                                   │              │              │            │
                                   ▼              ▼              ▼            │
                          ┌──────────────┐ ┌────────────┐ ┌──────────────┐    │
                          │ stage-aws-   │ │ stage-     │ │ stage-       │◄───┘
                          │ creds        │ │ network    │ │ regional     │
                          │              │ │            │ │              │
                          │ hcp-terraform│ │ deploy/    │ │ deploy/      │
                          │ /aws-creds/  │ │ network/   │ │ regional/    │
                          │ rosa-boundary│ │            │ │              │
                          │ -stage/      │ │ VPC,       │ │ ECS, EFS,    │
                          │              │ │ subnets,   │ │ Lambda, IAM, │
                          │ OIDC + IAM   │ │ NAT, S3    │ │ KMS, S3,     │
                          │ for dynamic  │ │ endpoint   │ │ CloudWatch   │
                          │ credentials  │ │            │ │              │
                          └──────────────┘ └────────────┘ └──────────────┘
```

| Layer | Repository | Working Directory | Purpose |
|-------|-----------|-------------------|---------|
| **L1 -- Bootstrap** | `openshift-online/infra-platform` | `hcp-terraform/tenants/rosa/` | Creates projects, teams, meta-workspaces, and policies |
| **L2 -- Meta-workspace** | `openshift-online/rosa-boundary` | `hcp-terraform/rosa-boundary/` | Creates and configures the workload workspaces |
| **L3 -- Workloads** | `openshift-online/rosa-boundary` | `deploy/network/`, `deploy/account/`, `deploy/regional/`, `hcp-terraform/aws-creds/rosa-boundary-stage/` | Actual AWS infrastructure |

Changes cascade downward via run triggers: a successful apply at L1 triggers L2, and L2 triggers L3 workspaces.

---

## How a Code Change Becomes Live

Merging to `main` has two different effects:

- **Infrastructure:** HCP Terraform plans changes to affected workspaces. The
  current Git-managed declarations set account and regional stacks in staging
  and production to auto-apply except the staging `us-east-1` regional workspace; production networks and staging `us-west-2`
  network are also declared auto-apply, while staging `us-east-1` network and
  both AWS-credentials workspaces are declared manual-apply. These are desired
  settings in Git, not confirmation of effective live HCP settings. Check the
  actual workspace settings, queued runs, and last-applied run before relying
  on an approval gate or claiming a change is live.
- **Container images:** The checked-in Konflux PipelineRun definitions select
  relevant source changes for image builds; their presence does not prove live
  bindings, executions, or release outcomes. When an eligible Boundary release
  completes, it publishes the ECS image to Quay and the Lambda image to the
  staging and production source ECR repositories in `us-east-1`; each account's
  configured replication copies Lambda images to `us-west-2`. Image
  availability does **not** deploy them. To use a new image in either
  environment, separately review and merge its commit-SHA pin in
  [`hcp-terraform/rosa-boundary/main.tf`](../hcp-terraform/rosa-boundary/main.tf).
  Staging and production have separate pins; neither is a promotion of the
  other. Check the HCP runs and deployed image after the pin change.

### Infrastructure Changes (Terraform)

The workload workspaces are VCS-connected to the `openshift-online/rosa-boundary` GitHub repository. The flow from code change to deployed infrastructure is:

1. **Open a PR** against `openshift-online/rosa-boundary` from an upstream branch (not a fork -- see note below).
2. **Speculative plan runs automatically** on any workspace whose `working_directory` contains changed files. HCP Terraform posts the plan output as a PR check.
3. **Review and merge** the PR through normal GitHub review.
4. **VCS trigger fires** on merge to `main`, queuing a plan on the affected workspace(s).
5. HCP applies or holds each plan according to the **effective live** workspace
   settings. The Git declarations currently set account and regional workspaces
   to auto-apply except staging east regional; the network and AWS-credentials exceptions are described
   above. Inspect the live workspace and resulting runs—do not infer an approval
   gate from the repository definition alone.

For a PR changing `hcp-terraform/rosa-boundary/main.tf`, the meta-workspace
speculative plan shows changes to HCP workspace settings or variables, **not**
the downstream AWS resource plan. Review that meta plan before merging. If an
AWS resource plan needs human approval before apply, first gate the affected
workload workspace through a separate reviewed PR setting both
`auto_apply = false` and `auto_apply_run_trigger = false`. Verify HCP has
reconciled both settings and inspect queued runs before relying on the gate;
restore auto-apply after reviewing and applying the downstream change. Do not
assume a post-merge run can be held once auto-apply is enabled.

A meta-workspace apply can still trigger no-change runs in workload workspaces;
auto-apply does not suppress those runs. Notification triggers are configured
separately in the meta-workspace.

> **Fork PRs do not trigger speculative plans.** HCP Terraform only runs plans for PRs from branches on the connected repository (`openshift-online/rosa-boundary`), not from forks. External contributors must have their changes pushed to an upstream branch for speculative plans to run.

### Container Image Updates

The checked-in Konflux push-pipeline definitions are path-filtered: changes
limited to docs or Terraform do not necessarily match their build selectors.
This configuration is not evidence that the external pipeline binding exists or
that a build or release ran. The ECS and Lambda components can have **different
commit SHAs**. When a qualifying release completes, it publishes the Lambda
image to both accounts' ordinary ECR source repositories; the account-owned
replication configuration copies new images to their `us-west-2` repositories.
Replication is asynchronous and does not backfill older images. Before selecting
a Lambda pin, verify its image and a usable rollback are available in **each
target account and Region**, with the expected architecture. The Lambda URI uses
the ECR repository in its own account and Region, not a Quay pull-through cache.
The ECS task image continues to come from Quay.

The Git-managed staging and production regional workspace declarations reference
Konflux-built images:

- **rosa-boundary container**: `quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:<commit-sha>`
- **Lambda container**: `<account>.dkr.ecr.<region>.amazonaws.com/rosa-boundary/create-investigation-lambda:<commit-sha>`

To deploy a new container image version:

1. Confirm the relevant Konflux build and automatic release succeeded; for
   Lambda, also confirm replication to the intended destination Regions.
2. Open a PR updating the selected SHA in `hcp-terraform/rosa-boundary/main.tf`:
   `container_image` for ECS or `lambda_image_tag` for Lambda, in the desired
   staging and/or production regional workspaces. Review the meta-workspace
   speculative plan; it shows workspace-variable changes, **not** the downstream
   ECS task definition or Lambda resource plan. Gate a regional workspace first
   as described above if its AWS plan needs approval before apply.
3. Merge the pin PR, check the meta-workspace and affected regional HCP runs,
   then verify the deployed image and representative runtime behavior. A
   successful release, replication, or merge alone is not deployment evidence.

For changes to ECR replication itself, review account-wide rule ownership and
deploy a new destination repository before enabling its replication rule; see
the [account-root ECR configuration](../deploy/account/ecr-lambda.tf) and
[regional destination configuration](../deploy/regional/ecr-lambda-destination.tf).

### Workspace Definition Changes (L2)

Changes to workspace configuration itself (adding variables, changing auto-apply settings, adding new workspaces) are made in `hcp-terraform/rosa-boundary/main.tf`. These changes follow the same PR flow but execute against the `meta-rosa-rosa-boundary` workspace, which manages the workload workspaces via the HCP Terraform API.

---

## Workspaces

The Git-managed definitions declare these workspaces in the **`rosa-boundary`** project within the **`hp-platform-engineering`** HCP Terraform organization, connected to `openshift-online/rosa-boundary`. The workload definitions declare **Terraform 1.16.0**, while the Terraform configurations accept **`>= 1.15, < 2.0`**. These are repository declarations, not a read of live HCP configuration: verify workspace settings, variable sets, and run history before operating. The per-workspace tables below describe the committed declarations, not a live HCP snapshot. The `meta-rosa-rosa-boundary` runtime is managed separately by infra-platform.

### rosa-boundary-stage-network

| Attribute | Value |
|-----------|-------|
| **Working directory** | `deploy/network/` |
| **Auto-apply** | No (manual apply) |
| **Purpose** | VPC, subnets, NAT gateway, S3 gateway endpoint |
| **Variable sets** | `rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds` |

Manages the network foundation for the staging account: a `/20` VPC (`10.80.0.0/20`) with two public and two private subnets across `us-east-1a` and `us-east-1b`, a single NAT gateway with a static Elastic IP (`54.243.179.5`), and an S3 gateway VPC endpoint. The private subnets are consumed by the regional workspace for ECS Fargate task placement.

### rosa-boundary-stage-aws-creds

| Attribute | Value |
|-----------|-------|
| **Working directory** | `hcp-terraform/aws-creds/rosa-boundary-stage/` |
| **Auto-apply** | No (manual apply) |
| **Purpose** | AWS OIDC provider and IAM roles for dynamic credentials |
| **Variable sets** | `rosa-boundary-tfe-creds`, `rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds` |

Creates the IAM OIDC provider for `app.terraform.io` and the plan/apply IAM roles that allow HCP Terraform workspaces to authenticate to AWS without static access keys. This workspace is self-managing -- it lists itself in its own role group so its own dynamic credentials grant it permission to manage the OIDC provider and roles.

This workspace additionally requires the `rosa-boundary-tfe-creds` variable set (a `TFE_TOKEN`) because it uses the `tfe` provider to create and manage the dynamic credentials variable set.

### rosa-boundary-stage-account

| Attribute | Value |
|-----------|-------|
| **Working directory** | `deploy/account/` |
| **Auto-apply / run-trigger auto-apply** | Yes / Yes |
| **Purpose** | Shared IAM/OIDC resources, Bedrock budget and model agreements |
| **Variable sets** | `rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds` |

The Git declaration directs the account workspace to the account root, whose
state is separate from regional and owns the shared IAM/OIDC identities,
Bedrock budget, and model agreements. The repository records the staging
release/import handoff as complete; that record is not evidence of current live
state or a successful HCP run. Verify the workspace's state and run history
before any ownership change. See [`../deploy/account/README.md`](../deploy/account/README.md)
for the ownership contract and historical handoff; do not repeat that procedure
against the current staging deployment.

### rosa-boundary-stage-regional

| Attribute | Value |
|-----------|-------|
| **Working directory** | `deploy/regional/` |
| **Auto-apply / run-trigger auto-apply** | No / No (ZIP cutover preparation) |
| **Purpose** | Core infrastructure: ECS, EFS, Lambda, IAM, KMS, S3, CloudWatch |
| **Variable sets** | `rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds` |

The primary regional workload workspace. Deploys the ECS Fargate cluster, EFS filesystem, S3 audit bucket, Lambda functions (create-investigation, reap-tasks), regional IAM permission policies, KMS keys, CloudWatch log groups, EventBridge rules, and security groups. After the ownership handoff it looks up the shared IAM roles and OIDC providers managed by the account workspace.

The regional root retains resource-scoped IAM policies; shared roles, OIDC
providers, the Bedrock budget, and model agreements were released to the account
workspace under ROSAENG-68790. The Git-managed regional
`account_role_name_prefix` and `legacy_policy_region` declarations preserve the
shared-role and policy-name contract. The committed definitions require manual applies in staging east and retain
auto-apply for VCS and run-trigger plans in staging west;
verify HCP's effective settings and run history before relying on that behavior.

### meta-rosa-rosa-boundary (L2)

| Attribute | Value |
|-----------|-------|
| **Project** | `meta-rosa` |
| **Working directory** | `hcp-terraform/rosa-boundary/` |
| **Purpose** | Creates and manages the workload workspaces |
| **Variable sets** | `rosa-admin-creds`, `rosa-notification-url` |

This is the meta-workspace (L2). It uses the private `terraform-tfe-workspaces` module to declaratively manage the workload workspaces, their VCS connections, variable assignments, and variable set attachments. Changes to this workspace propagate to workload workspaces via run triggers.

---

## AWS Dynamic Credentials

HCP Terraform authenticates to the `rosa-boundary-stage` AWS account (`150100906299`) using OIDC federation -- no static AWS access keys are stored anywhere.

### How It Works

1. An IAM OIDC provider in the AWS account trusts `app.terraform.io` as an identity provider.
2. Dedicated IAM roles (`plan` and `apply`) have trust policies scoped to the specific HCP Terraform organization, project, and workspace, and further restricted by run phase (`plan` or `apply`).
3. A variable set (`rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds`) containing `TFC_AWS_PROVIDER_AUTH=true`, `TFC_AWS_PLAN_ROLE_ARN`, and `TFC_AWS_APPLY_ROLE_ARN` is attached to the staging workload workspaces.
4. The AWS Terraform provider automatically reads these environment variables and authenticates via `sts:AssumeRoleWithWebIdentity` -- no changes needed in workload Terraform code.

The plan role defaults to `ReadOnlyAccess` and the apply role defaults to `AdministratorAccess`.

### Configuration

The dynamic credentials setup is defined in `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf` using the private `terraform-tfe-aws-dynamic-creds` module:

```hcl
module "aws_dynamic_creds" {
  source  = "app.terraform.io/hp-platform-engineering/aws-dynamic-creds/tfe"
  version = "0.0.15"

  organization     = "hp-platform-engineering"
  aws_account_name = "rosa-boundary-stage"

  role_groups = {
    default = {
      projects = {
        rosa-boundary = {
          workspace_names = [
            "rosa-boundary-stage-aws-creds",
            "rosa-boundary-stage-account",
            "rosa-boundary-stage-network",
            "rosa-boundary-stage-regional",
          ]
        }
        rosa-trusted-actions = {
          workspace_names = ["rosa-trusted-actions-stage"]
        }
      }
    }
  }
}
```

To grant dynamic credentials to a new workspace, add it to the `workspace_names` list and apply. Preserve the existing `rosa-trusted-actions` trust entry.

---

## User Access

### SSO Login

The `hp-platform-engineering` HCP Terraform organization uses **Red Hat SSO** (`auth.redhat.com`) for authentication. Team membership is assigned automatically based on Rover group membership via the SAML `Role` attribute.

To log in:

1. Go to [app.terraform.io](https://app.terraform.io)
2. Click **Sign in with SSO**
3. Enter organization name: `hp-platform-engineering`
4. Authenticate with Red Hat credentials

### Team Access

The `ai-sd-sre` team is created by the L1 bootstrap configuration. Anyone in the `ai-sd-sre` Rover group who logs in via SSO is automatically added to the HCP Terraform `ai-sd-sre` team.

The team has `admin` access to:

| Scope | Access Level |
|-------|-------------|
| `rosa-bootstrap` workspace (L1) | Admin |
| `meta-rosa` project (contains L2 meta-workspace) | Admin |
| `rosa-boundary` project (contains L3 workload workspaces) | Admin |

Admin access allows viewing and triggering runs, modifying variables, managing workspace settings, and confirming applies.

### Re-login After Changes

HCP Terraform caches team and project memberships at SSO login time. If new projects or workspaces are created, users must **log out and log back in** for their session to pick up the new access.

### CLI Authentication

For local Terraform operations that need access to the private module registry (validation, lock file generation):

```bash
terraform login app.terraform.io
```

This opens a browser for SSO authentication and stores a token in `~/.terraform.d/credentials.tfrc.json`.

---

## Workspace Variables

The Git-managed workspace declarations and variable assignments for staging live in `hcp-terraform/rosa-boundary/main.tf`; treat them as the desired configuration to change through PRs, not as evidence of current live HCP values. The live workspace can lag or drift, and sensitive or shared inputs can come from variable sets. Inspect HCP settings and the last-applied run before relying on any value.

### Content publishing permissions

Follow the [shared content handoff](../deploy/account/README.md#shared-replication-topology-and-content-handoff)
for activation order, approvals, policy references and live verification.
In the Git-managed definitions, `rosa-boundary-stage-regional` and
`rosa-boundary-prod-regional-us-east-1` each receive the three publisher ARNs
for their own account; neither west replica receives publisher ARNs. The staging east
regional source workspace requires manual apply; check the effective HCP settings and
applied policies before publishing.

For destination review, the staging `ops-sop` prefix is
`s3://150100906299-rosa-boundary-stage-us-east-1-content/ops-sop/`.
Production's `rosa-boundary-prod-publisher-*` roles are in account
`514903006123` and target their respective prefixes in
`514903006123-rosa-boundary-prod-us-east-1-content`, not the `us-west-2`
replica. Confirm the actual bucket and prefix against the owning regional
outputs before approving a publisher run.

### Updating Regional Workspace Variables

To change a variable for `rosa-boundary-stage-regional`:

1. Update the matching entry in the `rosa-boundary-stage-regional.variables` list in [`hcp-terraform/rosa-boundary/main.tf`](../hcp-terraform/rosa-boundary/main.tf). Add an entry there when introducing a new workspace variable.
2. Open, review, and merge a PR. The `meta-rosa-rosa-boundary` workspace applies the definition and reconciles the regional workspace through the HCP Terraform API.
3. Review the meta-workspace speculative plan before merge and inspect the resulting regional run. Verify the live settings for the specific region. If the downstream AWS plan needs a human approval gate, establish and verify that gate before merging the resource change.

Do **not** create, edit, or delete Git-managed variables directly in the HCP Terraform UI, API, or Terraform HCP MCP tools. Such edits diverge from the desired Git declaration and may be overwritten by a later meta-workspace apply. Use HCP to inspect the effective live settings, variables, and runs; reconcile intentional changes through a PR, then verify that the meta-workspace applied them.

### rosa-boundary-stage-regional Variables

The table below records the current Git-managed declarations, not verified
live HCP values. Check the workspace and last-applied run before using a value
for an operational change.

| Variable | Declared value | Notes |
|----------|-------|-------|
| `aws_account_id` | `150100906299` | Provider deployment guard |
| `aws_region` | `us-east-1` | |
| `stage` | `stage` | |
| `vpc_id` | `vpc-008ef33919b443f10` | From network workspace |
| `subnet_ids` | `["subnet-0042826174855e520", "subnet-0f9392e3159168d6f"]` | Private subnets from network workspace |
| `container_image` | `quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:<sha>` | Konflux-built, pinned to commit SHA |
| `keycloak_issuer_url` | `https://auth.redhat.com/auth/realms/EmployeeIDP` | Red Hat SSO (EmployeeIDP) |
| `keycloak_thumbprint` | *(sensitive)* | SHA1 thumbprint of IdP TLS certificate |
| `required_groups` | `["ai-sd-sre"]` | OIDC groups authorized to create investigations |
| `abac_tag_key` | `uuid` | ECS task tag key for ABAC isolation |
| `lambda_package_type` | `Image` | Current staging selection; see [ZIP cutover gates](runbooks/create-investigation-zip-cutover.md) before changing it |
| `lambda_image_tag` | `<sha>` | Konflux-built Lambda image in ordinary regional ECR, pinned to full commit SHA |
| `default_tags` | *(account-specific)* | Organization-standard FinOps tags applied via provider `default_tags`; see [Externally Managed Tags and Settings](#externally-managed-tags-and-settings) |
| `ignored_tag_keys` | *(account-specific)* | Tag keys excluded from Terraform reconciliation; see [Externally Managed Tags and Settings](#externally-managed-tags-and-settings) |
| `log_retention_days` | *(account-specific)* | Must match the retention enforced by the account's external integrations |

### rosa-boundary-stage-network

| Variable | Value | Notes |
|----------|-------|-------|
| `default_tags` | *(account-specific)* | Organization-standard FinOps tags applied via provider `default_tags`; see [Externally Managed Tags and Settings](#externally-managed-tags-and-settings) |
| `ignored_tag_keys` | *(account-specific)* | Tag keys excluded from Terraform reconciliation; see [Externally Managed Tags and Settings](#externally-managed-tags-and-settings) |

Other variables use the defaults defined in `deploy/network/variables.tf`, which target the staging account (`150100906299`) and region (`us-east-1`) directly.

### rosa-boundary-stage-aws-creds

This workspace uses the defaults defined in its `variables.tf` and does not have additional variables set through the meta-workspace.

---

## Externally Managed Tags and Settings

AWS accounts managed through app-interface have external integrations (AppSRE, FinOps) that apply their own resource tags and enforce settings such as CloudWatch log retention. When Terraform is unaware of these externally managed values, it reports drift on every plan and attempts to reconcile them — removing tags it didn't apply or reverting enforced settings to their Terraform defaults.

The Terraform configurations (`deploy/regional/` and `deploy/network/`) handle this through three mechanisms, all controlled by workspace variables defined in the meta-workspace (`hcp-terraform/rosa-boundary/main.tf`):

### Provider Default Tags

The `default_tags` variable (`map(string)`, default `{}`) is passed to the AWS provider's `default_tags` block. Tags defined here are automatically applied to every AWS resource Terraform manages, without requiring per-resource tag assignments.

Use this for tags where Terraform is the **authoritative source** — tags this deployment owns and should enforce on every apply.

The four tags Red Hat's [resource tagging policy](https://source.redhat.com/departments/products_and_global_engineering/red_hat_public_cloud_services/public_cloud_services_wiki/resource_tagging_policy) requires — `app-code`, `cost-center`, `service-phase`, and `managed_by_integration` — belong here, together with `owner` and `service-name`. Their authoritative values are the `organization.tags` on the account's app-interface file (`data/aws/rosa-boundary-{stage,prod}/account.yml`); stage and prod differ, so copy each separately rather than assuming they match.

Staging's `app-code` is currently `UNKNOWN`. That is the placeholder FinOps has assigned to the account, not a resolved attribution; declaring it keeps Terraform consistent with the account metadata until a real code is issued, at which point only the workspace variable changes.

`managed_by_integration` is the ownership marker. It names the owning component (`rosa-boundary` or `rosa-trusted-actions`) so that AppSRE integrations — notably `aws-cloudwatch-log-retention` — can tell the resource is reconciled elsewhere.

Provider default tags reach every resource type that exposes a `tags` attribute. Configuration sub-resources that have no tag surface of their own (`aws_s3_bucket_policy`, `aws_route_table_association`, `aws_iam_role_policy_attachment`, `aws_cloudwatch_log_stream` and similar) carry no tags and cannot be tagged.

### Ignored Tag Keys

The `ignored_tag_keys` variable (`list(string)`, default `[]`) is passed to the AWS provider's `ignore_tags` block. Tag keys listed here are excluded from Terraform's reconciliation entirely — Terraform will not report drift for these tags and will not attempt to remove them.

Use this only for tags genuinely owned elsewhere — currently `app` and `organization`, which are applied at the AWS Organizations payer level (`organizationAccountTags` on `/aws/rhcontrol/account.yml`) rather than by this deployment.

> **`ignore_tags` wins over `default_tags`.** A key listed in `ignored_tag_keys` is stripped from `tags_all` even when `default_tags` sets it, so Terraform never writes it. Listing a required policy tag here therefore does not merely hide drift — it makes the tag impossible to apply. Never list `app-code`, `cost-center`, `service-phase`, `service-name`, or `managed_by_integration`.

### Enforced Settings

Some infrastructure-level settings (such as CloudWatch log retention) are enforced by the account's external integrations. When an enforced value differs from the Terraform variable default, the workspace variable must be set to match the externally enforced value. Otherwise, every plan will show drift as Terraform attempts to revert the setting.

These values are set as workspace variables in the meta-workspace alongside `default_tags` and `ignored_tag_keys`.

### Adding a New Environment

When onboarding a new AWS account or environment:

1. Copy the account's `organization.tags` from its app-interface file into `default_tags`, and add `managed_by_integration` for the owning component.
2. Identify any further tags the account's external integrations apply, and add only those to `ignored_tag_keys` — never a required policy tag (see above).
3. Check whether settings like log retention are enforced at values different from the Terraform defaults, and set workspace variables accordingly.
4. After the meta-workspace applies the new variables, confirm the regional workspace plan shows no residual drift.

---

## Deletion Protection

All workspaces and projects are covered by a mandatory OPA (Open Policy Agent) policy named `rosa-deletion-protection`. This policy blocks `delete` actions on Terraform-managed resources unless a time-limited approval entry is added to the `_deletion_approvals` variable in `terraform.auto.tfvars`.

An approval entry requires:

- `address`: the full Terraform resource address being deleted (e.g., `module.vpc.aws_subnet.private[0]`)
- `expires_at`: an RFC 3339 timestamp after which the approval expires

The policy is scoped to the `meta-rosa` project, the `rosa-boundary` project, and the `rosa-bootstrap` workspace.

---

## Two-PR Pattern for New Workspaces

HCP Terraform requires that a VCS-connected workspace complete at least one run before it accepts webhook-triggered runs (including speculative plans on PRs). This means every new workspace follows a two-PR sequence:

1. **First PR**: Merge the working directory (even a minimal `terraform { required_version = "..." }`) to the default branch.
2. **Second PR**: Add the workspace definition pointing at that directory.

Without this, the workspace has nothing to plan against when it is first created, and subsequent PRs never receive speculative plans.

This pattern applies at every layer -- bootstrap workspaces, meta-workspaces, and workload workspaces.

---

## Key Differences from Local Development

| Aspect | Local (dev) | HCP Terraform (staging) |
|--------|-------------|------------------------|
| **Execution** | `make plan` / `make apply` from `deploy/regional/` | Remote execution in HCP Terraform |
| **State** | Local `.tfstate` or S3 backend | HCP Terraform remote state |
| **Variables** | `.env` + `terraform.tfvars` (gitignored) | Defined as code in `hcp-terraform/rosa-boundary/main.tf` |
| **AWS credentials** | Local AWS CLI profile or env vars | OIDC dynamic credentials via variable set |
| **Lambda packaging** | Source-only ZIP assembled by Terraform | Container image from ordinary ECR in the Lambda's account and Region (current staging selection) |
| **Apply gate** | Local apply runs when invoked | Effective HCP workspace settings control apply; the committed declaration is not proof of live settings |
| **Backend config** | `cloud.tf` or local state | Set externally by meta-workspace; no `cloud.tf` in workload directories |
| **ECS task image** | ECR (manually pushed) | Quay (Konflux-built, pinned by commit SHA) |

The `Makefile` and `.env` workflow in `deploy/regional/` remain local-development conveniences. HCP Terraform does not use them: it runs Terraform remotely with variables supplied through workspace configuration and variable sets. Inspect the live workspace and last-applied run to confirm what configuration is effective.

---

## References

### Repository Paths

| Path | Purpose |
|------|---------|
| `hcp-terraform/rosa-boundary/main.tf` | L2 meta-workspace: workspace definitions, variables, VCS connections |
| `hcp-terraform/rosa-boundary/cloud.tf` | Points meta-workspace at `meta-rosa-rosa-boundary` |
| `hcp-terraform/aws-creds/rosa-boundary-stage/main.tf` | Dynamic credentials: OIDC provider, IAM roles, variable set |
| `deploy/network/` | L3: VPC, subnets, NAT, S3 endpoint |
| `deploy/regional/` | L3: ECS, EFS, Lambda, IAM, KMS, S3, CloudWatch |

### External References

| Resource | Location |
|----------|----------|
| HCP Terraform organization | [app.terraform.io/app/hp-platform-engineering](https://app.terraform.io/app/hp-platform-engineering) |
| L1 bootstrap (rosa tenant) | [infra-platform: `hcp-terraform/tenants/rosa/main.tf`](https://github.com/openshift-online/infra-platform/blob/main/hcp-terraform/tenants/rosa/main.tf) |
| Tenant onboarding guide | [infra-platform: `hcp-terraform/tenants/README.md`](https://github.com/openshift-online/infra-platform/blob/main/hcp-terraform/tenants/README.md) |
| Dynamic credentials guide | [infra-platform: `docs/aws-dynamic-creds.md`](https://github.com/openshift-online/infra-platform/blob/main/docs/aws-dynamic-creds.md) |
| SSO login guide | [infra-platform: `docs/hcp-terraform-sso.md`](https://github.com/openshift-online/infra-platform/blob/main/docs/hcp-terraform-sso.md) |
| AWS account (app-interface) | [app-interface: `data/aws/rosa-boundary-stage/account.yml`](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/data/aws/rosa-boundary-stage/account.yml) |
| Staging account access | `rh-aws-saml-login rh-control --assume-uid 150100906299` |

### Related Jira

| Key | Summary | Status |
|-----|---------|--------|
| [ROSAENG-61425](https://issues.redhat.com/browse/ROSAENG-61425) | T1: HCP Terraform tenant onboarding | Closed |
| [ROSAENG-61426](https://issues.redhat.com/browse/ROSAENG-61426) | T2: VPC stack and workspace configuration | Closed |
| [ROSAENG-61427](https://issues.redhat.com/browse/ROSAENG-61427) | T3: Deploy regional stack via HCP Terraform | Closed |
| [ROSAENG-61428](https://issues.redhat.com/browse/ROSAENG-61428) | T4: Validate backplane connectivity | Open |
