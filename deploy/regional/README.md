# Regional Terraform root

This directory is one AWS regional Terraform root and state. It is separate
from the [account root](../account/README.md) and the network root. Use this
page for ownership and deployment safeguards; the workflow guides contain the
step-by-step procedures.

## State ownership

The regional root owns the investigation runtime and its Region-scoped
resources, including ECS, EFS, Lambda, S3, KMS, logging, and the inline
permission grants attached to shared account roles. The account root owns shared
IAM identities and trust, OIDC providers, common policy attachments, and
account-wide Bedrock settings. Regional Terraform looks up those identities and
adds scoped grants; it does not own or create duplicate copies of them.

All regional workspaces consuming the shared roles must use the account root's
`account_role_name_prefix` and the same `legacy_policy_region`. Shared roles
receive the union of the regional grants, so this state boundary is not a
regional identity-isolation boundary. See the [account/regional ownership
contract](../../openwiki/infrastructure/regional-runtime.md#accountregional-ownership-and-multi-region-contract)
and current Terraform in [`main.tf`](main.tf), [`account-iam.tf`](account-iam.tf),
[`iam.tf`](iam.tf), and [`account-handoff.tf`](account-handoff.tf).

For a deployment with existing resources, do not apply both roots as if they
were one state. Follow the account README's [reviewed ownership handoff and
adoption procedure](../account/README.md#existing-deployment-handoff): freeze
both roots, back up and inventory both states, review the non-destructive
regional release and account import plans, and coordinate their apply order.
The `removed` blocks in `account-handoff.tf` are a migration record, not proof
that a particular live workspace has completed the transfer. Stop and involve
the account/workspace owners if ownership, state contents, or a plan is unclear.

## Choose the deployment workflow

- **Personal development:** follow [Personal Dev Bootstrap](../../docs/runbooks/personal-dev-bootstrap.md).
  It provisions account and network dependencies, builds and publishes the task
  image before the regional plan, and explains the required local variables and
  plan review. Inspect the regional [Makefile](Makefile) and the Terraform
  variable definitions before running it; keep local state and credentials
  private.
- **Git-managed staging and production:** follow [Staging Deployment](../../docs/staging-deployment.md).
  Workspace declarations live in [`hcp-terraform/rosa-boundary/main.tf`](../../hcp-terraform/rosa-boundary/main.tf),
  but that file describes desired settings, not the live HCP Terraform state.
  Inspect the actual workspace settings, variable sets, queued runs, and last
  applied run before relying on a value or an approval gate. Make changes to
  Git-managed settings through a PR, not directly in the HCP UI or API. A
  speculative meta-workspace plan shows workspace changes, not the downstream
  regional AWS resource plan.

For either workflow, review the applicable plan for the target account and
Region, resource replacement or deletion, IAM grants, audit effects, and the
image that will run before approving any apply. HCP's effective auto-apply
settings determine whether a successful run applies automatically. If a human
apply gate is required, use the separate reviewed gating procedure in the
staging guide and verify that HCP has reconciled it before merging the resource
change.

## Lambda packaging and image safety

Local development continues to support ZIP-packaged `create-investigation`
Lambda deployments (`lambda_package_type = "Zip"`, the Terraform default).
The regional Makefile builds the Lambda dependencies before its `apply` target;
see the [Lambda Makefile](../../lambda/create-investigation/Makefile) for the
supported ZIP package. The checked-in HCP workspace declarations select Image
mode and a 40-character commit-SHA tag for remote execution; verify effective
live workspace values before relying on that configuration. Use the staging
guide for the Git-managed delivery path.

Like the source, the regional replica of `rosa-boundary/create-investigation-lambda`
expires tagged artifacts more than 90 days after push, even if Lambda still
references the digest. See the [account README](../account/README.md) for rollout checks.

Before selecting or changing an image pin, verify that the intended artifact
was built and released, has the expected architecture, and is present in every
target account and Region. ECR replication is asynchronous and does not
backfill old images. Keep a known-good rollback artifact available in each
target Region, then verify the HCP run and deployed image after the pin change;
a release, replication event, or merged PR alone does not prove deployment.
For a deleted deployed image, use the separate [deleted-image recovery
runbook](../../docs/runbooks/recover-deleted-lambda-image.md). Do not use the
retired cache-seeding procedure in the [historical migration record](../../docs/runbooks/lambda-zip-to-image-migration.md).

## PagerDuty dead-letter recovery

For an enabled intake, set `pagerduty_intake.redrive_operator_role_arn` to an
approved **existing** operations role in the intake account. Do not use the
Boundary session role, either Lambda execution role, or a Terraform apply role.
With no role configured, the intake queue accepts only the EventBridge rule
and native replay remains blocked.

Verify that the role already has the following permissions, or have its IAM
owner grant them. The queue policy does not grant them to the role.

| Queue | Required for replay |
| --- | --- |
| Named PagerDuty intake DLQ | `sqs:StartMessageMoveTask`, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes` |
| Paired PagerDuty intake queue | `sqs:SendMessage` (the queue policy still blocks direct sends) |

Keep the role's move-task permission scoped to this DLQ. Inspect failures and
fix the underlying issue before replay. The DLQ also receives EventBridge
target delivery failures, which have no original SQS queue. SQS native redrive
cannot filter individual messages: don't start a bulk move on an unreviewed
backlog. When replaying a reviewed backlog to intake, specify the paired intake
queue as the destination and start at a low velocity. Replayed events use
today's allowlist and routes; confirm the route before replaying an incident
that might already have a workspace in a different region.

## Investigation and regional service references

Use the reviewed [investigation workflow](../../docs/runbooks/investigation-workflow.md)
for CLI-based session lifecycle, audit-evidence verification, and verified
investigation close. The older shell-script examples are not the supported
close procedure: leaving an ECS Exec shell does not stop a task or establish
that its audit sync succeeded.

For source/replica activation, publisher approvals and verification, follow the
[shared account content handoff](../account/README.md#shared-replication-topology-and-content-handoff).
Use the [personal-dev seeding runbook](../../docs/runbooks/seed-dev-content.md)
for approved fixtures and live discovery.

Published-content mounts are separate from the audit bucket. They are read-only
per-prefix mounts under `/opt/rosa-content`; mount failures can prevent task
startup, and content updates are not an atomic snapshot. See [regional runtime
infrastructure](../../openwiki/infrastructure/regional-runtime.md#published-content-storage),
[`s3-content.tf`](s3-content.tf), and [LocalStack content coverage](../../docs/testing.md#managed-s3-files-coverage)
for the implementation and local-test boundary. For Bedrock troubleshooting,
use the [model access guide](../../docs/runbooks/bedrock-model-access.md)
and the [regional runtime reference](../../openwiki/infrastructure/regional-runtime.md#bedrock-access-and-approved-models).

For the current account/regional workspace map, use the [HCP Terraform workspace
reference](../../openwiki/infrastructure/hcp-terraform-workspaces.md). For
resource, variable, and output definitions, use the Terraform in this directory,
especially [`variables.tf`](variables.tf) and [`outputs.tf`](outputs.tf); the
references describe code and do not attest to live AWS or HCP state.
