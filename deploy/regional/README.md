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

Regional Terraform packages `create-investigation` only as a ZIP: `handler.py`, `close_requests.py`, `investigation_store.py`, and `boundary_observability.py` at the archive root, with a pinned regional Powertools layer. No Lambda image build, pin or packaging selector is required. This applies to personal dev and both staging and production in `us-east-1` and `us-west-2`. ECS image delivery is separate.

All four Python 3.14 service ZIPs use the workspace's `powertools_layer_revision`. PagerDuty intake stays on Python 3.11 and pins its layer separately in the intake module. Personal-account read-only `GetLayerVersionByArn` verified publisher `017000801446`, x86_64 and Powertools 3.41.0 in both regions: revision 44 of the python314 layer has CodeSha256 `dHiwNWCdVisNTOP9LXSHRJyk3XUZPMlhJExh8JrO7RM=`; revision 44 of python311 has `jB2xwPLZaIeQ5B5ayVHNaj8s3OWym2hGhtf1u2YFUIo=`. The standalone personal-dev mock's creator in `us-east-2` was also verified at python314 revision 44 with the same hash. The matching revision numbers across runtimes are coincidental. Verify each ARN separately on upgrades; personal-account reads do not prove deployment-role access.

Follow the [four-workspace cutover and rollback gates](../../docs/runbooks/create-investigation-zip-cutover.md) before replacing a serving Image. Preserve the specific regional rollback digests and prior image-capable revision; do not delete live repositories as part of cutover.

## When a PagerDuty investigation wasn't created

PagerDuty intake pre-creates a workspace as a convenience; it does not start a
session. Don't wait for intake or resend the event. With the profile for the
expected Boundary region, use `investigation list --cluster-id <cluster-id>`
to check for `pd-<incident-id>` first: creation may have succeeded even if
intake never received confirmation. If the workspace is missing and you need
it, use the normal [`investigation create` workflow](../../docs/runbooks/investigation-workflow.md)
to create it without starting a task.

The dead-letter queue (DLQ) is for diagnosis, not replay. It receives both
events EventBridge couldn't deliver to intake and messages that exhausted SQS
processing retries. Inspect EventBridge error attributes for delivery failures
or the intake Lambda logs for processing failures. Fix the cause for subsequent
deliveries; there is no backfill of dead-lettered events.

Before enabling intake, assign an owner to monitor the DLQ's
`ApproximateNumberOfMessagesVisible` metric. This module configures no alarm
or notification destination. Revisit recovery if intake ever does more than
pre-create an investigation.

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
## Post-investigation analysis (opt-in)

- **Off:** leave `post_investigation_analysis` unset. No analysis infrastructure or grants are created. This stack never provisions a PagerDuty credential.
- **Bootstrap:** `{}` creates an immutable regional ECR repository and reserves `_boundary-analysis/` in the audit bucket. Before proceeding, verify that prefix contains no untrusted pre-existing objects or versions. Use `analysis_repository_url` to publish the tested **single-platform Linux ARM64** image; ECR immutability does not verify CPU architecture. In the account state add this region to `post_investigation_analysis_regions` to create the four dedicated service roles.
- **Manual report:** set `image_digest` to the approved `sha256:…`, `runtime_version` to a numeric version (`"1"` on first deployment), and `https_prefix_list_ids` to reviewed destination lists. Leave `processing_enabled = false`. The runtime and named endpoint exist; scheduled discovery and the SQS event source are disabled. Use `analysis_runtime.arn` and its `qualifier`, not `DEFAULT`. Real jobs require a corroborated close receipt and `pd_secret_arn` for a separately issued, short-lived read-only incident token in the same region (AWS-managed Secrets Manager key). Do not put token material in Terraform. Reports are stored in `_boundary-analysis/reports/`.
- **Scheduled reports:** set `processing_enabled = true` only after confirming the image, pin, incident provenance, alarm delivery and network path. This activates both the five-minute sweep and single-message consumption. Set `alarm_actions` to reviewed notification targets; without these, alarms change state but do not page anyone.

Terraform packages `lambda/discovery.py`, `lambda/worker.py` and `shared/jobs.py` from [the analysis component](../../components/post-investigation-analysis/) at the ZIP root for both Lambdas. AgentCore runs the separate ARM64 image. Reports cite findings and coverage gaps. The available evidence does not establish who took an action or whether it worked.

Use Boundary private subnets in supported AgentCore AZs. The analysis SG permits HTTPS to the existing Bedrock Runtime interface endpoint and to the explicit prefix lists; inspect their entries, routes and endpoint policies. Include S3, Secrets Manager and the approved PagerDuty API in connectivity review. The discovery and worker Lambdas use Lambda-managed networking. Do not grant inbound access to the agent SG. `bedrock-logging.tf` already enables account/region-wide Bedrock text logging: review prompt/response capture before real inference, including manual reports. These roles have no grant to read those payload logs, ECS Exec, shell transcripts or arbitrary workspace files.

Discovery records confirmed SQS sends at `_boundary-analysis/dispatched/<analysisId>.json`. After correcting a failure, redrive the dead-letter message before it expires. Discovery will not requeue a marked job. If the message expired, invoke the pinned endpoint manually with the original verified job. Do not delete dispatch markers to force retries.

For rollback, disable processing, wait for in-flight jobs, restore the prior reviewed version and its matching configuration and grants, verify with a genuine eligible envelope, then resume. Do not remove the feature object to pause: that removes infrastructure and the reserved-prefix policy. Retain the audit records for the DLQ redrive window. `terraform test -filter=tests/post-investigation-analysis.tftest.hcl` exercises the local release contract with mocked AWS and real ZIP packaging, not deployed reachability or service authorization.
