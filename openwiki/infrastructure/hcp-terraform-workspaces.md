---
type: infrastructure integration
title: HCP Terraform workspace integration
description: How Git declares Boundary and Trusted Actions workspaces, state access, AWS credentials, and apply gates across accounts and regions.
tags: [terraform, hcp-terraform, workspaces, staging, production, deployment, trusted-actions]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-16T23:24:53.626Z
sources:
  - id: openwiki-source-6278264e014b3f1b80505e27
    resource: repo://components/trusted-actions/terraform/global/secrets.tf
  - id: openwiki-source-aae9d35abe4e9dea115f5663
    resource: repo://deploy/account/bedrock-budget.tf
  - id: openwiki-source-7182e154441e0f90fda05986
    resource: repo://deploy/account/bedrock-model-agreements.tf
  - id: openwiki-source-7abd92951c465f5a76e176f4
    resource: repo://deploy/account/main.tf
  - id: openwiki-source-6b03d2d17a5b9eb3f358798b
    resource: repo://deploy/account/modules/shared-iam/bedrock-logging.tf
  - id: openwiki-source-f4745022f20c2f39d1db313b
    resource: repo://deploy/account/modules/shared-iam/lambda-reap-investigations.tf
  - id: openwiki-source-141e2e0bc5d305cb8f75f39a
    resource: repo://deploy/account/oidc.tf
  - id: openwiki-source-ee86c0d48b646d4bc6813442
    resource: repo://deploy/account/outputs.tf
  - id: openwiki-source-d1dce668163058effacc5e53
    resource: repo://deploy/network/main.tf
  - id: openwiki-source-6697a0d2171b442a1f541cf8
    resource: repo://deploy/regional/account-iam.tf
  - id: openwiki-source-86eaa81471e45a1fc5290cf1
    resource: repo://deploy/regional/bedrock-logging.tf
  - id: openwiki-source-a467cf2af07b3f58e60a50ab
    resource: repo://deploy/regional/main.tf
  - id: openwiki-source-f1a46bcc1a453145752fb7b6
    resource: repo://hcp-terraform/aws-creds/rosa-boundary-monitoring/main.tf
  - id: openwiki-source-45ce132817cdbbe35348bf04
    resource: repo://hcp-terraform/aws-creds/rosa-boundary-prod/main.tf
  - id: openwiki-source-b9cdc6ab772f1188b137a1a8
    resource: repo://hcp-terraform/aws-creds/rosa-boundary-stage/main.tf
  - id: openwiki-source-81722021d767635aca673ab8
    resource: repo://hcp-terraform/rosa-boundary/main.tf
  - id: openwiki-source-37ce5ca787d481a0d0fc0453
    resource: repo://hcp-terraform/rosa-trusted-actions/main.tf
generated: { by: "pi", at: "2026-12-16T23:24:53.626Z" }
---

# HCP Terraform workspace integration

This page describes desired settings in Git, not live HCP bindings, completed applies, or AWS inventory. The [infra-platform tenant bootstrap](https://github.com/openshift-online/infra-platform/blob/main/hcp-terraform/tenants/rosa/main.tf) owns tenant and project registration. This repository's two meta-workspaces manage distinct projects and states in `hp-platform-engineering`. Each pins the private `workspaces/tfe` module at `0.0.23` and the TFE provider at `0.84.0`; check the actual run and deployed module version before relying on module behavior.

## Boundary workspaces and apply gates

The [Boundary workspace map](../../hcp-terraform/rosa-boundary/main.tf) declares thirteen L3 workspaces with Terraform `1.16.0`: six staging, six production, and one monitoring credentials bootstrap. Each staging/production pair uses the same code for its account, network, and regional stacks, but every workspace has its own state. The map also declares variable-set attachments and notifications for failed or attention-required runs and assessments.

| Scope | Terraform root | Git-declared apply settings |
|---|---|---|
| Staging and production credentials | `hcp-terraform/aws-creds/rosa-boundary-{stage,prod}` | Auto-apply enabled for ordinary runs, disabled for run-triggered runs |
| Staging and production shared accounts | `deploy/account` | Both flags enabled |
| Staging east network | `deploy/network` | Ordinary auto-apply enabled, trigger auto-apply disabled |
| Staging west and both production networks | `deploy/network` | Both flags enabled |
| East and west runtime in each environment | `deploy/regional` | Ordinary auto-apply enabled, trigger auto-apply disabled |
| Monitoring credentials | `hcp-terraform/aws-creds/rosa-boundary-monitoring` | Local execution; both flags disabled; no source workspaces or variable sets declared at bootstrap |

All six production entries explicitly declare remote execution. Staging's east network and credentials entries do not specify an execution mode. Verify the source of a live run before assuming an apply gate. VCS changes and upstream workspace runs are separate event paths; speculative PR plans are review-only. The upstream workspace module also queues an initial run separately, so inspect its initial-run behavior before registering a workspace rather than relying on the ordinary flags alone. Change workspace variables by PR in the owning map, not through ad hoc HCP edits.

## Account identity and regional handoff

The [staging credentials stack](../../hcp-terraform/aws-creds/rosa-boundary-stage/main.tf) and [production credentials stack](../../hcp-terraform/aws-creds/rosa-boundary-prod/main.tf) guard distinct AWS account IDs, use distinct HCP workspace names, and produce independent AWS dynamic-credentials variable sets. Each default role group allowlists all six Boundary workspaces in its environment. The credentials workspace binds both that environment's AWS set and a project-scoped TFE token set; the other five bind only the AWS set. Both the role trust and variable-set attachment must be effective for AWS federation. HCP OIDC authenticates Terraform to AWS; it is not Boundary user login. Regional and network AWS providers also enforce account guards.

The [monitoring bootstrap](../../hcp-terraform/aws-creds/rosa-boundary-monitoring/README.md) guards a third account and declares scoped plan and apply policies and a role group for its own credentials workspace only. The root outputs the generated variable-set name for attachment after the local bootstrap; registration does not prove that the credentials have been created or attached.

The shared [account root](../../deploy/account/README.md) owns the account's IAM identities, common managed-policy attachments (including the investigation reaper), user OIDC providers, Bedrock budget and model agreements. The production account reuses this root with production account and role naming inputs and `adopt_existing_resources = false`. The account entries allow Bedrock delivery from both configured regions while retaining the account restriction; regional roots own destinations and delivery grants. In both environments the regional roots share an account role prefix and keep `us-east-1` as the legacy policy region. East keeps unsuffixed inline policy names; west appends `-us-west-2`, so grants accumulate on shared roles without competing for the same policy names.

The east networks use the `deploy/network` east defaults (including `us-east-1a/b`); west sets its own network inputs. Regional workspaces take committed VPC and private subnet IDs, not network remote state or a network-to-regional run trigger. Production values are annotated as outputs of earlier network applies; verify live resources before using them. The production west runtime declares its own model agreements, image pins and 90-day log retention. In the replication map, east is primary and west is the destination in each environment. Account and regional entries receive this map; network and credentials entries do not. West's content metadata is unset and both account inputs disable the S3 replication role. This does not establish whether ECR or S3 replication is active in AWS.

## Trusted Actions has a separate meta-workspace configuration

The [Trusted Actions workspace map](../../hcp-terraform/rosa-trusted-actions/main.tf) uses the same GitHub repository but the separate `rosa-trusted-actions` project and component roots. Staging and production each declare one global workspace in `components/trusted-actions/terraform/global` and one regional workspace per region in `components/trusted-actions/terraform/regional`. Both apply flags are enabled for the three staging entries and disabled for the three production entries. In each environment the global entry lists its regional workspaces as remote-state consumers, and each regional entry separately lists its global workspace as an upstream run source. State access and run triggers are distinct. The global and regional `internal_fqdn` values agree within each environment and differ between environments, aligning regional DNS and certificate validation with the global configuration.

The staging AWS-credentials stack declares a **separate** Trusted Actions role group for the global and two regional staging entries. Its plan role includes `ReadOnlyAccess` and a secret-scoped `secretsmanager:GetSecretValue` grant for Terraform refresh; it does not widen Boundary's default plan role or override the apply-role policy defaults. Verify effective HCP project permissions, variable sets, state permissions and run triggers rather than inferring them from the workspace names.

## Before registering or changing a workspace

1. Establish the owning project and AWS account. Scaffold a new working directory on the connected branch before registering it, and bootstrap account-specific AWS access and any required TFE variable set before workload runs.
2. Set the working directory, intended target, credentials, and both apply flags in Git. Declare an upstream workspace only for real run dependencies and configure state or explicit variables separately for any required outputs.
3. Review speculative, initial and subsequent runs independently. Check effective workspace bindings, state permissions, AWS account and region, network inputs, policies and plans. Prow and Konflux checks do not validate these HCP settings; an image build is not an infrastructure apply.

See [Boundary staging delivery](../../docs/staging-deployment.md), [regional infrastructure](regional-runtime.md), [identity and access](../architecture/identity-and-access.md), and [Trusted Actions deployment](trusted-actions-deployment.md).
