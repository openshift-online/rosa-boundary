# ROSA Boundary Access Documentation

This documentation describes the access architecture for ephemeral SRE containers on AWS ECS Fargate, using an external identity provider for OIDC authentication and AWS IAM for authorization.

## System Overview

The ROSA Boundary system provides secure, audited access to ephemeral SRE containers running on AWS ECS Fargate. Access is controlled through a two-tier security model:

1. **Identity Layer**: An external OIDC provider (Red Hat EmployeeIDP in staging and production) authenticates users and supplies group claims
2. **Infrastructure Layer**: AWS ECS Fargate runs ephemeral containers with Lambda-based authorization and tag-based IAM policies

## Architecture Documentation

- [**System Overview**](architecture/overview.md) - High-level architecture with diagrams
- [**CLI Authentication**](architecture/cli-authentication.md) - How the CLI exchanges an OIDC token for temporary AWS credentials
- [**Configuration discovery decision**](architecture/config-discovery.md) - What `get_config` discloses and who can invoke it
- [**Investigations and Tasks**](architecture/investigations-and-tasks.md) - Conceptual model, lifecycle, state recording, and FAQ
- [**Session Lifecycle Reference**](architecture/session-lifecycle.md) - Session vs. shell, actor permissions, handover, timeout and expiry clocks, estimated investigation idle time, admission cutoff, and closure states
- [**Automated Investigation Close**](architecture/investigation-close.md) - When all shells must detach, how accepted requests and auto-close intents differ, best-effort sealing, observed-quiescence receipts, control records, and retention

## Design Proposals

Place design proposals in [`docs/design-proposals/`](design-proposals/). These documents describe possible future designs, may be out of date, and must not be treated as the current implementation or user-facing documentation. Check the current code and the relevant architecture docs or runbooks for actual behavior.

- [**Regional Lambda Image Delivery**](design-proposals/lambda-image-regional-delivery.md) - Proposed Konflux-to-ECR publication and regional replication design
- [**Proposed `rosa-boundary` CLI contract**](design-proposals/rosa-boundary-cli-contract.md) - Proposed user-facing command interface
- [**Trusted Actions CLI configuration**](design-proposals/trusted-actions-cli-configuration.md) - Endpoint configuration decision and remaining rollout/CLI-hardening work for the bundled `rta` CLI

The accepted CLI contract is tracked separately in [proposal PR #354](https://github.com/openshift-online/rosa-boundary/pull/354). Use this repository's runbooks and the installed CLI's `--help` for the implementation available in your checkout.

## Configuration Guides

- [**Keycloak Realm Setup for Development**](configuration/keycloak-realm-setup.md) - Configure a realm and OIDC client on an existing development instance
- [**AWS IAM Policies**](configuration/aws-iam-policies.md) - IAM roles and policies for ECS Exec access
- [**Bedrock Model Agreements**](configuration/bedrock-model-agreements.md) - Account-level subscription manifest and lifecycle
- [**Coding Agents on Bedrock**](configuration/coding-agent-bedrock.md) - Task-role defaults for Claude Code, pi, OpenCode and Codex
- [**Claude Code Skills**](configuration/claude-skills.md) - User-global skill reconciliation, configuration, and live verification
- [**Code Coverage**](configuration/code-coverage.md) - Codecov integration, Prow CI jobs, and coverage reporting
- [**UUID Allowlist**](configuration/uuid-allowlist.md) - Interim access control restricting role assumption by user UUID
- [**Operations Metrics**](configuration/operations-metrics.md) - Task-creation metric contract, exporter semantics, and validation gaps
- [**Operations Dashboard**](configuration/operations-dashboard.md) - Shared Grafana dashboard, App-SRE delivery, and ownership

## Testing

- [**Testing**](testing.md) - Test suites, how to run them, and CI integration
- [**CI/CD External Evidence**](ci-cd.md) - Dated Prow, Konflux release, and GitHub evidence, plus steps to verify live results; see [OpenWiki](../openwiki/operations/ci-cd-and-quality-gates.md) for repository-owned CI and quality gates

## Runbooks

- [**User Access Guide**](runbooks/user-access-guide.md) - Request access, configure a profile, and sign in
- [**Investigation Workflow**](runbooks/investigation-workflow.md) - Start and join a task, verify its audit evidence, and close or retain the investigation
- [**Environment readiness smoke test**](runbooks/environment-readiness.md) - Check a deployed region using the Boundary CLI and in-session Trusted Actions CLI
- [**Audit Log Access**](runbooks/audit-log-access.md) - Retrieve investigation audit logs from S3 without admin access
- [**Personal Dev Bootstrap**](runbooks/personal-dev-bootstrap.md) - Deploy and validate a contributor-owned dev environment
- [**Seed Personal Dev Content**](runbooks/seed-dev-content.md) - Manually publish approved synthetic S3 fixtures and verify mounted content and agent skill discovery
- [**Troubleshooting**](runbooks/troubleshooting.md) - Common issues and solutions
- [**Recover a deleted Lambda image**](runbooks/recover-deleted-lambda-image.md) - Approved break-glass recovery when create-investigation loses its ECR image

## Development

- [**Contributing**](../CONTRIBUTING.md) - Local tool setup, LocalStack access, and validation workflows (no live AWS account required)
- [**Development Standards**](development-standards.md) - Contribution rules and pre-PR quality gates
- [**Dependency Management Automation**](dependency-management-automation.md) - Mintmaker/Renovate version updates and Dependabot security alerts
- [**Trusted Actions Migration Record**](trusted-actions-monorepo-migration.md) - Historical cutover and outcome (2026-11-11); see [OpenWiki](../openwiki/architecture/monorepo-and-trusted-actions.md) for the current layout

## Quick Start

### Prerequisites

- Access to the deployment's OIDC issuer — Red Hat EmployeeIDP for staging and production (see the [user access guide](runbooks/user-access-guide.md)); this repository does not deploy an identity provider
- AWS account with ECS Fargate infrastructure (see `deploy/regional/`)

### For Administrators

1. Confirm the identity provider's issuer, client, and claim requirements — see [OIDC Identity Requirements](../README.md#oidc-identity-requirements), and [staging deployment](staging-deployment.md) for the variables the staging workspace sets
2. Create [AWS IAM policies](configuration/aws-iam-policies.md) for users
3. Deploy Lambda function for investigation creation (see `deploy/regional/lambda-create-investigation.tf`)

### For End Users

See the [User Access Guide](runbooks/user-access-guide.md) for named-profile setup, authentication, and session access. If an old flat config exists, delete or move it and create fresh profiles; no migration is provided. Task-style command names are also replaced.

## Support

For issues related to specific components:
- **Identity provider**: Check [OIDC issuer diagnostics](runbooks/troubleshooting.md#oidc-issuer-diagnostics). For login or group access, see the [user access guide](runbooks/user-access-guide.md#getting-access).
- **AWS ECS/SSM**: Check CloudWatch Logs `/ecs/rosa-boundary-*/ssm-sessions`
- **Lambda**: Check CloudWatch Logs `/aws/lambda/rosa-boundary-*-create-investigation`
