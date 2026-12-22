# ROSA Boundary documentation

New to Boundary? Start at the [repository README](../README.md#getting-started).
This index links to maintained procedures and design decisions. For implementation
reference and source evidence, use [OpenWiki](../openwiki/quickstart.md).

## Architecture Documentation

- [**Domain taxonomy**](architecture/domain-taxonomy.md) - How investigations, sessions and shells relate in Boundary, and how catalogs, actions and runs relate in Trusted Actions
- [**Ontology grounding**](grounding/README.md) - Cited, source-derived record of actors, entities, state machines, assertions and evidence at a pinned commit, for building an ontology
- [**System Overview**](architecture/overview.md) - High-level architecture with diagrams
- [**CLI Authentication**](architecture/cli-authentication.md) - How the CLI exchanges an OIDC token for temporary AWS credentials
- [**Configuration discovery decision**](architecture/config-discovery.md) - What `get_config` discloses and who can invoke it
- [**Investigations and Tasks**](architecture/investigations-and-tasks.md) - Conceptual model, lifecycle, state recording, and FAQ
- [**Session Lifecycle Reference**](architecture/session-lifecycle.md) - Session vs. shell, actor permissions, handover, timeout and expiry clocks, estimated investigation idle time, admission cutoff, and closure states
- [**Automated Investigation Close**](architecture/investigation-close.md) - When all shells must detach, how accepted requests and auto-close intents differ, best-effort sealing, observed-quiescence receipts, control records, and retention

## Design Proposals

Place design proposals in [`docs/design-proposals/`](design-proposals/). These documents describe possible future designs, may be out of date, and must not be treated as the current implementation or user-facing documentation. Check the current code and the relevant architecture docs or runbooks for actual behavior.

- [**Regional Lambda Image Delivery**](design-proposals/lambda-image-regional-delivery.md) - Historical Konflux-to-ECR publication and regional replication design
- [**Proposed `rosa-boundary` CLI contract**](design-proposals/rosa-boundary-cli-contract.md) - Proposed user-facing command interface
- [**Trusted Actions CLI configuration**](design-proposals/trusted-actions-cli-configuration.md) - Endpoint configuration decision and remaining rollout/CLI-hardening work for the bundled `rta` CLI

The accepted CLI contract is tracked separately in [proposal PR #354](https://github.com/openshift-online/rosa-boundary/pull/354). Use this repository's runbooks and the installed CLI's `--help` for the implementation available in your checkout.

## Configuration Guides

- [**Keycloak Realm Setup for Development**](configuration/keycloak-realm-setup.md) - Configure a realm and OIDC client on an existing development instance
- [**Published content IAM policies**](configuration/aws-iam-policies.md) - Publisher, runtime read, and replication grants
- [**Local Go coverage**](testing.md#local-go-coverage) - Coverage reports without CI credentials
- [**Account trust and UUID allowlist changes**](../deploy/account/README.md#oidc-trust-and-uuid-allowlist-changes) - Account-owned role trust, approval, and workspace changes
- [**Lambda Powertools**](configuration/lambda-powertools.md) - Utility decisions, test dependencies, layer verification and rollback gates
- [**Operations Metrics and Dashboard**](configuration/operations-metrics.md) - Lifecycle and close metrics, actor log queries, Bedrock usage, native estimated charges, direct CloudWatch queries and validation

## Testing

- [**Testing**](testing.md) - Test suites, how to run them, and CI integration
- [**CI/CD External Evidence**](ci-cd.md) - Dated Prow, Konflux release, and GitHub evidence, plus steps to verify live results; see [OpenWiki](../openwiki/operations/ci-cd-and-quality-gates.md) for repository-owned CI and quality gates

## Runbooks

- [**Bedrock Access and Validation**](runbooks/bedrock-model-access.md) - Account agreements, regional model selection and coding-agent inference checks

- [**User Access Guide**](runbooks/user-access-guide.md) - Request access, configure a profile, and sign in
- [**Investigation Workflow**](runbooks/investigation-workflow.md) - Start and join a task, verify its audit evidence, and close or retain the investigation
- [**Environment readiness smoke test**](runbooks/environment-readiness.md) - Check a deployed region using the Boundary CLI and in-session Trusted Actions CLI
- [**Audit Log Access**](runbooks/audit-log-access.md) - Use `rosa-boundary audit` to retrieve S3 escrow, correlated CloudWatch logs, and Boundary metrics without admin access
- [**AWS Break-Glass Access and Notifications**](runbooks/break-glass-access-and-notifications.md) - Assume `OrganizationAccountAccessRole` in staging or production, and interpret, verify or troubleshoot the resulting `#rosa-zoa-alerts` notification
- [**Personal Dev Bootstrap**](runbooks/personal-dev-bootstrap.md) - Deploy and validate a contributor-owned dev environment
- [**Seed Personal Dev Content**](runbooks/seed-dev-content.md) - Publish and clean up approved synthetic fixtures; verify mounted content and managed skill links, conflicts, and client discovery
- [**ECS-on-EC2 session pool**](runbooks/ec2-session-pool.md) - Scaling knobs, AMI rotation evidence, canary alarms, drain and rollback; and why EC2 session launches are currently refused
- [**Troubleshooting**](runbooks/troubleshooting.md) - Common issues and solutions
- [**Regional create-investigation ZIP rollout**](runbooks/create-investigation-zip-cutover.md) - Gate all four workspaces; verify each replacement and retain prior-revision recovery
- [**Recover a deleted Lambda image**](runbooks/recover-deleted-lambda-image.md) - Approved break-glass recovery for a legacy Image function only
- [**Staging deployment**](staging-deployment.md) - Git and HCP Terraform delivery, workspace variables, and access
- [**Regional Terraform**](../deploy/regional/README.md) - Regional deployment requirements and configuration

## Development

- [**Contributing**](../CONTRIBUTING.md) - Local tool setup, LocalStack access, and validation workflows (no live AWS account required)
- [**Development Standards**](development-standards.md) - Contribution rules and pre-PR quality gates
- [**Dependency Management Automation**](dependency-management-automation.md) - Mintmaker/Renovate version updates and Dependabot security alerts
- [**Trusted Actions Migration Record**](trusted-actions-monorepo-migration.md) - Historical cutover and outcome (2026-11-11); see [OpenWiki](../openwiki/architecture/monorepo-and-trusted-actions.md) for the current layout
