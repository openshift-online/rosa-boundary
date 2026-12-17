---
type: navigation
title: OpenWiki quickstart
description: Use the documentation taxonomy to find Boundary and Trusted Actions reference pages by topic, or choose a component below for its runbooks.
tags: [navigation, taxonomy, quickstart, rosa-boundary, trusted-actions]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-16T23:24:53.626Z
sources:
  - id: openwiki-source-0be545df0f188de5c251d7bd
    resource: repo://.github/workflows/build-helper-tests.yml
  - id: openwiki-source-a457ba44777c1d0dcc650a73
    resource: repo://.github/workflows/konflux-nudge-gate.yml
  - id: openwiki-source-ae5593482b4a82dcf59c4964
    resource: repo://.github/workflows/pr-lifecycle.yml
  - id: openwiki-source-9629f2ad4ea74886404ff689
    resource: repo://.github/workflows/release-on-version-bump.yml
  - id: openwiki-source-b3cacc865e62dc31f0a55b4a
    resource: repo://.tekton/rosa-boundary-pull-request.yaml
  - id: openwiki-source-37bff7e3e708c49a7ea81bc8
    resource: repo://.tekton/rosa-boundary-push.yaml
  - id: openwiki-source-c6f2d5ea8ce979df43729c48
    resource: repo://.tekton/rosa-trusted-actions-lambda-pull-request.yaml
  - id: openwiki-source-25b2e4f996339ee2f142a23f
    resource: repo://.tekton/rosa-trusted-actions-lambda-push.yaml
  - id: openwiki-source-eebdf2baefd63a03b1cb3b5e
    resource: repo://.tekton/rosa-trusted-actions-pull-request.yaml
  - id: openwiki-source-12238a6f88dc834f61553058
    resource: repo://.tekton/rosa-trusted-actions-push.yaml
  - id: openwiki-source-126b6b80f89e0dac5839d3bb
    resource: repo://components/trusted-actions/cmd/server/bootstrap.go
  - id: openwiki-source-2bb25a479cdb484130174f18
    resource: repo://components/trusted-actions/internal/models/execution.go
  - id: openwiki-source-4c833b02bf6d5fc7a2476dea
    resource: repo://components/trusted-actions/Makefile
  - id: openwiki-source-691e3595919207dd50c0ab04
    resource: repo://components/trusted-actions/openapi/openapi.yaml
  - id: openwiki-source-5680ca1d9f88011959763d26
    resource: repo://components/trusted-actions/terraform/regional/bootstrap.tf
  - id: openwiki-source-dec1ea0e552b146b0e96862b
    resource: repo://docs/architecture/investigations-and-tasks.md
  - id: openwiki-source-37ce5ca787d481a0d0fc0453
    resource: repo://hcp-terraform/rosa-trusted-actions/main.tf
  - id: openwiki-source-f18b195b06299be0877c0d2e
    resource: repo://internal/cmd/create_investigation.go
  - id: openwiki-source-2452fe2ff931e1490d573519
    resource: repo://internal/cmd/start_session.go
  - id: openwiki-source-253b57ec87256e726a724093
    resource: repo://lambda/create-investigation/handler.py
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
generated: { by: "pi", at: "2026-12-16T23:24:53.626Z" }
---

# OpenWiki quickstart

This repository contains two separately owned components: **ROSA Boundary** and **Trusted Actions**. Use this map to reach maintained runbooks and component guidance; use the linked architecture pages for repository context. Git configuration and pipeline definitions describe intended setup, not verified live settings, runs, or deployments.

## Documentation taxonomy

Browse by the question you need answered. Use one primary section per page; link to related sections when a topic spans more than one.

| Section | What belongs here? |
| --- | --- |
| [Architecture](architecture/index.md) | What does each component own? Start here for system boundaries and identity models. |
| [Workflows](workflows/index.md) | What happens from start to finish? Follow an investigation through closure or an action request through execution. |
| [Runtime](runtime/index.md) | What runs inside a Boundary task? See how the image is built and what starts when the container launches. |
| [Infrastructure](infrastructure/index.md) | What provisions the system? Find Terraform roots, workspace ownership, and regional deployments. |
| [Integrations](integrations/index.md) | How does a caller or external service connect? Find the Trusted Actions API contract and Boundary’s external identity provider. |
| [Security](security/index.md) | Who issues credentials, under what trust conditions, and for how long? |
| [Operations](operations/index.md) | Where do operators find audit evidence and contributors find CI gates? Choose the audit page for the component that produced the record. |
| [Testing](testing/index.md) | Which checks prove a change, and what remains unverified? Choose the suite for the component you changed. |

**Terms by component:** In [Boundary](../docs/architecture/investigations-and-tasks.md), an *investigation* owns the persistent workspace, a *session* is an ECS task using it, and a *shell* is a connection to that task. Disconnecting the shell does not stop the task. In [Trusted Actions](workflows/trusted-actions-execution.md), an *action* is an operation in the catalog; an *execution* (run) is one request to perform it, tracked by its own ID and status.

## ROSA Boundary

- **Access and CLI setup:** start with the [user access guide](../docs/runbooks/user-access-guide.md). For a contributor-owned development deployment, follow [personal dev bootstrap](../docs/runbooks/personal-dev-bootstrap.md); Boundary uses an approved external identity provider and does not deploy Keycloak.
- **Investigation workflow:** use the [investigation workflow](../docs/runbooks/investigation-workflow.md) to authenticate, create or join a task, stop it, verify audit evidence, and close or retain its workspace. The [investigation lifecycle](workflows/investigation-lifecycle.md) and [verified closure](workflows/verified-closure.md) pages explain the service boundary and receipt assurance. Request audit-reader access using the [audit log access guide](../docs/runbooks/audit-log-access.md).
- **Deployment and ownership:** use [staging deployment](../docs/staging-deployment.md) for the Git-managed HCP Terraform workflow. The [regional Terraform guide](../deploy/regional/README.md) is an ownership and operations reference, not a standalone deployment procedure.
- **Lambda packaging and recovery:** use the [regional packaging guide](../deploy/regional/README.md#lambda-packaging-and-image-safety) and [ZIP cutover runbook](../docs/runbooks/create-investigation-zip-cutover.md). For image delivery or recovery, use the [staging container-image procedure](../docs/staging-deployment.md#container-image-updates) or [deleted-image recovery runbook](../docs/runbooks/recover-deleted-lambda-image.md).
- **Bedrock model access and coding agents:** use the [Bedrock access and validation guide](../docs/runbooks/bedrock-model-access.md) for account agreement lifecycle, approved routing, and separate operator and task inference checks. See the [regional runtime](infrastructure/regional-runtime.md#bedrock-access-and-approved-models) and [container startup](runtime/container-image.md#container-startup-and-workload) for implementation.
- **Architecture and tests:** the [system overview](architecture/system-overview.md), [identity and access](architecture/identity-and-access.md), [regional runtime](infrastructure/regional-runtime.md), and [HCP Terraform workspaces](infrastructure/hcp-terraform-workspaces.md) cover implementation boundaries. [Testing and verification](testing/verification.md) routes to Boundary's supported local checks and states their limits.

`investigation create` requests workspace-only provisioning. `session create` also launches an ECS Fargate task and derives the Boundary session ID from its returned task ARN. Stopping or leaving a task is not itself proof of verified audit sync or completed investigation close; see [verified closure](workflows/verified-closure.md) and the [create-investigation Lambda lifecycle](workflows/investigation-lifecycle.md).

## Trusted Actions

Trusted Actions has its own Go module, server and client, image, authentication and authorization model, audit paths, and global/regional Terraform roots. Start with its [component README](../components/trusted-actions/README.md), [contributor guidance](../components/trusted-actions/AGENTS.md), and [testing guide](../components/trusted-actions/TESTING.md). For deployment procedures use its [deployment guide](../components/trusted-actions/docs/deployment.md); for current repository boundaries see [Boundary and Trusted Actions](architecture/monorepo-and-trusted-actions.md), [Trusted Actions overview](architecture/trusted-actions-overview.md), and [Trusted Actions deployment](infrastructure/trusted-actions-deployment.md).

The checked-in Trusted Actions HCP map declares separate staging and production workspaces using the global and regional roots under `components/trusted-actions/terraform/`. Its push and pull-request Tekton definitions contain path filters for `components/trusted-actions/***`. These files are repository declarations only; they do not establish effective live HCP settings, successful pipeline runs, Prow/Tide behavior, or external release bindings.

When Aurora and database bootstrap are enabled, Trusted Actions regional Terraform invokes the `db-bootstrap-orchestrator` Lambda during apply to prepare database access. The server also provides an explicit `bootstrap` subcommand. See [Trusted Actions deployment](infrastructure/trusted-actions-deployment.md) for the bootstrap mechanism and store selection, and [Trusted Actions test suites](testing/trusted-actions-testing.md) for DSN composition, handler, and mocked Terraform coverage. Those checks do not establish live lock behavior.

## Tests and CI

Boundary and Trusted Actions have separate local test targets; run each component's documented checks in its own module (`make test` at the repository root for Boundary, `make test` in `components/trusted-actions/` for Trusted Actions).

The repository declares three distinct Konflux/Tekton pipeline families under `.tekton/`, each with a pull-request and a push `PipelineRun`:

- `rosa-boundary-*` — builds the root Boundary SRE investigation container from the repository's `Containerfile`.
- `rosa-trusted-actions-*` — builds the Trusted Actions server/API container from `components/trusted-actions/`.
- `rosa-trusted-actions-lambda-*` — builds the `db-bootstrap-orchestrator` Lambda container image from `components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile`, with a pull-request trigger path-filtered to that command, `internal/masterdsn`, `internal/store`, and the component's `go.mod`/`go.sum`.

These are path-filtered `PipelineRun` definitions only; they describe what Konflux builds on matching changes, not confirmed live run history or release bindings. Separately, `.github/workflows/pr-lifecycle.yml` is a scheduled (weekday 06:00 UTC) and manually dispatchable GitHub Actions workflow that labels and eventually closes inactive pull requests (stale after 14 days, closed after 7 more); it does not build or test code. Other GitHub workflows test build helpers, verify and smoke-test Trusted Actions image-pin changes, and release the Boundary CLI on a version bump.

See [repository CI and quality gates](operations/ci-cd-and-quality-gates.md) for the full pipeline and quality-gate inventory and what local tests establish; external CI configuration (Prow, Konflux release state) and live run results must be checked with their owners.
