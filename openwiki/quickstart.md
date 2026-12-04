---
type: navigation
title: OpenWiki quickstart
description: Routes readers to maintained Boundary and Trusted Actions documentation for access, investigation workflows, deployment, development, and verification.
tags: [navigation, quickstart, rosa-boundary, trusted-actions]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T16:03:06.462Z
sources:
  - id: openwiki-source-ae5593482b4a82dcf59c4964
    resource: repo://.github/workflows/pr-lifecycle.yml
  - id: openwiki-source-fcc8bea771df4307d9c58683
    resource: repo://.tekton/create-investigation-lambda-pull-request.yaml
  - id: openwiki-source-b3cacc865e62dc31f0a55b4a
    resource: repo://.tekton/rosa-boundary-pull-request.yaml
  - id: openwiki-source-c6f2d5ea8ce979df43729c48
    resource: repo://.tekton/rosa-trusted-actions-lambda-pull-request.yaml
  - id: openwiki-source-eebdf2baefd63a03b1cb3b5e
    resource: repo://.tekton/rosa-trusted-actions-pull-request.yaml
  - id: openwiki-source-12238a6f88dc834f61553058
    resource: repo://.tekton/rosa-trusted-actions-push.yaml
  - id: openwiki-source-5907db318f1d6b8f7aa0b1a9
    resource: repo://components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile
  - id: openwiki-source-9fab516eeb778d84eeb6976d
    resource: repo://components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go
  - id: openwiki-source-4c833b02bf6d5fc7a2476dea
    resource: repo://components/trusted-actions/Makefile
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
generated: { by: "openwiki/0.9.0", at: "2026-12-03T16:03:06.462Z" }
---

# OpenWiki quickstart

This repository contains two separately owned components: **ROSA Boundary** and **Trusted Actions**. Use this map to reach maintained runbooks and component guidance; use the linked architecture pages for repository context. Git configuration and pipeline definitions describe intended setup, not verified live settings, runs, or deployments.

## ROSA Boundary

- **Access and CLI setup:** start with the [user access guide](../docs/runbooks/user-access-guide.md). For a contributor-owned development deployment, follow [personal dev bootstrap](../docs/runbooks/personal-dev-bootstrap.md); Boundary uses an approved external identity provider and does not deploy Keycloak.
- **Investigation workflow:** use the [investigation workflow](../docs/runbooks/investigation-workflow.md) to authenticate, create or join a task, stop it, verify audit evidence, and close or retain its workspace. The [investigation lifecycle](workflows/investigation-lifecycle.md) and [verified closure](workflows/verified-closure.md) pages explain the service boundary and receipt assurance. Request audit-reader access using the [audit log access guide](../docs/runbooks/audit-log-access.md).
- **Deployment and ownership:** use [staging deployment](../docs/staging-deployment.md) for the Git-managed HCP Terraform workflow. The [regional Terraform guide](../deploy/regional/README.md) is an ownership and operations reference, not a standalone deployment procedure.
- **Lambda image delivery and recovery:** consult the regional guide's [Lambda packaging and image-safety section](../deploy/regional/README.md#lambda-packaging-and-image-safety), the [staging container-image procedure](../docs/staging-deployment.md#container-image-updates), and the [deleted-image recovery runbook](../docs/runbooks/recover-deleted-lambda-image.md). The former ZIP-to-image migration document is dated history, not an active procedure.
- **Bedrock model access and coding agents:** use the [Bedrock access and validation guide](../docs/runbooks/bedrock-model-access.md) for account agreement lifecycle, approved routing, and separate operator and task inference checks. See the [regional runtime](infrastructure/regional-runtime.md#bedrock-access-and-approved-models) and [container startup](runtime/container-image.md#container-startup-and-workload) for implementation.
- **Architecture and tests:** the [system overview](architecture/system-overview.md), [identity and access](architecture/identity-and-access.md), [regional runtime](infrastructure/regional-runtime.md), and [HCP Terraform workspaces](infrastructure/hcp-terraform-workspaces.md) cover implementation boundaries. [Testing and verification](testing/verification.md) routes to Boundary's supported local checks and states their limits.

`investigation create` requests workspace-only provisioning. `session create` also launches an ECS Fargate task and derives the Boundary session ID from its returned task ARN. Stopping or leaving a task is not itself proof of verified audit sync or completed investigation close; see [verified closure](workflows/verified-closure.md) and the [create-investigation Lambda lifecycle](workflows/investigation-lifecycle.md).

## Trusted Actions

Trusted Actions has its own Go module, server and client, image, authentication and authorization model, audit paths, and global/regional Terraform roots. Start with its [component README](../components/trusted-actions/README.md), [contributor guidance](../components/trusted-actions/AGENTS.md), and [testing guide](../components/trusted-actions/TESTING.md). For deployment procedures use its [deployment guide](../components/trusted-actions/docs/deployment.md); for current repository boundaries see [Boundary and Trusted Actions](architecture/monorepo-and-trusted-actions.md), [Trusted Actions overview](architecture/trusted-actions-overview.md), and [Trusted Actions deployment](infrastructure/trusted-actions-deployment.md).

The checked-in Trusted Actions HCP map declares one global and two regional workspaces rooted under `components/trusted-actions/terraform/`. Its push and pull-request Tekton definitions contain path filters for `components/trusted-actions/***`. These files are repository declarations only; they do not establish effective live HCP settings, successful pipeline runs, Prow/Tide behavior, or external release bindings.

Trusted Actions' database schema is now bootstrapped by a dedicated `db-bootstrap-orchestrator` Lambda image, built from `components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile`, rather than only by the server's own startup bootstrap path. See [Trusted Actions deployment](infrastructure/trusted-actions-deployment.md) for the bootstrap mechanism and store selection, and [Trusted Actions test suites](testing/trusted-actions-testing.md) for its unit tests (including `masterdsn` DSN composition and the orchestrator's locking behavior).

## Tests and CI

Boundary and Trusted Actions have separate local test targets; run each component's documented checks in its own module (`make test` at the repository root for Boundary, `make test` in `components/trusted-actions/` for Trusted Actions).

The repository declares four distinct Konflux/Tekton pipeline families under `.tekton/`, each with a pull-request and a push `PipelineRun`:

- `rosa-boundary-*` — builds the root Boundary SRE investigation container from the repository's `Containerfile`.
- `create-investigation-lambda-*` — builds the `create-investigation` Lambda container image from `lambda/create-investigation/`.
- `rosa-trusted-actions-*` — builds the Trusted Actions server/API container from `components/trusted-actions/`.
- `rosa-trusted-actions-lambda-*` — builds the `db-bootstrap-orchestrator` Lambda container image from `components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile`, with a pull-request trigger path-filtered to that command, `internal/masterdsn`, `internal/store`, and the component's `go.mod`/`go.sum`.

These are path-filtered `PipelineRun` definitions only; they describe what Konflux builds on matching changes, not confirmed live run history or release bindings. Separately, `.github/workflows/pr-lifecycle.yml` is a scheduled (weekday 06:00 UTC) and manually dispatchable GitHub Actions workflow that labels and eventually closes inactive pull requests (stale after 14 days, closed after 7 more); it does not build or test code.

See [repository CI and quality gates](operations/ci-cd-and-quality-gates.md) for the full pipeline and quality-gate inventory and what local tests establish; external CI configuration (Prow, Konflux release state) and live run results must be checked with their owners.
