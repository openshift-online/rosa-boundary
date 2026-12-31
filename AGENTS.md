# Agent Context

This is a routing guide, not a snapshot of the implementation. Start with the relevant documentation, then verify behavior against current source and tests before changing it. Do not infer current behavior from this file or dated runbooks.

## Where to look

| Task | Start here | Verify against |
|------|------------|----------------|
| Boundary architecture, identity, investigations, audit | [Boundary docs index](docs/README.md) | Boundary code in root `internal/`, `lambda/`, `deploy/`, and the entrypoint |
| Boundary CLI and user workflows | [CLI authentication](docs/architecture/cli-authentication.md), [runbooks](docs/runbooks/investigation-workflow.md) | Root `internal/` and CLI tests |
| Post-investigation analysis | [Component README](components/post-investigation-analysis/README.md), [agent instructions](components/post-investigation-analysis/runtime/instructions.md) | `components/post-investigation-analysis/`, `deploy/regional/post-investigation-analysis*.tf` |
| Boundary container and shell | [development standards](docs/development-standards.md) | Root `Containerfile`, `entrypoint.sh`, `skel/`, `build/`, shell tests |
| Boundary tests and CI | [testing guide](docs/testing.md); use [change verification skill](.agents/skills/boundary-change-verification/SKILL.md) for diff-scoped checks | Root Makefile, test suites, and CI configuration |
| Boundary infrastructure and deployments | [regional README](deploy/regional/README.md), [staging guide](docs/staging-deployment.md) | Terraform roots under `deploy/`, Boundary workspace definitions under `hcp-terraform/rosa-boundary/` |
| Trusted Actions API, CLI, image, and tests | [TA README](components/trusted-actions/README.md), [TA contributor guidance](components/trusted-actions/AGENTS.md), [TA testing](components/trusted-actions/TESTING.md) | `components/trusted-actions/` source, its `go.mod`, Makefile, generated-code rules, and tests |
| Trusted Actions Terraform and delivery | [current monorepo layout](openwiki/architecture/monorepo-and-trusted-actions.md), [migration record](docs/trusted-actions-monorepo-migration.md), [TA deployment guide](components/trusted-actions/docs/deployment.md) | `components/trusted-actions/terraform/{global,regional}/`, `hcp-terraform/rosa-trusted-actions/`, `.tekton/rosa-trusted-actions-*.yaml` |
| OIDC identity (external IdP) | [architecture overview](docs/architecture/overview.md), [user access guide](docs/runbooks/user-access-guide.md) | `internal/auth/`, `lambda/create-investigation/`, `deploy/account/oidc.tf`, and the OIDC variables in `deploy/regional/` |
| Cross-cutting questions needing repository context | [OpenWiki](openwiki/quickstart.md) (on demand; see guidance below) | Current source and tests |

## Verification skills

Repository skills live in `.agents/skills/`; `.claude/skills` points to the same directory for Claude Code discovery. Use [docs-drift-review](.agents/skills/docs-drift-review/SKILL.md) to audit documentation and [adversary](.agents/skills/adversary/SKILL.md) for security reviews when relevant.

- The Boundary verification skills below cover Boundary changes, not the separate Trusted Actions test suite or deployment. For TA changes, check its own Makefile and tests; run commands in `components/trusted-actions/`, not from the repository root.
- Use [boundary-change-verification](.agents/skills/boundary-change-verification/SKILL.md) to select and run diff-scoped **local Boundary** checks; it does not deploy or create AWS resources. Hand off required live assertions and provenance gaps rather than claiming mocks or plans prove real behavior.
- Use [boundary-live-verification](.agents/skills/boundary-live-verification/SKILL.md) for an approved test against a contributor's **ephemeral personal dev** environment. Verify the exact changeset and deployed artifacts before reuse; prefer one broad authorization covering AWS changes, destructive repair/rebuilds, investigation testing, and cleanup rather than per-action prompts. Reconfirm only for scope expansions, safety-critical ambiguity, or mandatory tool/policy gates; record audit evidence and cleanup. Never use it for staging or production. Report live assertions as soon as they resolve; do not block the user on asynchronous cleanup. Follow the skill’s bounded status check and pending-cleanup handoff, including when delegating.

## Component boundaries

- Boundary's CLI, container, and Lambda applications still live at the repository root; `components/trusted-actions/` is a separate Go module, image, API, CLI, and test tree. Root `go test ./...` and root Make targets do **not** test the TA module. Do not move Boundary's `lambda/` into `components/` as part of the source-import milestone; paths in Terraform, tests, Makefiles, and Konflux must be migrated together in a separate change.
- The TA source migration rebound existing HCP workspaces without moving their AWS state into Boundary. Boundary's `deploy/account/`, `deploy/network/`, and `deploy/regional/` and TA's `components/trusted-actions/terraform/global/` and `terraform/regional/` are separate Terraform roots and states. Never copy TA resources into a Boundary root or enable a duplicate TA stack merely because the code now shares a repository.
- `.tekton/` contains separately scoped Boundary container and TA image pipelines; nested `OWNERS` files add component approvers while inheriting root approvers. A TA-only change must not silently alter Boundary build/deployment behavior. Verify Prow ownership and external CI bindings on real PRs rather than assuming the source layout proves independent merging.

## CLI quickstart context

For CLI installation and deployment-specific configuration, use the [user access guide](docs/runbooks/user-access-guide.md) and current root Makefile. For a basic end-to-end check, follow the [investigation workflow](docs/runbooks/investigation-workflow.md): authenticate, start and join a task, write a harmless workspace artifact, disconnect, stop the task, verify CloudWatch session logs and S3 audit evidence, then close the investigation. Confirm the authorized target, account, region, and cleanup plan before creating resources. Check CLI help and source if a runbook disagrees; leaving an ECS Exec shell does **not** stop the task or prove that audit sync succeeded.

## Design constraints

- Do not introduce static, long-lived, or shared **credential material** into Boundary runtime or investigations. Prefer per-user, short-lived identity and task-scoped credentials; keep secrets off persistent workspaces and audit escrow. A shared IAM role issuing separate temporary, identity-scoped sessions is not itself a shared credential. Investigate any existing credential path against this constraint before extending it.
- Prefer AWS-native managed services over bespoke or additional runtime dependencies when they meet the same identity, isolation, audit, and lifecycle requirements. For exceptions, document why a native alternative cannot meet those requirements or would introduce worse failure modes. Do not replace a working control solely because an AWS service exists.
- Trusted Actions has its own authentication, authorization, credentials, and audit design. Do not conflate it with Boundary's OIDC/ECS Exec model or assume shared audit coverage; inspect the TA implementation and its own deployment before asserting integration.
- Regional `create-investigation` is ZIP-only in staging and production, east and west. Follow the [coordinated rollout](docs/runbooks/create-investigation-zip-cutover.md); retain the prior revision and its regional image digests for recovery, not a packaging selector.
- The monorepo has one repository-root `openwiki/` for both components. The old Trusted Actions generated wiki is deliberately not imported. Root OpenWiki coverage of TA must be verified after the first post-merge update; do not initialize a nested wiki.

## Rules to apply before editing

- Keep agent instructions in dedicated, version-controlled files, preferably Markdown, never inline in application code. Link each file from the component documentation, package it with its runtime and test that the agent receives it. Keep untrusted input separate from instructions.
- Follow [Boundary development standards](docs/development-standards.md) for Boundary changes and [TA contributor guidance](components/trusted-actions/AGENTS.md) for TA changes; verify current implementation and affected tests rather than copying dated details from either guide.
- Use each component's Makefile for supported builds and tests, and Boundary's regional Makefile for local Boundary Terraform; inspect current recipes before choosing targets. TA Terraform roots have no Makefile. Use the [staging delivery path](docs/staging-deployment.md), not local dev commands, for Boundary HCP deployments.
- For Boundary local dev, consult Terraform variable definitions and the regional Makefile for required inputs and precedence. For TA, check its own Terraform variables and [deployment guide](components/trusted-actions/docs/deployment.md). Ask for missing configuration; never hardcode environment-specific values, print secrets, or commit credentials.
- Change Git-managed staging workspace variables through a PR, not directly through HCP UI/API/MCP. Inspect the owning [Boundary](hcp-terraform/rosa-boundary/main.tf) or [TA](hcp-terraform/rosa-trusted-actions/main.tf) workspace definition for current settings before changing or approving anything. The existing TA workspaces now target Boundary and the component Terraform directories; verify effective live auto-apply, runs, state permissions, and downstream plans before further changes.
- Before deployment, verify target account and region, image and architecture, plan, and scope. Choose tests based on the affected component's [Boundary](docs/testing.md) or [TA](components/trusted-actions/TESTING.md) testing guide and actual Make recipes; report checks not run.

<!-- OPENWIKI:START -->

## OpenWiki

This repository has a generated `openwiki/` evidence index. It is optional just-in-time context, not required startup reading.

- Do not enumerate, preload, or search wikis at task start. Use retrieval when the user asks for it, when unfamiliar architecture or dependency behavior materially affects the task, or when source inspection leaves an important uncertainty. Stop once the question is grounded.
- When those conditions apply and OpenWiki retrieval tools are available, use `openwiki_search` for just-in-time context and `openwiki_read` for the relevant complete sections. If search returns `workspace_required`, ask which listed workspace to use and retry with its ID.
- Use `openwiki_list_workspaces` or `openwiki_list_wikis` when workspace membership itself needs to be discovered.
- If the retrieval tools are unavailable, read `openwiki/quickstart.md` and follow its links to the relevant pages.
- Treat source code and tests as authoritative. A brief's unknowns and review items are verification gaps, not automatic requirements.
- Prefer the narrowest quiet validation that proves the changed behavior. Preserve complete failure output.

Use the repository's documented maintenance process to refresh generated pages after source changes. Check its configuration and completed runs before relying on automatic updates. Do not hand-edit generated OpenWiki pages unless explicitly asked; prefer updating source code/docs and letting OpenWiki regenerate.

<!-- OPENWIKI:END -->
