---
type: architecture-explainer
title: "Monorepo components: Boundary and Trusted Actions"
description: Explains how the ROSA Boundary and Trusted Actions (TA) products co-exist as independently owned and built components in the `rosa-boundary` repository after the Trusted Actions monorepo migration, and what the 2026-11-11 migration record does and does not establish about current live systems.
tags: [monorepo, trusted-actions, boundary, ownership, tekton, konflux, hcp-terraform, migration]
sources:
  - id: openwiki-source-d320f8b3fcbaecb3666fe32e
    resource: repo://.tekton/OWNERS
  - id: openwiki-source-c6f2d5ea8ce979df43729c48
    resource: repo://.tekton/rosa-trusted-actions-lambda-pull-request.yaml
  - id: openwiki-source-25b2e4f996339ee2f142a23f
    resource: repo://.tekton/rosa-trusted-actions-lambda-push.yaml
  - id: openwiki-source-eebdf2baefd63a03b1cb3b5e
    resource: repo://.tekton/rosa-trusted-actions-pull-request.yaml
  - id: openwiki-source-12238a6f88dc834f61553058
    resource: repo://.tekton/rosa-trusted-actions-push.yaml
  - id: openwiki-source-5907db318f1d6b8f7aa0b1a9
    resource: repo://components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile
  - id: openwiki-source-56c54c10348f1e72daffc214
    resource: repo://components/trusted-actions/go.mod
  - id: openwiki-source-4c833b02bf6d5fc7a2476dea
    resource: repo://components/trusted-actions/Makefile
  - id: openwiki-source-dffd350b4b1dbb8f4cfef35f
    resource: repo://components/trusted-actions/OWNERS
  - id: openwiki-source-8ea12a05c67ed54e49e49437
    resource: repo://Containerfile
  - id: openwiki-source-202f5239bfb095a7cbbf7f0f
    resource: repo://docs/trusted-actions-monorepo-migration.md
  - id: openwiki-source-7bd911fdd3026b7b031a01e3
    resource: repo://go.mod
  - id: openwiki-source-37ce5ca787d481a0d0fc0453
    resource: repo://hcp-terraform/rosa-trusted-actions/main.tf
  - id: openwiki-source-98f104d67e8bcf4fc6cd3f1a
    resource: repo://hcp-terraform/rosa-trusted-actions/OWNERS
  - id: openwiki-source-b22643f9c083ba8127bcda92
    resource: repo://OWNERS
generated: { by: "openwiki/0.9.0", at: "2026-12-03T16:03:06.462Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T16:03:06.462Z
---

## Why this page exists

Trusted Actions (TA) source now lives inside the `openshift-online/rosa-boundary`
repository alongside Boundary, but the two products remain separate
components with separate build systems and (mostly) separate owners. This
page describes that co-existence based on the current repository state and
on [`docs/trusted-actions-monorepo-migration.md`](../../docs/trusted-actions-monorepo-migration.md),
the single record of what the migration did.

That migration record is explicitly marked as a **point-in-time snapshot
dated 2026-11-11**, not a living status page. It is not expected to be kept
in sync with later changes to source, CI, or infrastructure. Treat the facts
below as "true as of the migration," and **verify current live HCP Terraform
settings, Prow/Tide behavior, and Konflux source bindings directly** rather
than assuming they still match this record.

This is **not** a description of a merged product. Treat Boundary and
Trusted Actions as two components that share one Git repository and one
generated wiki.

## What the migration recorded

Per the migration record, Trusted Actions was imported into
`openshift-online/rosa-boundary` as a **files-only** copy, not a Git-history
merge:

- No Trusted Actions commits or per-file Git history were imported;
  `openshift-online/rosa-trusted-actions`'s old Git history remains available
  only in the archived repository.
- The **final reconciled source revision** carried over from the former
  repository was `119b5d522eb2e12459ee1bdc2835a9385821e9a8`; all subsequent
  Trusted Actions development belongs in `rosa-boundary`.
- Most files were copied as-is. A few required reconciliation rather than a
  verbatim copy: repository-level Renovate configuration now lives in root
  `renovate.json` (root `.coderabbit.yaml` and `.pre-commit-config.yaml`
  govern the combined repository, with component-specific guidance in
  `components/trusted-actions/AGENTS.md`); the original generated
  `openwiki/` tree was **not** imported; and the old repository's GitHub
  release and lockfile workflows were **not** installed at the Boundary
  root (TA's GoReleaser config was imported under the component, but a
  working monorepo GitHub release flow still needs its own review of tag
  namespace, nested paths, credentials, and action pins).

According to the same record, the original
[`openshift-online/rosa-trusted-actions`](https://github.com/openshift-online/rosa-trusted-actions)
repository is now **archived** and kept only as a source-history reference.
Because this is a snapshot rather than a live status feed, confirm the
repository's current archival state and any later development location
directly rather than relying solely on this page.

See [migration record: where things live](../../docs/trusted-actions-monorepo-migration.md)
for the full file-location table and its
[migration outcome](../../docs/trusted-actions-monorepo-migration.md#migration-outcome)
section for the reconciliation detail; this page summarizes their
architectural consequences rather than repeating the inventory.

```mermaid
flowchart LR
    subgraph TA_REPO["openshift-online/rosa-trusted-actions (archived per migration record)"]
        TAhist["old main branch, full history\n(reference only)"]
    end
    subgraph BOUNDARY_REPO["openshift-online/rosa-boundary (this monorepo)"]
        TAcopy["components/trusted-actions/\n(files-only import, no history)"]
        Boundary["Boundary source\n(root go.mod, Makefile, Containerfile, lambda/, deploy/)"]
        Tekton[".tekton/\nrosa-trusted-actions-*.yaml"]
        HCPcopy["hcp-terraform/rosa-trusted-actions/\n(Git workspace declarations)"]
        Wiki["openwiki/\n(one combined wiki)"]
    end
    TAhist -- "final reconciled revision copied\n(no git history)" --> TAcopy
    Tekton -- "per migration record: builds TA image\nfrom rosa-boundary" --> Konflux["Konflux build of rosa-trusted-actions image"]
    HCPcopy -- "declares global + stage regionals;\nverify effective settings in HCP" --> TAliveWS["rosa-trusted-actions-global / -stage / -stage-us-west-2\nHCP workspaces"]
```

## Two components, two toolchains

Boundary and Trusted Actions each own a complete, independent build and
deploy toolchain inside the single repository:

| Component | Source and build | Terraform roots | HCP definitions |
| --- | --- | --- | --- |
| Boundary | Repository root (`go.mod`, `Makefile`, `Containerfile`, `lambda/`) | `deploy/account/`, `deploy/network/`, `deploy/regional/` | `hcp-terraform/rosa-boundary/` and `hcp-terraform/aws-creds/` |
| Trusted Actions | `components/trusted-actions/` (independent `go.mod` module `github.com/openshift-online/rosa-trusted-actions`, `Makefile`, `Containerfile`) | `components/trusted-actions/terraform/global/` and `components/trusted-actions/terraform/regional/` | `hcp-terraform/rosa-trusted-actions/` |

Consequences of this split:

- Run Trusted Actions commands from `components/trusted-actions/` (for
  example, `make -C components/trusted-actions test`). Root `go test ./...`
  and root Makefile targets, which build the `github.com/openshift-online/rosa-boundary`
  module, do **not** exercise the nested `github.com/openshift-online/rosa-trusted-actions`
  module.
- [`components/trusted-actions/Makefile`](../../components/trusted-actions/Makefile)
  is TA's own build/dev entry point, independent of the root Makefile: it
  wraps `goreleaser` for the `rosa-trusted-actions-server` and `rta` release
  binaries, drives OpenAPI code generation, and offers several local-run
  modes against different backing stores (`run-sqlite`, `run-postgres` with
  a composed Postgres, and `run-localstack-db`). The `localstack-db`,
  `run-localstack-db`, and `localstack-db-down` targets provision, run
  against, and tear down a LocalStack-backed RDS Postgres instance via
  `scripts/localstack-db.sh` for local development — this is TA-only
  developer tooling for a database that exists solely for Trusted Actions;
  Boundary has no database and does not use or share this LocalStack
  instance.
- The two `go.mod` files declare separate module paths
  (`github.com/openshift-online/rosa-boundary` at the root versus
  `github.com/openshift-online/rosa-trusted-actions` under the component),
  there is no repository-wide `go.work`, and neither file contains a
  `replace` directive pointing at the other — Go tooling resolves each
  module's dependency graph independently. Both declare `go 1.27.4`.
  Boundary's and Trusted Actions' Go modules, container build stages, and
  Terraform roots remain independent of one another: Boundary's root
  `go.mod`, root `Containerfile`, and `deploy/` Terraform roots are built
  and applied separately from Trusted Actions' `components/trusted-actions/go.mod`,
  `components/trusted-actions/Containerfile` (which builds and packages the
  TA server image, used by TA's own deployment — see
  [Trusted Actions deployment](../infrastructure/trusted-actions-deployment.md)),
  and `components/trusted-actions/terraform/` roots. The one deliberate
  exception is a one-way build-time artifact copy, not a shared module or
  deploy dependency: Boundary's root `Containerfile`'s
  [`rta-builder` build stage](../../Containerfile#L354-L383) compiles only
  `cmd/rta` from the TA module source (`go.mod`/`go.sum`, `cmd/rta/`,
  `internal/`, `VERSION`) copied into that stage's own build context in
  this same checkout, producing a stripped, statically linked `/out/rta`
  binary; no TA server code or dependency enters this stage. This stage
  builds from its own pinned base image,
  `registry.access.redhat.com/hi/go:1.27.4@sha256:63e198085e11fe79369901632d25fb422b6cf24940815bf1b5c5a1b99bf5525c`
  — a digest the Containerfile records as checked 2026-11-19 and independent
  of whatever base image(s) the component's own `components/trusted-actions/Containerfile`
  pins for the TA server image. Treat this digest as a point-in-time value
  that Renovate will advance; re-check the Containerfile rather than citing
  this digest as a durable identifier. The
  [final image stage](../../Containerfile#L446) then copies only that
  binary in as `/usr/local/bin/rta` — a CLI client packaged into the SRE
  container, not a TA server process.
- The handful of third-party dependencies the two modules share (for
  example `golang.org/x/oauth2`, `golang.org/x/sys`, `golang.org/x/term`,
  and `github.com/spf13/pflag`) are pinned to independently resolved
  versions that are not always identical between the two `go.mod` files —
  expected for two modules with no shared `go.work` or `replace`
  directives, but a reason not to assume a dependency bump in one module
  implies the same version in the other. Trusted Actions also pulls in a
  materially larger and different dependency surface reflecting its own
  API-server/Kubernetes/OCM architecture — `k8s.io/client-go`,
  `github.com/jackc/pgx/v5`, `github.com/jmoiron/sqlx`,
  `github.com/go-chi/chi/v5`, `github.com/openshift-online/ocm-sdk-go`,
  and `github.com/openshift/backplane-cli`, none of which the root module
  depends on. See [Trusted Actions overview](trusted-actions-overview.md)
  for what that architecture does.
- Boundary's `lambda/` applications have **not** moved into
  `components/trusted-actions/` or any other component directory; Boundary's
  root-level source and build layout is unchanged by the import.
- Trusted Actions has its own authentication, credentials, and audit model;
  Boundary's ECS Exec controls do not apply to it. See
  [Trusted Actions overview](trusted-actions-overview.md) for TA's internal
  architecture.
- Root pre-commit hooks (run from the repository root) cover both
  components, scanning TA files for secrets and building the TA Go module
  separately. The imported `components/trusted-actions/.pre-commit-config.yaml`
  is **not** the repository-root hook configuration and should not be
  invoked as a substitute for it.

See [HCP Terraform workspaces](../infrastructure/hcp-terraform-workspaces.md)
for how both components' Terraform roots map to live workspaces.

## Ownership boundaries (OWNERS)

TA-specific `OWNERS` files **add** approvers on top of, rather than replace,
the inherited root approver set — there is no `no_parent_owners` (or
equivalent) exclusion in any of these files today:

- [`components/trusted-actions/OWNERS`](../../components/trusted-actions/OWNERS)
  and [`hcp-terraform/rosa-trusted-actions/OWNERS`](../../hcp-terraform/rosa-trusted-actions/OWNERS)
  both apply the `component/trusted-actions` label and inherit root ownership. Their local approver lists differ; approval for a component source change does not by itself establish approval for its HCP workspace change.
- The [root `OWNERS`](../../OWNERS) file applies a catch-all `'.*'` filter
  listing Boundary's approvers/reviewers (`tiwillia`, `jhjaggars`,
  `kseiter-rh`, `xiaoyu74`, `bergmannf`, `RaphaelBut`, `geowa4`,
  `AlexSmithGH`, `eth1030`, `BATMAN-JD`) across the whole repository, and its
  own comment states the intent explicitly: "everyone listed here can still
  review and approve either component." A second filter
  (`^(cmd/rosa-boundary/|internal/|lambda/|deploy/regional/|hcp-terraform/rosa-boundary/)`)
  only adds a `component/boundary` label for Boundary's CLI/lambda source,
  regional deployment, and its own HCP workspace tree, and does not restrict
  approval; no path in root `OWNERS` attaches a `component/trusted-actions`
  label, since that classification happens in the component, HCP, and
  `.tekton/` `OWNERS` files below.
- [`.tekton/OWNERS`](../../.tekton/OWNERS) splits approval **within the same
  directory** by filename pattern, because both components' pipeline
  definitions live in `.tekton/`: its header comment states that parent
  OWNERS approvers can approve any pipeline change in that directory, while
  its filters add component-specific approvers — a Boundary/shared filter
  for `rosa-boundary-*.yaml`, `create-investigation-lambda-*.yaml`, and the
  `OWNERS` file itself, and a TA filter for `rosa-trusted-actions-*.yaml`
  that also attaches a `component/trusted-actions` label.

This matches the migration record's statement that TA-specific `OWNERS`
files under the component, HCP root, and `.tekton/` "add approvers while
inheriting root approvers." However, the files describe the *configured*
intent, not the live merge gate: **check actual Prow/Tide approval and
merge behavior on real pull requests** rather than inferring it solely from
these `OWNERS` files, and do so on an ongoing basis since this is not a
mechanism guaranteed to be re-verified by the migration record itself.

## Tekton pipelines

The Trusted Actions image PipelineRuns,
[`rosa-trusted-actions-pull-request.yaml`](../../.tekton/rosa-trusted-actions-pull-request.yaml)
and [`rosa-trusted-actions-push.yaml`](../../.tekton/rosa-trusted-actions-push.yaml),
live in `.tekton/` and are adapted for the monorepo: their
`build.appstudio.openshift.io/repo` annotation points at
`openshift-online/rosa-boundary`, their `path-context` is
`components/trusted-actions`, their `dockerfile` param is `Containerfile`
(the component's own, not Boundary's root `Containerfile`), and their
`pathChanged()` filters match the component directory and each pipeline's
own file. Both carry the `appstudio.openshift.io/component:
rosa-trusted-actions` label.

In the files as they exist today, the `pipelinesascode.tekton.dev/on-cel-expression`
fields are **not** prefixed with a `false &&` hold — both pipelines'
expressions evaluate normally for pull-request and push events touching the
component or the pipeline file itself. A retained comment above each
expression ("Enable only at the coordinated cutover after checking the
shared image/release destination") is a record of the earlier pre-cutover
state, not an instruction currently acted on by the files. This is
consistent with the migration record's statement that "Konflux now builds
the TA image from Boundary" after the cutover.

Because the migration record is a point-in-time snapshot, do not assume
these PipelineRuns are currently wired to the live Konflux application,
component, and image/release bindings described there — **verify the
current Konflux source binding and build activity directly** rather than
inferring live CI status from the `.tekton/` YAML alone. Konflux release
configuration lives outside this repository, in
[`releng/konflux-release-data`](https://gitlab.cee.redhat.com/releng/konflux-release-data),
and Prow job configuration lives in
[`openshift/release`](https://github.com/openshift/release); neither is
controlled by files in `rosa-boundary`.

### A second, separate pair of pipelines: the bootstrap-orchestrator Lambda

A second pair of PipelineRuns,
[`rosa-trusted-actions-lambda-pull-request.yaml`](../../.tekton/rosa-trusted-actions-lambda-pull-request.yaml)
and [`rosa-trusted-actions-lambda-push.yaml`](../../.tekton/rosa-trusted-actions-lambda-push.yaml),
sit alongside the pair above in `.tekton/` but build a **different image from
a different Containerfile under a different Konflux component and service
account**. Do not conflate the two pairs:

| | `rosa-trusted-actions-{pull-request,push}.yaml` | `rosa-trusted-actions-lambda-{pull-request,push}.yaml` |
| --- | --- | --- |
| Konflux component | `rosa-trusted-actions` | `rosa-trusted-actions-lambda` |
| `path-context` | `components/trusted-actions` | `components/trusted-actions` |
| `dockerfile` | `Containerfile` | `cmd/db-bootstrap-orchestrator/Containerfile` |
| Output image | `quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions` | `quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions-lambda` |
| What it builds | The TA API server/CLI application image | The `db-bootstrap-orchestrator` AWS Lambda runtime image |

Both lambda pipelines share `path-context: components/trusted-actions` with
the main pair (the build still runs from the component root so Go module
resolution works) but point `dockerfile` at
[`components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile`](../../components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile),
a Lambda-specific Containerfile that compiles only the
`db-bootstrap-orchestrator` function and layers it onto a separate
Red Hat Hummingbird (`core-runtime`) base, not the component's main
Containerfile's base image. A comment in both lambda PipelineRuns records
that they require the `rosa-trusted-actions-lambda` Konflux Component
(declared in `konflux-release-data`, outside this repository) to be
reconciled first, because the pipeline runs as that component's own
`build-pipeline-rosa-trusted-actions-lambda` service account and pushes to
the Quay repository that Component provisions — a separate identity and
image destination from the main Trusted Actions image pipeline's service
account and repository. Their `pathChanged()` triggers are narrower and
import-aware: besides `cmd/db-bootstrap-orchestrator/***`, `go.mod`, and
`go.sum`, they also fire on `internal/masterdsn/***` and
`internal/store/***` — the two `internal/` packages the orchestrator binary
actually imports (DSN composition and the embedded bootstrap SQL) — but not
on other `internal/` packages, which are server-only. The `db-bootstrap-orchestrator`
function itself runs during Terraform apply (via `aws_lambda_invocation`) to
bootstrap the Trusted Actions Aurora database role and ownership; see
[Trusted Actions deployment](../infrastructure/trusted-actions-deployment.md)
for how that fits into the apply sequence. The same `.tekton/OWNERS` filter
for `^rosa-trusted-actions-.*\.yaml$` covers these lambda pipeline files
too, since the pattern matches the `rosa-trusted-actions-lambda-` prefix —
no separate ownership carve-out exists for them.

## HCP Terraform: workspace declarations and live state

[`hcp-terraform/rosa-trusted-actions/`](../../hcp-terraform/rosa-trusted-actions/main.tf)
contains the Git-managed HCP workspace declarations. The current `main.tf`
configures `rosa-trusted-actions-global`, `rosa-trusted-actions-stage` (us-east-1),
and `rosa-trusted-actions-stage-us-west-2`. All point at this repository;
the global workspace uses `components/trusted-actions/terraform/global`, and
both regional definitions use `components/trusted-actions/terraform/regional`.
The global workspace declares both regional workspaces as remote-state
consumers; each regional workspace declares the global workspace as its source.

The 2026-11-11 migration record says the existing meta, global, and stage
workspaces were rebound in place and that their AWS state was not moved into
Boundary's `deploy/` Terraform roots. This is migration history, not evidence
of today's live workspace bindings or state. The repository now declares a
second regional stage workspace, but the committed HCL alone cannot establish
whether that workspace or any other declaration has been applied in HCP.
Likewise, the `auto_apply = true` and `auto_apply_run_trigger = true` values in
the workspace blocks describe Git configuration, not effective live settings.

Before any operational decision, inspect the effective live HCP VCS bindings,
variable sets, run triggers, auto-apply settings, queued and last-applied runs,
and state permissions. Review the global and each regional AWS plan
separately: a meta-workspace plan does not show downstream resource changes.
Do not edit Git-managed workspace variables directly in HCP; make those changes
through a reviewed repository PR. See [HCP Terraform workspaces](../infrastructure/hcp-terraform-workspaces.md)
and [Trusted Actions deployment](../infrastructure/trusted-actions-deployment.md)
for the component's workspace topology and delivery process.

## One OpenWiki, not two

There is exactly **one** generated OpenWiki for the monorepo, rooted at
`openwiki/` in the repository root, covering both Boundary and Trusted
Actions. Per the migration record, the former standalone Trusted Actions
wiki's generated output was **not** imported:

- Do not copy the old TA-repo wiki output into `components/trusted-actions/`
  or anywhere else in this repository.
- Do not initialize a second OpenWiki instance under `components/trusted-actions/`.
- Maintain a single combined wiki at the repository root going forward.

## What this page does not establish

[`docs/trusted-actions-monorepo-migration.md`](../../docs/trusted-actions-monorepo-migration.md)
is a brief point-in-time record dated 2026-11-11, documenting the
monorepo "immediately after the successful Trusted Actions migration." It is
explicitly not maintained as a living status page. Do not treat anything on
this page as proof of *current* live system state:

- Current Prow/Tide merge behavior for TA-only, Boundary-only, and
  mixed-path pull requests must be checked on real PRs.
- Current Konflux repository/component/image bindings and build activity
  for `rosa-trusted-actions` must be checked directly in Konflux.
- Current HCP Terraform workspace VCS bindings, variable sets, run
  triggers, and `auto_apply` settings must be checked directly in HCP
  Terraform, not inferred from the committed `.tf` files alone.
- A working, reviewed monorepo GitHub release workflow for Trusted Actions
  (tag namespace, nested paths, credentials, action pins) had not been
  established as of the snapshot and should be verified before relying on
  it.

## Related pages

- [System overview](system-overview.md) — how Boundary and Trusted Actions
  fit into the broader ROSA system.
- [Trusted Actions overview](trusted-actions-overview.md) — TA's own
  architecture inside `components/trusted-actions/`.
- [HCP Terraform workspaces](../infrastructure/hcp-terraform-workspaces.md) —
  workspace topology for both components.
- [Trusted Actions deployment](../infrastructure/trusted-actions-deployment.md) —
  TA-specific deployment and operational detail.
