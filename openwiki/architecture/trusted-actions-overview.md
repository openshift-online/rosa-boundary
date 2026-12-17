---
type: architecture
title: Trusted Actions architecture
description: Explains Trusted Actions' two-layer architecture (HTTP request handling vs. asynchronous action execution across both a Kubernetes/Backplane scope and an AWS scope), its Go module/CLI layout, its own container image, OpenAPI-first code generation, and the plugin model for adding new actions.
tags: [trusted-actions, architecture, openapi, oapi-codegen, backplane, worker-pool, plugin, catalog, rta, containerfile, aws, lambda]
sources:
  - id: openwiki-source-25b2e4f996339ee2f142a23f
    resource: repo://.tekton/rosa-trusted-actions-lambda-push.yaml
  - id: openwiki-source-12238a6f88dc834f61553058
    resource: repo://.tekton/rosa-trusted-actions-push.yaml
  - id: openwiki-source-3db1579fbd49f2551d63cdce
    resource: repo://components/trusted-actions/.goreleaser.yaml
  - id: openwiki-source-1907132ec84c53dc704aba84
    resource: repo://components/trusted-actions/ARCHITECTURE.md
  - id: openwiki-source-24686d7a4469971452a0c7ec
    resource: repo://components/trusted-actions/cmd/action-cli/README.md
  - id: openwiki-source-5907db318f1d6b8f7aa0b1a9
    resource: repo://components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile
  - id: openwiki-source-11418ec52755ac005ca19730
    resource: repo://components/trusted-actions/cmd/server/main.go
  - id: openwiki-source-94aa552eeee5287e6a76ff19
    resource: repo://components/trusted-actions/cmd/test-client/main.go
  - id: openwiki-source-3f40daa0f36e1ee6c8e9b501
    resource: repo://components/trusted-actions/Containerfile
  - id: openwiki-source-2d8b922c7e5e8b7514a7bbff
    resource: repo://components/trusted-actions/docs/adding-a-trusted-action.md
  - id: openwiki-source-56c54c10348f1e72daffc214
    resource: repo://components/trusted-actions/go.mod
  - id: openwiki-source-e0f5ab4b0b82d3d188b653f3
    resource: repo://components/trusted-actions/internal/actions/actions.go
  - id: openwiki-source-ca741c88383eefd799ab4729
    resource: repo://components/trusted-actions/internal/catalog/catalog.go
  - id: openwiki-source-f617c80d88140492d3c932a7
    resource: repo://components/trusted-actions/internal/executor/aws.go
  - id: openwiki-source-65433781c88c8141f580330f
    resource: repo://components/trusted-actions/internal/executor/executor.go
  - id: openwiki-source-5a6f1bb2cecd9f22a1dfaf79
    resource: repo://components/trusted-actions/internal/executor/kube.go
  - id: openwiki-source-bb22eaf8c5b90ecba65669c7
    resource: repo://components/trusted-actions/internal/handlers/api.go
  - id: openwiki-source-f710c4d6aa9327fd7bfc55c4
    resource: repo://components/trusted-actions/internal/openapi/api.go
  - id: openwiki-source-a3e72d493525ffc9456be3d3
    resource: repo://components/trusted-actions/internal/rta/auth.go
  - id: openwiki-source-a6c0f8d599d4aca7d9811870
    resource: repo://components/trusted-actions/internal/rta/client.go
  - id: openwiki-source-291900d792f9d852cf898b49
    resource: repo://components/trusted-actions/internal/store/postgres_iam.go
  - id: openwiki-source-1c3bf184f6289c69968a14d7
    resource: repo://components/trusted-actions/internal/store/store.go
  - id: openwiki-source-4c833b02bf6d5fc7a2476dea
    resource: repo://components/trusted-actions/Makefile
  - id: openwiki-source-8ea12a05c67ed54e49e49437
    resource: repo://Containerfile
  - id: openwiki-source-f1bd1e0a9201f149b775a09c
    resource: repo://deploy/regional/ecs.tf
generated: { by: "pi", at: "2026-12-16T23:24:53.626Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-16T23:24:53.626Z
---

Trusted Actions is an OpenAPI-based HTTP API that executes a fixed catalog of
narrow, audited, role-gated operations ("trusted actions") against a managed
OpenShift cluster, on behalf of callers it cannot otherwise trust with direct
cluster access. The [reviewed architecture guide](../../components/trusted-actions/ARCHITECTURE.md)
explains its design constraints. Trusted Actions is a separately owned and built component inside the `rosa-boundary` monorepo
(Go module `github.com/openshift-online/rosa-trusted-actions`, independent of
the root `github.com/openshift-online/rosa-boundary` module); see
[Monorepo components: Boundary and Trusted Actions](monorepo-and-trusted-actions.md)
for how that co-location works.

## Context: who calls Trusted Actions, and what it can reach

Trusted Actions runs on ECS behind an ALB, co-located in the rosa-boundary AWS
account. Operators using `rta` inside a Boundary investigation container and the
ROSA AI agent call Trusted Actions over HTTP. See the [reviewed component boundary](../../components/trusted-actions/ARCHITECTURE.md#component-boundary).
Trusted Actions never trusts a caller's identity directly: every
request is validated against OCM/AMS (JWT signature verification plus an
`AccessReview` call), and the service reaches a managed cluster only through a
short-lived, RBAC-scoped Backplane session created per execution — it never
holds a standing credential to any cluster. A second, parallel execution
domain reaches AWS directly, through per-cluster credentials resolved via OCM
and (in production) Backplane's cloud-credentials flow rather than a
standing account credential.

```mermaid
flowchart LR
    subgraph vpc["rosa-boundary AWS account"]
        CLI["rta client in Boundary investigation container"] --> TA["Trusted Actions: ECS + ALB"]
        TA --> DB[("Aurora")]
    end

    AGENT["ROSA AI agent"] --> TA
    TA -->|"JWT validation plus AccessReview"| OCM["OCM / AMS"]
    TA -->|"RBAC-scoped session"| BP["Backplane"]
    BP --> K8S["Managed cluster kube API"]
    TA -->|"per-cluster credentials"| AWS["AWS APIs: aws-api scope"]
```
*Callers, identity verification, and the two execution scopes (Kubernetes via Backplane, AWS directly) Trusted Actions reaches from the rosa-boundary AWS account.*

Both execution scopes are implemented today. The `actions` package defines a
`KubeAction` interface (actions that reach a cluster's Kubernetes API through
Backplane) and an `AWSAction`/`AWSWriteAction` interface (actions that reach
AWS directly), and the catalog registers actions of both kinds: `get`,
`patch`, `delete`, `describe-nodes`, `get-pull-secret-email`, `list-alerts`,
and `logs` use `Scope: openapi.KubeApi`, while `aws-get` (read) and
`aws-reboot`/`aws-terminate` (write, EC2-instance-scoped) use
`Scope: openapi.AwsApi`. The executor dispatches each action to whichever of
its two `executor.Scope` implementations — `KubeScope` or `AWSScope` — claims
it (`Scope.Supports`); an AWS write action also fixes its own `Operation()`
and `Resource()` so a caller cannot relabel a write as a read or as a
different, more permissive operation, and every AWS write is additionally
checked against a per-cluster infrastructure-ID tag before it is allowed to
touch an instance.

Boundary packages the `rta` client from the same checkout and can set `RTA_SERVER` in the investigation task. Operators invoke this client from the shell; creating a Boundary task does not itself submit a Trusted Actions execution.

For how identity and role resolution actually work on the wire, see
[Trusted Actions authorization model](trusted-actions-authorization.md). For
the end-to-end request/execution lifecycle, see
[Trusted Actions execution workflow](../workflows/trusted-actions-execution.md).
For the HTTP API surface itself, see
[Trusted Actions API](../integrations/trusted-actions-api.md).

## Two-layer architecture

`ARCHITECTURE.md` splits the codebase into two layers that meet at a
persisted `executions` row:

- **Request handling** (synchronous, HTTP-request-scoped):
  router → middleware → handlers → store
- **Action execution** (asynchronous, background):
  worker pool → runner → executor → action → backplane → cluster/cloud provider

A request to run an action is validated, authorized, and persisted as a
pending execution by the first layer, which then returns immediately. A
background worker in the second layer later claims that pending execution,
resolves and runs the action against whichever target its scope owns — a
managed cluster's Kubernetes API for `KubeApi`-scoped actions, or AWS directly
for `AwsApi`-scoped actions — and writes the result back to the store. Callers
poll `GET /runs/{id}` for status and fetch output separately once it is ready. See
[Trusted Actions execution workflow](../workflows/trusted-actions-execution.md)
for the detailed control flow across both layers, including authorization
checks, the worker poll loop, and the backplane client lifecycle.

### Project structure

```
components/trusted-actions/
├── cmd/
│   ├── server              # main application entry point (HTTP server)
│   ├── rta                 # thin main() wrapping internal/rta.NewCommand()
│   ├── action-cli          # dev tool: drives the executor pipeline directly, bypassing HTTP
│   └── test-client         # dev tool: HTTP client used to exercise the API during testing
├── internal/
│   ├── openapi             # generated from openapi/ via oapi-codegen
│   ├── rta                 # rta CLI implementation: HTTP client + cobra command tree
│   ├── handlers            # ServerInterface implementation
│   ├── catalog             # action registry
│   ├── actions             # action implementations (KubeAction and AWSAction/AWSWriteAction)
│   ├── executor            # Scope dispatch: authorize -> get client -> execute -> audit
│   ├── worker              # pool + ExecutorRunner, params -> action target
│   ├── backplane           # Kubernetes-side client (real Backplane or kubeconfig for local dev)
│   ├── awsapi              # AWS-side client provider (cloud-credentials via Backplane, static for local dev)
│   ├── auth                # action-level authorization, authentication layer
│   ├── authorization       # resource-level authorization (Kubernetes namespace/secret, AWS region/operation)
│   ├── audit               # per-execution decision/outcome audit logging (mock today)
│   ├── models              # Execution, Audit, Output domain types shared by store/worker/handlers
│   ├── ocm                 # OCM SDK client
│   ├── store               # SQLite, password-DSN Postgres, or IAM-token Postgres; migrations
│   ├── middleware          # request ID, recovery, logging, request-level audit
│   └── config              # env + optional YAML config file
├── openapi/                # OpenAPI 3.0 specification source files
├── Containerfile           # Trusted Actions' own, single-purpose server image
└── api-spec.yaml           # Bundled OpenAPI spec (generated)
```

`cmd/server/main.go` is the composition root: it loads configuration, wires
authentication/authorization middleware (real OCM-backed or a mock, depending
on `ROSA_TA_AUTH`), constructs both execution-scope dependencies — the
Backplane client provider (a real Backplane-CLI-backed client, or a
kubeconfig-backed one for local development) for Kubernetes-scoped actions,
and the AWS client provider (cloud credentials resolved through Backplane, or
a static/local-emulator provider for local development) for AWS-scoped
actions — builds the `catalog.Catalog`, and starts the HTTP server (chi
router) alongside the worker pool. The binary it builds (bound by
`Makefile`'s `MAIN_PATH=./cmd/server`) is `rosa-trusted-actions-server`, the
same binary the component's `Containerfile` packages as its entrypoint.

Of these packages, `openapi`, `handlers`, `catalog`, `auth`, `middleware`,
`store`, and `config` sit on the synchronous HTTP request path (router →
middleware → handlers → store); `worker`, `executor`, `actions`, `backplane`,
`awsapi`, `authorization`, and `audit` sit on the asynchronous execution path
that a worker drives after claiming a pending execution. `models` defines
domain types (`Execution`, `Audit`, `Output`) shared by both paths, `ocm`
is a shared OCM SDK client used by authentication, the Backplane provider, and
the AWS cloud-credentials provider, and `rta` is the standalone client CLI,
not part of the server at all.

### The `rta` CLI and the two other command-line tools

`cmd/rta` is a thin `main()` that only constructs and executes
`rta.NewCommand()` from `internal/rta` — all of the CLI's behavior lives in
that internal package, not in `cmd/rta/main.go` itself. `rta` is the
operator-facing, HTTP-based client for the deployed service: its
`internal/rta/client.go` `Client` type talks to the server's
`/api/v0/trusted-actions` base path over plain `net/http`, decoding responses
into the generated `internal/openapi` types (`TrustedActionCatalog`,
`TrustedAction`, `Execution`, …), and its command tree (`action list`,
`action describe`, `action run`, `execution …`, `audit …`, `version`) is
built with the same `spf13/cobra`/`spf13/viper` stack as `cmd/server`.
`NewCommand()` is deliberately decoupled from global state so that `rta` can
later be re-hosted as a `rosactl` plugin without rewriting its command logic.
The client enforces a basic transport invariant: it refuses to send a bearer
token over plain HTTP unless the target host is `localhost`/loopback, and it
rejects HTTPS-to-HTTP downgrade redirects, so a misconfigured `--server` value
cannot silently leak a caller's token. An explicit `--token` takes precedence. Otherwise `rta` loads OCM configuration and uses the SDK token provider to obtain an access token at request time, including refresh when credentials permit.

Two other `cmd/` entries exist purely as development tools and are **not**
part of the `rta` CLI, the shipped server image, or the GoReleaser release
path (`Makefile`'s `build-cli`/`build-test-client` targets call them out
explicitly as dev tools, separate from the `build`/`build-all` targets that
invoke GoReleaser for the server and `rta`):

- `cmd/action-cli` drives the executor pipeline (authorization, audit
  logging, Backplane client construction, action execution) directly against
  a kubeconfig, bypassing the HTTP server entirely — useful for verifying an
  action's behavior end-to-end without a running deployment.
- `cmd/test-client` is a small HTTP client used to exercise a running
  server's API during manual/integration testing; unlike `rta`, it is not
  meant for operator use.

### Request-handling middleware stack

Applied in order by `cmd/server/main.go`: custom logger, request-ID
generation, panic recovery, real-IP resolution, a 60-second request timeout,
and permissive CORS. The API subtree then extracts the JWT identity, audits the request, records action metrics, and checks the caller's role. Generated routes with an action name also enforce that action's role allowlist. In real-auth mode, an outer OCM handler verifies the JWT signature first and exempts `/health`.
`internal/middleware` implements the transport-level concerns here
(`RequestID`, `Recoverer`, `Timeout`); authentication and authorization are
implemented separately in `internal/auth` because they require OCM/AMS calls
and catalog lookups. See
[Trusted Actions authorization model](trusted-actions-authorization.md) for
exactly how the authn/authz portion of this chain resolves a caller's role
and checks it against an action's allowlist.

## Storage layer: three selectable backends

Both layers share a single `Store` interface (`internal/store/store.go`):
the HTTP handlers use it for `CreateExecution`, `ListExecutions`,
`GetExecutionOutput`, and `ListAuditEntries`; the worker pool uses it for
`ClaimNextExecution` and `UpdateExecutionWithResult`. Which concrete backend
implements that interface is resolved by a single function,
`store.NewWithIAM`, from three options:

- **SQLite** (`NewSQLiteStore`) — a local, file- or memory-backed store used
  for development and tests. Selected when neither an IAM database contract
  nor a `postgres://`/`postgresql://` `DatabaseURL` is present.
- **Password-DSN Postgres** (`NewPostgresStore`, legacy) — selected when
  `DatabaseURL` is a `postgres://`/`postgresql://` URL carrying embedded
  credentials. This was the original production path and remains supported
  unchanged.
- **IAM-token-authenticated Postgres** (`newIAMPostgresStore`, RDS IAM
  auth) — selected when the `IAMDBConfig` contract
  (`ROSA_TA_DB_HOST`/`_PORT`/`_NAME`/`_USER`, plus region and SSL mode) is
  present. No password ever appears in configuration or at rest: a
  `tokenConnector` mints a fresh, short-lived RDS IAM authentication token
  per physical connection via the AWS SDK's `auth.BuildAuthToken`, and
  embeds it as the password of a connection URL built only at `Connect`
  time (`buildIAMTokenDSN`). Because each minted token is valid for roughly
  15 minutes, the pool's connection lifetime is capped below that window
  (`maxConnLifetime`, 10 minutes); every new physical connection gets a new token.

`NewWithIAM` treats a *partial* IAM contract (some but not all of
host/port/name/user set) as a hard error rather than silently falling back
to `DatabaseURL` or SQLite — a truncated or mistyped `ROSA_TA_DB_*`
environment must fail loudly rather than quietly run the server against the
wrong database.

For how each backend is provisioned per environment and which one a given
deployment actually runs, see
[Trusted Actions deployment and infrastructure](../infrastructure/trusted-actions-deployment.md).
For the specific config fields involved (`DatabaseURL`,
`DBHost`/`DBPort`/`DBName`/`DBUser`/`DBSSLMode`, connection-pool tuning) and
how they relate to the audit rows this same store persists, see
[Trusted Actions audit and logging](../operations/trusted-actions-audit.md).

## OpenAPI-first code generation

Trusted Actions' HTTP surface is defined before it is implemented:

1. **Author** — multi-file OpenAPI 3.0 sources live under `openapi/`
   (`openapi/openapi.yaml` plus `openapi/paths/` and `openapi/components/`).
2. **Bundle** — `make generate` (via `bundle-spec`, which runs
   `npm run bundle-spec`) merges these files into a single
   `api-spec.yaml` at the component root.
3. **Generate** — `oapi-codegen` (configured by `oapi-codegen.yaml`) reads
   `api-spec.yaml` and emits `internal/openapi/api.go`: the `ServerInterface`,
   request/response types (e.g. `TrustedAction`, `TrustedActionSummary`,
   `ExecutionRequest`, `ActionType`, `Scope`), and chi-based routing
   registration. This file is machine-generated — **do not edit it by hand**;
   its header comment says as much, and any manual edit is lost the next time
   `make generate` runs. Both the server (`internal/handlers`) and the `rta`
   CLI (`internal/rta`) import these generated types, so a spec change
   propagates to both the request handler contract and the client's decoding
   logic from the same generated file.
4. **Implement** — `internal/handlers/api.go` defines `APIHandler`, which
   implements the generated `openapi.ServerInterface` (`Catalog`, `Describe`,
   `CreateExecution`, and the runs/audit endpoints) with Trusted Actions'
   actual business logic: looking up actions in the catalog, decoding and
   persisting execution requests to the store, and notifying the worker pool
   of newly queued work.

```
openapi/*.yaml → bundle-spec → api-spec.yaml → generate-api → internal/openapi/api.go
```

This split means the API contract (shapes, routes, required fields) is a
build artifact of the spec, and `internal/handlers/api.go` can be reviewed
purely for behavior, not wire format. See
[Trusted Actions API](../integrations/trusted-actions-api.md) for the
resulting endpoint catalog and request/response shapes.

## Action plugin model

Actions are registered independently of the HTTP layer, through a small
plugin mechanism in `internal/actions`:

1. **Implement** the scope-specific interface for the action, under
   `internal/actions/{action}.go`. `Action` itself only has a `Name() string`
   method and deliberately has no `Execute` method — an action cannot run
   without going through the interface that authorizes it and builds its
   clients:
   - `KubeAction` adds `RequiredRBAC(target ResourceTarget) []backplane.RBACRule`,
     `UsesPodExec() bool`, and
     `Execute(ctx, KubeClients, KubeActionRequest) (*ActionResult, error)`
     for actions that run against a cluster's Kubernetes API.
   - `AWSAction` adds `RequiredServices(target AWSTarget) []awsapi.Service` and
     `Execute(ctx, awsapi.Clients, AWSActionRequest) (*ActionResult, error)`
     for actions that run against the AWS API directly (`aws-get`,
     `aws-reboot`, `aws-terminate` in the current catalog).
   - `AWSWriteAction` additionally requires `Operation() string` and
     `Resource() string`, fixed by the action rather than taken from the
     caller's request, so a write cannot be mislabeled as a read or as a
     different, more permissive operation.
2. **Register** the action's factory in that file's `init()`:
   `func init() { RegisterActionFactory(NewGetAction) }`. This populates a
   package-level `nameToActionFactory` map keyed by the action's `Name()`.
   `catalog.New()` relies on this self-registration having already happened
   by the time it runs, since Go runs all imported packages' `init()`
   functions before `main`.
3. **Catalog** the action by adding a mandatory `ActionDefinition` to
   `internal/catalog/catalog.go` (`Catalog.New()`), giving it a `Name`,
   `Description`, `Type` (`openapi.Read`/`openapi.Write`), `Scope`
   (`openapi.KubeApi` for `get`, `patch`, `delete`, `describe-nodes`,
   `get-pull-secret-email`, `list-alerts`, and `logs`; `openapi.AwsApi` for `aws-get`,
   `aws-reboot`, and `aws-terminate`), `AllowedRoles`, and its
   `ParamDefinition`s. Optional fields (`DryRunAction`, `WriteCooldownSeconds`,
   `Approval`) support dry-run pairing, rate limiting, and an approval
   requirement for sensitive writes; `aws-terminate` additionally narrows
   `AllowedRoles` to `SREP` only, since terminating an instance is
   irreversible. A catalog entry can also define a fixed Secret read. The executor verifies the exact fixed target and read-only RBAC before using that grant; see [Trusted Actions authorization](trusted-actions-authorization.md).

**A registered action is inert until it is cataloged.** `RegisterActionFactory`
only makes an action constructible by name via `CreateAction`; nothing in the
request path calls `CreateAction` for a name the catalog does not know.
`APIHandler.CreateExecution` and `Describe` both look the action up through
`catalog.Catalog.Get`/`.All()` first and return `404` for anything absent from
the catalog, and `ActionAuthzMiddleware.CheckActionAccess` enforces the same
catalog-driven allowlist before a request is even queued. Implementing an
`Action` and registering its factory, without adding the matching
`ActionDefinition`, leaves it unreachable from the API.

```mermaid
flowchart LR
    A["Implement Action\n(KubeAction / AWSAction)\ninternal/actions/*.go"] --> B["init(): RegisterActionFactory\n(nameToActionFactory map)"]
    B --> C{"ActionDefinition added\nto catalog.New()?"}
    C -- "no" --> D["Inert: CreateExecution/Describe\nreturn 404, CheckActionAccess\nnever reaches it"]
    C -- "yes" --> E["Reachable via\nGET / , GET /{action},\nPOST /{action}/run"]
```

## Container image: Trusted Actions' own `Containerfile`, not Boundary's

Trusted Actions ships its own, deliberately minimal image, defined at
[`components/trusted-actions/Containerfile`](../../components/trusted-actions/Containerfile) —
**do not confuse this with the repository-root
[`Containerfile`](../../Containerfile)**, which builds an entirely different
artifact: Boundary's multi-stage SRE-tools investigation container (an
ephemeral ECS Fargate shell environment with pinned SRE tooling, Claude Code,
and tmux, run as the non-root `sre` user via SSM/ECS Exec). The two
Containerfiles are owned by different components, build different binaries,
ship to different purposes, and have no stage in common.

Trusted Actions' own `Containerfile` is a plain two-stage build:

1. **Builder stage** — `FROM registry.access.redhat.com/hi/go:latest AS
   builder` copies `go.mod`/`go.sum`, runs `go mod download`, copies the rest
   of the source, and runs
   `go build -o bin/rosa-trusted-actions-server ./cmd/server`. Only the
   server binary is built into the image — `rta`, `action-cli`, and
   `test-client` are not part of this build and are not present in the
   runtime image.
2. **Runtime stage** — `FROM
   registry.access.redhat.com/hi/core-runtime:latest@sha256:...` (pinned by
   digest) copies only the compiled `rosa-trusted-actions-server` binary from
   the builder stage into `/usr/local/bin/`, `EXPOSE`s port `8080` (matching
   the server's `--listen-addr :8080` default), runs as non-root `USER 1001`,
   and sets `ENTRYPOINT ["rosa-trusted-actions-server"]`. It also installs the AWS RDS CA bundle for IAM database TLS verification.

Operationally this means the Trusted Actions image is a single-process HTTP
server with no shell-tooling payload, no SRE-facing exec surface, and a
single hardcoded entrypoint — the opposite operational profile from the
Boundary investigation container, which exists specifically to give an SRE
an interactive shell with a curated toolset. Anyone changing how Trusted
Actions is built or deployed should edit
`components/trusted-actions/Containerfile`; changes to the root
`Containerfile` have no effect on the Trusted Actions image or vice versa.

### A third, independent build: the `db-bootstrap-orchestrator` Lambda image

A second Containerfile lives under the Trusted Actions component itself —
[`components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile`](../../components/trusted-actions/cmd/db-bootstrap-orchestrator/Containerfile) —
and it is **not** an alternate build of the main server image. It packages a
separate Go `main` (`cmd/db-bootstrap-orchestrator`) as an AWS Lambda
container: a Lambda the account's Terraform apply invokes synchronously
(`aws_lambda_invocation`) to bootstrap the Trusted Actions database (create
the `trusted_actions_app` role, grant it `rds_iam`/`CREATEDB`, transfer
ownership) using the RDS-managed master secret, because Terraform has no
native "run this job and fail the apply if it fails" primitive. Its own
header comment is explicit about the distinction: *"Separate from the
component's main Containerfile: this is a Lambda runtime image, not the
application server image."* It reuses the same builder/runtime base-image
pattern as the server image — `FROM registry.access.redhat.com/hi/go:latest
AS builder` running `CGO_ENABLED=0 go build -o bootstrap
./cmd/db-bootstrap-orchestrator`, then `FROM
registry.access.redhat.com/hi/core-runtime:latest@sha256:...` (the same pin
as the main Containerfile) adding the RDS global CA bundle and running the
static binary as `USER 65532` — but it is built, published, and released
through an entirely separate Konflux pipeline
(`.tekton/rosa-trusted-actions-lambda-*.yaml`, `path-context:
components/trusted-actions`, `dockerfile:
cmd/db-bootstrap-orchestrator/Containerfile`) into its own image repository,
`quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions-lambda`,
distinct from the main server pipeline's
`.../rosa-trusted-actions` repository that builds from
`components/trusted-actions/Containerfile`. Within one component there are
therefore three independent container builds — Boundary's root
`Containerfile`, Trusted Actions' server `Containerfile`, and this Lambda
`Containerfile` — and a change to one never affects the artifact either of
the other two produces. See
[Trusted Actions deployment and infrastructure](../infrastructure/trusted-actions-deployment.md)
for how the resulting image digest reaches the regional Terraform root.

## Related pages

- [Trusted Actions authorization model](trusted-actions-authorization.md) —
  caller identity resolution, OCM AMS role checks, per-action allowlisting,
  and the separate resource-level (namespace/secret, AWS region/operation)
  authorization inside the executor.
- [Trusted Actions execution workflow](../workflows/trusted-actions-execution.md) —
  the full request-to-result lifecycle across both layers, including the
  worker pool, `ExecutorRunner`, and Backplane client provisioning.
- [Trusted Actions API](../integrations/trusted-actions-api.md) — the
  generated endpoint catalog and request/response schemas.
- [Monorepo components: Boundary and Trusted Actions](monorepo-and-trusted-actions.md) —
  how Trusted Actions coexists with Boundary as a separately owned component
  in this repository.
- [Trusted Actions deployment and infrastructure](../infrastructure/trusted-actions-deployment.md) —
  how the SQLite, password-DSN Postgres, and IAM-token Postgres store
  backends are provisioned, and which one each environment runs.
- [Trusted Actions audit and logging](../operations/trusted-actions-audit.md) —
  the audit rows the store persists and the config fields that control the
  store's database connection.
