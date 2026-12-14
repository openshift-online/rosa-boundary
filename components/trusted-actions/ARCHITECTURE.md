# Architecture

## Component boundary

Trusted Actions provides a fixed catalog of narrow, audited, role-gated operations to SREs working through Boundary and to the ROSA AI agent. CAD is not a Trusted Actions client; its catalog role is an authorization policy, not a caller inventory. It is co-located with Boundary in the rosa-boundary AWS account, but ECS behind its internal ALB, IAM, S3, Terraform state and audit are owned by Trusted Actions, not by Boundary's regional stack. Follow the [TA deployment guide](docs/deployment.md) for changes to that stack.

## Request and execution boundary

The synchronous API layer (router → middleware → handlers → store) and asynchronous execution layer (worker pool → runner → executor → action → provider) meet at a persisted execution row. The request checks identity (OCM JWT/JWKS), AMS authorization and the catalog contract before queuing work. The executor enforces resource scope and configured namespace/secret allowlists; Kubernetes actions use short-lived, RBAC-scoped Backplane access, and AWS actions use the cluster's own region. Keep the catalog policy separate from the action implementation: registering a factory alone does not expose an action. Follow the [authoring and testing procedure](docs/adding-a-trusted-action.md).

The [server entry point](cmd/server/main.go) owns middleware order: logging, request ID, recovery, real IP, 60-second timeout and permissive CORS are global. Within the action API, authentication precedes auditing, which wraps API and action authorization; the health check is outside that chain. Request audit rows carry caller identity and may link to executions. Execution decision/outcome logging is separate from request audit and from Boundary's audit trail. Do not assume that unauthenticated requests produce database audit rows, or that the legacy `ROSA_TA_ALLOWED_ACCOUNTS` setting enforces an account allowlist: it is parsed, but is not wired into authorization.

Use SQLite for unit tests and local development without a database service: the Prow `trusted-actions-make-test` job runs the Trusted Actions Makefile's `test` target (see [`docs/ci-cd.md`](../../docs/ci-cd.md) § Prow, the `trusted-actions-make-test` row), that target sets no `TEST_POSTGRES_URL`, and the store unit tests use `NewSQLiteStore(":memory:")`, so the suite needs no database service. Use Postgres (Aurora) for deployed storage, and LocalStack for local and CI integration tests; the same store contract runs on both. Execution metadata and output are stored separately; callers can retrieve output after completion. See the [generated execution flow](../../openwiki/workflows/trusted-actions-execution.md) and [audit reference](../../openwiki/operations/trusted-actions-audit.md).

## Configuration file

Every non-secret application setting should be configurable through `--config-file`; see [the example](config/config.yaml) and [loader](internal/config/config.go). The `roles` mapping is required with auth enabled. Keep application secrets out of the server YAML and version control; inject them through the environment (Secrets Manager in deployments). Follow the deployment guide for sensitive Terraform inputs and protect state.

Settings resolve as **environment variable > config file > built-in default**. Do not set both a config-file key and its equivalent environment override in the deployed task definition: the environment silently wins. See [Adding a new region](docs/deployment.md#adding-a-new-region) before opting into cluster region scoping.

## Implementation reference

The [OpenAPI source](openapi/openapi.yaml) owns the HTTP contract, including errors. Edit it and use `make generate` to bundle the spec and regenerate Go interfaces and types; implement behavior in the handlers, not in generated code. See the [generated API reference](../../openwiki/integrations/trusted-actions-api.md) for routing and client behavior, `rta --help` for CLI flags, and the [generated architecture overview](../../openwiki/architecture/trusted-actions-overview.md) for current package wiring.
