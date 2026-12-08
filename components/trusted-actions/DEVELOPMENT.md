# Development Guide

This document explains how to set up a local development environment for the ROSA Trusted Actions Server.

## Prerequisites

| Tool          | Version | Purpose               |
|---------------|---------|-----------------------|
| Go            | 1.27.4+ | Primary language      |
| Node.js       | 16+     | OpenAPI spec bundling |
| Make          | any     | Build automation      |
| Git           | any     | Version control       |
| golangci-lint | 1.61+   | Go linting            |
| pre-commit    | any     | Git hook management   |

The minimum Go version is declared in [`go.mod`](go.mod). The repository-root
[`mise.toml`](../../mise.toml) selects the contributor Go version.

## Initial Setup

```bash
# Clone the monorepo and enter the Trusted Actions component
git clone https://github.com/openshift-online/rosa-boundary.git
cd rosa-boundary/components/trusted-actions

# Install all dependencies
make deps

# Install repository-root pre-commit hooks from the rosa-boundary root
cd ../..
pip install pre-commit
pre-commit install
cd components/trusted-actions

# Generate code and compile the local binaries
make generate
go build ./cmd/server
go build ./cmd/rta
```

## Development Workflow

### Building

```bash
make build              # Build server and rta (snapshot, current OS/arch)
make build-all          # Build all release targets (linux, darwin)
```

These upstream GoReleaser targets have **not** been made functional for the
Boundary monorepo: `.goreleaser.yaml` is nested under this component, not at
the repository root, so a root-level release invocation will not discover it.
The config, paths, and release workflow need a follow-up adaptation before
these targets are relied on. For local compilation in this checkout, run
`go build ./cmd/rta` or `go build ./cmd/server` from this directory.

### Running Locally

Use `make itest-up`, `make itest-run`, and `make itest-down` for the disposable kind/ministack smoke test. For a manual standalone session, use a disposable local cluster kubeconfig and a local AWS emulator:

```bash
ROSA_TA_AUTH=disabled \
ROSA_TA_KUBECONFIG=/path/to/local.kubeconfig \
ROSA_TA_AWS_ENDPOINT_URL=http://localhost:4566 \
go run ./cmd/server --listen-addr=127.0.0.1:8080
```

Mock auth grants a development identity without checking caller credentials. Never expose this mode or point it at real clusters or AWS. It does not exercise OCM or Backplane. In another shell, check `curl -fsS http://127.0.0.1:8080/health`, then use the [CLI quickstart](README.md#quick-start) against `http://127.0.0.1:8080` with `--token local` and `--cluster local` for a read-only `get`. With no database URL or IAM database settings, the server uses a local SQLite file; don't rely on it surviving an ephemeral environment.

### Integrated OCM and Backplane development

Use `ocm login --use-auth-code --url https://api.stage.openshift.com` and run an authorized local [Backplane API checkout](https://gitlab.cee.redhat.com/service/backplane-api). `ocmconfig` uses your OCM configuration for calls to OCM and Backplane, but still validates incoming JWTs using JWKS. An ordinary developer credential cannot call the deployed Backplane `trustedactions` endpoint. In the local Backplane checkout, use the same OCM identity (local OCM config, with `self_access_review` rather than privileged `access_review`), allow your test role and OCM username in `trustedActionsAllowedRoles` and `trustedActionsAllowedUsernames`, then follow Backplane's `make dev-certs` and `make run-local` instructions. Keep any local token material out of version control.

```bash
ROSA_TA_AUTH=ocmconfig \
ROSA_TA_BACKPLANE_URL=https://localhost:8001 \
go run ./cmd/server --config-file=config/config.yaml --listen-addr=127.0.0.1:8080 --log-level=debug
```

Check health as above, then use a valid OCM token and an approved test cluster with the CLI quickstart. `ROSA_TA_AUTH` overrides are for local development or CI only. See [server configuration](ARCHITECTURE.md#configuration-file) and `go run ./cmd/server --help`.

### Running Against the LocalStack RDS Database (IAM token auth)

The development database is a LocalStack RDS PostgreSQL instance with IAM
database authentication enabled. The server connects with per-connection IAM
tokens — no password exists on this path anywhere.

```bash
# Requires a LocalStack Pro license token in the environment (RDS is a pro
# feature). The token is passed to the container only, never committed.
export LOCALSTACK_AUTH_TOKEN=...

make localstack-db      # Provision LocalStack + RDS, bootstrap, write .env.localstack-db
make run-localstack-db  # Run the server against it (sources .env.localstack-db; needs ROSA_TA_KUBECONFIG)
make localstack-db-down # Tear down LocalStack, its volume, and the env file
```

`make localstack-db` reuses a running LocalStack container but replaces the
RDS instance and its data each run (a fresh master password is generated per
run and LocalStack does not apply password modifications) — treat the dev
database as disposable: schema is rebuilt by bootstrap + migrations, row data
is not. The generated `.env.localstack-db` (gitignored) carries
`ROSA_TA_DB_HOST/PORT/NAME/USER`, `ROSA_TA_DB_SSLMODE=disable`, static
LocalStack AWS credentials, the region, and the local-dev contract
(`ROSA_TA_AUTH=disabled`, `ROSA_TA_AWS_ENDPOINT_URL` pointing at LocalStack,
loopback `ROSA_TA_LISTEN_ADDR`) — no password and no master credentials.
Only `make run-localstack-db` sources it; plain `make run` never does, so
the LocalStack env can never shadow a caller's own environment. The server
refuses to start with auth disabled unless `ROSA_TA_KUBECONFIG` is set
(e.g. from `make itest-up`, or your own kubeconfig).

### Code Generation

The API server code is generated from OpenAPI specifications:

```bash
# After modifying files in openapi/
make generate           # Bundle spec + generate Go code
make validate-spec      # Validate spec without generating
```

The generated file `internal/openapi/api.go` is committed to the repository. After running `make generate`, commit the updated generated code along with your spec changes. Use `npm run preview-docs` for an interactive spec preview. To export static HTML after bundling, run `npx @redocly/cli build-docs api-spec.yaml -o api-spec.html`.

### Linting

```bash
make lint               # Run golangci-lint with project config
make fmt                # Auto-format code
```

Lint configuration is in `.golangci.yml`. All PRs must pass linting.

### Adding a Trusted Action

To author a new Trusted Action (implementation, policy/catalog, tests, review,
and deployment), see
[docs/adding-a-trusted-action.md](docs/adding-a-trusted-action.md). Coding agents
can also use the
[`add-trusted-action`](.agents/skills/add-trusted-action/SKILL.md) skill.

### Testing

See [TESTING.md](TESTING.md) for detailed testing guidance.

```bash
make test               # Run all unit tests
make test-race          # Run with race detection
make test-coverage      # Generate coverage report
make test-integration   # Run integration tests (starts server)
```

## Editor Setup

### VS Code

Recommended extensions:
- `golang.go` — Go language support
- `42Crunch.vscode-openapi` — OpenAPI editor

### GoLand / IntelliJ

- Enable the Go plugin
- Set `goimports` as the formatter with local prefix: `github.com/openshift-online/rosa-trusted-actions`

## Troubleshooting

### `make generate` fails

- Ensure Node.js dependencies are installed: `make deps-npm`
- Ensure the bundled spec is valid: `make validate-spec`

### Lint errors on generated code

- Generated code in `internal/openapi/` is excluded from linting via `.golangci.yml`. If you see lint errors from that directory, ensure the exclusion is in place.

### Pre-commit hooks fail

- Update hooks: `pre-commit autoupdate`
- Run on all files to check: `pre-commit run --all-files`
- For secret detection false positives, add entries to `.gitleaksignore`
