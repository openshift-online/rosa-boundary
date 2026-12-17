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

### Try an action from a PR

Run **both the server and `rta` from the PR checkout**. A newly built CLI pointed at a deployed server can only run actions that server already knows. To keep a docs branch separate, for example:

```bash
# From the repository root; substitute the PR number you want to test.
git fetch origin pull/993/head
git worktree add --detach ../ta-pr-test FETCH_HEAD
cd ../ta-pr-test/components/trusted-actions
go test ./internal/actions ./internal/catalog ./internal/handlers
```

Choose what you want to prove:

- **Action behavior only:** use [Running locally](#running-locally). `make itest-up` supplies `integration/.kind-kubeconfig`; use its absolute path for `ROSA_TA_KUBECONFIG`. The kubeconfig, not `--cluster`, determines which cluster receives the request. Use only disposable fixtures. For AWS actions, point `ROSA_TA_AWS_ENDPOINT_URL` at the local emulator and set `AWS_REGION`, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` to its test values (`AWS_SESSION_TOKEN` if required). Every cluster ID then uses the same emulator account. This does not test per-cluster credentials.
- **Real stage authorization and cluster access:** use [integrated OCM and Backplane development](#integrated-ocm-and-backplane-development) below. Leave `ROSA_TA_KUBECONFIG` and `ROSA_TA_AWS_ENDPOINT_URL` unset. For AWS actions this selects short-lived, cluster-specific Backplane credentials, not your shell's static AWS credentials. If a proxy is required, set `ROSA_TA_BACKPLANE_PROXY_URL`; AWS uses it unless `ROSA_TA_AWS_PROXY_URL` is set. AWS writes are denied unless explicitly allowed by `ROSA_TA_AWS_ALLOWED_OPERATIONS`; leave it empty for reads.

Once the integrated server is running, open a second shell in the same PR component directory. For example, for PR #993, first discover the action without changing anything:

```bash
export RTA_SERVER=http://127.0.0.1:8080
go run ./cmd/rta action describe rollout-restart
```

For a live restart, confirm the stage cluster ID, an approved disposable Deployment in an allowed namespace, and the audit reference **before** running this once as a caller authorized for `rollout-restart`:

```bash
go run ./cmd/rta action run rollout-restart --cluster "${CLUSTER_ID:?}" \
  --audit-reference-link "${AUDIT_REF:?}" --param namespace="${NAMESPACE:?}" --param name="${DEPLOYMENT:?}"
```

Success means the pod template was patched, not that the rollout finished. Run the read-only `get` printed in the result against the same server. Match the restart timestamp, then wait for `status.observedGeneration` to match `metadata.generation` and updated, total and available replicas to match the desired count. Repeat the read, not the restart. Stop the local server afterward; if you started the kind/emulator stack, run `make itest-down` from the same checkout before removing the worktree.

### Integrated OCM and Backplane development

Use `ocm login --use-auth-code --url https://api.stage.openshift.com` and run an authorized local [Backplane API checkout](https://gitlab.cee.redhat.com/service/backplane-api). `ocmconfig` uses your OCM configuration for calls to OCM and Backplane, but still validates incoming JWTs using JWKS. An ordinary developer credential cannot call the deployed Backplane `trustedactions` endpoint. In the local Backplane checkout, use the same OCM identity (local OCM config, with `self_access_review` rather than privileged `access_review`), allow your test role and OCM username in `trustedActionsAllowedRoles` and `trustedActionsAllowedUsernames`, then follow Backplane's `make dev-certs` and `make run-local` instructions. Keep any local token material out of version control.

```bash
ROSA_TA_AUTH=ocmconfig \
ROSA_TA_BACKPLANE_URL=https://localhost:8001 \
go run ./cmd/server --config-file=config/config.yaml --listen-addr=127.0.0.1:8080 --log-level=debug
```

Verify `ocm config get url` reports `https://api.stage.openshift.com` and `ocm get /api/clusters_mgmt/v1/clusters/"${CLUSTER_ID:?}"` identifies the intended ready cluster. Use `ROSA_TA_JWK_CERT_URL` for the trusted signing keys of the caller's token issuer if the default does not match. A successful OCM lookup is not proof of Backplane authorization.

You do not need to run Backplane locally if you have access to the deployed stage Trusted Actions endpoint. Set `ROSA_TA_BACKPLANE_URL=https://api.stage.backplane.openshift.com` (the API destination). If your network requires a forward proxy, set `ROSA_TA_BACKPLANE_PROXY_URL` to the approved **proxy** address, not the Backplane API address. `ocm backplane config get url` and `ocm backplane config get proxy-url` show the corresponding CLI settings; the TA server has its own configuration. Verify connectivity and authorization with `rta action run get` on the intended workload before requesting a restart: `/health` alone does not contact Backplane.

If your environment uses `HTTPS_PROXY`, export it in the shell that starts the **server**; setting it only for `rta` does not route the worker's Backplane request. With `ROSA_TA_BACKPLANE_PROXY_URL` unset, the default HTTP transport uses the environment proxy. A worker error `backplane returned status 403` is different from a connection timeout: check the caller's permission to use the stage Trusted Actions endpoint before attempting a write.

For approved stage **service clients**, use `ROSA_TA_AUTH=enabled` with the roles config, stage `ROSA_TA_OCM_BASE_URL` and approved HTTPS `ROSA_TA_BACKPLANE_URL`. Supply `ROSA_TA_OCM_CLIENT_ID` / `ROSA_TA_OCM_CLIENT_SECRET` and `ROSA_TA_BACKPLANE_CLIENT_ID` / `ROSA_TA_BACKPLANE_CLIENT_SECRET` through your secret manager, not the repo. These authenticate the server's outbound requests; the CLI still needs the caller's valid token. See [`.env.example`](.env.example) for variable names, not stage credentials.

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
