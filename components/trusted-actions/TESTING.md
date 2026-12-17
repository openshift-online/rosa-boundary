# Testing Guide

This document describes the testing strategy, conventions, and tools for the ROSA Trusted Actions Server.

To exercise an unmerged action through `rta`, see [Try an action from a PR](DEVELOPMENT.md#try-an-action-from-a-pr) for the disposable kubeconfig/emulator path and the authenticated OCM stage/Backplane path.

## Running Tests

```bash
make test               # Run all unit tests
make test-race          # Run with Go race detector enabled
make test-coverage      # Generate HTML coverage report
make test-integration   # Start server and run API tests
make test-api           # Run API tests against a running server
```

## Test Organization

Tests live alongside the code they test, following Go conventions:

```
internal/
  handlers/
    api.go              # Implementation
    api_test.go          # Unit tests for handlers
  middleware/
    logging.go
    middleware.go
  config/
    config.go
```

## Writing Tests

### Unit Tests

Use the standard `testing` package with `httptest` for HTTP handler tests:

```go
func TestAPIHandler_YourEndpoint(t *testing.T) {
    logger := logrus.New()
    handler := NewAPIHandler(logger)

    req := httptest.NewRequest("GET", "/api/v0/trusted-actions/your-endpoint", nil)
    w := httptest.NewRecorder()

    handler.YourEndpoint(w, req)

    if w.Code != http.StatusOK {
        t.Errorf("Expected status 200, got %d", w.Code)
    }
}
```

### Test Conventions

- **No test frameworks**: Use stdlib `testing` and `httptest`. No testify, gomega, etc.
- **Table-driven tests**: Use subtests (`t.Run`) for testing multiple cases.
- **Test naming**: `Test<Type>_<Method>` or `Test<Type>_<Method>_<Scenario>` (e.g., `TestAPIHandler_CreateExecution_InvalidJSON`).
- **Test isolation**: Each test creates its own handler instance and logger. No shared mutable state.
- **Assertions**: Use `t.Errorf` for non-fatal checks, `t.Fatalf` for preconditions that prevent further testing.

### Table-Driven Test Example

```go
func TestAPIHandler_Describe(t *testing.T) {
    logger := logrus.New()
    handler := NewAPIHandler(logger)

    tests := []struct {
        name       string
        action     string
        wantStatus int
    }{
        {"valid action", "cluster-info", http.StatusOK},
        {"unknown action", "nonexistent", http.StatusNotFound},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            req := httptest.NewRequest("GET", "/api/v0/trusted-actions/"+tt.action, nil)
            w := httptest.NewRecorder()

            handler.Describe(w, req, tt.action)

            if w.Code != tt.wantStatus {
                t.Errorf("Expected status %d, got %d", tt.wantStatus, w.Code)
            }
        })
    }
}
```

## Coverage

### Requirements

- **Patch coverage**: >= 80% on all PRs (enforced by Codecov).
- **Focus on handler logic**: `internal/handlers/` and `internal/config/` are the primary targets for coverage.

### Generating Reports

```bash
# Generate coverage profile and HTML report
make test-coverage

# View the report
open coverage.html      # macOS
xdg-open coverage.html  # Linux
```

### Excluded from Coverage

The following are excluded from coverage metrics (see `codecov.yml`):

- `vendor/` — Third-party dependencies
- `node_modules/` — Node.js dependencies
- `internal/openapi/` — Generated code
- `**/*_test.go` — Test files themselves
- `tools.go` — Tool dependency declarations
- `docs/` — Documentation assets

## Integration Tests

Integration tests start the server and exercise the API end-to-end:

```bash
# Runs server, executes scripts/test-api.sh, then stops server
make test-integration
```

The integration test script (`scripts/test-api.sh`) sends HTTP requests to the running server and validates responses.

### Manual rollout restart on kind (Podman)

Use this smoke test to run the branch's API and CLI against a real Kubernetes Deployment without OCM, Backplane, or AWS. On macOS with Podman, kind, and kubectl installed, set up a disposable cluster once:

```bash
podman machine init --rootful kind
podman machine start kind
KIND_EXPERIMENTAL_PROVIDER=podman kind create cluster
kubectl cluster-info --context kind-kind
```

If `kind-kind` already exists, skip creation and run only the `cluster-info` check. From `components/trusted-actions/`, run the following in Bash. The mock-auth server must stay on loopback: its kubeconfig selects the actual target, **not** the CLI's `--cluster local` label.

```bash
(
  set -eu
  umask 077
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  go build -o "$tmp/" ./cmd/server ./cmd/rta
  cd "$tmp"
  kubectl config view --context kind-kind --minify --flatten --raw > kubeconfig
  k() { kubectl --kubeconfig "$PWD/kubeconfig" --context kind-kind "$@"; }
  ns=ta-restart-smoke-$(date +%s)
  k create namespace "$ns"
  trap 'k delete namespace "$ns"; rm -rf "$tmp"' EXIT
  env -i PATH="$PATH" HOME="$PWD" ROSA_TA_AUTH=disabled \
    ROSA_TA_KUBECONFIG="$PWD/kubeconfig" ROSA_TA_AWS_ENDPOINT_URL=http://127.0.0.1:1 \
    ./server --listen-addr=127.0.0.1:38671 >server.log 2>&1 &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || :; k delete namespace "$ns"; rm -rf "$tmp"' EXIT
  rta() { ./rta --server http://127.0.0.1:38671 --token local action run "$@"; }

  k -n "$ns" create deployment probe --image=registry.k8s.io/pause:3.10
  k -n "$ns" rollout status deployment/probe --timeout=90s
  k -n "$ns" get pods
  curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:38671/health
  kill -0 "$pid" || { tail server.log; exit 1; }
  rta rollout-restart --cluster local -l kind-smoke --param namespace="$ns" --param name=probe
  k -n "$ns" rollout status deployment/probe --timeout=90s
  k -n "$ns" get pods
  rta get --cluster local -l kind-smoke --param group=apps --param version=v1 \
    --param resource=deployments --param namespace="$ns" --param name=probe
)
```

Check that the restart succeeded, the pod name changed, and the replacement is Ready. In the final `get`, the template's `kubectl.kubernetes.io/restartedAt` must match the action result, the observed generation must match the Deployment generation, and updated and available replicas must both be 1. The test removes its namespace and local server files but leaves the cluster and Podman machine running for reuse.

## CI Integration

Tests run automatically on every PR via CI pipelines:

1. **Lint** — `golangci-lint` with project configuration
2. **Test** — `go test -race -coverprofile=coverage.out -covermode=atomic ./...`
3. **Coverage upload** — Results sent to Codecov for patch coverage enforcement
4. **Build** — Ensures the binary compiles after lint and test pass
