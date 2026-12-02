# Create-investigation Lambda

Contributor entry point for the Lambda handler and its CLI client. This page is
not an API, IAM, or deployment reference; use the implementation and maintained
contract tests below.

## Code and focused tests

- Handler: [`handler.py`](handler.py) (`lambda_handler`)
- Go SDK client: [`internal/lambda`](../../internal/lambda)
- Handler and request/response contract tests: [`test_handler.py`](test_handler.py)
- Go SDK request/response contract tests: [`client_test.go`](../../internal/lambda/client_test.go)

From the repository root, run the focused suites:

```bash
make test-lambda-create-investigation
go test ./internal/lambda
```

The SDK client invokes the Lambda directly with SigV4 (`lambda:InvokeFunction`)
and sends the OIDC token in the event headers for actions that require it. The
handler also retains an IAM-authenticated Function URL; it is not the CLI's
normal invocation path. The `get_config` action is intentionally a read-only
configuration lookup that does not require an OIDC token; IAM invocation
permission is its access boundary. The response includes the configured shared
SRE role ARN, not per-user role details. See
[`config-discovery.md`](../../docs/architecture/config-discovery.md) and the
handler/client contract tests for the exact fields and behavior.

## Deployment and recovery

Use the [regional deployment guide](../../deploy/regional/README.md#lambda-packaging-and-image-safety)
for packaging and image safety, and [staging deployment](../../docs/staging-deployment.md#container-image-updates)
for Git-managed delivery. For an unavailable deployed image, follow the
[approved deleted-image recovery runbook](../../docs/runbooks/recover-deleted-lambda-image.md).
