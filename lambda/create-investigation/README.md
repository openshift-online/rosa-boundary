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

## Related documentation

- [System overview](../../docs/architecture/overview.md) and [session lifecycle](../../docs/architecture/session-lifecycle.md): identity, workspace/task behavior, Lambda configuration, and runtime contracts.
- [Account trust and UUID allowlist changes](../../deploy/account/README.md#oidc-trust-and-uuid-allowlist-changes): shared SRE/invoker trust and session tags.
- [Operations metrics](../../docs/configuration/operations-metrics.md): native Lambda signals and the `TaskCreationRequests` metric. For log access and troubleshooting, see the [audit-log access runbook](../../docs/runbooks/audit-log-access.md) and [troubleshooting guide](../../docs/runbooks/troubleshooting.md).
- [Testing guide](../../docs/testing.md): LocalStack boundaries and the distinction between local tests and approved live verification.

## Packaging

Regional Terraform owns the deployment ZIP: only `handler.py`, `close_requests.py`, and
`investigation_store.py`, at the archive root. The versioned Powertools layer supplies
JWT verification; the managed Python runtime supplies boto3, botocore and
urllib3. Recheck imports, runtime versions and HTTPS key retrieval after runtime
updates. Do not vendor packages into this directory. Image builds use the
Containerfile and locked dependencies, including the image runtime client;
unit and LocalStack workflow tests do not validate the deployed ZIP or layer.
To inspect and byte-compare the real archive locally (requires Terraform and
provider downloads or cache), run from the repository root:

```sh
uv run --group localstack pytest -q tests/terraform/test_create_investigation_archive.py
```

## Deployment and recovery

Use the [regional deployment guide](../../deploy/regional/README.md#lambda-packaging-and-image-safety)
for packaging and image safety, and [staging deployment](../../docs/staging-deployment.md#container-image-updates)
for Git-managed delivery. For an unavailable deployed image, follow the
[approved deleted-image recovery runbook](../../docs/runbooks/recover-deleted-lambda-image.md).
