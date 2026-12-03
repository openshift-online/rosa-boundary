# db-bootstrap Lambda (Python POC, zip deployment package)

Proof-of-concept translation of the Go `db-bootstrap-orchestrator`
(`components/trusted-actions/cmd/db-bootstrap-orchestrator` on the
iam-db-auth branch) into a standalone Python Lambda delivered as a **zip
deployment package** on the managed `python3.11` runtime — no container
image, no Containerfile, no Konflux build, no ECR, no digest pin.

## Why zip changes the delivery story

The Go implementation exists as a container image because the bootstrap
code shares packages with the trusted-actions server
(`internal/masterdsn`, `internal/store`). A standalone Python handler
needs none of that — fetch secret, compose DSN, apply two SQL files —
which removes the entire image leg:

| Container path (Go / 748) | Zip path (this POC) |
|---|---|
| Containerfile, Hummingbird base, EC label inheritance | none |
| Konflux pipeline, quay component repo, SA | none |
| Release admission → ECR push, cross-region replication | none |
| `image_uri` digest pin, `REPLACE_WITH_ECR_DIGEST` | `filename` + `source_code_hash` |
| Image in ECR per region | zip uploaded by the apply itself |

The artifact's provenance becomes the git commit + the lockfile hashes
(`uv.lock`) that produced the zip. `aws_lambda_function` with a local
artifact deploys it directly from this repository.

## Shape

- `handler.py` — the full Go contract: request validation (identifiers
  only), DynamoDB single-run lock (conditional put, release on confirmed
  outcome, held on uncertain outcome), secret fetch, keyword/value DSN,
  three SQL phases in order, five post-conditions, identifiers-only
  response. Secret and DSN never logged or returned; connection errors
  suppressed of driver text.
- `bootstrap.sql` / `bootstrap2.sql` — moved verbatim from
  `internal/store/migrations/postgres/`.
- `rds-global-bundle.pem` — the RDS CA bundle vendored into the package:
  the container image baked it at `/etc/ssl/certs/`, the zip carries it
  next to the handler and `sslrootcert` defaults to it. The invocation
  input may still override the path.
- `Makefile` — `package` builds the zip: runtime deps compiled for
  Lambda's `x86_64-unknown-linux-gnu` / Python 3.11, handler + SQL + CA
  bundle, zipped. `check` verifies the structure and that the psycopg
  binary wheel is ELF x86-64.
- `test_handler.py` — contract tests: payload validation, lock semantics,
  DSN composition (quoted RDS password, vendored-bundle default), SQL
  phase order, post-condition failure. moto for AWS, fakes for psycopg.

## Terraform delta (not wired in this POC)

`bootstrap.tf`'s `aws_lambda_function` becomes:

```hcl
filename         = "db-bootstrap-lambda.zip"
source_code_hash = filebase64sha256("db-bootstrap-lambda.zip")
runtime          = "python3.11"
handler          = "handler.lambda_handler"
architectures    = ["x86_64"]
# package_type, image_uri: gone
```

Everything else — role, VPC config, timeout, lock table, the
`aws_lambda_invocation` contract — is unchanged. The
`db_bootstrap_lambda_image` HCP variable becomes the zip hash, replaced
by `source_code_hash` automatically on every change.

## Tests and build

```bash
cd lambda/db-bootstrap
make test      # 11 contract tests
make check     # builds the zip and verifies it
```

## What this POC does not decide

Whether the bootstrap code belongs in the Go module at all. If adopted,
`internal/masterdsn` and the SQL files stay for the server path; the
Lambda's copies move here. The `db_bootstrap_lambda_image` ECR chain
(PR 748, 767, MR 25968) would be retired in favor of the zip.
