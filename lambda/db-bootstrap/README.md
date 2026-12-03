# db-bootstrap Lambda (Python proof of concept)

Proof-of-concept translation of the Go `db-bootstrap-orchestrator`
(`components/trusted-actions/cmd/db-bootstrap-orchestrator` on the
iam-db-auth branch) into a Python Lambda, mirroring how
`lambda/create-investigation` is built and delivered: UBI9 Minimal base +
`awslambdaric`, Konflux pipeline, ECR release, digest-pinned
`aws_lambda_invocation`.

## What this establishes

The Go implementation exists because the bootstrap code shares packages
with the trusted-actions server (`internal/masterdsn`,
`internal/store`). A standalone Python Lambda needs none of that: the
handler fetches the secret, composes the DSN, and applies two SQL files.
That removes the Go toolchain, the Hummingbird base, `go:embed`, and the
separate component/quay repo — the image builds as a plain Python Lambda
like create-investigation.

## Shape

- `handler.py` — the full Go contract: request validation (identifiers
  only), DynamoDB single-run lock (conditional put, release on confirmed
  outcome, held on uncertain outcome), secret fetch, keyword/value DSN,
  three SQL phases in order, five post-conditions, identifiers-only
  response. Secret and DSN never logged or returned; connection errors
  suppressed of driver text.
- `bootstrap.sql` / `bootstrap2.sql` — moved verbatim from
  `internal/store/migrations/postgres/`; the one content change this POC
  makes (the Go binary embeds them).
- `Containerfile` — create-investigation's two-stage shape; the SQL files
  are `COPY`'d to `/opt/bootstrap` instead of embedded.
- `test_handler.py` — contract tests: payload validation, lock
  semantics (concurrency, release-on-failure, no-item-after-release), DSN
  composition with an RDS-style quoted password, SQL phase order,
  post-condition failure. moto for DynamoDB/Secrets Manager, fakes for
  psycopg.

## Deliberate deltas from the Go version

| Go | Python POC | Why |
|---|---|---|
| `go:embed` of SQL from `internal/store` | SQL files `COPY`'d into the image | no dependency on the Go module tree |
| pgx keyword DSN with manual quoting | psycopg keyword/value DSN | psycopg parses the same form natively |
| logrus SQL logging | none | psycopg raises with statement context; nothing to log |
| Hummingbird base, static binary | UBI9 Minimal + awslambdaric | matches create-investigation; EC-passing base already proven |

## Not in this POC

- Terraform changes (`bootstrap.tf` is unchanged on this branch): the
  image URI would point at this Lambda's ECR repo instead of the Go one.
- Konflux pipelines and konflux-release-data registration.
- The `internal/masterdsn`/`internal/store` Go packages still exist on the
  iam-db-auth branch; if this POC is adopted, they stay for the server
  path and only the Lambda copies move.

## Tests

```bash
cd lambda/db-bootstrap
uv sync --dev
uv run pytest
```
