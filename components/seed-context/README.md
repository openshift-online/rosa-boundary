# Investigation context seeder

The CLI and PagerDuty investigation creators invoke this regional Lambda
asynchronously when a new EFS access point is ready. No session is required.
`--no-seed-context` skips the initial request. Resuming an investigation does
not request another seed.

The worker checks the cluster, investigation and access point IDs against
EFS before writing `~/context/INDEX.md` and `~/context/cluster.json`. The JSON
contains the supplied `cluster_id` and a UTC `captured_at` timestamp, not a
cluster lookup. These are editable workspace files included in audit copies.
An existing `context` directory is left alone. Seeding failures do not block
access to the investigation. After sealing, the reaper waits at least one
worker timeout before measuring the workspace so an admitted write can finish.

`deploy/regional/lambda-seed-context.tf` packages the handler with the shared
Boundary logging module. The worker needs EFS API and mount access, not cluster
credentials. Run `make test-lambda-seed-context` from the repository root.
See [regional rollout](../../docs/staging-deployment.md#context-seeder-updates)
for handler-only changes.
