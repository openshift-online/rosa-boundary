# Test Plan — ECS-on-EC2 Session Pool

## What the repo proves (local, mocked)

- **Fleet controller decisions** — `make test-lambda-ec2-fleet`: AMI validation (x86_64-only invariant), promotion gating, candidate retries/version reuse, canary terminal-result reporting and digest pinning, retirement/lifecycle backstop (busy host never stopped), ready-slot accounting, fail-closed launches.
- **create-investigation backend gating** — `make test-lambda-create-investigation`: fail-closed refusal (retryable 503) when EC2 is selected without the pool and admission table; claim-before-launch; per-investigation task-def rebuild including the `cache` credential overlay ordering.
- **Terraform contracts** — `terraform test` in `deploy/regional` and `deploy/account`: pool-off defaults, refusal wiring, hardened ASG/launch template (IMDSv2, no public IP, encrypted disk), x86_64 task def, negative IAM assertions (node role has no EFS/s3files/PassRole), account-role null-when-disabled.
- **Shell** — `bats tests/shell/entrypoint.bats`, `make lint-shell`.

Note: `terraform test` auto-loads local gitignored `terraform.tfvars`; park them aside or some contract tests falsely fail.

## What only live verification establishes

- Real ECS-registered CPU/memory of `m7i.large` (the whole-instance task-sizing values depend on it for co-tenancy prevention).
- ASG scaling, AMI rotation, and drain under load.
- Whether a lifecycle hook can protect a busy host, given `ABANDON` does not veto termination.
- Account-before-regional apply ordering (regional IAM lookups by name fail `NoSuchEntity` otherwise).

Proposed live assertions (scoped personal-dev, never staging/prod): account-then-regional apply with pool roles; host boots private/IMDSv2/encrypted and registers; baseline + candidate canary terminal results; promotion only on pass; drain never stops a session-carrying host; EC2 session lifecycle end-to-end with host retirement and no reuse; IAM negatives live.

Do not label the change end-to-end verified on mocks, plans, or LocalStack alone. Alarms carry no `alarm_actions` yet (SNS routing is a follow-up).
