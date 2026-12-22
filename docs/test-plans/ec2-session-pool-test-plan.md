# Test Plan — ECS-on-EC2 Session Pool Split (ROSAENG-77370)

Branch: `rosaeng-77370-ec2-pool` (commits `d1e8042`, `e65bb37` on top of `main`)

## 1. Revision and changed boundaries

Diff vs `main` (35 files, +5192/-17). Affected behaviors and security boundaries:

| Boundary | Files |
|---|---|
| **Account IAM identities** (EC2 pool roles, instance profile, gated by `enable_ec2_session_pool_roles`) | `deploy/account/modules/shared-iam/ec2-session-pool.tf`, `outputs.tf`, `variables.tf`, `deploy/account/{main,outputs,variables}.tf` |
| **Regional pool infra** (ECS-on-EC2 cluster, ASG/capacity, launch template, AMI refresh, bootstrap, regional IAM grants) | `deploy/regional/{ecs-ec2,ec2-capacity,ec2-ami-refresh,iam,account-iam,outputs,main}.tf`, `ec2-bootstrap.sh.tftpl`, `terraform.tfvars.example`, `variables.tf` |
| **Fleet controller Lambda** (AMI validation, promotion gating, canary, retirement, lifecycle backstop, scaling) | `lambda/ec2-fleet/handler.py`, `test_handler.py` |
| **create-investigation fail-closed EC2 refusal** | `lambda/create-investigation/handler.py`, `test_handler.py`, `deploy/regional/lambda-create-investigation.tf` |
| **Terraform contract tests** | `deploy/regional/tests/ec2-session-pool.tftest.hcl`, `deploy/account/tests/{baseline,content-publishing}.tftest.hcl` |
| **Build/CI wiring** | `Makefile` (`test-lambda-ec2-fleet`), `scripts/test_all.py`, `docs/testing.md` |
| **Docs** | `docs/runbooks/ec2-session-pool.md`, `docs/README.md`, `docs/architecture/*`, `docs/configuration/operations-metrics.md`, `docs/runbooks/troubleshooting.md`, `docs/staging-deployment.md`, `deploy/regional/README.md` |

Key design fact driving the plan: **the pool is off by default and sessions never run on EC2** — `create-investigation` refuses the EC2 backend fail-closed. So the plan validates provisioning, decision logic, the fail-closed refusal, and IAM negative assertions; it cannot validate real EC2 session execution (none exists) and must not claim mocks/plans prove AWS behavior.

## 2. Local checks (safe, no AWS, no deploy)

Run from repo root unless noted. These are mocked/offline checks.

### 2.1 Fleet controller unit tests (primary regression) — ✅ RUN, PASS
```
make test-lambda-ec2-fleet
# or: cd lambda/ec2-fleet && uv run --with boto3 python -m unittest test_handler -v
```
71 tests passed (0.067s). Covers the controller's decision logic:
- **AMI validation** (`TestAmiValidation`): rejects unavailable / wrong-arch / non-amazon / ambiguous / non-AMI SSM values — the x86_64-only invariant.
- **Promotion gating** (`TestPromotionGating`, `TestCandidateRetries`, `TestCandidateVersionReuse`): promote only on canary pass; unchanged AMI is a no-op; invalid candidate never reaches canary; unreadable state blocks; retries bounded; version reuse not duplication.
- **Canary** (`TestCanaryTerminalResult`, `TestCanaryPlacement`, `TestImageDigestResolution`): terminal result always reported, low-cardinality EMF dims, cleanup failure downgrades a pass, read-only s3files mount, digest pinning fails closed on missing/non-sha256/network error.
- **Retirement / lifecycle backstop** (`TestRetirement`, `TestRetirementUsesFreshState`, `TestTerminatingHeartbeat`, `TestDrainSelection`): busy/pending host drained but never stopped; unreadable state treated as busy and heartbeated; drain never stops a task; outdated hosts selected within rollout batch.
- **Ready slots / scale-out** (`TestReadySlots`, `TestReadySlotScaleOut`): counts only idle-connected-active hosts; scale-out capped by group max; pending not double-counted.
- **Dispatch / host launch** (`TestDispatch`, `TestHostLaunch`): unknown action rejected; candidate canary refused from a schedule; missing subnets fail closed; launches from exact template version.

Proves: controller decisions given AWS answers. Does **not** prove ASG scaling, AMI rotation, or S3 Files mounts on real infra.

### 2.2 create-investigation fail-closed refusal — select tests
```
make test-lambda-create-investigation
```
Focus on `require_supported_session_backend` behavior and related new cases in `test_handler.py`. Confirm the EC2 backend is refused with a retryable 503 **before** any access point / task definition / launch. Proves the refusal contract; does not prove deployed behavior.

### 2.3 All Lambda unit tests (cross-handler) — when touching shared handler code
```
make test-lambda      # includes typecheck-lambda + ec2-fleet + create-investigation + others
```

### 2.4 Terraform validate + contract tests (mocked AWS)
Account root (has `make test` → `terraform test`):
```
cd deploy/account && terraform init -backend=false && terraform validate && terraform test
```
Confirms the `shared_roles` contract shape change (10 → 15) and that EC2 pool roles/instance profile are `null` when disabled — `deploy/account/tests/{baseline,content-publishing}.tftest.hcl`.

Regional root (no `test` Make target; run directly):
```
cd deploy/regional && terraform init -backend=false && terraform validate && terraform test
```
`deploy/regional/tests/ec2-session-pool.tftest.hcl` runs:
- `pool_is_off_by_default`, `fargate_path_is_untouched_by_default` (plan)
- `ec2_backend_requires_the_pool`, `unknown_backend_is_rejected` (plan — fail-closed refusal)
- `enabled_pool_is_private_and_hardened` (apply — IMDSv2, no public IP, encrypted disk)
- `enabled_pool_scales_out_on_both_signals_and_never_scales_in` (plan)
- `enabled_pool_task_definition_matches_the_published_image` (plan — x86_64 runtime platform)
- `enabled_pool_grants_no_host_admission_permissions` (apply — **negative IAM assertions**)

> Note: `make test-all` runs these same TF tests in an isolated snapshot and will **refuse** any test file that is not unambiguously AWS-mocked. Prefer the isolated path if protecting the working tree matters.

Proves: configuration and policy contracts. A plan/apply against the mock provider is not real AWS behavior.

### 2.5 Shell / bootstrap lint — `ec2-bootstrap.sh.tftpl`
It's a Terraform template, not a plain script, so the root `make lint-shell` list does not cover it. If modified, render and ShellCheck the rendered output, or manually review the `dnf install amazon-cloudwatch-agent` + ECS hardening steps the canary depends on. Document as a manual review if not mechanically linted.

### 2.6 Broad gate before PR (clean checkout recommended)
```
pre-commit run --all-files      # required by development standards
make test-all                   # Go coverage, all Lambda, build-helper, shell, lint, isolated TF, both-arch image, LocalStack (skips reported INCOMPLETE)
```
Run broad mutating hooks only in a clean checkout to protect unrelated work. `make fmt` writes files — review its diff.

### 2.7 LocalStack (optional, if available)
```
make test-localstack-fast   # expects LocalStack already running
```
Inspect skips: LocalStack may not support the ECS EC2 launch type. **A skip is not a pass.**

## 3. Not run / blocked (live verification required)

Hand off to **boundary-live-verification** (ephemeral personal dev only, never staging/prod). The runbook `docs/runbooks/ec2-session-pool.md#verification-status` lists what no repo check establishes:

- Whether native **S3 Files volumes work at all on the EC2 launch type** (the canary exists to answer this).
- The **real ECS-registered CPU/memory of `m7i.large`**, which the whole-instance task-sizing defaults (`ec2_session_task_cpu=2048`, `ec2_session_task_memory_mib=7168`) depend on for co-tenancy prevention.
- **ASG scaling, AMI rotation, and drain under load.**
- Whether a **lifecycle hook can protect a busy host** given `ABANDON` does not veto termination.
- **account-before-regional apply ordering** (regional IAM lookups by name fail `NoSuchEntity` otherwise).

Proposed live assertions (require explicit authorization, scoped deploy + cleanup):
1. Apply account root (`enable_ec2_session_pool_roles=true`) then regional (`enable_ec2_session_pool=true`); confirm 4 distinct roles + instance profile, name ordering.
2. Host comes up private, IMDSv2-only, no public IP, encrypted root volume, registers to the pool cluster.
3. Baseline canary produces a terminal EMF result (`CanaryCompleted`/`CanaryFailure`) in `ROSABoundary` dimensioned only by Environment/Region/RunType; verify read-only mount + fixture byte-compare.
4. AMI discovery → numbered launch-template version → candidate canary → promotion only on pass; failed candidate raises `-promotion-blocked` and leaves last-known-good active.
5. Retirement: drain stops new placement only; a host carrying a running/pending task is never stopped/terminated; idle host unprotected then terminated.
6. Confirm EC2 session creation is still **refused** end-to-end (503) with the pool enabled.
7. IAM negatives live: `-ec2-node` has no EFS/s3files/PassRole; `-ec2-fleet-lambda` cannot RunTask/StopTask outside the canary cluster; `-ec2-canary-task` cannot read content FS / `s3:GetObject`.

Must **not** run under change-verification: `apply`/`destroy` to real AWS, regional `lambda` target, image publication, ECS task creation, HCP mutations.

## 4. Evidence and remaining risk

| Behavior | Evidence | Confidence |
|---|---|---|
| Controller decision logic (AMI gate, promotion, canary, retirement, scaling, fail-closed launches) | §2.1 — 71 unit tests PASS | High (mocked) |
| EC2 session backend refused fail-closed | §2.2 unit + §2.4 regional TF plan tests | High (mocked) |
| Account IAM contract + null-when-disabled | §2.4 account `terraform test` | High (mocked) |
| Regional pool hardening, x86_64 task def, scale config, IAM negatives | §2.4 regional `terraform test` | Medium — mock-apply, not real AWS |
| S3 Files on EC2, m7i.large capacity, scaling/rotation/drain under load, lifecycle hook, apply ordering | None in repo | **Unverified — live only** |

Do not label this change end-to-end verified on the strength of mocks, plans, or LocalStack alone. The pool is off by default and EC2 sessions remain intentionally refused; alarms carry no `alarm_actions` (SNS routing is a pre-enablement follow-up).
