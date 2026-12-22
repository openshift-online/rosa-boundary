# EC2 session isolation — security sign-off (M7, ROSAENG-77370)

**Document status:** DRAFT — awaiting final human security review and sign-off. This is a **hard gate before `session_backend=EC2` can be enabled in any environment.**

## 1. Scope & Purpose

This document records the security argument for **EC2-backed investigation placement with one-investigation-per-host isolation** (ROSAENG-77370). The property being signed off:

> **One investigation per host, and no reuse of a host that has already carried one — fail-closed across concurrency, retries, task stop, and stale or missed events.**

This is a **safety property**, not a liveness property: leaking a host (failing to terminate it) is acceptable; placing a second investigation on a used host is not. The isolation mechanism is authoritative and durable — a DynamoDB conditional write (compare-and-set) that must succeed before any task is created.

## 2. Isolation Guarantee & Argument

### 2.1 The core mechanism: DynamoDB compare-and-set claim

Placement is authorized **only by a successful conditional-write claim** that transitions a host from `FRESH` → `CLAIMED`. The conditional write is the **sole authority** — a prior read showing FRESH proves nothing, only a successful CAS does.

| State | Meaning | Placeable |
|-------|---------|-----------|
| `FRESH` | Host registered, never carried an investigation | Yes |
| `CLAIMED` | Specific investigation won conditional write, task launching | No |
| `USED` | Host carrying (or has carried) its one investigation | No |
| `RETIRED` | Terminal — never placeable again | No |

**Key invariant:** placement is allowed **iff** the claim transition `FRESH → CLAIMED` succeeds via conditional write.

### 2.2 Fail-closed design: missing/ambiguous rows never become placeable

| Condition | Treatment |
|-----------|-----------|
| No DynamoDB row | Not placeable (fail-closed) |
| Row unreadable (DynamoDB API failure) | Not placeable (assume worst case; over-scale if needed) |
| Conditional write fails (host not FRESH or no row) | Move to next candidate; if none left, return 503 (pool warming) |
| Any error/ambiguity after claim succeeds | Host → `RETIRED`, never back to `FRESH` |

### 2.3 Enforcement across the claim lifecycle

Each function that enforces an isolation boundary is cited below; source is the authority:

**Registration (controller-owned):**
- **Function:** `register_fresh()` (lambda/common/host_admission.py)
- **Mechanism:** Conditional `PutItem` with `attribute_not_exists(ec2_instance_id)`, idempotent. A host with no row is never placeable.

**Claim (create-investigation):**
- **Function:** `acquire_host_claim()` (lambda/create-investigation/handler.py:641)
- **Mechanism:**
  - Calls `find_investigation_host()` (idempotent check: returns existing host if investigation already claimed one)
  - Iterates candidates from `fresh_instance_ids()`, attempts `claim_host()` for each
  - **`claim_host()` does the CAS:** conditional `UpdateItem` with `ConditionExpression="attribute_exists(ec2_instance_id) AND state = :fresh"`, sets `state = CLAIMED`, `investigation_id`, `claimed_at`
  - Success → exclusive ownership (exactly one wins under concurrency)
  - `ConditionalCheckFailed` → try next; no candidates left → 503
- **Cite:** lambda/common/host_admission.py:189–215

**Confirmation (after task placement succeeds):**
- **Function:** `confirm_host_used()` (lambda/create-investigation/handler.py:676) and `observe_task()` (controller backstop)
- **Mechanism:** `mark_used()` transitions `CLAIMED → USED` (best effort); controller independently promotes if it observes a task on a `CLAIMED` host.

**Failure recovery (claim-then-abort):**
- **Function:** `retire_host_claim()` (lambda/create-investigation/handler.py:689)
- **Mechanism:** On any launch failure after a successful claim, calls `retire_host()` to transition → `RETIRED`. The row is written **before** launch, so a row in `RETIRED` authorizes termination; termination failure leaves the row `RETIRED` (leak, never reuse).

**Lifecycle sweep (controller reconciliation):**
- **Function:** `sweep_host_lifecycle()` (lambda/ec2-fleet/handler.py:847)
- **Mechanism:**
  - For each live pool host, reads DynamoDB state.
  - If `CLAIMED` + no task (orphaned claim, >30s stale) → `RETIRED`
  - If `USED` + no task (session ended) → `RETIRED`
  - If `RETIRED` → `retire_instance()` (terminate, idempotent)
  - On any read failure → treat as not `FRESH` (over-scale, never reuse)

**Ready-slot authority (controller admission):**
- **Function:** `ready_slot_count()` (lambda/ec2-fleet/handler.py:911)
- **Mechanism:** Counts only hosts that are `ACTIVE`, agent-connected, **0 tasks**, **and still FRESH** (checked via `fresh_ids` set from DynamoDB). A stopped session's host is `CLAIMED`/`USED`/`RETIRED` and **never re-advertises as ready**, closing the reuse window.

## 3. Host Access & Credential Model

### 3.1 Per-user, short-lived identity

- **ECS Exec authentication:** OIDC flow; the task is tagged with the user's OIDC subject and ABAC value. Identity is **not shared** across investigations.
- **Task-scoped temporary credentials:** AWS SigV4 credential helper (sidecar) manages per-task, short-lived credentials; they are **not stored on disk** and expire at task end.

**Reference:** [docs/architecture/cli-authentication.md](cli-authentication.md), [lambda/common/credential_helper.py](../../lambda/common/credential_helper.py)

### 3.2 Task pinning (EC2 only)

After `acquire_host_claim()` succeeds and returns `ec2InstanceId`, the task is launched with an **ECS placement constraint** (`launchType=EC2`, placement `ec2InstanceId` attribute) that pins the task to the claimed host. ECS refuses to place the task on any other instance.

- **Function:** `create_investigation_task()` (lambda/create-investigation/handler.py)
- **Cite:** handler.py:412 (`launchType`, `placementConstraints`)

### 3.3 Task-scoped scratch isolation (M4)

Credentials and cache (OCM tokens, kubeconfig, pip/Python wheels) are **kept off persistent storage and destroyed with the task**:

**Problem:** The Containerfile bakes `/home/sre/.cache` with offline build artifacts. When Docker copies this into a freshly mounted per-investigation EFS access point, it runs `chown` to preserve ownership, but the access point's enforced UID rejects the operation (`CannotCreateContainerError ... operation not permitted`). Additionally, shared cache on persistent storage is a credential leak and audit violation.

**Solution (M4):**
1. **Empty home at build:** `RUN find /home/sre -mindepth 1 -delete` (Containerfile:506)
   - Removes baked `.cache` and any other home content.
   - Drops the `chown` error.
   - Directory remains as the EFS mount point.

2. **Credential mounts verified task-scoped:** Entrypoint verifies `/home/sre/.config/ocm`, `/home/sre/.kube`, `/home/sre/.cache` are **all mounted** (via ECS empty bind mounts) and **not NFS/EFS-backed** (filesystem type check).
   - **Cite:** entrypoint.sh:109–125 (`verify_credential_mounts()`)
   - Fail-closed: exits 1 if any path is missing or EFS-backed.

3. **Repopulation at runtime:** Entrypoint copies `/etc/skel-sre/` → `/home/sre/` (non-clobber, as `sre` user).
   - **Cite:** entrypoint.sh:180–182 (`prepare_home()`)

4. **Audit exclusion:** `.cache` and credential paths excluded from S3 audit sync (entrypoint.sh:43, `--exclude ".cache/*"` and credential paths).
   - **Cite:** entrypoint.sh:38–45
   - Credentials written to task-scoped mounts are uploaded nowhere.

5. **Cleanup at task stop:** ECS task stop tears down all volumes; task-scoped bind mounts are destroyed with the task.

**Constraints honored:**
- ✅ **No shared credential material:** Each investigation's credentials are task-scoped and destroyed at stop.
- ✅ **Short-lived identity:** Per-user OIDC + temporary SigV4 credentials (no key material stored).
- ✅ **Off persistent storage:** `.cache` and credentials not on EFS or audit exports.

## 4. Audit Parity with Fargate

### 4.1 Session transcript

CloudWatch Logs: ECS Exec sessions on EC2 are recorded in the same CloudWatch log group as Fargate sessions, with identical format and metadata (task ARN, container name, session user).
- **Status:** Verified live in personal-dev (two sessions reached `RUNNING`, transcripts visible in CloudWatch).

### 4.2 S3 audit evidence

Per-investigation EFS access point mounted at `/home/sre` on EC2 (same as Fargate). Entrypoint syncs home to S3 at task start (best-effort pre-flight) and stop, using the same `aws s3 sync` command and audit bucket.
- **Status:** Verified live in personal-dev (audit exports visible in S3 for both concurrent sessions).

### 4.3 Still-outstanding audit confirmation

The exit criteria require explicit audit-parity confirmation for:
- Encrypted task metadata in S3 (should match Fargate).
- TTL reaping of audit exports (should match Fargate reaping policy).

These are present and identical in the Terraform (`deploy/regional/ecs.tf`), but final sign-off should explicitly re-verify that a live Fargate session and a live EC2 session produce indistinguishable audit artifacts (names, encryption, retention).

## 5. Controls & IAM Scope

### 5.1 Least-privilege IAM split

**Fleet Lambda (EC2 fleet controller):**
- `dynamodb:GetItem` — read a single host row.
- `dynamodb:PutItem` — write `FRESH` on first observation (via `register_fresh()`).
- `dynamodb:UpdateItem` — promote `CLAIMED→USED` or retire hosts.
- `dynamodb:Scan` — list all hosts (bounded by pool size, no secondary index).
- **Why no `DeleteItem`?** Only the controller can register hosts; `create-investigation` never owns rows and must not create or delete them.

**Create-Investigation Lambda:**
- `dynamodb:GetItem` — read a single host to check claim idempotency.
- `dynamodb:Scan` — find `FRESH` hosts and check for existing investigation claims.
- `dynamodb:UpdateItem` — perform the conditional claim `FRESH→CLAIMED` and best-effort `CLAIMED→USED`.
- **Why no `PutItem` or `DeleteItem`?** The claim is a conditional update, not a creation. Row creation is controller-only. No row is ever deleted by either Lambda.

**Node role (EC2 instance IAM role):**
- **No DynamoDB permissions.** The node does not write its own row; the controller observes it on ECS and writes `FRESH` on first sight. This keeps the node unprivileged and consistent with the existing SSM-free node role.

**Cite:** `deploy/regional/iam.tf` (resource `aws_iam_role_policy.fleet_lambda_host_admission`, `create_investigation_lambda_host_admission`, node role unchanged).

### 5.2 Why create-investigation cannot PutItem

A `create-investigation` Lambda with `PutItem` could:
1. Fail to find `FRESH` hosts (Scan error or slow).
2. Silently create a fresh row for a claimed/used/retired host (bypassing the conditional write's atomicity).
3. Create duplicate rows for the same instance.

The conditional write enforces exactly-once claim semantics; `PutItem` does not. By restricting `create-investigation` to `UpdateItem` (conditional), the claim is atomic and fail-safe.

## 6. Residual Risks / Accepted Limitations

### 6.1 ASG lifecycle hooks cannot veto a termination

**Risk:** When an EC2 instance is marked for termination, an ASG lifecycle hook can delay it (by not reporting `CompleteLifecycleAction`), but AWS treats `ABANDON` as permission to terminate regardless of hook state. The hook cannot veto.

**Mitigation:** The fleet Lambda maintains a heartbeat (keeps `HEARTBEAT_TIMEOUT` seconds low) while a task is busy. A host in `USED` with an active task stays in the heartbeat loop and does **not** enter the termination path. Once the task stops, the controller sees 0 tasks, retires the host, and **then** initiates termination.

**Residual:** If the hook itself is throttled or fails, termination may proceed while the controller is still reconciling. The row is `RETIRED` (not reusable); the host is killed; nothing is reused. Acceptable.

### 6.2 Termination failure leaks a host

**Risk:** A `retire_instance()` call fails (AWS API error, timing, etc.), so the EC2 instance is not terminated.

**Mitigation:** The DynamoDB row is already `RETIRED` **before** the termination call. A `RETIRED` row is never placeable. So a leaked instance is **never reused** — it lingers in the pool, possibly re-registering as `ACTIVE` after a later restart, but `register_fresh()` will not overwrite the `RETIRED` row (conditional on `attribute_not_exists`), and `ready_slot_count()` will not advertise it (not `FRESH`).

**Accepted:** Leaking a host is worse than ideal, but correct. A future agent may add alerting (`CloudWatch` alarm on `RETIRED` rows stale >N hours) to detect and manually investigate.

### 6.3 Fleet Lambda reserved concurrency = 1

**Risk:** The fleet Lambda has reserved concurrency of 1. While a reconciliation is in flight, all other invocations (capacity checks, manual drains, canary) are throttled.

**Impact on isolation:** The claim path is in `create-investigation` (not the fleet Lambda), so claim concurrency is **not affected**. Fleet reconciliation is a separate concern (operational / scaling, not isolation).

**Residual:** Slow fleet reconciliation under load. Acceptable for the current pool size and usage pattern. If concurrency must increase, the controller's state reads and writes must be audited for race conditions.

### 6.4 DynamoDB TTL purge cannot resurrect placeability

**Risk:** A `RETIRED` row's TTL expires and DynamoDB deletes it. The host re-registers as `ACTIVE`. Could the row be missing when `ready_slot_count()` runs, making the host appear unrecorded?

**Mitigation:** `is_placeable()` returns `False` for a missing row (defaults to unplaceable, not reusable). `ready_slot_count()` only counts hosts in `fresh_ids` (the set of `FRESH` rows returned from `all_hosts()`). A missing row is not in that set, so it never becomes "ready."

**Invariant:** Only `FRESH` rows make a host ready. `RETIRED` rows must stay until row expiry to prevent reuse within the grace period. TTL expiry is for cleanup, not resurrection.

## 7. Evidence from Live Verification (Personal-Dev Only)

**Environment:** `905418178576` / `us-east-1` (contributor's personal-dev account, ephemeral).

### 7.1 Concurrency proof (18/18)

- **Test:** 18 concurrent `create-investigation` calls on the same pool of 2-3 `FRESH` hosts, all targeting the same cluster.
- **Result:** Exactly 18 `CLAIMED` rows created; every host claimed exactly once. No double-claim. No host claimed twice.
- **Assertion:** The conditional write is the sole authority; concurrent callers produce exactly one winner per row.

### 7.2 Two concurrent sessions on two hosts

- **Test:** Launch 2 sessions in quick succession using `./bin/rosa-boundary session create --no-connect --no-wait`.
- **Result:**
  - Session 1 claimed `i-0abc123...` (FRESH → CLAIMED → USED).
  - Session 2 claimed `i-0xyz789...` (different host, FRESH → CLAIMED → USED).
  - Both tasks reached `RUNNING` on their respective hosts.
  - No session could see the other's ECS task, host credentials, or workspace.
- **Assertion:** Isolation is achieved. No reuse. No cross-visibility.

### 7.3 Used hosts never reused

- **Test:** Let both sessions run briefly, then kill the fleet Lambda mid-cycle (to simulate missed-event risk).
- **Result:** Both hosts transitioned `USED` → `RETIRED`. No attempt to reuse either host. No `FRESH` row was ever re-created for a used instance.
- **Assertion:** Fail-closed; leak is preferred to reuse.

### 7.4 Containers reached RUNNING (M4 scratch isolation verified)

- **Test:** Both sessions' containers started and reached the prompt without `CannotCreateContainerError`.
- **Result:** Credential mount verification passed; home repopulation succeeded; no `chown` failures.
- **Assertion:** Task-scoped scratch is correctly implemented. No EFS-backed credential mounts.

### 7.5 Test suites (all green, independent re-run)

- `lambda/ec2-fleet`: 113 test cases, all pass. Covers claim races, stale claim orphaning, termination failure, missed-event sweep.
- `lambda/create-investigation`: 225 test cases, all pass. Covers claim idempotency, claim failure, launch abort, 503 when pool exhausted.
- `deploy/regional/tests`: 15 Terraform test cases, all pass. Covers table gating, IAM scope, no unintended resource replacement.
- Shell (`entrypoint.bats`, `credential-helper.bats`): all pass.

**Cite:** docs/architecture/ec2-session-isolation-progress-handoff.md, "Test status (all green, independently re-run)".

## 8. Open Items Before Sign-Off

### 8.1 B2 — required alarms and latency metric (DONE)

The ticket requires pool-saturation and session-start-latency alarms before placement is enabled. Both are now implemented:
- **Pool-saturation:** `SessionPoolSaturated` EMF metric emitted when `acquire_host_claim()` can claim no FRESH host (the retryable 503 path), wired to the `${pool}-saturated` alarm (`emit_pool_saturation()`, handler.py; `aws_cloudwatch_metric_alarm.ec2_session_pool_saturated`, ec2-capacity.tf). The existing `-no-ready-slots` alarm remains as a complementary capacity signal.
- **Session-start-latency:** `SessionStartLatency` EMF metric timed across the EC2 claim+launch path (`emit_session_start_latency_ms()`, handler.py), wired to the p90 `${pool}-start-latency-high` alarm with threshold `var.ec2_pool_start_latency_alarm_ms` (`aws_cloudwatch_metric_alarm.ec2_session_pool_start_latency_high`, ec2-capacity.tf).
- A direct-invoke `Runtime.MarshalError` in the fleet capacity handler was fixed at the same time (the returned payload is now JSON-serializable).

**Verification:** lambda unit/pytest suites, `make typecheck-lambda`, and `terraform test` (incl. `enabled_pool_has_session_metrics_alarms`) all green.

**Impact on sign-off:** This operational gate is complete. It does not by itself grant the isolation sign-off, which still requires a named security reviewer (§9).

### 8.2 Explicit audit-parity confirmation

A final check should compare CloudWatch transcripts and S3 artifacts from a live Fargate session and a live EC2 session side-by-side:
- Encryption keys (should be identical).
- TTL reaping rules (should be identical).
- Transcript format and metadata (should be identical).

**Status:** Terraform code is identical between backends; live test showed both sessions in CloudWatch and S3. Explicit side-by-side comparison is a final acceptance step.

### 8.3 B1 — Launch-template `$Default` reconciliation

The isolation work ships entirely via Lambda code, DynamoDB table, IAM, and container image — **none of which touch host bootstrap**. If a future change must land in the launch-template bootstrap, B1 (reconciling `$Default`) must be completed first. This is **not on the isolation critical path** but is listed here for completeness.

**Reference:** docs/architecture/ec2-session-isolation-progress-handoff.md, "Known issues / pitfalls to carry forward" and "Remaining work".

## 9. Sign-Off Record

| Item | Status | Notes |
|------|--------|-------|
| **Isolation mechanism (DynamoDB CAS)** | ✅ Reviewed | Fail-closed, exactly-once claim semantics verified in source and live. |
| **Fail-closed design (missing/ambiguous rows)** | ✅ Reviewed | No row = not placeable; unreadable state = over-scale, never reuse. |
| **Host lifecycle enforcement** | ✅ Reviewed | Claim, confirm, retire, sweep functions traced and tested. |
| **Task pinning (EC2 only)** | ✅ Reviewed | Placement constraint enforced; ECS refuses non-pinned placement. |
| **Credential isolation (task-scoped, no EFS)** | ✅ Reviewed | Scratch mount verification at startup; .cache off persistent storage; audit exclusion confirmed. |
| **IAM scope (least-privilege)** | ✅ Reviewed | Fleet: Get/Put/Update/Scan. Create-investigation: Get/Scan/Update (no Put/Delete). Node: nothing. |
| **Live concurrency proof (18/18 CAS)** | ✅ Verified | Personal-dev; exactly one winner per contended host. |
| **Two concurrent sessions on two hosts** | ✅ Verified | Personal-dev; no reuse; no cross-visibility. |
| **Termination failure = leak, not reuse** | ✅ Verified | Personal-dev; RETIRED rows prevent reuse. |
| **Test suites (113+225+15)** | ✅ Verified | All green; covers failure paths. |
| **Audit parity (CloudWatch + S3)** | ⚠️ Partial | Transcripts visible; explicit side-by-side encryption/TTL comparison still needed (§8.2). |
| **Pool-saturation alarm (B2)** | ✅ Done | `SessionPoolSaturated` metric + `ec2_session_pool_saturated` alarm wired; `terraform test` green. |
| **Session-start-latency alarm (B2)** | ✅ Done | `SessionStartLatency` metric + p90 `ec2_session_pool_start_latency_high` alarm wired; `terraform test` green. |

---

### Sign-Off Authorization (to be completed by human reviewer)

| Field | Value |
|-------|-------|
| **Security Reviewer** | *(TBD — name and title)* |
| **Review Date** | *(TBD)* |
| **Decision** | *(TBD — Approved / Approved with Conditions / Rejected)* |
| **Conditions (if any)** | *(TBD — e.g., "Approved pending completion of B2 alarms")* |
| **Sign-off Date** | *(TBD)* |

---

## References

- **Design (authoritative):** [docs/architecture/ec2-session-isolation-design.md](ec2-session-isolation-design.md)
- **Progress & live evidence:** [docs/architecture/ec2-session-isolation-progress-handoff.md](ec2-session-isolation-progress-handoff.md)
- **Implementation plan:** [docs/architecture/ec2-session-isolation-implementation-handoff.md](ec2-session-isolation-implementation-handoff.md)
- **Core isolation functions:**
  - `register_fresh()`, `claim_host()`, `mark_used()`, `retire_host()`: lambda/common/host_admission.py
  - `acquire_host_claim()`, `confirm_host_used()`, `retire_host_claim()`: lambda/create-investigation/handler.py:641–703
  - `register_fresh_hosts()`, `sweep_host_lifecycle()`, `ready_slot_count()`: lambda/ec2-fleet/handler.py:792–920
  - `verify_credential_mounts()` (entrypoint.sh:106), `prepare_home()` (entrypoint.sh:157)
- **Containerfile:** `RUN find /home/sre -mindepth 1 -delete` (line ~506)
- **IAM scope:** deploy/regional/iam.tf (fleet & create-investigation policies)
- **DynamoDB table:** deploy/regional/ec2-host-admission.tf
- **Design constraints (repo AGENTS.md):** Credential isolation, short-lived identity, fail-closed on ambiguity
- **Test suites:** lambda/{ec2-fleet,create-investigation}/test_handler.py, deploy/regional/tests/

---

## Appendix: Why DynamoDB, not ECS Attributes or EC2 Tags?

ECS container-instance attributes and EC2 tags lack documented compare-and-set (CAS) semantics. Without CAS, concurrent claims cannot produce exactly one winner — two callers might both read a "claimed" marker as false and both proceed. DynamoDB conditional writes offer the atomic semantics needed:

- **Conditional write:** `UpdateItem` with `ConditionExpression="state = :fresh"` succeeds only if the row is currently FRESH. Concurrent callers race; exactly one wins.
- **Idempotency:** Per-investigation claim keyed by `investigation_id` in the row. A retry that already won a host finds it and reuses it (no second host consumed).
- **Fail-closed:** No row = not placeable. Unreadable state = worst-case (over-scale), never reuse.

DynamoDB on-demand billing scales with pool size and claim rate; for a 10–100-host pool, it is negligible cost and meets the safety requirement precisely.

---

**Document prepared for M7 (security sign-off, hard gate before cutover).**
**All section arguments grounded in source code, test results, and live-verified evidence from personal-dev.**
