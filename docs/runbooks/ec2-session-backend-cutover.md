# EC2 Session Backend Cutover — Staged Regional Rollout

**Scope: investigation session placement from Fargate to EC2 hosts.** This follows the security sign-off. Sessions default to Fargate; this runbook controls the per-region `session_backend` variable to route NEW sessions to the EC2 session pool instead. In-flight Fargate sessions finish on their original backend; only new sessions created after a region transitions use EC2.

**Prerequisites:** Read [ec2-session-isolation-design.md](../architecture/ec2-session-isolation-design.md), [ec2-session-isolation-security-signoff.md](../architecture/ec2-session-isolation-security-signoff.md), and [ec2-session-pool.md](ec2-session-pool.md) before starting. Understand the host state machine, the DynamoDB compare-and-set claim mechanism, and the pool-readiness alarms that govern rollout.

---

## Hard Gates Before Any Cutover

### 1. Security Sign-Off COMPLETE

**Gate:** `docs/architecture/ec2-session-isolation-security-signoff.md` must be reviewed and **formally signed off** by security review. This is a **hard stop** — no region can transition to EC2 without it.

- **What is signed off:** One investigation per host, no reuse of a host that has carried one, fail-closed across concurrency, retries, task stop, and stale/missed events.
- **Implementation:** DynamoDB host-admission table with compare-and-set state machine (`FRESH → CLAIMED → USED → RETIRED`); conditional-write enforcement in both `create-investigation` and fleet controller.
- **Authority:** `docs/architecture/ec2-session-isolation-security-signoff.md`, section 2 (Isolation Guarantee & Argument).

Do not proceed until sign-off is recorded in the ticket (ROSAENG-77370) and the security reviewer acknowledges implementation completeness.

### 2. Pool-Readiness Alarms Live and Monitored

Both required alarms must be live, wired into regional dashboards, and owned by on-call rotation before the first region transitions.

| Alarm Name | Metric | Purpose | Status Check |
|---|---|---|---|
| `{project}-{stage}-session-pool-saturated` | `SessionPoolSaturated` (Sum) | Detects when new sessions are refused due to lack of FRESH hosts | CloudWatch → Alarms; confirm threshold = 0, window 300s |
| `{project}-{stage}-session-pool-start-latency-high` | `SessionStartLatency` (p90) | Detects when session start (claim to confirm) exceeds threshold; indicates pool host initialization or DynamoDB degradation | CloudWatch → Alarms; confirm p90, threshold = `var.ec2_pool_start_latency_alarm_ms`, window 300s |

**Where to verify:** AWS CloudWatch Alarms in the target account/region. Alarm names follow the pattern `${var.project}-${var.stage}-session-pool-{saturated|start-latency-high}`.

**Example for staging/us-east-1:**
- Alarm: `rosa-boundary-stage-session-pool-saturated` (resource `aws_cloudwatch_metric_alarm.ec2_session_pool_saturated`)
- Alarm: `rosa-boundary-stage-session-pool-start-latency-high` (resource `aws_cloudwatch_metric_alarm.ec2_session_pool_start_latency_high`)

Both are defined in `deploy/regional/ec2-capacity.tf`.

### 3. EC2 Pool Enabled and Warm

**Per region, before transition:**

- `enable_ec2_session_pool = true` must already be set in the target workspace's Git-managed variables. **As of this writing it is NOT set in any HCP workspace** (`rg enable_ec2_session_pool hcp-terraform/rosa-boundary/main.tf` returns nothing), so each region needs a prior enablement PR (set `enable_ec2_session_pool = true`, merge/apply, let the pool launch and warm) that lands and soaks *before* the `session_backend = "EC2"` flip for that same workspace. Do not combine pool enablement and the backend flip in one PR.
- Pool must report at least `min(ec2_pool_desired_capacity, expected_concurrency)` ready hosts.
- Fleet controller metrics (`ReadySlots`, `OverdueHosts`) must be stable and healthy.
- Pool hosts must be passing the EC2 canary (`deploy/regional/ec2-ami-refresh.tf`); no failed AMI promotion gates.

**How to verify:**
```bash
aws cloudwatch get-metric-statistics \
  --namespace ROSABoundary-FleetController \
  --metric-name ReadySlots \
  --dimensions Name=Environment,Value=stage Name=Region,Value=us-east-1 \
  --start-time $(date -u -d '5 minutes ago' +%Y-%m-%dT%H:%M:%S) \
  --end-time $(date -u +%Y-%m-%dT%H:%M:%S) \
  --period 60 \
  --statistics Minimum
```

If `ReadySlots` is consistently > 0 and no `-no-ready-slots` or `-hosts-overdue` alarms are firing, the pool is warm.

### 4. EC2-Capable Container Image Deployed

Verify the session image has been built and deployed to the target region's ECR, and regional Terraform pins it correctly.

- Image must include host-admission changes (DynamoDB integration in `lambda/create-investigation/handler.py` and `lambda/common/host_admission.py`).
- Image must include the required Lambda layer for Powertools (Python 3.14).
- Regional `container_image` variable must point to a manifest-verified digest (not a mutable tag).

---

## Rollout Order: Five Stages

Transitions happen one region at a time, in this order:

```
dev (ephemeral/manual) ──→
  staging: us-east-1 ──→ staging: us-west-2 ──→
    production: us-east-1 ──→ production: us-west-2
```

Each stage is a separate reviewed PR that sets `session_backend = "EC2"` for exactly **one workspace**, merged to `main`, and applied via HCP Terraform. **Never** use HCP UI/API direct edits, `terraform apply` from local workstation for staging/prod, or batch multiple regions in one PR.

### Stage: Development (Ephemeral / Local)

**Workspace:** None (personal dev environment via `boundary-live-verification` skill or local Terraform).

**Goal:** Confirm host-admission code paths, isolation invariants, and audit parity in a controlled, non-critical environment before staging.

**Actions:**
1. Enable the pool locally: `enable_ec2_session_pool = true`.
2. Set `session_backend = "EC2"`.
3. Run a full test cycle:
   - Start and join sessions; verify they land on EC2 hosts.
   - Check DynamoDB host state: should see `FRESH → CLAIMED → USED → RETIRED` transitions.
   - Verify session transcript in CloudWatch Logs.
   - Verify audit exports in S3 (home directory sync).
   - Confirm no host reuse: once a host is marked `RETIRED`, it never accepts another session.
4. Gather evidence: screenshot alarms, metric samples, DynamoDB state, CloudWatch/S3 audit.
5. Record findings in the ticket (ROSAENG-77370).

This stage **does not deploy Git-managed infrastructure** and is not gated by HCP Terraform.

### Stage 1: Staging, us-east-1

**Workspace:** `rosa-boundary-stage-regional` (workspace name; working directory `deploy/regional`).

**Precondition:** Confirm in `hcp-terraform/rosa-boundary/main.tf` that `enable_ec2_session_pool = true` is already set for this workspace.

**Change:** Add a new variable block in the `rosa-boundary-stage-regional` workspace definition:

```hcl
# File: hcp-terraform/rosa-boundary/main.tf
# Within: module.rosa_boundary.workspaces["rosa-boundary-stage-regional"]

variables = [
  # ... existing variables ...
  {
    key      = "session_backend"
    value    = "EC2"
    category = "terraform"
  },
]
```

**Process:**
1. Open a PR with the single change above.
2. Title: "ROSAENG-77370: Set session_backend=EC2 for rosa-boundary-stage-regional (us-east-1)".
3. Description:
   - Link the security sign-off and this runbook.
   - Confirm `enable_ec2_session_pool = true` is live in the workspace (cite the workspace definition or HCP link).
   - Confirm the pool-readiness alarms are live and healthy.
   - Reference the soak plan and go/no-go criteria below.
4. Code review: confirm the edit, verify no other workspace variables are changed, check that the workspace already has `enable_ec2_session_pool = true`.
5. **Before merging:** Verify HCP auto-apply settings for `rosa-boundary-stage-regional`:
   - `auto_apply` and `auto_apply_run_trigger` must both be **false** (hold for manual approval).
6. Merge and monitor the HCP run:
   - Plan will show regional Lambda and all dependent resources re-evaluated.
   - Approve the plan in HCP once verified.
   - Apply and monitor for completion (10–20 minutes typical).
7. Proceed to soak (see below).

**Exact file location:** `hcp-terraform/rosa-boundary/main.tf`, line ~369 (within `rosa-boundary-stage-regional` workspace definition, in the `variables` list).

### Stage 2: Staging, us-west-2

**Workspace:** `rosa-boundary-stage-regional-us-west-2`.

**Precondition:** Stage 1 (us-east-1) has completed soak and green go/no-go criteria. No regression alarms or reuse incidents.

**Change:** Add `session_backend = "EC2"` variable to `rosa-boundary-stage-regional-us-west-2` workspace definition in `hcp-terraform/rosa-boundary/main.tf` (same structure as Stage 1, but different workspace key).

**Process:**
1. Open a PR with this single change.
2. Title: "ROSAENG-77370: Set session_backend=EC2 for rosa-boundary-stage-regional-us-west-2".
3. Code review: same as Stage 1.
4. Merge, hold for manual approval, apply in HCP.
5. Proceed to soak.

**Exact file location:** `hcp-terraform/rosa-boundary/main.tf`, line ~537 (within `rosa-boundary-stage-regional-us-west-2` workspace definition).

### Stage 3: Production, us-east-1

**Workspace:** `rosa-boundary-prod-regional-us-east-1`.

**Precondition:** Both staging regions have completed soak and green go/no-go criteria. No regression alarms or reuse incidents in either staging region.

**Change:** Add `session_backend = "EC2"` variable to `rosa-boundary-prod-regional-us-east-1` workspace definition.

**Process:**
1. Open a PR with this single change.
2. Title: "ROSAENG-77370: Set session_backend=EC2 for rosa-boundary-prod-regional-us-east-1".
3. Code review: Same structure, verify no other workspaces affected.
4. **Additional gate:** Obtain explicit approval from production on-call and the tier-1 owner (cite the ticket).
5. Merge, hold for manual approval, apply in HCP.
6. Proceed to soak.

**Exact file location:** `hcp-terraform/rosa-boundary/main.tf`, line ~945 (within `rosa-boundary-prod-regional-us-east-1` workspace definition).

### Stage 4: Production, us-west-2

**Workspace:** `rosa-boundary-prod-regional-us-west-2`.

**Precondition:** Production us-east-1 has completed soak and green go/no-go criteria. No regression alarms or reuse incidents.

**Change:** Add `session_backend = "EC2"` variable to `rosa-boundary-prod-regional-us-west-2` workspace definition.

**Process:**
1. Open a PR with this single change.
2. Title: "ROSAENG-77370: Set session_backend=EC2 for rosa-boundary-prod-regional-us-west-2".
3. Code review and production approval.
4. Merge, hold for manual approval, apply in HCP.
5. Proceed to soak.

**Exact file location:** `hcp-terraform/rosa-boundary/main.tf`, line ~1190 (within `rosa-boundary-prod-regional-us-west-2` workspace definition).

---

## Exact Change: Setting session_backend Per Workspace

The `session_backend` variable is defined in `deploy/regional/variables.tf` with a default of `"FARGATE"`. To override it per region, set it as a Git-managed HCP Terraform workspace variable.

### Where It's Set

**File:** `hcp-terraform/rosa-boundary/main.tf`

**Pattern:** Each regional workspace is defined in the `module.rosa_boundary.workspaces` map. The workspace contains a `variables` list. Add a new entry:

```hcl
{
  key      = "session_backend"
  value    = "EC2"
  category = "terraform"
}
```

### Prerequisites Per Workspace

Before merging a PR that sets `session_backend = "EC2"`:

1. **Confirm `enable_ec2_session_pool = true` is already set** in the same workspace definition. It should be present in an earlier variable entry. If missing, add it in a separate PR first.
2. **Validation:** `deploy/regional/variables.tf` enforces:
   ```hcl
   condition     = var.session_backend == "FARGATE" || var.enable_ec2_session_pool
   error_message = "session_backend = \"EC2\" requires enable_ec2_session_pool = true."
   ```
   Plan will fail if the pool is not enabled.

### What Happens on Apply

- Regional Lambda functions (`create-investigation`, fleet controller) are re-evaluated with the new backend selector.
- In-flight Fargate sessions continue unaffected; only **new** sessions created after apply will be routed to EC2.
- Existing Fargate session tasks and their EFS access points are not modified.
- Fleet controller resumes advertising `ReadySlots` to the Lambda; creation requests no longer fail with the "EC2 backend not supported" error.

---

## Per-Region Verification and Soak

After each region applies, run a **soak window** (minimum 24 hours in staging, 72 hours in production) to prove the change is stable. Use this checklist during the soak.

### Before Soak: Session Launch Verification

Immediately after apply completes, verify that the region is routing sessions to EC2:

```bash
# Authenticate to the region's AWS account
export AWS_PROFILE=rosa-boundary-stage  # or prod
export AWS_REGION=us-east-1

# Check that sessions are being created on EC2 hosts
aws ecs list-tasks \
  --cluster rosa-boundary-stage-ecs \
  --desired-status RUNNING \
  | jq -r '.taskArns[]' \
  | while read arn; do
      aws ecs describe-tasks --cluster rosa-boundary-stage-ecs --tasks "$arn" \
        | jq '.tasks[] | {launchType, containerInstanceArn}'
    done
```

**Expected output:** `"launchType": "EC2"` (not `FARGATE`).

If any sessions show `launchType FARGATE`, check whether they were created before the apply (they should be; in-flight sessions are unaffected). New sessions created after apply should be `EC2`.

### Alarms and Metrics: Soak Checklist

**Every 4 hours during soak, check:**

1. **SessionPoolSaturated alarm:**
   - Should be `OK` or `INSUFFICIENT_DATA` (not `ALARM`).
   - If alarm fires, it means new sessions are being refused due to lack of FRESH hosts.
   - Action: Check `ReadySlots` metric; if < 1, increase `ec2_pool_desired_capacity`.

2. **SessionStartLatency p90 alarm:**
   - Should be `OK` or `INSUFFICIENT_DATA`.
   - If alarm fires, session start (claim to confirm) is slow.
   - Action: Check CloudWatch Logs for DynamoDB errors; check fleet controller logs for issues with host registration or state transitions.

3. **ReadySlots metric:**
   - Query: `ROSABoundary-FleetController.ReadySlots` (dimensions: `Environment=stage|prod`, `Region=us-east-1|us-west-2`).
   - Expected: Minimum >= 1 over the soak window.
   - If trending down, pool is being consumed faster than it's scaling; increase `ec2_pool_desired_capacity` or `ec2_pool_max_size`.

4. **Session-related Lambda errors:**
   - Query `create-investigation` Lambda logs for errors containing "EC2" or "claim" or "DynamoDB".
   - Expected: No errors (or only transient DynamoDB throttling, which should auto-retry and succeed).
   - Action on errors: Check DynamoDB table health; check fleet controller logs.

5. **DynamoDB host-admission table:**
   - Query: `aws dynamodb scan --table-name host-admission --select COUNT`.
   - Expected: Row count approximately = number of pool hosts.
   - Rows should transition through states: `FRESH` (most of the time), occasional `CLAIMED` (brief, during session start), `USED` (after task placed), `RETIRED` (after session stop, before termination).
   - If rows accumulate in `CLAIMED` or never transition to `RETIRED`, fleet controller may be stuck; check its logs.

6. **Audit parity (sample per region):**
   - Create a test session via the CLI and verify it completes normally.
   - Check CloudWatch Logs: `aws logs tail /aws/ecs/rosa-boundary-stage --follow` (or prod).
   - Look for the session's transcript (session user, task ARN).
   - Check S3: `aws s3 ls s3://rosa-boundary-stage-audit/{investigation_id}/` (verify home directory sync, encrypted with KMS).
   - Expected: Audit artifacts identical to Fargate (same format, encryption, metadata).

### Go/No-Go Criteria

**Green (proceed to next stage):**
- Both pool-readiness alarms remain `OK` throughout the soak window.
- No `SessionPoolSaturated` or `SessionStartLatency` spikes.
- `ReadySlots` minimum >= 1.
- No DynamoDB or Lambda errors related to EC2 session placement.
- Sample audit (CloudWatch + S3) is complete and matches Fargate format.
- No production incidents reported; existing customer workflows unaffected.

**Red (halt and investigate):**
- Either pool-readiness alarm fires and doesn't recover within 15 minutes.
- `ReadySlots` drops to 0 (new sessions will be refused).
- Persistent DynamoDB or Lambda errors.
- Audit exports missing or corrupted.
- Customer incidents or escalations related to sessions.

**On Red:** See Rollback procedure below. Revert the workspace variable and re-apply.

---

## Rollback: Per-Region Recovery

**Scope:** Rollback is independent per region and does not affect other regions.

**Decision:** If a region hits the Red criteria during soak, halt and roll back immediately. Do not wait for a window.

### Rollback Steps

1. **Open a PR** reverting the `session_backend = "EC2"` variable back to `"FARGATE"` (or removing it entirely, which defaults to `FARGATE`).

   ```hcl
   # Revert this:
   {
     key      = "session_backend"
     value    = "EC2"
     category = "terraform"
   }
   # To: (delete or comment out)
   # {
   #   key      = "session_backend"
   #   value    = "FARGATE"
   #   category = "terraform"
   # }
   ```

2. **Title:** "Rollback ROSAENG-77370: Revert session_backend to FARGATE for {workspace_name}".

3. **Description:**
   - State the reason (alarm firing, audit missing, errors, etc.).
   - Cite the Go/No-Go criteria not met.
   - Confirm in-flight EC2 sessions will finish normally (they will; rollback only affects new sessions).

4. **Code review and merge.**

5. **In HCP Terraform:**
   - Approve and apply the revert plan.
   - Verify that the workspace variable is removed (plan will show no other changes).
   - Apply (5–10 minutes).

6. **Verification post-rollback:**
   - New sessions created after apply should be `launchType FARGATE` again.
   - In-flight EC2 sessions continue until stopped (unaffected by the variable change).
   - Confirm no errors in Lambda logs.

### Recovery: Root Cause Investigation

After rollback stabilizes, investigate:

1. **If SessionPoolSaturated fired:** Was the pool sized correctly? Check `ReadySlots` behavior during the rollout. Increase `ec2_pool_desired_capacity` or `ec2_pool_max_size` and re-test in dev.

2. **If SessionStartLatency spiked:** Was it a DynamoDB throttle? Check DynamoDB metrics and CloudWatch Logs for `ProvisionedThroughputExceededException`. Increase table capacity.

3. **If audit exports were missing:** Check fleet controller logs for S3 sync errors. Verify IAM role and S3 bucket permissions.

4. **If DynamoDB state got stuck in `CLAIMED` or `USED`:** Check fleet controller's reconciliation loop (`sweep_host_lifecycle` in `lambda/ec2-fleet/handler.py`). Logs should show why state transitions failed.

Once root cause is fixed (Terraform variable, IAM policy, table capacity, etc.), open a new PR to re-attempt the region. Wait at least one soak cycle before retrying.

### No Data Migration on Rollback

Rollback does **not** require:
- Terminating EC2 instances (they remain until their natural retirement age or manual cleanup).
- Migrating sessions back to Fargate (not applicable; rollback only affects new sessions).
- Modifying DynamoDB host-admission rows (they will eventually TTL out).

---

## Decommission: Fargate Resources (Later)

**Do not remove Fargate-specific resources during the rollout.** Decommission happens as a separate, later change **only after all four regions are on EC2 and have passed soak.**

Resources to remove in a future change (cite ROSAENG-77370 follow-up):
- Fargate task definitions and task placement constraints.
- Fargate-specific IAM policies.
- Fargate capacity provider (if any) from the ECS cluster.

**What to keep:**
- ECS cluster itself (used by both Fargate and EC2).
- EC2 pool resources (instances, autoscaling group, fleet controller, canary).
- DynamoDB host-admission table.
- EFS and audit infrastructure (used by both).

A separate PR will remove Fargate resources only after all regions confirm stable EC2 operation and there are no active Fargate sessions remaining.

---

## Checklists

### Pre-Cutover Checklist (All Regions)

- [ ] Security sign-off (`docs/architecture/ec2-session-isolation-security-signoff.md`) completed and signed.
- [ ] Pool-readiness alarms (`SessionPoolSaturated`, `SessionStartLatency`) are live and wired.
- [ ] `enable_ec2_session_pool = true` is set for all four regional workspaces (Git-managed, in `hcp-terraform/rosa-boundary/main.tf`).
- [ ] EC2 pool is provisioned and warm (`ReadySlots` > 0, no `-no-ready-slots` or `-hosts-overdue` alarms).
- [ ] Session image includes host-admission code (DynamoDB integration).
- [ ] DynamoDB `host-admission` table is live and accessible.
- [ ] Dev/personal environment testing complete; evidence recorded in ROSAENG-77370.

### Pre-Merge Checklist (Each Region PR)

- [ ] PR changes **only one workspace's** `session_backend` variable (no other workspaces, no other variables).
- [ ] Title and description reference ROSAENG-77370 and this runbook.
- [ ] `enable_ec2_session_pool = true` is confirmed present in the target workspace definition.
- [ ] HCP Terraform workspace auto-apply settings verified as **false** (hold for manual approval).
- [ ] Code reviewer confirmed the edit and checked for unintended changes.
- [ ] Previous region's soak is complete and green (for stages 2–4).

### During Soak Checklist (Each Region)

**Every 4 hours:**

- [ ] SessionPoolSaturated alarm = `OK` (not `ALARM`).
- [ ] SessionStartLatency alarm = `OK` (not `ALARM`).
- [ ] `ReadySlots` minimum >= 1.
- [ ] No DynamoDB or Lambda errors in CloudWatch Logs.
- [ ] No customer incidents reported.

**At soak end:**

- [ ] 24-hour (staging) or 72-hour (production) soak completed.
- [ ] Green go/no-go criteria all met.
- [ ] Sample session created and audit verified (CloudWatch + S3).
- [ ] Approve next stage or investigate and rollback if red.

### Post-Rollout Checklist (All Regions Complete)

- [ ] All four regions have transitioned and passed soak.
- [ ] No regression alarms or customer incidents.
- [ ] Archive runbook and evidence in ROSAENG-77370 ticket.
- [ ] Schedule decommission PR for Fargate resources (separate, later).

---

## References

- **Architecture:** [ec2-session-isolation-design.md](../architecture/ec2-session-isolation-design.md)
- **Security sign-off:** [ec2-session-isolation-security-signoff.md](../architecture/ec2-session-isolation-security-signoff.md)
- **Pool operations:** [ec2-session-pool.md](ec2-session-pool.md)
- **HCP Terraform integration:** [docs/staging-deployment.md](../staging-deployment.md)
- **Regional Terraform:** `deploy/regional/variables.tf` (session_backend, enable_ec2_session_pool)
- **Workspace definitions:** `hcp-terraform/rosa-boundary/main.tf` (rosa-boundary-stage-regional, etc.)
- **Alarms:** `deploy/regional/ec2-capacity.tf` (SessionPoolSaturated, SessionStartLatency resources)
- **Host admission:** `lambda/common/host_admission.py`, `lambda/create-investigation/handler.py`
- **Ticket:** ROSAENG-77370
