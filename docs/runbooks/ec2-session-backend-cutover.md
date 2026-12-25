# EC2 Session Backend Cutover — Staged Regional Rollout

Routes NEW investigation sessions per region from Fargate to the EC2 pool via the `session_backend` HCP workspace variable. In-flight Fargate sessions finish on their original backend; only sessions created after a region flips use EC2. Prerequisites: read [ec2-session-isolation-design.md](../architecture/ec2-session-isolation-design.md), [ec2-session-isolation-security-signoff.md](../architecture/ec2-session-isolation-security-signoff.md), and [ec2-session-pool.md](ec2-session-pool.md).

## Hard Gates Before Any Cutover

1. **Security sign-off recorded** in `docs/architecture/ec2-session-isolation-security-signoff.md` by a named security reviewer. No region transitions without it.
2. **Pool-readiness alarms live and on-call-owned** in the target region: `rosa-boundary-{stage}-session-pool-saturated` (`SessionPoolSaturated`, Sum, threshold 0) and `rosa-boundary-{stage}-session-pool-start-latency-high` (`SessionStartLatency`, p90, threshold `var.ec2_pool_start_latency_alarm_ms`), both 300s windows, defined in `deploy/regional/ec2-capacity.tf`.
3. **Pool enabled and warm:** `enable_ec2_session_pool = true` already set for the workspace (today it is set in NO HCP workspace), `ReadySlots` ≥ 1 with no `-no-ready-slots` or `-hosts-overdue` alarms firing, AMI canary passing. Verify:
   ```bash
   aws cloudwatch get-metric-statistics \
     --namespace ROSABoundary-FleetController --metric-name ReadySlots \
     --dimensions Name=Environment,Value=stage Name=Region,Value=us-east-1 \
     --start-time $(date -u -d '5 minutes ago' +%Y-%m-%dT%H:%M:%S) \
     --end-time $(date -u +%Y-%m-%dT%H:%M:%S) --period 60 --statistics Minimum
   ```
4. **EC2-capable image deployed:** regional `container_image` pinned to a manifest-verified digest (not a mutable tag) that includes the host-admission code and the Powertools layer.

## Rollout Order

```
dev (ephemeral/manual) → staging us-east-1 → staging us-west-2 → prod us-east-1 → prod us-west-2
```

One region per PR. Never combine pool enablement with the backend flip; never batch regions; never use HCP UI/API direct edits or local `terraform apply` for staging/prod.

| Stage | Workspace | Soak |
|---|---|---|
| dev | personal (boundary-live-verification skill) | full lifecycle evidence, no HCP |
| 1 | `rosa-boundary-stage-regional` | ≥ 24 h |
| 2 | `rosa-boundary-stage-regional-us-west-2` | ≥ 24 h |
| 3 | `rosa-boundary-prod-regional-us-east-1` | ≥ 72 h |
| 4 | `rosa-boundary-prod-regional-us-west-2` | ≥ 72 h |

The dev stage: enable the pool and set `session_backend = "EC2"` locally, run sessions end-to-end, verify `FRESH → CLAIMED → USED → RETIRED` transitions, transcripts, S3 audit export, and no host reuse after `RETIRED`. It deploys no Git-managed infrastructure.

## The Change (each region)

In `hcp-terraform/rosa-boundary/main.tf`, inside the target workspace's `variables` list, add:

```hcl
{
  key      = "session_backend"
  value    = "EC2"
  category = "terraform"
}
```

`deploy/regional/variables.tf` validates that `session_backend = "EC2"` requires `enable_ec2_session_pool = true` — plan fails otherwise. Confirm the pool variable is already present; if not, add it in a separate enablement PR first and let the pool warm before the flip PR.

On apply, only new sessions route to EC2; existing Fargate tasks and their access points are untouched.

## Soak Verification (each region)

Immediately after apply, confirm new sessions launch with `"launchType": "EC2"`:

```bash
aws ecs list-tasks --cluster rosa-boundary-{stage}-ecs --desired-status RUNNING \
  | jq -r '.taskArns[]' | while read arn; do
      aws ecs describe-tasks --cluster rosa-boundary-{stage}-ecs --tasks "$arn" \
        | jq '.tasks[] | {launchType, containerInstanceArn}'; done
```

(Sessions created before the apply may still show `FARGATE` — that's expected.)

**Every 4 hours during soak:**
- Both pool-readiness alarms `OK`. If `SessionPoolSaturated` fires: `ReadySlots` < 1 — raise `ec2_pool_desired_capacity`/`ec2_pool_max_size`. If `SessionStartLatency` fires: check DynamoDB throttling (raise table capacity) and fleet controller logs.
- `ReadySlots` minimum ≥ 1.
- `create-investigation` Lambda logs free of EC2/claim/DynamoDB errors.
- DynamoDB `host-admission` row count ≈ host count; rows must not accumulate in `CLAIMED` (stuck states → check fleet controller `sweep_host_lifecycle` logs).
- Sample one session end-to-end; audit artifacts (CloudWatch + S3) match the Fargate format.

**Go:** alarms OK, `ReadySlots` ≥ 1, no errors, audit parity, no customer incidents → next stage.
**No-go:** alarm firing > 15 min, `ReadySlots` = 0, persistent errors, or missing audit → roll back.

## Rollback

Per-region, immediate on no-go: PR removing the `session_backend` variable (default is `FARGATE`), apply via HCP. In-flight EC2 sessions finish normally. No data migration, no instance termination, no DynamoDB edits (rows TTL out). Fix root cause, then re-attempt after a full soak cycle.

## After All Four Regions

Fargate decommission (task definitions, IAM, capacity provider) is a separate later PR, only once all regions are stable on EC2 with no active Fargate sessions. Keep the ECS cluster, pool, admission table, EFS, and audit infrastructure — both backends use them.

## References

- [Design](../architecture/ec2-session-isolation-design.md) · [Security sign-off](../architecture/ec2-session-isolation-security-signoff.md) · [Pool operations](ec2-session-pool.md) · [Staging deployment](../staging-deployment.md)
- `deploy/regional/variables.tf` (`session_backend`, `enable_ec2_session_pool`) · `hcp-terraform/rosa-boundary/main.tf` (workspace definitions) · `deploy/regional/ec2-capacity.tf` (alarms)
- `lambda/common/host_admission.py`, `lambda/create-investigation/handler.py` (host admission)
