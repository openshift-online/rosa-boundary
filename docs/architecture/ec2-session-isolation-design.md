# EC2 session isolation — design plan (ROSAENG-77370 follow-up)

**Status:** draft for review. This is the one remaining blocker before
`session_backend = "EC2"` can launch sessions; the rollout controls
(`enable_ec2_session_pool`, `session_backend`, per-region workspace values)
already exist and are plumbed. Until this lands, `create-investigation`
fail-closes on EC2 with a retryable 503 (`require_supported_session_backend`,
`lambda/create-investigation/handler.py`).

## The property we must guarantee

Fargate gives this for free; on EC2 we have to build it:

> **One investigation per host, and no reuse of a host that has already
> carried one — fail-closed across concurrency, retries, task stop, and
> stale or missed events.**

This is a **safety** property (nothing bad ever happens), not a liveness
property (something good eventually happens). The distinction drives the whole
design: we may leak a host (fail to terminate it) and still be correct, but we
must **never** place a second investigation on a host that has carried one.

## Why the current building blocks are not enough

From the `require_supported_session_backend` docstring and the fleet
controller (`lambda/ec2-fleet/handler.py`):

1. **Whole-instance task sizing** blocks a *concurrent* second task, but the
   reservation is released the instant the task reaches STOPPED. The host is
   immediately placeable again while termination is asynchronous — so a
   stopped session leaves a reusable host for an unbounded window if the
   controller is throttled, failing, or simply not due to run.
2. **ECS container-instance attributes / EC2 tags** have no documented
   compare-and-set or read-after-write semantics, so a "claimed" marker
   written into them cannot be shown to apply exactly once under concurrent
   launches, retries, or stale reads.
3. **Terminate-after-STOP is liveness, not safety.** A host that is never
   terminated must still never be reused.

Concretely, the gap is visible today in `ready_slot_count()`
(`lambda/ec2-fleet/handler.py`): it counts **any** ACTIVE, agent-connected host
with zero tasks as "ready to take work." A host whose investigation has
stopped re-enters that set. Placement (ECS scheduling) has no idea the host is
tainted.

## Design decision: a durable host claim with compare-and-set

The controller is deliberately stateless today ("there is no DynamoDB table and
no S3 coordination object"). Isolation requires exactly-once semantics that
only a compare-and-set store provides, so we **introduce a DynamoDB table** for
host state. This is a conscious reversal of the stateless stance, justified by
reason (2) above: tags/attributes cannot give us CAS; DynamoDB conditional
writes can.

The existing investigation-level admission pattern
(`require_durable_admission` in `lambda/common/investigation_store.py`) is the
*contract/response style* to mirror (fail-closed, 503 on unverifiable state),
but it is investigation-scoped and S3-list-based. Host admission is a new,
host-scoped, conditional-write mechanism.

### Table: `host-admission`

- **Partition key:** `ec2_instance_id` (string).
- **Attributes:** `state` (`FRESH` | `CLAIMED` | `USED` | `RETIRED`),
  `investigation_id` (set at claim), `claimed_at`, `cluster_id`,
  `template_version`, `ttl` (optional, for RETIRED rows only).
- **Billing:** on-demand; row count is bounded by pool size.

### Lifecycle (state machine)

```
             claim (CAS)                 task observed            terminate / sweep
   FRESH ───────────────▶ CLAIMED ──────────────────▶ USED ───────────────────▶ RETIRED
     ▲                        │                                                      │
     │                        │ claim failed / launch aborted                        │
  (host boot                  ▼                                                      │ (terminal;
   registers FRESH)       RETIRED ◀─────────────────────────────────────────────────┘  row may TTL
                          (never reused after any ambiguity)
```

- **FRESH** — host registered, never carried an investigation. **Only FRESH is
  placeable.**
- **CLAIMED** — a specific investigation has won the host via conditional write
  but the task is not yet confirmed placed.
- **USED** — the host is carrying (or has carried) its one investigation.
- **RETIRED** — terminal. A host in RETIRED is never placeable again, whether
  or not its EC2 instance is actually gone.

**Invariant:** placement is allowed **iff** the claim transition
`FRESH → CLAIMED` succeeds via conditional write. Everything else fails closed.

## Changes by component

### 1. Host registration writes FRESH (bootstrap + controller)
When a new host registers, its row must exist as `FRESH` before it can be
claimed. Options, in order of preference:
- Controller writes `FRESH` on first observation of a new container instance
  (conditional `attribute_not_exists(ec2_instance_id)` so re-observation is
  idempotent), **or**
- host writes its own `FRESH` row from bootstrap (`ec2-bootstrap.sh.tftpl`)
  before the ECS agent registers.

Controller-side is simpler and keeps the node role free of DynamoDB write
scope; preferred. A host observed by placement with **no row** is treated as
**not placeable** (fail-closed) — never as implicitly fresh.

### 2. `create-investigation`: claim before launch
In `handler.py`, replace the unconditional EC2 refusal with a claim step that
runs **before** any EFS access point / per-investigation task definition / task
is created (same "fail closed before anything is created" ordering already used
at `handler.py:909`):

1. Select a candidate **FRESH** host (controller publishes the free-FRESH set,
   or the handler queries DynamoDB for `state = FRESH` in this cluster).
2. Attempt `UpdateItem` with
   `ConditionExpression = "state = :fresh"`,
   setting `state = CLAIMED`, `investigation_id`, `claimed_at`.
   - **Success** → this investigation owns the host exactly once. Proceed to
     launch the task pinned to that instance (placement constraint on
     `ec2InstanceId`).
   - **ConditionalCheckFailed** → someone else won (or host no longer fresh);
     retry with the next FRESH candidate, bounded.
   - **No FRESH host available** → return the existing retryable 503 (pool is
     warming; `maintain_ready_slots` will add capacity). This preserves the
     current response contract.
3. After the task is confirmed placed, transition `CLAIMED → USED`.
4. If launch aborts/fails after a successful claim, transition the host
   straight to `RETIRED` (never back to FRESH) — a claimed-then-abandoned host
   is tainted and must not be reused.

This makes the claim — not the ECS free-slot heuristic — the authority on
placement.

### 3. Fleet controller: honor the lifecycle
- **`ready_slot_count` must exclude non-FRESH hosts.** A host with 0 ECS tasks
  that is `USED`/`CLAIMED`/`RETIRED` is **not** a ready slot. This closes the
  core reuse window: a stopped session no longer re-advertises its host.
- **Reconcile sweep (fail-closed on ambiguity):** for every pool host, if ECS
  shows it has ever carried a task (or DynamoDB says `CLAIMED`/`USED`) and it
  now has 0 tasks, move it to `USED`→ retire path. On **any** unreadable or
  ambiguous state, mark `RETIRED` rather than leaving it placeable.
- **Missed-event safety:** the controller already re-reads after draining in
  `retire_instance`; extend it so that reaching `RETIRED` in DynamoDB is what
  authorizes termination, and termination failure leaves the row `RETIRED`
  (leak, not reuse).
- **Capacity:** `maintain_ready_slots` keeps enough **FRESH** hosts warm so the
  claim path usually finds one; the "free slot" signal is redefined as
  free-**FRESH**, not free-of-tasks.

### 4. IAM
- Fleet Lambda: `dynamodb:GetItem/PutItem/UpdateItem/Query` on the table.
- `create-investigation` Lambda: `dynamodb:Query` (find FRESH) +
  `UpdateItem` (conditional claim/transition) on the table.
- Node role: **no** DynamoDB write scope if the controller owns FRESH writes
  (keeps the host unprivileged, consistent with the existing SSM-free node
  role).

### 5. Terraform
- New `aws_dynamodb_table` in `deploy/regional/`, gated by
  `enable_ec2_session_pool` (additive; no effect while the pool is off).
- Wire table name into both Lambdas' env.
- No new top-level cutover variable needed — `session_backend` /
  `enable_ec2_session_pool` already gate everything.

## Failure cases the tests MUST cover

Unit + concurrency tests (the bulk of the effort, not the happy path):

1. **Double-claim race:** two `create-investigation` invocations target the
   same FRESH host; exactly one `UpdateItem` succeeds, the other gets
   `ConditionalCheckFailed` and moves on. No case where both proceed.
2. **Retry storm:** a client retries a create that already claimed a host; the
   claim is idempotent per investigation (claim keyed/guarded by
   `investigation_id`) — no second host consumed, no reuse.
3. **Stale read:** handler reads a host as FRESH that was just claimed; the
   conditional write still fails closed. (Prove we never trust the read, only
   the CAS.)
4. **Task stop → no reuse:** a USED host drops to 0 tasks; it must NOT appear
   in `ready_slot_count` and MUST NOT be claimable.
5. **Missed STOP event / controller skipped:** host left USED with 0 tasks for
   N cycles; never becomes placeable; eventually retired.
6. **Claim-then-abort:** claim succeeds, launch fails; host goes RETIRED, not
   FRESH.
7. **Termination failure:** retire call fails; row stays RETIRED; host never
   re-enters placement.
8. **No-row host:** a container instance with no DynamoDB row is treated as
   not placeable.
9. **Row without live instance / orphan:** RETIRED rows for gone instances are
   harmless; TTL cleanup does not resurrect placeability.

## Rollout / verification sequence

1. Build the claim module + table behind `enable_ec2_session_pool`; ship it
   with `session_backend = FARGATE` everywhere (no traffic change).
2. Unit + concurrency suite green (the failure cases above) + regional
   `terraform test` + `make test-lambda`.
3. **Security sign-off** on the isolation argument (required by design).
4. Live-verify in personal-dev: drive real claims, kill the controller
   mid-cycle, confirm no reuse; confirm audit (CloudWatch + S3) parity with
   Fargate.
5. Flip `session_backend = EC2` region by region (dev → stage-east →
   stage-west → prod-east → prod-west), per-region rollback = flip back to
   FARGATE.
6. After all regions bake, clean up Fargate task def/resources.

## Open questions for review

- **FRESH discovery:** controller-published free set vs. handler querying
  DynamoDB directly. Direct query is simpler but adds a hot read path to
  create-investigation; publishing is more moving parts.
- **Interaction with Open #5** (launch-template `$Default` reconciliation):
  claimed hosts are pinned to a template version; confirm claim/retire logic is
  consistent across an in-flight AMI promotion.
- **TTL on RETIRED rows:** needed to bound table growth, but must never make a
  real instance placeable again — only purge rows whose instance is confirmed
  gone.
