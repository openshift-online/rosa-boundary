# Investigation Workflow

## Overview

This runbook is the end-to-end `rosa-boundary` CLI procedure: authenticate, start
and join a task, stop the task, verify audit evidence, then close the
investigation. Audit retrieval is a separate operator/audit-reader workflow.

Use an approved target and confirm the intended account and region before
creating a task. Replace all `<...>` placeholders with approved values before
running commands; angle brackets in a shell command are redirection operators,
not literal syntax.

## Phase 1: Authenticate

Follow the [user access guide](user-access-guide.md) to install the CLI and
Session Manager plugin, select a deployment profile, and sign in with `login`. Have a
separately authorized audit reader available to check CloudWatch and S3 before
close. From the repository root, set:

```bash
PROFILE="<saved-profile-name>"
CLUSTER_ID="<approved-cluster-id>"
INV_ID="<unique-investigation-id>"
```

## Phase 2: Create Session

```bash
./bin/rosa-boundary --profile "$PROFILE" session create "$CLUSTER_ID" \
  --investigation-id "$INV_ID" --no-connect
```

By default, create opens a shell. Here `--no-connect` waits for the task but
leaves attachment for Phase 4. Use `--with-credentials none` if the work does
not need OCM. Save the returned Boundary session ID (the ECS task, **not** an
SSM session) for join and stop:

```bash
SESSION_ID="<session ID from output>"
```

### Expected results and warnings

`session create` injects OCM credentials by default and then runs
`ocm backplane login <cluster-id>` in the task before connecting. Both steps can
fail **after** the task exists, and both report a warning rather than failing the
command:

- The warning names the session ID, a retry command, and a profile-qualified
  cleanup command. In JSON these appear in `warnings`; `credentials` is omitted
  unless configuration succeeded, and `backplane_login: false` records a failed
  Backplane login.
- Backplane's last output lines (at most 3 lines, 400 characters, control
  characters removed) are echoed into CLI output and the ECS Exec session log and
  can contain cluster or account details.
- If OCM setup failed, run the suggested configure command once the task is
  RUNNING. If only Backplane login failed, retry the printed Backplane command
  **inside the task**. Stop the task if it is not needed.

`--no-wait` reports launch only: it skips attachment, injection and Backplane
login. Explicit `--with-credentials ocm` is incompatible with it. A failed
RUNNING wait returns nonzero but the task may already exist; inspect
`session list --status all` before retrying.

Approve any OCM prompt while the task starts; it is separate from Boundary
sign-in. For scripted creates, use `--no-connect -o json`, check exit status
and warnings, and follow the [user access guide](user-access-guide.md#script-driven-human-approved-login)
to handle approval prompts while the command runs.

### Measure session startup

For an approved dev baseline, run `./bin/rosa-boundary --profile "$PROFILE" --verbose session create "$CLUSTER_ID" --with-credentials none --no-connect -o json` without `--no-wait`. Save `task_arn` and `startup_timings`, then close the session and investigation as usual. In verbose mode, the CLI reports:

- `lambda_round_trip_ms`: client-observed time for the create Lambda call, including network and SDK overhead. This is not the Lambda runtime duration.
- `invoke_to_running_ms`: from the start of that call until the CLI observes ECS `RUNNING`. It includes role assumption and polling delay, but not initial Boundary login, OCM injection, or ECS Exec readiness. It overlaps the ECS intervals; do not add them together.
- `ecs`: ECS `created_at`, `pull_started_at`, `pull_stopped_at`, and `started_at`, when present. The derived `ecs_created_to_pull_ms` includes provisioning such as ENI setup but does not isolate ENI time; `ecs_image_pull_ms` measures the pull; `ecs_after_image_pull_ms` covers the rest of startup. A missing or reversed timestamp pair produces no duration, not zero.

In verbose mode, `--no-wait` reports only the Lambda round trip. Startup timings also appear on stderr as debug messages before credential injection or interactive connection. Without `--verbose`, timings are absent from both stderr and JSON.

For the server-side duration, use the authorized operator/audit-reader identity in the same region. In CloudWatch Logs Insights, select `/aws/lambda/<create-investigation-function>` and a narrow launch window. Find the invocation that logged the exact task ARN, returning only `@requestId` and `@logStream` (not the log message). Then filter that stream to the same request ID and `@type = "REPORT"`, and select `@duration` and, when present, `@initDuration` (milliseconds). Keep cold-start initialization separate from runtime duration; don't substitute a function-wide metric for this invocation. If correlation is unavailable, record the runtime duration as unknown.

Before deciding between SOCI and image slimming, repeat on fresh tasks and record the actual container `imageDigest` (from `DescribeTasks`), task architecture/platform version, and cold-start status alongside the phase times. If pull time consistently dominates, compare candidate images or SOCI against the same baseline. For SOCI, also measure time to a usable ECS Exec shell and first representative tool invocation: lazy loading can shift I/O past `RUNNING` rather than remove it. Recheck the existing image/tool acceptance gates before adopting either approach.

### Timeouts and handover

The CLI defaults `--session-timeout` to **1h** and sends it explicitly; Terraform's
**8h** default applies only when the Lambda request omits the value. Read the
[timeout matrix](../architecture/session-lifecycle.md#timeout-matrix) before
selecting a value. At the requested age, a task without a shell is eligible for
reaping; at 8h even an attached shell can be stopped. Neither threshold promises
an exact stop time.

To hand over a workspace, coordinate with its current SRE and have them disconnect
Exec. The successor uses their own profile/identity to request a replacement:

```bash
./bin/rosa-boundary --profile "<successor-profile>" session create "$CLUSTER_ID" \
  --investigation-id "$INV_ID"
```

Lambda stops and replaces existing tasks only when every candidate has a known
different owner and no attached shells. An attached shell returns HTTP 409;
unknown ownership or session state blocks replacement. Verify predecessor audit
evidence independently. The new task belongs to the caller, but the access point
keeps its original creator tags and creation time.

If you already have a task, repeat create returns HTTP 409 and leaves it unchanged.
When both the task's creator subject and its ABAC tag match your identity, the CLI prints a copy-pasteable
[`session join`](#phase-4-connect-to-container) command. If no command is shown, use
[`session list`](#phase-3-list-tasks) to find the task; joining still requires both matches.
Credential mounts do not persist across replacement: configure fresh OCM
credentials on the new task. See
[actual task/AP tags](../architecture/session-lifecycle.md#actual-resource-tags-creator-versus-actor).

## Phase 3: List Tasks

```bash
./bin/rosa-boundary --profile "$PROFILE" session list \
  --status RUNNING
```

Shows: session ID (ECS task ID), status, cluster, investigation ID, OWNER, start time.
OWNER is the task's `uuid` tag, falling back to `username`, not necessarily the
workspace creator. Use `--status all` to include stopped tasks.

### Workspace without a session

Use `investigation create` to prepare a workspace without launching an ECS task.
Use `investigation list` to find its ID, then pass the same cluster and
investigation IDs to `session create` when a task is needed. The workspace can
also outlive a stopped task and be reused by a later session.

## Phase 4: Connect to Container

```bash
./bin/rosa-boundary --profile "$PROFILE" session join "$SESSION_ID"
```

Only the session creator can join. An interactive attachment needs a
controlling terminal. With `-o json`, shell I/O uses `/dev/tty`; stdout is the
command result, not the transcript. An Exec failure returns nonzero. See
[JSON output rules](../architecture/cli-authentication.md#human-approved-authentication-and-json-output).

An ECS Exec agent can report `RUNNING` before Session Manager can connect; the
CLI retries `TargetNotConnectedException` for up to 15 seconds. It does not retry
authorization errors or requests whose outcome is unknown.

Inside the container (as `sre` user):
```bash
whoami              # sre
echo $CLUSTER_ID    # <cluster-id>
echo $INVESTIGATION_ID  # <investigation-id>
claude --version    # Confirms installation, not Bedrock access
oc version --client # OpenShift CLI shipped in this task's image
```

Exec does not inherit arbitrary entrypoint exports. Region and Bedrock defaults
come from the image/task definition and shell configuration; inspect the actual
shell environment after creating a fresh task. The image exposes AWS CLI via
`/usr/local/bin/aws` (alternatives) targeting `/usr/local/aws-cli/v2/current/aws`.
Check `command -v aws`, `readlink -f /usr/local/bin/aws`, and `aws --version` rather
than assuming `/usr/bin/aws`. See [Exec environment](../architecture/session-lifecycle.md#exec-environment-and-aws-cli)
and the [actual VPC endpoint inventory](../architecture/session-lifecycle.md#network-endpoints-are-deployment-specific);
this repository does not provision an SSM interface endpoint or guarantee no
internet egress requirement.

Ordinary files in `/home/sre` persist to EFS across task restarts for the same
investigation. OCM state under `.config/ocm` and kubeconfig state under `.kube`
are task-scoped, excluded from S3 sync, and destroyed when the task stops.

To exercise workspace persistence and audit without customer data, create a
harmless file such as `printf 'boundary smoke test\n' > ~/boundary-smoke-test.txt`
inside the task. Before disconnecting, coordinate a write cut-off and prepare the
independent manifest described in [Verify Audit Evidence](#verify-audit-evidence).
Then `exit` and decline the investigation-close prompt. This disconnects ECS Exec;
it neither stops the task nor confirms an upload.

### Verify Bedrock access from a fresh task

After a regional Terraform change to the base ECS task definition, create a
**new** investigation task: Lambda copies the base container environment into
each per-investigation task definition, so a running task or an older
per-investigation definition does not acquire new defaults. In the new task,
use only a benign test prompt (Bedrock invocation logs can include the full
prompt and response):

```bash
printf 'Region: %s\nModel: %s\n' "$AWS_REGION" "$ANTHROPIC_MODEL"
claude "Reply with the word ready."
```

Check that `ANTHROPIC_MODEL` matches the intended region's `claude_default_model`
without setting it manually.
`claude --version` alone does not exercise inference. If invocation fails,
compare the profile with `claude_default_model` and the explicit profile-to-
foundation-model mapping in `deploy/regional/main.tf`. From **outside the
task**, using an operator identity with Bedrock control-plane permissions,
check the *foundation* model ID in the same account and Region:

```bash
aws bedrock get-foundation-model-availability \
  --region '<region>' --model-id '<foundation-model-id>' \
  --query '{agreement:agreementAvailability.status,authorization:authorizationStatus,entitlement:entitlementAvailability,region:regionAvailability}'
```

The task role is not granted this availability-check API or AWS Marketplace
subscription permissions. For Anthropic models, first-time-use setup must
also be complete. An unlisted model may fail because it is not enabled, but
the agreement manifest is **not** an IAM allowlist: a model enabled elsewhere
in the account may work, and AWS documents that a first invocation can
temporarily succeed while subscription is attempted. Record the actual
availability and invocation results rather than treating a single 403 or
successful call as proof of model-allowlist enforcement. See the
[Bedrock model access guide](../configuration/bedrock-model-agreements.md) and
the [regional runtime reference](../../openwiki/infrastructure/regional-runtime.md#bedrock-access-and-approved-models).

### Configure or clear OCM on an existing task

Plain join leaves existing credentials alone. To explicitly authorize and replace
them, then renew during the attachment:

```bash
# Replace and renew OCM credentials while attached
./bin/rosa-boundary --profile "$PROFILE" session join "$SESSION_ID" \
  --renew-ocm --ocm-url staging --ocm-auth-flow device

# Configure once on a RUNNING task (fresh OCM token)
./bin/rosa-boundary --profile "$PROFILE" session credentials configure ocm "$SESSION_ID" --ocm-url production

# Immediate removal; also removes credential-derived ~/.kube/config
./bin/rosa-boundary --profile "$PROFILE" session credentials clear ocm "$SESSION_ID"
```

Operational notes:

- **Stopping the task remains authoritative cleanup** even if `clear` is never
  run. Re-running `configure` atomically replaces an expired token.
- If renewal stops, the shell stays open and the CLI prints a profile-qualified
  manual configure command on stderr. Disconnect cancels the local worker without
  clearing credentials or stopping the task.
- A manual `clear` or `configure` prevents the old renewal worker from replacing
  those credentials again.
- Omitting a session ID returns a `selection_required` result with
  `credentials_changed: false`; it never changes credentials. Check exit status
  before assuming credentials changed.
- Renewal requires a renewal-capable task image, a known expiry and an online
  refresh grant. Use `session create --no-ocm-renewal` to configure once.
- To select device approval for a one-shot configure, append `--auth-flow device`
  to the configure command (join uses `--ocm-auth-flow device`). See the
  [user access guide](user-access-guide.md) for authentication setup.

## Phase 5: Close Session (Stops Task; Triggers S3 Sync)

```bash
./bin/rosa-boundary --profile "$PROFILE" session close "$SESSION_ID" --wait
```

Confirm the profile, account, region and session ID in the stop preview. ECS
stops the task; its entrypoint attempts to sync eligible files from `/home/sre`.

- Any Boundary-authorized user may close an **IDLE** session (no attached shell
  and the configured timeout reached). A shell-less investigation may be idle
  even while its session is younger than its timeout; this is not the same as
  requesting investigation close.
- `--wait` confirms the task reached STOPPED, **not** that S3 sync succeeded.
- Closing the session does **not** close its investigation or delete the reusable
  workspace.
- Without a terminal, `session close` requires `--yes`.
- A failed upload or report write produces a nonzero shutdown result; a killed
  process might produce no report at all. Neither a zero status nor a nonempty
  prefix proves that all eligible bytes reached S3 — verify below.

To stop all of your active tasks in the selected deployment, use
`session close --all` instead of a session ID. Review the target list before
confirming; other users' sessions and all investigations are left open. If the
bulk stop partially fails, check task status and audit evidence before retrying.

## Verify Audit Evidence

Use an **operator/audit-reader AWS identity** with CloudWatch Logs and S3 read
permissions in the correct account and region. The Boundary SRE role and the task
role do not provide general audit-read access.

For role setup and retrieval commands, see [Audit log access](audit-log-access.md).

If you already have audit reader access, obtain the deployed log group names and
audit bucket from the operator (or regional Terraform outputs); do not guess them
from a CLI task ID. In the following examples, supply the actual values:

```bash
aws logs describe-log-streams \
  --log-group-name '<ssm-session-log-group>' \
  --order-by LastEventTime --descending --region '<region>'
aws logs get-log-events \
  --log-group-name '<ssm-session-log-group>' \
  --log-stream-name '<stream-name-from-describe-log-streams>' --region '<region>'

# Inspect container output for audit-sync warnings (select its actual stream first).
aws logs describe-log-streams \
  --log-group-name '<container-log-group>' \
  --order-by LastEventTime --descending --region '<region>'

aws s3 ls 's3://<audit-bucket>/<cluster-id>/<investigation-id>/<YYYYMMDD>/<task-id>/' \
  --recursive --region '<region>'
```

Confirm the Exec transcript is for the attachment under review, then read the
container stream for the **specified task**, not just the latest stream.
Find its `audit_sync` start and terminal events and record the investigation,
task, attempt UUID and exact destination (an explicit escrow base can differ
from the default task prefix). Under `attempts/<uuid>/`, `workspace/` holds
data and `report.json` records the transfer. A matching `transfer_rc: 0` means
the CLI reported success, **not** that a concurrent writer was quiescent. A
failed or missing report leaves that task attempt unverified, even if every
expected object appears to exist. Never substitute a previous task's report.

Compare the exact set of relative keys, lengths and SHA-256 digests with an
independent manifest from the agreed write cut-off. Exclude credential mounts
(`.config/ocm/`, `.kube/`) and do not traverse symlinks. Verify the downloaded
bytes, not multipart ETags. Keep version IDs with the verified manifest in
restricted audit storage; do not attach paths, file contents or raw transcripts
to tickets. A mutable workspace without an independent cut-off cannot establish
what a historical session contained.

For a task attempt, `scripts/verify_workspace.py` performs this comparison with
read-only S3 calls. Prepare a private UTF-8 JSON array from the independent
cut-off manifest; each entry has `key` (eligible relative path), `length`
(bytes), and `sha256` (lowercase hex). Use the audit-reader identity and a
private directory outside the sync tree. Supply the exact `workspace/` URI
from the task's attempt (including its trailing slash):

```bash
uv run --group localstack python scripts/verify_workspace.py \
  --workspace-uri "$WORKSPACE_URI" --manifest "$PRIVATE_DIR/cutoff.json" \
  --evidence "$PRIVATE_DIR/$ATTEMPT-comparison.json"
```

The dependency group supplies boto3, not a LocalStack endpoint. A successful
comparison pins object versions in manifest order. Keep both evidence and
manifest; this command does not authorize deletion or verify a shared reaper
backup prefix.

**If verification fails: retention only.** Keep the EFS access point (AP) and its data. Before the
configured reaper grace expires, have the operator [place a retention hold](#retention-hold). Use an authorized recovery
session on the retained investigation, or have the operator make a separate
read-only recovery copy under a new destination while writers are quiescent.
Verify the *whole* recovery copy, not just the missing keys. A successful
recovery does not change the original attempt's result. The close service's
own copy under `_boundary-close/evidence/<access-point-id>/attempts/<attempt>/workspace/`
is a separate recovery destination, not task evidence. (Deployments that ran
earlier revisions also have a historical `reaper-final-backup/` prefix, which
is no longer written and cannot show which attempt produced it.)
If necessary bytes are gone or recovery cannot be verified, do not authorize
close: assign an incident owner and an escalation deadline.

### Retention hold

Have the operator confirm the exact access point is unsealed before placing a
fresh `AuditCloseSeal` on it **without** `AuditCloseManagedBy`. The reaper treats a seal it did not
apply as a manual hold: it never replaces it, never deletes behind it, and
reports the workspace as retained for review. IAM enforces the same rule.

To release a manual hold, have the operator confirm the access point and remove
only that unmanaged seal. For every hold, assign an owner and record
a review deadline. A hold prevents routine cleanup, not writes through an
existing mount.

If a close is already in flight, inspect `investigation close ... --status` and
escalate to the operator immediately. Do not overwrite a managed seal or assume
that ending a CLI wait cancels cleanup.

## Phase 6: Close Investigation

```bash
./bin/rosa-boundary --profile "$PROFILE" investigation close \
  "$CLUSTER_ID" "$INV_ID" --dry-run
# After checking the complete plan and audit evidence, confirm in a terminal:
./bin/rosa-boundary --profile "$PROFILE" investigation close \
  "$CLUSTER_ID" "$INV_ID" --wait
```

Close is a **request**, performed later by the investigation reaper. There is no
separate privileged operator step and no manual receipt handoff. Before running
it:

1. **Disconnect every shell.** While any ECS Exec shell is attached — including
   yours — the service refuses the request with 409. A running task alone does
   not block acceptance. Expiry (default seven days from creation) or an already
   recorded close request blocks new sessions and new shells immediately, not
   just after the finalization seal, and an already attached shell is not
   disconnected by expiry. An open investigation can also become eligible after
   eight idle hours: see the
   [launch-plus-timeout approximation](../architecture/session-lifecycle.md#how-investigation-idle-time-is-estimated).
2. **Verify audit evidence first** (above). If verification failed, place a
   retention hold instead of requesting close.
3. `--dry-run` is read-only and previews the full plan (account, region, cluster,
   filesystem, access point, visible session IDs, matching task definitions and
   any close seal). A noninteractive close needs `--yes`.
4. Any authorized Boundary SRE may request close. Without `--force`, the reaper
   waits for running tasks to stop. With it, you consent to stopping them;
   neither the shell check nor backup verification is bypassed.

Expected results:

- **Accepted is not closed.** Status values are deliberately distinguishable:
  `accepted`, `waiting_for_tasks`, `verifying`, `retained`, `cleanup_incomplete`,
  `completed`. A `retained` or `cleanup_incomplete` result is reported as a
  failure, the data is kept, and the message says whether the reaper will retry.
- `--wait` polls until the service reports an outcome it will not leave by
  itself, credentials approach expiry, or 30 minutes elapse. Stopping the wait does not
  cancel the request.
- Status stays answerable after the access point is deleted: use
  `investigation close <cluster-id> <investigation-id> --status` (optionally
  `-o json`) to check once, or `--status --wait` to resume polling. Neither
  status mode submits a request. Do not use a new join as a status probe.
- **The EFS directory is retained on a normal close.** Only the stale sweep may
  reclaim it, behind the same verified gate. Do not recreate a closed
  investigation over a retained directory; choose a distinct investigation ID.

If submission fails with an unknown outcome, check `--status` before retrying.
An interrupted multipart backup cannot authorize deletion. The reaper attempts
to abort it; orphaned parts become eligible for bucket cleanup after seven days,
not evidence of a completed backup.
For seal and receipt semantics, cleanup and recovery, see
[Automated investigation close](../architecture/investigation-close.md).

### Close when the session ends

After a normal interactive exit, `session create` and `session join` offer to
request close. The default is to leave the investigation open, and there is no
prompt for JSON output, a failed attachment, a timeout or a lost connection.

```bash
# Ask once, when the shell exits (default is "no")
./bin/rosa-boundary --profile "$PROFILE" session join "$SESSION_ID"

# Decide up front: request close on a normal disconnect, no prompt
./bin/rosa-boundary --profile "$PROFILE" session join "$SESSION_ID" --auto-close

# Alternatively, consent at creation to stopping this investigation's other tasks
./bin/rosa-boundary --profile "$PROFILE" session create "$CLUSTER_ID" \
  --investigation-id "$INV_ID" --auto-close --auto-close-stop-all
```

`--auto-close` records its intent before attaching, so a crashed CLI still leaves
it recorded; if the intent cannot be recorded the command fails rather than
attaching without it. A failed attachment triggers an attempt to withdraw the
intent. Intent alone does not block joins; handover supersedes it. There is **no heartbeat**: a laptop that disappears while
its task keeps running is not detected immediately. The reaper activates the
intent only after that task stops and no shell is attached, and — without
`--auto-close-stop-all` — after the investigation's other tasks stop too.

## Troubleshooting

For sign-in, Lambda 403, or ECS Exec authorization failures, use the
[user access guide's troubleshooting steps](user-access-guide.md#troubleshooting).
For a failed create or attach, inspect `session list --status all` in the same
profile before launching another task.

### session-manager-plugin: connection drops immediately
- Check the session is still RUNNING and ECS Exec is enabled. If the agent just started, see the [join readiness check](#phase-4-connect-to-container).

## Related

- [Troubleshooting](troubleshooting.md)
- [User Access Guide](user-access-guide.md)
- [Investigation management versus task ownership](user-access-guide.md#investigation-management-versus-task-ownership)
