# System Architecture Overview

## 1. Purpose

rosa-boundary solves the problem of ephemeral, audited SRE access to ROSA/OpenShift clusters without standing AWS credentials or persistent IAM users.

**Problems it eliminates:**

- Shared, long-lived IAM credentials distributed to SRE laptops
- Per-user IAM roles that require manual lifecycle management
- SSH bastion hosts with their own patching burden and audit gaps
- Untracked terminal sessions with no artifact capture

**What it provides instead:**

- OIDC authentication via Red Hat SSO — SRE identity comes from the corporate IdP, not AWS
- Ephemeral Fargate containers that exist only for the duration of an investigation, isolated per cluster and per investigation
- Per-investigation EFS home directory for tools and notes, with task-scoped overlays for OCM and kubeconfig credentials
- Audit trail in S3 (full `/home/sre` sync on exit) and CloudWatch (ECS Exec session I/O and container stdout/stderr)
- Tamper-proof task timeout enforced by an external reaper Lambda, not by the container itself

---

## 2. Security Model

### 2.1 OIDC Authentication

The CLI signs in to the deployment's external OIDC issuer using browser PKCE by default and caches the ID token under `~/.cache/rosa-boundary/`. Staging and production use Red Hat EmployeeIDP; personal dev can use an approved existing realm. No long-lived AWS credentials are distributed to SRE laptops.

The issuer includes a `https://aws.amazon.com/tags` claim in the ID token. AWS STS processes this claim as session tags during `AssumeRoleWithWebIdentity`, allowing ABAC without per-user roles.

Up to three OIDC providers can be registered simultaneously (primary and optional stage and production issuers), each with its own thumbprint and client ID. The create-investigation Lambda routes token validation by inspecting the unverified `iss` claim to select the correct JWKS endpoint.

### 2.2 Two-Step Role Assumption

The CLI performs two separate `AssumeRoleWithWebIdentity` calls before taking any action:

**Step 1 — lambda-invoker role:**

- Used to get SigV4 credentials for calling `lambda:InvokeFunction`
- Trust policy: federated via the IAM OIDC Provider, audience must equal `oidc_client_id`
- This role has exactly one permission: invoke the create-investigation Lambda
- An org-level SCP blocks `lambda:InvokeFunctionUrl` from OIDC-assumed sessions, so the CLI uses direct SDK invocation (`lambda:InvokeFunction`) instead

**Step 2 — sre-shared role:**

- Used to call `ecs:ExecuteCommand` and connect to a running task
- Trust policy: same federated trust, same audience condition
- The `sts:TagSession` action in the trust allows session tags from the JWT `https://aws.amazon.com/tags` claim to propagate
- The `abac_tag_key` variable (default: `uuid`) controls which claim key becomes the session tag

Both roles are assumed with the same ID token, but at different points in the workflow: the invoker role before creating the investigation, and the sre-shared role before connecting.

### 2.3 ABAC Task Isolation

All SREs assume a single shared role (`sre-shared`). Cross-user isolation is enforced at the AWS API layer using Attribute-Based Access Control.

The CLI checks session ownership using the OIDC subject (`sub`). In UUID mode, IAM authorizes task access using the immutable EmployeeIDP `uuid` principal tag; Lambda denies requests without it rather than substituting `sub` or `preferred_username`. Display usernames need not be unique. Personal dev deployments can explicitly set `abac_tag_key = "username"` for compatibility; only in that mode does Lambda fall back to the display name when the tag is absent.

**Tag flow:**

1. The identity provider supplies the deployment's configured tag key in `https://aws.amazon.com/tags` `principal_tags` (for example `uuid` in staging or `username` in personal dev)
2. STS propagates this principal tag onto the assumed-role session
3. The create-investigation Lambda tags each ECS task with the deployment's configured ABAC key and value using `ecs:TagResource` (applied explicitly after `RunTask` to guarantee tag availability for IAM evaluation)
4. The shared SRE role's ABAC policy compares `ecs:ResourceTag/<configured-key>` with `aws:PrincipalTag/<configured-key>`

**Two-statement ECS Exec policy design:**

`ecs:ExecuteCommand` requires permission on both the cluster resource AND the task resource. The policy uses two statements:

- `ExecuteCommandOnCluster`: cluster-level permission, no condition. All SREs pass this check. This alone grants no access to any task ("badge to enter the building").
- `ExecuteCommandOnOwnedTasks`: task-level permission, `StringEquals` condition on the configured ABAC key. Only tasks tagged with the caller's session tag pass.

**Fail-closed properties:**

- Missing session tag (Keycloak mapper misconfigured) → no `PrincipalTag` → condition fails → deny
- Untagged task → missing `ResourceTag` → condition fails → deny
- Cross-user exec attempt → tag mismatch → condition fails → deny

### 2.4 Tamper-Proof Task Timeout

The create-investigation Lambda computes a deadline at task creation time:

```
deadline = created_at + task_timeout  (ISO 8601 UTC)
```

This deadline is stored as an ECS task tag (`deadline=2026-02-16T12:34:56`). ECS task tags are only modifiable via the ECS API, which requires IAM permissions not granted to the task role. The task role cannot change that tag. This is not a hard session-duration guarantee: an attached shell defers deadline reaping only before eight hours of task age.

The reap-tasks Lambda runs on an EventBridge schedule (default: every 15 minutes). It checks RUNNING tasks against the [two reaping thresholds](session-lifecycle.md#timeout-matrix).

Review the deployed reaper role when validating task stops; a successful eligibility check alone does not prove permission to stop a task.

### 2.5 Audit Trail

| Source | What is captured |
|--------|-----------------|
| CloudWatch `/ecs/rosa-boundary-dev` | Container stdout/stderr (awslogs driver) |
| CloudWatch `/ecs/rosa-boundary-dev/ssm-sessions` | Full ECS Exec session I/O (KMS encrypted) |
| CloudWatch `/aws/lambda/...-create-investigation` | Lambda invocations, OIDC validation results, group checks |
| CloudWatch `/aws/lambda/...-reap-tasks` | Reaper runs, tasks stopped, deadline values |
| CloudTrail | All AWS API calls: ECS, IAM, Lambda, EFS, STS |
| S3 audit bucket | Full `/home/sre` sync on container exit: shell history, notes, downloaded files |

On TERM, INT, HUP, or workload exit the entrypoint attempts a bounded transfer to a fresh attempt prefix under the task's audit destination. Its adjacent report records the transfer result, not a consistent snapshot of the shared EFS workspace. See [reader verification and close authorization](../runbooks/investigation-workflow.md#verify-audit-evidence).

### 2.6 Regional Data Sovereignty (Design Scope)

Regional data sovereignty — a requirement that a Boundary deployment be able to
reach only clusters in its own region — is **not** an immediate design
requirement for ROSA v1 Zero Operator Access (ZOA). This design decision does not
grant cross-region access or change existing access controls.

---

## 3. Component Reference

### External

| Component | Role | Location |
|-----------|------|----------|
| `rosa-boundary` Go CLI | SRE workflow automation: login, investigation create/list/close and session create/list/join/close | SRE laptop |
| Red Hat SSO / Keycloak | OIDC authentication and token issuance; group membership; session tag injection via `https://aws.amazon.com/tags` claim mapper | External identity provider (Red Hat EmployeeIDP for staging and production); not deployed by this repository |
| ROSA/OpenShift cluster | Target cluster being investigated | AWS (managed) |

### IAM / STS

| Component | Role | Terraform |
|-----------|------|-----------|
| IAM OIDC Provider | Registers Keycloak as a trusted identity provider in AWS IAM; used in role trust policies | `oidc.tf` |
| IAM Role: `lambda-invoker` | First-step role; grants SRE credentials to call `lambda:InvokeFunction` | `lambda-invoker.tf` |
| IAM Role: `sre-shared` | Second-step role; ABAC policy enforces per-user task isolation via session tags | `oidc.tf` |
| STS | Issues temporary credentials for both role assumptions; propagates JWT session tags via `sts:TagSession` | AWS managed |

### Lambda

| Component | Role | Terraform |
|-----------|------|-----------|
| `create-investigation` | Validates OIDC token (JWKS), checks group membership, creates EFS access point, registers per-investigation task definition, runs ECS task with ABAC tags and deadline | `lambda-create-investigation.tf` |
| `reap-tasks` | Runs on EventBridge schedule; stops shell-less tasks at their configured timeout or any managed task at eight hours of age | `lambda-reap-tasks.tf` |
| EventBridge Rule | Triggers reap-tasks Lambda on a configurable schedule (default: 15 min) | `lambda-reap-tasks.tf` |

The create-investigation handler returns an API Gateway-style response and
includes `Access-Control-Allow-Origin: *`,
`Access-Control-Allow-Headers: Content-Type,Authorization`, and
`Access-Control-Allow-Methods: POST,OPTIONS` response headers. It does not
implement an `OPTIONS` preflight route; those headers alone do not make a
browser invocation work or replace AWS IAM/OIDC authorization. The supported
CLI path is direct Lambda SDK invocation, not a browser-facing API.

### ECS / VPC

| Component | Role | Terraform |
|-----------|------|-----------|
| ECS Fargate Cluster | Runs ephemeral investigation tasks; containerInsights enabled; execute command configured with KMS encryption | `ecs.tf` |
| ECS Task (per-investigation) | Ephemeral Fargate task; family name includes cluster ID, investigation ID, and timestamp; tagged with the configured ABAC key, `oidc_sub`, and optional `deadline` (see [full tag inventory](session-lifecycle.md#actual-resource-tags-creator-versus-actor)) | Created at runtime by Lambda |
| Container: `rosa-boundary` | Built for `linux/x86_64` only by the Konflux pipeline (`.tekton/rosa-boundary-push.yaml` pins `build-platforms`), though the Containerfile also supports arm64 locally; runs as `sre` (uid=1000); includes the image-pinned `oc`, `aws` CLI, `claude` (Bedrock), `kubectl` | Built from `Containerfile` |
| Container: `kube-proxy` (optional) | Sidecar that runs `oc proxy` on localhost; exposes cluster API to the main container; must pass health check before main container starts | `ecs.tf` (`enable_kube_proxy`) |
| EFS Filesystem | Persistent storage; one access point per investigation; at-rest and in-transit encrypted | `efs.tf` |
| EFS Access Point | Per-investigation directory `/{cluster_id}/{investigation_id}/`; POSIX uid/gid=1000; mounts to `/home/sre` | Created by Lambda |
| KMS Key | Encrypts ECS Exec session data | `kms.tf` |
| Security Group | Applied to session task ENIs on either backend; egress-all, no ingress | `ecs.tf` |
| EC2 session pool (optional, **off by default**) | Private x86_64 ECS container instances, IMDSv2, encrypted disposable disks, no SSH or public IP, with a fleet controller and an S3 Files AMI canary. Provisioned only when `enable_ec2_session_pool` is set. **Sessions do not run on it**: `create-investigation` refuses the EC2 backend until one-session-per-host admission exists. See the [session pool runbook](../runbooks/ec2-session-pool.md) | `ecs-ec2.tf`, `ec2-capacity.tf`, `ec2-ami-refresh.tf` |
| VPC endpoints and egress | Network root supplies S3 gateway endpoint and NAT routing; regional root supplies Bedrock Runtime interface endpoint. No blanket SSM/KMS/Logs/ECR/ECS interface endpoint set is provisioned; supplied VPCs must be checked separately | `deploy/network/vpc.tf`, `deploy/regional/bedrock-endpoint.tf`; [network details](session-lifecycle.md#network-endpoints-are-deployment-specific) |

### AWS Managed Services

| Component | Role |
|-----------|------|
| SSM Session Manager | Relays ECS Exec WebSocket between the CLI's `session-manager-plugin` and the container |
| ECR | Stores the `rosa-boundary` container image (multi-arch manifest) |
| CloudWatch Log Groups | `/ecs/rosa-boundary-dev` (container logs), `/ecs/rosa-boundary-dev/ssm-sessions` (session I/O) |
| S3 Audit Bucket | Receives `/home/sre` sync on container exit; 90-day WORM retention by default (see `disable_audit_default_retention`); optional cross-account replication |

---

## 4. Investigation Lifecycle

### Step 0: Prerequisites

The examples in this design overview are illustrative; replace `ACCOUNT_ID`, `BOUNDARY_REGION`, `PROFILE`, `ROSA_CLUSTER_ID`, `INCIDENT_ID`, and `SESSION_ID` with approved values before running commands. Use the [investigation workflow](../runbooks/investigation-workflow.md) for step-by-step commands.

```bash
# Install rosa-boundary CLI and session-manager-plugin
rosa-boundary config init --name personal-dev --account-id ACCOUNT_ID --region BOUNDARY_REGION
```

Configure the CLI with:
- Explicit `--keycloak-url`, `--realm`, and `--client-id` bootstrap flags when the approved deployment does not use the default EmployeeIDP provider (for example personal dev)
- `lambda_function_name`: the `create-investigation` Lambda ARN or name
- `invoker_role_arn`: the `lambda-invoker` role ARN
- `sre_role_arn`: the `sre-shared` role ARN
- `ecs_cluster_name`: the ECS cluster name

### Step 1: Authenticate

```bash
rosa-boundary login
```

Uses browser PKCE by default, or human-approved device authorization via `--use-device-code`. The issuer/client-scoped ID token cache is under `${XDG_CACHE_HOME:-~/.cache}/rosa-boundary/` and is reused only until shortly before the token's actual JWT expiry. This differs from the IAM role's `oidc_session_duration`.

### Step 2: Start an Investigation

```bash
rosa-boundary --profile PROFILE session create ROSA_CLUSTER_ID \
  --investigation-id INCIDENT_ID \
  --session-timeout 1h
```

What happens:
1. CLI calls STS `AssumeRoleWithWebIdentity` with the ID token → `lambda-invoker` temporary credentials
2. CLI calls `lambda:InvokeFunction` (SigV4) with the ID token in `X-OIDC-Token` header and investigation parameters in the body
3. Lambda validates the ID token against the Keycloak JWKS endpoint (RS256 signature, audience, expiry)
4. Lambda checks that the user is a member of at least one group in `REQUIRED_GROUPS` (e.g., `sre-team`)
5. Lambda creates (or reuses) an EFS access point at `/{cluster_id}/{investigation_id}/`
6. Lambda registers a per-investigation task definition with the EFS access point baked in and investigation environment variables (`CLUSTER_ID`, `INVESTIGATION_ID`, `S3_AUDIT_BUCKET`, `TASK_TIMEOUT`)
7. Lambda calls `RunTask` with `enableExecuteCommand=true`, `launchType=FARGATE` (the `session_backend` selector defaults to `FARGATE`; the `EC2` value is refused with a retryable 503), `startedBy=sha256({cluster_id}:{investigation_id})[:36]`, and task tags including the configured ABAC key, `oidc_sub`, optional `deadline`, `investigation_id`, `cluster_id`
8. Lambda calls `TagResource` explicitly to guarantee tags are visible to IAM before the SRE connects
9. CLI calls STS `AssumeRoleWithWebIdentity` with the ID token → `sre-shared` credentials carrying the deployment's configured ABAC principal tag (not necessarily `username`)

The CLI joins the task by default after readiness and credential configuration. Pass `--no-connect` to create without joining; `--no-wait` also skips joining.

**Handover:** Lambda only replaces tasks with a known different owner and verified inactive SSM sessions. Same-user create returns 409 with discovery and join guidance; active shells also return 409, and unknown ownership or session state blocks replacement. The AP's creator tags stay unchanged; new task tags identify the caller. This is not an atomic concurrency lock. See [handover behavior and failure limits](session-lifecycle.md#handover-is-replacement-not-joining-another-users-task).

### Step 3: Connect to a Running Task

```bash
rosa-boundary --profile PROFILE session join SESSION_ID
```

What happens:
1. CLI calls `ecs:DescribeTask` to check task status
2. If not yet RUNNING, the CLI polls until it is (or `--no-wait` is set)
3. CLI calls `ecs:ExecuteCommand` — IAM evaluates the two-statement ABAC policy (cluster permission + task ABAC tag match)
4. AWS returns an SSM session token
5. CLI launches `session-manager-plugin` with a controlling terminal and waits for it; an explicit CLI deadline can cancel the local connection without stopping the ECS task
6. `session-manager-plugin` opens a WebSocket to the SSM regional endpoint, which relays to the container through reachable `ssmmessages` service connectivity; a private VPC endpoint is not provisioned by this repository
7. The container runs a login `bash` as the `sre` user (the default Exec command uses `runuser -u sre`)

The user is now in an interactive shell with:
- `/home/sre` mounted from the investigation's EFS access point
- `/home/sre/.config/ocm` and `/home/sre/.kube` mounted from separate task-scoped Fargate volumes
- `oc` pointing at the target cluster via the ephemeral `~/.kube/config` when `KUBE_PROXY_PORT` is enabled
- `claude` CLI configured for Bedrock

The nested mounts prevent OCM and kubeconfig state from reaching EFS and destroy
that state when the task stops. The S3 exit sync additionally excludes both
subtrees as defense in depth while preserving unrelated investigation files.

### OCM credential configuration

`session credentials configure ocm` issues a fresh workstation-side access token using
authorization code with PKCE or device approval. The CLI streams the approved URL
and access token over ECS Exec stdin after the task helper disables terminal
echo. The static helper validates the candidate with `ocm whoami`, discards its
output, and atomically installs an access-token-only configuration.

For attached shells, the CLI may retain an **online** refresh grant in workstation
process memory for the lifetime of the attachment. It is never persisted,
transferred to the task, or recovered from a workstation token cache. The flow
does not request offline access. A local worker exchanges the grant before
expiry and uses a separate bounded ECS Exec connection to install only the
new access token. Boundary STS authorization for new helper connections can
be renewed independently; the running shell's AWS credentials are not replaced.

Configure, clear, and renew serialize their commits on the task-local credential
mount. Attachment uploads carry non-secret generation identifiers so a stale
worker cannot undo a manual clear or a newer configure. The lock and generation
state share the audit-excluded OCM mount. Disconnect cancels the local worker,
not the task; the last installed token remains. `session credentials clear ocm`
removes OCM credentials and `.kube/config`; stopping the task is authoritative
cleanup because it destroys both credential volumes.

### Step 4: Task Expiry (Automatic)

The reap-tasks Lambda runs every 15 minutes by default. On each sweep:
1. A managed task that has reached eight hours of age is eligible even with a shell attached. Before then, stop at or beyond the configured timeout only when no shell is attached.
2. ECS sends SIGTERM to the container
3. `entrypoint.sh` catches SIGTERM and calls `sync_to_s3()` before exiting

The deadline is computed by the create-investigation Lambda as:
```
deadline = datetime.utcnow() + timedelta(seconds=task_timeout)
```

The task role cannot edit this tag (`ecs:TagResource` is not granted). It is not a strict stop deadline; see the [timeout matrix](session-lifecycle.md#timeout-matrix).

### Step 5: Stop a Task Manually

```bash
rosa-boundary --profile PROFILE session close SESSION_ID --wait
```

This calls `ecs:StopTask` using the sre-shared credentials. The container's SIGTERM trap fires, syncing non-credential `/home/sre` content to S3 before the task-scoped credential volumes are destroyed.

### Step 6: Close an Investigation

```bash
rosa-boundary --profile PROFILE investigation close ROSA_CLUSTER_ID INCIDENT_ID --dry-run
rosa-boundary --profile PROFILE investigation close ROSA_CLUSTER_ID INCIDENT_ID
```

The CLI previews the target and asks for confirmation before submitting a close request. Any authorized Boundary SRE may request close, but the service refuses a new request while any shell is attached. Disconnect and retry; `--force` only consents to stopping tasks. If a shell is observed after acceptance, the reaper waits for detachment, then proceeds within the request's stop scope. The reaper verifies its backup before cleanup. Use `investigation close ... --status` to distinguish acceptance from completion. See [automated investigation close](investigation-close.md).

Data in S3 is retained per the bucket's lifecycle policy. Deleting the EFS access point does **not** remove the underlying EFS directory; verify CloudWatch and S3 audit evidence separately before close.

---

## 5. Configuration Reference

All Terraform variables are set in `deploy/regional/variables.tf`. Values without defaults must be supplied via `.env` (loaded by the `deploy/regional/Makefile`) or passed as `-var` flags.

### Required (no default)

| Variable | Description | Example |
|----------|-------------|---------|
| `keycloak_issuer_url` | Primary Keycloak OIDC issuer URL | `https://sso.example.com/realms/EmployeeIDP` |
| `container_image` | Container image URI (ECR or other registry) | `123456789.dkr.ecr.us-east-1.amazonaws.com/rosa-boundary:latest` |
| `vpc_id` | VPC where Fargate tasks run | `vpc-0abc123` |
| `subnet_ids` | List of private subnet IDs for tasks and EFS mount targets | `["subnet-0abc", "subnet-0def"]` |
| `required_groups` | Keycloak groups that may create investigations (at least one must match) | `["sre-team"]` |

### Key Optional Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `oidc_client_id` | `rosa-boundary-sre` | Keycloak client ID; must equal `aud` claim in the JWT |
| `abac_tag_key` | `uuid` | ECS tag key for ABAC isolation. Must match `principal_tags` key in OIDC JWT. Red Hat EmployeeIDP uses `uuid` (= `rhatUUID`) |
| `task_timeout_default` | `28800` (8h) | Lambda fallback when request omits timeout; CLI explicitly sends its own 1h default. See [timeout matrix](session-lifecycle.md#timeout-matrix). |
| `task_timeout_minimum` | `30` | Minimum timeout a caller may request; lower values are rejected by the Lambda |
| `reaper_schedule_minutes` | `15` | How often the reap-tasks Lambda runs (1–1440) |
| `stage_keycloak_issuer_url` | `""` | Optional second OIDC provider (e.g., Red Hat EmployeeIDP stage). Leave empty to skip. |
| `prod_keycloak_issuer_url` | `""` | Optional third OIDC provider (e.g., Red Hat EmployeeIDP production). Leave empty to skip. |
| `enable_kube_proxy` | `false` | Include the `kube-proxy` sidecar in the base task definition |
| `container_cpu` | `1024` | Fargate CPU units (256/512/1024/2048/4096) |
| `container_memory` | `2048` | Fargate memory in MB |
| `log_retention_days` | `7` | CloudWatch log retention for Lambda and ECS container logs |
| `retention_days` | `90` | CloudWatch and S3 retention for session logs and audit data |
| `disable_audit_default_retention` | `false` | Disposable personal dev (`stage = "dev"`) only: omit the audit bucket's Object Lock default retention rule. Affects only future writes; rejected in stage and prod |
| `audit_replication_bucket_arn` | `""` | Cross-account S3 replication destination. Empty disables replication. |

### Lambda Environment Variables (set by Terraform, not editable at runtime)

| Variable | Source |
|----------|--------|
| `KEYCLOAK_URL` | Derived from `keycloak_issuer_url` |
| `KEYCLOAK_REALM` | Derived from `keycloak_issuer_url` |
| `KEYCLOAK_CLIENT_ID` | `oidc_client_id` |
| `REQUIRED_GROUPS` | Comma-separated `required_groups` list |
| `ABAC_TAG_KEY` | `abac_tag_key` |
| `TASK_TIMEOUT_DEFAULT` | `task_timeout_default` |
| `TASK_TIMEOUT_MINIMUM` | `task_timeout_minimum` |
| `ECS_CLUSTER` | ECS cluster name (both Lambdas) |
| `EFS_FILESYSTEM_ID` | EFS filesystem ID |
| `SHARED_ROLE_ARN` | ARN of the sre-shared IAM role |
| `S3_AUDIT_BUCKET` | S3 audit bucket name |
| `STAGE_KEYCLOAK_ISSUER_URL` | `stage_keycloak_issuer_url` (create-investigation only) |
| `PROD_KEYCLOAK_ISSUER_URL` | `prod_keycloak_issuer_url` (create-investigation only) |

### CLI Configuration (~/.config/rosa-boundary/config.yaml)

This file contains `active_profile` and a `profiles` map, not flat top-level deployment fields. Other shapes fail ordinary config validation. If you have an old flat config, delete or move it and create new profiles with `config init`; there is no migration. `--profile` selects a saved deployment for one invocation; these environment variables override values in that selected profile, not the profile selection.

| Field | Env var | Description |
|-------|---------|-------------|
| `lambda_function_name` | `ROSA_BOUNDARY_LAMBDA_FUNCTION_NAME` | Lambda function name or ARN |
| `invoker_role_arn` | `ROSA_BOUNDARY_INVOKER_ROLE_ARN` | lambda-invoker role ARN |
| `sre_role_arn` | `ROSA_BOUNDARY_SRE_ROLE_ARN` | sre-shared role ARN |
| `ecs_cluster_name` | `ROSA_BOUNDARY_ECS_CLUSTER_NAME` | ECS cluster name |
| `efs_filesystem_id` | `ROSA_BOUNDARY_EFS_FILESYSTEM_ID` | EFS filesystem ID (required for `investigation close`) |
| `aws_region` | `ROSA_BOUNDARY_AWS_REGION` | AWS region |

---

## 6. Operator Quick Reference

Use the [investigation workflow](../runbooks/investigation-workflow.md) for an executable runbook. Set `ACCOUNT_ID`, `BOUNDARY_REGION`, `TARGET_CLUSTER_ID`, `INVESTIGATION_ID`, and the returned `SESSION_ID` to approved values before using the illustrative commands below. Never paste literal placeholder strings into a live command.

### Initial Setup

```bash
# Create a named deployment profile; confirm the approved account and region first
rosa-boundary config init --name personal-dev --account-id "$ACCOUNT_ID" --region "$BOUNDARY_REGION"

# Inspect saved, non-secret settings (not the token cache)
rosa-boundary config get --profile personal-dev
```

### Standard Investigation Workflow

```bash
# 1. Login (opens browser for Keycloak PKCE)
rosa-boundary login

# 2. Start a task and connect immediately
rosa-boundary --profile personal-dev session create "$TARGET_CLUSTER_ID" \
  --investigation-id "$INVESTIGATION_ID"

# 2b. Or start without connecting (prints the session ID; JSON output also includes task_arn)
rosa-boundary --profile personal-dev session create "$TARGET_CLUSTER_ID" \
  --investigation-id "$INVESTIGATION_ID" --no-connect

# 3. List running tasks
rosa-boundary --profile personal-dev session list

# 4. Reconnect to a running task
rosa-boundary --profile personal-dev session join "$SESSION_ID"

# 5. Stop a single task
rosa-boundary --profile personal-dev session close "$SESSION_ID" --wait

# 6. Close the investigation completely
#    (preview, confirm the request, then wait for verified cleanup)
rosa-boundary --profile personal-dev investigation close "$TARGET_CLUSTER_ID" "$INVESTIGATION_ID" --dry-run
rosa-boundary --profile personal-dev investigation close "$TARGET_CLUSTER_ID" "$INVESTIGATION_ID" --wait
```

### Custom Options

```bash
# Extended task timeout (oc is supplied by the image)
rosa-boundary --profile personal-dev session create "$TARGET_CLUSTER_ID" \
  --investigation-id "$INVESTIGATION_ID" \
  --session-timeout 2h

# Create the EFS access point only (no task — useful for pre-staging)
rosa-boundary --profile personal-dev investigation create "$TARGET_CLUSTER_ID" \
  --investigation-id "$INVESTIGATION_ID"

# Connect to a specific container only when that sidecar is deployed/enabled
rosa-boundary --profile personal-dev session join "$SESSION_ID" --container kube-proxy

# A custom command still uses an interactive ECS Exec terminal
rosa-boundary --profile personal-dev session join "$SESSION_ID" --command "oc get nodes"
```

### Infrastructure Operations

```bash
cd deploy/regional

# Plan/apply Terraform changes
make plan
make apply          # after reviewing the regional plan

# View Terraform outputs (Lambda ARN, role ARNs, etc.)
make output

# Run LocalStack integration tests
make localstack-up
make test-localstack-fast   # skip slow ECS task launch tests
make test-localstack        # full integration; starts LocalStack, tears down with down -v
make localstack-down

# Run Lambda unit tests
make test-lambda-create-investigation
make test-lambda-reap-tasks
```

### Debugging

```bash
# Check if a task has ECS Exec enabled and is connectable
aws ecs describe-tasks \
  --cluster <cluster-name> \
  --tasks <task-arn> \
  --include TAGS

# Check deadline tag
aws ecs describe-tasks \
  --cluster <cluster-name> \
  --tasks <task-arn> \
  --include TAGS \
  --query 'tasks[0].tags[?key==`deadline`].value'

# View Lambda logs
aws logs tail /aws/lambda/<project>-<stage>-create-investigation --follow

# View reaper logs
aws logs tail /aws/lambda/<project>-<stage>-reap-tasks --follow

# View session I/O logs
aws logs tail /ecs/<project>-<stage>/ssm-sessions --follow
```

---

## Related Documents

- [Account trust and UUID allowlist changes](../../deploy/account/README.md#oidc-trust-and-uuid-allowlist-changes)
- [Investigation Workflow Runbook](../runbooks/investigation-workflow.md) — end-to-end walkthrough with troubleshooting
- [User Access Guide](../runbooks/user-access-guide.md) — onboarding guide for SREs
- [LocalStack integration tests](../testing.md#localstack-integration-tests) — integration test documentation
