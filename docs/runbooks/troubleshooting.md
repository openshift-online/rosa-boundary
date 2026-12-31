# Troubleshooting Guide

## Overview

This guide provides solutions to common issues when using Boundary with an external OIDC provider, AWS Lambda, and ECS Fargate.
Before running any command that uses `KEYCLOAK_ISSUER_URL`, set it for the
profile you are troubleshooting (see [OIDC issuer diagnostics](#oidc-issuer-diagnostics)).

## Troubleshooting Decision Tree

```mermaid
flowchart TD
    Start[Connection Failed] --> Auth{Can the CLI obtain<br/>an OIDC token?}

    Auth -->|No| KC{Can you sign in<br/>to your identity provider?}
    Auth -->|Yes| Lambda{Can you invoke<br/>Lambda function?}

    KC -->|No| KC_Fix[Check identity provider login]
    KC -->|Yes| OIDC_Fix[Fix OIDC Client Config]

    Lambda -->|No| Lambda_Fix[Fix Lambda Auth/Permissions]
    Lambda -->|Yes| AWS{Can you run<br/>aws ecs execute-command?}

    AWS -->|No| IAM_Fix[Fix IAM Role/Permissions]
    AWS -->|Yes| Success[Connection Works!]

    KC_Fix --> End[Issue Resolved]
    OIDC_Fix --> End
    Lambda_Fix --> End
    IAM_Fix --> End
    Success --> End
```

## Common Issues by Component

### 1. OIDC Sign-In Issues

#### "Invalid username or password"

**Symptoms:**
- The identity provider's login page rejects your credentials
- The browser flow never returns to the CLI callback

**Solutions:**

1. Confirm the profile points at the intended issuer and realm:
   ```bash
   ./bin/rosa-boundary config get keycloak_url
   ./bin/rosa-boundary config get keycloak_realm
   ```

2. Confirm the issuer serves OIDC discovery:
   ```bash
   curl -fsS "$KEYCLOAK_ISSUER_URL/.well-known/openid-configuration"
   ```

3. Retry `./bin/rosa-boundary login --force`. Account and password problems
   belong to the identity provider's operator — for Red Hat EmployeeIDP, the
   identity team. See [Getting Access](user-access-guide.md#getting-access).

#### "Realm not found"

**Symptoms:**
- The provider reports that the realm does not exist
- OIDC discovery returns 404

**Solutions:**

1. Compare the configured realm with the operator-supplied value:
   ```bash
   ./bin/rosa-boundary config get keycloak_realm
   ```
   The issuer is the base URL plus `/realms/<realm>`; `keycloak_url` must not
   already include the realm path.

2. Verify discovery resolves for that realm:
   ```bash
   curl -fsS "$KEYCLOAK_ISSUER_URL/.well-known/openid-configuration"
   ```

3. If discovery works for a different issuer than the one you configured, the
   CLI and the deployment disagree. Ask the deployment operator which issuer the
   Lambda and the IAM OIDC provider trust (`keycloak_issuer_url`).

#### "User not found in group"

**Symptoms:**
- Authentication succeeds but Lambda denies access
- Lambda returns "User is not a member of ... group"

**Solutions:**

1. Ask the deployment operator which groups are configured in `required_groups`.
2. Request membership upstream. EmployeeIDP group memberships are LDAP-synced and
   managed through app-interface or Rover rather than in a provider admin console;
   see [Getting Access](user-access-guide.md#getting-access). For personal dev,
   contact the administrator of the approved realm.
3. After membership propagates, force a fresh login so the new claim is in the
   token:
   ```bash
   ./bin/rosa-boundary login --force
   ```

### 2. OIDC Token Issues

#### "Token signature verification failed"

**Symptoms:**
- Lambda rejects OIDC token
- Error: "Invalid token signature"

**Solutions:**

1. Check JWKS endpoint is accessible:
   ```bash
   curl "$KEYCLOAK_ISSUER_URL/protocol/openid-connect/certs"
   ```

2. Confirm the profile's issuer and client ID match what the deployment trusts.
3. Retry with a fresh token: `./bin/rosa-boundary login --force`.

#### "Token expired"

**Symptoms:**
- "Token has expired" error from Lambda
- Old cached token

**Solutions:**

Refresh the token for the selected profile: `./bin/rosa-boundary login --force`.

#### "offline token rejected; it has expired, been revoked, or already been rotated"

**Symptoms:**
- `ROSA_BOUNDARY_OIDC_OFFLINE_TOKEN` is set and every command fails with this
  message; no browser or device prompt appears.

**Solutions:**

1. Mint a replacement: `rosa-boundary --profile <name> login
   --mint-offline-token`, approving as the account the automation runs as, and
   update the secret store.
2. If the first run after minting succeeded and the second failed, the realm or
   client has **Revoke Refresh Token** enabled, making the stored token
   single-use. Ask the realm operator to disable it for this client; re-minting
   before every run defeats the purpose, since minting needs a human.
3. Check the realm's offline session idle timeout. A token unused for longer
   than that is expired even though nothing revoked it.
4. Confirm the profile's `oidc_client_id` and `keycloak_url` match the client
   and issuer the token was minted against — an offline token is bound to both.
   An `invalid_client`-derived message naming `oidc_client_id` means they differ.

### 3. Lambda Function Issues

#### "AccessDenied" when invoking Lambda

**Symptoms:**
- AWS denies the CLI's `lambda:InvokeFunction` request.

**Solutions:**

1. Confirm the profile points to the intended Lambda and invoker role.
2. Ask the deployment operator to confirm that the invoker role grants
   `lambda:InvokeFunction` for that function in the selected region. See
   [CLI authentication](../architecture/cli-authentication.md).

#### "User is not a member of required group"

**Symptoms:**
- Lambda returns 403 with group membership error
- User authenticated but not authorized

**Solutions:**

Follow [User not found in group](#user-not-found-in-group) above.

#### "Lambda timeout" or "No response"

**Symptoms:**
- Long delay then timeout error
- No response from Lambda

**Solutions:**

1. Check Lambda logs:
   ```bash
   aws logs tail /aws/lambda/rosa-boundary-dev-create-investigation --follow
   ```

2. Verify Lambda has network access to ECS/IAM/EFS APIs
3. Check Lambda execution role permissions

When inspecting the configured `/aws/lambda/<project>-<stage>-create-investigation`
log group, correlate messages to one invocation and treat subject/user fields as
sensitive. In Logs Insights, filter on `function_request_id` and display `@timestamp, level, message`. Look for `Token validated` or `Required group not present`; the authenticated username is not part of those messages. `ECS reported task launch failures` and `Failed to launch ECS task` indicate launch errors without dumping the AWS response. The Lambda uses the shared SRE role;
there is no per-user role-creation event. For the actual outcome metric and the
limits of what it measures, see [operations metrics](../configuration/operations-metrics.md).

### 4. AWS IAM Role Issues

#### "AccessDenied" when assuming role

**Symptoms:**
- `aws sts assume-role-with-web-identity` fails
- Cannot assume returned IAM role

**Solutions:**

1. Verify OIDC provider trust relationship:
   ```bash
   aws iam get-role --role-name rosa-boundary-dev-user-<sub>
   ```

2. Check OIDC provider exists:
   ```bash
   aws iam list-open-id-connect-providers
   aws iam get-open-id-connect-provider --open-id-connect-provider-arn <arn>
   ```

3. Verify thumbprint matches Keycloak certificate

#### "AccessDenied" when executing ECS command

**Symptoms:**
- Role assumed successfully but ECS Exec fails
- "User is not authorized to perform: ecs:ExecuteCommand"

**Solutions:**

1. Check task tags match your username:
   ```bash
   aws ecs describe-tasks \
     --cluster rosa-boundary-dev \
     --tasks <task-arn> \
     --query 'tasks[0].tags'
   ```

2. Verify IAM role policy has tag-based condition:
   ```bash
   aws iam get-role-policy \
     --role-name rosa-boundary-dev-user-<sub> \
     --policy-name ExecuteCommandOnOwnedTasks
   ```

3. Ensure you're using the correct role (check `aws sts get-caller-identity`)

### 5. ECS Task Issues

#### "Task not found"

**Symptoms:**
- Task ARN returned by Lambda doesn't exist
- `aws ecs describe-tasks` returns empty

**Solutions:**

1. Verify task ARN is correct
2. Check task didn't fail to start:
   ```bash
   aws ecs describe-tasks \
     --cluster rosa-boundary-dev \
     --tasks <task-arn> \
     --query 'tasks[0].{lastStatus:lastStatus,stopCode:stopCode,stoppedReason:stoppedReason}'
   ```

3. Check CloudWatch logs for task startup errors:
   ```bash
   aws logs tail /ecs/rosa-boundary-dev --follow
   ```

#### "Task stopped unexpectedly"

**Symptoms:**
- Task was running but now stopped
- Connection dropped mid-session

**Solutions:**

1. Check stop reason:
   ```bash
   aws ecs describe-tasks \
     --cluster rosa-boundary-dev \
     --tasks <task-arn> \
     --query 'tasks[0].{stopCode:stopCode,stoppedReason:stoppedReason,exitCode:containers[0].exitCode}'
   ```

2. Check CloudWatch logs for errors
3. Verify EFS mount succeeded
4. Check for resource limits (CPU/memory)

#### "ECS Exec not enabled"

**Symptoms:**
- "Execute command failed: enable-execute-command is not enabled"

**Solutions:**

1. Verify task was launched with `--enable-execute-command`:
   ```bash
   aws ecs describe-tasks \
     --cluster rosa-boundary-dev \
     --tasks <task-arn> \
     --query 'tasks[0].enableExecuteCommand'
   ```

2. If false, this is a Lambda bug - contact administrator
3. As workaround, use manual scripts to launch task:
   ```bash
   cd deploy/regional/examples
   ./launch_task.sh <task-family>
   ```

### 6. Network and Connectivity Issues

#### "Cannot reach the OIDC issuer"

**Symptoms:**
- Timeout connecting to Keycloak
- DNS resolution fails

**Solutions:**

1. Check the issuer responds:
   ```bash
   curl -fsS "$KEYCLOAK_ISSUER_URL/.well-known/openid-configuration"
   ```

2. Verify DNS resolves for the issuer host:
   ```bash
   nslookup "$(printf '%s' "$KEYCLOAK_ISSUER_URL" | awk -F/ '{print $3}')"
   ```

3. If the host resolves but connections hang, check local egress (proxy, VPN, or
   corporate network policy) for HTTPS to that host.

#### "SSM session failed to start"

**Symptoms:**
- ECS Exec authorized but SSM connection fails
- "Failed to start session" error

**Solutions:**

1. Verify SSM agent is running in container:
   ```bash
   aws logs tail /ecs/rosa-boundary-dev --follow
   # Look for "Successfully registered with SSM"
   ```

2. Check KMS key permissions:
   ```bash
   aws kms describe-key --key-id <key-id>
   ```

3. Verify task has SSM IAM permissions

## Diagnostic Commands

### OIDC issuer diagnostics

Select the intended CLI profile first. If you use environment overrides, use
the effective base URL and realm rather than the saved values shown below.

```bash
# Show the saved base URL and realm; config get reports saved values only and
# ignores ROSA_BOUNDARY_* overrides, so compare them with your environment too
./bin/rosa-boundary config get keycloak_url
./bin/rosa-boundary config get keycloak_realm

# Derive the issuer from the base URL and realm
base_url="$(./bin/rosa-boundary config get keycloak_url)"
realm="$(./bin/rosa-boundary config get keycloak_realm)"
KEYCLOAK_ISSUER_URL="${base_url%/}/realms/$realm"

# Test OIDC endpoints of the configured issuer
curl "$KEYCLOAK_ISSUER_URL/.well-known/openid-configuration"
curl "$KEYCLOAK_ISSUER_URL/protocol/openid-connect/certs"

# Compare with the issuer AWS trusts for role assumption
aws iam list-open-id-connect-providers
```

### Lambda Diagnostics

```bash
# Get Lambda configuration
aws lambda get-function-configuration \
  --function-name rosa-boundary-dev-create-investigation

# Check Lambda logs
aws logs tail /aws/lambda/rosa-boundary-dev-create-investigation --follow
```

### IAM Diagnostics

```bash
# List OIDC providers
aws iam list-open-id-connect-providers

# Get provider details
aws iam get-open-id-connect-provider \
  --open-id-connect-provider-arn <arn>

# Get role details
aws iam get-role --role-name rosa-boundary-dev-user-<sub>

# List role policies
aws iam list-role-policies --role-name rosa-boundary-dev-user-<sub>

# Get policy document
aws iam get-role-policy \
  --role-name rosa-boundary-dev-user-<sub> \
  --policy-name ExecuteCommandOnOwnedTasks
```

### ECS Diagnostics

```bash
# List tasks
aws ecs list-tasks --cluster rosa-boundary-dev

# Describe task
aws ecs describe-tasks \
  --cluster rosa-boundary-dev \
  --tasks <task-arn>

# Get task logs
aws logs tail /ecs/rosa-boundary-dev --follow

# Check SSM session logs
aws logs tail /ecs/rosa-boundary-dev/ssm-sessions --follow

# Test ECS Exec directly
aws ecs execute-command \
  --cluster rosa-boundary-dev \
  --task <task-arn> \
  --container rosa-boundary \
  --interactive \
  --command "/bin/bash"
```

## Error Messages and Solutions

### "invalid_grant: Code not valid"

**Cause:** PKCE authorization code already used or expired

**Solution:**
```bash
./bin/rosa-boundary login --force
```

### "Unauthorized: Invalid token"

**Cause:** Token signature invalid or issuer mismatch

**Solution:**
1. Verify `KEYCLOAK_ISSUER_URL` is correct
2. Check JWKS endpoint is accessible
3. Regenerate token

### "Task definition not found"

**Cause:** Lambda failed to create task definition or it was deleted

**Solution:**
1. Check Lambda logs for errors
2. List task definitions:
   ```bash
   aws ecs list-task-definitions --family-prefix rosa-boundary-dev
   ```
3. Re-run investigation creation

### "EFS mount failed"

**Cause:** EFS access point doesn't exist or network issue

**Solution:**
1. Verify access point exists:
   ```bash
   aws efs describe-access-points \
     --file-system-id <fs-id>
   ```
2. Check security groups allow NFS (port 2049)
3. Verify subnets have EFS mount targets

### Investigation close refuses multiple EFS access points

If close dry-run reports that the investigation ID is **ambiguous**, or the close service reports **multiple access points share this workspace path**, do not retry with `--force`. Close cannot safely choose which access point (AP) to back up and remove. The recovery below is for a deployment operator who can establish that one AP served the workspace and the duplicate was unused. Never select an AP by age, name, or listing order.

1. **Confirm the target and pause new sessions.** Coordinate with the investigation owners so nobody creates or joins sessions during recovery. Select the intended Boundary profile (`PROFILE`); independently confirm your operator AWS account (`aws sts get-caller-identity`), region (`REGION`), investigation filesystem (`FS_ID`) and deployment ECS cluster (`ECS_CLUSTER`). `CLUSTER_ID` is the ROSA cluster ID, **not** the ECS cluster; `ID` is the investigation ID. If there is already a close in progress, stop and coordinate with the deployment owner.

2. **Inventory the filesystem before changing anything.** List all pages and lifecycle states, not just available APs. Record every AP matching either the workspace path or the identity tags:

   ```bash
   aws efs describe-access-points --region "$REGION" --file-system-id "$FS_ID" \
     --query 'AccessPoints[].{AP:AccessPointId,FS:FileSystemId,Owner:OwnerId,State:LifeCycleState,Path:RootDirectory.Path,Tags:Tags}' --output json
   ```

   Check each candidate's owner account, filesystem, exact path `/<cluster-id>/<investigation-id>`, and tags: `ClusterID`, `InvestigationID`, `BoundaryResource=investigation`, and `ManagedBy=rosa-boundary-lambda`. Reconcile `oidc_sub` and `username` against the known creators. A matching path with conflicting tags (or vice versa) is an ownership conflict, not evidence of an unused AP.

3. **Map tasks to APs before stopping them.** Inventory all users' affected tasks in ECS, including starting, running, stopping and recently stopped tasks. Use `aws ecs list-tasks` on the verified ECS cluster with desired status `RUNNING` and again with `STOPPED`; inspect task tags and actual status, not just desired status. For each relevant task, record the task ARN, exact task-definition ARN **including revision**, and its workspace volume:

   ```bash
   aws ecs describe-tasks --region "$REGION" --cluster "$ECS_CLUSTER" --tasks "$TASK_ARN" --include TAGS \
     --query 'tasks[].{Task:taskArn,Status:lastStatus,Definition:taskDefinitionArn,Tags:tags}'
   aws ecs describe-task-definition --region "$REGION" --task-definition "$TASK_DEF_ARN" \
     --query 'taskDefinition.volumes[?name==`sre-home`].efsVolumeConfiguration'
   ```

   The `fileSystemId` and `authorizationConfig.accessPointId` on the revision used by the working session identify the mount to **keep**. Cross-check all potentially referencing task-definition revisions, including active definitions without a current task (`aws ecs list-task-definitions`) and inactive revisions used by tasks. Inspect their EFS volumes for either AP ID; the latest family revision or an empty running-task list is not proof of non-use. If history is incomplete, another consumer may use the AP, or both IDs have references you cannot rule out, stop and escalate.

4. **Quiesce and recheck.** Have users disconnect their ECS Exec shells. Stop each affected non-stopped session individually and wait for `STOPPED`:

   ```bash
   rosa-boundary --profile "$PROFILE" session close "$SESSION_ID" --wait
   ```

   Verify session audit evidence separately; `STOPPED` does not prove sync succeeded. Refresh the task, definition and AP inventories. Proceed only if the recorded mount is unambiguous, no new work has appeared, and you can positively identify a specific unused, unreferenced duplicate. Otherwise preserve the mappings and ask the deployment owner for review; do not delete anything.

5. **Remove only the verified duplicate.** Under operator deletion authority, compare the selected `UNUSED_AP_ID` with the recorded keep ID one last time. Delete only that access point, never the filesystem, workspace directory, or mounted AP:

   ```bash
   aws efs delete-access-point --region "$REGION" --access-point-id "$UNUSED_AP_ID"
   ```

   Repeat the filesystem listing from step 2 until it succeeds and no longer lists the deleted ID. A successful delete response or a `deleting` state is not enough. If the listing does not converge to the single expected available AP, stop and escalate rather than deleting another AP.

6. **Hand cleanup back to Boundary.** Run the non-mutating plan first:

   ```bash
   rosa-boundary --profile "$PROFILE" investigation close "$CLUSTER_ID" "$ID" --dry-run
   ```

   Verify the plan names the expected filesystem and retained AP and no unexpected sessions or definitions. Only then close normally, without force:

   ```bash
   rosa-boundary --profile "$PROFILE" investigation close "$CLUSTER_ID" "$ID" --wait
   ```

   If the wait ends early, use the same close command with `--status` instead of `--wait` to inspect the recorded outcome. An accepted request is not a completed close; leave backup verification and removal of the retained AP to the close service.

## Logs Collection

### Collect full diagnostic bundle

```bash
#!/bin/bash
BUNDLE_DIR="rosa-boundary-diagnostics-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BUNDLE_DIR"

# OIDC issuer discovery metadata (no provider-side logs are available to users)
curl -sS "$KEYCLOAK_ISSUER_URL/.well-known/openid-configuration" \
  > "$BUNDLE_DIR/oidc-discovery.json"

# Lambda logs (last 1 hour)
aws logs filter-log-events \
  --log-group-name /aws/lambda/rosa-boundary-dev-create-investigation \
  --start-time $(($(date +%s) * 1000 - 3600000)) \
  > "$BUNDLE_DIR/lambda-logs.json"

# ECS logs
aws logs tail /ecs/rosa-boundary-dev --since 1h \
  > "$BUNDLE_DIR/ecs-task-logs.txt"

# Task details
aws ecs describe-tasks \
  --cluster rosa-boundary-dev \
  --tasks <task-arn> \
  > "$BUNDLE_DIR/ecs-task-details.json"

tar -czf "$BUNDLE_DIR.tar.gz" "$BUNDLE_DIR"
echo "Diagnostic bundle: $BUNDLE_DIR.tar.gz"
```

## Performance Issues

### "Slow OIDC authentication"

**Causes:**
- Network latency to the identity provider
- Slow responses from the provider itself

**Solutions:**
1. Time the discovery endpoint: `time curl -so /dev/null "$KEYCLOAK_ISSUER_URL/.well-known/openid-configuration"`
2. Check local egress (proxy or VPN) for added latency
3. Reuse the cached token rather than forcing a login on every command
4. If the provider itself is slow, raise it with the team that operates it

### "Slow Lambda invocation"

**Causes:**
- Lambda cold start
- Network latency
- IAM API throttling

**Solutions:**
1. Check Lambda duration in CloudWatch metrics
2. Increase Lambda memory if needed
3. Use provisioned concurrency for critical times

### "Slow ECS Exec connection"

**Causes:**
- SSM agent startup delay
- Network latency
- KMS key throttling

**Solutions:**
1. Wait 10-15 seconds after task reaches RUNNING
2. Check CloudWatch metrics for SSM latency
3. Use keep-alive script for long sessions

## Escalation Paths

### Identity Provider Issues
1. Confirm the issuer's discovery and JWKS endpoints respond
2. Confirm the required group/claim is present for your account
3. Contact the team that operates the provider — the identity team for Red Hat
   EmployeeIDP; this repository does not operate it

### Lambda Issues
1. Check CloudWatch Logs
2. Review Lambda execution role
3. Contact AWS support

### IAM/Permission Issues
1. Verify OIDC provider configuration
2. Review IAM role policies
3. Contact AWS administrators

### ECS/Container Issues
1. Check task definition
2. Review CloudWatch Logs
3. Test container locally with podman

## Known Limitations

1. **EFS Access Point Limit**: Maximum 10,000 access points per filesystem
2. **Token Cache Duration**: OIDC tokens cached for 4 minutes
3. **IAM Role Limit**: Soft limit of 1000 roles per account (one per user)
4. **Task Definition Limit**: 1,000,000 revisions per family (shouldn't be reached)
5. **SSM Session Limit**: 25 concurrent sessions per instance (Fargate tasks)

## Additional Resources

- [Architecture Overview](../architecture/overview.md) - OIDC issuer, claims, and provider configuration
- [External policy, reader permissions, and verification](audit-log-access.md#external-policy-reader-permissions-and-verification)
- [User Access Guide](user-access-guide.md) - End-user workflow
- [Investigation Workflow](investigation-workflow.md) - Admin workflow
