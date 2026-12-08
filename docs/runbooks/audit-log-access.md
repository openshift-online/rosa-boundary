# Audit Log Access for Boundary Investigations

## Overview

Use the approved S3 reader role to inspect a stopped task’s workspace upload. CloudWatch session transcripts require separate access. If you already have the role, [authenticate](#authenticate-to-aws) and [list the artifacts](#retrieve-audit-logs); otherwise request access below.

## Access Model

Audit access is controlled by the `rosa-boundary-audit-reader` IAM role, which provides:

- **Read-only S3 access** to investigation artifacts across all regions
- **No admin permissions** to the AWS account
- **Scoped to rosa-boundary buckets** following the pattern `{account-id}-rosa-boundary-{env}-*`

Available environments:
- **Stage**: Account 150100906299 (`rosa-boundary-stage`)
- **Production**: Account 514903006123 (`rosa-boundary-prod`)

## Prerequisites

1. **Kerberos ticket**: Run `kinit` to obtain a valid ticket
2. **rh-aws-saml-login**: Installed and configured (available from internal tooling)
3. **AWS CLI**: Installed for S3 operations

## Add Yourself to the Audit Reader Role

Access is granted through explicit user assignment in `app-interface`. To add yourself:

### 1. Find Your User File

User files are located at `data/teams/{team}/users/{kerberos-id}.yml` in the `app-interface` repository.

Common team directories:
- `data/teams/sd-sre/users/` — SD-SRE team members
- `data/teams/ocm/users/` — OCM team members

Example: If your Kerberos ID is `jdoe` and you're on the OCM team, your file is:
```
data/teams/ocm/users/jdoe.yml
```

### 2. Add the Role Reference

Edit your user file and add the role reference under `roles`:

```yaml
---
$schema: /access/user-1.yml
labels:
  github_username: <your-github>
name: <Your Name>
org_username: jdoe
roles:
  # ... existing roles ...
  - $ref: /teams/sd-sre/roles/rosa-boundary-audit-reader.yml
```

### 3. Create a Merge Request

```bash
cd /path/to/app-interface
git checkout -b add-audit-access-jdoe
# Make the changes to your user file
git add data/teams/ocm/users/jdoe.yml
git commit -m "Add rosa-boundary-audit-reader role to jdoe"
git push origin add-audit-access-jdoe
```

Open the MR in GitLab and wait for:
- **IC Review** approval
- **AppSRE** merge

### 4. Wait for Reconciliation

After the MR merges, `qontract-reconcile` will provision the IAM role assignments.
This typically takes a few minutes. You can test access immediately after reconciliation completes.

## Authenticate to AWS

### Stage Environment

```bash
rh-aws-saml-login rosa-boundary-stage/150100906299-rosa-boundary-audit-reader
```

### Production Environment

```bash
rh-aws-saml-login rosa-boundary-prod/514903006123-rosa-boundary-audit-reader
```

**Important**: Do **not** use the `--assume-uid` flag with these scoped roles. That flag is for
administrator access patterns and will fail with AccessDenied.

## Retrieve Audit Logs

### List Investigations for a Cluster

The examples below are read-only in AWS. Replace the sample identifiers with the approved cluster, investigation, account and region. Confirm `BUCKET` matches the regional Terraform `bucket_name` output before listing or downloading anything.

```bash
CLUSTER_ID="rosa-stage-01"
REGION="us-east-1"
ACCOUNT="150100906299"
ENV="stage"
BUCKET="${ACCOUNT}-rosa-boundary-${ENV}-${REGION}"

# List all investigations for this cluster
aws s3 ls "s3://${BUCKET}/${CLUSTER_ID}/" --region "${REGION}"
```

### List Tasks for an Investigation

```bash
INVESTIGATION_ID="INC-12345"

# List all task snapshots (grouped by date/task-id)
aws s3 ls "s3://${BUCKET}/${CLUSTER_ID}/${INVESTIGATION_ID}/" --recursive --region "${REGION}"
```

### Download Bash History

```bash
TASK_ID="14e118838eaa4780968abbb4e4bef749"
DATE="20261021"  # YYYYMMDD format

ATTEMPT="<attempt UUID from this task's audit_sync event>"
# View bash history inline only on an approved review terminal
aws s3 cp "s3://${BUCKET}/${CLUSTER_ID}/${INVESTIGATION_ID}/${DATE}/${TASK_ID}/attempts/${ATTEMPT}/workspace/.bash_history" - \
  --region "${REGION}"
```

### Download All Artifacts for an Investigation

```bash
# Only on an approved encrypted volume; restrict access to new local files.
umask 077
mkdir -p ~/audit-review/${INVESTIGATION_ID}
aws s3 sync "s3://${BUCKET}/${CLUSTER_ID}/${INVESTIGATION_ID}/" \
  ~/audit-review/${INVESTIGATION_ID}/ \
  --region "${REGION}"
```

## Artifact Structure

Investigation artifacts are stored in S3 with the following path pattern:

```
s3://{account-id}-rosa-boundary-{env}-{region}/{cluster-id}/{investigation-id}/{YYYYMMDD}/{task-id}/
```

Example:
```
s3://150100906299-rosa-boundary-stage-us-east-1/rosa-stage-01/INC-12345/20261021/14e118838eaa4780968abbb4e4bef749/
└── attempts/<attempt UUID>/
    ├── report.json
    └── workspace/
        ├── .bash_history
        ├── .profile
        └── workspace/notes.txt
```

Older images uploaded files directly under the task prefix. Neither a nonempty prefix
nor a task report alone establishes complete escrow. See the [verification and
recovery procedure](investigation-workflow.md#verify-audit-evidence).

**Note**: Credential mounts (`.config/ocm` and `.kube`) are **excluded** from S3 sync and will
not appear in audit artifacts.

## CloudWatch Session Logs

CloudWatch session logs are **not** accessible with the audit reader role. To access session logs,
you need separate CloudWatch Logs read permissions. Contact your team's AWS administrator to
request access if needed.

Session logs are stored in:
- SSM session log group: Configured per deployment
- Container log group: Configured per deployment

Obtain exact log group names from the deployment's Terraform outputs or the deployed HCP Terraform workspace; `deploy/regional/outputs.tf` defines the regional outputs.

## Retention and Security

- **Retention**: Audit artifacts follow the deployment's retention policy (consult your security team)
- **Access logs**: Confirm S3 data-event coverage with the account owner before relying on CloudTrail for object reads
- **Downloaded artifacts**: Protect local copies according to your organization's data handling policies
- **Sensitive data**: Audit logs may contain cluster identifiers, investigation IDs, and command history
  - Do not share outside authorized personnel
  - Store downloaded artifacts on encrypted volumes
  - Delete local copies when audit is complete

## External policy, reader permissions, and verification

The CLI uses direct SDK `lambda:InvokeFunction`, not a Function URL.
Organization SCPs and other external controls can deny an otherwise allowed
operation; this repository does not establish their effective live policy.
Confirm the target account's SCP permits the SDK path and the required
STS/ECS/SSM operations. Do not assume a Terraform plan proves that an OIDC
session can use them.

The SRE exec grant is not an audit-reader grant: it does not grant CloudWatch
log reads or general audit-bucket object reads. Its narrow `_boundary-close/fsap-*/*.json`
read grant is for close receipts only, not workspace artifacts. Independent `aws logs` / `aws s3`
commands require an AWS CLI and a separately authorized operator/audit-reader
identity in the correct account and Region. That identity needs scoped log,
S3 and applicable KMS access approved by the deployment operator. Do not add
long-lived credentials to the container or investigation workspace to obtain it.

The [audit bucket policy](../../deploy/regional/s3.tf) denies non-TLS access;
it is not a blanket deny of every non-task principal. Object Lock/versioning
protect retained versions but do not supply reader permissions. Cross-account
audit replication additionally requires the destination bucket, retention and
bucket policy to be configured separately. Task logging and encryption grants
are in [regional IAM](../../deploy/regional/iam.tf) and
[the exec key policy](../../deploy/regional/kms.tf), not hand-created user
policies from this guide.

## Verification and limits

For ordinary setup, follow [CLI authentication](../architecture/cli-authentication.md)
and the [user access guide](user-access-guide.md).
Review account trust, regional grants, Lambda claim checks and the close
service's authorization together. Source and policy tests describe the intended controls;
they do not prove deployed IAM, SCPs, or audit-reader access.

A real enforcement test requires separate personal-dev authorization and
known deployed artifacts. Include positive and negative group/UUID cases,
another user's exec/stop denial, and separate audit retrieval. Do not use
`aws ecs execute-command --dry-run` (there is no such option), or treat a
successful shell connection as proof of audit sync. Use the
[workflow's audit verification](investigation-workflow.md#verify-audit-evidence)
and retain evidence without tokens or credentials.

## Related Documentation

- [Investigation Workflow](investigation-workflow.md) — Creating and managing investigations
- [User Access Guide](user-access-guide.md) — Initial CLI setup and configuration
- [Account trust and UUID changes](../../deploy/account/README.md#oidc-trust-and-uuid-allowlist-changes)
