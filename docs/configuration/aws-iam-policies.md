# Published content IAM policies

Publisher and replication policy details are retained here for [ROSAENG-76965](https://redhat.atlassian.net/browse/ROSAENG-76965). For activation order and workspace handoff, use the [account content handoff](../../deploy/account/README.md#shared-replication-topology-and-content-handoff).

## Content publishing and replication identities

Every deployment of [`deploy/account`](../../deploy/account/README.md) creates
one publisher role per configured source repository and creates or resolves the
account's GitHub Actions OIDC provider. Publishers have no enablement flag.
A separate replication role dedicated to content buckets is also always created,
independently of the optional audit replication identity.

**These identities carry no permissions.** As with every other shared role, the
grants are owned by the regional root and arrive in a separate, later change.
An enabled role is assumable but holds no content access from this
configuration until then. Nothing in the account root references a bucket, a
KMS key or another Terraform state. This describes what the account state
declares; it is not a claim that no resource-based policy elsewhere names the
role, which only an account review can establish.

| Identity | Role name | Trusted by |
| --- | --- | --- |
| ops-sop publisher | `<prefix>-publisher-ops-sop` | GitHub Actions, `openshift/ops-sop` on `master` |
| managed-notifications publisher | `<prefix>-publisher-managed-notifications` | GitHub Actions, `openshift/managed-notifications` on `master` |
| rosa-claude-plugins publisher | `<prefix>-publisher-rosa-claude-plugins` | GitHub Actions, `openshift-online/rosa-claude-plugins` on `main` |
| content replication | `<prefix>-content-replication-role` | `s3.amazonaws.com` |

Each publisher's trust policy is a single statement:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Principal": { "Federated": "arn:aws:iam::<account-id>:oidc-provider/token.actions.githubusercontent.com" },
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:openshift/ops-sop:ref:refs/heads/master"
      }
    }
  }]
}
```

`StringEquals` with a scalar subject restricts trust to the configured repository
and default-branch subject; it does **not** restrict the triggering event to a
merge. Scheduled runs, `workflow_dispatch` and `pull_request_target` workflows
can also present a matching default-branch subject. Privileged publishing
workflows must not check out or execute untrusted PR code, and their triggers
and permissions require separate review in the source repositories.

A list of subjects, a second audience, or a subject such as
`repo:openshift/ops-sop:pull_request` would expand the accepted subjects or
audiences. This configuration cannot express them: the subject is built from a
fixed template and the inputs are validated, so colons, full refs, wildcards
and empty values are rejected before a policy is rendered.

Be precise about the operator, because it is easy to state this wrongly. Under
`StringEquals` the subject is matched literally, so a `*` inside the value is
an ordinary character and would match no token any workflow presents — such a
subject is inert, not broad. Under `StringLike`, `*` and `?` are
metacharacters; a `StringLike` condition whose value contains neither still
matches exactly one string. The risk is the combination of `StringLike` with a
value containing a metacharacter, which is why this configuration both emits
`StringEquals` and refuses to store a `*`.

Note also what validation does *not* do. It constrains the shape of each value;
it does not restrict which owner, repository or branch an operator configures.
Trust is pinned to the three agreed sources by the configured
`content_publisher_sources` — the shipped defaults — and the account tests
assert the complete rendered subject set, so an unconfigured repository or
branch is excluded by the rendered policy rather than by input validation.
Repointing a publisher at a fork or another branch is a deliberate, reviewable
configuration change.

Terraform tests assert the rendered documents; they do not exercise
AWS, so real enforcement still needs an actual `AssumeRoleWithWebIdentity` from
a publishing workflow.

The content replication role's trust is S3 service only, with no condition,
matching the existing audit replication role exactly. It is a separate identity
so content replication and audit replication never share permissions.

Consume the identities through the account outputs — `content_publisher_roles`,
`content_publisher_role_arns`, `content_replication_role_arn` and
`github_actions_oidc_provider_arn` — rather than reconstructing names. See the
[account README](../../deploy/account/README.md) for the provider create /
reference / adopt modes and the enablement order.

## Published content grants (regional)

Every `deploy/regional` deployment creates its content bucket, bootstraps the
regional AWS-managed key and attaches the shared task role's content read grant.
Publisher grants are created only for supplied publisher role ARNs in the source
Region; replication grants are created only when destinations are configured.
The identities themselves are created by `deploy/account`; the regional state
only grants them permissions, and every policy name carries the regional suffix
so one Region cannot overwrite another's.

**Publisher** (`content-publish-<key>`, one per source key, source Region only):

| Action | Resource | Why it is needed |
|---|---|---|
| `s3:ListBucket` (conditioned on `s3:prefix`) | content bucket | `aws s3 sync` enumerates the prefix |
| `s3:PutObject` | `<bucket>/<prefix>*` | covers PutObject, CreateMultipartUpload, UploadPart, CompleteMultipartUpload |
| `s3:DeleteObject` | `<bucket>/<prefix>*` | `--delete` removes objects no longer in the source |
| `s3:AbortMultipartUpload` | `<bucket>/<prefix>*` | the CLI aborts a failed multipart upload |
| `kms:GenerateDataKey` | regional `aws/s3` key | required by PutObject and CreateMultipartUpload under SSE-KMS |
| `kms:Decrypt` | regional `aws/s3` key | required by UploadPart and CompleteMultipartUpload |

Deliberately absent, each because no actual call path uses it: `s3:GetObject`
(sync compares size and last-modified time from the listing), `s3:PutObjectTagging`
(the CLI sets no tags), `kms:Encrypt` (SSE-KMS writes use GenerateDataKey), and
`kms:DescribeKey` (never called, and the `kms:ViaService` condition would deny a
direct call anyway because it does not arrive through S3).

Supplied role ARNs must be **path-less** (`arn:<partition>:iam::<account>:role/<name>`),
which is the only shape `deploy/account` emits. `PutRolePolicy` takes a role
name and role names are unique per account, so a path-qualified ARN whose
basename matched a real role would attach the policy to a role other than the
one the ARN names. Such input is rejected rather than silently normalised.

**Runtime** (`s3-content-read`, on the shared task role): `s3:ListBucket` and
`s3:GetObject` on the local Region's published prefixes plus `kms:Decrypt`. This
direction genuinely downloads and decrypts, so both are required. It has no
write action and no cross-Region ARN. The task role is shared across Regions,
so its effective permissions are the union of these regional grants; this does
not isolate task identities by Region.

**Replication** (`content-replication`, owned by the source Region): exactly the
minimal AWS-documented SSE-KMS replication set —
`s3:GetReplicationConfiguration`, `s3:ListBucket`,
`s3:GetObjectVersionForReplication`, `s3:GetObjectVersionAcl`,
`s3:ReplicateObject`, `s3:ReplicateDelete`, `kms:Decrypt` on the source key and
`kms:Encrypt` on each destination key. `kms:GenerateDataKey` is omitted: it is
needed only to replicate plaintext objects. Bucket default SSE-KMS encrypts
uploads that omit the encryption header; the policy rejects explicitly different
algorithms and SSE-C. This identity is separate from the audit
replication role, which must never carry content permissions.

KMS statements are scoped by `kms:EncryptionContext:aws:s3:arn` to the relevant
object ARNs — correct because S3 Bucket Keys are not enabled — and by
`kms:ViaService` to the S3 endpoint of each key's own Region.
