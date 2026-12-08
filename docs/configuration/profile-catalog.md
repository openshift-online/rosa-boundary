# Deployment profile catalog

Use `rosa-boundary config sync-profiles --url "$PROFILE_CATALOG_URL" --dry-run`
to preview a catalog supplied by your deployment operator. The URL must point
directly to the YAML over HTTPS; redirects, embedded credentials, queries, and
fragments are not accepted. Only use a trusted, access-controlled source:
synced profiles determine where the CLI authenticates and which AWS roles it
assumes.

For a host that requires Bearer authentication, pipe a read-only token from
your approved credential provider and add `--token-stdin`. The CLI sends the
token only to the supplied URL and does not save it. Do not pass tokens on the
command line or embed them in URLs. The command does not sign in to Boundary
or use AWS credentials.

Rerun without `--dry-run` to save. Sync leaves the active profile and local
settings alone unless you explicitly approve replacing a conflicting profile.
On a fresh installation use `config use-profile <name>` to select an active
profile. Sync never deletes profiles omitted from the catalog.

The local config records the exact source URL's fingerprint and the last
imported profile's fingerprint. Sync updates an unchanged profile from the same
URL automatically, except when the AWS account or OIDC issuer changes. A local
edit, an existing unmanaged profile with the same name, a different source URL,
or an identity change blocks the entire save. Review the `--dry-run` output,
compare the profile settings with the operator's catalog, then pass `--overwrite`
if you approve all listed changes. A different URL for the same content counts
as a different source. Older CLIs that strictly validate local config may not
read the new `managed_profiles` metadata; upgrade clients that share the file
before syncing.

## Catalog schema (version 1)

The catalog is a single YAML document with integer `version: 1` and a non-empty
`profiles` mapping. Each profile name starts with a letter or digit, followed by
letters, digits, `.`, `_`, or `-`. Unknown and duplicate keys and YAML aliases
are rejected. The keys below are required except for `ocm_url` and
`oidc_use_device_code`. If present, `ocm_url` must be a canonical approved OCM
endpoint (production, staging or integration), and `oidc_use_device_code` must
be a YAML boolean. All other fields are strings, including `account_id`; both
roles must be IAM role ARNs in that account. `keycloak_url` is the HTTPS server
base, not a realm or login endpoint. Never include credentials in a catalog.

Sanitized example:

```yaml
version: 1
profiles:
  example-stage-east:
    account_id: "123456789012"
    environment: stage
    project: rosa-boundary
    aws_region: us-east-1
    keycloak_url: https://sso.example.com/auth
    keycloak_realm: Example
    oidc_client_id: rosa-boundary-sre
    oidc_use_device_code: false
    ocm_url: https://api.stage.openshift.com
    lambda_function_name: example-create
    invoker_role_arn: arn:aws:iam::123456789012:role/example-invoker
    sre_role_arn: arn:aws:iam::123456789012:role/example-sre
    ecs_cluster_name: example-stage
    efs_filesystem_id: fs-0123456789abcdef0
```
