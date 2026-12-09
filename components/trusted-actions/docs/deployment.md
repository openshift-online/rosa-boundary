# Deployment

## Overview

Infrastructure is split into two Terraform roots that must be applied in order:

| Root         | Path                  | Scope                                                                                                      | Apply cadence    |
|--------------|-----------------------|------------------------------------------------------------------------------------------------------------|------------------|
| **global**   | `terraform/global/`   | Account-wide: IAM, Secrets Manager, ACM validation CNAME                                                   | Once per account |
| **regional** | `terraform/regional/` | One deployment per AWS region: VPC, ALB, ECS, EC2, EBS, S3 bucket, CloudWatch, Route 53 PHZ, regional ACM certificate | Once per region  |

The regional root reads IAM ARNs, the Secrets Manager ARN, and the public
hosted zone ID directly from the global workspace's Terraform state via
`terraform_remote_state`. No values need to be copied by hand. The S3 bucket
is created directly in each regional workspace — `s3_bucket_name_suffix` must
match the value set in the global workspace so its IAM wildcard ARN covers
the bucket.

### Resource ownership and multi-region fan-out

```mermaid
flowchart LR
    subgraph GLOBAL["terraform/global — apply ONCE per AWS account"]
        direction TB
        IAM["IAM roles & policies<br/>ecs_instance, task, task_execution,<br/>cwl_to_firehose, firehose_audit_logs<br/><i>(task_app / firehose policies grant S3 access<br/>via wildcard ARN ACCOUNT-ENV-SUFFIX-*)</i>"]
        SECRETS["Secrets Manager secret<br/>ocm_client_secret, ocm_token,<br/>backplane_client_secret"]
        DNSG["ACM validation CNAME<br/>(public hosted zone, optional)"]
    end
    style GLOBAL fill:#e8f0fe,stroke:#4285f4

    subgraph R1["terraform/regional — workspace #1 (us-east-1)"]
        direction TB
        NET1["VPC, subnets, IGW, NAT,<br/>route tables, security groups"]
        ALB1["ALB + listeners + target group"]
        ECS1["ECS cluster, EC2 host + EBS volume,<br/>task definition, service"]
        S31["S3 bucket<br/>ACCOUNT-ENV-SUFFIX-us-east-1"]
        AUDIT1["CloudWatch log group → Firehose<br/>→ S3 (audit-logs/)"]
        DNS1["Private Hosted Zone +<br/>regional ACM certificate"]
    end
    style R1 fill:#e6f4ea,stroke:#34a853

    subgraph R2["terraform/regional — workspace #2 (eu-central-1)<br/>same code, new HCP workspace + tfvars"]
        direction TB
        NET2["VPC, subnets, IGW, NAT,<br/>route tables, security groups"]
        ALB2["ALB + listeners + target group"]
        ECS2["ECS cluster, EC2 host + EBS volume,<br/>task definition, service"]
        S32["S3 bucket<br/>ACCOUNT-ENV-SUFFIX-eu-central-1"]
        AUDIT2["CloudWatch log group → Firehose<br/>→ S3 (audit-logs/)"]
        DNS2["Private Hosted Zone +<br/>regional ACM certificate"]
    end
    style R2 fill:#e6f4ea,stroke:#34a853

    R3["workspace #N …<br/>new region = new tfvars + HCP workspace,<br/>no global re-apply needed"]
    style R3 fill:#fef7e0,stroke:#f9ab00

    GLOBAL -. "terraform_remote_state<br/>(IAM ARNs, secret ARN)" .-> R1
    GLOBAL -. "terraform_remote_state<br/>(IAM ARNs, secret ARN)" .-> R2
    GLOBAL -. "terraform_remote_state" .-> R3
    IAM -. "wildcard ARN covers<br/>every region's bucket" .-> S31
    IAM -. "wildcard ARN covers<br/>every region's bucket" .-> S32
```

- **Blue (global)** — created once, shared by every region: IAM roles/policies,
  the app secret, and (optionally) the ACM validation CNAME.
- **Green (regional)** — created per region: networking, ALB, ECS compute, the
  region's own S3 bucket, the Firehose audit-log pipeline, and DNS/TLS.
- **Yellow** — adding region N+1 only touches `terraform/regional`: a new
  tfvars file / HCP Terraform workspace. `global` is never re-applied — its
  IAM wildcard ARN (`ACCOUNT-ENVIRONMENT-SUFFIX-*`) already covers any
  region's bucket by construction.

## Private DNS and certificate ownership

With `internal_fqdn` configured, each regional root associates its own Route 53 private hosted zone with its VPC. The same FQDN can resolve through the VPC resolver to a different internal ALB in each region. The zones have distinct IDs; there is no latency routing, cross-region DNS routing, or failover. Check VPC DNS support and hostnames when reusing a VPC. HTTPS terminates on the internal ALB; the private alias, not public DNS, directs callers to it.

In the managed TLS path, public DNS proves domain ownership via the ACM-generated validation CNAME; it does not publish the service's A record or allow public access. Standard TLS clients can use the public ACM certificate without a private CA. Regional certificates disable Certificate Transparency logging. The [global root](../terraform/global/dns.tf) uses either an existing `public_zone_id` or a new `public_zone`, not both. Its validation-anchor certificate is never attached to an ALB: it only supplies the DNS validation record, which the global workspace alone owns.

The [regional root](../terraform/regional/acm.tf) reads the zone ID from global state, checks that its `internal_fqdn` matches global, and waits for its own certificate to become `ISSUED`. ALBs need a certificate in their own region, but the same FQDN in the same AWS account can reuse the global validation CNAME across regions. If not using managed DNS validation, supply a regional `alb_certificate_arn` for HTTPS; an explicit ARN does not override the managed path when enabled.

1. **Roll out global first:** verify that the public zone is delegated and the validation CNAME resolves publicly. Then apply and verify regional workspaces in any order or in parallel; they do not write the shared CNAME.
2. **Tear down all affected regions first:** destroy global last. Keep the CNAME resolvable while any regional certificate depends on it for renewal. Monitor ACM renewal and expiry rather than assuming successful issuance proves future renewal.

See [generated deployment reference](../../../openwiki/infrastructure/trusted-actions-deployment.md#private-networking-and-dns) for the implementation.

---

## Table of Contents

1. [HCP Terraform (CI/CD)](#hcp-terraform-cicd)
2. [Local Testing](#local-testing)
3. [Verification](#verification)
4. [Adding a New Region](#adding-a-new-region)

---

## HCP Terraform (CI/CD)

The existing workspaces are managed by the Boundary repository's
[`hcp-terraform/rosa-trusted-actions/main.tf`](../../../hcp-terraform/rosa-trusted-actions/main.tf).
The meta-workspace and both workload workspaces were rebound in place from the
archived Trusted Actions repository. Inspect the current Git-managed settings
**and live HCP runs/settings** before planning or approving changes: the
cutover temporarily set `auto_apply` and `auto_apply_run_trigger` to `false`,
then [restored both to `true`](https://github.com/openshift-online/rosa-boundary/pull/517)
after successful workspace runs. Do not assume an old runbook describes
today's apply gate; the first meta cutover run auto-applied unexpectedly.

### Workspace summary

| Workspace                     | Working directory    | Must apply before       |
|-------------------------------|----------------------|-------------------------|
| `rosa-trusted-actions-global` | `components/trusted-actions/terraform/global`   | all regional workspaces |
| `rosa-trusted-actions-stage`  | `components/trusted-actions/terraform/regional` | —                       |

### Apply order

```
1. rosa-trusted-actions-global   (creates IAM, Secrets, optional CNAME)
         │
         └─ run trigger fires automatically
                  ↓
2. rosa-trusted-actions-stage    (reads global outputs via remote state)
```

The `source_workspaces` setting queues a stage run after a successful global
apply. Whether that queued run applies automatically depends on the current
`auto_apply_run_trigger` setting and effective HCP configuration. The global
workspace permits the stage workspace to read its remote state via
`remote_state_consumer_workspaces`. Review global and stage plans separately;
the meta plan alone does not establish whether AWS resources will change.

### Workspace variables

The [workspace definitions](../../../hcp-terraform/rosa-trusted-actions/main.tf)
are the source of truth for Git-managed stage variables. In particular, the
stage workspace now supplies the complete `app_config` file rather than only
individual Backplane/OCM settings. Both workspaces have AWS dynamic credential
attachments and the global workspace shares state with stage. Keep sensitive
credentials in approved sensitive variables/variable sets; never commit them
or edit the Git-managed workspace variables directly in HCP. Regional IAM
ARNs and the Secrets Manager ARN come from global remote state. The regional
workspace owns its own S3 bucket.

Stage and prod use **separate OCM service accounts and Backplane clients**. The
meta root declares only the non-secret client IDs, one pair per environment —
`ocm_client_id_stage`/`backplane_client_id_stage` and the `_prod` equivalents —
because each regional workspace's committed `app_config` embeds them. They have
no defaults, so a plan fails rather than reusing the other environment's
identity. Supply them at plan/apply time as `TF_VAR_<name>` environment
variables or with a var-file stored outside the repository.

The client **secrets** are not meta-root inputs at all. They are set as
sensitive workspace variables directly on the `*-global` workspaces, which
write them to the account's Secrets Manager secret; regional ECS task
definitions consume that secret by ARN and declare no secret variables. This
keeps the secrets out of the meta root's Terraform state as well as out of the
repository. Never put either in `terraform.auto.tfvars`, which is committed and
auto-loaded (`hcp-terraform/rosa-trusted-actions/secrets*.tfvars` is gitignored
even in that form).

---

## Local Testing

For testing against an AWS account directly (without HCP Terraform), each root
is applied with the Terraform CLI using a local state backend. The only
complication is that `terraform/regional/remote_state.tf` points to the HCP
Terraform remote backend by default. Terraform's **override file** feature
solves this without touching any source file: a gitignored
`local_override.tf` placed in `terraform/regional/` replaces the remote
backend with a local one that reads from the global state file on disk.

### Step 1 — apply global

```bash
cd terraform/global

terraform init

terraform apply \
  -var="aws_region=us-east-1" \
  -var="environment=stage" \
  -var="s3_bucket_name_suffix=rosa-trusted-actions" \
  -var="internal_fqdn=rosa-trusted-actions.internal.company.com" \
  -var="backplane_client_secret=$BACKPLANE_CLIENT_SECRET" \
  -var="ocm_client_secret=$OCM_CLIENT_SECRET" \
  -var="ocm_token=$OCM_TOKEN"
```

Or use a var-file (never commit secrets):

```hcl
# terraform/global/terraform.tfvars  (gitignored)
aws_region            = "us-east-1"
environment           = "stage"
s3_bucket_name_suffix = "rosa-trusted-actions"
internal_fqdn         = "rosa-trusted-actions.internal.company.com"
```

```hcl
# $HOME/.config/rosa-ta/secrets.tfvars  (outside the repo)
backplane_client_secret = "..."
ocm_client_secret       = "..."
ocm_token               = "..."
```

```bash
terraform apply \
  -var-file=terraform.tfvars \
  -var-file=$HOME/.config/rosa-ta/secrets.tfvars
```

### Step 2 — create the regional override file

Create this file **once** on your machine. It is gitignored and never
committed. It overrides the `data "terraform_remote_state" "global"` block in
`remote_state.tf` to use the local state file produced by Step 1 instead of
the HCP Terraform remote backend.

```hcl
# terraform/regional/local_override.tf — LOCAL TESTING ONLY. Gitignored.
data "terraform_remote_state" "global" {
  backend = "local"
  config = {
    path = "../global/terraform.tfstate"
  }
}
```

### Step 3 — apply regional

```bash
cd ../regional

terraform init

terraform apply \
  -var="aws_region=us-east-1" \
  -var="environment=stage" \
  -var="s3_bucket_name_suffix=rosa-trusted-actions" \
  -var="vpc_id=vpc-008ef33919b443f10" \
  -var='private_subnet_ids=["subnet-0042826174855e520","subnet-0f9392e3159168d6f"]' \
  -var="container_image=quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:<digest>" \
  -var="internal_fqdn=rosa-trusted-actions.internal.company.com" \
  -var='app_config=actions:
  allowed_namespaces: []
  ocm:
    base_url: https://api.stage.openshift.com
    client_id: <ocm_client_id>
  backplane:
    base_url: https://api.stage.backplane.openshift.com
    client_id: <backplane_client_id>
  roles:
    - id: SREP
      amsResource: BackplaneOsdSrepResource
'
```

Or with var-files:

```hcl
# terraform/regional/terraform.tfvars  (gitignored)
aws_region            = "us-east-1"
environment           = "stage"
s3_bucket_name_suffix = "rosa-trusted-actions"
vpc_id                = "vpc-008ef33919b443f10"
private_subnet_ids    = ["subnet-0042826174855e520", "subnet-0f9392e3159168d6f"]
container_image       = "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:<digest>"
internal_fqdn         = "rosa-trusted-actions.internal.company.com"
app_config            = <<-YAML
  actions:
    allowed_namespaces: []
  ocm:
    base_url: https://api.stage.openshift.com
    client_id: <ocm_client_id>
  backplane:
    base_url: https://api.stage.backplane.openshift.com
    client_id: <backplane_client_id>
  roles:
    - id: SREP
      amsResource: BackplaneOsdSrepResource
YAML
```


```bash
terraform apply -var-file=terraform.tfvars
```

### How the override works

Terraform processes files ending in `_override.tf` after all other files in
the directory and merges their blocks on top. A `data` block with the same
type and name as one in a regular file **completely replaces** it. The source
file `remote_state.tf` is never modified — the override exists only in the
local working copy and is gitignored.

```
remote_state.tf          →  data "terraform_remote_state" "global" { backend = "remote" ... }
local_override.tf        →  data "terraform_remote_state" "global" { backend = "local"  ... }
                                                                      ↑ wins at apply time
```

### Teardown

Destroy regional before global. In addition to the [shared certificate validation record](#private-dns-and-certificate-ownership), global owns IAM roles that regional ECS tasks depend on at runtime.

```bash
cd terraform/regional && terraform destroy -var-file=terraform.tfvars
cd ../global          && terraform destroy \
  -var-file=terraform.tfvars \
  -var-file=$HOME/.config/rosa-ta/secrets.tfvars
```

---

## Verification

```bash
# From terraform/regional/ after apply
cd terraform/regional

# Tasks running
aws ecs list-tasks \
  --cluster rosa-trusted-actions \
  --region us-east-1 \
  --query 'taskArns'

# Health check — must be run from inside the VPC (bastion, SSM session, or ECS exec)
curl $(terraform output -raw internal_fqdn)/health
# {"status":"healthy","version":"..."}

# Container logs
aws logs filter-log-events \
  --log-group-name "$(terraform output -raw cloudwatch_log_group)" \
  --region us-east-1 \
  --filter-pattern "started"
```

---

### Stage API verification

Run inside the associated stage VPC (for example through an approved bastion, SSM session or ECS Exec session). Get the current endpoint from the regional `internal_fqdn` output rather than hardcoding a hostname or VPC ID. Unlike mock auth, a real action requires a live OCM JWT, an entitled caller and, for a run, an approved target and a nonblank audit reference (such as an incident URL or ticket key). Prefer the [CLI quickstart](../README.md#quick-start) for a read-only action. For HTTP clients, discover parameters from the action catalog, then use the [OpenAPI contract](../openapi/openapi.yaml) and [generated API reference](../../../openwiki/integrations/trusted-actions-api.md) for the accepted run, polling and terminal output workflow. A successful submission is not proof the action completed; verify the final status and fetch the output separately.

For a read-only pod list, send `resource=pods`, `namespace=openshift-monitoring`, and `version=v1`. The CLI supplies `v1` for core resources for `get`, `patch`, and `delete`; raw HTTP clients must send the version explicitly. A named API group needs its actual version. OCM can resolve the target by internal ID, external ID, or display name; prefer the internal ID to identify the intended cluster unambiguously.

## Adding a New Region

1. Reuse the existing global workspace and review its output/state sharing;
   its IAM policy covers regional buckets by name. Do not create a duplicate
   global stack for each region.

2. Create a new HCP Terraform workspace entry in
   `hcp-terraform/rosa-trusted-actions/main.tf` following the
   `rosa-trusted-actions-stage` block. Set `working_directory =
   "components/trusted-actions/terraform/regional"` and provide the
   region-specific variables, including `app_config`.

3. Add the new workspace name to the global definition's
   `remote_state_consumer_workspaces` so it can read global remote state.

4. Set the new workspace's `source_workspaces` to the global workspace.

5. Review the resulting HCP plans and effective apply settings with the
   deployment owners before applying. `terraform_remote_state` then reads
   the global outputs.

For local testing of the new region, follow the [Local Testing](#local-testing)
steps with the appropriate `aws_region`, `vpc_id`, and subnet variables for
that region. The same `local_override.tf` file works unchanged — it points to
the shared `terraform/global/terraform.tfstate` regardless of which region is
being tested.

A deployment can also be confined to the clusters of particular regions,
through `actions.allowed_cluster_regions` in `app_config` (or
`ROSA_TA_ALLOWED_CLUSTER_REGIONS`). The target cluster's own OCM region is
judged against that list before authorization, for both Kubernetes and AWS
actions. It is a list rather than a single region so one deployment can serve
a group of them:

```yaml
actions:
  allowed_cluster_regions: [us-east-1, us-east-2]
```

**Every deployment leaves it unset**, including the regional roots and the HCP
workspace definitions, so actions reach clusters in every region — the way
they behaved before the setting existed. Confining a deployment is a decision
to take deliberately, not a default to inherit: the boundary applies to
Kubernetes actions as well, and those have never been region-bounded, so
turning it on denies cross-region `get`, `describe-nodes` and the rest along
with the AWS reads.

This replaced `actions.aws_allowed_regions` / `ROSA_TA_AWS_ALLOWED_REGIONS`,
which asked the same question of the same value — an AWS action's region is
always its target cluster's own — but only for AWS actions, and refused to
start when unset. A deployment that still sets the old key will start and
ignore it. Note the net effect for AWS: the old key pinned each region's
deployment to its own region, and leaving the new one unset lifts that, so a
deployment that wants the old AWS behaviour has to say
`allowed_cluster_regions: [<its region>]` and accept that Kubernetes actions
are confined too. `actions.aws_allowed_operations` is unchanged and still the
gate on AWS writes.
