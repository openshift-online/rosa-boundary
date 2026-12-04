terraform {
  required_version = ">= 1.15, < 2.0"
  required_providers {
    tfe = {
      source  = "hashicorp/tfe"
      version = "0.84.0"
    }
  }
}

provider "tfe" {
  organization = "hp-platform-engineering"
}

module "rosa_trusted_actions" {
  source  = "app.terraform.io/hp-platform-engineering/workspaces/tfe"
  version = "0.0.23"

  organization      = "hp-platform-engineering"
  project_name      = "rosa-trusted-actions"
  meta_project_name = "meta-rosa"
  notification_url  = var.notification_url

  notification = {
    triggers = [
      "run:needs_attention",
      "run:errored",
      "assessment:check_failure",
      "assessment:drifted",
      "assessment:failed",
    ]
  }

  workspaces = {
    # ── Global workspace ───────────────────────────────────────────────────────
    # Run once per account before any regional workspace.
    # Manages: IAM, Secrets Manager, ACM validation CNAME.
    # Outputs are consumed directly by regional workspaces via terraform_remote_state.
    rosa-trusted-actions-global = {
      terraform_version      = "1.16.0"
      auto_apply             = true
      auto_apply_run_trigger = true
      working_directory      = "components/trusted-actions/terraform/global"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      variable_set_names     = ["rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds"]
      # Lets the regional workspace read this workspace's outputs via
      # terraform_remote_state — required for the regional root's
      # terraform_remote_state block to resolve ARNs/bucket names.
      remote_state_consumer_workspaces = ["rosa-trusted-actions-stage", "rosa-trusted-actions-stage-us-west-2"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "Provider region for the global workspace."
        },
        {
          key      = "environment"
          value    = "stage"
          category = "terraform"
        },
        {
          key      = "s3_bucket_name_suffix"
          value    = "rosa-trusted-actions"
          category = "terraform"
        },
        {
          key         = "public_zone",
          value       = "dev0.rosav1.devshift.net",
          category    = "terraform",
          description = "The public hosted zone to create for certificate creation"
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.dev0.rosav1.devshift.net"
          category    = "terraform"
          description = "Used only to obtain the ACM validation CNAME token. Must match all regional workspaces."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-trusted-actions"
              owner                  = "app-sre"
              service-name           = "rosa-infra"
              service-phase          = "stage"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        # public_zone_id: add when the public apex zone is available.
        # {
        #   key      = "public_zone_id"
        #   value    = "Z0123456789ABCDEF"
        #   category = "terraform"
        # },
      ]
    }

    # ── Regional workspace: us-east-1 stage ────────────────────────────────────
    # Apply after rosa-trusted-actions-global.
    # IAM ARNs and the Secrets Manager ARN are read directly from the global
    # workspace state via terraform_remote_state — no manual copying. The S3
    # bucket is created in this workspace (s3_bucket_name_suffix must match
    # the global workspace's value).
    rosa-trusted-actions-stage = {
      terraform_version      = "1.16.0"
      auto_apply             = true
      auto_apply_run_trigger = true
      working_directory      = "components/trusted-actions/terraform/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      # Queues a regional run whenever the global workspace applies
      # successfully (module-managed run trigger, resolved by name since
      # it's a sibling workspace in this same module invocation).
      source_workspaces  = ["rosa-trusted-actions-global"]
      variable_set_names = ["rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds"]
      variables = [
        {
          key         = "aws_region"
          value       = var.aws_region
          category    = "terraform"
          description = "AWS region for this deployment."
        },
        {
          key      = "environment"
          value    = "stage"
          category = "terraform"
        },
        {
          key         = "s3_bucket_name_suffix"
          value       = "rosa-trusted-actions"
          category    = "terraform"
          description = "Must match the global workspace's s3_bucket_name_suffix — used to build this region's bucket name."
        },
        {
          key      = "vpc_id"
          value    = "vpc-008ef33919b443f10"
          category = "terraform"
        },
        {
          key      = "private_subnet_ids"
          value    = jsonencode(["subnet-0042826174855e520", "subnet-0f9392e3159168d6f"])
          category = "terraform"
          hcl      = true
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:7d40ae984122aded984837e30a779b5b6cd8d0959791c10d6a7b62a721ee1f9f"
          category = "terraform"
        },
        {
          key         = "app_config"
          value       = <<-YAML
            actions:
              # allowed_cluster_regions is deliberately unset: actions reach
              # clusters in every region, as they did before the setting
              # existed. Add it (e.g. [${var.aws_region}]) only as a decision
              # to confine this deployment.
              allowed_namespaces: []
              allowed_secrets: []
            ocm:
              base_url: https://api.stage.openshift.com
              client_id: ${var.ocm_client_id}
            backplane:
              base_url: https://api.stage.backplane.openshift.com
              client_id: ${var.backplane_client_id}
            roles:
              - id: SREP
                amsResource: BackplaneOsdSrepResource
              - id: ConfigurationAnomalyDetection
                amsResource: BackplaneOsdCadResource
              - id: ROSAAiAgent
                amsResource: BackplaneOsdAiAgentResource
            workers:
              concurrency: 4
              poll_interval: 5s
              execution_timeout: 2m
          YAML
          category    = "terraform"
          description = "Complete application config file (config.yaml) uploaded to S3. The Go loader applies env-over-file precedence, so settings here must not also be env vars on the task definition."
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.dev0.rosav1.devshift.net"
          category    = "terraform"
          description = "Private FQDN — must match the value in the global workspace."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-trusted-actions"
              owner                  = "app-sre"
              service-name           = "rosa-infra"
              service-phase          = "stage"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "db_engine_version"
          value       = "16.15"
          category    = "terraform"
          description = "Aurora PostgreSQL engine version, pinned. Must match a version the regional root's default db_instance_class supports."
        },
        {
          key         = "db_instance_class"
          value       = "db.t4g.medium"
          category    = "terraform"
          description = "Aurora instance class for each cluster instance."
        },
        {
          key         = "db_bootstrap_enabled"
          value       = "true"
          category    = "terraform"
          description = "Gate the database bootstrap on apply: invokes the db-bootstrap-orchestrator Lambda, which fetches the RDS-managed master secret itself, applies the idempotent bootstrap SQL against Aurora, and fails the apply unless it succeeds. TRUE FOR THE CUTOVER: the first apply that creates the Aurora cluster must also run the bootstrap or the app role trusted_actions_app never exists and the service crash-loops. Flip to false in the apply-after (the SQL is idempotent, so a re-run is safe) — steady state must leave it false so rotation of the RDS-managed master secret never triggers bootstrap runs. While true, the ECS service desired count is db_bootstrap_desired_count."
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "150100906299.dkr.ecr.us-east-1.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:86f9d89555f97903d9188a9c5030ef8fdc926fe225640a3a1f1eca3d77c167f8"
          category    = "terraform"
          description = "ECR digest reference of the db-bootstrap-orchestrator Lambda image. Lambda pulls container images from ECR in this account/region only: the approved Konflux release (admission rosa-trusted-actions-lambda-ecr, see components/trusted-actions/docs/deployment.md) pushes the image into this account's ECR — pin the released digest here. The placeholder intentionally fails variable validation — this PR must not merge before the real digest replaces it. Must be a @sha256:… reference in every apply (the function is managed even with db_bootstrap_enabled = false); update it whenever the orchestrator changes."
        },
        {
          key         = "db_bootstrap_desired_count"
          value       = "2"
          category    = "terraform"
          description = "ECS service desired count while db_bootstrap_enabled = true. Defaults to the steady-state count so enabling the bootstrap never stops a running service; set 0 only for a greenfield deployment that must hold at zero tasks until the bootstrap is verified."
        },
        {
          key         = "hcp_apply_role_arn"
          value       = "arn:aws:iam::150100906299:role/hcp-tf-rosa-trusted-actions-apply"
          category    = "terraform"
          description = "The HCP dynamic-credential apply role for this workspace (created by hcp-terraform/aws-creds/rosa-boundary-stage). Grants the resource-based lambda:InvokeFunction permission on the db-bootstrap-orchestrator function so aws_lambda_invocation can run from HCP applies. It carries AdministratorAccess (module default), so the grant is documentation-of-intent more than a gate; keep it pinned to the exact role."
        },
      ]
    }

    # ── Regional workspace: us-west-2 stage ────────────────────────────────────
    # ROSAENG-76798: syncs TA stage topology with Boundary's two-region stage
    # (rosa-boundary-stage-regional-us-west-2). Reuses the stage global
    # workspace's IAM/Secrets outputs via terraform_remote_state, exactly like
    # the us-east-1 regional. Networking comes from Boundary's stage us-west-2
    # network (rosa-boundary-stage-network-us-west-2, vpc-0542b778bebc15361).
    rosa-trusted-actions-stage-us-west-2 = {
      terraform_version      = "1.16.0"
      auto_apply             = true
      auto_apply_run_trigger = true
      working_directory      = "components/trusted-actions/terraform/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      source_workspaces      = ["rosa-trusted-actions-global"]
      variable_set_names     = ["rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-west-2"
          category    = "terraform"
          description = "AWS region for this deployment."
        },
        {
          key      = "environment"
          value    = "stage"
          category = "terraform"
        },
        {
          key         = "s3_bucket_name_suffix"
          value       = "rosa-trusted-actions"
          category    = "terraform"
          description = "Must match the global workspace's s3_bucket_name_suffix — used to build this region's bucket name."
        },
        {
          key      = "vpc_id"
          value    = "vpc-0542b778bebc15361"
          category = "terraform"
        },
        {
          key      = "private_subnet_ids"
          value    = jsonencode(["subnet-0d5fca0e91bca08c4", "subnet-01c983035ca092c38"])
          category = "terraform"
          hcl      = true
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:7d40ae984122aded984837e30a779b5b6cd8d0959791c10d6a7b62a721ee1f9f"
          category = "terraform"
        },
        {
          key         = "app_config"
          value       = <<-YAML
            actions:
              # allowed_cluster_regions is deliberately unset: actions reach
              # clusters in every region, as they did before the setting
              # existed. Add it (e.g. [us-west-2]) only as a decision
              # to confine this deployment.
              allowed_namespaces: []
              allowed_secrets: []
            ocm:
              base_url: https://api.stage.openshift.com
              client_id: ${var.ocm_client_id}
            backplane:
              base_url: https://api.stage.backplane.openshift.com
              client_id: ${var.backplane_client_id}
            roles:
              - id: SREP
                amsResource: BackplaneOsdSrepResource
              - id: ConfigurationAnomalyDetection
                amsResource: BackplaneOsdCadResource
              - id: ROSAAiAgent
                amsResource: BackplaneOsdAiAgentResource
            workers:
              concurrency: 4
              poll_interval: 5s
              execution_timeout: 2m
          YAML
          category    = "terraform"
          description = "Complete application config file (config.yaml) uploaded to S3. The Go loader applies env-over-file precedence, so settings here must not also be env vars on the task definition."
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.dev0.rosav1.devshift.net"
          category    = "terraform"
          description = "Private FQDN — must match the value in the global workspace."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-trusted-actions"
              owner                  = "app-sre"
              service-name           = "rosa-infra"
              service-phase          = "stage"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "lambda_ecr_destination_source_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "Opt in to Terraform management of this region's Lambda ECR destination repository. The replication rule (Boundary account root, us-east-1 source) already auto-created rosa-trusted-actions/rosa-trusted-actions-lambda here via the default template (MUTABLE, no lifecycle, no scanning) on the first replicated push; setting this variable lets the apply adopt it into the managed shape: IMMUTABLE, scan-on-push, 25-image retention. The import block in ecr-lambda-destination.tf handles the existing repository; leave empty in the source region (us-east-1 regional owns nothing there — the global root does)."
        },
        {
          key         = "db_bootstrap_enabled"
          value       = "true"
          category    = "terraform"
          description = "Same cutover contract as the us-east-1 regional: the first apply that creates this region's Aurora cluster must also run the bootstrap. Flip to false in the apply-after; steady state is false."
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "150100906299.dkr.ecr.us-west-2.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:86f9d89555f97903d9188a9c5030ef8fdc926fe225640a3a1f1eca3d77c167f8"
          category    = "terraform"
          description = "ECR digest reference for this region's function. There is no release destination in this region: the image arrives via cross-region replication from the us-east-1 repository (Boundary account root's replication rule) — asynchronous, no backfill, so allow a delay after the us-east-1 release. Pin the replicated digest here; the placeholder intentionally fails variable validation until replaced."
        },
        {
          key         = "db_bootstrap_desired_count"
          value       = "2"
          category    = "terraform"
          description = "ECS service desired count while the bootstrap gate is on; matches the steady-state count so enabling the gate never stops a running service."
        },
        {
          key         = "hcp_apply_role_arn"
          value       = "arn:aws:iam::150100906299:role/hcp-tf-rosa-trusted-actions-apply"
          category    = "terraform"
          description = "Same HCP apply role as the us-east-1 regional; grants lambda:InvokeFunction on this region's db-bootstrap-orchestrator for aws_lambda_invocation from HCP applies."
        },
      ]
    }
  }
}

# ── State sharing ─────────────────────────────────────────────────────────────
# Grants the regional workspace read access to the global workspace's state
# via the module's own remote_state_consumer_workspaces field (see the global
# workspace definition above) rather than a second tfe_workspace_settings
# resource here, which would fight the module's tfe_workspace_settings.this
# for the same workspace and strand the setting on the next unrelated update.
