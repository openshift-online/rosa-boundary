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

locals {
  # Populate the same client hostname in every regional workspace.
  # Regional private DNS/networking determines which TA endpoint it reaches.
  rta_server_url = "https://rosa-trusted-actions.dev0.rosav1.devshift.net"

  # Pass this same configuration to account and regional roots. Destination
  # keys drive ECR; content metadata activates S3 only after replica bootstrap.
  replication_topology = {
    stage = {
      primary_region = "us-east-1"
      destinations = {
        us-west-2 = { content = null }
      }
    }
    prod = {
      primary_region = "us-east-1"
      destinations = {
        us-west-2 = { content = null }
      }
    }
  }
}

module "rosa_boundary" {
  source  = "app.terraform.io/hp-platform-engineering/workspaces/tfe"
  version = "0.0.23"

  organization      = "hp-platform-engineering"
  project_name      = "rosa-boundary"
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
    rosa-boundary-stage-network = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/network"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names     = ["rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds"]
      variables = [
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-boundary"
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
      ]
    }

    rosa-boundary-stage-network-us-west-2 = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/network"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      auto_apply             = true
      auto_apply_run_trigger = true
      variable_set_names     = ["rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds"]
      variables = [
        {
          key      = "aws_region"
          value    = "us-west-2"
          category = "terraform"
        },
        {
          key      = "availability_zones"
          value    = "[\"us-west-2a\", \"us-west-2b\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "vpc_cidr"
          value    = "10.81.0.0/20"
          category = "terraform"
        },
        {
          key      = "public_subnet_cidrs"
          value    = "[\"10.81.0.0/24\", \"10.81.1.0/24\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "private_subnet_cidrs"
          value    = "[\"10.81.8.0/24\", \"10.81.9.0/24\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "nat_strategy"
          value    = "single"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-boundary"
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
      ]
    }

    rosa-boundary-stage-aws-creds = {
      terraform_version      = "1.16.0"
      working_directory      = "hcp-terraform/aws-creds/rosa-boundary-stage"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names = [
        "rosa-boundary-tfe-creds",
        "rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds",
      ]
      variables = []
    }

    rosa-boundary-stage-account = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/account"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      auto_apply             = true
      auto_apply_run_trigger = true
      variable_set_names     = ["rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds"]
      variables = [
        {
          # Source-only Lambda image publication pilot.
          key      = "enable_lambda_ecr_source"
          value    = "true"
          category = "terraform"
        },
        {
          # The us-west-2 destination repository is deployed. Enable filtered
          # account-owned replication after reviewing registry-wide rules.
          key      = "replication"
          value    = jsonencode(local.replication_topology.stage)
          category = "terraform"
          hcl      = true
        },
        {
          key      = "aws_account_id"
          value    = "150100906299"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = local.replication_topology.stage.primary_region
          category = "terraform"
        },
        {
          key      = "stage"
          value    = "stage"
          category = "terraform"
        },
        {
          # ROSAENG-68790: retain role names when identities move to separate account-level state.
          key      = "role_name_prefix"
          value    = "rosa-boundary-stage"
          category = "terraform"
        },
        {
          # ROSAENG-68790: retain existing policy names during the account-level resource migration.
          key      = "legacy_policy_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          # ROSAENG-68790: retain original IAM role tags in the separate account-level state.
          key      = "legacy_role_tag_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          # ROSAENG-74687 #365: allow Bedrock invocation logging from both staging regions.
          key      = "bedrock_logging_source_regions"
          value    = "[\"us-east-1\", \"us-west-2\"]"
          category = "terraform"
          hcl      = true
        },
        {
          # ROSAENG-68790: retain the budget's Region tag when moving it to account-level state.
          key      = "bedrock_budget_tag_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "bedrock_monthly_budget_usd"
          value    = "2500"
          category = "terraform"
        },
        {
          key      = "bedrock_budget_notification_email"
          value    = "rosa-boundary-access@redhat.com"
          category = "terraform"
        },
        {
          # Retain the entire approved regional manifest for account adoption.
          key      = "bedrock_model_agreements"
          value    = <<-EOT
            {
              "anthropic.claude-sonnet-5" = "offer-2ykemehpsyf7g"
              "anthropic.claude-opus-4-6-v1" = "offer-ee7a27hh4hr62"
              "anthropic.claude-opus-4-8" = "offer-wdkl4yk6s7uu4"
              "anthropic.claude-opus-5" = "offer-f3u6lgbrem3zs"
              "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-fudwqbphlos64"
              "openai.gpt-6-sol" = "offer-pycji3sz5gpcc"
              "openai.gpt-6-luna" = "offer-gmo53nkzc5or6"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "keycloak_issuer_url"
          value    = "https://auth.redhat.com/auth/realms/EmployeeIDP"
          category = "terraform"
        },
        {
          key       = "keycloak_thumbprint"
          value     = "6541cf7958127d300fe86fd7ff324e836c75b53b"
          category  = "terraform"
          sensitive = true
        },
        {
          key      = "oidc_client_id"
          value    = "rosa-boundary-sre"
          category = "terraform"
        },
        {
          key      = "oidc_session_duration"
          value    = "3600"
          category = "terraform"
        },
        {
          key      = "enable_uuid_allowlist"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "allowed_uuids"
          value    = "[\"7b5e6e92-0d75-11e7-851d-28d244ea5a6d\", \"a97b94a0-4b53-11ec-abc9-0a58ac14e8ca\", \"1e750c90-503c-11ec-bc06-0a58ac147a77\", \"9f1c4a70-a139-11e9-97cb-001a4a0a0044\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "enable_oidc_group_enforcement"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "required_oidc_role"
          value    = "ai-sd-sre"
          category = "terraform"
        },
        {
          key      = "enable_s3_replication_role"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "adopt_existing_resources"
          value    = "false"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-boundary"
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
      ]
    }

    rosa-boundary-stage-regional = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names     = ["rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds"]
      variables = [
        {
          # Powertools Python 3.41.0, Python 3.11/x86_64.
          key      = "powertools_layer_revision"
          value    = "44"
          category = "terraform"
        },
        {
          # Inactive until destination bucket/key/prefix outputs are reviewed.
          key      = "replication"
          value    = jsonencode(local.replication_topology.stage)
          category = "terraform"
          hcl      = true
        },
        {
          # Account state creates the identities; only the source Region attaches
          # prefix-scoped S3 sync --delete and SSE-KMS publishing permissions.
          key = "content_publisher_role_arns"
          value = jsonencode({
            ops-sop               = "arn:aws:iam::150100906299:role/rosa-boundary-stage-publisher-ops-sop"
            managed-notifications = "arn:aws:iam::150100906299:role/rosa-boundary-stage-publisher-managed-notifications"
            rosa-claude-plugins   = "arn:aws:iam::150100906299:role/rosa-boundary-stage-publisher-rosa-claude-plugins"
          })
          category = "terraform"
          hcl      = true
        },
        {
          # ROSAENG-68790: match the account workspace's shared IAM role prefix.
          key      = "account_role_name_prefix"
          value    = "rosa-boundary-stage"
          category = "terraform"
        },
        {
          # ROSAENG-68790: this original region retains legacy inline policy names.
          key      = "legacy_policy_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "aws_account_id"
          value    = "150100906299"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = local.replication_topology.stage.primary_region
          category = "terraform"
        },
        {
          key      = "bedrock_model_agreements"
          value    = <<-EOT
            {
              "anthropic.claude-sonnet-5" = "offer-2ykemehpsyf7g"
              "anthropic.claude-opus-4-6-v1" = "offer-ee7a27hh4hr62"
              "anthropic.claude-opus-4-8" = "offer-wdkl4yk6s7uu4"
              "anthropic.claude-opus-5" = "offer-f3u6lgbrem3zs"
              "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-fudwqbphlos64"
              "openai.gpt-6-sol" = "offer-pycji3sz5gpcc"
              "openai.gpt-6-luna" = "offer-gmo53nkzc5or6"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "claude_default_model"
          value    = "us.anthropic.claude-sonnet-5"
          category = "terraform"
        },
        {
          key      = "stage"
          value    = "stage"
          category = "terraform"
        },
        {
          key      = "bedrock_monthly_budget_usd"
          value    = "2500"
          category = "terraform"
        },
        {
          key      = "bedrock_budget_notification_email"
          value    = "rosa-boundary-access@redhat.com"
          category = "terraform"
        },
        {
          key      = "vpc_id"
          value    = "vpc-008ef33919b443f10"
          category = "terraform"
        },
        {
          key      = "subnet_ids"
          value    = "[\"subnet-0042826174855e520\", \"subnet-0f9392e3159168d6f\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "rta_server_url"
          value    = local.rta_server_url
          category = "terraform"
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:0bfe53fb42bc643abe86f2263cd22640c087b240"
          category = "terraform"
        },
        {
          key      = "keycloak_issuer_url"
          value    = "https://auth.redhat.com/auth/realms/EmployeeIDP"
          category = "terraform"
        },
        {
          key       = "keycloak_thumbprint"
          value     = "6541cf7958127d300fe86fd7ff324e836c75b53b"
          category  = "terraform"
          sensitive = true
        },
        {
          key      = "required_groups"
          value    = "[\"ai-sd-sre\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "abac_tag_key"
          value    = "uuid"
          category = "terraform"
        },
        {
          key      = "allowed_uuids"
          value    = "[\"7b5e6e92-0d75-11e7-851d-28d244ea5a6d\", \"a97b94a0-4b53-11ec-abc9-0a58ac14e8ca\", \"1e750c90-503c-11ec-bc06-0a58ac147a77\", \"9f1c4a70-a139-11e9-97cb-001a4a0a0044\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "enable_uuid_allowlist"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "enable_oidc_group_enforcement"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "required_oidc_role"
          value    = "ai-sd-sre"
          category = "terraform"
        },
        {
          key      = "lambda_package_type"
          value    = "Image"
          category = "terraform"
        },
        {
          key      = "lambda_image_tag"
          value    = "d80ae1f4747dbc6459ca9558c50753021c8f51d1"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-boundary"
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
          key      = "log_retention_days"
          value    = "90"
          category = "terraform"
        },
        {
          key      = "_deletion_approvals"
          value    = <<-EOT
            [
              {
                address    = "aws_lambda_function.create_investigation"
                expires_at = "2026-08-20T23:59:59Z"
                reason     = "ZIP Lambda replaced by container image (ROSAENG-64685)"
              },
              {
                address    = "aws_iam_role_policy_attachment.reap_investigations_lambda_vpc"
                expires_at = "2026-11-06T23:59:59Z"
                reason     = "State migration to account workspace (removed block with destroy=false, resource preserved)"
              },
              {
                address    = "aws_ecr_pull_through_cache_rule.quay[0]"
                expires_at = "2026-11-17T23:59:59Z"
                reason     = "Retire Lambda Quay cache after regional ECR cutover (ROSAENG-67186)"
              }
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
      ]
    }

    rosa-boundary-stage-regional-us-west-2 = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names     = ["rosa-boundary-rosa-boundary-stage-default-aws-dynamic-creds"]
      variables = [
        {
          # Powertools Python 3.41.0, Python 3.11/x86_64.
          key      = "powertools_layer_revision"
          value    = "44"
          category = "terraform"
        },
        {
          key      = "replication"
          value    = jsonencode(local.replication_topology.stage)
          category = "terraform"
          hcl      = true
        },
        {
          # Account root owns the ordinary source repository in us-east-1.
          key      = "lambda_ecr_destination_source_region"
          value    = local.replication_topology.stage.primary_region
          category = "terraform"
        },
        {
          # ROSAENG-68790: match the account workspace's shared IAM role prefix.
          key      = "account_role_name_prefix"
          value    = "rosa-boundary-stage"
          category = "terraform"
        },
        {
          # CRITICAL: us-east-1 (Region A) remains the sole legacy inline
          # policy owner. Region B must keep this value so its inline policies
          # take the -us-west-2 suffix instead of overwriting Region A's
          # unsuffixed names. Never designate a second legacy owner.
          key      = "legacy_policy_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "aws_account_id"
          value    = "150100906299"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = "us-west-2"
          category = "terraform"
        },
        {
          key      = "bedrock_model_agreements"
          value    = <<-EOT
            {
              "anthropic.claude-sonnet-5" = "offer-2ykemehpsyf7g"
              "anthropic.claude-opus-4-6-v1" = "offer-ee7a27hh4hr62"
              "anthropic.claude-opus-4-8" = "offer-wdkl4yk6s7uu4"
              "anthropic.claude-opus-5" = "offer-f3u6lgbrem3zs"
              "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-fudwqbphlos64"
              "openai.gpt-6-sol" = "offer-pycji3sz5gpcc"
              "openai.gpt-6-luna" = "offer-gmo53nkzc5or6"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "claude_default_model"
          value    = "us.anthropic.claude-sonnet-5"
          category = "terraform"
        },
        {
          key      = "stage"
          value    = "stage"
          category = "terraform"
        },
        {
          key      = "bedrock_monthly_budget_usd"
          value    = "2500"
          category = "terraform"
        },
        {
          key      = "bedrock_budget_notification_email"
          value    = "rosa-boundary-access@redhat.com"
          category = "terraform"
        },
        {
          # Network B (T2-PR2) deployed VPC in us-west-2.
          key      = "vpc_id"
          value    = "vpc-0542b778bebc15361"
          category = "terraform"
        },
        {
          # Network B (T2-PR2) deployed private subnets in us-west-2a/us-west-2b.
          key      = "subnet_ids"
          value    = "[\"subnet-0d5fca0e91bca08c4\", \"subnet-01c983035ca092c38\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "rta_server_url"
          value    = local.rta_server_url
          category = "terraform"
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:0bfe53fb42bc643abe86f2263cd22640c087b240"
          category = "terraform"
        },
        {
          key      = "keycloak_issuer_url"
          value    = "https://auth.redhat.com/auth/realms/EmployeeIDP"
          category = "terraform"
        },
        {
          key       = "keycloak_thumbprint"
          value     = "6541cf7958127d300fe86fd7ff324e836c75b53b"
          category  = "terraform"
          sensitive = true
        },
        {
          key      = "required_groups"
          value    = "[\"ai-sd-sre\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "abac_tag_key"
          value    = "uuid"
          category = "terraform"
        },
        {
          key      = "allowed_uuids"
          value    = "[\"7b5e6e92-0d75-11e7-851d-28d244ea5a6d\", \"a97b94a0-4b53-11ec-abc9-0a58ac14e8ca\", \"1e750c90-503c-11ec-bc06-0a58ac147a77\", \"9f1c4a70-a139-11e9-97cb-001a4a0a0044\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "enable_uuid_allowlist"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "enable_oidc_group_enforcement"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "required_oidc_role"
          value    = "ai-sd-sre"
          category = "terraform"
        },
        {
          key      = "lambda_package_type"
          value    = "Image"
          category = "terraform"
        },
        {
          key      = "lambda_image_tag"
          value    = "d80ae1f4747dbc6459ca9558c50753021c8f51d1"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-boundary"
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
          key      = "log_retention_days"
          value    = "90"
          category = "terraform"
        },
      ]
    }

    # AWS OIDC/IAM bootstrap is complete; switch to remote execution.
    rosa-boundary-prod-aws-creds = {
      terraform_version      = "1.16.0"
      working_directory      = "hcp-terraform/aws-creds/rosa-boundary-prod"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      execution_mode         = "remote"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names = [
        "rosa-boundary-tfe-creds",
        "rosa-boundary-rosa-boundary-prod-default-aws-dynamic-creds",
      ]
      variables = []
    }

    # Inputs configured; AWS access stays gated by the aws-creds role group
    # until T3-PR5 adds this workspace to workspace_names.
    rosa-boundary-prod-account = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/account"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      execution_mode         = "remote"
      auto_apply             = true
      auto_apply_run_trigger = true
      variable_set_names     = ["rosa-boundary-rosa-boundary-prod-default-aws-dynamic-creds"]
      variables = [
        {
          # Bootstrap the ordinary production publication repository; Lambda
          # still uses the existing Quay cache until a separate cutover.
          key      = "enable_lambda_ecr_source"
          value    = "true"
          category = "terraform"
        },
        {
          # The source repository must already exist and the west destination
          # must have applied before the registry-wide rule is enabled.
          key      = "replication"
          value    = jsonencode(local.replication_topology.prod)
          category = "terraform"
          hcl      = true
        },
        {
          key      = "aws_account_id"
          value    = "514903006123"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = local.replication_topology.prod.primary_region
          category = "terraform"
        },
        {
          key      = "stage"
          value    = "prod"
          category = "terraform"
        },
        {
          key      = "role_name_prefix"
          value    = "rosa-boundary-prod"
          category = "terraform"
        },
        {
          # Must match legacy_policy_region in EVERY production regional
          # workspace: only this region keeps unsuffixed inline policy names.
          key      = "legacy_policy_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "legacy_role_tag_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          # Pre-authorizes Bedrock invocation logging from both planned
          # production regions; must include legacy_role_tag_region.
          key      = "bedrock_logging_source_regions"
          value    = "[\"us-east-1\", \"us-west-2\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "bedrock_budget_tag_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          # UNRESOLVED: carried from staging pending a production figure.
          key      = "bedrock_monthly_budget_usd"
          value    = "2500"
          category = "terraform"
        },
        {
          key      = "bedrock_budget_notification_email"
          value    = "rosa-boundary-access@redhat.com"
          category = "terraform"
        },
        {
          # Public Marketplace offer IDs; a plan-time precondition fails if any
          # is unavailable in this account.
          key      = "bedrock_model_agreements"
          value    = <<-EOT
            {
              "anthropic.claude-sonnet-5" = "offer-2ykemehpsyf7g"
              "anthropic.claude-opus-4-6-v1" = "offer-ee7a27hh4hr62"
              "anthropic.claude-opus-4-8" = "offer-wdkl4yk6s7uu4"
              "anthropic.claude-opus-5" = "offer-f3u6lgbrem3zs"
              "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-fudwqbphlos64"
              "openai.gpt-6-sol" = "offer-pycji3sz5gpcc"
              "openai.gpt-6-luna" = "offer-gmo53nkzc5or6"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "keycloak_issuer_url"
          value    = "https://auth.redhat.com/auth/realms/EmployeeIDP"
          category = "terraform"
        },
        {
          key       = "keycloak_thumbprint"
          value     = "6541cf7958127d300fe86fd7ff324e836c75b53b"
          category  = "terraform"
          sensitive = true
        },
        {
          key      = "oidc_client_id"
          value    = "rosa-boundary-sre"
          category = "terraform"
        },
        {
          key      = "oidc_session_duration"
          value    = "3600"
          category = "terraform"
        },
        {
          key      = "enable_uuid_allowlist"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "allowed_uuids"
          value    = "[\"7b5e6e92-0d75-11e7-851d-28d244ea5a6d\", \"a97b94a0-4b53-11ec-abc9-0a58ac14e8ca\", \"1e750c90-503c-11ec-bc06-0a58ac147a77\", \"9f1c4a70-a139-11e9-97cb-001a4a0a0044\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "enable_oidc_group_enforcement"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "required_oidc_role"
          value    = "ai-sd-sre"
          category = "terraform"
        },
        {
          key      = "enable_s3_replication_role"
          value    = "false"
          category = "terraform"
        },
        {
          # Greenfield account: nothing to import.
          key      = "adopt_existing_resources"
          value    = "false"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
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
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
      ]
    }

    # Region A network. Topology comes from the deploy/network root defaults
    # (10.80.0.0/20, us-east-1a/b, single NAT), matching staging Region A.
    rosa-boundary-prod-network-us-east-1 = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/network"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      execution_mode         = "remote"
      auto_apply             = true
      auto_apply_run_trigger = true
      variable_set_names     = ["rosa-boundary-rosa-boundary-prod-default-aws-dynamic-creds"]
      variables = [
        {
          # The root default is the staging account; overriding this is mandatory.
          key      = "aws_account_id"
          value    = "514903006123"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "stage"
          value    = "prod"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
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
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
      ]
    }

    # Region A regional stack. Clean deployment -- no state migration, so no
    # removed{} blocks, imports, or _deletion_approvals from the staging rollout.
    rosa-boundary-prod-regional-us-east-1 = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      execution_mode         = "remote"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names     = ["rosa-boundary-rosa-boundary-prod-default-aws-dynamic-creds"]
      variables = [
        {
          # Powertools Python 3.41.0, Python 3.11/x86_64.
          key      = "powertools_layer_revision"
          value    = "44"
          category = "terraform"
        },
        {
          # Inactive until destination bucket/key/prefix outputs are reviewed.
          key      = "replication"
          value    = jsonencode(local.replication_topology.prod)
          category = "terraform"
          hcl      = true
        },
        {
          # Account state creates the identities; only the source Region attaches
          # prefix-scoped S3 sync --delete and SSE-KMS publishing permissions.
          key = "content_publisher_role_arns"
          value = jsonencode({
            ops-sop               = "arn:aws:iam::514903006123:role/rosa-boundary-prod-publisher-ops-sop"
            managed-notifications = "arn:aws:iam::514903006123:role/rosa-boundary-prod-publisher-managed-notifications"
            rosa-claude-plugins   = "arn:aws:iam::514903006123:role/rosa-boundary-prod-publisher-rosa-claude-plugins"
          })
          category = "terraform"
          hcl      = true
        },
        {
          # Matches deploy/account regional_iam_contract.account_role_name_prefix.
          key      = "account_role_name_prefix"
          value    = "rosa-boundary-prod"
          category = "terraform"
        },
        {
          # Region A owns the unsuffixed inline policy names. Every other
          # production region must keep this same value so its policies take a
          # -<aws_region> suffix instead of overwriting Region A's.
          key      = "legacy_policy_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "aws_account_id"
          value    = "514903006123"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = local.replication_topology.prod.primary_region
          category = "terraform"
        },
        {
          # Validation input only: regional asserts claude_default_model resolves
          # to a subscribed model. The agreements themselves are account-owned.
          key      = "bedrock_model_agreements"
          value    = <<-EOT
            {
              "anthropic.claude-sonnet-5" = "offer-2ykemehpsyf7g"
              "anthropic.claude-opus-4-6-v1" = "offer-ee7a27hh4hr62"
              "anthropic.claude-opus-4-8" = "offer-wdkl4yk6s7uu4"
              "anthropic.claude-opus-5" = "offer-f3u6lgbrem3zs"
              "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-fudwqbphlos64"
              "openai.gpt-6-sol" = "offer-pycji3sz5gpcc"
              "openai.gpt-6-luna" = "offer-gmo53nkzc5or6"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "claude_default_model"
          value    = "us.anthropic.claude-sonnet-5"
          category = "terraform"
        },
        {
          # Root default is "dev"; overriding drives rosa-boundary-prod-* naming.
          key      = "stage"
          value    = "prod"
          category = "terraform"
        },
        {
          # T3-PR6 (#408) network apply output.
          key      = "vpc_id"
          value    = "vpc-0f7b78f35f6edd98b"
          category = "terraform"
        },
        {
          # T3-PR6 (#408) PRIVATE subnets in us-east-1a/us-east-1b.
          key      = "subnet_ids"
          value    = "[\"subnet-07b28f6e5fb8d80c6\", \"subnet-0af708edfc074a605\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "rta_server_url"
          value    = local.rta_server_url
          category = "terraform"
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:5b4fe743aad668fb6f007c7dfe4cba90501c0be5"
          category = "terraform"
        },
        {
          key      = "keycloak_issuer_url"
          value    = "https://auth.redhat.com/auth/realms/EmployeeIDP"
          category = "terraform"
        },
        {
          key       = "keycloak_thumbprint"
          value     = "6541cf7958127d300fe86fd7ff324e836c75b53b"
          category  = "terraform"
          sensitive = true
        },
        {
          key      = "required_groups"
          value    = "[\"ai-sd-sre\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "abac_tag_key"
          value    = "uuid"
          category = "terraform"
        },
        {
          # allowed_uuids intentionally unset: the allowlist is disabled, so no
          # UUID values are carried into production.
          key      = "enable_uuid_allowlist"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "enable_oidc_group_enforcement"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "required_oidc_role"
          value    = "ai-sd-sre"
          category = "terraform"
        },
        {
          # Image packaging is required for HCP Terraform remote execution.
          key      = "lambda_package_type"
          value    = "Image"
          category = "terraform"
        },
        {
          key      = "lambda_image_tag"
          value    = "5b4fe743aad668fb6f007c7dfe4cba90501c0be5"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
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
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "log_retention_days"
          value    = "90"
          category = "terraform"
        },
      ]
    }

    # Region B network. Every topology input is explicit here: the
    # deploy/network root defaults describe Region A (10.80.0.0/20, us-east-1).
    rosa-boundary-prod-network-us-west-2 = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/network"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      execution_mode         = "remote"
      auto_apply             = true
      auto_apply_run_trigger = true
      variable_set_names     = ["rosa-boundary-rosa-boundary-prod-default-aws-dynamic-creds"]
      variables = [
        {
          # The root default is the staging account; overriding this is mandatory.
          key      = "aws_account_id"
          value    = "514903006123"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = "us-west-2"
          category = "terraform"
        },
        {
          key      = "stage"
          value    = "prod"
          category = "terraform"
        },
        {
          key      = "availability_zones"
          value    = "[\"us-west-2a\", \"us-west-2b\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "vpc_cidr"
          value    = "10.81.0.0/20"
          category = "terraform"
        },
        {
          key      = "public_subnet_cidrs"
          value    = "[\"10.81.0.0/24\", \"10.81.1.0/24\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "private_subnet_cidrs"
          value    = "[\"10.81.8.0/24\", \"10.81.9.0/24\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "nat_strategy"
          value    = "single"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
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
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
      ]
    }

    # Production Region B regional workspace (us-west-2).
    rosa-boundary-prod-regional-us-west-2 = {
      terraform_version      = "1.16.0"
      working_directory      = "deploy/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      execution_mode         = "remote"
      auto_apply             = false
      auto_apply_run_trigger = false
      variable_set_names     = ["rosa-boundary-rosa-boundary-prod-default-aws-dynamic-creds"]
      variables = [
        {
          # Powertools Python 3.41.0, Python 3.11/x86_64.
          key      = "powertools_layer_revision"
          value    = "44"
          category = "terraform"
        },
        {
          key      = "replication"
          value    = jsonencode(local.replication_topology.prod)
          category = "terraform"
          hcl      = true
        },
        {
          # Account workspace owns the source repository in us-east-1. Create
          # this destination before enabling account-wide replication.
          key      = "lambda_ecr_destination_source_region"
          value    = local.replication_topology.prod.primary_region
          category = "terraform"
        },
        {
          # Matches deploy/account regional_iam_contract.account_role_name_prefix.
          key      = "account_role_name_prefix"
          value    = "rosa-boundary-prod"
          category = "terraform"
        },
        {
          # Keep us-east-1 as the legacy policy region so Region B uses
          # region-suffixed IAM inline policies without conflicting with Region A.
          key      = "legacy_policy_region"
          value    = "us-east-1"
          category = "terraform"
        },
        {
          key      = "aws_account_id"
          value    = "514903006123"
          category = "terraform"
        },
        {
          key      = "aws_region"
          value    = "us-west-2"
          category = "terraform"
        },
        {
          # Validation input only: regional asserts claude_default_model resolves
          # to a subscribed model. The agreements themselves are account-owned.
          key      = "bedrock_model_agreements"
          value    = <<-EOT
            {
              "anthropic.claude-sonnet-5" = "offer-2ykemehpsyf7g"
              "anthropic.claude-opus-4-6-v1" = "offer-ee7a27hh4hr62"
              "anthropic.claude-opus-4-8" = "offer-wdkl4yk6s7uu4"
              "anthropic.claude-opus-5" = "offer-f3u6lgbrem3zs"
              "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-fudwqbphlos64"
              "openai.gpt-6-sol" = "offer-pycji3sz5gpcc"
              "openai.gpt-6-luna" = "offer-gmo53nkzc5or6"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          # Cross-region US inference profile; valid from us-west-2.
          key      = "claude_default_model"
          value    = "us.anthropic.claude-sonnet-5"
          category = "terraform"
        },
        {
          # Root default is "dev"; overriding drives rosa-boundary-prod-* naming.
          key      = "stage"
          value    = "prod"
          category = "terraform"
        },
        {
          # T3-PR8 (#428) network apply output.
          key      = "vpc_id"
          value    = "vpc-0090f03fd69c0d808"
          category = "terraform"
        },
        {
          # T3-PR8 (#428) PRIVATE subnets in us-west-2a/us-west-2b.
          key      = "subnet_ids"
          value    = "[\"subnet-00a1a8beebf302f1d\", \"subnet-02f15688a8ab8a8ab\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "rta_server_url"
          value    = local.rta_server_url
          category = "terraform"
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-boundary:5b4fe743aad668fb6f007c7dfe4cba90501c0be5"
          category = "terraform"
        },
        {
          key      = "keycloak_issuer_url"
          value    = "https://auth.redhat.com/auth/realms/EmployeeIDP"
          category = "terraform"
        },
        {
          key       = "keycloak_thumbprint"
          value     = "6541cf7958127d300fe86fd7ff324e836c75b53b"
          category  = "terraform"
          sensitive = true
        },
        {
          key      = "required_groups"
          value    = "[\"ai-sd-sre\"]"
          category = "terraform"
          hcl      = true
        },
        {
          key      = "abac_tag_key"
          value    = "uuid"
          category = "terraform"
        },
        {
          # allowed_uuids intentionally unset: the allowlist is disabled, so no
          # UUID values are carried into production.
          key      = "enable_uuid_allowlist"
          value    = "false"
          category = "terraform"
        },
        {
          key      = "enable_oidc_group_enforcement"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "required_oidc_role"
          value    = "ai-sd-sre"
          category = "terraform"
        },
        {
          # Production uses the Quay ECR pull-through cache; ECR destination
          # replication is not enabled.
          key      = "lambda_package_type"
          value    = "Image"
          category = "terraform"
        },
        {
          key      = "lambda_image_tag"
          value    = "5b4fe743aad668fb6f007c7dfe4cba90501c0be5"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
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
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "log_retention_days"
          value    = "90"
          category = "terraform"
        },
      ]
    }
  }
}
