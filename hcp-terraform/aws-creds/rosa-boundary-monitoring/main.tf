terraform {
  required_version = ">= 1.15, < 2.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    tfe = {
      source  = "hashicorp/tfe"
      version = "0.84.0"
    }
  }
}

locals {
  account_id        = "630584540754"
  role_name_prefix  = "hcp-tf-rosa-boundary-monitoring"
  plan_policy_name  = "rosa-boundary-monitoring-aws-creds-read"
  apply_policy_name = "rosa-boundary-monitoring-aws-creds-maintain"
}

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = [local.account_id]
}

provider "tfe" {
  organization = "hp-platform-engineering"
}

module "aws_dynamic_creds" {
  source  = "app.terraform.io/hp-platform-engineering/aws-dynamic-creds/tfe"
  version = "0.0.15"

  organization     = "hp-platform-engineering"
  aws_account_name = "rosa-boundary-monitoring"
  role_name_prefix = local.role_name_prefix

  role_groups = {
    default = {
      plan_role_policy_arns = [aws_iam_policy.read.arn]
      apply_role_policy_arns = [
        aws_iam_policy.read.arn,
        aws_iam_policy.maintain.arn,
      ]
      projects = {
        rosa-boundary = {
          workspace_names         = ["rosa-boundary-monitoring-aws-creds"]
          apply_to_all_workspaces = false
        }
      }
    }
  }
}

data "aws_caller_identity" "current" {}

output "account_id" {
  description = "AWS account ID confirmed by the provider"
  value       = data.aws_caller_identity.current.account_id
}

output "dynamic_credentials_variable_set" {
  description = "HCP Terraform variable set to attach after the local bootstrap"
  value       = module.aws_dynamic_creds.variable_set_names["default:rosa-boundary"]
}
