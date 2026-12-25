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

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["150100906299"]
}

provider "tfe" {
  organization = "hp-platform-engineering"
}

module "aws_dynamic_creds" {
  source  = "app.terraform.io/hp-platform-engineering/aws-dynamic-creds/tfe"
  version = "0.0.15"

  organization     = "hp-platform-engineering"
  aws_account_name = "rosa-boundary-stage"

  role_groups = {
    default = {
      projects = {
        rosa-boundary = {
          workspace_names = [
            "rosa-boundary-stage-aws-creds",
            "rosa-boundary-stage-account",
            "rosa-boundary-stage-network",
            "rosa-boundary-stage-network-us-west-2",
            "rosa-boundary-stage-regional",
            "rosa-boundary-stage-regional-us-west-2",
          ]
        }
      }
    }

    rosa-trusted-actions = {
      projects = {
        rosa-trusted-actions = {
          workspace_names = [
            "rosa-trusted-actions-global",
            "rosa-trusted-actions-stage",
            "rosa-trusted-actions-stage-us-west-2",
          ]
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
