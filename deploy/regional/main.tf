terraform {
  required_version = ">= 1.15, < 2.0"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # ECS s3files_volume_configuration was introduced in 6.41.0.
      version = ">= 6.41.0, < 7.0"
    }
  }
}

provider "aws" {
  region              = var.aws_region
  allowed_account_ids = [var.aws_account_id]

  default_tags {
    tags = var.default_tags
  }

  # Tags managed outside this deployment, excluded from reconciliation.
  ignore_tags {
    keys = var.ignored_tag_keys
  }
}

# Data sources
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

# Look up route tables for provided subnets to validate outbound connectivity.
# Uses aws_route_tables (plural) to detect explicit associations per subnet,
# falling back to the VPC main route table for subnets without one.
data "aws_route_table" "main" {
  vpc_id = var.vpc_id

  filter {
    name   = "association.main"
    values = ["true"]
  }
}

data "aws_route_tables" "subnet" {
  count = length(var.subnet_ids)

  filter {
    name   = "association.subnet-id"
    values = [var.subnet_ids[count.index]]
  }
}

data "aws_route_table" "subnet" {
  count          = length(var.subnet_ids)
  route_table_id = length(data.aws_route_tables.subnet[count.index].ids) > 0 ? data.aws_route_tables.subnet[count.index].ids[0] : data.aws_route_table.main.id
}

# Validate that all subnets have outbound routing for ECR access. This applies
# to both session backends: Fargate task ENIs and EC2 container instances pull
# images and reach the ECS and SSM endpoints the same way.
check "subnet_outbound_routing" {
  assert {
    condition = alltrue([
      for rt in data.aws_route_table.subnet : anytrue([
        for route in rt.routes :
        route.cidr_block == "0.0.0.0/0" &&
        (route.nat_gateway_id != "" || route.gateway_id != "")
      ])
    ])
    error_message = "One or more subnets in subnet_ids lack a default route (0.0.0.0/0) via a NAT gateway or internet gateway. Session tasks in these subnets cannot reach ECR, on either the Fargate or the EC2 backend. Verify route table associations for each subnet."
  }
}

# Local values for naming convention
locals {
  bucket_name = "${data.aws_caller_identity.current.account_id}-${var.project}-${var.stage}-${data.aws_region.current.region}"

  common_tags = merge(var.tags, {
    Project   = var.project
    Stage     = var.stage
    Region    = data.aws_region.current.region
    ManagedBy = "Terraform"
  })
}

# Explicit, reviewed mapping from the Bedrock inference profile ID that Claude
# Code targets (ANTHROPIC_MODEL / var.claude_default_model) to its underlying
# foundation model ID (the key space of var.bedrock_model_agreements). AWS does
# not expose a static, documented contract that derives one from the other, so
# the relationship is pinned here rather than inferred by stripping a prefix.
# Scoped to the currently configured default model; add an entry when
# introducing a new default inference profile.
locals {
  claude_inference_profile_foundation_models = {
    "us.anthropic.claude-haiku-5-5"      = "anthropic.claude-haiku-5-5"
    "us.anthropic.claude-sonnet-5"       = "anthropic.claude-sonnet-5"
    "us.anthropic.claude-sonnet-5-5"     = "anthropic.claude-sonnet-5-5"
    "eu.anthropic.claude-sonnet-5-5"     = "anthropic.claude-sonnet-5-5"
    "global.anthropic.claude-sonnet-5-5" = "anthropic.claude-sonnet-5-5"
  }
}
