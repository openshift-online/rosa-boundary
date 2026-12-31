# Mocked applies use only ephemeral Terraform test state, never AWS APIs.
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_bedrock_foundation_model_agreement_offers" {
    defaults = { offers = [{ offer_id = "offer-reviewed", offer_token = "token-test" }] }
  }
}

variables {
  aws_account_id                    = "123456789012"
  aws_region                        = "us-east-1"
  legacy_policy_region              = "us-east-1"
  legacy_role_tag_region            = "us-east-1"
  bedrock_budget_tag_region         = "us-east-1"
  bedrock_monthly_budget_usd        = 1000
  bedrock_budget_notification_email = "alerts@example.com"
  keycloak_issuer_url               = "https://auth.example.com/realms/sre"
  keycloak_thumbprint               = "0000000000000000000000000000000000000000"
}

run "default_off" {
  command = plan
  plan_options { target = [aws_iam_role.analysis] }
  assert {
    condition     = length(aws_iam_role.analysis) == 0
    error_message = "No analysis identities unless a region opts in."
  }
}
run "region_and_service_isolation" {
  command = plan
  plan_options { target = [aws_iam_role.analysis] }
  variables { post_investigation_analysis_regions = ["us-east-1", "us-west-2"] }
  assert {
    condition = length(aws_iam_role.analysis) == 8 && alltrue([for key, role in aws_iam_role.analysis : (
      role.name == "rosa-boundary-dev-pia-${key}" &&
      jsondecode(role.assume_role_policy).Statement[0].Principal.Service == (endswith(key, "runtime") ? "bedrock-agentcore.amazonaws.com" : endswith(key, "scheduler") ? "scheduler.amazonaws.com" : "lambda.amazonaws.com")
    )]) && jsondecode(aws_iam_role.analysis["us-west-2-runtime"].assume_role_policy).Statement[0].Condition.ArnLike["aws:SourceArn"] == "arn:aws:bedrock-agentcore:us-west-2:123456789012:runtime/rosa_boundary_dev_analysis-*"
    error_message = "Service trust or region partition changed."
  }
}
