mock_provider "aws" {
  mock_data "aws_region" { defaults = { region = "us-west-2" } }
}
mock_provider "archive" {}

variables {
  powertools_layer_revision = 7 # Mock pin only.

  aws_account_id       = "123456789012"
  aws_region           = "us-west-2"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000", "subnet-11111111111111111"]
  keycloak_issuer_url  = "https://auth.example.com/realms/test"
  required_groups      = ["test-sre"]
}

run "regional_creator_is_present_without_opt_in" {
  command = plan
  plan_options {
    target = [module.pagerduty_investigation_creator]
  }

  override_resource {
    target          = module.pagerduty_investigation_creator.aws_lambda_function.creator
    override_during = plan
    values = {
      arn = "arn:aws:lambda:us-west-2:123456789012:function:rosa-boundary-dev-pagerduty-create-investigation"
    }
  }

  assert {
    condition     = output.pagerduty_investigation_function_arn == "arn:aws:lambda:us-west-2:123456789012:function:rosa-boundary-dev-pagerduty-create-investigation"
    error_message = "A receiver region must expose its private investigation creator ARN without any PagerDuty settings."
  }
}
