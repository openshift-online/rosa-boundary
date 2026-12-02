mock_provider "aws" {}
mock_provider "archive" {}

variables {
  aws_account_id       = "123456789012"
  aws_region           = "us-west-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000"]
  keycloak_issuer_url  = "https://auth.example.com/realms/test"
  keycloak_thumbprint  = "0000000000000000000000000000000000000000"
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
      arn = "arn:aws:lambda:us-west-1:123456789012:function:rosa-boundary-dev-pagerduty-create-investigation"
    }
  }

  assert {
    condition     = output.pagerduty_investigation_function_arn == "arn:aws:lambda:us-west-1:123456789012:function:rosa-boundary-dev-pagerduty-create-investigation"
    error_message = "A receiver region must expose its private investigation creator ARN without any PagerDuty settings."
  }
}
