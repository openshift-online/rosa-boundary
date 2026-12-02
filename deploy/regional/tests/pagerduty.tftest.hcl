mock_provider "aws" {}

variables {
  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000"]
  keycloak_issuer_url  = "https://auth.example.com/realms/test"
  keycloak_thumbprint  = "0000000000000000000000000000000000000000"
  required_groups      = ["test-sre"]
  pagerduty_intake = {
    partner_source       = "aws.partner/pagerduty.com/example-pdwpsandbox"
    service_ids          = ["PSAMPLE"]
    token_parameter_name = "/boundary/pagerduty"
    cluster_regions      = { "example" = "us-west-1" }
    alarm_actions        = ["arn:aws:sns:us-east-1:123456789012:boundary-operators"]
  }
}

run "pagerduty_intake_is_disabled_by_default" {
  command = plan
  plan_options {
    target = [aws_cloudwatch_event_bus.pagerduty, module.pagerduty_intake]
  }
  variables {
    pagerduty_intake = null
  }

  assert {
    condition     = length(aws_cloudwatch_event_bus.pagerduty) == 0 && length(module.pagerduty_intake) == 0
    error_message = "Existing Boundary deployments must not opt in to PagerDuty intake implicitly."
  }
}

run "pagerduty_uses_its_partner_bus" {
  command = plan
  plan_options {
    target = [aws_cloudwatch_event_bus.pagerduty]
  }
  assert {
    condition = (
      aws_cloudwatch_event_bus.pagerduty[0].name == var.pagerduty_intake.partner_source &&
      aws_cloudwatch_event_bus.pagerduty[0].event_source_name == var.pagerduty_intake.partner_source
    )
    error_message = "Use the approved PagerDuty partner source, never a default or custom bus."
  }
}

run "pagerduty_intake_cannot_deploy_in_a_receiver_region" {
  command = plan
  plan_options {
    target = [aws_cloudwatch_event_bus.pagerduty]
  }
  variables {
    aws_region = "us-west-1"
  }
  expect_failures = [aws_cloudwatch_event_bus.pagerduty]
}
