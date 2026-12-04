mock_provider "aws" {
  override_during = plan

  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

override_resource {
  target          = aws_cloudwatch_event_rule.triggers
  override_during = plan
  values          = { arn = "arn:aws:events:us-east-1:123456789012:rule/pagerduty/intake" }
}

override_resource {
  target          = aws_sqs_queue.intake
  override_during = plan
  values          = { arn = "arn:aws:sqs:us-east-1:123456789012:boundary-dev-pagerduty-intake" }
}

override_resource {
  target          = aws_sqs_queue.dlq
  override_during = plan
  values          = { arn = "arn:aws:sqs:us-east-1:123456789012:boundary-dev-pagerduty-intake-dlq" }
}

variables {
  name                 = "boundary-dev-pagerduty-intake"
  account_id           = "123456789012"
  event_bus_name       = "pagerduty"
  event_bus_arn        = "arn:aws:events:us-east-1:123456789012:event-bus/pagerduty"
  event_source         = "test.pagerduty"
  service_ids          = ["PSAMPLE"]
  api_base_url         = "https://api.pagerduty.com"
  token_parameter_name = "/boundary/pagerduty"
  routes               = { example = "arn:aws:lambda:us-east-2:123456789012:function:boundary-dev-creator" }
}

run "intake_defaults_to_only_its_eventbridge_rule" {
  command = plan

  assert {
    condition = (
      length(jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement) == 2 &&
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[1].Condition == {
        ArnNotEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.triggers.arn }
      }
    )
    error_message = "Without an approved operator role, only the EventBridge rule may send to intake."
  }

  assert {
    condition     = jsondecode(aws_sqs_queue.intake.redrive_policy).maxReceiveCount >= one(aws_lambda_event_source_mapping.intake.scaling_config).maximum_concurrency
    error_message = "The receive budget must cover the configured intake concurrency."
  }
}

run "only_the_approved_operator_can_redrive_through_sqs" {
  command = plan

  variables {
    redrive_operator_role_arn = "arn:aws:iam::123456789012:role/existing-operations-role"
  }

  assert {
    condition = (
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[0].Condition.ArnEquals["aws:SourceArn"] == aws_cloudwatch_event_rule.triggers.arn &&
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[1].Condition == {
        ArnNotEquals            = { "aws:SourceArn" = aws_cloudwatch_event_rule.triggers.arn }
        StringNotEqualsIfExists = { "aws:CalledViaLast" = "sqs.amazonaws.com" }
      } &&
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[2].Condition == {
        ArnNotEquals = {
          "aws:SourceArn"    = aws_cloudwatch_event_rule.triggers.arn
          "aws:PrincipalArn" = var.redrive_operator_role_arn
        }
      }
    )
    error_message = "Non-EventBridge sends must be denied unless both SQS mediation and the approved operator role are present."
  }

  assert {
    condition = (
      jsondecode(aws_sqs_queue_policy.eventbridge["dlq"].policy).Statement[1].Effect == "Deny" &&
      jsondecode(aws_sqs_queue_policy.eventbridge["dlq"].policy).Statement[1].Condition == {
        ArnNotEquals            = { "aws:SourceArn" = aws_cloudwatch_event_rule.triggers.arn }
        StringNotEqualsIfExists = { "aws:PrincipalServiceName" = "sqs.amazonaws.com" }
      }
    )
    error_message = "Direct sends to the DLQ must not bypass the intake policy during replay."
  }
}

run "redrive_operator_must_belong_to_the_intake_account" {
  command = plan

  variables {
    redrive_operator_role_arn = "arn:aws:iam::210987654321:role/existing-operations-role"
  }

  expect_failures = [aws_sqs_queue_policy.eventbridge]
}
