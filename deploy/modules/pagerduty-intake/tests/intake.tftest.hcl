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

run "intake_has_matching_layer" {
  command = plan
  assert {
    condition     = one(aws_lambda_function.intake.layers) == "arn:aws:lambda:us-east-1:017000801446:layer:AWSLambdaPowertoolsPythonV3-python311-x86_64:44" && aws_lambda_function.intake.runtime == "python3.11"
    error_message = "Intake's layer must match its qualified Python runtime."
  }
}

run "intake_accepts_only_its_eventbridge_rule" {
  command = plan

  assert {
    condition = (
      length(jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement) == 2 &&
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[0].Condition.ArnEquals["aws:SourceArn"] == aws_cloudwatch_event_rule.triggers.arn &&
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[1].Effect == "Deny" &&
      jsondecode(aws_sqs_queue_policy.eventbridge["intake"].policy).Statement[1].Condition == {
        ArnNotEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.triggers.arn }
      }
    )
    error_message = "Only the approved EventBridge rule may send to intake."
  }

  assert {
    condition     = jsondecode(aws_sqs_queue.intake.redrive_policy).maxReceiveCount >= one(aws_lambda_event_source_mapping.intake.scaling_config).maximum_concurrency
    error_message = "The receive budget must cover the configured intake concurrency."
  }
}

run "diagnostic_queue_rejects_direct_sends" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_sqs_queue_policy.eventbridge["dlq"].policy).Statement[1].Effect == "Deny" &&
      jsondecode(aws_sqs_queue_policy.eventbridge["dlq"].policy).Statement[1].Condition == {
        ArnNotEquals            = { "aws:SourceArn" = aws_cloudwatch_event_rule.triggers.arn }
        StringNotEqualsIfExists = { "aws:PrincipalServiceName" = "sqs.amazonaws.com" }
      }
    )
    error_message = "The diagnostic queue must reject direct sends, not EventBridge or SQS dead-letter delivery."
  }
}

run "both_failure_paths_feed_the_diagnostic_queue" {
  command = plan

  assert {
    condition = (
      one(aws_cloudwatch_event_target.intake.dead_letter_config).arn == aws_sqs_queue.dlq.arn &&
      jsondecode(aws_sqs_queue.intake.redrive_policy).deadLetterTargetArn == aws_sqs_queue.dlq.arn &&
      jsondecode(aws_sqs_queue_redrive_allow_policy.dlq.redrive_allow_policy).redrivePermission == "byQueue" &&
      jsondecode(aws_sqs_queue_redrive_allow_policy.dlq.redrive_allow_policy).sourceQueueArns == [aws_sqs_queue.intake.arn]
    )
    error_message = "EventBridge delivery failures and exhausted intake retries must reach the same DLQ."
  }
}
