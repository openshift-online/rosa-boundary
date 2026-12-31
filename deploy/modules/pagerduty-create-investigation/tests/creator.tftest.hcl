mock_provider "aws" {
  override_during = plan

  mock_data "aws_region" {
    defaults = { region = "us-east-2" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  name                       = "boundary-dev-pagerduty-create-investigation"
  filesystem_arn             = "arn:aws:elasticfilesystem:us-east-2:123456789012:file-system/fs-12345678"
  audit_bucket_arn           = "arn:aws:s3:::boundary-dev-audit"
  account_id                 = "123456789012"
  investigation_expiry_hours = 120
}

run "regional_context_seeding" {
  command = plan

  variables {
    seed_context_function_arn = "arn:aws:lambda:us-east-2:123456789012:function:boundary-dev-seed-context"
  }

  assert {
    condition     = aws_lambda_function.creator.environment[0].variables["SEED_CONTEXT_FUNCTION_NAME"] == var.seed_context_function_arn
    error_message = "The creator must dispatch to the configured regional seeder."
  }

  assert {
    condition = one([
      for statement in jsondecode(aws_iam_role_policy.creator.policy).Statement : statement.Resource
      if statement.Effect == "Allow" && contains(flatten([statement.Action]), "lambda:InvokeFunction")
    ]) == var.seed_context_function_arn
    error_message = "Only the configured seed function may be invoked."
  }
}

run "private_investigation_creator" {
  command = plan

  assert {
    condition = (
      one(aws_lambda_function.creator.layers) == "arn:aws:lambda:us-east-2:017000801446:layer:AWSLambdaPowertoolsPythonV3-python314-x86_64:44" &&
      aws_lambda_function.creator.handler == "handler.lambda_handler" &&
      aws_lambda_function.creator.reserved_concurrent_executions == 1 &&
      endswith(aws_iam_role.creator.name, "-us-east-2") &&
      aws_cloudwatch_log_group.creator.retention_in_days == 30 &&
      aws_lambda_function.creator.environment[0].variables == tomap({
        EFS_FILESYSTEM_ID          = "fs-12345678"
        S3_AUDIT_BUCKET            = "boundary-dev-audit"
        AWS_ACCOUNT_ID             = "123456789012"
        INVESTIGATION_EXPIRY_HOURS = "120"
      })
    )
    error_message = "Unexpected investigation handler, region, logging, or close-admission configuration."
  }

  assert {
    condition = (
      toset(flatten([for statement in jsondecode(aws_iam_role_policy.creator.policy).Statement : [statement.Action]])) == toset([
        "elasticfilesystem:DescribeAccessPoints", "elasticfilesystem:CreateAccessPoint", "elasticfilesystem:TagResource",
        "s3:ListBucket", "logs:CreateLogStream", "logs:PutLogEvents",
      ]) &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[1].Resource == var.filesystem_arn &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[1].Condition.StringLike["aws:RequestTag/PagerDutyIncidentID"] == "?*" &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[2].Resource == var.filesystem_arn &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[2].Condition.StringEquals["elasticfilesystem:CreateAction"] == "CreateAccessPoint" &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[2].Condition.StringLike["aws:RequestTag/PagerDutyIncidentID"] == "?*" &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[3].Resource == var.audit_bucket_arn &&
      toset(jsondecode(aws_iam_role_policy.creator.policy).Statement[3].Condition.StringLike["s3:prefix"]) == toset([
        "_boundary-close/requests/*/pd-*/", "_boundary-close/status/*/pd-*.json",
      ])
    )
    error_message = "Creator permissions must stay scoped to EFS creation, close listings, and logs."
  }
}
