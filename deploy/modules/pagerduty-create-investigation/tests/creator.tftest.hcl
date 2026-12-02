mock_provider "aws" {
  override_during = plan

  mock_data "aws_region" {
    defaults = { region = "us-west-2" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }

  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-west-2:123456789012:table/boundary-dev-pagerduty-create-investigation-ids" }
  }
}

variables {
  name                       = "boundary-dev-pagerduty-create-investigation"
  filesystem_arn             = "arn:aws:elasticfilesystem:us-west-2:123456789012:file-system/fs-12345678"
  audit_bucket_arn           = "arn:aws:s3:::boundary-dev-audit"
  account_id                 = "123456789012"
  investigation_expiry_hours = 120
}

run "private_investigation_creator" {
  command = plan

  assert {
    condition = (
      aws_lambda_function.creator.handler == "handler.lambda_handler" &&
      aws_lambda_function.creator.reserved_concurrent_executions == 1 &&
      endswith(aws_iam_role.creator.name, "-us-west-2") &&
      aws_cloudwatch_log_group.creator.retention_in_days == 30 &&
      aws_lambda_function.creator.environment[0].variables == tomap({
        EFS_FILESYSTEM_ID            = "fs-12345678"
        S3_AUDIT_BUCKET              = "boundary-dev-audit"
        AWS_ACCOUNT_ID               = "123456789012"
        INVESTIGATION_EXPIRY_HOURS   = "120"
        INVESTIGATION_BINDINGS_TABLE = "boundary-dev-pagerduty-create-investigation-ids"
      })
    )
    error_message = "Unexpected investigation handler, region, logging, or close-admission configuration."
  }

  assert {
    condition = (
      toset(flatten([for statement in jsondecode(aws_iam_role_policy.creator.policy).Statement : [statement.Action]])) == toset([
        "elasticfilesystem:DescribeAccessPoints", "elasticfilesystem:CreateAccessPoint", "elasticfilesystem:TagResource",
        "s3:ListBucket", "logs:CreateLogStream", "logs:PutLogEvents", "dynamodb:GetItem", "dynamodb:PutItem",
      ]) &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[1].Resource == var.filesystem_arn &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[1].Condition.StringEquals["aws:RequestTag/WorkspaceOrigin"] == "pagerduty" &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[1].Condition.Null["aws:RequestTag/OriginIncidentID"] == "false" &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[2].Resource == var.filesystem_arn &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[2].Condition.StringEquals["elasticfilesystem:CreateAction"] == "CreateAccessPoint" &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[3].Resource == var.audit_bucket_arn &&
      toset(jsondecode(aws_iam_role_policy.creator.policy).Statement[3].Condition.StringLike["s3:prefix"]) == toset([
        "_boundary-close/requests/*/pd-*/", "_boundary-close/status/*/pd-*.json",
      ]) &&
      jsondecode(aws_iam_role_policy.creator.policy).Statement[5].Resource == aws_dynamodb_table.investigation_bindings.arn
    )
    error_message = "Creator permissions must stay scoped to EFS creation, close listings, logs, and the ID binding table."
  }
}
