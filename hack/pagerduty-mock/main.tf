terraform {
  required_version = ">= 1.15, < 2.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.41.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.8.1, < 3.0"
    }
  }
}

provider "aws" {
  region              = var.aws_region
  allowed_account_ids = [var.aws_account_id]
}

provider "aws" {
  alias               = "investigation"
  region              = var.investigation_region
  allowed_account_ids = [var.aws_account_id]
}

locals {
  event_source = "rosa-boundary.pagerduty-mock"
  mock_name    = "${var.name}-api"
}

data "archive_file" "mock" {
  type        = "zip"
  source_file = "${path.module}/handler.py"
  output_path = "${path.root}/.terraform/lambda/${local.mock_name}.zip"
}

resource "aws_iam_role" "mock" {
  name = local.mock_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_cloudwatch_log_group" "mock" {
  name              = "/aws/lambda/${local.mock_name}"
  retention_in_days = 1
}

resource "aws_iam_role_policy" "mock_logs" {
  name = "${local.mock_name}-logs"
  role = aws_iam_role.mock.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.mock.arn}:log-stream:*"
    }]
  })
}

resource "aws_lambda_function" "mock" {
  function_name                  = local.mock_name
  role                           = aws_iam_role.mock.arn
  runtime                        = "python3.11"
  handler                        = "handler.handler"
  filename                       = data.archive_file.mock.output_path
  source_code_hash               = data.archive_file.mock.output_base64sha256
  timeout                        = 3
  reserved_concurrent_executions = 2

  environment {
    variables = {
      CLUSTER_ID       = var.cluster_id
      INCIDENT_ID      = var.incident_id
      TOKEN_EXPIRES_AT = tostring(var.token_expires_at)
      TOKEN_SHA256     = var.token_sha256
    }
  }

  depends_on = [aws_iam_role_policy.mock_logs]
}

resource "aws_lambda_function_url" "mock" {
  function_name = aws_lambda_function.mock.function_name
  # AWS provider v6 creates InvokeFunctionUrl (auth type NONE) and
  # InvokeFunction (InvokedViaFunctionUrl=true) for this public URL.
  authorization_type = "NONE"
}

resource "aws_cloudwatch_event_bus" "mock" {
  name = "${var.name}-events"
}

module "investigation_creator" {
  source = "../../deploy/modules/pagerduty-create-investigation"

  providers = {
    aws = aws.investigation
  }

  name             = "${var.name}-create-investigation"
  account_id       = var.aws_account_id
  filesystem_arn   = var.filesystem_arn
  audit_bucket_arn = var.audit_bucket_arn
}

module "intake" {
  source = "../../deploy/modules/pagerduty-intake"

  name                 = "${var.name}-intake"
  account_id           = var.aws_account_id
  event_bus_name       = aws_cloudwatch_event_bus.mock.name
  event_bus_arn        = aws_cloudwatch_event_bus.mock.arn
  event_source         = local.event_source
  service_ids          = [var.service_id]
  api_base_url         = trimsuffix(aws_lambda_function_url.mock.function_url, "/")
  token_parameter_name = var.token_parameter_name
  routes               = { (var.cluster_id) = module.investigation_creator.function_arn }
  timeout_seconds      = 15
}
