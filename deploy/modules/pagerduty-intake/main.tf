terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.41.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.7.0, < 3.0"
    }
  }
}

data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  parameter_arn = "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.region}:${var.account_id}:parameter${var.token_parameter_name}"
  rule_arn      = aws_cloudwatch_event_rule.triggers.arn
}

resource "aws_cloudwatch_event_rule" "triggers" {
  name           = var.name
  event_bus_name = var.event_bus_name
  event_pattern = jsonencode({
    source        = [var.event_source]
    "detail-type" = ["PagerDuty Webhook"]
    detail = {
      event    = ["incident.trigger"]
      incident = { service = { id = sort(tolist(var.service_ids)) } }
    }
  })
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name}-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "intake" {
  name                       = var.name
  visibility_timeout_seconds = 6 * var.timeout_seconds
  sqs_managed_sse_enabled    = true
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    # Keep at least one receive per concurrent intake when a short burst hits one creator.
    maxReceiveCount = 5
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.url
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.intake.arn]
  })
}

resource "aws_sqs_queue_policy" "eventbridge" {
  for_each  = { intake = aws_sqs_queue.intake, dlq = aws_sqs_queue.dlq }
  queue_url = each.value.url
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = each.value.arn
      Condition = { ArnEquals = { "aws:SourceArn" = local.rule_arn } }
      }], each.key == "intake" ? [{
      # A same-account IAM grant otherwise lets callers bypass EventBridge.
      Effect    = "Deny"
      Principal = "*"
      Action    = "sqs:SendMessage"
      Resource  = each.value.arn
      Condition = merge(
        { ArnNotEquals = { "aws:SourceArn" = local.rule_arn } },
        var.redrive_operator_role_arn == null ? {} : {
          StringNotEqualsIfExists = { "aws:CalledViaLast" = "sqs.amazonaws.com" }
        }
      )
      }] : [], each.key == "intake" && var.redrive_operator_role_arn != null ? [{
      # An SQS-mediated request still needs to come from the approved operator role.
      Effect    = "Deny"
      Principal = "*"
      Action    = "sqs:SendMessage"
      Resource  = each.value.arn
      Condition = {
        ArnNotEquals = {
          "aws:SourceArn"    = local.rule_arn
          "aws:PrincipalArn" = var.redrive_operator_role_arn
        }
      }
      }] : [], each.key == "dlq" && var.redrive_operator_role_arn != null ? [{
      # Direct writes to the DLQ must not become trusted input during replay.
      Effect    = "Deny"
      Principal = "*"
      Action    = "sqs:SendMessage"
      Resource  = each.value.arn
      Condition = {
        ArnNotEquals            = { "aws:SourceArn" = local.rule_arn }
        StringNotEqualsIfExists = { "aws:PrincipalServiceName" = "sqs.amazonaws.com" }
      }
    }] : [])
  })

  lifecycle {
    precondition {
      condition = var.redrive_operator_role_arn == null ? true : can(regex(
        "^arn:${data.aws_partition.current.partition}:iam::${var.account_id}:role/[A-Za-z0-9_+=,.@/-]+$",
        var.redrive_operator_role_arn
      ))
      error_message = "Reuse an IAM operator role in the intake account."
    }
  }
}

resource "aws_cloudwatch_event_target" "intake" {
  event_bus_name = var.event_bus_name
  rule           = aws_cloudwatch_event_rule.triggers.name
  arn            = aws_sqs_queue.intake.arn
  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }
  depends_on = [aws_sqs_queue_policy.eventbridge]
}

resource "aws_cloudwatch_log_group" "intake" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "intake" {
  name = "${substr(var.name, 0, 32)}-${substr(sha256(var.name), 0, 8)}-${data.aws_region.current.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "intake" {
  role = aws_iam_role.intake.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.intake.arn}:log-stream:*"
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.intake.arn
      },
      {
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = local.parameter_arn
      },
      {
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = distinct(values(var.routes))
      }
    ]
  })
}

data "archive_file" "intake" {
  type        = "zip"
  source_file = "${path.module}/../../../lambda/pagerduty-intake/handler.py"
  output_path = "${path.root}/.terraform/${var.name}.zip"
}

resource "aws_lambda_function" "intake" {
  function_name    = var.name
  role             = aws_iam_role.intake.arn
  filename         = data.archive_file.intake.output_path
  source_code_hash = data.archive_file.intake.output_base64sha256
  runtime          = "python3.11"
  handler          = "handler.lambda_handler"
  timeout          = var.timeout_seconds
  memory_size      = 256

  environment {
    variables = {
      EVENT_SOURCE    = var.event_source
      SERVICE_IDS     = jsonencode(sort(tolist(var.service_ids)))
      API_BASE_URL    = var.api_base_url
      TOKEN_PARAMETER = var.token_parameter_name
      ROUTES          = jsonencode(var.routes)
    }
  }

  lifecycle {
    precondition {
      condition = alltrue([
        for arn in values(var.routes) :
        can(regex("^arn:${data.aws_partition.current.partition}:lambda:[a-z0-9-]+:${var.account_id}:function:[a-zA-Z0-9_-]+$", arn))
      ])
      error_message = "Workspace destinations must be unqualified Lambda ARNs in the Boundary account."
    }
    precondition {
      condition     = startswith(var.event_bus_arn, "arn:${data.aws_partition.current.partition}:events:${data.aws_region.current.region}:${var.account_id}:event-bus/") && endswith(var.event_bus_arn, "/${var.event_bus_name}")
      error_message = "Use an event bus in the intake account and region."
    }
    precondition {
      # shortcut: the reviewed allowlist fits in Lambda env vars, move it to a config store if it outgrows them.
      condition     = length(jsonencode(var.routes)) + length(jsonencode(var.service_ids)) + length(var.token_parameter_name) + length(var.event_source) + length(var.api_base_url) < 3800
      error_message = "The intake allowlist and API settings must fit in Lambda's 4 KiB environment."
    }
  }
  depends_on = [aws_iam_role_policy.intake]
}

resource "aws_lambda_event_source_mapping" "intake" {
  event_source_arn        = aws_sqs_queue.intake.arn
  function_name           = aws_lambda_function.intake.arn
  batch_size              = 1
  enabled                 = !var.paused
  function_response_types = ["ReportBatchItemFailures"]
  scaling_config {
    maximum_concurrency = 5
  }
}
