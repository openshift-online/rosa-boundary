# A single regional deployment exports this account's costs for ALL billing
# regions. Do not enable another collector in each charged region.
data "aws_iam_role" "cost_metrics" {
  count = var.enable_cost_metrics ? 1 : 0
  name  = "${local.account_role_name_prefix}-cost-metrics"
}

resource "aws_cloudwatch_log_group" "cost_metrics" {
  count             = var.enable_cost_metrics ? 1 : 0
  name              = "/aws/lambda/${var.project}-${var.stage}-cost-metrics"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_iam_role_policy" "cost_metrics" {
  count = var.enable_cost_metrics ? 1 : 0
  name  = "cost-metrics${local.regional_policy_suffix}"
  role  = data.aws_iam_role.cost_metrics[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # GetCostAndUsage does not support resource-level permissions. The
        # application additionally filters to its own linked account ID.
        Effect = "Allow", Action = "ce:GetCostAndUsage", Resource = "*"
      },
      {
        Effect   = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"],
        Resource = "${aws_cloudwatch_log_group.cost_metrics[0].arn}:*"
      }
    ]
  })
  lifecycle {
    precondition {
      condition     = var.aws_region == var.legacy_policy_region
      error_message = "Enable the account-wide cost collector only in legacy_policy_region."
    }
  }
}

data "archive_file" "cost_metrics" {
  count       = var.enable_cost_metrics ? 1 : 0
  type        = "zip"
  source_file = "${path.module}/../../lambda/cost-metrics/handler.py"
  output_path = "${path.module}/.terraform/lambda/cost-metrics.zip"
}

resource "aws_lambda_function" "cost_metrics" {
  count            = var.enable_cost_metrics ? 1 : 0
  function_name    = "${var.project}-${var.stage}-cost-metrics"
  description      = "Export account costs by billing region and service, using Cost Explorer."
  role             = data.aws_iam_role.cost_metrics[0].arn
  filename         = data.archive_file.cost_metrics[0].output_path
  source_code_hash = data.archive_file.cost_metrics[0].output_base64sha256
  runtime          = "python3.13"
  handler          = "handler.lambda_handler"
  timeout          = 180
  memory_size      = 128
  environment {
    variables = { AWS_ACCOUNT_ID = data.aws_caller_identity.current.account_id }
  }
  depends_on = [aws_iam_role_policy.cost_metrics]
  tags       = local.common_tags
}

resource "aws_cloudwatch_event_rule" "cost_metrics" {
  count               = var.enable_cost_metrics ? 1 : 0
  name                = "${var.project}-${var.stage}-cost-metrics"
  description         = "Refresh billing snapshots four times daily; billing data itself can lag a day or more."
  schedule_expression = "cron(30 2,8,14,20 * * ? *)"
  tags                = local.common_tags
}

resource "aws_cloudwatch_event_target" "cost_metrics" {
  count = var.enable_cost_metrics ? 1 : 0
  rule  = aws_cloudwatch_event_rule.cost_metrics[0].name
  arn   = aws_lambda_function.cost_metrics[0].arn
}

resource "aws_lambda_permission" "cost_metrics" {
  count         = var.enable_cost_metrics ? 1 : 0
  statement_id  = "AllowCostMetricsSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.cost_metrics[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cost_metrics[0].arn
}
