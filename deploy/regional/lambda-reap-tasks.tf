# Lambda function for periodic reaping of expired ECS tasks

# CloudWatch Log Group for Lambda
resource "aws_cloudwatch_log_group" "reap_tasks_lambda" {
  name              = "/aws/lambda/${var.project}-${var.stage}-reap-tasks"
  retention_in_days = var.log_retention_days

  tags = local.common_tags
}

# Include the lifecycle observer; boto3 is provided by the Lambda runtime.
data "archive_file" "reap_tasks_lambda" {
  type        = "zip"
  output_path = "${path.module}/.terraform/lambda/reap-tasks.zip"

  source {
    filename = "boundary_observability.py"
    content  = file("${path.module}/../../lambda/common/boundary_observability.py")
  }

  source {
    filename = "handler.py"
    content  = file("${path.module}/../../lambda/reap-tasks/handler.py")
  }

  source {
    filename = "task_observability.py"
    content  = file("${path.module}/../../lambda/reap-tasks/task_observability.py")
  }
}

# Native ECS events cover stops from all callers, startup failures and exits.
# Delivery is at least once; these are observed events, not an exact audit count.
resource "aws_cloudwatch_event_rule" "task_lifecycle" {
  name = "${var.project}-${var.stage}-task-lifecycle"
  event_pattern = jsonencode({
    source        = ["aws.ecs"]
    "detail-type" = ["ECS Task State Change"]
    detail = {
      clusterArn = [aws_ecs_cluster.main.arn]
      lastStatus = ["RUNNING", "STOPPED"]
    }
  })
  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "task_lifecycle" {
  rule = aws_cloudwatch_event_rule.task_lifecycle.name
  arn  = aws_lambda_function.reap_tasks.arn
}

resource "aws_lambda_permission" "task_lifecycle" {
  statement_id  = "AllowTaskLifecycleEvents"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.reap_tasks.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.task_lifecycle.arn
}

# Lambda function
resource "aws_lambda_function" "reap_tasks" {
  filename         = data.archive_file.reap_tasks_lambda.output_path
  function_name    = "${var.project}-${var.stage}-reap-tasks"
  description      = "Stop eligible Boundary sessions (ECS tasks) at their shell-less timeout or eight-hour age limit."
  role             = data.aws_iam_role.reap_tasks_lambda.arn
  handler          = "handler.lambda_handler"
  source_code_hash = data.archive_file.reap_tasks_lambda.output_base64sha256
  runtime          = "python3.14"
  architectures    = ["x86_64"]
  layers           = local.powertools_python314_layers

  timeout     = 120 # 2 minutes (enough to process large task lists)
  memory_size = 128 # Minimal memory needed

  lifecycle {
    precondition {
      condition     = var.powertools_layer_revision != null && contains(["us-east-1", "us-west-2"], var.aws_region)
      error_message = "The reaper requires a qualified Python 3.14 Powertools layer."
    }
  }

  environment {
    variables = {
      ECS_CLUSTER = aws_ecs_cluster.main.name
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.reap_tasks_lambda,
    aws_iam_role_policy.reap_tasks_lambda_ecs,
  ]

  tags = local.common_tags
}

# EventBridge Rule for periodic invocation
resource "aws_cloudwatch_event_rule" "reap_tasks_schedule" {
  name                = "${var.project}-${var.stage}-reap-tasks"
  description         = "Check Boundary sessions for reaping every ${var.reaper_schedule_minutes} minutes"
  schedule_expression = "rate(${var.reaper_schedule_minutes} minutes)"

  tags = local.common_tags
}

# EventBridge Target
resource "aws_cloudwatch_event_target" "reap_tasks_lambda" {
  rule      = aws_cloudwatch_event_rule.reap_tasks_schedule.name
  target_id = "ReapTasksLambda"
  arn       = aws_lambda_function.reap_tasks.arn
}

# Lambda permission for EventBridge invocation
resource "aws_lambda_permission" "reap_tasks_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.reap_tasks.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.reap_tasks_schedule.arn
}
