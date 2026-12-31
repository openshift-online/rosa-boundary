locals {
  analysis_queue_alarms = local.analysis_ready ? {
    oldest = { metric = "ApproximateAgeOfOldestMessage", queue = aws_sqs_queue.analysis[0].name, threshold = 1800 }
    dlq    = { metric = "ApproximateNumberOfMessagesVisible", queue = aws_sqs_queue.analysis_dlq[0].name, threshold = 1 }
  } : {}
}
resource "aws_cloudwatch_metric_alarm" "analysis_queue" {
  for_each            = local.analysis_queue_alarms
  alarm_name          = "${local.analysis_name}-${each.key}"
  namespace           = "AWS/SQS"
  metric_name         = each.value.metric
  dimensions          = { QueueName = each.value.queue }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.analysis.alarm_actions
  tags                = local.common_tags
}
# Successful discovery invocations, not merely attempted schedule deliveries. Missing data is failure.
resource "aws_cloudwatch_metric_alarm" "analysis_missed_sweeps" {
  count               = try(local.analysis.processing_enabled, false) ? 1 : 0
  alarm_name          = "${local.analysis_name}-missed-sweeps"
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  evaluation_periods  = 2
  treat_missing_data  = "breaching"
  metric_query {
    id          = "success"
    expression  = "invocations - FILL(errors, 0)"
    return_data = true
  }
  dynamic "metric_query" {
    for_each = { invocations = "Invocations", errors = "Errors" }
    content {
      id = metric_query.key
      metric {
        metric_name = metric_query.value
        namespace   = "AWS/Lambda"
        stat        = "Sum"
        period      = 600
        dimensions  = { FunctionName = aws_lambda_function.analysis["discovery"].function_name }
      }
    }
  }
  alarm_actions = local.analysis.alarm_actions
  tags          = local.common_tags
}
