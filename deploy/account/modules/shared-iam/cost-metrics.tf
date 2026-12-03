# Identity only. The single designated regional collector owns its scoped grants.
resource "aws_iam_role" "cost_metrics" {
  count = var.enable_cost_metrics_role ? 1 : 0
  name  = "${var.role_name_prefix}-cost-metrics"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sts:AssumeRole",
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
  tags = local.common_tags
}
