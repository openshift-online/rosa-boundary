resource "aws_cloudwatch_log_group" "app" {
  name              = "/ecs/${var.app_name}"
  retention_in_days = var.cloudwatch_log_retention_days
  tags = {
    Environment    = var.environment
    "service-name" = "rosa-infra"
  }
}
