# Render scoped telemetry resources with mocks; no AWS calls or state changes.
mock_provider "aws" {
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/rosa-boundary-dev-cost-metrics", id = "rosa-boundary-dev-cost-metrics" }
  }
  mock_data "aws_partition" { defaults = { partition = "aws" } }
  mock_data "aws_region" { defaults = { region = "us-east-1" } }
  mock_data "aws_caller_identity" { defaults = { account_id = "123456789012" } }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:cost-metrics" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111" }
  }
  mock_resource "aws_ecs_cluster" {
    defaults = { arn = "arn:aws:ecs:us-east-1:123456789012:cluster/rosa-boundary-dev" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:rosa-boundary-dev-reap-tasks" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/rosa-boundary-dev-task-lifecycle" }
  }
}
mock_provider "archive" {}

variables {
  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000"]
  keycloak_issuer_url  = "https://auth.example.com/realms/sre"
  keycloak_thumbprint  = "0000000000000000000000000000000000000000"
  required_groups      = ["sre-team"]
  enable_kube_proxy    = false
}

run "cost_collection_disabled_by_default" {
  command = plan
  plan_options { target = [aws_lambda_function.cost_metrics, aws_cloudwatch_event_rule.cost_metrics] }
  assert {
    condition     = length(aws_lambda_function.cost_metrics) == 0 && length(aws_cloudwatch_event_rule.cost_metrics) == 0
    error_message = "No billing resources should be enabled by default."
  }
}

run "collector_uses_dedicated_identity_and_minimal_permissions" {
  command = apply
  variables { enable_cost_metrics = true }
  plan_options { target = [aws_lambda_function.cost_metrics, aws_cloudwatch_event_rule.cost_metrics] }
  assert {
    condition = (
      aws_lambda_function.cost_metrics[0].role == data.aws_iam_role.cost_metrics[0].arn &&
      aws_lambda_function.cost_metrics[0].environment[0].variables.AWS_ACCOUNT_ID == "123456789012" &&
      jsondecode(aws_iam_role_policy.cost_metrics[0].policy).Statement[0] == {
        Effect = "Allow", Action = "ce:GetCostAndUsage", Resource = "*"
      } &&
      jsondecode(aws_iam_role_policy.cost_metrics[0].policy).Statement[1].Resource == "${aws_cloudwatch_log_group.cost_metrics[0].arn}:*" &&
      aws_cloudwatch_event_rule.cost_metrics[0].schedule_expression == "cron(30 2,8,14,20 * * ? *)"
    )
    error_message = "The singleton collector needs only Cost Explorer read and writes to its own log group."
  }
}

run "second_region_cannot_enable_another_account_collector" {
  command = plan
  variables {
    enable_cost_metrics = true
    aws_region          = "us-west-2"
  }
  plan_options { target = [aws_iam_role_policy.cost_metrics] }
  expect_failures = [aws_iam_role_policy.cost_metrics]
}

run "task_event_source_and_invoke_permission_are_scoped" {
  command = apply
  plan_options { target = [aws_cloudwatch_event_target.task_lifecycle, aws_lambda_permission.task_lifecycle] }
  assert {
    condition = (
      jsondecode(aws_cloudwatch_event_rule.task_lifecycle.event_pattern) == {
        source        = ["aws.ecs"]
        "detail-type" = ["ECS Task State Change"]
        detail = {
          clusterArn = [aws_ecs_cluster.main.arn]
          lastStatus = ["RUNNING", "STOPPED"]
        }
      } &&
      aws_cloudwatch_event_target.task_lifecycle.arn == aws_lambda_function.reap_tasks.arn &&
      aws_lambda_permission.task_lifecycle.source_arn == aws_cloudwatch_event_rule.task_lifecycle.arn &&
      aws_lambda_permission.task_lifecycle.principal == "events.amazonaws.com" &&
      data.archive_file.reap_tasks_lambda.source_dir == "${path.module}/../../lambda/reap-tasks" &&
      contains(data.archive_file.reap_tasks_lambda.excludes, "test_task_observability.py")
    )
    error_message = "Only this deployment's native ECS lifecycle events may reach the packaged observation route."
  }
}
