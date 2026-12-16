# Exercise the local ZIP provider and mock AWS resources.
mock_provider "aws" {
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/rosa-boundary-dev-reap-tasks" }
  }
  mock_data "aws_partition" { defaults = { partition = "aws" } }
  mock_data "aws_region" { defaults = { region = "us-east-1" } }
  mock_data "aws_caller_identity" { defaults = { account_id = "123456789012" } }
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

variables {
  powertools_layer_revision = 7 # Mock pin only.

  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000"]
  keycloak_issuer_url  = "https://auth.example.com/realms/sre"
  required_groups      = ["sre-team"]
  enable_kube_proxy    = false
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
      aws_lambda_permission.task_lifecycle.principal == "events.amazonaws.com"
    )
    error_message = "Only this deployment's native ECS lifecycle events may reach the task reaper."
  }
  assert {
    condition = (
      { for entry in data.archive_file.reap_tasks_lambda.source : entry.filename => entry.content } == {
        "handler.py"                = file("${path.module}/../../lambda/reap-tasks/handler.py")
        "boundary_observability.py" = file("${path.module}/../../lambda/common/boundary_observability.py")
        "task_observability.py"     = file("${path.module}/../../lambda/reap-tasks/task_observability.py")
      } &&
      one(aws_lambda_function.reap_tasks.layers) == "arn:aws:lambda:us-east-1:017000801446:layer:AWSLambdaPowertoolsPythonV3-python314-x86_64:7" &&
      aws_lambda_function.reap_tasks.source_code_hash == filebase64sha256(data.archive_file.reap_tasks_lambda.output_path)
    )
    error_message = "The deployed reaper hash must match the ZIP built from the runtime modules."
  }
}
