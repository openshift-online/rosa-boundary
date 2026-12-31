# A rebuilt (replaced) database must re-trigger the bootstrap invocation
# before the service can start against it.
#
# Split from db-bootstrap.tftest.hcl: run blocks share state within a file,
# and this scenario needs the replaced cluster's resource ID visible at plan
# time — an override_resource that must not be masked by earlier runs' state.
# Mocked applies render configuration without touching AWS; this proves what
# Terraform renders, not real Fargate execution.

mock_provider "aws" {
  mock_resource "aws_ecs_cluster" {
    defaults = { arn = "arn:aws:ecs:us-east-1:123456789012:cluster/rosa-trusted-actions", name = "rosa-trusted-actions" }
  }
  mock_resource "aws_rds_cluster" {
    defaults = {
      cluster_resource_id = "cluster-RRRRRRRRRRRRRRRRRRRRRRRRRRR"
      endpoint            = "rosa-trusted-actions.cluster.us-east-1.rds.amazonaws.com"
      port                = 5432
      master_user_secret  = [{ secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-RRRRRRRRRRRRRRRRRRRRRRRRRRR-AAAAAA" }]
    }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/ecs/rosa-trusted-actions" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:rosa-trusted-actions-db-bootstrap-orchestrator-us-east-1" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/rosa-trusted-actions-db-bootstrap-locks-us-east-1" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/rosa-trusted-actions-task" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::123456789012-stage-rosa-trusted-actions-us-east-1" }
  }
  mock_resource "aws_lb" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/rosa-trusted-actions/abc", dns_name = "internal-rosa-trusted-actions.us-east-1.elb.amazonaws.com" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/rosa-trusted-actions/def" }
  }
  mock_resource "aws_ecs_task_definition" {
    defaults = { arn = "arn:aws:ecs:us-east-1:123456789012:task-definition/rosa-trusted-actions:1" }
  }
  mock_resource "aws_kinesis_firehose_delivery_stream" {
    defaults = { arn = "arn:aws:firehose:us-east-1:123456789012:deliverystream/rosa-trusted-actions-audit-logs" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Action\":\"sts:AssumeRole\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ecs-tasks.amazonaws.com\"}}]}" }
  }
  mock_data "aws_vpc" {
    defaults = {
      id                   = "vpc-00000000000000000"
      cidr_block           = "10.0.0.0/16"
      enable_dns_support   = true
      enable_dns_hostnames = true
    }
  }
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1b"] }
  }
}

# data.terraform_remote_state is built-in (the terraform provider namespace),
# not an AWS data source: the mock must live in mock_provider "terraform" —
# inside mock_provider "aws" it is silently ignored and the test reads the
# real HCP backend instead.
mock_provider "terraform" {
  mock_data "terraform_remote_state" {
    defaults = {
      outputs = {
        secretsmanager_secret_arn        = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rosa-trusted-actions-app-AAAAAA"
        secretsmanager_secret_version_id = "11111111111111111111111111111111"
        iam_role_task_execution_arn      = "arn:aws:iam::123456789012:role/rosa-trusted-actions-task-execution"
        iam_role_task_arn                = "arn:aws:iam::123456789012:role/rosa-trusted-actions-task"
        iam_instance_profile_name        = "arn:aws:iam::123456789012:instance-profile/rosa-trusted-actions-ec2"
        iam_role_cwl_to_firehose_arn     = "arn:aws:iam::123456789012:role/rosa-trusted-actions-cwl-to-firehose"
        iam_role_firehose_audit_logs_arn = "arn:aws:iam::123456789012:role/rosa-trusted-actions-firehose-audit-logs"
        internal_fqdn                    = ""
        public_zone_id                   = ""
        public_zone_name_servers         = []
      }
    }
  }
}

variables {
  aws_region         = "us-east-1"
  environment        = "stage"
  vpc_id             = "vpc-00000000000000000"
  private_subnet_ids = ["subnet-00000000000000000", "subnet-11111111111111111"]
  public_subnet_ids  = ["subnet-22222222222222222", "subnet-33333333333333333"]
  container_image    = "quay.io/example/rosa-trusted-actions@sha256:1111111111111111111111111111111111111111111111111111111111111111"

  enable_aurora              = true
  db_bootstrap_enabled       = true
  db_bootstrap_lambda_image  = "123456789012.dkr.ecr.us-east-1.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:2222222222222222222222222222222222222222222222222222222222222222"
  db_bootstrap_desired_count = 0
}

# The replaced cluster: override both attributes the config reads from it —
# override values replace the mock defaults entirely, so master_user_secret
# must be restated or the config's local.db_master_secret_arn indexing fails.
run "rebuilt_database_retriggers_invocation" {
  command = plan

  override_resource {
    target = aws_rds_cluster.main

    override_during = plan

    values = {
      cluster_resource_id = "cluster-SSSSSSSSSSSSSSSSSSSSSSSSSSS"
      master_user_secret  = [{ secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-SSSSSSSSSSSSSSSSSSSSSSSSSSS-BBBBBB" }]
    }
  }

  assert {
    condition     = local.db_cluster_resource_id == "cluster-SSSSSSSSSSSSSSSSSSSSSSSSSSS"
    error_message = "A replaced cluster yields a new resource ID, which feeds the invocation's cluster_resource_id trigger (bootstrap.tf) — the re-run therefore happens before the service can start against the rebuilt database."
  }
}
