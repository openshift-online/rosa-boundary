# Database bootstrap gating, invocation semantics, and least privilege.
#
# Mocked applies render configuration without touching AWS or live state.
# These assertions prove what Terraform renders: gating, reinvocation
# triggers, invocation payload shape, and IAM scope. They prove nothing
# about real Fargate execution, Lambda behavior, or HCP applies — those are
# covered by the Python unit tests (cmd/db-bootstrap-orchestrator) and
# deferred live validation.

mock_provider "aws" {
  mock_resource "aws_ecs_cluster" {
    defaults = { arn = "arn:aws:ecs:us-east-1:123456789012:cluster/rosa-trusted-actions", name = "rosa-trusted-actions" }
  }
  mock_resource "aws_rds_cluster" {
    defaults = {
      cluster_resource_id = "cluster-RRRRRRRRRRRRRRRRRRRRRRRRRRR"
      arn                 = "arn:aws:rds:us-east-1:123456789012:cluster:rosa-trusted-actions"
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

  enable_aurora        = true
  db_bootstrap_enabled = false
}

# The production workspace keeps the deployed log retention and service tag.
run "production_cloudwatch_log_group_settings" {
  command = plan

  variables {
    environment                   = "prod"
    cloudwatch_log_retention_days = 90
  }

  assert {
    condition = (
      aws_cloudwatch_log_group.app.retention_in_days == 90 &&
      aws_cloudwatch_log_group.app.tags["service-name"] == "rosa-infra"
    )
    error_message = "Production log group plans must retain 90 days and the rosa-infra service tag."
  }
}

# ── Gate off (steady state, and the default for existing deployments) ───────

run "disabled_means_no_invocation" {
  command = apply

  assert {
    condition     = length(aws_lambda_invocation.db_bootstrap) == 0
    error_message = "db_bootstrap_enabled = false must not create an invocation."
  }

  assert {
    condition     = aws_ecs_service.app.desired_count == 2
    error_message = "With the gate off, the service uses the steady-state count."
  }
}

# The config object remains outside the application/audit bucket even when
# production WORM retention is enabled on that bucket.
run "configuration_bucket_is_separate_and_never_object_locked" {
  command = apply

  variables {
    enable_worm = true
  }

  assert {
    condition = (
      aws_s3_bucket.app.bucket != aws_s3_bucket.config.bucket &&
      aws_s3_object.workspace_config.bucket == aws_s3_bucket.config.bucket
    )
    error_message = "The workspace config object must live in its separate regional config bucket."
  }

  assert {
    condition     = aws_s3_bucket.config.object_lock_enabled == false
    error_message = "The config bucket must never enable S3 Object Lock, even when application/audit WORM is enabled."
  }

  assert {
    condition = (
      aws_s3_bucket.app.object_lock_enabled &&
      length(aws_s3_bucket_object_lock_configuration.app) == 1
    )
    error_message = "enable_worm must continue to apply retention to the application/audit bucket only."
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.task_app[0].policy).Statement :
      statement.Action == ["s3:GetObject"] &&
      statement.Resource == [aws_s3_object.workspace_config.arn]
    ])
    error_message = "The regional task role must read only the config object from the dedicated config bucket."
  }

  assert {
    condition = !anytrue([
      for statement in jsondecode(aws_iam_role_policy.task_app[0].policy).Statement :
      contains(statement.Action, "s3:PutObject") &&
      contains(statement.Resource, aws_s3_object.workspace_config.arn)
    ])
    error_message = "The regional task role must not write to the config object."
  }
}

# ── Gate on: invocation exists, service gated, ordering holds ────────────────

run "enabled_invokes_and_gates_service" {
  command = apply

  variables {
    db_bootstrap_enabled       = true
    db_bootstrap_desired_count = 0
  }

  assert {
    condition     = length(aws_lambda_invocation.db_bootstrap) == 1
    error_message = "db_bootstrap_enabled = true must create the invocation."
  }

  assert {
    condition     = aws_ecs_service.app.desired_count == 0
    error_message = "With the gate on and db_bootstrap_desired_count = 0, the service must hold at zero tasks."
  }

  # depends_on is not an assertable attribute in terraform test; the
  # desired-count gate and the input assertion carry the gating contract.
  # The service's depends_on on the invocation is enforced by ecs.tf source.

  # The invocation input carries only identifiers and coordinates — never
  # the master secret value. The secret ARN is an identifier the function
  # resolves at runtime with its own role.
  assert {
    condition = jsondecode(aws_lambda_invocation.db_bootstrap[0].input) == {
      cluster_name      = "rosa-trusted-actions"
      master_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-RRRRRRRRRRRRRRRRRRRRRRRRRRR-AAAAAA"
      lock_table_name   = "rosa-trusted-actions-db-bootstrap-locks-us-east-1"
      db_host           = "rosa-trusted-actions.cluster.us-east-1.rds.amazonaws.com"
      db_port           = "5432"
      db_name           = "trusted_actions"
    }
    error_message = "The invocation input must carry connection coordinates and identifiers only, never the master password."
  }

  # Reinvocation triggers: cluster resource ID, username, db name, code hash —
  # and nothing that rotates with the master secret.
  assert {
    condition = alltrue([
      aws_lambda_invocation.db_bootstrap[0].triggers.master_username == "trusted_actions",
      aws_lambda_invocation.db_bootstrap[0].triggers.db_name == "trusted_actions",
      aws_lambda_invocation.db_bootstrap[0].triggers.bootstrap_code_hash == local.db_bootstrap_package_hash,
      !contains(keys(aws_lambda_invocation.db_bootstrap[0].triggers), "master_secret_arn"),
    ])
    error_message = "Triggers must cover username, database name, and code hash, excluding the master-secret ARN."
  }
}


# ── Migration safety: enabling the gate with default counts never stops a
# running service; only an explicit db_bootstrap_desired_count = 0 does ────

run "enabled_with_default_counts_keeps_service_running" {
  command = apply

  variables {
    db_bootstrap_enabled = true
  }

  assert {
    condition     = aws_ecs_service.app.desired_count == 2
    error_message = "Enabling the gate must not stop an already-running service by default."
  }
}


run "orchestrator_uses_aws_managed_python_runtime" {
  command = apply

  assert {
    condition = (
      aws_lambda_function.db_bootstrap_orchestrator[0].runtime == "python3.13" &&
      aws_lambda_function.db_bootstrap_orchestrator[0].package_type == "Zip" &&
      aws_lambda_function.db_bootstrap_orchestrator[0].handler == "handler.lambda_handler" &&
      aws_lambda_function.db_bootstrap_orchestrator[0].filename == local.db_bootstrap_package_zip_path &&
      aws_lambda_function.db_bootstrap_orchestrator[0].source_code_hash == local.db_bootstrap_package_hash &&
      filebase64sha256(local.db_bootstrap_package_zip_path) != "" &&
      length(aws_lambda_function.db_bootstrap_orchestrator[0].vpc_config) == 1 &&
      length(aws_iam_role_policy_attachment.db_bootstrap_orchestrator_vpc) == 1 &&
      contains(fileset(local.db_bootstrap_package_dir, "**"), "pg8000/dbapi.py") &&
      contains(fileset(local.db_bootstrap_package_dir, "**"), "pg8000-1.31.8.dist-info/METADATA") &&
      contains(fileset(local.db_bootstrap_package_dir, "**"), "scramp/core.py") &&
      contains(fileset(local.db_bootstrap_package_dir, "**"), "asn1crypto/core.py") &&
      contains(fileset(local.db_bootstrap_package_dir, "**"), "dateutil/parser/_parser.py") &&
      contains(fileset(local.db_bootstrap_package_dir, "**"), "six.py") &&
      file("${local.db_bootstrap_package_dir}/requirements.txt") == file("${path.module}/../../cmd/db-bootstrap-orchestrator/requirements.txt") &&
      file("${local.db_bootstrap_package_dir}/handler.py") == file("${path.module}/../../cmd/db-bootstrap-orchestrator/handler.py") &&
      file("${local.db_bootstrap_package_dir}/bootstrap.sql") == file("${path.module}/../../internal/store/migrations/postgres/bootstrap.sql") &&
      file("${local.db_bootstrap_package_dir}/bootstrap2.sql") == file("${path.module}/../../internal/store/migrations/postgres/bootstrap2.sql") &&
      startswith(file("${local.db_bootstrap_package_dir}/rds-global-bundle.pem"), "-----BEGIN CERTIFICATE-----")
    )
    error_message = "The function must deploy a Terraform-packaged AWS-managed Python ZIP with its PostgreSQL driver and VPC connection."
  }
}

# ── Least privilege ──────────────────────────────────────────────────────────

run "orchestrator_role_is_least_privilege" {
  command = apply

  variables {
    db_bootstrap_enabled = true
    hcp_apply_role_arn   = "arn:aws:iam::123456789012:role/hcp-tfc-rosa-trusted-actions-stage"
  }

  assert {
    condition = (
      jsondecode(aws_iam_role_policy.db_bootstrap_orchestrator_run[0].policy).Statement[0].Resource[0] == "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-RRRRRRRRRRRRRRRRRRRRRRRRRRR-AAAAAA" &&
      jsondecode(aws_iam_role_policy.db_bootstrap_orchestrator_run[0].policy).Statement[0].Action == ["secretsmanager:GetSecretValue"]
    )
    error_message = "The master-secret read must be scoped to exactly this cluster's secret ARN."
  }

  # No ECS permissions remain: the function no longer launches tasks.
  assert {
    condition = !anytrue([
      for stmt in jsondecode(aws_iam_role_policy.db_bootstrap_orchestrator_run[0].policy).Statement :
      contains(stmt.Action, "rds-data:ExecuteStatement")
    ])
    error_message = "The orchestrator uses a direct PostgreSQL connection and must not hold RDS Data API permissions."
  }

  assert {
    condition = !anytrue([
      for stmt in jsondecode(aws_iam_role_policy.db_bootstrap_orchestrator_run[0].policy).Statement :
      contains(stmt.Action, "ecs:RunTask") || contains(stmt.Action, "ecs:DescribeTasks") || contains(stmt.Action, "iam:PassRole")
    ])
    error_message = "The orchestrator must hold no ECS task-launch or PassRole permissions."
  }

  assert {
    condition     = length(aws_lambda_permission.db_bootstrap_orchestrator_hcp) == 1
    error_message = "The HCP apply role must be granted invoke on the orchestrator."
  }
}

# ── HCP permission absent when the variable is unset (local CLI applies) ─────

run "no_hcp_permission_by_default" {
  command = apply

  variables {
    db_bootstrap_enabled = true
  }

  assert {
    condition     = length(aws_lambda_permission.db_bootstrap_orchestrator_hcp) == 0
    error_message = "Without hcp_apply_role_arn there is no resource-based grant to add."
  }
}
