# Mocked applies expose rendered grant scopes without touching AWS or live state.
mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/content-files-service" }
  }
  mock_resource "aws_s3files_file_system" {
    defaults = { arn = "arn:aws:s3files:us-east-1:123456789012:file-system/fs-0123456789abcdef0" }
  }
  mock_data "aws_kms_alias" {
    defaults = { target_key_arn = "arn:aws:kms:us-east-1:123456789012:key/22222222-2222-2222-2222-222222222222" }
  }

  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:boundary-test" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/boundary-test" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::boundary-test-audit" }
  }
  mock_resource "aws_ecs_cluster" {
    defaults = { arn = "arn:aws:ecs:us-east-1:123456789012:cluster/rosa-boundary-dev" }
  }
  mock_resource "aws_efs_file_system" {
    defaults = { arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-0123456789abcdef0" }
  }
  mock_resource "aws_efs_access_point" {
    defaults = { arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/fsap-0123456789abcdef0" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:boundary-test" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1", name = "us-east-1" }
  }
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/boundary-shared", id = "boundary-shared" }
  }
  mock_data "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::123456789012:oidc-provider/auth.example.com/realms/sre" }
  }
}
mock_provider "archive" {}

# Distinguish the intended URL grantee from other mock roles.
override_data {
  target = data.aws_iam_role.lambda_invoker
  values = { arn = "arn:aws:iam::123456789012:role/test-invoker" }
}

# Keep content and audit identities distinct under mocking.
override_resource {
  target = aws_s3_bucket.content
  values = {
    arn = "arn:aws:s3:::123456789012-rosa-boundary-dev-us-east-1-content"
    id  = "123456789012-rosa-boundary-dev-us-east-1-content"
  }
}

variables {
  powertools_layer_revision = 1 # Mock pin only.

  aws_account_id               = "123456789012"
  aws_region                   = "us-east-1"
  legacy_policy_region         = "us-east-1"
  container_image              = "example.com/rosa-boundary:test"
  vpc_id                       = "vpc-00000000000000000"
  subnet_ids                   = ["subnet-00000000000000000", "subnet-11111111111111111"]
  keycloak_issuer_url          = "https://auth.example.com/realms/sre"
  required_groups              = ["ai-sd-sre"]
  enable_kube_proxy            = false
  audit_replication_bucket_arn = "arn:aws:s3:::destination-audit"
  audit_replication_account_id = "210987654321"
  bedrock_model_agreements     = { "anthropic.claude-sonnet-5" = "offer-test" }
  claude_default_model         = "us.anthropic.claude-sonnet-5"
}

override_data {
  target = data.aws_subnet.bedrock_runtime["subnet-00000000000000000"]
  values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "use1-az1" }
}
override_data {
  target = data.aws_subnet.bedrock_runtime["subnet-11111111111111111"]
  values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "use1-az2" }
}
override_data {
  target = data.aws_route_table.subnet[0]
  values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "", nat_gateway_id = "nat-0" }] }
}
override_data {
  target = data.aws_route_table.subnet[1]
  values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "", nat_gateway_id = "nat-0" }] }
}

override_resource {
  target = aws_efs_access_point.seed_context
  values = { arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/fsap-11111111111111111" }
}

override_resource {
  target = aws_iam_role.seed_context
  values = { arn = "arn:aws:iam::123456789012:role/seed-context" }
}

override_resource {
  target = aws_lambda_function.seed_context
  values = { arn = "arn:aws:lambda:us-east-1:123456789012:function:rosa-boundary-dev-seed-context" }
}

run "legacy_policy_names_ownership_and_original_scopes" {
  command = apply
  assert {
    condition = (
      aws_lambda_function.seed_context.vpc_config[0].subnet_ids == toset(var.subnet_ids) &&
      one(aws_lambda_function.seed_context.vpc_config[0].security_group_ids) == aws_security_group.seed_context.id &&
      aws_vpc_security_group_egress_rule.seed_context_nfs.security_group_id == aws_security_group.seed_context.id &&
      aws_vpc_security_group_egress_rule.seed_context_nfs.referenced_security_group_id == aws_security_group.efs.id &&
      aws_vpc_security_group_egress_rule.seed_context_nfs.from_port == 2049 &&
      aws_vpc_security_group_egress_rule.seed_context_nfs.to_port == 2049 &&
      anytrue([for rule in aws_security_group.efs.ingress :
        rule.protocol == "tcp" && rule.from_port == 2049 && rule.to_port == 2049 && contains(rule.security_groups, aws_security_group.seed_context.id)
      ]) &&
      aws_vpc_security_group_egress_rule.seed_context_https.security_group_id == aws_security_group.seed_context.id &&
      aws_vpc_security_group_egress_rule.seed_context_https.from_port == 443 &&
      aws_vpc_security_group_egress_rule.seed_context_https.to_port == 443
    )
    error_message = "Seed-context must reach the EFS mount targets over NFS and the regional API over HTTPS."
  }
  assert {
    condition = (
      aws_lambda_function.seed_context.environment[0].variables.EFS_FILESYSTEM_ID == aws_efs_file_system.sre_home.id &&
      aws_lambda_function.seed_context.role == aws_iam_role.seed_context.arn &&
      endswith(aws_iam_role.seed_context.name, "-${var.aws_region}") &&
      aws_lambda_function.seed_context.file_system_config[0].arn == aws_efs_access_point.seed_context.arn &&
      aws_lambda_function.seed_context.file_system_config[0].local_mount_path == "/mnt/efs" &&
      aws_efs_access_point.seed_context.file_system_id == aws_efs_file_system.sre_home.id &&
      aws_efs_access_point.seed_context.posix_user[0].uid == 0 &&
      aws_efs_access_point.seed_context.posix_user[0].gid == 0 &&
      aws_efs_access_point.seed_context.root_directory[0].path == "/"
    )
    error_message = "The seeder needs its own regional identity and root mount to initialize directories before first AP mount."
  }
  assert {
    condition = (
      aws_iam_role_policy.seed_context.role == aws_iam_role.seed_context.id &&
      jsondecode(aws_iam_role_policy.seed_context.policy).Statement[0] == {
        Effect   = "Allow"
        Action   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite", "elasticfilesystem:ClientRootAccess"]
        Resource = aws_efs_file_system.sre_home.arn
        Condition = {
          Bool         = { "elasticfilesystem:AccessedViaMountTarget" = "true" }
          StringEquals = { "elasticfilesystem:AccessPointArn" = aws_efs_access_point.seed_context.arn }
        }
      } &&
      jsondecode(aws_iam_role_policy.seed_context.policy).Statement[1] == {
        Effect   = "Allow"
        Action   = "elasticfilesystem:DescribeAccessPoints"
        Resource = aws_efs_file_system.sre_home.arn
      } &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[3] == merge(jsondecode(aws_iam_role_policy.seed_context.policy).Statement[0], {
        Sid       = "AllowSeedContextViaDedicatedAccessPoint"
        Principal = { AWS = aws_iam_role.seed_context.arn }
      }) &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[4] == {
        Sid       = "DenyWorkloadUseOfSeedContextAccessPoint"
        Principal = { AWS = data.aws_iam_role.task.arn }
        Effect    = "Deny"
        Action    = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite", "elasticfilesystem:ClientRootAccess"]
        Resource  = aws_efs_file_system.sre_home.arn
        Condition = { StringEquals = { "elasticfilesystem:AccessPointArn" = aws_efs_access_point.seed_context.arn } }
      }
    )
    error_message = "Scope seeding to one filesystem and AP; explicitly deny workload access to the root mount."
  }
  assert {
    condition = (
      aws_iam_role_policy.create_investigation_seed_context.role == data.aws_iam_role.create_investigation_lambda.id &&
      jsondecode(aws_iam_role_policy.create_investigation_seed_context.policy).Statement == [{
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.seed_context.arn
      }] &&
      aws_lambda_function_event_invoke_config.seed_context.function_name == aws_lambda_function.seed_context.function_name &&
      aws_lambda_function_event_invoke_config.seed_context.maximum_retry_attempts == 0 &&
      aws_lambda_function_event_invoke_config.seed_context.maximum_event_age_in_seconds == 60
    )
    error_message = "Allow invoking only the regional seeder; discard stale events and never retry handler errors."
  }
  assert {
    condition     = lookup(aws_lambda_function.create_investigation.environment[0].variables, "SEED_CONTEXT_FUNCTION_NAME", "") == "${var.project}-${var.stage}-seed-context"
    error_message = "Human creator must invoke its regional context seeder."
  }
  assert {
    condition = (
      aws_lambda_function.create_investigation.environment[0].variables["ABAC_TAG_KEY"] == "uuid" &&
      alltrue([for i in [1, 2] : jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[i].Condition == {
        StringEquals = { "ecs:ResourceTag/uuid" = "$${aws:PrincipalTag/uuid}" }
      }])
    )
    error_message = "The ZIP Lambda and the ExecuteCommand and StopTask grants must all use uuid for task ownership."
  }
  assert {
    condition = toset([
      aws_iam_role_policy.execution_secrets.name, aws_iam_role_policy.task_s3.name,
      aws_iam_role_policy.task_bedrock.name, aws_iam_role_policy.task_ecs_exec.name,
      aws_iam_role_policy.task_ssm_logging.name, aws_iam_role_policy.task_kms.name,
      aws_iam_role_policy.sre_shared_ecs_exec.name, aws_iam_role_policy.lambda_invoker.name,
      aws_iam_role_policy.create_investigation_lambda_ecs.name, aws_iam_role_policy.create_investigation_lambda_efs.name,
      aws_iam_role_policy.reap_tasks_lambda_ecs.name, aws_iam_role_policy.bedrock_invocation_logging.name,
      aws_iam_role_policy.s3_replication[0].name
      ]) == toset([
      "secrets-manager-access", "s3-audit-access", "bedrock-access", "ecs-exec-access",
      "ssm-session-logging", "kms-exec-session", "ecs-exec-abac", "invoke-create-investigation",
      "ecs-task-management", "efs-access-point-management", "ecs-task-reaping",
      "write-model-invocations", "s3-replication-policy"
    ])
    error_message = "All thirteen legacy inline policy identities must remain in their original regional state."
  }
  assert {
    condition = alltrue([for f in fileset(path.module, "*.tf") :
      length(regexall("resource \\\"aws_iam_role\\\"|resource \\\"aws_iam_openid_connect_provider\\\"|aws_iam_role_policies_exclusive|aws_iam_role_policy_attachments_exclusive", replace(file("${path.module}/${f}"), "/resource \"aws_iam_role\" \"(content_files|seed_context)\"/", ""))) == 0 &&
      length(regexall("resource \\\"aws_iam_role_policy_attachment\\\"", file("${path.module}/${f}"))) == 0
    ]) && length(regexall("from = aws_iam_role_policy\\.", file("${path.module}/account-handoff.tf"))) == 0
    error_message = "Only the regional content_files and seed_context service roles may be owned here; shared identities and managed attachments remain in account state."
  }
  assert {
    condition = (
      data.aws_iam_role.task.name == "rosa-boundary-dev-task-role" &&
      aws_iam_role_policy.task_s3.role == data.aws_iam_role.task.id &&
      aws_iam_role_policy.execution_secrets.role == data.aws_iam_role.execution.id &&
      aws_iam_role_policy.sre_shared_ecs_exec.role == data.aws_iam_role.sre_shared.id &&
      aws_iam_role_policy.lambda_invoker.role == data.aws_iam_role.lambda_invoker.id &&
      aws_iam_role_policy.create_investigation_lambda_ecs.role == data.aws_iam_role.create_investigation_lambda.id &&
      aws_iam_role_policy.reap_tasks_lambda_ecs.role == data.aws_iam_role.reap_tasks_lambda.id &&
      aws_iam_role_policy.reap_investigations_lambda_efs.role == data.aws_iam_role.reap_investigations_lambda.id &&
      aws_iam_role_policy.bedrock_invocation_logging.role == data.aws_iam_role.bedrock_invocation_logging.id &&
      aws_iam_role_policy.s3_replication[0].role == data.aws_iam_role.s3_replication[0].id
    )
    error_message = "Grants attach only to looked-up shared account roles."
  }
  assert {
    condition = jsondecode(aws_iam_role_policy.task_s3.policy) == {
      Version = "2012-10-17"
      Statement = [
        { Effect = "Allow", Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.audit.arn}/*" },
        { Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.audit.arn },
        { Effect = "Deny", Action = ["s3:PutObject"], Resource = ["${aws_s3_bucket.audit.arn}/_boundary-close/*", "${aws_s3_bucket.audit.arn}/*/*/reaper-final-backup/*"] }
      ]
      } && (
      jsondecode(aws_iam_role_policy.s3_replication[0].policy).Statement[0].Resource == aws_s3_bucket.audit.arn &&
      jsondecode(aws_iam_role_policy.s3_replication[0].policy).Statement[1].Resource == "${aws_s3_bucket.audit.arn}/*" &&
      jsondecode(aws_iam_role_policy.s3_replication[0].policy).Statement[2].Resource == "${var.audit_replication_bucket_arn}/*"
    )
    error_message = "Audit write/list and optional replication grants retain exact approved bucket scopes."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.task_kms.policy).Statement[0].Resource == aws_kms_key.exec_session.arn &&
      jsondecode(aws_iam_role_policy.task_ssm_logging.policy).Statement[0].Resource == "*" &&
      jsondecode(aws_iam_role_policy.task_ssm_logging.policy).Statement[1].Resource == [aws_cloudwatch_log_group.ssm_sessions.arn, "${aws_cloudwatch_log_group.ssm_sessions.arn}:*"] &&
      jsondecode(aws_iam_role_policy.bedrock_invocation_logging.policy).Statement[0].Resource == "${aws_cloudwatch_log_group.bedrock_invocations.arn}:log-stream:aws/bedrock/modelinvocations" &&
      jsondecode(aws_iam_role_policy.execution_secrets.policy).Statement[0].Resource == "arn:aws:secretsmanager:us-east-1:123456789012:secret:rosa-boundary/*"
    )
    error_message = "KMS, logging and secret grants retain original local-resource scopes."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.task_bedrock.policy).Statement[0].Resource == ["arn:aws:bedrock:*:*:inference-profile/*", "arn:aws:bedrock:*:*:foundation-model/*"] &&
      jsondecode(aws_iam_role_policy.task_bedrock.policy).Statement[1].Resource == ["arn:aws:bedrock:us-east-1:123456789012:inference-profile/*", "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/*"] &&
      length(jsondecode(aws_iam_role_policy.task_bedrock.policy).Statement) == 3 &&
      jsondecode(aws_iam_role_policy.task_bedrock.policy).Statement[2] == {
        Sid      = "InvokeDefaultProjectResponses"
        Effect   = "Allow"
        Action   = ["bedrock:InvokeModel"]
        Resource = "arn:aws:bedrock:us-east-1:123456789012:project/default"
      } &&
      length(jsondecode(aws_vpc_endpoint.bedrock_runtime.policy).Statement) == 2 &&
      jsondecode(aws_vpc_endpoint.bedrock_runtime.policy).Statement[1] == {
        Sid       = "InvokeDefaultProjectResponses"
        Effect    = "Allow"
        Principal = { AWS = data.aws_iam_role.task.arn }
        Action    = ["bedrock:InvokeModel"]
        Resource  = "arn:aws:bedrock:us-east-1:123456789012:project/default"
      } &&
      jsondecode(aws_iam_role_policy.task_ecs_exec.policy).Statement[0].Action == ["ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel", "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel"]
    )
    error_message = "Preserve Bedrock profile and ECS Exec permissions, including baseline wildcard scopes."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[0].Resource == [aws_ecs_cluster.main.arn] &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[2].Resource == "arn:aws:ecs:us-east-1:123456789012:task/${aws_ecs_cluster.main.name}/*" &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[4].Resource == aws_efs_file_system.sre_home.arn &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[5].Resource == "arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/*" &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[5].Condition.StringEquals["aws:ResourceTag/ManagedBy"] == "rosa-boundary-lambda" &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[5].Condition.StringEquals["aws:ResourceTag/AuditCloseVerified"] == "$${aws:ResourceTag/AuditCloseSeal}" &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[9].Resource == "${aws_s3_bucket.audit.arn}/_boundary-close/fsap-*/*.json"
    )
    error_message = "Retain ABAC enforcement and region/account-scoped managed EFS cleanup."
  }
  assert {
    condition = (
      aws_lambda_function_url.create_investigation.authorization_type == "AWS_IAM" &&
      aws_lambda_function_url.create_investigation.function_name == aws_lambda_function.create_investigation.function_name &&
      aws_lambda_permission.create_investigation_url.function_name == aws_lambda_function.create_investigation.function_name &&
      aws_lambda_permission.create_investigation_url.function_url_auth_type == "AWS_IAM" &&
      aws_lambda_permission.create_investigation_url.action == "lambda:InvokeFunctionUrl" &&
      aws_lambda_permission.create_investigation_url.principal == data.aws_iam_role.lambda_invoker.arn &&
      length(jsondecode(aws_iam_role_policy.lambda_invoker.policy).Statement) == 1 &&
      jsondecode(aws_iam_role_policy.lambda_invoker.policy).Statement[0].Effect == "Allow" &&
      jsondecode(aws_iam_role_policy.lambda_invoker.policy).Statement[0].Action == "lambda:InvokeFunction" &&
      jsondecode(aws_iam_role_policy.lambda_invoker.policy).Statement[0].Resource == aws_lambda_function.create_investigation.arn &&
      jsondecode(aws_iam_role_policy.create_investigation_lambda_ecs.policy).Statement[1].Resource == [data.aws_iam_role.task.arn, data.aws_iam_role.execution.arn] &&
      jsondecode(aws_iam_role_policy.create_investigation_lambda_efs.policy).Statement[0].Resource == aws_efs_file_system.sre_home.arn &&
      jsondecode(aws_iam_role_policy.reap_tasks_lambda_ecs.policy).Statement[0].Condition.StringEquals["ecs:cluster"] == aws_ecs_cluster.main.arn &&
      jsondecode(aws_iam_role_policy.reap_tasks_lambda_ecs.policy).Statement[1].Resource == "arn:aws:ecs:us-east-1:123456789012:task/${aws_ecs_cluster.main.name}/*" &&
      jsondecode(aws_iam_role_policy.reap_tasks_lambda_ecs.policy).Statement[2].Condition["ForAnyValue:StringLike"]["ecs:ResourceTag/deadline"] == "*" &&
      jsondecode(aws_iam_role_policy.reap_tasks_lambda_ecs.policy).Statement[3] == {
        Effect   = "Allow"
        Action   = ["ecs:StopTask"]
        Resource = "arn:aws:ecs:us-east-1:123456789012:task/${aws_ecs_cluster.main.name}/*"
        Condition = { StringLike = {
          "ecs:ResourceTag/investigation_id" = "?*"
          "ecs:ResourceTag/oidc_sub"         = "?*"
        } }
      }
    )
    error_message = "Preserve exact Lambda invocation, PassRole, filesystem and deadline-reaper scopes."
  }
  assert {
    condition = (
      length(jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement) == 5 &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[0].Principal.AWS == data.aws_iam_role.task.arn &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[0].Condition.Null["elasticfilesystem:AccessPointArn"] == "false" &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[1].Principal.AWS == data.aws_iam_role.reap_investigations_lambda.arn &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[1].Action == ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite", "elasticfilesystem:ClientRootAccess"] &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[1].Resource == aws_efs_file_system.sre_home.arn &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[1].Condition.Bool["elasticfilesystem:AccessedViaMountTarget"] == "true" &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[1].Condition.StringEquals["elasticfilesystem:AccessPointArn"] == aws_efs_access_point.reaper.arn &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[2].Condition.StringEquals["elasticfilesystem:AccessPointArn"] == aws_efs_access_point.reaper.arn &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[2].Resource == aws_efs_file_system.sre_home.arn
    )
    error_message = "EFS must grant reaper mount/write/root access in both policies only via its dedicated access point; task access remains dynamic."
  }
  assert {
    condition = (
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[2].Sid == "DenyWorkloadUseOfTheServiceAccessPoint" &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[2].Effect == "Deny" &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[2].Principal.AWS == data.aws_iam_role.task.arn &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[2].Condition.StringEquals["elasticfilesystem:AccessPointArn"] == aws_efs_access_point.reaper.arn
    )
    error_message = "A workload must not be able to mount the service access point that carries close evidence."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[1].Sid == "DeleteUnsealedInvestigationAccessPoint" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[1].Condition.Null["aws:ResourceTag/AuditCloseSeal"] == "true" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[3].Sid == "DeleteOwnManagedSealedAccessPoint" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[3].Condition.StringEquals["aws:ResourceTag/AuditCloseManagedBy"] == "rosa-boundary-reaper" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[4].Sid == "SealUnsealedInvestigationAccessPoint" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[4].Action == "elasticfilesystem:TagResource" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[4].Condition.Null["aws:ResourceTag/AuditCloseSeal"] == "true"
    )
    error_message = "IAM itself must refuse to overwrite a manual seal and must only let the reaper finish seals it applied."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_s3.policy).Statement[0].Condition.StringLike["s3:prefix"] == "_boundary-close/*" &&
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_s3.policy).Statement[1].Resource == "${aws_s3_bucket.audit.arn}/_boundary-close/*" &&
      length(regexall("reaper-final-backup", aws_iam_role_policy.reap_investigations_lambda_s3.policy)) == 0
    )
    error_message = "Close evidence is written only under the service-only prefix; the shared historical backup prefix is no longer written."
  }
  assert {
    condition = (
      [for s in jsondecode(aws_iam_role_policy.reap_investigations_lambda_s3.policy).Statement : {
        effect   = s.Effect
        resource = s.Resource
        } if contains(flatten([s.Action]), "s3:AbortMultipartUpload")
        ] == [{
          effect   = "Allow"
          resource = "${aws_s3_bucket.audit.arn}/_boundary-close/evidence/fsap-*/attempts/*/workspace/*"
      }]
    )
    error_message = "The finalizer can abort multipart uploads only under its attempt workspace prefix."
  }
  assert {
    condition     = one(aws_s3_bucket_lifecycle_configuration.audit.rule).abort_incomplete_multipart_upload[0].days_after_initiation == 7
    error_message = "The audit bucket must retain its seven-day backstop for orphaned multipart uploads."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.create_investigation_lambda_close_requests.policy).Statement[1].Resource == [
        "${aws_s3_bucket.audit.arn}/_boundary-close/requests/*",
        "${aws_s3_bucket.audit.arn}/_boundary-close/intents/*",
      ] &&
      jsondecode(aws_iam_role_policy.create_investigation_lambda_close_requests.policy).Statement[2].Action == "s3:GetObject" &&
      jsondecode(aws_iam_role_policy.create_investigation_lambda_close_requests.policy).Statement[2].Resource == "${aws_s3_bucket.audit.arn}/_boundary-close/status/*" &&
      length(jsondecode(aws_iam_role_policy.create_investigation_lambda_close_requests.policy).Statement) == 3
    )
    error_message = "The request handler may record requests and intents and read status, but must never write status, evidence or receipts."
  }
  assert {
    condition     = aws_lambda_function.reap_investigations.reserved_concurrent_executions == 1
    error_message = "Finalization must be serialized to one invocation per deployment."
  }
  assert {
    condition     = tonumber(aws_lambda_function.reap_investigations.environment[0].variables.CLOSE_QUIET_SECONDS) >= aws_lambda_function.seed_context.timeout
    error_message = "A worker admitted before the seal must time out before the reaper measures the workspace."
  }
}

run "warn_if_lambda_has_only_an_internet_gateway" {
  command = plan
  override_data {
    target = data.aws_route_table.subnet[0]
    values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "igw-0", nat_gateway_id = "" }] }
  }
  expect_failures = [check.seed_context_api_routing]
}

run "configured_abac_tag_key_reaches_lambda_and_iam" {
  command = apply
  variables { abac_tag_key = "username" }
  assert {
    condition = (
      aws_lambda_function.create_investigation.environment[0].variables["ABAC_TAG_KEY"] == "username" &&
      alltrue([for i in [1, 2] : jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[i].Condition == {
        StringEquals = { "ecs:ResourceTag/username" = "$${aws:PrincipalTag/username}" }
      }])
    )
    error_message = "The ZIP Lambda and the ExecuteCommand and StopTask grants must all use username for task ownership."
  }
}

run "additional_region_names_cannot_collide_with_legacy_grants" {
  command = apply
  variables { aws_region = "us-west-2" }
  override_data {
    target = data.aws_region.current
    values = { region = "us-west-2", name = "us-west-2" }
  }
  assert {
    condition = toset([
      aws_iam_role_policy.execution_secrets.name, aws_iam_role_policy.task_s3.name,
      aws_iam_role_policy.task_bedrock.name, aws_iam_role_policy.task_ecs_exec.name,
      aws_iam_role_policy.task_ssm_logging.name, aws_iam_role_policy.task_kms.name,
      aws_iam_role_policy.sre_shared_ecs_exec.name, aws_iam_role_policy.lambda_invoker.name,
      aws_iam_role_policy.create_investigation_lambda_ecs.name, aws_iam_role_policy.create_investigation_lambda_efs.name,
      aws_iam_role_policy.reap_tasks_lambda_ecs.name, aws_iam_role_policy.bedrock_invocation_logging.name,
      aws_iam_role_policy.s3_replication[0].name
      ]) == toset([
      "secrets-manager-access-us-west-2", "s3-audit-access-us-west-2", "bedrock-access-us-west-2", "ecs-exec-access-us-west-2",
      "ssm-session-logging-us-west-2", "kms-exec-session-us-west-2", "ecs-exec-abac-us-west-2", "invoke-create-investigation-us-west-2",
      "ecs-task-management-us-west-2", "efs-access-point-management-us-west-2", "ecs-task-reaping-us-west-2",
      "write-model-invocations-us-west-2", "s3-replication-policy-us-west-2"
    ]) && data.aws_iam_role.task.name == "rosa-boundary-dev-task-role"
    error_message = "Additional regions share identities but must use distinct policy names for every regional grant."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.execution_secrets.policy).Statement[0].Resource == "arn:aws:secretsmanager:us-west-2:123456789012:secret:rosa-boundary/*" &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[2].Resource == "arn:aws:ecs:us-west-2:123456789012:task/${aws_ecs_cluster.main.name}/*" &&
      jsondecode(aws_iam_role_policy.sre_shared_ecs_exec.policy).Statement[5].Resource == "arn:aws:elasticfilesystem:us-west-2:123456789012:access-point/*" &&
      jsondecode(aws_iam_role_policy.task_bedrock.policy).Statement[1].Resource == ["arn:aws:bedrock:us-west-2:123456789012:inference-profile/*", "arn:aws:bedrock:us-west-2:123456789012:application-inference-profile/*"] &&
      jsondecode(aws_iam_role_policy.task_bedrock.policy).Statement[2].Resource == "arn:aws:bedrock:us-west-2:123456789012:project/default" &&
      jsondecode(aws_vpc_endpoint.bedrock_runtime.policy).Statement[1].Resource == "arn:aws:bedrock:us-west-2:123456789012:project/default" &&
      jsondecode(aws_vpc_endpoint.bedrock_runtime.policy).Statement[1].Principal.AWS == data.aws_iam_role.task.arn
    )
    error_message = "A second region must render its own scopes, never copy the legacy region's grants."
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.reap_investigations_lambda_efs.policy).Statement[1].Resource == "arn:aws:elasticfilesystem:us-west-2:123456789012:access-point/*" &&
      jsondecode(aws_efs_file_system_policy.sre_home.policy).Statement[1].Condition.StringEquals["elasticfilesystem:AccessPointArn"] == aws_efs_access_point.reaper.arn
    )
    error_message = "The reaper EFS permissions must use the deployed region and dedicated regional access point."
  }
}

run "legacy_owner_is_explicit_not_hardcoded" {
  command = plan
  variables {
    aws_region           = "us-west-2"
    legacy_policy_region = "us-west-2"
  }
  assert {
    condition     = aws_iam_role_policy.task_s3.name == "s3-audit-access" && local.regional_policy_suffix == ""
    error_message = "The designated legacy owner may be any AWS region; do not hardcode us-east-1."
  }
}

run "invalid_legacy_region_rejected" {
  command = plan
  variables { legacy_policy_region = "" }
  expect_failures = [var.legacy_policy_region]
}

run "custom_identity_contract_and_optional_replication" {
  command = plan
  variables {
    account_role_name_prefix     = "boundary-shared"
    audit_replication_bucket_arn = ""
    audit_replication_account_id = ""
  }
  assert {
    condition = (
      data.aws_iam_role.execution.name == "boundary-shared-execution-role" &&
      data.aws_iam_role.task.name == "boundary-shared-task-role" &&
      data.aws_iam_role.sre_shared.name == "boundary-shared-sre-shared" &&
      data.aws_iam_role.lambda_invoker.name == "boundary-shared-lambda-invoker" &&
      data.aws_iam_role.create_investigation_lambda.name == "boundary-shared-create-investigation-lambda" &&
      data.aws_iam_role.reap_tasks_lambda.name == "boundary-shared-reap-tasks-lambda" &&
      data.aws_iam_role.bedrock_invocation_logging.name == "boundary-shared-bedrock-invocation-logging" &&
      length(data.aws_iam_role.s3_replication) == 0 && length(aws_iam_role_policy.s3_replication) == 0
    )
    error_message = "Every regional lookup must honor the shared prefix contract; disabled regional replication adds no identity lookup or grant."
  }
}

# ROSAENG-68823: the metrics-read grant. The role identity is account-owned;
# this root owns only its permissions, and only in the designated region.

run "metrics_read_grant_is_opt_in_and_does_not_look_up_the_role" {
  command = apply
  assert {
    condition     = length(aws_iam_role_policy.metrics_read) == 0 && length(data.aws_iam_role.metrics_read) == 0
    error_message = "With the grant disabled this root must create no policy and must not even look the account role up, so a regional apply never depends on the account role existing."
  }
}

run "metrics_read_grant_scope_owner_and_target" {
  command = apply
  variables { enable_metrics_read_grant = true }
  assert {
    condition = (
      aws_iam_role_policy.metrics_read[0].name == "metrics-read" &&
      aws_iam_role_policy.metrics_read[0].role == data.aws_iam_role.metrics_read[0].id &&
      data.aws_iam_role.metrics_read[0].name == "rosa-boundary-dev-metrics-read"
    )
    error_message = "The grant must use the unsuffixed legacy-region policy name and attach to the looked-up account-owned metrics-read role."
  }
  assert {
    condition = jsondecode(aws_iam_role_policy.metrics_read[0].policy) == {
      Version = "2012-10-17"
      Statement = [{
        Effect = "Allow"
        Action = [
          "cloudwatch:ListMetrics",
          "cloudwatch:GetMetricData",
          "cloudwatch:GetMetricStatistics",
          "tag:GetResources",
        ]
        Resource = "*"
      }]
    }
    error_message = "The metrics reader must keep exactly these four read actions; widening it, or adding logs/autoscaling reads, needs a deliberate change."
  }
}

run "metrics_read_grant_rejects_a_non_owning_region" {
  command = plan
  variables {
    enable_metrics_read_grant = true
    aws_region                = "us-west-2"
    legacy_policy_region      = "us-east-1"
  }
  # Rejected during variable evaluation, before the account role is looked up,
  # so the operator sees the ownership reason and not NoSuchEntity.
  expect_failures = [var.enable_metrics_read_grant]
}
