mock_provider "aws" {
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/boundary-test", id = "boundary-test" }
  }
  mock_data "aws_iam_instance_profile" {
    defaults = {
      arn  = "arn:aws:iam::123456789012:instance-profile/boundary-test"
      name = "boundary-test"
    }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { value = "ami-00000000000000000" }
  }
  # An apply against mocks renders real ARNs; the provider rejects the
  # random strings it would otherwise generate for ARN-typed arguments.
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/boundary-test" }
  }
  mock_resource "aws_s3files_file_system" {
    defaults = { arn = "arn:aws:s3files:us-east-1:123456789012:file-system/fs-0123456789abcdef0" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::boundary-test" }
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
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:boundary-test" }
  }
  mock_resource "aws_launch_template" {
    defaults = { id = "lt-00000000000000000", arn = "arn:aws:ec2:us-east-1:123456789012:launch-template/lt-00000000000000000" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/boundary-test" }
  }
  mock_resource "aws_autoscaling_group" {
    defaults = { arn = "arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:11111111-1111-1111-1111-111111111111:autoScalingGroupName/rosa-boundary-dev-session-pool" }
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
  mock_data "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::123456789012:oidc-provider/auth.example.com/realms/sre" }
  }
}
mock_provider "archive" {}

# The regional root validates that every subnet belongs to vpc_id and has a
# default route. Mocked data satisfies neither, so the Bedrock endpoint
# precondition and the subnet_outbound_routing check block would fail before
# any assertion here ran. Same overrides as the other regional suites.
override_data {
  target = data.aws_subnet.bedrock_runtime["subnet-00000000000000000"]
  values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "usw2-az1" }
}
override_data {
  target = data.aws_subnet.bedrock_runtime["subnet-11111111111111111"]
  values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "usw2-az2" }
}
override_data {
  target = data.aws_route_table.subnet[0]
  values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "igw-0", nat_gateway_id = "" }] }
}
override_data {
  target = data.aws_route_table.subnet[1]
  values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "igw-0", nat_gateway_id = "" }] }
}

variables {
  powertools_layer_revision = 1 # Mock pin only.

  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000", "subnet-11111111111111111"]
  keycloak_issuer_url  = "https://auth.example.com/auth/realms/EmployeeIDP"
  keycloak_thumbprint  = "0000000000000000000000000000000000000000"
  required_groups      = ["ai-sd-sre"]
  enable_kube_proxy    = false
}

run "pool_is_off_by_default" {
  command = plan

  assert {
    condition = (
      length(aws_launch_template.ec2_session_pool) == 0 &&
      length(aws_autoscaling_group.ec2_session_pool) == 0 &&
      length(aws_security_group.ec2_session_pool_node) == 0 &&
      length(aws_ecs_task_definition.rosa_boundary_ec2) == 0 &&
      length(aws_lambda_function.ec2_fleet) == 0 &&
      length(aws_ecs_cluster.ami_canary) == 0 &&
      length(aws_s3files_file_system.ec2_canary) == 0
    )
    error_message = "With enable_ec2_session_pool unset this root must create no EC2 pool, fleet controller or canary resources at all."
  }

  assert {
    condition = (
      length(aws_scheduler_schedule.ec2_canary_baseline) == 0 &&
      length(aws_scheduler_schedule.ec2_fleet_reconcile) == 0
    )
    error_message = "Scheduled AMI and canary work must not exist while the pool is disabled."
  }

  assert {
    condition = (
      length(data.aws_iam_role.ec2_node) == 0 &&
      length(data.aws_iam_role.ec2_fleet_lambda) == 0 &&
      length(data.aws_iam_role.ec2_canary_task) == 0 &&
      length(data.aws_iam_instance_profile.ec2_node) == 0
    )
    error_message = "A disabled pool must not even look up the account-owned pool identities; the lookup would fail before the account root has created them."
  }

  assert {
    condition = (
      length(aws_iam_role_policy.ec2_node) == 0 &&
      length(aws_iam_role_policy.ec2_fleet_lambda) == 0 &&
      length(aws_iam_role_policy.ec2_canary_task) == 0
    )
    error_message = "A disabled pool must grant no permissions."
  }
}

run "fargate_path_is_untouched_by_default" {
  command = plan

  assert {
    condition = (
      aws_ecs_task_definition.rosa_boundary.requires_compatibilities == toset(["FARGATE"]) &&
      aws_ecs_task_definition.rosa_boundary.network_mode == "awsvpc"
    )
    error_message = "The Fargate task definition must keep its launch compatibility and network mode; sessions still run on Fargate."
  }

  assert {
    condition     = aws_security_group.fargate.name == "rosa-boundary-dev-fargate-sg"
    error_message = "The task security group address and name must not change: EFS and S3 Files ingress reference it, and renaming it would replace it."
  }

  assert {
    condition     = var.session_backend == "FARGATE"
    error_message = "Fargate must remain the default session backend."
  }

  assert {
    condition     = local.lambda_env_vars.SESSION_BACKEND == "FARGATE"
    error_message = "create-investigation must be told to use the Fargate backend by default."
  }

  assert {
    condition     = local.lambda_env_vars.TASK_DEFINITION_EC2 == ""
    error_message = "With no pool there is no EC2 base task definition, and the selector must not name one."
  }
}

run "ec2_backend_requires_the_pool" {
  command = plan

  variables {
    session_backend = "EC2"
  }

  expect_failures = [var.session_backend]
}

run "unknown_backend_is_rejected" {
  command = plan

  variables {
    session_backend = "SPOT"
  }

  expect_failures = [var.session_backend]
}

run "enabled_pool_is_private_and_hardened" {
  # apply, not plan: security group ingress is Optional+Computed and is
  # unknown during a mocked plan, which would make the condition error
  # rather than pass. Same reason as iam-ownership.tftest.hcl.
  command = apply

  variables {
    enable_ec2_session_pool = true
  }

  assert {
    condition = (
      one(aws_launch_template.ec2_session_pool).metadata_options[0].http_tokens == "required" &&
      one(aws_launch_template.ec2_session_pool).metadata_options[0].http_put_response_hop_limit == 1
    )
    error_message = "Session pool hosts must require IMDSv2."
  }

  assert {
    condition     = one(aws_launch_template.ec2_session_pool).network_interfaces[0].associate_public_ip_address == "false"
    error_message = "Session pool hosts must never receive a public IP."
  }

  assert {
    condition = (
      one(aws_launch_template.ec2_session_pool).block_device_mappings[0].ebs[0].encrypted == "true" &&
      one(aws_launch_template.ec2_session_pool).block_device_mappings[0].ebs[0].delete_on_termination == "true"
    )
    error_message = "Host disks must be encrypted and disposable: task scratch and credential overlays live on them."
  }

  assert {
    condition     = one(aws_launch_template.ec2_session_pool).key_name == null
    error_message = "No key pair may be attached: there must be no interactive login path to a host."
  }

  assert {
    condition     = one(aws_launch_template.ec2_session_pool).monitoring[0].enabled == true
    error_message = "Detailed monitoring is required for one-minute CPU target tracking."
  }

  assert {
    condition     = length(one(aws_security_group.ec2_session_pool_node).ingress) == 0
    error_message = "The host security group must have no inbound rules at all: no SSH and no management port."
  }

  assert {
    condition     = one(aws_security_group.ec2_session_pool_node).name != aws_security_group.fargate.name
    error_message = "The host security group must be a separate resource from the task security group that EFS and S3 Files ingress reference; reusing it would give hosts NFS reachability they must not have."
  }
}

run "host_admission_table_present_when_enabled" {
  command = plan

  variables {
    enable_ec2_session_pool = true
  }

  assert {
    condition     = length(aws_dynamodb_table.host_admission) == 1
    error_message = "The host-admission table must be created when enable_ec2_session_pool = true."
  }

  assert {
    condition     = one(aws_dynamodb_table.host_admission).hash_key == "ec2_instance_id"
    error_message = "The host-admission table hash key must be ec2_instance_id."
  }

  assert {
    condition     = one(aws_dynamodb_table.host_admission).billing_mode == "PAY_PER_REQUEST"
    error_message = "The host-admission table must use PAY_PER_REQUEST billing."
  }
}

run "host_admission_table_absent_when_disabled" {
  command = plan

  variables {
    enable_ec2_session_pool = false
  }

  assert {
    condition     = length(aws_dynamodb_table.host_admission) == 0
    error_message = "The host-admission table must not be created when enable_ec2_session_pool = false."
  }
}

run "enabled_pool_scales_out_on_both_signals_and_never_scales_in" {
  command = plan

  variables {
    enable_ec2_session_pool = true
  }

  assert {
    condition     = one(aws_autoscaling_policy.ec2_session_pool_cpu).target_tracking_configuration[0].predefined_metric_specification[0].predefined_metric_type == "ASGAverageCPUUtilization"
    error_message = "CPU scale-out must track average CPU utilisation."
  }

  assert {
    condition = (
      one(aws_autoscaling_policy.ec2_session_pool_memory).target_tracking_configuration[0].customized_metric_specification[0].metric_name == "mem_used_percent" &&
      one(aws_autoscaling_policy.ec2_session_pool_memory).target_tracking_configuration[0].customized_metric_specification[0].metric_dimension[0].name == "AutoScalingGroupName"
    )
    error_message = "Memory scale-out must track the CloudWatch agent's mem_used_percent rolled up by autoscaling group."
  }

  assert {
    condition = (
      one(aws_autoscaling_policy.ec2_session_pool_cpu).target_tracking_configuration[0].disable_scale_in == true &&
      one(aws_autoscaling_policy.ec2_session_pool_memory).target_tracking_configuration[0].disable_scale_in == true
    )
    error_message = "Neither policy may scale in. Removing capacity is the fleet controller's job because only it can tell whether a host is carrying a session."
  }

  assert {
    condition     = one(aws_autoscaling_group.ec2_session_pool).protect_from_scale_in == true
    error_message = "Hosts must launch protected from scale-in so a scaling event cannot terminate a live session."
  }

  assert {
    condition     = one(aws_autoscaling_lifecycle_hook.ec2_session_pool_terminating).default_result == "ABANDON"
    error_message = "A lifecycle hook timeout must not be treated as a successful drain."
  }
}

run "enabled_pool_task_definition_matches_the_published_image" {
  command = plan

  variables {
    enable_ec2_session_pool = true
  }

  assert {
    condition     = one(aws_ecs_task_definition.rosa_boundary_ec2).requires_compatibilities == toset(["EC2"])
    error_message = "The EC2 base task definition must declare EC2 compatibility."
  }

  assert {
    condition = (
      one(aws_ecs_task_definition.rosa_boundary_ec2).runtime_platform[0].cpu_architecture == "X86_64" &&
      one(aws_ecs_task_definition.rosa_boundary_ec2).runtime_platform[0].operating_system_family == "LINUX"
    )
    error_message = "The architecture must be stated explicitly: Fargate defaults it to X86_64 but EC2 does not, and the published session image is built for linux/x86_64 only."
  }

  assert {
    condition     = length(one(aws_ecs_task_definition.rosa_boundary_ec2).ephemeral_storage) == 0
    error_message = "ephemeral_storage is a Fargate-only setting; the EC2 definition must omit it and rely on the encrypted host volume."
  }

  assert {
    condition     = one(aws_ecs_task_definition.rosa_boundary_ec2).network_mode == "awsvpc"
    error_message = "EC2 sessions must keep awsvpc task networking so the task ENI keeps the task security group that EFS and S3 Files allow."
  }

  assert {
    condition     = aws_ecs_task_definition.rosa_boundary.family != one(aws_ecs_task_definition.rosa_boundary_ec2).family
    error_message = "The EC2 definition must be a separate family, registered alongside the Fargate one rather than replacing it."
  }
}

run "enabled_pool_host_admission_iam_is_scoped" {
  # apply, not plan: each rendered policy embeds resource ARNs that are
  # unknown during a mocked plan, so strcontains would receive an unknown
  # string and the whole run would error instead of asserting anything.
  command = apply

  variables {
    enable_ec2_session_pool = true
  }

  # No role may hold ecs:PutAttributes; the rejected ECS-attribute approach
  # was never adopted. We use DynamoDB CAS instead.
  assert {
    condition     = !strcontains(one(aws_iam_role_policy.ec2_fleet_lambda).policy, "ecs:PutAttributes")
    error_message = "No role may hold ecs:PutAttributes; the ECS-attribute claim mechanism was never adopted."
  }

  assert {
    condition     = !strcontains(one(aws_iam_role_policy.ec2_node).policy, "elasticfilesystem")
    error_message = "A container instance must never be granted EFS access; only the task role mounts the workspace."
  }

  assert {
    condition     = !strcontains(one(aws_iam_role_policy.ec2_node).policy, "s3files")
    error_message = "A container instance must never be granted S3 Files access."
  }

  assert {
    condition     = strcontains(one(aws_iam_role_policy.ec2_canary_task).policy, "s3files:ClientMount")
    error_message = "The canary identity must be able to mount exactly its own file system."
  }

  # Host admission implementation: the fleet controller grants DynamoDB
  # write access for host-row lifecycle (FRESH, CLAIMED, RETIRED).
  assert {
    condition     = strcontains(one(aws_iam_role_policy.ec2_fleet_lambda).policy, "dynamodb:UpdateItem")
    error_message = "The fleet controller role must hold dynamodb:UpdateItem for host-admission lifecycle."
  }

  assert {
    condition     = strcontains(one(aws_iam_role_policy.ec2_fleet_lambda).policy, aws_dynamodb_table.host_admission[0].arn)
    error_message = "The fleet controller role policy must reference the host-admission table ARN."
  }

  # The claim path: create-investigation reads FRESH candidates and performs
  # the conditional claim. No PutItem or DeleteItem: only the controller
  # creates rows; exactly-once comes from the conditional write.
  assert {
    condition     = strcontains(one(aws_iam_role_policy.create_investigation_lambda_host_admission).policy, "dynamodb:UpdateItem")
    error_message = "The create-investigation role must hold dynamodb:UpdateItem for the claim transaction."
  }

  assert {
    condition     = strcontains(one(aws_iam_role_policy.create_investigation_lambda_host_admission).policy, "dynamodb:Scan")
    error_message = "The create-investigation role must hold dynamodb:Scan to find FRESH hosts."
  }

  assert {
    condition     = !strcontains(one(aws_iam_role_policy.create_investigation_lambda_host_admission).policy, "dynamodb:PutItem")
    error_message = "The create-investigation role must NOT hold dynamodb:PutItem; only the controller creates rows."
  }

  assert {
    condition     = !strcontains(one(aws_iam_role_policy.create_investigation_lambda_host_admission).policy, "dynamodb:DeleteItem")
    error_message = "The create-investigation role must NOT hold dynamodb:DeleteItem; row cleanup is not in scope."
  }
}

run "enabled_pool_has_session_metrics_alarms" {
  command = plan

  variables {
    enable_ec2_session_pool = true
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.ec2_session_pool_start_latency_high) == 1
    error_message = "When EC2 pool is enabled, the session-start-latency alarm must exist."
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.ec2_session_pool_saturated) == 1
    error_message = "When EC2 pool is enabled, the pool-saturation alarm must exist."
  }

  assert {
    condition     = one(aws_cloudwatch_metric_alarm.ec2_session_pool_start_latency_high).namespace == "ROSABoundary"
    error_message = "Session-start-latency alarm must use the ROSABoundary namespace."
  }

  assert {
    condition     = one(aws_cloudwatch_metric_alarm.ec2_session_pool_start_latency_high).metric_name == "SessionStartLatency"
    error_message = "Session-start-latency alarm must track the SessionStartLatency metric."
  }

  assert {
    condition     = one(aws_cloudwatch_metric_alarm.ec2_session_pool_start_latency_high).extended_statistic == "p90"
    error_message = "Session-start-latency alarm must use p90 extended statistic."
  }

  assert {
    condition     = one(aws_cloudwatch_metric_alarm.ec2_session_pool_saturated).namespace == "ROSABoundary"
    error_message = "Pool-saturation alarm must use the ROSABoundary namespace."
  }

  assert {
    condition     = one(aws_cloudwatch_metric_alarm.ec2_session_pool_saturated).metric_name == "SessionPoolSaturated"
    error_message = "Pool-saturation alarm must track the SessionPoolSaturated metric."
  }

  assert {
    condition     = one(aws_cloudwatch_metric_alarm.ec2_session_pool_saturated).statistic == "Sum"
    error_message = "Pool-saturation alarm must use Sum statistic."
  }
}
