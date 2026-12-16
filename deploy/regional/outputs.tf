output "bucket_name" {
  description = "Name of the S3 audit bucket"
  value       = aws_s3_bucket.audit.id
}

output "bucket_arn" {
  description = "ARN of the S3 audit bucket"
  value       = aws_s3_bucket.audit.arn
}

output "ecs_cluster_name" {
  description = "Name of the ECS cluster"
  value       = aws_ecs_cluster.main.name
}

output "ecs_cluster_arn" {
  description = "ARN of the ECS cluster"
  value       = aws_ecs_cluster.main.arn
}

output "task_definition_arn" {
  description = "ARN of the ECS task definition"
  value       = aws_ecs_task_definition.rosa_boundary.arn
}

output "task_definition_family" {
  description = "Family name of the ECS task definition"
  value       = aws_ecs_task_definition.rosa_boundary.family
}

output "task_role_arn" {
  description = "ARN of the ECS task IAM role"
  value       = data.aws_iam_role.task.arn
}

output "execution_role_arn" {
  description = "ARN of the ECS task execution IAM role"
  value       = data.aws_iam_role.execution.arn
}

output "efs_filesystem_id" {
  description = "ID of the EFS filesystem"
  value       = aws_efs_file_system.sre_home.id
}

output "efs_access_point_id" {
  description = "ID of the EFS access point for /home/sre"
  value       = aws_efs_access_point.sre.id
}

output "security_group_id" {
  description = "Security group ID for Fargate tasks"
  value       = aws_security_group.fargate.id
}

output "efs_security_group_id" {
  description = "Security group ID for EFS mount targets"
  value       = aws_security_group.efs.id
}

output "bedrock_runtime_endpoint_id" {
  description = "Bedrock Runtime interface endpoint ID"
  value       = aws_vpc_endpoint.bedrock_runtime.id
}

output "bedrock_runtime_endpoint_dns_entries" {
  description = "Bedrock Runtime endpoint DNS entries (regional and per-AZ)"
  value       = aws_vpc_endpoint.bedrock_runtime.dns_entry
}

output "bedrock_runtime_endpoint_network_interface_ids" {
  description = "Bedrock Runtime endpoint ENI IDs for private connectivity checks"
  value       = aws_vpc_endpoint.bedrock_runtime.network_interface_ids
}

output "cloudwatch_log_group" {
  description = "CloudWatch log group name for container logs"
  value       = aws_cloudwatch_log_group.rosa_boundary.name
}

output "subnet_ids" {
  description = "Subnet IDs for Fargate tasks"
  value       = var.subnet_ids
}

output "kms_key_id" {
  description = "KMS key ID for ECS Exec encryption"
  value       = aws_kms_key.exec_session.id
}

output "kms_key_arn" {
  description = "KMS key ARN for ECS Exec encryption"
  value       = aws_kms_key.exec_session.arn
}

output "ssm_session_log_group" {
  description = "CloudWatch log group for SSM session logs"
  value       = aws_cloudwatch_log_group.ssm_sessions.name
}

output "oidc_provider_arn" {
  description = "ARN of the Keycloak OIDC provider"
  value       = data.aws_iam_openid_connect_provider.keycloak.arn
}

output "sre_shared_role_arn" {
  description = "ARN of the shared SRE IAM role (ABAC, assumed via OIDC session tags)"
  value       = data.aws_iam_role.sre_shared.arn
}

output "lambda_function_url" {
  description = "URL for the create-investigation Lambda function"
  value       = aws_lambda_function_url.create_investigation.function_url
}

output "lambda_function_name" {
  description = "Name of the create-investigation Lambda function"
  value       = aws_lambda_function.create_investigation.function_name
}

output "lambda_function_arn" {
  description = "ARN of the create-investigation Lambda function"
  value       = aws_lambda_function.create_investigation.arn
}

output "lambda_role_arn" {
  description = "ARN of the create-investigation Lambda execution role"
  value       = data.aws_iam_role.create_investigation_lambda.arn
}

output "reaper_lambda_function_name" {
  description = "Name of the reap-tasks Lambda function"
  value       = aws_lambda_function.reap_tasks.function_name
}

output "reaper_lambda_function_arn" {
  description = "ARN of the reap-tasks Lambda function"
  value       = aws_lambda_function.reap_tasks.arn
}

output "audit_replication_role_arn" {
  description = "ARN of the S3 replication IAM role. The audit account destination bucket policy must grant this role s3:ReplicateObject, s3:ReplicateDelete, s3:ReplicateTags, and s3:ObjectOwnerOverrideToBucketOwner on the destination bucket."
  value       = var.audit_replication_bucket_arn != "" ? data.aws_iam_role.s3_replication[0].arn : null
}

output "lambda_invoker_role_arn" {
  description = "ARN of the IAM role SREs assume to invoke the Lambda function URL via SigV4"
  value       = data.aws_iam_role.lambda_invoker.arn
}

# Regional published-content storage contract.

output "content_bucket_name" {
  description = "Name of the regional published-content bucket."
  value       = aws_s3_bucket.content.id
}

output "content_bucket_arn" {
  description = "ARN of the regional published-content bucket. Supply this to a source Region's replication.destinations[<region>].content when this Region is a replica."
  value       = aws_s3_bucket.content.arn
}

output "content_bucket_region" {
  description = "Region the content bucket lives in, so a consumer never has to infer it from the bucket name."
  value       = data.aws_region.current.region
}

output "content_bucket_kms_key_arn" {
  description = "Resolved ARN of this Region's AWS-managed alias/aws/s3 key, discovered after the bootstrap write rather than assumed. Supply this to a source Region's replication.destinations[<region>].content when this Region is a replica."
  value       = data.aws_kms_alias.content_s3.target_key_arn
}

output "content_prefixes" {
  description = "Published content prefixes keyed by source key, the single source of truth for publisher grants and the runtime subdirectory layout."
  value       = var.content_prefixes
}

output "content_replication_rule_ids" {
  description = "IDs of the replication rules this primary Region actually owns, one per populated content destination and prefix. Empty in replicas, when replication is null, or before destination content metadata is populated; never reports a rule that was not rendered."
  value       = local.content_replication_enabled ? sort([for rule in values(local.content_replication_rules) : rule.id]) : []
}

# ROSAENG-77370: session pool operator outputs. Null while the pool is off.

output "session_backend" {
  description = "Backend selected for new investigation sessions. EC2 session launches are refused by create-investigation until fail-closed host admission exists."
  value       = var.session_backend
}

output "ec2_session_pool_enabled" {
  description = "Whether the ECS-on-EC2 session pool substrate is provisioned."
  value       = var.enable_ec2_session_pool
}

output "ec2_session_pool_asg_name" {
  description = "Autoscaling group backing the session pool."
  value       = var.enable_ec2_session_pool ? aws_autoscaling_group.ec2_session_pool[0].name : null
}

output "ec2_session_pool_launch_template" {
  description = "Launch template id and the version Terraform created. Later versions are owned by the fleet controller."
  value = var.enable_ec2_session_pool ? {
    id              = aws_launch_template.ec2_session_pool[0].id
    initial_version = aws_launch_template.ec2_session_pool[0].latest_version
  } : null
}

output "ec2_session_pool_node_security_group_id" {
  description = "Host security group. Distinct from the task security group; no inbound rules."
  value       = var.enable_ec2_session_pool ? aws_security_group.ec2_session_pool_node[0].id : null
}

output "ec2_session_task_definition_arn" {
  description = "EC2-compatible base task definition. Registered for review and canary reference; sessions do not launch from it yet."
  value       = var.enable_ec2_session_pool ? aws_ecs_task_definition.rosa_boundary_ec2[0].arn : null
}

output "ec2_fleet_lambda_function_name" {
  description = "Fleet controller Lambda."
  value       = var.enable_ec2_session_pool ? aws_lambda_function.ec2_fleet[0].function_name : null
}

output "ec2_canary_file_system_id" {
  description = "Dedicated S3 Files file system the AMI canary mounts read-only."
  value       = var.enable_ec2_session_pool ? aws_s3files_file_system.ec2_canary[0].id : null
}
