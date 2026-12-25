output "roles" {
  value = {
    execution                  = { name = aws_iam_role.execution.name, arn = aws_iam_role.execution.arn }
    task                       = { name = aws_iam_role.task.name, arn = aws_iam_role.task.arn }
    sre_shared                 = { name = aws_iam_role.sre_shared.name, arn = aws_iam_role.sre_shared.arn }
    lambda_invoker             = { name = aws_iam_role.lambda_invoker.name, arn = aws_iam_role.lambda_invoker.arn }
    create_investigation       = { name = aws_iam_role.create_investigation_lambda.name, arn = aws_iam_role.create_investigation_lambda.arn }
    reap_tasks                 = { name = aws_iam_role.reap_tasks_lambda.name, arn = aws_iam_role.reap_tasks_lambda.arn }
    reap_investigations        = { name = aws_iam_role.reap_investigations_lambda.name, arn = aws_iam_role.reap_investigations_lambda.arn }
    bedrock_invocation_logging = { name = aws_iam_role.bedrock_invocation_logging.name, arn = aws_iam_role.bedrock_invocation_logging.arn }
    s3_replication             = var.enable_s3_replication_role ? { name = aws_iam_role.s3_replication[0].name, arn = aws_iam_role.s3_replication[0].arn } : null
    metrics_read               = var.enable_metrics_read_role ? { name = aws_iam_role.metrics_read[0].name, arn = aws_iam_role.metrics_read[0].arn } : null
    ec2_node                   = var.enable_ec2_session_pool_roles ? { name = aws_iam_role.ec2_node[0].name, arn = aws_iam_role.ec2_node[0].arn } : null
    ec2_fleet_lambda           = var.enable_ec2_session_pool_roles ? { name = aws_iam_role.ec2_fleet_lambda[0].name, arn = aws_iam_role.ec2_fleet_lambda[0].arn } : null
    ec2_canary_task            = var.enable_ec2_session_pool_roles ? { name = aws_iam_role.ec2_canary_task[0].name, arn = aws_iam_role.ec2_canary_task[0].arn } : null
    ec2_canary_files           = var.enable_ec2_session_pool_roles ? { name = aws_iam_role.ec2_canary_files[0].name, arn = aws_iam_role.ec2_canary_files[0].arn } : null
    ec2_fleet_scheduler        = var.enable_ec2_session_pool_roles ? { name = aws_iam_role.ec2_fleet_scheduler[0].name, arn = aws_iam_role.ec2_fleet_scheduler[0].arn } : null
  }
}

output "ec2_node_instance_profile" {
  description = "Instance profile for the regional ECS-on-EC2 session pool. Null when the pool identities are disabled."
  value       = var.enable_ec2_session_pool_roles ? { name = aws_iam_instance_profile.ec2_node[0].name, arn = aws_iam_instance_profile.ec2_node[0].arn } : null
}

# Deliberately separate from roles above: that map's entries are
# a fixed set of flat name/arn objects, and adding configuration-dependent keys
# to it would make its shape vary by workspace.
output "content_publisher_roles" {
  description = "Per-source GitHub Actions publisher identities, keyed by the stable source key."
  value = {
    for key, role in aws_iam_role.content_publisher : key => {
      name       = role.name
      arn        = role.arn
      repository = var.content_publisher_sources[key].repository
      branch     = var.content_publisher_sources[key].branch
      subject    = "repo:${var.content_publisher_sources[key].repository}:ref:refs/heads/${var.content_publisher_sources[key].branch}"
    }
  }
}

output "content_replication_role" {
  description = "Dedicated content replication identity, separate from audit replication."
  value       = { name = aws_iam_role.content_replication.name, arn = aws_iam_role.content_replication.arn }
}
