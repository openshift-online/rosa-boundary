locals {
  analysis              = var.post_investigation_analysis
  analysis_ready        = try(local.analysis.image_digest != "", false)
  analysis_count        = local.analysis_ready ? 1 : 0
  analysis_name         = "${var.project}-${var.stage}-pia"
  analysis_runtime_name = replace("${var.project}_${var.stage}_analysis", "-", "_")
  analysis_functions    = local.analysis_ready ? toset(["discovery", "worker"]) : toset([])
  analysis_env = {
    AUDIT_BUCKET = aws_s3_bucket.audit.bucket
    DEPLOYMENT   = aws_ecs_cluster.main.name
  }
  analysis_source = "${path.module}/../../components/post-investigation-analysis"
}

data "aws_iam_role" "analysis" {
  for_each = local.analysis_ready ? toset(["runtime", "discovery", "worker", "scheduler"]) : toset([])
  name     = "${local.account_role_name_prefix}-pia-${var.aws_region}-${each.key}"
}

resource "aws_ecr_repository" "analysis" {
  count                = local.analysis == null ? 0 : 1
  name                 = local.analysis_name
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  tags = local.common_tags
}

output "analysis_repository_url" {
  value = one(aws_ecr_repository.analysis[*].repository_url)
}

resource "aws_security_group" "analysis" {
  count       = local.analysis_count
  name        = local.analysis_name
  description = "AgentCore analysis; approved HTTPS destinations only"
  vpc_id      = var.vpc_id
  tags        = local.common_tags
}

resource "aws_vpc_security_group_egress_rule" "analysis_https" {
  for_each          = local.analysis_ready ? local.analysis.https_prefix_list_ids : toset([])
  security_group_id = aws_security_group.analysis[0].id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = each.key
}

resource "aws_vpc_security_group_egress_rule" "analysis_model" {
  count                        = local.analysis_count
  security_group_id            = aws_security_group.analysis[0].id
  referenced_security_group_id = aws_security_group.bedrock_runtime.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}
resource "aws_vpc_security_group_ingress_rule" "bedrock_runtime_from_analysis" {
  count                        = local.analysis_count
  security_group_id            = aws_security_group.bedrock_runtime.id
  referenced_security_group_id = aws_security_group.analysis[0].id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_bedrockagentcore_agent_runtime" "analysis" {
  count              = local.analysis_count
  agent_runtime_name = local.analysis_runtime_name
  role_arn           = data.aws_iam_role.analysis["runtime"].arn
  agent_runtime_artifact {
    container_configuration { container_uri = "${aws_ecr_repository.analysis[0].repository_url}@${local.analysis.image_digest}" }
  }
  network_configuration {
    network_mode = "VPC"
    network_mode_config {
      subnets         = var.subnet_ids
      security_groups = [aws_security_group.analysis[0].id]
    }
  }
  protocol_configuration { server_protocol = "HTTP" }
  lifecycle_configuration = [{ idle_runtime_session_timeout = 120, max_lifetime = 600 }]
  environment_variables = merge(local.analysis_env, {
    MODEL_ID      = local.analysis.model_id
    PD_SECRET_ARN = local.analysis.pd_secret_arn
  })
  tags       = local.common_tags
  depends_on = [aws_iam_role_policy.analysis_runtime, aws_s3_bucket_policy.audit, aws_vpc_endpoint.bedrock_runtime]
}

resource "aws_bedrockagentcore_agent_runtime_endpoint" "analysis" {
  count                 = local.analysis_count
  agent_runtime_id      = aws_bedrockagentcore_agent_runtime.analysis[0].agent_runtime_id
  agent_runtime_version = local.analysis.runtime_version
  name                  = "reviewed"
  tags                  = local.common_tags
}

output "analysis_runtime" {
  value = local.analysis_ready ? {
    arn            = aws_bedrockagentcore_agent_runtime.analysis[0].agent_runtime_arn
    qualifier      = aws_bedrockagentcore_agent_runtime_endpoint.analysis[0].name
    pinned_version = aws_bedrockagentcore_agent_runtime_endpoint.analysis[0].agent_runtime_version
    latest_version = aws_bedrockagentcore_agent_runtime.analysis[0].agent_runtime_version
  } : null
}

resource "aws_sqs_queue" "analysis_dlq" {
  count                     = local.analysis_count
  name                      = "${local.analysis_name}-dlq"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
  tags                      = local.common_tags
}
resource "aws_sqs_queue" "analysis" {
  count                      = local.analysis_count
  name                       = local.analysis_name
  visibility_timeout_seconds = 6 * 720
  message_retention_seconds  = 345600
  sqs_managed_sse_enabled    = true
  redrive_policy             = jsonencode({ deadLetterTargetArn = aws_sqs_queue.analysis_dlq[0].arn, maxReceiveCount = 4 })
  tags                       = local.common_tags
}
resource "aws_sqs_queue_redrive_allow_policy" "analysis" {
  count                = local.analysis_count
  queue_url            = aws_sqs_queue.analysis_dlq[0].url
  redrive_allow_policy = jsonencode({ redrivePermission = "byQueue", sourceQueueArns = [aws_sqs_queue.analysis[0].arn] })
}

data "archive_file" "analysis" {
  count       = local.analysis_count
  type        = "zip"
  output_path = "${path.module}/.terraform/analysis.zip"
  dynamic "source" {
    for_each = ["lambda/discovery.py", "lambda/worker.py", "shared/jobs.py"]
    content {
      filename = basename(source.value)
      content  = file("${local.analysis_source}/${source.value}")
    }
  }
}
resource "aws_cloudwatch_log_group" "analysis" {
  for_each          = local.analysis_functions
  name              = "/aws/lambda/${local.analysis_name}-${each.key}"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}
resource "aws_lambda_function" "analysis" {
  for_each                       = local.analysis_functions
  function_name                  = "${local.analysis_name}-${each.key}"
  handler                        = "${each.key}.handler"
  role                           = data.aws_iam_role.analysis[each.key].arn
  runtime                        = "python3.14"
  architectures                  = ["arm64"]
  filename                       = data.archive_file.analysis[0].output_path
  source_code_hash               = data.archive_file.analysis[0].output_base64sha256
  timeout                        = each.key == "worker" ? 720 : 240
  memory_size                    = 512
  reserved_concurrent_executions = each.key == "discovery" ? 1 : 2
  environment {
    variables = merge(local.analysis_env, each.key == "discovery" ? { JOB_QUEUE_URL = aws_sqs_queue.analysis[0].url } : {
      RUNTIME_ARN       = aws_bedrockagentcore_agent_runtime.analysis[0].agent_runtime_arn
      RUNTIME_QUALIFIER = aws_bedrockagentcore_agent_runtime_endpoint.analysis[0].name
    })
  }
  depends_on = [aws_cloudwatch_log_group.analysis]
  tags       = local.common_tags
}
resource "aws_lambda_event_source_mapping" "analysis" {
  count            = local.analysis_count
  event_source_arn = aws_sqs_queue.analysis[0].arn
  function_name    = aws_lambda_function.analysis["worker"].arn
  batch_size       = 1
  enabled          = local.analysis.processing_enabled
  depends_on       = [aws_iam_role_policy.analysis_lambda]
}
resource "aws_scheduler_schedule_group" "analysis" {
  count = local.analysis_count
  name  = local.analysis_name
  tags  = local.common_tags
}
resource "aws_scheduler_schedule" "analysis" {
  count               = local.analysis_count
  group_name          = aws_scheduler_schedule_group.analysis[0].name
  name                = "discover"
  state               = local.analysis.processing_enabled ? "ENABLED" : "DISABLED"
  schedule_expression = "rate(5 minutes)"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_lambda_function.analysis["discovery"].arn
    role_arn = data.aws_iam_role.analysis["scheduler"].arn
  }
  depends_on = [aws_iam_role_policy.analysis_scheduler]
}
