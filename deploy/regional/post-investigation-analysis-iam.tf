locals {
  analysis_aws      = "arn:${data.aws_partition.current.partition}"
  analysis_bucket   = aws_s3_bucket.audit.arn
  analysis_cursor   = "_boundary-analysis/cursor.json"
  analysis_dispatch = "_boundary-analysis/dispatched/*.json"
  # S3 ARN wildcards match slashes, including paths inside the copied workspace.
  analysis_deny_workspace = { Sid = "DenyWorkspaceReads", Effect = "Deny", Action = "s3:GetObject", Resource = "${local.analysis_bucket}/_boundary-close/evidence/*/workspace/*" }
  analysis_reports        = "_boundary-analysis/reports/*.json"
  analysis_provenance = { Sid = "ReadProvenance", Effect = "Allow", Action = "s3:GetObject", Resource = [for key in [
    "status/*/*.json", "requests/*/*/*.json", "fsap-*/*.json", "evidence/fsap-*/attempts/*/source-manifest.json", "evidence/fsap-*/attempts/*/verification.json"
  ] : "${local.analysis_bucket}/_boundary-close/${key}"] }
  analysis_model_resources = local.analysis_ready ? [
    "${local.analysis_aws}:bedrock:${var.aws_region}:${var.aws_account_id}:inference-profile/${local.analysis.model_id}",
    "${local.analysis_aws}:bedrock:*::foundation-model/${local.claude_inference_profile_foundation_models[local.analysis.model_id]}"
  ] : []
  analysis_identity_directory = "${local.analysis_aws}:bedrock-agentcore:${var.aws_region}:${var.aws_account_id}:workload-identity-directory/default"
  analysis_logs               = "${local.analysis_aws}:logs:${var.aws_region}:${var.aws_account_id}:log-group:/aws/bedrock-agentcore/runtimes/${local.analysis_runtime_name}-*"
  analysis_requests_list      = { Sid = "FindCloseRequest", Effect = "Allow", Action = "s3:ListBucket", Resource = local.analysis_bucket, Condition = { StringLike = { "s3:prefix" = "_boundary-close/requests/*" } } }
  analysis_report             = { Sid = "FindReport", Effect = "Allow", Action = "s3:ListBucket", Resource = local.analysis_bucket, Condition = { StringLike = { "s3:prefix" = local.analysis_reports } } }
  analysis_read_report        = { Sid = "CheckReport", Effect = "Allow", Action = "s3:GetObject", Resource = "${local.analysis_bucket}/${local.analysis_reports}" }
}

resource "aws_iam_role_policy" "analysis_runtime" {
  count = local.analysis_count
  name  = "analysis-runtime-${var.aws_region}"
  role  = data.aws_iam_role.analysis["runtime"].name
  policy = jsonencode({ Version = "2012-10-17", Statement = concat([
    { Sid = "PullImage", Effect = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource = aws_ecr_repository.analysis[0].arn },
    { Sid = "RegistryToken", Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } } },
    # Service workload identity only; never mint tokens on behalf of users.
    { Sid = "RuntimeWorkloadIdentity", Effect = "Allow", Action = "bedrock-agentcore:GetWorkloadAccessToken", Resource = [local.analysis_identity_directory, "${local.analysis_identity_directory}/workload-identity/${local.analysis_runtime_name}-*"] },
    { Sid = "RuntimeLogGroup", Effect = "Allow", Action = ["logs:CreateLogGroup", "logs:DescribeLogStreams"], Resource = local.analysis_logs },
    { Sid = "RuntimeLogs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${local.analysis_logs}:log-stream:*" },
    { Sid = "UseReviewedProfile", Effect = "Allow", Action = "bedrock:InvokeModel", Resource = local.analysis_model_resources[0] },
    { Sid = "ProfileDestinations", Effect = "Allow", Action = "bedrock:InvokeModel", Resource = local.analysis_model_resources[1], Condition = { StringEquals = { "bedrock:InferenceProfileArn" = local.analysis_model_resources[0] } } },
    local.analysis_requests_list, local.analysis_provenance, local.analysis_deny_workspace,
    { Sid = "DenyNestedVersions", Effect = "Deny", Action = "s3:GetObjectVersion", Resource = "${local.analysis_bucket}/_boundary-close/evidence/*/workspace/*/*" },
    { Sid = "ReadPinnedBashHistory", Effect = "Allow", Action = "s3:GetObjectVersion", Resource = "${local.analysis_bucket}/_boundary-close/evidence/fsap-*/attempts/*/workspace/.bash_history" },
    local.analysis_report, local.analysis_read_report,
    { Sid = "CreateReportOnce", Effect = "Allow", Action = "s3:PutObject", Resource = "${local.analysis_bucket}/${local.analysis_reports}", Condition = { StringEquals = { "s3:if-none-match" = "*" } } }
  ], local.analysis.pd_secret_arn != "" ? [{ Sid = "ReadIncidentToken", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = local.analysis.pd_secret_arn }] : []) })
}
resource "aws_iam_role_policy" "analysis_scheduler" {
  count  = local.analysis_count
  name   = "invoke-discovery"
  role   = data.aws_iam_role.analysis["scheduler"].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.analysis["discovery"].arn }] })
}
resource "aws_iam_role_policy" "analysis_lambda" {
  for_each = local.analysis_functions
  name     = "analysis-${each.key}-${var.aws_region}"
  role     = data.aws_iam_role.analysis[each.key].name
  policy = jsonencode({ Version = "2012-10-17", Statement = concat([
    { Sid = "OwnLogs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.analysis[each.key].arn}:log-stream:*" }
    ], [local.analysis_report, local.analysis_read_report], [for s in [
      local.analysis_provenance, local.analysis_deny_workspace, local.analysis_requests_list,
      { Sid = "ListSweep", Effect = "Allow", Action = "s3:ListBucket", Resource = local.analysis_bucket, Condition = { StringLike = { "s3:prefix" = ["_boundary-close/status/", local.analysis_cursor, local.analysis_dispatch] } } },
      { Sid = "OwnCursor", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${local.analysis_bucket}/${local.analysis_cursor}" },
      { Sid = "RecordDispatch", Effect = "Allow", Action = "s3:PutObject", Resource = "${local.analysis_bucket}/${local.analysis_dispatch}", Condition = { StringEquals = { "s3:if-none-match" = "*" } } },
      { Sid = "Enqueue", Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.analysis[0].arn }
      ] : s if each.key == "discovery"], [for s in [
      { Sid = "Consume", Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], Resource = aws_sqs_queue.analysis[0].arn },
      { Sid = "InvokeReviewedEndpoint", Effect = "Allow", Action = "bedrock-agentcore:InvokeAgentRuntime", Resource = [aws_bedrockagentcore_agent_runtime.analysis[0].agent_runtime_arn, aws_bedrockagentcore_agent_runtime_endpoint.analysis[0].agent_runtime_endpoint_arn] }
  ] : s if each.key == "worker"]) })
}
