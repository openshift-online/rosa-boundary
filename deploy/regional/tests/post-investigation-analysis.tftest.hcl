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
  mock_resource "aws_sqs_queue" {
    defaults = { "arn" : "arn:aws:sqs:us-east-1:123456789012:queue", "url" : "https://sqs.us-east-1.amazonaws.com/123456789012/queue" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = { "arn" : "arn:aws:ecr:us-east-1:123456789012:repository/test", "repository_url" : "123456789012.dkr.ecr.us-east-1.amazonaws.com/test" }
  }
  mock_resource "aws_bedrockagentcore_agent_runtime" {
    defaults = { "agent_runtime_id" : "rosa_boundary_dev_analysis-a1b2c3d4e5", "agent_runtime_arn" : "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/rosa_boundary_dev_analysis-a1b2c3d4e5" }
  }
  mock_resource "aws_bedrockagentcore_agent_runtime_endpoint" {
    defaults = { "agent_runtime_endpoint_arn" : "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/rosa_boundary_dev_analysis-a1b2c3d4e5/runtime-endpoint/reviewed" }
  }
}
variables {
  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000", "subnet-11111111111111111"]
  keycloak_issuer_url  = "https://auth.example.com/auth/realms/EmployeeIDP"
  required_groups      = ["ai-sd-sre"]
  enable_kube_proxy    = false
  claude_default_model = "us.anthropic.claude-sonnet-5"
  bedrock_model_agreements = {
    "anthropic.claude-sonnet-5"                = "offer-test-sonnet"
    "anthropic.claude-haiku-4-5-20251001-v1:0" = "offer-test-haiku"
  }
}

override_data {
  target = data.aws_subnet.bedrock_runtime["subnet-00000000000000000"]
  values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "use1-az1" }
}
override_data {
  target = data.aws_subnet.bedrock_runtime["subnet-11111111111111111"]
  values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "use1-az2" }
}
run "default_off" {
  command = plan
  plan_options { target = [aws_ecr_repository.analysis, aws_bedrockagentcore_agent_runtime.analysis, aws_lambda_function.analysis] }
  assert {
    condition     = length(aws_ecr_repository.analysis) + length(aws_bedrockagentcore_agent_runtime.analysis) + length(aws_lambda_function.analysis) == 0
    error_message = "Unconfigured regions must not acquire analysis infrastructure."
  }
}
run "bootstrap" {
  command = apply
  plan_options { target = [aws_ecr_repository.analysis, aws_lambda_function.analysis, aws_s3_bucket_policy.audit] }
  variables { post_investigation_analysis = {} }
  assert {
    condition     = one(aws_ecr_repository.analysis[*].image_tag_mutability) == "IMMUTABLE" && length(aws_lambda_function.analysis) == 0 && strcontains(aws_s3_bucket_policy.audit.policy, "ReserveAnalysisObjects")
    error_message = "Bootstrap only the image repo, no runtime or workload roles."
  }
}
run "reject_unpinned_runtime" {
  command = plan
  plan_options { target = [aws_ecr_repository.analysis] }
  variables { post_investigation_analysis = { runtime_version = "LATEST" } }
  expect_failures = [var.post_investigation_analysis]
}
run "reject_unapproved_model" {
  command = plan
  plan_options { target = [aws_ecr_repository.analysis] }
  variables { post_investigation_analysis = { model_id = "us.anthropic.claude-haiku-5-5" } }
  expect_failures = [var.post_investigation_analysis]
}
run "manual_report" {
  command = apply
  plan_options { target = [aws_lambda_event_source_mapping.analysis, aws_scheduler_schedule.analysis, aws_cloudwatch_metric_alarm.analysis_queue, aws_cloudwatch_metric_alarm.analysis_missed_sweeps, aws_iam_role_policy.analysis_lambda, aws_s3_bucket_policy.audit] }
  variables {
    post_investigation_analysis = {
      image_digest          = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      https_prefix_list_ids = ["pl-abcd1234"]
    }
  }
  assert {
    condition = aws_lambda_event_source_mapping.analysis[0].enabled == false && aws_scheduler_schedule.analysis[0].state == "DISABLED" && (
      aws_bedrockagentcore_agent_runtime.analysis[0].network_configuration[0].network_mode == "VPC" &&
      aws_bedrockagentcore_agent_runtime_endpoint.analysis[0].agent_runtime_version == "1" && aws_bedrockagentcore_agent_runtime.analysis[0].environment_variables["MODEL_ID"] == "us.anthropic.claude-haiku-4-5-20251001-v1:0" &&
      !strcontains(aws_iam_role_policy.analysis_runtime[0].policy, "execute-api") && alltrue([for k, fn in aws_lambda_function.analysis : fn.handler == "${k}.handler" && fn.source_code_hash == data.archive_file.analysis[0].output_base64sha256 && !strcontains(aws_iam_role_policy.analysis_lambda[k].policy, "execute-api")]) && length(aws_cloudwatch_metric_alarm.analysis_queue) == 2 && length(aws_cloudwatch_metric_alarm.analysis_missed_sweeps) == 0 && strcontains(aws_s3_bucket_policy.audit.policy, "ReserveAnalysisObjects")
    )
    error_message = "Manual report requires a pinned private runtime, real ZIPs, alarms, protected S3 outputs and no schedule, queue consumption or KB grants."
  }
  assert {
    condition = alltrue([for p in [aws_iam_role_policy.analysis_runtime[0], aws_iam_role_policy.analysis_lambda["discovery"]] :
      anytrue([for stmt in jsondecode(p.policy).Statement : stmt.Effect == "Deny" && stmt.Action == "s3:GetObject" && stmt.Resource == "${aws_s3_bucket.audit.arn}/_boundary-close/evidence/*/workspace/*"])
      ]) && anytrue([for stmt in jsondecode(aws_iam_role_policy.analysis_runtime[0].policy).Statement :
      stmt.Effect == "Deny" && stmt.Action == "s3:GetObjectVersion" && stmt.Resource == "${aws_s3_bucket.audit.arn}/_boundary-close/evidence/*/workspace/*/*"
    ])
    error_message = "S3 wildcards span slashes: deny unversioned workspace reads and versioned nested files."
  }
  assert {
    condition     = sort([for f in data.archive_file.analysis[0].source : f.filename]) == sort(["discovery.py", "jobs.py", "worker.py"])
    error_message = "Package only the two handlers and shared jobs module at the ZIP root."
  }
  assert {
    condition     = alltrue([for p in aws_iam_role_policy.analysis_lambda : anytrue([for s in jsondecode(p.policy).Statement : s.Action == "s3:GetObject" && s.Resource == "${aws_s3_bucket.audit.arn}/_boundary-analysis/reports/*.json"])])
    error_message = "Discovery and worker must validate the existing report before acknowledging completion."
  }
  assert {
    condition = (
      one([for stmt in jsondecode(aws_iam_role_policy.analysis_runtime[0].policy).Statement : stmt.Resource if stmt.Effect == "Allow" && stmt.Action == "s3:GetObjectVersion"]) == "${aws_s3_bucket.audit.arn}/_boundary-close/evidence/fsap-*/attempts/*/workspace/.bash_history" &&
      one([for stmt in jsondecode(aws_iam_role_policy.analysis_runtime[0].policy).Statement : stmt.Resource if stmt.Action == "s3:PutObject"]) == "${aws_s3_bucket.audit.arn}/_boundary-analysis/reports/*.json" &&
      aws_sqs_queue.analysis[0].visibility_timeout_seconds >= 6 * aws_lambda_function.analysis["worker"].timeout
    )
    error_message = "The runtime may read only pinned Bash history and write new reports; queue visibility must cover retries."
  }

}
run "scheduled_reports_pinned_version" {
  command = apply
  plan_options { target = [aws_lambda_event_source_mapping.analysis, aws_scheduler_schedule.analysis, aws_cloudwatch_metric_alarm.analysis_queue, aws_cloudwatch_metric_alarm.analysis_missed_sweeps, aws_iam_role_policy.analysis_lambda, aws_s3_bucket_policy.audit] }
  variables {
    post_investigation_analysis = {
      image_digest          = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      https_prefix_list_ids = ["pl-abcd1234"]
      processing_enabled    = true
      pd_secret_arn         = "arn:aws:secretsmanager:us-east-1:123456789012:secret:analysis/incident-read-test01"
      runtime_version       = "3"
    }
  }
  assert {
    condition = (
      aws_lambda_event_source_mapping.analysis[0].enabled && aws_lambda_event_source_mapping.analysis[0].batch_size == 1 &&
      aws_scheduler_schedule.analysis[0].state == "ENABLED" && length(aws_cloudwatch_metric_alarm.analysis_missed_sweeps) == 1 &&
      aws_bedrockagentcore_agent_runtime_endpoint.analysis[0].agent_runtime_version == "3" &&
      aws_lambda_function.analysis["worker"].environment[0].variables["RUNTIME_QUALIFIER"] == "reviewed"
    )
    error_message = "Scheduled jobs must consume one message at a time and invoke the reviewed endpoint."
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_iam_role_policy.analysis_runtime[0].policy).Statement : s.Resource if s.Action == "secretsmanager:GetSecretValue"]) == var.post_investigation_analysis.pd_secret_arn &&
      alltrue([for p in aws_iam_role_policy.analysis_lambda : !strcontains(p.policy, "secretsmanager:")]) &&
      alltrue([for policy in concat([aws_iam_role_policy.analysis_runtime[0].policy], [for p in aws_iam_role_policy.analysis_lambda : p.policy]) :
        !strcontains(policy, "execute-api:") && !strcontains(policy, "dynamodb:") && !strcontains(policy, "_boundary-analysis/checkpoints")
      ])
    )
    error_message = "Only the runtime may read the incident secret; no job needs API Gateway, DynamoDB or checkpoints."
  }
}
run "reject_dispatch_without_pd_credential" {
  command = plan
  plan_options { target = [aws_ecr_repository.analysis] }
  variables { post_investigation_analysis = {
    image_digest          = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    https_prefix_list_ids = ["pl-abcd1234"]
    processing_enabled    = true
  } }
  expect_failures = [var.post_investigation_analysis]
}
run "automated_reports_without_any_kb" {
  command = apply
  plan_options { target = [aws_lambda_event_source_mapping.analysis, aws_scheduler_schedule.analysis, aws_cloudwatch_metric_alarm.analysis_queue, aws_cloudwatch_metric_alarm.analysis_missed_sweeps, aws_iam_role_policy.analysis_lambda, aws_s3_bucket_policy.audit] }
  variables { post_investigation_analysis = {
    image_digest          = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    https_prefix_list_ids = ["pl-abcd1234"]
    processing_enabled    = true
    pd_secret_arn         = "arn:aws:secretsmanager:us-east-1:123456789012:secret:analysis/incident-read-test01"
  } }
  assert {
    condition = aws_lambda_event_source_mapping.analysis[0].enabled && aws_scheduler_schedule.analysis[0].state == "ENABLED" && (
      keys(aws_bedrockagentcore_agent_runtime.analysis[0].environment_variables) == sort(["AUDIT_BUCKET", "DEPLOYMENT", "MODEL_ID", "PD_SECRET_ARN"]) &&
      keys(aws_lambda_function.analysis["discovery"].environment[0].variables) == sort(["AUDIT_BUCKET", "DEPLOYMENT", "JOB_QUEUE_URL"]) &&
      keys(aws_lambda_function.analysis["worker"].environment[0].variables) == sort(["AUDIT_BUCKET", "DEPLOYMENT", "RUNTIME_ARN", "RUNTIME_QUALIFIER"]) &&
      alltrue([for pol in aws_iam_role_policy.analysis_lambda : !strcontains(pol.policy, "execute-api") && strcontains(pol.policy, "_boundary-analysis/reports/*.json")]) &&
      !strcontains(aws_iam_role_policy.analysis_runtime[0].policy, "execute-api") && strcontains(aws_iam_role_policy.analysis_runtime[0].policy, "s3:if-none-match")
    )
    error_message = "Scheduled report jobs must use real discovery and S3 reports without KB access."
  }
}
run "reject_cross_region_incident_secret" {
  command = plan
  plan_options { target = [aws_ecr_repository.analysis] }
  variables { post_investigation_analysis = {
    pd_secret_arn = "arn:aws:secretsmanager:us-west-2:123456789012:secret:analysis/incident-read-test01"
  } }
  expect_failures = [var.post_investigation_analysis]
}
