# ROSAENG-77370: AMI validation, promotion, host retirement and the unattended
# S3 Files canary.
#
# Disabled by default with the rest of the pool.
#
# AWS publishes new ECS-optimized AL2023 AMIs through SSM public parameters,
# but a new AMI does not touch an already-running self-managed host. The fleet
# controller watches that parameter, proves the candidate with a disposable
# canary, promotes a numbered launch-template version, then replaces hosts
# session-aware. Nothing here promotes an AMI that has not passed a canary.

locals {
  fleet_metric_namespace = "ROSABoundary"

  ec2_canary_name = "${var.project}-${var.stage}-ami-canary"

  # AWS's official Amazon Linux 2023 base container. The moving tag is
  # resolved to a digest at the start of each run and that digest is reused
  # for every retry within the run, so a mid-run republish cannot change what
  # was tested.
  ec2_canary_image = "public.ecr.aws/amazonlinux/amazonlinux:2023"

  ec2_canary_fixture_key  = "canary/fixture.txt"
  ec2_canary_fixture_body = "rosa-boundary-s3files-canary-v1\n"
}


# A dedicated cluster is the isolation boundary for canary hosts: a canary
# instance registers here and therefore can never receive an investigation
# session, regardless of the attributes its launch template sets.
#
# The controller launches the canary host from the exact numbered launch
# template version under test and overrides only ECS_CLUSTER in user data.
# The AMI, block devices, metadata options, instance profile and security
# group - the things the canary exists to validate - come from the template
# unmodified. That single override is a declared deviation, documented in
# docs/runbooks/ec2-session-pool.md.
resource "aws_ecs_cluster" "ami_canary" {
  count = local.ec2_pool_count
  name  = local.ec2_canary_name

  tags = local.common_tags
}

# Dedicated fixture bucket. Separate from the content bucket so the canary
# identity never reaches published investigation content.
resource "aws_s3_bucket" "ec2_canary" {
  count         = local.ec2_pool_count
  bucket        = "${local.ec2_canary_name}-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}"
  force_destroy = true

  tags = merge(local.common_tags, {
    Name = local.ec2_canary_name
  })
}

resource "aws_s3_bucket_public_access_block" "ec2_canary" {
  count                   = local.ec2_pool_count
  bucket                  = aws_s3_bucket.ec2_canary[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "ec2_canary" {
  count  = local.ec2_pool_count
  bucket = aws_s3_bucket.ec2_canary[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "ec2_canary" {
  count  = local.ec2_pool_count
  bucket = aws_s3_bucket.ec2_canary[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

# Synthetic fixture. Deterministic content so the canary can byte-compare what
# it reads through the mount against what it expects. Carries no customer or
# investigation data.
resource "aws_s3_object" "ec2_canary_fixture" {
  count        = local.ec2_pool_count
  bucket       = aws_s3_bucket.ec2_canary[0].id
  key          = local.ec2_canary_fixture_key
  content      = local.ec2_canary_fixture_body
  content_type = "text/plain"

  tags = local.common_tags

  depends_on = [aws_s3_bucket_versioning.ec2_canary]
}

# Grant on the account-owned canary S3 Files service role. Identity lives in
# deploy/account/modules/shared-iam; this state owns only the grant.
resource "aws_iam_role_policy" "ec2_canary_files" {
  count = local.ec2_pool_count
  role  = data.aws_iam_role.ec2_canary_files[0].id
  name  = "canary-files-service${local.regional_policy_suffix}"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ListCanaryFixtures"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:ListBucketVersions"]
        Resource = aws_s3_bucket.ec2_canary[0].arn
      },
      {
        Sid      = "SynchronizeCanaryFixtures"
        Effect   = "Allow"
        Action   = ["s3:GetObject*", "s3:PutObject*", "s3:DeleteObject*", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"]
        Resource = "${aws_s3_bucket.ec2_canary[0].arn}/*"
      }
    ]
  })
}

resource "aws_s3files_file_system" "ec2_canary" {
  count = local.ec2_pool_count

  bucket   = aws_s3_bucket.ec2_canary[0].arn
  prefix   = "canary/"
  role_arn = data.aws_iam_role.ec2_canary_files[0].arn

  tags = merge(local.common_tags, {
    Name = local.ec2_canary_name
  })

  depends_on = [
    aws_iam_role_policy.ec2_canary_files,
    aws_s3_bucket_versioning.ec2_canary,
  ]
}

resource "aws_security_group" "ec2_canary_task" {
  count       = local.ec2_pool_count
  name        = "${local.ec2_canary_name}-task-sg"
  description = "AMI canary task ENI. Egress only."
  vpc_id      = var.vpc_id

  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(local.common_tags, {
    Name = "${local.ec2_canary_name}-task-sg"
  })
}

resource "aws_security_group" "ec2_canary_files" {
  count       = local.ec2_pool_count
  name        = "${local.ec2_canary_name}-files-sg"
  description = "S3 Files NFS from the AMI canary task only"
  vpc_id      = var.vpc_id

  tags = merge(local.common_tags, {
    Name = "${local.ec2_canary_name}-files-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "ec2_canary_files_from_task" {
  count                        = local.ec2_pool_count
  security_group_id            = aws_security_group.ec2_canary_files[0].id
  referenced_security_group_id = aws_security_group.ec2_canary_task[0].id
  description                  = "NFS from the AMI canary task only"
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
}

resource "aws_s3files_mount_target" "ec2_canary" {
  for_each = local.ec2_pool_enabled ? {
    for az, ids in local.content_subnets_by_az : az => sort(ids)[0]
  } : {}

  file_system_id  = aws_s3files_file_system.ec2_canary[0].id
  subnet_id       = each.value
  security_groups = [aws_security_group.ec2_canary_files[0].id]

  depends_on = [
    aws_vpc_security_group_ingress_rule.ec2_canary_files_from_task,
    aws_s3files_file_system_policy.ec2_canary,
  ]
}

# Only the canary task identity may mount, read-only, over TLS. The
# investigation task role is not granted access here, and the canary role is
# not granted access to the content file systems.
resource "aws_s3files_file_system_policy" "ec2_canary" {
  count          = local.ec2_pool_count
  file_system_id = aws_s3files_file_system.ec2_canary[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyWriteAndRoot"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3files:ClientWrite", "s3files:ClientRootAccess"]
        Resource  = aws_s3files_file_system.ec2_canary[0].arn
      },
      {
        Sid       = "AllowCanaryMount"
        Effect    = "Allow"
        Principal = { AWS = data.aws_iam_role.ec2_canary_task[0].arn }
        Action    = "s3files:ClientMount"
        Resource  = aws_s3files_file_system.ec2_canary[0].arn
      },
      {
        Sid       = "DenyOtherPrincipals"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3files:ClientMount"
        Resource  = aws_s3files_file_system.ec2_canary[0].arn
        Condition = {
          ArnNotEquals = { "aws:PrincipalArn" = data.aws_iam_role.ec2_canary_task[0].arn }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3files:ClientMount", "s3files:ClientWrite", "s3files:ClientRootAccess"]
        Resource  = aws_s3files_file_system.ec2_canary[0].arn
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      }
    ]
  })
}


# Canary container logs. Separate from the controller's own group because on
# the EC2 launch type the awslogs driver authenticates as the container
# instance role, not the task execution role, unless
# ECS_ENABLE_AWSLOGS_EXECUTIONROLE_OVERRIDE is set - which the bootstrap
# deliberately does not set. The node role is granted this group in iam.tf.
resource "aws_cloudwatch_log_group" "ec2_canary" {
  count             = local.ec2_pool_count
  name              = "/ecs/${local.ec2_canary_name}"
  retention_in_days = var.log_retention_days

  tags = local.common_tags
}

resource "aws_cloudwatch_log_group" "ec2_fleet" {
  count             = local.ec2_pool_count
  name              = "/aws/lambda/${var.project}-${var.stage}-ec2-fleet"
  retention_in_days = var.log_retention_days

  tags = local.common_tags
}

data "archive_file" "ec2_fleet" {
  count       = local.ec2_pool_count
  type        = "zip"
  output_path = "${path.module}/.terraform/lambda/ec2-fleet.zip"

  source {
    filename = "handler.py"
    content  = file("${path.module}/../../lambda/ec2-fleet/handler.py")
  }

  source {
    filename = "host_admission.py"
    content  = file("${path.module}/../../lambda/common/host_admission.py")
  }

  # The canary host must boot the SAME bootstrap a session host boots -
  # including `dnf install amazon-cloudwatch-agent` and the ECS hardening
  # flags, which are the steps most likely to break on an AMI bump. Only the
  # cluster and the pool attribute differ, so a canary cannot receive a
  # session. Shipping the rendered script in the package avoids both the
  # Lambda environment size limit and a second copy of the template.
  source {
    filename = "canary_bootstrap.sh"
    content = templatefile("${path.module}/ec2-bootstrap.sh.tftpl", {
      cluster_name         = aws_ecs_cluster.ami_canary[0].name
      pool_attribute_key   = local.ec2_pool_attribute_key
      pool_attribute_value = "canary"
      cwagent_namespace    = local.ec2_pool_cwagent_namespace
    })
  }
}

resource "aws_lambda_function" "ec2_fleet" {
  count            = local.ec2_pool_count
  filename         = data.archive_file.ec2_fleet[0].output_path
  function_name    = "${var.project}-${var.stage}-ec2-fleet"
  description      = "Validate AL2023 AMIs, run the S3 Files canary, promote launch-template versions and retire session pool hosts."
  role             = data.aws_iam_role.ec2_fleet_lambda[0].arn
  handler          = "handler.lambda_handler"
  source_code_hash = data.archive_file.ec2_fleet[0].output_base64sha256
  runtime          = "python3.11"
  architectures    = ["x86_64"]
  timeout          = 900
  memory_size      = 256

  # One controller at a time. Concurrent reconciles would duplicate canary
  # hosts and race each other's promotions.
  reserved_concurrent_executions = 1

  environment {
    variables = {
      ENVIRONMENT            = var.stage
      AWS_REGION_NAME        = var.aws_region
      METRIC_NAMESPACE       = local.fleet_metric_namespace
      ECS_CLUSTER            = aws_ecs_cluster.main.name
      CANARY_CLUSTER         = aws_ecs_cluster.ami_canary[0].name
      ASG_NAME               = aws_autoscaling_group.ec2_session_pool[0].name
      LAUNCH_TEMPLATE_ID     = aws_launch_template.ec2_session_pool[0].id
      SSM_AMI_PARAMETER      = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
      EXPECTED_ARCHITECTURE  = "x86_64"
      CANARY_IMAGE           = local.ec2_canary_image
      CANARY_FILE_SYSTEM_ID  = aws_s3files_file_system.ec2_canary[0].id
      CANARY_FILE_SYSTEM_ARN = aws_s3files_file_system.ec2_canary[0].arn
      CANARY_FIXTURE_PATH    = "/mnt/canary/fixture.txt"
      CANARY_FIXTURE_SHA256  = sha256(local.ec2_canary_fixture_body)
      CANARY_TASK_ROLE_ARN   = data.aws_iam_role.ec2_canary_task[0].arn
      CANARY_EXEC_ROLE_ARN   = data.aws_iam_role.execution.arn
      CANARY_SUBNET_IDS      = join(",", var.subnet_ids)
      CANARY_TASK_SG         = aws_security_group.ec2_canary_task[0].id
      CANARY_LOG_GROUP       = aws_cloudwatch_log_group.ec2_canary[0].name
      CANARY_NAME            = local.ec2_canary_name
      POOL_NODE_SG           = aws_security_group.ec2_session_pool_node[0].id
      CANARY_MAX_RETRIES     = tostring(var.ec2_canary_max_retries)
      READY_SLOT_FLOOR       = tostring(var.ec2_pool_ready_floor)
      ROLLOUT_BATCH          = tostring(var.ec2_pool_rollout_batch)
      MAX_HOST_AGE_DAYS      = tostring(var.ec2_pool_max_host_age_days)
      POOL_MAX_SIZE          = tostring(var.ec2_pool_max_size)
      HOST_ADMISSION_TABLE   = aws_dynamodb_table.host_admission[0].name
      # Session placement on EC2 is refused until fail-closed host admission
      # exists. The controller reads this to keep promotion and retirement
      # honest about what it is and is not protecting.
      SESSION_PLACEMENT_ENABLED = "false"
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.ec2_fleet,
    aws_iam_role_policy.ec2_fleet_lambda,
  ]

  tags = local.common_tags
}

# Scheduler rather than an EventBridge rule: it gives per-schedule flexible
# time windows and a single target role, and the candidate path needs one-off
# invocations that a rate() rule cannot express. This is the repository's
# first aws_scheduler_schedule; existing schedules use
# aws_cloudwatch_event_rule (see lambda-reap-tasks.tf).

resource "aws_iam_role_policy" "ec2_fleet_scheduler" {
  count = local.ec2_pool_count
  role  = data.aws_iam_role.ec2_fleet_scheduler[0].id
  name  = "invoke-ec2-fleet${local.regional_policy_suffix}"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.ec2_fleet[0].arn
    }]
  })
}

# Hourly baseline canary against the currently promoted AMI, whether or not it
# changed. Baseline freshness is itself an alarm condition, so this schedule
# running is part of the evidence.
resource "aws_scheduler_schedule" "ec2_canary_baseline" {
  count       = local.ec2_pool_count
  name        = "${local.ec2_canary_name}-baseline"
  description = "Hourly S3 Files baseline canary against the promoted session pool AMI."
  group_name  = "default"

  flexible_time_window {
    mode = "OFF"
  }

  schedule_expression          = var.ec2_canary_baseline_schedule
  schedule_expression_timezone = "UTC"

  target {
    arn      = aws_lambda_function.ec2_fleet[0].arn
    role_arn = data.aws_iam_role.ec2_fleet_scheduler[0].arn
    input    = jsonencode({ action = "canary", run_type = "baseline" })

    retry_policy {
      # reserved_concurrent_executions = 1 means a schedule landing during a
      # long reconcile is throttled. Without retries that invocation is lost
      # and the baseline-freshness alarm fires for a scheduling artefact
      # rather than a real canary failure.
      maximum_retry_attempts = 3
    }
  }
}

resource "aws_scheduler_schedule" "ec2_fleet_reconcile" {
  count       = local.ec2_pool_count
  name        = "${local.ec2_pool_name}-reconcile"
  description = "Check the published AL2023 AMI and reconcile session pool capacity and retirement."
  group_name  = "default"

  flexible_time_window {
    mode = "OFF"
  }

  schedule_expression          = var.ec2_ami_refresh_schedule
  schedule_expression_timezone = "UTC"

  target {
    arn      = aws_lambda_function.ec2_fleet[0].arn
    role_arn = data.aws_iam_role.ec2_fleet_scheduler[0].arn
    input    = jsonencode({ action = "reconcile" })

    retry_policy {
      # reserved_concurrent_executions = 1 means a schedule landing during a
      # long reconcile is throttled. Without retries that invocation is lost
      # and the baseline-freshness alarm fires for a scheduling artefact
      # rather than a real canary failure.
      maximum_retry_attempts = 3
    }
  }
}

# Fast capacity loop. ReadySlots and OverdueHosts drive alarms with short
# evaluation windows, so they must be emitted far more often than the 6-hourly
# AMI reconcile. This invokes the same controller with a lightweight action that
# only reaps, heartbeats, scales out, retires drained hosts and publishes the
# capacity metrics - never AMI discovery or the candidate canary.
resource "aws_scheduler_schedule" "ec2_capacity_reconcile" {
  count       = local.ec2_pool_count
  name        = "${local.ec2_pool_name}-capacity"
  description = "Publish ReadySlots/OverdueHosts and maintain pool capacity frequently enough to drive the capacity alarms."
  group_name  = "default"

  flexible_time_window {
    mode = "OFF"
  }

  schedule_expression          = var.ec2_capacity_reconcile_schedule
  schedule_expression_timezone = "UTC"

  target {
    arn      = aws_lambda_function.ec2_fleet[0].arn
    role_arn = data.aws_iam_role.ec2_fleet_scheduler[0].arn
    input    = jsonencode({ action = "capacity" })

    retry_policy {
      # Reserved concurrency of one throttles a capacity run that lands during a
      # canary or AMI reconcile; retry so a single short invocation is not lost
      # and the capacity metrics stay fresh across the alarm window.
      maximum_retry_attempts = 3
    }
  }
}

# ASG termination lifecycle backstop. The controller normally retires a host
# itself; this catches terminations it did not start.
resource "aws_cloudwatch_event_rule" "ec2_pool_lifecycle" {
  count = local.ec2_pool_count
  name  = "${local.ec2_pool_name}-lifecycle"

  event_pattern = jsonencode({
    source        = ["aws.autoscaling"]
    "detail-type" = ["EC2 Instance-terminate Lifecycle Action"]
    detail = {
      AutoScalingGroupName = [aws_autoscaling_group.ec2_session_pool[0].name]
    }
  })

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "ec2_pool_lifecycle" {
  count     = local.ec2_pool_count
  rule      = aws_cloudwatch_event_rule.ec2_pool_lifecycle[0].name
  target_id = "Ec2FleetLifecycle"
  arn       = aws_lambda_function.ec2_fleet[0].arn
}

resource "aws_lambda_permission" "ec2_pool_lifecycle" {
  count         = local.ec2_pool_count
  statement_id  = "AllowSessionPoolLifecycleEvents"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ec2_fleet[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.ec2_pool_lifecycle[0].arn
}


# Two consecutive failed baselines. CanaryFailure is 1 for a failed terminal
# result and 0 for a pass, so a sustained 1 is two failures in a row.
resource "aws_cloudwatch_metric_alarm" "ec2_canary_baseline_failing" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_canary_name}-baseline-failing"
  alarm_description   = "Two consecutive S3 Files baseline canary failures. Native S3 Files mounts on the promoted AMI are not proven; AMI promotion is blocked."
  namespace           = local.fleet_metric_namespace
  metric_name         = "CanaryFailure"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 2
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    Environment = var.stage
    Region      = var.aws_region
    RunType     = "baseline"
  }

  tags = local.common_tags
}

# Baseline freshness. Dimensioned on RunType = baseline specifically so a
# candidate result can never satisfy it.
resource "aws_cloudwatch_metric_alarm" "ec2_canary_baseline_stale" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_canary_name}-baseline-stale"
  alarm_description   = "No S3 Files baseline canary result for 75 minutes. A candidate result does not satisfy baseline freshness."
  namespace           = local.fleet_metric_namespace
  metric_name         = "CanaryCompleted"
  statistic           = "Sum"
  period              = 4500
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"

  dimensions = {
    Environment = var.stage
    Region      = var.aws_region
    RunType     = "baseline"
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "ec2_canary_promotion_blocked" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_canary_name}-promotion-blocked"
  alarm_description   = "A candidate AMI exhausted its canary retries. The last known-good launch template version remains active and hosts are not being rotated."
  namespace           = local.fleet_metric_namespace
  metric_name         = "PromotionBlocked"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    Environment = var.stage
    Region      = var.aws_region
  }

  tags = local.common_tags
}
