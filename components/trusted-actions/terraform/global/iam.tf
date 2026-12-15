# All IAM resources are account-global; role and policy names must be unique
# per account regardless of region.
#
# Three policies reference resources that are per-regional-deployment:
#
#   cwl_to_firehose   — grants PutRecord on the Firehose delivery stream.
#                       Wildcarded to arn:aws:firehose:*:ACCOUNT:deliverystream/APP_NAME-audit-logs
#                       so the same role works in every region.
#
#   firehose_audit_logs — grants PutLogEvents on the Firehose error log group.
#                         Wildcarded to arn:aws:logs:*:ACCOUNT:log-group:/aws/kinesisfirehose/APP_NAME-audit-logs:*
#
#   task_app            — SQLite/EC2 runtime permissions (S3 + CloudWatch).
# Application/audit access uses ACCOUNT-ENVIRONMENT-SUFFIX-*; config reads
# use ACCOUNT-ENVIRONMENT-config-SUFFIX-*/config/*. Separate patterns keep
# the config bucket read-only to this legacy task role.
#
#
# The wildcard scope is narrow: it only covers the predictable resource names
# this project creates and is further constrained by the Firehose / CWL service
# principal trust policies.

data "aws_caller_identity" "current" {}

locals {
  # Matches both regional bucket naming patterns:
  #   application/audit: ACCOUNT-ENVIRONMENT-SUFFIX-REGION
  #   config:            ACCOUNT-ENVIRONMENT-config-SUFFIX-REGION
  # Region wildcards keep this account-global policy independent of the set of
  # regional workspaces.
  #
  # The Firehose policy appends an audit-log prefix to the application pattern.
  # AWS ARN wildcards are not path-aware (`*` matches `/`), so the key-prefix
  # suffix is not a complete path-segment boundary. Only regional task roles
  # can craft such a key, and their PutObject grant is limited to
  # trusted-actions/*; this workspace remains region-count-agnostic.
  s3_bucket_arn_pattern        = "arn:aws:s3:::${data.aws_caller_identity.current.account_id}-${var.environment}-${var.s3_bucket_name_suffix}-*"
  s3_config_bucket_arn_pattern = "arn:aws:s3:::${data.aws_caller_identity.current.account_id}-${var.environment}-config-${var.s3_bucket_name_suffix}-*"
}

# ── EC2 Instance Role ──────────────────────────────────────────────────────────
#
# Required by the SQLite/EC2 path (enable_aurora = false): the ECS host
# assumes this role for the ECS agent and SSM. Aurora/Fargate does not use it.

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ecs_instance" {
  name               = "${var.app_name}-ecs-instance"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "ecs_instance_core" {
  role       = aws_iam_role.ecs_instance.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonEC2ContainerServiceforEC2Role"
}

resource "aws_iam_role_policy_attachment" "ecs_instance_ssm" {
  role       = aws_iam_role.ecs_instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ecs_instance" {
  name = "${var.app_name}-ecs-instance"
  role = aws_iam_role.ecs_instance.name
}

# ── ECS Task Execution Role ────────────────────────────────────────────────────

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "task_execution" {
  name               = "${var.app_name}-task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "task_execution_core" {
  role       = aws_iam_role.task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_policy" "read_secrets" {
  name = "${var.app_name}-read-secrets"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = [aws_secretsmanager_secret.app.arn]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "task_execution_secrets" {
  role       = aws_iam_role.task_execution.name
  policy_arn = aws_iam_policy.read_secrets.arn
}

# ── ECS Task Role (SQLite/EC2 path) ───────────────────────────────────────────
#
# Used when enable_aurora = false (SQLite on EC2). Aurora/Fargate uses the
# region-owned APP_NAME-task-REGION role in terraform/regional/iam.tf, whose
# rds-db:connect grant is scoped to that region's Aurora cluster.

resource "aws_iam_role" "task" {
  name               = "${var.app_name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_policy" "task_app" {
  name = "${var.app_name}-task-app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["s3:GetObject", "s3:ListBucket"]
        Resource  = [local.s3_bucket_arn_pattern, "${local.s3_bucket_arn_pattern}/*"]
        Condition = { StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id } }
      },
      {
        Effect    = "Allow"
        Action    = ["s3:PutObject"]
        Resource  = ["${local.s3_bucket_arn_pattern}/trusted-actions/*"]
        Condition = { StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id } }
      },
      {
        Effect    = "Allow"
        Action    = ["s3:GetObject"]
        Resource  = ["${local.s3_config_bucket_arn_pattern}/config/*"]
        Condition = { StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id } }
      },
      {
        Effect   = "Allow"
        Action   = ["cloudwatch:PutMetricData"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "task_app" {
  role       = aws_iam_role.task.name
  policy_arn = aws_iam_policy.task_app.arn
}


# ── CloudWatch Logs -> Firehose role ──────────────────────────────────────────
#
# Service principal: logs.amazonaws.com (without region) so the same role can
# be assumed by CloudWatch Logs in any region. The SourceArn condition restricts
# assumption to log groups in this account across all regions.

data "aws_iam_policy_document" "cwl_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:logs:*:${data.aws_caller_identity.current.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "cwl_to_firehose" {
  name               = "${var.app_name}-cwl-to-firehose"
  assume_role_policy = data.aws_iam_policy_document.cwl_assume.json
}

resource "aws_iam_policy" "cwl_to_firehose" {
  name = "${var.app_name}-cwl-to-firehose"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["firehose:PutRecord", "firehose:PutRecordBatch"]
      # Wildcarded across regions — every regional deployment creates a Firehose
      # stream with this predictable name.
      Resource = ["arn:aws:firehose:*:${data.aws_caller_identity.current.account_id}:deliverystream/${var.app_name}-audit-logs"]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cwl_to_firehose" {
  role       = aws_iam_role.cwl_to_firehose.name
  policy_arn = aws_iam_policy.cwl_to_firehose.arn
}

# ── Firehose -> S3 role ────────────────────────────────────────────────────────

data "aws_iam_policy_document" "firehose_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["firehose.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "firehose_audit_logs" {
  name               = "${var.app_name}-firehose-audit-logs"
  assume_role_policy = data.aws_iam_policy_document.firehose_assume.json
}

resource "aws_iam_policy" "firehose_audit_logs" {
  name = "${var.app_name}-firehose-audit-logs"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["s3:PutObject", "s3:PutObjectRetention", "s3:AbortMultipartUpload"]
        Resource = [
          "${local.s3_bucket_arn_pattern}/audit-logs/*",
          "${local.s3_bucket_arn_pattern}/audit-logs-errors/*",
        ]
        Condition = { StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id } }
      },
      {
        Effect = "Allow"
        Action = [
          "s3:GetBucketLocation",
          "s3:ListBucket",
          "s3:ListBucketMultipartUploads",
          "s3:GetBucketObjectLockConfiguration",
        ]
        Resource  = [local.s3_bucket_arn_pattern]
        Condition = { StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id } }
      },
      {
        Effect = "Allow"
        Action = ["logs:PutLogEvents"]
        # Wildcarded across regions — every regional deployment creates this log
        # group with the same predictable name.
        Resource = ["arn:aws:logs:*:${data.aws_caller_identity.current.account_id}:log-group:/aws/kinesisfirehose/${var.app_name}-audit-logs:*"]
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "firehose_audit_logs" {
  role       = aws_iam_role.firehose_audit_logs.name
  policy_arn = aws_iam_policy.firehose_audit_logs.arn
}
