terraform {
  required_version = ">= 1.15, < 2.0"

  required_providers {
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.8.1, < 3.0"
    }
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.41.0, < 7.0"
    }
  }
}

data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  region     = data.aws_region.current.region
  partition  = data.aws_partition.current.partition
  lambda_dir = "${path.module}/../../../lambda"
  seed_context_permissions = var.seed_context_function_arn == null ? [] : [{
    Sid      = "InvokeSeedContext"
    Effect   = "Allow"
    Action   = "lambda:InvokeFunction"
    Resource = var.seed_context_function_arn
  }]
  seed_context_environment = var.seed_context_function_arn == null ? {} : {
    SEED_CONTEXT_FUNCTION_NAME = split(":", var.seed_context_function_arn)[6]
  }
  investigation_tags = {
    "aws:RequestTag/BoundaryResource" = "investigation"
    "aws:RequestTag/ManagedBy"        = "rosa-boundary-lambda"
  }
  investigation_tag_condition = {
    StringEquals = local.investigation_tags
    StringLike = {
      "aws:RequestTag/InvestigationID"     = "pd-*"
      "aws:RequestTag/PagerDutyIncidentID" = "?*"
    }
    "ForAllValues:StringEquals" = {
      "aws:TagKeys" = ["Name", "BoundaryResource", "ClusterID", "InvestigationID", "PagerDutyIncidentID", "ManagedBy", "CreatedAt"]
    }
  }
}

resource "aws_iam_role" "creator" {
  # IAM role names are account-wide and capped at 64 characters.
  name = "${substr(var.name, 0, 32)}-${substr(sha256(var.name), 0, 8)}-${local.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
  tags = var.tags
}

resource "aws_cloudwatch_log_group" "creator" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
  tags              = var.tags
}

resource "aws_iam_role_policy" "creator" {
  name = "pagerduty-create-investigation"
  role = aws_iam_role.creator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "DescribeAccessPoints"
        Effect   = "Allow"
        Action   = "elasticfilesystem:DescribeAccessPoints"
        Resource = var.filesystem_arn
      },
      {
        Sid       = "CreateInvestigationAccessPoint"
        Effect    = "Allow"
        Action    = "elasticfilesystem:CreateAccessPoint"
        Resource  = var.filesystem_arn
        Condition = local.investigation_tag_condition
      },
      {
        Sid    = "TagInvestigationAccessPointOnCreate"
        Effect = "Allow"
        Action = "elasticfilesystem:TagResource"
        # EFS authorizes inline CreateAccessPoint tags against the parent filesystem.
        Resource = var.filesystem_arn
        Condition = merge(local.investigation_tag_condition, {
          StringEquals = merge(local.investigation_tags, {
            "elasticfilesystem:CreateAction" = "CreateAccessPoint"
          })
        })
      },
      {
        Sid      = "CheckDurableCloseState"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = var.audit_bucket_arn
        Condition = {
          StringLike = {
            "s3:prefix" = ["_boundary-close/requests/*/pd-*/", "_boundary-close/status/*/pd-*.json"]
          }
        }
      },
      {
        Sid      = "WriteFunctionLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:${local.partition}:logs:${local.region}:${var.account_id}:log-group:${aws_cloudwatch_log_group.creator.name}:log-stream:*"
      },
    ], local.seed_context_permissions)
  })
}

data "archive_file" "creator" {
  type        = "zip"
  output_path = "${path.root}/.terraform/lambda/${var.name}-${local.region}.zip"

  dynamic "source" {
    for_each = {
      "handler.py"                = "${local.lambda_dir}/pagerduty-create-investigation/handler.py"
      "boundary_observability.py" = "${local.lambda_dir}/common/boundary_observability.py"
      "investigation_store.py"    = "${local.lambda_dir}/common/investigation_store.py"
    }
    content {
      filename = source.key
      content  = file(source.value)
    }
  }
}

resource "aws_lambda_function" "creator" {
  function_name    = var.name
  description      = "Create or reuse a Boundary investigation for a PagerDuty incident."
  role             = aws_iam_role.creator.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.14"
  architectures    = ["x86_64"]
  layers           = var.powertools_layer_revision == null ? [] : ["arn:aws:lambda:${local.region}:017000801446:layer:AWSLambdaPowertoolsPythonV3-python314-x86_64:${var.powertools_layer_revision}"]
  filename         = data.archive_file.creator.output_path
  source_code_hash = data.archive_file.creator.output_base64sha256
  timeout          = 30

  # EFS returned two access points for simultaneous creates with the same
  # client token. Serialize machine requests in this region; SQS retries busy
  # invocations. This does not serialize the separate human entrypoint.
  # shortcut: one machine creator per region, add per-investigation coordination if throughput requires it.
  reserved_concurrent_executions = 1

  lifecycle {
    precondition {
      condition     = var.powertools_layer_revision != null && contains(["us-east-1", "us-east-2", "us-west-2"], local.region)
      error_message = "A qualified regional Python 3.14 Powertools layer is required."
    }
  }

  environment {
    variables = merge({
      EFS_FILESYSTEM_ID          = split("/", var.filesystem_arn)[1]
      S3_AUDIT_BUCKET            = split(":", var.audit_bucket_arn)[5]
      AWS_ACCOUNT_ID             = var.account_id
      INVESTIGATION_EXPIRY_HOURS = tostring(var.investigation_expiry_hours)
    }, local.seed_context_environment)
  }

  depends_on = [aws_iam_role_policy.creator]
  tags       = var.tags
}
