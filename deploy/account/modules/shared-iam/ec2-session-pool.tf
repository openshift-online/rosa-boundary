
resource "aws_iam_role" "ec2_node" {
  count       = var.enable_ec2_session_pool_roles ? 1 : 0
  name        = "${var.role_name_prefix}-ec2-node"
  description = "ECS container instance identity for the Boundary session pool. Permissions are granted by the regional root."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })

  tags = local.common_tags
}

resource "aws_iam_instance_profile" "ec2_node" {
  count = var.enable_ec2_session_pool_roles ? 1 : 0
  name  = "${var.role_name_prefix}-ec2-node"
  role  = aws_iam_role.ec2_node[0].name

  tags = local.common_tags
}

resource "aws_iam_role" "ec2_fleet_lambda" {
  count       = var.enable_ec2_session_pool_roles ? 1 : 0
  name        = "${var.role_name_prefix}-ec2-fleet-lambda"
  description = "Fleet controller for the Boundary session pool. Permissions are granted by the regional root."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })

  tags = local.common_tags
}

resource "aws_iam_role" "ec2_canary_task" {
  count       = var.enable_ec2_session_pool_roles ? 1 : 0
  name        = "${var.role_name_prefix}-ec2-canary-task"
  description = "Disposable AMI canary task identity. Reaches only canary resources; never investigation data."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })

  tags = local.common_tags
}

resource "aws_iam_role" "ec2_canary_files" {
  count       = var.enable_ec2_session_pool_roles ? 1 : 0
  name        = "${var.role_name_prefix}-ec2-canary-files"
  description = "S3 Files service role for the AMI canary file system. Only AWS assumes it; no user receives credentials."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "elasticfilesystem.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike = {
          # Account-owned trust spans regions; SourceAccount confines callers.
          "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:s3files:*:${data.aws_caller_identity.current.account_id}:file-system/*"
        }
      }
    }]
  })

  tags = local.common_tags
}

resource "aws_iam_role" "ec2_fleet_scheduler" {
  count       = var.enable_ec2_session_pool_roles ? 1 : 0
  name        = "${var.role_name_prefix}-ec2-fleet-scheduler"
  description = "EventBridge Scheduler identity for the session pool fleet controller. Permissions are granted by the regional root."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
      }
    }]
  })

  tags = local.common_tags
}
