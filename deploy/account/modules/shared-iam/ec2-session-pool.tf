# ROSAENG-77370: optional identities for the regional ECS-on-EC2 session pool.
#
# Identity and trust only. Every permission these roles carry is an inline
# grant owned by the regional root, like all other grants on account-owned
# roles - see deploy/regional/iam.tf and the ownership table in README.md.
#
# Off by default. With enable_ec2_session_pool_roles = false nothing is created
# and this module is unchanged.
#
# Activation is sequenced: these roles must exist before a regional workspace
# can enable its pool, because the regional root looks them up by name. The
# instance profile lives here rather than regionally because an instance
# profile is an account-global IAM resource and two regions creating the same
# name would collide.
#
# These identities deliberately do NOT include a host-admission role. The
# claim/consumption mechanism that would permit EC2 session placement is not
# implemented (see deploy/regional/ecs-ec2.tf and
# docs/runbooks/ec2-session-pool.md), so no principal is granted the ECS
# container-instance attribute permissions it would have required.

# Container instances. Trusts EC2 so the ECS agent can register the host.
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

# Fleet controller Lambda: AMI validation, launch-template promotion, canary
# orchestration and host retirement.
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

# Canary task identity. Separate from the investigation task role so a canary
# can never reach investigation data, EFS workspaces or published content.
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

# S3 Files service role for the regional AMI canary file system.
#
# The regional analogue, content_files, predates the ownership boundary and is
# the single carved-out exception in deploy/regional. New identities belong
# here, so this one is account-owned like the rest of the set.
#
# Because the account root is not region-scoped, the SourceArn condition
# wildcards the region. The confused-deputy protection is the SourceAccount
# condition plus the s3files file-system ARN shape; only this account's
# file systems can make the service assume it.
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
          "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:s3files:*:${data.aws_caller_identity.current.account_id}:file-system/*"
        }
      }
    }]
  })

  tags = local.common_tags
}

# EventBridge Scheduler execution identity. Its only grant, added regionally,
# is lambda:InvokeFunction on that region's fleet controller.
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
