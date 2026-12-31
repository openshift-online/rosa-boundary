# A new investigation AP does not create its directory until first mount.
# Only this service can use the seeder AP to create and chown it before login.
locals {
  seed_context_name = "${var.project}-${var.stage}-seed-context"
  seed_context_mount = {
    Effect   = "Allow"
    Action   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite", "elasticfilesystem:ClientRootAccess"]
    Resource = aws_efs_file_system.sre_home.arn
    Condition = {
      Bool         = { "elasticfilesystem:AccessedViaMountTarget" = "true" }
      StringEquals = { "elasticfilesystem:AccessPointArn" = aws_efs_access_point.seed_context.arn }
    }
  }
}

resource "aws_efs_access_point" "seed_context" {
  file_system_id = aws_efs_file_system.sre_home.id
  posix_user {
    uid = 0
    gid = 0
  }
  root_directory { path = "/" }
  tags = merge(local.common_tags, { Name = local.seed_context_name })
}

resource "aws_security_group" "seed_context" {
  name   = local.seed_context_name
  vpc_id = var.vpc_id
  tags   = local.common_tags
}

resource "aws_vpc_security_group_egress_rule" "seed_context_nfs" {
  security_group_id            = aws_security_group.seed_context.id
  referenced_security_group_id = aws_security_group.efs.id
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
}

# EFS DescribeAccessPoints uses the regional HTTPS API, not the NFS mount.
resource "aws_vpc_security_group_egress_rule" "seed_context_https" {
  security_group_id = aws_security_group.seed_context.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

check "seed_context_api_routing" {
  assert {
    condition = alltrue([for rt in data.aws_route_table.subnet : anytrue([
      for route in rt.routes : route.cidr_block == "0.0.0.0/0" && startswith(coalesce(route.nat_gateway_id, "none"), "nat-")
    ])])
    error_message = "Seed-context needs EFS API access from every Lambda subnet. Without NAT verify an EFS interface endpoint or equivalent private route; an IGW alone is insufficient."
  }
}

resource "aws_cloudwatch_log_group" "seed_context" {
  name              = "/aws/lambda/${local.seed_context_name}"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

# Like the PagerDuty creator this is a single-region identity, not a shared
# account role: another region must never inherit access to this root mount.
resource "aws_iam_role" "seed_context" {
  name = "${substr(local.seed_context_name, 0, 32)}-${substr(sha256(local.seed_context_name), 0, 8)}-${var.aws_region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
  tags = local.common_tags
}

locals {
  seed_context_eni_actions = [
    "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets",
    "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
  ]
}

resource "aws_iam_role_policy" "seed_context" {
  name = "seed-context"
  role = aws_iam_role.seed_context.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.seed_context_mount,
      {
        Effect   = "Allow"
        Action   = "elasticfilesystem:DescribeAccessPoints"
        Resource = aws_efs_file_system.sre_home.arn
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.seed_context.arn}:log-stream:*"
      },
      {
        # Lambda needs these actions on all network interfaces to attach to the VPC.
        Effect   = "Allow"
        Action   = local.seed_context_eni_actions
        Resource = "*"
      },
      {
        # Lambda manages VPC ENIs, but the handler must not.
        Effect    = "Deny"
        Action    = local.seed_context_eni_actions
        Resource  = "*"
        Condition = { Null = { "lambda:SourceFunctionArn" = "false" } }
      },
    ]
  })
}

data "archive_file" "seed_context" {
  type        = "zip"
  output_path = "${path.module}/.terraform/lambda/seed-context.zip"
  source {
    filename = "handler.py"
    content  = file("${path.module}/../../components/seed-context/handler.py")
  }
  source {
    filename = "boundary_observability.py"
    content  = file("${path.module}/../../lambda/common/boundary_observability.py")
  }
}

resource "aws_lambda_function" "seed_context" {
  function_name    = local.seed_context_name
  role             = aws_iam_role.seed_context.arn
  package_type     = "Zip"
  filename         = data.archive_file.seed_context.output_path
  source_code_hash = data.archive_file.seed_context.output_base64sha256
  runtime          = "python3.14"
  handler          = "handler.lambda_handler"
  architectures    = ["x86_64"]
  layers           = local.powertools_python314_layers
  timeout          = 30
  tags             = local.common_tags

  environment {
    variables = { EFS_FILESYSTEM_ID = aws_efs_file_system.sre_home.id }
  }
  vpc_config {
    subnet_ids         = var.subnet_ids
    security_group_ids = [aws_security_group.seed_context.id]
  }
  file_system_config {
    arn              = aws_efs_access_point.seed_context.arn
    local_mount_path = "/mnt/efs"
  }
  depends_on = [
    aws_iam_role_policy.seed_context,
    aws_vpc_security_group_egress_rule.seed_context_nfs,
    aws_vpc_security_group_egress_rule.seed_context_https,
    aws_efs_file_system_policy.sre_home,
    aws_efs_mount_target.sre_home,
  ]
}

resource "aws_lambda_function_event_invoke_config" "seed_context" {
  function_name                = aws_lambda_function.seed_context.function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 60
}

resource "aws_iam_role_policy" "create_investigation_seed_context" {
  name = "invoke-seed-context${local.regional_policy_suffix}"
  role = data.aws_iam_role.create_investigation_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.seed_context.arn
    }]
  })
}
