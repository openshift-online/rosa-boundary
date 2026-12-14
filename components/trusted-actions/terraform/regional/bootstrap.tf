# ── Database bootstrap ────────────────────────────────────────────────────────
#
# The db-bootstrap-orchestrator Lambda applies the idempotent bootstrap SQL
# itself: it fetches the RDS-managed master secret with the AWS SDK, composes
# the master DSN, and connects to Aurora through the function's VPC
# attachment, creating the trusted_actions_app role, granting it rds_iam and
# CREATEDB, and transferring database/schema ownership to it.
#
# The master password exists only inside the function's runtime memory: it
# is fetched per invocation by the function's own role (never Terraform
# state, never the invocation input), used for one connection, and never
# logged or returned. The function's IAM policy reads exactly this
# cluster's master-secret ARN and nothing else.
#
# Gated off by default (db_bootstrap_enabled, default false). Re-triggers on
# the cluster resource ID, the username, the database name, and the image —
# re-enabling on a database that was already bootstrapped is a no-op by design
# (the SQL is idempotent), which is what makes re-applies safe.
#
# The driver is a Lambda invoked through aws_lambda_invocation — the one
# synchronous, error-propagating call Terraform can make from HCP. Terraform
# has no native "run a one-off job and fail the apply if it fails" resource,
# and HCP runners have no AWS CLI, so the job runs in the Lambda.

# ── Bootstrap orchestrator Lambda ─────────────────────────────────────────────
#
# Applies the bootstrap SQL and fails the invocation — and therefore the
# apply — when the bootstrap fails. A DynamoDB single-run lock (conditional
# put) prevents retried or interrupted applies from running overlapping
# bootstraps; an uncertain outcome leaves the lock held and the operator
# runbook (cmd/db-bootstrap-orchestrator/README.md) covers resolution.

data "aws_iam_policy_document" "lambda_assume" {
  count = var.enable_aurora ? 1 : 0
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "db_bootstrap_orchestrator" {
  count              = var.enable_aurora ? 1 : 0
  name               = "${var.app_name}-db-bootstrap-orchestrator-${var.aws_region}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume[0].json
}

# Basic execution: write the function's own logs only.
resource "aws_iam_role_policy_attachment" "db_bootstrap_orchestrator_logs" {
  count      = var.enable_aurora ? 1 : 0
  role       = aws_iam_role.db_bootstrap_orchestrator[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Fetch the master secret and apply the SQL. The secret read is scoped to
# exactly this cluster's master-secret ARN — the least privilege that lets
# this function bootstrap the database and nothing else.
resource "aws_iam_role_policy" "db_bootstrap_orchestrator_run" {
  count = var.enable_aurora ? 1 : 0
  name  = "${var.app_name}-db-bootstrap-orchestrator-run"
  role  = aws_iam_role.db_bootstrap_orchestrator[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [local.db_master_secret_arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource = [aws_dynamodb_table.db_bootstrap_locks[0].arn]
      },
    ]
  })
}

# Least privilege for the HCP Terraform apply: its dynamic-credential role
# (named by hcp_apply_role_arn) may invoke this function and nothing else.
# Resource-based, because the HCP role is external to this root — an
# identity policy would have to live outside this Terraform.
resource "aws_lambda_permission" "db_bootstrap_orchestrator_hcp" {
  count = var.enable_aurora && var.hcp_apply_role_arn != "" ? 1 : 0

  statement_id  = "AllowExecutionFromHCPApplyRole"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.db_bootstrap_orchestrator[0].function_name
  principal     = var.hcp_apply_role_arn
}

# The single-run lock table. One item per cluster, TTL'd as a backstop for
# holders that died before releasing — see cmd/db-bootstrap-orchestrator.
resource "aws_dynamodb_table" "db_bootstrap_locks" {
  count        = var.enable_aurora ? 1 : 0
  name         = "${var.app_name}-db-bootstrap-locks-${var.aws_region}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "cluster_name"

  attribute {
    name = "cluster_name"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  tags = { Environment = var.environment }
}

resource "aws_lambda_function" "db_bootstrap_orchestrator" {
  count         = var.enable_aurora ? 1 : 0
  function_name = "${var.app_name}-db-bootstrap-orchestrator-${var.aws_region}"
  role          = aws_iam_role.db_bootstrap_orchestrator[0].arn
  # Immutable artifact referenced by digest — never a mutable tag. The
  # image is built from cmd/db-bootstrap-orchestrator/Containerfile on a
  # Hummingbird (Red Hat hardened) base whose ENTRYPOINT is the Go binary
  # itself: the binary embeds the AWS Runtime Interface Client
  # (aws-lambda-go), so no AWS provided runtime base is needed. Lambda
  # pulls container images from ECR only — the image reaches ECR through
  # the approved Konflux release (us-east-1) and cross-region replication
  # (us-west-2); see deployment.md. The URI below pins the digest.
  image_uri    = var.db_bootstrap_lambda_image
  package_type = "Image"
  # The Konflux pipeline builds linux/x86_64 only (multi-platform build
  # nodes build that single platform for this component); a function
  # defaults to x86_64 anyway, and pinning it keeps an arm64 mispin from
  # failing at invoke with an image-architecture mismatch.
  architectures = ["x86_64"]
  # Matched to the function's own 15-minute bound; 900s is the Lambda
  # maximum.
  timeout = 900

  # VPC attachment: the function dials Aurora directly, so it needs an ENI
  # in the app's private subnets behind the task security group — the same
  # ingress-allowed source the Aurora security group already admits on 5432.
  vpc_config {
    subnet_ids         = [local.private_subnet_a, local.private_subnet_b]
    security_group_ids = [aws_security_group.ecs_task.id]
  }

  depends_on = [
    aws_iam_role_policy_attachment.db_bootstrap_orchestrator_logs,
    aws_iam_role_policy.db_bootstrap_orchestrator_run,
  ]
}

# VPC-attached functions need the managed EC2 network permissions (ENI
# create/attach/describe) even though the policy above grants none — the
# role must be able to manage its own hyperplane ENIs.
resource "aws_iam_role_policy_attachment" "db_bootstrap_orchestrator_vpc" {
  count      = var.enable_aurora ? 1 : 0
  role       = aws_iam_role.db_bootstrap_orchestrator[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

# ── Terraform → Lambda invocation ─────────────────────────────────────────────
#
# aws_lambda_invocation is a resource, so the apply invokes the Lambda and
# fails on the invocation's error: the apply blocks until the bootstrap
# finishes and propagates any failure. The triggers deliberately
# do NOT include the master-secret ARN or password: rotation (RDS-managed,
# every 7 days) must not re-run the bootstrap — the SQL is idempotent but a
# re-run would needlessly consume a master connection and surface rotation
# events in the function logs.
#
# The input JSON carries only identifiers and coordinates — cluster name,
# master-secret ARN (an identifier, not a value), connection coordinates,
# lock table — never the secret value. The result JSON contains only the
# cluster and database names.

locals {
  db_bootstrap_invocation_input = var.enable_aurora ? jsonencode({
    cluster_name      = aws_ecs_cluster.main.name
    master_secret_arn = local.db_master_secret_arn
    lock_table_name   = aws_dynamodb_table.db_bootstrap_locks[0].name
    db_host           = aws_rds_cluster.main[0].endpoint
    db_port           = tostring(aws_rds_cluster.main[0].port)
    db_name           = var.db_name
    ssl_rootcert_path = "/etc/ssl/certs/rds-global-bundle.pem"
  }) : ""
}

resource "aws_lambda_invocation" "db_bootstrap" {
  count = var.enable_aurora && var.db_bootstrap_enabled ? 1 : 0

  function_name = aws_lambda_function.db_bootstrap_orchestrator[0].function_name

  triggers = {
    cluster_resource_id = local.db_cluster_resource_id
    master_username     = var.db_username
    db_name             = var.db_name
    bootstrap_image     = var.db_bootstrap_lambda_image
  }

  input = local.db_bootstrap_invocation_input

  depends_on = [
    aws_rds_cluster_instance.main,
    aws_ecs_cluster.main,
    aws_lambda_function.db_bootstrap_orchestrator[0],
    aws_iam_role_policy.task_db_connect,
  ]
}
