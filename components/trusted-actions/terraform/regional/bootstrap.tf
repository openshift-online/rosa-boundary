# ── Database bootstrap ────────────────────────────────────────────────────────
#
# The db-bootstrap-orchestrator Lambda applies the idempotent bootstrap SQL
# itself: it fetches the RDS-managed master secret with the AWS SDK, opens a
# verified TLS connection to Aurora from its VPC attachment, and creates the
# trusted_actions_app role, grants rds_iam and CREATEDB, and transfers
# database/schema ownership to the application role.
#
# The master password exists only in Lambda memory: it is fetched per
# invocation by the function's own role (never Terraform state or invocation
# input), used for one connection, and never logged or returned. The function's
# IAM policy reads exactly this cluster's master-secret ARN and nothing else.
#
# Gated off by default. Re-triggers on the cluster resource ID, username,
# database name, and packaged code hash. Re-enabling is safe because the SQL
# is idempotent.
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

locals {
  db_bootstrap_package_dir      = "${path.root}/.terraform/db-bootstrap-orchestrator-package"
  db_bootstrap_package_zip_path = "${path.root}/.terraform/db-bootstrap-orchestrator.zip"
  db_bootstrap_package_inputs = {
    function_name = "${var.app_name}-db-bootstrap-orchestrator-${var.aws_region}"
    package_type  = "Zip"
    runtime       = "python3.13"
    handler       = "handler.lambda_handler"
    source_files = {
      handler        = filesha256("${path.module}/../../cmd/db-bootstrap-orchestrator/handler.py")
      requirements   = filesha256("${path.module}/../../cmd/db-bootstrap-orchestrator/requirements.txt")
      package_script = filesha256("${path.module}/../../cmd/db-bootstrap-orchestrator/package-lambda.sh")
      bootstrap_sql  = filesha256("${path.module}/../../internal/store/migrations/postgres/bootstrap.sql")
      bootstrap2_sql = filesha256("${path.module}/../../internal/store/migrations/postgres/bootstrap2.sql")
    }
  }
  db_bootstrap_package_hash = base64sha256(jsonencode(local.db_bootstrap_package_inputs))
}

# Generate deployment artifacts during apply only when the package inputs
# change. The source tree contains no third-party dependency files.
resource "terraform_data" "db_bootstrap_package" {
  count = var.enable_aurora ? 1 : 0

  triggers_replace = local.db_bootstrap_package_inputs

  provisioner "local-exec" {
    command = "\"${path.module}/../../cmd/db-bootstrap-orchestrator/package-lambda.sh\" \"${local.db_bootstrap_package_dir}\" \"${local.db_bootstrap_package_zip_path}\""
  }
}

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

# VPC-attached functions need the managed EC2 network permissions (ENI
# create/attach/describe) so Lambda can manage its Hyperplane ENIs.
resource "aws_iam_role_policy_attachment" "db_bootstrap_orchestrator_vpc" {
  count      = var.enable_aurora ? 1 : 0
  role       = aws_iam_role.db_bootstrap_orchestrator[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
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
  count            = var.enable_aurora ? 1 : 0
  function_name    = "${var.app_name}-db-bootstrap-orchestrator-${var.aws_region}"
  role             = aws_iam_role.db_bootstrap_orchestrator[0].arn
  filename         = local.db_bootstrap_package_zip_path
  source_code_hash = local.db_bootstrap_package_hash
  package_type     = "Zip"
  runtime          = "python3.13"
  handler          = "handler.lambda_handler"
  architectures    = ["x86_64"]
  # The function connects directly to Aurora and uses the application's
  # existing security group, which Aurora already admits on port 5432.
  vpc_config {
    subnet_ids         = [local.private_subnet_a, local.private_subnet_b]
    security_group_ids = [aws_security_group.ecs_task.id]
  }

  # Matched to the handler's one-shot bound; 900s is the Lambda maximum.
  timeout = 900

  depends_on = [
    terraform_data.db_bootstrap_package,
    aws_iam_role_policy_attachment.db_bootstrap_orchestrator_logs,
    aws_iam_role_policy_attachment.db_bootstrap_orchestrator_vpc,
    aws_iam_role_policy.db_bootstrap_orchestrator_run,
  ]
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
  }) : ""
}

resource "aws_lambda_invocation" "db_bootstrap" {
  count = var.enable_aurora && var.db_bootstrap_enabled ? 1 : 0

  function_name = aws_lambda_function.db_bootstrap_orchestrator[0].function_name

  triggers = {
    cluster_resource_id = local.db_cluster_resource_id
    master_username     = var.db_username
    db_name             = var.db_name
    bootstrap_code_hash = local.db_bootstrap_package_hash
  }

  input = local.db_bootstrap_invocation_input

  depends_on = [
    aws_rds_cluster_instance.main,
    aws_ecs_cluster.main,
    aws_lambda_function.db_bootstrap_orchestrator[0],
    aws_iam_role_policy.task_db_connect,
  ]
}
