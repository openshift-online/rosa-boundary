# ── Database bootstrap ────────────────────────────────────────────────────────
#
# Runs the image's `bootstrap` subcommand as an ECS task: it fetches the
# RDS-managed master secret (via the bootstrap execution role), builds the
# master DSN in Go, and applies the idempotent bootstrap SQL that creates
# the trusted_actions_app role, grants it rds_iam and CREATEDB, and transfers
# database/schema ownership to it.
#
# The master password exists only inside this task's runtime environment: the
# secret value is injected by ECS as an env var (never Terraform state), the
# DSN is built in-container, and the subcommand never logs it. No other task
# definition or role can read the master secret.
#
# Gated off by default (db_bootstrap_enabled, default false). Re-triggers on
# the cluster resource ID, the username, the database name, and the image —
# re-enabling on a database that was already bootstrapped is a no-op by design
# (the SQL is idempotent), which is what makes re-applies safe.
#
# Prerequisite: the deployed image must contain the `bootstrap` subcommand
# (merged with ticket 01's image build).
#
# The driver is a Lambda (cmd/db-bootstrap-orchestrator) invoked through
# aws_lambda_invocation — see below. The former null_resource/local-exec
# needed the AWS CLI on the apply machine, which cannot run from HCP
# Terraform.

resource "aws_ecs_task_definition" "db_bootstrap" {
  family                   = "${var.app_name}-db-bootstrap"
  task_role_arn            = aws_iam_role.task.arn
  execution_role_arn       = aws_iam_role.bootstrap_execution.arn
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.task_cpu
  memory                   = var.task_memory

  container_definitions = jsonencode([
    {
      name      = "bootstrap"
      image     = var.container_image
      essential = true

      # The image's ENTRYPOINT is the server binary; a task-definition
      # command is appended to it, so running the subcommand requires
      # overriding the entrypoint explicitly.
      entryPoint = ["/usr/local/bin/rosa-trusted-actions-server"]
      command    = ["bootstrap"]

      # The bootstrap subcommand composes the master DSN in Go from these
      # connection coordinates plus ROSA_TA_DB_MASTER_SECRET (the raw JSON of
      # the RDS-managed master secret, injected by ECS below). Composing the
      # DSN in the task-definition shell is not viable twice over: the
      # secret's value is a JSON object rather than a bare password, and the
      # RDS-generated password may contain quotes, backslashes, or spaces
      # that no shell quoting survives. In Go the value lands in pgx
      # keyword arguments with proper escaping.
      environment = [
        { name = "AWS_REGION", value = var.aws_region },
        { name = "ROSA_TA_DB_HOST", value = aws_rds_cluster.main.endpoint },
        { name = "ROSA_TA_DB_PORT", value = tostring(aws_rds_cluster.main.port) },
        { name = "ROSA_TA_DB_NAME", value = var.db_name },
        { name = "ROSA_TA_DB_SSLMODE", value = "verify-full" },
        { name = "ROSA_TA_DB_SSLROOTCERT", value = "/etc/ssl/certs/rds-global-bundle.pem" },
      ]

      secrets = [
        {
          name      = "ROSA_TA_DB_MASTER_SECRET"
          valueFrom = local.db_master_secret_arn
        },
      ]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.app.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "ecs-db-bootstrap"
        }
      }
    },
  ])
}

# ── Bootstrap orchestrator Lambda ─────────────────────────────────────────────
#
# Runs the bootstrap task and waits for it to exit 0, so an apply fails
# loudly when the bootstrap fails. A DynamoDB single-run lock (conditional
# put) prevents retried or interrupted applies from launching overlapping
# bootstrap tasks; an uncertain outcome leaves the lock held and the operator
# runbook (cmd/db-bootstrap-orchestrator/README.md) covers resolution.

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "db_bootstrap_orchestrator" {
  name               = "${var.app_name}-db-bootstrap-orchestrator-${var.aws_region}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

# Basic execution: write the function's own logs only.
resource "aws_iam_role_policy_attachment" "db_bootstrap_orchestrator_logs" {
  role       = aws_iam_role.db_bootstrap_orchestrator.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Run and observe the designated bootstrap task. ecs:RunTask with a task
# definition ARN plus iam:PassRole on exactly the two roles that task
# definition names is the least privilege that can launch it; DescribeTasks
# is cluster/task-scoped by the task ARN in practice, and both actions are
# restricted to this cluster by resource. RunTask has no
# task-definition-scoped condition that also constrains the roles passed, so
# PassRole carries that half of the boundary.
resource "aws_iam_role_policy" "db_bootstrap_orchestrator_run_task" {
  name = "${var.app_name}-db-bootstrap-orchestrator-run-task"
  role = aws_iam_role.db_bootstrap_orchestrator.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ecs:RunTask"]
        Resource = [aws_ecs_task_definition.db_bootstrap.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["ecs:DescribeTasks"]
        Resource = ["arn:aws:ecs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:task/${aws_ecs_cluster.main.name}/*"]
      },
      {
        Effect = "Allow"
        Action = ["iam:PassRole"]
        Resource = [
          aws_iam_role.task.arn,
          aws_iam_role.bootstrap_execution.arn,
        ]
        Condition = {
          StringEquals = {
            "iam:PassedToService" = "ecs-tasks.amazonaws.com"
          }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource = [aws_dynamodb_table.db_bootstrap_locks.arn]
      },
    ]
  })
}

# Least privilege for the HCP Terraform apply: its dynamic-credential role
# (named by hcp_apply_role_arn) may invoke this function and nothing else.
# Resource-based, because the HCP role is external to this root — an
# identity policy would have to live outside this Terraform.
resource "aws_lambda_permission" "db_bootstrap_orchestrator_hcp" {
  count = var.hcp_apply_role_arn != "" ? 1 : 0

  statement_id  = "AllowExecutionFromHCPApplyRole"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.db_bootstrap_orchestrator.function_name
  principal     = var.hcp_apply_role_arn
}

# The single-run lock table. One item per cluster, TTL'd as a backstop for
# holders that died before releasing — see cmd/db-bootstrap-orchestrator.
resource "aws_dynamodb_table" "db_bootstrap_locks" {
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
  function_name = "${var.app_name}-db-bootstrap-orchestrator-${var.aws_region}"
  role          = aws_iam_role.db_bootstrap_orchestrator.arn
  # Immutable, pipeline-published artifact referenced by digest — never a
  # mutable tag. The runtime is a provided-al2023 image built from
  # cmd/db-bootstrap-orchestrator/Containerfile.
  image_uri    = var.db_bootstrap_lambda_image
  package_type = "Image"
  # The pipeline builds arm64 (native build nodes); an unpinned function
  # defaults to x86_64 and fails with Runtime.InvalidEntrypoint.
  architectures = ["arm64"]
  # Matched to the function's own 15-minute bound; 900s is the Lambda
  # maximum.
  timeout = 900

  depends_on = [
    aws_iam_role_policy_attachment.db_bootstrap_orchestrator_logs,
    aws_iam_role_policy.db_bootstrap_orchestrator_run_task,
  ]
}

# ── Terraform → Lambda invocation ─────────────────────────────────────────────
#
# Replaces the null_resource/local-exec. aws_lambda_invocation is a resource,
# so the apply invokes the Lambda and fails on the invocation's error — the
# local-exec "tail to completion or fail the apply" contract, but runnable
# from HCP. The triggers deliberately do NOT include the master-secret ARN
# or password: rotation (RDS-managed, every 7 days) must not re-run the
# bootstrap — the subcommand is idempotent but a re-run would needlessly
# consume a master connection and surface rotation events in the task logs.
#
# The input JSON carries only identifiers and coordinates — cluster name,
# task-definition ARN, subnets, security groups, lock table — never the
# master secret. The result JSON contains only the task ARN.

locals {
  db_bootstrap_invocation_input = jsonencode({
    cluster_name        = aws_ecs_cluster.main.name
    task_definition_arn = aws_ecs_task_definition.db_bootstrap.arn
    subnet_ids          = [local.private_subnet_a, local.private_subnet_b]
    security_group_ids  = [aws_security_group.ecs_task.id]
    lock_table_name     = aws_dynamodb_table.db_bootstrap_locks.name
  })
}

resource "aws_lambda_invocation" "db_bootstrap" {
  count = var.db_bootstrap_enabled ? 1 : 0

  function_name = aws_lambda_function.db_bootstrap_orchestrator.function_name

  triggers = {
    cluster_resource_id = local.db_cluster_resource_id
    master_username     = var.db_username
    db_name             = var.db_name
    bootstrap_image     = var.container_image
  }

  input = local.db_bootstrap_invocation_input

  depends_on = [
    aws_rds_cluster_instance.main,
    aws_ecs_cluster.main,
    aws_lambda_function.db_bootstrap_orchestrator,
    aws_iam_role_policy.task_db_connect,
    aws_iam_role_policy.bootstrap_execution_read_master_secret,
  ]
}
