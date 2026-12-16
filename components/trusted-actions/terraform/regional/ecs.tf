resource "aws_ecs_cluster" "main" {
  name = var.app_name
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
  tags = { Environment = var.environment }
}

locals {
  # app_config (see variables.tf) is uploaded to the dedicated regional config bucket.
  #
  # Compatibility window: the deployed container image may predate the
  # config-file keys for backplane/ocm/workers/allowlists — it reads those
  # from environment variables only. The compat_env entries below are
  # therefore derived from the config file (deprecated variable wins when
  # set), so an old image receives the same values the file carries. For a
  # new image the env value equals the file value, which makes the loader's
  # env-over-file precedence harmless. Remove compat_env with the deprecated
  # variables in the next change.
  container_environment = concat([
    { name = "ROSA_TA_LISTEN_ADDR", value = ":8080" },
    { name = "ROSA_TA_LOG_JSON", value = "true" },
    { name = "ROSA_TA_LOG_LEVEL", value = "info" },
    { name = "ROSA_TA_ENABLE_AUTH", value = "true" },
    { name = "ROSA_TA_S3_BUCKET", value = aws_s3_bucket.app.bucket },
    { name = "ROSA_TA_S3_KEY_PREFIX", value = "trusted-actions" },
    { name = "ROSA_TA_JWK_CERT_URL", value = var.jwk_cert_url },
    { name = "ROSA_TA_ALLOWED_ACCOUNTS", value = var.allowed_accounts },
    { name = "AWS_REGION", value = var.aws_region },
    # DB: Aurora IAM auth vs SQLite file — gated on enable_aurora
    { name = "ROSA_TA_CONFIG_HASH", value = sha256(local.app_config_effective) },
    # Environment dimension on every EMF metric. An explicit metrics.environment
    # in app_config wins; otherwise the deployment's own environment name.
    { name = "ROSA_TA_METRICS_ENVIRONMENT", value = coalesce(try(local.config_decoded.metrics.environment, null), var.environment) },
    ],
    var.enable_aurora ? [
      { name = "ROSA_TA_DB_HOST", value = aws_rds_cluster.main[0].endpoint },
      { name = "ROSA_TA_DB_PORT", value = tostring(aws_rds_cluster.main[0].port) },
      { name = "ROSA_TA_DB_NAME", value = var.db_name },
      { name = "ROSA_TA_DB_USER", value = local.db_app_username },
      { name = "ROSA_TA_DB_SSLMODE", value = "verify-full" },
      { name = "ROSA_TA_DB_SSLROOTCERT", value = "/etc/ssl/certs/rds-global-bundle.pem" },
    ] : [{ name = "DATABASE_URL", value = "/data/trusted_actions.db" }],
    [for name, value in local.compat_env : { name = name, value = value } if value != ""],
  )

  # roles has no env var — the loader reads it from the file only. The shim
  # merges a deprecated var.roles into the config file when app_config does
  # not define a roles block itself: an absent key counts as "not defined"
  # (try yields null, which is not a list), while an explicit roles: [] in
  # the file IS a definition and wins — the file said "no roles" on purpose.
  app_config_effective = var.roles != null && !can(yamldecode(var.app_config).roles) ? yamlencode(merge(
    yamldecode(var.app_config),
    { roles = [for r in var.roles : { id = r.id, amsResource = r.ams_resource }] },
  )) : var.app_config

  config_decoded = yamldecode(local.app_config_effective)

  # Env values for the compatibility window: the deprecated per-setting
  # variable when set, otherwise the value from the config file. A missing
  # key yields "" and the env entry is then omitted.
  compat_env = {
    ROSA_TA_WORKER_CONCURRENCY       = var.worker_concurrency != null ? tostring(var.worker_concurrency) : tostring(try(local.config_decoded.workers.concurrency, ""))
    ROSA_TA_WORKER_POLL_INTERVAL     = var.worker_poll_interval != null ? var.worker_poll_interval : try(local.config_decoded.workers.poll_interval, "")
    ROSA_TA_WORKER_EXECUTION_TIMEOUT = var.worker_execution_timeout != null ? var.worker_execution_timeout : try(local.config_decoded.workers.execution_timeout, "")
    ROSA_TA_ALLOWED_NAMESPACES       = var.allowed_namespaces != null ? var.allowed_namespaces : try(join(",", local.config_decoded.actions.allowed_namespaces), "")
    ROSA_TA_ALLOWED_SECRETS          = var.allowed_secrets != null ? var.allowed_secrets : try(join(",", local.config_decoded.actions.allowed_secrets), "")
    ROSA_TA_READ_SECRETS             = var.read_secrets != null ? var.read_secrets : try(join(",", local.config_decoded.actions.read_secrets), "")
    ROSA_TA_WRITE_SECRETS            = var.write_secrets != null ? var.write_secrets : try(join(",", local.config_decoded.actions.write_secrets), "")
    ROSA_TA_OCM_BASE_URL             = var.ocm_base_url != null ? var.ocm_base_url : try(local.config_decoded.ocm.base_url, "")
    ROSA_TA_BACKPLANE_URL            = var.backplane_url != null ? var.backplane_url : try(local.config_decoded.backplane.base_url, "")
    ROSA_TA_BACKPLANE_CLIENT_ID      = var.backplane_client_id != null ? var.backplane_client_id : try(local.config_decoded.backplane.client_id, "")
  }

  container_secrets = [
    { name = "ROSA_TA_OCM_CLIENT_SECRET", valueFrom = "${local.global.secretsmanager_secret_arn}:ocm_client_secret::" },
    { name = "ROSA_TA_OCM_TOKEN", valueFrom = "${local.global.secretsmanager_secret_arn}:ocm_token::" },
    { name = "ROSA_TA_BACKPLANE_CLIENT_SECRET", valueFrom = "${local.global.secretsmanager_secret_arn}:backplane_client_secret::" },
  ]
}

resource "aws_s3_object" "workspace_config" {
  bucket       = aws_s3_bucket.config.bucket
  key          = "config/${var.aws_region}/config.yaml"
  content      = local.app_config_effective
  content_type = "application/yaml"

  tags = { Environment = var.environment }
}

# The prior config object lived in the application/audit bucket. Forget it
# without deleting it; the new managed object is in the non-Object-Lock bucket.
removed {
  from = aws_s3_object.config

  lifecycle {
    destroy = false
  }
}

resource "aws_ecs_task_definition" "app" {
  family                   = var.app_name
  task_role_arn            = var.enable_aurora ? aws_iam_role.task[0].arn : local.global.iam_role_task_arn
  execution_role_arn       = local.global.iam_role_task_execution_arn
  network_mode             = var.enable_aurora ? "awsvpc" : "bridge"
  requires_compatibilities = var.enable_aurora ? ["FARGATE"] : null
  cpu                      = var.enable_aurora ? var.task_cpu : null
  memory                   = var.enable_aurora ? var.task_memory : null

  dynamic "volume" {
    for_each = var.enable_aurora ? [] : [1]
    content {
      name      = "sqlite-data"
      host_path = "/mnt/ecs-data"
    }
  }

  volume {
    name = "config-data"
  }

  container_definitions = jsonencode([
    {
      name      = "config-init"
      image     = "public.ecr.aws/aws-cli/aws-cli:latest"
      essential = false

      command = ["s3", "cp", "s3://${aws_s3_bucket.config.bucket}/${aws_s3_object.workspace_config.key}", "/config/config.yaml", "--region", var.aws_region]

      mountPoints = [{ sourceVolume = "config-data", containerPath = "/config", readOnly = false }]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.app.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "ecs-config-init"
          "max-buffer-size"       = "10m"
          "mode"                  = "non-blocking"
        }
      }

      cpu    = 256
      memory = 256
    },
    {
      name      = var.app_name
      image     = var.container_image
      essential = true
      command   = ["--config-file", "/config/config.yaml"]

      dependsOn = [{ containerName = "config-init", condition = "SUCCESS" }]

      portMappings = [{ containerPort = 8080, hostPort = 8080, protocol = "tcp" }]

      mountPoints = concat(
        var.enable_aurora ? [] : [{ sourceVolume = "sqlite-data", containerPath = "/data", readOnly = false }],
        [{ sourceVolume = "config-data", containerPath = "/config", readOnly = true }]
      )

      environment = local.container_environment
      secrets     = local.container_secrets

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.app.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "ecs"
          # Blocking on purpose: per-action audit records exist only as log
          # lines (audit.NewMockLogger), and non-blocking mode drops them when
          # the buffer fills. The cost: during CloudWatch Logs backpressure,
          # every logrus write blocks: request logs (including /health's),
          # audit records and worker logs. A prolonged ingestion outage stalls
          # requests and executions and can fail ALB health checks, replacing
          # the task. Only EMF metrics are queued in-process and unaffected.
          # If bounded latency is needed, move audit records to a durable sink
          # (see the audit TODO in cmd/server/main.go); do not switch to
          # non-blocking, which reintroduces audit loss. Set explicitly so the
          # account-level defaultLogDriverMode cannot switch it.
          "mode" = "blocking"
        }
      }

      cpu    = 512
      memory = 512
    }
  ])

  depends_on = [
    aws_s3_object.workspace_config,
    # Ensure the config-init container's S3 read permission is attached before
    # the service launches tasks that download the regional config object.
    aws_iam_role_policy.task_app,
  ]

  # Task definitions are immutable revisions: register the new revision
  # before deregistering the old one. Terraform's default destroy-before-create
  # ordering deadlocks the plan (Error: Cycle) whenever this resource and
  # aws_ecs_service.app are replaced in the same apply — the Aurora cutover
  # flips network_mode here and launch_type on the service at once. The service
  # cannot be create_before_destroy (ECS allows one service per name in a
  # cluster), but the task definition can, and that ordering is what ECS
  # expects anyway.
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_ecs_service" "app" {
  name            = var.app_name
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.app.arn
  # Database bootstrap gate: while db_bootstrap_enabled = true the count is
  # db_bootstrap_desired_count (0 on a greenfield deployment holds the
  # service at zero tasks); the depends_on below orders startup after a
  # successful bootstrap invocation, so the service never starts against an
  # unbootstrapped — or rebuilt, unbootstrapped — database. Disabling the
  # gate (the steady state) uses service_desired_count.
  desired_count        = var.enable_aurora ? (var.db_bootstrap_enabled ? var.db_bootstrap_desired_count : var.service_desired_count) : 1
  launch_type          = var.enable_aurora ? "FARGATE" : "EC2"
  force_new_deployment = true

  dynamic "network_configuration" {
    for_each = var.enable_aurora ? [1] : []
    content {
      subnets          = [local.private_subnet_a, local.private_subnet_b]
      security_groups  = [aws_security_group.ecs_task.id]
      assign_public_ip = false
    }
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.app.arn
    container_name   = var.app_name
    container_port   = 8080
  }

  deployment_minimum_healthy_percent = var.enable_aurora ? 100 : 0
  deployment_maximum_percent         = var.enable_aurora ? 200 : 100
  health_check_grace_period_seconds  = var.enable_aurora ? 60 : null
  enable_execute_command             = var.enable_aurora ? true : null

  dynamic "ordered_placement_strategy" {
    for_each = var.enable_aurora ? [] : [1]
    content {
      type  = "binpack"
      field = "cpu"
    }
  }

  depends_on = [
    aws_lb_listener.http,
    # Order service startup after a successful bootstrap invocation. This is
    # what ties the gate to reality: with db_bootstrap_enabled = true the
    # service (and its task placement) is only created/updated after
    # aws_lambda_invocation.db_bootstrap succeeded in this apply. A rebuilt
    # database changes the cluster resource ID, re-triggering the invocation
    # before the service can start against it.
    aws_lambda_invocation.db_bootstrap,
  ]
}
