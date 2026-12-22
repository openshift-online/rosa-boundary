# ECS Cluster
resource "aws_ecs_cluster" "main" {
  name = "${var.project}-${var.stage}"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  configuration {
    execute_command_configuration {
      kms_key_id = aws_kms_key.exec_session.arn
      logging    = "OVERRIDE"

      log_configuration {
        cloud_watch_log_group_name     = aws_cloudwatch_log_group.ssm_sessions.name
        cloud_watch_encryption_enabled = true
      }
    }
  }

  tags = local.common_tags
}

# CloudWatch log group for container logs
resource "aws_cloudwatch_log_group" "rosa_boundary" {
  name              = "/ecs/${var.project}-${var.stage}"
  retention_in_days = var.log_retention_days

  tags = local.common_tags
}

# CloudWatch log group for SSM session logs (separate from container logs)
resource "aws_cloudwatch_log_group" "ssm_sessions" {
  name              = "/ecs/${var.project}-${var.stage}/ssm-sessions"
  retention_in_days = var.retention_days
  kms_key_id        = aws_kms_key.exec_session.arn

  tags = local.common_tags
}

# Security group for Fargate tasks
resource "aws_security_group" "fargate" {
  name        = "${var.project}-${var.stage}-fargate-sg"
  description = "Security group for ROSA Boundary Fargate tasks"
  vpc_id      = var.vpc_id

  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(local.common_tags, {
    Name = "${var.project}-${var.stage}-fargate-sg"
  })
}

# ECS Task Definition
resource "aws_ecs_task_definition" "rosa_boundary" {
  family                   = "${var.project}-${var.stage}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.container_cpu
  memory                   = var.container_memory
  execution_role_arn       = data.aws_iam_role.execution.arn
  task_role_arn            = data.aws_iam_role.task.arn

  ephemeral_storage {
    size_in_gib = var.task_ephemeral_storage_gib
  }

  # ECS always enables TLS and task-role IAM authentication for S3 Files.
  dynamic "volume" {
    for_each = aws_s3files_file_system.content
    content {
      name = "content-${volume.key}"
      s3files_volume_configuration {
        file_system_arn = volume.value.arn
        root_directory  = "/"
      }
    }
  }

  # EFS volume for /home/sre
  volume {
    name = "sre-home"

    efs_volume_configuration {
      file_system_id     = aws_efs_file_system.sre_home.id
      transit_encryption = "ENABLED"
      authorization_config {
        access_point_id = aws_efs_access_point.sre.id
        iam             = "ENABLED"
      }
    }
  }

  # Empty task-scoped volumes overlay credential-bearing paths below the
  # EFS-backed home so OCM and kubeconfig state is destroyed with the task.
  volume {
    name = "ocm-config"
  }

  volume {
    name = "kubeconfig"
  }

  # Task-scoped cache. Agent/tool caches can hold tokens; a per-task volume keeps
  # them off the EFS-backed home and the audit export, destroyed with the task.
  volume {
    name = "cache"
  }

  # Ephemeral bind mount for kube-proxy working directory (no EFS config)
  dynamic "volume" {
    for_each = var.enable_kube_proxy ? [1] : []
    content {
      name = "proxy-tmp"
    }
  }

  container_definitions = jsonencode(concat(
    [
      {
        name  = "rosa-boundary"
        image = var.container_image
        # Reserve the remaining CPU shares for the interactive workload.
        cpu         = var.container_cpu - (var.enable_kube_proxy ? 2 : 0)
        essential   = true
        stopTimeout = 120

        dependsOn = var.enable_kube_proxy ? [
          {
            containerName = "kube-proxy"
            condition     = "HEALTHY"
          }
        ] : []

        environment = concat([
          {
            # ECS Exec does not inherit exports from the entrypoint process.
            # All agents need this in their SDK credential/region environment.
            name  = "AWS_REGION"
            value = var.aws_region
          },
          {
            name  = "CLAUDE_CODE_USE_BEDROCK"
            value = "1"
          },
          {
            name  = "ANTHROPIC_MODEL"
            value = var.claude_default_model
          },
          {
            name  = "BOUNDARY_CODEX_BEDROCK_MODEL"
            value = var.codex_default_model
          },
          {
            # Suppress the user-local installation self-check; Claude is
            # image-managed at /usr/local/bin/claude, so the check is cosmetic.
            name  = "DISABLE_INSTALLATION_CHECKS"
            value = "1"
          },
          {
            name  = "TASK_TIMEOUT"
            value = tostring(var.task_timeout_default)
          },
          {
            name  = "KUBE_PROXY_PORT"
            value = tostring(var.kube_proxy_port)
          }
          ], var.rta_server_url == "" ? [] : [
          {
            # Task-definition env also reaches direct ECS Exec processes.
            # RTA appends /api/v0/trusted-actions itself.
            name  = "RTA_SERVER"
            value = trimsuffix(var.rta_server_url, "/")
          }
        ])

        mountPoints = concat([
          for key, prefix in var.content_prefixes : {
            sourceVolume  = "content-${key}"
            containerPath = "/opt/rosa-content/${trim(prefix, "/")}"
            readOnly      = true
          }
          ], [
          {
            sourceVolume  = "sre-home"
            containerPath = "/home/sre"
            readOnly      = false
          },
          {
            sourceVolume  = "ocm-config"
            containerPath = "/home/sre/.config/ocm"
            readOnly      = false
          },
          {
            sourceVolume  = "kubeconfig"
            containerPath = "/home/sre/.kube"
            readOnly      = false
          },
          {
            sourceVolume  = "cache"
            containerPath = "/home/sre/.cache"
            readOnly      = false
          }
        ])

        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = aws_cloudwatch_log_group.rosa_boundary.name
            "awslogs-region"        = data.aws_region.current.region
            "awslogs-stream-prefix" = "rosa-boundary"
          }
        }

        linuxParameters = {
          initProcessEnabled = true
        }
      }
    ],
    var.enable_kube_proxy ? [
      {
        name      = "kube-proxy"
        image     = var.container_image
        cpu       = 2
        essential = true

        command = [
          "sh", "-c",
          "printf '%s' \"$KUBECONFIG_DATA\" > /tmp/kubeconfig && exec oc proxy --address=127.0.0.1 --port=${var.kube_proxy_port} --kubeconfig=/tmp/kubeconfig"
        ]

        environment = [
          {
            name  = "HOME"
            value = "/tmp"
          }
        ]

        healthCheck = {
          command     = ["CMD-SHELL", "curl -sf http://127.0.0.1:${var.kube_proxy_port}/version || exit 1"]
          interval    = 10
          timeout     = 5
          retries     = 3
          startPeriod = 30
        }

        mountPoints = [
          {
            sourceVolume  = "proxy-tmp"
            containerPath = "/tmp"
            readOnly      = false
          }
        ]

        readonlyRootFilesystem = true

        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = aws_cloudwatch_log_group.rosa_boundary.name
            "awslogs-region"        = data.aws_region.current.region
            "awslogs-stream-prefix" = "kube-proxy"
          }
        }

        linuxParameters = {
          initProcessEnabled = true
        }
      }
    ] : []
  ))

  # Do not publish a runnable revision before mounts and restrictive policies
  # exist. Policy propagation still needs verification before launching tasks.
  depends_on = [
    aws_iam_role_policy.task_content_files,
    aws_iam_role_policy.task_content,
    aws_s3files_mount_target.content,
    aws_s3files_file_system_policy.content,
  ]

  tags = local.common_tags
}
