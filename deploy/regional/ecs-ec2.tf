
locals {
  ec2_pool_enabled = var.enable_ec2_session_pool
  ec2_pool_count   = var.enable_ec2_session_pool ? 1 : 0
  ec2_pool_name    = "${var.project}-${var.stage}-session-pool"

  ec2_pool_attribute_key   = "boundary.pool"
  ec2_pool_attribute_value = "session"

  ec2_pool_cwagent_namespace = "ROSABoundary/SessionPool"

  ec2_pool_user_data = local.ec2_pool_enabled ? base64encode(templatefile("${path.module}/ec2-bootstrap.sh.tftpl", {
    cluster_name         = aws_ecs_cluster.main.name
    pool_attribute_key   = local.ec2_pool_attribute_key
    pool_attribute_value = local.ec2_pool_attribute_value
    cwagent_namespace    = local.ec2_pool_cwagent_namespace
  })) : null
}

# x86_64 only: the published session image has no arm64 variant. Resolves only
# launch-template v1; later versions and the default are fleet-controller owned.
data "aws_ssm_parameter" "ecs_optimized_al2023_x86_64" {
  count = local.ec2_pool_count
  name  = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
}

# Host SG, not the task SG: awsvpc tasks keep their own ENI/SG. No ingress at
# all - ECS Exec reaches sessions via outbound SSM, never an inbound rule.
resource "aws_security_group" "ec2_session_pool_node" {
  count       = local.ec2_pool_count
  name        = "${local.ec2_pool_name}-node-sg"
  description = "ROSA Boundary session pool container instances. Egress only; no inbound access."
  vpc_id      = var.vpc_id

  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(local.common_tags, {
    Name = "${local.ec2_pool_name}-node-sg"
  })
}

resource "aws_launch_template" "ec2_session_pool" {
  count       = local.ec2_pool_count
  name        = local.ec2_pool_name
  description = "ROSA Boundary session pool hosts (ECS-optimized AL2023, x86_64)."

  image_id      = nonsensitive(data.aws_ssm_parameter.ecs_optimized_al2023_x86_64[0].value)
  instance_type = var.ec2_pool_instance_type
  user_data     = local.ec2_pool_user_data

  iam_instance_profile {
    name = data.aws_iam_instance_profile.ec2_node[0].name
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size           = var.ec2_pool_root_volume_gib
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
      kms_key_id            = var.ec2_pool_ebs_kms_key_arn != "" ? var.ec2_pool_ebs_kms_key_arn : null
    }
  }

  network_interfaces {
    associate_public_ip_address = false
    delete_on_termination       = true
    security_groups             = [aws_security_group.ec2_session_pool_node[0].id]
  }

  monitoring {
    enabled = true
  }

  tag_specifications {
    resource_type = "instance"
    tags = merge(local.common_tags, {
      Name           = local.ec2_pool_name
      BoundaryPool   = local.ec2_pool_attribute_value
      BoundaryBackup = "false"
    })
  }

  tag_specifications {
    resource_type = "volume"
    tags = merge(local.common_tags, {
      Name = "${local.ec2_pool_name}-root"
    })
  }

  tags = local.common_tags

  # The fleet controller owns AMI promotion; Terraform must not revert it.
  lifecycle {
    ignore_changes = [
      image_id,
      default_version,
    ]
  }
}

resource "aws_ecs_task_definition" "rosa_boundary_ec2" {
  count                    = local.ec2_pool_count
  family                   = "${var.project}-${var.stage}-ec2"
  requires_compatibilities = ["EC2"]
  network_mode             = "awsvpc"
  cpu                      = var.ec2_session_task_cpu
  memory                   = var.ec2_session_task_memory_mib
  execution_role_arn       = data.aws_iam_role.execution.arn
  task_role_arn            = data.aws_iam_role.task.arn

  runtime_platform {
    cpu_architecture        = "X86_64"
    operating_system_family = "LINUX"
  }

  placement_constraints {
    type       = "memberOf"
    expression = "attribute:${local.ec2_pool_attribute_key} == ${local.ec2_pool_attribute_value}"
  }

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

  volume {
    name = "ocm-config"
  }

  volume {
    name = "kubeconfig"
  }

  # Task-scoped cache keeps token-bearing caches off EFS and the audit export.
  volume {
    name = "cache"
  }

  dynamic "volume" {
    for_each = var.enable_kube_proxy ? [1] : []
    content {
      name = "proxy-tmp"
    }
  }

  container_definitions = jsonencode(concat(
    [
      {
        name        = "rosa-boundary"
        image       = var.container_image
        cpu         = var.ec2_session_task_cpu - (var.enable_kube_proxy ? 2 : 0)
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
            "awslogs-stream-prefix" = "rosa-boundary-ec2"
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
            "awslogs-stream-prefix" = "kube-proxy-ec2"
          }
        }

        linuxParameters = {
          initProcessEnabled = true
        }
      }
    ] : []
  ))

  depends_on = [
    aws_iam_role_policy.task_content_files,
    aws_iam_role_policy.task_content,
    aws_s3files_mount_target.content,
    aws_s3files_file_system_policy.content,
  ]

  tags = local.common_tags
}
