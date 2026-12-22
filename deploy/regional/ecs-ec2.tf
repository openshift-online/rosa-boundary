#
# Disabled by default (enable_ec2_session_pool = false): with the default every
# resource here has count = 0 and this file adds nothing to a plan. Nothing in
# this file modifies an existing resource address, so enabling the pool cannot
# replace the Fargate task definition, its security group, EFS, S3 Files, KMS
# or any Lambda.
#
# IMPORTANT - sessions do not run here yet. Provisioning the pool is separate
# from routing sessions onto it. create-investigation refuses the EC2 backend
# because fail-closed, exactly-once host consumption is not implemented; see
# the "Host admission" note below, lambda/create-investigation/handler.py and
# docs/runbooks/ec2-session-pool.md.
#
# Host admission (why no claim mechanism is implemented here)
# -----------------------------------------------------------
# One investigation per host, with no reuse of a consumed host, needs a
# permanent and atomically-applied consumption record. ECS task resource
# reservation only excludes a *concurrent* second task: the reservation is
# released the instant the task reaches STOPPED, and retirement is
# asynchronous, so a stopped session leaves its host placeable again before
# anything terminates it. ECS container-instance attributes and EC2 tags carry
# no documented read-after-write or compare-and-set semantics, so they cannot
# close that window either. Terminating a host after STOPPED is a liveness
# property and cannot deliver a safety property.
#
# Rather than ship a mechanism that looks safe and is not, neither the claim
# attribute nor the IAM it would need exists, and the EC2 session path is
# refused at the API. The pool, the fleet controller and the AMI canary are
# still built and reviewable.

locals {
  ec2_pool_enabled = var.enable_ec2_session_pool
  ec2_pool_count   = var.enable_ec2_session_pool ? 1 : 0
  ec2_pool_name    = "${var.project}-${var.stage}-session-pool"

  # Keeps foreign workloads off these hosts. Session and canary task
  # definitions carry a matching memberOf placement constraint.
  ec2_pool_attribute_key   = "boundary.pool"
  ec2_pool_attribute_value = "session"

  # CloudWatch agent namespace for mem_used_percent. Separate from the
  # ROSABoundary EMF namespace used by the Lambdas so host telemetry and
  # application metrics stay distinguishable.
  ec2_pool_cwagent_namespace = "ROSABoundary/SessionPool"

  ec2_pool_user_data = local.ec2_pool_enabled ? base64encode(templatefile("${path.module}/ec2-bootstrap.sh.tftpl", {
    cluster_name         = aws_ecs_cluster.main.name
    pool_attribute_key   = local.ec2_pool_attribute_key
    pool_attribute_value = local.ec2_pool_attribute_value
    cwagent_namespace    = local.ec2_pool_cwagent_namespace
  })) : null
}

# AWS-published ECS-optimized Amazon Linux 2023 AMI, x86_64.
#
# x86_64 is not a preference: .tekton/rosa-boundary-push.yaml builds
# build-platforms = [linux/x86_64] only, and the kube-proxy sidecar reuses
# var.container_image, so the published session image has no arm64 variant.
# The arm64 SSM path would produce hosts that cannot run the session image.
#
# This resolves the AMI for the FIRST launch template version only. Later
# versions are owned by the fleet controller, which validates the publisher
# and gates promotion on a canary pass; see the ignore_changes below.
data "aws_ssm_parameter" "ecs_optimized_al2023_x86_64" {
  count = local.ec2_pool_count
  name  = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
}

# Dedicated host security group. No ingress at all: no SSH, no management
# port, nothing. ECS Exec reaches a session through SSM messaging outbound
# from the task, not through an inbound rule.
#
# This is NOT the task security group. With awsvpc networking the task keeps
# its own ENI and aws_security_group.fargate, which is what EFS and S3 Files
# already allow - so moving sessions to EC2 needs no change to those ingress
# rules, and the host itself is never granted NFS access.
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

  # IMDSv2 only. instance_metadata_tags is enabled so the fleet controller can
  # read host identity from the instance without an extra API round trip.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  # Encrypted, disposable disk. ephemeral_storage in the Fargate task
  # definition is a Fargate-only setting with no EC2 equivalent, so task
  # scratch - including the task-scoped OCM and kubeconfig overlays - lives on
  # this volume and is destroyed with the instance.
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

  # Private only. No public IP and no key pair: there is no interactive login
  # path to a host, by construction.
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

  # The fleet controller owns AMI promotion: it creates numbered versions and
  # moves the default. Terraform must not revert an automation-owned version
  # or drag the fleet back to a stale AMI on the next unrelated apply.
  lifecycle {
    ignore_changes = [
      image_id,
      default_version,
    ]
  }
}

# EC2-compatible base task definition.
#
# Registered alongside the Fargate definition, never in place of it: the
# Fargate task definition in ecs.tf is untouched and remains the default
# session backend. This definition exists so the EC2 shape is reviewable and
# so the canary and fleet controller have a concrete reference, but
# create-investigation will not launch from it (see the host admission note).
#
# Differences from the Fargate definition, all required by EC2:
#   - requires_compatibilities EC2 rather than FARGATE
#   - no ephemeral_storage block (Fargate-only; host EBS replaces it)
#   - runtime_platform stated explicitly, because the implicit X86_64 default
#     that Fargate applies does not exist on EC2 - the instance decides
#   - task cpu/memory sized to the whole instance
# Everything else - awsvpc, roles, log routing, EFS access point with IAM and
# transit encryption, S3 Files content mounts, credential overlays, optional
# kube-proxy - is identical, so session behaviour does not change with backend.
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

  # Task-scoped overlays for credential-bearing paths, exactly as on Fargate.
  # On EC2 these are container-runtime local volumes on the host's encrypted,
  # delete-on-termination disk rather than Fargate ephemeral binds; the mount
  # semantics the entrypoint depends on are the same.
  volume {
    name = "ocm-config"
  }

  volume {
    name = "kubeconfig"
  }

  # Task-scoped cache. Agent/tool caches can hold tokens; keeping them on a
  # per-task volume (not the EFS-backed home) keeps them off EFS and the audit
  # export, destroyed with the task.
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

  # Same ordering guarantee as the Fargate definition: no runnable revision
  # before mounts and restrictive policies exist.
  depends_on = [
    aws_iam_role_policy.task_content_files,
    aws_iam_role_policy.task_content,
    aws_s3files_mount_target.content,
    aws_s3files_file_system_policy.content,
  ]

  tags = local.common_tags
}
