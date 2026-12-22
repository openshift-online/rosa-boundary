# Regional grants on shared account identities. Addresses and scopes are restored
# from 91c73fb. Only the designated legacy policy region retains unsuffixed names.
# Each (role, policy name) has one owner; no exclusive policy reconciliation.

# ROSAENG-68823: CloudWatch metric reads for an external collector.
#
# The role itself is account-owned; this is its only grant. CloudWatch metric
# reads cannot be scoped by resource ARN, and tag:GetResources is what the
# collector's discovery jobs use to find resources. tag:GetResources is
# cross-service by nature - it lists ARNs and tags of tagged resources across
# services - but it exposes no service configuration or data, and no other
# service's Describe/List is granted. Adding a service to the collector may
# therefore still require a reviewed change here.
#
# Deliberately NOT the AWS managed CloudWatchReadOnlyAccess, which also grants
# logs and autoscaling reads this collector has no reason to hold.
#
# Single owner: the grant is account-global in effect (Resource = "*"), so only
# the designated legacy policy region manages it. A second region enabling this
# would produce a duplicate policy on the same role for no benefit, so the
# precondition fails the plan instead of letting it happen quietly.
resource "aws_iam_role_policy" "metrics_read" {
  count = var.enable_metrics_read_grant ? 1 : 0
  # The suffix is always empty while the precondition below pins this grant to
  # the legacy policy region; it is kept for consistency with its siblings.
  name = "metrics-read${local.regional_policy_suffix}"
  role = data.aws_iam_role.metrics_read[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "cloudwatch:ListMetrics",
        "cloudwatch:GetMetricData",
        "cloudwatch:GetMetricStatistics",
        "tag:GetResources",
      ]
      Resource = "*"
    }]
  })

  lifecycle {
    precondition {
      condition     = var.aws_region == var.legacy_policy_region
      error_message = "enable_metrics_read_grant may only be set in the legacy_policy_region workspace: the grant is account-global, so a second region would manage a duplicate policy on the same role."
    }
  }
}

resource "aws_iam_role_policy" "s3_replication" {
  count = var.audit_replication_bucket_arn != "" ? 1 : 0
  name  = "s3-replication-policy${local.regional_policy_suffix}"
  role  = data.aws_iam_role.s3_replication[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetReplicationConfiguration", "s3:ListBucket"]
        Resource = aws_s3_bucket.audit.arn
      },
      {
        Effect = "Allow"
        Action = [
          "s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
          "s3:GetObjectVersionTagging", "s3:GetObjectRetention", "s3:GetObjectLegalHold"
        ]
        Resource = "${aws_s3_bucket.audit.arn}/*"
      },
      {
        Effect   = "Allow"
        Action   = ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags", "s3:ObjectOwnerOverrideToBucketOwner"]
        Resource = "${var.audit_replication_bucket_arn}/*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "execution_secrets" {
  name = "secrets-manager-access${local.regional_policy_suffix}"
  role = data.aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      Resource = "arn:${data.aws_partition.current.partition}:secretsmanager:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:secret:${var.project}/*"
    }]
  })
}

resource "aws_iam_role_policy" "task_s3" {
  name = "s3-audit-access${local.regional_policy_suffix}"
  role = data.aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.audit.arn}/*" },
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.audit.arn },
      # A workload's transfer report is not independent verification. Reserve
      # close receipts for the operator and final backups for the reaper.
      { Effect = "Deny", Action = ["s3:PutObject"], Resource = ["${aws_s3_bucket.audit.arn}/_boundary-close/*", "${aws_s3_bucket.audit.arn}/*/*/reaper-final-backup/*"] }
    ]
  })
}

resource "aws_iam_role_policy" "task_bedrock" {
  name = "bedrock-access${local.regional_policy_suffix}"
  role = data.aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:ListInferenceProfiles"]
        Resource = [
          "arn:${data.aws_partition.current.partition}:bedrock:*:*:inference-profile/*",
          "arn:${data.aws_partition.current.partition}:bedrock:*:*:foundation-model/*"
        ]
      },
      {
        # Resolve the profile to its backing model without a fallback retry.
        Effect = "Allow"
        Action = ["bedrock:GetInferenceProfile"]
        Resource = [
          "arn:${data.aws_partition.current.partition}:bedrock:${var.aws_region}:${data.aws_caller_identity.current.account_id}:inference-profile/*",
          "arn:${data.aws_partition.current.partition}:bedrock:${var.aws_region}:${data.aws_caller_identity.current.account_id}:application-inference-profile/*"
        ]
      },
      {
        # Bedrock's OpenAI-compatible Responses API additionally authorizes
        # InvokeModel on the local default project. Model grants above remain.
        Sid      = "InvokeDefaultProjectResponses"
        Effect   = "Allow"
        Action   = ["bedrock:InvokeModel"]
        Resource = "arn:${data.aws_partition.current.partition}:bedrock:${var.aws_region}:${data.aws_caller_identity.current.account_id}:project/default"
      }
    ]
  })
}

resource "aws_iam_role_policy" "task_ecs_exec" {
  name = "ecs-exec-access${local.regional_policy_suffix}"
  role = data.aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel", "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy" "task_ssm_logging" {
  name = "ssm-session-logging${local.regional_policy_suffix}"
  role = data.aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # DescribeLogGroups does not support resource-level authorization.
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = [aws_cloudwatch_log_group.ssm_sessions.arn, "${aws_cloudwatch_log_group.ssm_sessions.arn}:*"]
      }
    ]
  })
}

resource "aws_iam_role_policy" "task_kms" {
  name = "kms-exec-session${local.regional_policy_suffix}"
  role = data.aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource = aws_kms_key.exec_session.arn
    }]
  })
}

resource "aws_iam_role_policy" "sre_shared_ecs_exec" {
  name = "ecs-exec-abac${local.regional_policy_suffix}"
  role = data.aws_iam_role.sre_shared.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Cluster authorization alone grants no task access.
        Sid      = "ExecuteCommandOnCluster"
        Effect   = "Allow"
        Action   = ["ecs:ExecuteCommand"]
        Resource = [aws_ecs_cluster.main.arn]
      },
      {
        Sid      = "ExecuteCommandOnOwnedTasks"
        Effect   = "Allow"
        Action   = ["ecs:ExecuteCommand"]
        Resource = "*"
        Condition = {
          StringEquals = {
            # The JWT principal tag must match the ECS resource tag (fail closed).
            "ecs:ResourceTag/${var.abac_tag_key}" = "$${aws:PrincipalTag/${var.abac_tag_key}}"
          }
        }
      },
      {
        Sid      = "StopOwnedTasks"
        Effect   = "Allow"
        Action   = ["ecs:StopTask"]
        Resource = "arn:${data.aws_partition.current.partition}:ecs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:task/${aws_ecs_cluster.main.name}/*"
        Condition = {
          StringEquals = { "ecs:ResourceTag/${var.abac_tag_key}" = "$${aws:PrincipalTag/${var.abac_tag_key}}" }
        }
      },
      {
        # List/deregister task definitions do not support resource-level scopes.
        Sid      = "DescribeListAndCleanupECS"
        Effect   = "Allow"
        Action   = ["ecs:DescribeTasks", "ecs:ListTasks", "ecs:DescribeTaskDefinition", "ecs:ListTaskDefinitions", "ecs:DeregisterTaskDefinition"]
        Resource = "*"
      },
      {
        Sid      = "EFSReadAccessPoints"
        Effect   = "Allow"
        Action   = ["elasticfilesystem:DescribeAccessPoints"]
        Resource = aws_efs_file_system.sre_home.arn
      },
      {
        # Dynamic access-point IDs require this original region/account scope;
        # deletion remains restricted to Lambda-managed access points by tag.
        Sid      = "EFSDeleteManagedAccessPoints"
        Effect   = "Allow"
        Action   = ["elasticfilesystem:DeleteAccessPoint"]
        Resource = "arn:${data.aws_partition.current.partition}:elasticfilesystem:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:access-point/*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/ManagedBy"          = "rosa-boundary-lambda"
            "aws:ResourceTag/AuditCloseVerified" = "$${aws:ResourceTag/AuditCloseSeal}"
          }
          Null = { "aws:ResourceTag/AuditCloseSeal" = "false" }
        }
      },
      {
        # The SSM API cannot inspect ECS tags; ECS ExecuteCommand enforces ABAC.
        Sid    = "SSMSessionForECSExec"
        Effect = "Allow"
        Action = ["ssm:StartSession"]
        Resource = [
          "arn:${data.aws_partition.current.partition}:ecs:*:*:task/*",
          "arn:${data.aws_partition.current.partition}:ssm:*:*:document/AWS-StartInteractiveCommand"
        ]
      },
      {
        # The caller opens the pre-signed relay; only the task needs Create*.
        Sid      = "SSMMessagesForECSExec"
        Effect   = "Allow"
        Action   = ["ssmmessages:OpenDataChannel"]
        Resource = "*"
      },
      {
        # Preserve the baseline scope; narrowing is a separate security change.
        Sid      = "KMSForECSExec"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = "*"
      },
      {
        Sid      = "ReadCloseReceipt"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.audit.arn}/_boundary-close/fsap-*/*.json"
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_invoker" {
  name = "invoke-create-investigation${local.regional_policy_suffix}"
  role = data.aws_iam_role.lambda_invoker.id
  # Direct SDK invocation preserves the original SCP-compliant path.
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.create_investigation.arn }]
  })
}

resource "aws_iam_role_policy" "create_investigation_lambda_ecs" {
  name = "ecs-task-management${local.regional_policy_suffix}"
  role = data.aws_iam_role.create_investigation_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ecs:RunTask", "ecs:StopTask", "ecs:ListTasks", "ecs:DescribeTasks", "ecs:DescribeTaskDefinition", "ecs:RegisterTaskDefinition", "ecs:DeregisterTaskDefinition", "ecs:TagResource"]
        Resource = "*"
      },
      { Effect = "Allow", Action = ["iam:PassRole"], Resource = [data.aws_iam_role.task.arn, data.aws_iam_role.execution.arn] },
      {
        # DescribeSessions does not support resource-level scoping.
        Effect   = "Allow"
        Action   = ["ssm:DescribeSessions"]
        Resource = "*"
      }
    ]
  })
}

# The authenticated close request/status actions record requests and intents
# and read status. They deliberately cannot write status, attempt evidence or
# receipts: an SRE's request must never be able to double as its own audit
# evidence, so only the reaper writes those.
resource "aws_iam_role_policy" "create_investigation_lambda_close_requests" {
  name = "s3-close-requests${local.regional_policy_suffix}"
  role = data.aws_iam_role.create_investigation_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.audit.arn
        Condition = {
          StringLike = {
            "s3:prefix" = [
              "_boundary-close/requests/*",
              "_boundary-close/intents/*",
              "_boundary-close/status/*",
            ]
          }
        }
      },
      {
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.audit.arn}/_boundary-close/requests/*",
          "${aws_s3_bucket.audit.arn}/_boundary-close/intents/*",
        ]
      },
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.audit.arn}/_boundary-close/status/*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "create_investigation_lambda_efs" {
  name = "efs-access-point-management${local.regional_policy_suffix}"
  role = data.aws_iam_role.create_investigation_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["elasticfilesystem:CreateAccessPoint", "elasticfilesystem:DeleteAccessPoint", "elasticfilesystem:DescribeAccessPoints", "elasticfilesystem:TagResource"]
      Resource = aws_efs_file_system.sre_home.arn
    }]
  })
}

resource "aws_iam_role_policy" "reap_tasks_lambda_ecs" {
  name = "ecs-task-reaping${local.regional_policy_suffix}"
  role = data.aws_iam_role.reap_tasks_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["ecs:ListTasks"]
        Resource  = "*"
        Condition = { StringEquals = { "ecs:cluster" = aws_ecs_cluster.main.arn } }
      },
      {
        Effect   = "Allow"
        Action   = ["ecs:DescribeTasks"]
        Resource = "arn:${data.aws_partition.current.partition}:ecs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:task/${aws_ecs_cluster.main.name}/*"
      },
      {
        Effect    = "Allow"
        Action    = ["ecs:StopTask"]
        Resource  = "arn:${data.aws_partition.current.partition}:ecs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:task/${aws_ecs_cluster.main.name}/*"
        Condition = { "ForAnyValue:StringLike" = { "ecs:ResourceTag/deadline" = "*" } }
      },
      {
        # Sessions launched without a deadline still have an eight-hour cap.
        # Match the identity pair used by reap_reason, including pre-marker tasks.
        Effect   = "Allow"
        Action   = ["ecs:StopTask"]
        Resource = "arn:${data.aws_partition.current.partition}:ecs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:task/${aws_ecs_cluster.main.name}/*"
        Condition = { StringLike = {
          "ecs:ResourceTag/investigation_id" = "?*"
          "ecs:ResourceTag/oidc_sub"         = "?*"
        } }
      },
      {
        # DescribeSessions cannot be scoped to an SSM resource ARN. Check active
        # ECS Exec sessions before reaping expired tasks (main #323).
        Effect   = "Allow"
        Action   = ["ssm:DescribeSessions"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "bedrock_invocation_logging" {
  name = "write-model-invocations${local.regional_policy_suffix}"
  role = data.aws_iam_role.bedrock_invocation_logging.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.bedrock_invocations.arn}:log-stream:aws/bedrock/modelinvocations"
    }]
  })
}

resource "aws_iam_role_policy" "ec2_node" {
  count = var.enable_ec2_session_pool ? 1 : 0
  name  = "ec2-session-pool-node${local.regional_policy_suffix}"
  role  = data.aws_iam_role.ec2_node[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EcsAgentRegistration"
        Effect = "Allow"
        Action = "ecs:RegisterContainerInstance"
        Resource = [
          aws_ecs_cluster.main.arn,
          aws_ecs_cluster.ami_canary[0].arn,
        ]
      },
      {
        Sid      = "EcsAgentDiscovery"
        Effect   = "Allow"
        Action   = "ecs:DiscoverPollEndpoint"
        Resource = "*"
      },
      {
        # These actions do not support the ecs:cluster condition key; applying it is an implicit deny (verified live: SubmitTaskStateChange denied, awsvpc tasks died on ENI provisioning timeout).
        Sid    = "EcsAgentClusterOperations"
        Effect = "Allow"
        Action = [
          "ecs:DeregisterContainerInstance",
          "ecs:Poll",
          "ecs:StartTelemetrySession",
          "ecs:SubmitAttachmentStateChanges",
          "ecs:SubmitContainerStateChange",
          "ecs:SubmitTaskStateChange",
        ]
        Resource = "*"
      },
      {
        Sid    = "EcrPull"
        Effect = "Allow"
        Action = [
          "ecr:GetAuthorizationToken",
          "ecr:BatchCheckLayerAvailability",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
        ]
        Resource = "*"
      },
      {
        Sid    = "AgentLogs"
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = [
          "${aws_cloudwatch_log_group.rosa_boundary.arn}:*",
          "${aws_cloudwatch_log_group.ec2_canary[0].arn}:*",
        ]
      },
      {
        Sid      = "ResolveAutoScalingDimension"
        Effect   = "Allow"
        Action   = "ec2:DescribeTags"
        Resource = "*"
      },
      {
        Sid      = "HostMemoryTelemetry"
        Effect   = "Allow"
        Action   = "cloudwatch:PutMetricData"
        Resource = "*"
        Condition = {
          StringEquals = {
            "cloudwatch:namespace" = local.ec2_pool_cwagent_namespace
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy" "ec2_fleet_lambda" {
  count = var.enable_ec2_session_pool ? 1 : 0
  name  = "ec2-session-pool-fleet${local.regional_policy_suffix}"
  role  = data.aws_iam_role.ec2_fleet_lambda[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ControllerLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.ec2_fleet[0].arn}:*"
      },
      {
        Sid      = "ReadPublishedAmi"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:GetParameters"]
        Resource = "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.region}::parameter/aws/service/ecs/optimized-ami/*"
      },
      {
        Sid      = "ValidateAmiPublisher"
        Effect   = "Allow"
        Action   = ["ec2:DescribeImages", "ec2:DescribeInstances", "ec2:DescribeInstanceStatus"]
        Resource = "*"
      },
      {
        Sid    = "DescribeLaunchTemplates"
        Effect = "Allow"
        Action = [
          "ec2:DescribeLaunchTemplates",
          "ec2:DescribeLaunchTemplateVersions",
        ]
        Resource = "*"
      },
      {
        Sid    = "ManageLaunchTemplateVersions"
        Effect = "Allow"
        Action = [
          "ec2:CreateLaunchTemplateVersion",
          "ec2:ModifyLaunchTemplate",
        ]
        Resource = aws_launch_template.ec2_session_pool[0].arn
      },
      {
        Sid    = "ObservePoolCapacity"
        Effect = "Allow"
        Action = [
          "autoscaling:DescribeAutoScalingGroups",
          "autoscaling:DescribeAutoScalingInstances",
          "autoscaling:DescribeLifecycleHooks",
        ]
        Resource = "*"
      },
      {
        Sid    = "ManagePoolCapacity"
        Effect = "Allow"
        Action = [
          "autoscaling:SetDesiredCapacity",
          "autoscaling:SetInstanceProtection",
          "autoscaling:CompleteLifecycleAction",
          "autoscaling:RecordLifecycleActionHeartbeat",
          "autoscaling:TerminateInstanceInAutoScalingGroup",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "autoscaling:ResourceTag/Project" = var.project
            "autoscaling:ResourceTag/Stage"   = var.stage
          }
        }
      },
      {
        # These actions do not support the ecs:cluster condition key; applying it is an implicit deny (verified live: SubmitTaskStateChange denied, awsvpc tasks died on ENI provisioning timeout).
        Sid    = "ListClusterState"
        Effect = "Allow"
        Action = [
          "ecs:ListContainerInstances",
          "ecs:ListTasks",
        ]
        Resource = [
          aws_ecs_cluster.main.arn,
          aws_ecs_cluster.ami_canary[0].arn,
        ]
      },
      {
        Sid    = "ObserveClusterState"
        Effect = "Allow"
        Action = [
          "ecs:DescribeContainerInstances",
          "ecs:DescribeTasks",
          "ecs:UpdateContainerInstancesState",
        ]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "ecs:cluster" = [
              aws_ecs_cluster.main.arn,
              aws_ecs_cluster.ami_canary[0].arn,
            ]
          }
        }
      },
      {
        Sid      = "RunCanaryTasks"
        Effect   = "Allow"
        Action   = ["ecs:RunTask", "ecs:StopTask"]
        Resource = "*"
        Condition = {
          ArnEquals = { "ecs:cluster" = aws_ecs_cluster.ami_canary[0].arn }
        }
      },
      {
        Sid    = "ManageCanaryTaskDefinitions"
        Effect = "Allow"
        Action = [
          "ecs:RegisterTaskDefinition",
          "ecs:DeregisterTaskDefinition",
          "ecs:DescribeTaskDefinition",
          "ecs:ListTaskDefinitions",
        ]
        Resource = "*"
      },
      {
        Sid    = "PassCanaryRoles"
        Effect = "Allow"
        Action = "iam:PassRole"
        Resource = [
          data.aws_iam_role.ec2_canary_task[0].arn,
          data.aws_iam_role.execution.arn,
        ]
        Condition = {
          StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" }
        }
      },
      {
        Sid      = "LaunchCanaryHosts"
        Effect   = "Allow"
        Action   = "ec2:RunInstances"
        Resource = "*"
      },
      {
        Sid      = "TagCanaryHostsAtLaunch"
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = "*"
        Condition = {
          StringEquals = { "ec2:CreateAction" = "RunInstances" }
        }
      },
      {
        Sid      = "TerminateCanaryHosts"
        Effect   = "Allow"
        Action   = "ec2:TerminateInstances"
        Resource = "*"
        Condition = {
          StringEquals = { "ec2:ResourceTag/BoundaryCanary" = local.ec2_canary_name }
        }
      },
      {
        Sid      = "PassNodeProfileToCanaryHosts"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = data.aws_iam_role.ec2_node[0].arn
        Condition = {
          StringEquals = { "iam:PassedToService" = "ec2.amazonaws.com" }
        }
      },
      {
        Sid    = "HostAdmissionLifecycle"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:Scan",
        ]
        Resource = aws_dynamodb_table.host_admission[0].arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "create_investigation_lambda_host_admission" {
  count = var.enable_ec2_session_pool ? 1 : 0
  name  = "host-admission-claim${local.regional_policy_suffix}"
  role  = data.aws_iam_role.create_investigation_lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ClaimFreshHost"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Scan",
          "dynamodb:UpdateItem",
        ]
        Resource = aws_dynamodb_table.host_admission[0].arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "ec2_canary_task" {
  count = var.enable_ec2_session_pool ? 1 : 0
  name  = "ec2-canary-task${local.regional_policy_suffix}"
  role  = data.aws_iam_role.ec2_canary_task[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "MountCanaryFileSystem"
        Effect   = "Allow"
        Action   = ["s3files:ClientMount"]
        Resource = aws_s3files_file_system.ec2_canary[0].arn
      },
      {
        Sid      = "CanaryLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.ec2_canary[0].arn}:*"
      },
    ]
  })
}
