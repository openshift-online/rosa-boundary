# Scale OUT only; the fleet controller alone removes capacity (it knows which
# hosts carry sessions). No ECS managed-scaling provider: two controllers
# writing desired capacity fight.

resource "aws_autoscaling_group" "ec2_session_pool" {
  count = local.ec2_pool_count
  name  = local.ec2_pool_name

  vpc_zone_identifier = var.subnet_ids
  min_size            = var.ec2_pool_min_size
  max_size            = var.ec2_pool_max_size
  desired_capacity    = var.ec2_pool_min_size

  health_check_type         = "EC2"
  health_check_grace_period = var.ec2_pool_warmup_seconds
  default_cooldown          = 0

  # Scale-in protection is removed only for idle hosts (fleet controller).
  protect_from_scale_in = true

  # On-Demand only: Spot interruption would kill a live session.
  launch_template {
    id      = aws_launch_template.ec2_session_pool[0].id
    version = "$Default"
  }

  wait_for_capacity_timeout = "0"

  dynamic "tag" {
    for_each = merge(local.common_tags, {
      Name = local.ec2_pool_name
    })

    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = true
    }
  }

  lifecycle {
    # Shared with the controller's scale-out; Terraform must not snap it back.
    ignore_changes = [desired_capacity]
  }
}

# Termination backstop: delays (never vetoes - both CONTINUE and ABANDON
# permit termination) terminations the controller did not initiate until the
# session task reaches STOPPED. The controller re-heartbeats busy hosts each
# reconcile; EventBridge delivers the terminate event only once.
resource "aws_autoscaling_lifecycle_hook" "ec2_session_pool_terminating" {
  count                  = local.ec2_pool_count
  name                   = "${local.ec2_pool_name}-terminating"
  autoscaling_group_name = aws_autoscaling_group.ec2_session_pool[0].name
  lifecycle_transition   = "autoscaling:EC2_INSTANCE_TERMINATING"
  default_result         = "ABANDON"
  heartbeat_timeout      = 3600
}

resource "aws_autoscaling_policy" "ec2_session_pool_cpu" {
  count                     = local.ec2_pool_count
  name                      = "${local.ec2_pool_name}-cpu"
  autoscaling_group_name    = aws_autoscaling_group.ec2_session_pool[0].name
  policy_type               = "TargetTrackingScaling"
  estimated_instance_warmup = var.ec2_pool_warmup_seconds

  target_tracking_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ASGAverageCPUUtilization"
    }

    target_value = var.ec2_pool_cpu_target

    disable_scale_in = true
  }
}

resource "aws_autoscaling_policy" "ec2_session_pool_memory" {
  count                     = local.ec2_pool_count
  name                      = "${local.ec2_pool_name}-memory"
  autoscaling_group_name    = aws_autoscaling_group.ec2_session_pool[0].name
  policy_type               = "TargetTrackingScaling"
  estimated_instance_warmup = var.ec2_pool_warmup_seconds

  target_tracking_configuration {
    customized_metric_specification {
      metric_name = "mem_used_percent"
      namespace   = local.ec2_pool_cwagent_namespace
      statistic   = "Average"

      metric_dimension {
        name  = "AutoScalingGroupName"
        value = aws_autoscaling_group.ec2_session_pool[0].name
      }
    }

    target_value     = var.ec2_pool_memory_target
    disable_scale_in = true
  }
}


# Breach on missing data: a silent CloudWatch agent would silently disable
# memory scale-out.
resource "aws_cloudwatch_metric_alarm" "ec2_session_pool_memory_telemetry_missing" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_pool_name}-memory-telemetry-missing"
  alarm_description   = "No mem_used_percent from the session pool CloudWatch agent. The memory scale-out policy is blind until this clears."
  namespace           = local.ec2_pool_cwagent_namespace
  metric_name         = "mem_used_percent"
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  threshold           = 0
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"

  dimensions = {
    AutoScalingGroupName = aws_autoscaling_group.ec2_session_pool[0].name
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "ec2_session_pool_launches_stalled" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_pool_name}-launches-stalled"
  alarm_description   = "Session pool instances have been pending for 15 minutes. Check service quotas, subnet address space and AMI health."
  namespace           = "AWS/AutoScaling"
  metric_name         = "GroupPendingInstances"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 3
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    AutoScalingGroupName = aws_autoscaling_group.ec2_session_pool[0].name
  }

  tags = local.common_tags
}

# ReadySlots is emitted by the rate(1 minute) capacity loop; the period must
# stay >= that cadence or breaching-on-missing-data fires on the emission gap.
resource "aws_cloudwatch_metric_alarm" "ec2_session_pool_no_ready_slots" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_pool_name}-no-ready-slots"
  alarm_description   = "The session pool reported no ready hosts. New EC2-backed sessions would be refused with a retryable capacity error."
  namespace           = local.fleet_metric_namespace
  metric_name         = "ReadySlots"
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"

  dimensions = {
    Environment = var.stage
    Region      = var.aws_region
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "ec2_session_pool_hosts_overdue" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_pool_name}-hosts-overdue"
  alarm_description   = "Session pool hosts have exceeded ec2_pool_max_host_age_days. AMI rotation is not completing; check canary results and promotion state."
  namespace           = local.fleet_metric_namespace
  metric_name         = "OverdueHosts"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 2
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    Environment = var.stage
    Region      = var.aws_region
  }

  tags = local.common_tags
}

# Excessive session-start latency indicates degraded placement (host init
# delays or DynamoDB contention).
resource "aws_cloudwatch_metric_alarm" "ec2_session_pool_start_latency_high" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_pool_name}-start-latency-high"
  alarm_description   = "EC2 session start latency (claim to confirm) has exceeded the p90 threshold. Pool host initialization or DynamoDB operations are degraded."
  namespace           = "ROSABoundary"
  metric_name         = "SessionStartLatency"
  extended_statistic  = "p90"
  period              = 300
  evaluation_periods  = 3
  threshold           = var.ec2_pool_start_latency_alarm_ms
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    ECSCluster = aws_ecs_cluster.main.name
  }

  tags = local.common_tags
}

# Sessions are being refused because no FRESH pool host is available. The pool
# is either warming up or not scaling fast enough to meet demand.
resource "aws_cloudwatch_metric_alarm" "ec2_session_pool_saturated" {
  count               = local.ec2_pool_count
  alarm_name          = "${local.ec2_pool_name}-saturated"
  alarm_description   = "EC2 session pool is saturated: new sessions are being refused due to lack of available hosts."
  namespace           = "ROSABoundary"
  metric_name         = "SessionPoolSaturated"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    ECSCluster = aws_ecs_cluster.main.name
  }

  tags = local.common_tags
}
