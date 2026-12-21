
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

  # Every instance is protected from scale-in at launch. Protection is removed
  # by the fleet controller only once a host is confirmed idle, so a scaling
  # event can never terminate a host that is carrying a session.
  protect_from_scale_in = true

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
    # desired_capacity is shared with the fleet controller's bounded
    # ready-slot scale-out. Terraform must not snap it back on an unrelated
    # apply and strand sessions waiting for capacity.
    ignore_changes = [desired_capacity]
  }
}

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


# A silent CloudWatch agent disables the memory scale-out policy without any
# other symptom, so missing data breaches rather than being ignored.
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

# ReadySlots is published by the fast capacity loop (ec2_capacity_reconcile,
# default rate(1 minute)), not by the 6-hourly AMI reconcile. The period below
# must stay >= that cadence: with treat_missing_data = breaching, a metric
# emitted less often than the window makes this alarm fire on the emission gap
# instead of on a real ReadySlots < 1.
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
