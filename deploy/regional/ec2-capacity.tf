# Two independent target tracking policies scale OUT on either CPU or memory.
# Neither scales in: disable_scale_in is true on both and the group carries
# scale-in protection, so capacity is only ever removed by the fleet
# controller, which is the only component that can tell whether a host is
# carrying a session. An ECS managed-scaling capacity provider is deliberately
# NOT attached to this group - two controllers writing desired capacity fight.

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

  # On-Demand only. The pool runs interactive investigation sessions; a Spot
  # interruption would kill a session mid-investigation.
  launch_template {
    id      = aws_launch_template.ec2_session_pool[0].id
    version = "$Default"
  }

  # Terraform does not block on capacity: ECS registration is observed by the
  # fleet controller's ReadySlots signal, not by the apply.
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

# Backstop for termination. The fleet controller normally drains and retires a
# host itself; this hook catches terminations it did not initiate (a health
# check, a console action, an ASG replacement) and buys time to wait for the
# session task to reach STOPPED. The controller re-heartbeats busy hosts on
# every reconcile, because EventBridge delivers the terminate event only once.
#
# Be clear about what this does NOT do: for EC2_INSTANCE_TERMINATING, AWS
# treats both CONTINUE and ABANDON as permission to terminate - ABANDON only
# skips the remaining hooks. The hook therefore DELAYS a termination, it does
# not veto one, and an exhausted heartbeat budget still loses the host.
# ABANDON is chosen so an expiry is distinguishable from a completed drain in
# the activity history, not because it protects anything. This is one of the
# reasons session placement on EC2 is disabled; see
# docs/runbooks/ec2-session-pool.md.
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

# Memory is not an EC2-published metric; this tracks the CloudWatch agent
# series configured by ec2-bootstrap.sh.tftpl, rolled up by
# AutoScalingGroupName so the policy reads one aggregate value.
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

# Instances stuck in pending mean capacity was requested and never arrived:
# quota, subnet addresses, or an AMI that cannot boot.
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

# Excessive session-start latency indicates placement is degraded: host claims
# and launch confirmations are taking longer than the p90 threshold, suggesting
# host initialization delays or DynamoDB contention.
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
