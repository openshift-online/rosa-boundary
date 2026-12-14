resource "aws_lb" "main" {
  name               = var.app_name
  internal           = true
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  # Internal ALB sits in private subnets — two AZs required by AWS even for internal ALBs.
  # Ensure var.private_subnet_ids provides at least two subnets in different AZs when
  # bringing your own VPC; the managed VPC always creates private_a (AZ-0) and private_b (AZ-1).
  subnets                    = [local.private_subnet_a, local.private_subnet_b]
  drop_invalid_header_fields = true
  tags                       = { Environment = var.environment }
}

resource "aws_lb_target_group" "app" {
  # Generated name + create_before_destroy instead of a fixed name: the
  # target_type flip (ip for Fargate vs instance for EC2) forces replacement
  # when enable_aurora changes, and ELBv2 target-group names are unique per
  # account. With a fixed name the destroy cannot free the name while the
  # listener still forwards to it (ResourceInUse deadlock). A unique suffix
  # lets the replacement be created first, the listener/service re-pointed,
  # and the old group destroyed last. Provider rule: name_prefix is capped
  # at 6 chars, so the suffix is built into name instead.
  name        = "${var.app_name}-${substr(sha256(var.enable_aurora ? "ip" : "instance"), 0, 6)}"
  port        = 8080
  protocol    = "HTTP"
  vpc_id      = local.vpc_id
  target_type = var.enable_aurora ? "ip" : "instance" # Fargate awsvpc vs EC2

  health_check {
    path                = "/health"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = { Environment = var.environment }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = local.https_enabled ? "redirect" : "forward"

    dynamic "redirect" {
      for_each = local.https_enabled ? [1] : []
      content {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }

    dynamic "forward" {
      for_each = local.https_enabled ? [] : [1]
      content {
        target_group {
          arn = aws_lb_target_group.app.arn
        }
      }
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = local.https_enabled ? 1 : 0
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = local.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
