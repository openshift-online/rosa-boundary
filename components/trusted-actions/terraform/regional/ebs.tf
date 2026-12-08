resource "aws_ebs_volume" "sqlite" {
  count             = var.enable_aurora ? 0 : 1
  availability_zone = local.private_subnet_a_az
  size              = 20
  type              = "gp3"
  encrypted         = true

  tags = { Name = "${var.app_name}-sqlite", Environment = var.environment }
}
