resource "aws_dynamodb_table" "host_admission" {
  count = local.ec2_pool_count

  name         = "${var.project}-${var.stage}-host-admission"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "ec2_instance_id"

  attribute {
    name = "ec2_instance_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = merge(local.common_tags, {
    Name = "${var.project}-${var.stage}-host-admission"
  })
}
