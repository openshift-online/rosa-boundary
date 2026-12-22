# Host-admission table (ROSAENG-77370 session isolation). Authority for
# one-investigation-per-host: placement is allowed iff a conditional write wins
# the FRESH -> CLAIMED claim. DynamoDB is used because ECS attributes and EC2
# tags have no compare-and-set semantics; see ec2-session-isolation-design.md.
# Gated by enable_ec2_session_pool, so it has no effect until the pool is on.
resource "aws_dynamodb_table" "host_admission" {
  count = local.ec2_pool_count

  name         = "${var.project}-${var.stage}-host-admission"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "ec2_instance_id"

  attribute {
    name = "ec2_instance_id"
    type = "S"
  }

  # Only RETIRED rows carry a ttl, so an in-use host can never expire out of the
  # table; a missing row is treated as not placeable, so expiry cannot resurrect
  # placeability.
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
