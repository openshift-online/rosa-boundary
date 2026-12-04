# Approve the EC2-fleet deletions in this root's next apply: the iam-db-auth 02
# cutover retired the EC2 host fleet (Fargate/awsvpc migration, Aurora replaces
# the SQLite volume), so this workspace's plan proposes destroying these
# state-only resources. The rosa-deletion-protection policy checks this exact
# address and expiry. Applies to every regional workspace using this root.
_deletion_approvals = [
  {
    address    = "aws_ebs_volume.sqlite"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_instance.ecs_host"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_security_group.ec2"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_volume_attachment.sqlite"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_vpc_security_group_egress_rule.alb_to_ec2"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_vpc_security_group_ingress_rule.ec2_from_alb"
    expires_at = "2026-12-18T00:00:00Z"
  },
]
