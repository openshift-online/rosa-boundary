# Approve state-address migrations in this root's next apply: the iam-db-auth 02
# cutover retired the EC2 host fleet (Fargate/awsvpc migration, Aurora replaces
# the SQLite volume), and the enable_aurora toggle makes the Aurora SG
# conditional — its legacy unindexed address is replaced by
# aws_security_group.aurora[0]. The rosa-deletion-protection policy checks this
# exact address and expiry. Applies to every regional workspace using this root.
_deletion_approvals = [
  {
    address    = "aws_security_group.aurora"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_security_group.aurora[0]"
    expires_at = "2026-12-18T00:00:00Z"
  },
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
  {
    address = "aws_ebs_volume.sqlite[0]",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_ecs_task_definition.app",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_instance.ecs_host[0]",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_security_group.ec2[0]",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_volume_attachment.sqlite[0]",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_vpc_security_group_egress_rule.alb_to_ec2[0]",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_vpc_security_group_ingress_rule.ec2_from_alb[0]",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_lb_target_group.app",
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address = "aws_lambda_invocation.db_bootstrap[0]",
    expires_at = "2026-12-18T00:00:00Z",
    reason = "Disabling the db bootstrap gate after the stage cutover removes the one-shot invocation; the orchestrator Lambda and lock table remain inert."
  }
]
