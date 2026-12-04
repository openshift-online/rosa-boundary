# Approve the legacy IAM deletions in this root's next apply: the iam-db-auth 02
# cutover retired the EC2 fleet and moved the task identity to the regional roots,
# so this workspace's plan proposes destroying these seven state-only resources.
# The rosa-deletion-protection policy checks this exact address and expiry.
_deletion_approvals = [
  {
    address    = "aws_iam_instance_profile.ecs_instance"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_iam_policy.task_app"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_iam_role.ecs_instance"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_iam_role.task"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_iam_role_policy_attachment.ecs_instance_core"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_iam_role_policy_attachment.ecs_instance_ssm"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "aws_iam_role_policy_attachment.task_app"
    expires_at = "2026-12-18T00:00:00Z"
  },
]
