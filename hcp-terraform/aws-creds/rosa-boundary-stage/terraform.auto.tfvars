_deletion_approvals = [
  {
    address    = "aws_iam_policy.rosa_trusted_actions_plan_secrets"
    expires_at = "2026-12-18T00:00:00Z" # e.g. "2026-08-01T00:00:00Z"
  },
  {
    address    = "module.aws_dynamic_creds.aws_iam_role_policy_attachment.plan[\"rosa-trusted-actions:1\"]"
    expires_at = "2026-12-18T00:00:00Z" # e.g. "2026-08-01T00:00:00Z"
  },
]
