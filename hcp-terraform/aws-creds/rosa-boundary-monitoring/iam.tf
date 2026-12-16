locals {
  oidc_provider_arn = "arn:aws:iam::${local.account_id}:oidc-provider/app.terraform.io"
  iam_role_arns = [
    "arn:aws:iam::${local.account_id}:role/${local.role_name_prefix}-default-plan",
    "arn:aws:iam::${local.account_id}:role/${local.role_name_prefix}-default-apply",
  ]
  iam_policy_arns = [
    "arn:aws:iam::${local.account_id}:policy/${local.plan_policy_name}",
    "arn:aws:iam::${local.account_id}:policy/${local.apply_policy_name}",
  ]
}

resource "aws_iam_policy" "read" {
  name        = local.plan_policy_name
  description = "Refresh the monitoring account's HCP Terraform credential resources."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["iam:GetOpenIDConnectProvider", "iam:ListOpenIDConnectProviderTags"]
        Resource = local.oidc_provider_arn
      },
      {
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRoleTags"]
        Resource = local.iam_role_arns
      },
      {
        Effect   = "Allow"
        Action   = ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyTags"]
        Resource = local.iam_policy_arns
      },
    ]
  })
}

# Keep changes to IAM roles, trust policies, and permissions with an authorized operator.
resource "aws_iam_policy" "maintain" {
  name        = local.apply_policy_name
  description = "Refresh the HCP Terraform OIDC provider's TLS thumbprint during apply."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:UpdateOpenIDConnectProviderThumbprint"
      Resource = local.oidc_provider_arn
    }]
  })
}
