_deletion_approvals = [
  # Obsolete HCP Lambda image inputs removed by the ZIP-only cutover (#786).
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-east-1:terraform:lambda_image_tag\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-east-1:terraform:lambda_package_type\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-west-2:terraform:lambda_image_tag\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-west-2:terraform:lambda_package_type\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:lambda_image_tag\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:lambda_package_type\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:lambda_image_tag\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:lambda_package_type\"]"
    expires_at = "2026-12-07T23:59:59Z"
    reason     = "Remove obsolete Lambda image input after the ZIP-only cutover (ROSAENG-77022)"
  },

  # Unused regional workspace variables removed by ROSAENG-75937.
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-east-1:terraform:enable_oidc_group_enforcement\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-east-1:terraform:enable_uuid_allowlist\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-east-1:terraform:keycloak_thumbprint\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-east-1:terraform:required_oidc_role\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-west-2:terraform:enable_oidc_group_enforcement\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-west-2:terraform:enable_uuid_allowlist\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-west-2:terraform:keycloak_thumbprint\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-prod-regional-us-west-2:terraform:required_oidc_role\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:allowed_uuids\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:bedrock_budget_notification_email\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:bedrock_monthly_budget_usd\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:enable_oidc_group_enforcement\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:enable_uuid_allowlist\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:keycloak_thumbprint\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional-us-west-2:terraform:required_oidc_role\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:allowed_uuids\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:bedrock_budget_notification_email\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:bedrock_monthly_budget_usd\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:enable_oidc_group_enforcement\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:enable_uuid_allowlist\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:keycloak_thumbprint\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
  {
    address    = "module.rosa_boundary.tfe_variable.this[\"rosa-boundary-stage-regional:terraform:required_oidc_role\"]"
    expires_at = "2026-12-10T23:59:59Z"
    reason     = "Remove unused regional Terraform input (ROSAENG-75937)"
  },
]
