# Approve only the obsolete HCP Lambda image inputs removed by the ZIP-only cutover (#786).
_deletion_approvals = [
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
]
