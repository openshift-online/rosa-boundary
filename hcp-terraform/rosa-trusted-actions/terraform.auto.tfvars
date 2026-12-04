_deletion_approvals = [
  {
    address    = "module.rosa_trusted_actions.tfe_variable.this[\"rosa-trusted-actions-stage:terraform:public_subnet_ids\"]"
    expires_at = "2026-12-06T00:00:00Z" # e.g. "2026-08-01T00:00:00Z"
  },
  {
    address    = "module.rosa_trusted_actions.tfe_variable.this[\"rosa-trusted-actions-stage:terraform:ocm_client_secret\"]"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "module.rosa_trusted_actions.tfe_variable.this[\"rosa-trusted-actions-stage:terraform:backplane_client_secret\"]"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "module.rosa_trusted_actions.tfe_variable.this[\"rosa-trusted-actions-stage-us-west-2:terraform:ocm_client_secret\"]"
    expires_at = "2026-12-18T00:00:00Z"
  },
  {
    address    = "module.rosa_trusted_actions.tfe_variable.this[\"rosa-trusted-actions-stage-us-west-2:terraform:backplane_client_secret\"]"
    expires_at = "2026-12-18T00:00:00Z"
  },
]
