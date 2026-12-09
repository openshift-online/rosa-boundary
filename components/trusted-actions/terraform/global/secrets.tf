locals {
  # Payload is identical to secret_string_wo — a single locals reference
  # prevents drift between what is stored and what is hashed.
  ta_secret_payload = jsonencode({
    ocm_client_secret       = var.ocm_client_secret
    ocm_token               = var.ocm_token
    backplane_client_secret = var.backplane_client_secret
  })
  ta_secret_hash_hex = sha256(local.ta_secret_payload)
  # AWS expects secret_string_wo_version to be a number. Derive it from the
  # hash so rotation is automatic; Terraform only calls PutSecretValue when
  # the hash (hence this number) changes. 12 hex chars = 48 bits fits in a
  # TF number (< 2^53) with negligible collision risk; sha256(sensitive)
  # preserves sensitivity so the version itself is redacted in plan output.
  ta_secret_hash_chars = "0123456789abcdef"
  ta_secret_hash_slice = substr(local.ta_secret_hash_hex, 0, 12)
  ta_secret_version = sum([
    for i in range(12) :
    index(split("", local.ta_secret_hash_chars), substr(local.ta_secret_hash_slice, i, 1)) * pow(16, 11 - i)
  ])
}

resource "aws_secretsmanager_secret" "app" {
  name                    = "${var.app_name}/ta"
  description             = "Sensitive env vars for ${var.app_name}"
  recovery_window_in_days = 0 # immediate deletion; set to 30 for production
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id

  # Write-only: value is pushed on apply and never read back into state/plan.
  # This removes the plan-time secretsmanager:GetSecretValue requirement from
  # the HCP Terraform plan role (see hcp-terraform/aws-creds/*).
  secret_string_wo         = sensitive(local.ta_secret_payload)
  secret_string_wo_version = local.ta_secret_version
}

