resource "aws_secretsmanager_secret" "app" {
  name                    = "${var.app_name}/ta"
  description             = "Sensitive env vars for ${var.app_name}"
  recovery_window_in_days = 0 # immediate deletion; set to 30 for production
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id

  # Write-only: value is pushed on apply and never read back into state/plan.
  # This removes the plan-time secretsmanager:GetSecretValue requirement from
  # the HCP Terraform plan role (see hcp-terraform/aws-creds/*). Rotation is
  # explicit via var.secret_version — bump it to force a new PutSecretValue.
  secret_string_wo = sensitive(jsonencode({
    ocm_client_secret       = var.ocm_client_secret
    ocm_token               = var.ocm_token
    backplane_client_secret = var.backplane_client_secret
  }))
  secret_string_wo_version = var.secret_version
}

