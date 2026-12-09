variable "notification_url" {
  type      = string
  default   = null
  sensitive = true
}

# ── Trusted Actions per-environment service-account identifiers ──────────────
# Stage and prod each have their own OCM service account and Backplane client.
# They are not interchangeable: stage authenticates against api.stage.* and
# prod against api.*, so a shared identity would either be rejected or grant
# stage access to prod. Nothing below has a default — a plan/apply without the
# IDs fails instead of silently reusing the other environment's account.
#
# Only the non-secret client *IDs* pass through this root, because each
# regional workspace's committed app_config embeds them.
#
# Client *secrets* are deliberately not inputs here. The global workspaces
# read them from manually managed, sensitive HCP Terraform workspace variables
# and write them to the account's Secrets Manager secret
# (components/trusted-actions/terraform/global/secrets.tf); regional ECS task
# definitions consume that secret by ARN and declare no secret variables. This
# keeps the secrets out of this root's Terraform state as well as out of the
# repository.
#
# Supply the IDs at plan/apply time from outside the repository:
#
#   TF_VAR_ocm_client_id_stage=... TF_VAR_backplane_client_id_stage=... \
#   TF_VAR_ocm_client_id_prod=...  TF_VAR_backplane_client_id_prod=...  \
#   terraform apply
#
# or with a var-file kept outside the repo
# (`-var-file=$HOME/.config/rosa-ta/hcp-terraform.tfvars`). Never add them to
# terraform.auto.tfvars, which is committed and auto-loaded.

variable "ocm_client_id_stage" {
  description = "Stage OCM service-account client ID, written to the stage regional workspaces' app_config (ocm.client_id)."
  type        = string
  sensitive   = true
}

variable "backplane_client_id_stage" {
  description = "Stage Backplane client ID, written to the stage regional workspaces' app_config (backplane.client_id)."
  type        = string
  sensitive   = true
}

variable "ocm_client_id_prod" {
  description = "Prod OCM service-account client ID, written to the prod regional workspace's app_config (ocm.client_id)."
  type        = string
  sensitive   = true
}

variable "backplane_client_id_prod" {
  description = "Prod Backplane client ID, written to the prod regional workspace's app_config (backplane.client_id)."
  type        = string
  sensitive   = true
}

variable "aws_region" {
  description = "Deployment AWS region — set as the regional workspace's aws_region workspace variable."
  type        = string
  default     = "us-east-1"
}

# tflint-ignore: terraform_unused_declarations
variable "_deletion_approvals" {
  type = list(object({
    address    = string
    expires_at = string
  }))
  default = []
}
