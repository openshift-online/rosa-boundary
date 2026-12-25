module "pagerduty_investigation_creator" {
  source = "../modules/pagerduty-create-investigation"

  name                                = "${var.project}-${var.stage}-pagerduty-create-investigation"
  powertools_layer_revision           = var.powertools_layer_revision
  allow_additional_powertools_regions = var.stage == "dev"
  filesystem_arn                      = aws_efs_file_system.sre_home.arn
  audit_bucket_arn                    = aws_s3_bucket.audit.arn
  account_id                          = data.aws_caller_identity.current.account_id
  log_retention_days                  = var.log_retention_days
  investigation_expiry_hours          = var.investigation_grace_period_hours
  tags                                = local.common_tags
}

output "pagerduty_investigation_function_arn" {
  description = "Private regional PagerDuty investigation Lambda ARN."
  value       = module.pagerduty_investigation_creator.function_arn
}
