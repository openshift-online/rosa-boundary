variable "post_investigation_analysis" {
  description = "Null: off. Empty object: immutable regional ECR bootstrap only. A tested ARM64 digest, numeric endpoint version and reviewed HTTPS destination prefix lists provision a manually invokable runtime. Dispatch and consumption require a separate opt-in."
  type = object({
    image_digest          = optional(string, "")
    runtime_version       = optional(string, "1")
    https_prefix_list_ids = optional(set(string), [])
    processing_enabled    = optional(bool, false)
    model_id              = optional(string, "us.anthropic.claude-haiku-4-5-20251001-v1:0")
    pd_secret_arn         = optional(string, "")
    alarm_actions         = optional(set(string), [])
  })
  default = null
  validation {
    condition = var.post_investigation_analysis == null ? true : (
      (var.post_investigation_analysis.image_digest == "" ? !var.post_investigation_analysis.processing_enabled : can(regex("^sha256:[a-f0-9]{64}$", var.post_investigation_analysis.image_digest)) && length(var.post_investigation_analysis.https_prefix_list_ids) > 0) &&
      alltrue([for id in var.post_investigation_analysis.https_prefix_list_ids : can(regex("^pl-[0-9a-f]+$", id))]) &&
      can(regex("^[1-9][0-9]*$", var.post_investigation_analysis.runtime_version)) &&
      contains(keys(local.claude_inference_profile_foundation_models), var.post_investigation_analysis.model_id) &&
      (!startswith(var.post_investigation_analysis.model_id, "us.") || startswith(var.aws_region, "us-")) &&
      (!startswith(var.post_investigation_analysis.model_id, "eu.") || startswith(var.aws_region, "eu-")) &&
      (length(var.bedrock_model_agreements) == 0 || contains(keys(var.bedrock_model_agreements),
      lookup(local.claude_inference_profile_foundation_models, var.post_investigation_analysis.model_id, "")))
    )
    error_message = "Runtime requires a tested ARM64 sha256 digest, approved HTTPS prefix lists, a numbered endpoint version and a mapped inference profile approved for this geography and declared agreements. Bootstrap cannot enable processing."
  }
  validation {
    condition     = var.post_investigation_analysis == null ? true : (var.post_investigation_analysis.pd_secret_arn == "" && !var.post_investigation_analysis.processing_enabled) || can(regex("^arn:aws:secretsmanager:${var.aws_region}:${var.aws_account_id}:secret:[A-Za-z0-9/_+=.@-]+$", var.post_investigation_analysis.pd_secret_arn))
    error_message = "Processing requires a reviewed PagerDuty read credential in one concrete regional Secrets Manager secret."
  }
}
