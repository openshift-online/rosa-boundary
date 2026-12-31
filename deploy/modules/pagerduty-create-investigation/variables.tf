variable "powertools_layer_revision" {
  description = "Qualified Python 3.14 x86_64 revision; the standalone mock uses Powertools 3.41.0."
  type        = number
  default     = 44
}

variable "name" {
  description = "Name of the private regional PagerDuty investigation Lambda."
  type        = string
}

variable "filesystem_arn" {
  description = "ARN of the regional EFS filesystem for investigations."
  type        = string
}

variable "audit_bucket_arn" {
  description = "ARN of the regional Boundary bucket containing durable close records."
  type        = string
}

variable "seed_context_function_arn" {
  description = "Unqualified regional context seeder Lambda ARN. Omit for the standalone PagerDuty mock."
  type        = string
  default     = null
}

variable "account_id" {
  description = "ID of the Boundary AWS account that owns the filesystem and bucket."
  type        = string
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days."
  type        = number
  default     = 30
}

variable "investigation_expiry_hours" {
  description = "Investigation expiry in hours; match the Boundary investigation grace period."
  type        = number
  default     = 168
}

variable "tags" {
  description = "Tags to apply to the regional investigation creator resources."
  type        = map(string)
  default     = {}
}
