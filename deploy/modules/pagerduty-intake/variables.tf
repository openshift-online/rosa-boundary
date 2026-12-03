variable "name" {
  type = string
}

variable "account_id" {
  type = string
}

variable "event_bus_name" {
  type = string
}

variable "event_bus_arn" {
  type = string
}

variable "event_source" {
  type = string
}

variable "service_ids" {
  type = set(string)
  validation {
    condition     = length(var.service_ids) > 0 && alltrue([for id in var.service_ids : can(regex("^[A-Z0-9]+$", id))])
    error_message = "Configure at least one exact PagerDuty service ID."
  }
}

variable "api_base_url" {
  type = string
  validation {
    condition     = can(regex("^https://[a-zA-Z0-9.-]+$", var.api_base_url))
    error_message = "Use an HTTPS API origin without a path, query, or userinfo."
  }
}

variable "token_parameter_name" {
  type        = string
  description = "SecureString path (aws/ssm key) populated outside Terraform with a short-lived incidents.read OAuth access_token and Unix expires_at."
  validation {
    condition     = can(regex("^(/[a-zA-Z0-9_.-]+)+$", var.token_parameter_name))
    error_message = "Use an absolute SSM parameter path."
  }
}

variable "routes" {
  type        = map(string)
  description = "Reviewed cluster ID to creator Lambda ARN mapping. Retries use the current map; no default destination."
  validation {
    condition     = length(var.routes) > 0 && alltrue([for id in keys(var.routes) : can(regex("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$", id))])
    error_message = "Configure at least one exact, valid cluster ID."
  }
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "timeout_seconds" {
  type    = number
  default = 90
}

variable "paused" {
  description = "Pause the consumer while retaining queued events. Queue retention still applies."
  type        = bool
  default     = false
}

variable "redrive_operator_role_arn" {
  description = "Existing same-account operator role allowed to use SQS redrive if its IAM permissions permit it. Null keeps EventBridge the only sender."
  type        = string
  default     = null
}
