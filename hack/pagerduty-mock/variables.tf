variable "name" {
  type        = string
  description = "Unique lowercase prefix for this personal-dev mock stack."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,28}[a-z0-9]$", var.name))
    error_message = "Use 2–30 lowercase letters, digits, or hyphens; start with a letter and end with a letter or digit."
  }
}

variable "aws_account_id" {
  type        = string
  description = "Explicit, approved personal-dev AWS account ID."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "Provide the 12-digit personal-dev AWS account ID."
  }
}

variable "aws_region" {
  type        = string
  description = "Explicit personal-dev AWS region for the mock URL, event bus, intake, and SSM parameter."

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.aws_region))
    error_message = "Provide a valid AWS region name."
  }
}

variable "investigation_region" {
  type        = string
  description = "Explicit personal-dev region for the investigation Lambda, EFS, and audit bucket."

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.investigation_region))
    error_message = "Provide a valid AWS region name."
  }
}

variable "filesystem_arn" {
  type        = string
  description = "Existing personal-dev EFS file system ARN in the approved account and region."

  validation {
    condition     = can(regex("^arn:aws(-[a-z-]+)?:elasticfilesystem:${var.investigation_region}:${var.aws_account_id}:file-system/fs-[0-9a-f]+$", var.filesystem_arn))
    error_message = "Provide an EFS file system ARN matching aws_account_id and investigation_region."
  }
}

variable "audit_bucket_arn" {
  type        = string
  description = "Existing personal-dev audit S3 bucket ARN; verify its owner and region before planning."

  validation {
    condition     = can(regex("^arn:aws(-[a-z-]+)?:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.audit_bucket_arn))
    error_message = "Provide an S3 bucket ARN, without an object path."
  }
}

variable "incident_id" {
  type        = string
  description = "Unique synthetic incident ID for this run; workspace identity is derived from it."

  validation {
    condition     = can(regex("^[A-Z0-9]{1,32}$", var.incident_id))
    error_message = "Use a synthetic incident ID with 1–32 uppercase letters or digits."
  }
}

variable "service_id" {
  type        = string
  description = "Synthetic PagerDuty service ID allowed by the intake event rule."

  validation {
    condition     = can(regex("^[A-Z0-9]{1,32}$", var.service_id))
    error_message = "Use a synthetic service ID with 1–32 uppercase letters or digits."
  }
}

variable "cluster_id" {
  type        = string
  description = "Synthetic cluster ID found on page two and routed to this stack's workspace function."

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,62}$", var.cluster_id))
    error_message = "Use a synthetic cluster ID with 1–63 lowercase letters, digits, or hyphens; start with a letter or digit."
  }
}

variable "token_parameter_name" {
  type        = string
  description = "Name of the SecureString parameter pre-created for this stack's synthetic token."

  validation {
    condition     = startswith(var.token_parameter_name, "/${var.name}/") && can(regex("^(/[a-zA-Z0-9_.-]+)+$", var.token_parameter_name))
    error_message = "Use a dedicated SSM parameter path under /${var.name}/."
  }
}

variable "token_sha256" {
  type        = string
  description = "Lowercase SHA-256 hex digest of the high-entropy synthetic token."

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.token_sha256))
    error_message = "Provide only the 64-character lowercase SHA-256 hex digest."
  }
}

variable "token_expires_at" {
  type        = number
  description = "Unix epoch seconds matching the synthetic token's integer expires_at in SSM."

  validation {
    condition     = var.token_expires_at > 0 && floor(var.token_expires_at) == var.token_expires_at
    error_message = "Provide the expiry as a positive integer in Unix epoch seconds."
  }
}
