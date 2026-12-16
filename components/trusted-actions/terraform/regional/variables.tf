# ── Remote state ──────────────────────────────────────────────────────────────

# One global workspace exists per AWS account/environment. The default covers
# stage; regional workspaces in other accounts (prod) point this at their own
# global so IAM/Secrets ARNs come from the same account.
variable "global_workspace_name" {
  description = "HCP Terraform workspace whose state provides IAM role ARNs, the instance profile, and the Secrets Manager ARN (see remote_state.tf)."
  type        = string
  default     = "rosa-trusted-actions-global"
}

# ── Networking ────────────────────────────────────────────────────────────────

variable "aws_region" {
  description = "AWS region for this deployment."
  type        = string
  default     = "us-east-1"
}

variable "default_tags" {
  description = "Organization-wide tags applied by the AWS provider to every taggable resource; per-resource tags are merged on top."
  type        = map(string)
  default     = {}
}

variable "ignored_tag_keys" {
  description = "Tag keys the AWS provider ignores when diffing, so AWS-managed and external automation tags do not show as drift."
  type        = list(string)
  default     = []
}

variable "cloudwatch_log_retention_days" {
  description = "Retention period for the application CloudWatch log group."
  type        = number
  default     = 30
}

variable "vpc_id" {
  description = "ID of an existing VPC. When set, vpc.tf resources are skipped and private_subnet_ids must also be provided."
  type        = string
  default     = ""
}

variable "private_subnet_ids" {
  description = "IDs of two existing private subnets in different AZs. Used by the internal ALB, the Fargate tasks, and the Aurora subnet group."
  type        = list(string)
  default     = []
  validation {
    condition     = length(var.private_subnet_ids) == 0 || length(var.private_subnet_ids) >= 2
    error_message = "private_subnet_ids must contain at least two subnet IDs in different AZs."
  }
}

# ── Identity ──────────────────────────────────────────────────────────────────

variable "app_name" {
  description = "Application name, used as a prefix for all resource names."
  type        = string
  default     = "rosa-trusted-actions"
}

variable "environment" {
  description = "Deployment environment tag (e.g. stage, prod)."
  type        = string
  default     = "prod"
}

# ── Storage ───────────────────────────────────────────────────────────────────

variable "s3_bucket_name_suffix" {
  description = "Suffix segment of the regional application/audit bucket name (ACCOUNT-ENVIRONMENT-SUFFIX-REGION). The config bucket uses ACCOUNT-ENVIRONMENT-config-SUFFIX-REGION. Must match the global workspace so its IAM patterns cover both."
  type        = string
  default     = "rosa-trusted-actions"
}

variable "enable_worm" {
  description = "Enable WORM object-lock retention (COMPLIANCE mode) on the application/audit bucket. The config bucket is always created with object_lock_enabled = false. Set true for production."
  type        = bool
  default     = false
}

variable "retention_days" {
  description = "WORM object lock retention period in days (COMPLIANCE mode)."
  type        = number
  default     = 1
  validation {
    condition     = var.retention_days > 0 && floor(var.retention_days) == var.retention_days
    error_message = "retention_days must be a positive integer."
  }
}

# ── Compute ───────────────────────────────────────────────────────────────────

variable "container_image" {
  description = "Full image URI including digest, e.g. quay.io/redhat-user-workloads/...@sha256:..."
  type        = string
}

variable "task_cpu" {
  description = "Fargate task-level CPU units."
  type        = number
  default     = 1024
}

variable "task_memory" {
  description = "Fargate task-level memory, in MiB."
  type        = number
  default     = 2048
}

# ── DNS & TLS ─────────────────────────────────────────────────────────────────

variable "internal_fqdn" {
  description = "Private FQDN for the API (e.g. rosa-trusted-actions.internal.company.com). Creates the Route 53 Private Hosted Zone, alias A record, and the regional ACM certificate (when the global workspace resolved a public zone). Leave empty to skip DNS and HTTPS."
  type        = string
  default     = ""
}

variable "alb_certificate_arn" {
  description = "ACM certificate ARN for the HTTPS listener. Set when the global workspace has no public zone (local ACM issuance impossible) or when managing the certificate outside Terraform."
  type        = string
  default     = ""
}

# ── Application config ────────────────────────────────────────────────────────

variable "app_config" {
  description = "Complete application configuration file (YAML), uploaded to S3 as config.yaml. Covers everything the config-file schema supports: workers, action namespace/Secret read-write policies, AWS regions/operations, aws/backplane proxy settings, and roles. Settings here must NOT also be set as environment variables in the task definition — env overrides the file silently. Credentials never belong here: they stay in Secrets Manager."
  type        = string

  # Structure check only — the full schema is validated by the Go loader at
  # container startup (and in CI before apply). yamldecode fails the
  # validation when the YAML is malformed. roles may come from the file or
  # from the deprecated var.roles (merged in ecs.tf) — either satisfies the
  # requirement, because roles is required in the deployed config when auth
  # is enabled.
  validation {
    condition = alltrue([
      try(length(yamldecode(var.app_config)) > 0, false),
      can(yamldecode(var.app_config).roles) || var.roles != null,
    ])
    error_message = "app_config must be valid YAML with a non-empty top-level map, and roles must come from the file or the deprecated roles variable."
  }

  # Default reproduces the values previously spread across the roles,
  # worker_* and allowed_* variables, so an unconfigured deployment behaves
  # as before. allowed_cluster_regions is deliberately absent: unset, actions
  # reach clusters in every region, which is how this deployment behaved
  # before the setting existed. allowed_namespaces is deliberately explicit
  # for the opposite reason: an empty list puts the authorizer in permissive
  # mode, so the deployed config must state what it wants rather than inherit
  # a silent "allow all".
  default = <<-YAML
    actions:
      allowed_namespaces: []
      allowed_secrets: []
    roles:
      - id: SREP
        amsResource: BackplaneOsdSrepResource
      - id: ConfigurationAnomalyDetection
        amsResource: BackplaneOsdCadResource
      - id: ROSAAiAgent
        amsResource: BackplaneOsdAiAgentResource
    workers:
      concurrency: 4
      poll_interval: 5s
      execution_timeout: 2m
  YAML
}

# ── Deprecated per-setting variables ──────────────────────────────────────────
#
# app_config replaces these variables. They remain available so existing
# Terraform workspaces can migrate without breaking deployments: when set,
# values are applied as task environment overrides. The legacy allowed_secrets
# input is retained for compatibility and grants both Secret read and write
# access until its values are migrated to the split settings.
#
# New deployments should set app_config only. Remove deprecated workspace
# variables after their values have been migrated.

variable "worker_concurrency" {
  description = "DEPRECATED: use app_config (workers.concurrency). Still applied as ROSA_TA_WORKER_CONCURRENCY when set, overriding the file."
  type        = number
  default     = null
}

variable "worker_poll_interval" {
  description = "DEPRECATED: use app_config (workers.poll_interval). Still applied as ROSA_TA_WORKER_POLL_INTERVAL when set, overriding the file."
  type        = string
  default     = null
}

variable "worker_execution_timeout" {
  description = "DEPRECATED: use app_config (workers.execution_timeout). Still applied as ROSA_TA_WORKER_EXECUTION_TIMEOUT when set, overriding the file."
  type        = string
  default     = null
}

variable "roles" {
  description = "DEPRECATED: use app_config (roles). Ignored unless app_config's roles block is absent — the file value wins when both are present."
  type = list(object({
    id           = string
    ams_resource = string
  }))
  default = null
}

variable "allowed_namespaces" {
  description = "DEPRECATED: use app_config (actions.allowed_namespaces). Still applied as ROSA_TA_ALLOWED_NAMESPACES when set, overriding the file."
  type        = string
  default     = null
}

variable "allowed_secrets" {
  description = "DEPRECATED: use app_config (actions.read_secrets and actions.write_secrets). Still applied as ROSA_TA_ALLOWED_SECRETS, granting both Secret access classes."
  type        = string
  default     = null
}

variable "read_secrets" {
  description = "DEPRECATED: use app_config (actions.read_secrets). Still applied as ROSA_TA_READ_SECRETS when set, overriding the file."
  type        = string
  default     = null
}

variable "write_secrets" {
  description = "DEPRECATED: use app_config (actions.write_secrets). Still applied as ROSA_TA_WRITE_SECRETS when set, overriding the file."
  type        = string
  default     = null
}

variable "backplane_url" {
  description = "DEPRECATED: use app_config (backplane.base_url). Still applied as ROSA_TA_BACKPLANE_URL when set, overriding the file."
  type        = string
  default     = null
}

variable "backplane_client_id" {
  description = "DEPRECATED: use app_config (backplane.client_id). Still applied as ROSA_TA_BACKPLANE_CLIENT_ID when set, overriding the file."
  type        = string
  default     = null
}



variable "ocm_base_url" {
  description = "DEPRECATED: use app_config (ocm.base_url). Applied as ROSA_TA_OCM_BASE_URL when set, overriding the file. Unset (null) falls back to the file and then the server's built-in default."
  type        = string
  default     = null
}

variable "jwk_cert_url" {
  description = "JWKS URL for JWT validation (ROSA_TA_JWK_CERT_URL). Must be a stable, unauthenticated endpoint (e.g. the IdP's openid-connect/certs URL) — never a presigned S3 URL: those embed a session token and expire within days, after which every task silently fails to load keys and all authenticated requests return 401."
  type        = string
  default     = "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/certs"
}

variable "allowed_accounts" {
  description = "Comma-separated AWS account IDs allowed to call the API (ROSA_TA_ALLOWED_ACCOUNTS)"
  type        = string
  default     = ""
}

# ── Database selection ──────────────────────────────────────────────────────
# SQLite (default, enable_aurora = false) keeps EC2/EBS. Aurora when true.
variable "enable_aurora" {
  description = "Use Aurora PostgreSQL + IAM DB auth (true) vs SQLite on EC2/EBS (false). Default false keeps prod on SQLite; set true only in stage."
  type        = bool
  default     = false
}

# ── Database (Aurora PostgreSQL, IAM database authentication) ─────────────────
#
# The master password is NOT a variable: RDS owns it (manage_master_user_password)
# and rotates the secret every 7 days by default. The application authenticates
# with IAM tokens as trusted_actions_app — see rds.tf and docs/deployment.md.


variable "instance_type" {
  description = "EC2 instance type for the ECS host (SQLite mode, enable_aurora = false)."
  type        = string
  default     = "t3.micro"
}
variable "db_username" {
  description = "Aurora master username. Reserved for bootstrap and break-glass; the application connects as trusted_actions_app."
  type        = string
  default     = "trusted_actions"
}

variable "db_name" {
  description = "Aurora database name."
  type        = string
  default     = "trusted_actions"
}

# ── Lambda ECR replication (regional destination) ─────────────────────────────

variable "lambda_ecr_destination_source_region" {
  description = "Source region for the ordinary Lambda ECR image repository. When non-empty, creates a matching destination repository in this region; leave empty in the source region (where the global root owns the repository). Does not switch the Lambda image URI."
  type        = string
  default     = ""

  validation {
    condition     = var.lambda_ecr_destination_source_region == "" || can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.lambda_ecr_destination_source_region))
    error_message = "Specify an explicit source region or leave empty to disable the destination repository."
  }
}

variable "db_instance_class" {
  description = "Instance class for each Aurora cluster instance."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_instance_count" {
  description = "Number of Aurora cluster instances (writer + readers)."
  type        = number
  default     = 2
}

variable "db_engine_version" {
  description = "Aurora PostgreSQL engine version, pinned explicitly (never a floating major-only prefix). Must be a version still creatable in the region — AWS removes deprecated minors from CreateDBCluster (16.4 was removed; verified creatable 2026-11-27: 16.15)."
  type        = string
  default     = "16.15"
}

variable "db_backup_retention_period" {
  description = "Number of days to retain automated Aurora backups."
  type        = number
  default     = 7
}

variable "db_preferred_backup_window" {
  description = "Preferred daily window for automated Aurora backups (UTC)."
  type        = string
  default     = "03:00-04:00"
}

variable "db_deletion_protection" {
  description = "Whether to enable deletion protection on the Aurora cluster. Set true in prod."
  type        = bool
  default     = false
}

variable "db_skip_final_snapshot" {
  description = "Whether to skip the final snapshot when the Aurora cluster is destroyed. Set false in prod."
  type        = bool
  default     = true
}

variable "db_performance_insights_enabled" {
  description = "Whether to enable Performance Insights on Aurora cluster instances."
  type        = bool
  default     = true
}

variable "db_kms_key_id" {
  description = "KMS key ID/ARN for Aurora storage encryption. Empty string uses the default AWS-managed key."
  type        = string
  default     = ""
}

variable "db_bootstrap_enabled" {
  description = "Gate the database bootstrap on apply: invokes the db-bootstrap-orchestrator Lambda, which fetches the RDS-managed master secret itself, applies the idempotent bootstrap SQL against Aurora, and fails the apply unless it succeeds. Default false; re-enabling is safe — the bootstrap SQL is idempotent. While true, the ECS service's desired count is held at db_bootstrap_desired_count."
  type        = bool
  default     = false
}

variable "db_bootstrap_lambda_image" {
  description = "Digest-pinned ECR image URI for the db-bootstrap-orchestrator Lambda. The approved Konflux release copies the quay image to this account's ECR; Lambda can pull only from ECR in this account and region. Required in every apply, even when db_bootstrap_enabled = false, because Terraform always manages the function. Use an immutable @sha256 digest, not a tag."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_aurora || can(regex("^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com/.+@sha256:[0-9a-f]{64}$", var.db_bootstrap_lambda_image))
    error_message = "db_bootstrap_lambda_image is required whenever enable_aurora = true (the function is managed even with db_bootstrap_enabled = false) and must be an ECR digest reference (<account>.dkr.ecr.<region>.amazonaws.com/<repo>@sha256:…) — Lambda cannot pull from quay or other registries."
  }
}

variable "service_desired_count" {
  description = "Steady-state desired task count for the ECS service (used whenever db_bootstrap_enabled = false, i.e. after the bootstrap gate is lifted)."
  type        = number
  default     = 2
}

variable "db_bootstrap_desired_count" {
  description = "Desired task count used while db_bootstrap_enabled = true — the gate that can hold a fresh deployment at zero tasks until the bootstrap has succeeded. Defaults to the steady-state count so enabling the bootstrap never stops an already-running service; set 0 on a greenfield deployment that must stay down until the bootstrap is verified, then disable the gate (or raise the count) in a follow-up apply."
  type        = number
  default     = 2
}

variable "hcp_apply_role_arn" {
  description = "ARN of the HCP Terraform dynamic-credential role for this workspace's applies. When set, it is granted exactly lambda:InvokeFunction on the db-bootstrap-orchestrator function (resource-based permission) so aws_lambda_invocation can run from HCP. Empty for local Terraform CLI usage, where the caller's own credentials already need the invoke."
  type        = string
  default     = ""
}

# tflint-ignore: terraform_unused_declarations
variable "_deletion_approvals" {
  description = "Time-limited deletion approvals for the rosa-deletion-protection OPA policy. Each entry must specify the full Terraform resource address and an RFC 3339 expiration timestamp. The reason field is not evaluated by the policy but serves as inline documentation."
  type = list(object({
    address    = string
    expires_at = string
    reason     = optional(string)
  }))
  default = []
}
