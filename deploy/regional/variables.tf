variable "account_role_name_prefix" {
  description = "Shared account-owned IAM role prefix. Empty preserves the legacy project-stage prefix; match deploy/account regional_iam_contract.account_role_name_prefix in every region."
  type        = string
  default     = ""
}

variable "legacy_policy_region" {
  description = "Match deploy/account regional_iam_contract.legacy_policy_region in EVERY regional workspace. Only this region retains legacy inline policy names; all others append -<aws_region>. Never independently designate a second legacy owner."
  type        = string
  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.legacy_policy_region))
    error_message = "legacy_policy_region must be an explicit AWS region name."
  }
}

variable "aws_account_id" {
  description = "AWS account ID used as a provider deployment guard via allowed_account_ids. Supplied by the HCP Terraform workspace."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "AWS account ID must be exactly 12 digits."
  }
}

variable "aws_region" {
  description = "AWS region for all regional resources. Supplied by the HCP Terraform workspace."
  type        = string
}

variable "rta_server_url" {
  description = "Trusted Actions HTTPS origin for the investigation CLI, without an API path. Empty leaves RTA_SERVER unset. Configure only where private DNS, TLS and network access to that TA deployment are available."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition = var.rta_server_url == "" || can(regex(
      "^https://([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\\.)*[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(:[0-9]{1,5})?/?$",
      var.rta_server_url
    ))
    error_message = "rta_server_url must be empty or an HTTPS DNS origin (optionally a port and trailing slash), with no credentials, API path, whitespace, query or fragment."
  }

  validation {
    condition = alltrue([
      for port in regexall(":([0-9]+)/?$", var.rta_server_url) :
      tonumber(port[0]) >= 1 && tonumber(port[0]) <= 65535
    ])
    error_message = "rta_server_url port, if present, must be between 1 and 65535."
  }
}

variable "bedrock_model_agreements" {
  description = "Foundation model agreements managed in this account and Region, keyed by foundation model ID with the approved offer ID as value."
  type        = map(string)
  default     = {}
}

variable "claude_default_model" {
  description = "Bedrock inference profile Claude Code selects by default (ANTHROPIC_MODEL). Must be an approved/subscribed profile in bedrock_model_agreements; the task role has no aws-marketplace:Subscribe permission, so an unapproved model returns 403."
  type        = string
  default     = "us.anthropic.claude-sonnet-5-5"

  validation {
    condition     = length(trimspace(var.claude_default_model)) > 0
    error_message = "claude_default_model must not be blank."
  }

  validation {
    condition = (
      (!startswith(var.claude_default_model, "us.") || startswith(var.aws_region, "us-")) &&
      (!startswith(var.claude_default_model, "eu.") || startswith(var.aws_region, "eu-"))
    )
    error_message = "Select a Claude inference profile for the deployment geography. US/EU profiles cannot be reused across geographies; global routing requires explicit selection and residency approval."
  }

  # Consistency guard: claude_default_model must be a known Bedrock inference
  # profile ID (a key in the explicit mapping) that resolves to a foundation model
  # with an approved agreement. claude_default_model is an inference profile ID
  # (e.g. us.anthropic.claude-sonnet-5); bedrock_model_agreements is keyed by the
  # foundation model ID (e.g. anthropic.claude-sonnet-5). Bare foundation model IDs
  # are rejected: the value must be an inference profile present in
  # local.claude_inference_profile_foundation_models (no prefix stripping). The
  # resolved foundation model must then be a key in bedrock_model_agreements;
  # membership is skipped when no agreements are declared (dev/LocalStack use {}).
  validation {
    condition = contains(keys(local.claude_inference_profile_foundation_models), var.claude_default_model) && (
      length(var.bedrock_model_agreements) == 0 ||
      contains(
        keys(var.bedrock_model_agreements),
        lookup(local.claude_inference_profile_foundation_models, var.claude_default_model, "")
      )
    )
    error_message = "claude_default_model (${var.claude_default_model}) must be a known Bedrock inference profile in local.claude_inference_profile_foundation_models that resolves to a foundation model present in bedrock_model_agreements. Add the inference profile to the mapping and/or its foundation model to bedrock_model_agreements. The task role cannot self-subscribe."
  }
}

variable "codex_default_model" {
  description = "Separately approved Responses-compatible Bedrock Runtime model for Codex. Empty skips Codex initialization to avoid implicit global routing. Set an explicitly approved profile; never use an Anthropic model ID here."
  type        = string
  default     = ""

  validation {
    condition     = !startswith(var.codex_default_model, "us.") || startswith(var.aws_region, "us-")
    error_message = "A US Codex inference profile cannot be used from a non-US deployment. Select a supported profile explicitly; global routing requires residency approval."
  }
}

variable "project" {
  description = "Project name (used in resource naming)"
  type        = string
  default     = "rosa-boundary"
}

variable "stage" {
  description = "Environment stage (e.g., dev, stage, prod)"
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "stage", "prod"], var.stage)
    error_message = "Stage must be one of: dev, stage, prod."
  }
}

variable "retention_days" {
  description = "Retention period in days (must be valid for both S3 Object Lock and CloudWatch Logs)"
  type        = number
  default     = 90

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1827, 3653], var.retention_days)
    error_message = "Retention days must be a valid CloudWatch Logs retention period"
  }
}

# ROSAENG-77141
variable "disable_audit_default_retention" {
  description = "Disposable personal dev deployments only: omit the audit bucket's Object Lock default retention rule. Object Lock stays enabled on the bucket, and versioning, audit writes and CloudWatch Logs retention (retention_days) are unchanged. This affects only the default retention applied to future writes; object versions already written keep the retention they were given and are not modified."
  type        = bool
  default     = false

  # Rejected here so a staging or production plan fails before anything is
  # rendered and reports the real reason. The Object Lock configuration in
  # s3.tf carries a matching precondition as a backstop: the audit bucket's
  # WORM guarantee is not optional outside a throwaway account.
  validation {
    condition     = !var.disable_audit_default_retention || var.stage == "dev"
    error_message = "disable_audit_default_retention is only supported when stage is \"dev\": staging and production must keep the audit bucket's Object Lock default retention rule."
  }
}

variable "container_image" {
  description = "Container image URI for rosa-boundary"
  type        = string
}

variable "powertools_layer_revision" {
  description = "Approved AWS Powertools Python 3.14 x86_64 layer revision for the regional Python 3.14 service ZIPs in this region. Null means no approval."
  type        = number
  default     = null

  validation {
    condition     = var.powertools_layer_revision == null ? true : (var.powertools_layer_revision > 0 && floor(var.powertools_layer_revision) == var.powertools_layer_revision)
    error_message = "Powertools layer revision must be a positive integer or null."
  }
}

variable "lambda_ecr_destination_source_region" {
  description = "Source AWS Region for the Lambda ECR repository. Set to create this Region's replica; leave empty in the source Region, where the account root owns the repository."
  type        = string
  default     = ""

  validation {
    condition     = var.lambda_ecr_destination_source_region == "" || can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.lambda_ecr_destination_source_region))
    error_message = "Specify an explicit source Region or leave empty to disable the destination repository."
  }
}

variable "container_cpu" {
  description = "CPU units for the Fargate task (256, 512, 1024, 2048, 4096)"
  type        = number
  default     = 1024

  validation {
    condition     = contains([256, 512, 1024, 2048, 4096], var.container_cpu)
    error_message = "CPU must be one of: 256, 512, 1024, 2048, 4096"
  }
}

variable "container_memory" {
  description = "Memory (MB) for the Fargate task"
  type        = number
  default     = 2048

  validation {
    condition     = var.container_memory >= 512 && var.container_memory <= 30720
    error_message = "Memory must be between 512 MB and 30720 MB (30 GB)"
  }
}

variable "kube_proxy_port" {
  description = "Port the kube-proxy sidecar listens on (localhost only)"
  type        = number
  default     = 8001
}

variable "enable_kube_proxy" {
  description = "Include the kube-proxy sidecar in the base task definition. Set to false for testing or environments without a cluster kubeconfig."
  type        = bool
  default     = false
}

variable "vpc_id" {
  description = "VPC ID where Fargate tasks will run"
  type        = string
}

variable "subnet_ids" {
  description = "List of subnet IDs for Fargate tasks and EFS mount targets (must be in same VPC)"
  type        = list(string)

  validation {
    condition     = length(var.subnet_ids) >= 2
    error_message = "At least 2 subnets are required for high availability"
  }
}

variable "log_retention_days" {
  description = "CloudWatch log retention period in days"
  type        = number
  default     = 7

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1827, 3653], var.log_retention_days)
    error_message = "Log retention must be a valid CloudWatch Logs retention period"
  }
}

variable "default_tags" {
  description = "Organization-standard FinOps tags applied to all AWS resources via the provider default_tags block. Supplied by the HCP Terraform workspace."
  type        = map(string)
  default     = {}
}

variable "ignored_tag_keys" {
  description = "Tag keys managed outside this deployment and excluded from Terraform reconciliation"
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Additional tags to apply to all resources"
  type        = map(string)
  default     = {}
}

variable "keycloak_issuer_url" {
  description = "Keycloak OIDC issuer URL (e.g., https://auth.redhat.com/auth/realms/EmployeeIDP)"
  type        = string
}

variable "oidc_client_id" {
  description = "Keycloak client ID for AWS integration"
  type        = string
  default     = "rosa-boundary-sre"
}

variable "abac_tag_key" {
  description = "ECS task tag key used for ABAC isolation (must match the principal_tags key in the OIDC JWT). Should be 'uuid' to match Red Hat EmployeeIDP production configuration."
  type        = string
  default     = "uuid"
}

variable "stage_keycloak_issuer_url" {
  description = "Optional stage OIDC provider issuer URL (e.g. Red Hat EmployeeIDP stage). Leave empty to skip."
  type        = string
  default     = ""
}

variable "stage_oidc_client_id" {
  description = "Client ID for the stage OIDC provider (audience claim)."
  type        = string
  default     = ""
}

variable "prod_keycloak_issuer_url" {
  description = "Optional production OIDC provider issuer URL (e.g. https://auth.redhat.com/auth/realms/EmployeeIDP). Leave empty to skip."
  type        = string
  default     = ""
}

variable "prod_oidc_client_id" {
  description = "Client ID for the production OIDC provider (audience claim)."
  type        = string
  default     = ""
}

variable "required_groups" {
  description = "List of groups allowed to create and join investigation tasks. User must be a member of at least one."
  type        = list(string)

  validation {
    condition     = length(var.required_groups) > 0
    error_message = "At least one required group must be specified."
  }

  validation {
    condition     = alltrue([for g in var.required_groups : length(trimspace(g)) > 0])
    error_message = "All required_groups entries must be non-empty after trimming whitespace."
  }
}

variable "task_timeout_default" {
  description = "Default shell-less session timeout in seconds (0 disables this timer, not the independent 8-hour age limit)"
  type        = number
  default     = 28800 # 8 hours

  validation {
    condition     = var.task_timeout_default >= 0 && var.task_timeout_default <= 28800 && floor(var.task_timeout_default) == var.task_timeout_default
    error_message = "Task timeout must be whole seconds between 0 and 28800 (8 hours)"
  }
}

variable "task_timeout_minimum" {
  description = "Minimum task timeout callers may request (seconds). Values below this are rejected by the Lambda. Set to 0 to disable the minimum check."
  type        = number
  default     = 30

  validation {
    condition     = var.task_timeout_minimum >= 0 && var.task_timeout_minimum <= 28800 && floor(var.task_timeout_minimum) == var.task_timeout_minimum
    error_message = "task_timeout_minimum must be whole seconds between 0 and 28800"
  }
}

# ROSAENG-68823
variable "enable_metrics_read_grant" {
  description = "Attach the CloudWatch read grant to the account-owned metrics-read role. Enable only in the legacy_policy_region workspace, and only after the account workspace has applied enable_metrics_read_role: this root looks that role up by name and fails with NoSuchEntity if it does not exist yet."
  type        = bool
  default     = false

  # Rejected here rather than only at the resource, so a non-owning region
  # fails before the role lookup runs and reports the real reason instead of
  # NoSuchEntity. The resource precondition remains as a backstop.
  validation {
    condition     = !var.enable_metrics_read_grant || var.aws_region == var.legacy_policy_region
    error_message = "enable_metrics_read_grant may only be set in the legacy_policy_region workspace: the grant is account-global, so a second region would manage a duplicate policy on the same role."
  }
}

variable "audit_replication_bucket_arn" {
  description = "ARN of the destination S3 bucket in the audit account for cross-account replication. If empty, replication is disabled."
  type        = string
  default     = ""
}

variable "audit_replication_account_id" {
  description = "AWS account ID of the audit account that owns the replication destination bucket. Required when audit_replication_bucket_arn is set."
  type        = string
  default     = ""

  # Note: cross-variable validation (checking audit_replication_bucket_arn) is not
  # supported in Terraform variable blocks; enforced at the resource level instead.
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

variable "reaper_schedule_minutes" {
  description = "How often the task reaper Lambda runs (in minutes)"
  type        = number
  default     = 15

  validation {
    condition     = var.reaper_schedule_minutes >= 1 && var.reaper_schedule_minutes <= 1440
    error_message = "Reaper schedule must be between 1 and 1440 minutes (24 hours)"
  }
}

variable "investigation_reaper_schedule_hours" {
  description = "How often the investigation reaper Lambda runs (in hours)"
  type        = number
  default     = 8

  validation {
    condition     = var.investigation_reaper_schedule_hours >= 2 && var.investigation_reaper_schedule_hours <= 168
    error_message = "Investigation reaper schedule must be between 2 and 168 hours (EventBridge requires plural form for rate expressions)"
  }
}

variable "investigation_grace_period_hours" {
  description = "Maximum investigation lifetime in hours from creation. Expiry closes admission without terminating attached shells; workspace finalization waits for drain and verified backup. Independent of the eight-hour idle window."
  type        = number
  default     = 168 # 7 days

  validation {
    condition     = var.investigation_grace_period_hours >= 1 && var.investigation_grace_period_hours <= 720
    error_message = "Investigation grace period must be between 1 and 720 hours (30 days)"
  }
}

variable "investigation_close_quiet_seconds" {
  description = "Seconds between the two task observations a close must see quiet before the workspace is measured and copied. Longer narrows the window in which a task that already passed its launch check appears after the first scan; it does not eliminate that window, and no receipt claims otherwise. Review this value before rollout."
  type        = number
  default     = 15

  validation {
    condition     = var.investigation_close_quiet_seconds >= 1 && var.investigation_close_quiet_seconds <= 120
    error_message = "Close quiet interval must be between 1 and 120 seconds (it has to fit inside one Lambda invocation)"
  }
}

variable "investigation_close_requests_per_run" {
  description = "Explicit close requests finalized per scheduled invocation. The cap keeps a backlog of requests from starving the stale sweep in the same run; the remainder is picked up on the next schedule."
  type        = number
  default     = 3

  validation {
    condition     = var.investigation_close_requests_per_run >= 1 && var.investigation_close_requests_per_run <= 25
    error_message = "Close requests per run must be between 1 and 25"
  }
}

variable "investigation_stale_reclaim_directories" {
  description = "Whether stale reaping may reclaim an investigation's EFS directory after its backup has been independently verified. Normal close always retains the directory regardless of this setting. Set false to keep every workspace and reclaim them manually."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------------------
# regional content storage, SSE-KMS replication and grants.
# Every Region has a content bucket and task read grant. Publisher grants and
# source-owned replication remain opt-in through their respective inputs.
# ---------------------------------------------------------------------------

variable "content_prefixes" {
  description = "Published content prefixes, keyed by the stable source key shared with the account publisher identities (deploy/account content_publisher_sources). The KEY selects the publisher identity only. The VALUE is both the S3 key prefix and, with its trailing slash removed, the content-relative local path a consumer materialises it at - even when a custom source key differs from that path. Values must be distinct and non-overlapping so one publisher can never list, overwrite or delete another's content."
  type        = map(string)
  default = {
    ops-sop               = "ops-sop/"
    rosa-claude-plugins   = "rosa-claude-plugins/"
    managed-notifications = "managed-notifications/"
  }

  validation {
    condition     = length(var.content_prefixes) > 0
    error_message = "content_prefixes must contain at least one published prefix so the unconditional task read grant has nonempty resources and list conditions."
  }

  validation {
    condition     = alltrue([for key in keys(var.content_prefixes) : can(regex("^[a-z0-9][a-z0-9-]*$", key))])
    error_message = "content_prefixes keys must be lowercase alphanumeric with internal hyphens; a key names an IAM policy and selects a publisher identity."
  }

  # An allowlist grammar, not a denylist. These values are interpolated into IAM
  # Resource ARNs and StringLike conditions, where BOTH '*' and '?' are
  # wildcards, and into IAM policy text, where "${...}" is a policy variable.
  # Rejecting only '*' would still let '?bootstrap/' render
  # "<bucket>/?bootstrap/*", which matches the reserved "_bootstrap/key-init".
  # The same grammar keeps the value safe as a shell path and inside the
  # space-delimited KEY:PREFIX handoff a content consumer parses, so space,
  # ':' and backslash are excluded too.
  validation {
    condition = alltrue([
      for prefix in values(var.content_prefixes) :
      can(regex("^([A-Za-z0-9][A-Za-z0-9._-]*/)+$", prefix)) && !strcontains(prefix, "..")
    ])
    error_message = "Each content_prefixes value must be one or more '/'-terminated path segments of [A-Za-z0-9._-] starting with an alphanumeric, and must not contain '..'. This excludes the IAM wildcards '*' and '?', IAM policy-variable syntax, whitespace, ':' and backslash, any of which could widen the rendered grant or break the KEY:PREFIX handoff."
  }

  validation {
    condition = alltrue([
      for prefix in values(var.content_prefixes) :
      !startswith(prefix, "_bootstrap/") && !startswith("_bootstrap/", prefix)
    ])
    error_message = "'_bootstrap/' is reserved for Terraform-owned key initialisation and must never be published or replicated, nor may a published prefix be an ancestor of it. The grammar above guarantees this is a literal comparison, with no wildcard that could match it."
  }

  validation {
    condition     = length(distinct(values(var.content_prefixes))) == length(values(var.content_prefixes))
    error_message = "content_prefixes values must be unique: two keys sharing a prefix would grant each publisher write access to the other's content."
  }

  validation {
    condition = alltrue([
      for outer in values(var.content_prefixes) :
      length([for inner in values(var.content_prefixes) : inner if inner != outer && startswith(outer, inner)]) == 0
    ])
    error_message = "content_prefixes values must not overlap: no prefix may be a prefix of another, or the shorter one's publisher would also control the longer one's objects."
  }
}

variable "content_publisher_role_arns" {
  description = "Publisher role ARNs keyed by the same source key as content_prefixes, taken from the account root's content_publisher_role_arns output. Supplied only in the publishing source Region; elsewhere leave empty so no publisher grant is attached. Empty disables the publisher grants entirely."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for arn in values(var.content_publisher_role_arns) : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", arn))])
    error_message = "Each content_publisher_role_arns value must be a path-less IAM role ARN (arn:<partition>:iam::<account>:role/<name>), which is what deploy/account emits. A path-qualified ARN is rejected rather than silently normalised: PutRolePolicy takes only the role name, so a wrong path with a real basename would attach the policy to a different role than the ARN names."
  }
}

variable "content_replication_role_arn" {
  description = "ARN of the dedicated content replication identity from the account root's content_replication_role_arn output. Required in primary_region when replication has populated content destinations; this identity is separate from the audit replication role and is never reused for audit data."
  type        = string
  default     = ""

  validation {
    condition     = var.content_replication_role_arn == "" || can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", var.content_replication_role_arn))
    error_message = "content_replication_role_arn must be empty or a path-less IAM role ARN (arn:<partition>:iam::<account>:role/<name>), matching what deploy/account emits. A path-qualified ARN is rejected for the same reason as the publisher ARNs."
  }
}

variable "replication" {
  description = "Generic same-account replication topology, shared with deploy/account. Only primary_region owns content source rules and grants. Populate destination content from that Region's bucket, resolved aws/s3 key and content_prefixes outputs after bootstrap; omit content until ready."
  type = object({
    primary_region = string
    destinations = map(object({
      content = optional(object({
        bucket_arn       = string
        kms_key_arn      = string
        content_prefixes = map(string)
      }))
    }))
  })
  default  = null
  nullable = true

  validation {
    condition = var.replication == null ? true : (
      can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.replication.primary_region)) &&
      alltrue([for region in keys(var.replication.destinations) : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", region))])
    )
    error_message = "replication.primary_region and destination keys must be AWS Region identifiers such as us-west-2."
  }

  validation {
    condition     = var.replication == null ? true : !contains(keys(var.replication.destinations), var.replication.primary_region)
    error_message = "replication.destinations must exclude primary_region; a source cannot replicate to itself."
  }

  validation {
    condition = var.replication == null ? true : alltrue([
      for destination in values(var.replication.destinations) :
      destination.content == null ? true : can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9.-]+$", destination.content.bucket_arn))
    ])
    error_message = "Each replication destination content.bucket_arn must be a bucket ARN (arn:<partition>:s3:::<bucket>) with no key suffix."
  }

  validation {
    condition = var.replication == null ? true : alltrue([
      for region, destination in var.replication.destinations :
      destination.content == null ? true : can(regex("^arn:aws[a-z-]*:kms:${region}:[0-9]{12}:key/.+$", destination.content.kms_key_arn))
    ])
    error_message = "Each replication destination content.kms_key_arn must be a KMS key ARN located in that destination's own Region."
  }
}

variable "content_noncurrent_version_days" {
  description = "How long a superseded version of a published content object is kept before expiry. Deliberately separate from retention_days, which governs audit Object Lock and CloudWatch Logs: audit evidence retention and published-content version history are unrelated, and one must not silently move the other. No lifecycle rule ever expires a current object."
  type        = number
  default     = 30

  validation {
    condition     = var.content_noncurrent_version_days >= 1 && var.content_noncurrent_version_days <= 365
    error_message = "content_noncurrent_version_days must be between 1 and 365 days."
  }
}

variable "content_bucket_force_destroy" {
  description = "Allow Terraform to delete the content bucket while it still holds objects. Default false so a destroy of a populated content bucket fails loudly; published content is reproducible from its source repositories but should never disappear silently."
  type        = bool
  default     = false
}

variable "task_ephemeral_storage_gib" {
  description = "Total task ephemeral storage in GiB, shared by container images and task scratch data; managed S3 Files content mounts are separate."
  type        = number
  default     = 21
  validation {
    condition     = floor(var.task_ephemeral_storage_gib) == var.task_ephemeral_storage_gib && var.task_ephemeral_storage_gib >= 21 && var.task_ephemeral_storage_gib <= 200
    error_message = "task_ephemeral_storage_gib must be an integer from 21 through 200."
  }
}

#
# The pool is disabled by default. Fargate remains the session backend; see
# session_backend below and docs/runbooks/ec2-session-pool.md.

variable "enable_ec2_session_pool" {
  description = "Provision the private ECS-on-EC2 session pool (launch template, autoscaling group, fleet controller, AMI canary). Off by default. Enabling the pool does NOT move sessions onto it: session_backend selects the backend, and EC2 session launches are refused until host admission is implemented."
  type        = bool
  default     = false
}

variable "session_backend" {
  description = "Backend for NEW investigation sessions. 'FARGATE' is the default and the only backend that currently launches sessions. 'EC2' is rejected by create-investigation because fail-closed one-session-per-host admission is not implemented; it is accepted here only so the selector can be reviewed and plumbed ahead of that work."
  type        = string
  default     = "FARGATE"

  validation {
    condition     = contains(["FARGATE", "EC2"], var.session_backend)
    error_message = "session_backend must be FARGATE or EC2."
  }

  validation {
    condition     = var.session_backend == "FARGATE" || var.enable_ec2_session_pool
    error_message = "session_backend = \"EC2\" requires enable_ec2_session_pool = true."
  }
}

variable "ec2_pool_instance_type" {
  description = "Instance type for session pool hosts. Must be x86_64 to match the published session image, which .tekton/rosa-boundary-push.yaml builds for linux/x86_64 only. Changing this requires re-deriving ec2_session_task_cpu and ec2_session_task_memory_mib."
  type        = string
  default     = "m7i.large"

  validation {
    # Graviton families end their size prefix in "g" (m7g, c7g, r8g, t4g).
    # An arm64 host boots fine and then cannot run any session, so reject the
    # obvious cases at plan time rather than at first launch. This is a guard
    # against a typo, not a substitute for the fleet controller's AMI
    # architecture check.
    condition     = !can(regex("^[a-z]+[0-9]+g[a-z]*\\.", var.ec2_pool_instance_type))
    error_message = "ec2_pool_instance_type must be an x86_64 family: the published session image is built for linux/x86_64 only, so a Graviton (arm64) instance cannot run it."
  }
}

variable "ec2_pool_min_size" {
  description = "Minimum number of hosts when the pool is enabled."
  type        = number
  default     = 0

  validation {
    condition     = var.ec2_pool_min_size >= 0
    error_message = "ec2_pool_min_size must not be negative."
  }
}

variable "ec2_pool_max_size" {
  description = "Maximum number of hosts. Bounds both cost and the blast radius of a scale-out loop."
  type        = number
  default     = 4

  validation {
    condition     = var.ec2_pool_max_size >= 1
    error_message = "ec2_pool_max_size must be at least 1."
  }

  validation {
    # desired_capacity is seeded from min_size, so an inverted range fails at
    # apply rather than at plan without this.
    condition     = var.ec2_pool_max_size >= var.ec2_pool_min_size
    error_message = "ec2_pool_max_size must be greater than or equal to ec2_pool_min_size."
  }
}

variable "ec2_pool_ready_floor" {
  description = "Target number of ready, unused hosts the fleet controller keeps available for session starts."
  type        = number
  default     = 1

  validation {
    condition     = var.ec2_pool_ready_floor >= 0
    error_message = "ec2_pool_ready_floor must not be negative."
  }
}

variable "ec2_pool_cpu_target" {
  description = "Average CPU utilisation target for the CPU scale-out policy."
  type        = number
  default     = 60

  validation {
    condition     = var.ec2_pool_cpu_target > 0 && var.ec2_pool_cpu_target < 100
    error_message = "ec2_pool_cpu_target must be between 1 and 99."
  }
}

variable "ec2_pool_memory_target" {
  description = "Average mem_used_percent target for the memory scale-out policy. Requires the CloudWatch agent configured by the bootstrap template."
  type        = number
  default     = 70

  validation {
    condition     = var.ec2_pool_memory_target > 0 && var.ec2_pool_memory_target < 100
    error_message = "ec2_pool_memory_target must be between 1 and 99."
  }
}

variable "ec2_pool_warmup_seconds" {
  description = "Instance warm-up for both target tracking policies. Should exceed boot plus ECS agent registration."
  type        = number
  default     = 300

  validation {
    condition     = var.ec2_pool_warmup_seconds >= 60
    error_message = "ec2_pool_warmup_seconds must be at least 60."
  }
}

variable "ec2_pool_root_volume_gib" {
  description = "Encrypted, delete-on-termination root volume size. Must hold the session image plus task scratch; ephemeral_storage is a Fargate-only setting and does not apply on EC2."
  type        = number
  default     = 100

  validation {
    condition     = var.ec2_pool_root_volume_gib >= 30 && var.ec2_pool_root_volume_gib <= 1000
    error_message = "ec2_pool_root_volume_gib must be between 30 and 1000."
  }
}

variable "ec2_pool_ebs_kms_key_arn" {
  description = "Customer managed KMS key for host root volumes. Empty uses the AWS managed aws/ebs key. The exec-session key in kms.tf is not suitable: its policy grants logs and ecs-tasks, not EC2/EBS."
  type        = string
  default     = ""
}

variable "ec2_session_task_cpu" {
  description = "Task-level CPU units for the EC2 base task definition. Sized to the whole instance so ECS cannot pack a second task onto a host. Re-derive when ec2_pool_instance_type changes."
  type        = number
  default     = 2048

  validation {
    condition     = var.ec2_session_task_cpu >= 1024
    error_message = "ec2_session_task_cpu must be at least 1024 to hold the session container and sidecar."
  }
}

variable "ec2_session_task_memory_mib" {
  description = "Task-level hard memory limit for the EC2 base task definition, in MiB. Set below the instance's ECS-registered memory so the task can be placed, but high enough that a second task cannot fit. Re-derive when ec2_pool_instance_type changes."
  type        = number
  default     = 7168

  validation {
    condition     = var.ec2_session_task_memory_mib >= 2048
    error_message = "ec2_session_task_memory_mib must be at least 2048 to match the Fargate session footprint."
  }
}

variable "ec2_ami_refresh_schedule" {
  description = "EventBridge Scheduler expression for the AL2023 ECS-optimized AMI check."
  type        = string
  default     = "rate(6 hours)"
}

variable "ec2_capacity_reconcile_schedule" {
  description = "EventBridge Scheduler expression for the fast capacity loop (ReadySlots/OverdueHosts emission, scale-out and retirement of drained hosts). Must be at least as frequent as the no-ready-slots alarm period, or that alarm fires on the emission gap rather than on real saturation."
  type        = string
  default     = "rate(1 minute)"
}

variable "ec2_canary_baseline_schedule" {
  description = "EventBridge Scheduler expression for the unattended S3 Files baseline canary. Alarm thresholds assume an hourly baseline."
  type        = string
  default     = "rate(1 hour)"
}

variable "ec2_canary_max_retries" {
  description = "Bounded retries for a candidate canary run before promotion is abandoned and an alarm is raised."
  type        = number
  default     = 3

  validation {
    condition     = var.ec2_canary_max_retries >= 1 && var.ec2_canary_max_retries <= 10
    error_message = "ec2_canary_max_retries must be between 1 and 10."
  }
}

variable "ec2_pool_rollout_batch" {
  description = "Maximum hosts retired concurrently during an AMI rollout. Replacement capacity launches before retirement begins."
  type        = number
  default     = 1

  validation {
    condition     = var.ec2_pool_rollout_batch >= 1
    error_message = "ec2_pool_rollout_batch must be at least 1."
  }
}

variable "ec2_pool_max_host_age_days" {
  description = "Maximum tolerated host age before the fleet controller reports the host as overdue for patching."
  type        = number
  default     = 30

  validation {
    condition     = var.ec2_pool_max_host_age_days >= 1
    error_message = "ec2_pool_max_host_age_days must be at least 1."
  }
}

variable "ec2_pool_start_latency_alarm_ms" {
  description = "Threshold in milliseconds for the SessionStartLatency p90 alarm. The measured window spans the DynamoDB host claim, per-investigation EFS access-point and task-definition creation, and the ECS RunTask call, so the default allows for legitimate provisioning time. Tune this down once a real p90 baseline is observed in a region; a too-loose value defeats early detection and a too-tight one fires on normal provisioning."
  type        = number
  default     = 60000

  validation {
    # Lower bound rejects a value so small it fires on normal provisioning;
    # upper bound rejects a value so large the alarm is effectively disabled.
    condition     = var.ec2_pool_start_latency_alarm_ms >= 1000 && var.ec2_pool_start_latency_alarm_ms <= 600000
    error_message = "ec2_pool_start_latency_alarm_ms must be between 1000 and 600000 (1s to 10m)."
  }
}
