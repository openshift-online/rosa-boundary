variable "post_investigation_analysis_regions" {
  description = "Regions allowed to provision dedicated analysis identities. Apply before enabling each regional runtime."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for r in var.post_investigation_analysis_regions : can(regex("^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$", r))])
    error_message = "Specify concrete AWS regions, never wildcards."
  }
}

locals {
  analysis_roles = { for pair in setproduct(var.post_investigation_analysis_regions, ["runtime", "discovery", "worker", "scheduler"]) : "${pair[0]}-${pair[1]}" => { region = pair[0], kind = pair[1] } }
}

# Separate roles per region: one region's Lambda cannot use another region's grants.
resource "aws_iam_role" "analysis" {
  for_each = local.analysis_roles
  name     = "${local.role_name_prefix}-pia-${each.key}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [merge({
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = lookup({ runtime = "bedrock-agentcore.amazonaws.com", scheduler = "scheduler.amazonaws.com" }, each.value.kind, "lambda.amazonaws.com") }
      }, contains(["runtime", "scheduler"], each.value.kind) ? { Condition = {
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        ArnLike      = { "aws:SourceArn" = each.value.kind == "runtime" ? "arn:${data.aws_partition.current.partition}:bedrock-agentcore:${each.value.region}:${var.aws_account_id}:runtime/${replace("${var.project}_${var.stage}_analysis", "-", "_")}-*" : "arn:${data.aws_partition.current.partition}:scheduler:${each.value.region}:${var.aws_account_id}:schedule-group/${var.project}-${var.stage}-pia" }
    } } : {})]
  })
  tags = merge(local.common_tags, { Region = each.value.region })
}
