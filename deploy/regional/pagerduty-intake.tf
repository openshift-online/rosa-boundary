# Enable in the primary region's Terraform workspace only after the approved PagerDuty
# source, credential issuer, cluster mapping and alarm subscription are ready.
variable "pagerduty_intake" {
  description = "Optional primary-region PagerDuty intake and operator-approved cluster-to-region mapping."
  type = object({
    partner_source       = string
    service_ids          = set(string)
    token_parameter_name = string
    cluster_regions      = map(string)
    alarm_actions        = list(string)
    paused               = optional(bool, false)
  })
  default = null
  validation {
    condition = var.pagerduty_intake == null ? true : (
      can(regex("^aws\\.partner/pagerduty\\.com/[a-zA-Z0-9_./-]+$", var.pagerduty_intake.partner_source)) &&
      length(var.pagerduty_intake.alarm_actions) > 0
    )
    error_message = "Intake requires a PagerDuty partner event source and a DLQ alarm destination."
  }
}

resource "aws_cloudwatch_event_bus" "pagerduty" {
  count             = var.pagerduty_intake == null ? 0 : 1
  name              = var.pagerduty_intake.partner_source
  event_source_name = var.pagerduty_intake.partner_source

  lifecycle {
    precondition {
      condition     = var.aws_region == "us-east-1"
      error_message = "The PagerDuty partner intake belongs in the primary Boundary region (us-east-1)."
    }
  }
}

module "pagerduty_intake" {
  count  = var.pagerduty_intake == null ? 0 : 1
  source = "../modules/pagerduty-intake"

  name                 = "${var.project}-${var.stage}-pagerduty-intake"
  account_id           = var.aws_account_id
  event_bus_name       = aws_cloudwatch_event_bus.pagerduty[0].name
  event_bus_arn        = aws_cloudwatch_event_bus.pagerduty[0].arn
  event_source         = var.pagerduty_intake.partner_source
  service_ids          = var.pagerduty_intake.service_ids
  api_base_url         = "https://api.pagerduty.com"
  token_parameter_name = var.pagerduty_intake.token_parameter_name
  log_retention_days   = var.log_retention_days
  alarm_actions        = var.pagerduty_intake.alarm_actions
  paused               = var.pagerduty_intake.paused
  routes = {
    for cluster, region in var.pagerduty_intake.cluster_regions :
    cluster => "arn:${data.aws_partition.current.partition}:lambda:${region}:${var.aws_account_id}:function:${var.project}-${var.stage}-pagerduty-create-investigation"
  }
}
