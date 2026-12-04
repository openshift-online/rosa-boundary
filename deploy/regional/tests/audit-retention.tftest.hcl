# Audit bucket Object Lock default retention and its disposable-dev opt-out.
#
# Mocked plans render configuration without touching AWS or live state. These
# assertions prove what Terraform renders: whether the bucket default retention
# rule is present, the duration it carries, and which inputs are rejected. They
# prove nothing about AWS enforcement. That AWS clears an existing bucket
# default retention, and that object versions already written keep their
# retain-until dates, are S3 behaviours; confirm them only in an approved
# personal dev environment, never in staging or production.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1", name = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/boundary-test", id = "boundary-test" }
  }
}
mock_provider "archive" {}

variables {
  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000", "subnet-11111111111111111"]
  keycloak_issuer_url  = "https://auth.example.com/auth/realms/EmployeeIDP"
  keycloak_thumbprint  = "0000000000000000000000000000000000000000"
  required_groups      = ["ai-sd-sre"]
  enable_kube_proxy    = false
}

# The compliance guards run first: Terraform skips the remaining runs after a
# run errors, so a later failure must not be able to silently drop them.
#
# Both plan the Object Lock configuration, which reads the variable, so input
# validation is reachable in the targeted graph and the resource precondition
# applies. Keep that reference: a targeted plan that no longer evaluates the
# variable reports "Missing expected failure" rather than passing vacuously.

run "staging_cannot_opt_out" {
  command = plan
  plan_options {
    target = [aws_s3_bucket_object_lock_configuration.audit]
  }

  variables {
    stage                           = "stage"
    disable_audit_default_retention = true
  }

  expect_failures = [var.disable_audit_default_retention]
}

run "production_cannot_opt_out" {
  command = plan
  plan_options {
    target = [aws_s3_bucket_object_lock_configuration.audit]
  }

  variables {
    stage                           = "prod"
    disable_audit_default_retention = true
  }

  expect_failures = [var.disable_audit_default_retention]
}

run "default_keeps_the_compliance_retention_rule" {
  command = plan
  plan_options {
    target = [aws_s3_bucket_object_lock_configuration.audit]
  }

  # Resolving this unindexed address is itself part of the assertion: a count
  # or for_each on the configuration would move it to .audit[0] and fail here.
  assert {
    condition = (
      length(aws_s3_bucket_object_lock_configuration.audit.rule) == 1 &&
      aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].mode == "COMPLIANCE" &&
      aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].days == 90
    )
    error_message = "Without the explicit opt-out every deployment must keep the 90-day COMPLIANCE default retention rule."
  }

  assert {
    condition     = aws_s3_bucket.audit.bucket == "123456789012-rosa-boundary-dev-us-east-1"
    error_message = "The audit bucket name must keep the account/project/stage/region convention."
  }
}

# The guard must reject the opt-out outside dev without rejecting an ordinary
# non-dev deployment: a condition collapsed to var.stage == "dev" would break
# every staging and production plan, and the expect_failures runs above would
# still pass.
run "production_without_the_opt_out_plans_normally" {
  command = plan
  plan_options {
    target = [aws_s3_bucket_object_lock_configuration.audit]
  }

  variables {
    stage = "prod"
  }

  assert {
    condition = (
      length(aws_s3_bucket_object_lock_configuration.audit.rule) == 1 &&
      aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].mode == "COMPLIANCE" &&
      aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].days == 90
    )
    error_message = "A production plan that does not opt out must keep the COMPLIANCE default retention rule."
  }
}

run "a_custom_retention_duration_is_still_applied" {
  command = plan
  plan_options {
    target = [
      aws_s3_bucket_object_lock_configuration.audit,
      aws_cloudwatch_log_group.ssm_sessions,
    ]
  }

  variables {
    retention_days = 365
  }

  assert {
    condition = (
      length(aws_s3_bucket_object_lock_configuration.audit.rule) == 1 &&
      aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].days == 365 &&
      aws_cloudwatch_log_group.ssm_sessions.retention_in_days == 365
    )
    error_message = "A custom retention_days must still drive both the bucket default retention and CloudWatch Logs retention."
  }
}

# A non-default retention_days here keeps the other consumers distinguishable
# from the 90-day default, so the opt-out cannot quietly reset them.
run "dev_opt_out_omits_only_the_bucket_default_retention" {
  command = plan
  plan_options {
    target = [
      aws_s3_bucket_object_lock_configuration.audit,
      aws_s3_bucket_versioning.audit,
      aws_cloudwatch_log_group.ssm_sessions,
      aws_cloudwatch_log_group.bedrock_invocations,
      aws_s3_bucket_lifecycle_configuration.bedrock_large_payloads,
    ]
  }

  variables {
    stage                           = "dev"
    retention_days                  = 365
    disable_audit_default_retention = true
  }

  # The configuration is still planned at this unindexed address, so Terraform
  # keeps managing Object Lock instead of dropping the resource.
  assert {
    condition     = length(aws_s3_bucket_object_lock_configuration.audit.rule) == 0
    error_message = "The dev opt-out must omit the bucket default retention rule."
  }

  assert {
    condition     = aws_s3_bucket.audit.bucket == "123456789012-rosa-boundary-dev-us-east-1"
    error_message = "The opt-out must not rename or replace the audit bucket."
  }

  assert {
    condition     = aws_s3_bucket_versioning.audit.versioning_configuration[0].status == "Enabled"
    error_message = "The opt-out must not disable audit bucket versioning."
  }

  assert {
    condition = (
      aws_cloudwatch_log_group.ssm_sessions.retention_in_days == 365 &&
      aws_cloudwatch_log_group.bedrock_invocations.retention_in_days == 365 &&
      aws_s3_bucket_lifecycle_configuration.bedrock_large_payloads.rule[0].expiration[0].days == 365
    )
    error_message = "The opt-out must leave every other retention_days consumer untouched."
  }
}
