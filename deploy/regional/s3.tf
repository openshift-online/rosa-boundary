# S3 bucket for audit logs with WORM compliance
resource "aws_s3_bucket" "audit" {
  bucket = local.bucket_name
  tags   = local.common_tags
}

# Enable versioning (required for object lock)
resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Enable object lock with compliance mode (WORM)
resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  # Object Lock stays enabled on the bucket in both modes; only the bucket
  # default retention rule is conditional, so a disposable personal dev
  # deployment can write audit objects without an automatic COMPLIANCE
  # retain-until date. Object versions already written keep their existing
  # retention: a bucket default applies at PUT time and is not retroactive.
  #
  # Keep this at the same resource address with a dynamic block rather than
  # count/for_each. The provider marks rule as optional and not ForceNew, so
  # omitting it is an in-place PutObjectLockConfiguration that still asserts
  # ObjectLockEnabled. Removing the resource instead would drop Terraform's
  # management of Object Lock entirely.
  dynamic "rule" {
    for_each = var.disable_audit_default_retention ? [] : [1]

    content {
      default_retention {
        mode = "COMPLIANCE"
        days = var.retention_days
      }
    }
  }

  # Backstop for the variable validation: a targeted plan can prune root
  # variable validation, so the resource rejects the opt-out itself rather
  # than relying on a single guard for the bucket's WORM guarantee.
  lifecycle {
    precondition {
      condition     = !var.disable_audit_default_retention || var.stage == "dev"
      error_message = "disable_audit_default_retention is only supported when stage is \"dev\": staging and production must keep the audit bucket's Object Lock default retention rule."
    }
  }

  # Object lock must be enabled at bucket creation
  # This will fail if the bucket already exists without object lock
  depends_on = [aws_s3_bucket_versioning.audit]
}

# Block all public access
resource "aws_s3_bucket_public_access_block" "audit" {
  bucket = aws_s3_bucket.audit.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enable server-side encryption
resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Sid       = "DenyNonTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        aws_s3_bucket.audit.arn,
        "${aws_s3_bucket.audit.arn}/*",
      ]
      Condition = {
        Bool = { "aws:SecureTransport" = "false" }
      }
      }], local.analysis != null ? [{
      Sid       = "ReserveAnalysisObjects"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = "${aws_s3_bucket.audit.arn}/_boundary-analysis/*"
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = [for kind in ["discovery", "runtime"] : "${local.analysis_aws}:iam::${var.aws_account_id}:role/${local.account_role_name_prefix}-pia-${var.aws_region}-${kind}"] } }
    }] : [])
  })
}

# Cross-account replication to audit account
# The destination bucket must be configured separately in the audit account with:
#   - Versioning enabled
#   - Object Lock enabled (COMPLIANCE mode, same or longer retention period)
#   - A bucket policy granting the replication role (output: audit_replication_role_arn)
#     permissions to replicate objects into it
resource "aws_s3_bucket_replication_configuration" "audit" {
  count  = var.audit_replication_bucket_arn != "" ? 1 : 0
  bucket = aws_s3_bucket.audit.id
  role   = data.aws_iam_role.s3_replication[0].arn

  lifecycle {
    precondition {
      condition     = var.audit_replication_account_id != ""
      error_message = "audit_replication_account_id is required when audit_replication_bucket_arn is set."
    }
  }

  rule {
    id     = "replicate-to-audit-account"
    status = "Enabled"

    delete_marker_replication {
      status = "Enabled"
    }

    source_selection_criteria {
      replica_modifications {
        status = "Enabled"
      }
    }

    destination {
      bucket        = var.audit_replication_bucket_arn
      storage_class = "STANDARD"

      # Transfer object ownership to the destination account
      access_control_translation {
        owner = "Destination"
      }
      account = var.audit_replication_account_id
    }
  }

  depends_on = [aws_s3_bucket_versioning.audit]
}

# Lifecycle policy to manage old versions
resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    id     = "cleanup-old-versions"
    status = "Enabled"

    # Delete expired object delete markers
    expiration {
      expired_object_delete_marker = true
    }

    # Bucket-wide backstop (including _boundary-close workspace backups) for
    # hard Lambda termination, a lost upload ID, or a failed explicit abort.
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}
