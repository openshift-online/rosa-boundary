# account-root ECR: ordinary source repo + registry-wide replication
# Mirrors deploy/account/ecr-lambda.tf. The staging publication source is an
# ordinary ECR repository (not a pull-through cache). Regional Lambda image
# URIs are managed separately; the regional workspace may own a destination
# repository in its region via lambda_ecr_destination_source_region.

resource "aws_ecr_repository" "lambda_source" {
  count = var.enable_lambda_ecr_source ? 1 : 0

  # Named after the quay component repo so the copy is mechanical:
  # quay rosa-trusted-actions-lambda -> ECR rosa-trusted-actions/rosa-trusted-actions-lambda
  # (Boundary uses <project>/create-investigation-lambda; TA has no sub-path).
  name                 = "${var.app_name}/rosa-trusted-actions-lambda"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false

  encryption_configuration {
    encryption_type = "AES256"
  }

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = var.default_tags
}

# Retain tagged releases for rollback; never force-delete a populated repo.
resource "aws_ecr_lifecycle_policy" "lambda_source" {
  count      = var.enable_lambda_ecr_source ? 1 : 0
  repository = aws_ecr_repository.lambda_source[0].name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Retain the most recent 25 tagged Lambda images"
      selection = {
        tagStatus      = "tagged"
        tagPatternList = ["*"]
        countType      = "imageCountMoreThan"
        countNumber    = 25
      }
      action = { type = "expire" }
    }]
  })
}

# ECR replication is registry-wide, not repository-scoped. Keep its single
# owner in this account root; the filter limits this rule to the Lambda path.
# Before enabling, review any other rules in this account: this resource
# manages the complete registry replication configuration.
locals {
  replication_regions = sort(var.lambda_ecr_replication_regions)
}

resource "aws_ecr_replication_configuration" "lambda" {
  count = length(local.replication_regions) > 0 ? 1 : 0

  replication_configuration {
    rule {
      dynamic "destination" {
        for_each = toset(local.replication_regions)
        content {
          region      = destination.value
          registry_id = data.aws_caller_identity.current.account_id
        }
      }

      repository_filter {
        filter      = "${var.app_name}/rosa-trusted-actions-lambda"
        filter_type = "PREFIX_MATCH"
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.enable_lambda_ecr_source
      error_message = "Enable the ordinary source repository before configuring Lambda image replication."
    }
  }

  depends_on = [aws_ecr_repository.lambda_source]
}
