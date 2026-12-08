# The staging publication source is an ordinary ECR repository, not the
# Quay pull-through-cache namespace. The account root manages it in its
# configured provider Region; regional Lambda image URIs are managed separately.
resource "aws_ecr_repository" "create_investigation_lambda_source" {
  count = var.enable_lambda_ecr_source ? 1 : 0

  name                 = "${var.project}/create-investigation-lambda"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false

  encryption_configuration {
    encryption_type = "AES256"
  }

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = local.common_tags
}

# Age-based expiration does not check whether Lambda still references an image.
resource "aws_ecr_lifecycle_policy" "create_investigation_lambda_source" {
  count      = var.enable_lambda_ecr_source ? 1 : 0
  repository = aws_ecr_repository.create_investigation_lambda_source[0].name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Expire tagged Lambda artifacts more than 90 days after push"
      selection = {
        tagStatus      = "tagged"
        tagPatternList = ["*"]
        countType      = "sinceImagePushed"
        countUnit      = "days"
        countNumber    = 90
      }
      action = { type = "expire" }
    }]
  })
}

# ECR replication is registry-wide, not repository-scoped. Keep its single owner
# in the account root; the repository_filter entries limit this rule to the
# Lambda image paths. Before enabling, review any other rules in this account:
# this resource manages the complete registry replication configuration.
locals {
  # Existing workspace inputs must preserve the live rule while the HCP
  # meta-workspace migration is still pending. Generic input is authoritative;
  # variable validation rejects any conflicting legacy destination list.
  replication_regions = var.replication == null ? sort(var.lambda_ecr_replication_regions) : sort(keys(var.replication.destinations))

  # Every repository prefix that replicates under this rule. Trusted Actions
  # shares this account and Region; its Lambda repository is created by
  # components/trusted-actions/terraform/global, which deliberately owns no
  # aws_ecr_replication_configuration of its own (the resource is a registry
  # singleton — two owners would overwrite each other's rules). This account
  # root is the single owner for both repositories.
  replication_repository_filters = [
    "${var.project}/create-investigation-lambda",
    "rosa-trusted-actions/rosa-trusted-actions-lambda",
  ]
}

resource "aws_ecr_replication_configuration" "create_investigation_lambda" {
  count = length(local.replication_regions) > 0 ? 1 : 0

  replication_configuration {
    rule {
      dynamic "destination" {
        for_each = toset(local.replication_regions)
        content {
          region      = destination.value
          registry_id = var.aws_account_id
        }
      }

      dynamic "repository_filter" {
        for_each = toset(local.replication_repository_filters)
        content {
          filter      = repository_filter.value
          filter_type = "PREFIX_MATCH"
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.enable_lambda_ecr_source
      error_message = "Enable the ordinary source repository before configuring Lambda image replication."
    }
  }

  depends_on = [aws_ecr_repository.create_investigation_lambda_source]
}
