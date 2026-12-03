# TA ECR: ordinary source repository for the db-bootstrap Lambda image.
# Mirrors deploy/account/ecr-lambda.tf's repository, but deliberately NOT its
# aws_ecr_replication_configuration: that resource is a registry-wide
# singleton, and this account's replication is owned by Boundary's account
# root (deploy/account/ecr-lambda.tf), whose filter also covers this
# repository prefix. Two Terraform roots managing the same singleton would
# replace each other's rules on every apply.
#
# The staging publication source is an ordinary ECR repository, not a Quay
# pull-through cache. Regional Lambda image URIs are managed separately; the
# regional workspace may own a destination repository in its region via
# lambda_ecr_destination_source_region.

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

