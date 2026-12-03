# TA ECR: ordinary source repository for the db-bootstrap Lambda image.
#
# Why a second repository inside the shared registry, rather than reusing
# Boundary's rosa-boundary/create-investigation-lambda:
#
#   1. Tag collision on an IMMUTABLE repository. Both Konflux pipelines tag
#      by monorepo commit SHA (.tekton/create-investigation-lambda-push.yaml
#      and .tekton/rosa-trusted-actions-lambda-push.yaml both use
#      :{{revision}}), and both repositories are image_tag_mutability =
#      "IMMUTABLE". A commit touching both components would push the same
#      tag for two different images into one repository; the second
#      PutImage is rejected. Separate repositories let both images carry the
#      same commit-SHA tag without colliding.
#   2. Retention coupling. Boundary's lifecycle policy (90-day expiry) would
#      silently govern TA images, or one shared policy would compromise both
#      components' rollback windows. A separate repository owns its own
#      lifecycle (retain the most recent 25 images here).
#   3. Ownership and provenance. The Boundary repository is created and
#      managed by Boundary's account root; TA pushing into it would make
#      TA's release depend on a resource another component's Terraform
#      owns, and would conflate the two components' Konflux release and
#      attestation streams in one repository's scan history.
#
# This repository deliberately does NOT manage aws_ecr_replication_configuration:
# that resource is a registry-wide singleton, and this account's replication is
# owned by Boundary's account root (deploy/account/ecr-lambda.tf), whose filter
# also covers this repository prefix. Two Terraform roots managing the same
# singleton would replace each other's rules on every apply.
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

