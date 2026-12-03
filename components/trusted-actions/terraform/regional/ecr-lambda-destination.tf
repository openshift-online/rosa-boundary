# Source-region ECR destination repository — mirrors deploy/regional/ecr-lambda-destination.tf.
# The account root (terraform/global) owns the source repository in its primary region;
# this opt-in creates a matching ordinary repository only in replica regions.
# Image-packaged Lambdas use the ordinary repository in their own account and region.

resource "aws_ecr_repository" "lambda_destination" {
  count = var.lambda_ecr_destination_source_region != "" ? 1 : 0

  name                 = "${var.app_name}/rosa-trusted-actions-lambda"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false

  encryption_configuration {
    encryption_type = "AES256"
  }

  image_scanning_configuration {
    scan_on_push = true
  }

  lifecycle {
    precondition {
      condition     = var.aws_region != var.lambda_ecr_destination_source_region
      error_message = "The account root owns the Lambda ECR source repository; only create this repository in destination regions."
    }
  }

  tags = { Environment = var.environment }
}

resource "aws_ecr_lifecycle_policy" "lambda_destination" {
  count      = var.lambda_ecr_destination_source_region != "" ? 1 : 0
  repository = aws_ecr_repository.lambda_destination[0].name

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
