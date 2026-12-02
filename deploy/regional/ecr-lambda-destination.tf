# Source-region repository is owned by deploy/account, not by this regional
# state. This opt-in creates a matching ordinary repository only in destinations.
# Image-packaged Lambdas use the ordinary repository in their own account and Region.
resource "aws_ecr_repository" "create_investigation_lambda_destination" {
  count = var.lambda_ecr_destination_source_region != "" ? 1 : 0

  name                 = "${var.project}/create-investigation-lambda"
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
      error_message = "The account root owns the Lambda ECR source repository; only create this repository in destination Regions."
    }
  }

  tags = local.common_tags
}

resource "aws_ecr_lifecycle_policy" "create_investigation_lambda_destination" {
  count      = var.lambda_ecr_destination_source_region != "" ? 1 : 0
  repository = aws_ecr_repository.create_investigation_lambda_destination[0].name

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
