# The bootstrap Lambda now uses an AWS-managed Python runtime and a ZIP
# artifact packaged by the regional Terraform root. Stop managing its old ECR
# source repository without deleting images that may still be needed for
# rollback; ECR cleanup is a separate, reviewed operation.
removed {
  from = aws_ecr_repository.lambda_source

  lifecycle {
    destroy = false
  }
}

removed {
  from = aws_ecr_lifecycle_policy.lambda_source

  lifecycle {
    destroy = false
  }
}
