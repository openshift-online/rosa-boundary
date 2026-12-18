# The bootstrap Lambda no longer consumes regional ECR images. Forget the
# legacy destination repository and lifecycle policy without deleting images
# that may still be needed for rollback; clean up ECR after the cutover is
# verified and rollback requirements are reviewed.
removed {
  from = aws_ecr_repository.lambda_destination

  lifecycle {
    destroy = false
  }
}

removed {
  from = aws_ecr_lifecycle_policy.lambda_destination

  lifecycle {
    destroy = false
  }
}
