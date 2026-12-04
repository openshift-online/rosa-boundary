output "function_arn" {
  description = "Unqualified ARN of the private PagerDuty investigation Lambda."
  value       = aws_lambda_function.creator.arn
}
