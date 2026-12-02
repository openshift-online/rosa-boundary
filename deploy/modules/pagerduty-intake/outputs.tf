output "intake_queue_url" {
  value = aws_sqs_queue.intake.url
}

output "dlq_url" {
  value = aws_sqs_queue.dlq.url
}

output "function_name" {
  value = aws_lambda_function.intake.function_name
}
