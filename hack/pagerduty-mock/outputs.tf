output "event_bus_name" {
  value = aws_cloudwatch_event_bus.mock.name
}

output "event_source" {
  value = local.event_source
}

output "mock_url" {
  value = trimsuffix(aws_lambda_function_url.mock.function_url, "/")
}

output "incident_id" {
  value = var.incident_id
}

output "unknown_incident_id" {
  value = var.incident_id == "PMCK404" ? "PMCK405" : "PMCK404"
}

output "service_id" {
  value = var.service_id
}

output "cluster_id" {
  value = var.cluster_id
}

output "intake_queue_url" {
  value = module.intake.intake_queue_url
}

output "dlq_url" {
  value = module.intake.dlq_url
}

output "intake_function_name" {
  value = module.intake.function_name
}

output "investigation_function_arn" {
  value = module.investigation_creator.function_arn
}

output "investigation_region" {
  value = var.investigation_region
}
