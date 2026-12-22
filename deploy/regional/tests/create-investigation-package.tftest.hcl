# Exercise the real archive provider with AWS mocked.
mock_provider "aws" {
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/boundary-test" }
  }
}


variables {
  aws_account_id       = "123456789012"
  aws_region           = "us-east-1"
  legacy_policy_region = "us-east-1"
  container_image      = "example.com/rosa-boundary:test"
  vpc_id               = "vpc-00000000000000000"
  subnet_ids           = ["subnet-00000000000000000", "subnet-11111111111111111"]
  keycloak_issuer_url  = "https://auth.example.com/auth/realms/EmployeeIDP"
  required_groups      = ["ai-sd-sre"]
  enable_kube_proxy    = false
}

run "no_revision_is_not_approval" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables {
    stage      = "dev"
    aws_region = "us-west-1"
  }
  expect_failures = [aws_lambda_function.create_investigation]
}

run "reject_zero_revision" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables { powertools_layer_revision = 0 }
  expect_failures = [var.powertools_layer_revision]
}

run "reject_negative_revision" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables { powertools_layer_revision = -1 }
  expect_failures = [var.powertools_layer_revision]
}

run "reject_fractional_revision" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables { powertools_layer_revision = 1.5 }
  expect_failures = [var.powertools_layer_revision]
}

run "staging_zip_remains_restricted_to_qualified_regions" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables {
    stage                     = "stage"
    aws_region                = "us-east-2"
    powertools_layer_revision = 7
  }
  expect_failures = [aws_lambda_function.create_investigation]
}

run "dev_uses_pinned_regional_powertools_outside_managed_regions" {
  command = plan
  variables {
    stage                     = "dev"
    aws_region                = "us-west-1"
    powertools_layer_revision = 7 # Mock pin only.
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-west-1" }
  }
  override_data {
    target = module.pagerduty_investigation_creator.data.aws_region.current
    values = { region = "us-west-1" }
  }
  override_data {
    target = data.aws_subnet.bedrock_runtime["subnet-00000000000000000"]
    values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "usw1-az1" }
  }
  override_data {
    target = data.aws_subnet.bedrock_runtime["subnet-11111111111111111"]
    values = { vpc_id = "vpc-00000000000000000", availability_zone_id = "usw1-az2" }
  }
  override_data {
    target = data.aws_route_table.subnet[0]
    values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "", nat_gateway_id = "nat-test" }] }
  }
  override_data {
    target = data.aws_route_table.subnet[1]
    values = { routes = [{ cidr_block = "0.0.0.0/0", gateway_id = "", nat_gateway_id = "nat-test" }] }
  }
  assert {
    condition = alltrue([
      for layers in [
        aws_lambda_function.create_investigation.layers,
        aws_lambda_function.reap_tasks.layers,
        aws_lambda_function.reap_investigations.layers,
      ] : one(layers) == "arn:aws:lambda:us-west-1:017000801446:layer:AWSLambdaPowertoolsPythonV3-python314-x86_64:7"
    ])
    error_message = "All core ZIP functions must use the approved version of the layer in the dev deployment region."
  }
}

run "zip" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables {
    powertools_layer_revision = 7
  }
  override_resource {
    target          = aws_lambda_function.create_investigation
    override_during = plan
    values          = { arn = "arn:aws:lambda:us-east-1:123456789012:function:test-zip" }
  }
  assert {
    condition = (
      aws_lambda_function.create_investigation.package_type == "Zip" &&
      aws_lambda_function.create_investigation.layers == tolist(["arn:aws:lambda:us-east-1:017000801446:layer:AWSLambdaPowertoolsPythonV3-python314-x86_64:7"]) &&
      one(aws_lambda_function.create_investigation.architectures) == "x86_64" &&
      aws_lambda_function.create_investigation.runtime == "python3.14" &&
      aws_lambda_function.create_investigation.handler == "handler.lambda_handler" &&
      { for member in data.archive_file.create_investigation_lambda.source : member.filename => member.content } == {
        "handler.py"                = file("${path.module}/../../lambda/create-investigation/handler.py")
        "boundary_observability.py" = file("${path.module}/../../lambda/common/boundary_observability.py")
        "close_requests.py"         = file("${path.module}/../../lambda/create-investigation/close_requests.py")
        "investigation_store.py"    = file("${path.module}/../../lambda/common/investigation_store.py")
      } &&
      aws_lambda_function.create_investigation.filename == data.archive_file.create_investigation_lambda.output_path &&
      aws_lambda_function.create_investigation.source_code_hash == data.archive_file.create_investigation_lambda.output_base64sha256 &&
      output.lambda_function_arn == aws_lambda_function.create_investigation.arn &&
      aws_lambda_function_url.create_investigation.function_name == aws_lambda_function.create_investigation.function_name &&
      aws_lambda_function_url.create_investigation.authorization_type == "AWS_IAM"
    )
    error_message = "Selected function packaging or IAM URL contract changed."
  }
}
