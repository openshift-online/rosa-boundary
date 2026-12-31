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

run "unsupported_zip_region" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables {
    aws_region                = "us-east-2"
    powertools_layer_revision = 7
  }
  expect_failures = [aws_lambda_function.create_investigation]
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
      aws_lambda_function.seed_context.timeout == 30 &&
      aws_lambda_function.seed_context.package_type == "Zip" &&
      aws_lambda_function.seed_context.handler == "handler.lambda_handler" &&
      aws_lambda_function.seed_context.runtime == "python3.14" &&
      aws_lambda_function.seed_context.layers == aws_lambda_function.create_investigation.layers &&
      aws_lambda_function.seed_context.filename == data.archive_file.seed_context.output_path &&
      aws_lambda_function.seed_context.source_code_hash == data.archive_file.seed_context.output_base64sha256 &&
      { for member in data.archive_file.seed_context.source : member.filename => member.content } == {
        "handler.py"                = file("${path.module}/../../components/seed-context/handler.py")
        "boundary_observability.py" = file("${path.module}/../../lambda/common/boundary_observability.py")
      }
    )
    error_message = "Seed-context requires its own 30s ZIP with shared observability and the creator's Powertools layer."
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
