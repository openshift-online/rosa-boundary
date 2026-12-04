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
  keycloak_thumbprint  = "0000000000000000000000000000000000000000"
  required_groups      = ["ai-sd-sre"]
  enable_kube_proxy    = false
}

run "no_revision_is_not_approval" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  expect_failures = [aws_lambda_function.create_investigation_zip[0]]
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
  expect_failures = [aws_lambda_function.create_investigation_zip[0]]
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
    target          = aws_lambda_function.create_investigation_zip[0]
    override_during = plan
    values          = { arn = "arn:aws:lambda:us-east-1:123456789012:function:test-zip" }
  }
  assert {
    condition = (
      aws_lambda_function.create_investigation_zip[0].layers == tolist(["arn:aws:lambda:us-east-1:017000801446:layer:AWSLambdaPowertoolsPythonV3-python311-x86_64:7"]) &&
      one(aws_lambda_function.create_investigation_zip[0].architectures) == "x86_64" &&
      aws_lambda_function.create_investigation_zip[0].runtime == "python3.11" &&
      aws_lambda_function.create_investigation_zip[0].handler == "handler.lambda_handler" &&
      { for member in data.archive_file.create_investigation_lambda[0].source : member.filename => member.content } == {
        "handler.py"             = file("${path.module}/../../lambda/create-investigation/handler.py")
        "close_requests.py"      = file("${path.module}/../../lambda/create-investigation/close_requests.py")
        "investigation_store.py" = file("${path.module}/../../lambda/common/investigation_store.py")
      } &&
      aws_lambda_function.create_investigation_zip[0].filename == data.archive_file.create_investigation_lambda[0].output_path &&
      aws_lambda_function.create_investigation_zip[0].source_code_hash == data.archive_file.create_investigation_lambda[0].output_base64sha256 &&
      length(aws_lambda_function.create_investigation_image) == 0 &&
      local.create_investigation_function_arn == aws_lambda_function.create_investigation_zip[0].arn &&
      aws_lambda_function_url.create_investigation.function_name == aws_lambda_function.create_investigation_zip[0].function_name &&
      aws_lambda_function_url.create_investigation.authorization_type == "AWS_IAM"
    )
    error_message = "Selected function packaging or IAM URL contract changed."
  }
}

run "image_without_revision" {
  command = plan
  plan_options {
    target = [aws_lambda_function_url.create_investigation]
  }
  variables {
    lambda_package_type = "Image"
    aws_region          = "us-east-2"
    lambda_image_tag    = "0123456789abcdef0123456789abcdef01234567"
  }
  override_resource {
    target          = aws_lambda_function.create_investigation_image[0]
    override_during = plan
    values          = { arn = "arn:aws:lambda:us-east-2:123456789012:function:test-image" }
  }
  assert {
    condition = (
      length(data.archive_file.create_investigation_lambda) == 0 &&
      length(aws_lambda_function.create_investigation_zip) == 0 &&
      aws_lambda_function.create_investigation_image[0].package_type == "Image" &&
      local.create_investigation_function_arn == aws_lambda_function.create_investigation_image[0].arn &&
      aws_lambda_function_url.create_investigation.function_name == aws_lambda_function.create_investigation_image[0].function_name &&
      aws_lambda_function_url.create_investigation.authorization_type == "AWS_IAM"
    )
    error_message = "Selected function packaging or IAM URL contract changed."
  }
}
