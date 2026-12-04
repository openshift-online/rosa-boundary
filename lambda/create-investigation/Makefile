.PHONY: clean test test-unit test-coverage help validate test-local test-localstack test-e2e-localstack \
        build-image check-ecr-registry push-image

# Variables
CONTAINER_RUNTIME ?= podman
# Container image variables
LAMBDA_IMAGE_NAME ?= create-investigation-lambda
LAMBDA_IMAGE_TAG ?= dev
LAMBDA_IMAGE := $(LAMBDA_IMAGE_NAME):$(LAMBDA_IMAGE_TAG)
ECR_REGISTRY ?=

help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Available targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-15s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

clean: ## Remove build artifacts and dependencies
	@echo "Cleaning build artifacts..."
	rm -rf ./__pycache__
	rm -rf ./bin
	rm -rf ./awslambdaric*
	rm -rf ./boto*
	rm -rf ./certifi*
	rm -rf ./cffi*
	rm -rf ./charset_normalizer*
	rm -rf ./cryptography*
	rm -rf ./dateutil*
	rm -rf ./idna*
	rm -rf ./jmespath*
	rm -rf ./jwt*
	rm -rf ./pycparser*
	rm -rf ./python_dateutil*
	rm -rf ./PyJWT*
	rm -rf ./requests*
	rm -rf ./s3transfer*
	rm -rf ./simplejson*
	rm -rf ./six*
	rm -rf ./snapshot_restore_py*
	rm -rf ./urllib3*
	rm -rf ./*.dist-info
	rm -rf ./*.so
	rm -rf ./package
	rm -rf .pytest_cache
	rm -rf htmlcov
	rm -rf .coverage
	@echo "Clean complete"

test-unit: ## Run unit tests with pytest
	@echo "Running unit tests..."
	uv run pytest test_handler.py -v

test-coverage: ## Run unit tests with coverage report
	@echo "Running unit tests with coverage..."
	uv run pytest test_handler.py -v --cov=handler --cov-report=term-missing --cov-report=html
	@echo ""
	@echo "HTML coverage report generated in htmlcov/index.html"

test: test-unit ## Alias for test-unit

test-local: ## Test handler imports in the project's uv environment
	@echo "Testing Lambda handler locally..."
	uv run --frozen python -c "import handler; print('Handler imports successfully')"

validate: ## Validate handler syntax
	@echo "Validating Python syntax..."
	python3 -m py_compile handler.py
	@echo "Syntax valid"

build-image: ## Build the Lambda container image locally (linux/amd64)
	@echo "Building Lambda container image: $(LAMBDA_IMAGE)..."
	$(CONTAINER_RUNTIME) build \
		--platform linux/amd64 \
		--tag $(LAMBDA_IMAGE) \
		--file Containerfile ..
	@echo "Lambda container image built: $(LAMBDA_IMAGE)"

check-ecr-registry: ## Verify ECR_REGISTRY is set (runs before push-image)
	@if [ -z "$(ECR_REGISTRY)" ]; then \
		echo "Error: ECR_REGISTRY not set. Usage: make push-image ECR_REGISTRY=<account>.dkr.ecr.<region>.amazonaws.com"; \
		exit 1; \
	fi

push-image: check-ecr-registry build-image ## Push Lambda container image to ECR (requires ECR_REGISTRY)
	@echo "Tagging and pushing to $(ECR_REGISTRY)/$(LAMBDA_IMAGE_NAME):$(LAMBDA_IMAGE_TAG)..."
	$(CONTAINER_RUNTIME) tag $(LAMBDA_IMAGE) $(ECR_REGISTRY)/$(LAMBDA_IMAGE_NAME):$(LAMBDA_IMAGE_TAG)
	$(CONTAINER_RUNTIME) push $(ECR_REGISTRY)/$(LAMBDA_IMAGE_NAME):$(LAMBDA_IMAGE_TAG)
	@echo "Pushed: $(ECR_REGISTRY)/$(LAMBDA_IMAGE_NAME):$(LAMBDA_IMAGE_TAG)"

test-localstack: test-e2e-localstack ## Compatibility alias for investigation workflow integration tests

test-e2e-localstack: ## Run investigation resource workflow tests against LocalStack
	$(MAKE) -C ../.. localstack-ready
	cd ../.. && uv run --group localstack pytest tests/localstack/integration/test_full_workflow.py -v -ra
