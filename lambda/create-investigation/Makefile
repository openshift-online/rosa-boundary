.PHONY: clean test test-unit test-coverage help validate test-local test-localstack test-e2e-localstack

help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Available targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-15s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

clean: ## Remove build artifacts and dependencies
	@echo "Cleaning build artifacts..."
	rm -rf ./__pycache__
	rm -rf ./bin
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
	rm -rf ./six*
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

test-localstack: test-e2e-localstack ## Compatibility alias for investigation workflow integration tests

test-e2e-localstack: ## Run investigation resource workflow tests against LocalStack
	$(MAKE) -C ../.. localstack-ready
	cd ../.. && uv run --group localstack pytest tests/localstack/integration/test_full_workflow.py -v -ra
