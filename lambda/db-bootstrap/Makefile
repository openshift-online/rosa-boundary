.PHONY: help clean deps test build package check deploy

# Variables
FUNCTION_DIR = $(shell pwd)
ZIP_FILE = $(FUNCTION_DIR)/dist/db-bootstrap-lambda.zip
VENV = $(FUNCTION_DIR)/.venv

help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Available targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

clean: ## Remove build artifacts and the virtualenv
	rm -rf $(FUNCTION_DIR)/__pycache__
	rm -rf $(FUNCTION_DIR)/.pytest_cache
	rm -rf $(FUNCTION_DIR)/dist
	rm -rf $(VENV)

deps: ## Sync dev + runtime dependencies
	uv sync

test: ## Run the handler contract tests
	uv run pytest

# ---------------------------------------------------------------------------
# Deployment package (zip)
# ---------------------------------------------------------------------------
# Lambda's managed python3.11 runtime with the zip deployment package: no
# container image, no Konflux build, no ECR. The zip carries the handler,
# the two bootstrap SQL files, the vendored RDS CA bundle, and the compiled
# runtime dependencies (psycopg binary wheel matches the runtime's
# linux/x86_64 glibc; boto3 is provided by the runtime but pinned here so
# the package is self-contained and reproducible).
#
# The Terraform side (POC: not wired) would use filename + source_code_hash
# instead of image_uri:
#
#   filename         = "db-bootstrap-lambda.zip"
#   source_code_hash = filebase64sha256(...)
#   runtime          = "python3.11"
#   handler          = "handler.lambda_handler"
#   architectures    = ["x86_64"]
#
# Applied from the rosa-boundary repo directly (aws_lambda_function with a
# local artifact), so the artifact's provenance is the git commit that
# produced it — no external registry in the loop.
package: test ## Build the deployment zip into dist/
	rm -rf $(FUNCTION_DIR)/dist
	mkdir -p $(FUNCTION_DIR)/dist
	# Runtime dependencies only, compiled for Lambda's linux/amd64 runtime.
	uv export --frozen --no-dev --no-emit-project \
		--output-file $(FUNCTION_DIR)/dist/requirements.txt
	uv pip install \
		--python-platform x86_64-unknown-linux-gnu \
		--python-version 3.11 \
		--target $(FUNCTION_DIR)/dist/pkg \
		--requirements $(FUNCTION_DIR)/dist/requirements.txt
	# The deployment package: handler + SQL + CA bundle + dependencies.
	cp handler.py bootstrap.sql bootstrap2.sql rds-global-bundle.pem \
		$(FUNCTION_DIR)/dist/pkg/
	cd $(FUNCTION_DIR)/dist/pkg && zip --quiet --recurse-paths ../db-bootstrap-lambda.zip .
	@echo "built $(ZIP_FILE)"

check: package ## Verify the package structure and platform-targeted wheels
	rm -rf $(FUNCTION_DIR)/dist/check
	unzip -q $(ZIP_FILE) -d $(FUNCTION_DIR)/dist/check
	cd $(FUNCTION_DIR)/dist/check && python3 -c \
		"import ast, os, subprocess; \
		ast.parse(open('handler.py').read()); \
		assert all(os.path.exists(p) for p in \
		('bootstrap.sql', 'bootstrap2.sql', 'rds-global-bundle.pem')); \
		assert os.path.isdir('psycopg') and os.path.isdir('psycopg_binary'); \
		out = subprocess.run(['file', \
		'psycopg_binary/_psycopg.cpython-311-x86_64-linux-gnu.so'], \
		capture_output=True, text=True).stdout; \
		assert 'ELF 64-bit LSB shared object, x86-64' in out; \
		print('package check OK: handler, SQL, CA bundle, linux wheels')"
	@echo "full import verification requires linux/x86_64 (the deployed runtime)"
