IMAGE ?= localhost/post-investigation-analysis:dev
PLATFORM ?= linux/arm64

.PHONY: test agentcore-image
test:
	AWS_EC2_METADATA_DISABLED=true uv run --locked --group test pytest -q

# Stage only AgentCore sources and the hashed runtime dependencies from uv.lock.
agentcore-image:
	@set -eu; context=$$(mktemp -d); trap 'rm -rf "$$context"' EXIT; \
	uv export --locked --no-group test --no-emit-project --no-header --no-annotate > "$$context/requirements.lock"; \
	cp Containerfile runtime/instructions.md runtime/*.py shared/*.py "$$context/"; \
	podman build --platform $(PLATFORM) --tag $(IMAGE) "$$context"
