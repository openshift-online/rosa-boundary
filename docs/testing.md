# ROSA-Boundary Testing

From the repository root, run the quick CLI check:

```bash
make test-cli
```

For broader local validation, [configure and start LocalStack Pro](#start-check-inspect-and-stop-localstack) first. It must already be running:

```bash
make test-all
```

See [contributor setup](../CONTRIBUTING.md) for Go, mise/uv, and access. Root
targets do not test the separate Trusted Actions module; use its
[testing guide](../components/trusted-actions/TESTING.md).

## Exhaustive Local Validation

In addition to the tools for `make check`, the broad run needs `shfmt`,
Terraform, an active Podman engine, and network/registry access for dependency
downloads and image builds. Follow [Terraform and build setup](runbooks/contributor-local-setup.md#3-arrange-access-for-the-full-terraformbuild-checks)
for private HCP module access and build prerequisites. See
[workstation setup](runbooks/contributor-local-setup.md#1-set-up-your-development-tools)
for tool installation.

The [runner](../scripts/test_all.py) attempts independent gates even if one
fails: unit and regression suites, lint/format and pre-commit, isolated
Terraform validation and mocked AWS tests, full LocalStack integration, and
workspace-image builds for both architectures. Findings validation
and SARIF conversion only run if `adversary-findings.json` exists. Pre-commit
may rewrite files; review the diff.

Read `summary.json` and per-gate logs in the printed private artifact directory.
Review and redact diagnostics before sharing. A failed command or missing
required prerequisite is a failure, as is a missing, invalid, or empty JUnit
report. For the Python unit and LocalStack JUnit reports, skips without test
failures are `INCOMPLETE`, not `PASS`. Read `status` in the summary: `passed`
alone cannot distinguish a failure from incomplete coverage. To also make
incomplete coverage exit nonzero:

```bash
make test-all TEST_ALL_ARGS=--require-complete
```

The runner neither starts nor stops LocalStack. An unskipped run may not be
possible: unsupported services, deployed-infrastructure cases, and
[executor-dependent tests](#executor-and-coverage-limits) can skip.
Changing `ECS_EXECUTOR` only in the test shell does not reconfigure the server.

## Focused local checks

Choose checks for the change; see [development standards](development-standards.md#verification-before-a-pr)
for the pre-PR requirements. A docs or CLI-only edit generally does not need
LocalStack, Terraform, or image builds unless it touches those contracts. When
onboarding, follow [the full local setup](../CONTRIBUTING.md#contributor-setup)
instead. Report checks not run separately from skips reported by a suite.

| Run from the root | What it checks |
| --- | --- |
| `make test-cli` | Root Go tests; CLI tests are alongside the code in [`internal/`](../internal/). |
| `make test-lambda` | Type checking and all five Lambda unit suites (3.11 for PagerDuty intake, 3.14 for the rest). Use the individual `test-lambda-*` targets in the [Makefile](../Makefile) for one unit suite. |
| `make typecheck-lambda` | Runs uv-locked ty 1.x against each Lambda's production source and shared modules, targeting each function's deployed Python version. `make test-lambda` and the pre-commit hook both call this target. |
| `make test-shell` | [Bats runtime tests](../tests/shell/) and LocalStack [Compose](../tests/localstack/compose.bats) and [CI startup](../tests/localstack/ci-run.bats) regressions; no running containers, license, AWS credentials, or AWS region needed. |
| `make test-github-dl` | Build-helper unit and contract tests under [`build/`](../build/); creates a temporary Python venv and downloads test dependencies. |
| `make test` | Go coverage plus the Lambda, build-helper and Bats suites. |
| `make check` | `make test`, lint (including strict ShellCheck), Staticcheck, and pre-commit. Stops on failure. |
| `make pre-commit` | All [configured root hooks](../.pre-commit-config.yaml) via uv; may modify files. The [unchecked-Go-error hook](go-unchecked-errors.md) reports findings on staged lines in either module. TA's secret scan and Go build are component-scoped; see [TA's testing guide](../components/trusted-actions/TESTING.md) for its separate lint and tests. |

The Boundary CLI source and dependency scans (`make scan-cli-sast` and
`make scan-cli-sca`) are required pre-commit hooks for Boundary CLI changes.
They scan the host OS and architecture locally. The release workflow runs the
same targets for all published OS and architecture combinations on the release
commit. The release workflow lets Go select the patched toolchain from `go.mod`;
CI jobs that set `GOTOOLCHAIN=local` can still test with the module's minimum
version. The first scan downloads the pinned scanners, and the dependency scan
also queries the Go vulnerability database.

When writing Go tests, use the standard `testing` package. See
[config tests](../internal/config/config_test.go) for table-driven subtests and
[Lambda client tests](../internal/lambda/client_test.go) for mocking the
`lambdaInvoker` interface instead of calling the AWS SDK.

The type check uses locked, isolated environments: create-investigation uses its JWT-enabled project, while the other functions use [`lambda/typecheck`](../lambda/typecheck/pyproject.toml) with boto3 and Powertools. PagerDuty intake explicitly targets Python 3.11 in ty to match its deployed runtime; the other functions target Python 3.14. ty is a development dependency and is not packaged into Lambda ZIPs or layers. The check uses the Lambda ZIP source paths, not locally vendored dependencies or Git metadata.

For Python, see [create-investigation tests](../lambda/create-investigation/test_handler.py)
for pytest cases grouped by feature, patching AWS client construction before
importing the handler, and stubbing OIDC validation. The
[task reaper tests](../lambda/reap-tasks/test_handler.py) and
[investigation reaper tests](../lambda/reap-investigations/test_handler.py)
show `unittest` with mocked AWS clients. See the
[close finalization tests](../lambda/reap-investigations/test_close_finalization.py)
for workspace cleanup and audit evidence.

The shell suite needs Bats, `jq`, GNU coreutils/sed, and `flock` (from util-linux
on Fedora). On macOS, `brew install bats-core jq coreutils gnu-sed flock` is an
alternative if the tools are missing; `make test-shell` adds Homebrew's GNU
tools to PATH for that test process only.

`make lint-shell` runs strict ShellCheck by itself. `make lint` falls back to
`go vet` for Go if golangci-lint is unavailable. `make fmt` writes Go formatting
and also formats shell files if `shfmt` is installed; review the resulting diff.

## Local Go coverage

```bash
make test-coverage
go tool cover -func=coverage.out
go tool cover -html=coverage.out -o coverage.html
open coverage.html   # or xdg-open on Linux
```

The [Make target](../Makefile) writes `coverage.out` at the repository root and
prints the total. No upload or credentials are needed. The CI-only `make codecov`
target runs coverage before invoking the [uploader](../scripts/codecov.sh); see
[reviewed Prow/Codecov evidence](ci-cd.md#prow-coverage-and-codecov) for the external setup.

## LocalStack integration tests

### Start, check, inspect and stop LocalStack

Complete [LocalStack license and token setup](runbooks/contributor-local-setup.md#2-request-localstack-access)
first. Use the versions pinned by [local Compose](../tests/localstack/compose.yml),
[alternate socket-mounted Compose](../tests/localstack/compose.ci.yml), and the
[CI entrypoint](../tests/localstack/ci-run.sh), not `latest`.

On macOS, initialize a Podman machine once if you do not already have one:

```bash
podman machine init
podman machine start
```

On rootless Linux, enable the socket:

```bash
systemctl --user enable --now podman.socket
```

Start LocalStack from the repository root:

```bash
uv run --group localstack make localstack-up
```

On macOS, if GNU `timeout` is not on your shell's PATH, use this invocation
instead (unlike `make test-shell`, startup does not adjust PATH automatically):

```bash
PATH="$(brew --prefix coreutils)/libexec/gnubin:$PATH" uv run --group localstack make localstack-up
```

Integration tests check live HTTP health and required-service readiness before
running. You can assert readiness yourself with `make localstack-ready`; a stale
tracker file cannot bypass the check. Missing/unhealthy LocalStack is a failure,
not an accepted skip.

The Compose wrapper discovers the active Podman engine's socket, including its
path inside the macOS VM. Do not hardcode your user ID or globally change
`XDG_RUNTIME_DIR`. For diagnosis:

```bash
uv run --group localstack make localstack-logs
# Or bypass Compose entirely:
podman logs --tail=100 localstack_localstack_1
```

Exit code 55 with "License activation failed" means you need to check the token
and workspace entitlement; increasing the startup timeout will not fix it.

After testing, stop without requesting volume deletion:

```bash
uv run --group localstack bash tests/localstack/compose.sh down
```

`make localstack-down` requests removal of Compose-managed volumes. Use it only
when that is intended.

### Podman socket discovery

The root `make localstack-up`, `make localstack-down`, and `make localstack-logs`
targets use [`compose.sh`](../tests/localstack/compose.sh), which queries `podman info` for the server-side socket
path. On macOS this is a path **inside the Podman VM**, not a socket on the Mac.
On Linux it follows the active rootless/rootful engine. No user ID or
`XDG_RUNTIME_DIR` configuration is needed.

For direct Compose operations from the repository root, use
`uv run --group localstack bash tests/localstack/compose.sh ...` instead of raw
`podman-compose`. This also supplies the uv-managed executable when the virtualenv
is not activated. The wrapper passes all arguments through.
For an engine that cannot report its socket, explicitly set
`LOCALSTACK_PODMAN_SOCKET` to its absolute server-side socket path. This override
also takes precedence over discovery; it does not select a different Podman
connection. Start the engine before invoking the wrapper directly.

The wrapper does not grant socket permissions or fix license activation. Access
to the engine socket grants container-management privileges; use only a trusted
LocalStack image and your intended development engine.

### Troubleshooting

For startup failures, check the active connection with `podman system connection list`,
the server socket with `podman info --format '{{.Host.RemoteSocket.Path}}'`, and
on rootless Linux the service with `systemctl --user status podman.socket`.
On macOS, inspect the socket inside the VM (`podman machine ssh 'ls -l /run/user/$(id -u)/podman/podman.sock'`),
not with a host-side `ls`. Check the token privately and inspect startup logs
before retrying. `make localstack-logs` follows logs; Ctrl-C stops following,
not the stack. Inspect `curl http://localhost:4566/_localstack/health | jq`
and pytest's `-ra` summary when tests do not run.

### Run tests against an existing stack

```bash
make test-localstack-fast
uv run --group localstack pytest tests/localstack/integration/ -v --tb=short -ra
```

The fast target omits slow cases; direct pytest above runs the full selection
without restarting or stopping the stack. Use `-m integration`,
`-m "integration and not slow"`, or `-m e2e` for a narrower selection.
`make test-localstack` is a separate workflow that starts LocalStack and normally
tears it down with volume removal; don't use it to preserve a running stack.

The [alternate Compose configuration](../tests/localstack/compose.ci.yml) mounts
the Podman socket but does not reproduce the prepared Prow job:

```bash
uv run --group localstack bash tests/localstack/compose.sh -f compose.ci.yml up -d
make localstack-ready  # Wait for this check to pass before running tests.
uv run --group localstack pytest tests/localstack/integration/ -v -ra
uv run --group localstack bash tests/localstack/compose.sh -f compose.ci.yml down
```

### Executor and coverage limits

Three task-timeout and workflow cases skip with `ECS_EXECUTOR=local`. Local
Compose sets that executor on the server. Setting `ECS_EXECUTOR=docker` only in
the test shell changes selection, not the server. Inspect skip reasons; a
passing run with skips does not establish container execution or managed mounts.

Lifecycle tests check registration, submission, tagging and stop, not container
internals, ECS Exec or actual container logs. S3 Object Lock emulation is not proof
of WORM compliance. Tests use public Amazon Linux images rather than relying on
ECR pulls; they do not establish VPC connectivity. IAM tag cases inspect policy
structure and may skip unsupported resource-tag evaluation; unsupported OIDC
cases can also skip. Neither establishes real authorization.

There is no supported LocalStack Terraform apply workflow. The
[endpoint-override reference](../tests/localstack/terraform/override.tf) is not
automatically loaded by the regional root; normal regional commands use AWS.
Use the mocked Terraform gates or follow approved live verification below.

For suite layout, services and fixtures, use the [source-backed test
reference](../openwiki/testing/verification.md#localstack-integration-tests).
The [ready hook](../tests/localstack/init-aws.sh) creates the test VPC, two
subnets, gateway, route table and ECS security group and records resource IDs
in SSM for fixture discovery. [Fixtures](../tests/localstack/conftest.py) also
provide emulated AWS clients and clean up test EFS resources.

The test-only tagged CLI uses loopback-only STS/ECS/EFS, an isolated synthetic
token cache, dummy credentials, and a LocalStack SRE role. The close tests use
a named profile in that isolated config, not real SSO state. The tagged CLI scans ACTIVE
definitions and filters by investigation prefix client-side because the emulator
only matches exact family names; normal builds use the server-side prefix.
Neither trusts family names alone for cleanup. Workflow tests emulate resource
creation; they do not invoke a deployed Lambda.

To add coverage, put `test_*.py` in [integration](../tests/localstack/integration/),
use the existing fixtures and appropriate `integration`, `slow` or `e2e`
markers, clean up test-owned resources, and run the cases locally.

### Managed S3 Files coverage

Published content now uses AWS-managed S3 Files with read-only per-prefix mounts
at `/opt/rosa-content/<prefix>`. IAM explicitly denies `s3files:ClientWrite` on
content filesystems, and a separate S3 Files service role accesses the backing bucket
and KMS key. The task role is not the service role. See the
[regional content documentation](../openwiki/infrastructure/regional-runtime.md#published-content-storage)
for the identity and prefix-path contract.

The former sidecar script, shell tests, container runtime tests, and their
endpoint-guard unit tests have been removed. Running an AWS CLI sync in a local
container would not exercise the replacement's managed filesystem behavior.

`integration/test_content_files.py` instead exercises S3 Files itself:

- An API test creates versioned storage and one managed filesystem per published
  prefix, checks bucket/prefix selection, and round-trips filesystem policies.
- A Docker-executor runtime test mounts those filesystems read-only in a single
  ECS consumer (no sync sidecar). Consumer-written CloudWatch markers must prove
  reads of nested files across all three prefixes, rejected filesystem writes,
  and eventual visibility of bucket updates and deletions. ECS lifecycle status
  alone cannot pass the test.

Run against an already-running LocalStack:

```bash
uv run --group localstack pytest tests/localstack/integration/test_content_files.py -v -ra
```

[Current LocalStack documentation](https://docs.localstack.cloud/aws/services/s3files/)
reports S3 Files API, ECS mounts and synchronization support on the **Ultimate**
plan. That is not confirmation that our pinned `4.14.0` server/license supports
it. Enable `s3files` in the server's `SERVICES` configuration to exercise it;
this suite does not upgrade/restart the server or change licensing. The test
first checks the server's health service registry and skips if `s3files` is
absent or disabled. This avoids older servers routing `/file-systems` to S3 and
returning a misleading `NoSuchBucket` response. An advertised but unhealthy
service fails. Explicit unsupported-service API responses also skip coverage;
unexpected errors (including 404 from an advertised service) fail rather than
silently skip. The runtime case additionally requires the **server** and
pytest environment to use `ECS_EXECUTOR=docker`, socket access, and the public
Amazon Linux 2023 image. Host environment selection alone does not reconfigure
the server. Local `ECS_EXECUTOR=local` skips runtime coverage. Inspect `-ra` skip
reasons; a skip is not verification.

LocalStack documents that mount IAM authorization is not enforced and filesystem
`kmsKeyId` is not used for encryption. An emulated read-only filesystem failure
is not proof of AWS IAM policy enforcement. Source and mocked Terraform checks
inspect mount wiring and policy structure; LocalStack runtime tests exercise
emulated mounts and propagation, not real Fargate or AWS authorization. The mounts are a task startup dependency, unlike the old optional
sidecar; failed mount setup can prevent the workload from starting.

AWS-managed synchronization is asynchronous and **not atomic** across files
or prefixes. Mount success is not proof of freshness or a complete multi-file
publication. A separately approved real AWS test is needed for mount startup
and failure behavior, per-prefix reads, rejected writes, service-role S3/KMS
access, and eventual propagation of updates and deletions on AWS. The S3 Files
tests create and clean up only test-owned emulator resources; they do not deploy
AWS infrastructure or establish real AWS behavior.

## Local coverage versus live verification

Neither mocks nor LocalStack prove deployed OIDC/IAM enforcement, Fargate task
execution, ECS Exec, workspace mounts, or CloudWatch/S3 audit evidence.
Terraform gates use a disposable source snapshot, disabled backends, and mocked
AWS tests, not live state. Image builds do not publish images. The
[OIDC token diagnostic](../tests/oidc-token-debug.py) is manual, not part of
`make test-all`.

When a change affects deployed behavior, follow the
[personal-dev bootstrap](runbooks/personal-dev-bootstrap.md) and
[approved live verification](../.agents/skills/boundary-live-verification/SKILL.md)
guidance. Record artifact provenance, evidence, and cleanup; don't run local
dev deployment commands against staging or production.

## CI

Use the [generated CI/CD reference](../openwiki/operations/ci-cd-and-quality-gates.md)
for repository-owned configuration and the [CI/CD evidence snapshot](ci-cd.md)
for dated external configuration and how to [verify live results](ci-cd.md#verify-live-results).
Check actual PR contexts; local targets do not imply hosted scanners or
coverage/SARIF uploads ran. `make test-localstack-ci` is for the
[prepared Prow environment](ci-cd.md#prow-localstack), not the local
Compose workflow. It needs an exported `LOCALSTACK_AUTH_TOKEN` and an existing
writable `ARTIFACT_DIR`; it does not load `tests/localstack/.env`. For the
[reviewed Prow Lambda job](ci-cd.md#prow), use `make test-lambda-create-investigation`
locally to match its create-investigation-only check. The
[Prow follow-up](https://github.com/openshift/release/pull/90171) switches the job
to `make test-lambda`, which also runs ty and the other Lambda suites.
`make test-lambda-ec2-fleet` runs the ECS-on-EC2 fleet controller suite on its
own; `make test-lambda` runs all of them. These are mocked unit tests: they prove
the controller's decisions given AWS's answers, not ASG scaling, AMI rotation
or S3 Files mount behaviour, which need live verification.

The remaining sections are acceptance checks for specific image changes. Skip
them unless working on those changes.

## SRE Tool Pin Migration Acceptance

ROSAENG-67158 targets six directly pinned tools: ocm, ocm-backplane, osdctl, yq,
oc, and AWS CLI v2. See the
[exact-pin contract](dependency-management-automation.md#six-tool-exact-pin-contract-rosaeng-67158)
for sources and integrity requirements. Exact values belong only in
`Containerfile`. These are acceptance criteria, **not passed results**.

### Focused local checks

```bash
make test-github-dl
```

This target needs Python venv/pip and dependency-download access. Inspect the
recipe and updated assertions; an unchanged draft test pass cannot validate
revised source.

For the implementation, check:

- Latest stable selections at implementation time, with the lookup date in the PR.
- Exactly six unique updater dependencies mapped to the six annotated ARGs,
  no installer or ocm-addons rule, and explicit `automerge: false` with normal
  human review. Validate extraction and lookups; report unsupported tracking
  rather than inventing new infrastructure.
- Exact asset/checksum selection; failure on missing, duplicate, or malformed
  integrity entries, bad hashes, missing/invalid/wrong-key signatures, and
  unavailable assets. Preserve authenticated downloads without leaking tokens.
- Verification before safe extraction, rejecting traversal and unsafe archive
  members while preserving the normal AWS distribution layout.
- Exact installed executable-version equality: both newer and older unexpected
  versions fail, as do missing executables and unparseable versions.
- Downloaded tools execute only after token/private-key mounts are gone.
- No stale removed-tool inventory, completion, or acceptance assumptions.

### Local image check

After the implementation is reduced, build through the existing Makefile for the
currently usable target with approved GitHub secret inputs and working Podman:

```bash
REQUIRE_GITHUB_TOKEN=true make build-amd64
make verify-image-tools TOOL_IMAGE=rosa-boundary:latest-amd64
```

`make build` requests both amd64 and arm64. The UBI9 base and Go builder
images are pinned to multi-arch digests, and both `make build-amd64` and
`make build-arm64` build locally; ARM emulation is not required for an
amd64-only change. Build and verify each architecture you intend to ship
(`make verify-image-tools` per-arch image); an AMD64 check does not validate
ARM64.

The verifier must enforce the six-tool contract. The existing Make
target resolves the supplied image reference to an immutable local image ID and
runs offline as `sre`, with a read-only filesystem, dropped capabilities, and no
credentials. It mounts the helpers and Containerfile read-only, overrides the
entrypoint, and does not test investigation or audit behavior.

## Trusted Actions CLI Installation Acceptance

The Boundary image builds `rta` from the nested TA module, not a released
binary or the TA server image. `make test-github-dl` also collects its build,
pipeline/provenance and final-image verifier contracts under `build/`.
The [build-helper workflow](../.github/workflows/build-helper-tests.yml) runs
the same target on every pull request, so a new `cmd/rta` dependency or a
`utils/` COPY without a matching `.tekton/rosa-boundary-*` trigger fails CI
instead of shipping a stale image.
Run the separate module's focused CLI tests with:

```bash
cd components/trusted-actions
go test ./internal/rta ./cmd/rta
cd ../..
```

Build through `make build-amd64`, then run
`make verify-image-tools TOOL_IMAGE=<built-image> TOOL_COMMIT=<expected-commit>`.
For a modified checkout the expected commit includes `-dirty`. Without
`TOOL_COMMIT`, the verifier compares against the image's OCI revision label;
that is a consistency check, not independent source-provenance evidence.
Both the Containerfile's offline final-stage check and this external check
execute `rta --help` and `rta version -o json` as `sre`, verify the component
version, Linux architecture, commit and static ELF linkage, and reject added
toolchain/cache/source paths. RTA is not added to the six-tool inventory or the
coding-agent pin list.

Run `make verify-image-context TOOL_IMAGE=<built-image>` to test real Podman
context filtering with synthetic included/ignored files. This creates an
untagged local test image, uses no real credential files and does not publish.
The test is opt-in in the normal build-helper suite.

A Go cross-build alone does not prove an arm64 Boundary image is supported:
validate each architecture with `make build-arm64` and
`make verify-image-tools TOOL_IMAGE=rosa-boundary:latest-arm64`. These checks
make no API requests and do not
prove ECS environment propagation, TA endpoint connectivity, authentication,
authorization or audit behavior.

## Coding Agent Installation Acceptance

Claude Code, OpenCode, the OpenAI Codex CLI and pi are pinned and updated under
the [coding agent contract](dependency-management-automation.md#coding-agent-native-binaries).
They are **not** inventory tools: they have no signer, no `tool-versions.json`
entry and no installer adapter, so the six-tool assertions must keep failing if
an agent pin ever reaches them.

For pi's `fd` and `rg` search helpers, see the [container image verification
reference](../openwiki/runtime/container-image.md#tool-installation-and-verification)
and [`Containerfile`](../Containerfile) for current pins. These architecture-specific
musl builds are updated manually and are not in the six-tool inventory. Update
`fd` and both GitHub-published asset hashes together. The final-image probe checks
architecture and exact search-tool versions, and checks that `ps` from UBI
`procps-ng` can look up a process as `sre` for agent app-server tracking.

For initializer changes, run `bats tests/shell/entrypoint.bats` and ShellCheck
on `entrypoint.sh`. For an AMD64 image acceptance check, use `make build-amd64`
then `make verify-image-tools TOOL_IMAGE=<built-image>`. For live inference,
follow the separate [Bedrock access guide](runbooks/bedrock-model-access.md).

`make test-github-dl` covers, offline:

- One annotated ENV pin and one dedicated manager per agent, with extraction
  rejecting a foreign depName, a renamed variable, an `ARG` form, a prerelease
  value and an unannotated pin.
- Release-tag transforms: the configured `extractVersionTemplate` maps the real
  upstream tag onto the pin and rejects that repository's other tags
  (`rust-v*-alpha.N`, `process-daemon-v*`).
- Both supported architectures resolving to asset names the upstream release
  actually publishes, through `platform_convert`.
- Checksum manifest and algorithm wiring, payload `COPY`, PATH symlink, and the
  absence of floating releases or package-manager installs in each stage.

Set `RENOVATE_RUNTIME_DIR` to an installed `renovate` package directory to also
run the two opt-in contracts against real Renovate: regex extraction of every
manager, repository-configuration validation, the effective review/release-age
policy, and the tag transforms.

The final image is accepted by the same offline run as the SRE tools: for each
agent, `verify_sre_tools.py runtime` checks the shipped executable's
architecture, rejects any setuid or setgid file in the installed payload, and
requires `--version` on **stdout** to equal the Containerfile pin, unprivileged
and with no network. Warnings an agent writes to stderr, for example about an
unwritable config home, can never satisfy that comparison.

These agents are large. Record the measured image growth with the build
evidence rather than trimming files upstream expects: Codex resolves `rg`, its
sandbox helper and its code-mode/exec servers relative to the installed package,
and pi loads theme and schema assets relative to its executable.

Check all six executable versions against the ARG defaults in the final image.
If retaining generated `/usr/local/share/rosa-boundary/tool-versions.json`, require
six entries matching those defaults and actual binaries; it is build output, not
another editable pin source. Record the tested revision, image ID, and results.

Exercise `ocm backplane` plugin discovery, AWS invocation and its existing
alternative/distribution layout, and retained completions. Confirm no
ocm-addons binary/completion, backplane-tools installer, or newly introduced
license-vendoring artifacts remain. Do not strip normal distribution files.
Keep verification-only dependencies in builder stages and preserve runtime paths,
entrypoint, privileges, credentials, and audit behavior.

Run scoped formatting/pre-commit checks and report blocked checks. No unrelated
Go, Lambda, LocalStack, ARM CI, promotion, or operational project is a prerequisite
solely for this change. Run broad rewriting hooks only in a protected clean
checkout in a shared tree.

### Evidence limits

Earlier draft evidence is historical, not validation of the reduced implementation. Rerun affected tests and the usable
image build after source changes. A local build does not prove ARM, deployed
Mintmaker, cluster compatibility, staging, or production behavior. Report gaps
without turning deployment, publication, AWS/HCP changes, or investigation
creation into prerequisites for preparing this PR; those need separate approval.
