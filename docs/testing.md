# ROSA-Boundary Testing

From the repository root, run the quick CLI check:

```bash
make test-cli
```

For broader local validation, [configure and start LocalStack Pro](runbooks/contributor-local-setup.md#2-request-localstack-access) first. It must already be running:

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
both-architecture workspace-image and Lambda image builds. Findings validation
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
[executor-dependent tests](../tests/localstack/README.md#prow-ci) can skip.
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
| `make test-lambda` | All three Lambda unit suites; use the individual `test-lambda-*` targets in the [Makefile](../Makefile) for one Lambda. Handlers and tests are co-located under [`lambda/`](../lambda/), with AWS clients mocked. |
| `make test-shell` | [Bats runtime tests](../tests/shell/) and LocalStack [Compose](../tests/localstack/compose.bats) and [CI startup](../tests/localstack/ci-run.bats) regressions; no running containers, license, AWS credentials, or AWS region needed. |
| `make test-github-dl` | Build-helper unit and contract tests under [`build/`](../build/); creates a temporary Python venv and downloads test dependencies. |
| `make test` | Go coverage plus the Lambda, build-helper and Bats suites. |
| `make check` | `make test`, lint (including strict ShellCheck), Staticcheck, and pre-commit. Stops on failure. |
| `make pre-commit` | All [configured root hooks](../.pre-commit-config.yaml) via uv; may modify files. TA's secret scan and Go build are component-scoped; see [TA's testing guide](../components/trusted-actions/TESTING.md) for its separate lint and tests. |

When writing Go tests, use the standard `testing` package. See
[config tests](../internal/config/config_test.go) for table-driven subtests and
[Lambda client tests](../internal/lambda/client_test.go) for mocking the
`lambdaInvoker` interface instead of calling the AWS SDK.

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

## LocalStack integration tests

With LocalStack already running, omit slow ECS cases while iterating:

```bash
make test-localstack-fast
```

For the full integration selection **instead**, `make test-localstack` starts
LocalStack and normally tears it down, removing Compose-managed volumes. To
keep an existing stack running, use the [direct pytest example](../tests/localstack/README.md#python-environment-for-running-tests).
That guide also covers [prerequisites](../tests/localstack/README.md#prerequisites),
[starting and stopping a local stack](../tests/localstack/README.md#quick-start),
[test organization and markers](../tests/localstack/README.md#test-organization),
and [troubleshooting](../tests/localstack/README.md#troubleshooting). Use
`make localstack-ready` to diagnose service readiness. Make integration entry
points and the broad runner check before launching pytest; direct pytest
fixtures fail dependent tests if readiness is lost.

LocalStack covers emulated APIs and source/policy contracts. Selected
[CLI fixtures](../tests/localstack/README.md#pytest-fixtures-conftestpy) build
the test-only `localstack` binary with loopback-only STS/ECS/EFS overrides and
use synthetic identity, not your SSO cache. The investigation workflow cases
emulate resource creation; they do not invoke a deployed Lambda.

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
[prepared Prow environment](../tests/localstack/README.md#prow-ci), not the local
Compose workflow. It needs an exported `LOCALSTACK_AUTH_TOKEN` and an existing
writable `ARTIFACT_DIR`; it does not load `tests/localstack/.env`. For the
[reviewed Prow Lambda job](ci-cd.md#prow), use `make test-lambda-create-investigation`
locally to cover the create-investigation tests without running the reaper suites.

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

`make build` requests both amd64 and arm64; it is not necessary to enable ARM
for this change. The earlier draft identified an amd64-only base digest and
rejected a mislabeled ARM build. Do not bypass the architecture guard or claim
ARM support; base-image and ARM enablement work are separate.

The verifier must enforce the six-tool contract. The existing Make
target resolves the supplied image reference to an immutable local image ID and
runs offline as `sre`, with a read-only filesystem, dropped capabilities, and no
credentials. It mounts the helpers and Containerfile read-only, overrides the
entrypoint, and does not test investigation or audit behavior.

## Trusted Actions CLI Installation Acceptance

The Boundary image builds `rta` from the nested TA module, not a released
binary or the TA server image. `make test-github-dl` also collects its build,
pipeline/provenance and final-image verifier contracts under `build/`.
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

Keep existing architecture guards: a Go cross-build alone does not prove an
arm64 Boundary image is supported. These checks make no API requests and do not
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
musl builds are updated manually and are not in the six-tool inventory. The
2026-11-17 release lookup recorded `fd` 10.5.2 and ripgrep 15.2.0; these are
historical observations, not a source for current pins. Update the fd version
and both GitHub-published asset hashes together. The final-image probe checks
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
