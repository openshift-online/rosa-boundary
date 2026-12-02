---
type: runtime
title: Container image and task runtime
description: Explains the multi-architecture image build and the Fargate container's initialization, privilege boundary, optional kube-proxy, and the bounded, best-effort audit-sync shutdown watchdog.
tags: [container, build, runtime, fargate, multi-architecture]
sources:
  - id: openwiki-source-0c8fbb0cb792daa3e3dfb497
    resource: repo://build/sre_tools.py
  - id: openwiki-source-d2ae434eb1428f3dfb4125f1
    resource: repo://build/verify_sre_tools.py
  - id: openwiki-source-8ea12a05c67ed54e49e49437
    resource: repo://Containerfile
  - id: openwiki-source-f1bd1e0a9201f149b775a09c
    resource: repo://deploy/regional/ecs.tf
  - id: openwiki-source-d176128a85129af793772942
    resource: repo://deploy/regional/lambda-create-investigation.tf
  - id: openwiki-source-b1c5e619d9ef5b51db452442
    resource: repo://deploy/regional/Makefile
  - id: openwiki-source-a055ff9a3fcbd2c0a0fc4ee2
    resource: repo://deploy/regional/variables.tf
  - id: openwiki-source-1724e81afde1a8458f94c1d4
    resource: repo://docs/runbooks/bedrock-model-access.md
  - id: openwiki-source-7f16d584a88188947188b888
    resource: repo://docs/runbooks/seed-dev-content.md
  - id: openwiki-source-527b127f4d59725c0085dfbf
    resource: repo://docs/staging-deployment.md
  - id: openwiki-source-e9906b078522ed0a08c64ff1
    resource: repo://entrypoint.sh
  - id: openwiki-source-81722021d767635aca673ab8
    resource: repo://hcp-terraform/rosa-boundary/main.tf
  - id: openwiki-source-ded7ace1e37f1ab771ccaf0b
    resource: repo://lambda/create-investigation/Containerfile
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-6c9f901a7d367d4339f0d8d1
    resource: repo://tests/shell/skill-sync.bats
  - id: openwiki-source-f308bdb3354c19fc9e788969
    resource: repo://utils/rosa-boundary-agent-defaults.py
  - id: openwiki-source-b0f7f81c1a17ef6effaafbe9
    resource: repo://utils/rosa-boundary-skill-sync.sh
generated: { by: "pi", at: "2026-12-02T07:53:42.433Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-02T07:53:42.433Z
---

# Container image and task runtime

The image built from `Containerfile` is the operator environment run by ECS Fargate for ephemeral SRE investigations. It is based on a digest-pinned UBI 9 image and built from separate tool/download stages; only the production `final` stage is shipped. The final image bundles the SRE command-line toolchain, several coding agents (Claude Code, OpenCode, the Codex CLI, and pi), their search dependencies, tmux, shell setup, the OCM credential helper, a skill-reconciliation helper, and the entrypoint. As the `Containerfile`'s own header documents, SREs connect to a running task via SSM/ECS Exec as the non-root `sre` user, never as root; the entrypoint itself stays root only for the privileged setup it needs and then drops the requested workload to `sre` (see [Container startup and workload](#container-startup-and-workload)).

## Build and multi-architecture image layout

The root Makefile's `build-amd64` and `build-arm64` targets each invoke `podman build` with `--platform linux/amd64` / `linux/arm64` against the root `Containerfile`, forwarding GitHub credentials as build secrets (`GITHUB_TOKEN` and the three `GITHUB_APP_*` values) only when those environment variables are set. The `manifest` target depends on `build` (both architecture builds) and then uses `podman manifest create`/`add` to combine the two per-architecture tags (`rosa-boundary:latest-amd64`, `rosa-boundary:latest-arm64`) into one manifest list; `all` runs `build` followed by `manifest`. `verify-image-tools` separately runs the already-built image's own filesystem, unprivileged and network-isolated, through the embedded tool-inventory check rather than rebuilding anything.

The Containerfile pins its UBI 9 base image by digest (`ARG BASE_IMAGE=registry.access.redhat.com/ubi9/ubi@sha256:...`), a pin that Renovate keeps current rather than tracking a floating tag, and defines ten stages: `tools-base`, `sre-tools`, `claude-builder`, `opencode-builder`, `codex-builder`, `pi-builder`, `search-builder`, `tmux-builder`, `rta-builder`, and a `final` production stage that alone is shipped. `tools-base` installs `github_dl` (`build/github_dl.py`) and `platform_convert` (`build/platforms.sh`) and asserts that `TARGETARCH` matches what `platform_convert` reports for the architecture Podman actually built for, failing the build rather than mislabeling a host-architecture binary. Per the Containerfile's own header comment, `sre-tools` and the four coding-agent builders (`claude-builder`, `opencode-builder`, `codex-builder`, `pi-builder`) all depend on `tools-base`; `search-builder` also derives from `tools-base`; `tmux-builder` depends solely on `BASE_IMAGE`; and `rta-builder` depends on neither, instead starting `FROM` its own digest-pinned Red Hat Go build image (`registry.access.redhat.com/hi/go:<version>@sha256:...`, tracked and bumped independently of `BASE_IMAGE`). With BuildKit or `podman build --layers`, stages 2 through 9 therefore run in parallel once their respective dependencies complete, instead of strictly serializing all nine non-`final` stages.

Trusted Actions is a separate component under `components/trusted-actions/`. Its **server image** uses that component's own [`Containerfile`](../../components/trusted-actions/Containerfile) and [`Makefile`](../../components/trusted-actions/Makefile); the root Boundary build does not build or ship the server. The root image separately bundles only the `rta` HTTP client from the same module in `rta-builder`. See the [Trusted Actions API](../integrations/trusted-actions-api.md) and [deployment guide](../infrastructure/trusted-actions-deployment.md) for the server/client and deployment boundaries.

### Create-investigation Lambda packaging

The create-investigation Lambda is another separate artifact: [`lambda/create-investigation/Containerfile`](../../lambda/create-investigation/Containerfile) builds a UBI 9 Minimal/Python 3.11 image with `awslambdaric`, not the Boundary ECS image or the Trusted Actions server image.

`lambda_package_type` in the regional Terraform defaults to `Zip`. The local regional Makefile's `apply` target runs `build-lambda` before Terraform, and the ZIP-mode `archive_file` packages the handler source and dependencies. Image mode uses the Lambda-specific Containerfile and an immutable 40-character commit-SHA tag in the account's regional ECR repository. The checked-in HCP workspace map declares `Image` and commit-SHA pins for its regional workspaces; these are Git declarations, not evidence of effective live HCP settings or a deployed image. See the [regional Lambda packaging and image safety guide](../../deploy/regional/README.md#lambda-packaging-and-image-safety) and the [staging image-delivery procedure](../../docs/staging-deployment.md#container-image-updates).

## Tool installation and verification

The `sre-tools` stage installs `ocm`, `ocm-backplane`, `osdctl`, `yq`, `oc`, and the AWS CLI, each via a pinned `ARG …_VERSION` consumed by `build/sre_tools.py`, a fixed-source installer kept separate from `github_dl`'s own verification path. The build secrets mounted into each `sre_tools.py` invocation feed straight through to `github_dl`, which prefers a GitHub App token when the three app secrets are present and otherwise falls back to the bare `GITHUB_TOKEN`. For the four GitHub-hosted CLIs (`ocm`, `ocm-backplane`, `osdctl`, `yq`), `sre_tools.py` shells out to `github_dl download --exact_asset <arch-specific-name>` so GitHub credentials and checksum verification stay in `github_dl`; `aws` and `oc` are fetched directly instead: the AWS CLI verifies its detached publisher signature against a pinned signer fingerprint, while the OpenShift client release verifies a GPG-signed checksum manifest fetched from `mirror.openshift.com` against a separate pinned Red Hat signer fingerprint before hashing the downloaded archive. Every tool install is followed by a separate `--network=none --validate-installed` run of `sre_tools.py` that re-derives the installed binary's actual version and architecture from its own output and compares them against the pinned, recorded values, so verification never shares a build step with network access; the stage ends by running `build/verify_sre_tools.py combine` to merge the six per-tool inventory records into one `/opt/tool-versions.json`.

Four independent builder stages add coding agents under the same pinned, checksum-verified contract: `claude-builder` downloads Claude Code via `github_dl download --checksum_file SHASUMS256.txt`; `opencode-builder` downloads OpenCode via `github_dl` against an exact, architecture-specific asset name and a `SHA256SUMS` checksum file (selecting the glibc build, never the `-musl`/`-baseline`/desktop variants also published); `codex-builder` downloads the OpenAI Codex CLI's canonical package archive against a `codex-package_SHA256SUMS` manifest — the only Linux Codex artifact covered by a published SHA256 list, since the bare binary ships only a Sigstore bundle and the DotSlash descriptor uses blake3; and `pi-builder` downloads the pi coding agent via `github_dl` against a `SHA256SUMS` file. In every case `github_dl` resolves the matching checksum record for the exact requested asset and hashes the downloaded bytes before accepting them, and no downloaded tool ever runs while GitHub secrets are still mounted. `search-builder` (also `tools-base`-derived) adds `fd` and `ripgrep`, which pi needs from `PATH`: `fd` has no published checksum asset upstream, so its two architecture-specific SHA256 digests are hard-coded constants in the Containerfile that must be updated together with its version; `ripgrep` is verified against its own published checksum file. `tmux-builder` is independent of `tools-base`: it downloads a pinned tmux source tarball, checks it against a hard-coded SHA256 before extracting it, and builds tmux from source (against UBI 9's own `libevent`/`ncurses` packages) because UBI 9's repositories do not carry a tmux package itself.

`rta-builder` is the only stage that compiles anything, and the only one that is not a download: it builds the `rta` CLI from the nested `components/trusted-actions` Go module in this exact checkout, using the digest-pinned `hi/go` image described above rather than `BASE_IMAGE`/`tools-base`. The stage sets `WORKDIR /src/trusted-actions`, `GOTOOLCHAIN=local`, and `CGO_ENABLED=0`, and asserts `go env GOARCH` equals `TARGETARCH` before building — the same cross-arch safety net `tools-base` applies via `platform_convert`. It copies only `components/trusted-actions/go.mod`/`go.sum` and runs `go mod download` before copying the `cmd/rta/`, `internal/`, and `VERSION` application sources, so a dependency-only change invalidates a different build layer than an application-code change; the subsequent build then runs `go build -mod=readonly -trimpath` with `-ldflags="-s -w -X .../internal/rta.Version=<VERSION file contents> -X .../internal/rta.Commit=${RTA_COMMIT} -X .../internal/rta.BuildDate=${RTA_BUILD_DATE}"` — `-mod=readonly` rejects any dependency that disagrees with the already-downloaded `go.sum`-pinned modules rather than silently re-resolving them, `-trimpath` keeps local filesystem build paths out of the binary, and `-s -w` strips debug symbols while the three `-X` flags inject the component's own `VERSION` file plus two build args, `RTA_COMMIT` and `RTA_BUILD_DATE`, that both default to `"unknown"` when the caller omits them. The root Makefile's `build-amd64`/`build-arm64` targets forward `RTA_COMMIT` as `git rev-parse HEAD` (with a `-dirty` suffix whenever the checkout is not clean) and `RTA_BUILD_DATE` as that commit's own author timestamp; the Containerfile's own comment notes that `.git` is deliberately excluded from the build context and that Konflux instead supplies the resolved clone commit for CI-built images. Only the resulting static `/out/rta` executable is copied into `final` (`COPY --chmod=0755 --from=rta-builder /out/rta /usr/local/bin/rta`); the Go compiler, module cache, and Trusted Actions source are never present in the shipped image.

The `final` stage starts `FROM ${BASE_IMAGE}` again (the same digest-pinned UBI 9 base as `tools-base`) and immediately re-declares `ARG RTA_COMMIT=unknown` to set the image's `org.opencontainers.image.revision` OCI label, so the published image's own metadata records the same commit value baked into the `rta` binary's version output. It installs runtime packages via `dnf` (`alternatives`, `bash-completion`, `bind-utils`, `findutils`, `git`, `gzip`, `jq`, `openssl`, `procps-ng`, `python3`/`python3-pip`, `rsync`, `sudo`, `tar`, `unzip`, `util-linux`, `vim-enhanced`, `wget`, and `xz`), then copies only the selected outputs from `sre-tools` (including the combined `tool-versions.json`), the four coding-agent builders, `search-builder`, `tmux-builder`, and the same-checkout `rta` binary from `rta-builder` — never the builder stages' secrets or verification tooling — registers only the AWS CLI through `alternatives` (not `oc`), symlinks each coding agent's binary into `/usr/local/bin`, generates shell completions for `ocm`/`ocm-backplane`/`oc`/`osdctl`, creates the non-root `sre` user with passwordless `sudo`, and copies `skel/sre/` to `/etc/skel-sre` for the entrypoint to seed `/home/sre` at first run. It also installs the OCM credential helper, the skill-sync helper, an agent-defaults helper, and `entrypoint.sh`, and sets the image-level `HOME=/home/sre` used by ECS Exec sessions. A final `--network=none`, bind-mounted `RUN` runs `build/verify_sre_tools.py runtime --containerfile ... --rta-version-file ... --rta-commit "${RTA_COMMIT}"` as `sre` to re-verify the shipped filesystem offline — ELF architecture, pinned versions and signer identities for the six SRE tools, offline `--version` probes for the four coding agents and the two search tools, a static-ELF and build-metadata check on `rta` itself (confirming `rta version -o json` reports the expected version, `linux/<arch>` platform, a commit matching `RTA_COMMIT`, and a non-empty build date, and that no Go toolchain, module cache, or Trusted Actions source tree remains on disk), and the absence of removed tools or elevated-mode files — before the image is tagged; `ENTRYPOINT`/`CMD` then wire the image to `entrypoint.sh` with a default command of `sleep infinity`.

## Container startup and workload

The entrypoint's `main()` overrides `HOME=/root` for the privileged setup phase, so root-owned operations (chown, the eventual S3 sync) never create root-owned files under the persistent, EFS-backed `/home/sre`; ECS Exec sessions still inherit the image-level `HOME=/home/sre`. Before any credential mount is touched, `main()` installs an early `TERM`/`INT`/`HUP` trap that simply logs `reason=interrupted_mount_setup` and exits 1 — a signal during this narrow window aborts cleanly without attempting an upload, since nothing durable has been prepared yet. Mount preparation and the eventual workload are each run through `startup_step`, a small helper that backgrounds one function as `CHILD_PID`, waits for it, and clears `CHILD_PID` again; this keeps PID 1 in an interruptible `wait` even if a setup step blocks on EFS.

`verify_credential_mounts` checks that `/home/sre/.config/ocm` and `/home/sre/.kube` are each a task-scoped mount point and not backed by an `nfs*` filesystem, failing closed with a descriptive error if either check fails; `initialize_credential_mounts` then creates both directories with `sre:sre` ownership and mode `0700`. These two steps are kept as separate functions because `HOME` and `~` resolve to `/root` while the entrypoint itself runs privileged, so the Fargate-mounted paths under `/home/sre` must be named explicitly. Once both steps succeed, `main()` swaps in the real shutdown handling — `trap cleanup TERM INT HUP` and `trap 'cleanup $?' EXIT` — so every later exit path, signaled or not, now runs the same cleanup sequence described below.

`main()` then runs `prepare_home` (through `startup_step`), which writes a localhost kubeconfig when `KUBE_PROXY_PORT` is set (so `oc`/`kubectl` target an enabled kube-proxy sidecar) and copies `/etc/skel-sre` into `/home/sre` without overwriting existing user files (`cp -rn`, idempotent on later runs). It then starts the [optional skill reconciler](#managed-skill-reconciliation).

If Bedrock is enabled (`CLAUDE_CODE_USE_BEDROCK`, default on), `main()` auto-detects `AWS_REGION` from the ECS task metadata's task ARN when `AWS_REGION` is unset, falling back to `us-east-1` if detection fails or times out (bounded by `METADATA_SECONDS`, 3s). `configure_agent_defaults` then seeds credential-free agent settings as `sre` via the bundled `rosa-boundary-agent-defaults.py` helper whenever Bedrock is selected (`BOUNDARY_AI_USE_BEDROCK`, defaulting to `CLAUDE_CODE_USE_BEDROCK`); a failure in this optional helper only warns and lets startup continue. `main()` also warns if no S3 audit destination is configured and prints an informational `TASK_TIMEOUT` notice (enforcement itself lives outside the entrypoint, in a periodic reaper Lambda). Finally, `main()` backgrounds the requested command (default `sleep infinity`) as `sre` via `runuser -u sre -- "${@:-sleep infinity}" &`, records its PID as `CHILD_PID`, and blocks on `wait "$CHILD_PID"` so the root shell stays alive to handle signals; when the child exits, `main()` calls `cleanup` with the workload's exit code.

<!-- openwiki: mermaid parse failed and this diagram was converted to a text fence so it does not break rendering. Fix the diagram source and restore the mermaid fence. Parser error: Heuristic: a semicolon inside a label breaks rendering; rephrase the label. -->
```text
flowchart TD
    Start["main starts as root; HOME is root"]
    TrapEarly["early signal trap during mount setup"]
    VerifyMounts["verify task-scoped credential mounts"]
    FailClosed["missing or EFS-backed mount: exit before workload"]
    InitMounts["initialize credential mount directories"]
    ArmCleanup["arm cleanup for signals and normal exit"]
    PrepareHome["prepare home and seed skeleton"]
    StartReconciler["start optional skill reconciler"]
    Bedrock["detect Region and configure optional agent defaults"]
    DropPriv["launch requested command as sre"]
    WaitChild["root waits for workload child"]
    Cleanup["cleanup signals managed writers"]
    AwaitWriters["briefly wait for workload and helper"]
    Watchdog["bounded shutdown watchdog"]
    SyncS3["best-effort S3 sync"]
    Report["write report with unverified status"]
    ExitFinal["exit with workload code, else sync result"]

    Start --> TrapEarly --> VerifyMounts
    VerifyMounts -- fail --> FailClosed
    VerifyMounts -- pass --> InitMounts --> ArmCleanup --> PrepareHome --> StartReconciler --> Bedrock --> DropPriv --> WaitChild
    WaitChild -- normal exit or signal --> Cleanup --> AwaitWriters --> Watchdog --> SyncS3 --> Report --> ExitFinal
```
*Entrypoint control flow: normal workload exit and trapped signals converge on the same bounded cleanup and explicitly unverified S3 sync.*

The ECS task definition sets `AWS_REGION` directly for ECS Exec and supplies
`ANTHROPIC_MODEL` from the shared Claude profile plus a separate
`BOUNDARY_CODEX_BEDROCK_MODEL` for Codex. The initializer prefers `AWS_REGION`,
then `AWS_DEFAULT_REGION`, then `us-east-1` (pi uses its AWS SDK region chain).
It seeds missing pi and OpenCode settings from `ANTHROPIC_MODEL` and configures
the native `amazon-bedrock-runtime` provider for Codex only when its separate
Responses-compatible model is set. With `BOUNDARY_AI_USE_BEDROCK` unset or
empty, seeding follows `CLAUDE_CODE_USE_BEDROCK` (default on); explicit `1`
enables seeding independently of the Claude switch. The helper uses an atomic
no-overwrite link from a mode-0600 temporary file, preserves existing settings
including OpenCode JSONC, and warns on missing model settings or per-agent
filesystem errors. These are credential-free startup defaults, not enforced
providers or proof of a live Bedrock response. See the [Bedrock access guide](../../docs/runbooks/bedrock-model-access.md#reusing-an-existing-investigation-home)
for using a persistent home and the [regional runtime reference](../infrastructure/regional-runtime.md#bedrock-access-and-approved-models)
for access policy.

## Managed skill reconciliation

After home setup, the entrypoint starts `runuser` with an explicit `HOME=/home/sre` to run the Bash helper as `sre`, independently of workload startup and interactive shells. It starts when `BOUNDARY_SKILLS_ENABLED` is unset, empty, or `1` and the helper is readable. The helper expects the default `/opt/rosa-content/rosa-claude-plugins` [mount path](../infrastructure/regional-runtime.md#published-content-storage); changing the configured S3 prefix does not reconfigure that lookup. `BOUNDARY_SKILL_RECONCILE_INTERVAL` defaults to 60 seconds and accepts an integer from 5 through 86400. Invalid configuration exits only the helper; it is not restarted automatically.

Each pass scans `<collection>/skills/<skill>/SKILL.md` without following symlinks at those four levels. A manifest is not needed. It maintains absolute whole-directory links named `boundary--<collection>--<skill>` in both `~/.claude/skills/` and `~/.agents/skills/`. There is no staging copy or rsync; links expose edits once visible through S3 Files and preserve relative assets and scripts. Only namespaced links pointing below the content root both literally and after normalization count as managed, even if they dangle. It warns and preserves conflicts. A missing or inaccessible source preserves links; a readable empty source removes stale managed links. If a link update fails, stale cleanup for that destination is skipped without rolling back earlier updates. Listings and mutations are not atomic.

Both destinations share a nonblocking per-home `~/.boundary-skills.lock`, outside the discovery roots. The helper rejects symlinked lock files, discovery roots and skills directories. A failed destination does not block the other; failures warn and retry on later passes. Tasks sharing the EFS home must see the same source tree; the lock does not reconcile different snapshots or concurrent user edits. The [personal-dev runbook](../../docs/runbooks/seed-dev-content.md#managed-skills-troubleshooting-and-client-discovery) covers the old lock migration, conflicts, and actual client discovery and reload. The helper neither validates published instructions nor grants additional AWS permissions.

On shutdown the helper trap interrupts its background sleep. There is no per-operation filesystem timeout in the helper; the entrypoint allows only a bounded writer grace before audit sync. With `--no-follow-symlinks`, audit sync does not copy published targets into escrow.

Focused local checks: [skill-sync Bats tests](../../tests/shell/skill-sync.bats) (use GNU utilities), `shellcheck entrypoint.sh utils/rosa-boundary-skill-sync.sh`, and `make test-github-dl` for existing build contracts. These do not exercise live EFS locking, S3 Files propagation or client discovery.

## Shutdown and the audit-sync watchdog

`entrypoint.sh` defines its shutdown time budget as four named constants at the top of the file: `SHUTDOWN_SECONDS=105` bounds the entire cleanup sequence, `KILL_GRACE_SECONDS=2` is the forced-kill grace `timeout --kill-after` applies if that bound is exceeded, `MAX_SYNC_SECONDS=85` caps the `aws s3 sync` transfer itself, and `METADATA_SECONDS=3` bounds each ECS task-metadata lookup. The file's own comment documents the arithmetic: 105s plus a 2s forced kill plus up to 3s of startup metadata lookup leaves roughly 10s of margin inside the regional task definition's 120s `stopTimeout`, with the writer grace (3s), metadata (3s), transfer (85s + 2s kill-after) and report upload (6s + 2s kill-after) all running inside that outer watchdog.

`cleanup()` is the single function invoked both by the `TERM`/`INT`/`HUP` trap and by the `EXIT` trap at the end of `main()`, so the same sequence runs whether the workload exited on its own or the task was signaled. On entry it immediately re-arms `TERM`/`INT`/`HUP` to a no-op and disarms its own `EXIT` trap, so a repeated signal during shutdown cannot re-enter `cleanup` or escape the function uncontrolled. It then signals the managed writers before attempting any transfer: if `CHILD_PID` is still set it sends the workload `SIGTERM`, and `stop_skill_reconciler` sends `SIGTERM` to the skill-sync helper's `runuser` supervisor (which forwards it to the Bash child) and clears `SKILL_RECONCILER_PID`. `await_writers` then polls for up to roughly three seconds (30 iterations of a 0.1s sleep) for both the child and the helper to actually exit — this is a short flush grace, explicitly not a fence against surviving descendants, concurrent ECS Exec sessions, or other tasks still writing to the same EFS-backed home. Once that grace elapses (or both writers exit early), `cleanup` runs `await_writers` and `sync_to_s3` together inside one `timeout --kill-after="$KILL_GRACE_SECONDS" "$SHUTDOWN_SECONDS" bash -c ...` invocation, so a sync that hangs past the outer budget is killed rather than blocking the container's exit indefinitely; a nonzero result from that outer timeout is logged as `audit_sync result=unverified shutdown_rc=<rc>`. `cleanup` finally exits with the workload's own nonzero exit code when there was one, or with the transfer's result code otherwise.

`sync_to_s3` first generates a fresh per-attempt UUID and resolves the ECS task ID from `ECS_CONTAINER_METADATA_URI_V4` (bounded by `METADATA_SECONDS`); if the task ID is not a 32-character hex string or `INVESTIGATION_ID` is not set to an acceptable value, it logs `reason=missing_correlation` and returns without ever invoking `aws`. It then resolves a destination from an explicit `S3_AUDIT_ESCROW` or builds one from `S3_AUDIT_BUCKET`/`CLUSTER_ID`/`INVESTIGATION_ID` plus the date and task ID; a missing destination logs `reason=missing_destination` and likewise skips the upload. The actual object path always includes `attempts/<uuid>/workspace/`, so every shutdown attempt gets a fresh prefix rather than overwriting a previous one. The transfer itself runs as `timeout --foreground --kill-after=2 "$(sync_seconds)" aws s3 sync /home/sre "$dest" --exclude ".config/ocm/*" --exclude ".kube/*" --no-follow-symlinks --quiet`, where `sync_seconds` honors an operator-supplied `SYNC_TIMEOUT` only when it is a small positive integer at or under `MAX_SYNC_SECONDS` (85), otherwise falling back to 85 outright — so a misconfigured or malicious `SYNC_TIMEOUT` can never disable or exceed the bound. Regardless of the transfer's outcome, `sync_to_s3` always logs `audit_sync result=unverified transfer_rc=<rc> ...` and writes a `report.json` object (via a second, 6-second-bounded `aws s3 cp`) with `schema_version`, `investigation_id`, `task_id`, `attempt_id`, `workspace_uri`, `transfer_rc`, and `status: "unverified"`. The `status` field is unconditionally `"unverified"`, never `"verified"` or similar, because other tasks and ECS Exec sessions can keep writing to the same `/home/sre` throughout the transfer window — the resulting S3 object and its `report.json` are evidence of a best-effort copy, not authoritative proof of the workspace's final state at close. If the `report.json` upload itself fails, `sync_to_s3` logs `reason=report_failed` and returns nonzero even though the data transfer may have succeeded.

The Terraform task definition can include a `kube-proxy` sidecar. It writes the cluster kubeconfig to temporary storage, starts `oc proxy` on loopback, and exposes a health check; the main container depends on that health check when the option is enabled. See [Regional runtime](../infrastructure/regional-runtime.md) for the task definition's stop-timeout configuration that this watchdog budget is designed to fit inside.

## Tests and operational linkage

The bats suite sources the entrypoint without running it, using stub `aws` and `curl` scripts to observe exactly what the real functions would invoke. It checks that `start_skill_reconciler` runs the helper as `sre` with an explicit `HOME` and can be disabled via `BOUNDARY_SKILLS_ENABLED`; that `configure_agent_defaults` runs as `sre` with explicit `HOME`, honors the `BOUNDARY_AI_USE_BEDROCK`/`CLAUDE_CODE_USE_BEDROCK` opt-out, and never aborts startup under `set -e` when the optional helper fails; that `verify_credential_mounts`/`initialize_credential_mounts` reject missing or EFS-backed overlays and otherwise prepare mode-`0700` directories owned by `sre`, with `main()` running verification strictly before initialization; and that both the explicit and auto-generated S3 destinations use a fresh `attempts/<uuid>/` path each run, retain the OCM/kubeconfig exclusions and symlink protections, and always produce a correlated, `status: "unverified"` report. Dedicated shutdown tests drive `cleanup` and `main` under real signals and a stalled `aws` stub: they confirm a `TERM` during mount setup exits before any upload is attempted; that a stalled sync still produces a `transfer_rc=124` timeout report rather than hanging; that shortening `SHUTDOWN_SECONDS` interrupts a blocked upload without ever reaching the `report.json` step; that a hard `SIGKILL` mid-upload leaves no report for that attempt while a retried attempt still succeeds; and that `SIGTERM`, `SIGINT`, and `SIGHUP` on a waiting entrypoint each allow exactly one final managed write and exactly one sync-plus-report pair. ECS task-definition source supplies the mount paths, stop timeout, Bedrock variables, and optional sidecar behavior consumed by the script.

## Related pages

- [System overview and boundaries](../architecture/system-overview.md) places the container within the CLI/Lambda/ECS request flow.
- [Regional runtime](../infrastructure/regional-runtime.md) covers the ECS task definition, EFS mounts, stop timeout, and kube-proxy sidecar that this entrypoint depends on.
- [ROSA Boundary auditing and logging flows](../operations/audit-and-logging.md) covers the S3 audit escrow alongside CloudWatch and CloudTrail evidence, and why the escrow is treated as unverified.
- [Investigation lifecycle](../workflows/investigation-lifecycle.md) covers how a task reaches this container and how it is torn down.
