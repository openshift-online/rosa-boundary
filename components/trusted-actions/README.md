# ROSA Trusted Actions

[![Prow Status](https://prow.ci.openshift.org/badge.svg?jobs=pull-ci-openshift-online-rosa-boundary-main-trusted-actions-make-test)](https://prow.ci.openshift.org/badge.svg?jobs=pull-ci-openshift-online-rosa-boundary-main-trusted-actions-make-test)

Trusted Actions is a role-gated API for running audited operations against ROSA clusters. It lives in this repository but has its own Go module, CLI, deployment, and state.

## Quick Start

Run commands in `components/trusted-actions/`. For a local CLI build, use the Go toolchain declared in [go.mod](go.mod):

```bash
go build ./cmd/rta
export RTA_SERVER=https://rta.example.com  # replace with your approved endpoint
ocm login
./rta action list
./rta action describe get
./rta action run get --cluster <id> --audit-reference-link OHSS-1234 --param resource=pods --param namespace=openshift-monitoring
```

`--audit-reference-link` (or `-l`) accepts a PagerDuty incident URL, a Jira ticket key, or another nonblank audit reference. The server records it without opening the link. API clients must send `audit_reference_link` instead of `jira`; use matching CLI and server versions.

The CLI waits for the result. To run several actions from one YAML file, see [`rta script run`](docs/rta-script.md). Use `rta --help` and `rta <command> --help` for options and output formats. For a prebuilt binary, use the [original repository's releases](https://github.com/openshift-online/rosa-trusted-actions/releases) until the monorepo release path is ready. Do not rely on the imported GoReleaser targets for local builds; see [contributor guidance](AGENTS.md#working-in-this-component).

### Follow runs for a cluster

```bash
./rta execution tail --cluster <id>
./rta execution tail --cluster <id> --since 1h -n 25 --no-follow
./rta execution tail --cluster <id> -n 0
```

Tail lists the ten most recently submitted runs by default, with their execution ID, action, creation time in UTC, and status. Set `--since` to an RFC3339 timestamp or a duration such as `1h` or `7d` to show all runs created at or after that cutoff. If you also set `-n` / `--lines`, only the newest N matching runs are shown; if fewer match, only those are shown. Without `--since`, `-n` overrides the default count of ten. Use `-n 0` to skip history and follow only new runs. `--no-follow` prints just the snapshot and exits. Follow polls the authenticated API every five seconds. It reports new runs and follows pending or running ones to completion, printing the available structured output once or the failure reason. If a successful run has no output, tail reports that and keeps following. Already finished runs in the initial listing are not downloaded; use `rta execution output <id>` to retrieve one on demand. Stop with Ctrl+C, or set `--timeout` to bound the follow session.

This is **best-effort polling**, not a lossless event feed or a live stdout stream. Concurrent changes can shift pages or make runs invisible behind the timestamp; restarting starts a fresh listing. Only runs shown in the initial listing and runs discovered afterward are tracked.

To run the server locally, follow [Running locally](DEVELOPMENT.md#running-locally). For deployed environments, see the [Trusted Actions deployment guide](docs/deployment.md).

## Restart a workload

The same roles that can request `delete` can request a restart of one Deployment in an allowed namespace:

```sh
rta action run rollout-restart --cluster <id> --audit-reference-link <ticket> --param namespace=<namespace> --param name=<name>
```

Use `--param resource=statefulsets` or `--param resource=daemonsets` for those controllers. Success means the pod template was patched, not that the rollout finished. Use the read-only `rta action run get` command printed in the result with the same cluster and audit reference. Repeat the read, not the restart. No kubeconfig is needed.

Match the pod template's `kubectl.kubernetes.io/restartedAt` annotation to the timestamp in the restart result. Wait for `status.observedGeneration` to catch up to `metadata.generation` before interpreting the counters. For a Deployment, the rollout is complete when `status.updatedReplicas`, `status.replicas`, and `status.availableReplicas` all equal `spec.replicas`. A `Progressing=False` condition with reason `ProgressDeadlineExceeded` means it stalled. A different restart timestamp means another change superseded this request.

DaemonSets report `updatedNumberScheduled` and `numberAvailable` against `desiredNumberScheduled`; StatefulSets report revision and replica counts. A paused Deployment, a partitioned StatefulSet, or an OnDelete strategy can intentionally leave pods unchanged.

## Develop and operate

- [Architecture and design constraints](ARCHITECTURE.md) · [Generated architecture reference](../../openwiki/architecture/trusted-actions-overview.md)
- [OpenAPI source](openapi/openapi.yaml) · [Generated API reference](../../openwiki/integrations/trusted-actions-api.md)
- [Development setup](DEVELOPMENT.md) · [Author an action](docs/adding-a-trusted-action.md) · [Testing](TESTING.md) · [`make help` targets](Makefile)

The API is still in development and may change.
