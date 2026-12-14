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

To run the server locally, follow [Running locally](DEVELOPMENT.md#running-locally). For deployed environments, see the [Trusted Actions deployment guide](docs/deployment.md).

## Develop and operate

- [Architecture and design constraints](ARCHITECTURE.md) · [Generated architecture reference](../../openwiki/architecture/trusted-actions-overview.md)
- [OpenAPI source](openapi/openapi.yaml) · [Generated API reference](../../openwiki/integrations/trusted-actions-api.md)
- [Development setup](DEVELOPMENT.md) · [Author an action](docs/adding-a-trusted-action.md) · [Testing](TESTING.md) · [`make help` targets](Makefile)

The API is still in development and may change.
