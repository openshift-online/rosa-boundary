# ROSA Boundary

ROSA Boundary runs short-lived SRE sessions in reusable investigation workspaces
on AWS Fargate. The `rosa-boundary` CLI uses your OIDC identity to start and
access sessions.

## Getting started

- **Use Boundary:** Follow the [user access guide](docs/runbooks/user-access-guide.md)
  to request access, build the CLI, and sign in. Then follow the
  [investigation workflow](docs/runbooks/investigation-workflow.md) to start a
  session, verify audit evidence, and close the investigation.
- **Contribute:** Start with [CONTRIBUTING.md](CONTRIBUTING.md) for workstation
  setup, testing, and PRs. To build the task container, use the
  [Boundary image build procedure](docs/runbooks/contributor-local-setup.md#build-the-boundary-image).
- **Operate Boundary:** Use the [deployment and operations runbooks](docs/README.md#runbooks)
  for staging delivery, personal dev deployment, readiness checks, and audit access.

## Reference

Use `rosa-boundary --help` and command-specific `--help` for the syntax supported
by your installed CLI. Use the [docs index](docs/README.md) for maintained
procedures and [OpenWiki](openwiki/quickstart.md) for an implementation guide
that links back to current source and tests.

[Trusted Actions](components/trusted-actions/README.md) lives in this repository
but has its own Go module, container image, and Terraform deployment. See the
[current monorepo layout](openwiki/architecture/monorepo-and-trusted-actions.md)
and [migration record](docs/trusted-actions-monorepo-migration.md).
