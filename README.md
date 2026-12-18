# ROSA Boundary

ROSA Boundary runs short-lived SRE sessions in reusable investigation workspaces
on AWS Fargate. The `rosa-boundary` CLI uses your OIDC identity to start and
access sessions.

## Getting started

Install SSM (AWS Session Manager Plugin):
```bash
# MacOS
brew install --cask session-manager-plugin

# Linux
curl "https://s3.amazonaws.com/session-manager-downloads/plugin/latest/linux_64bit/session-manager-plugin.rpm" -o session-manager-plugin.rpm
sudo dnf install -y ./session-manager-plugin.rpm
```

Install rosa-boundary CLI
```bash
# Backplane Tools
backplane-tools install rosa-boundary

# From the repo
make install-cli
```

Configure profiles:
```bash
# Internal URL
rosa-boundary config sync-profiles --url $URL

# Manual configuration
rosa-boundary config init
```

Start and join a session:
```bash
rosa-boundary session create "$CLUSTER_ID"
```

Within the session, run trusted-actions:
```bash
$ rta action list
$ rta action describe <action>
$ rta action run <action>
```

### Further steps
- **Use Boundary:** Follow the [user access guide](docs/runbooks/user-access-guide.md)
  to request access, build the CLI, and sign in. Then follow the
  [investigation workflow](docs/runbooks/investigation-workflow.md) to start a
  session, verify audit evidence, and close the investigation.
- **Operate Boundary:** Use the [deployment and operations runbooks](docs/README.md#runbooks)
  for staging delivery, personal dev deployment, readiness checks, and audit access.

## Contributing
- **Contribute:** Start with [CONTRIBUTING.md](CONTRIBUTING.md) for workstation
  setup, testing, and PRs. To build the task container, use the
  [Boundary image build procedure](docs/runbooks/contributor-local-setup.md#build-the-boundary-image).

## Reference

Use `rosa-boundary --help` and command-specific `--help` for the syntax supported
by your installed CLI. Root help tells AI agents when to run
`rosa-boundary skill` and read the reusable instructions into context. The
command prints a standalone Markdown skill with YAML frontmatter to stdout by
default. It works without authentication or a deployment profile and does not
change agent configuration.

To install the skill for a project, run this from the project directory:

```bash
rosa-boundary skill --install
```

`--install` creates `.agents/skills/rosa-boundary/SKILL.md` relative to the
current directory. It creates missing parent directories, does not overwrite
an existing skill, and does not look up a global install location. The
destination filesystem must support hard links so the command can publish the
complete file without overwriting. For a custom destination, redirect stdout
with `rosa-boundary skill > ./boundary-skill.md`.

Use the [docs index](docs/README.md) for maintained
procedures and [OpenWiki](openwiki/quickstart.md) for an implementation guide
that links back to current source and tests.

[Trusted Actions](components/trusted-actions/README.md) lives in this repository
but has its own Go module, container image, and Terraform deployment. See the
[current monorepo layout](openwiki/architecture/monorepo-and-trusted-actions.md)
and [migration record](docs/trusted-actions-monorepo-migration.md).
