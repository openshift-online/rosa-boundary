# User Access Guide

## Overview

Use this guide to obtain group access, configure a deployment profile and sign in.
After login, follow the [investigation workflow](investigation-workflow.md) to
create, join and close a session and verify its audit evidence.

Replace all `<...>` placeholders with approved values before running commands;
angle brackets in a shell command are redirection operators, not literal syntax.

## Getting Access

The create-investigation Lambda checks membership in the deployment's `required_groups`. IAM role trust can impose additional OIDC claim or session-tag requirements *before* Lambda is invoked. Ask the deployment operator which access requirements apply.

### Red Hat EmployeeIDP (staging and shared deployments)

EmployeeIDP tokens carry group memberships as LDAP-synced realm roles under `realm_access.roles`. No Keycloak admin action is needed — membership is managed upstream:

1. **Identify the required group** — ask the deployment operator which group(s) are configured in `required_groups` (e.g., `ai-sd-sre`).
2. **Request membership** — group membership is managed via LDAP. Depending on the group, this is done through either:
   - **[app-interface](https://gitlab.cee.redhat.com/service/app-interface)** — for groups defined in app-interface role files (e.g., [sd-sre/roles/sre.yml](https://gitlab.cee.redhat.com/service/app-interface/-/blob/master/data/teams/sd-sre/roles/sre.yml)). Submit an MR adding your rover ID to the appropriate role.
   - **[Rover](https://rover.redhat.com)** — for standalone LDAP groups not managed through app-interface. Request group membership directly through rover.
3. **Verify** — after membership propagates, authenticate and try an approved investigation. An STS denial may indicate a trust/claim problem before Lambda; a Lambda 403 may indicate group or ABAC-claim authorization failure. Ask the operator to identify the failing stage.

### Personal dev deployments

A contributor-owned dev deployment points at an **existing approved** realm — shared, or self-managed elsewhere — rather than one this repository deploys. Ask its administrator to create your non-admin SRE user and assign the required role or group, and confirm the public client emits the configured group claim and the principal tag matching `abac_tag_key`. See step 1 of [personal-dev bootstrap](personal-dev-bootstrap.md) for the values to collect.

## Prerequisites

For session access you need group membership, the Boundary CLI and the AWS
Session Manager plugin (for joining a shell or configuring OCM credentials).
Boundary obtains temporary AWS credentials through OIDC; you do not need a
workstation AWS profile or the AWS CLI. Separate audit-inspection commands in
the workflow require the AWS CLI and an authorized audit-reader identity.

## One-Time Setup

### 1. Install session-manager-plugin

**macOS:**
```bash
brew install --cask session-manager-plugin
```

**Linux (x86_64 RPM):**
```bash
curl "https://s3.amazonaws.com/session-manager-downloads/plugin/latest/linux_64bit/session-manager-plugin.rpm" -o session-manager-plugin.rpm
sudo dnf install -y ./session-manager-plugin.rpm
```

**Verify:**
```bash
session-manager-plugin --version
```

For other platforms, see the [AWS installation instructions](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).

### 2. Build the rosa-boundary CLI

Install the Go version required by [the root Go module](../../go.mod).

```bash
# From the repo root
make build-cli

# Or install into the configured Go binary directory
make install-cli
```

### 3. Configure CLI

The CLI stores **named profiles** for Boundary deployments. Ask the operator for
the account and region. For example, a deployment named `rosa-boundary-stage`
uses project `rosa-boundary` and environment `stage`:

```bash
./bin/rosa-boundary config init --name stage-east \
  --account-id <account-id> --region <boundary-region> \
  --project rosa-boundary \
  --environment stage
./bin/rosa-boundary config list-profiles
./bin/rosa-boundary config get --profile stage-east
```

The example uses the browser. **For headless discovery**, add
`--use-device-code` to that same init command before running it. Open the URL
printed on stderr on another device, enter the code and approve the request.
Init uses and saves device mode only with an explicit true flag; otherwise it
saves `oidc_use_device_code: false`, regardless of environment or other profiles.

- **Discovery:** Init requests a fresh ID token (default: Red Hat SSO,
  `EmployeeIDP`, `rosa-boundary-sre`), assumes the derived invoker role and
  reads deployment settings from Lambda. For another issuer/client, pass
  `--keycloak-url`, `--realm` and `--client-id` to init.
- **Manual setup:** If discovery is unavailable, get the settings from the
  operator and use `config init --name <name> --auto-discover=false`. This
  saves the flow preference without logging in. Without terminal input, supply
  all required flags; see `config init --help`.
- **Old flat config:** Move the legacy file to a safe backup location before
  initializing profiles. Init rejects the old schema; it does not migrate it.
- **Verify the destination:** Compare the saved account, region, ECS cluster,
  role ARNs, Lambda and EFS filesystem with the operator's values. The first
  profile becomes active. Select another with `config use-profile <name>` or
  pass `--profile <name>` per command. No environment variable selects a
  profile. Both `config get` and the switch confirmation show saved settings,
  not runtime environment overrides.

### 4. Optional: save the OCM destination

Save it per deployment with `config init --name <name> --ocm-url staging`
alongside the other setup flags; interactive initialization also prompts for it.
For an existing named profile, add the non-secret `ocm_url` field to its entry in
`${XDG_CONFIG_HOME:-$HOME/.config}/rosa-boundary/config.yaml`:

```yaml
profiles:
  dev:
    # Keep the profile's existing deployment settings.
    ocm_url: https://api.stage.openshift.com
```

Approved aliases are `production`, `staging` and `integration`; approved
canonical URLs also work. Use the OCM environment matching the target cluster —
a Boundary profile named `dev` does not imply a particular OCM environment.
Inspect the saved value with `rosa-boundary --profile dev config get ocm_url`.
**Never put an OCM token in the profile.** URL precedence is documented in the
[CLI authentication model](../architecture/cli-authentication.md#flow-selection-and-headless-approvals).

## Daily Usage

### Step 1: Authenticate

```bash
./bin/rosa-boundary --profile stage-east login
```

By default this opens a browser for Keycloak PKCE authentication when a fresh
Boundary ID token is needed. With the saved device preference it instead shows a
URL and code on stderr and waits for human approval on another device. The token
is scoped to the issuer and client and cached under `${XDG_CACHE_HOME:-$HOME/.cache}/rosa-boundary/token-cache` and
reused until shortly before its actual expiry. `login --force` requests a fresh
token; ordinary commands can also request fresh approval after cache expiry or an
STS rejection, in the same flow, with no automatic browser fallback.

For ordinary commands, an explicit `--use-device-code=true|false` overrides
`ROSA_BOUNDARY_OIDC_USE_DEVICE_CODE`, then the profile preference, then the
browser default. This selects the flow for Boundary and, by default, OCM.
OCM requests its own access token, not the Boundary ID token. To override
only OCM, use `--ocm-auth-flow device|auth-code` on create or renewing join,
or `--auth-flow device|auth-code` on `session credentials configure ocm`.
Explicit `auth-code` needs a local callback.

Successful login confirms Boundary authentication, not permission to launch or
join a task. The profile selects the deployment, not the target ROSA cluster.
Follow your identity provider’s MFA and password policy, lock the workstation
when unattended, and never share cached tokens.

### Script-driven, human-approved login

Automation can surface approval challenges, but **cannot issue user credentials
unattended**: a human must approve each fresh device request. Pass `-o json` to
the **leaf command** whose result you want — another command may still see an
expired token or an STS retry. Human-readable approval guidance appears on
**stderr**; result JSON stays on **stdout**. Do not capture a device challenge
into a shared CI log or file.

The Python example below inherits its stdout (so existing result JSON is
unchanged), drains stderr **while the child runs**, and shows all diagnostics —
including both providers' challenges — only on the operator's private terminal.
It needs a controlling terminal (`/dev/tty`); it does not parse stderr or infer
success from approval. Save it as `approve_boundary.py` and run:

```bash
python3 approve_boundary.py ./bin/rosa-boundary --profile stage-east --use-device-code login --force -o json
```

Use it only with noninteractive commands, not an attached shell or setup that
needs terminal input.

```python
#!/usr/bin/env python3
import subprocess
import sys

if len(sys.argv) < 2:
    sys.exit("Pass a noninteractive rosa-boundary command")

with open("/dev/tty", "w", encoding="utf-8") as terminal:
    child = subprocess.Popen(
        sys.argv[1:], stdin=subprocess.DEVNULL, stdout=sys.stdout,
        stderr=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1,
    )
    for line in child.stderr:
        terminal.write(line)
        terminal.flush()  # Show approval guidance before the child finishes.
    sys.exit(child.wait())  # Check exit status before acting on stdout results.
```

A cached Boundary token can still be followed by a fresh Boundary challenge on
STS rejection, and OCM approval can follow in the same command, so expect **two
separate human approvals** when both providers need fresh authentication. The
process can fail after either approval. Treat the short-lived URL and code as
sensitive operational information; never pass them in arguments, store them in
logs, or print tokens, and do not retry denied or expired requests indefinitely.
The full JSON result contract is in the
[authentication model](../architecture/cli-authentication.md#human-approved-authentication-and-json-output).

## After sign-in

Start at [Phase 1 of the investigation workflow](investigation-workflow.md#phase-1-authenticate)
to set `PROFILE`, `CLUSTER_ID` and `INV_ID` before creating a session.
If OCM authorization fails after launch, keep the reported Boundary session ID:
the task can still be running. Follow the workflow's
[retry and cleanup guidance](investigation-workflow.md#expected-results-and-warnings).

For concurrent investigations, use separate tmux windows (Ctrl-b then c to
create a window; Ctrl-b then n or p to switch). Use `investigation list` and `session list` with the
intended profile; join the appropriate session in each window.

## Troubleshooting

- **OIDC login fails:** Check the profile's issuer and client, then run
  `./bin/rosa-boundary --profile stage-east login --force`. On a headless
  host check the effective Boundary and OCM flows. If a code expires or is
  denied, resolve the cause before requesting another. Contact the identity
  team for sign-in or group membership issues.
- **Login succeeds but role assumption fails:** Confirm the deployment and
  invoker role ARN with the operator. Ask them to check IAM trust and the
  required token claims; a fresh login alone does not change authorization.
- **Lambda denies creation:** Distinguish an IAM denial invoking the function
  from a 403 returned by the function. For a 403, check
  [group membership](#getting-access) and the deployment's ABAC claim.

### "AccessDenied" when executing ECS Exec

ECS Exec is ABAC-scoped by the deployment's configured tag key (for example, `uuid`), not necessarily by username. An operator with permission to inspect tasks can check the tags:

```bash
# Check task tags
aws ecs describe-tasks \
  --region <boundary-region> --cluster <ecs-cluster> \
  --tasks <task-arn> \
  --include TAGS \
  --query 'tasks[0].tags'
```

Compare the task's configured ABAC tag with the identity provider's session tag; `aws sts get-caller-identity` on your workstation does not show the CLI's OIDC-assumed role session tags.

For missing or stopped tasks and Exec agent connection failures, see
[ECS task diagnostics](troubleshooting.md#5-ecs-task-issues) and
[workflow troubleshooting](investigation-workflow.md#troubleshooting).
For tool usage inside the container, consult `/home/sre/AGENTS.md`.
