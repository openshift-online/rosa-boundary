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

### 2. Install the rosa-boundary CLI

Download the archive for your OS and architecture from
[GitHub Releases](https://github.com/openshift-online/rosa-boundary/releases)
and verify its SHA-256 against the published `sha256sum.txt`. Extract the
`rosa-boundary` binary into `./bin` to follow the examples below, or place it
on your PATH and run `rosa-boundary` directly.

To build from source instead, install the Go version required by
[the root Go module](../../go.mod).

```bash
# From the repo root
make build-cli

# Or install into the configured Go binary directory
make install-cli
```

The CLI accepts these exact alternate spellings, prints the canonical command
to stderr, and runs it with the same arguments and flags:

| Also accepted | Canonical spelling |
| --- | --- |
| `sessions`, `investigations`, `configs`, `audits` | `session`, `investigation`, `config`, `audit` |
| `session start`, `session stop`, `session credential` | `session create`, `session close`, `session credentials` |
| `audit artifact`, `audit log`, `audit metric` | `audit artifacts`, `audit logs`, `audit metrics` |
| `config list`, `config use` | `config list-profiles`, `config use-profile` |

Aliases can be combined: `sessions stop <session-id>` closes only that session
and leaves its investigation open. No alias implies `--all` or skips a confirmation.

### 3. Configure CLI

The CLI stores **named profiles** for Boundary deployments. For managed
deployments, ask the operator for the direct URL of the
[profile catalog](../configuration/profile-catalog.md). Preview with
`rosa-boundary config sync-profiles --url "$PROFILE_CATALOG_URL" --dry-run`,
then rerun without `--dry-run` and select a profile with `config use-profile`.

For individual setup, ask the operator for the account and region. For example,
a deployment named `rosa-boundary-stage` uses project `rosa-boundary` and
environment `stage`:

```bash
./bin/rosa-boundary config init --name stage-east \
  --account-id <account-id> --region <boundary-region> \
  --project rosa-boundary \
  --environment stage
./bin/rosa-boundary config list-profiles
./bin/rosa-boundary config get --profile stage-east
```

`--environment` names the deployed stage Boundary uses in its resource names and
is saved as the canonical token (`prod`, `stage`, or `dev`). The aliases
`production`/`prd` and `staging`/`stg` are accepted and normalized, matching the
`--ocm-url` environment spellings. An unrecognized value fails immediately
instead of deriving a nonexistent invoker role or Lambda.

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

### Unattended authentication with an offline token

CI and other unattended callers authenticate as an ordinary realm user with an
**offline token**: a long-lived refresh token a human approves once, which the
CLI then exchanges for a short-lived ID token on every run. This is the only
supported unattended path; there is no password or client-secret flow.

Mint it once, as the account the automation will run as:

```bash
rosa-boundary --profile stage login --mint-offline-token > offline-token.txt
```

The command prints a device code on stderr, waits for approval — including any
MFA the realm enforces — and writes the offline token on stdout alone, so it
can be piped straight into a secret store. It is not cached and cannot be
retrieved again; mint a new one if it is lost.

Then, wherever the automation runs:

```bash
export ROSA_BOUNDARY_OIDC_OFFLINE_TOKEN="$(cat /secrets/boundary-ci/offline-token)"
rosa-boundary --profile stage session create <cluster-id> --investigation-id ci-123 --with-credentials none
```

With the variable set, a fresh Boundary ID token is obtained whenever the cache
is empty — during `login`, before any session command, and on the automatic
retry after an STS rejection. No browser opens and no device code is issued;
the offline token takes precedence over the `--use-device-code` preference and
the browser default. It is sent only to the realm's token endpoint and never
appears in command output, URLs, or the token cache.

Treat the offline token as a credential for the account that minted it: scope
the secret to the jobs that need it, and revoke the session in the realm rather
than changing a password if it is exposed. Keycloak expires an unused offline
session after an idle period, so a secret that goes unused for long enough must
be re-minted.

### Script-driven, human-approved login

Interactive sign-in flows can surface approval challenges to a script, but
**cannot issue user credentials unattended**: a human must approve each fresh
device request. For genuinely unattended runs, use the offline token above. Pass `-o json` to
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
Configuring OCM later does not run Backplane login; run the printed Backplane
command inside the task. See [OCM renewal and Backplane token expiry](investigation-workflow.md#configure-or-clear-ocm-on-an-existing-task).

For concurrent investigations, use separate tmux windows (Ctrl-b then c to
create a window; Ctrl-b then n or p to switch). Use `investigation list` and `session list` with the
intended profile; join the appropriate session in each window.

## Identity and Terraform ownership

Boundary uses **EmployeeIDP OIDC federation and per-person temporary STS
sessions**, not IAM users, IAM groups, per-user roles, or shared access keys.
The shared SRE and Lambda-invoker roles are shared identities that issue
separate temporary credentials; they are not shared credential material.
Ordinary CLI operations do not require workstation AWS credentials and do not
export the assumed credentials into your shell.

The [account root](../../deploy/account/main.tf) owns OIDC providers and role
trusts through its shared IAM module. The [regional grants](../../deploy/regional/iam.tf)
attach permissions to those identities. Do not create parallel IAM groups,
attach ad hoc policies, or copy these resources into a second Terraform state.
For Git-managed deployments, review the owning
[HCP workspace definitions](../../hcp-terraform/rosa-boundary/main.tf) through a PR;
verify effective live settings separately.

Creation uses the invoker role's regional `lambda:InvokeFunction` grant. The
[create-investigation handler](../../lambda/create-investigation/handler.py)
separately validates the ID token, checks at least one of `REQUIRED_GROUPS`
(using a nonempty `groups` list, otherwise `realm_access.roles`), and extracts
the configured ABAC claim. The [regional default](../../deploy/regional/variables.tf)
is `uuid`: a missing UUID fails, while legacy `username` mode permits a username
fallback. Keep Lambda's ABAC key aligned with IAM principal and task tags. See
[account trust and UUID changes](../../deploy/account/README.md#oidc-trust-and-uuid-allowlist-changes)
and [external policy and verification](audit-log-access.md#external-policy-reader-permissions-and-verification).

## Investigation management versus task ownership

Required-group membership is the investigation-management trust boundary.
Within that trusted population, investigation resources are not generally
isolated by creator UUID in the SRE permission policy. Task exec and stop are
person-scoped. These are different boundaries:

| Operation | Current authorization in regional IAM / application |
| --- | --- |
| Create investigation or session | Invoker-role trust and Lambda invocation permission, then Lambda token, group and ABAC validation |
| Execute command | Cluster grant plus task grant requiring `ecs:ResourceTag/<abac_tag_key>` equal to `aws:PrincipalTag/<abac_tag_key>` |
| Stop task | Same ABAC equality, scoped to this deployment's cluster task ARN pattern |
| List/describe ECS resources and deregister task definitions | SRE policy grants these actions on `*`; no creator condition |
| Describe access points | SRE grant scoped to the deployment filesystem |
| Delete access point | SRE grant on regional/account access-point ARNs with `ManagedBy = rosa-boundary-lambda` and a matching, present audit-close seal; no creator condition |

In [regional IAM](../../deploy/regional/iam.tf), the exec task statement uses `Resource = "*"` with ABAC; do not describe
it as an explicit cluster-task ARN restriction like the stop statement.
The SRE role also grants `ssm:StartSession` on ECS task and
`AWS-StartInteractiveCommand` document patterns, `ssmmessages:OpenDataChannel`,
and `kms:Decrypt` / `kms:GenerateDataKey` on `*`. SSM cannot inspect ECS task
tags; the ECS ExecuteCommand policy enforces the ECS ABAC comparison. This
inventory describes existing grants, not a recommendation to broaden them.
There is no IAM-user `${aws:username}` session model to configure.

**Investigation close is authorized by the close service.** Any authorized Boundary SRE may submit a request once all ECS Exec shells detach. The creator tag is not an owner check. If a shell is observed after acceptance, the reaper waits. `--force` grants task-stop consent, not an exception to the shell check. These are service controls, not IAM restrictions on direct AWS clients. See [automated investigation close](../architecture/investigation-close.md).

Access-point creator tags remain creation provenance when another SRE reuses
the workspace; task tags identify the creator of each new task. They do not
track every subsequent actor. Correlate the AWS assumed-role session and audit
records for the current actor, rather than rewriting creator tags. See the
[investigation workflow](../runbooks/investigation-workflow.md) for tag and
handover details.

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
