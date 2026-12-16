# RTA staging smoke test

`rta-smoke.sh` exercises **every read-only Trusted Actions action** against
the staging server from inside a Boundary task on real stage clusters:

| Action | Check |
|---|---|
| (connectivity) | `GET $RTA_SERVER/health` returns healthy |
| (auth + catalog) | `rta action list` succeeds with OCM creds from the task |
| `get` | lists pods in `openshift-monitoring` |
| `describe-nodes` | describes the cluster's nodes |
| `get-pull-secret-email` | returns the pull-secret email |
| `list-alerts` | queries Prometheus alerts |
| `aws-get` × 13 resources | lists each resource in the cluster's account; `route53-record-sets` and `target-health` discover their required zone id / target-group ARN from the listing resources first |
| (negative) | `aws-get` with a param the resource rejects must **fail**, not return a wider result |

Write actions (`patch`, `delete`, `aws-reboot`, `aws-terminate`) are
deliberately not exercised. Every step runs even if an earlier one fails; the
script exits nonzero at the end if any step failed. Output is one line per
step; a failing step includes rta's error line (status/reason/execution id).
Two steps — `describe-nodes` and `aws-get ec2-instances` — also print a small
sample (row count plus the first three node names / instance ids with state)
so a passing run shows real data from the target cluster, not just exit
codes.

## Classic vs HCP: run the AWS reads on both flavors

The AWS actions take a **different credential path depending on cluster
flavor**, so passing on one flavor proves nothing about the other. The TA
server delegates credential acquisition to backplane-cli's
`GetCloudCredentials`, which branches:

- **Classic**: backplane API returns credentials for the cluster's account
  directly (`getCloudCredentialsFromBackplaneAPI`).
- **HCP** (`cluster.Hypershift().Enabled()`): an isolated, local SRE
  assume-role chain — payer `SRE-Support-Role` → customer account — with
  trusted-IP checks against OCM's published ranges
  (`getIsolatedCredentials`).

Run the script with one cluster of each flavor to cover both flows:

```bash
bash rta-smoke.sh <classic-cluster-id> <hcp-cluster-id> [audit-reference]
```

Without an HCP cluster id the AWS reads run against the classic cluster only
and the script prints a SKIP notice — treat that as incomplete coverage. The
kube reads run on the classic cluster only; they do not differ by flavor.

## Why it runs inside a Boundary task

The staging server (`RTA_SERVER`) is VPC-private: it only resolves and answers
from inside Boundary task VPCs. Every Boundary task on a deployment with
`rta_server_url` configured already has:

- `rta` at `/usr/local/bin/rta` (use a build matching the server's API),
- `RTA_SERVER` in the environment (task definition),
- fresh OCM credentials in `~/.config/ocm` when the session was created with
  the default OCM credential injection — `rta` picks them up automatically.

There is nothing to configure and no token to handle. If `RTA_SERVER` is
unset, the deployment has no Trusted Actions origin configured and this test
cannot run there.

## Running it

One command from your workstation (one-time profile setup per the Boundary
user access guide). It creates the session (approving the Boundary/OCM
challenges as they appear), uploads `rta-smoke.sh` into the task over the ECS
Exec session, runs it with output streaming to your terminal, and closes the
session and investigation afterwards:

```bash
make smoke-test-trustedactions CLUSTER=<classic-cluster-id> [HCP_CLUSTER=<hcp-cluster-id>] [AUDIT_REFERENCE_LINK=<reference>] [PROFILE=stage]

# or directly (from components/trusted-actions/):
tests/staging/run-staging.sh <classic-cluster-id> [hcp-cluster-id] [audit-reference]
```

`run-staging.sh` needs the `rosa-boundary` CLI (the repo's `bin/rosa-boundary`
or one on `PATH`; override with `ROSA_BOUNDARY=...`) and `jq`. Output is one
line per runner phase plus the smoke test's one line per step; the Boundary
CLI's session setup/teardown chatter is hidden (`SMOKE_VERBOSE=1` shows it)
while auth challenges always stay visible — they are the approvals the run
waits for. Because the interactive session does not carry exit statuses
back, the runner decides success from the script's final `ALL PASSED` line
and exits nonzero when any step failed. Set `SMOKE_KEEP=1` to leave the
session and investigation open for debugging (the runner prints the join
command).

Two notes on what "run in the session" means here:

- The script is **not** shipped in the image — tests do not belong in the
  production dev container. The runner uploads it at runtime through the same
  ECS Exec channel the CLI uses for credential transfer (gzip+base64 inside
  the join command, written to `/tmp` in the task, executed as the `sre`
  user).
- The smoke script still runs *inside* the task, where `RTA_SERVER` and the
  injected OCM credentials are ambient — the runner just automates the
  session lifecycle around it.

### Manual alternative

To run the script by hand instead — e.g. to tweak it between attempts —
create the session, paste the script over it (it reads nothing from stdin) or
use a checkout in the task's EFS workspace:

```bash
rosa-boundary --profile stage session create <stage-cluster-id>
# in the task shell:
cat > ~/rta-smoke.sh <<'EOF'
<contents of tests/staging/rta-smoke.sh>
EOF
bash ~/rta-smoke.sh <classic-cluster-id> <hcp-cluster-id> [audit-reference]
```

Then clean up: exit the shell, `rosa-boundary --profile stage session close
<session-id> --yes --wait`, and close the investigation. Each run submits
fresh read-only executions and is safe to re-run.

## Why the session is human-gated

The runner automates the session lifecycle but keeps the human in the loop —
that is deliberate, not leftover friction:

- **The human approvals are the security model.** Creating a session involves
  per-user, short-lived, audited approvals (Boundary OIDC, then OCM for the
  injected credentials). An unattended variant would need static credential
  material living inside the VPC, which Boundary's design forbids.
- **The shell is the debugging story.** A failing step prints its execution
  id; `rta execution get <id>` and `rta execution output <id>` run in the
  same shell, right where the failure happened.
- **You control the target.** The profile selects account and region; the
  arguments select the clusters. Note that `RTA_SERVER` is the same URL in
  every region of a deployment — each regional deployment resolves it through
  its own private DNS/VPC path, so per-region runs do exercise per-region
  networking.

Working inside the session:

- **Tweak the script on the fly**: you pasted or checked it out into the
  workspace — edit `~/rta-smoke.sh` (or the checkout) and re-run. The
  investigation workspace persists across sessions within one
  investigation, so scratch edits survive a re-join.
- **Chase one flaky step** without re-running the suite: every FAIL line
  names the execution id — re-enter the session (`SMOKE_KEEP=1` keeps it
  open, or re-create one in the same investigation) and follow up with
  `rta execution get <id>` directly.
- **Cover another region**: repeat with a different `--profile` (and that
  region's cluster ids, if the clusters are not shared).

If this ever grows into an automated e2e suite, the natural building block is
a `rosa-boundary session exec` subcommand (non-interactive command execution
inside a task, reusing the existing credential-transfer mechanism) — keeping
the device-flow approvals as the gate. Until something needs scheduled runs,
the manual session is the right shape.

## Troubleshooting

- If every `action run` reports a nonzero CLI exit while health and catalog
  pass, inspect one execution by hand: `rta execution get <id>` and
  `rta execution output <id>` show the server-side status and reason.
- If the AWS reads fail **only on the HCP cluster**, suspect the isolated
  credential chain: the server's egress IP must be inside OCM's trusted
  ranges (or reach AWS through the configured proxy) for the
  payer-account assume-role chain to be granted credentials.
- Known stage findings (2026-12, reasons surfaced by the smoke output):
  `describe-nodes` fails because the kube executor deliberately treats every
  target as namespaced and nodes are cluster-scoped; `get-pull-secret-email`
  needs `openshift-config/pull-secret` in `actions.allowed_secrets` for now.
  Stage keeps this legacy key until an image that understands split keys has
  been deployed; it grants both read and write access classes. After rollout,
  migrate to `actions.read_secrets: [openshift-config/pull-secret]` and
  `actions.write_secrets: []`. Under split policy, read permission also lets
  generic `get` return the full Secret for callers allowed to invoke it.
  `list-alerts` defaults to `openshift-monitoring`, which the stage
  namespace allowlist does not include (only `openshift-customer-monitoring`).
  These are Trusted Actions server findings, not smoke-test bugs — the
  suite working as intended.
- `get` targets `openshift-monitoring`; if a deployment's
  `ROSA_TA_ALLOWED_NAMESPACES` differs, change it (e.g. to `kube-system`).
