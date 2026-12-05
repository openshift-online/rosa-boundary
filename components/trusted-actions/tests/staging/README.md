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
bash rta-smoke.sh <classic-cluster-id> <hcp-cluster-id> [jira-ticket]
```

Without an HCP cluster id the AWS reads run against the classic cluster only
and the script prints a SKIP notice — treat that as incomplete coverage. The
kube reads run on the classic cluster only; they do not differ by flavor.

## Why it runs inside a Boundary task

The staging server (`RTA_SERVER`) is VPC-private: it only resolves and answers
from inside Boundary task VPCs. Every Boundary task on a deployment with
`rta_server_url` configured already has:

- `rta` at `/usr/local/bin/rta` (built from this repository),
- `RTA_SERVER` in the environment (task definition),
- fresh OCM credentials in `~/.config/ocm` when the session was created with
  the default OCM credential injection — `rta` picks them up automatically.

There is nothing to configure and no token to handle. If `RTA_SERVER` is
unset, the deployment has no Trusted Actions origin configured and this test
cannot run there.

## Running it

From your workstation (one-time profile setup per the Boundary user access
guide), create the task — the OCM credentials it injects are what the AWS
credential chain starts from, so create it against either target cluster:

```bash
rosa-boundary --profile stage session create <stage-cluster-id>
```

Then, inside the task shell (the image ships `jq` and `curl`, and `rta-smoke.sh`
itself at `/usr/local/bin/rta-smoke.sh` — no need to paste or fetch anything
once this change is in the deployed image):

```bash
rta-smoke.sh <classic-cluster-id>                                        # classic only (SKIPs HCP)
rta-smoke.sh <classic-cluster-id> <hcp-cluster-id>                       # both flavors
rta-smoke.sh <classic-cluster-id> <hcp-cluster-id> TEAM-123              # custom jira label
make smoke-test-trustedactions CLUSTER=<classic-cluster-id>              # from a TA checkout
bash rta-smoke.sh <classic-cluster-id> <hcp-cluster-id>                  # from a paste/checkout
```

The make target takes the same inputs as variables —
`make smoke-test-trustedactions CLUSTER=<id> HCP_CLUSTER=<id> JIRA=TEAM-123` —
and prints usage when `CLUSTER` is missing.

Get the script into the task however you transfer files today (e.g. paste it,
or fetch it in your session) — only needed on images predating the
`rta-smoke.sh` ship. Each run submits fresh read-only executions and
is safe to re-run. Clean up as usual: exit the shell, then
`rosa-boundary --profile stage session close <session-id> --yes --wait` and
close the investigation.

## Why the session is created manually

The interactive Boundary session is deliberate, not leftover friction:

- **The human approvals are the security model.** Creating a session involves
  per-user, short-lived, audited approvals (Boundary OIDC, then OCM for the
  injected credentials). An unattended variant would need static credential
  material living inside the VPC, which Boundary's design forbids.
- **The shell is the debugging story.** A failing step prints its execution
  id; `rta execution get <id>` and `rta execution output <id>` run in the
  same shell, right where the failure happened.
- **You control the target.** The profile selects account and region; the
  arguments select the clusters. Note that `RTA_SERVER` is the same URL in
  every region — each regional deployment resolves it through its own private
  DNS/VPC path, so per-region runs do exercise per-region networking.

Working inside the session:

- **Tweak the script on the fly**: copy the shipped one home first —
  `cp /usr/local/bin/rta-smoke.sh ~/ && vim ~/rta-smoke.sh && bash ~/rta-smoke.sh`.
  The investigation workspace persists across sessions within one
  investigation, so scratch edits survive a re-join.
- **Chase one flaky step** without re-running the suite: every FAIL line
  names the execution id — follow up with `rta execution get` directly.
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
- `get-pull-secret-email` requires `openshift-config/pull-secret` in the
  server's `ROSA_TA_ALLOWED_SECRETS`.
- `get` targets `openshift-monitoring`; if the stage server's
  `ROSA_TA_ALLOWED_NAMESPACES` differs, change it (e.g. to `kube-system`).
