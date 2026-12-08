---
name: onboarding
description: Set up or resume ROSA Boundary contributor onboarding, including tools, LocalStack Pro, make test-all, and personal AWS/Keycloak access. Use when a contributor asks to onboard or continue onboarding from a numbered step.
---

# Contributor onboarding

Run from the repository root. Read only the requested step's reference; default to
step 1. Keep these numbers stable so “continue onboarding from step 3” works.
Run that step's prerequisite assertion even when earlier steps were skipped;
a failed assertion blocks progress, not permission to skip it.

1. [Workstation tools](references/01-tools.md)
2. [License and registry access](references/02-access.md)
3. [Dependencies and container engine](references/03-dependencies.md)
4. [Start and verify LocalStack](references/04-localstack.md)
5. [Run all local gates](references/05-test-all.md)
6. [Personal AWS and Keycloak access](references/06-personal-access.md)
7. [Approved live verification and PR handoff](references/07-live.md)

For steps 6–7, use the [deployment input checklist](references/06-personal-access.md#deployment-input-checklist)
to collect missing configuration together, before planning or requesting an apply.
The [deployment command map](references/07-live.md#deployment-command-map)
locates each Boundary Terraform plan/apply boundary. Neither is a substitute for
current source verification or approval of each actual plan.

For Bedrock agents, step 6 also includes the
[model-access approval gate](references/06-personal-access.md#bedrock-model-access-approval-gate):
verify Anthropic first-use form registration, approved model activation and
propagation before claiming access. Terms acceptance and bounded inference need
explicit approval; do not grant Marketplace subscription permissions to tasks.

For step 7, also complete the
[personal-dev seeding and live discovery](../../../docs/runbooks/seed-dev-content.md)
using the [onboarding approval gates](references/07-live.md#manual-published-content-smoke-setup).
Fresh content buckets contain no sample skills/SOPs/notifications; obtain separate
approval for synthetic S3 uploads and cleanup, then verify mounts, both skill-link
roots and client discovery independently.

## Seed managed deployment profiles (optional)

Ask the ROSA Boundary maintainers for the direct HTTPS URL of the YAML profile
manifest. Do not put the URL in public docs, PRs, or comments. Preview all
profiles from that one file with
`rosa-boundary config sync-profiles --url "$PROFILE_CATALOG_URL" --dry-run`.
Once the contributor has reviewed the changes, rerun without `--dry-run` to
import the profiles, then verify with `rosa-boundary config list-profiles`.
For private manifests, follow the [catalog authentication guidance](../../../docs/configuration/profile-catalog.md).
This is not a prerequisite for local tests or personal-dev setup.

## Pause and resume contract

Before asking the user to install, authenticate, obtain access, edit private
configuration, approve an action, or do any other work: explain exactly what they
must do using the reference, then **halt the turn until they respond**. Never
continue dependent work while waiting. If a new shell/session is needed, tell
them to return with “continue onboarding from step N”. Do not solicit secrets in
chat or print credential files. A user's response is not proof: rerun assertions
and verify outcomes. Ask before downloads, hooks that rewrite files, or local
resource/image creation; preserve unrelated work.

At every pause record: current step, passed assertions, blocked prerequisite,
next action, and private evidence paths (no secret values). On resume recheck
current state, not just the previous checklist. Never auto-apply Terraform,
publish images, or create investigations; step 7 needs separate live approval.
Local completion means step 5 ran to completion; report skips as unverified,
not passed. Personal-AWS verification is a separate completion boundary.
