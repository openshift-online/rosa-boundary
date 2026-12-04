# Approve and verify Boundary Bedrock access

Account activation, a successful Terraform plan or apply, an ACTIVE profile,
and an agent version probe do **not** prove inference from a Boundary task.
Use this guide to approve access and verify each boundary separately. For
implementation and current defaults, see [regional runtime](../../openwiki/infrastructure/regional-runtime.md#bedrock-access-and-approved-models),
[container image](../../openwiki/runtime/container-image.md#container-startup-and-workload),
and the linked source; none of these attest to a live deployment.

## Confirm the target and obtain approval

Confirm the AWS account, source Region, operator identity, exact foundation
model and inference profile, approved processing geography, and intended agents.
Prefer one approved Claude profile for Claude Code, pi and OpenCode. Codex needs
its own Responses-compatible model, not `ANTHROPIC_MODEL`. Check regional
availability and pricing for the exact selection; do not activate extra models
for discovery, guess an inference-profile prefix, or silently substitute global
routing. It can process prompts outside the deployment's geography. Before using
a global profile, obtain residency approval and verify the exact target account
and Region, task-role permissions, SCPs and endpoint policy.

Get explicit approval before submitting organization information, accepting
terms/offers, creating subscriptions, or making a paid inference request.
Agree on a harmless prompt, token/time/cost bounds, and no customer data.
Approval to configure Terraform does not authorize these actions; budget
notifications are not spending limits. Never reuse another account's approvals.

- **Personal dev:** use the approved contributor-owned account, local variable
  sources, and the owning account and regional Makefiles per [personal dev bootstrap](personal-dev-bootstrap.md).
- **Git-managed staging/production:** review the account and regional inputs in
  [`hcp-terraform/rosa-boundary/main.tf`](../../hcp-terraform/rosa-boundary/main.tf)
  through a PR and review the owning workspace plans per [staging deployment](../staging-deployment.md).
  Existing workspace pins and manifests do not change automatically with source
  defaults. Check effective values, apply gates and the deployed revision; do
  not use the personal dev workflow or edit workspace variables outside Git.

## Complete the Anthropic first-use form

Authenticate as an approved account operator and confirm the account with
`aws sts get-caller-identity`. For personal dev using `rh-aws-saml-login`, open
an approved account session instead of relying on an unrelated browser login:

```bash
# Set ACCOUNT, REGION and AWS_LOGIN_SOURCE to approved contributor values.
rh-aws-saml-login --no-display-banner \
  --assume-uid "${ACCOUNT:?}" --region "${REGION:?}" \
  --session-timeout 15 --console --console-service bedrock \
  "${AWS_LOGIN_SOURCE:?}"
```

Verify the account and role in the console. Open the selected model in the
Bedrock catalog and complete the first-use/use-case form if requested. The
contributor must provide accurate organization and use information; agents must
not invent declarations or implicitly accept terms. Review any offer separately.
Verify registration read-only with `aws bedrock get-use-case-for-model-access`
without printing or retaining the returned form data. A form-not-filled
`ResourceNotFoundException` is an onboarding blocker; a successful form response
is not model activation or inference evidence.

## Manage agreements in the account root

[`deploy/account/bedrock-model-agreements.tf`](../../deploy/account/bedrock-model-agreements.tf)
owns activation, import and removal **once per account**. Regional roots consume
matching manifest entries only for default-model validation. The manifest
`bedrock_model_agreements` defaults to empty and maps **foundation model ID**
(not profile ID) to the reviewed **PUBLIC offer ID**. Use the
[account example](../../deploy/account/terraform.tfvars.example) and
[regional example](../../deploy/regional/terraform.tfvars.example).

### Finding IDs

Use approved operator credentials for the target account. Set `AWS_REGION` to
the approved endpoint (use the original management endpoint for account
adoption) and `MODEL_ID` to the chosen foundation model ID. Find candidate models
in the catalog or with the first command, then query eligible offers:

```bash
aws bedrock list-foundation-models --region "$AWS_REGION" \
  --query 'modelSummaries[].modelId' --output text
aws bedrock list-foundation-model-agreement-offers \
  --region "$AWS_REGION" --model-id "$MODEL_ID" --offer-type PUBLIC \
  --query 'offers[].offerId' --output text
```

Review the exact offer's terms and pricing before setting its ID. Offer IDs
identify offers, not accounts; query and review again for each account/Region
and whenever an offer changes. This configuration does not select PRIVATE offers.
The full offers response contains short-lived tokens and signed legal URLs;
keep them out of Git, tickets and logs. Terraform fetches tokens at plan time
and stores them in state. Token changes are ignored, so changing a managed entry's
`offer_id` does not renegotiate it; review that as a separate migration.

### Adopting an agreement already in the account

Terraform does not discover existing agreements automatically. Run the
[operator availability check](#check-activation-and-operator-inference) in the
account management Region. If `agreementAvailability.status` is `AVAILABLE`,
check state ownership before adding the model and approved offer to the account
manifest. Never create a duplicate subscription or let two states own it.
For a regional-to-account transfer, follow the [reviewed handoff](../../deploy/account/README.md#existing-deployment-handoff).
The account root's `adopt_existing_resources` enables imports across its
configured resources, not just one model. For an isolated adoption, use a
reviewed one-time import block **in the account root** for the exact existing ID:

```hcl
import {
  to = aws_bedrock_foundation_model_agreement.approved["anthropic.claude-sonnet-5"]
  id = "anthropic.claude-sonnet-5"
}
```

Review a plan that imports the existing agreement without creating or destroying
it. Apply through the owning workflow, then remove the temporary block; do not
leave account-specific imports in shared configuration. If an import fails, do
not recreate the agreement. Get explicit ownership and plan review before
adoption or cancellation. Removing an entry revokes the agreement for the
account and can affect other workloads, including in other supported Regions.

**The manifest is not an invocation allowlist.** An empty map does not prove
access is disabled or activation complete. Task IAM and the Runtime endpoint
allow invocation across model/profile resources, not just manifest entries.
Without Marketplace permissions, a third-party model not yet enabled normally
fails when subscription cannot complete. But a model may already be enabled
elsewhere in the account, may not use Marketplace, or may temporarily respond
while automatic subscription is attempted. Neither a 403 nor a successful call
alone establishes allowlist enforcement. Use Bedrock invocation IAM or SCP
restrictions for a strict per-model boundary; removing an agreement alone is
not reliable denial. See [AWS model access](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html).

## Select and roll out regional defaults

Set `claude_default_model` to an inference profile. Regional Terraform checks
its explicit profile-to-foundation-model mapping and, for a nonempty manifest,
requires the mapped foundation model to be listed. This is a plan-time
consistency check, not a live availability check or a restriction on other
user-selected models. Prefix guards reject US profiles outside US Regions and
EU Claude profiles outside EU Regions; they do not model AWS's entire support
matrix. Non-US deployments must explicitly select supported, approved profiles.
See [mapping](../../deploy/regional/main.tf), [validation and defaults](../../deploy/regional/variables.tf)
and [task environment](../../deploy/regional/ecs.tf). Set `codex_default_model`
separately to an approved profile: empty skips Codex initialization, and manually
launching Codex without an explicit approved model can fall back to upstream
global routing regardless of `AWS_REGION`.

Review the owning regional plan. Roll out the intended image and task environment
together. Lambda copies the base container environment into per-investigation
ECS definitions; create a fresh task for verification after approval. Existing
sessions/processes and older per-investigation definitions do not acquire new
settings. Task-definition `AWS_REGION` reaches ECS Exec; an entrypoint export
alone does not reach an independently started Exec shell.

### Reusing an existing investigation home

Use short-lived ECS task-role credentials for all four agents. No API key, AWS
credentials file, provider login token or proxy is needed. Do not run provider
login or save credentials under `/home/sre` (persistent and included in audit
escrow). See the [initializer](../../utils/rosa-boundary-agent-defaults.py) for
current provider settings, paths, region fallback and opt-out behavior.

The initializer runs as `sre` and seeds only absent files with mode 0600.
Existing files, including OpenCode JSONC and malformed configs, are preserved.
Missing model inputs warn and skip the corresponding agents; a seeding error
warns without blocking other agents or startup. `PI_CODING_AGENT_DIR`,
`XDG_CONFIG_HOME` and `CODEX_HOME` can change which files are in use. The
`BOUNDARY_AI_USE_BEDROCK` opt-out stops seeding, not use of existing settings.
Startup defaults are not an enforcement boundary: CLI/project overrides can
select other providers; use IAM and network controls for enforcement.

To switch a saved provider, edit the user configuration explicitly. For an
already-running session, select the approved profile explicitly: `claude --model
"$CLAUDE_PROFILE"`, `pi --provider amazon-bedrock --model "$CLAUDE_PROFILE"`,
or `amazon-bedrock/<approved-Claude-profile>` in OpenCode. For Codex use
`codex --model "$CODEX_PROFILE"` with the `amazon-bedrock-runtime` provider;
it uses Bedrock's OpenAI-compatible Responses API, not Converse or Anthropic
Messages. Explicit overrides are not proof that fresh-task defaults work.

### Historical inventory — 2026-11-17

Read-only personal-dev inventory found these ACTIVE profiles. The US Sonnet 5.5
shared default was selected after a **user-reported** successful pi inference;
the personal-dev Codex selection was `us.openai.gpt-6.1-sol`.

| Source Region checked | Claude Sonnet 5.5 | Codex GPT-6.1 Sol |
| --- | --- | --- |
| `us-east-1` | `us.anthropic.claude-sonnet-5-5` | `us.openai.gpt-6.1-sol` |
| `eu-west-1` | `eu.anthropic.claude-sonnet-5-5` | `global.openai.gpt-6.1-sol` |
| `ap-southeast-1` | `global.anthropic.claude-sonnet-5-5` | `global.openai.gpt-6.1-sol` |

No APAC-scoped Sonnet 5.5 or EU/APAC-scoped GPT-6.1 Sol profile appeared in
those checks. This is not proof of current deployment values, invocation access,
or availability in a different Region or account.

## Check activation and operator inference

Outside the task, use the approved operator's Bedrock control-plane permissions
in the target account and Region to check the foundation model:

```bash
aws bedrock get-foundation-model-availability \
  --region "$AWS_REGION" --model-id "$MODEL_ID" \
  --query '{agreement:agreementAvailability.status,authorization:authorizationStatus,entitlement:entitlementAvailability,region:regionAvailability}'
```

Check the account manifest and exact profile (`aws bedrock list-inference-profiles`).
Availability, entitlement, authorization metadata and ACTIVE status are inventory,
not a model response. If errors mention `aws-marketplace:ViewSubscriptions` or
`aws-marketplace:Subscribe`, Bedrock may still be activating the model, even if
the operator policy allows the actions. After a form/permission/activation
change, wait the propagation interval in the error (for example five minutes)
before a bounded retry. If it persists, check the actual console identity,
account/Region/model, operator IAM, session restrictions, boundaries and
organizational controls. Policy simulation and an isolated status or error do
not prove the live subscription path.

**Do not grant investigation task roles Marketplace subscription permissions**
or expect them to run the availability-check API. With explicit live-test
approval, send one harmless, token-bounded request via the console playground
or approved client. Record the exact profile, account, Region, identity and
result; label user-reported results. Success verifies the operator's path only.

## Verify inference from an approved fresh task

Get separate approval to create an investigation. Follow the [session workflow](investigation-workflow.md#phase-4-connect-to-container).
Check the actual task environment, without manually setting the defaults you
intend to verify:

```bash
printf 'Region: %s\nClaude model: %s\nCodex model: %s\n' \
  "$AWS_REGION" "$ANTHROPIC_MODEL" "$BOUNDARY_CODEX_BEDROCK_MODEL"
```

Match these to the approved regional settings and verify the actual agent's
provider and selected profile. With the agreed bounds in place, use a benign
prompt such as `Reply with the word ready.` from the real task identity in each
agent/model path being verified. Invocation logs can contain the full prompt and
response; do not use customer data or read customer prompts or credentials to
troubleshoot. Claude success does not prove Codex access. Record approval status,
deployment revision, tested identity/profile, observed result, remaining runtime
and audit gaps, and the next resumable step privately. Keep tokens, form data,
signed console URLs, plans and state out of Git.

### Codex denied on `project/default`

A `no VPC endpoint policy allows` denial for `/openai/v1/responses` can be an
authorization-policy issue, not a credential failure. A model/profile grant
alone is insufficient: compare the exact source account/Region `project/default`
resource in both the [task role](../../deploy/regional/iam.tf) and
[Runtime endpoint policy](../../deploy/regional/bedrock-endpoint.tf) with the
[regional runtime reference](../../openwiki/infrastructure/regional-runtime.md#bedrock-access-and-approved-models).
Do not work around this with login, wildcard projects, endpoint bypass or
subscription permissions. Review authorization repairs through the owning
regional plan. A policy-only repair needs neither an image rebuild nor a task
restart; an existing task can retry after policies propagate. The
[Terraform tests](../../deploy/regional/tests/iam-ownership.tftest.hcl) check
regional scope, action, resource and principal; mocks do not prove a live
response, SCP compatibility or Responses API audit-log coverage.

## Offline checks for image and initializer changes

See [coding agent installation acceptance](../testing.md#coding-agent-installation-acceptance)
for pinned binary, config and startup checks. They can validate parsing and
startup without real credentials or prompts. In particular, `--version` probes
prove the binaries start, not that Bedrock inference is authorized.
