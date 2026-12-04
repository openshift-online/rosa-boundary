---
type: workflow
title: Investigation lifecycle
description: Traces workspace creation, task launch and handover, shell admission, timeout enforcement, and verified closure across the CLI, Lambda, ECS, and EFS. Also explains how the create-investigation Lambda is packaged separately from the session image.
tags: [investigations, lifecycle, ecs, efs, workflow, garbage-collection, lambda, container-build, audit-escrow]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-04T19:05:26.727Z
sources:
  - id: openwiki-source-d26615a0354c146aa6f23c2c
    resource: repo://deploy/account/ecr-lambda.tf
  - id: openwiki-source-b84818c3b6429e491a77175c
    resource: repo://deploy/regional/ecr-lambda-destination.tf
  - id: openwiki-source-84177eee21b0f3eb77df526a
    resource: repo://deploy/regional/iam.tf
  - id: openwiki-source-d176128a85129af793772942
    resource: repo://deploy/regional/lambda-create-investigation.tf
  - id: openwiki-source-81b84da9542934c33f2e42d7
    resource: repo://deploy/regional/lambda-reap-investigations.tf
  - id: openwiki-source-a055ff9a3fcbd2c0a0fc4ee2
    resource: repo://deploy/regional/variables.tf
  - id: openwiki-source-527b127f4d59725c0085dfbf
    resource: repo://docs/staging-deployment.md
  - id: openwiki-source-e9906b078522ed0a08c64ff1
    resource: repo://entrypoint.sh
  - id: openwiki-source-d2f66eb6a0ccf1ed7a35e866
    resource: repo://internal/cmd/cli.go
  - id: openwiki-source-78c6a361289e7be036940168
    resource: repo://internal/cmd/close_all_sessions.go
  - id: openwiki-source-3eb89a64c83d3140ea6ba8c4
    resource: repo://internal/cmd/close_investigation.go
  - id: openwiki-source-d76b37adadbf60c56bb7ff4d
    resource: repo://internal/cmd/join_session.go
  - id: openwiki-source-2452fe2ff931e1490d573519
    resource: repo://internal/cmd/start_session.go
  - id: openwiki-source-6bf774b758d1eaaf7cc21e94
    resource: repo://internal/cmd/stop_session.go
  - id: openwiki-source-ded3d190842e36f33354f2a1
    resource: repo://internal/lambda/client_test.go
  - id: openwiki-source-a6037a5955153e01dc60d90b
    resource: repo://internal/lambda/client.go
  - id: openwiki-source-70a3031fdf4da368d171605a
    resource: repo://lambda/common/investigation_store.py
  - id: openwiki-source-ded7ace1e37f1ab771ccaf0b
    resource: repo://lambda/create-investigation/Containerfile
  - id: openwiki-source-253b57ec87256e726a724093
    resource: repo://lambda/create-investigation/handler.py
  - id: openwiki-source-ae0e11fbe7ed89eafcab9312
    resource: repo://lambda/create-investigation/Makefile
  - id: openwiki-source-a26915e357fc9eaad3cc4090
    resource: repo://lambda/create-investigation/pyproject.toml
  - id: openwiki-source-dee88de5f65c3f85b9074174
    resource: repo://lambda/create-investigation/test_handler.py
  - id: openwiki-source-53ded000b5419d48efde6aba
    resource: repo://lambda/reap-investigations/close_finalization.py
  - id: openwiki-source-d796a031add13f67891a2f24
    resource: repo://lambda/reap-investigations/handler.py
  - id: openwiki-source-6e447421bb9d1456afb165d9
    resource: repo://lambda/reap-tasks/handler.py
generated: { by: "pi", at: "2026-12-04T19:05:26.727Z" }
---

# Investigation lifecycle

Use the [investigation runbook](../../docs/runbooks/investigation-workflow.md)
for commands, audit checks, and recovery. A Boundary session is an ECS task;
an ECS Exec shell is a connection to that task, not the task itself.

## Create a workspace or a session

`investigation create` invokes the create-investigation Lambda in workspace-only
mode: it returns the EFS access point without registering a task definition or
launching a task. `session create` uses the same workspace provisioning path,
then creates a task. Access-point discovery scans all pages and refuses close
markers, ambiguous matches, and disagreement between path and workspace tags.
A new access point uses an EFS idempotency token scoped to the filesystem,
cluster, and investigation. A creator that loses the race resolves the existing
access point; both paths wait for it to be `available` before returning it or
launching a task. Reuse does not reset the access point's `CreatedAt`.

Handover requires known different ownership and confirmed absence of attached
shells on every candidate before it stops any of them. A match on either the
creator subject or the configured ABAC tag blocks replacement. Lambda waits
for the old tasks to stop and checks again for new tasks and close state before
launch. These observations narrow races; they do not lock ECS, EFS, and S3
together.

Launch registers an investigation-specific task definition and supplies ECS
Exec, deterministic `startedBy`, and ownership tags. On tagging failure, Lambda
attempts to stop the task it launched and deregister its generated definition.
A failed launch preserves the access point, whether newly created or reused,
so another session can reuse it or the close service can finalize it. The CLI
takes the session ID from the task ARN and includes it and a cleanup command in
errors after launch.

## Connect and inspect

`session create` auto-connect and `session join` share `connectToSession`. It
checks the task's desired status, waits for `RUNNING` unless told not to wait,
and polls the container's ECS Exec agent for up to 30 seconds before opening
an SSM shell. `session join` requires the caller's OIDC subject to match the
recorded creator and checks durable close state. Both attachment paths recheck
close admission immediately before ECS Exec; IAM still enforces the configured
ABAC tag.

Plain join leaves existing credentials alone unless OCM setup is requested. Session creation normally
attempts OCM setup and Backplane login after the task has started, before the
interactive attachment. Either operation can warn without undoing the task
launch. JSON keeps the warning in the session result; when OCM setup succeeds,
`backplane_login` records whether Backplane login also succeeded.

## Close a session versus an investigation

Exiting an ECS Exec shell does not by itself stop its task or verify an audit
transfer. The session reaper applies an eight-hour cap to identified, dated
investigation tasks. A configurable shorter timeout applies only when no
shell is attached; older tasks can carry their own deadline tags.

`session close` stops a task and leaves its reusable workspace open. It stops
the caller's own task directly; for another user's task it asks the close
service to verify idle eligibility and stop it. Bulk close targets only the
caller's active sessions in the selected deployment. `session close --wait`
confirms the ECS task reached `STOPPED`, not successful task-side audit sync
or investigation closure. Use the runbook's
[audit-verification procedure](../../docs/runbooks/investigation-workflow.md#verify-audit-evidence)
to check CloudWatch session logs and S3 evidence separately.

`investigation close` is a separate service request, not direct CLI deletion.
The CLI prints a read-only preview of the workspace, visible tasks, task
definitions, and close-seal or receipt state. `--dry-run` never submits;
otherwise an interactive confirmation is required unless `--yes` was given.
`--force` sets the request's stop-consent scope, but cannot override the close
service's refusal while an ECS Exec shell is attached. The CLI does not stop
tasks, deregister definitions, or delete the access point as part of this
request. Acceptance is not completion.

Explicit close and stale-investigation cleanup share the same finalizer: seal,
drain within the consented scope, copy, independently verify, write a receipt,
then clean up. The reaper rechecks eligibility; it does not rely on the CLI
preview. A stale sweep has no stop consent of its own. It checks identifiers
and paths and distinguishes idle eligibility from expiry: expiry closes
admission, not a live shell. Normal verified close retains the EFS directory;
only stale reclamation can remove it, subject to its own controls.
IAM distinguishes the shared role's verified-seal deletion condition from the
reaper's separately scoped cleanup permissions.

`investigation close --status` reads recorded state without requesting work.
`--wait` observes progress until an end state, the wait limit, or credential
expiry; ending the wait does not cancel the request. See
[verified closure](verified-closure.md) for how the reaper verifies the copy
and reports cleanup.

## How the Lambda itself reaches ECS: packaging and container build

For create and session operations, the CLI invokes `create-investigation` directly through the Lambda SDK with invoker-role SigV4 credentials and an OIDC token that the handler validates independently. It does not use the separately retained Function URL, which regional Terraform protects with AWS IAM authorization. The read-only `get_config` action is an intentional exception: it requires IAM invocation permission but no application token, and returns allowlisted deployment settings including the shared SRE role ARN. The handler and Go client contract tests cover these boundaries; see [identity and access](../architecture/identity-and-access.md#two-stage-assumption-for-session-create), [config discovery](../../docs/architecture/config-discovery.md), and the [Lambda contributor entry point](../../lambda/create-investigation/README.md). The Lambda's own deployment artifact is independent of the [Fargate task image](../runtime/container-image.md) it launches. The [regional Lambda Terraform](../../deploy/regional/lambda-create-investigation.tf) selects ZIP or image packaging through `lambda_package_type`:

- **ZIP (default):** `aws_lambda_function.create_investigation_zip` uses the managed Python 3.11 runtime. Terraform archives `handler.py`, `close_requests.py`, and the shared `investigation_store.py` at the ZIP root and uses an explicitly pinned regional Powertools layer. No local dependency build is required.
- **Image:** `aws_lambda_function.create_investigation_image` uses an ordinary ECR URI in the Lambda's own account and Region and requires a lowercase 40-character commit-SHA tag. The account root owns the source ECR repository; the regional root can declare a matching destination repository in another Region. Both the source and any opt-in destination repository carry the same `aws_ecr_lifecycle_policy`: it expires any tagged image more than 90 days after it was pushed, regardless of whether a Lambda function still references that image tag, so an operator pinning an older SHA must confirm the tag has not aged out before relying on it for deployment or rollback. Build, release, replication, and Terraform pinning are separate steps. Checked-in HCP declarations select Image mode and SHA pins, but do not prove effective live settings, image availability, or deployment.

For local ZIP packaging and image rollback safeguards, see the [regional packaging guide](../../deploy/regional/README.md#lambda-packaging-and-image-safety) and the [ZIP cutover runbook](../../docs/runbooks/create-investigation-zip-cutover.md). For current HCP image delivery, use [Staging Deployment](../../docs/staging-deployment.md#container-image-updates); for a missing deployed artifact, use the [deleted-image recovery runbook](../../docs/runbooks/recover-deleted-lambda-image.md).

The [Lambda Containerfile](../../lambda/create-investigation/Containerfile) uses
Konflux-compatible, digest-pinned UBI9 Minimal in both stages to keep the glibc ABI
compatible with compiled wheels. The builder exports runtime-only requirements
from `uv.lock` with `uv export --frozen --no-dev --no-emit-project` and installs
them in `/deps`. The final stage installs the Python 3.11 interpreter, copies
dependencies and source into `/var/task`, and runs `handler.lambda_handler`
through `awslambdaric`, the Lambda Runtime Interface Client. The image omits a
`USER` directive and relies on Lambda's non-root runtime identity, not the
separate Fargate container's `sre` user.

The [Lambda Makefile](../../lambda/create-investigation/Makefile) targets
`build-image` and `push-image` build and publish the optional image. Both
packages ship the same handler and helpers. Packaging does not change the
trigger, authorization, workspace provisioning, or task launch logic.

## Related pages

- [System overview and boundaries](../architecture/system-overview.md) places creation within the CLI/Lambda/ECS request path.
- [Identity and access](../architecture/identity-and-access.md) covers the shared SRE role, ABAC, and verified-delete conditions.
- [Regional runtime infrastructure](../infrastructure/regional-runtime.md) details EFS mounts, IAM, and ordered reaping.
- [Container image and task runtime](../runtime/container-image.md) describes the separate Fargate image.
- [Auditing and logging](../operations/audit-and-logging.md) distinguishes shell transcripts, task shutdown sync, Lambda logs, and the close receipt.
- [Testing and verification](../testing/verification.md) covers unit and LocalStack evidence. The Lambda's workspace tests exercise readiness, ambiguity, overlapping creates, and cleanup after failed launches with test doubles.
