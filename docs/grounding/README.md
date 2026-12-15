# Grounding for an ontology of ROSA Boundary and Trusted Actions

This directory is a **grounding**: a cited, source-derived record of what exists and what is enforced in this repository at one commit. A later ontology (classes, relations, constraints, state machines) and a risk analysis of runtime actions are meant to be built on it. It proposes no classes or relations itself.

| | |
|---|---|
| Pinned commit | `d0263eb67f107f28016ef665ccc272668146f527` (`main` of `openshift-online/rosa-boundary`, 2026-12-13) |
| Replaces | The grounding pinned to `509078b` (2026-11-08), recorded in `geowa4/rosa-boundary` issues #1–#17, all closed on 2026-12-13 |
| Vocabulary | Aligned with [`docs/architecture/domain-taxonomy.md`](../architecture/domain-taxonomy.md); each domain file checks that page's claims against source |
| Citations | 4,683 `path:Lx-Ly` citations across the eight domain files; all resolve to an existing file and in-range lines (`python3 docs/grounding/check_citations.py`) |

Nothing here asserts live state. Staging and production values appear only as what a workspace definition sets. No test suite, Terraform plan or AWS call was run to produce it; tests were read as evidence of intended behaviour.

## Ground rules

- **Source and tests are authoritative.** `docs/`, component READMEs and the generated `openwiki/` are hints. A disagreement is recorded as **DRIFT** in section 12 of the domain file.
- **Runtime scope.** The domain files trace what happens once infrastructure exists. Terraform, HCP Terraform and Tekton are cited for what they declare. Files 07 and 08 are the exception: they inventory declarations.
- **Code as written.** Conditionals are described by their controlling variable and its default.
- **Enforcement class** on every assertion:
  - `[IAM-enforced]`: a policy, trust policy, condition key or bucket policy makes the violation impossible at the AWS API.
  - `[code-enforced]`: application code checks it and fails closed.
  - `[convention-only]`: naming, tags or ordering that the code relies on and nothing checks.
  - `[documented-not-enforced]`: the docs say it; nothing in code or IAM makes it true.
  - `[service-enforced]` (Trusted Actions only): an external service such as OCM, AMS or Backplane decides.
- **`UNVERIFIED`** marks a claim that source alone cannot settle, with what would settle it.
- **`[maintainer-stated 2026-11-09]`** marks a statement carried forward from the maintainer review recorded in the previous grounding. It ranks below source and above docs. Where current source contradicts one, the domain file says so and source wins.

## Domain files

Every file has the same fourteen sections in the same order: scope; vocabulary; actors and principals; entities and identifiers; states and transitions; data-flow traces; resource lifecycle; junction assertions; artifacts and evidence; failure modes and partial states; configuration conditionals; drift; disposition of previous open questions; open questions.

| File | Domain | ID prefix | Assertions | Failure modes | Open questions |
|---|---|---|---|---|---|
| [01-identity.md](01-identity.md) | External OIDC IdP as source sees it, CLI login and profiles, STS role assumptions, Lambda token validation, human-assumed IAM roles | `ID` | 28 | 20 | 9 |
| [02-provisioning.md](02-provisioning.md) | What an investigation and a session are, the create-investigation Lambda, admission, handover, listing, PagerDuty intake | `PR` | 32 | 24 | 8 |
| [03-teardown-closure.md](03-teardown-closure.md) | Session stop, task reaper, close requests, the finalizer, verified closure | `TD` | 34 | 26 | 7 |
| [04-runtime-credentials.md](04-runtime-credentials.md) | Image, entrypoint, task definition, ECS Exec join, OCM and Backplane credentials, uploads, published content, Bedrock | `RT` | 26 | 23 | 9 |
| [05-audit-observability.md](05-audit-observability.md) | Log groups, audit bucket, task escrow, close evidence and receipts, the `audit` CLI, metrics, attribution matrix | `AU` | 29 | 22 | 8 |
| [06-trusted-actions.md](06-trusted-actions.md) | Trusted Actions server, API, authentication, authorization, catalog, execution, store, audit, `rta` client | `TA` | 25 | 17 | 8 |
| [07-boundary-infrastructure.md](07-boundary-infrastructure.md) | Inventory of `deploy/account`, `deploy/network`, `deploy/regional`, modules, HCP workspaces, pipelines | `IN` | 24 | 11 | 10 |
| [08-trusted-actions-infrastructure.md](08-trusted-actions-infrastructure.md) | Inventory of the Trusted Actions Terraform roots, workspaces, pipelines, and the monorepo boundary | `TI` | 29 | 14 | 11 |

Assertions are `A-<prefix>-n`, failure modes `F-<prefix>-n`, open questions `Q-<prefix>-n`. Old question IDs (`OQ-…`) appear only in section 13 of each file.

## Core vocabulary

The terms below follow the domain taxonomy page. The notes say where source differs.

| Term | Meaning | Note from source | Detail |
|---|---|---|---|
| Target cluster | The ROSA cluster under investigation (`cluster_id`). Not the ECS cluster that hosts tasks. | | 02 |
| Investigation | The unit identified by `(cluster_id, investigation_id)`; its workspace is an EFS access point plus the directory behind it. | There is no database. The investigation store is EFS `DescribeAccessPoints`/`CreateAccessPoint` plus an S3 listing of close records. | 02 |
| Session | One Fargate task launched for one investigation; the session ID is the ECS task ID or ARN. | The CLI says *session*; the Lambda contract and resource tags still say *task*. | 02 |
| Shell | One ECS Exec connection to a running task. AWS calls it a session; its ID is not a Boundary session ID. | Each OCM transfer, clear, Backplane login and upload is also its own ECS Exec connection. | 04, 05 |
| Caller, investigation creator, session creator, close requester | Four distinct roles a person can hold. | Creator tags on the access point are fixed at creation. Creating an investigation or session confers no close authority. | 01, 03 |
| Lifecycle state | Session `ACTIVE`/`IDLE`/`CLOSED`; investigation `IDLE`/`ACTIVE`/`PENDING_CLOSURE`/`CLOSED`. | These upper-case names exist only in docs. Source observes `active`, `idle` or `unknown` and stores close-request and close-status records. | 03 |
| Close request, auto-close intent, stop scope | Control records that ask for closure. | Written by the create-investigation Lambda under `_boundary-close/requests/` and `intents/`. | 03 |
| Close evidence, close receipt | The finalizer's verified workspace copy and the record that identifies it. | Receipt assurance is the literal `observed-quiescence`. | 03, 05 |
| Task escrow attempt | The container's shutdown upload of `/home/sre` to the audit bucket. | Its `report.json` status is always `unverified`. | 04, 05 |
| Catalog, action, run (execution) | Trusted Actions: named definitions, and stored instances of accepted requests. | A run carries a target cluster and an audit reference, and no Boundary identifier. | 06 |

## Spine: one investigation end to end

Each step names the file that traces it.

1. **Login.** The operator authenticates to an external OIDC provider by browser PKCE or device code. The CLI keeps the ID token in a cache. The repository deploys no identity provider. → 01
2. **Configuration.** A named profile selects the deployment. `config init` can discover settings through the Lambda's `get_config` action, which is answered before any token handling to any principal allowed to invoke the function. → 01
3. **First role assumption.** `AssumeRoleWithWebIdentity` into the invoker role for 900 s. That role can invoke the create-investigation Lambda. → 01
4. **Lambda request.** A SigV4 invoke carries the ID token in a header. The Lambda accepts a closed set of actions, validates identifiers, verifies the token (RS256, audience, expiry, `sub`), requires exactly one ABAC claim value and a required-group match. → 01, 02
5. **Admission.** The Lambda refuses to create or launch when a durable close record exists for the investigation ID, or when the access point is sealed, close-requested, expired or lacks `CreatedAt`. → 02
6. **Workspace.** It creates or reuses the EFS access point with a deterministic client token and refuses ambiguous matches. `investigation create` stops here. → 02
7. **Handover check.** If a task already runs for the investigation: the same creator gets a 409; a different caller replaces it only when creator tags are known and no shell is attached. → 02
8. **Launch.** The Lambda registers a per-launch task definition derived from the base family, runs the Fargate task with creator, investigation and `deadline` tags, and removes the definition if the launch is abandoned. → 02
9. **Boot.** The entrypoint runs as root, fails closed unless the two credential paths are separate non-NFS mounts, seeds defaults, traps signals and drops to `sre` for the workload. → 04
10. **Second role assumption and join.** `AssumeRoleWithWebIdentity` into the SRE role for 3600 s. IAM allows `ecs:ExecuteCommand` only where the task's ABAC tag equals the principal's. The CLI additionally requires the token `sub` to equal the task's `oidc_sub` before `session join`. → 01, 04
11. **In-session credentials.** An OCM access token crosses over its own ECS Exec connection into a task-scoped volume; the refresh token stays in CLI memory. Backplane login runs inside the container. All in-container AWS calls use one shared task role. → 04
12. **Stop.** The creator stops the task under ABAC; another operator's stop goes through the Lambda `close_session` action; the task reaper stops tasks past their `deadline` once shells are confirmed absent, and at a hard eight-hour age regardless. On SIGTERM the container makes one bounded, unverified escrow upload. → 03, 04, 05
13. **Close.** `investigation close` records a request and does nothing else. The finalizer (the reap-investigations Lambda) seals the access point, observes that tasks and shells are gone across a quiet interval, copies the workspace to a fresh S3 prefix, compares it, re-checks, then deletes the access point and task definitions and publishes a receipt. Stale and auto-close routes use the same pipeline. → 03, 05
14. **Review.** With a separately authorized audit-reader identity, the `audit` CLI reads shell transcripts, task escrow and close evidence. → 05
15. **Trusted Actions (separate system).** From a shell, `rta` submits an action to a server with its own OCM-based authentication, role checks, executors, store and audit records. → 06, 08

## Actors

| Actor | Acts with | Detail |
|---|---|---|
| Operator at a workstation | OIDC ID token | 01 |
| CLI as invoker role | STS web-identity session, 900 s | 01 |
| CLI as SRE role | STS web-identity session, 3600 s, ABAC principal tag | 01 |
| Audit reader | Ambient AWS credentials for a role defined outside the repository | 05 |
| create-investigation Lambda | Its execution role | 02 |
| PagerDuty intake and creator Lambdas | Their execution roles; intake is off by default | 02, 07 |
| Task reaper Lambda | Its execution role; schedule and ECS task state-change events | 03 |
| Finalizer (reap-investigations Lambda) | Its execution role and a root EFS access point | 03 |
| Session container | One shared ECS task role | 04 |
| ECS agent | Task execution role | 04 |
| Content publishers | GitHub OIDC publisher roles | 01, 04, 07 |
| Trusted Actions server | Its ECS task role, an OCM service identity, Backplane sessions | 06 |
| Trusted Actions callers | OCM token; role resolved per request | 06 |
| Database bootstrap Lambda (Trusted Actions) | Its execution role, the Aurora master secret | 08 |

## Where the state machines are

| Stateful thing | File, section 5 |
|---|---|
| ID token, STS sessions, CLI profile | 01 |
| Investigation admission, access point, per-launch task definition, launch and handover | 02 |
| Session stop, close request, auto-close intent, close finalization, staleness reaping | 03 |
| Container boot and shutdown, OCM credential generation and renewal, upload | 04 |
| Escrow attempt, close evidence attempt, receipt | 05 |
| Execution (run) status and approval | 06 |

## Cross-domain reconciliations

These were checked across files while assembling the grounding.

- **Identifier patterns.** IDs created through the Lambda match `^[a-zA-Z0-9][a-zA-Z0-9_-]*$`, 1–64 characters (`lambda/create-investigation/handler.py:L465-L477`). The reaper and close-record pattern also admits `.` (`lambda/reap-investigations/handler.py:L96`), and the audit CLI allows up to 128 characters (`internal/cmd/audit.go:L32`). The looser patterns never see a dotted ID from the human path. This narrows Q-AU-7.
- **Investigation store.** `lambda/create-investigation/investigation_store.py` is a symlink to `lambda/common/investigation_store.py`; there is one module, used by both creators.
- **`close_status` and S3.** `handle_close_action` builds its clients without S3 (`lambda/create-investigation/handler.py:L391`), and `dispatch` adds the S3 client itself (`lambda/create-investigation/close_requests.py:L875`). The concern raised from file 01 does not hold.
- **Person keys.** IAM compares the ABAC tag (default `uuid`); the CLI and the close service compare `sub`; handover treats a match on either as the same creator. Source never states that the two identify the same person one-to-one (Q-ID-2, Q-PR-6).
- **Trusted Actions hostname.** Every Boundary regional workspace, production included, is given the stage Trusted Actions hostname (Q-IN-5, Q-TI-1).
- **Shared ground between the components.** Separate Terraform roots and state, but: VPC and subnet IDs are literals in the Trusted Actions workspaces; the ECR registry replication rule lives in Boundary's account root; Trusted Actions plan and apply role groups are declared in Boundary's `hcp-terraform/aws-creds`. → 07, 08

## Maintainer statements that source has since overtaken

| Statement of 2026-11-09 | Source at the pin | Detail |
|---|---|---|
| `investigation close` deliberately makes no backup | Every close route copies and verifies the workspace before cleanup | 03, 05 |
| Deadlines are strict (source then spared tasks with a shell) | A hard eight-hour age limit ignores shells; a shorter configured timeout still waits for confirmed shell absence | 03 |
| Any SRE may close any investigation (a CLI owner check contradicted it) | The CLI check is gone. The service lets any authorized group member close an idle investigation and refuses while a shell is attached | 01, 03 |
| Same-user handover is a bug | The same creator now gets a 409 | 02 |
| `deploy/keycloak/` and `OC_VERSION` are to be removed | Both are gone; `OC_VERSION` survives only as an image build argument | 01, 04, 07 |
| Trusted Actions audit sink is a placeholder | Still the mock logger; Terraform now ships its log lines through Firehose to S3 | 06, 08 |

## What happened to the previous open questions

Section 13 of each file gives a status and a citation for every old ID. In outline:

- **Resolved in source:** explicit STS durations (OQ-ID-3, OQ-PR-10); tests for the `uuid` ABAC key and Lambda/IAM key alignment (OQ-ID-5, OQ-ID-6); unused regional identity variables (OQ-ID-12, OQ-IN-3); missing `CreatedAt` handling (OQ-TD-1); reaper identifier pattern (OQ-TD-2); exec shell region (OQ-RT-2); several doc drifts (OQ-RT-7, -8, -9).
- **Changed:** handover (OQ-PR-2); concurrent access-point creation (OQ-PR-9); close ownership (OQ-ID-7); deadline enforcement (OQ-TD-4); reaper backup and error handling (OQ-TD-3, OQ-TD-8); shutdown sync and its marker (OQ-AU-1, OQ-AU-2); close backup (OQ-AU-9); attribution, in part (OQ-AU-5, OQ-ID-10); Trusted Actions storage, region allowlist, namespace allowlist and transport (OQ-TA-1, -5, -10, -11).
- **Obsolete:** everything about the repository's own Keycloak (OQ-KC-1, -5, -6, OQ-IN-5); `oc` version selection (OQ-PR-6, OQ-RT-1); access-point deletion by the create Lambda (OQ-PR-1).
- **Still true:** `get_config` without a token (OQ-ID-8); shared task role and passwordless sudo (OQ-RT-4, OQ-RT-5); the task role can write to the shell-transcript log group (OQ-AU-7); OCM token not revoked (OQ-RT-10); no CloudTrail and no audit-reader role in the repository (OQ-AU-4, OQ-AU-8); kube-proxy kubeconfig secret has no creator (OQ-IN-1, OQ-RT-6); account-wide task-definition listing and the skipped IAM simulation (OQ-TD-9, OQ-TD-10); Trusted Actions read endpoints are role-agnostic, Backplane sessions are never deleted, unused grants and settings, mock audit logger (OQ-TA-4, -7, -9, OQ-IN-2, OQ-IN-7).
- **Not re-verifiable from source:** identity-provider client configuration and token lifetime (OQ-KC-2, -3); STS thumbprint enforcement and session-tag mapping (OQ-KC-4, OQ-ID-1); the organization SCP (OQ-ID-9); what a transcript captures of stdin (OQ-AU-6); `curl` in the image (OQ-RT-3); Trusted Actions dependency behaviour (OQ-TA-12).

## Open questions

Seventy new questions are listed in section 14 of the domain files. They fall into three kinds:

- **Needs a live observation**, in a personal dev environment and never staging or production: real IAM evaluation of the reaper's `StopTask` conditions (Q-TD-5), finalization inside the 300 s budget (Q-TD-6), effective ephemeral storage of launched tasks (Q-PR-1), transcript stream naming and stdin capture (Q-AU-1, Q-AU-6, Q-RT-2), bucket-level Object Lock (Q-AU-2), identity in Bedrock logs (Q-AU-3).
- **Lives outside the repository:** identity-provider claims and lifetimes (Q-ID-1, Q-ID-3), CloudTrail and the audit-reader role (Q-ID-4, Q-ID-9, Q-AU-4, Q-AU-5), the organization SCP (Q-RT-7), private HCP modules that hold branch bindings and apply roles (Q-IN-1, Q-IN-2, Q-TI-6, Q-TI-7), Backplane and AMS behaviour (Q-TA-1, Q-TA-3, Q-TA-4).
- **Source-internal inconsistency or intent:** post-launch exception handling (Q-PR-2), residual grants with no caller (Q-PR-5, Q-TD-4, Q-TI-5), no reclaim path for directories retained after an explicit close (Q-TD-3), the unreachable branches of `authorize_close` from `request_close` (Q-ID-6), the unconditional `KUBE_PROXY_PORT` (Q-RT-4), the missing creator check on OCM credential commands (Q-RT-9), and the shared Trusted Actions hostname (Q-IN-5).

## Using and extending the grounding

- Rank evidence as source and tests, then `[maintainer-stated]`, then docs. Do not model an `UNVERIFIED` claim as a fact.
- Section 2 (vocabulary) and section 4 (entities and identifiers) are the candidate terms and keys. Section 5 gives the state machines. Section 8 is the checklist for constraints, and its enforcement class says how strong each one is. Section 9 lists the observables a verifier can look for.
- Citations are relative to the repository root at the pinned commit. After `main` moves, run `python3 docs/grounding/check_citations.py`. It checks only that each cited file and line span exists; changed files still need their cited ranges re-read and the affected rows amended, then the pin updated in each header.
- The files overlap on purpose at junctions (for example the handover stop, the escrow upload, the close records). Where two files describe the same junction, the file that owns the topic in its scope section is the reference.
