# Grounding 02 — Investigations and sessions: provisioning and discovery (Boundary)

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`), working tree.
- **Date:** 2026-12-13.
- **Sources read (source and tests, authoritative):** `lambda/create-investigation/{handler.py,close_requests.py,test_handler.py}`, `lambda/common/investigation_store.py` (and its symlink `lambda/create-investigation/investigation_store.py`), `lambda/pagerduty-intake/{handler.py,test_handler.py}`, `lambda/pagerduty-create-investigation/{handler.py,test_handler.py}`, `internal/cmd/{cli.go,root.go,start_session.go,create_investigation.go,list_sessions.go,list_investigations.go,join_session.go,session_start_progress.go,session_startup_timings.go}`, `internal/aws/{ecs.go,efs.go,ecs_test.go,efs_test.go}`, `internal/lambda/{client.go,client_test.go}`, `deploy/regional/{ecs.tf,efs.tf,iam.tf,account-iam.tf,lambda-create-investigation.tf,pagerduty-intake.tf,pagerduty-create-investigation.tf,variables.tf}`, `deploy/modules/pagerduty-intake/{main.tf,variables.tf}`, `deploy/modules/pagerduty-create-investigation/main.tf`, `deploy/account/modules/shared-iam/lambda-create-investigation.tf`, `hack/pagerduty-mock/{README.md,main.tf}`, `hcp-terraform/rosa-boundary/main.tf` (grep only), `Makefile` (grep only), `tests/unit/test_lambda_packaging_contract.py` and `tests/terraform/test_create_investigation_archive.py` (grep only).
- **Hints read (not authoritative):** `docs/architecture/{domain-taxonomy.md,investigations-and-tasks.md,session-lifecycle.md}`, `lambda/create-investigation/README.md`, `docs/proposals/pagerduty-investigation-intake.md` (grep), `openwiki/workflows/investigation-lifecycle.md`.
- **Previous grounding used only as checklist:** `old/04-pr1.md`, `old/05-pr2.md`, `old/00-parent.md` (maintainer review of 2026-11-09).

Enforcement classes: `[IAM-enforced]`, `[code-enforced]`, `[convention-only]`, `[documented-not-enforced]`. `UNVERIFIED` marks a claim source alone cannot settle.

---

## 1. Scope

**In scope**

- What an investigation and a session are in source; the investigation store module and what backs it.
- Identifier formats, validation regexes and derivations (cluster id, investigation id, session id, `startedBy`, task-definition family, EFS client token).
- Every `action` the create-investigation Lambda accepts (close actions are listed only).
- Workspace-only `investigation create` and `session create`: access point create/reuse, tags, task-definition clone, `RunTask` parameters and tags, timeout rules, rollback paths, metrics.
- Handover and concurrency rule when a session already exists for the investigation.
- Discovery: `session list`, `investigation list`, and which side filters by owner.
- CLI wait/progress/connect path up to the task being `RUNNING`.
- PagerDuty intake: trigger, identity, what it creates, default enablement.
- The create-investigation Lambda execution-role statements.
- ZIP packaging facts that affect runtime behaviour.

**Out of scope (owned elsewhere)**

| Topic | Owner |
|---|---|
| OIDC token validation, issuer selection, `AssumeRoleWithWebIdentity`, role trust policies, session tags, profile/config discovery | Domain 01 (identity). This file references the checks and their order only. |
| Close request/status actions, close records in S3, reaper/finalizer, access-point deletion, task-definition deregistration at close, task reaper deadline enforcement | Domain 03 (teardown). |
| ECS Exec, Session Manager plugin, in-container entrypoint, credential injection (OCM/Backplane), S3 task escrow | Domain 04 (runtime) and the audit domain. |
| Full Terraform inventory (S3, KMS, network, HCP workspaces, Tekton) | Infrastructure-inventory domains. |

---

## 2. Vocabulary

Aligned with `docs/architecture/domain-taxonomy.md` (maintainer vocabulary: investigation → session → shell; caller / investigation creator / session creator / close requester). Each taxonomy claim in this domain is checked against source in the "Taxonomy check" column.

| Term | Meaning in source | Synonyms / legacy names | Defining cite | Taxonomy check |
|---|---|---|---|---|
| **Target cluster** (`cluster_id`) | Free-form identifier supplied by the caller as the first positional argument; validated by regex only; never resolved against any cluster registry in this path. | `ClusterID` (EFS tag), `cluster_id` (ECS tag, request field), `CLUSTER_ID` (task env) | `internal/cmd/cli.go:L369-L370`, `lambda/create-investigation/handler.py:L195-L197` | Confirmed: distinct from the ECS cluster. `internal/cmd/start_session.go:L156-L160` |
| **ECS cluster** | The cluster hosting Boundary tasks; Lambda env `ECS_CLUSTER`, CLI setting `ecs_cluster_name` / `--ecs-cluster`. | "cluster" (ambiguous; **two meanings** with target cluster) | `deploy/regional/lambda-create-investigation.tf:L39`, `internal/cmd/start_session.go:L156-L160` | Confirmed. |
| **Investigation** | The pair `(cluster_id, investigation_id)`. Its only provisioned record is one EFS access point whose root directory is `/{cluster_id}/{investigation_id}` and whose `ClusterID`/`InvestigationID` tags equal the pair. No database row exists. | "investigation workspace", "workspace" (CLI help: "investigation workspaces") | `lambda/common/investigation_store.py:L117-L140`, `lambda/common/investigation_store.py:L174-L190`, `internal/cmd/cli.go:L294-L296` | Confirmed: "identified by `(cluster_id, investigation_id)`"; sessions mount the directory at `/home/sre` through the access point. `lambda/create-investigation/handler.py:L627-L638`, `lambda/create-investigation/handler.py:L678-L683` |
| **Investigation store** | Python module of access-point operations and admission checks shared by the human and PagerDuty entrypoints. Backed by EFS `DescribeAccessPoints`/`CreateAccessPoint` plus an S3 `ListObjectsV2` admission read. It is not a datastore of its own. | "workspace provisioning" | `lambda/common/investigation_store.py:L1-L6` | n/a |
| **Session** | One ECS Fargate task launched for one investigation by the create Lambda. | **task** (ECS term, still the name of request/response fields `task_arn`, `task_timeout`, `skip_task`, Lambda functions and metrics); `start-task` (removed CLI name) | `internal/cmd/start_session.go:L99-L100`, `lambda/create-investigation/handler.py:L932-L933` | Confirmed: "session ID is the ECS task ID or ARN". `internal/cmd/start_session.go:L99-L100`, `internal/aws/ecs.go:L524-L525` |
| **Session ID** | Last path segment of the task ARN. | task ID | `internal/cmd/start_session.go:L99-L100`, `lambda/create-investigation/handler.py:L758` | Confirmed. |
| **Shell** | An ECS Exec / SSM connection to a running task. In this domain it appears only as the "active session" count read through `ssm:DescribeSessions`. | "session" in SSM vocabulary (**second meaning of "session"**: `active_session_count`, "locked by an active session") | `lambda/create-investigation/close_requests.py:L177-L204`, `lambda/create-investigation/handler.py:L775-L779` | Confirmed: a running task need not have a shell; shell presence is checked separately. `lambda/create-investigation/handler.py:L766-L784` |
| **Caller** | The principal whose verified OIDC claims accompany the current Lambda request. | "user", `username`, "requester" | `lambda/create-investigation/handler.py:L211-L215` | Confirmed. |
| **Investigation creator** | Identity recorded on the access point at creation: tags `oidc_sub` and `username` (human path) or `PagerDutyIncidentID` (PagerDuty path). Never rewritten on reuse. | "owner" (JSON key of `investigation list`), `CREATOR` (text column) | `lambda/create-investigation/handler.py:L548-L550`, `lambda/pagerduty-create-investigation/handler.py:L65-L67`, `internal/cmd/list_investigations.go:L80-L92` | Confirmed: "recorded on the EFS access point". |
| **Session creator** | Identity recorded on the task: tags `oidc_sub` and the configured ABAC key. | "task owner", "owner" (JSON key of `session list`), `CREATOR` (text column) | `lambda/create-investigation/handler.py:L932-L941`, `internal/cmd/list_sessions.go:L69-L78` | Confirmed: "recorded on the task and may be a different person after handover" (the new task is tagged with the new caller). `lambda/create-investigation/handler.py:L934-L935` |
| **Owner** (unqualified) | Used with **three meanings**: response field `owner` = caller's `username`; list JSON `owner` = ABAC tag value of the creator; `verify_handover` local `owner` = existing task's ABAC tag. | — | `lambda/create-investigation/handler.py:L326`, `internal/cmd/list_sessions.go:L69-L72`, `lambda/create-investigation/handler.py:L743` | Taxonomy says "avoid unqualified owner"; source still uses it. |
| **Handover** | Lambda stops existing tasks of the investigation that belong to a known different creator and have no active shell, then launches the caller's task. | "replacement task", "takeover" | `lambda/create-investigation/handler.py:L847-L862` | Confirmed: "next operator creates a replacement task … rather than joining". |
| **Admission** | The set of checks that must pass before an access point is created/reused or a task is launched: durable close record absent in S3, no close/seal/expiry block in access-point tags. | "admission block", "close marker" | `lambda/common/investigation_store.py:L39-L61`, `lambda/common/investigation_store.py:L80-L111` | Related to taxonomy "close control record". |
| **`skip_task`** | Request flag selecting workspace-only mode. | "workspace-only", "pre-staging" | `lambda/create-investigation/handler.py:L170`, `internal/lambda/client.go:L315-L316` | n/a |
| **Base task definition** | Terraform-managed family `${project}-${stage}`; the template cloned per launch. | `TASK_DEFINITION` | `deploy/regional/ecs.tf:L62-L63`, `deploy/regional/lambda-create-investigation.tf:L40` | n/a |
| **Per-investigation task definition** | Family registered by the Lambda on every launch (one per launch, not one per investigation). | "launch-specific task definition" | `lambda/create-investigation/handler.py:L589-L590` | Name is a misnomer in source: a timestamp makes it per-launch. |
| **Lifecycle state** (session `ACTIVE/IDLE/CLOSED`, investigation `IDLE/ACTIVE/PENDING_CLOSURE/CLOSED`) | Not represented as a stored field or enum in any file of this domain. Provisioning code tests only ECS desired status, SSM `Active` sessions, access-point `LifeCycleState` and access-point tags. | — | `lambda/create-investigation/handler.py:L528-L530`, `lambda/common/investigation_store.py:L146-L149` | See Drift D-7: the names are doc vocabulary, not source identifiers (in this domain). |

---

## 3. Actors and principals

| Actor | Identity / credential it acts with | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| SRE running `session create` / `investigation create` (Lambda call) | STS session of the **invoker role**, session name `rosa-boundary-invoker`; plus the OIDC ID token carried in the event header `x-oidc-token` | CLI pre-run exchanges the ID token for the role (`AssumeRoleWithWebIdentity`, domain 01) | `DurationSeconds` 900 | `internal/cmd/cli.go:L120-L126`, `internal/cmd/cli.go:L158`, `internal/cmd/root.go:L101-L104`, `internal/lambda/client.go:L287` |
| SRE running `session create` after the Lambda returns (wait, Exec) | STS session of the **SRE shared role**, session name `rosa-boundary-<sanitized owner>` (fallback `rosa-boundary-sre`); role ARN = profile `sre_role_arn` else Lambda `role_arn` | Second role assumption with the same ID token | `DurationSeconds` 3600 | `internal/cmd/start_session.go:L108-L118`, `internal/cmd/start_session.go:L127-L130`, `internal/cmd/start_session.go:L148`, `internal/cmd/root.go:L101-L104` |
| SRE running `session list` / `investigation list` | STS session of the SRE shared role, session name `rosa-boundary-session` | CLI pre-run | 3600 s | `internal/cmd/cli.go:L117-L119`, `internal/cmd/cli.go:L127-L133` |
| create-investigation Lambda | Execution role `${prefix}-create-investigation-lambda` (trust: `lambda.amazonaws.com`) | Lambda service | Lambda-managed; function timeout 300 s | `deploy/account/modules/shared-iam/lambda-create-investigation.tf:L2-L7`, `deploy/regional/account-iam.tf:L22-L24`, `deploy/regional/lambda-create-investigation.tf:L82`, `deploy/regional/lambda-create-investigation.tf:L89` |
| Launched task | Task role and execution role copied from the base task definition (`iam:PassRole` limited to those two) | `RegisterTaskDefinition` + `RunTask` | task lifetime | `lambda/create-investigation/handler.py:L706-L707`, `deploy/regional/iam.tf:L306` |
| PagerDuty (external) | EventBridge partner event source `aws.partner/pagerduty.com/...` | Partner event bus | n/a | `deploy/regional/pagerduty-intake.tf:L13-L16`, `deploy/regional/pagerduty-intake.tf:L19-L22` |
| PagerDuty intake Lambda | Own role (trust: `lambda.amazonaws.com`); for PagerDuty REST it reads a bearer token from an SSM `SecureString` parameter on every delivery and never caches it | Lambda service; token "refreshed outside Boundary" | Token must expire in more than 60 s and at most 86400 s | `deploy/modules/pagerduty-intake/main.tf:L103-L113`, `lambda/pagerduty-intake/handler.py:L79-L98` |
| PagerDuty creator Lambda | Own role (trust: `lambda.amazonaws.com`); no human identity, no OIDC token | Invoked by the intake Lambda with `lambda:InvokeFunction` (IAM) | function timeout 30 s | `deploy/modules/pagerduty-create-investigation/main.tf:L39-L49`, `deploy/modules/pagerduty-create-investigation/main.tf:L135`, `deploy/modules/pagerduty-intake/main.tf:L135-L139`, `lambda/pagerduty-create-investigation/handler.py:L1-L7` |

Notes.

- The create Lambda performs **all** provisioning AWS calls with its own execution role; the caller's identity enters only as validated claims that become tag values. `[code-enforced]` `lambda/create-investigation/handler.py:L292-L306`.
- The Lambda returns `role_arn = SHARED_ROLE_ARN`; the CLI refuses a role outside the profile's `account_id`. `[code-enforced]` `lambda/create-investigation/handler.py:L284`, `internal/cmd/start_session.go:L116-L118`.
- A Function URL with `authorization_type = "AWS_IAM"` and a `lambda:InvokeFunctionUrl` permission for the invoker role is declared, but the CLI invokes the function directly through the SDK (`lambda:InvokeFunction`). `deploy/regional/lambda-create-investigation.tf:L113-L115`, `deploy/regional/lambda-create-investigation.tf:L134-L139`, `internal/lambda/client.go:L248-L251`, `deploy/regional/iam.tf:L285-L292`.

---

## 4. Entities and identifiers

| Entity / identifier | Format / regex / pattern | Minted by | Consumed by | Cardinality and relationships (stated or enforced) | Cite |
|---|---|---|---|---|---|
| `cluster_id` | `^[a-zA-Z0-9][a-zA-Z0-9_-]*$`, length 1–64 (human path). PagerDuty paths: `[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}` full-match. | Caller (CLI positional arg) or PagerDuty alert `body.details.cluster_id` | Lambda (path, tags, env, family, `startedBy`) | Not checked against any cluster inventory `[convention-only]`. One cluster id → any number of investigations (nothing limits it). | `lambda/create-investigation/handler.py:L465-L477`, `lambda/pagerduty-create-investigation/handler.py:L26`, `lambda/pagerduty-intake/handler.py:L140-L144` |
| `investigation_id` | Same regex and length as `cluster_id`. CLI generates a 3-word hyphenated petname when `--investigation-id` is omitted. PagerDuty: `pd-<incident_id>`. | Caller, CLI generator, or PagerDuty creator | Same as above | Unique only within a `cluster_id` (path is `/{cluster_id}/{investigation_id}`). | `lambda/create-investigation/handler.py:L196`, `internal/cmd/start_session.go:L70-L74`, `internal/cmd/create_investigation.go:L34-L38`, `lambda/pagerduty-create-investigation/handler.py:L51` |
| CLI-side identifier validation | None beyond "non-empty positional argument"; the Lambda regex is the only check. | — | — | — | `internal/cmd/cli.go:L247-L259`, `internal/cmd/cli.go:L369-L370` |
| Close-record key segment regex | `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` (allows `.`; wider than the request regex). | `safe_segment` | S3 admission prefixes | Any identifier accepted by the request regex also passes this one. | `lambda/common/investigation_store.py:L25`, `lambda/common/investigation_store.py:L64-L67` |
| PagerDuty `incident_id` | `[A-Z0-9]{1,61}` full-match (61 leaves room for `pd-` inside 64). | PagerDuty event `detail.incident.id` | Intake and creator Lambdas | One incident → one investigation name `pd-<id>`. | `lambda/pagerduty-intake/handler.py:L73-L76`, `lambda/pagerduty-create-investigation/handler.py:L27-L28` |
| EFS access point (the investigation record) | ID `fsap-…` (AWS). Root `/{cluster_id}/{investigation_id}`, POSIX uid/gid 1000, creation permissions `0755`. | `efs.create_access_point` in the store module | Per-launch task definition volume; `investigation list`; close service; reapers | Source enforces at most one usable match per pair: a second path match raises 409. | `lambda/common/investigation_store.py:L167-L191`, `lambda/common/investigation_store.py:L137-L140` |
| EFS access point root path length (PagerDuty path only) | `len("/{cluster_id}/{investigation_id}") <= 100` | PagerDuty creator | — | Not checked on the human path (2 × 64 + 2 = 130 characters possible). | `lambda/pagerduty-create-investigation/handler.py:L52-L53`, `lambda/create-investigation/handler.py:L468-L469` |
| EFS `ClientToken` | `sha256(json.dumps([efs_filesystem_id, cluster_id, investigation_id], separators=(',',':')))` hex (64 chars) | Store module | EFS idempotency | Same token from both entrypoints; "not a cross-entrypoint lock". | `lambda/common/investigation_store.py:L159-L169`, `lambda/create-investigation/test_handler.py:L3195-L3202` |
| Access-point tags (human path) | `Name={cluster_id}-{investigation_id}`, `BoundaryResource=investigation`, `ClusterID`, `InvestigationID`, `oidc_sub`, `username`, `ManagedBy=rosa-boundary-lambda`, `CreatedAt=<UTC ISO>Z` | Store module with provenance from the handler | Admission checks, list, close service | `oidc_sub`/`username` are the creator's and are never rewritten. | `lambda/common/investigation_store.py:L182-L190`, `lambda/create-investigation/handler.py:L548-L550` |
| Access-point tags (PagerDuty path) | Same, with `PagerDutyIncidentID=<incident_id>` in place of `oidc_sub`/`username` | PagerDuty creator | `investigation list` label, close service | PagerDuty creator role may only create with exactly this key set `[IAM-enforced]`. | `lambda/pagerduty-create-investigation/handler.py:L65-L67`, `deploy/modules/pagerduty-create-investigation/main.tf:L23-L36` |
| ECS task (the session record) | Task ARN; session ID = last ARN segment | `ecs.run_task` | CLI wait/join/list, reapers, close service | One task belongs to exactly one investigation (tags + `startedBy`). Many tasks per investigation over time; intended at most one running (not atomic, see F-PR-9). | `lambda/create-investigation/handler.py:L976-L999`, `internal/cmd/start_session.go:L99-L100` |
| `startedBy` | First 36 hex chars of `sha256("{cluster_id}:{investigation_id}")` | Lambda at `RunTask`; recomputed by CLI and reaper | `ListTasks(startedBy=…)` in the Lambda and the CLI | Deterministic per investigation; the CLI copy must stay "in lockstep" (tested against a fixed digest). | `lambda/create-investigation/handler.py:L51-L64`, `internal/aws/ecs.go:L517-L521`, `internal/aws/ecs_test.go:L187-L191` |
| Task tags | `BoundaryResource=session`, `oidc_sub`, `<ABAC_TAG_KEY>=<value>`, `investigation_id`, `cluster_id`, `access_point_id`, `task_timeout`, `created_at` (naive UTC ISO, no `Z`), and `deadline` (= `created_at` + timeout) only when `task_timeout > 0` | Lambda (in `RunTask` and again with `TagResource`) | IAM ABAC (domain 01), lists, reapers | Different key case from the access-point tags (`cluster_id` vs `ClusterID`). | `lambda/create-investigation/handler.py:L931-L946`, `lambda/create-investigation/handler.py:L1022` |
| ABAC tag key / value | Key = env `ABAC_TAG_KEY` (default `uuid`). Value = the single non-blank string in `claims["https://aws.amazon.com/tags"]["principal_tags"][key]`; when key is `username` and the tag is absent, falls back to `preferred_username`; otherwise 403. | Verified claims | Task tag | Exactly one value required. | `lambda/create-investigation/handler.py:L89`, `lambda/create-investigation/handler.py:L230-L249` |
| `username` (creator display name) | `preferred_username` claim, else `email`, else the literal `unknown` | Verified claims | Access-point tag `username`, response `owner`, log/metric property `ActorUsername` | Display value, not validated for uniqueness. | `lambda/create-investigation/handler.py:L214-L215` |
| Per-launch task-definition family | `{base family}-{cluster_id}-{investigation_id}-{YYYYMMDDTHHMMSS}` (UTC, second resolution) | Lambda | `RunTask`; close service/reaper (family prefix; domain 03) | One registration per launch attempt that reaches registration. | `lambda/create-investigation/handler.py:L589-L590`, `lambda/create-investigation/test_handler.py:L2493-L2520` |
| Base task-definition family | `${var.project}-${var.stage}` | Terraform | Lambda env `TASK_DEFINITION` | — | `deploy/regional/ecs.tf:L62-L63`, `deploy/regional/lambda-create-investigation.tf:L40` |
| Function name | `${var.project}-${var.stage}-create-investigation` | Terraform | CLI setting `lambda_function_name` | — | `deploy/regional/lambda-create-investigation.tf:L80` |
| Kube-proxy secret reference | `arn:aws:secretsmanager:{region}:{account}:secret:rosa-boundary/clusters/{cluster_id}/kubeconfig` (prefix hard-coded) | Lambda, only when the base definition has a `kube-proxy` container | ECS at task start | — | `lambda/create-investigation/handler.py:L650-L653`, `lambda/create-investigation/handler.py:L694-L701` |
| ECS Exec target string used for the shell check | `ecs:{ecs_cluster}_{task_id}_{runtimeId}` | Close-requests helper | `ssm.describe_sessions(State='Active')` | One query per container with a runtime id. | `lambda/create-investigation/close_requests.py:L186-L187` |

---

## 5. States and transitions

Source in this domain stores no lifecycle state. The observable states are AWS resource states and tags.

### 5.1 Investigation (access point + admission)

| State (as observed by source) | Transition | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| absent → `creating` | `CreateAccessPoint` | `investigation create`, `session create` (no existing access point), PagerDuty creator | create Lambda / PagerDuty creator | Durable admission passes twice (before lookup and immediately before create); lookup found no path match | `lambda/create-investigation/handler.py:L825-L839`, `lambda/pagerduty-create-investigation/handler.py:L60-L67` |
| `creating` → `available` | EFS-side; polled | Store polls up to 6 times, 1 s apart | create Lambda | `LifeCycleState == 'available'`; any state other than `available`/`creating` → 409 "not usable"; still not available after the polls → 503 "not ready; retry" | `lambda/common/investigation_store.py:L119`, `lambda/common/investigation_store.py:L142-L154` |
| `available`, open → reused | none (no write) | Any later create for the same pair | create Lambda | Path and both tags match; no admission block | `lambda/common/investigation_store.py:L123-L147` |
| open → admission-blocked: closing | tag `AuditCloseSeal` or `AuditCloseRequest` present (written by domain 03) | — | — | 409 with reason text | `lambda/common/investigation_store.py:L41-L46` |
| open → admission-blocked: expired | `now >= CreatedAt + INVESTIGATION_EXPIRY_HOURS` (default 168) | time | — | 409 "Investigation has expired; start a new investigation ID"; unparsable `CreatedAt` or one without an offset → 409 "Cannot verify investigation expiry" | `lambda/common/investigation_store.py:L47-L60` |
| open → admission-blocked: legacy | No `CreatedAt` tag and `ManagedBy == rosa-boundary-lambda` | — | — | 409 "Legacy investigation is retiring". With no `CreatedAt` and a different/absent `ManagedBy`, no block is returned. | `lambda/common/investigation_store.py:L47-L51` |
| any → retired id | Any object under `_boundary-close/requests/{cluster}/{inv}/` or the exact key `_boundary-close/status/{cluster}/{inv}.json` | close service / reaper (domain 03) | — | 409 "Investigation has a durable close record; start a new investigation ID", including after the access point is deleted | `lambda/common/investigation_store.py:L80-L103` |

### 5.2 Session (ECS task) — provisioning portion

| State | Transition | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| none → launched (ECS `PROVISIONING`/`PENDING`) | `RunTask` | `session create` | create Lambda | All admission checks; no other visible task for the `startedBy` beyond those just stopped | `lambda/create-investigation/handler.py:L954-L992` |
| launched → `RUNNING` | ECS-side | — | ECS | CLI polls `DescribeTasks` every 2 s for at most 10 min | `internal/aws/ecs.go:L80`, `internal/aws/ecs.go:L99-L108` |
| launched → stop requested (late close) | `StopTask(reason='Investigation close observed after launch')` | Durable close record or close marker observed after `RunTask` | create Lambda | — | `lambda/create-investigation/handler.py:L1002-L1016`, `lambda/create-investigation/handler.py:L1030-L1044` |
| launched → stop requested (launch failure) | `StopTask(reason='Launch failed')` | `ClientError` after `RunTask` (for example from `TagResource`) | create Lambda | Only `ClientError` is handled here | `lambda/create-investigation/handler.py:L1052-L1069` |
| existing task `RUNNING` (desired) → stop requested (handover) | `StopTask(reason="Investigation handover: replaced by new task")` | Different caller's `session create` for the same pair | create Lambda | Section 6.3 | `lambda/create-investigation/handler.py:L858-L862` |
| stop requested → `STOPPED` | ECS-side | Lambda waiter `tasks_stopped`, delay 6 s × 25 attempts | create Lambda | Waiter failure aborts the launch with 500 | `lambda/create-investigation/handler.py:L869-L889` |

### 5.3 Per-launch task definition

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| none → ACTIVE | `RegisterTaskDefinition` | every non-`skip_task` launch that passes admission | — | `lambda/create-investigation/handler.py:L909-L921` |
| ACTIVE → INACTIVE (abandoned) | `DeregisterTaskDefinition`, best effort | late admission/marker/peer failure before launch; `RunTask` failures; late close after launch; `ClientError` after launch | Errors are logged and swallowed | `lambda/create-investigation/handler.py:L440-L448`, `lambda/create-investigation/handler.py:L967-L970`, `lambda/create-investigation/handler.py:L994-L997`, `lambda/create-investigation/handler.py:L1008`, `lambda/create-investigation/handler.py:L1054` |
| ACTIVE → INACTIVE (normal) | by close service / reaper | domain 03 | — | — |

### 5.4 PagerDuty intake message

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| event → queued | EventBridge rule target SQS | `incident.trigger` on an approved service id | Rule pattern on `source`, `detail-type = "PagerDuty Webhook"`, `detail.event`, `detail.incident.service.id` | `deploy/modules/pagerduty-intake/main.tf:L22-L33`, `deploy/modules/pagerduty-intake/main.tf:L88-L96` |
| queued → processed | Lambda returns no batch failure | success, or `name_collision` | — | `lambda/pagerduty-intake/handler.py:L197-L204`, `lambda/pagerduty-intake/handler.py:L207-L217` |
| queued → retried | Lambda reports the message id as failed | any exception | visibility timeout `6 × timeout_seconds` (default 90 s → 540 s) | `lambda/pagerduty-intake/handler.py:L213-L216`, `deploy/modules/pagerduty-intake/main.tf:L41-L44`, `deploy/modules/pagerduty-intake/variables.tf:L60-L63` |
| retried → dead-lettered | `maxReceiveCount = 5` | — | DLQ retention 1209600 s | `deploy/modules/pagerduty-intake/main.tf:L35-L39`, `deploy/modules/pagerduty-intake/main.tf:L45-L49` |

---

## 6. Data-flow traces

### 6.1 Create-investigation Lambda: actions and request gate (all requests)

Event shape: `{ "headers": {...}, "body": "<JSON string>" }`; response shape `{statusCode, headers, body}`. `lambda/create-investigation/handler.py:L39-L48`, `internal/lambda/client.go:L181-L190`.

**Accepted `action` values**

| `action` | Requires OIDC token | What it does | Owner |
|---|---|---|---|
| *(absent)* | yes | Create/reuse the investigation access point; unless `skip_task` is truthy, launch a session | this file |
| `get_config` | **no** (IAM invoke permission only) | Returns `supports_close_session: true`, `lambda_function_name`, `invoker_role_arn`, `sre_role_arn`, `efs_filesystem_id`, `ecs_cluster_name`, `aws_region`, `keycloak_url`, `keycloak_realm`, `oidc_client_id` from Lambda env | domain 01 consumes |
| `close_session` | yes | Stop one idle task of another creator (close service) | domain 03 |
| `request_close` | yes | Record a close request | domain 03 |
| `close_status` | yes | Read close status | domain 03 |
| `register_auto_close` | yes | Record auto-close intent for a task | domain 03 |
| `cancel_auto_close` | yes | Withdraw auto-close intent | domain 03 |
| any other value (including `null`) | — | 400 `Unsupported action`; never falls through to create | this file |

Cites: `lambda/create-investigation/handler.py:L126-L127`, `lambda/create-investigation/handler.py:L141-L142`, `lambda/create-investigation/close_requests.py:L97`, `lambda/create-investigation/close_requests.py:L853-L859`, `lambda/create-investigation/handler.py:L1072-L1093`, `lambda/create-investigation/test_handler.py:L3380-L3386`.

**Gate order** (first failing check answers) `[code-enforced]`:

1. Body must be JSON (400 `Invalid JSON in request body`) and a JSON object (400). `lambda/create-investigation/handler.py:L118-L124`
2. `action == 'get_config'` → return config, no token. `lambda/create-investigation/handler.py:L126-L127`
3. Token from header `x-oidc-token`, else `Authorization: Bearer …`; absent → 401. `lambda/create-investigation/handler.py:L131-L139`
4. `action` present and not a close action → 400. `lambda/create-investigation/handler.py:L141-L142`
5. Required env (`KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`, `ECS_CLUSTER`, `TASK_DEFINITION`, `SUBNETS`, `SECURITY_GROUP`, `EFS_FILESYSTEM_ID`, `SHARED_ROLE_ARN`) and non-empty `REQUIRED_GROUPS` → else 500 `Lambda configuration error`. `lambda/create-investigation/handler.py:L147-L166`
6. `investigation_id` and `cluster_id` present → else 400. `lambda/create-investigation/handler.py:L168-L174`
7. Only when `action` is absent: `task_timeout` validation (section 6.4) → else 400. `lambda/create-investigation/handler.py:L178-L192`
8. Identifier regex/length for both ids → else 400. `lambda/create-investigation/handler.py:L195-L200`
9. Token verification (domain 01) → else 401; `sub` must be a non-blank string → else 401. `lambda/create-investigation/handler.py:L204-L213`
10. ABAC claim (section 4) → else 403 `Missing required ABAC claim: <key>`. `lambda/create-investigation/handler.py:L230-L249`
11. Group check: at least one of `REQUIRED_GROUPS` in `claims.groups` (list) or, when that is empty/absent, `claims.realm_access.roles` → else 403. `lambda/create-investigation/handler.py:L219-L224`, `lambda/create-investigation/handler.py:L254-L260`
12. Close actions dispatch here (`handle_close_action`); otherwise creation continues. `lambda/create-investigation/handler.py:L266-L268`

Checks 6–8 run **before** token verification, so an unauthenticated caller with invoke permission can observe input-validation errors. `lambda/create-investigation/handler.py:L168-L208`, `lambda/create-investigation/test_handler.py:L3368`.

### 6.2 `investigation create <cluster-id> [--investigation-id ID]` (workspace-only)

1. CLI pre-run: requires `account_id`, `aws_region`, `keycloak_url`, `invoker_role_arn`, `lambda_function_name`; assumes the invoker role (900 s). `internal/cmd/cli.go:L116-L126`, `internal/cmd/cli.go:L158`
2. CLI: generate a petname id if none given; `Lambda.Invoke` with header `x-oidc-token` and body `{cluster_id, investigation_id, skip_task: true}`. `task_timeout` is omitted (zero value, `TaskTimeoutSet` false). `internal/cmd/create_investigation.go:L34-L50`, `internal/lambda/client.go:L315-L317`, `internal/lambda/client.go:L52-L61`, `internal/lambda/client_test.go:L248-L268`
3. Lambda gate (6.1). Because `action` is absent, the omitted `task_timeout` takes `TASK_TIMEOUT_DEFAULT` and is still validated against the minimum and the 28800 cap. `lambda/create-investigation/handler.py:L178-L187`
4. `create_investigation_task(skip_task=True)`:
   1. `require_durable_admission`: `s3.list_objects_v2(Bucket=S3_AUDIT_BUCKET, Prefix=…, MaxKeys=1, ExpectedBucketOwner=AWS_ACCOUNT_ID)` for the requests prefix and the status key. Unset bucket/account → 503 `Close admission is not configured`; any record → 409; lookup error or inconsistent listing → 503 `Cannot verify durable close state`. `lambda/create-investigation/handler.py:L820-L825`, `lambda/common/investigation_store.py:L87-L111`
   2. `find_existing_access_point`: paginate every access point on the filesystem. For each: if the root path equals `/{cluster}/{inv}` apply the admission block (409); if path-match ≠ tag-match → 409 `Access point tags and root path disagree`; second match → 409 `Multiple access points match`. `lambda/common/investigation_store.py:L117-L140`
   3. No existing-task lookup and no handover check when `skip_task` is true. `lambda/create-investigation/handler.py:L830-L834`, `lambda/create-investigation/test_handler.py:L1565`
   4. If none found: durable admission again, then `create_access_point` (section 4 tags, `ClientToken`), emit the `InvestigationCreations` metric, then re-find by the returned id and wait for `available`. On `AccessPointAlreadyExists` the id comes from the error response; if it carries none → 503. `lambda/create-investigation/handler.py:L835-L839`, `lambda/common/investigation_store.py:L165-L206`
   5. Durable admission once more, then return `{taskArn: '', accessPointId}`. `lambda/create-investigation/handler.py:L892-L897`
5. Response 200: `message = "Investigation created (no task launched)"`, `role_arn`, `task_arn: ""`, `access_point_id`, `task_definition_arn: ""`, ids, `owner`, `task_timeout`. `lambda/create-investigation/handler.py:L310-L328`
6. CLI requires a non-empty `access_point_id`; prints text or JSON `{profile, cluster_id, investigation_id, access_point_id}` and a suggested `session create` command. `internal/lambda/client.go:L321-L323`, `internal/cmd/create_investigation.go:L63-L86`

No task definition is registered in this mode. `lambda/create-investigation/test_handler.py:L2567`.

### 6.3 `session create <cluster-id> [--investigation-id ID]` — Lambda side

1. CLI pre-run as 6.2 step 1, additionally requiring `ecs_cluster_name`. `internal/cmd/cli.go:L121-L126`
2. CLI invokes with `{cluster_id, investigation_id, task_timeout}`; `task_timeout` is **always** sent (`TaskTimeoutSet: true`), including an explicit `0`. `internal/cmd/start_session.go:L87-L92`, `internal/lambda/client.go:L54-L59`
3. Lambda gate (6.1); `task_creation_outcome` is preset to `failure` before the creation call. `lambda/create-investigation/handler.py:L289-L290`
4. Durable admission (#1), then access-point lookup as in 6.2. `lambda/create-investigation/handler.py:L825-L826`
5. **Existing-task lookup**: `ecs.list_tasks(cluster, startedBy=<hash>)` paginated, with no `desiredStatus` argument. `lambda/create-investigation/handler.py:L526-L531`
6. **Handover preflight** (`verify_handover`) over every listed ARN, before any stop `[code-enforced]`:
   - `describe_tasks(include=['TAGS'])` per ARN; API error, `failures`, or anything other than exactly the requested task → 500. `lambda/create-investigation/handler.py:L727-L739`
   - Let `owner` = task tag `<ABAC_TAG_KEY>`, `subject` = task tag `oidc_sub`. If `owner == caller ABAC value` **or** `subject == caller sub`: when both match → 409 "You already have a task for investigation …" with `existing_session_id`; when only one matches → 409 "Existing session identity only partially matches; replacement refused". `lambda/create-investigation/handler.py:L742-L759`
   - Second pass over the remaining candidates: `owner` and `subject` must both be non-blank strings → else 500 `Cannot verify existing task ownership`. `lambda/create-investigation/handler.py:L762-L764`
   - `active_session_count`: for each container, `ssm.describe_sessions(State='Active', Filters=[Target=ecs:{cluster}_{taskId}_{runtimeId}])`, all pages. Any active session → 409 "Investigation … is currently locked by an active session." No containers, a missing `runtimeId`, a malformed page or a repeated token → `incomplete` → 500. SSM API error → 500. `lambda/create-investigation/handler.py:L766-L784`, `lambda/create-investigation/close_requests.py:L177-L204`
7. If no access point existed: durable admission (#2), create it (6.2 step 4.4), then run the whole handover preflight **again** when tasks were found. `lambda/create-investigation/handler.py:L835-L844`, `lambda/create-investigation/test_handler.py:L1409`
8. **Stop phase** (only when tasks were found). For each: durable admission, `close_marker` (re-reads access-point tags; a block → 409), `ecs.stop_task(reason="Investigation handover: replaced by new task")`. `ClientError`/`BotoCoreError` on a stop is collected; then one `tasks_stopped` waiter (6 s × 25) for those whose stop was issued. Any collected failure → 500 "Failed to stop or wait for termination of existing tasks during handover" with `failed_tasks`. Stops already issued are not undone. `lambda/create-investigation/handler.py:L847-L889`
9. `sts.get_caller_identity()` for the account id; region from `AWS_REGION` (fallback `us-east-1`). `lambda/create-investigation/handler.py:L900-L901`
10. Durable admission, then **register the per-launch task definition** (section 6.5). `lambda/create-investigation/handler.py:L909-L921`
11. Build tags (section 4). `lambda/create-investigation/handler.py:L931-L946`
12. **Late pre-launch check**: durable admission, `close_marker` (409 on a block), then `list_tasks(startedBy)` again; any ARN not in the set found at step 5 → 409 "Another session appeared during launch; check session list before retrying." On `HandoverFailedError`/`ClientError`/`BotoCoreError` here the new task definition is deregistered (best effort) and the error re-raised; the access point is kept. `lambda/create-investigation/handler.py:L954-L970`, `lambda/create-investigation/test_handler.py:L1391`
13. **`RunTask`**: `cluster`, `taskDefinition=<new ARN>`, `launchType='FARGATE'`, `platformVersion='LATEST'`, `enableExecuteCommand=True`, `enableECSManagedTags=True`, `startedBy=<hash>`, `awsvpcConfiguration{subnets=SUBNETS, securityGroups=[SECURITY_GROUP], assignPublicIp='DISABLED'}`, `tags`. `failures` in the response → deregister the definition and raise (→ 500). `lambda/create-investigation/handler.py:L976-L997`
14. Durable admission after launch; a failure stops the new task and deregisters its definition. `lambda/create-investigation/handler.py:L1002-L1018`
15. `ecs.tag_resource(resourceArn=task_arn, tags=<same tags>)`. `lambda/create-investigation/handler.py:L1019-L1023`, `lambda/create-investigation/test_handler.py:L2939`
16. Durable admission again; `close_marker` again (an EFS error here is logged and treated as "no marker"); a marker → stop the task, deregister, 409 "…; session stop requested and close remains pending". `lambda/create-investigation/handler.py:L1030-L1044`
17. Return; handler answers 200 `message = "Investigation task created successfully"` with `role_arn`, `task_arn`, `access_point_id`, `task_definition_arn`, ids, `owner = username`, `task_timeout`. `lambda/create-investigation/handler.py:L1046-L1050`, `lambda/create-investigation/handler.py:L314-L328`
18. Error mapping: `HandoverFailedError` → its `status_code` (default 500) with body `{error, failed_tasks[, existing_session_id]}`; any other exception → 500 `Internal server error`. `lambda/create-investigation/handler.py:L330-L341`, `lambda/common/investigation_store.py:L28-L36`

### 6.4 Timeout / deadline rules

| Rule | Value | Enforcement | Cite |
|---|---|---|---|
| CLI flag `--session-timeout` | default `1h`; must be whole seconds in `0..8h` | `[code-enforced]` (CLI) | `internal/cmd/cli.go:L380`, `internal/cmd/cli.go:L393-L395` |
| Lambda: value source | body `task_timeout`, else env `TASK_TIMEOUT_DEFAULT`, else `'3600'` | `[code-enforced]` | `lambda/create-investigation/handler.py:L179` |
| Lambda: type | `float` and `bool` rejected; `int()` conversion otherwise (numeric strings accepted) | `[code-enforced]` | `lambda/create-investigation/handler.py:L181-L183` |
| Lambda: range | `0 <= task_timeout <= 28800` | `[code-enforced]` | `lambda/create-investigation/handler.py:L184-L185` |
| Lambda: minimum | when `TASK_TIMEOUT_MINIMUM > 0` (default 30), `task_timeout >= minimum`; therefore `0` is rejected unless the minimum is `0` | `[code-enforced]` | `lambda/create-investigation/handler.py:L90`, `lambda/create-investigation/handler.py:L186-L187`, `lambda/create-investigation/test_handler.py:L3351` |
| Applies to | every request without `action`, including `skip_task`; not to close actions | `[code-enforced]` | `lambda/create-investigation/handler.py:L176-L178`, `lambda/create-investigation/test_handler.py:L325` |
| `deadline` tag | `created_at + task_timeout` only when `task_timeout > 0`; no in-Lambda timer | `[code-enforced]` (tag presence) | `lambda/create-investigation/handler.py:L943-L946`, `lambda/create-investigation/test_handler.py:L2925-L2937` |
| Task env `TASK_TIMEOUT` | string of the validated value, overriding the base definition's value | `[code-enforced]` | `lambda/create-investigation/handler.py:L642-L647` |
| Investigation expiry (admission) | `CreatedAt + INVESTIGATION_EXPIRY_HOURS` (env; default `168`; Terraform passes `investigation_grace_period_hours`) | `[code-enforced]` | `lambda/common/investigation_store.py:L56-L58`, `deploy/regional/lambda-create-investigation.tf:L60` |

Deadline enforcement itself (task reaper) is domain 03.

### 6.5 Task-definition clone (`register_investigation_task_definition`)

1. `describe_task_definition(taskDefinition=TASK_DEFINITION)` (family name → latest ACTIVE revision). `lambda/create-investigation/handler.py:L587`
2. Family name per section 4. `lambda/create-investigation/handler.py:L589-L590`
3. Volumes: keep every base volume except `sre-home`, `ocm-config`, `kubeconfig`, and `proxy-tmp` when no `kube-proxy` container exists; then append `sre-home` = EFS `{fileSystemId, transitEncryption: ENABLED, authorizationConfig{accessPointId: <investigation AP>, iam: ENABLED}}` and empty task-scoped volumes `ocm-config`, `kubeconfig`. `lambda/create-investigation/handler.py:L614-L640`
4. Mount points, every container: drop mounts whose source is a credential volume or whose canonical path is at or under `/home/sre/.config/ocm` or `/home/sre/.kube` (and exactly `/home/sre` for the `rosa-boundary` container); a non-absolute path or a `..` segment raises `ValueError`. `lambda/create-investigation/handler.py:L598-L612`, `lambda/create-investigation/handler.py:L656-L665`
5. Container `rosa-boundary`: env merged with overrides `CLUSTER_ID`, `INVESTIGATION_ID`, `S3_AUDIT_BUCKET`, `TASK_TIMEOUT`; mounts `sre-home → /home/sre`, `ocm-config → /home/sre/.config/ocm`, `kubeconfig → /home/sre/.kube` (all read-write) appended. `lambda/create-investigation/handler.py:L666-L693`
6. Container `kube-proxy` (if present): append secret `KUBECONFIG_DATA` with the hard-coded-prefix ARN. `lambda/create-investigation/handler.py:L694-L701`
7. `register_task_definition` arguments are exactly: `family`, `taskRoleArn`, `executionRoleArn`, `networkMode`, `containerDefinitions`, `volumes`, `requiresCompatibilities` (default `['FARGATE']`), `cpu`, `memory`. No `tags`, `ephemeralStorage`, `runtimePlatform` or other base fields are passed. `lambda/create-investigation/handler.py:L704-L716`
8. The base definition declares `ephemeral_storage { size_in_gib = var.task_ephemeral_storage_gib }` (default 21). Because step 7 does not pass `ephemeralStorage`, the registered per-launch definition does not carry that setting. `deploy/regional/ecs.tf:L71-L73`, `deploy/regional/variables.tf:L586-L589`, `lambda/create-investigation/handler.py:L704-L714`. `UNVERIFIED` what storage size a launched task actually receives; settle by describing a Lambda-registered task definition in a deployment. No test asserts the field either way (search of `lambda/create-investigation/test_handler.py` for `ephemeral` returns nothing).

### 6.6 `session create` — CLI side after the Lambda returns, up to RUNNING

1. Invoke error: a 409 carrying `existing_session_id` is rendered with an exact `session join` command; every other error says the outcome may be unknown and to inspect `session list --status all`. `internal/cmd/start_session.go:L24-L32`, `internal/lambda/client.go:L267-L273`
2. CLI requires a non-empty `task_arn`. `internal/lambda/client.go:L307-L309`
3. `sessionID = path.Base(task_arn)`; any later error is wrapped with the session id and a `session close … --yes` cleanup command. `internal/cmd/start_session.go:L99-L106`, `internal/cmd/start_session.go:L313-L316`
4. Role: profile `sre_role_arn` if set, else response `role_arn`; account check; assume it (3600 s) with the same ID token. `internal/cmd/start_session.go:L108-L118`, `internal/cmd/start_session.go:L148-L151`
5. ECS client is built with the **profile's ECS cluster name**, not the Lambda's `cluster_id`. `internal/cmd/start_session.go:L156-L160`
6. Unless `--no-wait`: `DescribeTasks` waiter, fixed 2 s interval, 10-minute cap, bounded additionally by the whole-command deadline (default 5 min without a controlling terminal, none with one). `internal/cmd/start_session.go:L189-L201`, `internal/aws/ecs.go:L99-L108`, `internal/cmd/cli.go:L72-L78`
7. Startup timings (`lambda_round_trip_ms`, `invoke_to_running_ms`, ECS `createdAt`/`pullStartedAt`/`pullStoppedAt`/`startedAt` deltas) go to debug output and, with `--verbose`, to JSON `startup_timings`. `internal/cmd/session_startup_timings.go:L12-L30`, `internal/cmd/start_session.go:L296-L298`
8. Progress display: only for `session create` without `--no-wait` and (connecting or `--with-credentials ocm`), text output, stderr a terminal at least 68 columns wide, `TERM != dumb`. Phases: 0 "Authenticating to Boundary"/"Launching task", 1 "Assuming SRE role", 2 "Waiting for ECS RUNNING", 3 "Task running". `internal/cmd/session_start_progress.go:L46-L47`, `internal/cmd/session_start_progress.go:L63-L73`, `internal/cmd/start_session.go:L85`, `internal/cmd/start_session.go:L123`, `internal/cmd/start_session.go:L190`, `internal/cmd/start_session.go:L199`
9. Flags: connecting is the default (`startConnect = !--no-connect && !--no-wait`) and requires a terminal; `--no-wait` returns status `launched` without confirming RUNNING. `internal/cmd/cli.go:L372-L373`, `internal/cmd/cli.go:L417-L421`, `internal/cmd/start_session.go:L320-L322`
10. From here (OCM credential configuration, Exec agent wait, attach) → domain 04. Hand-off point: `internal/cmd/start_session.go:L211-L229`.

`session join <session-id>` up to RUNNING: `DescribeTasks` with tags; refuses when `desiredStatus != RUNNING`; when `lastStatus != RUNNING` it waits with the same waiter unless `--no-wait`. Before that, the CLI requires the token subject to equal the task's creator subject. `internal/cmd/join_session.go:L225-L243`, `internal/cmd/join_session.go:L119-L125`.

### 6.7 `session list [--status RUNNING|STOPPED|all]`

1. CLI pre-run: SRE shared role (3600 s); requires `sre_role_arn`, `ecs_cluster_name`. `internal/cmd/cli.go:L127-L133`
2. `ListTasks(cluster, desiredStatus)` paginated (two passes for `all`), then `DescribeTasks(include TAGS)` in batches of 100; an incomplete batch is an error. `internal/cmd/list_sessions.go:L48-L64`, `internal/aws/ecs.go:L143-L181`
3. Output per task: session id, **desired** status (not last status), `cluster_id` tag, `investigation_id` tag, creator = tag `uuid` else tag `username`, `startedAt`. `internal/aws/ecs.go:L555-L561`, `internal/cmd/list_sessions.go:L66-L103`
4. **No owner filter on either side**: the CLI lists every task in the ECS cluster, and the SRE shared role allows `ecs:ListTasks`/`ecs:DescribeTasks` on `*` without a tag condition. Tasks not launched by Boundary would also be listed (with empty tag columns). `internal/aws/ecs.go:L129-L131`, `deploy/regional/iam.tf:L223-L229`
5. The creator column reads only `uuid` then `username`; a deployment with another `ABAC_TAG_KEY` shows an empty creator. `internal/cmd/list_sessions.go:L69-L72`

### 6.8 `investigation list [--cluster-id ID]`

1. CLI pre-run: SRE shared role; requires `sre_role_arn`, `efs_filesystem_id`. `internal/cmd/cli.go:L127-L130`
2. `DescribeAccessPoints(FileSystemId)` paginated; keep access points with both `ClusterID` and `InvestigationID` tags; optional client-side `ClusterID` filter. Access points in any lifecycle state are included. `internal/aws/efs.go:L106-L141`
3. Output: `InvestigationID`, `ClusterID`, creator, access point id, EFS lifecycle state. Text creator label = `PagerDuty (<incident>)` when `PagerDutyIncidentID` is set, else `uuid`, else `username`; JSON `owner` = `uuid` else `username` (no PagerDuty label). `internal/cmd/list_investigations.go:L55-L77`, `internal/cmd/list_investigations.go:L80-L106`
4. **No owner filter on either side**: IAM grants `elasticfilesystem:DescribeAccessPoints` on the filesystem ARN unconditionally. `deploy/regional/iam.tf:L230-L235`
5. Human-created access points carry `username` and `oidc_sub` but no `uuid` tag, so the shown creator is the `username` display value. `lambda/create-investigation/handler.py:L548-L550`, `internal/cmd/list_investigations.go:L65-L68`

### 6.9 PagerDuty intake → investigation

1. PagerDuty partner event source delivers to an EventBridge bus named after the source. Rule matches `source`, `detail-type = "PagerDuty Webhook"`, `detail.event = "incident.trigger"`, `detail.incident.service.id ∈ service_ids`. `deploy/regional/pagerduty-intake.tf:L19-L22`, `deploy/modules/pagerduty-intake/main.tf:L22-L33`
2. Target: SQS intake queue (SSE; queue policy allows `sqs:SendMessage` only from that rule and denies all other senders). `deploy/modules/pagerduty-intake/main.tf:L60-L86`
3. Event source mapping: batch size 1, `maximum_concurrency = 5`, `ReportBatchItemFailures`, `enabled = !paused`. `deploy/modules/pagerduty-intake/main.tf:L191-L199`
4. Intake Lambda re-checks source, detail type, event, service id and the incident id regex. `lambda/pagerduty-intake/handler.py:L63-L76`
5. Reads the token (`ssm:GetParameter`, `WithDecryption`), requiring `SecureString`, a token charset match and `60 < expires_at - now <= 86400`. `lambda/pagerduty-intake/handler.py:L79-L98`
6. `GET {API_BASE_URL}/incidents/{id}/alerts?limit=100&offset=N` with `Authorization: Bearer`, redirects disabled, 5 s timeout, body ≤ 256 KiB, at most 10 pages. Exactly one distinct `body.details.cluster_id` must appear across all pages. `lambda/pagerduty-intake/handler.py:L101-L153`
7. Route lookup: `ROUTES[cluster_id]` → creator function ARN; no entry → failure (no default destination). `lambda/pagerduty-intake/handler.py:L156-L161`, `deploy/regional/pagerduty-intake.tf:L46-L49`
8. `lambda.invoke(RequestResponse)` in the ARN's region with payload `{incident_id, cluster_id}`; only `TooManyRequestsException` is retried (up to 6 attempts, jittered exponential delay, within remaining time). `lambda/pagerduty-intake/handler.py:L167-L189`
9. Creator Lambda: event keys must be exactly `{cluster_id, incident_id}`; regex checks; `investigation_id = "pd-" + incident_id`; path length ≤ 100. `lambda/pagerduty-create-investigation/handler.py:L43-L53`
10. Durable admission → `find_existing_access_point` → (if none) durable admission → `create_investigation_access_point(provenance={'PagerDutyIncidentID': incident_id})`. `lambda/pagerduty-create-investigation/handler.py:L60-L67`
11. If the resulting access point's `ManagedBy != rosa-boundary-lambda` or its `PagerDutyIncidentID != incident_id` → return `{investigation_id, status: 'name_collision'}` (no change). `lambda/pagerduty-create-investigation/handler.py:L69-L72`, `lambda/pagerduty-create-investigation/test_handler.py:L107`
12. Durable admission once more → return `{access_point_id, investigation_id}`. All errors surface as a generic `RuntimeError`. `lambda/pagerduty-create-investigation/handler.py:L74-L86`
13. Intake validates `investigation_id == "pd-<incident>"` and `access_point_id` against `fsap-[0-9a-f]{17}`; a collision is logged and not retried. `lambda/pagerduty-intake/handler.py:L194-L204`
14. **No task is launched and no task definition is registered** on this path; the creator imports only access-point functions. `lambda/pagerduty-create-investigation/handler.py:L17-L22`

A later human `session create <cluster> --investigation-id pd-<incident>` reuses that access point through the ordinary path (6.3); nothing in the handover or admission code reads `PagerDutyIncidentID`. `lambda/common/investigation_store.py:L123-L147`.

---

## 7. Resource lifecycle

| Resource kind | Created by / when | Mutated by | Destroyed by / when | What survives | Cite |
|---|---|---|---|---|---|
| EFS access point (investigation) | create Lambda (`investigation create`, first `session create`) or PagerDuty creator | Never by this domain (no tag writes, no rename). Close tags are written by domain 03. | **Never by the create Lambda or the PagerDuty creator**: neither module calls `delete_access_point`; failure paths deliberately keep it "for the finalizer". Deleted by domain 03. | The EFS directory `/{cluster}/{inv}` (created by EFS on first use via `CreationInfo`) | `lambda/common/investigation_store.py:L159-L164`, `lambda/create-investigation/handler.py:L967-L970`, `lambda/create-investigation/test_handler.py:L2597`, `lambda/create-investigation/test_handler.py:L3257` |
| EFS directory | EFS, from the access point `RootDirectory.CreationInfo` (uid/gid 1000, `0755`) | Tasks mounting it | Not by this domain | — | `lambda/common/investigation_store.py:L174-L181` |
| Per-launch task definition | create Lambda, each launch | — | Best-effort deregister on abandoned launches (section 5.3); otherwise by domain 03 | A successfully launched session leaves its definition ACTIVE | `lambda/create-investigation/handler.py:L716-L719`, `lambda/create-investigation/handler.py:L440-L448` |
| ECS task (session) | create Lambda `RunTask` | `TagResource` once, immediately after launch | Handover stop by a later create; late-close stop; launch-failure stop; otherwise domains 03/04 | Stopped-task records for as long as ECS keeps them | `lambda/create-investigation/handler.py:L976-L992`, `lambda/create-investigation/handler.py:L1022` |
| Base task definition, static access point `/home/sre` | Terraform | Terraform | Terraform | The static access point is replaced in every per-launch definition and is therefore not the one sessions mount | `deploy/regional/ecs.tf:L88-L99`, `deploy/regional/efs.tf:L53-L74`, `lambda/create-investigation/handler.py:L622-L638` |
| SQS intake message | EventBridge rule | — | Deleted on success; DLQ after 5 receives | DLQ copy for 14 days | `deploy/modules/pagerduty-intake/main.tf:L35-L49` |

---

## 8. Junction assertions

| ID | Assertion | Enforcement | Enforced where | Test evidence |
|---|---|---|---|---|
| A-PR-1 | An investigation's provisioned record is exactly one EFS access point with root `/{cluster_id}/{investigation_id}` and matching `ClusterID`/`InvestigationID` tags; a path/tag disagreement or a second match refuses the request (409). | `[code-enforced]` | `lambda/common/investigation_store.py:L124-L140` | `lambda/create-investigation/test_handler.py:L3035-L3043`, `lambda/pagerduty-create-investigation/test_handler.py:L118` |
| A-PR-2 | Every session is launched against an access point: there is no code path to `RunTask` that skips access-point lookup/creation. | `[code-enforced]` | `lambda/create-investigation/handler.py:L826-L845` | `lambda/create-investigation/test_handler.py:L2227` |
| A-PR-3 | `cluster_id` and `investigation_id` match `^[a-zA-Z0-9][a-zA-Z0-9_-]*$`, 1–64 chars, before any AWS call. | `[code-enforced]` | `lambda/create-investigation/handler.py:L465-L477` | `lambda/create-investigation/test_handler.py:L478-L503` |
| A-PR-4 | An `action` value outside `get_config` and the five close actions never creates anything. | `[code-enforced]` | `lambda/create-investigation/handler.py:L141-L142` | `lambda/create-investigation/test_handler.py:L3380-L3386` |
| A-PR-5 | Only `get_config` is answered without an OIDC token. | `[code-enforced]` | `lambda/create-investigation/handler.py:L126-L139` | `lambda/create-investigation/test_handler.py:L3447`, `lambda/create-investigation/test_handler.py:L3526` |
| A-PR-6 | Creation requires membership in at least one `REQUIRED_GROUPS` entry and a single ABAC claim value; an empty group list is a configuration error (500), not open access. | `[code-enforced]` | `lambda/create-investigation/handler.py:L164-L166`, `lambda/create-investigation/handler.py:L242-L260` | `lambda/create-investigation/test_handler.py:L1014`, `lambda/create-investigation/test_handler.py:L229` |
| A-PR-7 | Any member of the required group may create a session in any open investigation, whoever created the access point: the access-point creator tags are not read by any creation check. | `[code-enforced]` (absence of a check) | `lambda/create-investigation/handler.py:L835-L845`, `lambda/common/investigation_store.py:L123-L147` | `lambda/create-investigation/test_handler.py:L3205-L3213` |
| A-PR-8 | A caller whose ABAC value **or** OIDC subject matches an existing task of the investigation cannot replace it (409); no stop is issued. | `[code-enforced]` | `lambda/create-investigation/handler.py:L746-L759` | `lambda/create-investigation/test_handler.py:L1632`, `lambda/create-investigation/test_handler.py:L1702-L1710` |
| A-PR-9 | A different caller replaces existing tasks only if every one has known creator tags and zero active SSM sessions on every container; unknown or incomplete evidence fails closed (500), an active session answers 409. | `[code-enforced]` | `lambda/create-investigation/handler.py:L762-L784` | `lambda/create-investigation/test_handler.py:L1856`, `lambda/create-investigation/test_handler.py:L1971`, `lambda/create-investigation/test_handler.py:L1732` |
| A-PR-10 | All candidates are checked before any stop is issued. | `[code-enforced]` | `lambda/create-investigation/handler.py:L829-L834` | `lambda/create-investigation/test_handler.py:L1906` |
| A-PR-11 | "At most one running task per investigation" is approximated by list-then-launch checks; it is not atomic (source comment: "this is not a distributed lock"). | `[code-enforced]` best effort; atomicity `[documented-not-enforced]` | `lambda/create-investigation/handler.py:L960-L966` | `lambda/create-investigation/test_handler.py:L1391` |
| A-PR-12 | The task's ABAC tag and `oidc_sub` come only from verified claims, never from the request body. | `[code-enforced]` | `lambda/create-investigation/handler.py:L292-L306`, `lambda/create-investigation/handler.py:L934-L935` | `lambda/create-investigation/test_handler.py:L2888`, `lambda/create-investigation/test_handler.py:L218` |
| A-PR-13 | The session is found by `startedBy = sha256(cluster:investigation)[:36]`, identical in Lambda and CLI. | `[code-enforced]` in each; equality `[convention-only]` backed by a pinned-digest test | `lambda/create-investigation/handler.py:L63-L64`, `internal/aws/ecs.go:L517-L521` | `internal/aws/ecs_test.go:L187-L191`, `lambda/create-investigation/test_handler.py:L2040` |
| A-PR-14 | A task gets a `deadline` tag unless `task_timeout == 0`, and `0` is accepted only when `TASK_TIMEOUT_MINIMUM == 0`. | `[code-enforced]` | `lambda/create-investigation/handler.py:L186-L187`, `lambda/create-investigation/handler.py:L944-L946` | `lambda/create-investigation/test_handler.py:L3351`, `lambda/create-investigation/test_handler.py:L3371`, `lambda/create-investigation/test_handler.py:L2925-L2937` |
| A-PR-15 | Session lifetime requested by a caller cannot exceed 28800 s. | `[code-enforced]` (Lambda and CLI) | `lambda/create-investigation/handler.py:L184-L185`, `internal/cmd/cli.go:L393-L395` | `lambda/create-investigation/test_handler.py:L3368`, `lambda/create-investigation/test_handler.py:L318` |
| A-PR-16 | An investigation id with any durable close request or status record cannot be created or launched again, even after its access point is deleted. | `[code-enforced]` | `lambda/common/investigation_store.py:L94-L103` | `lambda/pagerduty-create-investigation/test_handler.py:L198` (PagerDuty entrypoint; no equivalent found in `test_handler.py`). Seal refusal on the human path: `lambda/create-investigation/test_handler.py:L1359-L1373` |
| A-PR-17 | An access point older than `INVESTIGATION_EXPIRY_HOURS` admits no new session. | `[code-enforced]` | `lambda/common/investigation_store.py:L56-L58` | `lambda/create-investigation/test_close_requests.py:L723-L729` |
| A-PR-18 | The create Lambda never deletes an access point on failure. | `[code-enforced]` (no call exists in `handler.py` or the store) | `lambda/common/investigation_store.py:L159-L164` | `lambda/create-investigation/test_handler.py:L2597`, `lambda/create-investigation/test_handler.py:L3257` |
| A-PR-19 | Sessions mount the investigation access point with IAM authorization and transit encryption; credential paths are overlaid by task-scoped volumes on the SRE container only. | `[code-enforced]` | `lambda/create-investigation/handler.py:L627-L640`, `lambda/create-investigation/handler.py:L678-L693` | `lambda/create-investigation/test_handler.py:L2264`, `lambda/create-investigation/test_handler.py:L2774` |
| A-PR-20 | Tasks have no public IP and run in the configured subnets/security group with ECS Exec enabled. | `[code-enforced]` | `lambda/create-investigation/handler.py:L979-L990` | `startedBy` only: `lambda/create-investigation/test_handler.py:L2040`; none found for `assignPublicIp` |
| A-PR-21 | The Lambda may pass only the task role and the execution role. | `[IAM-enforced]` | `deploy/regional/iam.tf:L306` | none found |
| A-PR-22 | `session list` and `investigation list` show all creators' resources; no owner filter in CLI or IAM. | `[code-enforced]` (absence) / IAM unconditional | `internal/aws/ecs.go:L143-L148`, `deploy/regional/iam.tf:L223-L235` | none found |
| A-PR-23 | `session join` is refused client-side unless the token subject equals the task's creator subject (IAM ABAC on `ecs:ExecuteCommand` is domain 01/04). | `[code-enforced]` (CLI) | `internal/cmd/join_session.go:L119-L125` | none read |
| A-PR-24 | The PagerDuty creator role can create only access points tagged `BoundaryResource=investigation`, `ManagedBy=rosa-boundary-lambda`, `InvestigationID` like `pd-*`, a non-empty `PagerDutyIncidentID`, and no tag keys outside `Name, BoundaryResource, ClusterID, InvestigationID, PagerDutyIncidentID, ManagedBy, CreatedAt`. | `[IAM-enforced]` | `deploy/modules/pagerduty-create-investigation/main.tf:L23-L36`, `deploy/modules/pagerduty-create-investigation/main.tf:L71-L89` | none read (module `tests/` not opened) |
| A-PR-25 | The PagerDuty path never launches a session and holds no ECS permission. | `[IAM-enforced]` and `[code-enforced]` | `deploy/modules/pagerduty-create-investigation/main.tf:L64-L107`, `lambda/pagerduty-create-investigation/handler.py:L17-L22` | `lambda/pagerduty-create-investigation/test_handler.py:L45` |
| A-PR-26 | PagerDuty creation is serialized per region (`reserved_concurrent_executions = 1`); this does not serialize the human entrypoint. | `[IAM-enforced]` (AWS Lambda reserved-concurrency setting, not an IAM policy) | `deploy/modules/pagerduty-create-investigation/main.tf:L137-L141` | none found |
| A-PR-27 | PagerDuty never takes over a name owned by another creator: an existing non-PagerDuty or different-incident access point yields `name_collision`. | `[code-enforced]` | `lambda/pagerduty-create-investigation/handler.py:L69-L72` | `lambda/pagerduty-create-investigation/test_handler.py:L107`, `lambda/pagerduty-create-investigation/test_handler.py:L129`, `lambda/pagerduty-create-investigation/test_handler.py:L173` |
| A-PR-28 | Intake acts only on `incident.trigger` for approved service ids, rechecked in code after the EventBridge filter. | `[code-enforced]` + rule pattern | `lambda/pagerduty-intake/handler.py:L65-L72`, `deploy/modules/pagerduty-intake/main.tf:L25-L32` | `lambda/pagerduty-intake/test_handler.py:L43` |
| A-PR-29 | The intake queue accepts messages only from its EventBridge rule. | `[IAM-enforced]` (queue policy) | `deploy/modules/pagerduty-intake/main.tf:L63-L84` | none read |
| A-PR-30 | `[maintainer-stated 2026-11-09]` "The required group is the trust boundary. Investigations are a shared SRE resource: any member may hand over, reuse or close any investigation." Current source agrees for reuse (A-PR-7) and for handover from a **different** creator (A-PR-9); the same-creator case is now refused (A-PR-8), matching the stated intent "taking over from yourself is a bug". | see A-PR-7..9 | — | — |
| A-PR-31 | `[maintainer-stated 2026-11-09]` "The access point's owner tags name the creator permanently." Source: no code in this domain rewrites them. | `[code-enforced]` (absence) | `lambda/common/investigation_store.py:L182-L190` | `lambda/create-investigation/test_handler.py:L1277` |
| A-PR-32 | `[maintainer-stated 2026-11-09]` "An investigation requires a cluster ID, although nothing currently depends on that link." Source: `cluster_id` is required and used for path, tags, env, hash and (kube-proxy only) a secret name; it is never resolved. | `[code-enforced]` (required) / `[convention-only]` (meaning) | `lambda/create-investigation/handler.py:L172-L174` | `lambda/create-investigation/test_handler.py:L826` |

---

## 9. Artifacts and evidence

| Artifact | Location / name pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Access-point tags (creator provenance, `CreatedAt`) | EFS access point | create Lambda / PagerDuty creator | lists, admission, close service | Until the access point is deleted (domain 03); mutable by anyone with `elasticfilesystem:TagResource` | `lambda/common/investigation_store.py:L182-L190` |
| Task tags | ECS task | create Lambda | lists, reapers, IAM | As long as ECS retains the task | `lambda/create-investigation/handler.py:L932-L946` |
| EMF metric `InvestigationCreations` + event `investigation_created` | Lambda log group `/aws/lambda/${project}-${stage}-create-investigation`; namespace `ROSABoundary`, dimension `ECSCluster`; properties `ActorUsername`, `ClusterID`, `InvestigationID`, `AccessPointID` | create Lambda, only when it actually created the access point (not on reuse, not on the PagerDuty path) | CloudWatch | `log_retention_days` | `lambda/create-investigation/handler.py:L536-L546`, `deploy/regional/lambda-create-investigation.tf:L4-L6`, `lambda/create-investigation/test_handler.py:L259` |
| EMF metric `TaskCreationRequests` | same log group; namespace `ROSABoundary`, dimensions `ECSCluster`, `Outcome` ∈ `success`/`failure`/`blocked`; optional non-dimension property `ActorUUID` (normalized UUID from `principal_tags.uuid`) | create Lambda, once per non-`skip_task` creation attempt that passed authorization | CloudWatch | `log_retention_days` | `lambda/create-investigation/handler.py:L347-L372`, `lambda/create-investigation/handler.py:L272-L279`, `lambda/create-investigation/handler.py:L330-L332`, `lambda/create-investigation/test_handler.py:L411-L441` |
| Lambda log lines (redacted headers, user/sub/ABAC value, group decisions, task ARNs) | same log group | create Lambda | operators | `log_retention_days` | `lambda/create-investigation/handler.py:L112-L115`, `lambda/create-investigation/handler.py:L251` |
| Per-launch task definition (family encodes cluster, investigation, UTC second) | ECS | create Lambda | reaper (idle estimate, domain 03) | Until deregistered | `lambda/create-investigation/handler.py:L589-L590` |
| PagerDuty intake/creator logs | `/aws/lambda/${name}` each | Lambdas | operators | `log_retention_days` (module default 30) | `deploy/modules/pagerduty-intake/main.tf:L98-L101`, `deploy/modules/pagerduty-create-investigation/main.tf:L53-L57` |
| CLI result | stdout text/JSON: `profile`, `session_id`, `ecs_cluster`, `cluster_id`, `investigation_id`, `task_id`, `task_arn`, `session_timeout`, `task_timeout`, `access_point_id`, `role_arn`, `status` | CLI | user | — | `internal/cmd/start_session.go:L335-L354` |

`TaskCreationRequests` is not emitted for `get_config`, `skip_task`, missing/invalid token, unauthorized, invalid input or configuration errors. `lambda/create-investigation/test_handler.py:L411-L441`.

---

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-PR-1 | `S3_AUDIT_BUCKET` or `AWS_ACCOUNT_ID` unset in the Lambda | Every create returns 503 `Close admission is not configured` | none (configuration) | `lambda/common/investigation_store.py:L87-L90` |
| F-PR-2 | S3 admission listing fails or is inconsistent | 503; nothing created | caller retries | `lambda/common/investigation_store.py:L104-L111` |
| F-PR-3 | Access point created but not `available` within 6 polls | 503 "not ready; retry"; access point exists (possibly `creating`); `InvestigationCreations` already emitted | A retry finds and reuses it (same client token) | `lambda/common/investigation_store.py:L152-L154`, `lambda/create-investigation/test_handler.py:L3183`, `lambda/create-investigation/test_handler.py:L247` |
| F-PR-4 | `create_access_point` response lost | Access point exists | Retry with the same token resolves to it | `lambda/create-investigation/test_handler.py:L3216-L3230` |
| F-PR-5 | Access point in a lifecycle state other than `available`/`creating` (for example `deleting`, `error`) | 409 "not usable"; the pair cannot be used while that access point is listed | none in this domain | `lambda/common/investigation_store.py:L148-L149`, `lambda/create-investigation/test_handler.py:L3233-L3252` |
| F-PR-6 | Two access points with the same root path | 409 "Multiple access points match…; contact the operator" for every create | none in this domain | `lambda/common/investigation_store.py:L137-L139` |
| F-PR-7 | Any access point on the filesystem whose tags match the pair but whose path does not (or the reverse) | 409 for that pair | none in this domain | `lambda/common/investigation_store.py:L131-L134` |
| F-PR-8 | Handover: a stop or the stopped-waiter fails | 500; tasks whose stop was issued stay stopping/stopped; **no new task**; access point kept | caller retries (a retry sees remaining tasks and re-runs the preflight) | `lambda/create-investigation/handler.py:L865-L889`, `lambda/create-investigation/test_handler.py:L1777`, `lambda/create-investigation/test_handler.py:L1815` |
| F-PR-9 | Two creates for the same pair both list no tasks, both pass the late check, both `RunTask` | Two running tasks on one workspace | none; acknowledged in a source comment (ROSAENG-67463) | `lambda/create-investigation/handler.py:L960-L966` |
| F-PR-10 | Task definition registered, then a late admission/marker/peer check fails | Definition deregistered best effort; if deregistration fails it stays ACTIVE and unused; access point kept; predecessors already stopped | Left for the close service/reaper | `lambda/create-investigation/handler.py:L967-L970`, `lambda/create-investigation/handler.py:L444-L448` |
| F-PR-11 | `RunTask` returns `failures` | Definition deregistered; generic 500 | caller retries | `lambda/create-investigation/handler.py:L994-L997` |
| F-PR-12 | `TagResource` (or another call after `RunTask`) raises `ClientError` | Definition deregistered; `StopTask('Launch failed')` attempted; stop failure only logged; 500 | Task may keep running if the stop failed; CLI has no session id in that case because the Lambda returned an error | `lambda/create-investigation/handler.py:L1052-L1069` |
| F-PR-13 | A non-`ClientError` exception after `RunTask` (for example a `BotoCoreError` timeout from `tag_resource`) | Not caught by the `except ClientError` block: the launched task is **not** stopped and its definition is not deregistered; handler answers 500 `Internal server error` | none in the Lambda; the CLI error text says the outcome may be unknown and to inspect `session list --status all`; the task still carries the `RunTask` tags | `lambda/create-investigation/handler.py:L1052`, `lambda/create-investigation/handler.py:L339-L341`, `internal/cmd/start_session.go:L30-L31` |
| F-PR-14 | Close record or marker appears after `RunTask` | New task stop requested; definition deregistered; 409 or 503 | Close proceeds (domain 03) | `lambda/create-investigation/handler.py:L1010-L1016`, `lambda/create-investigation/handler.py:L1038-L1044` |
| F-PR-15 | EFS error while re-reading the marker after tagging | Treated as "no marker"; task left running | Reaper re-enumerates (domain 03) | `lambda/create-investigation/handler.py:L1031-L1037` |
| F-PR-16 | Lambda returns 200 but the CLI then fails (role assumption, RUNNING wait, deadline) | Task keeps running without a connected user | CLI wraps the error with the session id and a `session close --yes` command; task reaper (domain 03) | `internal/cmd/start_session.go:L101-L106`, `internal/cmd/start_session.go:L313-L316` |
| F-PR-17 | Lambda invocation error or timeout (function timeout 300 s; handover waiter alone can take 150 s) | Outcome unknown to the CLI | CLI message tells the user to list before retrying | `deploy/regional/lambda-create-investigation.tf:L89`, `lambda/create-investigation/handler.py:L875-L878`, `internal/cmd/start_session.go:L30-L31` |
| F-PR-18 | `TASK_TIMEOUT_DEFAULT` below `TASK_TIMEOUT_MINIMUM` (Terraform does not relate the two) | Every request that omits `task_timeout`, including `investigation create`, gets 400 | none (configuration) | `lambda/create-investigation/handler.py:L179-L192`, `deploy/regional/variables.tf:L315-L335` |
| F-PR-19 | Base task definition contains a relative mount path or `..` | `ValueError` → 500 for every launch | none (configuration) | `lambda/create-investigation/handler.py:L600-L603`, `lambda/create-investigation/test_handler.py:L2426` |
| F-PR-20 | `enable_kube_proxy = true` with `var.project != "rosa-boundary"` | Secret ARN prefix `rosa-boundary/clusters/…` falls outside the execution role's `${var.project}/*` grant | `UNVERIFIED` at runtime (depends on deployed `project`); settle by comparing a deployment's `project` value | `lambda/create-investigation/handler.py:L650-L653`, `deploy/regional/iam.tf:L79-L88` |
| F-PR-21 | PagerDuty: no route for the cluster, ambiguous/missing cluster id, invalid or expiring token, REST failure | Message retried up to 5 receives, then DLQ; no investigation | Manual (DLQ "for diagnosis") | `lambda/pagerduty-intake/handler.py:L145-L161`, `deploy/modules/pagerduty-intake/main.tf:L45-L49` |
| F-PR-22 | PagerDuty: name `pd-<incident>` already used by a human-created access point | No-op, message consumed, log line "Investigation name occupied" | none | `lambda/pagerduty-intake/handler.py:L197-L200` |
| F-PR-23 | A human pre-creates `pd-<X>` (the human path has no reserved prefix) | Later PagerDuty incident `X` for that cluster collides (F-PR-22) | none | `lambda/create-investigation/handler.py:L476`, `lambda/pagerduty-create-investigation/handler.py:L69-L72` |
| F-PR-24 | Human path with long ids: root path up to 130 chars (the PagerDuty path caps at 100) | `UNVERIFIED` whether EFS rejects it; settle against the EFS `CreateAccessPoint` path limit. If rejected the `ClientError` becomes a generic 500. | none | `lambda/create-investigation/handler.py:L468-L469`, `lambda/pagerduty-create-investigation/handler.py:L52-L53` |

---

## 11. Configuration conditionals

| Variable / flag / env | Default | Effect on runtime behaviour | Cite |
|---|---|---|---|
| `ABAC_TAG_KEY` ← `var.abac_tag_key` | `uuid` (the workspace definition sets `abac_tag_key = "uuid"`) | Task tag key and claim key; `username` enables the `preferred_username` fallback | `lambda/create-investigation/handler.py:L89`, `deploy/regional/variables.tf:L270-L274`, `hcp-terraform/rosa-boundary/main.tf:L475-L476` |
| `REQUIRED_GROUPS` ← `var.required_groups` | no default; Terraform requires ≥ 1 non-blank entry | Group gate; empty at runtime → 500 | `lambda/create-investigation/handler.py:L88`, `deploy/regional/variables.tf:L300-L312` |
| `TASK_TIMEOUT_DEFAULT` ← `var.task_timeout_default` | Terraform `28800`; code fallback `3600` | Used only when the request omits `task_timeout` (so for `investigation create`, never for `session create`) | `deploy/regional/variables.tf:L315-L318`, `lambda/create-investigation/handler.py:L179` |
| `TASK_TIMEOUT_MINIMUM` ← `var.task_timeout_minimum` | `30`; `0` disables the lower bound and thereby admits `task_timeout = 0` (no `deadline` tag) | Lower bound | `deploy/regional/variables.tf:L326-L329`, `lambda/create-investigation/handler.py:L186-L187` |
| `INVESTIGATION_EXPIRY_HOURS` ← `var.investigation_grace_period_hours` | `168` (range 1–720) | Admission cutoff measured from `CreatedAt`; also passed to the PagerDuty creator | `deploy/regional/variables.tf:L400-L408`, `deploy/regional/lambda-create-investigation.tf:L60`, `deploy/regional/pagerduty-create-investigation.tf:L9` |
| `S3_AUDIT_BUCKET`, `AWS_ACCOUNT_ID` | set by Terraform | Required for admission (F-PR-1); bucket also baked into task env | `deploy/regional/lambda-create-investigation.tf:L48-L49`, `lambda/create-investigation/handler.py:L645` |
| `var.enable_kube_proxy` | `false` | Base definition gains a `kube-proxy` container and `proxy-tmp` volume; Lambda then injects `KUBECONFIG_DATA`; otherwise a stale `proxy-tmp` volume is dropped | `deploy/regional/variables.tf:L209-L213`, `deploy/regional/ecs.tf:L112-L117`, `lambda/create-investigation/handler.py:L614-L626` |
| `STAGE_*`/`PROD_*` issuer env | empty | Additional accepted issuers (domain 01) | `lambda/create-investigation/handler.py:L91-L94`, `deploy/regional/lambda-create-investigation.tf:L55-L58` |
| `var.powertools_layer_revision` | `null` | Precondition: must be non-null and region ∈ {`us-east-1`,`us-west-2`}; the layer supplies the `aws_lambda_powertools` JWT verifier the handler imports at module load | `deploy/regional/variables.tf:L159-L162`, `deploy/regional/lambda-create-investigation.tf:L87`, `deploy/regional/lambda-create-investigation.tf:L92-L97`, `lambda/create-investigation/handler.py:L22-L23` |
| ZIP contents | `handler.py`, `investigation_store.py` (from `lambda/common/`), `close_requests.py` at archive root; runtime `python3.14`, `x86_64`, 300 s, 256 MB | `handler.py` imports the other two by bare module name | `deploy/regional/lambda-create-investigation.tf:L12-L30`, `deploy/regional/lambda-create-investigation.tf:L83-L90`, `lambda/create-investigation/handler.py:L26-L33` |
| `var.pagerduty_intake` | `null` → event bus and intake module are not created | Enables intake only when set; precondition requires `aws_region == "us-east-1"`; `paused` (default `false`) disables the SQS consumer | `deploy/regional/pagerduty-intake.tf:L3-L12`, `deploy/regional/pagerduty-intake.tf:L19-L29`, `deploy/regional/pagerduty-intake.tf:L32-L33`, `deploy/modules/pagerduty-intake/main.tf:L195` |
| PagerDuty **creator** module | unconditional (no `count`) in every regional root | The creator Lambda and its role exist even when intake is off; nothing invokes it then | `deploy/regional/pagerduty-create-investigation.tf:L1-L11` |
| Workspace definitions and PagerDuty | No `pagerduty` key appears in `hcp-terraform/rosa-boundary/main.tf` (grep); intake therefore stays at its `null` default in the Git-managed workspaces as written. | intake off by default | `deploy/regional/pagerduty-intake.tf:L12` |
| CLI `--session-timeout` | `1h` | Always sent as `task_timeout` | `internal/cmd/cli.go:L380`, `internal/cmd/start_session.go:L87-L92` |
| CLI `--no-connect` / `--no-wait` | off | `--no-wait` skips the RUNNING wait, connecting and OCM injection; `--no-connect` waits but does not attach | `internal/cmd/cli.go:L372-L373`, `internal/cmd/cli.go:L381-L382` |
| CLI `--timeout` | none with a controlling terminal; 5 min without one (unless `--auto-renew`) | Whole-command deadline; ends local waits, does not stop the task | `internal/cmd/cli.go:L68-L86` |
| CLI profile `sre_role_arn` | — | Overrides the Lambda's `role_arn` | `internal/cmd/start_session.go:L108-L112` |
| CLI `--status` (`session list`) | `RUNNING` | ECS desired-status filter | `internal/cmd/cli.go:L429` |
| Lambda env set but unused by the handler | — | `OIDC_PROVIDER_ARN` is read into a module variable and not used; `TASK_ROLE_ARN`, `EXECUTION_ROLE_ARN`, `PROJECT_NAME` are never read by `handler.py`, `close_requests.py` or the store | `lambda/create-investigation/handler.py:L81`, `deploy/regional/lambda-create-investigation.tf:L38-L50` |
| Build tag `localstack` | off | AWS SDK endpoint override from `LOCALSTACK_ENDPOINT` (loopback HTTP only) | `internal/aws/endpoint.go:L6`, `internal/aws/endpoint_localstack.go:L12-L19` |

### Create-investigation Lambda execution-role statements (exact)

Role: `${account_role_name_prefix}-create-investigation-lambda`, trust `lambda.amazonaws.com`, managed policy `AWSLambdaBasicExecutionRole`. `deploy/account/modules/shared-iam/lambda-create-investigation.tf:L2-L13`, `deploy/regional/account-iam.tf:L22-L24`. Inline policy names carry the suffix `-${aws_region}` except in the `legacy_policy_region`. `deploy/regional/account-iam.tf:L7`.

| Policy (name) | Effect | Actions | Resource | Condition | Cite |
|---|---|---|---|---|---|
| `ecs-task-management` | Allow | `ecs:RunTask`, `ecs:StopTask`, `ecs:ListTasks`, `ecs:DescribeTasks`, `ecs:DescribeTaskDefinition`, `ecs:RegisterTaskDefinition`, `ecs:DeregisterTaskDefinition`, `ecs:TagResource` | `*` | none | `deploy/regional/iam.tf:L301-L305` |
| `ecs-task-management` | Allow | `iam:PassRole` | task role ARN, execution role ARN | none | `deploy/regional/iam.tf:L306` |
| `ecs-task-management` | Allow | `ssm:DescribeSessions` | `*` | none | `deploy/regional/iam.tf:L307-L312` |
| `s3-close-requests` | Allow | `s3:ListBucket` | audit bucket ARN | `StringLike s3:prefix ∈ {_boundary-close/requests/*, _boundary-close/intents/*, _boundary-close/status/*}` | `deploy/regional/iam.tf:L327-L340` |
| `s3-close-requests` | Allow | `s3:GetObject`, `s3:PutObject` | `…/_boundary-close/requests/*`, `…/_boundary-close/intents/*` | none | `deploy/regional/iam.tf:L341-L348` |
| `s3-close-requests` | Allow | `s3:GetObject` | `…/_boundary-close/status/*` | none | `deploy/regional/iam.tf:L349-L353` |
| `efs-access-point-management` | Allow | `elasticfilesystem:CreateAccessPoint`, `elasticfilesystem:DeleteAccessPoint`, `elasticfilesystem:DescribeAccessPoints`, `elasticfilesystem:TagResource` | EFS file system ARN | none | `deploy/regional/iam.tf:L363-L367` |

Observations (facts only):

- The ECS statement has no cluster, tag or task-definition scoping: `[IAM-enforced]` limits are the action list and the `iam:PassRole` targets; which tasks may be stopped is `[code-enforced]` by the handover and close-session checks. `deploy/regional/iam.tf:L301-L306`.
- The role holds `sts:GetCallerIdentity` implicitly (the call needs no IAM permission); the handler calls it once per launch. `lambda/create-investigation/handler.py:L901`.
- `elasticfilesystem:DeleteAccessPoint` is granted but neither `handler.py`, `close_requests.py` nor the store module calls `delete_access_point` (grep over those three files returns no match). The grant has no caller in this function's code.
- The admission read in the store uses the first statement (`s3:ListBucket` under `_boundary-close/requests/*` and `_boundary-close/status/*`). `lambda/common/investigation_store.py:L91-L96`.

---

## 12. Drift

Only items verified against source.

| ID | Doc claim | Source | Cites |
|---|---|---|---|
| D-1 | `docs/architecture/session-lifecycle.md` says "`session list` displays `OWNER` using task `uuid`…". | The text table header is `CREATOR`; `owner` exists only as the JSON key. | `docs/architecture/session-lifecycle.md:L149-L151`, `internal/cmd/list_sessions.go:L83`, `internal/cmd/list_sessions.go:L77` |
| D-2 | `docs/architecture/investigations-and-tasks.md` (Known Gaps, FAQ): the duplicate check "relies on `ecs.list_tasks(desiredStatus='RUNNING')`" and the race exists "before either task reaches `RUNNING` state". | The Lambda calls `list_tasks(cluster=…, startedBy=…)` with no `desiredStatus` argument. A source comment in the close module states ECS's default desired status for that call is RUNNING, i.e. a filter on desired, not last, status. The race window in code is between the `list_tasks` calls and `run_task`, plus a second late list. | `docs/architecture/investigations-and-tasks.md:L212`, `docs/architecture/investigations-and-tasks.md:L257`, `lambda/create-investigation/handler.py:L528-L530`, `lambda/create-investigation/close_requests.py:L219-L222`, `lambda/create-investigation/handler.py:L962-L966` |
| D-3 | `docs/architecture/investigations-and-tasks.md`: "If an access point already exists with matching `ClusterID`/`InvestigationID` tags, it is reused". | Reuse requires the root **path** to match and the tags to agree with it; tags matching without the path is refused (409). | `docs/architecture/investigations-and-tasks.md:L126`, `lambda/common/investigation_store.py:L124-L134` |
| D-4 | `docs/architecture/investigations-and-tasks.md` tag lists omit `BoundaryResource` on both the access point and the task. | Both are written (`investigation` / `session`). `docs/architecture/session-lifecycle.md` lists them correctly. | `docs/architecture/investigations-and-tasks.md:L66-L73`, `docs/architecture/investigations-and-tasks.md:L89-L96`, `lambda/common/investigation_store.py:L184`, `lambda/create-investigation/handler.py:L933` |
| D-5 | `docs/architecture/investigations-and-tasks.md` state table: access point and task definition "Cleaned up by `investigation close`"; task definition "Discovered by `investigation close` (family prefix listing)". | The same document says the CLI performs no cleanup and the reaper does it. (Detail belongs to domain 03; recorded here because the table sits in the provisioning doc.) | `docs/architecture/investigations-and-tasks.md:L59-L60`, `docs/architecture/investigations-and-tasks.md:L185` |
| D-6 | `lambda/create-investigation/handler.py` module docstring: "validates Keycloak OIDC tokens … creates EFS access points, and launches ECS tasks"; comment "matched against `ecs:ResourceTag/username`". | The tag key is the configurable `ABAC_TAG_KEY` (default `uuid`). Source-internal comment drift. | `lambda/create-investigation/handler.py:L281-L283`, `lambda/create-investigation/handler.py:L89` |
| D-7 | `docs/architecture/domain-taxonomy.md` lifecycle states "Session: `ACTIVE`, `IDLE`, `CLOSED`. Investigation: `IDLE`, `ACTIVE`, `PENDING_CLOSURE`, `CLOSED`". | No file in this domain defines or stores these names; provisioning decisions use ECS desired status, SSM `Active` session counts, access-point `LifeCycleState` and access-point tags. Not a contradiction of behaviour, but the states are derived vocabulary, not identifiers (other domains may hold them; `close_requests.py` defines only `active`/`idle`/`unknown` observation states). | `docs/architecture/domain-taxonomy.md:L44`, `lambda/create-investigation/close_requests.py:L70-L72` |
| D-8 | `docs/architecture/domain-taxonomy.md` pins itself to commit `bf656e1`. | The grounding pin is `d0263eb`. Recorded as a provenance difference only. | `docs/architecture/domain-taxonomy.md:L10` |
| D-9 | `lambda/create-investigation/README.md` Packaging: "the managed Python runtime supplies boto3…; The versioned Powertools layer supplies JWT verification". | Consistent with Terraform (confirmation, no drift). | `lambda/create-investigation/README.md:L40-L45`, `deploy/regional/lambda-create-investigation.tf:L85-L87` |

**Taxonomy claims in this domain confirmed by source** (beyond the Vocabulary table):

| Claim (`docs/architecture/domain-taxonomy.md`) | Source confirmation |
|---|---|
| "`investigation create` … prepares the workspace without starting a task" (`:L29`) | `lambda/create-investigation/handler.py:L892-L897` |
| "`session create` can create the investigation implicitly and normally connects after launch" (`:L29`) | `lambda/create-investigation/handler.py:L835-L839`, `internal/cmd/cli.go:L373` |
| "`session create … --no-connect`" launches without joining (`:L25`) | `internal/cmd/cli.go:L381` |
| "`session join` … opens a shell as the session creator" (`:L29`) | `internal/cmd/join_session.go:L119-L125` |
| Tag keys differ: `ClusterID`/`InvestigationID` on EFS, `cluster_id`/`investigation_id` on ECS (`:L35`) | `lambda/common/investigation_store.py:L185-L186`, `lambda/create-investigation/handler.py:L936-L937` |
| "Ordinary workspace files survive task replacement; task-scoped credentials do not follow them" (`:L17`) | credential paths are empty task volumes re-declared at every launch: `lambda/create-investigation/handler.py:L592-L595`, `lambda/create-investigation/handler.py:L639` |
| "The regional create-investigation Lambda ZIP is a different artifact" from the session image (`:L88`) | `deploy/regional/lambda-create-investigation.tf:L12-L30`, `deploy/regional/lambda-create-investigation.tf:L78-L79` |
| "A target cluster can have many investigations" (`:L7`) | Nothing limits investigations per `cluster_id`; path uniqueness is per pair: `lambda/common/investigation_store.py:L117` |

---

## 13. Disposition of previous open questions

Old IDs are from `old/05-pr2.md` (items 1–10 of its open-question list, reviewed 2026-11-09).

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-PR-1 | Lambda's `DeleteAccessPoint` is granted on the file-system ARN; would its rollback deletes fail and orphan access points? | **Obsolete** (subject removed): the create Lambda no longer deletes access points on any path; failures keep the access point deliberately. The grant on the file-system ARN remains but has no caller in this function. | `lambda/common/investigation_store.py:L159-L164`, `deploy/regional/iam.tf:L363-L367`, `lambda/create-investigation/test_handler.py:L2597` |
| OQ-PR-2 | Handover compared no owner: any caller, including the task's own creator, replaced the task; docs claimed an unconditional 409. | **Changed**: same creator (ABAC value or subject match) → 409, no stop; different creator → replacement only with known creator tags and no active shell; active shell → 409; unknown → 500. The open sub-question (other user still attached) is settled in source as 409. Docs now describe this. | `lambda/create-investigation/handler.py:L742-L784`, `lambda/create-investigation/test_handler.py:L1632`, `lambda/create-investigation/test_handler.py:L1702-L1710`, `docs/architecture/session-lifecycle.md:L171-L176` |
| OQ-PR-3 | Timeout default drift (docs 1 h, Terraform 28800, CLI 3600; CLI could not express 0); "every task has a deadline". | **Changed / Resolved-in-source**: CLI default `1h`, range `0..8h` (old note said 24 h), always sent, explicit `0` expressible; Lambda cap 28800; `0` (no `deadline` tag) reachable only with `TASK_TIMEOUT_MINIMUM = 0`. Docs carry a matching timeout matrix. | `internal/cmd/cli.go:L380`, `internal/cmd/cli.go:L393-L395`, `internal/lambda/client.go:L52-L61`, `lambda/create-investigation/handler.py:L184-L187`, `docs/architecture/session-lifecycle.md:L70-L73` |
| OQ-PR-4 | Documented tag sets wrong. | **Resolved-in-source** for `docs/architecture/session-lifecycle.md` (matches code); residual omission of `BoundaryResource` in `docs/architecture/investigations-and-tasks.md` (D-4). `oc_version` no longer exists. | `docs/architecture/session-lifecycle.md:L128-L129`, `lambda/create-investigation/handler.py:L932-L941` |
| OQ-PR-5 | TOCTOU between duplicate check and launch. | **Still-true**, narrowed: a second `list_tasks` immediately before `RunTask` blocks on any new ARN; source states it is not a distributed lock. | `lambda/create-investigation/handler.py:L960-L966`, `lambda/create-investigation/test_handler.py:L1391` |
| OQ-PR-6 | `oc_version` unvalidated free text reaching a tag, env and path. | **Obsolete**: no `oc_version`/`OC_VERSION`/`--oc-version` in the Lambda, CLI or Terraform; `OC_VERSION` survives only as an image build argument. | `lambda/create-investigation/handler.py:L642-L647`, `lambda/create-investigation/handler.py:L932-L941`, `Containerfile:L112` |
| OQ-PR-7 | Hard-coded secret prefix `rosa-boundary/clusters/…` vs execution-role grant `${var.project}/*`; kube-proxy dormant. | **Still-true**: prefix still hard-coded; `enable_kube_proxy` default `false`. `[maintainer-stated 2026-11-09]` the sidecar is unused and disabled in every deployment; source default agrees. | `lambda/create-investigation/handler.py:L650-L653`, `deploy/regional/iam.tf:L87`, `deploy/regional/variables.tf:L209-L213` |
| OQ-PR-8 | Access-point `username`/`oidc_sub` frozen at creation; list "OWNER" is the creator. | **Still-true** (`[maintainer-stated 2026-11-09]` intended). Column is now labelled `CREATOR`; PagerDuty-created access points show `PagerDuty (<incident>)`. | `lambda/common/investigation_store.py:L187`, `internal/cmd/list_investigations.go:L80`, `internal/cmd/list_investigations.go:L100-L106` |
| OQ-PR-9 | Concurrent first launches could create two access points with the same root; Lambda picked the first; no test. | **Changed**: creation uses a deterministic EFS `ClientToken`; lookups refuse multiple matches (409) instead of picking one; the CLI lookup also errors on duplicates; tests cover overlap and lost responses. A Terraform comment still records that "EFS returned two access points for simultaneous creates with the same client token", which is why the PagerDuty creator is serialized; the human entrypoint is not. | `lambda/common/investigation_store.py:L165-L169`, `lambda/common/investigation_store.py:L137-L139`, `internal/aws/efs.go:L92-L98`, `lambda/create-investigation/test_handler.py:L3205-L3213`, `deploy/modules/pagerduty-create-investigation/main.tf:L137-L141` |
| OQ-PR-10 | STS session duration for the CLI's two role assumptions not sent. | **Resolved-in-source**: invoker 900 s, SRE 3600 s, passed explicitly. | `internal/cmd/root.go:L101-L104`, `internal/cmd/cli.go:L119-L122`, `internal/cmd/start_session.go:L148` |

Maintainer statements of 2026-11-09 for this domain, against current source:

| Statement | Current source |
|---|---|
| "An investigation is an EFS access point plus the directory behind it, identified by `(cluster_id, investigation_id)`." | Agrees. `lambda/common/investigation_store.py:L174-L186` |
| "An investigation has many tasks over its life and at most one running at a time." | Many: agrees. At most one: best-effort only (A-PR-11). `lambda/create-investigation/handler.py:L960-L966` |
| "Handover is intended so that a different SRE can take over … Taking over from yourself is a bug." | Now implemented (A-PR-8). `lambda/create-investigation/handler.py:L746-L759` |
| "Every task has a deadline." | True under the default minimum; not when `TASK_TIMEOUT_MINIMUM = 0` and the caller sends `0`. `lambda/create-investigation/handler.py:L944-L946` |
| "'Task' is being renamed 'session' in the CLI." | Done in the CLI (`session create/list/join/close`; `session start` is rejected with a pointer to `create`); the Lambda contract and tags still say `task`. `internal/cmd/cli.go:L362`, `internal/cmd/cli.go:L369`, `lambda/create-investigation/handler.py:L321` |

---

## 14. Open questions

| ID | Question | Why source cannot settle it / what would |
|---|---|---|
| Q-PR-1 | Does a Lambda-launched task get the base definition's `ephemeral_storage` size? The clone omits `ephemeralStorage`. | Settle by `DescribeTaskDefinition` on a per-launch family in a deployment, or by a unit test asserting the registered arguments. `lambda/create-investigation/handler.py:L704-L714`, `deploy/regional/ecs.tf:L71-L73` |
| Q-PR-2 | After `RunTask`, a non-`ClientError` exception leaves the task running and its definition registered (F-PR-13). Is that intended to be left to the reapers? | Source-internal asymmetry: the pre-launch block catches `BotoCoreError`, the post-launch block does not. `lambda/create-investigation/handler.py:L967`, `lambda/create-investigation/handler.py:L1052` |
| Q-PR-3 | An access point with the right path and tags but no `CreatedAt` and `ManagedBy != rosa-boundary-lambda` passes the admission block and is reused. Is a non-Lambda-managed access point meant to be an admissible investigation? | Only intent can answer; the PagerDuty path additionally checks `ManagedBy`, the human path does not. `lambda/common/investigation_store.py:L47-L51`, `lambda/pagerduty-create-investigation/handler.py:L71` |
| Q-PR-4 | The human path does not reserve the `pd-` prefix and does not cap the EFS root path at 100 characters, while the PagerDuty path does both. Is the difference intended? | `lambda/create-investigation/handler.py:L468-L477`, `lambda/pagerduty-create-investigation/handler.py:L51-L53`. EFS path limit: settle against the EFS API. |
| Q-PR-5 | `elasticfilesystem:DeleteAccessPoint` and `elasticfilesystem:TagResource` on the create Lambda role: no caller for the delete in this function; is the grant residual? | `deploy/regional/iam.tf:L363-L367`. Settle with the maintainers or CloudTrail for the role. (`TagResource` is needed for tags supplied inline on `CreateAccessPoint`, per the comment in `deploy/modules/pagerduty-create-investigation/main.tf:L82`.) |
| Q-PR-6 | The identity comparison in handover treats a match on **either** ABAC value or `oidc_sub` as "same creator". With `ABAC_TAG_KEY=uuid` both are person identifiers from different claims; can two people share one and not the other in the deployed IdP? | Depends on IdP data (domain 01); source only shows the "partial match → 409" branch. `lambda/create-investigation/handler.py:L746-L752` |
| Q-PR-7 | Is PagerDuty intake enabled in any deployed workspace? The Git-managed workspace definitions set no `pagerduty_intake`; HCP-side variables are not visible in source. | Settle from the HCP workspace variables (inventory domain). `deploy/regional/pagerduty-intake.tf:L1-L2`, `deploy/regional/pagerduty-intake.tf:L12` |
| Q-PR-8 | `list_tasks(startedBy=…)` without `desiredStatus`: the handover candidate set therefore excludes tasks already asked to stop but still running. A caller can launch while a predecessor is still shutting down (and still writing/syncing the workspace). Intended? | Behaviour of the ECS default is asserted only in a source comment; settle with an ECS API test. `lambda/create-investigation/handler.py:L528-L530`, `lambda/create-investigation/close_requests.py:L219-L222` |
