# Grounding 03 — Teardown, reaping and verified closure (Boundary)

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = working tree. Source line numbers are identical to `cbb03cd1e085357150cd8f73e4cc6c201bdd3e33`; the only delta is `docs/architecture/domain-taxonomy.md` and one line in `docs/README.md`.
- **Date:** 2026-12-13
- **Sources read (source and tests, authoritative):** `internal/cmd/{close_investigation,stop_session,close_all_sessions,session_close_hook,audit_close_evidence,cli,join_session,start_session}.go`, `internal/aws/{close_receipt,ecs,efs}.go`, `internal/lambda/client.go`, `lambda/create-investigation/{close_requests,investigation_store,handler}.py`, `lambda/reap-tasks/{handler,task_observability}.py`, `lambda/reap-investigations/{handler,close_finalization,boundary_close_records,close_observability,investigation_sessions,workspace_verification}.py`, tests in those directories, `tests/unit/test_close_{authorization,records}_contract.py`, `tests/unit/test_reap_investigations_staleness.py`, `tests/localstack/integration/test_task_timeout.py`, `deploy/regional/{lambda-reap-tasks,lambda-reap-investigations,iam,efs,s3,variables,ecs,lambda-create-investigation}.tf`, `deploy/account/modules/shared-iam/lambda-reap-{tasks,investigations}.tf`.
- **Docs read (hints only):** `docs/architecture/{domain-taxonomy,investigation-close,session-lifecycle}.md`, `openwiki/workflows/verified-closure.md`.
- **Old grounding used only as a checklist:** `old/06-td1.md`, `old/07-td2.md` (OQ-TD-1..11), `old/10-au.md` (OQ-AU-9), `old/00-parent.md` (maintainer review 2026-11-09).

## 1. Scope

**In:** every path that ends a session (ECS task) or an investigation; what each stops, deletes, keeps and records. CLI `session close` (single, `--all`, cross-user idle stop), the post-attachment close hook (`session create` / `session join`), CLI `investigation close` (`--dry-run`, `--yes`, `--force`, `--wait`, `--status`), the close service actions inside the create-investigation Lambda (`close_session`, `request_close`, `register_auto_close`, `cancel_auto_close`, `close_status`), the `reap-tasks` Lambda, the `reap-investigations` Lambda (request finalization, intent activation, stale sweep), their execution-role statements and schedules, the root-posix reaper EFS access point, and what "verified closure" means in source.

**Out (owned elsewhere; junctions cited here):**

| Topic | Owner |
|---|---|
| Handover (create while tasks exist), launch-time admission checks, task tags written at launch | domain 02 (junction: `lambda/create-investigation/handler.py:L847-L889`, `lambda/create-investigation/handler.py:L948-L970`) |
| In-container shutdown sync, `report.json`, SIGTERM handling | domain 04 (junction: `entrypoint.sh:L21`, `entrypoint.sh:L201-L202`) |
| Audit bucket policy, Object Lock, lifecycle, replication, audit-reader role, CloudWatch retention | domain 05 (junction: `deploy/regional/s3.tf:L17-L40`, `deploy/regional/s3.tf:L160-L164`) |
| OIDC validation, group check, STS role assumption | identity domain (junction: `lambda/create-investigation/handler.py:L202-L268`) |

## 2. Vocabulary

Aligned with `docs/architecture/domain-taxonomy.md` (investigation → session → shell; caller / investigation creator / session creator / close requester). "Defining cite" is source unless marked doc.

| Term | Meaning in source | Synonyms / legacy names | Defining cite |
|---|---|---|---|
| Investigation | `(cluster_id, investigation_id)`; resolved in close paths as the single Lambda-managed EFS access point whose `RootDirectory.Path` is `/<cluster_id>/<investigation_id>` | "workspace" (the EFS directory); "investigation workspace" in taxonomy | `lambda/create-investigation/close_requests.py:L416-L450` |
| Session | One ECS Fargate task; session ID = ECS task ID | **task** (ECS, Lambda code, CLI variables `stop*`); legacy CLI `session stop` is rejected with a pointer to `session close` | `internal/cmd/cli.go:L363-L364`, `internal/cmd/cli.go:L475-L482` |
| Shell | One Active SSM session whose `Target` is `ecs:<ecs_cluster>_<task_id>_<runtime_id>` | "ECS Exec session", "attached session", "SSM session". **Two meanings of "session":** Boundary session = task; SSM session = shell | `lambda/reap-investigations/investigation_sessions.py:L79-L106`, `lambda/reap-tasks/handler.py:L373-L374` |
| Session close | Stop one ECS task; investigation stays open | CLI function names `runStopSession`, `stopOneSession`; flag vars `stop*` | `internal/cmd/stop_session.go:L123`, `internal/cmd/close_all_sessions.go:L96` |
| Investigation close | A recorded *request*; finalization is done only by the investigation reaper. "Accepted" ≠ "closed" | "close service" = close actions of the create-investigation Lambda | `internal/cmd/close_investigation.go:L74-L78`, `lambda/create-investigation/close_requests.py:L17-L21` |
| Close requester | `requester_sub` in a request/intent record: validated OIDC `sub` of the caller; empty only for the scheduled sweep | "caller" | `lambda/create-investigation/close_requests.py:L627-L628`, `lambda/reap-investigations/boundary_close_records.py:L297-L299` |
| Investigation creator | Access-point tag `oidc_sub`, copied to the request as `original_creator_sub`; provenance only | "owner" (avoid) | `lambda/create-investigation/close_requests.py:L621-L625` |
| Session creator | Task tag `oidc_sub`; reported as `task_owner_subs`; provenance only, not consulted by `authorize_close` | "task owner", "Owner" in CLI output (`username` tag) | `lambda/reap-investigations/investigation_sessions.py:L121-L129`, `internal/cmd/stop_session.go:L122` |
| Holder | `holder_sub`: the single `oidc_sub` of tasks with ≥1 Active SSM session | — | `lambda/reap-investigations/investigation_sessions.py:L214-L224` |
| Observation state | `active` (a shell attached), `idle` (no shell attached, every non-terminal task fully read), `unknown` (anything incomplete or two holders). **Not** the docs' lifecycle states | Docs: Investigation `ACTIVE`/`IDLE` | `lambda/reap-investigations/boundary_close_records.py:L75-L80` |
| Lifecycle state (docs) | `ACTIVE`, `IDLE`, `CLOSED`, `PENDING_CLOSURE` exist only in docs; no source literal except the word `IDLE` in a reap-tasks stop reason and CLI help | — | doc `docs/architecture/session-lifecycle.md:L12-L20`; source `lambda/reap-tasks/handler.py:L119`, `internal/cmd/cli.go:L482` |
| Close request | Immutable S3 record `kind=close_request` | "request" | `lambda/reap-investigations/boundary_close_records.py:L284-L316` |
| Auto-close intent | S3 record `kind=auto_close_intent`, keyed by task ID; conditional on that task later stopping | "intent" | `lambda/reap-investigations/boundary_close_records.py:L319-L337` |
| Stop scope | Consent carried by a request: `none` / `session_task` / `investigation`. Consent, not authority | CLI `--force` → `investigation`; `--auto-close-stop-all` → `investigation` | `lambda/reap-investigations/boundary_close_records.py:L63-L68`, `internal/cmd/close_investigation.go:L258-L263` |
| Trigger | `cli_close`, `session_exit_prompt`, `auto_close` (client-submittable); `stale_reconciliation` (reaper only) | — | `lambda/reap-investigations/boundary_close_records.py:L70-L73` |
| Close status | `accepted`, `waiting_for_tasks`, `verifying`, `retained`, `cleanup_incomplete`, `completed` in the status record; `none`, `unknown` only in the status *response* | — | `lambda/reap-investigations/boundary_close_records.py:L85-L92`, `internal/lambda/client.go:L100-L107` |
| Phase | Free-form step name in the status record (`sealed`, `drain`, `quiet`, `measuring`, `verified`, `finished`, …); CLI adds `accepted`, service adds `queued` | — | `lambda/reap-investigations/close_observability.py:L20-L21`, `lambda/create-investigation/close_requests.py:L799` |
| Seal | Access-point tag `AuditCloseSeal=<uuid4>`. **Two meanings:** *managed* (with `AuditCloseManagedBy=rosa-boundary-reaper`) = finalization marker; *manual/legacy* (without it) = retention hold never touched | — | `lambda/reap-investigations/close_finalization.py:L356-L392` |
| Attempt | One measure-copy-verify run, `attempt_id` UUID, own S3 prefix | — | `lambda/reap-investigations/boundary_close_records.py:L202-L217` |
| Receipt | `_boundary-close/<ap>/<seal>.json`; schema v2, `assurance=observed-quiescence`. v1 = legacy operator receipt, still read by CLI | "close receipt" | `lambda/reap-investigations/close_finalization.py:L1008-L1048`, `internal/cmd/close_investigation.go:L486-L523` |
| Finalizer | `close_finalization.Finalizer`, run only by reap-investigations | "investigation reaper", "reaper" (ambiguous with reap-tasks = "task reaper") | `lambda/reap-investigations/handler.py:L281-L294` |
| Stale route | Finalization mode `stale`, started by the scheduled sweep; the only mode that may `rmtree` the directory | "scheduled close", "stale reconciliation" | `lambda/reap-investigations/handler.py:L667-L680` |
| Expiry | `now - CreatedAt >= INVESTIGATION_EXPIRY_HOURS` (default 168); Terraform variable is still named `investigation_grace_period_hours` | legacy "grace period" | `lambda/reap-investigations/handler.py:L80`, `deploy/regional/variables.tf:L400-L409` |
| Idle window | Fixed 8 h (`IDLE_WINDOW`) | — | `lambda/reap-investigations/handler.py:L81` |

## 3. Actors and principals

| Actor | Identity / credential | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| SRE via CLI, session/preview paths | STS session of the SRE role (`sre_role_arn`), session name `rosa-boundary-session` | `AssumeRoleWithWebIdentity` with the OIDC ID token in `PersistentPreRunE` | `sreSTSDurationSeconds` (identity domain) | `internal/cmd/cli.go:L117-L119`, `internal/cmd/cli.go:L158-L162` |
| SRE via CLI, close-service calls | STS session of the invoker role, session name `rosa-boundary-invoker`, plus the ID token minted with it sent as `x-oidc-token` | `newCloseService` (late, per call); for `--status` the whole command authenticates as invoker | `invokerSTSDurationSeconds`; client refreshes when credentials or token refresh time pass | `internal/cmd/close_investigation.go:L186-L214`, `internal/cmd/cli.go:L120-L123`, `internal/lambda/client.go:L331-L345` |
| Close service | Execution role of the create-investigation Lambda; acts for a caller whose `sub`/username come from validated claims, never the body | Lambda runtime | per invocation | `lambda/create-investigation/handler.py:L375-L394`, `deploy/regional/iam.tf:L295-L356` |
| Task reaper | Role `<role_name_prefix>-reap-tasks-lambda`, trust `lambda.amazonaws.com`, `AWSLambdaBasicExecutionRole` + regional inline policy | EventBridge schedule and ECS task-state events | per invocation, timeout 120 s | `deploy/account/modules/shared-iam/lambda-reap-tasks.tf:L2-L13`, `deploy/regional/iam.tf:L371-L414`, `deploy/regional/lambda-reap-tasks.tf:L64` |
| Investigation reaper / finalizer | Role `<role_name_prefix>-reap-investigations-lambda`, trust `lambda.amazonaws.com`, Basic + VPC access managed policies + four regional inline policies; NFS client as uid 0/gid 0 through the dedicated access point | EventBridge schedule | per invocation, timeout 300 s, reserved concurrency 1 | `deploy/account/modules/shared-iam/lambda-reap-investigations.tf:L2-L19`, `deploy/regional/lambda-reap-investigations.tf:L248-L264` |
| ECS / container | Task role; receives SIGTERM on StopTask (domain 04) | — | task lifetime | `deploy/regional/iam.tf:L92-L105` |
| EventBridge | `events.amazonaws.com` with `lambda:InvokeFunction` scoped by rule ARN | resource policy | — | `deploy/regional/lambda-reap-tasks.tf:L98-L104`, `deploy/regional/lambda-reap-investigations.tf:L319-L325` |
| Audit reader (close evidence export) | Separately configured audit identity (domain 05) | `auditConfig` | — | `internal/cmd/audit_close_evidence.go:L33-L42` |

## 4. Entities and identifiers

| Entity / identifier | Format | Minted by | Consumed by | Cardinality / relationships | Cite |
|---|---|---|---|---|---|
| `cluster_id`, `investigation_id` | Creator: `^[a-zA-Z0-9][a-zA-Z0-9_-]*$`, ≤64. Close records / reaper: `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` and no `/` (superset; adds `.`) | caller, validated at create | key segments, EFS path | creator-valid ⊂ reaper-valid | `lambda/create-investigation/handler.py:L468-L477`, `lambda/reap-investigations/boundary_close_records.py:L96`, `lambda/reap-investigations/handler.py:L116-L127` |
| Access point ID | `^fsap-[0-9a-f]{8,}$` | EFS at create | request record, receipt key, evidence prefix | exactly one AP per path or close is refused/retained | `lambda/reap-investigations/boundary_close_records.py:L97`, `lambda/reap-investigations/close_finalization.py:L329-L332` |
| ECS task ID | `^[0-9a-f]{32}$` or 8-4-4-4-12 hex | ECS | `stop_task_ids`, intent key | intent: one per (investigation, task) | `lambda/reap-investigations/boundary_close_records.py:L99` |
| `startedBy` | first 36 hex chars of `sha256("<cluster_id>:<investigation_id>")` | create Lambda at RunTask | task inventory in both close implementations and CLI | task ↔ investigation link without tags | `lambda/reap-investigations/handler.py:L99-L113`, `lambda/create-investigation/handler.py:L51-L64` |
| Request token | lowercase UUIDv4 `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$` | close service (`uuid.uuid4()`), or reaper for intent activation and stale sweep | request key, status, seal tag `AuditCloseRequest`, receipt | many requests per investigation; one status record per investigation | `lambda/create-investigation/close_requests.py:L608`, `lambda/reap-investigations/handler.py:L608`, `lambda/reap-investigations/handler.py:L702` |
| Request key | `_boundary-close/requests/<cluster>/<investigation>/<YYYYMMDDTHHMMSSZ>-<token>.json` | same writers | reaper scan, admission check, status | time-ordered by key | `lambda/reap-investigations/boundary_close_records.py:L151-L169` |
| Intent key | `_boundary-close/intents/<cluster>/<investigation>/<task_id>.json` | close service; reaper rewrites (cancel/activate) | reaper | — | `lambda/reap-investigations/boundary_close_records.py:L180-L188` |
| Status key | `_boundary-close/status/<cluster>/<investigation>.json` | reaper only | close service (read), CLI audit export, admission | one key, new S3 version per write | `lambda/reap-investigations/boundary_close_records.py:L191-L193` |
| Seal | UUIDv4, AP tag `AuditCloseSeal` | reaper `ensure_seal` (or a human: manual hold) | receipt key, recovery | one per AP; never replaced | `lambda/reap-investigations/close_finalization.py:L376-L384` |
| Seal companion tags | `AuditCloseManagedBy=rosa-boundary-reaper`, `AuditCloseRequest=<token>`, `AuditCloseBucket=<bucket>` | reaper, same `TagResource` call | create/join admission, CLI preview, IAM delete condition | — | `lambda/reap-investigations/close_finalization.py:L377-L384` |
| `AuditCloseVerified` | AP tag equal to the seal (legacy v1 only) | not written by any code at this commit | CLI v1 receipt check; SRE-role IAM delete condition | — | `lambda/reap-investigations/boundary_close_records.py:L54`, `internal/cmd/close_investigation.go:L490-L493`, `deploy/regional/iam.tf:L243-L249` |
| Attempt ID | lowercase UUID (`uuid.uuid4()`) | reaper per pass that reaches measurement | evidence prefix, status, receipt | many attempts per AP; receipt names one | `lambda/reap-investigations/close_finalization.py:L636-L637` |
| Attempt prefix | `_boundary-close/evidence/<ap>/attempts/<attempt>/` with `workspace/`, `source-manifest.json`, `verification.json`, `delete-ap.json` | reaper | recovery, CLI audit export | — | `lambda/reap-investigations/boundary_close_records.py:L216-L230`, `lambda/reap-investigations/close_finalization.py:L840` |
| Receipt key | `_boundary-close/<ap>/<seal>.json` | reaper | CLI preview (SRE role), CLI audit export | one per (AP, seal) | `lambda/reap-investigations/boundary_close_records.py:L233-L237`, `internal/aws/close_receipt.go:L28` |
| Telemetry marker | `_boundary-close/telemetry/failed/<sha256 of [cluster,investigation,token]>`, empty body, `IfNoneMatch='*'` | reaper telemetry | reaper telemetry only | one per failed request | `lambda/reap-investigations/close_observability.py:L77-L84`, `lambda/reap-investigations/close_observability.py:L102` |
| Per-launch task definition family | `<base family>-<cluster_id>-<investigation_id>-<YYYYMMDDTHHMMSS>` | create Lambda | reaper deregistration, idle anchor, CLI preview | bound to the investigation by its `sre-home` volume access point, not by name alone | `lambda/create-investigation/handler.py:L590`, `lambda/reap-investigations/close_finalization.py:L941-L972` |
| Workspace directory | `<mount>/<cluster_id>/<investigation_id>` with mount `/mnt/efs` | EFS on first mount of the AP | reaper measurement / `rmtree` | may be absent (`workspace_present=false`) | `lambda/reap-investigations/handler.py:L88`, `lambda/reap-investigations/close_finalization.py:L612-L627` |

## 5. States and transitions

### 5.1 Session / task stop

ECS statuses only; source defines no session state field.

| From | To | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| RUNNING or starting (not `STOPPED`) | stop requested | `session close <id>` | session creator, SRE role | CLI: task described, `lastStatus != STOPPED`; confirmation or `--yes`; token `sub` == task tag `oidc_sub`. IAM: `ecs:StopTask` only where `ecs:ResourceTag/<abac_tag_key>` == principal tag | `internal/cmd/stop_session.go:L37-L54`, `internal/cmd/stop_session.go:L95-L102`, `deploy/regional/iam.tf:L214-L222` |
| RUNNING/RUNNING | stop requested | `session close <id>` by a non-creator → `close_session` | close service for an authorized caller | `get_config.supports_close_session`; task `startedBy`, `cluster_id`, `investigation_id`, `access_point_id` tags match the resolved workspace; `lastStatus == desiredStatus == RUNNING`; `now >= createdAt + (task_timeout or 28800 s)`; zero Active sessions with complete evidence | `internal/cmd/stop_session.go:L103-L112`, `internal/lambda/client.go:L350-L366`, `lambda/create-investigation/close_requests.py:L515-L556` |
| desired RUNNING, owned | stop requested (each) | `session close --all` | session creator | lists `desiredStatus=RUNNING`; keeps tasks with `oidc_sub` == subject, not stopped/stopping; one confirmation for the set; all stops requested before any wait | `internal/cmd/close_all_sessions.go:L44-L80` |
| RUNNING | stop requested | handover | create Lambda | domain 02 | `lambda/create-investigation/handler.py:L847-L889` |
| just launched | stop requested | durable close record or close marker seen after launch | create Lambda | best-effort; failure only logged | `lambda/create-investigation/handler.py:L1002-L1016`, `lambda/create-investigation/handler.py:L1038-L1044` |
| RUNNING, age ≥ 8 h | stop requested | scheduled sweep, reason `Session reached maximum age (8 hours)` | task reaper | tags `investigation_id` and `oidc_sub` present, `createdAt` tz-aware; **no shell check** | `lambda/reap-tasks/handler.py:L92`, `lambda/reap-tasks/handler.py:L106-L109`, `lambda/reap-tasks/handler.py:L195-L226` |
| RUNNING, age ≥ `task_timeout` (>0) | stop requested | scheduled sweep, reason `IDLE session reached configured timeout (<n>s)` | task reaper | confirmed no Active shell; unknown shell state → not stopped | `lambda/reap-tasks/handler.py:L110-L120`, `lambda/reap-tasks/handler.py:L200-L224` |
| RUNNING, no `task_timeout` tag, `deadline` tag passed | stop requested | scheduled sweep, reason `Task deadline exceeded (deadline: …)` | task reaper | same shell protection | `lambda/reap-tasks/handler.py:L122-L134` |
| non-terminal, inside consented scope | stop requested, reason `Investigation close requested` | finalization drain | investigation reaper | request `stop_scope` ≠ `none`; every non-terminal task is inside the consent; observation was `idle` (no shell) | `lambda/reap-investigations/close_finalization.py:L394-L430`, `lambda/reap-investigations/close_finalization.py:L584-L589` |
| stop requested | STOPPED | ECS + container shutdown | ECS | domain 04 | `internal/aws/ecs.go:L120-L126` |

`--wait` uses the ECS `TasksStopped` waiter with a 10-minute maximum `internal/aws/ecs.go:L120-L126`. No path in this domain records that the shutdown sync succeeded `internal/cmd/stop_session.go:L134`.

### 5.2 Auto-close intent

| From | To | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| — | registered (`cancelled=false`) | `--auto-close` before attach | close service | task ID well-formed; scope ∈ {`session_task`,`investigation`}; `authorize_close(observation, sub)` allows (idle, or caller is holder); **the task ID is not checked against the investigation** | `lambda/create-investigation/close_requests.py:L663-L710` |
| registered | cancelled (`cancelled_at`) | attach failed → CLI withdraws (15 s budget) | close service | `requester_sub` == caller, else 403; absent intent → `cancelled=false` response | `internal/cmd/session_close_hook.go:L125-L145`, `lambda/create-investigation/close_requests.py:L713-L732` |
| registered | cancelled (`cancelled_reason`) | reaper sees the requester superseded (another holder attached) once the intent's task is no longer non-terminal | investigation reaper | `request_superseded` non-empty | `lambda/reap-investigations/handler.py:L591-L598` |
| registered | activated (`activated_request_token`, `activated_at`) | reaper sees intent's task not non-terminal, state `idle`, and no other non-terminal task unless scope is `investigation` | investigation reaper | writes a new request (`trigger=auto_close`, `activated_from_intent`) then rewrites the intent | `lambda/reap-investigations/handler.py:L578-L632` |
| registered | registered (deferred) | state `unknown`; intent's task still non-terminal; state `active` with requester as holder; another task running without stop-all consent | investigation reaper | — | `lambda/reap-investigations/handler.py:L582-L607` |

Cancelled or activated intents are ignored afterwards `lambda/reap-investigations/handler.py:L580-L581`. After a normal exit with `--auto-close`, the CLI additionally submits `request_close` with `trigger=auto_close` itself `internal/cmd/session_close_hook.go:L266-L308`.

### 5.3 Close request

The request record has no state field and is never rewritten. Its state is derived from the status record and key order.

| Derived state | Meaning | Decided by | Cite |
|---|---|---|---|
| refused (no record) | 400 bad scope/trigger; 404 no workspace; 409 a shell is attached, state unknown, identity conflict, duplicate AP, unmanaged AP, consent names foreign tasks; 403 not authorized; 503 AWS failure; 500 no audit bucket | close service | `lambda/create-investigation/close_requests.py:L559-L587`, `lambda/create-investigation/close_requests.py:L839-L886` |
| recorded / `accepted` (`phase=queued`) | key exists, no status record | close service | `lambda/create-investigation/close_requests.py:L795-L808` |
| duplicate | same `requester_sub`, `trigger`, `stop_scope`, `stop_task_ids` already on file and status not in (`completed`,`retained`) → existing token returned, nothing written | close service | `lambda/create-investigation/close_requests.py:L485-L512`, `lambda/create-investigation/close_requests.py:L596-L606` |
| candidate | not answered; at most one per investigation per run; chosen by oldest `status.updated_at` then request stamp; capped at `CLOSE_REQUESTS_PER_RUN` | reaper | `lambda/reap-investigations/handler.py:L422-L442` |
| answered | status `completed` (any token); or `retained` non-retryable with the same token; or `retained` non-retryable whose `updated_at` stamp ≥ the request stamp | reaper `_answered` | `lambda/reap-investigations/handler.py:L357-L379` |
| blocked behind a verified checkpoint | status is cleanup-pending (has `verification_sha256`, or `phase=verified`, or `cleanup_incomplete`) and this request's token is not the status token | reaper | `lambda/reap-investigations/handler.py:L427-L429`, `lambda/reap-investigations/handler.py:L473-L476` |
| rejected at read | schema ≠ 1, missing fields, bad token/scope/trigger/task IDs, `session_task` without tasks, key/record identity disagreement → counted in `close_errors`, no status written | reaper | `lambda/reap-investigations/handler.py:L444-L456`, `lambda/reap-investigations/boundary_close_records.py:L291-L316` |

Authorization matrix (identical in both artifacts): unknown → refuse (`unknown`); no `sub` → refuse; idle → allow (`idle`); caller == holder → allow (`holder`); explicit (`cli_close`) → allow (`authorized_sre`); else refuse (`not_holder`) `lambda/reap-investigations/investigation_sessions.py:L246-L272`, `lambda/create-investigation/close_requests.py:L333-L346`. `request_close` rejects state `active` with 409 before the matrix runs, so `holder` and `authorized_sre` are unreachable as a recorded `authorization_basis` for `request_close` `lambda/create-investigation/close_requests.py:L572-L580`.

### 5.4 Close finalization (status record)

| From | To (`status`/`phase`, retryable) | Trigger / guard | Cite |
|---|---|---|---|
| any non-completed | `retained`/`resolve`, retryable | no AP at the path | `lambda/reap-investigations/handler.py:L522-L528` |
| any | `retained`/`resolve`, not retryable | AP ID ≠ `request.access_point_id`; duplicate APs; identity tags conflict; `ManagedBy` ≠ `rosa-boundary-lambda` | `lambda/reap-investigations/handler.py:L529-L535`, `lambda/reap-investigations/close_finalization.py:L329-L345` |
| any (mode `request`) | `retained`/`authorize`, retryable | observation `unknown` | `lambda/reap-investigations/close_finalization.py:L568-L575` |
| any (mode `request`) | `retained`/`authorize`, not retryable | requester superseded, unless a managed seal is already present and state is `active` | `lambda/reap-investigations/close_finalization.py:L576-L583` |
| any (mode `request`) | `waiting_for_tasks`/`authorize`, retryable | observation `active` (any shell, including the requester's) | `lambda/reap-investigations/close_finalization.py:L584-L589` |
| any (mode `stale`) | `waiting_for_tasks`/`authorize`, retryable | observation not `idle` | `lambda/reap-investigations/close_finalization.py:L590-L593` |
| authorized | `retained`/`seal`, not retryable | existing seal without managed marker; managed seal not a UUIDv4 | `lambda/reap-investigations/close_finalization.py:L362-L372` |
| authorized | `accepted`/`seal`, retryable | < 20 s budget to seal | `lambda/reap-investigations/close_finalization.py:L373-L375` |
| authorized | `accepted`/`sealed`, retryable | seal applied or managed seal reused | `lambda/reap-investigations/close_finalization.py:L596-L601` |
| sealed | `waiting_for_tasks`/`drain`, retryable | non-terminal tasks and scope `none`; tasks outside consent; < 20 s budget; StopTask failed; StopTask issued (always ends the pass) | `lambda/reap-investigations/close_finalization.py:L400-L430` |
| sealed, no non-terminal task | `waiting_for_tasks`/`quiet`, retryable | budget < quiet + 20 s; second observation not idle or has a non-terminal task | `lambda/reap-investigations/close_finalization.py:L438-L451` |
| sealed | `retained`/`quiet`, retryable | second observation `unknown` | `lambda/reap-investigations/close_finalization.py:L444-L447` |
| quiet ×2 | `verifying`/`measuring`, retryable | — | `lambda/reap-investigations/close_finalization.py:L606-L610` |
| measuring | `retained`/`measure` | mount missing (retryable); path escapes the mount or is not a directory (not retryable) | `lambda/reap-investigations/close_finalization.py:L613-L632` |
| measuring | `verifying`/`copy`, retryable | < 20 s budget before copy | `lambda/reap-investigations/close_finalization.py:L662-L664` |
| measuring / copying / rechecking | `retained`/`verify`, retryable | `AttemptInvalid`: deadline, unsafe name, file changed, file too large for multipart limit, comparison failed, final observation unknown, late task, source changed, workspace appeared | `lambda/reap-investigations/close_finalization.py:L511-L516`, `lambda/reap-investigations/close_finalization.py:L672-L690` |
| any stage | `retained`/`record`, retryable | `ValueError` (malformed/oversized record or evidence) | `lambda/reap-investigations/close_finalization.py:L517-L526` |
| any stage | `retained`/`error`, retryable | `ClientError`, `BotoCoreError`, `OSError` | `lambda/reap-investigations/close_finalization.py:L527-L534` |
| verified in-pass | `verifying`/`verified`, retryable, with `verification_sha256` and `attempt_id` | written before any destructive step | `lambda/reap-investigations/close_finalization.py:L718-L726` |
| verified | `completed`/`finished`, not retryable | cleanup `complete` (AP deleted or already gone) | `lambda/reap-investigations/close_finalization.py:L857-L871` |
| verified | `cleanup_incomplete`/`finished`, retryable | directory removal, task-definition deregistration or AP deletion failed | `lambda/reap-investigations/close_finalization.py:L857-L858`, `lambda/reap-investigations/close_finalization.py:L896-L931` |
| verified, failure after cleanup ran | `cleanup_incomplete` with reason suffix `; cleanup had already run` | exception after `_cleanup` set | `lambda/reap-investigations/close_finalization.py:L543-L549` |
| verified, failure before cleanup result | unchanged (checkpoint preserved, nothing written) | `_verification_digest` set and `_cleanup is None` | `lambda/reap-investigations/close_finalization.py:L538-L542` |
| cleanup-pending | `completed` / `cleanup_incomplete` / unchanged | recovery pass `resume_verified`; any disagreement or error leaves the status untouched | `lambda/reap-investigations/handler.py:L500-L514`, `lambda/reap-investigations/close_finalization.py:L736-L832` |
| `completed` | `completed` | terminal; never re-entered | `lambda/reap-investigations/handler.py:L487-L488` |

`TERMINAL_STATUSES = (completed, retained)` `lambda/reap-investigations/boundary_close_records.py:L92`; the reaper nevertheless reprocesses `retained` when `retryable` is true `lambda/reap-investigations/handler.py:L370-L371`. The CLI waiter ends on `completed`, `retained`, `cleanup_incomplete` `internal/lambda/client.go:L114-L118`.

### 5.5 Investigation staleness (scheduled sweep, per access point)

| Step | Condition | Result | Cite |
|---|---|---|---|
| 1 | tag `AuditCloseSeal` present | skipped (request route owns it) | `lambda/reap-investigations/handler.py:L189-L192` |
| 2 | `ManagedBy` ≠ `rosa-boundary-lambda`; or `ClusterID`/`InvestigationID` missing | skipped | `lambda/reap-investigations/handler.py:L196-L204` |
| 3 | identifier invalid; or AP path ≠ `/<ClusterID>/<InvestigationID>` | error counted | `lambda/reap-investigations/handler.py:L207-L225` |
| 4 | `CreatedAt` absent | `expired = True` (no age grace) | `lambda/reap-investigations/handler.py:L231-L234` |
| 5 | `CreatedAt` present, `now - created >= EXPIRY_HOURS` | `expired = True` (inclusive) | `lambda/reap-investigations/handler.py:L234` |
| 6 | not expired and `now - created < 8 h` | skipped | `lambda/reap-investigations/handler.py:L235-L237` |
| 7 | `CreatedAt` unparsable or naive | exception → error counted | `lambda/reap-investigations/handler.py:L240-L244` |
| 8 | any request key exists and status `completed`, or any request unanswered | skipped (`None`) | `lambda/reap-investigations/handler.py:L692-L701` |
| 9 | not expired: `now - max(created, latest_session_deadline) < 8 h` | skipped | `lambda/reap-investigations/handler.py:L703-L708` |
| 10 | not expired: observation ≠ `idle` | skipped | `lambda/reap-investigations/handler.py:L709-L710` |
| 11 | expired: **no observation** | proceeds even with a shell attached | `lambda/reap-investigations/handler.py:L703`, `lambda/reap-investigations/test_handler.py:L598-L607` |
| 12 | request written (`trigger=stale_reconciliation`, `requester_sub=''`, `stop_scope=none`); write failure → error | then `finalize_one(mode='stale')` | `lambda/reap-investigations/handler.py:L711-L734` |

`latest_session_deadline` = `registeredAt + (TASK_TIMEOUT or 28800 s)` of the most recently registered ACTIVE per-launch task definition that mounts this AP; `None` if none; incomplete timing raises `lambda/reap-investigations/close_finalization.py:L974-L987`, `tests/unit/test_reap_investigations_staleness.py:L22-L42`.

## 6. Data-flow traces

### T1. `rosa-boundary session close <session-id>` (own session)
1. CLI → `ecs:DescribeTasks` (SRE role) → task summary; fails if not found; refuses if `STOPPED` `internal/cmd/stop_session.go:L37-L43`.
2. Prints target; requires TTY confirmation `y` unless `--yes` `internal/cmd/stop_session.go:L44-L54`.
3. Decodes `sub` from the ID token; requires valid `sub`, valid task `oidc_sub`, task ID `internal/cmd/stop_session.go:L95-L98`.
4. `oidc_sub` == `sub` → `ecs:StopTask(cluster, task, reason=--reason)`; default reason `Investigation complete` `internal/cmd/stop_session.go:L99-L102`, `internal/cmd/cli.go:L499`.
5. `--wait` → `TasksStopped` waiter ≤ 10 min `internal/cmd/stop_session.go:L66-L71`.
6. Output: JSON `status` `STOPPING`/`STOPPED`, or text ending "Audit sync must be verified separately." `internal/cmd/stop_session.go:L126-L135`.

### T2. `session close <session-id>` for another creator's session
1. Steps 1–3 of T1.
2. Builds `{cluster_id, investigation_id, task_id}` from task tags; refuses if either ID is empty `internal/cmd/stop_session.go:L103-L106`.
3. Assumes invoker role; `get_config` must return `supports_close_session=true` `internal/lambda/client.go:L350-L357`, `lambda/create-investigation/handler.py:L1082`.
4. Lambda `close_session`: token + group validated, then guards of §5.1 row 2; `ecs.stop_task(reason="Idle session close requested by <sub>")`; returns `{action, task_id, status: stop_requested}` `lambda/create-investigation/close_requests.py:L554-L556`.
5. CLI requires exactly that response `internal/lambda/client.go:L362-L364`.
6. Lambda prints a `close_action_accepted` JSON log line with `ActorUsername`, `TaskID`, `Status` `lambda/create-investigation/handler.py:L395-L410`.

### T3. `session close --all`
`ecs:ListTasks(desiredStatus=RUNNING)` + describe → filter own, not stopping → print each → one confirmation → `StopTask` each → optional waits → error if any failed; JSON `investigations_closed: false` `internal/cmd/close_all_sessions.go:L44-L99`.

### T4. Post-attachment hook (`session create` / `session join`)
1. Before attach, CLI calls `close_status`; requires `status=none`, `open_requests=0`, `seal=none`, `access_point_present`, and `join_access_point_id` == task tag `access_point_id` `internal/cmd/session_close_hook.go:L75-L92`. The service returns `join_access_point_id` only when the AP is `available`, has no admission block, no status record and no request keys `lambda/create-investigation/close_requests.py:L830-L833`.
2. With `--auto-close`: `register_auto_close` before attaching; failure aborts the command `internal/cmd/session_close_hook.go:L105-L120`, `internal/cmd/join_session.go:L101-L105`.
3. Attach fails → `cancel_auto_close` (15 s) `internal/cmd/join_session.go:L106-L110`, `internal/cmd/session_close_hook.go:L37`.
4. Normal exit, no `--auto-close`: JSON output → no prompt, nothing requested; otherwise prompt on `/dev/tty`, default No, only `y` requests `internal/cmd/session_close_hook.go:L268-L285`, `internal/cmd/session_close_hook.go:L244-L246`.
5. Close requested → fresh invoker credentials → `request_close{stop_scope, stop_task_ids, trigger}`: prompt = `session_task` + this task + `session_exit_prompt`; `--auto-close` = `session_task` + this task + `auto_close`; `--auto-close-stop-all` = `investigation`, no task list `internal/cmd/session_close_hook.go:L266-L308`, `internal/cmd/session_close_hook.go:L94-L99`.
6. Failure → warning and a note; the session result is not failed; JSON always carries `investigation_closed: false` `internal/cmd/session_close_hook.go:L309-L315`, `internal/cmd/session_close_hook.go:L337-L338`.

### T5. `investigation close <cluster-id> <investigation-id>`
1. Flags: `--status` excludes `--dry-run`/`--yes`/`--force`; `--dry-run` excludes `--wait`; no TTY requires `--yes` unless `--dry-run`/`--status` `internal/cmd/cli.go:L316-L338`.
2. Preview (SRE role, read-only, no authorization decision): `efs:DescribeAccessPoints` → AP by tags; refuses on missing/conflicting identity tags, filesystem/path mismatch, `ManagedBy` ≠ `rosa-boundary-lambda` `internal/cmd/close_investigation.go:L602-L618`.
3. Tasks by `startedBy`, split into running / stopping / stopped; ACTIVE task definitions of family `<ecs cluster>-<cluster>-<investigation>-<timestamp>` whose `sre-home` volume mounts this AP `internal/cmd/close_investigation.go:L619-L651`, `internal/cmd/close_investigation.go:L48-L62`.
4. Receipt check only when no task is running or stopping: needs seal + bucket tags, `s3:GetObject` with `ExpectedBucketOwner`, ≤ 16 KiB; identity, seal and `status=verified` must match; v1 requires `AuditCloseVerified == seal` and a manifest; v2 requires `assurance=observed-quiescence`, UUIDv4 `request_token`, 64-hex `manifest_sha256`, both evidence refs under `s3://<bucket>/_boundary-close/evidence/<ap>/attempts/<attempt>/` and different from each other; other versions refused `internal/cmd/close_investigation.go:L448-L550`, `internal/aws/close_receipt.go:L24-L46`.
5. Prints the plan; `--dry-run` stops (JSON preview with `finalization_blocked_reason`) `internal/cmd/close_investigation.go:L109-L121`, `internal/cmd/close_investigation.go:L134-L149`.
6. Confirm (`y`) or `--yes` → assume invoker role → `request_close{stop_scope: investigation if --force else none, trigger: cli_close}` `internal/cmd/close_investigation.go:L278-L289`.
7. Lambda `request_close`: validate scope/trigger → resolve AP → observe → 409 if `active` → matrix → consent tasks must be non-terminal tasks of this investigation → read status → duplicate check → `PutObject` request record → 200 `{request_token, duplicate, status: accepted, state, access_point_id, stop_scope, message}` `lambda/create-investigation/close_requests.py:L559-L660`.
8. Request record fields: `schema_version`, `kind`, `request_token`, `cluster_id`, `investigation_id`, `access_point_id`, `file_system_id`, `access_point_path`, `original_creator_sub`, `original_creator_origin`, `original_creator_incident_id`, `observed_holder_sub`, `requester_sub`, `requester_username`, `authorization_basis`, `observation{state, active_sessions, nonterminal_task_ids, task_owner_subs, observed_at}`, `stop_scope`, `stop_task_ids`, `trigger`, `requested_at`, `deployment` `lambda/create-investigation/close_requests.py:L612-L644`.
9. CLI error classes: 400/401/403/404/409 → "rejected"; anything else → "outcome is unknown … look it up with --status" `internal/cmd/close_investigation.go:L267-L276`.
10. `--wait`: polls `close_status` every 10 s, up to 30 min or credential expiry; ends on `completed`/`retained`/`cleanup_incomplete`; stops on `none`/`unknown`; never resubmits; non-`completed` end → error stating whether the reaper retries `internal/cmd/close_investigation.go:L44-L45`, `internal/cmd/close_investigation.go:L310-L386`.
11. `--status`: invoker-role only; `close_status` built from the status record, else newest request key (`accepted`/`queued`), else `none`; adds `open_requests`, `access_point_present`, `seal` (`none`/`managed`/`legacy`/`unresolved: …`); unreadable status → 503 `internal/cmd/close_investigation.go:L84-L88`, `lambda/create-investigation/close_requests.py:L735-L836`.

### T6. `reap-tasks` invocation
1. `ECS_CLUSTER` unset → raise `lambda/reap-tasks/handler.py:L154-L155`.
2. Event `detail-type == "ECS Task State Change"` → observer (T7) `lambda/reap-tasks/handler.py:L157-L159`.
3. `ListTasks(desiredStatus=RUNNING)` paginated; failure raises `lambda/reap-tasks/handler.py:L269-L303`.
4. `DescribeTasks(include=TAGS)` in batches of 100; a failed batch adds its size to `errors` and continues `lambda/reap-tasks/handler.py:L172-L183`.
5. Per task `reap_reason` (§5.1); no reason → `skipped` `lambda/reap-tasks/handler.py:L191-L194`.
6. Not hard limit → `has_active_ssm_session`: `enableExecuteCommand` False → no session; not True → unknown; no containers, missing `runtimeId` on a RUNNING container, no RUNNING container → unknown; `ssm:DescribeSessions(State=Active, Target=…)` paginated; API failure → `SessionAPIError` `lambda/reap-tasks/handler.py:L337-L428`.
7. Active → `protected`; unknown → `errors`, not stopped `lambda/reap-tasks/handler.py:L204-L224`.
8. `StopTask(reason)`; failure → `errors` `lambda/reap-tasks/handler.py:L226-L239`.
9. Raises after the loop for: deployment-wide failure (missing/expired credentials, `ClusterNotFoundException`, `AccessDenied` on `DescribeSessions`); every describe call failed; ≥ 2 SSM failures with one identical dependency reason and no successful session check. Otherwise returns `{checked, stopped, skipped, protected, errors}` `lambda/reap-tasks/handler.py:L67-L89`, `lambda/reap-tasks/handler.py:L251-L266`.

### T7. `reap-tasks` lifecycle observer
Event must be `source=aws.ecs`, `lastStatus` ∈ {RUNNING, STOPPED}, cluster match, else `{observed: 0}`. `DescribeTasks`; unavailable metadata raises (EventBridge/Lambda retry). Without `investigation_id`+`oidc_sub` tags: raises if `BoundaryResource=session` or `startedBy` is 36 hex, else ignored. Emits one EMF line, namespace `ROSABoundary`, dimensions `ECSCluster, State, StopCode`, metrics `TaskLifecycleEvents` and (STOPPED) `TaskRuntimeSeconds`, properties `TaskID`, `InvestigationID`, `ClusterID`, `OwnerUsername`, `OwnerUUID`. Makes no stop decision `lambda/reap-tasks/task_observability.py:L31-L94`.

### T8. `reap-investigations` invocation
1. Raises `ValueError` if `ECS_CLUSTER`, `EFS_FILESYSTEM_ID`, `S3_AUDIT_BUCKET` or `AWS_ACCOUNT_ID` is unset `lambda/reap-investigations/handler.py:L145-L154`.
2. No work budget (remaining − 30 s ≤ 0) → zero summary `lambda/reap-investigations/handler.py:L164-L167`, `lambda/reap-investigations/boundary_close_records.py:L112-L128`.
3. Intents first (`activate_auto_close_intents`), then requests (`finalize_close_requests`); a listing failure of either is collected and raised at the end `lambda/reap-investigations/handler.py:L297-L317`.
4. Stale sweep over all access points of the filesystem (§5.5) `lambda/reap-investigations/handler.py:L174-L252`.
5. Raise rules: sweep-level exception → raise (with discovery errors as `ExceptionGroup`); discovery errors → raise after the sweep; per-record and per-access-point failures are counted only `lambda/reap-investigations/handler.py:L254-L267`.
6. Returns `{checked, reaped, skipped, errors, requests_processed, intents_activated, close_errors}` `lambda/reap-investigations/handler.py:L272-L278`.

### T9. One finalization pass (`Finalizer._finalize`)
1. Observe (ECS `ListTasks(startedBy)` + `ListTasks(desiredStatus=STOPPED)` + `DescribeTasks` + `ssm:DescribeSessions`) and re-authorize (§5.4) `lambda/reap-investigations/close_finalization.py:L564-L593`.
2. Seal: `efs:TagResource` with four tags, or reuse the managed seal; status `accepted/sealed` `lambda/reap-investigations/close_finalization.py:L596-L601`.
3. Drain within consent; a pass that issues any stop ends as `waiting_for_tasks` `lambda/reap-investigations/close_finalization.py:L602-L603`, `lambda/reap-investigations/close_finalization.py:L428-L430`.
4. Sleep `CLOSE_QUIET_SECONDS`, observe again; must be `idle` with zero non-terminal tasks; status `verifying/measuring` `lambda/reap-investigations/close_finalization.py:L432-L452`, `lambda/reap-investigations/close_finalization.py:L606-L610`.
5. Measure via the root mount: walk without following links; exclude `.kube` (top level) and `.config/ocm`; non-regular files recorded as skipped (hashed key); open with `O_NOFOLLOW`; per file `key`, `length`, `sha256`; length must equal `st_size` `lambda/reap-investigations/close_finalization.py:L51-L52`, `lambda/reap-investigations/close_finalization.py:L110-L162`. Absent directory → `workspace_present=false`, empty manifest `lambda/reap-investigations/close_finalization.py:L622-L627`.
6. New `attempt_id`; `PutObject` `source-manifest.json` (`kind=close_source_manifest`, `seal`, `request_token`, `workspace_present`, `file_count`, `skipped`, `manifest_sha256`, `entries`, `observed_at`) `lambda/reap-investigations/close_finalization.py:L636-L659`.
7. Copy each file to `…/attempts/<attempt>/workspace/<key>`: re-open `O_NOFOLLOW`, `fstat` size must match; < 8 MiB single `PutObject`; else serial multipart with CRC32, part size ≤ 32 MiB, abort on any failure `lambda/reap-investigations/close_finalization.py:L454-L476`, `lambda/reap-investigations/close_finalization.py:L211-L267`.
8. Verify independently: list the prefix (exact key set), `GetObject` each, require a real `VersionId`, compare length and SHA-256; returns `manifest_sha256`, `workspace_uri_sha256`, `version_ids_in_manifest_order` `lambda/reap-investigations/workspace_verification.py:L85-L141`.
9. Final recheck: observation `idle` with zero non-terminal tasks; re-measure must equal the manifest (or the path must still be absent) `lambda/reap-investigations/close_finalization.py:L672-L690`.
10. `PutObject` `verification.json` (`kind=close_verification`, `mode`, `reclaim`, `source_sha256`, `assurance`, three observation summaries, `verified_at`, …); status `verifying/verified` with `verification_sha256` `lambda/reap-investigations/close_finalization.py:L692-L726`.
11. Cleanup (`cleanup`): directory — `rmtree` only when mode `stale` and `reclaim`; otherwise retained. Then deregister ACTIVE per-launch task definitions mounting this AP, each confirmed `INACTIVE`. Only if both succeeded: `PutObject` `delete-ap.json` (prepared disposition), then `efs:DeleteAccessPoint` (`AccessPointNotFound` counts as deleted) `lambda/reap-investigations/close_finalization.py:L873-L936`, `lambda/reap-investigations/close_finalization.py:L989-L997`.
12. Publish receipt (rewritten only if content other than `issued_at` differs) `lambda/reap-investigations/close_finalization.py:L1041-L1048`.
13. Final status `completed` or `cleanup_incomplete`, `phase=finished`, with `receipt_key`, disposition and the three observations `lambda/reap-investigations/close_finalization.py:L857-L871`.

### T10. Recovery pass (`resume_verified`)
Runs when the status is cleanup-pending and the candidate token equals the status token. Requires, else leaves everything untouched: status identity fields; both evidence documents present with matching identity; SHA-256 of `verification.json` == `status.verification_sha256`; SHA-256 of `source-manifest.json` == `proof.source_sha256`; proof `mode`, `path`, `filesystem`, `deployment`, `assurance`, `schema_version`; quiet and final observations idle with zero tasks/sessions; S3 copy re-verified with identical version IDs; `delete-ap.json` (if present) consistent; AP either absent with `delete-ap.json` present, or present with the same seal and managed marker; mount and path valid; fresh observation idle; remaining directory equals the manifest `lambda/reap-investigations/close_finalization.py:L736-L832`.

### T11. `rosa-boundary audit artifacts --cluster-id … --investigation-id …` (close evidence)
Default mode (no `--task-escrow`, task, attempt or manifest flags) `internal/cmd/audit_artifacts.go:L84-L88`. Bucket name `<account>-<deployment>-<region>`; reads the status key (≤ 16 KiB); missing → `not_published`; access denied → `access_denied`; validates `schema_version=1`, `kind=close_status`, identity. With `receipt_key`: derives every key locally; requires receipt v2, `observed-quiescence`, `verified`, exact refs; `cleanup_complete` must agree with status (`completed` ↔ true, `cleanup_incomplete` ↔ false) and dispositions must match; SHA-256 of `verification.json` == status digest; SHA-256 of `source-manifest.json` == `source_sha256`. Writes `close-status.json`, `close-receipt.json`, `source-manifest.json`, `verification.json` mode 0600. Does not re-read workspace bytes `internal/cmd/audit_close_evidence.go:L33-L178`.

## 7. Resource lifecycle

| Resource | Created | Mutated | Destroyed | Survives | Cite |
|---|---|---|---|---|---|
| ECS task (session) | domain 02 | tags at launch | StopTask by the actors of §5.1 | — | §5.1 |
| Per-launch task definition | create Lambda per launch | — | reaper deregisters at cleanup (bound to AP); create Lambda deregisters an abandoned launch | ACTIVE definitions whose AP is not being finalized | `lambda/reap-investigations/close_finalization.py:L989-L997`, `lambda/create-investigation/handler.py:L440-L448` |
| Investigation access point | domain 02 | reaper adds seal tags once | reaper `DeleteAccessPoint` only after verification, directory step and task-definition step all succeeded | status record names its path | `lambda/reap-investigations/close_finalization.py:L913-L931` |
| EFS workspace directory | EFS on first mount | sessions | `shutil.rmtree` only in mode `stale` with `reclaim` true | **retained by every explicit / intent / prompt close**; retained on stale when `CLOSE_STALE_RECLAIM=false` or `rmtree` fails | `lambda/reap-investigations/close_finalization.py:L885-L902` |
| Close request object | close service; reaper (intent activation, stale) | never | never by code | Object Lock / lifecycle (domain 05) | `lambda/reap-investigations/boundary_close_records.py:L151-L164` |
| Intent object | close service | new versions: cancel (author or reaper), activate (reaper) | never by code | same | `lambda/reap-investigations/handler.py:L594-L596`, `lambda/reap-investigations/handler.py:L630-L631` |
| Status object | reaper | new version per `write_status` | never by code | same; answers after AP deletion | `lambda/reap-investigations/close_finalization.py:L305-L316` |
| Attempt evidence + workspace copy | reaper per attempt | never (new attempt = new prefix) | never by code; failed multipart uploads aborted, else 7-day lifecycle abort | every attempt's objects, including invalidated attempts | `lambda/reap-investigations/close_finalization.py:L254-L267`, `deploy/regional/s3.tf:L160-L164` |
| Receipt | reaper after cleanup | rewritten only when content changes (recovery) | never by code | same | `lambda/reap-investigations/close_finalization.py:L1041-L1048` |
| Reaper root access point | Terraform | — | Terraform | static | `deploy/regional/lambda-reap-investigations.tf:L185-L207` |

## 8. Junction assertions

| ID | Assertion | Class | Enforced where | Test evidence |
|---|---|---|---|---|
| A-TD-1 | An SRE-role session can stop only tasks whose `<abac_tag_key>` tag equals its principal tag | `[IAM-enforced]` | `deploy/regional/iam.tf:L214-L222` | none found in this domain |
| A-TD-2 | The CLI stops a task directly only when token `sub` == task `oidc_sub`; otherwise it must go through the service | `[code-enforced]` (client side) | `internal/cmd/stop_session.go:L95-L112` | `internal/cmd/stop_session_test.go:L63` |
| A-TD-3 | Cross-user stop requires elapsed timeout and confirmed absence of shells; partial session evidence refuses | `[code-enforced]` | `lambda/create-investigation/close_requests.py:L537-L553` | `lambda/create-investigation/test_close_requests.py:L753` |
| A-TD-4 | The task reaper stops a session at age ≥ 8 h regardless of attached shells | `[code-enforced]` | `lambda/reap-tasks/handler.py:L106-L109`, `lambda/reap-tasks/handler.py:L195` | `lambda/reap-tasks/test_handler.py:L63` |
| A-TD-5 | Below 8 h the task reaper never stops a task with an Active shell or unknown shell state | `[code-enforced]` | `lambda/reap-tasks/handler.py:L195-L224` | `lambda/reap-tasks/test_handler.py:L489`, `lambda/reap-tasks/test_handler.py:L560`, `lambda/reap-tasks/test_handler.py:L647` |
| A-TD-6 | The task reaper role can `StopTask` only tasks in this cluster that carry a `deadline` tag, or both `investigation_id` and `oidc_sub` tags | `[IAM-enforced]` | `deploy/regional/iam.tf:L388-L404` | policy simulation test skipped: `tests/localstack/integration/test_task_timeout.py:L253-L261` |
| A-TD-7 | A close request is recorded only after token + group validation; requester identity comes from claims | `[code-enforced]` | `lambda/create-investigation/handler.py:L253-L268`, `lambda/create-investigation/handler.py:L393-L394` | `lambda/create-investigation/test_close_requests.py:L1012`, `lambda/create-investigation/test_close_requests.py:L1029` |
| A-TD-8 | No new `request_close` is recorded while any shell is attached, including the requester's own, including with `--force` | `[code-enforced]` | `lambda/create-investigation/close_requests.py:L572-L574` | `lambda/create-investigation/test_close_requests.py:L257` |
| A-TD-9 | Unknown observation never authorizes: 409 at request time, deferred at finalization | `[code-enforced]` | `lambda/create-investigation/close_requests.py:L577-L580`, `lambda/reap-investigations/close_finalization.py:L568-L575` | `tests/unit/test_close_authorization_contract.py:L401`, `tests/unit/test_close_authorization_contract.py:L451` |
| A-TD-10 | Investigation creator and session creator confer no close authority | `[code-enforced]` | `lambda/reap-investigations/investigation_sessions.py:L262-L267` | `tests/unit/test_close_authorization_contract.py:L395`, `tests/unit/test_close_authorization_contract.py:L412` |
| A-TD-11 | Both artifacts apply the same observation and matrix | `[code-enforced]` by tests | `tests/unit/test_close_authorization_contract.py:L211`, `tests/unit/test_close_authorization_contract.py:L389` | same |
| A-TD-12 | Both artifacts declare the same constants, key builders and patterns | `[code-enforced]` by tests | `tests/unit/test_close_records_contract.py:L72-L100` | same |
| A-TD-13 | The close service cannot write status, evidence or receipts | `[IAM-enforced]` | `deploy/regional/iam.tf:L341-L353` | `lambda/create-investigation/test_close_requests.py:L442` (code level) |
| A-TD-14 | The task role cannot `PutObject` under `_boundary-close/*` | `[IAM-enforced]` | `deploy/regional/iam.tf:L102` | `deploy/regional/tests/iam-ownership.tftest.hcl:L161` |
| A-TD-15 | The task role cannot use the reaper's root access point | `[IAM-enforced]` (EFS file-system policy Deny) | `deploy/regional/efs.tf:L132-L147` | none found |
| A-TD-16 | Only the investigation reaper role may mount the root access point with `ClientRootAccess` | `[IAM-enforced]` | `deploy/regional/efs.tf:L106-L124`, `deploy/regional/lambda-reap-investigations.tf:L73-L86` | none found |
| A-TD-17 | The reaper cannot add or change tags on an access point that already has any `AuditCloseSeal` | `[IAM-enforced]` | `deploy/regional/lambda-reap-investigations.tf:L102-L113` | `lambda/reap-investigations/test_close_finalization.py:L464` (code level) |
| A-TD-18 | The reaper cannot delete an access point carrying a seal without `AuditCloseManagedBy=rosa-boundary-reaper` | `[IAM-enforced]` | `deploy/regional/lambda-reap-investigations.tf:L59-L72`, `deploy/regional/lambda-reap-investigations.tf:L87-L101` | none found |
| A-TD-19 | The reaper never stops a task outside the request's consent, and never stops anything on the stale route | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L403-L416`, `lambda/reap-investigations/handler.py:L720` | `lambda/reap-investigations/test_close_finalization.py:L521`, `lambda/reap-investigations/test_handler.py:L609` |
| A-TD-20 | Stop consent never overrides an attached shell at finalization | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L584-L589` | `lambda/reap-investigations/test_close_finalization.py:L350`, `lambda/reap-investigations/test_close_finalization.py:L398` |
| A-TD-21 | Nothing is measured or copied until two idle, task-free observations separated by `CLOSE_QUIET_SECONDS` | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L438-L452` | `lambda/reap-investigations/test_close_finalization.py:L291`, `lambda/reap-investigations/test_close_finalization.py:L1226` |
| A-TD-22 | No access point is deleted and no directory removed without a matching, independently compared S3 copy and a third idle observation | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L667-L690`, `lambda/reap-investigations/close_finalization.py:L729-L734` | `lambda/reap-investigations/test_close_finalization.py:L552`, `lambda/reap-investigations/test_close_finalization.py:L572`, `lambda/reap-investigations/test_close_finalization.py:L1031` |
| A-TD-23 | The access point is deleted only if directory and task-definition steps succeeded | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L913-L920` | `lambda/reap-investigations/test_close_finalization.py:L970`, `lambda/reap-investigations/test_close_finalization.py:L1004` |
| A-TD-24 | An explicit close never removes the EFS directory | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L889-L902` | `lambda/reap-investigations/test_close_finalization.py:L258` |
| A-TD-25 | A request is bound to the access point ID it was recorded against | `[code-enforced]` | `lambda/reap-investigations/handler.py:L529-L535` | `lambda/reap-investigations/test_handler.py:L539` |
| A-TD-26 | `stale_reconciliation` cannot be submitted by a client | `[code-enforced]` | `lambda/create-investigation/close_requests.py:L68`, `lambda/create-investigation/close_requests.py:L564-L566` | `tests/unit/test_close_records_contract.py:L146` |
| A-TD-27 | Credential directories `.kube/` and `.config/ocm/` never enter close evidence | `[code-enforced]` | `lambda/reap-investigations/close_finalization.py:L51-L52`, `lambda/reap-investigations/workspace_verification.py:L31` | `lambda/reap-investigations/test_close_finalization.py:L268` |
| A-TD-28 | Attempt evidence keys fall outside the SRE role's receipt read grant `_boundary-close/fsap-*/*.json` | `[convention-only]` (key layout) + grant | `lambda/reap-investigations/boundary_close_records.py:L216-L217`, `deploy/regional/iam.tf:L276-L280` | `lambda/reap-investigations/test_close_finalization.py:L1258` |
| A-TD-29 | Finalizers do not run concurrently in one deployment | `[IAM-enforced]`-equivalent service setting (`reserved_concurrent_executions = 1`) | `deploy/regional/lambda-reap-investigations.tf:L264` | none found |
| A-TD-30 | Any durable request or status record blocks new create/join for that ID, also after AP deletion | `[code-enforced]` | `lambda/create-investigation/investigation_store.py:L80-L111` | `lambda/create-investigation/test_close_requests.py:L789` |
| A-TD-31 | A managed seal blocks create/handover/join admission; not an atomic barrier | `[code-enforced]`, best effort | `lambda/create-investigation/investigation_store.py:L39-L46`, `lambda/create-investigation/handler.py:L420-L437` | `lambda/create-investigation/test_close_requests.py:L905`, `lambda/create-investigation/test_close_requests.py:L927` |
| A-TD-32 | Control records are immutable once written | `[IAM-enforced]` only as far as bucket Object Lock default retention applies (rule omitted when `disable_audit_default_retention`); code never deletes | `deploy/regional/s3.tf:L31-L39` | domain 05 |
| A-TD-33 | The receipt and evidence readers pin the bucket owner | `[code-enforced]` | `internal/aws/close_receipt.go:L25-L28`, `lambda/reap-investigations/close_finalization.py:L190-L193` | none found |
| A-TD-34 | Stopping a task or reaching `STOPPED` proves nothing about the shutdown sync | `[documented-not-enforced]` (stated in CLI output only) | `internal/cmd/stop_session.go:L83-L86`, `internal/cmd/stop_session.go:L134` | — |

## 9. Artifacts and evidence

| Artifact | Location / pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| ECS `stoppedReason` | task attribute; values listed in §5.1 | each stopper | ECS API | ECS stopped-task retention | `lambda/reap-tasks/handler.py:L109`, `lambda/create-investigation/close_requests.py:L554-L555` |
| `close_action_accepted` log line | create-investigation Lambda log group; not for `close_status` | close service | CloudWatch | domain 05 | `lambda/create-investigation/handler.py:L395-L410` |
| Task-reaper summary log `Reaper summary: checked=…` | `/aws/lambda/<project>-<stage>-reap-tasks` | task reaper | CloudWatch | `log_retention_days` | `lambda/reap-tasks/handler.py:L246-L249`, `deploy/regional/lambda-reap-tasks.tf:L4-L9` |
| `task_lifecycle_observed` EMF | same log group; namespace `ROSABoundary` | task reaper observer | CloudWatch metrics/logs | same | `lambda/reap-tasks/task_observability.py:L73-L93` |
| Close request | `_boundary-close/requests/…` | close service, reaper | reaper, close service, admission | Object Lock (domain 05) | §4 |
| Auto-close intent | `_boundary-close/intents/…` | close service, reaper | reaper | same | §4 |
| Close status | `_boundary-close/status/…`; fields `schema_version`, `kind`, `cluster_id`, `investigation_id`, `access_point_id`, `access_point_path`, `request_token`, `status`, `phase`, `reason`, `attempt_id`, `receipt_key`, `directory_retained`, `access_point_deleted`, `task_definitions_removed`, `retryable`, `observations`, `updated_at`, optional `verification_sha256` | reaper | close service, audit export | same | `lambda/reap-investigations/boundary_close_records.py:L360-L381`, `lambda/reap-investigations/close_finalization.py:L308-L309` |
| Source manifest | `…/attempts/<attempt>/source-manifest.json`, ≤ 8 MiB | reaper | reaper recovery, audit export | same | `lambda/reap-investigations/close_finalization.py:L641-L659`, `lambda/reap-investigations/boundary_close_records.py:L107` |
| Workspace copy | `…/attempts/<attempt>/workspace/<relative path>` | reaper | reaper verify | same | `lambda/reap-investigations/close_finalization.py:L456` |
| Verification record | `…/attempts/<attempt>/verification.json` | reaper | recovery, audit export | same | `lambda/reap-investigations/close_finalization.py:L692-L716` |
| Prepared delete record | `…/attempts/<attempt>/delete-ap.json`, `kind=delete_ap` | reaper, before `DeleteAccessPoint` | reaper recovery | same | `lambda/reap-investigations/close_finalization.py:L842-L847` |
| Receipt v2 | `_boundary-close/<ap>/<seal>.json`; fields incl. `assurance`, `manifest_ref`, `verification_ref`, `manifest_sha256`, `workspace_uri_sha256`, `object_versions`, `directory_retained`, `access_point_deleted`, `cleanup_complete`, `limitations[3]`, `issued_at` | reaper | SRE role (preview), audit export | same | `lambda/reap-investigations/close_finalization.py:L1008-L1048` |
| Close telemetry EMF | reap-investigations log group; events `close_status_transition`, `close_pass_finished`, `close_request_accounting`, `close_intent_cancelled`; metrics `InvestigationClosePasses`, `…RetryAttempts`, `…PassErrors`, `…RecoveryFailures`, `…VerifiedCleanupAgeSeconds`, `…StatusTransitions`, `…FailedRequests`, `…AccountingGap`, `…RetryAgeSeconds`, `…IntentCancellations`; dimensions `ECSCluster, Outcome, Phase, ReasonClass, Retryable` | reaper | CloudWatch | `log_retention_days` | `lambda/reap-investigations/close_observability.py:L42-L51`, `lambda/reap-investigations/close_observability.py:L133-L174`, `deploy/regional/lambda-reap-investigations.tf:L4-L9` |
| Failed-request marker | `_boundary-close/telemetry/failed/<digest>` | reaper telemetry | reaper telemetry | Object Lock | `lambda/reap-investigations/close_observability.py:L77-L102` |
| Local export | `close-status.json`, `close-receipt.json`, `source-manifest.json`, `verification.json`, mode 0600 | CLI | operator | local | `internal/cmd/audit_close_evidence.go:L77-L99`, `internal/cmd/audit_close_evidence.go:L177` |

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-TD-1 | Owner stop succeeds but shutdown sync fails or is killed | task STOPPED, escrow unverified | none in this domain; the close pipeline measures EFS itself | `internal/cmd/stop_session.go:L134`, `lambda/reap-investigations/close_finalization.py:L113-L115` |
| F-TD-2 | `--all`: some StopTask calls fail | partial stop; error lists requested IDs | rerun | `internal/cmd/close_all_sessions.go:L73-L90` |
| F-TD-3 | `request_close` response lost after `PutObject` | request recorded, CLI reports unknown outcome | `--status`; identical resubmission is de-duplicated | `internal/cmd/close_investigation.go:L275`, `lambda/create-investigation/close_requests.py:L485-L512` |
| F-TD-4 | Duplicate lookup cannot read a prior request | that key is skipped; a second request may be recorded | reaper takes one candidate per investigation per run | `lambda/create-investigation/close_requests.py:L501-L504`, `lambda/reap-investigations/handler.py:L430` |
| F-TD-5 | Intent recorded, CLI lost before exit | intent stays registered | reaper activates after the task stops (schedule) | `lambda/reap-investigations/handler.py:L578-L632` |
| F-TD-6 | Intent withdrawal fails | intent may still activate | warning only | `internal/cmd/session_close_hook.go:L141-L144` |
| F-TD-7 | Intent activation: request written, intent rewrite fails | request exists; intent still unactivated → another request on a later run | none; one candidate per investigation per run, `completed` answers all | `lambda/reap-investigations/handler.py:L627-L631`, `lambda/reap-investigations/handler.py:L368-L369` |
| F-TD-8 | Reaper sealed, then timed out or crashed before the next status | AP sealed, status `accepted/sealed` or older | request route resumes (stale sweep skips sealed APs, which is why the stale request is written first) | `lambda/reap-investigations/handler.py:L677-L680` |
| F-TD-9 | Seal applied but the `accepted/sealed` status write fails | sealed AP, exception → `retained/error` attempt; if that write fails too the exception leaves `finalize` | request still unanswered → retried | `lambda/reap-investigations/close_finalization.py:L527-L534`, `lambda/reap-investigations/handler.py:L461-L465` |
| F-TD-10 | Task launched after a quiet observation | attempt invalidated (`late_task`) or `waiting_for_tasks` | new attempt next run | `lambda/reap-investigations/close_finalization.py:L676-L677` |
| F-TD-11 | Multipart upload interrupted | abort attempted; `NoSuchUpload` ignored; otherwise warning | bucket lifecycle abort after 7 days | `lambda/reap-investigations/close_finalization.py:L254-L267`, `deploy/regional/s3.tf:L162-L164` |
| F-TD-12 | Workspace file needs a part size > 32 MiB (file > ~320 GB) or the manifest exceeds 8 MiB | `retained`, retryable, reason class `workspace_unsupported` / `record_oversized`; retried every run with the same result | none automatic | `lambda/reap-investigations/close_finalization.py:L233-L236`, `lambda/reap-investigations/boundary_close_records.py:L260-L263` |
| F-TD-13 | Verified, then `rmtree` fails (stale) | `cleanup_incomplete`; AP kept; copy and evidence kept | recovery pass with the same token | `lambda/reap-investigations/close_finalization.py:L893-L900` |
| F-TD-14 | Verified, task-definition deregistration unconfirmed | `cleanup_incomplete`; AP kept | recovery pass | `lambda/reap-investigations/close_finalization.py:L904-L911` |
| F-TD-15 | Crash after `rmtree` (stale) but before `delete-ap.json` | directory partly or fully gone, status `verifying/verified` | recovery requires the remaining directory to equal the manifest or be absent; a partial tree fails the check and the checkpoint is preserved indefinitely | `lambda/reap-investigations/close_finalization.py:L813-L827`, `lambda/reap-investigations/test_close_finalization.py:L1167` |
| F-TD-16 | Crash after `DeleteAccessPoint`, before receipt/status | AP gone, status `verified` | recovery accepts an absent AP only with `delete-ap.json` present | `lambda/reap-investigations/close_finalization.py:L799-L803` |
| F-TD-17 | Receipt or final status write fails after cleanup | `cleanup_incomplete` with `; cleanup had already run`, or checkpoint preserved | recovery pass | `lambda/reap-investigations/close_finalization.py:L543-L549` |
| F-TD-18 | Recovery evidence missing or inconsistent | status unchanged; telemetry `checkpoint_rejected`; other requests for the investigation stay blocked | none automatic | `lambda/reap-investigations/handler.py:L504-L509`, `lambda/reap-investigations/handler.py:L427-L429` |
| F-TD-19 | Status record unreadable | investigation skipped this run, `close_errors`++ | next run | `lambda/reap-investigations/handler.py:L416-L421` |
| F-TD-20 | No access point for a recorded request | `retained/resolve`, **retryable=true** → re-attempted every run | none | `lambda/reap-investigations/handler.py:L522-L528` |
| F-TD-21 | Explicit close completed | EFS directory remains; no access point; no later code path discovers it (sweep is driven by access points) | none in source; status record names the path | `lambda/reap-investigations/handler.py:L175-L177`, `lambda/reap-investigations/boundary_close_records.py:L366-L368` |
| F-TD-22 | Access point deleted while a client still has it mounted | existing mount not evicted; receipt states this limitation; recovery re-measures a retained directory | — | `lambda/reap-investigations/close_finalization.py:L932-L933`, `lambda/reap-investigations/close_finalization.py:L1038` |
| F-TD-23 | Task reaper: SSM unavailable | affected tasks not stopped; invocation raises only under the rules of T6 step 9 | next schedule; 8 h hard limit needs no SSM | `lambda/reap-tasks/handler.py:L255-L258` |
| F-TD-24 | Task has `task_timeout` tag but lacks identity tags or a tz-aware `createdAt` | never reaped by timeout or by the `deadline` fallback | none | `lambda/reap-tasks/handler.py:L103-L105` |
| F-TD-25 | Expired investigation with a shell still attached | stale request recorded (admission closed), status `waiting_for_tasks`; shell untouched until the task reaper's 8 h limit | schedule | `lambda/reap-investigations/handler.py:L703-L734`, `lambda/reap-investigations/close_finalization.py:L590-L593` |
| F-TD-26 | Telemetry failure | swallowed; persisted outcome unchanged | — | `lambda/reap-investigations/close_observability.py:L197-L200` |

## 11. Configuration conditionals

| Variable / flag / env | Default | Effect | Cite |
|---|---|---|---|
| `reaper_schedule_minutes` | 15 (1–1440) | `rate(<n> minutes)` for reap-tasks | `deploy/regional/variables.tf:L378-L387`, `deploy/regional/lambda-reap-tasks.tf:L85` |
| ECS task-state rule | `lastStatus` ∈ {RUNNING, STOPPED} for this cluster | invokes reap-tasks as observer | `deploy/regional/lambda-reap-tasks.tf:L29-L45` |
| reap-tasks runtime | python3.14, 120 s, 128 MB, env `ECS_CLUSTER` | — | `deploy/regional/lambda-reap-tasks.tf:L63-L71` |
| `MAX_SESSION_AGE` | 8 h, hard-coded | absolute session lifetime | `lambda/reap-tasks/handler.py:L92` |
| task tag `task_timeout` | set at launch; `0` disables the configured timer | timer by task age; 8 h cap still applies | `lambda/reap-tasks/handler.py:L110-L120` |
| `LOCALSTACK_ENDPOINT` | unset | endpoint override for reap-tasks clients | `lambda/reap-tasks/handler.py:L28-L39` |
| `investigation_reaper_schedule_hours` | 8 (2–168) | `rate(<n> hours)` for reap-investigations | `deploy/regional/variables.tf:L389-L398`, `deploy/regional/lambda-reap-investigations.tf:L306` |
| reap-investigations runtime | python3.14, 300 s, 256 MB, reserved concurrency 1, VPC, EFS mount `/mnt/efs` | — | `deploy/regional/lambda-reap-investigations.tf:L255-L290` |
| `investigation_grace_period_hours` → `INVESTIGATION_EXPIRY_HOURS` | 168 (1–720); code fallback 168 | expiry for sweep and for create/join admission | `deploy/regional/variables.tf:L400-L409`, `deploy/regional/lambda-reap-investigations.tf:L270`, `deploy/regional/lambda-create-investigation.tf:L60`, `lambda/create-investigation/investigation_store.py:L56` |
| `IDLE_WINDOW` | 8 h, hard-coded | idle-based stale eligibility | `lambda/reap-investigations/handler.py:L81` |
| `investigation_close_quiet_seconds` → `CLOSE_QUIET_SECONDS` | 15 (1–120) | sleep between the two quiet observations | `deploy/regional/variables.tf:L411-L420`, `lambda/reap-investigations/handler.py:L85` |
| `investigation_close_requests_per_run` → `CLOSE_REQUESTS_PER_RUN` | 3 (1–25) | cap on finalization passes and, separately, on intent activations per run | `deploy/regional/variables.tf:L422-L431`, `lambda/reap-investigations/handler.py:L441`, `lambda/reap-investigations/handler.py:L562` |
| `investigation_stale_reclaim_directories` → `CLOSE_STALE_RECLAIM` | true (anything but `false`) | whether the stale route removes the directory | `deploy/regional/variables.tf:L433-L437`, `lambda/reap-investigations/handler.py:L87` |
| `TASK_DEFINITION_FAMILY` | base task-definition family | empty → deregistration raises → `cleanup_incomplete`; idle anchor raises → sweep error | `lambda/reap-investigations/close_finalization.py:L939-L940`, `deploy/regional/lambda-reap-investigations.tf:L273` |
| Budget constants | reserve 30 s; minimum 60 s to start a pass; 20 s per stage; context `None` → 300 s | deferral, never completion | `lambda/reap-investigations/boundary_close_records.py:L112-L128`, `lambda/reap-investigations/handler.py:L93`, `lambda/reap-investigations/close_finalization.py:L56` |
| Size limits | control record 16 KiB; evidence 8 MiB; multipart threshold 8 MiB; part ≤ 32 MiB; ≤ 10 000 parts | retained outcomes when exceeded | `lambda/reap-investigations/boundary_close_records.py:L102-L107`, `lambda/reap-investigations/close_finalization.py:L60-L62` |
| `S3_AUDIT_BUCKET` (create Lambda) | audit bucket | empty → close actions 500; admission 503 | `lambda/create-investigation/close_requests.py:L871-L872`, `lambda/create-investigation/investigation_store.py:L87-L90` |
| CLI `--force` | off | `stop_scope=investigation` | `internal/cmd/close_investigation.go:L258-L263` |
| CLI `--yes` / `--dry-run` / `--wait` / `--status` | off | see T5 | `internal/cmd/cli.go:L331-L338` |
| CLI `--auto-close`, `--auto-close-stop-all` | off | intent + automatic request; second requires first; incompatible with `--no-connect`, `--no-wait`, custom `--command` | `internal/cmd/cli.go:L203-L214`, `internal/cmd/cli.go:L413-L414`, `internal/cmd/cli.go:L453-L454` |
| CLI wait constants | poll 10 s, limit 30 min, withdrawal 15 s | — | `internal/cmd/close_investigation.go:L44-L45`, `internal/cmd/session_close_hook.go:L37` |
| Profile `lambda_function_name`, `invoker_role_arn` | — | absent → no close service; required up front for close (not `--dry-run`), `--status`, `join --auto-close` | `internal/cmd/close_investigation.go:L188-L190`, `internal/cmd/cli.go:L134-L145` |
| `abac_tag_key` | identity domain | tag key in the SRE `StopOwnedTasks` condition | `deploy/regional/iam.tf:L220` |
| `disable_audit_default_retention` | false; only when `stage == "dev"` | omits the Object Lock default retention rule | `deploy/regional/variables.tf:L139-L151`, `deploy/regional/s3.tf:L31-L32` |

### Execution-role statements (exact)

**reap-tasks** (`ecs-task-reaping<suffix>`) `deploy/regional/iam.tf:L371-L414`:

| Actions | Resource | Condition |
|---|---|---|
| `ecs:ListTasks` | `*` | `StringEquals ecs:cluster = <cluster ARN>` |
| `ecs:DescribeTasks` | `arn:<partition>:ecs:<region>:<account>:task/<cluster name>/*` | — |
| `ecs:StopTask` | same task ARN pattern | `ForAnyValue:StringLike ecs:ResourceTag/deadline = "*"` |
| `ecs:StopTask` | same | `StringLike ecs:ResourceTag/investigation_id = "?*"` and `ecs:ResourceTag/oidc_sub = "?*"` |
| `ssm:DescribeSessions` | `*` | — |

**reap-investigations**:

| Policy | Actions | Resource | Condition | Cite |
|---|---|---|---|---|
| `ecs-investigation-reaping` | `ecs:ListTasks`, `ecs:DescribeTasks` | `*` | `StringEquals ecs:cluster = <cluster ARN>` | `deploy/regional/lambda-reap-investigations.tf:L20-L31` |
| | `ecs:ListTaskDefinitions`, `ecs:DescribeTaskDefinition` | `*` | — | `deploy/regional/lambda-reap-investigations.tf:L33-L36` |
| | `ecs:DeregisterTaskDefinition` | `*` | — | `deploy/regional/lambda-reap-investigations.tf:L37-L41` |
| `efs-investigation-cleanup` | `elasticfilesystem:DescribeAccessPoints` | filesystem ARN | — | `deploy/regional/lambda-reap-investigations.tf:L55-L58` |
| | `elasticfilesystem:DeleteAccessPoint` (Sid `DeleteUnsealedInvestigationAccessPoint`) | `…:access-point/*` | `aws:ResourceTag/ManagedBy = rosa-boundary-lambda`; `Null aws:ResourceTag/AuditCloseSeal = true` | `deploy/regional/lambda-reap-investigations.tf:L59-L72` |
| | `elasticfilesystem:ClientMount`, `ClientWrite`, `ClientRootAccess` | filesystem ARN | `elasticfilesystem:AccessPointArn = <reaper AP ARN>` | `deploy/regional/lambda-reap-investigations.tf:L73-L86` |
| | `elasticfilesystem:DeleteAccessPoint` (Sid `DeleteOwnManagedSealedAccessPoint`) | `…:access-point/*` | `ManagedBy = rosa-boundary-lambda` and `AuditCloseManagedBy = rosa-boundary-reaper` | `deploy/regional/lambda-reap-investigations.tf:L87-L101` |
| | `elasticfilesystem:TagResource` (Sid `SealUnsealedInvestigationAccessPoint`) | `…:access-point/*` | `ManagedBy = rosa-boundary-lambda`; `Null AuditCloseSeal = true`; no tag-key restriction | `deploy/regional/lambda-reap-investigations.tf:L102-L113` |
| `s3-audit-backup` | `s3:ListBucket` | audit bucket | `StringLike s3:prefix = _boundary-close/*` | `deploy/regional/lambda-reap-investigations.tf:L132-L141` |
| | `s3:GetObject`, `s3:PutObject` | `<bucket>/_boundary-close/*` | — | `deploy/regional/lambda-reap-investigations.tf:L142-L149` |
| | `s3:AbortMultipartUpload` | `<bucket>/_boundary-close/evidence/fsap-*/attempts/*/workspace/*` | — | `deploy/regional/lambda-reap-investigations.tf:L150-L154` |
| `close-session-observation` | `ecs:StopTask` | `…:task/<cluster name>/*` | `StringEquals ecs:cluster = <cluster ARN>` | `deploy/regional/lambda-reap-investigations.tf:L167-L172` |
| | `ssm:DescribeSessions` | `*` | — | `deploy/regional/lambda-reap-investigations.tf:L173-L179` |

The handler always seals before any deletion, so the `DeleteUnsealed…` statement is permitted by IAM but not exercised by the pipeline `lambda/reap-investigations/close_finalization.py:L596`, `lambda/reap-investigations/close_finalization.py:L919`.

**Root-posix access point (still present):** `aws_efs_access_point.reaper`, POSIX uid 0 / gid 0, root directory `/` (creation owner 0:0, `0755`), mounted by the Lambda at `/mnt/efs` `deploy/regional/lambda-reap-investigations.tf:L185-L207`, `deploy/regional/lambda-reap-investigations.tf:L287-L290`.

**Close-service statements relevant here:** `ecs:StopTask` (and other ECS actions) on `*`; `ssm:DescribeSessions` on `*`; S3 `ListBucket` for prefixes `_boundary-close/{requests,intents,status}/*`; `GetObject`+`PutObject` on requests and intents; `GetObject` only on status `deploy/regional/iam.tf:L301-L312`, `deploy/regional/iam.tf:L327-L353`.

### "Verified closure" in source

`completed` is written only when, in one attempt: (1) the request was re-authorized against a fresh observation; (2) a managed seal is on the access point; (3) two observations separated by the quiet interval showed no shell and no non-terminal task; (4) the reaper's own measurement of EFS was copied to an attempt-private prefix; (5) an independent listing + read of that prefix matched key set, lengths, SHA-256 and returned real version IDs; (6) a third observation was idle and the source re-measured identical; (7) the verification record and a status pointer were stored before cleanup; (8) task definitions were deregistered and the access point deleted (directory removed only on the stale route). The receipt's stated assurance is `observed-quiescence` with three explicit limitations; it does not claim an atomic cutoff `lambda/reap-investigations/close_finalization.py:L559-L734`, `lambda/reap-investigations/close_finalization.py:L1033-L1039`. Task-written escrow is never an input `lambda/reap-investigations/close_finalization.py:L113-L115`.

## 12. Drift

| # | Doc claim | Source | Verdict |
|---|---|---|---|
| D-1 | `docs/architecture/domain-taxonomy.md:L44` and `docs/architecture/session-lifecycle.md:L12-L20` name lifecycle states `ACTIVE`, `IDLE`, `CLOSED`, `PENDING_CLOSURE` | No such state field or literal exists; source has observation states `active`/`idle`/`unknown` and close statuses `lambda/reap-investigations/boundary_close_records.py:L78-L92` | **DRIFT (vocabulary only):** documented states are descriptive; nothing stores or checks them. `PENDING_CLOSURE` has no single source counterpart (nearest: a durable request record, or status `accepted/sealed`) |
| D-2 | `docs/architecture/session-lifecycle.md:L19` and `docs/architecture/investigation-close.md:L109-L110`: PENDING_CLOSURE is entered only after confirming no shell is attached | At expiry the sweep records a request with no observation; that record alone closes admission `lambda/reap-investigations/handler.py:L703-L734`, `lambda/create-investigation/investigation_store.py:L100-L103` | Consistent only if PENDING_CLOSURE is read as "sealed" (the seal does require an idle observation `lambda/reap-investigations/close_finalization.py:L590-L596`); the docs do not define the mapping |
| D-3 | `deploy/regional/iam.tf:L100-L101` comment: "Reserve close receipts for the operator and final backups for the reaper" | Receipts are written by the reaper; `reaper-final-backup/` is no longer written `deploy/regional/lambda-reap-investigations.tf:L122-L124` | **DRIFT** (stale in-source comment; the Deny still lists the unused prefix `deploy/regional/iam.tf:L102`) |
| D-4 | `lambda/reap-investigations/test_handler.py:L548` test name "a missing workspace records a terminal status" | Status is written with `retryable=True`, which the reaper does not treat as answered `lambda/reap-investigations/handler.py:L522-L528`, `lambda/reap-investigations/handler.py:L370-L371` | **DRIFT** (test name vs behaviour; the test asserts only `retained`) |
| D-5 | `openwiki/workflows/verified-closure.md:L31`: "`session close --wait` asks ECS to stop one task" | True for the creator; a non-creator's stop goes through `close_session` `internal/cmd/stop_session.go:L103-L112` | Incomplete, not wrong |

**Taxonomy claims in this domain confirmed against source:** detaching a shell does not stop the task and stopping a task does not close the investigation `internal/cmd/stop_session.go:L123`, `internal/cmd/session_close_hook.go:L337-L338`; close requester need not be either creator `lambda/reap-investigations/investigation_sessions.py:L262-L267`; stop scope limits consent and grants no authority `lambda/reap-investigations/close_finalization.py:L407-L411`; `completed` and `retained` are the service's terminal statuses and the CLI waiter also stops on `cleanup_incomplete` `lambda/reap-investigations/boundary_close_records.py:L92`, `internal/lambda/client.go:L114-L118`; the task cannot write close records `deploy/regional/iam.tf:L102`; the manifest lists relative path, length, SHA-256, excludes credential directories and does not follow symlinks `lambda/reap-investigations/close_finalization.py:L125-L160`; object versions recorded `lambda/reap-investigations/workspace_verification.py:L139-L141`; downloading close evidence does not re-verify backup bytes `internal/cmd/audit_close_evidence.go:L48`; `audit artifacts` defaults to close evidence and `--task-escrow` switches `internal/cmd/audit_artifacts.go:L84-L88`, `internal/cmd/audit.go:L45`; the task reaper enforces task lifetime and the investigation reaper is the finalizer `lambda/reap-tasks/handler.py:L92-L134`, `lambda/reap-investigations/handler.py:L281-L294`.

`docs/architecture/investigation-close.md` (control-record table `docs/architecture/investigation-close.md:L139-L146`, finalization sequence `docs/architecture/investigation-close.md:L214-L248`, receipt rules `docs/architecture/investigation-close.md:L283-L293`, "what close leaves behind" `docs/architecture/investigation-close.md:L297-L313`) and `openwiki/workflows/verified-closure.md` were checked statement by statement against §5–§7 and agree with source apart from the rows above.

## 13. Disposition of previous open questions

| Old ID | Old question | Status now | Evidence |
|---|---|---|---|
| OQ-TD-1 | Missing `CreatedAt`: immediately stale (code) vs protected by grace (docs) | **Resolved-in-source** — missing `CreatedAt` is treated as expired with no age grace, tested, and the doc now says the same | `lambda/reap-investigations/handler.py:L231-L234`, `lambda/reap-investigations/test_handler.py:L147-L153`, `docs/architecture/investigation-close.md:L300` |
| OQ-TD-2 | Reaper identifier regex stricter than creator's | **Resolved-in-source** — creator now requires an alphanumeric first character; reaper pattern is a superset | `lambda/create-investigation/handler.py:L471-L477`, `lambda/reap-investigations/handler.py:L96` |
| OQ-TD-3 | No `s3:AbortMultipartUpload`; is 300 s enough | **Changed** — abort granted and coded; uploads are per-attempt, serial, deadline-aware; a pass that runs out of time is retained and retried. Adequacy of 300 s for large workspaces remains **Not-re-verifiable-from-source** | `deploy/regional/lambda-reap-investigations.tf:L150-L154`, `lambda/reap-investigations/close_finalization.py:L215-L225`, `deploy/regional/lambda-reap-investigations.tf:L256` |
| OQ-TD-4 | Deadline soft while a shell is open (maintainer intent: strict) | **Changed** — hard 8 h age limit stops a session even with a shell; the configured timeout below 8 h still requires confirmed shell absence | `lambda/reap-tasks/handler.py:L106-L120`, `lambda/reap-tasks/test_handler.py:L63` |
| OQ-TD-5 | CLI family prefix coupled to the ECS cluster name | **Changed** — the CLI no longer deregisters; coupling affects only the preview list. Cluster name and base family are both `${var.project}-${var.stage}`; the reaper uses `TASK_DEFINITION_FAMILY` and binds by mounted access point | `internal/cmd/close_investigation.go:L623`, `deploy/regional/ecs.tf:L3`, `deploy/regional/ecs.tf:L63`, `lambda/reap-investigations/close_finalization.py:L965-L971` |
| OQ-TD-6 | Orphan ACTIVE task definitions have no reconciliation | **Still-true** in part — abandoned launches and closed investigations are cleaned; definitions whose access point no longer exists are never revisited. `[maintainer-stated 2026-11-09]` remedy is break-glass operator access | `lambda/create-investigation/handler.py:L440-L448`, `lambda/reap-investigations/close_finalization.py:L969-L971` |
| OQ-TD-7 | AP deletion under a live mount; root re-creation after `rmtree` | **Changed** — source now states deletion does not evict a mount, records it as a receipt limitation and re-measures on recovery; the AWS behaviour itself is **Not-re-verifiable-from-source** | `lambda/reap-investigations/close_finalization.py:L932-L933`, `lambda/reap-investigations/close_finalization.py:L820-L827` |
| OQ-TD-8 | Reapers return error dicts instead of raising | **Changed** — both raise for systemic failures; per-task / per-record failures are still only counted | `lambda/reap-tasks/handler.py:L251-L258`, `lambda/reap-investigations/handler.py:L254-L267` |
| OQ-TD-9 | `ForAnyValue:StringLike` on `deadline`; simulation test skipped | **Still-true** | `deploy/regional/iam.tf:L392`, `tests/localstack/integration/test_task_timeout.py:L253-L261` |
| OQ-TD-10 | Reaper lists task definitions account-wide | **Still-true** — `ListTaskDefinitions(status=ACTIVE)` without a family filter, now also on the idle-anchor path; the CLI preview does the same | `lambda/reap-investigations/close_finalization.py:L945-L957`, `internal/aws/ecs.go:L363-L380` |
| OQ-TD-11 | Partial S3 sync on stop is unverified | **Still-true** for task escrow (domain 04); close no longer depends on it | `internal/cmd/stop_session.go:L134`, `lambda/reap-investigations/close_finalization.py:L113-L115` |
| OQ-AU-9 | `investigation close` makes no backup; directory left with no cleanup path | **Changed** — every close route now makes a verified copy before cleanup. **Still-true:** an explicit close retains the EFS directory and no later code path reclaims it | `lambda/reap-investigations/close_finalization.py:L667`, `lambda/reap-investigations/close_finalization.py:L901-L902` |
| OQ-ID-7 (adjacent, parent list) | CLI owner check on `investigation close` vs "any SRE may manage" | **Obsolete** — the CLI performs no authorization; the service allows any authorized SRE when no shell is attached | `internal/cmd/close_investigation.go:L599-L601`, `lambda/reap-investigations/investigation_sessions.py:L262-L267` |

## 14. Open questions

| ID | Question | What would settle it |
|---|---|---|
| Q-TD-1 | `register_auto_close` does not check that `task_id` belongs to the investigation or to the caller `lambda/create-investigation/close_requests.py:L667-L701`. An intent for a task ID that is not among the investigation's non-terminal tasks is activatable on the next idle observation `lambda/reap-investigations/handler.py:L586-L588`. Intended? | Maintainer statement, or a test asserting the behaviour |
| Q-TD-2 | A request whose access point is missing is written `retained` with `retryable=True` and so is re-attempted on every run indefinitely, while its test is named "terminal" `lambda/reap-investigations/handler.py:L522-L528`, `lambda/reap-investigations/test_handler.py:L548-L554` | Maintainer statement on intended retryability |
| Q-TD-3 | After an explicit close, the retained EFS directory has no reclaim path in source (F-TD-21); docs call reclamation "a stricter, separate decision" `docs/architecture/investigation-close.md:L297-L299` | Whether an operator procedure exists outside the repository |
| Q-TD-4 | Residual grants with no caller at this commit: SRE role `EFSDeleteManagedAccessPoints` (requires `AuditCloseVerified == AuditCloseSeal`, a tag no code writes) and `ecs:DeregisterTaskDefinition`; CLI helpers `EFSClient.DeleteAccessPoint` and `ECSClient.DeregisterTaskDefinition` have no command caller `deploy/regional/iam.tf:L223-L250`, `internal/aws/efs.go:L143-L149`, `internal/aws/ecs.go:L414-L416`. Kept for the legacy v1 operator procedure? | Maintainer statement; whether `scripts/` or a runbook still drives a v1 close |
| Q-TD-5 | UNVERIFIED: that IAM evaluates the reap-tasks `StopTask` conditions as intended on real tasks (the only policy test is skipped) `tests/localstack/integration/test_task_timeout.py:L253-L261` | A real-IAM simulation or a live dev test |
| Q-TD-6 | UNVERIFIED: whether 300 s with a 30 s reserve completes measure + copy + verify + re-measure for realistic workspace sizes; source only guarantees a retained, retried outcome `lambda/reap-investigations/boundary_close_records.py:L112`, `deploy/regional/lambda-reap-investigations.tf:L256` | A live run with a multi-GB workspace |
| Q-TD-7 | The reaper `TagResource` grant has no `aws:TagKeys` condition, so on an unsealed Lambda-managed access point IAM allows it to set any tag, including identity tags `deploy/regional/lambda-reap-investigations.tf:L102-L113`. Code only writes the four seal tags. Is the wider grant intended? | Maintainer statement |
