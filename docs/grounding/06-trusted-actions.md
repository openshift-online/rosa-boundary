# Grounding 06 — Trusted Actions runtime

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = working tree
- **Date:** 2026-12-13
- **Sources read:** `components/trusted-actions/` — `cmd/{server,rta,action-cli,test-client,db-bootstrap-orchestrator}`, `internal/{actions,audit,auth,authorization,awsapi,backplane,catalog,config,executor,handlers,metrics,middleware,models,ocm,rta,store,worker}`, `openapi/`, `config/config.yaml`, `.env.example`, `Containerfile`, `ARCHITECTURE.md`, `docs/rta-script.md`, `terraform/regional/{ecs,iam,alb,rds,audit_logs,cloudwatch,s3,security_groups,bootstrap,route53-private,acm}.tf`, `terraform/global/{iam,secrets,variables}.tf`; repo root `deploy/regional/{ecs,variables}.tf`, `deploy/regional/tests/rta-server.tftest.hcl`, `Containerfile`, `hcp-terraform/rosa-trusted-actions/main.tf`, `hcp-terraform/rosa-boundary/main.tf`, `.tekton/rosa-trusted-actions-lambda-push.yaml`, `docs/architecture/domain-taxonomy.md`. Old grounding `old/11-ta1.md`, `old/12-ta2.md`, `old/13-ta3.md`, `old/00-parent.md` used only as an open-question checklist.

Abbreviation used in prose only (never in citations): **TA** = Trusted Actions.

## 1. Scope

**In:** the TA server process (startup, HTTP API, authn/authz, queue, workers, executors, stores), its action catalog, its audit and metrics outputs, the `rta` client, the auxiliary binaries, the database-bootstrap Lambda, and the Terraform declarations that fix runtime identity, storage and network exposure. The junction where a Boundary container reaches TA.

**Out (owned elsewhere):** the full TA Terraform resource inventory, HCP workspace definitions and Tekton pipelines (infrastructure-inventory domain 08); Boundary's own identity, sessions, close flow and audit (Boundary domains); image build verification of the bundled `rta` (Boundary container/build domain). Behaviour inside external dependencies (ocm-sdk-go, backplane-api, backplane-cli, AMS, Backplane) is marked `[service-enforced]` or `UNVERIFIED`.

## 2. Vocabulary

Aligned with `docs/architecture/domain-taxonomy.md` (catalog → action → run). Each taxonomy claim in this domain is confirmed or contradicted in section 12.

| Term | Meaning in source | Synonyms / legacy names | Defining cite |
|---|---|---|---|
| Catalog | In-process, hard-coded list of `ActionDefinition`s built by `catalog.New()`; not loaded from config or DB | "action catalog" | `components/trusted-actions/internal/catalog/catalog.go:L32-L42` |
| Action (definition) | Catalog entry: `Name`, `Description`, `Type`, `Scope`, `AllowedRoles`, `Params` (+ unused `DryRunAction`, `WriteCooldownSeconds`, `Approval`) | "Trusted Action", "TA" (OpenAPI) | `components/trusted-actions/internal/catalog/catalog.go:L20-L30` |
| Action (implementation) | Go type registered in `nameToActionFactory` via `RegisterActionFactory` in an `init()`; **second meaning of "action"**: the catalog entry and the factory are separate registries joined only by name | "action factory" | `components/trusted-actions/internal/actions/actions.go:L164-L184` |
| Type | `read` or `write` | `ActionType` | `components/trusted-actions/openapi/components/schemas/ActionType.yaml:L1-L5` |
| Scope (catalog) | `kube-api` or `aws-api` — where the action executes | — | `components/trusted-actions/openapi/components/schemas/Scope.yaml:L1-L5` |
| Scope (executor) | Go interface: one execution domain (`KubeScope`, `AWSScope`) that derives a target, authorizes and runs. **"Scope" has two meanings** (catalog enum vs executor interface); neither is a Boundary stop scope | "execution scope" | `components/trusted-actions/internal/executor/executor.go:L42-L59` |
| Role (TA role) | Role ID string (`SREP`, `ConfigurationAnomalyDetection`, `ROSAAiAgent`) mapped to an AMS resource type; resolved per request; not an IAM role | "catalog role" | `components/trusted-actions/internal/config/config.go:L21-L25`, `components/trusted-actions/config/config.yaml:L1-L7` |
| Execution request | POST body: `target_cluster`, `audit_reference_link` (required), `params`, `force`, `dry_run` | `ExecutionRequest` | `components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L1-L32` |
| Run / execution | Row in `executions` created for an accepted request, keyed by UUID | "run" (URL path `/runs`), "execution" (code, CLI `rta execution`) | `components/trusted-actions/internal/models/execution.go:L12-L34` |
| Execution status | `pending`, `running`, `succeeded`, `failed`, `timed_out` (declared) | — | `components/trusted-actions/openapi/components/schemas/ExecutionStatus.yaml:L1-L8` |
| Approval state | `not_required`, `pending`, `approved`, `rejected` (declared); server only ever writes `not_required` | — | `components/trusted-actions/openapi/components/schemas/ApprovalState.yaml:L1-L7`, `components/trusted-actions/internal/models/execution.go:L87-L93` |
| Audit reference | Caller-supplied free string `audit_reference_link`; stored in DB column named `jira` | "jira" (column, legacy) | `components/trusted-actions/internal/store/shared.go:L16-L25` |
| Audit entry (request audit) | Row in `audit_entries`, one per API request that passed authentication | "API call audit log" | `components/trusted-actions/internal/middleware/audit.go:L39-L90` |
| Audit record (execution audit) | `audit.Record` emitted once per `Executor.Execute`, written as a log line `audit record` | "execution decision/outcome log" | `components/trusted-actions/internal/audit/audit.go:L24-L41`, `components/trusted-actions/internal/audit/mock.go:L16-L29` |
| Output | Row in `executions_output` (`message`, `resources` JSON) for one execution | "execution output" | `components/trusted-actions/internal/models/output.go:L8-L11` |
| Target (executor) | What an action acts on: `ResourceTarget` (Kubernetes GVR/namespace/name) or `AWSTarget` (region/resource/id/infra_id). Distinct from **target cluster** | — | `components/trusted-actions/internal/actions/actions.go:L20-L64` |
| Target cluster | Request field `target_cluster`; an OCM internal ID, external ID or display name | `ClusterID` (executor), `cluster_id` (audit record), `target` (query filter), `--cluster` (rta) | `components/trusted-actions/internal/ocm/cluster.go:L19-L38` |
| Operator | Query-filter name for the `username` column | "username", "caller" | `components/trusted-actions/internal/store/shared.go:L49-L52` |
| Backplane session | A Backplane "trusted action" instance created per client request with an RBAC declaration; returns a proxy URI | "trusted action" (Backplane's own term — **collides** with TA's "Trusted Action") | `components/trusted-actions/internal/backplane/client.go:L147-L167` |

## 3. Actors and principals

| Actor | Identity / credential it acts with | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| Caller (API client) | OCM JWT bearer token; identity = claim `username`, fallback `preferred_username`; also reads `email`, `clientId` | Presented in `Authorization` header; signature validated by ocm-sdk `authentication.Handler` against `ROSA_TA_JWK_CERT_URL` | Token lifetime (not set by TA) | `components/trusted-actions/internal/auth/context.go:L52-L80`, `components/trusted-actions/cmd/server/main.go:L479-L489` |
| `rta` user | Same OCM JWT; from `--token`, else from the local OCM CLI config (`ocmconfig.Load()`) via an ocm-sdk connection that refreshes the access token | `--token` flag, or prior `ocm login` state | Per `rta` process; token re-requested per HTTP call | `components/trusted-actions/internal/rta/auth.go:L14-L52`, `components/trusted-actions/internal/rta/client.go:L179-L185` |
| TA server → OCM (AMS, cluster lookup, AWS credential chain) | OCM connection built from `ROSA_TA_OCM_CLIENT_ID` + `ROSA_TA_OCM_CLIENT_SECRET` and/or `ROSA_TA_OCM_TOKEN`, scopes `ROSA_TA_OCM_SCOPES` (default `api.ocm`) | Env; Terraform injects the two secrets from Secrets Manager secret `${app_name}/ta` | Process lifetime; token refreshed by SDK | `components/trusted-actions/cmd/server/main.go:L180-L187`, `components/trusted-actions/internal/ocm/client.go:L129-L154`, `components/trusted-actions/terraform/regional/ecs.tf:L74-L78` |
| TA server → Backplane (Kubernetes path) | Bearer OCM access token from a **second** OCM connection built with `ROSA_TA_BACKPLANE_CLIENT_ID` / `ROSA_TA_BACKPLANE_CLIENT_SECRET` against `ROSA_TA_OCM_BASE_URL` | Env / Secrets Manager key `backplane_client_secret` | Process; token fetched per request via `TokensContext` | `components/trusted-actions/cmd/server/main.go:L264-L299`, `components/trusted-actions/internal/backplane/client.go:L45-L52` |
| TA server → managed cluster | Backplane proxy URI + same bearer token; Kubernetes RBAC limited to the `RequiredRBAC` rules sent in `CreateTrustedActionRequest` | `CreateTrustedAction` per client | Backplane-defined `expiry`; TA never deletes it | `components/trusted-actions/internal/backplane/client.go:L71-L117`, `components/trusted-actions/internal/backplane/client.go:L169-L203` |
| TA server → customer AWS account | Temporary STS credentials (access key, secret, session token) returned by backplane-cli `GetCloudCredentials` using the server's OCM connection | Per execution, not cached | STS session duration (set in backplane-cli/Backplane; UNVERIFIED) | `components/trusted-actions/internal/awsapi/credentials.go:L161-L213`, `components/trusted-actions/internal/awsapi/credentials.go:L254-L300` |
| TA server → own AWS account | ECS task role: `${app_name}-task-${aws_region}` when `enable_aurora`, else global `${app_name}-task` | ECS task credentials | Task | `components/trusted-actions/terraform/regional/ecs.tf:L92-L93`, `components/trusted-actions/terraform/regional/iam.tf:L20-L24`, `components/trusted-actions/terraform/global/iam.tf:L122-L125` |
| TA server → database | Postgres role `trusted_actions_app` with an RDS IAM auth token minted per physical connection from the task role (IAM path); or DSN password (legacy `DATABASE_URL`); or none (SQLite file) | `auth.BuildAuthToken` | Connection lifetime capped at 10 min | `components/trusted-actions/internal/store/postgres_iam.go:L47-L49`, `components/trusted-actions/internal/store/postgres_iam.go:L79-L101`, `components/trusted-actions/terraform/regional/iam.tf:L71-L84` |
| ECS agent (execution role) | `${app_name}-task-execution`: `AmazonECSTaskExecutionRolePolicy` + `secretsmanager:GetSecretValue` on the one app secret | ECS | — | `components/trusted-actions/terraform/global/iam.tf:L89-L114` |
| DB-bootstrap Lambda | Its own role: `secretsmanager:GetSecretValue` on the RDS master secret, `dynamodb:PutItem`/`DeleteItem` on the lock table; connects as the RDS master user | Invoked by Terraform `aws_lambda_invocation` (and invocable by `hcp_apply_role_arn`) | One invocation, ≤ 15 min | `components/trusted-actions/terraform/regional/bootstrap.tf:L60-L93`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L27-L45` |
| Mock identity | `dev-user` / `dev-user@redhat.com` with role `SREP`, when `ROSA_TA_AUTH=disabled` | Hard-coded | Per request | `components/trusted-actions/internal/auth/authn_mock.go:L17-L25`, `components/trusted-actions/internal/auth/authz_mock.go:L23-L28` |
| `action-cli` operator | No authentication; `--caller-id` (default `cli-user`) is recorded only in the audit record; runs against a kubeconfig or the static AWS provider | Flags | Process | `components/trusted-actions/cmd/action-cli/main.go:L204-L213` |

The caller's own OCM token is **not** forwarded to Backplane, OCM cluster lookup or AWS: every downstream call uses the server's service credentials; the caller's username travels only as `CallerID` into the audit record `[code-enforced]` (`components/trusted-actions/internal/worker/executor_runner.go:L66-L81`).

## 4. Entities and identifiers

| Entity / identifier | Format | Minted by | Consumed by | Cardinality / relationships | Cite |
|---|---|---|---|---|---|
| Action name | String key; current set: `get`, `patch`, `delete`, `describe-nodes`, `get-pull-secret-email`, `list-alerts`, `logs`, `aws-get`, `aws-reboot`, `aws-terminate` | `catalog.New()` and factory `init()`s | URL `{action}`, `executions.action`, audit `action` | Catalog 1—N actions; action 1—N executions. Every registered factory must be claimed by a scope (test) | `components/trusted-actions/internal/catalog/catalog.go:L44-L199`, `components/trusted-actions/internal/executor/scope_test.go:L19` |
| Execution ID | UUIDv4 (`uuid.New()`), stored as TEXT primary key | `ExecutionFromRequest` | `GET /runs/{id}`, `/runs/{exec_id}/output`, `audit_entries.execution_id`, `rta execution get/output` | 1 execution : 1 action : 1 target cluster; 0..1 output row | `components/trusted-actions/internal/models/execution.go:L85-L101`, `components/trusted-actions/internal/store/migrations/postgres/001_init.up.sql:L1-L22` |
| Output ID | UUIDv4 | `UpdateExecutionWithResult` | none (lookup is by `exec_id`) | `executions_output.exec_id` → `executions.id` FK; prior output rows for the execution are deleted before insert | `components/trusted-actions/internal/store/postgres.go:L212-L227`, `components/trusted-actions/internal/store/migrations/postgres/001_init.up.sql:L31-L36` |
| Audit entry ID | UUIDv4 | Audit middleware | `GET /audit` | N audit entries : 0..1 execution (`execution_id` FK, set only on the creating POST) | `components/trusted-actions/internal/middleware/audit.go:L58-L72`, `components/trusted-actions/internal/store/migrations/postgres/001_init.up.sql:L40-L52` |
| Target cluster identifier | `^[a-zA-Z0-9-]{1,64}$`; matched in OCM as `id`, `external_id` or `display_name`; >1 match is an error | Caller | OCM search (AWS scope and region gate only); passed verbatim to Backplane `CreateTrustedAction` on the Kubernetes path | Not validated at submission; the regex is applied only when OCM is consulted | `components/trusted-actions/internal/ocm/cluster.go:L19-L66`, `components/trusted-actions/internal/backplane/client.go:L150` |
| Username | String from JWT claim | OCM SSO | `executions.username`, `audit_entries.username`, AMS AccessReview, audit record `caller_id` | — | `components/trusted-actions/internal/auth/context.go:L70-L77` |
| Role ID | Config `roles[].id` | Config file | Context value `caller_role`; compared with `AllowedRoles`; **not persisted** on execution or audit rows | First configured role whose AccessReview returns allowed wins (config order) | `components/trusted-actions/internal/auth/authz.go:L111-L135`, `components/trusted-actions/internal/auth/context.go:L38-L48` |
| AMS resource type | Config `roles[].amsResource` (committed: `BackplaneOsdSrepResource`, `BackplaneOsdCadResource`, `BackplaneOsdAiAgentResource`) | Config file | `AccessReview(username, "get", resourceType)` | 1:1 with role ID | `components/trusted-actions/config/config.yaml:L1-L7`, `components/trusted-actions/internal/auth/authz.go:L112-L113` |
| Request ID | Header `X-Request-ID` or 8 random bytes hex | `RequestID` middleware | Request log line only; not stored in DB rows | — | `components/trusted-actions/internal/middleware/middleware.go:L15-L26`, `components/trusted-actions/internal/middleware/middleware.go:L58-L62` |
| Cluster infra ID | OCM `InfraID()` | OCM | Ownership tag key `kubernetes.io/cluster/<infraID>` = `owned` for AWS writes | — | `components/trusted-actions/internal/awsapi/credentials.go:L149-L159`, `components/trusted-actions/internal/actions/aws_write.go:L28-L35` |
| Backplane instance ID / proxy URI | `InstanceId`, `ProxyUri`, `Expiry` in `CreateTrustedActionResult` | Backplane | Debug log; proxy URI becomes the Kubernetes API host | 1 per `GetClient` / `GetPodExecutor` / `GetPodLogReader` call; not stored | `components/trusted-actions/internal/backplane/client.go:L81-L114` |
| Migration version | File stem (`001_init`, `002_execution_reason`) in `schema_migrations` | `runMigrations` | Startup | — | `components/trusted-actions/internal/store/migrations.go:L52-L100` |
| Bootstrap lock | DynamoDB item keyed `cluster_name`, TTL attribute `expires_at` = now + 1 h | Lambda `acquireLock` | Lambda | 1 per RDS cluster | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L41-L70`, `components/trusted-actions/terraform/regional/bootstrap.tf:L99-L106` |

There is **no** field linking an execution to a Boundary investigation, session or shell: the request schema carries only the fields above `[code-enforced]` (`components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L1-L32`).

## 5. States and transitions

### Execution status

| From → To | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|
| (none) → `pending` | `POST /{action}/run` accepted | API handler | action in catalog; caller role ∈ `AllowedRoles`; body decodes; `audit_reference_link` non-blank after trim | `components/trusted-actions/internal/handlers/api.go:L95-L121`, `components/trusted-actions/internal/models/execution.go:L89-L93` |
| `pending` → `running` | Worker claim (oldest `created_at`, then `id`) | Worker goroutine | Postgres: `FOR UPDATE SKIP LOCKED` in one transaction. SQLite: single connection serializes | `components/trusted-actions/internal/store/postgres.go:L240-L278`, `components/trusted-actions/internal/store/sqlite.go:L48-L50` |
| `running` → `succeeded` | Executor returned output with no error and `Allowed` | Worker | none on prior status (`UPDATE … WHERE id = ?` only) | `components/trusted-actions/internal/worker/executor_runner.go:L98-L101`, `components/trusted-actions/internal/store/postgres.go:L199-L210` |
| `running` → `failed` | Unknown action factory, params not decodable, executor error, authorizer denial (`reason` = `denied: …`), execution timeout or worker context cancellation | Worker | same | `components/trusted-actions/internal/worker/executor_runner.go:L54-L95`, `components/trusted-actions/internal/worker/executor_runner.go:L125-L130` |
| any → `timed_out` | **Never written by the server.** Declared in the schema and treated as terminal by `rta` and `test-client` only | — | — | `components/trusted-actions/openapi/components/schemas/ExecutionStatus.yaml:L7`, `components/trusted-actions/internal/rta/action.go:L334-L338` |

`completed_at` and `reason` are set together with the terminal status; `runner_seconds`, `upload_seconds`, `duration_seconds`, `revision`, `manifest_work_name`, `scope`, `type` are never written (not set by `ExecutionFromRequest`, not in the UPDATE) `[code-enforced]` (`components/trusted-actions/internal/models/execution.go:L89-L101`, `components/trusted-actions/internal/store/postgres.go:L199`).

### Approval state

Only `not_required` is ever assigned; no code path writes `pending`, `approved` or `rejected` (`components/trusted-actions/internal/models/execution.go:L87-L93`).

### Request authorization (per request, not persisted)

| Step | Outcome | Cite |
|---|---|---|
| No/invalid JWT at outer OCM handler (all paths except `^/health$`) | Rejected by ocm-sdk handler `[service-enforced]` (library) | `components/trusted-actions/cmd/server/main.go:L479-L483` |
| No token in context or empty username | 401 `Authentication required.` | `components/trusted-actions/internal/auth/authn.go:L31-L42` |
| AccessReview error for some role and none allowed | 500 `Authorization check failed` | `components/trusted-actions/internal/auth/authz.go:L137-L140` |
| No role allowed | 403 `Access denied.` | `components/trusted-actions/internal/auth/authz.go:L142-L143` |
| `{action}` present, unknown | 404 `Unknown action` | `components/trusted-actions/internal/auth/authz.go:L66-L70` |
| `{action}` present, role ∉ `AllowedRoles` | 403 `Access denied` | `components/trusted-actions/internal/auth/authz.go:L78-L85` |

### Audit record decision/outcome

`Decision` ∈ {`allowed`, `denied`}; `Outcome` ∈ {`success`, `failure`, `skipped`}. Denied ⇒ `skipped`. A target-derivation or region-lookup failure yields `failure` with an empty decision (`components/trusted-actions/internal/audit/audit.go:L9-L22`, `components/trusted-actions/internal/executor/executor.go:L140-L169`).

### Database bootstrap lock

| From → To | Trigger | Cite |
|---|---|---|
| absent → held | conditional `PutItem` `attribute_not_exists` | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L55-L70` |
| held → absent | release after a confirmed outcome; else TTL (1 h) or operator delete | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L87-L101` |

## 6. Data-flow traces

### 6.1 Server startup (`rosa-trusted-actions-server [--config-file …]`)

1. Load config: env > config file > built-in default; `ROSA_TA_AUTH` ∈ {`enabled`,`disabled`,`ocmconfig`} else error; if unset, `ROSA_TA_ENABLE_AUTH=false` selects `disabled` (`components/trusted-actions/internal/config/config.go:L222-L239`).
2. Reject `ROSA_TA_ALLOWED_CLUSTER_REGIONS` that parses to nothing while the file sets a list (`components/trusted-actions/internal/config/config.go:L245-L248`).
3. CLI flags `--listen-addr`, `--log-level`, `--log-json` override when explicitly set (`components/trusted-actions/cmd/server/main.go:L95-L106`).
4. Create EMF logger, namespace `ROSA/TrustedActions`, dimension `Environment` (`components/trusted-actions/cmd/server/main.go:L115-L118`, `components/trusted-actions/internal/metrics/metrics.go:L24`).
5. Open store (`NewWithIAM`): any of `ROSA_TA_DB_HOST/PORT/NAME/USER` set → IAM Postgres (all four plus `AWS_REGION` required, else fatal); else `DATABASE_URL` with `postgres://`/`postgresql://` → password Postgres; else SQLite (empty → file `trusted_actions.db`). Ping, then migrations; any failure is fatal (`components/trusted-actions/internal/store/store.go:L75-L83`, `components/trusted-actions/internal/store/postgres_iam.go:L108-L158`, `components/trusted-actions/internal/store/sqlite.go:L33-L37`, `components/trusted-actions/cmd/server/main.go:L136-L138`).
6. Auth wiring: enabled/ocmconfig → fatal if `roles` empty or any entry lacks `id`/`amsResource`; build OCM client (fatal on failure). Disabled → mock middlewares, fatal unless `ROSA_TA_KUBECONFIG` **and** `ROSA_TA_AWS_ENDPOINT_URL` are set (`components/trusted-actions/cmd/server/main.go:L156-L237`).
7. Kubernetes provider: `ROSA_TA_KUBECONFIG` set → kubeconfig provider (RBAC rules ignored); else `ROSA_TA_BACKPLANE_URL` must parse with scheme `https` (fatal), build Backplane OCM connection (fatal on failure) (`components/trusted-actions/cmd/server/main.go:L257-L303`, `components/trusted-actions/internal/backplane/kubeconfig.go:L32-L37`).
8. AWS authorizer from `ROSA_TA_AWS_ALLOWED_OPERATIONS`; warn if non-empty (`components/trusted-actions/cmd/server/main.go:L305-L315`).
9. Fatal if `ROSA_TA_ALLOWED_CLUSTER_REGIONS` non-empty, `ROSA_TA_AWS_ENDPOINT_URL` set and no kubeconfig (`components/trusted-actions/cmd/server/main.go:L322-L325`).
10. AWS provider: endpoint override → static provider; else requires non-nil OCM client and a usable SDK connection (fatal) → `CloudCredentialsProvider` (`components/trusted-actions/cmd/server/main.go:L332-L373`).
11. Executor with scopes Kube and AWS and auditor `audit.NewMockLogger` (`components/trusted-actions/cmd/server/main.go:L254-L255`, `components/trusted-actions/cmd/server/main.go:L392-L395`).
12. Start worker pool (`WorkerConcurrency` goroutines) and the execution-count metric loop (15 s) (`components/trusted-actions/cmd/server/main.go:L401-L408`, `components/trusted-actions/internal/metrics/metrics.go:L28`).
13. Router: global middleware logger → request ID → recoverer → RealIP → 60 s timeout → CORS (`AllowedOrigins: *`, `AllowCredentials: true`); `GET /health` unauthenticated; `/api/v0/trusted-actions` sub-router with authn → audit → metrics → role authz → per-action authz (`components/trusted-actions/cmd/server/main.go:L419-L461`).
14. Unless auth disabled, wrap the whole router in ocm-sdk `authentication.Handler` with `KeysURL` (default `https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/certs`), optional `KeysFile`, public path `^/health$` (`components/trusted-actions/cmd/server/main.go:L471-L493`, `components/trusted-actions/internal/config/config.go:L273-L274`).
15. Serve on `ListenAddr` (default `:8080`) with read 10 s / write 30 s / idle 60 s timeouts (`components/trusted-actions/cmd/server/main.go:L498-L506`).

No issuer or audience is configured anywhere in TA source; only the JWKS location is. Which claims (`exp`, `iss`, `aud`, `typ`) the ocm-sdk handler checks is **UNVERIFIED** from this repository — settle by reading the pinned `ocm-sdk-go` `authentication` package.

### 6.2 Run an action (`POST /api/v0/trusted-actions/{action}/run`)

1. Outer handler validates the bearer JWT signature; `AuthenticateAccountJWT` extracts identity; missing username → 401 (`components/trusted-actions/internal/auth/authn.go:L29-L47`).
2. Audit middleware creates an `AuditContext` and defers a row write (`components/trusted-actions/internal/middleware/audit.go:L42-L49`).
3. Metrics middleware times POST `…/{action}/run` only; unknown names are labelled `unknown` (`components/trusted-actions/internal/metrics/metrics.go:L60-L93`).
4. `AuthorizeAPI`: for each configured role in order, `AccessReview(username, "get", amsResource)`; a caller whose username equals the server connection's own uses `SelfAccessReview`. First allowed role is placed in context (`components/trusted-actions/internal/auth/authz.go:L98-L135`, `components/trusted-actions/internal/ocm/authorization.go:L18-L73`).
5. `CheckActionAccess`: role must be in the action's `AllowedRoles` (`components/trusted-actions/internal/auth/authz.go:L58-L88`).
6. Handler: action exists (404), JSON decodes (400), `audit_reference_link` non-blank (400). **Parameters are not validated against the catalog definition here** (`components/trusted-actions/internal/handlers/api.go:L95-L108`).
7. Build execution (`pending`, `not_required`, username, target cluster, audit ref, `dry_run`, `force`, params JSON) and insert (`components/trusted-actions/internal/models/execution.go:L85-L111`, `components/trusted-actions/internal/handlers/api.go:L116-L121`).
8. `Notify()` wakes a worker (non-blocking, buffer 1) (`components/trusted-actions/internal/worker/pool.go:L72-L77`).
9. Enrich audit context with execution ID, target cluster, audit ref, approval state (`components/trusted-actions/internal/handlers/api.go:L125-L134`).
10. Respond `202` with the execution and `_links.self` = `…/runs/{id}` (`components/trusted-actions/internal/handlers/api.go:L136-L145`).
11. After the handler returns, the audit row is written with a detached 5 s context; a write failure is logged only (`components/trusted-actions/internal/middleware/audit.go:L84-L88`).

`dry_run` and `force` are stored and filterable but no execution code reads them (the runner passes only caller, cluster, action, params) `[code-enforced]` (`components/trusted-actions/internal/worker/executor_runner.go:L76-L81`).

### 6.3 Worker executes a claimed run

1. `ClaimNextExecution` → `running` (§5) (`components/trusted-actions/internal/worker/pool.go:L104-L108`).
2. Resolve factory by name; decode params to `map[string]string` (`components/trusted-actions/internal/worker/executor_runner.go:L54-L64`).
3. Context timeout = `WorkerExecutionTimeout` (default 2 m) (`components/trusted-actions/internal/worker/executor_runner.go:L71-L72`, `components/trusted-actions/internal/config/config.go:L194-L196`).
4. `Executor.Execute`: pick scope; none → denied (`components/trusted-actions/internal/executor/executor.go:L126-L136`).
5. Region gate, only when `allowedClusterRegions` non-empty: resolve cluster region from OCM; not in list → denied before authorization (`components/trusted-actions/internal/executor/executor.go:L140-L156`).
6. Derive target (§6.4 / §6.5), authorize, run, and always emit one audit record via deferred `auditor.Log` (`components/trusted-actions/internal/executor/executor.go:L118-L124`, `components/trusted-actions/internal/executor/executor.go:L158-L203`).
7. `process` persists terminal status, reason, `completed_at` and output with a 5 s context detached from cancellation; failure to persist is logged and the row stays `running` (`components/trusted-actions/internal/worker/pool.go:L126-L151`).

### 6.4 Kubernetes scope

1. Target: `FixedTargetAction` → fixed; `ClusterScopedAction` → namespace dropped, `ClusterScoped=true`; `NamespacedDefaultAction` → default namespace when none given; else from params `group/version/resource/name/namespace` (`components/trusted-actions/internal/executor/kube.go:L43-L67`).
2. Authorize: namespaces are unrestricted when no namespace allowlist is set; otherwise a namespaced target must be listed. Every core Secret `RequiredRBAC` rule is checked against exact `read_secrets` (`get/list/watch`) or `write_secrets` (`update/patch/delete`) grants; `create` and `deletecollection` are denied because they cannot be scoped by resource name (`components/trusted-actions/internal/authorization/authorization.go`).
3. `RequiredRBAC(target)` → `GetClient` → Backplane `CreateTrustedAction(clusterID, {Name: action, CustomerDataAccess: false, Rbac})`; cluster-wide rules when rule namespace empty, else per-namespace roles (`components/trusted-actions/internal/executor/kube.go:L100-L104`, `components/trusted-actions/internal/backplane/client.go:L169-L203`).
4. Returned `ProxyUri` is resolved against the Backplane base URL and rejected if scheme or host differs; the bearer token is attached only to requests for that host (`components/trusted-actions/internal/backplane/client.go:L77-L99`, `components/trusted-actions/internal/backplane/client.go:L223-L233`).
5. Actions using pod exec or pod logs open a **second** Backplane session with the same rules (`components/trusted-actions/internal/executor/kube.go:L108-L126`, `components/trusted-actions/internal/backplane/podlogs.go:L47-L59`).
6. Action executes with the dynamic client; errors are wrapped as `Failure` (`components/trusted-actions/internal/executor/kube.go:L128-L137`).

### 6.5 AWS scope

1. Region = cluster's OCM region, never caller-supplied; write actions also resolve the infra ID and reject a caller `resource` that differs from the action's own (`components/trusted-actions/internal/executor/aws.go:L33-L89`).
2. Authorize: `resource` and `region` required; a write `Operation` (`reboot`, `terminate`) must be in `AWSAllowedOperations` (default empty ⇒ all writes denied) (`components/trusted-actions/internal/authorization/aws.go:L66-L92`).
3. `GetClients`: cached OCM cluster (TTL 5 min) → cloud provider must be `aws` → backplane-cli `GetCloudCredentials` with the server's OCM connection, abandoned (not cancelled) when the context ends → static-credential AWS config in the cluster region, optional proxy (`components/trusted-actions/internal/awsapi/credentials.go:L161-L213`, `components/trusted-actions/internal/awsapi/credentials.go:L233-L300`).
4. Only declared services are built: `ec2`, `elb`, `elbv2`, `cloudtrail`, `route53` (`components/trusted-actions/internal/awsapi/awsapi.go:L122-L141`).
5. Writes: `DescribeInstances` on the ID, require tag `kubernetes.io/cluster/<infraID>=owned`, then `RebootInstances` / `TerminateInstances` (`components/trusted-actions/internal/actions/aws_write.go:L50-L94`, `components/trusted-actions/internal/actions/aws_write.go:L113-L179`).

### 6.6 Read endpoints

| Endpoint | Auth requirement | Behaviour | Cite |
|---|---|---|---|
| `GET /health` | none | `{status, version, build_date, git_commit}` | `components/trusted-actions/cmd/server/main.go:L53-L61`, `components/trusted-actions/cmd/server/main.go:L439` |
| `GET /` | JWT + any configured role | Catalog summaries (name, type, scope, description) | `components/trusted-actions/internal/handlers/api.go:L58-L71` |
| `GET /{action}` | JWT + role ∈ action `AllowedRoles` | Detail incl. params; allowed roles are **not** returned | `components/trusted-actions/internal/handlers/api.go:L75-L85`, `components/trusted-actions/internal/catalog/catalog.go:L243-L270` |
| `GET /runs` | JWT + any role | Filters `status, action, target, operator, scope, type, approval_state, dry_run, force, since`; limit default 20, clamp 100; newest first | `components/trusted-actions/internal/handlers/api.go:L227-L315`, `components/trusted-actions/internal/store/postgres.go:L159-L163` |
| `GET /runs/{id}` | JWT + any role | Execution + `_links.output` when an output row exists | `components/trusted-actions/internal/handlers/api.go:L319-L354` |
| `GET /runs/{exec_id}/output` | JWT + any role | `{message, resources}` | `components/trusted-actions/internal/handlers/api.go:L358-L385` |
| `GET /audit` | JWT + any role | Filters `action, target, operator, method, approval_state, since`; limit default 50, clamp 200 | `components/trusted-actions/internal/handlers/api.go:L150-L223`, `components/trusted-actions/internal/store/postgres.go:L316-L320` |

Read endpoints without an `{action}` path parameter pass `CheckActionAccess` untouched and have no owner filter: any caller holding any configured role can read every execution, every output and the whole request audit log `[code-enforced]` (absence of a check) (`components/trusted-actions/internal/auth/authz.go:L60-L64`, `components/trusted-actions/internal/handlers/api.go:L322-L323`).

### 6.7 `rta` client

1. Config: env prefix `RTA_` (`RTA_SERVER`, `RTA_TIMEOUT`, `RTA_VERBOSE`); flags `--server`, `--token`, `--timeout` (default 5 m), `--verbose` (`components/trusted-actions/internal/rta/command.go:L20-L53`).
2. Client refuses to be built with a token for a non-HTTPS, non-loopback server; refuses HTTPS→HTTP redirects (`components/trusted-actions/internal/rta/client.go:L48-L88`).
3. Commands: `action list|describe|run`, `script run`, `execution list|get|output`, `audit list`, `version` (`components/trusted-actions/internal/rta/command.go:L64-L70`, `components/trusted-actions/internal/rta/execution.go:L23-L149`).
4. `action run`: flags `--cluster`, `--audit-reference-link/-l`, `--param k=v`, `--force`, `--dry-run`, `--no-wait`; defaults `version=v1` when neither `version` nor `group` is given for actions that take it; polls every 2 s until `succeeded|failed|timed_out` or the timeout; retries polls on 5xx/429/408 (`components/trusted-actions/internal/rta/action.go:L262-L267`, `components/trusted-actions/internal/rta/action.go:L310-L371`).
5. `script run <file>`: YAML `parallel_groups` (≤ 1 MiB), groups concurrent, entries sequential, `on_error: stop|continue`; submissions are never retried; unknown outcome skips the rest of the group (`components/trusted-actions/internal/rta/script.go:L26-L39`, `components/trusted-actions/internal/rta/script.go:L167-L215`).
6. `version` prints local build metadata only; `rta` performs no server/client version comparison (`components/trusted-actions/internal/rta/version.go:L32-L58`).

### 6.8 Boundary container → TA (junction)

1. Boundary's image copies the `rta` binary built from the same checkout to `/usr/local/bin/rta` (`Containerfile:L354-L382`, `Containerfile:L446`).
2. Boundary's task definition sets `RTA_SERVER` on the main container only when `var.rta_server_url` is non-empty (HTTPS origin, no path/credentials) (`deploy/regional/ecs.tf:L169-L176`, `deploy/regional/variables.tf:L31-L52`).
3. No OCM credential or RTA timeout is injected with it (test) (`deploy/regional/tests/rta-server.tftest.hcl:L131-L140`).
4. `rta` therefore authenticates with whatever OCM login state the shell user has (or `--token`); TA sees that OCM username, not any Boundary/IAM identity (`components/trusted-actions/internal/rta/auth.go:L14-L25`).
5. Network path: TA's ALB is internal, its security group admits 80/443 only from the VPC CIDR; a private hosted zone aliases `internal_fqdn` to the ALB when set (`components/trusted-actions/terraform/regional/alb.tf:L1-L12`, `components/trusted-actions/terraform/regional/security_groups.tf:L1-L19`, `components/trusted-actions/terraform/regional/route53-private.tf:L15-L47`).

### 6.9 Database bootstrap (Lambda `db-bootstrap-orchestrator`)

1. Terraform invokes the function when `enable_aurora && db_bootstrap_enabled`; payload carries identifiers only (`components/trusted-actions/terraform/regional/bootstrap.tf:L189-L199`, `components/trusted-actions/cmd/db-bootstrap-orchestrator/main.go:L37-L45`).
2. Acquire lock → fetch master secret → build DSN → apply `bootstrap.sql`/`bootstrap2.sql`: create role `trusted_actions_app LOGIN`, `GRANT rds_iam`, `CREATEDB`, transfer schema/object ownership, revoke the temporary membership (`components/trusted-actions/internal/store/migrations/postgres/bootstrap.sql:L12-L30`, `components/trusted-actions/internal/store/migrations/postgres/bootstrap2.sql:L15-L47`).
3. The same SQL is reachable from the server binary's `bootstrap` subcommand with `--dsn`, `ROSA_TA_DB_MASTER_DSN`, or `ROSA_TA_DB_MASTER_SECRET` + coordinates (`components/trusted-actions/cmd/server/bootstrap.go:L61-L81`).

## 7. Resource lifecycle

| Resource | Created by / when | Mutated by | Destroyed by / when | What survives | Cite |
|---|---|---|---|---|---|
| `executions` row | Handler on accepted POST | Claim (status, `updated_at`); worker result (status, reason, `updated_at`, `completed_at`) | **Never** — no DELETE statement, no retention job | Indefinitely | `components/trusted-actions/internal/store/postgres.go:L199`, `components/trusted-actions/internal/store/postgres.go:L261` |
| `executions_output` row | Worker on result with non-nil output | Replaced (delete + insert) on a later result for the same ID | Only by that replacement | Indefinitely | `components/trusted-actions/internal/store/postgres.go:L212-L227` |
| `audit_entries` row | Audit middleware per authenticated request (including GETs and 403/404/500 responses) | never | never | Indefinitely | `components/trusted-actions/internal/middleware/audit.go:L58-L88` |
| Schema | Embedded migrations at startup under Postgres advisory lock `0x526F7361` | `runMigrations` | `RollbackLastMigration` exists; no caller in server startup | — | `components/trusted-actions/internal/store/migrations.go:L22-L50`, `components/trusted-actions/internal/store/migrations.go:L143-L150` |
| Backplane trusted-action session | Per client acquisition | — | Not deleted by TA (no delete call in `internal/backplane`); Backplane expiry `[service-enforced]` | — | `components/trusted-actions/internal/backplane/client.go:L147-L167` |
| AWS STS credentials | Per AWS execution | — | Dropped with the clients; never cached | — | `components/trusted-actions/internal/awsapi/credentials.go:L302-L311` |
| OCM cluster cache entry | First lookup per cluster ID | Refreshed after 5 min | Never pruned (process memory) | Lost on restart | `components/trusted-actions/internal/awsapi/credentials.go:L33`, `components/trusted-actions/internal/awsapi/credentials.go:L312-L334` |
| In-memory audit `Records` slice | Each `MockLogger.Log` appends | — | Never trimmed; process lifetime | Lost on restart | `components/trusted-actions/internal/audit/mock.go:L16-L18` |
| Audit record log line | Each `Execute` | — | CloudWatch group `/ecs/${app_name}` retention 30 d; Firehose copy under `audit-logs/` in the app bucket (Object Lock default retention only when `enable_worm`) | S3 copy | `components/trusted-actions/terraform/regional/cloudwatch.tf:L1-L5`, `components/trusted-actions/terraform/regional/audit_logs.tf:L8-L58` |
| SQLite file | First start without Postgres config | Server | With the host volume (`/mnt/ecs-data` → `/data`) when `enable_aurora=false` | Across task restarts on the same host volume | `components/trusted-actions/terraform/regional/ecs.tf:L44`, `components/trusted-actions/terraform/regional/ecs.tf:L99-L105` |
| Bootstrap lock item | Lambda | — | Release, TTL 1 h, or operator | — | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L41-L70` |

## 8. Junction assertions

| ID | Assertion | Class | Enforced where | Test evidence |
|---|---|---|---|---|
| A-TA-1 | Every `/api/v0/trusted-actions/*` request needs a JWT that verifies against the configured JWKS, unless `ROSA_TA_AUTH=disabled` | `[code-enforced]` wiring; verification itself `[service-enforced]` (ocm-sdk) | `components/trusted-actions/cmd/server/main.go:L471-L493` | none found for the wrapper; middleware: `components/trusted-actions/internal/auth/authz_test.go:L264` |
| A-TA-2 | Caller identity is the `username` claim (fallback `preferred_username`); empty ⇒ 401 | `[code-enforced]` | `components/trusted-actions/internal/auth/context.go:L70-L77`, `components/trusted-actions/internal/auth/authn.go:L38-L42` | `components/trusted-actions/internal/auth/auth_test.go:L117` |
| A-TA-3 | A request proceeds only if AMS AccessReview (`get` on a configured resource type) allows the username for at least one configured role | `[service-enforced]` decision, `[code-enforced]` gate | `components/trusted-actions/internal/auth/authz.go:L111-L143` | `components/trusted-actions/internal/auth/authz_test.go:L160`, `components/trusted-actions/internal/auth/authz_test.go:L235` |
| A-TA-4 | Any route with `{action}` (describe and run) requires the resolved role in that action's `AllowedRoles`; `logs` and `aws-terminate` are `SREP`-only | `[code-enforced]` | `components/trusted-actions/internal/auth/authz.go:L58-L88`, `components/trusted-actions/internal/catalog/catalog.go:L131`, `components/trusted-actions/internal/catalog/catalog.go:L195` | `components/trusted-actions/internal/auth/authz_test.go:L118` |
| A-TA-5 | Read routes (`/`, `/runs`, `/runs/{id}`, output, `/audit`) are gated only by "has any role"; no per-action, per-owner or per-cluster filter | `[code-enforced]` (no check exists) | `components/trusted-actions/internal/auth/authz.go:L60-L64` | none found |
| A-TA-6 | Mock auth cannot start against real Backplane or real AWS | `[code-enforced]` (fatal at startup) | `components/trusted-actions/cmd/server/main.go:L222-L234` | none found |
| A-TA-7 | With auth enabled, startup fails without a non-empty, well-formed `roles` list | `[code-enforced]` | `components/trusted-actions/cmd/server/main.go:L162-L169` | none found |
| A-TA-8 | `audit_reference_link` must be non-blank; its content is not resolved or format-checked | `[code-enforced]` | `components/trusted-actions/internal/handlers/api.go:L105-L108` | `components/trusted-actions/internal/handlers/api_test.go:L152` |
| A-TA-9 | Namespace restrictions apply only when `AllowedNamespaces` is non-empty; Secret permissions are checked independently against exact `read_secrets`/`write_secrets` grants, including when no namespace list is configured; `create`, `deletecollection`, and wildcard verbs are denied because exact resource names cannot scope them | `[code-enforced]`; deployments should configure explicit namespace and Secret policies | `components/trusted-actions/internal/authorization/authorization.go:L60-L116` | `components/trusted-actions/internal/authorization/authorization_test.go:L209-L313` |
| A-TA-10 | Cluster-scoped actions bypass the namespace allowlist by code, not by caller input | `[code-enforced]` | `components/trusted-actions/internal/executor/kube.go:L50-L55`, `components/trusted-actions/internal/authorization/authorization.go:L61-L71` | `components/trusted-actions/internal/authorization/authorization_test.go` |
| A-TA-11 | Kubernetes access is limited to the action's declared RBAC rules | `[service-enforced]` (Backplane must honour `Rbac`); ignored entirely with the kubeconfig provider | `components/trusted-actions/internal/backplane/client.go:L195-L202`, `components/trusted-actions/internal/backplane/kubeconfig.go:L32-L37` | none found (needs Backplane) |
| A-TA-12 | The bearer token is sent only to the Backplane origin; a proxy URI on another origin is rejected | `[code-enforced]` | `components/trusted-actions/internal/backplane/client.go:L85-L88`, `components/trusted-actions/internal/backplane/client.go:L223-L233` | not located in this pass |
| A-TA-13 | AWS writes are denied unless the operation is named in `ROSA_TA_AWS_ALLOWED_OPERATIONS` | `[code-enforced]` | `components/trusted-actions/internal/authorization/aws.go:L83-L89` | `components/trusted-actions/internal/executor/aws_test.go:L377`, `components/trusted-actions/internal/authorization/aws_test.go:L64` |
| A-TA-14 | AWS region is the cluster's OCM region; the caller cannot choose it | `[code-enforced]` | `components/trusted-actions/internal/executor/aws.go:L45-L54` | `components/trusted-actions/internal/executor/aws_test.go:L200` |
| A-TA-15 | An EC2 write acts only on an instance tagged `kubernetes.io/cluster/<infraID>=owned`, infra ID from OCM; empty infra ID refuses | `[code-enforced]` | `components/trusted-actions/internal/actions/aws_write.go:L58-L94` | `components/trusted-actions/internal/actions/aws_write_test.go:L303`, `components/trusted-actions/internal/executor/aws_test.go:L508` |
| A-TA-16 | Customer-account AWS credentials come from the Backplane assume-role chain using the server's OCM identity, not from the ECS task role | `[service-enforced]`; consistent with the task role holding no `sts:AssumeRole` statement | `components/trusted-actions/internal/awsapi/credentials.go:L269-L290`, `components/trusted-actions/terraform/regional/iam.tf:L33-L63` | fake-based: `components/trusted-actions/internal/awsapi/credentials_test.go:L243` |
| A-TA-17 | When `allowed_cluster_regions` is set, a cluster outside it is refused before authorization for both scopes | `[code-enforced]` | `components/trusted-actions/internal/executor/executor.go:L140-L156` | `components/trusted-actions/internal/executor/executor_test.go:L431`, `components/trusted-actions/internal/executor/executor_test.go:L462` |
| A-TA-18 | One execution is claimed by at most one worker | `[code-enforced]` (Postgres `SKIP LOCKED`; SQLite single connection) | `components/trusted-actions/internal/store/postgres.go:L248-L262` | not located in this pass |
| A-TA-19 | The DB application role can connect only with an IAM token for `dbuser:<cluster-resource-id>/trusted_actions_app` | `[IAM-enforced]` | `components/trusted-actions/terraform/regional/iam.tf:L76-L83`, `components/trusted-actions/terraform/regional/rds.tf:L35` | `components/trusted-actions/internal/store/postgres_iam_test.go:L133` (contract) |
| A-TA-20 | Aurora accepts 5432 only from the task security group; tasks accept 8080 only from the ALB security group; ALB accepts 80/443 only from the VPC CIDR | `[IAM-enforced]` (security groups; network, not IAM policy) | `components/trusted-actions/terraform/regional/security_groups.tf:L6-L17`, `components/trusted-actions/terraform/regional/security_groups.tf:L76-L81`, `components/trusted-actions/terraform/regional/security_groups.tf:L98-L103` | none found |
| A-TA-21 | The execution role may read only the single app secret | `[IAM-enforced]` | `components/trusted-actions/terraform/global/iam.tf:L99-L109` | none found |
| A-TA-22 | `rta` never sends a token over plain HTTP to a non-loopback host | `[code-enforced]` | `components/trusted-actions/internal/rta/client.go:L62-L64` | `components/trusted-actions/internal/rta/client_test.go:L53` |
| A-TA-23 | A TA run carries no Boundary investigation/session/shell identifier; correlation is by target cluster, username, time and the free-text audit reference only | `[convention-only]` | `components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L1-L32` | none found |
| A-TA-24 | Holding a Boundary shell grants no TA permission: Boundary injects only the server URL | `[code-enforced]` (Terraform test) | `deploy/regional/ecs.tf:L169-L176` | `deploy/regional/tests/rta-server.tftest.hcl:L131-L140` |
| A-TA-25 | Execution audit records in S3 are immutable for `retention_days` (Object Lock `COMPLIANCE`) **only when `var.enable_worm` is true** (the lock configuration has `count = var.enable_worm ? 1 : 0`) | `[IAM-enforced]` (S3 Object Lock) when enabled; otherwise versioning only | `components/trusted-actions/terraform/regional/s3.tf:L32-L43` | none found |

## 9. Artifacts and evidence

| Artifact | Location / name pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Request audit entry | DB table `audit_entries` (`id, timestamp, method, path, username, status_code, action, execution_id, jira, approval_state, target_cluster`) | Audit middleware | `GET /audit`, `rta audit list` | No retention; mutable by anyone with DB access | `components/trusted-actions/internal/store/shared.go:L24-L25` |
| Execution record | DB table `executions` | Handler, worker | `GET /runs*` | No retention | `components/trusted-actions/internal/store/shared.go:L16-L20` |
| Execution output | DB table `executions_output` | Worker | `GET /runs/{id}/output` | No retention; may hold Kubernetes objects, log lines (≤ 512 KiB), AWS descriptions | `components/trusted-actions/internal/actions/logs.go:L24-L38` |
| Execution audit record | Log line message `audit record` with fields `caller, action, target, cluster_id, cluster_region, decision, deny_reason, outcome, error` — **no execution ID, no audit reference, no role** | `audit.MockLogger` (still the only `audit.Logger` wired in the server and `action-cli`) | CloudWatch `/ecs/${app_name}`; subscription filter `{ $.msg = "audit record" }` → Firehose `${app_name}-audit-logs` → S3 prefix `audit-logs/` (GZIP, 5 MB / 300 s buffers) | CloudWatch 30 d; S3 Object Lock `COMPLIANCE` when `enable_worm` | `components/trusted-actions/internal/audit/mock.go:L18-L28`, `components/trusted-actions/terraform/regional/audit_logs.tf:L8-L16`, `components/trusted-actions/terraform/regional/audit_logs.tf:L41-L50`, `components/trusted-actions/terraform/regional/s3.tf:L32-L43` |
| Request log | Log line `Request completed` (`method, uri, status, bytes, duration_ms, user_agent, remote_addr, request_id`) | Logger middleware | CloudWatch | 30 d | `components/trusted-actions/internal/middleware/logging.go:L21-L30` |
| EMF metrics | stdout JSON, namespace `ROSA/TrustedActions`: `ActionRequests`, `ActionRequestDuration` (dims `Action, Status, Environment`); `ExecutionQueueDepth`, `ExecutionsRunning`, `ExecutionCountRefreshFailures` (dim `Environment`) | EMF logger (bounded async queue, drops when full) | CloudWatch metrics extraction | — | `components/trusted-actions/internal/metrics/emf_metrics.go:L13-L43` |
| Config file | `s3://<app bucket>/config/<region>/config.yaml`, copied to `/config/config.yaml` by the `config-init` container | Terraform | Server `--config-file` | — | `components/trusted-actions/terraform/regional/ecs.tf:L81-L88`, `components/trusted-actions/terraform/regional/ecs.tf:L113-L119`, `components/trusted-actions/terraform/regional/ecs.tf:L139` |
| App secret | Secrets Manager `${app_name}/ta`, keys `ocm_client_secret`, `ocm_token`, `backplane_client_secret` | Terraform (global root) | ECS execution role → container env | `recovery_window_in_days = 0` | `components/trusted-actions/terraform/global/secrets.tf:L1-L14` |

The subscription filter matches JSON field `msg`; it therefore forwards audit records only when the server logs JSON (`ROSA_TA_LOG_JSON=true`, which the task definition sets) `[convention-only]` (`components/trusted-actions/terraform/regional/ecs.tf:L23`, `components/trusted-actions/cmd/server/main.go:L568-L571`).

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-TA-1 | Server process killed (no graceful shutdown) while an execution is `running` | Row stays `running` forever; counted in `ExecutionsRunning` | none (no reaper, no re-queue) | `components/trusted-actions/internal/store/postgres.go:L250`, `components/trusted-actions/internal/worker/pool.go:L140-L150` |
| F-TA-2 | Graceful shutdown (SIGINT/SIGTERM) during a run | Worker context cancelled; run recorded `failed` with the cancellation as reason via the detached 5 s update; the external effect may already have happened | none | `components/trusted-actions/cmd/server/main.go:L516-L521`, `components/trusted-actions/internal/worker/pool.go:L145-L150` |
| F-TA-3 | Result update fails (DB down > 5 s) | Row stays `running`; error logged | none | `components/trusted-actions/internal/worker/pool.go:L148-L150` |
| F-TA-4 | Execution exceeds `WorkerExecutionTimeout` | `failed` (not `timed_out`); a backplane-cli credential call keeps running in an abandoned goroutine | none | `components/trusted-actions/internal/worker/executor_runner.go:L71-L91`, `components/trusted-actions/internal/awsapi/credentials.go:L245-L250` |
| F-TA-5 | Audit row write fails | Request already answered; row lost; error logged | none | `components/trusted-actions/internal/middleware/audit.go:L86-L88` |
| F-TA-6 | Request rejected at authentication (outer handler or 401) | No `audit_entries` row (audit middleware sits after authn) | request log line only | `components/trusted-actions/cmd/server/main.go:L446-L447` |
| F-TA-7 | AMS error on an earlier role, later role allowed | Request proceeds with the later role; error logged | by design of the loop | `components/trusted-actions/internal/auth/authz.go:L114-L133` |
| F-TA-8 | Executor denial (namespace, secret, region, AWS write) | HTTP already returned 202; run ends `failed` with reason `denied: …`; audit record `denied/skipped` | caller reads `reason` | `components/trusted-actions/internal/worker/executor_runner.go:L92-L95` |
| F-TA-9 | Missing/invalid action params | Accepted (202), fails later in the worker | caller reads `reason` | `components/trusted-actions/internal/handlers/api.go:L95-L108`, `components/trusted-actions/internal/actions/patch.go:L39-L46` |
| F-TA-10 | `GET /runs` or `/audit` with `limit=0` and `page>1` | Integer division by zero in the overflow check → panic → `Recoverer` returns 500 | Recoverer | `components/trusted-actions/internal/handlers/api.go:L185-L186`, `components/trusted-actions/internal/middleware/middleware.go:L32-L43` |
| F-TA-11 | Backplane session creation fails for the second (exec/log) client | Run `failed`; the first session remains until Backplane expiry | none | `components/trusted-actions/internal/executor/kube.go:L108-L112` |
| F-TA-12 | AWS write succeeded but result serialization or DB update fails | Instance rebooted/terminated; run `failed` or stuck `running` | none | `components/trusted-actions/internal/actions/aws_write.go:L163-L173` |
| F-TA-13 | Several workers call `MockLogger.Log` concurrently | Unsynchronized append to `Records` (no mutex in the type) | none | `components/trusted-actions/internal/audit/mock.go:L7-L18`, `components/trusted-actions/internal/worker/pool.go:L81-L86` |
| F-TA-14 | EMF queue full | Events dropped and counted | drop warning | `components/trusted-actions/internal/metrics/emf.go:L74-L84` |
| F-TA-15 | Bootstrap Lambda dies mid-run | Lock stays held; next apply fails until TTL or manual delete | TTL 1 h / operator runbook | `components/trusted-actions/cmd/db-bootstrap-orchestrator/lock.go:L87-L101` |
| F-TA-16 | `rta` times out while waiting | Client error; execution continues server-side | `rta execution get <id>` | `components/trusted-actions/internal/rta/action.go:L350-L351` |
| F-TA-17 | Migration fails at startup | Server exits (fatal) | restart; migrations are per-version transactional | `components/trusted-actions/internal/store/migrations.go:L84-L99`, `components/trusted-actions/cmd/server/main.go:L136-L138` |

## 11. Configuration conditionals

Precedence: environment > config file > built-in default (`components/trusted-actions/internal/config/config.go:L250-L327`). Getters ignore unparsable or non-positive numeric/duration values and fall back silently (`components/trusted-actions/internal/config/config.go:L389-L404`).

| Variable / flag | Default | Effect | Cite |
|---|---|---|---|
| `--config-file` | none | YAML with `workers`, `actions`, `aws`, `ocm`, `backplane`, `metrics`, `roles` | `components/trusted-actions/internal/config/config.go:L147-L189` |
| `ROSA_TA_AUTH` / `ROSA_TA_ENABLE_AUTH` | `enabled` / `true` | `enabled`: client-credential OCM; `ocmconfig`: local OCM CLI config; `disabled`: mock identity (startup guards) | `components/trusted-actions/internal/config/config.go:L222-L239` |
| `ROSA_TA_LISTEN_ADDR`, `ROSA_TA_LOG_LEVEL`, `ROSA_TA_LOG_JSON` | `:8080`, `info`, `false` | Server basics; flags override | `components/trusted-actions/internal/config/config.go:L252-L254` |
| `ROSA_TA_METRICS_ENVIRONMENT` / `metrics.environment` | `local` | EMF `Environment` dimension | `components/trusted-actions/internal/config/config.go:L256` |
| `ROSA_TA_JWK_CERT_URL`, `ROSA_TA_JWK_CERT_FILE` | Red Hat SSO certs URL, empty | JWKS source for JWT validation | `components/trusted-actions/internal/config/config.go:L273-L274` |
| `roles` (file only; `ROSA_TA_ROLES_CONFIG` warns as unsupported) | none | Role → AMS resource mapping; required with auth | `components/trusted-actions/internal/config/config.go:L213-L215`, `components/trusted-actions/internal/config/config.go:L272` |
| `ROSA_TA_OCM_BASE_URL` / `ocm.base_url` | `https://api.openshift.com` | OCM API | `components/trusted-actions/internal/config/config.go:L279` |
| `ROSA_TA_OCM_CLIENT_ID`, `ROSA_TA_OCM_CLIENT_SECRET`, `ROSA_TA_OCM_TOKEN`, `ROSA_TA_OCM_SCOPES` | empty, empty, empty, `api.ocm` | Server OCM identity; secret/token env-only | `components/trusted-actions/internal/config/config.go:L280-L284` |
| `DATABASE_URL` | empty | Postgres DSN or SQLite path; empty → `trusted_actions.db` | `components/trusted-actions/internal/config/config.go:L287` |
| `ROSA_TA_DB_HOST/PORT/NAME/USER` | empty | Any set → IAM Postgres (takes precedence over `DATABASE_URL`) | `components/trusted-actions/internal/store/store.go:L76-L78` |
| `ROSA_TA_DB_SSLMODE`, `ROSA_TA_DB_SSLROOTCERT` | `verify-full`, empty | TLS to Postgres | `components/trusted-actions/internal/config/config.go:L292-L293` |
| `ROSA_TA_DB_MAX_OPEN_CONNS`, `…_MAX_IDLE_CONNS`, `…_CONN_MAX_LIFETIME` | 10, 5, 5 m (IAM path caps at 10 m) | Pool | `components/trusted-actions/internal/config/config.go:L294-L296`, `components/trusted-actions/internal/store/postgres_iam.go:L139-L143` |
| `ROSA_TA_WORKER_CONCURRENCY`, `…_POLL_INTERVAL`, `…_EXECUTION_TIMEOUT` | 4, 5 s, 2 m | Worker pool | `components/trusted-actions/internal/config/config.go:L299-L301` |
| `ROSA_TA_BACKPLANE_URL`, `…_CLIENT_ID`, `…_CLIENT_SECRET`, `…_PROXY_URL`, `…_ASSUME_INITIAL_ARN` | empty | Backplane endpoint (must be HTTPS without kubeconfig), OCM client for it, proxy, assume-role start | `components/trusted-actions/internal/config/config.go:L304-L309` |
| `ROSA_TA_KUBECONFIG` | empty | Replaces Backplane with a local kubeconfig; RBAC rules ignored | `components/trusted-actions/internal/config/config.go:L312` |
| `ROSA_TA_ALLOWED_NAMESPACES`, `ROSA_TA_READ_SECRETS`, `ROSA_TA_WRITE_SECRETS` | empty | Namespace and Secret operation allowlists; no namespace list skips only namespace checks | `components/trusted-actions/internal/config/config.go:L315-L317` |
| `ROSA_TA_ALLOWED_CLUSTER_REGIONS` | empty (no boundary) | Region gate | `components/trusted-actions/internal/config/config.go:L320` |
| `ROSA_TA_AWS_ALLOWED_OPERATIONS` | empty (no writes) | `reboot`, `terminate` | `components/trusted-actions/internal/config/config.go:L323` |
| `ROSA_TA_AWS_ENDPOINT_URL`, `ROSA_TA_AWS_PROXY_URL`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | empty | Endpoint override selects the static provider; `AWS_REGION` is also the RDS IAM token region | `components/trusted-actions/internal/config/config.go:L259-L264` |
| `ROSA_TA_S3_BUCKET`, `ROSA_TA_S3_KEY_PREFIX`, `ROSA_TA_ALLOWED_ACCOUNTS` | empty, `trusted-actions`, none | Parsed into `Config`; **no reader outside the config package** | `components/trusted-actions/internal/config/config.go:L267-L271` |
| `ROSA_TA_DB_MASTER_DSN`, `ROSA_TA_DB_MASTER_SECRET`, `--dsn` | none | `bootstrap` subcommand only | `components/trusted-actions/cmd/server/bootstrap.go:L61-L72` |
| Terraform `enable_aurora` | per workspace | `true`: Fargate, regional task role, IAM Postgres env, ECS Exec enabled; `false`: EC2 launch type, global task role, `DATABASE_URL=/data/trusted_actions.db` on a host volume | `components/trusted-actions/terraform/regional/ecs.tf:L37-L44`, `components/trusted-actions/terraform/regional/ecs.tf:L92-L97`, `components/trusted-actions/terraform/regional/ecs.tf:L206-L228` |
| Terraform `https_enabled` (derived) | — | `true`: port 80 redirects to 443 (TLS 1.2/1.3 policy); `false`: port 80 forwards plain HTTP to the service | `components/trusted-actions/terraform/regional/acm.tf:L45`, `components/trusted-actions/terraform/regional/alb.tf:L46-L86` |
| Terraform `internal_fqdn` | empty | Private hosted zone + alias to the ALB | `components/trusted-actions/terraform/regional/route53-private.tf:L15-L47` |
| Workspace definition (staging regional) | — | Sets `app_config` with `allowed_namespaces`, `roles`, `workers`; sets `enable_aurora = "true"` | `hcp-terraform/rosa-trusted-actions/main.tf:L174-L186`, `hcp-terraform/rosa-trusted-actions/main.tf:L297-L307`, `hcp-terraform/rosa-trusted-actions/main.tf:L357-L360` |
| Boundary `rta_server_url` | empty | Sets `RTA_SERVER` in Boundary's main container; the Boundary workspace definition sets a value | `deploy/regional/variables.tf:L31-L35`, `hcp-terraform/rosa-boundary/main.tf:L19` |
| `RTA_SERVER`, `RTA_TIMEOUT`, `RTA_VERBOSE`, `--token` | none, 5 m, false, none | `rta` client | `components/trusted-actions/internal/rta/command.go:L21-L53` |

## 12. Drift

Taxonomy doc (`docs/architecture/domain-taxonomy.md`) claims in this domain:

| Claim | Verdict | Evidence |
|---|---|---|
| Catalog holds named actions; definition declares type, scope, allowed roles, parameters (`docs/architecture/domain-taxonomy.md:L68-L69`) | Confirmed; note allowed roles exist in the definition but are not returned by `GET /{action}` | `components/trusted-actions/internal/catalog/catalog.go:L20-L30`, `components/trusted-actions/internal/catalog/catalog.go:L243-L249` |
| Rejected submission need not create an execution (`docs/architecture/domain-taxonomy.md:L70`) | Confirmed | `components/trusted-actions/internal/handlers/api.go:L95-L108` |
| A worker claims the run and invokes an executor (`docs/architecture/domain-taxonomy.md:L71`) | Confirmed | `components/trusted-actions/internal/worker/pool.go:L104-L108` |
| New executions start `pending` / `not_required`; `timed_out` declared; runner reports errors as `failed` (`docs/architecture/domain-taxonomy.md:L72`) | Confirmed | `components/trusted-actions/internal/models/execution.go:L87-L93`, `components/trusted-actions/internal/worker/executor_runner.go:L125-L130` |
| Audit entry is a record of an API call; polling reads the same execution (`docs/architecture/domain-taxonomy.md:L74`) | Confirmed; each poll also writes a new audit entry, without `execution_id` | `components/trusted-actions/internal/middleware/audit.go:L58-L72` |
| CLI waits for the result; each script entry has its own execution ID (`docs/architecture/domain-taxonomy.md:L76`) | Confirmed | `components/trusted-actions/internal/rta/action.go:L333-L366`, `components/trusted-actions/internal/rta/script.go:L197-L200` |
| API authenticates OCM identity and checks the TA role against the catalog; executor checks target against backend rules (`docs/architecture/domain-taxonomy.md:L78`) | Confirmed for routes with `{action}`; **DRIFT (incomplete)** for read routes, which are not checked against the catalog | `components/trusted-actions/internal/auth/authz.go:L60-L64` |
| A run is not a child of shell/session/investigation; request has no Boundary ID (`docs/architecture/domain-taxonomy.md:L94`) | Confirmed | `components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L1-L32` |

Other drift:

| # | Doc | Statement | Source | Cite |
|---|---|---|---|---|
| D-1 | `components/trusted-actions/ARCHITECTURE.md:L13` | "Use SQLite for local development and Postgres for deployed storage" | Terraform deploys SQLite (`DATABASE_URL=/data/trusted_actions.db`) whenever `enable_aurora=false`; the workspace definition describes production as defaulting to SQLite | `components/trusted-actions/terraform/regional/ecs.tf:L44`, `hcp-terraform/rosa-trusted-actions/main.tf:L360` |
| D-2 | `components/trusted-actions/ARCHITECTURE.md:L9` | Request "checks … the catalog contract before queuing work" | Only action existence, role and audit reference are checked; params are not | `components/trusted-actions/internal/handlers/api.go:L95-L108` |
| D-3 | `components/trusted-actions/ARCHITECTURE.md:L17` | "Every non-secret application setting should be configurable through `--config-file`" | File schema covers workers, actions, aws, ocm, backplane, metrics, roles only; listen address, logging, JWKS, DB coordinates, kubeconfig are env/flag-only | `components/trusted-actions/internal/config/config.go:L147-L189` |
| D-4 | `components/trusted-actions/docs/rta-script.md:L34-L35` | "the API still validates each action and its parameters at submission" | Action name yes; parameters no (fail later in the worker) | `components/trusted-actions/internal/handlers/api.go:L95-L108` |
| D-5 | `components/trusted-actions/openapi/openapi.yaml:L25` | Results via `GET /runs/{id}?include=output,logs` | No `include` parameter; output is `GET /runs/{exec_id}/output`; no logs artifact | `components/trusted-actions/openapi/openapi.yaml:L49-L52`, `components/trusted-actions/internal/handlers/api.go:L358-L362` |
| D-6 | `components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L25-L32` | `force` bypasses cooldown/limits; `dry_run` runs a `dry_run_action` | Stored only; nothing reads them; no catalog entry sets `DryRunAction`/`WriteCooldownSeconds` | `components/trusted-actions/internal/worker/executor_runner.go:L76-L81`, `components/trusted-actions/internal/catalog/catalog.go:L44-L57` |
| D-7 | `components/trusted-actions/openapi/paths/{action}@run.yaml:L65` and `components/trusted-actions/openapi/paths/{action}@run.yaml:L94` | Declares 429 and 502 responses | Handler emits 202/400/404/500 only | `components/trusted-actions/internal/handlers/api.go:L95-L145` |
| D-8 | Source-internal: `components/trusted-actions/internal/config/config.go:L103-L106`, `components/trusted-actions/internal/awsapi/credentials.go:L74-L76` | Comments call the Backplane endpoint "HMAC-signed" | The client sends `Authorization: Bearer <OCM token>`; no HMAC code exists | `components/trusted-actions/internal/backplane/client.go:L45-L52` |
| D-9 | Source-internal: `components/trusted-actions/cmd/server/main.go:L243-L245` | "there is no persistent audit backend for executed actions yet" | Terraform forwards the mock logger's `audit record` lines to the S3 prefix `audit-logs/` | `components/trusted-actions/terraform/regional/audit_logs.tf:L8-L16` |
| D-10 | `components/trusted-actions/.env.example:L10-L15` | Presents `ROSA_TA_S3_BUCKET`, `ROSA_TA_ALLOWED_ACCOUNTS` as storage/security configuration | Parsed, never read | `components/trusted-actions/internal/config/config.go:L267-L271` |

`components/trusted-actions/ARCHITECTURE.md:L11` (middleware order; unauthenticated requests produce no DB audit rows; `ROSA_TA_ALLOWED_ACCOUNTS` not wired) **matches** source (`components/trusted-actions/cmd/server/main.go:L445-L461`).

## 13. Disposition of previous open questions

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-TA-1 | Does the stage image start without an AWS region allowlist? | **Changed** — the mandatory AWS region allowlist is gone; `allowed_cluster_regions` is optional and empty means no boundary. Live state not asserted | `components/trusted-actions/internal/config/config.go:L125-L132`, `components/trusted-actions/cmd/server/main.go:L375-L382` |
| OQ-TA-2 | Shared account/VPC with Boundary | **Not-re-verifiable-from-source** — the workspace definition sets `vpc_id`/`private_subnet_ids`; account identity is live state | `hcp-terraform/rosa-trusted-actions/main.tf:L158-L163` |
| OQ-TA-3 | Is live TA infra equal to this Terraform copy (HCP pointed at old repo)? | **Changed** — workspace definitions now use `components/trusted-actions/terraform/{global,regional}` as working directories; equality with live state not re-verifiable | `hcp-terraform/rosa-trusted-actions/main.tf:L43`, `hcp-terraform/rosa-trusted-actions/main.tf:L131` |
| OQ-TA-4 | Read-side authorization is role-agnostic | **Still-true** | `components/trusted-actions/internal/auth/authz.go:L60-L64` |
| OQ-TA-5 | Namespace allowlist unset in stage → permissive | **Changed** — the Git-managed `app_config` now lists `allowed_namespaces`; permissive namespace mode remains the code default | `hcp-terraform/rosa-trusted-actions/main.tf:L174-L186`, `components/trusted-actions/internal/authorization/authorization.go:L61-L71` |
| OQ-TA-6 | Authorizer judges caller params, not what `describe-nodes`/`list-alerts`/`get-pull-secret-email` read | **Changed** — `get-pull-secret-email` uses its fixed `openshift-config/pull-secret` target and its `RequiredRBAC` is checked against the exact `read_secrets` permission. That grant also authorizes generic `get` to return the full Secret when the caller's catalog role permits it; `list-alerts` uses its default namespace; `describe-nodes` is cluster-scoped. Least privilege still rests on Backplane honouring `RequiredRBAC` | `components/trusted-actions/internal/actions/get_pull_secret_email.go`, `components/trusted-actions/internal/executor/kube.go`, `components/trusted-actions/internal/authorization/authorization.go` |
| OQ-TA-7 | Backplane session lifecycle; two sessions for `list-alerts` | **Still-true** — no delete; pod-exec and pod-log actions open two sessions | `components/trusted-actions/internal/executor/kube.go:L100-L126` |
| OQ-TA-8 | Audit correlation gap | **Changed (partly)** — failure reason is now persisted (`executions.reason`, migration 002). Still true: the audit record has no execution ID; GET audit entries carry no execution ID | `components/trusted-actions/internal/store/migrations/postgres/002_execution_reason.up.sql:L1`, `components/trusted-actions/internal/audit/audit.go:L24-L41` |
| OQ-TA-9 | Unused config/IAM surface | **Still-true** — `ROSA_TA_ALLOWED_ACCOUNTS`, `ROSA_TA_S3_BUCKET/PREFIX` have no reader; task-role `s3:PutObject` and `cloudwatch:PutMetricData` have no caller (metrics go to stdout as EMF). Maintainer conjecture that they are reserved for a real audit logger carried forward `[maintainer-stated 2026-11-09]`; source neither confirms nor contradicts | `components/trusted-actions/internal/config/config.go:L267-L271`, `components/trusted-actions/terraform/regional/iam.tf:L41-L50`, `components/trusted-actions/cmd/server/main.go:L111-L118` |
| OQ-TA-10 | Stale `running` rows, unbounded tables, SQLite on a host path; is Postgres planned? | **Changed** — Aurora PostgreSQL with IAM auth is implemented and selected by `enable_aurora`; no reaper and no retention remain true; the SQLite host-path mode still exists | `components/trusted-actions/terraform/regional/rds.tf:L23-L49`, `components/trusted-actions/terraform/regional/ecs.tf:L44` |
| OQ-TA-11 | HTTP-only ALB, permissive CORS | **Changed** — an HTTPS listener and HTTP→HTTPS redirect exist when `https_enabled`; plain HTTP forward remains the other branch. CORS `*` with credentials unchanged | `components/trusted-actions/terraform/regional/alb.tf:L46-L86`, `components/trusted-actions/cmd/server/main.go:L429-L436` |
| OQ-TA-12 | Dependency behaviours (ocm-sdk handler checks, token refresh, backplane-cli chain) | **Not-re-verifiable-from-source** (dependency code outside the repo) | `components/trusted-actions/cmd/server/main.go:L479-L489` |
| OQ-TA-13 | HCP secret placement for `ocm_client_secret`/`backplane_client_secret` | **Changed** — the Git-managed workspace definition no longer contains those keys at all (no occurrence in the file); the global root still declares them as sensitive variables, so they must be supplied outside Git. Placement not re-verifiable | `components/trusted-actions/terraform/global/variables.tf:L59-L77`, `hcp-terraform/rosa-trusted-actions/main.tf:L43-L107` |
| OQ-TA-14 | OpenAPI vs implementation drift | **Still-true** in part — 429/502, `timed_out`, `audit-disabled`, ManifestWork-era fields remain declared and unimplemented; see D-5 to D-7 | `components/trusted-actions/openapi/paths/audit.yaml:L69-L77`, `components/trusted-actions/internal/worker/executor_runner.go:L16-L24` |

`[maintainer-stated 2026-11-09]` "The audit sink (`audit.NewMockLogger`) is a placeholder; a real logger is intended and not yet implemented." Current source does not contradict it: the mock logger is still the only implementation wired (`components/trusted-actions/cmd/server/main.go:L255`, `components/trusted-actions/cmd/action-cli/main.go:L91`).

## 14. Open questions

| ID | Question | What would settle it |
|---|---|---|
| Q-TA-1 | Which JWT claims beyond the signature does the server accept or require (issuer, audience, expiry, token type)? TA configures only the JWKS source (`components/trusted-actions/cmd/server/main.go:L479-L489`) | Read the pinned `ocm-sdk-go/authentication` handler; a negative test with a foreign-issuer token signed by the same JWKS |
| Q-TA-2 | Is the S3 copy of `audit record` log lines the intended execution audit trail? `components/trusted-actions/cmd/server/main.go:L243-L245` says there is no persistent backend, while `components/trusted-actions/terraform/regional/audit_logs.tf:L8-L16` persists exactly those lines | Maintainer decision; whether a non-mock `audit.Logger` is planned |
| Q-TA-3 | Does Backplane constrain a `CreateTrustedActionRequest` (reject widened RBAC, enforce `CustomerDataAccess: false`, expire sessions), given TA sends both from server code (`components/trusted-actions/internal/backplane/client.go:L195-L202`)? | Backplane API source or contract |
| Q-TA-4 | Does the server's OCM service identity hold AMS permission to run `AccessReview` for arbitrary usernames, and what does AMS return for service accounts (`clientId`-only tokens have no `username`, hence 401 at `components/trusted-actions/internal/auth/authn.go:L38-L42`)? | AMS configuration; a token sample for the AI-agent caller |
| Q-TA-5 | Are `force`, `dry_run`, approval states and `timed_out` roadmap items or dead schema (`components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml:L25-L32`)? | Maintainer decision |
| Q-TA-6 | With `ROSA_TA_AUTH=ocmconfig` the code builds the Backplane connection from the local OCM config (`components/trusted-actions/cmd/server/main.go:L273-L282`); is this mode ever deployed, or local-only? No Terraform sets it | Maintainer statement |
| Q-TA-7 | How does a Boundary shell user obtain OCM login state for `rta` (interactive `ocm login` inside the container vs a supplied token)? Boundary injects only `RTA_SERVER` (`deploy/regional/ecs.tf:L169-L176`) | Boundary runtime domain / runbook confirmation |
| Q-TA-8 | Is the retention of execution outputs (which can contain allow-listed Secret data and pod logs) in the database intended to be unbounded (`components/trusted-actions/internal/store/postgres.go:L212-L227`)? | Maintainer decision |
