# Grounding 01 — Identity, authentication and authorization (Boundary)

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = the working tree.
- **Date:** 2026-12-13.
- **Sources read (authoritative):** `internal/auth/` (all), `internal/config/{config,profiles,catalog}.go`, `internal/aws/{sts,session}.go`, `internal/aws/endpoint*.go`, `internal/lambda/client.go`, `internal/cmd/{root,cli,auth_options,config_commands,config_sync,prompt,audit}.go`, identity parts of `internal/cmd/{start_session,join_session,stop_session,close_investigation,close_all_sessions,credentials_ocm,credentials_renewal,session_close_hook}.go`, `lambda/create-investigation/{handler,close_requests}.py` (validation and authorization parts), `lambda/common/investigation_store.py` (provenance tags only), `deploy/account/{oidc,github-oidc,main,variables}.tf`, `deploy/account/modules/shared-iam/*.tf`, `deploy/regional/{iam,iam-content,iam-content-files,account-iam,account-handoff,lambda-create-investigation,variables}.tf`, `deploy/modules/pagerduty-create-investigation/main.tf` (role only), `hcp-terraform/rosa-boundary/{main.tf,terraform.auto.tfvars}` (identity variables only).
- **Tests read:** `lambda/create-investigation/test_handler.py` (auth parts), `tests/unit/test_close_authorization_contract.py`, `deploy/account/tests/shared-iam.tftest.hcl`, `deploy/regional/tests/iam-ownership.tftest.hcl`, test names in `internal/{auth,aws,config,cmd}/*_test.go`.
- **Hints read (not authoritative):** `docs/architecture/{cli-authentication,config-discovery,overview,domain-taxonomy}.md`, `docs/configuration/{aws-iam-policies,keycloak-realm-setup,profile-catalog}.md`, `openwiki/architecture/identity-and-access.md`, `openwiki/integrations/keycloak-deployment.md`, `lambda/create-investigation/README.md`, `deploy/account/README.md` (one line).
- **Previous grounding consulted as checklist only:** `old/01-kc.md`, `old/02-id1.md`, `old/03-id2.md`, `old/00-parent.md`.

## 1. Scope

**In scope:** the external OIDC issuer as source sees it; CLI sign-in flows and the token cache; CLI profiles, the profile catalog and config discovery; the STS `AssumeRoleWithWebIdentity` role assumptions; SigV4 Lambda invocation and how the ID token travels; the create-investigation Lambda's token validation and front-door authorization, plus the per-action authorization of the close actions; trust policies of every IAM role in the repository; every permission statement of the human-assumed roles (`sre-shared`, `lambda-invoker`) and of the GitHub-federated publisher roles; which operations are per-person and which are group-wide; mid-workflow credential expiry.

**Out of scope (owner pointers):**

| Topic | Owner |
|---|---|
| Access-point/task provisioning, handover rules, task-definition registration, `create-investigation-lambda` execution-role statements | Domain 02 (provisioning) |
| Close/finalization flow, close records, reaper Lambdas and their role statements | Domain 03 (teardown/close) |
| Task role and execution role statements, container runtime, OCM credentials inside the task | Domain 04 (runtime) |
| Audit artifacts, bucket policies, audit CLI behaviour | Audit domain |
| Trusted Actions identity (OCM-based) | Trusted Actions domains |
| Terraform/HCP inventory beyond identity variables | Infrastructure-inventory domains |

## 2. Vocabulary

Terms are aligned with `docs/architecture/domain-taxonomy.md` where that document defines them; the defining cite is always source.

| Term | Meaning in source | Synonyms / legacy names | Defining cite |
|---|---|---|---|
| **Caller** | The person whose ID token accompanies the current request; the Lambda derives identity only from validated claims (`sub`, `preferred_username`), never from the body | "requester" (close records), "user" (handler logs) | `lambda/create-investigation/handler.py:L210-L215`, `lambda/create-investigation/handler.py:L375-L383` |
| **Investigation creator** | Identity recorded on the EFS access point at creation as tags `oidc_sub` and `username` | "original creator" (`original_creator_sub` in close requests) | `lambda/create-investigation/handler.py:L548-L550`, `lambda/common/investigation_store.py:L182-L190`, `lambda/create-investigation/close_requests.py:L623` |
| **Session creator** (task owner) | Identity recorded on the ECS task as tags `oidc_sub` and `<ABAC_TAG_KEY>` | "owner" (variable in `verify_handover`), "task owner" | `lambda/create-investigation/handler.py:L932-L935`, `lambda/create-investigation/handler.py:L742-L744` |
| **Close requester** | `sub` of the caller of a close action, stored as `requester_sub` | — | `lambda/create-investigation/close_requests.py:L627-L628` |
| **`owner`** — **two meanings** | (a) Lambda create response field `owner` = the *caller's* `preferred_username` (display name); (b) local variable in `verify_handover` = the existing task's ABAC tag value | The taxonomy says to avoid unqualified *owner* | (a) `lambda/create-investigation/handler.py:L326`; (b) `lambda/create-investigation/handler.py:L743` |
| **ID token** | The OIDC `id_token` returned by the issuer's token endpoint; the only token the CLI keeps (the `access_token` field is decoded and discarded) | "OIDC token", "Boundary token" | `internal/auth/oidc.go:L30-L35`, `internal/auth/oidc.go:L256-L260` |
| **Issuer** | `<keycloak_url without trailing slash>/realms/<realm>` | "Keycloak URL + realm"; the code and config keys still say `keycloak_*` although no Keycloak is deployed by the repo | `internal/auth/token.go:L42-L47`, `lambda/create-investigation/handler.py:L486-L487` |
| **ABAC tag key** | Name of the `principal_tags` entry and of the ECS task tag compared by IAM; default `uuid` | `abac_tag_key` (Terraform), `ABAC_TAG_KEY` (Lambda env) | `deploy/regional/variables.tf:L270-L274`, `lambda/create-investigation/handler.py:L89` |
| **Required groups** | Lambda-side list; the caller must hold at least one in `groups` or `realm_access.roles` | `required_groups`, `REQUIRED_GROUPS` | `lambda/create-investigation/handler.py:L88`, `lambda/create-investigation/handler.py:L217-L224` |
| **Required OIDC role** | IAM-side value required in the STS request tag `roles` | `required_oidc_role`; distinct from *required groups* even when both name the same string | `deploy/account/modules/shared-iam/oidc.tf:L45-L47` |
| **Role** — **two meanings** | (a) an AWS IAM role; (b) a realm role / group claim value in the token | The taxonomy also separates TA catalog roles | (a) `deploy/account/modules/shared-iam/oidc.tf:L19-L21`; (b) `lambda/create-investigation/handler.py:L222-L224` |
| **IAM role session** | Temporary credentials from `AssumeRoleWithWebIdentity`; not the Boundary session and not a shell | "STS session" | `internal/aws/sts.go:L32-L37`, `internal/aws/sts.go:L62-L67` |
| **Session** — **two meanings** | (a) Boundary session = one ECS task (session ID = task ID); (b) STS role session name | Legacy CLI verb "task"; `session start`/`session stop` are rejected with migration guidance | (a) `internal/cmd/start_session.go:L99-L100`; (b) `internal/cmd/cli.go:L118`; legacy `internal/cmd/cli.go:L358-L366` |
| **Invoker role** | IAM role assumed to call `lambda:InvokeFunction` on the create-investigation Lambda | `lambda-invoker`, `invoker_role_arn` | `deploy/account/modules/shared-iam/lambda-invoker.tf:L9-L11` |
| **SRE role** | Single shared IAM role assumed for ECS/EFS/SSM calls | `sre-shared`, `SHARED_ROLE_ARN`, `sre_role_arn`, "shared role" | `deploy/account/modules/shared-iam/oidc.tf:L19-L21`, `lambda/create-investigation/handler.py:L284` |
| **Profile** | Named set of saved deployment settings; holds no tokens or credentials and no ROSA cluster | "deployment profile", "named profile" | `internal/config/profiles.go:L16-L33` |
| **Active profile** | `active_profile` in `config.yaml`; used when `--profile` is absent | — | `internal/config/profiles.go:L156-L171` |
| **Profile catalog** | Version-1 YAML document of profiles fetched from an explicit HTTPS URL | "catalog" (not the Trusted Actions catalog) | `internal/config/catalog.go:L93-L118` |
| **Managed profile** | Local profile tracked to a catalog by two SHA-256 digests (source URL, last imported profile) | `managed_profiles` | `internal/config/catalog.go:L30-L35` |
| **Config discovery** | Lambda action `get_config`, answered before any token handling | `get_config`, "auto-discover" | `lambda/create-investigation/handler.py:L126-L127` |
| **Holder** | `sub` attached to the investigation through an active ECS Exec shell, observed from SSM sessions, not from the task's creator tag | `holder_sub` | `lambda/create-investigation/close_requests.py:L342`, `tests/unit/test_close_authorization_contract.py:L18-L22` |

## 3. Actors and principals

| Actor | Identity / credential it acts with | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| Operator (SRE) at the CLI | OIDC ID token from the profile's issuer and client | Browser authorization-code + PKCE (default) or device authorization grant | Until JWT `exp`; reused from cache until `exp − 30 s`. Issuer-set lifetime is **UNVERIFIED** from source | `internal/auth/oidc.go:L76-L102`, `internal/auth/token.go:L20` |
| CLI as invoker | STS session of `<prefix>-lambda-invoker`, session name `rosa-boundary-invoker` (or `rosa-boundary-config-init`) | `AssumeRoleWithWebIdentity`, anonymous STS client | Requested 900 s | `internal/cmd/cli.go:L120-L123`, `internal/cmd/root.go:L101-L104`, `internal/cmd/config_commands.go:L173` |
| CLI as SRE | STS session of `<prefix>-sre-shared`, session name `rosa-boundary-session` or `rosa-boundary-<sanitized owner>` | Same call | Requested 3600 s | `internal/cmd/cli.go:L117-L119`, `internal/cmd/start_session.go:L127-L130`, `internal/cmd/start_session.go:L148` |
| `session-manager-plugin` child/exec | The SRE-role STS credentials injected as `AWS_*` environment variables; ambient AWS credential sources are stripped | Passed by the CLI | Fixed at launch; not refreshed | `internal/aws/session.go:L181-L211`, `internal/aws/session.go:L58-L64` |
| create-investigation Lambda | Execution role `<prefix>-create-investigation-lambda` | Lambda service trust | Service-managed | `deploy/account/modules/shared-iam/lambda-create-investigation.tf:L2-L9`, `deploy/regional/lambda-create-investigation.tf:L82` |
| Audit operator | Ambient AWS credentials from the default chain; no Boundary sign-in, no role assumed by the CLI | Outside the repository (docs name a `rosa-boundary-audit-reader` IAM role; not defined in any Terraform here) | External | `internal/cmd/audit.go:L39`, `internal/cmd/audit.go:L88`, `internal/cmd/cli.go:L99-L101` |
| GitHub Actions publisher workflow | STS session of `<prefix>-publisher-<key>` | GitHub OIDC token, `aud = sts.amazonaws.com`, exact `sub` | Role ceiling `content_publisher_session_duration` (default 3600 s) | `deploy/account/modules/shared-iam/content-publishing.tf:L38-L58`, `deploy/account/variables.tf:L189-L193` |
| External metrics collector | STS session of `<prefix>-metrics-read` (optional) | `sts:AssumeRole` from allowlisted role ARNs | Ceiling `metrics_read_session_duration` (default 3600 s) | `deploy/account/modules/shared-iam/metrics-read.tf:L18-L31` |
| AWS services | Service-trusted roles (ECS tasks, Lambda, S3, Bedrock, EFS/S3 Files) | Service principals | Service-managed | see section 8.2 |
| Profile-catalog host | Optional bearer token read from stdin, sent only to the catalog URL, not saved | `--token-stdin` | Per invocation | `internal/cmd/config_sync.go:L33-L41`, `internal/config/catalog.go:L64-L66` |

## 4. Entities and identifiers

| Entity / identifier | Format / pattern | Minted by | Consumed by | Cardinality and relationships | Cite |
|---|---|---|---|---|---|
| IAM OIDC provider (primary) | `url = keycloak_issuer_url`; one audience `oidc_client_id` (default `rosa-boundary-sre`); one thumbprint | `deploy/account` | Trust policies of `sre-shared` and `lambda-invoker`; regional root looks it up by URL | Exactly one per account root | `deploy/account/oidc.tf:L2-L11`, `deploy/account/variables.tf:L254-L257`, `deploy/regional/account-iam.tf:L45-L47` |
| IAM OIDC providers (stage, prod) | Optional; created when `stage_keycloak_issuer_url` / `prod_keycloak_issuer_url` ≠ `""`; client ID and thumbprint then required | `deploy/account` | Extra trust statements; extra Lambda verifiers | 0..1 each; up to three issuers per deployment | `deploy/account/oidc.tf:L13-L51` |
| GitHub Actions OIDC provider | Issuer `https://token.actions.githubusercontent.com`, audience fixed `sts.amazonaws.com`, no pinned thumbprint; created, referenced or adopted | `deploy/account` (mode by `create_github_actions_oidc_provider`, default `true`) | Publisher role trust | One per account (AWS limit stated in comment) | `deploy/account/github-oidc.tf:L21-L40`, `deploy/account/github-oidc.tf:L48-L63` |
| Issuer URL | `<keycloak_url>/realms/<realm>`; Terraform splits `keycloak_issuer_url` by regex into `KEYCLOAK_URL` and `KEYCLOAK_REALM` | Config | CLI endpoints, cache scoping, Lambda verifier | CLI defaults: realm `EmployeeIDP`, client `rosa-boundary-sre` | `internal/auth/oidc.go:L133-L135`, `deploy/regional/lambda-create-investigation.tf:L35-L37`, `internal/config/profiles.go:L336-L338` |
| OIDC endpoints used | `/protocol/openid-connect/auth`, `/token`, `/auth/device` (CLI); `/protocol/openid-connect/certs` (Lambda JWKS) | — | CLI, Lambda | Keycloak-shaped paths are hard-coded | `internal/auth/oidc.go:L134-L135`, `internal/auth/device.go:L48`, `internal/auth/device.go:L58`, `lambda/create-investigation/handler.py:L493` |
| Claim `sub` | Non-blank string | Issuer | Lambda (required), task tag `oidc_sub`, access-point tag `oidc_sub`, close records, CLI ownership checks | One per token; the CLI's and Lambda's person key | `lambda/create-investigation/handler.py:L211-L213`, `internal/cmd/close_investigation.go:L581-L597` |
| Claim `aud` | Must equal the client ID of the matched issuer | Issuer | STS trust condition `<provider-domain>:aud`; Lambda verifier `audience` | — | `deploy/account/modules/shared-iam/oidc.tf:L39-L41`, `lambda/create-investigation/handler.py:L492` |
| Claims `groups` / `realm_access.roles` | List of strings; flat `groups` used if non-empty, else `realm_access.roles` | Issuer | Lambda group check | Caller needs ≥ 1 of `REQUIRED_GROUPS` | `lambda/create-investigation/handler.py:L219-L224`, `lambda/create-investigation/handler.py:L254-L260` |
| Claim `https://aws.amazon.com/tags` | Object with `principal_tags` (map key → list of strings) and `transitive_tag_keys` (list) | Issuer | STS (session tags; not in repo code), Lambda (ABAC value), CLI (diagnostic only) | Lambda requires exactly one non-blank value under `principal_tags[ABAC_TAG_KEY]` | `internal/aws/sts.go:L144-L147`, `lambda/create-investigation/handler.py:L230-L249` |
| `principal_tags.uuid` | For the IAM allowlist: lowercase UUID regex `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`; Lambda additionally parses it as a UUID for the optional `ActorUUID` log property | Issuer | IAM `aws:RequestTag/uuid`, `aws:PrincipalTag/uuid`; Lambda | "the corporate UUID, not OIDC sub" (source comment) | `deploy/account/modules/shared-iam/variables.tf:L21-L27`, `lambda/create-investigation/handler.py:L270-L279` |
| `principal_tags.roles` | String value compared to `required_oidc_role` (default `ai-sd-sre`) | Issuer | IAM `aws:RequestTag/roles` | Tag key constant `roles` in the CLI | `deploy/account/variables.tf:L211-L214`, `internal/aws/sts.go:L22` |
| Claims `email`, `preferred_username` | Strings; `username = preferred_username`, falling back to `email`, falling back to `"unknown"` | Issuer | Display, access-point tag `username`, response `owner`, logs | Not used as an identity key unless `ABAC_TAG_KEY == "username"` and the tag is absent | `lambda/create-investigation/handler.py:L214-L215`, `lambda/create-investigation/handler.py:L244-L245` |
| IAM role names | `<role_name_prefix>-<suffix>`; prefix defaults to `<project>-<stage>`; prefix ≤ 36 chars | `deploy/account` | Regional root looks each up by name | See section 8.2 | `deploy/account/main.tf:L36-L38`, `deploy/account/variables.tf:L107-L115`, `deploy/regional/account-iam.tf:L3-L33` |
| Derived invoker role ARN (CLI) | `arn:aws:iam::<account>:role/<project>-<environment>-lambda-invoker` (partition `aws` and the default prefix are hard-coded) | CLI `config init` auto-discovery | First STS call of discovery | Matches Terraform only when `role_name_prefix` is the default | `internal/cmd/prompt.go:L102-L105`, `internal/cmd/configure_test.go:L371-L380` |
| Derived Lambda name (CLI) | `<project>-<environment>-create-investigation` | CLI | Discovery invoke | Equals Terraform `function_name` | `internal/cmd/prompt.go:L107-L110`, `deploy/regional/lambda-create-investigation.tf:L80` |
| STS role session name | `rosa-boundary-invoker`, `rosa-boundary-session`, `rosa-boundary-config-init`, `rosa-boundary-sre`, or `rosa-boundary-` + owner with chars outside `[A-Za-z0-9-_.@]` replaced by `-`, owner part truncated to 64 | CLI | STS | Fixed strings except the `session create` second assumption | `internal/cmd/cli.go:L118-L122`, `internal/cmd/config_commands.go:L173`, `internal/cmd/start_session.go:L127-L130`, `internal/cmd/start_session.go:L459-L477` |
| Profile name | `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` | Operator or catalog | `--profile`, `active_profile` | Unique key in `profiles` map | `internal/config/profiles.go:L42`, `internal/cmd/config_commands.go:L22` |
| Profile file | `${XDG_CONFIG_HOME:-$HOME/.config}/rosa-boundary/config.yaml`; dir `0700`, file `0600`; keys `active_profile`, `profiles`, `managed_profiles` | CLI | CLI | One file; one document; must be a regular file (symlink refused) | `internal/config/config.go:L29-L43`, `internal/config/profiles.go:L44-L50`, `internal/config/profiles.go:L79-L81`, `internal/config/profiles.go:L265` |
| Profile fields | `account_id`, `environment`, `project`, `aws_region`, `keycloak_url`, `keycloak_realm`, `ocm_url`, `oidc_client_id`, `oidc_use_device_code` (YAML bool), `lambda_function_name`, `invoker_role_arn`, `sre_role_arn`, `ecs_cluster_name`, `efs_filesystem_id` | — | — | Unknown fields rejected on read | `internal/config/profiles.go:L18-L33`, `internal/config/profiles.go:L113-L118` |
| Token cache file | `${XDG_CACHE_HOME:-$HOME/.cache}/rosa-boundary/token-cache`; JSON `{issuer, client_id, token}`; dir `0700`, file `0600` | CLI | CLI | One file, one token: a different issuer or client overwrites or ignores it | `internal/auth/token.go:L17`, `internal/auth/token.go:L36-L40`, `internal/auth/token.go:L114-L136`, `internal/config/config.go:L47-L61` |
| Catalog URL | HTTPS, non-empty host, no userinfo, no query, no fragment, path not ending in `/`; redirects not followed; body ≤ 1 MiB | Operator | `config sync-profiles` | Source identity = SHA-256 of the URL string | `internal/config/catalog.go:L43-L49`, `internal/config/catalog.go:L57-L59`, `internal/config/catalog.go:L67-L70`, `internal/config/catalog.go:L83-L90` |
| Catalog profile validation | account `^[0-9]{12}$`; region `^[a-z]{2}(?:-[a-z]+)+-[0-9]+$`; filesystem `^fs-[0-9a-f]+$`; both role ARNs must be in `account_id`; `keycloak_url` HTTPS with path `^(?:/[a-zA-Z0-9_-]+)*/?$`; `ocm_url` empty or one of three canonical URLs | — | — | All fields but `ocm_url`, `oidc_use_device_code` required | `internal/config/catalog.go:L22-L28`, `internal/config/catalog.go:L153-L183` |
| Callback listener | `127.0.0.1:8400`, path `/callback`; default redirect URI `http://localhost:8400/callback` | CLI | Issuer redirect | One per browser sign-in | `internal/auth/callback.go:L12`, `internal/auth/callback.go:L84-L88`, `internal/auth/oidc.go:L128-L131` |
| Lambda event shape | `{"headers": {"x-oidc-token": <ID token>}, "body": "<JSON string>"}`; `get_config` sends empty headers | CLI | Handler | — | `internal/lambda/client.go:L181-L184`, `internal/lambda/client.go:L287`, `internal/lambda/client.go:L427` |
| Close action names | `close_session`, `request_close`, `close_status`, `register_auto_close`, `cancel_auto_close` | Constant | Handler dispatch | Any other `action` value except `get_config` → 400 | `lambda/create-investigation/close_requests.py:L97`, `lambda/create-investigation/handler.py:L141-L142` |

## 5. States and transitions

### 5.1 ID token (CLI view)

| State | Transition | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| absent → cached | Acquire and save | Any authenticated command, `login`, `config init` auto-discovery | CLI | Token parses, `exp > now + 30 s`; a save failure only warns | `internal/auth/oidc.go:L93-L101` |
| cached → reused | Cache hit | Authenticated command without `--force` | CLI | Cache entry's `issuer` and `client_id` equal the profile's; `now < exp − 30 s` | `internal/auth/token.go:L64-L73`, `internal/auth/token.go:L90-L102` |
| cached → ignored | Scope mismatch or legacy unscoped file | Different profile issuer/client | CLI | Returns empty; file left in place until the next save overwrites it | `internal/auth/token.go:L66-L73` |
| cached → removed | Unparseable JWT in cache | Read | CLI | File deleted | `internal/auth/token.go:L78-L88` |
| cached → expired (not removed) | `now ≥ exp − 30 s` | Read | CLI | Returns empty; new sign-in follows | `internal/auth/token.go:L90-L95` |
| cached → cleared → re-acquired | STS rejects the cached token | `isAuthError` true, token came from cache, not forced | CLI | Error text contains `ExpiredToken`, `InvalidClientTokenId`, or `InvalidIdentityToken` without `claim`/`principal`/`tag`; one retry | `internal/cmd/root.go:L121-L138`, `internal/cmd/root.go:L149-L164` |
| any → replaced | `login --force`; `config init` auto-discovery always forces | Operator | CLI | — | `internal/cmd/config_commands.go:L344`, `internal/cmd/config_commands.go:L168` |

### 5.2 Token as seen by the Lambda (stateless per invocation)

| Outcome | Guard | Status | Cite |
|---|---|---|---|
| accepted | RS256 signature from the JWKS of a configured issuer, matching `iss`/`aud`, required `sub`, zero clock skew | continues | `lambda/create-investigation/handler.py:L491-L496` |
| rejected | `InvalidTokenError` or `JWKSFetchError` (logged without detail) | 401 `Invalid or expired token` | `lambda/create-investigation/handler.py:L499-L507`, `lambda/create-investigation/handler.py:L204-L208` |

Test evidence of the rejected set: untrusted issuer, wrong audience, `exp` in the past, future `nbf`, missing `exp`, missing or blank `sub`, `RS512`, unknown `kid`, right `kid` signed by another provider `lambda/create-investigation/test_handler.py:L130-L148`.

### 5.3 STS credentials

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| none → issued | `AssumeRoleWithWebIdentity` | Command pre-run, `session create` step 2, close-service construction, OCM renewal, `config init` | `900 ≤ DurationSeconds ≤ 3600` checked client-side before the call | `internal/aws/sts.go:L48-L53`, `internal/aws/sts.go:L62-L67` |
| issued → expired | Wall clock passes `Expiration` | — | No CLI timer; close-service and OCM-renewal paths compare expiry before reuse | `internal/cmd/close_investigation.go:L176-L181`, `internal/cmd/credentials_renewal.go:L207-L227` |
| expired → re-issued | Re-assume | Close service `refreshIfExpired`; `renewalAWS.credentials` | OCM renewal additionally requires the new token's `sub` to equal the original | `internal/cmd/close_investigation.go:L186-L201`, `internal/cmd/credentials_renewal.go:L229-L248` |

### 5.4 Profile and catalog tracking

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| no profile → saved | `config init` | Operator | Name valid; not existing unless `--overwrite` (+ typed `yes` or `--yes`); role ARNs in `account_id` | `internal/cmd/config_commands.go:L93-L109`, `internal/cmd/config_commands.go:L218-L226` |
| saved → active | First profile added, `--use`, or `config use-profile` | Operator | Profile exists | `internal/config/profiles.go:L186-L188`, `internal/cmd/config_commands.go:L285-L294` |
| absent → managed | `config sync-profiles` | Operator | New names need no approval | `internal/config/catalog.go:L205-L215`, `internal/config/catalog.go:L241-L249` |
| managed, unchanged → updated | Sync from the same URL | Operator | Tracked source digest equals this URL's; local digest equals baseline; no account or issuer change | `internal/config/catalog.go:L211-L233` |
| any existing → overwritten | Sync with `--overwrite` | Operator | Approval reasons: `unmanaged local profile`, `managed by another catalog URL`, `locally modified profile`, `deployment identity change`; any unapproved reason blocks the whole save | `internal/config/catalog.go:L216-L232`, `internal/cmd/config_sync.go:L59`, `internal/cmd/config_sync.go:L83-L85` |

Sync never selects an active profile and never removes one `internal/config/catalog.go:L240-L241`.

## 6. Data-flow traces

### T1 — `rosa-boundary login` (browser PKCE, default)

1. Pre-run returns before any role assumption for `login` `internal/cmd/cli.go:L99-L101`.
2. `runLogin` resolves the profile (flag `--use-device-code` only), requires `keycloak_url` `internal/cmd/config_commands.go:L324-L336`.
3. `GetTokenWithOptions` returns the cached token unless `--force` `internal/auth/oidc.go:L77-L82`.
4. CLI generates a 32-byte verifier, S256 challenge and 16-byte `state` `internal/auth/oidc.go:L185-L204`.
5. CLI starts the listener on `127.0.0.1:8400` with a 120 s deadline, then opens the browser (`open` / `xdg-open` / `rundll32`); on failure it prints the URL `internal/auth/oidc.go:L143-L161`, `internal/auth/oidc.go:L264-L277`.
6. Authorization request parameters: `client_id`, `response_type=code`, `redirect_uri`, `scope=openid profile email`, `state`, `code_challenge`, `code_challenge_method=S256` `internal/auth/oidc.go:L207-L218`.
7. Callback handler rejects an `error` parameter, a missing `code`, or a `state` mismatch `internal/auth/callback.go:L56-L78`.
8. CLI posts `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier` to the token endpoint (30 s HTTP timeout, no client secret) and takes `id_token` only `internal/auth/oidc.go:L221-L261`.
9. CLI rejects a token that does not parse or expires within 30 s, then writes the scoped cache entry `internal/auth/oidc.go:L93-L101`.
10. Output: nothing on success in text mode; JSON `{"profile", "authenticated": true}`; the token is not printed `internal/cmd/config_commands.go:L348-L351`.

### T2 — Device authorization flow

1. Selected when the resolved `OIDCUseDeviceCode` is true `internal/auth/oidc.go:L85-L86`.
2. POST `client_id`, `scope=openid profile email`, `code_challenge`, `code_challenge_method=S256` to `<issuer>/protocol/openid-connect/auth/device` `internal/auth/device.go:L48-L58`.
3. Response must have `device_code`, `user_code` (≤ 128 chars), `0 < expires_in ≤ 3600`, an `http`/`https` `verification_uri` (≤ 2048 chars) that does not contain the device code, and no control characters `internal/auth/device.go:L65-L75`.
4. Challenge line (URL and user code) goes to stderr `internal/auth/device.go:L76-L78`, `internal/auth/oidc.go:L104-L110`.
5. Poll the token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`, `client_id`, `code_verifier`; interval from the response (default 5 s; must not exceed `expires_in`); `slow_down` adds 5 s; `access_denied`, `expired_token` and anything else end the flow `internal/auth/device.go:L79-L123`.
6. Same expiry check and cache write as T1 step 9.

### T3 — Profile resolution (every authenticated command)

1. Profile selection: `--profile`, else `active_profile`; environment variables cannot select a profile `internal/config/profiles.go:L154-L171`.
2. Per key: explicit flag → `ROSA_BOUNDARY_<KEY>` environment variable → saved value → default `internal/config/profiles.go:L298-L309`.
3. Defaults: `environment=prod`, `project=rosa-boundary`, `keycloak_realm=EmployeeIDP`, `oidc_client_id=rosa-boundary-sre`; no default for account, region, issuer URL, role ARNs, ECS cluster, filesystem `internal/config/profiles.go:L330-L345`.
4. `oidc_use_device_code`: flag → `ROSA_BOUNDARY_OIDC_USE_DEVICE_CODE` → saved → `false` `internal/config/profiles.go:L315-L329`.
5. Required settings checked before sign-in; both role ARNs must match `^arn:aws[a-z-]*:iam::([0-9]{12}):role/.+$` with the profile's `account_id` `internal/cmd/cli.go:L147-L152`, `internal/cmd/cli.go:L166-L180`.

### T4 — `config init` with auto-discovery (default `--auto-discover=true`)

1. Seed values from flags or prompts; issuer default `https://auth.redhat.com/auth`, realm `EmployeeIDP`, client `rosa-boundary-sre`; an existing profile or environment is not inherited `internal/cmd/config_commands.go:L110-L125`, `internal/cmd/configure_test.go:L19`.
2. Device flow only when `--use-device-code=true` was explicitly passed; the preference is saved `internal/cmd/auth_options.go:L43-L48`, `internal/cmd/config_commands.go:L161-L162`.
3. Forced fresh sign-in `internal/cmd/config_commands.go:L164-L171`.
4. Assume the derived invoker role with session name `rosa-boundary-config-init`, 900 s `internal/cmd/config_commands.go:L172-L176`.
5. Invoke the derived Lambda with `{"action":"get_config"}` and no token header `internal/cmd/config_commands.go:L177-L180`, `internal/lambda/client.go:L420-L438`.
6. If the response's region, issuer URL, realm or client ID is non-empty and differs from the seed, fail `internal/cmd/config_commands.go:L235-L247`; test `internal/cmd/cli_test.go:L563`.
7. Copy discovered Lambda name, invoker and SRE role ARNs, ECS cluster and filesystem; require the last three `internal/cmd/config_commands.go:L184-L216`.
8. Check role accounts, add and save the profile `internal/cmd/config_commands.go:L218-L226`.

With `--auto-discover=false` no sign-in and no AWS call occur; all of issuer, Lambda name, role ARNs, cluster and filesystem must be supplied `internal/cmd/config_commands.go:L126-L137`.

### T5 — `config sync-profiles`

1. `--url` required; `--profile` rejected `internal/cmd/config_sync.go:L26-L32`.
2. Optional bearer from stdin: ≤ 8192 bytes, pattern `^[a-zA-Z0-9._~+/-]+=*$` `internal/cmd/config_sync.go:L14`, `internal/cmd/config_sync.go:L33-L41`.
3. GET without following redirects, 30 s timeout, 200 only, ≤ 1 MiB `internal/config/catalog.go:L60-L85`.
4. Decode: one YAML mapping with exactly `version: 1` and non-empty `profiles`; strict field types; unknown or duplicate fields rejected; each profile validated `internal/config/catalog.go:L93-L151`.
5. Plan, print, block or save as in section 5.4 `internal/cmd/config_sync.go:L50-L93`.
6. No Boundary sign-in and no AWS call happen in this command (it is under `config`) `internal/cmd/cli.go:L99-L101`.

### T6 — Role selection in the command pre-run

| Command | Role assumed in pre-run | Session name | Duration | Extra required settings | Cite |
|---|---|---|---|---|---|
| `investigation create`, `session create`, `investigation close --status` | invoker | `rosa-boundary-invoker` | 900 s | `invoker_role_arn`, `lambda_function_name` (+ `ecs_cluster_name` for `session create`) | `internal/cmd/cli.go:L120-L126` |
| every other authenticated command (`session list/join/upload/close/credentials`, `investigation list`, `investigation close`) | SRE | `rosa-boundary-session` | 3600 s | `sre_role_arn`; `efs_filesystem_id` for `investigation list` and `investigation close`, else `ecs_cluster_name`; invoker settings also for `session join --auto-close` and non-dry-run `investigation close` | `internal/cmd/cli.go:L127-L146` |
| `config *`, `login`, `audit *`, `version`, help, completion | none | — | — | — | `internal/cmd/cli.go:L61-L63`, `internal/cmd/cli.go:L99-L101` |

The pre-run stores `{Config, IDToken, Credentials}` in a process-global `internal/cmd/cli.go:L156-L163`, `internal/cmd/root.go:L25-L30`.

### T7 — `AssumeRoleWithWebIdentity` (both roles)

1. CLI builds an STS client with anonymous credentials in the profile region `internal/aws/sts.go:L55-L60`.
2. Inputs: `RoleArn`, `RoleSessionName`, `WebIdentityToken` = ID token, `DurationSeconds` `internal/aws/sts.go:L62-L67`.
3. The CLI passes no session tags; tags come from the token's `https://aws.amazon.com/tags` claim, processed by STS (**UNVERIFIED** from source: STS behaviour; the trust policy's `sts:TagSession` and `aws:RequestTag/*` conditions are what the repository declares) `internal/aws/sts.go:L42-L47`, `deploy/account/modules/shared-iam/oidc.tf:L31-L48`.
4. STS evaluates the trust statement for the token's provider: `<provider-domain>:aud` equals the client ID; when enabled, `aws:RequestTag/uuid` in `allowed_uuids`; when enabled, `aws:RequestTag/roles` equals `required_oidc_role` `deploy/account/modules/shared-iam/oidc.tf:L37-L49`.
5. On an `InvalidParameterValue` whose message contains "transitive tag key" and "must be included", and only if the token lists `roles` in `transitive_tag_keys` but not in `principal_tags`, the CLI substitutes a "missing the required ROSA Boundary role claim" message; every other error passes through `internal/aws/sts.go:L109-L132`, `internal/aws/sts.go:L137-L140`, `internal/aws/sts.go:L152-L160`.
6. Output: access key, secret, session token, expiry; empty values are an error `internal/aws/sts.go:L77-L95`.

### T8 — SigV4 Lambda invocation with the ID token

1. CLI builds a Lambda SDK client with the invoker-role credentials `internal/lambda/client.go:L226-L233`.
2. `Invoke` on the configured function name with payload `{"headers":{"x-oidc-token": <ID token>},"body": "<request JSON>"}`; the SDK signs the request (SigV4); the Function URL is not used `internal/lambda/client.go:L238-L251`, `internal/lambda/client.go:L287`.
3. IAM authorizes `lambda:InvokeFunction` on that one function ARN `deploy/regional/iam.tf:L285-L293`.
4. A non-200 `statusCode` in the handler's reply becomes a `ResponseError` carrying the handler's `error` text `internal/lambda/client.go:L267-L275`.

### T9 — Lambda front door (order of checks, every invocation)

| # | Check | Failure | Cite |
|---|---|---|---|
| 1 | Body parses as a JSON object | 400 | `lambda/create-investigation/handler.py:L118-L124` |
| 2 | `action == "get_config"` → return config; no token read, no verifier built | — | `lambda/create-investigation/handler.py:L126-L127` |
| 3 | Token present: header `x-oidc-token`, else `Authorization: Bearer …` | 401 | `lambda/create-investigation/handler.py:L131-L139` |
| 4 | `action`, if present, is one of the five close actions | 400 `Unsupported action` | `lambda/create-investigation/handler.py:L141-L142` |
| 5 | Required environment set (`KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`, `ECS_CLUSTER`, `TASK_DEFINITION`, `SUBNETS`, `SECURITY_GROUP`, `EFS_FILESYSTEM_ID`, `SHARED_ROLE_ARN`) | 500 | `lambda/create-investigation/handler.py:L147-L162` |
| 6 | `REQUIRED_GROUPS` non-empty | 500 | `lambda/create-investigation/handler.py:L164-L166` |
| 7 | `investigation_id` and `cluster_id` present | 400 | `lambda/create-investigation/handler.py:L168-L174` |
| 8 | `task_timeout` range (create only; owned by domain 02) | 400 | `lambda/create-investigation/handler.py:L178-L192` |
| 9 | Both identifiers match `^[a-zA-Z0-9][a-zA-Z0-9_-]*$`, length 1–64 | 400 | `lambda/create-investigation/handler.py:L195-L200`, `lambda/create-investigation/handler.py:L465-L477` |
| 10 | Token verifies (section 5.2) | 401 | `lambda/create-investigation/handler.py:L204-L208` |
| 11 | `sub` is a non-blank string | 401 `Missing OIDC subject` | `lambda/create-investigation/handler.py:L211-L213` |
| 12 | Exactly one non-blank string under `principal_tags[ABAC_TAG_KEY]`; only when `ABAC_TAG_KEY == "username"` and the tag is absent does `preferred_username` substitute | 403 `Missing required ABAC claim: <key>` | `lambda/create-investigation/handler.py:L230-L249` |
| 13 | At least one of `REQUIRED_GROUPS` in the caller's groups | 403; the body echoes the caller's `groups` list | `lambda/create-investigation/handler.py:L254-L260` |
| 14 | Close action → `handle_close_action(action, body, sub, username)`; else create | — | `lambda/create-investigation/handler.py:L266-L268` |

Checks 12 and 13 run for close actions too, including `close_status` `lambda/create-investigation/handler.py:L264-L268`; test for the group check on `close_session` `lambda/create-investigation/test_handler.py:L333-L340`.

**Verifier construction.** One verifier per distinct `(issuer, client)` pair with a non-empty issuer: primary `KEYCLOAK_URL/realms/KEYCLOAK_REALM` + `KEYCLOAK_CLIENT_ID`, then the stage pair, then the prod pair; combined with `JWTVerifier.any_of`; cached for the life of the warm container by `lru_cache(maxsize=1)` `lambda/create-investigation/handler.py:L482-L496`. How `any_of` selects a verifier, and JWKS caching and refresh, are inside the Powertools layer (**UNVERIFIED** from repository source); tests show a token from an untrusted issuer is rejected without a JWKS fetch, one JWKS fetch per issuer is reused across validations, and a token with an unknown `kid` causes no refetch at first but does once the test clock has advanced 301 s `lambda/create-investigation/test_handler.py:L87-L94`, `lambda/create-investigation/test_handler.py:L192-L215`.

### T10 — Per-action authorization of the close actions (identity = validated `sub`)

| Action | Authorization rule beyond the front door | Failure | Cite |
|---|---|---|---|
| `close_session` | `sub` present; task belongs to the named investigation (task ID, `startedBy`, `cluster_id`, `investigation_id`, `access_point_id` tags, non-empty `oidc_sub`); task `RUNNING`; `createdAt + (task_timeout or 8 h)` has passed; no attached shell and complete shell evidence. No comparison between requester and session creator. The Lambda role then calls `ecs:StopTask` with reason `Idle session close requested by <sub>` | 403 / 400 / 409 | `lambda/create-investigation/close_requests.py:L515-L556` |
| `request_close` | Observed state `active` (a shell attached) → 409 regardless of requester; otherwise `authorize_close(observation, sub, explicit = trigger == "cli_close")`; `trigger` is a body field defaulting to `cli_close` | 409 (active, unknown), 403 | `lambda/create-investigation/close_requests.py:L559-L580` |
| `register_auto_close` | `authorize_close(observation, sub)` (not explicit): idle → allowed; active → only the holder | 409 (unknown), 403 `not_holder` | `lambda/create-investigation/close_requests.py:L663-L682` |
| `cancel_auto_close` | Only the `requester_sub` stored in the intent | 403 | `lambda/create-investigation/close_requests.py:L713-L727` |
| `close_status` | None beyond the front door | 503 on read failure | `lambda/create-investigation/close_requests.py:L735-L753` |

`authorize_close` matrix: state not `active`/`idle` → deny (`unknown`); empty `sub` → deny; `idle` → allow any; `sub == holder_sub` → allow; `explicit` → allow (`authorized_sre`); else deny (`not_holder`) `lambda/create-investigation/close_requests.py:L333-L346`. The investigation creator has no special standing `tests/unit/test_close_authorization_contract.py:L395-L398`. The same matrix is evaluated again by the reaper before it mutates anything (owned by domain 03) `tests/unit/test_close_authorization_contract.py:L1-L7`.

### T11 — `session create` (two role assumptions)

1. Pre-run: ID token + invoker credentials (T6, T7).
2. Lambda create call with the ID token (T8, T9) `internal/cmd/start_session.go:L82-L95`.
3. SRE role ARN = profile `sre_role_arn`, else the Lambda's `role_arn`; must be in the profile's account `internal/cmd/start_session.go:L108-L118`.
4. Session name `rosa-boundary-<sanitized Lambda owner>` (fallback `rosa-boundary-sre`) `internal/cmd/start_session.go:L127-L130`.
5. `assumeRoleWithRetryOptions` again for the SRE role, 3600 s; it reuses the cached ID token if still valid, otherwise starts a new sign-in `internal/cmd/start_session.go:L142-L151`, `internal/cmd/root.go:L108-L119`.
6. Subsequent ECS/SSM calls use the SRE credentials `internal/cmd/start_session.go:L154-L160`.

### T12 — `session join` and `session close` (per-person decisions in the CLI)

1. `session join`: the CLI decodes `sub` from the ID token STS already accepted and refuses unless it equals the task's `oidc_sub` tag; IAM separately enforces the ABAC tag on `ecs:ExecuteCommand` `internal/cmd/join_session.go:L77-L83`, `internal/cmd/join_session.go:L117-L125`.
2. `session close <id>`: if the task's `oidc_sub` equals the caller's `sub`, the CLI calls `ecs:StopTask` directly with the SRE role; otherwise it calls the Lambda action `close_session` through a freshly assumed invoker role `internal/cmd/stop_session.go:L91-L113`; test `internal/cmd/stop_session_test.go:L63`.
3. `CloseIdleSession` first calls `get_config` and requires `supports_close_session: true` `internal/lambda/client.go:L350-L366`, `lambda/create-investigation/handler.py:L1082`.
4. `session close --all` and credential-session discovery filter tasks by `oidc_sub == sub` in the CLI `internal/cmd/close_all_sessions.go:L51`, `internal/aws/ecs.go:L187-L192`.

### T13 — Mid-workflow credential expiry

| Situation | Behaviour in source | Cite |
|---|---|---|
| Cached ID token within 30 s of `exp` at the next token use | Treated as absent; a new sign-in runs in the selected flow | `internal/auth/token.go:L90-L95` |
| STS rejects a cached token | One forced re-login and retry | `internal/cmd/root.go:L121-L138` |
| Attached shell outlives the SRE credentials | The plugin holds the credentials it was started with; nothing in the CLI replaces them or ends the shell at expiry | `internal/aws/session.go:L58-L64`, `internal/aws/session.go:L181-L211` |
| Close-service call after a long shell | The close service is built late; its deadline is the earlier of STS expiry and `exp − 30 s`; when passed, the invoker role is assumed again (possibly with a new sign-in) | `internal/cmd/session_close_hook.go:L31-L35`, `internal/cmd/close_investigation.go:L203-L214`, `internal/cmd/close_investigation.go:L176-L181` |
| `investigation close --wait` | Never re-authenticates; stops at the outcome, 30 minutes, or the credential deadline | `internal/cmd/close_investigation.go:L45`, `internal/cmd/close_investigation.go:L321-L331`; test `internal/cmd/close_gate_test.go:L458` |
| OCM renewal helper needs a new connection | Re-assumes the SRE role when remaining lifetime ≤ 20 s + 100 s; login bounded to 3 minutes; refuses if the new `sub` differs from the original | `internal/cmd/credentials_renewal.go:L30-L31`, `internal/cmd/credentials_renewal.go:L207-L248`; test `internal/cmd/credentials_renewal_test.go:L268` |
| Command without a terminal | Whole-command deadline 5 minutes unless `--timeout` or `--auto-renew` | `internal/cmd/cli.go:L68-L86` |

## 7. Resource lifecycle

| Resource kind | Created by / when | Mutated by | Destroyed by / when | What survives | Cite |
|---|---|---|---|---|---|
| Token cache file | First successful sign-in | Each later sign-in overwrites (one slot) | STS-rejection retry (`ClearToken`); unparseable content | Expired tokens stay on disk until overwritten | `internal/auth/token.go:L114-L149`, `internal/auth/token.go:L78-L95` |
| Profile file | `config init`, `config sync-profiles` | Same, plus `config use-profile`; atomic temp-file + rename | No delete command in source | — | `internal/config/profiles.go:L245-L284` |
| STS credentials | Each assumption | — | Expiry; held in process memory and in the plugin's environment only | Not written to disk by the CLI | `internal/aws/sts.go:L186-L192`, `internal/aws/session.go:L206-L210` |
| Callback listener | Per browser sign-in | — | After the first callback or 120 s; 2 s shutdown | — | `internal/auth/callback.go:L99-L113`, `internal/auth/oidc.go:L146-L147` |
| IAM roles, OIDC providers | `deploy/account` | Regional roots attach inline policies; non-legacy regions suffix policy names with `-<region>` | Terraform | Regional root released the identities with `removed { destroy = false }` | `deploy/regional/account-iam.tf:L3-L8`, `deploy/regional/account-handoff.tf:L1-L42` |
| Lambda verifier and JWKS cache | First token validation in a container | Library-internal refresh | Container recycle | — | `lambda/create-investigation/handler.py:L482-L484` |

## 8. Junction assertions

### 8.1 Assertions

| ID | Assertion | Class | Enforced where | Test evidence |
|---|---|---|---|---|
| A-ID-1 | Only a web-identity token from a registered provider whose `aud` equals that provider's client ID can assume `sre-shared` or `lambda-invoker` | `[IAM-enforced]` | `deploy/account/modules/shared-iam/oidc.tf:L26-L50`, `deploy/account/modules/shared-iam/lambda-invoker.tf:L16-L38` | `deploy/account/tests/shared-iam.tftest.hcl:L61-L79` |
| A-ID-2 | The two human roles have identical trust policies | `[convention-only]` (two copies of the same expression) | `deploy/account/modules/shared-iam/lambda-invoker.tf:L13-L86` | Equality asserted `deploy/account/tests/shared-iam.tftest.hcl:L63` |
| A-ID-3 | When `enable_oidc_group_enforcement` (default `true`), assumption requires request tag `roles` = `required_oidc_role` (default `ai-sd-sre`) | `[IAM-enforced]` | `deploy/account/modules/shared-iam/oidc.tf:L45-L47`, `deploy/account/variables.tf:L207-L214` | `deploy/account/tests/shared-iam.tftest.hcl:L68-L72` |
| A-ID-4 | When `enable_uuid_allowlist` (default `false`), assumption requires request tag `uuid` ∈ `allowed_uuids`; an empty list with the switch on fails the plan | `[IAM-enforced]` + plan precondition | `deploy/account/modules/shared-iam/oidc.tf:L42-L44`, `deploy/account/modules/shared-iam/oidc.tf:L100-L104` | `deploy/account/tests/shared-iam.tftest.hcl:L130-L135` |
| A-ID-5 | `ecs:ExecuteCommand` on a task requires `ecs:ResourceTag/<abac_tag_key>` = `aws:PrincipalTag/<abac_tag_key>` | `[IAM-enforced]` | `deploy/regional/iam.tf:L202-L213` | `deploy/regional/tests/iam-ownership.tftest.hcl:L105-L114` |
| A-ID-6 | Direct `ecs:StopTask` by an SRE requires the same tag equality and is limited to tasks of the deployment's ECS cluster | `[IAM-enforced]` | `deploy/regional/iam.tf:L214-L222` | `deploy/regional/tests/iam-ownership.tftest.hcl:L105-L114` |
| A-ID-7 | The Lambda's `ABAC_TAG_KEY` and the IAM condition key come from the same variable `abac_tag_key` | `[convention-only]` (single variable), tested | `deploy/regional/lambda-create-investigation.tf:L52`, `deploy/regional/iam.tf:L210` | `deploy/regional/tests/iam-ownership.tftest.hcl:L323-L335` |
| A-ID-8 | The invoker role's only identity-policy permission is `lambda:InvokeFunction` on the create-investigation function | `[IAM-enforced]` | `deploy/regional/iam.tf:L285-L293` | none found for exclusivity |
| A-ID-9 | `get_config` is answered to any principal that can invoke the function, without an application token | `[code-enforced]` (ordering) | `lambda/create-investigation/handler.py:L126-L127`, `lambda/create-investigation/handler.py:L1072-L1093` | `lambda/create-investigation/test_handler.py:L3447-L3463`, `lambda/create-investigation/test_handler.py:L182-L189` |
| A-ID-10 | Every action other than `get_config` requires a verifiable ID token: RS256, trusted issuer, matching audience, unexpired, `sub` present | `[code-enforced]` | `lambda/create-investigation/handler.py:L491-L507` | `lambda/create-investigation/test_handler.py:L130-L148` |
| A-ID-11 | Every action other than `get_config` requires membership in at least one required group | `[code-enforced]` | `lambda/create-investigation/handler.py:L254-L260` | `lambda/create-investigation/test_handler.py:L151-L165`, `lambda/create-investigation/test_handler.py:L333-L340` |
| A-ID-12 | In `uuid` mode a display name is never substituted for the ABAC value; zero, blank, non-string or multiple values are refused | `[code-enforced]` | `lambda/create-investigation/handler.py:L242-L249` | `lambda/create-investigation/test_handler.py:L228-L235`, `lambda/create-investigation/test_handler.py:L218-L225` |
| A-ID-13 | Identity used by close actions comes from validated claims, not from the request body | `[code-enforced]` | `lambda/create-investigation/handler.py:L393-L394` | `internal/cmd/close_gate_test.go:L357` (client side) |
| A-ID-14 | A close request is refused while a shell is attached; when idle any authenticated group member may request close; creator status confers nothing | `[code-enforced]` | `lambda/create-investigation/close_requests.py:L572-L580`, `lambda/create-investigation/close_requests.py:L333-L346` | `tests/unit/test_close_authorization_contract.py:L395-L398`, `tests/unit/test_close_authorization_contract.py:L412` |
| A-ID-15 | Only the recorder of an auto-close intent may cancel it | `[code-enforced]` | `lambda/create-investigation/close_requests.py:L725-L727` | none found in the files read |
| A-ID-16 | `session join` is refused in the CLI unless token `sub` equals the task's `oidc_sub` | `[code-enforced]` (client-side; IAM enforces only the ABAC tag) | `internal/cmd/join_session.go:L117-L125` | none found in the files read |
| A-ID-17 | STS durations are explicit: 900 s invoker, 3600 s SRE; values outside 900–3600 are refused before the call | `[code-enforced]` | `internal/cmd/root.go:L101-L104`, `internal/aws/sts.go:L51-L53` | `internal/aws/sts_test.go:L15` |
| A-ID-18 | Role ceilings: invoker `max_session_duration = 3600`; SRE `oidc_session_duration`, validated 3600–43200, default 3600 | `[IAM-enforced]` | `deploy/account/modules/shared-iam/lambda-invoker.tf:L11`, `deploy/account/modules/shared-iam/oidc.tf:L21`, `deploy/account/modules/shared-iam/variables.tf:L13-L19` | `deploy/account/tests/shared-iam.tftest.hcl:L76` |
| A-ID-19 | A cached token is used only for the issuer and client it was saved for | `[code-enforced]` | `internal/auth/token.go:L64-L73` | `internal/auth/device_test.go:L157` |
| A-ID-20 | Role ARNs used by the CLI must belong to the profile's `account_id`, including a role ARN returned by the Lambda | `[code-enforced]` | `internal/cmd/cli.go:L150-L152`, `internal/cmd/start_session.go:L116-L118` | `internal/cmd/cli_test.go:L508` |
| A-ID-21 | Discovery cannot change the bootstrap issuer, realm, client or region | `[code-enforced]` | `internal/cmd/config_commands.go:L235-L247` | `internal/cmd/cli_test.go:L563` |
| A-ID-22 | The plugin runs with the assumed SRE credentials only; ambient `AWS_PROFILE`, key and config-file variables are removed | `[code-enforced]` | `internal/aws/session.go:L186-L210` | `internal/aws/session_test.go:L1` (file; specific test not opened) |
| A-ID-23 | Publisher roles are assumable only by a GitHub token with `aud = sts.amazonaws.com` and exact `sub = repo:<repository>:ref:refs/heads/<branch>` | `[IAM-enforced]` | `deploy/account/modules/shared-iam/content-publishing.tf:L45-L58` | not opened (`deploy/account/tests/content-publishing.tftest.hcl:L1`) |
| A-ID-24 | The Function URL requires SigV4 (`AWS_IAM`) and its resource policy names the invoker role for `lambda:InvokeFunctionUrl` | `[IAM-enforced]` | `deploy/regional/lambda-create-investigation.tf:L113-L139` | `docs/architecture/config-discovery.md:L34` points to mocked tests |
| A-ID-25 | SRE-role `elasticfilesystem:DeleteAccessPoint` is allowed only on access points tagged `ManagedBy = rosa-boundary-lambda` whose `AuditCloseVerified` equals `AuditCloseSeal`, the latter present | `[IAM-enforced]` | `deploy/regional/iam.tf:L236-L250` | not opened |
| A-ID-26 | Profiles hold no tokens or credentials | `[code-enforced]` (struct has no such field; unknown fields rejected) | `internal/config/profiles.go:L16-L33`, `internal/config/profiles.go:L113-L118` | `internal/config/profiles_test.go:L84` |
| A-ID-27 | Staging and production authenticate against Red Hat EmployeeIDP and no Boundary-owned Keycloak serves a deployed flow `[maintainer-stated 2026-11-09]` | `[documented-not-enforced]` | Workspace definitions set `keycloak_issuer_url` to the EmployeeIDP realm `hcp-terraform/rosa-boundary/main.tf:L279-L282`, `hcp-terraform/rosa-boundary/main.tf:L806-L809`; no Keycloak deployment exists in the tree | none |
| A-ID-28 | `uuid` is the only reliable person identifier; `preferred_username` is display data `[maintainer-stated 2026-11-09]` | `[code-enforced]` in `uuid` mode (A-ID-12); source also treats `sub` as a person key (see Q-ID-2) | `lambda/create-investigation/handler.py:L246-L249` | `lambda/create-investigation/test_handler.py:L218-L225` |

### 8.2 All IAM roles: trust and owner pointer

| Role name | Trust (principal; action; conditions) | Human-facing | Statements owned by | Cite |
|---|---|---|---|---|
| `<prefix>-sre-shared` | `Federated` primary (+ stage, + prod) OIDC provider; `sts:AssumeRoleWithWebIdentity`, `sts:TagSession`; `StringEquals` `<domain>:aud`, optional `aws:RequestTag/uuid`, optional `aws:RequestTag/roles` | yes | this file, 8.3 | `deploy/account/modules/shared-iam/oidc.tf:L19-L98` |
| `<prefix>-lambda-invoker` | same | yes | this file, 8.4 | `deploy/account/modules/shared-iam/lambda-invoker.tf:L9-L86` |
| `<prefix>-publisher-<key>` | `Federated` GitHub provider; `sts:AssumeRoleWithWebIdentity`; `StringEquals` `:aud`, `:sub` | no (CI) | this file, 8.5 | `deploy/account/modules/shared-iam/content-publishing.tf:L38-L58` |
| `<prefix>-metrics-read` (optional) | `AWS` = `metrics_read_trusted_principal_arns`; `sts:AssumeRole`; no condition | no (external collector) | this file, 8.5 | `deploy/account/modules/shared-iam/metrics-read.tf:L18-L38` |
| `<prefix>-create-investigation-lambda` | `Service: lambda.amazonaws.com`; no condition | no | Domains 02 and 03 | `deploy/account/modules/shared-iam/lambda-create-investigation.tf:L2-L13` |
| `<prefix>-reap-tasks-lambda` | `Service: lambda.amazonaws.com` | no | Domain 03 | `deploy/account/modules/shared-iam/lambda-reap-tasks.tf:L2-L13` |
| `<prefix>-reap-investigations-lambda` | `Service: lambda.amazonaws.com` | no | Domain 03 | `deploy/account/modules/shared-iam/lambda-reap-investigations.tf:L2-L19` |
| `<prefix>-execution-role` | `Service: ecs-tasks.amazonaws.com` | no | Domain 04 | `deploy/account/modules/shared-iam/iam.tf:L11-L22` |
| `<prefix>-task-role` | `Service: ecs-tasks.amazonaws.com` | no (it is the identity inside a session) | Domain 04 | `deploy/account/modules/shared-iam/iam.tf:L23-L30` |
| `<prefix>-bedrock-invocation-logging` | `Service: bedrock.amazonaws.com`; `aws:SourceAccount`, `ArnLike aws:SourceArn` per source region | no | Audit / inventory | `deploy/account/modules/shared-iam/bedrock-logging.tf:L12-L28` |
| `<prefix>-s3-replication-role` (optional) | `Service: s3.amazonaws.com`; no condition | no | Audit / inventory | `deploy/account/modules/shared-iam/iam.tf:L2-L10` |
| `<prefix>-content-replication-role` | `Service: s3.amazonaws.com`; no condition | no | Inventory (content) | `deploy/account/modules/shared-iam/content-publishing.tf:L78-L89` |
| `<project>-<stage>-content-files-<region>` | `Service: elasticfilesystem.amazonaws.com`; `aws:SourceAccount`, `ArnLike aws:SourceArn` `s3files` file systems | no | Inventory (content) | `deploy/regional/iam-content-files.tf:L3-L20` |
| PagerDuty creator role (`<name[0:32]>-<sha8>-<region>`) | `Service: lambda.amazonaws.com` | no | PagerDuty / provisioning domain | `deploy/modules/pagerduty-create-investigation/main.tf:L39-L51` |
| PagerDuty intake role | not read | no | PagerDuty domain | `deploy/modules/pagerduty-intake/main.tf:L103` |
| `rosa-boundary-audit-reader` | Not defined in any Terraform in the repository; named only in docs | yes (auditor) | External precondition | `deploy/account/README.md:L6`, `docs/runbooks/audit-log-access.md:L9` |

### 8.3 `sre-shared` permissions (inline policy `ecs-exec-abac<suffix>`)

`<suffix>` is empty in the legacy policy region and `-<region>` elsewhere `deploy/regional/account-iam.tf:L7`.

| Sid | Actions | Resource | Condition | Scope | Cite |
|---|---|---|---|---|---|
| `ExecuteCommandOnCluster` | `ecs:ExecuteCommand` | the ECS cluster ARN | none | group-wide (grants no task access alone) | `deploy/regional/iam.tf:L195-L201` |
| `ExecuteCommandOnOwnedTasks` | `ecs:ExecuteCommand` | `*` | `StringEquals ecs:ResourceTag/<key> = ${aws:PrincipalTag/<key>}` | **per-person** | `deploy/regional/iam.tf:L202-L213` |
| `StopOwnedTasks` | `ecs:StopTask` | `task/<ecs-cluster>/*` in this account and region | same equality | **per-person** | `deploy/regional/iam.tf:L214-L222` |
| `DescribeListAndCleanupECS` | `ecs:DescribeTasks`, `ecs:ListTasks`, `ecs:DescribeTaskDefinition`, `ecs:ListTaskDefinitions`, `ecs:DeregisterTaskDefinition` | `*` | none | group-wide | `deploy/regional/iam.tf:L223-L229` |
| `EFSReadAccessPoints` | `elasticfilesystem:DescribeAccessPoints` | the filesystem ARN | none | group-wide | `deploy/regional/iam.tf:L230-L235` |
| `EFSDeleteManagedAccessPoints` | `elasticfilesystem:DeleteAccessPoint` | `access-point/*` in this account and region | `StringEquals aws:ResourceTag/ManagedBy = rosa-boundary-lambda`, `aws:ResourceTag/AuditCloseVerified = ${aws:ResourceTag/AuditCloseSeal}`; `Null aws:ResourceTag/AuditCloseSeal = false` | group-wide, sealed-and-verified access points only | `deploy/regional/iam.tf:L236-L250` |
| `SSMSessionForECSExec` | `ssm:StartSession` | `arn:<p>:ecs:*:*:task/*`, `arn:<p>:ssm:*:*:document/AWS-StartInteractiveCommand` | none | group-wide at the SSM API | `deploy/regional/iam.tf:L251-L260` |
| `SSMMessagesForECSExec` | `ssmmessages:OpenDataChannel` | `*` | none | group-wide | `deploy/regional/iam.tf:L261-L267` |
| `KMSForECSExec` | `kms:Decrypt`, `kms:GenerateDataKey` | `*` | none | group-wide | `deploy/regional/iam.tf:L268-L274` |
| `ReadCloseReceipt` | `s3:GetObject` | `<audit-bucket>/_boundary-close/fsap-*/*.json` | none | group-wide | `deploy/regional/iam.tf:L275-L280` |

No command in `internal/cmd` calls `DeleteAccessPoint` or `DeregisterTaskDefinition`; the wrappers exist only in `internal/aws` `internal/aws/efs.go:L143-L145`, `internal/aws/ecs.go:L414-L416`.

### 8.4 `lambda-invoker` permissions

| Policy | Actions | Resource | Condition | Cite |
|---|---|---|---|---|
| inline `invoke-create-investigation<suffix>` | `lambda:InvokeFunction` | the create-investigation function ARN | none | `deploy/regional/iam.tf:L285-L293` |
| Lambda resource policy `AllowFunctionURLInvoke` | `lambda:InvokeFunctionUrl` (principal = invoker role ARN) | the function | `function_url_auth_type = AWS_IAM` | `deploy/regional/lambda-create-investigation.tf:L134-L139` |

### 8.5 Other non-service-assumed roles

| Role | Policy | Actions | Resource | Condition | Cite |
|---|---|---|---|---|---|
| `publisher-<key>` | `content-publish-<key><suffix>` | `s3:ListBucket` | content bucket | `StringLike s3:prefix` = own prefix, own prefix `*` | `deploy/regional/iam-content.tf:L95-L108` |
| | | `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload` | `<content-bucket>/<own prefix>*` | none | `deploy/regional/iam-content.tf:L109-L121` |
| | | `kms:GenerateDataKey`, `kms:Decrypt` | regional `aws/s3` key | `StringLike kms:ViaService`, `kms:EncryptionContext:aws:s3:arn` | `deploy/regional/iam-content.tf:L122-L139` |
| `metrics-read` | `metrics-read<suffix>` (only when `enable_metrics_read_grant`, legacy policy region only) | `cloudwatch:ListMetrics`, `cloudwatch:GetMetricData`, `cloudwatch:GetMetricStatistics`, `tag:GetResources` | `*` | none | `deploy/regional/iam.tf:L22-L48` |

Publisher subjects by default: `openshift/ops-sop@master`, `openshift/managed-notifications@master`, `openshift-online/rosa-claude-plugins@main` `deploy/account/variables.tf:L176-L187`.

### 8.6 Per-person versus group-wide

| Operation | Gate | Person key | Result |
|---|---|---|---|
| Assume either human role | Trust policy | `roles` tag (and `uuid` if allowlisted) | group-wide |
| `get_config` | `lambda:InvokeFunction` | none | any invoker-role session |
| Create investigation / create session | Lambda front door | group; ABAC claim must exist | group-wide (handover rules: domain 02) |
| Open a shell (`ecs:ExecuteCommand`) | IAM ABAC + CLI `sub` check | `<abac_tag_key>` (IAM), `sub` (CLI) | per-person |
| Stop own task (`ecs:StopTask`) | IAM ABAC | `<abac_tag_key>` | per-person |
| Stop another creator's idle task | Lambda `close_session` | none beyond group | group-wide, conditional on timeout and no shell |
| List / describe tasks, task definitions, access points | IAM | none | group-wide |
| Request investigation close | Lambda `request_close` | none when idle | group-wide; nobody while a shell is attached |
| Register auto-close | Lambda | `sub` = holder when a shell is attached | per-person when held, else group-wide |
| Cancel auto-close | Lambda | `sub` = recorder | per-person |
| Close status, read close receipt | Lambda / IAM | none | group-wide |
| Audit commands | Ambient AWS credentials | external | outside Boundary identity |

## 9. Artifacts and evidence

| Artifact | Location / pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Token cache | `<cache dir>/rosa-boundary/token-cache` | CLI | CLI | Overwritten per sign-in; mode `0600` | `internal/auth/token.go:L114-L136` |
| Profile file | `<config dir>/rosa-boundary/config.yaml` | CLI | CLI | Atomic replace; mode `0600` | `internal/config/profiles.go:L245-L284` |
| Lambda log: headers | `Headers: {…}` with `authorization` and `x-oidc-token` redacted | Lambda | CloudWatch readers | Log-group retention (inventory domain) | `lambda/create-investigation/handler.py:L112-L115` |
| Lambda log: identity line | `Token validated for user: <username> (sub: <sub>, <key>: <value>)` | Lambda | same | same | `lambda/create-investigation/handler.py:L251` |
| Lambda log: denials | group denial with username and required groups; ABAC-claim denial | Lambda | same | same | `lambda/create-investigation/handler.py:L248`, `lambda/create-investigation/handler.py:L256` |
| Lambda log: `close_action_accepted` | JSON with `Action`, `ActorUsername`, `ECSCluster`, `ClusterID`, `InvestigationID`, optional `RequestToken`, `TaskID`, `Status`, `Duplicate`, `Registered`, `Cancelled` (not for `close_status`) | Lambda | same | same | `lambda/create-investigation/handler.py:L395-L412` |
| EMF `TaskCreationRequests` | Optional property `ActorUUID` (parsed `principal_tags.uuid`), not a dimension | Lambda | CloudWatch | — | `lambda/create-investigation/handler.py:L347-L370` |
| Close request / intent records | carry `requester_sub`, `requester_username`, `original_creator_sub` | Lambda | Reaper (domain 03) | Audit bucket (audit domain) | `lambda/create-investigation/close_requests.py:L623-L628`, `lambda/create-investigation/close_requests.py:L691-L692` |
| ECS `StopTask` reason | `Idle session close requested by <sub>` | Lambda | ECS task `stoppedReason` | — | `lambda/create-investigation/close_requests.py:L554-L555` |
| STS role session name | see section 4 | CLI | CloudTrail (**UNVERIFIED**: no CloudTrail configuration read in this domain) | — | `internal/cmd/cli.go:L118-L122` |
| 403 group-denial response body | includes the caller's own `groups` list | Lambda | CLI error text | — | `lambda/create-investigation/handler.py:L257-L260` |

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-ID-1 | Port 8400 busy | Browser sign-in fails: `cannot start callback server` | none (device flow is a separate option) | `internal/auth/callback.go:L90-L93` |
| F-ID-2 | No callback within 120 s | `authentication timed out waiting for callback` | rerun | `internal/auth/oidc.go:L146`, `internal/auth/callback.go:L111-L112` |
| F-ID-3 | Token endpoint returns no `id_token` | Error naming OIDC client configuration | none | `internal/auth/oidc.go:L256-L258` |
| F-ID-4 | Issuer returns an already-expiring token (≤ 30 s) | Sign-in fails; nothing cached | none | `internal/auth/oidc.go:L93-L97`; test `internal/auth/oidc_test.go:L18` |
| F-ID-5 | Cache write fails | Warning only; command continues with the token in memory | next command signs in again | `internal/auth/oidc.go:L98-L100` |
| F-ID-6 | Token valid at pre-run but expired before `session create` step 2 | Task already launched; second assumption triggers a new sign-in; on failure the error is wrapped with the created session ID | Wrapped error with session and cleanup context | `internal/cmd/start_session.go:L101-L106`, `internal/cmd/start_session.go:L148-L151` |
| F-ID-7 | Token lacks `roles` principal tag while listing it as transitive | STS `InvalidParameterValue`; CLI prints the role-claim message; not retried | none | `internal/aws/sts.go:L109-L132`; test `internal/aws/sts_test.go:L51` |
| F-ID-8 | STS rejects a fresh (non-cached) token | No retry; error `failed to assume AWS role via OIDC` | none | `internal/cmd/root.go:L122`, `internal/cmd/root.go:L140-L142` |
| F-ID-9 | Auto-discovery in a deployment whose `role_name_prefix` is not `<project>-<stage>`, or in a non-`aws` partition | Derived invoker ARN does not exist; discovery role assumption fails | `--auto-discover=false` with explicit settings | `internal/cmd/prompt.go:L102-L105`, `deploy/account/main.tf:L36-L38`, `internal/cmd/config_commands.go:L173-L176` |
| F-ID-10 | `preferred_username` longer than 50 characters at `session create` step 2 | Session name `rosa-boundary-` + up to 64 characters can exceed 64 characters in total; STS's own limit on `RoleSessionName` is not checked in source (**UNVERIFIED**: whether STS rejects) | none | `internal/cmd/start_session.go:L127-L130`, `internal/cmd/start_session.go:L469-L472` |
| F-ID-11 | A configured stage/prod issuer with an empty client ID, or the same issuer configured twice with different client IDs | Non-`get_config` requests return 500 before any JWKS fetch; `get_config` still answers | none at runtime | test `lambda/create-investigation/test_handler.py:L168-L189` |
| F-ID-12 | JWKS endpoint unreachable | 401 `Invalid or expired token`; log `OIDC signing keys unavailable`; indistinguishable from an invalid token for the caller | retry | `lambda/create-investigation/handler.py:L502-L504`; test `lambda/create-investigation/test_handler.py:L209-L214` |
| F-ID-13 | Group member whose token lacks the ABAC principal tag | 403 `Missing required ABAC claim`, for create and for every close action | none | `lambda/create-investigation/handler.py:L246-L249` |
| F-ID-14 | Investigation state unknown at a close action | 409 (retryable), not 403 | retry | `lambda/create-investigation/close_requests.py:L577-L580` |
| F-ID-15 | Invoker credentials or token expire during `investigation close --wait` | Wait ends with a credential-expiry reason; close continues server-side | `investigation close … --status --wait` | `internal/cmd/close_investigation.go:L326-L331` |
| F-ID-16 | SRE credentials expire while a shell is attached | No action in source; the plugin keeps its launch-time credentials | `session join` for new credentials if the connection is lost | `internal/aws/session.go:L58-L64` |
| F-ID-17 | OCM renewal re-login yields a different `sub` | Renewal refused: `authenticated Boundary identity changed` | none | `internal/cmd/credentials_renewal.go:L243-L246` |
| F-ID-18 | Profile file is a symlink, has unknown fields, several documents, or a non-boolean `oidc_use_device_code` | Every command that loads profiles fails; file is not overwritten | Move the file aside and run `config init` | `internal/config/profiles.go:L62-L68`, `internal/config/profiles.go:L79-L81`, `internal/config/profiles.go:L106-L122`; test `internal/config/profiles_test.go:L128` |
| F-ID-19 | Catalog sync with any unapproved conflict | Nothing saved, including non-conflicting profiles | `--dry-run`, then `--overwrite` | `internal/cmd/config_sync.go:L83-L85` |
| F-ID-20 | Service-side `close_session` unsupported by an older deployment | CLI refuses rather than sending an action an older handler would treat as create | none | `internal/lambda/client.go:L347-L357` |

## 11. Configuration conditionals

| Variable / flag / env | Default | Effect on runtime behaviour | Cite |
|---|---|---|---|
| `keycloak_issuer_url` (account, regional) | none (required) | Primary provider URL; split into `KEYCLOAK_URL` / `KEYCLOAK_REALM` for the Lambda | `deploy/account/variables.tf:L245-L247`, `deploy/regional/lambda-create-investigation.tf:L35-L36` |
| `oidc_client_id` | `rosa-boundary-sre` | Provider audience, trust `:aud`, Lambda audience | `deploy/account/variables.tf:L254-L257`, `deploy/regional/variables.tf:L264-L268` |
| `keycloak_thumbprint` | none; `sensitive`, applied with `nonsensitive()` | Provider thumbprint | `deploy/account/variables.tf:L249-L252`, `deploy/account/oidc.tf:L5-L7` |
| `stage_keycloak_issuer_url`, `prod_keycloak_issuer_url` (+ client IDs, thumbprints) | `""` | Each non-empty URL adds a provider, a trust statement on both human roles, and a Lambda verifier | `deploy/account/oidc.tf:L13-L37`, `deploy/account/modules/shared-iam/oidc.tf:L51-L96`, `deploy/regional/lambda-create-investigation.tf:L55-L58` |
| `enable_oidc_group_enforcement` | `true` | Adds `aws:RequestTag/roles` to trust | `deploy/account/variables.tf:L207-L210` |
| `required_oidc_role` | `ai-sd-sre` | Value required in the `roles` tag | `deploy/account/variables.tf:L211-L214` |
| `enable_uuid_allowlist` / `allowed_uuids` | `false` / `[]` | Adds `aws:RequestTag/uuid` to trust | `deploy/account/variables.tf:L199-L206` |
| `oidc_session_duration` | `3600` | `sre-shared` `max_session_duration`; the CLI still requests 3600 | `deploy/account/variables.tf:L195-L198`, `internal/cmd/root.go:L103` |
| `role_name_prefix` / `account_role_name_prefix` | `""` → `<project>-<stage>` | Names of all shared roles; must match across account and regional roots | `deploy/account/main.tf:L36-L38`, `deploy/regional/account-iam.tf:L4` |
| `required_groups` (regional) | none; ≥ 1 non-blank entry required | Lambda `REQUIRED_GROUPS` | `deploy/regional/variables.tf:L300-L313` |
| `abac_tag_key` (regional) | `uuid` | IAM condition key and Lambda `ABAC_TAG_KEY`; `username` enables the display-name fallback | `deploy/regional/variables.tf:L270-L274`, `lambda/create-investigation/handler.py:L244-L245` |
| `create_github_actions_oidc_provider`, `adopt_existing_resources` | `true`, `false` | Create, reference or import the GitHub provider | `deploy/account/github-oidc.tf:L33-L39`, `deploy/account/github-oidc.tf:L68-L72` |
| `content_publisher_sources` | three repositories | One publisher role and subject per key | `deploy/account/variables.tf:L176-L187` |
| `enable_metrics_read_role` / `enable_metrics_read_grant` | `false` | Optional collector role and its grant | `deploy/account/variables.tf:L152-L156`, `deploy/regional/iam.tf:L22-L23` |
| `--profile` | active profile | Selects the saved profile | `internal/cmd/cli.go:L33` |
| `--use-device-code` / `ROSA_BOUNDARY_OIDC_USE_DEVICE_CODE` / `oidc_use_device_code` | `false` | Selects the device flow | `internal/cmd/cli.go:L36`, `internal/config/profiles.go:L315-L329` |
| `ROSA_BOUNDARY_<KEY>` | unset | Overrides a saved profile value for one invocation; cannot select a profile | `internal/config/profiles.go:L302-L304` |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` | `~/.config`, `~/.cache` | Location of profile and token files | `internal/config/config.go:L30-L37`, `internal/config/config.go:L48-L55` |
| `--timeout` | none with a terminal; 5 min without | Whole-command deadline, including sign-in | `internal/cmd/cli.go:L68-L86` |
| `login --force` | `false` | Ignore the cache | `internal/cmd/cli.go:L290` |
| `config init --auto-discover` | `true` | Sign in, assume the derived invoker role, call `get_config` | `internal/cmd/config_commands.go:L48`, `internal/cmd/config_commands.go:L163` |
| `LOCALSTACK_ENDPOINT` | — | Read only in builds with the LocalStack build tag; must be loopback HTTP; release builds use standard endpoints | `internal/aws/endpoint_localstack.go:L10-L20`, `internal/aws/endpoint.go:L5-L6` |

**Workspace definitions.** Both `deploy/account` workspace definitions set `keycloak_issuer_url = https://auth.redhat.com/auth/realms/EmployeeIDP`, `oidc_client_id = rosa-boundary-sre`, `oidc_session_duration = 3600`, `enable_uuid_allowlist = false`, `enable_oidc_group_enforcement = true`, `required_oidc_role = ai-sd-sre`, and still carry a non-empty `allowed_uuids` value `hcp-terraform/rosa-boundary/main.tf:L279-L319`, `hcp-terraform/rosa-boundary/main.tf:L806-L846`. The `deploy/regional` workspace definitions set `required_groups = ["ai-sd-sre"]` and `abac_tag_key = uuid` `hcp-terraform/rosa-boundary/main.tf:L464-L478`, `hcp-terraform/rosa-boundary/main.tf:L1057-L1071`.

## 12. Drift

### 12.1 `docs/architecture/domain-taxonomy.md` — claims in this domain, checked against source

| Taxonomy claim | Verdict | Source cite |
|---|---|---|
| The caller makes the current request; the investigation creator is recorded on the EFS access point; the session creator is recorded on the task `docs/architecture/domain-taxonomy.md:L35` | Confirmed | `lambda/common/investigation_store.py:L182-L190`, `lambda/create-investigation/handler.py:L932-L935` |
| The close requester need not be either creator `docs/architecture/domain-taxonomy.md:L35` | Confirmed | `lambda/create-investigation/close_requests.py:L333-L346`, `tests/unit/test_close_authorization_contract.py:L395-L398` |
| "Avoid unqualified *owner*" `docs/architecture/domain-taxonomy.md:L35` | Source still uses unqualified `owner` with two meanings (section 2) | `lambda/create-investigation/handler.py:L326`, `lambda/create-investigation/handler.py:L743` |
| EFS uses `ClusterID`/`InvestigationID`, ECS uses `cluster_id`/`investigation_id` `docs/architecture/domain-taxonomy.md:L35` | Confirmed | `lambda/common/investigation_store.py:L185-L186`, `lambda/create-investigation/handler.py:L936-L937` |
| Login authenticates with an external OIDC provider; STS exchanges the token for temporary IAM role sessions; IAM compares identity and task tags for ECS Exec `docs/architecture/domain-taxonomy.md:L36` | Confirmed | `internal/aws/sts.go:L62-L67`, `deploy/regional/iam.tf:L202-L213` |
| `session join` opens a shell as the session creator `docs/architecture/domain-taxonomy.md:L29` | Confirmed (CLI `sub` check plus IAM ABAC) | `internal/cmd/join_session.go:L117-L125` |
| A named profile selects settings, not the target ROSA cluster or credentials `docs/architecture/domain-taxonomy.md:L86` | Confirmed | `internal/config/profiles.go:L16-L33` |
| `stage` and `prod` in config `docs/architecture/domain-taxonomy.md:L86` | Confirmed for Terraform (`dev`, `stage`, `prod`); the CLI's `environment` is a free string defaulting to `prod` | `deploy/account/variables.tf:L76-L83`, `internal/config/profiles.go:L332` |
| Audit review uses a separately authorized audit-reader identity `docs/architecture/domain-taxonomy.md:L60` | Confirmed that audit commands use ambient AWS credentials and no Boundary sign-in; the identity itself is not defined in the repository | `internal/cmd/audit.go:L39`, `internal/cmd/audit.go:L88` |
| The stop scope "grants no additional authority" `docs/architecture/domain-taxonomy.md:L45` | Not checked here (domain 03) | — |

The taxonomy states it describes commit `bf656e1`, not the pinned commit `docs/architecture/domain-taxonomy.md:L10`.

### 12.2 Disagreements verified

| # | Doc statement | Source | Kind |
|---|---|---|---|
| D-ID-1 | "read nine deployment settings"; the disclosure table lists nine fields `docs/architecture/config-discovery.md:L3`, `docs/architecture/config-discovery.md:L16-L21` | The `config` object has ten keys; `supports_close_session` is not in the doc's inventory `lambda/create-investigation/handler.py:L1081-L1092` | DRIFT (incomplete inventory) |
| D-ID-2 | Example required group `sre-team` `docs/architecture/overview.md:L214`, `docs/architecture/overview.md:L321` | No default exists; workspace definitions set `ai-sd-sre` `hcp-terraform/rosa-boundary/main.tf:L469-L473` | DRIFT (stale example) |
| D-ID-3 | "The CLI performs two separate `AssumeRoleWithWebIdentity` calls before taking any action" `docs/architecture/overview.md:L36` | Only `session create` assumes both, and the second follows the Lambda call; other commands assume one role `internal/cmd/cli.go:L116-L146`, `internal/cmd/start_session.go:L148` | DRIFT (the same doc qualifies it at `docs/architecture/overview.md:L52`) |
| D-ID-4 | The Lambda "routes token validation by inspecting the unverified `iss` claim" `docs/architecture/overview.md:L32` | Handler source only composes `JWTVerifier.any_of(...)`; the routing mechanism is not in repository source `lambda/create-investigation/handler.py:L491-L496` | Not contradicted; mechanism **UNVERIFIED** |
| D-ID-5 | "eight hours is the Terraform fallback task timeout …, not a hard maximum" `docs/architecture/cli-authentication.md:L49-L50` | The handler rejects `task_timeout > 28800` `lambda/create-investigation/handler.py:L184-L185` | DRIFT candidate; owned by domain 02 |

### 12.3 Stale comments inside source (source-internal)

| # | Comment | Actual behaviour | Cite |
|---|---|---|---|
| S-ID-1 | "Lambda function for creating investigations (per-user IAM roles and ECS tasks)" | One shared role; no per-user roles | `deploy/regional/lambda-create-investigation.tf:L1`, `deploy/account/modules/shared-iam/oidc.tf:L9-L11` |
| S-ID-2 | Handler comment says tags are "matched against ecs:ResourceTag/username" | Key is `abac_tag_key`, default `uuid` | `lambda/create-investigation/handler.py:L281-L283`, `deploy/regional/iam.tf:L210` |
| S-ID-3 | Invoker role header: "SigV4 credentials for calling the create-investigation Lambda URL" | The CLI invokes through the SDK, not the URL | `deploy/account/modules/shared-iam/lambda-invoker.tf:L1-L4`, `internal/lambda/client.go:L224-L225` |
| S-ID-4 | Function URL CORS comment "restrict in production" with `allow_origins = ["*"]` | Unchanged for all stages | `deploy/regional/lambda-create-investigation.tf:L117-L123` |

## 13. Disposition of previous open questions

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-KC-1 | Where is the realm definition; who owns the IdP | Obsolete (subject removed) | No `deploy/keycloak/` path exists in the tree; the remaining guide states "Boundary does not deploy Keycloak" `docs/configuration/keycloak-realm-setup.md:L3-L6`. Ownership by EmployeeIDP stays `[maintainer-stated 2026-11-09]` |
| OQ-KC-2 | EmployeeIDP client configuration (mapper, `principal_tags`, `transitive_tag_keys`, flows) | Not-re-verifiable-from-source | Source only shows what it expects: `principal_tags`, `transitive_tag_keys`, tag key `roles` `internal/aws/sts.go:L144-L147`, `internal/aws/sts.go:L22` |
| OQ-KC-3 | ID-token lifespan | Not-re-verifiable-from-source | The CLI enforces only `exp > now + 30 s` `internal/auth/oidc.go:L93-L97` |
| OQ-KC-4 | Does STS still enforce the pinned thumbprint | Not-re-verifiable-from-source; detail Changed | Variable stays `sensitive` but is applied with `nonsensitive()` `deploy/account/oidc.tf:L5-L7`; the GitHub provider pins none `deploy/account/github-oidc.tf:L42-L55` |
| OQ-KC-5 | ESO/CNPG password rotation of the dev Keycloak | Obsolete | Subject removed with the Keycloak tree |
| OQ-KC-6 | Orphaned `secret-store.yaml` / `service-account.yaml` | Obsolete | Subject removed |
| OQ-KC-7 | Docs drift in `keycloak-realm-setup.md` and group names | Changed | The guide is now a short development-only page `docs/configuration/keycloak-realm-setup.md:L1-L6`; the `sre-team` example persists (D-ID-2) |
| OQ-ID-1 | Does STS set `aws:PrincipalTag/uuid` from EmployeeIDP tokens | Not-re-verifiable-from-source | Declared side unchanged: `sts:TagSession` in trust, ABAC condition `deploy/account/modules/shared-iam/oidc.tf:L31-L36`, `deploy/regional/iam.tf:L207-L212`. Maintainer answer "yes" stays `[maintainer-stated 2026-11-09]` |
| OQ-ID-2 | ID-token lifespan and re-login frequency | Not-re-verifiable-from-source | as OQ-KC-3 |
| OQ-ID-3 | `DurationSeconds` omitted | Resolved-in-source | Explicit 900 / 3600 with a 900–3600 guard `internal/cmd/root.go:L101-L104`, `internal/aws/sts.go:L51-L53`, `internal/aws/sts.go:L66`; test `internal/aws/sts_test.go:L15` |
| OQ-ID-4 | Shell survival after SRE-credential expiry; idle limit | Still-true for the source side (no refresh, no disconnect); live behaviour Not-re-verifiable-from-source | `internal/aws/session.go:L58-L64`; the doc now names an AWS 20-minute ECS Exec idle timeout, which is not in source `docs/architecture/cli-authentication.md:L51` |
| OQ-ID-5 | No Lambda test for `ABAC_TAG_KEY=uuid` | Resolved-in-source | `lambda/create-investigation/test_handler.py:L151-L165`, `lambda/create-investigation/test_handler.py:L218-L235`. Many provisioning tests still pass `abac_tag_key='username'` `lambda/create-investigation/test_handler.py:L1477` |
| OQ-ID-6 | No test tying Lambda `ABAC_TAG_KEY` to the IAM condition key | Resolved-in-source | `deploy/regional/tests/iam-ownership.tftest.hcl:L105-L114`, `deploy/regional/tests/iam-ownership.tftest.hcl:L323-L335` |
| OQ-ID-7 | Ownership gap; client-side owner check on `investigation close` conflicting with "any SRE may close" | Changed | The CLI preview "deliberately performs no authorization" `internal/cmd/close_investigation.go:L599-L600`; the service allows any authenticated group member when idle and gives the creator nothing `lambda/create-investigation/close_requests.py:L333-L346`; help text says the same `internal/cmd/cli.go:L315`. The maintainer statement now agrees with source. New per-person rules exist elsewhere: join requires `sub` = creator (A-ID-16); SRE-role access-point deletion needs seal tags (A-ID-25) |
| OQ-ID-8 | `get_config` readable without an OIDC token | Still-true, now documented as a decision | `lambda/create-investigation/handler.py:L126-L127`, `lambda/create-investigation/handler.py:L1075-L1076`, `docs/architecture/config-discovery.md:L3` |
| OQ-ID-9 | Org SCP text | Not-re-verifiable-from-source | Only references remain `internal/lambda/client.go:L224-L225`, `deploy/regional/iam.tf:L288` |
| OQ-ID-10 | Attribution: fixed role session names; CloudTrail tags | Changed in part | Session names are still fixed except `session create` step 2 `internal/cmd/cli.go:L118-L122`, `internal/cmd/start_session.go:L127-L130`. New service-side attribution: `requester_sub` in close records, `sub` in the `StopTask` reason, `ActorUsername` log event `lambda/create-investigation/close_requests.py:L627-L628`, `lambda/create-investigation/close_requests.py:L554-L555`, `lambda/create-investigation/handler.py:L397-L410`. CloudTrail capture of session tags remains Not-re-verifiable-from-source |
| OQ-ID-11 | Docs drift list (`aws-iam-policies.md`, README identity table, Lambda README, `uuid-allowlist.md`, …) | Changed | `docs/configuration/aws-iam-policies.md` now covers published-content grants only `docs/configuration/aws-iam-policies.md:L1-L8`; the Lambda README describes SDK invocation and `x-oidc-token` `lambda/create-investigation/README.md:L21-L29`; `docs/configuration/` no longer contains a UUID-allowlist page. Other listed files were not re-checked item by item |
| OQ-ID-12 | Unused identity variables in the regional root | Resolved-in-source | `deploy/regional/variables.tf` no longer declares them (only `account_role_name_prefix`, issuer, client, `abac_tag_key`, `required_groups` remain in this area `deploy/regional/variables.tf:L259-L313`); the workspace file records their removal `hcp-terraform/rosa-boundary/terraform.auto.tfvars:L44-L46` |

## 14. Open questions

| ID | Question | What would settle it |
|---|---|---|
| Q-ID-1 | How does STS map `principal_tags` to session tags when `roles` carries more than one value, given the trust condition is a scalar `StringEquals` on `aws:RequestTag/roles` and the CLI models each tag as a list `internal/aws/sts.go:L144-L147`, `deploy/account/modules/shared-iam/oidc.tf:L45-L47`? | AWS documentation plus a decoded EmployeeIDP token and a CloudTrail `AssumeRoleWithWebIdentity` event |
| Q-ID-2 | Two person keys coexist: IAM compares the ABAC tag (`uuid`), while the CLI and the close service compare `sub` (`oidc_sub`). Source never states that they identify the same person one-to-one `internal/cmd/join_session.go:L117-L125`, `deploy/regional/iam.tf:L207-L212`, `lambda/create-investigation/handler.py:L745-L752`. Is one `sub` always paired with one `uuid` at the issuer? | Issuer configuration; the handler already refuses a partial match at handover, which shows the two can diverge in principle |
| Q-ID-3 | ID-token lifetime at the issuer, which decides how often T11 step 5 and T13 re-prompt | `exp − iat` of a real token |
| Q-ID-4 | Does CloudTrail record the session tags or anything person-specific for calls made as `rosa-boundary-session` / `rosa-boundary-invoker`? | A CloudTrail event from a deployed account |
| Q-ID-5 | JWKS cache lifetime, miss cooldown and issuer routing of `JWTVerifier.any_of` are properties of the Powertools layer selected by `powertools_layer_revision` `deploy/regional/lambda-create-investigation.tf:L87`; tests imply a 300 s miss cooldown | The Powertools source for the pinned layer revision |
| Q-ID-6 | `request_close` rejects every `active` observation before calling `authorize_close`, so that function's `holder` and `authorized_sre` branches cannot be reached from this handler `lambda/create-investigation/close_requests.py:L572-L576`, `lambda/create-investigation/close_requests.py:L342-L345`. Are those branches exercised only by the reaper's revalidation? | Domain 03's reading of `lambda/reap-investigations/` |
| Q-ID-7 | Who can invoke the Function URL in practice: the resource policy names the invoker role, while the docs say an organization SCP blocks `lambda:InvokeFunctionUrl` for OIDC-assumed sessions `deploy/regional/lambda-create-investigation.tf:L134-L139`, `docs/architecture/overview.md:L43`? The handler keeps an `Authorization: Bearer` fallback for that path `lambda/create-investigation/handler.py:L129-L136` | The SCP text and a live call |
| Q-ID-8 | Does STS accept a `RoleSessionName` longer than 64 characters produced by F-ID-10? | AWS API constraint check or a test with a long `preferred_username` |
| Q-ID-9 | The definition, trust and permissions of `rosa-boundary-audit-reader` are outside the repository `deploy/account/README.md:L6` | The external role definition referenced at `docs/runbooks/audit-log-access.md:L55` |
