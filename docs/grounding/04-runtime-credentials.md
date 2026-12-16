# Grounding 04 — Container runtime, interactive session and in-session credentials (Boundary)

- **Pinned commit:** `d0263eb67f107f28016ef665ccc272668146f527` (`main`) = working tree
- **Date:** 2026-12-13
- **Sources read (source of truth):** `Containerfile`, `entrypoint.sh`, `skel/`, `utils/`, `build/{sre_tools.py,verify_sre_tools.py,keys/}`, `deploy/regional/{ecs,iam,account-iam,iam-content,iam-content-files,s3-content,s3-files,bedrock-endpoint,bedrock-large-payloads,bedrock-logging,efs,kms,variables}.tf`, `deploy/account/{bedrock-budget,bedrock-model-agreements,variables}.tf`, `deploy/account/modules/shared-iam/{iam,content-publishing,bedrock-logging}.tf`, `deploy/network/{vpc,variables}.tf`, `internal/cmd/{cli,root,join_session,terminal_state,session_banner,session_upload,credentials_ocm,credentials_renewal,start_session,session_close_hook}.go`, `internal/aws/{ecs,session}.go`, `internal/credentials/ocm/*`, `lambda/create-investigation/handler.py` (task-definition derivation only), `components/trusted-actions/internal/rta/{auth,client,command}.go` (junction only), `tests/shell/*.bats`, Go tests beside the files above.
- **Hints read (not authoritative):** `docs/architecture/{domain-taxonomy,overview,session-lifecycle}.md`, `docs/runbooks/{troubleshooting,investigation-workflow,bedrock-model-access}.md`, `openwiki/runtime/container-image.md`, `openwiki/operations/audit-and-logging.md`, old grounding `old/08-rt1.md`, `old/09-rt2.md`, `old/00-parent.md`.
- **Enforcement tags:** `[IAM-enforced]`, `[code-enforced]`, `[convention-only]`, `[documented-not-enforced]`, `[service-enforced]`. `UNVERIFIED` = source alone cannot settle.

---

## 1. Scope

**In:** contents of the Boundary image that bear on runtime; `entrypoint.sh` boot and shutdown; `skel/` and `utils/` helpers; the base ECS task definition and what the create-investigation Lambda changes when it derives the per-investigation definition (containers, mounts, env only); task role and execution role statements; the CLI's ECS Exec path (`session join`, shell attach, banner, terminal state); OCM credential acquisition, transfer, renewal and clearing; Backplane login inside the task; `session upload`; published-content buckets, S3 Files mounts and skill sync; Bedrock path for coding agents; declared network egress; presence and authentication of `rta` inside the image.

**Out (owned elsewhere):**

| Topic | Owner |
|---|---|
| Boundary login, OIDC, STS role assumption, ABAC tag derivation | Identity domain (02) |
| Investigation/session creation, handover, Lambda request handling, task tags, EFS access-point minting | Provisioning domain (03) |
| Audit sinks: bucket Object Lock, retention, replication, `audit` commands, close evidence | Audit domain (05) |
| Trusted Actions API, catalog, executors, its own auth/audit | TA domain (06) |
| Task/investigation reapers, close finalization | Teardown domain |
| Terraform roots as an inventory, HCP workspaces, Tekton | Infrastructure-inventory domains |

This file describes **what the container writes and where**; storage guarantees for those sinks are domain 05's.

---

## 2. Vocabulary

Aligned with `docs/architecture/domain-taxonomy.md` (investigation → session → shell). Each taxonomy claim in this domain is checked in §12.2.

| Term | Meaning in source | Synonyms / legacy | Defining cite |
|---|---|---|---|
| **Target cluster** | The ROSA cluster under investigation; value of env `CLUSTER_ID` in the task and tag `cluster_id` on the task | "cluster" (ambiguous, see flag) | `lambda/create-investigation/handler.py:L642-L647` |
| **ECS cluster** | The ECS cluster `${project}-${stage}` hosting tasks; `ClusterName` in CLI config | "cluster" (ambiguous) | `deploy/regional/ecs.tf:L2-L3` |
| **Investigation workspace** | The EFS directory mounted at `/home/sre` through the investigation's access point | "home", "sre-home" volume | `lambda/create-investigation/handler.py:L627-L638` |
| **Session** | One Fargate task; session ID = ECS task ID or task ARN (both accepted) | "task" (ECS, Lambda, env `TASK_TIMEOUT`, comments) | `internal/aws/ecs.go:L354-L358` |
| **Shell** | One ECS Exec connection (SSM session) to a running task; its SSM `sessionId` is only printed at debug level and is not accepted by `session join` | "SSM session", "Exec session", "interactive session", "attachment" | `internal/cmd/join_session.go:L280-L287` |
| **Session creator** | Subject stored in task tag `oidc_sub`; the only identity the CLI lets join/upload | "task owner", "owner" (`validOwnerSubject`) | `internal/cmd/join_session.go:L117-L125` |
| **Workload** | The command `entrypoint.sh` runs as `sre` (default `sleep infinity`) | "child", `CHILD_PID` | `entrypoint.sh:L248-L249` |
| **Task-scoped credential mount** | Empty task volumes `ocm-config` and `kubeconfig` overlaid at `/home/sre/.config/ocm` and `/home/sre/.kube` | "credential overlay", "credential volumes" | `deploy/regional/ecs.tf:L101-L109` |
| **Credential helper** | `/usr/local/bin/rosa-boundary-credential-helper`; fixed operations `configure\|renew\|clear ocm`, `login backplane <id>` | "helper" | `utils/rosa-boundary-credential-helper:L347-L370` |
| **OCM access token** | The only credential that crosses into the task; JSON request `{access_token,url[,generation[,expected_generation]]}` | "OCM credentials" | `internal/credentials/ocm/request.go:L8-L14` |
| **Attachment grant** | OCM refresh token held only in CLI process memory for renewal | "online refresh grant", "refresh grant" | `internal/credentials/ocm/auth.go:L61-L72` |
| **Generation** | 32-hex random compare-and-swap value written beside `ocm.json` | "credential generation" | `internal/cmd/credentials_renewal.go:L51-L57` |
| **Clear epoch** | File `.rosa-boundary-credential-clear-epoch` advanced by `clear ocm`; fences in-flight Backplane logins | — | `utils/rosa-boundary-credential-helper:L258-L260` |
| **Backplane login** | `ocm backplane login -- <cluster_id>` run by the helper as `sre`; writes `/home/sre/.kube/config` carrying the OCM access token | "Backplane kubeconfig" | `utils/rosa-boundary-credential-helper:L72-L78` |
| **Task escrow attempt** | Shutdown `aws s3 sync` of `/home/sre` to `…/attempts/<uuid>/workspace/` plus `report.json`, always `status:"unverified"` | "audit sync", "S3 audit escrow" | `entrypoint.sh:L40-L51` |
| **Published content** | Objects under `content_prefixes` in the `…-content` bucket, mounted read-only at `/opt/rosa-content/<prefix>` | "content", "SOPs", "skills" | `deploy/regional/ecs.tf:L178-L184` |
| **Boundary skill link** | Symlink `boundary--<collection>--<skill>` in `~/.claude/skills` or `~/.agents/skills` pointing into the content mount | "managed link" | `utils/rosa-boundary-skill-sync.sh:L26-L36` |
| **Coding agent** | `claude`, `opencode`, `codex`, `pi` binaries shipped in the image | "agent" | `Containerfile:L449-L453` |
| **kube-proxy sidecar** | Optional second container running `oc proxy` on loopback | "proxy" | `deploy/regional/ecs.tf:L216-L226` |
| **`rta`** | Trusted Actions CLI built from this checkout and copied to `/usr/local/bin/rta` | — | `Containerfile:L445-L446` |

**Terms with two meanings (flag):**

- **cluster** — target ROSA cluster (`CLUSTER_ID`) vs ECS cluster (`--ecs-cluster`, `ClusterName`). The banner prints both as "ECS cluster" and "Cluster" `internal/cmd/session_banner.go:L68-L70`.
- **session** — Boundary session (ECS task) vs SSM/ECS Exec session (the shell); the Go type `ExecuteCommandSession` and field `SessionID` name the SSM one `internal/aws/ecs.go:L313-L319`; the CloudWatch group for shells is named `ssm-sessions` `deploy/regional/ecs.tf:L34-L35`.
- **task** — still the name in env (`TASK_TIMEOUT`), Lambda, Terraform and `entrypoint.sh` output ("Session is eligible…" mixes both) `entrypoint.sh:L238-L242`.
- **owner** — in this domain always the session creator (`oidc_sub` tag), not the investigation creator `internal/cmd/credentials_ocm.go:L106-L113`.
- **kubeconfig** — (a) Secrets Manager secret injected into the kube-proxy sidecar as `KUBECONFIG_DATA`; (b) the task volume named `kubeconfig`; (c) the file `/home/sre/.kube/config` written by the entrypoint and by Backplane `lambda/create-investigation/handler.py:L650-L653`, `deploy/regional/ecs.tf:L107-L109`, `entrypoint.sh:L159-L172`.

---

## 3. Actors and principals

| Actor | Identity / credential it acts with | How obtained | Lifetime | Cite |
|---|---|---|---|---|
| Operator's CLI (join, upload, credentials) | Temporary credentials of the shared SRE role (`…-sre-shared`), carrying the OIDC principal tag | `AssumeRoleWithWebIdentity` at login (domain 02); passed as static credentials to the ECS client and to `session-manager-plugin` env | `sreSTSDurationSeconds = 3600` | `internal/cmd/root.go:L100-L104`, `internal/aws/session.go:L179-L210` |
| `session-manager-plugin` (child of CLI) | Same SRE role credentials; ambient `AWS_*` credential sources stripped from its env | Env built by `sessionManagerPluginEnv` | Until plugin exits | `internal/aws/session.go:L186-L210` |
| `entrypoint.sh` | Linux `root` (image has no `USER`), `HOME=/root`; AWS calls use the task role | Image `ENTRYPOINT`; task role via ECS credential endpoint | Task lifetime | `Containerfile:L502-L503`, `entrypoint.sh:L189-L192` |
| Workload / interactive shell | Linux `sre` via `runuser`; AWS identity = task role (shared by every task) | Entrypoint `runuser -u sre`; CLI default command `runuser -u sre -- sh -c 'cd ~ && exec bash --login'` | Shell / task lifetime | `entrypoint.sh:L248`, `internal/cmd/root.go:L22` |
| ECS Exec command process before `runuser` | Linux `root` (the Exec command itself begins with `runuser`, which requires root; any `--command` without it runs as the Exec agent's user) | ECS Exec agent | Per Exec | `internal/credentials/ocm/transfer.go:L18-L20`, `Containerfile:L499-L501` |
| `sre` escalating | `root` through `sre ALL=(ALL) NOPASSWD: ALL` | `sudo` in image | — | `Containerfile:L462-L466` |
| ECS task role `<prefix>-task-role` | Trust: `ecs-tasks.amazonaws.com`, no condition | Account root | Task credentials rotated by ECS (`UNVERIFIED` duration; AWS behaviour) | `deploy/account/modules/shared-iam/iam.tf:L23-L30` |
| ECS execution role `<prefix>-execution-role` | Trust: `ecs-tasks.amazonaws.com`; `AmazonECSTaskExecutionRolePolicy` + Secrets Manager read on `secret:${project}/*` | Account root + regional grant | — | `deploy/account/modules/shared-iam/iam.tf:L11-L22`, `deploy/regional/iam.tf:L79-L90` |
| Credential helper | Linux `sre`; OCM identity of the token it is given (validated with `ocm whoami`) | ECS Exec command `runuser --user=sre -- …helper …` | Per Exec | `internal/credentials/ocm/transfer.go:L18-L20`, `utils/rosa-boundary-credential-helper:L202-L212` |
| OCM user (inside task) | OCM access token in `/home/sre/.config/ocm/ocm.json` (client `ocm-cli`, scope `openid`, no refresh token) | Transferred from CLI | Token `exp` set by Red Hat SSO (`UNVERIFIED`; helper comment says about 15 minutes) | `utils/rosa-boundary-credential-helper:L190-L194`, `utils/rosa-boundary-credential-helper:L72-L73` |
| OCM OAuth client on workstation | Public client `ocm-cli` at `sso.redhat.com` realm `redhat-external`, PKCE S256, scope `openid` | Auth-code (loopback `127.0.0.1:9998`) or device flow | Interactive timeout 5 min | `internal/credentials/ocm/well_known.go:L7-L19`, `internal/credentials/ocm/auth.go:L46-L54` |
| Skill reconciler | Linux `sre`, `HOME=/home/sre`; no AWS or OCM identity used (filesystem only) | `runuser --user sre` from entrypoint | Task lifetime | `entrypoint.sh:L86-L92` |
| Agent-defaults helper | Linux `sre`; writes config only, no credentials | `runuser --user sre` from entrypoint | One-shot at boot | `entrypoint.sh:L141-L147` |
| Coding agents | Task role through the AWS SDK chain ("ambient ECS task-role credentials") | — | — | `utils/rosa-boundary-agent-defaults.py:L41-L42` |
| `rta` | OCM access token read from the OCM config file, or `--token` | `ocmconfig.Load()` | That token's lifetime | `components/trusted-actions/internal/rta/auth.go:L12-L45` |
| S3 Files service role `${project}-${stage}-content-files-${region}` | Trust `elasticfilesystem.amazonaws.com` with `aws:SourceAccount` and `aws:SourceArn` s3files file-system | Regional root | — | `deploy/regional/iam-content-files.tf:L3-L20` |
| Content publisher `<prefix>-publisher-<key>` | GitHub Actions OIDC, `sub = repo:<repo>:ref:refs/heads/<branch>` | Account root | `content_publisher_session_duration` | `deploy/account/modules/shared-iam/content-publishing.tf:L38-L57` |
| Bedrock invocation-logging role | Trust `bedrock.amazonaws.com` with source account/ARN conditions | Account root | — | `deploy/account/modules/shared-iam/bedrock-logging.tf:L12-L28` |
| kube-proxy sidecar (if enabled) | Whatever the kubeconfig in secret `rosa-boundary/clusters/<cluster_id>/kubeconfig` holds | Execution role resolves `KUBECONFIG_DATA` | Static secret | `lambda/create-investigation/handler.py:L649-L653`, `lambda/create-investigation/handler.py:L694-L701` |

---

## 4. Entities and identifiers

| Entity / identifier | Format / pattern | Minted by | Consumed by | Cardinality / relationships | Cite |
|---|---|---|---|---|---|
| Base task definition family | `${project}-${stage}` | Terraform | Lambda `describe_task_definition` | One per regional deployment | `deploy/regional/ecs.tf:L62-L63` |
| Per-investigation task definition family | `<base>-<cluster_id>-<investigation_id>-<YYYYmmddTHHMMSS>` | Lambda at each launch | `ecs.run_task` | One registered per launch | `lambda/create-investigation/handler.py:L587-L590` |
| Container names | `rosa-boundary` (essential), `kube-proxy` (essential, conditional) | Terraform | CLI `--container` default `rosa-boundary`; credential and upload paths hard-code `rosa-boundary` | 1 or 2 per task | `deploy/regional/ecs.tf:L121-L127`, `internal/cmd/credentials_ocm.go:L20`, `internal/cmd/session_upload.go:L30` |
| Volumes | `content-<key>` (S3 Files), `sre-home` (EFS), `ocm-config`, `kubeconfig` (empty task volumes), `proxy-tmp` (conditional) | Terraform; Lambda re-creates `sre-home`, `ocm-config`, `kubeconfig` | Mount points | One `content-<key>` per `content_prefixes` entry | `deploy/regional/ecs.tf:L76-L117`, `lambda/create-investigation/handler.py:L622-L640` |
| Mount paths | `/opt/rosa-content/<prefix>` RO; `/home/sre` RW; `/home/sre/.config/ocm` RW; `/home/sre/.kube` RW | Terraform; Lambda enforces the last three | Entrypoint mount check | Credential mounts nested under the EFS home | `deploy/regional/ecs.tf:L178-L200`, `lambda/create-investigation/handler.py:L674-L693` |
| Session ID | ECS task ID (32 hex) or task ARN | ECS | CLI args; `ecsExecTarget` reduces to short ID | — | `internal/aws/ecs.go:L354-L358`, `entrypoint.sh:L29` |
| ECS Exec target | `ecs:<ecs-cluster>_<task-id>_<container-runtime-id>` | CLI | `session-manager-plugin` params | Per Exec | `internal/aws/ecs.go:L286-L300` |
| SSM session payload | `{sessionId, streamUrl, tokenValue}` | `ecs:ExecuteCommand` | Plugin argv | One per `ExecuteCommand` | `internal/aws/ecs.go:L302-L311` |
| `INVESTIGATION_ID` (in task) | must match `^[a-zA-Z0-9_-]+$` for escrow | Lambda env override | Entrypoint escrow path | — | `entrypoint.sh:L29` |
| Escrow attempt ID | UUID4 | Entrypoint (`python3 -I`) | Destination path and report | One per shutdown run | `entrypoint.sh:L24` |
| Escrow destination | `s3://${S3_AUDIT_BUCKET}/${CLUSTER_ID}/${INVESTIGATION_ID}/<YYYYMMDD UTC>/<task-id>/attempts/<attempt>/workspace/`, report at `…/attempts/<attempt>/report.json` | Entrypoint | Domain 05 | Many attempts per task possible | `entrypoint.sh:L33-L47` |
| OCM config | `/home/sre/.config/ocm/ocm.json` = `{access_token, client_id:"ocm-cli", scopes:["openid"], token_url, url}`, mode 0600 | Helper | `ocm`, `ocm backplane`, `rta`, `neighbors` | At most one per task | `utils/rosa-boundary-credential-helper:L190-L198` |
| Generation file | `/home/sre/.config/ocm/.rosa-boundary-credential-generation`, 32 lowercase hex | CLI (`crypto/rand` 16 bytes), written by helper | Helper `renew` compare | One current value | `internal/cmd/credentials_renewal.go:L51-L57`, `utils/rosa-boundary-credential-helper:L159`, `utils/rosa-boundary-credential-helper:L237-L240` |
| Lock file | `/home/sre/.config/ocm/.rosa-boundary-credential-lock`, `flock -x -w 5` | Helper | Helper configure/renew/clear/login check | One per task | `utils/rosa-boundary-credential-helper:L54-L57` |
| Clear epoch file | `/home/sre/.config/ocm/.rosa-boundary-credential-clear-epoch` = `${EPOCHREALTIME}-${RANDOM}` | Helper `clear` | Helper `login backplane` | — | `utils/rosa-boundary-credential-helper:L12`, `utils/rosa-boundary-credential-helper:L260` |
| Approved OCM URLs | `https://api.openshift.com`, `https://api.stage.openshift.com`, `https://api.integration.openshift.com` | Constants | CLI resolve + helper allow-list | Closed set of 3 | `internal/credentials/ocm/endpoints/endpoints.go:L5-L9`, `utils/rosa-boundary-credential-helper:L27-L36` |
| Protocol markers (credentials) | `__ROSA_BOUNDARY_CREDENTIAL_OCM_GENERATIONS_V1__`, `…_READY__`, `…_SUCCESS__`, `__ROSA_BOUNDARY_BACKPLANE_MESSAGE__` | Helper | CLI `Transfer.run` | — | `utils/rosa-boundary-credential-helper:L10-L15`, `internal/credentials/ocm/transfer.go:L21-L24` |
| Protocol markers (upload) | `__ROSA_BOUNDARY_UPLOAD_READY__`, `…_SUCCESS__ <bytes> <sha256>`, `…_ERROR__ <code>` | Receiver script | CLI `upload` | — | `internal/cmd/session_upload.go:L25-L31` |
| Backplane server pattern | `^https://([a-z0-9-]+\.)*backplane\.openshift\.com(:[0-9]+)?(/\|$)` | Constant (two copies) | Kubeconfig refresh; expiry warning | — | `utils/rosa-boundary-credential-helper:L16`, `utils/rosa-boundary-backplane-expiry.sh:L8` |
| Content bucket | `<bucket_name>-content`; replica convention `<account>-<project>-<stage>-<region>-content` | Terraform | Task role read; S3 Files | One per region | `deploy/regional/s3-content.tf:L18-L19`, `deploy/regional/s3-content.tf:L56-L59` |
| Content prefixes (default) | `ops-sop/`, `rosa-claude-plugins/`, `managed-notifications/` | Variable | Mount path, IAM, S3 Files | One file system + one publisher role per key | `deploy/regional/variables.tf:L445-L452` |
| Skill link name | `boundary--<collection>--<skill>` | Skill reconciler | Coding agents' skill discovery | One per published `<collection>/skills/<skill>/SKILL.md` per discovery root | `utils/rosa-boundary-skill-sync.sh:L23-L36` |
| Kubeconfig secret | partial ARN `arn:aws:secretsmanager:<region>:<account>:secret:rosa-boundary/clusters/<cluster_id>/kubeconfig` | Not created by any code read here (`UNVERIFIED` who writes it) | kube-proxy `secrets` | One per target cluster, only when sidecar exists | `lambda/create-investigation/handler.py:L649-L653` |
| CloudWatch log groups written by the task | `/ecs/${project}-${stage}` (stdout/stderr, stream prefix `rosa-boundary` or `kube-proxy`); `/ecs/${project}-${stage}/ssm-sessions` (shell transcripts) | Terraform | Domain 05 | — | `deploy/regional/ecs.tf:L26-L40`, `deploy/regional/ecs.tf:L202-L209` |
| Image tool pins | `ocm v1.0.18`, `backplane-cli v1.1.1`, `osdctl v0.68.0`, `yq v4.54.3`, `oc 4.22.22`, `aws 2.43.3`, `claude 2.1.337`, `opencode 2.4.5`, `codex 0.174.0`, `pi 1.8.0`, `fd 10.5.2`, `ripgrep 15.2.0`, `tmux 3.5a` | Containerfile ARG/ENV | Build; inventory at `/usr/local/share/rosa-boundary/tool-versions.json` | One version of each tool | `Containerfile:L67-L119`, `Containerfile:L133`, `Containerfile:L163`, `Containerfile:L207`, `Containerfile:L246`, `Containerfile:L280-L283`, `Containerfile:L324`, `Containerfile:L427` |

---

## 5. States and transitions

### 5.1 Container (entrypoint) phases

| State | Transition | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| `mount-setup` | → `exit 1` (no upload) | TERM/INT/HUP during mount verification/initialization | ECS / signal | Trap installed before mounts are verified prints `audit_sync result=unverified reason=interrupted_mount_setup` | `entrypoint.sh:L194-L200` |
| `mount-setup` | → `exit` non-zero (set -e) | Credential path not a mountpoint, FSTYPE unreadable, or FSTYPE `nfs*` | entrypoint | `verify_credential_mounts` | `entrypoint.sh:L106-L124`, `entrypoint.sh:L199` |
| `mount-setup` | → `home-setup` | Both mounts verified, then `mkdir`, `chown sre:sre`, `chmod 0700` | entrypoint (root) | — | `entrypoint.sh:L129-L137`, `entrypoint.sh:L200-L202` |
| `home-setup` | → `running` | kubeconfig stub, skel copy, reconciler start, agent defaults, workload `runuser` | entrypoint | Each blocking step run through `startup_step` so signals interrupt | `entrypoint.sh:L150-L155`, `entrypoint.sh:L204-L249` |
| `running` | → `cleanup` | TERM/INT/HUP, or workload exit | ECS stop / workload | `trap cleanup TERM INT HUP`, `trap 'cleanup $?' EXIT` | `entrypoint.sh:L201-L202`, `entrypoint.sh:L250-L253` |
| `cleanup` | → `exited` | Writers signalled; watchdog `timeout --kill-after=2 105` wraps `await_writers` (≤3 s) + `sync_to_s3` | entrypoint | Signals during cleanup are no-ops (`trap ':'`) | `entrypoint.sh:L58-L73` |
| `exited` | exit code | workload rc if non-zero, else transfer rc | entrypoint | — | `entrypoint.sh:L71-L72` |

### 5.2 Shell (ECS Exec attachment) as seen by the CLI

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| `requested` | → rejected | caller subject ≠ task tag `oidc_sub` | `requireSessionCreator` | `internal/cmd/join_session.go:L81-L83`, `internal/cmd/join_session.go:L119-L125` |
| `requested` | → rejected | close status not `none`, open requests ≠ 0, seal ≠ `none`, access point absent or not matching task tag `access_point_id` | `requireOpenForJoin` ("best-effort admission check, not an ECS authorization fence") | `internal/cmd/session_close_hook.go:L74-L92` |
| `requested` | → rejected | task `DesiredStatus != RUNNING`; or not RUNNING with `--no-wait` | — | `internal/cmd/join_session.go:L231-L238` |
| `waiting` | → `agent-ready` | task RUNNING (poll 2 s, max 10 min) and `ExecuteCommandAgent` RUNNING (poll 500 ms, max 30 s) | — | `internal/aws/ecs.go:L80`, `internal/aws/ecs.go:L99-L108`, `internal/aws/ecs.go:L216-L234`, `internal/cmd/join_session.go:L249` |
| `agent-ready` | → `attached` | `ExecuteCommand` (retries only `TargetNotConnectedException`, 15 s budget, SDK retries disabled) then plugin child with `/dev/tty` | Admission re-checked immediately before | `internal/cmd/join_session.go:L267-L283`, `internal/aws/ecs.go:L271-L277`, `internal/aws/ecs.go:L322-L352` |
| `attached` | → `detached` | shell `exit`/Ctrl-D, plugin exit, or context cancel | Task keeps running; JSON result `status:"disconnected"`, `task_closed:false` | `internal/cmd/join_session.go:L127-L137`, `internal/cmd/join_session.go:L312-L314` |

### 5.3 OCM credential in the task

| State | Transition | Trigger | Actor | Guard | Cite |
|---|---|---|---|---|---|
| `absent` | → `configured` | `configure ocm` | CLI → helper | Exact-key JSON, approved URL, `ocm whoami` succeeds within 20 s, lock acquired | `utils/rosa-boundary-credential-helper:L158-L235` |
| `configured(gen=G)` | → `configured(gen=G')` | `renew ocm` | CLI renewal worker → helper | Request has `generation ≠ expected_generation`; file generation == expected and `ocm.json` exists, checked under lock | `utils/rosa-boundary-credential-helper:L164-L167`, `utils/rosa-boundary-credential-helper:L219-L228` |
| `configured` | → `configured` (no generation) | plain `configure ocm` (one-shot) | CLI → helper | Generation file removed first, so any running renewal worker's next `renew` fails | `utils/rosa-boundary-credential-helper:L229-L240` |
| `configured` | → `absent` | `clear ocm` | CLI → helper | Under lock removes generation, `ocm.json`, temp request/candidate files and `/home/sre/.kube/config`; advances clear epoch | `utils/rosa-boundary-credential-helper:L246-L262` |
| `configured` | → expired-in-place | Token `exp` passes with no renewal | — | Nothing in the task removes the file; `/etc/profile.d` hook only warns about the Backplane context | `utils/rosa-boundary-backplane-expiry.sh:L54-L78` |
| any | → destroyed | Task stops | ECS | Volumes `ocm-config`/`kubeconfig` are task-scoped (no EFS config) | `deploy/regional/ecs.tf:L101-L109` |

No transition calls an OCM/SSO revocation or logout endpoint: the only token-endpoint operations in `internal/credentials/ocm/auth.go` are device auth, code exchange and refresh `internal/credentials/ocm/auth.go:L104-L110`, `internal/credentials/ocm/auth.go:L159`, `internal/credentials/ocm/auth.go:L329`.

### 5.4 Backplane kubeconfig in the task

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| `stub` (`investigation` context → `http://localhost:${KUBE_PROXY_PORT}`) | written at boot | `KUBE_PROXY_PORT` non-empty | Env is set unconditionally in the base definition | `entrypoint.sh:L159-L175`, `deploy/regional/ecs.tf:L165-L168` |
| any | → `logged-in` | `login backplane <cluster_id>` | `ocm.json` non-empty; `ocm backplane login` rc 0 within 40 s; under lock `ocm.json` still present and clear epoch unchanged | `utils/rosa-boundary-credential-helper:L304-L345`, `utils/rosa-boundary-credential-helper:L294-L299` |
| `logged-in` | → `logged-in` (token replaced) | successful `configure`/`renew` | Only users of contexts whose cluster server matches the Backplane pattern and whose current token has the same `iss`+`sub`; never a symlinked kubeconfig | `utils/rosa-boundary-credential-helper:L79-L107` |
| any | → removed | failed/timed-out/interrupted login; `clear ocm` | — | `utils/rosa-boundary-credential-helper:L318-L336`, `utils/rosa-boundary-credential-helper:L252-L257` |

### 5.5 CLI renewal worker

| State | Transition | Trigger | Guard | Cite |
|---|---|---|---|---|
| not scheduled | stays | no refresh token returned, expiry missing/too near, helper lacks generations marker, or install error | Grant released | `internal/cmd/credentials_renewal.go:L150-L172` |
| scheduled | → refresh cycle | timer at `expiry − lead`, `lead = max(130 s, min(remaining/4, 5 min))`, +3 min if SRE credentials need refresh | — | `internal/cmd/credentials_renewal.go:L29-L34`, `internal/cmd/credentials_renewal.go:L59-L69` |
| refresh cycle | → scheduled | SRE creds valid or re-assumed with same subject; refresh exchange ok; `renew` confirmed | — | `internal/cmd/credentials_renewal.go:L104-L140`, `internal/cmd/credentials_renewal.go:L229-L248` |
| any | → stopped (permanent) | any failure, generation conflict, context cancel (shell exit / Ctrl-C) | Grant released on return; never retried | `internal/cmd/credentials_renewal.go:L82-L96`, `internal/cmd/credentials_renewal.go:L135-L137` |

---

## 6. Data-flow traces

### T-RT-1 Container boot (`entrypoint.sh main`)

1. ECS starts container `rosa-boundary` with `initProcessEnabled = true`; image `ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]`, `CMD ["sleep","infinity"]`; no `USER` directive, so the entrypoint runs as root. `deploy/regional/ecs.tf:L211-L213`, `Containerfile:L502-L503`
2. `set -e`; `export HOME=/root` so root AWS CLI state does not land on EFS. `entrypoint.sh:L187-L192`
3. Install interrupt trap that exits 1 without upload. `entrypoint.sh:L195`
4. `verify_credential_mounts`: for `/home/sre/.config/ocm` and `/home/sre/.kube` require `mountpoint` and `findmnt` FSTYPE not `nfs*`; failure aborts startup. `entrypoint.sh:L106-L124`
5. `initialize_credential_mounts`: `mkdir --parents`, `chown sre:sre`, `chmod 0700`. `entrypoint.sh:L129-L137`
6. Replace traps: `cleanup` on TERM/INT/HUP and on EXIT. `entrypoint.sh:L201-L202`
7. `prepare_home`: if `KUBE_PROXY_PORT` non-empty write `/home/sre/.kube/config` (cluster `investigation`, `server: http://localhost:${KUBE_PROXY_PORT}`) and chown; then `runuser -u sre -- cp -rn /etc/skel-sre/. /home/sre/` (no clobber). `entrypoint.sh:L157-L183`
8. `start_skill_reconciler`: if `BOUNDARY_SKILLS_ENABLED` (default `1`) and helper readable, background `runuser --user sre -- env HOME=/home/sre bash /usr/local/libexec/rosa-boundary-skill-sync.sh`. `entrypoint.sh:L86-L92`
9. If `CLAUDE_CODE_USE_BEDROCK` (default `1`) is `1`: export it; if `AWS_REGION` empty derive it from `${ECS_CONTAINER_METADATA_URI_V4}/task` TaskARN (curl `--max-time 3`); fall back to `us-east-1`. `entrypoint.sh:L208-L227`
10. `configure_agent_defaults` (as `sre`) when `BOUNDARY_AI_USE_BEDROCK` (default: value of `CLAUDE_CODE_USE_BEDROCK`, default `1`) is `1`; failure is a warning only. `entrypoint.sh:L141-L147`, `entrypoint.sh:L229`
11. Warn if neither `S3_AUDIT_ESCROW` nor (`S3_AUDIT_BUCKET`+`CLUSTER_ID`+`INVESTIGATION_ID`) is set. `entrypoint.sh:L232-L235`
12. Print reaping notices (`TASK_TIMEOUT` informational; 8-hour notice unconditional). `entrypoint.sh:L238-L242`
13. `runuser -u sre -- "${@:-sleep infinity}" &`; `wait`; then `cleanup "$rc"`. `entrypoint.sh:L248-L253`

Outputs: stdout/stderr go to `awslogs` group `/ecs/${project}-${stage}`, stream prefix `rosa-boundary`. `deploy/regional/ecs.tf:L202-L209`

### T-RT-2 Shutdown and task escrow attempt

1. `cleanup`: neutralize further signals, clear EXIT trap, `kill -TERM` the workload, stop the reconciler. `entrypoint.sh:L58-L65`
2. Run `await_writers` (30 × 0.1 s) then `sync_to_s3` in a fresh `bash -c` under `timeout --kill-after=2 105`. `entrypoint.sh:L66-L67`, `entrypoint.sh:L77-L83`
3. `sync_to_s3`: mint attempt UUID; read task ID from ECS metadata (`curl --fail --max-time 3`); require task `^[a-f0-9]{32}$` and investigation `^[a-zA-Z0-9_-]+$`, else log `reason=missing_correlation` and return 1 without upload. `entrypoint.sh:L23-L32`
4. Destination base: `S3_AUDIT_ESCROW` if set, else `s3://${S3_AUDIT_BUCKET}/${CLUSTER_ID}/${investigation}/<UTC date>/<task>`; must start `s3://`. `entrypoint.sh:L33-L39`
5. `timeout --foreground --kill-after=2 <sync_seconds> aws s3 sync /home/sre <base>/attempts/<attempt>/workspace/ --exclude ".config/ocm/*" --exclude ".kube/*" --no-follow-symlinks --quiet`; `sync_seconds` = `SYNC_TIMEOUT` if 1–85 else 85. `entrypoint.sh:L12-L19`, `entrypoint.sh:L40-L43`
6. Log `audit_sync result=unverified transfer_rc=<rc> …` regardless of rc. `entrypoint.sh:L44-L46`
7. Write `report.json` `{schema_version:1, investigation_id, task_id, attempt_id, workspace_uri, transfer_rc, status:"unverified"}` via `aws s3 cp -` with 6 s timeout. `entrypoint.sh:L47-L54`
8. Exit with workload rc if non-zero, else transfer rc. `entrypoint.sh:L68-L72`

Identity: task role `s3:PutObject` on `<audit-bucket>/*` and `s3:ListBucket`; explicit Deny on `_boundary-close/*` and `*/*/reaper-final-backup/*`. `deploy/regional/iam.tf:L92-L105`. Time budget fits `stopTimeout = 120`. `deploy/regional/ecs.tf:L127`, `entrypoint.sh:L3-L10`

### T-RT-3 `session join <session-id>`

1. Args validated; `--auto-close` incompatible with `--no-wait`/custom `--command`; `--renew-ocm` requires default container, default command and waiting; a controlling terminal is required. `internal/cmd/cli.go:L446-L461`, `internal/cmd/join_session.go:L140-L160`
2. Build ECS client from cached SRE credentials. `internal/cmd/join_session.go:L36-L43`
3. `DescribeTasks` → read tags `cluster_id`, `investigation_id`, `access_point_id`, `oidc_sub`. `internal/cmd/session_close_hook.go:L56-L72`
4. `requireSessionCreator`: ID-token subject must equal `oidc_sub`. `internal/cmd/join_session.go:L81-L83`
5. `requireOpenForJoin` through the close-status Lambda action (domain 03/teardown). `internal/cmd/join_session.go:L84-L100`
6. Optional auto-close intent registration. `internal/cmd/join_session.go:L101-L105`
7. `connectToSession`: describe task, require `DesiredStatus == RUNNING`, wait for RUNNING, wait for Exec agent (30 s). `internal/cmd/join_session.go:L225-L251`
8. Open `/dev/tty`; if `--renew-ocm`, run interactive OCM setup now (T-RT-5). `internal/cmd/join_session.go:L255-L262`
9. Re-run admission. `internal/cmd/join_session.go:L267-L272`
10. `ecs:ExecuteCommand` with `Interactive: true`, container `--container` (default `rosa-boundary`), command `--command` (default `runuser -u sre -- sh -c 'cd ~ && exec bash --login'`). `internal/aws/ecs.go:L263-L270`, `internal/cmd/cli.go:L462-L463`, `internal/cmd/root.go:L22`
11. Banner rendered **locally to the workstation tty** (operator = `email`/`preferred_username`/`name` claim; profile, region, ECS cluster, session, target cluster, investigation from live task tags). Suppressed for JSON output, `--no-wait`, `TERM=dumb`. `internal/cmd/join_session.go:L289-L304`, `internal/cmd/session_banner.go:L91-L114`, `internal/cmd/session_banner.go:L137-L153`
12. Save terminal state; run `session-manager-plugin <session-json> <region> StartSession "" {"Target":…} https://ssm.<region>.amazonaws.com` as a child with tty on stdin/stdout/stderr and SRE credentials in env; restore terminal on every exit path. `internal/cmd/terminal_state.go:L43-L67`, `internal/aws/session.go:L96-L125`
13. The renewal worker (if any) runs concurrently and is cancelled and joined when the plugin returns. `internal/cmd/join_session.go:L194-L210`
14. After exit: close-hook handling, then `status:"disconnected"`. `internal/cmd/join_session.go:L113-L114`

IAM for step 10: SRE role `ecs:ExecuteCommand` on the cluster ARN plus on `*` conditioned `ecs:ResourceTag/<abac_tag_key> == aws:PrincipalTag/<abac_tag_key>`; `ssm:StartSession` on `ecs:*:*:task/*` and document `AWS-StartInteractiveCommand`; `ssmmessages:OpenDataChannel`; `kms:Decrypt`/`GenerateDataKey` on `*`. `deploy/regional/iam.tf:L194-L213`, `deploy/regional/iam.tf:L251-L274`. Task side: `ssmmessages:Create/Open{Control,Data}Channel`, KMS on the exec-session key, CloudWatch log-stream writes on the `ssm-sessions` group. `deploy/regional/iam.tf:L142-L187`. Transcript: cluster `execute_command_configuration` `logging = "OVERRIDE"`, encrypted CloudWatch group, KMS key. `deploy/regional/ecs.tf:L10-L19`

### T-RT-4 `session credentials configure ocm <session-id>` (one-shot)

1. Resolve OCM environment from profile `OCMURL`/`--ocm-url` (aliases → one of three canonical URLs; empty → read only `url` from local `ocm.json`). `internal/cmd/credentials_ocm.go:L155-L159`, `internal/credentials/ocm/environment.go:L19-L49`, `internal/credentials/ocm/environment.go:L52-L87`
2. `prepareCredentialSession`: task `Status == RUNNING`, Exec agent ready (30 s). No creator or close-status check in the CLI on this path. `internal/cmd/credentials_ocm.go:L437-L458`
3. Acquire a **fresh** OCM token on the workstation (auth-code with loopback listener `127.0.0.1:9998` + state + PKCE, or device flow with PKCE); no cache read or write; refresh token zeroed (`accessTokenOnly`). `internal/credentials/ocm/auth.go:L56-L59`, `internal/credentials/ocm/auth.go:L207-L249`, `internal/credentials/ocm/auth.go:L393-L401`
4. `ecs:ExecuteCommand` on container `rosa-boundary` with the fixed string `runuser --user=sre -- /usr/local/bin/rosa-boundary-credential-helper configure ocm`. `internal/cmd/credentials_ocm.go:L388-L401`, `internal/credentials/ocm/transfer.go:L18`
5. CLI runs the plugin with pipes (stderr discarded), 1-minute protocol timeout, 1 MiB output cap. `internal/credentials/ocm/transfer.go:L43-L49`, `internal/credentials/ocm/transfer.go:L162-L181`
6. Helper: `umask 077`, `stty -echo` (fail closed), print `GENERATIONS` then `READY`. `utils/rosa-boundary-credential-helper:L118-L129`
7. CLI, on `READY`, writes one line: base64(JSON request) + `\n` (≤ 65536 encoded bytes); keeps stdin open. `internal/credentials/ocm/transfer.go:L77-L85`, `internal/credentials/ocm/transfer.go:L216-L241`
8. Helper: `read -r -t 30 -n 65537`; base64-decode into a 0600 temp file in the OCM mount; require exact key sets (`access_token,url` or `+generation`; for `renew` all four); reject control characters in URL; URL in allow-list. `utils/rosa-boundary-credential-helper:L131-L188`
9. Helper builds candidate `{access_token, client_id, scopes, token_url, url}` and validates with `ocm whoami` (20 s, output discarded, `OCM_CONFIG`/`OCM_KEYRING`/`OCM_URL` unset). `utils/rosa-boundary-credential-helper:L190-L212`
10. Under `flock`: remove generation file, `mv` candidate → `ocm.json`, write generation if supplied, best-effort Backplane token refresh, print `SUCCESS`. `utils/rosa-boundary-credential-helper:L215-L243`
11. CLI closes stdin after `SUCCESS`; rejects duplicate markers, success-before-ready, oversize output; requires exactly one ready and one success. `internal/credentials/ocm/transfer.go:L204-L215`, `internal/credentials/ocm/transfer.go:L243-L262`, `internal/credentials/ocm/transfer.go:L294-L311`
12. CLI prints a Backplane-login reminder using the task's `cluster_id` tag; it does not log in. `internal/cmd/credentials_ocm.go:L490-L501`

Channel: ECS Exec stdin over the SSM data channel, encrypted with the exec-session KMS key; helper disables echo so the request is not echoed into the logged session output. `deploy/regional/ecs.tf:L11-L18`, `utils/rosa-boundary-credential-helper:L122-L126`. Whether the SSM transcript nevertheless records stdin is AWS behaviour (`UNVERIFIED`; see Q-RT-2).

### T-RT-5 Renewal (`session create` default when connecting, `session join --renew-ocm`, `configure ocm --auto-renew`)

1. `AcquireForAttachment`: same interactive request, but a returned refresh token is retained in `AttachmentGrant` (process memory only). `internal/credentials/ocm/auth.go:L74-L84`, `internal/credentials/ocm/auth.go:L386-L391`
2. `installAttachmentOCM`: if a grant exists and the expiry is schedulable, mint a generation; transfer via `ConfigureAttachment`, which sends the generation only when the helper advertised the `GENERATIONS` marker before `READY`. `internal/cmd/credentials_renewal.go:L150-L160`, `internal/credentials/ocm/transfer.go:L61-L75`, `internal/cmd/credentials_ocm.go:L405-L413`
3. Worker loop: wait; refresh SRE credentials if they expire within 120 s (full OIDC re-login, 3-minute cap, same-subject check); OCM refresh (20 s, no redirects, no interactive fallback); mint new generation; Exec `…helper renew ocm` with `{access_token,url,generation,expected_generation}` under a 100 s context. `internal/cmd/credentials_renewal.go:L94-L141`, `internal/cmd/credentials_renewal.go:L175-L184`, `internal/cmd/credentials_renewal.go:L207-L227`, `internal/credentials/ocm/auth.go:L86-L111`
4. Stops: shell exit (attached modes) or Ctrl-C/SIGTERM (`--auto-renew`), or any failure. Stopping "does not clear credentials or stop the session". `internal/cmd/join_session.go:L205-L208`, `internal/cmd/cli.go:L507-L522`
5. `session create`: OCM authorization starts in parallel with task startup; a token within 2 minutes of expiry after startup is replaced by a new authorization. Renewal enabled only when configuring, connecting, waiting and not `--no-ocm-renewal`. `internal/cmd/start_session.go:L162-L186`, `internal/cmd/credentials_ocm.go:L284-L308`, `internal/cmd/start_session.go:L232-L234`

### T-RT-6 Backplane login (session create only)

1. After a successful OCM configure at `session create`, CLI runs `ecs:ExecuteCommand` with `runuser --user=sre -- /usr/local/bin/rosa-boundary-credential-helper login backplane '<cluster_id>'` (single-quoted; ID 1–512 chars, no control chars). `internal/cmd/start_session.go:L486-L496`, `internal/cmd/credentials_ocm.go:L506-L514`, `internal/credentials/ocm/transfer.go:L28`, `internal/credentials/ocm/transfer.go:L87-L95`
2. Helper records the clear epoch, requires non-empty `ocm.json`, runs `ocm backplane login -- <id>` with a 40 s timeout as `sre`. `utils/rosa-boundary-credential-helper:L304-L326`
3. On failure: remove kubeconfig, emit last 3 output lines (≤300 chars each, control sequences and protocol markers stripped) behind `__ROSA_BOUNDARY_BACKPLANE_MESSAGE__`. `utils/rosa-boundary-credential-helper:L269-L281`, `utils/rosa-boundary-credential-helper:L327-L337`
4. On success: under lock require `ocm.json` present and epoch unchanged; else remove kubeconfig and fail. `utils/rosa-boundary-credential-helper:L338-L344`
5. CLI surfaces the sanitized message (≤400 runes) or a generic error; a failed login is a warning, the session stays up. `internal/credentials/ocm/transfer.go:L108-L133`, `internal/cmd/credentials_ocm.go:L506-L524`

Backplane decides cluster validity and authorization `[service-enforced]`. `utils/rosa-boundary-credential-helper:L301-L303`

### T-RT-7 `session credentials clear ocm <session-id>`

1. `prepareCredentialSession` (RUNNING + agent). `internal/cmd/credentials_ocm.go:L223-L231`
2. Exec `runuser --user=sre -- …helper clear ocm`; no payload; success marker required. `internal/cmd/credentials_ocm.go:L235-L246`, `internal/credentials/ocm/transfer.go:L142-L145`
3. Helper removes local state and advances the epoch (§5.3). Nothing is sent to SSO/OCM.

### T-RT-8 `session upload <session-id> <local-file> [remote-path]`

1. Local file must be regular; remote path default = basename; must not be empty, end in `/`, or contain control characters. `internal/cmd/session_upload.go:L268-L299`
2. Same admission as join: creator check and open-for-join check. `internal/cmd/session_upload.go:L301-L321`
3. Wait for RUNNING and Exec agent. `internal/cmd/session_upload.go:L325-L341`
4. Exec on `rosa-boundary`: `runuser -u sre -- sh -c '<script>'`; script `cd ~`, decodes the base64 path, refuses directory (and existing destination unless `--overwrite`), `mktemp "$dest.rosa-upload.XXXXXXXX"`, `stty raw -echo`, prints READY, `head -c <size>`, checks size, `sha256sum`, installs with `ln -T` (no overwrite) or `mv -fT`, prints SUCCESS `<size> <sha256>`. `internal/cmd/session_upload.go:L224-L266`
5. CLI streams exactly `size` bytes after READY, hashing locally; verifies remote size and digest; output cap 64 KiB. `internal/cmd/session_upload.go:L88-L134`, `internal/cmd/session_upload.go:L167-L194`

Lands: any path writable by `sre` (relative paths resolve under `/home/sre`, i.e. EFS; absolute paths such as `/tmp/…` are allowed). `internal/cmd/session_upload.go:L230-L234`, `internal/cmd/cli.go:L470-L472`

### T-RT-9 Published content → task → skills

1. Publisher role (GitHub Actions OIDC) writes objects under its own prefix: `s3:ListBucket` (prefix-conditioned), `s3:PutObject`/`DeleteObject`/`AbortMultipartUpload`, KMS via S3 with object-ARN encryption context. Granted only where `content_publisher_role_arns` is supplied. `deploy/regional/iam-content.tf:L69-L142`
2. Bucket: versioned, public access blocked, SSE `aws:kms`, policy denies non-TLS and foreign encryption. `deploy/regional/s3-content.tf:L62-L106`, `deploy/regional/s3-content.tf:L108-L188`
3. Optional replication to other regions' content buckets (source region only). `deploy/regional/s3-content.tf:L251-L254`
4. One S3 Files file system per prefix (service role synchronizes), mount targets one per AZ with SG allowing TCP 2049 only from the Fargate SG. `deploy/regional/s3-files.tf:L3-L19`, `deploy/regional/s3-files.tf:L48-L68`
5. Task definition mounts each as `content-<key>` read-only at `/opt/rosa-content/<prefix>`. `deploy/regional/ecs.tf:L76-L85`, `deploy/regional/ecs.tf:L178-L184`
6. Skill reconciler (every `BOUNDARY_SKILL_RECONCILE_INTERVAL`, default 60 s, 5–86400): for each non-symlink `/opt/rosa-content/rosa-claude-plugins/<collection>/skills/<skill>/SKILL.md`, `ln -sfT` into `~/.claude/skills` and `~/.agents/skills` as `boundary--<collection>--<skill>`; removes only stale managed links; preserves conflicting entries; lock `~/.boundary-skills.lock`. `utils/rosa-boundary-skill-sync.sh:L17-L47`, `utils/rosa-boundary-skill-sync.sh:L50-L61`, `utils/rosa-boundary-skill-sync.sh:L64-L89`
7. The task role additionally holds direct S3 read (`s3:GetObject`, `GetObjectVersion`, prefix-conditioned `ListBucket`, `kms:Decrypt` via S3). `deploy/regional/iam-content.tf:L147-L187`

### T-RT-10 Coding agent → Bedrock

1. Task env: `AWS_REGION`, `CLAUDE_CODE_USE_BEDROCK=1`, `ANTHROPIC_MODEL=<claude_default_model>`, `BOUNDARY_CODEX_BEDROCK_MODEL=<codex_default_model>`, `DISABLE_INSTALLATION_CHECKS=1`. `deploy/regional/ecs.tf:L136-L160`
2. Boot seeds (never overwriting existing `.json`/`.jsonc`): `~/.codex/config.toml` (provider `amazon-bedrock-runtime`, only if the Codex model is set), `~/.pi/agent/settings.json` (`defaultProvider: amazon-bedrock`), `~/.config/opencode/opencode.json` (`amazon-bedrock/<model>`); skel supplies `~/.claude/settings.json` with `CLAUDE_CODE_USE_BEDROCK=1`, `DISABLE_AUTOUPDATER=1`. `utils/rosa-boundary-agent-defaults.py:L11-L29`, `utils/rosa-boundary-agent-defaults.py:L49-L81`, `skel/sre/.claude/settings.json:L1-L7`
3. Agent signs with task-role credentials. Task role: `bedrock:InvokeModel`, `InvokeModelWithResponseStream`, `ListInferenceProfiles` on `bedrock:*:*:inference-profile/*` and `bedrock:*:*:foundation-model/*`; `GetInferenceProfile` on local-region profiles; `InvokeModel` on `project/default`. `deploy/regional/iam.tf:L107-L140`
4. `bedrock-runtime.<region>` resolves (private DNS) to an interface endpoint whose policy allows only the task role, only `InvokeModel*`, only this account's inference profiles, AWS foundation models and the regional default project; SG ingress 443 only from the Fargate SG. `deploy/regional/bedrock-endpoint.tf:L21-L63`
5. Account-level model agreements are created from the `bedrock_model_agreements` manifest (model ID → pinned offer ID); `claude_default_model` must map to a foundation model in that manifest when the manifest is non-empty. `deploy/account/bedrock-model-agreements.tf:L19-L40`, `deploy/regional/variables.tf:L87-L96`
6. Invocation logging (account/region-wide, text only) to CloudWatch `/aws/bedrock/${project}-${stage}/model-invocations` with large bodies to bucket `<bucket_name>-bedrock-invocations` prefix `large-data`. `deploy/regional/bedrock-logging.tf:L48-L54`, `deploy/regional/bedrock-logging.tf:L60-L76`, `deploy/regional/bedrock-large-payloads.tf:L3-L6`
7. Budget: monthly cost budget with 50/80/100 % e-mail notifications; "do not limit or stop inference". `deploy/account/bedrock-budget.tf:L1-L30`

### T-RT-11 `rta` from a shell (junction)

1. Binary: static, stripped, built from `components/trusted-actions` in the same checkout; build verifier rejects SUID/SGID/group- or world-writable and any leftover Go toolchain. `Containerfile:L358-L382`, `build/verify_sre_tools.py:L179-L192`
2. Server: env `RTA_SERVER` present only when `rta_server_url != ""` (trailing `/` trimmed). `deploy/regional/ecs.tf:L169-L176`
3. Token: `--token`, else `ocmconfig.Load()` → OCM SDK connection built from the config's access/refresh tokens; bearer header per request. Refuses to send credentials over plain HTTP to a non-loopback server. `components/trusted-actions/internal/rta/auth.go:L12-L45`, `components/trusted-actions/internal/rta/client.go:L48-L65`
4. Consequence in a Boundary task: the config the helper writes contains an access token only (step 9 of T-RT-4), so `rta` authenticates as the OCM user for as long as that token is valid. Authorization is TA's `[service-enforced]` (domain 06).

### T-RT-12 `neighbors for <cluster>` (in-task helper)

Reads only: requires `ocm whoami` to succeed, validates identifiers against `^[a-zA-Z0-9_-]+$` before interpolating into OCM search, issues `ocm get` against `clusters_mgmt` and `osd_fleet_mgmt` paths, prints one JSON object `{cluster_id,type,neighbors}`; `neighbors schema` prints its JSON Schema. Identity: the task's OCM token. Writes nothing. `utils/neighbors:L73-L77`, `utils/neighbors:L88-L107`, `utils/neighbors:L178-L179`

---

## 7. Resource lifecycle

| Resource | Created by / when | Mutated by | Destroyed by / when | What survives | Cite |
|---|---|---|---|---|---|
| `/home/sre` content (EFS) | Skel copy at each boot (missing paths only); user/agents; `session upload`; skill links; agent defaults | Any task of the investigation, any shell | Not by this domain (teardown) | Survives task stop; shared by successive tasks | `entrypoint.sh:L177-L182`, `skel/README.md:L24-L28` |
| `/home/sre/.config/ocm/*` | Helper | Helper | Task stop (task-scoped volume); `clear ocm` removes files but keeps lock and epoch files | Nothing after task stop | `deploy/regional/ecs.tf:L101-L105`, `utils/rosa-boundary-credential-helper:L252-L260` |
| `/home/sre/.kube/config` | Entrypoint stub; Backplane login; user | Helper token refresh; user | `clear ocm`; failed login; task stop | Nothing after task stop | `entrypoint.sh:L159-L173`, `utils/rosa-boundary-credential-helper:L252-L257` |
| OCM access token (as a bearer credential at Red Hat SSO) | SSO on workstation authorization/refresh | — | Expiry only; no revocation call in source | Valid until `exp` even after clear/stop | `internal/credentials/ocm/auth.go:L104-L110` |
| OCM refresh grant | SSO, returned to CLI | — | `Release()` zeroes the in-memory copy on worker stop / failure; never serialized | Server-side validity after release is `UNVERIFIED` | `internal/credentials/ocm/auth.go:L61-L72`, `internal/cmd/credentials_renewal.go:L94-L96` |
| SSM shell session | `ecs:ExecuteCommand` | — | Plugin exit / shell exit | CloudWatch transcript (domain 05) | `internal/aws/ecs.go:L263-L270` |
| Task escrow attempt objects | Entrypoint at shutdown | — | Not by task (no delete permission granted) | Domain 05 | `deploy/regional/iam.tf:L92-L105` |
| Skill links | Reconciler | Reconciler (retarget) | Reconciler when skill retired; persists on EFS otherwise | Links persist on EFS across tasks | `utils/rosa-boundary-skill-sync.sh:L39-L46` |
| Agent default configs | Agent-defaults helper at boot if absent | User | Never by helper | Persist on EFS | `utils/rosa-boundary-agent-defaults.py:L11-L15` |
| Content objects | Publisher role | Publisher role; S3 Files service role | Publisher delete; noncurrent versions after `content_noncurrent_version_days` (30) | — | `deploy/regional/s3-content.tf:L193-L209` |
| Container stdout/stderr log events | awslogs driver | — | `log_retention_days` (default 7) | — | `deploy/regional/ecs.tf:L26-L31`, `deploy/regional/variables.tf:L230-L233` |
| Bedrock invocation logs | Bedrock service | — | `retention_days` (default 90) for group and large-payload bucket | — | `deploy/regional/bedrock-logging.tf:L48-L51`, `deploy/regional/bedrock-large-payloads.tf:L43-L45` |

---

## 8. Junction assertions

| ID | Assertion | Enforcement | Enforced where | Test evidence |
|---|---|---|---|---|
| A-RT-1 | A task refuses to start its workload unless `/home/sre/.config/ocm` and `/home/sre/.kube` are separate non-NFS mounts | `[code-enforced]` | `entrypoint.sh:L106-L124` | `tests/shell/entrypoint.bats:L107-L141` |
| A-RT-2 | The per-investigation task definition always carries the two empty credential volumes and their mounts, and drops any base mount that would mask them | `[code-enforced]` | `lambda/create-investigation/handler.py:L592-L640`, `lambda/create-investigation/handler.py:L658-L693` | `lambda/create-investigation/test_handler.py` (not line-cited; owned by domain 03) |
| A-RT-3 | Only an OCM **access token** (plus URL and non-secret generation metadata) can be installed by the helper; refresh/offline/unknown fields are rejected | `[code-enforced]` | `utils/rosa-boundary-credential-helper:L156-L175`; CLI side `internal/credentials/ocm/request.go:L8-L14`, `internal/credentials/ocm/auth.go:L393-L401` | `tests/shell/credential-helper.bats:L122-L134` |
| A-RT-4 | The helper writes credential material only under the two task-scoped mounts (fixed paths) | `[code-enforced]` for the helper; `[convention-only]` for anything else `sre` does (see A-RT-16) | `utils/rosa-boundary-credential-helper:L7-L8`, `utils/rosa-boundary-credential-helper:L140-L148` | `tests/shell/credential-helper.bats:L84-L105` |
| A-RT-5 | OCM URL installed is one of three canonical API URLs | `[code-enforced]` twice | `internal/credentials/ocm/request.go:L26-L28`, `utils/rosa-boundary-credential-helper:L27-L36`, `utils/rosa-boundary-credential-helper:L181-L188` | `tests/shell/credential-helper.bats:L135-L150` |
| A-RT-6 | A token is installed only after `ocm whoami` succeeds with it; on failure the previous config is preserved | `[code-enforced]` + `[service-enforced]` (OCM validates) | `utils/rosa-boundary-credential-helper:L200-L212` | `tests/shell/credential-helper.bats:L151-L164` |
| A-RT-7 | A renewal can replace only the generation it installed; a clear or a newer configure wins | `[code-enforced]` | `utils/rosa-boundary-credential-helper:L219-L235` | `tests/shell/credential-helper.bats:L238-L262`, `tests/shell/credential-helper.bats:L263-L309`, `internal/cmd/credentials_renewal_test.go:L33-L96` |
| A-RT-8 | A Backplane login that overlaps a `clear ocm` leaves no kubeconfig | `[code-enforced]` | `utils/rosa-boundary-credential-helper:L288-L299`, `utils/rosa-boundary-credential-helper:L318-L319` | `tests/shell/credential-helper.bats:L419-L432`, `tests/shell/credential-helper.bats:L446-L461`, `tests/shell/credential-helper.bats:L536-L556` |
| A-RT-9 | Task escrow excludes `.config/ocm/*` and `.kube/*` and does not follow symlinks | `[code-enforced]` | `entrypoint.sh:L42-L43` | `tests/shell/entrypoint.bats:L178-L205` |
| A-RT-10 | A task cannot write `_boundary-close/*` or `*/*/reaper-final-backup/*` in the audit bucket | `[IAM-enforced]` | `deploy/regional/iam.tf:L100-L102` | none found in this domain |
| A-RT-11 | A task can `PutObject` to any other key of the audit bucket, including other investigations' prefixes | `[IAM-enforced]` (permission exists; nothing narrows it) | `deploy/regional/iam.tf:L98` | none found |
| A-RT-12 | Every task escrow attempt reports `status:"unverified"` regardless of transfer rc | `[code-enforced]` | `entrypoint.sh:L44-L51` | `tests/shell/entrypoint.bats:L232-L248` |
| A-RT-13 | ECS Exec into a task requires the caller's principal tag `<abac_tag_key>` to equal the task's resource tag | `[IAM-enforced]` | `deploy/regional/iam.tf:L202-L213` | none found in this domain (domain 02) |
| A-RT-14 | `session join` and `session upload` additionally require ID-token subject == task tag `oidc_sub` and an open investigation | `[code-enforced]` (CLI only; a direct `aws ecs execute-command` is bound only by A-RT-13) | `internal/cmd/join_session.go:L117-L125`, `internal/cmd/session_upload.go:L303-L321` | `internal/cmd/join_session_test.go` (file present; not line-cited) |
| A-RT-15 | `session credentials configure\|clear ocm <id>` has no CLI-side creator or close-status check; only A-RT-13 applies | `[IAM-enforced]` only | `internal/cmd/credentials_ocm.go:L437-L458` | `internal/cmd/credentials_guidance_test.go:L91-L148` (covers discovery filter only) |
| A-RT-16 | In-container `sre` has passwordless root | `[code-enforced]` in image (sudoers) | `Containerfile:L462-L466` | none found |
| A-RT-17 | All tasks in a deployment share one task role; AWS calls from a shell are not attributable to a person by role identity | `[IAM-enforced]` (single role in definition; Lambda copies `taskRoleArn`) | `deploy/regional/ecs.tf:L69`, `lambda/create-investigation/handler.py:L704-L707` | none found |
| A-RT-18 | Published content is read-only to tasks: mount `readOnly`, file-system policy denies `ClientWrite`/`ClientRootAccess` to all principals and `ClientMount` to all but the task role, task role denied S3 mutation on the content bucket | `[IAM-enforced]` | `deploy/regional/ecs.tf:L179-L183`, `deploy/regional/s3-files.tf:L75-L117`, `deploy/regional/iam-content-files.tf:L90-L101` | none found |
| A-RT-19 | The Bedrock Runtime interface endpoint accepts only the task role and only model/profile/default-project invocation | `[IAM-enforced]` (endpoint policy) | `deploy/regional/bedrock-endpoint.tf:L41-L63` | none found |
| A-RT-20 | Task-role IAM does not restrict which model or region is invoked (`bedrock:*:*:…/*`); model allow-listing rests on account agreements and the default-model validation | `[convention-only]` at IAM; `[service-enforced]` by Bedrock agreement state | `deploy/regional/iam.tf:L113-L120`, `deploy/regional/bedrock-endpoint.tf:L38-L40` | none found |
| A-RT-21 | The plugin child never inherits ambient workstation AWS credentials | `[code-enforced]` | `internal/aws/session.go:L181-L210` | `internal/aws/session_test.go:L16-L60` |
| A-RT-22 | The refresh grant never leaves the workstation process | `[code-enforced]` (unexported field, request type has no such field) | `internal/credentials/ocm/auth.go:L61-L65`, `internal/credentials/ocm/request.go:L8-L14` | `tests/shell/credential-helper.bats:L122-L134` |
| A-RT-23 | Skill sync never copies content, never follows symlinked collections/skills, never overwrites a non-managed entry | `[code-enforced]` | `utils/rosa-boundary-skill-sync.sh:L7-L14`, `utils/rosa-boundary-skill-sync.sh:L23-L36` | `tests/shell/skill-sync.bats:L66-L105` |
| A-RT-24 | Image SRE tools are version-pinned and verified: GitHub assets by published SHA256; `aws` by detached GPG signature; `oc` by GPG-signed checksum list; signer fingerprints pinned; keys committed with provenance | `[code-enforced]` at build | `build/sre_tools.py:L19-L23`, `build/sre_tools.py:L138-L152`, `build/sre_tools.py:L221-L242`, `build/keys/PROVENANCE.txt:L1-L17` | `build/test_sre_tools.py` (present) |
| A-RT-25 | No shipped coding agent, search tool or `rta` file carries SUID/SGID | `[code-enforced]` at build (final-stage verifier run as `sre`) | `build/verify_sre_tools.py:L86-L96`, `build/verify_sre_tools.py:L99-L105`, `build/verify_sre_tools.py:L186-L187`, `Containerfile:L488-L497` | `build/test_agent_automation.py`, `build/test_rta_image.py` (present) |
| A-RT-26 | A `rta` run is not bound to a Boundary session or investigation; it carries only the OCM identity | `[service-enforced]` (TA) | `components/trusted-actions/internal/rta/auth.go:L12-L45` | domain 06 |

---

## 9. Artifacts and evidence

| Artifact | Location / name pattern | Writer | Reader | Retention / immutability | Cite |
|---|---|---|---|---|---|
| Entrypoint log lines (`audit_sync …`, warnings, region detection) | CloudWatch `/ecs/${project}-${stage}`, stream prefix `rosa-boundary` | Entrypoint via awslogs | Domain 05 | `log_retention_days` (default 7) | `deploy/regional/ecs.tf:L26-L31`, `entrypoint.sh:L41-L46` |
| Shell transcript | CloudWatch `/ecs/${project}-${stage}/ssm-sessions`, KMS-encrypted | ECS Exec agent with task role | Domain 05 | `retention_days` (default 90) | `deploy/regional/ecs.tf:L33-L40`, `deploy/regional/iam.tf:L155-L174` |
| Task escrow workspace copy | `s3://<audit>/<cluster_id>/<investigation_id>/<YYYYMMDD>/<task>/attempts/<uuid>/workspace/` | Entrypoint (root, task role) | Domain 05 | Domain 05 | `entrypoint.sh:L33-L43` |
| Task escrow report | `…/attempts/<uuid>/report.json` | Entrypoint | Domain 05 | Domain 05 | `entrypoint.sh:L47-L51` |
| Session banner | Workstation tty only (not sent through the Exec channel) | CLI | Operator | Not persisted | `internal/cmd/join_session.go:L300-L304` |
| Upload confirmation | CLI stdout `Uploaded "<path>" (<n> bytes, sha256 <d>)` or JSON `{session_id, remote_path, size_bytes, sha256, status:"uploaded"}` | CLI | Operator | Not persisted by Boundary | `internal/cmd/session_upload.go:L355-L361` |
| Tool inventory | `/usr/local/share/rosa-boundary/tool-versions.json` in image (tool, pin, actual version, arch, source URL, sha256, signer) | Build | Anyone in the task | Image-lifetime | `Containerfile:L427`, `build/sre_tools.py:L258-L261` |
| Bedrock invocation records | CloudWatch `/aws/bedrock/${project}-${stage}/model-invocations`; S3 `<bucket_name>-bedrock-invocations/large-data/AWSLogs/<account>/BedrockModelInvocationLogs/…` | Bedrock service | Domain 05 | `retention_days` | `deploy/regional/bedrock-logging.tf:L48-L54`, `deploy/regional/bedrock-large-payloads.tf:L72-L82` |
| Credential-operation debug lines | Workstation stderr at debug verbosity (SSM connection ID, protocol milestones; never payload) | CLI | Operator | Not persisted | `internal/cmd/credentials_ocm.go:L395-L404` |

Credential files (`ocm.json`, kubeconfig) are deliberately **not** artifacts: excluded from escrow and destroyed with the task (A-RT-9, §7).

---

## 10. Failure modes and partial states

| ID | Condition | Resulting state | Recovery in source | Cite |
|---|---|---|---|---|
| F-RT-1 | Credential path missing or NFS-backed at boot | Entrypoint exits non-zero before any workload; no upload | None (definition must be fixed) | `entrypoint.sh:L106-L124` |
| F-RT-2 | SIGTERM during mount setup | Exit 1, log `reason=interrupted_mount_setup`, no escrow | None | `entrypoint.sh:L195` |
| F-RT-3 | Agent-defaults helper fails | Warning, startup continues | None needed | `entrypoint.sh:L143-L145` |
| F-RT-4 | Skill content mount missing/unreadable | Reconciler logs and retries each interval; existing links preserved | Automatic retry | `utils/rosa-boundary-skill-sync.sh:L20`, `utils/rosa-boundary-skill-sync.sh:L75-L83` |
| F-RT-5 | Metadata endpoint unavailable or `INVESTIGATION_ID` invalid at shutdown | No upload; `reason=missing_correlation`; exit 1 | None | `entrypoint.sh:L25-L32` |
| F-RT-6 | No destination configured | No upload; `reason=missing_destination` | None | `entrypoint.sh:L36-L39` |
| F-RT-7 | Sync exceeds 85 s (or `SYNC_TIMEOUT`) | Partial objects under the attempt prefix; report records non-zero `transfer_rc` if the 6 s report write succeeds | A later task's shutdown makes a new attempt; no resume | `entrypoint.sh:L42-L55` |
| F-RT-8 | Whole shutdown exceeds 105 s (+2 s kill) or ECS kills at `stopTimeout` 120 s | Possibly partial upload with **no** report | None in task | `entrypoint.sh:L66-L70`, `tests/shell/entrypoint.bats:L276-L316` |
| F-RT-9 | Other shells/tasks write during sync | Copy may be inconsistent; explicitly not authoritative | Close finalization takes its own copy (domain 05/teardown) | `entrypoint.sh:L44-L45`, `entrypoint.sh:L75-L76` |
| F-RT-10 | Exec agent not RUNNING within 30 s | Join/upload/credentials abort; task untouched | Retry command | `internal/cmd/join_session.go:L249-L251` |
| F-RT-11 | `TargetNotConnectedException` for > 15 s | `ExecuteCommand` error | Retry command | `internal/aws/ecs.go:L322-L352` |
| F-RT-12 | CLI context cancelled while attached | Error states the Boundary session "may still be running and must be stopped separately" | Manual `session close` | `internal/cmd/join_session.go:L312-L314` |
| F-RT-13 | OCM validation fails / timeout / bad request | Previous `ocm.json` kept; temp files removed; echo restored; fixed error text | Retry configure | `utils/rosa-boundary-credential-helper:L38-L52`, `utils/rosa-boundary-credential-helper:L20-L24` |
| F-RT-14 | `mv` succeeds but generation write fails | New token installed, no generation → renewal cannot continue; helper reports failure | Re-run configure | `utils/rosa-boundary-credential-helper:L231-L240` |
| F-RT-15 | Renewal failure of any kind | Worker stops permanently with a warning and a fallback command; token expires in place; shell stays open | Manual `configure ocm` / rejoin with `--renew-ocm`; in-shell prompt warning once the Backplane token has expired | `internal/cmd/credentials_renewal.go:L144-L148`, `utils/rosa-boundary-backplane-expiry.sh:L74-L77` |
| F-RT-16 | Old task image without generations marker | One-shot configure succeeds, "renewal not scheduled: this task image supports one-shot configuration only" | None | `internal/cmd/credentials_renewal.go:L164-L167` |
| F-RT-17 | OCM configure fails at `session create` | Session keeps running without OCM credentials; warning with retry and cleanup commands; Backplane login skipped | Manual configure | `internal/cmd/start_session.go:L486-L490` |
| F-RT-18 | Backplane login fails at `session create` | OCM configured, no kubeconfig from Backplane; warning | Manual `ocm backplane login -- <id>` in shell | `internal/cmd/start_session.go:L491-L494`, `utils/rosa-boundary-credential-helper:L327-L337` |
| F-RT-19 | `clear ocm` cannot start Exec (task stopping/agent down) | Credentials remain until task stops | Error text tells the user to stop the session | `internal/cmd/credentials_ocm.go:L235-L244` |
| F-RT-20 | Upload interrupted | Temp file `<dest>.rosa-upload.XXXXXXXX` removed by EXIT trap unless killed uncatchably; destination untouched | Retry | `internal/cmd/session_upload.go:L241-L244` |
| F-RT-21 | `enable_kube_proxy = false` (default) but `KUBE_PROXY_PORT` still set | Every task boots with `/home/sre/.kube/config` pointing at `http://localhost:8001` where nothing listens | Backplane login rewrites/extends the file; `clear ocm` deletes it | `deploy/regional/ecs.tf:L165-L168`, `deploy/regional/variables.tf:L203-L213`, `entrypoint.sh:L159-L175` |
| F-RT-22 | kube-proxy enabled but secret absent | Sidecar is `essential` and the main container `dependsOn … HEALTHY`: task cannot reach a usable state | None in source | `deploy/regional/ecs.tf:L129-L134`, `deploy/regional/ecs.tf:L218-L221` |
| F-RT-23 | Unapproved Bedrock model selected | Invocation denied by Bedrock ("the task role has no aws-marketplace:Subscribe permission, so an unapproved model returns 403") | Add agreement (account root) | `deploy/regional/variables.tf:L60-L63` |

---

## 11. Configuration conditionals

| Variable / flag / env | Default | Effect on runtime behaviour | Cite |
|---|---|---|---|
| `var.enable_kube_proxy` | `false` | Adds `kube-proxy` container, `proxy-tmp` volume, `dependsOn HEALTHY`, reserves 2 CPU units. Workspace definition does not set it (no occurrence in `hcp-terraform/rosa-boundary/main.tf`) | `deploy/regional/variables.tf:L209-L213`, `deploy/regional/ecs.tf:L112-L134` |
| `var.kube_proxy_port` → env `KUBE_PROXY_PORT` | `8001` | Always exported to the main container; triggers the kubeconfig stub | `deploy/regional/variables.tf:L203-L207`, `deploy/regional/ecs.tf:L165-L168` |
| `var.rta_server_url` → env `RTA_SERVER` | `""` (unset) | When non-empty, `rta` has a default server. The workspace definition sets it from a local | `deploy/regional/variables.tf:L31-L35`, `deploy/regional/ecs.tf:L169-L176`, `hcp-terraform/rosa-boundary/main.tf:L19` |
| `var.claude_default_model` → `ANTHROPIC_MODEL` | `us.anthropic.claude-sonnet-5-5` | Default model for Claude Code, pi and OpenCode seeds | `deploy/regional/variables.tf:L60-L63`, `utils/rosa-boundary-agent-defaults.py:L64-L81` |
| `var.codex_default_model` → `BOUNDARY_CODEX_BEDROCK_MODEL` | `""` | Empty: Codex config not seeded (warning) | `deploy/regional/variables.tf:L99-L102`, `utils/rosa-boundary-agent-defaults.py:L52-L63` |
| `CLAUDE_CODE_USE_BEDROCK` | task def `1`; entrypoint default `1` | `≠1` skips region detection and (unless `BOUNDARY_AI_USE_BEDROCK` overrides) agent defaults | `deploy/regional/ecs.tf:L143-L146`, `entrypoint.sh:L208` |
| `BOUNDARY_AI_USE_BEDROCK` | unset → follows `CLAUDE_CODE_USE_BEDROCK` | `0` opts out of seeding agent defaults | `entrypoint.sh:L139-L142` |
| `BOUNDARY_SKILLS_ENABLED` | `1` (not set in task def) | `≠1` disables the reconciler | `entrypoint.sh:L88` |
| `BOUNDARY_SKILL_RECONCILE_INTERVAL` | `60` | 5–86400 s, else helper exits 1 | `utils/rosa-boundary-skill-sync.sh:L66-L70` |
| `SYNC_TIMEOUT` | unset → 85 | Accepted only as integer 1–85; cannot disable or exceed the bound | `entrypoint.sh:L12-L19` |
| `S3_AUDIT_ESCROW` | unset (set by nothing in `deploy/` or the Lambda) | Overrides the derived destination base; attempts/exclusions still apply | `entrypoint.sh:L23`, `entrypoint.sh:L33-L40` |
| `S3_AUDIT_BUCKET`, `CLUSTER_ID`, `INVESTIGATION_ID`, `TASK_TIMEOUT` | Lambda overrides per investigation | Escrow destination; informational timeout message | `lambda/create-investigation/handler.py:L642-L647` |
| `stopTimeout` | `120` (literal) | Upper bound for shutdown; entrypoint budgets 105+2+3 s | `deploy/regional/ecs.tf:L127` |
| `var.container_cpu` / `container_memory` / `task_ephemeral_storage_gib` | 1024 / 2048 / 21 | Task size; ephemeral storage on the **base** definition (the Lambda's `register_task_definition` kwargs omit `ephemeralStorage`) | `deploy/regional/variables.tf:L181-L201`, `deploy/regional/variables.tf:L586-L589`, `lambda/create-investigation/handler.py:L704-L714` |
| `var.content_prefixes` | 3 prefixes | Mounts, file systems, IAM scopes; must be non-empty | `deploy/regional/variables.tf:L445-L457` |
| `var.content_publisher_role_arns` | `{}` | Empty: no publisher grant in this region | `deploy/regional/variables.tf:L502-L505` |
| `var.abac_tag_key` | `uuid` | Tag key compared for Exec/Stop | `deploy/regional/variables.tf:L270-L274` |
| `var.log_retention_days` / `var.retention_days` | 7 / 90 | Container logs / shell transcripts and Bedrock logs | `deploy/regional/variables.tf:L127-L130`, `deploy/regional/variables.tf:L230-L233` |
| `nat_strategy` (network root) | `single` | One NAT for all private subnets vs one per AZ | `deploy/network/variables.tf:L132-L135`, `deploy/network/vpc.tf:L109-L115` |
| `session join --container` | `rosa-boundary` | Any container name in the task accepted | `internal/cmd/cli.go:L462` |
| `session join --command` | `runuser -u sre -- sh -c 'cd ~ && exec bash --login'` | Arbitrary command; a command without `runuser` does not drop to `sre` | `internal/cmd/cli.go:L463`, `internal/cmd/root.go:L22` |
| `session join --no-wait` | false | Do not wait for RUNNING; no banner | `internal/cmd/cli.go:L464` |
| `session join --renew-ocm`, `--ocm-url`, `--ocm-auth-flow` | false / "" / "" | Fresh OCM authorization + renewal while attached; the two options require `--renew-ocm` | `internal/cmd/cli.go:L465-L467`, `internal/cmd/join_session.go:L140-L149` |
| `session create --with-credentials` | `ocm` | `none` skips OCM; `--no-wait` implicitly skips | `internal/cmd/cli.go:L382-L386`, `internal/cmd/cli.go:L396-L404` |
| `session create --no-ocm-renewal` | false | One-shot configure without retaining a grant | `internal/cmd/cli.go:L384` |
| `configure ocm --auto-renew` | false | Foreground renewal until Ctrl-C; no default deadline | `internal/cmd/cli.go:L522`, `internal/cmd/cli.go:L72-L78` |
| `configure ocm --auth-flow` / root `--use-device-code` | auth-code unless device configured | Selects OCM flow | `internal/cmd/credentials_ocm.go:L160-L166`, `internal/cmd/credentials_ocm.go:L472-L477` |
| `session upload --overwrite` | false | `mv -fT` instead of `ln -T` | `internal/cmd/cli.go:L473` |
| Build arg `REQUIRE_GITHUB_TOKEN` | `"false"` | Build-time only | `Containerfile:L30-L31` |

**Network egress as declared (bounds on what the container can reach):**

| Fact | Enforcement | Cite |
|---|---|---|
| Fargate SG: egress all protocols to `0.0.0.0/0`; no ingress rule declared | `[IAM-enforced]`-equivalent (SG) | `deploy/regional/ecs.tf:L43-L59` |
| Tasks launched with `assignPublicIp: DISABLED` in subnets/SG supplied to the Lambda | `[code-enforced]` | `lambda/create-investigation/handler.py:L977-L991` |
| Network root private subnets default-route to a NAT gateway; S3 uses a gateway endpoint on private route tables | declared; that `subnet_ids` are these private subnets is `[convention-only]` (input variable) | `deploy/network/vpc.tf:L109-L135`, `deploy/regional/variables.tf:L220-L228` |
| Only interface endpoint declared: `bedrock-runtime` (private DNS). SSM, ssmmessages, KMS, Logs, ECR, STS, Bedrock control plane, OCM/SSO/Backplane and the internet go via NAT | declared | `deploy/regional/bedrock-endpoint.tf:L1-L3`, `deploy/regional/bedrock-endpoint.tf:L30-L36` |
| EFS and S3 Files mount targets accept TCP 2049 from the Fargate SG | SG | `deploy/regional/efs.tf:L22-L28`, `deploy/regional/s3-files.tf:L48-L55` |

No egress allow-list for OCM, Backplane or any other destination is declared in the files read.

---

## 12. Drift

### 12.1 Docs / comments vs source (verified)

| # | Doc statement | Source | Cite (doc → source) |
|---|---|---|---|
| D-RT-1 | Overview component table: container "runs as `sre` (uid=1000); includes … `kubectl`" | Image has no `USER`; entrypoint runs as root and drops only the workload; `kubectl` is never extracted or installed (the `oc` archive's `kubectl` hardlink is explicitly ignored) | `docs/architecture/overview.md:L157` → `Containerfile:L499-L503`, `build/sre_tools.py:L61-L66` |
| D-RT-2 | Overview: "`oc` pointing at the target cluster via the ephemeral `~/.kube/config` when `KUBE_PROXY_PORT` is enabled" | `KUBE_PROXY_PORT` is always set; the stub points at localhost whether or not the sidecar exists | `docs/architecture/overview.md:L243` → `deploy/regional/ecs.tf:L165-L168` |
| D-RT-3 | OpenWiki audit page lists a "selected `oc_version`" task tag | No `oc_version`/`OC_VERSION` handling remains in Lambda, CLI or entrypoint; `OC_VERSION` exists only as the image build pin | `openwiki/operations/audit-and-logging.md:L86` → `Containerfile:L111-L112` |
| D-RT-4 | Containerfile trailing comment: entrypoint does "alternatives --set" | Entrypoint never calls `alternatives`; registration happens at build | `Containerfile:L499-L501` → `Containerfile:L448-L449` |
| D-RT-5 | Entrypoint comments call the script "PID 1" | Task definition sets `initProcessEnabled = true` (an init process precedes it) | `entrypoint.sh:L94-L95` → `deploy/regional/ecs.tf:L211-L213` |
| D-RT-6 | Troubleshooting runbook example `aws ecs execute-command … --command "/bin/bash"` | Yields a shell as the Exec agent's user, not the CLI default `runuser -u sre …`; bypasses CLI-side A-RT-14 checks | `docs/runbooks/troubleshooting.md:L416-L421` → `internal/cmd/root.go:L22` |
| D-RT-7 | `rta --token` help says default is "OCM config"; `skel/sre/AGENTS.md` does not mention `rta` at all | Not a contradiction; recorded because the in-image guidance lists `aws`, `oc`, `ocm`, `ocm backplane`, `osdctl` only | `skel/sre/AGENTS.md:L12` → `Containerfile:L445-L446` |

### 12.2 `docs/architecture/domain-taxonomy.md` claims in this domain

The taxonomy states it describes the repository at `bf656e1`, not the pinned commit `docs/architecture/domain-taxonomy.md:L10`.

| Claim | Verdict | Source cite |
|---|---|---|
| Sessions mount the same EFS directory at `/home/sre` through the access point `docs/architecture/domain-taxonomy.md:L17` | Confirmed | `lambda/create-investigation/handler.py:L627-L638` |
| "task-scoped credentials do not follow" workspace files `docs/architecture/domain-taxonomy.md:L17` | Confirmed | `deploy/regional/ecs.tf:L101-L109` |
| Session ID is the ECS task ID or ARN `docs/architecture/domain-taxonomy.md:L18` | Confirmed | `internal/aws/ecs.go:L354-L358` |
| "A running task need not have an attached shell" `docs/architecture/domain-taxonomy.md:L18` | Confirmed (default workload `sleep infinity`) | `entrypoint.sh:L248` |
| Shell = ECS Exec connection; its SSM ID is not the ID for `session join` `docs/architecture/domain-taxonomy.md:L19` | Confirmed | `internal/cmd/join_session.go:L225`, `internal/cmd/join_session.go:L285` |
| `session join` "opens a shell as the session creator" `docs/architecture/domain-taxonomy.md:L29` | Confirmed for the CLI; at the AWS API the bound is the ABAC tag, not the creator subject | `internal/cmd/join_session.go:L119-L125`, `deploy/regional/iam.tf:L202-L213` |
| "Detaching a shell does not itself stop the task" `docs/architecture/domain-taxonomy.md:L31` | Confirmed | `internal/cmd/join_session.go:L127-L137` |
| OCM login "supplies separate credentials for in-session tooling; it does not grant Boundary access" `docs/architecture/domain-taxonomy.md:L36` | Confirmed (separate OAuth client; token only written inside the task) | `internal/credentials/ocm/well_known.go:L7-L19` |
| Shell transcript: one CloudWatch stream per shell connection when Exec logging is enabled `docs/architecture/domain-taxonomy.md:L54` | Logging configuration confirmed; per-connection stream naming is AWS behaviour, `UNVERIFIED` from source | `deploy/regional/ecs.tf:L10-L19` |
| Task escrow attempt layout and "unverified" semantics `docs/architecture/domain-taxonomy.md:L55` | Confirmed | `entrypoint.sh:L33-L51` |
| "The investigation task cannot write" `_boundary-close/` records `docs/architecture/domain-taxonomy.md:L56` | Confirmed | `deploy/regional/iam.tf:L100-L102` |
| Published content "supplies runtime inputs"; Bedrock logs "record model activity"; neither is escrow `docs/architecture/domain-taxonomy.md:L62` | Confirmed | `deploy/regional/ecs.tf:L178-L184`, `deploy/regional/bedrock-large-payloads.tf:L1-L6` |
| "the image packages tools, the task runs them, and the shell connects to the task" `docs/architecture/domain-taxonomy.md:L88` | Confirmed | `Containerfile:L419-L446` |
| An operator can invoke `rta` from a Boundary shell; a run takes no session/investigation ID `docs/architecture/domain-taxonomy.md:L94` | Presence confirmed; request shape is domain 06 | `Containerfile:L445-L446` |
| Credential directories excluded (said of the reaper's manifest) `docs/architecture/domain-taxonomy.md:L58` | The same two directories are excluded from the task's own sync | `entrypoint.sh:L42-L43` |

No disagreement between the taxonomy and source was found within this domain. Lifecycle state names (`ACTIVE`/`IDLE`/`CLOSED`) are not produced by any file in this domain (handoff).

---

## 13. Disposition of previous open questions

| Old ID | Old question (short) | Status now | Evidence |
|---|---|---|---|
| OQ-RT-1 | `OC_VERSION` dead; version switching claimed in docs | **Obsolete** as a runtime capability: no `OC_VERSION`/`oc_version`/`--oc-version` in entrypoint, CLI or Lambda; the name survives only as the image build pin (`4.22.22`). One stale openwiki mention (D-RT-3). Consistent with `[maintainer-stated 2026-11-09]` decision to always ship one current `oc` | `Containerfile:L111-L116`, `entrypoint.sh:L186-L254` |
| OQ-RT-2 | How does an ECS Exec shell get a region (entrypoint exports not inherited)? | **Resolved-in-source**: `AWS_REGION` is now task-definition env, with a comment stating the reason; `CLAUDE_CODE_USE_BEDROCK`, `ANTHROPIC_MODEL` likewise | `deploy/regional/ecs.tf:L136-L150` |
| OQ-RT-3 | Is `curl` in the final image? | **Not-re-verifiable-from-source**: the final stage still does not install `curl`; entrypoint, expiry hook and sidecar health check call it; presence depends on the pinned UBI9 base. Settle with `command -v curl` in the built image | `Containerfile:L396-L417`, `entrypoint.sh:L26`, `deploy/regional/ecs.tf:L236` |
| OQ-RT-4 | sudo breadth (`NOPASSWD: ALL`) | **Still-true**. `[maintainer-stated 2026-11-09]` in-container privilege is to be tightened, not accepted; source unchanged | `Containerfile:L462-L466` |
| OQ-RT-5 | Shared task role; `PutObject` anywhere in audit bucket | **Changed**: still one shared role with `PutObject` on `<bucket>/*`, but an explicit Deny now protects `_boundary-close/*` and `*/*/reaper-final-backup/*`; other investigations' prefixes remain writable. `[maintainer-stated 2026-11-09]` to be tightened | `deploy/regional/iam.tf:L92-L105` |
| OQ-RT-6 | Who provisions the kube-proxy kubeconfig secret | **Still-true** (nothing read creates `rosa-boundary/clusters/<id>/kubeconfig`); feature default-off. `[maintainer-stated 2026-11-09]` sidecar kept dormant, disabled in every deployment | `lambda/create-investigation/handler.py:L649-L653`, `deploy/regional/variables.tf:L209-L213` |
| OQ-RT-7 | Default exec command drift in overview.md | **Resolved-in-source** (doc now says a login `bash` as `sre` via `runuser -u sre`, matching the constant) | `docs/architecture/overview.md:L238`, `internal/cmd/root.go:L22` |
| OQ-RT-8 | overview.md listed interface endpoints that do not exist | **Resolved-in-source** (doc now says only S3 gateway + Bedrock Runtime interface endpoint; no SSM/KMS/Logs/ECR/ECS set). Note the regional root gained the Bedrock Runtime endpoint since the old pin | `docs/architecture/overview.md:L163`, `deploy/regional/bedrock-endpoint.tf:L30-L36` |
| OQ-RT-9 | AWS CLI path drift in skel `CLAUDE.md` | **Resolved-in-source**: skel `CLAUDE.md` is now a symlink to `AGENTS.md`, which names no path; runbooks give `/usr/local/bin/aws` → `/usr/local/aws-cli/v2/current/aws`, matching the image | `skel/sre/AGENTS.md:L12`, `docs/runbooks/investigation-workflow.md:L177`, `Containerfile:L420`, `Containerfile:L449` |
| OQ-RT-10 | OCM token not revoked on clear or stop | **Still-true**: clear deletes local files only; no revocation/logout request exists in the OCM package; lifetime bound is the token `exp` (value `UNVERIFIED`, SSO-side) | `utils/rosa-boundary-credential-helper:L246-L262`, `internal/credentials/ocm/auth.go:L104-L110` |

---

## 14. Open questions

| ID | Question | Why source cannot settle / contradiction | What would settle it |
|---|---|---|---|
| Q-RT-1 | Is `curl` present in the final image? (carries OQ-RT-3) | Depends on the digest-pinned base image content | `command -v curl` in the built image |
| Q-RT-2 | Does the SSM/CloudWatch shell transcript capture the base64 OCM request or upload bytes sent on stdin when the receiver has echo disabled (`stty -echo` / `stty raw -echo`)? | AWS Exec logging behaviour; source only disables terminal echo `utils/rosa-boundary-credential-helper:L122-L126`, `internal/cmd/session_upload.go:L245` | Inspect the `ssm-sessions` stream of a credential-configure Exec in a dev deployment |
| Q-RT-3 | Lifetime of the OCM access token and of the refresh grant after `Release()` | Set by Red Hat SSO; helper comment says "about 15 minutes" `utils/rosa-boundary-credential-helper:L72-L73` | SSO client configuration / decoded `exp` |
| Q-RT-4 | `KUBE_PROXY_PORT` is exported unconditionally while the sidecar is conditional: intended, or should the stub kubeconfig exist only when `enable_kube_proxy` is true? | Source-internal inconsistency between `deploy/regional/ecs.tf:L165-L168` and the "Configure kubectl/oc to use the kube-proxy sidecar" intent in `entrypoint.sh:L158-L175` | Maintainer statement |
| Q-RT-5 | Which Linux user runs an Exec `--command` that does not begin with `runuser` (and the kube-proxy container's processes)? | Determined by ECS Exec agent/container default user; image declares no `USER` `Containerfile:L502-L503` | `id` via a custom `--command` in a dev task |
| Q-RT-6 | Are the tasks' `subnet_ids` always the network root's private subnets (so that all non-S3, non-Bedrock egress is NAT-only)? | `subnet_ids` is a free input to the regional root `deploy/regional/variables.tf:L220-L228` | Workspace wiring (inventory domain) / live describe |
| Q-RT-7 | Does anything outside this repository (SCP, permission boundary) narrow the task role's `bedrock:*:*` invocation scope or its audit-bucket `PutObject`? | `[maintainer-stated 2026-11-09]` the organization SCP is an external precondition not defined here | Account SCP documents |
| Q-RT-8 | Execution-role secret scope is `secret:${var.project}/*` while the Lambda hard-codes the `rosa-boundary/clusters/…` secret name: do they diverge when `project ≠ rosa-boundary`? | Two independent literals `deploy/regional/iam.tf:L87`, `lambda/create-investigation/handler.py:L650-L653`; only matters if the sidecar is enabled | Maintainer statement or a deployment with a different `project` |
| Q-RT-9 | Is the absence of a CLI-side creator/close-status check on `session credentials configure|clear ocm` (A-RT-15) intended, given `join` and `upload` have both? | Source shows the difference, not the intent `internal/cmd/credentials_ocm.go:L437-L458` vs `internal/cmd/session_upload.go:L303-L321` | Maintainer statement |
