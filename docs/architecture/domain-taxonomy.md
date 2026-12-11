# Domain taxonomy: Boundary and Trusted Actions

Boundary gives an operator a **workspace to return to**. Trusted Actions gives an operator a **named operation to request**. The two use a target cluster ID, but their records have different identities and lifetimes.

| Component | Relationships | Example |
| --- | --- | --- |
| Boundary | A target cluster can have many **investigations**. Each investigation can have zero or more **sessions** over its lifetime; each session can have zero or more **shell** connections over its lifetime. | Rejoining the same task opens a new shell, not a new session or investigation. |
| Trusted Actions | The **catalog** contains many named **actions**. Each action can have zero or more **runs**; each run records one action and one target cluster. | Running `get` twice produces two execution IDs, not two catalog entries. |

**Source and scope.** This vocabulary describes the repository at [`bf656e1`](https://github.com/openshift-online/rosa-boundary/tree/bf656e15271134aa94f787ca1104e126cd158ccd), not a census of live environments. For command names, follow the implemented CLI and its `--help`. [Design proposals](../design-proposals/) describe possible behavior, migration records describe past changes, and OpenWiki indexes source evidence. None establishes what is deployed.

## Boundary: investigation → session → shell

| Term | What it identifies |
| --- | --- |
| **Target cluster** | The ROSA cluster under investigation (`cluster_id`). Not the **ECS cluster**, which hosts Boundary's tasks. |
| **Investigation** | The logical unit of work identified by `(cluster_id, investigation_id)`. Use **investigation workspace** for its files: sessions mount the same EFS directory at `/home/sre` through its access point. Removing the access point need not remove the directory. Ordinary workspace files survive task replacement; task-scoped credentials do not follow them. |
| **Session** (ECS **task**) | One Fargate task launched for one investigation. Its session ID is the ECS task ID or ARN. A running task need not have an attached shell. |
| **Shell** (ECS Exec connection) | One interactive connection to a running task, backed by AWS Systems Manager (SSM). AWS may call the connection a *session*; its SSM ID is **not** the ID to pass to `rosa-boundary session join`. |

To see the three lifetimes separately:

```text
rosa-boundary investigation create <cluster-id> --investigation-id <investigation-id>
rosa-boundary session create <cluster-id> --investigation-id <investigation-id> --no-connect
rosa-boundary session join <session-id>
```

The first command prepares the workspace without starting a task. The second launches a task against that workspace without joining it. The third opens a shell as the session creator. As a shortcut, `session create` can create the investigation implicitly and normally connects after launch. For a handover, the next operator creates a **replacement task for the same investigation**, rather than joining the previous operator's task.

Detaching a shell does not itself stop the task. Stopping the task does not close the investigation. See [session lifecycle and handover](session-lifecycle.md), the [investigation workflow](../runbooks/investigation-workflow.md), and the [Boundary CLI command definitions](../../internal/cmd/cli.go).

### Identity: who is acting?

- The **caller** makes the current request. The **investigation creator** is recorded on the EFS access point; the **session creator** (task owner) is recorded on the task and may be a different person after handover. The **close requester** asks to close the investigation and need not be either creator. Avoid unqualified *owner*. The [access-point and task tags](session-lifecycle.md#actual-resource-tags-creator-versus-actor) also encode the same cluster/investigation IDs with different keys: `ClusterID`/`InvestigationID` on EFS, `cluster_id`/`investigation_id` on ECS.
- [Boundary login](cli-authentication.md) authenticates the operator with an external OIDC identity provider. AWS STS exchanges the token for temporary **IAM role sessions**; IAM compares identity and task tags to authorize ECS Exec. A role session is neither the Boundary session nor its shell. An **OCM login** supplies separate credentials for in-session tooling; it does not grant Boundary access.

### Lifecycle: what has stopped, and what is still pending?

Use **create**, **join** and **close** for session commands; **detach** or **exit** for leaving a shell; **stop** for ending the ECS task. The [task reaper](../../lambda/reap-tasks/) enforces task lifetime. The [investigation reaper](../../lambda/reap-investigations/) sweeps for investigations eligible for closure and acts as the **finalizer**: it checks for activity, verifies the workspace copy and performs cleanup.

| Term | What it describes |
| --- | --- |
| **Lifecycle state** | Applies to a named entity. Session: `ACTIVE`, `IDLE`, `CLOSED`. Investigation: `IDLE`, `ACTIVE`, `PENDING_CLOSURE`, `CLOSED`. An ECS task can be `RUNNING` with no attached shell: the investigation can be idle while the session is still active. Unknown shell activity is not evidence of idle time. |
| **Close control record** | A *request* asks for closure; a session's *auto-close intent* is conditional on a later exit. The request's *stop scope* limits which tasks the requester consents to stop; it grants no additional authority. |
| **Close phase and status** | The finalizer's *phase* names the step it reached; its *status record* reports progress or disposition, not proof of a backup. The [service](../../lambda/reap-investigations/boundary_close_records.py) defines `completed` and `retained` as terminal statuses. The [CLI waiter](../../internal/lambda/client.go) also stops on `cleanup_incomplete`; that does not mean cleanup succeeded. |

### Boundary audit: what evidence belongs to what?

Boundary records shell activity, task uploads and investigation closure separately. Each answers a different question:

| Question | Evidence | What it establishes |
| --- | --- | --- |
| What happened in this **shell**? | **Shell transcript** — when ECS Exec logging is enabled, CloudWatch Logs records a stream for each shell connection, keyed by its ECS Exec connection ID. Rejoining the same task starts a new stream. | Commands echoed in that terminal and their visible output, not a complete list of commands executed (for example, inside a script). |
| What did this **task** upload? | **Task escrow attempt** — on shutdown, the container tries to copy eligible `/home/sre` files to the regional S3 audit bucket. Each attempt has its own `workspace/` prefix and `report.json`, grouped by cluster, investigation, date, task and attempt ID. | The report describes a transfer attempt. Even a zero exit code is **unverified**: the task did not independently check the uploaded files against the source. |
| What workspace did Boundary verify before cleaning up this **investigation**? | **Close evidence** — the investigation reaper writes its own workspace copy, source manifest and verification record under `_boundary-close/` in the audit bucket. The investigation task cannot write these records. | A **close receipt** identifies the verified attempt, links its manifest and verification record, and states what was cleaned up or retained. An accepted close request is an instruction, not a receipt. |

**How close verification works.** After observing that shells have detached and tasks have stopped across a quiet interval, the reaper measures the workspace directly on EFS. Its **source manifest** lists each eligible regular file's relative path, byte length and SHA-256 digest. Credential directories are excluded and symlinks are not followed. The reaper copies the files to a fresh S3 attempt prefix, compares the exact file set, lengths and digests, and records the S3 object versions. It then checks the source and tasks again. A changed source, a late task or an inconclusive check invalidates the attempt; cleanup cannot proceed on that evidence. The receipt calls this **observed quiescence**: the copy matched what the reaper observed, not a guarantee that later writes were impossible.

**How to review it.** With the separately authorized audit-reader identity, use `rosa-boundary audit logs --group sessions` with both the task ID (`--task-id`) and the confirmed shell connection ID (`--session-id`) for a transcript and `rosa-boundary audit artifacts --cluster-id <cluster-id> --investigation-id <investigation-id>` for close evidence. Add `--task-escrow` to inspect task uploads instead. Downloading the close evidence correlates the published records; it does not reverify the backup bytes. See [audit access and ID correlation](../runbooks/audit-log-access.md) and the [close record layout and verification sequence](investigation-close.md).

**Retention is not verification.** EFS holds the working files. The [regional S3 audit bucket](../../deploy/regional/s3.tf) versions objects and uses Object Lock to protect retained versions; replication to an audit account is separately configured. Retention protects what was written, not whether all eligible files were written. [Published content](../../deploy/regional/s3-content.tf) supplies runtime inputs, and [Bedrock invocation logs](../../deploy/regional/bedrock-logging.tf) record model activity; neither is investigation escrow.

## Trusted Actions: catalog → action → run

| Term | What it identifies |
| --- | --- |
| **Catalog** | The service's collection of named action definitions. `rta action list` discovers actions; `rta action describe get` reads one definition without executing it. |
| **Action** | A reusable operation, keyed by name (for example, `get`). Its definition declares its type (read or write), scope (Kubernetes API or AWS API), allowed roles and parameters. The definition describes *what can be requested*, not what a particular caller did. |
| **Execution request** | Names the action and supplies the target cluster, audit reference and parameter values. A rejected submission need not create an execution. |
| **Run** (also **execution**) | The stored instance created for an accepted request, identified by execution ID. A worker claims it and invokes an executor. The run is neither the reusable definition nor a backend job. |
| **Execution status** vs. **approval state** | Status tracks work (`pending`, `running`, `succeeded`, `failed`); approval tracks a separate decision. [New executions](../../components/trusted-actions/internal/models/execution.go) start `pending` with approval `not_required`. The schema also declares `timed_out`; the [executor runner](../../components/trusted-actions/internal/worker/executor_runner.go) reports errors as `failed`. |
| **Audit reference** (`audit_reference_link`) | Caller-supplied context such as a ticket key or incident URL. Multiple runs can cite the same reference; it is not the execution ID. |
| **Audit entry** | A record of an API call. It can refer to an execution, but is not the execution or its output: polling a run reads the same execution rather than creating another one. |

For example, `rta action run get --cluster <cluster-id> --audit-reference-link OHSS-1234 --param resource=pods --param namespace=openshift-monitoring` submits one `get` execution. The CLI waits for its result; API clients can look it up by ID at `GET /runs/{id}`. An [`rta script`](../../components/trusted-actions/docs/rta-script.md) groups submissions on the client: each accepted action request still has its own execution ID.

**Authorization and evidence.** The [TA API](../../components/trusted-actions/ARCHITECTURE.md) authenticates the caller's OCM identity and checks its TA role against the catalog. The executor separately checks the requested target against backend rules (for example, a namespace allowlist). Qualify *role*, *scope* and *policy*: a TA catalog role is not an AWS IAM role, and a Kubernetes resource scope is not a Boundary close request's stop scope. Request audit records an API call; execution audit records the executor's decision and outcome; action output is the returned data, not either audit record.

See the [catalog definitions](../../components/trusted-actions/internal/catalog/catalog.go), [OpenAPI contract](../../components/trusted-actions/openapi/openapi.yaml), and [execution workflow in OpenWiki](../../openwiki/workflows/trusted-actions-execution.md).

## Deployment and delivery: what runs where?

| Concept | Relationship and preferred terminology |
| --- | --- |
| **Product → deployment ← profile** | *ROSA Boundary* names the software. A *Boundary deployment* is an installed instance in an account, environment and region; a [named profile](../../internal/config/profiles.go) selects its settings, not its target ROSA cluster or credentials. Use *staging* and *production* in prose (`stage` and `prod` in config). [Personal dev](../runbooks/personal-dev-bootstrap.md) is a contributor workflow, not a fourth tier. |
| **Infrastructure scope** | Boundary separates [account-wide trust](../../deploy/account/), [networking](../../deploy/network/) and [regional workloads](../../deploy/regional/). TA's [global and regional roots](../../components/trusted-actions/docs/deployment.md) belong to TA. *Global* means once per AWS account here: the same breadth as *account-wide*, not shared resources or Terraform state. An HCP Terraform *workspace* manages infrastructure state, not investigation files. |
| **Artifact → runtime** | Separate [Konflux pipelines](../../.tekton/) build component images. An [ECS task definition](../../deploy/regional/ecs.tf) describes how to launch the session containers; the image packages tools, the task runs them, and the shell connects to the task. The regional [create-investigation Lambda ZIP](../../deploy/regional/lambda-create-investigation.tf) is a different artifact. A successful image build or CI test is not a deployment. |

**External vocabulary.** [Zero Operator Access (ZOA)](overview.md) is the broader initiative, not a component. This repository does not establish *ROSA SRE Sandbox* or *Regional/Central Boundary* as aliases for the product; qualify those names in their originating architecture until domain owners confirm their meaning. AWS, the identity provider, OCM/Backplane, HCP Terraform and Konflux are services the components use, not children of an investigation or run.

## Where the models meet

An operator can invoke `rta` from a Boundary shell, but a run is **not a child of the shell, session or investigation**. The [execution request](../../components/trusted-actions/openapi/components/schemas/ExecutionRequest.yaml) takes a target cluster and audit reference, not a Boundary session or investigation ID. Use the Boundary identifiers to find the workspace and shell evidence; use the Trusted Actions execution ID to find the operation's status and output. Access to a Boundary shell does not grant permission to run an action.
