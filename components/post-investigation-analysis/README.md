# Post-investigation analysis

After Boundary closes a PagerDuty investigation, this component writes a JSON report to `_boundary-analysis/reports/<analysisId>.json` in the regional audit bucket. The report summarizes findings, cites the evidence and identifies gaps. It does not change the incident, take corrective action or publish to a knowledge base.

## Architecture

```mermaid
flowchart LR
    Scheduler[EventBridge Scheduler] --> Discovery[Discovery Lambda] --> SQS --> Worker[Worker Lambda] --> AgentCore
    Close[S3 close records] --> Discovery
    Close --> AgentCore
    History[S3 close snapshot] -->|Bash history| AgentCore
    PagerDuty --> AgentCore
    AgentCore <-->|Excerpts and findings| Bedrock[Bedrock model]
    AgentCore --> Report[S3 report]
```

The two Lambda functions find work and deliver it. Bedrock AgentCore hosts the analysis code. This keeps model calls off the investigation close path and lets the two Lambda functions run without permission to read workspace files, retrieve the PagerDuty token or invoke the model.

| Step | Responsibility |
| --- | --- |
| [Discovery Lambda](lambda/discovery.py) | When enabled, EventBridge Scheduler starts a sweep every five minutes. Discovery checks a page of close records and queues eligible investigations without a report or dispatch marker. A `pd-` name alone is not proof that PagerDuty created the investigation. |
| SQS and [worker Lambda](lambda/worker.py) | SQS lets each investigation retry independently. The worker takes one message, checks for an existing report and otherwise invokes the pinned AgentCore endpoint. If the runtime does not confirm the expected analysis ID and `reported` status, the worker fails the message for retry. Repeated failures go to a dead-letter queue. |
| [AgentCore runtime](runtime/server.py) | Rechecks the job against the protected close records, [collects evidence](runtime/evidence.py), [asks the Bedrock model for cited findings](runtime/analysis.py) and writes the validated report to S3. |

After SQS confirms a send, discovery records the analysis ID in S3. Later sweeps skip it, including while the message is in the dead-letter queue. A failure between the send and marker write can cause duplicate delivery.

Both Lambdas use the same ZIP. Only AgentCore runs the ARM64 container image. Both packages include [shared/jobs.py](shared/jobs.py) so they agree on job identity and what counts as a complete report. Retries reuse a valid report. Concurrent runs can both call the model, but a conditional S3 write prevents one from overwriting the other's report.

## Audit coverage

| Source | Intended use | Current coverage |
| --- | --- | --- |
| S3 close records | Identify the investigation and verify its evidence. | **Verified.** Check the close request, status, receipt, verification record and manifest before analysis. |
| Bash history in the [close snapshot](../../lambda/reap-investigations/close_finalization.py) | Find commands worth corroborating. | **Partial.** Read only the verified version of `.bash_history` at the workspace root, if present. Cite matching lines by digest and line number. |
| [Task-exit snapshots](../../docs/runbooks/audit-log-access.md#artifact-structure) | Compare task activity and verify transfer coverage. | **Not read.** Task uploads and transfer reports are separate from the verified close snapshot. |
| [ECS Exec transcripts](../../docs/runbooks/audit-log-access.md#cloudwatch-session-logs) | Corroborate commands and their output. | **Not read.** The close records do not reliably link shell sessions to this investigation. |
| Bedrock invocation logs | Compare AI suggestions with responder actions. | **Not read.** The runtime has no access to prompt or response logs. Correlation and data handling need review. |
| PagerDuty | Establish incident context and timeline. | **Partial.** Read incident status, selected terms from the title, notes and alerts, and selected timeline event types. |

Bash history is editable and may be incomplete. The runtime skips files over 64 KiB and sends only recognized terms from the first eight matching lines, never raw history. A mention of `rollout undo` does not establish who ran it, whether it ran or whether it worked. Missing evidence is a gap, not a finding of inactivity.

## Agent configuration

| Setting | Where to change it |
| --- | --- |
| Instructions | [runtime/instructions.md](runtime/instructions.md) is the system prompt. Rebuild the AgentCore image after editing it. |
| Model | Regional Terraform sets [`post_investigation_analysis.model_id`](../../deploy/regional/post-investigation-analysis-inputs.tf) and passes it to AgentCore as `MODEL_ID`. The default is `us.anthropic.claude-haiku-4-5-20251001-v1:0`. Choose a [mapped profile](../../deploy/regional/main.tf) for the deployment geography. If the region declares model agreements, the underlying model must be listed. |
| Reasoning effort | **Not set.** The [Bedrock Converse request](runtime/analysis.py) uses the model's default behavior. `maxTokens: 4096` caps output length, not reasoning effort. |

## Local development

Run from this directory:

- `make test` runs the offline Python 3.14 tests with `uv` and mocked service calls.
- `make agentcore-image` builds the Linux ARM64 runtime image locally with Podman. It does not publish the image or package the Lambdas.

The component is off by default. See the [regional deployment guide](../../deploy/regional/README.md#post-investigation-analysis-opt-in) for manual invocation, scheduled processing and rollback.
