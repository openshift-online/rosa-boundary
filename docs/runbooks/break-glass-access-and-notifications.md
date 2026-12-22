# ROSA Boundary AWS Break-Glass Access and Notifications

## Overview

Break-glass access is a privileged, direct AWS session into a ROSA Boundary
member account, outside the normal Boundary investigation path. Authorized SREs
need it for work Boundary cannot perform on itself:

- Repairing a broken deployment or a failed Terraform apply.
- Recovering account-level resources and state.
- Responding to incidents affecting the Boundary infrastructure itself.

Because that access does not pass through Boundary, it leaves no trace in
Boundary's own audit evidence. Two capabilities were added under
[ROSAENG-76138](https://redhat.atlassian.net/browse/ROSAENG-76138) to close that
gap:

- **Auditability** - centralized payer-side detection records each matching role
  assumption alongside the CloudTrail event.
- **Operational awareness** - a Slack notification to `#rosa-zoa-alerts` so the
  team sees privileged access when it happens, not in a later review.

**Note:** detection and notification observe access. They do not grant it,
issue credentials, authorize it, or block it. A notification shows that a role
assumption succeeded, never that the work behind it was planned or approved, and
a matching event is attempted rather than guaranteed to reach Slack.
Authorization comes from existing Red Hat access and change policy.

## End-to-End Architecture

```mermaid
flowchart TB
    classDef person fill:#ffffff,stroke:#44546a,color:#1b2430
    classDef acct fill:#e7eefa,stroke:#3d6ea8,color:#10263f
    classDef op fill:#dce8f7,stroke:#2f5c8f,color:#0d2238
    classDef detect fill:#fdf1dd,stroke:#a9761f,color:#3a2a0d
    classDef notify fill:#e7f3ea,stroke:#3f7a50,color:#10281a
    classDef sink fill:#f0f0f0,stroke:#767676,color:#1f1f1f

    SRE["SRE"]:::person
    SAML["Red Hat SAML login"]:::person
    PAYER["payer SRE role<br/>922711891673-sre"]:::acct
    ASSUME{{"STS AssumeRole<br/>OrganizationAccountAccessRole"}}:::op

    SRE --> SAML --> PAYER --> ASSUME

    subgraph tgt["Boundary target accounts"]
        direction LR
        PROD["rosa-boundary-prod<br/>514903006123"]:::acct
        STAGE["rosa-boundary-stage<br/>150100906299"]:::acct
    end

    ASSUME -->|"production"| PROD
    ASSUME -->|"staging"| STAGE
    ASSUME -.->|"API call recorded"| CT

    subgraph payer["rh-control payer account · us-east-1"]
        direction TB
        CT["CloudTrail rhcontrol-trail<br/>records the API call"]:::detect
        BUS["EventBridge<br/>default event bus"]:::detect
        RULES["Detection rules<br/>one per environment"]:::detect
        AUDIT["CloudWatch Logs<br/>matched events · 7 days"]:::sink

        subgraph shared["Shared notification infrastructure"]
            direction LR
            SECRET["Secrets Manager<br/>Slack webhook"]:::notify
            LAMBDA["Lambda notifier"]:::notify
            SQS["SQS on-failure<br/>14 days"]:::notify
            LLOG["Lambda logs<br/>30 days"]:::notify
        end

        CT --> BUS --> RULES
        RULES -->|"target 1<br/>whole event"| AUDIT
        RULES -->|"target 2<br/>input transformer"| LAMBDA
        LAMBDA -.->|"read at runtime"| SECRET
        LAMBDA -.->|"attempts exhausted<br/>or event expired"| SQS
        LAMBDA -.-> LLOG
    end

    LAMBDA -->|"incoming webhook"| SLACK["Slack #rosa-zoa-alerts"]:::notify

    style tgt fill:#fbfcfe,stroke:#9fb3cc
    style payer fill:#fcfcfa,stroke:#b9b9ad
    style shared fill:#fafdfb,stroke:#9fc0a8
```

- **Solid arrows:** Access and event delivery.
- **Dashed arrows:** Audit observation, supporting operations and failure
  handling.

One `AssumeRole` call establishes the session in either production or staging -
not two separate logins - and that single call is what CloudTrail records.

**Key design principles:**

- **Centralized detection.** Everything is deployed in the rh-control payer
  account in `us-east-1`. No additional detection or notification
  infrastructure is deployed in the Boundary accounts, and the existing
  `rhcontrol-trail` remains the audit system of record.
- **Independent EventBridge targets.** CloudWatch Logs is a terminal audit sink
  holding the whole matched event; the Lambda notifier is a separate target.
  Neither depends on the other, so one can fail while the other succeeds.
- **Shared notification infrastructure.** Both rules use the same Lambda,
  webhook secret, execution role, log group and failure queue, so enabling or
  disabling an environment is a one-line change with nothing duplicated.

**Why Lambda instead of an EventBridge API destination?**

A Slack incoming webhook URL is itself a credential, so delivery is routed
through a Lambda function:

- **Credential protection:** Secrets Manager avoids storing the webhook URL in
  Terraform state or API destination metadata.
- **Delivery validation:** the handler checks HTTP 200 and the literal response
  body `ok`.
- **Failure handling:** Lambda asynchronous retries and the SQS on-failure
  destination handle processing failures and expiry.

The EventBridge input transformer forwards only a small allowlist of fields to
the function; the raw CloudTrail record, which carries source IP and credential
material, is never sent. See the
[implementation README](https://github.com/openshift-online/aws-payer-accounts-terraform/blob/main/rhcontrol/alerting/README.md)
for details.

## Performing Break-Glass Access

**Prerequisites**

- A valid Kerberos ticket (`kinit`).
- Red Hat network access (VPN) and a configured Red Hat SAML environment.
- [RH AWS SAML Login](https://github.com/app-sre/rh-aws-saml-login) installed and
  configured, per the tool's own installation instructions. See also
  [Audit Log Access](audit-log-access.md#prerequisites).
- AWS CLI v2 on `PATH`.
- Authorization for the work. Production access must follow the existing
  approval and change requirements; this runbook does not replace them.

**Step 1 - Open a break-glass session**

**Production** (`rosa-boundary-prod`, `514903006123`):

```bash
rh-aws-saml-login \
  --assume-uid 514903006123 \
  --assume-role role/OrganizationAccountAccessRole \
  rh-control/922711891673-sre
```

**Staging** (`rosa-boundary-stage`, `150100906299`):

```bash
rh-aws-saml-login \
  --assume-uid 150100906299 \
  --assume-role role/OrganizationAccountAccessRole \
  rh-control/922711891673-sre
```

Each command opens an interactive shell in the target account.
`--assume-role role/OrganizationAccountAccessRole` is the tool's default,
spelled out here because it is exactly what detection matches.

Both commands also rely on the tool's default region, `us-east-1`, which is the
STS endpoint the role assumption is sent to. Detection only sees events recorded
in that region, so do not override `--region` (or `RH_AWS_REGION`) for
break-glass logins.

**Step 2 - Verify your AWS identity**

```bash
aws sts get-caller-identity
```

Expected output for a production session:

```json
{
  "UserId": "AROAEXAMPLEID:example-session",
  "Account": "514903006123",
  "Arn": "arn:aws:sts::514903006123:assumed-role/OrganizationAccountAccessRole/example-session"
}
```

**Note:** confirm both fields before running anything else. `Account` must be
the intended target account, and `Arn` must identify an assumed
`OrganizationAccountAccessRole` session in that account. If `Account` is
`922711891673`, your effective identity is still in the payer account - do not
proceed with target-account operations.

**Tip:** appending `-- aws sts get-caller-identity` to either login command
performs the role assumption and identity verification without opening an
interactive shell.

**Step 3 - Exit the session**

Leave the temporary shell with `exit` when the work is finished, so the assumed
session is not left open.

## Expected Slack Notifications

The ROSA ZOA Slack app posts to `#rosa-zoa-alerts` through a dedicated
break-glass webhook. Both examples use synthetic session names and event
identifiers.

**Production**

```text
🔑 ROSA Boundary Break-glass Access – PRODUCTION
A successful break-glass role assumption was detected. Please verify the operational context.
• Session (attribution, not verified identity): another-session
• Caller: arn:aws:sts::922711891673:assumed-role/922711891673-sre/another-session
• Source role: arn:aws:iam::922711891673:role/922711891673-sre
• Target account: rosa-boundary-prod (514903006123)
• Target role: arn:aws:iam::514903006123:role/OrganizationAccountAccessRole
• Time (UTC): 2026-11-28T09:14:02Z  Region: us-east-1
• CloudTrail eventID: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee  sharedEventID: 99999999-8888-7777-6666-555555555555
```

**Staging**

```text
🔑 ROSA Boundary Break-glass Access – STAGING
A successful break-glass role assumption was detected. Please verify the operational context.
• Session (attribution, not verified identity): example-session
• Caller: arn:aws:sts::922711891673:assumed-role/922711891673-sre/example-session
• Source role: arn:aws:iam::922711891673:role/922711891673-sre
• Target account: rosa-boundary-stage (150100906299)
• Target role: arn:aws:iam::150100906299:role/OrganizationAccountAccessRole
• Time (UTC): 2026-11-17T02:41:38Z  Region: us-east-1
• CloudTrail eventID: 11111111-2222-3333-4444-555555555555  sharedEventID: 66666666-7777-8888-9999-000000000000
```

- **Session:** attribution context, not verified identity. It is the session
  name carried on the payer-side ARN, and nothing in the pipeline confirms who
  that is - use it as a lead and read the full caller ARN alongside it.
- **Source role:** always the payer SRE role.
- **Target account and role:** identify which Boundary account was entered. The
  account name and ID come from the same Terraform environment mapping the
  detection rule is built from, rather than from the event itself.
- **eventID:** the CloudTrail record ID and the key for correlation, including
  recognising a duplicate message.

**Tip:** Add "ROSA Boundary Break-glass" to your channel keywords in
Slack -> Preferences -> Notifications to receive alerts for both environments.

## Validation and Troubleshooting

After an authorized session, confirm the target identity as in Step 2, then
check that a Slack message arrived matching what you did and correlate its
`eventID`.

The remaining commands are read-only and run in the rh-control payer account.
Open a payer session first:

```bash
rh-aws-saml-login rh-control/922711891673-sre
```

Inside that session, confirm you are in the payer account and set the shared
variables:

```bash
aws sts get-caller-identity --query Account --output text   # expect 922711891673

boundary_env=production   # or: staging
rule="rhcontrol-alerting-boundary-breakglass-${boundary_env}"
event_id="<eventID from the Slack message>"
window=7200                                      # search back 2 hours
since_s="$(( $(date +%s) - window ))"            # CloudTrail
since_ms="$(( since_s * 1000 ))"                 # CloudWatch Logs
```

Correlate the notification against CloudTrail, returning metadata only:

```bash
aws --region us-east-1 cloudtrail lookup-events \
  --lookup-attributes "AttributeKey=EventId,AttributeValue=$event_id" \
  --query 'Events[].{Time:EventTime,Name:EventName,User:Username}'
```

### No Notification Arrived

First obtain the payer-side `eventID` and set `event_id` to it - the
correlation commands below need it. Use the read-only CloudTrail Event History
view in the console, filtered on event name `AssumeRole`, or:

```bash
aws --region us-east-1 cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
  --start-time "$since_s" --max-items 25 \
  --query 'Events[].{Id:EventId,Time:EventTime,User:Username,Resources:Resources[].ResourceName}'
```

Pick your event by time, session name and the target role ARN in `Resources`.
This returns metadata only, not the raw CloudTrail record.

With `event_id` set, check detection and delivery:

```bash
# Detection: did the matched event reach the audit sink? Count only.
aws --region us-east-1 logs filter-log-events \
  --log-group-name /aws/events/rhcontrol-alerting/boundary-breakglass \
  --start-time "$since_ms" --filter-pattern "\"$event_id\"" \
  --query 'length(events)'

# Delivery: both targets attached, and what the notifier logged.
aws --region us-east-1 events list-targets-by-rule --rule "$rule" \
  --query 'Targets[].Id'

aws --region us-east-1 logs filter-log-events \
  --log-group-name /aws/lambda/rhcontrol-alerting-boundary-breakglass-notifier \
  --start-time "$since_ms" --filter-pattern "\"$event_id\"" \
  --query 'events[].message'
```

A count of zero is a signal, not a verdict: it can mean the rule did not match,
or that delivery to the audit-sink target itself failed. Check first whether the
access was in scope at all - the STS call may not have used the `us-east-1`
endpoint, a different role chain may have been used, the assumption may have
been denied, or the target may have been a role other than
`OrganizationAccountAccessRole`.

A matching audit record with no observed Slack message points at **delivery**
and is worth investigating, allowing for delay. Both
`cloudwatch-logs-validation` and `slack-rosa-zoa-notifier` should be listed as
targets. Note that the notifier logs carry an `eventId` only on success and on
Slack delivery errors, and that ingestion lags and retries arrive minutes later,
so an empty result does not prove the function was never invoked. The
[implementation README](https://github.com/openshift-online/aws-payer-accounts-terraform/blob/main/rhcontrol/alerting/README.md)
covers error messages, metrics, the failure queue and retry behaviour.

**Note:** routine troubleshooting does not require raw CloudTrail payloads, the
Slack webhook secret value, or failure-queue message bodies - do not retrieve or
share them. Raw CloudTrail records carry source IPs and credential material, and
the webhook URL is a credential in its own right.

## Coverage and Limitations

- **Scope.** Detection matches a successful `AssumeRole` from the payer SRE role
  into `OrganizationAccountAccessRole` in `514903006123` or `150100906299`,
  recorded in `us-east-1`. Denied attempts, other role chains, other regions and
  anything the session does after the assumption are not covered.
- **Not authorization, not identity.** A notification records that an assumption
  succeeded, never that it was approved, and the session name it shows is not
  independently verified.
- **Delivery is best-effort.** It is asynchronous and at-least-once, so a
  message can be delayed, duplicated, or fail outright; correlate by `eventID`.
- **Limited failure visibility.** This stack provides no independent
  notification failure monitoring: no CloudWatch alarm on notifier errors or
  failure-queue depth, and no EventBridge target DLQ, so failed target
  deliveries are not automatically replayed - recovery means reading the signals
  above and the CloudTrail record. A silent Slack outage is found only by
  inspecting those signals. This is an outstanding limitation.

## References

- [RH AWS SAML Login](https://github.com/app-sre/rh-aws-saml-login) - login tool
  used for break-glass access.
- [AWS Payer Accounts Terraform](https://github.com/openshift-online/aws-payer-accounts-terraform) -
  repository owning the payer-account infrastructure.
- [Break-glass Implementation README](https://github.com/openshift-online/aws-payer-accounts-terraform/blob/main/rhcontrol/alerting/README.md) -
  detection rules, notifier handler, payload contract, error reference, metrics
  and secret rotation.
- [Audit Log Access](audit-log-access.md) - Boundary audit evidence through the
  scoped audit-reader role, which needs no break-glass.
- [ROSAENG-76138](https://redhat.atlassian.net/browse/ROSAENG-76138) - break-glass
  detection and Slack notification.

**Current status:** both production and staging are deployed and E2E validated.
