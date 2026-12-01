---
updated_at: 12-01-2026
created_at: 12-01-2026
---
# PagerDuty-triggered Boundary investigations

**Status:** Proposed

## Goal

Automatically create a ROSA Boundary investigation workspace when an incident
opens on an approved PagerDuty service. PagerDuty sends to one destination,
regardless of which Boundary region will host the investigation. This first step
does not start a session or run diagnostics; responders start their own sessions.

## Design

```mermaid
flowchart TB
    PD["PagerDuty"] --> EB

    subgraph Account["AWS Account (one Boundary environment)"]
        subgraph Primary["Primary Boundary region (us-east-1)"]
            EB["EventBridge partner bus"] --> Q["SQS intake queue"]
            Q --> Intake["Intake Lambda"]
            Q -->|"Retries exhausted"| DLQ["Dead-letter queue"]
        end

        subgraph Destination["Selected Boundary region (workspace creator deployed in every region)"]
            Create["Private workspace-creation Lambda<br/>(no individual user)"] --> EFS["Regional EFS investigation workspace"]
        end

        Intake -->|"Synchronous AWS SDK invocation"| Create
    end
```

1. **Central intake.** Configure the [PagerDuty EventBridge partner integration](https://docs.pagerduty.com/integrations/amazon-eventbridge-integration-guide)
   for the Boundary AWS account in `us-east-1` and associate the partner event
   source with an EventBridge bus there. A rule sends incident-open events from
   approved services to an SQS queue consumed by the intake Lambda.
2. **Incident enrichment.** The intake Lambda uses the incident ID to fetch
   [the incident's alerts](https://docs.pagerduty.com/developer/api/reference/rest/incidents/list-incident-alerts)
   directly from PagerDuty with read-only access. It resolves the target cluster
   and selects the Boundary region. The region in the EventBridge envelope is
   the delivery region, not the cluster region. How the intake resolves the
   cluster and selects a destination is deferred.
3. **Regional workspace creation.** Every Boundary region deploys a private
   workspace-creation Lambda. The intake invokes the selected region's function
   directly and waits for the result. The function creates the workspace in that
   region using an investigation ID derived from the PagerDuty incident ID.

## Evidence: PagerDuty can publish to EventBridge

[AWS lists PagerDuty as a supported EventBridge SaaS partner](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-saas.html).
[PagerDuty's integration guide](https://docs.pagerduty.com/integrations/amazon-eventbridge-integration-guide#how-it-works)
confirms the direction: PagerDuty sends incident events to a partner event source
in the configured AWS account and region. An [AWS walkthrough](https://repost.aws/articles/ARgrtmRYnHRcexfLYWIkypmA/integrating-pagerduty-with-incident-detection-and-response-to-improve-critical-workload-monitoring)
also shows a Lambda receiving the payload from that partner bus.

PagerDuty's [published `incident.trigger` payload](https://docs.pagerduty.com/integrations/amazon-eventbridge-integration-guide#faq)
has `source: aws.partner/pagerduty.com/example-pdwpsandbox`,
`detail-type: PagerDuty Webhook`, and `detail.event: incident.trigger`. It
includes `detail.incident.id` and `detail.incident.service.id`, enough to filter
by service and look up the incident's alerts. The sample itself has no cluster ID
or cluster region. This is published evidence of the integration, not a live
delivery from our PagerDuty service.

## Proof of concept

Review the [PoC implementation commit](https://github.com/tiwillia/rosa-boundary/commit/8a782d84ac8b31f80723a92c285ae38bd0839af9)
for the two Lambda handlers, Terraform, unit tests, and reproduction steps.

### What was deployed

A separate Terraform stack in ephemeral `us-east-2` added the following to an
existing Boundary deployment:

- A rule on the **default** EventBridge bus matching a mock source,
  `incident.trigger`, and one test service. The rule forwarded matching events
  to a new SQS intake queue with a dead-letter queue configured for failures
  after three receives.
- An SQS-triggered intake Lambda with an incident-to-alert fixture and an
  allowlist mapping one synthetic cluster to a Boundary region and function
  ARN. Its IAM role allowed it to invoke only that workspace Lambda.
- A private workspace Lambda with its own IAM role and no function URL or ECS
  permissions. It reused Boundary's workspace creation and close-admission
  checks against the existing EFS filesystem and S3 audit bucket, without
  changing the human OIDC entrypoint. Both Lambdas had CloudWatch log groups.

### What the test verified

The test published a mock webhook with `PutEvents` using PagerDuty's published
detail shape. EventBridge forwarded it through SQS to the intake Lambda, which
looked up the incident in a fixture modeled on the
[Configuration Anomaly Detection HTTP mock](https://github.com/openshift/configuration-anomaly-detection/blob/e6450a6f18f1e961e5cb92214aa261a994710ae9/pkg/pagerduty/pagerduty_test.go#L407-L419).
The intake read `alerts[].body.details.cluster_id` and selected `us-east-2`
from its configured mapping, even though the mock alert named `us-west-2`.
It invoked the regional Lambda synchronously and checked the result.

CloudWatch confirmed successful processing, and AWS showed one available EFS
access point (`fsap-0eed698404f6b6e6f`) for investigation `pd-PMOCK887B7F2F06`
in `us-east-2`. A second delivery returned the same access point. No ECS task
was launched. The PoC stack and synthetic access point were removed afterward.

### What the test did not cover

- **Live PagerDuty:** Partner-bus delivery, REST authentication, pagination,
  and the alert shape from the intended service. No PagerDuty credentials or
  live API calls were used. The default bus was a test stand-in, not a change
  to the proposed partner-bus design.
- **Routing across regions:** The mapping was static, and both Lambdas ran in
  the same region. This did not test cross-region invocation or a production
  routing strategy.
- **Failure and lifecycle paths:** The test exercised sequential replay, not
  concurrent delivery, retry exhaustion and delivery to the DLQ, operator
  alerting, close behavior, or a responder starting or joining a session.

## Failure handling

Retry transient intake and workspace-creation failures through SQS. After a
bounded number of attempts, move failed messages to a dead-letter queue and alert
operators. An unresolved destination must not create a workspace in a fallback
region. Retries and duplicate deliveries must not create duplicate workspaces.

## Prerequisite

Boundary needs a supported way to create an investigation that is not tied to an
individual user. The existing create-investigation path requires a user identity
even for workspace-only creation. The PoC exercised a separate, IAM-invoked
workspace creator without changing that path. Production ownership and
lifecycle for investigations created without a user remain out of scope for
this proposal.
