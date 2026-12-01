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

## Failure handling

Retry transient intake and workspace-creation failures through SQS. After a
bounded number of attempts, move failed messages to a dead-letter queue and alert
operators. An unresolved destination must not create a workspace in a fallback
region. Retries and duplicate deliveries must not create duplicate workspaces.

## Prerequisite

Boundary needs a supported way to create an investigation that is not tied to an
individual user. The existing create-investigation path requires a user identity
even for workspace-only creation. The design of non-user investigation creation
is out of scope for this proposal.
