# ROSA Boundary operations dashboard

[rosa-boundary.json](rosa-boundary.json) is the dashboard source;
[the ConfigMap](manifests/grafana-dashboard-rosa-boundary.configmap.yaml) is its
generated deployment manifest.

The **AWS account** selector chooses a provisioned **CloudWatch** datasource
whose name starts with `AWS rosa-boundary-`. It defaults to
**AWS rosa-boundary-stage** (UID `rosa-boundary-stage-cloudwatch`). Every panel
and dimension filter follows this selection, so a production datasource with
the same naming prefix becomes selectable once provisioned in the same Grafana
instance, without changing this JSON. The staging datasource provisioned by
[app-interface !221924](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924)
is limited to the staging account's `us-east-1` metrics. Queries and dimension
filters use the native CloudWatch API with original bucket timestamps. Queries
remain in `us-east-1`; production needs metrics-read access in that region.

The opening view shows launch outcomes per minute, peak running ECS tasks,
paired stacks for close-pass retries and stage errors, and Lambda p95/p99 execution time.
Expand the diagnostic rows for traffic volumes, stop causes, close failure
ages, and Bedrock token throughput and tail latency.

Close-finalization panels consume the metrics from merged
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758), once its
producer is deployed. Cost panels use native `AWS/Billing` estimated charges
for the account and by service. Billing alerts must be enabled for the account
or its consolidated-billing payer; these estimates cover worldwide charges.

See the [operations guide](../docs/configuration/operations-metrics.md) for
viewing and interpreting the dashboard, updating it, and generating or checking
the manifest.
