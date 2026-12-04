# ROSA Boundary operations dashboard

[rosa-boundary.json](rosa-boundary.json) is the dashboard source;
[the ConfigMap](manifests/grafana-dashboard-rosa-boundary.configmap.yaml) is its
generated deployment manifest.

The dashboard queries **AWS rosa-boundary-stage** (type **CloudWatch**, UID
`rosa-boundary-stage-cloudwatch`) directly. The datasource provisioned by
[app-interface !221924](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924)
is limited to the staging account's `us-east-1` metrics. Queries and dimension
filters use the native CloudWatch API with original bucket timestamps. A
production or additional-region datasource needs separate onboarding.

Close-finalization panels consume the metrics from merged
[PR #758](https://github.com/openshift-online/rosa-boundary/pull/758), once its
producer is deployed. Cost panels use native `AWS/Billing` estimated charges
for the account and by service. Billing alerts must be enabled for the account
or its consolidated-billing payer; these estimates cover worldwide charges.

See the [operations guide](../docs/configuration/operations-metrics.md) for
viewing and interpreting the dashboard, updating it, and generating or checking
the manifest.
