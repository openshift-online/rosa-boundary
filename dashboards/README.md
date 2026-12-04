# ROSA Boundary operations dashboard

[rosa-boundary.json](rosa-boundary.json) is the dashboard source;
[the ConfigMap](manifests/grafana-dashboard-rosa-boundary.configmap.yaml) is its
generated deployment manifest.

The dashboard queries **AWS rosa-boundary-stage** (type **CloudWatch**, UID
`rosa-boundary-stage-cloudwatch`) directly. The datasource provisioned by
[app-interface !221924](https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/221924)
is limited to the staging account's `us-east-1` metrics. Queries and dimension
filters use the native CloudWatch API, with original bucket timestamps and no
exporter delay. A production or additional-region datasource needs separate
onboarding.

[cloudwatch-exporter-metrics.yaml](cloudwatch-exporter-metrics.yaml) contains
optional collection rules for the separate Prometheus alerting path. The
[Prometheus rules](alerts/rosa-boundary.rules.yaml) need exporter ingestion,
separate deployment and notification routing. Neither file is a prerequisite
for this dashboard; dashboard provisioning does not install them.

Close-finalization panels require [PR #758](https://github.com/openshift-online/rosa-boundary/pull/758).
Regional billing panels require the optional Cost Explorer collector; see the
operations guide for account-first activation and billing limitations.

See the [operations guide](../docs/configuration/operations-metrics.md) for
viewing and interpreting the dashboard, updating it, and generating or checking
the manifest.
