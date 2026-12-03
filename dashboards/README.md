# ROSA Boundary operations dashboard

[rosa-boundary.json](rosa-boundary.json) is the dashboard source;
[the ConfigMap](manifests/grafana-dashboard-rosa-boundary.configmap.yaml) is its
generated deployment manifest.

[cloudwatch-exporter-metrics.yaml](cloudwatch-exporter-metrics.yaml) contains
additional collection rules to hand off to App-SRE. The
[Prometheus rules](alerts/rosa-boundary.rules.yaml) need separate deployment and
notification routing; dashboard provisioning does not install either file.

Close-finalization panels require [PR #758](https://github.com/openshift-online/rosa-boundary/pull/758).
Regional billing panels require the optional Cost Explorer collector; see the
operations guide for account-first activation and billing limitations.

See the [operations guide](../docs/configuration/operations-metrics.md) for
viewing and interpreting the dashboard, updating it, and generating or checking
the manifest.
