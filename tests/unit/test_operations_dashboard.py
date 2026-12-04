"""Cross-check the dashboard's native queries against the metric contract."""

import ast
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
DATASOURCE = {"type": "cloudwatch", "uid": "${datasource}"}


def dashboard():
    return json.loads((ROOT / "dashboards/rosa-boundary.json").read_text())


def test_native_queries_match_metric_names_dimensions_and_statistics():
    contract = set()

    def allow(namespace, names, dimensions, statistics):
        contract.update((namespace, name, tuple(sorted(dimensions)), stat)
                        for name in names for stat in statistics)

    allow("ROSABoundary", ["TaskCreationRequests"], ["ECSCluster", "Outcome"], ["Sum"])
    allow("ROSABoundary", ["InvestigationCreations"], ["ECSCluster"], ["Sum"])
    allow("ROSABoundary", ["TaskLifecycleEvents"], ["ECSCluster", "State", "StopCode"], ["Sum"])
    allow("ROSABoundary", ["TaskRuntimeSeconds"], ["ECSCluster", "State", "StopCode"], ["Average", "Maximum"])
    # Consume every close metric from the actual merged producer, without an exporter contract.
    producer = ast.parse((ROOT / "lambda/reap-investigations/close_observability.py").read_text())
    close_metrics = {
        node.value for node in ast.walk(producer)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and node.value.startswith("InvestigationClose")
    }
    assert close_metrics
    for name in close_metrics:
        allow("ROSABoundary", [name], ["ECSCluster", "Outcome", "Phase", "ReasonClass", "Retryable"],
              ["Maximum" if name.endswith("Seconds") else "Sum"])
    allow("AWS/Lambda", ["Invocations", "Errors", "Throttles"], ["FunctionName"], ["Sum"])
    allow("AWS/Lambda", ["Duration"], ["FunctionName"], ["Average", "Maximum"])
    allow("AWS/Bedrock", ["Invocations", "InputTokenCount", "OutputTokenCount",
                          "CacheReadInputTokenCount", "CacheWriteInputTokenCount"], ["ModelId"], ["Sum"])
    allow("AWS/Bedrock", ["InvocationLatency"], ["ModelId"], ["Average", "Maximum"])
    allow("AWS/Bedrock", ["InvocationClientErrors", "InvocationServerErrors", "InvocationThrottles"], [], ["Sum"])
    allow("AWS/Billing", ["EstimatedCharges"], ["Currency"], ["Maximum"])
    allow("AWS/Billing", ["EstimatedCharges"], ["Currency", "ServiceName"], ["Maximum"])
    queried = set()
    for panel in dashboard()["panels"]:
        for query in panel.get("targets", []):
            assert panel["datasource"] == query["datasource"] == DATASOURCE
            assert query["region"] == "us-east-1"  # Provisioned IAM region constraint.
            assert query["queryMode"] == "Metrics"
            assert "expr" not in query  # PromQL cannot run on a CloudWatch datasource.
            if query.get("expression"):
                continue
            assert query["matchExact"] is True  # Avoid mixing dimensional rollups.
            key = (query["namespace"], query["metricName"], tuple(sorted(query["dimensions"])), query["statistic"])
            assert key in contract, key
            queried.add(query["metricName"])
    assert close_metrics <= queried


def test_dimension_selectors_use_the_native_metrics_only_api():
    for variable in dashboard()["templating"]["list"]:
        if variable["type"] == "datasource":
            continue
        assert variable["datasource"] == DATASOURCE
        assert variable["query"]["queryType"] == "dimensionValues"
        assert variable["query"]["region"] == "us-east-1"
        assert variable["query"]["metricName"]
        assert variable["query"]["dimensionKey"]
        assert ":regex}" not in json.dumps(variable)
        if variable["name"] in ("function", "ecs_cluster"):
            assert variable["regex"] == "/^rosa-boundary-.*/"
            assert not variable.get("allValue")  # All must retain the prefix restriction.


def test_datasource_selector_supports_both_accounts_with_staging_as_default():
    selector = dashboard()["templating"]["list"][0]
    assert (selector["name"], selector["type"], selector["query"]) == (
        "datasource", "datasource", "cloudwatch",
    )
    assert selector["current"]["value"] == "rosa-boundary-stage-cloudwatch"
    assert not selector["multi"] and not selector["includeAll"]
    pattern = selector["regex"].strip("/")
    assert re.fullmatch(pattern, "AWS rosa-boundary-stage")
    assert re.fullmatch(pattern, "AWS rosa-boundary-prod")
    assert not re.fullmatch(pattern, "AWS unrelated-account")
    assert "${datasource:text}" in dashboard()["panels"][0]["options"]["content"]


def test_dimension_variables_are_scalars_for_grafana_interpolation():
    # Grafana 11.6's CloudWatchRequest.convertDimensionFormat returns arrays
    # unchanged. A variable inside ["$function"] would reach AWS literally;
    # scalar "$function" expands into the selected values, including All.
    variables = {v["name"] for v in dashboard()["templating"]["list"]}
    referenced = set()
    for panel in dashboard()["panels"]:
        for query in panel.get("targets", []):
            for value in query["dimensions"].values():
                if isinstance(value, str):
                    assert value.startswith("$") and value[1:] in variables
                    referenced.add(value[1:])
                else:
                    assert all(not item.startswith("$") for item in value)
    assert referenced == {"function", "ecs_cluster", "model", "cost_service"}


def test_dynamic_labels_allow_grafanas_search_dimension_suffixes():
    # With cloudWatchNewLabelParsing, Grafana appends one PROP expression per
    # multi-value dimension, even when the custom label already names it.
    # AWS permits six expressions total. Check the widest All selection.
    multi = {"$" + v["name"] for v in dashboard()["templating"]["list"] if v.get("multi")}
    for panel in dashboard()["panels"]:
        for query in panel.get("targets", []):
            suffixes = sum(
                value in multi if isinstance(value, str) else len(value) > 1 or "*" in value
                for value in query["dimensions"].values()
            )
            assert query["label"].count("${") + suffixes <= 6, query["metricName"]
            if query["metricName"].startswith("InvestigationClose"):
                assert any(
                    override["matcher"] == {"id": "byFrameRefID", "options": query["refId"]}
                    and any(prop["id"] == "displayName" and "${__field.labels.ReasonClass}" in prop["value"]
                            for prop in override["properties"])
                    for override in panel["fieldConfig"]["overrides"]
                )


def test_lifecycle_subsets_and_bedrock_rollups_remain_separate():
    panels = {p["id"]: p for p in dashboard()["panels"]}
    assert panels[12]["targets"][1]["dimensions"]["Outcome"] == ["completed"]
    for panel_id in (13, 14):
        assert all(q["dimensions"]["State"] == ["STOPPED"] for q in panels[panel_id]["targets"])
    assert all(q["dimensions"] == {} for q in panels[28]["targets"])
    for panel_id in (25, 26, 27, 29):
        assert all(q["dimensions"] == {"ModelId": "$model"} for q in panels[panel_id]["targets"])


def test_billing_uses_native_estimates_with_distinct_total_and_service_dimensions():
    panels = {p["id"]: p for p in dashboard()["panels"]}
    for panel_id in (31, 32):
        panel = panels[panel_id]
        assert panel["timeFrom"] == "7d"
        query, = panel["targets"]
        assert query["namespace"] == "AWS/Billing" and query["metricName"] == "EstimatedCharges"
        assert query["period"] == "21600" and query["statistic"] == "Maximum"
        assert query["dimensions"]["Currency"] == ["USD"]
        assert not query["expression"]  # Estimates must not be summed into invented spend.
        assert not panel["fieldConfig"]["defaults"]["custom"]["spanNulls"]
        assert panel["fieldConfig"]["defaults"]["custom"]["showPoints"] == "always"
    assert panels[31]["targets"][0]["dimensions"] == {"Currency": ["USD"]}
    assert panels[32]["targets"][0]["dimensions"] == {"Currency": ["USD"], "ServiceName": "$cost_service"}
    selectors = {v["name"]: v for v in dashboard()["templating"]["list"]}
    assert "billing_region" not in selectors
    query = selectors["cost_service"]["query"]
    assert (query["namespace"], query["metricName"], query["dimensionKey"], query["dimensionFilters"]) == (
        "AWS/Billing", "EstimatedCharges", "ServiceName", {"Currency": "USD"},
    )
