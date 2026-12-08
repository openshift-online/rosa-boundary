"""Cross-check the dashboard's native queries against the metric contract."""

import ast
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
DATASOURCE = {"type": "cloudwatch", "uid": "${datasource}"}


def dashboard():
    return json.loads((ROOT / "dashboards/rosa-boundary.json").read_text())


def all_panels():
    # Grafana saves the contents of collapsed rows under the row itself.
    for panel in dashboard()["panels"]:
        yield panel
        yield from panel.get("panels", [])


def native_targets(panel):
    return [target for target in panel["targets"] if not target.get("expression")]


def test_native_queries_match_metric_names_dimensions_and_statistics():
    contract = set()

    def allow(namespace, names, dimensions, statistics):
        contract.update((namespace, name, tuple(sorted(dimensions)), stat)
                        for name in names for stat in statistics)

    allow("ROSABoundary", ["TaskCreationRequests"], ["ECSCluster", "Outcome"], ["Sum"])
    allow("ROSABoundary", ["InvestigationCreations"], ["ECSCluster"], ["Sum"])
    allow("ROSABoundary", ["TaskLifecycleEvents"], ["ECSCluster", "State", "StopCode"], ["Sum"])
    allow("ROSABoundary", ["TaskRuntimeSeconds"], ["ECSCluster", "State", "StopCode"], ["p50", "p95"])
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
    allow("AWS/Lambda", ["Duration"], ["FunctionName"], ["p95", "p99"])
    allow("ECS/ContainerInsights", ["TaskCount"], ["ClusterName"], ["Maximum"])
    allow("AWS/Bedrock", ["Invocations", "InputTokenCount", "OutputTokenCount",
                          "CacheReadInputTokenCount", "CacheWriteInputTokenCount"], ["ModelId"], ["Sum"])
    allow("AWS/Bedrock", ["InvocationLatency"], ["ModelId"], ["p95", "p99"])
    allow("AWS/Bedrock", ["InvocationClientErrors", "InvocationServerErrors", "InvocationThrottles"], [], ["Sum"])
    allow("AWS/Billing", ["EstimatedCharges"], ["Currency"], ["Maximum"])
    allow("AWS/Billing", ["EstimatedCharges"], ["Currency", "ServiceName"], ["Maximum"])
    queried = set()
    for panel in all_panels():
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
        if variable["name"] == "function":
            assert variable["regex"] == "/^rosa-boundary-.*/"
        if variable["name"] in ("function", "ecs_cluster"):
            assert not variable.get("allValue")  # All must retain the prefix restriction.


def test_cluster_selector_includes_deployments_without_recent_launches():
    selector = next(v for v in dashboard()["templating"]["list"] if v["name"] == "ecs_cluster")
    query = selector["query"]
    assert selector["multi"] and selector["includeAll"]
    # Both task reapers run on a schedule. Only one deployment launched a task.
    metric_dimensions = {
        ("ROSABoundary", "TaskCreationRequests", "ECSCluster"): ["rosa-boundary-active"],
        ("AWS/Lambda", "Invocations", "FunctionName"): [
            "rosa-boundary-active-reap-tasks", "rosa-boundary-workspace-only-reap-tasks",
            "rosa-boundary-active-create-investigation", "rosa-boundary-active-reap-tasks-helper",
            "unrelated-rosa-boundary-workspace-only-reap-tasks",
        ],
    }
    values = metric_dimensions[query["namespace"], query["metricName"], query["dimensionKey"]]
    # Grafana uses the first capture group as the dropdown value.
    pattern = re.compile(selector["regex"].strip("/"))
    assert [m[1] for value in values if (m := pattern.search(value))] == [
        "rosa-boundary-active", "rosa-boundary-workspace-only",
    ]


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
    assert "${datasource:text}" in dashboard()["panels"][0]["title"]


def test_dimension_variables_are_scalars_for_grafana_interpolation():
    # Grafana 11.6's CloudWatchRequest.convertDimensionFormat returns arrays
    # unchanged. A variable inside ["$function"] would reach AWS literally;
    # scalar "$function" expands into the selected values, including All.
    variables = {v["name"] for v in dashboard()["templating"]["list"]}
    referenced = set()
    for panel in all_panels():
        for query in panel.get("targets", []):
            for value in query.get("dimensions", {}).values():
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
    for panel in all_panels():
        for query in panel.get("targets", []):
            if query.get("expression"):
                continue  # Only builder SEARCH queries acquire dimension suffixes.
            suffixes = sum(
                value in multi if isinstance(value, str) else len(value) > 1 or "*" in value
                for value in query["dimensions"].values()
            )
            assert query["label"].count("${") + suffixes <= 6, query["metricName"]
            if not query.get("hide") and query["metricName"].startswith("InvestigationClose"):
                assert any(
                    override["matcher"] == {"id": "byFrameRefID", "options": query["refId"]}
                    and any(prop["id"] == "displayName" and "${__field.labels.ReasonClass}" in prop["value"]
                            for prop in override["properties"])
                    for override in panel["fieldConfig"]["overrides"]
                )


def test_lifecycle_subsets_and_bedrock_rollups_remain_separate():
    panels = {p["id"]: p for p in all_panels()}
    assert panels[12]["targets"][1]["dimensions"]["Outcome"] == ["completed"]
    for panel_id in (13, 14):
        assert all(q["dimensions"]["State"] == ["STOPPED"] for q in native_targets(panels[panel_id]))
    assert all(q["dimensions"] == {} for q in native_targets(panels[28]))
    for panel_id in (25, 26, 27, 29):
        assert all(q["dimensions"] == {"ModelId": "$model"} for q in native_targets(panels[panel_id]))


def test_billing_uses_native_estimates_with_distinct_total_and_service_dimensions():
    panels = {p["id"]: p for p in all_panels()}
    for panel_id in (31, 32):
        panel = panels[panel_id]
        assert panel["timeFrom"] == "7d"
        query, = panel["targets"]
        assert query["namespace"] == "AWS/Billing" and query["metricName"] == "EstimatedCharges"
        assert query["period"] == "21600" and query["statistic"] == "Maximum"
        assert query["dimensions"]["Currency"] == ["USD"]
        assert not query["expression"]  # Estimates must not be summed into invented spend.
        assert not panel["fieldConfig"]["defaults"]["custom"]["spanNulls"]
    assert panels[31]["targets"][0]["dimensions"] == {"Currency": ["USD"]}
    assert panels[32]["targets"][0]["dimensions"] == {"Currency": ["USD"], "ServiceName": "$cost_service"}
    selectors = {v["name"]: v for v in dashboard()["templating"]["list"]}
    assert "billing_region" not in selectors
    query = selectors["cost_service"]["query"]
    assert (query["namespace"], query["metricName"], query["dimensionKey"], query["dimensionFilters"]) == (
        "AWS/Billing", "EstimatedCharges", "ServiceName", {"Currency": "USD"},
    )


def test_rates_normalize_hidden_bucket_sums_to_the_displayed_unit():
    panels = {p["id"]: p for p in all_panels()}
    for panel_id, unit in (
        (4, "reqpm"), (5, "reqpm"), (9, "reqpm"), (11, "suffix: events/h"),
        (25, "suffix: tokens/min"), (26, "suffix: tokens/min"), (27, "reqpm"), (28, "reqpm"),
    ):
        panel = panels[panel_id]
        assert panel["fieldConfig"]["defaults"]["unit"] == unit
        sources = native_targets(panel)
        expressions = [q for q in panel["targets"] if q.get("expression")]
        assert len(expressions) == len(sources) > 0
        for source, expression in zip(sources, expressions, strict=True):
            assert source["hide"] and source["statistic"] == "Sum"
            assert not expression.get("hide")
            assert source["period"] == expression["period"] == "auto"
            value = source["id"]
            scale = 60
            if panel_id == 4:
                value = f"FILL({value}, 0)"
            elif panel_id == 11:
                assert source["dimensions"]["StopCode"] == ["*"]  # SUM receives a series array.
                value = f"SUM({value})"
                scale = 3600
            assert expression["expression"] == f"{scale} * {value} / $__period_auto"


def test_close_pass_stacks_use_separate_partitions_of_observed_passes():
    panels = {p["id"]: p for p in all_panels()}
    close = panels[3]
    passes, retries, errors = native_targets(close)
    assert [(q["id"], q["metricName"]) for q in (passes, retries, errors)] == [
        ("passes", "InvestigationClosePasses"), ("retries", "InvestigationCloseRetryAttempts"),
        ("errors", "InvestigationClosePassErrors"),
    ]
    assert passes["dimensions"] == retries["dimensions"] == errors["dimensions"]
    assert passes["dimensions"] == dict(ECSCluster="$ecs_cluster", Outcome=["*"], Phase=["*"],
                                         ReasonClass=["*"], Retryable=["*"])
    assert all(q["hide"] and q["statistic"] == "Sum" for q in (passes, retries, errors))
    queries = {q["id"]: q for q in close["targets"] if q.get("expression")}
    assert queries["total_passes"]["expression"] == "SUM(passes)"
    assert queries["total_passes"]["hide"]  # Stacking the total would count passes twice.

    defaults = close["fieldConfig"]["defaults"]["custom"]
    assert defaults["drawStyle"] == "bars" and defaults["showPoints"] == "never"
    overrides = {
        o["matcher"]["options"]: {p["id"]: p["value"] for p in o["properties"]}
        for o in close["fieldConfig"]["overrides"] if o["matcher"]["id"] == "byFrameRefID"
    }
    for group, subset, rest, source, side in (
        ("Retries", "retry_count", "other_passes", "retries", -1),
        ("Stage errors", "error_count", "no_stage_error", "errors", 1),
    ):
        assert queries[subset]["expression"] == f"IF(total_passes > 0, SUM({source}))"
        assert queries[rest]["expression"] == f"IF(total_passes > 0, total_passes - {subset})"
        for segment in (queries[subset], queries[rest]):
            props = overrides.get(segment["refId"], {})
            assert props.get("custom.stacking", defaults["stacking"]) == {"mode": "normal", "group": group}
            assert props.get("custom.barAlignment", defaults["barAlignment"]) == side
            assert not segment.get("hide")
    assert queries["retry_pct"]["expression"] == "100 * retry_count / total_passes"
    assert queries["error_pct"]["expression"] == "100 * error_count / total_passes"
    # Grafana 11.6 also drops a series from the tooltip when hideFrom.viz is true.
    share_style, = (o for o in close["fieldConfig"]["overrides"] if o["matcher"]["id"] == "byRegexp")
    pattern = share_style["matcher"]["options"].strip("/")
    assert all(re.fullmatch(pattern, queries[name]["label"]) for name in ("retry_pct", "error_pct"))
    props = {prop["id"]: prop["value"] for prop in share_style["properties"]}
    assert props["unit"] == "percent" and props["custom.stacking"]["mode"] == "none"
    assert props["custom.hideFrom"] == {"viz": False, "legend": True, "tooltip": False}
    assert props["custom.drawStyle"] == "line" and props["custom.lineWidth"] == props["custom.fillOpacity"] == 0


def test_lambda_percentages_use_matching_populations_and_exclude_idle_intervals():
    functions = next(p for p in all_panels() if p["id"] == 6)
    assert functions["repeat"] == "function"  # One exact FunctionName per numerator/denominator.
    assert [(q["id"], q["metricName"]) for q in native_targets(functions)] == [
        ("invocations", "Invocations"), ("errors", "Errors"), ("throttles", "Throttles"),
    ]
    assert all(q["dimensions"] == {"FunctionName": "$function"} for q in native_targets(functions))
    assert [q["expression"] for q in functions["targets"] if q.get("expression")] == [
        "IF(invocations > 0, 100 * errors / invocations)",
        "IF(invocations + throttles > 0, 100 * throttles / (invocations + throttles))",
    ]
    assert all(q["hide"] and q["statistic"] == "Sum" for q in native_targets(functions))
    assert functions["fieldConfig"]["defaults"]["unit"] == "percent"


def test_running_task_gauge_and_latency_percentiles_use_native_samples():
    panels = {p["id"]: p for p in all_panels()}
    gauge, = panels[2]["targets"]
    assert (gauge["namespace"], gauge["metricName"], gauge["dimensions"], gauge["statistic"]) == (
        "ECS/ContainerInsights", "TaskCount", {"ClusterName": "$ecs_cluster"}, "Maximum",
    )
    for panel_id, metric, percentiles in [
        (7, "Duration", ["p95", "p99"]), (13, "TaskRuntimeSeconds", ["p50", "p95"]),
        (29, "InvocationLatency", ["p95", "p99"]),
    ]:
        targets = panels[panel_id]["targets"]
        assert [q["statistic"] for q in targets] == percentiles
        assert all(q["metricName"] == metric and not q["expression"] for q in targets)


def test_panel_queries_keep_unique_ids_and_required_cloudwatch_fields():
    panels = list(all_panels())
    assert len({p["id"] for p in panels}) == len(panels)
    for panel in panels:
        targets = panel.get("targets", [])
        assert len({q["id"] for q in targets}) == len({q["refId"] for q in targets}) == len(targets)
        for query in targets:
            assert query["statistic"]  # Grafana 11.6 backend also requires this for raw expressions.
            if query.get("expression"):
                assert query["metricEditorMode"] == 1 and query["metricQueryType"] == 0
