"""Cross-check the dashboard's native queries against the metric contract."""

import json
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
DATASOURCE = {"type": "cloudwatch", "uid": "rosa-boundary-stage-cloudwatch"}


def dashboard():
    return json.loads((ROOT / "dashboards/rosa-boundary.json").read_text())


def test_native_queries_match_metric_names_dimensions_and_statistics():
    rules = yaml.safe_load((ROOT / "dashboards/cloudwatch-exporter-metrics.yaml").read_text())["metrics"]
    contract = {
        (rule["aws_namespace"], rule["aws_metric_name"], tuple(sorted(rule["aws_dimensions"])), stat)
        for rule in rules for stat in rule["aws_statistics"]
    }
    contract.add(("ROSABoundary", "TaskCreationRequests", ("ECSCluster", "Outcome"), "Sum"))
    for name, statistics in [("Invocations", ["Sum"]), ("Errors", ["Sum"]),
                             ("Duration", ["Average", "Maximum"])]:
        contract.update(("AWS/Lambda", name, ("FunctionName",), stat) for stat in statistics)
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
    assert {r["aws_metric_name"] for r in rules if r["aws_metric_name"].startswith("InvestigationClose")} <= queried


def test_dimension_selectors_use_the_native_metrics_only_api():
    for variable in dashboard()["templating"]["list"]:
        assert variable["datasource"] == DATASOURCE
        assert variable["query"]["queryType"] == "dimensionValues"
        assert variable["query"]["region"] == "us-east-1"
        assert variable["query"]["metricName"]
        assert variable["query"]["dimensionKey"]
        assert ":regex}" not in json.dumps(variable)
        if variable["name"] in ("function", "ecs_cluster"):
            assert variable["regex"] == "/^rosa-boundary-.*/"
            assert not variable.get("allValue")  # All must retain the prefix restriction.


def test_lifecycle_subsets_and_bedrock_rollups_remain_separate():
    panels = {p["id"]: p for p in dashboard()["panels"]}
    assert panels[12]["targets"][1]["dimensions"]["Outcome"] == ["completed"]
    for panel_id in (13, 14):
        assert all(q["dimensions"]["State"] == ["STOPPED"] for q in panels[panel_id]["targets"])
    assert all(q["dimensions"] == {} for q in panels[28]["targets"])
    for panel_id in (25, 26, 27, 29):
        assert all(q["dimensions"] == {"ModelId": ["$model"]} for q in panels[panel_id]["targets"])


def test_sparse_cost_snapshots_and_unix_timestamp_keep_their_meaning():
    panels = {p["id"]: p for p in dashboard()["panels"]}
    for panel_id in (31, 32, 33):
        panel = panels[panel_id]
        assert panel["timeFrom"] == "26h"
        assert all(q["period"] == "60" and q["statistic"] == "Maximum" for q in panel["targets"])
        assert not panel["fieldConfig"]["defaults"]["custom"]["spanNulls"]
        assert panel["fieldConfig"]["defaults"]["custom"]["showPoints"] == "always"
        assert all(not q["expression"] for q in panel["targets"])  # No invented zero/held snapshots.
    assert panels[33]["targets"][0]["dimensions"]["Service"] == ["Amazon Bedrock"]
    timestamp = panels[34]
    raw, display = timestamp["targets"]
    assert raw["metricName"] == "CostCollectionTimestampSeconds" and raw["dimensions"] == {}
    assert raw["hide"] is True
    assert display["expression"] == raw["id"] + " * 1000"  # Grafana date units take milliseconds.
    assert timestamp["fieldConfig"]["defaults"]["unit"] == "dateTimeFromNow"
    assert timestamp["options"]["reduceOptions"]["calcs"] == ["lastNotNull"]
