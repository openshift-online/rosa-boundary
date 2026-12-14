"""Synthetic PagerDuty alerts endpoint for the personal-dev intake harness."""

import hashlib
import hmac
import json
import os
import time
from urllib.parse import parse_qs


def response(status, body):
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(body),
    }


def handler(event, _context):
    authorization = (event.get("headers") or {}).get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if (
        scheme.lower() != "bearer"
        or not token
        or not hmac.compare_digest(
            hashlib.sha256(token.encode()).hexdigest(), os.environ["TOKEN_SHA256"]
        )
        or time.time() >= int(os.environ["TOKEN_EXPIRES_AT"])
    ):
        return response(401, {"error": "unauthorized"})

    path = f"/incidents/{os.environ['INCIDENT_ID']}/alerts"
    if event.get("rawPath") != path:
        return response(404, {"error": "not found"})
    if event["requestContext"]["http"]["method"] != "GET":
        return response(405, {"error": "method not allowed"})

    try:
        query = parse_qs(
            event.get("rawQueryString", ""),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=2,
        )
    except ValueError:
        return response(400, {"error": "invalid pagination"})
    if query.get("limit") != ["100"] or query.get("offset") not in (["0"], ["100"]):
        return response(400, {"error": "invalid pagination"})

    offset = int(query["offset"][0])
    # The route can only be resolved after intake reads the second page.
    if offset == 0:
        alerts = [
            {
                "id": f"MOCKA{index:02d}",
                "body": {"details": {"firing": "alertname = PagerDutyMock"}},
            }
            for index in range(100)
        ]
    else:
        alerts = [
            {
                "id": "MOCKB00",
                "body": {
                    "details": {
                        "cluster_id": os.environ["CLUSTER_ID"],
                        "region": "us-west-2",
                    }
                },
            }
        ]
    return response(200, {"alerts": alerts, "limit": 100, "offset": offset, "more": offset == 0})
