"""Turn an approved PagerDuty trigger into a regional investigation, never a session."""

import json
import os
import random
import re
import time
from contextlib import suppress
from typing import Any
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3
from aws_lambda_powertools.utilities.batch import BatchProcessor, EventType, process_partial_response
from aws_lambda_powertools.utilities.batch.types import PartialItemFailureResponse
from aws_lambda_powertools.utilities.data_classes import EventBridgeEvent
from aws_lambda_powertools.utilities.data_classes.sqs_event import SQSRecord
from aws_lambda_powertools.utilities.typing import LambdaContext
from botocore.config import Config
from botocore.exceptions import ClientError

import boundary_observability as observability

SERVICE = "boundary-pagerduty-intake"
LOG = observability.get_logger(SERVICE)
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
DETAIL_TYPE = "PagerDuty Webhook"
PAGE_SIZE = 100
MAX_BODY = 256 * 1024
CREATOR_CONNECT_TIMEOUT = 2
CREATOR_READ_TIMEOUT = 35


class IntakeError(Exception):
    """Safe to put in logs; never interpolate third-party payloads."""


class NoRedirect(HTTPRedirectHandler):
    """Never forward the PagerDuty bearer token to a redirected origin."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def incident_id(event: EventBridgeEvent) -> str:
    # The EventBridge rule filters first; recheck at the SQS consumer boundary.
    if event.source != os.environ["EVENT_SOURCE"] or event.detail_type != DETAIL_TYPE:
        raise IntakeError("unexpected event source or type")
    detail = event.detail
    incident = detail["incident"]
    if detail["event"] != "incident.trigger" or incident["service"]["id"] not in json.loads(
        os.environ["SERVICE_IDS"]
    ):
        raise IntakeError("unexpected event or unapproved service")
    value = incident["id"]
    if not isinstance(value, str) or not re.fullmatch(r"[A-Z0-9]{1,61}", value):
        raise IntakeError("invalid incident ID")
    return value


def access_token() -> str:
    """Read a short-lived OAuth token refreshed outside Boundary; never cache it."""
    parameter = boto3.client("ssm").get_parameter(
        Name=os.environ["TOKEN_PARAMETER"], WithDecryption=True
    )["Parameter"]
    try:
        credential = json.loads(parameter["Value"])
        token = credential["access_token"]
        expiry = credential["expires_at"]
        if (
            parameter["Type"] != "SecureString"
            or not isinstance(token, str)
            or not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,4096}=*", token)
            or type(expiry) is not int
            or not 60 < expiry - time.time() <= 86400
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise IntakeError("invalid, expired, or non-short-lived PagerDuty credential") from None
    return token


def fetch_page(incident: str, token: str, offset: int) -> dict[str, object]:
    base = os.environ["API_BASE_URL"]
    request = Request(
        f"{base}/incidents/{incident}/alerts?limit={PAGE_SIZE}&offset={offset}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.pagerduty+json;version=2"},
    )
    try:
        with build_opener(NoRedirect()).open(request, timeout=5) as response:
            body = response.read(MAX_BODY + 1)
        if len(body) <= MAX_BODY:
            return json.loads(body)
    except (OSError, ValueError):
        pass
    raise IntakeError("PagerDuty alerts request failed")


def resolve_cluster(incident: str, token: str) -> str:
    """Use one unambiguous cluster ID across all pages, not an alert's region."""
    cluster = None
    offset = 0
    for _ in range(10):
        page = fetch_page(incident, token, offset)
        alerts, more, limit = page["alerts"], page["more"], page["limit"]
        if (
            not isinstance(alerts, list) or type(more) is not bool
            or type(limit) is not int or not 1 <= limit <= PAGE_SIZE or len(alerts) > limit
            or type(page["offset"]) is not int or page["offset"] != offset
            or (more and len(alerts) != limit)
        ):
            raise IntakeError("invalid PagerDuty pagination")
        for alert in alerts:
            body = alert.get("body")
            if body is None:
                continue
            details = body.get("details")
            if details is None:
                continue
            if not isinstance(details, dict):
                raise IntakeError("invalid PagerDuty alert details")
            if "cluster_id" not in details:
                continue
            candidate = details["cluster_id"]
            if not isinstance(candidate, str) or not IDENTIFIER.fullmatch(candidate):
                raise IntakeError("invalid PagerDuty cluster identifier")
            if cluster is not None and candidate != cluster:
                raise IntakeError("ambiguous PagerDuty cluster")
            cluster = candidate
        if not more:
            if cluster is None:
                raise IntakeError("missing PagerDuty cluster")
            return cluster
        offset += limit
    raise IntakeError("PagerDuty alert pagination limit exceeded")


def destination(incident: str, routes: dict[str, str]) -> tuple[str, str]:
    """Resolve each delivery using the current alerts and approved routes."""
    cluster = resolve_cluster(incident, access_token())
    if cluster not in routes:
        raise IntakeError("no approved destination for cluster")
    return cluster, routes[cluster]


def process(event: EventBridgeEvent, context: LambdaContext) -> None:
    incident = incident_id(event)
    cluster, function = destination(incident, json.loads(os.environ["ROUTES"]))
    region = function.split(":")[3]
    client = boto3.client(
        "lambda", region_name=region,
        config=Config(
            connect_timeout=CREATOR_CONNECT_TIMEOUT, read_timeout=CREATOR_READ_TIMEOUT,
            retries={"total_max_attempts": 1},
        ),
    )
    payload = json.dumps({"incident_id": incident, "cluster_id": cluster}).encode()
    for attempt in range(6):
        try:
            result = client.invoke(FunctionName=function, InvocationType="RequestResponse", Payload=payload)
            break
        except ClientError as error:
            if error.response["Error"]["Code"] != "TooManyRequestsException":
                raise
            # A throttle means the serialized creator did not start; other errors may not.
            delay = random.uniform(0.25, 0.5) * 2**attempt
            if attempt == 5 or context.get_remaining_time_in_millis() <= 1000 * (
                delay + CREATOR_CONNECT_TIMEOUT + CREATOR_READ_TIMEOUT + 1
            ):
                raise IntakeError("regional investigation creator remained throttled") from None
            time.sleep(delay)
    with result["Payload"] as payload:
        if result["StatusCode"] != 200 or result.get("FunctionError"):
            raise IntakeError("regional investigation creator invocation failed")
        created = json.load(payload)
    investigation = created.get("investigation_id")
    if investigation != f"pd-{incident}":
        raise IntakeError("invalid regional investigation creator response")
    # A confirmed collision is a no-op, not a transient failure to retry.
    if created.get("status") == "name_collision":
        with suppress(Exception):
            LOG.info("Investigation name occupied: investigation=%s region=%s", investigation, region)
        return
    ap = created.get("access_point_id")
    if not isinstance(ap, str) or not re.fullmatch(r"fsap-[0-9a-f]{17}", ap):
        raise IntakeError("invalid regional investigation creator response")
    with suppress(Exception):
        LOG.info("Investigation ready: investigation=%s access_point=%s region=%s", investigation, ap, region)


def lambda_handler(event: dict[str, Any], context: LambdaContext) -> PartialItemFailureResponse:
    """Return failed IDs even when every delivery failed; SQS owns redrive."""
    observability.bind_invocation(LOG, context, batch_size=len(event["Records"]))
    if not event["Records"]:
        return {"batchItemFailures": []}

    def handle_record(record: SQSRecord) -> None:
        with observability.scoped(LOG, sqs_message_id=record.message_id):
            try:
                process(EventBridgeEvent(record.json_body), context)
            except Exception as error:
                reason = str(error) if isinstance(error, IntakeError) else type(error).__name__
                with suppress(Exception):
                    LOG.warning("Intake failed: message=%s reason=%s", record.message_id, reason)
                # BatchProcessor can log exception text at DEBUG.
                raise IntakeError("delivery failed") from None

    return process_partial_response(
        event=event, record_handler=handle_record,
        processor=BatchProcessor(event_type=EventType.SQS, raise_on_entire_batch_failure=False),
        context=context,
    )
