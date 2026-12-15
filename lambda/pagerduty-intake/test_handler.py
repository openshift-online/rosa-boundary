import io
import json
import os
import time
import unittest
from unittest.mock import Mock, call, patch

from aws_lambda_powertools.utilities.data_classes import EventBridgeEvent
from botocore.exceptions import ClientError

import handler


INCIDENT = "PT4KHLK"
SOURCE = "aws.partner/pagerduty.com/example-pdwpsandbox"
ARN = "arn:aws:lambda:us-west-1:123456789012:function:boundary-test-pagerduty-create-investigation"
AP = "fsap-0123456789abcdef0"


def event():
    return {
        "source": SOURCE,
        "detail-type": "PagerDuty Webhook",
        "region": "us-east-1",
        "detail": {"event": "incident.trigger", "incident": {"id": INCIDENT, "service": {"id": "PIJ90N7"}}},
    }


def alert(cluster):
    return {"body": {"details": {"cluster_id": cluster}}}


def page(offset, alerts, more=False):
    return {"offset": offset, "alerts": alerts, "more": more, "limit": 1}


@patch.dict(os.environ, {
    "EVENT_SOURCE": SOURCE, "SERVICE_IDS": '["PIJ90N7"]',
    "API_BASE_URL": "https://api.pagerduty.com",
    "TOKEN_PARAMETER": "/boundary/pagerduty",
    "ROUTES": json.dumps({"example": ARN}),
})
class IntakeTests(unittest.TestCase):
    def test_rechecks_envelope_and_service(self):
        for field, value in [("source", "other"), ("detail-type", "other"), ("region", "ignored")]:
            envelope = {**event(), field: value}
            if field == "region":
                self.assertEqual(handler.incident_id(EventBridgeEvent(envelope)), INCIDENT)
            else:
                with self.assertRaises(handler.IntakeError):
                    handler.incident_id(EventBridgeEvent(envelope))
        envelope = event()
        envelope["detail"]["incident"]["service"]["id"] = "OTHER"
        with self.assertRaises(handler.IntakeError):
            handler.incident_id(EventBridgeEvent(envelope))
        envelope = event()
        envelope["detail"]["incident"]["id"] = f"{INCIDENT}\n"
        with self.assertRaises(handler.IntakeError):
            handler.incident_id(EventBridgeEvent(envelope))

    def test_all_failed_records_and_warm_reuse(self):
        records = [{"messageId": "bad-json", "body": "secret-payload"},
                   {"messageId": "dependency", "body": json.dumps(event())}]
        with (
            patch.object(handler, "destination", side_effect=ValueError("secret-detail")),
            self.assertLogs(level="DEBUG") as logs,
        ):
            self.assertEqual(handler.lambda_handler({"Records": records}, None), {
                "batchItemFailures": [{"itemIdentifier": r["messageId"]} for r in records]})
        self.assertNotIn("secret-", "\n".join(logs.output))
        self.assertNotIn("sqs_message_id", handler.LOG.get_current_keys())
        self.assertEqual(handler.lambda_handler({"Records": []}, None), {"batchItemFailures": []})
        self.assertEqual(handler.LOG.get_current_keys()["batch_size"], 0)
        with self.assertRaises(KeyError):
            handler.lambda_handler({}, None)

    def test_reads_short_lived_securestring(self):
        ssm = Mock()
        with patch.object(handler.boto3, "client", return_value=ssm):
            for parameter_type, lifetime, valid in [
                ("SecureString", 3200, True), ("String", 3200, False),
                ("SecureString", 86401, False), ("SecureString", -1, False),
            ]:
                ssm.get_parameter.return_value = {"Parameter": {
                    "Type": parameter_type,
                    "Value": json.dumps({"access_token": "synthetic", "expires_at": int(time.time()) + lifetime}),
                }}
                if valid:
                    self.assertEqual(handler.access_token(), "synthetic")
                else:
                    with self.assertRaises(handler.IntakeError):
                        handler.access_token()
        ssm.get_parameter.assert_called_with(Name="/boundary/pagerduty", WithDecryption=True)

    @patch.object(handler, "build_opener")
    def test_https_request_uses_bearer_and_disables_redirects(self, opener):
        opener.return_value.open.return_value = io.BytesIO(b'{"more": false}')
        self.assertEqual(handler.fetch_page(INCIDENT, "synthetic", 2), {"more": False})
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, f"https://api.pagerduty.com/incidents/{INCIDENT}/alerts?limit=100&offset=2")
        self.assertEqual(request.get_header("Authorization"), "Bearer synthetic")
        self.assertIsNone(opener.call_args.args[0].redirect_request())

    @patch.object(handler, "fetch_page")
    def test_paginates_and_rejects_conflicts_and_missing_clusters(self, fetch):
        fetch.side_effect = [page(0, [{}], True), page(1, [alert("example")])]
        self.assertEqual(handler.resolve_cluster(INCIDENT, "synthetic"), "example")
        self.assertEqual(fetch.call_args_list, [call(INCIDENT, "synthetic", 0), call(INCIDENT, "synthetic", 1)])
        for pages in [
            [page(0, [alert("example")], True), page(1, [alert("second")])],
            [page(0, [{}])],
            [page(1, [alert("example")])],
            [page(offset, [alert("example")], True) for offset in range(10)],
        ]:
            fetch.side_effect = pages
            with self.assertRaises(handler.IntakeError):
                handler.resolve_cluster(INCIDENT, "synthetic")

    @patch.object(handler, "access_token", return_value="synthetic")
    @patch.object(handler, "resolve_cluster", return_value="example")
    def test_each_delivery_uses_current_route_and_rejects_removed_route(self, resolve, _token):
        changed = ARN.replace("us-west-1", "us-east-2")
        self.assertEqual(handler.destination(INCIDENT, {"example": ARN}), ("example", ARN))
        self.assertEqual(handler.destination(INCIDENT, {"example": changed}), ("example", changed))
        with self.assertRaisesRegex(handler.IntakeError, "no approved destination"):
            handler.destination(INCIDENT, {"second": ARN})
        self.assertEqual(resolve.call_args_list, [call(INCIDENT, "synthetic")] * 3)

    @patch.object(handler, "destination", return_value=("example", ARN))
    def test_invokes_destination_region_and_reports_failed_records(self, _destination):
        client = Mock()
        client.invoke.side_effect = [
            {"StatusCode": 200, "Payload": io.BytesIO(json.dumps({
                "investigation_id": f"pd-{INCIDENT}", "access_point_id": AP,
            }).encode())},
            {"StatusCode": 200, "FunctionError": "Unhandled", "Payload": io.BytesIO(b"{}")},
        ]
        records = [{"body": json.dumps(event()), "messageId": n} for n in ["success", "retry"]]
        with patch.object(handler.boto3, "client", return_value=client) as sdk:
            self.assertEqual(handler.lambda_handler({"Records": records}, None), {
                "batchItemFailures": [{"itemIdentifier": "retry"}],
            })
        self.assertEqual(sdk.call_args.kwargs["region_name"], "us-west-1")
        invoked = client.invoke.call_args.kwargs
        self.assertEqual(invoked["FunctionName"], ARN)
        self.assertEqual(invoked["InvocationType"], "RequestResponse")
        self.assertEqual(json.loads(invoked["Payload"]), {"cluster_id": "example", "incident_id": INCIDENT})

    @patch.object(handler, "destination", return_value=("example", ARN))
    def test_accepts_only_canonical_investigation_id(self, _destination):
        client = Mock()
        with patch.object(handler.boto3, "client", return_value=client):
            for suffix in ("", "-auto", "-other"):
                client.invoke.return_value = {"StatusCode": 200, "Payload": io.BytesIO(json.dumps({
                    "investigation_id": f"pd-{INCIDENT}{suffix}", "access_point_id": AP,
                }).encode())}
                if suffix:
                    with self.assertRaises(handler.IntakeError):
                        handler.process(EventBridgeEvent(event()), None)
                else:
                    handler.process(EventBridgeEvent(event()), None)

    @patch.object(handler, "destination", return_value=("example", ARN))
    @patch.object(handler.time, "sleep")
    def test_retries_only_creator_throttles_within_deadline(self, sleep, destination):
        throttle = ClientError({"Error": {"Code": "TooManyRequestsException"}}, "Invoke")
        denied = ClientError({"Error": {"Code": "AccessDeniedException"}}, "Invoke")
        records = [{"body": json.dumps(event()), "messageId": "incident"}]
        for errors, remaining, attempts, failures in [
            ([throttle, throttle], 80_000, 3, []),
            ([throttle], 38_000, 1, [{"itemIdentifier": "incident"}]),
            ([throttle] * 6, 80_000, 6, [{"itemIdentifier": "incident"}]),
            ([denied], 80_000, 1, [{"itemIdentifier": "incident"}]),
        ]:
            with self.subTest(errors=len(errors), remaining=remaining, error=errors[0]):
                client = Mock()
                client.invoke.side_effect = [*errors, {
                    "StatusCode": 200, "Payload": io.BytesIO(json.dumps({
                        "investigation_id": f"pd-{INCIDENT}", "access_point_id": AP,
                    }).encode()),
                }]
                context = Mock()
                context.get_remaining_time_in_millis.return_value = remaining
                sleep.reset_mock()
                destination.reset_mock()
                with patch.object(handler.boto3, "client", return_value=client):
                    self.assertEqual(handler.lambda_handler({"Records": records}, context), {
                        "batchItemFailures": failures,
                    })
                self.assertEqual(client.invoke.call_count, attempts)
                self.assertEqual(sleep.call_count, attempts - 1)
                destination.assert_called_once()

    @patch.object(handler, "destination", return_value=("example", ARN))
    def test_name_collision_is_not_retried(self, _destination):
        client = Mock()
        client.invoke.return_value = {"StatusCode": 200, "Payload": io.BytesIO(json.dumps({
            "investigation_id": f"pd-{INCIDENT}", "status": "name_collision",
        }).encode())}
        records = [{"body": json.dumps(event()), "messageId": "occupied"}]
        with (
            patch.object(handler.boto3, "client", return_value=client),
            patch.object(handler.LOG, "info", side_effect=OSError),
        ):
            self.assertEqual(handler.lambda_handler({"Records": records}, None), {"batchItemFailures": []})


if __name__ == "__main__":
    unittest.main()
