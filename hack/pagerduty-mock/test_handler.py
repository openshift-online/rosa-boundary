import hashlib
import json
import os
import unittest
from unittest.mock import patch

from handler import handler


class HandlerTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "TOKEN_SHA256": hashlib.sha256(b"synthetic-fixture").hexdigest(),
                    "TOKEN_EXPIRES_AT": "4102444800",
                    "INCIDENT_ID": "PMOCK01",
                    "CLUSTER_ID": "mock-cluster",
                },
            )
        )
        self.event = {
            "rawPath": "/incidents/PMOCK01/alerts",
            "rawQueryString": "limit=100&offset=0",
            "requestContext": {"http": {"method": "GET"}},
            "headers": {"authorization": "Bearer synthetic-fixture"},
        }

    def test_requires_correct_bearer(self):
        for header in ("", "Bearer wrong-token", "Basic synthetic-fixture"):
            with self.subTest(header=header):
                self.event["headers"]["authorization"] = header
                self.assertEqual(handler(self.event, None)["statusCode"], 401)
        self.event.pop("headers")
        self.assertEqual(handler(self.event, None)["statusCode"], 401)

    def test_rejects_expired_bearer(self):
        os.environ["TOKEN_EXPIRES_AT"] = "1"
        self.assertEqual(handler(self.event, None)["statusCode"], 401)

    def test_two_pages_with_cluster_only_on_second(self):
        result = handler(self.event, None)
        self.assertEqual(result["statusCode"], 200)
        first = json.loads(result["body"])
        self.assertEqual(first["offset"], 0)
        self.assertEqual(first["limit"], 100)
        self.assertEqual(len(first["alerts"]), 100)
        self.assertTrue(first["more"])
        self.assertNotIn("cluster_id", result["body"])

        self.event["rawQueryString"] = "offset=100&limit=100"
        result = handler(self.event, None)
        self.assertEqual(result["statusCode"], 200)
        second = json.loads(result["body"])
        self.assertEqual(second["offset"], 100)
        self.assertEqual(second["limit"], 100)
        self.assertFalse(second["more"])
        self.assertEqual(len(second["alerts"]), 1)
        self.assertEqual(
            second["alerts"][0]["body"]["details"],
            {"cluster_id": "mock-cluster", "region": "us-west-2"},
        )

    def test_unknown_incident_and_alternate_path_return_404(self):
        for path in ("/incidents/PMOCK02/alerts", "/incidents/PMOCK01/alerts/"):
            with self.subTest(path=path):
                self.event["rawPath"] = path
                self.assertEqual(handler(self.event, None)["statusCode"], 404)

    def test_only_get_is_supported(self):
        self.event["requestContext"]["http"]["method"] = "POST"
        self.assertEqual(handler(self.event, None)["statusCode"], 405)

    def test_rejects_invalid_pagination(self):
        for query in (
            "",
            "limit=100",
            "limit=99&offset=0",
            "limit=100&offset=200",
            "limit=100&offset=0&offset=0",
            "limit=100&offset=0&total=true",
        ):
            with self.subTest(query=query):
                self.event["rawQueryString"] = query
                self.assertEqual(handler(self.event, None)["statusCode"], 400)


if __name__ == "__main__":
    unittest.main()
