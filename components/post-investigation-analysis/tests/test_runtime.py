import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_jobs import VerifiedClose


class ConfigurationTests(unittest.TestCase):
    def test_missing_audit_bucket_fails_before_client_creation(self):
        import server
        with patch.dict("os.environ", {}, clear=True), patch("boto3.client") as aws:
            with self.assertRaises(KeyError):
                server.invoke({})
            aws.assert_not_called()


JOB = {"deployment": "dev", "region": "us-east-1", "cluster": "example",
       "investigationId": "inv1", "incidentId": "P12345", "accessPoint": "fsap-123",
       "attempt": "attempt1", "receiptKey": "receipt", "analysisId": "run1"}
REF = {"locator": "s3://audit/file", "position": "lines 1-4"}
ROWS = [{**REF, "text": "Source mentions (context and outcome unverified): rollout undo\n" + "Authorization: " + "Bearer " + "SAMPLE_NOT_FOR_EXPORT"}]
ENTRY = {"description": "Bash history mentions rollout undo.", "citations": [1]}
DRAFT = {"summary": "rollout undo mentioned.", "citations": [1], "entries": [ENTRY]}


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        import analysis
        self.module = analysis
        self.bedrock = Mock()

    def draft(self, value):
        self.bedrock.converse.return_value = {
            "stopReason": "tool_use", "output": {"message": {"content": [
                {"toolUse": {"name": "submit_draft", "input": value}}]}}}
        return self.module.propose(ROWS, self.bedrock)

    def test_model_uses_packaged_markdown_instructions(self):
        self.draft(DRAFT)
        instructions = Path(self.module.__file__).with_name("instructions.md").read_text(encoding="utf-8")
        self.assertTrue(instructions.strip())
        self.assertEqual(self.bedrock.converse.call_args.kwargs["system"], [{"text": instructions}])

    def test_model_sees_redacted_numbered_data_not_job_authority(self):
        proposal = self.draft(DRAFT)
        self.assertNotIn("SAMPLE_NOT_FOR_EXPORT", str(self.bedrock.converse.call_args))
        self.assertNotIn(REF["locator"], str(self.bedrock.converse.call_args))
        self.assertEqual(proposal["evidenceRefs"], [REF])
        self.assertNotIn("Source mentions", json.dumps(proposal))
        self.assertEqual(self.bedrock.converse.call_args.kwargs["modelId"],
                         "us.anthropic.claude-haiku-4-5-20251001-v1:0")

    def test_untrusted_citations_outcomes_extra_fields_and_reuse_are_rejected(self):
        for value in [dict(DRAFT, citations=[2]), dict(DRAFT, analysisId="replacement"),
                      dict(DRAFT, entries=[dict(ENTRY, kind="suggested_action")]),
                      dict(DRAFT, entries=[dict(ENTRY, actor="sre")]),
                      dict(DRAFT, entries=[dict(ENTRY, citations=[0])]),
                      dict(DRAFT, entries=[dict(ENTRY, outcome="worked")]),
                      dict(DRAFT, decision={"kind": "reuse", "candidate": 1,
                                            "rationale": "guess", "citations": [1]})]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.draft(value)

    def test_model_cannot_supply_a_solution_revision(self):
        with self.assertRaises(ValueError):
            self.draft(dict(DRAFT, match={"solutionId": "sol1", "revision": 3}))

    def test_personal_addresses_and_untrusted_links_do_not_enter_report(self):
        value = "Contact engineer@example.invalid. Details at https://example.invalid/private/123"
        proposal = self.draft(dict(DRAFT, summary=value))
        self.assertNotIn("example.invalid", proposal["summary"])

    def test_model_output_is_redacted_before_report(self):
        proposal = self.draft(dict(DRAFT, summary="token=sample-secret"))
        self.assertNotIn("sample-secret", json.dumps(proposal))


class ReportModeTests(VerifiedClose):
    def test_verified_history_produces_only_cited_findings_without_a_kb_client(self):
        import server
        model = Mock()
        model.converse.return_value = {"stopReason": "tool_use", "output": {"message": {"content": [
            {"toolUse": {"name": "submit_draft", "input": DRAFT}}]}}}
        clients = {"s3": self.s3, "bedrock-runtime": model}
        with patch("boto3.client", side_effect=lambda name, **kw: clients[name]), patch("evidence._incident", return_value=[]):
            self.assertEqual(server.invoke(self.job)["status"], "reported")
        report = json.loads(self.s3.objects[server.jobs.report_key(self.job)])
        finding, = report["entries"]
        self.assertEqual((finding["kind"], finding["actor"], finding["outcome"]), ("finding", "unknown", "not_applicable"))
        self.assertIn("line 2", finding["evidenceRefs"][0]["position"])
        for forbidden in ("customtoken", "deployment/private", "oc rollout", ".bash_history"):
            self.assertNotIn(forbidden, str(model.converse.call_args))
        self.assertIn("Bash history", str(model.converse.call_args))
        self.assertEqual(len(self.s3.calls), 6)


class Storage:
    def __init__(self):
        self.objects = {}
        self.race = None

    def list_objects_v2(self, Bucket, Prefix, MaxKeys):
        assert MaxKeys == 1
        return {"Contents": [{"Key": key} for key in sorted(self.objects) if key.startswith(Prefix)][:1]}

    def get_object(self, Bucket, Key):
        from botocore.exceptions import ClientError
        from io import BytesIO
        if Key not in self.objects:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetObject")
        return {"Body": BytesIO(self.objects[Key]), "ContentLength": len(self.objects[Key])}

    def put_object(self, Bucket, Key, Body, IfNoneMatch, ContentType):
        from botocore.exceptions import ClientError
        assert IfNoneMatch == "*"
        if self.race:
            self.objects[Key] = self.race(Body)
        if Key in self.objects:
            raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject")
        self.objects[Key] = Body


class CommitTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict("os.environ", {"AUDIT_BUCKET": "audit"}))
        self.verify = self.enterContext(patch("jobs.verify", return_value=("prefix/", [])))
        self.collect = self.enterContext(patch("evidence.collect", return_value=ROWS))
        self.s3 = Storage()
        self.model = Mock()
        clients = {"s3": self.s3, "bedrock-runtime": self.model}
        self.enterContext(patch("boto3.client", side_effect=lambda name, **kw: clients[name]))

    def call(self, draft=DRAFT):
        import server
        self.model.converse.return_value = {"stopReason": "tool_use", "output": {"message": {"content": [
            {"toolUse": {"name": "submit_draft", "input": draft}}]}}}
        return server.invoke(JOB)

    def test_report_only_durable_readback_without_second_model_call(self):
        expect = {"analysisId": "run1", "status": "reported"}
        self.assertEqual(self.call(), expect)
        report = json.loads(self.s3.objects["_boundary-analysis/reports/run1.json"])
        self.assertEqual(report["summary"], DRAFT["summary"])
        self.assertNotIn("match", report)
        self.assertEqual(report["entries"][0]["evidenceRefs"], [REF])
        self.assertEqual(self.call(), expect)
        self.assertEqual(self.verify.call_count, 2)
        self.collect.assert_called_once_with(JOB, self.verify.return_value, self.s3, "audit")
        self.model.converse.assert_called_once()

    def test_cannot_claim_a_working_fix_from_gaps_and_unverified_mentions(self):
        self.collect.return_value = [{**REF, "text": "Source mentions (context and outcome unverified): rollout undo"}]
        with self.assertRaises(ValueError):
            self.call(dict(DRAFT, entries=[dict(ENTRY, kind="actual_action", actor="sre", outcome="worked")]))
        self.assertFalse(self.s3.objects)

    def test_failed_durable_report_write_does_not_acknowledge(self):
        self.s3.put_object = Mock(side_effect=PermissionError())
        with self.assertRaises(PermissionError):
            self.call()
        self.assertFalse(self.s3.objects)

    def test_report_rejects_model_publish_directive(self):
        with self.assertRaises(ValueError):
            self.call(draft=dict(DRAFT, decision={"kind": "publish"}))
        self.assertFalse(self.s3.objects)

    def test_receipt_rejection_and_denied_evidence_cannot_trigger_inference(self):
        self.verify.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.call()
        self.collect.assert_not_called()
        self.verify.side_effect = None
        self.collect.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            self.call()
        self.model.converse.assert_not_called()

    def test_replay_rejects_an_unrequested_solution_match(self):
        self.call()
        key, body = next(iter(self.s3.objects.items()))
        self.s3.objects[key] = json.dumps(dict(json.loads(body), match={"revision": 7})).encode()
        with self.assertRaises(ValueError):
            self.call()

    def test_retry_after_lost_write_confirmation_reuses_durable_report(self):
        put = self.s3.put_object
        def timeout(**kwargs):
            put(**kwargs)
            raise TimeoutError()
        self.s3.put_object = timeout
        with self.assertRaises(TimeoutError):
            self.call()
        self.assertEqual(self.call(), {"analysisId": "run1", "status": "reported"})
        self.model.converse.assert_called_once()

    def test_racing_writer_preserves_winning_report(self):
        self.s3.race = lambda body: json.dumps(dict(json.loads(body), summary="Winner")).encode()
        self.assertEqual(self.call()["status"], "reported")
        self.assertEqual(json.loads(next(iter(self.s3.objects.values())))["summary"], "Winner")

    def test_racing_writer_cannot_confirm_wrong_job(self):
        self.s3.race = lambda body: json.dumps(dict(json.loads(body), analysisId="other")).encode()
        with self.assertRaises(ValueError):
            self.call()


class HttpTests(unittest.TestCase):
    def setUp(self):
        import server
        from threading import Thread
        self.http = server.RuntimeServer(("127.0.0.1", 0), server.Handler)
        self.thread = Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()

    def tearDown(self):
        self.http.shutdown()
        self.thread.join()
        self.http.server_close()

    def request(self, method, path, body=None):
        from http.client import HTTPConnection
        conn = HTTPConnection(*self.http.server_address, timeout=3)
        try:
            conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_health_and_success(self):
        import server
        status, data = self.request("GET", "/ping")
        self.assertEqual((status, data["status"]), (200, "Healthy"))
        result = {"analysisId": "run1", "status": "reported"}
        with patch.object(server, "invoke", return_value=result) as invoke:
            self.assertEqual(self.request("POST", "/invocations", json.dumps(JOB)), (200, result))
            invoke.assert_called_once_with(JOB)

    def test_bad_json_oversize_and_safe_runtime_failure(self):
        import server
        with patch.object(server, "invoke", side_effect=RuntimeError("sensitive content")) as invoke:
            for body, expected in [("oops", 400), ('{"a":1,"a":2}', 400), ("x" * 20000, 413)]:
                self.assertEqual(self.request("POST", "/invocations", body)[0], expected)
            invoke.assert_not_called()
            status, data = self.request("POST", "/invocations", "{}")
            self.assertGreaterEqual(status, 500)
            self.assertNotIn("sensitive content", str(data))
            self.assertEqual(self.request("GET", "/other")[0], 404)
