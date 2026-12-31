"""Only mocked I/O: exercise projection, provenance and exact read scope."""
import io
import json
import os
import time
import unittest
from unittest.mock import Mock, patch

from test_jobs import VerifiedClose, digest, encode as encoded


class IncidentTests(unittest.TestCase):
    def test_linked_incident_read_only_no_raw_strings(self):
        import evidence
        pages = {
            "": {"incident": {"id": "P123", "status": "resolved", "title": "OOMKilled: private"}},
            "/notes": {"notes": [{"content": "private oc rollout restart deployment/app"}]},
            "/alerts?limit=8": {"alerts": [{"summary": "CrashLoopBackOff private", "body": {"details": "private"}}], "more": False},
            "/log_entries?limit=8": {"log_entries": [{"type": "acknowledge_log_entry", "agent": "private"}], "more": False},
        }
        def serve(request, timeout):
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), "Bearer dummy")
            base = "https://api.pagerduty.com/incidents/P123"
            self.assertTrue(request.full_url.startswith(base))
            return io.BytesIO(encoded(pages.pop(request.full_url[len(base):])))
        secret = Mock()
        secret.get_secret_value.return_value = {"SecretString": json.dumps({"access_token": "dummy", "expires_at": int(time.time()) + 3600})}
        with patch.dict(os.environ, {"PD_SECRET_ARN": "dedicated"}), patch("boto3.client", return_value=secret), patch("evidence.build_opener") as opener:
            opener.return_value.open.side_effect = serve
            rows = evidence._incident("P123", "us-east-1")
        self.assertFalse(pages)
        secret.get_secret_value.assert_called_once_with(SecretId="dedicated")
        for row in rows:
            self.assertEqual(set(row), {"locator", "position", "text"})
        serialized = json.dumps(rows)
        for value in ("private", "dummy", "deployment/app"):
            self.assertNotIn(value, serialized)
        for value in ("resolved", "OOMKilled", "CrashLoopBackOff", "rollout restart", "acknowledge_log_entry"):
            self.assertIn(value, serialized)


class CollectionTests(VerifiedClose):
    def collect(self):
        import evidence
        import jobs
        manifest = jobs.verify(self.job, self.s3, 'audit')
        with patch('evidence._incident', return_value=[]) as pd:
            rows = evidence.collect(self.job, manifest, self.s3, 'audit')
            pd.assert_called_once_with('P123', 'us-east-1')
            return rows

    def test_versioned_history_only_and_explicit_unmapped_transcript(self):
        rows = self.collect()
        text = json.dumps(rows)
        self.assertIn("rollout undo", text)
        self.assertIn("line 2", text)
        self.assertIn("mapping", text)
        for forbidden in ("private", "customtoken", "deployment/", "oc rollout", "--token"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(len(self.s3.calls), 6)
        self.assertEqual({key for _, key, _ in self.s3.calls[:-1]}, set(self.s3.objects))
        self.assertTrue(all(bucket == "audit" for bucket, _, _ in self.s3.calls))
        self.assertEqual(self.s3.calls[-1], ("audit", self.prefix + "workspace/.bash_history", "history-version"))

    def rebind_manifest(self):
        checksum = digest(encoded(self.manifest["entries"]))
        self.manifest["manifest_sha256"] = self.receipt["manifest_sha256"] = self.proof["manifest_sha256"] = checksum
        self.proof["source_sha256"] = digest(encoded(self.manifest))
        self.status["verification_sha256"] = digest(encoded(self.proof))

        self.s3.objects[self.prefix+'source-manifest.json'] = encoded(self.manifest)
        self.s3.objects[self.prefix+'verification.json'] = encoded(self.proof)
        self.s3.objects[self.status_key] = encoded(self.status)
        self.s3.objects[self.receipt_key] = encoded(self.receipt)

    def test_no_implicit_expansion_for_history_credentials_payloads_or_traversal(self):
        for path in (".kube/config", "../.bash_history", ".config/ocm/ocm.json", "payload.json", "nested/.bash_history", ".bash_history.bak"):
            with self.subTest(path=path):
                self.s3.calls.clear()
                self.manifest["entries"][1]["key"] = path
                self.rebind_manifest()
                if path.startswith(('.kube/', '../', '.config/ocm/')):
                    with self.assertRaises(ValueError):
                        self.collect()
                else:
                    self.assertIn('Bash history absent', str(self.collect()))
                self.assertEqual(len(self.s3.calls), 5)

    def test_workspace_notes_are_not_audit_inputs(self):
        for key in ('notes.txt', 'workspace/notes.txt'):
            with self.subTest(key=key):
                self.s3.calls.clear()
                self.manifest['entries'][1]['key'] = key
                self.rebind_manifest()
                self.assertIn('Bash history absent', str(self.collect()))
                self.assertEqual(len(self.s3.calls), 5)

    def test_history_bounds_and_coverage(self):
        for raw, count, gap in [(b'oc rollout undo'.ljust(65536), 1, None), (b'ls', 0, 'no recognized terms'),
                                (b'\xff', 0, 'not UTF-8'), (b'oc rollout undo\n' * 9, 8, 'first eight')]:
            with self.subTest(size=len(raw)):
                self.s3.history = raw
                self.manifest['entries'][1].update(length=len(raw), sha256=digest(raw))
                self.rebind_manifest()
                rows = self.collect()
                self.assertEqual(sum('rollout undo' in row['text'] for row in rows), count)
                if gap:
                    self.assertIn(gap, str(rows))

    def test_oversize_history_skipped_without_fetch(self):
        self.manifest["entries"][1]["length"] = 65537
        self.rebind_manifest()
        self.assertIn("exceeds the read limit", str(self.collect()))
        self.assertEqual(len(self.s3.calls), 5)

    def test_foreign_bucket_rejected_before_any_workspace_get(self):
        self.receipt['manifest_ref'] = 's3://foreign/evidence.json'
        self.rebind_manifest()
        with self.assertRaises(ValueError):
            self.collect()
        self.assertFalse(any(key.startswith(self.prefix) for _, key, _ in self.s3.calls))

    def test_tampered_proof_manifest_or_file_fails_closed(self):
        import evidence
        for doc, key in [(self.proof, 'deployment'), (self.manifest, 'cluster_id')]:
            with patch.dict(doc, {key:'foreign'}), self.assertRaises(ValueError):
                self.rebind_manifest()
                self.collect()
        self.rebind_manifest()
        self.s3.history = self.s3.history.replace(b'secret', b'public')
        with self.assertRaises(evidence.EvidenceError):
            self.collect()

    def test_wrong_history_version_fails_closed(self):
        import evidence
        self.s3.version = 'other'
        with self.assertRaises(evidence.EvidenceError):
            self.collect()

    def test_read_failure_is_not_an_absence_gap(self):
        import evidence
        import jobs
        manifest = jobs.verify(self.job, self.s3, 'audit')
        with patch.object(self.s3, 'get_object', side_effect=OSError('private detail')), \
                self.assertRaisesRegex(evidence.EvidenceError, '^s3_read_failed$'):
            evidence.collect(self.job, manifest, self.s3, 'audit')

    def test_session_or_payload_locators_supplied_by_job_are_not_used(self):
        self.job.update(sessionId="private-session", payloadBucket="private-bedrock-bucket")
        with self.assertRaises(ValueError):
            self.collect()
        self.assertFalse(self.s3.calls)

    def test_citation_identifies_verified_bytes_after_latest_version_changes(self):
        rows = self.collect()
        projected = next(row for row in rows if "rollout undo" in row["text"])
        self.assertIn(digest(self.s3.history), projected["position"])


class IncidentFailureTests(unittest.TestCase):
    def test_invalid_id_never_fetches(self):
        import evidence
        with patch("boto3.client") as aws, self.assertRaisesRegex(evidence.EvidenceError, "invalid_incident_id"):
            evidence._incident("../P2", "us-east-1")
        aws.assert_not_called()

    def test_expired_secret_or_remote_failure_does_not_emit_credentials_or_partial_rows(self):
        import evidence
        for mode in ("expired", "unreachable", "oversized", "mismatch", "redirect"):
            with self.subTest(mode=mode), patch.dict(os.environ, {"PD_SECRET_ARN": "dedicated"}), patch("boto3.client") as client, patch("evidence.build_opener") as opener:
                secret = {"access_token": "dummy", "expires_at": int(time.time()) + (0 if mode == "expired" else 3600)}
                client.return_value.get_secret_value.return_value = {"SecretString": json.dumps(secret)}
                if mode == "unreachable":
                    opener.return_value.open.side_effect = OSError("sensitive upstream detail")
                if mode == "oversized":
                    opener.return_value.open.return_value = io.BytesIO(b"a" * (256 * 1024 + 1))
                if mode == "mismatch":
                    opener.return_value.open.return_value = io.BytesIO(encoded({"incident": {"id": "P2", "status": "resolved"}}))
                if mode == "redirect":
                    from urllib.error import HTTPError
                    opener.return_value.open.side_effect = HTTPError("https://elsewhere", 302, "sensitive upstream detail", {}, io.BytesIO())
                with self.assertRaises(evidence.EvidenceError) as err:
                    evidence._incident("P1", "us-east-1")
                self.assertNotIn("sensitive", str(err.exception))
                self.assertNotIn("dummy", str(err.exception))
                if mode == "expired":
                    opener.assert_not_called()
                elif mode == "redirect":
                    self.assertIsNone(opener.call_args.args[0].redirect_request(None, None, 302, "", {}, "https://elsewhere"))

    def test_unavailable_supplement_is_a_gap_but_throttling_retries_whole_job(self):
        from urllib.error import HTTPError
        import evidence
        for code in (403, 404, 429, 503):
            with self.subTest(code=code), patch.dict(os.environ, {"PD_SECRET_ARN": "dedicated"}), patch("boto3.client") as client, patch("evidence.build_opener") as opener:
                client.return_value.get_secret_value.return_value = {"SecretString": json.dumps({"access_token": "dummy", "expires_at": int(time.time()) + 3600})}
                opener.return_value.open.side_effect = [
                    io.BytesIO(encoded({"incident": {"id": "P1", "status": "resolved"}})),
                    HTTPError("https://api.pagerduty.com", code, "sensitive diagnostic", {}, io.BytesIO()),
                    io.BytesIO(encoded({"alerts": [], "more": False})),
                    io.BytesIO(encoded({"log_entries": [], "more": False}))]
                if code in (403, 404):
                    rows = evidence._incident("P1", "us-east-1")
                    self.assertIn("Gap", rows[1]["text"])
                    self.assertNotIn("sensitive", str(rows))
                else:
                    with self.assertRaisesRegex(evidence.EvidenceError, "pagerduty_read_failed"):
                        evidence._incident("P1", "us-east-1")

    def test_untrusted_unicode_is_never_an_invalid_lookup(self):
        import evidence
        self.assertIsNone(evidence._mention("OOMKİlled"))
