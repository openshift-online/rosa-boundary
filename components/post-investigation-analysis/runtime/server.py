"""AgentCore HTTP entrypoint. No AWS clients or credentials at import time."""

import json
import os
import logging
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

import analysis
import evidence
import jobs


def invoke(job):
    config = Config(connect_timeout=3, read_timeout=90, retries={"total_max_attempts": 1})
    bucket = os.environ["AUDIT_BUCKET"]
    s3 = boto3.client("s3", config=config)
    manifest = jobs.verify(job, s3, bucket)
    success = {"analysisId": job["analysisId"], "status": "reported"}
    if jobs.read_report(s3, bucket, job) is not None:
        return success

    rows = evidence.collect(job, manifest, s3, bucket)
    model = boto3.client("bedrock-runtime", config=config)
    report = {**jobs.identity(job), **analysis.propose(rows, model)}
    jobs.validate_report(job, report)
    body = jobs.canonical(report)
    if len(body) > jobs.REPORT_LIMIT:
        raise ValueError("oversized report")
    try:
        s3.put_object(Bucket=bucket, Key=jobs.report_key(job), Body=body, ContentType="application/json", IfNoneMatch="*")
    except ClientError as error:
        # Another invocation won. Only acknowledge its report after verifying it.
        if error.response["Error"]["Code"] not in ("412", "PreconditionFailed"):
            raise
        if jobs.read_report(s3, bucket, job) is None:
            raise RuntimeError("report unavailable") from None
    return success


class RuntimeServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # socketserver's default traceback may contain request or downstream data.
        logging.warning("http_transport_failure")


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, fmt, *args):
        # Don't log caller-controlled paths, headers or request lines.
        pass

    def reply(self, status, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": "invalid_request"})

    def do_GET(self):
        if self.path != "/ping":
            return self.send_error(404)
        self.reply(200, {"status": "Healthy", "time_of_last_update": int(time.time())})

    def do_POST(self):
        if self.path != "/invocations":
            return self.send_error(404)
        if self.headers.get_content_type() != "application/json":
            return self.send_error(415)
        try:
            sizes = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(sizes) != 1 or not sizes[0].isascii() or not sizes[0].isdigit():
                return self.send_error(400)
            size = int(sizes[0])
            if size > 16 * 1024:
                return self.send_error(413)
            raw = self.rfile.read(size)
            if len(raw) != size:
                return self.send_error(400)
            job = jobs.decode(raw.decode("utf-8"))
        except (ValueError, RecursionError, OSError):
            return self.send_error(400)
        try:
            result = invoke(job)
        except Exception:
            logging.warning("analysis_failed")
            return self.reply(503, {"error": "analysis_failed"})
        self.reply(200, result)


if __name__ == "__main__":
    with RuntimeServer(("0.0.0.0", 8080), Handler) as httpd:
        httpd.serve_forever()
