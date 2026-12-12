"""Isolated read-only warm-host webhook timing receiver. No DNS/issue writer.

Deliberately cannot run the controller or authenticate to any provider. A
successful receipt measures delivery/admission only, not switch completion.
"""
from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from time import monotonic
from uuid import UUID

REPOSITORY = "Seven-Angels-Massage/sevenangelsmassage"
REPOSITORY_ID = 1123555108
ISSUES = {4: 6669544465, 25: 6850530419, 32: 6871017840}
MAX_BODY = 256 * 1024


def event_evidence(secret, headers, body, received):
    """Only authenticated immutable repo/issue identities may contribute timing."""
    if not secret or len(body) > MAX_BODY:
        return 413, None
    signature = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    supplied = headers.get("X-Hub-Signature-256", "")
    if not supplied.isascii() or not hmac.compare_digest(signature, supplied):
        return 403, None
    if headers.get("X-GitHub-Event") != "issues":
        return 204, None
    try:
        delivery = str(UUID(headers.get("X-GitHub-Delivery", "")))
        event = json.loads(body)
        repo, issue = event["repository"], event["issue"]
        action = event["action"]
        if (repo["full_name"] != REPOSITORY or repo["id"] != REPOSITORY_ID
                or "pull_request" in issue or ISSUES.get(issue["number"]) != issue["id"]
                or action not in ("closed", "reopened")):
            return 204, None
        state = "closed" if action == "closed" else "open"
        if issue["state"] != state or (state == "open" and issue["closed_at"] is not None):
            return 400, None
        stamp = issue["closed_at"] if state == "closed" else issue["updated_at"]
        at = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if received < at:
            return 400, None
        return 204, {"delivery": delivery, "issue": issue["number"], "action": action,
                     "event_to_receiver_seconds": round((received - at).total_seconds(), 3)}
    except (AttributeError, KeyError, TypeError, ValueError):
        return 400, None


class ShadowServer(HTTPServer):
    """Single read-only receiver; bounded memory and request time."""
    def __init__(self, address, secret, record=print):
        if len(secret) < 32:
            raise ValueError("A randomly generated webhook secret of at least 32 bytes is required")
        self.secret, self.record = secret, record
        self.seen = OrderedDict()
        super().__init__(address, Handler)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(3)
        return sock, address

    def observe(self, evidence):
        key = evidence["delivery"]
        if key in self.seen:
            return
        self.seen[key] = None
        if len(self.seen) > 1024:
            self.seen.popitem(last=False)
        self.record(json.dumps(evidence, sort_keys=True))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # No payloads, request paths, signatures or client identifiers.

    def finish_with(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.finish_with(204 if self.path == "/health" else 404)

    def do_POST(self):
        received, start = datetime.now(timezone.utc), monotonic()
        if self.path != "/github-shadow":
            self.finish_with(404)
            return
        try:
            length = int(self.headers["Content-Length"])
            if length < 1 or length > MAX_BODY or self.headers.get("Transfer-Encoding"):
                self.finish_with(413)
                return
            body = self.rfile.read(length)
            if len(body) != length:
                self.finish_with(400)
                return
        except (TypeError, ValueError, OSError):
            self.finish_with(400)
            return
        status, evidence = event_evidence(self.server.secret, self.headers, body, received)
        if evidence is not None:
            evidence["receiver_processing_ms"] = round((monotonic() - start) * 1000, 3)
            self.server.observe(evidence)
        self.finish_with(status)


if __name__ == "__main__":
    # Loopback is intentional until separately approved authenticated ingress.
    with ShadowServer((os.getenv("SHADOW_BIND", "127.0.0.1"), int(os.getenv("PORT", "8080"))),
                      os.environ["SHADOW_WEBHOOK_SECRET"].encode()) as server:
        server.serve_forever()
