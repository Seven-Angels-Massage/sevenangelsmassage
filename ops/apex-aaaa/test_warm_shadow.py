from datetime import datetime, timezone
import hashlib
import hmac
from http.client import HTTPConnection
import json
from threading import Thread
from uuid import uuid4
import unittest

from warm_shadow import event_evidence, ShadowServer, REPOSITORY, REPOSITORY_ID, ISSUES

SECRET = b"test-only-not-a-real-secret-32bytes"
NOW = datetime(2026, 12, 13, 0, 0, 5, tzinfo=timezone.utc)


def fixture(number=25, action="closed"):
    at = "2026-12-13T00:00:00Z"
    return {"repository": {"full_name": REPOSITORY, "id": REPOSITORY_ID}, "action": action,
            "issue": {"number": number, "id": ISSUES[number],
                      "state": "closed" if action == "closed" else "open",
                      "closed_at": at if action == "closed" else None, "updated_at": at}}


def signed(event):
    body = json.dumps(event).encode()
    return body, {"X-Hub-Signature-256": "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest(),
                  "X-GitHub-Event": "issues", "X-GitHub-Delivery": str(uuid4())}


class ShadowTests(unittest.TestCase):
    def test_all_six_controls_and_timing(self):
        for number in ISSUES:
            for action in ("closed", "reopened"):
                body, headers = signed(fixture(number, action))
                result, evidence = event_evidence(SECRET, headers, body, NOW)
                self.assertEqual(result, 204)
                self.assertEqual(evidence["event_to_receiver_seconds"], 5)
                self.assertEqual(evidence["issue"], number)

    def test_tampered_and_unsigned_payloads(self):
        body, headers = signed(fixture())
        for data, h in ((body + b" ", headers), (body, {})):
            self.assertEqual(event_evidence(SECRET, h, data, NOW), (403, None))

    def test_unrelated_events_and_wrong_immutable_ids_are_ignored(self):
        for mutate in (lambda e: e["repository"].update(id=1),
                       lambda e: e["issue"].update(id=1),
                       lambda e: e["issue"].update(pull_request={}),
                       lambda e: e.update(action="edited")):
            event = fixture()
            mutate(event)
            body, headers = signed(event)
            self.assertEqual(event_evidence(SECRET, headers, body, NOW), (204, None))

    def test_real_loopback_accepts_signed_delivery_once_and_rejects_tampering(self):
        logs = []
        with ShadowServer(("127.0.0.1", 0), SECRET, record=logs.append) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                event = fixture()
                event["issue"]["closed_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                body, headers = signed(event)
                for request, status in ((body, 204), (body, 204), (body + b" ", 403)):
                    with_client = HTTPConnection(*server.server_address, timeout=3)
                    try:
                        with_client.request("POST", "/github-shadow", request, headers)
                        self.assertEqual(with_client.getresponse().status, status)
                    finally:
                        with_client.close()
                self.assertEqual(len(logs), 1)
                self.assertEqual(json.loads(logs[0])["issue"], 25)
            finally:
                server.shutdown()
                thread.join()
