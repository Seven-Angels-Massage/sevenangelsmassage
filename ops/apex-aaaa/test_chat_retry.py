"""Delivery-only recovery must never create a new DNS observation."""

import contextlib
import copy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import chat_notify as n


NOW = datetime(2026, 11, 29, 1, 0, tzinfo=timezone.utc)
HOOK = "https://chat.googleapis.com/v1/spaces/SPACE1/messages?key=SECRET_KEY&token=SECRET_TOKEN"
ACK = (200, {}, b'{"name":"spaces/SPACE1/messages/message-id"}')


class FakeHttp:
    def __init__(self, responses=()):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url, headers or {}, body))
        if not self.responses:
            raise AssertionError("Unexpected HTTP request")
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class FakeGitHub:
    def __init__(self, saved=None):
        self.saved = saved
        self.restore_calls = 0

    def restore(self):
        self.restore_calls += 1
        return copy.deepcopy(self.saved), NOW if self.saved is not None else None


def saved_queue(count=1):
    result = {
        "domain": n.DOMAIN, "rrtype": "AAAA", "subname": "", "mode": "apply",
        "decision": {"action": "sync", "records": ["2606:4700:3034::6815:4157"]},
        "maintenance": {"state": "open"}, "api_verified": True,
        "changed": False, "target_ttl": 900, "duration_ms": 125,
        "result": "already matches",
    }
    state = n.classify(result, "success")
    pending = [n.build_event(state, None if index == 0 else state, result,
                             str(123 + index), 1, NOW, 0)
               for index in range(count)]
    return n.validate_saved({
        "version": 1, "repository": n.REPOSITORY, "domain": n.DOMAIN,
        "workflow_id": n.WORKFLOW_ID, "observed": state,
        "last_operation": "122:1", "pending": pending, "dropped_events": 0,
        "checkpoint_at": n.stamp(NOW),
    })


class RetryPendingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.state_path = root / "state.json"
        self.output_path = root / "output"
        self.env = {
            "GOOGLE_CHAT_WEBHOOK_URL": HOOK, "GITHUB_TOKEN": "github-secret",
            "GITHUB_REPOSITORY": n.REPOSITORY, "GITHUB_REPOSITORY_ID": "100",
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "push",
            "GITHUB_WORKFLOW_REF": n.REPOSITORY + "/" + n.WORKFLOW_PATH + "@refs/heads/main",
            "GITHUB_RUN_ID": "200", "GITHUB_RUN_ATTEMPT": "1",
            "STATE_PATH": str(self.state_path), "GITHUB_OUTPUT": str(self.output_path),
            "GITHUB_STEP_SUMMARY": str(root / "summary"),
            # Deliberately no controller result: a delivery retry must not
            # reinterpret the missing result as UNKNOWN or a fresh baseline.
            "CONTROLLER_OUTCOME": "skipped",
            "APEX_AAAA_RESULT_PATH": str(root / "does-not-exist.json"),
        }

    def call(self, saved=None, responses=()):
        http = FakeHttp(responses)
        github = FakeGitHub(saved)
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            code = n.retry_pending(self.env, github, http, NOW, lambda seconds: None)
        return code, http, github, logs.getvalue()

    def state(self):
        return json.loads(self.state_path.read_text())

    def test_missing_checkpoint_does_not_send_or_create_baseline(self):
        code, http, github, _ = self.call()
        self.assertEqual(code, 0)
        self.assertEqual(github.restore_calls, 1)
        self.assertEqual(http.calls, [])
        self.assertFalse(self.state_path.exists())
        self.assertIn("persist_state=false", self.output_path.read_text())

    def test_empty_queue_does_not_refresh_or_send(self):
        code, http, _, _ = self.call(saved_queue(0))
        self.assertEqual(code, 0)
        self.assertEqual(http.calls, [])
        self.assertFalse(self.state_path.exists())
        self.assertIn("persist_state=false", self.output_path.read_text())

    def test_delivery_preserves_original_event_without_classifying(self):
        saved = saved_queue()
        original = copy.deepcopy(saved)
        with patch.object(n, "classify", side_effect=AssertionError("No new observation")), \
                patch.object(n, "build_event", side_effect=AssertionError("No new event")):
            code, http, _, _ = self.call(saved, [ACK])
        self.assertEqual(code, 0)
        self.assertEqual(saved, original)
        self.assertEqual(len(http.calls), 1)
        method, url, _, body = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(parse_qs(urlsplit(url).query), {"key": ["SECRET_KEY"], "token": ["SECRET_TOKEN"]})
        self.assertEqual(json.loads(body), {"text": original["pending"][0]["message"]})
        recovered = self.state()
        self.assertEqual(recovered["pending"], [])
        for key in ("observed", "last_operation", "dropped_events"):
            self.assertEqual(recovered[key], original[key])
        self.assertIn("persist_state=true", self.output_path.read_text())

    def test_retry_is_limited_to_four_saved_events(self):
        saved = saved_queue(5)
        code, http, _, _ = self.call(saved, [ACK] * 4)
        self.assertEqual(code, 0)
        self.assertEqual(len(http.calls), 4)
        self.assertEqual(self.state()["pending"], saved["pending"][4:])
        self.assertEqual(self.state()["observed"], saved["observed"])

    def test_rejected_delivery_retains_exact_pending_event(self):
        saved = saved_queue()
        code, http, _, logs = self.call(saved, [(400, {}, b"SECRET_TOKEN")])
        self.assertEqual(code, 1)
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(self.state()["pending"], saved["pending"])
        self.assertEqual(self.state()["observed"], saved["observed"])
        self.assertNotIn("SECRET_TOKEN", logs)
        self.assertIn("persist_state=true", self.output_path.read_text())

    def test_partial_delivery_persists_only_unacknowledged_events(self):
        saved = saved_queue(3)
        code, http, _, _ = self.call(saved, [ACK, (400, {}, b"{}")])
        self.assertEqual(code, 1)
        self.assertEqual(len(http.calls), 2)
        self.assertEqual(self.state()["pending"], saved["pending"][1:])
        self.assertEqual(self.state()["last_operation"], saved["last_operation"])

    def test_checkpoint_is_available_before_first_delivery(self):
        saved = saved_queue()

        def interrupted(*args, **kwargs):
            self.assertEqual(self.state()["pending"], saved["pending"])
            self.assertIn("persist_state=true", self.output_path.read_text())
            raise KeyboardInterrupt()

        with contextlib.redirect_stdout(io.StringIO()), \
                patch.object(n, "deliver", side_effect=interrupted), \
                self.assertRaises(KeyboardInterrupt):
            self.call(saved)

    def test_acknowledgment_is_saved_before_next_delivery_can_timeout(self):
        saved = saved_queue(2)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            self.call(saved, [ACK, KeyboardInterrupt()])
        self.assertEqual(self.state()["pending"], saved["pending"][1:])
        self.assertIn("persist_state=true", self.output_path.read_text())

    def test_unavailable_checkpoint_is_not_replaced_with_baseline(self):
        github = FakeGitHub()
        with contextlib.redirect_stdout(io.StringIO()), \
                patch.object(github, "restore", side_effect=n.NotificationError("Invalid saved notification state")), \
                self.assertRaises(n.NotificationError):
            n.retry_pending(self.env, github, FakeHttp(), NOW, lambda seconds: None)
        self.assertFalse(self.state_path.exists())

    def test_push_requires_retry_pending_before_any_network(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(n, "Http") as http:
            code = n.main([], self.env)
        self.assertEqual(code, 1)
        http.assert_not_called()

    def test_retry_pending_is_restricted_to_push_before_any_network(self):
        for event in ("schedule", "issues", "workflow_dispatch", "pull_request"):
            env = dict(self.env, GITHUB_EVENT_NAME=event)
            with self.subTest(event=event), contextlib.redirect_stdout(io.StringIO()), \
                    patch.object(n, "Http") as http:
                code = n.main(["--retry-pending"], env)
                self.assertEqual(code, 1)
                http.assert_not_called()

    def test_push_retry_keeps_repository_ref_and_workflow_guards(self):
        invalid = [
            {"GITHUB_REPOSITORY": "elsewhere/elsewhere"},
            {"GITHUB_REF": "refs/heads/feature"},
            {"GITHUB_WORKFLOW_REF": self.env["GITHUB_WORKFLOW_REF"].replace("apex-aaaa.yml", "other.yml")},
        ]
        for changes in invalid:
            with self.subTest(changes=changes), contextlib.redirect_stdout(io.StringIO()), \
                    patch.object(n, "Http") as http:
                code = n.main(["--retry-pending"], dict(self.env, **changes))
                self.assertEqual(code, 1)
                http.assert_not_called()

    def test_push_retry_main_uses_only_delivery_path(self):
        with contextlib.redirect_stdout(io.StringIO()), \
                patch.object(n, "Http"), patch.object(n, "GitHub"), \
                patch.object(n, "retry_pending", return_value=0) as retry, \
                patch.object(n, "notify", side_effect=AssertionError("No DNS observation")):
            self.assertEqual(n.main(["--retry-pending"], self.env), 0)
            retry.assert_called_once()

    def test_prune_remains_allowed_for_every_trusted_source_event(self):
        for event in ("schedule", "issues", "workflow_dispatch", "push"):
            with self.subTest(event=event), contextlib.redirect_stdout(io.StringIO()), \
                    patch.object(n, "Http"), patch.object(n, "GitHub") as github:
                github.return_value.prune.return_value = 0
                self.assertEqual(n.main(["--prune"], dict(self.env, GITHUB_EVENT_NAME=event)), 0)
                github.return_value.prune.assert_called_once()

    def test_prune_and_retry_flags_cannot_be_combined(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            n.main(["--retry-pending", "--prune"], self.env)
        self.assertEqual(error.exception.code, 2)

    def test_push_origin_is_valid_checkpoint_provenance(self):
        metadata = {
            "workflow_id": n.WORKFLOW_ID, "path": n.WORKFLOW_PATH,
            "event": "push", "head_branch": "main",
            "repository": {"id": 100}, "head_repository": {"id": 100},
        }
        http = FakeHttp([(200, {}, json.dumps(metadata).encode())])
        github = n.GitHub("github-secret", "100", http)
        self.assertTrue(github.trusted({"workflow_run": {"id": 123}}))


if __name__ == "__main__":
    unittest.main()
