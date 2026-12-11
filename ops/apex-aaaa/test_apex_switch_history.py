"""Offline CLI regressions for the scheduled apex switch gate."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import chat_notify as chat


class Response(BytesIO):
    code = 200
    headers = {}


def run(issue=None, conclusion="success", padding=0):
    return {
        "display_title": f"Apex switch #{issue}" if issue is not None else "Unrelated run",
        "conclusion": conclusion,
        "fixture_metadata": "x" * padding,
    }


class OfflineHistory:
    def __init__(self, rows, *, reported_count=None, drop_page=None):
        self.rows = rows
        self.reported_count = len(rows) if reported_count is None else reported_count
        self.drop_page = drop_page
        self.requests = []
        self.response_sizes = []

    def open(self, request, *, timeout):
        url = urlsplit(request.full_url)
        query = parse_qs(url.query, strict_parsing=True)
        assert request.get_method() == "GET"
        assert url.netloc == "api.github.com"
        assert url.path == f"/repos/{chat.REPOSITORY}/actions/workflows/{chat.WORKFLOW_ID}/runs"
        assert query["event"] == ["issues"] and query["branch"] == ["main"]
        assert request.get_header("Authorization") == "Bearer offline-placeholder"
        size, page = int(query["per_page"][0]), int(query["page"][0])
        self.requests.append((size, page))
        rows = self.rows[(page - 1) * size:page * size]
        if page == self.drop_page:
            rows = []
        body = json.dumps({"total_count": self.reported_count, "workflow_runs": rows}).encode()
        self.response_sizes.append(len(body))
        return Response(body)


class SwitchHistoryTests(unittest.TestCase):
    def gate(self, history, *, bad_ref=False):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            env = {
                "GITHUB_REPOSITORY": chat.REPOSITORY,
                "GITHUB_REF": "refs/heads/wrong" if bad_ref else "refs/heads/main",
                "GITHUB_WORKFLOW_REF": f"{chat.REPOSITORY}/{chat.WORKFLOW_PATH}@refs/heads/main",
                "GITHUB_TOKEN": "offline-placeholder",
                "GITHUB_REPOSITORY_ID": "123",
                "GITHUB_OUTPUT": str(output),
            }
            script = str(Path(__file__).with_name("apex_switch.py"))
            stdout = StringIO()
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(sys, "argv", [script, "gate"]),
                patch.object(chat, "build_opener", return_value=history),
                patch("socket.socket", side_effect=AssertionError("offline: network disabled")),
                redirect_stdout(stdout),
            ):
                try:
                    runpy.run_path(script, run_name="__main__")
                except SystemExit as exc:
                    status = str(exc.code)
                else:
                    status = None
            return status, output.read_text() if output.exists() else "", stdout.getvalue()

    def test_large_history_allows_only_after_reviewing_later_page(self):
        history = OfflineHistory([run(padding=4300)] * 27 + [run(4), run(25), run(32)])
        status, output, _ = self.gate(history)
        self.assertIsNone(status)
        self.assertEqual(output, "allowed=true\n")
        self.assertEqual(history.requests, [(20, 1), (20, 2)])
        self.assertTrue(all(n <= chat.MAX_BYTES for n in history.response_sizes))

    def test_oversized_second_page_restarts_with_smaller_pages(self):
        history = OfflineHistory([run()] * 20 + [run(padding=18000)] * 17 + [run(4), run(25), run(32)])
        status, output, _ = self.gate(history)
        self.assertIsNone(status)
        self.assertEqual(output, "allowed=true\n")
        self.assertEqual(history.requests, [(20, 1), (20, 2), (10, 1), (10, 2), (10, 3), (10, 4)])
        self.assertGreater(history.response_sizes[1], chat.MAX_BYTES)

    def test_smaller_page_retry_still_blocks_failed_switch(self):
        history = OfflineHistory([run(4), run(25)] + [run()] * 18
                                 + [run(padding=18000)] * 17 + [run(32, "failure"), run(32)])
        status, output, stdout = self.gate(history)
        self.assertIsNone(status)
        self.assertEqual(output, "")
        self.assertIn("Scheduled DNS writes are paused", stdout)
        self.assertEqual(history.requests, [(20, 1), (20, 2), (10, 1), (10, 2), (10, 3), (10, 4)])

    def test_pending_or_failed_latest_switch_on_later_page_blocks(self):
        for conclusion in (None, "failure"):
            with self.subTest(conclusion=conclusion):
                history = OfflineHistory([run(4), run(25)] + [run(padding=4300)] * 25
                                         + [run(32, conclusion), run(32)])
                status, output, stdout = self.gate(history)
                self.assertIsNone(status)
                self.assertEqual(output, "")
                self.assertIn("Scheduled DNS writes are paused", stdout)
                self.assertEqual(history.requests, [(20, 1), (20, 2)])

    def test_newer_success_wins_over_an_older_failure(self):
        history = OfflineHistory([run(4), run(25), run(32)] + [run()] * 20 + [run(32, "failure")])
        self.assertEqual(self.gate(history)[:2], (None, "allowed=true\n"))
        self.assertEqual(history.requests, [(20, 1)])

    def test_one_oversized_record_never_authorizes_writes(self):
        history = OfflineHistory([run(padding=chat.MAX_BYTES)])
        status, output, _ = self.gate(history)
        self.assertIn("response exceeded the size limit", status)
        self.assertEqual(output, "")
        self.assertEqual(history.requests, [(20, 1), (10, 1), (5, 1), (1, 1)])

    def test_missing_page_does_not_authorize_writes(self):
        history = OfflineHistory([run(4)] + [run()] * 23, drop_page=2)
        status, output, _ = self.gate(history)
        self.assertIn("Could not verify recent apex switch runs", status)
        self.assertEqual(output, "")

    def test_unresolved_history_past_scan_limit_never_authorizes_writes(self):
        history = OfflineHistory([run()] * 1000 + [run(32, "failure")])
        status, output, _ = self.gate(history)
        self.assertIn("Could not verify recent apex switch runs", status)
        self.assertEqual(output, "")
        self.assertEqual(history.requests[-1], (20, 50))

    def test_no_history_allows_gate_and_wrong_workflow_ref_does_not(self):
        history = OfflineHistory([])
        self.assertEqual(self.gate(history)[:2], (None, "allowed=true\n"))
        history = OfflineHistory([])
        status, output, _ = self.gate(history, bad_ref=True)
        self.assertIn("require the existing main workflow", status)
        self.assertEqual(output, "")
        self.assertEqual(history.requests, [])


if __name__ == "__main__":
    unittest.main()
