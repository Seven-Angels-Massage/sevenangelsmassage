from datetime import datetime, timezone
import os
import unittest
from unittest.mock import Mock, patch

import apex_priority as priority
import controller as dns
import desec_bulk_transport as bulk
import dual_controller as cf


STAMP = "2026-12-12T01:02:03Z"
NOW = datetime.fromisoformat(STAMP.replace("Z", "+00:00"))
OPEN = dns.MaintenanceState("open", updated_at=STAMP)
CLOSED = dns.MaintenanceState("closed", closed_at=STAMP)


class PriorityTests(unittest.TestCase):
    def test_pending_stop_blocks_other_start_and_routine_but_not_stop(self):
        issues = {4: OPEN, 25: CLOSED, 32: OPEN}
        receipt = []

        def get_response(path):
            if path.startswith("/actions/runs/"):
                return {"jobs": receipt}
            return {"workflow_runs": [
                {"display_title": "Apex switch #25 STOP 2026-12-12T01:02:02Z", "conclusion": "success"},
                {"display_title": f"Apex switch #25 STOP {STAMP}", "conclusion": None, "id": 10},
            ], "total_count": 2}

        get = Mock(side_effect=get_response)
        for event in (None, (4, "open", None, NOW)):
            with self.assertRaisesRegex(dns.ControllerError, "pending or unverified STOP"):
                priority.check_priority(issues.__getitem__, get, event)
        get.reset_mock()
        priority.check_priority(issues.__getitem__, get, (25, "closed", STAMP, NOW))
        get.assert_not_called()
        receipt.append({"name": priority.WRITER_JOB, "conclusion": "success",
                        "steps": [{"name": priority.RECEIPT_STEP, "conclusion": "success"}]})
        priority.check_priority(issues.__getitem__, get, (4, "open", None, NOW))

    def test_stale_reopen_and_stale_stop_are_rejected(self):
        issues = {4: OPEN, 25: OPEN, 32: OPEN}
        with self.assertRaisesRegex(dns.ControllerError, "revision"):
            priority.check_priority(issues.__getitem__, Mock(), (4, "open", None,
                datetime(2026, 12, 12, tzinfo=timezone.utc)))
        with self.assertRaisesRegex(dns.ControllerError, "closure"):
            priority.check_priority(issues.__getitem__, Mock(), (25, "closed", STAMP, NOW))

    def test_each_write_transport_stops_before_network_on_priority_hold(self):
        http = Mock()
        with patch.object(priority, "guard_mutation", side_effect=dns.ControllerError("STOP pending")):
            with self.assertRaisesRegex(dns.ControllerError, "STOP pending"):
                cf.Cloudflare("dummy", http).request("POST", payload={"deletes": []})
            with self.assertRaisesRegex(dns.ControllerError, "STOP pending"):
                dns.DeSEC("dummy", http).request("PATCH", dns.API_BULK,
                    [{"type": "AAAA", "subname": "", "records": []}])
            with self.assertRaisesRegex(dns.ControllerError, "STOP pending"):
                bulk.BulkTransport("dummy", http, OSError).request("PATCH", bulk.BULK_URL,
                    [{"type": "AAAA", "subname": "", "records": []}])
        http.request.assert_not_called()

    def test_missing_shared_control_context_fails_closed(self):
        with patch.dict(os.environ, {"APEX_DISTRIBUTED_STOP_PRIORITY": "true"}, clear=True):
            with self.assertRaisesRegex(dns.ControllerError, "Could not verify"):
                priority.guard_mutation()


class HistoryPageTests(unittest.TestCase):
    def fixture(self, runs):
        """Use the real GitHub JSON decoder and the existing transport size cap."""
        import json
        from urllib.parse import parse_qs, urlsplit
        import chat_notify as chat

        def request(method, url, headers):
            self.assertEqual(method, "GET")
            self.assertEqual(urlsplit(url).netloc, "api.github.com")
            query = parse_qs(urlsplit(url).query)
            page = int(query["page"][0])
            size = int(query["per_page"][0])
            self.assertEqual(query["event"], ["issues"])
            self.assertEqual(query["branch"], ["main"])
            rows = runs[(page - 1) * size:page * size]
            data = json.dumps({"total_count": len(runs), "workflow_runs": rows}).encode()
            if len(data) > chat.MAX_BYTES:
                raise chat.NotificationError("Notification response exceeded the size limit")
            return 200, {}, data

        http = Mock()
        http.request.side_effect = request
        return chat.GitHub("test-only", "123", http), http

    def test_large_real_shaped_history_is_split_without_relaxing_size_limit(self):
        import chat_notify as chat
        # 100 synthetic full workflow objects exceed the actual byte cap.
        runs = [{"id": i + 1, "display_title": "Apex switch #35",
                 "conclusion": "success", "head_commit": {"message": "x" * 5000}}
                for i in range(100)]
        runs[12]["display_title"] = "Apex switch #4"
        runs[21]["display_title"] = "Apex switch #25"
        runs[25]["display_title"] = "Apex switch #32"
        store, http = self.fixture(runs)
        with self.assertRaisesRegex(chat.NotificationError, "size limit"):
            store.get(f"/actions/workflows/{chat.WORKFLOW_ID}/runs?event=issues&branch=main&per_page=100&page=1")
        http.reset_mock()
        import apex_switch as switch
        with (patch.object(switch, "guard_workflow"), patch.object(switch, "guard_mutation"),
              patch.object(switch, "gh_credentials"), patch.object(switch.chat, "GitHub", return_value=store),
              patch.object(switch.ordinary, "output") as output):
            switch.scheduled_gate()
            output.assert_called_once_with("allowed", "true")
        self.assertEqual(http.request.call_count, 3)

    def test_later_failed_issue_blocks_even_if_first_page_is_healthy(self):
        import apex_switch as switch
        rows = [{"display_title": "Apex switch #35", "conclusion": "success"} for _ in range(10)]
        rows += [{"display_title": "Apex switch #32", "conclusion": "failure"}]
        store, http = self.fixture(rows)
        with (patch.object(switch, "guard_workflow"), patch.object(switch, "guard_mutation"),
              patch.object(switch, "gh_credentials"), patch.object(switch.chat, "GitHub", return_value=store),
              patch.object(switch.ordinary, "output") as output):
            switch.scheduled_gate()
            output.assert_not_called()
        self.assertEqual(http.request.call_count, 2)

    def test_history_counts_and_pages_must_be_complete_and_stable(self):
        for responses in (
            [{"total_count": 1, "workflow_runs": []}],
            [{"total_count": 0, "workflow_runs": [ {} ]}],
            [{"total_count": "0", "workflow_runs": []}],
            [{"total_count": 11, "workflow_runs": [{}] * 10},
             {"total_count": 12, "workflow_runs": [{}] * 2}],
        ):
            with self.subTest(responses=responses), self.assertRaises(dns.ControllerError):
                list(priority.issue_runs(Mock(side_effect=responses)))

    def test_priority_finds_exact_closure_on_later_page(self):
        issues = {4: OPEN, 25: CLOSED, 32: OPEN}
        irrelevant = [{"display_title": "Apex switch #35", "conclusion": "success"}] * 10
        from urllib.parse import parse_qs, urlsplit

        def get(path):
            if path.startswith("/actions/runs/"):
                return {"jobs": [{"name": priority.WRITER_JOB, "conclusion": "success",
                                  "steps": [{"name": priority.RECEIPT_STEP, "conclusion": "success"}]}]}
            query = parse_qs(urlsplit(path).query)
            self.assertEqual(query["per_page"], ["10"])
            self.assertEqual(query["created"], [">=" + STAMP])
            return {"total_count": 11, "workflow_runs": irrelevant if query["page"] == ["1"] else
                    [{"display_title": f"Apex switch #25 STOP {STAMP}", "id": 10}]}

        read = Mock(side_effect=get)
        priority.check_priority(issues.__getitem__, read)
        self.assertEqual(read.call_count, 3)
