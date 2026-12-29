"""Synthetic parity and rejection tests; no live network or provider secrets."""
from unittest import TestCase
from unittest.mock import Mock, patch

import apex_switch as switch
import controller as dns
from ordinary_apex import inventory
import test_apex_switch as fixtures
import test_warm_shadow as events
from warm_preflight import preview_event

STAMP = "2026-12-13T00:00:00Z"
OPEN = dns.MaintenanceState("open", updated_at=STAMP)
CLOSED = dns.MaintenanceState("closed", closed_at=STAMP, updated_at=STAMP)


class WarmPreflightTests(TestCase):
    def setUp(self):
        self.cf, self.clients, self.journal = fixtures.SwitchTests().configured()
        self.journal["closed_at"] = STAMP
        self.issues = dict.fromkeys((4, 25, 32), OPEN)
        self.read_runs = Mock(return_value={"workflow_runs": [], "total_count": 0})

    def inputs(self):
        return dict(rows=inventory(self.cf),
                    snapshots={k: api.snapshot() for k, api in self.clients.items()})

    def preview(self, number, action, *, readers=None, **extra):
        body, headers = events.signed(events.fixture(number, action))
        return preview_event(events.SECRET, headers, body, events.NOW,
                             read_issue=readers or self.issues.__getitem__,
                             read_runs=self.read_runs, **self.inputs(), **extra)

    def assert_no_writes(self):
        self.assertEqual(self.cf.writes, [])
        self.assertTrue(all(not api.writes for api in self.clients.values()))

    def test_all_six_plans_match_production_exactly(self):
        for number in self.issues:
            with self.subTest(issue=number):
                # Use fresh independent fixtures for each STOP/START pair.
                self.setUp()
                self.issues[number] = CLOSED
                extra = {"journal": self.journal} if number == 32 else {}
                expected = switch.plan_switch(number, CLOSED, **self.inputs(), **extra)
                result = self.preview(number, "closed", **extra)
                self.assertEqual(result.status, "preview")
                self.assertEqual(result.plan, expected)
                self.assert_no_writes()
                # Build the STOP state with fixture values, not provider calls.
                self.cf.rows = {key: row for key, row in self.cf.rows.items()
                                if row["content"] in expected.cloudflare_target}
                for kind, api in self.clients.items():
                    api.current = fixtures.snapshot(*expected.desec_targets[kind])
                self.issues[number] = OPEN
                if number != 32:
                    extra = {"desired": fixtures.SwitchTests.cf if number == 4 else fixtures.SwitchTests.bunny}
                expected = switch.plan_switch(number, OPEN, **self.inputs(), **extra)
                result = self.preview(number, "reopened", **extra)
                self.assertEqual(result.status, "preview")
                self.assertEqual(result.plan, expected)
                self.assert_no_writes()

    def test_stale_start_and_stop_rejected(self):
        self.assertEqual(self.preview(4, "closed").status, "held")
        self.issues[4] = dns.MaintenanceState("open", updated_at="2026-12-13T00:00:01Z")
        self.assertEqual(self.preview(4, "reopened").status, "held")
        self.assert_no_writes()

    def test_pending_stop_blocks_start(self):
        self.issues[25] = CLOSED
        result = self.preview(4, "reopened", desired=fixtures.SwitchTests.cf)
        self.assertEqual(result.status, "held")
        self.assertIsNone(result.plan)
        self.assert_no_writes()

    def test_unknown_issue_state_blocks_start(self):
        self.issues[25] = dns.MaintenanceState("unknown")
        self.assertEqual(self.preview(4, "reopened", desired=fixtures.SwitchTests.cf).status, "held")
        self.assert_no_writes()

    def test_revision_changed_during_preview(self):
        self.issues[4] = CLOSED
        original = switch.plan_switch

        def plan(*args, **kwargs):
            result = original(*args, **kwargs)
            self.issues[4] = OPEN
            return result

        with patch.object(switch, "plan_switch", side_effect=plan):
            self.assertEqual(self.preview(4, "closed").status, "held")
        self.assert_no_writes()

    def test_ordinary_without_inventory_holds(self):
        self.issues[32] = CLOSED
        self.assertEqual(self.preview(32, "closed").status, "held")
        self.assert_no_writes()

    def test_tampered_delivery_not_admitted(self):
        body, headers = events.signed(events.fixture(4, "closed"))
        reader = Mock()
        result = preview_event(events.SECRET, headers, body + b" ", events.NOW,
                               read_issue=reader, read_runs=self.read_runs, **self.inputs())
        self.assertEqual(result.status, "rejected")
        reader.assert_not_called()
        self.read_runs.assert_not_called()
        self.assert_no_writes()

    def test_read_failure_holds(self):
        result = self.preview(4, "closed", readers=Mock(side_effect=OSError("offline")))
        self.assertEqual(result.status, "held")
        self.assert_no_writes()
