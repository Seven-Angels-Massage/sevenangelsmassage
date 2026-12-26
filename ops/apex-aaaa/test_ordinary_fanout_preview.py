"""Fixture-only target parity and ownership tests. No provider calls."""
from unittest import TestCase

import controller as dns
import ordinary_apex as ordinary
import ordinary_state
import test_apex_switch as fixtures
from ordinary_fanout_preview import plan_active


class OrdinaryFanoutPreviewTests(TestCase):
    def setUp(self):
        self.cf, self.clients, journal = fixtures.SwitchTests().configured()
        self.known = journal["records"]
        self.snapshots = {kind: api.snapshot() for kind, api in self.clients.items()}

    def plan(self, **kwargs):
        return plan_active(ordinary.inventory(self.cf), self.snapshots,
                           **{"verified_ordinary_ownership": self.known,
                              "active_confirmed": True, **kwargs})

    def assert_no_writes(self):
        self.assertFalse(self.cf.writes)
        self.assertTrue(all(not api.writes for api in self.clients.values()))

    def test_copies_exact_cloudflare_source_to_both_independent_targets(self):
        self.cf.rows["f" * 32] = fixtures.row("8.8.8.8", "New ordinary", tags=["manual"])
        self.cf.rows["e" * 32] = fixtures.row("2001:4860:4860::8888", "New ordinary")
        result = self.plan()
        self.assertEqual(result.recovery_records, ordinary_state.validate([
            row for _, row in ordinary.ordinary(ordinary.inventory(self.cf)).values()]))
        self.assertIn("8.8.8.8", result.desec_targets["A"])
        self.assertIn("2001:4860:4860::8888", result.desec_targets["AAAA"])
        self.assertIn("1.1.1.1", result.desec_targets["A"])
        self.assertIn(ordinary.NETLIFY_ADDRESS, result.desec_targets["A"])
        self.assert_no_writes()

    def test_reduction_overwrites_exact_inventory_and_removes_only_owned_values(self):
        removed = fixtures.SwitchTests.ordinary_a, fixtures.SwitchTests.ordinary_aaaa
        self.cf.rows = {key: row for key, row in self.cf.rows.items()
                        if row["content"] not in removed}
        result = self.plan()
        self.assertEqual(result.recovery_records, [])
        self.assertEqual(set(result.retired_ordinary), set(removed))
        for kind, snap in self.snapshots.items():
            self.assertEqual(set(result.desec_targets[kind]), set(snap.records) - set(removed))
        self.assert_no_writes()

    def test_reclassified_managed_address_preserved(self):
        import apex_switch
        address = fixtures.SwitchTests.ordinary_a
        for key, row in self.cf.rows.items():
            if row["content"] == address:
                self.cf.rows[key] = fixtures.row(address, apex_switch.MANAGED[4]["A"])
                break
        result = self.plan()
        self.assertNotIn(address, {row["content"] for row in result.recovery_records})
        self.assertIn(address, result.desec_targets["A"])
        self.assertNotIn(address, result.retired_ordinary)
        self.assert_no_writes()

    def test_unknown_or_paused_state_fails_closed(self):
        for kwargs in ({"active_confirmed": False}, {"verified_ordinary_ownership": None}):
            with self.subTest(kwargs=kwargs), self.assertRaises(dns.ControllerError):
                self.plan(**kwargs)
        self.assert_no_writes()

    def test_missing_protected_address_holds(self):
        self.snapshots["A"] = fixtures.snapshot("1.1.1.1")
        with self.assertRaises(dns.ControllerError):
            self.plan()
        self.assert_no_writes()

    def test_no_storage_client_needed_for_target_planning(self):
        from unittest.mock import patch
        with patch.object(ordinary_state.Store, "read", side_effect=AssertionError("unexpected read")), \
             patch.object(ordinary_state.Store, "save", side_effect=AssertionError("unexpected write")):
            result = self.plan()
        self.assertTrue(result.recovery_records)
        self.assert_no_writes()
