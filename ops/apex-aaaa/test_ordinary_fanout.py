"""Exercise two independent sink operations using only isolated fakes."""
from copy import deepcopy
from threading import Barrier, Lock
from unittest import TestCase
from unittest.mock import Mock

import controller as dns
import ordinary_apex as ordinary
import test_apex_switch as fixtures
from ordinary_fanout import Adapters, execute_active

REVISION = "2026-12-13T00:00:00Z"


class Journal:
    """Test fake; production durability and fencing are not claimed."""
    def __init__(self):
        self.lock = Lock()
        self.intent = None
        self.receipts = {}
        self.finished = False
        self.allowed = True

    def begin(self, intent):
        self.intent = deepcopy(intent)
        return "fixture-reservation"

    def guard(self, reservation, intent):
        return self.allowed and reservation == "fixture-reservation" and intent == self.intent

    def record(self, reservation, name, status):
        assert reservation == "fixture-reservation"
        with self.lock:
            self.receipts[name] = status
        return True

    def finish(self, reservation, intent):
        assert self.guard(reservation, intent)
        assert self.receipts == {"recovery": "verified", "desec": "verified"}
        self.finished = True
        return True


class FanoutExecutorTests(TestCase):
    def setUp(self):
        self.cf, self.clients, journal = fixtures.SwitchTests().configured()
        self.known = journal["records"]
        self.snapshots = {kind: api.snapshot() for kind, api in self.clients.items()}
        removed = fixtures.SwitchTests.ordinary_a
        self.cf.rows = {k: r for k, r in self.cf.rows.items() if r["content"] != removed}
        self.cf.rows["f" * 32] = fixtures.row("8.8.8.8", "New manual")
        self.rows = ordinary.inventory(self.cf)
        self.journal = Journal()
        self.storage = Mock(side_effect=lambda target, guard: (guard(), deepcopy(target))[1])
        self.mirror = Mock(side_effect=self.mirror_readback)

    @staticmethod
    def mirror_readback(target, guard):
        guard()
        return {kind: fixtures.snapshot(*values) if values else None for kind, values in target.items()}

    def run_fanout(self, **overrides):
        adapters = Adapters(**{"begin": self.journal.begin, "guard": self.journal.guard,
                              "record": self.journal.record, "finish": self.journal.finish,
                              "recovery": self.storage, "mirror": self.mirror, **overrides})
        return execute_active(self.rows, self.snapshots, revision=REVISION,
                              active_confirmed=True, verified_ordinary_ownership=self.known,
                              adapters=adapters)

    def test_independent_sinks_run_in_parallel(self):
        meeting = Barrier(2, timeout=2)
        def storage(target, guard):
            guard()
            meeting.wait()
            self.assertEqual(target, self.journal.intent.recovery_records)
            self.assertNotIn(fixtures.SwitchTests.ordinary_a, {r["content"] for r in target})
            return target
        def mirror(target, guard):
            guard()
            meeting.wait()
            self.assertEqual(target, self.journal.intent.desec_targets)
            self.assertIn("8.8.8.8", target["A"])
            self.assertNotIn(fixtures.SwitchTests.ordinary_a, target["A"])
            self.assertIn("1.1.1.1", target["A"])
            return self.mirror_readback(target, guard)
        result = self.run_fanout(recovery=storage, mirror=mirror)
        self.assertTrue(result.complete)
        self.assertTrue(self.journal.finished)

    def test_recovery_failure_does_not_hold_desec(self):
        self.storage.side_effect = OSError("simulated storage outage")
        result = self.run_fanout()
        self.assertEqual((result.recovery, result.desec, result.complete),
                         ("unconfirmed", "verified", False))
        self.mirror.assert_called_once()
        self.assertFalse(self.journal.finished)
        self.assertIn(fixtures.SwitchTests.ordinary_a, self.journal.intent.retired_ordinary)

    def test_desec_failure_does_not_hold_recovery_or_lose_removal_evidence(self):
        self.mirror.side_effect = TimeoutError("simulated uncertain mirror")
        result = self.run_fanout()
        self.assertEqual((result.recovery, result.desec, result.complete),
                         ("verified", "unconfirmed", False))
        self.storage.assert_called_once()
        self.assertFalse(self.journal.finished)
        self.assertIn(fixtures.SwitchTests.ordinary_a, self.journal.intent.retired_ordinary)

    def test_mismatched_readback_never_finishes(self):
        self.storage.side_effect = lambda target, guard: []
        self.mirror.side_effect = lambda target, guard: {"A": fixtures.snapshot("1.1.1.1"), "AAAA": None}
        result = self.run_fanout()
        self.assertEqual((result.recovery, result.desec, result.complete),
                         ("unconfirmed", "unconfirmed", False))
        self.assertFalse(self.journal.finished)

    def test_no_durable_reservation_no_sink_calls(self):
        with self.assertRaises(dns.ControllerError):
            self.run_fanout(begin=lambda intent: None)
        self.storage.assert_not_called()
        self.mirror.assert_not_called()

    def test_changed_control_or_source_blocks_both_sinks(self):
        self.journal.allowed = False
        result = self.run_fanout()
        self.assertFalse(result.complete)
        self.storage.assert_not_called()
        self.mirror.assert_not_called()

    def test_receipt_persistence_failure_does_not_release_ownership(self):
        def record(reservation, name, status):
            if name == "recovery":
                raise OSError("durable receipt error")
            return self.journal.record(reservation, name, status)
        result = self.run_fanout(record=record)
        self.assertEqual((result.recovery, result.desec, result.complete),
                         ("unconfirmed", "verified", False))
        self.assertFalse(self.journal.finished)

    def test_completion_persistence_failure_stays_incomplete(self):
        result = self.run_fanout(finish=lambda reservation, intent: False)
        self.assertEqual((result.recovery, result.desec, result.complete),
                         ("verified", "verified", False))
        self.assertFalse(self.journal.finished)

    def test_mirror_requires_both_families_and_expected_ttl(self):
        def wrong_ttl(target, guard):
            guard()
            readback = self.mirror_readback(target, guard)
            readback["A"] = dns.Snapshot(tuple(target["A"]), 3600)
            return readback
        result = self.run_fanout(mirror=wrong_ttl)
        self.assertEqual(result.desec, "unconfirmed")
        self.assertFalse(result.complete)


    def test_source_changed_after_sink_write_keeps_reservation(self):
        def storage(target, guard):
            guard()
            self.journal.allowed = False
            return target
        result = self.run_fanout(recovery=storage)
        self.assertEqual(result.recovery, "unconfirmed")
        self.assertFalse(result.complete)
        self.assertFalse(self.journal.finished)

    def test_unexpected_adapter_error_still_records_uncertain_and_peer(self):
        self.storage.side_effect = RuntimeError("unexpected test transport error")
        result = self.run_fanout()
        self.assertEqual((result.recovery, result.desec, result.complete),
                         ("unconfirmed", "verified", False))
        self.assertEqual(self.journal.receipts, {"recovery": "unconfirmed", "desec": "verified"})
        self.assertFalse(self.journal.finished)
