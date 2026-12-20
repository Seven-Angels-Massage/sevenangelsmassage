"""Checkpoint trust and write-ahead invalidation tests."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import Mock
import controller as c
import chat_notify as n
import reconcile_state as m

NOW = datetime(2026, 11, 29, 20, 0, tzinfo=timezone.utc)


class StateTests(unittest.TestCase):
    def test_checkpoint_validates_records_and_endpoint_age(self):
        saved = m.empty()
        m.remember_endpoints(saved, c.BOOTSTRAP, NOW)
        self.assertEqual(m.validate(saved), saved)
        self.assertIsNotNone(m.recent_endpoints(saved, NOW + timedelta(minutes=15)))
        self.assertIsNone(m.recent_endpoints(saved, NOW + timedelta(minutes=16)))
        self.assertIsNone(m.recent_endpoints(saved, NOW - timedelta(seconds=1)))
        bad = deepcopy(saved)
        bad["endpoints"][c.CF_NS[0]] = ["127.0.0.1"]
        with self.assertRaises(n.NotificationError):
            m.validate(bad)
        bad = deepcopy(saved)
        bad["providers"]["desec"] = ["::1"]
        with self.assertRaises(n.NotificationError):
            m.validate(bad)

    def test_legacy_source_owner_migrates_without_losing_destinations(self):
        old = m.empty()
        for key in ("source_owner", "baseline", "desec_managed", "known_desec"):
            old.pop(key)
        values = ["2606:4700:3034::6815:4157"]
        old["source"] = values[:]
        old["providers"] = {"cloudflare": values[:], "desec": values[:]}
        migrated = m.validate(old)
        self.assertIsNone(migrated["source"])
        self.assertEqual(migrated["source_owner"], "cloudflare." + c.DOMAIN)
        self.assertEqual(migrated["providers"], old["providers"])
        self.assertEqual(migrated["desec_managed"], values)
        bad = {**migrated, "source_owner": "untrusted.example"}
        with self.assertRaises(n.NotificationError):
            m.validate(bad)

    def test_write_ahead_invalidation_only_trusted_artifacts(self):
        http = Mock()
        http.request.return_value = (204, {}, b"")
        store = m.Store("fake", "100", http)
        store.artifacts = Mock(side_effect=[[{"id": 1}, {"id": 2}], [{"id": 2}]])
        store.trusted = Mock(side_effect=lambda a: a["id"] == 1)
        store.invalidate()
        http.request.assert_called_once_with("DELETE", n.API + "/actions/artifacts/1", store.headers)

    def test_remaining_checkpoint_or_truncated_list_fails_closed(self):
        http = Mock()
        http.request.return_value = (204, {}, b"")
        store = m.Store("fake", "100", http)
        store.artifacts = Mock(return_value=[{"id": 1}])
        store.trusted = Mock(return_value=True)
        with self.assertRaises(n.NotificationError):
            store.invalidate()
        store.listing_truncated = True
        http.reset_mock()
        with self.assertRaises(n.NotificationError):
            store.invalidate()
        http.request.assert_not_called()

