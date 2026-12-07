from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

import bunny_watch as watcher


class BunnyWatcherTests(unittest.TestCase):
    def test_pins_actual_peer_and_checks_hsts_preload(self):
        ip = "2400:52e0:1500::1094:1"
        response = {
            "status": "finished", "resolvedAddress": "2400:52e0:1500:0:0:0:1094:1",
            "statusCode": 301, "tls": {"authorized": True, "protocol": "TLSv1.3"},
            "headers": {"Location": watcher.DESTINATION,
                        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"},
        }
        self.assertEqual(watcher.redirect_result(response, ip), "pass")
        self.assertEqual(watcher.redirect_result(response, "2400:52e0:1500::1096:1"), "unknown")
        response["headers"]["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        self.assertEqual(watcher.redirect_result(response, ip), "fail")

    def test_discovery_never_changes_publication(self):
        ip = "169.150.207.217"
        discovered = "89.187.162.242"
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        state = watcher.empty()
        with (patch.object(watcher, "discover", side_effect=lambda _, rr, *args: {discovered} if rr == "A" else set()),
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: {ip} if rr == "A" else set()),
              patch.object(watcher, "probe", return_value="pass")):
            checks, alerts, first = watcher.observe(state, now)
            _, _, second = watcher.observe(state, now + timedelta(minutes=1))
        self.assertEqual(state["candidates"][discovered]["https"], "pass")
        self.assertEqual(set(state["published"]), {ip})
        self.assertEqual(checks, {ip: "pass", discovered: "pass"})
        self.assertEqual(alerts, [])
        self.assertEqual(first, {})
        self.assertEqual(second, {"A": [discovered]})
        self.assertEqual(watcher.validate(state), state)

    def test_only_repeated_failures_alert_and_success_recovers(self):
        ip = "169.150.207.217"
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        state = watcher.empty()
        with (patch.object(watcher, "discover", return_value=set()),
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: {ip} if rr == "A" else set()),
              patch.object(watcher, "probe", side_effect=["fail", "unknown", "fail", "fail", "fail", "pass"])):
            events = [watcher.observe(state, now + timedelta(minutes=10 * i))[1] for i in range(6)]
        self.assertEqual(events, [[], [], [], [f"{ip} · failing HTTPS redirect checks"],
                                  [], [f"{ip} · HTTPS redirect recovered"]])

    def test_resolver_failure_keeps_known_published_ip(self):
        ip = "169.150.207.217"
        state = watcher.empty()
        state["published"][ip] = {"failures": 0, "incident": False}
        with (patch.object(watcher, "discover", return_value=set()),
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: None if rr == "A" else set()),
              patch.object(watcher, "probe", return_value="unknown")):
            checks, alerts, desired = watcher.observe(state, watcher.chat.utcnow())
        self.assertEqual(checks, {ip: "unknown"})
        self.assertEqual(alerts, [])
        self.assertEqual(desired, {})

    def test_minutely_manila_lookup_skips_regional_and_steady_health_probes(self):
        ip = "169.150.207.217"
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        state = watcher.empty()
        state.update(surveyed_at=watcher.chat.stamp(now), checked_at=watcher.chat.stamp(now), manila={"A": [ip]})
        with (patch.object(watcher, "discover", side_effect=lambda _, rr, *args: {ip} if rr == "A" else set()) as lookup,
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: {ip} if rr == "A" else set()),
              patch.object(watcher, "probe") as probe):
            checks, alerts, desired = watcher.observe(state, now + timedelta(minutes=1))
        self.assertEqual(lookup.call_count, 2)
        self.assertTrue(all(call.args[2] == ("Manila",) for call in lookup.call_args_list))
        probe.assert_not_called()
        self.assertEqual((checks, alerts, desired), ({}, [], {}))

    def test_restores_inventory_from_before_survey_cadence(self):
        previous = watcher.empty()
        del previous["surveyed_at"]
        self.assertEqual(watcher.validate(previous), watcher.empty())


if __name__ == "__main__":
    unittest.main()
