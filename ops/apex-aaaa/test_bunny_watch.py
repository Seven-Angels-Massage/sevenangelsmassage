from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import Mock, patch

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

    def test_four_matching_observations_and_https_before_publication(self):
        ip = "169.150.207.217"
        discovered = "89.187.162.242"
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        state = watcher.empty()
        with (patch.object(watcher, "discover", side_effect=lambda _, rr, *args, **kw: {discovered} if rr == "A" else None) as read,
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: {ip} if rr == "A" else set()),
              patch.object(watcher, "probe", return_value="pass")):
            sleep = Mock()
            checks, alerts, first = watcher.observe(state, now, sleep=sleep)
        self.assertEqual(sleep.call_count, 3)
        self.assertTrue(all(call.args == (5,) for call in sleep.call_args_list))
        self.assertEqual([call.args[3] for call in read.call_args_list if call.args[1:3] == ("A", ("Manila",))],
                         [*watcher.BUNNY_AUTHORITIES, watcher.BUNNY_AUTHORITIES[0]])
        self.assertEqual(state["candidates"][discovered]["https"], "pass")
        self.assertEqual(set(state["published"]), {ip})
        self.assertEqual(checks, {ip: "pass", discovered: "pass"})
        self.assertEqual(alerts, [])
        self.assertEqual(first, {"A": [discovered]})
        self.assertEqual(state["confirmed"], {"A": [discovered]})
        self.assertEqual(watcher.validate(state), state)

    def test_only_repeated_failures_alert_and_success_recovers(self):
        ip = "169.150.207.217"
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        state = watcher.empty()
        with (patch.object(watcher, "discover", return_value=None),
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: {ip} if rr == "A" else set()),
              patch.object(watcher, "probe", side_effect=["fail", "unknown", "fail", "fail", "fail", "pass"])):
            events = [watcher.observe(state, now + timedelta(minutes=10 * i))[1] for i in range(6)]
        self.assertEqual(events, [[], [], [], [f"{ip} · failing HTTPS redirect checks"],
                                  [], [f"{ip} · HTTPS redirect recovered"]])

    def test_resolver_failure_keeps_known_published_ip(self):
        ip = "169.150.207.217"
        state = watcher.empty()
        state["published"][ip] = {"failures": 0, "incident": False}
        with (patch.object(watcher, "discover", return_value=None),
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
        state.update(surveyed_at=watcher.chat.stamp(now), checked_at=watcher.chat.stamp(now),
                     manila={"A": [ip]}, confirmed={"A": [ip]})
        with (patch.object(watcher, "discover", side_effect=lambda _, rr, *args, **kw: {ip} if rr == "A" else None) as lookup,
              patch.object(watcher, "apex_records", side_effect=lambda _, rr: {ip} if rr == "A" else set()),
              patch.object(watcher, "probe") as probe):
            checks, alerts, desired = watcher.observe(state, now + timedelta(minutes=1))
        self.assertEqual(lookup.call_count, 2)
        self.assertTrue(all(call.args[2] == ("Manila",) for call in lookup.call_args_list))
        probe.assert_not_called()
        self.assertEqual((checks, alerts, desired), ({}, [], {}))

    def test_restores_inventory_from_before_survey_cadence(self):
        previous = watcher.empty()
        for key in ("surveyed_at", "confirmed", "probe_minutes", "reported_publication"):
            del previous[key]
        self.assertEqual(watcher.validate(previous), watcher.empty())

    def test_disagreement_or_empty_answer_holds_and_keeps_last_confirmed_value(self):
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        ip = "169.150.207.217"
        for conflicting in (None, {"89.187.162.242"}):
            with self.subTest(conflicting=conflicting):
                state = watcher.empty()
                state.update(surveyed_at=watcher.chat.stamp(now), confirmed={"A": [ip]})
                observations = iter([{"89.187.162.1"}, conflicting, {"89.187.162.1"}, {"89.187.162.1"}])
                with (patch.object(watcher, "discover", side_effect=lambda _, rr, *args, **kw: next(observations) if rr == "A" else None),
                      patch.object(watcher, "probe") as probe):
                    _, _, desired = watcher.observe(state, now, published={ip}, sleep=lambda _: None)
                self.assertEqual(desired, {})
                self.assertEqual(state["confirmed"], {"A": [ip]})
                probe.assert_not_called()

    def test_exhausted_probe_budget_holds_then_expires(self):
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        ip = "2400:52e0:1500::1094:1"
        state = watcher.empty()
        bucket = str(int(now.timestamp() // 60))
        state.update(surveyed_at=watcher.chat.stamp(now), confirmed={"AAAA": [ip]},
                     probe_minutes={bucket: watcher.PROBE_HOURLY_LIMIT})
        with (patch.object(watcher, "discover", return_value=None) as lookup,
              patch.object(watcher, "probe")):
            _, _, desired = watcher.observe(state, now, published={ip})
            lookup.assert_not_called()
            self.assertEqual(desired, {})
            self.assertEqual(state["confirmed"], {"AAAA": [ip]})
            watcher.observe(state, now + timedelta(minutes=61), published={ip})
            self.assertTrue(lookup.called)

    def test_source_uses_direct_dns_and_checks_authoritative_flag(self):
        ip = "2400:52e0:1500::1094:1"
        response = {"status": "finished", "statusCode": 0, "rawOutput": ";; flags: qr aa rd; QUERY: 1",
                    "answers": [{"name": watcher.SOURCE + ".", "type": "AAAA", "value": ip}]}
        http = Mock()
        with patch.object(watcher, "measure", return_value=[response]) as query:
            self.assertEqual(watcher.discover(http, "AAAA", ("Manila",), watcher.BUNNY_AUTHORITIES[1]), {ip})
        query.assert_called_once_with(http, "dns", watcher.SOURCE,
                                      {"query": {"type": "AAAA"}, "resolver": watcher.BUNNY_AUTHORITIES[1]},
                                      ("Manila",))
        for flags in ("qr rd ra", "qr aa tc"):
            with patch.object(watcher, "measure", return_value=[{**response, "rawOutput": f";; flags: {flags};"}]):
                self.assertEqual(watcher.discover(http, "AAAA"), set())

    def test_authoritative_no_data_requires_source_zone_soa(self):
        reply = {"status": "finished", "statusCode": 0, "answers": [],
                 "rawOutput": ";; flags: qr aa; QUERY: 1, ANSWER: 0"}
        self.assertIsNone(watcher.source_answer(reply, "A"))
        soa = "\nb-cdn.net. 60 IN SOA ns1.bunnydns.com. hostmaster.bunnydns.com. 1 60 60 60 60"
        self.assertEqual(watcher.source_answer({**reply, "rawOutput": reply["rawOutput"] + soa}, "A"), set())

    def test_four_confirmed_empty_answers_allow_only_that_family_to_withdraw(self):
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        ip, ipv6 = "169.150.207.217", "2400:52e0:1500::1094:1"
        state = watcher.empty()
        state.update(surveyed_at=watcher.chat.stamp(now), confirmed={"A": [ip], "AAAA": [ipv6]})
        with (patch.object(watcher, "discover", side_effect=lambda _, rr, *args, **kw: set() if rr == "A" else None) as read,
              patch.object(watcher, "probe") as probe):
            _, _, desired = watcher.observe(state, now, published={ip, ipv6}, sleep=lambda _: None)
        self.assertEqual(sum(call.args[1] == "A" for call in read.call_args_list), 4)
        self.assertEqual(desired, {"A": []})
        self.assertEqual(state["confirmed"], {"A": [], "AAAA": [ipv6]})
        probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
