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


    def test_start_recovers_rotating_manila_ipv6_with_fresh_https(self):
        ipv4 = "169.150.207.217"
        ipv6_a, ipv6_b = "2400:52e0:1500::1030:1", "2400:52e0:1500::1093:1"
        first, second, third = watcher.BUNNY_AUTHORITIES
        answers = {
            ("A", first): {ipv4}, ("A", second): {ipv4}, ("A", third): {"89.187.162.242"},
            ("AAAA", first): {ipv6_a}, ("AAAA", second): {ipv6_b},
            ("AAAA", third): {"2400:52e0:1a00::1093:1"},
        }

        def source(_, rrtype, regions, resolver, *, evidence):
            self.assertEqual(regions, ("Manila",))
            self.assertTrue(evidence)
            return answers[rrtype, resolver]

        with (patch.object(watcher, "discover", side_effect=source) as lookup,
              patch.object(watcher, "probe", side_effect=lambda _, ip: "fail" if ip == ipv6_a else "pass") as health):
            result = watcher.start_candidates(watcher.empty(), watcher.chat.utcnow())
        self.assertEqual(result, {"A": [ipv4], "AAAA": [ipv6_b]})
        self.assertEqual(lookup.call_count, 6)
        self.assertEqual({call.args[1] for call in health.call_args_list}, {ipv4, ipv6_a, ipv6_b, "2400:52e0:1a00::1093:1"})

    def test_start_holds_before_https_with_negative_or_too_few_replies(self):
        ipv6 = "2400:52e0:1500::1030:1"
        first, second, third = watcher.BUNNY_AUTHORITIES
        for reply in (set(), None):
            with self.subTest(reply=reply):

                def source(_, rrtype, regions, resolver, *, evidence):
                    if rrtype == "A":
                        return {"169.150.207.217"}
                    return {first: {ipv6}, second: reply, third: None}[resolver]

                with (patch.object(watcher, "discover", side_effect=source),
                      patch.object(watcher, "probe") as health):
                    result = watcher.start_candidates(watcher.empty(), watcher.chat.utcnow())
                self.assertEqual(result, {})
                health.assert_not_called()

    def test_start_prefers_a_shared_address_over_rotating_candidates(self):
        shared = "2400:52e0:1500::1030:1"
        result = watcher.start_dns_candidates([
            {shared, "2400:52e0:1500::1093:1"},
            {shared, "2400:52e0:1500::1094:1"},
            None,
        ])
        self.assertEqual(result, ((shared,), False, ""))

    def test_start_requires_two_healthy_addresses_when_ipv4_answers_rotate(self):
        ipv4 = ("79.127.213.217", "84.17.38.232", "169.150.207.215")
        ipv6 = "2400:52e0:1500::1022:1"
        sources = dict(zip(watcher.BUNNY_AUTHORITIES, ipv4))

        def source(_, rrtype, regions, resolver, *, evidence):
            return {sources[resolver] if rrtype == "A" else ipv6}

        for healthy, expected in (
                ({ipv4[1], ipv4[2], ipv6}, {"A": [ipv4[1]], "AAAA": [ipv6]}),
                ({ipv4[1], ipv6}, {"AAAA": [ipv6]})):
            with self.subTest(healthy=healthy), patch.object(watcher, "discover", side_effect=source), patch.object(
                    watcher, "probe", side_effect=lambda _, ip: "pass" if ip in healthy else "fail"):
                self.assertEqual(watcher.start_candidates(watcher.empty(), watcher.chat.utcnow()), expected)

    def test_start_omits_a_family_if_all_new_ipv6_probes_are_unverified(self):
        ipv4 = "169.150.207.217"
        ipv6 = "2400:52e0:1500::1030:1"
        with (patch.object(watcher, "discover", side_effect=lambda _, kind, *a, **kw:
                           {ipv4 if kind == "A" else ipv6}),
              patch.object(watcher, "probe", side_effect=lambda _, ip: "pass" if ip == ipv4 else "unknown")):
            result = watcher.start_candidates(watcher.empty(), watcher.chat.utcnow())
        self.assertEqual(result, {"A": [ipv4]})


if __name__ == "__main__":
    unittest.main()
