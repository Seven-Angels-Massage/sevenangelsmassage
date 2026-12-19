from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import bunny_watch as watcher


class BunnyWatcherTests(unittest.TestCase):

    def test_routine_cannot_spend_switch_headroom(self):
        now = datetime.now(timezone.utc)
        bucket = str(int(now.timestamp() // 60))
        debit = Mock(return_value=True)
        routine = watcher.ProbeBudget({bucket: 219}, now, reserve_probe=debit)
        self.assertFalse(routine.reserve(2))
        self.assertTrue(routine.reserve(1))
        self.assertFalse(routine.reserve(1))
        debit.assert_called_once_with(1)
        start = watcher.ProbeBudget(routine.minutes, now, switching=True)
        for n in [1]*6 + [4]*6:
            self.assertTrue(start.reserve(n))
        self.assertFalse(start.reserve(1))
        self.assertEqual(start.used, 250)

    def test_measurement_fast_poll_reuses_etag_and_handles_304(self):
        http = Mock()
        result = {"status": "finished", "results": [{"probe":{"country":"PH","city":"Manila"},"result": {"status": "finished"}}]}
        http.request.side_effect = [
            (202, {}, b'{"id":"test123"}'),
            (200, {"ETag": '"first"'}, b'{"status":"in-progress"}'),
            (304, {}, b''),
            (200, {}, json.dumps(result).encode()),
        ]
        with patch.object(watcher.time, "sleep") as wait:
            self.assertEqual(watcher.measure(http, "dns", watcher.SOURCE, {}, ("Manila",),
                                             poll_interval=watcher.START_POLL_SECONDS),
                             [{"status": "finished"}])
        self.assertEqual([call.args[0] for call in wait.call_args_list], [0.7, 0.7])
        self.assertEqual(http.request.call_args_list[2].args[2], {"If-None-Match": '"first"'})
        self.assertEqual(http.request.call_args_list[3].args[2], {"If-None-Match": '"first"'})

    def test_measurement_poll_rate_limited_is_inconclusive_without_retry(self):
        for responses in (
            [(429, {}, b'{}')],
            [(202, {}, b'{"id":"test123"}'), (429, {}, b'{}')],
        ):
            with self.subTest(responses=responses):
                http = Mock()
                http.request.side_effect = responses
                with patch.object(watcher.time, "sleep") as wait:
                    self.assertEqual(watcher.measure(http, "dns", watcher.SOURCE, {}, ("Manila",),
                                                     poll_interval=0.7), [])
                wait.assert_not_called()
                self.assertEqual(http.request.call_count, len(responses))

    def test_measurement_polling_latency_with_identical_remote_completion(self):
        # Deterministic simulated remote completion at two different polling phases.
        def run(interval, ready):
            elapsed = 0.0
            http = Mock()
            def request(method, url, headers=None, body=None):
                if method == "POST":
                    return 202, {}, b'{"id":"test123"}'
                if elapsed >= ready:
                    return 200, {}, b'{"status":"finished","results":[{"result":{"status":"finished"}}]}'
                return 200, {"ETag": '"waiting"'}, b'{"status":"in-progress"}'
            def sleep(seconds):
                nonlocal elapsed
                elapsed += seconds
            http.request.side_effect = request
            with (patch.object(watcher.time, "monotonic", side_effect=lambda: elapsed),
                  patch.object(watcher.time, "sleep", side_effect=sleep)):
                verdict = watcher.measure(http, "dns", watcher.SOURCE, {}, ("Manila",),
                                          poll_interval=interval)
            return verdict, elapsed

        for ready, slow_expected, fast_expected in ((1.8, 2.0, 2.1), (2.01, 4.0, 2.1)):
            ordinary, ordinary_time = run(watcher.ROUTINE_POLL_SECONDS, ready)
            fast, fast_time = run(watcher.START_POLL_SECONDS, ready)
            self.assertEqual(ordinary, fast)
            self.assertAlmostEqual(ordinary_time, slow_expected)
            self.assertAlmostEqual(fast_time, fast_expected)

    def test_measurement_polling_minimum_and_unchanged_routine_interval(self):
        for requested, expected in ((watcher.ROUTINE_POLL_SECONDS, 2.0), (0.1, 0.5)):
            http = Mock()
            http.request.side_effect = [(202, {}, b'{"id":"test123"}'),
                                        (200, {}, b'{"status":"in-progress"}'),
                                        (200, {}, b'{"status":"finished","results":[]}')]
            with patch.object(watcher.time, "sleep") as wait:
                watcher.measure(http, "dns", watcher.SOURCE, {}, ("Manila",), poll_interval=requested)
            wait.assert_called_once_with(expected)

    def test_pins_actual_peer_and_checks_hsts_preload(self):
        ip = "2400:52e0:1500::1094:1"
        response = {
            "status": "finished", "resolvedAddress": "2400:52e0:1500:0:0:0:1094:1",
            "statusCode": 301, "tls": {"authorized":True,"protocol":"TLSv1.3", "subject":{"alt":"DNS:sevenangelsmassage.com"}, "createdAt":"2020-01-01T00:00:00Z", "expiresAt":"2099-01-01T00:00:00Z"},
            "headers": {"Location": watcher.DESTINATION,
                        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"},
        }
        self.assertEqual(watcher.redirect_result(response, ip), "pass")
        self.assertEqual(watcher.redirect_result(response, "2400:52e0:1500::1096:1"), "unknown")
        response["headers"]["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        self.assertEqual(watcher.redirect_result(response, ip), "fail")

    def test_forced_ssl_mandatory_in_both_regional_checks(self):
        ip = "2400:52e0:1500::1094:1"
        good = {"status":"finished", "resolvedAddress":ip, "statusCode":301,
                "tls":{"authorized":True,"protocol":"TLSv1.3", "subject":{"alt":"DNS:sevenangelsmassage.com"}, "createdAt":"2020-01-01T00:00:00Z", "expiresAt":"2099-01-01T00:00:00Z"},
                "headers":{"Location":watcher.DESTINATION,
                           "Strict-Transport-Security":"max-age=31536000; includeSubDomains; preload"}}
        clear = {**good,"headers":{"Location":"https://"+watcher.APEX+"/"}}
        for bad, expected in ((clear,"pass"), (good,"fail"), ({**clear,"statusCode":308},"fail"),
                              ({**clear,"statusCode":200},"fail"), ({**clear,"resolvedAddress":"2400:52e0:1500::1096:1"},"unknown")):
            def measure(_http, _kind, _ip, options, regions, **kw):
                self.assertEqual(regions, ("Asia","Europe"))
                self.assertEqual(options["request"]["host"], watcher.APEX)
                return [good, good] if options["protocol"] == "HTTPS" else [clear,bad]
            with patch.object(watcher,"measure",side_effect=measure) as run:
                self.assertEqual(watcher.probe(Mock(),ip),expected)
                self.assertEqual(run.call_count,2)

    def test_legacy_https_only_checkpoint_not_eligible_for_additions(self):
        state = watcher.empty()
        del state["eligibility_version"]
        stamp = "2026-12-13T00:00:00Z"
        ip = "2400:52e0:1500::1094:1"
        state["candidates"][ip] = {"https":"pass","first_seen":stamp,"last_seen":stamp,"checked_at":stamp}
        state["published"][ip] = {"failures":0,"incident":False}
        restored = watcher.validate(state)
        self.assertEqual(restored["eligibility_version"],3)
        self.assertEqual(restored["candidates"][ip]["https"],"unknown")
        self.assertIsNone(restored["candidates"][ip]["checked_at"])
        self.assertEqual(restored["published"],state["published"])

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
                         list(watcher.BUNNY_AUTHORITIES) * 2)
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
        self.assertEqual(events, [[], [], [], [watcher.Alert("A", "https_failure", (ip,))],
                                  [], [watcher.Alert("A", "https_recovery", (ip,))]])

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
        self.assertEqual(lookup.call_count, 3)
        self.assertEqual([c.args[1] for c in lookup.call_args_list if c.args[3] == watcher.BUNNY_BACKUP], ["AAAA"])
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
                observations = iter([{"89.187.162.1"}, conflicting, None, {"89.187.162.1"}, {"89.187.162.1"}])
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
                                      ("Manila",), poll_interval=watcher.ROUTINE_POLL_SECONDS)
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
        first, second = watcher.BUNNY_AUTHORITIES
        answers = {
            ("A", first): {ipv4}, ("A", second): {ipv4},
            ("AAAA", first): {ipv6_a}, ("AAAA", second): {ipv6_b},
        }

        def source(_, rrtype, regions, resolver, *, evidence, poll_interval):
            self.assertEqual(regions, ("Manila",))
            self.assertTrue(evidence)
            self.assertEqual(poll_interval, watcher.START_POLL_SECONDS)
            return answers[rrtype, resolver]

        with (patch.object(watcher, "discover", side_effect=source) as lookup,
              patch.object(watcher, "probe", return_value="pass") as health):
            result = watcher.start_candidates(watcher.empty(), watcher.chat.utcnow())
        self.assertEqual(result, {"A": [ipv4], "AAAA": sorted([ipv6_a, ipv6_b])})
        self.assertEqual(lookup.call_count, 4)
        self.assertCountEqual([c.args[3] for c in lookup.call_args_list], ["ns3.bunnydns.com","ns2.bunnydns.com"]*2)
        self.assertTrue(all(call.kwargs["poll_interval"] == watcher.START_POLL_SECONDS
                            for call in health.call_args_list))
        self.assertEqual({call.args[1] for call in health.call_args_list}, {ipv4, ipv6_a, ipv6_b})

    def test_start_holds_before_https_with_negative_or_too_few_replies(self):
        ipv6 = "2400:52e0:1500::1030:1"
        first, second = watcher.BUNNY_AUTHORITIES
        for reply in (set(), None):
            with self.subTest(reply=reply):

                def source(_, rrtype, regions, resolver, *, evidence, poll_interval):
                    if rrtype == "A":
                        return {"169.150.207.217"}
                    return {first: {ipv6}, second: reply, watcher.BUNNY_BACKUP: None}[resolver]

                with (patch.object(watcher, "discover", side_effect=source),
                      patch.object(watcher, "probe") as health):
                    result = watcher.start_candidates(watcher.empty(), watcher.chat.utcnow())
                self.assertEqual(result, {})
                health.assert_not_called()

    def test_start_fallback_is_per_family_and_never_overrides_a_negative(self):
        first, second = watcher.BUNNY_AUTHORITIES
        backup = watcher.BUNNY_BACKUP
        for missing, negative, expected in (([("A",first)],False,5),
                ([("A",second),("AAAA",first)],False,6),
                ([("AAAA",first)],True,4),([("A",first),("A",second)],False,4)):
            def read(_, kind, regions, ns, **kw):
                if (kind,ns) in missing:
                    return set() if negative else None
                return {"84.17.38.227" if kind=="A" else "2400:52e0:1500::1092:1"}
            with patch.object(watcher,"discover",side_effect=read) as queries, patch.object(
                    watcher,"probe",return_value="pass") as health:
                result = watcher.start_candidates(watcher.empty(),watcher.chat.utcnow())
                self.assertEqual(queries.call_count,expected)
                self.assertEqual(sum(c.args[3]==backup for c in queries.call_args_list),expected-4)
                self.assertEqual(bool(result),expected>4)
                if expected==4:
                    health.assert_not_called()
        self.assertEqual(watcher.source_answer({"status":"finished","statusCode":3,
                         "rawOutput":";; flags: qr aa;"},"AAAA"),set())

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

        def source(_, rrtype, regions, resolver, *, evidence, poll_interval):
            return {sources[resolver] if rrtype == "A" else ipv6}

        for healthy, expected in (
                ({ipv4[0], ipv4[1], ipv6}, {"A": sorted([ipv4[0], ipv4[1]]), "AAAA": [ipv6]}),
                ({ipv4[1], ipv6}, {"AAAA": [ipv6]})):
            with self.subTest(healthy=healthy), patch.object(watcher, "discover", side_effect=source), patch.object(
                    watcher, "probe", side_effect=lambda _, ip, **kw: "pass" if ip in healthy else "fail"):
                self.assertEqual(watcher.start_candidates(watcher.empty(), watcher.chat.utcnow()), expected)

    def test_start_omits_a_family_if_all_new_ipv6_probes_are_unverified(self):
        ipv4 = "169.150.207.217"
        ipv6 = "2400:52e0:1500::1030:1"
        with (patch.object(watcher, "discover", side_effect=lambda _, kind, *a, **kw:
                           {ipv4 if kind == "A" else ipv6}),
              patch.object(watcher, "probe", side_effect=lambda _, ip, **kw: "pass" if ip == ipv4 else "unknown")):
            result = watcher.start_candidates(watcher.empty(), watcher.chat.utcnow())
        self.assertEqual(result, {"A": [ipv4]})


    def test_google_chat_uses_shared_headings_and_verification_for_every_bunny_alert(self):
        ipv4, ipv6 = "169.150.207.216", "2400:52e0:1500::715:1"
        now = datetime(2026, 12, 8, 20, 48, 31, tzinfo=timezone.utc)
        cases = (
            (watcher.Alert("A", "published", (ipv4,), (ipv4,), ("169.150.207.215",)),
             "✅ DNS sync completed.", "ACTIVE", "Changes: 2"),
            (watcher.Alert("AAAA", "restored", (ipv6,), (ipv6,)),
             "✅ DNS sync recovered.", "ACTIVE", "Changes: 1"),
            (watcher.Alert("AAAA", "stop", (), (), (ipv6,)),
             "⏹️ DNS sync STOP confirmed.", "STOPPED", "Deleted: 1"),
            (watcher.Alert("A", "withdraw", (), (), (ipv4,)),
             "⚠️ DNS sync automatic withdrawal.", "AUTOMATIC WITHDRAWAL", "Deleted: 1"),
            (watcher.Alert("A", "https_failure", (ipv4,)),
             "⚠️ DNS sync on hold.", "ON HOLD", "Changes: 0"),
            (watcher.Alert("AAAA", "https_recovery", (ipv6,)),
             "✅ DNS sync recovered.", "RECOVERED", "Changes: 0"),
        )
        for alert, heading, status, count in cases:
            with self.subTest(kind=alert.kind):
                message = watcher.render_alert(alert, now, 75, "48157300575")
                self.assertTrue(message.startswith(f"{heading}\nTime: 2026-12-09 04:48:31 PHT\nZone: {watcher.APEX}"))
                self.assertIn(f"Source: Bunny ({watcher.SOURCE})", message)
                self.assertIn("\nDry-run: false\nDuration: 75 ms", message)
                self.assertIn(count, message)
                self.assertIn(f"Record: @ {alert.rrtype}\nStatus: {status}", message)
                self.assertTrue(message.endswith(f"Run: https://github.com/{watcher.chat.REPOSITORY}/actions/runs/48157300575"))
                if alert.kind.startswith("https_"):
                    self.assertIn("Verification: Pinned HTTPS redirect checks", message)
                    self.assertNotIn("Authoritative DNS confirmed", message)
                    self.assertIn("records: 1 affected", message)
                else:
                    for provider in ("Cloudflare", "deSEC"):
                        self.assertIn(f"{provider} verification: Authoritative DNS confirmed", message)
                    self.assertIn("Verification: Authoritative DNS confirmed on both providers", message)
                    self.assertIn("Added: " + (", ".join(alert.added) or "None"), message)
                    self.assertIn("Removed: " + (", ".join(alert.removed) or "None"), message)
                    self.assertNotIn("API change", message)


    def test_unchanged_bunny_checkpoint_is_not_rewritten_until_daily_refresh(self):
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            env = {"GITHUB_TOKEN": "github-test", "GITHUB_REPOSITORY_ID": "123",
                   "CLOUDFLARE_APEX_AAAA_TOKEN": "cloudflare-test",
                   "STATE_PATH": str(root / "state.json"), "GITHUB_OUTPUT": str(root / "out")}
            github = Mock()
            with (patch.dict(watcher.os.environ, env, clear=True),
                  patch("sys.argv", ["bunny_watch.py"]),
                  patch.object(watcher.chat, "utcnow", return_value=now),
                  patch.object(watcher.chat, "GitHub", return_value=github),
                  patch.object(watcher, "production_cycle", return_value=({}, [], [], "closed", None))):
                github.restore.return_value = (watcher.empty(), now - timedelta(minutes=1))
                watcher.main()
                self.assertFalse((root / "state.json").exists())
                self.assertEqual((root / "out").read_text(), "persist_state=false\n")
                github.restore.return_value = (watcher.empty(), now - timedelta(days=1))
                watcher.main()
                self.assertTrue((root / "state.json").exists())
                self.assertTrue((root / "out").read_text().endswith("persist_state=true\n"))

    def test_delivery_retries_the_saved_google_chat_message(self):
        ip = "169.150.207.216"
        alert = watcher.Alert("A", "restored", (ip,), (ip,))
        with TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            env = {"GITHUB_TOKEN": "github-test", "GITHUB_REPOSITORY_ID": "123",
                   "GITHUB_RUN_ID": "456", "CLOUDFLARE_APEX_AAAA_TOKEN": "cloudflare-test",
                   "GOOGLE_CHAT_WEBHOOK_URL": "chat-test", "STATE_PATH": str(state_path),
                   "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary.md")}
            github = Mock()
            github.restore.return_value = (watcher.empty(), None)
            with (patch.dict(watcher.os.environ, env, clear=True),
                  patch("sys.argv", ["bunny_watch.py"]),
                  patch.object(watcher.chat, "GitHub", return_value=github),
                  patch.object(watcher, "production_cycle", return_value=({}, [alert], [], "open", None)),
                  patch.object(watcher.chat, "deliver", side_effect=watcher.chat.NotificationError("unavailable")) as delivery):
                with self.assertRaisesRegex(SystemExit, "pending alert saved for retry"):
                    watcher.main()
                queued = json.loads(state_path.read_text())["pending"]
                self.assertEqual(queued, [delivery.call_args.args[0]["message"]])
                self.assertTrue(queued[0].startswith("✅ DNS sync recovered."))

                github.restore.return_value = (json.loads(state_path.read_text()), None)
                delivery.side_effect = None
                with patch.object(watcher, "production_cycle", return_value=({}, [], [], "open", None)):
                    watcher.main()
                self.assertEqual(delivery.call_args.args[0]["message"], queued[0])
                self.assertEqual(json.loads(state_path.read_text())["pending"], [])


if __name__ == "__main__":
    unittest.main()
