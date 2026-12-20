from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

import apex_ipv4 as a
import apex_switch as switch
import candidate_https as candidate
import chat_notify as chat
import controller as dns
import dual_controller as cf
import ordinary_apex as ordinary
from test_apex_switch import row, snapshot, Cloudflare, DeSEC


HEADER = ("HTTP/2 301\nLocation: https://www.sevenangelsmassage.com/\n"
          "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n\n")


class CandidateTests(TestCase):
    def test_pin_both_families_without_provider_prefix_and_keep_tls_verify(self):
        for value, pin in (("8.8.8.8", "8.8.8.8"), ("2620:fe::fe", "[2620:fe::fe]")):
            def response(args, **kwargs):
                return SimpleNamespace(returncode=0, stdout=(HEADER if args[-1].startswith("https:") else HEADER.replace("www.","")) + "\nSAM_METRICS:301|0|" + value + "\n")
            with self.subTest(value=value), patch.object(candidate.subprocess, "run", side_effect=response) as run:
                self.assertTrue(candidate.https_ok(value))
            calls = {call.args[0][-1]: call.args[0] for call in run.call_args_list}
            for scheme, port in (("https", 443), ("http", 80)):
                args = calls[f"{scheme}://{dns.DOMAIN}/"]
                self.assertEqual(args[:2], ["curl", "--disable"])
                self.assertIn(f"{dns.DOMAIN}:{port}:{pin}", args)
                self.assertNotIn("--insecure", args)
                self.assertNotIn("-k", args)
                self.assertNotIn("--location", args)

    def test_reject_wrong_redirect_incomplete_hsts_duplicate_and_tls_failure(self):
        ip = "2620:fe::fe"
        for code, header, metrics in ((60, HEADER, "301|0|"+ip),
                             (0, HEADER.replace("301", "302"), "302|0|"+ip),
                             (0, HEADER.replace("https://www.", "http://www."), "301|0|"+ip),
                             (0, HEADER.replace("31536000", "86400"), "301|0|"+ip),
                             (0, HEADER.replace("includeSubDomains", "notincludesubdomains"), "301|0|"+ip),
                             (0, HEADER.replace("; preload", "; notpreload"), "301|0|"+ip),
                             (0, HEADER.replace("; preload", "; preload; max-age=0"), "301|0|"+ip),
                             (0, HEADER.replace("\n\n", "\nStrict-Transport-Security: max-age=0\n\n"), "301|0|"+ip),
                             (0, HEADER, "301|1|"+ip), (0, HEADER, "301|0|2620:fe::1")):
            def response(args, **kwargs):
                if args[-1].startswith("http://"):
                    return SimpleNamespace(returncode=0, stdout=HEADER.replace("www.","")+"\nSAM_METRICS:301|0|"+ip)
                return SimpleNamespace(returncode=code, stdout=header+"\nSAM_METRICS:"+metrics)
            with patch.object(candidate.subprocess, "run", side_effect=response):
                self.assertFalse(candidate.https_ok(ip))
        with patch.object(candidate.subprocess, "run") as run:
            for value in ("10.0.0.1", "fd00::1", "::ffff:8.8.8.8", "2606:4700::1111%eth0", "224.0.0.1", "ff0e::1"):
                self.assertFalse(candidate.https_ok(value))
            run.assert_not_called()

    def test_http_upgrade_is_independently_mandatory(self):
        ip = "2620:fe::fe"
        for code, location, expected in ((301, "https://"+dns.DOMAIN+"/", True),
                                         (308, candidate.DESTINATION, False),
                                         (301, candidate.DESTINATION, False),
                                         (308, candidate.HTTPS_APEX, False),
                                         (302, candidate.DESTINATION, False),
                                         (301, "http://"+dns.DOMAIN+"/", False),
                                         (200, candidate.DESTINATION, False),
                                         (301, "https://elsewhere.example/", False)):
            def response(args, **kwargs):
                header, status = HEADER, 301
                if args[-1].startswith("http://"):
                    header = f"HTTP/1.1 {code}\nLocation: {location}\n\n"
                    status = code
                return SimpleNamespace(returncode=0, stdout=header+f"\nSAM_METRICS:{status}|0|{ip}")
            with self.subTest(code=code, location=location), patch.object(candidate.subprocess,"run",side_effect=response):
                self.assertEqual(candidate.https_ok(ip), expected)

    def test_dual_aaaa_uses_same_compatibility_gate_as_a(self):
        for kind, validator, value, module in (("A", a.validate_ipv4_candidate, "8.8.8.8", a),
                                               ("AAAA", cf.validate_aaaa_candidate, "2620:fe::fe", cf)):
            with self.subTest(kind=kind), patch.object(module, "https_ok", return_value=True) as validate:
                self.assertIsNone(validator((value,)))
                validate.assert_called_once_with(value)
            with patch.object(module, "https_ok", return_value=False):
                self.assertEqual(validator((value,)), kind + "_HTTPS_HOLD")

    def test_explicit_start_checks_cached_source_again_but_never_stop(self):
        with (patch.object(switch, "gh_credentials", return_value=("dummy", "123")),
              patch.object(switch.ipv4, "Store") as store,
              patch.object(switch.ipv4, "observe", return_value=("sync", ("8.8.8.8",), "DUAL_SYNC", 1)),
              patch.object(switch.ipv4, "validate_ipv4_candidate", return_value="A_HTTPS_HOLD") as check):
            store.return_value.restore.return_value = None, None
            self.assertEqual(switch.cloudflare_source("A", True), ("hold", (), "A_HTTPS_HOLD"))
            check.assert_called_once_with(("8.8.8.8",))

    def test_explicit_start_after_stop_uses_history_only_with_fresh_dns_and_curl(self):
        import reconcile_state as v6
        families = (("A", a, a.empty, ("104.21.65.87",), ("172.67.189.179",)),
                    ("AAAA", v6, v6.empty, ("2606:4700:3034::6815:4157",), ("2606:4700:3035::ac43:bdb3",)))
        endpoints = {host: tuple(sorted(dns.BOOTSTRAP[host])) for host in dns.CF_NS}
        for kind, store_module, factory, old, new in families:
            for values, rounds, passes in ((old, 1, True), (old, 1, False), (new, 4, True), (new, 4, False)):
                with self.subTest(kind=kind, values=values, passes=passes):
                    state = factory()
                    state.update(control="closed", source=list(old))
                    sample = cf.Sample((dns.Probe("healthy", values),)*2, ("healthy",)*2)
                    https_module = a if kind == "A" else cf
                    with (patch.object(switch, "gh_credentials", return_value=("dummy", "123")),
                          patch.object(store_module, "Store") as store,
                          patch.object(dns, "discover", return_value=(endpoints, True)) as bootstrap,
                          patch.object(cf, "sample", return_value=sample) as probe,
                          patch.object(cf.time, "sleep") as pause,
                          patch.object(https_module, "https_ok", return_value=passes) as curl):
                        store.return_value.restore.return_value = state, None
                        action, result, reason = switch.cloudflare_source(kind, True)
                        bootstrap.assert_called_once()
                        self.assertEqual(probe.call_count, rounds)
                        self.assertEqual(pause.call_count, rounds - 1)
                        if rounds == 4:
                            self.assertEqual([call.args[0] for call in pause.call_args_list], [0.7, 0.7, 0.7])
                        curl.assert_called_once_with(values[0])
                        if passes:
                            self.assertEqual((action, result), ("sync", values))
                        else:
                            self.assertEqual((action, result), ("hold", ()))

    def test_explicit_start_uses_full_cadence_after_any_disagreement_or_unhealthy_evidence(self):
        import reconcile_state as v6

        families = (("A", a, ("104.21.65.87",), ("172.67.189.179",)),
                    ("AAAA", v6, ("2606:4700:3034::6815:4157",), ("2606:4700:3035::ac43:bdb3",)))
        endpoints = {h: tuple(sorted(dns.BOOTSTRAP[h])) for h in dns.CF_NS}
        for kind, store_module, first_values, new_values in families:
            healthy = cf.Sample((dns.Probe("healthy", first_values),)*2, ("healthy",)*2)
            changed = cf.Sample((dns.Probe("healthy", new_values),)*2, ("healthy",)*2)
            nodata = cf.Sample((dns.Probe("nodata"),)*2, ("healthy",)*2)
            down = cf.Sample((dns.Probe("down"),)*2, ("down",)*2, ("healthy",))
            unhealthy_soa = cf.Sample(healthy.source, ("healthy", "unknown"))
            dissent = cf.Sample((healthy.source[0], changed.source[0]), ("healthy",)*2)
            cases = [
                ("initial-nodata", [nodata]*4, [5, 5, 5], "withdraw"),
                ("initial-down", [down]*4, [5, 5, 5], "withdraw"),
                ("initial-bad-soa", [unhealthy_soa, healthy, healthy, healthy], [5, 5, 5], "hold"),
                ("initial-dissent", [dissent, healthy, healthy, healthy], [5, 5, 5], "hold"),
                ("source-change", [healthy, changed, healthy, healthy], [0.7, 5, 5], "hold"),
                ("later-bad-soa", [healthy, healthy, unhealthy_soa, healthy], [0.7, 0.7, 5], "hold"),
                ("later-nodata", [healthy, nodata, nodata, nodata], [0.7, 5, 5], "hold"),
                ("later-down", [healthy, down, down, down], [0.7, 5, 5], "hold"),
                ("later-dissent", [healthy, dissent, healthy, healthy], [0.7, 5, 5], "hold"),
            ]
            for name, observations, gaps, expected in cases:
                with self.subTest(kind=kind, case=name):
                    state = store_module.empty()
                    state.update(control="closed", source=list(new_values))
                    before = state.copy()
                    https_module = a if kind == "A" else cf
                    with (patch.object(switch, "gh_credentials", return_value=("dummy", "123")),
                          patch.object(store_module, "Store") as store,
                          patch.object(dns, "discover", return_value=(endpoints, True)),
                          patch.object(cf, "sample", side_effect=observations) as probe,
                          patch.object(cf.time, "sleep") as pause,
                          patch.object(https_module, "https_ok") as curl):
                        store.return_value.restore.return_value = state, None
                        action, values, _ = switch.cloudflare_source(kind, True)
                        self.assertEqual((action, values), (expected, ()))
                        self.assertEqual(probe.call_count, 4)
                        self.assertEqual([call.args[0] for call in pause.call_args_list], gaps)
                        curl.assert_not_called()
                        # A failed START cannot replace the saved source with
                        # an unconfirmed positive candidate.
                        if expected == "hold":
                            self.assertEqual(state["source"], before["source"])

    def test_explicit_start_failed_discovery_retries_keep_five_second_gaps(self):
        import reconcile_state as v6
        endpoints = {h: tuple(sorted(dns.BOOTSTRAP[h])) for h in dns.CF_NS}
        for kind, store_module, values in (("A", a, ("104.21.65.87",)),
                        ("AAAA", v6, ("2606:4700:3034::6815:4157",))):
            with self.subTest(kind=kind):
                state = store_module.empty()
                state["control"] = "closed"
                healthy = cf.Sample((dns.Probe("healthy", values),)*2, ("healthy",)*2)
                with (patch.object(switch, "gh_credentials", return_value=("dummy", "123")),
                      patch.object(store_module, "Store") as store,
                      patch.object(dns, "discover", side_effect=[(endpoints, False)]*3 + [(endpoints, True)]) as discovery,
                      patch.object(cf, "sample", return_value=healthy) as probe,
                      patch.object(cf.time, "sleep") as pause,
                      patch.object(a if kind == "A" else cf, "https_ok", return_value=True) as curl):
                    store.return_value.restore.return_value = state, None
                    self.assertEqual(switch.cloudflare_source(kind, True), ("sync", values, "DUAL_SYNC"))
                    self.assertEqual(discovery.call_count, 4)
                    self.assertEqual(probe.call_count, 4)
                    self.assertEqual([call.args[0] for call in pause.call_args_list], [5, 5, 5, 0.7, 0.7, 0.7])
                    curl.assert_called_once_with(values[0])

    def test_closed_source_history_does_not_enable_routine_fast_path(self):
        import reconcile_state as v6
        values = ("2606:4700:3034::6815:4157",)
        state = v6.empty()
        state.update(control="closed", source=list(values))
        endpoints = {host: tuple(sorted(dns.BOOTSTRAP[host])) for host in dns.CF_NS}
        sample = cf.Sample((dns.Probe("healthy", values),)*2, ("healthy",)*2)
        result = {}
        with (patch.object(dns, "discover", return_value=(endpoints, True)),
              patch.object(cf, "sample", return_value=sample) as probe,
              patch.object(cf.time, "sleep") as pause,
              patch.object(cf, "https_ok", return_value=True)):
            self.assertEqual(cf.observe_managed_source(state, chat.utcnow(), result),
                             ("sync", values, "DUAL_SYNC"))
            self.assertFalse(result["fast_path"])
            self.assertEqual(probe.call_count, 4)
            self.assertEqual([call.args[0] for call in pause.call_args_list], [5, 5, 5])

    def test_ordinary_more_than_old_family_and_journal_limits_are_restored(self):
        # Syntactically valid global test inputs. Every provider interaction is in-memory.
        rows = [row(ip) for ip in sorted(ordinary.PROTECTED_ADDRESSES)] + [row(f"8.8.8.{i}", "ordinary") for i in range(1, 71)]
        rows += [row(f"2620:fe::{i:x}", "ordinary") for i in range(1, 71)]
        provider = Cloudflare(rows)
        before = ordinary.inventory(provider)
        original = {kind: snapshot(*(r["content"] for r in rows if r["type"] == kind))
                    for kind in switch.VALIDATE}
        clients = {kind: DeSEC(value) for kind, value in original.items()}
        closed = dns.MaintenanceState("closed", closed_at="2026-12-12T01:02:03Z")
        opened = dns.MaintenanceState("open")
        journal = {"phase": "paused", "closed_at": closed.closed_at,
                   "records": [r for r in rows if r["content"] not in ordinary.PROTECTED_ADDRESSES]}
        ordinary.validate_journal(journal)
        plan = switch.plan_switch(32, closed, before, original, journal=journal)
        self.assertEqual(len(plan.cloudflare_batch["deletes"]), 140)
        self.assertEqual(set(switch.apply_once(provider, clients, before, original, plan,
                                               lambda: closed, closed).values()), {"API verified"})
        before = ordinary.inventory(provider)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        restore = switch.plan_switch(32, opened, before, versions, journal=journal)
        self.assertEqual(len(restore.cloudflare_batch["posts"]), 140)
        self.assertEqual(set(switch.apply_once(provider, clients, before, versions, restore,
                                               lambda: opened, opened).values()), {"API verified"})
        self.assertEqual({kind: api.snapshot() for kind, api in clients.items()}, original)
        self.assertEqual(len(chat.canonical_records(original["AAAA"].records)), 70)

    def test_inventory_reads_every_page_rejects_duplicate_or_changed_pagination(self):
        first = [dict(row(f"8.8.8.{i}"), id=f"{i:032x}") for i in range(1, 101)]
        second = [dict(row("8.8.8.101"), id=f"{101:032x}")]
        def page(part, index, total=101):
            return {"result": part, "result_info": {"total_pages": 2, "total_count": total, "page": index}}
        client = cf.Cloudflare("dummy", session=Mock())
        with patch.object(client, "request", side_effect=(page(first, 1), page(second, 2))) as request:
            self.assertEqual(client.list_name(dns.DOMAIN), first + second)
            self.assertEqual([call.kwargs["page"] for call in request.call_args_list], [1, 2])
        for bad in (page(first[:1], 2), page(second, 2, total=102), page([], 2)):
            with self.subTest(bad=bad), patch.object(client, "request", side_effect=(page(first, 1), bad)):
                with self.assertRaises(cf.CFError):
                    client.list_name(dns.DOMAIN)

    def test_rotating_bunny_requires_two_authorities_not_two_ips_from_one(self):
        import bunny_watch as bunny
        first, second = bunny.BUNNY_AUTHORITIES
        a1, a2, a3 = "8.8.8.1", "8.8.8.2", "8.8.8.3"
        v6 = "2620:fe::fe"
        answers = {first: {a1, a2}, second: {a3}}
        def discovered(_, family, __, resolver, **kw):
            return answers[resolver] if family == "A" else {v6}
        with patch.object(bunny, "discover", side_effect=discovered), patch.object(
                bunny, "probe", side_effect=lambda _, ip, **kw: "fail" if ip == a3 else "pass"):
            self.assertEqual(bunny.start_candidates(bunny.empty(), chat.utcnow()), {"AAAA": [v6]})
        with patch.object(bunny, "discover", side_effect=discovered), patch.object(
                bunny, "probe", return_value="pass"):
            self.assertEqual(bunny.start_candidates(bunny.empty(), chat.utcnow()),
                             {"A": [a1, a2, a3], "AAAA": [v6]})
