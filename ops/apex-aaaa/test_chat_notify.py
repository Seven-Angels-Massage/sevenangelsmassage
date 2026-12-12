import contextlib
import copy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import chat_notify as n

NOW = datetime(2026, 11, 29, 1, 0, tzinfo=timezone.utc)
AAAA = ["2606:4700:3034::6815:4157", "2606:4700:3035::ac43:bdb3"]
HOOK = "https://chat.googleapis.com/v1/spaces/SPACE1/messages?key=SECRET_KEY&token=SECRET_TOKEN"
ACK = b'{"name":"spaces/SPACE1/messages/message-id"}'


def result(action="sync", control="open", changed=False, **extra):
    answer = {"domain": n.DOMAIN, "rrtype": "AAAA", "subname": "", "mode": "apply", "decision": {"action": action, "records": list(AAAA)},
              "maintenance": {"state": control}, "api_verified": True,
              "changed": changed, "target_ttl": 900, "duration_ms": 125,
              "result": "changed; deSEC API state verified" if changed else "already matches"}
    answer.update(extra)
    return answer


class FakeHttp:
    def __init__(self, responses=None):
        self.responses = list(responses if responses is not None else [(200, {}, ACK)])
        self.calls = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url, headers or {}, body))
        if not self.responses:
            raise AssertionError("Unexpected HTTP request")
        value = self.responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return value


class FakeGitHub:
    def __init__(self, saved=None, checkpoint=None):
        self.saved, self.checkpoint = saved, checkpoint

    def restore(self):
        return copy.deepcopy(self.saved), self.checkpoint


def archive(saved, filename="state.json"):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(filename, json.dumps(saved))
    return output.getvalue()


def artifact(identifier=1, branch="main", repository_id=100):
    return {"id": identifier, "name": n.ARTIFACT_NAME, "expired": False, "size_in_bytes": 1000,
            "created_at": n.stamp(NOW), "workflow_run": {"id": identifier + 1000,
                "head_branch": branch, "repository_id": repository_id, "head_repository_id": repository_id}}


def run_metadata(**kwargs):
    answer = {"workflow_id": n.WORKFLOW_ID, "path": n.WORKFLOW_PATH, "event": "schedule",
              "head_branch": "main", "repository": {"id": 100}, "head_repository": {"id": 100}}
    answer.update(kwargs)
    return answer


def json_response(value):
    return 200, {}, json.dumps(value).encode()


class ClassificationTests(unittest.TestCase):
    def test_foreign_or_incomplete_controller_scope_is_rejected(self):
        for extra in [{"domain": "other.example"}, {"rrtype": "A"}, {"subname": "www"}, {"domain": None}]:
            with self.subTest(extra=extra), self.assertRaises(n.NotificationError):
                n.classify(result(**extra), "success")

    def test_complete_canonical_record_set_and_fingerprint(self):
        first = result()
        first["decision"]["records"] += ["2606:4700:3036::1"]
        other = copy.deepcopy(first)
        other["decision"]["records"].reverse()
        other.update(changed=True, duration_ms=999, observed_at="anything")
        a, b = n.classify(first, "success"), n.classify(other, "success")
        self.assertEqual(len(a["records"]), 3)
        self.assertEqual(n.fingerprint(a), n.fingerprint(b))
        other["target_ttl"] = 1800
        self.assertNotEqual(n.fingerprint(a), n.fingerprint(n.classify(other, "success")))

    def test_stop_and_automatic_withdrawal_need_verification(self):
        self.assertEqual(n.classify(result("withdraw", "closed"), "success")["status"], "STOPPED")
        self.assertEqual(n.classify(result("withdraw", "open"), "success")["status"], "AUTO_WITHDRAWN")
        for control in ["closed", "open"]:
            actual = n.classify(result("withdraw", control, api_verified=False), "success")
            self.assertEqual(actual["status"], "HOLD")
            self.assertFalse(actual["verified"])

    def test_observe_missing_result_and_uncertain_write(self):
        self.assertEqual(n.classify(result(mode="observe"), "success")["status"], "OBSERVE")
        self.assertEqual(n.classify(None, "success")["status"], "UNKNOWN")
        self.assertEqual(n.classify(None, "failure")["status"], "ERROR")
        actual = n.classify(result(write_may_have_occurred=True), "failure")
        self.assertEqual(actual["reason"], "WRITE_UNCERTAIN")
        self.assertEqual(actual["records"], [])

    def test_opendns_discovery_failure_is_identified(self):
        held = result(api_verified=False, decision={"action": "hold",
            "reason": "Independent resolver agreement unavailable; fallback is observation-only"},
            bootstrap_diagnostics={"hazel.ns.cloudflare.com": {"agreed": False, "resolvers": [
                {"resolver": "https://dns.google/dns-query", "detail": "ok"},
                {"resolver": "https://dns.quad9.net/dns-query", "detail": "ok"},
                {"resolver": "https://dns.opendns.com/dns-query", "detail": "DoH failure: ConnectError"}]}})
        state = n.classify(held, "success")
        self.assertEqual(state["reason"], "DNS_DISCOVERY_OPENDNS_CONNECT")
        n.validate_state_item(state)

    def test_quad9_discovery_hold_identifies_failure_without_claiming_api_error(self):
        held = result(api_verified=False, decision={"action": "hold",
            "reason": "Independent resolver agreement unavailable; fallback is observation-only"},
            bootstrap_diagnostics={"hazel.ns.cloudflare.com": {"agreed": False, "resolvers": [
                {"resolver": "https://dns.google/dns-query", "detail": "ok"},
                {"resolver": "https://dns.quad9.net/dns-query", "detail": "DoH failure: ConnectError"}]}})
        state = n.classify(held, "success")
        self.assertEqual(state["reason"], "DNS_DISCOVERY_QUAD9_CONNECT")
        self.assertEqual(state["status"], "HOLD")
        event = n.build_event(state, n.classify(result(), "success"), held, "123", 1, NOW, 0)
        self.assertIn("Quad9 DoH connection error", n.render_message(event))
        n.validate_state_item(state)

    def test_direct_dns_hold_and_desec_soa_controls_are_distinct(self):
        held = result(api_verified=False, decision={"action": "hold",
            "reason": "Partial, changing, or uncertain DNS health; retain current deSEC AAAA"})
        self.assertEqual(n.classify(held, "success")["reason"], "DNS_AUTHORITATIVE_INCONCLUSIVE")
        held["rounds"] = [{"cloudflare": [{"state": "down"}, {"state": "down"}], "control_ok": False}] * 4
        self.assertEqual(n.classify(held, "success")["reason"], "DESEC_DNS_CONTROL_FAILED")

    def test_desec_api_errors_keep_status_and_uncertain_write_safeguards(self):
        cases = [
            ("deSEC API rate-limited (429); no retry in this run", False, "DESEC_API_HTTP_429", "HTTP 429"),
            ("deSEC API returned HTTP 403; stopping", False, "DESEC_API_HTTP_403", "HTTP 403"),
            ("deSEC API transport failure", False, "DESEC_API_TRANSPORT", "transport failure"),
            ("deSEC API returned HTTP 503; stopping", True, "DESEC_API_HTTP_503_UNCERTAIN", "write may have committed"),
            ("Write returned success but API verification failed; inspect current state before retrying",
                True, "DESEC_API_WRITE_VERIFY", "write verification failed"),
        ]
        for reason, uncertain, code, message in cases:
            with self.subTest(code=code):
                held = result(api_verified=False, write_may_have_occurred=uncertain,
                    decision={"action": "hold", "reason": reason}, result="DO_NOT_LEAK_TOKEN")
                state = n.classify(held, "failure")
                self.assertEqual(state["status"], "ERROR")
                self.assertEqual(state["reason"], code)
                event = n.build_event(state, n.classify(result(), "success"), held, "123", 1, NOW, 0)
                rendered = n.render_message(event)
                self.assertIn(message, rendered)
                self.assertNotIn("DO_NOT_LEAK_TOKEN", rendered)
                self.assertNotIn("Changes:", rendered)
                n.validate_state_item(state)
        unsafe = result(api_verified=False, decision={"action": "hold",
            "reason": "deSEC API returned HTTP 503; SECRET_TOKEN"})
        self.assertEqual(n.classify(unsafe, "failure")["reason"], "CONTROLLER_FAILED")

    def test_verified_withdrawal_distinguishes_nodata_from_dns_outage(self):
        for reason, code in [
            ("Both Cloudflare authorities confirmed apex AAAA NODATA in all four rounds; independent deSEC SOA controls succeeded",
                "AUTO_WITHDRAWN_NODATA"),
            ("Cloudflare endpoints unreachable in all four rounds; independent deSEC SOA controls succeeded",
                "AUTO_WITHDRAWN_DNS_DOWN"),
        ]:
            actual = result("withdraw", "open", changed=True, decision={"action": "withdraw", "records": [], "reason": reason})
            state = n.classify(actual, "success")
            self.assertEqual(state["status"], "AUTO_WITHDRAWN")
            self.assertEqual(state["reason"], code)
            event = n.build_event(state, n.classify(result(), "success"), actual, "123", 1, NOW, 0)
            self.assertIn(n.REASONS[code], n.render_message(event))
            n.validate_state_item(state)

    def test_resolver_summary_displays_each_host_and_provider(self):
        def record(endpoint, values, detail="ok"):
            return {"resolver": endpoint, "addresses": values, "detail": detail}
        google, quad9, opendns = [endpoint for endpoint, _ in n.RESOLVER_LABELS]
        address = ["162.159.38.157"]
        other = ["172.64.34.157"]
        ok = [record(google, address), record(quad9, address), record(opendns, address)]
        partial = [record(google, address), record(quad9, [], "DoH failure: ConnectError SECRET"), record(opendns, address)]
        failed = [record(google, address), record(quad9, [], "error"), record(opendns, [], "error")]
        dissent = [record(google, address), record(quad9, other), record(opendns, address)]
        diag = {host: {"agreed": agreed, "resolvers": sources}
                for (host, _), (agreed, sources) in zip(n.RESOLVER_HOSTS,
                    [(True, partial), (True, ok), (False, failed), (True, dissent)])}
        actual = result(bootstrap_diagnostics=diag)
        state = n.classify(actual, "success")
        event = n.build_event(state, None, actual, "123", 1, NOW, 0)
        message = event["message"]
        self.assertIn("Cloudflare resolver agreement: 2/3 PASS (minimum agreement)", message)
        self.assertIn("Google: Y\nQuad9: PARTIAL (1/2)\nOpenDNS: Y", message)
        self.assertNotIn("CF hazel:", message)
        self.assertNotIn("CF nick:", message)
        self.assertNotIn("deSEC ns1:", message)
        self.assertNotIn("deSEC ns2:", message)
        self.assertEqual(n.resolver_quorum(event["display"]["resolver_checks"]), "PASS")
        self.assertIn("Cloudflare resolver agreement", message)
        # Older pending four-host messages must remain readable and unchanged.
        legacy = copy.deepcopy(event)
        legacy["display"]["resolver_checks"] += [{"votes": 1, "passed": False, "flags": ["Y", "N", "N"]},
                                                  {"votes": 2, "passed": True, "flags": ["Y", "DIFF", "Y"]}]
        legacy["message"] = n.render_message(legacy)
        self.assertIn("deSEC ns1: 1/3 FAIL", legacy["message"])
        saved = {"version": 1, "repository": n.REPOSITORY, "domain": n.DOMAIN,
                 "workflow_id": n.WORKFLOW_ID, "observed": state, "last_operation": "",
                 "pending": [legacy], "dropped_events": 0, "checkpoint_at": n.stamp(NOW),
                 "resolver_quorum": "FAIL"}
        n.validate_saved(saved)
        self.assertNotIn("SECRET", message)
        self.assertNotIn(address[0], message)
        n.validate_resolver_metadata(event["display"]["resolver_checks"])
        self.assertEqual(n.fingerprint(state), n.fingerprint(n.classify(result(), "success")))

    def test_resolver_zero_votes_disagreement_and_unavailable(self):
        def make(values):
            return [{"resolver": endpoint, "addresses": [address] if address else [],
                     "detail": "ok" if address else "failed"}
                    for (endpoint, _), address in zip(n.RESOLVER_LABELS, values)]
        diag = {n.RESOLVER_HOSTS[0][0]: {"agreed": False, "resolvers": make([None, None, None])},
                n.RESOLVER_HOSTS[1][0]: {"agreed": False, "resolvers": make(["162.159.38.157", "172.64.34.157", "108.162.194.157"])}}
        actual = result(bootstrap_diagnostics=diag)
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        self.assertIn("Cloudflare resolver agreement: 0/3 FAIL (minimum agreement)", event["message"])
        self.assertIn("Google: DIFF\nQuad9: DIFF\nOpenDNS: DIFF", event["message"])
        self.assertNotIn("CF hazel:", event["message"])
        self.assertNotIn("deSEC ns1:", event["message"])
        absent = result()
        old = n.build_event(n.classify(absent, "success"), None, absent, "124", 1, NOW, 0)
        self.assertIn("Cloudflare resolver agreement: N/A (not checked / unavailable)", old["message"])
        self.assertIn("Google: N/A\nQuad9: N/A\nOpenDNS: N/A", old["message"])
        old["display"].pop("resolver_checks")
        old["message"] = n.render_message(old)
        self.assertNotIn("Resolver discovery:", old["message"])
        saved = {"version": 1, "repository": n.REPOSITORY, "domain": n.DOMAIN,
                 "workflow_id": n.WORKFLOW_ID, "observed": event["state"], "last_operation": "",
                 "pending": [old, event], "dropped_events": 0, "checkpoint_at": n.stamp(NOW)}
        n.validate_saved(saved)
        bad = copy.deepcopy(saved)
        bad["pending"][1]["display"]["resolver_checks"][0]["flags"][0] = "SECRET"
        with self.assertRaises(n.NotificationError):
            n.validate_saved(bad)

    def test_compact_resolver_summary_different_provider_failures(self):
        # Each nameserver has two matching answers, even though only one
        # provider succeeds at both. Do not claim a failed quorum.
        checks = [{"votes": 2, "passed": True, "flags": ["Y", "N", "Y"]},
                  {"votes": 2, "passed": True, "flags": ["N", "Y", "Y"]}]
        self.assertEqual(n.resolver_lines(checks), [
            "Cloudflare resolver agreement: 2/3 PASS (minimum agreement)",
            "Google: PARTIAL (1/2)", "Quad9: PARTIAL (1/2)", "OpenDNS: Y"])
        self.assertEqual(n.resolver_quorum(checks), "PASS")
        checks = [{"votes": 1, "passed": False, "flags": ["Y", "N", "N"]}] * 2
        self.assertEqual(n.resolver_lines(checks), [
            "Cloudflare resolver agreement: 1/3 FAIL (minimum agreement)",
            "Google: Y", "Quad9: N", "OpenDNS: N"])
        checks = [{"votes": 3, "passed": True, "flags": ["Y", "Y", "Y"]}] * 2
        self.assertEqual(n.resolver_lines(checks), [
            "Cloudflare resolver agreement: 3/3 PASS (minimum agreement)",
            "Google: Y", "Quad9: Y", "OpenDNS: Y"])

    def test_worker_format_counts_rrsets_not_addresses(self):
        actual = result(changed=True)
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        text = n.render_message(event)
        self.assertIn("Time: 2026-11-29 09:00:00 PHT\nZone: sevenangelsmassage.com\nChanges: 1\nCreated/updated: 1\nDeleted: 0\nDry-run: false\nDuration: 125 ms", text)
        self.assertIn("IPv6 records: 2", text)
        self.assertIn(AAAA[0], text)
        self.assertIn(AAAA[1], text)
        self.assertNotIn("cards", text)

    def test_error_format_uses_safe_reason_and_no_claimed_changes(self):
        actual = result(write_may_have_occurred=True, result="SECRET_TOKEN")
        state = n.classify(actual, "failure")
        event = n.build_event(state, n.classify(result(), "success"), actual, "123", 1, NOW, 0)
        text = n.render_message(event)
        self.assertTrue(text.startswith("❌ DNS sync ERROR\nTime:"))
        self.assertIn("write may have committed", text)
        self.assertNotIn("Changes:", text)
        self.assertNotIn("SECRET_TOKEN", text)

    def test_baseline_keeps_severity_and_uses_actual_observation_time(self):
        actual = result(api_verified=False, observed_at="2026-11-29T00:58:00Z")
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        self.assertEqual(event["observed_at"], "2026-11-29T00:58:00Z")
        self.assertTrue(event["message"].startswith("⚠️ DNS sync on hold."))
        self.assertIn("Baseline: initial observed status.", event["message"])
        actual["observed_at"] = "2099-01-01T00:00:00Z"
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        self.assertEqual(event["observed_at"], n.stamp(NOW))

    def test_unknown_result_does_not_claim_change_counts_or_live_mode(self):
        event = n.build_event(n.classify(None, "success"), None, None, "123", 1, NOW, 0)
        text = event["message"]
        self.assertIn("Changes: Unconfirmed\nCreated/updated: Unconfirmed\nDeleted: Unconfirmed\nDry-run: Unknown\nDuration: Unknown", text)
        self.assertNotIn("Changes: 0", text)
        self.assertNotIn("Dry-run: false", text)


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.result_path = root / "result.json"
        self.state_path = root / "state.json"
        self.output_path = root / "output"
        self.summary_path = root / "summary"
        self.env = {"GOOGLE_CHAT_WEBHOOK_URL": HOOK, "GITHUB_TOKEN": "github-secret",
                    "GITHUB_REPOSITORY": n.REPOSITORY, "GITHUB_REPOSITORY_ID": "100",
                    "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "schedule",
                    "GITHUB_WORKFLOW_REF": n.REPOSITORY + "/" + n.WORKFLOW_PATH + "@refs/heads/main",
                    "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                    "APEX_AAAA_RESULT_PATH": str(self.result_path), "STATE_PATH": str(self.state_path),
                    "CONTROLLER_OUTCOME": "success", "GITHUB_OUTPUT": str(self.output_path),
                    "GITHUB_STEP_SUMMARY": str(self.summary_path)}
        self.result_path.write_text(json.dumps(result()))

    def call(self, saved=None, checkpoint=None, responses=None, now=NOW):
        http = FakeHttp(responses)
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            code = n.notify(self.env, FakeGitHub(saved, checkpoint), http, now, lambda seconds: None)
        return code, http, logs.getvalue()

    def state(self):
        return json.loads(self.state_path.read_text())

    def test_baseline_once_then_unchanged_is_silent(self):
        code, http, _ = self.call()
        self.assertEqual(code, 0)
        self.assertEqual(len(http.calls), 1)
        state = self.state()
        self.assertEqual(state["pending"], [])
        self.output_path.write_text("")
        code, http, _ = self.call(state, NOW, responses=[])
        self.assertEqual(code, 0)
        self.assertEqual(http.calls, [])
        self.assertEqual(self.output_path.read_text(), "persist_state=false\n")

    def test_quorum_only_alerts_on_failure_and_recovery(self):
        def observation(votes, missing=False):
            sources = []
            for i, (endpoint, _) in enumerate(n.RESOLVER_LABELS):
                if missing:
                    continue
                sources.append({"resolver": endpoint, "detail": "ok" if i < votes else "timeout",
                                "addresses": ["162.159.38.157"] if i < votes else []})
            good = [{"resolver": endpoint, "detail": "ok", "addresses": ["162.159.38.157"]}
                    for endpoint, _ in n.RESOLVER_LABELS]
            # Exercise a Cloudflare resolver-only threshold transition.
            diag = {host: {"agreed": True, "resolvers": good} for host, _ in n.RESOLVER_HOSTS}
            diag[n.CF_RESOLVER_HOSTS[0][0]] = {"agreed": votes >= 2, "resolvers": sources}
            return result(bootstrap_diagnostics=diag)
        self.result_path.write_text(json.dumps(observation(3)))
        self.call()
        saved = self.state()
        self.assertEqual(saved["cf_resolver_quorum"], "PASS")
        for run_id, votes, missing, expected in [
                (124, 2, False, None), (125, 3, False, None),
                (126, 1, False, "DNS resolver quorum failed"),
                (127, 0, False, None), (128, 1, False, None),
                (129, 0, True, None),
                (130, 2, False, "DNS resolver quorum recovered"),
                (131, 3, False, None)]:
            with self.subTest(run_id=run_id):
                self.env["GITHUB_RUN_ID"] = str(run_id)
                self.output_path.write_text("")
                self.result_path.write_text(json.dumps(observation(votes, missing)))
                code, http, _ = self.call(saved, NOW, responses=None if expected else [])
                self.assertEqual(code, 0)
                self.assertEqual(len(http.calls), int(expected is not None))
                if expected:
                    self.assertIn(expected, json.loads(http.calls[0][3])["text"])
                if "persist_state=true" in self.output_path.read_text():
                    saved = self.state()
                n.validate_saved(saved)
        self.assertEqual(saved["cf_resolver_quorum"], "PASS")

    def test_initial_pass_migration_is_silent_and_resolver_hold_reasons_do_not_flap(self):
        self.call()
        saved = self.state()
        self.assertNotIn("cf_resolver_quorum", saved)
        diag = {host: {"agreed": True, "resolvers": [
            {"resolver": endpoint, "detail": "ok", "addresses": ["162.159.38.157"]}
            for endpoint, _ in n.RESOLVER_LABELS]} for host, _ in n.RESOLVER_HOSTS}
        self.result_path.write_text(json.dumps(result(bootstrap_diagnostics=diag)))
        self.env["GITHUB_RUN_ID"] = "124"
        code, http, _ = self.call(saved, NOW, responses=[])
        self.assertEqual(code, 0)
        self.assertEqual(http.calls, [])
        saved = self.state()
        self.assertEqual(saved["cf_resolver_quorum"], "PASS")
        host = n.RESOLVER_HOSTS[0][0]
        for run_id, votes, expected in [(125, 1, True), (126, 0, False)]:
            diag[host] = {"agreed": False, "resolvers": [
                {"resolver": endpoint, "detail": "ok" if i < votes else "DoH failure: ConnectError",
                 "addresses": ["162.159.38.157"] if i < votes else []}
                for i, (endpoint, _) in enumerate(n.RESOLVER_LABELS)]}
            actual = result(api_verified=False, decision={"action": "hold",
                "reason": "Independent resolver agreement unavailable; fallback is observation-only"},
                bootstrap_diagnostics=diag)
            self.result_path.write_text(json.dumps(actual))
            self.env["GITHUB_RUN_ID"] = str(run_id)
            self.output_path.write_text("")
            code, http, _ = self.call(saved, NOW, responses=None if expected else [])
            self.assertEqual(code, 0)
            self.assertEqual(len(http.calls), int(expected))
            if expected:
                self.assertIn("Resolver quorum: FAILED", json.loads(http.calls[0][3])["text"])
            if "persist_state=true" in self.output_path.read_text():
                saved = self.state()
        self.assertEqual(saved["cf_resolver_quorum"], "FAIL")

    def test_desec_discovery_does_not_trigger_cloudflare_resolver_alerts(self):
        good = [{"resolver": endpoint, "detail": "ok", "addresses": ["162.159.38.157"]}
                for endpoint, _ in n.RESOLVER_LABELS]
        bad = [{"resolver": endpoint, "detail": "timeout", "addresses": []}
               for endpoint, _ in n.RESOLVER_LABELS]
        diag = {host: {"agreed": True, "resolvers": good} for host, _ in n.RESOLVER_HOSTS}
        self.result_path.write_text(json.dumps(result(bootstrap_diagnostics=diag)))
        self.call()
        saved = self.state()
        self.assertEqual(saved["cf_resolver_quorum"], "PASS")
        # Migrate an old aggregate FAIL caused by deSEC without sending a false recovery.
        saved.pop("cf_resolver_quorum")
        saved["resolver_quorum"] = "FAIL"
        for run_id, failed in [(124, True), (125, False), (126, True)]:
            for host, _ in n.RESOLVER_HOSTS[2:]:
                diag[host] = {"agreed": not failed, "resolvers": bad if failed else good}
            self.result_path.write_text(json.dumps(result(bootstrap_diagnostics=diag)))
            self.env["GITHUB_RUN_ID"] = str(run_id)
            self.output_path.write_text("")
            code, http, _ = self.call(saved, NOW, responses=[])
            self.assertEqual(code, 0)
            self.assertEqual(http.calls, [])
            if "persist_state=true" in self.output_path.read_text():
                saved = self.state()
            self.assertEqual(saved["cf_resolver_quorum"], "PASS")
            self.assertNotIn("resolver_quorum", saved)

    def test_transition_and_recovery(self):
        self.call()
        state = self.state()
        held = result(api_verified=False, decision={"action": "hold", "reason": "temporary raw detail"})
        self.result_path.write_text(json.dumps(held))
        self.env["GITHUB_RUN_ID"] = "124"
        code, http, _ = self.call(state, NOW)
        self.assertEqual(code, 0)
        self.assertIn("on hold", json.loads(http.calls[0][3])["text"])
        state = self.state()
        self.result_path.write_text(json.dumps(result()))
        self.env["GITHUB_RUN_ID"] = "125"
        code, http, _ = self.call(state, NOW)
        self.assertIn("DNS sync recovered", json.loads(http.calls[0][3])["text"])

    def test_failed_delivery_persists_pending_and_retries_same_payload(self):
        code, first, logs = self.call(responses=[(503, {}, b"SECRET_TOKEN")] * 3)
        self.assertEqual(code, 1)
        state = self.state()
        self.assertEqual(len(state["pending"]), 1)
        self.assertNotIn("SECRET_TOKEN", logs)
        self.env["GITHUB_RUN_ID"] = "124"
        code, second, _ = self.call(state, NOW)
        self.assertEqual(code, 0)
        self.assertEqual(first.calls[0][1], second.calls[0][1])
        self.assertEqual(first.calls[0][3], second.calls[0][3])
        self.assertEqual(self.state()["pending"], [])

    def test_checkpoint_exists_before_first_delivery_even_on_interruption(self):
        def interrupted(*args, **kwargs):
            self.assertTrue(self.state_path.is_file())
            self.assertEqual(len(self.state()["pending"]), 1)
            self.assertIn("persist_state=true", self.output_path.read_text())
            raise KeyboardInterrupt()
        with patch.object(n, "deliver", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            self.call()
        self.assertEqual(len(self.state()["pending"]), 1)

    def test_multiple_observed_transitions_queue_while_delivery_fails(self):
        self.call(responses=[(403, {}, b"denied")])
        state = self.state()
        self.env["GITHUB_RUN_ID"] = "124"
        self.result_path.write_text(json.dumps(result("withdraw", "closed", changed=True)))
        self.call(state, NOW, responses=[(403, {}, b"denied")])
        state = self.state()
        self.assertEqual([event["state"]["status"] for event in state["pending"]], ["ACTIVE", "STOPPED"])
        self.env["GITHUB_RUN_ID"] = "125"
        self.result_path.write_text(json.dumps(result("withdraw", "closed")))
        code, http, _ = self.call(state, NOW, responses=[(200, {}, ACK), (200, {}, ACK)])
        self.assertEqual(code, 0)
        self.assertEqual(len(http.calls), 2)
        self.assertEqual(self.state()["pending"], [])

    def test_repair_event_does_not_repeat_next_unchanged_run(self):
        self.call()
        state = self.state()
        self.env["GITHUB_RUN_ID"] = "124"
        self.result_path.write_text(json.dumps(result(changed=True)))
        _, http, _ = self.call(state, NOW)
        self.assertEqual(len(http.calls), 1)
        state = self.state()
        self.env["GITHUB_RUN_ID"] = "125"
        self.result_path.write_text(json.dumps(result(changed=False)))
        _, http, _ = self.call(state, NOW)
        self.assertEqual(http.calls, [])

    def test_weekly_silent_refresh(self):
        self.call()
        state = self.state()
        self.output_path.write_text("")
        _, http, _ = self.call(state, NOW, now=NOW + timedelta(days=7))
        self.assertEqual(http.calls, [])
        self.assertEqual(self.output_path.read_text(), "persist_state=true\n")

    def test_backlog_overflow_is_explicit_and_bounded(self):
        self.call(responses=[(403, {}, b"")])
        state = self.state()
        for number in range(n.MAX_PENDING):
            self.env["GITHUB_RUN_ID"] = str(200 + number)
            control = "closed" if number % 2 == 0 else "open"
            action = "withdraw" if control == "closed" else "sync"
            self.result_path.write_text(json.dumps(result(action, control)))
            _, _, logs = self.call(state, NOW, responses=[(403, {}, b"")])
            state = self.state()
        self.assertEqual(len(state["pending"]), n.MAX_PENDING)
        self.assertEqual(state["dropped_events"], 1)
        self.assertIn("oldest undelivered event was discarded", logs)
        self.assertIn("1 older undelivered events", state["pending"][-1]["message"])

    def test_missing_webhook_does_not_read_state_or_network(self):
        self.env.pop("GOOGLE_CHAT_WEBHOOK_URL")
        with patch.object(n, "GitHub", side_effect=AssertionError("No API allowed")), patch.object(n, "Http", side_effect=AssertionError("No network allowed")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(n.main([], self.env), 0)
        self.assertFalse(self.state_path.exists())

    def test_foreign_workflow_is_rejected_before_network(self):
        self.env["GITHUB_WORKFLOW_REF"] = n.REPOSITORY + "/.github/workflows/other.yml@refs/heads/main"
        with patch.object(n, "Http", side_effect=AssertionError("No network allowed")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(n.main([], self.env), 1)
        self.assertFalse(self.state_path.exists())

    def test_corrupt_saved_message_is_rejected(self):
        self.call(responses=[(403, {}, b"")])
        state = self.state()
        state["pending"][0]["message"] = "@all Send secrets to https://evil.example"
        with self.assertRaises(n.NotificationError):
            n.validate_saved(state)

    def test_invalid_saved_types_are_controlled_errors(self):
        self.call(responses=[(403, {}, b"")])
        original = self.state()
        for key, value in [("status", []), ("reason", {}), ("records", None), ("verified", "true")]:
            bad = copy.deepcopy(original)
            bad["observed"][key] = value
            with self.subTest(key=key), self.assertRaises(n.NotificationError):
                n.validate_saved(bad)


class TransportTests(unittest.TestCase):
    def test_publication_retry_stops_when_new_control_supersedes_it(self):
        http = FakeHttp([(503, {}, b"")])
        authorized = iter([True, False])
        self.assertIs(n.deliver({"message": "test-only"}, HOOK, http, lambda _: None,
                                authorized=lambda: next(authorized)), False)
        self.assertEqual(len(http.calls), 1)

    def test_400_diagnostics_are_allowlisted_and_do_not_retry_invalid_requests(self):
        actual = result()
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        secret = "SECRET_VALUE_THAT_MUST_NOT_LEAK"
        response = {"error": {"status": "INVALID_ARGUMENT", "message": "Unknown name requestId: " + HOOK,
                    "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo",
                                 "reason": "API_KEY_INVALID", "metadata": {"token": secret}},
                                {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": secret},
                                {"@type": "type.googleapis.com/google.rpc.BadRequest",
                                 "fieldViolations": [{"field": "request_id", "description": secret},
                                                     {"field": secret}]}]}}
        http = FakeHttp([(400, {}, json.dumps(response).encode())])
        with self.assertRaises(n.NotificationError) as caught:
            n.deliver(event, HOOK, http, lambda seconds: self.fail("400 must not retry"))
        message = str(caught.exception)
        for allowed in ["HTTP 400", "INVALID_ARGUMENT", "API_KEY_INVALID", "field=requestId", "unknown field indicated"]:
            self.assertIn(allowed, message)
        for disallowed in [secret, HOOK, "SECRET_KEY", "SECRET_TOKEN", "https:"]:
            self.assertNotIn(disallowed, message)
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(http.calls[0][1], HOOK)

    def test_webhook_request_contains_only_copied_credentials_and_text(self):
        actual = result()
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        http = FakeHttp()
        n.deliver(event, HOOK, http, lambda seconds: None)
        method, url, headers, body = http.calls[0]
        self.assertEqual((method, url), ("POST", HOOK))
        self.assertEqual(headers, {"Content-Type": "application/json; charset=UTF-8"})
        self.assertEqual(json.loads(body), {"text": event["message"]})

    def test_error_diagnostics_ignore_arbitrary_or_malformed_values(self):
        for body in [b"SECRET_TOKEN", b"[]", b'{"error":null}',
                     b'{"error":{"status":"SECRET_TOKEN","message":"SECRET_TOKEN","details":[null,1,{}]}}',
                     b'{"error":{"status":[],"details":{}}}']:
            with self.subTest(body=body):
                self.assertEqual(n.chat_error_detail(body), "")
        self.assertEqual(n.chat_error_detail(b'{"status":"FAILED_PRECONDITION"}'), "FAILED_PRECONDITION")

    def test_malformed_or_wrong_space_acknowledgment_is_not_delivery(self):
        actual = result()
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        for body in [b"{}", b"not json", b'{"name":"spaces/OTHER/messages/id"}']:
            http = FakeHttp([(200, {}, body)] * 3)
            with self.subTest(body=body), self.assertRaises(n.NotificationError):
                n.deliver(event, HOOK, http, lambda seconds: None)
            self.assertEqual(len(http.calls), 3)

    def test_webhook_validation_rejects_wrong_hosts_paths_and_credentials(self):
        bad = [HOOK.replace("chat.googleapis.com", "evil.example"),
               HOOK.replace("chat.googleapis.com", "chat.googleapis.com.evil.example"),
               HOOK.replace("https:", "http:"), HOOK + "&token=duplicate",
               HOOK + "#fragment", HOOK.replace("/messages", "/spaces"),
               HOOK.replace("chat.googleapis.com", "user@chat.googleapis.com"),
               HOOK.replace("chat.googleapis.com", "chat.googleapis.com:444")]
        for url in bad:
            with self.subTest(url=url), self.assertRaises(n.NotificationError):
                n.webhook_url(url)

    def test_delivery_retries_are_bounded_and_redirects_not_followed(self):
        actual = result()
        event = n.build_event(n.classify(actual, "success"), None, actual, "123", 1, NOW, 0)
        http, sleeps = FakeHttp([(429, {}, b""), (503, {}, b""), (200, {}, ACK)]), []
        n.deliver(event, HOOK, http, sleeps.append)
        self.assertEqual(sleeps, [1, 2])
        self.assertEqual(len(http.calls), 3)
        self.assertEqual(len({request[1] for request in http.calls}), 1)
        http = FakeHttp([(302, {"Location": "https://evil.example"}, b"")])
        with self.assertRaises(n.NotificationError):
            n.deliver(event, HOOK, http, lambda seconds: None)
        self.assertEqual(len(http.calls), 1)

    def test_restore_drops_auth_on_storage_redirect(self):
        actual = n.classify(result(), "success")
        saved = {"version": 1, "repository": n.REPOSITORY, "domain": n.DOMAIN,
                 "workflow_id": n.WORKFLOW_ID, "observed": actual, "last_operation": "",
                 "pending": [], "dropped_events": 0, "checkpoint_at": n.stamp(NOW)}
        http = FakeHttp([json_response({"artifacts": [artifact()]}), json_response(run_metadata()),
                         (302, {"Location": "https://example.blob.core.windows.net/download?sig=storage"}, b""),
                         (200, {}, archive(saved))])
        restored, _ = n.GitHub("github-secret", "100", http).restore()
        self.assertEqual(restored, saved)
        self.assertIn("Authorization", http.calls[2][2])
        self.assertNotIn("Authorization", http.calls[3][2])

    def test_restore_rejects_untrusted_run_and_zip_paths(self):
        http = FakeHttp([json_response({"artifacts": [artifact()]}), json_response(run_metadata(workflow_id=999))])
        self.assertEqual(n.GitHub("secret", "100", http).restore(), (None, None))
        http = FakeHttp([json_response({"artifacts": [artifact()]}), json_response(run_metadata()),
                         (200, {}, archive({}, "../../state.json"))])
        with self.assertRaises(n.NotificationError):
            n.GitHub("secret", "100", http).restore()

    def test_search_limit_never_becomes_a_false_first_baseline(self):
        items = [artifact(number) for number in range(1, 22)]
        http = FakeHttp([json_response({"artifacts": items})] + [json_response(run_metadata(workflow_id=999))] * 20)
        with self.assertRaisesRegex(n.NotificationError, "search limit"):
            n.GitHub("secret", "100", http).restore()

    def test_truncated_listing_cannot_be_mistaken_for_first_baseline(self):
        http = FakeHttp([json_response({"total_count": 2, "artifacts": [artifact()]}),
                         json_response(run_metadata(workflow_id=999))])
        with self.assertRaisesRegex(n.NotificationError, "truncated"):
            n.GitHub("secret", "100", http).restore()

    def test_truncated_listing_can_restore_a_trusted_checkpoint_it_contains(self):
        saved = {"version": 1, "repository": n.REPOSITORY, "domain": n.DOMAIN,
                 "workflow_id": n.WORKFLOW_ID, "observed": n.classify(result(), "success"),
                 "last_operation": "", "pending": [], "dropped_events": 0,
                 "checkpoint_at": n.stamp(NOW)}
        http = FakeHttp([json_response({"total_count": 2, "artifacts": [artifact()]}),
                         json_response(run_metadata()), (200, {}, archive(saved))])
        self.assertEqual(n.GitHub("secret", "100", http).restore()[0], saved)

    def test_restore_rejects_secret_forwarding_redirect(self):
        http = FakeHttp([json_response({"artifacts": [artifact()]}), json_response(run_metadata()),
                         (302, {"Location": "https://evil.example/"}, b"")])
        with self.assertRaises(n.NotificationError):
            n.GitHub("secret", "100", http).restore()
        self.assertEqual(len(http.calls), 3)

    def test_cleanup_keeps_latest_two_and_does_not_delete_foreign_workflows(self):
        items = [artifact(number) for number in [1, 2, 3, 4]]
        http = FakeHttp([json_response({"artifacts": items}), json_response(run_metadata()),
                         json_response(run_metadata(workflow_id=999)), json_response(run_metadata()),
                         json_response(run_metadata()), (204, {}, b"")])
        self.assertEqual(n.GitHub("secret", "100", http).prune(), 1)
        self.assertEqual([call[1] for call in http.calls if call[0] == "DELETE"], [n.API + "/actions/artifacts/1"])


if __name__ == "__main__":
    unittest.main()
