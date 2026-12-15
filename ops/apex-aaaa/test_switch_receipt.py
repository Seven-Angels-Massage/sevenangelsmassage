"""Exercise receipt validation and alert text with real publication controller inputs."""
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import Mock, patch

import apex_switch as switch
import controller as dns
from switch_receipt import make_receipt, render_publication, validate_receipt

NOW = datetime(2026, 12, 12, 1, 2, 3, tzinfo=timezone.utc)
EVENT = (25, "closed", "2026-12-12T01:02:03Z", NOW)
NETLIFY = "75.2.60.5"
BUNNY_A = "84.17.46.51"
BUNNY_AAAA = "2400:52e0:1a00::1307:1"
OTHER = "104.21.65.87"


def receipt():
    previous = {provider: {"A": [NETLIFY, BUNNY_A, OTHER], "AAAA": [BUNNY_AAAA]}
                for provider in ("cloudflare", "desec")}
    targets = {provider: {"A": [NETLIFY, OTHER], "AAAA": []} for provider in previous}
    return make_receipt(targets, previous, 25, "closed", NOW, 3.5)


class ReceiptTests(unittest.TestCase):
    def test_complete_receipt_binds_exact_event_and_publishes_both_families(self):
        evidence = receipt()
        self.assertEqual(validate_receipt(evidence, EVENT, switch.VALIDATE),
                         {provider: {"A": tuple(sorted([NETLIFY, OTHER])), "AAAA": ()}
                          for provider in ("cloudflare", "desec")})
        self.assertEqual(evidence["changes"]["desec"]["A"]["removed"], [BUNNY_A])
        self.assertEqual(evidence["changes"]["desec"]["AAAA"]["removed"], [BUNNY_AAAA])
        self.assertEqual(evidence["changes"]["desec"]["AAAA"]["added"], [])

    def test_incomplete_or_wrong_event_receipt_cannot_report_success(self):
        for modify in (
            lambda r: r.pop("cloudflare"),
            lambda r: r["desec"].pop("AAAA"),
            lambda r: r["operation"].update(issue=4),
            lambda r: r["operation"].update(event_at="2026-12-11T00:00:00Z"),
            lambda r: r["operation"].update(api_verified_seconds=float("nan")),
            lambda r: r["desec"].update(A=[OTHER]),
            lambda r: r["changes"]["desec"]["A"].update(removed=[NETLIFY]),
            lambda r: r["changes"]["desec"]["A"].update(added=[BUNNY_A]),
        ):
            data = deepcopy(receipt())
            modify(data)
            with self.subTest(data=data), self.assertRaises(dns.ControllerError):
                validate_receipt(data, EVENT, switch.VALIDATE)

    def test_shared_format_distinguishes_affected_and_retained_records(self):
        for number, group in ((4, "Cloudflare-managed"), (25, "Bunny-managed"), (32, "Ordinary")):
            for state, heading in (("open", "🟢 START"), ("closed", "🟦 STOP")):
                data = receipt()
                data["operation"].update(issue=number, state=state)
                message = render_publication(data, "operational", 12.125, True, "https://example.test/run", NOW)
                notice = render_publication(data, "api", 3.5, False, "https://example.test/run", NOW)
                self.assertEqual(notice.count("deSEC API — Verified"), 1)
                for stage in ("pending","cloudflare","operational","full","warning","escalated","target_changed","superseded"):
                    followup = render_publication(data, stage, 12, True, "https://example.test/run", NOW)
                    self.assertNotIn("deSEC API — Verified", followup)
                    self.assertNotIn("Both API readbacks verified", followup)
                self.assertIn(heading + " — Operationally Verified", message)
                self.assertIn(f"Group: #{number} {group}", message)
                self.assertIn("Time: 2026-12-12 09:02:03 PHT", message)
                self.assertIn(f"deSEC A removed: {BUNNY_A}", message)
                self.assertIn(f"Cloudflare AAAA removed: {BUNNY_AAAA}", message)
                self.assertIn("Cloudflare AAAA switch target: Empty", message)
                self.assertIn("Within 15-second interim limit" if number == 32 else
                              "Within 30-second interim limit", message)

    def test_handoff_saves_only_verified_current_event_receipt(self):
        with TemporaryDirectory() as directory:
            target = Path(directory) / "receipt.json"
            env = {"APEX_SWITCH_TARGET_PATH": str(target), "GITHUB_RUN_ID": "123",
                   "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a" * 40}
            with (patch.dict(os.environ, env), patch.object(switch, "guard_workflow"),
                  patch.object(switch, "read_event", return_value=EVENT),
                  patch.object(switch, "gh_credentials", return_value=("test-only", "42")),
                  patch.object(switch, "Handoff") as handoff,
                  patch.object(switch.ordinary, "output") as output):
                invalid = receipt()
                invalid["operation"]["issue"] = 4
                handoff.return_value.wait.return_value = invalid
                switch.wait_publication_receipt()
                self.assertFalse(target.exists())
                output.assert_not_called()
                handoff.return_value.wait.return_value = receipt()
                switch.wait_publication_receipt()
                self.assertEqual(json.loads(target.read_text()), receipt())
                output.assert_called_once_with("receipt_ready", "true")

    def test_observer_chat_and_recursive_work_do_not_block_probe(self):
        """Execute the actual monitor with a blocked notification and simulated signed probes."""
        with TemporaryDirectory() as directory:
            path, summary = Path(directory) / "receipt.json", Path(directory) / "summary.md"
            path.write_text(json.dumps(receipt()))
            env = {"APEX_SWITCH_TARGET_PATH": str(path), "GITHUB_STEP_SUMMARY": str(summary),
                   "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                   "APEX_PUBLICATION_CHAT_ENABLED": "true", "GOOGLE_CHAT_WEBHOOK_URL": "test-only"}
            chat_started, full_probe = Event(), Event()
            messages = []

            def deliver(event, *_, **kwargs):
                messages.append(event["message"])
                chat_started.set()
                if not full_probe.wait(timeout=3):
                    raise AssertionError("Chat blocked operational observation")

            def authoritative(targets, *, report, full, cloudflare_only, background_sample):
                self.assertEqual(cloudflare_only, not full)
                self.assertEqual(background_sample, full)
                if full:
                    self.assertTrue(chat_started.wait(timeout=3))
                    full_probe.set()
                return True

            with (patch.dict(os.environ, env, clear=True),
                  patch.object(switch, "guard_workflow"),
                  patch.object(switch, "read_event", return_value=EVENT),
                  patch.object(switch, "read_issue", return_value=dns.MaintenanceState("closed", closed_at=EVENT[2])),
                  patch.object(switch.chat, "utcnow", return_value=NOW),
                  patch.object(switch.chat, "deliver", side_effect=deliver),
                  patch.object(switch.publication, "report_recursive") as recursive,
                  patch.object(switch.ipv4, "DeSECA") as ds4,
                  patch.object(switch.dns, "DeSEC") as ds6,
                  patch.object(switch, "desec_publication_timing") as timing,
                  patch.object(switch, "authoritative", side_effect=authoritative)):
                switch.monitor_publication()
            for probe in (ds4,ds6,timing):
                probe.assert_not_called()
            self.assertEqual(sum("deSEC API — Verified" in msg for msg in messages),1)
            self.assertEqual(recursive.call_count, 2)
            self.assertEqual(len(messages), 3)
            self.assertIn("STOP — Both APIs Verified", messages[0])
            self.assertIn("STOP — Cloudflare DNSSEC Verified", messages[1])
            self.assertIn("Full Authoritative Convergence", messages[2])
            self.assertIn("Full Authoritative Convergence", summary.read_text())

    def test_ordinary_notification_uses_only_verified_receipt_not_dns_probes(self):
        for state in ("open", "closed"):
            with self.subTest(state=state), TemporaryDirectory() as directory:
                data = receipt()
                data["operation"].update(issue=32, state=state)
                path, summary = Path(directory) / "receipt.json", Path(directory) / "summary.md"
                path.write_text(json.dumps(data))
                env = {"APEX_SWITCH_TARGET_PATH": str(path), "GITHUB_STEP_SUMMARY": str(summary),
                       "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                       "APEX_PUBLICATION_CHAT_ENABLED": "true", "GOOGLE_CHAT_WEBHOOK_URL": "test-only"}
                event = (32, state, EVENT[2] if state == "closed" else None, NOW)
                with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
                      patch.object(switch, "read_event", return_value=event),
                      patch.object(switch, "publication_event_current", return_value=True),
                      patch.object(switch, "authoritative") as authoritative,
                      patch.object(switch, "watch") as watch,
                      patch.object(switch, "desec_publication_timing") as timing,
                      patch.object(switch, "publication_api_target_status") as api,
                      patch.object(switch.publication, "report_recursive") as recursive,
                      patch.object(switch.chat, "deliver") as deliver):
                    switch.monitor_publication()
                for probe in (authoritative, watch, timing, api, recursive):
                    probe.assert_not_called()
                deliver.assert_called_once()
                message = deliver.call_args.args[0]["message"]
                self.assertIn(("START" if state == "open" else "STOP") + " — Both APIs Verified", message)
                self.assertIn("Elapsed: 3.500 seconds from issue event", message)
                self.assertNotIn("Operationally Verified", message)
                self.assertIn("independent DNSSEC monitoring remains active", message)
                self.assertIn("Both APIs Verified", summary.read_text())

    def test_superseded_receipt_cannot_send_api_success_or_probe(self):
        with TemporaryDirectory() as directory:
            path, summary = Path(directory) / "receipt.json", Path(directory) / "summary.md"
            path.write_text(json.dumps(receipt()))
            env = {"APEX_SWITCH_TARGET_PATH": str(path), "GITHUB_STEP_SUMMARY": str(summary),
                   "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                   "APEX_PUBLICATION_CHAT_ENABLED": "true", "GOOGLE_CHAT_WEBHOOK_URL": "test-only"}
            with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
                  patch.object(switch, "read_event", return_value=EVENT),
                  patch.object(switch, "publication_event_current", return_value=False),
                  patch.object(switch, "watch") as watch,
                  patch.object(switch, "desec_publication_timing") as timing,
                  patch.object(switch.chat, "deliver") as deliver):
                switch.monitor_publication()
            watch.assert_not_called()
            timing.assert_not_called()
            deliver.assert_not_called()
            self.assertIn("Switch Superseded", summary.read_text())
            self.assertNotIn("Both APIs Verified", summary.read_text())

    def test_api_target_recheck_read_only_matches_or_detects_drift(self):
        targets = validate_receipt(receipt(), EVENT, switch.VALIDATE)
        cf = Mock()
        cf.list_name.return_value = [
            {"id": f"{i:032x}", "type": "A", "name": dns.DOMAIN,
             "content": ip, "ttl": 900, "proxied": False}
            for i, ip in enumerate(targets["cloudflare"]["A"])]
        self.assertEqual(switch.publication_api_target_status(targets, cf), "current")
        cf.list_name.return_value = [r for r in cf.list_name.return_value if r["content"]!=OTHER]
        self.assertEqual(switch.publication_api_target_status(targets, cf), "changed")
        cf.list_name.side_effect = dns.ControllerError("read unavailable")
        self.assertEqual(switch.publication_api_target_status(targets, cf), "unknown")
        cf.request.assert_not_called()

    def test_target_changed_alert_does_not_claim_publication_or_recovery(self):
        message = render_publication(receipt(), "target_changed", 60.0, False, "https://example.test/run", NOW)
        self.assertIn("Publication Target Changed", message)
        self.assertIn("current publication is unverified", message)
        self.assertNotIn("Persistent DNS Inconsistency", message)
        self.assertNotIn("Operationally Verified", message)
