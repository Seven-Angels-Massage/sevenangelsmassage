import unittest
from unittest.mock import Mock

from publication_watch import BackgroundSample, watch
from provider_settlement import readback_matches


class PublicationWatchTests(unittest.TestCase):
    def run_watch(self, probe, current=lambda: True, elapsed=0, target_status=None, fast_until=None, foreground_stage="operational"):
        now = 0
        reports = []

        def wait(delay):
            nonlocal now
            self.assertGreater(delay, 0)
            now += delay

        result = watch(lambda *, full: probe(now + elapsed, full), current,
                       lambda *args: reports.append(args), elapsed=elapsed, clock=lambda: now, wait=wait, target_status=target_status, fast_until=fast_until, foreground_stage=foreground_stage)
        return result, reports

    def test_fast_poll_captures_operational_publication_before_ten_seconds(self):
        for interim in (15, 30):
            self.assertEqual(self.run_watch(lambda elapsed, full: elapsed >= 6, fast_until=interim),
                             ("full", [("pending", 0, False), ("operational", 6, True), ("full", 6, True)]))
            result, reports = self.run_watch(lambda *_: False, fast_until=interim)
            self.assertEqual((result, reports[-2:]),
                             ("escalated", [("warning", 60, False), ("escalated", 300, False)]))

    def test_pending_warns_once_at_60_and_escalates_once_at_300(self):
        self.assertEqual(self.run_watch(lambda *_: False),
                         ("escalated", [("pending", 0, False), ("warning", 60, False), ("escalated", 300, False)]))

    def test_ns2_lag_does_not_delay_first_operational_measurement(self):
        result, reports = self.run_watch(lambda elapsed, full: elapsed >= (80 if full else 20))
        self.assertEqual(result, "full")
        self.assertEqual(reports, [("pending", 0, False), ("operational", 20, True), ("warning", 60, True), ("full", 80, True)])

    def test_cloudflare_completes_before_both_desec_authorities(self):
        def probe(elapsed, full):
            return BackgroundSample(elapsed >= 120, elapsed >= 80) if full else elapsed >= 2
        result, reports = self.run_watch(probe, fast_until=30, foreground_stage="cloudflare")
        self.assertEqual(result, "full")
        self.assertEqual(reports[:2], [("pending", 0, False), ("cloudflare", 2, True)])
        self.assertEqual(reports[2:], [("warning", 60, True), ("operational", 80, True), ("full", 120, True)])

    def test_runner_starting_after_deadline_emits_only_escalation(self):
        self.assertEqual(self.run_watch(lambda *_: False, elapsed=311),
                         ("escalated", [("escalated", 311, False)]))

    def test_inflight_probe_cannot_alert_for_replaced_event(self):
        current = Mock(side_effect=(True, False))
        self.assertEqual(self.run_watch(lambda *_: True, current),
                         ("superseded", [("superseded", 0, False)]))

    def test_ambiguous_provider_response_can_settle_late_without_a_write(self):
        read = Mock(side_effect=[OSError(), "previous", "target"])
        wait = Mock()
        self.assertTrue(readback_matches(read, lambda value: value == "target",
                                        uncertain=True, read_error=OSError, wait=wait))
        self.assertEqual(read.call_count, 3)
        self.assertEqual([call.args[0] for call in wait.call_args_list], [1, 2])
        read = Mock(return_value="previous")
        self.assertFalse(readback_matches(read, lambda value: value == "target",
                                         uncertain=True, read_error=OSError, wait=Mock()))
        self.assertEqual(read.call_count, 3)

    def test_successful_readback_never_invokes_exceptional_priority_guard(self):
        read, wait, guard = Mock(return_value="target"), Mock(), Mock()
        self.assertTrue(readback_matches(read, lambda value: value == "target",
            uncertain=False, read_error=OSError, wait=wait, before_retry=guard))
        guard.assert_not_called()
        wait.assert_not_called()

    def test_uncertain_matching_readback_is_guarded_on_both_sides(self):
        read, wait, guard = Mock(return_value="target"), Mock(), Mock()
        self.assertTrue(readback_matches(read, lambda value: value == "target",
            uncertain=True, read_error=OSError, wait=wait, before_retry=guard))
        self.assertEqual(guard.call_count, 2)
        wait.assert_not_called()

    def test_superseded_ambiguous_readback_yields_before_first_read(self):
        read, wait = Mock(return_value="target"), Mock()
        guard = Mock(side_effect=OSError("STOP pending"))
        with self.assertRaisesRegex(OSError, "STOP pending"):
            readback_matches(read, lambda value: value == "target",
                uncertain=True, read_error=OSError, wait=wait, before_retry=guard)
        read.assert_not_called()
        wait.assert_not_called()

    def test_stop_during_matching_readback_prevents_stale_success(self):
        read, wait = Mock(return_value="target"), Mock()
        guard = Mock(side_effect=[None, OSError("STOP pending")])
        with self.assertRaisesRegex(OSError, "STOP pending"):
            readback_matches(read, lambda value: value == "target",
                uncertain=True, read_error=OSError, wait=wait, before_retry=guard)
        read.assert_called_once()
        wait.assert_not_called()

    def test_stop_during_backoff_prevents_next_provider_read(self):
        read, wait = Mock(return_value="previous"), Mock()
        guard = Mock(side_effect=[None, None, RuntimeError("STOP pending")])
        with self.assertRaisesRegex(RuntimeError, "STOP pending"):
            readback_matches(read, lambda value: value == "target",
                uncertain=True, read_error=OSError, wait=wait, before_retry=guard)
        read.assert_called_once()
        wait.assert_called_once_with(1)

    def test_immediate_convergence_has_no_pending_alert(self):
        self.assertEqual(self.run_watch(lambda *_: True, elapsed=5),
                         ("full", [("operational", 5, True), ("full", 5, True)]))

    def test_late_runner_after_warning_threshold_does_not_send_pending(self):
        result, reports = self.run_watch(lambda *_: False, elapsed=95)
        self.assertEqual(result, "escalated")
        self.assertEqual(reports, [("warning", 95, False), ("escalated", 300, False)])

    def test_changed_api_target_does_not_escalate_obsolete_receipt(self):
        status = Mock(side_effect=["current", "changed"])
        self.assertEqual(self.run_watch(lambda *_: False, target_status=status),
                         ("target_changed", [("pending", 0, False), ("target_changed", 60, False)]))
        self.assertEqual(status.call_count, 2)

    def test_unknown_api_target_cannot_silence_delay_alert(self):
        status = Mock(return_value="unknown")
        self.assertEqual(self.run_watch(lambda *_: False, target_status=status),
                         ("escalated", [("pending", 0, False), ("warning", 60, False), ("escalated", 300, False)]))
        self.assertEqual(status.call_count, 3)

    def test_immediate_publication_does_not_check_api_again(self):
        status = Mock()
        self.assertEqual(self.run_watch(lambda *_: True, target_status=status),
                         ("full", [("operational", 0, True), ("full", 0, True)]))
        status.assert_not_called()

    def test_issue_superseded_during_api_recheck(self):
        status = Mock(return_value="changed")
        current = Mock(side_effect=[True, True, False])
        self.assertEqual(self.run_watch(lambda *_: False, current, target_status=status),
                         ("superseded", [("superseded", 0, False)]))


class DomainPublicationTimingTests(unittest.TestCase):
    def test_domain_timestamp_is_read_only_and_not_settlement_proof(self):
        import apex_switch as switch
        import controller as dns
        api = Mock()
        api.request.return_value = {"name": dns.DOMAIN,
            "published": "2026-12-12T00:00:00.123456Z", "touched": "2026-12-12T00:00:01Z"}
        result = switch.desec_publication_timing(api, switch.chat.utcnow)
        self.assertEqual(result["status"], "observed")
        self.assertIn("not proof", result["scope"])
        self.assertIn(".123456", result["published"])
        api.request.assert_called_once_with("GET", dns.API_DOMAIN)

    def test_inconsistent_or_missing_timestamp_cannot_claim_publication(self):
        import apex_switch as switch
        import controller as dns
        api = Mock()
        for value in ({"name": dns.DOMAIN, "published": "2026-12-12T00:00:02Z",
                       "touched": "2026-12-12T00:00:01Z"}, {"name": dns.DOMAIN},
                      {"name": "other.example", "published": "2026-12-12T00:00:00Z"}):
            api.request.return_value = value
            self.assertEqual(switch.desec_publication_timing(api, switch.chat.utcnow)["status"], "unavailable")
