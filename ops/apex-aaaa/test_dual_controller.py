"""Stateful dual-provider policy and direct-query regression tests; no live writes."""
import ipaddress
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import Mock, patch, ANY

import dns.flags
import dns.message
import dns.name
import dns.rrset
import dns.exception
import requests
import controller as c
import dual_controller as d
import chat_notify as n
import reconcile_state as m

V6 = ("2606:4700:3034::6815:4157", "2606:4700:3035::ac43:bdb3")
OLD = ("2606:4700:3034::6815:1",)
ORDINARY = "2620:fe::fe"
NETS = (ipaddress.ip_network("2606:4700::/32"),)
GOOD = c.Probe("healthy", V6)
DOWN = c.Probe("down")
EMPTY = c.Probe("nodata")
OPEN = c.MaintenanceState("open")
CLOSED = c.MaintenanceState("closed")
ENV = {"APEX_AAAA_DUAL_MODE": "enabled", "EXCLUSIVE_APEX_AAAA_OWNER": "true"}
NOW = datetime(2026, 11, 29, 20, 0, tzinfo=timezone.utc)
ENDPOINTS = {h: tuple(sorted(c.BOOTSTRAP[h])) for h in c.CF_NS}


def cfstate(values=V6, ready=True, baseline=()):
    return d.CFState(tuple(d.CFRecord(f"{i:032x}", v, 900, False)
                           for i, v in enumerate(values, 1)), ready, baseline)


def sample(source=GOOD, soa="healthy", roots=()):
    return d.Sample((source, source), (soa, soa), roots)


def checkpoint(source=V6, cf=V6, ds=V6, age=0, control="open"):
    state = m.empty()
    state.update(source=None if source is None else list(source), control=control,
                 providers={"cloudflare": None if cf is None else list(cf),
                            "desec": None if ds is None else list(ds)},
                 baseline=[], desec_managed=None if ds is None else list(ds), known_desec=list(ds or ()))
    m.remember_endpoints(state, ENDPOINTS, NOW - timedelta(minutes=age))
    return state


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.cf = Mock()
        self.cf.snapshot.return_value = cfstate()
        self.cf.apex_snapshot.return_value = cfstate()
        self.cf.replace.return_value = False
        self.ds = Mock()
        self.ds.minimum_ttl.return_value = 900
        self.ds.snapshot.return_value = c.Snapshot(V6, 900)
        self.reader = Mock(return_value=OPEN)
        self.invalidate = Mock()

    def run_case(self, observation=None, *, saved=None, trusted=True, apply=True, env=ENV,
                 maintenance_only=False, state_error=False, restore_ownership=None, now=NOW):
        with patch.object(c, "discover", return_value=(ENDPOINTS, trusted)) as discovery, \
             patch.object(d, "https_ok", return_value=True), \
             patch.object(d, "sample", return_value=observation or sample()) as probe, \
             patch.object(d.time, "sleep") as sleep:
            result = d.run(apply, env, cf_api=self.cf, ds_api=self.ds, maintenance_reader=self.reader,
                           saved=saved, invalidate=self.invalidate, now=now,
                           maintenance_only=maintenance_only, state_error=state_error,
                           restore_ownership=restore_ownership)
            self.assertTrue(all(call.kwargs.get("include_desec") is False for call in discovery.call_args_list))
            return result, probe.call_count, sleep.call_count

    def assert_no_api(self):
        self.cf.snapshot.assert_not_called()
        self.cf.replace.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.ds.minimum_ttl.assert_not_called()
        self.ds.replace.assert_not_called()

    def setup_update(self):
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        before, after = c.Snapshot(OLD, 900), c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, after]

    def setup_withdraw(self):
        self.cf.replace.return_value = True
        before = c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, None]

    def test_unchanged_uses_one_source_observation_and_one_apex_read(self):
        result, rounds, waits = self.run_case(saved=checkpoint())
        self.assertTrue(result["fast_path"])
        self.assertEqual((rounds, waits), (1, 0))
        self.assertFalse(result["api_verified"])
        self.assertTrue(result["destinations_verified"])
        self.assert_no_api()
        self.cf.apex_snapshot.assert_called_once()
        self.invalidate.assert_not_called()
        self.assertNotIn("checkpoint", result)
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ACTIVE")
        event = n.build_event(state, None, result, "123", 1, NOW, 0)
        self.assertIn("Last successful API operation (no current API call)", event["message"])

    def test_previous_source_checkpoint_reconfirms_dedicated_source_without_writes(self):
        old = checkpoint()
        old["source_owner"] = "www." + c.DOMAIN
        result, rounds, waits = self.run_case(saved=old)
        self.assertEqual(result["source_query"], "cloudflare." + c.DOMAIN)
        self.assertFalse(result["fast_path"])
        self.assertEqual((rounds, waits), (4, 3))
        self.assertTrue(result["destinations_verified"])
        self.assertEqual(result["checkpoint"]["source_owner"], d.SOURCE)
        self.assertEqual(result["checkpoint"]["source"], list(V6))
        self.assert_no_api()
        self.invalidate.assert_not_called()

    def test_healthy_refreshes_only_old_endpoint_timestamp(self):
        result, rounds, waits = self.run_case(saved=checkpoint(age=6))
        self.assertEqual((rounds, waits), (1, 0))
        self.assertEqual(result["checkpoint"]["endpoints_verified_at"], n.stamp(NOW))
        self.assert_no_api()
        self.invalidate.assert_not_called()

    def test_missing_checkpoint_bootstraps_from_current_api_state(self):
        result, rounds, waits = self.run_case()
        self.assertEqual((rounds, waits), (4, 3))
        self.invalidate.assert_called_once()
        self.cf.snapshot.assert_called_once()
        self.ds.snapshot.assert_called()
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": list(V6), "desec": list(V6)})
        self.assertEqual(n.classify(result, "success")["status"], "ACTIVE")

    def test_state_read_error_holds_even_with_valid_source(self):
        result, _, _ = self.run_case(saved=checkpoint(), state_error=True)
        self.assertEqual(result["notification_reason"], "DUAL_STATE_HOLD")
        self.assert_no_api()
        self.invalidate.assert_not_called()
        self.assertNotIn("checkpoint", result)

    def test_invalidation_failure_prevents_both_writes(self):
        self.invalidate.side_effect = n.NotificationError("failed")
        result, _, _ = self.run_case(saved=checkpoint(source=OLD, cf=OLD, ds=OLD))
        self.assertEqual(result["notification_reason"], "DUAL_STATE_HOLD")
        self.assert_no_api()
        self.assertNotIn("checkpoint", result)

    def test_changed_source_updates_both_from_single_decision(self):
        self.setup_update()
        result, rounds, waits = self.run_case(saved=checkpoint(source=OLD, cf=OLD, ds=OLD))
        self.assertEqual((rounds, waits), (4, 3))
        self.invalidate.assert_called_once()
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6, guard=ANY)
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertTrue(result["api_verified"])
        self.assertEqual(result["checkpoint"]["source"], list(V6))
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": list(V6), "desec": list(V6)})
        self.assertEqual(n.display_metadata(result, n.classify(result, "success"))["provider_changes"],
                         {"cloudflare": "sync", "desec": "sync"})

    def test_cloudflare_api_failure_does_not_block_desec(self):
        self.setup_update()
        self.cf.snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        result, _, _ = self.run_case(saved=checkpoint(source=OLD, cf=OLD, ds=OLD))
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertEqual(result["decision"]["action"], "sync")
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": None, "desec": list(V6)})
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ERROR")
        event = n.build_event(state, None, result, "123", 1, NOW, 0)
        self.assertIn("cloudflare.sevenangelsmassage.com source: CONFIRMED (2 IPv6 addresses)", event["message"])
        legacy = n.build_event(state, None, {**result, "source_query": n.LEGACY_MANAGED_SOURCE}, "123", 1, NOW, 0)
        self.assertIn("www.sevenangelsmassage.com source: CONFIRMED (2 IPv6 addresses)", legacy["message"])
        self.assertIn("Cloudflare: Cloudflare API HTTP 503", event["message"])
        self.assertIn("deSEC API change: AAAA updated", event["message"])

    def test_desec_api_failure_does_not_block_cloudflare(self):
        self.setup_update()
        self.ds.minimum_ttl.side_effect = c.ApiError("deSEC API returned HTTP 502; stopping")
        result, _, _ = self.run_case(saved=checkpoint(source=OLD, cf=OLD, ds=OLD))
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6, guard=ANY)
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": list(V6), "desec": None})
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ERROR")
        self.assertEqual(state["providers"], {"cloudflare": "CF_VERIFIED", "desec": "DESEC_API_HTTP_502"})

    def test_both_apis_fail_and_keep_outstanding_state(self):
        self.cf.snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        self.ds.minimum_ttl.side_effect = c.ApiError("deSEC API returned HTTP 502; stopping")
        result, _, _ = self.run_case(saved=checkpoint(source=OLD, cf=OLD, ds=OLD))
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": None, "desec": None})
        self.assertEqual(result["decision"]["records"], list(V6))
        self.assertEqual(n.classify(result, "success")["status"], "ERROR")
        self.assertFalse(result["changed"])

    def test_only_pending_provider_reconciles_using_fresh_current_source(self):
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        result, rounds, waits = self.run_case(saved=checkpoint(cf=None))
        self.assertEqual((rounds, waits), (1, 0))
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6, guard=ANY)
        self.ds.snapshot.assert_not_called()
        self.ds.minimum_ttl.assert_not_called()
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": list(V6), "desec": list(V6)})
        self.assertEqual(n.classify(result, "success")["status"], "ACTIVE")

    def test_confirmed_nodata_withdraws_both_without_root_check(self):
        self.setup_withdraw()
        result, rounds, waits = self.run_case(sample(EMPTY), saved=checkpoint())
        self.assertEqual((rounds, waits), (4, 3))
        self.cf.replace.assert_called_once_with(cfstate(), (), guard=ANY)
        self.ds.replace.assert_called_once_with((), 900)
        self.assertEqual(result["checkpoint"]["source"], [])
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": [], "desec": []})
        self.assertEqual(n.classify(result, "success")["status"], "AUTO_WITHDRAWN")

    def test_repeated_nodata_no_management_calls(self):
        self.cf.apex_snapshot.return_value = cfstate(())
        result, _, _ = self.run_case(sample(EMPTY), saved=checkpoint(source=(), cf=(), ds=()))
        self.assert_no_api()
        self.invalidate.assert_not_called()
        self.assertEqual(n.classify(result, "success")["status"], "AUTO_WITHDRAWN")

    def test_confirmed_outage_withdraws_desec_and_retains_cloudflare(self):
        self.setup_withdraw()
        result, rounds, waits = self.run_case(sample(DOWN, "down", ("healthy", "down")), saved=checkpoint())
        self.assertEqual((rounds, waits), (4, 3))
        self.cf.snapshot.assert_not_called()
        self.ds.replace.assert_called_once_with((), 900)
        self.assertEqual(result["notification_reason"], "DUAL_DNS_DOWN")
        self.assertEqual(result["checkpoint"]["providers"], {"cloudflare": list(V6), "desec": []})
        self.assertEqual(n.classify(result, "success")["status"], "AUTO_WITHDRAWN")

    def test_root_control_failure_holds(self):
        result, _, _ = self.run_case(sample(DOWN, "down", ("down", "unknown")), saved=checkpoint())
        self.assertEqual(result["decision"]["action"], "hold")
        self.assert_no_api()

    def test_soa_alive_or_unknown_prevents_outage(self):
        for soa in ("healthy", "unknown"):
            with self.subTest(soa=soa):
                result, _, _ = self.run_case(sample(DOWN, soa), saved=checkpoint())
                self.assertEqual(result["decision"]["action"], "hold")
        self.assert_no_api()

    def test_quorum_failure_fresh_saved_endpoints_can_confirm_outage(self):
        self.setup_withdraw()
        result, rounds, waits = self.run_case(sample(DOWN, "down", ("healthy", "healthy")), saved=checkpoint(age=5), trusted=False)
        self.assertEqual((rounds, waits), (4, 3))
        self.assertTrue(result["recent_fallback_used"])
        self.assertFalse(result["trusted_bootstrap"])
        self.assertEqual(result["notification_reason"], "DUAL_DNS_DOWN")
        self.cf.snapshot.assert_not_called()
        self.ds.replace.assert_called_once_with((), 900)

    def test_stale_or_absent_fallback_cannot_authorize_outage(self):
        for saved in (None, checkpoint(age=16)):
            result, rounds, waits = self.run_case(sample(DOWN, "down", ("healthy", "healthy")), saved=saved, trusted=False)
            self.assertEqual((rounds, waits), (1, 3))
            self.assertEqual(result["notification_reason"], "DUAL_DISCOVERY_HOLD")
        self.assert_no_api()

    def test_failed_quorum_healthy_or_nodata_fallback_never_changes_records(self):
        for source in (GOOD, EMPTY):
            result, rounds, waits = self.run_case(sample(source), saved=checkpoint(), trusted=False)
            self.assertEqual((rounds, waits), (4, 3))
            self.assertEqual(result["notification_reason"], "DUAL_DISCOVERY_HOLD")
        self.assert_no_api()

    def test_early_discovery_recovery_stops_retries(self):
        with patch.object(c, "discover", side_effect=[(ENDPOINTS, False), (ENDPOINTS, True)]) as discover, \
             patch.object(d, "sample", return_value=sample()), patch.object(d.time, "sleep") as sleep:
            result = d.run(True, ENV, cf_api=self.cf, ds_api=self.ds, maintenance_reader=self.reader,
                           saved=checkpoint(), invalidate=self.invalidate, now=NOW)
            self.assertEqual(result["discovery_attempts"], 2)
            self.assertEqual(discover.call_count, 2)
            self.assertEqual(sleep.call_count, 1)
            self.assertTrue(result["fast_path"])
            self.assert_no_api()

    def test_fallback_checks_any_new_valid_candidate(self):
        extra = "162.159.38.158"
        diag = {c.CF_NS[0]: {"resolvers": [{"detail": "ok", "addresses": [extra]}]}}
        candidates = d.fallback_candidates(ENDPOINTS, diag)
        self.assertIn(extra, candidates[c.CF_NS[0]])
        self.assertTrue(set(ENDPOINTS[c.CF_NS[0]]) <= set(candidates[c.CF_NS[0]]))

    def test_stop_forces_first_withdrawal_and_stays_silent_until_start(self):
        self.reader.return_value = CLOSED
        self.setup_withdraw()
        self.cf.snapshot.side_effect = AssertionError("STOP must not depend on the managed source configuration")
        result, rounds, _ = self.run_case(saved=checkpoint(), maintenance_only=True)
        self.assertEqual(rounds, 0)
        self.cf.replace.assert_called_once_with(cfstate(), (), guard=ANY, stop=True)
        self.ds.replace.assert_called_once_with((), 900)
        self.assertEqual(n.classify(result, "success")["status"], "STOPPED")
        self.cf.reset_mock()
        self.ds.reset_mock()
        self.cf.apex_snapshot.return_value = cfstate(())
        stopped, rounds, _ = self.run_case(saved=result["checkpoint"])
        self.assertEqual(rounds, 0)
        self.assertEqual(n.classify(stopped, "success")["status"], "STOPPED")
        self.assert_no_api()

    def test_ordinary_add_and_delete_leave_managed_state_and_chat_unchanged(self):
        combined = tuple(sorted((*V6, ORDINARY)))
        self.cf.apex_snapshot.return_value = cfstate(baseline=(ORDINARY,))
        self.ds.snapshot.side_effect = [c.Snapshot(V6, 900)] * 2 + [c.Snapshot(combined, 900)]
        added, _, _ = self.run_case(saved=checkpoint())
        self.ds.replace.assert_called_once_with(combined, 900)
        self.cf.replace.assert_not_called()
        self.assertFalse(added["providers"]["desec"]["changed"])
        self.assertEqual(added["decision"]["records"], list(V6))
        self.assertEqual(added["checkpoint"]["desec_managed"], list(V6))
        self.cf.apex_snapshot.return_value = cfstate()
        self.ds.replace.reset_mock()
        self.ds.snapshot.side_effect = [c.Snapshot(combined, 900)] * 2 + [c.Snapshot(V6, 900)]
        removed, _, _ = self.run_case(saved=added["checkpoint"])
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertEqual(removed["checkpoint"]["baseline"], [])
        self.assertFalse(removed["providers"]["desec"]["changed"])

    def test_stop_withdraws_only_tagged_records(self):
        self.reader.return_value = CLOSED
        self.cf.apex_snapshot.return_value = self.cf.snapshot.return_value = cfstate(baseline=(ORDINARY,))
        self.cf.replace.return_value = True
        combined = c.Snapshot(tuple(sorted((*V6, ORDINARY))), 900)
        self.ds.snapshot.side_effect = [combined, combined, c.Snapshot((ORDINARY,), 900)]
        result, rounds, _ = self.run_case(saved=checkpoint(), maintenance_only=True)
        self.assertEqual(rounds, 0)
        self.cf.replace.assert_called_once_with(cfstate(baseline=(ORDINARY,)), (), guard=ANY, stop=True)
        self.ds.replace.assert_called_once_with((ORDINARY,), 900)
        self.assertEqual(n.classify(result, "success")["status"], "STOPPED")
        self.assertEqual(result["checkpoint"]["desec_managed"], [])

    def test_ordinary_change_can_mirror_during_managed_hold(self):
        self.cf.apex_snapshot.return_value = cfstate(baseline=(ORDINARY,))
        combined = tuple(sorted((*V6, ORDINARY)))
        self.ds.snapshot.side_effect = [c.Snapshot(V6, 900)] * 2 + [c.Snapshot(combined, 900)]
        result, _, _ = self.run_case(sample(c.Probe("unknown")), saved=checkpoint())
        self.assertEqual(result["decision"]["action"], "hold")
        self.ds.replace.assert_called_once_with(combined, 900)
        self.cf.replace.assert_not_called()

    def test_unknown_desec_aaa_record_is_held(self):
        self.cf.apex_snapshot.return_value = cfstate(baseline=(ORDINARY,))
        self.ds.snapshot.return_value = c.Snapshot(("2600::123",), 900)
        result, _, _ = self.run_case(saved=checkpoint())
        self.assertEqual(result["providers"]["desec"]["code"], "DESEC_AAAA_UNMANAGED_ADDRESSES")
        self.ds.replace.assert_not_called()

    def test_independent_ownership_proof_recovers_lost_checkpoint(self):
        retired = "2400:52e0:1500::500:1"
        self.cf.apex_snapshot.return_value = cfstate(baseline=(ORDINARY,))
        before = c.Snapshot(tuple(sorted((*V6, retired))), 900)
        desired = tuple(sorted((*V6, ORDINARY)))
        self.ds.snapshot.side_effect = [before, before, c.Snapshot(desired, 900)]
        restored = Mock(return_value=(retired,))
        result, _, _ = self.run_case(saved=checkpoint(), restore_ownership=restored)
        self.assertEqual(result["recovered_desec_ownership"], [retired])
        self.ds.replace.assert_called_once_with(desired, 900)
        restored.assert_called_once_with()
        self.assertTrue(result["providers"]["desec"]["verified"])

    def test_incident_recovery_is_exact_and_time_limited(self):
        retired = tuple(sorted(d.RETIRED_BUNNY_AAAA_RECOVERY))
        self.cf.apex_snapshot.return_value = cfstate(baseline=(ORDINARY,))
        desired = tuple(sorted((*V6, ORDINARY)))
        before = c.Snapshot(tuple(sorted((*V6, *retired))), 900)
        self.ds.snapshot.side_effect = [before, before, c.Snapshot(desired, 900)]
        result, _, _ = self.run_case(saved=checkpoint(), now=d.RECOVERY_START + timedelta(minutes=5))
        self.assertEqual(result["recovered_desec_ownership"], list(retired))
        self.ds.replace.assert_called_once_with(desired, 900)

        self.ds.replace.reset_mock()
        self.ds.snapshot.side_effect = None
        self.ds.snapshot.return_value = before
        result, _, _ = self.run_case(saved=checkpoint(), now=d.RECOVERY_END)
        self.assertEqual(result["providers"]["desec"]["code"], "DESEC_AAAA_UNMANAGED_ADDRESSES")
        self.ds.replace.assert_not_called()

        stranger = "2400:52e0:1500::999:1"
        self.ds.snapshot.return_value = c.Snapshot(tuple(sorted((*before.records, stranger))), 900)
        result, _, _ = self.run_case(saved=checkpoint(), now=d.RECOVERY_START + timedelta(minutes=5))
        self.assertEqual(result["unrecognized_desec_addresses"], [stranger])
        self.ds.replace.assert_not_called()

    def test_ownership_lookup_failure_preserves_unknown_desec_addresses(self):
        stranger = "2400:52e0:1500::999:1"
        self.cf.apex_snapshot.return_value = cfstate(baseline=(ORDINARY,))
        self.ds.snapshot.return_value = c.Snapshot((stranger,), 900)
        unavailable = Mock(side_effect=n.NotificationError("Artifact unavailable"))
        result, _, _ = self.run_case(saved=checkpoint(), restore_ownership=unavailable)
        self.assertEqual(result["unrecognized_desec_addresses"], [stranger])
        self.ds.replace.assert_not_called()

    def test_ordinary_edit_during_write_is_detected(self):
        self.cf.apex_snapshot.side_effect = [cfstate(baseline=(ORDINARY,)), cfstate()]
        result, _, _ = self.run_case(saved=checkpoint())
        self.ds.replace.assert_not_called()
        self.assertEqual(result["providers"]["desec"]["code"], "DESEC_RETAINED")

    def test_legacy_managed_rows_require_exact_tag_before_migration(self):
        old = checkpoint()
        for field in ("baseline", "desec_managed", "known_desec"):
            old.pop(field)
        self.cf.apex_snapshot.return_value = cfstate((), baseline=V6)
        result, _, _ = self.run_case(saved=old)
        self.assertEqual(result["notification_reason"], "DUAL_AAAA_OWNERSHIP_HOLD")
        self.assert_no_api()
        self.invalidate.assert_not_called()
        self.cf.apex_snapshot.return_value = cfstate()
        migrated, _, _ = self.run_case(saved=old)
        self.assertEqual(migrated["checkpoint"]["baseline"], [])
        self.assertEqual(migrated["checkpoint"]["desec_managed"], list(V6))
        self.assert_no_api()

    def test_reopening_restores_both_from_fresh_source(self):
        self.cf.snapshot.return_value = cfstate(())
        self.cf.replace.return_value = True
        self.ds.snapshot.side_effect = [None, None, c.Snapshot(V6, 900)]
        result, _, _ = self.run_case(saved=checkpoint(cf=(), ds=(), control="closed"))
        self.cf.replace.assert_called_once_with(cfstate(()), V6, guard=ANY)
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertEqual(n.classify(result, "success")["status"], "ACTIVE")

    def test_config_guard_remains_and_disabled_mode_does_not_write(self):
        self.cf.snapshot.return_value = cfstate((), ready=False)
        result, _, _ = self.run_case(saved=checkpoint(cf=None))
        self.assertEqual(result["providers"]["cloudflare"]["code"], "CF_CONFIG_GUARD")
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_not_called()
        result, rounds, _ = self.run_case(saved=checkpoint(), env={})
        self.assertEqual(rounds, 0)
        self.assertEqual(result["notification_reason"], "DUAL_CONTROL_HOLD")

    def test_preview_only_checks_credentials_and_never_mutates_checkpoint_or_records(self):
        result, _, _ = self.run_case(saved=checkpoint(), apply=False)
        self.assertEqual(result["mode"], "observe")
        self.cf.snapshot.assert_called_once()
        self.ds.snapshot.assert_called_once()
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_not_called()
        self.invalidate.assert_not_called()
        self.assertNotIn("checkpoint", result)


class DirectQueryTests(unittest.TestCase):
    def response(self, query, *, authoritative=True):
        reply = dns.message.make_response(query)
        if authoritative:
            reply.flags |= dns.flags.AA
        rr = dns.rrset.from_text(query.question[0].name, 900, "IN", "SOA",
                                  "a.example. b.example. 1 60 60 3600 60")
        reply.answer.append(rr)
        return reply

    def test_soa_is_direct_nonrecursive_authoritative_and_exact_name(self):
        def udp(query, ip, **kwargs):
            self.assertEqual(ip, ENDPOINTS[c.CF_NS[0]][0])
            self.assertFalse(query.flags & dns.flags.RD)
            self.assertEqual(query.question[0].name, c.OWNER)
            return self.response(query)
        with patch.object(dns.query, "udp", side_effect=udp), patch.object(dns.query, "tcp") as tcp:
            self.assertEqual(d.soa_probe(ENDPOINTS[c.CF_NS[0]][0], c.OWNER), "healthy")
            tcp.assert_not_called()

    def test_soa_refuses_nonauthoritative_and_distinguishes_timeouts(self):
        with patch.object(dns.query, "udp", side_effect=lambda q, ip, **kw: self.response(q, authoritative=False)):
            self.assertEqual(d.soa_probe(ENDPOINTS[c.CF_NS[0]][0], c.OWNER), "unknown")
        with patch.object(dns.query, "udp", side_effect=dns.exception.Timeout), \
             patch.object(dns.query, "tcp", side_effect=dns.exception.Timeout):
            self.assertEqual(d.soa_probe(ENDPOINTS[c.CF_NS[0]][0], c.OWNER), "down")

    def test_healthy_source_checks_only_cf_aaaa_and_soa(self):
        with patch.object(d, "probe", return_value=(GOOD, False)) as aaaa, \
             patch.object(d, "soa_probe", return_value="healthy") as soa:
            observed = d.sample(ENDPOINTS)
            self.assertTrue(observed.cf_soa_ok)
            self.assertEqual(observed.root_soa, ())
            self.assertTrue(all(call.args[1] == d.SOURCE_OWNER for call in aaaa.call_args_list))
            self.assertTrue(all(call.args[1] == c.OWNER for call in soa.call_args_list))
            self.assertEqual(aaaa.call_count, 6)
            self.assertEqual(soa.call_count, 6)

    def test_only_suspected_outage_queries_two_root_servers(self):
        def soa(ip, owner):
            return "healthy" if owner == dns.name.root else "down"
        with patch.object(d, "probe", return_value=(DOWN, False)), patch.object(d, "soa_probe", side_effect=soa) as spy:
            observed = d.sample(ENDPOINTS)
            self.assertTrue(observed.all_cf_down)
            self.assertTrue(observed.control_ok)
            roots = {call.args[0] for call in spy.call_args_list if call.args[1] == dns.name.root}
            self.assertEqual(roots, set(d.ROOTS))


class RetryTests(unittest.TestCase):
    def test_cloudflare_ambiguous_write_retries_only_after_matching_old_state(self):
        api = Mock()
        initial = cfstate(OLD)
        api.replace.side_effect = [d.CFError("CF_API_WRITE_UNCERTAIN", uncertain=True)] * 3 + [True]
        api.snapshot.return_value = initial
        sleep = Mock()
        self.assertTrue(d.safe_cf_replace(api, initial, V6, lambda: True, sleep))
        self.assertEqual(api.replace.call_count, 4)
        self.assertEqual(api.snapshot.call_count, 3)
        self.assertEqual(sleep.call_count, 3)

    def test_cloudflare_already_committed_does_not_repeat_write(self):
        api = Mock()
        api.replace.side_effect = d.CFError("CF_API_WRITE_VERIFY", uncertain=True)
        api.snapshot.return_value = cfstate()
        self.assertTrue(d.safe_cf_replace(api, cfstate(OLD), V6, lambda: True, Mock()))
        api.replace.assert_called_once()

    def test_changed_baseline_or_unverified_state_blocks_repeat(self):
        api = Mock()
        api.replace.side_effect = d.CFError("CF_API_WRITE_UNCERTAIN", uncertain=True)
        api.snapshot.return_value = cfstate(())
        with self.assertRaises(d.CFError):
            d.safe_cf_replace(api, cfstate(OLD), V6, lambda: True, Mock())
        api.replace.assert_called_once()

    def test_desec_ambiguous_write_rechecks_before_three_retries(self):
        api = Mock()
        initial = c.Snapshot(OLD, 900)
        api.snapshot.return_value = initial
        decision = c.Decision("sync", V6, "DUAL_SYNC")
        uncertain = c.ApiError("deSEC API returned HTTP 502; stopping", uncertain=True)
        with patch.object(c, "reconcile", side_effect=[uncertain] * 3 + [{"api_verified": True, "changed": True}]) as reconcile:
            result = d.safe_ds_reconcile(api, initial, decision, OPEN, lambda: OPEN, Mock())
            self.assertTrue(result["api_verified"])
            self.assertEqual(reconcile.call_count, 4)
            self.assertEqual(api.snapshot.call_count, 3)


class CloudflareApiTests(unittest.TestCase):
    def test_retry_reads_four_attempts(self):
        session = Mock()
        ok = Mock(status_code=200)
        ok.json.return_value = {"success": True}
        session.request.side_effect = [requests.ConnectionError(), requests.Timeout(), requests.ConnectionError(), ok]
        sleep = Mock()
        api = d.Cloudflare("fake", session=session, sleep=sleep)
        self.assertTrue(api.request("GET", name=c.DOMAIN)["success"])
        self.assertEqual(session.request.call_count, 4)
        self.assertEqual(sleep.call_count, 3)

    def test_rate_limit_does_not_retry(self):
        session = Mock()
        session.request.return_value = Mock(status_code=429)
        api = d.Cloudflare("fake", session=session, sleep=Mock())
        with self.assertRaises(d.CFError) as err:
            api.request("GET", name=c.DOMAIN)
        self.assertEqual(err.exception.code, "CF_API_HTTP_429")
        self.assertEqual(session.request.call_count, 1)

    def test_snapshot_checks_proxied_dedicated_source(self):
        api = d.Cloudflare("fake", session=Mock())
        apex = []  # AAAA ownership is independent of any ordinary apex A value.
        source = [{"name": d.SOURCE, "type": "CNAME", "content": "public.r2.dev", "proxied": True}]
        with patch.object(api, "list_name", side_effect=[apex, source]) as read:
            self.assertTrue(api.snapshot().ready)
            self.assertEqual([call.args[0] for call in read.call_args_list], [c.DOMAIN, "cloudflare." + c.DOMAIN])
        for bad in ([], source * 2, [{**source[0], "proxied": False}],
                    [{**source[0], "name": "www." + c.DOMAIN}],
                    [{**source[0], "content": "sevenangelsmassage.pages.dev"}]):
            with self.subTest(bad=bad), patch.object(api, "list_name", side_effect=[apex, bad]):
                self.assertFalse(api.snapshot().ready)

    def test_batch_writes_only_apex_aaaa_900_dns_only(self):
        api = d.Cloudflare("fake", session=Mock())
        before = cfstate(OLD)
        with patch.object(api, "snapshot", side_effect=[before, cfstate()]), patch.object(api, "request") as req:
            self.assertTrue(api.replace(before, V6))
        payload = req.call_args.kwargs["payload"]
        self.assertEqual(payload["deletes"], [{"id": before.records[0].id}])
        self.assertEqual(payload["patches"], [])
        self.assertEqual(payload["posts"], [
            {"type": "AAAA", "name": c.DOMAIN, "content": value, "ttl": 900, "proxied": False,
             "comment": d.MANAGED_AAAA_COMMENT}
            for value in V6])

    def test_stop_delete_batch_does_not_read_source_and_cannot_publish(self):
        api = d.Cloudflare("fake", session=Mock())
        before = cfstate(baseline=(ORDINARY,))
        after = cfstate((), baseline=(ORDINARY,))
        with patch.object(api, "apex_snapshot", side_effect=[before, after]), \
             patch.object(api, "snapshot", side_effect=AssertionError("STOP must not read the source")), \
             patch.object(api, "request") as req:
            with self.assertRaisesRegex(d.CFError, "CF_SCOPE_GUARD"):
                api.replace(before, V6, guard=lambda: True, stop=True)
            self.assertTrue(api.replace(before, (), guard=lambda: True, stop=True))
        req.assert_called_once_with("POST", payload={"deletes": [{"id": r.id} for r in before.records],
                                                    "patches": [], "posts": []})
