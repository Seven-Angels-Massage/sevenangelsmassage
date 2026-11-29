"""Mocked dual-provider policy tests; no live DNS mutations."""
import ipaddress
from datetime import datetime, timezone
import unittest
from unittest.mock import Mock, patch

import requests
import controller as c
import dual_controller as d
import chat_notify as n

V6 = ("2606:4700:3034::6815:4157", "2606:4700:3035::ac43:bdb3")
OLD = ("2606:4700:3034::6815:1",)
NETS = (ipaddress.ip_network("2606:4700::/32"),)
GOOD = c.Probe("healthy", V6)
DOWN = c.Probe("down")
EMPTY = c.Probe("nodata")
OPEN = c.MaintenanceState("open")
CLOSED = c.MaintenanceState("closed")
ENV = {"APEX_AAAA_DUAL_MODE": "enabled", "EXCLUSIVE_APEX_AAAA_OWNER": "true"}


def cfstate(values=V6, ready=True):
    return d.CFState(tuple(d.CFRecord(f"{i:032x}", v, 900, False)
                           for i, v in enumerate(values, 1)), ready)


def sample(source=GOOD, apex=GOOD, ttl=True, cf_soa=True, ds_soa=True, ds_apex=GOOD, ds_ttl=True):
    return d.Sample((source, source), (apex, apex), ttl, cf_soa, ds_soa, (ds_apex, ds_apex), ds_ttl)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.cf = Mock()
        self.cf.snapshot.return_value = cfstate()
        self.cf.replace.return_value = False
        self.ds = Mock()
        self.ds.minimum_ttl.return_value = 900
        self.ds.snapshot.return_value = c.Snapshot(V6, 900)
        self.reader = Mock(return_value=OPEN)

    def run_case(self, observation, publication=True, apply=True, env=ENV):
        with patch.object(c, "discover", return_value=({}, True)), \
             patch.object(c, "fetch_cf_ipv6_ranges", return_value=NETS), \
             patch.object(d, "sample", return_value=observation) as probe, \
             patch.object(d, "publication_matches", return_value=publication), \
             patch.object(d.time, "sleep") as sleep:
            result = d.run(apply, env, cf_api=self.cf, ds_api=self.ds,
                           maintenance_reader=self.reader)
            return result, probe.call_count, sleep.call_count

    def test_discovery_exhausts_three_retries_then_holds_even_on_empty_or_down_fallback(self):
        for source in (GOOD, EMPTY, DOWN):
            with self.subTest(source=source), patch.object(c, "discover", return_value=({}, False)) as discover, \
                 patch.object(d, "sample", return_value=sample(source=source)) as probe, \
                 patch.object(d.time, "sleep") as sleep:
                result = d.run(True, ENV, cf_api=self.cf, ds_api=self.ds, maintenance_reader=self.reader)
                self.assertEqual(result["discovery_attempts"], 4)
                self.assertEqual(discover.call_count, 4)
                self.assertEqual(sleep.call_count, 3)
                self.assertEqual(probe.call_count, 1)
                self.assertEqual(result["notification_reason"], "DUAL_DISCOVERY_HOLD")
                self.cf.snapshot.assert_not_called()
                self.cf.replace.assert_not_called()
                self.ds.snapshot.assert_not_called()
                self.ds.replace.assert_not_called()

    def test_discovery_recovers_without_unnecessary_further_retries(self):
        with patch.object(c, "discover", side_effect=[({}, False), ({}, False), ({}, True)]) as discover, \
             patch.object(d, "sample", return_value=sample()), patch.object(d.time, "sleep") as sleep:
            result = d.run(True, ENV, cf_api=self.cf, ds_api=self.ds, maintenance_reader=self.reader)
            self.assertEqual(result["discovery_attempts"], 3)
            self.assertEqual(discover.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            self.assertTrue(result["fast_path"])
            self.cf.snapshot.assert_not_called()
            self.ds.snapshot.assert_not_called()

    def test_unchanged_uses_single_read_only_observation(self):
        result, rounds, waits = self.run_case(sample())
        self.assertTrue(result["fast_path"])
        self.assertEqual((rounds, waits), (1, 0))
        self.assertFalse(result["api_verified"])
        self.assertTrue(result["destinations_verified"])
        self.cf.snapshot.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.ds.minimum_ttl.assert_not_called()
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_not_called()
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ACTIVE")
        n.validate_state_item(state)

    def test_healthy_dns_independent_of_both_unavailable_apis(self):
        self.cf.snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        self.ds.snapshot.side_effect = c.ApiError("deSEC API returned HTTP 502; stopping")
        result, rounds, waits = self.run_case(sample())
        self.assertEqual((rounds, waits), (1, 0))
        self.assertEqual(n.classify(result, "success")["status"], "ACTIVE")
        self.cf.snapshot.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.ds.minimum_ttl.assert_not_called()

    def test_only_desec_drift_reconciles_without_cloudflare_api(self):
        before, after = c.Snapshot(OLD, 900), c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, after]
        result, rounds, waits = self.run_case(sample(ds_apex=c.Probe("healthy", OLD)))
        self.assertEqual((rounds, waits), (4, 3))
        self.cf.snapshot.assert_not_called()
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertTrue(result["destinations_verified"])
        self.assertFalse(result["api_verified"])

    def test_only_cloudflare_drift_reconciles_without_desec_api(self):
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        result, rounds, waits = self.run_case(sample(apex=c.Probe("healthy", OLD)))
        self.assertEqual((rounds, waits), (4, 3))
        self.ds.minimum_ttl.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6)
        self.assertTrue(result["destinations_verified"])

    def test_confirmed_nodata_withdraws_both_from_same_decision(self):
        self.cf.replace.return_value = True
        before = c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, None]
        result, rounds, waits = self.run_case(sample(source=EMPTY))
        self.assertEqual((rounds, waits), (4, 3))
        self.cf.replace.assert_called_once_with(cfstate(), ())
        self.ds.replace.assert_called_once_with((), 900)
        self.assertEqual(n.classify(result, "success")["status"], "AUTO_WITHDRAWN")

    def test_unobservable_desec_destination_holds_without_api(self):
        result, _, _ = self.run_case(sample(ds_apex=c.Probe("unknown"), ds_ttl=False))
        self.assertEqual(result["providers"]["desec"]["code"], "DESEC_UNCONFIRMED")
        self.ds.snapshot.assert_not_called()
        self.cf.snapshot.assert_not_called()
        self.assertFalse(result["destinations_verified"])

    def test_no_data_already_withdrawn_skips_management_apis(self):
        result, _, _ = self.run_case(sample(source=EMPTY, apex=EMPTY, ttl=False, ds_apex=EMPTY, ds_ttl=False))
        self.cf.snapshot.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.assertEqual(n.classify(result, "success")["status"], "AUTO_WITHDRAWN")

    def test_cf_api_failure_does_not_block_desec_repair(self):
        self.cf.snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        before, after = c.Snapshot(OLD, 900), c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, after]
        result, rounds, waits = self.run_case(sample(GOOD, c.Probe("healthy", OLD), ds_apex=c.Probe("healthy", OLD)))
        self.assertEqual((rounds, waits), (4, 3))
        self.assertEqual(result["decision"]["action"], "sync")
        self.ds.replace.assert_called_once_with(V6, 900)
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ERROR")
        self.assertEqual(state["providers"]["cloudflare"], "CF_API_HTTP_503")
        self.assertEqual(state["providers"]["desec"], "DESEC_VERIFIED")
        event = n.build_event(state, None, result, "123", 1, datetime.now(timezone.utc), 0)
        self.assertIn("Cloudflare www source: CONFIRMED (2 IPv6 addresses)", event["message"])
        self.assertIn("Cloudflare: Cloudflare API HTTP 503", event["message"])
        self.assertIn("deSEC API change: AAAA updated", event["message"])
        self.assertEqual(event["display"]["provider_changes"], {"desec": "sync"})
        self.assertEqual(event["display"]["source_records"], list(V6))

    def test_desec_api_failure_does_not_block_cloudflare_repair(self):
        self.ds.minimum_ttl.side_effect = c.ApiError("deSEC API returned HTTP 502; stopping")
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        result, _, _ = self.run_case(sample(apex=c.Probe("healthy", OLD), ds_apex=c.Probe("healthy", OLD)))
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6)
        self.ds.replace.assert_not_called()
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ERROR")
        self.assertEqual(state["providers"], {"cloudflare": "CF_VERIFIED", "desec": "DESEC_API_HTTP_502"})
        self.assertEqual(n.display_metadata(result, state)["provider_changes"], {"cloudflare": "sync"})

    def test_both_api_failures_report_both_without_changing_source_decision(self):
        self.cf.snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        self.ds.minimum_ttl.side_effect = c.ApiError("deSEC API returned HTTP 502; stopping")
        result, _, _ = self.run_case(sample(apex=c.Probe("healthy", OLD), ds_apex=c.Probe("healthy", OLD)))
        self.assertEqual(result["decision"]["action"], "sync")
        self.assertEqual(result["decision"]["records"], list(V6))
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "ERROR")
        self.assertEqual(state["providers"], {"cloudflare": "CF_API_HTTP_503", "desec": "DESEC_API_HTTP_502"})
        self.assertFalse(result["changed"])
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_not_called()

    def test_recovered_provider_only_repairs_outstanding_drift(self):
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        result, _, _ = self.run_case(sample(apex=c.Probe("healthy", OLD)))
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6)
        self.ds.minimum_ttl.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.assertEqual(n.classify(result, "success")["status"], "ACTIVE")

    def test_authoritative_outage_with_api_failure_withdraws_desec(self):
        self.cf.snapshot.side_effect = d.CFError("CF_API_TRANSPORT")
        self.ds.snapshot.side_effect = [c.Snapshot(V6, 900), c.Snapshot(V6, 900), None]
        result, rounds, waits = self.run_case(sample(DOWN, DOWN, False, False))
        self.assertEqual((rounds, waits), (4, 3))
        self.assertEqual(result["notification_reason"], "DUAL_DNS_DOWN")
        self.ds.replace.assert_called_once_with((), 900)
        self.cf.replace.assert_not_called()
        self.assertTrue(result["providers"]["desec"]["verified"])
        state = n.classify(result, "success")
        self.assertEqual(state["status"], "AUTO_WITHDRAWN")
        self.cf.snapshot.assert_not_called()
        self.assertEqual(n.display_metadata(result, state)["provider_changes"], {"desec": "withdraw"})

    def test_no_withdrawal_when_independent_control_fails(self):
        result, rounds, _ = self.run_case(sample(DOWN, DOWN, False, False, False))
        self.assertEqual(rounds, 4)
        self.assertEqual(result["decision"]["action"], "hold")
        self.cf.snapshot.assert_not_called()
        self.ds.snapshot.assert_not_called()
        self.ds.replace.assert_not_called()

    def test_www_down_but_apex_replies_is_not_zone_outage(self):
        result, _, _ = self.run_case(sample(DOWN, GOOD, True, True))
        self.assertEqual(result["decision"]["action"], "hold")
        self.ds.replace.assert_not_called()

    def test_changed_source_updates_both_independently_in_same_run(self):
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        before, after = c.Snapshot(OLD, 900), c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, after]
        result, rounds, waits = self.run_case(sample(GOOD, c.Probe("healthy", OLD), ds_apex=c.Probe("healthy", OLD)))
        self.assertEqual((rounds, waits), (4, 3))
        self.cf.replace.assert_called_once_with(cfstate(OLD), V6)
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertTrue(result["api_verified"])
        state = n.classify(result, "success")
        self.assertEqual(n.display_metadata(result, state)["provider_changes"], {"cloudflare": "sync", "desec": "sync"})

    def test_cf_publication_pending_does_not_block_desec_repair(self):
        self.cf.snapshot.return_value = cfstate(OLD)
        self.cf.replace.return_value = True
        before, after = c.Snapshot(OLD, 900), c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, after]
        result, _, _ = self.run_case(sample(GOOD, c.Probe("healthy", OLD), ds_apex=c.Probe("healthy", OLD)), publication=False)
        self.assertEqual(result["providers"]["cloudflare"]["code"], "CF_PUBLICATION_PENDING")
        self.assertTrue(result["providers"]["cloudflare"]["changed"])
        self.ds.replace.assert_called_once_with(V6, 900)
        self.assertEqual(result["providers"]["desec"]["code"], "DESEC_PUBLICATION_PENDING")

    def test_healthy_www_empty_apex_and_cf_api_failure_never_withdraws_desec(self):
        self.cf.snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        result, rounds, _ = self.run_case(sample(GOOD, EMPTY, False))
        self.assertEqual(rounds, 4)
        self.assertEqual(result["notification_reason"], "DUAL_SYNC")
        self.assertEqual(n.classify(result, "success")["status"], "ERROR")
        self.ds.snapshot.assert_not_called()
        self.ds.replace.assert_not_called()

    def test_uncertain_cf_write_does_not_withdraw_from_stale_apex_observation(self):
        self.cf.snapshot.return_value = cfstate(())
        self.cf.replace.side_effect = d.CFError("CF_API_WRITE_VERIFY", uncertain=True)
        result, _, _ = self.run_case(sample(GOOD, EMPTY, False))
        self.assertEqual(result["decision"]["action"], "sync")
        self.ds.replace.assert_not_called()

    def test_config_guard_and_disabled_mode(self):
        self.cf.snapshot.return_value = cfstate((), ready=False)
        result, _, _ = self.run_case(sample(GOOD, EMPTY, False))
        self.assertEqual(result["providers"]["cloudflare"]["code"], "CF_CONFIG_GUARD")
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_not_called()
        result, rounds, _ = self.run_case(sample(), env={})
        self.assertEqual(rounds, 0)
        self.assertEqual(result["notification_reason"], "DUAL_CONTROL_HOLD")

    def test_stop_bypasses_source_and_withdraws_both(self):
        self.reader.return_value = CLOSED
        self.cf.replace.return_value = True
        before = c.Snapshot(V6, 900)
        self.ds.snapshot.side_effect = [before, before, None]
        result, rounds, _ = self.run_case(sample())
        self.assertEqual(rounds, 0)
        self.cf.replace.assert_called_once_with(cfstate(), ())
        self.ds.replace.assert_called_once_with((), 900)
        self.assertEqual(n.classify(result, "success")["status"], "STOPPED")

    def test_preview_never_writes(self):
        result, _, _ = self.run_case(sample(GOOD, EMPTY, False), apply=False)
        self.assertEqual(result["mode"], "observe")
        self.cf.snapshot.assert_called_once()
        self.ds.snapshot.assert_called_once()
        self.cf.replace.assert_not_called()
        self.ds.replace.assert_not_called()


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

    def test_batch_writes_only_apex_aaaa_900_dns_only(self):
        api = d.Cloudflare("fake", session=Mock())
        before = cfstate(OLD)
        with patch.object(api, "snapshot", side_effect=[before, cfstate()]), patch.object(api, "request") as req:
            self.assertTrue(api.replace(before, V6))
        payload = req.call_args.kwargs["payload"]
        self.assertEqual(payload["deletes"], [{"id": before.records[0].id}])
        self.assertEqual(payload["patches"], [])
        self.assertEqual(payload["posts"], [
            {"type": "AAAA", "name": c.DOMAIN, "content": value, "ttl": 900, "proxied": False}
            for value in V6])
