import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import Mock, patch

import requests

import apex_switch as switch
import controller as dns
from dual_controller import CFError
from ordinary_apex import NETLIFY_ADDRESS, inventory


def row(ip, comment=None, **fields):
    result = {"name": dns.DOMAIN, "type": "AAAA" if ":" in ip else "A", "content": ip,
              "ttl": switch.TTL, "proxied": False, **fields}
    if comment:
        result["comment"] = comment
    return result


def snapshot(*values):
    return dns.Snapshot(tuple(sorted(values)), switch.TTL) if values else None


class Cloudflare:
    def __init__(self, rows, failure=None):
        self.rows = {f"{index:032x}": record for index, record in enumerate(rows)}
        self.writes = []
        self.failure = failure

    def list_name(self, name):
        assert name == dns.DOMAIN
        return [{"id": key, **record} for key, record in self.rows.items()]

    def request(self, method, *, payload):
        self.writes.append((method, payload))
        if self.failure and not self.failure.uncertain:
            raise self.failure
        for record in payload.get("deletes", []):
            del self.rows[record["id"]]
        for index, record in enumerate(payload.get("posts", []), start=100):
            self.rows[f"{index:032x}"] = record
        if self.failure:
            raise self.failure


class DeSEC:
    def __init__(self, current, failure=None, barrier=None):
        self.current = current
        self.writes = []
        self.failure = failure
        self.barrier = barrier

    def snapshot(self):
        return self.current

    def request(self, method, url, payload):
        assert method == "PATCH"
        assert url == dns.API_BULK
        self.writes.append(payload)
        if self.barrier:
            self.barrier.wait(timeout=3)
        if self.failure:
            raise self.failure
        self.current = snapshot(*payload[0]["records"])


class SwitchTests(unittest.TestCase):
    ordinary_a = "216.24.57.1"
    ordinary_aaaa = "2604:2dc0:100:307b::1"
    cf = {kind: values for kind, values in
          (("A", ("104.21.65.87",)), ("AAAA", ("2606:4700:3034::6815:4157",)))}
    bunny = {"A": ("84.17.46.51",), "AAAA": ("2400:52e0:1a00::1307:1",)}
    closed = dns.MaintenanceState("closed", closed_at="2026-12-08T19:00:00Z")
    opened = dns.MaintenanceState("open")

    def configured(self, *, failure=None, ds_failure=None, barrier=None):
        ordinary = [row(self.ordinary_a, "Render", tags=["provider:render"]),
                    row(self.ordinary_aaaa, "Fly.io", settings={"ipv6_only": True})]
        groups = {4: self.cf, 25: self.bunny}
        rows = [row(NETLIFY_ADDRESS), *ordinary, row("99.83.231.61")]
        rows.extend(record for number, records in groups.items()
                    for record in switch.managed_rows(number, records).values())
        cf = Cloudflare(rows, failure=failure)
        # Include an independently configured deSEC-only record.
        clients = {"A": DeSEC(snapshot("1.1.1.1", *(r["content"] for r in rows if r["type"] == "A")),
                              barrier=barrier),
                   "AAAA": DeSEC(snapshot(*(r["content"] for r in rows if r["type"] == "AAAA")),
                                 failure=ds_failure, barrier=barrier)}
        journal = {"phase": "paused", "closed_at": self.closed.closed_at, "records": ordinary}
        return cf, clients, journal

    def test_all_switches_apply_both_families_once_and_preserve_other_groups(self):
        for number in switch.ISSUES:
            with self.subTest(issue=number):
                cf, clients, journal = self.configured()
                original = inventory(cf)
                original_desec = {kind: api.snapshot() for kind, api in clients.items()}
                extras = {"journal": journal} if number == 32 else {}
                stop = switch.plan_switch(number, self.closed, original, original_desec, **extras)
                self.assertEqual(len(stop.cloudflare_batch["deletes"]), 2)
                self.assertIn(NETLIFY_ADDRESS, stop.cloudflare_target)
                self.assertIn("99.83.231.61", stop.cloudflare_target)
                self.assertIn("99.83.231.61", stop.desec_targets["A"])
                self.assertIn(NETLIFY_ADDRESS, stop.desec_targets["A"])
                self.assertIn("1.1.1.1", stop.desec_targets["A"])
                self.assertEqual(len(stop.cloudflare_target), len(original) - 2)
                self.assertEqual(set(switch.apply_once(cf, clients, original, original_desec, stop,
                                                       lambda: self.closed, self.closed).values()), {"API verified"})
                self.assertEqual(len(cf.writes), 1)
                self.assertTrue(all(len(api.writes) == 1 for api in clients.values()))
                after = inventory(cf)
                after_desec = {kind: api.snapshot() for kind, api in clients.items()}
                if number != 32:
                    extras = {"desired": self.cf if number == 4 else self.bunny}
                start = switch.plan_switch(number, self.opened, after, after_desec, **extras)
                self.assertEqual(len(start.cloudflare_batch["posts"]), 2)
                self.assertEqual(start.cloudflare_target, {ip: record for ip, (_, record) in original.items()})
                self.assertEqual(set(switch.apply_once(cf, clients, after, after_desec, start,
                                                       lambda: self.opened, self.opened).values()), {"API verified"})
                self.assertEqual(len(cf.writes), 2)
                self.assertTrue(all(len(api.writes) == 2 for api in clients.values()))

    def test_desec_families_are_written_in_parallel(self):
        cf, clients, journal = self.configured(barrier=Barrier(2))
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        before = inventory(cf)
        plan = switch.plan_switch(32, self.closed, before, versions, journal=journal)
        self.assertEqual(set(switch.apply_once(cf, clients, before, versions, plan,
                                               lambda: self.closed, self.closed).values()), {"API verified"})

    def test_atomic_mode_runs_all_six_switches_through_controller(self):
        for number in switch.ISSUES:
            cf, clients, journal = self.configured()
            original = {kind: api.snapshot() for kind, api in clients.items()}
            session = Mock()

            def write(method, url, *, json=None, **kwargs):
                if method == "GET":
                    self.assertEqual(url, dns.API_BULK)
                    self.assertEqual(kwargs["params"], {"subname": ""})
                    return Mock(status_code=200, headers={}, json=Mock(return_value=[
                        {"domain": dns.DOMAIN, "subname": "", "type": kind,
                         "ttl": api.current.ttl, "touched": "2026-12-12T00:00:00Z",
                         "records": list(api.current.records)}
                        for kind, api in clients.items() if api.current]))
                self.assertEqual((method, url), ("PATCH", dns.API_BULK))
                self.assertEqual({item["type"] for item in json}, {"A", "AAAA"})
                self.assertTrue(kwargs["verify"])
                self.assertFalse(kwargs["allow_redirects"])
                for item in json:
                    clients[item["type"]].current = snapshot(*item["records"])
                return Mock(status_code=204)

            session.request.side_effect = write
            session_factory = Mock()
            session_factory.return_value.__enter__ = Mock(return_value=session)
            session_factory.return_value.__exit__ = Mock(return_value=False)

            for state in (self.closed, self.opened):
                with self.subTest(issue=number, state=state.state), TemporaryDirectory() as directory:
                    target = Path(directory) / "target.json"
                    env = {"DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_BULK_TOKEN": "test-bulk",
                           "DESEC_APEX_A_TOKEN": "test-a", "DESEC_APEX_AAAA_TOKEN": "test-aaaa",
                           "APEX_IPV6_WITNESS_ENABLED": "true",
                           "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf",
                           "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary.md"),
                           "APEX_SWITCH_TARGET_PATH": str(target)}
                    with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
                          patch.object(switch, "read_event", return_value=(
                              number, state.state, state.closed_at, switch.chat.utcnow())),
                          patch.object(switch, "read_issue", return_value=state),
                          patch.object(switch, "ordinary_journal", return_value=journal),
                          patch.object(switch, "historical_addresses", return_value=()),
                          patch.object(switch, "candidates", return_value=self.cf if number == 4 else self.bunny) as candidates,
                          patch.object(switch.ipv6_witness, "start_if_enabled") as witness,
                          patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
                          patch.object(switch.ipv4, "DeSECA") as legacy_a,
                          patch.object(switch.dns, "DeSEC") as legacy_aaaa,
                          patch.object(requests, "Session", session_factory),
                          patch.object(switch.ordinary, "output") as output):
                        switch.switch("apply")
                        output.assert_called_once_with("applied", "true")
                        legacy_a.assert_not_called()
                        legacy_aaaa.assert_not_called()
                        # Fixed ordinary records never enter discovery or HTTPS
                        # acceptance; all STOPs also skip candidate discovery.
                        if number == 32 or state == self.closed:
                            candidates.assert_not_called()
                            witness.assert_not_called()
                        else:
                            candidates.assert_called_once()
                    count = 1 if state == self.closed else 2
                    methods = [call.args[0] for call in session.request.call_args_list]
                    self.assertEqual(methods.count("PATCH"), count)
                    self.assertEqual(methods.count("GET"), 3 * count)
                    self.assertEqual(len(cf.writes), count)
                    records = json.loads(target.read_text())["desec"]
                    self.assertIn(NETLIFY_ADDRESS, records["A"])
                    self.assertIn("1.1.1.1", records["A"])
                    if state == self.opened:
                        self.assertEqual({kind: api.snapshot() for kind, api in clients.items()}, original)
                    self.assertTrue(all(not api.writes for api in clients.values()))

    def test_managed_stop_combined_read_with_no_discovery_storage_or_legacy_credentials(self):
        for number in switch.MANAGED:
            with self.subTest(issue=number), TemporaryDirectory() as directory:
                cf, clients, _ = self.configured()
                # Exact matching initial inventories: no historical ownership lookup.
                clients["A"].current = snapshot(*(r["content"] for r in cf.rows.values()
                                                   if r["type"] == "A"))
                state = self.closed
                target = Path(directory) / "target.json"
                env = {"DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_BULK_TOKEN": "test-bulk",
                       "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf", "APEX_ORDINARY_DURABLE_STATE": "true",
                       "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
                       "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary.md"),
                       "APEX_SWITCH_TARGET_PATH": str(target)}
                def request(method, url, **kwargs):
                    self.assertEqual(url, dns.API_BULK)
                    if method == "GET":
                        return Mock(status_code=200, headers={}, json=Mock(return_value=[
                            {"domain": dns.DOMAIN, "subname": "", "type": kind,
                             "ttl": api.current.ttl, "touched": "2026-12-12T00:00:00Z",
                             "records": list(api.current.records)}
                            for kind, api in clients.items() if api.current]))
                    self.assertEqual(method, "PATCH")
                    self.assertEqual({item["type"] for item in kwargs["json"]}, {"A", "AAAA"})
                    # STOP can only subtract known addresses, with no additions.
                    for item in kwargs["json"]:
                        api = clients[item["type"]]
                        self.assertLess(set(item["records"]), set(api.current.records))
                        api.current = snapshot(*item["records"])
                    return Mock(status_code=204)
                with (patch.dict(os.environ, env, clear=True),
                      patch.object(switch, "guard_workflow"),
                      patch.object(switch, "read_event", return_value=(
                          number, "closed", state.closed_at, switch.chat.utcnow())),
                      patch.object(switch, "read_issue", return_value=state),
                      patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
                      patch.object(switch.ipv4, "DeSECA") as legacy_a,
                      patch.object(switch.dns, "DeSEC") as legacy_aaaa,
                      patch.object(switch.ordinary_state, "store") as store,
                      patch.object(switch, "ordinary_journal") as journal,
                      patch.object(switch, "historical_addresses") as historical,
                      patch.object(switch, "candidates") as discovery,
                      patch.object(switch.managed_discovery, "run") as managed,
                      patch.object(switch, "authoritative") as publication,
                      patch("apex_priority.guard_mutation"),
                      patch.object(requests, "Session") as factory,
                      patch.object(switch.ordinary, "output")):
                    api = factory.return_value.__enter__.return_value
                    api.request.side_effect = request
                    switch.switch("apply")
                    factory.assert_called_once()
                    self.assertEqual(len(cf.writes), 1)
                    self.assertEqual([call.args[0] for call in api.request.call_args_list],
                                     ["GET", "GET", "PATCH", "GET"])
                    for forbidden in (legacy_a, legacy_aaaa, store, journal, historical,
                                      discovery, managed, publication):
                        forbidden.assert_not_called()
                receipt = json.loads(target.read_text())
                self.assertIn(NETLIFY_ADDRESS, receipt["desec"]["A"])
                preserved = self.bunny if number == 4 else self.cf
                for kind in preserved:
                    self.assertTrue(set(preserved[kind]) <= set(receipt["desec"][kind]))

    def test_managed_stop_combined_read_failure_never_writes_or_falls_back(self):
        cf, _, _ = self.configured()
        state = self.closed
        env = {"DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_BULK_TOKEN": "test-bulk",
               "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf"}
        with (patch.dict(os.environ, env, clear=True),
              patch.object(switch, "guard_workflow"),
              patch.object(switch, "read_event", return_value=(4, "closed", state.closed_at, switch.chat.utcnow())),
              patch.object(switch, "read_issue", return_value=state),
              patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
              patch.object(switch.ipv4, "DeSECA") as legacy_a,
              patch.object(switch.dns, "DeSEC") as legacy_aaaa,
              patch.object(requests, "Session") as factory):
            api = factory.return_value.__enter__.return_value
            api.request.return_value = Mock(status_code=403)
            with self.assertRaisesRegex(dns.ControllerError, "combined apex read"):
                switch.switch("apply")
            self.assertEqual([call.args[0] for call in api.request.call_args_list], ["GET"])
            self.assertFalse(cf.writes)
            legacy_a.assert_not_called()
            legacy_aaaa.assert_not_called()

    def test_combined_read_rejection_never_mutates_any_explicit_switch(self):
        for number in switch.ISSUES:
            for state in (self.opened, self.closed):
                with self.subTest(issue=number, state=state.state):
                    cf, _, journal = self.configured()
                    env = {"DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_BULK_TOKEN": "test-bulk",
                           "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf"}
                    with (patch.dict(os.environ, env, clear=True),
                          patch.object(switch, "guard_workflow"),
                          patch.object(switch, "guard_mutation"),
                          patch.object(switch, "read_event", return_value=(
                              number, state.state, state.closed_at, switch.chat.utcnow())),
                          patch.object(switch, "read_issue", return_value=state),
                          patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
                          patch.object(switch, "ordinary_journal", return_value=journal),
                          patch.object(switch, "candidates", return_value=self.cf),
                          patch.object(switch.ipv4, "DeSECA") as legacy_a,
                          patch.object(switch.dns, "DeSEC") as legacy_aaaa,
                          patch.object(requests, "Session") as factory):
                        api = factory.return_value.__enter__.return_value
                        api.request.return_value = Mock(status_code=403)
                        with self.assertRaisesRegex(dns.ControllerError, "combined apex read"):
                            switch.switch("apply")
                        self.assertEqual([call.args[0] for call in api.request.call_args_list], ["GET"])
                        self.assertFalse(cf.writes)
                        legacy_a.assert_not_called()
                        legacy_aaaa.assert_not_called()

    def test_atomic_failure_never_falls_back_to_split_writes(self):
        for failure, expected_requests in (("rejected", 1), ("uncertain", 1), ("superseded", 0)):
            with self.subTest(failure=failure):
                cf, clients, journal = self.configured()
                before = inventory(cf)
                versions = {kind: api.snapshot() for kind, api in clients.items()}
                plan = switch.plan_switch(32, self.closed, before, versions, journal=journal)
                control = Mock(return_value=self.closed)
                if failure == "superseded":
                    control.side_effect = [self.closed, self.opened]
                with patch.object(requests, "Session") as session_factory:
                    request = session_factory.return_value.__enter__.return_value.request
                    if failure == "uncertain":
                        request.side_effect = requests.Timeout()
                    else:
                        request.return_value.status_code = 403
                    outcome = switch.apply_once(cf, clients, before, versions, plan,
                                                control, self.closed, bulk_token="test-bulk", wait=lambda _: None)
                self.assertEqual(outcome["Cloudflare"], "API verified")
                self.assertEqual(outcome["deSEC A"], outcome["deSEC AAAA"])
                self.assertTrue(outcome["deSEC A"].startswith("Unconfirmed"))
                self.assertEqual(request.call_count, expected_requests)
                self.assertTrue(all(not api.writes for api in clients.values()))

    def test_atomic_mode_fails_before_opening_api_clients_without_a_bulk_credential(self):
        for token in ("", "invalid credential"):
            with (self.subTest(token=token),
                  patch.dict(os.environ, {"DESEC_APEX_ATOMIC_ENABLED": "true",
                                          "DESEC_APEX_BULK_TOKEN": token}, clear=True),
                  patch.object(switch, "guard_workflow"),
                  patch.object(switch, "read_event", return_value=(
                      4, "open", None, switch.chat.utcnow())),
                  patch.object(switch, "read_issue", return_value=self.opened),
                  patch.object(switch.cloudflare, "Cloudflare") as cloudflare):
                with self.assertRaisesRegex(dns.ControllerError, "dedicated bulk credentials"):
                    switch.switch("apply")
                cloudflare.assert_not_called()

    def test_late_stop_blocks_atomic_deSEC_after_cloudflare_accepts_start(self):
        cf, clients, journal = self.configured()
        before = inventory(cf)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        stop = switch.plan_switch(32, self.closed, before, versions, journal=journal)
        switch.apply_once(cf, clients, before, versions, stop, lambda: self.closed, self.closed)
        before = inventory(cf)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        start = switch.plan_switch(32, self.opened, before, versions, journal=journal)
        with (patch("apex_priority.guard_mutation", side_effect=dns.ControllerError("STOP pending")),
              patch.object(requests, "Session") as session):
            result = switch.apply_once(cf, clients, before, versions, start, lambda: self.opened,
                                       self.opened, bulk_token="test-bulk")
        self.assertEqual(result["Cloudflare"], "API verified")
        self.assertEqual(result["deSEC A"], "Unconfirmed (STOP pending)")
        self.assertEqual(result["deSEC AAAA"], "Unconfirmed (STOP pending)")
        self.assertEqual({kind: api.snapshot() for kind, api in clients.items()}, versions)
        session.return_value.__enter__.return_value.request.assert_not_called()

    def test_validates_both_families_before_writing_and_checks_for_issue_races(self):
        cf, clients, journal = self.configured()
        before = inventory(cf)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        with self.assertRaisesRegex(dns.ControllerError, "Both managed address families"):
            switch.plan_switch(25, self.opened, before, versions, desired={"A": self.bunny["A"]})
        plan = switch.plan_switch(32, self.closed, before, versions, journal=journal)
        with self.assertRaisesRegex(dns.ControllerError, "changed before"):
            switch.apply_once(cf, clients, before, versions, plan, lambda: self.opened, self.closed)
        self.assertEqual(cf.writes, [])
        self.assertTrue(all(not api.writes for api in clients.values()))

    def test_failure_is_reported_without_repeating_a_write(self):
        cf, clients, journal = self.configured(ds_failure=dns.ApiError("uncertain", uncertain=True))
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        before = inventory(cf)
        plan = switch.plan_switch(32, self.closed, before, versions, journal=journal)
        self.assertEqual(switch.apply_once(cf, clients, before, versions, plan, lambda: self.closed,
                                           self.closed, wait=lambda _: None),
                         {"Cloudflare": "API verified", "deSEC A": "API verified",
                          "deSEC AAAA": "Unconfirmed (deSEC write settlement remains unknown)"})
        self.assertEqual(len(cf.writes), 1)
        self.assertTrue(all(len(api.writes) == 1 for api in clients.values()))

    def test_cloudflare_ambiguous_write_is_read_back_without_retry(self):
        cf, clients, journal = self.configured(failure=CFError("transport", uncertain=True))
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        before = inventory(cf)
        plan = switch.plan_switch(32, self.closed, before, versions, journal=journal)
        outcomes = switch.apply_once(cf, clients, before, versions, plan, lambda: self.closed, self.closed)
        self.assertEqual(set(outcomes.values()), {"API verified"})
        self.assertEqual(len(cf.writes), 1)

    def test_ambiguous_cloudflare_start_yields_to_late_stop_before_retry_wait(self):
        cf, clients, _ = self.configured()
        before = inventory(cf)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        desired = {"A": ("104.21.65.99",), "AAAA": ("2606:4700:3034::6815:4199",)}
        plan = switch.plan_switch(4, self.opened, before, versions, desired=desired)
        control = Mock(side_effect=[self.opened, self.closed])
        wait = Mock()
        with patch.object(cf, "request", side_effect=CFError("lost response", uncertain=True)) as request:
            outcomes = switch.apply_once(cf, clients, before, versions, plan, control,
                self.opened, bulk_token="test-bulk", wait=wait)
        self.assertIn("superseded", outcomes["Cloudflare"])
        self.assertEqual(outcomes["deSEC A"], "Not attempted")
        self.assertEqual(outcomes["deSEC AAAA"], "Not attempted")
        request.assert_called_once()
        wait.assert_not_called()
        self.assertTrue(all(not api.writes for api in clients.values()))

    def test_ambiguous_accepted_start_cannot_claim_success_after_stop(self):
        cf, clients, _ = self.configured(failure=CFError("lost response", uncertain=True))
        before = inventory(cf)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        plan = switch.plan_switch(4, self.opened, before, versions,
            desired={"A": ("104.21.65.99",), "AAAA": ("2606:4700:3034::6815:4199",)})
        # The batch actually succeeds. STOP arrives during readback.
        control = Mock(side_effect=[self.opened, self.opened, self.closed])
        wait = Mock()
        result = switch.apply_once(cf, clients, before, versions, plan, control,
            self.opened, bulk_token="test-bulk", wait=wait)
        self.assertIn("superseded", result["Cloudflare"])
        self.assertEqual(result["deSEC A"], "Not attempted")
        self.assertEqual(result["deSEC AAAA"], "Not attempted")
        self.assertEqual(len(cf.writes), 1)
        self.assertTrue(all(not api.writes for api in clients.values()))
        wait.assert_not_called()

    def test_same_state_new_issue_revision_blocks_preflight_without_more_reads(self):
        cf, clients, _ = self.configured()
        before = inventory(cf)
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        opened = dns.MaintenanceState("open", updated_at="2026-12-12T00:00:00Z")
        newer = dns.MaintenanceState("open", updated_at="2026-12-12T00:00:02Z")
        plan = switch.plan_switch(4, opened, before, versions, desired=self.cf)
        control = Mock(return_value=newer)
        with self.assertRaisesRegex(dns.ControllerError, "changed before"):
            switch.apply_once(cf, clients, before, versions, plan, control, opened)
        control.assert_called_once()
        self.assertFalse(cf.writes)
        self.assertTrue(all(not api.writes for api in clients.values()))

    def test_cloudflare_rejection_holds_both_desec_writes(self):
        cf, clients, journal = self.configured(failure=CFError("denied"))
        versions = {kind: api.snapshot() for kind, api in clients.items()}
        before = inventory(cf)
        plan = switch.plan_switch(32, self.closed, before, versions, journal=journal)
        status = switch.apply_once(cf, clients, before, versions, plan, lambda: self.closed, self.closed)
        self.assertEqual(status, {"Cloudflare": "Unconfirmed (denied)",
                                  "deSEC A": "Not attempted", "deSEC AAAA": "Not attempted"})
        self.assertTrue(all(not api.writes for api in clients.values()))

    def test_ordinary_stop_reuses_the_sealed_local_copy_without_relisting_artifacts(self):
        cf, _, expected = self.configured()
        token = "test-only-token"
        with (TemporaryDirectory() as directory, patch.object(switch, "gh_credentials"),
              patch.object(switch.chat, "GitHub") as github, patch.object(switch.ordinary, "output") as output,
              patch.dict(os.environ, {"ORDINARY_STATE_PATH": str(Path(directory) / "state.json")})):
            github.return_value.restore.return_value = None, None
            prepared = switch.ordinary_journal(32, token, self.closed, self.closed.closed_at, cf, prepare=True)
            self.assertEqual(prepared, expected)
            output.assert_called_once_with("upload", "true")
            github.reset_mock()
            actual = switch.ordinary_journal(32, token, self.closed, self.closed.closed_at, cf, prepare=False)
            self.assertEqual(actual, expected)
            github.assert_not_called()

    def test_scheduled_gate_blocks_failed_switch_until_a_new_success(self):
        old = {"display_title": "Apex switch #32", "conclusion": "failure"}
        unrelated = {"display_title": "Apex switch #35", "conclusion": "failure"}
        new = {"display_title": "Apex switch #32", "conclusion": "success"}
        with (patch.object(switch, "guard_workflow"), patch.object(switch, "gh_credentials"),
              patch.object(switch.chat, "GitHub") as github, patch.object(switch.ordinary, "output") as output):
            github.return_value.get.return_value = {"total_count": 2, "workflow_runs": [unrelated, old]}
            switch.scheduled_gate()
            output.assert_not_called()
            github.return_value.get.return_value = {"total_count": 3, "workflow_runs": [unrelated, new, old]}
            switch.scheduled_gate()
            output.assert_called_once_with("allowed", "true")

    def test_one_authoritative_pass_uses_all_four_nameservers_for_both_families(self):
        targets = {"cloudflare": {"A": (NETLIFY_ADDRESS, "99.83.231.61"), "AAAA": ()},
                   "desec": {"A": (NETLIFY_ADDRESS, "99.83.231.61"), "AAAA": ()}}
        names = (*dns.CF_NS, *dns.DESEC_NS)
        endpoints = {name: (f"192.0.2.{index}",) for index, name in enumerate(names, 1)}

        def answer(ip, parent, expected, validators, ttl):
            return [{"type": "A", "records": [NETLIFY_ADDRESS, "99.83.231.61"], "signed": True, "verified": True},
                    {"type": "AAAA", "records": [], "signed": ip != "192.0.2.4",
                     "verified": ip != "192.0.2.4"}]

        with (patch.object(dns, "discover", return_value=(endpoints, True)),
              patch.object(switch.publication, "trusted_ds", return_value=("trusted",)),
              patch.object(switch.publication, "at_endpoint", side_effect=answer) as probe,
              patch("builtins.print") as log):
            self.assertFalse(switch.authoritative(targets, report=True))
            self.assertTrue(switch.authoritative(targets, full=False))
        self.assertEqual(probe.call_count, 7)
        rows = json.loads(log.call_args.args[0])["authoritative_results"]
        self.assertEqual({(row["type"], row["nameserver"]) for row in rows},
                         {(kind, name) for kind in ("A", "AAAA") for name in names})
        failed = [row for row in rows if not row["verified"]]
        self.assertEqual(failed, [{"type": "AAAA", "nameserver": names[-1], "endpoint": "192.0.2.4",
                                   "records": [], "signed": False, "verified": False}])

    def test_cloudflare_foreground_does_not_discover_or_probe_desec(self):
        targets = {provider: {"A": (NETLIFY_ADDRESS, "99.83.231.61"), "AAAA": ()}
                   for provider in ("cloudflare", "desec")}
        names = (*dns.CF_NS, *dns.DESEC_NS)
        endpoints = {name: (f"192.0.2.{index}",) for index, name in enumerate(names, 1)}
        endpoints[dns.DESEC_NS[1]] = ()
        def answer(ip, parent, expected, validators, ttl):
            return [{"type": kind, "verified": ip != "192.0.2.3"} for kind in validators]
        with (patch.object(dns, "discover", return_value=(endpoints, True)) as discover,
              patch.object(switch.publication, "trusted_ds", return_value=("trusted",)),
              patch.object(switch.publication, "at_endpoint", side_effect=answer) as probe):
            self.assertTrue(switch.authoritative(targets, full=False, cloudflare_only=True))
            discover.assert_called_once_with(include_desec=False)
            self.assertEqual({call.args[0] for call in probe.call_args_list},
                             {"192.0.2.1", "192.0.2.2"})
            self.assertEqual(switch.authoritative(targets, background_sample=True),
                             switch.BackgroundSample(False, False))
            probe.side_effect = lambda *args: [{"type": kind, "verified": True} for kind in args[3]]
            self.assertEqual(switch.authoritative(targets, background_sample=True),
                             switch.BackgroundSample(False, True))
            endpoints[dns.DESEC_NS[1]] = ("192.0.2.4",)
            self.assertEqual(switch.authoritative(targets, background_sample=True),
                             switch.BackgroundSample(True, True))

    def test_cloudflare_foreground_requires_every_cloudflare_endpoint(self):
        targets = {provider: {"A": (NETLIFY_ADDRESS, "99.83.231.61"), "AAAA": ()}
                   for provider in ("cloudflare", "desec")}
        endpoints = {dns.CF_NS[0]: ("192.0.2.1",), dns.CF_NS[1]: ("192.0.2.2",)}
        with (patch.object(dns, "discover", return_value=(endpoints, True)),
              patch.object(switch.publication, "trusted_ds", return_value=("trusted",)),
              patch.object(switch.publication, "at_endpoint",
                  side_effect=lambda ip, *_: [{"type": kind, "verified": ip == "192.0.2.1"} for kind in ("A", "AAAA")])):
            self.assertFalse(switch.authoritative(targets, full=False, cloudflare_only=True))


if __name__ == "__main__":
    unittest.main()
