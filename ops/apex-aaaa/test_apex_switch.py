import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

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
        rows = [row(NETLIFY_ADDRESS), *ordinary]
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
        self.assertEqual(switch.apply_once(cf, clients, before, versions, plan, lambda: self.closed, self.closed),
                         {"Cloudflare": "API verified", "deSEC A": "API verified",
                          "deSEC AAAA": "Unconfirmed (deSEC API state differs from the switch target)"})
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
        targets = {"cloudflare": {"A": (NETLIFY_ADDRESS,), "AAAA": ()},
                   "desec": {"A": (NETLIFY_ADDRESS,), "AAAA": ()}}
        names = (*dns.CF_NS, *dns.DESEC_NS)
        endpoints = {name: (f"192.0.2.{index}",) for index, name in enumerate(names, 1)}

        def answer(ip, owner, rrtype):
            if rrtype == "A":
                return dns.Probe("healthy", (NETLIFY_ADDRESS,)), True
            return dns.Probe("nodata"), ip != "192.0.2.4"

        with (patch.object(dns, "discover", return_value=(endpoints, True)),
              patch.object(switch.cloudflare, "probe", side_effect=answer) as probe,
              patch("builtins.print") as log):
            self.assertFalse(switch.authoritative(targets, report=True))
        self.assertEqual(probe.call_count, 8)
        rows = json.loads(log.call_args.args[0])["authoritative_results"]
        self.assertEqual({(row["type"], row["nameserver"]) for row in rows},
                         {(kind, name) for kind in ("A", "AAAA") for name in names})
        failed = [row for row in rows if not row["verified"]]
        self.assertEqual(failed, [{"type": "AAAA", "nameserver": names[-1], "endpoint": "192.0.2.4",
                                   "records": [], "signed": False, "verified": False}])


if __name__ == "__main__":
    unittest.main()
