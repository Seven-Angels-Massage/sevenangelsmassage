"""Integration tests against both real reconciliation functions; no network."""
import unittest
import json
import os
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from datetime import datetime, timezone

import apex_ipv4 as a
import dual_controller as d
import controller as c
import reconcile_state as m
from desec_atomic import BULK_URL
from desec_bulk_transport import BulkAPIError, BulkTransport
from routine_atomic import run_reconciliation, main as routine_main

BASE_A = ("75.2.60.5", "99.83.231.61", "216.24.57.1")
BASE_A = tuple(sorted(BASE_A))
BASE_V6 = ("2620:fe::fe",)
MANAGED_A = ("104.21.65.87", "172.67.189.179")
MANAGED_V6 = ("2606:4700:3034::6815:4157", "2606:4700:3035::ac43:bdb3")
TARGETS = {"A": tuple(sorted(BASE_A + MANAGED_A)), "AAAA": tuple(sorted(BASE_V6 + MANAGED_V6))}
BASES = {"A": BASE_A, "AAAA": BASE_V6}
MANAGED = {"A": MANAGED_A, "AAAA": MANAGED_V6}
ENV = {"APEX_A_BACKUP_MODE": "enabled", "EXCLUSIVE_APEX_A_OWNER": "true",
       "APEX_AAAA_DUAL_MODE": "enabled", "EXCLUSIVE_APEX_AAAA_OWNER": "true"}
NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)


def cf_state(kind, values):
    cls = a.CFIPv4State if kind == "A" else d.CFState
    return cls(tuple(d.CFRecord(f"{i:032x}", ip, 900, False)
                     for i, ip in enumerate(values, 1 if kind == "A" else 1001)), True, BASES[kind])


class Integration(unittest.TestCase):
    def setUp(self):
        self.cf = {kind: Mock() for kind in BASES}
        self.ds = {kind: Mock() for kind in BASES}
        self.values = {kind: c.Snapshot(BASES[kind], 900) for kind in BASES}
        self.issues = {kind: c.MaintenanceState("open") for kind in BASES}
        self.invalidate = {kind: Mock() for kind in BASES}
        self.request = Mock(side_effect=self.patch)
        self.cf_request = Mock(side_effect=self.cf_patch)
        self.states = {"A": a.empty(), "AAAA": m.empty()}
        for kind in BASES:
            cf = self.cf[kind]
            cf.apex_snapshot.return_value = cf.snapshot.return_value = cf_state(kind, ())
            cf.request = self.cf_request
            self.ds[kind].snapshot.side_effect = lambda kind=kind: self.values[kind]
            self.ds[kind].minimum_ttl.return_value = 900

    def cf_patch(self, method, *, payload):
        self.assertEqual(method, "POST")
        deletes = {row["id"] for row in payload["deletes"]}
        patches = {row["id"]: row for row in payload["patches"]}
        for kind in BASES:
            cf = self.cf[kind]
            before = cf.apex_snapshot.return_value
            records = [r for r in before.records if r.id not in deletes]
            records = [d.CFRecord(r.id, r.address, 900, False) if r.id in patches else r for r in records]
            for i, row in enumerate(payload["posts"], 2001):
                if row["type"] == kind:
                    records.append(d.CFRecord(f"{i:032x}", row["content"], row["ttl"], row["proxied"]))
            after = type(before)(tuple(sorted(records, key=lambda r: r.id)), True, before.baseline)
            cf.apex_snapshot.return_value = cf.snapshot.return_value = after

    def patch(self, method, url, payload):
        self.assertEqual((method, url), ("PATCH", BULK_URL))
        for item in payload:
            self.values[item["type"]] = c.Snapshot(tuple(item["records"]), item["ttl"]) if item["records"] else None

    def run_pair(self, action="sync", reason="DUAL_SYNC", *, read_pair=None, request=None, cf_initial_rows=None):
        for kind in BASES:
            self.issues[kind] = c.MaintenanceState("closed" if action == "withdraw" and reason == "DUAL_STOP" else "open")
        def options(kind):
            return dict(environ=ENV, cf_api=self.cf[kind], ds_api=self.ds[kind],
                        invalidate=self.invalidate[kind], now=NOW)
        with patch.object(d, "observe_managed_source", return_value=(action, MANAGED_V6 if action == "sync" else (), reason)):
            result = run_reconciliation(request or self.request, read_pair=read_pair, cf_initial_rows=cf_initial_rows, a_state=self.states["A"],
                a_options={**options("A"), "reader": lambda: self.issues["A"],
                    "observer": lambda *_: (action, MANAGED_A if action == "sync" else (), reason, 1)},
                aaaa_options={**options("AAAA"), "maintenance_reader": lambda: self.issues["AAAA"],
                    "saved": self.states["AAAA"]}, wait=lambda _: None)
        for ds in self.ds.values():
            ds.replace.assert_not_called()
        for cf in self.cf.values():
            cf.replace.assert_not_called()
        return result

    def load_healthy(self):
        for kind in BASES:
            self.states[kind].update(control="open", baseline=list(BASES[kind]),
                desec_managed=list(MANAGED[kind]), known_desec=list(TARGETS[kind]),
                providers={"cloudflare": list(MANAGED[kind]), "desec": list(TARGETS[kind])})
            self.values[kind] = c.Snapshot(TARGETS[kind], 900)
            self.cf[kind].apex_snapshot.return_value = self.cf[kind].snapshot.return_value = cf_state(kind, MANAGED[kind])

    def test_start_both_families_one_bulk_patch(self):
        (ar, ast), v6 = self.run_pair()
        self.request.assert_called_once()
        self.cf_request.assert_called_once()
        self.assertEqual({row["type"] for row in self.cf_request.call_args.kwargs["payload"]["posts"]}, {"A", "AAAA"})
        self.assertEqual({item["type"]: tuple(item["records"]) for item in self.request.call_args.args[2]}, TARGETS)
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertEqual(ast["providers"]["desec"], list(TARGETS["A"]))
        self.assertTrue(v6["api_verified"])
        self.assertEqual(v6["checkpoint"]["providers"]["desec"], list(TARGETS["AAAA"]))

    def test_stop_both_families_one_patch_preserves_ordinary(self):
        self.load_healthy()
        for kind in BASES:
            self.states[kind]["source"] = list(MANAGED[kind])
        (ar, ast), v6 = self.run_pair("withdraw", "DUAL_STOP")
        self.assertEqual(ast["source"], list(MANAGED_A))
        self.assertEqual(v6["checkpoint"]["source"], list(MANAGED_V6))
        self.assertEqual(ast["control"], "closed")
        self.assertEqual(v6["checkpoint"]["control"], "closed")
        self.request.assert_called_once()
        self.cf_request.assert_called_once()
        self.assertEqual(len(self.cf_request.call_args.kwargs["payload"]["deletes"]), 4)
        self.assertEqual({item["type"]: tuple(item["records"]) for item in self.request.call_args.args[2]}, BASES)
        self.assertEqual(ar["status"], "STOPPED")
        self.assertTrue(v6["api_verified"])

    def test_unchanged_tick_zero_desec_calls(self):
        self.load_healthy()
        (ar, _), v6 = self.run_pair()
        self.request.assert_not_called()
        self.cf_request.assert_not_called()
        for ds in self.ds.values():
            ds.snapshot.assert_not_called()
            ds.minimum_ttl.assert_not_called()
        self.assertEqual(ar["providers"]["desec"], "CHECKPOINT_VERIFIED")
        self.assertTrue(v6["destinations_verified"])

    def test_shared_initial_cf_inventory_never_bypasses_live_prewrite_revision(self):
        self.load_healthy()
        # Shared initial inventory predates an external Cloudflare edit.
        # Force an otherwise legitimate managed START/repair.
        shared_rows = [{"id": "initial-only"}]
        initial = cf_state("A", ())
        fresh = cf_state("A", MANAGED_A[:1])
        def a_snapshot(*, rows=None):
            if rows is not None:
                self.assertIs(rows, shared_rows)
                return initial
            return fresh
        self.cf["A"].apex_snapshot.side_effect = a_snapshot
        self.cf["A"].snapshot.return_value = fresh
        (ar, _), v6 = self.run_pair(cf_initial_rows=shared_rows)
        self.cf["A"].apex_snapshot.assert_any_call(rows=shared_rows)
        self.cf["A"].snapshot.assert_called()
        self.cf_request.assert_not_called()
        self.request.assert_not_called()
        self.assertFalse(v6["api_verified"])
        self.assertNotEqual(ar["status"], "ACTIVE")

    def test_one_family_change_verifies_other_before_and_after(self):
        self.load_healthy()
        self.states["AAAA"]["providers"]["desec"] = list(BASE_V6)
        self.states["AAAA"]["desec_managed"] = []
        self.values["AAAA"] = c.Snapshot(BASE_V6, 900)
        (ar, _), v6 = self.run_pair()
        self.request.assert_called_once()
        self.assertEqual([item["type"] for item in self.request.call_args.args[2]], ["AAAA"])
        self.assertGreaterEqual(self.ds["A"].snapshot.call_count, 2)
        self.assertEqual(ar["providers"]["desec"], "API_VERIFIED")
        self.assertTrue(v6["destinations_verified"])
        self.assertEqual(v6["providers"]["desec"]["verification"], "API")

    def test_unchanged_peer_drift_holds_both(self):
        self.load_healthy()
        self.states["AAAA"]["providers"]["desec"] = list(BASE_V6)
        self.states["AAAA"]["desec_managed"] = []
        self.values["AAAA"] = c.Snapshot(BASE_V6, 900)
        self.values["A"] = c.Snapshot(tuple(sorted(TARGETS["A"] + ("8.8.8.8",))), 900)
        (ar, ast), v6 = self.run_pair()
        self.request.assert_not_called()
        self.invalidate["A"].assert_called_once()
        self.assertIsNone(ast["providers"]["desec"])
        self.assertFalse(v6["api_verified"])

    def test_unknown_ownership_in_either_family_prevents_patch(self):
        self.values["AAAA"] = c.Snapshot(("2001:4860:4860::8888",), 900)
        (ar, _), v6 = self.run_pair()
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertEqual(v6["providers"]["desec"]["code"], "DESEC_AAAA_UNMANAGED_ADDRESSES")

    def test_cf_failure_releases_waiting_peer(self):
        self.cf_request.side_effect = d.CFError("CF_CONCURRENT_CHANGE")
        (ar, _), v6 = self.run_pair()
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_cloudflare_lost_response_with_verified_batch_never_repeats(self):
        def applied(method, *, payload):
            self.cf_patch(method, payload=payload)
            raise d.CFError("CF_API_TRANSPORT", uncertain=True)
        self.cf_request.side_effect = applied
        (ar, _), v6 = self.run_pair()
        self.cf_request.assert_called_once()
        self.request.assert_called_once()
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertTrue(v6["api_verified"])

    def test_cloudflare_ambiguous_without_readback_holds_desec(self):
        self.cf_request.side_effect = d.CFError("CF_API_TRANSPORT", uncertain=True)
        (ar, _), v6 = self.run_pair()
        self.cf_request.assert_called_once()
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_cloudflare_partial_batch_readback_holds_desec(self):
        def partial(method, *, payload):
            self.cf_patch(method, payload={**payload, "posts": [item for item in payload["posts"] if item["type"] == "A"]})
        self.cf_request.side_effect = partial
        (ar, _), v6 = self.run_pair()
        self.cf_request.assert_called_once()
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_routine_mirrors_bunny_and_fixed_ordinary_changes_in_one_desec_patch(self):
        self.load_healthy()
        bunny = {"A": "84.17.46.51", "AAAA": "2400:52e0:1a00::1307:1"}
        fixed = {"A": "151.101.1.195", "AAAA": "2a09:8280:1::23d:aac7:0"}
        for kind in BASES:
            cf = self.cf[kind]
            state = cf.apex_snapshot.return_value
            baseline = tuple(sorted((*BASES[kind], bunny[kind], fixed[kind])))
            cf.apex_snapshot.return_value = cf.snapshot.return_value = type(state)(state.records, True, baseline)
        (ar, ast), v6 = self.run_pair()
        self.cf_request.assert_not_called()
        self.request.assert_called_once()
        targets = {kind: tuple(sorted((*TARGETS[kind], bunny[kind], fixed[kind]))) for kind in BASES}
        self.assertEqual({item["type"]: tuple(item["records"]) for item in self.request.call_args.args[2]}, targets)
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertTrue(v6["destinations_verified"])
        self.states = {"A": ast, "AAAA": v6["checkpoint"]}
        self.request.reset_mock()
        # Both groups are removed in the source inventory and mirrored together.
        for kind in BASES:
            self.cf[kind].apex_snapshot.return_value = self.cf[kind].snapshot.return_value = cf_state(kind, MANAGED[kind])
        (ar, _), v6 = self.run_pair()
        self.cf_request.assert_not_called()
        self.request.assert_called_once()
        self.assertEqual({item["type"]: tuple(item["records"]) for item in self.request.call_args.args[2]}, TARGETS)
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertTrue(v6["destinations_verified"])

    def test_manual_bidirectional_changes_use_combined_http_get_and_patch(self):
        self.load_healthy()
        session = Mock()
        calls = []
        def http(method, url, **kwargs):
            self.assertEqual(url, BULK_URL)
            calls.append(method)
            if method == "GET":
                self.assertEqual(kwargs["params"], {"subname": ""})
                rows = [{"domain": c.DOMAIN, "subname": "", "type": kind,
                         "ttl": snap.ttl, "touched": "2026-12-12T00:00:00Z",
                         "records": list(snap.records)}
                        for kind, snap in self.values.items() if snap is not None]
                rows.append({"domain": c.DOMAIN, "subname": "", "type": "TXT",
                             "records": ["unrelated"]})
                return Mock(status_code=200, headers={}, json=Mock(return_value=rows))
            self.patch(method, url, kwargs["json"])
            return Mock(status_code=204)
        session.request.side_effect = http
        transport = BulkTransport("fake", session, OSError)
        def manual(baselines):
            for kind, baseline in baselines.items():
                api = self.cf[kind]
                old = api.apex_snapshot.return_value
                api.apex_snapshot.return_value = api.snapshot.return_value = type(old)(
                    old.records, True, tuple(sorted(baseline)))
            (ar, ast), v6 = self.run_pair(read_pair=transport.snapshot_pair, request=transport.request)
            self.assertEqual(ar["status"], "ACTIVE")
            self.assertTrue(v6["destinations_verified"])
            self.states = {"A": ast, "AAAA": v6.get("checkpoint", self.states["AAAA"])}
            self.assertEqual({kind: snap.records for kind, snap in self.values.items()},
                             {kind: tuple(sorted((*baselines[kind], *MANAGED[kind]))) for kind in BASES})
        # Replace a manually managed A and AAAA simultaneously, then remove them.
        new = {"A": ("75.2.60.5", "99.83.231.61", "151.101.1.195"), "AAAA": ("2a09:8280:1::23d:aac7:0",)}
        manual(new)
        self.assertEqual(calls, ["GET", "GET", "PATCH", "GET"])
        calls.clear()
        manual(dict(BASES))
        self.assertEqual(calls, ["GET", "GET", "PATCH", "GET"])
        calls.clear()
        manual(dict(BASES))
        self.assertEqual(calls, [])
        calls.clear()
        manual({**BASES, "A": (*BASE_A, "151.101.1.195")})
        self.assertEqual(calls, ["GET", "GET", "PATCH", "GET"])
        patches = [call.kwargs["json"] for call in session.request.call_args_list if call.args[0] == "PATCH"]
        self.assertEqual([{row["type"] for row in batch} for batch in patches],
                         [{"A", "AAAA"}, {"A", "AAAA"}, {"A"}])
        self.cf_request.assert_not_called()
        for api in self.ds.values():
            api.snapshot.assert_not_called()

    def test_cloudflare_unchanged_family_is_not_modified(self):
        self.load_healthy()
        self.cf["AAAA"].apex_snapshot.return_value = self.cf["AAAA"].snapshot.return_value = cf_state("AAAA", ())
        self.states["AAAA"]["providers"]["cloudflare"] = []
        self.states["AAAA"]["providers"]["desec"] = list(BASE_V6)
        self.states["AAAA"]["desec_managed"] = []
        self.values["AAAA"] = c.Snapshot(BASE_V6, 900)
        (ar, _), v6 = self.run_pair()
        self.cf_request.assert_called_once()
        self.assertEqual({row["type"] for row in self.cf_request.call_args.kwargs["payload"]["posts"]}, {"AAAA"})
        self.request.assert_called_once()
        self.assertEqual([item["type"] for item in self.request.call_args.args[2]], ["AAAA"])
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertTrue(v6["api_verified"])

    def test_missing_protected_cloudflare_address_blocks_both_writers(self):
        self.cf["A"].apex_snapshot.return_value = self.cf["A"].snapshot.return_value = a.CFIPv4State((), True, ("216.24.57.1",))
        (ar, _), v6 = self.run_pair()
        self.cf_request.assert_not_called()
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_unconfirmed_one_family_write_invalidates_unchanged_peer_checkpoint(self):
        self.load_healthy()
        self.states["AAAA"]["providers"]["desec"] = list(BASE_V6)
        self.states["AAAA"]["desec_managed"] = []
        self.values["AAAA"] = c.Snapshot(BASE_V6, 900)
        self.request.side_effect = BulkAPIError("simulated timeout", uncertain=True)
        (ar, ast), v6 = self.run_pair()
        self.request.assert_called_once()
        self.invalidate["A"].assert_called_once()
        self.assertIsNone(ast["providers"]["desec"])
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_ambiguous_write_never_repeated(self):
        self.request.side_effect = BulkAPIError("simulated timeout", uncertain=True)
        (ar, ast), v6 = self.run_pair()
        self.request.assert_called_once()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertIsNone(ast["providers"]["desec"])
        self.assertFalse(v6["api_verified"])

    def test_partial_readback_never_claims_verified(self):
        def partial(method, url, payload):
            self.patch(method, url, [item for item in payload if item["type"] == "A"])
        self.request.side_effect = partial
        (ar, ast), v6 = self.run_pair()
        self.request.assert_called_once()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertIsNone(ast["providers"]["desec"])
        self.assertFalse(v6["api_verified"])

    def test_superseded_issue_blocks_bulk_after_planning(self):
        def late_stop():
            self.issues["AAAA"] = c.MaintenanceState("closed")
            return self.values["AAAA"]
        self.ds["AAAA"].snapshot.side_effect = late_stop
        (ar, _), v6 = self.run_pair()
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_ambiguous_response_settled_by_both_readbacks(self):
        def applied(method, url, payload):
            self.patch(method, url, payload)
            raise BulkAPIError("simulated lost response", uncertain=True)
        self.request.side_effect = applied
        (ar, _), v6 = self.run_pair()
        self.request.assert_called_once()
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertTrue(v6["api_verified"])

    def test_cli_saves_both_real_controller_checkpoints_on_one_write(self):
        self.load_healthy()
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            env = {**ENV, "GITHUB_REPOSITORY": a.n.REPOSITORY, "GITHUB_REF": "refs/heads/main",
                "GITHUB_WORKFLOW_REF": a.n.REPOSITORY + "/" + a.n.WORKFLOW_PATH + "@refs/heads/main",
                "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_ATOMIC_ROUTINE_ENABLED": "true",
                "APEX_DISTRIBUTED_STOP_PRIORITY": "true", "GITHUB_EVENT_NAME": "schedule",
                "APPLY_REQUESTED": "true", "ORDINARY_PREPARATION_SAFE": "true",
                "GITHUB_TOKEN": "mock", "GITHUB_REPOSITORY_ID": "1", "GITHUB_OUTPUT": str(root / "out"),
                "DNS_STATE_PATH": str(root / "aaaa" / "state.json"), "IPV4_STATE_PATH": str(root / "a-state.json"),
                "CLOUDFLARE_APEX_AAAA_TOKEN": "mock", "DESEC_APEX_A_TOKEN": "mock",
                "DESEC_APEX_AAAA_TOKEN": "mock", "DESEC_APEX_BULK_TOKEN": "mock"}
            stack.enter_context(patch.dict(os.environ, env, clear=True))
            stack.enter_context(patch.object(c, "read_maintenance_state", return_value=c.MaintenanceState("closed")))
            stack.enter_context(patch.object(a, "CloudflareA", return_value=self.cf["A"]))
            stack.enter_context(patch.object(d, "Cloudflare", return_value=self.cf["AAAA"]))
            stack.enter_context(patch.object(a, "DeSECA", return_value=self.ds["A"]))
            stack.enter_context(patch.object(c, "DeSEC", return_value=self.ds["AAAA"]))
            stack.enter_context(patch.object(a, "verify_publication", return_value=True))
            for kind, module in (("A", a), ("AAAA", m)):
                store = Mock()
                store.restore.return_value = (self.states[kind], None)
                stack.enter_context(patch.object(module, "Store", return_value=store))
                stack.enter_context(patch.object(module, "OwnershipStore"))
            transport = Mock(request=self.request, snapshot_pair=Mock(side_effect=lambda: dict(self.values)))
            stack.enter_context(patch("desec_bulk_transport.BulkTransport", return_value=transport))
            argv = ["--a-result-file", str(root / "a.json"), "--aaaa-result-file", str(root / "aaaa.json")]
            self.assertEqual(routine_main(argv), 0)
            self.request.assert_called_once()
            for kind, path in (("A", root / "a-state.json"), ("AAAA", root / "aaaa" / "state.json")):
                self.assertEqual(json.loads(path.read_text())["providers"]["desec"], list(BASES[kind]))
            self.assertTrue((root / "a.json").exists())
            self.assertTrue((root / "aaaa.json").exists())
            self.assertEqual(set((root / "out").read_text().splitlines()), {
                "persist_ipv4=true", "persist_ipv4_ownership=true",
                "persist_dns_state=true", "persist_dns_ownership=true"})
            # Missing prerequisites must stop BEFORE either existing main is called.
            with patch.object(a, "main") as legacy_a, patch.object(d, "main") as legacy_aaaa:
                for key in ("DESEC_APEX_BULK_TOKEN", "DESEC_APEX_ATOMIC_ENABLED",
                            "ORDINARY_PREPARATION_SAFE", "APEX_DISTRIBUTED_STOP_PRIORITY"):
                    with self.subTest(key=key), patch.dict(os.environ, {key: ""}):
                        self.assertEqual(routine_main(argv), 1)
                legacy_a.assert_not_called()
                legacy_aaaa.assert_not_called()

    def test_durable_healthy_joined_cli_reads_cloudflare_once_and_no_dns_state_writes(self):
        import apex_switch
        import ordinary_apex
        import ordinary_state
        from test_ordinary_state import InMemoryStore
        self.load_healthy()
        rows = []
        for kind in BASES:
            for address in TARGETS[kind]:
                row = {"id": f"{len(rows)+1:032x}", "name": c.DOMAIN, "type": kind,
                       "content": address, "ttl": 900, "proxied": False}
                if address in MANAGED[kind]:
                    row["comment"] = d.MANAGED_A_COMMENT if kind == "A" else d.MANAGED_AAAA_COMMENT
                rows.append(row)
        stored = InMemoryStore([ordinary_apex.record(r) for r in rows
                               if r["content"] not in {*MANAGED_A, *MANAGED_V6, "75.2.60.5", "99.83.231.61"}])
        self.states["A"].update(publication_verified=True, saved_at=a.n.stamp(datetime.now(timezone.utc)))
        for kind in BASES:
            self.states[kind]["source"] = list(MANAGED[kind])
        def observe(state, now, result, *, rrtype="AAAA", **kwargs):
            result.update(rounds=[{}], bootstrap_diagnostics={})
            return "sync", MANAGED[rrtype], "DUAL_SYNC"
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            env = {**ENV, "GITHUB_REPOSITORY": a.n.REPOSITORY, "GITHUB_REF": "refs/heads/main",
                "GITHUB_WORKFLOW_REF": a.n.REPOSITORY + "/" + a.n.WORKFLOW_PATH + "@refs/heads/main",
                "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_ATOMIC_ROUTINE_ENABLED": "true",
                "APEX_DISTRIBUTED_STOP_PRIORITY": "true", "GITHUB_EVENT_NAME": "schedule",
                "APEX_ORDINARY_DURABLE_STATE": "true", "ORDINARY_PREPARATION_ALLOWED": "true",
                "APPLY_REQUESTED": "true", "GITHUB_TOKEN": "mock", "GITHUB_REPOSITORY_ID": "1",
                "GITHUB_OUTPUT": str(root / "out"), "DNS_STATE_PATH": str(root / "aaaa" / "state.json"),
                "IPV4_STATE_PATH": str(root / "a-state.json"), "CLOUDFLARE_APEX_AAAA_TOKEN": "mock",
                "DESEC_APEX_A_TOKEN": "mock", "DESEC_APEX_AAAA_TOKEN": "mock", "DESEC_APEX_BULK_TOKEN": "mock"}
            stack.enter_context(patch.dict(os.environ, env, clear=True))
            stack.enter_context(patch.object(c, "read_maintenance_state", return_value=c.MaintenanceState("open")))
            stack.enter_context(patch.object(apex_switch, "guard_mutation"))
            stack.enter_context(patch.object(ordinary_state, "store", return_value=stored))
            cf_get = stack.enter_context(patch.object(d.Cloudflare, "request", return_value={
                "success": True, "result": rows, "result_info": {"total_pages": 1, "total_count": len(rows)}}))
            stack.enter_context(patch.object(d, "observe_managed_source", side_effect=observe))
            stack.enter_context(patch.object(a, "DeSECA", return_value=self.ds["A"]))
            stack.enter_context(patch.object(c, "DeSEC", return_value=self.ds["AAAA"]))
            transport = Mock(request=self.request, snapshot_pair=Mock(side_effect=AssertionError("Healthy deSEC read")))
            stack.enter_context(patch("desec_bulk_transport.BulkTransport", return_value=transport))
            for kind, module in (("A", a), ("AAAA", m)):
                store = Mock()
                store.restore.return_value = (self.states[kind], None)
                stack.enter_context(patch.object(module, "Store", return_value=store))
                stack.enter_context(patch.object(module, "OwnershipStore"))
            argv = ["--a-result-file", str(root / "a.json"), "--aaaa-result-file", str(root / "aaaa.json")]
            self.assertEqual(routine_main(argv), 0)
            cf_get.assert_called_once_with("GET", name=c.DOMAIN, page=1)
            self.assertFalse(stored.writes)
            self.assertFalse((root / "a-state.json").exists())
            self.assertFalse((root / "aaaa" / "state.json").exists())
            self.request.assert_not_called()
            transport.snapshot_pair.assert_not_called()
            for client in self.ds.values():
                client.snapshot.assert_not_called()
                client.minimum_ttl.assert_not_called()
            # Invalid ordinary admission, or a failed ordinary transition, must
            # prevent both managed controllers from ever starting.
            with patch.object(a, "main") as a_main, patch.object(d, "main") as aaaa_main:
                with patch.dict(os.environ, {"ORDINARY_PREPARATION_ALLOWED": "false"}):
                    self.assertEqual(routine_main(argv), 1)
                with patch.object(apex_switch, "ordinary_tick", side_effect=c.ControllerError("unconfirmed")):
                    self.assertEqual(routine_main(argv), 1)
                a_main.assert_not_called()
                aaaa_main.assert_not_called()

    def assert_emergency_withdrawn(self, ar, v6):
        self.request.assert_called_once()
        self.assertEqual({item["type"]: tuple(item["records"])
                          for item in self.request.call_args.args[2]}, BASES)
        self.assertEqual(ar["status"], "AUTO_WITHDRAWN")
        self.assertEqual(ar["providers"]["cloudflare"], "RETAINED_DNS_DOWN")
        self.assertEqual(v6["providers"]["cloudflare"]["code"], "CF_RETAINED_DNS_DOWN")
        self.assertTrue(v6["api_verified"])
        self.cf_request.assert_not_called()
        for cf in self.cf.values():
            cf.replace.assert_not_called()
        self.assertEqual(self.values["A"].records, BASE_A)
        self.assertEqual(self.values["AAAA"].records, BASE_V6)

    def test_cf_dns_down_atomic_removal_only_retains_cloudflare(self):
        self.load_healthy()
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.assert_emergency_withdrawn(ar, v6)

    def test_cf_api_unavailable_exact_verified_checkpoint(self):
        self.load_healthy()
        for cf in self.cf.values():
            cf.apex_snapshot.side_effect = d.CFError("CF_API_TRANSPORT")
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.assert_emergency_withdrawn(ar, v6)

    def test_cf_api_auth_failure_is_not_dns_down_exception(self):
        self.load_healthy()
        self.cf["A"].apex_snapshot.side_effect = d.CFError("CF_API_HTTP_403")
        (_, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertFalse(v6["api_verified"])

    def test_cf_api_unavailable_without_verified_checkpoint(self):
        self.load_healthy()
        self.states["A"]["providers"]["desec"] = None
        self.cf["A"].apex_snapshot.side_effect = d.CFError("CF_API_HTTP_503")
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_cf_api_unavailable_stale_desec_checkpoint(self):
        self.load_healthy()
        self.cf["AAAA"].apex_snapshot.side_effect = d.CFError("CF_API_TRANSPORT")
        self.values["AAAA"] = c.Snapshot(tuple(sorted(BASE_V6 + MANAGED_V6[:1])), 900)
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_emergency_never_adds_missing_ordinary(self):
        self.load_healthy()
        self.values["AAAA"] = c.Snapshot(MANAGED_V6, 900)
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_emergency_never_changes_ttl(self):
        self.load_healthy()
        self.values["A"] = c.Snapshot(TARGETS["A"], 1200)
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_emergency_cannot_remove_previous_ordinary_even_if_recognized(self):
        self.load_healthy()
        # Previous ordinary address is recognizable, but not managed-owned.
        old = "8.8.4.4"
        self.states["A"]["known_desec"] = sorted((*TARGETS["A"], old))
        self.values["A"] = c.Snapshot(tuple(sorted((*TARGETS["A"], old))), 900)
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_emergency_cf_recovers_with_changed_baseline(self):
        self.load_healthy()
        # API unavailable during planning; recovers with a new ordinary address.
        changed = a.CFIPv4State(cf_state("A", MANAGED_A).records, True,
                                tuple(sorted((*BASE_A, "8.8.4.4"))))
        self.cf["A"].apex_snapshot.side_effect = [d.CFError("CF_API_TRANSPORT"), changed]
        (ar, _), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.request.assert_not_called()
        self.assertEqual(ar["status"], "PARTIAL")
        self.assertFalse(v6["api_verified"])

    def test_emergency_recovery_restores_managed_after_verified_source(self):
        self.load_healthy()
        (ar, ast), v6 = self.run_pair("withdraw", "DUAL_DNS_DOWN")
        self.assert_emergency_withdrawn(ar, v6)
        self.states = {"A": ast, "AAAA": v6["checkpoint"]}
        self.request.reset_mock()
        (ar, _), v6 = self.run_pair()
        self.request.assert_called_once()
        self.assertEqual(ar["status"], "ACTIVE")
        self.assertTrue(v6["destinations_verified"])
        self.assertEqual(v6["providers"]["desec"]["verification"], "API")
        self.assertEqual({kind: self.values[kind].records for kind in BASES}, TARGETS)



if __name__ == "__main__":
    unittest.main()
