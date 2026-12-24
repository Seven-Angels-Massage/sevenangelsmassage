import base64
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import MagicMock, Mock, patch

import apex_switch as switch
import controller as dns
import ordinary_apex as ordinary
import ordinary_state as state
import test_apex_switch as fixtures
from test_apex_switch import row, snapshot


class InMemoryStore:
    def __init__(self, records):
        self.payload = state.initial(records)
        self.writes = []
        self.revision = "rev"

    def read(self):
        return self.payload, self.revision

    @property
    def records(self):
        return self.payload["records"]

    def save(self, payload, revision):
        assert revision == self.revision
        self.payload = state.validate_state(payload)
        self.writes.append(self.payload)
        self.revision = f"rev-{len(self.writes)}"
        return self.revision


class DurableInventoryTests(unittest.TestCase):
    opened = dns.MaintenanceState("open")
    closed = dns.MaintenanceState("closed", closed_at="2026-12-12T00:00:00Z")

    def setUp(self):
        self.cf, self.clients, journal = fixtures.SwitchTests().configured()
        self.store = InMemoryStore(journal["records"])

    def test_plain_storage_no_expiry_or_key_dependency(self):
        data = state.encode(self.store.payload)
        self.assertIn(self.store.records[0]["content"].encode(), data)
        self.assertEqual(state.decode(data), self.store.payload)
        self.assertEqual(state.decode(data)["version"], 3)
        self.assertNotIn("sealed", json.loads(data))
        with self.assertRaises(dns.ControllerError):
            state.decode(b'{"sealed":"old ciphertext"}')
        with patch.dict(os.environ, {"GITHUB_TOKEN": "mock-token"}, clear=True):
            self.assertIsInstance(state.store(Mock()), state.Store)

    def test_manual_open_add_change_remove_and_noop(self):
        self.cf.rows["f" * 32] = row("8.8.8.8", "Manual", tags=["source:manual"])
        self.cf.rows["e" * 32] = row("2001:4860:4860::8888", "Manual")
        self.cf.rows["0" * 31 + "1"] = row("216.24.57.2", "Render changed")
        def reconcile():
            return state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                                 self.opened, lambda: self.opened).journal(self.opened)
        learned = reconcile()["records"]
        self.assertEqual({r["content"] for r in learned}, {"8.8.8.8", "2001:4860:4860::8888",
                         "216.24.57.2", fixtures.SwitchTests.ordinary_aaaa})
        self.assertEqual(reconcile()["records"], learned)
        self.assertEqual(len(self.store.writes), 1)
        del self.cf.rows["f" * 32]
        self.assertNotIn("8.8.8.8", {r["content"] for r in reconcile()["records"]})
        self.assertEqual(len(self.store.writes), 2)

    def test_stop_absence_keeps_inventory_and_manual_adds_are_learned(self):
        original = self.store.records
        state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                      self.closed, lambda: self.closed, explicit=True)
        self.store.writes.clear()
        for identifier, _ in ordinary.ordinary(ordinary.inventory(self.cf)).values():
            del self.cf.rows[identifier]
        self.assertEqual(state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                         self.closed, lambda: self.closed).journal(self.closed)["records"], original)
        self.assertFalse(self.store.writes)
        self.cf.rows["f" * 32] = row("8.8.8.8", "New while stopped")
        saved = state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                              self.closed, lambda: self.closed)
        self.assertEqual(set(r["content"] for r in saved.payload["records"]),
                         {r["content"] for r in original} | {"8.8.8.8"})
        self.assertEqual(len(self.store.writes), 1)
        with self.assertRaises(dns.ControllerError):
            state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                          self.opened, lambda: self.opened)

    def test_reassigned_address_cannot_be_restored_as_ordinary(self):
        self.cf.rows["0" * 31 + "1"] = row(fixtures.SwitchTests.ordinary_a, switch.MANAGED[4]["A"])
        with self.assertRaises(dns.ControllerError):
            state.learn(self.store.records, ordinary.inventory(self.cf))

    def test_new_manual_addition_is_not_saved_after_issue_race(self):
        self.cf.rows["f" * 32] = row("8.8.8.8")
        with self.assertRaises(dns.ControllerError):
            state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                          self.opened, lambda: self.closed)
        self.assertFalse(self.store.writes)

    def test_github_exact_branch_cas_and_verified_readback(self):
        session = Mock()
        remote = {"data": state.encode(self.store.payload)}
        def request(method, url, **kwargs):
            self.assertEqual(url, state.URL)
            self.assertTrue(kwargs["verify"])
            self.assertFalse(kwargs["allow_redirects"])
            if method == "GET":
                self.assertEqual(kwargs["params"], {"ref": state.BRANCH})
                return Mock(status_code=200, json=lambda: {
                    "type": "file", "encoding": "base64", "sha": state.blob_sha(remote["data"]),
                    "content": base64.b64encode(remote["data"]).decode()})
            self.assertEqual(method, "PUT")
            body = kwargs["json"]
            self.assertEqual(body["branch"], state.BRANCH)
            self.assertEqual(body["sha"], state.blob_sha(remote["data"]))
            remote["data"] = base64.b64decode(body["content"])
            return Mock(status_code=200)
        session.request.side_effect = request
        store = state.Store(session, "mock-token")
        payload, revision = store.read()
        changed = {**payload, "records": payload["records"] + [row("8.8.8.8")]}
        self.assertEqual(store.save(changed, revision), state.blob_sha(state.encode(changed)))
        self.assertEqual(remote["data"], state.encode(changed))
        self.assertEqual([c.args[0] for c in session.request.call_args_list], ["GET", "PUT", "GET"])
        self.assertEqual([entry["method"] for entry in store.timings_ms], ["GET", "PUT", "GET"])
        self.assertTrue(all(entry["elapsed_ms"] >= 0 for entry in store.timings_ms))
        self.assertNotIn("mock-token", json.dumps(store.timings_ms))

    def test_git_blob_mismatch_and_invalid_state_refused(self):
        session = Mock()
        store = state.Store(session, "mock-token")
        data = state.encode(self.store.payload)
        for content, sha in ((data, "0" * 40), (b'{"version":2}', state.blob_sha(b'{"version":2}'))):
            session.request.return_value = Mock(status_code=200, json=lambda: {
                "type": "file", "encoding": "base64", "sha": sha,
                "content": base64.b64encode(content).decode()})
            with self.assertRaises(dns.ControllerError):
                store.read()
        self.assertEqual([c.args[0] for c in session.request.call_args_list], ["GET", "GET"])

    def test_changed_readback_is_not_retried(self):
        session = Mock()
        store = state.Store(session, "mock-token")
        old = state.encode(self.store.payload)
        changed = {**self.store.payload, "records": self.store.records + [row("8.8.8.8")]}
        session.request.side_effect = [Mock(status_code=200), Mock(status_code=200, json=lambda: {
            "type": "file", "encoding": "base64", "sha": state.blob_sha(old),
            "content": base64.b64encode(old).decode()})]
        with self.assertRaisesRegex(dns.ControllerError, "readback differs"):
            store.save(changed, state.blob_sha(old))
        self.assertEqual([c.args[0] for c in session.request.call_args_list], ["PUT", "GET"])

    def test_missing_or_conflicting_state_fails_closed(self):
        session = Mock()
        store = state.Store(session, "mock-token")
        session.request.return_value = Mock(status_code=404)
        with self.assertRaises(dns.ControllerError):
            store.read()
        session.request.return_value = Mock(status_code=409)
        with self.assertRaises(dns.ControllerError):
            store.save(self.store.payload, "1" * 40)
        self.assertEqual([c.args[0] for c in session.request.call_args_list], ["GET", "PUT"])


class ControllerDurabilityTests(unittest.TestCase):
    def test_real_switch_stop_start_learns_manual_additions_and_submits_both_providers_concurrently(self):
        cf, clients, journal = fixtures.SwitchTests().configured()
        durable = InMemoryStore(journal["records"])
        # Add one ordinary A and AAAA manually after last observation.
        cf.rows["e" * 32] = row("8.8.8.8", "Manual")
        cf.rows["f" * 32] = row("2001:4860:4860::8888", "Manual")
        original = ordinary.inventory(cf)
        barrier = Barrier(2)
        original_request = cf.request
        def cf_request(*args, **kwargs):
            self.assertEqual(len(durable.writes), 1)  # saved before either write
            self.assertEqual(durable.payload["phase"], "paused")
            barrier.wait(timeout=2)
            return original_request(*args, **kwargs)
        cf.request = cf_request
        session = Mock()
        def ds_request(method, url, *, json=None, **kwargs):
            if method == "GET":
                self.assertEqual(url, dns.API_BULK)
                return Mock(status_code=200, headers={}, json=Mock(return_value=[
                    {"domain": dns.DOMAIN, "subname": "", "type": kind,
                     "ttl": api.current.ttl, "touched": "2026-12-12T00:00:00Z",
                     "records": list(api.current.records)}
                    for kind, api in clients.items() if api.current]))
            self.assertEqual(method, "PATCH")
            self.assertEqual(len(durable.writes), 1)
            self.assertEqual({item["type"] for item in json}, {"A", "AAAA"})
            barrier.wait(timeout=2)  # serial submission would break this test
            for item in json:
                clients[item["type"]].current = snapshot(*item["records"])
            return Mock(status_code=204)
        session.request.side_effect = ds_request
        for control in (fixtures.SwitchTests.closed, fixtures.SwitchTests.opened):
            with TemporaryDirectory() as directory:
                env = {"APEX_ORDINARY_DURABLE_STATE": "true", "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
                       "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_BULK_TOKEN": "test-bulk",
                       "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf",
                       "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary.md"),
                       "APEX_SWITCH_TARGET_PATH": str(Path(directory) / "target.json")}
                with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
                      patch.object(switch, "guard_mutation"), patch("apex_priority.guard_mutation"),
                      patch.object(switch, "read_event", return_value=(32, control.state, control.closed_at, switch.chat.utcnow())),
                      patch.object(switch, "read_issue", return_value=control),
                      patch.object(state, "store", return_value=durable) as store_factory,
                      patch.object(switch, "ordinary_journal") as legacy,
                      patch.object(switch, "candidates") as discovery,
                      patch.object(switch.managed_discovery, "enabled", return_value=True),
                      patch.object(switch.managed_discovery, "run") as interruptible_discovery,
                      patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
                      patch.object(switch.ipv4, "DeSECA") as legacy_a,
                      patch.object(switch.dns, "DeSEC") as legacy_aaaa,
                      patch.object(switch.requests, "Session") as factory,
                      patch.object(ordinary, "output") as output):
                    state_session = Mock()
                    factory.side_effect = [MagicMock(__enter__=Mock(return_value=state_session),
                                                __exit__=Mock(return_value=False)),
                                           MagicMock(__enter__=Mock(return_value=session),
                                                __exit__=Mock(return_value=False))]
                    switch.switch("apply")
                    output.assert_called_once_with("applied", "true")
                    # GitHub and deSEC each reuse their own independent session.
                    store_factory.assert_called_once_with(state_session)
                    self.assertEqual(factory.call_count, 2)
                    legacy_a.assert_not_called()
                    legacy_aaaa.assert_not_called()
                    state_session.request.assert_not_called()
                    legacy.assert_not_called()
                    discovery.assert_not_called()
                    interruptible_discovery.assert_not_called()
                after = ordinary.inventory(cf)
                if control.state == "closed":
                    self.assertFalse(ordinary.ordinary(after))
                else:
                    self.assertEqual({ip: r for ip, (_, r) in after.items()},
                                     {ip: r for ip, (_, r) in original.items()})
        self.assertEqual(len(durable.writes), 2)
        self.assertEqual(durable.payload["phase"], "active")
        self.assertEqual(len(cf.writes), 2)
        self.assertEqual([call.args[0] for call in session.request.call_args_list],
                         ["GET", "GET", "PATCH", "GET"] * 2)

    def test_actual_routine_tick_learns_open_and_closed_manual_input(self):
        cf, clients, journal = fixtures.SwitchTests().configured()
        durable = InMemoryStore(journal["records"])
        cf.rows["e" * 32] = row("8.8.8.8", "Manual")
        env = {"APEX_ORDINARY_DURABLE_STATE": "true", "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
               "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_ATOMIC_ROUTINE_ENABLED": "true",
               "GITHUB_EVENT_NAME": "schedule", "DESEC_APEX_BULK_TOKEN": "test-bulk",
               "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf"}
        session = Mock()
        def ds_request(method, url, *, json=None, **kwargs):
            self.assertEqual(url, dns.API_BULK)
            if method == "GET":
                return Mock(status_code=200, headers={}, json=Mock(return_value=[
                    {"domain": dns.DOMAIN, "subname": "", "type": kind,
                     "ttl": api.current.ttl, "touched": "2026-12-12T00:00:00Z",
                     "records": list(api.current.records)}
                    for kind, api in clients.items() if api.current]))
            self.assertEqual(method, "PATCH")
            for item in json:
                clients[item["type"]].current = snapshot(*item["records"])
            return Mock(status_code=204)
        session.request.side_effect = ds_request
        with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
              patch.object(switch, "guard_mutation"), patch("apex_priority.guard_mutation"),
              patch.object(switch, "read_issue", return_value=fixtures.SwitchTests.opened) as control,
              patch.object(state, "store", return_value=durable),
              patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
              patch.object(switch.ipv4, "DeSECA") as legacy_a,
              patch.object(switch.dns, "DeSEC") as legacy_aaaa,
              patch.object(switch.requests, "Session") as factory,
              patch.object(ordinary, "output") as output):
            factory.return_value.__enter__.return_value = session
            switch.ordinary_tick()
            self.assertEqual(len(durable.writes), 1)
            self.assertFalse(cf.writes)
            self.assertFalse(session.request.called)
            switch.ordinary_tick()
            self.assertEqual(len(durable.writes), 1)
            # Persist the explicit STOP fence before simulating withdrawal.
            state.prepare(durable, durable.read(), ordinary.inventory(cf),
                          fixtures.SwitchTests.closed, lambda: fixtures.SwitchTests.closed, explicit=True)
            for identifier, _ in ordinary.ordinary(ordinary.inventory(cf)).values():
                del cf.rows[identifier]
            for kind, api in clients.items():
                api.current = snapshot(*(ip for ip, (_, r) in ordinary.inventory(cf).items()
                                         if r["type"] == kind))
            cf.rows["f" * 32] = row("2001:4860:4860::8888", "New during STOP")
            control.return_value = fixtures.SwitchTests.closed
            self.assertIsNone(switch.ordinary_tick())
            self.assertIn("2001:4860:4860::8888", {r["content"] for r in durable.records})
            self.assertFalse(ordinary.ordinary(ordinary.inventory(cf)))
            self.assertEqual(len(durable.writes), 3)
            self.assertEqual(len(cf.writes), 1)
            switch.ordinary_tick()
            self.assertEqual(len(durable.writes), 3)
            self.assertEqual(len(cf.writes), 1)
            self.assertEqual(output.call_count, 4)
            # deSEC never contained the new value: no unnecessary write.
            self.assertEqual([call.args[0] for call in session.request.call_args_list],
                             ["GET", "GET"])
            legacy_a.assert_not_called()
            legacy_aaaa.assert_not_called()

    def test_one_prewrite_round_still_refuses_changed_source_desec_or_issue(self):
        from desec_atomic import AtomicUpdateError
        for drift in ("cloudflare", "desec", "issue"):
            with self.subTest(drift=drift):
                cf, clients, journal = fixtures.SwitchTests().configured()
                prior = ordinary.inventory(cf)
                snapshots = {kind: api.snapshot() for kind, api in clients.items()}
                expected = fixtures.SwitchTests.closed
                plan = switch.plan_switch(32, expected, prior, snapshots, journal=journal)
                transport = Mock()
                transport.snapshot_pair.return_value = snapshots
                control = Mock(return_value=expected)
                if drift == "cloudflare":
                    cf.rows["f" * 32] = row("8.8.8.8", "Manual changed before write")
                elif drift == "desec":
                    transport.snapshot_pair.return_value = {**snapshots, "AAAA": snapshot("2001:4860:4860::8888")}
                else:
                    # Last issue read changes after deSEC preflight.
                    control.side_effect = [expected, expected, fixtures.SwitchTests.opened]
                with self.assertRaises((dns.ControllerError, AtomicUpdateError)):
                    switch.apply_once(cf, {}, prior, snapshots, plan, control, expected,
                                      bulk_token="test-bulk", parallel_ordinary=True,
                                      bulk_transport=transport)
                self.assertFalse(cf.writes)
                transport.request.assert_not_called()
                transport.snapshot_pair.assert_called_once()

    def test_parallel_rejection_reports_partial_without_reissuing_either_provider(self):
        from dual_controller import CFError
        cf, clients, journal = fixtures.SwitchTests().configured(failure=CFError("rejected"))
        before = ordinary.inventory(cf)
        expected = fixtures.SwitchTests.closed
        snapshots = {kind: api.snapshot() for kind, api in clients.items()}
        plan = switch.plan_switch(32, expected, before, snapshots, journal=journal)
        session = Mock()
        def ds_request(method, url, *, json, **kwargs):
            for item in json:
                clients[item["type"]].current = snapshot(*item["records"])
            return Mock(status_code=204)
        session.request.side_effect = ds_request
        with patch.object(switch.requests, "Session") as factory, patch("apex_priority.guard_mutation"):
            factory.return_value.__enter__.return_value = session
            outcomes = switch.apply_once(cf, clients, before, snapshots, plan, lambda: expected,
                                         expected, bulk_token="test-bulk", parallel_ordinary=True)
        self.assertIn("Unconfirmed", outcomes["Cloudflare"])
        self.assertEqual(outcomes["deSEC A"], "API verified")
        self.assertEqual(len(cf.writes), 1)
        self.assertEqual(session.request.call_count, 1)

    def test_open_tick_before_verified_start_holds_and_never_erases_inventory(self):
        cf, _, journal = fixtures.SwitchTests().configured()
        durable = InMemoryStore(journal["records"])
        state.prepare(durable, durable.read(), ordinary.inventory(cf), fixtures.SwitchTests.closed,
                      lambda: fixtures.SwitchTests.closed, explicit=True)
        for identifier, _ in ordinary.ordinary(ordinary.inventory(cf)).values():
            del cf.rows[identifier]
        reopened = dns.MaintenanceState("open", updated_at="2026-12-12T00:01:00Z")
        env = {"APEX_ORDINARY_DURABLE_STATE": "true", "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
               "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_ATOMIC_ROUTINE_ENABLED": "true",
               "GITHUB_EVENT_NAME": "schedule", "DESEC_APEX_BULK_TOKEN": "test-bulk",
               "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf"}
        with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
              patch.object(switch, "guard_mutation"), patch.object(switch, "read_issue", return_value=reopened),
              patch.object(state, "store", return_value=durable),
              patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
              patch.object(ordinary, "output") as output):
            with self.assertRaisesRegex(dns.ControllerError, "explicit verified switch"):
                switch.ordinary_tick()
            output.assert_not_called()
            self.assertEqual(len(durable.writes), 1)
            self.assertEqual(durable.records, state.validate(journal["records"]))

    def test_real_immediate_manual_deletions_survive_stop_and_start(self):
        cf, clients, journal = fixtures.SwitchTests().configured()
        durable = InMemoryStore(journal["records"])
        removed = {r["content"] for r in journal["records"]}
        # Remove one A and one AAAA manually between routine ticks while
        # both stale values are still published at deSEC.
        for identifier, _ in ordinary.ordinary(ordinary.inventory(cf)).values():
            del cf.rows[identifier]
        new = {"8.8.8.8", "2001:4860:4860::8888"}
        cf.rows["e" * 32] = row("8.8.8.8", "Manual A")
        cf.rows["f" * 32] = row("2001:4860:4860::8888", "Manual AAAA")
        session = Mock()
        def ds_request(method, url, *, json=None, **kwargs):
            if method == "GET":
                self.assertEqual(url, dns.API_BULK)
                return Mock(status_code=200, headers={}, json=Mock(return_value=[
                    {"domain": dns.DOMAIN, "subname": "", "type": kind,
                     "ttl": api.current.ttl, "touched": "2026-12-12T00:00:00Z",
                     "records": list(api.current.records)}
                    for kind, api in clients.items() if api.current]))
            self.assertEqual(method, "PATCH")
            self.assertEqual(durable.payload["phase"], "paused")
            self.assertEqual({r["content"] for r in durable.records}, new)
            self.assertEqual({r["content"] for r in durable.payload["retired"]}, removed)
            for item in json:
                clients[item["type"]].current = snapshot(*item["records"])
            return Mock(status_code=204)
        session.request.side_effect = ds_request
        with TemporaryDirectory() as directory:
            env = {"APEX_ORDINARY_DURABLE_STATE": "true", "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
                   "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_BULK_TOKEN": "test-bulk",
                   "DESEC_APEX_A_TOKEN": "test-a", "DESEC_APEX_AAAA_TOKEN": "test-aaaa",
                   "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf",
                   "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary.md"),
                   "APEX_SWITCH_TARGET_PATH": str(Path(directory) / "target.json")}
            with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
                  patch.object(switch, "guard_mutation"), patch("apex_priority.guard_mutation"),
                  patch.object(switch, "read_event") as event, patch.object(switch, "read_issue") as issue,
                  patch.object(state, "store", return_value=durable),
                  patch.object(switch.cloudflare, "Cloudflare", return_value=cf),
                  patch.object(switch.ipv4, "DeSECA", return_value=clients["A"]),
                  patch.object(switch.dns, "DeSEC", return_value=clients["AAAA"]),
                  patch.object(switch.requests, "Session") as factory, patch.object(ordinary, "output")):
                factory.return_value.__enter__.return_value = session
                for control in (fixtures.SwitchTests.closed, fixtures.SwitchTests.opened):
                    event.return_value = (32, control.state, control.closed_at, switch.chat.utcnow())
                    issue.return_value = control
                    switch.switch("apply")
                    ds_addresses = {ip for api in clients.values() if api.current for ip in api.current.records}
                    self.assertFalse(ds_addresses & removed)
                    live = set(ordinary.ordinary(ordinary.inventory(cf)))
                    self.assertEqual(live, set() if control.state == "closed" else new)
                    self.assertEqual(ds_addresses & new, live)
                    self.assertIn(ordinary.NETLIFY_ADDRESS, ds_addresses)
                    self.assertIn("1.1.1.1", ds_addresses)
            self.assertEqual(durable.payload["phase"], "active")
            self.assertFalse(durable.payload["retired"])
            self.assertEqual({r["content"] for r in durable.records}, new)
            self.assertEqual(len(durable.writes), 2)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.cf, self.clients, journal = fixtures.SwitchTests().configured()
        self.store = InMemoryStore(journal["records"])
        self.opened = dns.MaintenanceState("open", updated_at="2026-12-12T06:00:00Z")
        self.closed = dns.MaintenanceState("closed", closed_at="2026-12-12T06:01:00Z")

    def prepare(self, issue, *, explicit=False):
        return state.prepare(self.store, self.store.read(), ordinary.inventory(self.cf),
                             issue, lambda: issue, explicit=explicit)

    def test_manual_removals_of_both_types_after_unrelated_issue_edit(self):
        edited = dns.MaintenanceState("open", updated_at="2026-12-12T06:00:30Z")
        removed = {r["content"] for r in self.store.records}
        for identifier, _ in ordinary.ordinary(ordinary.inventory(self.cf)).values():
            del self.cf.rows[identifier]
        prepared = self.prepare(edited)
        self.assertEqual(prepared.payload["records"], [])
        self.assertEqual(prepared.retired, removed)
        self.assertEqual(prepared.payload["phase"], "active")
        self.prepare(edited)
        self.assertEqual(len(self.store.writes), 1)
        # Keep stale deSEC evidence through a subsequent STOP, even if
        # the inventory was updated on an earlier routine tick.
        stopped = self.prepare(self.closed, explicit=True)
        self.assertEqual(stopped.retired, removed)
        plan = switch.plan_switch(32, self.closed, ordinary.inventory(self.cf),
                                  {kind: api.snapshot() for kind, api in self.clients.items()},
                                  journal=stopped.journal(self.closed), history=stopped.retired)
        self.assertFalse(removed & {ip for values in plan.desec_targets.values() for ip in values})

    def test_pending_stop_routine_cannot_reinterpret_absence(self):
        with self.assertRaisesRegex(dns.ControllerError, "explicit verified switch"):
            self.prepare(self.closed)
        self.assertFalse(self.store.writes)
        first = self.prepare(self.closed, explicit=True)
        # Simulate a partial withdrawal or an ambiguous error.
        first_id = next(iter(ordinary.ordinary(ordinary.inventory(self.cf)).values()))[0]
        del self.cf.rows[first_id]
        again = self.prepare(self.closed, explicit=True)
        self.assertEqual(first.payload, again.payload)
        self.assertEqual(len(self.store.writes), 1)
        with self.assertRaisesRegex(dns.ControllerError, "explicit verified switch"):
            self.prepare(self.opened)
        self.assertEqual(self.store.payload["phase"], "paused")

    def test_failed_start_never_marks_active_and_manual_deletion_cannot_erase_backup(self):
        prior = self.prepare(self.closed, explicit=True)
        for identifier, _ in ordinary.ordinary(ordinary.inventory(self.cf)).values():
            del self.cf.rows[identifier]
        attempt = self.prepare(self.opened, explicit=True)
        self.assertEqual(attempt.payload["records"], prior.payload["records"])
        self.assertEqual(attempt.payload["phase"], "paused")
        with self.assertRaises(dns.ControllerError):
            state.finish_start(self.store, attempt, self.opened, lambda: self.closed)
        self.assertEqual(self.store.payload["phase"], "paused")
        with self.assertRaises(dns.ControllerError):
            self.prepare(self.opened)
        # A verified retry, not merely the reopened issue, admits learning.
        state.finish_start(self.store, attempt, self.opened, lambda: self.opened)
        self.assertEqual(self.store.payload["phase"], "active")

    def test_removal_evidence_pruned_only_on_confirmed_absence_and_readd_clears_it(self):
        wanted = self.store.records[0]
        ip = wanted["content"]
        identifier = ordinary.inventory(self.cf)[ip][0]
        del self.cf.rows[identifier]
        prepared = self.prepare(self.opened)
        self.assertEqual(prepared.retired, {ip})
        still_present = state.prune_retired(self.store, prepared, {ip}, self.opened, lambda: self.opened)
        self.assertEqual(still_present.retired, {ip})
        self.assertEqual(len(self.store.writes), 1)
        absent = state.prune_retired(self.store, still_present, set(), self.opened, lambda: self.opened)
        self.assertEqual(absent.retired, set())
        self.assertEqual(len(self.store.writes), 2)
        self.cf.rows[identifier] = wanted
        self.assertIn(ip, {r["content"] for r in self.prepare(self.opened).payload["records"]})
        del self.cf.rows[identifier]
        self.assertIn(ip, self.prepare(self.opened).retired)
        self.cf.rows[identifier] = wanted
        self.assertNotIn(ip, self.prepare(self.opened).retired)

    def test_reclassification_does_not_tombstone_managed_or_protected_addresses(self):
        ip = fixtures.SwitchTests.ordinary_a
        identifier = ordinary.inventory(self.cf)[ip][0]
        self.cf.rows[identifier] = row(ip, switch.MANAGED[4]["A"])
        prepared = self.prepare(self.opened)
        self.assertNotIn(ip, {r["content"] for r in prepared.payload["records"]})
        self.assertNotIn(ip, prepared.retired)
        self.assertIn(ip, ordinary.inventory(self.cf))

    def test_old_schema_cannot_be_silently_used_as_active_state(self):
        with self.assertRaises(dns.ControllerError):
            state.validate_state({"version": 1, "records": self.store.records})

    def test_actual_routine_removal_retains_evidence_until_desec_read_confirms(self):
        removed = {r["content"] for r in self.store.records}
        for identifier, _ in ordinary.ordinary(ordinary.inventory(self.cf)).values():
            del self.cf.rows[identifier]
        env = {"APEX_ORDINARY_DURABLE_STATE": "true", "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
               "DESEC_APEX_ATOMIC_ENABLED": "true", "DESEC_APEX_ATOMIC_ROUTINE_ENABLED": "true",
               "GITHUB_EVENT_NAME": "schedule", "DESEC_APEX_BULK_TOKEN": "test-bulk",
               "DESEC_APEX_A_TOKEN": "test-a", "DESEC_APEX_AAAA_TOKEN": "test-aaaa",
               "CLOUDFLARE_APEX_AAAA_TOKEN": "test-cf"}
        with (patch.dict(os.environ, env, clear=True), patch.object(switch, "guard_workflow"),
              patch.object(switch, "guard_mutation"), patch.object(switch, "read_issue", return_value=self.opened),
              patch.object(state, "store", return_value=self.store),
              patch.object(switch.cloudflare, "Cloudflare", return_value=self.cf),
              patch.object(switch.ipv4, "DeSECA", return_value=self.clients["A"]),
              patch.object(switch.dns, "DeSEC", return_value=self.clients["AAAA"]),
              patch.object(switch.BulkTransport, "snapshot_pair", side_effect=lambda: {kind: api.snapshot() for kind, api in self.clients.items()}),
              patch.object(ordinary, "output") as output):
            switch.ordinary_tick()
            self.assertEqual(self.store.records, [])
            self.assertEqual({r["content"] for r in self.store.payload["retired"]}, removed)
            self.assertEqual(len(self.store.writes), 1)
            # Simulate the existing routine controller's successful mirror.
            for api in self.clients.values():
                api.current = snapshot(*(ip for ip in api.current.records if ip not in removed))
            switch.ordinary_tick()
            self.assertEqual(self.store.payload["retired"], [])
            self.assertEqual(len(self.store.writes), 2)
            switch.ordinary_tick()
            self.assertEqual(len(self.store.writes), 2)
            self.assertEqual(output.call_count, 3)
            self.assertFalse(self.cf.writes)


class TTLPolicyTests(unittest.TestCase):
    def setUp(self):
        self.cf, _, journal = fixtures.SwitchTests().configured()
        self.store = InMemoryStore([dict(r) for r in journal["records"]])
        self.opened = dns.MaintenanceState("open")
        for r in self.cf.rows.values():
            r["ttl"] = 900
        self.snapshots = {k: dns.Snapshot(tuple(sorted(r["content"] for r in self.cf.rows.values()
                                                     if r["type"] == k)), 900) for k in switch.VALIDATE}
        self.sent = []
        self.cf.request = Mock(side_effect=self.batch)

    def batch(self, method, *, payload):
        self.assertEqual(method, "POST")
        self.assertEqual(set(payload), {"patches"})
        for item in payload["patches"]:
            self.assertEqual(set(item), {"id", "ttl"})
            self.assertEqual(item["ttl"], switch.TTL)
            self.cf.rows[item["id"]]["ttl"] = item["ttl"]

    def send(self, body):
        self.assertEqual(body, [dict(subname="", type=k, ttl=switch.TTL) for k in switch.VALIDATE])
        self.sent.append(body)
        self.snapshots = {k: snapshot(*v.records) for k, v in self.snapshots.items()}

    def apply(self):
        with (patch.object(switch, "guard_mutation"),
              patch.object(switch.BulkTransport, "snapshot_pair", side_effect=lambda: self.snapshots),
              patch.object(switch.BulkTransport, "_send", side_effect=self.send)):
            return switch.normalize_apex_ttl(self.cf, self.cf.list_name(dns.DOMAIN), self.store,
                self.store.read(), self.opened, lambda: self.opened, "fixture")

    def test_dynamic_and_idle(self):
        self.apply()
        self.apply()
        self.assertEqual(len(self.sent), 1)
        self.cf.request.assert_called_once()
        self.assertTrue(all(r["ttl"] == switch.TTL for r in self.cf.rows.values()))

    def test_stop(self):
        self.opened = dns.MaintenanceState("closed")
        self.assertRaises(dns.ControllerError, self.apply)
        self.cf.request.assert_not_called()

    def test_proxy(self):
        next(iter(self.cf.rows.values()))["proxied"] = True
        self.assertRaises(dns.ControllerError, self.apply)
        self.cf.request.assert_not_called()

    def test_address_drift(self):
        self.snapshots["AAAA"] = None
        self.assertRaises(dns.ControllerError, self.apply)
        self.cf.request.assert_not_called()

    def test_unconfirmed_cf(self):
        self.cf.request.side_effect = None
        self.assertRaises(dns.ControllerError, self.apply)
        self.assertFalse(self.sent)

    def test_changing_source(self):
        current = self.cf.list_name(dns.DOMAIN)
        self.cf.list_name = Mock(side_effect=[current, current[1:]])
        self.assertRaises(dns.ControllerError, self.apply)
        self.cf.request.assert_not_called()

    def test_unconfirmed_desec(self):
        self.send = Mock()
        self.assertRaises(dns.ControllerError, self.apply)
        self.send.assert_called_once()
        self.assertFalse(self.store.writes)

    def test_legacy_checkpoint(self):
        old = dict(switch.ipv6.empty(), ttl=900)
        self.assertEqual(switch.ipv6.validate(old)["ttl"], switch.TTL)
        self.assertRaises(switch.chat.NotificationError, switch.ipv6.validate, dict(old, version=-1))
