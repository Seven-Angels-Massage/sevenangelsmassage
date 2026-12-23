"""RC2 regression tests. No live probes, credentials, provider or clock sleeps."""
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
from threading import Barrier
from unittest import TestCase
from unittest.mock import Mock, patch

import parallel_witness as w
import test_apex_switch as switches
import test_warm_runtime as dispatcher
import warm_routine

CF, BUNNY = switches.SwitchTests.cf, switches.SwitchTests.bunny
STOP, START = dispatcher.STOP, dispatcher.START


class ParallelTests(TestCase):
    def setUp(self):
        self.grant = w.Grant("actions", 3, START, 4, "grant-1")
        self.calls, self.outcomes = [], {}
        self.capacity = Mock(side_effect=lambda *a: nullcontext(True))
        self.ph = Mock(return_value=True)
        self.reader = w.ParallelWitness(actor="actions", current=lambda n:self.grant,
            reserve=self.capacity, source_ready=lambda:True, local4=self.read, vm4=self.read,
            vm6=self.read, cloud_run6=self.read, philippines=self.ph)
        for module, name, value in ((w, "cloudflare_pair", CF), (w, "bunny_pair", BUNNY),
                                    (w.edge, "require_membership", BUNNY)):
            p = patch.object(module, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def read(self, batch, guard, deadline):
        self.calls.append(batch)
        outcome = self.outcomes.get(batch.route, "pass")
        if callable(outcome):
            return outcome(batch)
        return w.Receipt(batch, tuple((ip, outcome) for ip in batch.addresses))

    def test_for_both_owners_and_groups_all_four_enter_before_any_finishes(self):
        for actor in ("actions", "northflank"):
            self.reader.actor = actor
            for issue, pair in ((4, CF), (25, BUNNY)):
                self.grant = replace(self.grant, owner=actor, issue=issue)
                barrier = Barrier(4, timeout=2)
                def overlap(batch):
                    barrier.wait()
                    return w.Receipt(batch, tuple((ip, "pass") for ip in batch.addresses))
                self.outcomes = dict.fromkeys(self.reader.readers, overlap)
                self.calls.clear()
                self.assertEqual(self.reader.qualify(self.grant), pair)
                self.assertEqual(len({b.request for b in self.calls}), 1)
                self.assertEqual({b.route:b.addresses for b in self.calls},
                    {"local4":pair["A"], "vm4":pair["A"], "vm6":pair["AAAA"], "cloud-run6":pair["AAAA"]})
        self.assertEqual(self.ph.call_count, 2)
        self.assertEqual(self.capacity.call_count, 4)

    def test_only_positive_absence_allows_single_pass_per_address(self):
        for route in self.reader.readers:
            self.outcomes = {route:"absent"}
            self.assertEqual(self.reader.qualify(self.grant), CF)
        for a, b in (("vm4","local4"), ("vm6","cloud-run6")):
            self.outcomes = {a:"absent", b:"absent"}
            self.assertRaises(w.dns.ControllerError, self.reader.qualify, self.grant)

    def test_no_fastest_pass_no_sequential_retry(self):
        def timeout(_):
            raise TimeoutError
        for route in self.reader.readers:
            for fault in ("fail", "unknown", timeout, lambda b:None,
                          lambda b:w.Receipt(b, ()), lambda b:w.Receipt(b, (("wrong-peer","pass"),)),
                          lambda b:w.Receipt(replace(b, request="old"), ((b.addresses[0],"pass"),)),
                          lambda b:w.Receipt(replace(b, route="other"), ((b.addresses[0],"pass"),))):
                self.calls.clear()
                self.outcomes = {route:fault}
                self.assertRaises(w.dns.ControllerError, self.reader.qualify, self.grant)
                self.assertEqual(sum(b.route == route for b in self.calls), 1)

    def test_ownership_change_expiry_and_revocation_discard_work(self):
        for new in (None, replace(self.grant, epoch=4), replace(self.grant, owner="northflank"),
                    replace(self.grant, grant_id="new"), replace(self.grant, revision=STOP)):
            prior = self.grant
            def revoke(batch):
                self.grant = new
                return w.Receipt(batch, ((batch.addresses[0],"pass"),))
            self.outcomes = {"vm6":revoke}
            self.assertRaises(w.dns.ControllerError, self.reader.qualify, prior)
            self.grant = prior
        now = [0]
        self.reader.clock = lambda:now[0]
        def late(batch):
            now[0] = 10
            return w.Receipt(batch, ((batch.addresses[0],"pass"),))
        self.outcomes = {"cloud-run6":late}
        self.assertRaises(w.dns.ControllerError, self.reader.qualify, prior)

    def test_no_github_emergency_no_standby_no_ordinary(self):
        for bad in (replace(self.grant, emergency=True), replace(self.grant, issue=32),
                    replace(self.grant, owner="northflank"), None):
            self.grant = bad
            self.assertRaises(w.dns.ControllerError, self.reader.qualify, bad)
        self.assertFalse(self.calls)
        w.cloudflare_pair.assert_not_called()

    def test_emergency_reader_only_uses_northflank_authority(self):
        self.reader.actor = "northflank"
        self.grant = replace(self.grant, owner="northflank", emergency=True, issue=25)
        self.assertEqual(self.reader.qualify(self.grant), BUNNY)
        self.ph.return_value = False
        self.assertRaises(w.dns.ControllerError, self.reader.qualify, self.grant)
        w.edge.require_membership.side_effect = ValueError()
        self.ph.return_value = True
        self.assertRaises(w.dns.ControllerError, self.reader.qualify, self.grant)

    def test_unknown_budget_busy_www_or_busy_slot_holds(self):
        for www, free in ((True, False), (None, True), (False, True)):
            self.reader.reserve = w.Capacity(lambda:www, lambda *a:free)
            self.assertRaises(w.dns.ControllerError, self.reader.qualify, self.grant)
        self.reader.reserve = w.Capacity(lambda:True, lambda *a:True)
        with self.reader.reserve.slot:
            self.assertRaises(w.dns.ControllerError, self.reader.qualify, self.grant)
        self.assertFalse(self.calls)

    def test_native_preflight_and_validation_failure_are_distinct(self):
        batch = w.Batch(self.grant, "request", "vm6", "AAAA", CF["AAAA"])
        probe = Mock(return_value=False)
        self.assertEqual(w.native(batch, lambda:None, 1, missing=lambda ip:True,
                         probe=probe).results[0][1], "absent")
        probe.assert_not_called()
        self.assertEqual(w.native(batch, lambda:None, 1, missing=lambda ip:False,
                         probe=probe).results[0][1], "fail")

    def test_five_minute_clock_and_reset(self):
        now = [0]
        study = w.Automatic(lambda:now[0])
        for n in (4, 25):
            for stamp in (0, 60, 120, 180, 240, 299):
                now[0] = stamp
                self.assertFalse(study.ready(n, "set"))
            now[0] += 60
            self.assertTrue(study.ready(n, "set"))
            self.assertFalse(study.ready(n, "changed"))
            study.reset()
            for stamp in range(0, 301, 60):
                now[0] = stamp
                self.assertEqual(study.ready(n, "same"), stamp == 300)

    def test_real_dispatcher_rejects_inactive_and_superseded_owner(self):
        f = dispatcher.RuntimeTests()
        f.setUp()
        rt = f.runtime
        rt.witnesses = self.reader
        f.change(4,"START",START)
        for other in (None, "northflank"):
            with patch.object(rt,"rpc",return_value={"owner":other,"active":None}):
                self.assertEqual(rt.tick().status, "standby")
        self.assertFalse(self.calls)
        self.grant = replace(self.grant, epoch=rt.rpc({"op":"status"})["epoch"])
        def stop(batch):
            f.change(4,"STOP","2026-12-13T00:00:03Z")
            return w.Receipt(batch, ((batch.addresses[0], "pass"),))
        self.outcomes = {"cloud-run6":stop}
        self.assertIn(rt.tick().status, ("superseded","held"))
        self.assertFalse(f.fixture.wire.calls)

    def test_reservation_rejects_expiry_during_inventory_readback(self):
        f = dispatcher.RuntimeTests()
        f.setUp()
        rt = f.runtime
        rt.witnesses = self.reader
        now = [0]
        self.reader.clock = lambda:now[0]
        f.change(4, "START", START)
        self.grant = replace(self.grant, epoch=rt.rpc({"op":"status"})["epoch"])
        original = rt.reserved.switch
        def slow(*args, **kwargs):
            now[0] = self.reader.timeout
            return original(*args, **kwargs)
        with patch.object(rt.reserved, "switch", side_effect=slow) as switch:
            self.assertEqual(rt.tick().status, "held")
            switch.assert_called_once()
        self.assertEqual(len(self.calls), 4)
        self.assertFalse(f.fixture.wire.calls)

    def test_real_dispatcher_start_stop_and_ordinary_skip(self):
        f = dispatcher.RuntimeTests()
        f.setUp()
        rt = f.runtime
        rt.witnesses = self.reader
        for n in (32, 4, 25):
            self.calls.clear()
            f.change(n, "STOP", STOP)
            self.assertEqual(rt.tick().status, "api-verified")
            self.assertFalse(self.calls)
            f.change(n, "START", START)
            self.grant = replace(self.grant, epoch=rt.rpc({"op":"status"})["epoch"], issue=n)
            self.assertEqual(rt.tick().status, "api-verified")
            self.assertEqual(len(self.calls), 0 if n == 32 else 4)
        f.discover.assert_not_called()

    def test_routine_block_until_stable_then_recheck_exact_changed_pair(self):
        f = dispatcher.RuntimeTests()
        f.setUp()
        rt = f.runtime
        rt.witnesses = self.reader
        self.grant = replace(self.grant, epoch=rt.rpc({"op":"status"})["epoch"], revision=dispatcher.BASE)
        self.reader.current = lambda n:replace(self.grant, issue=n)
        now = [0]
        rt.automatic = w.Automatic(lambda:now[0])
        before = f.fixture.provider.source()
        target = {ip:row for ip, (_,row) in before.items()}
        additions = {"A":("104.21.65.88",), "AAAA":CF["AAAA"]}
        target.update(w.apex_switch.managed_rows(4, additions))
        w.cloudflare_pair.return_value = additions
        plan = w.apex_switch.Plan({},target,{})
        proposed = warm_routine.Prepared(before, {}, plan, {}, {}, self.grant.epoch, deepcopy(f.fixture.controls))
        rt.managed_plan = Mock(return_value=proposed)
        rt.reserved.managed_normal = Mock(return_value=({},False))
        for stamp in (0,60,120,180,240):
            now[0] = stamp
            self.assertEqual(rt.tick().status,"held-stability")
        self.assertFalse(self.calls)
        rt.reserved.managed_normal.assert_not_called()
        now[0] = 300
        self.assertEqual(rt.tick().status, "held-unsettled")
        self.assertEqual(len(self.calls), 4)
        rt.reserved.managed_normal.call_args.kwargs["check_grant"]()
        self.assertFalse(f.fixture.wire.calls)


class DiscoveryTests(TestCase):
    def test_ecs_replacement_only_for_missing_nonnegative_primary(self):
        matrix = {k:{h:{"observations":{s:{"reply":{"records":ips}} for s in w.ecs.PRIMARY}}
                     for h in w.ecs.NARROW_HINTS} for k,ips in BUNNY.items()}
        with patch.object(w.ecs,"survey",return_value=matrix) as survey:
            self.assertEqual(w.bunny_pair(),BUNNY)
            survey.assert_called_once_with({}, profile="narrow")
            rows=matrix["AAAA"][w.ecs.NARROW_HINTS[0]]["observations"]
            ns = w.ecs.PRIMARY[0]
            rows[w.ecs.BACKUP] = dict(rows[ns], fallback_for=ns)
            rows[ns] = {"reply":None}
            self.assertEqual(w.bunny_pair(),BUNNY)
            rows[ns]["negative"] = True
            self.assertRaises(w.dns.ControllerError,w.bunny_pair)

    def test_cf_requires_both_authorities_and_both_families(self):
        with patch.object(w.dns,"discover",return_value=({n:["endpoint"] for n in w.dns.CF_NS}, True)), \
             patch.object(w.cf,"sample",return_value="sample"), \
             patch.object(w.cf,"confirmation_rounds",return_value=["sample"]*4), \
             patch.object(w.cf,"decide",return_value=("hold",(),"uncertain")):
            self.assertRaises(w.dns.ControllerError,w.cloudflare_pair)
