"""Run actual routine family and Bunny reconciliation against virtual sinks."""
from copy import deepcopy
from datetime import datetime, timezone
from unittest import TestCase
from unittest.mock import Mock, patch

import apex_ipv4
import bunny_watch
import controller as dns
import dual_controller
import reconcile_state
import test_apex_switch
import test_warm_runtime
from warm_routine import ManagedPlanner


class PlannerTests(TestCase):
    def setUp(self):
        self.test = test_warm_runtime.RuntimeTests()
        self.test.setUp()
        self.fixture = self.test.fixture
        # DeSEC-only history remains outside this exact bridge; qualify the
        # normal complete matched inventory first.
        self.fixture.wire.ds["A"].remove("1.1.1.1")
        self.desired = {"A": test_apex_switch.SwitchTests.cf["A"], "AAAA": test_apex_switch.SwitchTests.cf["AAAA"]}
        self.bunny = deepcopy(test_apex_switch.SwitchTests.bunny)
        rows = self.fixture.provider.source()
        self.saved = {"A":apex_ipv4.empty(),"AAAA":reconcile_state.empty(),"bunny":bunny_watch.empty()}
        for kind in ("A","AAAA"):
            baseline = sorted(ip for ip, (_,r) in rows.items() if r["type"] == kind and ip not in self.desired[kind])
            data = self.saved[kind]
            data.update(control="open",baseline=baseline,desec_managed=list(self.desired[kind]),
                        known_desec=sorted(self.fixture.wire.ds[kind]),
                        providers={"cloudflare":list(self.desired[kind]),"desec":sorted(self.fixture.wire.ds[kind])})
        self.mirror = Mock(return_value=True)
        self.read_pair = Mock(wraps=self.fixture.provider.bulk.snapshot_pair)
        self.fixture.provider.bulk.snapshot_pair = self.read_pair
        self.planner = ManagedPlanner(providers=self.fixture.provider,read_states=lambda:deepcopy(self.test.states),
            load_checkpoints=lambda:deepcopy(self.saved),source_ready=lambda:True,minimum_ttl=lambda:900,
            verify_bunny_mirror=self.mirror,now=lambda:datetime(2026,12,13,1,tzinfo=timezone.utc),
            a_observer=lambda *_:("sync",self.desired["A"],"DUAL_SYNC",1))

    def prepare(self):
        with patch.object(dual_controller,"observe_managed_source",return_value=("sync",self.desired["AAAA"],"DUAL_SYNC")), \
             patch.object(bunny_watch,"observe",return_value=({},[],self.bunny)), \
             patch("managed_discovery.enabled",return_value=False):
            return self.planner(deepcopy(self.fixture.controls))

    def test_healthy_unchanged_no_desec_reads_or_writes(self):
        self.assertIsNone(self.prepare())
        self.read_pair.assert_not_called()
        self.assertEqual(self.fixture.wire.calls,[])

    def test_actual_cloudflare_routine_plans_without_real_writes_then_fenced_commit(self):
        self.desired["A"]=("104.21.65.88",)
        proposal=self.prepare()
        self.assertIsNotNone(proposal)
        self.assertEqual(self.fixture.wire.calls,[])
        self.assertNotIn("104.21.65.88",self.fixture.wire.ds["A"])
        before,initial,plan=proposal
        _,complete=self.fixture.runner.managed_normal(before,initial,plan,expected_control=self.fixture.controls)
        self.assertTrue(complete)
        self.assertEqual(self.fixture.wire.calls,["cloudflare","desec"])
        self.assertIn("104.21.65.88",self.fixture.wire.ds["A"])

    def test_actual_bunny_routine_overlap_add_then_retire(self):
        self.bunny={"A":("84.17.46.52",),"AAAA":test_apex_switch.SwitchTests.bunny["AAAA"]}
        proposal=self.prepare()
        self.assertIsNotNone(proposal)
        self.assertIn("84.17.46.51",proposal.plan.cloudflare_target)
        self.assertIn("84.17.46.52",proposal.plan.cloudflare_target)
        self.assertIn("84.17.46.52",proposal.plan.desec_targets["A"])
        self.assertEqual(self.fixture.wire.calls,[])
        before,initial,plan=proposal
        self.assertTrue(self.fixture.runner.managed_normal(before,initial,plan,expected_control=self.fixture.controls)[1])
        self.saved=proposal.checkpoints
        self.fixture.wire.calls.clear()
        self.mirror.return_value=False
        self.assertIsNone(self.prepare())
        self.mirror.return_value=True
        proposal=self.prepare()
        self.assertIsNotNone(proposal)
        self.assertNotIn("84.17.46.51",proposal.plan.cloudflare_target)
        self.assertEqual(self.fixture.wire.calls,[])

    def test_scheduler_invokes_actual_planner_then_fenced_commit(self):
        from warm_scheduler import Scheduler
        self.desired["A"]=("104.21.65.88",)
        self.test.runtime.managed_plan=self.planner
        with patch.object(dual_controller,"observe_managed_source",return_value=("sync",self.desired["AAAA"],"DUAL_SYNC")), \
             patch.object(bunny_watch,"observe",return_value=({},[],self.bunny)), \
             patch("managed_discovery.enabled",return_value=False):
            result=Scheduler(self.test.runtime).poll()
        self.assertEqual(result.status,"routine-verified")
        self.assertEqual(self.fixture.wire.calls,["cloudflare","desec"])

    def test_superseded_control_holds_without_mutation(self):
        stale=deepcopy(self.fixture.controls)
        self.test.change(25,"STOP","2026-12-13T00:00:01Z")
        with self.assertRaises(dns.ControllerError):
            self.planner(stale)
        self.assertEqual(self.fixture.wire.calls,[])

    def degraded(self):
        with patch.object(dual_controller,"observe_managed_source",return_value=("hold",(),"AAAA_HTTPS_HOLD")), \
             patch.object(bunny_watch,"observe",return_value=({},[],self.bunny)), \
             patch("managed_discovery.enabled",return_value=False):
            return self.planner(deepcopy(self.fixture.controls))

    def test_transient_sibling_failure_requires_fresh_matching_round(self):
        self.desired["A"]=("172.64.80.1",)
        with patch("warm_routine.monotonic",side_effect=[10,70]):
            with self.assertRaisesRegex(dns.ControllerError,"repeat discovery"):
                self.degraded()
            self.assertEqual(self.fixture.wire.calls,[])
            self.assertIn("172.64.80.1",self.degraded().plan.cloudflare_target)
        self.assertEqual(self.fixture.wire.calls,[])

    def test_changed_or_expired_candidate_not_confirmed(self):
        with patch("warm_routine.monotonic",side_effect=[10,70,300]):
            for ip in ("172.64.80.1","104.21.65.88","104.21.65.88"):
                self.desired["A"]=(ip,)
                with self.assertRaisesRegex(dns.ControllerError,"repeat discovery"):
                    self.degraded()
        self.assertEqual(self.fixture.wire.calls,[])

    def test_checkpoint_retains_ipv6_hold_when_ipv4_is_healthy(self):
        durable = self.planner.durable = Mock()
        durable.load.return_value = {"payload":self.saved,"epoch":9}
        durable.prepared.return_value = {"generation":3}
        held = self.degraded()
        self.assertEqual(held.held_families,("AAAA",))
        self.assertIsNone(held.plan)
        self.assertEqual(self.prepare().held_families,())
        self.assertEqual(self.fixture.wire.calls,[])
