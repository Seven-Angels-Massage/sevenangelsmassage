from unittest import TestCase
from unittest.mock import Mock, patch
import controller as dns
import parallel_witness as w
import rc2_planner
import test_warm_checkpoint as fixtures
import test_apex_switch


class Planner(TestCase):
    def setUp(self):
        case=fixtures.DurablePlannerTests()
        case.setUp()
        self.f=case.fixture
        self.durable=case.durable
        self.control=self.f.controls
        self.reader=Mock(source_ready=lambda:True)
        epoch=self.durable.load(self.control)["epoch"]
        self.reader.current=lambda n:w.Grant("actions",epoch,self.control[str(n)]["revision"],n,"owner")
        self.p=rc2_planner.DirectPlanner(providers=self.f.provider,durable=self.durable,witnesses=self.reader)
        self.cf=dict(test_apex_switch.SwitchTests.cf)
        self.bunny=dict(test_apex_switch.SwitchTests.bunny)
        for name,source in (("cloudflare_pair",self.cf),("bunny_pair",self.bunny)):
            p=patch.object(w,name,return_value=source)
            p.start()
            self.addCleanup(p.stop)

    def test_idle_no_desec_and_changed_proposal_does_not_publish(self):
        with patch.object(self.f.provider.bulk,"snapshot_pair",side_effect=AssertionError):
            self.assertIsNone(self.p(self.control).plan)
        self.cf["A"]=("104.21.65.88",)
        self.bunny["AAAA"]=("2400:52e0:1a00::1308:1",)
        result=self.p(self.control)
        self.assertEqual(len(result.plan.cloudflare_batch["posts"]),2)
        self.assertEqual(set(result.before)-set(result.plan.cloudflare_target),set())
        self.assertIn("104.21.65.88",result.plan.desec_targets["A"])
        self.assertIn("2400:52e0:1a00::1308:1",result.durable["payload"]["bunny"]["published"])
        self.assertEqual([n for n,_ in w.changes(result)],[4,25])
        self.assertEqual(self.f.wire.calls,[])

    def test_reject_cross_group_collision_stale_authority_and_readiness_failure(self):
        self.bunny["A"]=self.cf["A"]
        self.assertRaises(dns.ControllerError,self.p,self.control)
        self.reader.source_ready=lambda:False
        self.assertRaises(dns.ControllerError,self.p,self.control)
        self.reader.current=lambda n:w.Grant("actions",9999,"old",n,"old")
        self.assertRaises(dns.ControllerError,self.p,self.control)
        self.assertFalse(self.f.wire.calls)
