"""Dispatcher + real fenced adapter + exact coordinator state, fixture only."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from unittest import TestCase
from unittest.mock import Mock
from uuid import uuid4

import controller as dns
import test_warm_provider_adapters as fixtures
from test_warm_provider_adapters import BASE, START, STOP
import test_apex_switch as switch_fixtures
from warm_runtime import Runtime
import warm_shadow


class RuntimeTests(TestCase):
    def setUp(self):
        self.fixture = fixtures.AdaptersTests()
        self.fixture.setUp()
        self.states = {n:dns.MaintenanceState("open",updated_at=BASE) for n in (4,25,32)}
        self.discover = Mock(side_effect=lambda n: {4:switch_fixtures.SwitchTests.cf,25:switch_fixtures.SwitchTests.bunny}[n])
        self.history=Mock(return_value=())
        self.runtime = Runtime(actor="actions",rpc=self.fixture.coordinator.rpc,
                               read_states=lambda: deepcopy(self.states),reserved=self.fixture.runner,
                               discover_managed=self.discover,managed_history=self.history)

    def change(self,number,mode,stamp):
        self.states[number]=dns.MaintenanceState("closed" if mode=="STOP" else "open",
            closed_at=stamp if mode=="STOP" else None,updated_at=stamp)
        self.fixture.controls[str(number)]={"mode":mode,"revision":stamp}

    def event(self,number,mode,stamp,*,valid=True):
        secret=b"fixture secret"*4
        body=json.dumps({"repository":{"full_name":warm_shadow.REPOSITORY,"id":warm_shadow.REPOSITORY_ID},
                         "action":"closed" if mode=="STOP" else "reopened",
                         "issue":{"number":number,"id":warm_shadow.ISSUES[number],
                                  "state":"closed" if mode=="STOP" else "open",
                                  "closed_at":stamp if mode=="STOP" else None,"updated_at":stamp}}).encode()
        heads={"X-Hub-Signature-256":"sha256="+hmac.new(secret,body,hashlib.sha256).hexdigest() if valid else "bad",
               "X-GitHub-Event":"issues","X-GitHub-Delivery":str(uuid4())}
        return self.runtime.wake(secret,heads,body,datetime.fromisoformat(stamp.replace("Z","+00:00"))+timedelta(seconds=1))

    def test_all_six_authenticated_wakeups_and_exact_restoration(self):
        before={k:row for k,(_,row) in self.fixture.provider.source().items()}
        for n in (32,4,25):
            for mode,stamp in (("STOP",STOP),("START",START)):
                self.change(n,mode,stamp)
                answer=self.event(n,mode,stamp)
                self.assertEqual((answer.status,answer.issue,answer.mode),("api-verified",n,mode))
                self.assertEqual(self.event(n,mode,stamp).status,"idle")
            self.assertEqual({k:row for k,(_,row) in self.fixture.provider.source().items()},before)
        self.assertEqual([call.args[0] for call in self.discover.call_args_list],[4,25])

    def test_stop_prioritized_over_start_and_stale_wake(self):
        self.change(4,"STOP",STOP)
        self.assertEqual(self.event(4,"STOP",STOP).status,"api-verified")
        self.change(4,"START",START)
        self.change(25,"STOP",STOP)
        answer=self.event(4,"START",START)
        self.assertEqual((answer.issue,answer.mode,answer.status),(25,"STOP","api-verified"))
        self.discover.assert_not_called()
        self.assertEqual(self.runtime.tick().issue,4)

    def test_superseded_start_does_not_write(self):
        self.change(4,"STOP",STOP);self.runtime.tick()
        self.change(4,"START",START)
        self.fixture.wire.calls.clear()
        def interrupted(_):
            self.change(25,"STOP",STOP)
            return switch_fixtures.SwitchTests.cf
        self.discover.side_effect=interrupted
        self.assertEqual(self.runtime.tick().status,"superseded")
        self.assertEqual(self.fixture.wire.calls,[])
        self.assertEqual(self.runtime.tick().issue,25)

    def test_secondary_rejected_webhook_and_ordinary_only_normal_tick(self):
        self.runtime.actor="northflank"
        self.assertEqual(self.runtime.tick().status,"standby")
        self.runtime.actor="actions"
        self.assertEqual(self.event(32,"STOP",STOP,valid=False).status,"rejected-event")
        self.fixture.modify_ordinary()
        self.assertEqual(self.runtime.tick().status,"ordinary-verified")
        self.assertCountEqual(self.fixture.wire.calls,["recovery","desec"])
        self.discover.assert_not_called()

    def test_unknown_eligibility_holds_without_provider_mutation(self):
        self.change(25,"STOP",STOP);self.runtime.tick()
        self.change(25,"START",START)
        self.fixture.wire.calls.clear()
        self.discover.side_effect=None
        self.discover.return_value={"A":["8.8.8.8"]}
        self.assertEqual(self.runtime.tick().status,"held-eligibility")
        self.assertEqual(self.fixture.wire.calls,[])

class RetainedFamilyTests(TestCase):
    def test_verified_checkpoint_does_not_erase_a_family_hold(self):
        from warm_routine import Prepared
        f=RuntimeTests()
        f.setUp()
        plan=Mock()
        plan.return_value=Prepared({},None,None,{},{"generation":3},2,f.fixture.controls,("AAAA",))
        plan.durable.rpc.return_value={"epoch":2,"control":f.fixture.controls,
                    "checkpoint":{"generation":4,"savedAt":120000}}
        f.runtime.managed_plan=plan
        result=f.runtime.tick()
        self.assertEqual(result.status,"routine-checkpoint-verified")
        self.assertEqual(result.held_families,("AAAA",))
        self.assertNotIn("held_families",result.cycle)
        self.assertEqual(f.fixture.wire.calls,[])
