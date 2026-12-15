"""Generate controller reservations with the unchanged Python switch planner."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
from unittest import TestCase
import controller as dns
import test_warm_provider_adapters as fixture
from warm_broker import Capture


def vectors():
    f=fixture.AdaptersTests()
    f.setUp()
    result=dict(state=deepcopy(f.coordinator.state),recovery=deepcopy(f.wire.store),
                desired={'4':fixture.fixtures.SwitchTests.cf,'25':fixture.fixtures.SwitchTests.bunny},requests=[])
    planner=Capture(f.coordinator.rpc,lambda:deepcopy(f.controls),f.provider)
    for n in (32,4,25):
        for mode,t in [('STOP',fixture.STOP),('START',fixture.START)]:
            f.controls[str(n)]=dict(mode=mode,revision=t)
            state=(dns.MaintenanceState('closed',closed_at=t,updated_at=t) if mode=='STOP'
                   else dns.MaintenanceState('open',updated_at=t))
            desired=result['desired'].get(str(n)) if mode=='START' else None
            request=planner.switch(n,state,desired=desired)
            result['requests'].append(deepcopy(request))
            if not f.runner.switch(n,state,desired=desired)[1]:
                raise AssertionError('reference switch failed')
    f.modify_ordinary()
    result['normal']=planner.ordinary_normal()
    return result


class NativeBroker(TestCase):
    def test_private_native_execution(self):
        script=Path(__file__).parent/'apex-coordinator/native_check.mjs'
        p=subprocess.run(['node',script],input=json.dumps(vectors()),capture_output=True,text=True,timeout=40)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn('native verified',p.stdout)
