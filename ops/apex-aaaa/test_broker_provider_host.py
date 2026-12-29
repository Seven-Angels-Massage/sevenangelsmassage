"""Cross-language host integration with synthetic provider HTTP responses."""
from copy import deepcopy
import json
from pathlib import Path
from subprocess import Popen, PIPE
from unittest import TestCase
from unittest.mock import Mock

import broker_provider_host as host
import controller as dns
import test_broker_providers as wire_tests
import test_warm_provider_adapters as fixtures
import test_apex_switch as switches
from warm_broker import Capture
from warm_provider_adapters import live_view, pair

class Authority:
    def __init__(self, f, grants):
        self.f = f
        url = (Path(__file__).parent/'apex-coordinator/provider_authority.mjs').resolve().as_uri()
        self.process = Popen(['node','--input-type=module','-e',"""
import {providerAuthority} from %s;
import {createInterface} from 'node:readline';
const rows=new Map();
const storage={transactionSync:f=>f(),kv:{get:k=>rows.get(k),put:(k,v)=>rows.set(k,v)}};
for await(const line of createInterface({input:process.stdin})){
  const {op,args,state,grants}=JSON.parse(line);
  rows.set('apex-v1',state);
  rows.set('operator-ledger-v1',{handoff:null,enrolled:{owner:state.owner,grants}});
  console.log(JSON.stringify(providerAuthority(storage)[op](...args)));
}
""" % json.dumps(url)], stdin=PIPE,stdout=PIPE,text=True)
        self.grants = grants

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=5)
        self.process.stdout.close()

    def call(self, op, *args):
        print(json.dumps(dict(op=op,args=args,state=self.f.coordinator.state,grants=self.grants)),
              file=self.process.stdin,flush=True)
        return json.loads(self.process.stdout.readline())

    def snapshot(self):
        return self.call('snapshot')

    def consume(self,*args):
        return self.call('consume',*args)

    def acknowledge(self,*args):
        return self.call('acknowledge',*args)


class Host(TestCase):
    def setUp(self):
        wire=wire_tests.PrivateWire()
        wire.setUp()
        f=self.f=wire.f
        a=self.authority=Authority(f,wire.ids)
        self.addCleanup(a.close)
        self.discover=Mock(side_effect=lambda n,c:{4:switches.SwitchTests.cf,
                                                    25:switches.SwitchTests.bunny}[n])
        self.prepare=host.assemble(wire.creds,authority=a,attest=wire.options['attest'],
            read_states=self.states,managed_history=lambda n:(),controlled_discover=self.discover,
            routine_plan=Mock(side_effect=AssertionError),session_factory=Mock(side_effect=wire.sessions))
        self.actor="actions"
        self.rpc=f.coordinator.rpc
        self.r=wire.r
        self.rpc(dict(op='observe',control=f.controls))

    def states(self):
        def issue(c):
            t=c['revision']
            return (dns.MaintenanceState('open',updated_at=t) if c['mode']=='START' else
                    dns.MaintenanceState('closed',closed_at=t,updated_at=t))
        return {int(k):issue(c) for k,c in self.f.controls.items()}

    def claim(self,r,epoch,stage):
        cmd=dict(epoch=epoch,stage=stage,source=r['plan']['source'])
        self.assertTrue(self.rpc(dict(op='begin-stage',**cmd))['admitted'])
        return dict(actor=self.actor,target=r['plan']['targets'][stage],**cmd)

    def test_two_independent_hosts_only_one_send_after_lost_response(self):
        a,b=[self.prepare('actions',self.r) for _ in range(2)]
        c=self.claim(self.r,self.rpc(self.r)['epoch'],'recovery')
        self.authority.acknowledge=lambda *_:False
        with self.assertRaises(dns.ControllerError):a(c)
        self.assertFalse(self.authority.consume(c,self.authority.grants,self.r))
        with self.assertRaises(dns.ControllerError):b(c)
        self.assertEqual(self.f.wire.calls,['recovery'])

    def test_wrong_owner_or_forged_target(self):
        with self.assertRaises(dns.ControllerError):self.prepare('northflank',self.r)
        self.r['plan']['targets']['desec']='0'*64
        with self.assertRaises(dns.ControllerError):self.prepare('actions',self.r)
        self.assertFalse(self.f.wire.calls)

    def test_superseded_before_send(self):
        execute=self.prepare('actions',self.r)
        c=self.claim(self.r,self.rpc(self.r)['epoch'],'recovery')
        v=deepcopy(self.f.controls)
        v['32']=dict(mode='START',revision=fixtures.START)
        self.rpc(dict(op='observe',control=v))
        with self.assertRaises(dns.ControllerError):execute(c)
        self.assertFalse(self.f.wire.calls)

    def test_rotated_grant_blocks_prepared_send(self):
        execute=self.prepare('actions',self.r)
        c=self.claim(self.r,self.rpc(self.r)['epoch'],'recovery')
        self.authority.grants['desec']='a'*64
        with self.assertRaises(dns.ControllerError):execute(c)
        self.assertFalse(self.f.wire.calls)

    def test_northflank_six_switches(self):
        coordinator=self.f.coordinator
        self.actor='northflank'
        # The enrollment transition itself is exercised in custody_rehearsal.
        coordinator.state["owner"]=self.actor
        self.rpc=lambda c:coordinator.call(self.actor,c)
        self.run_six()

    def test_actions_six_switches(self):
        self.run_six()

    def run_six(self):
        f=self.f
        before=lambda:(live_view(f.provider.source()),pair(f.provider.bulk.snapshot_pair()),deepcopy(f.wire.store))
        baseline=before()
        for n in (32,4,25):
            for mode,t in [('STOP',fixtures.STOP),('START',fixtures.START)]:
                f.controls[str(n)]=dict(mode=mode,revision=t)
                self.rpc(dict(op='observe',control=f.controls))
                desired=self.discover.side_effect(n,None) if n!=32 and mode=='START' else None
                r=Capture(self.rpc,lambda:deepcopy(f.controls),f.provider).switch(n,self.states()[n],desired=desired)
                execute=self.prepare(self.actor,r)
                epoch=self.rpc(r)['epoch']
                steps=['cloudflare','desec']
                if n==32:steps.insert(0 if mode=='STOP' else 2,'recovery')
                for stage in steps:
                    c=self.claim(r,epoch,stage)
                    value=execute(c)
                    self.assertEqual(c['target'],value)
                    self.assertFalse(self.authority.consume(c,self.authority.grants,r))
                    self.rpc(dict(op='receipt',epoch=epoch,stage=stage,readback=value))
                self.rpc(dict(op='complete',epoch=epoch,source=r['plan']['source']))
            self.assertEqual(before(),baseline)
        self.assertEqual(self.discover.call_count,2)
