"""Generate controller reservations with the unchanged Python switch planner."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import hashlib
import secrets
import time
import actions_bridge as bridge
import chat_notify
from unittest import TestCase
import controller as dns
import test_warm_provider_adapters as fixture
from warm_broker import Capture


def vectors(*, matched=False, managed=False, dual=False):
    f=fixture.AdaptersTests()
    f.setUp()
    if matched:
        f.wire.ds['A'].remove('1.1.1.1')
    result=dict(state=deepcopy(f.coordinator.state),recovery=deepcopy(f.wire.store),
                desired={'4':fixture.fixtures.SwitchTests.cf,'25':fixture.fixtures.SwitchTests.bunny},requests=[])
    planner=Capture(f.coordinator.rpc,lambda:deepcopy(f.controls),f.provider)
    for n in ((4,25) if managed else (32,4,25)):
        for mode,t in [('STOP',fixture.STOP),('START',fixture.START)]:
            f.controls[str(n)]=dict(mode=mode,revision=t)
            state=(dns.MaintenanceState('closed',closed_at=t,updated_at=t) if mode=='STOP'
                   else dns.MaintenanceState('open',updated_at=t))
            desired=result['desired'].get(str(n)) if mode=='START' else None
            request=planner.switch(n,state,desired=desired)
            result['requests'].append(deepcopy(request))
            if not f.runner.switch(n,state,desired=desired)[1]:
                raise AssertionError('reference switch failed')
    if managed:return result
    f.modify_ordinary()
    if dual:
        f.wire.cf.rows={k:r for k,r in f.wire.cf.rows.items()
                        if r["content"]!=fixture.fixtures.SwitchTests.ordinary_aaaa}
        f.wire.cf.rows["e"*32]=fixture.fixtures.row("2001:4860:4860::8888","manual v6")
    result['normal']=planner.ordinary_normal()
    return result


class NativeBroker(TestCase):
    def test_private_native_execution(self):
        script=Path(__file__).parent/'apex-coordinator/native_check.mjs'
        v=vectors(matched=True)
        v["dual"]=vectors(dual=True)
        v["independent"]=vectors()
        v["managed"]=vectors(managed=True)
        key=secrets.token_hex(32)
        v.update(wakeKey=key,revision='1'*40,wakes=[])
        for i,r in enumerate(v['requests']):
            event=[int(r['issue']),'closed' if r['mode']=='STOP' else 'open',r['control'][r['issue']]['revision']]
            raw=bridge.encode(dict(run=str(i+1),nonce=secrets.token_hex(16),stamp=int(time.time()),
                                   kind='switch',event=event,revision=v['revision']))
            v['wakes'].append(dict(raw=raw.decode(),signature=bridge.mac(key,b'wake',raw)))
        raw=bridge.encode({**json.loads(v['wakes'][0]['raw']), 'run':'101', 'nonce':secrets.token_hex(16)})
        v['resume']=dict(raw=raw.decode(),signature=bridge.mac(key,b'wake',raw))
        v['schedules']=[]
        for i,kind in enumerate(('bunny','routine','routine'),start=7):
            raw=bridge.encode(dict(run=str(i),nonce=secrets.token_hex(16),stamp=int(time.time())+(i-7)*60,
                                    kind=kind,event=None,revision=v['revision']))
            v['schedules'].append(dict(raw=raw.decode(),signature=bridge.mac(key,b'wake',raw)))
        p=subprocess.run(['node',script],input=json.dumps(v),capture_output=True,text=True,timeout=40)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn('native verified',p.stdout)
        self.assertEqual(p.stdout.count('ordinary-store '),56)
        self.assertEqual(p.stdout.count(' dual-stack'),4)
        self.assertEqual(p.stdout.count('managed-store '),36)
        self.assertEqual(p.stdout.count(' restored 8'),4)
        replies=json.loads(next(line[9:] for line in p.stdout.splitlines() if line.startswith('receipts ')))
        scheduled=json.loads(next(line[10:] for line in p.stdout.splitlines() if line.startswith('scheduled ')))
        self.assertEqual(len(scheduled),3)
        for msg,reply in zip(v['schedules'],scheduled):
            data=reply['body'].encode()
            obj=json.loads(data)
            self.assertEqual(bridge.encode(obj),data)
            self.assertEqual(bridge.mac(key,b'receipt',data),reply['signature'])
            self.assertEqual(hashlib.sha256(msg['raw'].encode()).hexdigest(),obj['request'])
            bridge.validate_result(obj['result'],json.loads(msg['raw'])['kind'],None)
        self.assertEqual(len(replies),6)
        for msg,reply in zip(v['wakes'],replies):
            data=reply['body'].encode()
            obj=json.loads(data)
            self.assertEqual(bridge.encode(obj),data)
            self.assertEqual(bridge.mac(key,b'receipt',data),reply['signature'])
            self.assertEqual(hashlib.sha256(msg['raw'].encode()).hexdigest(),obj['request'])
            n,state,at=json.loads(msg['raw'])['event']
            bridge.validate_result(obj['result'],'switch',(n,state,None,chat_notify.parsed_time(at)))
