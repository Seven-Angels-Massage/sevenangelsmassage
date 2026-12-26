"""Offline interoperability with the real Python checkpoint and JS verifier."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import controller as dns
import independent_observer as obs
import test_warm_checkpoint as fixture
import bunny_watch
import dual_controller


class SignedTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DurablePlannerTests()
        self.f.setUp()
        self.p=self.f.t.planner
        self.key=Ed25519PrivateKey.generate()
        self.cp={**deepcopy(self.f.cp),'epoch':1,'owner':'actions'}
        self.cp['payload']['bunny']['published']={
            ip:dict(failures=0,incident=False) for ips in self.f.t.bunny.values() for ip in ips}
        self.pair=obs._pair(self.p.providers.bulk.snapshot_pair())
        self.control=self.f.fixture.controls
        self.before=self.p.providers.source()
        self.q=dict(nonce='3'*64,at=100,epoch=1,owner='actions',generation=1,
                    checkpoint=obs.digest(self.cp['payload']),control=obs.digest([[k,self.control[k]] for k in ('4','25','32')]),
                    scope='4',source=obs.digest(self.before),initial=obs.digest(self.pair))
        self.probes=Mock()
        self.probes.run.return_value=self.f.t.desired
        self.opts=dict(planner=lambda reserve:self.p,checkpoint=lambda:self.cp,probes=self.probes,
                       signer=self.key,reserve=lambda n:True,now=lambda:110)

    def test_signed_start_and_bunny_history(self):
        for issue,desired in [('4',self.f.t.desired),('25',self.f.t.bunny)]:
            self.q['scope']=issue
            self.probes.run.return_value=desired
            reply=obs.observe(self.q,**self.opts)
            obj=dict(q=self.q,reply=reply,pin=self.key.public_key().public_bytes_raw().hex(),
                     cp=self.cp,control=self.control,initial=self.pair,before=self.before)
            p=subprocess.run(['node','--input-type=module','-e',"""
import {verifyObservation,refresh} from './signed_observer.mjs';
import {localEvidence} from './native_policy.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const {q,pin,reply,cp,control,initial,before}=JSON.parse(fs.readFileSync(0,'utf8'));
await verifyObservation(pin,q,reply,110);
await assert.rejects(verifyObservation(pin,{...q,epoch:2},reply,110));
await assert.rejects(verifyObservation(pin,q,reply,30101));
await assert.rejects(verifyObservation(pin,q,{...reply,signature:'0'.repeat(128)},110));
const applied=structuredClone(control);applied[q.scope].mode='STOP';
const data=new Map([['routine-checkpoint-v1',cp],['globalping-budget-v1',{lastNow:1,minutes:{}}],
 ['apex-v1',{epoch:1,owner:'actions',active:null,observed:control,applied}]]);
const store={kv:{get:k=>data.get(k),put:(k,v)=>data.set(k,v)},transactionSync:f=>f()};
const input={control,initial,before,kind:'switch',mode:'START',issue:q.scope,epoch:1};
const history=await localEvidence(store,{kind:'switch',mode:'STOP',issue:'25'},110);
assert.deepEqual(history.history.sort(),Object.keys(cp.payload.bunny.published).sort());
// Force only the test challenge nonce. Production uses Web Crypto.
crypto.getRandomValues=a=>a.fill(0x33);
const result=await refresh(store,input,{pin,exchange:(challenge,reserve)=>{
 assert.deepEqual(challenge,q);
 if(q.scope==='25')reserve(1);
 return reply;
}},()=>100);
assert.deepEqual(result.desired,JSON.parse(reply.body).result.desired);
"""],cwd=Path(__file__).parent/'apex-coordinator',input=json.dumps(obj),capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)

    def test_reject_drift_stale_and_missing_family(self):
        for field,value in [('at',-30000),('source','a'*64),('initial','a'*64),
                            ('control','a'*64),('epoch',2),('scope','32')]:
            with self.subTest(field=field),self.assertRaises(dns.ControllerError):
                obs.observe({**self.q,field:value},**self.opts)
        self.probes.run.return_value={'A':['104.21.65.87'],'AAAA':[]}
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,**self.opts)

    def test_bunny_independent_of_cf_source_target(self):
        self.q['scope']='25'
        self.probes.run.return_value=self.f.t.bunny
        self.p.source_ready=Mock(return_value=False)
        obs.observe(self.q,**self.opts)
        self.p.source_ready.assert_not_called()
        with self.assertRaises(dns.ControllerError):
            obs.observe({**self.q,'scope':'4'},**self.opts)

    def test_quarantined_bunny_is_held(self):
        self.q['scope']='25'
        self.probes.run.return_value=self.f.t.bunny
        next(iter(self.cp['payload']['bunny']['published'].values()))['incident']=True
        self.q['checkpoint']=obs.digest(self.cp['payload'])
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,**self.opts)

    def test_independent_routine(self):
        self.q['scope']='routine'
        self.f.cp['payload']=deepcopy(self.cp['payload'])
        settled=deepcopy(self.pair)
        self.f.t.read_pair.reset_mock()
        self.f.t.read_pair.side_effect=AssertionError('scheduled deSEC read')
        self.p.minimum_ttl=Mock(side_effect=AssertionError('scheduled TTL read'))
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,**self.opts)
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,settled_pair={**settled,'A':None},**self.opts)
        self.opts['settled_pair']=settled
        self.p.providers.source=Mock(side_effect=AssertionError('duplicate apex read'))
        self.p.source_ready=Mock(return_value=True)
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,**self.opts)
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,apex_sample={},**self.opts)
        swapped=deepcopy(self.before)
        swapped.pop(next(iter(swapped)))
        with self.assertRaises(dns.ControllerError):
            obs.observe(self.q,apex_sample=swapped,**self.opts)
        self.opts['apex_sample']=json.loads(json.dumps(self.before))
        with patch.object(bunny_watch,'observe',return_value=({},[],self.f.t.bunny)), \
             patch.object(dual_controller,'observe_managed_source',return_value=('sync',self.f.t.desired['AAAA'],'DUAL_SYNC')), \
             patch('managed_discovery.enabled',return_value=False):
            self.p.read_states=Mock(wraps=self.p.read_states)
            out=obs.observe(self.q,**self.opts)
        self.assertEqual(json.loads(out['body'])['result']['routine']['add'],[])
        self.f.t.read_pair.assert_not_called()
        self.p.minimum_ttl.assert_not_called()
        self.assertEqual(self.f.fixture.wire.calls,[])

        self.p.providers.source.assert_not_called()
        self.p.source_ready.assert_called_once_with()
        obj=dict(q=self.q,reply=out,pin=self.key.public_key().public_bytes_raw().hex(),
                 cp=self.cp,control=self.control,initial=self.pair,before=self.before)
        p=subprocess.run(['node','--input-type=module','-e',"""
import {refresh} from './signed_observer.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const {q,pin,reply,cp,control,initial,before}=JSON.parse(fs.readFileSync(0,'utf8'));
const data=new Map([['routine-checkpoint-v1',cp],['globalping-budget-v1',{lastNow:1,minutes:{}}],
 ['apex-v1',{epoch:1,owner:'actions',active:null,observed:control,applied:control}]]);
const store={kv:{get:k=>data.get(k),put:(k,v)=>data.set(k,v)},transactionSync:f=>f()};
crypto.getRandomValues=a=>a.fill(0x33);
const input={control,initial,before,kind:'routine',scope:'routine',epoch:1};
const result=await refresh(store,input,{pin,exchange:(challenge,reserve,pair,sample)=>{
  assert.deepEqual(challenge,q);
  assert.deepEqual(sample,before);
  assert.deepEqual(pair,initial);
  reserve(1);
  return reply;
}},()=>100);
assert.deepEqual(result,JSON.parse(reply.body).result.routine);
"""],cwd=Path(__file__).parent/'apex-coordinator',input=json.dumps(obj),capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)

    def test_changed_managed_target_requires_independent_source_confirmation(self):
        self.q['scope']='routine'
        self.f.cp['payload']=deepcopy(self.cp['payload'])
        self.opts.update(apex_sample=deepcopy(self.before),settled_pair=deepcopy(self.pair))
        self.f.t.desired['A']=('104.21.65.88',)
        self.probes.run.side_effect=lambda task,*a,**kw: {'verified':True} if task=='publication' else self.f.t.desired
        self.p.providers.source=Mock(return_value={})
        self.f.t.read_pair.reset_mock()
        self.f.t.read_pair.side_effect=AssertionError('unexpected deSEC GET')
        with patch.object(bunny_watch,'observe',return_value=({},[],self.f.t.bunny)), \
             patch.object(dual_controller,'observe_managed_source',return_value=('sync',self.f.t.desired['AAAA'],'DUAL_SYNC')), \
             patch('managed_discovery.enabled',return_value=False):
            with self.assertRaisesRegex(dns.ControllerError,'Source inventory changed'):
                obs.observe(self.q,**self.opts)
            self.p.providers.source.assert_called_once_with()
            self.p.providers.source.return_value=self.before
            reply=obs.observe(self.q,**self.opts)
            change=json.loads(reply['body'])['result']['routine']
            self.assertIn('104.21.65.88',change['mirror'])
        self.f.t.read_pair.assert_not_called()
