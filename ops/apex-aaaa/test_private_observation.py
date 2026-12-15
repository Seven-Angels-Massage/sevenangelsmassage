import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import bunny_watch
import dual_controller
import private_observation as p
import test_independent_observer as fixture
import test_emergency_audit as audit_fixture


def js(code, value):
    return json.loads(subprocess.run(['node','--input-type=module','-e',
        """import {privateObserver, verifyObservation} from './signed_observer.mjs';
import fs from 'node:fs';
const data=JSON.parse(fs.readFileSync(0,'utf8'));
""" + code], input=json.dumps(value), capture_output=True, text=True, check=True,
        timeout=10, cwd=Path(__file__).parent/'apex-coordinator').stdout)


class Channel(unittest.TestCase):
    def setUp(self):
        f = self.f = fixture.SignedTests()
        f.setUp()
        f.q['scope']='routine'
        f.f.cp['payload']=deepcopy(f.cp['payload'])
        f.f.t.read_pair.reset_mock()
        f.f.t.read_pair.side_effect=AssertionError('unexpected deSEC read')
        f.p.providers.source=Mock(side_effect=AssertionError('duplicate Cloudflare read'))
        f.p.source_ready=Mock(return_value=True)
        self.audit = Ed25519PrivateKey.generate()
        pins = self.pins = dict(observer=f.key.public_key().public_bytes_raw(),
                                audit=self.audit.public_key().public_bytes_raw())
        data = dict(q=f.q, sample=f.before, initial=f.pair, pin=pins['observer'].hex(),
                    auditPin=pins['audit'].hex())
        packet=js("""
const keys=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
const brokerPin=Buffer.from(await crypto.subtle.exportKey('raw',keys.publicKey)).toString('hex');
const binding={observe:message=>message};
const client=await privateObserver({...data,brokerPin,binding,key:keys.privateKey});
const message=await client.exchange(data.q,()=>true,data.initial,data.sample);
console.log(JSON.stringify({message,brokerPin}));
""",data)
        self.message=packet['message']
        pins['broker']=bytes.fromhex(packet['brokerPin'])
        d=TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'private.db'
        self.db=sqlite3.connect(self.path)
        self.addCleanup(lambda:self.db.close())
        self.server=p.Receiver(pins=pins,handle=f.key.sign,clock=lambda:110,
            claim=lambda *args:p.claim_once(self.db,*args),
            **{k:f.opts[k] for k in ('planner','probes','checkpoint')})

    def test_authenticated_round_trip_restart_and_replay(self):
        f=self.f
        with patch.object(bunny_watch,'observe',return_value=({},[],f.f.t.bunny)), \
             patch.object(dual_controller,'observe_managed_source',return_value=('sync',f.f.t.desired['AAAA'],'DUAL_SYNC')), \
             patch('managed_discovery.enabled',return_value=False):
            reply=self.server.receive(self.message,lambda n:True)
        self.assertTrue(js("""
const result=await verifyObservation(data.pin,data.q,data.reply,115);
console.log(JSON.stringify(result.sourceReady&&result.publicationVerified));
""",dict(pin=self.pins['observer'].hex(),q=f.q,reply=reply)))
        self.db.close()
        self.db=sqlite3.connect(self.path)
        with self.assertRaises(ValueError):
            self.server.receive(self.message,lambda n:True)
        f.p.providers.source.assert_not_called()
        f.f.t.read_pair.assert_not_called()
        f.p.source_ready.assert_called_once()

    def test_tampering_and_expiry_precede_any_planner(self):
        self.server.dependencies['planner']=Mock(side_effect=AssertionError)
        for value in [dict(self.message,body=self.message['body']+' '),
                      dict(self.message,signature='0'*128),dict(self.message,key='fake')]:
            with self.assertRaises(ValueError):
                self.server.receive(value,None)
        self.server.clock=lambda:30101
        with self.assertRaises(ValueError):
            self.server.receive(self.message,None)
        self.server.dependencies['planner'].assert_not_called()

    def test_lost_response_consumes_request(self):
        factory=Mock(side_effect=OSError('private failure'))
        self.server.dependencies['planner']=factory
        for _ in range(2):
            with self.assertRaisesRegex(ValueError,'^Private observation unavailable$'):
                self.server.receive(self.message,None)
        self.assertEqual(factory.call_count,1)

    def test_separate_signing_roles(self):
        a=audit_fixture.Independent()
        a.setUp()
        pins=dict(self.pins,audit=a.audit.pins.audit_key)
        signer=p.RoleSigner('audit',pins,a.sign)
        a.audit.sign=signer.sign
        self.assertTrue(a.guard(*a.args))
        with self.assertRaises(ValueError):
            signer.sign(p.RESPONSE+b'{}')
        with self.assertRaises(ValueError):
            self.server.signer.sign(p.AUDIT+b'{}')
        with self.assertRaises(ValueError):
            p.RoleSigner('audit',dict(pins,audit=pins['observer']),a.sign)
        with self.assertRaises(ValueError):
            p.RoleSigner('audit',pins,self.f.key.sign).sign(p.AUDIT+b'{}')

    def test_clock_rollback_after_expiry(self):
        self.assertTrue(p.claim_once(self.db,'a'*64,1,1))
        self.assertTrue(p.claim_once(self.db,'b'*64,31000,31000))
        with self.assertRaises(ValueError):
            p.claim_once(self.db,'a'*64,1,2)
