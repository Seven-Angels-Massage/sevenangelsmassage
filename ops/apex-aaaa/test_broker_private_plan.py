from unittest import TestCase
from copy import deepcopy
import test_warm_provider_adapters as fixture
from broker_private_plan import PrivatePlanner
from warm_broker import Capture
import controller as dns


class PrivateTests(TestCase):
    def setUp(self):
        f = self.f = fixture.AdaptersTests()
        f.setUp()
        f.controls['32'] = dict(mode='STOP', revision=fixture.STOP)
        state = dns.MaintenanceState('closed', closed_at=fixture.STOP, updated_at=fixture.STOP)
        def build(cls):
            return cls(f.coordinator.rpc, lambda:deepcopy(f.controls), f.provider).switch(32,state)
        self.r = build(Capture)
        self.private = build(PrivatePlanner)

    def send(self, stage, guard=lambda c:True, owner='actions'):
        p = self.r['plan']
        c = dict(actor='actions',epoch=self.r['epoch'] + 1,source=p['source'],
                 stage=stage,target=p['targets'][stage])
        return self.private.execute(c,owner=owner,reservation=self.r,guard=guard)

    def test_scoped_stop(self):
        for stage in ('recovery','cloudflare','desec'):
            self.assertEqual(self.send(stage), self.r['plan']['targets'][stage])
        self.assertEqual(self.f.wire.calls,['recovery','cloudflare','desec'])
        with self.assertRaises(dns.ControllerError): self.send('recovery')

    def test_stale_controls(self):
        self.f.controls['32']['mode']='START'
        with self.assertRaises(dns.ControllerError): self.send('recovery')
        self.assertFalse(self.f.wire.calls)

    def test_denied(self):
        with self.assertRaises(dns.ControllerError): self.send('recovery',owner='northflank')
        with self.assertRaises(dns.ControllerError): self.send('recovery',lambda c:False)
        self.assertFalse(self.f.wire.calls)

    def test_changed_reservation(self):
        self.r['plan']['journal']['detail']['batch']={'invalid':True}
        with self.assertRaises(dns.ControllerError): self.send('recovery')
        self.assertFalse(self.f.wire.calls)
