from dataclasses import asdict
from unittest import TestCase
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import controller as dns
import test_rc2_broker as integration
import test_broker_service_shadow as service
import test_bunny_ecs_gate as fixture
import qualify_ph_ipv6 as ph
import rc2_history as history


class Evidence(TestCase):
    def test_delayed_vm_cannot_resume_an_admitted_round(self):
        from vm_discovery import Headroom
        gate = Headroom(lambda:True,lambda:(0,0,0,250000),clock=lambda:t)
        for t in (0,2,4,6,8):
            self.assertEqual(gate(), t >= 4)
        for t in (11,12,16):
            self.assertFalse(gate())

    def test_budget_and_independent_diversity(self):
        f = fixture.GateTests()
        f.setUp()
        with patch.object(ph.gate, 'collect', return_value=(f.matrix, f.feeds, {1,2},250)), \
             patch.object(ph.gate, 'limits',return_value=250) as budget, \
             patch.object(ph,'pair',side_effect=['pass','missing','pass','pass']) as pair, \
             patch.object(ph,'compare',return_value={'result':'hold'}) as full:
            self.assertEqual(ph.check()['coverage'],'held')
            full.assert_not_called()
            self.assertEqual(ph.check()['coverage'],'held')
            full.assert_called_once_with(precharged=4)
            budget.return_value = 35
            self.assertEqual(ph.check()['reserved'],0)
            self.assertEqual(pair.call_count,4)

    def run_history(self, actor, background):
        r = integration.Rounds()
        r.setUp()
        self.addCleanup(r.doCleanups)
        key = Ed25519PrivateKey.generate()
        changes = {}
        def read(issue):
            self.assertEqual(issue,25)
            now = 1000 + r.now
            def survey(n):
                return dict(seq=n,at=now+60*(n-2),complete=True,reservation=str(n),
                            budget_verified=True,health={i:'fail' if i==old else 'pass' for i in origins})
            body = dict(at=now,grant=asdict(r.current(25)),published=True,cloudflare=full,
                        desec=full,direct=r.pairs[25],ids=ids,origin=origins,ttl=60,
                        surveys=[survey(1),survey(2)])
            body.update(changes)
            sig = key.sign(history.message(body))
            if tamper:
                body['ttl'] = 61
            return body,sig
        def reader():
            return history.Published(read=read,key=key.public_key(),clock=lambda: f.runtime.witnesses.clock(),
                                     wall=lambda:1000+r.now)
        f = r.build(actor,publication_history=reader(),retirement_only=background)
        f.runtime.automatic.clock = lambda:r.now
        providers = f.sink.readers
        durable = service.ReplayDurable(f.rpc,providers=providers,read_controls=f.sink.controls)
        f.broker.independent_plan = history.planner(providers=providers,durable=durable,
            witnesses=f.runtime.witnesses,history=reader(),background=background)
        # Simulate a prior overlap using a fresh direct addition.
        address = r.pairs[25]['A'][0]
        r.pairs[25]['A'] = ('84.17.46.52',)
        from rc2_planner import DirectPlanner
        host,broker = f.runtime.managed_plan,f.broker.independent_plan
        def promote(start):
            for r.now in range(start,start+300,60):
                self.assertEqual(f.runtime.tick(routine_only=True).status,'held-stability')
            r.now = start+300
            self.assertEqual(f.runtime.tick(routine_only=True).status,'routine-verified')
            r.refresh(f)
        f.runtime.managed_plan = DirectPlanner(providers=host.providers,durable=host.durable,
                                               witnesses=host.witnesses)
        f.broker.independent_plan = DirectPlanner(providers=providers,durable=durable,witnesses=host.witnesses)
        promote(0)
        f.runtime.managed_plan, f.broker.independent_plan = host,broker
        rows = f.sink.source()
        ids = {ip:i for ip,(i,row) in rows.items()}
        full = {k:tuple(sorted(ip for ip,(_,row) in rows.items() if row['type']==k))
                for k in ('A','AAAA')}
        old = ids[address]
        origins = {ids[ip]:'direct' for group in r.pairs[25].values() for ip in group}
        origins[old] = 'supplement' if background else 'direct'
        for tamper,changes in [(True,{}),(False,{'ids':{}}),(False,{'ttl':900}),
                               (False,{'at':1240}),(False,{'desec':{}}),(False,{'grant':{}})]:
            if background:
                with self.assertRaises(dns.ControllerError):
                    host(r.control)
            else:
                self.assertIsNone(host(r.control).plan)
        tamper,changes = False,{}
        if background:
            surveys = read(25)[0]['surveys']
            for edit in ({'seq':2},{'budget_verified':False},{'reservation':'2'},
                         {'complete':False},{'health':{}},{'at':1300}):
                changes = {'surveys':[dict(surveys[0],**edit),surveys[1]]}
                with self.assertRaises(dns.ControllerError):
                    host(r.control)
            changes = {}
        self.assertEqual(f.sink.source(),rows)
        promote(360)
        self.assertEqual(set(f.sink.source()),set(rows)-{address})
        self.assertEqual(f.sink.snapshot()['A'].ttl,60)
        if background:
            f.change(25,'STOP',1)
            self.assertEqual(f.runtime.tick().status,'switch-pending')

    def test_actions_direct(self):
        self.run_history('actions',False)

    def test_northflank_background(self):
        self.run_history('northflank',True)
