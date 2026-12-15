from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

import emergency_git as g
import emergency_desec as e
import test_emergency_desec as fixture


class Ledger(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = self.tmp.name
        self.repo = repo = g.Branch(root)
        blob = repo.git('hash-object','-w','--stdin',body=g.encode(g.GENESIS))
        tree = repo.git('mktree',body=f'100644 blob {blob}\t{g.FILE}\n'.encode())
        self.pin = repo.git('commit-tree',tree,'-m','Genesis')
        repo.git('update-ref',g.REF,self.pin)

        class Local(g.Branch):
            def __init__(self, path):
                super().__init__(path)
                self.remote = root

        self.local = Local
        self.ledger = lambda: g.GitLedger(self.pin, lambda *args:True, branch=Local)
        self.args=('b'*32,1,'12345','switch','a'*64)

    def test_race_at_same_parent(self):
        ready = Barrier(2)
        class Race(self.local):
            def append(self,head,row):
                ready.wait(timeout=10)
                return super().append(head,row)
        def worker(_):
            try:
                return g.GitLedger(self.pin,lambda *a:True,branch=Race).claim(*self.args)
            except g.Held:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(worker,range(2))),[False,True])
        with self.assertRaises(g.Held):
            self.ledger().claim(*self.args)
        with self.assertRaises(g.Held):
            self.ledger().claim('b'*32,2,'12346','switch','c'*64)

    def test_completed_decision_and_handback_across_runners(self):
        f = fixture.Emergency()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.options['ledger']=self.ledger()
        self.assertEqual(e.execute(*f.request(),**f.options),'desec-only-verified')
        f.run='2'
        f.audit.update(writers=[],emergency_revoked=True,reconciled=True)
        f.options['ledger']=self.ledger()
        self.assertEqual(e.execute(*f.request(None),**f.options),'ready-for-reviewed-handback')
        self.assertEqual(len(f.calls),1)
        self.assertEqual(self.repo.git('rev-list','--count',g.REF),'5')
        for oid in self.repo.git('rev-list',g.REF).splitlines():
            content=self.repo.git('show',oid+':'+g.FILE)
            for raw in (f.grant, f.audit['incident'], e.PROTECTED_A, e.DOMAIN):
                self.assertNotIn(raw,content)
        with self.assertRaises(g.Held):
            self.ledger().claim(f.audit['incident'],3,'3','switch','c'*64)

    def test_protection_and_pin_required(self):
        for pin,allowed in [(self.pin,False),('0'*40,True)]:
            with self.assertRaises(g.Held):
                g.GitLedger(pin,lambda *args:allowed,branch=self.local).claim(*self.args)
        self.assertEqual(self.repo.git('rev-parse',g.REF),self.pin)

    def test_lost_push_reply_holds_next_runner(self):
        class Lost(self.local):
            def append(self,head,row):
                super().append(head,row)
                raise g.Held()
        with self.assertRaises(g.Held):
            g.GitLedger(self.pin,lambda *a:True,branch=Lost).claim(*self.args)
        with self.assertRaises(g.Held):
            self.ledger().claim(*self.args)
        self.assertEqual(self.repo.git('rev-list','--count',g.REF),'2')


class Protection(unittest.TestCase):
    def test_writer_must_not_bypass_integrity(self):
        scope=dict(enforcement='active',target='branch',
                   conditions={'ref_name':{'include':[g.REF],'exclude':[]}})
        actor=dict(actor_type='Integration',actor_id=123,bypass_mode='always')
        integrity=dict(scope,bypass_actors=[],rules=[{'type':t} for t in
                       ('deletion','non_fast_forward','required_linear_history')])
        writer=dict(scope,bypass_actors=[actor],rules=[{'type':'update'}])
        self.assertTrue(g.rules_allow_ledger([integrity,writer],123))
        for bad in (dict(integrity,bypass_actors=[actor]),dict(integrity,enforcement='disabled'),
                    dict(integrity,conditions={}),dict(integrity,rules=[{'type':'deletion'}]),
                    {k:v for k,v in integrity.items() if k!='bypass_actors'}):
            self.assertFalse(g.rules_allow_ledger([bad,writer],123))
        self.assertFalse(g.rules_allow_ledger([integrity,writer],124))
        self.assertFalse(g.rules_allow_ledger([],123))
