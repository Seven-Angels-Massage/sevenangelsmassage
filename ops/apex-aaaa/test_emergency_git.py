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
        scope=dict(source_type='Repository',source=g.REPO,enforcement='active',target='branch',
                   conditions={'ref_name':{'include':[g.REF],'exclude':[]}})
        actor=dict(actor_type='Integration',actor_id=123,bypass_mode='always')
        integrity=dict(scope,id=g.HISTORY_RULE,bypass_actors=[],rules=[{'type':t} for t in
                       ('deletion','non_fast_forward','required_linear_history')])
        writer=dict(scope,id=g.UPDATE_RULE,bypass_actors=[actor],rules=[{'type':'update'}])
        self.assertTrue(g.rules_allow_ledger([integrity,writer],123))
        for bad in (dict(integrity,bypass_actors=[actor]),dict(integrity,enforcement='disabled'),
                    dict(integrity,conditions={}),dict(integrity,rules=[{'type':'deletion'}]),
                    {k:v for k,v in integrity.items() if k!='bypass_actors'}):
            self.assertFalse(g.rules_allow_ledger([bad,writer],123))
        self.assertFalse(g.rules_allow_ledger([integrity,writer],124))
        self.assertFalse(g.rules_allow_ledger([],123))


class SignedIsolation(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.signer = Ed25519PrivateKey.generate()
        self.pins = g.LedgerPins(g.LEDGER_ID,123,456,g.HISTORY_RULE,g.UPDATE_RULE,g.GENESIS_SHA,
                                 self.signer.public_key().public_bytes_raw())
        self.args = (g.REPO,g.REF,g.GENESIS_SHA,'a'*64,'claimed')
        self.change = lambda data:None
        self.guard = g.SignedProtection(self.pins,self.audit,lambda:120)

    def audit(self,nonce,claim,status):
        scope = dict(enforcement='active',target='branch',source=g.REPO,source_type='Repository',
                     conditions={'ref_name':{'include':[g.REF],'exclude':[]}})
        integrity = dict(scope,id=g.HISTORY_RULE,bypass_actors=[],rules=[{'type':t} for t in
                         ('deletion','non_fast_forward','required_linear_history')])
        writer = dict(scope,id=g.UPDATE_RULE,rules=[{'type':'update'}],bypass_actors=[
            dict(actor_type='Integration',actor_id=123,bypass_mode='always')])
        report = dict(issued=119,repository=g.REPO,repository_id=g.LEDGER_ID,
                      owner_id=g.OWNER_ID,ref=g.REF,genesis=g.GENESIS_SHA,claim=claim,
                      status=status,nonce=nonce,app_id=123,installation_id=456,
                      repository_selection='selected',repository_ids=[g.LEDGER_ID],
                      token_repository_ids=[g.LEDGER_ID],rulesets=[integrity,writer],
                      permissions={'contents':'write','metadata':'read'},
                      token_permissions={'contents':'write','metadata':'read'})
        self.change(report)
        return report,self.signer.sign(g.audit_bytes(report))

    def test_split_authority(self):
        self.assertEqual(g.WORKFLOW_REPO,'Seven-Angels-Massage/sevenangelsmassage')
        self.assertEqual(g.REMOTE,'https://github.com/Seven-Angels-Massage/sam-apex-emergency-ledger.git')
        self.assertEqual(g.REF,'refs/heads/main')
        self.assertTrue(self.guard(*self.args))
        with self.assertRaises(e.Held):
            self.guard(g.WORKFLOW_REPO,*self.args[1:])
        with self.assertRaises(e.Held):
            g.GitLedger(g.GENESIS_SHA,lambda *a:True)
        with self.assertRaises(e.Held):
            g.GitLedger('a'*40,self.guard)

    def test_wrong_or_overbroad_installation(self):
        for patch in (dict(repository=g.WORKFLOW_REPO),dict(repository_id=g.WEBSITE_ID),dict(owner_id=1),
                      dict(repository_selection='all'),dict(repository_ids=[g.LEDGER_ID,g.WEBSITE_ID]),
                      dict(token_repository_ids=[g.WEBSITE_ID]),dict(app_id=456),dict(installation_id=123),
                      dict(permissions={'contents':'write','metadata':'read','administration':'read'}),
                      dict(token_permissions={'contents':'write','metadata':'read','workflows':'write'}),
                      dict(issued=104),dict(issued=121),dict(claim='0'*64),dict(status='ready-for-reviewed-handback'),
                      dict(genesis='0'*40),dict(ref='refs/heads/dns/apex-emergency-ledger')):
            self.change=lambda data:data.update(patch)
            with self.subTest(patch=patch),self.assertRaises(e.Held):
                self.guard(*self.args)

    def test_locked_redacted_or_replaced_rules_cannot_authorize(self):
        for change in (lambda r:r[1].update(bypass_actors=[]),lambda r:r[0].pop('bypass_actors'),
                       lambda r:r[0].update(source=g.WORKFLOW_REPO),lambda r:r[1].update(id=333),
                       lambda r:r[0].update(bypass_actors=r[1]['bypass_actors'])):
            self.change=lambda data:change(data['rulesets'])
            with self.assertRaises(e.Held):
                self.guard(*self.args)

    def test_replayed_and_mutated_evidence(self):
        recorded=self.audit('0'*64,*self.args[-2:])
        self.guard.audit=lambda *a:recorded
        with self.assertRaises(e.Held):
            self.guard(*self.args)
        def forged(*args):
            report,sig=self.audit(*args)
            report['issued']=120
            return report,sig
        self.guard.audit=forged
        with self.assertRaises(e.Held):
            self.guard(*self.args)

    def test_locked_ledger_is_never_authority_to_write(self):
        report,_=self.audit('b'*64,*self.args[-2:])
        history,writer=report['rulesets']
        lock=dict(writer,bypass_actors=[])
        self.assertTrue(g.ledger_locked([lock,history]))
        self.assertFalse(g.rules_allow_ledger([lock,history],123))
        self.assertFalse(g.ledger_locked([writer,history]))
        self.assertTrue(g.rules_allow_ledger([writer,history],123))
        missing={k:v for k,v in lock.items() if k!='bypass_actors'}
        for invalid in (missing,dict(lock,id=999),dict(lock,source=g.WORKFLOW_REPO),
                        dict(lock,enforcement='disabled'),dict(lock,rules=[]),
                        dict(lock,conditions={'ref_name':{'include':['~ALL'],'exclude':[]}})):
            self.assertFalse(g.ledger_locked([history,invalid]))
        for bad in ([history,history],[lock,lock],[history,lock,writer],
                    [dict(history,id=g.UPDATE_RULE),dict(lock,id=g.HISTORY_RULE)]):
            self.assertFalse(g.ledger_locked(bad))

    def test_rule_replacement_and_extra_bypass_scope_hold(self):
        from dataclasses import replace
        for pins in (replace(self.pins,integrity_rule=111),replace(self.pins,writer_rule=222)):
            with self.assertRaises(e.Held):
                g.SignedProtection(pins,self.audit,lambda:120)
        self.change=lambda data:data['rulesets'][1]['rules'].append({'type':'deletion'})
        with self.assertRaises(e.Held):
            self.guard(*self.args)
