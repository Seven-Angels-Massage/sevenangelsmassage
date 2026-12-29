import unittest
from copy import deepcopy
from unittest.mock import Mock

import emergency_audit as a
import emergency_git as g
import test_emergency_git as fixtures


class Independent(unittest.TestCase):
    def setUp(self):
        f = fixtures.SignedIsolation()
        f.setUp()
        report, _ = f.audit('b'*64, *f.args[-2:])
        history, update = report['rulesets']
        repo = dict(id=g.LEDGER_ID, owner=dict(id=g.OWNER_ID), full_name=g.REPO,
                    default_branch='main', visibility='public', archived=False, disabled=False, fork=False)
        self.rows = {a.ROOT:repo, a.ROOT+'/rulesets?includes_parents=true&per_page=100':[update,history],
                     a.ROOT+'/rulesets/'+str(g.UPDATE_RULE):update,
                     a.ROOT+'/rulesets/'+str(g.HISTORY_RULE):history,
                     a.ROOT+'/git/ref/heads/main':dict(ref=g.REF,object=dict(type='commit',sha=g.GENESIS_SHA))}
        self.app = dict(id=456, app_id=123, account=repo['owner'], suspended_at=None,
                        repository_selection='selected', permissions=a.PERMISSIONS.copy())
        self.page = dict(total_count=1,repositories=[repo])
        self.token = deepcopy(self.page)
        self.meta = dict(permissions=a.PERMISSIONS.copy(),installation_id=456,repository_ids=[g.LEDGER_ID])
        self.sign = Mock(side_effect=f.signer.sign)
        self.audit = a.Auditor(f.pins,self.rows.__getitem__,lambda i:self.app,lambda i:self.page,
                               lambda *args:(self.meta,lambda path:self.token),self.sign,lambda:119)
        self.guard = g.SignedProtection(f.pins,self.audit,lambda:120)
        self.args = f.args
        self.update = update

    def test_roundtrip(self):
        self.assertFalse(a.locked(self.rows.__getitem__))
        self.assertTrue(self.guard(*self.args))
        self.assertTrue(self.guard(*self.args))
        self.assertNotEqual(*self.sign.call_args_list)

    def test_locked_only(self):
        self.update['bypass_actors']=[]
        self.assertTrue(a.locked(self.rows.__getitem__))
        with self.assertRaises(g.Held):
            self.guard(*self.args)
        self.rows[a.ROOT+'/git/ref/heads/main']['object']['sha']='1'*40
        self.assertFalse(a.locked(self.rows.__getitem__))
        self.sign.assert_not_called()

    def test_drift_before_signature(self):
        for row,key,bad in [(self.page,'total_count',2),(self.token,'repositories',[]),
                (self.meta,'repository_ids',[g.WEBSITE_ID]),(self.app,'suspended_at','yesterday'),
                (self.app,'repository_selection','all'),(self.app,'app_id',124),
                (self.app,'permissions',dict(a.PERMISSIONS,actions='read')),
                (self.meta,'permissions',dict(a.PERMISSIONS,issues='write')),
                (self.update,'bypass_actors',None),(self.rows[a.ROOT],'fork',True),
                (self.rows[a.ROOT],'id',g.WEBSITE_ID)]:
            with self.subTest(key=key):
                old,row[key]=row[key],bad
                with self.assertRaises(g.Held):
                    self.guard(*self.args)
                row[key]=old
        self.sign.assert_not_called()

    def test_timeout_and_secret_redaction(self):
        self.audit.clock=iter([100,116]).__next__
        with self.assertRaises(g.Held):
            self.guard(*self.args)
        self.audit.clock=lambda:119
        self.audit.read=Mock(side_effect=OSError('secret'))
        with self.assertRaises(g.Held) as err:
            self.guard(*self.args)
        self.assertNotIn('secret',str(err.exception))
        self.sign.assert_not_called()
