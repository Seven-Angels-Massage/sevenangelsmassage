"""No HTTP, credentials, dispatch or live DNS."""
from copy import deepcopy
import itertools
import sqlite3
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import emergency_desec as e
import parallel_witness as w
from unittest.mock import Mock


class Emergency(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.keys = {role: Ed25519PrivateKey.generate() for role in ('operator', 'verifier')}
        self.pins = {k: v.public_key().public_bytes_raw() for k, v in self.keys.items()}
        self.revision = '1' * 40
        self.run = '1'
        self.actor = 'northflank'
        self.event = 'manual'
        self.inv = {'4': {'A': ['104.21.65.87'], 'AAAA': ['2606:4700:3034::6815:4157']},
                    '25': {'A': ['84.17.46.51'], 'AAAA': ['2400:52e0:1a00::1307:1']},
                    '32': {'A': ['216.24.57.1'], 'AAAA': ['2604:2dc0:100:307b::1']}}
        self.pair = {k: dict(ttl=60, touched='v1', records=[row[k][0] for row in self.inv.values()])
                     for k in e.KINDS}
        self.pair['A']['records'] += [*e.PROTECTED_ADDRESSES, '1.1.1.1']
        self.vector = {k: dict(mode='STOP', revision='1') for k in e.GROUPS}
        self.grant = 'a' * 64
        self.audit = dict(at=100, incident='b'*32, broker_revoked=True, drained=True,
                          audit_complete=True, writers=[self.grant], normal_writers_excluded=True, local_recovery_verified=True, controller='northflank',
                          scope=e.SCOPE, default_deny=True, admin=False, expires=300,
                          inventory_verified=True)
        self.calls = []
        self.options = dict(trusted_keys=self.pins, revision=self.revision, identity=lambda: (
            self.actor, e.PROFILE, self.revision, self.event, self.audit['incident'], self.run, '1'),
            audit=lambda:self.audit, inventory=lambda:self.inv, controls=lambda:self.vector,
            read=lambda:deepcopy(self.pair), ledger=e.RehearsalLedger(self.db), clock=lambda:105, send=self.send)

    def send(self, method, url, payload, grant):
        self.assertEqual((method, url, grant), ('PATCH', e.BULK_URL, self.grant))
        self.calls.append(payload)
        for item in payload:
            self.assertEqual(item['subname'], '')
            self.assertIn(item['type'], e.KINDS)
            if item['records']:
                self.assertEqual(item['ttl'], 60)
            else:
                self.assertNotIn('ttl', item)
            self.pair[item['type']] = (dict(ttl=item['ttl'], touched='v2', records=item['records'])
                                      if item['records'] else None)
        return True

    def request(self, group='4'):
        mode = self.vector[group]['mode'] if group else None
        target = e.plan(self.pair, self.inv, group, mode) if group else e.snapshot(self.pair)
        ticket = dict(phase='switch' if group else 'handback', run=self.run, revision=self.revision,
                      issued=100, serial=int(self.run), issue=group, mode=mode,
                      control=e.digest(self.vector), inventory=e.digest(self.inv),
                      baseline=e.digest(self.pair), target=e.digest(target),
                      grant=self.grant if group else None, incident=self.audit['incident'])
        return ticket, {k:v.sign(e.signed_bytes(ticket)) for k,v in self.keys.items()}

    def test_only_northflank_and_explicit_dispatch(self):
        for self.actor, self.event in [('northflank','workflow_dispatch'), ('northflank','schedule'), ('actions','manual'), ('actions','workflow_dispatch')]:
            with self.assertRaises(e.Held):
                e.execute(*self.request(), **self.options)
        self.assertFalse(self.calls)

    def test_no_unfenced_or_broad_grant(self):
        for field, value in [('broker_revoked',False), ('drained',False), ('audit_complete',False),
                             ('writers',[self.grant,'other']), ('default_deny',False), ('admin',True),
                             ('scope',e.SCOPE+((e.DOMAIN,'www','CNAME'),)), ('at',89), ('expires',105),
                             ('controller','actions'), ('normal_writers_excluded',False), ('local_recovery_verified',False), ('inventory_verified',False)]:
            with self.subTest(field=field), self.assertRaises(e.Held):
                e.execute(*self.request(), **dict(self.options,audit=lambda:{**self.audit,field:value}))
        self.assertFalse(self.calls)

    def test_signature_control_and_drift(self):
        t, signatures = self.request()
        with self.assertRaises(InvalidSignature):
            e.execute({**t,'issue':'32'}, signatures, **self.options)
        with self.assertRaises(e.Held):
            e.execute(t, signatures, **dict(self.options, trusted_keys=dict.fromkeys(self.keys,self.pins['operator'])))
        self.vector['25']['revision']='2'
        with self.assertRaises(e.Held):
            e.execute(t, signatures, **self.options)
        seq=iter([deepcopy(self.pair),deepcopy(self.pair)])
        before=next(seq)
        newer=next(seq)
        newer['AAAA']['touched']='v3'
        with self.assertRaises(e.Held):
            e.execute(*self.request(), **dict(self.options,read=iter([before,newer]).__next__))
        self.assertFalse(self.calls)

    def test_uncertain_delivery_survives_ledger_reopen(self):
        def lost(*args):
            self.send(*args)
            raise TimeoutError()
        with self.assertRaises(TimeoutError):
            e.execute(*self.request(), **dict(self.options,send=lost))
        self.options['ledger']=e.RehearsalLedger(self.db)
        for self.run in ('1','2'):
            with self.assertRaises(e.Held):
                e.execute(*self.request('25'), **self.options)
        self.assertEqual(len(self.calls),1)

    def test_handback_cannot_regrant(self):
        self.assertEqual(e.execute(*self.request(), **self.options),'desec-only-verified')
        self.run='2'
        with self.assertRaises(e.Held):
            e.execute(*self.request(None), **self.options)
        self.audit.update(writers=[], emergency_revoked=True, reconciled=True)
        self.assertEqual(e.execute(*self.request(None), **self.options),'ready-for-reviewed-handback')
        self.run='3'
        self.audit.update(writers=[self.grant])
        with self.assertRaises(e.Held):
            e.execute(*self.request('25'), **self.options)
        self.assertEqual(len(self.calls),1)

    def test_all_stopped_and_manual_restart(self):
        original=e.snapshot(self.pair)
        for i,(mode,issue) in enumerate(itertools.product(('STOP','START'),e.GROUPS),1):
            self.run=str(i)
            self.vector[issue]=dict(mode=mode,revision=str(i))
            if mode=='START' and issue!='32':
                self.audit['eligible']=None
                with self.assertRaises(e.Held):
                    e.execute(*self.request(issue), **self.options)
                self.audit['eligible']=(issue,e.digest(self.inv[issue]))
                with self.assertRaises(e.Held):
                    e.execute(*self.request(issue), **dict(self.options,witnesses=None))
                adapter = Mock(actor='northflank', timeout=10, clock=lambda:1)
                adapter.current.return_value = w.Grant('northflank',1,str(i),int(issue),self.grant,True)
                self.options['witnesses'] = adapter
            self.assertEqual(e.execute(*self.request(issue), **self.options),'desec-only-verified')
            if i==3:
                self.assertIsNone(self.pair['AAAA'])
                self.assertEqual(set(self.pair['A']['records']),{*e.PROTECTED_ADDRESSES,'1.1.1.1'})
        self.assertEqual(e.snapshot(self.pair),original)
        self.assertEqual(len(self.calls),6)

    def test_overlap_protected_record_and_readback_mismatch(self):
        for ip in (*e.PROTECTED_ADDRESSES,self.inv['25']['A'][0]):
            bad=deepcopy(self.inv)
            bad['4']['A']=[ip]
            with self.assertRaises(e.Held):
                e.plan(self.pair,bad,'4','STOP')
        with self.assertRaises(e.Held):
            e.execute(*self.request(), **dict(self.options,send=lambda *args:True))
        self.assertIsNone(self.db.execute('SELECT result FROM decisions').fetchone()[0])

    def test_stale_ttl_holds_before_emergency_dispatch(self):
        for kind in e.KINDS:
            before = deepcopy(self.pair)
            before[kind]["ttl"] = 900
            with self.assertRaises(e.Held):
                e.snapshot(before)
        self.assertFalse(self.calls)

    def test_all_720_switch_orders(self):
        for order in itertools.permutations(itertools.product(e.GROUPS,('START','STOP'))):
            pair = deepcopy(self.pair)
            for group, mode in order:
                target=e.plan(pair,self.inv,group,mode)
                for k in e.KINDS:
                    pair[k]=dict(ttl=60,touched='trial',records=target[k]) if target[k] else None
                self.assertTrue({*e.PROTECTED_ADDRESSES,'1.1.1.1'} <= set(target['A']))
                for k in e.KINDS:
                    self.assertEqual(self.inv[group][k][0] in target[k],mode=='START')

    def test_audit_delay_cannot_extend_authority(self):
        now = [105]
        def audit():
            now[0] += 16
            return self.audit
        with self.assertRaises(e.Held):
            e.execute(*self.request(), **dict(self.options, audit=audit, clock=lambda:now[0]))
        self.assertFalse(self.calls)

    def test_revoked_after_reservation_before_send(self):
        audits = []
        def audit():
            audits.append(True)
            return dict(self.audit, normal_writers_excluded=len(audits)<3)
        with self.assertRaises(e.Held):
            e.execute(*self.request(), **dict(self.options, audit=audit))
        self.assertEqual(len(audits), 3)
        self.assertFalse(self.calls)
        with self.assertRaises(e.Held):
            e.execute(*self.request(), **self.options)
        self.assertFalse(self.calls)
