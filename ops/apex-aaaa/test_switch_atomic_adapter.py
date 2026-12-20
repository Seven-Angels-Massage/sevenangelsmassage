import unittest
from threading import Barrier
from types import SimpleNamespace as NS
from unittest.mock import Mock
from switch_atomic_adapter import apply_verified_switch, AtomicUpdateError

class SwitchAdapterTests(unittest.TestCase):
    def setUp(self):
        self.before = {'A': NS(records=('75.2.60.5', '99.83.231.61',),ttl=900), 'AAAA': None}
        self.after = {'A': NS(records=('75.2.60.5', '99.83.231.61','192.0.2.1'),ttl=900), 'AAAA': NS(records=('2001:db8::1',),ttl=900)}
        self.clients = {k: NS(snapshot=Mock(side_effect=[self.before[k],self.after[k]])) for k in self.before}
        self.plan = NS(cloudflare_target={'192.0.2.1': {'type':'A'}},desec_targets={k:v.records for k,v in self.after.items()})
        self.inventory = Mock(return_value={'192.0.2.1':('id',{'type':'A'})})
        self.control = Mock(return_value='open')
        self.session = Mock(); self.session.request.return_value.status_code=200
    def apply(self):
        return apply_verified_switch(clients=self.clients,snapshots=self.before,plan=self.plan,inventory=self.inventory,read_control=self.control,expected='open',token='mock',session=self.session,transport_error=OSError,ttl=900)
    def test_bulk(self):
        self.assertTrue(self.apply()); self.session.request.assert_called_once()
        self.assertEqual({x['type'] for x in self.session.request.call_args.kwargs['json']},{'A','AAAA'})
    def test_fresh_issue_and_cloudflare_guards_overlap_before_and_after_desec_revision(self):
        barrier = Barrier(2)
        def read_control():
            barrier.wait(timeout=2)
            return "open"
        def inventory():
            barrier.wait(timeout=2)
            return {"192.0.2.1": ("id", {"type": "A"})}
        self.control.side_effect = read_control
        self.inventory.side_effect = inventory
        self.assertTrue(self.apply())
        self.assertEqual(self.control.call_count, 2)
        self.assertEqual(self.inventory.call_count, 2)
        self.session.request.assert_called_once()

    def test_superseded(self):
        self.control.side_effect=['open','closed']
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.session.request.assert_not_called()
    def test_new_open_revision_blocks_atomic_patch(self):
        from controller import MaintenanceState
        expected = MaintenanceState("open", updated_at="2026-12-12T00:00:00Z")
        newer = MaintenanceState("open", updated_at="2026-12-12T00:00:02Z")
        self.control.side_effect = [expected, newer]
        with self.assertRaises(AtomicUpdateError):
            apply_verified_switch(clients=self.clients, snapshots=self.before, plan=self.plan,
                inventory=self.inventory, read_control=self.control, expected=expected, token="mock",
                session=self.session, transport_error=OSError, ttl=900)
        self.session.request.assert_not_called()
        self.assertEqual(self.control.call_count, 2)
    def test_source_changed(self):
        self.inventory.return_value={}
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.session.request.assert_not_called()
