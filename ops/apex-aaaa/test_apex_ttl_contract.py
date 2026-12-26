"""One output TTL for managed, ordinary, emergency and atomic paths."""
from unittest import TestCase
from unittest.mock import Mock

import apex_ipv4
import apex_switch
import bunny_cloudflare
import bunny_watch
import controller
import dual_controller
import emergency_desec
import ordinary_apex
import ordinary_state
import reconcile_state
from desec_atomic import AtomicUpdateError, BULK_URL, PROTECTED_ADDRESSES
from desec_bulk_transport import BulkTransport


class Contract(TestCase):
    def test_same_value_and_high_minimum_hold(self):
        for module in (apex_ipv4,apex_switch,bunny_cloudflare,bunny_watch,
                       dual_controller,emergency_desec,ordinary_apex,reconcile_state):
            self.assertIs(type(module.TTL),int)
            self.assertEqual(module.TTL,60)
        for minimum in (1,30,59,60):
            self.assertEqual(controller.target_ttl(minimum),60)
        for minimum in (61,300,900,86400):
            with self.assertRaises(controller.ControllerError):
                controller.target_ttl(minimum)

    def test_both_families_and_storage_reject_nonstandard_ttls_before_transport(self):
        session = Mock()
        bulk = BulkTransport("fixture",session,OSError)
        for kind,ip,guard in [('A','1.1.1.1',apex_ipv4.DeSECA.assert_payload),
                              ('AAAA','2606:4700:4700::1111',controller.assert_patch_scope)]:
            records = [ip] + (sorted(PROTECTED_ADDRESSES) if kind=='A' else [])
            item = dict(subname='',type=kind,records=records,ttl=60)
            row = dict(type=kind,content=ip,name=controller.DOMAIN,proxied=False,ttl=60)
            guard([item])
            self.assertEqual(ordinary_state.initial([row])['records'][0]['ttl'],60)
            for ttl in (1,30,59,61,300,900,None,'60',60.0,True):
                with self.subTest(kind=kind,ttl=ttl):
                    with self.assertRaises(controller.ControllerError):
                        ordinary_state.initial([dict(row,ttl=ttl)])
                    with self.assertRaises(controller.ControllerError):
                        guard([dict(item,ttl=ttl)])
                    with self.assertRaises(AtomicUpdateError):
                        bulk.request('PATCH',BULK_URL,[dict(item,ttl=ttl)])
        self.assertFalse(session.mock_calls)
